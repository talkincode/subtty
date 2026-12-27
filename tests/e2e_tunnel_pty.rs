//! End-to-end integration test exercising the full stack:
//!   Client (smoltcp userspace TCP) <-> Subnetra Wire v1 (obfuscated UDP) <-> Agent (smoltcp userspace TCP + Auth + PTY)

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use std::io::Cursor;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use subtty::audit::AuditLogger;
use subtty::netstack::{run_tunnel_reactor, NetStats, ReactorConfig};
use subtty::protocol::{
    compute_auth_proof, read_frame, write_frame, AuthRequest, Frame, SessionMode,
};
use subtty::session::{handle_channel_session, SessionContext};
use subtty::wire::{
    current_boot_epoch, derive_default_auth_key, parse_psk_hex, IngressPacket, WireLink, MAX_WIRE,
};

struct MemDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct MemRx(Vec<u8>);
impl RxToken for MemRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}
struct MemTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for MemTx<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}
impl Device for MemDevice {
    type RxToken<'a> = MemRx where Self: 'a;
    type TxToken<'a> = MemTx<'a> where Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((MemRx(p), MemTx(&mut self.tx)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1380;
        c
    }
}

/// Drive one complete client TCP session over the real Subnetra Wire v1 UDP tunnel.
#[allow(clippy::too_many_arguments)]
fn run_client_over_wire_v1(
    hub_udp: &UdpSocket,
    hub_link: &mut WireLink,
    agent_udp_addr: &mut Option<std::net::SocketAddr>,
    auth_key: [u8; 32],
    mode: SessionMode,
    command: &str,
    interactive_input: Option<&[u8]>,
    local_port: u16,
) -> (Result<(), String>, Vec<u8>, Option<i32>) {
    let mut dev = MemDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let start = Instant::now();
    let now = |s: Instant| SmolInstant::from_millis(s.elapsed().as_millis() as i64);

    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now(start));
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(10, 70, 0, 2)),
                24,
            ))
            .unwrap();
    });

    let mut sockets = SocketSet::new(vec![]);
    let sock = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 65536]),
        TcpSocketBuffer::new(vec![0u8; 65536]),
    );
    let h = sockets.add(sock);
    sockets
        .get_mut::<TcpSocket>(h)
        .connect(
            iface.context(),
            (Ipv4Address::new(10, 70, 0, 10), 2222),
            local_port,
        )
        .unwrap();

    let mut rx_stream = Vec::new();
    let mut tx_queue = VecDeque::<u8>::new();
    let mut stage = 0u8; // 0=wait challenge, 1=wait auth verdict, 2=active
    let mut auth_result: Result<(), String> = Err("timeout".to_string());
    let mut collected_out = Vec::new();
    let mut exit_code = None;
    let mut finished = false;
    let mut udp_buf = [0u8; MAX_WIRE + 64];

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        // Receive UDP from agent
        loop {
            match hub_udp.recv_from(&mut udp_buf) {
                Ok((n, src)) => {
                    if let Some(pkt) = hub_link.decode_ingress(&udp_buf[..n]) {
                        *agent_udp_addr = Some(src);
                        if let IngressPacket::Data(ip_pkt) = pkt {
                            dev.rx.push_back(ip_pkt);
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        iface.poll(now(start), &mut dev, &mut sockets);

        // Flush outgoing IPv4 packets encrypted to agent
        if let Some(dst) = *agent_udp_addr {
            while let Some(ip_pkt) = dev.tx.pop_front() {
                let dg = hub_link.encode_data(&ip_pkt).unwrap();
                let _ = hub_udp.send_to(&dg, dst);
            }
        }

        let s = sockets.get_mut::<TcpSocket>(h);
        if s.can_recv() {
            let mut tmp = [0u8; 4096];
            if let Ok(n) = s.recv_slice(&mut tmp) {
                rx_stream.extend_from_slice(&tmp[..n]);
            }
        }

        // Parse complete frames from rx_stream
        loop {
            if rx_stream.len() < 5 {
                break;
            }
            let len = u32::from_be_bytes([rx_stream[1], rx_stream[2], rx_stream[3], rx_stream[4]])
                as usize;
            if rx_stream.len() < 5 + len {
                break;
            }
            let frame_bytes: Vec<u8> = rx_stream.drain(..5 + len).collect();
            let frame = read_frame(&mut Cursor::new(frame_bytes)).unwrap();
            match (stage, frame) {
                (0, Frame::AuthChallenge(nonce)) => {
                    let proof = compute_auth_proof(&auth_key, &nonce);
                    let mut buf = Vec::new();
                    write_frame(
                        &mut buf,
                        &Frame::AuthResponse(AuthRequest {
                            proof,
                            mode,
                            cols: 80,
                            rows: 24,
                            command: command.to_string(),
                        }),
                    )
                    .unwrap();
                    tx_queue.extend(buf);
                    stage = 1;
                }
                (1, Frame::AuthOk) => {
                    auth_result = Ok(());
                    stage = 2;
                    if let Some(input) = interactive_input {
                        let mut buf = Vec::new();
                        write_frame(&mut buf, &Frame::Resize { cols: 100, rows: 30 }).unwrap();
                        write_frame(&mut buf, &Frame::Data(input.to_vec())).unwrap();
                        tx_queue.extend(buf);
                    }
                }
                (1, Frame::AuthErr(msg)) => {
                    auth_result = Err(msg);
                    s.close();
                    finished = true;
                    break;
                }
                (2, Frame::Data(data)) => {
                    collected_out.extend_from_slice(&data);
                }
                (2, Frame::Exit(code)) => {
                    exit_code = Some(code);
                    s.close();
                    finished = true;
                    break;
                }
                _ => {}
            }
        }

        if !tx_queue.is_empty() && s.can_send() {
            let (a, _) = tx_queue.as_slices();
            if let Ok(n) = s.send_slice(a) {
                tx_queue.drain(..n);
            }
        }

        iface.poll(now(start), &mut dev, &mut sockets);
        if let Some(dst) = *agent_udp_addr {
            while let Some(ip_pkt) = dev.tx.pop_front() {
                let dg = hub_link.encode_data(&ip_pkt).unwrap();
                let _ = hub_udp.send_to(&dg, dst);
            }
        }

        // Flush FIN before dropping the mock TCP interface.
        if finished { break; }
        thread::sleep(Duration::from_millis(2));
    }

    (auth_result, collected_out, exit_code)
}

#[test]
fn e2e_wire_v1_auth_exec_and_interactive_pty() {
    let psk = parse_psk_hex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a")
        .unwrap();
    let auth_key = derive_default_auth_key(&psk);
    let epoch = current_boot_epoch().unwrap();

    // Bind mock Subnetra hub UDP socket on loopback
    let hub_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    hub_udp.set_nonblocking(true).unwrap();
    let hub_addr = hub_udp.local_addr().unwrap();

    let agent_link = WireLink::new(&psk, 10, 1, true, epoch).unwrap();
    let mut hub_link = WireLink::new(&psk, 1, 10, true, epoch).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_agent = Arc::clone(&stop);
    let stats = Arc::new(NetStats::default());
    let stats_for_ctx = Arc::clone(&stats);

    let agent_thread = thread::spawn(move || {
        let cfg = ReactorConfig {
            hub_addr,
            overlay_ip: Ipv4Addr::new(10, 70, 0, 10),
            overlay_prefix: 24,
            listen_port: 2222,
            mtu: 1380,
            keepalive_secs: 15,
            debug: false,
        };
        let ctx = SessionContext {
            auth_key,
            shell: "/bin/sh".to_string(),
            overlay_ip: Ipv4Addr::new(10, 70, 0, 10),
            listen_port: 2222,
            service_name: "subtty".to_string(),
            start_time: Instant::now(),
            stats: stats_for_ctx,
            audit: AuditLogger::noop(),
            debug: false,
        };
        let _ = run_tunnel_reactor(cfg, agent_link, stop_agent, stats, move |stream| {
            let ctx_c = ctx.clone();
            thread::spawn(move || {
                handle_channel_session(stream, ctx_c);
            });
        });
    });

    // Wait for initial obfuscated Wire v1 keepalive from agent so hub learns agent's UDP endpoint
    let mut agent_udp_addr = None;
    let mut buf = [0u8; MAX_WIRE + 64];
    let ka_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < ka_deadline {
        if let Ok((n, src)) = hub_udp.recv_from(&mut buf) {
            if hub_link.decode_ingress(&buf[..n]) == Some(IngressPacket::Keepalive) {
                agent_udp_addr = Some(src);
                break;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        agent_udp_addr.is_some(),
        "agent should send initial obfuscated Wire v1 keepalive"
    );

    // 1. Failure path: wrong auth key is rejected
    let (res_bad, _, _) = run_client_over_wire_v1(
        &hub_udp,
        &mut hub_link,
        &mut agent_udp_addr,
        [0x99u8; 32],
        SessionMode::Exec,
        "echo SHOULD_NOT_RUN",
        None,
        40001,
    );
    assert!(res_bad.is_err(), "wrong auth key must be rejected");

    // 2. Happy path: exec mode returns stdout and exact exit code
    let (res_exec, out_exec, code_exec) = run_client_over_wire_v1(
        &hub_udp,
        &mut hub_link,
        &mut agent_udp_addr,
        auth_key,
        SessionMode::Exec,
        "echo SUBTTY_E2E_OK && exit 7",
        None,
        40002,
    );
    assert!(res_exec.is_ok(), "exec auth should succeed: {res_exec:?}");
    let out_str = String::from_utf8_lossy(&out_exec);
    assert!(
        out_str.contains("SUBTTY_E2E_OK"),
        "expected SUBTTY_E2E_OK in output, got: {out_str:?}"
    );
    assert_eq!(code_exec, Some(7), "expected exact remote exit code 7");

    // 3. Happy path: interactive PTY + Resize + command + clean exit
    let (res_pty, out_pty, code_pty) = run_client_over_wire_v1(
        &hub_udp,
        &mut hub_link,
        &mut agent_udp_addr,
        auth_key,
        SessionMode::Interactive,
        "",
        Some(b"echo INTERACTIVE_PASS\nexit 0\n"),
        40003,
    );
    assert!(res_pty.is_ok(), "interactive auth should succeed: {res_pty:?}");
    let pty_str = String::from_utf8_lossy(&out_pty);
    assert!(
        pty_str.contains("INTERACTIVE_PASS"),
        "expected INTERACTIVE_PASS in PTY output, got: {pty_str:?}"
    );
    assert_eq!(code_pty, Some(0), "expected clean exit 0");

    stop.store(true, Ordering::Relaxed);
    let _ = agent_thread.join();
}

#[test]
fn e2e_wire_v1_file_put_and_get() {
    use blake2::digest::{consts::U32, Digest};
    use blake2::Blake2b;
    use subtty::protocol::FILE_CHUNK_SIZE;

    let psk = parse_psk_hex("7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b")
        .unwrap();
    let auth_key = derive_default_auth_key(&psk);
    let epoch = current_boot_epoch().unwrap();

    let hub_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    hub_udp.set_nonblocking(true).unwrap();
    let hub_addr = hub_udp.local_addr().unwrap();

    let agent_link = WireLink::new(&psk, 11, 1, true, epoch).unwrap();
    let mut hub_link = WireLink::new(&psk, 1, 11, true, epoch).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_agent = Arc::clone(&stop);
    let stats = Arc::new(NetStats::default());
    let stats_for_ctx = Arc::clone(&stats);

    let agent_thread = thread::spawn(move || {
        let cfg = ReactorConfig {
            hub_addr,
            overlay_ip: Ipv4Addr::new(10, 70, 0, 10),
            overlay_prefix: 24,
            listen_port: 2222,
            mtu: 1380,
            keepalive_secs: 15,
            debug: false,
        };
        let ctx = SessionContext {
            auth_key,
            shell: "/bin/sh".to_string(),
            overlay_ip: Ipv4Addr::new(10, 70, 0, 10),
            listen_port: 2222,
            service_name: "subtty".to_string(),
            start_time: Instant::now(),
            stats: stats_for_ctx,
            audit: AuditLogger::noop(),
            debug: false,
        };
        let _ = run_tunnel_reactor(cfg, agent_link, stop_agent, stats, move |stream| {
            let ctx_c = ctx.clone();
            thread::spawn(move || {
                handle_channel_session(stream, ctx_c);
            });
        });
    });

    // Wait for initial keepalive
    let mut agent_udp_addr = None;
    let mut buf = [0u8; MAX_WIRE + 64];
    let ka_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < ka_deadline {
        if let Ok((n, src)) = hub_udp.recv_from(&mut buf) {
            if hub_link.decode_ingress(&buf[..n]) == Some(IngressPacket::Keepalive) {
                agent_udp_addr = Some(src);
                break;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(agent_udp_addr.is_some());

    // Prepare 100 KB binary payload (spans 4 x 32KB chunks)
    let payload: Vec<u8> = (0..100_000usize).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
    let mut h = Blake2b::<U32>::new();
    h.update(&payload);
    let expected_hash: [u8; 32] = h.finalize().into();

    let remote_file = std::env::temp_dir().join(format!("subtty_e2e_file_{}.bin", std::process::id()));
    let _ = std::fs::remove_file(&remote_file);
    let remote_path_str = remote_file.to_string_lossy().into_owned();

    // Helper closure to drive one file transfer over Wire v1 + smoltcp
    let drive_file_op = |hub_link: &mut WireLink,
                         agent_udp_addr: &mut Option<std::net::SocketAddr>,
                         mode: SessionMode,
                         path: &str,
                         send_data: Option<&[u8]>,
                         local_port: u16|
     -> Result<Vec<u8>, String> {
        let mut dev = MemDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let start = Instant::now();
        let now = |s: Instant| SmolInstant::from_millis(s.elapsed().as_millis() as i64);
        let mut iface =
            Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now(start));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::new(10, 70, 0, 2)),
                    24,
                ))
                .unwrap();
        });
        let mut sockets = SocketSet::new(vec![]);
        let sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 65536]),
            TcpSocketBuffer::new(vec![0u8; 65536]),
        );
        let sh = sockets.add(sock);
        sockets
            .get_mut::<TcpSocket>(sh)
            .connect(
                iface.context(),
                (Ipv4Address::new(10, 70, 0, 10), 2222),
                local_port,
            )
            .unwrap();

        let mut rx_stream = Vec::new();
        let mut tx_queue = VecDeque::<u8>::new();
        let mut stage = 0u8;
        let mut downloaded = Vec::new();
        let mut udp_buf = [0u8; MAX_WIRE + 64];

        let mut result = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            loop {
                match hub_udp.recv_from(&mut udp_buf) {
                    Ok((n, src)) => {
                        if let Some(pkt) = hub_link.decode_ingress(&udp_buf[..n]) {
                            *agent_udp_addr = Some(src);
                            if let IngressPacket::Data(ip_pkt) = pkt {
                                dev.rx.push_back(ip_pkt);
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }

            iface.poll(now(start), &mut dev, &mut sockets);
            if let Some(dst) = *agent_udp_addr {
                while let Some(ip_pkt) = dev.tx.pop_front() {
                    let dg = hub_link.encode_data(&ip_pkt).unwrap();
                    let _ = hub_udp.send_to(&dg, dst);
                }
            }

            let s = sockets.get_mut::<TcpSocket>(sh);
            if s.can_recv() {
                let mut tmp = [0u8; 8192];
                if let Ok(n) = s.recv_slice(&mut tmp) {
                    rx_stream.extend_from_slice(&tmp[..n]);
                }
            }

            loop {
                if rx_stream.len() < 5 {
                    break;
                }
                let len = u32::from_be_bytes([rx_stream[1], rx_stream[2], rx_stream[3], rx_stream[4]])
                    as usize;
                if rx_stream.len() < 5 + len {
                    break;
                }
                let frame_bytes: Vec<u8> = rx_stream.drain(..5 + len).collect();
                let frame = read_frame(&mut Cursor::new(frame_bytes)).unwrap();
                match (stage, frame) {
                    (0, Frame::AuthChallenge(nonce)) => {
                        let proof = compute_auth_proof(&auth_key, &nonce);
                        let mut b = Vec::new();
                        write_frame(
                            &mut b,
                            &Frame::AuthResponse(AuthRequest {
                                proof,
                                mode,
                                cols: 80,
                                rows: 24,
                                command: path.to_string(),
                            }),
                        )
                        .unwrap();
                        tx_queue.extend(b);
                        stage = 1;
                    }
                    (1, Frame::AuthOk) => {
                        stage = 2;
                        if let Some(data) = send_data {
                            let mut b = Vec::new();
                            write_frame(&mut b, &Frame::FileMeta(data.len() as u64)).unwrap();
                            for chunk in data.chunks(FILE_CHUNK_SIZE) {
                                write_frame(&mut b, &Frame::Data(chunk.to_vec())).unwrap();
                            }
                            write_frame(&mut b, &Frame::FileDone(expected_hash)).unwrap();
                            tx_queue.extend(b);
                        }
                    }
                    (2, Frame::FileOk) => {
                        result = Some(Ok(()));
                        break;
                    }
                    (2, Frame::FileMeta(_)) => {}
                    (2, Frame::Data(chunk)) => {
                        downloaded.extend_from_slice(&chunk);
                    }
                    (2, Frame::FileDone(got_hash)) => {
                        assert_eq!(got_hash, expected_hash);
                        let mut b = Vec::new();
                        write_frame(&mut b, &Frame::FileOk).unwrap();
                        tx_queue.extend(b);
                        result = Some(Ok(()));
                        break;
                    }
                    (_, Frame::FileErr(msg)) => {
                        result = Some(Err(msg));
                        break;
                    }
                    _ => {}
                }
            }

            if !tx_queue.is_empty() && s.can_send() {
                let (a, _) = tx_queue.as_slices();
                if let Ok(n) = s.send_slice(a) {
                    tx_queue.drain(..n);
                }
            }

            // Commit the final FileOk and send FIN before releasing the listener.
            let finished = result.is_some() && tx_queue.is_empty();
            if finished { s.close(); }
            iface.poll(now(start), &mut dev, &mut sockets);
            if let Some(dst) = *agent_udp_addr {
                while let Some(ip_pkt) = dev.tx.pop_front() {
                    let dg = hub_link.encode_data(&ip_pkt).unwrap();
                    let _ = hub_udp.send_to(&dg, dst);
                }
            }
            if finished {
                return result.unwrap().map(|()| downloaded);
            }
            thread::sleep(Duration::from_millis(2));
        }
        Err("timeout".into())
    };

    // 1. PUT 100 KB binary file
    drive_file_op(
        &mut hub_link,
        &mut agent_udp_addr,
        SessionMode::FilePut,
        &remote_path_str,
        Some(&payload),
        41001,
    )
    .expect("file put should succeed");
    assert_eq!(std::fs::read(&remote_file).unwrap(), payload);

    // 2. GET 100 KB binary file back
    let got = drive_file_op(
        &mut hub_link,
        &mut agent_udp_addr,
        SessionMode::FileGet,
        &remote_path_str,
        None,
        41002,
    )
    .expect("file get should succeed");
    assert_eq!(got, payload);

    // 3. Failure path: GET missing file returns FileErr
    let missing = drive_file_op(
        &mut hub_link,
        &mut agent_udp_addr,
        SessionMode::FileGet,
        "/nonexistent/subtty_missing_file_xyz",
        None,
        41003,
    );
    assert!(!missing.unwrap_err().to_lowercase().contains("timeout"));

    let _ = std::fs::remove_file(&remote_file);
    stop.store(true, Ordering::Relaxed);
    let _ = agent_thread.join();
}

#[cfg(feature = "desktop")]
#[test]
fn e2e_wire_v1_screen_shot_windows_and_input() {
    use subtty::screen::{FrameMeta, ScreenRequest, ScreenResponse};
    // Use deterministic stub backend in automated E2E tests (avoids requiring OS Screen Recording permission).
    std::env::set_var("SUBTTY_SCREEN_STUB", "1");

    let psk = parse_psk_hex("9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c")
        .unwrap();
    let auth_key = derive_default_auth_key(&psk);
    let epoch = current_boot_epoch().unwrap();

    let hub_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    hub_udp.set_nonblocking(true).unwrap();
    let hub_addr = hub_udp.local_addr().unwrap();

    let agent_link = WireLink::new(&psk, 12, 1, true, epoch).unwrap();
    let mut hub_link = WireLink::new(&psk, 1, 12, true, epoch).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_agent = Arc::clone(&stop);
    let stats = Arc::new(NetStats::default());
    let stats_for_ctx = Arc::clone(&stats);

    let agent_thread = thread::spawn(move || {
        let cfg = ReactorConfig {
            hub_addr,
            overlay_ip: Ipv4Addr::new(10, 70, 0, 10),
            overlay_prefix: 24,
            listen_port: 2222,
            mtu: 1380,
            keepalive_secs: 15,
            debug: false,
        };
        let ctx = SessionContext {
            auth_key,
            shell: "/bin/sh".to_string(),
            overlay_ip: Ipv4Addr::new(10, 70, 0, 10),
            listen_port: 2222,
            service_name: "subtty".to_string(),
            start_time: Instant::now(),
            stats: stats_for_ctx,
            audit: AuditLogger::noop(),
            debug: false,
        };
        let _ = run_tunnel_reactor(cfg, agent_link, stop_agent, stats, move |stream| {
            let ctx_c = ctx.clone();
            thread::spawn(move || {
                handle_channel_session(stream, ctx_c);
            });
        });
    });

    // Wait for initial keepalive
    let mut agent_udp_addr = None;
    let mut buf = [0u8; MAX_WIRE + 64];
    let ka_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < ka_deadline {
        if let Ok((n, src)) = hub_udp.recv_from(&mut buf) {
            if hub_link.decode_ingress(&buf[..n]) == Some(IngressPacket::Keepalive) {
                agent_udp_addr = Some(src);
                break;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(agent_udp_addr.is_some());

    // Open one persistent SessionMode::Screen connection over Wire v1 + smoltcp
    let mut dev = MemDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let start = Instant::now();
    let now = |s: Instant| SmolInstant::from_millis(s.elapsed().as_millis() as i64);
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now(start));
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(10, 70, 0, 2)),
                24,
            ))
            .unwrap();
    });
    let mut sockets = SocketSet::new(vec![]);
    let sock = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 65536]),
        TcpSocketBuffer::new(vec![0u8; 65536]),
    );
    let sh = sockets.add(sock);
    sockets
        .get_mut::<TcpSocket>(sh)
        .connect(
            iface.context(),
            (Ipv4Address::new(10, 70, 0, 10), 2222),
            42001,
        )
        .unwrap();

    let mut rx_stream = Vec::new();
    let mut tx_queue = VecDeque::<u8>::new();
    let mut udp_buf = [0u8; MAX_WIRE + 64];

    let mut step_until_frame = |tx_q: &mut VecDeque<u8>| -> Frame {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            loop {
                match hub_udp.recv_from(&mut udp_buf) {
                    Ok((n, src)) => {
                        if let Some(pkt) = hub_link.decode_ingress(&udp_buf[..n]) {
                            agent_udp_addr = Some(src);
                            if let IngressPacket::Data(ip_pkt) = pkt {
                                dev.rx.push_back(ip_pkt);
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            iface.poll(now(start), &mut dev, &mut sockets);
            if let Some(dst) = agent_udp_addr {
                while let Some(ip_pkt) = dev.tx.pop_front() {
                    let dg = hub_link.encode_data(&ip_pkt).unwrap();
                    let _ = hub_udp.send_to(&dg, dst);
                }
            }
            let s = sockets.get_mut::<TcpSocket>(sh);
            if !tx_q.is_empty() && s.can_send() {
                let (a, _) = tx_q.as_slices();
                if let Ok(n) = s.send_slice(a) {
                    tx_q.drain(..n);
                }
            }
            if s.can_recv() {
                let mut tmp = [0u8; 8192];
                if let Ok(n) = s.recv_slice(&mut tmp) {
                    rx_stream.extend_from_slice(&tmp[..n]);
                }
            }
            if rx_stream.len() >= 5 {
                let len = u32::from_be_bytes([rx_stream[1], rx_stream[2], rx_stream[3], rx_stream[4]])
                    as usize;
                if rx_stream.len() >= 5 + len {
                    let fb: Vec<u8> = rx_stream.drain(..5 + len).collect();
                    return read_frame(&mut Cursor::new(fb)).unwrap();
                }
            }
            iface.poll(now(start), &mut dev, &mut sockets);
            if let Some(dst) = agent_udp_addr {
                while let Some(ip_pkt) = dev.tx.pop_front() {
                    let dg = hub_link.encode_data(&ip_pkt).unwrap();
                    let _ = hub_udp.send_to(&dg, dst);
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("timeout waiting for frame");
    };

    // 1. Handshake
    let nonce = match step_until_frame(&mut tx_queue) {
        Frame::AuthChallenge(n) => n,
        other => panic!("expected challenge, got {other:?}"),
    };
    let proof = compute_auth_proof(&auth_key, &nonce);
    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::AuthResponse(AuthRequest {
            proof,
            mode: SessionMode::Screen,
            cols: 80,
            rows: 24,
            command: String::new(),
        }),
    )
    .unwrap();
    tx_queue.extend(b);
    assert_eq!(step_until_frame(&mut tx_queue), Frame::AuthOk);

    // 2. Shot -> valid JPEG + hash
    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::ScreenReq(
            serde_json::to_string(&ScreenRequest::Shot {
                scale: 0.5,
                quality: 70,
                if_changed_hash: None,
                window: None,
                crop: None,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    tx_queue.extend(b);
    let hash = match step_until_frame(&mut tx_queue) {
        Frame::ScreenFrame {
            width,
            height,
            meta_json,
            jpeg,
            ..
        } => {
            assert_eq!((width, height), (160, 90));
            assert!(jpeg.len() > 100 && jpeg[0] == 0xff && jpeg[1] == 0xd8);
            let meta: FrameMeta = serde_json::from_str(&meta_json).unwrap();
            meta.hash
        }
        other => panic!("expected ScreenFrame, got {other:?}"),
    };

    // 3. Shot with same hash -> unchanged: true (0 JPEG bytes!)
    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::ScreenReq(
            serde_json::to_string(&ScreenRequest::Shot {
                scale: 0.5,
                quality: 70,
                if_changed_hash: Some(hash),
                window: None,
                crop: None,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    tx_queue.extend(b);
    match step_until_frame(&mut tx_queue) {
        Frame::ScreenResp(j) => {
            let r: ScreenResponse = serde_json::from_str(&j).unwrap();
            assert!(r.ok && r.unchanged == Some(true));
        }
        other => panic!("expected unchanged ScreenResp, got {other:?}"),
    }

    // 4. Cropped Shot (explicit crop + window=1 crop)
    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::ScreenReq(
            serde_json::to_string(&ScreenRequest::Shot {
                scale: 1.0,
                quality: 75,
                if_changed_hash: None,
                window: None,
                crop: Some([20, 10, 100, 60]),
            })
            .unwrap(),
        ),
    )
    .unwrap();
    tx_queue.extend(b);
    match step_until_frame(&mut tx_queue) {
        Frame::ScreenFrame {
            width,
            height,
            real_width,
            real_height,
            meta_json,
            jpeg,
        } => {
            assert_eq!((width, height), (100, 60));
            assert_eq!((real_width, real_height), (100, 60));
            assert!(jpeg.len() > 100 && jpeg[0] == 0xff && jpeg[1] == 0xd8);
            let meta: FrameMeta = serde_json::from_str(&meta_json).unwrap();
            assert_eq!((meta.origin_x, meta.origin_y), (20, 10));
        }
        other => panic!("expected cropped ScreenFrame, got {other:?}"),
    }

    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::ScreenReq(
            serde_json::to_string(&ScreenRequest::Shot {
                scale: 0.5,
                quality: 75,
                if_changed_hash: None,
                window: Some(1),
                crop: None,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    tx_queue.extend(b);
    match step_until_frame(&mut tx_queue) {
        Frame::ScreenFrame {
            width,
            height,
            real_width,
            real_height,
            ..
        } => {
            assert_eq!((real_width, real_height), (320, 180));
            assert_eq!((width, height), (160, 90));
        }
        other => panic!("expected window-cropped ScreenFrame, got {other:?}"),
    }

    // 5. Focus (valid hwnd=1 and invalid hwnd=999)
    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::ScreenReq(serde_json::to_string(&ScreenRequest::Focus { hwnd: 1 }).unwrap()),
    )
    .unwrap();
    tx_queue.extend(b);
    match step_until_frame(&mut tx_queue) {
        Frame::ScreenResp(j) => {
            let r: ScreenResponse = serde_json::from_str(&j).unwrap();
            assert!(r.ok, "focus(1) should succeed: {j}");
        }
        other => panic!("expected ScreenResp, got {other:?}"),
    }

    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::ScreenReq(serde_json::to_string(&ScreenRequest::Focus { hwnd: 999 }).unwrap()),
    )
    .unwrap();
    tx_queue.extend(b);
    match step_until_frame(&mut tx_queue) {
        Frame::ScreenResp(j) => {
            let r: ScreenResponse = serde_json::from_str(&j).unwrap();
            assert!(!r.ok, "focus(999) should fail cleanly: {j}");
        }
        other => panic!("expected error ScreenResp, got {other:?}"),
    }

    // 6. UiTree inspection (stub mode returns 5 deterministic elements)
    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::ScreenReq(
            serde_json::to_string(&ScreenRequest::UiTree {
                hwnd: Some(1),
                max_depth: 5,
                max_nodes: 100,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    tx_queue.extend(b);
    match step_until_frame(&mut tx_queue) {
        Frame::ScreenResp(j) => {
            let r: ScreenResponse = serde_json::from_str(&j).unwrap();
            assert!(r.ok, "ui_tree failed: {j}");
            let els = r.ui_elements.expect("ui_elements present");
            assert_eq!(els.len(), 5);
            assert!(els.iter().any(|e| e.name == "OK" && e.control_type == "Button"));
        }
        other => panic!("expected UiTree ScreenResp, got {other:?}"),
    }

    // 7. ClipSet + ClipGet round-trip in stub mode
    let clip_sample = "subtty-v0.4-clipboard-你好";
    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::ScreenReq(
            serde_json::to_string(&ScreenRequest::ClipSet {
                text: clip_sample.to_string(),
            })
            .unwrap(),
        ),
    )
    .unwrap();
    tx_queue.extend(b);
    match step_until_frame(&mut tx_queue) {
        Frame::ScreenResp(j) => {
            let r: ScreenResponse = serde_json::from_str(&j).unwrap();
            assert!(r.ok, "clip_set failed: {j}");
        }
        other => panic!("expected ClipSet ScreenResp, got {other:?}"),
    }

    let mut b = Vec::new();
    write_frame(
        &mut b,
        &Frame::ScreenReq(serde_json::to_string(&ScreenRequest::ClipGet).unwrap()),
    )
    .unwrap();
    tx_queue.extend(b);
    match step_until_frame(&mut tx_queue) {
        Frame::ScreenResp(j) => {
            let r: ScreenResponse = serde_json::from_str(&j).unwrap();
            assert!(r.ok, "clip_get failed: {j}");
            assert_eq!(r.clipboard.as_deref(), Some(clip_sample));
        }
        other => panic!("expected ClipGet ScreenResp, got {other:?}"),
    }

    // 8. Windows + Click + Type + Key
    for req in [
        ScreenRequest::Windows,
        ScreenRequest::Click {
            x: 80,
            y: 45,
            button: "left".into(),
            double: false,
            space_w: Some(160),
            space_h: Some(90),
        },
        ScreenRequest::Type {
            text: "你好 subtty".into(),
        },
        ScreenRequest::Key {
            combo: "ctrl+c".into(),
        },
    ] {
        let mut b = Vec::new();
        write_frame(
            &mut b,
            &Frame::ScreenReq(serde_json::to_string(&req).unwrap()),
        )
        .unwrap();
        tx_queue.extend(b);
        match step_until_frame(&mut tx_queue) {
            Frame::ScreenResp(j) => {
                let r: ScreenResponse = serde_json::from_str(&j).unwrap();
                assert!(r.ok, "request failed: {j}");
            }
            other => panic!("expected ScreenResp, got {other:?}"),
        }
    }

    // One subscription, then only delivery acknowledgements, including across
    // the two-record flow-control window.
    let mut b = Vec::new();
    let req = ScreenRequest::Stream(subtty::screen::streaming::StreamOptions {
        scale: 0.75, quality: 90, fps: 20, adaptive: true, tiles: true, dxgi: true, h264:true,
    });
    write_frame(&mut b, &Frame::ScreenReq(serde_json::to_string(&req).unwrap())).unwrap();
    tx_queue.extend(b);
    match step_until_frame(&mut tx_queue) {
        Frame::ScreenFrame { width, height, real_width, real_height, jpeg, meta_json } => {
            let meta: serde_json::Value = serde_json::from_str(&meta_json).unwrap();
            assert_eq!(meta["sequence"], 1);
            assert!(meta["tiles"].is_null());
            assert_eq!(meta["transport"]["window"], 2);
            assert_eq!(meta["transport"]["id"], 1);
            assert_eq!(meta["period_us"], 50_000);
            assert_eq!((width, height, real_width, real_height), (240, 135, 320, 180));
            assert!(jpeg.starts_with(&[0xff, 0xd8]));
        }
        other => panic!("expected initial stream frame, got {other:?}"),
    }
    for i in 0..3 {
        if i >= 1 {
            let mut ack = Vec::new();
            write_frame(&mut ack, &Frame::Pong).unwrap();
            tx_queue.extend(ack);
        }
        let Frame::ScreenResp(json) = step_until_frame(&mut tx_queue) else {
            panic!("static desktop must not resend the same JPEG");
        };
        assert_eq!(serde_json::from_str::<ScreenResponse>(&json).unwrap().unchanged, Some(true));
    }

    stop.store(true, Ordering::Relaxed);
    let _ = agent_thread.join();
}

/// Helper: spawn a Wire v1 + smoltcp agent on a mock loopback hub and return `(hub_udp, hub_link, agent_udp_addr, stop, join_handle, audit_path)`.
fn spawn_e2e_agent(
    psk_hex: &str,
    node_id: u16,
    audit_path: Option<std::path::PathBuf>,
) -> (
    UdpSocket,
    WireLink,
    std::net::SocketAddr,
    [u8; 32],
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let psk = parse_psk_hex(psk_hex).unwrap();
    let auth_key = derive_default_auth_key(&psk);
    let epoch = current_boot_epoch().unwrap();

    let hub_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    hub_udp.set_nonblocking(true).unwrap();
    let hub_addr = hub_udp.local_addr().unwrap();

    let agent_link = WireLink::new(&psk, node_id, 1, true, epoch).unwrap();
    let mut hub_link = WireLink::new(&psk, 1, node_id, true, epoch).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_agent = Arc::clone(&stop);
    let stats = Arc::new(NetStats::default());
    let stats_for_ctx = Arc::clone(&stats);

    let agent_thread = thread::spawn(move || {
        let cfg = ReactorConfig {
            hub_addr,
            overlay_ip: Ipv4Addr::new(10, 70, 0, 10),
            overlay_prefix: 24,
            listen_port: 2222,
            mtu: 1380,
            keepalive_secs: 15,
            debug: false,
        };
        let ctx = SessionContext {
            auth_key,
            shell: "/bin/sh".to_string(),
            overlay_ip: Ipv4Addr::new(10, 70, 0, 10),
            listen_port: 2222,
            service_name: "subtty".to_string(),
            start_time: Instant::now(),
            stats: stats_for_ctx,
            audit: AuditLogger::new(audit_path),
            debug: false,
        };
        let _ = run_tunnel_reactor(cfg, agent_link, stop_agent, stats, move |stream| {
            let ctx_c = ctx.clone();
            thread::spawn(move || {
                handle_channel_session(stream, ctx_c);
            });
        });
    });

    let mut agent_udp_addr = None;
    let mut buf = [0u8; MAX_WIRE + 64];
    let ka_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < ka_deadline {
        if let Ok((n, src)) = hub_udp.recv_from(&mut buf) {
            if hub_link.decode_ingress(&buf[..n]) == Some(IngressPacket::Keepalive) {
                agent_udp_addr = Some(src);
                break;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    let addr = agent_udp_addr.expect("agent should send initial keepalive");
    (hub_udp, hub_link, addr, auth_key, stop, agent_thread)
}

/// Interactive `smoltcp` client connection over Wire v1 that yields a simple `Read + Write`
/// frame helper (`send_frame` / `recv_frame`) for testing any `SessionMode`.
struct WireV1TestConn<'a> {
    hub_udp: &'a UdpSocket,
    hub_link: &'a mut WireLink,
    agent_udp_addr: std::net::SocketAddr,
    dev: MemDevice,
    start: Instant,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: smoltcp::iface::SocketHandle,
    rx_stream: Vec<u8>,
    tx_queue: VecDeque<u8>,
}

impl<'a> WireV1TestConn<'a> {
    fn connect_and_auth(
        hub_udp: &'a UdpSocket,
        hub_link: &'a mut WireLink,
        agent_udp_addr: std::net::SocketAddr,
        auth_key: [u8; 32],
        mode: SessionMode,
        command: &str,
        local_port: u16,
    ) -> Self {
        let mut dev = MemDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let start = Instant::now();
        let now = SmolInstant::from_millis(0);
        let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now);
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::new(10, 70, 0, 2)),
                    24,
                ))
                .unwrap();
        });
        let mut sockets = SocketSet::new(vec![]);
        let sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 65536]),
            TcpSocketBuffer::new(vec![0u8; 65536]),
        );
        let handle = sockets.add(sock);
        sockets
            .get_mut::<TcpSocket>(handle)
            .connect(
                iface.context(),
                (Ipv4Address::new(10, 70, 0, 10), 2222),
                local_port,
            )
            .unwrap();

        let mut conn = Self {
            hub_udp,
            hub_link,
            agent_udp_addr,
            dev,
            start,
            iface,
            sockets,
            handle,
            rx_stream: Vec::new(),
            tx_queue: VecDeque::new(),
        };

        let nonce = match conn.recv_frame() {
            Frame::AuthChallenge(n) => n,
            other => panic!("expected AuthChallenge, got {other:?}"),
        };
        let proof = compute_auth_proof(&auth_key, &nonce);
        conn.send_frame(&Frame::AuthResponse(AuthRequest {
            proof,
            mode,
            cols: 80,
            rows: 24,
            command: command.to_string(),
        }));
        let expected = if !cfg!(feature = "desktop") && matches!(mode, SessionMode::Screen) {
            Frame::AuthErr("desktop unavailable on headless agent".into())
        } else {
            Frame::AuthOk
        };
        assert_eq!(conn.recv_frame(), expected);
        conn
    }

    fn poll_once(&mut self) {
        let mut udp_buf = [0u8; MAX_WIRE + 64];
        loop {
            match self.hub_udp.recv_from(&mut udp_buf) {
                Ok((n, src)) => {
                    if let Some(pkt) = self.hub_link.decode_ingress(&udp_buf[..n]) {
                        self.agent_udp_addr = src;
                        if let IngressPacket::Data(ip_pkt) = pkt {
                            self.dev.rx.push_back(ip_pkt);
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        let now = SmolInstant::from_millis(self.start.elapsed().as_millis() as i64);
        self.iface
            .poll(now, &mut self.dev, &mut self.sockets);
        while let Some(ip_pkt) = self.dev.tx.pop_front() {
            let dg = self.hub_link.encode_data(&ip_pkt).unwrap();
            let _ = self.hub_udp.send_to(&dg, self.agent_udp_addr);
        }
        let s = self.sockets.get_mut::<TcpSocket>(self.handle);
        if !self.tx_queue.is_empty() && s.can_send() {
            let (a, _) = self.tx_queue.as_slices();
            if let Ok(n) = s.send_slice(a) {
                self.tx_queue.drain(..n);
            }
        }
        if s.can_recv() {
            let mut tmp = [0u8; 8192];
            if let Ok(n) = s.recv_slice(&mut tmp) {
                self.rx_stream.extend_from_slice(&tmp[..n]);
            }
        }
        let now2 = SmolInstant::from_millis(self.start.elapsed().as_millis() as i64);
        self.iface
            .poll(now2, &mut self.dev, &mut self.sockets);
        while let Some(ip_pkt) = self.dev.tx.pop_front() {
            let dg = self.hub_link.encode_data(&ip_pkt).unwrap();
            let _ = self.hub_udp.send_to(&dg, self.agent_udp_addr);
        }
    }

    fn send_frame(&mut self, frame: &Frame) {
        let mut buf = Vec::new();
        write_frame(&mut buf, frame).unwrap();
        self.tx_queue.extend(buf);
        self.poll_once();
    }

    fn recv_frame(&mut self) -> Frame {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            self.poll_once();
            if self.rx_stream.len() >= 5 {
                let len = u32::from_be_bytes([
                    self.rx_stream[1],
                    self.rx_stream[2],
                    self.rx_stream[3],
                    self.rx_stream[4],
                ]) as usize;
                if self.rx_stream.len() >= 5 + len {
                    let fb: Vec<u8> = self.rx_stream.drain(..5 + len).collect();
                    return read_frame(&mut Cursor::new(fb)).unwrap();
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("timeout waiting for frame over Wire v1");
    }

    fn flush_tx(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !self.tx_queue.is_empty() && Instant::now() < deadline {
            self.poll_once();
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn close(mut self) {
        self.flush_tx();
        self.sockets.get_mut::<TcpSocket>(self.handle).close();
        for _ in 0..5 {
            self.poll_once();
            thread::sleep(Duration::from_millis(2));
        }
    }
}

#[test]
fn e2e_wire_v1_exec_json_and_node_info_and_audit() {
    use subtty::audit::{AuditRecord, NodeInfo};
    use subtty::exec_pipe::ExecJsonOutput;

    let audit_path =
        std::env::temp_dir().join(format!("subtty_e2e_audit_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_path);

    let (hub_udp, mut hub_link, agent_addr, auth_key, stop, agent_thread) = spawn_e2e_agent(
        "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a",
        13,
        Some(audit_path.clone()),
    );

    // 1. ExecJson: clean stdout + stderr + exact exit code
    let mut conn = WireV1TestConn::connect_and_auth(
        &hub_udp,
        &mut hub_link,
        agent_addr,
        auth_key,
        SessionMode::ExecJson,
        "echo CLEAN_OUT; echo CLEAN_ERR >&2; exit 9",
        43001,
    );
    let resp = match conn.recv_frame() {
        Frame::ScreenResp(j) => serde_json::from_str::<ExecJsonOutput>(&j).unwrap(),
        other => panic!("expected ScreenResp for ExecJson, got {other:?}"),
    };
    assert!(!resp.ok);
    assert_eq!(resp.exit_code, 9);
    assert_eq!(resp.stdout.trim(), "CLEAN_OUT");
    assert_eq!(resp.stderr.trim(), "CLEAN_ERR");
    assert!(!resp.stdout.contains('\x1b'), "ExecJson stdout must have no ANSI escapes");
    conn.close();

    // 2. NodeInfo: live metadata & Wire v1 counters
    let mut conn2 = WireV1TestConn::connect_and_auth(
        &hub_udp,
        &mut hub_link,
        agent_addr,
        auth_key,
        SessionMode::NodeInfo,
        "",
        43002,
    );
    let info = match conn2.recv_frame() {
        Frame::ScreenResp(j) => serde_json::from_str::<NodeInfo>(&j).unwrap(),
        other => panic!("expected ScreenResp for NodeInfo, got {other:?}"),
    };
    assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(info.os, std::env::consts::OS);
    assert_eq!(info.arch, std::env::consts::ARCH);
    assert_eq!(info.overlay_ip, "10.70.0.10");
    assert_eq!(info.listen_port, 2222);
    assert!(info.tcp_accepted >= 2);
    assert!(info.udp_tx > 0 && info.udp_rx > 0);
    conn2.close();

    stop.store(true, Ordering::Relaxed);
    let _ = agent_thread.join();

    // 3. Verify JSONL audit log recorded both ops
    let raw = std::fs::read_to_string(&audit_path).expect("audit log should be written");
    let records: Vec<AuditRecord> = raw
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(records.iter().any(|r| r.op == "exec_json" && !r.ok));
    assert!(records.iter().any(|r| r.op == "node_info" && r.ok));
    let _ = std::fs::remove_file(&audit_path);
}

#[test]
fn e2e_wire_v1_dir_put_and_dir_get() {
    use subtty::archive::{pack_dir_to_writer, unpack_dir_from_reader};
    use subtty::protocol::FILE_CHUNK_SIZE;

    let (hub_udp, mut hub_link, agent_addr, auth_key, stop, agent_thread) = spawn_e2e_agent(
        "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b",
        14,
        None,
    );

    let pid = std::process::id();
    let src_dir = std::env::temp_dir().join(format!("subtty_e2e_dir_src_{pid}"));
    let remote_dir = std::env::temp_dir().join(format!("subtty_e2e_dir_remote_{pid}"));
    let dst_dir = std::env::temp_dir().join(format!("subtty_e2e_dir_dst_{pid}"));
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&remote_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);

    std::fs::create_dir_all(src_dir.join("nested/sub")).unwrap();
    std::fs::create_dir_all(src_dir.join("empty_folder")).unwrap();
    let bin_blob: Vec<u8> = (0..50_000usize).map(|i| ((i * 19 + 7) & 0xff) as u8).collect();
    std::fs::write(src_dir.join("hello.txt"), b"hello nested dir\n").unwrap();
    std::fs::write(src_dir.join("nested/sub/blob.bin"), &bin_blob).unwrap();

    // 1. DirPut over Wire v1
    let mut archive_bytes = Vec::new();
    let (file_count, total_bytes, hash) = pack_dir_to_writer(&src_dir, &mut archive_bytes).unwrap();
    assert_eq!(file_count, 2);
    assert!(total_bytes > 50_000);

    let mut conn = WireV1TestConn::connect_and_auth(
        &hub_udp,
        &mut hub_link,
        agent_addr,
        auth_key,
        SessionMode::DirPut,
        &remote_dir.to_string_lossy(),
        44001,
    );
    for chunk in archive_bytes.chunks(FILE_CHUNK_SIZE) {
        conn.send_frame(&Frame::Data(chunk.to_vec()));
    }
    conn.send_frame(&Frame::FileDone(hash));
    assert_eq!(conn.recv_frame(), Frame::FileOk);
    conn.close();

    assert_eq!(
        std::fs::read(remote_dir.join("hello.txt")).unwrap(),
        b"hello nested dir\n"
    );
    assert_eq!(
        std::fs::read(remote_dir.join("nested/sub/blob.bin")).unwrap(),
        bin_blob
    );
    assert!(remote_dir.join("empty_folder").is_dir());

    // 2. DirGet over Wire v1
    let mut conn2 = WireV1TestConn::connect_and_auth(
        &hub_udp,
        &mut hub_link,
        agent_addr,
        auth_key,
        SessionMode::DirGet,
        &remote_dir.to_string_lossy(),
        44002,
    );
    let mut recv_bytes = Vec::new();
    let remote_hash = loop {
        match conn2.recv_frame() {
            Frame::Data(chunk) => recv_bytes.extend_from_slice(&chunk),
            Frame::FileDone(h) => break h,
            other => panic!("unexpected frame during DirGet: {other:?}"),
        }
    };
    let (got_files, got_bytes, got_hash) =
        unpack_dir_from_reader(&dst_dir, &mut Cursor::new(recv_bytes)).unwrap();
    assert_eq!(got_files, 2);
    assert_eq!(got_bytes, total_bytes);
    assert_eq!(got_hash, remote_hash);
    assert_eq!(got_hash, hash);
    conn2.send_frame(&Frame::FileOk);
    conn2.close();

    assert_eq!(
        std::fs::read(dst_dir.join("nested/sub/blob.bin")).unwrap(),
        bin_blob
    );
    assert!(dst_dir.join("empty_folder").is_dir());

    // 3. Failure path: DirGet on nonexistent dir returns FileErr
    let mut conn3 = WireV1TestConn::connect_and_auth(
        &hub_udp,
        &mut hub_link,
        agent_addr,
        auth_key,
        SessionMode::DirGet,
        "/nonexistent/subtty_dir_xyz",
        44003,
    );
    match conn3.recv_frame() {
        Frame::FileErr(_) => {}
        other => panic!("expected FileErr for missing dir, got {other:?}"),
    }
    conn3.close();

    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&remote_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
    stop.store(true, Ordering::Relaxed);
    let _ = agent_thread.join();
}

#[test]
fn e2e_wire_v1_tcp_forward_echo() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // Local echo TCP server that the remote agent will dial via SessionMode::TcpForward
    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = echo_listener.accept() {
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if s.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    });

    let (hub_udp, mut hub_link, agent_addr, auth_key, stop, agent_thread) = spawn_e2e_agent(
        "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c",
        15,
        None,
    );

    // 1. Happy path: forward TCP payload through Wire v1 -> echo server -> back
    let mut conn = WireV1TestConn::connect_and_auth(
        &hub_udp,
        &mut hub_link,
        agent_addr,
        auth_key,
        SessionMode::TcpForward,
        &echo_addr.to_string(),
        45001,
    );
    assert_eq!(conn.recv_frame(), Frame::FileOk);

    let msg = b"PING_OVER_SUBNETRA_WIRE_V1_TCP_FORWARD";
    conn.send_frame(&Frame::Data(msg.to_vec()));
    conn.send_frame(&Frame::Exit(0));

    let mut echoed = Vec::new();
    loop {
        match conn.recv_frame() {
            Frame::Data(chunk) => echoed.extend_from_slice(&chunk),
            Frame::Exit(0) => break,
            other => panic!("unexpected frame in TcpForward: {other:?}"),
        }
    }
    assert_eq!(echoed, msg);
    conn.close();

    // 2. Failure path: forwarding to closed port returns Frame::FileErr
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let mut conn2 = WireV1TestConn::connect_and_auth(
        &hub_udp,
        &mut hub_link,
        agent_addr,
        auth_key,
        SessionMode::TcpForward,
        &closed_addr.to_string(),
        45002,
    );
    match conn2.recv_frame() {
        Frame::FileErr(reason) => {
            assert!(
                reason.contains("connect"),
                "expected connect error message, got: {reason}"
            );
        }
        other => panic!("expected FileErr for closed port, got {other:?}"),
    }
    conn2.close();

    let _ = echo_thread.join();
    stop.store(true, Ordering::Relaxed);
    let _ = agent_thread.join();
}

#[cfg(not(feature = "desktop"))]
#[test]
fn headless_declines_screen_and_remains_available() {
    let (udp, mut link, addr, key, stop, agent) = spawn_e2e_agent(&"ab".repeat(32), 19, None);
    WireV1TestConn::connect_and_auth(&udp, &mut link, addr, key, SessionMode::Screen, "", 43101).close();
    let mut conn = WireV1TestConn::connect_and_auth(&udp, &mut link, addr, key, SessionMode::NodeInfo, "", 43102);
    assert!(matches!(conn.recv_frame(), Frame::ScreenResp(_)));
    conn.close();
    stop.store(true, Ordering::Relaxed);
    agent.join().unwrap();
}
