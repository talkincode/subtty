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
use subtty::netstack::{run_tunnel_reactor, NetStats, ReactorConfig};
use subtty::protocol::{
    compute_auth_proof, read_frame, write_frame, AuthRequest, Frame, SessionMode,
};
use subtty::session::handle_channel_session;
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
                    return (auth_result, collected_out, None);
                }
                (2, Frame::Data(data)) => {
                    collected_out.extend_from_slice(&data);
                }
                (2, Frame::Exit(code)) => {
                    exit_code = Some(code);
                    s.close();
                    return (auth_result, collected_out, exit_code);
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
        let _ = run_tunnel_reactor(cfg, agent_link, stop_agent, stats, move |stream| {
            thread::spawn(move || {
                handle_channel_session(stream, auth_key, "/bin/sh".to_string(), false);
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
        let _ = run_tunnel_reactor(cfg, agent_link, stop_agent, stats, move |stream| {
            thread::spawn(move || {
                handle_channel_session(stream, auth_key, "/bin/sh".to_string(), false);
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
                        s.close();
                        return Ok(downloaded);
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
                        s.close();
                        return Ok(downloaded);
                    }
                    (_, Frame::FileErr(msg)) => {
                        s.close();
                        return Err(msg);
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
    assert!(missing.is_err(), "missing file must return FileErr");

    let _ = std::fs::remove_file(&remote_file);
    stop.store(true, Ordering::Relaxed);
    let _ = agent_thread.join();
}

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
        let _ = run_tunnel_reactor(cfg, agent_link, stop_agent, stats, move |stream| {
            thread::spawn(move || {
                handle_channel_session(stream, auth_key, "/bin/sh".to_string(), false);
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

    // 4. Windows + Click + Type + Key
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

    stop.store(true, Ordering::Relaxed);
    let _ = agent_thread.join();
}
