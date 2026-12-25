//! Userspace IPv4 + TCP stack (`smoltcp`) bridged over Subnetra Wire v1 UDP.
//!
//! Zero kernel TUN drivers, zero administrator privileges required.
//! Incoming IPv4 packets arrive decrypted from the Subnetra hub, are fed into
//! `smoltcp`'s IP interface, and accepted TCP connections on `listen_port` are
//! handed off as bidirectional `ChannelStream`s to session worker threads.

use crate::wire::{IngressPacket, WireLink, MAX_WIRE};
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAX_CONCURRENT_SESSIONS: usize = 8;
const TCP_RX_BUF: usize = 65536;
const TCP_TX_BUF: usize = 65536;

/// Live counters for debug logging and status reporting.
#[derive(Debug, Default)]
pub struct NetStats {
    pub udp_tx: AtomicU64,
    pub udp_rx: AtomicU64,
    pub udp_drop: AtomicU64,
    pub keepalive_tx: AtomicU64,
    pub tcp_accepted: AtomicU64,
    pub active_sessions: AtomicU64,
}

/// A `Read + Write` stream backed by channels to the `smoltcp` reactor loop.
pub struct ChannelStream {
    rx: Receiver<Vec<u8>>,
    tx: Sender<Vec<u8>>,
    pending: Vec<u8>,
    pos: usize,
    peer_addr: String,
}

impl ChannelStream {
    pub fn peer_addr(&self) -> &str {
        &self.peer_addr
    }

    pub fn try_clone_writer(&self) -> ChannelWriter {
        ChannelWriter {
            tx: self.tx.clone(),
        }
    }
}

pub struct ChannelWriter {
    tx: Sender<Vec<u8>>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.tx
            .send(buf.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tcp session closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for ChannelStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.pending.len() {
            let n = (self.pending.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.pending[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos >= self.pending.len() {
                self.pending.clear();
                self.pos = 0;
            }
            return Ok(n);
        }

        match self.rx.recv() {
            Ok(chunk) => {
                if chunk.is_empty() {
                    return Ok(0);
                }
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.pending = chunk;
                    self.pos = n;
                }
                Ok(n)
            }
            Err(_) => Ok(0),
        }
    }
}

impl Write for ChannelStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.tx
            .send(buf.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tcp session closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Virtual IP device bridging `smoltcp` <-> Subnetra Wire v1 UDP tunnel.
struct TunnelDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl TunnelDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct TunnelRxToken(Vec<u8>);

impl RxToken for TunnelRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TunnelTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for TunnelTxToken<'a> {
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

impl Device for TunnelDevice {
    type RxToken<'a> = TunnelRxToken where Self: 'a;
    type TxToken<'a> = TunnelTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((TunnelRxToken(pkt), TunnelTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunnelTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct SessionSlot {
    handle: SocketHandle,
    attached: bool,
    to_worker: Option<Sender<Vec<u8>>>,
    from_worker: Option<Receiver<Vec<u8>>>,
    tx_pending: VecDeque<u8>,
}

pub struct ReactorConfig {
    pub hub_addr: SocketAddr,
    pub overlay_ip: Ipv4Addr,
    pub overlay_prefix: u8,
    pub listen_port: u16,
    pub mtu: usize,
    pub keepalive_secs: u64,
    pub debug: bool,
}

/// Compute next keepalive interval. When `obfuscate` is true, de-periodize into
/// `[keepalive / 2, keepalive]` per Subnetra `docs/PROTOCOL.md` §3.4.
fn next_keepalive_interval(base_secs: u64, obfuscate: bool) -> Duration {
    let base_ms = base_secs.max(2) * 1000;
    if !obfuscate {
        return Duration::from_millis(base_ms);
    }
    let half = base_ms / 2;
    let mut rnd = [0u8; 8];
    let _ = getrandom::getrandom(&mut rnd);
    let r = u64::from_le_bytes(rnd) % (half.max(1));
    Duration::from_millis(half + r)
}

/// Run the Subnetra Wire v1 + `smoltcp` userspace TCP reactor loop.
/// Each accepted TCP connection is sent to `on_accept(stream)`.
pub fn run_tunnel_reactor<F>(
    cfg: ReactorConfig,
    mut link: WireLink,
    stop: Arc<AtomicBool>,
    stats: Arc<NetStats>,
    mut on_accept: F,
) -> io::Result<()>
where
    F: FnMut(ChannelStream),
{
    let udp = UdpSocket::bind("0.0.0.0:0")?;
    udp.set_nonblocking(true)?;

    let mut device = TunnelDevice::new(cfg.mtu);
    let start = Instant::now();
    let now_smol = |s: Instant| SmolInstant::from_millis(s.elapsed().as_millis() as i64);

    let iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    let mut iface = Interface::new(iface_cfg, &mut device, now_smol(start));

    let octets = cfg.overlay_ip.octets();
    let smol_ip = Ipv4Address::new(octets[0], octets[1], octets[2], octets[3]);
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(IpAddress::Ipv4(smol_ip), cfg.overlay_prefix))
            .expect("single ipv4 addr fits");
    });

    // Route all other overlay IPv4 traffic back out through the Subnetra hub.
    // Gateway IP on Medium::Ip is symbolic (no ARP on L3 point-to-point tunnel).
    let gw = if octets[3] == 1 {
        Ipv4Address::new(octets[0], octets[1], octets[2], 2)
    } else {
        Ipv4Address::new(octets[0], octets[1], octets[2], 1)
    };
    let _ = iface.routes_mut().add_default_ipv4_route(gw);

    let mut sockets = SocketSet::new(vec![]);
    let mut slots = Vec::with_capacity(MAX_CONCURRENT_SESSIONS);
    for _ in 0..MAX_CONCURRENT_SESSIONS {
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; TCP_RX_BUF]),
            TcpSocketBuffer::new(vec![0u8; TCP_TX_BUF]),
        );
        sock.listen(cfg.listen_port)
            .map_err(|e| io::Error::other(format!("smoltcp listen: {e:?}")))?;
        let handle = sockets.add(sock);
        slots.push(SessionSlot {
            handle,
            attached: false,
            to_worker: None,
            from_worker: None,
            tx_pending: VecDeque::new(),
        });
    }

    // Send an immediate initial keepalive so the hub learns our NAT endpoint right away.
    if let Ok(ka) = link.encode_keepalive() {
        if udp.send_to(&ka, cfg.hub_addr).is_ok() {
            stats.keepalive_tx.fetch_add(1, Ordering::Relaxed);
            stats.udp_tx.fetch_add(1, Ordering::Relaxed);
            if cfg.debug {
                eprintln!(
                    "[DEBUG] initial keepalive sent -> {} ({} bytes, obfuscate={})",
                    cfg.hub_addr,
                    ka.len(),
                    link.obfuscate
                );
            }
        }
    }

    let mut last_tx = Instant::now();
    let mut ka_interval = next_keepalive_interval(cfg.keepalive_secs, link.obfuscate);
    let mut udp_buf = [0u8; MAX_WIRE + 64];

    while !stop.load(Ordering::Relaxed) {
        let mut did_work = false;

        // 1. Drain incoming UDP datagrams from hub
        loop {
            match udp.recv_from(&mut udp_buf) {
                Ok((n, src)) => {
                    did_work = true;
                    match link.decode_ingress(&udp_buf[..n]) {
                        Some(IngressPacket::Data(ip_pkt)) => {
                            stats.udp_rx.fetch_add(1, Ordering::Relaxed);
                            device.rx_queue.push_back(ip_pkt);
                        }
                        Some(IngressPacket::Keepalive) => {
                            stats.udp_rx.fetch_add(1, Ordering::Relaxed);
                            if cfg.debug {
                                eprintln!("[DEBUG] received keepalive from {src}");
                            }
                        }
                        None => {
                            stats.udp_drop.fetch_add(1, Ordering::Relaxed);
                            if cfg.debug {
                                eprintln!("[DEBUG] dropped invalid/unauthenticated UDP datagram ({n}B from {src})");
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    if cfg.debug {
                        eprintln!("[WARN] udp recv error: {e}");
                    }
                    break;
                }
            }
        }

        // 2. Poll smoltcp interface
        let ts = now_smol(start);
        if iface.poll(ts, &mut device, &mut sockets) == PollResult::SocketStateChanged {
            did_work = true;
        }

        // 3. Service TCP sockets <-> worker channels
        for slot in &mut slots {
            let sock = sockets.get_mut::<TcpSocket>(slot.handle);

            // Detect newly established connection
            if !slot.attached && sock.is_active() && sock.state() == TcpState::Established {
                let peer = sock
                    .remote_endpoint()
                    .map(|ep| format!("{}:{}", ep.addr, ep.port))
                    .unwrap_or_else(|| "unknown".to_string());
                let (to_worker_tx, to_worker_rx) = mpsc::channel();
                let (from_worker_tx, from_worker_rx) = mpsc::channel();
                slot.attached = true;
                slot.to_worker = Some(to_worker_tx);
                slot.from_worker = Some(from_worker_rx);
                slot.tx_pending.clear();
                stats.tcp_accepted.fetch_add(1, Ordering::Relaxed);
                stats.active_sessions.fetch_add(1, Ordering::Relaxed);

                if cfg.debug {
                    eprintln!("[INFO] TCP session accepted from {peer}");
                }

                let stream = ChannelStream {
                    rx: to_worker_rx,
                    tx: from_worker_tx,
                    pending: Vec::new(),
                    pos: 0,
                    peer_addr: peer,
                };
                on_accept(stream);
                did_work = true;
            }

            if slot.attached {
                // Socket RX -> Worker
                if sock.can_recv() {
                    let mut tmp = [0u8; 8192];
                    if let Ok(n) = sock.recv_slice(&mut tmp) {
                        if n > 0 {
                            did_work = true;
                            if let Some(ref tx) = slot.to_worker {
                                if tx.send(tmp[..n].to_vec()).is_err() {
                                    sock.close();
                                }
                            }
                        }
                    }
                }

                // Worker -> Socket TX
                let mut worker_closed = false;
                if let Some(ref rx) = slot.from_worker {
                    loop {
                        match rx.try_recv() {
                            Ok(chunk) => {
                                slot.tx_pending.extend(chunk);
                                did_work = true;
                            }
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                worker_closed = true;
                                break;
                            }
                        }
                    }
                }

                if !slot.tx_pending.is_empty() && sock.can_send() {
                    let (a, _) = slot.tx_pending.as_slices();
                    if !a.is_empty() {
                        if let Ok(sent) = sock.send_slice(a) {
                            if sent > 0 {
                                slot.tx_pending.drain(..sent);
                                did_work = true;
                            }
                        }
                    }
                }

                if worker_closed && slot.tx_pending.is_empty() && sock.is_open() {
                    sock.close();
                }

                // Cleanup closed socket & re-listen
                if !sock.is_active() || sock.state() == TcpState::Closed {
                    slot.attached = false;
                    slot.to_worker = None;
                    slot.from_worker = None;
                    slot.tx_pending.clear();
                    stats.active_sessions.fetch_sub(1, Ordering::Relaxed);
                    if cfg.debug {
                        eprintln!("[INFO] TCP session closed; slot re-listening on :{}", cfg.listen_port);
                    }
                    let _ = sock.listen(cfg.listen_port);
                    did_work = true;
                }
            } else if sock.state() == TcpState::Closed {
                let _ = sock.listen(cfg.listen_port);
            }
        }

        // Poll once more after socket writes so smoltcp emits segments promptly
        let ts = now_smol(start);
        if iface.poll(ts, &mut device, &mut sockets) == PollResult::SocketStateChanged {
            did_work = true;
        }

        // 4. Encrypt & flush outgoing IPv4 packets over Subnetra UDP
        while let Some(ip_pkt) = device.tx_queue.pop_front() {
            did_work = true;
            match link.encode_data(&ip_pkt) {
                Ok(dg) => {
                    if udp.send_to(&dg, cfg.hub_addr).is_ok() {
                        stats.udp_tx.fetch_add(1, Ordering::Relaxed);
                        last_tx = Instant::now();
                    }
                }
                Err(e) => {
                    if cfg.debug {
                        eprintln!("[WARN] encode_data failed: {e}");
                    }
                }
            }
        }

        // 5. NAT keepalive timer
        if last_tx.elapsed() >= ka_interval {
            if let Ok(ka) = link.encode_keepalive() {
                if udp.send_to(&ka, cfg.hub_addr).is_ok() {
                    stats.keepalive_tx.fetch_add(1, Ordering::Relaxed);
                    stats.udp_tx.fetch_add(1, Ordering::Relaxed);
                    if cfg.debug {
                        eprintln!(
                            "[DEBUG] keepalive sent -> {} (tx={}, rx={}, drop={}, active={})",
                            cfg.hub_addr,
                            stats.udp_tx.load(Ordering::Relaxed),
                            stats.udp_rx.load(Ordering::Relaxed),
                            stats.udp_drop.load(Ordering::Relaxed),
                            stats.active_sessions.load(Ordering::Relaxed),
                        );
                    }
                }
            }
            last_tx = Instant::now();
            ka_interval = next_keepalive_interval(cfg.keepalive_secs, link.obfuscate);
        }

        if !did_work {
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    if cfg.debug {
        eprintln!("[INFO] tunnel reactor shutting down cleanly");
    }
    Ok(())
}
