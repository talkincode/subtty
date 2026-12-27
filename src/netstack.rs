//! Userspace IPv4 + TCP stack (`smoltcp`) bridged over Subnetra Wire v1 UDP.
//!
//! Zero kernel TUN drivers, zero administrator privileges required.
//! Incoming IPv4 packets arrive decrypted from the Subnetra hub, are fed into
//! `smoltcp`'s IP interface, and accepted TCP connections on `listen_port` are
//! handed off as bidirectional `ChannelStream`s to session worker threads.

use crate::wire::{IngressKind, WireLink, MAX_PLAINTEXT, MAX_WIRE};
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    CongestionControl, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

// Desktop stays the default even when Cargo unifies optional features.
#[cfg(not(feature = "desktop"))]
#[path = "lite_network.rs"]
mod lite_network;
const HEADLESS: bool = !cfg!(feature = "desktop");
pub const MAX_CONCURRENT_SESSIONS: usize = if HEADLESS { 2 } else { 8 };
const TCP_RX_BUF: usize = if HEADLESS { 16 * 1024 } else { 256 * 1024 };
const TCP_TX_BUF: usize = if HEADLESS { 32 * 1024 } else { 512 * 1024 };
const UDP_SOCK_BUF: usize = if HEADLESS { 128 * 1024 } else { 4 * 1024 * 1024 };
const UDP_SOCK_BUF_CANDIDATES: [i32; 4] = [
    UDP_SOCK_BUF as i32,
    (UDP_SOCK_BUF / 2) as i32,
    (UDP_SOCK_BUF / 4) as i32,
    (UDP_SOCK_BUF / 8) as i32,
];
const PACKET_POOL_LIMIT: usize = if HEADLESS { 16 } else { 64 };

#[cfg(feature = "desktop")]
use std::sync::mpsc::Sender as WorkerSender;
#[cfg(feature = "desktop")]
fn worker_queue<T>(_: bool) -> (WorkerSender<T>, Receiver<T>) { mpsc::channel() }
#[cfg(not(feature = "desktop"))]
use std::sync::mpsc::SyncSender as WorkerSender;
#[cfg(not(feature = "desktop"))]
fn worker_queue<T>(small: bool) -> (WorkerSender<T>, Receiver<T>) {
    mpsc::sync_channel(if small { 1 } else { 4 })
}

/// Congestion control for every session socket. Without it `smoltcp` blasts the
/// whole send window as one UDP burst, overflowing WAN/NAT/Hub queues and
/// causing repeated RTO stalls on the egress (Windows -> client) direction.
const TCP_KEEPALIVE_SECS: u64 = 15;
const TCP_TIMEOUT_SECS: u64 = 60;
/// Egress pacing: token bucket (packets/second, burst packets) applied to every
/// outgoing IPv4 packet before it is encrypted and sent as UDP.
const TX_PACE_PPS: u64 = 4000;
/// Environment override for the egress pacing rate in packets/second (`0` disables pacing).
const TX_PACE_ENV: &str = "SUBTTY_TX_PPS";

fn tx_pace_pps() -> u64 {
    match std::env::var(TX_PACE_ENV).ok().and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(0) => 1_000_000,
        Some(n) => n.min(1_000_000),
        None => TX_PACE_PPS,
    }
}
const TX_PACE_BURST: u64 = 8;
/// Max packets buffered between `smoltcp` and the pacer; beyond this `smoltcp`
/// keeps data in the socket instead of queueing it.
const TX_QUEUE_CAP: usize = if HEADLESS { 16 } else { 64 };
const TCP_CONGESTION: CongestionControl = CongestionControl::Reno;

/// (Re-)arm a session socket for the next connection. `smoltcp` keeps the
/// congestion controller state (cwnd/ssthresh) across `reset()`, so it is
/// replaced with a fresh instance before every `listen()`.
fn arm_listener(sock: &mut TcpSocket<'_>, port: u16) -> Result<(), smoltcp::socket::tcp::ListenError> {
    if !sock.is_open() {
        sock.set_congestion_control(TCP_CONGESTION);
        sock.set_nagle_enabled(!HEADLESS);
        sock.set_ack_delay((!HEADLESS).then(|| SmolDuration::from_millis(10)));
        // Reap sessions whose peer vanished (otherwise `active_sessions` lingers).
        sock.set_keep_alive(Some(SmolDuration::from_secs(TCP_KEEPALIVE_SECS)));
        sock.set_timeout(Some(SmolDuration::from_secs(TCP_TIMEOUT_SECS)));
    }
    sock.listen(port)
}

/// Best-effort tuning of `SO_RCVBUF` and `SO_SNDBUF` toward the profile limit so high-BDP
/// bursts do not drop UDP packets inside the OS socket queue.
/// Returns the kernel-reported `(SO_RCVBUF, SO_SNDBUF)` sizes in bytes when readable.
pub fn tune_udp_socket(udp: &UdpSocket) -> (Option<usize>, Option<usize>) {
    tune_udp_limit(udp, UDP_SOCK_BUF_CANDIDATES)
}

fn tune_udp_limit(udp: &UdpSocket, candidates: [i32; 4]) -> (Option<usize>, Option<usize>) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;

        let fd = udp.as_raw_fd();
        let tune_one = |opt: libc::c_int| -> Option<usize> {
            for &size in &candidates {
                let val: libc::c_int = size;
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        opt,
                        (&val as *const libc::c_int).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                if rc == 0 {
                    break;
                }
            }
            let mut actual: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&mut actual as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut len,
                )
            };
            if rc == 0 && actual > 0 {
                Some(actual as usize)
            } else {
                None
            }
        };
        (tune_one(libc::SO_RCVBUF), tune_one(libc::SO_SNDBUF))
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            getsockopt, setsockopt, SOCKET, SOL_SOCKET, SO_RCVBUF, SO_SNDBUF,
        };

        let sock = udp.as_raw_socket() as SOCKET;
        let tune_one = |opt: i32| -> Option<usize> {
            for &size in &candidates {
                let val: i32 = size;
                let rc = unsafe {
                    setsockopt(
                        sock,
                        SOL_SOCKET,
                        opt,
                        (&val as *const i32).cast::<u8>(),
                        std::mem::size_of::<i32>() as i32,
                    )
                };
                if rc == 0 {
                    break;
                }
            }
            let mut actual: i32 = 0;
            let mut len = std::mem::size_of::<i32>() as i32;
            let rc = unsafe {
                getsockopt(
                    sock,
                    SOL_SOCKET,
                    opt,
                    (&mut actual as *mut i32).cast::<u8>(),
                    &mut len,
                )
            };
            if rc == 0 && actual > 0 {
                Some(actual as usize)
            } else {
                None
            }
        };
        (tune_one(SO_RCVBUF), tune_one(SO_SNDBUF))
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = udp;
        (None, None)
    }
}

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

#[cfg(target_os="linux")]
#[path = "reactor_wake.rs"]
mod reactor_wake;
#[cfg(target_os="linux")]
use reactor_wake::ReactorWake;

#[cfg(target_os="linux")]
#[path="input_queue.rs"]
mod input_queue;

type Received = (Vec<u8>, Instant);
type Outbound = (Vec<u8>, Option<Sender<Instant>>);

/// A `Read + Write` stream backed by channels to the `smoltcp` reactor loop.
pub struct ChannelStream {
    #[cfg(not(feature = "desktop"))]
    pub(crate) mode: Arc<std::sync::atomic::AtomicU8>,
    #[cfg(target_os="linux")]
    #[cfg(feature = "desktop")]
    input: Arc<AtomicBool>,
    #[cfg(target_os="linux")]
    #[cfg(feature = "desktop")]
    feedback: Arc<AtomicBool>,
    #[cfg(feature = "desktop")]
    interactive: Arc<AtomicBool>,
    rx: Receiver<Received>,
    received_at: Instant,
    #[cfg(target_os="linux")]
    wake: ReactorWake,
    tx: WorkerSender<Outbound>,
    pending: Vec<u8>,
    pos: usize,
    peer_addr: String,
}

impl ChannelStream {
    #[cfg(target_os="linux")]
    #[cfg(feature = "desktop")]
    pub(crate) fn feedback_lane(&self, enabled: bool) {
        self.feedback.store(enabled, Ordering::Release);
    }
    #[cfg(target_os="linux")]
    #[cfg(feature = "desktop")]
    pub(crate) fn input_lane(&self,enabled:bool){
        self.input.store(enabled,Ordering::Release);
    }
    #[cfg(target_os="linux")]
    #[cfg(feature = "desktop")]
    pub(crate) fn received_at(&self)->Instant{self.received_at}

    #[cfg(feature = "desktop")]
    pub(crate) fn set_interactive(&self, enabled: bool) {
        self.interactive.store(enabled, Ordering::Relaxed);
    }

    // A streaming viewer returns one empty Pong per record. Bound the wait even
    // if a viewer stops reading without closing the TCP connection.
    #[cfg(feature = "desktop")]
    pub(crate) fn queue_screen(&self, bytes: Vec<u8>) -> io::Result<Receiver<Instant>> {
        let (tx, rx) = mpsc::channel();
        self.tx.send((bytes, Some(tx))).map_err(|_| io::ErrorKind::BrokenPipe)?;
        #[cfg(target_os="linux")]
        self.wake.notify();
        Ok(rx)
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn screen_ack(&mut self, block: bool) -> io::Result<Option<Instant>> {
        if !block && self.pos == self.pending.len() {
            match self.rx.try_recv() {
                Ok((bytes, at)) => {
                    self.pending = bytes;
                    self.received_at = at;
                    self.pos = 0;
                }
                Err(TryRecvError::Empty) => return Ok(None),
                Err(TryRecvError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        for expected in [crate::protocol::MSG_PONG, 0, 0, 0, 0] {
            if self.pos == self.pending.len() {
                (self.pending, self.received_at) = self.rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "screen viewer stopped"))?;
                self.pos = 0;
            }
            if self.pending.get(self.pos) != Some(&expected) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "expected screen ack"));
            }
            self.pos += 1;
        }
        Ok(Some(self.received_at))
    }

    pub fn peer_addr(&self) -> &str {
        &self.peer_addr
    }

    pub fn try_clone_writer(&self) -> ChannelWriter {
        ChannelWriter {
            #[cfg(target_os="linux")]
            wake: self.wake.clone(),
            tx: self.tx.clone(),
        }
    }
}

pub struct ChannelWriter {
    #[cfg(target_os="linux")]
    wake: ReactorWake,
    tx: WorkerSender<Outbound>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let buf = if HEADLESS { &buf[..buf.len().min(8192)] } else { buf };
        self.tx
            .send((buf.to_vec(), None))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tcp session closed"))?;
        #[cfg(target_os="linux")]
        self.wake.notify();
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
            Ok((chunk, at)) => {
                #[cfg(all(target_os = "linux", not(feature = "desktop")))]
                self.wake.notify();
                self.received_at = at;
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
        let buf = if HEADLESS { &buf[..buf.len().min(8192)] } else { buf };
        self.tx
            .send((buf.to_vec(), None))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tcp session closed"))?;
        #[cfg(target_os="linux")]
        self.wake.notify();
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
    rx_pool: Vec<Vec<u8>>,
    tx_pool: Vec<Vec<u8>>,
}

impl TunnelDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            rx_pool: Vec::with_capacity(PACKET_POOL_LIMIT),
            tx_pool: Vec::with_capacity(PACKET_POOL_LIMIT),
        }
    }

    fn take_rx_buf(&mut self) -> Vec<u8> {
        self.rx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(MAX_PLAINTEXT))
    }

    fn return_rx_buf(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        if self.rx_pool.len() < PACKET_POOL_LIMIT {
            self.rx_pool.push(buf);
        }
    }

    fn return_tx_buf(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        if self.tx_pool.len() < PACKET_POOL_LIMIT {
            self.tx_pool.push(buf);
        }
    }
}

struct TunnelRxToken<'a> {
    pkt: Vec<u8>,
    pool: &'a mut Vec<Vec<u8>>,
}

impl<'a> RxToken for TunnelRxToken<'a> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(&self.pkt);
        self.pkt.clear();
        if self.pool.len() < PACKET_POOL_LIMIT {
            self.pool.push(self.pkt);
        }
        res
    }
}

struct TunnelTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    pool: &'a mut Vec<Vec<u8>>,
}

impl<'a> TxToken for TunnelTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self.pool.pop().unwrap_or_else(|| Vec::with_capacity(len));
        buf.clear();
        buf.resize(len, 0);
        let res = f(&mut buf);
        self.queue.push_back(buf);
        res
    }
}

impl Device for TunnelDevice {
    type RxToken<'a> = TunnelRxToken<'a> where Self: 'a;
    type TxToken<'a> = TunnelTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            TunnelRxToken {
                pkt,
                pool: &mut self.rx_pool,
            },
            TunnelTxToken {
                queue: &mut self.tx_queue,
                pool: &mut self.tx_pool,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= TX_QUEUE_CAP {
            return None;
        }
        Some(TunnelTxToken {
            queue: &mut self.tx_queue,
            pool: &mut self.tx_pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct SessionSlot {
    #[cfg(not(feature = "desktop"))]
    watch: lite_network::Watch,
    #[cfg(target_os="linux")]
    input: Arc<AtomicBool>,
    #[cfg(target_os="linux")]
    feedback: Arc<AtomicBool>,
    interactive: Arc<AtomicBool>,
    handle: SocketHandle,
    attached: bool,
    to_worker: Option<WorkerSender<Received>>,
    from_worker: Option<Receiver<Outbound>>,
    tx_pending: VecDeque<u8>,
    tx_marks: VecDeque<(usize, Sender<Instant>)>,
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
    let tiny = HEADLESS && std::env::var_os("SUBTTY_TINY").is_some();
    let limits = if tiny { [32768, 16384, 8192, 4096] } else { UDP_SOCK_BUF_CANDIDATES };
    let (rcvbuf, sndbuf) = tune_udp_limit(&udp, limits);
    if cfg.debug {
        eprintln!(
            "[DEBUG] UDP socket buffers tuned: SO_RCVBUF={:?} SO_SNDBUF={:?} (target={UDP_SOCK_BUF})",
            rcvbuf, sndbuf
        );
    }

    #[cfg(not(feature = "desktop"))]
    let mut pressure = lite_network::Pressure::default();
    #[cfg(not(feature = "desktop"))]
    let floor = std::env::var("SUBTTY_PRESSURE_KIB").ok()
        .and_then(|v| v.parse::<usize>().ok()).filter(|v| (256..=1048576).contains(v))
        .unwrap_or(if tiny { 1024 } else { 2048 });
    #[cfg(not(feature = "desktop"))]
    let mut pacing = lite_network::Pacer::default();
    #[cfg(not(feature = "desktop"))]
    let dynamic = std::env::var_os(TX_PACE_ENV).is_none();
    let adaptive_buffers = HEADLESS && !tiny && std::env::var_os("SUBTTY_FIXED_BUFFERS").is_none();
    #[cfg(not(feature = "desktop"))]
    let mut burst = lite_network::Burst::default();
    #[cfg(not(feature = "desktop"))]
    let mut retry = lite_network::Retry::default();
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
    let count = if tiny { 1 } else { MAX_CONCURRENT_SESSIONS };
    for _ in 0..count {
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; if adaptive_buffers { 64 * 1024 } else { TCP_RX_BUF }]),
            TcpSocketBuffer::new(vec![0u8; if tiny { 16384 } else { TCP_TX_BUF }]),
        );
        arm_listener(&mut sock, cfg.listen_port)
            .map_err(|e| io::Error::other(format!("smoltcp listen: {e:?}")))?;
        let handle = sockets.add(sock);
        slots.push(SessionSlot {
            #[cfg(not(feature = "desktop"))]
            watch: lite_network::Watch::new(),
            handle,
            attached: false,
            #[cfg(target_os="linux")]
            input: Arc::default(),
            #[cfg(target_os="linux")]
            feedback: Arc::default(),
            interactive: Arc::default(),
            to_worker: None,
            from_worker: None,
            tx_pending: VecDeque::new(),
            tx_marks: VecDeque::new(),
        });
    }

    // Send an immediate initial keepalive so the hub learns our NAT endpoint right away.
    if let Ok(ka) = link.encode_keepalive() {
        let sent = udp.send_to(&ka, cfg.hub_addr).is_ok();
        #[cfg(not(feature = "desktop"))]
        retry.sent(Instant::now(), sent);
        if sent {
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
    let pace_pps = tx_pace_pps();
    let mut last_pace = Instant::now();
    // Token balance in micro-packets (1_000_000 == one packet).
    let mut pace_tokens_us: u64 = TX_PACE_BURST * 1_000_000;
    let mut ka_interval = next_keepalive_interval(cfg.keepalive_secs, link.obfuscate);
    let mut udp_buf = [0u8; MAX_WIRE + 64];
    let mut tx_dg_buf = Vec::with_capacity(MAX_WIRE);
    #[cfg(feature = "desktop")]
    let mut tcp_rx_scratch = vec![0u8; 32768];

    #[cfg(target_os="linux")]
    let wake = ReactorWake::new();
    #[cfg(target_os="linux")]
    let mut lanes=input_queue::Priority::default();
    #[cfg(target_os="linux")]
    let idle_poll = std::env::var_os("SUBTTY_DISABLE_IDLE_POLL").is_none();
    #[cfg(target_os="linux")]
    let prioritize=!HEADLESS && std::env::var_os("SUBTTY_DISABLE_INPUT_QUEUE").is_none();
    #[cfg(target_os="linux")]
    let mut activity = Instant::now();
    #[cfg(target_os="linux")]
    let adaptive=idle_poll && std::env::var_os("SUBTTY_DISABLE_ADAPTIVE_WAKE").is_none();
    #[cfg(target_os="linux")]
    #[cfg(feature = "desktop")]
    let mut last_request: Option<Instant> = None;
    #[cfg(all(target_os = "linux", not(feature = "desktop")))]
    let last_request: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        let mut did_work = false;
        #[cfg(not(feature = "desktop"))]
        let mut moved = 0;

        #[cfg(feature = "desktop")]
        let low = false;
        #[cfg(not(feature = "desktop"))]
        let mut acknowledged = 0;
        #[cfg(not(feature = "desktop"))]
        let low = {
            if pressure.sample(Instant::now(), floor) {
                burst = lite_network::Burst::default();
                let sizes = if pressure.low { [32768,16384,8192,4096] } else { limits };
                tune_udp_limit(&udp, sizes);
                device.tx_pool.clear();
                device.rx_pool.clear();
                eprintln!("[INFO] memory pressure low={} critical={}",pressure.low,pressure.critical);
            }
            pressure.low
        };

        // Limit each Lite ingress batch before handing packets to smoltcp.
        while !HEADLESS || device.rx_queue.len() < PACKET_POOL_LIMIT {
            match udp.recv_from(&mut udp_buf) {
                Ok((n, src)) => {
                    did_work = true;
                    let mut ip_pkt = device.take_rx_buf();
                    match link.decode_ingress_into(&udp_buf[..n], &mut ip_pkt) {
                        Some(IngressKind::Data) => {
                            stats.udp_rx.fetch_add(1, Ordering::Relaxed);
                            device.rx_queue.push_back(ip_pkt);
                        }
                        Some(IngressKind::Keepalive) => {
                            device.return_rx_buf(ip_pkt);
                            stats.udp_rx.fetch_add(1, Ordering::Relaxed);
                            if cfg.debug {
                                eprintln!("[DEBUG] received keepalive from {src}");
                            }
                        }
                        None => {
                            device.return_rx_buf(ip_pkt);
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
                #[cfg(not(feature = "desktop"))]
                {
                    if pressure.critical || (low && stats.active_sessions.load(Ordering::Relaxed) > 0) {
                        sock.abort();
                        continue;
                    }
                    slot.watch = lite_network::Watch::new();
                }
                let peer = sock
                    .remote_endpoint()
                    .map(|ep| format!("{}:{}", ep.addr, ep.port))
                    .unwrap_or_else(|| "unknown".to_string());
                let (to_worker_tx, to_worker_rx) = worker_queue(low || tiny);
                let (from_worker_tx, from_worker_rx) = worker_queue(low || tiny);
                slot.attached = true;
                slot.to_worker = Some(to_worker_tx);
                slot.from_worker = Some(from_worker_rx);
                slot.tx_pending.clear();
                slot.tx_marks.clear();
                stats.tcp_accepted.fetch_add(1, Ordering::Relaxed);
                stats.active_sessions.fetch_add(1, Ordering::Relaxed);

                if cfg.debug {
                    eprintln!("[INFO] TCP session accepted from {peer}");
                }

                slot.interactive = Arc::default();
                #[cfg(target_os="linux")]
                {slot.input=Arc::default(); slot.feedback=Arc::default();}
                let stream = ChannelStream {
                    #[cfg(not(feature = "desktop"))]
                    mode: slot.watch.mode.clone(),
                    #[cfg(target_os="linux")]
                    #[cfg(feature = "desktop")]
                    input:slot.input.clone(),
                    #[cfg(target_os="linux")]
                    #[cfg(feature = "desktop")]
                    feedback:slot.feedback.clone(),
                    #[cfg(feature = "desktop")]
                    interactive: slot.interactive.clone(),
                    rx: to_worker_rx,
                    received_at: Instant::now(),
                    #[cfg(target_os="linux")]
                    wake: wake.clone(),
                    tx: from_worker_tx,
                    pending: Vec::new(),
                    pos: 0,
                    peer_addr: peer,
                };
                on_accept(stream);
                did_work = true;
            }

            if slot.attached {
                #[cfg(not(feature = "desktop"))]
                {
                    let (acked, expired) = slot.watch.poll(Instant::now(), sock.send_queue(), sock.can_recv(), low);
                    acknowledged += acked;
                    if expired && sock.is_active() {
                        sock.abort();
                        slot.to_worker = None;
                        slot.from_worker = None;
                        // Give smoltcp one poll to emit the reset before rearming.
                        did_work = true;
                        continue;
                    }
                }
                let interactive = HEADLESS || slot.interactive.load(Ordering::Relaxed);
                if sock.nagle_enabled() == interactive {
                    sock.set_nagle_enabled(!interactive);
                    sock.set_ack_delay((!interactive).then(|| SmolDuration::from_millis(10)));
                }
                // Socket RX -> Worker
                // Do not block the reactor or consume data when a Lite reader
                // falls behind. The TCP receive window supplies backpressure.
                #[cfg(not(feature = "desktop"))]
                if sock.can_recv() {
                    use mpsc::TrySendError;
                    if let Some(tx) = &slot.to_worker {
                        let mut closed = false;
                        let _ = sock.recv(|data| {
                            let n = data.len().min(if low || tiny { 4096 } else { burst.read_limit() });
                            let consumed = match tx.try_send((data[..n].to_vec(), Instant::now())) {
                                Ok(()) => n,
                                Err(TrySendError::Full(_)) => 0,
                                Err(TrySendError::Disconnected(_)) => {
                                    closed = true;
                                    n
                                }
                            };
                            moved += consumed;
                            did_work |= consumed > 0;
                            (consumed, ())
                        });
                        if closed { sock.close(); }
                    }
                }
                #[cfg(feature = "desktop")]
                if sock.can_recv() {
                    if let Ok(n) = sock.recv_slice(&mut tcp_rx_scratch) {
                        if n > 0 {
                            did_work = true;
                            #[cfg(target_os="linux")]
                            if adaptive && interactive && slot.input.load(Ordering::Acquire) {
                                last_request=Some(Instant::now());
                            }
                            if let Some(ref tx) = slot.to_worker {
                                if tx.send((tcp_rx_scratch[..n].to_vec(), Instant::now())).is_err() {
                                    sock.close();
                                }
                            }
                        }
                    }
                }

                // Peer half-closed (FIN received) and everything is drained: signal EOF
                // to the worker so it can finish instead of lingering in CLOSE_WAIT.
                if slot.to_worker.is_some() && !sock.may_recv() && !sock.can_recv() {
                    slot.to_worker = None;
                    did_work = true;
                }

                // Worker -> Socket TX
                let mut worker_closed = false;
                if let Some(ref rx) = slot.from_worker {
                    let limit = if low || tiny { 8192 } else { TCP_TX_BUF };
                    while !HEADLESS || slot.tx_pending.len() < limit {
                        match rx.try_recv() {
                            Ok((chunk, stamp)) => {
                                slot.tx_pending.extend(chunk);
                                if let Some(stamp) = stamp {
                                    slot.tx_marks.push_back((slot.tx_pending.len(), stamp));
                                }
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

                while !slot.tx_pending.is_empty() && sock.can_send() {
                    let (a, _) = slot.tx_pending.as_slices();
                    if a.is_empty() {
                        break;
                    }
                    match sock.send_slice(a) {
                        Ok(sent) if sent > 0 => {
                            #[cfg(not(feature = "desktop"))]
                            { moved += sent; }
                            slot.tx_pending.drain(..sent);
                            // Stamp the final byte accepted by smoltcp, not the worker send.
                            while slot.tx_marks.front().is_some_and(|(n, _)| *n <= sent) {
                                let (_, done) = slot.tx_marks.pop_front().unwrap();
                                let _ = done.send(Instant::now());
                            }
                            for (n, _) in &mut slot.tx_marks { *n -= sent; }
                            did_work = true;
                        }
                        _ => break,
                    }
                }

                if worker_closed && slot.tx_pending.is_empty() && sock.is_open() {
                    sock.close();
                }

                #[cfg(not(feature = "desktop"))]
                slot.watch.sent(sock.send_queue());
                // Cleanup closed socket & re-listen
                if !sock.is_active() || sock.state() == TcpState::Closed {
                    slot.attached = false;
                    slot.to_worker = None;
                    slot.from_worker = None;
                    slot.tx_pending.clear();
                    if HEADLESS { slot.tx_pending.shrink_to_fit(); }
                    slot.tx_marks.clear();
                    stats.active_sessions.fetch_sub(1, Ordering::Relaxed);
                    if cfg.debug {
                        eprintln!("[INFO] TCP session closed; slot re-listening on :{}", cfg.listen_port);
                    }
                    let _ = arm_listener(sock, cfg.listen_port);
                    did_work = true;
                }
            } else if sock.state() == TcpState::Closed {
                let _ = arm_listener(sock, cfg.listen_port);
            }
        }

        // Poll once more after socket writes so smoltcp emits segments promptly
        let ts = now_smol(start);
        if iface.poll(ts, &mut device, &mut sockets) == PollResult::SocketStateChanged {
            did_work = true;
        }

        // 4. Encrypt & flush outgoing IPv4 packets over Subnetra UDP
        let now_pace = Instant::now();
        let elapsed_us = now_pace.duration_since(last_pace).as_micros() as u64;
        last_pace = now_pace;
        #[cfg(not(feature = "desktop"))]
        let pace_pps = if dynamic {
            let target = pacing.rate(now_pace, acknowledged, false, low);
            if tiny { target.min(8000) } else { target }
        } else { pace_pps };
        let burst_limit = if HEADLESS && pace_pps > 8000 { 16 } else { TX_PACE_BURST };
        pace_tokens_us = (pace_tokens_us + elapsed_us * pace_pps).min(burst_limit * 1_000_000);
        #[cfg(target_os="linux")]
        if prioritize && !device.tx_queue.is_empty(){
            let mut peers=[([0;4],0);MAX_CONCURRENT_SESSIONS];
            let mut frames=[([0;4],0);MAX_CONCURRENT_SESSIONS];
            let (mut n,mut nf)=(0,0);
            for s in &slots {
                let input=s.input.load(Ordering::Acquire);
                if s.attached && (input || s.feedback.load(Ordering::Acquire)){
                    if let Some(peer)=sockets.get::<TcpSocket>(s.handle).remote_endpoint(){
                        let IpAddress::Ipv4(ip)=peer.addr;
                        let addr=(ip.octets(),peer.port);
                        if input {peers[n]=addr; n+=1;} else {frames[nf]=addr; nf+=1;}
                    }
                }
            }
            lanes.split(&mut device.tx_queue,&peers[..n], &frames[..nf]);
        }
        while pace_tokens_us >= 1_000_000 {
            #[cfg(target_os="linux")]
            let next=lanes.next(&mut device.tx_queue);
            #[cfg(not(target_os="linux"))]
            let next=device.tx_queue.pop_front();
            let Some(ip_pkt) = next else {
                break;
            };
            pace_tokens_us -= 1_000_000;
            did_work = true;
            match link.encode_data_into(&ip_pkt, &mut tx_dg_buf) {
                Ok(()) => {
                    let sent = udp.send_to(&tx_dg_buf, cfg.hub_addr).is_ok();
                    #[cfg(not(feature = "desktop"))]
                    {
                        retry.sent(Instant::now(), sent);
                        if !sent { pacing.rate(Instant::now(), 0, true, low); }
                    }
                    if sent {
                        stats.udp_tx.fetch_add(1, Ordering::Relaxed);
                        last_tx = Instant::now();
                    }
                }
                Err(e) => {
                    if cfg.debug {
                        eprintln!("[WARN] encode_data_into failed: {e}");
                    }
                }
            }
            device.return_tx_buf(ip_pkt);
        }

        #[cfg(target_os="linux")]
        lanes.restore(&mut device.tx_queue);
        #[cfg(not(feature = "desktop"))]
        if adaptive_buffers && !low {
            if let Some(bulk) = burst.observe(Instant::now(), moved) {
                let sizes = if bulk { [524288, 262144, 131072, 65536] } else { UDP_SOCK_BUF_CANDIDATES };
                let actual = tune_udp_limit(&udp, sizes);
                if cfg.debug { eprintln!("[DEBUG] bulk={bulk} UDP limits {actual:?}"); }
            }
        }
        // 5. NAT keepalive timer
        #[cfg(feature = "desktop")]
        let retry_due = false;
        #[cfg(not(feature = "desktop"))]
        let retry_due = retry.due(Instant::now());
        if retry_due || last_tx.elapsed() >= ka_interval {
            if let Ok(ka) = link.encode_keepalive() {
                let sent = udp.send_to(&ka, cfg.hub_addr).is_ok();
                #[cfg(not(feature = "desktop"))]
                retry.sent(Instant::now(), sent);
                if sent {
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

        #[cfg(target_os="linux")]
        if did_work {
            activity = Instant::now();
        } else if device.tx_queue.is_empty() && (adaptive || activity.elapsed() >= Duration::from_millis(if idle_poll { 5 } else { 45 }))
            && ((HEADLESS && idle_poll) || slots.iter().any(|s| s.attached && s.interactive.load(Ordering::Relaxed)))
        {
            // UDP and the worker eventfd interrupt this wait. Never defer a
            // scheduled TCP timer, a pacing backlog, or a keepalive.
            let cap = if HEADLESS && activity.elapsed() < Duration::from_millis(25) {
                1_000
            } else if adaptive {
                reactor_wake::wait_limit(activity.elapsed(), last_request.map(|t|t.elapsed()))
            } else if idle_poll { 80_000 } else { 10_000 };
            let timeout = iface.poll_delay(now_smol(start), &sockets)
                .map_or(cap, |d| d.total_micros().min(cap))
                .min(ka_interval.saturating_sub(last_tx.elapsed()).as_micros() as u64);
            if timeout > 500 && wake.wait(&udp, Duration::from_micros(timeout)) {
                continue;
            }
        }
        if !did_work {
            let sleep_dur = if stats.active_sessions.load(Ordering::Relaxed) > 0 {
                Duration::from_micros(500)
            } else {
                Duration::from_millis(2)
            };
            std::thread::sleep(sleep_dur);
        }
    }

    if cfg.debug {
        eprintln!("[INFO] tunnel reactor shutting down cleanly");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_buffer_budget() {
        let bytes = MAX_CONCURRENT_SESSIONS * (TCP_RX_BUF + TCP_TX_BUF);
        assert_eq!(bytes, if HEADLESS { 96 * 1024 } else { 6 * 1024 * 1024 });
    }

    #[cfg(not(feature = "desktop"))]
    #[test]
    fn lite_channel_backpressure_is_lossless() {
        let (tx, rx) = worker_queue(false);
        for n in 0..4 {
            tx.try_send(n).unwrap();
        }
        assert_eq!(tx.try_send(4), Err(mpsc::TrySendError::Full(4)));
        assert_eq!(rx.recv().unwrap(), 0);
        tx.try_send(4).unwrap();
        drop(tx);
        assert_eq!(rx.into_iter().collect::<Vec<_>>(), vec![1, 2, 3, 4]);
    }

    #[test]
    fn tune_udp_socket_succeeds_on_bound_socket() {
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp socket");
        let (rcvbuf, sndbuf) = tune_udp_socket(&udp);
        #[cfg(any(unix, windows))]
        {
            assert!(
                rcvbuf.is_some_and(|n| n > 0),
                "expected positive SO_RCVBUF after tuning, got {rcvbuf:?}"
            );
            assert!(
                sndbuf.is_some_and(|n| n > 0),
                "expected positive SO_SNDBUF after tuning, got {sndbuf:?}"
            );
        }
    }

    #[test]
    fn device_transmit_applies_backpressure_at_queue_cap() {
        let mut dev = TunnelDevice::new(1380);
        let ts = SmolInstant::from_millis(0);
        for _ in 0..TX_QUEUE_CAP {
            dev.tx_queue.push_back(vec![0u8; 40]);
        }
        assert!(dev.transmit(ts).is_none(), "full tx queue must stall smoltcp");
        dev.tx_queue.pop_front();
        assert!(dev.transmit(ts).is_some());
    }

    #[test]
    fn arm_listener_sets_congestion_control_and_listens() {
        let mut sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        arm_listener(&mut sock, 2222).expect("listen");
        assert_eq!(sock.state(), TcpState::Listen);
        assert_eq!(sock.congestion_control(), TCP_CONGESTION);
        // Re-arming an already listening socket is a no-op, not an error.
        arm_listener(&mut sock, 2222).expect("re-listen");
    }
}
