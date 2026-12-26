//! TCP port forwarding (`subtty forward`) and lightweight SOCKS5 proxy (`subtty socks5`).
//!
//! Tunnel wire protocol (after `SessionMode::TcpForward` authentication):
//!   1. Server (`handle_tcp_forward`) connects to `target_addr`:
//!      - Success -> sends `Frame::FileOk`
//!      - Failure -> sends `Frame::FileErr(reason)` and closes
//!   2. Both sides pump raw TCP bytes wrapped in `Frame::Data(chunk)`:
//!      - `Frame::Exit(0)` signals clean directional EOF (`Shutdown::Write`)
//!      - `Frame::Exit(nonzero)` or transport error triggers full shutdown (`Shutdown::Both`)
//!      - `Frame::Ping` is answered with `Frame::Pong`

use crate::netstack::ChannelStream;
use crate::protocol::{read_frame, write_frame, Frame};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const TUNNEL_CHUNK_SIZE: usize = 16 * 1024;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub const SOCKS5_VERSION: u8 = 0x05;
pub const SOCKS5_AUTH_NONE: u8 = 0x00;
pub const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xFF;

pub const SOCKS5_CMD_CONNECT: u8 = 0x01;

pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

pub const SOCKS5_REP_OK: u8 = 0x00;
pub const SOCKS5_REP_GENERAL_FAILURE: u8 = 0x01;
pub const SOCKS5_REP_HOST_UNREACHABLE: u8 = 0x04;
pub const SOCKS5_REP_CONN_REFUSED: u8 = 0x05;
pub const SOCKS5_REP_CMD_NOT_SUPPORTED: u8 = 0x07;
pub const SOCKS5_REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Addr {
    Ipv4(Ipv4Addr),
    Domain(String),
    Ipv6(Ipv6Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Request {
    pub addr: Socks5Addr,
    pub port: u16,
}

impl Socks5Request {
    /// Format the destination as `host:port` (or `[ipv6]:port`) suitable for `TcpStream::connect`.
    pub fn to_target_addr(&self) -> String {
        match &self.addr {
            Socks5Addr::Ipv4(ip) => format!("{ip}:{}", self.port),
            Socks5Addr::Ipv6(ip) => format!("[{ip}]:{}", self.port),
            Socks5Addr::Domain(host) => {
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:{}", self.port)
                } else {
                    format!("{host}:{}", self.port)
                }
            }
        }
    }
}

/// Parse an SSH-style local forward specification:
/// - `LOCAL_PORT:REMOTE_HOST:REMOTE_PORT` -> `("127.0.0.1:LOCAL_PORT", "REMOTE_HOST:REMOTE_PORT")`
/// - `BIND_ADDR:LOCAL_PORT:REMOTE_HOST:REMOTE_PORT` -> `("BIND_ADDR:LOCAL_PORT", "REMOTE_HOST:REMOTE_PORT")`
///
/// Supports bracketed IPv6 addresses such as `[::1]:8080:[::1]:80`.
pub fn parse_forward_spec(spec: &str) -> Result<(String, String), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty forward spec (expected [bind:]local_port:remote_host:remote_port)".into());
    }

    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_brackets = false;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => {
                parts.push(&trimmed[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_brackets {
        return Err(format!("unclosed '[' in forward spec '{spec}'"));
    }
    parts.push(&trimmed[start..]);

    let (bind_host, local_port_str, remote_host, remote_port_str) = match parts.as_slice() {
        [lp, rh, rp] => ("127.0.0.1", *lp, *rh, *rp),
        [bh, lp, rh, rp] => (if bh.is_empty() { "127.0.0.1" } else { *bh }, *lp, *rh, *rp),
        _ => {
            return Err(format!(
                "invalid forward spec '{spec}' (expected [bind:]local_port:remote_host:remote_port)"
            ));
        }
    };

    let local_port: u16 = local_port_str
        .parse()
        .map_err(|_| format!("invalid local port '{local_port_str}' in '{spec}'"))?;
    let remote_port: u16 = remote_port_str
        .parse()
        .map_err(|_| format!("invalid remote port '{remote_port_str}' in '{spec}'"))?;
    if remote_port == 0 {
        return Err(format!("remote port must be non-zero in '{spec}'"));
    }
    if remote_host.is_empty() {
        return Err(format!("missing remote host in '{spec}'"));
    }

    Ok((
        format!("{bind_host}:{local_port}"),
        format!("{remote_host}:{remote_port}"),
    ))
}

fn connect_target(target: &str, timeout: Duration) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = target.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for '{target}'"),
        ));
    }
    let mut last_err: Option<io::Error> = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("connect failed")))
}

/// Wait for the remote agent's `Frame::FileOk` / `Frame::FileErr` connect confirmation
/// sent immediately by `handle_tcp_forward` after authentication succeeds.
pub fn wait_forward_ready<R: Read>(r: &mut R) -> Result<(), String> {
    match read_frame(r).map_err(|e| format!("failed to read tunnel connect verdict: {e}"))? {
        Frame::FileOk => Ok(()),
        Frame::FileErr(msg) => Err(msg),
        other => Err(format!("unexpected tunnel connect frame: {other:?}")),
    }
}

/// Bidirectionally pump raw bytes on `raw_stream` against framed `Frame::Data` / `Frame::Exit`
/// messages on `(framed_reader, framed_writer)`.
///
/// Half-close semantics:
/// - When `raw_stream` hits EOF, sends `Frame::Exit(0)` and exits the raw->framed thread.
/// - When `Frame::Exit(0)` is received, calls `raw_stream.shutdown(Shutdown::Write)` and waits
///   for the raw->framed thread to drain and finish.
/// - On `Frame::Exit(nonzero)` or any I/O error, shuts down `raw_stream` in both directions so
///   both threads unwind promptly without leaking sockets or `smoltcp` session slots.
pub fn pump_framed_tcp<R, W>(
    mut framed_reader: R,
    framed_writer: W,
    raw_stream: TcpStream,
    debug: bool,
    label: &str,
) where
    R: Read + Send,
    W: Write + Send + 'static,
{
    let _ = raw_stream.set_nodelay(true);
    let mut raw_reader = match raw_stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            if debug {
                eprintln!("[WARN] [{label}] failed to clone tcp stream: {e}");
            }
            return;
        }
    };
    let mut raw_writer = raw_stream;

    let framed_w = Arc::new(Mutex::new(framed_writer));
    let fw_tx = Arc::clone(&framed_w);
    let label_tx = label.to_string();

    let raw_to_framed = thread::spawn(move || {
        let mut buf = vec![0u8; TUNNEL_CHUNK_SIZE];
        loop {
            match raw_reader.read(&mut buf) {
                Ok(0) => {
                    if let Ok(mut w) = fw_tx.lock() {
                        let _ = write_frame(&mut *w, &Frame::Exit(0));
                    }
                    break;
                }
                Ok(n) => {
                    let send_res = fw_tx
                        .lock()
                        .map_err(|_| io::Error::other("writer mutex poisoned"))
                        .and_then(|mut w| write_frame(&mut *w, &Frame::Data(buf[..n].to_vec())));
                    if let Err(e) = send_res {
                        if debug {
                            eprintln!("[DEBUG] [{label_tx}] raw->framed write ended: {e}");
                        }
                        break;
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if debug {
                        eprintln!("[DEBUG] [{label_tx}] raw->framed read ended: {e}");
                    }
                    if let Ok(mut w) = fw_tx.lock() {
                        let _ = write_frame(&mut *w, &Frame::Exit(1));
                    }
                    break;
                }
            }
        }
    });

    let mut clean_eof = false;
    loop {
        match read_frame(&mut framed_reader) {
            Ok(Frame::Data(bytes)) => {
                if !bytes.is_empty() && raw_writer.write_all(&bytes).is_err() {
                    break;
                }
            }
            Ok(Frame::Exit(0)) => {
                let _ = raw_writer.shutdown(Shutdown::Write);
                clean_eof = true;
                break;
            }
            Ok(Frame::Exit(_)) => {
                break;
            }
            Ok(Frame::Ping) => {
                if let Ok(mut w) = framed_w.lock() {
                    if write_frame(&mut *w, &Frame::Pong).is_err() {
                        break;
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                if debug {
                    eprintln!("[DEBUG] [{label}] framed->raw read ended: {e}");
                }
                break;
            }
        }
    }

    if !clean_eof {
        let _ = raw_writer.shutdown(Shutdown::Both);
    }
    let _ = raw_to_framed.join();
    let _ = raw_writer.shutdown(Shutdown::Both);
}

/// Generic core of `handle_tcp_forward`, usable over any split framed `Read` + `Write` pair.
pub fn handle_tcp_forward_io<R, W>(
    framed_r: R,
    mut framed_w: W,
    target_addr: &str,
    peer: &str,
    debug: bool,
) where
    R: Read + Send,
    W: Write + Send + 'static,
{
    let target_trimmed = target_addr.trim();
    if target_trimmed.is_empty() {
        let _ = write_frame(&mut framed_w, &Frame::FileErr("empty target address".into()));
        return;
    }

    if debug {
        eprintln!("[INFO] [{peer}] tcp forward -> connecting to {target_trimmed}");
    }

    let target = match connect_target(target_trimmed, TCP_CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            if debug {
                eprintln!("[WARN] [{peer}] tcp forward connect to {target_trimmed} failed: {e}");
            }
            let _ = write_frame(
                &mut framed_w,
                &Frame::FileErr(format!("connect to {target_trimmed} failed: {e}")),
            );
            return;
        }
    };

    let _ = target.set_nodelay(true);
    if let Err(e) = write_frame(&mut framed_w, &Frame::FileOk) {
        if debug {
            eprintln!("[DEBUG] [{peer}] tcp forward failed to send FILE_OK: {e}");
        }
        return;
    }

    if debug {
        eprintln!("[INFO] [{peer}] tcp forward connected -> {target_trimmed}");
    }

    let label = format!("{peer} -> {target_trimmed}");
    pump_framed_tcp(framed_r, framed_w, target, debug, &label);

    if debug {
        eprintln!("[INFO] [{peer}] tcp forward closed -> {target_trimmed}");
    }
}

/// Server-side handler for `SessionMode::TcpForward`.
///
/// Connects to `target_addr`, sends `Frame::FileOk` on success or `Frame::FileErr(msg)` on
/// failure, then bidirectionally pumps `Frame::Data` between `stream` and the target TCP socket.
pub fn handle_tcp_forward(stream: ChannelStream, target_addr: &str, debug: bool) {
    let peer = stream.peer_addr().to_string();
    let writer = stream.try_clone_writer();
    handle_tcp_forward_io(stream, writer, target_addr, &peer, debug);
}

/// Handle one accepted local TCP connection for `run_local_forward`.
///
/// `connect_fn` must return an authenticated `SessionMode::TcpForward` `TcpStream` (right after
/// `Frame::AuthOk`). This function waits for the remote agent's `Frame::FileOk`/`Frame::FileErr`
/// confirmation before pumping traffic.
pub fn handle_local_forward_conn<F>(
    local: TcpStream,
    remote_target: &str,
    connect_fn: &F,
    debug: bool,
) -> Result<(), String>
where
    F: Fn(&str) -> Result<TcpStream, String>,
{
    let peer = local
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "local".into());

    let mut remote = connect_fn(remote_target)?;
    let _ = remote.set_nodelay(true);
    wait_forward_ready(&mut remote)?;

    // Clear any short auth/connect timeout before starting long-lived bidirectional streaming.
    let _ = remote.set_read_timeout(None);
    let _ = remote.set_write_timeout(None);

    let remote_w = remote
        .try_clone()
        .map_err(|e| format!("failed to clone remote tunnel stream: {e}"))?;

    let label = format!("{peer} => {remote_target}");
    if debug {
        eprintln!("[INFO] forward tunnel established: {label}");
    }
    pump_framed_tcp(remote, remote_w, local, debug, &label);
    if debug {
        eprintln!("[INFO] forward tunnel closed: {label}");
    }
    Ok(())
}

/// Client-side local TCP port forwarder (`subtty forward`).
///
/// Listens on `listen_addr` and, for each accepted TCP connection, invokes `connect_fn(remote_target)`
/// to open an authenticated `SessionMode::TcpForward` stream to the remote agent, waits for
/// `Frame::FileOk`, and pumps frames bidirectionally.
pub fn run_local_forward<F>(
    listen_addr: &str,
    remote_target: &str,
    connect_fn: F,
    debug: bool,
) -> Result<(), String>
where
    F: Fn(&str) -> Result<TcpStream, String> + Send + Sync + 'static,
{
    if remote_target.trim().is_empty() {
        return Err("remote_target must not be empty".into());
    }
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind local forward on {listen_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;

    eprintln!("subtty port forward ready:");
    eprintln!("  listen : {local_addr}");
    eprintln!("  target : {remote_target}");
    eprintln!("  stop   : Ctrl+C");

    let connect_fn = Arc::new(connect_fn);
    let remote_target = Arc::new(remote_target.to_string());

    for incoming in listener.incoming() {
        let local = match incoming {
            Ok(s) => s,
            Err(e) => {
                if debug {
                    eprintln!("[WARN] forward accept error: {e}");
                }
                continue;
            }
        };
        let cf = Arc::clone(&connect_fn);
        let target = Arc::clone(&remote_target);
        thread::spawn(move || {
            if let Err(e) = handle_local_forward_conn(local, &target, &*cf, debug) {
                eprintln!("[WARN] forward {target}: {e}");
            }
        });
    }
    Ok(())
}

/// Write an RFC 1928 SOCKS5 reply packet (with IPv4 `0.0.0.0:0` bind address).
pub fn write_socks5_reply<W: Write>(w: &mut W, rep: u8) -> io::Result<()> {
    let reply = [
        SOCKS5_VERSION,
        rep,
        0x00,
        SOCKS5_ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    w.write_all(&reply)?;
    w.flush()
}

/// Parse an RFC 1928 SOCKS5 `CONNECT` request (after method negotiation has completed).
///
/// Supports IPv4 (`0x01`), Domain name (`0x03`), and IPv6 (`0x04`).
/// On protocol error, returns `Err((socks5_reply_code, reason))`.
pub fn parse_socks5_request<R: Read>(r: &mut R) -> Result<Socks5Request, (u8, String)> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr)
        .map_err(|e| (SOCKS5_REP_GENERAL_FAILURE, format!("read request header: {e}")))?;

    if hdr[0] != SOCKS5_VERSION {
        return Err((
            SOCKS5_REP_GENERAL_FAILURE,
            format!("unsupported SOCKS version 0x{:02x}", hdr[0]),
        ));
    }
    if hdr[1] != SOCKS5_CMD_CONNECT {
        return Err((
            SOCKS5_REP_CMD_NOT_SUPPORTED,
            format!("unsupported SOCKS5 command 0x{:02x} (only CONNECT is supported)", hdr[1]),
        ));
    }

    let addr = match hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            r.read_exact(&mut octets)
                .map_err(|e| (SOCKS5_REP_GENERAL_FAILURE, format!("read ipv4 addr: {e}")))?;
            Socks5Addr::Ipv4(Ipv4Addr::from(octets))
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            r.read_exact(&mut len_buf)
                .map_err(|e| (SOCKS5_REP_GENERAL_FAILURE, format!("read domain len: {e}")))?;
            let len = len_buf[0] as usize;
            if len == 0 {
                return Err((SOCKS5_REP_GENERAL_FAILURE, "empty SOCKS5 domain name".into()));
            }
            let mut domain_bytes = vec![0u8; len];
            r.read_exact(&mut domain_bytes)
                .map_err(|e| (SOCKS5_REP_GENERAL_FAILURE, format!("read domain name: {e}")))?;
            let domain = String::from_utf8(domain_bytes).map_err(|_| {
                (
                    SOCKS5_REP_GENERAL_FAILURE,
                    "SOCKS5 domain name is not valid UTF-8".into(),
                )
            })?;
            if domain
                .bytes()
                .any(|b| b == 0 || b == b'\r' || b == b'\n' || b.is_ascii_whitespace())
            {
                return Err((
                    SOCKS5_REP_GENERAL_FAILURE,
                    "SOCKS5 domain contains invalid whitespace or control bytes".into(),
                ));
            }
            Socks5Addr::Domain(domain)
        }
        SOCKS5_ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            r.read_exact(&mut octets)
                .map_err(|e| (SOCKS5_REP_GENERAL_FAILURE, format!("read ipv6 addr: {e}")))?;
            Socks5Addr::Ipv6(Ipv6Addr::from(octets))
        }
        other => {
            return Err((
                SOCKS5_REP_ATYP_NOT_SUPPORTED,
                format!("unsupported SOCKS5 address type 0x{other:02x}"),
            ));
        }
    };

    let mut port_buf = [0u8; 2];
    r.read_exact(&mut port_buf)
        .map_err(|e| (SOCKS5_REP_GENERAL_FAILURE, format!("read port: {e}")))?;
    let port = u16::from_be_bytes(port_buf);
    if port == 0 {
        return Err((SOCKS5_REP_GENERAL_FAILURE, "SOCKS5 destination port is 0".into()));
    }

    Ok(Socks5Request { addr, port })
}

/// Perform RFC 1928 method negotiation (no-auth `0x00`) and parse the `CONNECT` request.
///
/// Sends `[0x05, 0xFF]` if the client does not offer method `0x00`, or the appropriate SOCKS5
/// error reply code if the request itself is invalid/unsupported.
pub fn socks5_handshake<S: Read + Write>(stream: &mut S) -> Result<Socks5Request, String> {
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .map_err(|e| format!("failed to read SOCKS5 greeting: {e}"))?;
    if greeting[0] != SOCKS5_VERSION {
        return Err(format!(
            "unsupported SOCKS version 0x{:02x} (expected 0x05)",
            greeting[0]
        ));
    }
    let nmethods = greeting[1] as usize;
    if nmethods == 0 {
        let _ = stream.write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE]);
        let _ = stream.flush();
        return Err("SOCKS5 client offered zero auth methods".into());
    }
    let mut methods = vec![0u8; nmethods];
    stream
        .read_exact(&mut methods)
        .map_err(|e| format!("failed to read SOCKS5 auth methods: {e}"))?;

    if !methods.contains(&SOCKS5_AUTH_NONE) {
        let _ = stream.write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE]);
        let _ = stream.flush();
        return Err("SOCKS5 client did not offer no-auth method (0x00)".into());
    }

    stream
        .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NONE])
        .map_err(|e| format!("failed to send SOCKS5 method selection: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("failed to flush SOCKS5 method selection: {e}"))?;

    match parse_socks5_request(stream) {
        Ok(req) => Ok(req),
        Err((rep, msg)) => {
            let _ = write_socks5_reply(stream, rep);
            Err(msg)
        }
    }
}

fn error_to_socks5_rep(err: &str) -> u8 {
    let lower = err.to_ascii_lowercase();
    if lower.contains("refused") {
        SOCKS5_REP_CONN_REFUSED
    } else if lower.contains("unreachable")
        || lower.contains("resolve")
        || lower.contains("lookup")
        || lower.contains("no addresses")
    {
        SOCKS5_REP_HOST_UNREACHABLE
    } else {
        SOCKS5_REP_GENERAL_FAILURE
    }
}

/// Handle one accepted SOCKS5 client connection.
///
/// Performs the SOCKS5 handshake, calls `connect_fn(&host_port)` to open an authenticated
/// `SessionMode::TcpForward` stream to the remote agent, waits for `Frame::FileOk`/`Frame::FileErr`,
/// replies to the SOCKS5 client, and pumps frames bidirectionally.
pub fn handle_socks5_conn<F>(
    mut local: TcpStream,
    connect_fn: &F,
    debug: bool,
) -> Result<(), String>
where
    F: Fn(&str) -> Result<TcpStream, String>,
{
    let peer = local
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "local".into());
    let _ = local.set_nodelay(true);
    let _ = local.set_read_timeout(Some(SOCKS5_HANDSHAKE_TIMEOUT));
    let _ = local.set_write_timeout(Some(SOCKS5_HANDSHAKE_TIMEOUT));

    let req = socks5_handshake(&mut local)?;
    let target = req.to_target_addr();

    if debug {
        eprintln!("[DEBUG] [{peer}] SOCKS5 CONNECT -> {target}");
    }

    let mut remote = match connect_fn(&target) {
        Ok(s) => s,
        Err(e) => {
            let _ = write_socks5_reply(&mut local, error_to_socks5_rep(&e));
            return Err(format!("connect tunnel for {target}: {e}"));
        }
    };
    let _ = remote.set_nodelay(true);

    if let Err(e) = wait_forward_ready(&mut remote) {
        let _ = write_socks5_reply(&mut local, error_to_socks5_rep(&e));
        return Err(format!("remote connect to {target} failed: {e}"));
    }

    // Handshake succeeded: clear short handshake/connect timeouts for long-lived streams.
    let _ = local.set_read_timeout(None);
    let _ = local.set_write_timeout(None);
    let _ = remote.set_read_timeout(None);
    let _ = remote.set_write_timeout(None);

    write_socks5_reply(&mut local, SOCKS5_REP_OK)
        .map_err(|e| format!("failed to send SOCKS5 success reply: {e}"))?;

    let remote_w = remote
        .try_clone()
        .map_err(|e| format!("failed to clone remote tunnel stream: {e}"))?;

    let label = format!("socks5 {peer} => {target}");
    if debug {
        eprintln!("[INFO] {label} established");
    }
    pump_framed_tcp(remote, remote_w, local, debug, &label);
    if debug {
        eprintln!("[INFO] {label} closed");
    }
    Ok(())
}

/// Client-side lightweight RFC 1928 SOCKS5 proxy (`subtty socks5`).
///
/// Accepts local SOCKS5 connections (no-auth `0x00`, `CONNECT` for IPv4, Domain, IPv6),
/// opens a remote `SessionMode::TcpForward` stream via `connect_fn(&host_port)`, waits for
/// `Frame::FileOk`, replies with SOCKS5 success, and pumps frames bidirectionally.
pub fn run_socks5_proxy<F>(
    listen_addr: &str,
    connect_fn: F,
    debug: bool,
) -> Result<(), String>
where
    F: Fn(&str) -> Result<TcpStream, String> + Send + Sync + 'static,
{
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind SOCKS5 proxy on {listen_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;

    eprintln!("subtty SOCKS5 proxy ready:");
    eprintln!("  listen : socks5h://{local_addr}");
    eprintln!("  stop   : Ctrl+C");

    let connect_fn = Arc::new(connect_fn);

    for incoming in listener.incoming() {
        let local = match incoming {
            Ok(s) => s,
            Err(e) => {
                if debug {
                    eprintln!("[WARN] SOCKS5 accept error: {e}");
                }
                continue;
            }
        };
        let cf = Arc::clone(&connect_fn);
        thread::spawn(move || {
            if let Err(e) = handle_socks5_conn(local, &*cf, debug) {
                if debug {
                    eprintln!("[WARN] SOCKS5 session error: {e}");
                }
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn socks5_parse_ipv4_domain_and_ipv6() {
        // IPv4: 10.70.0.10:3389
        let ipv4_req = [
            0x05, 0x01, 0x00, 0x01, // VER, CONNECT, RSV, ATYP=IPv4
            10, 70, 0, 10, // IPv4
            0x0D, 0x3D, // 3389 BE
        ];
        let parsed = parse_socks5_request(&mut Cursor::new(&ipv4_req)).unwrap();
        assert_eq!(
            parsed,
            Socks5Request {
                addr: Socks5Addr::Ipv4(Ipv4Addr::new(10, 70, 0, 10)),
                port: 3389,
            }
        );
        assert_eq!(parsed.to_target_addr(), "10.70.0.10:3389");

        // Domain: example.com:443
        let mut dom_req = vec![0x05, 0x01, 0x00, 0x03, 11];
        dom_req.extend_from_slice(b"example.com");
        dom_req.extend_from_slice(&443u16.to_be_bytes());
        let parsed = parse_socks5_request(&mut Cursor::new(&dom_req)).unwrap();
        assert_eq!(
            parsed,
            Socks5Request {
                addr: Socks5Addr::Domain("example.com".into()),
                port: 443,
            }
        );
        assert_eq!(parsed.to_target_addr(), "example.com:443");

        // IPv6: [2001:db8::1]:8443
        let ip6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        let mut ip6_req = vec![0x05, 0x01, 0x00, 0x04];
        ip6_req.extend_from_slice(&ip6.octets());
        ip6_req.extend_from_slice(&8443u16.to_be_bytes());
        let parsed = parse_socks5_request(&mut Cursor::new(&ip6_req)).unwrap();
        assert_eq!(
            parsed,
            Socks5Request {
                addr: Socks5Addr::Ipv6(ip6),
                port: 8443,
            }
        );
        assert_eq!(parsed.to_target_addr(), "[2001:db8::1]:8443");
    }

    #[test]
    fn socks5_rejects_unsupported_cmd_and_atyp() {
        // UDP ASSOCIATE (0x03) -> CMD_NOT_SUPPORTED (0x07)
        let udp_req = [0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];
        let (rep, _) = parse_socks5_request(&mut Cursor::new(&udp_req)).unwrap_err();
        assert_eq!(rep, SOCKS5_REP_CMD_NOT_SUPPORTED);

        // Unknown ATYP (0x09) -> ATYP_NOT_SUPPORTED (0x08)
        let bad_atyp = [0x05, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0x00, 0x50];
        let (rep, _) = parse_socks5_request(&mut Cursor::new(&bad_atyp)).unwrap_err();
        assert_eq!(rep, SOCKS5_REP_ATYP_NOT_SUPPORTED);

        // Port 0 -> GENERAL_FAILURE
        let zero_port = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00];
        let (rep, _) = parse_socks5_request(&mut Cursor::new(&zero_port)).unwrap_err();
        assert_eq!(rep, SOCKS5_REP_GENERAL_FAILURE);
    }

    #[test]
    fn socks5_handshake_rejects_missing_noauth() {
        let (mut client, mut server) = tcp_pair();
        let t = thread::spawn(move || socks5_handshake(&mut server));

        // Client only offers username/password auth (0x02)
        client.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).unwrap();
        assert_eq!(resp, [0x05, 0xFF]);
        assert!(t.join().unwrap().is_err());
    }

    #[test]
    fn parse_forward_spec_variants() {
        assert_eq!(
            parse_forward_spec("8080:127.0.0.1:80").unwrap(),
            ("127.0.0.1:8080".into(), "127.0.0.1:80".into())
        );
        assert_eq!(
            parse_forward_spec("0.0.0.0:13389:10.0.0.5:3389").unwrap(),
            ("0.0.0.0:13389".into(), "10.0.0.5:3389".into())
        );
        assert_eq!(
            parse_forward_spec("[::1]:8080:[::1]:9090").unwrap(),
            ("[::1]:8080".into(), "[::1]:9090".into())
        );
        assert!(parse_forward_spec("bad").is_err());
        assert!(parse_forward_spec("8080:host:0").is_err());
    }

    #[test]
    fn bidirectional_pump_and_local_forward_roundtrip() {
        // Start a target TCP echo server that reads until EOF, transforms bytes, and replies.
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap().to_string();
        let target_thread = thread::spawn(move || {
            let (mut sock, _) = target_listener.accept().unwrap();
            let mut received = Vec::new();
            sock.read_to_end(&mut received).unwrap();
            sock.write_all(b"ECHO:").unwrap();
            sock.write_all(&received).unwrap();
            let _ = sock.shutdown(Shutdown::Write);
        });

        // Pair representing the local application <-> forwarder client
        let (mut app_side, fwd_local_side) = tcp_pair();
        // Pair representing forwarder client <-> agent server (framed tunnel transport)
        let (tunnel_client_side, tunnel_server_side) = tcp_pair();

        let target_for_agent = target_addr.clone();
        let agent_thread = thread::spawn(move || {
            let w = tunnel_server_side.try_clone().unwrap();
            handle_tcp_forward_io(tunnel_server_side, w, &target_for_agent, "test-peer", false);
        });

        let client_slot = Mutex::new(Some(tunnel_client_side));
        let fwd_target = target_addr.clone();
        let fwd_thread = thread::spawn(move || {
            handle_local_forward_conn(
                fwd_local_side,
                &fwd_target,
                &|requested| {
                    assert_eq!(requested, target_addr);
                    Ok(client_slot.lock().unwrap().take().unwrap())
                },
                false,
            )
            .unwrap();
        });

        // Send a payload larger than TUNNEL_CHUNK_SIZE, half-close write side, read full reply!
        let payload: Vec<u8> = (0..40_000usize).map(|i| (i % 251) as u8).collect();
        app_side.write_all(&payload).unwrap();
        app_side.shutdown(Shutdown::Write).unwrap();

        let mut reply = Vec::new();
        app_side.read_to_end(&mut reply).unwrap();
        drop(app_side);

        target_thread.join().unwrap();
        fwd_thread.join().unwrap();
        agent_thread.join().unwrap();

        assert_eq!(&reply[..5], b"ECHO:");
        assert_eq!(&reply[5..], payload.as_slice());
    }

    #[test]
    fn socks5_end_to_end_connect_and_refused_reply() {
        // 1. Successful SOCKS5 CONNECT via domain name "localhost" -> real target echo server
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let target_thread = thread::spawn(move || {
            let (mut sock, _) = target_listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).unwrap();
            sock.write_all(&buf[..n]).unwrap();
        });

        let (mut socks_client, socks_server) = tcp_pair();
        let (tunnel_client, tunnel_server) = tcp_pair();

        let agent_thread = thread::spawn(move || {
            let target = format!("127.0.0.1:{target_port}");
            let w = tunnel_server.try_clone().unwrap();
            handle_tcp_forward_io(tunnel_server, w, &target, "test-socks", false);
        });

        let slot = Mutex::new(Some(tunnel_client));
        let proxy_thread = thread::spawn(move || {
            handle_socks5_conn(
                socks_server,
                &|host_port| {
                    assert_eq!(host_port, format!("127.0.0.1:{target_port}"));
                    Ok(slot.lock().unwrap().take().unwrap())
                },
                false,
            )
            .unwrap();
        });

        // SOCKS5 greeting (methods: [0x02, 0x00])
        socks_client.write_all(&[0x05, 0x02, 0x02, 0x00]).unwrap();
        let mut method_sel = [0u8; 2];
        socks_client.read_exact(&mut method_sel).unwrap();
        assert_eq!(method_sel, [0x05, 0x00]);

        // SOCKS5 CONNECT to 127.0.0.1:target_port
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&target_port.to_be_bytes());
        socks_client.write_all(&req).unwrap();

        let mut rep = [0u8; 10];
        socks_client.read_exact(&mut rep).unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], SOCKS5_REP_OK);
        assert_eq!(rep[3], SOCKS5_ATYP_IPV4);

        socks_client.write_all(b"ping-over-socks5").unwrap();
        socks_client.shutdown(Shutdown::Write).unwrap();
        let mut echoed = Vec::new();
        socks_client.read_to_end(&mut echoed).unwrap();
        assert_eq!(echoed, b"ping-over-socks5");
        drop(socks_client);

        target_thread.join().unwrap();
        proxy_thread.join().unwrap();
        agent_thread.join().unwrap();

        // 2. Real server-side connect failure -> handle_tcp_forward_io sends FileErr -> SOCKS5 reply 0x05
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let (mut socks_client2, socks_server2) = tcp_pair();
        let (tunnel_client2, tunnel_server2) = tcp_pair();
        let closed_target = closed_addr.to_string();
        let agent_err_thread = thread::spawn(move || {
            let w = tunnel_server2.try_clone().unwrap();
            handle_tcp_forward_io(tunnel_server2, w, &closed_target, "test-refused", false);
        });
        let slot2 = Mutex::new(Some(tunnel_client2));
        let proxy_err_thread = thread::spawn(move || {
            let res = handle_socks5_conn(
                socks_server2,
                &|host_port| {
                    assert_eq!(host_port, format!("127.0.0.1:{}", closed_addr.port()));
                    Ok(slot2.lock().unwrap().take().unwrap())
                },
                false,
            );
            assert!(res.is_err());
        });

        socks_client2.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut ms2 = [0u8; 2];
        socks_client2.read_exact(&mut ms2).unwrap();
        assert_eq!(ms2, [0x05, 0x00]);

        // Use ATYP=Domain ("127.0.0.1") to also exercise domain-name CONNECT path end-to-end
        let dom = b"127.0.0.1";
        let mut req2 = vec![0x05, 0x01, 0x00, SOCKS5_ATYP_DOMAIN, dom.len() as u8];
        req2.extend_from_slice(dom);
        req2.extend_from_slice(&closed_addr.port().to_be_bytes());
        socks_client2.write_all(&req2).unwrap();

        let mut rep2 = [0u8; 10];
        socks_client2.read_exact(&mut rep2).unwrap();
        assert_eq!(rep2[0], 0x05);
        assert_eq!(rep2[1], SOCKS5_REP_CONN_REFUSED);
        proxy_err_thread.join().unwrap();
        agent_err_thread.join().unwrap();
    }
}
