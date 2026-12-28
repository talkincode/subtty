//! Minimal pure-userspace Subnetra Wire v1 Hub (no TUN driver, no root required).
//!
//! Forwards authenticated Wire v1 IPv4 packets directly between registered peers
//! over UDP. Designed for lightweight personal, AI-agent, and ad-hoc deployments
//! where deploying a full kernel-TUN `subnetrad` hub is unnecessary.
//!
//! Explicit scope boundary:
//! - No kernel TUN interface or host routing table modifications
//! - No L3/L4 ACL policy engine, Exit Node, or Subgrid UDS control socket
//! - Bounded peer table (default max 64 peers) with unique per-peer 256-bit PSKs
//!   and strict source-IP anti-spoofing enforcement.

use crate::config::{parse_ipv4_cidr, DEFAULT_HUB_ID};
use crate::netstack::tune_udp_socket;
use crate::wire::{
    current_boot_epoch, parse_psk_hex, psk_fingerprint, IngressKind, Key, WireLink, HEADER_LEN,
    MAX_PLAINTEXT, MAX_WIRE, TAG_LEN,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DEFAULT_HUB_LISTEN: &str = "0.0.0.0:18020";
pub const MAX_HUB_PEERS: usize = 64;

#[derive(Clone)]
pub struct HubPeerConfig {
    pub id: u16,
    pub ip: Ipv4Addr,
    pub psk: Key,
    pub name: Option<String>,
}

impl std::fmt::Debug for HubPeerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubPeerConfig")
            .field("id", &self.id)
            .field("ip", &self.ip)
            .field("psk_fp", &psk_fingerprint(&self.psk))
            .field("name", &self.name)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct HubConfig {
    pub listen: SocketAddr,
    pub hub_id: u16,
    pub obfuscate: bool,
    pub peers: Vec<HubPeerConfig>,
    pub debug: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HubFileConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default, alias = "local_id")]
    pub hub_id: Option<u16>,
    #[serde(default)]
    pub obfuscate: Option<bool>,
    #[serde(default)]
    pub debug: Option<bool>,
    #[serde(default)]
    pub peers: Vec<HubFilePeer>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HubFilePeer {
    pub id: u16,
    #[serde(default, alias = "overlay_ip")]
    pub ip: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    pub psk: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Default)]
pub struct HubStats {
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub keepalive_rx: AtomicU64,
    pub keepalive_tx: AtomicU64,
    pub rx_drop: AtomicU64,
    pub spoof_drop: AtomicU64,
    pub unroutable_drop: AtomicU64,
    pub offline_drop: AtomicU64,
}

impl HubConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.hub_id == 0 {
            return Err("hub_id must be non-zero".to_string());
        }
        if self.peers.is_empty() {
            return Err("hub requires at least one peer (--config or --peer)".to_string());
        }
        if self.peers.len() > MAX_HUB_PEERS {
            return Err(format!(
                "hub supports at most {MAX_HUB_PEERS} peers (got {}); use subnetrad for larger meshes",
                self.peers.len()
            ));
        }
        let mut seen_ids = HashSet::with_capacity(self.peers.len());
        let mut seen_ips = HashSet::with_capacity(self.peers.len());
        let mut seen_psks = HashSet::with_capacity(self.peers.len());
        for p in &self.peers {
            if p.id == 0 {
                return Err("peer id must be non-zero".to_string());
            }
            if p.id == self.hub_id {
                return Err(format!(
                    "peer id {} collides with hub_id {}",
                    p.id, self.hub_id
                ));
            }
            if !seen_ids.insert(p.id) {
                return Err(format!("duplicate peer id {}", p.id));
            }
            if p.ip.is_unspecified() || p.ip.is_multicast() || p.ip.is_broadcast() {
                return Err(format!("peer {} has invalid overlay IP {}", p.id, p.ip));
            }
            if !seen_ips.insert(p.ip) {
                return Err(format!("duplicate peer overlay IP {}", p.ip));
            }
            if !seen_psks.insert(p.psk) {
                return Err(format!(
                    "duplicate PSK detected on peer {} (every hub-spoke link must have a unique 256-bit PSK)",
                    p.id
                ));
            }
        }
        Ok(())
    }
}

/// Parse a CLI `--peer` specification: `ID:IP[/PREFIX]:PSK_HEX[:NAME]`.
pub fn parse_peer_spec(spec: &str) -> Result<HubPeerConfig, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 && parts.len() != 4 {
        return Err(format!(
            "invalid --peer '{spec}' (expected ID:IP[/PREFIX]:PSK_HEX[:NAME])"
        ));
    }
    let id: u16 = parts[0]
        .trim()
        .parse()
        .map_err(|_| format!("invalid peer id '{}' in --peer", parts[0]))?;
    let (ip, _) = parse_ipv4_cidr(parts[1].trim())?;
    let psk = parse_psk_hex(parts[2].trim())?;
    let name = parts
        .get(3)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(HubPeerConfig { id, ip, psk, name })
}

pub fn load_hub_file(path: &Path) -> Result<HubFileConfig, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read hub config {}: {e}", path.display()))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse hub config {}: {e}", path.display()))
}

/// Generate a cryptographically random 256-bit PSK formatted as 64 lowercase hex chars.
pub fn generate_psk_hex() -> Result<String, String> {
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    let mut out = String::with_capacity(64);
    for b in key {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

#[derive(Debug, Default)]
pub struct HubArgs {
    pub config_path: Option<String>,
    pub listen: Option<String>,
    pub hub_id: Option<u16>,
    pub obfuscate: Option<bool>,
    pub peers: Vec<String>,
    pub debug: bool,
}

impl HubConfig {
    pub fn resolve(args: HubArgs) -> Result<Self, String> {
        let fc = if let Some(ref p) = args.config_path {
            load_hub_file(Path::new(p))?
        } else {
            HubFileConfig::default()
        };

        let listen_str = args
            .listen
            .or(fc.listen)
            .unwrap_or_else(|| DEFAULT_HUB_LISTEN.to_string());
        let listen: SocketAddr = listen_str
            .parse()
            .map_err(|_| format!("invalid --listen address '{listen_str}' (expected IP:PORT)"))?;

        let hub_id = args.hub_id.or(fc.hub_id).unwrap_or(DEFAULT_HUB_ID);
        let obfuscate = args.obfuscate.or(fc.obfuscate).unwrap_or(true);
        let debug = args.debug || fc.debug.unwrap_or(false);

        let mut peers = Vec::new();
        for fp in fc.peers {
            let ip_str = fp
                .ip
                .or_else(|| fp.allowed_ips.first().cloned())
                .ok_or_else(|| format!("peer {} in config is missing 'ip'", fp.id))?;
            let (ip, _) = parse_ipv4_cidr(&ip_str)?;
            let psk = parse_psk_hex(&fp.psk)?;
            peers.push(HubPeerConfig {
                id: fp.id,
                ip,
                psk,
                name: fp.name,
            });
        }
        for spec in args.peers {
            peers.push(parse_peer_spec(&spec)?);
        }

        let cfg = Self {
            listen,
            hub_id,
            obfuscate,
            peers,
            debug,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

struct PeerState {
    config: HubPeerConfig,
    link: WireLink,
    endpoint: Option<SocketAddr>,
    last_seen: Option<Instant>,
}

/// Run the pure-userspace Wire v1 Hub until `shutdown` becomes true.
pub fn run_hub_with_shutdown(
    cfg: &HubConfig,
    shutdown: Arc<AtomicBool>,
    stats: Arc<HubStats>,
    bound_tx: Option<Sender<SocketAddr>>,
) -> Result<(), String> {
    cfg.validate()?;
    let boot_epoch = current_boot_epoch()?;

    let udp = UdpSocket::bind(cfg.listen)
        .map_err(|e| format!("failed to bind hub UDP {}: {e}", cfg.listen))?;
    let local_addr = udp
        .local_addr()
        .map_err(|e| format!("failed to query hub local addr: {e}"))?;
    let (rcvbuf, sndbuf) = tune_udp_socket(&udp);
    udp.set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|e| format!("failed to set hub UDP read timeout: {e}"))?;

    if let Some(tx) = bound_tx {
        let _ = tx.send(local_addr);
    }

    let mut peers: Vec<PeerState> = Vec::with_capacity(cfg.peers.len());
    let mut id_to_idx: HashMap<u16, usize> = HashMap::with_capacity(cfg.peers.len());
    let mut ip_to_idx: HashMap<Ipv4Addr, usize> = HashMap::with_capacity(cfg.peers.len());
    let mut ep_to_idx: HashMap<SocketAddr, usize> = HashMap::with_capacity(cfg.peers.len());

    for (idx, p) in cfg.peers.iter().enumerate() {
        // Symmetric Wire v1 link from hub perspective: local_id = hub_id, remote = peer.id.
        let link = WireLink::new(&p.psk, cfg.hub_id, p.id, cfg.obfuscate, boot_epoch)?;
        id_to_idx.insert(p.id, idx);
        ip_to_idx.insert(p.ip, idx);
        peers.push(PeerState {
            config: p.clone(),
            link,
            endpoint: None,
            last_seen: None,
        });
    }

    eprintln!(
        "subtty hub v{} listening on udp://{} (hub_id={}, peers={}, obfuscate={})",
        env!("CARGO_PKG_VERSION"),
        local_addr,
        cfg.hub_id,
        peers.len(),
        cfg.obfuscate
    );
    if cfg.debug {
        eprintln!("[DEBUG] hub UDP buffers: SO_RCVBUF={rcvbuf:?}, SO_SNDBUF={sndbuf:?}");
        for p in &peers {
            let label = p.config.name.as_deref().unwrap_or("-");
            eprintln!(
                "[DEBUG]   peer id={} ip={} name={} psk_fp={}",
                p.config.id,
                p.config.ip,
                label,
                psk_fingerprint(&p.config.psk)
            );
        }
    }

    let mut rx_buf = [0u8; MAX_WIRE];
    let mut plain_buf = Vec::with_capacity(MAX_PLAINTEXT);
    let mut tx_buf = Vec::with_capacity(MAX_WIRE);

    while !shutdown.load(Ordering::Relaxed) {
        let (n, src) = match udp.recv_from(&mut rx_buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => {
                if cfg.debug {
                    eprintln!("[WARN] hub recv_from error: {e}");
                }
                continue;
            }
        };

        let datagram = &rx_buf[..n];
        let mut matched: Option<(usize, IngressKind)> = None;

        if !cfg.obfuscate {
            if datagram.len() >= HEADER_LEN + TAG_LEN {
                let key_id = u16::from_le_bytes([datagram[2], datagram[3]]);
                if let Some(&idx) = id_to_idx.get(&key_id) {
                    if let Some(kind) = peers[idx].link.decode_ingress_into(datagram, &mut plain_buf)
                    {
                        matched = Some((idx, kind));
                    }
                }
            }
        } else {
            // Fast path: O(1) lookup by last-known UDP endpoint.
            let cached_idx = ep_to_idx.get(&src).copied();
            if let Some(idx) = cached_idx {
                if let Some(kind) = peers[idx].link.decode_ingress_into(datagram, &mut plain_buf) {
                    matched = Some((idx, kind));
                }
            }
            // Fallback: scan remaining peers (first contact or NAT rebinding).
            if matched.is_none() {
                for (idx, p) in peers.iter_mut().enumerate() {
                    if Some(idx) == cached_idx {
                        continue;
                    }
                    if let Some(kind) = p.link.decode_ingress_into(datagram, &mut plain_buf) {
                        matched = Some((idx, kind));
                        break;
                    }
                }
            }
        }

        let Some((src_idx, kind)) = matched else {
            stats.rx_drop.fetch_add(1, Ordering::Relaxed);
            continue;
        };

        // Learn/update peer UDP endpoint for NAT traversal.
        let prev_ep = peers[src_idx].endpoint;
        if prev_ep != Some(src) {
            if let Some(old) = prev_ep {
                if ep_to_idx.get(&old) == Some(&src_idx) {
                    ep_to_idx.remove(&old);
                }
            }
            peers[src_idx].endpoint = Some(src);
            ep_to_idx.insert(src, src_idx);
            if cfg.debug {
                eprintln!(
                    "[INFO] peer id={} ({}) endpoint -> {}",
                    peers[src_idx].config.id, peers[src_idx].config.ip, src
                );
            }
        }
        peers[src_idx].last_seen = Some(Instant::now());

        match kind {
            IngressKind::Keepalive => {
                stats.keepalive_rx.fetch_add(1, Ordering::Relaxed);
                if let Ok(ka) = peers[src_idx].link.encode_keepalive() {
                    if udp.send_to(&ka, src).is_ok() {
                        stats.keepalive_tx.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            IngressKind::Data => {
                stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                if plain_buf.len() < 20 || (plain_buf[0] >> 4) != 4 {
                    stats.rx_drop.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let src_ip = Ipv4Addr::new(plain_buf[12], plain_buf[13], plain_buf[14], plain_buf[15]);
                let dst_ip = Ipv4Addr::new(plain_buf[16], plain_buf[17], plain_buf[18], plain_buf[19]);

                // Anti-spoofing: inner IPv4 source must match the authenticated peer's assigned IP.
                if src_ip != peers[src_idx].config.ip {
                    stats.spoof_drop.fetch_add(1, Ordering::Relaxed);
                    if cfg.debug {
                        eprintln!(
                            "[WARN] dropped spoofed packet from peer id={}: src_ip={} != assigned {}",
                            peers[src_idx].config.id, src_ip, peers[src_idx].config.ip
                        );
                    }
                    continue;
                }

                let Some(&dst_idx) = ip_to_idx.get(&dst_ip) else {
                    stats.unroutable_drop.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if dst_idx == src_idx {
                    stats.unroutable_drop.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                let Some(dst_ep) = peers[dst_idx].endpoint else {
                    stats.offline_drop.fetch_add(1, Ordering::Relaxed);
                    continue;
                };

                if peers[dst_idx]
                    .link
                    .encode_data_into(&plain_buf, &mut tx_buf)
                    .is_ok()
                    && udp.send_to(&tx_buf, dst_ep).is_ok()
                {
                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    if cfg.debug {
        eprintln!("[INFO] hub shutting down cleanly");
    }
    Ok(())
}

/// Run the hub in the foreground until terminated.
pub fn run_hub(cfg: &HubConfig) -> Result<(), String> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(HubStats::default());
    run_hub_with_shutdown(cfg, shutdown, stats, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_psk(byte: u8) -> Key {
        [byte; 32]
    }

    #[test]
    fn validate_rejects_duplicate_psk_id_and_ip() {
        let base = HubConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            hub_id: 1,
            obfuscate: true,
            peers: vec![
                HubPeerConfig {
                    id: 2,
                    ip: Ipv4Addr::new(10, 70, 0, 2),
                    psk: sample_psk(0x11),
                    name: Some("client".into()),
                },
                HubPeerConfig {
                    id: 10,
                    ip: Ipv4Addr::new(10, 70, 0, 10),
                    psk: sample_psk(0x22),
                    name: Some("agent".into()),
                },
            ],
            debug: false,
        };
        assert!(base.validate().is_ok());

        let mut dup_psk = base.clone();
        dup_psk.peers[1].psk = sample_psk(0x11);
        assert!(dup_psk.validate().unwrap_err().contains("duplicate PSK"));

        let mut dup_id = base.clone();
        dup_id.peers[1].id = 2;
        assert!(dup_id.validate().unwrap_err().contains("duplicate peer id"));

        let mut dup_ip = base.clone();
        dup_ip.peers[1].ip = Ipv4Addr::new(10, 70, 0, 2);
        assert!(dup_ip
            .validate()
            .unwrap_err()
            .contains("duplicate peer overlay IP"));

        let mut hub_collision = base.clone();
        hub_collision.peers[0].id = 1;
        assert!(hub_collision
            .validate()
            .unwrap_err()
            .contains("collides with hub_id"));
    }

    #[test]
    fn parse_peer_spec_accepts_cidr_and_optional_name() {
        let psk = "11".repeat(32);
        let p = parse_peer_spec(&format!("10:10.70.0.10/24:{psk}:win-office")).unwrap();
        assert_eq!(p.id, 10);
        assert_eq!(p.ip, Ipv4Addr::new(10, 70, 0, 10));
        assert_eq!(p.name.as_deref(), Some("win-office"));
    }

    #[test]
    fn generate_psk_hex_produces_valid_unique_keys() {
        let a = generate_psk_hex().unwrap();
        let b = generate_psk_hex().unwrap();
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert_ne!(a, b);
        assert!(parse_psk_hex(&a).is_ok());
        assert!(parse_psk_hex(&b).is_ok());
    }
}
