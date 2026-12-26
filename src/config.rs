//! Configuration model supporting:
//!   1. Pure parameterized CLI startup (no config file required)
//!   2. Optional JSON config file (compatible with Subnetra spoke `config.json`)
//!   3. Debug runtime status banner (prints safe metadata + PSK fingerprint, never secrets)

use crate::pty::default_shell;
use crate::wire::{
    derive_default_auth_key, derive_token_auth_key, parse_psk_hex, psk_fingerprint, Key,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

pub const DEFAULT_LISTEN_PORT: u16 = 2222;
pub const DEFAULT_MTU: usize = 1380;
pub const DEFAULT_KEEPALIVE_SECS: u64 = 15;
pub const DEFAULT_HUB_ID: u16 = 1;

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub hub_addr: SocketAddr,
    pub hub_id: u16,
    pub local_id: u16,
    pub overlay_ip: Ipv4Addr,
    pub overlay_prefix: u8,
    pub psk: Key,
    pub psk_hex_for_save: Option<String>,
    pub auth_key: Key,
    pub auth_mode: &'static str,
    pub token_for_save: Option<String>,
    pub listen_port: u16,
    pub mtu: usize,
    pub obfuscate: bool,
    pub keepalive_secs: u64,
    pub shell: String,
    pub audit_log: Option<PathBuf>,
    pub debug: bool,
    pub service_run: bool,
    pub config_source: String,
}

/// JSON file schema — accepts both native `subtty` fields and standard Subnetra spoke `config.json`.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct FileConfig {
    #[serde(default)]
    pub hub: Option<String>,
    #[serde(default)]
    pub hub_id: Option<u16>,
    #[serde(default)]
    pub local_id: Option<u16>,
    #[serde(default)]
    pub local_tun_ip: Option<String>,
    #[serde(default)]
    pub overlay_ip: Option<String>,
    #[serde(default)]
    pub psk: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub mtu: Option<usize>,
    #[serde(default)]
    pub obfuscate: Option<bool>,
    #[serde(default)]
    pub keepalive_secs: Option<u64>,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub audit_log: Option<String>,
    #[serde(default)]
    pub debug: Option<bool>,
    /// Compatibility with Subnetra spoke `config.json` `peers: [{ id, endpoint, psk }]`
    #[serde(default)]
    pub peers: Vec<SubnetraPeerEntry>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct SubnetraPeerEntry {
    pub id: u16,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub psk: Option<String>,
}

pub fn load_file_config(path: &Path) -> Result<FileConfig, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse config {}: {e}", path.display()))
}

pub fn save_file_config(path: &Path, cfg: &AgentConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }
    let fc = FileConfig {
        hub: Some(cfg.hub_addr.to_string()),
        hub_id: Some(cfg.hub_id),
        local_id: Some(cfg.local_id),
        local_tun_ip: None,
        overlay_ip: Some(format!("{}/{}", cfg.overlay_ip, cfg.overlay_prefix)),
        psk: cfg.psk_hex_for_save.clone(),
        token: cfg.token_for_save.clone(),
        listen_port: Some(cfg.listen_port),
        mtu: Some(cfg.mtu),
        obfuscate: Some(cfg.obfuscate),
        keepalive_secs: Some(cfg.keepalive_secs),
        shell: Some(cfg.shell.clone()),
        audit_log: cfg.audit_log.as_ref().map(|p| p.display().to_string()),
        debug: Some(cfg.debug),
        peers: Vec::new(),
    };
    let json = serde_json::to_string_pretty(&fc)
        .map_err(|e| format!("failed to serialize config: {e}"))?;
    fs::write(path, json).map_err(|e| format!("failed to write {}: {e}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

/// Parse `"10.70.0.10/24"` or `"10.70.0.10"` (defaults prefix to `/24`).
pub fn parse_ipv4_cidr(s: &str) -> Result<(Ipv4Addr, u8), String> {
    if let Some((ip_s, pfx_s)) = s.split_once('/') {
        let ip: Ipv4Addr = ip_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid IPv4 address '{ip_s}'"))?;
        let pfx: u8 = pfx_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid CIDR prefix '{pfx_s}'"))?;
        if pfx == 0 || pfx > 32 {
            return Err(format!("CIDR prefix must be in 1..=32 (got {pfx})"));
        }
        Ok((ip, pfx))
    } else {
        let ip: Ipv4Addr = s
            .trim()
            .parse()
            .map_err(|_| format!("invalid IPv4 address '{s}'"))?;
        Ok((ip, 24))
    }
}

/// Build an `AgentConfig` by merging optional `FileConfig` + CLI overrides.
#[derive(Debug, Default)]
pub struct AgentArgs {
    pub config_path: Option<String>,
    pub hub: Option<String>,
    pub hub_id: Option<u16>,
    pub local_id: Option<u16>,
    pub overlay_ip: Option<String>,
    pub psk: Option<String>,
    pub prompt_psk: bool,
    pub token: Option<String>,
    pub listen_port: Option<u16>,
    pub mtu: Option<usize>,
    pub obfuscate: Option<bool>,
    pub keepalive_secs: Option<u64>,
    pub shell: Option<String>,
    pub audit_log: Option<String>,
    pub debug: bool,
    pub service_run: bool,
}

impl AgentConfig {
    pub fn resolve(args: AgentArgs, allow_prompt: bool) -> Result<Self, String> {
        let (fc, source) = if let Some(ref p) = args.config_path {
            (load_file_config(Path::new(p))?, format!("file:{p}"))
        } else {
            (FileConfig::default(), "cli-only".to_string())
        };

        let first_peer = fc.peers.first();

        let hub_str = args
            .hub
            .or(fc.hub)
            .or_else(|| first_peer.and_then(|p| p.endpoint.clone()))
            .ok_or_else(|| "missing --hub <ip:port> (or config file)".to_string())?;
        let hub_addr: SocketAddr = hub_str
            .parse()
            .map_err(|_| format!("invalid --hub socket address '{hub_str}' (expected IP:PORT)"))?;

        let hub_id = args
            .hub_id
            .or(fc.hub_id)
            .or_else(|| first_peer.map(|p| p.id))
            .unwrap_or(DEFAULT_HUB_ID);

        let local_id = args
            .local_id
            .or(fc.local_id)
            .ok_or_else(|| "missing --id <1..65535> (local Subnetra mesh node id)".to_string())?;
        if local_id == 0 || hub_id == 0 {
            return Err("--id and --hub-id must be non-zero".to_string());
        }

        let ip_str = args
            .overlay_ip
            .or(fc.overlay_ip)
            .or(fc.local_tun_ip)
            .ok_or_else(|| "missing --ip <ipv4[/prefix]> (e.g. 10.70.0.10/24)".to_string())?;
        let (overlay_ip, overlay_prefix) = parse_ipv4_cidr(&ip_str)?;

        let env_psk = std::env::var("SUBTTY_PSK").ok().filter(|s| !s.trim().is_empty());
        let raw_psk = if args.prompt_psk {
            None
        } else {
            args.psk
                .filter(|s| s != "-" && !s.trim().is_empty())
                .or(env_psk)
                .or(fc.psk)
                .or_else(|| first_peer.and_then(|p| p.psk.clone()))
        };

        let psk_hex = match raw_psk {
            Some(s) => s,
            None => {
                if !allow_prompt || args.service_run {
                    return Err(
                        "missing PSK (provide --psk, SUBTTY_PSK env, or config file)".to_string()
                    );
                }
                let wait_msg = if args.prompt_psk {
                    None
                } else {
                    Some("No --psk provided. Press Enter to input PSK securely (hidden)... ")
                };
                crate::prompt::prompt_secret(wait_msg, "Enter PSK (64-hex, hidden): ")
                    .map_err(|e| format!("failed to read PSK from console: {e}"))?
            }
        };
        let psk = parse_psk_hex(&psk_hex)?;

        let env_token = std::env::var("SUBTTY_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let token_opt = args.token.or(env_token).or(fc.token).filter(|s| !s.is_empty());
        let (auth_key, auth_mode) = match &token_opt {
            Some(tok) => (derive_token_auth_key(tok), "explicit-token"),
            None => (derive_default_auth_key(&psk), "psk-derived"),
        };

        let listen_port = args
            .listen_port
            .or(fc.listen_port)
            .unwrap_or(DEFAULT_LISTEN_PORT);
        let mtu = args.mtu.or(fc.mtu).unwrap_or(DEFAULT_MTU);
        if !(576..=1452).contains(&mtu) {
            return Err(format!("--mtu must be in 576..=1452 (got {mtu})"));
        }
        let obfuscate = args.obfuscate.or(fc.obfuscate).unwrap_or(true);
        let keepalive_secs = args
            .keepalive_secs
            .or(fc.keepalive_secs)
            .unwrap_or(DEFAULT_KEEPALIVE_SECS);
        let shell = args
            .shell
            .or(fc.shell)
            .unwrap_or_else(|| default_shell().to_string());
        let audit_log = args
            .audit_log
            .or(fc.audit_log)
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let debug = args.debug || fc.debug.unwrap_or(false);

        Ok(Self {
            hub_addr,
            hub_id,
            local_id,
            overlay_ip,
            overlay_prefix,
            psk,
            psk_hex_for_save: Some(psk_hex.trim().to_string()),
            auth_key,
            auth_mode,
            token_for_save: token_opt,
            listen_port,
            mtu,
            obfuscate,
            keepalive_secs,
            shell,
            audit_log,
            debug,
            service_run: args.service_run,
            config_source: source,
        })
    }

    /// Print startup runtime status banner (called immediately in `--debug` mode).
    pub fn print_status_banner(&self, boot_epoch: u64) {
        let mode = if self.service_run {
            "windows-service"
        } else {
            "interactive"
        };
        let fp = psk_fingerprint(&self.psk);
        eprintln!("================ subtty runtime status ================");
        eprintln!("  version       : {} ({}/{})", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH);
        eprintln!("  pid / mode    : {} / {}", std::process::id(), mode);
        eprintln!("  config source : {}", self.config_source);
        eprintln!("  hub endpoint  : {} (hub_id={})", self.hub_addr, self.hub_id);
        eprintln!("  local node    : id={} overlay={}/{}", self.local_id, self.overlay_ip, self.overlay_prefix);
        eprintln!("  wire v1       : obfuscate={} mtu={} keepalive={}s epoch={}", self.obfuscate, self.mtu, self.keepalive_secs, boot_epoch);
        eprintln!("  psk fp        : {} (hidden)", fp);
        eprintln!("  tty listener  : {}:{} (userspace TCP, zero-driver)", self.overlay_ip, self.listen_port);
        eprintln!("  auth / shell  : {} / {}", self.auth_mode, self.shell);
        if let Some(ref p) = self.audit_log {
            eprintln!("  audit log     : {}", p.display());
        }
        eprintln!("=======================================================");
    }
}
