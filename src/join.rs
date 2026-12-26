//! Subgrid pre-auth enrollment (`subtty join`) — 100% protocol-compatible with
//! `subgrid-server`'s `POST /api/v1/enroll` endpoint (`crates/subgrid-server/src/http_m3.rs`).
//!
//! Design goals:
//!   - Zero extra Cargo dependencies (uses only `std`, `serde`, `serde_json`, `subtle`).
//!   - Pure-Rust HTTP/1.1 client over `std::net::TcpStream` for `http://` (including
//!     `Transfer-Encoding: chunked` support and strict header/body caps).
//!   - System `curl` / `curl.exe` fallback for `https://` with secrets passed via
//!     `--config -` on stdin (never exposed in process argv / shell history).
//!   - Verifies `SignedSyncEnvelope` schema, freshness, `key_id`, optional pinned
//!     `--hub-pubkey`, and canonical `config_sha256` before writing `0600` config.
//!   - Never prints raw PSKs, pre-auth tokens, or sync tokens.

use crate::config::{
    parse_ipv4_cidr, save_file_config, AgentConfig, DEFAULT_HUB_ID, DEFAULT_KEEPALIVE_SECS,
    DEFAULT_LISTEN_PORT, DEFAULT_MTU,
};
use crate::pty::default_shell;
use crate::service::{
    default_service_config_path, execute_service_action, ServiceAction, DEFAULT_SERVICE_NAME,
};
use crate::wire::{
    derive_default_auth_key, derive_token_auth_key, parse_psk_hex, psk_fingerprint,
};
use serde::{Deserialize, Serialize};
use std::env;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const ENROLL_ENDPOINT_PATH: &str = "/api/v1/enroll";
pub const SYNC_ENVELOPE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_JOIN_TIMEOUT_SECS: u64 = 30;
const MAX_NODE_NAME_LEN: usize = 32;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MIN_SANE_UNIX_TIME: i64 = 1_700_000_000;

/// CLI and programmatic options for `subtty join`.
#[derive(Clone)]
pub struct JoinArgs {
    /// Subgrid control-plane base URL (`http://...` or `https://...`).
    pub server: String,
    /// Scoped pre-auth enrollment token (`sg_enroll_...`), passed as `Authorization: Bearer`.
    pub token: String,
    /// Optional node name (`[a-z][a-z0-9-_]{0,31}`, not `hub`). Defaults to sanitized hostname.
    pub name: Option<String>,
    /// Optional human-readable display name sent to Subgrid.
    pub display_name: Option<String>,
    /// Optional Subgrid node type (`general_host`, `network_device`, `edge_node`).
    /// Omitted by default so `subgrid-server` inherits the pre-auth token's scope.
    pub node_type: Option<String>,
    /// Optional Subgrid LAN group ID.
    pub lan_group_id: Option<String>,
    /// Optional hub ID:
    ///   - If numeric (`1..=65535`), overrides the Subnetra mesh `hub_id` in `AgentConfig`.
    ///   - Otherwise treated as a Subgrid hub ID slug and verified against the enrolled hub.
    pub hub_id: Option<String>,
    /// Userspace TCP listen port on the overlay IP (default: 2222).
    pub listen_port: Option<u16>,
    /// Optional inner IPv4 MTU override (`576..=1452`). Defaults to server-assigned MTU.
    pub mtu: Option<usize>,
    /// Optional Wire v1 header obfuscation override. Defaults to server-assigned setting.
    pub obfuscate: Option<bool>,
    /// Optional NAT keepalive interval in seconds (default: 15).
    pub keepalive_secs: Option<u64>,
    /// Optional shell binary override.
    pub shell: Option<String>,
    /// Optional separate subtty app-layer auth token (saved in `FileConfig.token`).
    pub auth_token: Option<String>,
    /// Output config file path. Defaults to platform service path with `--install-service`,
    /// or `./subtty.json` otherwise.
    pub config_path: Option<PathBuf>,
    /// Install and start the platform background service after enrollment.
    pub install_service: bool,
    /// Platform service name when `--install-service` is used (default: `subtty`).
    pub service_name: String,
    /// Optional pinned Subgrid Hub Ed25519 public key (64 hex chars) to verify against
    /// `signed_config.public_key`.
    pub hub_pubkey: Option<String>,
    /// Optional PEM CA certificate path for HTTPS verification via system `curl`.
    pub ca_cert: Option<PathBuf>,
    /// Allow insecure TLS certificates (`curl -k`) for self-signed lab servers.
    pub insecure: bool,
    /// HTTP request timeout in seconds (default: 30).
    pub timeout_secs: u64,
    /// Print safe machine-readable JSON summary instead of human-readable text.
    pub json_output: bool,
    /// Print diagnostic details (never prints secrets).
    pub debug: bool,
}

impl Default for JoinArgs {
    fn default() -> Self {
        Self {
            server: String::new(),
            token: String::new(),
            name: None,
            display_name: None,
            node_type: None,
            lan_group_id: None,
            hub_id: None,
            listen_port: None,
            mtu: None,
            obfuscate: None,
            keepalive_secs: None,
            shell: None,
            auth_token: None,
            config_path: None,
            install_service: false,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            hub_pubkey: None,
            ca_cert: None,
            insecure: false,
            timeout_secs: DEFAULT_JOIN_TIMEOUT_SECS,
            json_output: false,
            debug: false,
        }
    }
}

impl fmt::Debug for JoinArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinArgs")
            .field("server", &self.server)
            .field("token", &"[REDACTED]")
            .field("name", &self.name)
            .field("display_name", &self.display_name)
            .field("node_type", &self.node_type)
            .field("lan_group_id", &self.lan_group_id)
            .field("hub_id", &self.hub_id)
            .field("listen_port", &self.listen_port)
            .field("mtu", &self.mtu)
            .field("obfuscate", &self.obfuscate)
            .field("keepalive_secs", &self.keepalive_secs)
            .field("shell", &self.shell)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("config_path", &self.config_path)
            .field("install_service", &self.install_service)
            .field("service_name", &self.service_name)
            .field("hub_pubkey", &self.hub_pubkey)
            .field("ca_cert", &self.ca_cert)
            .field("insecure", &self.insecure)
            .field("timeout_secs", &self.timeout_secs)
            .field("json_output", &self.json_output)
            .field("debug", &self.debug)
            .finish()
    }
}

/// Verified enrollment payload returned before writing disk config or installing a service.
#[derive(Clone)]
pub struct EnrolledNode {
    pub node_id: String,
    pub node_name: String,
    pub node_type: String,
    pub subgrid_hub_id: String,
    pub hub_key_id: Option<String>,
    pub hub_public_key: Option<String>,
    pub config_version: Option<i64>,
    pub hub_revision: Option<i64>,
    pub psk_fingerprint: String,
    pub agent_config: AgentConfig,
    sync_token: Option<String>,
}

impl EnrolledNode {
    pub fn has_sync_token(&self) -> bool {
        self.sync_token.as_ref().is_some_and(|s| !s.is_empty())
    }
}

impl fmt::Debug for EnrolledNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrolledNode")
            .field("node_id", &self.node_id)
            .field("node_name", &self.node_name)
            .field("node_type", &self.node_type)
            .field("subgrid_hub_id", &self.subgrid_hub_id)
            .field("hub_key_id", &self.hub_key_id)
            .field("hub_public_key", &self.hub_public_key)
            .field("config_version", &self.config_version)
            .field("hub_revision", &self.hub_revision)
            .field("psk_fingerprint", &self.psk_fingerprint)
            .field("local_id", &self.agent_config.local_id)
            .field("hub_id", &self.agent_config.hub_id)
            .field("hub_addr", &self.agent_config.hub_addr)
            .field(
                "overlay",
                &format!(
                    "{}/{}",
                    self.agent_config.overlay_ip, self.agent_config.overlay_prefix
                ),
            )
            .field("listen_port", &self.agent_config.listen_port)
            .field("sync_token", &self.sync_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Completed result of `execute_join` (all secrets redacted in `Debug`).
#[derive(Clone)]
pub struct JoinResult {
    pub node_id: String,
    pub node_name: String,
    pub node_type: String,
    pub subgrid_hub_id: String,
    pub hub_key_id: Option<String>,
    pub hub_public_key: Option<String>,
    pub config_version: Option<i64>,
    pub hub_revision: Option<i64>,
    pub psk_fingerprint: String,
    pub config_path: PathBuf,
    pub service_installed: bool,
    pub service_started: bool,
    pub agent_config: AgentConfig,
    sync_token: Option<String>,
}

impl JoinResult {
    pub fn has_sync_token(&self) -> bool {
        self.sync_token.as_ref().is_some_and(|s| !s.is_empty())
    }
}

impl fmt::Debug for JoinResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinResult")
            .field("node_id", &self.node_id)
            .field("node_name", &self.node_name)
            .field("node_type", &self.node_type)
            .field("subgrid_hub_id", &self.subgrid_hub_id)
            .field("hub_key_id", &self.hub_key_id)
            .field("hub_public_key", &self.hub_public_key)
            .field("config_version", &self.config_version)
            .field("hub_revision", &self.hub_revision)
            .field("psk_fingerprint", &self.psk_fingerprint)
            .field("config_path", &self.config_path)
            .field("service_installed", &self.service_installed)
            .field("service_started", &self.service_started)
            .field("local_id", &self.agent_config.local_id)
            .field("hub_id", &self.agent_config.hub_id)
            .field("hub_addr", &self.agent_config.hub_addr)
            .field(
                "overlay",
                &format!(
                    "{}/{}",
                    self.agent_config.overlay_ip, self.agent_config.overlay_prefix
                ),
            )
            .field("listen_port", &self.agent_config.listen_port)
            .field("sync_token", &self.sync_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Print usage help for `subtty join`.
pub fn print_join_usage() {
    eprintln!(
        r#"subtty join — Enroll this host with a Subgrid control plane using a pre-auth token

USAGE:
  subtty join --server <URL> --token <PREAUTH_TOKEN> [OPTIONS]

REQUIRED:
  --server <URL>           Subgrid control-plane base URL (http:// or https://;
                           or set SUBTTY_SERVER env var)
  --token <TOKEN>          Scoped Subgrid pre-auth enrollment token (sg_enroll_...;
                           or set SUBTTY_JOIN_TOKEN env var)

OPTIONS:
  --name <HOSTNAME>        Node name ([a-z][a-z0-9-_]{{0,31}}, default: sanitized hostname)
  --hub-id <ID>            Numeric Subnetra hub mesh ID override (1..65535) or
                           Subgrid hub slug to verify against the server response
  --port <PORT>            Userspace TCP listen port on overlay IP (default: 2222)
  --config <FILE>          Output JSON config path (default: service config path with
                           --install-service, or ./subtty.json otherwise)
  --install-service        Install and start background service after saving config
  --service-name <NAME>    Background service name (default: subtty)
  --node-type <TYPE>       Optional Subgrid node type (general_host|network_device|edge_node;
                           omit to inherit the pre-auth token's scope)
  --display-name <NAME>    Optional display name shown in Subgrid console
  --lan-group <ID>         Optional Subgrid LAN group ID
  --mtu <576..1452>        Override inner IPv4 MTU (default: server-assigned MTU)
  --obfuscate <true|false> Override Wire v1 header obfuscation
  --keepalive <SECS>       NAT keepalive interval in seconds (default: 15)
  --shell <PATH>           Shell binary for remote sessions
  --auth-token <SECRET>    Optional separate subtty app-layer auth token
  --hub-pubkey <64-HEX>    Pin and verify Subgrid Hub Ed25519 public key
  --ca-cert <PEM_PATH>     PEM CA certificate for HTTPS verification (via curl)
  --insecure               Skip TLS certificate verification for self-signed HTTPS labs
  --timeout <SECS>         HTTP request timeout in seconds (default: 30)
  --json                   Print safe JSON enrollment summary (never prints PSK/tokens)
  --debug                  Print diagnostic logs (never prints PSK/tokens)
  -h, --help               Show this help
"#
    );
}

fn parse_bool_flag(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean '{s}' (expected true/false)")),
    }
}

/// Parse CLI arguments for `subtty join` (without leading `"join"` subcommand token).
pub fn parse_join_args(args: &[String]) -> Result<JoinArgs, String> {
    let mut out = JoinArgs::default();
    let mut server_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag {
            "--server" => server_opt = Some(next_val(&mut i, flag)?),
            "--token" => token_opt = Some(next_val(&mut i, flag)?),
            "--name" => out.name = Some(next_val(&mut i, flag)?),
            "--display-name" => out.display_name = Some(next_val(&mut i, flag)?),
            "--node-type" => out.node_type = Some(next_val(&mut i, flag)?),
            "--lan-group" => out.lan_group_id = Some(next_val(&mut i, flag)?),
            "--hub-id" => out.hub_id = Some(next_val(&mut i, flag)?),
            "--port" | "-p" => {
                let v = next_val(&mut i, flag)?;
                let port: u16 = v
                    .parse()
                    .map_err(|_| format!("invalid --port '{v}'"))?;
                if port == 0 {
                    return Err("--port must be in 1..=65535".to_string());
                }
                out.listen_port = Some(port);
            }
            "--mtu" => {
                let v = next_val(&mut i, flag)?;
                let mtu: usize = v.parse().map_err(|_| format!("invalid --mtu '{v}'"))?;
                if !(576..=1452).contains(&mtu) {
                    return Err(format!("--mtu must be in 576..=1452 (got {mtu})"));
                }
                out.mtu = Some(mtu);
            }
            "--obfuscate" => {
                let v = next_val(&mut i, flag)?;
                out.obfuscate = Some(parse_bool_flag(&v)?);
            }
            "--keepalive" => {
                let v = next_val(&mut i, flag)?;
                out.keepalive_secs = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --keepalive '{v}'"))?,
                );
            }
            "--shell" => out.shell = Some(next_val(&mut i, flag)?),
            "--auth-token" => out.auth_token = Some(next_val(&mut i, flag)?),
            "--config" | "-c" => out.config_path = Some(PathBuf::from(next_val(&mut i, flag)?)),
            "--install-service" => out.install_service = true,
            "--service-name" => out.service_name = next_val(&mut i, flag)?,
            "--hub-pubkey" => out.hub_pubkey = Some(next_val(&mut i, flag)?),
            "--ca-cert" => out.ca_cert = Some(PathBuf::from(next_val(&mut i, flag)?)),
            "--insecure" => out.insecure = true,
            "--timeout" => {
                let v = next_val(&mut i, flag)?;
                let secs: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --timeout '{v}'"))?;
                if secs == 0 {
                    return Err("--timeout must be >= 1".to_string());
                }
                out.timeout_secs = secs;
            }
            "--json" => out.json_output = true,
            "--debug" | "-d" => out.debug = true,
            other => return Err(format!("unknown join option '{other}'")),
        }
        i += 1;
    }

    let server = server_opt
        .or_else(|| env::var("SUBTTY_SERVER").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing --server <url> (or SUBTTY_SERVER env var)".to_string())?;
    let token = token_opt
        .or_else(|| env::var("SUBTTY_JOIN_TOKEN").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing --token <preauth_token> (or SUBTTY_JOIN_TOKEN env var)".to_string())?;

    if let Some(ref nt) = out.node_type {
        if !matches!(nt.as_str(), "general_host" | "network_device" | "edge_node") {
            return Err(format!(
                "invalid --node-type '{nt}' (expected general_host, network_device, or edge_node)"
            ));
        }
    }
    if let Some(ref pk) = out.hub_pubkey {
        if decode_hex_32(pk.trim()).is_none() {
            return Err("--hub-pubkey must be 64 hex characters".to_string());
        }
    }

    out.server = server;
    out.token = token;
    Ok(out)
}

/// CLI entry point for `subtty join ...`.
pub fn run_join_cli(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_join_usage();
        return Ok(());
    }
    let parsed = parse_join_args(args)?;
    let res = execute_join(&parsed)?;
    if parsed.json_output {
        println!("{}", format_safe_json(&res));
    } else {
        print!("{}", format_safe_summary(&res));
    }
    Ok(())
}

/// Validates a Subgrid/Subnetra node name (`[a-z][a-z0-9-_]{0,31}`, never `"hub"`).
pub fn validate_node_name(name: &str) -> Result<(), String> {
    if name.eq_ignore_ascii_case("hub") {
        return Err("node name 'hub' is reserved by Subgrid".to_string());
    }
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NODE_NAME_LEN {
        return Err(format!(
            "invalid node name '{name}': must be 1..={MAX_NODE_NAME_LEN} ASCII characters"
        ));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(format!(
            "invalid node name '{name}': must start with a lowercase ASCII letter [a-z]"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(format!(
            "invalid node name '{name}': only [a-z0-9-_] characters are allowed"
        ));
    }
    Ok(())
}

/// Sanitizes an arbitrary system hostname into a valid Subgrid node name
/// (`[a-z][a-z0-9-_]{0,31}`, not `"hub"`).
pub fn sanitize_node_name(raw: &str) -> String {
    let short = raw.trim().split('.').next().unwrap_or("").trim();
    let mut cleaned = String::with_capacity(short.len().min(MAX_NODE_NAME_LEN));
    let mut prev_dash = false;
    for ch in short.chars() {
        let lc = ch.to_ascii_lowercase();
        if lc.is_ascii_lowercase() || lc.is_ascii_digit() || lc == '_' {
            cleaned.push(lc);
            prev_dash = false;
        } else if !prev_dash && !cleaned.is_empty() {
            cleaned.push('-');
            prev_dash = true;
        }
    }
    while cleaned.ends_with('-') || cleaned.ends_with('_') {
        cleaned.pop();
    }
    while cleaned.starts_with('-') || cleaned.starts_with('_') {
        cleaned.remove(0);
    }

    if cleaned.is_empty() {
        return "subtty-node".to_string();
    }
    if !cleaned.as_bytes()[0].is_ascii_lowercase() {
        cleaned.insert_str(0, "n-");
    }
    if cleaned.len() > MAX_NODE_NAME_LEN {
        cleaned.truncate(MAX_NODE_NAME_LEN);
        while cleaned.ends_with('-') || cleaned.ends_with('_') {
            cleaned.pop();
        }
    }
    if cleaned.is_empty() {
        return "subtty-node".to_string();
    }
    if cleaned == "hub" {
        return "subtty-hub".to_string();
    }
    cleaned
}

/// Detects the local host's hostname without `unsafe` and sanitizes it for Subgrid.
pub fn default_node_name() -> String {
    #[cfg(windows)]
    {
        if let Ok(name) = env::var("COMPUTERNAME") {
            if !name.trim().is_empty() {
                return sanitize_node_name(&name);
            }
        }
    }

    if let Ok(name) = env::var("HOSTNAME") {
        if !name.trim().is_empty() {
            return sanitize_node_name(&name);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
            if !raw.trim().is_empty() {
                return sanitize_node_name(&raw);
            }
        }
    }

    #[cfg(not(windows))]
    {
        if let Ok(out) = Command::new("hostname").arg("-s").output() {
            if out.status.success() {
                let raw = String::from_utf8_lossy(&out.stdout);
                if !raw.trim().is_empty() {
                    return sanitize_node_name(&raw);
                }
            }
        }
    }

    if let Ok(out) = Command::new("hostname").output() {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout);
            if !raw.trim().is_empty() {
                return sanitize_node_name(&raw);
            }
        }
    }

    "subtty-node".to_string()
}

// ============================================================================
// Subgrid Wire / JSON Protocol Models (matching subgrid-server & subgrid-core)
// ============================================================================

/// Exact request body for `subgrid-server` `POST /api/v1/enroll` (`PreAuthEnrollHttpReq`).
#[derive(Debug, Serialize)]
struct PreAuthEnrollReq<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lan_group_id: Option<&'a str>,
    exported_subnets: Vec<String>,
    underlay_subnets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtu: Option<u16>,
}

/// Exact `subgrid_core::SubnetraPeerConfig` field order for canonical SHA-256 verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SubgridPeerConfig {
    id: u16,
    #[serde(default)]
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    #[serde(default)]
    allowed_src: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lan_sources: Option<Vec<String>>,
    psk: String,
}

/// Exact `subgrid_core::SubnetraNodeConfig` field order for canonical SHA-256 verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SubgridSpokeConfig {
    #[serde(default)]
    role: String,
    local_id: u16,
    #[serde(default)]
    virtual_subnet: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_tun_ip: Option<String>,
    #[serde(default)]
    local_tun_mtu: u16,
    #[serde(default)]
    listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listen_ports: Option<Vec<u16>>,
    #[serde(default = "default_true")]
    obfuscate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_routes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_routes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lan_groups: Option<Vec<Vec<u32>>>,
    #[serde(default)]
    peers: Vec<SubgridPeerConfig>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct SubgridSignedSyncEnvelope {
    schema_version: u32,
    #[serde(default)]
    hub_id: String,
    #[serde(default)]
    peer_id: u16,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    node_name: String,
    #[serde(default)]
    config_version: i64,
    #[serde(default)]
    hub_revision: i64,
    #[serde(default)]
    issued_at: i64,
    #[serde(default)]
    expires_at: i64,
    #[serde(default)]
    key_id: String,
    #[serde(default)]
    public_key: String,
    config: serde_json::Value,
    #[serde(default)]
    config_sha256: String,
    #[serde(default)]
    signature: String,
}

#[derive(Debug, Default, Deserialize)]
struct SubgridNodeRecord {
    #[serde(default)]
    id: String,
    #[serde(default)]
    hub_id: String,
    #[serde(default)]
    peer_id: u16,
    #[serde(default)]
    name: String,
    #[serde(default)]
    node_type: String,
    #[serde(default)]
    overlay_ip: String,
    #[serde(default)]
    mtu: u16,
    #[serde(default)]
    config_version: i64,
}

#[derive(Debug, Deserialize)]
struct PreAuthEnrollResp {
    #[serde(default)]
    node: SubgridNodeRecord,
    #[serde(default)]
    sync_token: Option<String>,
    signed_config: Option<SubgridSignedSyncEnvelope>,
}

#[derive(Debug, Deserialize)]
struct SubgridApiErrorBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    error: String,
}

fn config_has_only_canonical_keys(raw: &serde_json::Value) -> bool {
    const CONFIG_KEYS: &[&str] = &[
        "role",
        "local_id",
        "virtual_subnet",
        "local_tun_ip",
        "local_tun_mtu",
        "listen_port",
        "listen_ports",
        "obfuscate",
        "local_routes",
        "remote_routes",
        "lan_groups",
        "peers",
    ];
    const PEER_KEYS: &[&str] = &[
        "id",
        "name",
        "endpoint",
        "allowed_src",
        "lan_sources",
        "psk",
    ];
    let Some(obj) = raw.as_object() else {
        return false;
    };
    if !obj.keys().all(|k| CONFIG_KEYS.contains(&k.as_str())) {
        return false;
    }
    if let Some(peers) = obj.get("peers").and_then(|v| v.as_array()) {
        for peer in peers {
            let Some(pobj) = peer.as_object() else {
                return false;
            };
            if !pobj.keys().all(|k| PEER_KEYS.contains(&k.as_str())) {
                return false;
            }
        }
    }
    true
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

fn resolve_hub_socket_addr(endpoint: &str) -> Result<SocketAddr, String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err("subgrid response peer endpoint is empty".to_string());
    }
    let addr = if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        sa
    } else {
        let mut resolved = trimmed
            .to_socket_addrs()
            .map_err(|e| format!("failed to resolve hub endpoint '{trimmed}': {e}"))?;
        let all: Vec<SocketAddr> = resolved.by_ref().collect();
        all.iter()
            .copied()
            .find(|a| a.is_ipv4())
            .or_else(|| all.first().copied())
            .ok_or_else(|| format!("hub endpoint '{trimmed}' resolved to no addresses"))?
    };
    if addr.port() == 0 {
        return Err(format!("hub endpoint '{trimmed}' has invalid port 0"));
    }
    if addr.ip().is_unspecified() {
        return Err(format!(
            "hub endpoint '{trimmed}' uses unspecified address; configure a reachable hub endpoint in Subgrid"
        ));
    }
    Ok(addr)
}

/// Extract `(overlay_ip, overlay_prefix)` from Subgrid's spoke config.
///
/// Subgrid sets `local_tun_ip` to a `/32` host CIDR (e.g. `"10.70.0.3/32"`) alongside
/// `virtual_subnet` (e.g. `"10.70.0.0/24"`). When `local_tun_ip` is `/32` and sits inside
/// `virtual_subnet`, we adopt `virtual_subnet`'s prefix (e.g. `/24`) so `smoltcp`'s L3
/// interface treats the overlay subnet and symbolic hub gateway as on-link.
fn resolve_overlay_cidr(
    raw_overlay: &str,
    virtual_subnet: &str,
) -> Result<(Ipv4Addr, u8), String> {
    let (ip, pfx) = parse_ipv4_cidr(raw_overlay)?;
    if pfx == 32 && !virtual_subnet.trim().is_empty() {
        if let Ok((net_ip, net_pfx)) = parse_ipv4_cidr(virtual_subnet) {
            if net_pfx > 0 && net_pfx < 32 {
                let mask = u32::MAX << (32 - net_pfx);
                if (u32::from(ip) & mask) == (u32::from(net_ip) & mask) {
                    return Ok((ip, net_pfx));
                }
            }
        }
    }
    Ok((ip, pfx))
}

/// Perform pre-auth enrollment against `subgrid-server`, validate the signed envelope,
/// and build a ready-to-run `AgentConfig` without writing to disk or touching services.
pub fn enroll_with_server(args: &JoinArgs) -> Result<EnrolledNode, String> {
    let parsed_url = parse_http_url(&args.server)?;
    validate_header_token(&args.token, "pre-auth token")?;

    let node_name = match args.name.as_deref() {
        Some(raw) => {
            let norm = raw.trim().to_ascii_lowercase();
            validate_node_name(&norm)?;
            norm
        }
        None => default_node_name(),
    };

    let mtu_req = match args.mtu {
        Some(m) => {
            if !(576..=1452).contains(&m) {
                return Err(format!("--mtu must be in 576..=1452 (got {m})"));
            }
            Some(u16::try_from(m).map_err(|_| format!("invalid --mtu {m}"))?)
        }
        None => None,
    };

    let req_body = PreAuthEnrollReq {
        name: &node_name,
        display_name: args.display_name.as_deref(),
        node_type: args.node_type.as_deref(),
        lan_group_id: args.lan_group_id.as_deref(),
        exported_subnets: Vec::new(),
        underlay_subnets: Vec::new(),
        mtu: mtu_req,
    };
    let req_json =
        serde_json::to_string(&req_body).map_err(|e| format!("failed to encode enroll JSON: {e}"))?;

    if args.debug {
        eprintln!(
            "[DEBUG] subtty join -> POST {}{} (name={}, timeout={}s)",
            parsed_url.display_origin(),
            parsed_url.join_path(ENROLL_ENDPOINT_PATH),
            node_name,
            args.timeout_secs
        );
    }

    let resp = http_post_json(
        &parsed_url,
        ENROLL_ENDPOINT_PATH,
        &args.token,
        &req_json,
        Duration::from_secs(args.timeout_secs.max(1)),
        args.ca_cert.as_deref(),
        args.insecure,
    )?;

    if resp.status != 201 && resp.status != 200 {
        if let Ok(err_body) = serde_json::from_str::<SubgridApiErrorBody>(&resp.body) {
            if !err_body.error.is_empty() || !err_body.code.is_empty() {
                let code_part = if err_body.code.is_empty() {
                    String::new()
                } else {
                    format!(" {}", err_body.code)
                };
                return Err(format!(
                    "subgrid enrollment failed (HTTP {}{}): {}",
                    resp.status,
                    code_part,
                    err_body.error.trim()
                ));
            }
        }
        let snippet: String = resp.body.trim().chars().take(240).collect();
        return Err(format!(
            "subgrid enrollment failed (HTTP {}): {}",
            resp.status,
            if snippet.is_empty() {
                "empty response body"
            } else {
                &snippet
            }
        ));
    }

    let enroll_resp: PreAuthEnrollResp = serde_json::from_str(&resp.body)
        .map_err(|e| format!("invalid subgrid enroll response JSON: {e}"))?;

    let envelope = enroll_resp
        .signed_config
        .ok_or_else(|| "subgrid enroll response missing 'signed_config'".to_string())?;

    // Validate SignedSyncEnvelope structure, expiry, key_id, optional pinned pubkey, and SHA-256.
    if envelope.schema_version != SYNC_ENVELOPE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported signed_config schema_version {} (expected {})",
            envelope.schema_version, SYNC_ENVELOPE_SCHEMA_VERSION
        ));
    }
    if envelope.expires_at > 0 && envelope.expires_at < envelope.issued_at {
        return Err("signed_config has expires_at < issued_at".to_string());
    }
    let now = now_unix_secs();
    if envelope.expires_at > 0 && now >= MIN_SANE_UNIX_TIME && now > envelope.expires_at {
        return Err(format!(
            "signed_config envelope has expired (expires_at={}, now={})",
            envelope.expires_at, now
        ));
    }

    if !envelope.public_key.is_empty() {
        let pk_bytes = decode_hex_32(envelope.public_key.trim())
            .ok_or_else(|| "signed_config.public_key must be 64 hex chars".to_string())?;
        let computed_kid = encode_hex(&sha256(&pk_bytes)[..8]);
        if !envelope.key_id.is_empty() && !envelope.key_id.eq_ignore_ascii_case(&computed_kid) {
            return Err(format!(
                "signed_config.key_id '{}' does not match public_key fingerprint '{}'",
                envelope.key_id, computed_kid
            ));
        }
        if let Some(ref pinned_hex) = args.hub_pubkey {
            let pinned_bytes = decode_hex_32(pinned_hex.trim())
                .ok_or_else(|| "--hub-pubkey must be 64 hex characters".to_string())?;
            if !bool::from(pk_bytes.ct_eq(&pinned_bytes)) {
                return Err(
                    "signed_config.public_key does not match pinned --hub-pubkey".to_string(),
                );
            }
        }
    } else if args.hub_pubkey.is_some() {
        return Err("signed_config missing public_key while --hub-pubkey was specified".to_string());
    }

    if !envelope.signature.is_empty() && decode_hex_64(envelope.signature.trim()).is_none() {
        return Err("signed_config.signature must be 128 hex characters".to_string());
    }

    let spoke_cfg: SubgridSpokeConfig = serde_json::from_value(envelope.config.clone())
        .map_err(|e| format!("invalid signed_config.config Subnetra payload: {e}"))?;

    if !envelope.config_sha256.is_empty() && config_has_only_canonical_keys(&envelope.config) {
        let canonical = serde_json::to_vec(&spoke_cfg)
            .map_err(|e| format!("failed to re-serialize spoke config for hash check: {e}"))?;
        let computed = encode_hex(&sha256(&canonical));
        if !envelope.config_sha256.eq_ignore_ascii_case(&computed) {
            return Err(
                "signed_config.config_sha256 mismatch (config payload integrity check failed)"
                    .to_string(),
            );
        }
    }

    // Parse and validate Subnetra spoke parameters.
    let local_id = spoke_cfg.local_id;
    if local_id == 0 {
        return Err("subgrid spoke config has invalid local_id=0".to_string());
    }
    if envelope.peer_id != 0 && envelope.peer_id != local_id {
        return Err(format!(
            "signed_config.peer_id ({}) disagrees with config.local_id ({local_id})",
            envelope.peer_id
        ));
    }
    if enroll_resp.node.peer_id != 0 && enroll_resp.node.peer_id != local_id {
        return Err(format!(
            "node.peer_id ({}) disagrees with config.local_id ({local_id})",
            enroll_resp.node.peer_id
        ));
    }

    let hub_peer = spoke_cfg
        .peers
        .first()
        .ok_or_else(|| "subgrid spoke config missing peers[0] (hub peer)".to_string())?;
    let hub_endpoint = hub_peer
        .endpoint
        .as_deref()
        .ok_or_else(|| "subgrid spoke config peers[0] missing endpoint".to_string())?;
    let hub_addr = resolve_hub_socket_addr(hub_endpoint)?;

    let subgrid_hub_id = if !envelope.hub_id.is_empty() {
        envelope.hub_id.clone()
    } else if !enroll_resp.node.hub_id.is_empty() {
        enroll_resp.node.hub_id.clone()
    } else {
        "hub-default".to_string()
    };

    // Interpret `--hub-id`: numeric => Subnetra mesh hub_id override; non-numeric => verify Subgrid hub slug.
    let hub_mesh_id = match args.hub_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_hub_id) => match raw_hub_id.parse::<u16>() {
            Ok(0) => return Err("--hub-id must be non-zero".to_string()),
            Ok(numeric_id) => numeric_id,
            Err(_) => {
                if !subgrid_hub_id.is_empty() && subgrid_hub_id != raw_hub_id {
                    return Err(format!(
                        "enrolled hub '{}' does not match requested --hub-id '{}'",
                        subgrid_hub_id, raw_hub_id
                    ));
                }
                if hub_peer.id != 0 {
                    hub_peer.id
                } else {
                    DEFAULT_HUB_ID
                }
            }
        },
        None => {
            if hub_peer.id != 0 {
                hub_peer.id
            } else {
                DEFAULT_HUB_ID
            }
        }
    };

    let raw_overlay = spoke_cfg
        .local_tun_ip
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            envelope
                .config
                .get("overlay_ip")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            if !enroll_resp.node.overlay_ip.trim().is_empty() {
                Some(enroll_resp.node.overlay_ip.as_str())
            } else {
                None
            }
        })
        .ok_or_else(|| "subgrid spoke config missing local_tun_ip / overlay_ip".to_string())?;
    let (overlay_ip, overlay_prefix) =
        resolve_overlay_cidr(raw_overlay, &spoke_cfg.virtual_subnet)?;

    let psk = parse_psk_hex(&hub_peer.psk)?;
    let psk_fp = psk_fingerprint(&psk);
    let psk_hex_norm = hub_peer.psk.trim().to_ascii_lowercase();

    let token_opt = args.auth_token.clone().filter(|s| !s.is_empty());
    let (auth_key, auth_mode) = match &token_opt {
        Some(tok) => (derive_token_auth_key(tok), "explicit-token"),
        None => (derive_default_auth_key(&psk), "psk-derived"),
    };

    let listen_port = args.listen_port.unwrap_or(DEFAULT_LISTEN_PORT);
    let mtu = args.mtu.unwrap_or_else(|| {
        if spoke_cfg.local_tun_mtu != 0 {
            usize::from(spoke_cfg.local_tun_mtu)
        } else if enroll_resp.node.mtu != 0 {
            usize::from(enroll_resp.node.mtu)
        } else {
            DEFAULT_MTU
        }
    });
    if !(576..=1452).contains(&mtu) {
        return Err(format!(
            "effective MTU {mtu} is outside valid Subnetra range 576..=1452"
        ));
    }

    let obfuscate = args.obfuscate.unwrap_or(spoke_cfg.obfuscate);
    let keepalive_secs = args.keepalive_secs.unwrap_or(DEFAULT_KEEPALIVE_SECS);
    let shell = args
        .shell
        .clone()
        .unwrap_or_else(|| default_shell().to_string());

    let node_id = if !enroll_resp.node.id.is_empty() {
        enroll_resp.node.id
    } else if !envelope.node_id.is_empty() {
        envelope.node_id
    } else {
        format!("peer-{local_id}")
    };
    let resolved_name = if !enroll_resp.node.name.is_empty() {
        enroll_resp.node.name
    } else if !envelope.node_name.is_empty() {
        envelope.node_name
    } else {
        node_name
    };
    let resolved_node_type = if !enroll_resp.node.node_type.is_empty() {
        enroll_resp.node.node_type
    } else {
        args.node_type
            .clone()
            .unwrap_or_else(|| "general_host".to_string())
    };

    let agent_config = AgentConfig {
        hub_addr,
        hub_id: hub_mesh_id,
        local_id,
        overlay_ip,
        overlay_prefix,
        psk,
        psk_hex_for_save: Some(psk_hex_norm),
        auth_key,
        auth_mode,
        token_for_save: token_opt,
        listen_port,
        mtu,
        obfuscate,
        keepalive_secs,
        shell,
        audit_log: None,
        debug: args.debug,
        service_run: false,
        config_source: format!("subgrid:{}", parsed_url.display_origin()),
    };

    Ok(EnrolledNode {
        node_id,
        node_name: resolved_name,
        node_type: resolved_node_type,
        subgrid_hub_id,
        hub_key_id: if envelope.key_id.is_empty() {
            None
        } else {
            Some(envelope.key_id)
        },
        hub_public_key: if envelope.public_key.is_empty() {
            None
        } else {
            Some(envelope.public_key)
        },
        config_version: if envelope.config_version > 0 {
            Some(envelope.config_version)
        } else if enroll_resp.node.config_version > 0 {
            Some(enroll_resp.node.config_version)
        } else {
            None
        },
        hub_revision: if envelope.hub_revision > 0 {
            Some(envelope.hub_revision)
        } else {
            None
        },
        psk_fingerprint: psk_fp,
        agent_config,
        sync_token: enroll_resp.sync_token.filter(|s| !s.is_empty()),
    })
}

fn resolve_target_config_path(args: &JoinArgs) -> PathBuf {
    if let Some(ref p) = args.config_path {
        return p.clone();
    }
    if args.install_service {
        #[cfg(target_os = "macos")]
        {
            if let Ok(home) = env::var("HOME") {
                return PathBuf::from(home)
                    .join(".config")
                    .join("subtty")
                    .join(format!("{}.json", args.service_name));
            }
        }
        return default_service_config_path();
    }
    PathBuf::from("./subtty.json")
}

/// Enroll with Subgrid, save `FileConfig` (`0600` on Unix), and optionally install + start
/// the platform background service.
pub fn execute_join(args: &JoinArgs) -> Result<JoinResult, String> {
    let enrolled = enroll_with_server(args)?;
    let target_path = resolve_target_config_path(args);

    // Save immediately before service install so single-use pre-auth enrollment credentials
    // are never lost even if service installation requires elevated privileges.
    if let Err(save_err) = save_file_config(&target_path, &enrolled.agent_config) {
        if args.install_service && args.config_path.is_none() {
            let fallback = PathBuf::from("./subtty.json");
            if save_file_config(&fallback, &enrolled.agent_config).is_ok() {
                return Err(format!(
                    "enrolled node '{}' (id={}), but could not write {}: {save_err}; saved recovery config to {}",
                    enrolled.node_name,
                    enrolled.agent_config.local_id,
                    target_path.display(),
                    fallback.display()
                ));
            }
        }
        return Err(save_err);
    }

    let mut service_installed = false;
    let mut service_started = false;

    if args.install_service {
        execute_service_action(ServiceAction::Install {
            name: args.service_name.clone(),
            config_path: Some(target_path.clone()),
            agent_cfg: Box::new(enrolled.agent_config.clone()),
        })
        .map_err(|e| {
            format!(
                "enrolled and saved config to {}, but service install failed: {e}",
                target_path.display()
            )
        })?;
        service_installed = true;

        execute_service_action(ServiceAction::Start {
            name: args.service_name.clone(),
        })
        .map_err(|e| {
            format!(
                "enrolled, saved config to {}, and installed service '{}', but service start failed: {e}",
                target_path.display(),
                args.service_name
            )
        })?;
        service_started = true;
    }

    Ok(JoinResult {
        node_id: enrolled.node_id,
        node_name: enrolled.node_name,
        node_type: enrolled.node_type,
        subgrid_hub_id: enrolled.subgrid_hub_id,
        hub_key_id: enrolled.hub_key_id,
        hub_public_key: enrolled.hub_public_key,
        config_version: enrolled.config_version,
        hub_revision: enrolled.hub_revision,
        psk_fingerprint: enrolled.psk_fingerprint,
        config_path: target_path,
        service_installed,
        service_started,
        agent_config: enrolled.agent_config,
        sync_token: enrolled.sync_token,
    })
}

/// Format a safe human-readable enrollment summary (NEVER contains raw PSK or tokens).
pub fn format_safe_summary(res: &JoinResult) -> String {
    let mut out = String::new();
    out.push_str("Joined Subgrid mesh successfully:\n");
    out.push_str(&format!(
        "  node          : {} (id={}, mesh_id={}, type={})\n",
        res.node_name, res.node_id, res.agent_config.local_id, res.node_type
    ));
    out.push_str(&format!(
        "  overlay ip    : {}/{}\n",
        res.agent_config.overlay_ip, res.agent_config.overlay_prefix
    ));
    out.push_str(&format!(
        "  hub endpoint  : {} (hub={}, hub_id={})\n",
        res.agent_config.hub_addr, res.subgrid_hub_id, res.agent_config.hub_id
    ));
    out.push_str(&format!(
        "  wire v1       : obfuscate={} mtu={} listen_port={}\n",
        res.agent_config.obfuscate, res.agent_config.mtu, res.agent_config.listen_port
    ));
    out.push_str(&format!("  psk fp        : {} (hidden)\n", res.psk_fingerprint));
    if let Some(ref kid) = res.hub_key_id {
        out.push_str(&format!("  hub key_id    : {kid}\n"));
    }
    out.push_str(&format!("  config saved  : {}\n", res.config_path.display()));
    if res.service_installed {
        let state = if res.service_started {
            "installed & started"
        } else {
            "installed"
        };
        out.push_str(&format!("  service       : {state}\n"));
    } else {
        out.push_str(&format!(
            "  next step     : subtty agent --config {}\n",
            res.config_path.display()
        ));
    }
    out
}

/// Format a safe machine-readable JSON enrollment summary (NEVER contains raw PSK or tokens).
pub fn format_safe_json(res: &JoinResult) -> String {
    serde_json::json!({
        "ok": true,
        "node_id": res.node_id,
        "node_name": res.node_name,
        "node_type": res.node_type,
        "local_id": res.agent_config.local_id,
        "overlay_ip": format!("{}/{}", res.agent_config.overlay_ip, res.agent_config.overlay_prefix),
        "hub": res.agent_config.hub_addr.to_string(),
        "hub_id": res.agent_config.hub_id,
        "subgrid_hub_id": res.subgrid_hub_id,
        "listen_port": res.agent_config.listen_port,
        "mtu": res.agent_config.mtu,
        "obfuscate": res.agent_config.obfuscate,
        "psk_fingerprint": res.psk_fingerprint,
        "hub_key_id": res.hub_key_id,
        "config_version": res.config_version,
        "hub_revision": res.hub_revision,
        "config_path": res.config_path.display().to_string(),
        "service_installed": res.service_installed,
        "service_started": res.service_started,
    })
    .to_string()
}

// ============================================================================
// Minimal Cross-Platform HTTP/1.1 (`TcpStream`) + HTTPS (`curl`) Client
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    base_path: String,
}

impl ParsedUrl {
    fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    fn host_header(&self) -> String {
        let needs_brackets = self.host.contains(':') && !self.host.starts_with('[');
        let formatted_host = if needs_brackets {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let is_default_port =
            (self.scheme == "http" && self.port == 80) || (self.scheme == "https" && self.port == 443);
        if is_default_port {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    fn display_origin(&self) -> String {
        format!("{}://{}", self.scheme, self.host_header())
    }

    fn join_path(&self, suffix: &str) -> String {
        let base = self.base_path.trim_end_matches('/');
        let suf = if suffix.starts_with('/') {
            suffix.to_string()
        } else {
            format!("/{suffix}")
        };
        if base.is_empty() {
            suf
        } else {
            format!("{base}{suf}")
        }
    }

    fn full_url(&self, suffix: &str) -> String {
        format!("{}{}", self.display_origin(), self.join_path(suffix))
    }
}

fn validate_header_token(val: &str, label: &str) -> Result<(), String> {
    if val.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("{label} contains forbidden control characters"));
    }
    Ok(())
}

fn parse_http_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("server URL must not be empty".to_string());
    }
    if trimmed
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == b' ' || b == b'\t')
    {
        return Err(format!("invalid server URL '{trimmed}': contains whitespace or control chars"));
    }

    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err(format!(
            "unsupported server URL '{trimmed}' (must start with http:// or https://)"
        ));
    };

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(format!("server URL missing host: '{trimmed}'"));
    }
    if authority.contains('@') {
        return Err("server URL must not embed userinfo credentials".to_string());
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| format!("unclosed IPv6 bracket in URL '{trimmed}'"))?;
        let h = &after_open[..close];
        let rem = &after_open[close + 1..];
        let p = if rem.is_empty() {
            default_port
        } else if let Some(port_s) = rem.strip_prefix(':') {
            let parsed: u16 = port_s
                .parse()
                .map_err(|_| format!("invalid port '{port_s}' in URL '{trimmed}'"))?;
            if parsed == 0 {
                return Err(format!("invalid port 0 in URL '{trimmed}'"));
            }
            parsed
        } else {
            return Err(format!("invalid authority in URL '{trimmed}'"));
        };
        (h.to_string(), p)
    } else if let Some((h, port_s)) = authority.rsplit_once(':') {
        let parsed: u16 = port_s
            .parse()
            .map_err(|_| format!("invalid port '{port_s}' in URL '{trimmed}'"))?;
        if parsed == 0 {
            return Err(format!("invalid port 0 in URL '{trimmed}'"));
        }
        (h.to_string(), parsed)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err(format!("server URL missing host: '{trimmed}'"));
    }

    // Strip any query/fragment on base path.
    let base_path = path_part
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();

    Ok(ParsedUrl {
        scheme,
        host,
        port,
        base_path,
    })
}

#[derive(Debug, Clone)]
struct HttpResponse {
    status: u16,
    body: String,
}

fn http_post_json(
    url: &ParsedUrl,
    endpoint_path: &str,
    bearer_token: &str,
    json_body: &str,
    timeout: Duration,
    ca_cert: Option<&Path>,
    insecure: bool,
) -> Result<HttpResponse, String> {
    if url.is_https() {
        https_post_json_via_curl(url, endpoint_path, bearer_token, json_body, timeout, ca_cert, insecure)
    } else {
        http_post_json_tcp(url, endpoint_path, bearer_token, json_body, timeout)
    }
}

fn connect_tcp_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for {host}:{port}"));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                return Ok(s);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "failed to connect to {host}:{port}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

fn http_post_json_tcp(
    url: &ParsedUrl,
    endpoint_path: &str,
    bearer_token: &str,
    json_body: &str,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let req_path = url.join_path(endpoint_path);
    let mut stream = connect_tcp_with_timeout(&url.host, url.port, timeout)?;

    let body_bytes = json_body.as_bytes();
    let request = format!(
        "POST {req_path} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: subtty/{}\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Authorization: Bearer {bearer_token}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        url.host_header(),
        env!("CARGO_PKG_VERSION"),
        body_bytes.len()
    );

    stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.write_all(body_bytes))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed to send HTTP request to {}: {e}", url.display_origin()))?;

    read_http_response(stream)
}

fn read_http_response<R: Read>(reader: R) -> Result<HttpResponse, String> {
    let mut br = BufReader::new(reader);
    let mut status_line = String::new();
    let n = br
        .read_line(&mut status_line)
        .map_err(|e| format!("failed to read HTTP status line: {e}"))?;
    if n == 0 {
        return Err("server closed connection before sending HTTP status line".to_string());
    }
    let mut parts = status_line.split_whitespace();
    let http_ver = parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: '{}'", status_line.trim()))?;
    if !http_ver.starts_with("HTTP/1.") {
        return Err(format!("unexpected HTTP version '{http_ver}'"));
    }
    let status: u16 = parts
        .next()
        .ok_or_else(|| format!("missing HTTP status code in '{}'", status_line.trim()))?
        .parse()
        .map_err(|_| format!("invalid HTTP status code in '{}'", status_line.trim()))?;

    let mut header_bytes = status_line.len();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let mut line = String::new();
        let read = br
            .read_line(&mut line)
            .map_err(|e| format!("failed to read HTTP response header: {e}"))?;
        if read == 0 {
            return Err("unexpected EOF while reading HTTP response headers".to_string());
        }
        header_bytes += read;
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err("HTTP response headers exceed 64 KiB limit".to_string());
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                let len: usize = val
                    .parse()
                    .map_err(|_| format!("invalid Content-Length header '{val}'"))?;
                if len > MAX_HTTP_BODY_BYTES {
                    return Err(format!(
                        "HTTP response Content-Length {len} exceeds 4 MiB limit"
                    ));
                }
                content_length = Some(len);
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let body_bytes = if is_chunked {
        read_chunked_body(&mut br)?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        br.read_exact(&mut buf)
            .map_err(|e| format!("failed to read HTTP response body ({len} bytes): {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        let mut limited = br.take((MAX_HTTP_BODY_BYTES + 1) as u64);
        limited
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read HTTP response body: {e}"))?;
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err("HTTP response body exceeds 4 MiB limit".to_string());
        }
        buf
    };

    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    Ok(HttpResponse { status, body })
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("failed to read chunk size: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF in chunked HTTP body".to_string());
        }
        let hex_part = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid chunked size '{hex_part}'"))?;
        if chunk_size == 0 {
            // Drain optional trailer headers up to terminating empty line.
            loop {
                let mut trailer = String::new();
                let r = reader
                    .read_line(&mut trailer)
                    .map_err(|e| format!("failed to read chunk trailer: {e}"))?;
                if r == 0 || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            return Err("chunked HTTP response exceeds 4 MiB limit".to_string());
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| format!("failed to read chunk data ({chunk_size} bytes): {e}"))?;

        // Consume trailing CRLF (or LF) after chunk data.
        let mut crlf = String::new();
        reader
            .read_line(&mut crlf)
            .map_err(|e| format!("failed to read chunk terminator: {e}"))?;
    }
    Ok(out)
}

/// Escape a string for inclusion inside double quotes in a `curl --config` stream.
fn escape_curl_config_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn build_curl_stdin_config(
    full_url: &str,
    bearer_token: &str,
    json_body: &str,
    ca_cert: Option<&Path>,
    insecure: bool,
) -> String {
    let mut cfg = String::new();
    cfg.push_str(&format!("url = \"{}\"\n", escape_curl_config_str(full_url)));
    cfg.push_str("request = \"POST\"\n");
    cfg.push_str(&format!(
        "user-agent = \"subtty/{}\"\n",
        env!("CARGO_PKG_VERSION")
    ));
    cfg.push_str("header = \"Accept: application/json\"\n");
    cfg.push_str("header = \"Content-Type: application/json\"\n");
    cfg.push_str(&format!(
        "header = \"Authorization: Bearer {}\"\n",
        escape_curl_config_str(bearer_token)
    ));
    cfg.push_str(&format!(
        "data-raw = \"{}\"\n",
        escape_curl_config_str(json_body)
    ));
    if let Some(ca) = ca_cert {
        cfg.push_str(&format!(
            "cacert = \"{}\"\n",
            escape_curl_config_str(&ca.display().to_string())
        ));
    }
    if insecure {
        cfg.push_str("insecure\n");
    }
    cfg
}

fn https_post_json_via_curl(
    url: &ParsedUrl,
    endpoint_path: &str,
    bearer_token: &str,
    json_body: &str,
    timeout: Duration,
    ca_cert: Option<&Path>,
    insecure: bool,
) -> Result<HttpResponse, String> {
    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let full_url = url.full_url(endpoint_path);
    let max_time = timeout.as_secs().max(1).to_string();
    let connect_time = timeout.as_secs().clamp(1, 15).to_string();

    let mut child = Command::new(curl_bin)
        .args([
            "--silent",
            "--show-error",
            "--max-time",
            &max_time,
            "--connect-timeout",
            &connect_time,
            "--write-out",
            "\n%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!(
                "HTTPS enrollment requires system '{curl_bin}' in PATH (spawn failed: {e}); install curl or use an http:// endpoint on a trusted network"
            )
        })?;

    let stdin_cfg = build_curl_stdin_config(&full_url, bearer_token, json_body, ca_cert, insecure);
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_cfg.as_bytes())
            .map_err(|e| format!("failed to write request config to {curl_bin}: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for {curl_bin}: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "HTTPS request via {curl_bin} failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let (body_part, code_part) = stdout
        .rsplit_once('\n')
        .ok_or_else(|| format!("unexpected output from {curl_bin} (missing HTTP status code)"))?;
    let status: u16 = code_part
        .trim()
        .parse()
        .map_err(|_| format!("invalid HTTP status '{}' from {curl_bin}", code_part.trim()))?;
    if status == 0 {
        return Err(format!("{curl_bin} did not receive an HTTP status code"));
    }

    Ok(HttpResponse {
        status,
        body: body_part.to_string(),
    })
}

// ============================================================================
// Pure-Rust SHA-256 (FIPS 180-4) & Hex Helpers (zero extra crate deps)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for block_idx in 0..(padded.len() / 64) {
        let block = &padded[block_idx * 64..(block_idx + 1) * 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let off = i * 4;
            *slot = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_32(input: &str) -> Option<[u8; 32]> {
    let bytes = input.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = (hex_nibble(bytes[i * 2])? << 4) | hex_nibble(bytes[i * 2 + 1])?;
    }
    Some(out)
}

fn decode_hex_64(input: &str) -> Option<[u8; 64]> {
    let bytes = input.as_bytes();
    if bytes.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = (hex_nibble(bytes[i * 2])? << 4) | hex_nibble(bytes[i * 2 + 1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentArgs;
    use std::fs;
    use std::net::TcpListener;
    use std::thread;

    const TEST_PSK: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_PREAUTH_TOKEN: &str =
        "sg_enroll_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TEST_SYNC_TOKEN: &str =
        "sg_sync_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const TEST_HUB_PUBKEY: &str =
        "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    const TEST_SIGNATURE: &str = "cc112233445566778899aabbccddeeffcc112233445566778899aabbccddeeffcc112233445566778899aabbccddeeffcc112233445566778899aabbccddeeff";

    #[allow(clippy::too_many_arguments)]
    fn build_mock_enroll_response(
        node_name: &str,
        hub_id: &str,
        local_id: u16,
        overlay_ip: &str,
        hub_endpoint: &str,
        obfuscate: bool,
        expires_at: i64,
        tamper_hash: bool,
    ) -> String {
        let spoke_cfg = SubgridSpokeConfig {
            role: "spoke".to_string(),
            local_id,
            virtual_subnet: "10.70.0.0/24".to_string(),
            local_tun_ip: Some(overlay_ip.to_string()),
            local_tun_mtu: 1436,
            listen_port: 0,
            listen_ports: None,
            obfuscate,
            local_routes: None,
            remote_routes: None,
            lan_groups: None,
            peers: vec![SubgridPeerConfig {
                id: 1,
                name: "hub".to_string(),
                endpoint: Some(hub_endpoint.to_string()),
                allowed_src: "10.70.0.1/32".to_string(),
                lan_sources: None,
                psk: TEST_PSK.to_string(),
            }],
        };

        let canonical = serde_json::to_vec(&spoke_cfg).unwrap();
        let mut cfg_hash = encode_hex(&sha256(&canonical));
        if tamper_hash {
            cfg_hash = "0".repeat(64);
        }
        let pk_bytes = decode_hex_32(TEST_HUB_PUBKEY).unwrap();
        let key_id = encode_hex(&sha256(&pk_bytes)[..8]);
        let issued_at = now_unix_secs().min(expires_at.saturating_sub(60));

        serde_json::json!({
            "node": {
                "id": "node_0102030405060708090a0b0c",
                "hub_id": hub_id,
                "peer_id": local_id,
                "name": node_name,
                "display_name": node_name,
                "node_type": "general_host",
                "overlay_ip": overlay_ip,
                "psk_version": 1,
                "mtu": 1436,
                "status": "provisioned",
                "last_endpoint": "",
                "last_seen_at": null,
                "config_version": 1,
                "applied_version": 0,
                "exports": [],
                "created_at": issued_at
            },
            "sync_token": TEST_SYNC_TOKEN,
            "signed_config": {
                "schema_version": 1,
                "hub_id": hub_id,
                "peer_id": local_id,
                "node_id": "node_0102030405060708090a0b0c",
                "node_name": node_name,
                "config_version": 1,
                "hub_revision": 4,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "key_id": key_id,
                "public_key": TEST_HUB_PUBKEY,
                "config": spoke_cfg,
                "config_sha256": cfg_hash,
                "signature": TEST_SIGNATURE
            }
        })
        .to_string()
    }

    fn read_mock_request(stream: &mut TcpStream) -> (String, Vec<(String, String)>, String) {
        let mut br = BufReader::new(stream);
        let mut req_line = String::new();
        br.read_line(&mut req_line).unwrap();
        let mut headers = Vec::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            br.read_line(&mut line).unwrap();
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if key == "content-length" {
                    content_len = val.parse().unwrap_or(0);
                }
                headers.push((key, val));
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            br.read_exact(&mut body).unwrap();
        }
        (
            req_line.trim().to_string(),
            headers,
            String::from_utf8(body).unwrap(),
        )
    }

    #[test]
    fn sha256_fips_180_4_vectors() {
        assert_eq!(
            encode_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            encode_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            encode_hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn url_parsing_handles_ipv4_ipv6_paths_and_rejects_injection() {
        let u1 = parse_http_url("http://127.0.0.1:8080/").unwrap();
        assert_eq!(u1.scheme, "http");
        assert_eq!(u1.host, "127.0.0.1");
        assert_eq!(u1.port, 8080);
        assert_eq!(u1.join_path("/api/v1/enroll"), "/api/v1/enroll");

        let u2 = parse_http_url("https://ops.example.com/subgrid/").unwrap();
        assert!(u2.is_https());
        assert_eq!(u2.port, 443);
        assert_eq!(u2.host_header(), "ops.example.com");
        assert_eq!(u2.full_url("/api/v1/enroll"), "https://ops.example.com/subgrid/api/v1/enroll");

        let u3 = parse_http_url("http://[::1]:8443").unwrap();
        assert_eq!(u3.host, "::1");
        assert_eq!(u3.port, 8443);
        assert_eq!(u3.host_header(), "[::1]:8443");

        assert!(parse_http_url("ftp://example.com").is_err());
        assert!(parse_http_url("http://evil.com\r\nX-Inject: 1").is_err());
        assert!(parse_http_url("http://user:pass@example.com").is_err());
    }

    #[test]
    fn node_name_sanitization_and_validation_match_subgrid() {
        assert_eq!(sanitize_node_name("DESKTOP-1A2B3C"), "desktop-1a2b3c");
        assert_eq!(sanitize_node_name("My-MacBook.local"), "my-macbook");
        assert_eq!(sanitize_node_name("123-box"), "n-123-box");
        assert_eq!(sanitize_node_name("hub"), "subtty-hub");
        assert_eq!(sanitize_node_name("   ..."), "subtty-node");
        let long = sanitize_node_name("WIN_HOST_NAME_THAT_IS_WAY_LONGER_THAN_THIRTY_TWO_CHARS");
        assert!(long.len() <= MAX_NODE_NAME_LEN);
        assert!(validate_node_name(&long).is_ok());

        assert!(validate_node_name("win-box-01").is_ok());
        assert!(validate_node_name("hub").is_err());
        assert!(validate_node_name("BadName").is_err());
        assert!(validate_node_name("9start").is_err());
    }

    #[test]
    fn parse_join_args_validates_flags() {
        let argv: Vec<String> = [
            "--server",
            "https://subgrid.example.com",
            "--token",
            TEST_PREAUTH_TOKEN,
            "--name",
            "win-agent-01",
            "--hub-id",
            "hub-default",
            "--port",
            "2223",
            "--config",
            "/tmp/subtty-join.json",
            "--install-service",
            "--hub-pubkey",
            TEST_HUB_PUBKEY,
            "--timeout",
            "15",
            "--json",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let parsed = parse_join_args(&argv).unwrap();
        assert_eq!(parsed.server, "https://subgrid.example.com");
        assert_eq!(parsed.name.as_deref(), Some("win-agent-01"));
        assert_eq!(parsed.hub_id.as_deref(), Some("hub-default"));
        assert_eq!(parsed.listen_port, Some(2223));
        assert_eq!(
            parsed.config_path,
            Some(PathBuf::from("/tmp/subtty-join.json"))
        );
        assert!(parsed.install_service);
        assert_eq!(parsed.timeout_secs, 15);
        assert!(parsed.json_output);

        // Debug representation must redact secrets.
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains(TEST_PREAUTH_TOKEN));
        assert!(dbg.contains("[REDACTED]"));

        // Invalid node type rejected.
        let bad: Vec<String> = [
            "--server",
            "http://127.0.0.1:8080",
            "--token",
            "tok",
            "--node-type",
            "invalid",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(parse_join_args(&bad).is_err());
    }

    #[test]
    fn curl_stdin_config_escapes_json_and_keeps_token_off_argv() {
        let cfg = build_curl_stdin_config(
            "https://subgrid.example.com/api/v1/enroll",
            TEST_PREAUTH_TOKEN,
            r#"{"name":"win-01","display_name":"Lab \"A\""}"#,
            Some(Path::new("/etc/ssl/subgrid-ca.pem")),
            false,
        );
        assert!(cfg.contains("url = \"https://subgrid.example.com/api/v1/enroll\""));
        assert!(cfg.contains(&format!(
            "header = \"Authorization: Bearer {TEST_PREAUTH_TOKEN}\""
        )));
        assert!(cfg.contains(r#"data-raw = "{\"name\":\"win-01\",\"display_name\":\"Lab \\\"A\\\"\"}"#));
        assert!(cfg.contains("cacert = \"/etc/ssl/subgrid-ca.pem\""));
        assert!(!cfg.contains("insecure"));
    }

    #[test]
    fn mock_subgrid_server_enroll_and_save_config_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expires = now_unix_secs() + 3600;
        let resp_body = build_mock_enroll_response(
            "win-agent-01",
            "hub-default",
            3,
            "10.70.0.3/32",
            "203.0.113.10:18020",
            true,
            expires,
            false,
        );

        let srv = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (req_line, headers, body) = read_mock_request(&mut stream);
            assert_eq!(req_line, "POST /api/v1/enroll HTTP/1.1");
            assert!(
                headers.iter().any(|(k, v)| k == "authorization"
                    && v == &format!("Bearer {TEST_PREAUTH_TOKEN}")),
                "missing bearer authorization header: {headers:?}"
            );
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k == "content-type" && v == "application/json"),
                "missing content-type header"
            );
            let req_json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(req_json["name"], "win-agent-01");
            assert!(
                req_json.get("node_type").is_none(),
                "node_type should be omitted by default to inherit token scope"
            );

            let raw_resp = format!(
                "HTTP/1.1 201 Created\r\n\
                 Content-Type: application/json\r\n\
                 Cache-Control: no-store, private\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n\
                 {resp_body}",
                resp_body.len()
            );
            stream.write_all(raw_resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        });

        let tmp_cfg = env::temp_dir().join(format!(
            "subtty-join-test-{}-{}.json",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_file(&tmp_cfg);

        let args = JoinArgs {
            server: format!("http://{addr}"),
            token: TEST_PREAUTH_TOKEN.to_string(),
            name: Some("Win-Agent-01".to_string()),
            hub_id: Some("hub-default".to_string()),
            listen_port: Some(2225),
            config_path: Some(tmp_cfg.clone()),
            hub_pubkey: Some(TEST_HUB_PUBKEY.to_string()),
            ..Default::default()
        };

        let res = execute_join(&args).unwrap();
        srv.join().unwrap();

        assert_eq!(res.node_id, "node_0102030405060708090a0b0c");
        assert_eq!(res.node_name, "win-agent-01");
        assert_eq!(res.subgrid_hub_id, "hub-default");
        assert!(res.has_sync_token());
        assert_eq!(res.agent_config.local_id, 3);
        assert_eq!(res.agent_config.hub_id, 1);
        assert_eq!(
            res.agent_config.hub_addr,
            "203.0.113.10:18020".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(res.agent_config.overlay_ip, Ipv4Addr::new(10, 70, 0, 3));
        assert_eq!(res.agent_config.overlay_prefix, 24);
        assert_eq!(res.agent_config.listen_port, 2225);
        assert_eq!(res.agent_config.mtu, 1436);
        assert!(res.agent_config.obfuscate);
        assert!(!res.service_installed);
        assert!(!res.service_started);

        // Reload saved config through AgentConfig::resolve to verify full compatibility.
        let reloaded = AgentConfig::resolve(
            AgentArgs {
                config_path: Some(tmp_cfg.display().to_string()),
                ..Default::default()
            },
            false,
        )
        .unwrap();
        assert_eq!(reloaded.local_id, 3);
        assert_eq!(reloaded.hub_id, 1);
        assert_eq!(reloaded.hub_addr, res.agent_config.hub_addr);
        assert_eq!(reloaded.overlay_ip, Ipv4Addr::new(10, 70, 0, 3));
        assert_eq!(reloaded.overlay_prefix, 24);
        assert_eq!(reloaded.listen_port, 2225);
        assert_eq!(reloaded.psk, parse_psk_hex(TEST_PSK).unwrap());

        // Safe outputs and Debug MUST NEVER contain raw PSK or raw tokens.
        let summary = format_safe_summary(&res);
        let json_out = format_safe_json(&res);
        let dbg_out = format!("{res:?}");
        for text in [&summary, &json_out, &dbg_out] {
            assert!(!text.contains(TEST_PSK), "raw PSK leaked in output: {text}");
            assert!(
                !text.contains(TEST_PREAUTH_TOKEN),
                "raw pre-auth token leaked in output: {text}"
            );
            assert!(
                !text.contains(TEST_SYNC_TOKEN),
                "raw sync_token leaked in output: {text}"
            );
        }
        assert!(summary.contains(&res.psk_fingerprint));
        assert!(json_out.contains(&res.psk_fingerprint));

        let _ = fs::remove_file(&tmp_cfg);
    }

    #[test]
    fn mock_subgrid_server_chunked_response_and_subpath_prefix() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expires = now_unix_secs() + 3600;
        let resp_body = build_mock_enroll_response(
            "edge-chunked",
            "hub-default",
            7,
            "10.70.0.7/32",
            "198.51.100.20:18020",
            false,
            expires,
            false,
        );

        let srv = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (req_line, _, _) = read_mock_request(&mut stream);
            assert_eq!(req_line, "POST /subgrid/api/v1/enroll HTTP/1.1");

            let bytes = resp_body.as_bytes();
            let mid = bytes.len() / 2;
            let chunk1 = &bytes[..mid];
            let chunk2 = &bytes[mid..];
            let header = "HTTP/1.1 201 Created\r\n\
                          Content-Type: application/json\r\n\
                          Transfer-Encoding: chunked\r\n\
                          Connection: close\r\n\r\n";
            stream.write_all(header.as_bytes()).unwrap();
            stream
                .write_all(format!("{:x}\r\n", chunk1.len()).as_bytes())
                .unwrap();
            stream.write_all(chunk1).unwrap();
            stream.write_all(b"\r\n").unwrap();
            stream
                .write_all(format!("{:x}\r\n", chunk2.len()).as_bytes())
                .unwrap();
            stream.write_all(chunk2).unwrap();
            stream.write_all(b"\r\n0\r\n\r\n").unwrap();
            stream.flush().unwrap();
        });

        let args = JoinArgs {
            server: format!("http://{addr}/subgrid"),
            token: TEST_PREAUTH_TOKEN.to_string(),
            name: Some("edge-chunked".to_string()),
            hub_id: Some("9".to_string()), // numeric hub mesh ID override
            ..Default::default()
        };

        let enrolled = enroll_with_server(&args).unwrap();
        srv.join().unwrap();

        assert_eq!(enrolled.agent_config.local_id, 7);
        assert_eq!(enrolled.agent_config.hub_id, 9);
        assert!(!enrolled.agent_config.obfuscate);
        assert_eq!(enrolled.agent_config.overlay_ip, Ipv4Addr::new(10, 70, 0, 7));
        assert_eq!(enrolled.agent_config.overlay_prefix, 24);
    }

    #[test]
    fn mock_subgrid_server_error_and_integrity_rejections() {
        // 1. Server returns 403 token_scope_mismatch
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_mock_request(&mut stream);
                let body = r#"{"code":"token_scope_mismatch","error":"token is scoped to node_type 'edge_node'"}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            });
            let args = JoinArgs {
                server: format!("http://{addr}"),
                token: TEST_PREAUTH_TOKEN.to_string(),
                name: Some("scope-fail".to_string()),
                ..Default::default()
            };
            let err = enroll_with_server(&args).unwrap_err();
            srv.join().unwrap();
            assert!(err.contains("403"), "err={err}");
            assert!(err.contains("token_scope_mismatch"), "err={err}");
            assert!(!err.contains(TEST_PREAUTH_TOKEN));
        }

        // 2. Tampered config_sha256 rejected
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let body = build_mock_enroll_response(
                "tampered-01",
                "hub-default",
                4,
                "10.70.0.4/32",
                "203.0.113.10:18020",
                true,
                now_unix_secs() + 3600,
                true,
            );
            let srv = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_mock_request(&mut stream);
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            });
            let args = JoinArgs {
                server: format!("http://{addr}"),
                token: TEST_PREAUTH_TOKEN.to_string(),
                name: Some("tampered-01".to_string()),
                ..Default::default()
            };
            let err = enroll_with_server(&args).unwrap_err();
            srv.join().unwrap();
            assert!(err.contains("config_sha256"), "err={err}");
        }

        // 3. Expired envelope rejected
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let body = build_mock_enroll_response(
                "expired-01",
                "hub-default",
                5,
                "10.70.0.5/32",
                "203.0.113.10:18020",
                true,
                1_700_000_001,
                false,
            );
            let srv = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_mock_request(&mut stream);
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            });
            let args = JoinArgs {
                server: format!("http://{addr}"),
                token: TEST_PREAUTH_TOKEN.to_string(),
                name: Some("expired-01".to_string()),
                ..Default::default()
            };
            let err = enroll_with_server(&args).unwrap_err();
            srv.join().unwrap();
            assert!(err.contains("expired"), "err={err}");
        }

        // 4. Wrong pinned --hub-pubkey rejected
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let body = build_mock_enroll_response(
                "wrong-key-01",
                "hub-default",
                6,
                "10.70.0.6/32",
                "203.0.113.10:18020",
                true,
                now_unix_secs() + 3600,
                false,
            );
            let srv = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_mock_request(&mut stream);
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            });
            let args = JoinArgs {
                server: format!("http://{addr}"),
                token: TEST_PREAUTH_TOKEN.to_string(),
                name: Some("wrong-key-01".to_string()),
                hub_pubkey: Some("ff".repeat(32)),
                ..Default::default()
            };
            let err = enroll_with_server(&args).unwrap_err();
            srv.join().unwrap();
            assert!(err.contains("hub-pubkey"), "err={err}");
        }

        // 5. Mismatched non-numeric --hub-id slug rejected
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let body = build_mock_enroll_response(
                "wrong-hub-01",
                "hub-default",
                8,
                "10.70.0.8/32",
                "203.0.113.10:18020",
                true,
                now_unix_secs() + 3600,
                false,
            );
            let srv = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_mock_request(&mut stream);
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            });
            let args = JoinArgs {
                server: format!("http://{addr}"),
                token: TEST_PREAUTH_TOKEN.to_string(),
                name: Some("wrong-hub-01".to_string()),
                hub_id: Some("hub-other".to_string()),
                ..Default::default()
            };
            let err = enroll_with_server(&args).unwrap_err();
            srv.join().unwrap();
            assert!(err.contains("hub-other"), "err={err}");
        }
    }
}
