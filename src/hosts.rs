//! Multi-host alias inventory stored at `~/.config/subtty/hosts.json`
//! (Windows: `%USERPROFILE%\.config\subtty\hosts.json`).
//!
//! Also supports seamless read-only fallback to legacy `~/.config/subtty/<name>.env`
//! files containing `SUBTTY_TARGET`, `SUBTTY_PSK`, and/or `SUBTTY_TOKEN`.
//! Secrets are saved with `0600` permissions on Unix and are never printed in plaintext.

use crate::wire::{parse_psk_hex, psk_fingerprint};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// A single saved remote host entry.
///
/// Custom `Debug` redacts `psk` and `token` so secrets cannot leak through formatting.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEntry {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Optional userspace Wire v1 hub UDP endpoint (e.g. "203.0.113.1:18020") for driverless direct connect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_psk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfuscate: Option<bool>,
}

impl fmt::Debug for HostEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostEntry")
            .field("target", &self.target)
            .field("psk", &self.psk.as_ref().map(|p| redact_psk(p)))
            .field(
                "token",
                &self.token.as_ref().filter(|t| !t.is_empty()).map(|_| "(token set)"),
            )
            .field("note", &self.note)
            .field("hub", &self.hub)
            .field("hub_id", &self.hub_id)
            .field("client_id", &self.client_id)
            .field("client_ip", &self.client_ip)
            .field("client_psk", &self.client_psk.as_ref().map(|p| redact_psk(p)))
            .field("obfuscate", &self.obfuscate)
            .finish()
    }
}

/// Top-level JSON document persisted at `hosts.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStore {
    #[serde(default)]
    pub hosts: BTreeMap<String, HostEntry>,
}

/// Redacted view of a host entry safe for human or `--json` listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedHostEntry {
    pub name: String,
    pub target: String,
    pub auth: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psk_fingerprint: Option<String>,
    pub token_set: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_psk_fingerprint: Option<String>,
}

/// Validate a host alias name to prevent path traversal when resolving `<name>.env`.
pub fn validate_host_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("host alias name must not be empty".to_string());
    }
    if trimmed != name {
        return Err(format!("host alias '{name}' must not have leading/trailing whitespace"));
    }
    if name.len() > 128 {
        return Err("host alias name must be <= 128 characters".to_string());
    }
    if name == "." || name == ".." || name.contains("..") {
        return Err(format!("invalid host alias '{name}'"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid host alias '{name}' (allowed characters: A-Z, a-z, 0-9, '-', '_', '.')"
        ));
    }
    Ok(())
}

/// Return the default `subtty` user config directory (`~/.config/subtty` or `%USERPROFILE%\.config\subtty`).
pub fn default_config_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map_err(|_| "cannot determine USERPROFILE/HOME directory".to_string())?;

    #[cfg(not(windows))]
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| "cannot determine HOME/USERPROFILE directory".to_string())?;

    Ok(PathBuf::from(home).join(".config").join("subtty"))
}

/// Return the default host inventory path (`~/.config/subtty/hosts.json` or `%USERPROFILE%\.config\subtty\hosts.json`).
pub fn default_hosts_path() -> Result<PathBuf, String> {
    Ok(default_config_dir()?.join("hosts.json"))
}

/// Load the host inventory from the default path (returns an empty `HostStore` if the file does not exist).
pub fn load_hosts() -> Result<HostStore, String> {
    let path = default_hosts_path()?;
    load_hosts_from(&path)
}

/// Load a host inventory from an explicit path (returns an empty `HostStore` if the file does not exist).
pub fn load_hosts_from(path: &Path) -> Result<HostStore, String> {
    if !path.exists() {
        return Ok(HostStore::default());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read hosts file {}: {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(HostStore::default());
    }
    serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse hosts file {}: {e}", path.display()))
}

/// Save the host inventory to the default path with `0600` permissions on Unix.
pub fn save_hosts(store: &HostStore) -> Result<(), String> {
    let path = default_hosts_path()?;
    save_hosts_to(&path, store)
}

/// Save a host inventory atomically to an explicit path with `0600` permissions on Unix.
pub fn save_hosts_to(path: &Path, store: &HostStore) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }

    let json = serde_json::to_string_pretty(store)
        .map_err(|e| format!("failed to serialize hosts store: {e}"))?;

    let mut tmp_name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "hosts.json".into());
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = path.with_file_name(tmp_name);

    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed to create {}: {e}", tmp_path.display()))?;
        file.write_all(json.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("failed to write {}: {e}", tmp_path.display())
            })?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod 0600 {}: {e}", tmp_path.display()))?;
    }

    #[cfg(windows)]
    {
        if path.exists() {
            let _ = fs::remove_file(path);
        }
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to replace {}: {e}", path.display())
    })?;

    Ok(())
}

/// Insert or update a host alias in the default `hosts.json`.
pub fn add_host(name: &str, entry: HostEntry) -> Result<(), String> {
    let path = default_hosts_path()?;
    add_host_at(&path, name, entry)
}

/// Insert or update a host alias in an explicit `hosts.json` path.
pub fn add_host_at(path: &Path, name: &str, mut entry: HostEntry) -> Result<(), String> {
    validate_host_name(name)?;
    entry.target = entry.target.trim().to_string();
    if entry.target.is_empty() {
        return Err("host target must not be empty (expected IP:PORT)".to_string());
    }
    entry.psk = entry.psk.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    entry.token = entry.token.filter(|s| !s.is_empty());
    entry.note = entry.note.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    entry.hub = entry.hub.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    entry.client_ip = entry.client_ip.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    entry.client_psk = entry.client_psk.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    let mut store = load_hosts_from(path)?;
    store.hosts.insert(name.to_string(), entry);
    save_hosts_to(path, &store)
}

/// Remove a host alias from the default `hosts.json`. Returns `Ok(true)` if removed, `Ok(false)` if absent.
pub fn remove_host(name: &str) -> Result<bool, String> {
    let path = default_hosts_path()?;
    remove_host_at(&path, name)
}

/// Remove a host alias from an explicit `hosts.json` path. Returns `Ok(true)` if removed, `Ok(false)` if absent.
pub fn remove_host_at(path: &Path, name: &str) -> Result<bool, String> {
    validate_host_name(name)?;
    let mut store = load_hosts_from(path)?;
    let removed = store.hosts.remove(name).is_some();
    if removed {
        save_hosts_to(path, &store)?;
    }
    Ok(removed)
}

/// Resolve a host alias from `~/.config/subtty/hosts.json`, falling back to `~/.config/subtty/<name>.env`.
pub fn resolve_host(name: &str) -> Result<HostEntry, String> {
    let dir = default_config_dir()?;
    resolve_host_in(&dir, name)
}

/// Resolve a host alias within a given config directory (`<dir>/hosts.json`, then `<dir>/<name>.env`).
pub fn resolve_host_in(config_dir: &Path, name: &str) -> Result<HostEntry, String> {
    validate_host_name(name)?;

    let hosts_path = config_dir.join("hosts.json");
    let store = load_hosts_from(&hosts_path)?;
    if let Some(entry) = store.hosts.get(name) {
        return Ok(entry.clone());
    }

    let env_path = config_dir.join(format!("{name}.env"));
    if env_path.is_file() {
        let content = fs::read_to_string(&env_path)
            .map_err(|e| format!("failed to read {}: {e}", env_path.display()))?;
        return parse_env_host(&content, &env_path.display().to_string());
    }

    Err(format!(
        "unknown host alias '{name}' (not found in {} or {})",
        hosts_path.display(),
        env_path.display()
    ))
}

/// Parse a `.env` file containing `SUBTTY_TARGET`, `SUBTTY_PSK`, `SUBTTY_TOKEN`, and optional `SUBTTY_NOTE`.
pub fn parse_env_host(content: &str, source_label: &str) -> Result<HostEntry, String> {
    let mut target: Option<String> = None;
    let mut psk: Option<String> = None;
    let mut token: Option<String> = None;
    let mut note: Option<String> = None;
    let mut hub: Option<String> = None;
    let mut hub_id: Option<u16> = None;
    let mut client_id: Option<u16> = None;
    let mut client_ip: Option<String> = None;
    let mut client_psk: Option<String> = None;
    let mut obfuscate: Option<bool> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .or_else(|| line.strip_prefix("export\t"))
            .map(str::trim_start)
            .unwrap_or(line);

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = unquote_env_value(v.trim());
        if val.is_empty() {
            continue;
        }
        match key {
            "SUBTTY_TARGET" => target = Some(val),
            "SUBTTY_PSK" => psk = Some(val),
            "SUBTTY_TOKEN" => token = Some(val),
            "SUBTTY_NOTE" => note = Some(val),
            "SUBTTY_HUB" => hub = Some(val),
            "SUBTTY_HUB_ID" => hub_id = val.parse().ok(),
            "SUBTTY_CLIENT_ID" => client_id = val.parse().ok(),
            "SUBTTY_CLIENT_IP" => client_ip = Some(val),
            "SUBTTY_CLIENT_PSK" => client_psk = Some(val),
            "SUBTTY_OBFUSCATE" => {
                obfuscate = match val.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => Some(true),
                    "false" | "0" | "no" => Some(false),
                    _ => None,
                };
            }
            _ => {}
        }
    }

    let target = target.ok_or_else(|| {
        format!("missing SUBTTY_TARGET in host env file {source_label}")
    })?;

    Ok(HostEntry {
        target,
        psk,
        token,
        note,
        hub,
        hub_id,
        client_id,
        client_ip,
        client_psk,
        obfuscate,
    })
}

fn unquote_env_value(v: &str) -> String {
    if v.len() >= 2 {
        let bytes = v.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return v[1..v.len() - 1].to_string();
        }
    }
    v.to_string()
}

/// Format a non-secret 8-char PSK fingerprint (or `(psk set)` if non-64-hex). Never returns raw PSK.
pub fn redact_psk(psk_hex: &str) -> String {
    match parse_psk_hex(psk_hex) {
        Ok(key) => format!("psk:{}", psk_fingerprint(&key)),
        Err(_) => "(psk set)".to_string(),
    }
}

/// Produce a safe, redacted auth summary for `hosts list` output. Never exposes raw PSK or token.
pub fn redact_auth_summary(entry: &HostEntry) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(ref psk) = entry.psk {
        if !psk.trim().is_empty() {
            parts.push(redact_psk(psk));
        }
    }
    if let Some(ref tok) = entry.token {
        if !tok.is_empty() {
            parts.push("(token set)".to_string());
        }
    }
    if parts.is_empty() {
        "(none)".to_string()
    } else {
        parts.join(", ")
    }
}

/// Build redacted host entries suitable for `--json` output without exposing secrets.
pub fn list_hosts_redacted(store: &HostStore) -> Vec<RedactedHostEntry> {
    store
        .hosts
        .iter()
        .map(|(name, entry)| {
            let fp = entry
                .psk
                .as_deref()
                .and_then(|s| parse_psk_hex(s).ok())
                .map(|k| psk_fingerprint(&k));
            let token_set = entry.token.as_deref().is_some_and(|t| !t.is_empty());
            let client_fp = entry
                .client_psk
                .as_deref()
                .and_then(|s| parse_psk_hex(s).ok())
                .map(|k| psk_fingerprint(&k));
            RedactedHostEntry {
                name: name.clone(),
                target: entry.target.clone(),
                auth: redact_auth_summary(entry),
                psk_fingerprint: fp,
                token_set,
                note: entry.note.clone(),
                hub: entry.hub.clone(),
                client_psk_fingerprint: client_fp,
            }
        })
        .collect()
}

/// Format a human-readable host list table with all secrets redacted.
pub fn format_host_list(store: &HostStore) -> String {
    if store.hosts.is_empty() {
        return "No hosts configured.\n".to_string();
    }

    let name_w = store
        .hosts
        .keys()
        .map(|k| k.len())
        .max()
        .unwrap_or(4)
        .max(4);
    let target_w = store
        .hosts
        .values()
        .map(|e| e.target.len())
        .max()
        .unwrap_or(6)
        .max(6);

    let mut out = String::new();
    out.push_str(&format!(
        "{:<name_w$}  {:<target_w$}  {:<24}  {}\n",
        "NAME", "TARGET", "AUTH", "NOTE"
    ));
    for (name, entry) in &store.hosts {
        let auth = redact_auth_summary(entry);
        let note = entry.note.as_deref().unwrap_or("");
        out.push_str(&format!(
            "{:<name_w$}  {:<target_w$}  {:<24}  {}\n",
            name, entry.target, auth, note
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "subtty-hosts-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn hosts_roundtrip_add_remove_and_permissions() {
        let dir = make_temp_dir("roundtrip");
        let path = dir.join("hosts.json");
        let psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // Missing file loads empty store
        let empty = load_hosts_from(&path).unwrap();
        assert!(empty.hosts.is_empty());

        add_host_at(
            &path,
            "win-office",
            HostEntry {
                target: "10.70.0.10:2222".to_string(),
                psk: Some(psk.to_string()),
                token: Some("super-secret-token-value".to_string()),
                note: Some("Windows 11 workstation".to_string()),
                ..Default::default()
            },
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "hosts.json must be chmod 0600 on Unix");
        }

        let loaded = load_hosts_from(&path).unwrap();
        assert_eq!(loaded.hosts.len(), 1);
        let resolved = resolve_host_in(&dir, "win-office").unwrap();
        assert_eq!(resolved.target, "10.70.0.10:2222");
        assert_eq!(resolved.psk.as_deref(), Some(psk));
        assert_eq!(resolved.token.as_deref(), Some("super-secret-token-value"));
        assert_eq!(resolved.note.as_deref(), Some("Windows 11 workstation"));

        assert!(remove_host_at(&path, "win-office").unwrap());
        assert!(!remove_host_at(&path, "win-office").unwrap());
        assert!(load_hosts_from(&path).unwrap().hosts.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_fallback_works_and_json_takes_precedence() {
        let dir = make_temp_dir("env-fallback");
        let psk = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let env_file = dir.join("pcn25021101.env");
        fs::write(
            &env_file,
            format!(
                "# existing subtty env file\n\
                 export SUBTTY_TARGET=\"10.70.0.21:2222\"\n\
                 SUBTTY_PSK='{psk}'\n\
                 export SUBTTY_TOKEN=my-fallback-tok\n\
                 SUBTTY_NOTE=\"Lab PC\"\n"
            ),
        )
        .unwrap();

        let from_env = resolve_host_in(&dir, "pcn25021101").unwrap();
        assert_eq!(from_env.target, "10.70.0.21:2222");
        assert_eq!(from_env.psk.as_deref(), Some(psk));
        assert_eq!(from_env.token.as_deref(), Some("my-fallback-tok"));
        assert_eq!(from_env.note.as_deref(), Some("Lab PC"));

        // hosts.json takes precedence over .env if same alias exists
        let hosts_path = dir.join("hosts.json");
        add_host_at(
            &hosts_path,
            "pcn25021101",
            HostEntry {
                target: "10.70.0.99:2222".to_string(),
                psk: Some(psk.to_string()),
                token: None,
                note: Some("From hosts.json".to_string()),
                ..Default::default()
            },
        )
        .unwrap();

        let from_json = resolve_host_in(&dir, "pcn25021101").unwrap();
        assert_eq!(from_json.target, "10.70.0.99:2222");
        assert_eq!(from_json.note.as_deref(), Some("From hosts.json"));

        // Unknown alias returns clean error
        let err = resolve_host_in(&dir, "does-not-exist").unwrap_err();
        assert!(err.contains("unknown host alias"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_and_debug_never_expose_raw_secrets() {
        let raw_psk = "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
        let raw_token = "ultra-sensitive-bearer-token-987654321";

        let mut store = HostStore::default();
        store.hosts.insert(
            "prod-win".to_string(),
            HostEntry {
                target: "10.70.0.50:2222".to_string(),
                psk: Some(raw_psk.to_string()),
                token: Some(raw_token.to_string()),
                note: Some("Primary".to_string()),
                ..Default::default()
            },
        );
        store.hosts.insert(
            "bad-psk".to_string(),
            HostEntry {
                target: "10.70.0.51:2222".to_string(),
                psk: Some("not-64-hex-secret-material".to_string()),
                token: None,
                note: None,
                ..Default::default()
            },
        );

        let expected_fp = psk_fingerprint(&parse_psk_hex(raw_psk).unwrap());
        let table = format_host_list(&store);
        assert!(table.contains(&format!("psk:{expected_fp}")));
        assert!(table.contains("(token set)"));
        assert!(table.contains("(psk set)"));
        assert!(!table.contains(raw_psk));
        assert!(!table.contains("deadbeef"));
        assert!(!table.contains(raw_token));
        assert!(!table.contains("not-64-hex-secret-material"));

        let redacted_json = serde_json::to_string(&list_hosts_redacted(&store)).unwrap();
        assert!(redacted_json.contains(&expected_fp));
        assert!(!redacted_json.contains(raw_psk));
        assert!(!redacted_json.contains(raw_token));

        let dbg = format!("{:?}", store.hosts.get("prod-win").unwrap());
        assert!(!dbg.contains(raw_psk));
        assert!(!dbg.contains(raw_token));
    }

    #[test]
    fn rejects_path_traversal_alias_names() {
        assert!(validate_host_name("pcn25021101").is_ok());
        assert!(validate_host_name("win-01.lab_a").is_ok());
        assert!(validate_host_name("").is_err());
        assert!(validate_host_name("..").is_err());
        assert!(validate_host_name("../secret").is_err());
        assert!(validate_host_name("a/b").is_err());
        assert!(validate_host_name("a\\b").is_err());
        assert!(validate_host_name("bad name").is_err());
    }
}
