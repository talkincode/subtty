//! Operational telemetry, rotating JSONL audit log, and self-upgrade helpers.
//!
//! - `AuditLogger`: thread-safe JSONL writer rotating at 10 MiB to `<path>.1`.
//!   No-op when path is `None`. Scrubs PSK/token values before writing.
//! - `NodeInfo` / `collect_node_info`: live runtime + Subnetra Wire v1 counters snapshot.
//! - `trigger_self_upgrade`: cross-platform staged binary replacement with `.bak` backup
//!   and detached service restart (Windows Task Scheduler outside Job Object, Linux systemd,
//!   macOS launchd).

use crate::netstack::NetStats;
use serde::{Deserialize, Serialize};
use std::fmt::Display;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Automatic audit log rotation threshold (10 MiB).
pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;
const MAX_DETAIL_CHARS: usize = 512;

/// Single JSONL audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts: u64,
    pub peer: String,
    pub op: String,
    pub detail: String,
    pub ok: bool,
}

#[derive(Debug)]
struct AuditInner {
    path: PathBuf,
    max_bytes: u64,
    lock: Mutex<()>,
}

/// Thread-safe, clonable rotating JSONL audit logger.
///
/// Becomes a zero-overhead no-op when constructed with `None`.
#[derive(Debug, Clone)]
pub struct AuditLogger {
    inner: Option<Arc<AuditInner>>,
}

impl AuditLogger {
    /// Construct a disabled (no-op) audit logger.
    pub fn noop() -> Self {
        Self { inner: None }
    }

    /// Construct an audit logger writing to `path` with the default 10 MiB rotation limit.
    /// If `path` is `None`, all log calls are no-ops.
    pub fn new(path: Option<PathBuf>) -> Self {
        Self::with_max_bytes(path, DEFAULT_AUDIT_MAX_BYTES)
    }

    /// Construct an audit logger with a custom rotation threshold (useful for tests).
    pub fn with_max_bytes(path: Option<PathBuf>, max_bytes: u64) -> Self {
        Self {
            inner: path.map(|p| {
                Arc::new(AuditInner {
                    path: p,
                    max_bytes: max_bytes.max(1),
                    lock: Mutex::new(()),
                })
            }),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    pub fn path(&self) -> Option<&Path> {
        self.inner.as_deref().map(|i| i.path.as_path())
    }

    /// Append one JSONL audit event. Automatically rotates `<path>` -> `<path>.1` when
    /// the file would exceed `max_bytes`. Never logs PSK/token values.
    pub fn log(&self, peer: &str, op: &str, detail: &str, ok: bool) {
        let Some(ref inner) = self.inner else {
            return;
        };

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let record = AuditRecord {
            ts,
            peer: peer.to_string(),
            op: op.to_string(),
            detail: sanitize_audit_detail(detail),
            ok,
        };
        let Ok(mut line) = serde_json::to_string(&record) else {
            return;
        };
        line.push('\n');

        let _guard = match inner.lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if let Some(parent) = inner.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }

        if let Ok(meta) = fs::metadata(&inner.path) {
            if meta.len() > 0 && meta.len().saturating_add(line.len() as u64) > inner.max_bytes {
                let backup = rotated_backup_path(&inner.path);
                #[cfg(windows)]
                {
                    if backup.exists() {
                        let _ = fs::remove_file(&backup);
                    }
                }
                let _ = fs::rename(&inner.path, &backup);
            }
        }

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut file) = opts.open(&inner.path) {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

/// Compute `<path>.1` rotation backup path without replacing existing extensions.
pub fn rotated_backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

/// Scrub any accidental PSK/token flag or env assignments from an audit detail string.
pub fn sanitize_audit_detail(detail: &str) -> String {
    let mut out_tokens: Vec<String> = Vec::new();
    let mut redact_next = false;

    for raw in detail.split_whitespace() {
        if redact_next {
            out_tokens.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        if lower == "--psk" || lower == "--token" {
            out_tokens.push(raw.to_string());
            redact_next = true;
            continue;
        }
        if let Some((k, _)) = raw.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if kl == "--psk"
                || kl == "--token"
                || kl == "subtty_psk"
                || kl == "subtty_token"
                || kl == "psk"
                || kl == "token"
            {
                out_tokens.push(format!("{k}=[REDACTED]"));
                continue;
            }
        }
        out_tokens.push(raw.to_string());
    }

    let joined = out_tokens.join(" ");
    let mut clean: String = joined
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_DETAIL_CHARS)
        .collect();
    if joined.chars().count() > MAX_DETAIL_CHARS {
        clean.push_str("...");
    }
    clean
}

/// Live agent identity, session context, and Subnetra Wire v1 / TCP counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub pid: u32,
    pub session_id: u32,
    pub hostname: String,
    pub username: String,
    pub uptime_secs: u64,
    pub overlay_ip: String,
    pub listen_port: u16,
    pub udp_tx: u64,
    pub udp_rx: u64,
    pub udp_drop: u64,
    pub keepalive_tx: u64,
    pub tcp_accepted: u64,
    pub active_sessions: u64,
}

/// Collect a live `NodeInfo` snapshot from process metadata and `NetStats`.
pub fn collect_node_info(
    overlay_ip: impl Display,
    listen_port: u16,
    start_time: Instant,
    stats: &NetStats,
) -> NodeInfo {
    NodeInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        pid: std::process::id(),
        session_id: current_session_id(),
        hostname: current_hostname(),
        username: current_username(),
        uptime_secs: start_time.elapsed().as_secs(),
        overlay_ip: overlay_ip.to_string(),
        listen_port,
        udp_tx: stats.udp_tx.load(Ordering::Relaxed),
        udp_rx: stats.udp_rx.load(Ordering::Relaxed),
        udp_drop: stats.udp_drop.load(Ordering::Relaxed),
        keepalive_tx: stats.keepalive_tx.load(Ordering::Relaxed),
        tcp_accepted: stats.tcp_accepted.load(Ordering::Relaxed),
        active_sessions: stats.active_sessions.load(Ordering::Relaxed),
    }
}

fn current_session_id() -> u32 {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
        use windows_sys::Win32::System::Threading::GetCurrentProcessId;
        let mut sid: u32 = 0;
        let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
        if ok != 0 {
            sid
        } else {
            0
        }
    }
    #[cfg(unix)]
    {
        let sid = unsafe { libc::getsid(0) };
        if sid >= 0 {
            sid as u32
        } else {
            0
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        0
    }
}

fn current_hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let name = String::from_utf8_lossy(&buf[..end]).trim().to_string();
            if !name.is_empty() {
                return name;
            }
        }
        if let Ok(h) = std::env::var("HOSTNAME") {
            let t = h.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        "unknown".to_string()
    }
    #[cfg(windows)]
    {
        if let Ok(h) = std::env::var("COMPUTERNAME") {
            let t = h.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        "unknown".to_string()
    }
    #[cfg(not(any(windows, unix)))]
    {
        "unknown".to_string()
    }
}

fn current_username() -> String {
    #[cfg(windows)]
    {
        if let Ok(u) = std::env::var("USERNAME") {
            let t = u.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        "unknown".to_string()
    }
    #[cfg(unix)]
    {
        for key in ["USER", "LOGNAME"] {
            if let Ok(u) = std::env::var(key) {
                let t = u.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
        format!("uid:{}", unsafe { libc::geteuid() })
    }
    #[cfg(not(any(windows, unix)))]
    {
        "unknown".to_string()
    }
}

fn validate_service_name(service_name: &str) -> Result<(), String> {
    if service_name.is_empty() || service_name.len() > 128 {
        return Err("invalid service_name length".to_string());
    }
    if !service_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid service_name '{service_name}' (allowed: A-Z, a-z, 0-9, '-', '_', '.')"
        ));
    }
    Ok(())
}

/// Build the Windows upgrade `.cmd` script with `.bak` backup, staged binary move,
/// `net start` rollback on failure, and self-deleting `schtasks` cleanup.
#[cfg(any(windows, test))]
fn build_windows_upgrade_script(exe: &str, staged: &str, service_name: &str) -> Result<String, String> {
    for (label, val) in [("exe", exe), ("staged", staged)] {
        if val.is_empty()
            || val
                .chars()
                .any(|c| matches!(c, '"' | '%' | '!' | '&' | '|' | '<' | '>' | '\r' | '\n'))
        {
            return Err(format!("unsafe characters in {label} path for batch upgrade script"));
        }
    }
    validate_service_name(service_name)?;
    let bak = format!("{exe}.bak");
    Ok(format!(
        "@echo off\r\n\
         setlocal\r\n\
         timeout /t 2 /nobreak >nul 2>&1 || ping -n 3 127.0.0.1 >nul\r\n\
         net stop \"{service_name}\" >nul 2>&1\r\n\
         ping -n 2 127.0.0.1 >nul\r\n\
         copy /Y \"{exe}\" \"{bak}\" >nul\r\n\
         if errorlevel 1 goto cleanup\r\n\
         move /Y \"{staged}\" \"{exe}\" >nul\r\n\
         if errorlevel 1 goto rollback\r\n\
         net start \"{service_name}\" >nul 2>&1\r\n\
         if errorlevel 1 goto rollback\r\n\
         goto cleanup\r\n\
         :rollback\r\n\
         if exist \"{bak}\" copy /Y \"{bak}\" \"{exe}\" >nul\r\n\
         net start \"{service_name}\" >nul 2>&1\r\n\
         :cleanup\r\n\
         schtasks /Delete /TN subtty_self_upgrade /F >nul 2>&1\r\n\
         del /F /Q \"%~f0\" >nul 2>&1\r\n"
    ))
}

/// Backup `<exe>` to `<exe>.bak` and atomically replace `<exe>` with `<staged>` (`0755`).
#[cfg(unix)]
pub fn backup_and_replace_unix_binary(exe: &Path, staged: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;

    let mut bak_os = exe.as_os_str().to_os_string();
    bak_os.push(".bak");
    let bak = PathBuf::from(bak_os);

    fs::copy(exe, &bak)
        .map_err(|e| format!("failed to back up {} to {}: {e}", exe.display(), bak.display()))?;
    let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(0o755));

    // Stage into a sibling temp file in the executable's directory so `rename` is guaranteed
    // same-filesystem and atomic even if `staged` lives on `/tmp` or another mount.
    let mut tmp_os = exe.as_os_str().to_os_string();
    tmp_os.push(format!(".upgrade.tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);

    fs::copy(staged, &tmp)
        .map_err(|e| format!("failed to stage {} -> {}: {e}", staged.display(), tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to chmod 0755 {}: {e}", tmp.display())
    })?;

    fs::rename(&tmp, exe).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to atomically replace {}: {e}", exe.display())
    })?;

    let _ = fs::remove_file(staged);
    Ok(bak)
}

#[cfg(unix)]
fn spawn_detached_sh(script: &str) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // Detach into its own session so stopping the parent agent does not SIGHUP/SIGTERM the restart.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }

    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("failed to spawn detached restart helper: {e}"))
}

/// Trigger a staged self-upgrade of the running `subtty` binary and restart its service.
///
/// - **Windows**: writes a self-cleaning `.cmd` upgrade script (with `.bak` backup and automatic
///   rollback if `net start` fails) and launches it via a one-shot `schtasks` job (`subtty_self_upgrade`)
///   running outside the current process tree / Job Object.
/// - **Linux**: backs up `<exe>` to `<exe>.bak`, atomically replaces `<exe>` (`0755`), and spawns
///   detached `sh -c "sleep 1; systemctl restart <svc>"`.
/// - **macOS**: backs up `<exe>` to `<exe>.bak`, atomically replaces `<exe>` (`0755`), and spawns
///   detached `sh -c "sleep 1; launchctl kickstart -k gui/$(id -u)/net.talkincode.subtty.<svc>"`.
pub fn trigger_self_upgrade(staged_path: &str, service_name: &str) -> Result<String, String> {
    validate_service_name(service_name)?;

    let staged = Path::new(staged_path.trim());
    if staged.as_os_str().is_empty() {
        return Err("staged_path must not be empty".to_string());
    }
    let meta = fs::metadata(staged)
        .map_err(|e| format!("staged binary '{}' not accessible: {e}", staged.display()))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!(
            "staged binary '{}' must be a non-empty regular file",
            staged.display()
        ));
    }

    let exe = std::env::current_exe()
        .map_err(|e| format!("failed to locate current executable: {e}"))?;
    let staged_canon = fs::canonicalize(staged).unwrap_or_else(|_| staged.to_path_buf());
    let exe_canon = fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
    if staged_canon == exe_canon {
        return Err("staged_path points to the currently running executable".to_string());
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        // Strip extended-length verbatim prefix (`\\?\`) if present so cmd.exe / net / move work cleanly.
        let strip_verbatim = |p: &Path| -> String {
            let s = p.display().to_string();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        };
        let exe_str = strip_verbatim(&exe_canon);
        let staged_str = strip_verbatim(&staged_canon);

        let script_body = build_windows_upgrade_script(&exe_str, &staged_str, service_name)?;
        let script_path = PathBuf::from(format!("{exe_str}.upgrade.cmd"));
        fs::write(&script_path, script_body).map_err(|e| {
            format!(
                "failed to write upgrade script {}: {e}",
                script_path.display()
            )
        })?;
        let script_str = strip_verbatim(&script_path);
        let tr_arg = format!("cmd.exe /C \"{script_str}\"");

        // Try creating the one-shot scheduled task as SYSTEM / HIGHEST first (service mode),
        // then fall back to current user context if running unprivileged.
        let create_sys = Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                "subtty_self_upgrade",
                "/TR",
                &tr_arg,
                "/SC",
                "ONCE",
                "/ST",
                "00:00",
                "/RU",
                "SYSTEM",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("failed to invoke schtasks /Create: {e}"))?;

        if !create_sys.status.success() {
            let create_user = Command::new("schtasks")
                .args([
                    "/Create",
                    "/TN",
                    "subtty_self_upgrade",
                    "/TR",
                    &tr_arg,
                    "/SC",
                    "ONCE",
                    "/ST",
                    "00:00",
                    "/F",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("failed to invoke schtasks /Create (user): {e}"))?;

            if !create_user.status.success() {
                let _ = fs::remove_file(&script_path);
                return Err(format!(
                    "schtasks /Create failed: sys='{}' user='{}'",
                    String::from_utf8_lossy(&create_sys.stderr).trim(),
                    String::from_utf8_lossy(&create_user.stderr).trim()
                ));
            }
        }

        let run_out = Command::new("schtasks")
            .args(["/Run", "/TN", "subtty_self_upgrade"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("failed to invoke schtasks /Run: {e}"))?;
        if !run_out.status.success() {
            let _ = Command::new("schtasks")
                .args(["/Delete", "/TN", "subtty_self_upgrade", "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let _ = fs::remove_file(&script_path);
            return Err(format!(
                "schtasks /Run failed: {}",
                String::from_utf8_lossy(&run_out.stderr).trim()
            ));
        }

        Ok(format!(
            "scheduled Windows self-upgrade task 'subtty_self_upgrade' for service '{service_name}' ({staged_str} -> {exe_str})"
        ))
    }

    #[cfg(target_os = "linux")]
    {
        let bak = backup_and_replace_unix_binary(&exe_canon, &staged_canon)?;
        let scope = if std::env::var("SUBTTY_SYSTEMD_USER").as_deref() == Ok("1") { "--user " } else { "" };
        let script = format!("sleep 1; systemctl {scope}restart {service_name}");
        spawn_detached_sh(&script)?;
        Ok(format!(
            "replaced {} (backup: {}) and scheduled systemd restart of '{service_name}'",
            exe_canon.display(),
            bak.display()
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let bak = backup_and_replace_unix_binary(&exe_canon, &staged_canon)?;
        let label = format!("net.talkincode.subtty.{service_name}");
        let script = format!("sleep 1; launchctl kickstart -k gui/$(id -u)/{label}");
        spawn_detached_sh(&script)?;
        Ok(format!(
            "replaced {} (backup: {}) and scheduled launchd kickstart of '{label}'",
            exe_canon.display(),
            bak.display()
        ))
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (exe_canon, staged_canon);
        Err("self-upgrade is not supported on this platform".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "subtty-audit-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn audit_logger_noop_does_nothing() {
        let logger = AuditLogger::noop();
        assert!(!logger.is_enabled());
        assert!(logger.path().is_none());
        logger.log("10.70.0.1:5555", "exec", "whoami", true);
    }

    #[test]
    fn audit_logger_writes_jsonl_rotates_and_scrubs_secrets() {
        let dir = make_temp_dir("rotate");
        let log_path = dir.join("audit.jsonl");
        let logger = AuditLogger::with_max_bytes(Some(log_path.clone()), 180);
        assert!(logger.is_enabled());

        let secret_psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let secret_tok = "my-secret-token-xyz";

        logger.log(
            "10.70.0.1:4000",
            "exec",
            &format!("subtty --psk {secret_psk} --token={secret_tok} SUBTTY_PSK={secret_psk} whoami"),
            true,
        );
        logger.log("10.70.0.1:4001", "file_put", "/tmp/a.bin", true);
        logger.log("10.70.0.1:4002", "auth", "invalid proof", false);

        let cur = fs::read_to_string(&log_path).unwrap();
        let bak_path = rotated_backup_path(&log_path);
        assert!(bak_path.exists(), "expected rotated .1 backup file");
        let bak = fs::read_to_string(&bak_path).unwrap();

        let combined = format!("{bak}{cur}");
        assert!(!combined.contains(secret_psk), "audit log must never contain PSK");
        assert!(!combined.contains(secret_tok), "audit log must never contain token");
        assert!(combined.contains("[REDACTED]"));

        // Every line in both files must be valid AuditRecord JSON
        let mut count = 0;
        for line in combined.lines() {
            let rec: AuditRecord = serde_json::from_str(line).unwrap();
            assert!(rec.ts > 0);
            assert!(!rec.peer.is_empty());
            count += 1;
        }
        assert_eq!(count, 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_node_info_reads_stats_and_serializes() {
        let stats = NetStats::default();
        stats.udp_tx.store(10, Ordering::Relaxed);
        stats.udp_rx.store(20, Ordering::Relaxed);
        stats.udp_drop.store(2, Ordering::Relaxed);
        stats.keepalive_tx.store(3, Ordering::Relaxed);
        stats.tcp_accepted.store(4, Ordering::Relaxed);
        stats.active_sessions.store(1, Ordering::Relaxed);

        let info = collect_node_info(Ipv4Addr::new(10, 70, 0, 10), 2222, Instant::now(), &stats);
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.os, std::env::consts::OS);
        assert_eq!(info.arch, std::env::consts::ARCH);
        assert_eq!(info.pid, std::process::id());
        assert_eq!(info.overlay_ip, "10.70.0.10");
        assert_eq!(info.listen_port, 2222);
        assert_eq!(info.udp_tx, 10);
        assert_eq!(info.udp_rx, 20);
        assert_eq!(info.udp_drop, 2);
        assert_eq!(info.keepalive_tx, 3);
        assert_eq!(info.tcp_accepted, 4);
        assert_eq!(info.active_sessions, 1);
        assert!(!info.hostname.is_empty());
        assert!(!info.username.is_empty());

        let json = serde_json::to_string(&info).unwrap();
        let parsed: NodeInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, info);
    }

    #[test]
    fn windows_upgrade_script_contains_rollback_and_rejects_injection() {
        let script = build_windows_upgrade_script(
            r"C:\Program Files\subtty\subtty.exe",
            r"C:\ProgramData\subtty\subtty.new.exe",
            "subtty",
        )
        .unwrap();
        assert!(script.contains("net stop \"subtty\""));
        assert!(script.contains("copy /Y \"C:\\Program Files\\subtty\\subtty.exe\" \"C:\\Program Files\\subtty\\subtty.exe.bak\""));
        assert!(script.contains("move /Y \"C:\\ProgramData\\subtty\\subtty.new.exe\" \"C:\\Program Files\\subtty\\subtty.exe\""));
        assert!(script.contains("net start \"subtty\""));
        assert!(script.contains(":rollback"));
        assert!(script.contains("schtasks /Delete /TN subtty_self_upgrade /F"));

        assert!(build_windows_upgrade_script(r"C:\a&calc.exe", r"C:\b.exe", "subtty").is_err());
        assert!(build_windows_upgrade_script(r"C:\a.exe", r"C:\b.exe", "subtty&calc").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_atomic_binary_backup_and_replace() {
        use std::os::unix::fs::PermissionsExt;

        let dir = make_temp_dir("unix-upgrade");
        let exe = dir.join("subtty");
        let staged = dir.join("subtty.staged");
        fs::write(&exe, b"old-binary-v1").unwrap();
        fs::write(&staged, b"new-binary-v2").unwrap();

        let bak = backup_and_replace_unix_binary(&exe, &staged).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new-binary-v2");
        assert_eq!(fs::read(&bak).unwrap(), b"old-binary-v1");
        assert!(!staged.exists());

        let mode = fs::metadata(&exe).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        let _ = fs::remove_dir_all(&dir);
    }
}
