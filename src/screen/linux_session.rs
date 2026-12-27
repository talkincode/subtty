//! logind's graphical session is independent of the agent's terminal or SSH session.
#[path = "linux_logind.rs"]
pub(super) mod logind;
use serde::Serialize;
use std::{
    env,
    process::Command,
    time::{Duration, Instant},
};

#[derive(Default, Serialize)]
pub(super) struct State {
    pub session: String,
    pub session_id: Option<String>,
    pub active: Option<bool>,
    pub locked: Option<bool>,
    pub display_set: bool,
    pub display_matches: Option<bool>,
    #[serde(skip)]
    managed: bool,
    #[serde(skip)]
    verified_x11: bool,
}

fn loginctl(args: &[&str]) -> Option<String> {
    let out = Command::new("loginctl").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

impl State {
    fn parse(&mut self, properties: &str, display: &str) {
        self.verified_x11 = properties.lines().any(|line| line == "Type=x11");
        // logind may select a remaining SSH terminal after graphical logout.
        if self.managed
            && !self.verified_x11
            && !properties.lines().any(|line| line == "Type=wayland")
        {
            self.session = "none".into();
            self.session_id = None;
            self.active = Some(false);
            self.locked = None;
            return;
        }
        for line in properties.lines() {
            match line.split_once('=') {
                Some(("Id", id)) => self.session_id = Some(id.to_owned()),
                Some(("Type", kind @ ("wayland" | "x11"))) if self.session != "wayland" => {
                    self.session = kind.into()
                }
                Some(("Active", v)) => self.active = flag(v),
                Some(("LockedHint", v)) => self.locked = flag(v),
                Some(("Display", v)) if !v.is_empty() && !display.is_empty() => {
                    self.display_matches =
                        Some(v.trim_end_matches(".0") == display.trim_end_matches(".0"))
                }
                _ => {}
            }
        }
    }
    pub fn detect() -> Self {
        let display = env::var("DISPLAY").unwrap_or_default();
        let kind = env::var("XDG_SESSION_TYPE").unwrap_or_default();
        let wayland = kind == "wayland"
            || (kind != "x11" && env::var_os("WAYLAND_DISPLAY").is_some_and(|s| !s.is_empty()));
        let mut state = Self {
            session: if wayland {
                "wayland"
            } else if !display.is_empty() || kind == "x11" {
                "x11"
            } else {
                "unknown"
            }
            .into(),
            display_set: !display.is_empty(),
            managed: env::var("SUBTTY_SYSTEMD_USER").as_deref() == Ok("1"),
            ..Default::default()
        };
        if std::path::Path::new("/run/systemd/seats").exists() {
            if let Some(props) = logind::query().or_else(|| {
                loginctl(&[
                    "show-session",
                    "auto",
                    "-p",
                    "Id",
                    "-p",
                    "Active",
                    "-p",
                    "LockedHint",
                    "-p",
                    "Type",
                    "-p",
                    "Display",
                ])
            }) {
                state.parse(&props, &display);
            }
        }
        state
    }
    pub fn check(&self) -> Result<(), String> {
        let error = if self.session == "wayland" {
            "Wayland desktop capture is unavailable. Use an Xorg session."
        } else if self.locked == Some(true) {
            "desktop is locked"
        } else if self.active == Some(false) {
            "graphical session is inactive"
        } else if self.managed
            && (!self.verified_x11
                || !self.display_set
                || self.session != "x11"
                || self.active != Some(true)
                || self.locked != Some(false)
                || self.display_matches == Some(false))
        {
            "no verified active X11 session for this user service"
        } else {
            return Ok(());
        };
        Err(format!("Linux {error}"))
    }
}
fn flag(value: &str) -> Option<bool> {
    match value {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

// The monitor only invalidates a snapshot. The existing logind check remains
// authoritative, including on monitor startup, EOF, errors and reconnection.
struct Monitor {
    child: std::process::Child,
    ready: bool,
    banner: Vec<u8>,
}
impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Monitor {
    fn start() -> Option<Self> {
        use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
        use std::process::Stdio;
        let child = Command::new("/usr/bin/gdbus")
            .args(["monitor", "--system", "--dest", "org.freedesktop.login1"])
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mon = Self {
            child,
            ready: false,
            banner: Vec::new(),
        };
        let fd = mon.child.stdout.as_ref()?;
        fcntl_setfl(fd, fcntl_getfl(fd).ok()? | OFlags::NONBLOCK).ok()?;
        Some(mon)
    }

    fn changed(&mut self) -> Option<bool> {
        use std::io::{ErrorKind, Read};
        if self.child.try_wait().ok()?.is_some() {
            return None;
        }
        let mut buf = [0; 4096];
        let mut changed = false;
        for _ in 0..8 {
            match self.child.stdout.as_mut()?.read(&mut buf) {
                Ok(0) => return None,
                Ok(n) => {
                    changed = true;
                    if !self.ready {
                        self.banner.extend_from_slice(&buf[..n]);
                        if self
                            .banner
                            .windows(b"is owned by :".len())
                            .any(|s| s == b"is owned by :")
                        {
                            self.ready = true;
                            self.banner.clear();
                        } else if self.banner.len() > 1024 {
                            return None;
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return None,
            }
        }
        Some(changed)
    }
}

pub(super) struct Guard {
    last: Instant,
    started: bool,
    monitor: Option<Monitor>,
    session: Option<String>,
}
impl Guard {
    pub fn new() -> Self {
        Self {
            last: Instant::now(),
            started: false,
            monitor: None,
            session: None,
        }
    }
    pub fn watching(&self) -> bool {
        self.monitor.as_ref().is_some_and(|m| m.ready)
    }
    pub fn fd(&self) -> Option<&std::process::ChildStdout> {
        self.monitor.as_ref()?.child.stdout.as_ref()
    }
    pub fn check(&mut self) -> Result<(), String> {
        // One-shot screenshots need no subprocess beyond the original check.
        if !self.started && self.last.elapsed() >= Duration::from_millis(150) {
            self.started = true;
            if std::path::Path::new("/run/systemd/seats").exists()
                && env::var("SUBTTY_SYSTEMD_USER").as_deref() == Ok("1")
                && env::var_os("SUBTTY_DISABLE_SESSION_WATCH").is_none()
            {
                self.monitor = Monitor::start();
            }
        }
        let changed = match self.monitor.as_mut().map(Monitor::changed) {
            Some(None) => {
                self.monitor = None;
                true
            }
            Some(Some(v)) => v,
            None => false,
        };
        let limit = if self.watching() {
            Duration::from_secs(1)
        } else {
            Duration::from_millis(150)
        };
        if changed || self.last.elapsed() >= limit {
            let state = State::detect();
            state.check()?;
            if state.managed && self.session.is_some() && self.session != state.session_id {
                return Err("Linux graphical session changed".into());
            }
            self.session = state.session_id;
            self.last = Instant::now();
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_session_requires_positive_evidence() {
        let mut s = State {
            managed: true,
            display_set: true,
            ..Default::default()
        };
        assert!(s.check().is_err());
        s.parse(
            "Id=3\nType=x11\nActive=yes\nLockedHint=no\nDisplay=:1",
            ":1.0",
        );
        assert!(s.check().is_ok());
        for prop in ["LockedHint=yes", "Active=no", "Display=:2", "Type=wayland"] {
            s.parse(&format!("Type=x11\n{prop}"), ":1");
            assert!(s.check().is_err());
            s.parse("Type=x11\nLockedHint=no\nActive=yes\nDisplay=:1", ":1");
        }
        s.parse("Id=18\nType=tty\nActive=yes\nLockedHint=no", "");
        assert_eq!(s.session, "none");
        assert!(s.check().is_err());
    }
}
