//! An input connection belongs to one authenticated screen worker. Never
//! cache permission decisions, or replay a batch after a failed flush.
use super::{session, RustConnection};
use std::{
    cell::RefCell,
    env,
    ffi::OsString,
    time::{Duration, Instant},
};
use x11rb::protocol::{xproto::ConnectionExt as _, xtest::ConnectionExt as _};

#[derive(Default, serde::Serialize)]
struct Timing {
    logind_bus: bool,
    inherited_cpu: bool,
    session_us: u64,
    identity_us: u64,
    validate_us: u64,
    open_us: u64,
    issue_us: u64,
    fence_enqueue_us: u64,
    fence_us: u64,
    drain_us: u64,
    cpu_us: Option<u64>,
    runqueue_us: Option<u64>,
    other_wait_us: Option<u64>,
    connect_us: u64,
    sync_us: u64,
    reused: bool,
}
#[derive(PartialEq)]
struct Identity {
    session: String,
    display: String,
    authority: Option<OsString>,
    stamp: Option<std::time::SystemTime>,
}
struct Cached {
    key: Identity,
    conn: std::rc::Rc<RustConnection>,
    screen: usize,
    used: Instant,
}
#[derive(Default)]
struct Local {
    enabled: bool,
    cached: Option<Cached>,
    timing: Timing,
    hint: Hint,
    counters: Option<(u64, u64)>,
    started: Option<Instant>,
    issuing: Option<Instant>,
}
thread_local! {static LOCAL:RefCell<Local>=RefCell::new(Local::default());}

pub(crate) struct Scope;
impl Scope {
    pub(crate) fn start() -> Self {
        LOCAL.with(|l| {
            *l.borrow_mut() = Local {
                enabled: env::var_os("SUBTTY_DISABLE_INPUT_REUSE").is_none(),
                ..Default::default()
            }
        });
        Self
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        LOCAL.with(|l| *l.borrow_mut() = Local::default())
    }
}
#[derive(Default, Clone, Copy, serde::Deserialize)]
pub(crate) struct Hint {
    #[serde(skip)]
    pub inherited_cpu: bool,
    #[serde(skip)]
    pub stalled: bool,
    #[serde(skip)]
    pub point: Option<(i16, i16)>,
    pub x11_feedback: Option<[u32; 3]>,
}
pub(super) fn point(x: i16, y: i16) {
    LOCAL.with(|l| l.borrow_mut().hint.point = Some((x, y)))
}
pub(crate) fn hint() -> Hint {
    LOCAL.with(|l| l.borrow().hint)
}
fn schedstat() -> Option<(u64, u64)> {
    if env::var_os("SUBTTY_DISABLE_INPUT_DIAGNOSTICS").is_some() {
        return None;
    }
    let line = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let mut values = line.split_whitespace();
    Some((values.next()?.parse().ok()?, values.next()?.parse().ok()?))
}
fn breakdown(before: (u64, u64), after: (u64, u64), wall: u64) -> Option<(u64, u64, u64)> {
    let cpu = after.0.checked_sub(before.0)? / 1000;
    let wait = after.1.checked_sub(before.1)? / 1000;
    Some((cpu, wait, wall.saturating_sub(cpu.saturating_add(wait))))
}
pub(crate) fn begin(json: &str) {
    LOCAL.with(|l| {
        let mut s = l.borrow_mut();
        s.timing = Timing::default();
        s.issuing = None;
        s.started = Some(Instant::now());
        s.counters = schedstat();
        s.hint = serde_json::from_str(json).unwrap_or_default();
    })
}
pub(crate) fn inherited_cpu() {
    LOCAL.with(|l| {
        let mut s = l.borrow_mut();
        s.hint.inherited_cpu = true;
        s.timing.inherited_cpu = true;
    })
}
pub(crate) fn finish(success: bool, age: Duration) -> serde_json::Value {
    LOCAL.with(|l| {
        let mut s = l.borrow_mut();
        s.hint.stalled = age >= Duration::from_millis(40);
        if let (Some(start), Some(old)) = (s.started.take(), s.counters.take()) {
            if let Some((cpu, wait, other)) =
                schedstat().and_then(|end| breakdown(old, end, start.elapsed().as_micros() as u64))
            {
                s.timing.cpu_us = Some(cpu);
                s.timing.runqueue_us = Some(wait);
                s.timing.other_wait_us = Some(other);
            }
        }
        if !success {
            s.cached = None
        }
        serde_json::json!(s.timing)
    })
}
pub(super) fn synced(start: Instant, sent: Instant, replied: Instant) {
    LOCAL.with(|l| {
        let mut s = l.borrow_mut();
        let us = |d: Duration| d.as_micros() as u64;
        if let Some(begin) = s.issuing.take() {
            s.timing.issue_us += us(start.duration_since(begin))
        }
        s.timing.fence_enqueue_us += us(sent.duration_since(start));
        s.timing.fence_us += us(replied.duration_since(sent));
        s.timing.drain_us += us(replied.elapsed());
        s.timing.sync_us += us(start.elapsed());
    })
}
pub(super) fn connection() -> Result<(std::rc::Rc<RustConnection>, usize), String> {
    let start = Instant::now();
    let state = session::State::detect();
    let (enabled, old) = LOCAL.with(|l| {
        let mut s = l.borrow_mut();
        s.timing.logind_bus = session::logind::used();
        s.timing.session_us = start.elapsed().as_micros() as u64;
        (s.enabled, s.cached.take())
    });
    state.check()?;
    let start = Instant::now();
    let display = env::var("DISPLAY")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ":0".into());
    let authority = env::var_os("XAUTHORITY").or_else(|| {
        env::var_os("HOME").map(|h| {
            std::path::PathBuf::from(h)
                .join(".Xauthority")
                .into_os_string()
        })
    });
    let stamp = authority
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok()?.modified().ok());
    let cacheable = enabled
        && state.session_id.is_some()
        && state.active == Some(true)
        && state.locked == Some(false)
        && state.session == "x11"
        && state.display_matches != Some(false)
        && stamp.is_some();
    let key = Identity {
        session: state.session_id.unwrap_or_default(),
        display,
        authority,
        stamp,
    };
    let identity = Instant::now();
    let cached = old.filter(|c| {
        cacheable
            && c.key == key
            && c.used.elapsed() < Duration::from_secs(10)
            && c.conn
                .get_input_focus()
                .ok()
                .and_then(|r| r.reply().ok())
                .is_some()
    });
    let checked = Instant::now();
    let reused = cached.is_some();
    let (conn, screen) = if let Some(c) = cached {
        (c.conn, c.screen)
    } else {
        let (conn, n) = RustConnection::connect(Some(&key.display))
            .map_err(|e| format!("X11 connect failed: {e}"))?;
        conn.xtest_get_version(2, 2)
            .map_err(|e| format!("X11 XTEST unavailable: {e}"))?
            .reply()
            .map_err(|e| format!("X11 XTEST unavailable: {e}"))?;
        (std::rc::Rc::new(conn), n)
    };
    LOCAL.with(|l| {
        let mut s = l.borrow_mut();
        s.timing.connect_us = start.elapsed().as_micros() as u64;
        s.timing.identity_us = identity.duration_since(start).as_micros() as u64;
        s.timing.validate_us = checked.duration_since(identity).as_micros() as u64;
        if !reused {
            s.timing.open_us = checked.elapsed().as_micros() as u64;
        }
        s.issuing = Some(Instant::now());
        s.timing.reused = reused;
        if cacheable {
            s.cached = Some(Cached {
                key,
                conn: conn.clone(),
                screen,
                used: Instant::now(),
            })
        }
    });
    Ok((conn, screen))
}

#[test]
fn scheduler_accounting_saturates_and_rejects_resets() {
    assert_eq!(breakdown((1000, 0), (6000, 7000), 20), Some((5, 7, 8)));
    assert_eq!(breakdown((0, 0), (9000, 3000), 10), Some((9, 3, 0)));
    assert_eq!(breakdown((5000, 0), (1000, 0), 2), None);
}
