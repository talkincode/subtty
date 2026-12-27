//! Lite keeps the small UDP budget while idle. The TCP window is negotiated
//! at SYN, so only the UDP limits and per-read work change on live streams.
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Burst {
    bytes: usize,
    since: Option<Instant>,
    last: Option<Instant>,
}
impl Burst {
    pub fn observe(&mut self, now: Instant, bytes: usize) -> Option<bool> {
        if let Some(last) = self.last {
            if bytes != 0 {
                self.last = Some(now);
            } else if now.duration_since(last) >= Duration::from_millis(750) {
                *self = Self::default();
                return Some(false);
            }
        } else if bytes != 0 {
            if self
                .since
                .is_none_or(|t| now.duration_since(t) >= Duration::from_millis(100))
            {
                self.since = Some(now);
                self.bytes = 0;
            }
            self.bytes = self.bytes.saturating_add(bytes);
            if self.bytes >= 16 * 1024 {
                self.last = Some(now);
                return Some(true);
            }
        }
        None
    }

    pub fn read_limit(&self) -> usize {
        if self.last.is_some() {
            32768
        } else {
            8192
        }
    }
}

// Keep the UDP socket, authenticated link, and TCP sessions across route
// changes. A successful send only proves local routing, not peer liveness.
#[derive(Default)]
pub(super) struct Retry {
    failures: u8,
    next: Option<Instant>,
}
impl Retry {
    pub fn sent(&mut self, now: Instant, ok: bool) {
        if ok {
            *self = Self::default();
        } else if self.next.is_none_or(|t| now >= t) {
            self.failures = (self.failures + 1).min(5);
            self.next = Some(now + Duration::from_millis(250 << (self.failures - 1)));
        }
    }
    pub fn due(&self, now: Instant) -> bool {
        self.next.is_some_and(|t| now >= t)
    }
}

#[test]
fn low_rate_traffic_stays_small_and_bursts_decay() {
    let mut b = Burst::default();
    let t = Instant::now();
    for n in 0..10 {
        assert_eq!(b.observe(t + Duration::from_millis(n * 150), 4096), None);
    }
    let t = t + Duration::from_secs(2);
    assert_eq!(b.observe(t, 8192), None);
    assert_eq!(b.observe(t, 8192), Some(true));
    assert_eq!(b.read_limit(), 32768);
    assert_eq!(b.observe(t + Duration::from_millis(750), 0), Some(false));
    assert_eq!(b.read_limit(), 8192);
}

#[test]
fn repeated_errors_do_not_postpone_recovery() {
    let mut r = Retry::default();
    let t = Instant::now();
    r.sent(t, false);
    r.sent(t + Duration::from_millis(200), false);
    assert!(r.due(t + Duration::from_millis(250)));
    r.sent(t + Duration::from_millis(250), false);
    assert!(!r.due(t + Duration::from_millis(749)));
    r.sent(t + Duration::from_millis(750), true);
    assert!(!r.due(t + Duration::from_secs(10)));
}

use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};

#[derive(Default)]
pub(super) struct Pressure {
    pub low: bool,
    pub critical: bool,
    sampled: Option<Instant>,
}

impl Pressure {
    fn update(&mut self, free: usize, floor: usize) {
        self.critical = free < floor / 2;
        self.low = free < floor || (self.low && free < floor + floor / 2);
    }
    pub fn sample(&mut self, now: Instant, floor: usize) -> bool {
        if self
            .sampled
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(1))
        {
            return false;
        }
        self.sampled = Some(now);
        let previous = (self.low, self.critical);
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            if let Some(free) = text.lines().find_map(|line| {
                line.strip_prefix("MemAvailable:")?
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            }) {
                self.update(free, floor);
            }
        }
        previous != (self.low, self.critical)
    }
}

// An empty send queue is normal for a quiet shell. Only time out outstanding
// data without ACK progress, incomplete authentication or stalled file I/O.
pub(super) struct Watch {
    pub mode: Arc<AtomicU8>,
    opened: Instant,
    progress: Instant,
    outstanding: usize,
    blocked: Option<Instant>,
}

impl Watch {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            mode: Arc::default(),
            opened: now,
            progress: now,
            outstanding: 0,
            blocked: None,
        }
    }
    pub fn poll(
        &mut self,
        now: Instant,
        queued: usize,
        received: bool,
        low: bool,
    ) -> (usize, bool) {
        let acked = self.outstanding.saturating_sub(queued);
        if received || acked > 0 {
            self.progress = now;
        }
        if queued == 0 || acked > 0 {
            self.blocked = None;
        }
        if queued > 0 {
            self.blocked.get_or_insert(now);
        }
        let stale = match self.mode.load(Ordering::Acquire) {
            0 => now.duration_since(self.opened) >= Duration::from_secs(8),
            2 => {
                now.duration_since(self.progress) >= Duration::from_secs(if low { 30 } else { 90 })
            }
            _ => false,
        };
        (
            acked,
            stale
                || self.blocked.is_some_and(|t| {
                    now.duration_since(t) >= Duration::from_secs(if low { 15 } else { 45 })
                }),
        )
    }
    pub fn sent(&mut self, queued: usize) {
        self.outstanding = queued;
    }
}

// Grow only while TCP retires a sustained backlog. TCP congestion control
// remains authoritative. No throughput estimate survives a quiet period.
#[derive(Default)]
pub(super) struct Pacer {
    start: Option<Instant>,
    acked: usize,
    rate: u64,
}
impl Pacer {
    pub fn rate(&mut self, now: Instant, acked: usize, stalled: bool, low: bool) -> u64 {
        if low {
            *self = Self::default();
            return 3000;
        }
        let age = now.duration_since(*self.start.get_or_insert(now));
        self.acked += acked;
        if self.rate == 0 {
            self.rate = 4000;
        }
        if stalled || age >= Duration::from_millis(20) {
            let delivered = self.acked as u128 * 1000 / age.as_micros().max(1);
            if stalled || delivered < 512 {
                self.rate = (self.rate / 2).max(4000);
            } else if self.acked >= 32 * 1024 && delivered >= self.rate as u128 * 3 / 5 {
                self.rate = (self.rate * 3 / 2).min(24000);
            }
            self.acked = 0;
            self.start = Some(now);
        }
        self.rate
    }
}

#[test]
fn pressure_has_recovery_margin() {
    let mut m = Pressure::default();
    for (free, low, critical) in [
        (400, true, true),
        (1000, true, false),
        (1499, true, false),
        (1500, false, false),
    ] {
        m.update(free, 1000);
        assert_eq!((m.low, m.critical), (low, critical));
    }
}
#[test]
fn stale_handshake_and_stalled_writer_release_idle_shell_survives() {
    let mut w = Watch::new();
    let t = w.opened + Duration::from_secs(100);
    assert!(w.poll(t, 0, false, false).1);
    w.mode.store(1, Ordering::Release);
    assert!(!w.poll(t, 0, false, false).1);
    w.sent(4096);
    assert_eq!(w.poll(t, 2048, false, false), (2048, false));
    w.sent(2048);
    w.poll(t, 2048, false, false);
    assert!(w.poll(t + Duration::from_secs(46), 2048, false, false).1);
    w.mode.store(2, Ordering::Release);
    assert!(w.poll(t + Duration::from_secs(100), 2048, false, false).1);
}
#[test]
fn pacing_needs_feedback_and_backs_off() {
    let mut p = Pacer::default();
    let t = Instant::now();
    assert_eq!(p.rate(t, 0, false, false), 4000);
    for i in 1..10 {
        p.rate(t + Duration::from_millis(i * 20), 600000, false, false);
    }
    assert_eq!(p.rate, 24000);
    assert_eq!(
        p.rate(t + Duration::from_millis(200), 0, true, false),
        12000
    );
    assert_eq!(p.rate(t + Duration::from_millis(201), 0, false, true), 3000);
}
