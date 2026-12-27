//! Measure the fraction of wall time for which runnable tasks stalled on CPU.
//! PSI total is monotonic in microseconds. Unsupported kernels use the
//! existing per-stream latency policy.
use std::time::Instant;

#[derive(Default)]
pub(in crate::screen) struct Pressure {
    previous: Option<(Instant, u64)>,
    pub percent: Option<u8>,
    pub high: bool,
    previous_wait: Option<(Instant, u64)>,
    pub jitter_us: Option<u64>,
    pub burst: bool,
    sustained: bool,
    counters: Option<(u64, u64)>,
    pub steal_pct: Option<u8>,
}
fn total(s: &str) -> Option<u64> {
    s.lines()
        .find(|s| s.starts_with("some "))?
        .split_whitespace()
        .find_map(|v| v.strip_prefix("total=")?.parse().ok())
}
// /proc/stat exposes time stolen by the hypervisor on supported guests.
// Zero is not proof of an idle host. Never infer host activity from PSI.
fn counters(text: &str) -> Option<(u64, u64)> {
    let mut fields = text.lines().next()?.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let mut total = 0u64;
    let mut steal = 0;
    for i in 0..8 {
        let ticks = fields.next()?.parse::<u64>().ok()?;
        total = total.checked_add(ticks)?;
        if i == 7 {
            steal = ticks
        }
    }
    Some((total, steal))
}
fn stolen(old: (u64, u64), new: (u64, u64)) -> Option<u8> {
    let elapsed = new.0.checked_sub(old.0)?;
    let steal = new.1.checked_sub(old.1)?;
    if elapsed == 0 || steal > elapsed {
        return None;
    }
    Some((100 * u128::from(steal) / u128::from(elapsed)) as u8)
}
impl Pressure {
    // Run-queue time excludes sleep and work. Sample the encoder thread
    // every four frames, using a fresh PSI reading from the same interval.
    pub fn sample(&mut self, fps: u8) {
        self.refresh();
        let now = Instant::now();
        let wait = if self.percent.is_some()
            && std::env::var_os("SUBTTY_DISABLE_SCHED_JITTER").is_none()
        {
            std::fs::read_to_string("/proc/thread-self/schedstat")
                .ok()
                .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        } else {
            None
        };
        self.jitter_us = self.previous_wait.take().and_then(|(then, old)| {
            if now.duration_since(then) > std::time::Duration::from_secs(1) {
                return None;
            }
            Some(wait?.checked_sub(old)? / 1000)
        });
        self.previous_wait = wait.map(|v| (now, v));
        self.combine(fps);
    }
    fn combine(&mut self, fps: u8) {
        let threshold = 1_000_000 / u64::from(fps.clamp(1, 30)) / 5;
        self.burst = self.percent.is_some_and(|p| p >= 3)
            && self.jitter_us.is_some_and(|us| us >= threshold);
        self.high = self.sustained || self.burst;
    }
    pub fn refresh(&mut self) {
        if std::env::var_os("SUBTTY_DISABLE_CPU_PRESSURE").is_some() {
            *self = Self::default();
            return;
        }
        let sample = std::fs::read_to_string("/proc/pressure/cpu")
            .ok()
            .and_then(|s| total(&s));
        let current = std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|v| counters(&v));
        self.steal_pct = self
            .counters
            .zip(current)
            .and_then(|(old, new)| stolen(old, new));
        self.counters = current;
        self.record(Instant::now(), sample)
    }
    fn record(&mut self, now: Instant, sample: Option<u64>) {
        let prev = self.previous.take();
        self.previous = sample.map(|n| (now, n));
        self.percent = prev.and_then(|(then, value)| {
            let elapsed = now.saturating_duration_since(then).as_micros();
            if !(65_000..=5_000_000).contains(&elapsed) {
                return None;
            }
            let delta = sample?.checked_sub(value)?;
            Some(((u128::from(delta) * 100 / elapsed).min(100)) as u8)
        });
        self.sustained = self
            .percent
            .is_some_and(|n| n >= if self.sustained { 8 } else { 14 });
        self.high = self.sustained;
    }
}

#[test]
fn psi_hysteresis_restart_and_missing_data() {
    assert_eq!(total("some avg10=0.00 total=150\nfull total=50"), Some(150));
    assert_eq!(total("full total=5"), None);
    let mut p = Pressure::default();
    let t = Instant::now();
    for (i, (v, high)) in [
        (0, false),
        (150000, true),
        (250000, true),
        (315000, false),
        (0, false),
    ]
    .into_iter()
    .enumerate()
    {
        p.record(t + std::time::Duration::from_secs(i as u64), Some(v));
        assert_eq!(p.high, high);
    }
    p.record(t, None);
    assert_eq!(p.percent, None);
}

#[test]
fn jitter_requires_concurrent_contention() {
    let mut p = Pressure {
        percent: Some(4),
        jitter_us: Some(7500),
        ..Default::default()
    };
    p.combine(30);
    assert!(p.high && p.burst);
    p.percent = Some(1);
    p.combine(30);
    assert!(!p.high);
    p.percent = Some(4);
    p.jitter_us = None;
    p.combine(30);
    assert!(!p.high);
}

#[test]
fn steal_is_a_delta_and_excludes_guest_double_count() {
    let v = counters("cpu 10 0 10 70 0 0 0 10 9 8\ncpu0 1 2").unwrap();
    assert_eq!(v, (100, 10));
    assert_eq!(stolen((50, 5), v), Some(10));
    assert_eq!(stolen(v, v), None);
    assert_eq!(stolen(v, (5, 0)), None);
    assert_eq!(counters("cpu 1 2 3"), None);
}
