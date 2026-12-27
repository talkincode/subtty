//! Bounded browser input-to-canvas samples. A viewer may only tune its own
//! capture cadence. Neither this identifier nor the samples grant access.
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

#[path = "linux_trial.rs"]
mod trial;
pub(in crate::screen) use trial::Trial;
pub(super) struct Feedback {
    pub trial: Trial,
    pub local: bool,
    pub local_us: u32,
    pub context: super::PressureKind,
    pub tuned: bool,
    pub id: u32,
    samples: std::collections::VecDeque<u32>,
    last: Option<Instant>,
    pub p95: u32,
    high: bool,
}
impl Default for Feedback {
    fn default() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        Self {
            trial: Trial::default(),
            local: false,
            local_us: 0,
            context: Default::default(),
            tuned: false,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            samples: Default::default(),
            last: None,
            p95: 0,
            high: false,
        }
    }
}
impl Feedback {
    pub fn update(&mut self, sample: Option<[u32; 3]>, observed: u32, now: Instant) {
        if self
            .last
            .is_some_and(|t| now.saturating_duration_since(t) > Duration::from_secs(8))
        {
            self.samples.clear();
            self.high = false;
            self.p95 = 0;
            self.last = None;
        }
        let Some([id, generation, us]) = sample else {
            return;
        };
        if id != self.id
            || generation == 0
            || generation != observed
            || !(1000..=2_000_000).contains(&us)
        {
            return;
        }
        if self.local {
            self.local_us = us;
            return;
        }
        if std::env::var_os("SUBTTY_DISABLE_SCHEDULE_TRIAL").is_none() {
            self.trial.sample(us, now, self.context, self.tuned);
        }
        self.last = Some(now);
        if self.samples.len() == 24 {
            self.samples.pop_front();
        }
        self.samples.push_back(us);
        let mut sorted: Vec<_> = self.samples.iter().copied().collect();
        sorted.sort_unstable();
        self.p95 = sorted[(sorted.len() * 95).div_ceil(100) - 1];
        if sorted.len() >= 5 {
            if self.p95 > 48000 {
                self.high = true
            } else if self.p95 < 38000 {
                self.high = false
            }
        }
    }
    pub fn high(&self, now: Instant) -> bool {
        self.high
            && self
                .last
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(8))
    }
}
#[test]
fn feedback_is_scoped_bounded_and_expires() {
    let mut f = Feedback::default();
    let now = Instant::now();
    for s in [[f.id + 1, 1, 99000], [f.id, 2, 99000], [f.id, 1, u32::MAX]] {
        f.update(Some(s), 1, now)
    }
    assert_eq!(f.p95, 0);
    for i in 1..=5 {
        f.update(Some([f.id, i, 51000]), i, now)
    }
    assert!(f.high(now));
    assert!(!f.high(now + Duration::from_secs(9)));
    for i in 6..=30 {
        f.update(Some([f.id, i, 30000]), i, now)
    }
    assert_eq!(f.samples.len(), 24);
    assert!(!f.high(now));
}

#[test]
fn local_samples_leave_motion_history_untouched() {
    let mut f = Feedback::default();
    let now = Instant::now();
    for i in 1..=6 {
        f.update(Some([f.id, i, 60000]), i, now)
    }
    assert!(f.high(now));
    f.local = true;
    for i in 7..=35 {
        f.update(Some([f.id, i, 15000]), i, now)
    }
    assert_eq!(f.local_us, 15000);
    assert_eq!(f.p95, 60000);
    assert_eq!(f.samples.len(), 6);
}
