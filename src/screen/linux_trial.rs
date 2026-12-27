//! A bounded per-viewer experiment. Only confirmed input-to-canvas samples
//! from the policy in effect when the input ran can advance a window.
use crate::screen::pace::PressureKind;
use std::time::{Duration, Instant};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    #[default]
    Baseline,
    Trial,
    Verified,
    Cooldown,
}

#[derive(Default, Debug, Clone, Copy, serde::Serialize)]
pub(in crate::screen) struct Trial {
    phase: Phase,
    baseline_us: u32,
    trial_us: u32,
    baseline_median_us: u32,
    pub rollbacks: u32,
    pub accepted: u32,
    #[serde(skip)]
    window: [u32; 20],
    #[serde(skip)]
    medians: [u32; 2],
    #[serde(skip)]
    reference: [u32; 2],
    pub windows: u32,
    used: usize,
    #[serde(skip)]
    last: Option<Instant>,
    #[serde(skip)]
    context: Option<PressureKind>,
}

impl Trial {
    pub fn active(&self, now: Instant) -> bool {
        matches!(self.phase, Phase::Trial | Phase::Verified)
            && self
                .last
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(8))
    }
    fn reset(&mut self) {
        *self = Self {
            rollbacks: self.rollbacks,
            accepted: self.accepted,
            windows: self.windows,
            ..Self::default()
        };
    }
    fn revert(&mut self) {
        self.phase = Phase::Cooldown;
        self.rollbacks = self.rollbacks.saturating_add(1);
        self.used = 0;
    }
    pub fn sample(&mut self, us: u32, now: Instant, context: PressureKind, tuned: bool) {
        if self.context != Some(context)
            || self
                .last
                .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(8))
        {
            self.reset();
            self.context = Some(context);
        }
        if self.active(now) != tuned {
            return;
        }
        self.last = Some(now);
        if self.phase == Phase::Cooldown {
            self.used += 1;
            if self.used == 16 {
                self.reset()
            }
            return;
        }
        if tuned && us > self.baseline_us.saturating_mul(2).max(100_000) {
            self.trial_us = us;
            self.revert();
            return;
        }
        self.window[self.used] = us;
        self.used += 1;
        if !self.used.is_multiple_of(10) {
            return;
        }
        self.windows = self.windows.saturating_add(1);
        let block = self.used / 10 - 1;
        let slice = &mut self.window[block * 10..self.used];
        slice.sort_unstable();
        self.medians[block] = (slice[4] + slice[5]) / 2;
        let paired = std::env::var_os("SUBTTY_DISABLE_CROSS_WINDOW").is_none();
        if paired && self.used == 10 {
            return;
        }
        let size = self.used;
        self.used = 0;
        let samples = &mut self.window[..size];
        samples.sort_unstable();
        let tail = samples[(size * 95).div_ceil(100) - 1];
        let median = (samples[size / 2 - 1] + samples[size / 2]) / 2;
        if self.phase == Phase::Baseline {
            self.reference = self.medians;
            self.baseline_us = tail;
            self.baseline_median_us = median;
            self.phase = Phase::Trial;
            return;
        }
        self.trial_us = tail;
        // A gain in the pooled tail cannot hide a large regression in
        // either constituent window. Keep the immediate outlier guard.
        let consistent = !paired
            || self
                .medians
                .iter()
                .zip(self.reference)
                .all(|(new, old)| *new * 100 <= old * 110);
        let gain = consistent
            && tail * 100 <= self.baseline_us * 95
            && median * 100 <= self.baseline_median_us * 105;
        if gain {
            if self.phase == Phase::Trial {
                self.accepted = self.accepted.saturating_add(1);
            }
            self.phase = Phase::Verified;
        } else {
            self.revert()
        }
    }
}
#[test]
fn requires_gain_and_continues_to_verify() {
    let mut t = Trial::default();
    let now = Instant::now();
    for _ in 0..20 {
        t.sample(50000, now, PressureKind::Normal, false)
    }
    assert!(t.active(now));
    for _ in 0..20 {
        t.sample(45000, now, PressureKind::Normal, true)
    }
    assert_eq!(t.phase, Phase::Verified);
    for _ in 0..20 {
        t.sample(50000, now, PressureKind::Normal, true)
    }
    assert_eq!(t.phase, Phase::Cooldown);
    assert_eq!(t.rollbacks, 1);
    for _ in 0..16 {
        t.sample(50000, now, PressureKind::Normal, false)
    }
    assert_eq!(t.phase, Phase::Baseline);
}
#[test]
fn isolate_workloads_and_abort_outliers() {
    let mut t = Trial::default();
    let now = Instant::now();
    for _ in 0..20 {
        t.sample(40000, now, PressureKind::Normal, false)
    }
    assert!(!t.active(now + Duration::from_secs(8)));
    t.sample(150000, now, PressureKind::Normal, true);
    assert!(!t.active(now));
    t.sample(30000, now, PressureKind::Encoder, false);
    assert_eq!(t.used, 1);
    assert_eq!(t.baseline_us, 0);
}

#[test]
fn one_outlier_cannot_promote_a_flat_policy() {
    let mut t = Trial::default();
    let now = Instant::now();
    for i in 0..20 {
        t.sample(
            if i == 0 { 95000 } else { 40000 },
            now,
            PressureKind::Normal,
            false,
        )
    }
    assert_eq!(t.baseline_us, 40000);
    for _ in 0..10 {
        t.sample(39000, now, PressureKind::Normal, true)
    }
    assert_eq!(t.phase, Phase::Trial);
    for _ in 0..10 {
        t.sample(39000, now, PressureKind::Normal, true)
    }
    assert_eq!(t.phase, Phase::Cooldown);
}
