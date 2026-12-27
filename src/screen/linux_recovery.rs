//! Recover from one scheduling stall without training the next several
//! captures on that outlier. Keep ordinary backoff for sustained overload.
#[derive(Default)]
pub(in crate::screen) struct Recovery {
    pub spikes: u64,
    pub recovered: u64,
    pending: u8,
    // A single severe overrun may recover on the next good frame.
    // Consecutive overruns still need two healthy frames.
    severe: bool,
    pub fast: u64,
    pub reset: bool,
}

impl Recovery {
    pub fn sample(&mut self, pipeline: u64, fps: u8, pressure: bool) {
        self.reset = false;
        let budget = 1_000_000 / u64::from(fps.clamp(1, 30));
        let isolated = self.pending == 0;
        if self.pending > 0 {
            if self.severe && pipeline <= budget / 2 {
                self.pending = 1;
                self.fast = self.fast.saturating_add(1);
            }
            self.severe = false;
            if pipeline <= budget * 3 / 4 {
                self.pending -= 1;
                if self.pending == 0 {
                    self.recovered += 1;
                    self.reset = true;
                }
            } else if pipeline > budget {
                self.pending = 0;
            } else {
                self.pending = 2;
            }
        }
        if pressure && pipeline >= budget * 3 / 2 {
            self.severe = pipeline >= 100_000
                && pipeline >= budget * 3
                && isolated
                && std::env::var_os("SUBTTY_DISABLE_FAST_RECOVERY").is_none();
            self.spikes += 1;
            self.pending = 2;
        }
    }
    pub fn clear(&mut self) {
        self.pending = 0;
        self.severe = false;
        self.reset = false;
    }
}
#[test]
fn only_two_healthy_frames_release_pressure_backoff() {
    let mut r = Recovery::default();
    r.sample(55000, 30, false);
    assert_eq!(r.spikes, 0);
    for t in [55000, 18000, 39000, 18000, 18000, 65000, 60000, 18000] {
        r.sample(t, 30, true);
        assert!(!r.reset);
    }
    r.sample(20000, 30, true);
    assert!(r.reset);
    assert_eq!((r.spikes, r.recovered), (3, 1));
    r.sample(21000, 30, true);
    assert!(!r.reset);
}

#[test]
fn severe_overrun_needs_a_fast_completion_and_isolation() {
    let mut r = Recovery::default();
    r.sample(120000, 30, true);
    r.sample(13000, 30, true);
    assert!(r.reset);
    assert_eq!(r.fast, 1);
    r.sample(110000, 30, true);
    r.sample(130000, 30, true);
    r.sample(10000, 30, true);
    assert!(!r.reset);
    r.sample(10000, 30, true);
    assert!(r.reset);
    assert_eq!(r.fast, 1);
}
