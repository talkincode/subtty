//! Per-viewer controller. Only completed video frames count. Each 24-frame
//! window uses nearest-rank P95, so one scheduler spike cannot force a switch.
#[path = "linux_pressure.rs"]
mod pressure;
#[path = "linux_recovery.rs"]
mod recovery;
const N: usize = 24;

struct Trial {
    encoder: u64,
    pipeline: u64,
    good: u8,
}
impl Trial {
    fn improves(&self, encoder: u64, pipeline: u64) -> bool {
        encoder * 10 < self.encoder * 9 && pipeline <= self.pipeline
    }
}
fn p95(mut values: [u64; N]) -> u64 {
    values.select_nth_unstable(N - 2);
    values[N - 2]
}

#[derive(Default)]
pub(super) struct Policy {
    pipeline: [u64; N],
    encode: [u64; N],
    used: usize,
    pub pipeline_us: u64,
    pub encoder_us: u64,
    level: u8,
    slow: u8,
    cooldown: u8,
    threads: u8,
    limit: u8,
    pub prefer_pipe: bool,
    trial: Option<Trial>,
    pub pressure: pressure::Pressure,
    pub recovery: recovery::Recovery,
    pub verified: bool,
    previous: Option<(u64, u64)>,
    tried: bool,
    pub switches: u32,
}
impl Policy {
    pub fn pressure_kind(&self, fps: u8) -> crate::screen::pace::PressureKind {
        use crate::screen::pace::PressureKind::*;
        if self.pressure.steal_pct.is_some_and(|n| n >= 5) {
            HostSteal
        } else if self.pressure.high {
            GuestCpu
        } else if self.encoder_us > 750_000 / u64::from(fps.clamp(1, 30)) {
            Encoder
        } else if self.pressure.percent.is_some() {
            Normal
        } else {
            Unknown
        }
    }
    pub fn threads(&mut self) -> u8 {
        if self.threads == 0 {
            self.limit = std::thread::available_parallelism().map_or(1, |n| n.get().min(3) as u8);
            self.threads = if std::env::var_os("SUBTTY_DISABLE_DYNAMIC_THREADS").is_some() {
                3
            } else {
                self.limit.min(2)
            };
        }
        self.threads
    }
    pub fn period_us(&self, fps: u8) -> u32 {
        if self.level == 0 {
            return 0;
        }
        (1_000_000 / u32::from(fps.clamp(1, 30))) * (100 + 15 * u32::from(self.level)) / 100
    }
    pub fn failed_trial(&mut self) {
        self.prefer_pipe = false;
        self.verified = false;
        self.trial = None;
        self.switches += 1;
        self.restarted();
    }
    fn restarted(&mut self) {
        self.used = 0;
        self.previous = None;
        self.slow = 0;
        self.cooldown = 2;
    }
    pub fn idle(&mut self) {
        // An interrupted trial has not established a winning backend.
        if self.trial.is_some() {
            self.failed_trial();
        }
        self.restarted();
        self.pressure = pressure::Pressure::default();
        self.recovery.clear();
        self.level = 0;
        self.encoder_us = 0;
        self.pipeline_us = 0;
    }
    pub fn sample(&mut self, pipeline: u64, encoder: u64, fps: u8, backend: &str) {
        if std::env::var_os("SUBTTY_DISABLE_SPIKE_RECOVERY").is_none() {
            self.recovery.sample(pipeline, fps, self.pressure.high);
            if self.recovery.reset {
                self.level = self.level.saturating_sub(1);
                self.slow = 0;
            }
        } else {
            self.recovery.clear();
        }
        self.pipeline[self.used] = pipeline;
        self.encode[self.used] = encoder;
        self.used += 1;
        if self.used.is_multiple_of(4) {
            self.pressure.sample(fps);
            if self.pressure.high {
                self.slow = 0;
                self.previous = None;
                if self.trial.is_some() {
                    self.failed_trial();
                    return;
                }
            }
        }
        if self.used != N {
            return;
        }
        self.used = 0;
        self.pipeline_us = p95(self.pipeline);
        self.encoder_us = p95(self.encode);
        self.evaluate(fps, backend);
    }
    fn evaluate(&mut self, fps: u8, backend: &str) {
        let previous = self.previous.replace((self.encoder_us, self.pipeline_us));
        let budget = 1_000_000 / u64::from(fps.clamp(1, 30));
        if std::env::var_os("SUBTTY_DISABLE_TAIL_FPS").is_none() {
            if self.pressure.high {
                // Avoid extending input latency while other tasks compete for
                // CPU. Keep a small, reversible backoff only on actual stalls.
                self.level = u8::from(self.pipeline_us > budget);
            } else if self.pipeline_us > budget * 9 / 10 {
                self.level = (self.level
                    + if self.pipeline_us > budget * 3 / 2 {
                        2
                    } else {
                        1
                    })
                .min(2);
            } else if self.pipeline_us < budget * 3 / 4 {
                self.level = self.level.saturating_sub(1);
            }
        }
        if backend == "h264_vaapi" {
            return;
        }
        if self.pressure.high {
            self.slow = 0;
            self.previous = None;
            if self.trial.is_some() {
                self.failed_trial()
            }
            if self.threads > 2 && std::env::var_os("SUBTTY_DISABLE_DYNAMIC_THREADS").is_none() {
                self.threads = 2;
                self.restarted();
            }
            return;
        }
        if self.cooldown > 0 {
            self.cooldown -= 1;
            return;
        }
        if let Some(trial) = &mut self.trial {
            // Compare against the better of the two pre-switch windows.
            // A single transient slowdown must not justify a lasting switch.
            if !trial.improves(self.encoder_us, self.pipeline_us) {
                self.failed_trial();
            } else {
                trial.good += 1;
                if trial.good == 2 {
                    self.trial = None;
                    self.verified = true;
                }
            }
            return;
        }
        let codec_bound = self.encoder_us > budget / 2;
        self.slow = if codec_bound {
            self.slow.saturating_add(1)
        } else {
            0
        };
        if std::env::var_os("SUBTTY_DISABLE_DYNAMIC_THREADS").is_none() {
            let before = self.threads();
            if self.slow >= 2 && before < self.limit {
                self.threads += 1;
            } else if self.level >= 2 && self.encoder_us < budget / 4 && before > 1 {
                self.threads -= 1;
            } else if self.level == 0 && before == 1 && self.limit >= 2 {
                self.threads = 2;
            }
            if self.threads != before {
                self.restarted();
                return;
            }
        }
        if self.slow >= 3
            && backend == "x264-inprocess"
            && !self.tried
            && std::env::var_os("SUBTTY_DISABLE_ENCODER_TRIAL").is_none()
        {
            self.tried = true;
            self.prefer_pipe = true;
            let (encoder, pipeline) = previous.unwrap_or((self.encoder_us, self.pipeline_us));
            self.trial = Some(Trial {
                encoder: encoder.min(self.encoder_us),
                pipeline: pipeline.min(self.pipeline_us),
                good: 0,
            });
            self.switches += 1;
            self.restarted();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn window(p: &mut Policy, cost: u64, encode: u64, backend: &str) {
        for _ in 0..N {
            p.sample(cost, encode, 30, backend)
        }
    }
    #[test]
    fn isolated_spike_is_ignored_and_pressure_recovers() {
        let mut p = Policy {
            threads: 2,
            limit: 3,
            ..Default::default()
        };
        p.sample(200000, 200000, 30, "libx264");
        for _ in 1..N {
            p.sample(10000, 3000, 30, "libx264")
        }
        assert_eq!(p.period_us(30), 0);
        window(&mut p, 55000, 6000, "libx264");
        assert_eq!(p.threads(), 1);
        assert_eq!(p.period_us(30), 43332);
        window(&mut p, 80000, 6000, "libx264");
        assert_eq!(p.period_us(30), 43332);
        window(&mut p, 10000, 3000, "libx264");
        assert_eq!(p.period_us(30), 38332);
        for _ in 0..6 {
            window(&mut p, 10000, 3000, "libx264")
        }
        assert_eq!(p.period_us(30), 0);
        assert_eq!(p.threads(), 2);
    }
    #[test]
    fn interrupted_trial_restores_native_and_idle_budget() {
        let mut p = Policy {
            trial: Some(Trial {
                encoder: 20000,
                pipeline: 30000,
                good: 0,
            }),
            prefer_pipe: true,
            level: 3,
            ..Default::default()
        };
        p.idle();
        assert!(!p.prefer_pipe && p.trial.is_none());
        assert_eq!(p.period_us(30), 0);
        assert_eq!(p.switches, 1);
    }
    #[test]
    fn faster_codec_with_slower_pipeline_is_rejected() {
        let mut p = Policy {
            trial: Some(Trial {
                encoder: 20000,
                pipeline: 30000,
                good: 0,
            }),
            encoder_us: 10000,
            pipeline_us: 31000,
            prefer_pipe: true,
            ..Default::default()
        };
        p.evaluate(30, "libx264");
        assert!(!p.prefer_pipe && !p.verified);
    }
    #[test]
    fn cpu_pressure_suppresses_trials_and_caps_backoff() {
        let mut p = Policy {
            encoder_us: 40000,
            pipeline_us: 70000,
            threads: 3,
            limit: 3,
            ..Default::default()
        };
        p.pressure.high = true;
        for _ in 0..10 {
            p.evaluate(30, "x264-inprocess")
        }
        assert_eq!(p.threads, 2);
        assert!(!p.prefer_pipe);
        assert_eq!(p.period_us(30), 38332);
    }
    #[test]
    fn slow_native_gets_one_bounded_trial() {
        for (pipe, keep) in [(8000, true), (22000, false)] {
            let mut p = Policy {
                threads: 2,
                limit: 3,
                ..Default::default()
            };
            for _ in 0..7 {
                window(&mut p, 45000, 21000, "x264-inprocess")
            }
            assert_eq!(p.threads(), 3);
            assert!(p.prefer_pipe);
            for _ in 0..4 {
                window(&mut p, 45000, pipe, "libx264")
            }
            assert_eq!(p.prefer_pipe, keep);
            assert_eq!(p.verified, keep);
            for _ in 0..10 {
                window(&mut p, 90000, 35000, "x264-inprocess")
            }
            assert_eq!(p.prefer_pipe, keep);
            p.idle();
            assert_eq!(p.period_us(30), 0);
        }
    }
}

#[test]
fn pressure_attribution_preserves_missing_counters() {
    use crate::screen::pace::PressureKind::*;
    let mut p = Policy::default();
    assert_eq!(p.pressure_kind(30), Unknown);
    p.encoder_us = 26000;
    assert_eq!(p.pressure_kind(30), Encoder);
    p.pressure.high = true;
    assert_eq!(p.pressure_kind(30), GuestCpu);
    p.pressure.steal_pct = Some(12);
    assert_eq!(p.pressure_kind(30), HostSteal);
}
