//! One capture producer and one encoder per Linux viewer. Deadlines are
//! monotonic, bounded, and independent of the network window.
use super::{Clock, Duration, Instant};

#[derive(Default)]
pub(super) struct Budget {
    busy: Option<Instant>,
    finished: Option<Instant>,
    work: Duration,
    pub(super) borrowed: Option<Instant>,
}

impl Budget {
    pub(super) fn work_us(&self) -> u64 {
        self.work.as_micros() as u64
    }
    pub(super) fn begin(&mut self, now: Instant) {
        self.busy = Some(now);
    }

    pub(super) fn finish(&mut self, now: Instant, moving: bool) {
        let Some(start) = self.busy.take() else {
            return;
        };
        if !moving {
            self.work = Duration::ZERO;
            self.finished = None;
            return;
        }
        // Exclude encoder startup and limit the effect of a single stalled frame.
        let cost = now
            .saturating_duration_since(start)
            .min(Duration::from_millis(80));
        self.work = if self.finished.is_none() {
            Duration::ZERO
        } else if self.work.is_zero() {
            cost
        } else if cost > self.work * 2 {
            // React to a blocked pipe within one frame, then decay gradually.
            (self.work + cost * 2) / 3
        } else {
            (self.work * 3 + cost) / 4
        };
        self.finished = Some(now);
    }

    pub(super) fn stalled(&self, now: Instant) -> bool {
        self.busy
            .is_some_and(|start| now.saturating_duration_since(start) >= Duration::from_millis(50))
    }
    pub(super) fn recover(&mut self, period: Duration) {
        // Only trim the old estimate after two independently fast frames.
        self.work = self.work.min(period * 3 / 4);
    }

    pub(super) fn period(&self, base: Duration, now: Instant) -> Duration {
        if self
            .finished
            .is_none_or(|t| now.saturating_duration_since(t) > Duration::from_millis(500))
        {
            return base;
        }
        // Capture overlaps encoding. Only the slower stage constrains throughput.
        base.max((self.work + Duration::from_millis(1)).min(base + base / 2))
    }

    pub(super) fn delay(&self, clock: &Clock, period: Duration, now: Instant) -> Duration {
        let mut due = clock.end + period + clock.advance;
        due = due
            .checked_sub(clock.cost + clock.debt)
            .unwrap_or(clock.start);
        if let Some(start) = self.busy {
            // Finish the next capture near estimated encoder availability.
            let ready = start + self.work.saturating_sub(clock.cost);
            let latest = clock.start + period + period / 2;
            due = due.max(ready.min(latest));
            // A real overrun can exceed the moving estimate. Wait for the
            // completion notification, bounded so a stalled worker cannot
            // suspend capture. A new input still interrupts this wait.
            if now >= due && now.saturating_duration_since(start) >= period {
                due = latest;
            }
        }
        // Recover small scheduling overruns without a catch-up burst.
        due.max(clock.start + period * 3 / 4)
            .saturating_duration_since(now)
    }

    // An encoder completion wakes the producer early. Never hold an
    // ordinary capture, a newer input, or a low-rate repaint for this wait.
    pub(super) fn probe_wait(
        &self,
        clock: &Clock,
        now: Instant,
        pressure: super::PressureKind,
    ) -> Duration {
        let Some(start) = self.busy else {
            return Duration::ZERO;
        };
        let ms = Duration::from_millis;
        use super::PressureKind::*;
        let deadline = clock.start
            + ms(match pressure {
                HostSteal => 25,
                GuestCpu => 24,
                Encoder => 26,
                _ => 22,
            });
        let ready = start + self.work.max(ms(2));
        let due = if ready > now {
            ready.min(deadline)
        } else {
            deadline
        };
        due.saturating_duration_since(now)
    }

    pub(super) fn priority(
        &self,
        clock: &Clock,
        applied: Instant,
        base: Duration,
        now: Instant,
        high: bool,
    ) -> Option<Duration> {
        if now.saturating_duration_since(applied) > Duration::from_millis(60)
            || self
                .borrowed
                .is_some_and(|t| now.saturating_duration_since(t) < base * 2)
        {
            return None;
        }
        let fast = super::feedback_enabled();
        let repaint = applied
            + Duration::from_millis(if fast && high {
                // At video rates an early sample can race the compositor
                // and consume the encoder slot needed for the repaint.
                if base <= Duration::from_millis(40) {
                    9
                } else {
                    5
                }
            } else if fast {
                6
            } else {
                10
            });
        let earliest = clock.start
            + if fast {
                (base / 2).min(Duration::from_millis(12))
            } else {
                base / 2
            };
        Some(
            repaint
                .max(earliest)
                .min(clock.start + base + Duration::from_millis(5))
                .saturating_duration_since(now),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_budget_is_bounded_recovers_and_expires() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut b = Budget::default();
        for i in 0..3 {
            b.begin(t + ms(i * 100));
            b.finish(t + ms(i * 100 + 90), true);
        }
        assert_eq!(b.period(ms(34), t + ms(300)), ms(51));
        assert_eq!(b.period(ms(34), t + ms(900)), ms(34));
        for i in 0..8 {
            b.begin(t + ms(900 + i * 35));
            b.finish(t + ms(910 + i * 35), true);
        }
        assert_eq!(b.period(ms(34), t + ms(1200)), ms(34));
    }
    #[test]
    fn late_encoder_releases_wait_on_completion() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut b = Budget::default();
        let c = Clock::completed(None, t, t + ms(4), ms(34), false);
        b.begin(t);
        assert_eq!(b.delay(&c, ms(34), t + ms(35)), ms(16));
        b.finish(t + ms(36), true);
        assert_eq!(b.delay(&c, ms(34), t + ms(36)), Duration::ZERO);
    }
    #[test]
    fn moving_input_advances_one_capture_and_limits_repeated_borrowing() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut b = Budget::default();
        let c = Clock::completed(None, t, t + ms(6), ms(34), false);
        assert_eq!(
            b.priority(&c, t + ms(10), ms(34), t + ms(12), false),
            Some(ms(if super::super::feedback_enabled() {
                4
            } else {
                8
            }))
        );
        if super::super::feedback_enabled() {
            assert_eq!(
                b.priority(&c, t + ms(10), ms(34), t + ms(12), true),
                Some(ms(7))
            );
            assert_eq!(
                b.priority(&c, t + ms(10), ms(100), t + ms(12), true),
                Some(ms(3))
            );
        }
        b.borrowed = Some(t + ms(20));
        assert!(b
            .priority(&c, t + ms(22), ms(34), t + ms(23), false)
            .is_none());
    }
}

#[test]
fn probe_wait_has_a_deadline_and_releases_on_finish() {
    let ms = Duration::from_millis;
    let t = Instant::now();
    let c = Clock::completed(None, t, t + ms(4), ms(34), false);
    let mut b = Budget::default();
    b.begin(t + ms(5));
    assert_eq!(
        b.probe_wait(&c, t + ms(19), super::PressureKind::HostSteal),
        ms(6)
    );
    assert_eq!(
        b.probe_wait(&c, t + ms(26), super::PressureKind::HostSteal),
        Duration::ZERO
    );
    b.finish(t + ms(20), true);
    assert_eq!(
        b.probe_wait(&c, t + ms(20), super::PressureKind::HostSteal),
        Duration::ZERO
    );
}
