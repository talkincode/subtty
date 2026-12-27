//! A frame captured before the compositor repaints can already contain
//! unrelated motion. Allow one more sample without producing a second ACK.
use std::time::{Duration, Instant};
#[derive(Default)]
pub(super) struct Probe {
    due: Option<Instant>,
    last: Option<Instant>,
}

impl Probe {
    pub fn cancel(&mut self) {
        self.due = None;
    }
    pub fn arm(&mut self, applied: Instant, start: Instant, high: bool) {
        self.cancel();
        if start.saturating_duration_since(applied)
            >= Duration::from_millis(if high { 15 } else { 18 })
            || self
                .last
                .is_some_and(|t| start.saturating_duration_since(t) < Duration::from_millis(150))
        {
            return;
        }
        self.last = Some(start);
        self.due = Some(
            (applied + Duration::from_millis(if high { 18 } else { 21 }))
                .max(start + Duration::from_millis(if high { 9 } else { 12 })),
        );
    }
    pub fn delay(&self, now: Instant) -> Option<Duration> {
        self.due.map(|t| t.saturating_duration_since(now))
    }
    pub fn take(&mut self, now: Instant) -> bool {
        self.due
            .take()
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(50))
    }
}

#[test]
fn one_probe_only_for_early_frames() {
    let now = Instant::now();
    let ms = Duration::from_millis;
    let mut p = Probe::default();
    p.arm(now, now + ms(7), false);
    assert_eq!(p.delay(now + ms(11)), Some(ms(10)));
    assert!(p.take(now + ms(21)));
    assert!(!p.take(now + ms(22)));
    p.arm(now + ms(40), now + ms(45), false);
    assert!(p.delay(now + ms(48)).is_none());
    p.arm(now + ms(200), now + ms(220), false);
    assert!(p.delay(now + ms(220)).is_none());
    p.arm(now + ms(300), now + ms(302), true);
    assert_eq!(p.delay(now + ms(305)), Some(ms(13)));
    p.cancel();
    assert!(!p.take(now + ms(328)));
}
