//! Per-viewer capture feedback. Only a generation number crosses the input boundary.
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

static VIEWERS: Mutex<Vec<Weak<Pace>>> = Mutex::new(Vec::new());

#[derive(Default)]
struct State {
    quality: u8,
    period_us: u32,
    generation: u32,
    applied: Option<Instant>,
    quiet: bool,
    observed: u32,
    #[cfg(windows)]
    notify: Option<std::sync::mpsc::SyncSender<()>>,
}

#[derive(Default)]
pub(crate) struct Pace {
    #[cfg(windows)]
    pub fast: std::sync::atomic::AtomicBool,
    state: Mutex<State>,
    wake: Condvar,
}

pub(crate) fn input_applied() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let mut viewers = VIEWERS.lock().unwrap();
    let id = NEXT
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.wrapping_add(1).max(1))
        })
        .unwrap()
        .wrapping_add(1)
        .max(1);
    viewers.retain(|viewer| {
        let Some(v) = viewer.upgrade() else {
            return false;
        };
        v.update(None, Some(id));
        true
    });
    id
}

impl Pace {
    pub(crate) fn register() -> Arc<Self> {
        let v = Arc::new(Self::default());
        let mut viewers = VIEWERS.lock().unwrap();
        viewers.retain(|w| w.strong_count() > 0);
        viewers.push(Arc::downgrade(&v));
        v
    }

    fn update(&self, period: Option<u32>, generation: Option<u32>) {
        let mut s = self.state.lock().unwrap();
        if let Some(us) = period {
            s.period_us = us.min(1_000_000);
        }
        let before = s.generation;
        if let Some(n) = generation {
            s.generation = n;
        } else if period.is_none() {
            s.generation = s.generation.wrapping_add(1);
        }
        if before != s.generation {
            s.applied = Some(Instant::now());
        }
        #[cfg(windows)]
        if let Some(tx) = &s.notify {
            let _ = tx.try_send(());
        }
        self.wake.notify_one();
    }

    pub fn observe(&self, quiet: bool, generation: u32) {
        let mut state = self.state.lock().unwrap();
        if state.quiet != quiet || state.observed != generation {
            state.quiet = quiet;
            state.observed = generation;
            self.wake.notify_one();
        }
    }

    pub fn applied(&self, generation: u32) -> Option<Instant> {
        let state = self.state.lock().unwrap();
        (state.generation == generation && state.observed != generation)
            .then_some(state.applied)
            .flatten()
    }

    pub(crate) fn quality(&self) -> u8 {
        match self.state.lock().unwrap().quality {
            0 => 65,
            q => q,
        }
    }
    pub(crate) fn set_quality(&self, q: u8) {
        let mut s = self.state.lock().unwrap();
        s.quality = q.clamp(55, 75);
        #[cfg(windows)]
        if let Some(tx) = &s.notify {
            let _ = tx.try_send(());
        }
    }

    pub(crate) fn set_period(&self, us: u32) {
        self.update(Some(us), None);
    }

    pub(crate) fn generation(&self) -> u32 {
        self.state.lock().unwrap().generation
    }

    pub(crate) fn next(
        &self,
        previous: Option<&Clock>,
        base: Duration,
        seen: u32,
    ) -> (u32, Duration) {
        let mut state = self.state.lock().unwrap();
        loop {
            let period = base.max(Duration::from_micros(state.period_us as u64));
            let Some(clock) = previous else {
                return (state.generation, period);
            };
            let now = Instant::now();
            let mut delay = clock.delay(period, now);
            // Only accelerate a quiet desktop. Stop on confirmed damage, a new
            // motion burst or timeout. Polling never emits an unchanged picture.
            if state.quiet
                && state.generation != state.observed
                && state
                    .applied
                    .is_some_and(|t| now.duration_since(t) < Duration::from_millis(125))
            {
                let probe = (clock.start + Duration::from_millis(9))
                    .max(state.applied.unwrap() + Duration::from_millis(3));
                delay = delay.min(probe.saturating_duration_since(now));
            } else if state.generation != seen {
                // Give the compositor one refresh to present input effects. Borrow
                // at most half a frame from the base cadence, bypassing backoff.
                let repaint = state.applied.map_or(Duration::ZERO, |t| {
                    (t + Duration::from_millis(18)).saturating_duration_since(now)
                });
                let urgent = clock.delay(base / 2, now).max(repaint);
                delay = delay.min(urgent);
            }
            if delay.is_zero() {
                return (state.generation, period);
            }
            state = self.wake.wait_timeout(state, delay).unwrap().0;
        }
    }

    #[cfg(windows)]
    pub(crate) fn forward(self: &Arc<Self>, mut pipe: std::fs::File) -> std::io::Result<()> {
        use std::io::Write;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let weak = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("screen-feedback".into())
            .spawn(move || {
                while rx.recv().is_ok() {
                    let Some(control) = weak.upgrade() else { break };
                    let mut data = [0; 9];
                    {
                        let s = control.state.lock().unwrap();
                        data[..4].copy_from_slice(&s.period_us.to_le_bytes());
                        data[4..8].copy_from_slice(&s.generation.to_le_bytes());
                        data[8] = s.quality;
                    }
                    drop(control);
                    if pipe.write_all(&data).is_err() {
                        break;
                    }
                }
            })?;
        self.state.lock().unwrap().notify = Some(tx.clone());
        let _ = tx.try_send(());
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn listen(self: &Arc<Self>) -> std::io::Result<()> {
        use std::io::Read;
        let control = self.clone();
        std::thread::Builder::new()
            .name("screen-feedback".into())
            .spawn(move || {
                let mut pipe = std::io::stdin().lock();
                let mut data = [0; 9];
                while pipe.read_exact(&mut data).is_ok() {
                    let us = u32::from_le_bytes(data[..4].try_into().unwrap());
                    let generation = u32::from_le_bytes(data[4..8].try_into().unwrap());
                    if data[8] != 0 {
                        control.set_quality(data[8]);
                    }
                    control.update(Some(us), Some(generation));
                }
            })?;
        Ok(())
    }
}

// Predict the next capture start from the last completion, compensating
// for variable GPU work and timer oversleep. Never accumulate catch-up debt.
pub(crate) struct Clock {
    start: Instant,
    pub end: Instant,
    cost: Duration,
    debt: Duration,
    advance: Duration,
}
impl Clock {
    pub fn completed(
        previous: Option<&Self>,
        start: Instant,
        end: Instant,
        period: Duration,
        input: bool,
    ) -> Self {
        let elapsed = end.duration_since(start).min(period);
        let mut cost = elapsed;
        let mut debt = Duration::ZERO;
        let mut advance = Duration::ZERO;
        if let Some(old) = previous {
            cost = (old.cost * 3 + elapsed) / 4;
            let interval = end.duration_since(old.end);
            if interval < period * 2 {
                let due = period + old.advance;
                let actual = interval + old.debt;
                advance = due.saturating_sub(actual).min(period / 2);
                if !input {
                    debt = actual.saturating_sub(due).min(Duration::from_millis(5));
                }
            }
        }
        Self {
            start,
            end,
            cost,
            debt,
            advance,
        }
    }
    fn delay(&self, target: Duration, now: Instant) -> Duration {
        let deadline = (self.end + target + self.advance)
            .checked_sub(self.cost + self.debt)
            .unwrap_or(self.start);
        deadline
            .max(self.start + Duration::from_micros(33_334))
            .saturating_duration_since(now)
    }
}

#[cfg(windows)]
pub(crate) struct Timer(Option<unsafe extern "system" fn(u32) -> u32>);
#[cfg(windows)]
impl Timer {
    pub fn acquire() -> Self {
        use ::windows::{
            core::{s, w},
            Win32::System::LibraryLoader::*,
        };
        type Period = unsafe extern "system" fn(u32) -> u32;
        static API: std::sync::OnceLock<Option<(Period, Period)>> = std::sync::OnceLock::new();
        let api = API.get_or_init(|| unsafe {
            let lib = LoadLibraryExW(w!("winmm.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32).ok()?;
            Some((
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Period>(
                    GetProcAddress(lib, s!("timeBeginPeriod"))?,
                ),
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Period>(
                    GetProcAddress(lib, s!("timeEndPeriod"))?,
                ),
            ))
        });
        Self(api.and_then(|(begin, end)| (unsafe { begin(1) } == 0).then_some(end)))
    }
}
#[cfg(windows)]
impl Drop for Timer {
    fn drop(&mut self) {
        if let Some(end) = self.0 {
            unsafe {
                end(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_feedback_bounds_debt_and_coalesces_inputs() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let a = Clock::completed(None, t, t + ms(10), ms(50), false);
        assert_eq!(a.delay(ms(50), a.end), ms(40));
        let late = Clock::completed(Some(&a), t + ms(60), t + ms(70), ms(50), false);
        assert_eq!(late.delay(ms(50), late.end), ms(35));
        let input = Clock::completed(Some(&late), t + ms(110), t + ms(120), ms(50), true);
        assert_eq!(input.advance, Duration::ZERO);
        assert_eq!(input.delay(ms(10), input.end), Duration::from_micros(23334));
        let stalled = Clock::completed(Some(&late), t + ms(500), t + ms(510), ms(50), false);
        assert_eq!(stalled.delay(ms(50), stalled.end), ms(40));
    }
    #[test]
    fn priority_refresh_borrows_only_one_half_period() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let a = Clock::completed(None, t, t + ms(10), ms(100), false);
        let early = Clock::completed(Some(&a), t + ms(50), t + ms(60), ms(100), true);
        assert_eq!(early.advance, ms(50));
        assert_eq!(early.delay(ms(100), early.end), ms(140));
        assert_eq!(early.delay(ms(50), early.end), ms(90));
        let regular = Clock::completed(Some(&early), t + ms(200), t + ms(210), ms(100), false);
        assert_eq!(regular.advance, Duration::ZERO);
        assert_eq!(regular.delay(ms(100), regular.end), ms(90));
    }

    #[test]
    fn unchanged_probe_cannot_acknowledge_an_input() {
        let p = Pace::default();
        p.observe(true, 0);
        p.update(None, Some(7));
        p.observe(true, 0);
        assert!(p.applied(7).is_some());
        p.update(None, Some(8));
        p.observe(true, 7);
        assert!(p.applied(7).is_none());
        assert!(p.applied(8).is_some());
        p.observe(true, 8);
        assert!(p.applied(8).is_none());
    }
    #[test]
    fn input_wakes_backed_off_capture() {
        let p = Pace::default();
        p.set_period(500_000);
        p.update(None, None);
        let (generation, period) = p.next(
            Some(&Clock::completed(
                None,
                Instant::now() - Duration::from_millis(40),
                Instant::now(),
                Duration::from_millis(50),
                false,
            )),
            Duration::from_millis(50),
            0,
        );
        assert_eq!(generation, 1);
        assert_eq!(period, Duration::from_millis(500));
    }
}
