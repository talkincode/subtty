//! Per-viewer capture feedback. Coordinates stay local to the capture process.
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[path = "linux_budget.rs"]
mod linux_budget;
#[cfg(target_os = "linux")]
#[path = "linux_feedback.rs"]
mod linux_feedback;
#[cfg(target_os = "linux")]
#[path = "linux_probe.rs"]
mod linux_probe;
#[cfg(target_os = "linux")]
#[derive(Default, Copy, Clone, serde::Serialize)]
pub(super) struct Snapshot {
    viewer: u32,
    feedback_p95_us: u32,
    tail_active: bool,
    schedule: linux_feedback::Trial,
    inherited_cpu: bool,
    busy_deferrals: u64,
    local_input: bool,
    local_feedback_us: u32,
    rescue_count: u64,
    rescue_active: bool,
}
#[cfg(target_os = "linux")]
#[derive(Default, Debug, Copy, Clone, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::screen) enum PressureKind {
    #[default]
    Idle,
    Normal,
    HostSteal,
    GuestCpu,
    Encoder,
    Unknown,
}

#[cfg(target_os = "linux")]
fn local_enabled() -> bool {
    std::env::var_os("SUBTTY_DISABLE_LOCAL_SCHEDULE").is_none()
        && std::env::var_os("SUBTTY_DISABLE_LOCAL_ISOLATION").is_none()
}
#[cfg(target_os = "linux")]
pub(crate) fn inherit_input_cpu() -> bool {
    if !feedback_enabled()
        || std::env::var_os("SUBTTY_DISABLE_THREAD_SCHEDULE").is_some()
        || std::env::var_os("SUBTTY_DISABLE_SCHEDULE_TRIAL").is_some()
    {
        return false;
    }
    let Some([viewer, generation, 1_000..=2_000_000]) = super::linux_input::hint().x11_feedback
    else {
        return false;
    };
    VIEWERS
        .lock()
        .unwrap()
        .iter()
        .filter_map(Weak::upgrade)
        .any(|v| {
            let s = v.state.lock().unwrap();
            s.feedback.id == viewer
                && generation == s.generation
                && generation == s.observed
                && ((s.quiet && local_enabled())
                    || (s.feedback.context == s.pressure
                        && s.feedback.trial.active(Instant::now())))
        })
}

#[cfg(target_os = "linux")]
pub(crate) fn feedback_enabled() -> bool {
    std::env::var_os("SUBTTY_DISABLE_FEEDBACK_PRIORITY").is_none()
        && std::env::var_os("SUBTTY_DISABLE_INPUT_PRIORITY").is_none()
}

static VIEWERS: Mutex<Vec<Weak<Pace>>> = Mutex::new(Vec::new());

#[derive(Default)]
struct State {
    #[cfg(target_os = "linux")]
    budget: linux_budget::Budget,
    #[cfg(target_os = "linux")]
    probe: linux_probe::Probe,
    #[cfg(target_os = "linux")]
    pressure: PressureKind,
    #[cfg(target_os = "linux")]
    deferred: u64,
    #[cfg(target_os = "linux")]
    deferred_generation: u32,
    #[cfg(target_os = "linux")]
    rescue: Option<Instant>,
    #[cfg(target_os = "linux")]
    rescue_count: u64,
    #[cfg(target_os = "linux")]
    feedback: linux_feedback::Feedback,
    #[cfg(target_os = "linux")]
    point: Option<(i16, i16)>,
    #[cfg(target_os = "linux")]
    tail_us: u32,
    #[cfg(target_os = "linux")]
    feedback_start: Option<Instant>,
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
    #[cfg(target_os = "linux")]
    input_pipe: std::sync::OnceLock<
        Option<(
            std::os::unix::net::UnixStream,
            std::os::unix::net::UnixStream,
        )>,
    >,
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

#[cfg(target_os = "linux")]
impl State {
    fn rescue_active(&self, now: Instant) -> bool {
        self.rescue
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(95))
    }
    fn rescue(&mut self, now: Instant) {
        if self.quiet
            || !feedback_enabled()
            || std::env::var_os("SUBTTY_DISABLE_FAST_RECOVERY").is_some()
            || std::env::var_os("SUBTTY_DISABLE_SPIKE_RECOVERY").is_some()
            || self
                .rescue
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(500))
        {
            return;
        }
        self.rescue = Some(now);
        self.rescue_count = self.rescue_count.saturating_add(1);
        self.budget.borrowed = None;
    }
    fn start_feedback(&mut self, now: Instant) {
        // Repeated movement must not defeat overload control indefinitely.
        if self
            .feedback_start
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(300))
        {
            self.feedback_start = Some(now);
        }
    }
    fn tail_period(&self, network: Duration, now: Instant, urgent: bool) -> Duration {
        // The first moving frame can precede the application's repaint.
        // Keep the next few captures responsive without bypassing network pacing.
        if self.quiet
            || self.rescue_active(now)
            || (urgent
                && self
                    .feedback_start
                    .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(100)))
        {
            network
        } else {
            network.max(Duration::from_micros(self.tail_us.into()))
        }
    }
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
            let applied = Instant::now();
            s.applied = Some(applied);
            #[cfg(target_os = "linux")]
            {
                s.probe.cancel();
                let hint = super::linux_input::hint();
                let enabled = feedback_enabled()
                    && std::env::var_os("SUBTTY_DISABLE_DAMAGE_FEEDBACK").is_none();
                s.point = hint.point.filter(|_| enabled);
                let observed = s.observed;
                let sample = hint.x11_feedback.filter(|_| enabled && observed == before);
                s.feedback.update(sample, observed, applied);
                s.feedback.local = s.quiet && local_enabled();
                if hint.stalled {
                    s.rescue(applied);
                }
                s.feedback.context = s.pressure;
                s.feedback.tuned = !s.feedback.local
                    && enabled
                    && hint.inherited_cpu
                    && sample.is_some_and(|v| v[0] == s.feedback.id);
                s.start_feedback(applied);
            }
            #[cfg(target_os = "linux")]
            if let Some(Some((_, writer))) = self.input_pipe.get() {
                use std::io::Write;
                let mut pipe = writer;
                let _ = pipe.write(&[1]);
            }
        }
        #[cfg(windows)]
        if let Some(tx) = &s.notify {
            let _ = tx.try_send(());
        }
        self.wake.notify_one();
    }

    // An input may move the cursor before the application repaints. Keep a
    // short damage-driven window even after the cursor acknowledged it.
    #[cfg(target_os = "linux")]
    pub(crate) fn local_feedback(&self, generation: u32) -> bool {
        let s = self.state.lock().unwrap();
        s.quiet
            && generation == s.generation
            && s.applied
                .is_some_and(|t| t.elapsed() < Duration::from_millis(120))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn local_window(&self, seen: u32) -> bool {
        let s = self.state.lock().unwrap();
        s.quiet
            && s.generation == seen
            && s.applied
                .is_some_and(|t| t.elapsed() < Duration::from_millis(65))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn input_fd(
        &self,
        seen: u32,
        local: bool,
    ) -> Option<&std::os::unix::net::UnixStream> {
        use std::io::Read;
        let pair = self
            .input_pipe
            .get_or_init(|| {
                let (r, w) = std::os::unix::net::UnixStream::pair().ok()?;
                r.set_nonblocking(true).ok()?;
                w.set_nonblocking(true).ok()?;
                Some((r, w))
            })
            .as_ref()?;
        // Drain before checking generation so a concurrent input cannot be lost.
        let mut reader = &pair.0;
        while matches!(reader.read(&mut [0; 128]), Ok(1..)) {}
        let state = self.state.lock().unwrap();
        (state.quiet
            && state.generation == seen
            && (local
                || state.observed == seen
                || state
                    .applied
                    .is_some_and(|t| t.elapsed() > Duration::from_millis(125))))
        .then_some(&pair.0)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn target(&self, generation: u32) -> Option<(i16, i16)> {
        let s = self.state.lock().unwrap();
        s.point.filter(|_| {
            generation == s.generation
                && generation != s.observed
                && s.applied
                    .is_some_and(|t| t.elapsed() < Duration::from_millis(125))
        })
    }
    #[cfg(target_os = "linux")]
    pub(super) fn local_wait(&self, seen: u32) -> Option<u64> {
        let s = self.state.lock().unwrap();
        if !s.feedback.local || seen != s.generation {
            return None;
        }
        // After confirmation, return to the interruptible event wait.
        Some(if s.observed == seen {
            65
        } else if s.feedback.local_us > 24000 {
            6
        } else {
            9
        })
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn probe_capture(&self, generation: u32, input: bool, start: Instant) -> bool {
        let mut s = self.state.lock().unwrap();
        if s.generation != generation {
            return false;
        }
        if input {
            if feedback_enabled() && std::env::var_os("SUBTTY_DISABLE_SECOND_PROBE").is_none() {
                if let Some(applied) = s.applied {
                    let high = !s.feedback.local && s.feedback.high(start);
                    s.probe.arm(applied, start, high)
                }
            }
            return false;
        }
        s.probe.take(start)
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

    #[cfg(target_os = "linux")]
    pub(super) fn encoding(&self) -> (u64, Snapshot) {
        let mut state = self.state.lock().unwrap();
        state.budget.begin(Instant::now());
        let f = &state.feedback;
        (
            state.budget.work_us(),
            Snapshot {
                viewer: f.id,
                feedback_p95_us: f.p95,
                tail_active: f.high(Instant::now()),
                schedule: f.trial,
                inherited_cpu: f.tuned,
                busy_deferrals: state.deferred,
                local_input: f.local,
                local_feedback_us: f.local_us,
                rescue_count: state.rescue_count,
                rescue_active: state.rescue_active(Instant::now()),
            },
        )
    }

    #[cfg(target_os = "linux")]
    pub(super) fn encoded(
        &self,
        moving: bool,
        tail_us: u32,
        pressure: PressureKind,
        confirmed: Option<u32>,
        recovery: Option<Duration>,
    ) {
        let mut state = self.state.lock().unwrap();
        // Publish completion and cancel the confirmed probe under one lock.
        if confirmed == Some(state.generation) {
            state.probe.cancel();
        }
        state.pressure = if moving { pressure } else { PressureKind::Idle };
        state.tail_us = if moving { tail_us } else { 0 };
        let now = Instant::now();
        if moving && state.budget.stalled(now) {
            state.rescue(now);
        }
        state.budget.finish(now, moving);
        if let Some(base) = recovery {
            state.budget.recover(base);
        }
        self.wake.notify_one();
    }

    pub(crate) fn next(
        &self,
        previous: Option<&Clock>,
        base: Duration,
        seen: u32,
    ) -> (u32, Duration) {
        #[cfg(target_os = "linux")]
        let adaptive = std::env::var_os("SUBTTY_DISABLE_FRAME_BUDGET").is_none();
        #[cfg(target_os = "linux")]
        let urgent = std::env::var_os("SUBTTY_DISABLE_INPUT_PRIORITY").is_none();
        let mut state = self.state.lock().unwrap();
        loop {
            let period = base.max(Duration::from_micros(state.period_us as u64));
            let Some(clock) = previous else {
                return (state.generation, period);
            };
            let now = Instant::now();
            #[cfg(target_os = "linux")]
            let period = state.tail_period(period, now, urgent);
            #[cfg(target_os = "linux")]
            let period = if adaptive && !state.quiet && !state.rescue_active(now) {
                state.budget.period(period, now)
            } else {
                period
            };
            let mut delay = clock.delay(period, now);
            #[cfg(target_os = "linux")]
            if !state.quiet {
                if adaptive && !state.rescue_active(now) {
                    delay = state.budget.delay(clock, period, now);
                }
                if urgent && state.generation != seen {
                    if let Some(early) = state.applied.and_then(|t| {
                        state.budget.priority(
                            clock,
                            t,
                            base,
                            now,
                            !state.rescue_active(now)
                                && state.feedback.high(now)
                                && !(state.feedback.tuned && base <= Duration::from_millis(40)),
                        )
                    }) {
                        if early.is_zero() {
                            state.budget.borrowed = Some(now);
                            return (state.generation, period);
                        }
                        state = self.wake.wait_timeout(state, early).unwrap().0;
                        continue;
                    }
                }
            }
            // Only accelerate a quiet desktop. Stop on confirmed damage, a new
            // motion burst or timeout. Polling never emits an unchanged picture.
            if state.quiet
                && state.generation != state.observed
                && state
                    .applied
                    .is_some_and(|t| now.duration_since(t) < Duration::from_millis(125))
            {
                #[cfg(target_os = "linux")]
                if state.feedback.local
                    && seen != state.generation
                    && state.period_us <= base.as_micros() as u32
                {
                    // XDamage wakes subsequent captures. Borrow only once and
                    // coalesce rapid pointer events without spinning.
                    let local = (clock.start + Duration::from_millis(7))
                        .max(state.applied.unwrap() + Duration::from_millis(1));
                    delay = delay.min(local.saturating_duration_since(now));
                }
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
            #[cfg(target_os = "linux")]
            if seen == state.generation && state.period_us <= base.as_micros() as u32 {
                if let Some(probe) = state.probe.delay(now) {
                    // Avoid queuing two feedback captures while the first
                    // still has a chance to confirm the input.
                    let spacing = if base <= Duration::from_millis(40) && state.feedback.high(now) {
                        (clock.start + Duration::from_millis(13)).saturating_duration_since(now)
                    } else {
                        Duration::ZERO
                    };
                    let mut wait = probe.max(spacing);
                    if (state.feedback.tuned || state.rescue_active(now))
                        && !state.quiet
                        && base <= Duration::from_millis(40)
                        && wait.is_zero()
                        && std::env::var_os("SUBTTY_DISABLE_BUSY_PROBE").is_none()
                    {
                        wait = state.budget.probe_wait(clock, now, state.pressure);
                        if !wait.is_zero() && state.deferred_generation != seen {
                            state.deferred = state.deferred.saturating_add(1);
                            state.deferred_generation = seen;
                        }
                    }
                    delay = delay.min(wait);
                }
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

#[cfg(target_os = "macos")]
impl Pace {
    pub(crate) fn feedback(&self) -> [u8; 5] {
        let state = self.state.lock().unwrap();
        let mut bytes = [0; 5];
        bytes[..4].copy_from_slice(&state.period_us.to_be_bytes());
        bytes[4] = state.quality;
        bytes
    }

    pub(super) fn accept_feedback(&self, bytes: [u8; 5]) {
        self.set_period(u32::from_be_bytes(bytes[..4].try_into().unwrap()));
        if bytes[4] != 0 {
            self.set_quality(bytes[4]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn motion_feedback_is_bounded_and_preserves_transport_limits() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut s = State {
            tail_us: 43000,
            ..Default::default()
        };
        s.start_feedback(t);
        assert_eq!(s.tail_period(ms(33), t + ms(90), true), ms(33));
        assert_eq!(s.tail_period(ms(60), t + ms(90), true), ms(60));
        s.start_feedback(t + ms(95));
        assert_eq!(s.tail_period(ms(33), t + ms(101), true), ms(43));
        s.start_feedback(t + ms(300));
        assert_eq!(s.tail_period(ms(33), t + ms(301), true), ms(33));
        assert_eq!(s.tail_period(ms(33), t + ms(301), false), ms(43));
    }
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

#[cfg(all(test, target_os = "linux"))]
#[test]
fn rescue_is_bounded_and_does_not_bypass_network_or_wake_idle() {
    let now = Instant::now();
    let ms = Duration::from_millis;
    let mut s = State {
        quiet: true,
        tail_us: 75000,
        ..Default::default()
    };
    s.rescue(now);
    assert!(!s.rescue_active(now));
    s.quiet = false;
    s.rescue(now);
    assert_eq!(s.tail_period(ms(45), now, true), ms(45));
    assert_eq!(s.tail_period(ms(45), now + ms(96), true), ms(75));
    s.rescue(now + ms(200));
    assert_eq!(s.rescue_count, 1);
    s.rescue(now + ms(501));
    assert_eq!(s.rescue_count, 2);
}
