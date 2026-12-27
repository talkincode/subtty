//! One replaceable pending image. Wait for transmission credit before taking it.
use crate::netstack::ChannelStream;
use crate::protocol::{write_frame, Frame};
use std::io;
use std::sync::{mpsc, Mutex};

#[derive(Default)]
struct Pending {
    frame: Option<Frame>,
    skipped: u64,
    stale_input: u64,
    offered: Option<Instant>,
    taken: Option<mpsc::Sender<()>>,
}

impl Pending {
    fn offer(&mut self, frame: Frame) {
        if let Frame::ScreenResp(ref json) = frame {
            // An idle notification must never displace the last sharp image.
            if self.frame.is_some()
                && serde_json::from_str::<super::ScreenResponse>(json)
                    .is_ok_and(|r| r.unchanged == Some(true))
            {
                return;
            }
        }
        if matches!(self.frame, Some(Frame::ScreenFrame { .. })) {
            if let (
                Some(Frame::ScreenFrame { meta_json: old, .. }),
                Frame::ScreenFrame { meta_json: new, .. },
            ) = (&self.frame, &frame)
            {
                let generation = |json: &str| {
                    serde_json::from_str::<serde_json::Value>(json)
                        .ok()
                        .and_then(|m| m["input_generation"].as_u64())
                };
                if generation(old) != generation(new) {
                    self.stale_input += 1;
                }
            }
            self.skipped += 1;
        }
        self.offered = Some(Instant::now());
        self.frame = Some(frame);
    }

    fn take(&mut self) -> Option<Frame> {
        let mut frame = self.frame.take()?;
        if let Some(tx) = self.taken.take() {
            let _ = tx.send(());
        }
        if let Frame::ScreenFrame { meta_json, .. } = &mut frame {
            if let Ok(mut m) =
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(meta_json)
            {
                m.insert("skipped".into(), self.skipped.into());
                *meta_json = serde_json::Value::Object(m).to_string();
            }
        }
        Some(frame)
    }
}

use super::pace::Pace;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

struct Sent {
    #[cfg(target_os="linux")]
    generation:u32,
    #[cfg(target_os="linux")]
    pack_us:u64,
    #[cfg(target_os="linux")]
    submit_us:u64,
    avc: bool,
    moving: bool,
    id: u64,
    at: Instant,
    queued: mpsc::Receiver<Instant>,
    bytes: usize,
}

// Estimate delivered JPEG bytes, not physical link capacity. Sample over
// several contiguous ACK intervals to smooth batching. Ignore idle and tiles.
struct Rate {
    window: usize,
    bps: u64,
    budget: usize,
    quality: u8,
    bytes: u64,
    elapsed: u64,
    count: u32,
}
impl Default for Rate {
    fn default() -> Self {
        Self {
            window: 2,
            bps: 0,
            budget: 512 * 1024,
            quality: 65,
            bytes: 0,
            elapsed: 0,
            count: 0,
        }
    }
}
impl Rate {
    fn sample(&mut self, bytes: usize, gap: u64, base: u32, ack: u64, queue: u64) {
        if gap == 0 || gap > 500_000 {
            self.bytes = 0;
            self.elapsed = 0;
            self.count = 0;
            if gap > 500_000 {
                self.bps = 0;
                self.quality = 65;
                self.budget = 512 * 1024;
            }
            return;
        }
        self.bytes += bytes as u64;
        self.elapsed += gap;
        self.count += 1;
        if self.count < 6 {
            return;
        }
        let rate = self.bytes * 1_000_000 / self.elapsed;
        self.bps = if self.bps == 0 {
            rate
        } else {
            (3 * self.bps + rate) / 4
        };
        let avg = self.bytes / self.count as u64;
        let target = self.bps * base as u64 / 1_000_000;
        let stalled = ack > 400_000 || queue > 90_000;
        if stalled || target * 100 < avg * 86 {
            self.quality = self
                .quality
                .saturating_sub(if stalled { 6 } else { 3 })
                .max(55);
        } else if target * 100 >= avg * 96 && ack < 240_000 && queue < 30_000 {
            self.quality = (self.quality + 2).min(75);
        }
        // Keep the current ACK window usable in normal operation, and cap
        // outstanding payload even when a burst gives an inflated estimate.
        let floor = if stalled {
            avg
        } else {
            avg * self.window as u64 * 106 / 100
        };
        self.budget = (self.bps / 5).max(floor).clamp(96 * 1024, 1024 * 1024) as usize;
        self.count = 0;
        self.bytes = 0;
        self.elapsed = 0;
    }
    fn blocked(&self, outstanding: usize, next: usize) -> bool {
        outstanding > 0 && outstanding.saturating_add(next) > self.budget
    }
}

struct Flow {
    rate: Rate,
    base: u32,
    period: u32,
    window: usize,
    best: u64,
    last: Option<Instant>,
    last_skip: u64,
    samples: u32,
    gap: f64,
    feedback: Vec<serde_json::Value>,
}

impl Flow {
    fn new(fps: u8) -> Self {
        let base = 1_000_000 / u32::from(fps.clamp(1, 30));
        Self {
            rate: Rate::default(),
            base,
            period: base,
            window: 2,
            best: u64::MAX,
            last: None,
            last_skip: 0,
            samples: 0,
            gap: 0.,
            feedback: Vec::new(),
        }
    }

    fn observe(&mut self, ack_us: u64, queue_us: u64, gap_us: u64, skipped: u64) {
        self.samples += 1;
        self.best = self.best.min(ack_us);
        let dropped = skipped.saturating_sub(self.last_skip);
        self.last_skip = skipped;
        if gap_us > 0 && gap_us < 500_000 {
            self.gap = if self.gap == 0. {
                gap_us as f64
            } else {
                self.gap * 0.8 + gap_us as f64 * 0.2
            };
        }
        // A single outstanding frame makes ACK spacing include the full
        // round trip. Never learn a slower capture cadence from that state.
        // Use the requested period for window recovery, not our own backoff.
        let severe = ack_us > self.best.saturating_mul(3).max(450_000) || queue_us > 180_000;
        if severe {
            self.window = self.window.saturating_sub(1).max(1);
            self.period = (self.period + self.period / 5).min(self.base.max(200_000));
            self.gap = 0.;
            return;
        }
        if self.window == 1 && self.base < 200_000 {
            self.window = 2;
            self.period = self.base;
            self.gap = 0.;
        }
        if self.samples.is_multiple_of(4) {
            let floor = if self.base >= 200_000 { 1 } else { 2 };
            let mut target = self.best.div_ceil(self.base as u64).clamp(floor, 4) as usize;
            if ack_us > self.best + 110_000 || queue_us > 60_000 {
                target = target.min(2);
            }
            if target > self.window {
                self.window += 1;
            } else if target < self.window {
                self.window -= 1;
            }
        }
        if dropped > 0 && self.window >= 2 && self.gap > 0. {
            // Bound the effect of transient stalls, and never recirculate
            // the idle gap between two low-rate captures as congestion.
            let sustainable = (self.gap as u32).clamp(self.base, self.base.max(95_000));
            self.period = self.period.max(sustainable);
        } else if self.samples.is_multiple_of(4) {
            self.period = (self.period * 90 / 100).max(self.base);
            self.best = (self.best + self.best / 64).min(ack_us);
        }
    }

    // Dependent access units cannot be dropped. Use actual delivery time to
    // cover the ACK round trip, leaving reserve for an occasional large IDR.
    fn video_credit(&mut self, ack: u64, queue: u64) {
        if ack <= 240_000 && queue < 60_000 && self.window > 1 {
            let needed = ack.div_ceil(self.base as u64).clamp(1, 4) as usize;
            self.window = self.window.max(needed);
            self.rate.budget = self.rate.budget.max(256 * 1024);
        }
    }

    fn ack(&mut self, sent: Sent, received: Instant, skipped: u64, pace: &Pace) -> io::Result<()> {
        let queued = sent
            .queued
            .try_recv()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if sent.bytes == 0 {
            self.last = None;
            return Ok(());
        }
        let us = |d: Duration| d.as_micros() as u64;
        let queue = us(queued.saturating_duration_since(sent.at));
        let ack = us(received.saturating_duration_since(sent.at));
        let gap = self
            .last
            .map_or(0, |t| us(received.saturating_duration_since(t)));
        self.last = Some(received);
        if sent.moving {
            self.rate.window = self.window;
            let old = self.rate.quality;
            self.rate.sample(sent.bytes, gap, self.base, ack, queue);
            if old != self.rate.quality {
                pace.set_quality(self.rate.quality);
            }
        } else {
            self.last = None;
            self.rate.sample(0, 0, self.base, ack, queue);
        }
        let old = self.period;
        if sent.bytes >= 8192 {
            self.observe(ack, queue, gap, skipped);
        }
        if sent.avc {
            self.video_credit(ack, queue);
        }
        if self.period != old {
            pace.set_period(self.period);
        }
        self.feedback
            .push(serde_json::json!({"id":sent.id,"tcp_us":queue,"ack_us":ack,"bytes":sent.bytes}));
        #[cfg(target_os="linux")]
        if let Some(feedback)=self.feedback.last_mut() {
            feedback["generation"]=sent.generation.into();
            feedback["pack_us"]=sent.pack_us.into();
            feedback["submit_us"]=sent.submit_us.into();
        }
        Ok(())
    }
}

fn transmit(
    stream: &mut ChannelStream,
    pending: &Mutex<Pending>,
    wake: mpsc::Receiver<()>,
    fps: u8,
    pace: &Pace,
) -> io::Result<()> {
    let mut sent: VecDeque<Sent> = VecDeque::new();
    let mut flow = Flow::new(fps);
    let mut id = 0u64;
    let mut last_input = 0;
    #[cfg(target_os="linux")]
    let boost=super::pace::feedback_enabled();
    while wake.recv().is_ok() {
        while !sent.is_empty() {
            let urgent = pace.generation() != last_input && pending.lock().unwrap().frame.as_ref().is_some_and(|frame|{
                matches!(frame,Frame::ScreenFrame{meta_json,..} if serde_json::from_str::<serde_json::Value>(meta_json).is_ok_and(|m|m["priority"]==true))
            });
            let limit = (flow.window + usize::from(urgent)).min(4);
            let next = match &pending.lock().unwrap().frame {
                Some(Frame::ScreenFrame { jpeg, .. }) => jpeg.len(),
                _ => 0,
            };
            let block = flow.rate.blocked(sent.iter().map(|s| s.bytes).sum(), next);
            let Some(received) = stream.screen_ack(sent.len() >= limit || block)? else {
                break;
            };
            let skipped = pending.lock().unwrap().skipped;
            flow.ack(sent.pop_front().unwrap(), received, skipped, pace)?;
        }
        let (frame, wait) = {
            let mut p = pending.lock().unwrap();
            (
                p.take(),
                p.offered.map_or(0, |t| t.elapsed().as_micros() as u64),
            )
        };
        let Some(mut frame) = frame else { continue };
        #[cfg(target_os="linux")]
        let mut input_generation=0;
        let mut bytes = 0;
        let mut moving = false;
        let mut avc = false;
        if let Frame::ScreenFrame {
            meta_json, jpeg, ..
        } = &mut frame
        {
            let mut meta: serde_json::Value = serde_json::from_str(meta_json)?;
            let generation = meta["input_generation"].as_u64().unwrap_or_default() as u32;
            #[cfg(target_os="linux")]
            {
                input_generation=generation;
                let feedback=boost && (generation!=last_input || meta["linux"]["second_probe"]==true)
                    && meta["priority"]==true;
                stream.feedback_lane(feedback);
                meta["feedback_priority"]=feedback.into();
            }
            // Do not drop the last available image solely because a newer
            // input arrived. It may not change any pixels.
            meta["stale_input"] = pending.lock().unwrap().stale_input.into();
            id += 1;
            bytes = jpeg.len();
            avc = meta["codec"] == "h264";
            moving = meta["moving"].as_bool().unwrap_or(false);
            // The replaceable slot may have grown between the check and take.
            while flow.rate.blocked(sent.iter().map(|s| s.bytes).sum(), bytes) {
                let received = stream
                    .screen_ack(true)?
                    .ok_or(io::ErrorKind::UnexpectedEof)?;
                let skipped = pending.lock().unwrap().skipped;
                flow.ack(sent.pop_front().unwrap(), received, skipped, pace)?;
            }
            let outstanding = bytes + sent.iter().map(|s| s.bytes).sum::<usize>();
            meta["transport"] = serde_json::json!({"id":id,"wait_us":wait,"window":flow.window,
                "in_flight":sent.len()+1,"flight_bytes":outstanding,"byte_limit":flow.rate.budget,"jpeg_bps":flow.rate.bps,"payload_bps":flow.rate.bps,"priority":generation!=last_input,
                "acks":std::mem::take(&mut flow.feedback)});
            last_input = generation;
            *meta_json = meta.to_string();
        }
        #[cfg(target_os="linux")]
        let pack_start = Instant::now();
        let mut wire = Vec::with_capacity(bytes + 1024);
        write_frame(&mut wire, &frame)?;
        let at = Instant::now();
        let queued = stream.queue_screen(wire)?;
        sent.push_back(Sent {
            #[cfg(target_os="linux")]
            generation:input_generation,
            #[cfg(target_os="linux")]
            pack_us:at.duration_since(pack_start).as_micros() as u64,
            #[cfg(target_os="linux")]
            submit_us:at.elapsed().as_micros() as u64,
            avc,
            moving,
            id,
            at,
            queued,
            bytes,
        });
    }
    Ok(())
}

// Only self-contained frames can supersede a pending record. A tile
// requires its exact base and an inter frame requires its reference chain.
fn independent(frame: &Frame) -> bool {
    let Frame::ScreenFrame { meta_json, .. } = frame else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(meta_json).is_ok_and(|m| {
        m["tiles"].is_null() && (m["codec"] == "jpeg" || (m["codec"] == "h264" && m["key"] == true))
    })
}
fn can_replace(old: &Frame, new: &Frame) -> bool {
    if !independent(new) {
        return false;
    }
    let Frame::ScreenFrame { meta_json, .. } = old else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(meta_json).is_ok_and(|m| m["priority"] != true)
}

pub(crate) fn relay(
    stream: &mut ChannelStream,
    fps: u8,
    pace: &Pace,
    produce: impl FnOnce(&mut dyn FnMut(Frame) -> io::Result<()>),
) {
    // The service and the interactive helper run in separate processes.
    // Keep sub-millisecond network wakeups from rounding to a whole OS tick.
    #[cfg(windows)]
    let _timer = super::pace::Timer::acquire();
    let pending = Mutex::new(Pending::default());
    // Notifications coalesce while the writer waits for an acknowledgement.
    let (notify, wake) = mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        let slot = &pending;
        scope.spawn(move || {
            let result = transmit(stream, slot, wake, fps, pace);
            slot.lock().unwrap().taken.take();
            result
        });
        produce(&mut |frame| {
            // Wait only when a dependency or an input-associated image is
            // pending. A newer full JPEG or IDR can reset the chain.
            loop {
                let release = {
                    let mut p = pending.lock().unwrap();
                    if p.frame.as_ref().is_none_or(|old| {
                        matches!(old, Frame::ScreenResp(_)) || can_replace(old, &frame)
                    }) {
                        p.offer(frame);
                        break;
                    }
                    let (tx, rx) = mpsc::channel();
                    p.taken = Some(tx);
                    rx
                };
                release
                    .recv_timeout(Duration::from_secs(16))
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            match notify.try_send(()) {
                Ok(()) | Err(mpsc::TrySendError::Full(())) => Ok(()),
                Err(mpsc::TrySendError::Disconnected(())) => Err(io::ErrorKind::BrokenPipe.into()),
            }
        });
        drop(notify);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn video_credit_covers_delivery_time_except_on_stall() {
        let mut f = Flow::new(20);
        f.rate.budget = 96 * 1024;
        f.video_credit(149000, 500);
        assert_eq!((f.window, f.rate.budget), (3, 256 * 1024));
        f.video_credit(205000, 500);
        assert_eq!(f.window, 4);
        f.window = 2;
        f.video_credit(230000, 100000);
        assert_eq!(f.window, 2);
        f.video_credit(500000, 100);
        assert_eq!(f.window, 2);
    }
    #[test]
    fn byte_budget_does_not_starve_a_three_frame_window() {
        let mut rate = Rate {
            window: 3,
            ..Rate::default()
        };
        for _ in 0..6 {
            rate.sample(150000, 70000, 50000, 155000, 500);
        }
        assert!(!rate.blocked(300000, 155000));
        assert!(rate.blocked(450000, 150000));
        for _ in 0..6 {
            rate.sample(150000, 140000, 50000, 490000, 120000);
        }
        assert!(rate.blocked(300000, 150000));
    }
    #[test]
    fn rate_limits_payload_and_recovers() {
        let mut rate = Rate::default();
        for _ in 0..60 {
            rate.sample(120000, 100000, 50000, 200000, 5000);
        }
        assert_eq!(rate.quality, 55);
        assert_eq!(rate.bps, 1200000);
        assert!(rate.blocked(240000, 120000));
        assert!(!rate.blocked(0, 2000000));
        for _ in 0..150 {
            rate.sample(120000, 48000, 50000, 150000, 5000);
        }
        assert_eq!(rate.quality, 75);
        assert!(rate.budget > 400000);
        rate.sample(100000, 800000, 50000, 800000, 400000);
        assert_eq!((rate.bps, rate.quality), (0, 65));
    }
    #[test]
    fn replacements_preserve_input_and_reference_chains() {
        let make = |data: &str| Frame::ScreenFrame {
            width: 1,
            height: 1,
            real_width: 1,
            real_height: 1,
            meta_json: data.into(),
            jpeg: vec![1],
        };
        let full = make(r#"{"codec":"jpeg"}"#);
        let tile = make(r#"{"codec":"jpeg","tiles":{"base":7}}"#);
        let delta = make(r#"{"codec":"h264","key":false}"#);
        let idr = make(r#"{"codec":"h264","key":true}"#);
        let input = make(r#"{"codec":"jpeg","priority":true}"#);
        assert!(!can_replace(&full, &tile));
        assert!(!can_replace(&idr, &delta));
        assert!(!can_replace(&input, &full));
        assert!(can_replace(&delta, &idr));
        assert!(can_replace(&tile, &full));
    }

    #[test]
    fn slow_reader_gets_latest_image_even_after_idle() {
        let mut p = Pending::default();
        for n in 1..=10 {
            p.offer(Frame::ScreenFrame {
                width: 1,
                height: 1,
                real_width: 1,
                real_height: 1,
                meta_json: "{}".into(),
                jpeg: vec![n],
            });
        }
        p.offer(Frame::ScreenResp(r#"{"ok":true,"unchanged":true}"#.into()));
        let Some(Frame::ScreenFrame {
            jpeg, meta_json, ..
        }) = p.take()
        else {
            panic!()
        };
        assert_eq!(jpeg, [10]);
        assert_eq!(meta_json, r#"{"skipped":9}"#);
        assert!(p.take().is_none());
    }
}

#[cfg(test)]
mod flow_tests {
    use super::Flow;
    #[test]
    fn window_grows_then_backs_off_and_recovers() {
        let mut f = Flow::new(20);
        for _ in 0..16 {
            f.observe(165_000, 500, 50_000, 0);
        }
        assert_eq!(f.window, 4);
        for _ in 0..5 {
            f.observe(600_000, 200_000, 130_000, 1);
        }
        assert_eq!(f.window, 1);
        assert!(f.period > f.base);
        for _ in 0..240 {
            f.observe(125_000, 300, 50_000, 1);
        }
        assert_eq!(f.period, f.base);
        assert_eq!(f.window, 3);
    }
    #[test]
    fn slow_start_does_not_latch_at_one_frame() {
        let mut f = Flow::new(10);
        for i in 1..60 {
            f.observe(if i % 4 == 0 { 290_000 } else { 160_000 }, 500, 170_000, i);
        }
        assert_eq!((f.window, f.period), (2, 100_000));
        f.observe(1_000_000, 300_000, 200_000, 60);
        assert_eq!(f.window, 1);
        f.observe(170_000, 1000, 220_000, 61);
        assert_eq!((f.window, f.period), (2, 100_000));
    }

    #[test]
    fn dropped_images_throttle_to_ack_spacing() {
        let mut f = Flow::new(20);
        f.observe(150_000, 500, 83_000, 1);
        assert_eq!(f.period, 83_000);
    }
}
