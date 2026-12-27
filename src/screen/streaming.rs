//! A dedicated screen session carries successive JPEGs and sparse idle heartbeats.
use super::pace::Pace;
use super::{backend, fast_frame_hash, scale_rgb, stub, use_stub, RawCapture, ScreenResponse};
use crate::protocol::Frame;
use jpeg_encoder::{ColorType, SamplingFactor};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamOptions {
    pub scale: f32,
    pub quality: u8,
    pub fps: u8,
    pub adaptive: bool,
    #[serde(default)]
    pub tiles: bool,
    #[serde(default)]
    pub dxgi: bool,
    #[serde(default)]
    pub h264: bool,
}

#[derive(Default, Clone, Copy, Serialize)]
pub(crate) struct Damage {
    pub serial: u64,
    pub dirty: usize,
    pub moves: usize,
    pub partial: bool,
    pub gpu_scale: bool,
    pub skipped_bgra: bool,
    pub sampled: bool,
    pub reused: bool,
}

pub(crate) struct View<'a> {
    pub pixels: &'a [u8],
    pub width: u16,
    pub height: u16,
    pub real_width: u16,
    pub real_height: u16,
    pub origin_x: i32,
    pub origin_y: i32,
    pub window: Option<String>,
    pub scale_us: u64,
    pub damage: Option<Damage>,
    pub dib_frame: Option<u64>,
}

impl<'a> From<&'a RawCapture> for View<'a> {
    fn from(raw: &'a RawCapture) -> Self {
        Self {
            pixels: &raw.rgb,
            width: raw.width,
            height: raw.height,
            real_width: raw.width,
            real_height: raw.height,
            origin_x: raw.origin_x,
            origin_y: raw.origin_y,
            window: raw.active_window.clone(),
            scale_us: 0,
            dib_frame: None,
            damage: None,
        }
    }
}

impl View<'_> {
    fn bgra(&self) -> bool {
        self.damage.is_some() || self.dib_frame.is_some()
    }
    fn hash(&self) -> u64 {
        if !self.bgra() {
            return fast_frame_hash(self.pixels);
        }
        // A byte stride of 16 would sample only blue in a 32-bit bitmap.
        // Hash B, G and R together, ignoring the unused fourth byte.
        let mut h = 0xcbf29ce484222325u64;
        let step = if self.pixels.len() > 200_000 { 5 } else { 1 };
        for &pixel in self.pixels.as_chunks::<4>().0.iter().step_by(step) {
            h ^= (u32::from_le_bytes(pixel) & 0x00ff_ffff) as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^ self.pixels.len() as u64
    }
}

enum Image {
    #[cfg(target_os = "linux")]
    X11(Arc<RawCapture>,backend::Stats),
    #[cfg(target_os = "macos")]
    Apple(backend::native::Image),
    #[cfg(windows)]
    Dxgi(backend::dxgi::Image),
    #[cfg(windows)]
    Dib(backend::dib::Image),
    Rgb(RawCapture, u16, u16, u64),
}

impl Image {
    fn view(&self) -> View<'_> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Apple(image) => image.view(),
            #[cfg(windows)]
            Self::Dib(image) => image.view(),
            #[cfg(windows)]
            Self::Dxgi(image) => image.view(),
            #[cfg(target_os = "linux")]
            Self::X11(raw, _) => View::from(raw.as_ref()),
            Self::Rgb(raw, w, h, scale_us) => View {
                real_width: *w,
                real_height: *h,
                scale_us: *scale_us,
                ..View::from(raw)
            },
        }
    }
}

#[derive(Default)]
struct Source {
    #[cfg(target_os = "linux")]
    x11: Option<backend::Capture>,
    #[cfg(target_os = "macos")]
    apple: Option<backend::native::Capture>,
    #[cfg(windows)]
    dib: [backend::dib::Capture; 2],
    #[cfg(windows)]
    dxgi: Option<backend::dxgi::Capture>,
}

impl Source {
    fn grab(&mut self, scale: f32, stub_mode: bool, _slot: usize) -> Result<Image, String> {
        #[cfg(windows)]
        if !stub_mode {
            if let Some(dup) = self.dxgi.as_mut() {
                if let Some(image) = dup.grab() {
                    return Ok(Image::Dxgi(image));
                }
                self.dxgi = None;
            }
            if let Some(frame) = self.dib[_slot].grab(scale) {
                return Ok(Image::Dib(frame));
            }
            let (raw, w, h, scale_us) = backend::capture_scaled(scale)?;
            return Ok(Image::Rgb(raw, w, h, scale_us));
        }
        #[cfg(target_os = "macos")]
        if let Some(source) = self.apple.as_mut() {
            backend::access::capture()?;
            if let Some(image) = source.grab() {
                return Ok(Image::Apple(image));
            }
            self.apple = None;
        }
        #[cfg(not(windows))]
        let _ = scale;
        let raw = if stub_mode {
            stub::capture_raw()?
        } else {
            #[cfg(target_os = "linux")]
            {
                let source = match &mut self.x11 {
                    Some(source) => source,
                    None => self.x11.insert(backend::Capture::new()?),
                };
                let (raw, stats) = source.grab()?;
                return Ok(Image::X11(raw, stats));
            }
            #[cfg(not(target_os = "linux"))]
            backend::capture_raw()?
        };
        let (w, h) = (raw.width, raw.height);
        Ok(Image::Rgb(raw, w, h, 0))
    }
}

struct Captured {
    #[cfg(target_os="linux")]
    second_probe: bool,
    motion_quality: u8,
    generation: u32,
    applied: Option<Instant>,
    period_us: u64,
    interval_us: u64,
    refresh_skips: u64,
    image: Image,
    slot: usize,
    start: Instant,
    end: Instant,
}

fn grab(source: &mut Source, slot: usize, scale: f32, stub_mode: bool) -> Result<Captured, String> {
    let start = Instant::now();
    let image = source.grab(scale, stub_mode, slot)?;
    Ok(Captured {
        #[cfg(target_os="linux")]
        second_probe:false,
        generation: 0,
        applied: None,
        period_us: 0,
        interval_us: 0,
        refresh_skips: 0,
        motion_quality: 65,
        image,
        slot,
        start,
        end: Instant::now(),
    })
}

#[cfg(target_os = "linux")]
#[path = "linux_latest.rs"]
mod linux_latest;
#[cfg(target_os = "linux")]
use linux_latest::channel as capture_channel;
#[cfg(not(target_os = "linux"))]
fn capture_channel<T>() -> (std::sync::mpsc::SyncSender<T>,std::sync::mpsc::Receiver<T>) {
    std::sync::mpsc::sync_channel(0)
}

// A rendezvous has no backlog. Once the encoder accepts A, capture can
// fill B. It cannot return to A until the encoder releases A and accepts B.
fn produce(
    pace: &Pace,
    opts: &StreamOptions,
    stub_mode: bool,
    #[cfg(not(target_os="linux"))]
    tx: std::sync::mpsc::SyncSender<Result<Captured, String>>,
    #[cfg(target_os="linux")]
    tx: linux_latest::Sender,
) {
    #[cfg(target_os="linux")]
    let _capture_cpu = (!stub_mode).then(|| super::linux_schedule::enter(super::linux_schedule::Role::Capture));
    let period = Duration::from_secs_f64(1.0 / opts.fps.clamp(1, 30) as f64);
    #[cfg(windows)]
    let _timer = (!stub_mode).then(super::pace::Timer::acquire);
    let mut source = Source::default();
    #[cfg(target_os = "macos")]
    if !stub_mode && std::env::var_os("SUBTTY_DISABLE_SCK").is_none() {
        source.apple = backend::native::Capture::new(opts.scale);
    }
    #[cfg(windows)]
    if opts.dxgi && !stub_mode {
        source.dxgi =
            backend::dxgi::Capture::new(opts.scale, opts.adaptive && opts.h264 && opts.tiles);
    }
    let mut slot = 0;
    let mut previous = None;
    let mut seen = 0;
    #[cfg(target_os = "linux")]
    let mut idle = super::linux_pixels::Idle::default();
    #[cfg(windows)]
    let mut refresh_skips = 0;
    loop {
        #[cfg(target_os = "linux")]
        let (generation, target) = {
            let quiet = idle.period(period);
            let local = source.x11.is_some() && pace.local_window(seen)
                && std::env::var_os("SUBTTY_DISABLE_LOCAL_SCHEDULE").is_none();
            let waited = (local || quiet > period)
                && source.x11.as_mut().is_some_and(|c| c.wait_for_change(pace, seen, local));
            // The event wait is the local repaint clock. Do not add another
            // full video interval to damage that has already arrived.
            if local && waited {
                pace.next(None, period, seen)
            } else {
                pace.next(previous.as_ref(), if waited { period } else { quiet }, seen)
            }
        };
        #[cfg(not(target_os = "linux"))]
        let (generation, target) = pace.next(previous.as_ref(), period, seen);
        let input = generation != seen;
        seen = generation;

        #[cfg(windows)]
        if let Some(dup) = &mut source.dxgi {
            dup.fast = pace.fast.load(std::sync::atomic::Ordering::Relaxed);
        }
        let applied = pace.applied(generation);
        #[cfg(target_os="linux")]
        if let Some(capture)=source.x11.as_mut(){
            capture.target(pace.target(generation),opts.fps<=12);
            capture.local_feedback(pace.local_feedback(generation)
                && std::env::var_os("SUBTTY_DISABLE_ADAPTIVE_WAKE").is_none());
        }
        let frame = grab(&mut source, slot, opts.scale, stub_mode).map(|mut f| {
            f.interval_us = previous
                .as_ref()
                .map_or(0, |old| f.end.duration_since(old.end).as_micros() as u64);
            previous = Some(super::pace::Clock::completed(
                previous.as_ref(),
                f.start,
                f.end,
                target,
                input,
            ));
            #[cfg(target_os = "linux")]
            if let Image::X11(_, stats) = &f.image {
                f.second_probe=pace.probe_capture(generation,input,f.start);
                idle.observe(stats.damage, stats.serial, applied.is_some_and(|t| t.elapsed() < Duration::from_millis(125)));
            }
            f.generation = generation;
            f.applied = applied;
            #[cfg(windows)]
            {
                f.refresh_skips = refresh_skips;
            }
            f.motion_quality = pace.quality();
            f.period_us = target.as_micros() as u64;
            f
        });
        // Only discard an owned DXGI capture before it enters the encoder.
        // Never invalidate a DIB slot, tile base or submitted AVC reference.
        #[cfg(windows)]
        if frame
            .as_ref()
            .is_ok_and(|f| matches!(f.image, Image::Dxgi(_)))
        {
            use std::sync::mpsc::TrySendError;
            let mut candidate = frame;
            let until = Instant::now() + target.min(Duration::from_millis(50));
            loop {
                match tx.try_send(candidate) {
                    Ok(()) => {
                        slot ^= 1;
                        break;
                    }
                    Err(TrySendError::Disconnected(_)) => return,
                    Err(TrySendError::Full(back)) => {
                        if Instant::now() >= until {
                            refresh_skips += 1;
                            break;
                        }
                        candidate = back;
                        std::thread::sleep(Duration::from_micros(500));
                    }
                }
            }
            continue;
        }
        let failed = frame.is_err();
        if tx.send(frame).is_err() || failed {
            break;
        }
        slot ^= 1;
    }
}

#[derive(Default)]
struct Motion {
    #[cfg(target_os="linux")]
    linux: super::linux_video::Encoder,
    #[cfg(target_os = "linux")]
    scaler: super::linux_pixels::Scaler,
    #[cfg(target_os="linux")]
    work_us: u64,
    #[cfg(target_os="linux")]
    priority_drops: u64,
    #[cfg(target_os="linux")]
    feedback:super::pace::Snapshot,
    #[cfg(target_os = "macos")]
    vt: Option<backend::native::Encoder>,
    #[cfg(windows)]
    qsv: Option<backend::qsv::Encoder>,
    #[cfg(windows)]
    pending: std::collections::VecDeque<Pending>,
    #[cfg(windows)]
    gpu_failed: bool,
    video_failed: bool,
    history: super::tiles::History,
    using_dxgi: bool,
    stable_serial: Option<u64>,
    generation: u32,
    previous_encode: Option<(Instant, Instant)>,
    previous: Option<(u64, u16, u16)>,
    samples: Vec<u8>,
    last_change: Option<Instant>,
    restore: bool,
}

impl Motion {
    fn update(&mut self, raw: &View<'_>, hash: u64, now: Instant, adaptive: bool) -> Option<bool> {
        let key = (hash, raw.width, raw.height);
        if self.previous == Some(key) {
            if self.restore && now.duration_since(self.last_change?) >= Duration::from_millis(300) {
                self.restore = false;
                return Some(false);
            }
            return None;
        }
        let mut moving = false;
        if adaptive {
            // Sample one pixel per 16x16 block. Ignore minor color noise and cursor-sized edits.
            let mut changed = 0;
            let mut i = 0;
            let stride = if raw.bgra() { 4 } else { 3 };
            for row in raw
                .pixels
                .chunks_exact(raw.width as usize * stride)
                .step_by(16)
            {
                for sample in row.chunks_exact(stride).step_by(16) {
                    let pixel = &sample[..3];
                    if let Some(old) = self.samples.get_mut(i..i + 3) {
                        changed +=
                            usize::from(old.iter().zip(pixel).any(|(&a, &b)| a.abs_diff(b) > 12));
                        old.copy_from_slice(pixel);
                    } else {
                        self.samples.extend_from_slice(pixel);
                    }
                    i += 3;
                }
            }
            self.samples.truncate(i);
            moving = self.previous.is_some() && (self.restore || changed * 100 >= 5 * (i / 3));
        }
        self.previous = Some(key);
        self.last_change = Some(now);
        self.restore = moving;
        Some(moving)
    }
}

fn encode(
    frame: &Captured,
    opts: &StreamOptions,
    motion: &mut Motion,
) -> Result<Option<Frame>, String> {
    #[cfg(target_os="linux")]
    let capture_wait = frame.end.elapsed().as_micros() as u64;
    let raw = frame.image.view();
    if motion.using_dxgi != raw.damage.is_some() {
        motion.previous = None;
        motion.samples.clear();
        motion.restore = false;
        motion.history.reset();
        motion.using_dxgi = raw.damage.is_some();
    }
    let serial = raw.damage.map(|d| d.serial);
    #[cfg(target_os = "linux")]
    let serial = match &frame.image {
        Image::X11(_, stats) => Some(stats.serial),
        _ => serial,
    };
    // A duplication timeout reuses the same surface. Do not rescan its
    // entire tile history while waiting for an input to become visible.
    if serial.is_some() && serial == motion.stable_serial && !motion.restore {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    let contiguous = serial.is_some_and(|n| motion.stable_serial == Some(n.wrapping_sub(1)));
    motion.stable_serial = serial;
    let overlap_us = motion.previous_encode.take().map_or(0, |(a, b)| {
        frame
            .end
            .min(b)
            .saturating_duration_since(frame.start.max(a))
            .as_micros() as u64
    });
    let (real_width, real_height, native_scale_us) =
        (raw.real_width, raw.real_height, raw.scale_us);
    let capture_us =
        (frame.end.duration_since(frame.start).as_micros() as u64).saturating_sub(native_scale_us);
    let detect = Instant::now();
    let fast = raw.damage.is_some_and(|d| d.skipped_bgra);
    let hash = if fast {
        raw.damage.unwrap().serial
    } else {
        raw.hash()
    };
    let before = motion.previous;
    let awaiting = motion.generation != frame.generation
        && frame.applied.is_some_and(|t| {
            frame.start >= t && frame.end.duration_since(t) <= Duration::from_millis(500)
        });
    let changed = if fast {
        motion.previous = Some((hash, raw.width, raw.height));
        motion.last_change = Some(frame.end);
        motion.restore = true;
        Some(true)
    } else {
        motion.update(&raw, hash, frame.end, opts.adaptive)
    };
    let Some(moving) = changed.or_else(|| {
        (opts.tiles && !motion.restore && raw.pixels.len() <= 64 * 1024 * 1024)
            .then_some(motion.restore)
    }) else {
        return Ok(None);
    };
    let (quality, sampling) = if moving {
        (
            frame.motion_quality.min(opts.quality.clamp(10, 98)),
            SamplingFactor::F_2_2,
        )
    } else {
        (opts.quality.clamp(10, 98), SamplingFactor::F_1_1)
    };
    let detect_us = detect.elapsed().as_micros() as u64;
    let native_scaled = (raw.width, raw.height) != (real_width, real_height);
    let scale_start = Instant::now();
    #[cfg(target_os = "linux")]
    let resized = if let Image::X11(_, stats) = &frame.image {
        motion.scaler.update(raw.pixels, raw.width, raw.height, opts.scale, stats.serial, stats.rect)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let resized: Option<(&[u8], u16, u16, bool)> = None;
    let scaled;
    let (pixels, width, height, color) = if raw.bgra() {
        (raw.pixels, raw.width, raw.height, ColorType::Bgra)
    } else if native_scaled || opts.scale >= 0.99 {
        (raw.pixels, raw.width, raw.height, ColorType::Rgb)
    } else {
        if let Some((rgb, w, h, _)) = resized {
            (rgb, w, h, ColorType::Rgb)
        } else {
            scaled = scale_rgb(raw.pixels, raw.width, raw.height, opts.scale);
            (scaled.0.as_slice(), scaled.1, scaled.2, ColorType::Rgb)
        }
    };
    let scale_us = native_scale_us + scale_start.elapsed().as_micros() as u64;
    let tile_start = Instant::now();
    let ordered = opts.tiles && !moving;
    let update = if ordered {
        #[cfg(target_os = "linux")]
        let bounds = match &frame.image {
            Image::X11(_, stats) if contiguous && stats.partial => stats.rect.and_then(|r| {
                super::linux_pixels::tile_bounds(r, opts.scale, resized.is_some_and(|v| v.3))
            }),
            _ => None,
        };
        #[cfg(not(target_os = "linux"))]
        let bounds = None;
        let bpp = if raw.bgra() { 4 } else { 3 };
        if bounds.is_some() {
            motion.history.update_region(pixels, width as usize, height as usize, bpp, bounds)
        } else {
            motion.history.update(pixels, width as usize, height as usize, bpp)
        }
    } else {
        motion.history.reset();
        super::tiles::Update::Full
    };
    use super::tiles::Update;
    let (src, w, h, tiles) = match &update {
        Update::Same => return Ok(None),
        Update::Full => (pixels, width, height, None),
        Update::Atlas {
            pixels,
            width,
            height,
            ids,
            cols,
        } => (
            pixels.as_slice(),
            *width,
            *height,
            Some(serde_json::json!({"ids":ids,"cols":cols,"base":motion.history.seq})),
        ),
    };
    // A sharp restoration alone is not evidence of input. Exact atlas
    // comparisons can also catch changes missed by the sampled hash.
    let different =
        before.is_some_and(|old| old != (hash, raw.width, raw.height)) || tiles.is_some();
    let priority = awaiting && different;
    #[cfg(target_os="linux")]
    let priority = match &frame.image {
        // Keep sending motion, but do not attribute an unrelated scroll or
        // a cursor update to a click. Bound the wait for sparse/remote UI.
        Image::X11(_,stats) if matches!(stats.association,"ambiguous"|"cursor") =>
            priority && frame.applied.is_some_and(|t|frame.end.duration_since(t)>=Duration::from_millis(36)),
        _ => priority || (frame.second_probe && different && motion.generation==frame.generation)
    };
    let input_us = frame
        .applied
        .filter(|_| priority)
        .map(|t| frame.end.duration_since(t).as_micros() as u64);
    if priority {
        motion.generation = frame.generation;
    }
    let detect_us = detect_us + tile_start.elapsed().as_micros() as u64;
    let encode = Instant::now();
    #[cfg(windows)]
    let recovered;
    #[cfg(windows)]
    let mut src = src;
    #[cfg(windows)]
    let mut recovery = None;
    #[cfg(windows)]
    if fast {
        let Image::Dxgi(img) = &frame.image else {
            unreachable!()
        };
        recovery = Some(img.clone());
    }
    #[cfg(windows)]
    let video = if moving && opts.h264 && opts.tiles && raw.damage.is_some() && !motion.video_failed
    {
        let Image::Dxgi(img) = &frame.image else {
            unreachable!()
        };
        let texture = img.nv12.as_ref().filter(|_| !motion.gpu_failed);
        if motion.qsv.is_none() && texture.is_some() {
            motion.qsv = backend::qsv::Encoder::new(w, h, opts.fps, texture.map(|s| &s.output));
            motion.gpu_failed = motion.qsv.is_none();
        }
        if motion.qsv.is_none() {
            motion.qsv = backend::qsv::Encoder::new(w, h, opts.fps, None);
        }
        let mut result = motion
            .qsv
            .as_mut()
            .and_then(|e| e.submit(src, texture).map(|_| e.bitrate));
        if result.is_none() && fast {
            recovered = recovery
                .as_ref()
                .and_then(|i| i.recover())
                .ok_or("GPU readback failed")?;
            src = &recovered;
        }
        if result.is_none() && motion.qsv.as_ref().is_some_and(|e| e.gpu()) {
            motion.gpu_failed = true;
            motion.qsv = None;
            if motion.pending.is_empty() {
                motion.qsv = backend::qsv::Encoder::new(w, h, opts.fps, None);
                result = motion
                    .qsv
                    .as_mut()
                    .and_then(|e| e.submit(src, None).map(|_| e.bitrate));
            }
        }
        if result.is_none() && motion.pending.is_empty() {
            motion.video_failed = true;
        }
        result
    } else {
        None
    };
    #[cfg(target_os = "macos")]
    let apple_video = if let Image::Apple(image) = &frame.image {
        if moving && opts.h264 && opts.tiles && !motion.video_failed
            && std::env::var_os("SUBTTY_DISABLE_VT").is_none()
        {
            if motion.vt.is_none() {
                motion.vt = backend::native::Encoder::new(w, h, opts.fps);
            }
            let encoded = motion.vt.as_mut().and_then(|vt| vt.encode(image));
            if encoded.is_none() {
                motion.video_failed = true;
            }
            encoded
        } else {
            None
        }
    } else {
        None
    };
    #[cfg(target_os = "macos")]
    if apple_video.is_none() {
        // A JPEG breaks the browser decoder chain. Restart with an IDR.
        motion.vt = None;
    }
    #[cfg(target_os = "macos")]
    let video = apple_video.as_ref().map(|v| v.1);
    #[cfg(target_os="linux")]
    let linux_packet = if let Image::X11(..) = &frame.image {
        if moving && opts.h264 && opts.tiles && !motion.linux.failed
            && std::env::var_os("SUBTTY_DISABLE_H264").is_none()
        {
            motion.linux.encode(src, w, h, opts.fps, priority && super::pace::feedback_enabled())
        } else {
            motion.linux.reset();
            motion.linux.policy.idle();
            None
        }
    } else { None };
    #[cfg(target_os="linux")]
    let linux_timing = linux_packet.as_ref().map(|p| (p.write_us,p.output_us));
    #[cfg(target_os="linux")]
    let video = linux_packet.as_ref().map(|p|p.bitrate);
    #[cfg(not(any(windows, target_os = "macos",target_os="linux")))]
    let video: Option<u32> = None;
    #[cfg(windows)]
    let emergency;
    #[cfg(windows)]
    let src = if video.is_none() && src.is_empty() && fast {
        emergency = recovery
            .as_ref()
            .and_then(|i| i.recover())
            .ok_or("GPU recovery failed")?;
        &emergency[..]
    } else {
        src
    };
    let is_video = video.is_some();
    let sequence = (ordered || is_video).then(|| {
        motion.history.seq += 1;
        motion.history.seq
    });
    let (jpeg, encoder, bitrate, key) = if let Some(bps) = video {
        #[cfg(target_os = "macos")]
        {
            let (bytes, _, key) = apple_video.unwrap();
            (bytes, "videotoolbox", Some(bps), key)
        }
        #[cfg(target_os="linux")]
        {
            let packet = linux_packet.unwrap();
            (packet.bytes,packet.encoder,Some(bps),packet.key)
        }
        #[cfg(not(any(target_os = "macos",target_os="linux")))]
        (Vec::new(), "intel-qsv", Some(bps), false)
    } else {
        let (data, encoder) = super::jpeg::encode(src, w, h, quality, sampling, color)?;
        (data, encoder, None, false)
    };
    let end = Instant::now();
    motion.previous_encode = Some((encode, end));
    let encode_us = end.duration_since(encode).as_micros() as u64;
    let meta = serde_json::json!({
        "input_generation": motion.generation,"input_change_us":input_us,"refresh_skips":frame.refresh_skips, "priority":priority,"period_us":frame.period_us,"interval_us":frame.interval_us,
        "buffer_slot":frame.slot, "timing_us": {"overlap":overlap_us,"capture":capture_us,"detect":detect_us,"scale":scale_us,"encode":encode_us},
        "encoder":encoder,"dxgi":raw.damage, "native_scaled":native_scaled, "dib_frame":raw.dib_frame,
        "hash": hash, "origin_x": raw.origin_x, "origin_y": raw.origin_y,
        "active_window": raw.window.unwrap_or_else(backend::active_window),
        "codec":if is_video{"h264"}else{"jpeg"},"key":key,"bitrate":bitrate,"qsv_failed":motion.video_failed,
        "quality": (!is_video).then_some(quality), "moving": moving, "sequence":sequence, "tiles":tiles
    });
    #[cfg(target_os = "macos")]
    let meta = if matches!(frame.image, Image::Apple(_)) {
        let mut meta = meta;
        meta["sck"] = meta["dxgi"].take();
        meta["vt_failed"] = meta["qsv_failed"].take();
        meta["cv_pixel_buffer"] = is_video.into();
        meta
    } else {
        meta
    };
    #[cfg(target_os = "linux")]
    let meta = {
        let mut meta = meta;
        if let Image::X11(_, stats) = &frame.image {
            meta["x11"] = true.into();
            meta["linux"] = serde_json::json!(stats);
            if let (Some(dst),serde_json::Value::Object(fields))=
                (meta["linux"].as_object_mut(),serde_json::json!(motion.feedback)){
                dst.extend(fields);
            }
            meta["linux"]["second_probe"] = frame.second_probe.into();
            meta["linux"]["work_us"] = motion.work_us.into();
            meta["linux"]["priority_drops"] = motion.priority_drops.into();
            meta["linux"]["input_probe"] = frame.applied.is_some_and(|t|frame.start.saturating_duration_since(t)<Duration::from_millis(125)).into();
            meta["linux"]["pipeline_us"] = (end.duration_since(frame.start).as_micros() as u64).into();
            if is_video {
                let pipeline = end.duration_since(frame.start).as_micros() as u64;
                let policy = &mut motion.linux.policy;
                // Ignore encoder initialization and format transitions.
                if !key {
                    policy.sample(pipeline,encode_us,opts.fps,encoder);
                }
                meta["linux"]["tail_period_us"] = policy.period_us(opts.fps).into();
                meta["linux"]["pipeline_p95_us"] = policy.pipeline_us.into();
                meta["linux"]["encoder_p95_us"] = policy.encoder_us.into();
                meta["linux"]["x264_threads"] = motion.linux.active_threads.into();
                meta["linux"]["cpu_pressure_pct"] = policy.pressure.percent.into();
                meta["linux"]["spikes"]=policy.recovery.spikes.into();
                meta["linux"]["fast_recoveries"]=policy.recovery.fast.into();
                meta["linux"]["recoveries"]=policy.recovery.recovered.into();
                meta["linux"]["jitter_us"] = policy.pressure.jitter_us.into();
                meta["linux"]["sched_burst"] = policy.pressure.burst.into();
                meta["linux"]["steal_pct"]=policy.pressure.steal_pct.into();
                meta["linux"]["pressure_source"]=serde_json::json!(policy.pressure_kind(opts.fps));
                meta["linux"]["cpu_busy"] = policy.pressure.high.into();
                meta["linux"]["trial_verified"] = policy.verified.into();
                meta["linux"]["backend_switches"] = policy.switches.into();
            }
            meta["linux"]["va_failed"] = motion.linux.va_failed.into();
            meta["linux"]["avc_failed"] = motion.linux.failed.into();
            meta["timing_us"]["capture_wait"] = capture_wait.into();
            meta["linux"]["partial_scale"] = resized.is_some_and(|r|r.3).into();
            meta["linux"]["resized"] = resized.is_some().into();
            if let Some((write,output))=linux_timing {
                meta["linux"]["i420"] = motion.linux.planar.into();
                meta["linux"]["convert_us"] = motion.linux.convert_us.into();
                meta["timing_us"]["write"] = write.into();
                meta["timing_us"]["output"] = output.into();
            }
        }
        meta
    };
    let meta_json = meta.to_string();
    let record = Frame::ScreenFrame {
        width,
        height,
        real_width,
        real_height,
        meta_json,
        jpeg,
    };
    #[cfg(windows)]
    if is_video {
        let Image::Dxgi(img) = &frame.image else {
            unreachable!()
        };
        motion.pending.push_back(Pending {
            record,
            pixels: img.pixels.clone(),
            recovery,
            quality,
            start: encode,
            depth: motion.pending.len() + 1,
        });
        return Ok(None);
    }
    Ok(Some(record))
}

// Hold owned CPU pixels only for recovery. A DIB slot must never enter this FIFO.
#[cfg(windows)]
struct Pending {
    record: Frame,
    pixels: Arc<Vec<u8>>,
    recovery: Option<backend::dxgi::Image>,
    quality: u8,
    start: Instant,
    depth: usize,
}

#[cfg(windows)]
impl Motion {
    fn drain(
        &mut self,
        force: bool,
        emit: &mut impl FnMut(Frame) -> std::io::Result<()>,
        last: &mut Instant,
    ) -> std::io::Result<()> {
        while let Some(head) = self.pending.front() {
            let block = force
                || self.pending.len() >= 2
                || head.start.elapsed() >= Duration::from_millis(350);
            let gpu = self.qsv.as_ref().is_some_and(|e| e.gpu());
            let result = self.qsv.as_mut().and_then(|e| e.receive(block));
            if matches!(result, Some(None)) {
                break;
            }
            let mut item = self.pending.pop_front().unwrap();
            let Frame::ScreenFrame {
                width,
                height,
                meta_json,
                jpeg,
                ..
            } = &mut item.record
            else {
                unreachable!()
            };
            let mut meta: serde_json::Value = serde_json::from_str(meta_json)?;
            meta["pipeline_depth"] = item.depth.into();
            meta["submit_us"] = meta["timing_us"]["encode"].take();
            if let Some(Some(bytes)) = result {
                meta["key"] = super::avc::key(&bytes).into();
                meta["gpu_input"] = gpu.into();
                *jpeg = bytes;
            } else {
                // A failed transform invalidates every outstanding reference.
                // Deliver complete JPEGs in sequence before restarting on CPU NV12.
                if self.qsv.take().is_some() {
                    if gpu {
                        self.gpu_failed = true;
                    } else {
                        self.video_failed = true;
                    }
                }
                if let Some(img) = &item.recovery {
                    item.pixels = img
                        .recover()
                        .ok_or_else(|| std::io::Error::other("GPU recovery failed"))?;
                }
                let (bytes, name) = super::jpeg::encode(
                    &item.pixels,
                    *width,
                    *height,
                    item.quality,
                    SamplingFactor::F_2_2,
                    ColorType::Bgra,
                )
                .map_err(std::io::Error::other)?;
                *jpeg = bytes;
                meta["codec"] = "jpeg".into();
                meta["encoder"] = name.into();
                meta["bitrate"] = serde_json::Value::Null;
                meta["quality"] = item.quality.into();
                meta["qsv_failed"] = self.video_failed.into();
            }
            meta["gpu_failed"] = self.gpu_failed.into();
            let now = Instant::now();
            self.previous_encode = Some((item.start, now));
            meta["timing_us"]["encode"] =
                (now.duration_since(item.start).as_micros() as u64).into();
            *meta_json = meta.to_string();
            emit(item.record)?;
            *last = Instant::now();
        }
        Ok(())
    }
}

pub fn run_helper(
    opts: StreamOptions,
    emit: impl FnMut(Frame) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let pace = Arc::new(Pace::default());
    #[cfg(windows)]
    pace.listen()?;
    run(pace, opts, emit)
}

pub(crate) fn run(
    pace: Arc<Pace>,
    opts: StreamOptions,
    mut emit: impl FnMut(Frame) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let stub_mode = use_stub();
    std::thread::scope(|scope| {
        let (tx, rx) = capture_channel();
        std::thread::Builder::new()
            .name("screen-capture".into())
            .spawn_scoped(scope, || produce(&pace, &opts, stub_mode, tx))?;
        #[cfg(target_os="linux")]
        let _encode_cpu = (!stub_mode).then(|| super::linux_schedule::enter(super::linux_schedule::Role::Encode));
        let mut motion = Motion::default();
        let mut last = Instant::now();
        // rx drops on every return path, unblocking a waiting capture thread.
        loop {
            #[cfg(windows)]
            let next = loop {
                motion.drain(false, &mut emit, &mut last)?;
                pace.fast.store(
                    motion
                        .qsv
                        .as_ref()
                        .is_some_and(|e| e.gpu() && e.has_output()),
                    std::sync::atomic::Ordering::Relaxed,
                );
                if motion.pending.is_empty() {
                    break rx.recv().ok();
                }
                match rx.recv_timeout(Duration::from_millis(1)) {
                    Ok(item) => {
                        // Only submit a second frame if the transform advertised capacity.
                        motion.drain(false, &mut emit, &mut last)?;
                        if !motion.qsv.as_ref().is_some_and(|e| e.credit()) {
                            motion.drain(true, &mut emit, &mut last)?;
                        }
                        break Some(item);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(_) => {
                        motion.drain(true, &mut emit, &mut last)?;
                        break None;
                    }
                }
            };
            #[cfg(not(windows))]
            let next = rx.recv().ok();
            let Some(next) = next else {
                break;
            };
            // A pre-input raw capture can yield to one newer sample. Never
            // discard an encoded reference or wait indefinitely for new damage.
            #[cfg(target_os="linux")]
            let next = if next.as_ref().is_ok_and(|f| {
                matches!(f.image,Image::X11(..)) && motion.restore &&
                f.generation != pace.generation() &&
                std::env::var_os("SUBTTY_DISABLE_INPUT_PRIORITY").is_none()
            }) {
                let wait=if super::pace::feedback_enabled(){9}else{13};
                match rx.recv_timeout(Duration::from_millis(wait)) {
                    Ok(newer) => {
                        motion.priority_drops=motion.priority_drops.saturating_add(1);
                        newer
                    }
                    Err(_) => next,
                }
            } else {next};
            #[cfg(target_os="linux")]
            { (motion.work_us,motion.feedback)=pace.encoding(); }
            #[cfg(target_os="linux")]
            let confirmed=next.as_ref().ok().and_then(|f|match &f.image {
                Image::X11(_,stats) if matches!(stats.association,"near"|"stable")=>Some(f.generation),
                _=>None
            });
            let encoded = next.and_then(|frame| encode(&frame, &opts, &mut motion));
            #[cfg(target_os="linux")]
            pace.encoded(motion.restore && matches!(encoded,Ok(Some(_))), motion.linux.policy.period_us(opts.fps),motion.linux.policy.pressure_kind(opts.fps),
                confirmed.filter(|g|*g==motion.generation && matches!(encoded,Ok(Some(_)))),
                motion.linux.policy.recovery.reset.then(|| Duration::from_micros(1_000_000/u64::from(opts.fps.clamp(1,30)))));
            pace.observe(!motion.restore, motion.generation);
            #[cfg(windows)]
            if !matches!(encoded, Ok(None)) {
                motion.drain(true, &mut emit, &mut last)?;
                motion.qsv = None;
            }
            match encoded {
                Ok(Some(frame)) => {
                    emit(frame)?;
                    last = Instant::now();
                }
                Ok(None) if last.elapsed() >= Duration::from_millis(500) => {
                    let idle = ScreenResponse::unchanged(motion.previous.unwrap().0);
                    emit(Frame::ScreenResp(serde_json::to_string(&idle)?))?;
                    last = Instant::now();
                }
                Ok(None) => {}
                Err(e) => {
                    emit(Frame::ScreenResp(serde_json::to_string(
                        &ScreenResponse::err(e),
                    )?))?;
                    return Ok(());
                }
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_waits_for_visible_change_including_unsampled_tile_pixels() {
        let opts: StreamOptions = serde_json::from_str(
            r#"{"scale":1.0,"quality":90,"fps":20,"adaptive":true,"tiles":true}"#,
        )
        .unwrap();
        let mut motion = Motion::default();
        let mut frame = grab(&mut Source::default(), 0, 1., true).unwrap();
        let mut raw = stub::capture_raw().unwrap();
        raw.height = 240;
        raw.rgb.resize(320 * 240 * 3, 0);
        frame.image = Image::Rgb(
            RawCapture {
                rgb: raw.rgb.clone(),
                height: 240,
                ..stub::capture_raw().unwrap()
            },
            320,
            240,
            0,
        );
        assert!(encode(&frame, &opts, &mut motion).unwrap().is_some());
        frame.applied = Some(frame.start);
        frame.generation = 42;
        assert!(encode(&frame, &opts, &mut motion).unwrap().is_none());
        assert_eq!(motion.generation, 0);
        raw.rgb[1] ^= 255;
        frame.image = Image::Rgb(raw, 320, 240, 0);
        let Frame::ScreenFrame { meta_json, .. } =
            encode(&frame, &opts, &mut motion).unwrap().unwrap()
        else {
            panic!()
        };
        let meta: serde_json::Value = serde_json::from_str(&meta_json).unwrap();
        assert_eq!(meta["input_generation"], 42);
        assert_eq!(meta["priority"], true);
        assert_eq!(meta["tiles"]["ids"], serde_json::json!([0]));
    }

    #[test]
    fn tile_chain_catches_unsampled_pixels_and_restarts_after_motion() {
        let mut opts: StreamOptions =
            serde_json::from_str(r#"{"scale":1.0,"quality":90,"fps":20,"adaptive":true}"#).unwrap();
        assert!(!opts.tiles);
        opts.tiles = true;
        let mut motion = Motion::default();
        let mut frame = grab(&mut Source::default(), 0, 1., true).unwrap();
        let mut raw = stub::capture_raw().unwrap();
        raw.height = 240;
        raw.rgb.resize(320 * 240 * 3, 0);
        let mut next = |raw: &RawCapture, delay| {
            frame.image = Image::Rgb(
                RawCapture {
                    rgb: raw.rgb.clone(),
                    ..stub::capture_raw().unwrap()
                },
                320,
                240,
                0,
            );
            frame.end += Duration::from_millis(delay);
            encode(&frame, &opts, &mut motion).unwrap().map(|f| {
                let Frame::ScreenFrame { meta_json, .. } = f else {
                    panic!()
                };
                serde_json::from_str::<serde_json::Value>(&meta_json).unwrap()
            })
        };
        let key = next(&raw, 0).unwrap();
        assert!(key["tiles"].is_null());
        let before = fast_frame_hash(&raw.rgb);
        raw.rgb[1] ^= 255;
        assert_eq!(before, fast_frame_hash(&raw.rgb));
        let patch = next(&raw, 50).unwrap();
        assert_eq!(patch["tiles"]["base"], key["sequence"]);
        assert_eq!(patch["tiles"]["ids"], serde_json::json!([0]));
        assert!(next(&raw, 50).is_none());
        raw.rgb.fill(255);
        let moving = next(&raw, 50).unwrap();
        assert!(moving["sequence"].is_null());
        assert_eq!(moving["quality"], 65);
        let restore = next(&raw, 300).unwrap();
        assert!(restore["tiles"].is_null());
        assert_eq!(restore["quality"], 90);
        assert_eq!(restore["sequence"], 3);
    }

    #[test]
    fn motion_restores_once_after_last_change() {
        let mut raw = stub::capture_raw().unwrap();
        let mut m = Motion::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        assert_eq!(m.update(&View::from(&raw), 1, start, true), Some(false));
        raw.rgb[0] ^= 255;
        assert_eq!(m.update(&View::from(&raw), 2, at(10), true), Some(false));
        raw.rgb.fill(255);
        assert_eq!(m.update(&View::from(&raw), 3, at(20), true), Some(true));
        raw.rgb[0] = 0;
        assert_eq!(m.update(&View::from(&raw), 4, at(150), true), Some(true));
        assert_eq!(m.update(&View::from(&raw), 4, at(449), true), None);
        assert_eq!(m.update(&View::from(&raw), 4, at(450), true), Some(false));
        assert_eq!(m.update(&View::from(&raw), 4, at(800), true), None);
        raw.rgb.fill(0);
        assert_eq!(m.update(&View::from(&raw), 5, at(900), false), Some(false));
    }

    #[test]
    fn jpeg_sampling_matches_motion_state() {
        let opts = StreamOptions {
            scale: 1.,
            quality: 90,
            fps: 15,
            adaptive: true,
            tiles: false,
            dxgi: false,
            h264: false,
        };
        let mut m = Motion::default();
        for expected in [0x11, 0x22, 0x11] {
            if expected == 0x22 {
                m.samples.fill(0);
                m.previous = Some((0, 320, 180));
            }
            let Some(Frame::ScreenFrame {
                jpeg, meta_json, ..
            }) = encode(
                &grab(&mut Source::default(), 0, opts.scale, true).unwrap(),
                &opts,
                &mut m,
            )
            .unwrap()
            else {
                panic!()
            };
            let sof = jpeg.windows(2).position(|p| p == [0xff, 0xc0]).unwrap();
            assert_eq!(jpeg[sof + 11], expected);
            let meta: serde_json::Value = serde_json::from_str(&meta_json).unwrap();
            assert_eq!(meta["quality"], if expected == 0x22 { 65 } else { 90 });
            m.last_change = Some(Instant::now() - Duration::from_secs(1));
        }
    }

    #[test]
    fn bgra_direct_encoding_preserves_channels_and_sampling() {
        let rgb = stub::capture_raw().unwrap();
        let mut bgra = Vec::new();
        for &[r, g, b] in rgb.rgb.as_chunks::<3>().0 {
            bgra.extend_from_slice(&[b, g, r, 0]);
        }
        for (quality, sampling) in [(65, SamplingFactor::F_2_2), (90, SamplingFactor::F_1_1)] {
            let encode = |pixels: &[u8], color| {
                super::super::encode_sampled(
                    pixels, rgb.width, rgb.height, quality, sampling, color,
                )
                .unwrap()
            };
            assert_eq!(
                encode(&bgra, ColorType::Bgra),
                encode(&rgb.rgb, ColorType::Rgb)
            );
        }
    }

    #[test]
    fn bgra_detection_ignores_padding_and_tracks_all_channels() {
        let raw = stub::capture_raw().unwrap();
        let pixels = vec![0u8; raw.width as usize * raw.height as usize * 4];
        let mut motion = Motion::default();
        let mut update = |pixels: &[u8]| {
            let view = View {
                pixels,
                dib_frame: Some(1),
                ..View::from(&raw)
            };
            motion.update(&view, view.hash(), Instant::now(), true)
        };
        assert_eq!(update(&pixels), Some(false));
        for channel in [3, 0, 1, 2] {
            let mut next = pixels.clone();
            for px in next.as_chunks_mut::<4>().0 {
                px[channel] = 255;
            }
            assert_eq!(update(&next), if channel == 3 { None } else { Some(true) });
        }
    }

    #[test]
    fn alternating_capture_stops_on_receiver_drop() {
        let opts = StreamOptions {
            scale: 1.,
            quality: 90,
            fps: 30,
            adaptive: true,
            tiles: false,
            dxgi: false,
            h264: false,
        };
        std::thread::scope(|scope| {
            let (tx, rx) = capture_channel();
            let worker = scope.spawn(|| produce(&Pace::default(), &opts, true, tx));
            for slot in [0, 1, 0, 1] {
                let frame = rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
                assert_eq!(frame.slot, slot);
                assert_eq!(frame.image.view().width, 320);
            }
            drop(rx);
            worker.join().unwrap();
        });
    }

    #[test]
    fn overlap_is_intersection_with_previous_encode() {
        let opts = StreamOptions {
            scale: 1.,
            quality: 90,
            fps: 20,
            adaptive: true,
            tiles: false,
            dxgi: false,
            h264: false,
        };
        let mut frame = grab(&mut Source::default(), 1, 1., true).unwrap();
        let t = frame.start;
        frame.end = t + Duration::from_millis(40);
        for (start, end, expected) in [(5, 15, 10_000), (25, 60, 15_000), (41, 45, 0)] {
            let mut motion = Motion {
                previous_encode: Some((
                    t + Duration::from_millis(start),
                    t + Duration::from_millis(end),
                )),
                ..Motion::default()
            };
            let Some(Frame::ScreenFrame { meta_json, .. }) =
                encode(&frame, &opts, &mut motion).unwrap()
            else {
                panic!()
            };
            let meta: serde_json::Value = serde_json::from_str(&meta_json).unwrap();
            assert_eq!(meta["buffer_slot"], 1);
            assert_eq!(meta["timing_us"]["overlap"], expected);
        }
    }
}

#[cfg(all(windows, test))]
#[test]
fn lost_transform_recovers_two_owned_frames_in_order() {
    let mut motion = Motion::default();
    for depth in 1..=2 {
        motion.pending.push_back(Pending {
            record: Frame::ScreenFrame {
                width: 128,
                height: 96,
                real_width: 128,
                real_height: 96,
                meta_json: serde_json::json!({"sequence":depth,"timing_us":{"encode":1}})
                    .to_string(),
                jpeg: Vec::new(),
            },
            recovery: None,
            pixels: Arc::new(vec![depth as u8 * 80; 128 * 96 * 4]),
            quality: 65,
            start: Instant::now(),
            depth,
        });
    }
    let mut order = vec![];
    motion
        .drain(
            true,
            &mut |record| {
                let Frame::ScreenFrame {
                    meta_json, jpeg, ..
                } = record
                else {
                    panic!()
                };
                let meta: serde_json::Value = serde_json::from_str(&meta_json)?;
                assert_eq!(meta["codec"], "jpeg");
                assert!(jpeg.starts_with(&[255, 216]));
                order.push(meta["sequence"].as_u64().unwrap());
                Ok(())
            },
            &mut Instant::now(),
        )
        .unwrap();
    assert_eq!(order, [1, 2]);
    assert!(motion.pending.is_empty());
}
