//! One capture owner per stream. A retained surface travels with its read-only mirror.
use super::*;
use crate::screen::streaming::{Damage, View};
use std::sync::Arc;
extern "C" {
    fn st_open(display: u32, w: i32, h: i32) -> CFTypeRef;
    fn st_stop(handle: CFTypeRef);
    fn st_take(
        handle: CFTypeRef,
        serial: *mut u64,
        count: *mut u64,
        rect: *mut CGRect,
    ) -> CFTypeRef;
    fn st_copy(buffer: CFTypeRef, dst: *mut u8, w: usize, h: usize, rect: CGRect) -> bool;
    fn st_encoder(w: i32, h: i32, fps: i32, bitrate: i32) -> CFTypeRef;
    fn st_encoder_close(session: CFTypeRef);
    fn st_encode(session: CFTypeRef, buffer: CFTypeRef, pts: i64, fps: i32) -> CFDataRef;
}

pub(crate) struct Capture {
    handle: CFTypeRef,
    display: u32,
    real: (usize, usize),
    size: (usize, usize),
    serial: u64,
    mirror: Arc<Vec<u8>>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        unsafe { st_stop(self.handle) }
    }
}

struct Buffer(CfGuard);
// SAFETY: st_take retains an immutable CVPixelBuffer until the consumer drops it.
// No mutable pixel access or borrowed callback data crosses the channel.
unsafe impl Send for Buffer {}

pub(crate) struct Image {
    buffer: Buffer,
    pixels: Arc<Vec<u8>>,
    real: (usize, usize),
    size: (usize, usize),
    damage: Damage,
}

impl Image {
    pub fn view(&self) -> View<'_> {
        View {
            pixels: &self.pixels,
            width: self.size.0 as u16,
            height: self.size.1 as u16,
            real_width: self.real.0 as u16,
            real_height: self.real.1 as u16,
            origin_x: 0,
            origin_y: 0,
            window: None,
            scale_us: 0,
            damage: Some(self.damage),
            dib_frame: None,
        }
    }
}

fn clipped(rect: CGRect, w: usize, h: usize) -> Option<CGRect> {
    let (x, y) = (rect.origin.x, rect.origin.y);
    let (a, b) = (rect.size.width, rect.size.height);
    if x >= 0. && y >= 0. && a > 0. && b > 0. && x + a <= w as f64 && y + b <= h as f64 {
        Some(rect)
    } else {
        None
    }
}

impl Capture {
    pub fn new(scale: f32) -> Option<Self> {
        access::capture().ok()?;
        let display = unsafe { CGMainDisplayID() };
        let real = access::pixels(display)?;
        if real.0.max(real.1) > u16::MAX as usize {
            return None;
        }
        let scaled = |n: usize| (n as f32 * scale.clamp(0.2, 1.)).round() as usize;
        let (w, h) = (scaled(real.0), scaled(real.1));
        if w < 2 || h < 2 || w * h > 32 * 1024 * 1024 {
            return None;
        }
        let handle = unsafe { st_open(display, w as i32, h as i32) };
        if handle.is_null() {
            return None;
        }
        Some(Self {
            handle,
            display,
            real,
            size: (w, h),
            serial: 0,
            mirror: Arc::default(),
        })
    }
    pub fn grab(&mut self) -> Option<Image> {
        if unsafe { CGMainDisplayID() } != self.display
            || access::pixels(self.display)? != self.real
        {
            return None;
        }
        let (w, h) = self.size;
        let full = CGRect {
            origin: CGPoint { x: 0., y: 0. },
            size: CGSize {
                width: w as f64,
                height: h as f64,
            },
        };
        let mut rect = full;
        let (mut serial, mut dirty) = (0, 0);
        let buffer = CfGuard(unsafe { st_take(self.handle, &mut serial, &mut dirty, &mut rect) });
        if buffer.0.is_null() {
            return None;
        }
        let reused = serial == self.serial;
        let mut partial = false;
        if !reused {
            let region = clipped(rect, w, h)
                .filter(|_| self.serial != 0 && dirty > 0)
                .unwrap_or(full);
            partial = region.size.width < w as f64 || region.size.height < h as f64;
            if !partial && Arc::strong_count(&self.mirror) > 1 {
                self.mirror = Arc::default();
            }
            let pixels = Arc::make_mut(&mut self.mirror);
            pixels.resize(w * h * 4, 0);
            if !unsafe { st_copy(buffer.0, pixels.as_mut_ptr(), w, h, region) } {
                return None;
            }
            self.serial = serial;
        }
        Some(Image {
            buffer: Buffer(buffer),
            pixels: self.mirror.clone(),
            real: self.real,
            size: self.size,
            damage: Damage {
                serial,
                dirty: dirty as usize,
                partial,
                reused,
                ..Damage::default()
            },
        })
    }
}

pub(crate) struct Encoder {
    session: CFTypeRef,
    fps: i32,
    pts: i64,
    bitrate: u32,
}
impl Drop for Encoder {
    fn drop(&mut self) {
        unsafe { st_encoder_close(self.session) }
    }
}
impl Encoder {
    pub fn new(w: u16, h: u16, fps: u8) -> Option<Self> {
        if !w.is_multiple_of(2) || !h.is_multiple_of(2) {
            return None;
        }
        let fps = i32::from(fps.clamp(1, 30));
        let bitrate = (w as u64 * h as u64 * fps as u64 / 9).clamp(800_000, 6_000_000) as u32;
        let session = unsafe { st_encoder(w.into(), h.into(), fps, bitrate as i32) };
        if session.is_null() {
            return None;
        }
        Some(Self {
            session,
            fps,
            bitrate,
            pts: 0,
        })
    }
    pub fn encode(&mut self, image: &Image) -> Option<(Vec<u8>, u32, bool)> {
        let data =
            CfGuard(unsafe { st_encode(self.session, image.buffer.0 .0, self.pts, self.fps) });
        if data.0.is_null() {
            return None;
        }
        let len = unsafe { CFDataGetLength(data.0) };
        if !(1..=8 * 1024 * 1024).contains(&len) {
            return None;
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(CFDataGetBytePtr(data.0), len as usize) }.to_vec();
        let key = crate::screen::avc::key(&bytes);
        if self.pts == 0 && !key {
            return None;
        }
        self.pts += 1;
        Some((bytes, self.bitrate, key))
    }
}

#[test]
fn reject_untrusted_damage_outside_buffer() {
    let mut rect = CGRect {
        origin: CGPoint { x: 10., y: 20. },
        size: CGSize {
            width: 118.,
            height: 108.,
        },
    };
    assert!(clipped(rect, 128, 128).is_some());
    rect.origin.x += 1.;
    assert!(clipped(rect, 128, 128).is_none());
    rect.origin.x = f64::NAN;
    assert!(clipped(rect, 128, 128).is_none());
}
