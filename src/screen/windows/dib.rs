//! Per-stream, thread-affine GDI objects. Only completed, flushed frames are borrowed.
use super::{active_window, virtual_screen_bounds};
use crate::screen::streaming::View;
use std::ptr::null_mut;
use std::sync::Arc;
use std::time::Instant;
use windows_sys::Win32::Graphics::Gdi::*;

struct Screen(HDC);

impl Drop for Screen {
    fn drop(&mut self) {
        unsafe {
            ReleaseDC(null_mut(), self.0);
        }
    }
}

// Only the bitmap allocation is shared. DCs and all drawing operations stay
// on the capture thread. The selected bitmap outlives its DC via Surface.
struct Bitmap {
    handle: HBITMAP,
    bits: *const u8,
    len: usize,
}

// SAFETY: a published bitmap is immutable. GdiFlush finishes writes before
// publication and blit requires exclusive Arc ownership before writing again.
// The final owner can delete an unselected HBITMAP from either thread.
unsafe impl Send for Bitmap {}
unsafe impl Sync for Bitmap {}

impl Drop for Bitmap {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                DeleteObject(self.handle);
            }
        }
    }
}

struct Surface {
    dc: HDC,
    bitmap: Arc<Bitmap>,
    previous: HGDIOBJ,
    w: i32,
    h: i32,
}

impl Surface {
    fn new(screen: &Screen, w: i32, h: i32) -> Option<Self> {
        let len = (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
        if len > isize::MAX as usize || len > u32::MAX as usize {
            return None;
        }
        unsafe {
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = w;
            info.bmiHeader.biHeight = -h;
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let dc = CreateCompatibleDC(screen.0);
            if dc.is_null() {
                return None;
            }
            let mut bits = null_mut();
            let bitmap =
                CreateDIBSection(screen.0, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            let mut surface = Self {
                dc,
                bitmap: Arc::new(Bitmap {
                    handle: bitmap,
                    bits: bits.cast(),
                    len,
                }),
                previous: null_mut(),
                w,
                h,
            };
            if bitmap.is_null() || bits.is_null() {
                return None;
            }
            surface.previous = SelectObject(dc, bitmap);
            if surface.previous.is_null() {
                return None;
            }
            Some(surface)
        }
    }
}

impl Drop for Surface {
    fn drop(&mut self) {
        unsafe {
            if !self.previous.is_null() {
                SelectObject(self.dc, self.previous);
            }
            DeleteDC(self.dc);
        }
    }
}

type Bounds = (i32, i32, i32, i32);

struct Resources {
    full: Surface,
    small: Option<Surface>,
    screen: Screen,
    bounds: Bounds,
    scale: f32,
}

impl Resources {
    fn new(bounds: Bounds, scale: f32) -> Option<Self> {
        let (_, _, w, h) = bounds;
        if w <= 0 || h <= 0 || w > u16::MAX as i32 || h > u16::MAX as i32 {
            return None;
        }
        let dc = unsafe { GetDC(null_mut()) };
        if dc.is_null() {
            return None;
        }
        let screen = Screen(dc);
        let full = Surface::new(&screen, w, h)?;
        let small = if scale < 0.99 && w > 16 && h > 16 {
            let dim = |n| ((n as f32 * scale.clamp(0.2, 1.0)).round() as i32).max(16);
            let dest = Surface::new(&screen, dim(w), dim(h))?;
            unsafe {
                if SetStretchBltMode(dest.dc, HALFTONE) == 0
                    || SetBrushOrgEx(dest.dc, 0, 0, null_mut()) == 0
                {
                    return None;
                }
            }
            Some(dest)
        } else {
            None
        };
        Some(Self {
            full,
            small,
            screen,
            bounds,
            scale,
        })
    }

    fn blit(&mut self) -> Option<u64> {
        // Enforce the no-overwrite rule even if the caller retains an old frame.
        Arc::get_mut(&mut self.full.bitmap)?;
        if let Some(dest) = self.small.as_mut() {
            Arc::get_mut(&mut dest.bitmap)?;
        }
        let (x, y, w, h) = self.bounds;
        unsafe {
            if BitBlt(
                self.full.dc,
                0,
                0,
                w,
                h,
                self.screen.0,
                x,
                y,
                SRCCOPY | CAPTUREBLT,
            ) == 0
                || GdiFlush() == 0
            {
                return None;
            }
            if let Some(dest) = &self.small {
                let start = Instant::now();
                if StretchBlt(
                    dest.dc,
                    0,
                    0,
                    dest.w,
                    dest.h,
                    self.full.dc,
                    0,
                    0,
                    w,
                    h,
                    SRCCOPY,
                ) == 0
                    || GdiFlush() == 0
                {
                    return None;
                }
                return Some(start.elapsed().as_micros() as u64);
            }
        }
        Some(0)
    }
}

#[derive(Default)]
pub(crate) struct Capture {
    resources: Option<Resources>,
    serial: u64,
}

pub(crate) struct Image {
    bitmap: Arc<Bitmap>,
    bounds: Bounds,
    width: u16,
    height: u16,
    window: String,
    scale_us: u64,
    serial: u64,
}

impl Image {
    pub(crate) fn view(&self) -> View<'_> {
        // SAFETY: the top-down 32-bit DIB has no row padding. This Arc keeps
        // the allocation live and prevents any new GDI write during the read.
        let pixels = unsafe { std::slice::from_raw_parts(self.bitmap.bits, self.bitmap.len) };
        View {
            pixels,
            width: self.width,
            height: self.height,
            real_width: self.bounds.2 as u16,
            real_height: self.bounds.3 as u16,
            origin_x: self.bounds.0,
            origin_y: self.bounds.1,
            window: Some(self.window.clone()),
            scale_us: self.scale_us,
            dib_frame: Some(self.serial),
            damage: None,
        }
    }
}

impl Capture {
    pub(crate) fn grab(&mut self, scale: f32) -> Option<Image> {
        let bounds = virtual_screen_bounds();
        if self
            .resources
            .as_ref()
            .is_none_or(|r| r.bounds != bounds || r.scale != scale)
        {
            self.resources = Resources::new(bounds, scale);
            self.serial = 0;
        }
        let Some(scale_us) = self.resources.as_mut()?.blit() else {
            self.resources = None;
            return None;
        };
        self.serial += 1;
        let r = self.resources.as_ref()?;
        let surface = r.small.as_ref().unwrap_or(&r.full);
        Some(Image {
            bitmap: Arc::clone(&surface.bitmap),
            bounds,
            width: surface.w as u16,
            height: surface.h as u16,
            window: active_window(),
            scale_us,
            serial: self.serial,
        })
    }
}
