//! Linux-only streaming transforms. Reuse scratch space within one viewer.
use wide::{i16x8, u8x16};
use yuv::{
    BufferStoreMut::Borrowed, YuvConversionMode, YuvPlanarImageMut, YuvRange, YuvStandardMatrix,
};

#[derive(Default)]
pub struct Scaler {
    dst: Vec<u8>,
    base: Option<(u16, u16, u64)>,
}

// Pixel-center bilinear interpolation for exactly four source pixels to
// three destination pixels. The fractional positions repeat every group:
// 1/6, 1/2, 5/6. Six fractional bits keep all intermediates within i16.
#[inline(always)]
fn mix(a: i16x8, b: i16x8, w: i16x8) -> i16x8 {
    (a * i16x8::splat(64) + (b - a) * w + i16x8::splat(32)) >> 6
}

#[inline(always)]
fn four(a: u8x16, b: u8x16, weight: i16x8) -> [u8; 16] {
    let lo = mix(i16x8::from_u8x16_low(a), i16x8::from_u8x16_low(b), weight);
    let hi = mix(i16x8::from_u8x16_high(a), i16x8::from_u8x16_high(b), weight);
    let v = u8x16::narrow_i16x8(lo, hi);
    let right = v.swizzle_relaxed(u8x16::new([
        3, 4, 5, 6, 7, 8, 9, 10, 11, 0, 0, 0, 0, 0, 0, 0,
    ]));
    let x = mix(
        lo,
        i16x8::from_u8x16_low(right),
        i16x8::new([11, 11, 11, 32, 32, 32, 53, 53]),
    );
    let y = mix(hi, i16x8::from_u8x16_high(right), i16x8::splat(53));
    u8x16::narrow_i16x8(x, y).to_array()
}

impl Scaler {
    pub fn scale(&mut self, rgb: &[u8], w: u16, h: u16, scale: f32) -> Option<(&[u8], u16, u16)> {
        self.update(rgb, w, h, scale, 0, None)
            .map(|(data, w, h, _)| (data, w, h))
    }

    /// Damage is valid only relative to the immediately preceding capture.
    /// Each 4x4 source block independently maps to a 3x3 destination block.
    #[inline(never)]
    pub fn update(
        &mut self,
        rgb: &[u8],
        w: u16,
        h: u16,
        scale: f32,
        serial: u64,
        damage: Option<[u16; 4]>,
    ) -> Option<(&[u8], u16, u16, bool)> {
        let base = self.base.take();
        if w < 24
            || h < 24
            || w % 4 != 0
            || h % 4 != 0
            || scale != 0.75
            || std::env::var_os("SUBTTY_DISABLE_SIMD_SCALE").is_some()
        {
            return None;
        }
        let (dw, dh) = (w / 4 * 3, h / 4 * 3);
        let stride = w as usize * 3;
        if rgb.len() != stride * h as usize {
            return None;
        }
        self.dst.resize(dw as usize * dh as usize * 3, 0);
        let region = damage.filter(|&[x, y, rw, rh]| {
            base == Some((w, h, serial.wrapping_sub(1)))
                && rw > 0
                && rh > 0
                && x.checked_add(rw).is_some_and(|r| r <= w)
                && y.checked_add(rh).is_some_and(|b| b <= h)
                && std::env::var_os("SUBTTY_DISABLE_DIRTY_SCALE").is_none()
        });
        let [left, top, width, height] = region.unwrap_or([0, 0, w, h]);
        let x0 = usize::from(left / 4);
        let x1 = usize::from((left + width).div_ceil(4));
        let y0 = usize::from(top / 4) * 3;
        let y1 = usize::from((top + height).div_ceil(4)) * 3;
        let pitch = usize::from(dw) * 3;
        for y in y0..y1 {
            let row = &mut self.dst[y * pitch + x0 * 9..y * pitch + x1 * 9];
            let start = (y + y / 3) * stride;
            let (a, b) = rgb[start..start + 2 * stride].split_at(stride);
            let weight = i16x8::splat([11, 32, 53][y % 3]);
            // Adjacent groups overlap by four read-only bytes. Pad the last
            // group locally so the final vector never reads beyond a row.
            let mut x = x0 * 12;
            for dst in row.chunks_exact_mut(9) {
                let load = |line: &[u8]| {
                    let mut bytes = [0u8; 16];
                    if x + 16 <= stride {
                        bytes.copy_from_slice(&line[x..x + 16]);
                    } else {
                        bytes[..12].copy_from_slice(&line[x..x + 12]);
                    }
                    u8x16::new(bytes)
                };
                dst.copy_from_slice(&four(load(a), load(b), weight)[..9]);
                x += 12;
            }
        }
        self.base = Some((w, h, serial));
        Some((&self.dst, dw, dh, region.is_some()))
    }
}

// Contiguous I420 lets the encoder thread issue one write_all without
// repacking rows. Match the previous RGB -> limited-range BT.601 conversion.
#[inline(never)]
pub fn i420(rgb: &[u8], w: u16, h: u16, dst: &mut Vec<u8>) -> bool {
    let n = w as usize * h as usize;
    if n == 0 || w % 2 != 0 || h % 2 != 0 || rgb.len() != n * 3 {
        return false;
    }
    dst.resize(n + n / 2, 0);
    let (y, uv) = dst.split_at_mut(n);
    let (u, v) = uv.split_at_mut(n / 4);
    let width = u32::from(w);
    let mut planes = YuvPlanarImageMut {
        y_plane: Borrowed(y),
        y_stride: width,
        u_plane: Borrowed(u),
        u_stride: width / 2,
        v_plane: Borrowed(v),
        v_stride: width / 2,
        width,
        height: h.into(),
    };
    yuv::rgb_to_yuv420(
        &mut planes,
        rgb,
        width * 3,
        YuvRange::Limited,
        YuvStandardMatrix::Bt601,
        YuvConversionMode::Balanced,
    )
    .is_ok()
}

#[inline(never)]
pub fn bgra_to_rgb(data: &[u8], stride: u32, dst: &mut [u8], w: u32, h: u32) -> bool {
    yuv::bgra_to_rgb(data, stride, dst, w * 3, w, h).is_ok()
}

#[cfg(native_x264)]
mod codec;
#[cfg(native_x264)]
pub use codec::Native;
#[cfg(not(native_x264))]
pub struct Native;
#[cfg(not(native_x264))]
impl Native {
    pub fn open(_: u16, _: u16, _: u8, _: u32, _: u8) -> Option<Self> {
        None
    }
    pub fn frame(&mut self, _: &mut [u8]) -> Option<Vec<u8>> {
        None
    }
}
