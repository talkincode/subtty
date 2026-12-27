pub(super) use subtty_linux_pixels::{i420, Scaler};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_scaling_matches_full_and_requires_contiguous_capture() {
        let mut scaler = Scaler::default();
        let mut raw = vec![0; 64 * 48 * 3];
        assert!(!scaler.update(&raw, 64, 48, 0.75, 1, None).unwrap().3);
        for (serial, rect) in [
            (2, [3u16, 5, 10, 3]),
            (3, [63, 47, 1, 1]),
            (4, [0, 0, 1, 1]),
            (6, [17, 9, 3, 7]),
        ] {
            let [x, y, w, h] = rect;
            for row in y..y + h {
                for col in x..x + w {
                    raw[(row as usize * 64 + col as usize) * 3] = 255;
                }
            }
            if serial == 6 {
                raw[222] = 211;
            }
            let (out, _, _, partial) = scaler
                .update(&raw, 64, 48, 0.75, serial, Some(rect))
                .unwrap();
            assert_eq!(partial, serial != 6);
            assert_eq!(out, Scaler::default().scale(&raw, 64, 48, 0.75).unwrap().0);
        }
        assert!(
            !scaler
                .update(&raw, 64, 48, 0.75, 7, Some([63, 0, 4, 4]))
                .unwrap()
                .3
        );
        assert!(
            !scaler
                .update(&raw, 48, 64, 0.75, 8, Some([0, 0, 4, 4]))
                .unwrap()
                .3
        );
    }

    #[test]
    fn chroma_order_and_range() {
        let mut dst = Vec::new();
        assert!(i420(&[255, 0, 0].repeat(64), 8, 8, &mut dst));
        assert_eq!(dst.len(), 96);
        for (p, target) in [(0, 81u8), (64, 90), (80, 240)] {
            assert!(dst[p].abs_diff(target) <= 2);
        }
        assert!(!i420(&[0; 27], 3, 3, &mut dst));
        assert!(!i420(&[0; 10], 4, 4, &mut dst));
    }
    #[test]
    fn interpolation_matches_pixel_centers_including_row_ends() {
        let mut scaler = Scaler::default();
        let data: Vec<u8> = (0..32 * 24 * 3).map(|i| (i * 79) as u8).collect();
        assert!(scaler.scale(&data, 32, 24, 0.5).is_none());
        let (out, _, _) = scaler.scale(&data, 32, 24, 0.75).unwrap();
        for y in 0..18 {
            for x in 0..24 {
                let fx = (x as f64 + 0.5) / 0.75 - 0.5;
                let fy = (y as f64 + 0.5) / 0.75 - 0.5;
                for c in 0..3 {
                    let sample = |row: usize| {
                        let i = (row * 32 + fx as usize) * 3 + c;
                        data[i] as f64 * (1. - fx.fract()) + data[i + 3] as f64 * fx.fract()
                    };
                    let expected = sample(fy as usize) * (1. - fy.fract())
                        + sample(fy as usize + 1) * fy.fract();
                    assert!((out[(y * 24 + x) * 3 + c] as f64 - expected).abs() < 4.);
                }
            }
        }
    }

    #[test]
    fn resize_preserves_solid_rgb_and_handles_new_size() {
        let mut s = Scaler::default();
        for (w, h) in [(64, 32), (128, 64)] {
            let (out, x, y) = s
                .scale(&[10, 90, 190].repeat(w * h), w as u16, h as u16, 0.75)
                .unwrap();
            assert_eq!((x as usize, y as usize), (w * 3 / 4, h * 3 / 4));
            assert_eq!(out, [10, 90, 190].repeat(x as usize * y as usize));
        }
    }
}

use std::time::Duration;

// Back off only after consecutive unchanged damage samples. Pace still
// wakes the capture thread on input, including during the longer wait.
#[derive(Default)]
pub(super) struct Idle {
    last: Option<u64>,
    repeats: u8,
}
impl Idle {
    pub fn observe(&mut self, damage: bool, serial: u64, pending: bool) {
        self.repeats = if damage && !pending && self.last == Some(serial) {
            self.repeats.saturating_add(1)
        } else {
            0
        };
        self.last = Some(serial);
    }
    pub fn period(&self, base: Duration) -> Duration {
        if self.repeats >= 2 && std::env::var_os("SUBTTY_DISABLE_IDLE_BACKOFF").is_none() {
            base.max(Duration::from_millis(135))
        } else {
            base
        }
    }
}
#[test]
fn idle_resets_on_input_change_or_loss_of_damage() {
    let base = Duration::from_millis(33);
    for (damage, id, input) in [(true, 2, false), (false, 1, false), (true, 1, true)] {
        let mut idle = Idle::default();
        for _ in 0..6 {
            idle.observe(true, 1, false);
        }
        assert!(idle.period(base) > base);
        idle.observe(damage, id, input);
        assert_eq!(idle.period(base), base);
    }
}

// Match the SIMD scaler's independent 4x4 blocks, including a partially
// changed block straddling two output tiles. Other scalers scan every tile.
pub(super) fn tile_bounds(rect: [u16; 4], scale: f32, partial: bool) -> Option<[usize; 4]> {
    let [x, y, w, h] = rect.map(usize::from);
    if partial {
        Some([
            x / 4 * 3,
            y / 4 * 3,
            (x + w).div_ceil(4) * 3,
            (y + h).div_ceil(4) * 3,
        ])
    } else if scale >= 0.99 {
        Some([x, y, x + w, y + h])
    } else {
        None
    }
}
#[test]
fn partial_bounds_round_outward() {
    assert_eq!(
        tile_bounds([171, 3, 2, 1], 0.75, true),
        Some([126, 0, 132, 3])
    );
    assert_eq!(tile_bounds([171, 3, 2, 1], 0.75, false), None);
    assert_eq!(
        tile_bounds([171, 3, 2, 1], 1.0, false),
        Some([171, 3, 173, 4])
    );
}
