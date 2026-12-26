//! Damage in source pixels. Move destinations are read from the final texture.
pub(crate) type Region = [usize; 4];

pub(crate) struct Layout {
    pub src: [usize; 2],
    pub dst: [usize; 2],
    x: Vec<(usize, usize, u32)>,
    y: Vec<(usize, usize, u32)>,
}

impl Layout {
    pub fn new(src: [usize; 2], scale: f32) -> Self {
        let dst = src.map(|v| {
            if scale >= 0.99 {
                v
            } else {
                ((v as f32 * scale.clamp(0.2, 1.)).round() as usize).max(1)
            }
        });
        let axis = |n: usize, d: usize| {
            (0..d)
                .map(|i| {
                    let pos = (((2 * i + 1) * n * 128 / d).saturating_sub(128)).min((n - 1) * 256);
                    (pos / 256, (pos / 256 + 1).min(n - 1), (pos % 256) as u32)
                })
                .collect()
        };
        Self {
            src,
            dst,
            x: axis(src[0], dst[0]),
            y: axis(src[1], dst[1]),
        }
    }

    pub fn copy(&self, input: &[u8], pitch: usize, out: &mut [u8], rects: &[Region]) {
        let [w, h] = self.src;
        let [dw, dh] = self.dst;
        for &[l, t, r, b] in rects {
            if self.src == self.dst {
                for row in t..b {
                    out[(row * w + l) * 4..(row * w + r) * 4]
                        .copy_from_slice(&input[row * pitch + l * 4..row * pitch + r * 4]);
                }
                continue;
            }
            // Expand by one input pixel for the bilinear filter footprint.
            let xs = l.saturating_sub(1) * dw / w..((r + 1) * dw).div_ceil(w).min(dw);
            for j in t.saturating_sub(1) * dh / h..((b + 1) * dh).div_ceil(h).min(dh) {
                let (a, b, fy) = self.y[j];
                let top = &input[a * pitch..a * pitch + w * 4];
                let bot = &input[b * pitch..b * pitch + w * 4];
                for i in xs.clone() {
                    let (x, y, fx) = self.x[i];
                    let dest = (j * dw + i) * 4;
                    for k in 0..3 {
                        let mix = |row: &[u8]| {
                            row[x * 4 + k] as u32 * (256 - fx) + row[y * 4 + k] as u32 * fx
                        };
                        out[dest + k] =
                            ((mix(top) * (256 - fy) + mix(bot) * fy + 32768) >> 16) as u8;
                    }
                    out[dest + 3] = 255;
                }
            }
        }
    }
}

// Expand for the fixed-function video filter before clipping to the scaled canvas.
pub(crate) fn project(rects: &[Region], [w, h]: [usize; 2], [dw, dh]: [usize; 2]) -> Vec<Region> {
    rects
        .iter()
        .map(|&[l, t, r, b]| {
            [
                (l * dw / w).saturating_sub(8),
                (t * dh / h).saturating_sub(8),
                ((r * dw).div_ceil(w) + 8).min(dw),
                ((b * dh).div_ceil(h) + 8).min(dh),
            ]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gpu_damage_clips_edges() {
        assert_eq!(
            project(
                &[[0, 0, 1, 1], [1919, 1079, 1920, 1080]],
                [1920, 1080],
                [1440, 810]
            ),
            [[0, 0, 9, 9], [1431, 801, 1440, 810]]
        );
    }
    #[test]
    fn pitched_partial_updates_match_full_resampling() {
        for scale in [1., 0.75, 0.5, 0.33] {
            let layout = Layout::new([137, 129], scale);
            let [w, h] = layout.dst;
            let mut src = vec![0; 576 * 129];
            let mut a = vec![0; w * h * 4];
            let mut b = a.clone();
            layout.copy(&src, 576, &mut a, &[[0, 0, 137, 129]]);
            for [l, t, r, u] in [[0, 0, 2, 5], [18, 7, 25, 46], [128, 128, 137, 129]] {
                for y in t..u {
                    src[y * 576 + l * 4..y * 576 + r * 4].fill(141);
                }
                layout.copy(&src, 576, &mut a, &[[l, t, r, u]]);
                layout.copy(&src, 576, &mut b, &[[0, 0, 137, 129]]);
                assert_eq!(a, b);
            }
        }
    }
}
