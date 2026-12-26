//! Exact comparisons on the scaled output. Pack sparse changes into one JPEG.
const SIDE: usize = 128;
const MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default)]
pub(super) struct History {
    layout: (usize, usize, usize),
    previous: Vec<u8>,
    pub seq: u64,
}

pub(super) enum Update {
    Full,
    Same,
    Atlas {
        pixels: Vec<u8>,
        width: u16,
        height: u16,
        ids: Vec<usize>,
        cols: usize,
    },
}

impl History {
    pub fn reset(&mut self) {
        self.previous.clear();
    }

    pub fn update(&mut self, src: &[u8], w: usize, h: usize, bpp: usize) -> Update {
        if src.len() > MAX_BYTES {
            self.reset();
            return Update::Full;
        }
        if self.layout != (w, h, bpp) || self.previous.is_empty() {
            self.layout = (w, h, bpp);
            self.previous.clear();
            self.previous.extend_from_slice(src);
            return Update::Full;
        }
        let nx = w.div_ceil(SIDE);
        let count = nx * h.div_ceil(SIDE);
        let rows = |id: usize| {
            let x = id % nx * SIDE;
            let y = id / nx * SIDE;
            let len = (w - x).min(SIDE) * bpp;
            (y..h.min(y + SIDE)).map(move |row| {
                let offset = (row * w + x) * bpp;
                offset..offset + len
            })
        };
        let mut ids = Vec::new();
        for id in 0..count {
            if rows(id).any(|r| self.previous[r.clone()] != src[r]) {
                ids.push(id);
                if ids.len() * 3 > count {
                    self.previous.copy_from_slice(src);
                    return Update::Full;
                }
            }
        }
        if ids.is_empty() {
            return Update::Same;
        }
        let cols = ids.len().min(8);
        let width = cols * SIDE;
        let height = ids.len().div_ceil(cols) * SIDE;
        if height > u16::MAX as usize || width * height * bpp > MAX_BYTES {
            self.previous.copy_from_slice(src);
            return Update::Full;
        }
        let mut pixels = vec![0; width * height * bpp];
        for (i, &id) in ids.iter().enumerate() {
            let start = (i / cols * width + i % cols) * SIDE * bpp;
            for (j, r) in rows(id).enumerate() {
                let pos = start + j * width * bpp;
                pixels[pos..pos + r.len()].copy_from_slice(&src[r.clone()]);
                self.previous[r.clone()].copy_from_slice(&src[r]);
            }
        }
        Update::Atlas {
            pixels,
            width: width as u16,
            height: height as u16,
            ids,
            cols,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sparse_reversion_edges_and_reset() {
        for bpp in [3, 4] {
            let mut history = History::default();
            let mut src = vec![0; 257 * 259 * bpp];
            let mut apply = |s: &[u8]| history.update(s, 257, 259, bpp);
            assert!(matches!(apply(&src), Update::Full));
            assert!(matches!(apply(&src), Update::Same));
            for value in [123, 0] {
                src[1] = value;
                src[257 * 259 * bpp - bpp] = value;
                let Update::Atlas {
                    pixels,
                    ids,
                    width,
                    height,
                    ..
                } = apply(&src)
                else {
                    panic!()
                };
                assert_eq!(ids, [0, 8]);
                assert_eq!((width, height), (256, 128));
                assert_eq!(pixels[1], value);
                assert_eq!(pixels[(2 * 256 + 128) * bpp], value);
                assert!(matches!(apply(&src), Update::Same));
            }
            src.fill(42);
            assert!(matches!(apply(&src), Update::Full));
            history.reset();
            assert!(matches!(history.update(&src, 257, 259, bpp), Update::Full));
            assert!(matches!(history.update(&src, 259, 257, bpp), Update::Full));
        }
    }
}
