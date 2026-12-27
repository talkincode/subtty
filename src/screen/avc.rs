//! H.264 access units use Annex B start codes. No container or audio.
pub(crate) fn units(data: &[u8]) -> impl Iterator<Item = u8> + '_ {
    data.windows(4)
        .filter(|p| p[..3] == [0, 0, 1])
        .map(|p| p[3] & 31)
}
pub(crate) fn key(data: &[u8]) -> bool {
    [7, 8, 5].iter().all(|id| units(data).any(|v| v == *id))
}

// Limited-range BT.601 NV12, averaging chroma over each 2x2 group.
#[cfg(any(windows, test))]
pub(crate) fn nv12(bgra: &[u8], w: usize, h: usize, dst: &mut [u8]) {
    let (y, uv) = dst.split_at_mut(w * h);
    for (j, rows) in bgra.chunks_exact(w * 8).enumerate() {
        let (a, b) = rows.split_at(w * 4);
        for (i, (first, second)) in a
            .as_chunks::<8>()
            .0
            .iter()
            .zip(b.as_chunks::<8>().0)
            .enumerate()
        {
            let mut sums = [0i32; 3];
            let pos = j * 2 * w + i * 2;
            for (idx, p) in [
                (pos, &first[..]),
                (pos + 1, &first[4..]),
                (pos + w, &second[..]),
                (pos + w + 1, &second[4..]),
            ] {
                let (r, g, b) = (p[2] as i32, p[1] as i32, p[0] as i32);
                sums[0] += r;
                sums[1] += g;
                sums[2] += b;
                y[idx] = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
            }
            let [r, g, b] = sums;
            uv[j * w + 2 * i] = (((-38 * r - 74 * g + 112 * b + 512) >> 10) + 128) as u8;
            uv[j * w + 2 * i + 1] = (((112 * r - 94 * g - 18 * b + 512) >> 10) + 128) as u8;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn color_planes_and_annex_b() {
        let mut v = [0; 6];
        nv12(&[0, 0, 255, 0].repeat(4), 2, 2, &mut v);
        assert_eq!(v, [82, 82, 82, 82, 90, 240]);
        nv12(&[0, 0, 0, 0, 255, 255, 255, 0].repeat(2), 2, 2, &mut v);
        assert_eq!(v, [16, 235, 16, 235, 128, 128]);
        assert!(key(&[0, 0, 0, 1, 103, 0, 0, 1, 104, 0, 0, 1, 101]));
        assert!(!key(&[0, 0, 1, 101]));
    }
}
