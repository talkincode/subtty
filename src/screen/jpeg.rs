//! Parallel JPEG scans use a restart boundary at a complete MCU row.
//! Both bands use the same standard Huffman and quantization tables.
use jpeg_encoder::{ColorType, Encoder, SamplingFactor};

fn avx2() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        false
    }
}

fn headers(bytes: &[u8]) -> Option<(usize, usize)> {
    if !bytes.starts_with(&[255, 216]) || !bytes.ends_with(&[255, 217]) {
        return None;
    }
    let mut pos = 2;
    let mut height = None;
    while bytes.get(pos) == Some(&255) {
        let kind = *bytes.get(pos + 1)?;
        let len = u16::from_be_bytes(bytes.get(pos + 2..pos + 4)?.try_into().ok()?) as usize;
        if len < 2 || pos + 2 + len > bytes.len() - 2 {
            return None;
        }
        if kind == 0xc0 && len >= 8 {
            height = Some(pos + 5);
        }
        pos += 2 + len;
        if kind == 0xda {
            return Some((height?, pos));
        }
    }
    None
}

fn split(pixels: &[u8], w: u16, h: u16, q: u8, sampling: SamplingFactor) -> Option<Vec<u8>> {
    let mcu = match sampling {
        SamplingFactor::F_2_2 => 16,
        SamplingFactor::F_1_1 => 8,
        _ => return None,
    };
    let rows = h.div_ceil(mcu).div_ceil(2);
    let top = rows.checked_mul(mcu)?;
    if top >= h || pixels.len() != w as usize * h as usize * 4 {
        return None;
    }
    let interval = rows.checked_mul(w.div_ceil(mcu))?;
    let (a, b) = pixels.split_at(top as usize * w as usize * 4);
    let band = |data: &[u8], height| {
        let mut bytes = Vec::with_capacity(data.len() / 16);
        let mut encoder = Encoder::new(&mut bytes, q);
        encoder.set_sampling_factor(sampling);
        encoder.set_restart_interval(interval);
        encoder.encode(data, w, height, ColorType::Bgra).ok()?;
        Some(bytes)
    };
    let (mut first, second) = std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name("jpeg-band".into())
            .spawn_scoped(scope, || band(a, top))
            .ok()?;
        let second = band(b, h - top)?;
        Some((worker.join().ok()??, second))
    })?;
    let (offset, scan) = headers(&first)?;
    if headers(&second)? != (offset, scan)
        || first[..offset] != second[..offset]
        || first[offset + 2..scan] != second[offset + 2..scan]
    {
        return None;
    }
    first[offset..offset + 2].copy_from_slice(&h.to_be_bytes());
    let n = first.len();
    first[n - 1] = 0xd0; // Replace EOI with RST0, resetting predictors for band two.
    first.extend_from_slice(&second[scan..]);
    Some(first)
}

pub(super) fn encode(
    pixels: &[u8],
    w: u16,
    h: u16,
    q: u8,
    sampling: SamplingFactor,
    color: ColorType,
) -> Result<(Vec<u8>, &'static str), String> {
    let simd = avx2();
    if simd
        && matches!(color, ColorType::Bgra)
        && w as usize * h as usize >= 512 * 512
        && std::thread::available_parallelism().is_ok_and(|n| n.get() >= 2)
    {
        if let Some(jpeg) = split(pixels, w, h, q, sampling) {
            return Ok((jpeg, "avx2-2band"));
        }
    }
    super::encode_sampled(pixels, w, h, q, sampling, color)
        .map(|v| (v, if simd { "avx2" } else { "portable" }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parallel_output_matches_serial_restart_scan() {
        for (w, h) in [(257u16, 139u16), (256, 128), (323, 211)] {
            let data: Vec<_> = (0..w as usize * h as usize * 4)
                .map(|i| (i * 31 + i / 59) as u8)
                .collect();
            for (sampling, size) in [(SamplingFactor::F_2_2, 16), (SamplingFactor::F_1_1, 8)] {
                let parallel = split(&data, w, h, 63, sampling).unwrap();
                let mut serial = vec![];
                let mut enc = Encoder::new(&mut serial, 63);
                enc.set_sampling_factor(sampling);
                enc.set_restart_interval(w.div_ceil(size) * h.div_ceil(size).div_ceil(2));
                enc.encode(&data, w, h, ColorType::Bgra).unwrap();
                assert!(serial == parallel, "{w}x{h} MCU {size}");
            }
        }
        assert!(headers(&[255, 216, 255, 218, 0, 1, 255, 217]).is_none());
    }
}
