//! Agent-native & lightweight ops desktop screen capture, window enumeration, and input injection.

use jpeg_encoder::{ColorType, Encoder, SamplingFactor};
use serde::{Deserialize, Serialize};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as backend;
#[cfg(windows)]
pub mod session0;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as backend;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as backend;

mod stub;

fn use_stub() -> bool {
    std::env::var("SUBTTY_SCREEN_STUB").as_deref() == Ok("1")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ScreenRequest {
    Shot {
        #[serde(default = "default_scale")]
        scale: f32,
        #[serde(default = "default_quality")]
        quality: u8,
        /// Optional previous frame hash; if unchanged, server returns `unchanged: true` with 0 JPEG bytes.
        #[serde(default)]
        if_changed_hash: Option<u64>,
    },
    Windows,
    Click {
        x: i32,
        y: i32,
        #[serde(default = "default_button")]
        button: String,
        #[serde(default)]
        double: bool,
        /// Optional coordinate space width/height (if clicked on a scaled screenshot).
        #[serde(default)]
        space_w: Option<u16>,
        #[serde(default)]
        space_h: Option<u16>,
    },
    Move {
        x: i32,
        y: i32,
        #[serde(default)]
        space_w: Option<u16>,
        #[serde(default)]
        space_h: Option<u16>,
    },
    Drag {
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        #[serde(default = "default_button")]
        button: String,
        #[serde(default)]
        space_w: Option<u16>,
        #[serde(default)]
        space_h: Option<u16>,
    },
    Scroll {
        delta: i32,
        #[serde(default)]
        x: Option<i32>,
        #[serde(default)]
        y: Option<i32>,
        #[serde(default)]
        space_w: Option<u16>,
        #[serde(default)]
        space_h: Option<u16>,
    },
    Type {
        text: String,
    },
    Key {
        combo: String,
    },
}

fn default_scale() -> f32 {
    1.0
}
fn default_quality() -> u8 {
    88
}
fn default_button() -> String {
    "left".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowInfo {
    pub hwnd: u64,
    pub title: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameMeta {
    pub hash: u64,
    pub active_window: String,
    pub origin_x: i32,
    pub origin_y: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScreenResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unchanged: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows: Option<Vec<WindowInfo>>,
}

impl ScreenResponse {
    pub fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            unchanged: None,
            hash: None,
            windows: None,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            unchanged: None,
            hash: None,
            windows: None,
        }
    }
}

pub enum ShotResult {
    Unchanged { hash: u64 },
    Frame {
        width: u16,
        height: u16,
        real_width: u16,
        real_height: u16,
        meta: FrameMeta,
        jpeg: Vec<u8>,
    },
}

/// Fast 64-bit FNV-1a hash sampled over raw RGB bytes for idle-frame skipping.
pub fn fast_frame_hash(rgb: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    // Sample every 16th byte for ultra-fast hashing on 1080p/4K frames (~1ms)
    let step = if rgb.len() > 200_000 { 16 } else { 1 };
    let mut i = 0;
    while i < rgb.len() {
        h ^= rgb[i] as u64;
        h = h.wrapping_mul(0x100000001b3);
        i += step;
    }
    h ^= rgb.len() as u64;
    h
}

/// Downscale an RGB24 image using bilinear filtering when `scale < 1.0` so small UI text stays legible.
pub fn scale_rgb(
    src: &[u8],
    src_w: u16,
    src_h: u16,
    scale: f32,
) -> (Vec<u8>, u16, u16) {
    let clamped = scale.clamp(0.2, 1.0);
    if clamped >= 0.99 || src_w <= 16 || src_h <= 16 {
        return (src.to_vec(), src_w, src_h);
    }
    let dst_w = ((src_w as f32 * clamped).round() as u16).max(16);
    let dst_h = ((src_h as f32 * clamped).round() as u16).max(16);
    let mut dst = vec![0u8; dst_w as usize * dst_h as usize * 3];
    let sw = src_w as usize;
    let sh = src_h as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;

    let x_ratio = (sw - 1) as f32 / (dw - 1).max(1) as f32;
    let y_ratio = (sh - 1) as f32 / (dh - 1).max(1) as f32;

    for y in 0..dh {
        let fy = y as f32 * y_ratio;
        let y0 = (fy as usize).min(sh - 1);
        let y1 = (y0 + 1).min(sh - 1);
        let wy = fy - y0 as f32;
        let row0 = y0 * sw * 3;
        let row1 = y1 * sw * 3;
        let dst_row = y * dw * 3;

        for x in 0..dw {
            let fx = x as f32 * x_ratio;
            let x0 = (fx as usize).min(sw - 1);
            let x1 = (x0 + 1).min(sw - 1);
            let wx = fx - x0 as f32;

            let i00 = row0 + x0 * 3;
            let i10 = row0 + x1 * 3;
            let i01 = row1 + x0 * 3;
            let i11 = row1 + x1 * 3;
            let di = dst_row + x * 3;

            let w00 = (1.0 - wx) * (1.0 - wy);
            let w10 = wx * (1.0 - wy);
            let w01 = (1.0 - wx) * wy;
            let w11 = wx * wy;

            for c in 0..3 {
                let v = src[i00 + c] as f32 * w00
                    + src[i10 + c] as f32 * w10
                    + src[i01 + c] as f32 * w01
                    + src[i11 + c] as f32 * w11;
                dst[di + c] = v.round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    (dst, dst_w, dst_h)
}

/// Encode an RGB24 buffer to JPEG in pure Rust using 4:4:4 chroma sampling (no subsampling)
/// so Windows ClearType / small UI fonts remain sharp.
pub fn encode_jpeg(rgb: &[u8], width: u16, height: u16, quality: u8) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((width as usize * height as usize) / 3);
    let mut encoder = Encoder::new(&mut out, quality.clamp(10, 98));
    encoder.set_sampling_factor(SamplingFactor::F_1_1);
    encoder
        .encode(rgb, width, height, ColorType::Rgb)
        .map_err(|e| format!("jpeg encode failed: {e}"))?;
    Ok(out)
}

/// Execute a `ScreenRequest` using the active platform backend (or `stub` when `SUBTTY_SCREEN_STUB=1`).
pub fn handle_request(req: ScreenRequest) -> Result<Result<ShotResult, ScreenResponse>, String> {
    let stub_mode = use_stub();
    match req {
        ScreenRequest::Shot {
            scale,
            quality,
            if_changed_hash,
        } => {
            let shot = if stub_mode {
                stub::capture_shot(scale, quality, if_changed_hash)?
            } else {
                backend::capture_shot(scale, quality, if_changed_hash)?
            };
            Ok(Ok(shot))
        }
        ScreenRequest::Windows => {
            let wins = if stub_mode {
                stub::list_windows()?
            } else {
                backend::list_windows()?
            };
            Ok(Err(ScreenResponse {
                ok: true,
                error: None,
                unchanged: None,
                hash: None,
                windows: Some(wins),
            }))
        }
        ScreenRequest::Click {
            x,
            y,
            button,
            double,
            space_w,
            space_h,
        } => {
            if stub_mode {
                stub::mouse_click(x, y, &button, double, space_w, space_h)?;
            } else {
                backend::mouse_click(x, y, &button, double, space_w, space_h)?;
            }
            Ok(Err(ScreenResponse::ok()))
        }
        ScreenRequest::Move {
            x,
            y,
            space_w,
            space_h,
        } => {
            if stub_mode {
                stub::mouse_move(x, y, space_w, space_h)?;
            } else {
                backend::mouse_move(x, y, space_w, space_h)?;
            }
            Ok(Err(ScreenResponse::ok()))
        }
        ScreenRequest::Drag {
            x1,
            y1,
            x2,
            y2,
            button,
            space_w,
            space_h,
        } => {
            if stub_mode {
                stub::mouse_drag(x1, y1, x2, y2, &button, space_w, space_h)?;
            } else {
                backend::mouse_drag(x1, y1, x2, y2, &button, space_w, space_h)?;
            }
            Ok(Err(ScreenResponse::ok()))
        }
        ScreenRequest::Scroll {
            delta,
            x,
            y,
            space_w,
            space_h,
        } => {
            if stub_mode {
                stub::mouse_scroll(delta, x, y, space_w, space_h)?;
            } else {
                backend::mouse_scroll(delta, x, y, space_w, space_h)?;
            }
            Ok(Err(ScreenResponse::ok()))
        }
        ScreenRequest::Type { text } => {
            if stub_mode {
                stub::key_type(&text)?;
            } else {
                backend::key_type(&text)?;
            }
            Ok(Err(ScreenResponse::ok()))
        }
        ScreenRequest::Key { combo } => {
            if stub_mode {
                stub::key_combo(&combo)?;
            } else {
                backend::key_combo(&combo)?;
            }
            Ok(Err(ScreenResponse::ok()))
        }
    }
}
