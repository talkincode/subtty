//! Agent-native & lightweight ops desktop screen capture, window enumeration, and input injection.

use jpeg_encoder::{ColorType, Encoder, SamplingFactor};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "macos")]
pub mod mac_service;
pub mod focus_crop;
pub mod uia;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as backend;
#[cfg(windows)]
pub mod session0;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::access::permissions;
#[cfg(target_os = "macos")]
use macos as backend;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as backend;
#[cfg(target_os = "linux")]
pub use linux::permissions;
#[cfg(target_os="linux")]
pub(crate) use linux::input as linux_input;

mod stub;
pub mod streaming;
mod tiles;
mod jpeg;
#[cfg(target_os = "linux")]
mod linux_pixels;
#[cfg(target_os="linux")]
mod linux_video;
#[cfg(target_os="linux")]
pub(crate) mod linux_schedule;
#[cfg(target_os="linux")]
mod linux_policy;
#[cfg(any(windows, target_os = "macos", target_os = "linux", test))]
mod avc;
#[cfg(any(windows,test))]
mod regions;
pub(crate) mod latest;
pub(crate) mod pace;

fn use_stub() -> bool {
    std::env::var("SUBTTY_SCREEN_STUB").as_deref() == Ok("1")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ScreenRequest {
    Stream(streaming::StreamOptions),
    Shot {
        #[serde(default = "default_scale")]
        scale: f32,
        #[serde(default = "default_quality")]
        quality: u8,
        /// Optional previous frame hash; if unchanged, server returns `unchanged: true` with 0 JPEG bytes.
        #[serde(default)]
        if_changed_hash: Option<u64>,
        /// Optional window handle (HWND / CGWindowID / X11 Window) to crop to.
        #[serde(default)]
        window: Option<u64>,
        /// Optional explicit crop rectangle `[x, y, w, h]` in buffer pixels.
        #[serde(default)]
        crop: Option<[i32; 4]>,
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
    Focus {
        hwnd: u64,
    },
    UiTree {
        #[serde(default)]
        hwnd: Option<u64>,
        #[serde(default = "default_ui_depth")]
        max_depth: u32,
        #[serde(default = "default_ui_nodes")]
        max_nodes: usize,
    },
    ClipGet,
    ClipSet {
        text: String,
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
fn default_ui_depth() -> u32 {
    5
}
fn default_ui_nodes() -> usize {
    100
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_elements: Option<Vec<uia::UiElement>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard: Option<String>,
}

impl ScreenResponse {
    pub fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            unchanged: None,
            hash: None,
            windows: None,
            ui_elements: None,
            clipboard: None,
        }
    }

    pub fn unchanged(hash: u64) -> Self {
        Self {
            ok: true,
            error: None,
            unchanged: Some(true),
            hash: Some(hash),
            windows: None,
            ui_elements: None,
            clipboard: None,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            unchanged: None,
            hash: None,
            windows: None,
            ui_elements: None,
            clipboard: None,
        }
    }
}

#[cfg_attr(target_os="linux",derive(Clone))]
pub(crate) struct RawCapture {
    pub rgb: Vec<u8>,
    pub width: u16,
    pub height: u16,
    pub origin_x: i32,
    pub origin_y: i32,
    pub coord_scale_x: f64,
    pub coord_scale_y: f64,
    pub active_window: Option<String>,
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
    encode_sampled(rgb, width, height, quality, SamplingFactor::F_1_1, ColorType::Rgb)
}

fn encode_sampled(
    pixels: &[u8],
    width: u16,
    height: u16,
    quality: u8,
    sampling: SamplingFactor,
    color: ColorType,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((width as usize * height as usize) / 3);
    let mut encoder = Encoder::new(&mut out, quality.clamp(10, 98));
    encoder.set_sampling_factor(sampling);
    encoder
        .encode(pixels, width, height, color)
        .map_err(|e| format!("jpeg encode failed: {e}"))?;
    Ok(out)
}

fn finalize_shot(
    raw: RawCapture,
    scale: f32,
    quality: u8,
    if_changed_hash: Option<u64>,
    window: Option<u64>,
    crop: Option<[i32; 4]>,
    stub_mode: bool,
) -> Result<ShotResult, String> {
    let mut rgb = raw.rgb;
    let mut cur_w = raw.width;
    let mut cur_h = raw.height;
    let mut meta_origin_x = raw.origin_x;
    let mut meta_origin_y = raw.origin_y;
    let scale_x = if raw.coord_scale_x > 0.0 {
        raw.coord_scale_x
    } else {
        1.0
    };
    let scale_y = if raw.coord_scale_y > 0.0 {
        raw.coord_scale_y
    } else {
        1.0
    };

    if let Some(hwnd) = window {
        let (wx, wy, ww, wh) = focus_crop::get_window_bounds(hwnd)?;
        let bx = ((wx - raw.origin_x) as f64 * scale_x).round() as i32;
        let by = ((wy - raw.origin_y) as f64 * scale_y).round() as i32;
        let bw = ((ww as f64 * scale_x).round() as i64).clamp(1, u16::MAX as i64) as u16;
        let bh = ((wh as f64 * scale_y).round() as i64).clamp(1, u16::MAX as i64) as u16;
        let (cropped, cw, ch) = focus_crop::crop_rgb(&rgb, cur_w, cur_h, bx, by, bw, bh)?;
        let clamped_bx = bx.clamp(0, cur_w as i32);
        let clamped_by = by.clamp(0, cur_h as i32);
        meta_origin_x = raw.origin_x + (clamped_bx as f64 / scale_x).round() as i32;
        meta_origin_y = raw.origin_y + (clamped_by as f64 / scale_y).round() as i32;
        rgb = cropped;
        cur_w = cw;
        cur_h = ch;
    }

    if let Some([cx, cy, cw_i, ch_i]) = crop {
        if cw_i <= 0 || ch_i <= 0 {
            return Err(format!("crop width/height must be > 0 (got {cw_i}x{ch_i})"));
        }
        let cw_u16 =
            u16::try_from(cw_i).map_err(|_| format!("crop width {cw_i} exceeds u16::MAX"))?;
        let ch_u16 =
            u16::try_from(ch_i).map_err(|_| format!("crop height {ch_i} exceeds u16::MAX"))?;
        let (cropped, nw, nh) = focus_crop::crop_rgb(&rgb, cur_w, cur_h, cx, cy, cw_u16, ch_u16)?;
        let clamped_cx = cx.clamp(0, cur_w as i32);
        let clamped_cy = cy.clamp(0, cur_h as i32);
        meta_origin_x += (clamped_cx as f64 / scale_x).round() as i32;
        meta_origin_y += (clamped_cy as f64 / scale_y).round() as i32;
        rgb = cropped;
        cur_w = nw;
        cur_h = nh;
    }

    let hash = fast_frame_hash(&rgb);
    if if_changed_hash == Some(hash) {
        return Ok(ShotResult::Unchanged { hash });
    }

    let (scaled, out_w, out_h) = scale_rgb(&rgb, cur_w, cur_h, scale);
    let jpeg = encode_jpeg(&scaled, out_w, out_h, quality)?;
    let active_window = raw.active_window.unwrap_or_else(|| {
        if stub_mode {
            "subtty-stub-desktop".to_string()
        } else {
            backend::active_window()
        }
    });

    Ok(ShotResult::Frame {
        width: out_w,
        height: out_h,
        real_width: cur_w,
        real_height: cur_h,
        meta: FrameMeta {
            hash,
            active_window,
            origin_x: meta_origin_x,
            origin_y: meta_origin_y,
        },
        jpeg,
    })
}

/// Execute a `ScreenRequest` using the active platform backend (or `stub` when `SUBTTY_SCREEN_STUB=1`).
pub fn handle_request(req: ScreenRequest) -> Result<Result<ShotResult, ScreenResponse>, String> {
    let stub_mode = use_stub();
    #[cfg(target_os = "macos")]
    if !stub_mode && matches!(&req, ScreenRequest::Click { .. } | ScreenRequest::Move { .. }
        | ScreenRequest::Drag { .. } | ScreenRequest::Scroll { .. } | ScreenRequest::Type { .. }
        | ScreenRequest::Key { .. } | ScreenRequest::Focus { .. }) {
        macos::access::input()?;
    }
    match req {
        ScreenRequest::Stream(_) => Err("stream requires a dedicated session".into()),
        ScreenRequest::Shot {
            scale,
            quality,
            if_changed_hash,
            window,
            crop,
        } => {
            let raw = if stub_mode {
                stub::capture_raw()?
            } else {
                backend::capture_raw()?
            };
            let shot = finalize_shot(raw, scale, quality, if_changed_hash, window, crop, stub_mode)?;
            Ok(Ok(shot))
        }
        ScreenRequest::Windows => {
            let wins = if stub_mode {
                stub::list_windows()?
            } else {
                backend::list_windows()?
            };
            let mut resp = ScreenResponse::ok();
            resp.windows = Some(wins);
            Ok(Err(resp))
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
        ScreenRequest::Focus { hwnd } => {
            focus_crop::focus_window(hwnd)?;
            Ok(Err(ScreenResponse::ok()))
        }
        ScreenRequest::UiTree {
            hwnd,
            max_depth,
            max_nodes,
        } => {
            let elements = uia::inspect_ui_tree(hwnd, max_depth, max_nodes)?;
            let mut resp = ScreenResponse::ok();
            resp.ui_elements = Some(elements);
            Ok(Err(resp))
        }
        ScreenRequest::ClipGet => {
            let text = if stub_mode {
                stub::clip_get()
            } else {
                crate::clip::clip_get()?
            };
            let mut resp = ScreenResponse::ok();
            resp.clipboard = Some(text);
            Ok(Err(resp))
        }
        ScreenRequest::ClipSet { text } => {
            if stub_mode {
                stub::clip_set(&text);
            } else {
                crate::clip::clip_set(&text)?;
            }
            Ok(Err(ScreenResponse::ok()))
        }
    }
}
