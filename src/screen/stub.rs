//! Synthetic screen backend for non-Windows hosts (enables full E2E protocol testing on macOS/Linux).

use super::{encode_jpeg, fast_frame_hash, scale_rgb, FrameMeta, ShotResult, WindowInfo};

pub fn capture_shot(
    scale: f32,
    quality: u8,
    if_changed_hash: Option<u64>,
) -> Result<ShotResult, String> {
    let real_w: u16 = 320;
    let real_h: u16 = 180;
    let mut rgb = Vec::with_capacity(real_w as usize * real_h as usize * 3);
    for y in 0..real_h {
        for x in 0..real_w {
            rgb.push((x as u8).wrapping_mul(2));
            rgb.push((y as u8).wrapping_mul(2));
            rgb.push(96);
        }
    }
    let hash = fast_frame_hash(&rgb);
    if if_changed_hash == Some(hash) {
        return Ok(ShotResult::Unchanged { hash });
    }
    let (scaled, out_w, out_h) = scale_rgb(&rgb, real_w, real_h, scale);
    let jpeg = encode_jpeg(&scaled, out_w, out_h, quality)?;
    Ok(ShotResult::Frame {
        width: out_w,
        height: out_h,
        real_width: real_w,
        real_height: real_h,
        meta: FrameMeta {
            hash,
            active_window: "subtty-stub-desktop".to_string(),
            origin_x: 0,
            origin_y: 0,
        },
        jpeg,
    })
}

pub fn list_windows() -> Result<Vec<WindowInfo>, String> {
    Ok(vec![WindowInfo {
        hwnd: 1,
        title: "subtty-stub-desktop".to_string(),
        x: 0,
        y: 0,
        width: 320,
        height: 180,
        active: true,
    }])
}

pub fn mouse_move(_x: i32, _y: i32, _sw: Option<u16>, _sh: Option<u16>) -> Result<(), String> {
    Ok(())
}

pub fn mouse_click(
    _x: i32,
    _y: i32,
    _button: &str,
    _double: bool,
    _sw: Option<u16>,
    _sh: Option<u16>,
) -> Result<(), String> {
    Ok(())
}

pub fn mouse_drag(
    _x1: i32,
    _y1: i32,
    _x2: i32,
    _y2: i32,
    _button: &str,
    _sw: Option<u16>,
    _sh: Option<u16>,
) -> Result<(), String> {
    Ok(())
}

pub fn mouse_scroll(
    _delta: i32,
    _x: Option<i32>,
    _y: Option<i32>,
    _sw: Option<u16>,
    _sh: Option<u16>,
) -> Result<(), String> {
    Ok(())
}

pub fn key_type(_text: &str) -> Result<(), String> {
    Ok(())
}

pub fn key_combo(_combo: &str) -> Result<(), String> {
    Ok(())
}
