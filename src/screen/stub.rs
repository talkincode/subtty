//! Synthetic screen & clipboard backend for headless/automated E2E protocol testing (`SUBTTY_SCREEN_STUB=1`).

use super::{RawCapture, WindowInfo};
use std::sync::{Mutex, OnceLock};

static STUB_CLIPBOARD: OnceLock<Mutex<String>> = OnceLock::new();

pub(crate) fn capture_raw() -> Result<RawCapture, String> {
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
    Ok(RawCapture {
        rgb,
        width: real_w,
        height: real_h,
        origin_x: 0,
        origin_y: 0,
        coord_scale_x: 1.0,
        coord_scale_y: 1.0,
        active_window: Some("subtty-stub-desktop".to_string()),
    })
}

pub fn clip_get() -> String {
    let m = STUB_CLIPBOARD.get_or_init(|| Mutex::new(String::new()));
    m.lock().map(|g| g.clone()).unwrap_or_default()
}

pub fn clip_set(text: &str) {
    let m = STUB_CLIPBOARD.get_or_init(|| Mutex::new(String::new()));
    if let Ok(mut g) = m.lock() {
        *g = text.to_string();
    }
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
