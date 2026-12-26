//! Native Windows GDI screen capture, window enumeration, and Win32 `SendInput` backend.
//!
//! Zero external DLLs or GPU driver dependencies: works across Windows 10/11/Server,
//! Home & Pro editions, VMs, and multi-monitor virtual desktops.

pub(crate) mod dib;
pub(crate) mod dxgi;
pub(crate) mod qsv;
mod video;

use super::{RawCapture, WindowInfo};
use std::ptr::null_mut;
use std::sync::Once;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS,
    SRCCOPY, StretchBlt, SetBrushOrgEx, SetStretchBltMode, HALFTONE,
};
use windows_sys::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
    MOUSEINPUT, VK_BACK, VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_F1, VK_HOME,
    VK_INSERT, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SHIFT,
    VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetForegroundWindow, GetSystemMetrics, GetWindowRect, GetWindowTextLengthW,
    GetWindowTextW, IsWindowVisible, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN, WHEEL_DELTA,
};

static DPI_INIT: Once = Once::new();

fn ensure_dpi_aware() {
    DPI_INIT.call_once(|| unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    });
}

fn virtual_screen_bounds() -> (i32, i32, i32, i32) {
    ensure_dpi_aware();
    unsafe {
        let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        (x, y, w.max(1), h.max(1))
    }
}

fn window_title(hwnd: HWND) -> String {
    unsafe {
        if hwnd.is_null() {
            return String::new();
        }
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if copied <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..copied as usize])
    }
}

pub fn active_window() -> String {
    unsafe { window_title(GetForegroundWindow()) }
}

pub(crate) fn capture_raw() -> Result<RawCapture, String> {
    capture_scaled(1.0).map(|(raw, ..)| raw)
}

/// Downsample in GDI before transferring pixels to Rust. If the driver cannot
/// stretch the bitmap, return the original for the portable scaler.
pub(crate) fn capture_scaled(scale: f32) -> Result<(RawCapture, u16, u16, u64), String> {
    let (vx, vy, vw, vh) = virtual_screen_bounds();
    if vw <= 0 || vh <= 0 || vw > u16::MAX as i32 || vh > u16::MAX as i32 {
        return Err(format!("invalid virtual screen bounds {vw}x{vh}"));
    }

    let (mut w, mut h) = (vw, vh);
    let mut scale_us = 0;
    let bgra = unsafe {
        let hdc_screen = GetDC(null_mut());
        if hdc_screen.is_null() {
            return Err("GetDC(NULL) failed (if running as Windows Service in Session 0, desktop capture requires an interactive user session)".to_string());
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        if hdc_mem.is_null() {
            ReleaseDC(null_mut(), hdc_screen);
            return Err("CreateCompatibleDC failed".to_string());
        }
        let hbm = CreateCompatibleBitmap(hdc_screen, vw, vh);
        if hbm.is_null() {
            DeleteDC(hdc_mem);
            ReleaseDC(null_mut(), hdc_screen);
            return Err("CreateCompatibleBitmap failed".to_string());
        }
        let old = SelectObject(hdc_mem, hbm);
        let ok = BitBlt(hdc_mem, 0, 0, vw, vh, hdc_screen, vx, vy, SRCCOPY | CAPTUREBLT);
        if ok == 0 {
            SelectObject(hdc_mem, old);
            DeleteObject(hbm);
            DeleteDC(hdc_mem);
            ReleaseDC(null_mut(), hdc_screen);
            return Err("BitBlt failed (desktop may be locked or running in Session 0)".to_string());
        }

        let mut source = hbm;
        if scale < 0.99 && vw > 16 && vh > 16 {
            let start = std::time::Instant::now();
            let factor = scale.clamp(0.2, 1.0);
            let dw = ((vw as f32 * factor).round() as i32).max(16);
            let dh = ((vh as f32 * factor).round() as i32).max(16);
            let dest = CreateCompatibleDC(hdc_screen);
            if !dest.is_null() {
                let small = CreateCompatibleBitmap(hdc_screen, dw, dh);
                if !small.is_null() {
                    let prev = SelectObject(dest, small);
                    let scaled = !prev.is_null()
                        && SetStretchBltMode(dest, HALFTONE) != 0
                        && SetBrushOrgEx(dest, 0, 0, null_mut()) != 0
                        && StretchBlt(dest, 0, 0, dw, dh, hdc_mem, 0, 0, vw, vh, SRCCOPY) != 0;
                    if !prev.is_null() {
                        SelectObject(dest, prev);
                    }
                    if scaled {
                        source = small;
                        (w, h) = (dw, dh);
                    } else {
                        DeleteObject(small);
                    }
                }
                DeleteDC(dest);
            }
            scale_us = start.elapsed().as_micros() as u64;
        }
        // GetDIBits requires a bitmap that is not selected into a DC.
        SelectObject(hdc_mem, old);
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };

        let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];
        let lines = GetDIBits(
            hdc_mem,
            source,
            0,
            h as u32,
            buf.as_mut_ptr() as *mut _,
            &mut bmi,
            DIB_RGB_COLORS,
        );

        if source != hbm {
            DeleteObject(source);
        }
        DeleteObject(hbm);
        DeleteDC(hdc_mem);
        ReleaseDC(null_mut(), hdc_screen);

        if lines != h {
            return Err("GetDIBits returned incomplete scanlines".to_string());
        }
        buf
    };

    // Convert BGRA -> RGB24
    let pixel_count = (w as usize) * (h as usize);
    let mut rgb = Vec::with_capacity(pixel_count * 3);
    for px in bgra.as_chunks::<4>().0 {
        rgb.push(px[2]); // R
        rgb.push(px[1]); // G
        rgb.push(px[0]); // B
    }

    let raw = RawCapture {
        rgb,
        width: w as u16,
        height: h as u16,
        origin_x: vx,
        origin_y: vy,
        coord_scale_x: 1.0,
        coord_scale_y: 1.0,
        active_window: Some(active_window()),
    };
    Ok((raw, vw as u16, vh as u16, scale_us))
}

struct EnumCtx {
    active: HWND,
    out: Vec<WindowInfo>,
}

unsafe extern "system" fn enum_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam as *mut EnumCtx);
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let title = window_title(hwnd);
    if title.trim().is_empty() {
        return 1;
    }
    let mut rect: RECT = std::mem::zeroed();
    if GetWindowRect(hwnd, &mut rect) == 0 {
        return 1;
    }
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    if w <= 1 || h <= 1 {
        return 1;
    }
    ctx.out.push(WindowInfo {
        hwnd: hwnd as usize as u64,
        title,
        x: rect.left,
        y: rect.top,
        width: w,
        height: h,
        active: hwnd == ctx.active,
    });
    1
}

pub fn list_windows() -> Result<Vec<WindowInfo>, String> {
    ensure_dpi_aware();
    unsafe {
        let active = GetForegroundWindow();
        let mut ctx = EnumCtx {
            active,
            out: Vec::new(),
        };
        EnumWindows(Some(enum_windows_cb), &mut ctx as *mut EnumCtx as LPARAM);
        Ok(ctx.out)
    }
}

/// Map screenshot pixel coordinate `(x, y)` (in optional `space_w x space_h`) into
/// Win32 `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` normalized `[0..65535]` space.
fn to_abs_mouse_coords(x: i32, y: i32, space_w: Option<u16>, space_h: Option<u16>) -> (i32, i32) {
    let (_vx, _vy, vw, vh) = virtual_screen_bounds();
    let sw = space_w.map(|v| v as i64).filter(|&v| v > 0).unwrap_or(vw as i64);
    let sh = space_h.map(|v| v as i64).filter(|&v| v > 0).unwrap_or(vh as i64);
    let nx = ((x as i64).clamp(0, sw - 1) * 65535 / (sw - 1).max(1)) as i32;
    let ny = ((y as i64).clamp(0, sh - 1) * 65535 / (sh - 1).max(1)) as i32;
    (nx, ny)
}

fn send_inputs(inputs: &[INPUT]) -> Result<(), String> {
    if inputs.is_empty() {
        return Ok(());
    }
    let sent = unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        )
    };
    if sent == 0 {
        return Err("SendInput failed (desktop may be locked, elevated UAC, or Session 0)".to_string());
    }
    Ok(())
}

fn mouse_input(dx: i32, dy: i32, mouse_data: u32, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn button_flags(button: &str) -> Result<(u32, u32), String> {
    match button.to_ascii_lowercase().as_str() {
        "left" | "l" => Ok((MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP)),
        "right" | "r" => Ok((MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP)),
        "middle" | "m" => Ok((MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP)),
        other => Err(format!("unknown mouse button '{other}'")),
    }
}

pub fn mouse_move(x: i32, y: i32, space_w: Option<u16>, space_h: Option<u16>) -> Result<(), String> {
    let (nx, ny) = to_abs_mouse_coords(x, y, space_w, space_h);
    let inp = [mouse_input(
        nx,
        ny,
        0,
        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
    )];
    send_inputs(&inp)
}

pub fn mouse_click(
    x: i32,
    y: i32,
    button: &str,
    double: bool,
    space_w: Option<u16>,
    space_h: Option<u16>,
) -> Result<(), String> {
    let (nx, ny) = to_abs_mouse_coords(x, y, space_w, space_h);
    let (down, up) = button_flags(button)?;
    let move_flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;

    let mut seq = vec![
        mouse_input(nx, ny, 0, move_flags),
        mouse_input(nx, ny, 0, down | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK),
        mouse_input(nx, ny, 0, up | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK),
    ];
    if double {
        seq.push(mouse_input(
            nx,
            ny,
            0,
            down | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        ));
        seq.push(mouse_input(
            nx,
            ny,
            0,
            up | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        ));
    }
    send_inputs(&seq)
}

pub fn mouse_drag(
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    button: &str,
    space_w: Option<u16>,
    space_h: Option<u16>,
) -> Result<(), String> {
    let (nx1, ny1) = to_abs_mouse_coords(x1, y1, space_w, space_h);
    let (nx2, ny2) = to_abs_mouse_coords(x2, y2, space_w, space_h);
    let (down, up) = button_flags(button)?;
    let abs = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;

    send_inputs(&[
        mouse_input(nx1, ny1, 0, MOUSEEVENTF_MOVE | abs),
        mouse_input(nx1, ny1, 0, down | abs),
    ])?;
    std::thread::sleep(std::time::Duration::from_millis(30));
    send_inputs(&[
        mouse_input(nx2, ny2, 0, MOUSEEVENTF_MOVE | abs),
        mouse_input(nx2, ny2, 0, up | abs),
    ])
}

pub fn mouse_scroll(
    delta: i32,
    x: Option<i32>,
    y: Option<i32>,
    space_w: Option<u16>,
    space_h: Option<u16>,
) -> Result<(), String> {
    if let (Some(px), Some(py)) = (x, y) {
        mouse_move(px, py, space_w, space_h)?;
    }
    let amount = (delta * WHEEL_DELTA as i32) as u32;
    send_inputs(&[mouse_input(0, 0, amount, MOUSEEVENTF_WHEEL)])
}

pub fn key_type(text: &str) -> Result<(), String> {
    let mut seq = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        seq.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: 0,
                    wScan: unit,
                    dwFlags: KEYEVENTF_UNICODE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
        seq.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: 0,
                    wScan: unit,
                    dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
    send_inputs(&seq)
}

fn parse_vk(name: &str) -> Result<(u16, bool), String> {
    let lower = name.trim().to_ascii_lowercase();
    let res = match lower.as_str() {
        "ctrl" | "control" => (VK_CONTROL, false),
        "shift" => (VK_SHIFT, false),
        "alt" => (VK_MENU, false),
        "win" | "meta" | "super" | "cmd" => (VK_LWIN, true),
        "enter" | "return" => (VK_RETURN, false),
        "tab" => (VK_TAB, false),
        "esc" | "escape" => (VK_ESCAPE, false),
        "space" => (VK_SPACE, false),
        "backspace" | "bs" => (VK_BACK, false),
        "delete" | "del" => (VK_DELETE, true),
        "insert" | "ins" => (VK_INSERT, true),
        "home" => (VK_HOME, true),
        "end" => (VK_END, true),
        "pageup" | "pgup" => (VK_PRIOR, true),
        "pagedown" | "pgdn" => (VK_NEXT, true),
        "up" | "arrowup" => (VK_UP, true),
        "down" | "arrowdown" => (VK_DOWN, true),
        "left" | "arrowleft" => (VK_LEFT, true),
        "right" | "arrowright" => (VK_RIGHT, true),
        s if s.starts_with('f') && s.len() <= 3 => {
            let n: u16 = s[1..]
                .parse()
                .map_err(|_| format!("unknown key '{name}'"))?;
            if (1..=12).contains(&n) {
                (VK_F1 + n - 1, false)
            } else {
                return Err(format!("unknown function key '{name}'"));
            }
        }
        s if s.len() == 1 => {
            let b = s.as_bytes()[0];
            if b.is_ascii_lowercase() {
                ((b - b'a' + b'A') as u16, false)
            } else if b.is_ascii_digit() {
                (b as u16, false)
            } else {
                return Err(format!("unsupported key '{name}' (use `type` for literal punctuation)"));
            }
        }
        _ => return Err(format!("unknown key '{name}'")),
    };
    Ok(res)
}

pub fn key_combo(combo: &str) -> Result<(), String> {
    let parts: Vec<&str> = combo.split('+').filter(|s| !s.trim().is_empty()).collect();
    if parts.is_empty() {
        return Err("empty key combo".to_string());
    }
    let mut keys = Vec::with_capacity(parts.len());
    for p in parts {
        keys.push(parse_vk(p)?);
    }

    let mut seq = Vec::with_capacity(keys.len() * 2);
    for &(vk, ext) in &keys {
        seq.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: if ext { KEYEVENTF_EXTENDEDKEY } else { 0 },
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
    for &(vk, ext) in keys.iter().rev() {
        seq.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP | if ext { KEYEVENTF_EXTENDEDKEY } else { 0 },
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
    send_inputs(&seq)
}
