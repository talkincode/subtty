//! Pure-Rust Linux X11 screen capture, window enumeration, and XTEST input injection.
//!
//! Zero C/libX11 dynamic dependencies (`x11rb` speaks the X11 wire protocol directly),
//! keeping `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` 100% static binaries.

use super::{encode_jpeg, fast_frame_hash, scale_rgb, FrameMeta, ShotResult, WindowInfo};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt, ImageFormat, Window};
use x11rb::protocol::xtest::ConnectionExt as XtestExt;
use x11rb::rust_connection::RustConnection;

fn connect_x11() -> Result<(RustConnection, usize), String> {
    // Default to :0 when DISPLAY is not set (e.g. under systemd)
    let display = std::env::var("DISPLAY").ok().filter(|s| !s.is_empty());
    let res = match display.as_deref() {
        Some(d) => RustConnection::connect(Some(d)),
        None => RustConnection::connect(Some(":0")),
    };
    res.map_err(|e| {
        format!("X11 connect failed (set DISPLAY / XAUTHORITY for an active X11 desktop): {e}")
    })
}

fn mask_shift(mask: u32) -> u32 {
    if mask == 0 {
        0
    } else {
        mask.trailing_zeros()
    }
}

pub fn capture_shot(
    scale: f32,
    quality: u8,
    if_changed_hash: Option<u64>,
) -> Result<ShotResult, String> {
    let (conn, screen_num) = connect_x11()?;
    let screen = &conn.setup().roots[screen_num];
    let root = screen.root;
    let w = screen.width_in_pixels;
    let h = screen.height_in_pixels;

    let (r_mask, g_mask, b_mask) = screen
        .allowed_depths
        .iter()
        .flat_map(|d| d.visuals.iter())
        .find(|v| v.visual_id == screen.root_visual)
        .map(|v| (v.red_mask, v.green_mask, v.blue_mask))
        .unwrap_or((0x00ff_0000, 0x0000_ff00, 0x0000_00ff));

    let r_shift = mask_shift(r_mask);
    let g_shift = mask_shift(g_mask);
    let b_shift = mask_shift(b_mask);

    let reply = conn
        .get_image(ImageFormat::Z_PIXMAP, root, 0, 0, w, h, u32::MAX)
        .map_err(|e| format!("X11 GetImage send failed: {e}"))?
        .reply()
        .map_err(|e| format!("X11 GetImage reply failed: {e}"))?;

    let mut rgb = Vec::with_capacity(w as usize * h as usize * 3);
    for px in reply.data.chunks_exact(4) {
        let v = u32::from_ne_bytes([px[0], px[1], px[2], px[3]]);
        rgb.push(((v & r_mask) >> r_shift) as u8);
        rgb.push(((v & g_mask) >> g_shift) as u8);
        rgb.push(((v & b_mask) >> b_shift) as u8);
    }

    let hash = fast_frame_hash(&rgb);
    if if_changed_hash == Some(hash) {
        return Ok(ShotResult::Unchanged { hash });
    }

    let (scaled, out_w, out_h) = scale_rgb(&rgb, w, h, scale);
    let jpeg = encode_jpeg(&scaled, out_w, out_h, quality)?;
    let active_window = active_window_title(&conn, root).unwrap_or_default();

    Ok(ShotResult::Frame {
        width: out_w,
        height: out_h,
        real_width: w,
        real_height: h,
        meta: FrameMeta {
            hash,
            active_window,
            origin_x: 0,
            origin_y: 0,
        },
        jpeg,
    })
}

fn intern(conn: &RustConnection, name: &str) -> Option<u32> {
    conn.intern_atom(false, name.as_bytes())
        .ok()?
        .reply()
        .ok()
        .map(|r| r.atom)
}

fn read_window_name(conn: &RustConnection, win: Window) -> String {
    if let Some(net_wm_name) = intern(conn, "_NET_WM_NAME") {
        if let Ok(c) = conn.get_property(false, win, net_wm_name, AtomEnum::ANY, 0, 256) {
            if let Ok(r) = c.reply() {
                if !r.value.is_empty() {
                    return String::from_utf8_lossy(&r.value).into_owned();
                }
            }
        }
    }
    if let Ok(c) = conn.get_property(false, win, AtomEnum::WM_NAME, AtomEnum::STRING, 0, 256) {
        if let Ok(r) = c.reply() {
            if !r.value.is_empty() {
                return String::from_utf8_lossy(&r.value).into_owned();
            }
        }
    }
    String::new()
}

fn active_window_id(conn: &RustConnection, root: Window) -> Option<Window> {
    let atom = intern(conn, "_NET_ACTIVE_WINDOW")?;
    let reply = conn
        .get_property(false, root, atom, AtomEnum::WINDOW, 0, 1)
        .ok()?
        .reply()
        .ok()?;
    let res = reply.value32()?.next();
    res
}

fn active_window_title(conn: &RustConnection, root: Window) -> Option<String> {
    let win = active_window_id(conn, root)?;
    if win == 0 {
        return None;
    }
    Some(read_window_name(conn, win))
}

pub fn list_windows() -> Result<Vec<WindowInfo>, String> {
    let (conn, screen_num) = connect_x11()?;
    let root = conn.setup().roots[screen_num].root;
    let active = active_window_id(&conn, root).unwrap_or(0);

    let mut wins: Vec<Window> = Vec::new();
    if let Some(client_list) = intern(&conn, "_NET_CLIENT_LIST") {
        if let Ok(c) = conn.get_property(false, root, client_list, AtomEnum::WINDOW, 0, 1024) {
            if let Ok(r) = c.reply() {
                if let Some(it) = r.value32() {
                    wins.extend(it);
                }
            }
        }
    }
    if wins.is_empty() {
        if let Ok(c) = conn.query_tree(root) {
            if let Ok(r) = c.reply() {
                wins = r.children;
            }
        }
    }

    let mut out = Vec::new();
    for win in wins {
        let title = read_window_name(&conn, win);
        if title.trim().is_empty() {
            continue;
        }
        let Ok(geom_c) = conn.get_geometry(win) else { continue };
        let Ok(geom) = geom_c.reply() else { continue };
        let (x, y) = conn
            .translate_coordinates(win, root, 0, 0)
            .ok()
            .and_then(|c| c.reply().ok())
            .map(|r| (r.dst_x as i32, r.dst_y as i32))
            .unwrap_or((geom.x as i32, geom.y as i32));
        out.push(WindowInfo {
            hwnd: win as u64,
            title,
            x,
            y,
            width: geom.width as i32,
            height: geom.height as i32,
            active: win == active,
        });
    }
    Ok(out)
}

fn map_xy(conn: &RustConnection, screen_num: usize, x: i32, y: i32, sw: Option<u16>, sh: Option<u16>) -> (i16, i16) {
    let screen = &conn.setup().roots[screen_num];
    let rw = screen.width_in_pixels as i64;
    let rh = screen.height_in_pixels as i64;
    let src_w = sw.map(|v| v as i64).filter(|&v| v > 0).unwrap_or(rw);
    let src_h = sh.map(|v| v as i64).filter(|&v| v > 0).unwrap_or(rh);
    let rx = ((x as i64 * rw) / src_w).clamp(0, rw - 1) as i16;
    let ry = ((y as i64 * rh) / src_h).clamp(0, rh - 1) as i16;
    (rx, ry)
}

fn button_code(button: &str) -> Result<u8, String> {
    match button.to_ascii_lowercase().as_str() {
        "left" | "l" => Ok(1),
        "middle" | "m" => Ok(2),
        "right" | "r" => Ok(3),
        other => Err(format!("unknown mouse button '{other}'")),
    }
}

pub fn mouse_move(x: i32, y: i32, space_w: Option<u16>, space_h: Option<u16>) -> Result<(), String> {
    let (conn, screen_num) = connect_x11()?;
    let root = conn.setup().roots[screen_num].root;
    let (rx, ry) = map_xy(&conn, screen_num, x, y, space_w, space_h);
    conn.xtest_fake_input(x11rb::protocol::xproto::MOTION_NOTIFY_EVENT, 0, 0, root, rx, ry, 0)
        .map_err(|e| format!("xtest motion failed: {e}"))?;
    conn.flush().map_err(|e| format!("x11 flush failed: {e}"))
}

pub fn mouse_click(
    x: i32,
    y: i32,
    button: &str,
    double: bool,
    space_w: Option<u16>,
    space_h: Option<u16>,
) -> Result<(), String> {
    let (conn, screen_num) = connect_x11()?;
    let root = conn.setup().roots[screen_num].root;
    let (rx, ry) = map_xy(&conn, screen_num, x, y, space_w, space_h);
    let btn = button_code(button)?;
    conn.xtest_fake_input(x11rb::protocol::xproto::MOTION_NOTIFY_EVENT, 0, 0, root, rx, ry, 0)
        .map_err(|e| format!("xtest move failed: {e}"))?;
    let count = if double { 2 } else { 1 };
    for _ in 0..count {
        conn.xtest_fake_input(x11rb::protocol::xproto::BUTTON_PRESS_EVENT, btn, 0, root, 0, 0, 0)
            .map_err(|e| format!("xtest press failed: {e}"))?;
        conn.xtest_fake_input(x11rb::protocol::xproto::BUTTON_RELEASE_EVENT, btn, 0, root, 0, 0, 0)
            .map_err(|e| format!("xtest release failed: {e}"))?;
    }
    conn.flush().map_err(|e| format!("x11 flush failed: {e}"))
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
    let (conn, screen_num) = connect_x11()?;
    let root = conn.setup().roots[screen_num].root;
    let (rx1, ry1) = map_xy(&conn, screen_num, x1, y1, space_w, space_h);
    let (rx2, ry2) = map_xy(&conn, screen_num, x2, y2, space_w, space_h);
    let btn = button_code(button)?;
    conn.xtest_fake_input(x11rb::protocol::xproto::MOTION_NOTIFY_EVENT, 0, 0, root, rx1, ry1, 0)
        .map_err(|e| format!("xtest move1 failed: {e}"))?;
    conn.xtest_fake_input(x11rb::protocol::xproto::BUTTON_PRESS_EVENT, btn, 0, root, 0, 0, 0)
        .map_err(|e| format!("xtest press failed: {e}"))?;
    conn.flush().map_err(|e| format!("x11 flush failed: {e}"))?;
    std::thread::sleep(std::time::Duration::from_millis(25));
    conn.xtest_fake_input(x11rb::protocol::xproto::MOTION_NOTIFY_EVENT, 0, 0, root, rx2, ry2, 0)
        .map_err(|e| format!("xtest move2 failed: {e}"))?;
    conn.xtest_fake_input(x11rb::protocol::xproto::BUTTON_RELEASE_EVENT, btn, 0, root, 0, 0, 0)
        .map_err(|e| format!("xtest release failed: {e}"))?;
    conn.flush().map_err(|e| format!("x11 flush failed: {e}"))
}

pub fn mouse_scroll(
    delta: i32,
    x: Option<i32>,
    y: Option<i32>,
    space_w: Option<u16>,
    space_h: Option<u16>,
) -> Result<(), String> {
    let (conn, screen_num) = connect_x11()?;
    let root = conn.setup().roots[screen_num].root;
    if let (Some(px), Some(py)) = (x, y) {
        let (rx, ry) = map_xy(&conn, screen_num, px, py, space_w, space_h);
        conn.xtest_fake_input(x11rb::protocol::xproto::MOTION_NOTIFY_EVENT, 0, 0, root, rx, ry, 0)
            .map_err(|e| format!("xtest move failed: {e}"))?;
    }
    // X11 button 4 = scroll up, button 5 = scroll down
    let btn: u8 = if delta >= 0 { 4 } else { 5 };
    let steps = delta.unsigned_abs().clamp(1, 20);
    for _ in 0..steps {
        conn.xtest_fake_input(x11rb::protocol::xproto::BUTTON_PRESS_EVENT, btn, 0, root, 0, 0, 0)
            .map_err(|e| format!("xtest scroll press failed: {e}"))?;
        conn.xtest_fake_input(x11rb::protocol::xproto::BUTTON_RELEASE_EVENT, btn, 0, root, 0, 0, 0)
            .map_err(|e| format!("xtest scroll release failed: {e}"))?;
    }
    conn.flush().map_err(|e| format!("x11 flush failed: {e}"))
}

fn find_keycode(conn: &RustConnection, target_keysym: u32) -> Result<(u8, bool), String> {
    let min_kc = conn.setup().min_keycode;
    let max_kc = conn.setup().max_keycode;
    let count = max_kc - min_kc + 1;
    let map = conn
        .get_keyboard_mapping(min_kc, count)
        .map_err(|e| format!("get_keyboard_mapping failed: {e}"))?
        .reply()
        .map_err(|e| format!("get_keyboard_mapping reply failed: {e}"))?;
    let per = map.keysyms_per_keycode as usize;
    for i in 0..count as usize {
        let base = i * per;
        if per > 0 && map.keysyms.get(base) == Some(&target_keysym) {
            return Ok((min_kc + i as u8, false));
        }
        if per > 1 && map.keysyms.get(base + 1) == Some(&target_keysym) {
            return Ok((min_kc + i as u8, true));
        }
    }
    Err(format!("X11 keycode not found for keysym 0x{target_keysym:x}"))
}

fn x11_keysym(name: &str) -> Result<u32, String> {
    let sym = match name.trim().to_ascii_lowercase().as_str() {
        "ctrl" | "control" => 0xffe3,
        "shift" => 0xffe1,
        "alt" => 0xffe9,
        "win" | "super" | "meta" | "cmd" => 0xffeb,
        "enter" | "return" => 0xff0d,
        "tab" => 0xff09,
        "esc" | "escape" => 0xff1b,
        "space" => 0x0020,
        "backspace" | "bs" => 0xff08,
        "delete" | "del" => 0xffff,
        "insert" | "ins" => 0xff63,
        "home" => 0xff50,
        "end" => 0xff57,
        "pageup" | "pgup" => 0xff55,
        "pagedown" | "pgdn" => 0xff56,
        "left" | "arrowleft" => 0xff51,
        "up" | "arrowup" => 0xff52,
        "right" | "arrowright" => 0xff53,
        "down" | "arrowdown" => 0xff54,
        s if s.starts_with('f') && s.len() <= 3 => {
            let n: u32 = s[1..].parse().map_err(|_| format!("unknown key '{name}'"))?;
            if (1..=12).contains(&n) {
                0xffbe + n - 1
            } else {
                return Err(format!("unknown key '{name}'"));
            }
        }
        s if s.len() == 1 => s.as_bytes()[0] as u32,
        other => return Err(format!("unknown X11 key '{other}'")),
    };
    Ok(sym)
}

pub fn key_type(text: &str) -> Result<(), String> {
    let (conn, screen_num) = connect_x11()?;
    let root = conn.setup().roots[screen_num].root;
    let shift_kc = find_keycode(&conn, 0xffe1).map(|(kc, _)| kc).unwrap_or(50);

    for ch in text.chars() {
        let sym = if ch == '\n' {
            0xff0d
        } else if ch == '\t' {
            0xff09
        } else if ch.is_ascii() {
            ch as u32
        } else {
            0x0100_0000 | (ch as u32)
        };
        if let Ok((kc, need_shift)) = find_keycode(&conn, sym) {
            if need_shift {
                let _ = conn.xtest_fake_input(x11rb::protocol::xproto::KEY_PRESS_EVENT, shift_kc, 0, root, 0, 0, 0);
            }
            let _ = conn.xtest_fake_input(x11rb::protocol::xproto::KEY_PRESS_EVENT, kc, 0, root, 0, 0, 0);
            let _ = conn.xtest_fake_input(x11rb::protocol::xproto::KEY_RELEASE_EVENT, kc, 0, root, 0, 0, 0);
            if need_shift {
                let _ = conn.xtest_fake_input(x11rb::protocol::xproto::KEY_RELEASE_EVENT, shift_kc, 0, root, 0, 0, 0);
            }
        }
    }
    conn.flush().map_err(|e| format!("x11 flush failed: {e}"))
}

pub fn key_combo(combo: &str) -> Result<(), String> {
    let (conn, screen_num) = connect_x11()?;
    let root = conn.setup().roots[screen_num].root;
    let mut kcs = Vec::new();
    for part in combo.split('+').filter(|s| !s.trim().is_empty()) {
        let sym = x11_keysym(part)?;
        let (kc, _) = find_keycode(&conn, sym)?;
        kcs.push(kc);
    }
    if kcs.is_empty() {
        return Err("empty key combo".to_string());
    }
    for &kc in &kcs {
        conn.xtest_fake_input(x11rb::protocol::xproto::KEY_PRESS_EVENT, kc, 0, root, 0, 0, 0)
            .map_err(|e| format!("xtest key press failed: {e}"))?;
    }
    for &kc in kcs.iter().rev() {
        conn.xtest_fake_input(x11rb::protocol::xproto::KEY_RELEASE_EVENT, kc, 0, root, 0, 0, 0)
            .map_err(|e| format!("xtest key release failed: {e}"))?;
    }
    conn.flush().map_err(|e| format!("x11 flush failed: {e}"))
}
