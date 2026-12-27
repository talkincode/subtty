//! Pure-Rust Linux X11 screen capture, window enumeration, and XTEST input injection.
//!
//! Zero C/libX11 dynamic dependencies (`x11rb` speaks the X11 wire protocol directly),
//! keeping `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` 100% static binaries.

use super::{RawCapture, WindowInfo};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt, Window};
use x11rb::protocol::xtest::ConnectionExt as XtestExt;
use x11rb::rust_connection::RustConnection;

#[path = "linux_session.rs"]
mod session;

fn connect_x11() -> Result<(RustConnection, usize), String> {
    session::State::detect().check()?;
    let display = std::env::var("DISPLAY")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ":0".into());
    RustConnection::connect(Some(&display)).map_err(|e| {
        format!("X11 connect failed (run as the desktop user with DISPLAY and XAUTHORITY): {e}")
    })
}

#[path="linux_input.rs"]
pub(crate) mod input;
use input::connection as input_connection;

pub fn permissions() -> serde_json::Value {
    let capture = Capture::new().and_then(|mut c| c.grab());
    let input = input_connection();
    let mut status = serde_json::to_value(session::State::detect()).unwrap();
    status["extensions"] = serde_json::json!(capture.as_ref().ok().map(|(_, s)| s));
    status["capture_ready"] = capture.is_ok().into();
    status["input_ready"] = input.is_ok().into();
    status["display_pixels"] =
        serde_json::json!(capture.as_ref().ok().map(|(r, _)| [r.width, r.height]));
    status["capture_error"] = capture.err().into();
    status["input_error"] = input.err().into();
    status
}

pub fn active_window() -> String {
    connect_x11()
        .ok()
        .and_then(|(conn, n)| active_window_title(&conn, conn.setup().roots[n].root))
        .unwrap_or_default()
}

struct Pixels {
    bits: u8,
    pad: u8,
    lsb: bool,
    masks: [u32; 3],
}

impl Pixels {
    fn rgb(&self, data: &[u8], w: usize, h: usize) -> Result<Vec<u8>, String> {
        if !matches!(self.bits, 16 | 24 | 32)
            || !matches!(self.pad, 8 | 16 | 32)
            || w == 0
            || h == 0
        {
            return Err("X11 unsupported pixel format or empty screen".into());
        }
        let bytes = usize::from(self.bits / 8);
        let pad = usize::from(self.pad / 8);
        let stride = (w * bytes).next_multiple_of(pad);
        if data.len() < stride * h {
            return Err("X11 truncated image".into());
        }
        let shifts = self.masks.map(u32::trailing_zeros);
        if shifts.contains(&32) {
            return Err("X11 invalid visual masks".into());
        }
        if self.lsb && bytes == 4 && self.masks == [0xff0000, 0xff00, 0xff] {
            let mut rgb = vec![0; w * h * 3];
            if subtty_linux_pixels::bgra_to_rgb(data, stride as u32, &mut rgb, w as u32, h as u32) {
                return Ok(rgb);
            }
            for (dst, src) in rgb
                .as_chunks_mut::<3>()
                .0
                .iter_mut()
                .zip(data.as_chunks::<4>().0)
            {
                *dst = [src[2], src[1], src[0]];
            }
            return Ok(rgb);
        }
        let mut rgb = Vec::with_capacity(w * h * 3);
        for row in data[..stride * h].chunks_exact(stride) {
            let row = &row[..w * bytes];
            for px in row.chunks_exact(bytes) {
                let mut v = [0u8; 4];
                let value = if self.lsb {
                    v[..bytes].copy_from_slice(px);
                    u32::from_le_bytes(v)
                } else {
                    v[4 - bytes..].copy_from_slice(px);
                    u32::from_be_bytes(v)
                };
                for (&mask, shift) in self.masks.iter().zip(shifts) {
                    let max = u64::from(mask >> shift);
                    let c = u64::from((value & mask) >> shift);
                    rgb.push(((c * 255 + max / 2) / max) as u8);
                }
            }
        }
        Ok(rgb)
    }
}

#[path = "linux_native.rs"]
mod native;
pub(super) use native::Stats;
pub(super) struct Capture {
    pointer_events: bool,
    native: native::Native,
    guard: session::Guard,
    conn: RustConnection,
    root: Window,
    pixels: Pixels,
}
// XI2 raw motion fires even over child windows. XFixes covers cursor
// shape changes without pointer movement. Fall back to the short timeout
// when either subscription is unavailable.
fn watch_pointer(conn: &RustConnection, root: Window) -> Option<()> {
    use x11rb::protocol::{xfixes, xinput};
    xinput::xi_query_version(conn, 2, 0).ok()?.reply().ok()?;
    xfixes::select_cursor_input(conn, root, xfixes::CursorNotifyMask::DISPLAY_CURSOR)
        .ok()?.check().ok()?;
    xinput::xi_select_events(conn, root, &[xinput::EventMask {
        deviceid: 1, // XIAllMasterDevices
        mask: vec![xinput::XIEventMask::RAW_MOTION],
    }]).ok()?.check().ok()
}

impl Capture {
    pub(super) fn new() -> Result<Self, String> {
        use x11rb::protocol::xproto::{ImageOrder, VisualClass};
        let (conn, n) = connect_x11()?;
        let setup = conn.setup();
        let screen = &setup.roots[n];
        let root = screen.root;
        let visual = screen
            .allowed_depths
            .iter()
            .flat_map(|d| &d.visuals)
            .find(|v| v.visual_id == screen.root_visual && v.class == VisualClass::TRUE_COLOR)
            .ok_or("X11 requires a TrueColor visual")?;
        let format = setup
            .pixmap_formats
            .iter()
            .find(|f| f.depth == screen.root_depth)
            .ok_or("X11 missing root pixmap format")?;
        let pixels = Pixels {
            bits: format.bits_per_pixel,
            pad: format.scanline_pad,
            lsb: setup.image_byte_order == ImageOrder::LSB_FIRST,
            masks: [visual.red_mask, visual.green_mask, visual.blue_mask],
        };
        let native = native::Native::new(&conn, root);
        let pointer_events = native.can_watch_pointer()
            && std::env::var_os("SUBTTY_DISABLE_EVENT_BLOCK").is_none()
            && watch_pointer(&conn, root).is_some();
        Ok(Self {
            pointer_events,
            native,
            guard: session::Guard::new(),
            conn,
            root,
            pixels,
        })
    }
    // Only wait on a quiet stream. The timeout covers local pointer motion,
    // root geometry and a lost notification. Never consume the damage region
    // here: the next capture subtracts it exactly once.
    pub(super) fn target(&mut self,point:Option<(i16,i16)>,slow:bool){self.native.target=point;self.native.slow=slow;}
    pub(super) fn local_feedback(&mut self, active:bool) {
        self.native.local_feedback=active;
    }

    pub(super) fn wait_for_change(&mut self, pace: &super::pace::Pace, seen: u32, local: bool) -> bool {
        use rustix::event::{poll, PollFd, PollFlags};
        if !self.native.stats.damage || std::env::var_os("SUBTTY_DISABLE_XEVENTS").is_some() {
            return false;
        }
        let Some(input) = pace.input_fd(seen, local) else {
            return false;
        };
        let stats = &mut self.native.stats;
        stats.pointer_events = self.pointer_events;
        let ms = if local {
            stats.local_waits = stats.local_waits.saturating_add(1);
            if std::env::var_os("SUBTTY_DISABLE_ADAPTIVE_WAKE").is_some(){
                20
            } else if let Some(wait)=pace.local_wait(seen){wait
            } else if pace.applied(seen).is_some() {
                10
            } else {
                // Damage, input and session events still interrupt this wait.
                32
            }
        } else if self.pointer_events && self.guard.watching() {
            480
        } else {
            125
        };
        let timeout = std::time::Duration::from_millis(ms).try_into().unwrap();
        stats.event_waits = stats.event_waits.saturating_add(1);
        match self.conn.poll_for_event() {
            Ok(Some(x11rb::protocol::Event::DamageNotify(_))) => {
                stats.damage_wakes = stats.damage_wakes.saturating_add(1);
                return true;
            }
            Ok(Some(_)) => return true,
            Err(_) => return false,
            Ok(None) => {}
        }
        let mut fds = [
            PollFd::new(self.conn.stream(), PollFlags::IN),
            PollFd::new(input, PollFlags::IN),
            PollFd::new(input, PollFlags::IN),
        ];
        let count = if let Some(fd) = self.guard.fd() {
            fds[2] = PollFd::new(fd, PollFlags::IN);
            3
        } else {
            2
        };
        match poll(&mut fds[..count], Some(&timeout)) {
            Err(_) => return false,
            Ok(0) => {
                stats.idle_timeouts = stats.idle_timeouts.saturating_add(1);
                self.native.quiet_timeout = !local &&
                    std::env::var_os("SUBTTY_DISABLE_IDLE_COALESCE").is_none();
                return true;
            }
            Ok(_) => {}
        }
        if fds[1].revents().contains(PollFlags::IN) {
            stats.input_wakes = stats.input_wakes.saturating_add(1);
        }
        if fds[0].revents().contains(PollFlags::IN)
            && matches!(
                self.conn.poll_for_event(),
                Ok(Some(x11rb::protocol::Event::DamageNotify(_)))
            )
        {
            stats.damage_wakes = stats.damage_wakes.saturating_add(1);
        }
        true
    }
    pub(super) fn grab(&mut self) -> Result<(std::sync::Arc<RawCapture>, Stats), String> {
        self.guard.check()?;
        self.native.stats.session_watch = self.guard.watching();
        // The connection setup dimensions are stale after a RandR resize.
        let geom = self
            .conn
            .get_geometry(self.root)
            .map_err(|e| e.to_string())?
            .reply()
            .map_err(|e| e.to_string())?;
        let (w, h) = (geom.width, geom.height);
        self.native
            .update(&self.conn, self.root, &self.pixels, w, h)?;
        Ok((
            self.native.mirror.as_ref().unwrap().clone(),
            self.native.stats,
        ))
    }
}
pub(crate) fn capture_raw() -> Result<RawCapture, String> {
    let (raw, _) = Capture::new()?.grab()?;
    Ok(std::sync::Arc::unwrap_or_clone(raw))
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
        let Ok(geom_c) = conn.get_geometry(win) else {
            continue;
        };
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

fn map_xy(
    conn: &RustConnection,
    screen_num: usize,
    x: i32,
    y: i32,
    sw: Option<u16>,
    sh: Option<u16>,
) -> (i16, i16) {
    let screen = &conn.setup().roots[screen_num];
    let rw = screen.width_in_pixels as i64;
    let rh = screen.height_in_pixels as i64;
    let src_w = sw.map(|v| v as i64).filter(|&v| v > 0).unwrap_or(rw);
    let src_h = sh.map(|v| v as i64).filter(|&v| v > 0).unwrap_or(rh);
    let rx = ((x as i64 * rw) / src_w).clamp(0, rw - 1) as i16;
    let ry = ((y as i64 * rh) / src_h).clamp(0, rh - 1) as i16;
    input::point(rx,ry);
    (rx, ry)
}

// A flush only writes to the socket. Real Xorg can discard queued events when
// the short-lived client disconnects. Wait once per batch and surface errors.
fn finish_input(conn: &RustConnection) -> Result<(), String> {
    let start=std::time::Instant::now();
    let fence=conn.get_input_focus()
        .map_err(|e| format!("X11 input sync: {e}"))?;
    let sent=std::time::Instant::now();
    fence.reply()
        .map_err(|e| format!("X11 input sync: {e}"))?;
    let replied=std::time::Instant::now();
    while let Some(event) = conn
        .poll_for_event()
        .map_err(|e| format!("X11 input: {e}"))?
    {
        if let x11rb::protocol::Event::Error(err) = event {
            return Err(format!("X11 input rejected: {:?}", err.error_kind));
        }
    }
    input::synced(start,sent,replied);
    Ok(())
}

fn button_code(button: &str) -> Result<u8, String> {
    match button.to_ascii_lowercase().as_str() {
        "left" | "l" => Ok(1),
        "middle" | "m" => Ok(2),
        "right" | "r" => Ok(3),
        other => Err(format!("unknown mouse button '{other}'")),
    }
}

pub fn mouse_move(
    x: i32,
    y: i32,
    space_w: Option<u16>,
    space_h: Option<u16>,
) -> Result<(), String> {
    let (conn, screen_num) = input_connection()?;
    let root = conn.setup().roots[screen_num].root;
    let (rx, ry) = map_xy(&conn, screen_num, x, y, space_w, space_h);
    conn.xtest_fake_input(
        x11rb::protocol::xproto::MOTION_NOTIFY_EVENT,
        0,
        0,
        root,
        rx,
        ry,
        0,
    )
    .map_err(|e| format!("xtest motion failed: {e}"))?;
    finish_input(&conn)
}

pub fn mouse_click(
    x: i32,
    y: i32,
    button: &str,
    double: bool,
    space_w: Option<u16>,
    space_h: Option<u16>,
) -> Result<(), String> {
    let (conn, screen_num) = input_connection()?;
    let root = conn.setup().roots[screen_num].root;
    let (rx, ry) = map_xy(&conn, screen_num, x, y, space_w, space_h);
    let btn = button_code(button)?;
    conn.xtest_fake_input(
        x11rb::protocol::xproto::MOTION_NOTIFY_EVENT,
        0,
        0,
        root,
        rx,
        ry,
        0,
    )
    .map_err(|e| format!("xtest move failed: {e}"))?;
    let count = if double { 2 } else { 1 };
    for _ in 0..count {
        conn.xtest_fake_input(
            x11rb::protocol::xproto::BUTTON_PRESS_EVENT,
            btn,
            0,
            root,
            0,
            0,
            0,
        )
        .map_err(|e| format!("xtest press failed: {e}"))?;
        conn.xtest_fake_input(
            x11rb::protocol::xproto::BUTTON_RELEASE_EVENT,
            btn,
            0,
            root,
            0,
            0,
            0,
        )
        .map_err(|e| format!("xtest release failed: {e}"))?;
    }
    finish_input(&conn)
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
    let (conn, screen_num) = input_connection()?;
    let root = conn.setup().roots[screen_num].root;
    let (rx1, ry1) = map_xy(&conn, screen_num, x1, y1, space_w, space_h);
    let (rx2, ry2) = map_xy(&conn, screen_num, x2, y2, space_w, space_h);
    let btn = button_code(button)?;
    conn.xtest_fake_input(
        x11rb::protocol::xproto::MOTION_NOTIFY_EVENT,
        0,
        0,
        root,
        rx1,
        ry1,
        0,
    )
    .map_err(|e| format!("xtest move1 failed: {e}"))?;
    conn.xtest_fake_input(
        x11rb::protocol::xproto::BUTTON_PRESS_EVENT,
        btn,
        0,
        root,
        0,
        0,
        0,
    )
    .map_err(|e| format!("xtest press failed: {e}"))?;
    finish_input(&conn)?;
    std::thread::sleep(std::time::Duration::from_millis(25));
    conn.xtest_fake_input(
        x11rb::protocol::xproto::MOTION_NOTIFY_EVENT,
        0,
        0,
        root,
        rx2,
        ry2,
        0,
    )
    .map_err(|e| format!("xtest move2 failed: {e}"))?;
    conn.xtest_fake_input(
        x11rb::protocol::xproto::BUTTON_RELEASE_EVENT,
        btn,
        0,
        root,
        0,
        0,
        0,
    )
    .map_err(|e| format!("xtest release failed: {e}"))?;
    finish_input(&conn)
}

pub fn mouse_scroll(
    delta: i32,
    x: Option<i32>,
    y: Option<i32>,
    space_w: Option<u16>,
    space_h: Option<u16>,
) -> Result<(), String> {
    let (conn, screen_num) = input_connection()?;
    let root = conn.setup().roots[screen_num].root;
    if let (Some(px), Some(py)) = (x, y) {
        let (rx, ry) = map_xy(&conn, screen_num, px, py, space_w, space_h);
        conn.xtest_fake_input(
            x11rb::protocol::xproto::MOTION_NOTIFY_EVENT,
            0,
            0,
            root,
            rx,
            ry,
            0,
        )
        .map_err(|e| format!("xtest move failed: {e}"))?;
    }
    // X11 button 4 = scroll up, button 5 = scroll down
    let btn: u8 = if delta >= 0 { 4 } else { 5 };
    let steps = delta.unsigned_abs().clamp(1, 20);
    for _ in 0..steps {
        conn.xtest_fake_input(
            x11rb::protocol::xproto::BUTTON_PRESS_EVENT,
            btn,
            0,
            root,
            0,
            0,
            0,
        )
        .map_err(|e| format!("xtest scroll press failed: {e}"))?;
        conn.xtest_fake_input(
            x11rb::protocol::xproto::BUTTON_RELEASE_EVENT,
            btn,
            0,
            root,
            0,
            0,
            0,
        )
        .map_err(|e| format!("xtest scroll release failed: {e}"))?;
    }
    finish_input(&conn)
}

struct Keyboard {
    first: u8,
    map: x11rb::protocol::xproto::GetKeyboardMappingReply,
}
impl Keyboard {
    fn load(conn: &RustConnection) -> Result<Self, String> {
        let first = conn.setup().min_keycode;
        let count = conn.setup().max_keycode - first + 1;
        let map = conn
            .get_keyboard_mapping(first, count)
            .map_err(|e| format!("X11 keymap: {e}"))?
            .reply()
            .map_err(|e| format!("X11 keymap: {e}"))?;
        Ok(Self { first, map })
    }
    fn find(&self, sym: u32) -> Result<(u8, bool), String> {
        let per = usize::from(self.map.keysyms_per_keycode);
        if per > 0 {
            for (i, levels) in self.map.keysyms.chunks_exact(per).enumerate() {
                if let Some(j) = levels.iter().take(2).position(|v| *v == sym && sym != 0) {
                    return Ok((self.first + i as u8, j == 1));
                }
            }
        }
        Err(format!(
            "X11 active keyboard layout cannot type keysym 0x{sym:x}"
        ))
    }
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
        s if s.starts_with('f') && (2..=3).contains(&s.len()) => {
            let n: u32 = s[1..]
                .parse()
                .map_err(|_| format!("unknown key '{name}'"))?;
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

fn emit_keys(conn: &RustConnection, root: Window, keys: &[u8]) -> Result<(), String> {
    use x11rb::protocol::xproto::{KEY_PRESS_EVENT, KEY_RELEASE_EVENT};
    for (code, event) in keys
        .iter()
        .map(|k| (k, KEY_PRESS_EVENT))
        .chain(keys.iter().rev().map(|k| (k, KEY_RELEASE_EVENT)))
    {
        conn.xtest_fake_input(event, *code, 0, root, 0, 0, 0)
            .map_err(|e| format!("X11 key input failed: {e}"))?;
    }
    Ok(())
}

pub fn key_type(text: &str) -> Result<(), String> {
    let (conn, n) = input_connection()?;
    let root = conn.setup().roots[n].root;
    let map = Keyboard::load(&conn)?;
    // Resolve the whole string before emitting anything, so retries never duplicate a prefix.
    let keys: Vec<_> = text
        .replace("\r\n", "\n")
        .chars()
        .map(|c| {
            let sym = match c {
                '\n' | '\r' => 0xff0d,
                '\t' => 0xff09,
                c if (c as u32) <= 0xff => c as u32,
                c => 0x01000000 | c as u32,
            };
            map.find(sym)
        })
        .collect::<Result<_, _>>()?;
    let shift = if keys.iter().any(|k| k.1) {
        map.find(0xffe1)?.0
    } else {
        0
    };
    for (kc, shifted) in keys {
        if shifted {
            emit_keys(&conn, root, &[shift, kc])?
        } else {
            emit_keys(&conn, root, &[kc])?
        }
    }
    finish_input(&conn)
}

pub fn key_combo(combo: &str) -> Result<(), String> {
    let (conn, n) = input_connection()?;
    let map = Keyboard::load(&conn)?;
    let mut keys = Vec::new();
    let mut needs_shift = false;
    for part in combo
        .trim_end_matches('+')
        .split('+')
        .filter(|p| !p.is_empty())
    {
        let (key, shifted) = map.find(x11_keysym(part)?)?;
        needs_shift |= shifted;
        keys.push(key);
    }
    if combo.ends_with("++") || combo == "+" {
        let (key, shifted) = map.find(b'+' as u32)?;
        needs_shift |= shifted;
        keys.push(key);
    } else if keys.is_empty() || combo.ends_with('+') {
        return Err("X11 incomplete key combo".into());
    }
    if needs_shift {
        let shift = map.find(0xffe1)?.0;
        if !keys.contains(&shift) {
            keys.insert(0, shift)
        }
    }
    emit_keys(&conn, conn.setup().roots[n].root, &keys)?;
    finish_input(&conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn padded_565_rows_and_short_reply() {
        let p = Pixels {
            bits: 16,
            pad: 32,
            lsb: true,
            masks: [0xf800, 0x07e0, 31],
        };
        let data = [0, 248, 42, 42, 224, 7, 42, 42];
        assert_eq!(p.rgb(&data, 1, 2).unwrap(), [255, 0, 0, 0, 255, 0]);
        assert!(p.rgb(&data[..6], 1, 2).is_err());
    }
    #[test]
    fn packed_and_bgrx() {
        let mut p = Pixels {
            bits: 24,
            pad: 32,
            lsb: false,
            masks: [0xff0000, 0xff00, 0xff],
        };
        assert_eq!(p.rgb(&[1, 2, 3, 99], 1, 1).unwrap(), [1, 2, 3]);
        p.bits = 32;
        p.lsb = true;
        assert_eq!(p.rgb(&[3, 2, 1, 99], 1, 1).unwrap(), [1, 2, 3]);
        p.masks = [0x3ff00000, 0xffc00, 0x3ff];
        assert_eq!(
            p.rgb(&0x3ff80000u32.to_le_bytes(), 1, 1).unwrap(),
            [255, 128, 0]
        );
    }
    #[test]
    fn function_keys_and_literal_f() {
        assert_eq!(x11_keysym("f").unwrap(), 102);
        assert_eq!(x11_keysym("F12").unwrap(), 0xffc9);
        assert!(x11_keysym("F13").is_err());
    }
}
