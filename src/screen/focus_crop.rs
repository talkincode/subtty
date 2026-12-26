//! Cross-platform window focus, window bounds lookup, and RGB24 region cropping.
//!
//! Designed for `--window <hwnd>` cropped screenshots and explicit window activation
//! before GUI interaction, with zero extra crate dependencies across Windows
//! (`windows-sys`), macOS (CoreGraphics + System Events), and Linux X11 (`x11rb`).

fn use_stub() -> bool {
    std::env::var("SUBTTY_SCREEN_STUB").as_deref() == Ok("1")
}

/// Crop an RGB24 buffer (`src_w x src_h`, 3 bytes per pixel) to the rectangle
/// `(x, y, w, h)` in buffer pixel coordinates.
///
/// Coordinates extending outside `[0, src_w) x [0, src_h)` (for example maximized
/// Windows windows with negative DWM resize borders such as `-8, -8`, or windows
/// partially dragged off-screen) are clamped to the image intersection.
///
/// Returns `(cropped_rgb, cropped_w, cropped_h)` or an error if the buffer size
/// does not match `src_w * src_h * 3`, `w == 0 || h == 0`, or the requested region
/// does not intersect the source image at all.
///
/// Note: for multi-monitor virtual desktops with a non-zero `(origin_x, origin_y)`,
/// callers should translate window coordinates by `(win_x - origin_x, win_y - origin_y)`
/// before invoking `crop_rgb`.
pub fn crop_rgb(
    src: &[u8],
    src_w: u16,
    src_h: u16,
    x: i32,
    y: i32,
    w: u16,
    h: u16,
) -> Result<(Vec<u8>, u16, u16), String> {
    if src_w == 0 || src_h == 0 {
        return Err(format!("invalid source image dimensions {src_w}x{src_h}"));
    }
    let expected = (src_w as usize)
        .checked_mul(src_h as usize)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| "source RGB24 dimensions overflow".to_string())?;
    if src.len() != expected {
        return Err(format!(
            "invalid RGB24 buffer length: got {}, expected {} ({src_w}x{src_h}x3)",
            src.len(),
            expected
        ));
    }
    if w == 0 || h == 0 {
        return Err(format!("crop dimensions must be > 0 (got {w}x{h})"));
    }

    let sw = src_w as i64;
    let sh = src_h as i64;
    let req_x0 = x as i64;
    let req_y0 = y as i64;
    let req_x1 = req_x0 + w as i64;
    let req_y1 = req_y0 + h as i64;

    let cx0 = req_x0.clamp(0, sw);
    let cy0 = req_y0.clamp(0, sh);
    let cx1 = req_x1.clamp(0, sw);
    let cy1 = req_y1.clamp(0, sh);

    if cx1 <= cx0 || cy1 <= cy0 {
        return Err(format!(
            "crop region ({x},{y} {w}x{h}) lies completely outside image bounds ({src_w}x{src_h})"
        ));
    }

    let out_w = (cx1 - cx0) as u16;
    let out_h = (cy1 - cy0) as u16;
    let src_stride = src_w as usize * 3;
    let row_bytes = out_w as usize * 3;
    let x_off = cx0 as usize * 3;

    let mut dst = Vec::with_capacity(row_bytes * out_h as usize);
    for row in cy0 as usize..cy1 as usize {
        let start = row * src_stride + x_off;
        dst.extend_from_slice(&src[start..start + row_bytes]);
    }

    Ok((dst, out_w, out_h))
}

fn stub_focus_window(hwnd: u64) -> Result<(), String> {
    if hwnd == 0 {
        return Err("invalid window handle 0".to_string());
    }
    if hwnd == 1 {
        Ok(())
    } else {
        Err(format!("stub window {hwnd} not found (available: 1)"))
    }
}

fn stub_window_bounds(hwnd: u64) -> Result<(i32, i32, u16, u16), String> {
    if hwnd == 0 {
        return Err("invalid window handle 0".to_string());
    }
    if hwnd == 1 {
        Ok((0, 0, 320, 180))
    } else {
        Err(format!("stub window {hwnd} not found (available: 1)"))
    }
}

/// Restore (if minimized) and bring the target window handle to the foreground.
pub fn focus_window(hwnd: u64) -> Result<(), String> {
    if hwnd == 0 {
        return Err("invalid window handle 0".to_string());
    }
    if use_stub() {
        return stub_focus_window(hwnd);
    }
    platform::focus_window(hwnd)
}

/// Return the outer bounding rectangle `(x, y, width, height)` of the given window handle.
///
/// Platform notes:
/// - Windows: physical virtual-screen pixels via DPI-aware `GetWindowRect`.
/// - macOS: CoreGraphics logical coordinates via `CGWindowListCopyWindowInfo`
///   (matching `macos::list_windows()` and `CGDisplayBounds`; scale by display
///   backing factor if cropping a Retina `CGDisplayCreateImage` buffer).
/// - Linux X11: root-relative pixels via `get_geometry` + `translate_coordinates`.
pub fn get_window_bounds(hwnd: u64) -> Result<(i32, i32, u16, u16), String> {
    if hwnd == 0 {
        return Err("invalid window handle 0".to_string());
    }
    if use_stub() {
        return stub_window_bounds(hwnd);
    }
    platform::get_window_bounds(hwnd)
}

#[cfg(windows)]
mod platform {
    use std::ptr::null_mut;
    use std::sync::Once;
    use windows_sys::Win32::Foundation::{HWND, RECT};
    use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows_sys::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, GetForegroundWindow, GetWindowRect, GetWindowThreadProcessId, IsIconic,
        IsWindow, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    static DPI_INIT: Once = Once::new();

    fn ensure_dpi_aware() {
        DPI_INIT.call_once(|| unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        });
    }

    pub fn focus_window(hwnd: u64) -> Result<(), String> {
        ensure_dpi_aware();
        let h = hwnd as usize as HWND;
        unsafe {
            if IsWindow(h) == 0 {
                return Err(format!("window 0x{hwnd:x} does not exist"));
            }

            if IsIconic(h) != 0 {
                ShowWindow(h, SW_RESTORE);
            } else {
                ShowWindow(h, SW_SHOW);
            }
            let _ = BringWindowToTop(h);
            let mut fg_ok = SetForegroundWindow(h);

            // Windows foreground lock can reject SetForegroundWindow from a non-foreground
            // helper thread; temporarily attach input queues to the foreground/target threads.
            if fg_ok == 0 && GetForegroundWindow() != h {
                let fg = GetForegroundWindow();
                let fg_tid = if !fg.is_null() {
                    GetWindowThreadProcessId(fg, null_mut())
                } else {
                    0
                };
                let target_tid = GetWindowThreadProcessId(h, null_mut());
                let cur_tid = GetCurrentThreadId();

                let attached_fg = fg_tid != 0
                    && fg_tid != cur_tid
                    && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
                let attached_target = target_tid != 0
                    && target_tid != cur_tid
                    && target_tid != fg_tid
                    && AttachThreadInput(cur_tid, target_tid, 1) != 0;

                if IsIconic(h) != 0 {
                    ShowWindow(h, SW_RESTORE);
                }
                let _ = BringWindowToTop(h);
                fg_ok = SetForegroundWindow(h);

                if attached_target {
                    let _ = AttachThreadInput(cur_tid, target_tid, 0);
                }
                if attached_fg {
                    let _ = AttachThreadInput(cur_tid, fg_tid, 0);
                }
            }

            if fg_ok == 0 && GetForegroundWindow() != h {
                return Err(format!(
                    "SetForegroundWindow(0x{hwnd:x}) failed (desktop may be locked, elevated UAC, or foreground lock active)"
                ));
            }
        }
        Ok(())
    }

    pub fn get_window_bounds(hwnd: u64) -> Result<(i32, i32, u16, u16), String> {
        ensure_dpi_aware();
        let h = hwnd as usize as HWND;
        unsafe {
            if IsWindow(h) == 0 {
                return Err(format!("window 0x{hwnd:x} does not exist"));
            }
            let mut rect: RECT = std::mem::zeroed();
            if GetWindowRect(h, &mut rect) == 0 {
                return Err(format!("GetWindowRect(0x{hwnd:x}) failed"));
            }
            let w = rect.right - rect.left;
            let h_px = rect.bottom - rect.top;
            if w <= 0 || h_px <= 0 {
                return Err(format!(
                    "window 0x{hwnd:x} has empty bounds ({w}x{h_px}); it may be minimized or hidden"
                ));
            }
            let w_u16 = u16::try_from(w)
                .map_err(|_| format!("window 0x{hwnd:x} width {w} exceeds u16::MAX"))?;
            let h_u16 = u16::try_from(h_px)
                .map_err(|_| format!("window 0x{hwnd:x} height {h_px} exceeds u16::MAX"))?;
            Ok((rect.left, rect.top, w_u16, h_u16))
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::{c_char, c_void, CStr};
    use std::process::Command;
    use std::ptr::null;

    type CFTypeRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFNumberRef = *const c_void;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: isize = 4;
    const K_CF_NUMBER_FLOAT64_TYPE: isize = 6;
    const K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW: u32 = 1 << 3;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(cf: CFTypeRef);
        fn CFArrayGetCount(the_array: CFArrayRef) -> isize;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: isize) -> *const c_void;
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
        fn CFStringCreateWithBytes(
            alloc: CFTypeRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFNumberGetValue(number: CFNumberRef, the_type: isize, value_ptr: *mut c_void) -> u8;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> CFArrayRef;
    }

    struct CfGuard(CFTypeRef);
    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_str(s: &str) -> CfGuard {
        let r = unsafe {
            CFStringCreateWithBytes(
                null(),
                s.as_ptr(),
                s.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        CfGuard(r)
    }

    fn cf_to_string(s: CFStringRef) -> Option<String> {
        if s.is_null() {
            return None;
        }
        let mut buf = [0u8; 512];
        let ok = unsafe {
            CFStringGetCString(
                s,
                buf.as_mut_ptr() as *mut c_char,
                buf.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
        Some(cstr.to_string_lossy().into_owned())
    }

    fn cf_dict_i64(dict: CFDictionaryRef, key: &str) -> Option<i64> {
        let k = cf_str(key);
        let val = unsafe { CFDictionaryGetValue(dict, k.0) };
        if val.is_null() {
            return None;
        }
        let mut out: i64 = 0;
        let ok = unsafe {
            CFNumberGetValue(
                val as CFNumberRef,
                K_CF_NUMBER_SINT64_TYPE,
                &mut out as *mut i64 as *mut c_void,
            )
        };
        if ok != 0 {
            Some(out)
        } else {
            None
        }
    }

    fn cf_dict_f64(dict: CFDictionaryRef, key: &str) -> Option<f64> {
        let k = cf_str(key);
        let val = unsafe { CFDictionaryGetValue(dict, k.0) };
        if val.is_null() {
            return None;
        }
        let mut out: f64 = 0.0;
        let ok = unsafe {
            CFNumberGetValue(
                val as CFNumberRef,
                K_CF_NUMBER_FLOAT64_TYPE,
                &mut out as *mut f64 as *mut c_void,
            )
        };
        if ok != 0 {
            Some(out)
        } else {
            None
        }
    }

    struct MacWindowRecord {
        owner_pid: i64,
        name: String,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    }

    fn lookup_window(hwnd: u64) -> Result<MacWindowRecord, String> {
        let wid = u32::try_from(hwnd)
            .map_err(|_| format!("invalid macOS CGWindowID {hwnd} (exceeds u32::MAX)"))?;
        let arr = unsafe {
            CGWindowListCopyWindowInfo(K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW, wid)
        };
        if arr.is_null() {
            return Err(format!("macOS window {hwnd} not found"));
        }
        let _guard = CfGuard(arr);

        let count = unsafe { CFArrayGetCount(arr) };
        let k_name = cf_str("kCGWindowName");
        let k_bounds = cf_str("kCGWindowBounds");

        for i in 0..count {
            let dict = unsafe { CFArrayGetValueAtIndex(arr, i) as CFDictionaryRef };
            if dict.is_null() {
                continue;
            }
            if cf_dict_i64(dict, "kCGWindowNumber") != Some(wid as i64) {
                continue;
            }
            let owner_pid = cf_dict_i64(dict, "kCGWindowOwnerPID").unwrap_or(0);
            let name = cf_to_string(unsafe { CFDictionaryGetValue(dict, k_name.0) as CFStringRef })
                .unwrap_or_default();
            let bdict = unsafe { CFDictionaryGetValue(dict, k_bounds.0) as CFDictionaryRef };
            if bdict.is_null() {
                return Err(format!("macOS window {hwnd} has no kCGWindowBounds"));
            }
            let x = cf_dict_f64(bdict, "X").unwrap_or(0.0).round() as i32;
            let y = cf_dict_f64(bdict, "Y").unwrap_or(0.0).round() as i32;
            let width = cf_dict_f64(bdict, "Width").unwrap_or(0.0).round() as i32;
            let height = cf_dict_f64(bdict, "Height").unwrap_or(0.0).round() as i32;

            return Ok(MacWindowRecord {
                owner_pid,
                name,
                x,
                y,
                width,
                height,
            });
        }
        Err(format!("macOS window {hwnd} not found"))
    }

    pub fn focus_window(hwnd: u64) -> Result<(), String> {
        let win = lookup_window(hwnd)?;
        if win.owner_pid <= 0 {
            return Err(format!("macOS window {hwnd} has no valid owner PID"));
        }

        const SCRIPT: &str = r#"on run argv
    set targetPid to (item 1 of argv) as integer
    set targetName to item 2 of argv
    tell application "System Events"
        set procs to (every application process whose unix id is targetPid)
        if (count of procs) is 0 then error "process not found"
        set targetProc to item 1 of procs
        set frontmost of targetProc to true
        if targetName is not "" then
            try
                perform action "AXRaise" of (first window of targetProc whose name is targetName)
            end try
        end if
    end tell
end run"#;

        let out = Command::new("osascript")
            .arg("-e")
            .arg(SCRIPT)
            .arg("--")
            .arg(win.owner_pid.to_string())
            .arg(&win.name)
            .output()
            .map_err(|e| format!("failed to spawn osascript to focus macOS window {hwnd}: {e}"))?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!(
                "macOS focus_window({hwnd}) failed (grant Accessibility/Automation permission in System Settings -> Privacy & Security): {stderr}"
            ));
        }
        Ok(())
    }

    pub fn get_window_bounds(hwnd: u64) -> Result<(i32, i32, u16, u16), String> {
        let win = lookup_window(hwnd)?;
        if win.width <= 0 || win.height <= 0 {
            return Err(format!(
                "macOS window {hwnd} has empty bounds ({}x{})",
                win.width, win.height
            ));
        }
        let w_u16 = u16::try_from(win.width)
            .map_err(|_| format!("macOS window {hwnd} width {} exceeds u16::MAX", win.width))?;
        let h_u16 = u16::try_from(win.height)
            .map_err(|_| format!("macOS window {hwnd} height {} exceeds u16::MAX", win.height))?;
        Ok((win.x, win.y, w_u16, h_u16))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{
        ClientMessageEvent, ConfigureWindowAux, ConnectionExt, EventMask, InputFocus, StackMode,
        Window,
    };
    use x11rb::rust_connection::RustConnection;

    fn connect_x11() -> Result<(RustConnection, usize), String> {
        let display = std::env::var("DISPLAY").ok().filter(|s| !s.is_empty());
        let res = match display.as_deref() {
            Some(d) => RustConnection::connect(Some(d)),
            None => RustConnection::connect(Some(":0")),
        };
        res.map_err(|e| {
            format!("X11 connect failed (set DISPLAY / XAUTHORITY for an active X11 desktop): {e}")
        })
    }

    fn intern(conn: &RustConnection, name: &str) -> Result<u32, String> {
        conn.intern_atom(false, name.as_bytes())
            .map_err(|e| format!("X11 intern_atom({name}) send failed: {e}"))?
            .reply()
            .map_err(|e| format!("X11 intern_atom({name}) reply failed: {e}"))
            .map(|r| r.atom)
    }

    pub fn focus_window(hwnd: u64) -> Result<(), String> {
        let win = u32::try_from(hwnd)
            .map_err(|_| format!("invalid X11 window id {hwnd} (exceeds u32::MAX)"))?
            as Window;
        let (conn, screen_num) = connect_x11()?;
        let root = conn.setup().roots[screen_num].root;

        // Verify target window exists before sending activation messages.
        conn.get_geometry(win)
            .map_err(|e| format!("X11 get_geometry(0x{win:x}) send failed: {e}"))?
            .reply()
            .map_err(|e| format!("X11 window 0x{win:x} does not exist: {e}"))?;

        let net_active_window = intern(&conn, "_NET_ACTIVE_WINDOW")?;
        // EWMH _NET_ACTIVE_WINDOW ClientMessage: data32 = [source_indication(2=pager), timestamp, active_window, 0, 0]
        let ev = ClientMessageEvent::new(
            32,
            win,
            net_active_window,
            [2u32, x11rb::CURRENT_TIME, 0, 0, 0],
        );
        conn.send_event(
            false,
            root,
            EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
            ev,
        )
        .map_err(|e| format!("X11 send_event(_NET_ACTIVE_WINDOW) failed: {e}"))?;

        // Best-effort map/raise + direct set_input_focus for minimal WMs without EWMH support.
        let _ = conn.map_window(win);
        let _ = conn.configure_window(win, &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE));
        conn.set_input_focus(InputFocus::PARENT, win, x11rb::CURRENT_TIME)
            .map_err(|e| format!("X11 set_input_focus(0x{win:x}) failed: {e}"))?;
        conn.flush()
            .map_err(|e| format!("X11 flush failed: {e}"))
    }

    pub fn get_window_bounds(hwnd: u64) -> Result<(i32, i32, u16, u16), String> {
        let win = u32::try_from(hwnd)
            .map_err(|_| format!("invalid X11 window id {hwnd} (exceeds u32::MAX)"))?
            as Window;
        let (conn, screen_num) = connect_x11()?;
        let root = conn.setup().roots[screen_num].root;

        let geom = conn
            .get_geometry(win)
            .map_err(|e| format!("X11 get_geometry(0x{win:x}) send failed: {e}"))?
            .reply()
            .map_err(|e| format!("X11 window 0x{win:x} get_geometry failed: {e}"))?;

        if geom.width == 0 || geom.height == 0 {
            return Err(format!(
                "X11 window 0x{win:x} has empty bounds ({}x{})",
                geom.width, geom.height
            ));
        }

        let (x, y) = conn
            .translate_coordinates(win, root, 0, 0)
            .ok()
            .and_then(|c| c.reply().ok())
            .map(|r| (r.dst_x as i32, r.dst_y as i32))
            .unwrap_or((geom.x as i32, geom.y as i32));

        Ok((x, y, geom.width, geom.height))
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod platform {
    pub fn focus_window(_hwnd: u64) -> Result<(), String> {
        Err("focus_window is not supported on this platform".to_string())
    }

    pub fn get_window_bounds(_hwnd: u64) -> Result<(i32, i32, u16, u16), String> {
        Err("get_window_bounds is not supported on this platform".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a deterministic `w x h` RGB24 image where pixel `(x, y)` has RGB = `(x, y, x ^ y)`.
    fn make_test_rgb(w: u16, h: u16) -> Vec<u8> {
        let mut buf = Vec::with_capacity(w as usize * h as usize * 3);
        for y in 0..h {
            for x in 0..w {
                buf.push((x & 0xff) as u8);
                buf.push((y & 0xff) as u8);
                buf.push(((x ^ y) & 0xff) as u8);
            }
        }
        buf
    }

    #[test]
    fn crop_rgb_interior_exact_pixels() {
        let img = make_test_rgb(10, 8);
        let (out, ow, oh) = crop_rgb(&img, 10, 8, 3, 2, 4, 3).unwrap();
        assert_eq!((ow, oh), (4, 3));
        assert_eq!(out.len(), 4 * 3 * 3);
        for dy in 0..3u16 {
            for dx in 0..4u16 {
                let idx = (dy as usize * 4 + dx as usize) * 3;
                let sx = 3 + dx;
                let sy = 2 + dy;
                assert_eq!(&out[idx..idx + 3], &[sx as u8, sy as u8, (sx ^ sy) as u8]);
            }
        }
    }

    #[test]
    fn crop_rgb_full_image_identity() {
        let img = make_test_rgb(6, 5);
        let (out, ow, oh) = crop_rgb(&img, 6, 5, 0, 0, 6, 5).unwrap();
        assert_eq!((ow, oh), (6, 5));
        assert_eq!(out, img);
    }

    #[test]
    fn crop_rgb_clamps_negative_origin_and_right_bottom_overflow() {
        let img = make_test_rgb(10, 8);
        // Simulates a maximized Windows window with (-2, -3) border extending past (10, 8).
        let (out, ow, oh) = crop_rgb(&img, 10, 8, -2, -3, 15, 14).unwrap();
        assert_eq!((ow, oh), (10, 8));
        assert_eq!(out, img);

        // Partially off top-left: [-2, 3) x [-1, 2) -> clamped to [0, 3) x [0, 2) = 3x2
        let (tl, tlw, tlh) = crop_rgb(&img, 10, 8, -2, -1, 5, 3).unwrap();
        assert_eq!((tlw, tlh), (3, 2));
        assert_eq!(&tl[0..3], &[0, 0, 0]);
        let last_off = (tlw as usize * (tlh as usize - 1) + (tlw as usize - 1)) * 3;
        assert_eq!(&tl[last_off..last_off + 3], &[2, 1, 2 ^ 1]);

        // Partially off bottom-right: [7, 13) x [6, 12) -> clamped to [7, 10) x [6, 8) = 3x2
        let (br, brw, brh) = crop_rgb(&img, 10, 8, 7, 6, 6, 6).unwrap();
        assert_eq!((brw, brh), (3, 2));
        assert_eq!(&br[0..3], &[7, 6, 7 ^ 6]);
        let br_last = (brw as usize * (brh as usize - 1) + (brw as usize - 1)) * 3;
        assert_eq!(&br[br_last..br_last + 3], &[9, 7, 9 ^ 7]);
    }

    #[test]
    fn crop_rgb_rejects_out_of_bounds_and_invalid_inputs() {
        let img = make_test_rgb(10, 8);
        assert!(crop_rgb(&img, 10, 8, -10, 0, 5, 5).is_err());
        assert!(crop_rgb(&img, 10, 8, 10, 0, 5, 5).is_err());
        assert!(crop_rgb(&img, 10, 8, 0, -5, 5, 5).is_err());
        assert!(crop_rgb(&img, 10, 8, 0, 8, 5, 5).is_err());
        assert!(crop_rgb(&img, 10, 8, 0, 0, 0, 5).is_err());
        assert!(crop_rgb(&img, 10, 8, 0, 0, 5, 0).is_err());
        assert!(crop_rgb(&img, 0, 8, 0, 0, 1, 1).is_err());
        assert!(crop_rgb(&img[..10], 10, 8, 0, 0, 2, 2).is_err());
    }

    #[test]
    fn reject_zero_hwnd_and_stub_helpers() {
        assert!(focus_window(0).is_err());
        assert!(get_window_bounds(0).is_err());
        assert!(stub_focus_window(1).is_ok());
        assert!(stub_focus_window(0).is_err());
        assert!(stub_focus_window(999).is_err());
        assert_eq!(stub_window_bounds(1).unwrap(), (0, 0, 320, 180));
        assert!(stub_window_bounds(0).is_err());
        assert!(stub_window_bounds(999).is_err());
    }
}
