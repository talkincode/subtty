//! Native macOS CoreGraphics screen capture, window enumeration, and CGEvent input injection.
//!
//! Zero external crates: links directly against Apple's CoreGraphics and CoreFoundation frameworks.
//! Requires "Screen Recording" (for capture) and "Accessibility" (for input) permissions in
//! System Settings -> Privacy & Security.

pub(super) mod access;
pub(crate) mod native;

use super::{RawCapture, WindowInfo};
use std::ffi::{c_char, c_void, CStr};
use std::ptr::null;

#[repr(C)]
#[derive(Copy, Clone, Debug)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

type CFTypeRef = *const c_void;
type CFArrayRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFStringRef = *const c_void;
type CFNumberRef = *const c_void;
type CFDataRef = *const c_void;
type CGImageRef = *const c_void;
type CGDataProviderRef = *const c_void;
type CGEventRef = *const c_void;
type CGEventSourceRef = *const c_void;
type CGDirectDisplayID = u32;

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT64_TYPE: isize = 4;
const K_CF_NUMBER_FLOAT64_TYPE: isize = 6;

const K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: u32 = 1 << 0;
const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;

const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
const K_CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
const K_CG_EVENT_RIGHT_MOUSE_DRAGGED: u32 = 7;
const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;
const K_CG_EVENT_OTHER_MOUSE_DRAGGED: u32 = 27;

const K_CG_MOUSE_BUTTON_LEFT: u32 = 0;
const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
const K_CG_MOUSE_BUTTON_CENTER: u32 = 2;

const K_CG_MOUSE_EVENT_CLICK_STATE: u32 = 1;
const K_CG_SCROLL_EVENT_UNIT_LINE: u32 = 1;
const K_CG_HID_EVENT_TAP: u32 = 0;

const K_CG_EVENT_FLAG_MASK_SHIFT: u64 = 0x0002_0000;
const K_CG_EVENT_FLAG_MASK_CONTROL: u64 = 0x0004_0000;
const K_CG_EVENT_FLAG_MASK_ALTERNATE: u64 = 0x0008_0000;
const K_CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(cf: CFTypeRef);
    fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
    fn CFDataGetLength(the_data: CFDataRef) -> isize;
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
    fn CGMainDisplayID() -> CGDirectDisplayID;
    fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
    fn CGDisplayCreateImage(display: CGDirectDisplayID) -> CGImageRef;
    fn CGImageRelease(image: CGImageRef);
    fn CGImageGetWidth(image: CGImageRef) -> usize;
    fn CGImageGetHeight(image: CGImageRef) -> usize;
    fn CGImageGetBytesPerRow(image: CGImageRef) -> usize;
    fn CGImageGetBitsPerPixel(image: CGImageRef) -> usize;
    fn CGImageGetDataProvider(image: CGImageRef) -> CGDataProviderRef;
    fn CGDataProviderCopyData(provider: CGDataProviderRef) -> CFDataRef;
    fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> CFArrayRef;

    fn CGEventCreateMouseEvent(
        source: CGEventSourceRef,
        mouse_type: u32,
        mouse_cursor_position: CGPoint,
        mouse_button: u32,
    ) -> CGEventRef;
    fn CGEventCreateScrollWheelEvent(
        source: CGEventSourceRef,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
    ) -> CGEventRef;
    fn CGEventCreateKeyboardEvent(
        source: CGEventSourceRef,
        virtual_key: u16,
        key_down: bool,
    ) -> CGEventRef;
    fn CGEventKeyboardSetUnicodeString(
        event: CGEventRef,
        string_length: usize,
        unicode_string: *const u16,
    );
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventSetIntegerValueField(event: CGEventRef, field: u32, value: i64);
    fn CGEventPost(tap: u32, event: CGEventRef);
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

pub fn active_window() -> String {
    list_windows()
        .ok()
        .and_then(|ws| ws.into_iter().find(|w| w.active).map(|w| w.title))
        .unwrap_or_default()
}

pub(crate) fn capture_raw() -> Result<RawCapture, String> {
    access::capture()?;
    let display = unsafe { CGMainDisplayID() };
    let bounds = unsafe { CGDisplayBounds(display) };
    let img = unsafe { CGDisplayCreateImage(display) };
    if img.is_null() {
        return Err(
            "CGDisplayCreateImage returned null (grant Screen Recording permission to subtty/terminal in System Settings -> Privacy & Security)".to_string(),
        );
    }

    let (w, h, rgb) = unsafe {
        let width = CGImageGetWidth(img);
        let height = CGImageGetHeight(img);
        let bpr = CGImageGetBytesPerRow(img);
        let bpp = CGImageGetBitsPerPixel(img);
        let provider = CGImageGetDataProvider(img);
        let data = CGDataProviderCopyData(provider);
        if data.is_null() || bpp < 32 {
            if !data.is_null() {
                CFRelease(data);
            }
            CGImageRelease(img);
            return Err("failed to read CoreGraphics pixel buffer".to_string());
        }
        let ptr = CFDataGetBytePtr(data);
        let len = CFDataGetLength(data) as usize;
        let slice = std::slice::from_raw_parts(ptr, len);

        let mut rgb = Vec::with_capacity(width * height * 3);
        for y in 0..height {
            let row = &slice[y * bpr..y * bpr + width * 4];
            for px in row.as_chunks::<4>().0 {
                // macOS display capture is BGRA8
                rgb.push(px[2]); // R
                rgb.push(px[1]); // G
                rgb.push(px[0]); // B
            }
        }
        CFRelease(data);
        CGImageRelease(img);
        (width as u16, height as u16, rgb)
    };

    let coord_scale_x = if bounds.size.width > 0.0 {
        w as f64 / bounds.size.width
    } else {
        1.0
    };
    let coord_scale_y = if bounds.size.height > 0.0 {
        h as f64 / bounds.size.height
    } else {
        1.0
    };

    Ok(RawCapture {
        rgb,
        width: w,
        height: h,
        origin_x: bounds.origin.x as i32,
        origin_y: bounds.origin.y as i32,
        coord_scale_x,
        coord_scale_y,
        active_window: None,
    })
}

pub fn list_windows() -> Result<Vec<WindowInfo>, String> {
    access::capture()?;
    let arr = unsafe {
        CGWindowListCopyWindowInfo(
            K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
            0,
        )
    };
    if arr.is_null() {
        return Ok(Vec::new());
    }
    let _guard = CfGuard(arr);

    let count = unsafe { CFArrayGetCount(arr) };
    let mut out = Vec::new();
    let k_owner = cf_str("kCGWindowOwnerName");
    let k_name = cf_str("kCGWindowName");
    let k_bounds = cf_str("kCGWindowBounds");
    let mut first_normal = true;

    for i in 0..count {
        let dict = unsafe { CFArrayGetValueAtIndex(arr, i) as CFDictionaryRef };
        if dict.is_null() {
            continue;
        }
        let layer = cf_dict_i64(dict, "kCGWindowLayer").unwrap_or(0);
        if layer != 0 {
            continue;
        }
        let wid = cf_dict_i64(dict, "kCGWindowNumber").unwrap_or(0) as u64;
        let owner = cf_to_string(unsafe { CFDictionaryGetValue(dict, k_owner.0) as CFStringRef })
            .unwrap_or_default();
        let name = cf_to_string(unsafe { CFDictionaryGetValue(dict, k_name.0) as CFStringRef })
            .unwrap_or_default();
        let title = match (owner.is_empty(), name.is_empty()) {
            (false, false) => format!("{owner} - {name}"),
            (false, true) => owner,
            (true, false) => name,
            (true, true) => continue,
        };
        let bdict = unsafe { CFDictionaryGetValue(dict, k_bounds.0) as CFDictionaryRef };
        if bdict.is_null() {
            continue;
        }
        let x = cf_dict_f64(bdict, "X").unwrap_or(0.0) as i32;
        let y = cf_dict_f64(bdict, "Y").unwrap_or(0.0) as i32;
        let width = cf_dict_f64(bdict, "Width").unwrap_or(0.0) as i32;
        let height = cf_dict_f64(bdict, "Height").unwrap_or(0.0) as i32;
        if width <= 1 || height <= 1 {
            continue;
        }
        let active = first_normal;
        first_normal = false;
        out.push(WindowInfo {
            hwnd: wid,
            title,
            x,
            y,
            width,
            height,
            active,
        });
    }
    Ok(out)
}

/// Map screenshot pixel `(x, y)` (in `space_w x space_h`) into macOS logical CGPoint space.
fn map_point(x: i32, y: i32, space_w: Option<u16>, space_h: Option<u16>) -> CGPoint {
    let display = unsafe { CGMainDisplayID() };
    let bounds = unsafe { CGDisplayBounds(display) };
    let space = match (space_w, space_h) {
        (Some(w), Some(h)) if w > 0 && h > 0 => (w as usize, h as usize),
        _ => access::pixels(display).unwrap_or((bounds.size.width as usize, bounds.size.height as usize)),
    };
    project(x, y, bounds, space)
}

fn project(x: i32, y: i32, bounds: CGRect, space: (usize, usize)) -> CGPoint {
    let axis = |v: i32, origin: f64, points: f64, pixels: usize| {
        origin + (v as f64 * points / pixels.max(1) as f64).clamp(0.0, (points - 1.0).max(0.0))
    };
    CGPoint {
        x: axis(x, bounds.origin.x, bounds.size.width, space.0),
        y: axis(y, bounds.origin.y, bounds.size.height, space.1),
    }
}

#[test]
fn retina_full_and_scaled_spaces_map_once() {
    let bounds = CGRect {
        origin: CGPoint { x: -1440.0, y: 20.0 },
        size: CGSize { width: 1440.0, height: 900.0 },
    };
    for (w, h) in [(2880, 1800), (2160, 1350), (1440, 900)] {
        let p = project(w / 2, h / 2, bounds, (w as usize, h as usize));
        assert_eq!((p.x, p.y), (-720.0, 470.0));
    }
    let p = project(-10, 1800, bounds, (2880, 1800));
    assert_eq!((p.x, p.y), (-1440.0, 919.0));
}

fn post_event(ev: CGEventRef) -> Result<(), String> {
    if ev.is_null() {
        return Err("CGEventCreate failed (check Accessibility permission)".to_string());
    }
    unsafe {
        CGEventPost(K_CG_HID_EVENT_TAP, ev);
        CFRelease(ev);
    }
    Ok(())
}

fn button_types(button: &str) -> Result<(u32, u32, u32, u32), String> {
    match button.to_ascii_lowercase().as_str() {
        "left" | "l" => Ok((
            K_CG_EVENT_LEFT_MOUSE_DOWN,
            K_CG_EVENT_LEFT_MOUSE_UP,
            K_CG_EVENT_LEFT_MOUSE_DRAGGED,
            K_CG_MOUSE_BUTTON_LEFT,
        )),
        "right" | "r" => Ok((
            K_CG_EVENT_RIGHT_MOUSE_DOWN,
            K_CG_EVENT_RIGHT_MOUSE_UP,
            K_CG_EVENT_RIGHT_MOUSE_DRAGGED,
            K_CG_MOUSE_BUTTON_RIGHT,
        )),
        "middle" | "m" => Ok((
            K_CG_EVENT_OTHER_MOUSE_DOWN,
            K_CG_EVENT_OTHER_MOUSE_UP,
            K_CG_EVENT_OTHER_MOUSE_DRAGGED,
            K_CG_MOUSE_BUTTON_CENTER,
        )),
        other => Err(format!("unknown mouse button '{other}'")),
    }
}

pub fn mouse_move(x: i32, y: i32, space_w: Option<u16>, space_h: Option<u16>) -> Result<(), String> {
    let pt = map_point(x, y, space_w, space_h);
    let ev = unsafe { CGEventCreateMouseEvent(null(), K_CG_EVENT_MOUSE_MOVED, pt, K_CG_MOUSE_BUTTON_LEFT) };
    post_event(ev)
}

pub fn mouse_click(
    x: i32,
    y: i32,
    button: &str,
    double: bool,
    space_w: Option<u16>,
    space_h: Option<u16>,
) -> Result<(), String> {
    let pt = map_point(x, y, space_w, space_h);
    let (down, up, _drag, btn) = button_types(button)?;
    let clicks = if double { 2 } else { 1 };
    for click_state in 1..=clicks {
        let ev_d = unsafe { CGEventCreateMouseEvent(null(), down, pt, btn) };
        if !ev_d.is_null() {
            unsafe { CGEventSetIntegerValueField(ev_d, K_CG_MOUSE_EVENT_CLICK_STATE, click_state) };
        }
        post_event(ev_d)?;
        let ev_u = unsafe { CGEventCreateMouseEvent(null(), up, pt, btn) };
        if !ev_u.is_null() {
            unsafe { CGEventSetIntegerValueField(ev_u, K_CG_MOUSE_EVENT_CLICK_STATE, click_state) };
        }
        post_event(ev_u)?;
    }
    Ok(())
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
    let p1 = map_point(x1, y1, space_w, space_h);
    let p2 = map_point(x2, y2, space_w, space_h);
    let (down, up, drag, btn) = button_types(button)?;
    post_event(unsafe { CGEventCreateMouseEvent(null(), down, p1, btn) })?;
    std::thread::sleep(std::time::Duration::from_millis(25));
    post_event(unsafe { CGEventCreateMouseEvent(null(), drag, p2, btn) })?;
    std::thread::sleep(std::time::Duration::from_millis(15));
    post_event(unsafe { CGEventCreateMouseEvent(null(), up, p2, btn) })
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
    let ev = unsafe { CGEventCreateScrollWheelEvent(null(), K_CG_SCROLL_EVENT_UNIT_LINE, 1, delta) };
    post_event(ev)
}

pub fn key_type(text: &str) -> Result<(), String> {
    for unit in text.encode_utf16() {
        let buf = [unit];
        let down = unsafe { CGEventCreateKeyboardEvent(null(), 0, true) };
        if !down.is_null() {
            unsafe { CGEventKeyboardSetUnicodeString(down, 1, buf.as_ptr()) };
        }
        post_event(down)?;
        let up = unsafe { CGEventCreateKeyboardEvent(null(), 0, false) };
        if !up.is_null() {
            unsafe { CGEventKeyboardSetUnicodeString(up, 1, buf.as_ptr()) };
        }
        post_event(up)?;
    }
    Ok(())
}

fn mac_keycode(name: &str) -> Result<u16, String> {
    let code = match name.trim().to_ascii_lowercase().as_str() {
        "a" => 0, "s" => 1, "d" => 2, "f" => 3, "h" => 4, "g" => 5, "z" => 6, "x" => 7,
        "c" => 8, "v" => 9, "b" => 11, "q" => 12, "w" => 13, "e" => 14, "r" => 15, "y" => 16,
        "t" => 17, "1" => 18, "2" => 19, "3" => 20, "4" => 21, "6" => 22, "5" => 23, "9" => 25,
        "7" => 26, "8" => 28, "0" => 29, "o" => 31, "u" => 32, "i" => 34, "p" => 35,
        "enter" | "return" => 36, "l" => 37, "j" => 38, "k" => 40, "n" => 45, "m" => 46,
        "tab" => 48, "space" => 49, "backspace" | "bs" => 51, "esc" | "escape" => 53,
        "delete" | "del" => 117, "home" => 115, "end" => 119, "pageup" | "pgup" => 116,
        "pagedown" | "pgdn" => 121, "left" | "arrowleft" => 123, "right" | "arrowright" => 124,
        "down" | "arrowdown" => 125, "up" | "arrowup" => 126,
        "f1" => 122, "f2" => 120, "f3" => 99, "f4" => 118, "f5" => 96, "f6" => 97,
        "f7" => 98, "f8" => 100, "f9" => 101, "f10" => 109, "f11" => 103, "f12" => 111,
        other => return Err(format!("unknown macOS key '{other}'")),
    };
    Ok(code)
}

pub fn key_combo(combo: &str) -> Result<(), String> {
    let mut flags: u64 = 0;
    let mut main_key: Option<u16> = None;

    for part in combo.split('+').filter(|s| !s.trim().is_empty()) {
        match part.trim().to_ascii_lowercase().as_str() {
            "ctrl" | "control" => flags |= K_CG_EVENT_FLAG_MASK_CONTROL,
            "shift" => flags |= K_CG_EVENT_FLAG_MASK_SHIFT,
            "alt" | "option" => flags |= K_CG_EVENT_FLAG_MASK_ALTERNATE,
            "cmd" | "command" | "meta" | "win" | "super" => flags |= K_CG_EVENT_FLAG_MASK_COMMAND,
            other => main_key = Some(mac_keycode(other)?),
        }
    }

    let vk = main_key.unwrap_or(55); // 55 = kVK_Command if only modifier pressed
    let down = unsafe { CGEventCreateKeyboardEvent(null(), vk, true) };
    if !down.is_null() && flags != 0 {
        unsafe { CGEventSetFlags(down, flags) };
    }
    post_event(down)?;
    let up = unsafe { CGEventCreateKeyboardEvent(null(), vk, false) };
    if !up.is_null() && flags != 0 {
        unsafe { CGEventSetFlags(up, flags) };
    }
    post_event(up)
}
