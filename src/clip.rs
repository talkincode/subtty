//! Cross-platform clipboard read/write (`clip_get` / `clip_set`).
//!
//! - **Windows**: Native Win32 Unicode clipboard (`OpenClipboard` / `GetClipboardData(CF_UNICODETEXT)` /
//!   `SetClipboardData(CF_UNICODETEXT, ...)` via `windows-sys`, requiring features
//!   `Win32_System_DataExchange` and `Win32_System_Memory`).
//!   *Session 0 note*: When `subtty` runs as a Windows Service in Session 0, Win32 Session 0
//!   Isolation separates the service's window station clipboard from the active interactive desktop
//!   (`winsta0\default`). Clipboard operations on Windows Services should therefore be proxied
//!   through the Session 1+ `screen-helper` process (`crate::screen::session0::Session1Helper`).
//! - **macOS**: `pbpaste` / `pbcopy`.
//! - **Linux / Unix**: tries `wl-paste`/`wl-copy` (Wayland), then `xclip -o/-i -selection clipboard`,
//!   then `xsel -ob/-ib` (X11).

/// Read the current Unicode text content of the system clipboard.
pub fn clip_get() -> Result<String, String> {
    #[cfg(windows)]
    {
        win_clip::get()
    }
    #[cfg(target_os = "macos")]
    {
        macos_clip::get()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_clip::get()
    }
    #[cfg(not(any(windows, unix)))]
    {
        Err("clipboard is not supported on this platform".to_string())
    }
}

/// Replace the system clipboard content with the given UTF-8 text.
pub fn clip_set(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_clip::set(text)
    }
    #[cfg(target_os = "macos")]
    {
        macos_clip::set(text)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_clip::set(text)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = text;
        Err("clipboard is not supported on this platform".to_string())
    }
}

/// Encode UTF-8 text as NUL-terminated UTF-16 code units (used by Windows `CF_UNICODETEXT`).
#[cfg(any(windows, test))]
fn encode_utf16_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0u16)).collect()
}

/// Decode a bounded UTF-16 slice up to the first NUL terminator into a UTF-8 `String`.
#[cfg(any(windows, test))]
fn decode_utf16_nul(units: &[u16]) -> String {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

#[cfg(windows)]
mod win_clip {
    use super::{decode_utf16_nul, encode_utf16_nul};
    use std::ptr::null_mut;
    use std::thread;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{GetLastError, GlobalFree, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable,
        OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
    };

    // Standard Win32 CF_UNICODETEXT = 13 (avoids pulling in the large Win32_System_Ole feature).
    const CF_UNICODETEXT: u32 = 13;

    fn win_err(ctx: &str) -> String {
        let code = unsafe { GetLastError() };
        format!("{ctx} failed (win32 error {code})")
    }

    struct ClipboardGuard;

    impl ClipboardGuard {
        fn open() -> Result<Self, String> {
            // Another process (e.g. RDP or clipboard manager) may transiently hold the clipboard.
            for attempt in 0..8 {
                if unsafe { OpenClipboard(null_mut()) } != 0 {
                    return Ok(Self);
                }
                if attempt < 7 {
                    thread::sleep(Duration::from_millis(15));
                }
            }
            Err(win_err("OpenClipboard"))
        }
    }

    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                CloseClipboard();
            }
        }
    }

    struct GlobalLockGuard {
        handle: HGLOBAL,
        ptr: *mut core::ffi::c_void,
    }

    impl GlobalLockGuard {
        unsafe fn lock(handle: HGLOBAL) -> Result<Self, String> {
            let ptr = GlobalLock(handle);
            if ptr.is_null() {
                return Err(win_err("GlobalLock"));
            }
            Ok(Self { handle, ptr })
        }
    }

    impl Drop for GlobalLockGuard {
        fn drop(&mut self) {
            unsafe {
                GlobalUnlock(self.handle);
            }
        }
    }

    pub fn get() -> Result<String, String> {
        let _guard = ClipboardGuard::open()?;
        unsafe {
            if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
                return Ok(String::new());
            }
            let h_mem = GetClipboardData(CF_UNICODETEXT);
            if h_mem.is_null() {
                let code = GetLastError();
                if code == 0 {
                    return Ok(String::new());
                }
                return Err(format!("GetClipboardData failed (win32 error {code})"));
            }

            let byte_size = GlobalSize(h_mem);
            let max_units = byte_size / std::mem::size_of::<u16>();
            if max_units == 0 {
                return Ok(String::new());
            }

            let lock = GlobalLockGuard::lock(h_mem)?;
            let units = std::slice::from_raw_parts(lock.ptr as *const u16, max_units);
            Ok(decode_utf16_nul(units))
        }
    }

    pub fn set(text: &str) -> Result<(), String> {
        let utf16 = encode_utf16_nul(text);
        let bytes = utf16
            .len()
            .checked_mul(std::mem::size_of::<u16>())
            .ok_or_else(|| "clipboard text too large".to_string())?;

        let _guard = ClipboardGuard::open()?;
        unsafe {
            if EmptyClipboard() == 0 {
                return Err(win_err("EmptyClipboard"));
            }

            let h_mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if h_mem.is_null() {
                return Err(win_err("GlobalAlloc"));
            }

            let copy_res = (|| -> Result<(), String> {
                let lock = GlobalLockGuard::lock(h_mem)?;
                std::ptr::copy_nonoverlapping(utf16.as_ptr(), lock.ptr as *mut u16, utf16.len());
                Ok(())
            })();

            if let Err(e) = copy_res {
                GlobalFree(h_mem);
                return Err(e);
            }

            // On success, the OS takes ownership of `h_mem`; only free it on failure.
            let res = SetClipboardData(CF_UNICODETEXT, h_mem);
            if res.is_null() {
                let e = win_err("SetClipboardData");
                GlobalFree(h_mem);
                return Err(e);
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod macos_clip {
    use std::io::Write;
    use std::process::{Command, Stdio};

    pub fn get() -> Result<String, String> {
        let out = Command::new("pbpaste")
            .output()
            .map_err(|e| format!("failed to run pbpaste: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!("pbpaste failed ({}): {}", out.status, err.trim()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn set(text: &str) -> Result<(), String> {
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn pbcopy: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("failed writing to pbcopy stdin: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting for pbcopy: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!("pbcopy failed ({}): {}", out.status, err.trim()));
        }
        Ok(())
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod linux_clip {
    use std::io::Write;
    use std::process::{Command, Stdio};

    const GET_CANDIDATES: &[(&str, &[&str])] = &[
        ("wl-paste", &["--no-newline"]),
        ("xclip", &["-o", "-selection", "clipboard"]),
        ("xsel", &["-ob"]),
    ];

    const SET_CANDIDATES: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-i", "-selection", "clipboard"]),
        ("xsel", &["-ib"]),
    ];

    pub fn get() -> Result<String, String> {
        let mut errors = Vec::new();
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());

        for &(prog, args) in GET_CANDIDATES {
            match Command::new(prog).args(args).output() {
                Ok(out) if out.status.success() => {
                    return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    // Empty Wayland clipboard returns exit 1 with "Nothing is copied".
                    if prog == "wl-paste" && has_wayland && stderr.contains("Nothing is copied") {
                        return Ok(String::new());
                    }
                    // Empty X11 clipboard in xclip reports unavailable target.
                    if prog == "xclip"
                        && (stderr.contains("target STRING not available")
                            || stderr.contains("target UTF8_STRING not available"))
                    {
                        return Ok(String::new());
                    }
                    errors.push(format!("{prog}: {} ({stderr})", out.status));
                }
                Err(e) => {
                    errors.push(format!("{prog}: {e}"));
                }
            }
        }

        Err(format!(
            "clipboard read failed (tried wl-paste, xclip, xsel): {}",
            errors.join("; ")
        ))
    }

    pub fn set(text: &str) -> Result<(), String> {
        let mut errors = Vec::new();

        for &(prog, args) in SET_CANDIDATES {
            // Note: stdout and stderr MUST be null (not piped) because `xclip` and `wl-copy`
            // fork a background helper to serve clipboard selection requests; piping stdout/stderr
            // would block waiting for the background daemon to close inherited FDs.
            let spawn_res = Command::new(prog)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();

            match spawn_res {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        if let Err(e) = stdin.write_all(text.as_bytes()) {
                            let _ = child.wait();
                            errors.push(format!("{prog}: stdin write error: {e}"));
                            continue;
                        }
                    }
                    match child.wait() {
                        Ok(status) if status.success() => return Ok(()),
                        Ok(status) => errors.push(format!("{prog}: exited with {status}")),
                        Err(e) => errors.push(format!("{prog}: wait error: {e}")),
                    }
                }
                Err(e) => errors.push(format!("{prog}: {e}")),
            }
        }

        Err(format!(
            "clipboard write failed (tried wl-copy, xclip, xsel): {}",
            errors.join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_clipboard_codec_roundtrip_and_truncation() {
        let sample = "Hello 世界 👋\r\nLine 2";
        let encoded = encode_utf16_nul(sample);
        assert_eq!(*encoded.last().unwrap(), 0u16);
        assert_eq!(decode_utf16_nul(&encoded), sample);

        // Trailing garbage after NUL must be ignored
        let mut padded = encoded.clone();
        padded.extend_from_slice(&[0x0041, 0x0042, 0x0043]);
        assert_eq!(decode_utf16_nul(&padded), sample);

        // Missing NUL terminator still decodes safely within buffer bounds
        let no_nul = &encoded[..encoded.len() - 1];
        assert_eq!(decode_utf16_nul(no_nul), sample);

        // Empty buffer decodes to empty string
        assert_eq!(decode_utf16_nul(&[]), "");
        assert_eq!(decode_utf16_nul(&[0u16]), "");
    }
}
