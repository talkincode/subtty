//! Non-interactive checks in the actual calling process (TCC attribution varies).
use super::*;

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> u8;
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGPreflightPostEventAccess() -> bool;
    fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> CFTypeRef;
    fn CGDisplayModeGetPixelWidth(mode: CFTypeRef) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: CFTypeRef) -> usize;
    static kCFBooleanTrue: CFTypeRef;
}

#[derive(serde::Serialize)]
struct Session {
    on_console: bool,
    logged_in: bool,
    lock_detected: bool,
}

impl Session {
    fn current() -> Self {
        let dict = CfGuard(unsafe { CGSessionCopyCurrentDictionary() });
        let flag = |key| {
            !dict.0.is_null()
                && unsafe { CFDictionaryGetValue(dict.0, cf_str(key).0) == kCFBooleanTrue }
        };
        Self {
            on_console: flag("kCGSSessionOnConsoleKey"),
            logged_in: flag("kCGSessionLoginDoneKey"),
            // Optional OS hint, never proof that an unattended login is possible.
            lock_detected: flag("CGSSessionScreenIsLocked"),
        }
    }

    fn check(&self) -> Result<(), String> {
        if !self.logged_in || !self.on_console || self.lock_detected {
            return Err(
                "macOS desktop unavailable. Log in and unlock the active console locally.".into(),
            );
        }
        Ok(())
    }
}

pub(super) fn pixels(display: CGDirectDisplayID) -> Option<(usize, usize)> {
    let mode = CfGuard(unsafe { CGDisplayCopyDisplayMode(display) });
    if mode.0.is_null() {
        return None;
    }
    let (w, h) = unsafe {
        (
            CGDisplayModeGetPixelWidth(mode.0),
            CGDisplayModeGetPixelHeight(mode.0),
        )
    };
    (w > 0 && h > 0).then_some((w, h))
}

fn require(granted: bool, permission: &str) -> Result<(), String> {
    if !granted {
        return Err(format!("macOS requires {permission} in System Settings > Privacy & Security. Authorize the launching app or the subtty LaunchAgent executable and restart it."));
    }
    Ok(())
}

pub(crate) fn capture() -> Result<(), String> {
    Session::current().check()?;
    require(
        unsafe { CGPreflightScreenCaptureAccess() },
        "Screen Recording",
    )
}

pub(crate) fn input() -> Result<(), String> {
    Session::current().check()?;
    require(unsafe { CGPreflightPostEventAccess() }, "Accessibility")
}

pub fn permissions() -> serde_json::Value {
    let session = Session::current();
    let display = unsafe { CGMainDisplayID() };
    let bounds = unsafe { CGDisplayBounds(display) };
    let screen = unsafe { CGPreflightScreenCaptureAccess() };
    let post = unsafe { CGPreflightPostEventAccess() };
    serde_json::json!({
        "session": session,
        "screen_recording": screen,
        "accessibility": unsafe { AXIsProcessTrusted() != 0 },
        "post_events": post,
        "capture_ready": session.check().is_ok() && screen && display != 0,
        "input_ready": session.check().is_ok() && post && display != 0,
        "display_points": [bounds.size.width, bounds.size.height],
        "display_pixels": pixels(display),
    })
}

pub(crate) fn console() -> Result<(), String> {
    Session::current().check()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_active_unlocked_console() {
        for (on_console, logged_in, lock_detected) in [
            (false, true, false),
            (true, false, false),
            (true, true, true),
        ] {
            assert!(Session {
                on_console,
                logged_in,
                lock_detected
            }
            .check()
            .is_err());
        }
        assert!(Session {
            on_console: true,
            logged_in: true,
            lock_detected: false
        }
        .check()
        .is_ok());
        assert!(require(false, "Accessibility")
            .unwrap_err()
            .contains("Accessibility"));
        assert!(require(true, "Screen Recording").is_ok());
    }
}
