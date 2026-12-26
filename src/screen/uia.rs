//! Cross-platform UI Accessibility / Automation tree inspection for agent-native GUI ops.
//!
//! - Windows: invokes Windows built-in `.NET UIAutomationClient` via hidden
//!   `powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand`
//!   with `CREATE_NO_WINDOW`. Works cleanly inside both interactive user sessions and
//!   Session 1+ `screen-helper`, with zero COM ABI risk and zero extra crates/DLLs.
//! - macOS: queries Accessibility UI elements via `osascript -l JavaScript` (System Events).
//! - Linux: returns a clear unsupported message (keeps static musl binaries dependency-free).
//! - All platforms: honors `SUBTTY_SCREEN_STUB=1` with a deterministic mock `UiElement` tree.

use serde::{Deserialize, Serialize};
#[cfg(any(windows, target_os = "macos"))]
use std::io::Read;
#[cfg(any(windows, target_os = "macos"))]
use std::process::{Command, Stdio};
#[cfg(any(windows, target_os = "macos"))]
use std::time::{Duration, Instant};

#[cfg(any(windows, target_os = "macos"))]
const INSPECT_TIMEOUT: Duration = Duration::from_secs(15);

fn use_stub() -> bool {
    std::env::var("SUBTTY_SCREEN_STUB").as_deref() == Ok("1")
}

/// A visible, clickable UI control discovered in the window's Accessibility / UIA tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiElement {
    pub name: String,
    pub control_type: String,
    pub automation_id: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub cx: i32,
    pub cy: i32,
    pub enabled: bool,
}

impl UiElement {
    /// Helper constructor that computes center point `(cx, cy)` consistently from `(x, y, width, height)`.
    pub fn with_bounds(
        name: impl Into<String>,
        control_type: impl Into<String>,
        automation_id: impl Into<String>,
        bounds: (i32, i32, i32, i32),
        enabled: bool,
    ) -> Self {
        let (x, y, width, height) = bounds;
        Self {
            name: name.into(),
            control_type: control_type.into(),
            automation_id: automation_id.into(),
            x,
            y,
            width,
            height,
            cx: x + width / 2,
            cy: y + height / 2,
            enabled,
        }
    }
}

/// Inspect the UI Automation / Accessibility tree of the foreground window (when `hwnd` is `None`)
/// or a specific window handle (when `hwnd` is `Some(id)`).
///
/// Traverses breadth-first up to `max_depth` levels and stops once `max_nodes` visible,
/// non-zero-area controls have been collected.
pub fn inspect_ui_tree(
    hwnd: Option<u64>,
    max_depth: u32,
    max_nodes: usize,
) -> Result<Vec<UiElement>, String> {
    if hwnd == Some(0) {
        return Err("invalid window handle 0".to_string());
    }
    if max_nodes == 0 {
        return Ok(Vec::new());
    }
    if use_stub() {
        return Ok(stub_ui_tree(hwnd, max_depth, max_nodes));
    }
    platform::inspect_ui_tree(hwnd, max_depth, max_nodes)
}

/// Deterministic mock UI tree returned when `SUBTTY_SCREEN_STUB=1` (matches the 320x180 stub desktop).
fn stub_ui_tree(_hwnd: Option<u64>, max_depth: u32, max_nodes: usize) -> Vec<UiElement> {
    let entries: &[(u32, UiElement)] = &[
        (
            0,
            UiElement::with_bounds(
                "subtty-stub-desktop",
                "Window",
                "StubMainWindow",
                (0, 0, 320, 180),
                true,
            ),
        ),
        (
            1,
            UiElement::with_bounds("Search", "Edit", "txtSearch", (20, 24, 280, 28), true),
        ),
        (
            1,
            UiElement::with_bounds("OK", "Button", "btnOk", (20, 130, 80, 32), true),
        ),
        (
            1,
            UiElement::with_bounds("Cancel", "Button", "btnCancel", (112, 130, 80, 32), true),
        ),
        (
            2,
            UiElement::with_bounds("Ready", "Text", "lblStatus", (20, 72, 120, 20), true),
        ),
    ];

    entries
        .iter()
        .filter(|(depth, _)| *depth <= max_depth)
        .take(max_nodes)
        .map(|(_, el)| el.clone())
        .collect()
}

/// Parse JSON output from PowerShell / JXA UI tree walkers into `Vec<UiElement>`.
///
/// Tolerates UTF-8 BOM, surrounding whitespace, empty/null output (mapped to empty vec),
/// and single-object JSON (Windows PowerShell 5.1 `ConvertTo-Json` edge case).
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
pub(crate) fn parse_ui_elements_json(raw: &str) -> Result<Vec<UiElement>, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let val: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("failed to parse UI tree JSON: {e}"))?;
    match val {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Array(_) => serde_json::from_value::<Vec<UiElement>>(val)
            .map_err(|e| format!("invalid UI element array JSON: {e}")),
        serde_json::Value::Object(_) => {
            let single = serde_json::from_value::<UiElement>(val)
                .map_err(|e| format!("invalid UI element object JSON: {e}"))?;
            Ok(vec![single])
        }
        other => Err(format!(
            "unexpected JSON root type for UI tree: {}",
            match other {
                serde_json::Value::Bool(_) => "bool",
                serde_json::Value::Number(_) => "number",
                serde_json::Value::String(_) => "string",
                _ => "other",
            }
        )),
    }
}

/// Encode a PowerShell script as UTF-16LE Base64 for `powershell.exe -EncodedCommand`.
#[cfg_attr(not(windows), allow(dead_code))]
fn encode_powershell_utf16le_b64(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut utf16le = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(utf16le.len().div_ceil(3) * 4);
    for chunk in utf16le.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Build the Windows PowerShell `.NET UIAutomationClient` BFS walker script.
///
/// If `target_hwnd` is non-zero, walks from `AutomationElement::FromHandle(target_hwnd)`.
/// Otherwise falls back to `AutomationElement::RootElement`.
#[cfg_attr(not(windows), allow(dead_code))]
fn build_windows_uia_script(target_hwnd: u64, max_depth: u32, max_nodes: usize) -> String {
    let hwnd_i64 = target_hwnd as i64;
    format!(
        r#"$ErrorActionPreference = 'SilentlyContinue'
$OutputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$targetHwnd = [int64]{hwnd_i64}
$maxDepth = {max_depth}
$maxNodes = {max_nodes}

$root = $null
if ($targetHwnd -ne 0) {{
    try {{
        $root = [System.Windows.Automation.AutomationElement]::FromHandle((New-Object System.IntPtr $targetHwnd))
    }} catch {{
        $root = $null
    }}
}}
if ($null -eq $root) {{
    $root = [System.Windows.Automation.AutomationElement]::RootElement
}}

$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$queue = New-Object 'System.Collections.Generic.Queue[object]'
$out = New-Object 'System.Collections.Generic.List[object]'
$queue.Enqueue(@($root, 0))
$visited = 0
$enqueued = 1
$visitLimit = [Math]::Max($maxNodes * 20, 2000)

while ($queue.Count -gt 0 -and $out.Count -lt $maxNodes -and $visited -lt $visitLimit) {{
    $pair = $queue.Dequeue()
    $el = $pair[0]
    $depth = [int]$pair[1]
    $visited++
    if ($null -eq $el) {{ continue }}

    $offscreen = $false
    try {{
        $cur = $el.Current
        try {{ $offscreen = [bool]$cur.IsOffscreen }} catch {{ $offscreen = $false }}
        if (-not $offscreen) {{
            $r = $cur.BoundingRectangle
            if (-not $r.IsEmpty -and
                -not [double]::IsInfinity($r.X) -and -not [double]::IsNaN($r.X) -and
                -not [double]::IsInfinity($r.Y) -and -not [double]::IsNaN($r.Y) -and
                -not [double]::IsInfinity($r.Width) -and -not [double]::IsNaN($r.Width) -and
                -not [double]::IsInfinity($r.Height) -and -not [double]::IsNaN($r.Height)) {{
                $w = [int][Math]::Round($r.Width)
                $h = [int][Math]::Round($r.Height)
                if ($w -gt 0 -and $h -gt 0) {{
                    $x = [int][Math]::Round($r.X)
                    $y = [int][Math]::Round($r.Y)
                    $ct = ''
                    try {{
                        $ct = [string]$cur.ControlType.ProgrammaticName
                        if ($ct.StartsWith('ControlType.')) {{ $ct = $ct.Substring(12) }}
                    }} catch {{}}
                    $name = ''
                    try {{
                        if ($null -ne $cur.Name) {{
                            $name = [string]$cur.Name
                            if ($name.Length -gt 512) {{
                                $lim = if ([char]::IsHighSurrogate($name[511])) {{ 511 }} else {{ 512 }}
                                $name = $name.Substring(0, $lim)
                            }}
                        }}
                    }} catch {{}}
                    $aid = ''
                    try {{
                        if ($null -ne $cur.AutomationId) {{ $aid = [string]$cur.AutomationId }}
                    }} catch {{}}
                    $en = $true
                    try {{ $en = [bool]$cur.IsEnabled }} catch {{}}
                    $out.Add([ordered]@{{
                        name = $name
                        control_type = $ct
                        automation_id = $aid
                        x = $x
                        y = $y
                        width = $w
                        height = $h
                        cx = $x + [int][Math]::Floor($w / 2.0)
                        cy = $y + [int][Math]::Floor($h / 2.0)
                        enabled = $en
                    }})
                }}
            }}
        }}
    }} catch {{}}

    if ($depth -lt $maxDepth -and ($depth -eq 0 -or -not $offscreen) -and $out.Count -lt $maxNodes -and $enqueued -lt $visitLimit) {{
        try {{
            $child = $walker.GetFirstChild($el)
            while ($null -ne $child -and $enqueued -lt $visitLimit) {{
                $queue.Enqueue(@($child, ($depth + 1)))
                $enqueued++
                $child = $walker.GetNextSibling($child)
            }}
        }} catch {{}}
    }}
}}

if ($out.Count -eq 0) {{
    [Console]::Write('[]')
}} elseif ($out.Count -eq 1) {{
    [Console]::Write('[' + ($out[0] | ConvertTo-Json -Depth 4 -Compress) + ']')
}} else {{
    [Console]::Write((ConvertTo-Json -InputObject $out.ToArray() -Depth 4 -Compress))
}}
"#
    )
}

#[cfg(any(windows, target_os = "macos"))]
fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<(i32, String, String), String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {label}: {e}"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("{label} stdout pipe unavailable"))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| format!("{label} stderr pipe unavailable"))?;

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(format!(
                        "{label} timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("failed waiting for {label}: {e}"));
            }
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    let code = status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    Ok((code, stdout, stderr))
}

#[cfg(windows)]
mod platform {
    use super::{
        build_windows_uia_script, encode_powershell_utf16le_b64, parse_ui_elements_json,
        run_command_with_timeout, UiElement, INSPECT_TIMEOUT,
    };
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::Command;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, IsWindow};

    fn resolve_powershell_path() -> &'static str {
        const SYSTEM_PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        if Path::new(SYSTEM_PS).exists() {
            SYSTEM_PS
        } else {
            "powershell.exe"
        }
    }

    pub fn inspect_ui_tree(
        hwnd: Option<u64>,
        max_depth: u32,
        max_nodes: usize,
    ) -> Result<Vec<UiElement>, String> {
        let target_hwnd = match hwnd {
            Some(h) => {
                let raw = h as usize as HWND;
                if unsafe { IsWindow(raw) } == 0 {
                    return Err(format!("window 0x{h:x} does not exist"));
                }
                h
            }
            None => unsafe { GetForegroundWindow() as usize as u64 },
        };

        let script = build_windows_uia_script(target_hwnd, max_depth, max_nodes);
        let encoded = encode_powershell_utf16le_b64(&script);

        let mut cmd = Command::new(resolve_powershell_path());
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-EncodedCommand",
            &encoded,
        ])
        .creation_flags(CREATE_NO_WINDOW);

        let (code, stdout, stderr) =
            run_command_with_timeout(&mut cmd, INSPECT_TIMEOUT, "powershell UIAutomation")?;

        if code != 0 {
            let err_msg = stderr.trim();
            return Err(format!(
                "Windows UI Automation inspection exited with code {code}: {}",
                if err_msg.is_empty() {
                    "unknown PowerShell error (desktop may be locked or running in Session 0)"
                } else {
                    err_msg
                }
            ));
        }

        let mut items = parse_ui_elements_json(&stdout)?;
        if items.len() > max_nodes {
            items.truncate(max_nodes);
        }
        Ok(items)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{parse_ui_elements_json, run_command_with_timeout, UiElement, INSPECT_TIMEOUT};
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

    fn lookup_window_owner(hwnd: u64) -> Result<(i64, String), String> {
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
        for i in 0..count {
            let dict = unsafe { CFArrayGetValueAtIndex(arr, i) as CFDictionaryRef };
            if dict.is_null() {
                continue;
            }
            if cf_dict_i64(dict, "kCGWindowNumber") != Some(wid as i64) {
                continue;
            }
            let pid = cf_dict_i64(dict, "kCGWindowOwnerPID").unwrap_or(0);
            let name = cf_to_string(unsafe { CFDictionaryGetValue(dict, k_name.0) as CFStringRef })
                .unwrap_or_default();
            return Ok((pid, name));
        }
        Err(format!("macOS window {hwnd} not found"))
    }

    const JXA_UIA_SCRIPT: &str = r#"function run(argv) {
  var targetPid = parseInt(argv[0], 10);
  var targetName = argv[1] || "";
  var maxDepth = parseInt(argv[2], 10);
  var maxNodes = parseInt(argv[3], 10);
  var se = Application("System Events");
  var proc = null;
  if (targetPid > 0) {
    var byPid = se.applicationProcesses.whose({ unixId: targetPid })();
    if (byPid.length > 0) proc = byPid[0];
  } else {
    var front = se.applicationProcesses.whose({ frontmost: true })();
    if (front.length > 0) proc = front[0];
  }
  if (!proc) return "[]";

  var roots = [];
  try {
    var wins = proc.windows();
    if (targetName) {
      for (var i = 0; i < wins.length; i++) {
        try {
          if (String(wins[i].name() || "") === targetName) {
            roots.push(wins[i]);
            break;
          }
        } catch (e) {}
      }
    }
    if (roots.length === 0 && wins.length > 0) {
      roots.push(wins[0]);
    }
  } catch (e) {}
  if (roots.length === 0) return "[]";

  var out = [];
  var queue = [];
  for (var r = 0; r < roots.length; r++) {
    queue.push([roots[r], 0]);
  }
  var visited = 0;
  var enqueued = queue.length;
  var visitLimit = Math.max(maxNodes * 10, 500);

  while (queue.length > 0 && out.length < maxNodes && visited < visitLimit) {
    var item = queue.shift();
    var el = item[0];
    var depth = item[1];
    visited++;
    try {
      var pos = el.position();
      var sz = el.size();
      if (pos && sz && pos.length >= 2 && sz.length >= 2) {
        var x = Math.round(pos[0]);
        var y = Math.round(pos[1]);
        var w = Math.round(sz[0]);
        var h = Math.round(sz[1]);
        if (w > 0 && h > 0) {
          var name = "";
          try { name = String(el.name() || ""); } catch (e) {}
          if (!name) { try { name = String(el.title() || ""); } catch (e) {} }
          if (!name) { try { name = String(el.description() || ""); } catch (e) {} }
          if (name.length > 512) name = name.slice(0, 512);
          var role = "";
          try { role = String(el.role() || ""); } catch (e) {}
          if (role.indexOf("AX") === 0) role = role.slice(2);
          var aid = "";
          try {
            var idAttr = el.attributes.byName("AXIdentifier");
            if (idAttr) aid = String(idAttr.value() || "");
          } catch (e) {}
          var enabled = true;
          try { enabled = Boolean(el.enabled()); } catch (e) {}
          out.push({
            name: name,
            control_type: role,
            automation_id: aid,
            x: x,
            y: y,
            width: w,
            height: h,
            cx: x + Math.floor(w / 2),
            cy: y + Math.floor(h / 2),
            enabled: enabled
          });
        }
      }
    } catch (e) {}

    if (depth < maxDepth && out.length < maxNodes && enqueued < visitLimit) {
      try {
        var children = el.uiElements();
        for (var c = 0; c < children.length && enqueued < visitLimit; c++) {
          queue.push([children[c], depth + 1]);
          enqueued++;
        }
      } catch (e) {}
    }
  }
  return JSON.stringify(out);
}"#;

    pub fn inspect_ui_tree(
        hwnd: Option<u64>,
        max_depth: u32,
        max_nodes: usize,
    ) -> Result<Vec<UiElement>, String> {
        let (target_pid, target_name) = match hwnd {
            Some(h) => lookup_window_owner(h)?,
            None => (0, String::new()),
        };

        let mut cmd = Command::new("osascript");
        cmd.args([
            "-l",
            "JavaScript",
            "-e",
            JXA_UIA_SCRIPT,
            "--",
            &target_pid.to_string(),
            &target_name,
            &max_depth.to_string(),
            &max_nodes.to_string(),
        ]);

        let (code, stdout, stderr) =
            run_command_with_timeout(&mut cmd, INSPECT_TIMEOUT, "osascript System Events UI")?;

        if code != 0 {
            let err_msg = stderr.trim();
            return Err(format!(
                "macOS UI tree inspection failed (grant Accessibility permission in System Settings -> Privacy & Security): {err_msg}"
            ));
        }

        let mut items = parse_ui_elements_json(&stdout)?;
        if items.len() > max_nodes {
            items.truncate(max_nodes);
        }
        Ok(items)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod platform {
    use super::UiElement;

    pub fn inspect_ui_tree(
        _hwnd: Option<u64>,
        _max_depth: u32,
        _max_nodes: usize,
    ) -> Result<Vec<UiElement>, String> {
        Err(
            "UI tree inspection is not supported on this platform (supported on Windows UI Automation and macOS System Events; set SUBTTY_SCREEN_STUB=1 for stub testing)"
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ui_elements_array_and_unicode() {
        let json = r#"[
            {"name":"确定","control_type":"Button","automation_id":"btnConfirm","x":100,"y":200,"width":80,"height":30,"cx":140,"cy":215,"enabled":true},
            {"name":"Disabled Item","control_type":"MenuItem","automation_id":"","x":10,"y":20,"width":120,"height":24,"cx":70,"cy":32,"enabled":false}
        ]"#;
        let items = parse_ui_elements_json(json).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "确定");
        assert_eq!(items[0].control_type, "Button");
        assert_eq!(items[0].automation_id, "btnConfirm");
        assert_eq!((items[0].cx, items[0].cy), (140, 215));
        assert!(items[0].enabled);
        assert!(!items[1].enabled);
    }

    #[test]
    fn parse_ui_elements_single_object_bom_and_empty() {
        // PowerShell 5.1 can emit a single object instead of a 1-element array
        let single = "\u{feff}{\"name\":\"OK\",\"control_type\":\"Button\",\"automation_id\":\"1\",\"x\":0,\"y\":0,\"width\":40,\"height\":20,\"cx\":20,\"cy\":10,\"enabled\":true}\r\n";
        let items = parse_ui_elements_json(single).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "OK");

        assert!(parse_ui_elements_json("").unwrap().is_empty());
        assert!(parse_ui_elements_json("   ").unwrap().is_empty());
        assert!(parse_ui_elements_json("null").unwrap().is_empty());
        assert!(parse_ui_elements_json("[]").unwrap().is_empty());
        assert!(parse_ui_elements_json("{not valid json").is_err());
        assert!(parse_ui_elements_json("42").is_err());
    }

    #[test]
    fn stub_ui_tree_respects_depth_and_max_nodes_and_center_math() {
        let root_only = stub_ui_tree(None, 0, 100);
        assert_eq!(root_only.len(), 1);
        assert_eq!(root_only[0].control_type, "Window");
        assert_eq!(root_only[0].cx, 160);
        assert_eq!(root_only[0].cy, 90);

        let depth1 = stub_ui_tree(Some(1), 1, 100);
        assert_eq!(depth1.len(), 4);

        let full = stub_ui_tree(Some(1), 5, 100);
        assert_eq!(full.len(), 5);
        for el in &full {
            assert_eq!(el.cx, el.x + el.width / 2);
            assert_eq!(el.cy, el.y + el.height / 2);
        }

        let capped = stub_ui_tree(None, 5, 2);
        assert_eq!(capped.len(), 2);

        // Serde round-trip check
        let encoded = serde_json::to_string(&full).unwrap();
        let decoded = parse_ui_elements_json(&encoded).unwrap();
        assert_eq!(decoded, full);
    }

    #[test]
    fn inspect_ui_tree_rejects_zero_hwnd_and_zero_max_nodes() {
        assert!(inspect_ui_tree(Some(0), 3, 50).is_err());
        assert!(inspect_ui_tree(None, 3, 0).unwrap().is_empty());
    }

    #[test]
    fn windows_uia_script_and_utf16le_base64() {
        assert_eq!(encode_powershell_utf16le_b64("hi"), "aABpAA==");
        let script = build_windows_uia_script(0x1234, 4, 150);
        assert!(script.contains("Add-Type -AssemblyName UIAutomationClient"));
        assert!(script.contains("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8"));
        assert!(script.contains("TreeWalker]::ControlViewWalker"));
        assert!(script.contains("$targetHwnd = [int64]4660"));
        assert!(script.contains("$maxDepth = 4"));
        assert!(script.contains("$maxNodes = 150"));
        let b64 = encode_powershell_utf16le_b64(&script);
        assert_eq!(b64.len() % 4, 0);
        assert!(!b64.is_empty());
    }
}
