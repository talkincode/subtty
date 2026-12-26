//! Client for `subtty connect` (interactive TTY) and `subtty exec` (single command).
//!
//! Connects over standard TCP (e.g. across the Subnetra overlay network to a
//! Windows `subtty agent`'s virtual IP:port), authenticates with BLAKE2b-256
//! challenge-response, puts the local terminal in raw mode (for interactive),
//! and streams PTY I/O + resize events until exit.

use crate::protocol::{
    compute_auth_proof, read_frame, write_frame, AuthRequest, Frame, SessionMode, FILE_CHUNK_SIZE,
};
use crate::wire::Key;
use blake2::digest::{consts::U32, Digest};
use blake2::Blake2b;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use subtle::ConstantTimeEq;

pub fn run_client(
    target: &str,
    auth_key: Key,
    mode: SessionMode,
    command: String,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<i32, String> {
    if debug {
        eprintln!("[DEBUG] connecting to {target} (mode={mode:?}, timeout={timeout_secs:?})...");
    }
    let mut stream =
        TcpStream::connect(target).map_err(|e| format!("failed to connect to {target}: {e}"))?;
    let _ = stream.set_nodelay(true);
    if let Some(secs) = timeout_secs {
        let d = Some(Duration::from_secs(secs.max(1)));
        let _ = stream.set_read_timeout(d);
        let _ = stream.set_write_timeout(d);
    }

    // 1. Receive challenge
    let nonce = match read_frame(&mut stream)
        .map_err(|e| format!("failed to read auth challenge: {e}"))?
    {
        Frame::AuthChallenge(n) => n,
        other => return Err(format!("unexpected initial frame: {other:?}")),
    };

    // 2. Send proof + session request
    let (cols, rows) = terminal_size().unwrap_or((120, 36));
    let proof = compute_auth_proof(&auth_key, &nonce);
    write_frame(
        &mut stream,
        &Frame::AuthResponse(AuthRequest {
            proof,
            mode,
            cols,
            rows,
            command,
        }),
    )
    .map_err(|e| format!("failed to send auth response: {e}"))?;

    // 3. Receive verdict
    match read_frame(&mut stream).map_err(|e| format!("failed to read auth verdict: {e}"))? {
        Frame::AuthOk => {
            if debug {
                eprintln!("[INFO] authenticated with {target} ({cols}x{rows})");
            }
        }
        Frame::AuthErr(msg) => return Err(format!("server rejected auth: {msg}")),
        other => return Err(format!("unexpected auth verdict: {other:?}")),
    }

    let _raw_guard = if mode == SessionMode::Interactive {
        RawTerminalGuard::enable().ok()
    } else {
        None
    };

    let done = Arc::new(AtomicBool::new(false));
    let writer = Arc::new(Mutex::new(
        stream
            .try_clone()
            .map_err(|e| format!("failed to clone tcp stream: {e}"))?,
    ));

    // Stdin pump (interactive mode only)
    if mode == SessionMode::Interactive {
        let w_in = Arc::clone(&writer);
        let done_in = Arc::clone(&done);
        thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0u8; 1024];
            while !done_in.load(Ordering::Relaxed) {
                match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut w) = w_in.lock() {
                            if write_frame(&mut *w, &Frame::Data(buf[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        // Terminal resize poller (portable across macOS, Linux, Windows)
        let w_res = Arc::clone(&writer);
        let done_res = Arc::clone(&done);
        thread::spawn(move || {
            let mut last = (cols, rows);
            while !done_res.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(250));
                if let Some(cur) = terminal_size() {
                    if cur != last {
                        last = cur;
                        if let Ok(mut w) = w_res.lock() {
                            let _ = write_frame(
                                &mut *w,
                                &Frame::Resize {
                                    cols: cur.0,
                                    rows: cur.1,
                                },
                            );
                        }
                    }
                }
            }
        });
    }

    // Receive loop: remote DATA / EXIT -> stdout
    let mut stdout = io::stdout();
    let mut exit_code = 0;
    loop {
        match read_frame(&mut stream) {
            Ok(Frame::Data(bytes)) => {
                let _ = stdout.write_all(&bytes);
                let _ = stdout.flush();
            }
            Ok(Frame::Exit(code)) => {
                exit_code = code;
                break;
            }
            Ok(Frame::Ping) => {
                if let Ok(mut w) = writer.lock() {
                    let _ = write_frame(&mut *w, &Frame::Pong);
                }
            }
            Ok(_) => {}
            Err(e) => {
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock {
                    done.store(true, Ordering::Relaxed);
                    return Err(format!("command timed out after {}s", timeout_secs.unwrap_or(0)));
                }
                break;
            }
        }
    }

    done.store(true, Ordering::Relaxed);
    Ok(exit_code)
}

#[cfg(unix)]
fn terminal_size() -> Option<(u16, u16)> {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0
            && ws.ws_col > 0
            && ws.ws_row > 0
        {
            Some((ws.ws_col, ws.ws_row))
        } else {
            None
        }
    }
}

#[cfg(windows)]
fn terminal_size() -> Option<(u16, u16)> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE,
    };
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
        if GetConsoleScreenBufferInfo(h, &mut info) != 0 {
            let cols = (info.srWindow.Right - info.srWindow.Left + 1).max(20) as u16;
            let rows = (info.srWindow.Bottom - info.srWindow.Top + 1).max(5) as u16;
            Some((cols, rows))
        } else {
            None
        }
    }
}

struct RawTerminalGuard {
    #[cfg(unix)]
    orig: libc::termios,
    #[cfg(windows)]
    in_handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    orig_in_mode: u32,
    #[cfg(windows)]
    out_handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    orig_out_mode: u32,
}

impl RawTerminalGuard {
    #[cfg(unix)]
    fn enable() -> io::Result<Self> {
        unsafe {
            let fd = libc::STDIN_FILENO;
            if libc::isatty(fd) == 0 {
                return Err(io::Error::other("stdin is not a tty"));
            }
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = orig;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(fd, libc::TCSANOW, &raw) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { orig })
        }
    }

    #[cfg(windows)]
    fn enable() -> io::Result<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
            ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        unsafe {
            let in_handle = GetStdHandle(STD_INPUT_HANDLE);
            let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
            if in_handle.is_null()
                || in_handle == INVALID_HANDLE_VALUE
                || out_handle.is_null()
                || out_handle == INVALID_HANDLE_VALUE
            {
                return Err(io::Error::other("no console handle"));
            }
            let mut orig_in_mode: u32 = 0;
            let mut orig_out_mode: u32 = 0;
            if GetConsoleMode(in_handle, &mut orig_in_mode) == 0
                || GetConsoleMode(out_handle, &mut orig_out_mode) == 0
            {
                return Err(io::Error::other("not a console"));
            }
            let raw_in = (orig_in_mode
                & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            let raw_out = orig_out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            SetConsoleMode(in_handle, raw_in);
            SetConsoleMode(out_handle, raw_out);
            Ok(Self {
                in_handle,
                orig_in_mode,
                out_handle,
                orig_out_mode,
            })
        }
    }
}

impl Drop for RawTerminalGuard {
    #[cfg(unix)]
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig);
        }
    }

    #[cfg(windows)]
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::SetConsoleMode;
        unsafe {
            SetConsoleMode(self.in_handle, self.orig_in_mode);
            SetConsoleMode(self.out_handle, self.orig_out_mode);
        }
    }
}

fn connect_and_auth(
    target: &str,
    auth_key: Key,
    mode: SessionMode,
    command: String,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<TcpStream, String> {
    if debug {
        eprintln!("[DEBUG] connecting to {target} (mode={mode:?}, timeout={timeout_secs:?})...");
    }
    let mut stream =
        TcpStream::connect(target).map_err(|e| format!("failed to connect to {target}: {e}"))?;
    let _ = stream.set_nodelay(true);
    if let Some(secs) = timeout_secs {
        let d = Some(Duration::from_secs(secs.max(1)));
        let _ = stream.set_read_timeout(d);
        let _ = stream.set_write_timeout(d);
    }

    let nonce = match read_frame(&mut stream)
        .map_err(|e| format!("failed to read auth challenge: {e}"))?
    {
        Frame::AuthChallenge(n) => n,
        other => return Err(format!("unexpected initial frame: {other:?}")),
    };

    let proof = compute_auth_proof(&auth_key, &nonce);
    write_frame(
        &mut stream,
        &Frame::AuthResponse(AuthRequest {
            proof,
            mode,
            cols: 80,
            rows: 24,
            command,
        }),
    )
    .map_err(|e| format!("failed to send auth response: {e}"))?;

    match read_frame(&mut stream).map_err(|e| format!("failed to read auth verdict: {e}"))? {
        Frame::AuthOk => Ok(stream),
        Frame::AuthErr(msg) => Err(format!("server rejected auth: {msg}")),
        other => Err(format!("unexpected auth verdict: {other:?}")),
    }
}

fn hex_prefix(hash: &[u8; 32]) -> String {
    let mut s = String::with_capacity(16);
    for b in &hash[..8] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Upload a local file to `remote_path` with streaming 32KB chunks and BLAKE2b-256 verification.
fn upload_file_verified(
    target: &str,
    auth_key: Key,
    local_path: &str,
    remote_path: &str,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(u64, [u8; 32]), String> {
    let mut file =
        File::open(local_path).map_err(|e| format!("failed to open '{local_path}': {e}"))?;
    let size = file
        .metadata()
        .map_err(|e| format!("failed to stat '{local_path}': {e}"))?
        .len();

    let mut stream = connect_and_auth(
        target,
        auth_key,
        SessionMode::FilePut,
        remote_path.to_string(),
        timeout_secs,
        debug,
    )?;

    write_frame(&mut stream, &Frame::FileMeta(size))
        .map_err(|e| format!("failed to send file metadata: {e}"))?;

    let mut hasher = Blake2b::<U32>::new();
    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    let mut sent: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read '{local_path}': {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        write_frame(&mut stream, &Frame::Data(buf[..n].to_vec()))
            .map_err(|e| format!("failed to send chunk: {e}"))?;
        sent += n as u64;
    }

    let digest = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    write_frame(&mut stream, &Frame::FileDone(hash))
        .map_err(|e| format!("failed to send FILE_DONE: {e}"))?;

    match read_frame(&mut stream).map_err(|e| format!("failed to read upload verdict: {e}"))? {
        Frame::FileOk => Ok((sent, hash)),
        Frame::FileErr(msg) => Err(format!("remote upload error: {msg}")),
        other => Err(format!("unexpected upload verdict: {other:?}")),
    }
}

/// Upload a local file to `remote_path` with streaming 32KB chunks and BLAKE2b-256 verification.
pub fn run_file_put(
    target: &str,
    auth_key: Key,
    local_path: &str,
    remote_path: &str,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(), String> {
    let (sent, hash) =
        upload_file_verified(target, auth_key, local_path, remote_path, timeout_secs, debug)?;
    println!(
        "uploaded {local_path} -> {remote_path} ({sent} bytes, blake2b={})",
        hex_prefix(&hash)
    );
    Ok(())
}

/// Download `remote_path` to `local_path` with streaming 32KB chunks, BLAKE2b-256 verification, and atomic rename.
pub fn run_file_get(
    target: &str,
    auth_key: Key,
    remote_path: &str,
    local_path: &str,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(), String> {
    let dest = Path::new(local_path);
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }

    let mut stream = connect_and_auth(
        target,
        auth_key,
        SessionMode::FileGet,
        remote_path.to_string(),
        timeout_secs,
        debug,
    )?;

    let expected_size = match read_frame(&mut stream)
        .map_err(|e| format!("failed to read file metadata: {e}"))?
    {
        Frame::FileMeta(sz) => sz,
        Frame::FileErr(msg) => return Err(format!("remote error: {msg}")),
        other => return Err(format!("unexpected response: {other:?}")),
    };

    let mut tmp_name = dest
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "file".into());
    tmp_name.push(format!(".subtty.tmp.{}", std::process::id()));
    let tmp_path: PathBuf = dest.with_file_name(tmp_name);

    let mut file = File::create(&tmp_path)
        .map_err(|e| format!("failed to create temp file {}: {e}", tmp_path.display()))?;

    let mut hasher = Blake2b::<U32>::new();
    let mut received: u64 = 0;
    let expected_hash = loop {
        match read_frame(&mut stream) {
            Ok(Frame::Data(chunk)) => {
                if let Err(e) = file.write_all(&chunk) {
                    drop(file);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("failed to write local file: {e}"));
                }
                hasher.update(&chunk);
                received += chunk.len() as u64;
            }
            Ok(Frame::FileDone(h)) => break h,
            Ok(Frame::FileErr(msg)) => {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("remote error: {msg}"));
            }
            Ok(other) => {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("unexpected frame during download: {other:?}"));
            }
            Err(e) => {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("download stream error: {e}"));
            }
        }
    };

    let _ = file.sync_all();
    drop(file);

    if received != expected_size {
        let _ = fs::remove_file(&tmp_path);
        let _ = write_frame(&mut stream, &Frame::FileErr("size mismatch".into()));
        return Err(format!(
            "download size mismatch: expected {expected_size}, got {received}"
        ));
    }

    let actual = hasher.finalize();
    if !bool::from(actual.as_slice().ct_eq(&expected_hash)) {
        let _ = fs::remove_file(&tmp_path);
        let _ = write_frame(&mut stream, &Frame::FileErr("checksum mismatch".into()));
        return Err("download BLAKE2b-256 checksum mismatch".to_string());
    }

    #[cfg(windows)]
    {
        if dest.exists() {
            let _ = fs::remove_file(dest);
        }
    }
    fs::rename(&tmp_path, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to move temp file to '{local_path}': {e}")
    })?;

    let _ = write_frame(&mut stream, &Frame::FileOk);
    println!(
        "downloaded {remote_path} -> {local_path} ({received} bytes, blake2b={})",
        hex_prefix(&expected_hash)
    );
    Ok(())
}

/// Connect and authenticate a `SessionMode::Screen` persistent TCP stream.
pub fn connect_screen_session(
    target: &str,
    auth_key: Key,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<TcpStream, String> {
    connect_and_auth(
        target,
        auth_key,
        SessionMode::Screen,
        String::new(),
        timeout_secs,
        debug,
    )
}

/// Execute a single `ScreenRequest` (`shot`, `windows`, `click`, `move`, `drag`, `scroll`, `type`, `key`).
pub fn run_screen_single(
    target: &str,
    auth_key: Key,
    req: &crate::screen::ScreenRequest,
    out_path: Option<&str>,
    as_json: bool,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(), String> {
    let mut stream = connect_screen_session(target, auth_key, timeout_secs.or(Some(15)), debug)?;
    let req_json = serde_json::to_string(req).map_err(|e| format!("serialize req: {e}"))?;
    write_frame(&mut stream, &Frame::ScreenReq(req_json))
        .map_err(|e| format!("failed to send screen request: {e}"))?;

    match read_frame(&mut stream).map_err(|e| format!("failed to read screen response: {e}"))? {
        Frame::ScreenFrame {
            width,
            height,
            real_width,
            real_height,
            meta_json,
            jpeg,
        } => {
            let meta: crate::screen::FrameMeta =
                serde_json::from_str(&meta_json).unwrap_or(crate::screen::FrameMeta {
                    hash: 0,
                    active_window: String::new(),
                    origin_x: 0,
                    origin_y: 0,
                });
            let save_path = out_path.unwrap_or("screen.jpg");
            let dest = Path::new(save_path);
            if let Some(parent) = dest.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("failed to create directory {}: {e}", parent.display())
                    })?;
                }
            }
            fs::write(dest, &jpeg)
                .map_err(|e| format!("failed to write screenshot '{save_path}': {e}"))?;

            if as_json {
                let summary = serde_json::json!({
                    "ok": true,
                    "path": save_path,
                    "bytes": jpeg.len(),
                    "width": width,
                    "height": height,
                    "real_width": real_width,
                    "real_height": real_height,
                    "origin_x": meta.origin_x,
                    "origin_y": meta.origin_y,
                    "active_window": meta.active_window,
                    "hash": meta.hash,
                });
                println!("{}", serde_json::to_string(&summary).unwrap());
            } else {
                println!(
                    "saved {save_path} ({width}x{height}, real={real_width}x{real_height}, {} bytes, active=\"{}\")",
                    jpeg.len(),
                    meta.active_window
                );
            }
            Ok(())
        }
        Frame::ScreenResp(resp_json) => {
            let resp: crate::screen::ScreenResponse = serde_json::from_str(&resp_json)
                .unwrap_or_else(|_| crate::screen::ScreenResponse::err(resp_json.clone()));
            if !resp.ok {
                let msg = resp.error.unwrap_or_else(|| "remote screen error".into());
                if as_json {
                    println!("{resp_json}");
                }
                return Err(msg);
            }
            if as_json {
                println!("{resp_json}");
            } else if let Some(wins) = resp.windows {
                for w in wins {
                    let marker = if w.active { "*" } else { " " };
                    println!(
                        "{marker} [{}] {} ({},{} {}x{})",
                        w.hwnd, w.title, w.x, w.y, w.width, w.height
                    );
                }
            } else if let Some(elements) = resp.ui_elements {
                for el in elements {
                    let state = if el.enabled { "enabled" } else { "disabled" };
                    let id_part = if el.automation_id.is_empty() {
                        String::new()
                    } else {
                        format!(" id={}", el.automation_id)
                    };
                    println!(
                        "[{}] {:?}{} @ ({},{}) [{},{} {}x{}] ({state})",
                        el.control_type, el.name, id_part, el.cx, el.cy, el.x, el.y, el.width, el.height
                    );
                }
            } else if let Some(clip_text) = resp.clipboard {
                let mut stdout = io::stdout();
                let _ = stdout.write_all(clip_text.as_bytes());
                let _ = stdout.flush();
            } else {
                println!("ok");
            }
            Ok(())
        }
        other => Err(format!("unexpected screen response frame: {other:?}")),
    }
}

/// Execute a single remote command via non-PTY pipes (`SessionMode::ExecJson`), print clean
/// `ExecJsonOutput` JSON to stdout, and return the remote exit code.
pub fn run_exec_json(
    target: &str,
    auth_key: Key,
    command: String,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<i32, String> {
    let mut stream = connect_and_auth(
        target,
        auth_key,
        SessionMode::ExecJson,
        command,
        timeout_secs,
        debug,
    )?;

    match read_frame(&mut stream) {
        Ok(Frame::ScreenResp(json)) => {
            let parsed: crate::exec_pipe::ExecJsonOutput = serde_json::from_str(&json)
                .map_err(|e| format!("invalid exec_json response: {e}"))?;
            println!("{json}");
            Ok(parsed.exit_code)
        }
        Ok(other) => Err(format!("unexpected exec_json response frame: {other:?}")),
        Err(e) => {
            if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock {
                Err(format!(
                    "command timed out after {}s",
                    timeout_secs.unwrap_or(0)
                ))
            } else {
                Err(format!("failed to read exec_json response: {e}"))
            }
        }
    }
}

/// Recursively upload a local directory to `remote_dir` (`SessionMode::DirPut`).
pub fn run_dir_put(
    target: &str,
    auth_key: Key,
    local_dir: &str,
    remote_dir: &str,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(), String> {
    let root = Path::new(local_dir);
    if !root.is_dir() {
        return Err(format!("local path '{local_dir}' is not a directory"));
    }
    let mut stream = connect_and_auth(
        target,
        auth_key,
        SessionMode::DirPut,
        remote_dir.to_string(),
        timeout_secs,
        debug,
    )?;
    let (files, bytes, hash) = crate::archive::send_dir_frames(&mut stream, root)?;
    println!(
        "uploaded dir {local_dir} -> {remote_dir} ({files} files, {bytes} bytes, blake2b={})",
        hex_prefix(&hash)
    );
    Ok(())
}

/// Recursively download `remote_dir` to `local_dir` (`SessionMode::DirGet`).
pub fn run_dir_get(
    target: &str,
    auth_key: Key,
    remote_dir: &str,
    local_dir: &str,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(), String> {
    let mut stream = connect_and_auth(
        target,
        auth_key,
        SessionMode::DirGet,
        remote_dir.to_string(),
        timeout_secs,
        debug,
    )?;
    let (files, bytes, hash) = crate::archive::recv_dir_frames(&mut stream, Path::new(local_dir))?;
    println!(
        "downloaded dir {remote_dir} -> {local_dir} ({files} files, {bytes} bytes, blake2b={})",
        hex_prefix(&hash)
    );
    Ok(())
}

/// Open an authenticated `SessionMode::TcpForward` stream targeting `remote_target`.
/// Returns immediately after `Frame::AuthOk` as expected by `tunnel::run_local_forward` / `run_socks5_proxy`.
pub fn connect_tcp_forward(
    target: &str,
    auth_key: Key,
    remote_target: &str,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<TcpStream, String> {
    connect_and_auth(
        target,
        auth_key,
        SessionMode::TcpForward,
        remote_target.to_string(),
        timeout_secs.or(Some(15)),
        debug,
    )
}

/// Run SSH-style local TCP port forwarding (`subtty forward -L ...`).
pub fn run_forward(
    target: &str,
    auth_key: Key,
    listen_addr: &str,
    remote_target: &str,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(), String> {
    let target_owned = target.to_string();
    crate::tunnel::run_local_forward(
        listen_addr,
        remote_target,
        move |dest| connect_tcp_forward(&target_owned, auth_key, dest, timeout_secs, debug),
        debug,
    )
}

/// Run a local RFC 1928 SOCKS5 proxy (`subtty socks`).
pub fn run_socks5(
    target: &str,
    auth_key: Key,
    listen_addr: &str,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(), String> {
    let target_owned = target.to_string();
    crate::tunnel::run_socks5_proxy(
        listen_addr,
        move |dest| connect_tcp_forward(&target_owned, auth_key, dest, timeout_secs, debug),
        debug,
    )
}

/// Fetch live `NodeInfo` telemetry from a remote `subtty` agent.
pub fn fetch_node_info(
    target: &str,
    auth_key: Key,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(crate::audit::NodeInfo, String), String> {
    let mut stream = connect_and_auth(
        target,
        auth_key,
        SessionMode::NodeInfo,
        String::new(),
        timeout_secs.or(Some(15)),
        debug,
    )?;

    match read_frame(&mut stream).map_err(|e| format!("failed to read node info response: {e}"))? {
        Frame::ScreenResp(json) => {
            let info: crate::audit::NodeInfo = serde_json::from_str(&json)
                .map_err(|e| format!("invalid node info JSON: {e}"))?;
            Ok((info, json))
        }
        other => Err(format!("unexpected node info response frame: {other:?}")),
    }
}

/// Query and display remote agent telemetry (`subtty info`).
pub fn run_node_info(
    target: &str,
    auth_key: Key,
    as_json: bool,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(), String> {
    let (info, raw_json) = fetch_node_info(target, auth_key, timeout_secs, debug)?;
    if as_json {
        println!("{raw_json}");
    } else {
        println!("version         : {}", info.version);
        println!("platform        : {}/{}", info.os, info.arch);
        println!("hostname        : {}", info.hostname);
        println!("username        : {}", info.username);
        println!("pid / session   : {} / {}", info.pid, info.session_id);
        println!("uptime          : {}s", info.uptime_secs);
        println!("overlay         : {}:{}", info.overlay_ip, info.listen_port);
        println!(
            "wire v1         : tx={} rx={} drop={} keepalive={}",
            info.udp_tx, info.udp_rx, info.udp_drop, info.keepalive_tx
        );
        println!(
            "tcp sessions    : accepted={} active={}",
            info.tcp_accepted, info.active_sessions
        );
    }
    Ok(())
}

fn probe_windows_temp_dir(
    target: &str,
    auth_key: Key,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Option<String> {
    let mut stream = connect_and_auth(
        target,
        auth_key,
        SessionMode::ExecJson,
        "[System.IO.Path]::GetTempPath()".to_string(),
        timeout_secs.or(Some(15)),
        debug,
    )
    .ok()?;
    let Frame::ScreenResp(json) = read_frame(&mut stream).ok()? else {
        return None;
    };
    let out: crate::exec_pipe::ExecJsonOutput = serde_json::from_str(&json).ok()?;
    if !out.ok {
        return None;
    }
    let dir = out.stdout.trim().trim_end_matches(['\\', '/']).to_string();
    if dir.len() >= 3
        && dir.as_bytes()[1] == b':'
        && !dir
            .chars()
            .any(|c| matches!(c, '"' | '%' | '!' | '&' | '|' | '<' | '>' | '\r' | '\n'))
    {
        Some(dir)
    } else {
        None
    }
}

/// Upload a replacement binary to the remote host (with BLAKE2b-256 verification) and trigger
/// detached self-upgrade + service restart (`subtty upgrade`).
pub fn run_upgrade(
    target: &str,
    auth_key: Key,
    local_binary: &str,
    service_name: &str,
    as_json: bool,
    timeout_secs: Option<u64>,
    debug: bool,
) -> Result<(), String> {
    let meta = fs::metadata(local_binary)
        .map_err(|e| format!("failed to access local binary '{local_binary}': {e}"))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!(
            "local binary '{local_binary}' must be a non-empty regular file"
        ));
    }

    let op_timeout = timeout_secs.or(Some(60));
    let (info, _) = fetch_node_info(target, auth_key, timeout_secs.or(Some(15)), debug)?;

    let pid = std::process::id();
    let staged_path = if info.os == "windows" {
        let base = probe_windows_temp_dir(target, auth_key, timeout_secs.or(Some(15)), debug)
            .unwrap_or_else(|| r"C:\ProgramData\subtty".to_string());
        format!(r"{base}\subtty.upgrade.{pid}.exe")
    } else {
        format!("/tmp/subtty.upgrade.{pid}")
    };

    let (bytes, hash) =
        upload_file_verified(target, auth_key, local_binary, &staged_path, op_timeout, debug)?;

    let payload = serde_json::json!({
        "staged_path": staged_path,
        "service_name": service_name,
    })
    .to_string();

    let mut stream = connect_and_auth(
        target,
        auth_key,
        SessionMode::SelfUpgrade,
        payload,
        op_timeout,
        debug,
    )?;

    match read_frame(&mut stream).map_err(|e| format!("failed to read upgrade verdict: {e}"))? {
        Frame::ScreenResp(resp_json) => {
            let val: serde_json::Value = serde_json::from_str(&resp_json)
                .map_err(|e| format!("invalid upgrade response JSON: {e}"))?;
            let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            if !ok {
                let err = val
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("remote self-upgrade failed")
                    .to_string();
                if as_json {
                    println!("{resp_json}");
                }
                return Err(err);
            }
            let message = val
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("self-upgrade scheduled")
                .to_string();
            if as_json {
                let summary = serde_json::json!({
                    "ok": true,
                    "previous_version": info.version,
                    "os": info.os,
                    "arch": info.arch,
                    "staged_path": staged_path,
                    "bytes": bytes,
                    "blake2b": hex_prefix(&hash),
                    "service_name": service_name,
                    "message": message,
                });
                println!("{}", serde_json::to_string(&summary).unwrap());
            } else {
                println!(
                    "uploaded {local_binary} -> {staged_path} ({bytes} bytes, blake2b={})",
                    hex_prefix(&hash)
                );
                println!("upgrade triggered (from v{}): {message}", info.version);
            }
            Ok(())
        }
        other => Err(format!("unexpected upgrade response frame: {other:?}")),
    }
}
