//! Client for `subtty connect` (interactive TTY) and `subtty exec` (single command).
//!
//! Connects over standard TCP (e.g. across the Subnetra overlay network to a
//! Windows `subtty agent`'s virtual IP:port), authenticates with BLAKE2b-256
//! challenge-response, puts the local terminal in raw mode (for interactive),
//! and streams PTY I/O + resize events until exit.

use crate::protocol::{
    compute_auth_proof, read_frame, write_frame, AuthRequest, Frame, SessionMode,
};
use crate::wire::Key;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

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
