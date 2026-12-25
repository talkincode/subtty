//! Hidden console password/PSK input (no echo on Windows & Unix).
//!
//! Supports the interactive workflow:
//!   1. Press Enter at the console to trigger secret input
//!   2. Type/paste the 64-hex PSK or auth token with echo disabled

use std::io::{self, BufRead, Write};

/// Wait for Enter (optional) and read a secret line with console echo disabled.
pub fn prompt_secret(wait_enter_msg: Option<&str>, prompt: &str) -> io::Result<String> {
    let mut stderr = io::stderr();
    if let Some(msg) = wait_enter_msg {
        write!(stderr, "{msg}")?;
        stderr.flush()?;
        let mut dummy = String::new();
        io::stdin().read_line(&mut dummy)?;
    }

    write!(stderr, "{prompt}")?;
    stderr.flush()?;

    let secret = read_hidden_line()?;
    writeln!(stderr)?;
    stderr.flush()?;
    Ok(secret.trim().to_string())
}

#[cfg(windows)]
fn read_hidden_line() -> io::Result<String> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };

    unsafe {
        let h_in = GetStdHandle(STD_INPUT_HANDLE);
        if h_in.is_null() || h_in == INVALID_HANDLE_VALUE {
            return read_plain_line();
        }
        let mut orig_mode: u32 = 0;
        if GetConsoleMode(h_in, &mut orig_mode) == 0 {
            // Not an interactive console (e.g. piped stdin)
            return read_plain_line();
        }

        let new_mode = orig_mode & !ENABLE_ECHO_INPUT;
        SetConsoleMode(h_in, new_mode);
        let res = read_plain_line();
        SetConsoleMode(h_in, orig_mode);
        res
    }
}

#[cfg(unix)]
fn read_hidden_line() -> io::Result<String> {
    unsafe {
        let fd = libc::STDIN_FILENO;
        if libc::isatty(fd) == 0 {
            return read_plain_line();
        }
        let mut orig: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut orig) != 0 {
            return read_plain_line();
        }
        let mut hidden = orig;
        hidden.c_lflag &= !libc::ECHO;
        libc::tcsetattr(fd, libc::TCSANOW, &hidden);
        let res = read_plain_line();
        libc::tcsetattr(fd, libc::TCSANOW, &orig);
        res
    }
}

fn read_plain_line() -> io::Result<String> {
    let mut line = String::new();
    let stdin = io::stdin();
    let mut lock = stdin.lock();
    lock.read_line(&mut line)?;
    Ok(line)
}
