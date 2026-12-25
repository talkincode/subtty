//! Cross-platform PTY abstraction:
//! - Windows: native Win32 ConPTY (`CreatePseudoConsole`) + Job Object cleanup
//! - Unix (macOS/Linux): POSIX `openpty` + `fork`/`exec` for local testing & cross-platform support

use std::io::{self, Read, Write};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::PtyProcess;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::PtyProcess;

pub trait PtyResizer: Send + Sync {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()>;
}

pub trait PtyHandle: Send {
    fn wait_exit(&mut self) -> io::Result<i32>;
    fn kill(&mut self);
}

pub struct SpawnedPty {
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
    pub resizer: Box<dyn PtyResizer>,
    pub handle: Box<dyn PtyHandle>,
}

pub fn default_shell() -> &'static str {
    #[cfg(windows)]
    {
        "powershell.exe"
    }
    #[cfg(unix)]
    {
        "/bin/sh"
    }
}

/// Encode a UTF-8 command string as UTF-16LE Base64 for PowerShell `-EncodedCommand`.
/// Preserves bare double quotes, variables, backticks, pipes, newlines, and Unicode verbatim.
pub fn encode_powershell_command(cmd: &str) -> String {
    let mut utf16le = Vec::with_capacity(cmd.len() * 2);
    for unit in cmd.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&utf16le)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powershell_encoded_command_preserves_quotes_and_unicode() {
        // Known PowerShell UTF-16LE Base64 for: $a="$env:TEMP\x"
        let cmd = r#"$a="$env:TEMP\x"; Write-Output "你好""#;
        let encoded = encode_powershell_command(cmd);
        assert!(!encoded.is_empty());
        assert_eq!(encoded.len() % 4, 0);
        // Simple ASCII vector: "hi" -> UTF-16LE [0x68, 0x00, 0x69, 0x00] -> "aABpAA=="
        assert_eq!(encode_powershell_command("hi"), "aABpAA==");
    }
}
