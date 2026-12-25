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
