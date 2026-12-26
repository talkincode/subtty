//! POSIX PTY backend (`openpty` + `fork`/`exec`) for macOS/Linux testing & cross-platform use.

use super::{PtyHandle, PtyResizer, SpawnedPty};
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{FromRawFd, RawFd};

struct UnixResizer(RawFd);
impl PtyResizer for UnixResizer {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(self.0, libc::TIOCSWINSZ, &ws) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Drop for UnixResizer {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

pub struct PtyProcess {
    pid: libc::pid_t,
    waited: bool,
}

impl PtyProcess {
    pub fn spawn(shell: &str, command: Option<&str>, cols: u16, rows: u16) -> io::Result<SpawnedPty> {
        let mut master: RawFd = -1;
        let mut slave: RawFd = -1;
        let mut ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };

        // Note: libc::openpty takes `*mut winsize` on macOS and `*const winsize` on Linux.
        #[allow(clippy::unnecessary_mut_passed)]
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut ws,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let c_shell = CString::new(shell)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid shell path"))?;
        let c_flag = CString::new("-c").unwrap();
        let c_cmd = command
            .filter(|c| !c.is_empty())
            .map(CString::new)
            .transpose()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid command"))?;

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(master);
                libc::close(slave);
            }
            return Err(io::Error::last_os_error());
        }

        if pid == 0 {
            // Child process
            unsafe {
                libc::close(master);
                libc::setsid();
                #[cfg(any(target_os = "macos", target_os = "freebsd"))]
                libc::ioctl(slave, libc::TIOCSCTTY as libc::c_ulong, 0);
                #[cfg(target_os = "linux")]
                libc::ioctl(slave, libc::TIOCSCTTY, 0);
                libc::dup2(slave, 0);
                libc::dup2(slave, 1);
                libc::dup2(slave, 2);
                if slave > 2 {
                    libc::close(slave);
                }
                if let Some(ref cmd) = c_cmd {
                    let argv = [
                        c_shell.as_ptr(),
                        c_flag.as_ptr(),
                        cmd.as_ptr(),
                        std::ptr::null(),
                    ];
                    libc::execvp(c_shell.as_ptr(), argv.as_ptr());
                } else {
                    let argv = [c_shell.as_ptr(), std::ptr::null()];
                    libc::execvp(c_shell.as_ptr(), argv.as_ptr());
                }
                libc::_exit(127);
            }
        }

        // Parent process
        unsafe {
            libc::close(slave);
        }

        let writer_fd = unsafe { libc::dup(master) };
        if writer_fd < 0 {
            unsafe { libc::close(master) };
            return Err(io::Error::last_os_error());
        }
        let handle_fd = unsafe { libc::dup(master) };
        if handle_fd < 0 {
            unsafe {
                libc::close(master);
                libc::close(writer_fd);
            }
            return Err(io::Error::last_os_error());
        }

        let reader = unsafe { File::from_raw_fd(master) };
        let writer = unsafe { File::from_raw_fd(writer_fd) };

        Ok(SpawnedPty {
            reader: Box::new(reader),
            writer: Box::new(writer),
            resizer: Box::new(UnixResizer(handle_fd)),
            handle: Box::new(PtyProcess {
                pid,
                waited: false,
            }),
        })
    }
}

impl PtyHandle for PtyProcess {
    fn wait_exit(&mut self) -> io::Result<i32> {
        if self.waited {
            return Ok(0);
        }
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(self.pid, &mut status, 0) };
        self.waited = true;
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::WIFEXITED(status) {
            Ok(libc::WEXITSTATUS(status))
        } else if libc::WIFSIGNALED(status) {
            Ok(128 + libc::WTERMSIG(status))
        } else {
            Ok(1)
        }
    }

    fn kill(&mut self) {
        if !self.waited {
            unsafe {
                libc::kill(-self.pid, libc::SIGKILL);
                libc::kill(self.pid, libc::SIGKILL);
                let mut status: libc::c_int = 0;
                libc::waitpid(self.pid, &mut status, libc::WNOHANG);
            }
            self.waited = true;
        }
    }
}

impl Drop for PtyProcess {
    fn drop(&mut self) {
        self.kill();
    }
}
