//! Windows Session 0 -> Active Console Session desktop helper bridge.
//!
//! When `subtty` runs as a Windows Service (`LocalSystem` in Session 0), Win32
//! Session 0 Isolation blocks GDI `BitBlt` and `SendInput` against the user's
//! interactive desktop. This module detects Session 0, duplicates the SYSTEM
//! primary token into `WTSGetActiveConsoleSessionId()`, and launches
//! `subtty.exe screen-helper` on `winsta0\default` connected via anonymous pipes.

use crate::protocol::{read_frame, write_frame, Frame};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId,
    SECURITY_ATTRIBUTES, TOKEN_ALL_ACCESS,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
    TerminateProcess, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn last_err(ctx: &str) -> String {
    let code = unsafe { GetLastError() };
    format!("{ctx} failed (win32 error {code})")
}

/// Returns `true` if the current process is running in Windows Session 0 (Service).
pub fn is_session_zero() -> bool {
    let mut sid: u32 = 1;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    ok != 0 && sid == 0
}

struct PipeRead(HANDLE);
impl Read for PipeRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n: u32 = 0;
        let ok = unsafe {
            ReadFile(
                self.0,
                buf.as_mut_ptr(),
                buf.len().min(u32::MAX as usize) as u32,
                &mut n,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == 109 || err == 233 {
                return Ok(0);
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(n as usize)
    }
}
impl Drop for PipeRead {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct PipeWrite(HANDLE);
impl Write for PipeWrite {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut n: u32 = 0;
        let ok = unsafe {
            WriteFile(
                self.0,
                buf.as_ptr(),
                buf.len().min(u32::MAX as usize) as u32,
                &mut n,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(n as usize)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Drop for PipeWrite {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub struct Session1Helper {
    process: HANDLE,
    stdin: PipeWrite,
    stdout: PipeRead,
}

impl Session1Helper {
    pub fn spawn() -> Result<Self, String> {
        let target_sid = unsafe { WTSGetActiveConsoleSessionId() };
        if target_sid == 0xFFFF_FFFF || target_sid == 0 {
            return Err(format!(
                "no active interactive console session found (WTSGetActiveConsoleSessionId={target_sid})"
            ));
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("failed to get current exe path: {e}"))?;
        let mut cmdline = to_wide_null(&format!("\"{}\" screen-helper", exe.display()));
        let mut desktop = to_wide_null("winsta0\\default");

        unsafe {
            let mut h_tok: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut h_tok) == 0 {
                return Err(last_err("OpenProcessToken"));
            }

            let mut h_dup: HANDLE = null_mut();
            let dup_ok = DuplicateTokenEx(
                h_tok,
                0x0200_0000, // MAXIMUM_ALLOWED
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut h_dup,
            );
            CloseHandle(h_tok);
            if dup_ok == 0 {
                return Err(last_err("DuplicateTokenEx"));
            }

            if SetTokenInformation(
                h_dup,
                TokenSessionId,
                &target_sid as *const u32 as *const _,
                std::mem::size_of::<u32>() as u32,
            ) == 0
            {
                let e = last_err("SetTokenInformation(TokenSessionId)");
                CloseHandle(h_dup);
                return Err(e);
            }

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: null_mut(),
                bInheritHandle: 1,
            };

            let mut in_read: HANDLE = null_mut();
            let mut in_write: HANDLE = null_mut();
            let mut out_read: HANDLE = null_mut();
            let mut out_write: HANDLE = null_mut();

            if CreatePipe(&mut in_read, &mut in_write, &sa, 0) == 0 {
                CloseHandle(h_dup);
                return Err(last_err("CreatePipe(in)"));
            }
            if CreatePipe(&mut out_read, &mut out_write, &sa, 0) == 0 {
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(h_dup);
                return Err(last_err("CreatePipe(out)"));
            }

            // Parent ends must not be inherited by child
            SetHandleInformation(in_write, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0);

            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = desktop.as_mut_ptr();
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = in_read;
            si.hStdOutput = out_write;
            si.hStdError = out_write;

            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ok = CreateProcessAsUserW(
                h_dup,
                null(),
                cmdline.as_mut_ptr(),
                null(),
                null(),
                1, // bInheritHandles = TRUE
                CREATE_NO_WINDOW,
                null(),
                null(),
                &si,
                &mut pi,
            );

            CloseHandle(in_read);
            CloseHandle(out_write);
            CloseHandle(h_dup);

            if ok == 0 {
                let e = last_err("CreateProcessAsUserW(screen-helper)");
                CloseHandle(in_write);
                CloseHandle(out_read);
                return Err(e);
            }
            CloseHandle(pi.hThread);

            Ok(Self {
                process: pi.hProcess,
                stdin: PipeWrite(in_write),
                stdout: PipeRead(out_read),
            })
        }
    }

    pub fn exchange(&mut self, req: &Frame) -> io::Result<Frame> {
        write_frame(&mut self.stdin, req)?;
        self.next_frame()
    }

    pub(crate) fn feedback(&self, pace: &std::sync::Arc<super::pace::Pace>) -> io::Result<()> {
        use std::os::windows::io::BorrowedHandle;
        // The helper owns the write end for this borrow; duplicate it for the
        // feedback thread only after the complete stream request was written.
        let pipe = unsafe { BorrowedHandle::borrow_raw(self.stdin.0) };
        pace.forward(pipe.try_clone_to_owned()?.into())
    }

    pub fn next_frame(&mut self) -> io::Result<Frame> {
        read_frame(&mut self.stdout)
    }
}

impl Drop for Session1Helper {
    fn drop(&mut self) {
        if !self.process.is_null() && self.process != INVALID_HANDLE_VALUE {
            unsafe {
                TerminateProcess(self.process, 0);
                CloseHandle(self.process);
            }
        }
    }
}
