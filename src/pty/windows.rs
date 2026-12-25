//! Native Windows ConPTY backend (`CreatePseudoConsole` + `JobObject`).
//!
//! Zero external dependencies; uses Win32 APIs built into Windows 10 1809+ /
//! Windows 11 / Windows Server 2019+. Every spawned shell is assigned to a
//! Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so disconnecting or
//! stopping the service cleanly terminates the entire child process tree.

use super::{encode_powershell_command, PtyHandle, PtyResizer, SpawnedPty};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTF_USESTDHANDLES,
    STARTUPINFOEXW,
};

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn last_err(ctx: &str) -> io::Error {
    let code = unsafe { GetLastError() };
    io::Error::new(
        io::ErrorKind::Other,
        format!("{ctx} failed (win32 error {code})"),
    )
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct PipeReader(HANDLE);
unsafe impl Send for PipeReader {}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                self.0,
                buf.as_mut_ptr(),
                buf.len().min(u32::MAX as usize) as u32,
                &mut read_bytes,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            // ERROR_BROKEN_PIPE (109) / ERROR_PIPE_NOT_CONNECTED (233) = clean EOF
            if err == 109 || err == 233 {
                return Ok(0);
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(read_bytes as usize)
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct PipeWriter(HANDLE);
unsafe impl Send for PipeWriter {}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                self.0,
                buf.as_ptr(),
                buf.len().min(u32::MAX as usize) as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct WinResizer(Arc<Mutex<Option<HPCON>>>);
unsafe impl Send for WinResizer {}
unsafe impl Sync for WinResizer {}

impl PtyResizer for WinResizer {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        let guard = self.0.lock().unwrap();
        let Some(hpc) = *guard else {
            return Ok(());
        };
        let size = COORD {
            X: cols as i16,
            Y: rows as i16,
        };
        let hr = unsafe { ResizePseudoConsole(hpc, size) };
        if hr != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("ResizePseudoConsole failed (HRESULT 0x{hr:08x})"),
            ));
        }
        Ok(())
    }
}

pub struct PtyProcess {
    hpc: Arc<Mutex<Option<HPCON>>>,
    process: HANDLE,
    job: HANDLE,
    closed: bool,
}

unsafe impl Send for PtyProcess {}

impl PtyProcess {
    pub fn spawn(shell: &str, command: Option<&str>, cols: u16, rows: u16) -> io::Result<SpawnedPty> {
        unsafe {
            let mut pty_in_read: HANDLE = null_mut();
            let mut pty_in_write: HANDLE = null_mut();
            let mut pty_out_read: HANDLE = null_mut();
            let mut pty_out_write: HANDLE = null_mut();

            if CreatePipe(&mut pty_in_read, &mut pty_in_write, null(), 0) == 0 {
                return Err(last_err("CreatePipe(in)"));
            }
            let _in_read_guard = HandleGuard(pty_in_read);

            if CreatePipe(&mut pty_out_read, &mut pty_out_write, null(), 0) == 0 {
                CloseHandle(pty_in_write);
                return Err(last_err("CreatePipe(out)"));
            }
            let _out_write_guard = HandleGuard(pty_out_write);

            let size = COORD {
                X: cols as i16,
                Y: rows as i16,
            };
            let mut hpc: HPCON = 0;
            let hr = CreatePseudoConsole(size, pty_in_read, pty_out_write, 0, &mut hpc);
            if hr != 0 {
                CloseHandle(pty_in_write);
                CloseHandle(pty_out_read);
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("CreatePseudoConsole failed (HRESULT 0x{hr:08x})"),
                ));
            }

            // Prepare STARTUPINFOEXW with PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
            let mut attr_size: usize = 0;
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size);
            let mut attr_buf = vec![0u8; attr_size];
            let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;

            if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
                ClosePseudoConsole(hpc);
                CloseHandle(pty_in_write);
                CloseHandle(pty_out_read);
                return Err(last_err("InitializeProcThreadAttributeList"));
            }

            if UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                hpc as *const _,
                std::mem::size_of::<HPCON>(),
                null_mut(),
                null_mut(),
            ) == 0
            {
                DeleteProcThreadAttributeList(attr_list);
                ClosePseudoConsole(hpc);
                CloseHandle(pty_in_write);
                CloseHandle(pty_out_read);
                return Err(last_err("UpdateProcThreadAttribute"));
            }

            let mut si: STARTUPINFOEXW = std::mem::zeroed();
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.lpAttributeList = attr_list;

            let cmdline_str = match command {
                Some(cmd) if !cmd.is_empty() => {
                    let lower = shell.to_ascii_lowercase();
                    if lower.contains("powershell") || lower.contains("pwsh") {
                        // Use UTF-16LE Base64 -EncodedCommand so Windows CreateProcessW /
                        // CommandLineToArgvW never strips bare double quotes or mangles escaping.
                        format!("{shell} -NoLogo -EncodedCommand {}", encode_powershell_command(cmd))
                    } else if lower.contains("cmd") {
                        // /S strips only the single outer pair of quotes and preserves inner quotes.
                        format!("{shell} /S /C \"{cmd}\"")
                    } else {
                        format!("{shell} /C {cmd}")
                    }
                }
                _ => shell.to_string(),
            };
            let mut cmdline = to_wide_null(&cmdline_str);

            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ok = CreateProcessW(
                null(),
                cmdline.as_mut_ptr(),
                null(),
                null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT,
                null(),
                null(),
                &si.StartupInfo,
                &mut pi,
            );
            DeleteProcThreadAttributeList(attr_list);

            if ok == 0 {
                let err = last_err("CreateProcessW");
                ClosePseudoConsole(hpc);
                CloseHandle(pty_in_write);
                CloseHandle(pty_out_read);
                return Err(err);
            }

            CloseHandle(pi.hThread);

            // Bind child process tree to a Job Object so disconnect kills all descendants
            let job = CreateJobObjectW(null(), null());
            if !job.is_null() {
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                AssignProcessToJobObject(job, pi.hProcess);
            }

            // ConPTY duplicated the pipe endpoints; close our copies of the child side
            // (_in_read_guard and _out_write_guard drop automatically here).

            let hpc_shared = Arc::new(Mutex::new(Some(hpc)));
            Ok(SpawnedPty {
                reader: Box::new(PipeReader(pty_out_read)),
                writer: Box::new(PipeWriter(pty_in_write)),
                resizer: Box::new(WinResizer(Arc::clone(&hpc_shared))),
                handle: Box::new(PtyProcess {
                    hpc: hpc_shared,
                    process: pi.hProcess,
                    job,
                    closed: false,
                }),
            })
        }
    }
}

impl PtyHandle for PtyProcess {
    fn wait_exit(&mut self) -> io::Result<i32> {
        unsafe {
            let wait = WaitForSingleObject(self.process, INFINITE);
            if wait != WAIT_OBJECT_0 {
                return Err(last_err("WaitForSingleObject"));
            }
            let mut code: u32 = 0;
            GetExitCodeProcess(self.process, &mut code);
            // Close the pseudo-console immediately after the main shell process exits so
            // conhost.exe flushes remaining output and closes pty_out_write, letting the
            // output reader thread receive EOF instead of blocking until --timeout.
            if let Ok(mut guard) = self.hpc.lock() {
                if let Some(h) = guard.take() {
                    ClosePseudoConsole(h);
                }
            }
            Ok(code as i32)
        }
    }

    fn kill(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        unsafe {
            TerminateProcess(self.process, 1);
            if let Ok(mut guard) = self.hpc.lock() {
                if let Some(h) = guard.take() {
                    ClosePseudoConsole(h);
                }
            }
            if !self.job.is_null() {
                CloseHandle(self.job);
                self.job = null_mut();
            }
            if !self.process.is_null() {
                CloseHandle(self.process);
                self.process = null_mut();
            }
        }
    }
}

impl Drop for PtyProcess {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            unsafe {
                if let Ok(mut guard) = self.hpc.lock() {
                    if let Some(h) = guard.take() {
                        ClosePseudoConsole(h);
                    }
                }
                if !self.job.is_null() {
                    CloseHandle(self.job);
                }
                if !self.process.is_null() {
                    CloseHandle(self.process);
                }
            }
        }
    }
}
