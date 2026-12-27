//! Non-PTY piped command execution for clean `subtty exec --json` output.
//!
//! Spawns the configured shell directly via `std::process::Command` with separate
//! `stdout` and `stderr` pipes — avoiding ConPTY / POSIX PTY ANSI control sequences,
//! echo duplication, and line-wrapping artifacts.

use crate::pty::default_shell;
use serde::{Deserialize, Serialize};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Instant;

/// Structured result emitted by `subtty exec --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecJsonOutput {
    pub ok: bool,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
}

/// Execute `command` under `shell` using clean non-PTY pipes and return separated UTF-8
/// `stdout`, `stderr`, exit code, and elapsed duration in milliseconds.
///
/// Shell invocation conventions:
/// - Windows PowerShell (`powershell` / `pwsh`): `-NoLogo -NoProfile -NonInteractive -InputFormat None -OutputFormat Text -Command "& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<utf8-b64>'))))"`
///   (avoids PowerShell 5.1's forced `#< CLIXML` stderr framing on `-EncodedCommand` and forces UTF-8 no-BOM output)
/// - Windows `cmd`: `/S /C "<command>"` (via raw argument preservation)
/// - Unix / POSIX shells: `-c <command>`
pub fn run_exec_pipe(shell: &str, command: &str) -> ExecJsonOutput {
    let effective_shell = if shell.trim().is_empty() {
        default_shell()
    } else {
        shell
    };

    let started = Instant::now();
    let mut cmd = build_pipe_command(effective_shell, command);
    cmd.stdin(Stdio::null());

    #[cfg(feature = "desktop")]
    let result = cmd.output();
    #[cfg(not(feature = "desktop"))]
    let result = bounded_output(&mut cmd);
    match result {
        Ok(out) => {
            let duration_ms = elapsed_ms(started);
            let exit_code = extract_exit_code(&out.status);
            ExecJsonOutput {
                ok: out.status.success(),
                exit_code,
                duration_ms,
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }
        }
        Err(e) => ExecJsonOutput {
            ok: false,
            exit_code: -1,
            duration_ms: elapsed_ms(started),
            stdout: String::new(),
            stderr: format!("failed to execute shell '{effective_shell}': {e}"),
        },
    }
}

// The JSON response is buffered. Bound both pipes before converting to
// UTF-8 and serializing, and never report a truncated command as successful.
#[cfg(not(feature = "desktop"))]
fn bounded_output(cmd: &mut Command) -> std::io::Result<std::process::Output> {
    use std::io::{self, Read};
    let limit = if std::env::var_os("SUBTTY_TINY").is_some() { 32 * 1024 } else { 256 * 1024 };
    let read = |pipe: &mut dyn Read| -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        pipe.take((limit + 1) as u64).read_to_end(&mut data)?;
        if data.len() > limit {
            return Err(io::Error::other("Lite JSON output limit exceeded, use file transfer"));
        }
        Ok(data)
    };
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let mut err = child.stderr.take().expect("piped stderr");
    let (stdout, stderr) = std::thread::scope(|scope| {
        let worker = scope.spawn(move || read(&mut err));
        let out = read(&mut child.stdout.take().expect("piped stdout"));
        (out, worker.join().expect("stderr reader"))
    });
    let status = child.wait()?;
    Ok(std::process::Output { status, stdout: stdout?, stderr: stderr? })
}

#[cfg(all(test, not(feature = "desktop"), unix))]
#[test]
fn oversized_json_output_reports_failure() {
    let out = run_exec_pipe("/bin/sh", "head -c 300000 /dev/zero");
    assert!(!out.ok && out.stderr.contains("output limit"));
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn extract_exit_code(status: &ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    -1
}

const PS_UTF8_PREAMBLE: &str = "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; $OutputEncoding = [Console]::OutputEncoding; $ProgressPreference = 'SilentlyContinue';\n";

/// Standard RFC 4648 Base64 encoder (zero extra dependencies).
pub fn encode_base64(input: &[u8]) -> String {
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

/// Wrap a PowerShell script in a UTF-8 Base64 scriptblock invocation with no-BOM UTF-8 output
/// and suppressed progress streams so Windows PowerShell 5.1 does not emit `#< CLIXML` on stderr
/// or mangle non-ASCII text in legacy OEM/ANSI code pages.
pub fn build_powershell_pipe_command(command: &str) -> String {
    let mut script = String::with_capacity(PS_UTF8_PREAMBLE.len() + command.len());
    script.push_str(PS_UTF8_PREAMBLE);
    script.push_str(command);
    let b64 = encode_base64(script.as_bytes());
    format!(
        "& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))))"
    )
}

#[cfg(windows)]
fn build_pipe_command(shell: &str, command: &str) -> Command {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let mut cmd = Command::new(shell);
    cmd.creation_flags(CREATE_NO_WINDOW);

    let lower = shell.to_ascii_lowercase();
    if lower.contains("powershell") || lower.contains("pwsh") {
        let wrapped = build_powershell_pipe_command(command);
        cmd.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-OutputFormat",
            "Text",
            "-Command",
            &wrapped,
        ]);
    } else if lower.contains("cmd") {
        // Use raw_arg so Rust's CRT quoting does not mangle inner double quotes under cmd.exe /S /C.
        cmd.raw_arg(format!("/S /C \"{command}\""));
    } else if lower.contains("bash") || lower.ends_with("sh") || lower.ends_with("sh.exe") {
        cmd.args(["-c", command]);
    } else {
        cmd.args(["/C", command]);
    }
    cmd
}

#[cfg(not(windows))]
fn build_pipe_command(shell: &str, command: &str) -> Command {
    let mut cmd = Command::new(shell);
    cmd.args(["-c", command]);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_pipe_echo_hello() {
        let res = run_exec_pipe(default_shell(), "echo hello");
        assert!(res.ok, "expected ok=true, got: {res:?}");
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stdout.trim(), "hello");
        assert!(res.stderr.trim().is_empty(), "expected empty stderr, got: {:?}", res.stderr);
    }

    #[test]
    fn exec_pipe_separates_stdout_and_stderr() {
        #[cfg(windows)]
        let script = "Write-Output 'out-line'; [Console]::Error.WriteLine('err-line')";
        #[cfg(not(windows))]
        let script = "echo out-line; echo err-line >&2";

        let res = run_exec_pipe(default_shell(), script);
        assert!(res.ok, "expected ok=true, got: {res:?}");
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stdout.trim(), "out-line");
        assert_eq!(res.stderr.trim(), "err-line");
    }

    #[test]
    fn exec_pipe_nonzero_exit_code() {
        #[cfg(windows)]
        let script = "[Console]::Error.WriteLine('boom'); exit 42";
        #[cfg(not(windows))]
        let script = "echo boom >&2; exit 42";

        let res = run_exec_pipe(default_shell(), script);
        assert!(!res.ok);
        assert_eq!(res.exit_code, 42);
        assert_eq!(res.stderr.trim(), "boom");
    }

    #[test]
    fn exec_pipe_json_roundtrip_and_missing_shell() {
        let res = run_exec_pipe("/nonexistent/subtty-missing-shell", "echo hi");
        assert!(!res.ok);
        assert_eq!(res.exit_code, -1);
        assert!(res.stderr.contains("failed to execute shell"));

        let json = serde_json::to_string(&res).unwrap();
        let decoded: ExecJsonOutput = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, res);
    }

    #[test]
    fn powershell_pipe_wrapper_encodes_utf8_and_avoids_clixml() {
        // RFC 4648 base64 vectors
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");

        let user_cmd = "Write-Output \"你好 'world'\"; [Console]::Error.WriteLine(\"err\"); exit 42";
        let wrapped = build_powershell_pipe_command(user_cmd);
        assert!(wrapped.starts_with(
            "& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"
        ));
        assert!(wrapped.ends_with("'))))"));
        assert!(wrapped.is_ascii(), "wrapper command line must be pure ASCII");

        // Extract and verify base64 payload matches exact UTF-8 preamble + user command
        let prefix = "& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('";
        let suffix = "'))))";
        let b64 = &wrapped[prefix.len()..wrapped.len() - suffix.len()];
        let expected = format!("{PS_UTF8_PREAMBLE}{user_cmd}");
        assert_eq!(b64, encode_base64(expected.as_bytes()));
    }
}
