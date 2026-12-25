//! Authenticated remote PTY / command-execution session handler.

use crate::netstack::ChannelStream;
use crate::protocol::{
    generate_nonce, read_frame, verify_auth_proof, write_frame, Frame, SessionMode,
};
use crate::pty::PtyProcess;
use crate::wire::Key;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::thread;

/// Handle one accepted TCP session:
///   1. Send 32-byte CSPRNG challenge
///   2. Verify BLAKE2b-256 auth proof in constant time
///   3. Spawn ConPTY (Windows) or POSIX PTY (Unix)
///   4. Bridge `DATA` / `RESIZE` / `PING` frames until shell exits, then emit `EXIT(code)`
pub fn handle_channel_session(
    mut stream: ChannelStream,
    auth_key: Key,
    shell: String,
    debug: bool,
) {
    let peer = stream.peer_addr().to_string();

    let nonce = match generate_nonce() {
        Ok(n) => n,
        Err(e) => {
            if debug {
                eprintln!("[ERROR] [{peer}] failed to generate nonce: {e}");
            }
            return;
        }
    };

    if let Err(e) = write_frame(&mut stream, &Frame::AuthChallenge(nonce)) {
        if debug {
            eprintln!("[DEBUG] [{peer}] failed to send challenge: {e}");
        }
        return;
    }

    let req = match read_frame(&mut stream) {
        Ok(Frame::AuthResponse(r)) => r,
        Ok(other) => {
            if debug {
                eprintln!("[WARN] [{peer}] unexpected handshake frame: {other:?}");
            }
            let _ = write_frame(&mut stream, &Frame::AuthErr("expected AUTH_RESPONSE".into()));
            return;
        }
        Err(e) => {
            if debug {
                eprintln!("[DEBUG] [{peer}] handshake read failed: {e}");
            }
            return;
        }
    };

    if !verify_auth_proof(&auth_key, &nonce, &req.proof) {
        if debug {
            eprintln!("[WARN] [{peer}] authentication FAILED (invalid proof)");
        }
        let _ = write_frame(&mut stream, &Frame::AuthErr("authentication failed".into()));
        return;
    }

    if let Err(e) = write_frame(&mut stream, &Frame::AuthOk) {
        if debug {
            eprintln!("[DEBUG] [{peer}] failed to send AUTH_OK: {e}");
        }
        return;
    }

    let cmd_opt = match req.mode {
        SessionMode::Interactive => None,
        SessionMode::Exec => Some(req.command.as_str()),
    };

    if debug {
        eprintln!(
            "[INFO] [{peer}] auth OK -> spawning {} (mode={:?}, {}x{}, cmd={:?})",
            shell, req.mode, req.cols, req.rows, cmd_opt
        );
    }

    let spawned = match PtyProcess::spawn(&shell, cmd_opt, req.cols, req.rows) {
        Ok(p) => p,
        Err(e) => {
            if debug {
                eprintln!("[ERROR] [{peer}] PTY spawn failed: {e}");
            }
            let _ = write_frame(
                &mut stream,
                &Frame::Data(format!("subtty: failed to spawn shell: {e}\r\n").into_bytes()),
            );
            let _ = write_frame(&mut stream, &Frame::Exit(1));
            return;
        }
    };

    let writer = Arc::new(Mutex::new(stream.try_clone_writer()));

    // Thread 1: PTY stdout/stderr -> TCP `DATA` frames
    let writer_out = Arc::clone(&writer);
    let peer_out = peer.clone();
    let mut pty_reader = spawned.reader;
    let out_thread = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match pty_reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut w = writer_out.lock().unwrap();
                    if write_frame(&mut *w, &Frame::Data(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if debug {
            eprintln!("[DEBUG] [{peer_out}] PTY output stream ended");
        }
    });

    // Thread 2: Wait for PTY process exit -> emit `EXIT` frame
    let writer_exit = Arc::clone(&writer);
    let mut handle = spawned.handle;
    let peer_exit = peer.clone();
    let exit_thread = thread::spawn(move || {
        let code = handle.wait_exit().unwrap_or(1);
        let _ = out_thread.join();
        if let Ok(mut w) = writer_exit.lock() {
            let _ = write_frame(&mut *w, &Frame::Exit(code));
        }
        if debug {
            eprintln!("[INFO] [{peer_exit}] shell exited with code {code}");
        }
        handle
    });

    // Main session loop: TCP frames -> PTY stdin / resize
    let mut pty_writer = spawned.writer;
    let resizer = spawned.resizer;
    loop {
        match read_frame(&mut stream) {
            Ok(Frame::Data(bytes)) => {
                if pty_writer.write_all(&bytes).is_err() {
                    break;
                }
                let _ = pty_writer.flush();
            }
            Ok(Frame::Resize { cols, rows }) => {
                if debug {
                    eprintln!("[DEBUG] [{peer}] resize -> {cols}x{rows}");
                }
                let _ = resizer.resize(cols, rows);
            }
            Ok(Frame::Ping) => {
                if let Ok(mut w) = writer.lock() {
                    let _ = write_frame(&mut *w, &Frame::Pong);
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    // Closing pty_writer signals EOF to the child; drop resizer and join exit_thread
    drop(pty_writer);
    drop(resizer);
    if let Ok(mut h) = exit_thread.join() {
        h.kill();
    }
}
