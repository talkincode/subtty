//! Authenticated remote PTY / command-execution session handler.

use crate::netstack::ChannelStream;
use crate::protocol::{
    generate_nonce, read_frame, verify_auth_proof, write_frame, Frame, SessionMode, FILE_CHUNK_SIZE,
};
use crate::pty::PtyProcess;
use crate::wire::Key;
use blake2::digest::{consts::U32, Digest};
use blake2::Blake2b;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use subtle::ConstantTimeEq;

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

    match req.mode {
        SessionMode::FilePut => {
            handle_file_put(&mut stream, &req.command, &peer, debug);
            return;
        }
        SessionMode::FileGet => {
            handle_file_get(&mut stream, &req.command, &peer, debug);
            return;
        }
        SessionMode::Screen => {
            handle_screen_session(&mut stream, &peer, debug);
            return;
        }
        SessionMode::Interactive | SessionMode::Exec => {}
    }

    let cmd_opt = match req.mode {
        SessionMode::Interactive => None,
        SessionMode::Exec => Some(req.command.as_str()),
        SessionMode::FilePut | SessionMode::FileGet | SessionMode::Screen => unreachable!(),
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

fn temp_path_for(dest: &Path) -> PathBuf {
    let mut name = dest
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "file".into());
    name.push(format!(".subtty.tmp.{}", std::process::id()));
    dest.with_file_name(name)
}

fn atomic_replace(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        if dest.exists() {
            let _ = fs::remove_file(dest);
        }
    }
    fs::rename(tmp, dest)
}

fn handle_file_put(stream: &mut ChannelStream, remote_path: &str, peer: &str, debug: bool) {
    if remote_path.trim().is_empty() {
        let _ = write_frame(stream, &Frame::FileErr("empty remote path".into()));
        return;
    }
    let dest = Path::new(remote_path);
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = fs::create_dir_all(parent) {
                let _ = write_frame(
                    stream,
                    &Frame::FileErr(format!("create_dir_all failed: {e}")),
                );
                return;
            }
        }
    }

    let expected_size = match read_frame(stream) {
        Ok(Frame::FileMeta(sz)) => sz,
        Ok(other) => {
            let _ = write_frame(
                stream,
                &Frame::FileErr(format!("expected FILE_META, got {other:?}")),
            );
            return;
        }
        Err(e) => {
            if debug {
                eprintln!("[DEBUG] [{peer}] put read meta failed: {e}");
            }
            return;
        }
    };

    if debug {
        eprintln!("[INFO] [{peer}] file put -> {remote_path} ({expected_size} bytes)");
    }

    let tmp_path = temp_path_for(dest);
    let mut file = match File::create(&tmp_path) {
        Ok(f) => f,
        Err(e) => {
            let _ = write_frame(
                stream,
                &Frame::FileErr(format!("failed to create temp file: {e}")),
            );
            return;
        }
    };

    let mut hasher = Blake2b::<U32>::new();
    let mut written: u64 = 0;

    let expected_hash = loop {
        match read_frame(stream) {
            Ok(Frame::Data(chunk)) => {
                if let Err(e) = file.write_all(&chunk) {
                    drop(file);
                    let _ = fs::remove_file(&tmp_path);
                    let _ = write_frame(stream, &Frame::FileErr(format!("write failed: {e}")));
                    return;
                }
                hasher.update(&chunk);
                written += chunk.len() as u64;
            }
            Ok(Frame::FileDone(h)) => break h,
            Ok(other) => {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                let _ = write_frame(
                    stream,
                    &Frame::FileErr(format!("unexpected frame during put: {other:?}")),
                );
                return;
            }
            Err(e) => {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                if debug {
                    eprintln!("[DEBUG] [{peer}] put stream error: {e}");
                }
                return;
            }
        }
    };

    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        let _ = write_frame(stream, &Frame::FileErr(format!("sync failed: {e}")));
        return;
    }
    drop(file);

    if written != expected_size {
        let _ = fs::remove_file(&tmp_path);
        let _ = write_frame(
            stream,
            &Frame::FileErr(format!(
                "size mismatch: expected {expected_size}, got {written}"
            )),
        );
        return;
    }

    let actual = hasher.finalize();
    if !bool::from(actual.as_slice().ct_eq(&expected_hash)) {
        let _ = fs::remove_file(&tmp_path);
        let _ = write_frame(stream, &Frame::FileErr("BLAKE2b-256 checksum mismatch".into()));
        return;
    }

    if let Err(e) = atomic_replace(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        let _ = write_frame(stream, &Frame::FileErr(format!("rename failed: {e}")));
        return;
    }

    let _ = write_frame(stream, &Frame::FileOk);
    if debug {
        eprintln!("[INFO] [{peer}] file put complete -> {remote_path} ({written} bytes verified)");
    }
}

fn handle_file_get(stream: &mut ChannelStream, remote_path: &str, peer: &str, debug: bool) {
    if remote_path.trim().is_empty() {
        let _ = write_frame(stream, &Frame::FileErr("empty remote path".into()));
        return;
    }
    let mut file = match File::open(remote_path) {
        Ok(f) => f,
        Err(e) => {
            let _ = write_frame(
                stream,
                &Frame::FileErr(format!("failed to open '{remote_path}': {e}")),
            );
            return;
        }
    };
    let size = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => {
            let _ = write_frame(stream, &Frame::FileErr(format!("metadata failed: {e}")));
            return;
        }
    };

    if debug {
        eprintln!("[INFO] [{peer}] file get <- {remote_path} ({size} bytes)");
    }

    if write_frame(stream, &Frame::FileMeta(size)).is_err() {
        return;
    }

    let mut hasher = Blake2b::<U32>::new();
    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                if write_frame(stream, &Frame::Data(buf[..n].to_vec())).is_err() {
                    return;
                }
            }
            Err(e) => {
                let _ = write_frame(stream, &Frame::FileErr(format!("read failed: {e}")));
                return;
            }
        }
    }

    let digest = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    if write_frame(stream, &Frame::FileDone(hash)).is_err() {
        return;
    }

    let _ = read_frame(stream);
    if debug {
        eprintln!("[INFO] [{peer}] file get complete <- {remote_path} ({size} bytes)");
    }
}

fn handle_screen_session(stream: &mut ChannelStream, peer: &str, debug: bool) {
    use crate::screen::{handle_request, ScreenRequest, ScreenResponse, ShotResult};

    if debug {
        eprintln!("[INFO] [{peer}] screen/desktop session started");
    }

    // On Windows Service (Session 0), proxy screen/input frames through a Session 1+ helper
    #[cfg(windows)]
    let mut helper = if crate::screen::session0::is_session_zero() {
        match crate::screen::session0::Session1Helper::spawn() {
            Ok(h) => {
                if debug {
                    eprintln!("[INFO] [{peer}] spawned Session 1+ screen-helper");
                }
                Some(h)
            }
            Err(e) => {
                if debug {
                    eprintln!("[WARN] [{peer}] failed to spawn Session 1+ screen-helper: {e}");
                }
                let err = serde_json::to_string(&ScreenResponse::err(e)).unwrap();
                let _ = write_frame(stream, &Frame::ScreenResp(err));
                return;
            }
        }
    } else {
        None
    };

    loop {
        match read_frame(stream) {
            Ok(frame @ Frame::ScreenReq(_)) => {
                #[cfg(windows)]
                if let Some(ref mut h) = helper {
                    match h.exchange(&frame) {
                        Ok(reply) => {
                            if write_frame(stream, &reply).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let err = serde_json::to_string(&ScreenResponse::err(format!(
                                "screen-helper IPC error: {e}"
                            )))
                            .unwrap();
                            let _ = write_frame(stream, &Frame::ScreenResp(err));
                            break;
                        }
                    }
                    continue;
                }

                let Frame::ScreenReq(json) = frame else { unreachable!() };
                let req: ScreenRequest = match serde_json::from_str(&json) {
                    Ok(r) => r,
                    Err(e) => {
                        let err = serde_json::to_string(&ScreenResponse::err(format!(
                            "invalid screen request: {e}"
                        )))
                        .unwrap();
                        if write_frame(stream, &Frame::ScreenResp(err)).is_err() {
                            break;
                        }
                        continue;
                    }
                };

                match handle_request(req) {
                    Ok(Ok(ShotResult::Unchanged { hash })) => {
                        let resp = ScreenResponse {
                            ok: true,
                            error: None,
                            unchanged: Some(true),
                            hash: Some(hash),
                            windows: None,
                        };
                        let resp_json = serde_json::to_string(&resp).unwrap();
                        if write_frame(stream, &Frame::ScreenResp(resp_json)).is_err() {
                            break;
                        }
                    }
                    Ok(Ok(ShotResult::Frame {
                        width,
                        height,
                        real_width,
                        real_height,
                        meta,
                        jpeg,
                    })) => {
                        let meta_json = serde_json::to_string(&meta).unwrap_or_default();
                        if write_frame(
                            stream,
                            &Frame::ScreenFrame {
                                width,
                                height,
                                real_width,
                                real_height,
                                meta_json,
                                jpeg,
                            },
                        )
                        .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Err(resp)) => {
                        let resp_json = serde_json::to_string(&resp).unwrap();
                        if write_frame(stream, &Frame::ScreenResp(resp_json)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let err = serde_json::to_string(&ScreenResponse::err(e)).unwrap();
                        if write_frame(stream, &Frame::ScreenResp(err)).is_err() {
                            break;
                        }
                    }
                }
            }
            Ok(Frame::Ping) => {
                if write_frame(stream, &Frame::Pong).is_err() {
                    break;
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    if debug {
        eprintln!("[INFO] [{peer}] screen/desktop session ended");
    }
}
