//! Authenticated remote PTY / command-execution session handler.

use crate::audit::AuditLogger;
use crate::netstack::{ChannelStream, NetStats};
use crate::protocol::{
    generate_nonce, read_frame, verify_auth_proof, write_frame, Frame, SessionMode, FILE_CHUNK_SIZE,
};
use crate::pty::PtyProcess;
use crate::wire::Key;
use blake2::digest::{consts::U32, Digest};
use blake2::Blake2b;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use subtle::ConstantTimeEq;

/// Shared runtime context passed into every accepted TCP session.
#[derive(Clone)]
pub struct SessionContext {
    pub auth_key: Key,
    pub shell: String,
    pub overlay_ip: Ipv4Addr,
    pub listen_port: u16,
    pub service_name: String,
    pub start_time: Instant,
    pub stats: Arc<NetStats>,
    pub audit: AuditLogger,
    pub debug: bool,
}

#[derive(Deserialize)]
struct SelfUpgradePayload {
    staged_path: String,
    #[serde(default)]
    service_name: Option<String>,
}

/// Handle one accepted TCP session:
///   1. Send 32-byte CSPRNG challenge
///   2. Verify BLAKE2b-256 auth proof in constant time
///   3. Dispatch by `SessionMode` (PTY, ExecJson, File/Dir transfer, Screen/Clip/UIA, TcpForward, NodeInfo, SelfUpgrade)
pub fn handle_channel_session(mut stream: ChannelStream, ctx: SessionContext) {
    let peer = stream.peer_addr().to_string();
    let debug = ctx.debug;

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
            ctx.audit.log(&peer, "auth", "unexpected handshake frame", false);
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

    if !verify_auth_proof(&ctx.auth_key, &nonce, &req.proof) {
        if debug {
            eprintln!("[WARN] [{peer}] authentication FAILED (invalid proof)");
        }
        ctx.audit.log(&peer, "auth", "invalid proof", false);
        let _ = write_frame(&mut stream, &Frame::AuthErr("authentication failed".into()));
        return;
    }

    #[cfg(all(feature = "desktop", target_os = "macos"))]
    if crate::screen::mac_service::active()
        && !crate::screen::mac_service::allowed(req.mode, &req.command)
    {
        ctx.audit.log(&peer, "desktop_broker", "unsupported session", false);
        let _ = write_frame(&mut stream, &Frame::AuthErr("desktop-only service".into()));
        return;
    }

    #[cfg(not(feature = "desktop"))]
    if matches!(req.mode, SessionMode::Screen) {
        ctx.audit.log(&peer, "screen", "headless agent", false);
        let _ = write_frame(&mut stream, &Frame::AuthErr("desktop unavailable on headless agent".into()));
        return;
    }

    #[cfg(not(feature = "desktop"))]
    {
        let file = matches!(req.mode, SessionMode::FileGet | SessionMode::FilePut | SessionMode::DirPut | SessionMode::DirGet);
        stream.mode.store(if file { 2 } else { 1 }, std::sync::atomic::Ordering::Release);
    }
    if let Err(e) = write_frame(&mut stream, &Frame::AuthOk) {
        if debug {
            eprintln!("[DEBUG] [{peer}] failed to send AUTH_OK: {e}");
        }
        return;
    }

    match req.mode {
        SessionMode::FilePut => {
            let ok = handle_file_put(&mut stream, &req.command, &peer, debug);
            ctx.audit.log(&peer, "file_put", &req.command, ok);
            return;
        }
        SessionMode::FileGet => {
            let ok = handle_file_get(&mut stream, &req.command, &peer, debug);
            ctx.audit.log(&peer, "file_get", &req.command, ok);
            return;
        }
        SessionMode::DirPut => {
            let ok = crate::archive::handle_dir_put(&mut stream, &req.command, &peer, debug);
            ctx.audit.log(&peer, "dir_put", &req.command, ok);
            return;
        }
        SessionMode::DirGet => {
            let ok = crate::archive::handle_dir_get(&mut stream, &req.command, &peer, debug);
            ctx.audit.log(&peer, "dir_get", &req.command, ok);
            return;
        }
        SessionMode::Screen => {
            #[cfg(feature = "desktop")]
            handle_screen_session(&mut stream, &peer, &ctx.audit, debug);
            return;
        }
        SessionMode::TcpForward => {
            ctx.audit.log(
                &peer,
                "tcp_forward",
                &req.command,
                !req.command.trim().is_empty(),
            );
            crate::tunnel::handle_tcp_forward(stream, &req.command, debug);
            return;
        }
        SessionMode::ExecJson => {
            if debug {
                eprintln!("[INFO] [{peer}] exec_json -> {:?}", req.command);
            }
            let out = crate::exec_pipe::run_exec_pipe(&ctx.shell, &req.command);
            ctx.audit.log(&peer, "exec_json", &req.command, out.ok);
            let json = serde_json::to_string(&out).unwrap_or_else(|_| {
                r#"{"ok":false,"exit_code":-1,"duration_ms":0,"stdout":"","stderr":"serialize error"}"#
                    .to_string()
            });
            let _ = write_frame(&mut stream, &Frame::ScreenResp(json));
            return;
        }
        SessionMode::NodeInfo => {
            let info = crate::audit::collect_node_info(
                ctx.overlay_ip,
                ctx.listen_port,
                ctx.start_time,
                &ctx.stats,
            );
            ctx.audit.log(&peer, "node_info", &info.version, true);
            let json = serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_string());
            let _ = write_frame(&mut stream, &Frame::ScreenResp(json));
            return;
        }
        SessionMode::SelfUpgrade => {
            let (staged_path, svc_name) = if req.command.trim_start().starts_with('{') {
                match serde_json::from_str::<SelfUpgradePayload>(&req.command) {
                    Ok(p) => (
                        p.staged_path,
                        p.service_name
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| ctx.service_name.clone()),
                    ),
                    Err(e) => {
                        let msg = format!("invalid self-upgrade payload: {e}");
                        ctx.audit.log(&peer, "self_upgrade", &msg, false);
                        let resp = serde_json::json!({"ok": false, "error": msg}).to_string();
                        let _ = write_frame(&mut stream, &Frame::ScreenResp(resp));
                        return;
                    }
                }
            } else {
                (req.command.clone(), ctx.service_name.clone())
            };

            if debug {
                eprintln!(
                    "[INFO] [{peer}] self_upgrade -> staged='{staged_path}' service='{svc_name}'"
                );
            }
            let res = crate::audit::trigger_self_upgrade(&staged_path, &svc_name);
            ctx.audit.log(
                &peer,
                "self_upgrade",
                &format!("service={svc_name} staged={staged_path}"),
                res.is_ok(),
            );
            let resp = match res {
                Ok(message) => serde_json::json!({"ok": true, "message": message}).to_string(),
                Err(error) => serde_json::json!({"ok": false, "error": error}).to_string(),
            };
            let _ = write_frame(&mut stream, &Frame::ScreenResp(resp));
            return;
        }
        SessionMode::Interactive | SessionMode::Exec => {}
    }

    let cmd_opt = match req.mode {
        SessionMode::Interactive => {
            ctx.audit.log(&peer, "connect", &ctx.shell, true);
            None
        }
        SessionMode::Exec => {
            ctx.audit.log(&peer, "exec", &req.command, true);
            Some(req.command.as_str())
        }
        _ => unreachable!(),
    };

    let shell = ctx.shell;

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

fn handle_file_put(stream: &mut ChannelStream, remote_path: &str, peer: &str, debug: bool) -> bool {
    if remote_path.trim().is_empty() {
        let _ = write_frame(stream, &Frame::FileErr("empty remote path".into()));
        return false;
    }
    let dest = Path::new(remote_path);
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = fs::create_dir_all(parent) {
                let _ = write_frame(
                    stream,
                    &Frame::FileErr(format!("create_dir_all failed: {e}")),
                );
                return false;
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
            return false;
        }
        Err(e) => {
            if debug {
                eprintln!("[DEBUG] [{peer}] put read meta failed: {e}");
            }
            return false;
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
            return false;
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
                    return false;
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
                return false;
            }
            Err(e) => {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                if debug {
                    eprintln!("[DEBUG] [{peer}] put stream error: {e}");
                }
                return false;
            }
        }
    };

    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        let _ = write_frame(stream, &Frame::FileErr(format!("sync failed: {e}")));
        return false;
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
        return false;
    }

    let actual = hasher.finalize();
    if !bool::from(actual.as_slice().ct_eq(&expected_hash)) {
        let _ = fs::remove_file(&tmp_path);
        let _ = write_frame(stream, &Frame::FileErr("BLAKE2b-256 checksum mismatch".into()));
        return false;
    }

    if let Err(e) = atomic_replace(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        let _ = write_frame(stream, &Frame::FileErr(format!("rename failed: {e}")));
        return false;
    }

    let _ = write_frame(stream, &Frame::FileOk);
    if debug {
        eprintln!("[INFO] [{peer}] file put complete -> {remote_path} ({written} bytes verified)");
    }
    true
}

fn handle_file_get(stream: &mut ChannelStream, remote_path: &str, peer: &str, debug: bool) -> bool {
    if remote_path.trim().is_empty() {
        let _ = write_frame(stream, &Frame::FileErr("empty remote path".into()));
        return false;
    }
    let mut file = match File::open(remote_path) {
        Ok(f) => f,
        Err(e) => {
            let _ = write_frame(
                stream,
                &Frame::FileErr(format!("failed to open '{remote_path}': {e}")),
            );
            return false;
        }
    };
    let size = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => {
            let _ = write_frame(stream, &Frame::FileErr(format!("metadata failed: {e}")));
            return false;
        }
    };

    if debug {
        eprintln!("[INFO] [{peer}] file get <- {remote_path} ({size} bytes)");
    }

    if write_frame(stream, &Frame::FileMeta(size)).is_err() {
        return false;
    }

    let mut hasher = Blake2b::<U32>::new();
    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                if write_frame(stream, &Frame::Data(buf[..n].to_vec())).is_err() {
                    return false;
                }
            }
            Err(e) => {
                let _ = write_frame(stream, &Frame::FileErr(format!("read failed: {e}")));
                return false;
            }
        }
    }

    let digest = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    if write_frame(stream, &Frame::FileDone(hash)).is_err() {
        return false;
    }

    let _ = read_frame(stream);
    if debug {
        eprintln!("[INFO] [{peer}] file get complete <- {remote_path} ({size} bytes)");
    }
    true
}

#[cfg(feature = "desktop")]
fn audit_screen_op(req: &crate::screen::ScreenRequest) -> (&'static str, String) {
    use crate::screen::ScreenRequest;
    match req {
        ScreenRequest::Stream(opts) => ("screen_stream", format!("fps={} adaptive={}", opts.fps, opts.adaptive)),
        ScreenRequest::Shot { window, crop, .. } => {
            ("screen_shot", format!("window={window:?} crop={crop:?}"))
        }
        ScreenRequest::Windows => ("screen_windows", String::new()),
        ScreenRequest::Click {
            x,
            y,
            button,
            double,
            ..
        } => ("screen_click", format!("{x},{y} btn={button} double={double}")),
        ScreenRequest::Move { x, y, .. } => ("screen_move", format!("{x},{y}")),
        ScreenRequest::Drag { x1, y1, x2, y2, .. } => {
            ("screen_drag", format!("{x1},{y1}->{x2},{y2}"))
        }
        ScreenRequest::Scroll { delta, .. } => ("screen_scroll", format!("delta={delta}")),
        ScreenRequest::Type { text } => ("screen_type", format!("len={}", text.len())),
        ScreenRequest::Key { combo } => ("screen_key", combo.clone()),
        ScreenRequest::Focus { hwnd } => ("screen_focus", format!("hwnd={hwnd}")),
        ScreenRequest::UiTree {
            hwnd,
            max_depth,
            max_nodes,
        } => (
            "screen_ui_tree",
            format!("hwnd={hwnd:?} depth={max_depth} max={max_nodes}"),
        ),
        ScreenRequest::ClipGet => ("clip_get", String::new()),
        ScreenRequest::ClipSet { text } => ("clip_set", format!("len={}", text.len())),
    }
}

#[cfg(feature = "desktop")]
fn handle_screen_session(
    stream: &mut ChannelStream,
    peer: &str,
    audit: &AuditLogger,
    debug: bool,
) {
    use crate::screen::{handle_request, ScreenRequest, ScreenResponse, ShotResult};

    if debug {
        eprintln!("[INFO] [{peer}] screen/desktop session started");
    }

    // On Windows Service (Session 0), proxy screen/input/clipboard/UIA frames through a Session 1+ helper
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
                audit.log(peer, "screen_helper", &e, false);
                let err = serde_json::to_string(&ScreenResponse::err(e)).unwrap();
                let _ = write_frame(stream, &Frame::ScreenResp(err));
                return;
            }
        }
    } else {
        None
    };

    #[cfg(target_os="linux")]
    let _input_scope=crate::screen::linux_input::Scope::start();
    #[cfg(target_os="linux")]
    let mut last_tx: Option<(u64, std::time::Instant, std::sync::mpsc::Receiver<std::time::Instant>)> = None;
    loop {
        match read_frame(stream) {
            Ok(frame @ Frame::ScreenReq(_)) => {
                let Frame::ScreenReq(ref json) = frame else {
                    unreachable!()
                };
                #[cfg(target_os="linux")]
                let dispatched=std::time::Instant::now();
                let parsed_req = serde_json::from_str::<ScreenRequest>(json);
                if let Ok(req @ ScreenRequest::Stream(opts)) = &parsed_req {
                    let (op, detail) = audit_screen_op(req);
                    stream.set_interactive(true);
                    #[cfg(target_os="linux")]
                    stream.input_lane(false);
                    let pace=crate::screen::pace::Pace::register();
                    crate::screen::latest::relay(stream, opts.fps, &pace, |publish| {
                        let mut first = true;
                        let mut emit = |reply: Frame| {
                            if first {
                                audit.log(peer, op, &detail, matches!(reply, Frame::ScreenFrame { .. }));
                                first = false;
                            }
                            publish(reply)
                        };
                        #[cfg(target_os = "macos")]
                        if crate::screen::mac_service::active() {
                            crate::screen::mac_service::exchange(&frame, Some(&pace), &mut emit);
                            return;
                        }
                        #[cfg(windows)]
                        if let Some(h) = helper.as_mut() {
                            match h.exchange(&frame) {
                                Ok(mut next) => {
                                    if h.feedback(&pace).is_err() { return; }
                                    while emit(next).is_ok() {
                                        let Ok(frame) = h.next_frame() else { break };
                                        next = frame;
                                    }
                                }
                                Err(_) => audit.log(peer, op, &detail, false),
                            }
                            return;
                        }
                        let _ = crate::screen::streaming::run(Arc::clone(&pace),opts.clone(), &mut emit);
                    });
                    return;
                }

                let input = matches!(&parsed_req, Ok(ScreenRequest::Click { .. } | ScreenRequest::Move { .. }
                    | ScreenRequest::Drag { .. } | ScreenRequest::Scroll { .. } | ScreenRequest::Type { .. }
                    | ScreenRequest::Key { .. } | ScreenRequest::Focus { .. }));
                stream.set_interactive(input);
                #[cfg(target_os="linux")]
                stream.input_lane(input);
                #[cfg(target_os = "macos")]
                if crate::screen::mac_service::active() {
                    let mut sent = false;
                    crate::screen::mac_service::exchange(&frame, None, |reply| {
                        let ok = matches!(&reply, Frame::ScreenFrame { .. })
                            || matches!(&reply, Frame::ScreenResp(r) if serde_json::from_str::<ScreenResponse>(r).is_ok_and(|s|s.ok));
                        if let Ok(req) = &parsed_req {
                            let (op, detail) = audit_screen_op(req);
                            audit.log(peer, op, &detail, ok);
                        }
                        write_frame(stream, &reply)?;
                        sent = true;
                        Ok(())
                    });
                    if !sent { break; }
                    continue;
                }
                #[cfg(windows)]
                if let Some(ref mut h) = helper {
                    let audit_meta = parsed_req.as_ref().ok().map(audit_screen_op);
                    match h.exchange(&frame) {
                        Ok(reply) => {
                            let ok = match &reply {
                                Frame::ScreenFrame { .. } => true,
                                Frame::ScreenResp(r) => serde_json::from_str::<ScreenResponse>(r)
                                    .map(|sr| sr.ok)
                                    .unwrap_or(false),
                                _ => false,
                            };
                            let mut reply = reply;
                            if input && ok {
                                if let Frame::ScreenResp(json) = &mut reply { tag_screen_input(json); }
                            }
                            if let Some((op, detail)) = audit_meta {
                                audit.log(peer, op, &detail, ok);
                            }
                            if write_frame(stream, &reply).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            if let Some((op, detail)) = audit_meta {
                                audit.log(peer, op, &detail, false);
                            }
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

                let req = match parsed_req {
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
                let (audit_op, audit_detail) = audit_screen_op(&req);

                #[cfg(target_os="linux")]
                let routing=std::time::Instant::now();
                #[cfg(target_os="linux")]
                let _input_cpu = input.then(|| {
                    crate::screen::linux_input::begin(json);
                    if crate::screen::pace::inherit_input_cpu() {
                        // Avoid two affinity migrations per input. Never widen
                        // the thread's inherited CPU set or alter its priority.
                        crate::screen::linux_input::inherited_cpu();
                        None
                    } else {
                        crate::screen::linux_schedule::enter(crate::screen::linux_schedule::Role::Input)
                    }
                });
                #[cfg(target_os="linux")]
                let execution=std::time::Instant::now();
                let result=handle_request(req);
                #[cfg(target_os="linux")]
                let done=std::time::Instant::now();
                #[cfg(target_os="linux")]
                let trace=input.then(||crate::screen::linux_input::finish(matches!(&result,Ok(Err(r)) if r.ok),stream.received_at().elapsed()));
                match result {
                    Ok(Ok(ShotResult::Unchanged { hash })) => {
                        audit.log(peer, audit_op, &audit_detail, true);
                        let resp = ScreenResponse::unchanged(hash);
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
                        audit.log(peer, audit_op, &audit_detail, true);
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
                        let mut resp_json = serde_json::to_string(&resp).unwrap();
                        #[cfg(target_os="linux")]
                        let notify=std::time::Instant::now();
                        if input && resp.ok { tag_screen_input(&mut resp_json); }
                        #[cfg(target_os="linux")]
                        let auditing=std::time::Instant::now();
                        audit.log(peer, audit_op, &audit_detail, resp.ok);
                        #[cfg(target_os="linux")]
                        if let Some(mut t)=trace {
                            let mut ack:serde_json::Value=serde_json::from_str(&resp_json).unwrap();
                            let id=ack["input_generation"].as_u64().unwrap_or_default();
                            let us=|d:std::time::Duration|d.as_micros() as u64;
                            t["route_us"]=us(routing.duration_since(dispatched)).into();
                            t["affinity_setup_us"]=us(execution.duration_since(routing)).into();
                            t["notify_us"]=us(auditing.duration_since(notify)).into();
                            t["audit_us"]=us(auditing.elapsed()).into();
                            t["queue_us"]=us(dispatched.saturating_duration_since(stream.received_at())).into();
                            t["dispatch_us"]=us(execution.duration_since(dispatched)).into();
                            t["execute_us"]=us(done.duration_since(execution)).into();
                            t["reply_us"]=us(done.elapsed()).into();
                            t["agent_us"]=us(stream.received_at().elapsed()).into();
                            if let Some((previous,at,rx))=last_tx.take(){
                                if let Ok(end)=rx.try_recv(){
                                    t["previous_generation"]=previous.into();
                                    t["previous_tcp_us"]=us(end.saturating_duration_since(at)).into();
                                }
                            }
                            ack["input_timing"]=t;
                            let mut wire=Vec::new();
                            if write_frame(&mut wire,&Frame::ScreenResp(ack.to_string())).is_err(){break}
                            let at=std::time::Instant::now();
                            let Ok(rx)=stream.queue_screen(wire) else {break};
                            last_tx=Some((id,at,rx));
                            continue;
                        }
                        if write_frame(stream, &Frame::ScreenResp(resp_json)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        audit.log(peer, audit_op, &audit_detail, false);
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

// Additive metadata keeps older screen clients and helpers compatible.
#[cfg(feature = "desktop")]
pub(crate) fn tag_screen_input(json: &mut String) {
    let generation = crate::screen::pace::input_applied();
    if let Ok(mut value) = serde_json::from_str::<serde_json::Map<String,serde_json::Value>>(json) {
        value.insert("input_generation".into(), generation.into());
        *json = serde_json::Value::Object(value).to_string();
    }
}
