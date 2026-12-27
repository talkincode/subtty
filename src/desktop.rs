//! Minimal local HTTP bridge for `subtty desktop` (browser `<canvas>` viewer).
//!
//! Zero external HTTP/WebSocket dependencies: keeps a dedicated authenticated stream separate from the input
//! `SessionMode::Screen` TCP connection to the remote host and serves an embedded
//! single-page HTML viewer on `127.0.0.1:<port>`.

use crate::client::connect_screen_session;
use crate::protocol::{read_frame, write_frame, Frame};
use crate::screen::{FrameMeta, ScreenRequest, ScreenResponse};
use crate::wire::Key;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

const DESKTOP_HTML: &str = include_str!("desktop.html");

pub(crate) const APPLE_SHARING: &str = "127.0.0.1:5900";

#[path="input_transport.rs"]
mod input_transport;

struct RemoteConn {
    login_port: Option<u16>,
    login_needed: Arc<Mutex<Option<std::time::Instant>>>,
    target: String,
    auth_key: Key,
    timeout_secs: Option<u64>,
    debug: bool,
    stream: Option<TcpStream>,
}

impl RemoteConn {
    fn ensure_connected(&mut self) -> Result<&mut TcpStream, String> {
        if self.stream.is_none() {
            let s = connect_screen_session(
                &self.target,
                self.auth_key,
                self.timeout_secs.or(Some(15)),
                self.debug,
            )?;
            self.stream = Some(s);
        }
        Ok(self.stream.as_mut().unwrap())
    }

    fn send_req(&mut self, req: &ScreenRequest) -> Result<Frame, String> {
        self.send_timed(req,None,&mut input_transport::Timing::default())
    }

    fn send_timed(&mut self, req:&ScreenRequest, sample:Option<[u32;3]>, timing:&mut input_transport::Timing) -> Result<Frame,String>{
        use std::time::Instant;
        let json = if let Some(sample)=sample {
            let mut object=serde_json::to_value(req).map_err(|e| e.to_string())?;
            object["x11_feedback"]=serde_json::json!(sample);
            serde_json::to_string(&object)
        } else {serde_json::to_string(req)}.map_err(|e| format!("serialize req: {e}"))?;
        let mut attempt = 0;
        loop {
            attempt += 1;
            timing.attempts=attempt;
            timing.reused=self.stream.is_some();
            let at=Instant::now();
            let s = self.ensure_connected()?;
            timing.connect=at.elapsed().as_micros() as u64;
            let write=Instant::now();
            if let Err(e) = write_frame(s, &Frame::ScreenReq(json.clone())) {
                self.stream = None;
                if attempt >= 2 {
                    return Err(format!("remote write failed: {e}"));
                }
                continue;
            }
            timing.write=write.elapsed().as_micros() as u64;
            let wait=Instant::now();
            let mut r=input_transport::FirstRead{reader:s,first:None};
            let result=read_frame(&mut r);
            let end=Instant::now();
            let first=r.first.unwrap_or(end);
            timing.first=first.duration_since(wait).as_micros() as u64;
            timing.body=end.duration_since(first).as_micros() as u64;
            match result {
                Ok(frame) => return Ok(frame),
                Err(e) => {
                    self.stream = None;
                    if attempt >= 2 {
                        return Err(format!("remote read failed: {e}"));
                    }
                }
            }
        }
    }
}

pub fn run_desktop_viewer(
    target: &str,
    auth_key: Key,
    listen_addr: &str,
    timeout_secs: Option<u64>,
    open_browser: bool,
    debug: bool,
) -> Result<(), String> {
    run_viewer(target, auth_key, listen_addr, timeout_secs, open_browser, debug, false)
}

pub fn run_with_mac_login(
    target: &str,
    auth_key: Key,
    listen_addr: &str,
    timeout_secs: Option<u64>,
    open_browser: bool,
    debug: bool,
) -> Result<(), String> {
    run_viewer(target, auth_key, listen_addr, timeout_secs, open_browser, debug, true)
}

fn run_viewer(
    target: &str,
    auth_key: Key,
    listen_addr: &str,
    timeout_secs: Option<u64>,
    open_browser: bool,
    debug: bool,
    mac_login: bool,
) -> Result<(), String> {
    // Verify connection upfront before opening browser
    let initial_stream =
        connect_screen_session(target, auth_key, timeout_secs.or(Some(15)), debug)?;

    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind local viewer on {listen_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let login_needed = Arc::new(Mutex::new(None::<std::time::Instant>));
    let login_port = if mac_login {
        if !local_addr.ip().is_loopback() {
            return Err("--mac-login requires a loopback viewer".into());
        }
        let relay = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let port = relay.local_addr().map_err(|e| e.to_string())?.port();
        let host = target.to_owned();
        let gate = Arc::clone(&login_needed);
        thread::spawn(move || {
            for local in relay.incoming().flatten() {
                // Never offer new native sessions after the desktop returns.
                if !gate.lock().unwrap().is_some_and(|t| t.elapsed().as_secs() < 5) {
                    continue;
                }
                let host = host.clone();
                thread::spawn(move || {
                    let _ = crate::tunnel::handle_local_forward_conn(local, APPLE_SHARING,
                        &|dest| crate::client::connect_tcp_forward(&host, auth_key, dest, timeout_secs, debug), debug);
                });
            }
        });
        Some(port)
    } else { None };
    let url = format!("http://{local_addr}/");

    eprintln!("subtty desktop viewer ready:");
    eprintln!("  remote : {target}");
    eprintln!("  local  : {url}");
    eprintln!("  stop   : Ctrl+C");

    if open_browser {
        try_open_browser(&url);
    }

    let conn = Arc::new(Mutex::new(RemoteConn {
        login_port,
        login_needed,
        target: target.to_string(),
        auth_key,
        timeout_secs,
        debug,
        stream: Some(initial_stream),
    }));

    for incoming in listener.incoming() {
        let Ok(stream) = incoming else { continue };
        let conn_c = Arc::clone(&conn);
        thread::spawn(move || {
            let _ = handle_http(stream, conn_c);
        });
    }
    Ok(())
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(windows)]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

fn percent_encode_header(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' ') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn stream_http(
    mut browser: TcpStream,
    conn: Arc<Mutex<RemoteConn>>,
    query: &str,
) -> std::io::Result<()> {
    use crate::screen::streaming::StreamOptions;
    let options = StreamOptions {
        scale: parse_query_param(query, "scale")
            .and_then(|v| v.parse::<f32>().ok())
            .filter(|s| s.is_finite())
            .unwrap_or(1.0)
            .clamp(0.2, 1.0),
        quality: parse_query_param(query, "quality")
            .and_then(|v| v.parse().ok())
            .unwrap_or(90),
        fps: parse_query_param(query, "fps")
            .and_then(|v| v.parse().ok())
            .unwrap_or(15),
        h264: parse_query_param(query, "h264").as_deref() == Some("1"),
        dxgi: parse_query_param(query, "dxgi").as_deref() == Some("1"),
        tiles: parse_query_param(query, "tiles").as_deref() == Some("1"),
        adaptive: parse_query_param(query, "adaptive").as_deref() != Some("0"),
    };
    let (target, key, timeout, debug, login_needed) = {
        let c = conn.lock().unwrap();
        (c.target.clone(), c.auth_key, c.timeout_secs, c.debug, Arc::clone(&c.login_needed))
    };
    let mut remote = connect_screen_session(&target, key, timeout.or(Some(15)), debug)
        .map_err(std::io::Error::other)?;
    remote.set_nodelay(true)?;
    browser.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
    browser.set_nodelay(true)?;
    let json = serde_json::to_string(&ScreenRequest::Stream(options))?;
    write_frame(&mut remote, &Frame::ScreenReq(json))?;
    let mut first = true;
    loop {
        // Start at the first available byte to exclude idle capture time.
        remote.peek(&mut [0u8; 1])?;
        let started = std::time::Instant::now();
        let mut frame = read_frame(&mut remote)?;
        let read_us = started.elapsed().as_micros() as u64;
        if let Frame::ScreenFrame { meta_json, .. } = &mut frame {
            *login_needed.lock().unwrap() = None;
            let mut meta: serde_json::Value = serde_json::from_str(meta_json)?;
            if let Some(transport) = meta.get_mut("transport").and_then(|v| v.as_object_mut()) {
                transport.insert("read_us".into(),read_us.into());
                *meta_json=meta.to_string();
            }
        }
        if let Frame::ScreenResp(json) = &frame {
            let resp: ScreenResponse = serde_json::from_str(json)?;
            if !resp.ok && serde_json::from_str::<serde_json::Value>(json)?["mac_login"] == true {
                *login_needed.lock().unwrap() = Some(std::time::Instant::now());
            }
            if first
                && resp
                    .error
                    .as_deref()
                    .is_some_and(|e| e.contains("unknown variant"))
            {
                return browser.write_all(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        } else if !matches!(frame, Frame::ScreenFrame { .. }) {
            return Err(std::io::Error::other("unexpected screen stream record"));
        }
        if first {
            browser.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n")?;
            first = false;
        }
        write_frame(&mut browser, &frame)?;
        write_frame(&mut remote, &Frame::Pong)?;
    }
}

fn handle_http(mut stream: TcpStream, conn: Arc<Mutex<RemoteConn>>) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    let mut content_len: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match (method, path) {
        ("GET", "/") => {
            let port = conn.lock().unwrap().login_port;
            let html = DESKTOP_HTML.replace("<!--APPLE_LOGIN-->", &port.map_or_else(String::new, |p|
                format!(r#"<a id="appleLogin" href="vnc://127.0.0.1:{p}" style="color:white">Open Apple Screen Sharing</a>"#)));
            let body = html.as_bytes();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                body.len()
            )?;
            stream.write_all(body)?;
        }
        ("GET", "/stream") => return stream_http(stream, conn, query),
        ("GET", "/frame") => {
            let scale: f32 = parse_query_param(query, "scale")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1.0);
            let quality: u8 = parse_query_param(query, "quality")
                .and_then(|v| v.parse().ok())
                .unwrap_or(90);
            let hash: Option<u64> =
                parse_query_param(query, "hash").and_then(|v| v.parse().ok());

            let req = ScreenRequest::Shot {
                scale,
                quality,
                if_changed_hash: hash,
                window: None,
                crop: None,
            };
            let reply = {
                let mut guard = conn.lock().unwrap();
                guard.send_req(&req)
            };

            match reply {
                Ok(Frame::ScreenFrame {
                    width,
                    height,
                    real_width,
                    real_height,
                    meta_json,
                    jpeg,
                }) => {
                    let meta: FrameMeta =
                        serde_json::from_str(&meta_json).unwrap_or(FrameMeta {
                            hash: 0,
                            active_window: String::new(),
                            origin_x: 0,
                            origin_y: 0,
                        });
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Subtty-Width: {}\r\nX-Subtty-Height: {}\r\nX-Subtty-Real-Width: {}\r\nX-Subtty-Real-Height: {}\r\nX-Subtty-Hash: {}\r\nX-Subtty-Window: {}\r\nConnection: close\r\n\r\n",
                        jpeg.len(),
                        width,
                        height,
                        real_width,
                        real_height,
                        meta.hash,
                        percent_encode_header(&meta.active_window),
                    )?;
                    stream.write_all(&jpeg)?;
                }
                Ok(Frame::ScreenResp(json)) => {
                    let resp: ScreenResponse =
                        serde_json::from_str(&json).unwrap_or_else(|_| ScreenResponse::err(json));
                    if resp.unchanged == Some(true) {
                        write!(
                            stream,
                            "HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
                        )?;
                    } else {
                        let msg = resp.error.unwrap_or_else(|| "capture error".into());
                        write!(
                            stream,
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            msg.len(),
                            msg
                        )?;
                    }
                }
                Ok(other) => {
                    let msg = format!("unexpected frame: {other:?}");
                    write!(
                        stream,
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        msg.len(),
                        msg
                    )?;
                }
                Err(e) => {
                    write!(
                        stream,
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        e.len(),
                        e
                    )?;
                }
            }
        }
        ("POST", "/input") => {
            let received=std::time::Instant::now();
            let mut phases=input_transport::Timing::default();
            let mut body = vec![0u8; content_len.min(64 * 1024)];
            if !body.is_empty() {
                reader.read_exact(&mut body)?;
            }
            let req: ScreenRequest = match serde_json::from_slice(&body) {
                Ok(ScreenRequest::Stream(_)) => {
                    return stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
                Ok(r) => r,
                Err(e) => {
                    let msg = format!("bad json: {e}");
                    write!(
                        stream,
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        msg.len(),
                        msg
                    )?;
                    return Ok(());
                }
            };
            #[derive(serde::Deserialize)]
            struct Hint { x11_feedback: Option<[u32;3]> }
            let sample=serde_json::from_slice::<Hint>(&body).ok().and_then(|v|v.x11_feedback);
            let queued=std::time::Instant::now();
            let (reply,wait,remote) = {
                let mut guard = conn.lock().unwrap();
                let start=std::time::Instant::now();
                let reply=guard.send_timed(&req,sample,&mut phases);
                (reply,start.duration_since(queued),start.elapsed())
            };
            match reply {
                Ok(Frame::ScreenResp(json)) => {
                    let json = if json.contains("\"input_timing\"") {
                        let mut ack:serde_json::Value=serde_json::from_str(&json)?;
                        if let Some(t)=ack.get_mut("input_timing").and_then(|v|v.as_object_mut()){
                            phases.attach(t);
                            t.insert("bridge_body_us".into(),(queued.duration_since(received).as_micros() as u64).into());
                            t.insert("bridge_wait_us".into(),(wait.as_micros() as u64).into());
                            t.insert("remote_us".into(),(remote.as_micros() as u64).into());
                        }
                        ack.to_string()
                    }else{json};
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        json.len(),
                        json
                    )?;
                }
                Ok(_) => {
                    let ok = r#"{"ok":true}"#;
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        ok.len(),
                        ok
                    )?;
                }
                Err(e) => {
                    let j = serde_json::to_string(&ScreenResponse::err(e)).unwrap_or_default();
                    write!(
                        stream,
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        j.len(),
                        j
                    )?;
                }
            }
        }
        _ => {
            write!(
                stream,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
            )?;
        }
    }
    Ok(())
}
