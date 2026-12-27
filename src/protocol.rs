//! Framed, authenticated terminal session protocol over reliable TCP.
//!
//! Wire frame layout:
//!   `[msg_type: u8][length: u32 BE][payload: length bytes]`
//!
//! Handshake:
//!   1. Server -> Client: `AUTH_CHALLENGE` (32-byte CSPRNG nonce)
//!   2. Client -> Server: `AUTH_RESPONSE`
//!      `[proof: 32B][mode: u8][cols: u16 BE][rows: u16 BE][cmd_len: u16 BE][cmd_utf8...]`
//!      where `proof = BLAKE2b-256(key = auth_key, msg = "subtty-auth-v1" || nonce)`
//!   3. Server -> Client: `AUTH_OK` (empty) or `AUTH_ERR` (UTF-8 reason)
//!
//! Active session frames:
//!   - `DATA` (0x10): raw PTY/stdio bytes
//!   - `RESIZE` (0x11): `[cols: u16 BE][rows: u16 BE]`
//!   - `EXIT` (0x12): `[exit_code: i32 BE]`
//!   - `PING` (0x13) / `PONG` (0x14): liveness probe

use crate::wire::Key;
use blake2::digest::{consts::U32, Mac};
use blake2::Blake2bMac;
use std::io::{self, Read, Write};
use subtle::ConstantTimeEq;

pub const MAX_FRAME_LEN: usize = 8 * 1024 * 1024;
const AUTH_DOMAIN: &[u8] = b"subtty-auth-v1";

pub const MSG_AUTH_CHALLENGE: u8 = 0x01;
pub const MSG_AUTH_RESPONSE: u8 = 0x02;
pub const MSG_AUTH_OK: u8 = 0x03;
pub const MSG_AUTH_ERR: u8 = 0x04;
pub const MSG_DATA: u8 = 0x10;
pub const MSG_RESIZE: u8 = 0x11;
pub const MSG_EXIT: u8 = 0x12;
pub const MSG_PING: u8 = 0x13;
pub const MSG_PONG: u8 = 0x14;
pub const MSG_FILE_META: u8 = 0x20;
pub const MSG_FILE_DONE: u8 = 0x21;
pub const MSG_FILE_OK: u8 = 0x22;
pub const MSG_FILE_ERR: u8 = 0x23;
pub const MSG_SCREEN_REQ: u8 = 0x30;
pub const MSG_SCREEN_RESP: u8 = 0x31;
pub const MSG_SCREEN_FRAME: u8 = 0x32;

pub const FILE_CHUNK_SIZE: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    Interactive = 0,
    Exec = 1,
    FilePut = 2,
    FileGet = 3,
    Screen = 4,
    TcpForward = 5,
    DirPut = 6,
    DirGet = 7,
    ExecJson = 8,
    NodeInfo = 9,
    SelfUpgrade = 10,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    pub proof: [u8; 32],
    pub mode: SessionMode,
    pub cols: u16,
    pub rows: u16,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    AuthChallenge([u8; 32]),
    AuthResponse(AuthRequest),
    AuthOk,
    AuthErr(String),
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Exit(i32),
    Ping,
    Pong,
    FileMeta(u64),
    FileDone([u8; 32]),
    FileOk,
    FileErr(String),
    ScreenReq(String),
    ScreenResp(String),
    ScreenFrame {
        width: u16,
        height: u16,
        real_width: u16,
        real_height: u16,
        meta_json: String,
        jpeg: Vec<u8>,
    },
}

pub fn generate_nonce() -> io::Result<[u8; 32]> {
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(nonce)
}

pub fn compute_auth_proof(auth_key: &Key, nonce: &[u8; 32]) -> [u8; 32] {
    let mut mac = <Blake2bMac<U32> as Mac>::new_from_slice(auth_key).expect("32-byte key");
    mac.update(AUTH_DOMAIN);
    mac.update(nonce);
    let out = mac.finalize().into_bytes();
    let mut proof = [0u8; 32];
    proof.copy_from_slice(&out);
    proof
}

pub fn verify_auth_proof(auth_key: &Key, nonce: &[u8; 32], proof: &[u8; 32]) -> bool {
    let expected = compute_auth_proof(auth_key, nonce);
    bool::from(expected.ct_eq(proof))
}

pub fn write_frame<W: Write>(w: &mut W, frame: &Frame) -> io::Result<()> {
    let (msg_type, payload): (u8, Vec<u8>) = match frame {
        Frame::AuthChallenge(nonce) => (MSG_AUTH_CHALLENGE, nonce.to_vec()),
        Frame::AuthResponse(req) => {
            let cmd_bytes = req.command.as_bytes();
            let mut p = Vec::with_capacity(32 + 1 + 2 + 2 + 2 + cmd_bytes.len());
            p.extend_from_slice(&req.proof);
            p.push(req.mode as u8);
            p.extend_from_slice(&req.cols.to_be_bytes());
            p.extend_from_slice(&req.rows.to_be_bytes());
            p.extend_from_slice(&(cmd_bytes.len() as u16).to_be_bytes());
            p.extend_from_slice(cmd_bytes);
            (MSG_AUTH_RESPONSE, p)
        }
        Frame::AuthOk => (MSG_AUTH_OK, Vec::new()),
        Frame::AuthErr(msg) => (MSG_AUTH_ERR, msg.as_bytes().to_vec()),
        Frame::Data(data) => (MSG_DATA, data.clone()),
        Frame::Resize { cols, rows } => {
            let mut p = Vec::with_capacity(4);
            p.extend_from_slice(&cols.to_be_bytes());
            p.extend_from_slice(&rows.to_be_bytes());
            (MSG_RESIZE, p)
        }
        Frame::Exit(code) => (MSG_EXIT, code.to_be_bytes().to_vec()),
        Frame::Ping => (MSG_PING, Vec::new()),
        Frame::Pong => (MSG_PONG, Vec::new()),
        Frame::FileMeta(size) => (MSG_FILE_META, size.to_be_bytes().to_vec()),
        Frame::FileDone(hash) => (MSG_FILE_DONE, hash.to_vec()),
        Frame::FileOk => (MSG_FILE_OK, Vec::new()),
        Frame::FileErr(msg) => (MSG_FILE_ERR, msg.as_bytes().to_vec()),
        Frame::ScreenReq(json) => (MSG_SCREEN_REQ, json.as_bytes().to_vec()),
        Frame::ScreenResp(json) => (MSG_SCREEN_RESP, json.as_bytes().to_vec()),
        Frame::ScreenFrame {
            width,
            height,
            real_width,
            real_height,
            meta_json,
            jpeg,
        } => {
            let meta_bytes = meta_json.as_bytes();
            let mut p = Vec::with_capacity(10 + meta_bytes.len() + jpeg.len());
            p.extend_from_slice(&width.to_be_bytes());
            p.extend_from_slice(&height.to_be_bytes());
            p.extend_from_slice(&real_width.to_be_bytes());
            p.extend_from_slice(&real_height.to_be_bytes());
            p.extend_from_slice(&(meta_bytes.len() as u16).to_be_bytes());
            p.extend_from_slice(meta_bytes);
            p.extend_from_slice(jpeg);
            (MSG_SCREEN_FRAME, p)
        }
    };

    if payload.len() > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame payload {} exceeds max {}", payload.len(), MAX_FRAME_LEN),
        ));
    }

    let mut header = [0u8; 5];
    header[0] = msg_type;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    // Keep small control records in one TCP write even with NODELAY.
    if matches!(msg_type, MSG_SCREEN_REQ | MSG_SCREEN_RESP) && payload.len() <= 1024 {
        let mut record = [0u8; 1029];
        record[..5].copy_from_slice(&header);
        record[5..5 + payload.len()].copy_from_slice(&payload);
        w.write_all(&record[..5 + payload.len()])?;
        return w.flush();
    }
    w.write_all(&header)?;
    if !payload.is_empty() {
        w.write_all(&payload)?;
    }
    w.flush()
}

pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Frame> {
    let mut header = [0u8; 5];
    r.read_exact(&mut header)?;
    let msg_type = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    // Lite is an agent only. Its inbound frames carry commands or chunks,
    // never the multi-megabyte desktop records used by the full client.
    let limit = if cfg!(feature = "desktop") { MAX_FRAME_LEN } else { 256 * 1024 };
    if len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming frame too large: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload)?;
    }

    match msg_type {
        MSG_AUTH_CHALLENGE => {
            if payload.len() != 32 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad challenge len"));
            }
            let mut nonce = [0u8; 32];
            nonce.copy_from_slice(&payload);
            Ok(Frame::AuthChallenge(nonce))
        }
        MSG_AUTH_RESPONSE => {
            if payload.len() < 39 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad auth response len"));
            }
            let mut proof = [0u8; 32];
            proof.copy_from_slice(&payload[..32]);
            let mode = match payload[32] {
                0 => SessionMode::Interactive,
                1 => SessionMode::Exec,
                2 => SessionMode::FilePut,
                3 => SessionMode::FileGet,
                4 => SessionMode::Screen,
                5 => SessionMode::TcpForward,
                6 => SessionMode::DirPut,
                7 => SessionMode::DirGet,
                8 => SessionMode::ExecJson,
                9 => SessionMode::NodeInfo,
                10 => SessionMode::SelfUpgrade,
                _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid mode")),
            };
            let cols = u16::from_be_bytes([payload[33], payload[34]]);
            let rows = u16::from_be_bytes([payload[35], payload[36]]);
            let cmd_len = u16::from_be_bytes([payload[37], payload[38]]) as usize;
            if payload.len() != 39 + cmd_len {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad cmd_len"));
            }
            let command = String::from_utf8(payload[39..].to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "command not utf8"))?;
            Ok(Frame::AuthResponse(AuthRequest {
                proof,
                mode,
                cols: cols.max(20),
                rows: rows.max(5),
                command,
            }))
        }
        MSG_AUTH_OK => Ok(Frame::AuthOk),
        MSG_AUTH_ERR => {
            let msg = String::from_utf8_lossy(&payload).into_owned();
            Ok(Frame::AuthErr(msg))
        }
        MSG_DATA => Ok(Frame::Data(payload)),
        MSG_RESIZE => {
            if payload.len() != 4 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad resize len"));
            }
            let cols = u16::from_be_bytes([payload[0], payload[1]]).max(20);
            let rows = u16::from_be_bytes([payload[2], payload[3]]).max(5);
            Ok(Frame::Resize { cols, rows })
        }
        MSG_EXIT => {
            if payload.len() != 4 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad exit len"));
            }
            let code = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            Ok(Frame::Exit(code))
        }
        MSG_PING => Ok(Frame::Ping),
        MSG_PONG => Ok(Frame::Pong),
        MSG_FILE_META => {
            if payload.len() != 8 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad file_meta len"));
            }
            let size = u64::from_be_bytes(payload.try_into().unwrap());
            Ok(Frame::FileMeta(size))
        }
        MSG_FILE_DONE => {
            if payload.len() != 32 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad file_done len"));
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&payload);
            Ok(Frame::FileDone(hash))
        }
        MSG_FILE_OK => Ok(Frame::FileOk),
        MSG_FILE_ERR => Ok(Frame::FileErr(
            String::from_utf8_lossy(&payload).into_owned(),
        )),
        MSG_SCREEN_REQ => Ok(Frame::ScreenReq(
            String::from_utf8_lossy(&payload).into_owned(),
        )),
        MSG_SCREEN_RESP => Ok(Frame::ScreenResp(
            String::from_utf8_lossy(&payload).into_owned(),
        )),
        MSG_SCREEN_FRAME => {
            if payload.len() < 10 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad screen_frame len"));
            }
            let width = u16::from_be_bytes([payload[0], payload[1]]);
            let height = u16::from_be_bytes([payload[2], payload[3]]);
            let real_width = u16::from_be_bytes([payload[4], payload[5]]);
            let real_height = u16::from_be_bytes([payload[6], payload[7]]);
            let meta_len = u16::from_be_bytes([payload[8], payload[9]]) as usize;
            if payload.len() < 10 + meta_len {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad screen_frame meta_len"));
            }
            let meta_json = String::from_utf8_lossy(&payload[10..10 + meta_len]).into_owned();
            let jpeg = payload[10 + meta_len..].to_vec();
            Ok(Frame::ScreenFrame {
                width,
                height,
                real_width,
                real_height,
                meta_json,
                jpeg,
            })
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown frame type 0x{other:02x}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn auth_proof_and_frame_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = generate_nonce().unwrap();
        let proof = compute_auth_proof(&key, &nonce);
        assert!(verify_auth_proof(&key, &nonce, &proof));

        let wrong_key = [0x43u8; 32];
        assert!(!verify_auth_proof(&wrong_key, &nonce, &proof));

        let frames = vec![
            Frame::AuthChallenge(nonce),
            Frame::AuthResponse(AuthRequest {
                proof,
                mode: SessionMode::Exec,
                cols: 120,
                rows: 40,
                command: "whoami".to_string(),
            }),
            Frame::AuthResponse(AuthRequest {
                proof,
                mode: SessionMode::TcpForward,
                cols: 80,
                rows: 24,
                command: "127.0.0.1:80".to_string(),
            }),
            Frame::AuthResponse(AuthRequest {
                proof,
                mode: SessionMode::DirPut,
                cols: 80,
                rows: 24,
                command: "/tmp/dir".to_string(),
            }),
            Frame::AuthResponse(AuthRequest {
                proof,
                mode: SessionMode::DirGet,
                cols: 80,
                rows: 24,
                command: "/tmp/dir".to_string(),
            }),
            Frame::AuthResponse(AuthRequest {
                proof,
                mode: SessionMode::ExecJson,
                cols: 80,
                rows: 24,
                command: "echo hi".to_string(),
            }),
            Frame::AuthResponse(AuthRequest {
                proof,
                mode: SessionMode::NodeInfo,
                cols: 80,
                rows: 24,
                command: String::new(),
            }),
            Frame::AuthResponse(AuthRequest {
                proof,
                mode: SessionMode::SelfUpgrade,
                cols: 80,
                rows: 24,
                command: "/tmp/subtty.new".to_string(),
            }),
            Frame::AuthOk,
            Frame::AuthErr("unauthorized".to_string()),
            Frame::Data(b"hello world\r\n".to_vec()),
            Frame::Resize { cols: 100, rows: 30 },
            Frame::Exit(0),
            Frame::Ping,
            Frame::Pong,
        ];

        let mut buf = Vec::new();
        for f in &frames {
            write_frame(&mut buf, f).unwrap();
        }
        let mut cursor = Cursor::new(buf);
        for expected in &frames {
            let got = read_frame(&mut cursor).unwrap();
            assert_eq!(&got, expected);
        }
    }
}
