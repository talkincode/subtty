//! Pure-Rust, zero-dependency streaming directory archive for `subtty put -r` / `subtty get -r`.
//!
//! Archive stream layout:
//!   Repeated entries until `ENTRY_EOF`:
//!     - `kind: u8` (`0` = file, `1` = dir, `2` = eof)
//!     - For `kind` in `{0, 1}`:
//!         `[rel_path_len: u16 BE][rel_path_utf8][size: u64 BE (0 for dir)]`
//!     - For `kind == 0`:
//!         `size` raw bytes streamed in `FILE_CHUNK_SIZE` (32 KB) chunks.
//!
//! Integrity:
//!   `pack_dir_to_writer` and `unpack_dir_from_reader` both compute a BLAKE2b-256 digest over
//!   the entire archive byte stream (entry headers, paths, sizes, file bytes, and `ENTRY_EOF`).
//!
//! Security:
//!   - Rejects absolute paths, leading `/` or `\`, Windows drive prefixes (`C:`), NUL bytes,
//!     `.` / `..` segments, empty segments, and symlinks along the unpack path.
//!   - Wire paths are always normalized to forward-slash `/` separators.

use crate::protocol::{read_frame, write_frame, Frame, FILE_CHUNK_SIZE};
use blake2::digest::{consts::U32, Digest};
use blake2::Blake2b;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq;

pub const ENTRY_FILE: u8 = 0;
pub const ENTRY_DIR: u8 = 1;
pub const ENTRY_EOF: u8 = 2;

const MAX_REL_PATH_BYTES: usize = 4096;

fn has_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Normalize a relative filesystem `Path` into a canonical UTF-8 wire path using `/` separators.
pub fn normalize_wire_path(rel: &Path) -> Result<String, String> {
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let seg = os
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 path component in '{}'", rel.display()))?;
                if seg.is_empty()
                    || seg == "."
                    || seg == ".."
                    || seg.contains('/')
                    || seg.contains('\\')
                    || seg.contains('\0')
                    || has_windows_drive_prefix(seg)
                {
                    return Err(format!("unsafe path component '{seg}'"));
                }
                segments.push(seg);
            }
            _ => {
                return Err(format!(
                    "non-relative path component in '{}'",
                    rel.display()
                ));
            }
        }
    }
    if segments.is_empty() {
        return Err("empty relative path".into());
    }
    let joined = segments.join("/");
    if joined.len() > MAX_REL_PATH_BYTES || joined.len() > u16::MAX as usize {
        return Err(format!("relative path too long ({} bytes)", joined.len()));
    }
    Ok(joined)
}

/// Strictly validate an incoming wire relative path and convert it into a safe relative `PathBuf`.
///
/// Rejects:
/// - empty paths or paths longer than 4096 bytes
/// - NUL bytes
/// - leading `/` or `\` (absolute / UNC / device paths)
/// - Windows drive letters (`C:`, `c:foo`, `C:/bar`, `C:\bar`)
/// - empty segments (`a//b`, trailing `/`), `.` segments, and `..` traversal segments
pub fn sanitize_rel_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("archive path is empty".into());
    }
    if raw.len() > MAX_REL_PATH_BYTES {
        return Err(format!("archive path too long ({} bytes)", raw.len()));
    }
    if raw.contains('\0') {
        return Err("archive path contains NUL byte".into());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("absolute archive path rejected: '{raw}'"));
    }

    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') || normalized.ends_with('/') {
        return Err(format!("invalid leading/trailing separator in path: '{raw}'"));
    }
    if has_windows_drive_prefix(&normalized) {
        return Err(format!("drive-letter archive path rejected: '{raw}'"));
    }

    let mut out = PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() {
            return Err(format!("empty path segment rejected: '{raw}'"));
        }
        if seg == "." || seg == ".." {
            return Err(format!("path traversal segment rejected: '{raw}'"));
        }
        if has_windows_drive_prefix(seg) {
            return Err(format!("drive-letter segment rejected: '{raw}'"));
        }
        out.push(seg);
    }

    // Belt-and-suspenders check via std::path::Path components.
    let mut count = 0usize;
    for comp in out.components() {
        match comp {
            Component::Normal(_) => count += 1,
            _ => return Err(format!("unsafe archive path rejected: '{raw}'")),
        }
    }
    if count == 0 {
        return Err(format!("empty archive path rejected: '{raw}'"));
    }
    Ok(out)
}

struct HashingWriter<'a, W: Write> {
    inner: &'a mut W,
    hasher: Blake2b<U32>,
}

impl<'a, W: Write> HashingWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            hasher: Blake2b::<U32>::new(),
        }
    }

    fn finalize(self) -> [u8; 32] {
        let digest = self.hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

impl<W: Write> Write for HashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct HashingReader<'a, R: Read> {
    inner: &'a mut R,
    hasher: Blake2b<U32>,
}

impl<'a, R: Read> HashingReader<'a, R> {
    fn new(inner: &'a mut R) -> Self {
        Self {
            inner,
            hasher: Blake2b::<U32>::new(),
        }
    }

    fn finalize(self) -> [u8; 32] {
        let digest = self.hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

impl<R: Read> Read for HashingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn write_entry_header<W: Write>(
    w: &mut W,
    kind: u8,
    wire_path: &str,
    size: u64,
) -> Result<(), String> {
    let path_bytes = wire_path.as_bytes();
    if path_bytes.is_empty() || path_bytes.len() > u16::MAX as usize {
        return Err(format!("invalid wire path length {}", path_bytes.len()));
    }
    w.write_all(&[kind])
        .map_err(|e| format!("write entry kind failed: {e}"))?;
    w.write_all(&(path_bytes.len() as u16).to_be_bytes())
        .map_err(|e| format!("write path len failed: {e}"))?;
    w.write_all(path_bytes)
        .map_err(|e| format!("write path bytes failed: {e}"))?;
    w.write_all(&size.to_be_bytes())
        .map_err(|e| format!("write entry size failed: {e}"))?;
    Ok(())
}

fn pack_dir_recursive<W: Write>(
    root: &Path,
    dir: &Path,
    hw: &mut HashingWriter<'_, W>,
    buf: &mut [u8],
    file_count: &mut u64,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let mut entries = Vec::new();
    let rd = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    for item in rd {
        let entry = item
            .map_err(|e| format!("failed to read directory entry in '{}': {e}", dir.display()))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            // Skip symlinks to prevent traversal loops or leaking files outside `root`.
            continue;
        }

        let rel = path
            .strip_prefix(root)
            .map_err(|e| format!("strip_prefix failed for '{}': {e}", path.display()))?;
        let wire_path = normalize_wire_path(rel)?;

        if ft.is_dir() {
            write_entry_header(hw, ENTRY_DIR, &wire_path, 0)?;
            pack_dir_recursive(root, &path, hw, buf, file_count, total_bytes)?;
        } else if ft.is_file() {
            let mut file = File::open(&path)
                .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
            let size = file
                .metadata()
                .map_err(|e| format!("failed to stat open file '{}': {e}", path.display()))?
                .len();

            write_entry_header(hw, ENTRY_FILE, &wire_path, size)?;

            let mut remaining = size;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                let n = file
                    .read(&mut buf[..to_read])
                    .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
                if n == 0 {
                    return Err(format!(
                        "file '{}' shrank while packing (expected {size} bytes, {} missing)",
                        path.display(),
                        remaining
                    ));
                }
                hw.write_all(&buf[..n])
                    .map_err(|e| format!("failed to write archive payload: {e}"))?;
                remaining -= n as u64;
            }

            *file_count += 1;
            *total_bytes += size;
        }
    }

    Ok(())
}

/// Stream a directory tree rooted at `root` into `w`.
///
/// Returns `(file_count, total_file_bytes, blake2b_256)` where `blake2b_256` covers the entire
/// serialized archive stream including the terminating `ENTRY_EOF`.
pub fn pack_dir_to_writer<W: Write>(root: &Path, w: &mut W) -> Result<(u64, u64, [u8; 32]), String> {
    let meta = fs::metadata(root)
        .map_err(|e| format!("failed to access directory '{}': {e}", root.display()))?;
    if !meta.is_dir() {
        return Err(format!("'{}' is not a directory", root.display()));
    }

    let mut hw = HashingWriter::new(w);
    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;

    pack_dir_recursive(root, root, &mut hw, &mut buf, &mut file_count, &mut total_bytes)?;

    hw.write_all(&[ENTRY_EOF])
        .map_err(|e| format!("failed to write archive EOF: {e}"))?;
    hw.flush()
        .map_err(|e| format!("failed to flush archive stream: {e}"))?;

    let hash = hw.finalize();
    Ok((file_count, total_bytes, hash))
}

/// Ensure no existing path component under `dest_root` along `rel` is a symlink.
fn ensure_no_symlink_under(dest_root: &Path, rel: &Path) -> Result<(), String> {
    let mut cur = dest_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to unpack through symlink '{}'",
                        cur.display()
                    ));
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!("failed to inspect '{}': {e}", cur.display()));
            }
        }
    }
    Ok(())
}

/// Unpack a streaming directory archive from `r` into `dest_root`.
///
/// Strictly validates every path against traversal, absolute paths, drive letters, and symlinks.
/// Returns `(file_count, total_file_bytes, blake2b_256)` matching `pack_dir_to_writer`.
pub fn unpack_dir_from_reader<R: Read>(
    dest_root: &Path,
    r: &mut R,
) -> Result<(u64, u64, [u8; 32]), String> {
    let mut hr = HashingReader::new(r);
    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut created_root = false;

    loop {
        let mut kind_buf = [0u8; 1];
        hr.read_exact(&mut kind_buf)
            .map_err(|e| format!("failed to read archive entry kind: {e}"))?;
        let kind = kind_buf[0];

        if !created_root {
            if kind != ENTRY_FILE && kind != ENTRY_DIR && kind != ENTRY_EOF {
                return Err(format!("invalid archive entry kind: {kind}"));
            }
            fs::create_dir_all(dest_root).map_err(|e| {
                format!(
                    "failed to create destination directory '{}': {e}",
                    dest_root.display()
                )
            })?;
            created_root = true;
        }

        if kind == ENTRY_EOF {
            break;
        }
        if kind != ENTRY_FILE && kind != ENTRY_DIR {
            return Err(format!("invalid archive entry kind: {kind}"));
        }

        let mut len_buf = [0u8; 2];
        hr.read_exact(&mut len_buf)
            .map_err(|e| format!("failed to read archive path length: {e}"))?;
        let path_len = u16::from_be_bytes(len_buf) as usize;
        if path_len == 0 || path_len > MAX_REL_PATH_BYTES {
            return Err(format!("invalid archive path length: {path_len}"));
        }

        let mut path_bytes = vec![0u8; path_len];
        hr.read_exact(&mut path_bytes)
            .map_err(|e| format!("failed to read archive path bytes: {e}"))?;
        let raw_path = String::from_utf8(path_bytes)
            .map_err(|_| "archive path is not valid UTF-8".to_string())?;
        let rel = sanitize_rel_path(&raw_path)?;

        let mut size_buf = [0u8; 8];
        hr.read_exact(&mut size_buf)
            .map_err(|e| format!("failed to read archive entry size: {e}"))?;
        let size = u64::from_be_bytes(size_buf);

        ensure_no_symlink_under(dest_root, &rel)?;
        let full_path = dest_root.join(&rel);

        if kind == ENTRY_DIR {
            if size != 0 {
                return Err(format!(
                    "directory entry '{raw_path}' has non-zero size {size}"
                ));
            }
            fs::create_dir_all(&full_path).map_err(|e| {
                format!("failed to create directory '{}': {e}", full_path.display())
            })?;
        } else {
            if let Some(parent) = full_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "failed to create parent directory '{}': {e}",
                            parent.display()
                        )
                    })?;
                }
            }
            // Re-check target itself in case it already exists as a symlink.
            ensure_no_symlink_under(dest_root, &rel)?;

            let mut file = File::create(&full_path)
                .map_err(|e| format!("failed to create file '{}': {e}", full_path.display()))?;

            let mut remaining = size;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                if let Err(e) = hr.read_exact(&mut buf[..to_read]) {
                    drop(file);
                    let _ = fs::remove_file(&full_path);
                    return Err(format!(
                        "truncated archive file '{raw_path}' ({remaining} bytes remaining): {e}"
                    ));
                }
                if let Err(e) = file.write_all(&buf[..to_read]) {
                    drop(file);
                    let _ = fs::remove_file(&full_path);
                    return Err(format!("failed to write '{}': {e}", full_path.display()));
                }
                remaining -= to_read as u64;
            }
            file.flush()
                .map_err(|e| format!("failed to flush '{}': {e}", full_path.display()))?;

            file_count += 1;
            total_bytes += size;
        }
    }

    let hash = hr.finalize();
    Ok((file_count, total_bytes, hash))
}

/// Coalesces writes into `FILE_CHUNK_SIZE` (32 KB) `Frame::Data` frames on `stream`.
struct FrameChunkWriter<'a, W: Write> {
    stream: &'a mut W,
    buf: Vec<u8>,
}

impl<'a, W: Write> FrameChunkWriter<'a, W> {
    fn new(stream: &'a mut W) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(FILE_CHUNK_SIZE),
        }
    }

    fn flush_buffer(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(FILE_CHUNK_SIZE));
            write_frame(self.stream, &Frame::Data(chunk))?;
        }
        Ok(())
    }
}

impl<W: Write> Write for FrameChunkWriter<'_, W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            let space = FILE_CHUNK_SIZE - self.buf.len();
            let take = data.len().min(space);
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() >= FILE_CHUNK_SIZE {
                self.flush_buffer()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buffer()
    }
}

/// Adapts incoming `Frame::Data` chunks into a sequential `Read`, capturing `Frame::FileDone`
/// or `Frame::FileErr` when the sender finishes or aborts.
struct FrameChunkReader<'a, S: Read + Write> {
    stream: &'a mut S,
    buf: Vec<u8>,
    pos: usize,
    done_hash: Option<[u8; 32]>,
    remote_err: Option<String>,
}

impl<'a, S: Read + Write> FrameChunkReader<'a, S> {
    fn new(stream: &'a mut S) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
            done_hash: None,
            remote_err: None,
        }
    }

    fn take_remote_err(&mut self) -> Option<String> {
        self.remote_err.take()
    }

    /// Verify no trailing archive bytes remain and read the terminating `Frame::FileDone(hash)`.
    fn finish_done(&mut self) -> Result<[u8; 32], String> {
        if self.pos < self.buf.len() {
            return Err("trailing bytes after archive EOF".into());
        }
        if let Some(h) = self.done_hash.take() {
            return Ok(h);
        }
        loop {
            match read_frame(self.stream) {
                Ok(Frame::FileDone(h)) => return Ok(h),
                Ok(Frame::Data(chunk)) if chunk.is_empty() => continue,
                Ok(Frame::Data(_)) => {
                    return Err("unexpected data frame after archive EOF".into());
                }
                Ok(Frame::FileErr(msg)) => {
                    self.remote_err = Some(msg.clone());
                    return Err(msg);
                }
                Ok(Frame::Ping) => {
                    let _ = write_frame(self.stream, &Frame::Pong);
                }
                Ok(other) => {
                    return Err(format!("expected FILE_DONE, got {other:?}"));
                }
                Err(e) => {
                    return Err(format!("failed to read FILE_DONE: {e}"));
                }
            }
        }
    }
}

impl<S: Read + Write> Read for FrameChunkReader<'_, S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(out.len());
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Ok(n);
        }
        if self.done_hash.is_some() {
            return Ok(0);
        }

        loop {
            match read_frame(self.stream) {
                Ok(Frame::Data(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let n = chunk.len().min(out.len());
                    out[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.buf = chunk;
                        self.pos = n;
                    }
                    return Ok(n);
                }
                Ok(Frame::FileDone(h)) => {
                    self.done_hash = Some(h);
                    return Ok(0);
                }
                Ok(Frame::FileErr(msg)) => {
                    self.remote_err = Some(msg.clone());
                    return Err(io::Error::other(msg));
                }
                Ok(Frame::Ping) => {
                    let _ = write_frame(self.stream, &Frame::Pong);
                }
                Ok(other) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected frame during dir transfer: {other:?}"),
                    ));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Stream `local_dir` over a framed `subtty` stream (`Frame::Data` chunks -> `Frame::FileDone`),
/// then wait for `Frame::FileOk` / `Frame::FileErr`.
///
/// Works with both `TcpStream` (client `DirPut`) and `ChannelStream` (server `DirGet`).
pub fn send_dir_frames<S: Read + Write>(
    stream: &mut S,
    local_dir: &Path,
) -> Result<(u64, u64, [u8; 32]), String> {
    let pack_res = {
        let mut fw = FrameChunkWriter::new(stream);
        pack_dir_to_writer(local_dir, &mut fw)
    };

    let (file_count, total_bytes, hash) = match pack_res {
        Ok(v) => v,
        Err(e) => {
            let _ = write_frame(stream, &Frame::FileErr(e.clone()));
            return Err(e);
        }
    };

    write_frame(stream, &Frame::FileDone(hash))
        .map_err(|e| format!("failed to send FILE_DONE: {e}"))?;

    match read_frame(stream).map_err(|e| format!("failed to read transfer verdict: {e}"))? {
        Frame::FileOk => Ok((file_count, total_bytes, hash)),
        Frame::FileErr(msg) => Err(format!("remote error: {msg}")),
        other => Err(format!("unexpected transfer verdict: {other:?}")),
    }
}

/// Receive a streamed directory archive over a framed `subtty` stream (`Frame::Data` chunks ->
/// `Frame::FileDone`), verify the BLAKE2b-256 digest in constant time, and reply with
/// `Frame::FileOk` or `Frame::FileErr`.
///
/// Works with both `ChannelStream` (server `DirPut`) and `TcpStream` (client `DirGet`).
pub fn recv_dir_frames<S: Read + Write>(
    stream: &mut S,
    dest_dir: &Path,
) -> Result<(u64, u64, [u8; 32]), String> {
    let outcome = {
        let mut fr = FrameChunkReader::new(stream);
        match unpack_dir_from_reader(dest_dir, &mut fr) {
            Ok((file_count, total_bytes, actual_hash)) => match fr.finish_done() {
                Ok(expected_hash) => Ok((file_count, total_bytes, actual_hash, expected_hash)),
                Err(e) => Err((e, fr.take_remote_err())),
            },
            Err(e) => Err((e, fr.take_remote_err())),
        }
    };

    let (file_count, total_bytes, actual_hash, expected_hash) = match outcome {
        Ok(v) => v,
        Err((_, Some(remote_msg))) => return Err(format!("remote error: {remote_msg}")),
        Err((local_err, None)) => {
            let _ = write_frame(stream, &Frame::FileErr(local_err.clone()));
            return Err(local_err);
        }
    };

    if !bool::from(actual_hash.ct_eq(&expected_hash)) {
        let msg = "archive BLAKE2b-256 checksum mismatch".to_string();
        let _ = write_frame(stream, &Frame::FileErr(msg.clone()));
        return Err(msg);
    }

    write_frame(stream, &Frame::FileOk).map_err(|e| format!("failed to send FILE_OK: {e}"))?;
    Ok((file_count, total_bytes, actual_hash))
}

/// Server-side handler for `SessionMode::DirPut` (upload a directory to `remote_path`).
/// Returns `true` if the transfer completed and verified cleanly, `false` on error.
pub fn handle_dir_put<S: Read + Write>(
    stream: &mut S,
    remote_path: &str,
    peer: &str,
    debug: bool,
) -> bool {
    if remote_path.trim().is_empty() {
        let _ = write_frame(stream, &Frame::FileErr("empty remote path".into()));
        return false;
    }
    if debug {
        eprintln!("[INFO] [{peer}] dir put -> {remote_path}");
    }
    match recv_dir_frames(stream, Path::new(remote_path)) {
        Ok((files, bytes, _)) => {
            if debug {
                eprintln!(
                    "[INFO] [{peer}] dir put complete -> {remote_path} ({files} files, {bytes} bytes verified)"
                );
            }
            true
        }
        Err(e) => {
            if debug {
                eprintln!("[WARN] [{peer}] dir put failed -> {remote_path}: {e}");
            }
            false
        }
    }
}

/// Server-side handler for `SessionMode::DirGet` (download a directory from `remote_path`).
/// Returns `true` if the transfer completed and verified cleanly, `false` on error.
pub fn handle_dir_get<S: Read + Write>(
    stream: &mut S,
    remote_path: &str,
    peer: &str,
    debug: bool,
) -> bool {
    if remote_path.trim().is_empty() {
        let _ = write_frame(stream, &Frame::FileErr("empty remote path".into()));
        return false;
    }
    let root = Path::new(remote_path);
    if !root.is_dir() {
        let _ = write_frame(
            stream,
            &Frame::FileErr(format!("'{remote_path}' is not an accessible directory")),
        );
        return false;
    }
    if debug {
        eprintln!("[INFO] [{peer}] dir get <- {remote_path}");
    }
    match send_dir_frames(stream, root) {
        Ok((files, bytes, _)) => {
            if debug {
                eprintln!(
                    "[INFO] [{peer}] dir get complete <- {remote_path} ({files} files, {bytes} bytes)"
                );
            }
            true
        }
        Err(e) => {
            if debug {
                eprintln!("[WARN] [{peer}] dir get failed <- {remote_path}: {e}");
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "subtty_archive_test_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn nested_dirs_and_binary_files_roundtrip() {
        let src = temp_dir("src");
        let dst = temp_dir("dst");
        let _ = fs::remove_dir_all(&dst);

        fs::create_dir_all(src.join("a/b/c")).unwrap();
        fs::create_dir_all(src.join("empty_dir")).unwrap();
        fs::create_dir_all(src.join("unicode_目录")).unwrap();

        let small = b"hello subtty archive\n".to_vec();
        let large_bin: Vec<u8> = (0..100_000usize).map(|i| ((i * 31) & 0xFF) as u8).collect();
        let empty: Vec<u8> = Vec::new();
        let utf8_content = "中文内容-ok".as_bytes().to_vec();

        fs::write(src.join("root.txt"), &small).unwrap();
        fs::write(src.join("a/b/c/blob.bin"), &large_bin).unwrap();
        fs::write(src.join("a/empty.dat"), &empty).unwrap();
        fs::write(src.join("unicode_目录/测试.txt"), &utf8_content).unwrap();

        let mut wire = Vec::new();
        let (pack_files, pack_bytes, pack_hash) = pack_dir_to_writer(&src, &mut wire).unwrap();
        assert_eq!(pack_files, 4);
        assert_eq!(
            pack_bytes,
            (small.len() + large_bin.len() + empty.len() + utf8_content.len()) as u64
        );

        let mut cursor = Cursor::new(&wire);
        let (unpack_files, unpack_bytes, unpack_hash) =
            unpack_dir_from_reader(&dst, &mut cursor).unwrap();
        assert_eq!(unpack_files, pack_files);
        assert_eq!(unpack_bytes, pack_bytes);
        assert_eq!(unpack_hash, pack_hash);
        assert_eq!(cursor.position() as usize, wire.len());

        assert!(dst.join("empty_dir").is_dir());
        assert_eq!(fs::read(dst.join("root.txt")).unwrap(), small);
        assert_eq!(fs::read(dst.join("a/b/c/blob.bin")).unwrap(), large_bin);
        assert_eq!(fs::read(dst.join("a/empty.dat")).unwrap(), empty);
        assert_eq!(fs::read(dst.join("unicode_目录/测试.txt")).unwrap(), utf8_content);

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn empty_dir_roundtrip() {
        let src = temp_dir("empty_src");
        let dst = temp_dir("empty_dst");
        let _ = fs::remove_dir_all(&dst);

        let mut wire = Vec::new();
        let (files, bytes, hash) = pack_dir_to_writer(&src, &mut wire).unwrap();
        assert_eq!(files, 0);
        assert_eq!(bytes, 0);
        assert_eq!(wire, vec![ENTRY_EOF]);

        let (u_files, u_bytes, u_hash) =
            unpack_dir_from_reader(&dst, &mut Cursor::new(&wire)).unwrap();
        assert_eq!(u_files, 0);
        assert_eq!(u_bytes, 0);
        assert_eq!(u_hash, hash);
        assert!(dst.is_dir());

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn rejects_path_traversal_and_unsafe_paths() {
        let bad_paths = [
            "",
            "../evil",
            "a/../../evil",
            "a\\..\\evil",
            "/etc/passwd",
            "\\Windows\\System32\\cmd.exe",
            "//server/share/file",
            "\\\\server\\share\\file",
            "C:",
            "C:evil.txt",
            "C:/Windows/win.ini",
            "c:\\Windows\\win.ini",
            "sub/C:/evil",
            "./a",
            "a/./b",
            "a//b",
            "a/",
            "foo\0bar",
        ];

        for bad in &bad_paths {
            assert!(
                sanitize_rel_path(bad).is_err(),
                "expected sanitize_rel_path to reject {bad:?}"
            );
        }

        // Valid relative paths (including backslash normalization)
        assert_eq!(sanitize_rel_path("a/b/c.txt").unwrap(), PathBuf::from("a").join("b").join("c.txt"));
        assert_eq!(sanitize_rel_path("a\\b\\c.txt").unwrap(), PathBuf::from("a").join("b").join("c.txt"));

        // Craft malicious wire archives and verify unpack_dir_from_reader rejects them.
        for evil in &["../evil", "/etc/passwd", "C:\\Windows\\evil.dll", "a/../../escape"] {
            let dst = temp_dir("evil_dst");
            let mut crafted = Vec::new();
            let p = evil.as_bytes();
            crafted.push(ENTRY_FILE);
            crafted.extend_from_slice(&(p.len() as u16).to_be_bytes());
            crafted.extend_from_slice(p);
            crafted.extend_from_slice(&4u64.to_be_bytes());
            crafted.extend_from_slice(b"pwn!");
            crafted.push(ENTRY_EOF);

            let res = unpack_dir_from_reader(&dst, &mut Cursor::new(&crafted));
            assert!(res.is_err(), "expected unpack to reject {evil:?}");
            let _ = fs::remove_dir_all(&dst);
        }
    }

    #[test]
    fn rejects_malformed_entries() {
        let dst = temp_dir("bad_entry");

        // Directory with non-zero size
        let mut crafted = Vec::new();
        crafted.push(ENTRY_DIR);
        crafted.extend_from_slice(&3u16.to_be_bytes());
        crafted.extend_from_slice(b"sub");
        crafted.extend_from_slice(&10u64.to_be_bytes());
        crafted.push(ENTRY_EOF);
        assert!(unpack_dir_from_reader(&dst, &mut Cursor::new(&crafted)).is_err());

        // Unknown entry kind
        assert!(unpack_dir_from_reader(&dst, &mut Cursor::new(&[99u8])).is_err());

        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn framed_dir_put_and_get_over_tcp() {
        let src = temp_dir("framed_src");
        let mid = temp_dir("framed_mid");
        let dst = temp_dir("framed_dst");
        let _ = fs::remove_dir_all(&mid);
        let _ = fs::remove_dir_all(&dst);

        fs::create_dir_all(src.join("nested/sub")).unwrap();
        let data: Vec<u8> = (0..75_000usize).map(|i| (i % 199) as u8).collect();
        fs::write(src.join("nested/sub/payload.bin"), &data).unwrap();
        fs::write(src.join("readme.txt"), b"framed-ok").unwrap();

        // 1. DirPut: client send_dir_frames -> server handle_dir_put
        let (mut c1, mut s1) = tcp_pair();
        let mid_str = mid.to_string_lossy().into_owned();
        let srv1 = thread::spawn(move || handle_dir_put(&mut s1, &mid_str, "test-client", false));
        let (put_files, put_bytes, put_hash) = send_dir_frames(&mut c1, &src).unwrap();
        assert!(srv1.join().unwrap());
        assert_eq!(put_files, 2);
        assert_eq!(put_bytes, (data.len() + 9) as u64);

        // 2. DirGet: server handle_dir_get -> client recv_dir_frames
        let (mut c2, mut s2) = tcp_pair();
        let mid_str2 = mid.to_string_lossy().into_owned();
        let srv2 = thread::spawn(move || handle_dir_get(&mut s2, &mid_str2, "test-client", false));
        let (get_files, get_bytes, get_hash) = recv_dir_frames(&mut c2, &dst).unwrap();
        assert!(srv2.join().unwrap());
        assert_eq!(get_files, put_files);
        assert_eq!(get_bytes, put_bytes);
        assert_eq!(get_hash, put_hash);
        assert_eq!(fs::read(dst.join("nested/sub/payload.bin")).unwrap(), data);
        assert_eq!(fs::read(dst.join("readme.txt")).unwrap(), b"framed-ok");

        // 3. DirGet missing directory -> clean remote error, dest not created
        let missing_dst = temp_dir("missing_dst");
        let _ = fs::remove_dir_all(&missing_dst);
        let (mut c3, mut s3) = tcp_pair();
        let srv3 = thread::spawn(move || {
            handle_dir_get(&mut s3, "/nonexistent/subtty/dir/xyz", "test-client", false)
        });
        let err = recv_dir_frames(&mut c3, &missing_dst).unwrap_err();
        assert!(!srv3.join().unwrap());
        assert!(err.contains("remote error"), "unexpected err: {err}");
        assert!(!missing_dst.exists());

        // 4. Checksum mismatch detected by recv_dir_frames and reported via Frame::FileErr
        let bad_dst = temp_dir("bad_hash_dst");
        let (mut c4, mut s4) = tcp_pair();
        let sender4 = thread::spawn(move || {
            // Send valid empty archive EOF followed by a bogus BLAKE2b-256 digest
            write_frame(&mut c4, &Frame::Data(vec![ENTRY_EOF])).unwrap();
            write_frame(&mut c4, &Frame::FileDone([0xABu8; 32])).unwrap();
            match read_frame(&mut c4).unwrap() {
                Frame::FileErr(msg) => assert!(msg.contains("checksum"), "got {msg}"),
                other => panic!("expected FileErr, got {other:?}"),
            }
        });
        let hash_err = recv_dir_frames(&mut s4, &bad_dst).unwrap_err();
        sender4.join().unwrap();
        assert!(hash_err.contains("checksum"), "unexpected err: {hash_err}");

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&mid);
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_dir_all(&bad_dst);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape_on_unpack() {
        use std::os::unix::fs::symlink;

        let outside = temp_dir("symlink_outside");
        let dst = temp_dir("symlink_dst");
        symlink(&outside, dst.join("escape")).unwrap();

        let mut crafted = Vec::new();
        let p = b"escape/pwn.txt";
        crafted.push(ENTRY_FILE);
        crafted.extend_from_slice(&(p.len() as u16).to_be_bytes());
        crafted.extend_from_slice(p);
        crafted.extend_from_slice(&4u64.to_be_bytes());
        crafted.extend_from_slice(b"nope");
        crafted.push(ENTRY_EOF);

        let res = unpack_dir_from_reader(&dst, &mut Cursor::new(&crafted));
        assert!(res.is_err());
        assert!(!outside.join("pwn.txt").exists());

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&dst);
    }
}
