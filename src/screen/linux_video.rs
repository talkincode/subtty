//! Prefer VA-API, then in-process x264, then a persistent FFmpeg encoder per active X11 motion stream. No shell, sockets
//! or temporary files. The optional binary is looked up at a fixed system path.
use super::avc;
use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Child, Command, Stdio},
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

pub(super) struct Packet {
    pub bytes: Vec<u8>,
    pub key: bool,
    pub encoder: &'static str,
    pub bitrate: u32,
    pub write_us: u64,
    pub output_us: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Format {
    width: u16,
    height: u16,
    fps: u8,
    planar: bool,
    threads: u8,
    pipe: bool,
}
impl Format {
    fn rate(self) -> u32 {
        (u64::from(self.width) * u64::from(self.height) * u64::from(self.fps) * 8 / 100)
            .clamp(450_000, 12_000_000) as u32
    }
}

fn packet_len(line: &str) -> Option<usize> {
    let mut fields = line.split(',');
    if fields.next()?.trim() != "0" {
        return None;
    }
    let n = fields.nth(3)?.trim().parse().ok()?;
    (1..=7 * 1024 * 1024).contains(&n).then_some(n)
}

struct Worker {
    process: Child,
    format: Format,
    tx: mpsc::SyncSender<Arc<Vec<u8>>>,
    rx: mpsc::Receiver<Packet>,
    started: bool,
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
impl Worker {
    fn start(format: Format, va: bool) -> Option<Self> {
        let Format {
            width,
            height,
            fps,
            planar,
            threads,
            ..
        } = format;
        let name = if va { "h264_vaapi" } else { "libx264" };
        let bitrate = format.rate();
        let mut cmd = Command::new("/usr/bin/ffmpeg");
        cmd.env_clear().args([
            "-nostdin",
            "-hide_banner",
            "-loglevel",
            "quiet",
            "-filter_threads",
            "2",
        ]);
        if va {
            cmd.args(["-vaapi_device", "/dev/dri/renderD128"]);
        }
        cmd.args([
            "-f",
            "rawvideo",
            "-pix_fmt",
            if planar { "yuv420p" } else { "rgb24" },
            "-video_size",
            &format!("{width}x{height}"),
            "-framerate",
            &fps.to_string(),
            "-probesize",
            "32",
            "-analyzeduration",
            "0",
            "-i",
            "pipe:0",
            "-map",
            "0:v:0",
            "-an",
        ]);
        if va {
            cmd.args([
                "-vf",
                "format=nv12,hwupload",
                "-c:v",
                name,
                "-async_depth",
                "1",
            ]);
        } else {
            cmd.args([
                "-vf",
                "format=yuv420p",
                "-c:v",
                name,
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
                "-threads",
                &threads.to_string(),
                "-x264-params",
                "repeat-headers=1:scenecut=0",
            ]);
        }
        // The framecrc muxer writes a packet length before the tee sends
        // that same packet to stdout. Never infer boundaries from read sizes.
        cmd.args([
            "-b:v",
            &bitrate.to_string(),
            "-maxrate",
            &(bitrate * 5 / 4).to_string(),
            "-bufsize",
            &(bitrate / 2).to_string(),
            "-bf",
            "0",
            "-g",
            &(u32::from(fps) * 3).to_string(),
            "-f",
            "tee",
            "[f=framecrc:flush_packets=1]pipe:2|[f=h264:flush_packets=1]pipe:1",
        ]);
        let mut process = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        let mut input = process.stdin.take()?;
        // Keep exactly one outstanding image. Increase the byte capacity
        // to reduce producer/consumer wakeups on large I420 writes.
        if std::env::var_os("SUBTTY_DISABLE_PIPE_TUNING").is_none() {
            use rustix::pipe::{fcntl_getpipe_size, fcntl_setpipe_size};
            let target = (usize::from(width) * usize::from(height)).min(512 * 1024);
            if fcntl_getpipe_size(&input).is_ok_and(|size| size < target) {
                let _ = fcntl_setpipe_size(&input, target);
            }
        }
        let mut out = process.stdout.take()?;
        let mut sizes = BufReader::new(process.stderr.take()?);
        let (tx, images) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
        let (packets, rx) = mpsc::sync_channel(1);
        let worker = Self {
            process,
            format,
            tx,
            rx,
            started: false,
        };
        std::thread::Builder::new()
            .name("x11-avc".into())
            .spawn(move || {
                while let Ok(image) = images.recv() {
                    let start = Instant::now();
                    if input.write_all(image.as_slice()).is_err() {
                        break;
                    }
                    drop(image);
                    let written = Instant::now();
                    let mut line = String::new();
                    let n = loop {
                        line.clear();
                        if !matches!(sizes.by_ref().take(4096).read_line(&mut line), Ok(1..=4095)) {
                            return;
                        }
                        if !line.starts_with('#') {
                            let Some(n) = packet_len(&line) else { return };
                            break n;
                        }
                    };
                    let mut bytes = vec![0; n];
                    if out.read_exact(&mut bytes).is_err() {
                        break;
                    }
                    let key = avc::key(&bytes);
                    if !key && !avc::units(&bytes).any(|id| id == 1) {
                        break;
                    }
                    let packet = Packet {
                        bytes,
                        key,
                        encoder: name,
                        bitrate,
                        write_us: written.duration_since(start).as_micros() as u64,
                        output_us: written.elapsed().as_micros() as u64,
                    };
                    if packets.send(packet).is_err() {
                        break;
                    }
                }
            })
            .ok()?;
        Some(worker)
    }
    fn encode(&mut self, image: Arc<Vec<u8>>) -> Option<Packet> {
        self.tx.try_send(image).ok()?;
        let timeout = if self.started { 350 } else { 950 };
        let pkt = self.rx.recv_timeout(Duration::from_millis(timeout)).ok()?;
        if !self.started && !pkt.key {
            return None;
        }
        self.started = true;
        Some(pkt)
    }
}

#[derive(Default)]
pub(super) struct Encoder {
    pub policy: super::linux_policy::Policy,
    pub active_threads: u8,
    worker: Option<Worker>,
    native: Option<(Format, subtty_linux_pixels::Native)>,
    native_failed: bool,
    input: Arc<Vec<u8>>,
    pub planar: bool,
    pub convert_us: u64,
    pub va_failed: bool,
    pub failed: bool,
}
impl Encoder {
    pub fn reset(&mut self) {
        self.native = None;
        self.worker = None;
        self.active_threads = 0;
    }
    pub fn encode(
        &mut self,
        pixels: &[u8],
        width: u16,
        height: u16,
        fps: u8,
        feedback: bool,
    ) -> Option<Packet> {
        if self.failed
            || !width.is_multiple_of(2)
            || !height.is_multiple_of(2)
            || width < 16
            || height < 16
            || pixels.len() != usize::from(width) * usize::from(height) * 3
        {
            self.reset();
            return None;
        }
        let start = Instant::now();
        let input = Arc::make_mut(&mut self.input);
        self.planar = std::env::var_os("SUBTTY_DISABLE_YUV").is_none()
            && super::linux_pixels::i420(pixels, width, height, input);
        if !self.planar {
            input.clear();
            input.extend_from_slice(pixels);
        }
        self.convert_us = start.elapsed().as_micros() as u64;
        let mut format = Format {
            threads: self.policy.threads(),
            pipe: self.policy.prefer_pipe,
            planar: self.planar,
            width,
            height,
            fps: fps.clamp(1, 30),
        };
        // Defer optional retuning for a feedback frame, but never reuse
        // an encoder across a format change or defer rollback of a failed trial.
        if feedback
            && self.policy.prefer_pipe == self.worker.as_ref().is_some_and(|w| w.format.pipe)
        {
            if let Some(active) = self
                .native
                .as_ref()
                .map(|(f, _)| f)
                .or_else(|| self.worker.as_ref().map(|w| &w.format))
            {
                if format.pipe == active.pipe {
                    format.threads = active.threads;
                }
            }
        }
        if self.worker.as_ref().is_some_and(|w| w.format != format) {
            self.reset()
        }
        if self.native.as_ref().is_some_and(|(f, _)| *f != format) {
            self.reset()
        }
        loop {
            self.active_threads = format.threads;
            let va = self.native.is_none()
                && !self.va_failed
                && std::env::var_os("SUBTTY_DISABLE_VAAPI").is_none()
                && std::path::Path::new("/dev/dri/renderD128").exists();
            if self.worker.is_none() {
                if !va && std::env::var_os("SUBTTY_DISABLE_X264").is_some() {
                    self.failed = true;
                    return None;
                }
                if !va
                    && !format.pipe
                    && self.planar
                    && !self.native_failed
                    && std::env::var_os("SUBTTY_DISABLE_INPROCESS").is_none()
                {
                    let first = self.native.is_none();
                    let start = Instant::now();
                    let bitrate = format.rate();
                    if first {
                        self.native = subtty_linux_pixels::Native::open(
                            width,
                            height,
                            format.fps,
                            bitrate,
                            format.threads,
                        )
                        .map(|enc| (format, enc));
                    }
                    if let Some(bytes) = self.native.as_mut().and_then(|(_, enc)| {
                        enc.frame(Arc::make_mut(&mut self.input).as_mut_slice())
                    }) {
                        let key = avc::key(&bytes);
                        if key || (!first && avc::units(&bytes).any(|id| id == 1)) {
                            return Some(Packet {
                                bytes,
                                key,
                                encoder: "x264-inprocess",
                                bitrate,
                                write_us: 0,
                                output_us: start.elapsed().as_micros() as u64,
                            });
                        }
                    }
                    self.native = None;
                    self.native_failed = true;
                }
                self.worker = Worker::start(format, va);
            }
            if let Some(pkt) = self
                .worker
                .as_mut()
                .and_then(|w| w.encode(self.input.clone()))
            {
                if va {
                    self.active_threads = 0;
                }
                return Some(pkt);
            }
            self.reset();
            if !va && format.pipe {
                // This frame has not been published. Retry from a clean IDR.
                self.policy.failed_trial();
                format.pipe = false;
                continue;
            }
            if !va {
                self.failed = true;
                return None;
            }
            self.va_failed = true;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_is_bounded() {
        assert_eq!(
            packet_len("0, 0, 0, 1, 6981, 0xebf86ba7, S=1, 8"),
            Some(6981)
        );
        for line in [
            "",
            "0,0,0,1,-1",
            "0,0,0,1,0",
            "0,0,0,1,99999999",
            "1,0,0,1,45",
        ] {
            assert_eq!(packet_len(line), None)
        }
    }
}
