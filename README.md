# subtty

**Ultra-lightweight Windows, macOS & Linux remote CLI, desktop, file sync, and tunnel agent over Subnetra Wire v1.**

`subtty` connects any Windows, macOS, or Linux host behind NAT into an existing [Subnetra](https://github.com/jamiesun/subnetra) hub as a standard Wire v1 spoke — with **zero kernel TUN drivers** and **zero administrator privileges required** (unless installing as a system service). Inside a single binary, it embeds a `smoltcp` userspace IPv4/TCP stack, constant-time BLAKE2b-256 challenge-response auth, native ConPTY / POSIX PTY, clean piped JSON exec, recursive directory sync, TCP/SOCKS5 tunneling, clipboard sync, UI Automation inspection, and browser remote desktop.

## Highlights

- **Zero-driver, single binary**: No WinTUN, no OpenSSH installation, no external DLLs.
- **100% Subnetra Wire v1 conformant**: ChaCha20-Poly1305, keyed BLAKE2b-256 KDF, forward-only boot epoch, 64-entry anti-replay window, XOR header obfuscation, and de-periodized NAT keepalive — mechanically verified against Subnetra's `protocol-vectors.json` KAT suite.
- **One-command Subgrid enrollment (`subtty join`)**: Enroll directly against a [Subgrid](https://github.com/jamiesun/subgrid) control plane using a scoped pre-auth token, verify the signed sync envelope, write `0600` config, and optionally install + start the background service.
- **Multi-host inventory (`subtty hosts` & `-H <alias>`)**: Manage named targets in `~/.config/subtty/hosts.json` (`0600`) with seamless fallback to `<alias>.env`, redacted listings, and global `-H` / `--host` targeting.
- **Full CLI + clean `exec --json`**: Native `powershell.exe` / `cmd.exe` / POSIX PTY interactive shells AND non-PTY piped `exec --json` returning separated `stdout`, `stderr`, `exit_code`, and `duration_ms`.
- **Files, directories, TCP forwards & SOCKS5**: 32 KB streaming BLAKE2b-256 verified `put`/`get` (single file or `-r` recursive directory), SSH-style `forward -L`, and RFC 1928 `socks` proxy.
- **Agent-native GUI, UI tree & clipboard**: Window focus (`screen focus`), UI Automation / Accessibility tree inspection (`screen ui`), window/region cropped screenshots (`screen shot --window/--crop`), clipboard sync (`clip get|set`), and Session 0 → Session 1+ Windows Service proxying.
- **Operational readiness**: Live `subtty info` telemetry, rotating 10 MiB JSONL `--audit-log`, and verified detached `subtty upgrade` with `.bak` rollback.

## Quick Start

### 1. Parameterized startup (no config file, hidden PSK prompt, debug mode)

```powershell
.\subtty.exe --hub 203.0.113.1:18020 --id 10 --ip 10.70.0.10/24 --debug
```

Or enroll in one command with a Subgrid pre-auth token:

```powershell
.\subtty.exe join --server https://subgrid.example.com --token sg_enroll_... --install-service
```

### 2. Install client (macOS / Linux via Homebrew) & built-in Agent Skill

```bash
# Install via talkincode Homebrew tap
brew install talkincode/tap/subtty

# Install the built-in Agent SKILL.md to ~/.agents/skills/subtty/SKILL.md
subtty skill install
```

### 3. Manage hosts & operate remotely

```bash
# Save a host alias (picks up SUBTTY_PSK / SUBTTY_TOKEN from env when omitted)
export SUBTTY_PSK="<64-hex>"
subtty hosts add win-office 10.70.0.10:2222 --note "Windows 11 workstation"
subtty hosts list

# Live remote telemetry
subtty -H win-office info --json

# Clean structured JSON command execution (non-PTY pipes, exact remote exit code)
subtty -H win-office exec --json --timeout 30 -- "whoami; hostname"

# Interactive shell (full PTY)
subtty -H win-office connect

# Upload / download files or recursive directories (-r) with BLAKE2b-256 verification
subtty -H win-office put ./app.zip "C:\deploy\app.zip"
subtty -H win-office put -r ./dist "C:\deploy\dist"
subtty -H win-office get -r "C:\logs\app" ./local-logs

# TCP port forwarding & SOCKS5 proxy
subtty -H win-office forward -L 13389:127.0.0.1:3389
subtty -H win-office socks 127.0.0.1:1080

# Remote clipboard sync
subtty -H win-office clip set "hello"
subtty -H win-office clip get

# Agent-native GUI inspection, focus, cropped screenshots & input
subtty -H win-office screen windows --json
subtty -H win-office screen focus 123456 --json
subtty -H win-office screen ui --window 123456 --depth 5 --json
subtty -H win-office screen shot --window 123456 --out win.jpg --json
subtty -H win-office screen shot --crop 0,0,800,600 --out region.jpg --json
subtty -H win-office screen click 640 360 --space 1440x810 --json

# Lightweight browser remote desktop viewer (zero GUI dependencies)
subtty -H win-office desktop

# Remote self-upgrade (uploads with BLAKE2b-256 check, backs up .bak, restarts service)
subtty -H win-office upgrade ./subtty-windows-amd64.exe --service-name subtty
```

### 4. Install as a Background Service (Windows / macOS / Linux)

```powershell
.\subtty.exe service install --name subtty --hub 203.0.113.1:18020 --id 10 --ip 10.70.0.10/24 --audit-log C:\ProgramData\subtty\audit.jsonl
.\subtty.exe service start --name subtty
.\subtty.exe service status --name subtty
```

> `service install` writes the resolved config to `%ProgramData%\subtty\config.json` (Windows), `~/.config/subtty/<name>.json` (macOS), or `/etc/subtty/config.json` (Linux) with `0600` permissions on Unix so the PSK is **never** exposed in process arguments.

## Desktop streaming

Run `subtty -H win-office desktop` with v0.4.14 on both ends for all features. The browser uses one continuous HTTP response for screen frames and a separate authenticated remote session for input. Windows services subscribe to the interactive desktop helper once. The agent starts with two unacknowledged records and adjusts its window between one and four based on viewer acknowledgements, capture interval and TCP enqueue delay. While waiting for credit, it keeps only the newest pending motion image. With incremental refresh enabled, sharp images remain in sequence until the writer accepts them. Idle heartbeats cannot replace a pending image. An older agent that rejects the stream request falls back to single-frame polling.

The viewer defaults to 100% scale, quality 90 and a 15 fps limit. Try 75% scale and a 20 fps limit on slower links. The live counter reports frames drawn in the last second. Actual throughput depends on capture time, image content and bandwidth.

With **Adaptive** enabled, large changes use negotiated H.264 or JPEG 4:2:0 with adaptive quality. After 300 ms without a detected change, the next capture restores 4:4:4 at the selected quality once. An idle screen sends only periodic heartbeats. Disable **Adaptive** to keep 4:4:4 throughout. The standalone `screen shot` command retains its original quality settings.

Hover over the live status to see the most recent capture, change detection, scaling and encoding times in milliseconds, plus the cumulative number of superseded frames. The canvas emits a `subtty-frame` event with these stage durations in microseconds (`capture`, `detect`, `scale`, `encode`), `nativeScaled`, `quality` and `skipped`. These are agent processing times, excluding network and browser latency.

A capture thread alternates between two buffers. It fills B while the encoder reads A, then waits for the encoder to accept B before reusing A. This avoids a raw-frame queue. On Windows each slot reuses its own screen DC, memory DCs and top-down 32-bit DIB sections. At 1920×1080 the second slot uses about 7.9 MiB of additional bitmap memory at full size or 12.4 MiB at 75% including the scaled surface. The canvas event reports `bufferSlot` (0 or 1) and `overlap` in microseconds, the intersection of the current capture (including native scaling) with the previous JPEG encode. The DIB counter is per slot. The JPEG encoder reads BGRA directly after GDI flushes its writes. Changing the desktop bounds or scale rebuilds the capture surfaces. On failure the stream retries with the previous bitmap readback path. The live status tooltip and the canvas event's `dibFrame` field show a counter for the current DIB allocation. A missing counter indicates the portable or fallback path. Standalone screenshots keep their RGB workflow.

Windows uses GDI halftone scaling before readback for reduced-size streams and falls back to the portable bilinear scaler if needed. JPEG encoding uses AVX2 on supported x86 CPUs. The viewer also accepts older streams without timing information.

The agent slows capture when images are superseded or delivery stalls, then probes for recovery. Successful desktop input wakes capture, coalesces bursts at 30 Hz and permits one extra outstanding record within the four-record ceiling. This can briefly exceed the selected FPS limit. All streams observing the same agent receive a refresh signal, without input content. On Windows the service feeds timing and refresh signals back to its helper over the local pipe.

### Input feedback and scheduling in v0.4.14

The viewer offers 25 and 30 fps in addition to the lower settings. A successful input response carries an optional `input_generation` number. The first changed image observed within 500 ms after application can echo that number. The browser pairs the response and completed canvas draw in either order and emits `subtty-input-frame` with the generation and elapsed milliseconds. This measures temporal association only. Background animation can change before the requested operation becomes visible. Rapid inputs coalesce and an operation with no visible effect may produce no event.

On a quiet desktop the helper checks for updates at short intervals for up to 125 ms after input. It stops early on a change and suppresses duplicate surfaces. Under backpressure it can discard unsubmitted DXGI captures and replace pending pictures with a self-contained JPEG or H.264 keyframe. Input-associated pictures, tile bases and video dependencies retain ordered delivery. The browser frame event includes `inputGeneration`, `inputChangeUs` and `refreshSkips`. Older viewers ignore these fields.

### Intel Quick Sync motion video

Enable **DXGI**, **Adaptive** and **H.264** for automatic motion video. The viewer checks for a secure WebCodecs context and AVC support before opting in. On Windows the helper loads Media Foundation on demand, enumerates only hardware H.264 transforms with NV12 input, and selects an Intel encoder. On supported Intel adapters the D3D11 video processor converts and scales directly into leased NV12 textures. The Intel transform receives each texture through a Media Foundation DXGI surface buffer on the same multithread-protected device. After successful GPU output the helper compares successive 160×90 GPU samples. During sustained motion it reads only the small sample on the CPU. A quiet sample, a capture timeout or a failed optimization restores full pixels for accurate change detection, tiles and JPEG recovery. If this path fails, the stream can use CPU NV12 conversion with Quick Sync, then JPEG if the encoder fails. Even frame sizes from 128×96 up to 1920×1080 are eligible. Target bit rate is width × height × requested FPS / 9, bounded to 0.8–6 Mbps. Actual throughput varies. JPEG motion quality control does not set AVC quality.

Each stream pools up to four NV12 textures with their original BGRA GPU surfaces and processor views. A slot is reusable only when the stream and Media Foundation have released their leases. A busy pool allocates a one-shot surface. Missing tracked-sample support triggers the CPU input path. The helper uses actual capture completion times and smoothed capture costs to correct scheduling drift. It requests 1 ms timer resolution during Windows streaming when available, restores it on exit and allows an input refresh to borrow up to half a period from the next capture. The regular scheduler limits capture starts to 30 per second. Brief static input probes can run more frequently.

Submission and output retrieval run asynchronously. Up to two inputs may be outstanding when the hardware requests more data. The helper drains pending outputs before a JPEG transition. If a transform loses its references, the helper restores pending frames from retained GPU surfaces or CPU pixels. The viewer reports GPU input as **H.264 QSV GPU**. Frame telemetry includes `gpuInput`, `gpuFailed`, `pipelineDepth` and `submitUs` for video diagnostics. The `dxgi` object reports `sampled`, `skipped_bgra` and `reused`. The `intervalUs` field measures time between capture completions, including captures suppressed before delivery.

The first image is a JPEG. Each video burst starts with Annex B parameter sets and an IDR. The agent delivers dependent frames in order under the existing byte and record limits. An idle desktop returns to one sharp JPEG after 300 ms, followed by tile updates or heartbeats. The browser draws decoded frames directly on the canvas. Its frame event reports `codec`, `encoder`, `payloadBytes`, `key`, `bitrate`, and `qsvFailed`. JPEG quality is null for AVC. The transport estimate `payload_bps` counts bytes per second across payload types.

Uncheck **H.264** for JPEG motion with tiles. Unsupported viewers, GDI capture, odd dimensions, missing Intel hardware, and encoder errors retain JPEG. A browser decode failure turns off H.264 and reconnects to obtain a full JPEG. Check H.264 again to retry. Missing Media Foundation components do not prevent the agent from starting. Single screenshots are unaffected.

### Windows capture compatibility

**DXGI** in the desktop toolbar requests Desktop Duplication for Windows streams. Clear the checkbox to reconnect with GDI. The status and tooltip identify the active backend on live frames. The default remains GDI for clients that omit the option. Screenshots and other operating systems retain their existing paths.

The helper loads DXGI and D3D11 from the system directory on demand. It selects the hardware adapter driving the entire unrotated virtual desktop. Multiple independent displays, rotated outputs, unsupported drivers, unavailable duplication sessions, desktop changes or device loss can cause fallback to GDI for that stream. Refresh to try DXGI again. Both backends require access to the interactive desktop. Protected surfaces may be blank. The viewer does not draw a separate hardware pointer plane.

On hybrid graphics laptops, a discrete GPU can expose a logical output while rejecting duplication with `DXGI_ERROR_UNSUPPORTED`. If the panel is driven by integrated graphics, select the power-saving GPU for this executable in the account running the helper, then reconnect. A Windows service uses its service profile, so a graphics preference set for an interactive user may have no effect. The binary never changes GPU preferences itself. Remove the per-application preference to undo it. See [Microsoft hybrid GPU guidance](https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/error-when-dda-capable-app-is-against-gpu).

For reduced even dimensions, the helper tries the D3D11 video processor on the output adapter. When successful, it scales BGRA before staging and projects dirty and move destinations onto the smaller surface with an eight-pixel margin. GPU scale timing includes the blit, readback wait and cache copy. With unsupported formats, odd dimensions or a failed blit, the helper uses the full-size staging texture and CPU bilinear scaling. The first CPU update after a GPU failure refreshes the entire cache. Native scale bypasses the scaler. The first frame, missing or dense metadata and every 120th acquisition refresh the complete pixel cache. Exact tile comparison still determines what crosses the network. A timeout reuses cached pixels for idle and quality restoration. The event's `dxgi` object reports acquisition serial, dirty and move counts and whether the cache update was partial. A missing object indicates another backend.

### JPEG and delivery control

Large BGRA frames (at least 262144 pixels) on multicore AVX2 machines can use two concurrent JPEG bands, split on a complete MCU row and joined with a restart marker. Smaller images and unsupported systems use the original encoder. The status tooltip reports the encoder path and hardware scaling. Frame events expose `encoder`, `dxgi.gpu_scale`, and transport fields `flight_bytes`, `byte_limit` and `jpeg_bps` (JPEG bytes per second).

Every six continuous motion acknowledgements, the agent updates a smoothed estimate of delivered JPEG throughput. It adjusts the outstanding payload budget between 96 KiB and 1 MiB, targeting approximately 200 ms with room for the current frame window under normal load. A single larger frame can pass with no outstanding payload. The record window remains capped at four. The estimate includes application pacing and does not measure total network capacity. With Adaptive enabled, motion starts at quality 65 and moves between 55 and 75, capped at the selected quality. Static restoration keeps the selected quality. Clear Adaptive to fix the quality and sampling. Byte limits remain active.

### Incremental refresh

The viewer requests incremental updates with `tiles=1`. Sharp frames compare 128×128 tiles against the previous scaled pixels (up to 64 MiB per stream). Up to one third of the tiles can travel together in a single JPEG atlas. The viewer clips edge tiles, verifies the base sequence and reconnects for a full image on gaps. Motion, dense changes and new streams use full images. Older viewers continue to receive full JPEGs. The `tiles` event field carries atlas indices and column count when present.

The agent reserves 512 KiB of TCP transmit space per slot (4 MiB across eight slots). Input sessions disable Nagle and delayed ACKs. Small screen requests and replies use one write each.

The status tooltip and `subtty-frame` event expose per-frame telemetry. The `transport` object includes a stream-local frame ID, pending wait, actual outstanding count, target window, input priority and local bridge read duration. Later frames carry `acks` for earlier IDs. TCP enqueue measures the time until smoltcp accepts the last byte. Viewer ACK measures the interval from worker submission to the agent receiving the bridge acknowledgement after the HTTP write. It includes enqueue time and excludes any guarantee of browser presentation. Browser decode is measured separately. All durations are in microseconds in the event and milliseconds in the tooltip.

## Throughput tuning

The userspace TCP stack uses Reno congestion control, bounded send-queue backpressure and a token-bucket egress pacer (default 4000 packets/s, ~5 MB/s of 1380-byte packets) so agent -> client transfers (`get`, tunnel egress) do not overflow WAN/NAT/Hub queues. Override the pacer with `SUBTTY_TX_PPS=<packets/s>` in the agent environment (`0` disables pacing, e.g. for fast LAN links).

## Build & Cross-Compile

```bash
# Run unit + Subnetra Wire v1 KAT + end-to-end tunnel/PTY tests
cargo test

# Lint with zero warnings
cargo clippy --all-targets -- -D warnings

# Native release binary (macOS/Linux client & agent)
cargo build --release

# Cross-compile static single-file binaries from macOS/Linux
cargo zigbuild --target x86_64-pc-windows-gnu --release
cargo zigbuild --target x86_64-unknown-linux-musl --release
cargo zigbuild --target aarch64-unknown-linux-musl --release
```

## License

MIT
