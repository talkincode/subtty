# subtty

**Ultra-lightweight Windows, macOS & Linux remote CLI, desktop, file sync, and tunnel agent over Subnetra Wire v1.**

`subtty` connects any Windows, macOS, or Linux host behind NAT into an existing [Subnetra](https://github.com/jamiesun/subnetra) hub as a standard Wire v1 spoke — with **zero kernel TUN drivers** and **zero administrator privileges required** (unless installing as a system service). Inside a single binary, it embeds a `smoltcp` userspace IPv4/TCP stack, constant-time BLAKE2b-256 challenge-response auth, native ConPTY / POSIX PTY, clean piped JSON exec, recursive directory sync, TCP/SOCKS5 tunneling, clipboard sync, UI Automation inspection, and browser remote desktop.

![The subtty client uses a userspace bridge to reach a Windows, macOS, or Linux agent through either subtty hub or subnetrad. Both links use Wire v1 over UDP.](docs/images/subtty-architecture.png)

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

### 1b. Standalone pure-userspace Hub (`subtty hub`, no Subnetra / TUN required)

If you do not already run a `subnetrad` hub, `subtty` includes a minimal pure-userspace Wire v1 Hub (no TUN driver, no root required, max 64 peers, strict unique per-peer PSKs and source-IP anti-spoofing) plus a driverless client bridge:

```bash
# Generate two unique 256-bit PSKs (one for your client, one for the remote agent)
CLIENT_PSK=$(subtty hub keygen)
AGENT_PSK=$(subtty hub keygen)

# On a public VPS (works with both `subtty` and `subtty-lite`)
subtty hub --listen 0.0.0.0:18020 \
  --peer "2:10.70.0.2:${CLIENT_PSK}:laptop" \
  --peer "10:10.70.0.10:${AGENT_PSK}:win-office"

# On the remote host (agent)
SUBTTY_PSK="$AGENT_PSK" subtty --hub 203.0.113.1:18020 --id 10 --ip 10.70.0.10/24

# On your workstation (zero local TUN/VPN required — save in hosts.json once)
SUBTTY_PSK="$AGENT_PSK" SUBTTY_CLIENT_PSK="$CLIENT_PSK" \
  subtty hosts add win-office 10.70.0.10:2222 \
    --hub 203.0.113.1:18020 --client-id 2 --client-ip 10.70.0.2/24

subtty -H win-office exec --json -- "whoami; hostname"
subtty -H win-office desktop
```

> Scope boundary: `subtty hub` is a lightweight userspace packet relay between `subtty` peers. For host-level L3 routing, Exit Nodes, ACL policy enforcement, larger meshes, or Subgrid NOC management, replace `subtty hub` with `subnetrad` — all `subtty` agents remain 100% wire-compatible.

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

### Headless Linux agent (v0.7.2)

Use `subtty-lite` on a Linux device and the regular `subtty` client on your workstation. The agent accepts Wire v1 terminal, exec, file, directory, node-info and TCP forwarding sessions. Screen and clipboard requests are rejected after authentication. The Lite build excludes the viewer, capture backends, JPEG, X11, D-Bus and native pixel libraries. It needs a working shell (default `/bin/sh`) and devpts for interactive terminals. HTTPS enrollment through `join` uses the device's curl and CA trust store.

```sh
# Install cargo-zigbuild and Zig, then add targets once.
rustup target add armv7-unknown-linux-musleabihf aarch64-unknown-linux-musl x86_64-unknown-linux-musl
scripts/build-lite.sh
# Or build a single target.
cargo zigbuild --release --no-default-features --features lite --bin subtty-lite --target aarch64-unknown-linux-musl
```

Artifacts and SHA-256 checksums go to `dist/v0.7.2/lite/`. The 32-bit ARM variant requires an ARMv7 hard-float ABI. Cargo features are additive. Keep `--no-default-features` for Lite. A mixed-feature Lite entry point refuses to run. Regular `cargo build --release` retains the full desktop client and agent.

Use the same private agent configuration as the full version. Protect it with mode 0600. Run under the appropriate device account and supervisor. The foreground agent does not require systemd. The standalone command below works without a supervisor. For managed OpenWrt installations use the IPK and procd instructions below.

```sh
subtty-lite agent --config /etc/subtty/config.json
```

| Network setting | Full | Lite |
|---|---:|---:|
| Concurrent TCP slots | 8 | 2 |
| TCP RX / TX per slot | 256 / 512 KiB | 64 / 32 KiB (fixed mode 16 / 32 KiB) |
| Total TCP ring capacity | 6 MiB | 192 KiB (fixed mode 96 KiB) |
| Requested UDP buffer per direction | 4 MiB | 128 KiB, up to 512 KiB during bursts |
| Packet pool limit per direction | 64 | 16 |

Lite uses bounded worker channels and stops draining TCP when the receiver is busy. Linux waits on UDP and worker events between deadlines with a timer fallback. These limits apply to network buffering. Process RSS also depends on the workload. Use streamed transfers for large output because JSON exec collects command output in memory. Concurrent forwarded connections consume separate slots. A smaller receive window can reduce throughput, particularly on high-latency links.

Run `cargo test --no-default-features --features lite -- --test-threads=1` and the default `cargo test -- --test-threads=1` to check both profiles.

#### OpenWrt 24.10 with opkg

Run `scripts/build-lite.sh` followed by `python3 scripts/build-openwrt.py` on the build machine. Select the IPK matching `opkg print-architecture` from `dist/v0.7.2/openwrt/`. Packages are provided for `aarch64_generic`, `x86_64` and `arm_cortex-a15_neon-vfpv4`. Check the CPU and hard-float ABI before using ARMv7 builds.

After verifying the package checksum, copy it to the guest as `/tmp/subtty-lite.ipk`. Provision the existing private JSON configuration separately at `/etc/subtty/agent.json`. The service runs as root and grants authenticated shell access. Use dedicated device credentials, protect the JSON with mode 0600 and keep secrets out of UCI. Installation registers the init script. The default UCI configuration leaves the agent off until explicitly enabled.

```sh
opkg install /tmp/subtty-lite.ipk
chmod 600 /etc/subtty/agent.json
subtty-lite check --config /etc/subtty/agent.json
uci set subtty.main.enabled='1'
uci commit subtty
/etc/init.d/subtty enable
/etc/init.d/subtty reload
/etc/init.d/subtty status
```

The named `agent` section `main` in `/etc/config/subtty` accepts `enabled` (0 or 1), `config_file` (absolute path), `buffers` (adaptive, fixed or tiny), `pressure_kib` (256–1048576), and optional `hub` (IPv4:port), `port`, `mtu` and `keepalive` overrides. An invalid reload is rejected before replacing the active instance. Correct the invalid settings and commit again before rebooting. The service uses procd respawn with a two-second delay and a five-retry threshold for repeated exits within 60 seconds.

Use `opkg install /tmp/subtty-lite.ipk` with a newer package to upgrade. Review any `/etc/config/subtty-opkg` alongside the retained configuration. Use `opkg remove subtty-lite` to stop and uninstall. The private JSON is not package-owned. Keep a backup of credentials and UCI for rollback. To migrate a standalone installation, first stop the manual agent and move the existing executable aside. Do not run the two agents concurrently with the same identity.

Lite acknowledges TCP promptly and uses short event waits immediately after traffic. At 16 KiB of traffic in 100 ms it increases the UDP buffer request and read batch size. It drops back after 750 ms without payload. TCP ring sizes are selected before accepting connections. Set `buffers=fixed` through UCI or `SUBTTY_FIXED_BUFFERS=1` for a standalone agent to retain the smaller rings and fixed UDP limits.

On devices with a 32 MiB RAM budget, use `uci set subtty.main.buffers=tiny`, commit and reload as above. For standalone use set `SUBTTY_TINY=1`. Tiny supports one connection, 16 KiB each for TCP RX and TX, a 32 KiB UDP request per direction and single-entry worker queues. Select adaptive again to restore concurrency. Verify the OS can boot with enough available memory for the application. Kernel reservations and optional services vary across targets.

Lite samples Linux MemAvailable about once a second. Below 2048 KiB (1024 KiB in tiny mode, configurable with `pressure_kib` or `SUBTTY_PRESSURE_KIB`) it reduces buffering and pacing and limits admission to one session. Below half that threshold new workers are refused. The low-memory state clears at 150% of the threshold. TCP rings remain allocated. Lite accepts incoming frames up to 256 KiB. JSON command output is limited to 256 KiB per stream (32 KiB in tiny mode). Use file transfer for larger results.

Lite expires incomplete authentication after 8 seconds, pending data without TCP ACK progress after 45 seconds and stalled file transfers after 90 seconds. Under pressure the last two thresholds drop to 15 and 30 seconds. Quiet authenticated terminals do not count as stalled file transfers. Normal TCP timeouts still apply.

Local send failures trigger retries at 250 ms, 500 ms, 1 s, 2 s and then 4 s. A restored route can reuse the socket and authenticated link. Silent packet loss relies on normal transport retries and the configured keepalive. A successful UDP send does not establish remote availability. Verify recovery with a fresh authenticated operation. Existing sessions may time out during long outages.

For a connected POSIX shell timing check, use `python3 scripts/test-lite-pty.py subtty -H lab connect --timeout 12`. It sends three warmups and measures thirty commands on the same terminal.

### Linux desktop (X11, v0.7.2)

Run the agent from the logged-in user's Xorg session with the usual connection options. In the same environment, run `subtty screen permissions --json`. The check reads and discards one frame and probes XTEST without sending input. Verify `capture_ready`, `input_ready` and `display_pixels`. On the controller, open `subtty -H linux-office desktop` using your saved host alias.

#### Native X11 capture

On Linux, `subtty screen permissions --json` includes the extensions used to read a test frame. Check `extensions.shm`, `extensions.damage` and `extensions.cursor` in the same environment as the service. A remote X connection or an older server may not provide all three.

- MIT-SHM 1.2 uses an anonymous server-provided shared file descriptor. After the server completes a write, the client reads the image from that file. If setup or reading fails, the client uses X11 GetImage.
- XDamage plus XFixes regions track the changed bounding rectangle. The capture thread reuses an unchanged desktop, refreshes the full desktop after a size change and resynchronizes at least every two seconds of active capture. Without damage tracking, it reads the full desktop. JPEG and Tile delivery remain available.
- XFixes composites the remote pointer at its hotspot. A pointer-only change refreshes both the old and new bounds. Without XFixes, capture omits the remote pointer and falls back to full reads.

For troubleshooting, set any of `SUBTTY_DISABLE_XSHM=1`, `SUBTTY_DISABLE_XDAMAGE=1`, `SUBTTY_DISABLE_CURSOR=1` or `SUBTTY_DISABLE_XFIXES=1` in the agent environment before launch. Unset the variable to restore automatic selection. For the user service use a systemd user drop-in and restart the unit. Existing X11 access permissions still apply.

#### Optional H.264 for Linux motion

The standalone agent retains JPEG and Tile without additional libraries. For H.264, install the distribution FFmpeg package at `/usr/bin/ffmpeg` on the Linux desktop. On Ubuntu use `sudo apt install ffmpeg vainfo`. Verify available encoders with `ffmpeg -hide_banner -encoders`. For VA-API the desktop account needs a compatible video driver, H.264 encoding support and permission to use `/dev/dri/renderD128`. Test the device under the agent account with `vainfo --display drm --device /dev/dri/renderD128`. A render node alone does not guarantee video encoding.

Use a WebCodecs-enabled browser on the loopback viewer with adaptive quality and H.264 enabled. For even frame dimensions, the X11 motion path tries FFmpeg's h264_vaapi, then in-process x264 on supported GNU/Linux builds, then FFmpeg libx264 with zero-latency settings. The first usable packet must include an IDR and parameter sets. If all encoders fail, video is disabled for that stream and the current image is sent as JPEG. A browser decode error also causes a JPEG reconnect. After 300 ms without changes the encoder closes and a sharp JPEG restores the desktop. Subsequent small changes can use Tile. Reconnect after installing a driver or changing encoder availability.

For native GNU/Linux builds install the matching x264 development headers before compiling (Ubuntu package `libx264-dev`). For cross-compilation set `SUBTTY_X264_INCLUDE` to the target header directory and supply a target C compiler. The binary dynamically loads the matching system libx264 ABI and sends I420 planes directly to the encoder. The frame encoder label is `x264-inprocess`. Missing or incompatible libraries, unsupported pixel layouts and encoder errors fall back to FFmpeg. Static musl and header-free builds retain the FFmpeg path. The system x264 library is separately licensed. Review its terms before redistribution.

Set `SUBTTY_DISABLE_VAAPI=1` to test software video, `SUBTTY_DISABLE_X264=1` to disable software fallback, or `SUBTTY_DISABLE_H264=1` for JPEG-only operation. Unset the variables to restore defaults. The FFmpeg path runs a private subprocess per motion stream with raw pixels on stdin and framed Annex B output on pipes. It uses no media file or network listener. Include child CPU when monitoring the user service.

Linux uses a reusable SIMD bilinear scaler for 75% X11 streams with both input dimensions divisible by four and at least 24 pixels. Each independent 4 × 4 source block produces 3 × 3 pixels. Contiguous captures update only the blocks intersecting the bounding rectangle of XDamage and cursor changes. A missing region, a skipped capture or a resolution change forces a full rescale. Other ratios use the portable scaler. The motion encoder converts RGB to contiguous, limited-range BT.601 I420 before sending it to FFmpeg, halving the raw pipe payload at the same resolution.

Quiet streams with XDamage wait for X11 activity, remote input or session notifications. When XI2 raw pointer motion, XFixes cursor notifications and session monitoring are available, the recovery timeout is 480 ms. Otherwise it is 125 ms. For 65 ms after input on a quiet screen, damage or a 10 ms probe can trigger local capture independently of the video interval. Once the first change has been observed, the local wait may grow to 32 ms. Input, damage and session events can still interrupt it. During the first 120 ms of quiet-desktop feedback, periodic full mirror verification can move to the next capture outside that interval. Missing bases, invalid geometry and the five-second recovery deadline still force verification. Contiguous native and partially scaled 75% updates compare only the tiles intersecting the affected blocks. Gaps restore full comparisons. On Linux the tunnel reactor can wait on UDP and a worker eventfd as soon as an interactive connection has no pending packets. The wait limit is 4 ms for 48 ms after input traffic on a recognized input channel, 20 ms during recent activity and 100 ms after 80 ms of inactivity. TCP timers and keepalives can shorten that wait. Capture still periodically checks the full desktop. The systemd user agent can monitor logind with the optional `/usr/bin/gdbus` executable (Ubuntu package `libglib2.0-bin`). Signals trigger fresh session verification. On Linux v0.6.9 each worker reuses a system D-Bus connection and queries the current logind auto session on each check. The query retrieves ID, session type, active status, lock status and display together. A connection or decoding failure falls back to loginctl with a five-second bus retry delay. No input permission is cached. The monitor itself cannot grant access. A one-second verification timer remains active. If the monitor is unavailable or exits, capture checks revert to the previous 150 ms schedule. Input authorization always checks the session independently.

On Linux v0.6.9 an input can advance a motion capture after a 6 ms compositor interval. A superseded raw sample can yield to a newer capture for up to 9 ms. Feedback frames can defer thread-count changes to preserve a compatible encoder. Linux prioritizes input packets, then feedback flows, then ordinary traffic, with bounded four-packet bursts at each level. The scheduler accounts for early frames on the following cycle. It estimates encoder service time from completed work, including scaling, and schedules capture to overlap that work. The network pacing limit still applies to regular frames. Only unencoded images are replaceable in the capture slot. FFmpeg still receives one frame at a time. When supported, the encoder requests up to 512 KiB of input pipe capacity to reduce writer stalls. Denied or unsupported resize requests retain the original capacity. Quiet XDamage timeouts keep checking the cursor and session while coalescing region queries to 500 ms and periodic full-screen verification to five seconds. Activity and remote input can wake the stream earlier.

Since v0.6.7 on Linux, capture, video encoding and input use overlapping thread affinity masks within the inherited CPU set. With at least four allowed CPUs, input uses the first two, capture can run on all but the last, and the encoder leaves the first available to input and capture. The original mask is restored on scope exit. Smaller CPU sets or failed affinity requests keep the system scheduler. No real-time privileges are needed.

The X11 video controller measures capture through encoding completion, including queueing, separately from encoder time. Every 24 non-key frames it computes nearest-rank P95. Above 90% of the requested frame interval the controller adds 15% to the interval (30% on severe overload), up to 30% total. Each window below 75% recovers one step. A 100 ms input feedback window bypasses only this extra limit, at most once per 300 ms. Network and encoder backpressure still apply, and input can interrupt the regular cadence. The status tooltip displays the server-side P95 values, current x264 thread count, adaptive limit and backend switch count. These metrics exclude browser presentation and input transport.

Software video starts with up to two x264 threads. Sustained encoder pressure can raise the count to three within the available CPU limit. Capture pressure with low encoder cost can reduce it to one. Encoder changes restart with parameter sets and an IDR. If native x264 remains slow after tuning, one bounded FFmpeg trial per stream compares encoder P95 after two warmup windows. In v0.6.8 both subsequent verification windows must beat the better native encoder P95 by more than 10% without increasing capture-to-encode P95. Failed or interrupted trials return to native encoding. Ordinary encoder failure still follows the existing fallback chain.

On systems with CPU pressure stall information, each group of four non-key video frames samples the change in the CPU `some` total. At 14% contention the controller suspends backend trials, limits automatic x264 threading to two and adds one 15% delay step only when pipeline P95 exceeds the frame budget. Below 8% it resumes normal tuning. When CPU pressure is at least 3%, a run-queue wait of at least one fifth of a frame budget over four frames also marks a contention burst. The encoder reads its own Linux schedstat counters. Missing run-queue data leaves PSI active. Missing or stale pressure data retains latency-based control. The viewer receives jitter_us, sched_burst, feedback_priority and logind_bus diagnostics in frame or input metadata.

Each authenticated Linux screen worker can reuse an XTEST connection for up to ten seconds between requests. Each batch rechecks session state and validates connection health, display, session ID and authority file timestamp. Uncertain identity disables reuse. Failed batches discard the connection. Input responses on a dedicated TCP flow can send up to four packets before yielding to waiting video or other traffic under the same pacing limit.

The viewer canvas emits `subtty-input-timing` for instrumented replies. Durations in microseconds cover browser request, bridge lock wait, remote round trip, agent queue, dispatch, execution (including session check, connection and X11 synchronization), and reply preparation. These spans overlap. When available, `previous_tcp_us` measures local TCP enqueue completion for `previous_generation`, not network delivery. Use the matching input generation on a painted frame for visual feedback latency.

Each viewer compares confirmed browser input-to-canvas samples under the current policy with those under a trial policy. During a trial input uses the inherited CPU set, avoiding affinity changes on each request. At video rates (25–30 fps), the trial retains the 6 ms first capture target under high tail latency. If a probe comes due during encoding, the producer may defer it until completion or a bounded deadline 22–26 ms from the first capture start. The ordinary capture deadline, new input and the network window still apply. No extra idle timer is installed.

In v0.6.13 each policy collects two consecutive ten-sample windows. The trial requires at least a 5% reduction in pooled nearest-rank P95 (second largest of twenty), at most a 5% pooled median increase and at most a 10% median increase in either window relative to its baseline counterpart. Further windows must maintain this gain. A failed window or a sample above both twice the baseline P95 and 100 ms reverts scheduling, followed by a 16-sample cooldown. The current input can already be in flight when the previous feedback arrives. Stale feedback expires after eight seconds and a change of pressure class starts a new comparison. Missing feedback keeps the previous scheduling path. Frame telemetry includes `linux.schedule`, `inherited_cpu` and `busy_deferrals`.

Local input on a quiet desktop can use the inherited CPU set and a separate capture deadline. Confirmed local feedback is tracked independently of motion trials. XDamage wakes a waiting capture without continuous idle polling. Under load a late input or long encode can temporarily shorten recovery, subject to a cooldown and the network window. An isolated severe overrun can recover after a single healthy frame. Repeated stalls still require two.

Linux input replies include queue and dispatch times, CPU placement, session and identity checks, X11 validation or open, event submission, synchronization and notification timings. Optional per-thread scheduler counters distinguish CPU execution and runnable delay. Residual wait includes unaccounted time. These overlapping measurements alone cannot establish why a thread blocked.

During video, `pressure_source` gives precedence to hypervisor steal time of at least 5%, then Linux run-queue pressure, then encoder P95 above 75% of a frame. The `guest_cpu` class describes the Linux system running the agent, including bare metal. `steal_pct` comes from /proc/stat deltas. Some hypervisors expose no useful steal counters. A missing or zero value cannot rule out host contention. Use independent host metrics to interpret these results.

In v0.6.11, X11 checks mapped pointer positions against individual XDamage rectangles before adding cursor damage. A bounded grid also detects changes to previously stable pixels during broad repaints (five unchanged samples or 300 ms without a change). At 12 fps and below during motion, broad damage needs a matching transition in a 2×2 sample block to prevent scrolling from canceling a pending probe. The frame field `linux.association` reports `near`, `stable`, `cursor`, `ambiguous` or `unknown`. These are heuristics. Ambiguous changes can still advance the generation after 36 ms but do not train the controller. Confirmed feedback cancels an outstanding second probe. Keyboard input and missing XDamage retain the existing change detector.

The browser sends the previous confirmed input-to-canvas duration with the next input. The viewer uses up to 24 samples, waits for five and expires history after eight seconds without feedback. A P95 above 48 ms moves the motion capture target from 6 to 9 ms after input at 25–30 fps, with a minimum probe spacing of 13 ms. At lower rates it targets 5 ms after input and a second capture at 18 ms (minimum spacing 9 ms). It returns to normal below 38 ms. The canvas event `subtty-presentation` reports decode, draw and wait to the next animation frame in microseconds, keyed by transport frame ID. The last interval estimates a presentation opportunity, excluding physical scanout.

In v0.6.10, a first capture starting less than 18 ms after input can request one additional probe, normally at least 21 ms after input and 12 ms after the previous capture started. New input cancels the old probe. Additional probes are rate-limited to one per 150 ms, respect transport limits and reuse the original generation. Local damage may wake capture earlier. Only changed content receives feedback priority. The Linux frame field `second_probe` identifies the additional sample. A changed frame might contain unrelated motion, so use actual marker changes for end-to-end tests.

When CPU contention coincides with a frame taking at least 150% of budget, the video policy tracks a spike. Two consecutive frames below or equal to 75% of budget release one delay step and cap the stale completion estimate. A new overrun cancels pending recovery. The Linux frame counters `spikes` and `recoveries` report these transitions.

The browser includes response header wait and JSON processing in `browser_headers_us` and `browser_body_us`. The bridge reports input body processing, connection setup or reuse, request write, time to first response bytes and remaining frame read. The remote phase fields describe the final attempt. `remote_residual_us` subtracts agent time from first response wait only for single attempts. It includes both transport directions, buffering and scheduling. No synchronized clocks are required. Only peers returning input timing metadata receive the additional fields.

The following environment variables select compatibility paths. Set them on the agent, restart the agent and reconnect. Unset them to restore defaults.

| Variable | Behavior when set to 1 |
|---|---|
| `SUBTTY_DISABLE_INPUT_DIAGNOSTICS` | Skip per-request thread scheduler counter reads. |
| `SUBTTY_DISABLE_FAST_RECOVERY` | Keep the previous overrun recovery and pacing. |
| `SUBTTY_DISABLE_LOCAL_ISOLATION` | Share motion scheduling and feedback with local input as before. |
| `SUBTTY_DISABLE_CROSS_WINDOW` | Evaluate one ten-sample window per policy as in v0.6.12. |
| `SUBTTY_DISABLE_SCHEDULE_TRIAL` | Keep v0.6.11 input affinity and capture timing without running trials. |
| `SUBTTY_DISABLE_BUSY_PROBE` | Do not defer a pending second probe for a busy encoder. |
| `SUBTTY_DISABLE_DAMAGE_FEEDBACK` | Restore Linux change-only matching and fixed probe timing. |
| `SUBTTY_DISABLE_SECOND_PROBE` | Skip the second post-input capture deadline. |
| `SUBTTY_DISABLE_ADAPTIVE_WAKE` | Use the previous 5 ms reactor idle threshold, 80 ms maximum wait and 20 ms local probe. |
| `SUBTTY_DISABLE_SPIKE_RECOVERY` | Use the previous latency and CPU pressure policy alone. |
| `SUBTTY_DISABLE_LOGIND_BUS` | Use loginctl for each session query. |
| `SUBTTY_DISABLE_SCHED_JITTER` | Ignore run-queue delay when evaluating CPU pressure. |
| `SUBTTY_DISABLE_FEEDBACK_PRIORITY` | Restore earlier capture, encoding and transport priority for feedback frames. |
| `SUBTTY_DISABLE_IDLE_POLL` | Restore the previous 45 ms idle threshold and 10 ms reactor wait limit. |
| `SUBTTY_DISABLE_INPUT_REUSE` | Open an X11 connection per input batch. |
| `SUBTTY_DISABLE_INPUT_QUEUE` | Keep the original shared send queue. |
| `SUBTTY_DISABLE_CPU_PRESSURE` | Use latency feedback alone. |
| `SUBTTY_DISABLE_THREAD_SCHEDULE` | Keep inherited CPU masks |
| `SUBTTY_DISABLE_DYNAMIC_THREADS` | Use the original three x264 threads |
| `SUBTTY_DISABLE_TAIL_FPS` | Disable P95 frame interval adjustment |
| `SUBTTY_DISABLE_ENCODER_TRIAL` | Disable performance-based switching while preserving failure fallback |
| `SUBTTY_DISABLE_INPROCESS` | Skip the direct x264 path and retain FFmpeg |
| `SUBTTY_DISABLE_LOCAL_SCHEDULE` | Use the regular frame clock after input |
| `SUBTTY_DISABLE_EVENT_BLOCK` | Use short X11 waits and the original tunnel polling timer |
| `SUBTTY_DISABLE_INPUT_PRIORITY` | Use the earlier motion input and raw queue policy |
| `SUBTTY_DISABLE_FRAME_BUDGET` | Use capture-only timing without encode completion feedback |
| `SUBTTY_DISABLE_PIPE_TUNING` | Keep the default FFmpeg input pipe capacity |
| `SUBTTY_DISABLE_IDLE_COALESCE` | Check the damage region on every idle timeout |
| `SUBTTY_DISABLE_XEVENTS` | Use timed polling with the previous idle backoff |
| `SUBTTY_DISABLE_DIRTY_SCALE` | Rescale the complete image with SIMD |
| `SUBTTY_DISABLE_SESSION_WATCH` | Use periodic session verification |
| `SUBTTY_DISABLE_SIMD_SCALE` | Use the portable scaler |
| `SUBTTY_DISABLE_YUV` | Send RGB24 to FFmpeg |
| `SUBTTY_DISABLE_IDLE_BACKOFF` | Keep the requested polling cadence during inactivity |

The frame's `linux` metadata includes `resized`, `partial_scale`, `rect`, `event_waits`, `local_waits`, `pointer_events`, `damage_wakes`, `session_watch`, `i420` and `convert_us` for diagnostics.

On the Linux viewer, hover over the status indicator for the capture-to-encode duration, work estimate, priority replacements and latest timing alert. The browser keeps up to 64 recent numeric alerts in memory and emits a `subtty-latency` event on the screen canvas. Each event carries `id`, `stage`, `us`, `budget` and `generation`. Frame stages use the frame period as a threshold. Input and viewer acknowledgements use 100 ms. ACK timings belong to the acknowledged frame, which can be older than the displayed frame. Input measurements refer to generations and may have no frame ID. On a scrolling desktop, an unrelated change can satisfy a generation, so verify visible feedback with a known marker. Run `node scripts/test-linux-latency.cjs` to check the diagnostic logic with synthetic measurements.

The capture queue retains the newest unencoded X11 image while preserving the output order of AVC references and Tile updates. The viewer status tooltip reports capture queue delay, encoder input and output wait, frame packing, transport submission, TCP queue and acknowledgement timing. Values overlap and must not be summed. To exercise the optional software path and fallback on a private Xvfb display, run `SUBTTY_BIN=target/release/subtty python3 scripts/test-linux-video.py` on Linux with FFmpeg and libx264 installed.

#### Graphical user service

On a systemd desktop that starts `graphical-session.target`, use a stable executable path and install as the desktop user. Use a separate agent identity for each running agent. Stop any system service using the same identity before switching.

```bash
# Use an existing private agent configuration, or supply the usual agent flags.
subtty service install --user --config "$HOME/.config/subtty/subtty.json"
subtty service start --user
subtty service status --user
journalctl --user -u subtty.service -n 20
subtty service stop --user
subtty service uninstall --user
```

Installation resolves the agent options and saves the configuration with mode 0600. Without an explicit path it uses `$XDG_CONFIG_HOME/subtty/<name>.json`, falling back to `~/.config/subtty/<name>.json`. Use `--name` consistently for a custom unit. Installation enables subsequent graphical logins. Start it once for the current login. Uninstall retains the configuration. Commands without `--user` continue to manage the system service.

The user manager must receive the graphical session environment. Check the service's own preflight log. From a terminal in that session, use `systemctl --user import-environment DISPLAY XAUTHORITY XDG_SESSION_TYPE` if the desktop did not import those variables, then restart the unit. Neither SSH nor lingering creates a graphical login.

The user service requires logind to report an active, unlocked X11 session. It checks new input requests and periodically rechecks ongoing capture at 150 ms intervals. Lock detection depends on the desktop setting LockedHint and can lag the actual lock. The viewer clears the X11 canvas on stream failure and retries. Logout stops the user agent including its CLI and forwarding connections. After reboot it starts again on graphical login. Use the local console for login or unlock.

The agent needs access to the session's X server. Keep its inherited `DISPLAY` and, where set, `XAUTHORITY`. The system service may lack this access even when a terminal check succeeds. Keep X server access controls enabled. Detected Wayland sessions report an unsupported desktop. Native Wayland capture, display manager login and locked-session recovery are outside this backend's scope.

The viewer supports JPEG streaming and incremental tiles. XTEST provides pointer and keyboard events. Text input uses the first two levels of the X11 keymap (plain and Shift). If any character is unmapped the entire text request fails before typing. IME composition is unsupported.

To exercise the Linux binary in private virtual displays, install Xvfb, xauth, xev, xsetroot, stdbuf and Python 3, then run `SUBTTY_BIN=target/release/subtty python3 scripts/test-linux-desktop.py` from the repository root.

### macOS controlled desktop (v0.5.0)

Run `subtty screen permissions --json` locally on the Mac. This read-only check reports console state, screen recording, Accessibility trust, event posting, logical points and backing pixels. The command checks its own process. A LaunchAgent can have different permissions from a terminal. Read the latest `macOS desktop preflight` entry in `~/Library/Logs/subtty-<name>.log` after starting the agent. A loaded job alone does not imply that capture or input is available.

Install from a stable executable location as the logged-in user. Use the existing agent options and supply secrets via the normal prompt or environment. Run `subtty service start --name subtty` in that user's GUI session. To migrate an existing plist, stop the job, reinstall it with its existing settings, then start it again. The job uses the Aqua session and the user's launchd GUI domain. Grant Screen Recording for viewing and Accessibility for interaction in System Settings → Privacy & Security to the responsible app or agent executable. Restart that process and recheck after changing permissions or replacing the executable. Missing desktop permissions leave terminal access independent.

The desktop supports the current unlocked user on the main display. A per-user LaunchAgent cannot start a login session or unlock a Mac. A locked session may retain its running agent. Detected locks and inactive sessions reject desktop capture and input. The lock indicator is an optional OS hint. Log in or unlock locally before connecting.

Mouse commands without `--space` now use full-resolution screenshot pixels on macOS. The viewer supplies its actual frame dimensions automatically. For a scaled full-screen screenshot pass `--space WIDTHxHEIGHT` with the image dimensions. Window bounds and screenshot origins stay in logical points. For scripts using these coordinates, pass the logical display dimensions explicitly. For example, on a 2880×1800 display with 1440×900 points, the center is (1440, 900) by default, (1080, 675) with `--space 2160x1350`, or (720, 450) with `--space 1440x900`. A cropped image needs its offset applied before sending desktop coordinates.

### macOS login handoff (v0.5.2, opt-in)

Use the split service for **one designated local Mac account**. The standard `service install` still creates the original user-only agent. The split service uses a dedicated Subnetra identity and private subtty agent configuration. Do not start two agents with the same node ID, keys or address. Use a separate identity to retain an existing general-purpose agent.

1. On the controlled Mac, configure Apple Screen Sharing for the intended account in System Settings → General → Sharing. Verify native access from a trusted client. The installer does not enable sharing, change Apple credentials, enable legacy VNC passwords or change FileVault.
2. Put the binary and configuration on local storage accessible before user login. Use the same stable binary for both jobs. The user must own the configuration with mode 0600 or 0400. Run the script as the designated GUI user. The system job installation needs administrator approval. The `stage` action only generates and validates the two plists.
3. Grant the installed Aqua executable Screen Recording and Accessibility. Check its startup report in `~/Library/Logs/net.talkincode.subtty.desktop-aqua.log`. Terminal permissions are separate. Restart the GUI job after permission changes.
4. On the controller use `subtty -H studio desktop --mac-login`. When the desktop is unavailable select **Open Apple Screen Sharing** in the browser. Use a system client registered for `vnc://` with Apple account authentication. Sign in to the configured Mac user's console. Do not enter a Mac password in the subtty page. The tab retries the stream every second and resumes on the first decoded frame. Close the separate system client when done. The viewer does not terminate an existing Apple session or bring the browser to the foreground.

```sh
# Controlled Mac, from the repository. Use absolute paths.
BIN=/usr/local/bin/subtty
CONFIG="$HOME/.config/subtty/studio-desktop.json"
scripts/macos-desktop.sh stage "$BIN" "$CONFIG" "$HOME/subtty-plist-preview"
scripts/macos-desktop.sh install "$BIN" "$CONFIG"
scripts/macos-desktop.sh status
subtty screen recovery --json

# To remove both jobs, keeping the executable and configuration
scripts/macos-desktop.sh remove
```

The system LaunchDaemon runs as the specified non-root user. Its authenticated endpoint accepts screen requests and only one TCP destination, the Mac's loopback Apple Screen Sharing service on port 5900. It rejects remote shells, file operations, self-updates and other forwarding destinations. The per-user LaunchAgent runs in Aqua and handles desktop requests through a private Unix socket. The jobs check peer UID and executable path. The viewer with `--mac-login` requires a loopback bind and offers a temporary local port to the native client. A recent desktop-unavailable response enables new connections. Desktop frames disable new connections. Apple still authenticates every native session. Use a trusted controller and the encrypted Subnetra path. No public VNC listener is added.

A missing helper, inactive console, detected lock or denied recording permission can trigger handoff. These states are not proof that the user is logged out. Screen Sharing access is subject to macOS account permissions, network policy and OS behavior. The helper does not control loginwindow, accept system passwords or unlock the disk.

`screen recovery --json` is a local read-only check of OS version, Apple silicon, FileVault and launchd service settings. On supported Macs with Remote Login and network connectivity, Apple documents [FileVault recovery over SSH](https://support.apple.com/guide/security/sec8447f5049/web). An eligible result does not verify connectivity at boot. Do not assume the Subnetra or subtty daemon is available before disk unlock. No reboot, SSH login or recovery credential is used in this check.

### Native macOS streaming (v0.5.1)

The main display streams through ScreenCaptureKit on macOS 12.3 or later. Build on macOS with Xcode command line tools and a macOS SDK containing ScreenCaptureKit. Cargo compiles a small Objective-C bridge and weak-links ScreenCaptureKit. Windows and Linux builds skip the bridge.

The capture callback retains the newest CVPixelBuffer and accumulates native damage across skipped samples. When the stream reports valid dirty rectangles the CPU mirror needs only their bounding rectangle. The first frame and missing or inconsistent damage use a full copy. Unchanged surfaces reuse the previous mirror. The mirror is still needed for motion detection, JPEG and Tile. Before sending a full desktop for widespread tiny color changes, the macOS tile path rechecks the pixels for high-contrast changes or runs of smaller differences. Sparse changes retain exact comparison.

With Adaptive and H.264 enabled, a WebCodecs viewer can receive hardware H.264 during motion. Keep the DXGI checkbox at its default when using the shared video negotiation on older viewers. VideoToolbox takes the original ScreenCaptureKit CVPixelBuffer directly. The encoder requires hardware, disables frame reordering, and starts each motion segment with an independent frame. JPEG restores text clarity after motion stops. Hover over the live status for the backend, native dirty count and codec. The browser frame event includes `sck`, `cvPixelBuffer` and `vtFailed`.

Missing screen permission or an inactive console blocks capture. If ScreenCaptureKit is unavailable, fails to start, stops or the display mode changes, the current connection falls back to CoreGraphics. Reconnect to retry native capture. An unsupported encoder, odd dimensions, a failed submission or an output timeout falls back to JPEG. Browser decoding failure reconnects without video. The standalone screenshot path still uses CoreGraphics.

Set `SUBTTY_DISABLE_VT=1` on the agent to keep ScreenCaptureKit with JPEG and Tile, or `SUBTTY_DISABLE_SCK=1` to use the CoreGraphics path. Unset the variable and restart the agent to restore automatic selection.

## Desktop streaming

Run `subtty -H win-office desktop` with v0.6.0 on both ends for all features. The browser uses one continuous HTTP response for screen frames and a separate authenticated remote session for input. Windows services subscribe to the interactive desktop helper once. The agent starts with two unacknowledged records and adjusts its window between one and four based on viewer acknowledgements, capture interval and TCP enqueue delay. While waiting for credit, it keeps only the newest pending motion image. With incremental refresh enabled, sharp images remain in sequence until the writer accepts them. Idle heartbeats cannot replace a pending image. An older agent that rejects the stream request falls back to single-frame polling.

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

The userspace TCP stack uses Reno congestion control, bounded send-queue backpressure and a token-bucket egress pacer (desktop default 4000 packets/s) so agent -> client transfers (`get`, tunnel egress) do not overflow WAN/NAT/Hub queues. Lite starts at 4000 packets/s and adapts to acknowledged bytes and send failures, up to 24000 packets/s (8000 in tiny mode). Under memory pressure the adaptive rate is 3000 packets/s. Override the pacer with `SUBTTY_TX_PPS=<packets/s>` in the agent environment (`0` disables pacing, e.g. for fast LAN links).

## Build & Cross-Compile

Full and Lite use [subnetra-rs v0.1.0](https://github.com/talkincode/subnetra-rs/releases/tag/v0.1.0)
for Wire v1, UDP transport utilities and the userspace IPv4 device. Full also
enables the SDK's TCP bridge. Cargo fetches the tagged Git dependency on
the first build. The committed lockfile pins its exact revision.

```bash
# Check both profiles against the locked dependencies
cargo test --locked
cargo test --locked --no-default-features --features lite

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
