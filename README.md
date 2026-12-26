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
