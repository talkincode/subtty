# subtty

**Ultra-lightweight Windows remote CLI & ConPTY agent over Subnetra Wire v1.**

`subtty` connects any Windows host behind NAT into an existing [Subnetra](https://github.com/jamiesun/subnetra) hub as a standard Wire v1 spoke — with **zero kernel TUN drivers** and **zero administrator privileges required** (unless installing as a Windows Service). Inside a single binary, it embeds a `smoltcp` userspace IPv4/TCP stack, constant-time BLAKE2b-256 challenge-response auth, and native Windows **ConPTY** (`CreatePseudoConsole`) with Job Object process-tree cleanup.

## Highlights

- **Zero-driver, single binary**: No WinTUN, no OpenSSH installation, no external DLLs.
- **100% Subnetra Wire v1 conformant**: ChaCha20-Poly1305, native keyed BLAKE2b-256 KDF, forward-only boot epoch, 64-entry anti-replay window, XOR header obfuscation, and de-periodized NAT keepalive — mechanically verified against Subnetra's `protocol-vectors.json` KAT suite.
- **Full Windows CLI (ConPTY)**: Native `powershell.exe` / `cmd.exe` interactive TTY with ANSI colors, Tab completion, `Ctrl+C`, terminal resize, UTF-8, and single-command `exec` with exit codes.
- **No config file required**: Launch directly with CLI flags; omit `--psk` to enter the PSK interactively in hidden password mode after pressing Enter.
- **Debug mode (`--debug`)**: Immediately prints a complete runtime status banner (with non-secret PSK fingerprint) and echoes live packet/session/PTY logs.
- **Windows Service mode**: Native Win32 SCM `install`, `uninstall`, `start`, `stop`, and `status`.

## Quick Start

### 1. Parameterized startup (no config file, hidden PSK prompt, debug mode)

```powershell
.\subtty.exe --hub 203.0.113.1:18020 --id 10 --ip 10.70.0.10/24 --debug
```

When `--psk` is omitted, `subtty` prompts in the console:
1. Press `Enter` to begin secret input;
2. Paste or type the 64-hex PSK with echo disabled (hidden password mode).

You can also pass `--psk <64-hex>`, set `SUBTTY_PSK`, or load a Subnetra-compatible `--config config.json`.

### 2. Install client (macOS / Linux via Homebrew) & built-in Agent Skill

```bash
# Install via talkincode Homebrew tap
brew install talkincode/tap/subtty

# Install the built-in Agent SKILL.md to ~/.agents/skills/subtty/SKILL.md
subtty skill install
```

### 3. Connect or execute remotely (env-injected secrets for Agents)

```bash
# Inject secret via env (never expose plaintext PSK/token in CLI args)
export SUBTTY_PSK="<64-hex>"
export SUBTTY_TARGET="10.70.0.10:2222"

# Single command execution (returns remote exit code)
subtty exec --timeout 30 -- "whoami; hostname"

# Interactive shell (full PTY)
subtty connect

# Upload / download files (32 KB streaming chunks + BLAKE2b-256 verification)
subtty put ./app.zip "C:\deploy\app.zip"
subtty get "C:\logs\service.log" ./service.log

# Agent-native GUI screenshot & input automation (JSON output)
subtty screen shot --out screen.jpg --scale 0.75 --json
subtty screen windows --json
subtty screen click 640 360 --space 1440x810 --json
subtty screen type "hello" --json
subtty screen key "win+r" --json

# Lightweight browser remote desktop viewer (zero GUI dependencies)
subtty desktop 10.70.0.10:2222
```

### 3. Install as a Windows Service (Administrator)

```powershell
.\subtty.exe service install --name subtty --hub 203.0.113.1:18020 --id 10 --ip 10.70.0.10/24
.\subtty.exe service start --name subtty
.\subtty.exe service status --name subtty
```

> `service install` writes the resolved config to `%ProgramData%\subtty\config.json` (or `--config <path>`) so the PSK is **never** exposed in the Windows Service command line.

## Build & Cross-Compile

```bash
# Run unit + Subnetra Wire v1 KAT + end-to-end tunnel/PTY tests
cargo test

# Native release binary (macOS/Linux client & agent)
cargo build --release

# Cross-compile single-file Windows x86_64 binary from macOS/Linux
cargo zigbuild --target x86_64-pc-windows-gnu --release
```

## License

MIT
