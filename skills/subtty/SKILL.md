---
name: subtty
description: Execute commands on remote Windows (or Unix) hosts over a Subnetra Wire v1 overlay using the local `subtty` CLI with host aliases (`-H <alias>`) or environment-injected secrets (`SUBTTY_PSK` or `SUBTTY_TOKEN`). Use when the user asks to run Windows commands, inspect Windows services/processes/files/UI trees over Subnetra, forward TCP ports/SOCKS5, sync clipboard, transfer files/directories, enroll a host via Subgrid (`subtty join`), upgrade/inspect a `subtty` agent, or troubleshoot `subtty` connectivity. Never pass plaintext PSKs or tokens in CLI arguments when invoking as an agent.
---

# subtty (v0.8.0)

`subtty` executes remote commands, interactive ConPTY terminals, file/directory sync, TCP/SOCKS5 tunnels, clipboard sync, UI Automation inspection, and desktop automation on Windows, macOS, and Linux hosts connected to a Subnetra Wire v1 mesh (or standalone `subtty hub`) without requiring WinTUN drivers or OpenSSH.

## Security rules (mandatory for agents)

- **Always use saved host aliases (`-H <alias>`) or environment-injected secrets** (`SUBTTY_TOKEN` / `SUBTTY_PSK` / `SUBTTY_CLIENT_PSK`). Never pass `--psk <secret>`, `--client-psk <secret>`, or `--token <secret>` on the command line where they appear in tool logs, process lists, or shell history.
- Never print, echo, or log `SUBTTY_PSK`, `SUBTTY_CLIENT_PSK`, `SUBTTY_TOKEN`, or `SUBTTY_JOIN_TOKEN` values.
- Prefer `subtty exec --json` (clean non-PTY pipes, structured JSON `{ok, exit_code, duration_ms, stdout, stderr}`) over PTY `exec` or `connect` when parsing output programmatically.
- Always set `--timeout <secs>` on commands that might hang.

## Environment variables & multi-host aliases (`-H` / `subtty hosts`)

| Variable | Purpose |
|---|---|
| `SUBTTY_PSK` | 64-hex Subnetra link PSK (default auth mode) |
| `SUBTTY_TOKEN` | Explicit app-layer auth token (takes precedence over `SUBTTY_PSK`) |
| `SUBTTY_TARGET` | Optional default target `IP:PORT` (e.g. `10.70.0.10:2222`) when omitted from CLI |
| `SUBTTY_HUB` / `SUBTTY_CLIENT_ID` / `SUBTTY_CLIENT_IP` / `SUBTTY_CLIENT_PSK` | Optional driverless userspace Wire v1 hub bridge parameters (or saved in `hosts.json` via `subtty hosts add --hub ...`) |
| `SUBTTY_SERVER` / `SUBTTY_JOIN_TOKEN` | Default Subgrid URL and pre-auth token for `subtty join` |

Manage saved host aliases in `~/.config/subtty/hosts.json` (`0600` on Unix; also falls back to `~/.config/subtty/<alias>.env`). `-H <alias>` / `--host <alias>` works before OR after any client subcommand:

```bash
# List saved hosts (secrets are always redacted to fingerprints)
subtty hosts list --json

# Register a host using env-injected SUBTTY_PSK (never pass raw PSK in argv)
SUBTTY_PSK="<64-hex>" subtty hosts add win-office 10.70.0.10:2222 --note "Windows 11"

# Remove a host alias
subtty hosts remove win-office

# Use -H <alias> with any command
subtty -H win-office info --json
subtty exec -H win-office --json --timeout 30 -- "whoami; hostname"
```

## Remote execution (`subtty exec`)

```bash
# Recommended for agents: clean non-PTY pipes with separated stdout/stderr & duration_ms
subtty -H win-office exec --json --timeout 30 -- "Get-Service subtty"

# Standard PTY execution (preserves ANSI colors / interactive formatting)
subtty exec 10.70.0.10:2222 --timeout 30 -- "whoami; hostname"
```

- Both modes exit with the remote command's exit code.
- `--json` avoids ConPTY ANSI escape sequences and line wrapping.

## File & recursive directory transfer (`subtty put` / `subtty get`)

Streams files or recursive directories (`-r`) in 32 KB chunks with full-stream BLAKE2b-256 verification and strict path-traversal protection:

```bash
# Single file upload / download
subtty -H win-office put ./app.zip "C:\deploy\app.zip" --timeout 60
subtty -H win-office get "C:\logs\service.log" ./service.log --timeout 60

# Recursive directory upload / download (-r)
subtty -H win-office put -r ./dist "C:\deploy\dist" --timeout 120
subtty -H win-office get -r "C:\logs\app" ./local-logs --timeout 120
```

## TCP port forwarding & SOCKS5 proxy (`subtty forward` / `subtty socks`)

```bash
# SSH-style local port forward: [bind:]local_port:remote_host:remote_port
subtty -H win-office forward -L 13389:127.0.0.1:3389
subtty -H win-office forward -L 127.0.0.1:18080:192.168.1.50:80

# Local RFC 1928 SOCKS5 proxy (no-auth, IPv4 / Domain / IPv6 CONNECT)
subtty -H win-office socks 127.0.0.1:1080
```

## Remote clipboard (`subtty clip`)

Automatically proxies through Session 1+ `screen-helper` when the remote Windows agent runs as a Service in Session 0:

```bash
subtty -H win-office clip get --json
subtty -H win-office clip set "hello from agent" --json
printf "multiline\ntext" | subtty -H win-office clip set
```

## Remote desktop, UI tree & GUI automation (`subtty screen` / `subtty desktop`)

Use an **observe → act → verify** loop with `--json`. Prefer `screen ui` (UI Automation / Accessibility tree with exact control names and `(cx, cy)` centers) and window-cropped screenshots to save vision tokens and click deterministically:

```bash
# 1. List visible windows, focus one, and inspect its clickable UI tree
subtty -H win-office screen windows --json
subtty -H win-office screen focus <HWND> --json
subtty -H win-office screen ui --window <HWND> --depth 5 --max-nodes 100 --json

# 2. Capture full, window-cropped, or region-cropped screenshot
subtty -H win-office screen shot --out screen.jpg --scale 0.75 --quality 75 --json
subtty -H win-office screen shot --window <HWND> --out win.jpg --json
subtty -H win-office screen shot --crop 100,100,800,600 --out region.jpg --json

# 3. Deterministic mouse & keyboard actions (pass --space WxH when clicking on a scaled shot)
subtty -H win-office screen click 640 360 --space 1440x810 --json
subtty -H win-office screen click 640 360 --double --button left --json
subtty -H win-office screen drag 100 100 500 500 --json
subtty -H win-office screen scroll -3 --x 640 --y 360 --json
subtty -H win-office screen type "你好世界 123" --json
subtty -H win-office screen key "ctrl+shift+esc" --json

# Optional human-facing browser viewer (127.0.0.1 HTTP + embedded canvas)
subtty -H win-office desktop
```

## Telemetry, audit logging, self-upgrade & Subgrid join

```bash
# Live agent version, OS/arch, PID/session ID, uptime & Wire v1 stats
subtty -H win-office info --json

# Upload verified binary and trigger detached self-upgrade + service restart
subtty -H win-office upgrade ./subtty-windows-amd64.exe --service-name subtty --timeout 60 --json

# One-command Subgrid pre-auth enrollment (with optional service install + start)
SUBTTY_JOIN_TOKEN="sg_enroll_..." subtty join --server https://subgrid.example.com --install-service --json

# Agent startup with optional rotating JSONL audit log (10 MiB rotation to <path>.1)
subtty agent --config config.json --audit-log /var/log/subtty-audit.jsonl
```

## Troubleshooting

1. **Connection refused / timeout**: Verify on the Subnetra hub via `subnetra status` that the node ID is `online=true` and run `subtty -H <alias> info --json`.
2. **Auth rejected**: Ensure the host entry (`subtty hosts list`) or `SUBTTY_TOKEN`/`SUBTTY_PSK` matches the remote agent.
3. **Obfuscation mismatch**: Both Hub and `subtty` default to `--obfuscate true`; if Hub disables obfuscation, pass `--obfuscate false`.
4. **Install/refresh this skill**: `subtty skill install` writes this file to `~/.agents/skills/subtty/SKILL.md`.
