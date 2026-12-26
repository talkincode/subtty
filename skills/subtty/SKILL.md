---
name: subtty
description: Execute commands on remote Windows (or Unix) hosts over a Subnetra Wire v1 overlay using the local `subtty` CLI with environment-injected secrets (`SUBTTY_PSK` or `SUBTTY_TOKEN`). Use when the user asks to run Windows commands, inspect Windows services/processes/files over Subnetra, manage a `subtty` agent/service, or troubleshoot `subtty` connectivity. Never pass plaintext PSKs or tokens in CLI arguments when invoking as an agent.
---

# subtty

`subtty` executes remote commands and interactive ConPTY terminals on Windows (and Unix) hosts connected to a Subnetra Wire v1 mesh without requiring WinTUN drivers or OpenSSH.

## Security rules (mandatory for agents)

- **Always inject secrets via environment variables** (`SUBTTY_TOKEN` or `SUBTTY_PSK`). Never pass `--psk <secret>` or `--token <secret>` on the command line where they appear in tool logs, process lists, or shell history.
- Never print, echo, or log `SUBTTY_PSK` or `SUBTTY_TOKEN` values.
- Prefer `subtty exec` (non-interactive, deterministic exit code) over `subtty connect` (interactive TTY).
- Always set `--timeout <secs>` on commands that might hang (default: no timeout).

## Environment variables

| Variable | Purpose |
|---|---|
| `SUBTTY_PSK` | 64-hex Subnetra link PSK (default auth mode) |
| `SUBTTY_TOKEN` | Explicit app-layer auth token (takes precedence over `SUBTTY_PSK`) |
| `SUBTTY_TARGET` | Optional default target `IP:PORT` (e.g. `10.70.0.10:2222`) when omitted from CLI |

## Remote execution (`subtty exec`)

```bash
# With explicit target (SUBTTY_PSK or SUBTTY_TOKEN injected in env)
subtty exec 10.70.0.10:2222 --timeout 30 -- "whoami; hostname"

# With SUBTTY_TARGET also injected in env
subtty exec --timeout 30 -- "Get-Service subtty"

# Inspect Windows files or network state
subtty exec 10.70.0.10:2222 --timeout 30 -- "Get-ChildItem C:\; ipconfig /all"
```

- Everything after `--` is executed by the remote shell (`powershell.exe` by default on Windows, `/bin/sh` on Unix).
- `subtty exec` exits with the remote command's exit code.
- If neither `SUBTTY_TOKEN` nor `SUBTTY_PSK` is set in a non-TTY environment, `subtty exec` fails immediately with `error: empty secret`.

## File transfer (`subtty put` / `subtty get`)

Streams files in 32 KB chunks over the authenticated Subnetra Wire v1 TCP session with full-file BLAKE2b-256 verification and atomic temp-file replacement:

```bash
# Upload local file to remote Windows path
subtty put 10.70.0.10:2222 ./app.zip "C:\deploy\app.zip" --timeout 60

# Download remote Windows file to local path
subtty get 10.70.0.10:2222 "C:\logs\service.log" ./service.log --timeout 60

# With SUBTTY_TARGET set in env (2 positional args)
subtty put ./config.json "C:\deploy\config.json"
subtty get "C:\logs\service.log" ./service.log
```

## Remote desktop & GUI automation (`subtty screen` / `subtty desktop`)

For Windows GUI tasks (popups, installers, visual inspection), use the deterministic `subtty screen` commands in an **observe → act → verify** loop (always pass `--json` for structured output):

```bash
# 1. Capture a screenshot (JPEG) and read dimensions + active window
subtty screen shot --out screen.jpg --scale 0.75 --quality 75 --json

# 2. List visible windows with exact titles and bounding boxes
subtty screen windows --json

# 3. Deterministic mouse & keyboard actions (pass --space WxH when clicking on a scaled shot)
subtty screen click 640 360 --space 1440x810 --json
subtty screen click 640 360 --double --space 1440x810 --json
subtty screen click 640 360 --button right --space 1440x810 --json
subtty screen drag 100 100 500 500 --space 1440x810 --json
subtty screen scroll -3 --x 640 --y 360 --space 1440x810 --json
subtty screen type "你好世界 123" --json
subtty screen key "ctrl+shift+esc" --json

# Optional human-facing browser viewer (127.0.0.1 HTTP + embedded canvas)
subtty desktop 10.70.0.10:2222
```

- **Cross-platform desktop & service support**:
  - **Windows**: Native Win32 GDI + `SendInput` with automatic Session 0 → active console session (`winsta0\default`) bridge under Windows Service.
  - **macOS**: Native CoreGraphics (`CGDisplayCreateImage` / `CGEvent`) + `launchd` LaunchAgent (`subtty service install`). Requires Screen Recording & Accessibility permissions.
  - **Linux (X11)**: Pure-Rust X11 (`x11rb` + `XTEST`, zero C/libX11 dynamic deps) + `systemd` (`subtty service install`). Requires active X11 `DISPLAY` / `XAUTHORITY`.

## Windows host setup reference

```powershell
# Ad-hoc parameterized startup (no config file; prompts hidden PSK after Enter)
.\subtty.exe --hub <HUB_IP>:18020 --id 10 --ip 10.70.0.10/24 --debug

# Windows Service install & start (Administrator PowerShell)
.\subtty.exe service install --name subtty --hub <HUB_IP>:18020 --id 10 --ip 10.70.0.10/24
.\subtty.exe service start --name subtty
.\subtty.exe service status --name subtty
```

## Troubleshooting

1. **Connection refused / timeout**: Verify on the Subnetra hub via `subnetra status` that the Windows node ID is `online=true` and that the local machine has a route to the overlay subnet.
2. **Auth rejected**: Ensure `SUBTTY_TOKEN` (if agent uses `--token`) or `SUBTTY_PSK` matches the Windows agent.
3. **Obfuscation mismatch**: Both Hub and `subtty` default to `--obfuscate true`; if Hub disables obfuscation, pass `--obfuscate false` on the agent.
4. **Install/refresh this skill**: `subtty skill install` writes this file to `~/.agents/skills/subtty/SKILL.md`.
