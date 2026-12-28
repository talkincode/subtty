mod agent_cli;
mod hub_cli;
use agent_cli::{cmd_agent, parse_agent_flags};
use std::env;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use subtty::client::{
    run_client, run_dir_get, run_dir_put, run_exec_json, run_file_get, run_file_put, run_forward,
    run_node_info, run_screen_single, run_socks5, run_upgrade,
};
use subtty::client_bridge::{ClientBridgeConfig, UserspaceHubBridge};
use subtty::config::{parse_ipv4_cidr, AgentConfig, DEFAULT_HUB_ID, DEFAULT_KEEPALIVE_SECS, DEFAULT_MTU};
use subtty::desktop::run_desktop_viewer;
use subtty::hosts::{
    add_host, format_host_list, list_hosts_redacted, load_hosts, redact_auth_summary, remove_host,
    resolve_host, HostEntry,
};
use subtty::prompt::prompt_secret;
use subtty::protocol::SessionMode;
use subtty::screen::ScreenRequest;
use subtty::service::{
    execute_service_action, ServiceAction, DEFAULT_SERVICE_NAME,
};
use subtty::tunnel::parse_forward_spec;
use subtty::wire::{
    derive_default_auth_key, derive_token_auth_key, parse_psk_hex,
};

const EMBEDDED_SKILL_MD: &str = include_str!("../skills/subtty/SKILL.md");

fn print_usage() {
    #[cfg(target_os = "linux")]
    eprintln!("Local Linux desktop check: subtty screen permissions [--json]\nLinux graphical service: subtty service <install|start|status|stop|uninstall> --user [--name NAME]");
    #[cfg(target_os = "macos")]
    eprintln!("Local macOS checks: subtty screen <permissions|recovery> [--json]");
    eprintln!(
        r#"subtty {} — Ultra-lightweight Windows/Unix remote CLI, desktop & tunnel agent over Subnetra Wire v1

USAGE:
  subtty [agent] [AGENT OPTIONS]            Start the remote CLI agent (no config file required)
  subtty hub [HUB OPTIONS | keygen]         Start a pure-userspace Wire v1 Hub (no TUN, no root)
  subtty join --server <URL> --token <TOK>  Enroll host via Subgrid pre-auth token
  subtty service <ACTION> [OPTIONS]         Install/manage Windows/macOS/Linux background service
  subtty hosts <list|add|remove> [OPTIONS]  Manage saved host aliases (~/.config/subtty/hosts.json)
  subtty [-H ALIAS] connect [IP:PORT] [OPTIONS]
                                            Open an interactive remote terminal
  subtty [-H ALIAS] exec [IP:PORT] [--json] [OPTIONS] -- <CMD...>
                                            Execute a single remote command (--json uses clean pipes)
  subtty [-H ALIAS] put [-r] [IP:PORT] <LOCAL> <REMOTE> [OPTIONS]
                                            Upload a file or directory (-r) with BLAKE2b-256 check
  subtty [-H ALIAS] get [-r] [IP:PORT] <REMOTE> <LOCAL> [OPTIONS]
                                            Download a file or directory (-r) with BLAKE2b-256 check
  subtty [-H ALIAS] forward -L <[BIND:]LPORT:RHOST:RPORT> [IP:PORT] [OPTIONS]
                                            Forward a local TCP port to a remote target
  subtty [-H ALIAS] socks [127.0.0.1:1080] [IP:PORT] [OPTIONS]
                                            Start a local RFC 1928 SOCKS5 proxy over Wire v1
  subtty [-H ALIAS] clip <get|set> [IP:PORT] [TEXT] [--json]
                                            Read or write the remote clipboard (set reads stdin if omitted)
  subtty [-H ALIAS] screen <OP> [IP:PORT] [OPTIONS]
                                            Remote GUI ops (shot|windows|focus|ui|click|move|drag|scroll|type|key)
  subtty [-H ALIAS] desktop [IP:PORT] [--mac-login] [OPTIONS]
                                            Open lightweight browser desktop viewer (127.0.0.1)
  subtty [-H ALIAS] info [IP:PORT] [--json] Query live remote agent version, identity & Wire v1 stats
  subtty [-H ALIAS] upgrade [IP:PORT] <BINARY> [--service-name subtty] [--timeout 60] [--json]
                                            Upload verified binary and trigger remote self-upgrade
  subtty skill <install|print> [--dir PATH] Install or print the built-in Agent SKILL.md

AGENT OPTIONS (parameterized, no config file required):
  --hub <IP:PORT>          Subnetra hub UDP endpoint (required unless in --config)
  --hub-id <1..65535>      Subnetra hub mesh ID (default: 1)
  --id <1..65535>          Local Subnetra node ID (required unless in --config)
  --ip <IPV4[/PREFIX]>     Local overlay IP/CIDR, e.g. 10.70.0.10/24 (required)
  --psk <64-HEX>           Per-link 256-bit PSK (omit to enter interactively in hidden mode;
                           or set SUBTTY_PSK env var)
  --prompt-psk             Force interactive hidden PSK prompt
  --token <SECRET>         Optional separate app-layer auth token (default: derived from PSK;
                           or set SUBTTY_TOKEN env var)
  --port <PORT>            Userspace TCP listen port on overlay IP (default: 2222)
  --mtu <576..1452>        Inner IPv4 MTU (default: 1380)
  --obfuscate <true|false> Subnetra header obfuscation (default: true)
  --keepalive <SECS>       NAT keepalive interval in seconds (default: 15)
  --shell <PATH>           Shell binary (Windows default: powershell.exe; Unix: /bin/sh)
  --audit-log <PATH>       Optional rotating JSONL audit log path (10 MiB rotation)
  --config <FILE>          Optional JSON config file (compatible with Subnetra config.json)
  --debug                  Print runtime status banner on startup and echo debug logs

SERVICE ACTIONS:
  subtty service install [--name subtty] [--config <FILE>] [AGENT OPTIONS...]
  subtty service uninstall [--name subtty]
  subtty service start [--name subtty]
  subtty service stop [--name subtty]
  subtty service status [--name subtty]

CLIENT OPTIONS (prefer -H <alias> or SUBTTY_PSK / SUBTTY_TOKEN / SUBTTY_TARGET env vars):
  -H, --host <ALIAS>       Resolve target & auth from hosts.json or <alias>.env (before or after subcmd)
  --psk <64-HEX>           Agent PSK (or set SUBTTY_PSK env var)
  --token <SECRET>         Agent auth token (or set SUBTTY_TOKEN env var)
  --timeout <SECS>         Read/write timeout in seconds (recommended for `exec`)
  --debug                  Echo client debug logs
"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_service(args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .map(|s| s.as_str())
        .ok_or_else(|| "missing service subcommand (install|uninstall|start|stop|status)".to_string())?;
    let rest = &args[1..];
    #[cfg(target_os = "linux")]
    let user = rest.iter().any(|arg| arg == "--user");
    #[cfg(target_os = "linux")]
    let filtered: Vec<_> = rest.iter().filter(|s| *s != "--user").cloned().collect();
    #[cfg(target_os = "linux")]
    let rest = filtered.as_slice();
    let execute = |action| {
        #[cfg(target_os = "linux")]
        if user { return subtty::linux_service::execute(action); }
        execute_service_action(action)
    };

    match sub {
        "install" => {
            let (mut agent_args, svc_name) = parse_agent_flags(rest)?;
            let save_path = agent_args.config_path.take().map(PathBuf::from);
            #[cfg(target_os = "linux")]
            if user {
                if let Some(path) = save_path.as_ref().filter(|p| p.is_file()) {
                    agent_args.config_path = Some(path.to_string_lossy().into_owned());
                }
            }
            let cfg = AgentConfig::resolve(agent_args, true)?;
            execute(ServiceAction::Install {
                name: svc_name,
                config_path: save_path,
                agent_cfg: Box::new(cfg),
            })
        }
        "uninstall" | "start" | "stop" | "status" => {
            let mut name = DEFAULT_SERVICE_NAME.to_string();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--name" | "--service-name" => {
                        i += 1;
                        name = rest
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "missing value for --name".to_string())?;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
                i += 1;
            }
            let action = match sub {
                "uninstall" => ServiceAction::Uninstall { name },
                "start" => ServiceAction::Start { name },
                "stop" => ServiceAction::Stop { name },
                "status" => ServiceAction::Status { name },
                _ => unreachable!(),
            };
            execute(action)
        }
        other => Err(format!(
            "unknown service subcommand '{other}' (expected install|uninstall|start|stop|status)"
        )),
    }
}

fn cmd_skill(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("install");
    match sub {
        "print" => {
            print!("{EMBEDDED_SKILL_MD}");
            Ok(())
        }
        "install" => {
            let mut dir_opt: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" | "-d" => {
                        i += 1;
                        let v = args
                            .get(i)
                            .ok_or_else(|| "missing value for --dir".to_string())?;
                        dir_opt = Some(PathBuf::from(v));
                    }
                    other => return Err(format!("unknown skill option '{other}'")),
                }
                i += 1;
            }
            let target_dir = match dir_opt {
                Some(d) => d,
                None => {
                    let home = env::var("HOME")
                        .or_else(|_| env::var("USERPROFILE"))
                        .map_err(|_| "cannot determine HOME/USERPROFILE; pass --dir".to_string())?;
                    PathBuf::from(home).join(".agents").join("skills").join("subtty")
                }
            };
            std::fs::create_dir_all(&target_dir)
                .map_err(|e| format!("failed to create {}: {e}", target_dir.display()))?;
            let skill_path = target_dir.join("SKILL.md");
            std::fs::write(&skill_path, EMBEDDED_SKILL_MD)
                .map_err(|e| format!("failed to write {}: {e}", skill_path.display()))?;
            println!("Installed subtty skill to {}", skill_path.display());
            Ok(())
        }
        other => Err(format!(
            "unknown skill subcommand '{other}' (expected install|print)"
        )),
    }
}

fn resolve_client_auth_key(
    psk_opt: Option<String>,
    token_opt: Option<String>,
) -> Result<[u8; 32], String> {
    let env_token = env::var("SUBTTY_TOKEN").ok().filter(|s| !s.is_empty());
    let env_psk = env::var("SUBTTY_PSK").ok().filter(|s| !s.is_empty());

    if let Some(tok) = token_opt.or(env_token) {
        Ok(derive_token_auth_key(&tok))
    } else if let Some(psk_s) = psk_opt.or(env_psk) {
        let psk = parse_psk_hex(&psk_s)?;
        Ok(derive_default_auth_key(&psk))
    } else {
        let secret = prompt_secret(
            Some("No --token/--psk provided. Press Enter to input secret (hidden)... "),
            "Enter PSK (64-hex) or token (hidden): ",
        )
        .map_err(|e| format!("failed to read secret: {e}"))?;
        if secret.len() == 64 && parse_psk_hex(&secret).is_ok() {
            Ok(derive_default_auth_key(&parse_psk_hex(&secret)?))
        } else if !secret.is_empty() {
            Ok(derive_token_auth_key(&secret))
        } else {
            Err("empty secret".to_string())
        }
    }
}

fn maybe_start_userspace_bridge(
    target: &str,
    entry: Option<&HostEntry>,
) -> Result<(String, Option<UserspaceHubBridge>), String> {
    let hub_str = entry
        .and_then(|e| e.hub.clone())
        .or_else(|| env::var("SUBTTY_HUB").ok().filter(|s| !s.trim().is_empty()));
    let Some(hub_str) = hub_str else {
        return Ok((target.to_string(), None));
    };

    let hub_addr: SocketAddr = hub_str
        .parse()
        .map_err(|_| format!("invalid hub address '{hub_str}' (expected IP:PORT)"))?;
    let remote_target: SocketAddr = target
        .parse()
        .map_err(|_| format!("invalid overlay target '{target}' for userspace hub bridge (expected IPV4:PORT)"))?;

    let hub_id = entry
        .and_then(|e| e.hub_id)
        .or_else(|| {
            env::var("SUBTTY_HUB_ID")
                .ok()
                .and_then(|s| s.trim().parse().ok())
        })
        .unwrap_or(DEFAULT_HUB_ID);

    let client_id = entry
        .and_then(|e| e.client_id)
        .or_else(|| {
            env::var("SUBTTY_CLIENT_ID")
                .ok()
                .and_then(|s| s.trim().parse().ok())
        })
        .ok_or_else(|| {
            "userspace hub mode requires client_id (in hosts.json or SUBTTY_CLIENT_ID)".to_string()
        })?;

    let client_ip_str = entry
        .and_then(|e| e.client_ip.clone())
        .or_else(|| {
            env::var("SUBTTY_CLIENT_IP")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .ok_or_else(|| {
            "userspace hub mode requires client_ip (in hosts.json or SUBTTY_CLIENT_IP)".to_string()
        })?;
    let (client_ip, client_prefix) = parse_ipv4_cidr(&client_ip_str)?;

    let client_psk_str = entry
        .and_then(|e| e.client_psk.clone())
        .or_else(|| {
            env::var("SUBTTY_CLIENT_PSK")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .ok_or_else(|| {
            "userspace hub mode requires client_psk (in hosts.json or SUBTTY_CLIENT_PSK)".to_string()
        })?;
    let client_psk = parse_psk_hex(&client_psk_str)?;

    let obfuscate = entry
        .and_then(|e| e.obfuscate)
        .or_else(|| {
            env::var("SUBTTY_OBFUSCATE").ok().and_then(|v| {
                match v.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => Some(true),
                    "false" | "0" | "no" => Some(false),
                    _ => None,
                }
            })
        })
        .unwrap_or(true);

    let bridge = UserspaceHubBridge::start(ClientBridgeConfig {
        hub_addr,
        hub_id,
        client_id,
        client_ip,
        client_prefix,
        client_psk,
        remote_target,
        mtu: DEFAULT_MTU,
        obfuscate,
        keepalive_secs: DEFAULT_KEEPALIVE_SECS,
        debug: env::var("SUBTTY_DEBUG").ok().is_some_and(|v| v == "1" || v == "true"),
    })?;
    let local = bridge.local_addr().to_string();
    Ok((local, Some(bridge)))
}

fn resolve_client_endpoint(
    host_alias: Option<String>,
    target_opt: Option<String>,
    psk_opt: Option<String>,
    token_opt: Option<String>,
) -> Result<(String, [u8; 32], Option<UserspaceHubBridge>), String> {
    if let Some(alias) = host_alias {
        let entry = resolve_host(&alias)?;
        let target = target_opt.unwrap_or_else(|| entry.target.clone());
        let auth_key = if let Some(tok) = token_opt {
            derive_token_auth_key(&tok)
        } else if let Some(psk_s) = psk_opt {
            derive_default_auth_key(&parse_psk_hex(&psk_s)?)
        } else if let Some(tok) = entry.token.clone().filter(|s| !s.is_empty()) {
            derive_token_auth_key(&tok)
        } else if let Some(psk_s) = entry.psk.clone().filter(|s| !s.trim().is_empty()) {
            derive_default_auth_key(&parse_psk_hex(&psk_s)?)
        } else {
            resolve_client_auth_key(None, None)?
        };
        let (effective_target, bridge) = maybe_start_userspace_bridge(&target, Some(&entry))?;
        Ok((effective_target, auth_key, bridge))
    } else {
        let target = resolve_target(target_opt)?;
        let auth_key = resolve_client_auth_key(psk_opt, token_opt)?;
        let (effective_target, bridge) = maybe_start_userspace_bridge(&target, None)?;
        Ok((effective_target, auth_key, bridge))
    }
}

fn parse_hwnd(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex HWND '{s}'"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| format!("invalid HWND '{s}'"))
    }
}

fn parse_crop(s: &str) -> Result<[i32; 4], String> {
    let parts: Vec<&str> = s.split(',').collect();
    if parts.len() != 4 {
        return Err(format!("invalid --crop '{s}' (expected x,y,w,h)"));
    }
    let x: i32 = parts[0]
        .trim()
        .parse()
        .map_err(|_| format!("invalid crop x '{}'", parts[0]))?;
    let y: i32 = parts[1]
        .trim()
        .parse()
        .map_err(|_| format!("invalid crop y '{}'", parts[1]))?;
    let w: i32 = parts[2]
        .trim()
        .parse()
        .map_err(|_| format!("invalid crop w '{}'", parts[2]))?;
    let h: i32 = parts[3]
        .trim()
        .parse()
        .map_err(|_| format!("invalid crop h '{}'", parts[3]))?;
    if w <= 0 || h <= 0 {
        return Err(format!("--crop width and height must be > 0 (got {w}x{h})"));
    }
    Ok([x, y, w, h])
}

fn cmd_hosts(args: &[String]) -> Result<i32, String> {
    let (sub, rest) = match args.first().map(|s| s.as_str()) {
        None => ("list", args),
        Some(s) if s.starts_with('-') => ("list", args),
        Some(s) => (s, &args[1..]),
    };

    match sub {
        "list" | "ls" => {
            let mut as_json = false;
            for flag in rest {
                match flag.as_str() {
                    "--json" => as_json = true,
                    "--help" | "-h" => {
                        eprintln!("usage: subtty hosts list [--json]");
                        return Ok(0);
                    }
                    other => return Err(format!("unknown hosts list option '{other}'")),
                }
            }
            let store = load_hosts()?;
            if as_json {
                let redacted = list_hosts_redacted(&store);
                println!("{}", serde_json::to_string(&redacted).unwrap());
            } else {
                print!("{}", format_host_list(&store));
            }
            Ok(0)
        }
        "add" => {
            let mut pos: Vec<String> = Vec::new();
            let mut psk_opt: Option<String> = None;
            let mut token_opt: Option<String> = None;
            let mut note_opt: Option<String> = None;
            let mut hub_opt: Option<String> = None;
            let mut hub_id_opt: Option<u16> = None;
            let mut client_id_opt: Option<u16> = None;
            let mut client_ip_opt: Option<String> = None;
            let mut client_psk_opt: Option<String> = None;
            let mut obfuscate_opt: Option<bool> = None;
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--psk" => {
                        i += 1;
                        psk_opt = Some(
                            rest.get(i)
                                .cloned()
                                .ok_or_else(|| "missing value for --psk".to_string())?,
                        );
                    }
                    "--token" => {
                        i += 1;
                        token_opt = Some(
                            rest.get(i)
                                .cloned()
                                .ok_or_else(|| "missing value for --token".to_string())?,
                        );
                    }
                    "--note" => {
                        i += 1;
                        note_opt = Some(
                            rest.get(i)
                                .cloned()
                                .ok_or_else(|| "missing value for --note".to_string())?,
                        );
                    }
                    "--hub" => {
                        i += 1;
                        hub_opt = Some(
                            rest.get(i)
                                .cloned()
                                .ok_or_else(|| "missing value for --hub".to_string())?,
                        );
                    }
                    "--hub-id" => {
                        i += 1;
                        let v = rest
                            .get(i)
                            .ok_or_else(|| "missing value for --hub-id".to_string())?;
                        hub_id_opt =
                            Some(v.parse().map_err(|_| format!("invalid --hub-id '{v}'"))?);
                    }
                    "--client-id" => {
                        i += 1;
                        let v = rest
                            .get(i)
                            .ok_or_else(|| "missing value for --client-id".to_string())?;
                        client_id_opt =
                            Some(v.parse().map_err(|_| format!("invalid --client-id '{v}'"))?);
                    }
                    "--client-ip" => {
                        i += 1;
                        client_ip_opt = Some(
                            rest.get(i)
                                .cloned()
                                .ok_or_else(|| "missing value for --client-ip".to_string())?,
                        );
                    }
                    "--client-psk" => {
                        i += 1;
                        client_psk_opt = Some(
                            rest.get(i)
                                .cloned()
                                .ok_or_else(|| "missing value for --client-psk".to_string())?,
                        );
                    }
                    "--obfuscate" => {
                        i += 1;
                        let v = rest
                            .get(i)
                            .ok_or_else(|| "missing value for --obfuscate".to_string())?;
                        obfuscate_opt = Some(match v.to_ascii_lowercase().as_str() {
                            "true" | "1" | "yes" => true,
                            "false" | "0" | "no" => false,
                            _ => return Err(format!("invalid --obfuscate '{v}' (expected true|false)")),
                        });
                    }
                    "--json" => as_json = true,
                    "--help" | "-h" => {
                        eprintln!("usage: subtty hosts add <NAME> <IP:PORT> [--psk <64-HEX>] [--token <SECRET>] [--note <TEXT>] [--hub <IP:PORT> --client-id <ID> --client-ip <IP> --client-psk <64-HEX>] [--json]");
                        return Ok(0);
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown hosts add option '{other}'"));
                    }
                    other => pos.push(other.to_string()),
                }
                i += 1;
            }
            if pos.len() != 2 {
                return Err(
                    "usage: subtty hosts add <NAME> <IP:PORT> [--psk <64-HEX>] [--token <SECRET>] [--note <TEXT>] [--hub <IP:PORT> --client-id <ID> --client-ip <IP> --client-psk <64-HEX>] [--json]"
                        .to_string(),
                );
            }
            let name = &pos[0];
            let target = &pos[1];

            // Allow secure env-injected SUBTTY_PSK / SUBTTY_TOKEN / SUBTTY_CLIENT_PSK when CLI flags are omitted.
            if psk_opt.is_none() && token_opt.is_none() {
                psk_opt = env::var("SUBTTY_PSK")
                    .ok()
                    .filter(|s| !s.trim().is_empty());
                token_opt = env::var("SUBTTY_TOKEN").ok().filter(|s| !s.is_empty());
            }
            if hub_opt.is_some() && client_psk_opt.is_none() {
                client_psk_opt = env::var("SUBTTY_CLIENT_PSK")
                    .ok()
                    .filter(|s| !s.trim().is_empty());
            }
            if let Some(ref psk_s) = psk_opt {
                parse_psk_hex(psk_s)?;
            }
            if let Some(ref cpsk_s) = client_psk_opt {
                parse_psk_hex(cpsk_s)?;
            }

            let entry = HostEntry {
                target: target.clone(),
                psk: psk_opt,
                token: token_opt,
                note: note_opt,
                hub: hub_opt,
                hub_id: hub_id_opt,
                client_id: client_id_opt,
                client_ip: client_ip_opt,
                client_psk: client_psk_opt,
                obfuscate: obfuscate_opt,
            };
            let auth_summary = redact_auth_summary(&entry);
            add_host(name, entry)?;
            if as_json {
                let out = serde_json::json!({
                    "ok": true,
                    "name": name,
                    "target": target,
                    "auth": auth_summary,
                });
                println!("{}", serde_json::to_string(&out).unwrap());
            } else {
                println!("saved host '{name}' -> {target} ({auth_summary})");
            }
            Ok(0)
        }
        "remove" | "rm" | "del" => {
            let mut name_opt: Option<String> = None;
            let mut as_json = false;
            for arg in rest {
                match arg.as_str() {
                    "--json" => as_json = true,
                    "--help" | "-h" => {
                        eprintln!("usage: subtty hosts remove <NAME> [--json]");
                        return Ok(0);
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown hosts remove option '{other}'"));
                    }
                    other if name_opt.is_none() => name_opt = Some(other.to_string()),
                    other => return Err(format!("unexpected argument '{other}'")),
                }
            }
            let name = name_opt
                .ok_or_else(|| "usage: subtty hosts remove <NAME> [--json]".to_string())?;
            let removed = remove_host(&name)?;
            if as_json {
                let out = serde_json::json!({
                    "ok": true,
                    "name": name,
                    "removed": removed,
                });
                println!("{}", serde_json::to_string(&out).unwrap());
            } else if removed {
                println!("removed host '{name}'");
            } else {
                println!("host '{name}' not found");
            }
            Ok(0)
        }
        other => Err(format!(
            "unknown hosts subcommand '{other}' (expected list|add|remove)"
        )),
    }
}

fn cmd_file_transfer(
    args: &[String],
    is_put: bool,
    global_host: Option<String>,
) -> Result<i32, String> {
    let mut positionals: Vec<String> = Vec::new();
    let mut host_alias = global_host;
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut recursive = false;
    let mut debug = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-H" | "--host" => {
                i += 1;
                host_alias = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --host".to_string())?,
                );
            }
            s if s.starts_with("--host=") => {
                host_alias = Some(s["--host=".len()..].to_string());
            }
            "-r" | "--recursive" => recursive = true,
            "--psk" => {
                i += 1;
                psk_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --psk".to_string())?,
                );
            }
            "--token" => {
                i += 1;
                token_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --token".to_string())?,
                );
            }
            "--timeout" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --timeout".to_string())?;
                timeout_secs = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --timeout '{v}'"))?,
                );
            }
            "--debug" | "-d" => debug = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}'"));
            }
            other => positionals.push(other.to_string()),
        }
        i += 1;
    }

    let (target_opt, src, dst) = match positionals.len() {
        3 => (
            Some(positionals[0].clone()),
            positionals[1].clone(),
            positionals[2].clone(),
        ),
        2 => (None, positionals[0].clone(), positionals[1].clone()),
        _ => {
            let verb = if is_put { "put" } else { "get" };
            return Err(format!(
                "usage: subtty {verb} [-r] [-H ALIAS] [IP:PORT] <SRC> <DST> [--timeout SECS]"
            ));
        }
    };

    let (target, auth_key, _bridge) = resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
    match (is_put, recursive) {
        (true, false) => run_file_put(&target, auth_key, &src, &dst, timeout_secs, debug)?,
        (false, false) => run_file_get(&target, auth_key, &src, &dst, timeout_secs, debug)?,
        (true, true) => run_dir_put(&target, auth_key, &src, &dst, timeout_secs, debug)?,
        (false, true) => run_dir_get(&target, auth_key, &src, &dst, timeout_secs, debug)?,
    }
    Ok(0)
}

fn cmd_client(
    args: &[String],
    mode: SessionMode,
    global_host: Option<String>,
) -> Result<i32, String> {
    let mut host_alias = global_host;
    let mut target_opt: Option<String> = None;
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut as_json = false;
    let mut debug = false;
    let mut cmd_parts: Vec<String> = Vec::new();
    let mut in_cmd = false;

    let mut i = 0;
    while i < args.len() {
        if in_cmd {
            cmd_parts.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => {
                in_cmd = true;
            }
            "-H" | "--host" => {
                i += 1;
                host_alias = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --host".to_string())?,
                );
            }
            s if s.starts_with("--host=") => {
                host_alias = Some(s["--host=".len()..].to_string());
            }
            "--json" if mode == SessionMode::Exec => {
                as_json = true;
            }
            "--psk" => {
                i += 1;
                psk_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --psk".to_string())?,
                );
            }
            "--token" => {
                i += 1;
                token_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --token".to_string())?,
                );
            }
            "--timeout" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --timeout".to_string())?;
                timeout_secs = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --timeout '{v}'"))?,
                );
            }
            "--debug" | "-d" => debug = true,
            other if target_opt.is_none() && host_alias.is_none() && !other.starts_with('-') => {
                target_opt = Some(other.to_string());
            }
            other if mode == SessionMode::Exec => {
                cmd_parts.push(other.to_string());
            }
            other => return Err(format!("unknown client option '{other}'")),
        }
        i += 1;
    }

    let command = cmd_parts.join(" ");
    if mode == SessionMode::Exec && command.is_empty() {
        return Err("subtty exec requires a command after --".to_string());
    }

    let (target, auth_key, _bridge) = resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
    if mode == SessionMode::Exec && as_json {
        run_exec_json(&target, auth_key, command, timeout_secs, debug)
    } else {
        run_client(&target, auth_key, mode, command, timeout_secs, debug)
    }
}

fn looks_like_target(s: &str) -> bool {
    if s.starts_with('-') || s.contains("://") || s.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        !host.is_empty() && port_str.parse::<u16>().is_ok()
    } else {
        false
    }
}

fn resolve_target(target_opt: Option<String>) -> Result<String, String> {
    target_opt
        .or_else(|| env::var("SUBTTY_TARGET").ok().filter(|s| !s.is_empty()))
        .ok_or_else(|| "missing target <IP:PORT> (pass IP:PORT, -H <alias>, or set SUBTTY_TARGET)".to_string())
}

fn cmd_screen(args: &[String], global_host: Option<String>) -> Result<i32, String> {
    let op = args
        .first()
        .map(|s| s.as_str())
        .ok_or_else(|| {
            "missing screen op (shot|windows|focus|ui|click|move|drag|scroll|type|key)".to_string()
        })?;
    let rest = &args[1..];

    #[cfg(target_os = "macos")]
    if op == "recovery" {
        if global_host.is_some() || !(rest.is_empty() || rest == ["--json"]) {
            return Err("local only: subtty screen recovery [--json]".into());
        }
        println!("{}", subtty::screen::mac_service::recovery());
        return Ok(0);
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if op == "permissions" {
        if global_host.is_some() || !(rest.is_empty() || rest == ["--json"]) {
            return Err("local only: subtty screen permissions [--json]".into());
        }
        println!("{}", subtty::screen::permissions());
        return Ok(0);
    }

    let mut pos: Vec<String> = Vec::new();
    let mut host_alias = global_host;
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut out_path: Option<String> = None;
    let mut scale: f32 = 1.0;
    let mut quality: u8 = 88;
    let mut window_opt: Option<u64> = None;
    let mut crop_opt: Option<[i32; 4]> = None;
    let mut ui_depth: u32 = 5;
    let mut ui_max_nodes: usize = 100;
    let mut button = "left".to_string();
    let mut double = false;
    let mut space_w: Option<u16> = None;
    let mut space_h: Option<u16> = None;
    let mut scroll_x: Option<i32> = None;
    let mut scroll_y: Option<i32> = None;
    let mut as_json = false;
    let mut debug = false;

    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i].as_str();
        let next_v = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            rest.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag {
            "-H" | "--host" => host_alias = Some(next_v(&mut i, flag)?),
            s if s.starts_with("--host=") => {
                host_alias = Some(s["--host=".len()..].to_string());
            }
            "--psk" => psk_opt = Some(next_v(&mut i, flag)?),
            "--token" => token_opt = Some(next_v(&mut i, flag)?),
            "--timeout" => {
                let v = next_v(&mut i, flag)?;
                timeout_secs = Some(v.parse().map_err(|_| format!("invalid --timeout '{v}'"))?);
            }
            "--out" | "-o" => out_path = Some(next_v(&mut i, flag)?),
            "--scale" => {
                let v = next_v(&mut i, flag)?;
                scale = v.parse().map_err(|_| format!("invalid --scale '{v}'"))?;
            }
            "--quality" | "-q" => {
                let v = next_v(&mut i, flag)?;
                quality = v.parse().map_err(|_| format!("invalid --quality '{v}'"))?;
            }
            "--window" | "-w" => {
                let v = next_v(&mut i, flag)?;
                window_opt = Some(parse_hwnd(&v)?);
            }
            "--crop" => {
                let v = next_v(&mut i, flag)?;
                crop_opt = Some(parse_crop(&v)?);
            }
            "--depth" => {
                let v = next_v(&mut i, flag)?;
                ui_depth = v.parse().map_err(|_| format!("invalid --depth '{v}'"))?;
            }
            "--max-nodes" => {
                let v = next_v(&mut i, flag)?;
                ui_max_nodes = v
                    .parse()
                    .map_err(|_| format!("invalid --max-nodes '{v}'"))?;
            }
            "--button" | "-b" => button = next_v(&mut i, flag)?,
            "--double" => double = true,
            "--space" => {
                let v = next_v(&mut i, flag)?;
                let (w_s, h_s) = v
                    .split_once('x')
                    .ok_or_else(|| "invalid --space (expected WxH, e.g. 1440x810)".to_string())?;
                space_w = Some(w_s.parse().map_err(|_| format!("invalid width '{w_s}'"))?);
                space_h = Some(h_s.parse().map_err(|_| format!("invalid height '{h_s}'"))?);
            }
            "--x" => {
                let v = next_v(&mut i, flag)?;
                scroll_x = Some(v.parse().map_err(|_| format!("invalid --x '{v}'"))?);
            }
            "--y" => {
                let v = next_v(&mut i, flag)?;
                scroll_y = Some(v.parse().map_err(|_| format!("invalid --y '{v}'"))?);
            }
            "--json" => as_json = true,
            "--debug" | "-d" => debug = true,
            other if other.starts_with('-') && other.parse::<i32>().is_err() => {
                return Err(format!("unknown screen option '{other}'"));
            }
            other => pos.push(other.to_string()),
        }
        i += 1;
    }

    let (target_opt, args_pos) = if host_alias.is_some() {
        (None, &pos[..])
    } else if op == "type" {
        if pos.len() >= 2 && looks_like_target(&pos[0]) {
            (Some(pos[0].clone()), &pos[1..])
        } else {
            (None, &pos[..])
        }
    } else if let Some(first) = pos.first() {
        if looks_like_target(first) {
            (Some(first.clone()), &pos[1..])
        } else {
            (None, &pos[..])
        }
    } else {
        (None, &pos[..])
    };

    let req = match op {
        "shot" => ScreenRequest::Shot {
            scale,
            quality,
            if_changed_hash: None,
            window: window_opt,
            crop: crop_opt,
        },
        "windows" => ScreenRequest::Windows,
        "focus" => {
            if args_pos.len() != 1 {
                return Err("usage: subtty screen focus [-H ALIAS] [IP:PORT] <HWND> [--json]".into());
            }
            let hwnd = parse_hwnd(&args_pos[0])?;
            ScreenRequest::Focus { hwnd }
        }
        "ui" => ScreenRequest::UiTree {
            hwnd: window_opt,
            max_depth: ui_depth,
            max_nodes: ui_max_nodes,
        },
        "click" => {
            if args_pos.len() != 2 {
                return Err("usage: subtty screen click [-H ALIAS] [IP:PORT] <X> <Y> [--button left|right|middle] [--double] [--space WxH] [--json]".into());
            }
            let x = args_pos[0].parse().map_err(|_| "invalid X")?;
            let y = args_pos[1].parse().map_err(|_| "invalid Y")?;
            ScreenRequest::Click {
                x,
                y,
                button,
                double,
                space_w,
                space_h,
            }
        }
        "move" => {
            if args_pos.len() != 2 {
                return Err("usage: subtty screen move [-H ALIAS] [IP:PORT] <X> <Y> [--space WxH] [--json]".into());
            }
            let x = args_pos[0].parse().map_err(|_| "invalid X")?;
            let y = args_pos[1].parse().map_err(|_| "invalid Y")?;
            ScreenRequest::Move {
                x,
                y,
                space_w,
                space_h,
            }
        }
        "drag" => {
            if args_pos.len() != 4 {
                return Err("usage: subtty screen drag [-H ALIAS] [IP:PORT] <X1> <Y1> <X2> <Y2> [--space WxH] [--json]".into());
            }
            let x1 = args_pos[0].parse().map_err(|_| "invalid X1")?;
            let y1 = args_pos[1].parse().map_err(|_| "invalid Y1")?;
            let x2 = args_pos[2].parse().map_err(|_| "invalid X2")?;
            let y2 = args_pos[3].parse().map_err(|_| "invalid Y2")?;
            ScreenRequest::Drag {
                x1,
                y1,
                x2,
                y2,
                button,
                space_w,
                space_h,
            }
        }
        "scroll" => {
            if args_pos.len() != 1 {
                return Err("usage: subtty screen scroll [-H ALIAS] [IP:PORT] <DELTA> [--x X --y Y] [--space WxH] [--json]".into());
            }
            let delta = args_pos[0].parse().map_err(|_| "invalid DELTA")?;
            ScreenRequest::Scroll {
                delta,
                x: scroll_x,
                y: scroll_y,
                space_w,
                space_h,
            }
        }
        "type" => {
            let text = args_pos.join(" ");
            if text.is_empty() {
                return Err("usage: subtty screen type [-H ALIAS] [IP:PORT] <TEXT> [--json]".into());
            }
            ScreenRequest::Type { text }
        }
        "key" => {
            let combo = args_pos.join("+");
            if combo.is_empty() {
                return Err("usage: subtty screen key [-H ALIAS] [IP:PORT] <COMBO> [--json] (e.g. ctrl+shift+esc, enter, alt+f4)".into());
            }
            ScreenRequest::Key { combo }
        }
        other => {
            return Err(format!(
                "unknown screen op '{other}' (expected shot|windows|focus|ui|click|move|drag|scroll|type|key)"
            ))
        }
    };

    let (target, auth_key, _bridge) = resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
    run_screen_single(
        &target,
        auth_key,
        &req,
        out_path.as_deref(),
        as_json,
        timeout_secs,
        debug,
    )?;
    Ok(0)
}

fn cmd_clip(args: &[String], global_host: Option<String>) -> Result<i32, String> {
    let op = args
        .first()
        .map(|s| s.as_str())
        .ok_or_else(|| "missing clip subcommand (get|set)".to_string())?;
    let rest = &args[1..];

    let mut host_alias = global_host;
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut as_json = false;
    let mut debug = false;
    let mut pos: Vec<String> = Vec::new();
    let mut after_sep = false;

    let mut i = 0;
    while i < rest.len() {
        if after_sep {
            pos.push(rest[i].clone());
            i += 1;
            continue;
        }
        match rest[i].as_str() {
            "--" => after_sep = true,
            "-H" | "--host" => {
                i += 1;
                host_alias = Some(
                    rest.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --host".to_string())?,
                );
            }
            s if s.starts_with("--host=") => {
                host_alias = Some(s["--host=".len()..].to_string());
            }
            "--psk" => {
                i += 1;
                psk_opt = Some(
                    rest.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --psk".to_string())?,
                );
            }
            "--token" => {
                i += 1;
                token_opt = Some(
                    rest.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --token".to_string())?,
                );
            }
            "--timeout" => {
                i += 1;
                let v = rest
                    .get(i)
                    .ok_or_else(|| "missing value for --timeout".to_string())?;
                timeout_secs = Some(v.parse().map_err(|_| format!("invalid --timeout '{v}'"))?);
            }
            "--json" => as_json = true,
            "--debug" | "-d" => debug = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown clip option '{other}'"));
            }
            other => pos.push(other.to_string()),
        }
        i += 1;
    }

    match op {
        "get" => {
            if pos.len() > 1 {
                return Err("usage: subtty clip get [-H ALIAS] [IP:PORT] [--json]".to_string());
            }
            let target_opt = if host_alias.is_none() {
                pos.first().cloned()
            } else {
                None
            };
            let (target, auth_key, _bridge) =
                resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
            run_screen_single(
                &target,
                auth_key,
                &ScreenRequest::ClipGet,
                None,
                as_json,
                timeout_secs,
                debug,
            )?;
            Ok(0)
        }
        "set" => {
            let has_env_target = env::var("SUBTTY_TARGET")
                .ok()
                .is_some_and(|s| !s.is_empty());
            let (target_opt, text_slice) = if host_alias.is_some() {
                (None, &pos[..])
            } else if !pos.is_empty()
                && looks_like_target(&pos[0])
                && (pos.len() >= 2 || !has_env_target)
            {
                (Some(pos[0].clone()), &pos[1..])
            } else {
                (None, &pos[..])
            };

            let text = if !text_slice.is_empty() {
                text_slice.join(" ")
            } else {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read clipboard text from stdin: {e}"))?;
                buf
            };

            let (target, auth_key, _bridge) =
                resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
            run_screen_single(
                &target,
                auth_key,
                &ScreenRequest::ClipSet { text },
                None,
                as_json,
                timeout_secs,
                debug,
            )?;
            Ok(0)
        }
        other => Err(format!("unknown clip subcommand '{other}' (expected get|set)")),
    }
}

fn cmd_forward(args: &[String], global_host: Option<String>) -> Result<i32, String> {
    let mut host_alias = global_host;
    let mut spec_opt: Option<String> = None;
    let mut target_opt: Option<String> = None;
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut debug = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-H" | "--host" => {
                i += 1;
                host_alias = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --host".to_string())?,
                );
            }
            s if s.starts_with("--host=") => {
                host_alias = Some(s["--host=".len()..].to_string());
            }
            "-L" | "--local" => {
                i += 1;
                spec_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for -L".to_string())?,
                );
            }
            "--psk" => {
                i += 1;
                psk_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --psk".to_string())?,
                );
            }
            "--token" => {
                i += 1;
                token_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --token".to_string())?,
                );
            }
            "--timeout" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --timeout".to_string())?;
                timeout_secs = Some(v.parse().map_err(|_| format!("invalid --timeout '{v}'"))?);
            }
            "--debug" | "-d" => debug = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown forward option '{other}'"));
            }
            other if spec_opt.is_none() && other.matches(':').count() >= 2 => {
                spec_opt = Some(other.to_string());
            }
            other if target_opt.is_none() => {
                target_opt = Some(other.to_string());
            }
            other => return Err(format!("unexpected forward argument '{other}'")),
        }
        i += 1;
    }

    let spec = spec_opt.ok_or_else(|| {
        "usage: subtty forward [-H ALIAS] -L <[bind:]local_port:remote_host:remote_port> [IP:PORT]"
            .to_string()
    })?;
    let (listen_addr, remote_target) = parse_forward_spec(&spec)?;
    let (target, auth_key, _bridge) = resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
    run_forward(
        &target,
        auth_key,
        &listen_addr,
        &remote_target,
        timeout_secs,
        debug,
    )?;
    Ok(0)
}

fn cmd_socks(args: &[String], global_host: Option<String>) -> Result<i32, String> {
    let mut host_alias = global_host;
    let mut listen_opt: Option<String> = None;
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut debug = false;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-H" | "--host" => {
                i += 1;
                host_alias = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --host".to_string())?,
                );
            }
            s if s.starts_with("--host=") => {
                host_alias = Some(s["--host=".len()..].to_string());
            }
            "-l" | "--listen" => {
                i += 1;
                listen_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --listen".to_string())?,
                );
            }
            "--psk" => {
                i += 1;
                psk_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --psk".to_string())?,
                );
            }
            "--token" => {
                i += 1;
                token_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --token".to_string())?,
                );
            }
            "--timeout" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --timeout".to_string())?;
                timeout_secs = Some(v.parse().map_err(|_| format!("invalid --timeout '{v}'"))?);
            }
            "--debug" | "-d" => debug = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown socks option '{other}'"));
            }
            other => pos.push(other.to_string()),
        }
        i += 1;
    }

    let (listen_addr, target_opt) = if let Some(explicit_listen) = listen_opt {
        if pos.len() > 1 {
            return Err("usage: subtty socks [-H ALIAS] [--listen ADDR] [IP:PORT]".to_string());
        }
        (explicit_listen, pos.first().cloned())
    } else {
        match pos.len() {
            0 => ("127.0.0.1:1080".to_string(), None),
            1 => {
                let p = &pos[0];
                let has_env_target = env::var("SUBTTY_TARGET")
                    .ok()
                    .is_some_and(|s| !s.is_empty());
                let is_local_bind = host_alias.is_some()
                    || has_env_target
                    || p.starts_with("127.")
                    || p.starts_with("0.0.0.0:")
                    || p.starts_with("localhost:")
                    || p.starts_with("[::1]:")
                    || p.starts_with(':');
                if is_local_bind {
                    let bind = if p.starts_with(':') {
                        format!("127.0.0.1{p}")
                    } else {
                        p.clone()
                    };
                    (bind, None)
                } else {
                    ("127.0.0.1:1080".to_string(), Some(p.clone()))
                }
            }
            2 => {
                let bind = if pos[0].starts_with(':') {
                    format!("127.0.0.1{}", pos[0])
                } else {
                    pos[0].clone()
                };
                (bind, Some(pos[1].clone()))
            }
            _ => {
                return Err("usage: subtty socks [-H ALIAS] [127.0.0.1:1080] [IP:PORT]".to_string());
            }
        }
    };

    let (target, auth_key, _bridge) = resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
    run_socks5(&target, auth_key, &listen_addr, timeout_secs, debug)?;
    Ok(0)
}

fn cmd_info(args: &[String], global_host: Option<String>) -> Result<i32, String> {
    let mut host_alias = global_host;
    let mut target_opt: Option<String> = None;
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut as_json = false;
    let mut debug = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-H" | "--host" => {
                i += 1;
                host_alias = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --host".to_string())?,
                );
            }
            s if s.starts_with("--host=") => {
                host_alias = Some(s["--host=".len()..].to_string());
            }
            "--psk" => {
                i += 1;
                psk_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --psk".to_string())?,
                );
            }
            "--token" => {
                i += 1;
                token_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --token".to_string())?,
                );
            }
            "--timeout" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --timeout".to_string())?;
                timeout_secs = Some(v.parse().map_err(|_| format!("invalid --timeout '{v}'"))?);
            }
            "--json" => as_json = true,
            "--debug" | "-d" => debug = true,
            other if target_opt.is_none() && !other.starts_with('-') => {
                target_opt = Some(other.to_string());
            }
            other => return Err(format!("unknown info option '{other}'")),
        }
        i += 1;
    }

    let (target, auth_key, _bridge) = resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
    run_node_info(&target, auth_key, as_json, timeout_secs, debug)?;
    Ok(0)
}

fn cmd_upgrade(args: &[String], global_host: Option<String>) -> Result<i32, String> {
    let mut host_alias = global_host;
    let mut service_name = DEFAULT_SERVICE_NAME.to_string();
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = Some(60);
    let mut as_json = false;
    let mut debug = false;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-H" | "--host" => {
                i += 1;
                host_alias = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --host".to_string())?,
                );
            }
            s if s.starts_with("--host=") => {
                host_alias = Some(s["--host=".len()..].to_string());
            }
            "--service-name" | "--name" => {
                i += 1;
                service_name = args
                    .get(i)
                    .cloned()
                    .ok_or_else(|| "missing value for --service-name".to_string())?;
            }
            "--psk" => {
                i += 1;
                psk_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --psk".to_string())?,
                );
            }
            "--token" => {
                i += 1;
                token_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --token".to_string())?,
                );
            }
            "--timeout" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --timeout".to_string())?;
                timeout_secs = Some(v.parse().map_err(|_| format!("invalid --timeout '{v}'"))?);
            }
            "--json" => as_json = true,
            "--debug" | "-d" => debug = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown upgrade option '{other}'"));
            }
            other => pos.push(other.to_string()),
        }
        i += 1;
    }

    let (target_opt, local_binary) = match pos.len() {
        2 => (Some(pos[0].clone()), pos[1].clone()),
        1 => (None, pos[0].clone()),
        _ => {
            return Err(
                "usage: subtty upgrade [-H ALIAS] [IP:PORT] <LOCAL_BINARY_PATH> [--service-name subtty] [--timeout 60] [--json]"
                    .to_string(),
            );
        }
    };

    let (target, auth_key, _bridge) = resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
    run_upgrade(
        &target,
        auth_key,
        &local_binary,
        &service_name,
        as_json,
        timeout_secs,
        debug,
    )?;
    Ok(0)
}

fn cmd_desktop(args: &[String], global_host: Option<String>) -> Result<i32, String> {
    let mut host_alias = global_host;
    let mut target_opt: Option<String> = None;
    let mut listen_addr = "127.0.0.1:0".to_string();
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut open_browser = true;
    let mut mac_login = false;
    let mut debug = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-H" | "--host" => {
                i += 1;
                host_alias = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --host".to_string())?,
                );
            }
            s if s.starts_with("--host=") => {
                host_alias = Some(s["--host=".len()..].to_string());
            }
            "--listen" | "-l" => {
                i += 1;
                listen_addr = args
                    .get(i)
                    .cloned()
                    .ok_or_else(|| "missing value for --listen".to_string())?;
            }
            "--psk" => {
                i += 1;
                psk_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --psk".to_string())?,
                );
            }
            "--token" => {
                i += 1;
                token_opt = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --token".to_string())?,
                );
            }
            "--timeout" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --timeout".to_string())?;
                timeout_secs = Some(v.parse().map_err(|_| format!("invalid --timeout '{v}'"))?);
            }
            "--no-open" => open_browser = false,
            "--mac-login" => mac_login = true,
            "--debug" | "-d" => debug = true,
            other if target_opt.is_none() && !other.starts_with('-') => {
                target_opt = Some(other.to_string());
            }
            other => return Err(format!("unknown desktop option '{other}'")),
        }
        i += 1;
    }

    let (target, auth_key, _bridge) = resolve_client_endpoint(host_alias, target_opt, psk_opt, token_opt)?;
    if mac_login {
        subtty::desktop::run_with_mac_login(&target, auth_key, &listen_addr, timeout_secs, open_browser, debug)?;
    } else {
        run_desktop_viewer(&target, auth_key, &listen_addr, timeout_secs, open_browser, debug)?;
    }
    Ok(0)
}

fn cmd_screen_helper() -> Result<(), String> {
    use subtty::protocol::{read_frame, write_frame, Frame};
    use subtty::screen::{handle_request, ScreenRequest, ScreenResponse, ShotResult};

    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    loop {
        match read_frame(&mut stdin) {
            Ok(Frame::ScreenReq(json)) => {
                let req: ScreenRequest = match serde_json::from_str(&json) {
                    Ok(r) => r,
                    Err(e) => {
                        let err = serde_json::to_string(&ScreenResponse::err(format!(
                            "invalid screen request: {e}"
                        )))
                        .unwrap();
                        if write_frame(&mut stdout, &Frame::ScreenResp(err)).is_err() {
                            break;
                        }
                        continue;
                    }
                };
                if let ScreenRequest::Stream(opts) = req {
                    drop(stdin);
                    return subtty::screen::streaming::run_helper(opts, |frame| write_frame(&mut stdout, &frame))
                        .map_err(|e| e.to_string());
                }
                let reply = match handle_request(req) {
                    Ok(Ok(ShotResult::Unchanged { hash })) => Frame::ScreenResp(
                        serde_json::to_string(&ScreenResponse::unchanged(hash)).unwrap(),
                    ),
                    Ok(Ok(ShotResult::Frame {
                        width,
                        height,
                        real_width,
                        real_height,
                        meta,
                        jpeg,
                    })) => Frame::ScreenFrame {
                        width,
                        height,
                        real_width,
                        real_height,
                        meta_json: serde_json::to_string(&meta).unwrap_or_default(),
                        jpeg,
                    },
                    Ok(Err(resp)) => Frame::ScreenResp(serde_json::to_string(&resp).unwrap()),
                    Err(e) => Frame::ScreenResp(serde_json::to_string(&ScreenResponse::err(e)).unwrap()),
                };
                if write_frame(&mut stdout, &reply).is_err() {
                    break;
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() || raw_args[0] == "--help" || raw_args[0] == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if raw_args[0] == "--version" || raw_args[0] == "-V" {
        println!("subtty {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    // Peel optional leading global `-H <alias>` / `--host <alias>` before the subcommand.
    let mut global_host: Option<String> = None;
    let mut start_idx = 0;
    while start_idx < raw_args.len() {
        match raw_args[start_idx].as_str() {
            "-H" | "--host" => {
                let Some(alias) = raw_args.get(start_idx + 1) else {
                    eprintln!("error: missing value for {}", raw_args[start_idx]);
                    return ExitCode::FAILURE;
                };
                global_host = Some(alias.clone());
                start_idx += 2;
            }
            s if s.starts_with("--host=") => {
                global_host = Some(s["--host=".len()..].to_string());
                start_idx += 1;
            }
            _ => break,
        }
    }

    let args = &raw_args[start_idx..];
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let res: Result<i32, String> = match args[0].as_str() {
        #[cfg(target_os = "macos")]
        "mac-helper" if args.len() == 2 => subtty::screen::mac_service::serve(std::path::Path::new(&args[1]))
            .map(|_| 0).map_err(|e| e.to_string()),
        #[cfg(target_os = "macos")]
        "mac-broker" if args.len() == 3 => subtty::screen::mac_service::configure(std::path::Path::new(&args[1]))
            .and_then(|_| cmd_agent(&["--service-run".into(),"--config".into(),args[2].clone()])).map(|_|0),
        "agent" => cmd_agent(&args[1..]).map(|()| 0),
        "hub" => hub_cli::cmd_hub(&args[1..]).map(|()| 0),
        "join" => subtty::join::run_join_cli(&args[1..]).map(|()| 0),
        "service" => cmd_service(&args[1..]).map(|()| 0),
        "hosts" => cmd_hosts(&args[1..]),
        "connect" => cmd_client(&args[1..], SessionMode::Interactive, global_host),
        "exec" => cmd_client(&args[1..], SessionMode::Exec, global_host),
        "put" => cmd_file_transfer(&args[1..], true, global_host),
        "get" => cmd_file_transfer(&args[1..], false, global_host),
        "forward" => cmd_forward(&args[1..], global_host),
        "socks" | "socks5" => cmd_socks(&args[1..], global_host),
        "clip" => cmd_clip(&args[1..], global_host),
        "screen" => cmd_screen(&args[1..], global_host),
        "screen-helper" => cmd_screen_helper().map(|()| 0),
        "desktop" => cmd_desktop(&args[1..], global_host),
        "info" => cmd_info(&args[1..], global_host),
        "upgrade" => cmd_upgrade(&args[1..], global_host),
        "skill" => cmd_skill(&args[1..]).map(|()| 0),
        s if s.starts_with('-') && global_host.is_none() => cmd_agent(args).map(|()| 0),
        other => Err(format!("unknown command '{other}' (run `subtty --help`)")),
    };

    match res {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
