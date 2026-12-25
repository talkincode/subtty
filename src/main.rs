use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;
use subtty::client::{run_client, run_file_get, run_file_put};
use subtty::config::{AgentArgs, AgentConfig};
use subtty::netstack::{run_tunnel_reactor, NetStats, ReactorConfig};
use subtty::prompt::prompt_secret;
use subtty::protocol::SessionMode;
use subtty::service::{
    execute_service_action, run_under_service_manager, ServiceAction, DEFAULT_SERVICE_NAME,
};
use subtty::session::handle_channel_session;
use subtty::wire::{
    current_boot_epoch, derive_default_auth_key, derive_token_auth_key, parse_psk_hex, WireLink,
};

const EMBEDDED_SKILL_MD: &str = include_str!("../skills/subtty/SKILL.md");

fn print_usage() {
    eprintln!(
        r#"subtty {} — Ultra-lightweight Windows remote CLI & ConPTY agent over Subnetra Wire v1

USAGE:
  subtty [agent] [AGENT OPTIONS]            Start the remote CLI agent (no config file required)
  subtty service <ACTION> [OPTIONS]         Install/manage Windows Service
  subtty connect [IP:PORT] [CLIENT OPTIONS] Open an interactive remote terminal
  subtty exec [IP:PORT] [CLIENT OPTIONS] -- <CMD...>
                                            Execute a single remote command
  subtty put [IP:PORT] <LOCAL> <REMOTE> [CLIENT OPTIONS]
                                            Upload a file with BLAKE2b-256 verification
  subtty get [IP:PORT] <REMOTE> <LOCAL> [CLIENT OPTIONS]
                                            Download a file with BLAKE2b-256 verification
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
  --config <FILE>          Optional JSON config file (compatible with Subnetra config.json)
  --debug                  Print runtime status banner on startup and echo debug logs

SERVICE ACTIONS:
  subtty service install [--name subtty] [--config <FILE>] [AGENT OPTIONS...]
  subtty service uninstall [--name subtty]
  subtty service start [--name subtty]
  subtty service stop [--name subtty]
  subtty service status [--name subtty]

CLIENT OPTIONS (prefer SUBTTY_PSK / SUBTTY_TOKEN / SUBTTY_TARGET env vars for agents):
  --psk <64-HEX>           Agent PSK (or set SUBTTY_PSK env var)
  --token <SECRET>         Agent auth token (or set SUBTTY_TOKEN env var)
  --timeout <SECS>         Read/write timeout in seconds (recommended for `exec`)
  --debug                  Echo client debug logs
"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_bool(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean '{s}' (expected true/false)")),
    }
}

fn parse_agent_flags(args: &[String]) -> Result<(AgentArgs, String), String> {
    let mut out = AgentArgs::default();
    let mut svc_name = DEFAULT_SERVICE_NAME.to_string();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag {
            "--config" | "-c" => out.config_path = Some(next_val(&mut i, flag)?),
            "--hub" => out.hub = Some(next_val(&mut i, flag)?),
            "--hub-id" => {
                let v = next_val(&mut i, flag)?;
                out.hub_id = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --hub-id '{v}'"))?,
                );
            }
            "--id" => {
                let v = next_val(&mut i, flag)?;
                out.local_id = Some(v.parse().map_err(|_| format!("invalid --id '{v}'"))?);
            }
            "--ip" => out.overlay_ip = Some(next_val(&mut i, flag)?),
            "--psk" => out.psk = Some(next_val(&mut i, flag)?),
            "--prompt-psk" => out.prompt_psk = true,
            "--token" => out.token = Some(next_val(&mut i, flag)?),
            "--port" | "-p" => {
                let v = next_val(&mut i, flag)?;
                out.listen_port = Some(v.parse().map_err(|_| format!("invalid --port '{v}'"))?);
            }
            "--mtu" => {
                let v = next_val(&mut i, flag)?;
                out.mtu = Some(v.parse().map_err(|_| format!("invalid --mtu '{v}'"))?);
            }
            "--obfuscate" => {
                let v = next_val(&mut i, flag)?;
                out.obfuscate = Some(parse_bool(&v)?);
            }
            "--keepalive" => {
                let v = next_val(&mut i, flag)?;
                out.keepalive_secs = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --keepalive '{v}'"))?,
                );
            }
            "--shell" => out.shell = Some(next_val(&mut i, flag)?),
            "--debug" | "-d" => out.debug = true,
            "--service-run" => out.service_run = true,
            "--service-name" | "--name" => svc_name = next_val(&mut i, flag)?,
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    Ok((out, svc_name))
}

fn run_agent_with_stop(cfg: AgentConfig, stop: Arc<AtomicBool>) -> Result<(), String> {
    let boot_epoch = current_boot_epoch()?;
    if cfg.debug {
        cfg.print_status_banner(boot_epoch);
    }

    let link = WireLink::new(
        &cfg.psk,
        cfg.local_id,
        cfg.hub_id,
        cfg.obfuscate,
        boot_epoch,
    )?;

    let reactor_cfg = ReactorConfig {
        hub_addr: cfg.hub_addr,
        overlay_ip: cfg.overlay_ip,
        overlay_prefix: cfg.overlay_prefix,
        listen_port: cfg.listen_port,
        mtu: cfg.mtu,
        keepalive_secs: cfg.keepalive_secs,
        debug: cfg.debug,
    };

    let stats = Arc::new(NetStats::default());
    let auth_key = cfg.auth_key;
    let shell = cfg.shell.clone();
    let debug = cfg.debug;

    run_tunnel_reactor(reactor_cfg, link, stop, stats, move |stream| {
        let shell_c = shell.clone();
        thread::spawn(move || {
            handle_channel_session(stream, auth_key, shell_c, debug);
        });
    })
    .map_err(|e| format!("tunnel reactor error: {e}"))
}

fn cmd_agent(args: &[String]) -> Result<(), String> {
    let (agent_args, svc_name) = parse_agent_flags(args)?;
    let is_service = agent_args.service_run;
    let cfg = AgentConfig::resolve(agent_args, !is_service)?;

    if is_service {
        run_under_service_manager(&svc_name, move |stop| run_agent_with_stop(cfg, stop))
    } else {
        let stop = Arc::new(AtomicBool::new(false));
        run_agent_with_stop(cfg, stop)
    }
}

fn cmd_service(args: &[String]) -> Result<(), String> {
    let sub = args
        .first()
        .map(|s| s.as_str())
        .ok_or_else(|| "missing service subcommand (install|uninstall|start|stop|status)".to_string())?;
    let rest = &args[1..];

    match sub {
        "install" => {
            let (mut agent_args, svc_name) = parse_agent_flags(rest)?;
            let save_path = agent_args.config_path.take().map(PathBuf::from);
            let cfg = AgentConfig::resolve(agent_args, true)?;
            execute_service_action(ServiceAction::Install {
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
            execute_service_action(action)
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

fn cmd_file_transfer(args: &[String], is_put: bool) -> Result<i32, String> {
    let mut positionals: Vec<String> = Vec::new();
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut debug = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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

    let (target, src, dst) = match positionals.len() {
        3 => (
            positionals[0].clone(),
            positionals[1].clone(),
            positionals[2].clone(),
        ),
        2 => {
            let t = env::var("SUBTTY_TARGET")
                .ok()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "missing target <IP:PORT> (provide 3 positional args or set SUBTTY_TARGET)"
                        .to_string()
                })?;
            (t, positionals[0].clone(), positionals[1].clone())
        }
        _ => {
            let verb = if is_put { "put" } else { "get" };
            return Err(format!(
                "usage: subtty {verb} [IP:PORT] <SRC> <DST> [--timeout SECS]"
            ));
        }
    };

    let auth_key = resolve_client_auth_key(psk_opt, token_opt)?;
    if is_put {
        run_file_put(&target, auth_key, &src, &dst, timeout_secs, debug)?;
    } else {
        run_file_get(&target, auth_key, &src, &dst, timeout_secs, debug)?;
    }
    Ok(0)
}

fn cmd_client(args: &[String], mode: SessionMode) -> Result<i32, String> {
    let mut target_opt: Option<String> = None;
    let mut psk_opt: Option<String> = None;
    let mut token_opt: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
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
            other if target_opt.is_none() && !other.starts_with('-') => {
                target_opt = Some(other.to_string());
            }
            other if mode == SessionMode::Exec => {
                cmd_parts.push(other.to_string());
            }
            other => return Err(format!("unknown client option '{other}'")),
        }
        i += 1;
    }

    let target = target_opt
        .or_else(|| env::var("SUBTTY_TARGET").ok().filter(|s| !s.is_empty()))
        .ok_or_else(|| "missing target <IP:PORT> (or set SUBTTY_TARGET env var)".to_string())?;

    let command = cmd_parts.join(" ");
    if mode == SessionMode::Exec && command.is_empty() {
        return Err("subtty exec requires a command after --".to_string());
    }

    let auth_key = resolve_client_auth_key(psk_opt, token_opt)?;
    run_client(&target, auth_key, mode, command, timeout_secs, debug)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("subtty {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let res: Result<i32, String> = match args[0].as_str() {
        "agent" => cmd_agent(&args[1..]).map(|()| 0),
        "service" => cmd_service(&args[1..]).map(|()| 0),
        "connect" => cmd_client(&args[1..], SessionMode::Interactive),
        "exec" => cmd_client(&args[1..], SessionMode::Exec),
        "put" => cmd_file_transfer(&args[1..], true),
        "get" => cmd_file_transfer(&args[1..], false),
        "skill" => cmd_skill(&args[1..]).map(|()| 0),
        s if s.starts_with('-') => cmd_agent(&args).map(|()| 0),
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
