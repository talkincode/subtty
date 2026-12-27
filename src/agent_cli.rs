use super::print_usage;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;
use std::time::Instant;
use subtty::audit::AuditLogger;
use subtty::config::{AgentArgs, AgentConfig};
use subtty::netstack::{run_tunnel_reactor, NetStats, ReactorConfig};
use subtty::service::{run_under_service_manager, DEFAULT_SERVICE_NAME};
use subtty::session::{handle_channel_session, SessionContext};
use subtty::wire::{current_boot_epoch, WireLink};

fn parse_bool(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean '{s}' (expected true/false)")),
    }
}

pub(super) fn parse_agent_flags(args: &[String]) -> Result<(AgentArgs, String), String> {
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
                out.hub_id = Some(v.parse().map_err(|_| format!("invalid --hub-id '{v}'"))?);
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
            "--audit-log" => out.audit_log = Some(next_val(&mut i, flag)?),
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

fn run_agent_with_stop(
    cfg: AgentConfig,
    service_name: String,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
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
    let ctx = SessionContext {
        auth_key: cfg.auth_key,
        shell: cfg.shell.clone(),
        overlay_ip: cfg.overlay_ip,
        listen_port: cfg.listen_port,
        service_name,
        start_time: Instant::now(),
        stats: Arc::clone(&stats),
        audit: AuditLogger::new(cfg.audit_log.clone()),
        debug: cfg.debug,
    };

    run_tunnel_reactor(reactor_cfg, link, stop, stats, move |stream| {
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            handle_channel_session(stream, ctx_c);
        });
    })
    .map_err(|e| format!("tunnel reactor error: {e}"))
}

pub(super) fn cmd_agent(args: &[String]) -> Result<(), String> {
    let (agent_args, svc_name) = parse_agent_flags(args)?;
    let is_service = agent_args.service_run;
    let cfg = AgentConfig::resolve(agent_args, !is_service)?;

    if is_service {
        #[cfg(all(feature = "desktop", target_os = "macos"))]
        if !subtty::screen::mac_service::active() {
            eprintln!("macOS desktop preflight {}", subtty::screen::permissions());
        }
        #[cfg(all(feature = "desktop", target_os = "linux"))]
        if std::env::var("SUBTTY_SYSTEMD_USER").as_deref() == Ok("1") {
            eprintln!("Linux desktop preflight {}", subtty::screen::permissions());
        }
        let svc_for_run = svc_name.clone();
        run_under_service_manager(&svc_name, move |stop| {
            run_agent_with_stop(cfg, svc_for_run, stop)
        })
    } else {
        let stop = Arc::new(AtomicBool::new(false));
        run_agent_with_stop(cfg, svc_name, stop)
    }
}
