//! Agent-only entry point for headless Linux appliances.
mod agent_cli;
mod hub_cli;

fn print_usage() {
    eprintln!("subtty-lite {} — headless agent & userspace hub\nUsage: subtty-lite agent --config PATH\n       subtty-lite hub [--listen IP:PORT] [--config PATH | --peer ...]\n       subtty-lite hub keygen\n       subtty-lite check --config PATH\n       subtty-lite join --help\nRun in the foreground under the device supervisor. Use the full subtty client on the controller.", env!("CARGO_PKG_VERSION"));
}

fn main() -> std::process::ExitCode {
    // Cargo features are additive. Never start a desktop-capable listener
    // from a binary that the operator expects to be headless.
    if cfg!(feature = "desktop") {
        eprintln!("subtty-lite requires --no-default-features --features lite");
        return std::process::ExitCode::FAILURE;
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("check") => agent_cli::parse_agent_flags(&args[1..])
            .and_then(|(args, _)| subtty::config::AgentConfig::resolve(args, false))
            .and_then(|cfg| {
                if !cfg.hub_addr.is_ipv4()
                    || cfg.hub_addr.port() == 0
                    || cfg.listen_port == 0
                    || !(2..=86400).contains(&cfg.keepalive_secs)
                {
                    return Err("invalid IPv4 endpoint, port or keepalive".into());
                }
                Ok(())
            }),
        Some("agent") => agent_cli::cmd_agent(&args[1..]),
        Some("hub") => hub_cli::cmd_hub(&args[1..]),
        Some("join") => subtty::join::run_join_cli(&args[1..]),
        Some("--version" | "-V" | "version") => {
            println!("subtty-lite {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--help" | "-h") | None => {
            print_usage();
            Ok(())
        }
        _ => Err("unsupported command, see subtty-lite --help".into()),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
