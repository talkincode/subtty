//! Shared CLI parser for `subtty hub` and `subtty-lite hub`.

use subtty::hub::{generate_psk_hex, run_hub, HubArgs, HubConfig};

pub fn print_hub_usage() {
    eprintln!(
        r#"subtty hub — Minimal pure-userspace Subnetra Wire v1 Hub (no TUN, no root)

USAGE:
  subtty hub [HUB OPTIONS]
  subtty hub keygen

HUB OPTIONS:
  --listen <IP:PORT>       UDP listen address (default: 0.0.0.0:18020)
  --hub-id <1..65535>      Hub Subnetra mesh ID (default: 1)
  --config <FILE>          JSON hub config file (peers list)
  --peer <SPEC>            Add a peer: ID:IP[/PREFIX]:PSK_HEX[:NAME] (repeatable)
  --obfuscate <true|false> Subnetra header obfuscation (default: true)
  --debug                  Log peer endpoint learning and dropped packets
"#
    );
}

pub fn cmd_hub(args: &[String]) -> Result<(), String> {
    if let Some(first) = args.first().map(String::as_str) {
        if first == "--help" || first == "-h" {
            print_hub_usage();
            return Ok(());
        }
        if first == "keygen" {
            println!("{}", generate_psk_hex()?);
            return Ok(());
        }
    }

    let mut hub_args = HubArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" | "-l" => {
                i += 1;
                hub_args.listen = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --listen".to_string())?,
                );
            }
            "--hub-id" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --hub-id".to_string())?;
                hub_args.hub_id =
                    Some(v.parse().map_err(|_| format!("invalid --hub-id '{v}'"))?);
            }
            "--config" | "-c" => {
                i += 1;
                hub_args.config_path = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --config".to_string())?,
                );
            }
            "--peer" | "-p" => {
                i += 1;
                hub_args.peers.push(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "missing value for --peer".to_string())?,
                );
            }
            "--obfuscate" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "missing value for --obfuscate".to_string())?;
                let b = match v.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => true,
                    "false" | "0" | "no" => false,
                    _ => return Err(format!("invalid --obfuscate '{v}' (expected true|false)")),
                };
                hub_args.obfuscate = Some(b);
            }
            "--debug" | "-d" => hub_args.debug = true,
            "--help" | "-h" => {
                print_hub_usage();
                return Ok(());
            }
            other => return Err(format!("unknown hub option '{other}' (run `subtty hub --help`)")),
        }
        i += 1;
    }

    let cfg = HubConfig::resolve(hub_args)?;
    run_hub(&cfg)
}
