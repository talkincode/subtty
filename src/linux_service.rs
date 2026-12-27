//! Optional per-user systemd service, scoped to the graphical login.
use crate::config::save_file_config;
use crate::service::ServiceAction;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::{env, fs, path::Path, process::Command};

const HEADER: &str = "# Managed by subtty service --user\n";

fn quote(path: &Path) -> Result<String, String> {
    let value = path.to_str().ok_or("systemd requires UTF-8 paths")?;
    if !path.is_absolute() || value.chars().any(char::is_control) {
        return Err("expected absolute path without control characters".into());
    }
    Ok(format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
    ))
}

fn validate(name: &str) -> Result<(), String> {
    if name.len() > 120
        || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
    {
        return Err("invalid systemd user service name".into());
    }
    Ok(())
}

fn unit(name: &str, exe: &Path, config: &Path) -> Result<String, String> {
    validate(name)?;
    let exe = quote(exe)?;
    let config = quote(config)?;
    Ok(format!(
        "{HEADER}[Unit]
Description=Subtty desktop agent ({name})
PartOf=graphical-session.target
After=graphical-session-pre.target

[Service]
Type=simple
Environment=SUBTTY_SYSTEMD_USER=1
ExecStart=:{exe} agent --service-run --name {name} --config {config}
Restart=on-failure
RestartSec=3
UMask=0077

[Install]
WantedBy=graphical-session.target
"
    ))
}

fn ctl(args: &[&str]) -> Result<(), String> {
    let status = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("systemctl --user {} failed ({status})", args[0]))
    }
}

pub fn execute(action: ServiceAction) -> Result<(), String> {
    use ServiceAction::*;
    let name = match &action {
        Install { name, .. }
        | Uninstall { name }
        | Start { name }
        | Stop { name }
        | Status { name } => name.clone(),
    };
    validate(&name)?;
    let home = env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::var_os("HOME").map(|v| Path::new(&v).join(".config")))
        .ok_or("HOME missing")?;
    let filename = format!("{name}.service");
    let path = home.join("systemd/user").join(&filename);
    if path.is_symlink()
        || (path.exists()
            && !fs::read_to_string(&path)
                .map_err(|e| e.to_string())?
                .starts_with(HEADER))
    {
        return Err("refusing to manage a unit not created by subtty".into());
    }
    if !path.exists() && !matches!(action, Install { .. }) {
        return Err(format!("not installed: {filename}"));
    }
    let io = |e: std::io::Error| e.to_string();
    match action {
        Install {
            config_path,
            agent_cfg,
            ..
        } => {
            let config =
                config_path.unwrap_or_else(|| home.join("subtty").join(format!("{name}.json")));
            let config = std::path::absolute(config).map_err(io)?;
            let text = unit(&name, &env::current_exe().map_err(io)?, &config)?;
            if config.is_symlink() || config == path {
                return Err("invalid user config destination".into());
            }
            fs::create_dir_all(path.parent().unwrap()).map_err(io)?;
            fs::create_dir_all(config.parent().ok_or("invalid config path")?).map_err(io)?;
            let tmp = config.with_file_name(format!(".subtty-{}.tmp", std::process::id()));
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(io)?;
            if let Err(e) = save_file_config(&tmp, &agent_cfg)
                .and_then(|()| fs::rename(&tmp, &config).map_err(io))
            {
                let _ = fs::remove_file(tmp);
                return Err(e);
            }
            let temp_unit = path.with_extension(format!("tmp-{}", std::process::id()));
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temp_unit)
                .and_then(|mut f| f.write_all(text.as_bytes()))
                .map_err(io)?;
            fs::rename(temp_unit, path).map_err(io)?;
            ctl(&["daemon-reload"])?;
            ctl(&["enable", &filename])?;
            println!(
                "Enabled {filename} for graphical logins. Config {}",
                config.display()
            );
            Ok(())
        }
        Uninstall { .. } => {
            ctl(&["disable", "--now", &filename])?;
            fs::remove_file(path).map_err(io)?;
            ctl(&["daemon-reload"])
        }
        Start { .. } => {
            ctl(&["is-active", "--quiet", "graphical-session.target"])
                .map_err(|_| "no active graphical-session.target")?;
            ctl(&["start", &filename])
        }
        Stop { .. } => ctl(&["stop", &filename]),
        Status { .. } => ctl(&[
            "show",
            &filename,
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "UnitFileState",
            "-p",
            "MainPID",
        ]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn user_unit_is_session_bound() {
        let text = unit(
            "lab",
            Path::new("/apps/x y"),
            Path::new("/fixtures/%u/$USER.json"),
        )
        .unwrap();
        assert!(text.contains("PartOf=graphical-session.target"));
        assert!(text.contains("WantedBy=graphical-session.target"));
        assert!(text.contains("ExecStart=:\"/apps/x y\""));
        assert!(text.contains("%%u/$USER.json"));
        assert!(!text.contains("DISPLAY="));
        for bad in ["", "../x", "a\nb", "-bad", "x%u"] {
            assert!(validate(bad).is_err())
        }
        assert!(quote(Path::new("/a\nb")).is_err());
    }
}
