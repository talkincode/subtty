//! Service mode management:
//!   - Windows: native Win32 SCM (`install`, `uninstall`, `start`, `stop`, `status`)
//!     plus `StartServiceCtrlDispatcherW` runtime entry point.
//!   - Non-Windows: helpful status/guidance and systemd unit generation.

use crate::config::{save_file_config, AgentConfig};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub const DEFAULT_SERVICE_NAME: &str = "subtty";

pub enum ServiceAction {
    Install {
        name: String,
        config_path: Option<PathBuf>,
        agent_cfg: Box<AgentConfig>,
    },
    Uninstall {
        name: String,
    },
    Start {
        name: String,
    },
    Stop {
        name: String,
    },
    Status {
        name: String,
    },
}

pub fn default_service_config_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            return PathBuf::from(pd).join("subtty").join("config.json");
        }
        PathBuf::from(r"C:\ProgramData\subtty\config.json")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/subtty/config.json")
    }
}

pub fn execute_service_action(action: ServiceAction) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_scm::execute(action)
    }
    #[cfg(not(windows))]
    {
        non_win::execute(action)
    }
}

/// Entry point when `subtty agent --service-run` is launched by Windows SCM.
pub fn run_under_service_manager<F>(
    service_name: &str,
    runner: F,
) -> Result<(), String>
where
    F: FnOnce(Arc<AtomicBool>) -> Result<(), String> + Send + 'static,
{
    #[cfg(windows)]
    {
        win_scm::run_dispatcher(service_name, runner)
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
        let stop = Arc::new(AtomicBool::new(false));
        runner(stop)
    }
}

#[cfg(not(windows))]
mod non_win {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn run_cmd(prog: &str, args: &[&str]) -> Result<String, String> {
        let out = Command::new(prog)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run `{prog}`: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() {
            return Err(format!(
                "`{prog} {}` failed ({}): {}{}",
                args.join(" "),
                out.status,
                stdout.trim(),
                if stderr.trim().is_empty() {
                    String::new()
                } else {
                    format!(" {}", stderr.trim())
                }
            ));
        }
        Ok(stdout)
    }

    #[cfg(target_os = "macos")]
    fn launchd_label(name: &str) -> String {
        format!("net.talkincode.subtty.{name}")
    }

    #[cfg(target_os = "macos")]
    fn launchd_plist_path(name: &str) -> Result<PathBuf, String> {
        let home = std::env::var("HOME").map_err(|_| "HOME not set".to_string())?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", launchd_label(name))))
    }

    #[cfg(target_os = "macos")]
    fn plist_text(value: &str) -> String {
        value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    }

    #[cfg(target_os = "macos")]
    fn validate_label(name: &str) -> Result<(), String> {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            return Err("invalid LaunchAgent name (use letters, digits, dot, dash or underscore)".into());
        }
        Ok(())
    }

    #[cfg(all(test, target_os = "macos"))]
    #[test]
    fn launch_agent_values() {
        assert_eq!(plist_text("a & <b>"), "a &amp; &lt;b&gt;");
        assert!(validate_label("subtty.test-1").is_ok());
        for name in ["", "a/b", "a;b", "../other"] {
            assert!(validate_label(name).is_err());
        }
    }

    #[cfg(target_os = "macos")]
    pub fn execute(action: ServiceAction) -> Result<(), String> {
        let name = match &action {
            ServiceAction::Install { name, .. } | ServiceAction::Uninstall { name }
            | ServiceAction::Start { name } | ServiceAction::Stop { name }
            | ServiceAction::Status { name } => name,
        };
        validate_label(name)?;
        let domain = format!("gui/{}", unsafe { libc::geteuid() });
        let target = format!("{domain}/{}", launchd_label(name));
        let loaded = || run_cmd("launchctl", &["print", &target]).is_ok();
        match action {
            ServiceAction::Install {
                name,
                config_path,
                agent_cfg,
            } => {
                let home = std::env::var("HOME").map_err(|_| "HOME not set".to_string())?;
                let cfg_path = config_path.unwrap_or_else(|| {
                    PathBuf::from(&home)
                        .join(".config")
                        .join("subtty")
                        .join(format!("{name}.json"))
                });
                save_file_config(&cfg_path, &agent_cfg)?;
                let cfg_path = fs::canonicalize(cfg_path).map_err(|e| e.to_string())?;
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                let exe = plist_text(&exe.display().to_string());
                let label = launchd_label(&name);
                let plist_path = launchd_plist_path(&name)?;
                if let Some(parent) = plist_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("failed to create LaunchAgents dir: {e}"))?;
                }
                let log_dir = PathBuf::from(&home).join("Library").join("Logs");
                fs::create_dir_all(&log_dir).map_err(|e| e.to_string())?;
                let log_path = log_dir.join(format!("subtty-{name}.log"));
                let plist = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>agent</string>
    <string>--service-run</string>
    <string>--service-name</string>
    <string>{name}</string>
    <string>--config</string>
    <string>{}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{}</string>
  <key>StandardErrorPath</key>
  <string>{}</string>
</dict>
</plist>
"#,
                    plist_text(&cfg_path.display().to_string()),
                    plist_text(&log_path.display().to_string()),
                    plist_text(&log_path.display().to_string())
                );
                fs::write(&plist_path, plist)
                    .map_err(|e| format!("failed to write {}: {e}", plist_path.display()))?;
                println!("Installed macOS LaunchAgent '{label}'.");
                println!("  config : {}", cfg_path.display());
                println!("  plist  : {}", plist_path.display());
                println!("  start  : subtty service start --name {name}");
                Ok(())
            }
            ServiceAction::Uninstall { name } => {
                let plist = launchd_plist_path(&name)?;
                if loaded() {
                    run_cmd("launchctl", &["bootout", &target])?;
                }
                if plist.exists() {
                    fs::remove_file(&plist)
                        .map_err(|e| format!("failed to remove {}: {e}", plist.display()))?;
                }
                println!("Uninstalled macOS LaunchAgent '{}'.", launchd_label(&name));
                Ok(())
            }
            ServiceAction::Start { name } => {
                let plist = launchd_plist_path(&name)?;
                run_cmd("launchctl", &["enable", &target])?;
                if loaded() {
                    run_cmd("launchctl", &["kickstart", &target])?;
                } else {
                    run_cmd("launchctl", &["bootstrap", &domain, &plist.display().to_string()])?;
                }
                println!("Started macOS LaunchAgent '{}'.", launchd_label(&name));
                Ok(())
            }
            ServiceAction::Stop { name } => {
                if loaded() {
                    run_cmd("launchctl", &["bootout", &target])?;
                }
                println!("Stopped macOS LaunchAgent '{}'.", launchd_label(&name));
                Ok(())
            }
            ServiceAction::Status { name } => {
                let state = if loaded() { "LOADED" } else { "STOPPED" };
                println!("Service '{}': {state}", launchd_label(&name));
                Ok(())
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn execute(action: ServiceAction) -> Result<(), String> {
        match action {
            ServiceAction::Install {
                name,
                config_path,
                agent_cfg,
            } => {
                let cfg_path = config_path.unwrap_or_else(default_service_config_path);
                save_file_config(&cfg_path, &agent_cfg)?;
                let exe = std::env::current_exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "/usr/local/bin/subtty".to_string());
                let unit_path = PathBuf::from(format!("/etc/systemd/system/{name}.service"));
                let display_env = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".to_string());
                let unit = format!(
                    "[Unit]\nDescription=Subtty Remote CLI & Desktop Agent ({name})\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nEnvironment=DISPLAY={display_env}\nExecStart={exe} agent --service-run --config {}\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n",
                    cfg_path.display()
                );
                fs::write(&unit_path, unit)
                    .map_err(|e| format!("failed to write {} (run as root/sudo): {e}", unit_path.display()))?;
                run_cmd("systemctl", &["daemon-reload"])?;
                run_cmd("systemctl", &["enable", &name])?;
                println!("Installed systemd service '{name}'.");
                println!("  config : {}", cfg_path.display());
                println!("  unit   : {}", unit_path.display());
                println!("  start  : subtty service start --name {name}");
                Ok(())
            }
            ServiceAction::Uninstall { name } => {
                let _ = run_cmd("systemctl", &["disable", "--now", &name]);
                let unit_path = PathBuf::from(format!("/etc/systemd/system/{name}.service"));
                if unit_path.exists() {
                    fs::remove_file(&unit_path)
                        .map_err(|e| format!("failed to remove {}: {e}", unit_path.display()))?;
                }
                let _ = run_cmd("systemctl", &["daemon-reload"]);
                println!("Uninstalled systemd service '{name}'.");
                Ok(())
            }
            ServiceAction::Start { name } => {
                run_cmd("systemctl", &["start", &name])?;
                println!("Started systemd service '{name}'.");
                Ok(())
            }
            ServiceAction::Stop { name } => {
                run_cmd("systemctl", &["stop", &name])?;
                println!("Stopped systemd service '{name}'.");
                Ok(())
            }
            ServiceAction::Status { name } => {
                let out = Command::new("systemctl")
                    .args(["is-active", &name])
                    .output()
                    .map_err(|e| format!("failed to run systemctl: {e}"))?;
                let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
                println!("Service '{name}': {}", if state.is_empty() { "unknown" } else { &state });
                Ok(())
            }
        }
    }
}

#[cfg(windows)]
mod win_scm {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::Ordering;
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR};
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
        OpenSCManagerW, OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW,
        SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW, SC_HANDLE,
        SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
        SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_PAUSED,
        SERVICE_PAUSE_PENDING, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP,
        SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn win_err(ctx: &str) -> String {
        let code = unsafe { GetLastError() };
        format!("{ctx} failed (win32 error {code}; make sure you are running as Administrator)")
    }

    pub fn execute(action: ServiceAction) -> Result<(), String> {
        match action {
            ServiceAction::Install {
                name,
                config_path,
                agent_cfg,
            } => install(&name, config_path, &agent_cfg),
            ServiceAction::Uninstall { name } => uninstall(&name),
            ServiceAction::Start { name } => start(&name),
            ServiceAction::Stop { name } => stop(&name),
            ServiceAction::Status { name } => status(&name),
        }
    }

    fn install(
        name: &str,
        config_path: Option<PathBuf>,
        agent_cfg: &AgentConfig,
    ) -> Result<(), String> {
        let cfg_path = config_path.unwrap_or_else(default_service_config_path);
        save_file_config(&cfg_path, agent_cfg)?;

        let exe = std::env::current_exe()
            .map_err(|e| format!("failed to locate current exe: {e}"))?;
        let bin_cmd = format!(
            "\"{}\" agent --service-run --service-name \"{}\" --config \"{}\"",
            exe.display(),
            name,
            cfg_path.display()
        );

        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err(win_err("OpenSCManagerW"));
            }

            let w_name = to_wide(name);
            let w_display = to_wide(&format!("Subtty Remote CLI Agent ({name})"));
            let w_bin = to_wide(&bin_cmd);

            let svc = CreateServiceW(
                scm,
                w_name.as_ptr(),
                w_display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                w_bin.as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
            );
            if svc.is_null() {
                let err = win_err("CreateServiceW");
                CloseServiceHandle(scm);
                return Err(err);
            }

            let mut desc_wide = to_wide(
                "Ultra-lightweight Windows ConPTY remote CLI agent over Subnetra Wire v1",
            );
            let desc = SERVICE_DESCRIPTIONW {
                lpDescription: desc_wide.as_mut_ptr(),
            };
            ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_DESCRIPTION,
                &desc as *const _ as *const _,
            );

            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }

        println!("Installed Windows Service '{name}'.");
        println!("  config : {}", cfg_path.display());
        println!("  start  : subtty service start --name {name}");
        Ok(())
    }

    fn open_svc(name: &str, access: u32) -> Result<(SC_HANDLE, SC_HANDLE), String> {
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(win_err("OpenSCManagerW"));
            }
            let w_name = to_wide(name);
            let svc = OpenServiceW(scm, w_name.as_ptr(), access);
            if svc.is_null() {
                let err = win_err("OpenServiceW");
                CloseServiceHandle(scm);
                return Err(err);
            }
            Ok((scm, svc))
        }
    }

    fn uninstall(name: &str) -> Result<(), String> {
        let (scm, svc) = open_svc(name, SERVICE_ALL_ACCESS)?;
        unsafe {
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
            let ok = DeleteService(svc);
            let err = if ok == 0 {
                Some(win_err("DeleteService"))
            } else {
                None
            };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if let Some(e) = err {
                return Err(e);
            }
        }
        println!("Uninstalled Windows Service '{name}'.");
        Ok(())
    }

    fn start(name: &str) -> Result<(), String> {
        let (scm, svc) = open_svc(name, SERVICE_START | SERVICE_QUERY_STATUS)?;
        unsafe {
            let ok = StartServiceW(svc, 0, null());
            let err = if ok == 0 {
                Some(win_err("StartServiceW"))
            } else {
                None
            };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if let Some(e) = err {
                return Err(e);
            }
        }
        println!("Started Windows Service '{name}'.");
        Ok(())
    }

    fn stop(name: &str) -> Result<(), String> {
        let (scm, svc) = open_svc(name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
        unsafe {
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            let ok = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
            let err = if ok == 0 {
                Some(win_err("ControlService(STOP)"))
            } else {
                None
            };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if let Some(e) = err {
                return Err(e);
            }
        }
        println!("Stopped Windows Service '{name}'.");
        Ok(())
    }

    fn status(name: &str) -> Result<(), String> {
        let (scm, svc) = open_svc(name, SERVICE_QUERY_STATUS)?;
        unsafe {
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            let ok = QueryServiceStatus(svc, &mut st);
            let err = if ok == 0 {
                Some(win_err("QueryServiceStatus"))
            } else {
                None
            };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if let Some(e) = err {
                return Err(e);
            }
            let state_str = match st.dwCurrentState {
                SERVICE_STOPPED => "STOPPED",
                SERVICE_START_PENDING => "START_PENDING",
                SERVICE_STOP_PENDING => "STOP_PENDING",
                SERVICE_RUNNING => "RUNNING",
                SERVICE_PAUSE_PENDING => "PAUSE_PENDING",
                SERVICE_PAUSED => "PAUSED",
                other => {
                    println!("Service '{name}': STATE({other})");
                    return Ok(());
                }
            };
            println!("Service '{name}': {state_str}");
        }
        Ok(())
    }

    type RunnerBox = Box<dyn FnOnce(Arc<AtomicBool>) -> Result<(), String> + Send + 'static>;

    struct ServiceRuntime {
        name: String,
        stop: Arc<AtomicBool>,
        status_handle: usize,
        runner: Option<RunnerBox>,
    }

    static RUNTIME: Mutex<Option<ServiceRuntime>> = Mutex::new(None);

    fn set_status(handle: SERVICE_STATUS_HANDLE, state: u32, exit_code: u32) {
        let st = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                windows_sys::Win32::System::Services::SERVICE_ACCEPT_STOP
                    | windows_sys::Win32::System::Services::SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 3000,
        };
        unsafe {
            SetServiceStatus(handle, &st);
        }
    }

    unsafe extern "system" fn ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Ok(guard) = RUNTIME.lock() {
                    if let Some(ref rt) = *guard {
                        rt.stop.store(true, Ordering::Relaxed);
                        set_status(rt.status_handle as SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, 0);
                    }
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => NO_ERROR,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let (svc_name, stop, runner) = {
            let mut guard = RUNTIME.lock().unwrap();
            let rt = match guard.as_mut() {
                Some(r) => r,
                None => return,
            };
            (rt.name.clone(), Arc::clone(&rt.stop), rt.runner.take())
        };

        let w_name = to_wide(&svc_name);
        let handle = RegisterServiceCtrlHandlerExW(w_name.as_ptr(), Some(ctrl_handler), null_mut());
        if handle.is_null() {
            return;
        }
        {
            let mut guard = RUNTIME.lock().unwrap();
            if let Some(ref mut rt) = *guard {
                rt.status_handle = handle as usize;
            }
        }

        set_status(handle, SERVICE_RUNNING, 0);
        let exit_code = match runner {
            Some(f) => match f(stop) {
                Ok(()) => 0,
                Err(_) => 1,
            },
            None => 0,
        };
        set_status(handle, SERVICE_STOPPED, exit_code);
    }

    pub fn run_dispatcher<F>(service_name: &str, runner: F) -> Result<(), String>
    where
        F: FnOnce(Arc<AtomicBool>) -> Result<(), String> + Send + 'static,
    {
        {
            let mut guard = RUNTIME.lock().unwrap();
            *guard = Some(ServiceRuntime {
                name: service_name.to_string(),
                stop: Arc::new(AtomicBool::new(false)),
                status_handle: 0,
                runner: Some(Box::new(runner)),
            });
        }

        let mut w_name = to_wide(service_name);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: w_name.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: null_mut(),
                lpServiceProc: None,
            },
        ];

        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            return Err(win_err("StartServiceCtrlDispatcherW"));
        }
        Ok(())
    }
}
