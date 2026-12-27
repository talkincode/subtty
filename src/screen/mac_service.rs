//! One non-root system job handles authenticated desktop traffic. Only the
//! per-user Aqua job touches pixels or posts events. Apple owns login UI.
use super::{pace::Pace, ScreenRequest, ScreenResponse, ShotResult};
use crate::protocol::{read_frame, write_frame, Frame, SessionMode};
use std::{
    fs,
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
    time::Duration,
};

static BROKER: OnceLock<PathBuf> = OnceLock::new();
pub fn active() -> bool {
    BROKER.get().is_some()
}
pub(crate) fn allowed(mode: SessionMode, command: &str) -> bool {
    mode == SessionMode::Screen
        || (mode == SessionMode::TcpForward && command == crate::desktop::APPLE_SHARING)
}

fn private_socket(dir: &Path) -> io::Result<PathBuf> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || !dir.is_absolute() {
        return Err(io::Error::other(
            "use a non-root account and absolute runtime directory",
        ));
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "runtime directory must be private and owned by the user",
        ));
    }
    Ok(dir.join("desktop.sock"))
}

pub fn configure(dir: &Path) -> Result<(), String> {
    let path = private_socket(dir).map_err(|e| e.to_string())?;
    BROKER
        .set(path)
        .map_err(|_| "broker already configured".into())
}

// Check the kernel-reported user and executable on both ends of the private socket.
fn verify(socket: &UnixStream) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let (mut uid, mut gid, mut pid) = (0, 0, 0i32);
    let mut len = std::mem::size_of_val(&pid) as libc::socklen_t;
    let mut path = [0u8; 4096];
    // SAFETY: the fd remains open and the buffers match the Darwin API sizes.
    unsafe {
        if libc::getpeereid(fd, &mut uid, &mut gid) != 0
            || uid != libc::geteuid()
            || libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut i32).cast(),
                &mut len,
            ) != 0
            || pid <= 0
            || libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) <= 0
        {
            return Err(io::Error::other("invalid desktop peer"));
        }
    }
    let end = path.iter().position(|&v| v == 0).unwrap_or(path.len());
    if std::env::current_exe()?
        .canonicalize()?
        .as_os_str()
        .as_encoded_bytes()
        != &path[..end]
    {
        return Err(io::Error::other(
            "desktop jobs must use the same executable",
        ));
    }
    socket.set_read_timeout(Some(Duration::from_secs(15)))?;
    socket.set_write_timeout(Some(Duration::from_secs(15)))
}

fn unavailable() -> Frame {
    Frame::ScreenResp(serde_json::json!({"ok":false,"mac_login":true,
        "error":"macOS desktop unavailable. Sign in with Apple Screen Sharing or check the Aqua agent."}).to_string())
}

pub(crate) fn exchange(
    req: &Frame,
    pace: Option<&Pace>,
    mut emit: impl FnMut(Frame) -> io::Result<()>,
) {
    let mut run = || -> io::Result<()> {
        let mut socket = UnixStream::connect(BROKER.get().unwrap())?;
        verify(&socket)?;
        write_frame(&mut socket, req)?;
        loop {
            let reply = read_frame(&mut socket)?;
            let terminal = matches!(&reply,Frame::ScreenResp(json) if !serde_json::from_str::<ScreenResponse>(json).is_ok_and(|r|r.unchanged==Some(true)));
            if emit(reply).is_err() || terminal {
                return Ok(());
            }
            let Some(pace) = pace else { return Ok(()) };
            socket.write_all(&pace.feedback())?;
        }
    };
    if run().is_err() {
        let _ = emit(unavailable());
    }
}

fn handle(mut socket: UnixStream) -> io::Result<()> {
    verify(&socket)?;
    let Frame::ScreenReq(json) = read_frame(&mut socket)? else {
        return Ok(());
    };
    let req: ScreenRequest = serde_json::from_str(&json)?;
    if super::macos::access::console().is_err() {
        return write_frame(&mut socket, &unavailable());
    }
    if let ScreenRequest::Stream(opts) = req {
        let pace = Pace::register();
        return super::streaming::run(pace.clone(), opts, |mut frame| {
            if let Frame::ScreenResp(json) = &frame {
                if super::macos::access::console().is_err() {
                    frame = unavailable();
                } else if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(json) {
                    if value["error"]
                        .as_str()
                        .is_some_and(|e| e.starts_with("macOS requires"))
                    {
                        value["mac_login"] = true.into();
                        frame = Frame::ScreenResp(value.to_string());
                    }
                }
            }
            write_frame(&mut socket, &frame)?;
            let mut feedback = [0; 5];
            socket.read_exact(&mut feedback)?;
            pace.accept_feedback(feedback);
            Ok(())
        });
    }
    let input = matches!(
        req,
        ScreenRequest::Click { .. }
            | ScreenRequest::Move { .. }
            | ScreenRequest::Drag { .. }
            | ScreenRequest::Scroll { .. }
            | ScreenRequest::Type { .. }
            | ScreenRequest::Key { .. }
            | ScreenRequest::Focus { .. }
    );
    let reply = match super::handle_request(req) {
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
            meta_json: serde_json::to_string(&meta)?,
            jpeg,
        },
        Ok(Ok(ShotResult::Unchanged { hash })) => {
            Frame::ScreenResp(serde_json::to_string(&ScreenResponse::unchanged(hash))?)
        }
        Ok(Err(resp)) => {
            let mut json = serde_json::to_string(&resp)?;
            if input && resp.ok {
                crate::session::tag_screen_input(&mut json);
            }
            Frame::ScreenResp(json)
        }
        Err(error) => Frame::ScreenResp(serde_json::to_string(&ScreenResponse::err(error))?),
    };
    write_frame(&mut socket, &reply)
}

pub fn serve(dir: &Path) -> io::Result<()> {
    let path = private_socket(dir)?;
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if !meta.file_type().is_socket()
            || !matches!(UnixStream::connect(&path),Err(e) if e.kind()==io::ErrorKind::ConnectionRefused)
        {
            return Err(io::Error::other("desktop socket already in use"));
        }
        fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    eprintln!("macOS Aqua preflight {}", super::permissions());
    for connection in listener.incoming() {
        let socket = connection?;
        std::thread::spawn(move || {
            let _ = handle(socket);
        });
    }
    Ok(())
}

fn command(path: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(path).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn recovery_status(
    silicon: bool,
    major: Option<u32>,
    encrypted: Option<bool>,
    ssh: Option<bool>,
) -> &'static str {
    match (silicon, major, encrypted, ssh) {
        (_, _, Some(false), _) => "filevault_off",
        (false, _, _, _) | (_, Some(0..=25), _, _) => "unsupported",
        (_, _, _, Some(false)) => "remote_login_disabled",
        (true, Some(26..), Some(true), Some(true)) => "eligible_network_unverified",
        _ => "unknown",
    }
}
pub fn recovery() -> serde_json::Value {
    let version = command("/usr/bin/sw_vers", &["-productVersion"]);
    let major = version
        .as_ref()
        .and_then(|v| v.split('.').next()?.parse().ok());
    let silicon = cfg!(target_arch = "aarch64")
        || command("/usr/sbin/sysctl", &["-n", "hw.optional.arm64"]).as_deref() == Some("1");
    let encrypted =
        command("/usr/bin/fdesetup", &["status"]).and_then(|s| match s.lines().next()? {
            "FileVault is On." => Some(true),
            "FileVault is Off." => Some(false),
            _ => None,
        });
    let jobs = command("/bin/launchctl", &["print-disabled", "system"]);
    let enabled = |label: &str| {
        jobs.as_ref()?
            .lines()
            .find(|s| s.contains(&format!("\"{label}\"")))
            .and_then(|s| match s.split_once("=>")?.1.trim() {
                "enabled" => Some(true),
                "disabled" => Some(false),
                _ => None,
            })
    };
    let ssh = enabled("com.openssh.sshd");
    serde_json::json!({"macos":version,"apple_silicon":silicon,"filevault":encrypted,
        "remote_login_enabled":ssh,"screen_sharing_enabled":enabled("com.apple.screensharing"),
        "ssh_unlock":recovery_status(silicon,major,encrypted,ssh),"preboot_network_verified":false})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_permissions_and_peer_check() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = PathBuf::from(format!("/tmp/subtty-ipc-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_socket(&dir).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = private_socket(&dir).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        verify(&server).unwrap();
        verify(&client).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn waiting_is_a_backward_compatible_error() {
        let Frame::ScreenResp(json) = unavailable() else {
            panic!()
        };
        let old: ScreenResponse = serde_json::from_str(&json).unwrap();
        assert!(!old.ok);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap()["mac_login"],
            true
        );
    }

    #[test]
    fn limited_broker() {
        assert!(allowed(SessionMode::Screen, ""));
        assert!(allowed(SessionMode::TcpForward, "127.0.0.1:5900"));
        assert!(!allowed(SessionMode::TcpForward, "127.0.0.1:22"));
        assert!(!allowed(SessionMode::ExecJson, ""));
        assert!(!allowed(SessionMode::SelfUpgrade, ""));
    }
    #[test]
    fn recovery_is_conditional() {
        assert_eq!(
            recovery_status(true, Some(27), Some(true), Some(true)),
            "eligible_network_unverified"
        );
        assert_eq!(recovery_status(true, Some(26), Some(true), None), "unknown");
        assert_eq!(
            recovery_status(true, Some(26), Some(true), Some(false)),
            "remote_login_disabled"
        );
        assert_eq!(
            recovery_status(false, Some(27), Some(true), Some(true)),
            "unsupported"
        );
        assert_eq!(
            recovery_status(true, Some(25), Some(true), Some(true)),
            "unsupported"
        );
    }
}
