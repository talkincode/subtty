#![cfg(all(feature = "desktop", target_os = "macos"))]

use std::process::Command;

#[test]
fn preflight_is_local_and_needs_no_host_or_credentials() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_subtty"))
            .env_remove("SUBTTY_TOKEN")
            .env_remove("SUBTTY_PSK")
            .args(args)
            .output()
            .unwrap()
    };
    let result = run(&["screen", "permissions", "--json"]);
    assert!(result.status.success());
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    for field in [
        "accessibility",
        "screen_recording",
        "post_events",
        "capture_ready",
        "input_ready",
    ] {
        assert!(report[field].is_boolean());
    }
    if report["session"]["lock_detected"] == true || report["session"]["on_console"] == false {
        assert_eq!(report["capture_ready"], false);
        assert_eq!(report["input_ready"], false);
    }
    let remote = run(&["-H", "example", "screen", "permissions"]);
    assert!(!remote.status.success());
    assert!(String::from_utf8_lossy(&remote.stderr).contains("local only"));
}
