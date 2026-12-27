use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/screen/macos/native.m");
    if env::var_os("CARGO_FEATURE_DESKTOP").is_none() || env::var("CARGO_CFG_TARGET_OS").unwrap() != "macos" {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        _ => panic!("unsupported macOS architecture"),
    };
    let object = out.join("native.o");
    assert!(Command::new("xcrun")
        .args([
            "--sdk",
            "macosx",
            "clang",
            "-arch",
            arch,
            "-mmacosx-version-min=11.0",
            "-fobjc-arc",
            "-O2",
            "-Wall",
            "-Werror",
            "-c",
            "src/screen/macos/native.m",
            "-o"
        ])
        .arg(&object)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("xcrun")
        .args(["ar", "rcs"])
        .arg(out.join("libdesktop_mac.a"))
        .arg(object)
        .status()
        .unwrap()
        .success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=desktop_mac");
    for framework in ["Foundation", "CoreMedia", "CoreVideo", "VideoToolbox"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
    // clang supplies the runtime check used by @available. rustc links with -nodefaultlibs.
    let runtime = Command::new("xcrun")
        .args(["clang", "--print-resource-dir"])
        .output()
        .unwrap();
    assert!(runtime.status.success());
    println!(
        "cargo:rustc-link-search=native={}/lib/darwin",
        String::from_utf8(runtime.stdout).unwrap().trim()
    );
    println!("cargo:rustc-link-lib=static=clang_rt.osx");
    println!("cargo:rustc-link-arg=-Wl,-weak_framework,ScreenCaptureKit");
}
