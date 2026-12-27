use std::env;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(native_x264)");
    println!("cargo:rerun-if-changed=src/x264.c");
    println!("cargo:rerun-if-env-changed=SUBTTY_X264_INCLUDE");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu")
    {
        return;
    }
    let mut build = cc::Build::new();
    if let Some(dir) = env::var_os("SUBTTY_X264_INCLUDE") {
        build.include(dir);
    } else if env::var("HOST") != env::var("TARGET")
        || !std::path::Path::new("/usr/include/x264.h").exists()
    {
        return;
    }
    build.file("src/x264.c").compile("stream_x264");
    println!("cargo:rustc-link-lib=dl");
    println!("cargo:rustc-cfg=native_x264");
}
