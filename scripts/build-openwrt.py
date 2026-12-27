#!/usr/bin/env python3
"""Produce deterministic opkg IPKs from the musl Lite release assets."""
import gzip
import hashlib
import io
import re
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "packaging/openwrt"
VERSION = re.search(r'^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(), re.M)[1]
DIST = ROOT / "dist" / ("v" + VERSION)


def archive(entries):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for path, content, mode in entries:
            entry = tarfile.TarInfo("./" + path)
            entry.size = len(content)
            entry.mode = mode
            tar.addfile(entry, io.BytesIO(content))
    return gzip.compress(stream.getvalue(), mtime=0)


def package(binary, arch, version, init):
    control = f"""Package: subtty-lite
Version: {version}-1
Architecture: {arch}
Depends: libc, procd, uci
Section: net
Priority: optional
Maintainer: subtty contributors
Description: Headless subtty agent for OpenWrt
"""
    meta = [("control", control.encode(), 0o644),
            ("conffiles", b"/etc/config/subtty\n", 0o644)]
    for action in ("postinst", "prerm"):
        script = ('#!/bin/sh\n. "${IPKG_INSTROOT}/lib/functions.sh"\n'
                  f'default_{action} "$0" "$@"\n')
        meta.append((action, script.encode(), 0o755))
    files = [("etc/config/subtty", (FILES / "subtty.config").read_bytes(), 0o600),
             ("etc/init.d/subtty", init, 0o755),
             ("usr/bin/subtty-lite", binary, 0o755)]
    return archive([("debian-binary", b"2.0\n", 0o644),
                    ("control.tar.gz", archive(meta), 0o644),
                    ("data.tar.gz", archive(files), 0o644)])


if __name__ == "__main__":
    out = DIST / "openwrt"
    out.mkdir(parents=True, exist_ok=True)
    sums = []
    for cpu, arch in (("arm64", "aarch64_generic"), ("amd64", "x86_64"),
                      ("armv7hf", "arm_cortex-a15_neon-vfpv4")):
        binary = DIST / "lite" / f"subtty-lite-v{VERSION}-linux-{cpu}-musl"
        pkg = package(binary.read_bytes(), arch, VERSION, (FILES / "subtty.init").read_bytes())
        path = out / f"subtty-lite_{VERSION}-1_{arch}.ipk"
        path.write_bytes(pkg)
        sums.append(f"{hashlib.sha256(pkg).hexdigest()}  {path.name}\n")
        print(path, len(pkg))
    (out / "SHA256SUMS.txt").write_text("".join(sums))
