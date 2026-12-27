"""Exercise the Linux screen helper on private Xvfb displays only."""
import json
import os
import signal
import struct
import subprocess as sp
import sys
import tempfile
import time


binary = os.environ.get("SUBTTY_BIN", "subtty")


def permissions(**env):
    return json.loads(sp.check_output([binary, "screen", "permissions", "--json"],
                                      env={**os.environ, **env}))


def request(op, **params):
    data = json.dumps(dict(op=op, **params)).encode()
    return struct.pack(">BI", 0x30, len(data)) + data


def call(op, **params):
    out = sp.check_output([binary, "screen-helper"], input=request(op, **params), timeout=5)
    kind, size = struct.unpack(">BI", out[:5])
    assert kind == 0x31 and size == len(out) - 5
    return json.loads(out[5:])


def frame(pipe, expected):
    while True:
        header = pipe.read(5)
        kind, size = struct.unpack(">BI", header)
        data = pipe.read(size)
        if kind == 0x31:
            assert json.loads(data).get("unchanged"), data
            continue
        assert kind == 0x32
        w, h, rw, rh, n = struct.unpack(">5H", data[:10])
        assert (w, h, rw, rh) == expected, (w, h, rw, rh)
        assert data[10+n:12+n] == b"\xff\xd8"
        return json.loads(data[10:10+n]), header + data


def stream(scale, expected):
    with sp.Popen([binary, "screen-helper"], stdin=sp.PIPE, stdout=sp.PIPE) as p:
        try:
            p.stdin.write(request("stream", fps=25, quality=90, adaptive=True,
                                  scale=scale, tiles=True))
            p.stdin.flush()
            meta, first = frame(p.stdout, expected)
            assert not meta.get("tiles")
            if scale == 1 and expected[0] == 801:
                return
            time.sleep(.35)  # allow the damage stream to enter its idle wait
            with tempfile.TemporaryFile() as events, sp.Popen(
                ["stdbuf", "-oL", "xev", "-geometry", "320x240+40+40",
                 "-name", "SubttyProbe"], stdout=events
            ) as window:
                try:
                    patch, second = frame(p.stdout, expected)
                    if meta.get("linux", {}).get("damage"):
                        info = patch["linux"]
                        assert info["partial"], patch
                        if not os.getenv("SUBTTY_DISABLE_XEVENTS"):
                            assert info["event_waits"] and info["damage_wakes"], patch
                        else:
                            assert not info["event_waits"]
                        if scale == .75:
                            assert info["partial_scale"] == (not os.getenv("SUBTTY_DISABLE_DIRTY_SCALE")), patch
                    assert patch["tiles"]["base"] == meta["sequence"], patch
                    print(expected, "full / patch bytes", len(first), len(second))
                    assert "SubttyProbe" in str(call("windows"))
                    x = int(100 * scale)
                    assert call("click", x=x, y=x, space_w=expected[0], space_h=expected[1])["ok"]
                    assert call("drag", x1=100, y1=100, x2=160, y2=140)["ok"]
                    assert call("scroll", delta=-1)["ok"]
                    assert call("type", text="Abf!9")["ok"]
                    assert call("key", combo="ctrl+f")["ok"]
                    assert not call("type", text="Q汉")["ok"]
                    time.sleep(.1)
                    log = os.pread(events.fileno(), 65536, 0).decode()
                    for marker in ("root:(100,100)", "button 1", "root:(160,140)",
                                   "button 5", ", A)", ", b)",
                                   ", f)", ", exclam)", ", 9)", ", Control_L)"):
                        assert marker in log, (marker, log[-900:])
                    assert ", Q)" not in log
                finally:
                    window.terminate()
        finally:
            p.terminate()


def cursor_update(w,h):
    # Move on an otherwise untouched desktop. Both the previous and current
    # pointer tiles must be delivered, even without a drawable damage event.
    with sp.Popen([binary, "screen-helper"], stdin=sp.PIPE, stdout=sp.PIPE) as p:
        try:
            assert call("move", x=64, y=64)["ok"]
            p.stdin.write(request("stream", fps=20, quality=90, adaptive=False,
                                  scale=1, tiles=True))
            p.stdin.flush()
            meta, _ = frame(p.stdout, (w,h,w,h))
            assert meta["linux"]["cursor"]
            assert call("move", x=320, y=64)["ok"]
            patch, _ = frame(p.stdout, (w,h,w,h))
            assert {0,2}.issubset(patch["tiles"]["ids"]), patch
            if meta["linux"]["damage"]:
                assert patch["linux"]["partial"]
        finally:
            p.terminate()


def check_display(mode, disabled):
    signal.alarm(20)
    w, h, _ = map(int, mode.split("x"))
    ready = permissions()
    assert ready["capture_ready"] and ready["display_pixels"] == [w, h], ready
    assert not permissions(XDG_SESSION_TYPE="wayland")["capture_ready"]
    for name in disabled:
        assert not ready["extensions"][name], ready
    if w == 800:
        assert not ready["input_ready"] and not call("key", combo="f")["ok"]
    else:
        assert ready["input_ready"]
        sp.check_call(["xsetroot", "-solid", "#2266aa"])
        if ready["extensions"]["cursor"] and w==1920:
            cursor_update(w,h)
        stream(1, (w, h, w, h))
        if w == 1920:
            stream(.75, (1440, 810, w, h))
    print(mode, ready["extensions"], "passed")



if __name__ == "__main__":
    # Never send test input to the caller's desktop.
    runner = "import runpy,sys; runpy.run_path(sys.argv[1])['check_display'](sys.argv[2],sys.argv[3:])"

    env = dict(os.environ, XDG_SESSION_TYPE="x11")
    env.pop("SUBTTY_SCREEN_STUB", None)
    for mode, extra, disabled in [
        ("1920x1080x24", "", []),
        ("801x601x16", "", []),
        ("800x600x24", "-extension XTEST", []),
        ("1920x1080x24", "-extension MIT-SHM", ["shm"]),
        ("1920x1080x24", "-extension DAMAGE", ["damage"]),
        ("1920x1080x24", "-extension DAMAGE", ["cursor","damage"]),
        ("1920x1080x24", "-extension MIT-SHM -extension DAMAGE", ["shm","cursor","damage"]),
    ]:
        # Ubuntu Xvfb itself can abort without XFIXES. Exercise the client
        # fallback with cursor and damage disabled on a working server.
        run_env = env.copy()
        if "cursor" in disabled:
            run_env["SUBTTY_DISABLE_XFIXES"] = "1"
        sp.run(["xvfb-run", "-a", "-s", f"-noreset -screen 0 {mode} {extra}",
                sys.executable, "-c", runner, __file__, mode, *disabled],
               check=True, env=run_env, timeout=30)
