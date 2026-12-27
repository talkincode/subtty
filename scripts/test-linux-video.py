"""Private Xvfb test for AVC framing, JPEG restoration and encoder fallback."""
import json
import os
import signal
import struct
import subprocess as sp
import sys


def read(pipe):
    while True:
        kind, size = struct.unpack(">BI", pipe.read(5))
        data = pipe.read(size)
        if kind == 0x31:
            assert json.loads(data).get("unchanged"), data
            continue
        assert kind == 0x32
        n = struct.unpack(">H", data[8:10])[0]
        return json.loads(data[10:10+n]), data[10+n:]


def trial(binary, software, video, scale=1, legacy=False):
    env = dict(os.environ, SUBTTY_DISABLE_VAAPI="1")
    if legacy:
        env.update(SUBTTY_DISABLE_YUV="1", SUBTTY_DISABLE_SIMD_SCALE="1",
                   SUBTTY_DISABLE_IDLE_BACKOFF="1")
    if not software:
        env["SUBTTY_DISABLE_X264"] = "1"
    with sp.Popen([binary, "screen-helper"], stdin=sp.PIPE, stdout=sp.PIPE, env=env) as p:
        try:
            req = json.dumps(dict(op="stream", fps=25, quality=90, adaptive=True,
                                  scale=scale, tiles=True, h264=video)).encode()
            p.stdin.write(struct.pack(">BI", 0x30, len(req)) + req)
            p.stdin.flush()
            first, _ = read(p.stdout)
            assert first["codec"] == "jpeg"
            for _ in range(2):
                encoded = bytearray()
                for color in ["red", "green", "blue"]:
                    sp.check_call(["xsetroot", "-solid", color])
                    meta, data = read(p.stdout)
                    if software and video:
                        expected = os.getenv("SUBTTY_TEST_ENCODER")
                        if legacy or env.get("SUBTTY_DISABLE_INPROCESS"):
                            expected = "libx264"
                        assert meta["encoder"] in ("libx264", "x264-inprocess"), meta
                        if expected:
                            assert meta["encoder"] == expected, meta
                        if meta["encoder"] == "x264-inprocess":
                            assert meta["timing_us"]["write"] == 0
                        assert meta["key"] or encoded
                        assert "output" in meta["timing_us"]
                        assert meta["linux"]["i420"] == (not legacy)
                        assert meta["linux"]["resized"] == (scale < 1 and not legacy)
                        encoded.extend(data)
                    else:
                        assert meta["codec"] == "jpeg" and data.startswith(b"\xff\xd8")
                        assert meta["linux"]["avc_failed"] == video
                restored, _ = read(p.stdout)
                assert restored["codec"] == "jpeg" and not restored["tiles"]
                assert restored["quality"] == 90
                if encoded:
                    decoded = sp.check_output(["/usr/bin/ffmpeg", "-v", "error", "-xerror",
                                              "-f", "h264", "-i", "-", "-vf", "scale=1:1", "-pix_fmt", "rgb24",
                                              "-f", "rawvideo", "-"],
                                             input=encoded, timeout=5)
                    assert len(decoded) == 9
                    for index in range(3):
                        pixel = decoded[3*index:3*index+3]
                        assert pixel[index] >= 110 and sum(pixel) - pixel[index] < 35, pixel
            print("x264 enabled", software, "AVC requested", video, "scale", scale, "legacy", legacy, "passed")
        finally:
            p.terminate()


def check():
    signal.alarm(30)
    for legacy in (False, True):
        trial(os.environ.get("SUBTTY_BIN", "subtty"), True, True, 0.75, legacy)
    for sw, avc in [(True, True), (False, True), (True, False)]:
        trial(os.environ.get("SUBTTY_BIN", "subtty"), sw, avc)


if __name__ == "__main__":
    runner = "import runpy,sys; runpy.run_path(sys.argv[1])['check']()"
    sp.run(["xvfb-run", "-a", "-s", "-noreset -screen 0 800x600x24",
            sys.executable, "-c", runner, __file__], check=True, timeout=40,
           env=dict(os.environ, XDG_SESSION_TYPE="x11"))
