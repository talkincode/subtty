#!/usr/bin/env python3
"""Measure an established POSIX PTY, e.g. test-lite-pty.py subtty -H lab connect --timeout 12."""
import json
import math
import os
import select
import statistics
import subprocess
import sys
import time


def probe(command):
    # The expected numeric suffix never occurs in the echoed command.
    samples = []
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            for i in range(33):
                time.sleep(0.10)
                start = time.monotonic()
                proc.stdin.write(f"echo measured_$((70000+{i}))\r".encode())
                proc.stdin.flush()
                reply = bytearray()
                marker = f"measured_{70000 + i}".encode()
                while marker not in reply:
                    remaining = start + 4 - time.monotonic()
                    if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                        raise TimeoutError("no PTY response")
                    data = os.read(proc.stdout.fileno(), 4096)
                    if not data or len(reply) > 65536:
                        raise RuntimeError("unexpected terminal output")
                    reply.extend(data)
                if i >= 3:
                    samples.append(round(1000 * (time.monotonic() - start), 3))
            proc.communicate(b"exit\r", timeout=5)
            if proc.returncode:
                raise RuntimeError("terminal exited unsuccessfully")
        finally:
            if proc.poll() is None:
                proc.kill()
    return dict(p50_ms=statistics.median(samples),
                p95_ms=sorted(samples)[math.ceil(.95 * len(samples)) - 1],
                max_ms=max(samples), samples_ms=samples)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    print(json.dumps(probe(sys.argv[1:])))
