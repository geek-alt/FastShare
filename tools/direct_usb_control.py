"""One physical USB control, never a Wi-Fi Direct performance test. Run at repo root."""
import hashlib
import os
import re
import secrets
import subprocess as sp
import sys
from pathlib import Path


def main(serial):
    adb = [str(Path(os.environ["ANDROID_HOME"], "platform-tools/adb.exe")), "-s", serial]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", serial):
        raise ValueError("use a USB serial")

    def run(*args):
        return sp.check_output([*adb, *args], text=True, timeout=15).strip()

    if run("get-state") != "device" or run("shell", "getprop", "ro.serialno") != serial:
        raise ValueError("unexpected device")
    session = secrets.token_hex(16)
    path = "/data/local/tmp/fs-control-" + session
    port = None
    children = []

    def start(args):
        p = sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        children.append(p)
        pin, remote = p.stdout.readline().strip().split()
        if not re.fullmatch("[0-9a-f]{64}", pin) or not remote.isdecimal():
            raise ValueError("invalid control greeting")
        return p, pin, int(remote)

    try:
        run("push", "target/aarch64-linux-android/release/examples/direct_control", path)
        run("shell", "chmod", "700", path)
        phone, a, remote = start([*adb, "shell", "-T", "timeout", "20", path])
        if not 1024 <= remote <= 65535:
            raise ValueError("bad phone port")
        port = int(run("forward", "--no-rebind", "tcp:0", f"tcp:{remote}"))
        pc, b, _ = start(["target/release/examples/direct_control.exe", str(port)])
        for p, pin in [(phone, b), (pc, a)]:
            p.stdin.write(f"{pin} {session}\n")
            p.stdin.flush()

        digest = hashlib.sha256(b"FastShare diagnostic v1" + bytes.fromhex(session))
        for direction in ("windows_to_android", "android_to_windows"):
            seed = hashlib.sha256(f"{session}:{direction}".encode()).digest()
            digest.update(seed * 2048)
        for p in (phone, pc):
            reply, _ = p.communicate(timeout=10)
            if p.returncode or reply.strip() != "OK " + digest.hexdigest():
                raise RuntimeError("control transcript failed")
        print("PASS USB loopback: temporary mutual TLS pins, 65536 bytes each way, independent digest")
    finally:
        for p in children:
            if p.poll() is None:
                p.kill()
                p.wait()
        try:
            if port and f"{serial} tcp:{port} tcp:{remote}" in run("forward", "--list").splitlines():
                run("forward", "--remove", f"tcp:{port}")
        finally:
            run("shell", "rm", "-f", path)


if __name__ == "__main__":
    main(sys.argv[1])