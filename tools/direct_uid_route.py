"""Read-only UID route cross-check over USB. Never grants a Direct lease.

Checks the kernel's unforced route for a proposed peer and both halves of
IPv4 internet space. No packets, sockets, route changes or VPN exemptions.
The application must still check its own socket and active VPN network.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path

PACKAGE = "com.fastshare.app.directlab"
INTERNET = ("1.1.1.1", "208.67.222.222")


def classify(text, peer):
    lines = text.strip().splitlines()
    if len(lines) != 4 or not re.fullmatch(r"[1-9][0-9]{4,8}", lines[0]):
        raise ValueError("invalid UID response")
    interfaces = []
    for destination, line in zip((*INTERNET, peer), lines[1:]):
        match = re.fullmatch(
            re.escape(destination) + r" dev ([\w.-]+)(?: table ([\w.-]+))?"
            r" src ([0-9.]+) uid " + lines[0] + r"(?:\s+\\\s+cache)?\s*", line)
        if not match:
            raise ValueError("unexpected route response")
        ipaddress.IPv4Address(match[3])
        interfaces.append(match.groups())
    if interfaces[0] != interfaces[1] or not re.fullmatch(r"tun[0-9]+", interfaces[0][0]):
        return "internet_tunnel_unconfirmed"
    if interfaces[2][0] == interfaces[0][0]:
        return "peer_uses_internet_tunnel"
    return "different_interface_requires_live_verification"


def inspect(serial, peer):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", serial) or serial.startswith("emulator-"):
        raise ValueError("USB serial required")
    address = ipaddress.IPv4Address(peer)
    if not any(address in ipaddress.ip_network(n)
               for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("RFC1918 peer required")
    adb = [str(Path(os.environ["ANDROID_HOME"], "platform-tools/adb.exe")), "-s", serial]
    def shell(command):
        return subprocess.check_output([*adb, "shell", command], text=True,
                                       timeout=4, stderr=subprocess.DEVNULL).strip()
    if shell("getprop ro.serialno") != serial:
        raise ValueError("device mismatch")
    # `ip` runs as shell so netlink is readable. Specify the exact app UID on
    # every lookup; no route request supplies a source, fwmark or interface.
    command = (f"u=$(run-as {PACKAGE} id -u) || exit 1; echo \"$u\"; "
               f"for ip in {' '.join(INTERNET)} {address}; do "
               'ip -o -4 route get "$ip" uid "$u" || exit 1; done')
    return classify(shell(command), str(address))


if __name__ == "__main__":
    try:
        result = inspect(*sys.argv[1:])
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        result = "unknown"
    print(json.dumps({"uid_route": result, "payload_authorized": False}))
    sys.exit(0 if result == "different_interface_requires_live_verification" else 1)