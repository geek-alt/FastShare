"""Read-only, synchronized Android preservation reads. No command from input.

The field commands run in parallel. Each USB shell is started once. A request
is just an empty line; no input is evaluated. Every response includes both
device timestamps. Keep raw values in memory only. Any broken stream poisons
the entire reader. The provider also enforces its host-side collection limit.
A lab UID may be bound from LabVpnPolicy so the same synchronized request also
performs passive per-UID route lookups (no packets, no route changes).
"""
import ipaddress
import math
import re
import secrets
import shlex
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait

from direct_android_transport import validate_usb_serial

UID_ROUTE_DESTINATIONS = ("1.1.1.1", "208.67.222.222")
_LAB_UID_RE = re.compile(r"^[1-9][0-9]{4,8}$")
_UID_ROUTE_RE = re.compile(
    r"^(?P<dst>1\.1\.1\.1|208\.67\.222\.222) dev (?P<dev>tun[0-9]+) "
    r"table (?P<table>[1-9][0-9]*) src (?P<src>[0-9.]+) "
    r"uid (?P<uid>[1-9][0-9]{4,8})[ \t]*$"
)
_UID_ROUTE_CACHE_RE = re.compile(r"^ {4}cache[ \t]*$")


def validate_lab_uid(uid):
    """Return the canonical decimal lab UID or raise ValueError."""
    if isinstance(uid, bool) or not isinstance(uid, (int, str)):
        raise ValueError("invalid_lab_uid")
    text = str(uid)
    if not _LAB_UID_RE.fullmatch(text):
        raise ValueError("invalid_lab_uid")
    return text


def uid_routes_command(uid):
    """Fixed passive route lookups for the validated app UID (no packets)."""
    text = validate_lab_uid(uid)
    first, second = UID_ROUTE_DESTINATIONS
    return (f"ip -4 route get {first} uid {text} 2>&1 && "
            f"ip -4 route get {second} uid {text} 2>&1")


def parse_uid_routes(text, expected_uid=None):
    """Strictly parse both physical IPv4 route-get replies for one UID.

    Accepted shape per destination:
        <dst> dev tun0 table 1051 src 10.2.0.2 uid 10708 \n    cache
    Both destinations must resolve to the same tunnel device, table, source
    address and validated UID. Raises ValueError with a fixed code otherwise.
    """
    expected = validate_lab_uid(expected_uid) if expected_uid is not None else None
    if not isinstance(text, str) or not text.strip():
        raise ValueError("route_output_empty")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    if len(lines) != 2 * len(UID_ROUTE_DESTINATIONS):
        raise ValueError("route_output_malformed")
    records = []
    for index, destination in enumerate(UID_ROUTE_DESTINATIONS):
        route_line = lines[2 * index]
        cache_line = lines[2 * index + 1]
        match = _UID_ROUTE_RE.fullmatch(route_line)
        if match is None or match.group("dst") != destination:
            raise ValueError("route_output_malformed")
        if _UID_ROUTE_CACHE_RE.fullmatch(cache_line) is None:
            raise ValueError("route_output_malformed")
        try:
            ipaddress.IPv4Address(match.group("src"))
        except ValueError as exc:
            raise ValueError("route_output_malformed") from exc
        records.append(match.groupdict())
    uid = records[0]["uid"]
    if expected is not None and uid != expected:
        raise ValueError("route_output_uid_mismatch")
    identity = (uid, records[0]["dev"], records[0]["table"], records[0]["src"])
    if any((r["uid"], r["dev"], r["table"], r["src"]) != identity for r in records[1:]):
        raise ValueError("route_output_inconsistent")
    return {
        "status": "ok",
        "uid": uid,
        "interface": records[0]["dev"],
        "table": records[0]["table"],
        "source": records[0]["src"],
        "destinations": list(UID_ROUTE_DESTINATIONS),
    }


READS = {
    "connectivity": ("dumpsys connectivity | sed -n '/^Active default network:/p; "
                     "/^Current Networks:/{p; :next; n; /^[^[:space:]]/q; "
                     "/NetworkAgentInfo{/p; b next; }'"),
    "wifi_status": "cmd wifi status",
    "package": "dumpsys package com.fastshare.app.directlab | grep -E 'Package \\[com.fastshare.app.directlab\\]|runtime permissions:|android.permission.(ACCESS_LOCAL_NETWORK|NEARBY_WIFI_DEVICES):|User [0-9]+:'",
    "window": "dumpsys window displays | grep -E 'mCurrentFocus|mFocusedApp'",
    "location": "settings get secure location_mode",
    "routes": "ip -4 route show table all",
    "thermal": "dumpsys thermalservice",
    "tcp_ss": "ss -tan",
    # Shell builtins avoid two extra process launches on every observation.
    "mobile": ("for n in 1 2; do if [ \"$n\" = 2 ]; then echo @second; fi; "
               "while IFS= read -r line; do echo \"$line\"; done < /proc/net/dev; done"),
}


def script(name, marker, reads=None):
    commands = READS if reads is None else reads
    return (f'echo {marker}; while IFS= read -r trigger; do '
            'read a rest < /proc/uptime || exit 1; '
            f'{{ {commands[name]}; }} </dev/null || exit 2; '
            'read b rest < /proc/uptime || exit 3; '
            f'printf "\\n{marker} %s %s\\n" "$a" "$b"; done')


class PreservationStreams:
    def __init__(self, adb_path, serial, uid=None, *, policy=None):
        validate_usb_serial(serial)
        if policy is not None:
            policy_uid = getattr(policy, "uid", None)
            if uid is not None and validate_lab_uid(uid) != validate_lab_uid(policy_uid):
                raise ValueError("lab_uid_mismatch")
            uid = policy_uid
        elif uid is not None and not isinstance(uid, (int, str)) and hasattr(uid, "uid"):
            # Accept a LabVpnPolicy-compatible object positionally.
            uid = getattr(uid, "uid", None)
        self.uid = validate_lab_uid(uid) if uid is not None else None
        self.reads = dict(READS)
        if self.uid is not None:
            self.reads["uid_routes"] = uid_routes_command(self.uid)
        self.prefix = [adb_path, "-d", "-s", serial, "shell", "-T"]
        self.marker = secrets.token_hex(16)
        self.pool = ThreadPoolExecutor(max_workers=len(self.reads))
        self.streams = {}
        self.lock = threading.Lock()
        self.closed = False
        self.last = 0

    def __enter__(self):
        try:
            if subprocess.check_output(self.prefix + ["getprop ro.serialno"], timeout=3,
                                       text=True).strip() != self.prefix[3]:
                raise RuntimeError("device_changed")
            for name in self.reads:
                self.streams[name] = subprocess.Popen(
                    self.prefix + ["sh", "-c", shlex.quote(script(name, self.marker, self.reads))],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, encoding="utf-8", errors="replace")
            self._gather(lambda p: p.stdout.readline(128).strip() == self.marker, 4, ready=True)
            return self
        except BaseException:
            self.close()
            raise

    def _gather(self, fn, timeout, ready=False):
        jobs = {k: self.pool.submit(fn, p) for k, p in self.streams.items()}
        if wait(jobs.values(), timeout=timeout).not_done:
            raise TimeoutError("android_stream_timeout")
        values = {k: f.result() for k, f in jobs.items()}
        if set(values) != set(self.reads) or (ready and not all(values.values())):
            raise RuntimeError("android_stream_unavailable")
        return values

    def _read(self, p):
        chunks = []
        remaining = 512 * 1024
        while remaining > 0:
            line = p.stdout.readline(remaining)
            if not line:
                break
            if line.startswith(self.marker + " "):
                _, start, end = line.strip().split()
                start, end = float(start), float(end)
                if not (0 < start <= end and math.isfinite(end)):
                    break
                return start, end, "".join(chunks)
            chunks.append(line)
            remaining -= len(line)
        raise RuntimeError("android_invalid_frame")

    def __call__(self):
        with self.lock:
            if self.closed:
                raise RuntimeError("android_reader_closed")
            try:
                begin = time.perf_counter()
                for stream in self.streams.values():
                    stream.stdin.write("\n")
                    stream.stdin.flush()
                frame = self._gather(self._read, .4)
                start = min(v[0] for v in frame.values())
                end = max(v[1] for v in frame.values())
                if (start <= self.last or end-start > .100001 or time.perf_counter()-begin > .1):
                    raise RuntimeError("android_collection_too_slow")
                self.last = start
                data = {k: v[2] for k, v in frame.items()}
                data["net_dev_1"], data["net_dev_2"] = data.pop("mobile").split("\n@second\n")
                return data
            except BaseException:
                self.close()
                raise

    def close(self):
        if self.closed:
            return
        self.closed = True
        for p in self.streams.values():
            if p.poll() is None:
                p.terminate()
        for p in self.streams.values():
            try:
                p.wait(timeout=.3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=.3)
        self.pool.shutdown(wait=True, cancel_futures=True)
        for p in self.streams.values():
            p.stdin.close()
            p.stdout.close()

    def __exit__(self, *exc):
        self.close()