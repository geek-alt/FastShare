#!/usr/bin/env python3
"""Read-only host-side ADB continuity observer for stock OnePlus (Android 17).

This tool samples only telemetry that Android already publishes. It never
changes Wi-Fi association, routes, radios or interfaces, never runs a probe,
and never sends traffic of its own. Every device command is an allowlisted,
read-only adb -s <serial> shell ... invocation with an explicit serial.

Commands used (all read-only, all invoked as an argv list, never a host shell;
the only shell syntax sent to the device is two fixed, non-interpolated grep
filters over dumpsys wifi so unrelated diagnostics are not collected):

  dumpsys wifi | grep -m 1 mDebugChipsInfo:
                                 HAL advertised Wi-Fi concurrency combinations;
                                 only the target mDebugChipsInfo line is read
  dumpsys wifi | grep -m 1 Permission.Denial
                                 fixed fallback probe used only when the HAL
                                 line is absent, so a direct dump permission
                                 denial is still reported as permission_denied
  cmd wifi status                frequency, supplicant state, TX lost/retry counters
  dumpsys connectivity           active/default Wi-Fi validation, VPN underlays
  cat /proc/net/dev              cellular interface byte counters
  cat /proc/stat                 aggregate CPU jiffies
  cat /proc/loadavg              load averages
  cat /proc/meminfo              memory totals/availability
  dumpsys thermalservice         thermal status and temperature zones

Output is redacted JSONL appended to --output (one record per sample):

  phase "initial"       baseline sample at t=0
  phase "observation"   intermediate samples
  phase "final"         last sample (window elapsed, interrupted or adb missing)

Each record carries a random run_id, a sequence number, elapsed seconds, a UTC
timestamp, a per-source status, capture_status/sources_failed, and the parsed
subsystems: wifi (with tx_deltas), hal, connectivity, cellular (with delta),
cpu, memory and thermal. Deltas are computed by the observer between adjacent
samples; the initial record is the baseline. A failed sample makes the next
delta "unknown" instead of silently spanning the gap.

Privacy and honesty rules:

  * The serial is never written to JSONL, stdout or stderr.
  * SSIDs, BSSIDs, MACs, IPs, routes, DNS servers, VPN package names and raw
    dumpsys/proc output are never logged. The BSSID is reduced to a keyed
    HMAC-SHA256 hash with a fresh random per-run key (32 hex digits); only the
    hash is stored, so it is ephemeral across runs.
  * Cellular byte counters are device-wide. Denied/unreadable counters are
    reported as unknown (null deltas), counter resets and interface-set changes
    yield unknown deltas, and any growth is explicitly flagged as ambiguous:
    it may be unrelated traffic or offload and is not attributable to any app.
  * Wi-Fi TX lost/retried counters come from cmd wifi status and are
    device/driver link-layer counters, also not attributable to one app.
  * HAL combinations are static advertised capabilities, not a guarantee that
    a combination is currently usable or active. The stock OnePlus command
    ignores the mDebugChipsInfo argument and prints all of dumpsys wifi, which
    can contain unrelated denial diagnostics; the observer therefore uses a
    fixed grep filter, and the parser also extracts mDebugChipsInfo line(s)
    before scanning for denial. A genuine denial of the direct dump (with no
    HAL line) is still reported as permission_denied.

Exit codes: 0 = capture completed and at least one source produced usable
telemetry (partial source failures are recorded in the JSONL); 1 = no usable
telemetry or output failure; 2 = invalid usage/serial; 130 = interrupted.

Usage (Windows cmd / PowerShell examples):

  python tools/android_continuity.py --serial <SERIAL> --seconds 60 ^
      --interval 5 --output measurements/continuity.jsonl

  python tools/android_continuity.py --serial <SERIAL> --seconds 30 ^
      --interval 2 --output measurements/continuity.jsonl --adb adb ^
      --command-timeout 10

The output file is opened in append mode; existing records are preserved.
Tests (mock ADB only, no device access):

  python tools/test_android_continuity.py -v
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Iterable

SCHEMA = "android-continuity/1"

# ---------------------------------------------------------------------------
# Read-only command surface
# ---------------------------------------------------------------------------

# Stock OnePlus dumpsys wifi ignores the mDebugChipsInfo argument and emits the
# whole (large) dump, which may contain unrelated denial diagnostics. These two
# fixed, read-only shell filters are the only shell syntax the runner allows:
# the first returns just the target HAL line; the second is a denial-only probe
# used when that line is absent. Nothing user-controlled is ever interpolated.
CMD_HAL = ("dumpsys wifi | grep -m 1 mDebugChipsInfo:",)
CMD_HAL_DENIAL_CHECK = ("dumpsys wifi | grep -m 1 Permission.Denial",)
# Kept allowlisted as a read-only diagnostic query; the observer uses the
# filtered command above so unrelated logs never leave the device.
CMD_HAL_DIRECT = ("dumpsys", "wifi", "mDebugChipsInfo")
CMD_WIFI_STATUS = ("cmd", "wifi", "status")
CMD_CONNECTIVITY = ("dumpsys", "connectivity")
CMD_PROC_NET_DEV = ("cat", "/proc/net/dev")
CMD_PROC_STAT = ("cat", "/proc/stat")
CMD_PROC_LOADAVG = ("cat", "/proc/loadavg")
CMD_PROC_MEMINFO = ("cat", "/proc/meminfo")
CMD_THERMAL = ("dumpsys", "thermalservice")

# The runner refuses anything outside this set. No routing, association,
# radio, probe or user-controlled shell command can pass through.
ALLOWED_REMOTE_COMMANDS = frozenset(
    {
        CMD_HAL,
        CMD_HAL_DENIAL_CHECK,
        CMD_HAL_DIRECT,
        CMD_WIFI_STATUS,
        CMD_CONNECTIVITY,
        CMD_PROC_NET_DEV,
        CMD_PROC_STAT,
        CMD_PROC_LOADAVG,
        CMD_PROC_MEMINFO,
        CMD_THERMAL,
    }
)

_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_PERMISSION_RE = re.compile(
    r"Permission Denial|Permission denied|Operation not permitted|SecurityException",
    re.IGNORECASE,
)
_UNAVAILABLE_RE = re.compile(
    r"Can't find service|Unknown service|Unknown command|Unknown option|Unknown argument",
    re.IGNORECASE,
)

FAILURE_STATUSES = frozenset(
    {
        "timeout",
        "no_response",
        "adb_not_found",
        "permission_denied",
        "unavailable",
        "empty",
        "command_failed",
        "os_error",
        "runner_error",
        "parse_error",
        "unrecognized",
    }
)


class CommandResult:
    """Result of one allowlisted read-only ADB shell command."""

    __slots__ = ("status", "stdout", "returncode")

    def __init__(self, status: str, stdout: str = "", returncode: int | None = None):
        self.status = status
        self.stdout = stdout
        self.returncode = returncode

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def __repr__(self) -> str:  # never include stdout or argv (may contain serial)
        return f"CommandResult(status={self.status!r}, returncode={self.returncode!r})"


def _as_text(value: Any) -> str | None:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return None


class AdbRunner:
    """Runs allowlisted read-only remote commands through an explicit serial.

    call is an injectable transport with signature call(argv, timeout).
    It may return a CompletedProcess-like object, a (returncode, stdout,
    stderr) tuple, or None for "no callback / no response". Exceptions
    are mapped to short status tokens; exception text is never logged.
    """

    def __init__(
        self,
        serial: str,
        adb: str = "adb",
        command_timeout_s: float = 10.0,
        call: Callable[[list[str], float], Any] | None = None,
    ):
        if (
            not isinstance(serial, str)
            or not _SERIAL_RE.match(serial)
            or serial.startswith("-")
        ):
            raise ValueError(
                "serial must be an explicit value using only letters, digits, "
                "'.', '_', ':' or '-' (max 128 chars)"
            )
        if not isinstance(adb, str) or not adb:
            raise ValueError("adb executable must be a non-empty string")
        timeout = float(command_timeout_s)
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("command timeout must be a positive finite number")
        self.adb = adb
        self.command_timeout_s = timeout
        self._serial = serial
        self._call = call or self._default_call

    def __repr__(self) -> str:
        return f"AdbRunner(adb={self.adb!r}, serial=<redacted>)"

    @staticmethod
    def _default_call(argv: list[str], timeout: float) -> subprocess.CompletedProcess:
        kwargs: dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "stdin": subprocess.DEVNULL,
            "timeout": timeout,
            "check": False,
        }
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if flags and os.name == "nt":
            kwargs["creationflags"] = flags
        return subprocess.run(argv, **kwargs)

    def run(self, remote_args: Iterable[str], timeout: float | None = None) -> CommandResult:
        remote = tuple(remote_args)
        if remote not in ALLOWED_REMOTE_COMMANDS:
            raise ValueError("refusing non-allowlisted or mutating remote command")
        argv = [self.adb, "-s", self._serial, "shell", *remote]
        wait = self.command_timeout_s if timeout is None else float(timeout)
        try:
            raw = self._call(argv, wait)
        except subprocess.TimeoutExpired:
            return CommandResult("timeout")
        except TimeoutError:
            return CommandResult("timeout")
        except FileNotFoundError:
            return CommandResult("adb_not_found")
        except PermissionError:
            return CommandResult("permission_denied")
        except OSError:
            return CommandResult("os_error")
        except Exception:
            return CommandResult("runner_error")
        return self._classify(raw)

    @staticmethod
    def _classify(raw: Any) -> CommandResult:
        if raw is None:
            # The transport returned without invoking/completing any response.
            return CommandResult("no_response")
        if isinstance(raw, (tuple, list)) and len(raw) == 3:
            rc, out_raw, err_raw = raw
        else:
            rc = getattr(raw, "returncode", None)
            out_raw = getattr(raw, "stdout", "")
            err_raw = getattr(raw, "stderr", "")
        if not isinstance(rc, int):
            return CommandResult("runner_error")
        out = _as_text(out_raw)
        err = _as_text(err_raw)
        if out is None or err is None:
            return CommandResult("runner_error", returncode=rc)
        combined = out + "\n" + err
        if rc != 0:
            if _PERMISSION_RE.search(combined):
                status = "permission_denied"
            elif _UNAVAILABLE_RE.search(combined):
                status = "unavailable"
            else:
                status = "command_failed"
            return CommandResult(status, out, rc)
        if _PERMISSION_RE.search(out):
            # Keep stdout in memory only: the HAL parser extracts a target line
            # before treating mixed unrelated denial text as a real denial.
            return CommandResult("permission_denied", out, rc)
        if _UNAVAILABLE_RE.search(out):
            return CommandResult("unavailable", out, rc)
        if not out.strip():
            return CommandResult("empty", out, rc)
        return CommandResult("ok", out, rc)


# ---------------------------------------------------------------------------
# Small parsing helpers
# ---------------------------------------------------------------------------


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _find_balanced(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return the index of the matching close delimiter, or -1."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != open_ch:
        return -1
    depth = 0
    in_str = False
    escape = False
    for i in range(open_idx, len(text)):
        c = text[i]
        if in_str:
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    escape = False
    for c in text:
        if in_str:
            cur.append(c)
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
            cur.append(c)
        elif c in "{[(":
            depth += 1
            cur.append(c)
        elif c in "}])":
            depth -= 1
            cur.append(c)
        elif c == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    parts.append("".join(cur))
    return parts


def _parse_bool(text: str) -> bool | None:
    low = text.strip().lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return None


# ---------------------------------------------------------------------------
# Wi-Fi status (cmd wifi status) and ephemeral BSSID hash
# ---------------------------------------------------------------------------


def ephemeral_bssid_hash(bssid: str | None, key: bytes) -> str | None:
    """Return a keyed hash of a BSSID, or None for absent/placeholder values."""
    if not bssid or not isinstance(key, (bytes, bytearray)) or not key:
        return None
    norm = bssid.strip().lower().replace("-", ":")
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", norm):
        return None
    if norm in ("00:00:00:00:00:00", "02:00:00:00:00:00"):
        return None
    digest = hmac.new(bytes(key), norm.encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return "hmac-sha256:" + digest


def _frequency_band(mhz: int | None) -> str | None:
    if mhz is None:
        return None
    if 2400 <= mhz <= 2500:
        return "2.4GHz"
    if 4900 <= mhz <= 5895:
        return "5GHz"
    if 5925 <= mhz <= 7125:
        return "6GHz"
    return "other"


def _wifi_base(status: str) -> dict[str, Any]:
    return {
        "status": status,
        "enabled": None,
        "connected": None,
        "frequency_mhz": None,
        "band": None,
        "bssid_hash": None,
        "bssid_hash_ephemeral": True,
        "supplicant_state": None,
        "tx": {
            "lost_packets": None,
            "retried_packets": None,
            "successful_packets": None,
        },
    }


def parse_wifi_status(text: str, *, bssid_key: bytes) -> dict[str, Any]:
    """Parse cmd wifi status output without retaining identifying fields."""
    out = _wifi_base("ok")
    if not isinstance(text, str) or not text.strip():
        out["status"] = "empty"
        return out
    norm = _normalize_newlines(text)
    if _PERMISSION_RE.search(norm):
        out["status"] = "permission_denied"
        return out
    if _UNAVAILABLE_RE.search(norm):
        out["status"] = "unavailable"
        return out

    enabled_m = re.search(r"^\s*Wifi is (enabled|disabled)\b", norm, re.M | re.I)
    enabled = None
    if enabled_m:
        enabled = enabled_m.group(1).lower() == "enabled"
    if enabled is False:
        out["enabled"] = False
        out["connected"] = False
        return out

    connected_claim = re.search(r"^\s*Wifi is connected to\b", norm, re.M | re.I) is not None
    not_connected_claim = re.search(r"^\s*Wifi is not connected\b", norm, re.M | re.I) is not None
    states = [s.upper() for s in re.findall(r"Supplicant state:\s*([A-Za-z_]+)", norm)]
    state = states[-1] if states else None
    recognized = (
        enabled_m is not None
        or connected_claim
        or not_connected_claim
        or state is not None
        or "WifiInfo:" in norm
    )
    if not recognized:
        out["status"] = "unrecognized"
        return out

    if connected_claim:
        connected: bool | None = True
    elif not_connected_claim:
        connected = False
    elif state is not None:
        connected = state == "COMPLETED"
    else:
        connected = None

    out["enabled"] = enabled if enabled is not None else (True if connected is True else None)
    out["connected"] = connected
    out["supplicant_state"] = state if state and re.fullmatch(r"[A-Z_]{1,32}", state) else None
    if connected is not True:
        return out

    freq_m = re.search(r"\bFrequency:\s*(-?\d+)\s*MHz", norm) or re.search(
        r"\bFrequency:\s*(-?\d+)\b", norm
    )
    freq: int | None = None
    if freq_m:
        value = int(freq_m.group(1))
        if 0 < value < 100000:
            freq = value
    out["frequency_mhz"] = freq
    out["band"] = _frequency_band(freq)

    bssid_m = re.search(r"\bBSSID:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b", norm)
    out["bssid_hash"] = ephemeral_bssid_hash(bssid_m.group(1), bssid_key) if bssid_m else None

    for field, name in (
        ("lost_packets", "lostTxPackets"),
        ("retried_packets", "retriedTxPackets"),
        ("successful_packets", "successfulTxPackets"),
    ):
        matches = re.findall(r"\b" + name + r":\s*(\d+)\b", norm)
        if matches:
            out["tx"][field] = int(matches[-1])
    return out


def _wifi_deltas(
    prev: dict[str, Any] | None, cur: dict[str, Any], phase: str
) -> dict[str, Any]:
    delta: dict[str, Any] = {
        "status": "unknown",
        "lost_packets": None,
        "retried_packets": None,
        "successful_packets": None,
        "bssid_changed": None,
        "reset_fields": [],
        "reason": None,
    }
    if prev is not None:
        prev_hash = prev.get("bssid_hash")
        cur_hash = cur.get("bssid_hash")
        if prev_hash is not None and cur_hash is not None:
            delta["bssid_changed"] = prev_hash != cur_hash
    if phase == "initial":
        delta["status"] = "baseline"
        return delta
    if prev is None:
        delta["reason"] = "previous_unavailable"
        return delta
    if cur.get("status") != "ok":
        delta["reason"] = "current_unavailable"
        return delta
    if prev.get("status") != "ok":
        delta["reason"] = "previous_unavailable"
        return delta
    if cur.get("connected") is not True:
        delta["reason"] = "not_connected"
        return delta
    if prev.get("connected") is not True:
        delta["reason"] = "previous_not_connected"
        return delta

    resets: list[str] = []
    computed = 0
    prev_tx = prev.get("tx") or {}
    cur_tx = cur.get("tx") or {}
    for field in ("lost_packets", "retried_packets", "successful_packets"):
        pv, cv = prev_tx.get(field), cur_tx.get(field)
        if pv is None or cv is None:
            continue
        if cv < pv:
            resets.append(field)
            continue
        delta[field] = cv - pv
        computed += 1
    if resets:
        delta["status"] = "counter_reset"
        delta["reset_fields"] = resets
        delta["reason"] = "counter_decreased"
        # A reset makes the whole interval's counter deltas untrustworthy.
        delta["lost_packets"] = None
        delta["retried_packets"] = None
        delta["successful_packets"] = None
    elif delta["lost_packets"] is not None and delta["retried_packets"] is not None:
        delta["status"] = "ok"
    elif computed > 0:
        delta["status"] = "partial"
    else:
        delta["reason"] = "counters_unavailable"
    return delta


# ---------------------------------------------------------------------------
# HAL advertised concurrency combinations
# ---------------------------------------------------------------------------

HAL_TYPE_CODES: dict[str, int] = {
    "STA": 0,
    "AP": 1,
    "AP_BRIDGED": 2,
    "P2P": 3,
    "NAN": 4,
}
HAL_TYPE_NAMES: dict[int, str] = {v: k for k, v in HAL_TYPE_CODES.items()}

_SUPPORT_REQUESTS: dict[str, dict[str, int]] = {
    "sta": {"STA": 1},
    "sta_sta": {"STA": 2},
    "sta_ap": {"STA": 1, "AP": 1},
    "sta_ap_bridged": {"STA": 1, "AP_BRIDGED": 1},
    "sta_p2p": {"STA": 1, "P2P": 1},
    "sta_nan": {"STA": 1, "NAN": 1},
}

_HAL_EXPLICIT_TYPE_RE = re.compile(
    r"IFACE_CONCURRENCY_TYPE(?:\s*[:=]\s*|_|\s+)(?:([A-Za-z_]+)(?:\s*\(\s*(\d+)\s*\)|(\d+))?|(\d+))",
    re.IGNORECASE,
)
_HAL_SHORT_TYPE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(AP_BRIDGED|STA|AP|P2P|NAN)(?:\s*\(\s*(\d+)\s*\)|([0-9]))?(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_HAL_TYPES_BRACKET_RE = re.compile(r"\btypes\s*[:=]\s*\[([^\]]*)\]", re.IGNORECASE)


def _hal_base(status: str) -> dict[str, Any]:
    return {
        "status": status,
        "advertised_only": True,
        "type_codes": dict(HAL_TYPE_CODES),
        "chips": [],
    }


def _hal_name_to_type(raw: str | None) -> str | None:
    if not raw:
        return None
    name = re.sub(r"[\s\-]+", "_", raw.strip().upper())
    if name == "AP_BRIDGE":
        name = "AP_BRIDGED"
    if name in HAL_TYPE_CODES:
        return name
    safe = re.sub(r"[^A-Z0-9_]", "_", name)[:24]
    return ("UNKNOWN_" + safe) if safe else None


def _hal_code_to_type(code: int) -> str:
    return HAL_TYPE_NAMES.get(code, f"UNKNOWN_{code}")


def _hal_type_from_parts(
    name: str | None, paren: str | None, trailing: str | None, numeric: str | None
) -> str | None:
    if numeric is not None:
        return _hal_code_to_type(int(numeric))
    if paren is not None:
        return _hal_code_to_type(int(paren))
    if trailing is not None:
        return _hal_code_to_type(int(trailing))
    return _hal_name_to_type(name)


def _hal_token_to_type(token: str) -> str | None:
    tok = token.strip()
    if not tok:
        return None
    if re.fullmatch(r"-?\d+", tok):
        return _hal_code_to_type(int(tok))
    upper = tok.upper()
    prefix = "IFACE_CONCURRENCY_TYPE_"
    if upper.startswith(prefix):
        tok = tok[len(prefix):]
    m = re.fullmatch(r"([A-Za-z_]+?)(?:\s*\(\s*(\d+)\s*\)|(\d+))?", tok)
    if not m:
        return None
    return _hal_type_from_parts(m.group(1), m.group(2), m.group(3), None)


def _dedupe(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _parse_hal_types_bracket(inner: str) -> list[str]:
    found: list[str] = []
    for piece in inner.split(","):
        piece = piece.strip()
        if not piece:
            continue
        if "IFACE_CONCURRENCY_TYPE" in piece.upper():
            for m in _HAL_EXPLICIT_TYPE_RE.finditer(piece):
                t = _hal_type_from_parts(m.group(1), m.group(2), m.group(3), m.group(4))
                if t:
                    found.append(t)
            continue
        for tok in piece.split():
            t = _hal_token_to_type(tok)
            if t:
                found.append(t)
    return _dedupe(found)


def _hal_types_in_line(line: str) -> list[str] | None:
    """Extract concurrency type tokens from a verbose (non-availableModes) line."""
    found: list[str] = []
    masked = list(line)

    def mask(start: int, end: int) -> None:
        for i in range(start, end):
            masked[i] = " "

    for m in _HAL_TYPES_BRACKET_RE.finditer(line):
        found.extend(_parse_hal_types_bracket(m.group(1)))
        mask(m.start(), m.end())

    after_brackets = "".join(masked)
    explicit_spans: list[tuple[int, int]] = []
    for m in _HAL_EXPLICIT_TYPE_RE.finditer(after_brackets):
        t = _hal_type_from_parts(m.group(1), m.group(2), m.group(3), m.group(4))
        if t:
            found.append(t)
        explicit_spans.append(m.span())
    for start, end in explicit_spans:
        mask(start, end)

    contextual = bool(
        re.search(
            r"IFACE_CONCURRENCY_TYPE|maxIfaces|max_ifaces|types\s*[:=]|limit|combo|advertis",
            line,
            re.IGNORECASE,
        )
    )
    residual = "".join(masked)
    for m in _HAL_SHORT_TYPE_RE.finditer(residual):
        # Without a contextual keyword, only accept explicit coded tokens
        # such as STA(0) or AP1 to avoid matching prose like "AP mode".
        if not contextual and m.group(2) is None and m.group(3) is None:
            continue
        t = _hal_type_from_parts(m.group(1), m.group(2), m.group(3), None)
        if t:
            found.append(t)
    found = _dedupe(found)
    return found or None


def _parse_hal_limit_chunk(chunk: str) -> dict[str, Any] | None:
    max_m = re.search(r"\bmax_?ifaces\s*[:=]\s*(-?\d+)", chunk, re.IGNORECASE)
    max_ifaces = int(max_m.group(1)) if max_m else 1
    if max_ifaces < 0:
        return None
    types: list[str] = []
    tm = re.search(r"\btypes\s*[:=]\s*\[([^\]]*)\]", chunk, re.IGNORECASE)
    if tm:
        types.extend(_parse_hal_types_bracket(tm.group(1)))
    types.extend(_hal_types_in_line(chunk) or [])
    types = _dedupe(types)
    if not types:
        return None
    return {"max_ifaces": max_ifaces, "types": types}


def _parse_hal_limits_bracket(inner: str) -> list[dict[str, Any]]:
    limits: list[dict[str, Any]] = []
    for chunk in _split_top_level(inner):
        chunk = chunk.strip()
        if not chunk:
            continue
        brace = chunk.find("{")
        if brace >= 0:
            close = _find_balanced(chunk, brace, "{", "}")
            if close >= 0:
                chunk = chunk[brace + 1:close]
        parsed = _parse_hal_limit_chunk(chunk)
        if parsed:
            limits.append(parsed)
    return limits


def _parse_hal_modes_block(inner: str) -> list[tuple[int, list[list[dict[str, Any]]]]]:
    modes: list[tuple[int, list[list[dict[str, Any]]]]] = []
    for mode_chunk in _split_top_level(inner):
        mode_chunk = mode_chunk.strip()
        if not mode_chunk:
            continue
        mode_m = re.search(r"\bid\s*=\s*(-?\d+)", mode_chunk)
        mode_id = int(mode_m.group(1)) if mode_m else 0
        combos: list[list[dict[str, Any]]] = []
        cm = re.search(r"\bavailableCombinations\s*=\s*\[", mode_chunk)
        if cm:
            open_idx = cm.end() - 1
            close_idx = _find_balanced(mode_chunk, open_idx, "[", "]")
            if close_idx < 0:
                return modes
            combos_inner = mode_chunk[open_idx + 1:close_idx]
            for combo_chunk in _split_top_level(combos_inner):
                lm = re.search(r"\blimits\s*=\s*\[", combo_chunk)
                if not lm:
                    continue
                l_open = lm.end() - 1
                l_close = _find_balanced(combo_chunk, l_open, "[", "]")
                if l_close < 0:
                    continue
                limits = _parse_hal_limits_bracket(combo_chunk[l_open + 1:l_close])
                if limits:
                    combos.append(limits)
        modes.append((mode_id, combos))
    return modes


def _add_hal_combo(
    chips: dict[int, dict[str, Any]],
    order: list[int],
    chip_id: int,
    mode_id: int,
    limits: list[dict[str, Any]],
) -> None:
    if not limits:
        return
    if chip_id not in chips:
        chips[chip_id] = {"combinations": [], "_seen": set()}
        order.append(chip_id)
    chip = chips[chip_id]
    key = tuple((lim["max_ifaces"], tuple(lim["types"])) for lim in limits)
    if key in chip["_seen"]:
        return
    chip["_seen"].add(key)
    chip["combinations"].append(
        {
            "mode_id": mode_id,
            "index": len(chip["combinations"]),
            "limits": limits,
        }
    )


def _last_hal_chip_id(before: str, default: int = 0) -> int:
    matches = list(re.finditer(r"\bchipId\s*=\s*(-?\d+)", before))
    if matches:
        return int(matches[-1].group(1))
    matches = list(re.finditer(r"^\s*Chip(?:\s+Id)?\s*[:=#]?\s*(\d+)\b", before, re.M))
    if matches:
        return int(matches[-1].group(1))
    matches = list(re.finditer(r"^\s*chipId\s*[:=]\s*(-?\d+)", before, re.M))
    if matches:
        return int(matches[-1].group(1))
    return default


def _parse_hal_structural(text: str) -> tuple[dict[int, dict[str, Any]], list[int], int, bool]:
    chips: dict[int, dict[str, Any]] = {}
    order: list[int] = []
    blocks_seen = 0
    malformed = False
    for m in re.finditer(r"\bavailableModes\s*=\s*\[", text):
        blocks_seen += 1
        open_idx = m.end() - 1
        close_idx = _find_balanced(text, open_idx, "[", "]")
        if close_idx < 0:
            malformed = True
            continue
        before = text[max(0, m.start() - 2000):m.start()]
        chip_id = _last_hal_chip_id(before, default=0)
        modes = _parse_hal_modes_block(text[open_idx + 1:close_idx])
        for mode_id, combos in modes:
            for limits in combos:
                _add_hal_combo(chips, order, chip_id, mode_id, limits)
    return chips, order, blocks_seen, malformed


def _parse_hal_limits_blocks(text: str) -> tuple[dict[int, dict[str, Any]], list[int], int, bool]:
    chips: dict[int, dict[str, Any]] = {}
    order: list[int] = []
    blocks_seen = 0
    malformed = False
    for m in re.finditer(r"\blimits\s*=\s*\[", text):
        open_idx = m.end() - 1
        close_idx = _find_balanced(text, open_idx, "[", "]")
        if close_idx < 0:
            malformed = True
            continue
        limits = _parse_hal_limits_bracket(text[open_idx + 1:close_idx])
        if not limits:
            continue
        blocks_seen += 1
        before = text[max(0, m.start() - 1500):m.start()]
        chip_id = _last_hal_chip_id(before, default=0)
        mode_matches = list(
            re.finditer(r"^\s*(?:Chip)?Mode(?:\s+id)?\s*[:=#]?\s*(\d+)\b", before, re.M)
        )
        mode_id = int(mode_matches[-1].group(1)) if mode_matches else 0
        _add_hal_combo(chips, order, chip_id, mode_id, limits)
    return chips, order, blocks_seen, malformed


def _parse_hal_textual(text: str) -> tuple[dict[int, dict[str, Any]], list[int]]:
    chips: dict[int, dict[str, Any]] = {}
    order: list[int] = []
    cur_chip: int | None = None
    cur_mode: int | None = None
    cur_limits: list[dict[str, Any]] = []

    def flush() -> None:
        nonlocal cur_limits
        if cur_limits:
            cid = cur_chip if cur_chip is not None else 0
            mid = cur_mode if cur_mode is not None else 0
            _add_hal_combo(chips, order, cid, mid, list(cur_limits))
        cur_limits = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            flush()
            cur_mode = None
            continue
        chip_m = re.match(
            r"^(?:chip\s*(?:id)?\s*[:=#]?\s*\[?\s*(\d+)\]?|chipId\s*[:=]\s*(-?\d+))",
            line,
            re.IGNORECASE,
        )
        if chip_m and not re.match(r"^chipmode", line, re.IGNORECASE):
            cid = int(chip_m.group(1) if chip_m.group(1) is not None else chip_m.group(2))
            if cid != cur_chip:
                flush()
                cur_chip = cid
                cur_mode = None
            continue
        mode_m = re.match(
            r"^(?:(?:chip)?mode(?:\s*id)?|modeId)\s*[:=#]?\s*(\d+)\b",
            line,
            re.IGNORECASE,
        )
        if mode_m:
            flush()
            cur_mode = int(mode_m.group(1))
            continue
        combo_m = re.match(
            r"^(?:advertised\s+)?(?:combos?|combinations?)(?:\s+(?:index|id))?\s*[:=#]?\s*(\d+)?\b",
            line,
            re.IGNORECASE,
        )
        if combo_m:
            flush()
            continue
        types = _hal_types_in_line(line)
        if types:
            max_m = re.search(
                r"(?:maxIfaces|max_ifaces|maxIfacesCount|max_iface)\s*[:=]\s*(\d+)",
                line,
                re.IGNORECASE,
            )
            if not max_m:
                max_m = re.search(r"<=\s*(\d+)", line)
            max_ifaces = int(max_m.group(1)) if max_m else 1
            if max_ifaces >= 0:
                cur_limits.append({"max_ifaces": max_ifaces, "types": types})
    flush()
    return chips, order


def _hal_can_satisfy(limits: list[dict[str, Any]], required: dict[str, int]) -> bool:
    requested: list[str] = []
    for name, count in required.items():
        requested.extend([name] * count)
    if not requested:
        return True
    used = [0] * len(limits)
    type_sets = [set(lim["types"]) for lim in limits]
    caps = [lim["max_ifaces"] for lim in limits]

    def assign(index: int) -> bool:
        if index == len(requested):
            return True
        want = requested[index]
        for j in range(len(limits)):
            if caps[j] > 0 and used[j] < caps[j] and want in type_sets[j]:
                used[j] += 1
                if assign(index + 1):
                    return True
                used[j] -= 1
        return False

    return assign(0)


def _finalize_hal_chips(
    chips: dict[int, dict[str, Any]], order: list[int]
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for chip_id in order:
        raw_combos = chips[chip_id]["combinations"]
        finalized: list[dict[str, Any]] = []
        chip_support: dict[str, bool | None] = {k: False for k in _SUPPORT_REQUESTS}
        unknown_types: set[str] = set()
        for combo in raw_combos:
            limits = [
                {"max_ifaces": lim["max_ifaces"], "types": list(lim["types"])}
                for lim in combo["limits"]
            ]
            supports = {
                key: _hal_can_satisfy(limits, req) for key, req in _SUPPORT_REQUESTS.items()
            }
            for key, value in supports.items():
                if value:
                    chip_support[key] = True
            for lim in limits:
                for t in lim["types"]:
                    if t.startswith("UNKNOWN_"):
                        unknown_types.add(t)
            finalized.append(
                {
                    "mode_id": combo["mode_id"],
                    "index": combo["index"],
                    "limits": limits,
                    "supports": supports,
                }
            )
        if not finalized:
            chip_support = {k: None for k in _SUPPORT_REQUESTS}
        result.append(
            {
                "chip_id": chip_id,
                "combinations": finalized,
                "supports": chip_support,
                "unknown_types": sorted(unknown_types),
            }
        )
    return result


def _hal_target_lines(text: str) -> list[str]:
    """Lines carrying a populated mDebugChipsInfo record (ignores bare headers)."""
    return [
        line
        for line in _normalize_newlines(text).splitlines()
        if re.search(r"mDebugChipsInfo:\s*\S", line)
    ]


def parse_hal_combos(text: str) -> dict[str, Any]:
    """Parse HAL-advertised concurrency combinations from mDebugChipsInfo.

    If one or more lines carry a populated mDebugChipsInfo record, only those
    lines are analyzed. That keeps unrelated permission diagnostics elsewhere
    in a full dumpsys wifi dump from poisoning a valid HAL record. A dump with
    no HAL line and a genuine Permission Denial still returns permission_denied.
    """
    out = _hal_base("unrecognized")
    if not isinstance(text, str) or not text.strip():
        out["status"] = "empty"
        return out
    raw_norm = _normalize_newlines(text)
    target_lines = _hal_target_lines(raw_norm)
    norm = "\n".join(target_lines) if target_lines else raw_norm
    if _PERMISSION_RE.search(norm):
        out["status"] = "permission_denied"
        return out
    if _UNAVAILABLE_RE.search(norm):
        out["status"] = "unavailable"
        return out

    has_marker = "mDebugChipsInfo" in norm
    has_tokens = bool(
        re.search(
            r"availableModes|availableCombinations|\blimits\s*=\s*\[|IFACE_CONCURRENCY_TYPE|\bChip\s+\d|\bchipId\b",
            norm,
        )
    )
    if not has_marker and not has_tokens:
        return out

    chips, order, blocks_seen, malformed = _parse_hal_structural(norm)
    if blocks_seen == 0:
        chips, order, blocks_seen, malformed = _parse_hal_limits_blocks(norm)
    if malformed:
        # Truncated structural data is not trusted or "recovered" by guessing.
        out["status"] = "parse_error"
        return out
    if not chips:
        chips, order = _parse_hal_textual(norm)
    if chips:
        out["status"] = "ok"
        out["chips"] = _finalize_hal_chips(chips, order)
        return out

    no_chips = bool(
        re.search(r"mDebugChipsInfo\s*:\s*(?:null|\[\s*(?:null)?\s*\])\s*(?:,|$|\})", norm, re.I)
        or re.search(r"availableModes\s*=\s*\[\s*\]", norm)
    )
    if no_chips:
        out["status"] = "no_chips"
    elif has_marker or blocks_seen or has_tokens:
        out["status"] = "parse_error"
    return out


# ---------------------------------------------------------------------------
# Connectivity (dumpsys connectivity)
# ---------------------------------------------------------------------------


def _connectivity_base(status: str) -> dict[str, Any]:
    return {
        "status": status,
        "default_network_id": None,
        "default_network_present": None,
        "wifi_networks": [],
        "validated_wifi_network_ids": [],
        "any_wifi_validated": None,
        "default_is_wifi": None,
        "default_wifi_validated": None,
        "vpns": [],
        "validated_vpn_network_ids": [],
        "any_vpn": None,
    }


def _current_networks_section(norm: str) -> tuple[str | None, bool]:
    header = re.search(r"^Current Networks:\s*$", norm, re.M)
    if not header:
        return None, False
    rest = norm[header.end():]
    end = len(rest)
    for line_m in re.finditer(r"^(\S[^\n]*)$", rest, re.M):
        line = line_m.group(1).strip()
        if line.startswith("NetworkAgentInfo{"):
            continue
        end = line_m.start()
        break
    return rest[:end], True


def _iter_network_agents(section: str) -> Iterable[str]:
    pos = 0
    marker = "NetworkAgentInfo{"
    while True:
        start = section.find(marker, pos)
        if start < 0:
            break
        brace = section.find("{", start + len("NetworkAgentInfo"))
        if brace < 0:
            break
        close = _find_balanced(section, brace, "{", "}")
        if close < 0:
            nxt = section.find(marker, brace + 1)
            end = nxt if nxt >= 0 else len(section)
            yield section[start:end]
            pos = end
        else:
            yield section[start:close + 1]
            pos = close + 1


def _parse_id_list(inner: str) -> list[int] | None:
    ids: list[int] = []
    for token in re.findall(r"\d+", inner):
        value = int(token)
        if value not in ids:
            ids.append(value)
    if not ids and inner.strip():
        return None
    return ids


def _parse_underlying_networks(block: str) -> tuple[list[int] | None, str]:
    # Prefer an explicit list (declared underlay) over the "Null" (use system
    # default) marker, regardless of which representation appears first.
    m = re.search(r"UnderlyingNetworks:\s*\[([^\]]*)\]", block)
    if m:
        ids = _parse_id_list(m.group(1))
        if ids is not None:
            return (ids, "declared") if ids else ([], "none")
    m = re.search(r"\bunderlying\{\s*\[([^\]]*)\]\s*\}", block)
    if m:
        inner = m.group(1).strip()
        if not inner:
            return [], "none"
        ids = _parse_id_list(inner)
        if ids is not None:
            return ids, "declared"
    m = re.search(r"UnderlyingNetworks:\s*(Null|null|none)", block)
    if m:
        return None, "system_default"
    return None, "unknown"


def parse_connectivity(text: str) -> dict[str, Any]:
    """Parse active Wi-Fi validation and VPN/underlay details from connectivity."""
    out = _connectivity_base("ok")
    if not isinstance(text, str) or not text.strip():
        out["status"] = "empty"
        return out
    norm = _normalize_newlines(text)
    if _PERMISSION_RE.search(norm):
        out["status"] = "permission_denied"
        return out
    if _UNAVAILABLE_RE.search(norm):
        out["status"] = "unavailable"
        return out

    active_m = re.search(r"^\s*Active default network:\s*(\S+)", norm, re.M)
    default_present: bool | None = None
    default_id: int | None = None
    if active_m:
        raw_default = active_m.group(1).strip()
        if re.fullmatch(r"\d+", raw_default):
            default_present = True
            default_id = int(raw_default)
        elif raw_default.lower() in ("none", "null"):
            default_present = False

    section, has_section = _current_networks_section(norm)
    parse_area = section if has_section else norm
    agents: list[dict[str, Any]] = []
    for block in _iter_network_agents(parse_area):
        net_m = re.search(r"\bnetwork\{\s*(\d+)\s*\}", block)
        trans_m = re.search(r"\bTransports:\s*([A-Z_]+(?:\s*\|\s*[A-Z_]+)*)", block)
        if not net_m or not trans_m:
            continue
        transports = {t.strip() for t in trans_m.group(1).split("|") if t.strip()}
        caps_m = re.search(
            r"\bCapabilities:\s*([A-Z0-9_]+(?:\s*[&|]\s*[A-Z0-9_]+)*)", block
        )
        caps: set[str] | None = None
        if caps_m:
            caps = {c.strip() for c in re.split(r"[&|]", caps_m.group(1)) if c.strip()}
        validated: bool | None = None if caps is None else ("VALIDATED" in caps)
        underlying_ids, underlying_kind = _parse_underlying_networks(block)
        agents.append(
            {
                "network_id": int(net_m.group(1)),
                "transports": sorted(transports),
                "validated": validated,
                "underlying_network_ids": underlying_ids,
                "underlying_kind": underlying_kind,
            }
        )

    recognized = bool(active_m) or has_section or bool(agents)
    if not recognized:
        out["status"] = "unrecognized"
        return out

    wifi_networks: list[dict[str, Any]] = []
    vpns: list[dict[str, Any]] = []
    for agent in agents:
        nid = agent["network_id"]
        is_default = default_id is not None and nid == default_id
        if "VPN" in agent["transports"]:
            vpns.append(
                {
                    "network_id": nid,
                    "transports": agent["transports"],
                    "validated": agent["validated"],
                    "is_default": is_default,
                    "underlying_network_ids": agent["underlying_network_ids"],
                    "underlying_kind": agent["underlying_kind"],
                }
            )
        elif "WIFI" in agent["transports"]:
            wifi_networks.append(
                {
                    "network_id": nid,
                    "transports": agent["transports"],
                    "validated": agent["validated"],
                    "is_default": is_default,
                }
            )

    out["default_network_id"] = default_id
    out["default_network_present"] = default_present
    out["wifi_networks"] = wifi_networks
    out["vpns"] = vpns

    if wifi_networks:
        vals = [w["validated"] for w in wifi_networks]
        if any(v is True for v in vals):
            out["any_wifi_validated"] = True
        elif all(v is False for v in vals):
            out["any_wifi_validated"] = False
        else:
            out["any_wifi_validated"] = None
    else:
        out["any_wifi_validated"] = False
    out["validated_wifi_network_ids"] = sorted(
        w["network_id"] for w in wifi_networks if w["validated"] is True
    )
    out["validated_vpn_network_ids"] = sorted(
        v["network_id"] for v in vpns if v["validated"] is True
    )
    out["any_vpn"] = bool(vpns)

    if default_present is False:
        out["default_is_wifi"] = False
        out["default_wifi_validated"] = False
    elif default_present is True and default_id is not None:
        chosen = next((a for a in agents if a["network_id"] == default_id), None)
        if chosen is not None:
            is_wifi = "WIFI" in chosen["transports"] and "VPN" not in chosen["transports"]
            out["default_is_wifi"] = is_wifi
            if not is_wifi:
                out["default_wifi_validated"] = False
            elif chosen["validated"] is None:
                out["default_wifi_validated"] = None
            else:
                out["default_wifi_validated"] = chosen["validated"] is True
    return out


# ---------------------------------------------------------------------------
# Cellular byte counters (/proc/net/dev)
# ---------------------------------------------------------------------------

_CELLULAR_IFACE_RE = re.compile(r"^(?:v4-|v6-)?(?:rmnet|ccmni|pdp)[A-Za-z0-9_]*$")


def _cellular_base(status: str) -> dict[str, Any]:
    return {
        "status": status,
        "interfaces": {},
        "rx_bytes_total": None,
        "tx_bytes_total": None,
    }


def parse_proc_net_dev(text: str) -> dict[str, Any]:
    """Parse /proc/net/dev and keep only cellular interface byte counters."""
    out = _cellular_base("ok")
    if not isinstance(text, str) or not text.strip():
        out["status"] = "empty"
        return out
    norm = _normalize_newlines(text)
    if _PERMISSION_RE.search(norm):
        out["status"] = "permission_denied"
        return out
    if _UNAVAILABLE_RE.search(norm):
        out["status"] = "unavailable"
        return out
    if "Inter-|" not in norm and "face |" not in norm and ":" not in norm:
        out["status"] = "unrecognized"
        return out

    interfaces: dict[str, dict[str, int]] = {}
    malformed_rows = 0
    for line in norm.splitlines():
        if ":" not in line:
            continue
        name_part, rest = line.split(":", 1)
        name = name_part.strip()
        if not name or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", name):
            continue
        if not _CELLULAR_IFACE_RE.match(name):
            continue
        parts = rest.split()
        if len(parts) < 16:
            malformed_rows += 1
            continue
        try:
            rx = int(parts[0])
            tx = int(parts[8])
        except ValueError:
            malformed_rows += 1
            continue
        if rx < 0 or tx < 0:
            malformed_rows += 1
            continue
        interfaces[name] = {"rx_bytes": rx, "tx_bytes": tx}

    if not interfaces:
        header_seen = "Inter-|" in norm or "face |" in norm
        if header_seen and malformed_rows == 0:
            out["status"] = "no_cellular_interfaces"
        else:
            out["status"] = "parse_error"
        return out

    out["interfaces"] = interfaces
    out["rx_bytes_total"] = sum(v["rx_bytes"] for v in interfaces.values())
    out["tx_bytes_total"] = sum(v["tx_bytes"] for v in interfaces.values())
    return out


def _cellular_delta(
    prev: dict[str, Any] | None, cur: dict[str, Any], phase: str
) -> dict[str, Any]:
    delta: dict[str, Any] = {
        "status": "unknown",
        "rx_bytes": None,
        "tx_bytes": None,
        "growth": None,
        "interpretation": "unknown",
        "reason": None,
        "caveat": None,
    }
    if phase == "initial":
        delta["status"] = "baseline"
        delta["interpretation"] = "baseline"
        return delta
    if cur.get("status") != "ok":
        delta["reason"] = cur.get("status") or "current_unavailable"
        return delta
    if prev is None or prev.get("status") != "ok":
        delta["reason"] = "previous_unavailable"
        return delta
    prev_ifaces = prev.get("interfaces") or {}
    cur_ifaces = cur.get("interfaces") or {}
    if set(prev_ifaces) != set(cur_ifaces):
        delta["reason"] = "interface_set_changed"
        return delta
    pr, pt = prev.get("rx_bytes_total"), prev.get("tx_bytes_total")
    cr, ct = cur.get("rx_bytes_total"), cur.get("tx_bytes_total")
    if None in (pr, pt, cr, ct):
        delta["reason"] = "totals_unavailable"
        return delta
    if cr < pr or ct < pt:
        delta["status"] = "counter_reset"
        delta["reason"] = "counter_decreased"
        return delta
    rx_delta = cr - pr
    tx_delta = ct - pt
    growth = rx_delta > 0 or tx_delta > 0
    delta["status"] = "ok"
    delta["rx_bytes"] = rx_delta
    delta["tx_bytes"] = tx_delta
    delta["growth"] = growth
    delta["interpretation"] = "growth_ambiguous" if growth else "no_growth_observed"
    delta["caveat"] = (
        "Device-wide interface counters; any growth is ambiguous (unrelated "
        "traffic or offload is possible) and is not attributable to an app or "
        "transfer. No growth does not prove that no traffic was sent."
    )
    return delta


# ---------------------------------------------------------------------------
# CPU, memory and thermal
# ---------------------------------------------------------------------------


def _cpu_base(status: str) -> dict[str, Any]:
    return {
        "status": status,
        "total_jiffies": None,
        "idle_jiffies": None,
        "utilization_pct": None,
        "utilization_status": "unknown",
        "load1": None,
        "load5": None,
        "load15": None,
    }


def parse_proc_stat(text: str) -> dict[str, Any]:
    out = _cpu_base("ok")
    if not isinstance(text, str) or not text.strip():
        out["status"] = "empty"
        return out
    norm = _normalize_newlines(text)
    if _PERMISSION_RE.search(norm):
        out["status"] = "permission_denied"
        return out
    if _UNAVAILABLE_RE.search(norm):
        out["status"] = "unavailable"
        return out
    m = re.search(r"^cpu\s+(.+)$", norm, re.M)
    if not m:
        out["status"] = "unrecognized"
        return out
    raw_fields = m.group(1).split()
    try:
        values = [int(x) for x in raw_fields[:8]]
    except ValueError:
        out["status"] = "parse_error"
        return out
    if len(values) < 4:
        out["status"] = "parse_error"
        return out
    total = sum(values)
    if total <= 0:
        out["status"] = "parse_error"
        return out
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    out["total_jiffies"] = total
    out["idle_jiffies"] = idle
    return out


def parse_loadavg(text: str) -> tuple[float | None, float | None, float | None]:
    if not isinstance(text, str) or not text.strip():
        return None, None, None
    first = text.strip().splitlines()[0].split()
    if len(first) < 3:
        return None, None, None
    vals: list[float | None] = []
    for token in first[:3]:
        try:
            number = float(token)
        except ValueError:
            number = float("nan")
        vals.append(number if math.isfinite(number) else None)
    return vals[0], vals[1], vals[2]


def _apply_cpu_delta(
    prev_cpu: dict[str, Any] | None, cur_cpu: dict[str, Any], phase: str
) -> dict[str, Any]:
    cur_cpu["utilization_pct"] = None
    if phase == "initial":
        cur_cpu["utilization_status"] = "baseline"
        return cur_cpu
    if cur_cpu.get("status") != "ok" or prev_cpu is None or prev_cpu.get("status") != "ok":
        cur_cpu["utilization_status"] = "unknown"
        return cur_cpu
    pt, pi = prev_cpu.get("total_jiffies"), prev_cpu.get("idle_jiffies")
    ct, ci = cur_cpu.get("total_jiffies"), cur_cpu.get("idle_jiffies")
    if None in (pt, pi, ct, ci):
        cur_cpu["utilization_status"] = "unknown"
        return cur_cpu
    d_total = ct - pt
    d_idle = ci - pi
    if d_total <= 0 or d_idle < 0:
        cur_cpu["utilization_status"] = "unknown"
        return cur_cpu
    pct = 100.0 * (1.0 - (d_idle / d_total))
    cur_cpu["utilization_pct"] = round(min(100.0, max(0.0, pct)), 2)
    cur_cpu["utilization_status"] = "ok"
    return cur_cpu


def _memory_base(status: str) -> dict[str, Any]:
    return {
        "status": status,
        "mem_total_kb": None,
        "mem_free_kb": None,
        "mem_available_kb": None,
        "buffers_kb": None,
        "cached_kb": None,
        "swap_total_kb": None,
        "swap_free_kb": None,
        "used_kb": None,
        "used_pct": None,
    }


def parse_meminfo(text: str) -> dict[str, Any]:
    out = _memory_base("ok")
    if not isinstance(text, str) or not text.strip():
        out["status"] = "empty"
        return out
    norm = _normalize_newlines(text)
    if _PERMISSION_RE.search(norm):
        out["status"] = "permission_denied"
        return out
    if _UNAVAILABLE_RE.search(norm):
        out["status"] = "unavailable"
        return out
    wanted = {
        "MemTotal": "mem_total_kb",
        "MemFree": "mem_free_kb",
        "MemAvailable": "mem_available_kb",
        "Buffers": "buffers_kb",
        "Cached": "cached_kb",
        "SwapTotal": "swap_total_kb",
        "SwapFree": "swap_free_kb",
    }
    found: dict[str, int] = {}
    for line in norm.splitlines():
        m = re.match(r"^([A-Za-z0-9_()]+):\s+(\d+)(?:\s+kB)?\s*$", line)
        if not m:
            continue
        key = m.group(1)
        if key in wanted and key not in found:
            found[key] = int(m.group(2))
    if "MemTotal" not in found or found["MemTotal"] <= 0:
        out["status"] = "unrecognized" if not found else "parse_error"
        return out
    for key, field in wanted.items():
        out[field] = found.get(key)
    total = found["MemTotal"]
    if "MemAvailable" in found:
        used = total - found["MemAvailable"]
    elif "MemFree" in found:
        used = total - found["MemFree"] - found.get("Buffers", 0) - found.get("Cached", 0)
    else:
        used = None
    if used is not None:
        used = max(0, min(total, used))
        out["used_kb"] = used
        out["used_pct"] = round(used * 100.0 / total, 2)
    return out


THERMAL_STATUS_LABELS = {
    0: "NONE",
    1: "LIGHT",
    2: "MODERATE",
    3: "SEVERE",
    4: "CRITICAL",
    5: "EMERGENCY",
    6: "SHUTDOWN",
}

_TEMP_RE = re.compile(
    r"Temperature\{mValue=([^,}]+),\s*mType=(-?\d+),\s*mName=([^,}]*),\s*mStatus=(-?\d+)\}"
)


def _thermal_base(status: str) -> dict[str, Any]:
    return {
        "status": status,
        "thermal_status": None,
        "thermal_status_label": None,
        "is_status_override": None,
        "hal_ready": None,
        "temperature_source": "none",
        "temperatures": [],
        "max_temperature_c": None,
    }


def _sanitize_zone_name(raw: str, index: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.:-]+", "_", raw.strip())[:64].strip("_")
    return cleaned or f"zone_{index}"


def parse_thermalservice(text: str) -> dict[str, Any]:
    """Parse dumpsys thermalservice, preferring live HAL temperatures."""
    out = _thermal_base("ok")
    if not isinstance(text, str) or not text.strip():
        out["status"] = "empty"
        return out
    norm = _normalize_newlines(text)
    if _PERMISSION_RE.search(norm):
        out["status"] = "permission_denied"
        return out
    if _UNAVAILABLE_RE.search(norm):
        out["status"] = "unavailable"
        return out

    status_m = re.search(r"^\s*Thermal Status:\s*(-?\d+)\s*$", norm, re.M)
    override_m = re.search(r"^\s*IsStatusOverride:\s*(true|false)\s*$", norm, re.M | re.I)
    ready_m = re.search(r"^\s*HAL Ready:\s*(true|false)\s*$", norm, re.M | re.I)
    if not status_m and "Cached temperatures:" not in norm and "Current temperatures from HAL:" not in norm:
        out["status"] = "unrecognized"
        return out

    if status_m:
        value = int(status_m.group(1))
        out["thermal_status"] = value
        out["thermal_status_label"] = THERMAL_STATUS_LABELS.get(value, "UNKNOWN")
    if override_m:
        out["is_status_override"] = _parse_bool(override_m.group(1))
    if ready_m:
        out["hal_ready"] = _parse_bool(ready_m.group(1))

    temps: dict[str, list[dict[str, Any]]] = {"hal": [], "cached": []}
    section: str | None = None
    for raw_line in norm.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("Current temperatures from HAL:"):
            section = "hal"
            continue
        if stripped.startswith("Cached temperatures:"):
            section = "cached"
            continue
        if section is not None and stripped.startswith("Temperature{"):
            tm = _TEMP_RE.search(stripped)
            if not tm:
                continue
            raw_value, type_s, raw_name, status_s = tm.groups()
            try:
                number = float(raw_value)
            except ValueError:
                number = float("nan")
            value_c: float | None = round(number, 3) if math.isfinite(number) else None
            index = len(temps[section])
            temps[section].append(
                {
                    "name": _sanitize_zone_name(raw_name, index),
                    "type": int(type_s),
                    "value_c": value_c,
                    "status": int(status_s),
                }
            )
            continue
        if stripped and section is not None:
            section = None

    if temps["hal"]:
        selected = temps["hal"]
        out["temperature_source"] = "hal"
    elif temps["cached"]:
        selected = temps["cached"]
        out["temperature_source"] = "cached"
    else:
        selected = []
        out["temperature_source"] = "none"
    out["temperatures"] = selected
    values = [t["value_c"] for t in selected if t["value_c"] is not None]
    out["max_temperature_c"] = max(values) if values else None
    return out


# ---------------------------------------------------------------------------
# Source failure payloads and observer
# ---------------------------------------------------------------------------


def _source_statuses(record: dict[str, Any]) -> dict[str, str]:
    return {
        "hal": record["hal"]["status"],
        "wifi": record["wifi"]["status"],
        "connectivity": record["connectivity"]["status"],
        "cellular": record["cellular"]["status"],
        "cpu": record["cpu"]["status"],
        "memory": record["memory"]["status"],
        "thermal": record["thermal"]["status"],
    }


def _capture_status(record: dict[str, Any]) -> tuple[str, list[str]]:
    statuses = _source_statuses(record)
    failed = sorted(k for k, s in statuses.items() if s in FAILURE_STATUSES)
    if len(failed) == len(statuses):
        return "failed", failed
    if failed:
        return "partial", failed
    return "complete", failed


class ContinuityObserver:
    """Collects redacted samples and computes deltas between adjacent samples."""

    def __init__(
        self,
        runner: AdbRunner | None = None,
        *,
        serial: str | None = None,
        adb: str = "adb",
        command_timeout_s: float = 10.0,
        bssid_key: bytes | None = None,
        wallclock: Callable[[], dt.datetime] | None = None,
    ):
        if runner is None:
            if serial is None:
                raise ValueError("serial is required when no runner is supplied")
            runner = AdbRunner(serial, adb=adb, command_timeout_s=command_timeout_s)
        self.runner = runner
        if bssid_key is None:
            self._bssid_key = secrets.token_bytes(32)
        else:
            self._bssid_key = bytes(bssid_key)
            if not self._bssid_key:
                raise ValueError("bssid_key must not be empty")
        self._wallclock = wallclock or (lambda: dt.datetime.now(dt.timezone.utc))
        self.run_id = secrets.token_hex(8)
        self._seq = 0
        self._prev: dict[str, Any] | None = None

    def _run(self, command: tuple[str, ...]) -> CommandResult:
        try:
            result = self.runner.run(command)
        except Exception:
            return CommandResult("runner_error")
        if not isinstance(result, CommandResult):
            return CommandResult("runner_error")
        return result

    def _timestamp(self) -> str:
        now = self._wallclock()
        if not isinstance(now, dt.datetime):
            raise TypeError("wallclock must return a datetime")
        if now.tzinfo is None:
            now = now.replace(tzinfo=dt.timezone.utc)
        return (
            now.astimezone(dt.timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )

    def capture(
        self, phase: str, elapsed_s: float = 0.0, termination: str | None = None
    ) -> dict[str, Any]:
        if phase not in ("initial", "observation", "final"):
            raise ValueError("phase must be initial, observation or final")

        hal_res = self._run(CMD_HAL)
        if hal_res.ok:
            hal = parse_hal_combos(hal_res.stdout)
        elif hal_res.status in ("permission_denied", "unavailable") and _hal_target_lines(
            hal_res.stdout or ""
        ):
            # Mixed output: extract the populated target line before honoring
            # any denial markers, so incidental unrelated diagnostics do not
            # poison a valid HAL record.
            hal = parse_hal_combos(hal_res.stdout)
            if hal["status"] in ("empty", "unrecognized"):
                hal = _hal_base(hal_res.status)
        elif hal_res.status in ("empty", "command_failed"):
            # grep found no target line. Probe only for a direct dump denial,
            # without collecting or scanning unrelated diagnostics.
            denial_res = self._run(CMD_HAL_DENIAL_CHECK)
            if denial_res.status == "permission_denied":
                hal = _hal_base("permission_denied")
            elif denial_res.status in ("empty", "command_failed"):
                hal = _hal_base("unavailable")  # target absent, no denial found
            elif denial_res.ok:
                denial_parse = parse_hal_combos(denial_res.stdout)
                hal = _hal_base(
                    "permission_denied"
                    if denial_parse["status"] == "permission_denied"
                    else "unavailable"
                )
            else:
                hal = _hal_base(denial_res.status)
        else:
            # Includes a direct shell-level permission_denied, timeout, etc.
            hal = _hal_base(hal_res.status)

        wifi_res = self._run(CMD_WIFI_STATUS)
        if wifi_res.ok:
            wifi = parse_wifi_status(wifi_res.stdout, bssid_key=self._bssid_key)
        else:
            wifi = _wifi_base(wifi_res.status)

        conn_res = self._run(CMD_CONNECTIVITY)
        connectivity = (
            parse_connectivity(conn_res.stdout)
            if conn_res.ok
            else _connectivity_base(conn_res.status)
        )

        net_res = self._run(CMD_PROC_NET_DEV)
        cellular = (
            parse_proc_net_dev(net_res.stdout)
            if net_res.ok
            else _cellular_base(net_res.status)
        )

        stat_res = self._run(CMD_PROC_STAT)
        cpu = parse_proc_stat(stat_res.stdout) if stat_res.ok else _cpu_base(stat_res.status)
        load_res = self._run(CMD_PROC_LOADAVG)
        if load_res.ok:
            cpu["load1"], cpu["load5"], cpu["load15"] = parse_loadavg(load_res.stdout)

        mem_res = self._run(CMD_PROC_MEMINFO)
        memory = parse_meminfo(mem_res.stdout) if mem_res.ok else _memory_base(mem_res.status)

        thermal_res = self._run(CMD_THERMAL)
        thermal = (
            parse_thermalservice(thermal_res.stdout)
            if thermal_res.ok
            else _thermal_base(thermal_res.status)
        )

        prev = self._prev
        prev_wifi = prev["wifi"] if prev else None
        prev_cellular = prev["cellular"] if prev else None
        prev_cpu = prev["cpu"] if prev else None

        wifi["tx_deltas"] = _wifi_deltas(prev_wifi, wifi, phase)
        cellular["delta"] = _cellular_delta(prev_cellular, cellular, phase)
        cpu = _apply_cpu_delta(prev_cpu, cpu, phase)

        record: dict[str, Any] = {
            "schema": SCHEMA,
            "run_id": self.run_id,
            "seq": self._seq,
            "phase": phase,
            "elapsed_s": round(max(0.0, float(elapsed_s)), 3),
            "timestamp_utc": self._timestamp(),
            "termination": termination,
            "capture_status": "complete",
            "sources_failed": [],
            "wifi": wifi,
            "hal": hal,
            "connectivity": connectivity,
            "cellular": cellular,
            "cpu": cpu,
            "memory": memory,
            "thermal": thermal,
        }
        capture_state, failed = _capture_status(record)
        record["capture_status"] = capture_state
        record["sources_failed"] = failed
        self._seq += 1
        self._prev = record
        return record

    def run(
        self,
        seconds: float,
        interval: float,
        emit: Callable[[dict[str, Any]], None],
        *,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> dict[str, Any]:
        """Sample initial/observation/final records into emit."""
        seconds = float(seconds)
        interval = float(interval)
        if not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("seconds must be a positive finite number")
        if not math.isfinite(interval) or interval <= 0:
            raise ValueError("interval must be a positive finite number")
        if not callable(emit):
            raise ValueError("emit must be callable")
        now_fn = clock or time.monotonic
        sleep_fn = sleeper or time.sleep
        phases: dict[str, int] = {"initial": 0, "observation": 0, "final": 0}
        records = 0
        usable = False

        def deliver(record: dict[str, Any]) -> None:
            nonlocal records, usable
            emit(record)
            records += 1
            phases[record["phase"]] = phases.get(record["phase"], 0) + 1
            if record["capture_status"] != "failed":
                usable = True

        start = now_fn()
        deadline = start + seconds
        initial = self.capture("initial", 0.0)
        deliver(initial)

        # Fail fast on a missing adb binary: still emit a final record.
        if all(status == "adb_not_found" for status in _source_statuses(initial).values()):
            final_rec = self.capture("final", now_fn() - start, termination="adb_not_found")
            deliver(final_rec)
            return {
                "records": records,
                "phases": phases,
                "capture_status": final_rec["capture_status"],
                "usable": usable,
                "interrupted": False,
                "termination": "adb_not_found",
            }

        termination = "window_elapsed"
        interrupted = False
        final_rec = None
        try:
            while True:
                now = now_fn()
                if now >= deadline:
                    final_rec = self.capture("final", now_fn() - start, termination=termination)
                    deliver(final_rec)
                    break
                target = min(now + interval, deadline)
                wait = target - now
                if wait > 0:
                    sleep_fn(wait)
                now = now_fn()
                if now >= deadline:
                    final_rec = self.capture("final", now_fn() - start, termination=termination)
                    deliver(final_rec)
                    break
                obs = self.capture("observation", now - start)
                deliver(obs)
        except KeyboardInterrupt:
            interrupted = True
            termination = "interrupted"
            final_rec = self.capture("final", now_fn() - start, termination=termination)
            deliver(final_rec)

        final_status = final_rec["capture_status"] if final_rec is not None else "failed"
        return {
            "records": records,
            "phases": phases,
            "capture_status": final_status,
            "usable": usable,
            "interrupted": interrupted,
            "termination": termination,
        }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="android_continuity.py",
        description=(
            "Read-only, redacted ADB continuity observer for stock OnePlus "
            "(Android 17). Never toggles Wi-Fi, changes associations/routes, "
            "runs probes or sends traffic."
        ),
        epilog=(
            "Example: python tools/android_continuity.py --serial <SERIAL> "
            "--seconds 60 --interval 5 --output measurements/continuity.jsonl\n"
            "Records are appended as JSONL with phases initial, observation and final."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--serial",
        required=True,
        help="explicit adb device serial (selected with adb -s; never logged)",
    )
    parser.add_argument(
        "--seconds",
        type=float,
        default=30.0,
        help="observation window in seconds (default: 30)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="target seconds between samples (default: 5)",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="JSONL file to append redacted records to (created if missing)",
    )
    parser.add_argument(
        "--adb",
        default="adb",
        help="adb executable path (default: adb)",
    )
    parser.add_argument(
        "--command-timeout",
        type=float,
        default=10.0,
        help="per-command timeout in seconds (default: 10)",
    )
    return parser


def _json_line(record: dict[str, Any]) -> str:
    return json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n"


def main(
    argv: list[str] | None = None,
    *,
    runner: AdbRunner | None = None,
    clock: Callable[[], float] | None = None,
    sleeper: Callable[[float], None] | None = None,
    wallclock: Callable[[], dt.datetime] | None = None,
) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if not math.isfinite(args.seconds) or args.seconds <= 0:
        parser.error("--seconds must be a positive finite number")
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("--interval must be a positive finite number")
    if not math.isfinite(args.command_timeout) or args.command_timeout <= 0:
        parser.error("--command-timeout must be a positive finite number")

    try:
        if runner is None:
            runner = AdbRunner(
                args.serial, adb=args.adb, command_timeout_s=args.command_timeout
            )
        observer = ContinuityObserver(runner, wallclock=wallclock)
    except ValueError as exc:
        print(f"android_continuity: invalid argument: {exc}", file=sys.stderr)
        return 2

    output_path = Path(args.output)
    handle = None
    try:
        parent = output_path.parent
        if str(parent) not in ("", "."):
            parent.mkdir(parents=True, exist_ok=True)
        handle = open(output_path, "a", encoding="utf-8", newline="\n")
    except OSError as exc:
        print(
            f"android_continuity: cannot open output file ({type(exc).__name__})",
            file=sys.stderr,
        )
        return 1

    def emit(record: dict[str, Any]) -> None:
        assert handle is not None
        handle.write(_json_line(record))
        handle.flush()
        try:
            os.fsync(handle.fileno())
        except OSError:
            pass

    try:
        with handle:
            try:
                summary = observer.run(
                    args.seconds, args.interval, emit, clock=clock, sleeper=sleeper
                )
            except (OSError, ValueError, TypeError) as exc:
                print(
                    f"android_continuity: capture failed ({type(exc).__name__})",
                    file=sys.stderr,
                )
                return 1
    except KeyboardInterrupt:
        print("android_continuity: interrupted before final record completed", file=sys.stderr)
        return 130

    phases = summary["phases"]
    print(
        "android_continuity: "
        f"records={summary['records']} "
        f"phases={phases.get('initial', 0)}/{phases.get('observation', 0)}/{phases.get('final', 0)} "
        f"capture_status={summary['capture_status']} "
        f"usable={'true' if summary['usable'] else 'false'} "
        f"output={output_path}"
    )
    if summary["interrupted"]:
        print("android_continuity: interrupted; final record appended", file=sys.stderr)
        return 130
    if not summary["usable"]:
        print(
            "android_continuity: no usable telemetry captured; records still appended",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
