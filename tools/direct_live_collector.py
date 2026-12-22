#!/usr/bin/env python3
"""Passive live B0 collector for the direct-wireless watchdog schema (v0.6B).

This module only reads state that already exists.  It never forms or joins a
group, pairs, discovers a peer, installs/starts an app, starts an activity,
prompts for or changes a permission, changes a route, VPN, radio, adapter,
firewall or power setting, opens a socket, resolves a name, or sends traffic.
The default CLI transports are an explicit ordinary USB ADB device and
read-only Windows PowerShell/CIM, net adapter API, Win32 foreground and
registry-location queries.  Windows Location is never enabled and no
location-sensitive current-connection/SSID query is used.

Collector schema for tools/direct_watchdog.py
---------------------------------------------
LiveCollector.collect(phase) accepts phase "preflight", "during" or
"restoration" and returns the watchdog observation fields:

  fresh, age_ms, monitoring, sta, vpn, routes, tcp_sessions, internet, mobile,
  thermal, foreground, android_permissions

plus extra, redacted B0 diagnostics (location, interfaces, link_speeds,
app_eligibility, sources, timing, schema).  For preflight/during an
authorization_id is included only when the supervisor supplied it explicitly
via authorization_id= or authorization_provider=.  The collector never mints,
renews or imports lease issuance; the CLI/B0 path never includes one.

Trusted evidence that cannot be observed passively is injected and required:

  ap_observers[platform](context) -> {"status": "observed", "ap_id": opaque,
      "channel": int > 0, "band": "2.4GHz"|"5GHz"|"6GHz", "association_age_s":
      non-negative number}
      Required for BOTH "android" and "windows".  ap_id and channel/band are
      not inferred from adapter state, profile, IP address or a Wi-Fi API.
  android_vpn_policy_observer(context) -> {"status": "observed",
      "policy": "established", "target_uid_verified": true}
      Required to prove the actual app's VPN policy.  An active VPN seen from
      ADB shell is not app policy evidence.
  liveness_probe(context) -> {"status": "passed", "dns": "passed",
      "external_tcp": "passed"} (or equivalent per-control tokens)
      No liveness traffic is generated without this callback.  Absent/unknown
      is reported as unknown.
  foreground_observers[platform](context) -> {"status": "observed",
      "state": "foreground"|"background"} (optional override)
      The default Windows probe only reports whether this collector process
      owns the foreground window (normally background for a console script).
      A supervisor must inject foreground evidence for its actual app when the
      app, not the collector, is the foreground program.
  restoration_observer(context) for phase "restoration" ->
      {"status": "observed", "direct_residuals": {"android": [...],
       "windows": [...]}, "trial_pairings_present": [...]}
      Required for restoration.  Inability to observe residuals/pairings is
      never treated as an empty list.

Callbacks are bounded by callback_timeout_s; exceptions and timeouts become
fixed "unknown" reasons (exception text is never emitted).  Python cannot kill
a hung callback thread; it is abandoned as a daemon and its result ignored.

CLI (B0 only, no lease, no liveness traffic, no injected callbacks)
------------------------------------------------------------------
  python tools/direct_live_collector.py --json PATH --samples 2 [--adb PATH]

The CLI writes a redacted direct-live-collector B0 JSON report.  Trusted AP
observers, app VPN-policy evidence, liveness and restoration are not available
on the CLI and are therefore explicit unknowns; the report is not an approval
and the watchdog will reject it until a supervisor supplies that evidence and
a lease.

Redaction and limits
--------------------
Only allowlisted scalar fields and per-run keyed HMAC opaque references leave
this module.  Raw command output, exception text, serials, executable paths,
SSIDs, BSSIDs, MACs, IPs, gateways, interface/adapter/profile names, interface
GUIDs, package names, file paths, DNS servers, PIDs and lease ids are never
written to a report.  Opaque session references persist for the collector
instance/run, so baseline TCP entries are tracked individually rather than by
count.  Unknown, unavailable, denied, stale, timed-out or budget-exhausted
evidence fails closed at the watchdog.

Default watchdog policy (collector_timeout_s=1.0) may be too short for real
PowerShell+ADB sampling; the supervisor must set explicit collector and
observation deadlines from measured durations.  Timing values here are
monotonic, informational and never extend a watchdog deadline.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

try:  # reuse the existing redacted Android parsers where useful
    import android_continuity as ac
except Exception:  # pragma: no cover - import failure is handled fail-closed
    ac = None  # type: ignore[assignment]

try:
    import direct_watchdog as dw
except Exception:  # pragma: no cover - constants below cover standalone use
    dw = None  # type: ignore[assignment]

MODULE_VERSION = "v0.6B-live-collector/1"
OBSERVATION_SCHEMA = "direct-live-observation/1"
REPORT_SCHEMA = "direct-live-collector-b0/1"
COLLECTOR_NAME = "direct-live-collector"

PLATFORMS = ("android", "windows")
MAX_OBSERVATION_AGE_MS = int(getattr(dw, "MAX_OBSERVATION_AGE_MS", 15_000))
ANDROID_PACKAGE = "com.fastshare.app.directlab"
REQUIRED_PERMISSIONS = ("local_network", "nearby_wifi_devices")
PERMISSION_NAMES = {
    "local_network": "android.permission.ACCESS_LOCAL_NETWORK",
    "nearby_wifi_devices": "android.permission.NEARBY_WIFI_DEVICES",
}

# ---------------------------------------------------------------------------
# Fixed read-only command surface
# ---------------------------------------------------------------------------

ANDROID_COMMANDS: dict[str, tuple[str, ...]] = {
    "connectivity": ("dumpsys", "connectivity"),
    "wifi_status": ("cmd", "wifi", "status"),
    "package": ("dumpsys", "package", ANDROID_PACKAGE),
    "window": ("dumpsys", "window"),
    "location": ("settings", "get", "secure", "location_mode"),
    "routes": ("ip", "-4", "route", "show", "table", "all"),
    "thermal": ("dumpsys", "thermalservice"),
    "tcp_ss": ("ss", "-tan"),
    "tcp4": ("cat", "/proc/net/tcp"),
    "tcp6": ("cat", "/proc/net/tcp6"),
    "net_dev": ("cat", "/proc/net/dev"),
}
ALLOWED_REMOTE_COMMANDS = frozenset(ANDROID_COMMANDS.values())

_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_PERMISSION_RE = re.compile(
    r"Permission Denial|Permission denied|Operation not permitted|SecurityException",
    re.IGNORECASE,
)
_UNAVAILABLE_RE = re.compile(
    r"Can't find service|Unknown service|Unknown command|Unknown option|Unknown argument|"
    r"not found|inaccessible or not found",
    re.IGNORECASE,
)

PROBE_FAILURES = frozenset({
    "callback_deadline", "callback_timeout", "passive_not_ready", "rate_limited",
    "window_expired", "window_exhausted", "in_flight", "state_unavailable",
    "clock_inconsistent", "socket_unavailable", "probe_error",
})

_SOURCE_REASONS = frozenset(
    {
        "not_injected",
        "timeout",
        "callback_error",
        "budget_exhausted",
        "transport_unavailable",
        "adb_not_found",
        "permission_denied",
        "no_response",
        "unavailable",
        "empty",
        "command_failed",
        "os_error",
        "runner_error",
        "parse_error",
        "unrecognized",
        "package_not_installed",
        "permission_unobserved",
        "not_advertised",
        "cellular_counter_changed",
        "cellular_interfaces_changed",
        "underlay_not_proven",
        "contradiction",
        "source_unknown",
        "unsupported_platform",
        "powershell_not_found",
        "powershell_timeout",
        "powershell_failed",
        "powershell_invalid_json",
        "restoration_not_injected",
        "invalid_evidence",
        "unavailable_evidence",
        "worker_inactive",
        "worker_unknown",
        "android_platform_not_active",
    }
)


def _safe_reason(value: Any, default: str = "unavailable") -> str:
    return value if isinstance(value, str) and value in _SOURCE_REASONS else default


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _elapsed_ms(start: float, clock: Callable[[], float]) -> int:
    """Return non-negative elapsed monotonic milliseconds.

    clock must be a zero-argument callable (for example time.monotonic or a
    bound collector clock), never a previously evaluated clock() value.
    """
    now = clock()
    return max(0, int(round((float(now) - float(start)) * 1000.0)))


def _status_entry(status: str, reason: str | None = None) -> dict[str, Any]:
    return {"status": status, "reason": reason}


def _unknown_entry(reason: str) -> dict[str, Any]:
    return _status_entry("unknown", _safe_reason(reason))


def _bounded_call(
    func: Callable[..., Any], args: tuple[Any, ...], timeout_s: float
) -> tuple[str, Any]:
    """Run an injected callable with a hard wait bound; never expose its error."""
    if not callable(func):
        return "error", None
    if not _is_number(timeout_s) or float(timeout_s) <= 0:
        return "timeout", None
    done = threading.Event()
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = func(*args)
        except BaseException as exc:  # noqa: BLE001 - bounded boundary
            box["error"] = exc
        finally:
            done.set()

    worker = threading.Thread(target=target, daemon=True, name="direct-live-callback")
    worker.start()
    if not done.wait(float(timeout_s)):
        return "timeout", None
    if "error" in box:
        return "error", box["error"]
    return "ok", box.get("value")


class _Budget:
    __slots__ = ("clock", "deadline")

    def __init__(self, clock: Callable[[], float], started: float, total_s: float) -> None:
        self.clock = clock
        self.deadline = started + total_s

    def remaining(self) -> float:
        try:
            return max(0.0, self.deadline - float(self.clock()))
        except Exception:
            return 0.0

    def cap(self, limit_s: float) -> float:
        return min(float(limit_s), self.remaining())


class OpaqueRefs:
    """Stable per-collector HMAC references; the key never leaves memory."""

    def __init__(self, key: bytes | None = None) -> None:
        self._key = bytes(key) if key is not None else secrets.token_bytes(32)

    def ref(self, prefix: str, value: str) -> str:
        digest = hmac.new(
            self._key, (prefix + "\x00" + value).encode("utf-8", "replace"), hashlib.sha256
        ).hexdigest()[:24]
        return prefix + "_" + digest


class CommandResult:
    __slots__ = ("status", "stdout")

    def __init__(self, status: str, stdout: str = "") -> None:
        self.status = status
        self.stdout = stdout

    def __repr__(self) -> str:  # never include stdout or argv
        return f"CommandResult(status={self.status!r})"


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return ""


def _classify_output(text: str, returncode: int) -> CommandResult:
    if text and _PERMISSION_RE.search(text):
        return CommandResult("permission_denied", text)
    if text and _UNAVAILABLE_RE.search(text):
        return CommandResult("unavailable", text)
    if returncode != 0:
        return CommandResult("command_failed")
    return CommandResult("ok", text)


def _normalize_raw_result(raw: Any) -> CommandResult:
    if raw is None:
        return CommandResult("no_response")
    if isinstance(raw, CommandResult):
        return raw
    if isinstance(raw, str):
        return _classify_output(raw, 0)
    if isinstance(raw, (bytes, bytearray)):
        return _classify_output(_as_text(raw), 0)
    if hasattr(raw, "status") and hasattr(raw, "stdout"):
        status = str(getattr(raw, "status", "runner_error"))
        if status == "ok":
            return _classify_output(_as_text(getattr(raw, "stdout", "")), 0)
        return CommandResult(_safe_reason(status, "runner_error"))
    returncode: int | None = None
    stdout: Any = ""
    if isinstance(raw, (tuple, list)):
        if len(raw) >= 3:
            returncode, stdout = raw[0], raw[1]
        elif len(raw) == 2:
            returncode, stdout = raw[0], raw[1]
        else:
            return CommandResult("runner_error")
    elif hasattr(raw, "returncode"):
        returncode = getattr(raw, "returncode")
        stdout = getattr(raw, "stdout", "")
    else:
        return CommandResult("runner_error")
    if not _is_int(returncode):
        try:
            returncode = int(returncode)
        except (TypeError, ValueError):
            return CommandResult("runner_error")
    return _classify_output(_as_text(stdout), returncode)


def _default_adb_call(argv: list[str], timeout_s: float) -> CommandResult:
    try:
        completed = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            timeout=timeout_s,
            check=False,
            creationflags=0x08000000 if os.name == "nt" else 0,
        )
    except FileNotFoundError:
        return CommandResult("adb_not_found")
    except subprocess.TimeoutExpired:
        return CommandResult("timeout")
    except PermissionError:
        return CommandResult("permission_denied")
    except OSError:
        return CommandResult("os_error")
    except Exception:
        return CommandResult("runner_error")
    return _classify_output(_as_text(completed.stdout), int(completed.returncode))


# ---------------------------------------------------------------------------
# Android parsers
# ---------------------------------------------------------------------------


def parse_android_package_dump(text: Any, package: str = ANDROID_PACKAGE) -> dict[str, Any]:
    """Read only installed state and the two required runtime permission grants."""
    result: dict[str, Any] = {
        "status": "unknown",
        "reason": "parse_error",
        "installed": None,
        "local_network": "unknown",
        "nearby_wifi_devices": "unknown",
    }
    if not isinstance(text, str) or not text.strip():
        result["reason"] = "empty"
        return result
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    if _PERMISSION_RE.search(norm):
        result["reason"] = "permission_denied"
        return result
    marker = re.search(r"Package\s+\[?" + re.escape(package) + r"\]?(?:\s|\()", norm)
    cannot_find = re.search(r"Unable to find package", norm, re.IGNORECASE) is not None
    values: dict[str, set[bool]] = {name: set() for name in REQUIRED_PERMISSIONS}
    wanted = {perm: name for name, perm in PERMISSION_NAMES.items()}
    in_runtime = False
    runtime_indent = 0
    saw_runtime = False
    for raw_line in norm.splitlines():
        stripped = raw_line.strip()
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if stripped == "runtime permissions:":
            in_runtime = True
            runtime_indent = indent
            saw_runtime = True
            continue
        if in_runtime and stripped and indent <= runtime_indent:
            in_runtime = False
        if not in_runtime:
            continue
        match = re.match(
            r"^(android\.permission\.[A-Za-z0-9_]+):\s*granted=(true|false)\b",
            stripped,
        )
        if match and match.group(1) in wanted:
            values[wanted[match.group(1)]].add(match.group(2) == "true")
    if not saw_runtime:
        for line in norm.splitlines():
            match = re.match(
                r"^\s*(android\.permission\.[A-Za-z0-9_]+):\s*granted=(true|false)\b",
                line,
            )
            if match and match.group(1) in wanted:
                values[wanted[match.group(1)]].add(match.group(2) == "true")
    any_permission = any(values[name] for name in REQUIRED_PERMISSIONS)
    if cannot_find and not marker and not any_permission:
        result["installed"] = False
        result["reason"] = "package_not_installed"
        return result
    if marker and not cannot_find:
        result["installed"] = True
    else:
        result["reason"] = "package_not_installed"
        return result
    for name in REQUIRED_PERMISSIONS:
        vals = values[name]
        if vals == {True}:
            result[name] = "granted"
        elif vals == {False}:
            result[name] = "not_granted"
        else:
            result[name] = "unknown"
    if any(result[name] == "unknown" for name in REQUIRED_PERMISSIONS):
        result["reason"] = "permission_unobserved"
        return result
    result["status"] = "ok"
    result["reason"] = None
    return result


def parse_android_foreground(text: Any) -> dict[str, Any]:
    """Return foreground/background only; raw window titles are discarded."""
    if not isinstance(text, str) or not text.strip():
        return _unknown_entry("empty")
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    if _PERMISSION_RE.search(norm):
        return _unknown_entry("permission_denied")
    if _UNAVAILABLE_RE.search(norm):
        return _unknown_entry("unavailable")
    target = re.compile(r"(?<![\w.])" + re.escape(ANDROID_PACKAGE) + "/")
    current: list[str] = []
    focused: list[str] = []
    for line in norm.splitlines():
        match = re.search(r"\b(mCurrentFocus|mFocusedApp)=(.*)$", line)
        if not match:
            continue
        value = match.group(2).strip()
        if value.lower() in ("", "null", "none"):
            continue
        (current if match.group(1) == "mCurrentFocus" else focused).append(value)
    if current:
        state = "foreground" if all(target.search(value) for value in current) else "background"
        return _status_entry("ok") | {"state": state}
    if focused:
        state = "foreground" if all(target.search(value) for value in focused) else "background"
        return _status_entry("ok") | {"state": state}
    return _unknown_entry("unrecognized")


_ANDROID_LOCATION_LABELS = {0: "off", 1: "sensors_only", 2: "battery_saving", 3: "high_accuracy"}


def parse_android_location_mode(text: Any) -> dict[str, Any]:
    if not isinstance(text, str):
        return _unknown_entry("empty") | {"mode": None, "label": None}
    stripped = text.strip()
    if not re.fullmatch(r"[0-3]", stripped):
        if _PERMISSION_RE.search(stripped):
            return _unknown_entry("permission_denied") | {"mode": None, "label": None}
        return _unknown_entry("unrecognized") | {"mode": None, "label": None}
    mode = int(stripped)
    return _status_entry("ok") | {"mode": mode, "label": _ANDROID_LOCATION_LABELS[mode]}


def parse_android_link_speeds(text: Any) -> dict[str, Any]:
    """Read current Link speed fields only; ignore Max Supported values."""
    out: dict[str, Any] = {
        "status": "unknown",
        "reason": "not_advertised",
        "link_speed_mbps": None,
        "rx_mbps": None,
        "tx_mbps": None,
    }
    if not isinstance(text, str) or not text.strip():
        out["reason"] = "empty"
        return out
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    pattern = re.compile(
        r"(?P<prefix>(?:Max\s+Supported\s+)?(?:(?:Rx|Tx)\s+)?Link\s+speed)"
        r":\s*(?P<value>\d+(?:\.\d+)?)\s*Mbps\b",
        re.IGNORECASE,
    )
    for match in pattern.finditer(norm):
        prefix = match.group("prefix").lower()
        if "supported" in prefix or "max" in prefix:
            continue
        value = round(float(match.group("value")), 3)
        if not math.isfinite(value) or value < 0:
            continue
        if prefix.startswith("rx"):
            out["rx_mbps"] = value
        elif prefix.startswith("tx"):
            out["tx_mbps"] = value
        else:
            out["link_speed_mbps"] = value
    if any(out[key] is not None for key in ("link_speed_mbps", "rx_mbps", "tx_mbps")):
        out["status"] = "ok"
        out["reason"] = None
    return out


def _frequency_band(mhz: Any) -> str | None:
    if not _is_int(mhz):
        return None
    if 2400 <= mhz <= 2500:
        return "2.4ghz"
    if 4900 <= mhz <= 5895:
        return "5ghz"
    if 5925 <= mhz <= 7125:
        return "6ghz"
    return None


def _normalize_band(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    compact = re.sub(r"[\s_-]+", "", raw.strip().lower())
    return {
        "2.4ghz": "2.4ghz",
        "24ghz": "2.4ghz",
        "5ghz": "5ghz",
        "6ghz": "6ghz",
        "60ghz": "60ghz",
        "other": "other",
    }.get(compact)


def _normalize_network_prefix(raw: Any, version: int) -> ipaddress._BaseNetwork | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower()
    if text == "default" and version == 4:
        return ipaddress.ip_network("0.0.0.0/0")
    if text == "default" and version == 6:
        return ipaddress.ip_network("::/0")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if network.version != version or network.prefixlen > 1:
        return None
    return network


def parse_connectivity_detail(text: Any, refs: OpaqueRefs) -> dict[str, Any]:
    """Extract active agents, Wi-Fi validation and opaque interface refs."""
    if ac is None or not isinstance(text, str) or not text.strip():
        return {"status": "unknown", "reason": "unavailable"}
    base = ac.parse_connectivity(text)
    if base.get("status") != "ok":
        return {
            "status": "unknown",
            "reason": _safe_reason(base.get("status"), "source_unknown"),
            "base": base,
        }
    norm = ac._normalize_newlines(text)
    section, has_section = ac._current_networks_section(norm)
    agents: list[dict[str, Any]] = []
    if has_section and section:
        for block in ac._iter_network_agents(section):
            net_m = re.search(r"\bnetwork\{\s*(\d+)\s*\}", block)
            trans_m = re.search(r"\bTransports:\s*([A-Z_]+(?:\s*\|\s*[A-Z_]+)*)", block)
            if not net_m or not trans_m:
                continue
            nid = int(net_m.group(1))
            transports = sorted({t.strip() for t in trans_m.group(1).split("|") if t.strip()})
            caps_m = re.search(
                r"\bCapabilities:\s*([A-Z0-9_]+(?:\s*[&|]\s*[A-Z0-9_]+)*)", block
            )
            validated: bool | None = None
            if caps_m:
                caps = {c.strip() for c in re.split(r"[&|]", caps_m.group(1)) if c.strip()}
                validated = "VALIDATED" in caps
            iface_m = re.search(
                r"\b(?:InterfaceName|mInterfaceName):\s*([A-Za-z0-9_.@-]{1,64})", block
            )
            iface_ref = (
                refs.ref("if", "android:" + iface_m.group(1)) if iface_m else None
            )
            under_ids, under_kind = ac._parse_underlying_networks(block)
            agents.append(
                {
                    "network_id": nid,
                    "transports": transports,
                    "validated": validated,
                    "interface_ref": iface_ref,
                    "underlying_ids": under_ids,
                    "underlying_kind": under_kind,
                }
            )
    default_id = base.get("default_network_id")
    default_agent = next((a for a in agents if a["network_id"] == default_id), None)
    return {
        "status": "ok",
        "reason": None,
        "base": base,
        "agents": agents,
        "default_agent": default_agent,
    }


def parse_android_routes(text: Any, refs: OpaqueRefs) -> dict[str, Any]:
    """Parse candidate internet default prefixes without emitting routes."""
    out: dict[str, Any] = {"status": "unknown", "reason": "parse_error", "candidates": []}
    if not isinstance(text, str) or not text.strip():
        out["reason"] = "empty"
        return out
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    if _PERMISSION_RE.search(norm):
        out["reason"] = "permission_denied"
        return out
    if _UNAVAILABLE_RE.search(norm):
        out["reason"] = "unavailable"
        return out
    candidates: list[dict[str, Any]] = []
    saw_route_line = False
    for raw_line in norm.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        dev_m = re.search(r"\bdev\s+([A-Za-z0-9_.@-]{1,64})", line)
        if not dev_m:
            continue
        saw_route_line = True
        parts = line.split()
        prefix_token = parts[0]
        if prefix_token == "unicast" and len(parts) > 1:
            prefix_token = parts[1]
        network = _normalize_network_prefix(prefix_token, 4)
        if network is None:
            continue
        via_m = re.search(r"\bvia\s+([^\s]+)", line)
        metric_m = re.search(r"\bmetric\s+(\d+)\b", line)
        iface_ref = refs.ref("if", "android:" + dev_m.group(1))
        via = via_m.group(1).strip().lower() if via_m else None
        gw_raw = f"via:{via}|if:{iface_ref}" if via else f"onlink|if:{iface_ref}"
        gw_token = refs.ref("gw", "android:" + gw_raw)
        candidates.append(
            {
                "network": network,
                "prefix": str(network),
                "if_ref": iface_ref,
                "gateway_token": gw_token,
                "metric": int(metric_m.group(1)) if metric_m else 0,
            }
        )
    if not candidates and not saw_route_line:
        out["reason"] = "unrecognized"
        return out
    out["status"] = "ok"
    out["reason"] = None
    out["candidates"] = candidates
    return out


def _select_route_pair(
    candidates: Sequence[Mapping[str, Any]], version: int, allowed_if_ref: str | None = None
) -> tuple[Mapping[str, Any] | None, Mapping[str, Any] | None, bool]:
    """Pick the longest-prefix, lowest-metric route for both Internet halves."""
    targets = (
        (ipaddress.ip_address("1.1.1.1"), ipaddress.ip_address("128.1.1.1"))
        if version == 4
        else (ipaddress.ip_address("1::1"), ipaddress.ip_address("8000::1"))
    )
    selected: list[Mapping[str, Any] | None] = []
    for target in targets:
        usable = [
            c
            for c in candidates
            if c["network"].version == version
            and target in c["network"]
            and (allowed_if_ref is None or c.get("if_ref") == allowed_if_ref)
        ]
        usable.sort(
            key=lambda c: (
                -c["network"].prefixlen,
                int(c["metric"]),
                str(c.get("if_ref") or ""),
                str(c.get("gateway_token") or ""),
            )
        )
        selected.append(usable[0] if usable else None)
    split_one = bool(
        selected[0] is not None
        and selected[1] is not None
        and selected[0]["network"].prefixlen == 1
        and selected[1]["network"].prefixlen == 1
    )
    return selected[0], selected[1], split_one


def _derive_android_route_state(
    detail: Mapping[str, Any], route_parse: Mapping[str, Any], refs: OpaqueRefs
) -> tuple[str, str | None, dict[str, Any], bool | None, bool]:
    """Return routes source status/reason, watchdog entry, VPN tri-state, split."""
    unknown_entry = {
        "internet_default_route_present": None,
        "default_route_id": None,
        "gateway_id": None,
    }
    base = detail.get("base") if isinstance(detail.get("base"), Mapping) else {}
    if detail.get("status") != "ok" or base.get("status") != "ok":
        return "unknown", _safe_reason(detail.get("reason"), "source_unknown"), unknown_entry, None, False
    if route_parse.get("status") != "ok":
        return "unknown", _safe_reason(route_parse.get("reason"), "parse_error"), unknown_entry, None, False
    default_id = base.get("default_network_id")
    default_present = base.get("default_network_present")
    default_agent = detail.get("default_agent")
    validated_wifi = [
        a
        for a in detail.get("agents", [])
        if a.get("transports") == ["WIFI"] and a.get("validated") is True
    ]
    validated_wifi_ids = {a["network_id"] for a in validated_wifi}
    if default_present is False:
        entry = {
            "internet_default_route_present": False,
            "default_route_id": None,
            "gateway_id": None,
            "split_one_routes_used": False,
        }
        return "ok", None, entry, False, False
    if default_id is None or default_agent is None:
        return "unknown", "unavailable", unknown_entry, None, False
    iface_ref = default_agent.get("interface_ref")
    if not iface_ref:
        return "unknown", "unavailable", unknown_entry, None, False
    low, high, split_one = _select_route_pair(route_parse.get("candidates", []), 4, iface_ref)
    if low is None or high is None:
        entry = {
            "internet_default_route_present": False,
            "default_route_id": None,
            "gateway_id": None,
            "split_one_routes_used": False,
        }
        return "ok", None, entry, False, False
    transports = default_agent.get("transports", [])
    parts = [
        f"v4l:{low['prefix']}|{low['if_ref']}|{low['gateway_token']}",
        f"v4u:{high['prefix']}|{high['if_ref']}|{high['gateway_token']}",
    ]
    route_id = refs.ref(
        "rt", "android|" + str(default_id) + "|" + ",".join(transports) + "|" + "|".join(parts)
    )
    gateways = sorted({str(low["gateway_token"]), str(high["gateway_token"])})
    gateway_id = refs.ref("gws", "android|" + "|".join(gateways))
    entry = {
        "internet_default_route_present": True,
        "default_route_id": route_id,
        "gateway_id": gateway_id,
        "split_one_routes_used": split_one,
    }
    if "VPN" not in transports:
        # An active non-VPN system default does not rule out an app-specific
        # VPN when any VPN network is present.  Only an observed absence of
        # VPN networks is an observed false; otherwise fail closed as unknown.
        any_vpn = base.get("any_vpn")
        if any_vpn is True:
            return "ok", None, entry, None, split_one
        if any_vpn is False:
            return "ok", None, entry, False, split_one
        return "ok", None, entry, None, split_one
    wifi_agents = [a for a in detail.get("agents", []) if "WIFI" in a.get("transports", [])]
    if not validated_wifi_ids:
        # If Wi-Fi capability/validation itself was not parseable, do not turn
        # that uncertainty into an observed "not via VPN" result.
        if any(a.get("validated") is None for a in wifi_agents):
            return "ok", None, entry, None, split_one
        return "ok", None, entry, False, split_one
    underlay_kind = default_agent.get("underlying_kind")
    underlay_ids = default_agent.get("underlying_ids") or []
    if underlay_kind == "declared":
        if len(underlay_ids) == 1 and underlay_ids[0] in validated_wifi_ids:
            return "ok", None, entry, True, split_one
        return "ok", None, entry, False, split_one
    # Null/system-default/empty underlay cannot prove validated Wi-Fi is underneath.
    return "ok", None, entry, None, split_one


def _tokenize_tcp(refs: OpaqueRefs, platform: str, local: str, remote: str) -> str:
    raw = platform + "|" + local.strip().lower() + "|" + remote.strip().lower()
    return refs.ref("tcp", raw)


def parse_android_tcp_ss(text: Any, refs: OpaqueRefs) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "unknown", "reason": "parse_error", "sessions": []}
    if not isinstance(text, str) or not text.strip():
        out["reason"] = "empty"
        return out
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    if _PERMISSION_RE.search(norm):
        out["reason"] = "permission_denied"
        return out
    if _UNAVAILABLE_RE.search(norm):
        out["reason"] = "unavailable"
        return out
    header_seen = False
    tokens: set[str] = set()
    malformed = 0
    for raw_line in norm.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "Local Address" in line and "Peer Address" in line:
            header_seen = True
            continue
        parts = line.split()
        if len(parts) < 5:
            malformed += 1
            continue
        state = parts[0].upper()
        if state in ("STATE", "NETID"):
            header_seen = True
            continue
        if state not in ("ESTAB", "ESTABLISHED"):
            continue
        local, peer = parts[3], parts[4]
        if ":" not in local or ":" not in peer:
            malformed += 1
            continue
        tokens.add(_tokenize_tcp(refs, "android", local, peer))
    if not header_seen:
        out["reason"] = "unrecognized"
        return out
    out["status"] = "ok"
    out["reason"] = None
    out["sessions"] = sorted(tokens)
    return out


def parse_proc_net_tcp(text: Any, refs: OpaqueRefs) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "unknown", "reason": "parse_error", "sessions": []}
    if not isinstance(text, str) or not text.strip():
        out["reason"] = "empty"
        return out
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    if _PERMISSION_RE.search(norm):
        out["reason"] = "permission_denied"
        return out
    header_seen = False
    tokens: set[str] = set()
    for raw_line in norm.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("sl") and "local_address" in line:
            header_seen = True
            continue
        if not re.match(r"^\d+:\s", line):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        local, remote, state = parts[1], parts[2], parts[3].upper()
        if ":" not in local or ":" not in remote:
            continue
        if state == "01":
            tokens.add(_tokenize_tcp(refs, "android", local, remote))
    if not header_seen:
        out["reason"] = "unrecognized"
        return out
    out["status"] = "ok"
    out["reason"] = None
    out["sessions"] = sorted(tokens)
    return out


def _mobile_from_proc(text: Any) -> tuple[str, str | None, tuple[tuple[str, ...], tuple[int, int]] | None]:
    if ac is None:
        return "unknown", "unavailable", None
    parsed = ac.parse_proc_net_dev(text)
    status = parsed.get("status")
    if status == "no_cellular_interfaces":
        return "ok", None, ((), (0, 0))
    if status != "ok":
        return "unknown", _safe_reason(status, "parse_error"), None
    interfaces = parsed.get("interfaces")
    if not isinstance(interfaces, Mapping) or not interfaces:
        return "unknown", "parse_error", None
    fingerprint: list[str] = []
    rx_total = 0
    tx_total = 0
    for name, counters in interfaces.items():
        if not isinstance(name, str) or not isinstance(counters, Mapping):
            return "unknown", "parse_error", None
        rx = counters.get("rx_bytes")
        tx = counters.get("tx_bytes")
        if not _is_int(rx) or not _is_int(tx) or rx < 0 or tx < 0:
            return "unknown", "parse_error", None
        fingerprint.append(name)
        rx_total += int(rx)
        tx_total += int(tx)
    return "ok", None, (tuple(sorted(fingerprint)), (rx_total, tx_total))


# ---------------------------------------------------------------------------
# Windows parsers
# ---------------------------------------------------------------------------

_VPN_ADAPTER_RE = re.compile(
    r"(?i)(?:\bvpn\b|vpn$|wireguard|wintun|openvpn|tailscale|zerotier|anyconnect|globalprotect|"
    r"pulse[\s_-]*secure|fortinet|fortissl|sangfor|sonicwall|netextender|nordlynx|mullvad|"
    r"cloudflare[\s_-]*warp|tap-windows|tap-[a-z0-9]+vpn|check[\s_-]*point|"
    r"ikev2|l2tp|pptp|sstp|juniper|big-ip)"
)
_WIFI_ADAPTER_RE = re.compile(r"(?i)(?:wi-?fi|wireless|wlan|802\.11)")
_WINDOWS_STATUSES = frozenset(
    {"up", "down", "disconnected", "disabled", "not present", "not_present", "unknown"}
)


def _normalize_guid(value: Any) -> str | None:
    if not _nonempty_str(value):
        return None
    text = str(value).strip().strip("{}").lower()
    if re.fullmatch(r"[0-9a-f-]{1,64}", text):
        return text
    return None


def _speed_mbps(value: Any, *, bps_numeric: bool = True) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    number: float | None = None
    if _is_number(value):
        number = float(value) / 1_000_000.0 if bps_numeric else float(value)
    elif isinstance(value, str):
        text = value.strip().lower()
        if not text:
            return None
        match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(tbps|gbps|mbps|kbps|bps)?", text)
        if not match:
            return None
        number = float(match.group(1))
        unit = match.group(2)
        if unit == "tbps":
            number *= 1_000_000.0
        elif unit == "gbps":
            number *= 1_000.0
        elif unit == "kbps":
            number /= 1_000.0
        elif unit == "bps":
            number /= 1_000_000.0
        elif unit is None and bps_numeric:
            number /= 1_000_000.0
    if number is None or not math.isfinite(number) or number < 0:
        return None
    return round(number, 3)


def _raw_section(raw: Any, key: str) -> tuple[str, Any, str | None]:
    if not isinstance(raw, Mapping):
        return "unknown", None, "source_unknown"
    if key not in raw:
        return "unknown", None, "source_unknown"
    section = raw.get(key)
    if isinstance(section, (list, tuple)):
        return "ok", list(section), None
    if isinstance(section, Mapping):
        status = section.get("status")
        if status in ("ok", "observed"):
            value = section.get("value")
            if value is None:
                return "ok", [], None
            if isinstance(value, (list, tuple)):
                return "ok", list(value), None
            if isinstance(value, Mapping):
                return "ok", [value], None
            return "unknown", None, "parse_error"
        return "unknown", None, _safe_reason(section.get("reason"), "source_unknown")
    return "unknown", None, "source_unknown"


def _raw_state_section(raw: Any, key: str, field: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(raw, Mapping) or key not in raw:
        return _unknown_entry("source_unknown") | {field: "unknown"}
    section = raw.get(key)
    value: Any = None
    if isinstance(section, str):
        value = section
    elif isinstance(section, Mapping):
        status = section.get("status")
        if status not in ("ok", "observed"):
            return _unknown_entry(section.get("reason")) | {field: "unknown"}
        value = section.get(field)
        if value is None and isinstance(section.get("value"), str):
            value = section.get("value")
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in allowed:
            return _status_entry("ok") | {field: normalized}
    return _unknown_entry("invalid_evidence") | {field: "unknown"}


def _normalize_windows_adapters(raw: Any, refs: OpaqueRefs) -> dict[str, Any]:
    status, items, reason = _raw_section(raw, "adapters")
    if status != "ok":
        return {"status": "unknown", "reason": reason, "items": [], "by_index": {}}
    out: list[dict[str, Any]] = []
    by_index: dict[int, dict[str, Any]] = {}
    for item in items or []:
        if not isinstance(item, Mapping):
            continue
        try:
            if_index = int(item.get("ifIndex"))
        except (TypeError, ValueError):
            continue
        guid = _normalize_guid(item.get("InterfaceGuid"))
        identity = "guid:" + guid if guid else "ifindex:" + str(if_index)
        if_ref = refs.ref("if", "windows:" + identity)
        virtual = item.get("Virtual") is True
        hardware = item.get("HardwareInterface") is True
        name_desc = f"{item.get('Name') or ''} {item.get('InterfaceDescription') or ''}"
        vpn_keyword = bool(_VPN_ADAPTER_RE.search(name_desc))
        wifi = bool(
            str(item.get("MediaType") or "").lower() == "native 802.11"
            or "802.11" in str(item.get("PhysicalMediaType") or "").lower()
            or _WIFI_ADAPTER_RE.search(name_desc)
        )
        vpn_virtual = bool(virtual and vpn_keyword)
        kind = "vpn_virtual" if vpn_virtual else ("wlan" if wifi else ("other_virtual" if virtual else "other"))
        raw_status = str(item.get("Status") or "unknown").strip().lower().replace(" ", "_")
        shown_status = raw_status.replace("_", " ") if raw_status in _WINDOWS_STATUSES else "unknown"
        speed = _speed_mbps(item.get("Speed"), bps_numeric=True)
        if speed is None:
            speed = _speed_mbps(item.get("LinkSpeed"), bps_numeric=True)
        rx = _speed_mbps(item.get("ReceiveLinkSpeed"), bps_numeric=True)
        tx = _speed_mbps(item.get("TransmitLinkSpeed"), bps_numeric=True)
        summary = {
            "interface_ref": if_ref,
            "if_index": if_index,
            "kind": kind,
            "status": shown_status,
            "virtual": virtual,
            "hardware_interface": hardware,
            "wlan": wifi,
            "vpn_virtual": vpn_virtual,
            "link_speed_mbps": speed,
            "rx_link_speed_mbps": rx,
            "tx_link_speed_mbps": tx,
        }
        out.append(summary)
        by_index[if_index] = {"if_ref": if_ref, "vpn_virtual": vpn_virtual, "kind": kind}
    out.sort(key=lambda a: (a["if_index"], a["interface_ref"]))
    return {"status": "ok", "reason": None, "items": out, "by_index": by_index}


def _windows_route_candidate(
    item: Any,
    version: int,
    refs: OpaqueRefs,
    adapters_by_index: Mapping[int, Mapping[str, Any]],
    adapters_known: bool,
) -> dict[str, Any] | None:
    if not isinstance(item, Mapping):
        return None
    network = _normalize_network_prefix(item.get("DestinationPrefix"), version)
    if network is None:
        return None
    state = str(item.get("State") or "Alive").strip().lower()
    if state in ("dead", "invalid", "disconnected"):
        return None
    try:
        if_index = int(item.get("InterfaceIndex", item.get("ifIndex")))
        route_metric = int(item.get("RouteMetric"))
        interface_metric = int(item.get("InterfaceMetric"))
    except (TypeError, ValueError):
        return None
    if route_metric < 0 or interface_metric < 0:
        return None
    adapter = adapters_by_index.get(if_index)
    if adapter is not None:
        if_ref = str(adapter["if_ref"])
        vpn: bool | None = bool(adapter.get("vpn_virtual") is True)
    else:
        if_ref = refs.ref("if", "windows:ifindex:" + str(if_index))
        vpn = None if adapters_known else None
    raw_next_hop = str(item.get("NextHop") or "").strip().lower()
    if raw_next_hop in ("", "0.0.0.0", "::"):
        gateway_key = f"onlink|{if_ref}"
    else:
        gateway_key = f"via:{raw_next_hop}|{if_ref}"
    gateway_token = refs.ref("gw", f"windows|v{version}|" + gateway_key)
    identity = f"{network}|{if_ref}|{gateway_token}"
    return {
        "network": network,
        "prefix": str(network),
        "if_ref": if_ref,
        "gateway_token": gateway_token,
        "metric": route_metric + interface_metric,
        "vpn": vpn,
        "identity": identity,
        "version": version,
    }


def _derive_windows_route_state(
    raw: Any, adapters: Mapping[str, Any], refs: OpaqueRefs
) -> dict[str, Any]:
    unknown_entry = {
        "internet_default_route_present": None,
        "default_route_id": None,
        "gateway_id": None,
    }
    result: dict[str, Any] = {
        "routes4_status": "unknown",
        "routes4_reason": "source_unknown",
        "routes6_status": "unknown",
        "routes6_reason": "source_unknown",
        "routes_entry": unknown_entry,
        "routes_status": "unknown",
        "vpn_state": None,
        "split_one_routes_used": False,
    }
    status4, items4, reason4 = _raw_section(raw, "routes4")
    status6, items6, reason6 = _raw_section(raw, "routes6")
    result["routes4_status"] = status4
    result["routes4_reason"] = reason4
    result["routes6_status"] = status6
    result["routes6_reason"] = reason6
    if status4 != "ok":
        return result
    adapters_known = adapters.get("status") == "ok"
    by_index = adapters.get("by_index") or {}
    c4 = [
        c
        for c in (
            _windows_route_candidate(item, 4, refs, by_index, adapters_known)
            for item in (items4 or [])
        )
        if c is not None
    ]
    low4, high4, split4 = _select_route_pair(c4, 4)
    if low4 is None or high4 is None:
        result["routes_status"] = "ok"
        result["routes_entry"] = {
            "internet_default_route_present": False,
            "default_route_id": None,
            "gateway_id": None,
            "split_one_routes_used": False,
        }
        result["vpn_state"] = False
        return result
    vpn_flags = [low4.get("vpn"), high4.get("vpn")]
    if any(flag is False for flag in vpn_flags):
        vpn4: bool | None = False
    elif any(flag is None for flag in vpn_flags):
        vpn4 = None
    else:
        vpn4 = True
    parts = [f"v4l:{low4['identity']}", f"v4u:{high4['identity']}"]
    gw_tokens = {str(low4["gateway_token"]), str(high4["gateway_token"])}
    split_used = split4
    vpn6: bool | None = True
    if status6 != "ok":
        vpn6 = None
    else:
        c6 = [
            c
            for c in (
                _windows_route_candidate(item, 6, refs, by_index, adapters_known)
                for item in (items6 or [])
            )
            if c is not None
        ]
        any6 = bool(c6)
        if any6:
            low6, high6, split6 = _select_route_pair(c6, 6)
            parts.append(f"v6l:{low6['identity'] if low6 is not None else 'missing'}")
            parts.append(f"v6u:{high6['identity'] if high6 is not None else 'missing'}")
            for selected6 in (low6, high6):
                if selected6 is not None:
                    gw_tokens.add(str(selected6["gateway_token"]))
            if low6 is None or high6 is None:
                vpn6 = False
            else:
                flags6 = [low6.get("vpn"), high6.get("vpn")]
                if any(flag is False for flag in flags6):
                    vpn6 = False
                elif any(flag is None for flag in flags6):
                    vpn6 = None
                else:
                    vpn6 = True
            split_used = bool(split_used and split6)
    if vpn4 is False or vpn6 is False:
        vpn: bool | None = False
    elif vpn4 is None or vpn6 is None:
        vpn = None
    else:
        vpn = True
    route_id = refs.ref("rt", "windows|" + "|".join(parts))
    gateway_id = refs.ref("gws", "windows|" + "|".join(sorted(gw_tokens)))
    result["routes_status"] = "ok"
    result["routes_entry"] = {
        "internet_default_route_present": True,
        "default_route_id": route_id,
        "gateway_id": gateway_id,
        "split_one_routes_used": split_used,
    }
    result["vpn_state"] = vpn
    result["split_one_routes_used"] = split_used
    return result


def _normalize_windows_tcp(raw: Any, refs: OpaqueRefs) -> dict[str, Any]:
    status, items, reason = _raw_section(raw, "tcp")
    if status != "ok":
        return {"status": "unknown", "reason": reason, "sessions": []}
    tokens: set[str] = set()
    malformed = 0
    for item in items or []:
        if not isinstance(item, Mapping):
            malformed += 1
            continue
        state = str(item.get("State") or "").strip().lower()
        if state != "established":
            continue
        local = item.get("LocalAddress")
        peer = item.get("RemoteAddress")
        local_port = item.get("LocalPort")
        peer_port = item.get("RemotePort")
        if not _nonempty_str(local) or not _nonempty_str(peer):
            malformed += 1
            continue
        try:
            lp = int(local_port)
            rp = int(peer_port)
        except (TypeError, ValueError):
            malformed += 1
            continue
        if not (0 <= lp <= 65535 and 0 <= rp <= 65535):
            malformed += 1
            continue
        tokens.add(_tokenize_tcp(refs, "windows", f"{local}:{lp}", f"{peer}:{rp}"))
    if malformed and not tokens:
        return {"status": "unknown", "reason": "parse_error", "sessions": []}
    return {"status": "ok", "reason": None, "sessions": sorted(tokens)}


# ---------------------------------------------------------------------------
# Default read-only Windows probe
# ---------------------------------------------------------------------------

_WINDOWS_PS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
function Get-WhyUnknown($err) {
  $e = $err.Exception
  if ($e -is [System.UnauthorizedAccessException] -or $e -is [System.Security.SecurityException] -or $e -is [System.Management.Automation.PSSecurityException]) { return 'permission_denied' }
  if ($e -is [System.TimeoutException]) { return 'timeout' }
  return 'powershell_query_failed'
}
function Read-Section([scriptblock]$block) {
  try {
    $items = @(& $block)
    return @{ status = 'ok'; value = $items }
  } catch {
    return @{ status = 'unknown'; reason = (Get-WhyUnknown $_) }
  }
}
$out = [ordered]@{}
$out.adapters = Read-Section {
  Get-NetAdapter -ErrorAction Stop | ForEach-Object {
    $speed = $null; try { if ($null -ne $_.Speed) { $speed = [double]$_.Speed } } catch { }
    $rx = $null; try { if ($null -ne $_.ReceiveLinkSpeed) { $rx = [double]$_.ReceiveLinkSpeed } } catch { }
    $tx = $null; try { if ($null -ne $_.TransmitLinkSpeed) { $tx = [double]$_.TransmitLinkSpeed } } catch { }
    [pscustomobject]@{
      Name = [string]$_.Name
      InterfaceDescription = [string]$_.InterfaceDescription
      Status = [string]$_.Status
      ifIndex = [int]$_.ifIndex
      InterfaceGuid = [string]$_.InterfaceGuid
      Virtual = [bool]$_.Virtual
      HardwareInterface = [bool]$_.HardwareInterface
      MediaType = [string]$_.MediaType
      PhysicalMediaType = [string]$_.PhysicalMediaType
      LinkSpeed = [string]$_.LinkSpeed
      Speed = $speed
      ReceiveLinkSpeed = $rx
      TransmitLinkSpeed = $tx
    }
  }
}
$out.routes4 = Read-Section {
  Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop |
    Where-Object { $_.DestinationPrefix -match '^0\.0\.0\.0/(0|1)$' -or $_.DestinationPrefix -eq '128.0.0.0/1' } |
    ForEach-Object {
      [pscustomobject]@{
        InterfaceIndex = [int]$_.ifIndex
        DestinationPrefix = [string]$_.DestinationPrefix
        NextHop = [string]$_.NextHop
        RouteMetric = [int]$_.RouteMetric
        InterfaceMetric = [int]$_.InterfaceMetric
        Protocol = [string]$_.Protocol
        State = [string]$_.State
      }
    }
}
$out.routes6 = Read-Section {
  Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore -ErrorAction Stop |
    Where-Object { $_.DestinationPrefix -match '^::/(0|1)$' -or $_.DestinationPrefix -eq '8000::/1' } |
    ForEach-Object {
      [pscustomobject]@{
        InterfaceIndex = [int]$_.ifIndex
        DestinationPrefix = [string]$_.DestinationPrefix
        NextHop = [string]$_.NextHop
        RouteMetric = [int]$_.RouteMetric
        InterfaceMetric = [int]$_.InterfaceMetric
        Protocol = [string]$_.Protocol
        State = [string]$_.State
      }
    }
}
$out.tcp = Read-Section {
  Get-NetTCPConnection -State Established -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
      LocalAddress = [string]$_.LocalAddress
      LocalPort = [int]$_.LocalPort
      RemoteAddress = [string]$_.RemoteAddress
      RemotePort = [int]$_.RemotePort
      State = [string]$_.State
    }
  }
}
$out | ConvertTo-Json -Depth 6 -Compress
"""


def _windows_ps_unknown(reason: str) -> dict[str, Any]:
    item = {"status": "unknown", "reason": _safe_reason(reason, "powershell_failed")}
    return {"adapters": dict(item), "routes4": dict(item), "routes6": dict(item), "tcp": dict(item)}


def _run_windows_powershell(timeout_s: float) -> dict[str, Any]:
    if os.name != "nt":
        return _windows_ps_unknown("unsupported_platform")
    exe = "powershell.exe"
    encoded = base64.b64encode(_WINDOWS_PS_SCRIPT.encode("utf-16le")).decode("ascii")
    argv = [
        exe,
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        encoded,
    ]
    try:
        completed = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            timeout=timeout_s,
            check=False,
            creationflags=0x08000000,
        )
    except FileNotFoundError:
        return _windows_ps_unknown("powershell_not_found")
    except subprocess.TimeoutExpired:
        return _windows_ps_unknown("powershell_timeout")
    except Exception:
        return _windows_ps_unknown("powershell_failed")
    if completed.returncode != 0:
        return _windows_ps_unknown("powershell_failed")
    try:
        data = json.loads(_as_text(completed.stdout).lstrip("\ufeff"))
    except Exception:
        return _windows_ps_unknown("powershell_invalid_json")
    if not isinstance(data, dict):
        return _windows_ps_unknown("powershell_invalid_json")
    out: dict[str, Any] = {}
    for key in ("adapters", "routes4", "routes6", "tcp"):
        section = data.get(key)
        if isinstance(section, dict):
            out[key] = section
        else:
            out[key] = {"status": "unknown", "reason": "powershell_failed"}
    return out


def _windows_foreground_probe() -> dict[str, Any]:
    if os.name != "nt":
        return _unknown_entry("unsupported_platform") | {"state": "unknown"}
    try:
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)  # type: ignore[attr-defined]
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        hwnd = user32.GetForegroundWindow()
        pid = wintypes.DWORD(0)
        if hwnd:
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        state = "foreground" if int(pid.value) == os.getpid() else "background"
        return _status_entry("ok") | {"state": state}
    except Exception:
        return _unknown_entry("source_unknown") | {"state": "unknown"}


def _windows_location_probe() -> dict[str, Any]:
    """Read location consent registry state only; never query location itself."""
    if os.name != "nt":
        return _unknown_entry("unsupported_platform") | {"mode": "unknown"}
    try:
        import winreg  # type: ignore

        def read_value(root: Any, path: str, name: str) -> Any:
            try:
                with winreg.OpenKey(root, path) as key:
                    value, _kind = winreg.QueryValueEx(key, name)
                    return value
            except FileNotFoundError:
                return None
            except OSError:
                return None

        policy_path = r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors"
        consent_path = (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"
        )
        disable = read_value(winreg.HKEY_LOCAL_MACHINE, policy_path, "DisableLocation")
        if isinstance(disable, int) and disable == 1:
            return _status_entry("ok") | {"mode": "off"}
        let_apps = read_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors",
            "LetAppsAccessLocation",
        )
        if isinstance(let_apps, int) and let_apps == 2:
            return _status_entry("ok") | {"mode": "off"}
        hklm = read_value(winreg.HKEY_LOCAL_MACHINE, consent_path, "Value")
        hkcu = read_value(winreg.HKEY_CURRENT_USER, consent_path, "Value")
        if isinstance(hklm, str) and hklm.strip().lower() == "deny":
            return _status_entry("ok") | {"mode": "off"}
        if isinstance(hkcu, str) and hkcu.strip().lower() == "deny":
            return _status_entry("ok") | {"mode": "off"}
        if all(isinstance(v, str) and v.strip().lower() == "allow" for v in (hklm, hkcu)):
            return _status_entry("ok") | {"mode": "on"}
        return _unknown_entry("source_unknown") | {"mode": "unknown"}
    except Exception:
        return _unknown_entry("source_unknown") | {"mode": "unknown"}


# ---------------------------------------------------------------------------
# Live collector
# ---------------------------------------------------------------------------


class LiveCollector:
    """Passive Android+Windows observer wired to the watchdog observation schema.

    All callbacks are optional at construction so a B0 report can expose the
    missing trusted evidence explicitly; watchdog acceptance still requires
    them.  Injected android_runner/windows_runner make the whole class usable
    with offline fixtures and never invoke a device, OS command or network.
    """

    def __init__(
        self,
        *,
        adb: str = "adb",
        serial: str | None = None,
        android_runner: Callable[[list[str], float], Any] | None = None,
        windows_runner: Callable[[], Any] | None = None,
        ap_observers: Mapping[str, Callable[[Mapping[str, Any]], Any]] | None = None,
        foreground_observers: Mapping[str, Callable[[Mapping[str, Any]], Any]] | None = None,
        activity_observers: Mapping[str, Callable[[Mapping[str, Any]], Any]] | None = None,
        android_vpn_policy_observer: Callable[[Mapping[str, Any]], Any] | None = None,
        liveness_probe: Callable[[Mapping[str, Any]], Any] | None = None,
        restoration_observer: Callable[[Mapping[str, Any]], Any] | None = None,
        authorization_id: str | None = None,
        authorization_provider: Callable[[], str] | None = None,
        android_command_timeout_s: float = 3.0,
        callback_timeout_s: float = 1.0,
        windows_timeout_s: float = 8.0,
        expected_windows_location: str = "off",
        sample_timeout_s: float = 12.0,
        mobile_resample_delay_s: float = 0.05,
        max_thermal_level: int = 0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        refs: OpaqueRefs | None = None,
        run_id: str | None = None,
    ) -> None:
        if not isinstance(adb, str) or not adb.strip():
            raise ValueError("adb must be a non-empty executable path or name")
        if serial is not None and (
            not isinstance(serial, str)
            or not _SERIAL_RE.fullmatch(serial)
            or serial.startswith("-")
            or serial.startswith("emulator-")
            or ":" in serial
        ):
            raise ValueError("serial must be an explicit ordinary USB ADB serial")
        for name, value in (
            ("android_command_timeout_s", android_command_timeout_s),
            ("callback_timeout_s", callback_timeout_s),
            ("windows_timeout_s", windows_timeout_s),
            ("sample_timeout_s", sample_timeout_s),
        ):
            if not _is_number(value) or float(value) <= 0:
                raise ValueError(name + " must be a positive finite number")
        if not _is_number(mobile_resample_delay_s) or float(mobile_resample_delay_s) < 0:
            raise ValueError("mobile_resample_delay_s must be a finite non-negative number")
        if not _is_int(max_thermal_level) or max_thermal_level < 0:
            raise ValueError("max_thermal_level must be a non-negative integer")
        if not callable(clock) or not callable(sleep):
            raise ValueError("clock and sleep must be callable")
        for name, mapping in (
            ("ap_observers", ap_observers),
            ("foreground_observers", foreground_observers),
            ("activity_observers", activity_observers),
        ):
            if mapping is not None and not isinstance(mapping, Mapping):
                raise ValueError(name + " must be a mapping keyed by platform")
            if isinstance(mapping, Mapping):
                for platform, observer in mapping.items():
                    if platform not in PLATFORMS or not callable(observer):
                        raise ValueError(name + " must map android/windows to callables")
        for name, value in (
            ("android_vpn_policy_observer", android_vpn_policy_observer),
            ("liveness_probe", liveness_probe),
            ("restoration_observer", restoration_observer),
            ("authorization_provider", authorization_provider),
        ):
            if value is not None and not callable(value):
                raise ValueError(name + " must be callable")
        if authorization_id is not None and not _nonempty_str(authorization_id):
            raise ValueError("authorization_id must be a non-empty string when supplied")
        self._adb = adb
        self._explicit_serial = serial
        self._resolved_serial: str | None = serial
        self._android_runner = android_runner
        if expected_windows_location not in ("on", "off"):
            raise ValueError("explicit Windows Location baseline required")
        self._expected_windows_location = expected_windows_location
        self._windows_runner = windows_runner
        self._ap_observers = dict(ap_observers or {})
        self._foreground_observers = dict(foreground_observers or {})
        self._activity_observers = dict(activity_observers or {})
        self._android_vpn_policy_observer = android_vpn_policy_observer
        self._liveness_probe = liveness_probe
        self._restoration_observer = restoration_observer
        self._authorization_id = authorization_id
        self._authorization_provider = authorization_provider
        self._android_command_timeout_s = float(android_command_timeout_s)
        self._callback_timeout_s = float(callback_timeout_s)
        self._windows_timeout_s = float(windows_timeout_s)
        self._sample_timeout_s = float(sample_timeout_s)
        self._mobile_resample_delay_s = float(mobile_resample_delay_s)
        self._max_thermal_level = max_thermal_level
        self._clock = clock
        self._sleep = sleep
        self._refs = refs if isinstance(refs, OpaqueRefs) else OpaqueRefs()
        self._wifi_key = secrets.token_bytes(32)
        self._run_id = run_id if _nonempty_str(run_id) else "run_" + secrets.token_hex(8)

    # -- low level ADB -----------------------------------------------------
    def _run_adb_argv(self, argv: list[str], budget: _Budget, limit_s: float | None = None) -> CommandResult:
        timeout = budget.cap(self._android_command_timeout_s if limit_s is None else limit_s)
        if timeout <= 0:
            return CommandResult("timeout")
        if self._android_runner is None:
            return _default_adb_call(argv, timeout)
        outcome, raw = _bounded_call(self._android_runner, (argv, timeout), timeout)
        if outcome == "timeout":
            return CommandResult("timeout")
        if outcome == "error":
            exc = raw
            if isinstance(exc, TimeoutError):
                return CommandResult("timeout")
            if isinstance(exc, FileNotFoundError):
                return CommandResult("adb_not_found")
            if isinstance(exc, PermissionError):
                return CommandResult("permission_denied")
            return CommandResult("runner_error")
        return _normalize_raw_result(raw)

    def _resolve_serial(self, budget: _Budget) -> str | None:
        if self._resolved_serial is not None:
            return self._resolved_serial
        result = self._run_adb_argv([self._adb, "devices"], budget)
        if result.status != "ok":
            return None
        candidates: list[str] = []
        for line in result.stdout.replace("\r\n", "\n").replace("\r", "\n").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("List of devices") or stripped.startswith("*"):
                continue
            parts = stripped.split()
            if len(parts) < 2 or parts[1] != "device":
                continue
            serial = parts[0]
            if (
                not _SERIAL_RE.fullmatch(serial)
                or serial.startswith("-")
                or serial.startswith("emulator-")
                or ":" in serial
            ):
                continue
            candidates.append(serial)
        if len(candidates) != 1:
            return None
        self._resolved_serial = candidates[0]
        return self._resolved_serial

    def _android_exec(self, command_key: str, budget: _Budget) -> CommandResult:
        remote = ANDROID_COMMANDS[command_key]
        if remote not in ALLOWED_REMOTE_COMMANDS or not _nonempty_str(self._resolved_serial):
            return CommandResult("transport_unavailable")
        argv = [self._adb, "-s", self._resolved_serial, "shell", *remote]
        return self._run_adb_argv(argv, budget)

    @staticmethod
    def _dispatch_result(result: CommandResult) -> tuple[str, str | None, str]:
        if result.status == "ok":
            return "ok", None, result.stdout
        return "unknown", _safe_reason(result.status, "command_failed"), ""

    # -- Android probe -----------------------------------------------------
    def _collect_android(self, phase: str, budget: _Budget) -> dict[str, Any]:
        started = float(self._clock())
        sources: dict[str, dict[str, Any]] = {
            key: _unknown_entry("transport_unavailable")
            for key in (
                "connectivity",
                "wifi",
                "permissions",
                "foreground",
                "location",
                "routes",
                "tcp",
                "thermal",
                "mobile",
            )
        }
        state: dict[str, Any] = {
            "ready": False,
            "sources": sources,
            "wifi": {"status": "unknown", "connected": None, "band": None},
            "permissions": {
                "status": "unknown",
                "reason": "transport_unavailable",
                "installed": None,
                "local_network": "unknown",
                "nearby_wifi_devices": "unknown",
            },
            "foreground": _unknown_entry("transport_unavailable") | {"state": "unknown"},
            "location": _unknown_entry("transport_unavailable") | {"mode": None, "label": None},
            "routes_status": "unknown",
            "routes_reason": "transport_unavailable",
            "routes_entry": {
                "internet_default_route_present": None,
                "default_route_id": None,
                "gateway_id": None,
            },
            "vpn_state": None,
            "tcp": {"status": "unknown", "reason": "transport_unavailable", "sessions": []},
            "thermal": _unknown_entry("transport_unavailable") | {"level": None},
            "mobile": _unknown_entry("transport_unavailable") | {"samples": 0, "counter_bytes": None},
            "links": _unknown_entry("transport_unavailable")
            | {"link_speed_mbps": None, "rx_mbps": None, "tx_mbps": None},
            "connectivity_ok": False,
            "default_transports": None,
            "wifi_validated": None,
            "vpn_present": None,
            "wifi_enabled": None,
        }
        serial = self._resolve_serial(budget)
        if serial is None:
            state["duration_ms"] = _elapsed_ms(started, self._clock)
            return state

        # Connectivity
        detail: dict[str, Any] = {"status": "unknown", "reason": "transport_unavailable"}
        res = self._android_exec("connectivity", budget)
        dst, reason, text = self._dispatch_result(res)
        if dst != "ok":
            sources["connectivity"] = _unknown_entry(reason or "transport_unavailable")
        else:
            detail = parse_connectivity_detail(text, self._refs)
            if detail.get("status") == "ok":
                base = detail["base"]
                sources["connectivity"] = _status_entry("ok")
                state["connectivity_ok"] = True
                default_agent = detail.get("default_agent")
                if isinstance(default_agent, Mapping):
                    allowed_transports = {"WIFI": "wifi", "VPN": "vpn", "CELLULAR": "cellular", "ETHERNET": "ethernet", "BLUETOOTH": "bluetooth"}
                    state["default_transports"] = sorted(
                        {allowed_transports[t] for t in default_agent.get("transports", []) if t in allowed_transports}
                    ) or ["other"]
                elif base.get("default_network_present") is False:
                    state["default_transports"] = []
                state["wifi_validated"] = base.get("any_wifi_validated")
                state["vpn_present"] = base.get("any_vpn")
            else:
                sources["connectivity"] = _unknown_entry(detail.get("reason") or "source_unknown")
                detail = {"status": "unknown", "reason": detail.get("reason") or "source_unknown"}

        # Wi-Fi status
        res = self._android_exec("wifi_status", budget)
        dst, reason, text = self._dispatch_result(res)
        if dst != "ok" or ac is None:
            sources["wifi"] = _unknown_entry(reason or "unavailable")
            if dst == "ok":
                state["links"] = _unknown_entry("unavailable") | state["links"]
        else:
            wifi = ac.parse_wifi_status(text, bssid_key=self._wifi_key)
            if wifi.get("status") == "ok":
                sources["wifi"] = _status_entry("ok")
                state["wifi"] = {
                    "status": "ok",
                    "connected": wifi.get("connected"),
                    "band": _frequency_band(wifi.get("frequency_mhz")),
                    "enabled": wifi.get("enabled"),
                }
                state["wifi_enabled"] = wifi.get("enabled")
                links = parse_android_link_speeds(text)
                state["links"] = {
                    "status": links["status"],
                    "reason": links["reason"],
                    "link_speed_mbps": links["link_speed_mbps"],
                    "rx_mbps": links["rx_mbps"],
                    "tx_mbps": links["tx_mbps"],
                }
            else:
                why = _safe_reason(wifi.get("status"), "parse_error")
                sources["wifi"] = _unknown_entry(why)
                state["links"] = _unknown_entry(why) | state["links"]

        # Package permissions
        res = self._android_exec("package", budget)
        dst, reason, text = self._dispatch_result(res)
        if dst != "ok":
            sources["permissions"] = _unknown_entry(reason or "transport_unavailable")
        else:
            perms = parse_android_package_dump(text, ANDROID_PACKAGE)
            state["permissions"] = {
                "status": perms["status"],
                "reason": perms["reason"],
                "installed": perms["installed"],
                "local_network": perms["local_network"],
                "nearby_wifi_devices": perms["nearby_wifi_devices"],
            }
            if perms["status"] == "ok":
                sources["permissions"] = _status_entry("ok")
            else:
                sources["permissions"] = _unknown_entry(perms.get("reason") or "source_unknown")

        # Foreground focus
        res = self._android_exec("window", budget)
        dst, reason, text = self._dispatch_result(res)
        if dst != "ok":
            state["foreground"] = _unknown_entry(reason or "transport_unavailable") | {"state": "unknown"}
            sources["foreground"] = _unknown_entry(reason or "transport_unavailable")
        else:
            fg = parse_android_foreground(text)
            sources["foreground"] = _status_entry(fg["status"], fg.get("reason"))
            state["foreground"] = fg

        # Location mode
        res = self._android_exec("location", budget)
        dst, reason, text = self._dispatch_result(res)
        if dst != "ok":
            state["location"] = _unknown_entry(reason or "transport_unavailable") | {"mode": None, "label": None}
            sources["location"] = _unknown_entry(reason or "transport_unavailable")
        else:
            loc = parse_android_location_mode(text)
            sources["location"] = _status_entry(loc["status"], loc.get("reason"))
            state["location"] = loc

        # Routes
        res = self._android_exec("routes", budget)
        dst, reason, text = self._dispatch_result(res)
        if dst != "ok":
            route_parse = {"status": "unknown", "reason": reason or "transport_unavailable", "candidates": []}
        else:
            route_parse = parse_android_routes(text, self._refs)
        if detail.get("status") == "ok":
            r_status, r_reason, entry, vpn_state, _split = _derive_android_route_state(
                detail, route_parse, self._refs
            )
            state["routes_status"] = r_status
            state["routes_reason"] = r_reason
            state["routes_entry"] = entry
            state["vpn_state"] = vpn_state
            if r_status == "ok":
                sources["routes"] = _status_entry("ok")
            else:
                sources["routes"] = _unknown_entry(r_reason or "source_unknown")
        else:
            state["routes_reason"] = detail.get("reason") or "source_unknown"
            sources["routes"] = _unknown_entry(state["routes_reason"])

        # Thermal
        res = self._android_exec("thermal", budget)
        dst, reason, text = self._dispatch_result(res)
        if dst != "ok" or ac is None:
            sources["thermal"] = _unknown_entry(reason or "unavailable")
        else:
            thermal = ac.parse_thermalservice(text)
            level = thermal.get("thermal_status")
            if thermal.get("status") == "ok" and _is_int(level):
                state["thermal"] = _status_entry("observed") | {"level": int(level)}
                sources["thermal"] = _status_entry("ok")
            else:
                why = _safe_reason(thermal.get("status"), "parse_error")
                sources["thermal"] = _unknown_entry(why)
                state["thermal"] = _unknown_entry(why) | {"level": None}

        # Established TCP sessions: ss first, then /proc/net/tcp{,6}.
        res = self._android_exec("tcp_ss", budget)
        tcp: dict[str, Any] | None = None
        if res.status == "ok":
            parsed = parse_android_tcp_ss(res.stdout, self._refs)
            if parsed["status"] == "ok":
                tcp = parsed
        if tcp is None:
            if budget.remaining() <= 0:
                tcp = {"status": "unknown", "reason": "timeout", "sessions": []}
            else:
                res4 = self._android_exec("tcp4", budget)
                res6 = self._android_exec("tcp6", budget) if budget.remaining() > 0 else CommandResult("timeout")
                if res4.status == "ok" and res6.status == "ok":
                    p4 = parse_proc_net_tcp(res4.stdout, self._refs)
                    p6 = parse_proc_net_tcp(res6.stdout, self._refs)
                    if p4["status"] == "ok" and p6["status"] == "ok":
                        tcp = {
                            "status": "ok",
                            "reason": None,
                            "sessions": sorted(set(p4["sessions"]) | set(p6["sessions"])),
                        }
                if tcp is None:
                    reason_tcp = _safe_reason(res4.status, "unavailable") if res4.status != "ok" else "parse_error"
                    tcp = {"status": "unknown", "reason": reason_tcp, "sessions": []}
        state["tcp"] = tcp
        sources["tcp"] = _status_entry("ok") if tcp["status"] == "ok" else _unknown_entry(tcp.get("reason") or "source_unknown")

        # Mobile counters: two reads inside every observation so samples >= 2
        # is truthful and within-observation growth cannot pass preflight.
        reads: list[tuple[tuple[str, ...], tuple[int, int]]] = []
        read_reasons: list[str] = []
        for index in range(2):
            if index == 1 and self._mobile_resample_delay_s > 0 and budget.remaining() > 0:
                self._sleep(min(self._mobile_resample_delay_s, budget.remaining()))
            if budget.remaining() <= 0:
                read_reasons.append("timeout")
                continue
            res = self._android_exec("net_dev", budget)
            if res.status != "ok":
                read_reasons.append(_safe_reason(res.status, "command_failed"))
                continue
            m_status, m_reason, parsed_mobile = _mobile_from_proc(res.stdout)
            if m_status != "ok" or parsed_mobile is None:
                read_reasons.append(_safe_reason(m_reason, "parse_error"))
                continue
            reads.append(parsed_mobile)
        mobile_status = "unknown"
        mobile_reason: str | None = read_reasons[-1] if read_reasons else None
        counter: int | None = None
        if len(reads) == 2:
            counter = sum(reads[-1][1])
            if reads[0][0] != reads[1][0]:
                mobile_reason = "cellular_interfaces_changed"
            elif reads[0][1] != reads[1][1]:
                mobile_reason = "cellular_counter_changed"
            else:
                mobile_status = "ok"
                mobile_reason = None
        elif not mobile_reason:
            mobile_reason = "unavailable"
        if len(reads) == 1 and mobile_reason in ("timeout", None):
            counter = sum(reads[0][1])
        state["mobile"] = {
            "status": "observed" if mobile_status == "ok" else "unknown",
            "reason": mobile_reason if mobile_status != "ok" else None,
            "samples": len(reads),
            "counter_bytes": counter,
        }
        sources["mobile"] = _status_entry("ok") if mobile_status == "ok" else _unknown_entry(mobile_reason or "source_unknown")

        state["ready"] = bool(serial) and all(entry["status"] == "ok" for entry in sources.values())
        state["duration_ms"] = _elapsed_ms(started, self._clock)
        return state

    # -- Windows probe -----------------------------------------------------
    def _default_windows_runner(self) -> dict[str, Any]:
        raw = _run_windows_powershell(self._windows_timeout_s)
        raw["foreground"] = _windows_foreground_probe()
        raw["location"] = _windows_location_probe()
        return raw

    def _collect_windows(self, phase: str, budget: _Budget) -> dict[str, Any]:
        started = float(self._clock())
        runner = self._windows_runner if self._windows_runner is not None else self._default_windows_runner
        timeout = budget.cap(self._windows_timeout_s)
        raw: Any = None
        raw_reason: str | None = None
        if timeout <= 0:
            raw_reason = "timeout"
        else:
            outcome, value = _bounded_call(runner, (), timeout)
            if outcome == "ok":
                if isinstance(value, Mapping):
                    raw = value
                else:
                    raw_reason = "invalid_evidence"
            elif outcome == "timeout":
                raw_reason = "timeout"
            else:
                raw_reason = "source_unknown"

        # If the whole runner failed, every section is explicitly unknown.
        adapters_raw = raw
        routes_raw = raw
        tcp_raw = raw
        foreground_raw = raw
        location_raw = raw
        adapters = _normalize_windows_adapters(adapters_raw, self._refs)
        if raw is None and raw_reason:
            adapters = {"status": "unknown", "reason": raw_reason, "items": [], "by_index": {}}
        route_state = _derive_windows_route_state(routes_raw, adapters, self._refs)
        if raw is None and raw_reason:
            route_state["routes4_status"] = "unknown"
            route_state["routes4_reason"] = raw_reason
            route_state["routes6_status"] = "unknown"
            route_state["routes6_reason"] = raw_reason
            route_state["routes_status"] = "unknown"
            route_state["vpn_state"] = None
        tcp = _normalize_windows_tcp(tcp_raw, self._refs)
        if raw is None and raw_reason:
            tcp = {"status": "unknown", "reason": raw_reason, "sessions": []}
        foreground = _raw_state_section(
            foreground_raw, "foreground", "state", {"foreground", "background"}
        )
        if raw is None and raw_reason:
            foreground = _unknown_entry(raw_reason) | {"state": "unknown"}
        location = _raw_state_section(location_raw, "location", "mode", {"off", "on"})
        if raw is None and raw_reason:
            location = _unknown_entry(raw_reason) | {"mode": "unknown"}

        sources: dict[str, dict[str, Any]] = {
            "adapters": _status_entry(adapters["status"], adapters.get("reason")),
            "routes4": _status_entry(route_state["routes4_status"], route_state.get("routes4_reason")),
            "routes6": _status_entry(route_state["routes6_status"], route_state.get("routes6_reason")),
            "routes": _status_entry(
                "ok" if route_state["routes_status"] == "ok" else "unknown",
                None if route_state["routes_status"] == "ok" else "source_unknown",
            ),
            "vpn_default_route": _status_entry(
                "ok" if route_state["vpn_state"] is not None else "unknown",
                None if route_state["vpn_state"] is not None else "unavailable",
            ),
            "tcp": _status_entry(tcp["status"], tcp.get("reason")),
            "foreground": _status_entry(foreground["status"], foreground.get("reason")),
            "location": _status_entry(location["status"], location.get("reason")),
        }
        adapter_items = adapters.get("items", [])
        speed_items = [
            {
                "interface_ref": item["interface_ref"],
                "kind": item["kind"],
                "status": item["status"],
                "link_speed_mbps": item["link_speed_mbps"],
                "rx_link_speed_mbps": item["rx_link_speed_mbps"],
                "tx_link_speed_mbps": item["tx_link_speed_mbps"],
            }
            for item in adapter_items
        ]
        if adapters["status"] != "ok":
            links = _unknown_entry(adapters.get("reason") or "source_unknown") | {"adapters": []}
        elif any(item["link_speed_mbps"] is not None or item["rx_link_speed_mbps"] is not None or item["tx_link_speed_mbps"] is not None for item in speed_items):
            links = _status_entry("ok") | {"adapters": speed_items}
        else:
            links = _unknown_entry("not_advertised") | {"adapters": speed_items}
        ready = all(entry["status"] == "ok" for entry in sources.values())
        return {
            "ready": ready,
            "sources": sources,
            "interfaces": {
                "status": adapters["status"],
                "reason": adapters.get("reason"),
                "items": adapter_items,
            },
            "routes_status": route_state["routes_status"],
            "routes_reason": None if route_state["routes_status"] == "ok" else (route_state.get("routes4_reason") or "source_unknown"),
            "routes_entry": route_state["routes_entry"],
            "vpn_state": route_state["vpn_state"],
            "split_one_routes_used": route_state["split_one_routes_used"],
            "tcp": tcp,
            "foreground": foreground,
            "location": location,
            "links": links,
            "duration_ms": _elapsed_ms(started, self._clock),
        }

    # -- injected evidence -------------------------------------------------
    def _context(self, phase: str, platform: str | None, budget: _Budget) -> dict[str, Any]:
        out: dict[str, Any] = {
            "phase": phase,
            "run_id": self._run_id,
            "remaining_ms": max(0, int(round(budget.remaining() * 1000))),
        }
        if platform is not None:
            out["platform"] = platform
        return out

    def _callback(self, func: Callable[[Mapping[str, Any]], Any] | None, context: Mapping[str, Any], budget: _Budget) -> tuple[str, Any, int]:
        started = float(self._clock())
        if func is None:
            return "not_injected", None, 0
        timeout = budget.cap(self._callback_timeout_s)
        if timeout <= 0:
            return "timeout", None, 0
        outcome, value = _bounded_call(func, (dict(context),), timeout)
        elapsed = _elapsed_ms(started, self._clock)
        if outcome == "ok":
            return "ok", value, elapsed
        if outcome == "timeout":
            return "timeout", None, elapsed
        return "error", None, elapsed

    def _collect_sta(
        self, platform: str, phase: str, budget: _Budget, android: Mapping[str, Any]
    ) -> tuple[dict[str, Any], dict[str, Any], int]:
        unknown = {
            "status": "unknown",
            "ap_id": None,
            "channel": None,
            "band": None,
            "association_age_s": None,
        }
        observer = self._ap_observers.get(platform)
        outcome, value, elapsed = self._callback(observer, self._context(phase, platform, budget), budget)
        if outcome != "ok":
            reason = {"not_injected": "not_injected", "timeout": "timeout", "error": "callback_error"}[outcome]
            return unknown, _unknown_entry(reason), elapsed
        if isinstance(value, Mapping) and isinstance(value.get("sta"), Mapping):
            value = value.get("sta")
        if not isinstance(value, Mapping):
            return unknown, _unknown_entry("invalid_evidence"), elapsed
        if value.get("status") not in ("observed", "ok"):
            return unknown, _unknown_entry(value.get("reason") or "unavailable_evidence"), elapsed
        ap_raw = value.get("ap_id")
        channel = value.get("channel")
        band = _normalize_band(value.get("band"))
        age = value.get("association_age_s")
        if (
            not _nonempty_str(ap_raw)
            or not _is_int(channel)
            or channel <= 0
            or channel > 100_000
            or band is None
            or not _is_number(age)
            or float(age) < 0
        ):
            return unknown, _unknown_entry("invalid_evidence"), elapsed
        if platform == "android":
            wifi = android.get("wifi") or {}
            if wifi.get("status") == "ok":
                if wifi.get("connected") is False:
                    return unknown, _unknown_entry("contradiction"), elapsed
                wifi_band = wifi.get("band")
                if wifi_band is not None and wifi_band != band:
                    return unknown, _unknown_entry("contradiction"), elapsed
        entry = {
            "status": "observed",
            "ap_id": self._refs.ref("ap", "ap|" + str(ap_raw).strip().casefold()),
            "channel": int(channel),
            "band": band,
            "association_age_s": round(float(age), 3),
        }
        return entry, _status_entry("ok"), elapsed

    def _collect_foreground_override(
        self, platform: str, phase: str, budget: _Budget
    ) -> tuple[dict[str, Any], dict[str, Any], int]:
        observer = self._foreground_observers.get(platform)
        unknown = {"status": "unknown", "state": "unknown"}
        outcome, value, elapsed = self._callback(
            observer, self._context(phase, platform, budget), budget
        )
        if outcome != "ok":
            reason = {"not_injected": "not_injected", "timeout": "timeout", "error": "callback_error"}[outcome]
            return unknown, _unknown_entry(reason), elapsed
        state: Any = None
        if isinstance(value, str):
            state = value
        elif isinstance(value, Mapping) and value.get("status") in ("ok", "observed"):
            state = value.get("state")
        if isinstance(state, str) and state.strip().lower() in ("foreground", "background"):
            return (
                {"status": "ok", "state": state.strip().lower()},
                _status_entry("ok"),
                elapsed,
            )
        return unknown, _unknown_entry("invalid_evidence"), elapsed

    def _collect_activity_override(
        self, platform: str, phase: str, budget: _Budget
    ) -> tuple[dict[str, Any], dict[str, Any], int]:
        observer = self._activity_observers.get(platform)
        unknown = {"status": "unknown", "state": "unknown"}
        outcome, value, elapsed = self._callback(
            observer, self._context(phase, platform, budget), budget
        )
        if outcome != "ok":
            reason = {"not_injected": "not_injected", "timeout": "timeout", "error": "callback_error"}[outcome]
            return unknown, _unknown_entry(reason), elapsed
        state: Any = None
        if isinstance(value, bool):
            state = "active" if value else "inactive"
        elif isinstance(value, str):
            state = value
        elif isinstance(value, Mapping) and value.get("status") in ("ok", "observed"):
            if isinstance(value.get("state"), str):
                state = value.get("state")
            elif type(value.get("active")) is bool:
                state = "active" if value["active"] else "inactive"
        if isinstance(state, str) and state.strip().lower() in ("active", "inactive"):
            return (
                {"status": "ok", "state": state.strip().lower()},
                _status_entry("ok"),
                elapsed,
            )
        return unknown, _unknown_entry("invalid_evidence"), elapsed

    def _collect_android_vpn_policy(self, phase: str, budget: _Budget) -> tuple[str, dict[str, Any], int]:
        outcome, value, elapsed = self._callback(
            self._android_vpn_policy_observer, self._context(phase, "android", budget), budget
        )
        if outcome != "ok":
            reason = {"not_injected": "not_injected", "timeout": "timeout", "error": "callback_error"}[outcome]
            return "unknown", _unknown_entry(reason), elapsed
        if not isinstance(value, Mapping):
            return "unknown", _unknown_entry("invalid_evidence"), elapsed
        if value.get("status") not in ("observed", "ok"):
            return "unknown", _unknown_entry(value.get("reason") or "unavailable_evidence"), elapsed
        for flag in ("bypass", "bypassed", "assumed", "elevated", "auto_grant"):
            if value.get(flag) is True:
                return "unknown", _unknown_entry("invalid_evidence"), elapsed
        if value.get("target_uid_verified") is not True:
            return "unknown", _unknown_entry("unavailable_evidence"), elapsed
        for verified_key in ("app_uid_verified", "uid_verified"):
            if verified_key in value and value.get(verified_key) is not True:
                return "unknown", _unknown_entry("unavailable_evidence"), elapsed
        policy = value.get("policy", value.get("app_policy", value.get("android_app_policy")))
        if policy == "established":
            return "established", _status_entry("ok"), elapsed
        if isinstance(policy, str) and policy in ("not_established", "unavailable", "unknown"):
            return "unknown", _unknown_entry("unavailable_evidence"), elapsed
        return "unknown", _unknown_entry("invalid_evidence"), elapsed

    def _collect_liveness(self, phase: str, budget: _Budget) -> tuple[dict[str, Any], dict[str, Any], int]:
        unknown = {"status": "unknown", "dns": "unknown", "external_tcp": "unknown"}
        outcome, value, elapsed = self._callback(
            self._liveness_probe, self._context(phase, None, budget), budget
        )
        if outcome != "ok":
            reason = {"not_injected": "not_injected", "timeout": "timeout", "error": "callback_error"}[outcome]
            return unknown, _unknown_entry(reason), elapsed
        if isinstance(value, bool):
            state = "passed" if value else "failed"
            return {"status": state, "dns": state, "external_tcp": state}, _status_entry("ok"), elapsed
        if not isinstance(value, Mapping):
            return unknown, _unknown_entry("invalid_evidence"), elapsed
        dns = value.get("dns")
        tcp = value.get("external_tcp")
        if dns not in ("passed", "failed", "unknown") or tcp not in ("passed", "failed", "unknown"):
            return unknown, _unknown_entry("invalid_evidence"), elapsed
        if dns == "passed" and tcp == "passed":
            status = "passed"
        elif "failed" in (dns, tcp):
            status = "failed"
        else:
            status = "unknown"
        overall = value.get("status")
        if overall == "failed":
            status = "failed"
        elif status == "passed" and overall not in (None, "passed", "ok"):
            status = "unknown"
        evidence_status = "ok" if status == "passed" else ("unknown" if status == "unknown" else "unknown")
        reason = None if status == "passed" else ("unavailable_evidence" if status == "unknown" else "unavailable_evidence")
        return {"status": status, "dns": dns, "external_tcp": tcp}, _status_entry(evidence_status, reason), elapsed

    def _collect_restoration(self, phase: str, budget: _Budget) -> tuple[dict[str, Any] | None, int]:
        if phase != "restoration":
            return None, 0
        outcome, value, elapsed = self._callback(
            self._restoration_observer, self._context(phase, None, budget), budget
        )
        empty_unknown = {
            "status": "unknown",
            "reason": "restoration_not_injected" if outcome == "not_injected" else (
                "timeout" if outcome == "timeout" else "callback_error"
            ),
            "direct_residuals": None,
            "trial_pairings_present": None,
        }
        if outcome != "ok" or not isinstance(value, Mapping):
            return empty_unknown, elapsed
        if value.get("status") not in ("observed", "ok"):
            return _unknown_entry(value.get("reason") or "unavailable_evidence") | {
                "direct_residuals": None,
                "trial_pairings_present": None,
            }, elapsed
        residuals = value.get("direct_residuals")
        pairings = value.get("trial_pairings_present")
        if not isinstance(residuals, Mapping) or not isinstance(pairings, list):
            return _unknown_entry("invalid_evidence") | {
                "direct_residuals": None,
                "trial_pairings_present": None,
            }, elapsed
        token_residuals: dict[str, list[str]] = {}
        for platform in PLATFORMS:
            items = residuals.get(platform)
            if not isinstance(items, list):
                return _unknown_entry("invalid_evidence") | {
                    "direct_residuals": None,
                    "trial_pairings_present": None,
                }, elapsed
            token_residuals[platform] = [
                self._refs.ref("res", f"residual|{platform}|{index}|{item!r}")
                for index, item in enumerate(items)
            ]
        if not all(_nonempty_str(item) for item in pairings):
            return _unknown_entry("invalid_evidence") | {
                "direct_residuals": None,
                "trial_pairings_present": None,
            }, elapsed
        token_pairings = [
            self._refs.ref("pair", f"pairing|{index}|{item}")
            for index, item in enumerate(pairings)
        ]
        return {
            "status": "observed",
            "reason": None,
            "direct_residuals": token_residuals,
            "trial_pairings_present": token_pairings,
        }, elapsed

    def _resolve_authorization(self, phase: str, budget: _Budget) -> tuple[str | None, int]:
        if phase not in ("preflight", "during"):
            return None, 0
        if self._authorization_provider is not None:
            started = float(self._clock())
            timeout = budget.cap(self._callback_timeout_s)
            if timeout <= 0:
                return None, 0
            outcome, value = _bounded_call(self._authorization_provider, (), timeout)
            elapsed = _elapsed_ms(started, self._clock)
            if outcome == "ok" and _nonempty_str(value):
                return str(value), elapsed
            return None, elapsed
        if _nonempty_str(self._authorization_id):
            return str(self._authorization_id), 0
        return None, 0

    # -- observation assembly ---------------------------------------------
    def _empty_observation(self, phase: str, started: float, reason: str = "source_unknown") -> dict[str, Any]:
        android = {
            "ready": False,
            "sources": {},
            "wifi": {"status": "unknown", "connected": None, "band": None},
            "permissions": {"status": "unknown", "reason": reason, "installed": None, "local_network": "unknown", "nearby_wifi_devices": "unknown"},
            "foreground": _unknown_entry(reason) | {"state": "unknown"},
            "location": _unknown_entry(reason) | {"mode": None, "label": None},
            "routes_status": "unknown", "routes_reason": reason,
            "routes_entry": {"internet_default_route_present": None, "default_route_id": None, "gateway_id": None},
            "vpn_state": None,
            "tcp": {"status": "unknown", "reason": reason, "sessions": []},
            "thermal": _unknown_entry(reason) | {"level": None},
            "mobile": _unknown_entry(reason) | {"samples": 0, "counter_bytes": None},
            "links": _unknown_entry(reason) | {"link_speed_mbps": None, "rx_mbps": None, "tx_mbps": None},
            "connectivity_ok": False, "default_transports": None, "wifi_validated": None,
            "vpn_present": None, "wifi_enabled": None, "duration_ms": 0,
        }
        windows = {
            "ready": False, "sources": {},
            "interfaces": {"status": "unknown", "reason": reason, "items": []},
            "routes_status": "unknown", "routes_reason": reason,
            "routes_entry": {"internet_default_route_present": None, "default_route_id": None, "gateway_id": None},
            "vpn_state": None, "split_one_routes_used": False,
            "tcp": {"status": "unknown", "reason": reason, "sessions": []},
            "foreground": _unknown_entry(reason) | {"state": "unknown"},
            "location": _unknown_entry(reason) | {"mode": "unknown"},
            "links": _unknown_entry(reason) | {"adapters": []}, "duration_ms": 0,
        }
        sta = {
            p: ({"status": "unknown", "ap_id": None, "channel": None, "band": None, "association_age_s": None}, _unknown_entry(reason))
            for p in PLATFORMS
        }
        return self._compose(
            phase, started, android, windows, sta, "unknown", _unknown_entry(reason),
            {"status": "unknown", "dns": "unknown", "external_tcp": "unknown"}, _unknown_entry(reason),
            None, None, 0, 0, 0, 0,
        )

    def observe(self, phase: str = "b0") -> dict[str, Any]:
        """Collect one fresh observation for b0/preflight/during/restoration."""
        if phase not in ("b0", "preflight", "during", "restoration"):
            raise ValueError("phase must be 'b0', 'preflight', 'during' or 'restoration'")
        started = float(self._clock())
        budget = _Budget(self._clock, started, self._sample_timeout_s)
        try:
            auth_id, auth_ms = self._resolve_authorization(phase, budget)
            android = self._collect_android(phase, budget)
            windows = self._collect_windows(phase, budget)
            callback_ms = auth_ms
            sta: dict[str, Any] = {}
            for platform in PLATFORMS:
                entry, source, elapsed = self._collect_sta(platform, phase, budget, android)
                sta[platform] = (entry, source)
                callback_ms += elapsed
            for platform, state in (("android", android), ("windows", windows)):
                if platform in self._foreground_observers:
                    fg_entry, fg_source, elapsed = self._collect_foreground_override(platform, phase, budget)
                    state["foreground"] = fg_entry
                    if isinstance(state.get("sources"), dict):
                        state["sources"]["foreground"] = fg_source
                        state["ready"] = all(
                            isinstance(entry, Mapping) and entry.get("status") == "ok"
                            for entry in state["sources"].values()
                        )
                    callback_ms += elapsed
                if platform in self._activity_observers:
                    act_entry, act_source, elapsed = self._collect_activity_override(platform, phase, budget)
                    state["activity"] = act_entry
                    if isinstance(state.get("sources"), dict):
                        state["sources"]["activity"] = act_source
                    callback_ms += elapsed
            vpn_policy, vpn_policy_source, elapsed = self._collect_android_vpn_policy(phase, budget)
            callback_ms += elapsed
            liveness, liveness_source, elapsed = self._collect_liveness(phase, budget)
            callback_ms += elapsed
            restoration, elapsed = self._collect_restoration(phase, budget)
            callback_ms += elapsed
            return self._compose(
                phase, started, android, windows, sta, vpn_policy, vpn_policy_source,
                liveness, liveness_source, restoration, auth_id, auth_ms,
                android.get("duration_ms", 0), windows.get("duration_ms", 0), callback_ms,
            )
        except Exception:
            return self._empty_observation(phase, started, "source_unknown")

    # Backwards/ergonomic alias used by DirectWatchdog(collect=collector.collect)
    def collect(self, phase: str) -> dict[str, Any]:
        return self.observe(phase)

    def _compose(
        self,
        phase: str,
        started: float,
        android: Mapping[str, Any],
        windows: Mapping[str, Any],
        sta: Mapping[str, tuple[Mapping[str, Any], Mapping[str, Any]]],
        android_vpn_policy: str,
        vpn_policy_source: Mapping[str, Any],
        liveness: Mapping[str, Any],
        liveness_source: Mapping[str, Any],
        restoration: Mapping[str, Any] | None,
        auth_id: str | None,
        auth_ms: int,
        android_ms: int,
        windows_ms: int,
        callback_ms: int,
    ) -> dict[str, Any]:
        age_ms = _elapsed_ms(started, self._clock)
        fresh = age_ms <= MAX_OBSERVATION_AGE_MS
        android_ready = bool(android.get("ready") is True)
        windows_ready = bool(windows.get("ready") is True)
        monitoring = {
            "passive": True,
            "android": {
                "passive": True,
                "mode": "passive",
                "ready": android_ready,
                "fresh": bool(android_ready and fresh),
            },
            "windows": {
                "passive": True,
                "mode": "passive",
                "ready": windows_ready,
                "fresh": bool(windows_ready and fresh),
            },
        }
        sta_public: dict[str, Any] = {}
        sta_sources: dict[str, Any] = {}
        for platform in PLATFORMS:
            entry, source = sta.get(platform, (
                {"status": "unknown", "ap_id": None, "channel": None, "band": None, "association_age_s": None},
                _unknown_entry("source_unknown"),
            ))
            sta_public[platform] = dict(entry)
            sta_sources["ap_" + platform] = dict(source)

        and_vpn = android.get("vpn_state")
        win_vpn = windows.get("vpn_state")
        route_bool_known = and_vpn is not None and win_vpn is not None
        policy_known = android_vpn_policy == "established"
        vpn_status = "observed" if (route_bool_known and policy_known) else "unknown"
        # The combined field is a verdict only when every required VPN
        # observation (both route states and app policy) is observed.  Unknown
        # must remain null, never false, so an unobservable Android app-VPN
        # policy cannot look like an observed non-VPN route.
        combined_vpn = bool(and_vpn is True and win_vpn is True) if (route_bool_known and policy_known) else None
        vpn_public = {
            "status": vpn_status,
            "default_route_via_vpn": combined_vpn,
            "android_app_policy": android_vpn_policy if policy_known else "unknown",
            "android_default_route_via_vpn": and_vpn,
            "windows_default_route_via_vpn": win_vpn,
            "android_default_route_evidence": "observed" if and_vpn is not None else "unknown",
            "windows_default_route_evidence": "observed" if win_vpn is not None else "unknown",
        }

        routes_known = android.get("routes_status") == "ok" and windows.get("routes_status") == "ok"
        routes_public = {
            "status": "observed" if routes_known else "unknown",
            "android": dict(android.get("routes_entry") or {
                "internet_default_route_present": None, "default_route_id": None, "gateway_id": None
            }),
            "windows": dict(windows.get("routes_entry") or {
                "internet_default_route_present": None, "default_route_id": None, "gateway_id": None
            }),
        }

        a_tcp = android.get("tcp") or {"status": "unknown", "sessions": []}
        w_tcp = windows.get("tcp") or {"status": "unknown", "sessions": []}
        a_sessions = list(a_tcp.get("sessions") or [])
        w_sessions = list(w_tcp.get("sessions") or [])
        tcp_ok = a_tcp.get("status") == "ok" and w_tcp.get("status") == "ok"
        all_session_ids = sorted(set(a_sessions) | set(w_sessions))
        tcp_public = {
            "status": "observed" if tcp_ok else "unknown",
            "persistent": bool(tcp_ok and len(a_sessions) > 0 and len(w_sessions) > 0),
            "sessions": [{"id": sid, "state": "established"} for sid in all_session_ids],
            "by_platform": {"android": a_sessions, "windows": w_sessions},
        }

        mobile_in = android.get("mobile") or {}
        mobile_public = {
            "status": "observed" if mobile_in.get("status") in ("observed", "ok") else "unknown",
            "samples": int(mobile_in.get("samples", 0)) if _is_int(mobile_in.get("samples")) else 0,
            "counter_bytes": mobile_in.get("counter_bytes") if _is_int(mobile_in.get("counter_bytes")) else None,
        }
        if mobile_in.get("reason"):
            mobile_public["reason"] = _safe_reason(mobile_in.get("reason"))

        thermal_in = android.get("thermal") or {}
        thermal_public = {
            "status": "observed" if thermal_in.get("status") in ("observed", "ok") else "unknown",
            "level": thermal_in.get("level") if _is_int(thermal_in.get("level")) else None,
        }
        if thermal_in.get("reason"):
            thermal_public["reason"] = _safe_reason(thermal_in.get("reason"))

        a_fg = android.get("foreground") or {"status": "unknown", "state": "unknown"}
        w_fg = windows.get("foreground") or {"status": "unknown", "state": "unknown"}
        fg_ok = a_fg.get("status") == "ok" and w_fg.get("status") == "ok"
        foreground_public = {
            "status": "observed" if fg_ok else "unknown",
            "android": a_fg.get("state") if a_fg.get("status") == "ok" else "unknown",
            "windows": w_fg.get("state") if w_fg.get("status") == "ok" else "unknown",
        }

        activity_a = android.get("activity") or {"status": "unknown", "state": "unknown"}
        activity_w = windows.get("activity") or {"status": "unknown", "state": "unknown"}
        activity_present = bool(
            "activity" in android or "activity" in windows or self._activity_observers
        )
        activity_public = None
        if activity_present:
            act_ok = (activity_a.get("status") in ("ok", "observed")
                      and activity_w.get("status") in ("ok", "observed"))
            activity_public = {
                "status": "observed" if act_ok else "unknown",
                "android": (activity_a.get("state") if activity_a.get("status") in ("ok", "observed")
                            and activity_a.get("state") in ("active", "inactive") else "unknown"),
                "windows": (activity_w.get("state") if activity_w.get("status") in ("ok", "observed")
                            and activity_w.get("state") in ("active", "inactive") else "unknown"),
                "evidence": "explicit",
            }

        perms_in = android.get("permissions") or {}
        perms_public = {
            "local_network": perms_in.get("local_network") if perms_in.get("local_network") in ("granted", "not_granted") else "unknown",
            "nearby_wifi_devices": perms_in.get("nearby_wifi_devices") if perms_in.get("nearby_wifi_devices") in ("granted", "not_granted") else "unknown",
            "installed": perms_in.get("installed") if isinstance(perms_in.get("installed"), bool) else None,
        }
        if perms_in.get("status") != "ok":
            perms_public["reason"] = _safe_reason(perms_in.get("reason") or "source_unknown")

        loc_a = android.get("location") or {"status": "unknown", "mode": None, "label": None}
        loc_w = windows.get("location") or {"status": "unknown", "mode": "unknown"}
        location_public = {
            "status": "observed" if loc_a.get("status") == "ok" and loc_w.get("status") == "ok" else "unknown",
            "android": {
                "status": loc_a.get("status", "unknown"),
                "mode": loc_a.get("mode") if _is_int(loc_a.get("mode")) else None,
                "label": loc_a.get("label") if loc_a.get("label") in _ANDROID_LOCATION_LABELS.values() else "unknown",
            },
            "windows": {
                "status": loc_w.get("status", "unknown"),
                "mode": loc_w.get("mode") if loc_w.get("mode") in ("off", "on") else "unknown",
            },
        }
        if loc_a.get("reason"):
            location_public["android"]["reason"] = _safe_reason(loc_a.get("reason"))
        if loc_w.get("reason"):
            location_public["windows"]["reason"] = _safe_reason(loc_w.get("reason"))

        intf_w = windows.get("interfaces") or {"status": "unknown", "items": []}
        and_intf_status = "ok" if android.get("connectivity_ok") and (android.get("sources", {}).get("wifi", {}).get("status") == "ok") else "unknown"
        interfaces_public = {
            "status": "observed" if and_intf_status == "ok" and intf_w.get("status") == "ok" else "unknown",
            "android": {
                "status": and_intf_status,
                "wifi_enabled": android.get("wifi_enabled") if isinstance(android.get("wifi_enabled"), bool) else None,
                "wifi_connected": (android.get("wifi") or {}).get("connected") if isinstance((android.get("wifi") or {}).get("connected"), bool) else None,
                "wifi_validated": android.get("wifi_validated") if isinstance(android.get("wifi_validated"), bool) else None,
                "vpn_present": android.get("vpn_present") if isinstance(android.get("vpn_present"), bool) else None,
                "default_transports": list(android.get("default_transports") or []) if android.get("default_transports") is not None else None,
            },
            "windows": {
                "status": intf_w.get("status", "unknown"),
                "items": [dict(item) for item in (intf_w.get("items") or [])],
            },
        }
        if intf_w.get("reason"):
            interfaces_public["windows"]["reason"] = _safe_reason(intf_w.get("reason"))
        if and_intf_status != "ok":
            reasons = []
            for src in ("connectivity", "wifi"):
                r = ((android.get("sources") or {}).get(src) or {}).get("reason")
                if r:
                    reasons.append(_safe_reason(r))
            interfaces_public["android"]["reason"] = reasons[0] if reasons else "source_unknown"

        links_a = android.get("links") or _unknown_entry("source_unknown")
        links_w = windows.get("links") or _unknown_entry("source_unknown")
        links_known = [links_a.get("status") == "ok", links_w.get("status") == "ok"]
        links_public = {
            "status": "observed" if all(links_known) else ("partial" if any(links_known) else "unknown"),
            "android": {
                "status": links_a.get("status", "unknown"),
                "reason": _safe_reason(links_a.get("reason")) if links_a.get("reason") else None,
                "link_speed_mbps": links_a.get("link_speed_mbps"),
                "rx_mbps": links_a.get("rx_mbps"),
                "tx_mbps": links_a.get("tx_mbps"),
            },
            "windows": {
                "status": links_w.get("status", "unknown"),
                "reason": _safe_reason(links_w.get("reason")) if links_w.get("reason") else None,
                "adapters": [dict(x) for x in (links_w.get("adapters") or [])],
            },
        }

        # Extra app-eligibility summary (not a watchdog lease/ready verdict).
        and_missing: list[str] = []
        and_unknown: list[str] = []
        if perms_public["installed"] is False:
            and_missing.append("installed")
        elif perms_public["installed"] is not True:
            and_unknown.append("installed")
        for name in REQUIRED_PERMISSIONS:
            value = perms_public[name]
            if value == "not_granted":
                and_missing.append("permission_" + name)
            elif value != "granted":
                and_unknown.append("permission_" + name)
        if activity_public is not None:
            if activity_public["status"] == "observed":
                if activity_public["android"] != "active":
                    and_missing.append("worker")
            else:
                and_unknown.append("worker")
        elif foreground_public["status"] == "observed":
            if foreground_public["android"] != "foreground":
                and_missing.append("foreground")
        else:
            and_unknown.append("foreground")
        if thermal_public["status"] == "observed" and thermal_public["level"] is not None:
            if thermal_public["level"] > self._max_thermal_level:
                and_missing.append("thermal")
        else:
            and_unknown.append("thermal")
        and_elig_status = "observed" if not and_unknown else "unknown"
        and_elig = {
            "status": and_elig_status,
            "eligible": bool(and_elig_status == "observed" and not and_missing),
            "missing_requirements": and_missing,
            "unknown_requirements": and_unknown,
        }

        win_missing: list[str] = []
        win_unknown: list[str] = []
        if loc_w.get("status") == "ok":
            if loc_w.get("mode") != self._expected_windows_location:
                win_missing.append("windows_location_not_" + self._expected_windows_location)
            elif self._expected_windows_location == "on" and sta_public["windows"]["status"] != "observed":
                win_unknown.append("windows_association")
        else:
            win_unknown.append("windows_location")
        intf_items = [x for x in (intf_w.get("items") or []) if isinstance(x, Mapping)]
        if intf_w.get("status") == "ok":
            wlan_up = any(x.get("kind") == "wlan" and x.get("status") == "up" for x in intf_items)
            vpn_up = any(x.get("kind") == "vpn_virtual" and x.get("status") == "up" for x in intf_items)
            if not wlan_up:
                win_missing.append("wlan_interface_not_up")
            if not vpn_up:
                win_missing.append("vpn_interface_not_up")
        else:
            win_unknown.extend(["wlan_interface", "vpn_interface"])
        if activity_public is not None:
            if activity_public["status"] == "observed":
                if activity_public["windows"] != "active":
                    win_missing.append("worker")
            else:
                win_unknown.append("worker")
        elif w_fg.get("status") == "ok":
            if w_fg.get("state") != "foreground":
                win_missing.append("foreground")
        else:
            win_unknown.append("foreground")
        win_elig_status = "observed" if not win_unknown else "unknown"
        win_elig = {
            "status": win_elig_status,
            "eligible": bool(win_elig_status == "observed" and not win_missing),
            "missing_requirements": win_missing,
            "unknown_requirements": win_unknown,
        }
        eligibility = {
            "status": "observed" if and_elig_status == "observed" and win_elig_status == "observed" else "unknown",
            "eligible": bool(and_elig["eligible"] and win_elig["eligible"]),
            "android": and_elig,
            "windows": win_elig,
        }

        callbacks_src = {
            "ap_android": sta_sources.get("ap_android", _unknown_entry("source_unknown")),
            "ap_windows": sta_sources.get("ap_windows", _unknown_entry("source_unknown")),
            "android_vpn_policy": dict(vpn_policy_source),
            "liveness": dict(liveness_source),
        }
        if phase == "restoration":
            res_ev = restoration or _unknown_entry("restoration_not_injected")
            callbacks_src["restoration"] = {
                "status": "ok" if res_ev.get("status") == "observed" else "unknown",
                "reason": res_ev.get("reason"),
            }
        sources_public = {
            "android": {k: dict(v) for k, v in (android.get("sources") or {}).items()},
            "windows": {k: dict(v) for k, v in (windows.get("sources") or {}).items()},
            "callbacks": callbacks_src,
        }

        observation: dict[str, Any] = {
            "schema": OBSERVATION_SCHEMA,
            "collector": MODULE_VERSION,
            "phase": phase,
            "passive": True,
            "read_only": True,
            "collected_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "fresh": fresh,
            "age_ms": age_ms,
            "duration_ms": age_ms,
            "monitoring": monitoring,
            "sta": sta_public,
            "vpn": vpn_public,
            "routes": routes_public,
            "tcp_sessions": tcp_public,
            "internet": dict(liveness),
            "mobile": mobile_public,
            "thermal": thermal_public,
            "foreground": foreground_public,
            "android_permissions": perms_public,
            "location": location_public,
            "interfaces": interfaces_public,
            "link_speeds": links_public,
            "app_eligibility": eligibility,
            "sources": sources_public,
            "timing": {
                "age_ms": age_ms,
                "sample_budget_ms": int(round(self._sample_timeout_s * 1000)),
                "android_ms": int(android_ms),
                "windows_ms": int(windows_ms),
                "callbacks_ms": int(callback_ms),
                "max_observation_age_ms": MAX_OBSERVATION_AGE_MS,
            },
            "run_id": self._run_id,
        }
        if activity_public is not None:
            observation["activity"] = activity_public
        if phase in ("preflight", "during") and _nonempty_str(auth_id):
            observation["authorization_id"] = auth_id
        if phase == "restoration":
            if isinstance(restoration, Mapping) and restoration.get("status") == "observed":
                observation["direct_residuals"] = {
                    "android": list((restoration.get("direct_residuals") or {}).get("android") or []),
                    "windows": list((restoration.get("direct_residuals") or {}).get("windows") or []),
                }
                observation["trial_pairings_present"] = list(restoration.get("trial_pairings_present") or [])
            else:
                observation["direct_residuals"] = None
                observation["trial_pairings_present"] = None
        return observation

    # Alias for callers that expect an explicit B0 sample.
    def sample_b0(self) -> dict[str, Any]:
        return self.observe("b0")

    def collect_b0(self, samples: int = 2, interval_s: float = 1.0) -> dict[str, Any]:
        """Alias for run_b0: collect a no-lease redacted B0 report."""
        return self.run_b0(samples=samples, interval_s=interval_s)

    def run_b0(self, samples: int = 2, interval_s: float = 1.0) -> dict[str, Any]:
        """Collect >=2 passive no-lease samples and return a redacted B0 report."""
        if not _is_int(samples) or samples < 2 or samples > 100:
            raise ValueError("samples must be an integer between 2 and 100")
        if not _is_number(interval_s) or float(interval_s) < 0 or float(interval_s) > 3600:
            raise ValueError("interval_s must be between 0 and 3600 seconds")
        run_started = float(self._clock())
        observations: list[dict[str, Any]] = []
        for index in range(samples):
            if index > 0 and float(interval_s) > 0:
                self._sleep(float(interval_s))
            observations.append(self.observe("b0"))
        total_ms = _elapsed_ms(run_started, self._clock)
        summary = self._summarize_b0(observations)
        return {
            "schema": REPORT_SCHEMA,
            "collector": MODULE_VERSION,
            "module_version": MODULE_VERSION,
            "mode": "b0_passive_baseline",
            "b0": True,
            "passive": True,
            "read_only": True,
            "external_traffic": False,
            "lease_issued": False,
            "authorization_issued": False,
            "payload_authorized": False,
            "stage_c_eligible": False,
            "actions": {
                "app_install": False,
                "activity_start": False,
                "permission_prompt": False,
                "permission_change": False,
                "network_probe": False,
                "lease_issue": False,
                "route_or_radio_change": False,
            },
            "redaction": {
                "policy": "allowlisted_fields_and_per_run_hmac_references_only",
                "raw_output_emitted": False,
                "raw_identifiers_emitted": False,
                "opaque_refs_stable_within_run_only": True,
            },
            "limits": {
                "max_observation_age_ms": MAX_OBSERVATION_AGE_MS,
                "max_thermal_level": self._max_thermal_level,
                "sample_timeout_ms": int(round(self._sample_timeout_s * 1000)),
                "android_command_timeout_ms": int(round(self._android_command_timeout_s * 1000)),
                "windows_timeout_ms": int(round(self._windows_timeout_s * 1000)),
                "callback_timeout_ms": int(round(self._callback_timeout_s * 1000)),
                "mobile_resample_delay_ms": int(round(self._mobile_resample_delay_s * 1000)),
                "trusted_ap_observers_injected": {p: (p in self._ap_observers and callable(self._ap_observers[p])) for p in PLATFORMS},
                "foreground_observers_injected": {p: (p in self._foreground_observers and callable(self._foreground_observers[p])) for p in PLATFORMS},
                "activity_observers_injected": {p: (p in self._activity_observers and callable(self._activity_observers[p])) for p in PLATFORMS},
                "android_vpn_policy_injected": callable(self._android_vpn_policy_observer),
                "liveness_probe_injected": callable(self._liveness_probe),
                "restoration_observer_injected": callable(self._restoration_observer),
                "watchdog_note": "B0 never issues or supplies a lease; watchdog requires separately injected authorization and evidence.",
            },
            "requested_samples": samples,
            "collected_samples": len(observations),
            "sample_interval_ms": int(round(float(interval_s) * 1000)),
            "total_duration_ms": total_ms,
            "observations": observations,
            "summary": summary,
        }

    def _summarize_b0(self, observations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        blockers: list[str] = []
        for index, obs in enumerate(observations):
            prefix = f"samples[{index}]."
            for platform in PLATFORMS:
                entry = (obs.get("sta") or {}).get(platform) or {}
                if entry.get("status") != "observed":
                    blockers.append(prefix + "sta." + platform + ":sta_unknown")
            vpn = obs.get("vpn") or {}
            if vpn.get("status") != "observed":
                blockers.append(prefix + "vpn:vpn_unknown")
            elif vpn.get("default_route_via_vpn") is not True:
                blockers.append(prefix + "vpn:vpn_default_route_not_preserved")
            elif vpn.get("android_app_policy") != "established":
                blockers.append(prefix + "vpn:android_app_policy_not_established")
            routes = obs.get("routes") or {}
            if routes.get("status") != "observed":
                blockers.append(prefix + "routes:routes_unknown")
            else:
                for platform in PLATFORMS:
                    entry = routes.get(platform) or {}
                    if entry.get("internet_default_route_present") is False:
                        blockers.append(prefix + "routes." + platform + ":routes_default_route_absent")
                    elif entry.get("internet_default_route_present") is not True or not _nonempty_str(entry.get("default_route_id")) or not _nonempty_str(entry.get("gateway_id")):
                        blockers.append(prefix + "routes." + platform + ":routes_incomplete")
            tcp = obs.get("tcp_sessions") or {}
            if tcp.get("status") != "observed":
                blockers.append(prefix + "tcp_sessions:tcp_sessions_unknown")
            elif tcp.get("persistent") is not True:
                blockers.append(prefix + "tcp_sessions:tcp_sessions_not_persistent")
            elif not tcp.get("sessions"):
                blockers.append(prefix + "tcp_sessions:tcp_sessions_empty")
            internet = obs.get("internet") or {}
            if internet.get("status") != "passed":
                blockers.append(prefix + "internet:internet_" + ("failed" if internet.get("status") == "failed" else "unknown"))
            mobile = obs.get("mobile") or {}
            if mobile.get("status") != "observed":
                blockers.append(prefix + "mobile:mobile_unknown")
            thermal = obs.get("thermal") or {}
            if thermal.get("status") != "observed":
                blockers.append(prefix + "thermal:thermal_unknown")
            elif _is_int(thermal.get("level")) and thermal["level"] > self._max_thermal_level:
                blockers.append(prefix + "thermal:thermal_limit_exceeded")
            if "activity" in obs:
                activity = obs.get("activity") or {}
                if activity.get("status") != "observed":
                    blockers.append(prefix + "activity:worker_unknown")
                else:
                    for platform in PLATFORMS:
                        if activity.get(platform) != "active":
                            blockers.append(prefix + "activity:worker_inactive:" + platform)
            else:
                foreground = obs.get("foreground") or {}
                if foreground.get("status") != "observed":
                    blockers.append(prefix + "foreground:foreground_unknown")
                else:
                    for platform in PLATFORMS:
                        if foreground.get(platform) != "foreground":
                            blockers.append(prefix + "foreground:foreground_not_foreground:" + platform)
            perms = obs.get("android_permissions") or {}
            for name in REQUIRED_PERMISSIONS:
                if perms.get(name) == "unknown":
                    blockers.append(prefix + "android_permissions:android_permissions_unknown")
                elif perms.get(name) != "granted":
                    blockers.append(prefix + "android_permissions:android_permission_not_granted:" + name)
            if not obs.get("fresh") or not _is_int(obs.get("age_ms")) or obs.get("age_ms", MAX_OBSERVATION_AGE_MS + 1) > MAX_OBSERVATION_AGE_MS:
                blockers.append(prefix + "fresh:observation_not_fresh")
        # Cross-sample baseline consistency for evidence representable in B0.
        persistence: dict[str, Any] = {}
        for platform in PLATFORMS:
            seq = [list(((o.get("tcp_sessions") or {}).get("by_platform") or {}).get(platform) or []) for o in observations]
            baseline = seq[0] if seq else []
            missing: list[dict[str, Any]] = []
            for idx, cur in enumerate(seq):
                cur_set = set(cur)
                miss = [sid for sid in baseline if sid not in cur_set]
                if miss:
                    missing.append({"sample": idx, "missing": miss})
            persistent = bool(baseline) and all(not item["missing"] for item in missing)
            persistence[platform] = {
                "status": "observed" if all(((o.get("tcp_sessions") or {}).get("status") == "observed") for o in observations) else "unknown",
                "baseline_sessions": baseline,
                "missing": missing,
                "persistent_across_samples": bool(persistent),
            }
            if not persistent:
                blockers.append("tcp_sessions:baseline_not_persistent:" + platform)
        counters = [
            (o.get("mobile") or {}).get("counter_bytes")
            if (o.get("mobile") or {}).get("status") == "observed" and _is_int((o.get("mobile") or {}).get("counter_bytes"))
            else None
            for o in observations
        ]
        if any(value is None for value in counters):
            cellular = {
                "status": "unknown",
                "counters_bytes": counters,
                "growth_detected": None,
            }
        else:
            growth = any(value != counters[0] for value in counters[1:])
            cellular = {
                "status": "growth_detected" if growth else "no_growth_observed",
                "counters_bytes": counters,
                "growth_detected": growth,
            }
            if growth:
                blockers.append("mobile:mobile_growth_detected")
        # Baseline identity/route stability across samples (only when all present).
        def _all_same(path_getter: Any) -> bool | None:
            vals = []
            for obs in observations:
                value = path_getter(obs)
                if value is None:
                    return None
                vals.append(value)
            return all(value == vals[0] for value in vals[1:]) if vals else None

        ap_stable = {
            p: _all_same(
                lambda o, platform=p: (
                    ((o.get("sta") or {}).get(platform) or {}).get("ap_id"),
                    ((o.get("sta") or {}).get(platform) or {}).get("channel"),
                    ((o.get("sta") or {}).get(platform) or {}).get("band"),
                )
                if ((o.get("sta") or {}).get(platform) or {}).get("status") == "observed"
                else None
            )
            for p in PLATFORMS
        }
        routes_stable = {
            p: _all_same(
                lambda o, platform=p: (
                    (((o.get("routes") or {}).get(platform) or {}).get("default_route_id")),
                    (((o.get("routes") or {}).get(platform) or {}).get("gateway_id")),
                )
                if (o.get("routes") or {}).get("status") == "observed"
                and (((o.get("routes") or {}).get(platform) or {}).get("default_route_id"))
                else None
            )
            for p in PLATFORMS
        }
        for platform in PLATFORMS:
            if ap_stable[platform] is False:
                blockers.append("sta:" + platform + ":sta_changed_across_samples")
            if routes_stable[platform] is False:
                blockers.append("routes:" + platform + ":routes_changed_across_samples")
        baseline_consistent = not blockers and bool(observations)
        return {
            "baseline_consistent": baseline_consistent,
            "blocker_count": len(blockers),
            "blockers": blockers,
            "unknown_or_failed_present": bool(blockers),
            "persistence": persistence,
            "cellular": cellular,
            "stable_across_samples": {
                "sta_android": ap_stable["android"],
                "sta_windows": ap_stable["windows"],
                "routes_android": routes_stable["android"],
                "routes_windows": routes_stable["windows"],
            },
            "durations_ms": {
                "total": sum(int(o.get("duration_ms") or 0) for o in observations),
                "samples": [int(o.get("duration_ms") or 0) for o in observations],
                "max_sample": max((int(o.get("duration_ms") or 0) for o in observations), default=0),
            },
            "note": "B0 report only; no lease, approval, payload or Stage C eligibility is issued.",
        }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="direct_live_collector.py",
        description=(
            "Passive B0 read-only collector. Collects redacted Android/Windows observations "
            "for the direct-watchdog schema without issuing a lease or external traffic."
        ),
    )
    parser.add_argument("--json", required=True, metavar="PATH", help="write redacted B0 JSON report to PATH")
    parser.add_argument("--samples", type=int, default=2, metavar="N", help="number of samples (2..100, default 2)")
    parser.add_argument("--adb", default="adb", metavar="PATH", help="ADB executable for one ordinary USB device")
    parser.add_argument("--interval-ms", type=int, default=1000, metavar="MS", help="delay between samples in milliseconds (default 1000)")
    return parser


def _write_report(path: Path, report: Mapping[str, Any]) -> None:
    text = json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp-" + secrets.token_hex(4))
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    collector_factory: Callable[[argparse.Namespace], Any] | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.samples < 2 or args.samples > 100:
        parser.error("--samples must be between 2 and 100")
    if args.interval_ms < 0 or args.interval_ms > 3_600_000:
        parser.error("--interval-ms must be between 0 and 3600000")
    if not isinstance(args.adb, str) or not args.adb.strip():
        parser.error("--adb must be non-empty")
    factory = collector_factory or (
        lambda ns: LiveCollector(adb=ns.adb)
    )
    try:
        collector = factory(args)
        report = collector.run_b0(samples=args.samples, interval_s=args.interval_ms / 1000.0)
        # Defensive invariant: B0 must never carry lease authorization.
        report["lease_issued"] = False
        report["authorization_issued"] = False
        report["payload_authorized"] = False
        report["stage_c_eligible"] = False
        for observation in report.get("observations", []):
            if isinstance(observation, dict):
                observation.pop("authorization_id", None)
        _write_report(Path(args.json), report)
    except Exception:
        sys.stderr.write("direct_live_collector: collection_or_output_failed\n")
        return 1
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    collector_factory: Callable[[argparse.Namespace], Any] | None = None,
) -> int:
    return run_cli(argv, collector_factory=collector_factory)


if __name__ == "__main__":
    raise SystemExit(main())
