#!/usr/bin/env python3
"""Fast read-only physical restoration observer for direct_preservation_live.

Offline-safe library code: importing it starts nothing, opens no socket, runs
no device command and creates no thread.  A caller explicitly constructs
PhysicalRestorationObserver, calls prepare_baseline() before the trial (this
pre-warms persistent read-only helpers), marks cleanup completion, and passes
the observer as restoration_observer to PreservationLiveProvider.

Physical probes
---------------
Windows (no WMI per sample, no pairing/connect/discovery, read-only):
  * direct_restoration_probe.ps1 is a persistent PowerShell 5.1 helper,
    pre-warmed once in prepare_baseline().  It starts a WinRT DeviceWatcher for
    saved paired Wi-Fi Direct AssociationEndpoints (exact protocol GUID and
    IsPaired=true, same query shape as tools/check-direct-pairings.ps1), waits
    for the complete initial enumeration (EnumerationCompleted), then keeps
    the exact paired ID set current from Added/Removed/Updated events.  Each
    snapshot request is answered in about a millisecond with salted hashes.
    A stopped/dirty/not-ready watcher returns unknown fail-closed.
  * Connected/virtual Wi-Fi Direct adapter state is read directly in this
    process through GetAdaptersAddresses (ctypes) on every sample; adapter
    GUIDs are salted-hashed in memory.  No PowerShell Get-NetAdapter/WMI call
    and no interface change are made.

Android (USB-only read-only persistent adb shell):
  * One pre-warmed 'adb -s <serial> shell' process answers each sample with a
    fresh 'dumpsys wifip2p' request bracketed by unique markers.  Parsed
    fields: mWifiP2pInfo groupFormed, mGroup, mGroups persistent paired
    groups, mListenStarted, mDiscoveryStarted.  Persistent group identities are
    hashed in-process.  No network adb serial is accepted, and no pairing,
    discovery, listen, radio or permission command is issued.

Restoration evidence contract
-----------------------------
Observed:
  {"status": "observed", "reason": None,
   "observed_at": <true sample.started_at monotonic float>,
   "direct_residuals": {"android": [...], "windows": [...]},
   "trial_pairings_present": [...]}
Unknown:
  {"status": "unknown", "reason": <fixed code>,
   "direct_residuals": None, "trial_pairings_present": None}

  * observed_at is the original monotonic clock value read immediately before
    the fresh post-cleanup sample started; it is never relabeled or copied
    from a cached pre-cleanup sample.
  * Post-cleanup must show absent Android group/listen/discovery and absent or
    unchanged Windows direct/virtual interface state; paired AEP tokens and
    Android persistent-group tokens must equal the private baseline.
  * Missing, malformed, ambiguous, inconsistent, stale, pre-cleanup,
    watcher-dirty/stopped, timed-out or unavailable evidence is unknown.

Integration (0.2 s callback budget, fast post-cleanup evidence)
--------------------------------------------------------------
  1. Before the trial: observer.prepare_baseline().  It starts and waits for
     the persistent helper's complete initial enumeration and warms the
     persistent adb shell (Windows helper typically ~4-5 s once, not per
     sample).  A baseline with active direct residuals is rejected.
  2. Pass observer as restoration_observer to the provider.
  3. Immediately when cleanup completes call observer.mark_cleanup_complete()
     (alias prepare_restoration()).  The background sampler wakes and starts a
     brand-new sample; probes run concurrently and usually finish in well
     under 100 ms (hard sample timeouts are sub-second).
  4. The provider may invoke observer(context) right after marking cleanup;
     the callback waits at most callback_wait_s (default 0.18 s, capped below
     0.2 s) for that fresh post-cleanup sample and returns as soon as it is
     ready.  If it is not ready, the result is unknown fail-closed; no cached
     pre-cleanup sample is ever reused or relabeled.
  5. Call wait_ready(timeout) outside the callback when extra scheduling time
     is needed, and close() after the supervisor reaches a terminal state.

Optional injected probe contract (tests / supervisor-supplied readers):
  windows_probe() -> {"status": "observed", "paired": [opaque strings],
      "interfaces": [{"id": opaque, "status": str, "connected": bool,
                      "virtual": bool}]} or {"status": "unknown", "reason": code}
  android_probe() -> {"status": "observed", "group_active": bool,
      "group_formed": bool, "listen": bool, "discovery": bool,
      "persistent_groups": [opaque strings]} or {"status": "unknown", ...}
  Opaque identifiers/tokens stay private in observer memory and are never
  included in callback results, report() or repr().

No identifiers are logged or emitted: only fixed reason/category tokens,
counts and original timestamps appear in callback results and report().
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import hmac
import json
import math
import os
import queue
import re
import secrets
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

if os.name == "nt":  # pragma: no cover - platform-specific ctypes layout
    import ctypes
    from ctypes import wintypes as _wt

    class _IP_ADAPTER_ADDRESSES(ctypes.Structure):
        _fields_ = [
            ("Length", _wt.ULONG),
            ("IfIndex", _wt.DWORD),
            ("Next", ctypes.c_void_p),
            ("AdapterName", ctypes.c_char_p),
            ("FirstUnicastAddress", ctypes.c_void_p),
            ("FirstAnycastAddress", ctypes.c_void_p),
            ("FirstMulticastAddress", ctypes.c_void_p),
            ("FirstDnsServerAddress", ctypes.c_void_p),
            ("DnsSuffix", _wt.LPWSTR),
            ("Description", _wt.LPWSTR),
            ("FriendlyName", _wt.LPWSTR),
            ("PhysicalAddress", ctypes.c_ubyte * 8),
            ("PhysicalAddressLength", _wt.DWORD),
            ("Flags", _wt.DWORD),
            ("Mtu", _wt.DWORD),
            ("IfType", _wt.DWORD),
            ("OperStatus", ctypes.c_int),
            ("Ipv6IfIndex", _wt.DWORD),
        ]
else:  # pragma: no cover - non-Windows import placeholder
    _IP_ADAPTER_ADDRESSES = None  # type: ignore[assignment]

MODULE_VERSION = "v0.6B-restoration-physical-fast/2"
SCHEMA = "direct-restoration-physical/2"
PLATFORMS = ("android", "windows")

DEFAULT_WINDOWS_PROBE_TIMEOUT_S = 0.35
DEFAULT_ANDROID_PROBE_TIMEOUT_S = 0.35
DEFAULT_HELPER_STARTUP_TIMEOUT_S = 15.0
DEFAULT_SAMPLE_INTERVAL_S = 0.05
DEFAULT_MAX_SAMPLE_AGE_S = 10.0
DEFAULT_CALLBACK_WAIT_S = 0.18
MAX_CALLBACK_WAIT_S = 0.18
DEFAULT_WINDOWS_HELPER = Path(__file__).resolve().with_name("direct_restoration_probe.ps1")
DEFAULT_POWERSHELL = "powershell.exe"

_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_DIRECT_ADAPTER_RE = re.compile(
    r"(?i)(wi-?fi\s*direct|microsoft\s+hosted\s+network\s+virtual\s+adapter|\bp2p(?:0)?\b)"
)
_TOP_LEVEL_RE = re.compile(
    r"^(?:m[A-Z][A-Za-z0-9_]*|WifiP2p[A-Za-z0-9_]*|curState=|ServiceDiscovery|isP2p[A-Za-z0-9_]*)"
)
_GROUP_NAME_RE = re.compile(r"^\s*networkName\s*:\s*(.*?)\s*$")
_GROUP_ROLE_RE = re.compile(r"^\s*isGroupOwner\s*:\s*(true|false)\b", re.MULTILINE)
_GROUP_ADDR_RE = re.compile(r"^\s*deviceAddress\s*:\s*([^\s]+)\s*$", re.MULTILINE)
_OPER_STATUS = {
    1: "Up",
    2: "Down",
    3: "Testing",
    4: "Unknown",
    5: "Dormant",
    6: "NotPresent",
    7: "LowerLayerDown",
}
_IPHLPAPI: Any = None
_IPHLPAPI_LOCK = threading.Lock()


class RestorationConfigError(ValueError):
    """Invalid observer configuration (fixed code only)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _is_bool(value: Any) -> bool:
    return type(value) is bool


def _unknown(reason: str) -> dict[str, Any]:
    return {
        "status": "unknown",
        "reason": reason if _REASON_RE.fullmatch(reason) else "unavailable_evidence",
        "direct_residuals": None,
        "trial_pairings_present": None,
    }


def _utc_from_epoch(ts: float | None) -> str | None:
    if ts is None or not _is_number(ts):
        return None
    try:
        return dt.datetime.fromtimestamp(float(ts), dt.timezone.utc).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _validate_serial(serial: Any) -> str | None:
    if serial is None:
        return None
    if not isinstance(serial, str) or not _SERIAL_RE.fullmatch(serial):
        raise RestorationConfigError("android_serial_invalid")
    if serial.startswith("emulator-") or ":" in serial:
        raise RestorationConfigError("android_serial_invalid")
    return serial


# ---------------------------------------------------------------------------
# Fixed reason codes allowed from external probes / helpers
# ---------------------------------------------------------------------------

_KNOWN_PROBE_REASONS = frozenset({
    "adb_not_found",
    "adapter_duplicate",
    "adapter_identity_missing",
    "adapter_record_invalid",
    "adapter_status_missing",
    "android_command_failed",
    "android_discovery_ambiguous",
    "android_discovery_missing",
    "android_dump_empty",
    "android_dump_invalid",
    "android_group_ambiguous",
    "android_group_inconsistent",
    "android_group_missing",
    "android_groups_ambiguous",
    "android_groups_missing",
    "android_info_ambiguous",
    "android_info_missing",
    "android_listen_ambiguous",
    "android_listen_missing",
    "android_persistent_groups_ambiguous",
    "android_persistent_groups_invalid",
    "android_probe_error",
    "android_probe_failed",
    "android_probe_invalid",
    "android_probe_timeout",
    "android_probe_unavailable",
    "android_service_missing",
    "android_shell_closed",
    "android_shell_start_failed",
    "android_shell_timeout",
    "android_shell_unavailable",
    "android_shell_write_failed",
    "android_timeout",
    "paired_query_invalid",
    "paired_query_timeout",
    "paired_record_duplicate",
    "paired_record_invalid",
    "paired_watcher_dirty",
    "paired_watcher_error",
    "paired_watcher_failed",
    "paired_watcher_id_mismatch",
    "paired_watcher_invalid_response",
    "paired_watcher_not_ready",
    "paired_watcher_not_started",
    "paired_watcher_response_invalid",
    "paired_watcher_start_failed",
    "paired_watcher_status_invalid",
    "paired_watcher_stopped",
    "paired_watcher_timeout",
    "paired_watcher_unavailable",
    "powershell_not_found",
    "salt_invalid",
    "windows_adapter_duplicate",
    "windows_adapter_identity_missing",
    "windows_adapters_invalid",
    "windows_adapters_missing",
    "windows_adapters_unavailable",
    "windows_probe_error",
    "windows_probe_failed",
    "windows_probe_invalid",
    "windows_probe_invalid_json",
    "windows_probe_timeout",
    "windows_probe_unavailable",
    "windows_timeout",
    "windows_unsupported_platform",
    "winrt_unavailable",
})
_GENERIC_PROBE_REASONS = frozenset({
    "probe_unavailable", "probe_status_invalid", "probe_status_missing",
})


def _probe_reason(value: Any, default: str) -> str:
    if isinstance(value, str) and value in _KNOWN_PROBE_REASONS:
        return value
    return default


# ---------------------------------------------------------------------------
# Android dumpsys wifip2p parser (private tokens only)
# ---------------------------------------------------------------------------


def _make_token_fn(salt: str) -> Callable[[str, str], str]:
    key = salt.encode("utf-8")

    def token(kind: str, value: str) -> str:
        msg = kind.encode("utf-8") + b"|" + value.encode("utf-8", "surrogatepass")
        return hmac.new(key, msg, hashlib.sha256).hexdigest()

    return token


def _parse_android_dump(text: str, token_fn: Callable[[str, str], str]) -> dict[str, Any]:
    def unknown(code: str) -> dict[str, Any]:
        return {"status": "unknown", "reason": code}

    if not isinstance(text, str) or not text.strip():
        return unknown("android_dump_empty")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if not any(line.strip().startswith("WifiP2pService:") for line in lines):
        return unknown("android_service_missing")

    info: list[re.Match[str]] = []
    group_lines: list[tuple[int, re.Match[str]]] = []
    groups_lines: list[tuple[int, re.Match[str]]] = []
    listen: list[re.Match[str]] = []
    discovery: list[re.Match[str]] = []
    for index, line in enumerate(lines):
        m = re.match(
            r"^mWifiP2pInfo\s+groupFormed:\s*(true|false)\s+isGroupOwner:\s*(true|false)(?:\s|$)",
            line,
        )
        if m:
            info.append(m)
        m = re.match(r"^mGroup(?:\s+(.*))?$", line)
        if m:
            group_lines.append((index, m))
        m = re.match(r"^mGroups(?:\s+(.*))?$", line)
        if m:
            groups_lines.append((index, m))
        m = re.match(r"^mListenStarted\s*:?\s*(true|false)\s*$", line)
        if m:
            listen.append(m)
        m = re.match(r"^mDiscoveryStarted\s*:?\s*(true|false)\s*$", line)
        if m:
            discovery.append(m)

    if len(info) != 1:
        return unknown("android_info_ambiguous" if len(info) > 1 else "android_info_missing")
    if len(group_lines) != 1:
        return unknown("android_group_ambiguous" if len(group_lines) > 1 else "android_group_missing")
    if len(groups_lines) != 1:
        return unknown("android_groups_ambiguous" if len(groups_lines) > 1 else "android_groups_missing")
    if len(listen) != 1:
        return unknown("android_listen_ambiguous" if len(listen) > 1 else "android_listen_missing")
    if len(discovery) != 1:
        return unknown("android_discovery_ambiguous" if len(discovery) > 1 else "android_discovery_missing")

    group_formed = info[0].group(1) == "true"
    group_index, group_match = group_lines[0]
    group_value = (group_match.group(1) or "").strip()
    if group_value == "null":
        group_active = False
    elif group_value:
        group_active = True
    else:
        block: list[str] = []
        j = group_index + 1
        while j < len(lines):
            line = lines[j]
            if _TOP_LEVEL_RE.match(line):
                break
            if line.strip():
                block.append(line)
            j += 1
        if not block:
            return unknown("android_group_ambiguous")
        group_active = True
    if group_active != group_formed:
        return unknown("android_group_inconsistent")

    groups_index, groups_match = groups_lines[0]
    inline = (groups_match.group(1) or "").strip()
    if inline and inline != "null":
        return unknown("android_persistent_groups_ambiguous")
    persistent_tokens: list[str] = []
    if inline == "":
        block = []
        j = groups_index + 1
        while j < len(lines):
            line = lines[j]
            if _TOP_LEVEL_RE.match(line):
                break
            block.append(line)
            j += 1
        entries: list[list[str]] = []
        current: list[str] | None = None
        for line in block:
            if not line.strip():
                continue
            if _GROUP_NAME_RE.match(line):
                if current is not None:
                    entries.append(current)
                current = [line]
            else:
                if current is None:
                    return unknown("android_persistent_groups_invalid")
                current.append(line)
        if current is not None:
            entries.append(current)
        for entry in entries:
            first = _GROUP_NAME_RE.match(entry[0])
            if first is None:
                return unknown("android_persistent_groups_invalid")
            name = first.group(1).strip()
            if not name:
                return unknown("android_persistent_groups_invalid")
            entry_text = "\n".join(entry)
            role_match = _GROUP_ROLE_RE.search(entry_text)
            role = role_match.group(1) if role_match else ""
            addr_match = _GROUP_ADDR_RE.search(entry_text)
            addr = addr_match.group(1).strip().lower() if addr_match else ""
            identity = "name=" + name + "|role=" + role + "|addr=" + addr
            persistent_tokens.append(token_fn("android_pgroup", identity))

    return {
        "status": "observed",
        "reason": None,
        "group_active": bool(group_active),
        "group_formed": bool(group_formed),
        "listen": listen[0].group(1) == "true",
        "discovery": discovery[0].group(1) == "true",
        "persistent_groups": sorted(set(persistent_tokens)),
    }


def parse_android_wifip2p(text: str, salt: str | None = None) -> dict[str, Any]:
    """Parse one read-only dumpsys wifip2p dump into private token evidence."""
    if not isinstance(text, str):
        return {"status": "unknown", "reason": "android_dump_invalid"}
    if salt is None:
        salt = secrets.token_hex(32)
    return _parse_android_dump(text, _make_token_fn(str(salt)))


# ---------------------------------------------------------------------------
# Canonical probe result normalization
# ---------------------------------------------------------------------------


def _probe_status(value: Mapping[str, Any]) -> tuple[str, str | None]:
    status = value.get("status")
    if status is None and "ok" in value:
        status = "observed" if value.get("ok") is True else "unknown"
    if status in ("observed", "ok"):
        return "observed", None
    if status == "unknown":
        return "unknown", _probe_reason(value.get("reason"), "probe_unavailable")
    if status is None:
        return "unknown", "probe_status_missing"
    return "unknown", "probe_status_invalid"


def _normalize_windows_result(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {"status": "unknown", "reason": "windows_probe_invalid"}
    status, reason = _probe_status(value)
    if status != "observed":
        if reason is None or reason in _GENERIC_PROBE_REASONS:
            reason = "windows_probe_unavailable"
        return {"status": "unknown", "reason": reason}
    paired = value.get("paired", value.get("paired_ids"))
    if not isinstance(paired, (list, tuple)) or len(paired) > 4096:
        return {"status": "unknown", "reason": "windows_probe_invalid"}
    if not all(_nonempty_str(item) and len(item) <= 512 for item in paired):
        return {"status": "unknown", "reason": "windows_probe_invalid"}
    paired_set = set(paired)
    if len(paired_set) != len(paired):
        return {"status": "unknown", "reason": "windows_probe_invalid"}

    if "adapter_count" in value:
        adapter_count = value.get("adapter_count")
        if not isinstance(adapter_count, int) or isinstance(adapter_count, bool) or adapter_count < 1:
            return {"status": "unknown", "reason": "windows_adapters_missing"}

    interfaces_raw = value.get("interfaces")
    if not isinstance(interfaces_raw, (list, tuple)) or len(interfaces_raw) > 256:
        return {"status": "unknown", "reason": "windows_probe_invalid"}
    interfaces: dict[str, tuple[str, bool, bool]] = {}
    for item in interfaces_raw:
        if not isinstance(item, Mapping):
            return {"status": "unknown", "reason": "windows_probe_invalid"}
        ident = item.get("id")
        status_text = item.get("status")
        connected = item.get("connected")
        virtual = item.get("virtual")
        if (
            not _nonempty_str(ident)
            or len(ident) > 512
            or not _nonempty_str(status_text)
            or len(status_text) > 64
            or not _is_bool(connected)
            or not _is_bool(virtual)
        ):
            return {"status": "unknown", "reason": "windows_probe_invalid"}
        if ident in interfaces:
            return {"status": "unknown", "reason": "windows_probe_invalid"}
        interfaces[ident] = (status_text.strip().lower(), bool(connected), bool(virtual))
    return {
        "status": "observed",
        "reason": None,
        "paired": tuple(sorted(paired_set)),
        "interfaces": interfaces,
    }


def _normalize_android_result(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {"status": "unknown", "reason": "android_probe_invalid"}
    status, reason = _probe_status(value)
    if status != "observed":
        if reason is None or reason in _GENERIC_PROBE_REASONS:
            reason = "android_probe_unavailable"
        return {"status": "unknown", "reason": reason}
    group_active = value.get("group_active")
    listen = value.get("listen")
    discovery = value.get("discovery")
    group_formed = value.get("group_formed", group_active)
    persistent = value.get("persistent_groups")
    if (
        not _is_bool(group_active)
        or not _is_bool(listen)
        or not _is_bool(discovery)
        or not _is_bool(group_formed)
    ):
        return {"status": "unknown", "reason": "android_probe_invalid"}
    if group_active != group_formed:
        return {"status": "unknown", "reason": "android_probe_invalid"}
    if not isinstance(persistent, (list, tuple)) or len(persistent) > 4096:
        return {"status": "unknown", "reason": "android_probe_invalid"}
    if not all(_nonempty_str(item) and len(item) <= 512 for item in persistent):
        return {"status": "unknown", "reason": "android_probe_invalid"}
    return {
        "status": "observed",
        "reason": None,
        "group_active": bool(group_active),
        "group_formed": bool(group_formed),
        "listen": bool(listen),
        "discovery": bool(discovery),
        "persistent_groups": tuple(sorted(set(persistent))),
    }


def _interface_active(state: tuple[str, bool, bool]) -> bool:
    status, connected, _virtual = state
    return bool(connected or status in ("up", "connected"))


def _evaluate_evidence(baseline: Mapping[str, Any], sample: Mapping[str, Any]) -> tuple[list[str], list[str], list[str]]:
    win_residuals: set[str] = set()
    and_residuals: set[str] = set()
    pairings: set[str] = set()

    base_win = baseline["windows"]
    samp_win = sample["windows"]
    base_and = baseline["android"]
    samp_and = sample["android"]

    if set(samp_win["paired"]) != set(base_win["paired"]):
        pairings.add("windows:paired_aep_changed")
    if set(samp_and["persistent_groups"]) != set(base_and["persistent_groups"]):
        pairings.add("android:persistent_groups_changed")

    samp_interfaces = samp_win["interfaces"]
    base_interfaces = base_win["interfaces"]
    if any(_interface_active(state) for state in samp_interfaces.values()):
        win_residuals.add("direct_interface_active")
    if {k: tuple(v) for k, v in samp_interfaces.items()} != {k: tuple(v) for k, v in base_interfaces.items()}:
        win_residuals.add("direct_interface_state_changed")

    if samp_and["group_active"] or samp_and["group_formed"]:
        and_residuals.add("group_active")
    if samp_and["listen"]:
        and_residuals.add("listen_active")
    if samp_and["discovery"]:
        and_residuals.add("discovery_active")

    return sorted(win_residuals), sorted(and_residuals), sorted(pairings)


# ---------------------------------------------------------------------------
# Fast native Windows direct-interface probe (ctypes, no WMI per sample)
# ---------------------------------------------------------------------------


def _get_iphlpapi() -> Any:
    global _IPHLPAPI
    with _IPHLPAPI_LOCK:
        if _IPHLPAPI is None:
            api = ctypes.WinDLL("iphlpapi")
            api.GetAdaptersAddresses.argtypes = [
                ctypes.c_uint,
                ctypes.c_uint,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint),
            ]
            api.GetAdaptersAddresses.restype = ctypes.c_uint
            _IPHLPAPI = api
        return _IPHLPAPI


def _read_windows_direct_interfaces(token_fn: Callable[[str, str], str]) -> tuple[list[dict[str, Any]] | None, str | None]:
    if os.name != "nt" or _IP_ADAPTER_ADDRESSES is None:
        return None, "windows_unsupported_platform"
    try:
        api = _get_iphlpapi()
    except Exception:
        return None, "windows_adapters_unavailable"
    size = ctypes.c_uint(16 * 1024)
    for _ in range(4):
        buffer = ctypes.create_string_buffer(size.value)
        try:
            rc = api.GetAdaptersAddresses(
                0, 0x0002 | 0x0004 | 0x0008, None, buffer, ctypes.byref(size)
            )
        except Exception:
            return None, "windows_adapters_unavailable"
        if rc == 122:  # ERROR_BUFFER_OVERFLOW
            continue
        if rc != 0:
            return None, "windows_adapters_unavailable"
        items: list[dict[str, Any]] = []
        seen: set[str] = set()
        current = ctypes.cast(buffer, ctypes.c_void_p).value
        guard = 0
        while current and guard < 65536:
            guard += 1
            try:
                row = _IP_ADAPTER_ADDRESSES.from_address(current)
                description = row.Description or ""
                friendly = row.FriendlyName or ""
                label = friendly + " " + description
                current = row.Next
                if not _DIRECT_ADAPTER_RE.search(label):
                    continue
                raw_guid = (row.AdapterName or b"").decode("ascii", "ignore")
                guid = raw_guid.strip().strip("{}").lower()
                if not guid:
                    return None, "windows_adapter_identity_missing"
                token = token_fn("iface", guid)
                if token in seen:
                    return None, "windows_adapter_duplicate"
                seen.add(token)
                status_code = int(row.OperStatus)
                status_text = _OPER_STATUS.get(status_code, "Status%d" % status_code)
                items.append({
                    "id": token,
                    "status": status_text,
                    "connected": status_code == 1,
                    "virtual": True,
                })
            except Exception:
                return None, "windows_adapters_invalid"
        return items, None
    return None, "windows_adapters_missing"


# ---------------------------------------------------------------------------
# Persistent pre-warmed helper clients
# ---------------------------------------------------------------------------


class _PairedWatcherClient:
    """Persistent PowerShell helper with a pre-warmed WinRT saved-AEP watcher."""

    def __init__(
        self,
        *,
        helper_path: Path,
        powershell_path: str,
        salt: str,
        startup_timeout_s: float,
        request_timeout_s: float,
    ) -> None:
        self._helper_path = helper_path
        self._powershell_path = powershell_path
        self._salt = salt
        self._startup_timeout_s = float(startup_timeout_s)
        self._request_timeout_s = float(request_timeout_s)
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._ready = False
        self._failed_reason: str | None = None
        self._counter = 0

    def _terminate_locked(self) -> None:
        proc = self._proc
        self._proc = None
        self._ready = False
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=0.25)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
        except Exception:
            pass

    def start(self) -> tuple[bool, str | None]:
        with self._lock:
            if self._failed_reason is not None:
                return False, self._failed_reason
            if self._proc is not None and self._ready:
                return True, None
            env = dict(os.environ)
            env["FASTSHARE_RESTORATION_SALT"] = self._salt
            startup_ms = max(500, min(19000, int(self._startup_timeout_s * 1000.0) - 500))
            cmd = [
                self._powershell_path,
                "-NoLogo", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass",
                "-File", str(self._helper_path),
                "-StartupTimeoutMs", str(startup_ms),
            ]
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    env=env,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except FileNotFoundError:
                self._failed_reason = "powershell_not_found"
                return False, self._failed_reason
            except Exception:
                self._failed_reason = "paired_watcher_start_failed"
                return False, self._failed_reason
            self._proc = proc
            self._ready = False
            self._queue = queue.Queue()

            def reader() -> None:
                try:
                    if proc.stdout is not None:
                        for line in proc.stdout:
                            self._queue.put(line)
                except Exception:
                    pass
                finally:
                    self._queue.put(None)

            threading.Thread(target=reader, name="direct-restoration-helper-reader", daemon=True).start()
            deadline = time.monotonic() + self._startup_timeout_s + 1.0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._failed_reason = "paired_watcher_timeout"
                    self._terminate_locked()
                    return False, self._failed_reason
                try:
                    line = self._queue.get(timeout=remaining)
                except queue.Empty:
                    self._failed_reason = "paired_watcher_timeout"
                    self._terminate_locked()
                    return False, self._failed_reason
                if line is None:
                    self._failed_reason = "paired_watcher_failed"
                    self._terminate_locked()
                    return False, self._failed_reason
                text = line.strip()
                if not text:
                    continue
                try:
                    data = json.loads(text)
                except Exception:
                    self._failed_reason = "paired_watcher_invalid_response"
                    self._terminate_locked()
                    return False, self._failed_reason
                if not isinstance(data, Mapping):
                    self._failed_reason = "paired_watcher_invalid_response"
                    self._terminate_locked()
                    return False, self._failed_reason
                if data.get("ready") is True:
                    self._ready = True
                    self._failed_reason = None
                    return True, None
                self._failed_reason = _probe_reason(data.get("reason"), "paired_watcher_failed")
                self._terminate_locked()
                return False, self._failed_reason

    def snapshot(self, timeout_s: float | None = None) -> tuple[list[str] | None, str | None]:
        with self._lock:
            if self._failed_reason is not None:
                return None, self._failed_reason
            proc = self._proc
            if proc is None or not self._ready or proc.poll() is not None:
                return None, "paired_watcher_not_started"
            self._counter += 1
            request_id = "q%x" % self._counter
            try:
                if proc.stdin is None:
                    raise OSError("stdin")
                proc.stdin.write("S " + request_id + "\n")
                proc.stdin.flush()
            except Exception:
                self._failed_reason = "paired_watcher_unavailable"
                self._terminate_locked()
                return None, self._failed_reason
            limit = self._request_timeout_s if timeout_s is None else min(self._request_timeout_s, float(timeout_s))
            deadline = time.monotonic() + max(0.01, limit)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._failed_reason = "paired_watcher_timeout"
                    self._terminate_locked()
                    return None, self._failed_reason
                try:
                    line = self._queue.get(timeout=remaining)
                except queue.Empty:
                    self._failed_reason = "paired_watcher_timeout"
                    self._terminate_locked()
                    return None, self._failed_reason
                if line is None:
                    self._failed_reason = "paired_watcher_stopped"
                    self._terminate_locked()
                    return None, self._failed_reason
                text = line.strip()
                if not text:
                    continue
                try:
                    data = json.loads(text)
                except Exception:
                    self._failed_reason = "paired_watcher_invalid_response"
                    self._terminate_locked()
                    return None, self._failed_reason
                if not isinstance(data, Mapping) or data.get("id") != request_id:
                    self._failed_reason = "paired_watcher_id_mismatch"
                    self._terminate_locked()
                    return None, self._failed_reason
                if data.get("ok") is not True:
                    self._failed_reason = _probe_reason(data.get("reason"), "paired_watcher_failed")
                    self._terminate_locked()
                    return None, self._failed_reason
                paired = data.get("paired")
                if not isinstance(paired, (list, tuple)) or len(paired) > 4096:
                    self._failed_reason = "paired_watcher_response_invalid"
                    self._terminate_locked()
                    return None, self._failed_reason
                if not all(_nonempty_str(item) and len(item) <= 512 for item in paired):
                    self._failed_reason = "paired_watcher_response_invalid"
                    self._terminate_locked()
                    return None, self._failed_reason
                if len(set(paired)) != len(paired):
                    self._failed_reason = "paired_watcher_response_invalid"
                    self._terminate_locked()
                    return None, self._failed_reason
                return list(paired), None

    def close(self) -> None:
        with self._lock:
            proc = self._proc
            if proc is None:
                return
            try:
                if proc.poll() is None and proc.stdin is not None:
                    proc.stdin.write("Q\n")
                    proc.stdin.flush()
                    try:
                        proc.wait(timeout=0.25)
                    except Exception:
                        pass
            except Exception:
                pass
            self._terminate_locked()


class _AndroidShellClient:
    """Persistent USB-only read-only adb shell command client."""

    def __init__(self, *, adb_path: str, serial: str | None, request_timeout_s: float) -> None:
        args = [adb_path]
        if serial is not None:
            args.extend(["-s", serial])
        else:
            args.append("-d")
        args.append("shell")
        self._args = args
        self._request_timeout_s = float(request_timeout_s)
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._queue: queue.Queue[bytes | None] = queue.Queue()
        self._failed_reason: str | None = None

    def _terminate_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=0.25)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
        except Exception:
            pass

    def _request_locked(self, script: str, timeout_s: float) -> tuple[bytes | None, str | None]:
        proc = self._proc
        if proc is None or proc.poll() is not None or proc.stdin is None:
            return None, "android_shell_unavailable"
        marker = secrets.token_hex(8)
        start = ("@@B" + marker + "@@").encode("ascii")
        end = ("@@E" + marker + "@@").encode("ascii")
        try:
            command = (
                b"printf '" + start + b"\\n'; "
                + script.encode("ascii")
                + b"; printf '" + end + b"\\n'\n"
            )
            proc.stdin.write(command)
            proc.stdin.flush()
        except Exception:
            return None, "android_shell_write_failed"
        buffer: list[bytes] = []
        started = False
        deadline = time.monotonic() + max(0.02, float(timeout_s))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, "android_shell_timeout"
            try:
                line = self._queue.get(timeout=remaining)
            except queue.Empty:
                return None, "android_shell_timeout"
            if line is None:
                return None, "android_shell_closed"
            stripped = line.strip()
            if stripped == start:
                started = True
                continue
            if stripped == end and started:
                return b"".join(buffer), None
            if started:
                buffer.append(line)

    def start(self) -> tuple[bool, str | None]:
        with self._lock:
            if self._failed_reason is not None:
                return False, self._failed_reason
            if self._proc is not None and self._proc.poll() is None:
                return True, None
            try:
                proc = subprocess.Popen(
                    self._args,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    bufsize=0,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except FileNotFoundError:
                self._failed_reason = "adb_not_found"
                return False, self._failed_reason
            except Exception:
                self._failed_reason = "android_shell_start_failed"
                return False, self._failed_reason
            self._proc = proc
            self._queue = queue.Queue()

            def reader() -> None:
                try:
                    if proc.stdout is not None:
                        while True:
                            line = proc.stdout.readline()
                            if not line:
                                break
                            self._queue.put(line)
                except Exception:
                    pass
                finally:
                    self._queue.put(None)

            threading.Thread(target=reader, name="direct-restoration-adb-reader", daemon=True).start()
            warm_out, warm_reason = self._request_locked("true", max(0.5, self._request_timeout_s))
            if warm_reason is not None:
                self._failed_reason = warm_reason
                self._terminate_locked()
                return False, warm_reason
            return True, None

    def probe(self, script: str, timeout_s: float | None = None) -> tuple[str | None, str | None]:
        with self._lock:
            if self._failed_reason is not None:
                return None, self._failed_reason
            if self._proc is None:
                return None, "android_shell_unavailable"
            limit = self._request_timeout_s if timeout_s is None else min(self._request_timeout_s, float(timeout_s))
            data, reason = self._request_locked(script, max(0.02, limit))
            if reason is not None:
                self._failed_reason = reason
                self._terminate_locked()
                return None, reason
            try:
                return data.decode("utf-8", "replace"), None
            except Exception:
                self._failed_reason = "android_dump_invalid"
                self._terminate_locked()
                return None, self._failed_reason

    def close(self) -> None:
        with self._lock:
            proc = self._proc
            if proc is None:
                return
            try:
                if proc.poll() is None and proc.stdin is not None:
                    proc.stdin.write(b"exit\n")
                    proc.stdin.flush()
                    try:
                        proc.wait(timeout=0.2)
                    except Exception:
                        pass
            except Exception:
                pass
            self._terminate_locked()


# ---------------------------------------------------------------------------
# Observer
# ---------------------------------------------------------------------------


@dataclass
class _Sample:
    started_at: float
    completed_at: float
    started_wall: float
    completed_wall: float
    status: str
    reason: str | None
    windows: dict[str, Any] | None = field(default=None, repr=False)
    android: dict[str, Any] | None = field(default=None, repr=False)


class PhysicalRestorationObserver:
    """Fast bounded physical restoration observer for direct_preservation_live."""

    def __init__(
        self,
        *,
        adb_path: str = "adb",
        android_serial: str | None = None,
        windows_probe: Callable[[], Any] | None = None,
        android_probe: Callable[[], Any] | None = None,
        windows_helper: str | Path | None = None,
        powershell_path: str = DEFAULT_POWERSHELL,
        windows_probe_timeout_s: float = DEFAULT_WINDOWS_PROBE_TIMEOUT_S,
        android_probe_timeout_s: float = DEFAULT_ANDROID_PROBE_TIMEOUT_S,
        helper_startup_timeout_s: float = DEFAULT_HELPER_STARTUP_TIMEOUT_S,
        sample_interval_s: float = DEFAULT_SAMPLE_INTERVAL_S,
        max_sample_age_s: float = DEFAULT_MAX_SAMPLE_AGE_S,
        callback_wait_s: float = DEFAULT_CALLBACK_WAIT_S,
        background: bool = True,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        if not _nonempty_str(adb_path) or "\x00" in adb_path:
            raise RestorationConfigError("android_adb_path_invalid")
        serial = _validate_serial(android_serial)
        if windows_probe is not None and not callable(windows_probe):
            raise RestorationConfigError("windows_probe_invalid")
        if android_probe is not None and not callable(android_probe):
            raise RestorationConfigError("android_probe_invalid")
        if not _nonempty_str(powershell_path) or "\x00" in powershell_path:
            raise RestorationConfigError("powershell_path_invalid")
        if not _is_number(windows_probe_timeout_s) or not (0.05 <= float(windows_probe_timeout_s) <= 10.0):
            raise RestorationConfigError("windows_probe_timeout_invalid")
        if not _is_number(android_probe_timeout_s) or not (0.05 <= float(android_probe_timeout_s) <= 10.0):
            raise RestorationConfigError("android_probe_timeout_invalid")
        if not _is_number(helper_startup_timeout_s) or not (0.5 <= float(helper_startup_timeout_s) <= 25.0):
            raise RestorationConfigError("helper_startup_timeout_invalid")
        if not _is_number(sample_interval_s) or not (0.0 <= float(sample_interval_s) <= 5.0):
            raise RestorationConfigError("sample_interval_invalid")
        if not _is_number(max_sample_age_s) or not (0.05 <= float(max_sample_age_s) <= 120.0):
            raise RestorationConfigError("max_sample_age_invalid")
        if not _is_number(callback_wait_s) or not (0.0 <= float(callback_wait_s) <= MAX_CALLBACK_WAIT_S):
            raise RestorationConfigError("callback_wait_invalid")
        if not _is_bool(background):
            raise RestorationConfigError("background_invalid")
        if not callable(clock) or not callable(wall_clock):
            raise RestorationConfigError("clock_invalid")

        self._adb_path = adb_path
        self._android_serial = serial
        self._windows_probe_func = windows_probe
        self._android_probe_func = android_probe
        self._windows_helper = Path(windows_helper) if windows_helper is not None else DEFAULT_WINDOWS_HELPER
        self._powershell_path = powershell_path
        self._windows_probe_timeout_s = float(windows_probe_timeout_s)
        self._android_probe_timeout_s = float(android_probe_timeout_s)
        self._helper_startup_timeout_s = float(helper_startup_timeout_s)
        self._sample_interval_s = float(sample_interval_s)
        self._max_sample_age_s = float(max_sample_age_s)
        self._callback_wait_s = float(callback_wait_s)
        self._background_enabled = bool(background)
        self._clock = clock
        self._wall_clock = wall_clock

        self._salt = secrets.token_hex(32)
        self._token_fn = _make_token_fn(self._salt)

        self._cond = threading.Condition(threading.RLock())
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._sampler_thread: threading.Thread | None = None
        self._closed = False
        self._probe_latches: dict[str, str | None] = {"windows": None, "android": None}
        self._paired_client: _PairedWatcherClient | None = None
        self._android_client: _AndroidShellClient | None = None

        self._baseline: dict[str, Any] | None = None
        self._baseline_status = "missing"
        self._baseline_reason: str | None = None
        self._baseline_sample: _Sample | None = None

        self._post_boundary: float | None = None
        self._latest_sample: _Sample | None = None
        self._samples_started = 0
        self._samples_completed = 0
        self._callbacks = 0
        self._last_result: dict[str, Any] | None = None

    def __repr__(self) -> str:
        with self._cond:
            return (
                "<PhysicalRestorationObserver baseline=%s post_boundary=%s samples=%d>"
                % (self._baseline_status, self._post_boundary is not None, self._samples_completed)
            )

    # -- default physical probes ------------------------------------------

    def _default_windows_probe(self) -> dict[str, Any]:
        if os.name != "nt":
            return {"status": "unknown", "reason": "windows_unsupported_platform"}
        with self._cond:
            client = self._paired_client
        if client is None:
            return {"status": "unknown", "reason": "paired_watcher_not_started"}
        paired, reason = client.snapshot(timeout_s=max(0.02, self._windows_probe_timeout_s - 0.05))
        if reason is not None:
            return {"status": "unknown", "reason": reason}
        interfaces, reason = _read_windows_direct_interfaces(self._token_fn)
        if reason is not None or interfaces is None:
            return {"status": "unknown", "reason": reason or "windows_adapters_unavailable"}
        return {"status": "observed", "paired": paired, "interfaces": interfaces}

    def _default_android_probe(self) -> dict[str, Any]:
        with self._cond:
            client = self._android_client
        if client is None:
            return {"status": "unknown", "reason": "android_shell_unavailable"}
        text, reason = client.probe("dumpsys wifip2p", timeout_s=max(0.05, self._android_probe_timeout_s - 0.02))
        if reason is not None or text is None:
            return {"status": "unknown", "reason": reason or "android_shell_unavailable"}
        return _parse_android_dump(text, self._token_fn)

    # -- persistent helper lifecycle --------------------------------------

    def _close_physical_clients(self) -> None:
        with self._cond:
            paired = self._paired_client
            android = self._android_client
            self._paired_client = None
            self._android_client = None
        if paired is not None:
            try:
                paired.close()
            except Exception:
                pass
        if android is not None:
            try:
                android.close()
            except Exception:
                pass

    def _ensure_physical_clients(self) -> str | None:
        need_windows = self._windows_probe_func is None
        need_android = self._android_probe_func is None
        if not need_windows and not need_android:
            return None
        with self._cond:
            if self._paired_client is not None or self._android_client is not None:
                return None
        results: dict[str, tuple[Any, bool, str | None]] = {}
        created: dict[str, Any] = {}

        def start_windows() -> None:
            client = _PairedWatcherClient(
                helper_path=self._windows_helper,
                powershell_path=self._powershell_path,
                salt=self._salt,
                startup_timeout_s=self._helper_startup_timeout_s,
                request_timeout_s=max(0.05, self._windows_probe_timeout_s - 0.05),
            )
            created["windows"] = client
            ok, reason = client.start()
            results["windows"] = (client, ok, reason)

        def start_android() -> None:
            client = _AndroidShellClient(
                adb_path=self._adb_path,
                serial=self._android_serial,
                request_timeout_s=max(0.05, self._android_probe_timeout_s - 0.02),
            )
            created["android"] = client
            ok, reason = client.start()
            results["android"] = (client, ok, reason)

        threads: list[threading.Thread] = []
        if need_windows:
            t = threading.Thread(target=start_windows, name="direct-restoration-helper-start", daemon=True)
            t.start()
            threads.append(t)
        if need_android:
            t = threading.Thread(target=start_android, name="direct-restoration-adb-start", daemon=True)
            t.start()
            threads.append(t)
        win_budget = self._helper_startup_timeout_s + 1.5 if need_windows else 0.0
        and_budget = max(1.0, self._android_probe_timeout_s + 0.8) if need_android else 0.0
        deadline = time.monotonic() + max(win_budget, and_budget)
        for t in threads:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                t.join(remaining)

        failure: str | None = None
        if need_windows:
            entry = results.get("windows")
            if entry is None:
                failure = "paired_watcher_timeout"
            elif not entry[1]:
                failure = entry[2] or "paired_watcher_unavailable"
        if failure is None and need_android:
            entry = results.get("android")
            if entry is None:
                failure = "android_shell_timeout"
            elif not entry[1]:
                failure = entry[2] or "android_shell_unavailable"
        if failure is not None:
            for client in list(created.values()):
                try:
                    client.close()
                except Exception:
                    pass
            return failure
        with self._cond:
            if self._closed:
                failure = "observer_closed"
            else:
                if need_windows:
                    self._paired_client = created.get("windows")
                if need_android:
                    self._android_client = created.get("android")
        if failure is not None:
            for client in list(created.values()):
                try:
                    client.close()
                except Exception:
                    pass
            return failure
        return None

    # -- bounded probe execution ------------------------------------------

    def _collect_evidence(self) -> _Sample:
        started_at = float(self._clock())
        started_wall = float(self._wall_clock())
        with self._cond:
            self._samples_started += 1
            latched = dict(self._probe_latches)

        jobs: list[tuple[str, threading.Event, dict[str, Any], float, Any]] = []
        immediate: dict[str, dict[str, Any]] = {}

        specs = (
            ("windows", self._windows_probe_func or self._default_windows_probe, self._windows_probe_timeout_s),
            ("android", self._android_probe_func or self._default_android_probe, self._android_probe_timeout_s),
        )
        for name, func, timeout_s in specs:
            if latched.get(name) is not None:
                immediate[name] = {"status": "unknown", "reason": latched[name]}
                continue
            done = threading.Event()
            box: dict[str, Any] = {}

            def target(_func: Callable[[], Any] = func, _box: dict[str, Any] = box, _done: threading.Event = done) -> None:
                try:
                    _box["value"] = _func()
                except BaseException:  # noqa: BLE001 - bounded boundary
                    _box["error"] = "probe_error"
                finally:
                    _done.set()

            worker = threading.Thread(target=target, name="direct-restoration-" + name, daemon=True)
            worker.start()
            jobs.append((name, done, box, timeout_s, worker))

        raw: dict[str, Any] = dict(immediate)
        real_start = time.monotonic()
        for name, done, box, timeout_s, _worker in jobs:
            if not done.is_set():
                remaining = float(timeout_s) - (time.monotonic() - real_start)
                if remaining <= 0 or not done.wait(remaining):
                    with self._cond:
                        if self._probe_latches[name] is None:
                            self._probe_latches[name] = name + "_timeout"
                    raw[name] = {"status": "unknown", "reason": name + "_timeout"}
                    continue
            if "error" in box:
                raw[name] = {"status": "unknown", "reason": name + "_probe_error"}
            else:
                raw[name] = box.get("value")

        windows = _normalize_windows_result(raw.get("windows"))
        android = _normalize_android_result(raw.get("android"))
        if windows["status"] != "observed":
            status = "unknown"
            reason = windows["reason"]
        elif android["status"] != "observed":
            status = "unknown"
            reason = android["reason"]
        else:
            status = "observed"
            reason = None
        completed_at = float(self._clock())
        completed_wall = float(self._wall_clock())
        return _Sample(
            started_at=started_at,
            completed_at=completed_at,
            started_wall=started_wall,
            completed_wall=completed_wall,
            status=status,
            reason=reason,
            windows=windows if windows["status"] == "observed" else None,
            android=android if android["status"] == "observed" else None,
        )

    @staticmethod
    def _sample_evidence(sample: _Sample) -> dict[str, Any] | None:
        if sample.status != "observed" or sample.windows is None or sample.android is None:
            return None
        return {"windows": sample.windows, "android": sample.android}

    # -- baseline ----------------------------------------------------------

    def prepare_baseline(self) -> bool:
        """Pre-warm persistent helpers and collect the private pre-trial baseline."""
        with self._cond:
            if self._closed:
                return False
            if self._baseline_status == "ready":
                return True
            self._baseline_status = "preparing"
            self._baseline_reason = None
        failure = self._ensure_physical_clients()
        if failure is not None:
            with self._cond:
                self._baseline_status = "unavailable"
                self._baseline_reason = failure
            return False
        try:
            sample = self._collect_evidence()
            if sample.status != "observed" or sample.windows is None or sample.android is None:
                with self._cond:
                    self._baseline_status = "unavailable"
                    self._baseline_reason = sample.reason or "baseline_unavailable"
                self._close_physical_clients()
                return False
            evidence = self._sample_evidence(sample)
            assert evidence is not None
            win_res, and_res, pair_res = _evaluate_evidence(evidence, evidence)
            if win_res or and_res or pair_res:
                with self._cond:
                    self._baseline_status = "invalid"
                    self._baseline_reason = "baseline_direct_residual"
                self._close_physical_clients()
                return False
            with self._cond:
                if self._closed:
                    return False
                self._baseline = copy.deepcopy(evidence)
                self._baseline_sample = sample
                self._baseline_status = "ready"
                self._baseline_reason = None
                self._cond.notify_all()
            return True
        except BaseException:  # noqa: BLE001 - fixed code only
            with self._cond:
                self._baseline_status = "unavailable"
                self._baseline_reason = "baseline_probe_error"
            self._close_physical_clients()
            return False

    # -- background sampling ----------------------------------------------

    def start(self) -> "PhysicalRestorationObserver":
        """Start the daemon background sampler (idempotent)."""
        with self._cond:
            if self._closed:
                raise RuntimeError("restoration_observer_closed")
            if self._sampler_thread is not None and self._sampler_thread.is_alive():
                return self
            self._stop_event.clear()
            self._wake_event.clear()
            thread = threading.Thread(
                target=self._sampler_loop, name="direct-restoration-sampler", daemon=True
            )
            self._sampler_thread = thread
            thread.start()
        return self

    start_background = start

    def _sampler_loop(self) -> None:
        while not self._stop_event.is_set():
            with self._cond:
                while (
                    not self._stop_event.is_set()
                    and not self._closed
                    and self._post_boundary is None
                ):
                    self._cond.wait(timeout=0.1)
                if self._stop_event.is_set() or self._closed:
                    break
            sample = self._collect_evidence()
            with self._cond:
                if self._closed or self._stop_event.is_set():
                    break
                self._latest_sample = sample
                self._samples_completed += 1
                self._cond.notify_all()
                boundary = self._post_boundary
            if boundary is not None and sample.started_at < boundary:
                continue
            self._wake_event.clear()
            self._wake_event.wait(max(0.0, self._sample_interval_s))

    def sample_once(self) -> dict[str, Any]:
        """Run one fresh synchronous bounded probe pair and store it as latest."""
        sample = self._collect_evidence()
        with self._cond:
            if not self._closed:
                self._latest_sample = sample
                self._samples_completed += 1
                self._cond.notify_all()
        return {"status": sample.status, "reason": sample.reason, "observed_at": sample.started_at}

    # -- cleanup boundary --------------------------------------------------

    def mark_cleanup_complete(self, timestamp: float | None = None) -> bool:
        """Record the post-cleanup boundary in observer monotonic clock units."""
        if timestamp is not None and not _is_number(timestamp):
            return False
        with self._cond:
            if self._closed:
                return False
            boundary = float(self._clock()) if timestamp is None else float(timestamp)
            self._post_boundary = boundary
            self._cond.notify_all()
            if self._background_enabled:
                if self._sampler_thread is None or not self._sampler_thread.is_alive():
                    self._stop_event.clear()
                    self._wake_event.clear()
                    thread = threading.Thread(
                        target=self._sampler_loop, name="direct-restoration-sampler", daemon=True
                    )
                    self._sampler_thread = thread
                    thread.start()
            self._wake_event.set()
            return True

    prepare_restoration = mark_cleanup_complete

    def wait_ready(self, timeout_s: float = 1.0) -> bool:
        """Wait outside the callback for a qualifying observed post-cleanup sample."""
        if not _is_number(timeout_s) or float(timeout_s) < 0:
            return False
        deadline = time.monotonic() + float(timeout_s)
        with self._cond:
            while True:
                if self._closed:
                    return False
                boundary = self._post_boundary
                sample = self._latest_sample
                if (
                    self._baseline_status == "ready"
                    and boundary is not None
                    and sample is not None
                    and sample.status == "observed"
                    and sample.started_at >= boundary
                    and sample.completed_at >= sample.started_at
                ):
                    return True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(timeout=min(remaining, 0.02))

    # -- callback ----------------------------------------------------------

    def __call__(self, context: Mapping[str, Any]) -> dict[str, Any]:
        with self._cond:
            self._callbacks += 1
            result = self._observe_locked(context)
            self._last_result = {
                "status": result.get("status"),
                "reason": result.get("reason"),
                "android_residuals": len((result.get("direct_residuals") or {}).get("android") or []),
                "windows_residuals": len((result.get("direct_residuals") or {}).get("windows") or []),
                "trial_pairings": len(result.get("trial_pairings_present") or []),
            }
            return result

    def _observe_locked(self, context: Mapping[str, Any]) -> dict[str, Any]:
        if self._closed:
            return _unknown("observer_closed")
        if not isinstance(context, Mapping) or context.get("phase") != "restoration":
            return _unknown("invalid_phase")
        if self._baseline_status != "ready" or self._baseline is None:
            return _unknown(self._baseline_reason or "baseline_unavailable")
        boundary = self._post_boundary
        if boundary is None:
            return _unknown("cleanup_boundary_missing")

        deadline = time.monotonic() + max(0.0, self._callback_wait_s)
        while True:
            sample = self._latest_sample
            if (
                sample is not None
                and sample.started_at >= boundary
                and sample.completed_at >= sample.started_at
            ):
                break
            if self._closed:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self._cond.wait(timeout=min(remaining, 0.01))
        if self._closed:
            return _unknown("observer_closed")
        sample = self._latest_sample
        if sample is None:
            return _unknown("restoration_sample_missing")
        if sample.started_at < boundary:
            return _unknown("restoration_sample_pending")
        if sample.completed_at < sample.started_at:
            return _unknown("restoration_sample_timing_invalid")
        now = float(self._clock())
        age_s = now - sample.completed_at
        if age_s < -1e-6:
            return _unknown("restoration_sample_timing_invalid")
        if age_s > self._max_sample_age_s:
            return _unknown("restoration_sample_stale")
        if sample.status != "observed" or sample.windows is None or sample.android is None:
            return _unknown(sample.reason or "restoration_probe_unavailable")
        evidence = self._sample_evidence(sample)
        if evidence is None or self._baseline is None:
            return _unknown("restoration_evidence_invalid")
        win_res, and_res, pair_res = _evaluate_evidence(self._baseline, evidence)
        return {
            "status": "observed",
            "reason": None,
            "observed_at": sample.started_at,
            "direct_residuals": {"android": and_res, "windows": win_res},
            "trial_pairings_present": pair_res,
        }

    # -- redacted diagnostics / bounded close ------------------------------

    def report(self) -> dict[str, Any]:
        with self._cond:
            base_sample = self._baseline_sample
            latest = self._latest_sample
            boundary = self._post_boundary
            return {
                "schema": SCHEMA,
                "version": MODULE_VERSION,
                "read_only": True,
                "passive": True,
                "closed": self._closed,
                "baseline": {
                    "status": self._baseline_status,
                    "reason": self._baseline_reason,
                    "started_at_utc": _utc_from_epoch(base_sample.started_wall if base_sample else None),
                    "completed_at_utc": _utc_from_epoch(base_sample.completed_wall if base_sample else None),
                },
                "cleanup_boundary_set": boundary is not None,
                "background_running": bool(self._sampler_thread is not None and self._sampler_thread.is_alive()),
                "samples_started": self._samples_started,
                "samples_completed": self._samples_completed,
                "latest_sample": None if latest is None else {
                    "status": latest.status,
                    "reason": latest.reason,
                    "started_at_utc": _utc_from_epoch(latest.started_wall),
                    "completed_at_utc": _utc_from_epoch(latest.completed_wall),
                    "post_cleanup": bool(boundary is not None and latest.started_at >= boundary),
                },
                "callback_calls": self._callbacks,
                "last_result": copy.deepcopy(self._last_result),
                "probe_latches": dict(self._probe_latches),
            }

    def close(self) -> None:
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._stop_event.set()
            self._wake_event.set()
            self._cond.notify_all()
            thread = self._sampler_thread
        self._close_physical_clients()
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=0.5)
