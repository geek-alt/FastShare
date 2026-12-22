#!/usr/bin/env python3
"""Continuously updated passive preservation provider for DirectBridgeSupervisor.

This module is offline-safe library code: importing it starts nothing, opens no
socket, runs no device command and creates no thread.  A caller explicitly
constructs PreservationLiveProvider and either calls start()/wait_ready() before
DirectBridgeSupervisor.run() or lets the first live_collector callback start it.
close() (or the context-manager protocol) must be called after the supervisor
reaches a terminal state.

API contract
------------
PreservationLiveProvider(...) -> callable(phase) -> observation mapping
  * phase is "preflight", "during" or "restoration" (the supervisor also calls
    "during" for independent cleanup-monitor samples).
  * The callable returns a fresh DirectWatchdog observation mapping.  It waits
    at most max_wait_s (< 500 ms by default) for a snapshot collected by the
    background sampler.  Every call asks for a strictly newer snapshot
    generation than the previous call.  If no sufficiently fresh real snapshot
    exists, a fail-closed observation with explicit unknown fields and a fixed
    reason code is returned (never a stale or synthetic positive).
  * Distinct Android frames: each accepted frame is consumed once and can
    back at most one snapshot/observation; a previous frame is never reused.
  * age_ms is measured conservatively from initial collection, never from
    end-of-chain frame receipt: default Android frames use device /proc/uptime
    start/end markers calibrated once against the independent host monotonic
    clock plus clock-uncertainty/transport-lag allowances; injected readers use
    explicit host-before-trigger timing.  Snapshots older than max_age_ms
    (<= 500 ms) are never returned as fresh; a late positive is fail-closed.
  * Hard collection bound: a frame whose collection exceeds 100 ms (device
    uptime span or host-before-trigger span) is rejected, never published.  A
    slow shell is reported unavailable via last_unavailable_reason /
    android_source.last_rejection instead of passing.
  * Warm-up: TCP controls are frozen only after at least two seconds of
    monotonic warm-up from the first valid frame AND the required frame count;
    earlier observations report tcp_controls warming/unavailable.  Callers
    must start() and wait_ready(timeout_s > 2.0) before DirectBridgeSupervisor
    on real hardware; auto-start on the first callback cannot complete warm-up
    within max_wait and fails closed.
  * Calibration limitation: the first accepted device frame's absolute
    transport lag is indistinguishable from the one-time host/device clock
    offset; clock-uncertainty and transport-lag allowances are added to age
    conservatively, and the frame end receipt time is never used as the
    observation time.
  * preflight/during observations include authorization_id only from an
    explicit authorization_id= or authorization_provider= supplied by the
    caller.  This module never issues, renews or infers a lease.
  * restoration observations additionally invoke restoration_observer(context)
    bounded on every call and require observed direct_residuals and
    trial_pairings_present; absent/invalid evidence is reported unknown.

Real platform reads (default, no mutation, no traffic):
  * Android: one persistent USB-only ("adb -d") shell process runs a fixed
    read-only loop of existing read commands (dumpsys connectivity/wifi/package/
    window/thermalservice, settings get, ip route, ss, /proc/net/tcp{,6},
    /proc/net/dev twice) bracketed by /proc/uptime reads and emits delimited
    timed frames.  No adb spawn per sample, no run-as write, no
    activity/permission/radio/route change.
  * Windows: native ctypes reads only: wlanapi current connection (BSSID and
    channel, only while Windows Location is already on), GetAdaptersAddresses +
    GetBestRoute2 route/VPN probes, GetExtendedTcpTable established sessions,
    user32 foreground ownership against an explicitly supplied app path/PID,
    and the registry location consent probe.  No PowerShell per sample, no
    firewall/VPN/route/setting change, no socket bind or bypass.
  * Windows uses GetNetworkConnectivityHintForInterface on the exact station
    GUID. Only the InternetAccess level passes the per-interface OS check.
    Independent DNS/TCP liveness remains mandatory.

Callbacks (caller/app-side evidence where the OS alone is insufficient):
  ap_observers[platform](context), activity_observers[platform](context),
  foreground_observers[platform](context), android_vpn_policy_observer(context),
  liveness_probe(context), restoration_observer(context).  Callbacks run
  bounded; exceptions and timeouts are reduced to fixed codes and latched
  fail-closed, never exposing exception text.  Built-in AP observation is used
  when no AP observer is supplied.  Explicit paired activity evidence is
  required for lab observations; actual UI foreground visibility is optional
  diagnostics only and never substitutes for activity.  Windows native
  activity verifies the supervised worker live via
  direct_lab_focus.windows_worker_active(pid) (lazy import, no UI).

Liveness:
  * An injected liveness_probe (already established/verified controls or
    app-side probe) is used when it reports both dns and external_tcp passed.
  * If it is absent or reports unknown, traffic is generated ONLY when the
    caller supplied an explicit LivenessAuthorization (operator_approved=True,
    non-empty approval_reference, explicit hostnames/targets, bounded timeout)
    AND the current real snapshot already proves default routes via VPN,
    established Android lab-UID app VPN policy and validated Wi-Fi on both
    platforms.  The bounded probe uses the OS default resolver and default
    route (no bind, no interface binding, no VPN bypass, no other traffic).
  * Otherwise internet is reported unknown and the watchdog fails closed.

Native fast-monitor feed:
  fast_monitor (a FastMonitorManager or guards mapping) is optional.  When
  supplied, monitoring.android/windows ready+fresh require BOTH the provider's
  own real paired platform snapshot AND the native guard's current_sample()
  for that endpoint.  A native guard fault therefore fails closed.  Full
  watchdog fields are never inferred from the supplemental fast samples.

Redaction:
  Observations and report() contain only fixed status/reason codes, timing and
  per-run keyed HMAC opaque tokens.  Raw command output, SSIDs, BSSIDs, MACs,
  IPs, gateways, adapter/interface names, paths, PIDs, serials, package output
  and approval references never leave this module.

Bounded lifecycle:
  One daemon sampler thread, one daemon Android reader thread, at most one
  bounded daemon thread per injected callback (latched after timeout), and
  bounded process/thread teardown in close().  Python cannot kill a blocked OS
  read; close() bounds joins and terminates/kills the owned adb process.
"""
from __future__ import annotations

import copy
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
import shlex
import socket
import struct
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import android_continuity as ac
import direct_live_collector as lc
from direct_live_collector import OpaqueRefs, _is_int, _is_number, _nonempty_str
from direct_parallel_reads import (UID_ROUTE_DESTINATIONS, parse_uid_routes,
                                   uid_routes_command, validate_lab_uid)
from direct_watchdog import MAX_OBSERVATION_AGE_MS

try:  # Windows-only native WLAN helper; importing it does not open a handle.
    import windows_continuity as wc
except Exception:  # pragma: no cover - non-Windows import fallback
    wc = None  # type: ignore[assignment]

MODULE_VERSION = "v0.6B-preservation-live/1"
OBSERVATION_SCHEMA = lc.OBSERVATION_SCHEMA
PLATFORMS = ("android", "windows")
ANDROID_PACKAGE = lc.ANDROID_PACKAGE
DEFAULT_ANDROID_INTERVAL_MS = 50
DEFAULT_SAMPLE_INTERVAL_S = 0.05
DEFAULT_MAX_AGE_MS = 450
DEFAULT_MAX_WAIT_S = 0.45
DEFAULT_CALLBACK_TIMEOUT_S = 0.20
DEFAULT_ANDROID_READ_TIMEOUT_S = 0.35
DEFAULT_TCP_WARMUP_SAMPLES = 3
MAX_COLLECTION_MS = 100
MIN_WARMUP_S = 2.0
VPN_POLICY_PROOF_MAX_AGE_S = 0.25
DEFAULT_CLOCK_UNCERTAINTY_MS = 10
DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS = 10
DEFAULT_WINDOWS_FOREGROUND_APP = (
    Path(__file__).resolve().parent.parent / "apps" / "windows" / "ready" / "FastShare.exe"
)
ANDROID_SCRIPT_SECTIONS = (
    "connectivity",
    "wifi_status",
    "package",
    "window",
    "location",
    "routes",
    "uid_routes",
    "thermal",
    "tcp_ss",
    "tcp4",
    "tcp6",
    "net_dev_1",
    "net_dev_2",
)
_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
_BSSID_RE = re.compile(r"\bBSSID:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b")
_FREQ_RE = re.compile(r"\bFrequency:\s*(-?\d+)\s*MHz\b")
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MAX_SECTION_LINES = 200_000
_MAX_SECTION_CHARS = 8_000_000
_UNSET = object()


class PreservationConfigError(ValueError):
    """Invalid provider configuration (fixed code only)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class LivenessAuthorization:
    """Explicit operator approval for bounded DNS/TCP liveness over the VPN.

    approval_reference is sensitive and never emitted.  operator_approved must
    be literally True.  Hosts/ports are exact allowlists; no implicit target,
    no bind, no interface/VPN bypass and no UDP/TCP payload beyond connect.
    """

    approval_reference: str = field(repr=False)
    dns_names: tuple[str, ...] = ()
    tcp_targets: tuple[tuple[str, int], ...] = ()
    operator_approved: bool = False
    timeout_s: float = 0.15
    min_interval_s: float = 0.25

    def __post_init__(self) -> None:
        if self.operator_approved is not True:
            raise PreservationConfigError("liveness_operator_approval_required")
        if not isinstance(self.approval_reference, str) or not self.approval_reference.strip() or len(self.approval_reference) > 512:
            raise PreservationConfigError("liveness_approval_reference_invalid")
        if not isinstance(self.dns_names, tuple) or not self.dns_names:
            raise PreservationConfigError("liveness_dns_names_required")
        for name in self.dns_names:
            if not _valid_hostname(name) or _is_ip_literal(name):
                raise PreservationConfigError("liveness_dns_name_invalid")
        if not isinstance(self.tcp_targets, tuple) or not self.tcp_targets:
            raise PreservationConfigError("liveness_tcp_targets_required")
        for item in self.tcp_targets:
            if not isinstance(item, tuple) or len(item) != 2:
                raise PreservationConfigError("liveness_tcp_target_invalid")
            host, port = item
            if not _valid_hostname(host):
                raise PreservationConfigError("liveness_tcp_host_invalid")
            if not _is_int(port) or not (1 <= port <= 65535):
                raise PreservationConfigError("liveness_tcp_port_invalid")
        if not _is_number(self.timeout_s) or not (0.02 <= float(self.timeout_s) <= 0.25):
            raise PreservationConfigError("liveness_timeout_invalid")
        if not _is_number(self.min_interval_s) or not (0.10 <= float(self.min_interval_s) <= 5.0):
            raise PreservationConfigError("liveness_min_interval_invalid")


def _valid_hostname(value: Any) -> bool:
    if not isinstance(value, str) or not value or len(value) > 253 or value.strip() != value:
        return False
    if _is_ip_literal(value):
        return True
    labels = value.rstrip(".").split(".")
    return bool(labels) and all(_HOST_LABEL_RE.fullmatch(label) for label in labels)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


_PROVIDER_REASON_CODES = frozenset({
    "sta_changed", "sta_ambiguous", "sta_invalid", "sta_contradiction", "sta_incomplete",
    "sta_invalid_frequency", "sta_not_connected", "sta_invalid_age", "sta_unknown",
    "location_off_or_unknown", "location_sensitive_ap_disabled",
    "wlan_unavailable", "wlan_ambiguous", "wlan_invalid_bssid", "wlan_invalid_association",
    "wlan_not_connected", "wlan_query_failed", "wlan_ambiguous_channel",
    "foreground_selection_missing", "foreground_process_unknown", "foreground_probe_failed",
    "android_source_unavailable", "windows_source_unavailable", "android_sample_incomplete",
    "android_reader_timeout", "android_reader_error", "windows_reader_timeout",
    "windows_reader_error", "tcp_unavailable", "tcp_controls_waiting", "tcp_controls_unstable",
    "tcp_controls_unavailable", "tcp_controls_warming", "tcp_controls_unreadable",
    "tcp_control_lost", "no_fresh_snapshot", "restoration_not_injected", "callback_timeout",
    "callback_error", "liveness_probe_timeout", "liveness_probe_failed", "sample_timeout",
    "adb_not_found", "start_failed", "host_lost", "transport_error", "closed",
    "collection_timing_missing", "collection_timing_invalid", "collection_too_slow",
    "malformed_sample", "collection_rejected", "android_collection_too_slow",
    "android_frame_stale", "sample_time_inconsistent", "android_clock_unavailable",
    "android_frame_timeout", "wifi_validation_unavailable", "wifi_not_validated",
    "wifi_validation_invalid", "observation_stale", "worker_inactive", "worker_unknown",
    "android_platform_not_active",
})


def _safe_code(value: Any, default: str = "source_unknown") -> str:
    """Allow only fixed reason codes; never exception text or raw output."""
    if isinstance(value, str) and (value in lc._SOURCE_REASONS or value in _PROVIDER_REASON_CODES):
        return value
    return default


def _normalize_band(value: Any) -> str | None:
    return lc._normalize_band(value)


def _elapsed_ms(start: float, clock: Callable[[], float]) -> int:
    return max(0, int(round((float(clock()) - float(start)) * 1000.0)))


def _monotonic_ms() -> int:
    return int(time.monotonic() * 1000.0)


def _validate_usb_serial(serial: Any) -> str:
    if not isinstance(serial, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", serial):
        raise PreservationConfigError("android_usb_serial_invalid")
    if serial.startswith("emulator-") or ":" in serial:
        raise PreservationConfigError("android_usb_serial_invalid")
    return serial


# ---------------------------------------------------------------------------
# Bounded callback slots (fixed-code fail-closed, no per-cycle thread leak)
# ---------------------------------------------------------------------------


class _CallbackSlot:
    def __init__(self, name: str, func: Callable[..., Any] | None, timeout_s: float) -> None:
        self.name = name
        self.func = func
        self.timeout_s = float(timeout_s)
        self._lock = threading.Lock()
        self._failed: str | None = None
        self._calls = 0

    @property
    def configured(self) -> bool:
        return self.func is not None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {"configured": self.func is not None, "calls": self._calls, "failure": self._failed}

    def call(self, context: Mapping[str, Any]) -> tuple[str, Any, float]:
        func = self.func
        if func is None:
            return "not_injected", None, 0.0
        with self._lock:
            if self._failed is not None:
                return "failed", self._failed, 0.0
            self._calls += 1
        started = time.monotonic()
        done = threading.Event()
        box: dict[str, Any] = {}

        def target() -> None:
            try:
                box["value"] = func(dict(context))
            except BaseException as exc:  # noqa: BLE001 - bounded boundary
                box["error"] = type(exc).__name__
            finally:
                done.set()

        worker = threading.Thread(target=target, name="direct-preservation-cb-" + self.name, daemon=True)
        worker.start()
        if not done.wait(self.timeout_s):
            with self._lock:
                if self._failed is None:
                    self._failed = "callback_timeout"
            return "timeout", "callback_timeout", self.timeout_s
        elapsed = max(0.0, time.monotonic() - started)
        if "error" in box:
            with self._lock:
                if self._failed is None:
                    self._failed = "callback_error"
            return "error", "callback_error", elapsed
        return "ok", box.get("value"), elapsed


# ---------------------------------------------------------------------------
# Persistent read-only Android source
# ---------------------------------------------------------------------------


def android_preservation_script(
    marker: str,
    interval_ms: int = DEFAULT_ANDROID_INTERVAL_MS,
    android_uid: int | str | None = None,
) -> str:
    """Fixed read-only remote shell loop printing timed delimited frames.

    /proc/uptime is the Android elapsedRealtime monotonic USB uptime source.
    The start uptime is emitted before the first command and the end uptime
    after the last command so the frame's collection duration and calibrated
    start time are measured from initial collection, never from frame receipt.
    When a validated lab UID is bound, the same timed frame also performs the
    two passive per-UID route lookups for IPv4 Internet space (no packets).
    """
    if not isinstance(marker, str) or not re.fullmatch(r"[0-9a-f]{16,64}", marker):
        raise PreservationConfigError("android_marker_invalid")
    if not _is_int(interval_ms) or not (10 <= interval_ms <= 1000):
        raise PreservationConfigError("android_interval_invalid")
    uid = None
    if android_uid is not None:
        try:
            uid = validate_lab_uid(android_uid)
        except ValueError as exc:
            raise PreservationConfigError("android_uid_invalid") from exc
    sleep_s = "%.3f" % (interval_ms / 1000.0)
    begin_fmt = "@@B " + marker + " %s\\n"
    end_fmt = "@@E " + marker + " %s\\n"
    uid_routes = "  :"
    if uid is not None:
        first, second = UID_ROUTE_DESTINATIONS
        uid_routes = ("  ip -4 route get " + first + " uid " + uid + " 2>&1; "
                      "ip -4 route get " + second + " uid " + uid + " 2>&1")
    lines = [
        "while true; do",
        "  read up rest < /proc/uptime; printf '" + begin_fmt + "' \"$up\"",
        "  printf '%s\\n' '@@S connectivity@@'; dumpsys connectivity 2>&1",
        "  printf '%s\\n' '@@S wifi_status@@'; cmd wifi status 2>&1",
        "  printf '%s\\n' '@@S package@@'; dumpsys package " + ANDROID_PACKAGE + " 2>&1",
        "  printf '%s\\n' '@@S window@@'; dumpsys window 2>&1",
        "  printf '%s\\n' '@@S location@@'; settings get secure location_mode 2>&1",
        "  printf '%s\\n' '@@S routes@@'; ip -4 route show table all 2>&1",
        "  printf '%s\\n' '@@S uid_routes@@';",
        uid_routes,
        "  printf '%s\\n' '@@S thermal@@'; dumpsys thermalservice 2>&1",
        "  printf '%s\\n' '@@S tcp_ss@@'; ss -tan 2>&1",
        "  printf '%s\\n' '@@S tcp4@@'; cat /proc/net/tcp 2>&1",
        "  printf '%s\\n' '@@S tcp6@@'; cat /proc/net/tcp6 2>&1",
        "  printf '%s\\n' '@@S net_dev_1@@'; cat /proc/net/dev 2>&1",
        "  sleep 0.030",
        "  printf '%s\\n' '@@S net_dev_2@@'; cat /proc/net/dev 2>&1",
        "  read up rest < /proc/uptime; printf '" + end_fmt + "' \"$up\"",
        "  sleep " + sleep_s,
        "done",
    ]
    return "\n".join(lines)


def android_preservation_args(
    *,
    adb_path: str = "adb",
    serial: str | None = None,
    marker: str | None = None,
    interval_ms: int = DEFAULT_ANDROID_INTERVAL_MS,
    android_uid: int | str | None = None,
) -> list[str]:
    if not _nonempty_str(adb_path):
        raise PreservationConfigError("android_adb_path_invalid")
    token = marker or secrets.token_hex(16)
    args = [adb_path, "-d"]
    if serial is not None:
        args.extend(["-s", _validate_usb_serial(serial)])
    script = android_preservation_script(token, interval_ms, android_uid)
    args.extend(["shell", "sh", "-c", shlex.quote(script)])
    return args


class _AndroidStreamParser:
    """Line parser for timed, delimited read-only Android frames.

    feed() returns a frame mapping only when the end marker closes a complete
    frame:
      {"raw": {section: text}, "device_start_s": float|None,
       "device_end_s": float|None, "elapsed_ms": int|None,
       "timing_reason": str|None}
    Missing timing markers or an over-100 ms device collection are explicit
    rejection reasons, never replaced by host receipt time.
    """

    def __init__(self, marker: str) -> None:
        if not re.fullmatch(r"[0-9a-f]{16,64}", marker):
            raise PreservationConfigError("android_marker_invalid")
        self.marker = marker
        self._begin_re = re.compile(r"^@@B " + re.escape(marker) + r"(?: ([0-9]+(?:\.[0-9]+)?))?$")
        self._end_re = re.compile(r"^@@E " + re.escape(marker) + r"(?: ([0-9]+(?:\.[0-9]+)?))?$")
        self._in_sample = False
        self._sections: dict[str, list[str]] = {}
        self._current: str | None = None
        self._lines = 0
        self._chars = 0
        self._malformed = False
        self._start_uptime: float | None = None

    def feed(self, raw_line: str) -> dict[str, Any] | None:
        line = raw_line.rstrip("\r\n")
        begin = self._begin_re.match(line)
        if begin:
            self._in_sample = True
            self._sections = {}
            self._current = None
            self._lines = 0
            self._chars = 0
            self._malformed = False
            try:
                self._start_uptime = float(begin.group(1)) if begin.group(1) is not None else None
            except ValueError:
                self._start_uptime = None
            if self._start_uptime is not None and (not math.isfinite(self._start_uptime) or self._start_uptime < 0):
                self._start_uptime = None
            return None
        end = self._end_re.match(line)
        if end:
            if not self._in_sample:
                return None
            self._in_sample = False
            self._current = None
            try:
                end_uptime = float(end.group(1)) if end.group(1) is not None else None
            except ValueError:
                end_uptime = None
            if end_uptime is not None and (not math.isfinite(end_uptime) or end_uptime < 0):
                end_uptime = None
            start_uptime = self._start_uptime
            self._start_uptime = None
            raw = {} if self._malformed else {name: "".join(parts) for name, parts in self._sections.items()}
            elapsed_ms: int | None = None
            reason: str | None = None
            if self._malformed:
                reason = "malformed_sample"
            elif start_uptime is None or end_uptime is None:
                reason = "collection_timing_missing"
            elif end_uptime < start_uptime:
                reason = "collection_timing_invalid"
            else:
                # Ceiling is conservative: 100.4 ms is rejected, not rounded to 100.
                elapsed_ms = int(math.ceil((end_uptime - start_uptime) * 1000.0 - 1e-6))
                if elapsed_ms < 0:
                    reason = "collection_timing_invalid"
                elif elapsed_ms > MAX_COLLECTION_MS:
                    reason = "collection_too_slow"
            return {
                "raw": raw,
                "device_start_s": start_uptime,
                "device_end_s": end_uptime,
                "elapsed_ms": elapsed_ms,
                "timing_reason": reason,
            }
        if not self._in_sample:
            return None
        if line.startswith("@@S ") and line.endswith("@@"):
            name = line[4:-2].strip()
            if name in ANDROID_SCRIPT_SECTIONS and name not in self._sections:
                self._current = name
                self._sections[name] = []
            else:
                self._current = None
            return None
        self._lines += 1
        self._chars += len(line) + 1
        if self._lines > _MAX_SECTION_LINES or self._chars > _MAX_SECTION_CHARS:
            self._malformed = True
            return None
        if self._current is not None:
            self._sections[self._current].append(line + "\n")
        return None


class PersistentAndroidSource:
    """One persistent USB-only adb shell process streaming read-only samples."""

    def __init__(
        self,
        *,
        adb_path: str = "adb",
        serial: str | None = None,
        interval_ms: int = DEFAULT_ANDROID_INTERVAL_MS,
        android_uid: int | str | None = None,
        clock: Callable[[], float] = time.monotonic,
        popen_factory: Callable[..., Any] | None = None,
    ) -> None:
        if not _nonempty_str(adb_path):
            raise PreservationConfigError("android_adb_path_invalid")
        if serial is not None:
            _validate_usb_serial(serial)
        if not _is_int(interval_ms) or not (10 <= interval_ms <= 1000):
            raise PreservationConfigError("android_interval_invalid")
        if not callable(clock):
            raise PreservationConfigError("clock_invalid")
        if popen_factory is not None and not callable(popen_factory):
            raise PreservationConfigError("popen_factory_invalid")
        self._marker = secrets.token_hex(16)
        self._args = android_preservation_args(
            adb_path=adb_path, serial=serial, marker=self._marker, interval_ms=interval_ms,
            android_uid=android_uid,
        )
        self._clock = clock
        self._popen_factory = popen_factory or subprocess.Popen
        self._using_default = popen_factory is None
        self._cond = threading.Condition(threading.RLock())
        self._process: Any = None
        self._thread: threading.Thread | None = None
        self._started = False
        self._closed = False
        self._stop = False
        self._fault: str | None = None
        self._seq = 0
        self._latest_frame: dict[str, Any] | None = None
        self._pending_rejection: str | None = None
        self._frames_received = 0
        self._frames_accepted = 0
        self._frames_rejected = 0
        self._last_rejection: str | None = None
        self._last_elapsed_ms: int | None = None
        self._parser = _AndroidStreamParser(self._marker)

    @property
    def args(self) -> list[str]:
        return list(self._args)

    def start(self) -> None:
        with self._cond:
            if self._closed:
                raise PreservationConfigError("android_source_closed")
            if self._started:
                return
            self._started = True
            self._stop = False
        if self._using_default and not Path(self._args[0]).is_file() and os.sep in str(self._args[0]):
            with self._cond:
                self._fault = "adb_not_found"
                self._cond.notify_all()
            return
        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
            "shell": False,
        }
        if os.name == "nt":
            kwargs["creationflags"] = 0x08000000
        try:
            process = self._popen_factory(self._args, **kwargs)
        except FileNotFoundError:
            with self._cond:
                self._fault = "adb_not_found"
                self._cond.notify_all()
            return
        except Exception:
            with self._cond:
                self._fault = "start_failed"
                self._cond.notify_all()
            return
        if process is None:
            with self._cond:
                self._fault = "start_failed"
                self._cond.notify_all()
            return
        with self._cond:
            if self._closed:
                self._bounded_close_process(process)
                return
            self._process = process
            reader = threading.Thread(
                target=self._reader_main,
                args=(process,),
                name="direct-preservation-android-reader",
                daemon=True,
            )
            self._thread = reader
        reader.start()

    def _reader_main(self, process: Any) -> None:
        try:
            stdout = process.stdout
            while True:
                line = stdout.readline()
                if line is None or line == "":
                    break
                with self._cond:
                    if self._stop or self._closed:
                        return
                frame = self._parser.feed(line)
                if frame is not None:
                    now = float(self._clock())
                    with self._cond:
                        if self._stop or self._closed:
                            return
                        self._seq += 1
                        self._frames_received += 1
                        elapsed = frame.get("elapsed_ms")
                        self._last_elapsed_ms = elapsed if _is_int(elapsed) else None
                        reason = frame.get("timing_reason")
                        if reason is not None:
                            self._frames_rejected += 1
                            self._last_rejection = _safe_code(reason, "collection_rejected")
                            self._pending_rejection = self._last_rejection
                            # Never keep an older accepted frame as a fallback
                            # after a rejected frame: that would be a late positive.
                            self._latest_frame = None
                        else:
                            self._frames_accepted += 1
                            self._pending_rejection = None
                            self._latest_frame = {
                                "seq": self._seq,
                                "raw": frame["raw"],
                                "device_start_s": frame["device_start_s"],
                                "device_end_s": frame["device_end_s"],
                                "elapsed_ms": frame["elapsed_ms"],
                                "host_received_at": now,
                            }
                        self._cond.notify_all()
        except Exception:
            if not self._stop and not self._closed:
                with self._cond:
                    if self._fault is None:
                        self._fault = "transport_error"
                    self._cond.notify_all()
            return
        if not self._stop and not self._closed:
            with self._cond:
                if self._fault is None:
                    self._fault = "host_lost"
                self._cond.notify_all()

    def get_next(
        self,
        *,
        after_seq: int,
        timeout_s: float,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Consume one distinct accepted frame with seq > after_seq.

        A frame is removed when returned, so one received Android frame can
        never back more than one observation.  Rejected frames (missing
        timing, >100 ms device collection, malformed) are reported as explicit
        reasons and are never replaced by host receipt timestamps.
        """
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            while True:
                if self._closed or self._stop:
                    return None, "closed"
                if self._fault is not None:
                    return None, self._fault
                if self._pending_rejection is not None:
                    reason = self._pending_rejection
                    self._pending_rejection = None
                    return None, reason
                frame = self._latest_frame
                if frame is not None and int(frame["seq"]) > int(after_seq):
                    self._latest_frame = None
                    return copy.deepcopy(frame), None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None, "sample_timeout"
                self._cond.wait(timeout=min(remaining, 0.02))

    @staticmethod
    def _bounded_close_process(process: Any) -> None:
        stdin = getattr(process, "stdin", None)
        if stdin is not None:
            try:
                stdin.close()
            except Exception:
                pass
        try:
            process.terminate()
        except Exception:
            pass
        try:
            process.wait(timeout=0.5)
        except Exception:
            try:
                process.kill()
            except Exception:
                pass
            try:
                process.wait(timeout=0.5)
            except Exception:
                pass
        stdout = getattr(process, "stdout", None)
        if stdout is not None:
            try:
                stdout.close()
            except Exception:
                pass

    def close(self) -> None:
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._stop = True
            process = self._process
            reader = self._thread
            self._process = None
            self._thread = None
            self._cond.notify_all()
        if process is not None:
            self._bounded_close_process(process)
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=0.6)

    def report(self) -> dict[str, Any]:
        with self._cond:
            return {
                "mode": "persistent_usb_adb",
                "started": self._started,
                "closed": self._closed,
                "fault": self._fault,
                "frames_received": self._frames_received,
                "frames_accepted": self._frames_accepted,
                "frames_rejected": self._frames_rejected,
                "last_rejection": self._last_rejection,
                "last_seq": self._seq,
                "last_collection_ms": self._last_elapsed_ms,
                "max_collection_ms": MAX_COLLECTION_MS,
                "timing_source": "device_uptime_start_end",
            }


# ---------------------------------------------------------------------------
# Native read-only Windows source
# ---------------------------------------------------------------------------


if os.name == "nt":
    from ctypes import wintypes as _wt

    class _SOCKADDR_INET(ctypes.Structure):
        # Exact SOCKADDR_INET size (28): family(2) port(2) + 24 payload bytes.
        _fields_ = [
            ("si_family", ctypes.c_ushort),
            ("port", ctypes.c_ushort),
            ("addr", ctypes.c_ubyte * 24),
        ]

    class _IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
        _fields_ = [
            ("Length", _wt.ULONG),
            ("Flags", _wt.DWORD),
            ("Next", ctypes.c_void_p),
            ("Address", ctypes.c_void_p),
            ("AddressLength", ctypes.c_int),
        ]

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
else:  # pragma: no cover - non-Windows import placeholders
    _SOCKADDR_INET = None  # type: ignore[assignment]
    _IP_ADAPTER_UNICAST_ADDRESS = None  # type: ignore[assignment]
    _IP_ADAPTER_ADDRESSES = None  # type: ignore[assignment]


def _sockaddr_to_ip(family: int, raw: bytes) -> str | None:
    try:
        if family == 2 and len(raw) >= 4:
            return socket.inet_ntoa(raw[:4])
        if family == 23 and len(raw) >= 16:
            return socket.inet_ntop(socket.AF_INET6, raw[:16])
    except Exception:
        return None
    return None


def _sockaddr_struct_to_ip(sockaddr: "_SOCKADDR_INET") -> str | None:
    if sockaddr is None:
        return None
    family = int(sockaddr.si_family)
    if family == 2:
        raw = bytes(sockaddr.addr[:4])
        return socket.inet_ntoa(raw)
    if family == 23:
        # sockaddr_in6: family(2) port(2) flowinfo(4) address(16) at offset 8;
        # addr field starts at offset 4, so IPv6 address is addr[4:20].
        raw = bytes(sockaddr.addr[4:20])
        return socket.inet_ntop(socket.AF_INET6, raw)
    return None


def _pack_sockaddr(destination: str) -> tuple[Any, bytes] | None:
    try:
        address = ipaddress.ip_address(destination)
    except ValueError:
        return None
    if address.version == 4:
        buf = (ctypes.c_ubyte * 28)()
        struct.pack_into("<H", buf, 0, 2)
        struct.pack_into("!I", buf, 4, int(address))
        return buf, bytes(buf)
    buf = (ctypes.c_ubyte * 28)()
    struct.pack_into("<H", buf, 0, 23)
    raw = address.packed
    for index, byte in enumerate(raw):
        buf[8 + index] = byte
    return buf, bytes(buf)


def wlan_internet_status(guid):
    """Windows NCSI for this station's adapter, independent of tunnel status.

    Only NetworkConnectivityLevelHintInternetAccess is positive. No traffic
    is generated. The watchdog separately requires external DNS/TCP evidence.
    """
    import uuid
    if os.name != "nt":
        return None
    try:
        api = ctypes.WinDLL("iphlpapi.dll", winmode=0x800)
        station = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID(guid).bytes_le)
        luid = ctypes.c_uint64()
        index = ctypes.c_uint32()
        class Hint(ctypes.Structure):
            _fields_ = [("level", ctypes.c_int), ("cost", ctypes.c_int),
                        ("near_limit", ctypes.c_ubyte), ("over_limit", ctypes.c_ubyte),
                        ("roaming", ctypes.c_ubyte)]
        result = Hint()
        if (api.ConvertInterfaceGuidToLuid(ctypes.byref(station), ctypes.byref(luid))
                or api.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(index))
                or not index.value
                or api.GetNetworkConnectivityHintForInterface(index, ctypes.byref(result))):
            return None
        if result.level in (1, 2, 4):
            return False
        return True if result.level == 3 else None
    except (OSError, ValueError, AttributeError, TypeError):
        return None


class WindowsNativeReader:
    """Fast read-only ctypes Windows reader; no PowerShell per sample."""

    def __init__(
        self,
        *,
        windows_foreground_pid: int | None = None,
        windows_foreground_app_path: str | Path | None = None,
        expected_windows_location: str = "on",
    ) -> None:
        if windows_foreground_pid is not None:
            if not _is_int(windows_foreground_pid) or windows_foreground_pid <= 0:
                raise PreservationConfigError("windows_foreground_pid_invalid")
        if windows_foreground_app_path is not None:
            if not isinstance(windows_foreground_app_path, (str, Path)) or str(windows_foreground_app_path).strip() == "":
                raise PreservationConfigError("windows_foreground_app_path_invalid")
            if not Path(windows_foreground_app_path).is_absolute():
                raise PreservationConfigError("windows_foreground_app_path_invalid")
        if expected_windows_location not in ("on", "off"):
            raise PreservationConfigError("expected_windows_location_invalid")
        self._foreground_pid = windows_foreground_pid
        self._foreground_path = (
            os.path.normcase(os.path.normpath(str(Path(windows_foreground_app_path))))
            if windows_foreground_app_path is not None
            else None
        )
        self._expected_location = expected_windows_location
        self._wlan: Any = None
        self._lock = threading.RLock()
        self._worker_tracker: Any = None

    # -- WLAN --------------------------------------------------------------
    def _ensure_wlan(self) -> Any:
        if wc is None:
            raise RuntimeError("wlan_unavailable")
        if self._wlan is None:
            self._wlan = wc._NativeWlanBackend()
        return self._wlan

    def _read_wlan(self) -> dict[str, Any]:
        try:
            backend = self._ensure_wlan()
            interfaces = backend.interfaces()
        except Exception:
            return {"status": "unknown", "reason": "wlan_unavailable"}
        connected = [item for item in interfaces if item.get("state") == 1]
        if not connected:
            return {"status": "ok", "connected": False, "reason": "wlan_not_connected"}
        if len(connected) != 1:
            return {"status": "unknown", "reason": "wlan_ambiguous"}
        guid = connected[0]["guid"]
        try:
            attrs = backend.query_connection(guid)
            if int(attrs.isState) != 1:
                return {"status": "ok", "connected": False, "reason": "wlan_not_connected"}
            bssid_bytes = bytes(int(b) for b in attrs.wlanAssociationAttributes.dot11Bssid)
            if len(bssid_bytes) != 6:
                return {"status": "unknown", "reason": "wlan_invalid_bssid"}
            if bssid_bytes[0] & 1 or bssid_bytes in (bytes(6), bytes.fromhex("020000000000")):
                return {"status": "unknown", "reason": "wlan_invalid_bssid"}
            channel = int(backend.query_channel(guid))
            if wc is None:
                return {"status": "unknown", "reason": "wlan_unavailable"}
            band_text, band_reason = wc.band_from_channel(channel)
            band = _normalize_band(band_text) if band_text else None
            if band is None:
                return {"status": "unknown", "reason": "wlan_ambiguous_channel"}
            return {
                "status": "ok",
                "connected": True,
                "bssid": ":".join("%02x" % b for b in bssid_bytes),
                "channel": channel,
                "band": band,
                "validated": wlan_internet_status(guid),
                "validation_reason": "wifi_validation_unavailable",
            }
        except Exception:
            return {"status": "unknown", "reason": "wlan_query_failed"}

    # -- adapters / routes / tcp ------------------------------------------
    def _read_adapters(self) -> tuple[list[dict[str, Any]], dict[int, dict[str, Any]]] | None:
        if os.name != "nt" or _IP_ADAPTER_ADDRESSES is None:
            return None
        iphlpapi = ctypes.WinDLL("iphlpapi")
        iphlpapi.GetAdaptersAddresses.argtypes = [
            ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint)
        ]
        iphlpapi.GetAdaptersAddresses.restype = ctypes.c_uint
        size = ctypes.c_uint(16 * 1024)
        for _ in range(4):
            buffer = ctypes.create_string_buffer(size.value)
            rc = iphlpapi.GetAdaptersAddresses(0, 0x0002 | 0x0004 | 0x0008, None, buffer, ctypes.byref(size))
            if rc == 122:
                continue
            if rc != 0:
                return None
            items: list[dict[str, Any]] = []
            by_index: dict[int, dict[str, Any]] = {}
            current = ctypes.cast(buffer, ctypes.c_void_p).value
            guard = 0
            while current and guard < 65536:
                guard += 1
                row = _IP_ADAPTER_ADDRESSES.from_address(current)
                if row.OperStatus == 1 and row.IfType != 24 and (row.IfIndex or row.Ipv6IfIndex):
                    friendly = row.FriendlyName or ""
                    description = row.Description or ""
                    combined = friendly + " " + description
                    vpn = bool(lc._VPN_ADAPTER_RE.search(combined)) or int(row.IfType) in (23, 131)
                    wlan = int(row.IfType) == 71 or bool(lc._WIFI_ADAPTER_RE.search(combined))
                    unicast: list[str] = []
                    ptr = row.FirstUnicastAddress
                    ug = 0
                    while ptr and ug < 256:
                        ug += 1
                        uni = _IP_ADAPTER_UNICAST_ADDRESS.from_address(ptr)
                        if uni.Address and uni.AddressLength >= 16:
                            raw = ctypes.string_at(uni.Address, min(uni.AddressLength, 28))
                            family = struct.unpack_from("<H", raw, 0)[0]
                            if family == 2:
                                ip = _sockaddr_to_ip(2, raw[4:8])
                            elif family == 23 and len(raw) >= 24:
                                ip = _sockaddr_to_ip(23, raw[8:24])
                            else:
                                ip = None
                            if ip:
                                unicast.append(ip)
                        ptr = uni.Next
                    item = {
                        "Name": friendly,
                        "InterfaceDescription": description,
                        "Status": "Up" if row.OperStatus == 1 else "Down",
                        "ifIndex": int(row.IfIndex),
                        "InterfaceGuid": "",
                        "Virtual": bool(vpn or int(row.IfType) in (23, 131)),
                        "HardwareInterface": not bool(vpn),
                        "MediaType": "Native 802.11" if wlan else "Unknown",
                        "PhysicalMediaType": "Native 802.11" if wlan else "Unknown",
                        "Speed": None,
                        "LinkSpeed": None,
                        "ReceiveLinkSpeed": None,
                        "TransmitLinkSpeed": None,
                    }
                    items.append(item)
                    by_index[int(row.IfIndex)] = {
                        "ipv6_ifindex": int(row.Ipv6IfIndex),
                        "unicast": set(unicast),
                        "vpn": vpn,
                        "wlan": wlan,
                        "up": row.OperStatus == 1,
                    }
                current = row.Next
            return items, by_index
        return None

    def _read_route_probes(self, by_index: Mapping[int, Mapping[str, Any]]) -> dict[str, Any] | None:
        if os.name != "nt":
            return None
        try:
            iphlpapi = ctypes.WinDLL("iphlpapi")
            iphlpapi.GetBestRoute2.argtypes = [
                ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p,
                ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p,
            ]
            iphlpapi.GetBestRoute2.restype = ctypes.c_uint
            destinations = (
                ("v4_low", "1.1.1.1", 4),
                ("v4_high", "128.1.1.1", 4),
                ("v6_low", "1::1", 6),
                ("v6_high", "8000::1", 6),
            )
            out: dict[str, Any] = {}
            for name, dest, version in destinations:
                packed = _pack_sockaddr(dest)
                if packed is None:
                    return None
                dest_buf, _ = packed
                route_buf = ctypes.create_string_buffer(512)
                best_source = _SOCKADDR_INET()
                rc = iphlpapi.GetBestRoute2(
                    None, 0, None, ctypes.byref(dest_buf), 0, route_buf, ctypes.byref(best_source)
                )
                if rc != 0:
                    if version == 6 and rc in (50, 1168, 1231, 1232, 1234):
                        out[name] = {"status": "absent"}
                        continue
                    out[name] = {"status": "unknown"}
                    continue
                route_index = struct.unpack_from("<i", route_buf.raw, 8)[0]
                source = _sockaddr_struct_to_ip(best_source)
                if route_index <= 0 or source is None:
                    out[name] = {"status": "invalid"}
                    continue
                adapter = by_index.get(route_index)
                if adapter is None and version == 6:
                    adapter = next(
                        (entry for entry in by_index.values() if entry.get("ipv6_ifindex") == route_index),
                        None,
                    )
                if adapter is None or not adapter.get("up"):
                    out[name] = {"status": "invalid"}
                    continue
                try:
                    source_ip = ipaddress.ip_address(source)
                except ValueError:
                    out[name] = {"status": "invalid"}
                    continue
                if source_ip.is_unspecified or source_ip.is_loopback or source not in adapter.get("unicast", set()):
                    out[name] = {"status": "invalid"}
                    continue
                out[name] = {
                    "status": "valid",
                    "if_index": route_index,
                    "source": source,
                    "vpn": bool(adapter.get("vpn")),
                    "wlan": bool(adapter.get("wlan")),
                }
            return out
        except Exception:
            return None

    def _read_tcp(self) -> dict[str, Any]:
        if os.name != "nt":
            return {"status": "unknown", "reason": "unsupported_platform", "value": []}
        try:
            iphlpapi = ctypes.WinDLL("iphlpapi")
            iphlpapi.GetExtendedTcpTable.argtypes = [
                ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint), ctypes.c_int,
                ctypes.c_uint, ctypes.c_int, ctypes.c_uint,
            ]
            iphlpapi.GetExtendedTcpTable.restype = ctypes.c_uint
            items: list[dict[str, Any]] = []
            for family, row_size, v6 in ((2, 24, False), (23, 56, True)):
                size = ctypes.c_uint(0)
                rc = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family, 4, 0)
                if rc == 0 and size.value == 0:
                    continue
                if rc not in (0, 122) or size.value == 0 or size.value > 64 * 1024 * 1024:
                    return {"status": "unknown", "reason": "tcp_query_failed", "value": []}
                table = None
                for _ in range(3):
                    table = ctypes.create_string_buffer(size.value)
                    actual = ctypes.c_uint(size.value)
                    rc = iphlpapi.GetExtendedTcpTable(table, ctypes.byref(actual), False, family, 4, 0)
                    if rc == 122:
                        size = actual
                        continue
                    if rc != 0:
                        return {"status": "unknown", "reason": "tcp_query_failed", "value": []}
                    raw = table.raw[: actual.value]
                    if len(raw) < 4:
                        return {"status": "unknown", "reason": "tcp_query_failed", "value": []}
                    count = struct.unpack_from("<I", raw, 0)[0]
                    if count > 4096 or 4 + count * row_size > len(raw):
                        return {"status": "unknown", "reason": "tcp_query_failed", "value": []}
                    for index in range(count):
                        offset = 4 + index * row_size
                        if not v6:
                            state = struct.unpack_from("<I", raw, offset)[0]
                            if state != 5:
                                continue
                            local_addr = struct.unpack_from("<I", raw, offset + 4)[0]
                            local_port = struct.unpack_from("<I", raw, offset + 8)[0]
                            remote_addr = struct.unpack_from("<I", raw, offset + 12)[0]
                            remote_port = struct.unpack_from("<I", raw, offset + 16)[0]
                            remote_ip = socket.inet_ntoa(struct.pack("<I", remote_addr))
                            if remote_ip.startswith("127."):
                                continue
                            items.append({
                                "LocalAddress": socket.inet_ntoa(struct.pack("<I", local_addr)),
                                "LocalPort": socket.ntohs(local_port & 0xFFFF),
                                "RemoteAddress": remote_ip,
                                "RemotePort": socket.ntohs(remote_port & 0xFFFF),
                                "State": "Established",
                            })
                        else:
                            state = struct.unpack_from("<I", raw, offset + 48)[0]
                            if state != 5:
                                continue
                            local_raw = raw[offset:offset + 16]
                            remote_raw = raw[offset + 24:offset + 40]
                            if remote_raw == bytes(15) + b"\x01":
                                continue
                            local_port = struct.unpack_from("<I", raw, offset + 20)[0]
                            remote_port = struct.unpack_from("<I", raw, offset + 44)[0]
                            items.append({
                                "LocalAddress": socket.inet_ntop(socket.AF_INET6, local_raw),
                                "LocalPort": socket.ntohs(local_port & 0xFFFF),
                                "RemoteAddress": socket.inet_ntop(socket.AF_INET6, remote_raw),
                                "RemotePort": socket.ntohs(remote_port & 0xFFFF),
                                "State": "Established",
                            })
                    break
            return {"status": "ok", "reason": None, "value": items}
        except Exception:
            return {"status": "unknown", "reason": "tcp_query_failed", "value": []}

    def _read_activity(self) -> dict[str, Any]:
        """Verify the supervised Windows worker live; never use UI visibility."""
        if self._foreground_pid is None:
            return {"status": "unknown", "reason": "worker_unknown", "state": "unknown"}
        try:
            from direct_lab_focus import WindowsWorkerTracker, windows_worker_active
        except Exception:
            return {"status": "unknown", "reason": "worker_unknown", "state": "unknown"}
        try:
            if self._worker_tracker is None:
                self._worker_tracker = WindowsWorkerTracker()
            active = windows_worker_active(
                self._foreground_pid, tracker=self._worker_tracker
            )
        except Exception:
            return {"status": "unknown", "reason": "worker_unknown", "state": "unknown"}
        if active is True:
            return {"status": "ok", "state": "active"}
        if active is False:
            return {"status": "ok", "reason": "worker_inactive", "state": "inactive"}
        return {"status": "unknown", "reason": "worker_unknown", "state": "unknown"}

    def _read_foreground(self) -> dict[str, Any]:
        """Optional UI visibility diagnostic; never used as activity proof."""
        if self._foreground_pid is None and self._foreground_path is None:
            return {"status": "unknown", "reason": "foreground_selection_missing", "state": "unknown"}
        if os.name != "nt":
            return {"status": "unknown", "reason": "unsupported_platform", "state": "unknown"}
        try:
            from ctypes import wintypes
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            user32.GetForegroundWindow.restype = wintypes.HWND
            user32.GetForegroundWindow.argtypes = []
            user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            user32.GetWindowThreadProcessId.restype = wintypes.DWORD
            user32.IsWindowVisible.argtypes = [wintypes.HWND]
            user32.IsWindowVisible.restype = wintypes.BOOL
            user32.IsIconic.argtypes = [wintypes.HWND]
            user32.IsIconic.restype = wintypes.BOOL
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.QueryFullProcessImageNameW.argtypes = [
                wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
            ]
            kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            hwnd = user32.GetForegroundWindow()
            if not hwnd:
                return {"status": "ok", "state": "background"}
            if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
                return {"status": "ok", "state": "background"}
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if self._foreground_pid is not None and int(pid.value) != self._foreground_pid:
                return {"status": "ok", "state": "background"}
            if self._foreground_path is not None:
                handle = kernel32.OpenProcess(0x1000, False, int(pid.value))
                if not handle:
                    return {"status": "unknown", "reason": "foreground_process_unknown", "state": "unknown"}
                try:
                    buffer = ctypes.create_unicode_buffer(1024)
                    length = wintypes.DWORD(1024)
                    if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(length)):
                        return {"status": "unknown", "reason": "foreground_process_unknown", "state": "unknown"}
                    actual = os.path.normcase(os.path.normpath(buffer.value))
                finally:
                    kernel32.CloseHandle(handle)
                if actual != self._foreground_path:
                    return {"status": "ok", "state": "background"}
            return {"status": "ok", "state": "foreground"}
        except Exception:
            return {"status": "unknown", "reason": "foreground_probe_failed", "state": "unknown"}

    def read(self) -> dict[str, Any]:
        with self._lock:
            location = lc._windows_location_probe()
            wlan = self._read_wlan()
            adapters_result = self._read_adapters()
            if adapters_result is None:
                adapters: Any = {"status": "unknown", "reason": "adapters_query_failed"}
                route_probes = None
            else:
                adapters, by_index = adapters_result
                route_probes = self._read_route_probes(by_index)
            return {
                "adapters": adapters,
                "route_probes": route_probes,
                "tcp": self._read_tcp(),
                "activity": self._read_activity(),
                "foreground": self._read_foreground(),
                "location": location,
                "wlan": wlan,
            }

    def close(self) -> None:
        with self._lock:
            backend = self._wlan
            self._wlan = None
        if backend is not None:
            try:
                backend.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------


def _unknown_android_state(reason: str) -> dict[str, Any]:
    return {
        "status": "unknown",
        "reason": reason,
        "sources": {},
        "connectivity_ok": False,
        "default_transports": None,
        "wifi_validated": None,
        "wifi": {"status": "unknown", "connected": None, "band": None},
        "permissions": {"status": "unknown", "reason": reason, "installed": None,
                        "local_network": "unknown", "nearby_wifi_devices": "unknown"},
        "foreground": lc._unknown_entry(reason) | {"state": "unknown"},
        "activity": None,
        "location": lc._unknown_entry(reason) | {"mode": None, "label": None},
        "routes_status": "unknown",
        "routes_reason": reason,
        "routes_entry": {"internet_default_route_present": None, "default_route_id": None, "gateway_id": None},
        "vpn_state": None,
        "tcp": {"status": "unknown", "reason": reason, "sessions": []},
        "thermal": lc._unknown_entry(reason) | {"level": None},
        "mobile": lc._unknown_entry(reason) | {"samples": 0, "counter_bytes": None},
        "ap_candidate": {"status": "unknown", "reason": reason},
    }


def _android_app_vpn_route_candidate(
    detail: Mapping[str, Any],
    uid_routes_text: Any,
    refs: OpaqueRefs,
    expected_uid: int | str | None = None,
) -> dict[str, Any]:
    """Reconcile passive lab-UID routes with a single validated app VPN agent.

    Only applicable when Android's system default is the validated Wi-Fi agent.
    The two synchronized per-UID lookups must both resolve through the single
    validated VPN agent's tunnel interface, and that agent must declare exactly
    the validated system-default Wi-Fi network as its underlay.  This proves
    only the route shape; establishing via VPN still requires a fresh
    LabVpnPolicy proof for the same UID in the provider cycle.
    """
    result: dict[str, Any] = {
        "applicable": False, "status": "unknown", "reason": None,
        "uid": None, "vpn_route_id": None,
    }
    if detail.get("status") != "ok":
        return result
    agents = detail.get("agents") or []
    default_agent = detail.get("default_agent")
    if not isinstance(default_agent, Mapping):
        return result
    if default_agent.get("transports") != ["WIFI"]:
        return result
    vpn_agents = [a for a in agents if isinstance(a, Mapping) and "VPN" in (a.get("transports") or [])]
    if not vpn_agents:
        # No app VPN agent to reconcile; keep the ordinary no-VPN derivation.
        return result
    result["applicable"] = True
    default_id = default_agent.get("network_id")
    if default_agent.get("validated") is not True or not _is_int(default_id):
        result["reason"] = "android_vpn_default_wifi_unvalidated"
        return result
    validated_wifi_ids = {
        a.get("network_id") for a in agents
        if isinstance(a, Mapping) and a.get("transports") == ["WIFI"] and a.get("validated") is True
    }
    if default_id not in validated_wifi_ids:
        result["reason"] = "android_vpn_default_wifi_unvalidated"
        return result
    if len(vpn_agents) != 1:
        result["reason"] = "android_vpn_agent_ambiguous"
        return result
    vpn_agent = vpn_agents[0]
    if (vpn_agent.get("transports") not in (["VPN"], ["VPN", "WIFI"])
            or vpn_agent.get("validated") is not True):
        result["reason"] = "android_vpn_agent_unvalidated"
        return result
    if (vpn_agent.get("underlying_kind") != "declared"
            or vpn_agent.get("underlying_ids") != [default_id]):
        result["reason"] = "android_vpn_underlay_mismatch"
        return result
    vpn_if_ref = vpn_agent.get("interface_ref")
    if not _nonempty_str(vpn_if_ref):
        result["reason"] = "android_vpn_interface_unknown"
        return result
    expected = None
    if expected_uid is not None:
        try:
            expected = validate_lab_uid(expected_uid)
        except ValueError:
            result["reason"] = "android_vpn_uid_invalid"
            return result
    try:
        parsed = parse_uid_routes(uid_routes_text, expected)
    except ValueError as exc:
        result["reason"] = "android_vpn_routes_" + str(exc)
        return result
    if refs.ref("if", "android:" + parsed["interface"]) != vpn_if_ref:
        result["reason"] = "android_vpn_interface_mismatch"
        return result
    canonical = refs.ref(
        "vrt",
        "android|" + str(vpn_agent.get("network_id")) + "|" + str(default_id) + "|"
        + str(vpn_if_ref) + "|" + parsed["table"] + "|" + parsed["source"] + "|" + parsed["uid"],
    )
    result.update({
        "status": "observed", "reason": None, "uid": parsed["uid"], "vpn_route_id": canonical,
    })
    return result


_APP_PLATFORM_KEYS = frozenset({
    "version", "uid", "seq", "start_ms", "end_ms", "nearby", "local_network",
    "precise", "location", "location_mode", "foreground", "active", "thermal",
    "start_host",
})
_APP_PLATFORM_RAW_KEYS = frozenset({
    "connectivity", "wifi_status", "routes", "uid_routes", "tcp_ss", "tcp4", "tcp6",
    "net_dev_1", "net_dev_2", "_platform",
})
APP_PLATFORM_MAX_AGE_S = 0.25


def _android_platform_raw_reason(raw: Mapping[str, Any]) -> str | None:
    """Reject mixed/ambiguous AppStreams raw sources before any parsing."""
    keys = set(raw)
    if any(k in keys for k in ("package", "window", "thermal", "location")):
        return "android_platform_mixed_sources"
    if keys - _APP_PLATFORM_RAW_KEYS:
        return "android_platform_mixed_sources"
    return None


def _parse_android_platform(
    value: Any,
    expected_uid: int | str | None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Validate the exact AppStreams _platform evidence dictionary."""
    if type(value) is not dict or set(value) != _APP_PLATFORM_KEYS:
        return None, "android_platform_invalid"
    if type(value["version"]) is not int or value["version"] != 1:
        return None, "android_platform_invalid"
    if expected_uid is None:
        return None, "android_platform_uid_unbound"
    try:
        bound_uid = validate_lab_uid(expected_uid)
    except ValueError:
        return None, "android_platform_uid_unbound"
    raw_uid = value["uid"]
    if type(raw_uid) is not int:
        return None, "android_platform_invalid"
    try:
        platform_uid = validate_lab_uid(raw_uid)
    except ValueError:
        return None, "android_platform_invalid"
    if platform_uid != bound_uid:
        return None, "android_platform_uid_mismatch"
    seq = value["seq"]
    if type(seq) is not int or seq <= 0:
        return None, "android_platform_invalid"
    start_ms, end_ms = value["start_ms"], value["end_ms"]
    if type(start_ms) is not int or type(end_ms) is not int or start_ms < 0 or end_ms < start_ms:
        return None, "android_platform_invalid"
    if end_ms - start_ms > MAX_COLLECTION_MS:
        return None, "android_platform_duration_invalid"
    for key in ("nearby", "local_network", "precise", "location", "foreground", "active"):
        if type(value[key]) is not bool:
            return None, "android_platform_invalid"
    if not (value["local_network"] and value["nearby"]):
        return None, "android_platform_permission_not_granted"
    if not (value["location"] and value["precise"]):
        return None, "android_platform_location_unverified"
    location_mode, thermal = value["location_mode"], value["thermal"]
    if type(location_mode) is not int or not (1 <= location_mode <= 3):
        return None, "android_platform_invalid"
    if type(thermal) is not int or not (0 <= thermal <= 6):
        return None, "android_platform_invalid"
    start_host = value["start_host"]
    if (type(start_host) not in (int, float)
            or not math.isfinite(float(start_host)) or float(start_host) < 0):
        return None, "android_platform_invalid"
    return {
        "version": 1,
        "uid": platform_uid,
        "seq": seq,
        "start_ms": start_ms,
        "end_ms": end_ms,
        "nearby": value["nearby"],
        "local_network": value["local_network"],
        "precise": value["precise"],
        "location": value["location"],
        "location_mode": location_mode,
        "foreground": value["foreground"],
        "active": value["active"],
        "thermal": thermal,
        "start_host": float(start_host),
    }, None


def _normalize_android_raw(
    raw: Any,
    refs: OpaqueRefs,
    *,
    wifi_key: bytes,
    expected_android_location: str,
    android_uid: int | str | None = None,
) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        return _unknown_android_state("android_source_unavailable")
    sections = {key: raw.get(key) for key in ANDROID_SCRIPT_SECTIONS}
    platform_mode = "_platform" in raw
    platform: dict[str, Any] | None = None
    if platform_mode:
        mixed = _android_platform_raw_reason(raw)
        if mixed is not None:
            return _unknown_android_state(mixed)
        platform, platform_reason = _parse_android_platform(raw.get("_platform"), android_uid)
        if platform is None:
            return _unknown_android_state(platform_reason or "android_platform_invalid")
        missing = [key for key in ("connectivity", "wifi_status", "routes", "net_dev_1", "net_dev_2")
                   if not isinstance(raw.get(key), str)]
        invalid = [key for key in ("uid_routes", "tcp_ss", "tcp4", "tcp6")
                   if key in raw and not isinstance(raw.get(key), str)]
        if missing:
            state = _unknown_android_state("android_sample_incomplete")
            state["missing_sections"] = missing
            return state
        if invalid:
            return _unknown_android_state("android_platform_invalid")
    else:
        missing = [key for key in ("connectivity", "wifi_status", "package", "window", "location",
                                   "routes", "thermal", "net_dev_1", "net_dev_2") if not isinstance(sections.get(key), str)]
        if missing:
            state = _unknown_android_state("android_sample_incomplete")
            state["missing_sections"] = missing
            return state
    sources: dict[str, dict[str, Any]] = {}
    # Connectivity / validation / default transports.
    detail = lc.parse_connectivity_detail(sections["connectivity"], refs)
    state: dict[str, Any] = {
        "status": "unknown",
        "reason": None,
        "sources": sources,
        "connectivity_ok": detail.get("status") == "ok",
        "default_transports": None,
        "wifi_validated": None,
        "wifi": {"status": "unknown", "connected": None, "band": None},
        "permissions": {"status": "unknown", "reason": "unavailable", "installed": None,
                        "local_network": "unknown", "nearby_wifi_devices": "unknown"},
        "foreground": lc._unknown_entry("unavailable") | {"state": "unknown"},
        "activity": None,
        "location": lc._unknown_entry("unavailable") | {"mode": None, "label": None},
        "routes_status": "unknown",
        "routes_reason": "unavailable",
        "routes_entry": {"internet_default_route_present": None, "default_route_id": None, "gateway_id": None},
        "vpn_state": None,
        "tcp": {"status": "unknown", "reason": "unavailable", "sessions": []},
        "thermal": lc._unknown_entry("unavailable") | {"level": None},
        "mobile": lc._unknown_entry("unavailable") | {"samples": 0, "counter_bytes": None},
        "ap_candidate": {"status": "unknown", "reason": "unavailable"},
    }
    if detail.get("status") == "ok":
        sources["connectivity"] = lc._status_entry("ok")
        base = detail.get("base") or {}
        default_agent = detail.get("default_agent")
        if isinstance(default_agent, Mapping):
            allowed = {"WIFI": "wifi", "VPN": "vpn", "CELLULAR": "cellular", "ETHERNET": "ethernet", "BLUETOOTH": "bluetooth"}
            state["default_transports"] = sorted({allowed[t] for t in default_agent.get("transports", []) if t in allowed}) or ["other"]
        elif base.get("default_network_present") is False:
            state["default_transports"] = []
    else:
        sources["connectivity"] = lc._unknown_entry(detail.get("reason") or "source_unknown")

    # Wi-Fi status and built-in AP candidate.
    wifi_parsed = ac.parse_wifi_status(sections["wifi_status"], bssid_key=wifi_key) if ac is not None else {"status": "unavailable"}
    if wifi_parsed.get("status") == "ok":
        sources["wifi"] = lc._status_entry("ok")
        state["wifi"] = {
            "status": "ok",
            "connected": wifi_parsed.get("connected"),
            "band": _normalize_band(wifi_parsed.get("band")),
            "enabled": wifi_parsed.get("enabled"),
        }
    else:
        sources["wifi"] = lc._unknown_entry(lc._safe_reason(wifi_parsed.get("status"), "parse_error"))
        state["wifi"]["status"] = "unknown"

    # Wi-Fi validated: real connectivity agent WIFI + VALIDATED and connected.
    if detail.get("status") == "ok":
        agents = detail.get("agents") or []
        wifi_agents = [a for a in agents if a.get("transports") == ["WIFI"]]
        validated_ids = {a.get("network_id") for a in wifi_agents if a.get("validated") is True}
        connected = (state["wifi"] or {}).get("connected")
        if connected is True:
            if validated_ids:
                state["wifi_validated"] = True
            elif any(a.get("validated") is None for a in wifi_agents):
                state["wifi_validated"] = None
            elif wifi_agents:
                state["wifi_validated"] = False
            else:
                state["wifi_validated"] = False
        elif connected is False:
            state["wifi_validated"] = False
        else:
            state["wifi_validated"] = None

    # Permissions / foreground / location: direct AppStreams values when the
    # validated _platform UID matches the bound lab policy UID; otherwise the
    # legacy shell-dump parsers are used.  No fallback between the two paths.
    if platform_mode and platform is not None:
        state["permissions"] = {
            "status": "ok", "reason": None, "installed": True,
            "local_network": "granted" if platform["local_network"] else "not_granted",
            "nearby_wifi_devices": "granted" if platform["nearby"] else "not_granted",
        }
        sources["permissions"] = lc._status_entry("ok")
    else:
        perms = lc.parse_android_package_dump(sections["package"], ANDROID_PACKAGE)
        state["permissions"] = {
            "status": perms["status"], "reason": perms["reason"], "installed": perms["installed"],
            "local_network": perms["local_network"], "nearby_wifi_devices": perms["nearby_wifi_devices"],
        }
        sources["permissions"] = lc._status_entry("ok") if perms["status"] == "ok" else lc._unknown_entry(perms.get("reason") or "source_unknown")

    # Optional UI visibility diagnostic; never used as activity proof.
    if platform_mode and platform is not None:
        fg = {"status": "ok", "reason": None,
              "state": "foreground" if platform["foreground"] else "background"}
    else:
        fg = lc.parse_android_foreground(sections["window"])
    state["foreground"] = fg
    sources["foreground"] = lc._status_entry(fg["status"], fg.get("reason"))

    # Explicit app service activity evidence. False activity keeps the known
    # "inactive" state for the watchdog worker_inactive fault, while the
    # Android source itself fails closed instead of looking ready.
    if platform_mode and platform is not None:
        state["activity"] = {
            "status": "ok", "reason": None,
            "state": "active" if platform["active"] else "inactive",
        }
        if platform["active"]:
            sources["activity"] = lc._status_entry("ok")
        else:
            sources["activity"] = lc._unknown_entry("android_platform_not_active")
            state["reason"] = "android_platform_not_active"

    # Location.
    if platform_mode and platform is not None:
        mode = platform["location_mode"]
        loc = {"status": "ok", "reason": None, "mode": mode,
               "label": lc._ANDROID_LOCATION_LABELS.get(mode, "unknown")}
    else:
        loc = lc.parse_android_location_mode(sections["location"])
    state["location"] = loc
    sources["location"] = lc._status_entry(loc["status"], loc.get("reason"))

    # Routes, plus passive per-UID app VPN route reconciliation when the
    # Android system default is the validated Wi-Fi agent.  Routes alone never
    # establish the VPN state; the provider requires a matching fresh proof.
    route_parse = lc.parse_android_routes(sections["routes"], refs)
    candidate = _android_app_vpn_route_candidate(
        detail, sections.get("uid_routes"), refs, android_uid,
    )
    state["vpn_route_candidate"] = candidate
    if detail.get("status") == "ok":
        r_status, r_reason, entry, vpn_state, _split = lc._derive_android_route_state(detail, route_parse, refs)
        state["routes_status"] = r_status
        state["routes_reason"] = r_reason
        state["routes_entry"] = entry
        state["vpn_state"] = None if candidate.get("applicable") else vpn_state
        sources["routes"] = lc._status_entry("ok") if r_status == "ok" else lc._unknown_entry(r_reason or "source_unknown")
    else:
        state["routes_reason"] = detail.get("reason") or "source_unknown"
        sources["routes"] = lc._unknown_entry(state["routes_reason"])

    # Thermal.
    if platform_mode and platform is not None:
        state["thermal"] = lc._status_entry("observed") | {"level": int(platform["thermal"])}
        sources["thermal"] = lc._status_entry("ok")
    elif ac is not None:
        thermal = ac.parse_thermalservice(sections["thermal"])
        level = thermal.get("thermal_status")
        if thermal.get("status") == "ok" and _is_int(level):
            state["thermal"] = lc._status_entry("observed") | {"level": int(level)}
            sources["thermal"] = lc._status_entry("ok")
        else:
            why = lc._safe_reason(thermal.get("status"), "parse_error")
            state["thermal"] = lc._unknown_entry(why) | {"level": None}
            sources["thermal"] = lc._unknown_entry(why)
    else:
        sources["thermal"] = lc._unknown_entry("unavailable")

    # TCP sessions: ss first, then /proc/net/tcp{,6}.
    tcp: dict[str, Any] | None = None
    tcp_ss_text = sections.get("tcp_ss")
    if isinstance(tcp_ss_text, str) and tcp_ss_text.strip():
        parsed = lc.parse_android_tcp_ss(tcp_ss_text, refs)
        if parsed["status"] == "ok":
            tcp = parsed
    if tcp is None:
        t4, t6 = sections.get("tcp4"), sections.get("tcp6")
        if isinstance(t4, str) and isinstance(t6, str):
            p4 = lc.parse_proc_net_tcp(t4, refs)
            p6 = lc.parse_proc_net_tcp(t6, refs)
            if p4["status"] == "ok" and p6["status"] == "ok":
                tcp = {"status": "ok", "reason": None,
                       "sessions": sorted(set(p4["sessions"]) | set(p6["sessions"]))}
    if tcp is None:
        tcp = {"status": "unknown", "reason": "tcp_unavailable", "sessions": []}
    state["tcp"] = tcp
    sources["tcp"] = lc._status_entry("ok") if tcp["status"] == "ok" else lc._unknown_entry(tcp.get("reason") or "source_unknown")

    # Mobile counters: strictly two reads inside every sample.
    m1_status, m1_reason, m1 = lc._mobile_from_proc(sections["net_dev_1"])
    m2_status, m2_reason, m2 = lc._mobile_from_proc(sections["net_dev_2"])
    if m1_status == "ok" and m2_status == "ok" and m1 is not None and m2 is not None:
        if m1[0] != m2[0]:
            state["mobile"] = {"status": "unknown", "reason": "cellular_interfaces_changed", "samples": 2, "counter_bytes": sum(m2[1])}
            sources["mobile"] = lc._unknown_entry("cellular_interfaces_changed")
        elif m1[1] != m2[1]:
            state["mobile"] = {"status": "unknown", "reason": "cellular_counter_changed", "samples": 2, "counter_bytes": sum(m2[1])}
            sources["mobile"] = lc._unknown_entry("cellular_counter_changed")
        else:
            state["mobile"] = {
                "status": "observed", "reason": None, "samples": 2,
                "counter_bytes": sum(m2[1]), "fingerprint": tuple(m2[0]),
            }
            sources["mobile"] = lc._status_entry("ok")
    else:
        why = lc._safe_reason(m2_reason or m1_reason, "unavailable")
        state["mobile"] = {"status": "unknown", "reason": why, "samples": 0, "counter_bytes": None}
        sources["mobile"] = lc._unknown_entry(why)

    # Built-in AP candidate from cmd wifi status (only with location on).
    if expected_android_location == "on":
        if loc.get("status") != "ok" or not _is_int(loc.get("mode")) or loc["mode"] == 0:
            state["ap_candidate"] = {"status": "unknown", "reason": "location_off_or_unknown"}
        else:
            state["ap_candidate"] = _android_ap_from_wifi_text(sections["wifi_status"], wifi_parsed, refs)
    else:
        state["ap_candidate"] = {"status": "unknown", "reason": "location_sensitive_ap_disabled"}

    state["sources"] = sources
    state["status"] = "ok" if all(entry.get("status") == "ok" for entry in sources.values()) else "unknown"
    return state


def _android_ap_from_wifi_text(text: str, wifi_parsed: Mapping[str, Any], refs: OpaqueRefs) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        return {"status": "unknown", "reason": "sta_unknown"}
    bssids = {m.group(1).lower() for m in _BSSID_RE.finditer(text)}
    freqs = {int(m.group(1)) for m in _FREQ_RE.finditer(text)}
    if len(bssids) != 1 or len(freqs) != 1:
        return {"status": "unknown", "reason": "sta_ambiguous"}
    if wifi_parsed.get("status") != "ok" or wifi_parsed.get("connected") is not True:
        return {"status": "unknown", "reason": "sta_contradiction"}
    bssid = next(iter(bssids))
    if not _MAC_RE.fullmatch(bssid):
        return {"status": "unknown", "reason": "sta_invalid"}
    raw = bytes.fromhex(bssid.replace(":", ""))
    if raw[0] & 1 or raw in (bytes(6), bytes.fromhex("020000000000")):
        return {"status": "unknown", "reason": "sta_invalid"}
    freq = next(iter(freqs))
    channel = None
    band = None
    if 2400 <= freq <= 2500 and (freq - 2407) % 5 == 0:
        channel = (freq - 2407) // 5
        band = "2.4ghz"
    elif 4900 <= freq <= 5895 and freq % 5 == 0:
        channel = (freq - 5000) // 5
        band = "5ghz"
    elif 5925 <= freq <= 7125 and (freq - 5950) % 5 == 0:
        channel = (freq - 5950) // 5
        band = "6ghz"
    if channel is None or band is None or channel <= 0:
        return {"status": "unknown", "reason": "sta_invalid_frequency"}
    if wifi_parsed.get("band") is not None and _normalize_band(wifi_parsed.get("band")) != band:
        return {"status": "unknown", "reason": "sta_contradiction"}
    return {
        "status": "observed",
        "ap_id": refs.ref("ap", "android|" + bssid),
        "channel": int(channel),
        "band": band,
        "association_age_s": None,
    }


def _derive_windows_route_probes(
    probes: Any, adapters: Mapping[str, Any], refs: OpaqueRefs
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "routes_status": "unknown",
        "routes_reason": "route_probe_unknown",
        "routes_entry": {"internet_default_route_present": None, "default_route_id": None, "gateway_id": None},
        "vpn_state": None,
        "split_one_routes_used": False,
    }
    if not isinstance(probes, Mapping):
        return result
    def parse_probe(name: str) -> tuple[str, dict[str, Any] | None]:
        item = probes.get(name)
        if not isinstance(item, Mapping):
            return "unknown", None
        status = item.get("status")
        if status == "absent":
            return "absent", None
        if status != "valid":
            return "unknown" if status == "unknown" else "invalid", None
        if_index = item.get("if_index")
        source = item.get("source")
        vpn = item.get("vpn")
        if not _is_int(if_index) or if_index <= 0 or not _nonempty_str(source) or type(vpn) is not bool:
            return "invalid", None
        try:
            ip = ipaddress.ip_address(source)
        except ValueError:
            return "invalid", None
        if ip.is_unspecified or ip.is_loopback:
            return "invalid", None
        # If adapters are known, require the route interface to be a known UP adapter.
        if adapters.get("status") == "ok":
            known = adapters.get("by_index") or {}
            if if_index not in known:
                return "invalid", None
        return "valid", {"if_index": if_index, "source": source, "vpn": vpn}

    v4_low_s, v4_low = parse_probe("v4_low")
    v4_high_s, v4_high = parse_probe("v4_high")
    if v4_low_s == "unknown" or v4_high_s == "unknown" or v4_low_s == "invalid" or v4_high_s == "invalid":
        return result
    if v4_low_s == "absent" or v4_high_s == "absent":
        result["routes_status"] = "ok"
        result["routes_reason"] = None
        result["routes_entry"] = {"internet_default_route_present": False, "default_route_id": None, "gateway_id": None}
        result["vpn_state"] = False
        return result
    assert v4_low is not None and v4_high is not None
    parts = [
        "v4l:%d:%s" % (v4_low["if_index"], v4_low["source"]),
        "v4u:%d:%s" % (v4_high["if_index"], v4_high["source"]),
    ]
    gw_parts = {str(v4_low["if_index"]) + "|" + str(v4_low["source"]),
                str(v4_high["if_index"]) + "|" + str(v4_high["source"])}
    v4_vpn = bool(v4_low["vpn"] and v4_high["vpn"])
    v6_low_s, v6_low = parse_probe("v6_low")
    v6_high_s, v6_high = parse_probe("v6_high")
    v6_vpn: bool | None = True
    if v6_low_s == "absent" and v6_high_s == "absent":
        v6_vpn = True
    elif v6_low_s == "valid" and v6_high_s == "valid":
        assert v6_low is not None and v6_high is not None
        parts.append("v6l:%d:%s" % (v6_low["if_index"], v6_low["source"]))
        parts.append("v6u:%d:%s" % (v6_high["if_index"], v6_high["source"]))
        gw_parts.add(str(v6_low["if_index"]) + "|" + str(v6_low["source"]))
        gw_parts.add(str(v6_high["if_index"]) + "|" + str(v6_high["source"]))
        v6_vpn = bool(v6_low["vpn"] and v6_high["vpn"])
    elif v6_low_s in ("absent", "valid") and v6_high_s in ("absent", "valid"):
        v6_vpn = False
    else:
        v6_vpn = None
    if not v4_vpn or v6_vpn is False:
        vpn_state: bool | None = False
    elif v6_vpn is None:
        vpn_state = None
    else:
        vpn_state = True
    route_id = refs.ref("rt", "windows|" + "|".join(parts))
    gateway_id = refs.ref("gws", "windows|" + "|".join(sorted(gw_parts)))
    result["routes_status"] = "ok"
    result["routes_reason"] = None
    result["routes_entry"] = {
        "internet_default_route_present": True,
        "default_route_id": route_id,
        "gateway_id": gateway_id,
    }
    result["vpn_state"] = vpn_state
    return result


def _unknown_windows_state(reason: str) -> dict[str, Any]:
    return {
        "status": "unknown",
        "reason": reason,
        "sources": {},
        "adapters": {"status": "unknown", "reason": reason, "items": []},
        "routes_status": "unknown",
        "routes_reason": reason,
        "routes_entry": {"internet_default_route_present": None, "default_route_id": None, "gateway_id": None},
        "vpn_state": None,
        "tcp": {"status": "unknown", "reason": reason, "sessions": []},
        "foreground": lc._unknown_entry(reason) | {"state": "unknown"},
        "activity": None,
        "location": lc._unknown_entry(reason) | {"mode": "unknown"},
        "wifi_validated": None,
        "wlan": {"status": "unknown", "reason": reason},
        "ap_candidate": {"status": "unknown", "reason": reason},
    }


def _normalize_windows_raw(
    raw: Any,
    refs: OpaqueRefs,
    *,
    expected_windows_location: str,
) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        return _unknown_windows_state("windows_source_unavailable")
    adapters = lc._normalize_windows_adapters(raw, refs)
    if isinstance(raw.get("route_probes"), Mapping):
        route_state = _derive_windows_route_probes(raw.get("route_probes"), adapters, refs)
    else:
        route_state = lc._derive_windows_route_state(raw, adapters, refs)
    tcp = lc._normalize_windows_tcp(raw, refs)
    foreground = lc._raw_state_section(raw, "foreground", "state", {"foreground", "background"})
    if "activity" in raw or type(raw.get("active")) is bool:
        if "activity" in raw:
            section = raw.get("activity")
            if isinstance(section, Mapping):
                raw_status = section.get("status")
                raw_state = section.get("state")
                reason = section.get("reason")
                if raw_status in ("ok", "observed") and raw_state in ("active", "inactive"):
                    if raw_state == "active" and reason in (None, "ok", ""):
                        activity = lc._status_entry("ok") | {"state": "active"}
                    else:
                        code = reason if reason in ("worker_inactive", "worker_unknown") else (
                            "worker_inactive" if raw_state == "inactive" else "worker_unknown")
                        # Preserve the observed state for diagnostics and exact
                        # watchdog reasons, but fail the activity object closed.
                        activity = lc._unknown_entry(code) | {"state": raw_state}
                else:
                    code = reason if reason in ("worker_inactive", "worker_unknown") else "worker_unknown"
                    activity = lc._unknown_entry(code) | {"state": "unknown"}
            else:
                activity = lc._unknown_entry("worker_unknown") | {"state": "unknown"}
        else:
            active_raw = raw.get("active")
            activity = (lc._status_entry("ok") | {
                "state": "active" if active_raw else "inactive"
            }) if active_raw is True else (
                lc._unknown_entry("worker_inactive") | {"state": "inactive"}
                if active_raw is False else (lc._unknown_entry("worker_unknown") | {"state": "unknown"})
            )
    else:
        activity = None
    location = lc._raw_state_section(raw, "location", "mode", {"off", "on"})

    # WLAN association (raw internal; never emitted).
    wlan_raw = raw.get("wlan")
    wlan: dict[str, Any] = {"status": "unknown", "reason": "wlan_unavailable"}
    ap_candidate: dict[str, Any] = {"status": "unknown", "reason": "sta_unknown"}
    if isinstance(wlan_raw, Mapping):
        if wlan_raw.get("status") == "ok" and wlan_raw.get("connected") is True:
            bssid = str(wlan_raw.get("bssid") or "").strip().lower()
            channel = wlan_raw.get("channel")
            band = _normalize_band(wlan_raw.get("band"))
            if (_MAC_RE.fullmatch(bssid) and _is_int(channel) and 1 <= channel <= 233 and band in ("2.4ghz", "5ghz", "6ghz")):
                raw_b = bytes.fromhex(bssid.replace(":", ""))
                if not (raw_b[0] & 1 or raw_b in (bytes(6), bytes.fromhex("020000000000"))):
                    validated_raw = wlan_raw.get("validated")
                    validated = validated_raw if type(validated_raw) is bool else None
                    validation_reason = wlan_raw.get("validation_reason")
                    if validated is None:
                        validation_reason = _safe_code(validation_reason, "wifi_validation_unavailable")
                        if validation_reason not in ("wifi_validation_unavailable", "wifi_validation_invalid"):
                            validation_reason = "wifi_validation_unavailable"
                    else:
                        validation_reason = None
                    wlan = {
                        "status": "ok", "connected": True, "channel": channel, "band": band,
                        "validated": validated, "validation_reason": validation_reason,
                    }
                    if expected_windows_location == "on":
                        if location.get("status") == "ok" and location.get("mode") == "on":
                            ap_candidate = {
                                "status": "observed",
                                "ap_id": refs.ref("ap", "windows|" + bssid),
                                "channel": int(channel),
                                "band": band,
                                "association_age_s": None,
                            }
                        else:
                            ap_candidate = {"status": "unknown", "reason": "location_off_or_unknown"}
                    else:
                        ap_candidate = {"status": "unknown", "reason": "location_sensitive_ap_disabled"}
                else:
                    wlan = {"status": "unknown", "reason": "wlan_invalid_bssid"}
            else:
                wlan = {"status": "unknown", "reason": "wlan_invalid_association"}
        elif wlan_raw.get("status") == "ok" and wlan_raw.get("connected") is False:
            wlan = {"status": "ok", "connected": False, "reason": "wlan_not_connected"}
            ap_candidate = {"status": "unknown", "reason": "sta_not_connected"}
        else:
            reason = lc._safe_reason(wlan_raw.get("reason"), "wlan_unavailable")
            wlan = {"status": "unknown", "reason": reason}
            ap_candidate = {"status": "unknown", "reason": reason}

    # Windows validated Wi-Fi requires explicit OS/app validation evidence in
    # addition to association and an UP WLAN adapter.  WLAN connected alone is
    # never treated as a healthy Internet path; absent evidence is unknown.
    wifi_validated: bool | None
    wifi_validation_reason: str | None
    if wlan.get("status") == "ok":
        wlan_adapters = [item for item in adapters.get("items", []) if item.get("kind") == "wlan"]
        wlan_up = any(item.get("status") == "up" for item in wlan_adapters)
        if wlan.get("connected") is True:
            if adapters.get("status") != "ok":
                wifi_validated, wifi_validation_reason = None, "wifi_validation_unavailable"
            elif not wlan_up:
                wifi_validated, wifi_validation_reason = False, "wlan_interface_not_up"
            elif wlan.get("validated") is True:
                wifi_validated, wifi_validation_reason = True, None
            elif wlan.get("validated") is False:
                wifi_validated, wifi_validation_reason = False, "wifi_not_validated"
            else:
                wifi_validated, wifi_validation_reason = None, (
                    wlan.get("validation_reason") or "wifi_validation_unavailable"
                )
        else:
            wifi_validated, wifi_validation_reason = False, "wlan_not_connected"
    else:
        wifi_validated = None
        wifi_validation_reason = _safe_code(wlan.get("reason"), "wifi_validation_unavailable")

    sources = {
        "adapters": lc._status_entry(adapters["status"], adapters.get("reason")),
        "routes": lc._status_entry("ok" if route_state["routes_status"] == "ok" else "unknown",
                                   None if route_state["routes_status"] == "ok" else "source_unknown"),
        "tcp": lc._status_entry(tcp["status"], tcp.get("reason")),
        "foreground": lc._status_entry(foreground["status"], foreground.get("reason")),
        "location": lc._status_entry(location["status"], location.get("reason")),
        "wlan": lc._status_entry(wlan.get("status", "unknown"), wlan.get("reason")),
        "wifi_validation": lc._status_entry(
            "ok" if isinstance(wifi_validated, bool) else "unknown",
            None if isinstance(wifi_validated, bool) else (wifi_validation_reason or "wifi_validation_unavailable"),
        ),
    }
    required_sources = ["adapters", "routes", "tcp", "location", "wlan", "wifi_validation"]
    if activity is not None:
        sources["activity"] = lc._status_entry(activity["status"], activity.get("reason"))
        required_sources.append("activity")
    status = "ok" if all(sources[name].get("status") == "ok" for name in required_sources) else "unknown"
    return {
        "status": status,
        "reason": None if status == "ok" else "source_unknown",
        "sources": sources,
        "adapters": adapters,
        "routes_status": route_state["routes_status"],
        "routes_reason": route_state.get("routes_reason"),
        "routes_entry": route_state["routes_entry"],
        "vpn_state": route_state["vpn_state"],
        "tcp": tcp,
        "foreground": foreground,
        "activity": activity,
        "location": location,
        "wifi_validated": wifi_validated,
        "wifi_validation_reason": wifi_validation_reason,
        "wlan": wlan,
        "ap_candidate": ap_candidate,
    }


# ---------------------------------------------------------------------------
# Liveness: existing verified controls or explicitly authorized bounded probe
# ---------------------------------------------------------------------------


def _run_bounded_liveness_probe(auth: LivenessAuthorization) -> tuple[dict[str, Any], float]:
    """Bounded DNS + TCP connect using the OS default route only.

    No bind, no interface selection, no VPN bypass, no payload send.  Caller
    must have verified VPN/validated-Wi-Fi preconditions before calling.
    """
    started = time.monotonic()
    deadline = started + float(auth.timeout_s)
    result = {"status": "unknown", "dns": "unknown", "external_tcp": "unknown"}
    dns_ok = True
    resolved: list[tuple[Any, ...]] = []
    for name in auth.dns_names:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            dns_ok = False
            break
        try:
            infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
            if not infos:
                dns_ok = False
            else:
                resolved.extend(infos)
        except Exception:
            dns_ok = False
    dns_state = "passed" if dns_ok else "failed"
    tcp_ok = False
    if dns_ok:
        for host, port in auth.tcp_targets:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                if _is_ip_literal(host):
                    family = socket.AF_INET6 if ":" in host else socket.AF_INET
                    infos = [(family, socket.SOCK_STREAM, 0, "", (host, port))]
                else:
                    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except Exception:
                continue
            for family, socktype, proto, _canon, sockaddr in infos:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock = None
                try:
                    sock = socket.socket(family, socktype, proto)
                    sock.settimeout(max(0.01, remaining))
                    if sock.connect_ex(sockaddr) == 0:
                        tcp_ok = True
                        break
                except Exception:
                    pass
                finally:
                    if sock is not None:
                        try:
                            sock.close()
                        except Exception:
                            pass
                if tcp_ok:
                    break
            if tcp_ok:
                break
    tcp_state = "passed" if tcp_ok else "failed"
    status = "passed" if dns_state == "passed" and tcp_state == "passed" else "failed"
    result = {"status": status, "dns": dns_state, "external_tcp": tcp_state}
    return result, started


# ---------------------------------------------------------------------------
# Provider
# ---------------------------------------------------------------------------


def _windows_monitor_selection(monitor: Any) -> tuple[int | None, str | None]:
    """Recover the explicit Windows lab PID/path from the fast-monitor argv."""
    try:
        guards = getattr(monitor, "guards", monitor)
        if not isinstance(guards, Mapping):
            return None, None
        guard = guards.get("windows")
        consumer = getattr(guard, "consumer", None)
        args = list(getattr(consumer, "args", []) or [])
    except Exception:
        return None, None
    pid = None
    path = None
    for flag in ("--foreground-pid", "--foreground-app-path"):
        try:
            index = args.index(flag)
        except (ValueError, TypeError):
            continue
        if index + 1 >= len(args):
            continue
        value = args[index + 1]
        if flag == "--foreground-pid" and isinstance(value, str) and value.isdigit():
            candidate = int(value)
            if 0 < candidate <= 0xFFFFFFFF:
                pid = candidate
        elif flag == "--foreground-app-path" and isinstance(value, str) and value.strip():
            path = value
    return pid, path


class PreservationLiveProvider:
    """Continuously updated passive provider for DirectBridgeSupervisor live_collector."""

    def __init__(
        self,
        *,
        adb_path: str = "adb",
        android_serial: str | None = None,
        android_uid: int | str | None = None,
        android_reader: Callable[[], Mapping[str, Any]] | None = None,
        windows_reader: Callable[[], Mapping[str, Any]] | None = None,
        android_interval_ms: int = DEFAULT_ANDROID_INTERVAL_MS,
        sample_interval_s: float = DEFAULT_SAMPLE_INTERVAL_S,
        max_age_ms: int = DEFAULT_MAX_AGE_MS,
        max_wait_s: float = DEFAULT_MAX_WAIT_S,
        callback_timeout_s: float = DEFAULT_CALLBACK_TIMEOUT_S,
        liveness_timeout_s: float | None = None,
        android_read_timeout_s: float = DEFAULT_ANDROID_READ_TIMEOUT_S,
        tcp_warmup_samples: int = DEFAULT_TCP_WARMUP_SAMPLES,
        tcp_warmup_s: float = MIN_WARMUP_S,
        expected_windows_location: str = "on",
        expected_android_location: str = "on",
        windows_foreground_pid: int | None = None,
        windows_foreground_app_path: str | Path | None = None,
        ap_observers: Mapping[str, Callable[[Mapping[str, Any]], Any]] | None = None,
        foreground_observers: Mapping[str, Callable[[Mapping[str, Any]], Any]] | None = None,
        activity_observers: Mapping[str, Callable[[Mapping[str, Any]], Any]] | None = None,
        android_vpn_policy_observer: Callable[[Mapping[str, Any]], Any] | None = None,
        liveness_probe: Callable[[Mapping[str, Any]], Any] | None = None,
        liveness_authorization: LivenessAuthorization | None = None,
        restoration_observer: Callable[[Mapping[str, Any]], Any] | None = None,
        authorization_id: str | None = None,
        authorization_provider: Callable[[], str] | None = None,
        fast_monitor: Any | None = None,
        require_validated_wifi: bool = True,
        clock: Callable[[], float] = time.monotonic,
        run_id: str | None = None,
        popen_factory: Callable[..., Any] | None = None,
    ) -> None:
        if not _nonempty_str(adb_path):
            raise PreservationConfigError("android_adb_path_invalid")
        if android_serial is not None:
            _validate_usb_serial(android_serial)
        if android_reader is not None and not callable(android_reader):
            raise PreservationConfigError("android_reader_invalid")
        if windows_reader is not None and not callable(windows_reader):
            raise PreservationConfigError("windows_reader_invalid")
        if not _is_int(android_interval_ms) or not (10 <= android_interval_ms <= 1000):
            raise PreservationConfigError("android_interval_invalid")
        if not _is_number(sample_interval_s) or not (0.0 <= float(sample_interval_s) <= 0.4):
            raise PreservationConfigError("sample_interval_invalid")
        if not _is_int(max_age_ms) or not (50 <= max_age_ms <= 500):
            raise PreservationConfigError("max_age_invalid")
        if not _is_number(max_wait_s) or not (0.01 <= float(max_wait_s) <= 0.5):
            raise PreservationConfigError("max_wait_invalid")
        if not _is_number(callback_timeout_s) or not (0.01 <= float(callback_timeout_s) <= 0.5):
            raise PreservationConfigError("callback_timeout_invalid")
        if liveness_timeout_s is None:
            liveness_timeout_s = callback_timeout_s
        if not _is_number(liveness_timeout_s) or not 0.01 <= liveness_timeout_s <= 0.5:
            raise PreservationConfigError("liveness_timeout_invalid")
        if not _is_number(android_read_timeout_s) or not (0.01 <= float(android_read_timeout_s) <= 0.5):
            raise PreservationConfigError("android_read_timeout_invalid")
        if not _is_int(tcp_warmup_samples) or not (2 <= tcp_warmup_samples <= 10):
            raise PreservationConfigError("tcp_warmup_invalid")
        if expected_windows_location not in ("on", "off") or expected_android_location not in ("on", "off"):
            raise PreservationConfigError("expected_location_invalid")
        for name, mapping in (
            ("ap_observers", ap_observers),
            ("foreground_observers", foreground_observers),
            ("activity_observers", activity_observers),
        ):
            if mapping is not None:
                if not isinstance(mapping, Mapping):
                    raise PreservationConfigError(name + "_invalid")
                for platform, observer in mapping.items():
                    if platform not in PLATFORMS or not callable(observer):
                        raise PreservationConfigError(name + "_invalid")
        for name, value in (
            ("android_vpn_policy_observer", android_vpn_policy_observer),
            ("liveness_probe", liveness_probe),
            ("restoration_observer", restoration_observer),
            ("authorization_provider", authorization_provider),
        ):
            if value is not None and not callable(value):
                raise PreservationConfigError(name + "_invalid")
        if authorization_id is not None and not _nonempty_str(authorization_id):
            raise PreservationConfigError("authorization_id_invalid")
        if liveness_authorization is not None and not isinstance(liveness_authorization, LivenessAuthorization):
            raise PreservationConfigError("liveness_authorization_invalid")
        if type(require_validated_wifi) is not bool:
            raise PreservationConfigError("require_validated_wifi_invalid")
        if not callable(clock):
            raise PreservationConfigError("clock_invalid")
        if fast_monitor is not None:
            guards = getattr(fast_monitor, "guards", fast_monitor)
            if not isinstance(guards, Mapping) or any(name not in guards for name in PLATFORMS):
                raise PreservationConfigError("fast_monitor_invalid")
        bound_uid = None
        if android_uid is not None:
            try:
                bound_uid = validate_lab_uid(android_uid)
            except ValueError as exc:
                raise PreservationConfigError("android_uid_invalid") from exc
        observer_uid = getattr(android_vpn_policy_observer, "uid", None)
        if observer_uid is not None:
            try:
                observer_uid = validate_lab_uid(observer_uid)
            except ValueError as exc:
                raise PreservationConfigError("android_uid_invalid") from exc
            if bound_uid is not None and observer_uid != bound_uid:
                raise PreservationConfigError("android_uid_mismatch")
            bound_uid = observer_uid

        self._adb_path = adb_path
        self._android_serial = android_serial
        self._android_uid = bound_uid
        self._android_reader = android_reader
        self._windows_reader = windows_reader
        self._android_interval_ms = android_interval_ms
        self._sample_interval_s = float(sample_interval_s)
        self._max_age_ms = int(max_age_ms)
        self._max_wait_s = float(max_wait_s)
        self._callback_timeout_s = float(callback_timeout_s)
        self._android_read_timeout_s = float(android_read_timeout_s)
        if type(tcp_warmup_s) not in (int, float) or not MIN_WARMUP_S <= tcp_warmup_s <= 30:
            raise PreservationConfigError("tcp_warmup_duration_invalid")
        self._tcp_warmup_s = float(tcp_warmup_s)
        self._tcp_warmup_samples = int(tcp_warmup_samples)
        self._expected_windows_location = expected_windows_location
        self._expected_android_location = expected_android_location
        self._windows_foreground_pid = windows_foreground_pid
        self._windows_foreground_app_path = windows_foreground_app_path
        self._liveness_authorization = liveness_authorization
        self._authorization_id = authorization_id
        self._authorization_provider = authorization_provider
        self._fast_monitor = fast_monitor
        self._require_validated_wifi = require_validated_wifi
        self._clock = clock
        self._run_id = run_id if _nonempty_str(run_id) else "prun_" + secrets.token_hex(8)
        self._popen_factory = popen_factory

        self._refs = OpaqueRefs()
        self._wifi_key = secrets.token_bytes(32)
        self._ap_observers = dict(ap_observers or {})
        self._foreground_observers = dict(foreground_observers or {})
        self._activity_observers = dict(activity_observers or {})
        self._ap_slots = {
            p: _CallbackSlot("ap_" + p, self._ap_observers.get(p), self._callback_timeout_s)
            for p in PLATFORMS
        }
        self._foreground_slots = {
            p: _CallbackSlot("fg_" + p, self._foreground_observers.get(p), self._callback_timeout_s)
            for p in PLATFORMS
        }
        self._activity_slots = {
            p: _CallbackSlot("act_" + p, self._activity_observers.get(p), self._callback_timeout_s)
            for p in PLATFORMS
        }
        self._vpn_policy_slot = _CallbackSlot("android_vpn_policy", android_vpn_policy_observer, self._callback_timeout_s)
        self._liveness_slot = _CallbackSlot("liveness", liveness_probe, float(liveness_timeout_s))
        self._restoration_observer = restoration_observer

        self._life_lock = threading.RLock()
        self._call_lock = threading.RLock()
        self._cond = threading.Condition(threading.RLock())
        self._stop_event = threading.Event()
        self._started = False
        self._closed = False
        self._sampler_thread: threading.Thread | None = None
        self._android_source: PersistentAndroidSource | None = None
        self._windows_native: WindowsNativeReader | None = None
        self._snapshot: dict[str, Any] | None = None
        self._snapshot_generation = 0
        self._last_returned_generation = 0
        self._cycle_count = 0
        self._last_cycle_error: str | None = None
        self._active_phase = "preflight"
        self._frames_consumed = 0
        self._last_android_frame_seq = 0
        self._last_android_frame_meta: dict[str, Any] | None = None
        self._android_clock_offset_s: float | None = None
        self._allowances_s = (DEFAULT_CLOCK_UNCERTAINTY_MS + DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS) / 1000.0
        self._warmup_started_at: float | None = None
        self._last_unavailable_reason: str | None = None

        # AP baseline / latch (per provider lifetime).
        self._ap_lock = threading.Lock()
        self._ap_baseline: dict[str, tuple[str, int, str, float] | None] = {p: None for p in PLATFORMS}
        self._ap_failed: dict[str, str | None] = {p: None for p in PLATFORMS}

        # Stable existing TCP controls warm-up/freeze.
        self._tcp_lock = threading.Lock()
        self._tcp_candidates: dict[str, set[str]] | None = None
        self._tcp_warmup_count = 0
        self._tcp_warmup_started_at: float | None = None
        self._tcp_frozen: dict[str, set[str]] | None = None
        self._tcp_failed: str | None = None

        # Authorized liveness probe cache (bounded by min_interval/max_age).
        self._liveness_lock = threading.Lock()
        self._liveness_cache: tuple[dict[str, Any], float] | None = None
        self._liveness_probe_failed: str | None = None
        self._reader_failures: dict[str, str | None] = {"android": None, "windows": None}

        # Strictly unchanged cellular counters/interfaces across provider lifetime.
        self._mobile_lock = threading.Lock()
        self._mobile_baseline: tuple[tuple[str, ...], int] | None = None

        # Passive app-VPN route identity latch (only when system default is Wi-Fi).
        self._android_vpn_route_id: str | None = None
        self._android_vpn_route_failed: str | None = None
        # AppStreams _platform evidence must advance every accepted cycle.
        self._android_platform_last: tuple[int, int, float] | None = None

    # -- lifecycle ---------------------------------------------------------

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def started(self) -> bool:
        with self._life_lock:
            return self._started

    @property
    def closed(self) -> bool:
        with self._life_lock:
            return self._closed

    def start(self) -> "PreservationLiveProvider":
        with self._life_lock:
            if self._closed:
                raise PreservationConfigError("provider_closed")
            if self._started:
                return self
            self._started = True
            self._stop_event.clear()
            if self._android_reader is None:
                source = PersistentAndroidSource(
                    adb_path=self._adb_path,
                    serial=self._android_serial,
                    interval_ms=self._android_interval_ms,
                    android_uid=self._android_uid,
                    clock=self._clock,
                    popen_factory=self._popen_factory,
                )
                self._android_source = source
            if self._windows_reader is None:
                worker_pid = self._windows_foreground_pid
                worker_path = self._windows_foreground_app_path
                if worker_pid is None or worker_path is None:
                    derived_pid, derived_path = _windows_monitor_selection(self._fast_monitor)
                    if worker_pid is None:
                        worker_pid = derived_pid
                    if worker_path is None:
                        worker_path = derived_path
                self._windows_native = WindowsNativeReader(
                    windows_foreground_pid=worker_pid,
                    windows_foreground_app_path=worker_path,
                    expected_windows_location=self._expected_windows_location,
                )
            thread = threading.Thread(target=self._sampler_main, name="direct-preservation-sampler", daemon=True)
            self._sampler_thread = thread
        if self._android_source is not None:
            self._android_source.start()
        thread.start()
        return self

    def __enter__(self) -> "PreservationLiveProvider":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close()
        return False

    def close(self) -> None:
        with self._life_lock:
            if self._closed:
                return
            self._closed = True
            self._stop_event.set()
            source = self._android_source
            native = self._windows_native
            thread = self._sampler_thread
        with self._cond:
            self._cond.notify_all()
        if source is not None:
            source.close()
        if native is not None:
            native.close()
        with self._cond:
            self._cond.notify_all()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1.0)

    def wait_ready(self, timeout_s: float = 1.0) -> bool:
        """Wait for frozen TCP controls and, if configured, paired native evidence."""
        self.start()
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            while True:
                if self._closed:
                    return False
                if self._last_cycle_error == "tcp_warmup_failed":
                    return False
                snap = self._snapshot
                if snap is not None and self._snapshot_fresh(snap):
                    if snap.get("tcp_failed"):
                        return False
                    if snap.get("tcp_frozen"):
                        # The TCP warmup can finish one cycle before the Windows
                        # guard. Require the same snapshot to include both feeds.
                        if self._fast_monitor is None or snap.get("monitoring_ready"):
                            return True
                        if snap.get("settled"):  # guard or reader failure
                            return False
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(timeout=min(remaining, 0.02))

    def _snapshot_fresh(self, snap: Mapping[str, Any]) -> bool:
        age_ms = int(round((float(self._clock()) - float(snap["oldest_at"])) * 1000.0))
        return 0 <= age_ms <= self._max_age_ms

    def _prior_snapshot_passive_fresh(self, snap: Mapping[str, Any] | None) -> bool:
        """Passive-only freshness of the latest completed snapshot.

        The full snapshot age (oldest_at including cached liveness observed_at)
        is unchanged and still governs qualification/watchdog. This narrower
        value is only for the live in-cycle liveness gate; it never masks stale,
        missing, stalled, faulted, TCP-lost, expired or unknown passive data.
        """
        if self._closed or self._stop_event.is_set() or self._last_cycle_error is not None:
            return False
        if not isinstance(snap, Mapping):
            return False
        passive_oldest = snap.get("passive_oldest_at")
        if not _is_number(passive_oldest) or not math.isfinite(float(passive_oldest)):
            return False
        try:
            now = float(self._clock())
        except Exception:
            return False
        if not math.isfinite(now):
            return False
        age_s = now - float(passive_oldest)
        # No future timestamp may pass via negative sub-millisecond rounding,
        # and no rounding-up tolerance is allowed at the age limit.
        if age_s < 0.0 or age_s > self._max_age_ms / 1000.0:
            return False
        if snap.get("passive_ready") is not True:
            return False
        if self._reader_failures["android"] is not None or self._reader_failures["windows"] is not None:
            return False
        if self._tcp_failed is not None or self._tcp_frozen is None:
            return False
        native = self._native_guard_status()
        if native is not None:
            for platform in PLATFORMS:
                entry = native.get(platform)
                if not isinstance(entry, Mapping):
                    return False
                if (entry.get("ready") is not True or entry.get("fresh") is not True
                        or entry.get("healthy") is not True or entry.get("failed") is not False):
                    return False
        return True

    # -- sampler -----------------------------------------------------------

    def _warm_idle_tcp(self) -> None:
        # No snapshots, approval, probes or radio activity during selection.
        # The first full collection must still verify the frozen sets.
        read = getattr(self._android_reader, "read_idle_tcp", None)
        if self._tcp_warmup_s <= MIN_WARMUP_S or not callable(read) or self._windows_native is None:
            return
        while not self._stop_event.is_set():
            started = time.perf_counter()
            android = lc.parse_android_tcp_ss(read(), self._refs)
            windows = lc._normalize_windows_tcp({"tcp": self._windows_native._read_tcp()}, self._refs)
            if (time.perf_counter() - started > .100 or android.get("status") != "ok"
                    or windows.get("status") != "ok"):
                raise RuntimeError("tcp_warmup_read_failed")
            result = self._update_tcp_controls({"tcp": android}, {"tcp": windows})
            if result.get("persistent") is True:
                return
            if result.get("reason") != "tcp_controls_warming":
                raise RuntimeError("tcp_warmup_failed")
            self._stop_event.wait(max(0, .250 - (time.perf_counter() - started)))

    def _sampler_main(self) -> None:
        try:
            self._warm_idle_tcp()
        except Exception:
            with self._cond:
                self._last_cycle_error = "tcp_warmup_failed"
                self._cond.notify_all()
            return
        while not self._stop_event.is_set():
            try:
                probe_elapsed = self._run_cycle() or 0.0
            except Exception as exc:
                probe_elapsed = 0.0
                self._last_cycle_error = "cycle_error:" + type(exc).__name__
            if self._stop_event.wait(max(0.0, self._sample_interval_s - probe_elapsed)):
                break

    def _context(self, phase: str, platform: str | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {"phase": phase, "run_id": self._run_id}
        if platform is not None:
            out["platform"] = platform
        return out

    def _call_reader(self, slot_name: str, reader: Callable[[], Any], timeout_s: float) -> tuple[str, Any]:
        done = threading.Event()
        box: dict[str, Any] = {}

        def target() -> None:
            try:
                box["value"] = reader()
            except BaseException as exc:  # noqa: BLE001
                box["error"] = type(exc).__name__
            finally:
                done.set()

        worker = threading.Thread(target=target, name="direct-preservation-reader-" + slot_name, daemon=True)
        worker.start()
        if not done.wait(timeout_s):
            return "timeout", None
        if "error" in box:
            return "error", box["error"]
        return "ok", box.get("value")

    def _read_android(self) -> tuple[Any, float | None, str | None, dict[str, Any] | None]:
        """Consume one distinct Android frame; never reuse a previous frame.

        Returns (raw, start_host_clock, reason, frame_meta).  For injected
        readers the explicit host-before-trigger time bounds collection; for
        the persistent source, frame timing comes from device /proc/uptime
        start/end markers calibrated once against the independent host clock.
        Collection duration >100 ms or missing timing is rejected fail-closed.
        """
        started = float(self._clock())
        if self._android_reader is not None:
            if self._reader_failures["android"] is not None:
                return None, None, self._reader_failures["android"], None
            real_started = time.perf_counter()
            outcome, value = self._call_reader("android", self._android_reader, self._android_read_timeout_s)
            elapsed_ms = int(math.ceil((time.perf_counter() - real_started) * 1000.0 - 1e-6))
            if outcome != "ok" or not isinstance(value, Mapping):
                reason = "android_reader_timeout" if outcome == "timeout" else "android_reader_error"
                self._reader_failures["android"] = reason
                return None, None, reason, None
            if elapsed_ms > MAX_COLLECTION_MS:
                self._reader_failures["android"] = "android_collection_too_slow"
                return None, None, "android_collection_too_slow", None
            self._last_android_frame_seq += 1
            meta = {
                "seq": self._last_android_frame_seq,
                "timing_source": "host_before_trigger",
                "collection_ms": elapsed_ms,
                "start_host": started,
            }
            return value, started, None, meta
        source = self._android_source
        if source is None:
            return None, None, "android_source_unavailable", None
        frame, reason = source.get_next(
            after_seq=self._last_android_frame_seq,
            timeout_s=self._android_read_timeout_s,
        )
        if frame is None:
            reason = reason or "android_frame_timeout"
            if reason == "sample_timeout":
                reason = "android_frame_timeout"
            return None, None, reason, None
        seq = frame.get("seq")
        if not _is_int(seq) or seq <= self._last_android_frame_seq:
            return None, None, "sample_time_inconsistent", None
        self._last_android_frame_seq = int(seq)
        elapsed = frame.get("elapsed_ms")
        if not _is_int(elapsed) or elapsed < 0:
            return None, None, "collection_timing_invalid", None
        if elapsed > MAX_COLLECTION_MS:
            return None, None, "android_collection_too_slow", None
        device_start = frame.get("device_start_s")
        device_end = frame.get("device_end_s")
        host_received = frame.get("host_received_at")
        if not all(_is_number(x) and math.isfinite(float(x)) for x in (device_start, device_end, host_received)):
            return None, None, "collection_timing_missing", None
        device_start = float(device_start)
        device_end = float(device_end)
        host_received = float(host_received)
        if device_start < 0 or device_end < device_start or host_received < 0:
            return None, None, "collection_timing_invalid", None
        now = float(self._clock())
        if self._android_clock_offset_s is None:
            # Independent calibration once from device uptime end and host
            # receipt; never re-anchored later.
            self._android_clock_offset_s = host_received - device_end
        offset = self._android_clock_offset_s
        raw_age = now - (device_end + offset)
        if raw_age < -self._allowances_s:
            return None, None, "sample_time_inconsistent", None
        start_host = device_start + offset
        if now - start_host < -self._allowances_s:
            return None, None, "sample_time_inconsistent", None
        # Conservative effective timestamp: initial collection start minus
        # clock-uncertainty and transport-lag allowances, so age can only be
        # over-estimated (never a late positive).
        effective_start = start_host - self._allowances_s
        meta = {
            "seq": int(seq),
            "timing_source": "device_uptime_calibrated",
            "collection_ms": int(elapsed),
            "device_start_s": device_start,
            "device_end_s": device_end,
            "host_received_at": host_received,
            "clock_offset_s": offset,
            "effective_start_host": effective_start,
        }
        return frame.get("raw"), effective_start, None, meta

    def _read_windows(self) -> tuple[Any, float, str | None]:
        started = float(self._clock())
        if self._windows_reader is not None:
            if self._reader_failures["windows"] is not None:
                return None, started, self._reader_failures["windows"]
            outcome, value = self._call_reader("windows", self._windows_reader, self._callback_timeout_s)
            if outcome == "ok" and isinstance(value, Mapping):
                return value, started, None
            reason = "windows_reader_timeout" if outcome == "timeout" else "windows_reader_error"
            self._reader_failures["windows"] = reason
            return None, started, reason
        reader = self._windows_native
        if reader is None:
            return None, started, "windows_source_unavailable"
        try:
            value = reader.read()
        except Exception:
            return None, started, "windows_reader_error"
        if not isinstance(value, Mapping):
            return None, started, "windows_reader_error"
        return value, started, None

    def _observe_ap(self, platform: str, candidate: Mapping[str, Any], provided_age: Any = None) -> dict[str, Any]:
        unknown = {"status": "unknown", "ap_id": None, "channel": None, "band": None, "association_age_s": None}
        if not isinstance(candidate, Mapping) or candidate.get("status") != "observed":
            reason = candidate.get("reason") if isinstance(candidate, Mapping) else "sta_unknown"
            return unknown | {"reason": lc._safe_reason(reason, "sta_unknown")}
        ap_id = candidate.get("ap_id")
        channel = candidate.get("channel")
        band = _normalize_band(candidate.get("band"))
        age = provided_age if provided_age is not None else candidate.get("association_age_s")
        if not _nonempty_str(ap_id) or not _is_int(channel) or channel <= 0 or band is None:
            return unknown | {"reason": "sta_incomplete"}
        now = float(self._clock())
        with self._ap_lock:
            if self._ap_failed[platform] is not None:
                return unknown | {"reason": self._ap_failed[platform]}
            baseline = self._ap_baseline[platform]
            if baseline is None:
                self._ap_baseline[platform] = (str(ap_id), int(channel), band, now)
                baseline = self._ap_baseline[platform]
            if (str(ap_id), int(channel), band) != baseline[:3]:
                self._ap_failed[platform] = "sta_changed"
                return unknown | {"reason": "sta_changed"}
            if age is None:
                computed_age = max(0.0, now - baseline[3])
            elif _is_number(age) and float(age) >= 0:
                computed_age = float(age)
            else:
                return unknown | {"reason": "sta_invalid_age"}
            return {
                "status": "observed",
                "ap_id": str(ap_id),
                "channel": int(channel),
                "band": band,
                "association_age_s": round(computed_age, 3),
            }

    def _ap_for_platform(
        self, platform: str, state: Mapping[str, Any], phase: str, timestamps: list[float]
    ) -> dict[str, Any]:
        slot = self._ap_slots[platform]
        if slot.configured:
            started_clock = float(self._clock())
            outcome, value, _ = slot.call(self._context(phase, platform))
            timestamps.append(started_clock)
            if outcome != "ok":
                reason = {"timeout": "timeout", "failed": value if isinstance(value, str) else "callback_error"}.get(outcome, "callback_error")
                return {"status": "unknown", "ap_id": None, "channel": None, "band": None,
                        "association_age_s": None, "reason": lc._safe_reason(reason, "callback_error")}
            if isinstance(value, Mapping) and isinstance(value.get("sta"), Mapping):
                value = value.get("sta")
            if not isinstance(value, Mapping) or value.get("status") not in ("observed", "ok"):
                reason = value.get("reason") if isinstance(value, Mapping) else "invalid_evidence"
                return {"status": "unknown", "ap_id": None, "channel": None, "band": None,
                        "association_age_s": None, "reason": lc._safe_reason(reason, "unavailable_evidence")}
            ap_raw = value.get("ap_id")
            channel = value.get("channel")
            band = _normalize_band(value.get("band"))
            age = value.get("association_age_s")
            if not _nonempty_str(ap_raw) or not _is_int(channel) or channel <= 0 or band is None or not _is_number(age) or float(age) < 0:
                return {"status": "unknown", "ap_id": None, "channel": None, "band": None,
                        "association_age_s": None, "reason": "invalid_evidence"}
            candidate = {
                "status": "observed",
                "ap_id": self._refs.ref("ap", platform + "|" + str(ap_raw).strip().casefold()),
                "channel": int(channel),
                "band": band,
                "association_age_s": round(float(age), 3),
            }
            return self._observe_ap(platform, candidate, provided_age=age)
        return self._observe_ap(platform, state.get("ap_candidate") or {"status": "unknown", "reason": "sta_unknown"})

    def _foreground_for_platform(
        self, platform: str, state: Mapping[str, Any], phase: str, timestamps: list[float]
    ) -> dict[str, Any]:
        slot = self._foreground_slots[platform]
        if slot.configured:
            started_clock = float(self._clock())
            outcome, value, _ = slot.call(self._context(phase, platform))
            timestamps.append(started_clock)
            if outcome == "ok":
                fg_state = None
                if isinstance(value, str):
                    fg_state = value
                elif isinstance(value, Mapping) and value.get("status") in ("ok", "observed"):
                    fg_state = value.get("state")
                if isinstance(fg_state, str) and fg_state.strip().lower() in ("foreground", "background"):
                    return {"status": "ok", "state": fg_state.strip().lower()}
                return {"status": "unknown", "state": "unknown", "reason": "invalid_evidence"}
            reason = {"timeout": "timeout", "failed": value if isinstance(value, str) else "callback_error"}.get(outcome, "callback_error")
            return {"status": "unknown", "state": "unknown", "reason": lc._safe_reason(reason, "callback_error")}
        fg = state.get("foreground") or {"status": "unknown", "state": "unknown"}
        return fg

    def _activity_for_platform(
        self, platform: str, state: Mapping[str, Any], phase: str, timestamps: list[float]
    ) -> dict[str, Any] | None:
        slot = self._activity_slots[platform]
        if slot.configured:
            started_clock = float(self._clock())
            outcome, value, _ = slot.call(self._context(phase, platform))
            timestamps.append(started_clock)
            if outcome == "ok":
                act_state = None
                if isinstance(value, bool):
                    act_state = "active" if value else "inactive"
                elif isinstance(value, str):
                    act_state = value
                elif isinstance(value, Mapping) and value.get("status") in ("ok", "observed"):
                    if isinstance(value.get("state"), str):
                        act_state = value.get("state")
                    elif type(value.get("active")) is bool:
                        act_state = "active" if value["active"] else "inactive"
                if (isinstance(act_state, str)
                        and act_state.strip().lower() in ("active", "inactive")):
                    return {"status": "ok", "state": act_state.strip().lower()}
                return {"status": "unknown", "reason": "invalid_evidence", "state": "unknown"}
            reason = {"timeout": "timeout", "failed": value if isinstance(value, str) else "callback_error"}.get(outcome, "callback_error")
            return {"status": "unknown", "reason": lc._safe_reason(reason, "callback_error"), "state": "unknown"}
        activity = state.get("activity")
        if isinstance(activity, Mapping):
            return activity
        if "activity" in state and activity is None:
            return None
        return None

    def _vpn_policy(self, phase: str, timestamps: list[float]) -> tuple[str, dict[str, Any]]:
        status, source, _, _ = self._vpn_policy_evidence(phase, timestamps, None)
        return status, source

    def _vpn_policy_evidence(
        self,
        phase: str,
        timestamps: list[float],
        frame_start: float | None,
    ) -> tuple[str, dict[str, Any], str | None, float | None]:
        """Validate the app-VPN proof and, when supplied, its UID/freshness.

        Legacy callbacks omitting a UID keep the pre-existing contract.  Any
        proof that binds a UID (LabVpnPolicy always does) must carry a fresh,
        clock-consistent verification time and match the bound lab UID.
        """
        started_clock = float(self._clock())
        outcome, value, _ = self._vpn_policy_slot.call(self._context(phase, "android"))
        timestamps.append(started_clock)
        if outcome != "ok":
            reason = {"not_injected": "not_injected", "timeout": "timeout", "failed": value if isinstance(value, str) else "callback_error"}.get(outcome, "callback_error")
            return "unknown", lc._unknown_entry(lc._safe_reason(reason, "unavailable_evidence")), None, None
        if not isinstance(value, Mapping):
            return "unknown", lc._unknown_entry("invalid_evidence"), None, None
        if value.get("status") not in ("observed", "ok"):
            return "unknown", lc._unknown_entry(lc._safe_reason(value.get("reason"), "unavailable_evidence")), None, None
        for flag in ("bypass", "bypassed", "assumed", "elevated", "auto_grant"):
            if value.get(flag) is True:
                return "unknown", lc._unknown_entry("invalid_evidence"), None, None
        if value.get("target_uid_verified") is not True:
            return "unknown", lc._unknown_entry("unavailable_evidence"), None, None
        for key in ("app_uid_verified", "uid_verified"):
            if key in value and value.get(key) is not True:
                return "unknown", lc._unknown_entry("unavailable_evidence"), None, None
        policy = value.get("policy", value.get("app_policy", value.get("android_app_policy")))
        if policy != "established":
            if isinstance(policy, str) and policy in ("not_established", "unavailable", "unknown"):
                return "unknown", lc._unknown_entry("unavailable_evidence"), None, None
            return "unknown", lc._unknown_entry("invalid_evidence"), None, None
        uid: str | None = None
        proof_time: float | None = None
        uid_keys = [k for k in ("uid", "target_uid", "app_uid", "lab_uid") if k in value]
        if uid_keys:
            validated: set[str] = set()
            for key in uid_keys:
                try:
                    validated.add(validate_lab_uid(value.get(key)))
                except ValueError:
                    return "unknown", lc._unknown_entry("invalid_evidence"), None, None
            if len(validated) != 1:
                return "unknown", lc._unknown_entry("invalid_evidence"), None, None
            uid = next(iter(validated))
            if self._android_uid is not None and uid != self._android_uid:
                return "unknown", lc._unknown_entry("android_vpn_uid_mismatch"), None, None
            time_keys = [k for k in ("verified_at", "proof_monotonic", "observed_at", "proof_time")
                         if k in value]
            if not time_keys:
                return "unknown", lc._unknown_entry("android_vpn_proof_unverified"), None, None
            times: set[float] = set()
            for key in time_keys:
                raw_time = value.get(key)
                if isinstance(raw_time, bool) or not isinstance(raw_time, (int, float)):
                    return "unknown", lc._unknown_entry("invalid_evidence"), None, None
                seconds = float(raw_time)
                if not math.isfinite(seconds):
                    return "unknown", lc._unknown_entry("invalid_evidence"), None, None
                times.add(seconds)
            if len(times) != 1:
                return "unknown", lc._unknown_entry("invalid_evidence"), None, None
            proof_time = next(iter(times))
            now = float(self._clock())
            age = now - proof_time
            if not (0.0 <= age <= VPN_POLICY_PROOF_MAX_AGE_S):
                return "unknown", lc._unknown_entry("android_vpn_proof_stale"), None, None
            # Use the original proof observation time, never the callback return
            # time, so observation age is conservative and cannot be re-dated.
            timestamps.append(proof_time)
        return "established", lc._status_entry("ok"), uid, proof_time

    def _passive_liveness_invocation_ok(
        self,
        passive_timestamps: tuple[float, ...],
        passive_oldest_at: float | None,
        preconditions_ok: bool,
        current_tcp_ok: bool | None,
        *,
        require_tcp: bool,
    ) -> bool:
        """Revalidate original passive timestamps at the liveness invocation."""
        if preconditions_ok is not True:
            return False
        if require_tcp and current_tcp_ok is not True:
            return False
        if not isinstance(passive_timestamps, tuple) or not passive_timestamps:
            return False
        if not _is_number(passive_oldest_at) or not math.isfinite(float(passive_oldest_at)):
            return False
        try:
            now = float(self._clock())
        except Exception:
            return False
        if not math.isfinite(now):
            return False
        values: list[float] = []
        for stamp in passive_timestamps:
            if not _is_number(stamp) or not math.isfinite(float(stamp)):
                return False
            value = float(stamp)
            age_s = now - value
            if age_s < 0.0 or age_s > self._max_age_ms / 1000.0:
                return False
            values.append(value)
        return bool(values) and float(passive_oldest_at) == min(values)

    def _evaluate_liveness(
        self,
        phase: str,
        timestamps: list[float],
        *,
        preconditions_ok: bool,
        passive_timestamps: tuple[float, ...] | None = None,
        passive_oldest_at: float | None = None,
        current_tcp_ok: bool | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        unknown = {"status": "unknown", "dns": "unknown", "external_tcp": "unknown"}
        legacy_call = passive_timestamps is None

        def current_passive_ok(*, require_tcp: bool = False) -> bool:
            if legacy_call:
                return bool(preconditions_ok)
            return self._passive_liveness_invocation_ok(
                passive_timestamps, passive_oldest_at, preconditions_ok, current_tcp_ok,
                require_tcp=require_tcp,
            )

        # No callback may initiate a network operation before route validation
        # and original-passive-timestamp revalidation.
        if not current_passive_ok():
            return unknown, lc._unknown_entry("unavailable_evidence")
        # 1) Existing verified controls / app-side liveness callback.
        slot = self._liveness_slot
        if slot.configured:
            # Lab liveness callback requires current valid/frozen TCP controls
            # as well as revalidated passive timestamps and Wi-Fi/VPN state.
            if not current_passive_ok(require_tcp=True):
                return unknown, lc._unknown_entry("unavailable_evidence")
            started_clock = float(self._clock())
            outcome, value, _ = slot.call(self._context(phase))
            timestamps.append(started_clock)
            if outcome == "ok":
                if isinstance(value, Mapping) and "observed_at" in value:
                    observed_at = value["observed_at"]
                    if (type(observed_at) not in (int, float)
                            or not 0 <= self._clock() - observed_at < self._max_age_ms / 1000):
                        return unknown, lc._unknown_entry("invalid_evidence")
                    timestamps.append(observed_at)
                parsed = self._parse_liveness_value(value)
                if parsed is not None:
                    if parsed["status"] == "passed":
                        return parsed, lc._status_entry("ok")
                    if parsed["status"] == "failed":
                        return parsed, lc._unknown_entry("unavailable_evidence")
                    if self._liveness_authorization is None and isinstance(value, Mapping):
                        reason = value.get("reason")
                        if type(reason) is str and reason in lc.PROBE_FAILURES:
                            return unknown, lc._status_entry("unknown", reason)
                    # unknown -> may fall through to authorized bounded probe
                else:
                    return unknown, lc._unknown_entry("invalid_evidence")
            elif outcome in ("timeout", "failed"):
                return unknown, lc._status_entry("unknown", "callback_timeout" if outcome == "timeout" else "unavailable_evidence")
        # 2) Explicitly authorized bounded DNS/TCP over current VPN only.
        auth = self._liveness_authorization
        if auth is None:
            return unknown, lc._unknown_entry("unavailable_evidence")
        if not current_passive_ok():
            return unknown, lc._unknown_entry("unavailable_evidence")
        now = time.monotonic()
        max_age_s = self._max_age_ms / 1000.0
        with self._liveness_lock:
            if self._liveness_probe_failed is not None:
                return unknown, lc._unknown_entry("unavailable_evidence")
            cached = self._liveness_cache
            if cached is not None:
                value, started_at = cached
                age_s = now - started_at
                if 0.0 <= age_s < float(auth.min_interval_s):
                    if age_s > max_age_s:
                        # Too old to be fresh but too soon for another probe.
                        return unknown, lc._unknown_entry("unavailable_evidence")
                    timestamps.append(float(self._clock()) - age_s)
                    return dict(value), lc._status_entry("ok")
        if not current_passive_ok():
            return unknown, lc._unknown_entry("unavailable_evidence")
        started_clock = float(self._clock())
        probe_started = time.monotonic()
        outcome, probe_value = self._call_reader(
            "liveness_probe",
            lambda: _run_bounded_liveness_probe(auth),
            float(auth.timeout_s) + 0.02,
        )
        timestamps.append(started_clock)
        if outcome == "ok" and isinstance(probe_value, tuple) and len(probe_value) == 2:
            result = probe_value[0]
        else:
            result = {"status": "unknown", "dns": "unknown", "external_tcp": "unknown"}
            with self._liveness_lock:
                self._liveness_probe_failed = "liveness_probe_timeout" if outcome == "timeout" else "liveness_probe_failed"
            return dict(result), lc._unknown_entry("unavailable_evidence")
        with self._liveness_lock:
            if result["status"] == "passed":
                self._liveness_cache = (dict(result), probe_started)
                return dict(result), lc._status_entry("ok")
            # Probe failure/timeout is fail-closed; do not loop traffic.
            if result.get("dns") == "failed" and result.get("external_tcp") == "failed":
                self._liveness_cache = (dict(result), probe_started)
            else:
                self._liveness_probe_failed = "liveness_probe_failed"
        return dict(result), lc._unknown_entry("unavailable_evidence")

    @staticmethod
    def _parse_liveness_value(value: Any) -> dict[str, Any] | None:
        if isinstance(value, bool):
            state = "passed" if value else "failed"
            return {"status": state, "dns": state, "external_tcp": state}
        if not isinstance(value, Mapping):
            return None
        dns = value.get("dns")
        tcp = value.get("external_tcp")
        if dns not in ("passed", "failed", "unknown") or tcp not in ("passed", "failed", "unknown"):
            return None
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
        return {"status": status, "dns": dns, "external_tcp": tcp}

    def _update_tcp_controls(self, android: Mapping[str, Any], windows: Mapping[str, Any]) -> dict[str, Any]:
        a_tcp = android.get("tcp") or {"status": "unknown", "sessions": []}
        w_tcp = windows.get("tcp") or {"status": "unknown", "sessions": []}
        a_ok = a_tcp.get("status") == "ok" and isinstance(a_tcp.get("sessions"), list)
        w_ok = w_tcp.get("status") == "ok" and isinstance(w_tcp.get("sessions"), list)
        current = {
            "android": set(str(x) for x in (a_tcp.get("sessions") or [])) if a_ok else set(),
            "windows": set(str(x) for x in (w_tcp.get("sessions") or [])) if w_ok else set(),
        }
        with self._tcp_lock:
            if self._tcp_frozen is None and self._tcp_failed is None:
                if not (a_ok and w_ok):
                    # Startup/transient read gaps do not freeze a bogus control set.
                    return {"status": "unknown", "persistent": False, "sessions": [],
                            "reason": "tcp_controls_waiting"}
                now = float(self._clock())
                if self._tcp_candidates is None:
                    self._tcp_candidates = {p: set(current[p]) for p in PLATFORMS}
                    if self._tcp_warmup_started_at is None:
                        self._tcp_warmup_started_at = now
                else:
                    for p in PLATFORMS:
                        self._tcp_candidates[p] &= current[p]
                self._tcp_warmup_count += 1
                warmup_elapsed = now - float(self._tcp_warmup_started_at)
                if any(not self._tcp_candidates[p] for p in PLATFORMS):
                    self._tcp_failed = "tcp_controls_unstable"
                    self._tcp_candidates = None
                elif (self._tcp_warmup_count >= self._tcp_warmup_samples
                      and warmup_elapsed + 1e-9 >= self._tcp_warmup_s):
                    self._tcp_frozen = {p: set(self._tcp_candidates[p]) for p in PLATFORMS}
                    self._tcp_candidates = None
            if self._tcp_failed is not None:
                return {"status": "unknown", "persistent": False, "sessions": [],
                        "reason": self._tcp_failed}
            if self._tcp_frozen is None:
                return {"status": "unknown", "persistent": False, "sessions": [],
                        "reason": "tcp_controls_warming"}
            frozen = self._tcp_frozen
            if not (a_ok and w_ok):
                return {"status": "unknown", "persistent": False, "sessions": [],
                        "reason": "tcp_controls_unreadable"}
            for p in PLATFORMS:
                if not frozen[p].issubset(current[p]):
                    return {"status": "unknown", "persistent": False, "sessions": [],
                            "reason": "tcp_control_lost"}
            all_ids = sorted(set(frozen["android"]) | set(frozen["windows"]))
            return {
                "status": "observed",
                "persistent": True,
                "sessions": [{"id": sid, "state": "established"} for sid in all_ids],
                "by_platform": {"android": sorted(frozen["android"]), "windows": sorted(frozen["windows"])},
            }

    def _warmup_elapsed_s(self) -> float:
        started = self._tcp_warmup_started_at
        if started is None:
            return 0.0
        return max(0.0, float(self._clock()) - float(started))

    def _native_guard_status(self) -> dict[str, Any] | None:
        if self._fast_monitor is None:
            return None
        manager = self._fast_monitor
        guards = getattr(manager, "guards", manager)
        out: dict[str, Any] = {}
        try:
            manager_failure = getattr(manager, "failure_reason", None)
            if not isinstance(guards, Mapping):
                raise ValueError
            for platform in PLATFORMS:
                guard = guards.get(platform)
                healthy = bool(getattr(guard, "healthy", False)) and getattr(guard, "failure_reason", None) is None
                sample = None
                if callable(getattr(guard, "current_sample", None)):
                    sample = guard.current_sample()
                fresh = bool(healthy and sample is not None)
                if manager_failure is not None:
                    fresh = False
                    healthy = False
                failed = bool(manager_failure is not None or getattr(guard, "failure_reason", None) is not None)
                out[platform] = {"ready": fresh, "fresh": fresh, "healthy": healthy, "failed": failed}
        except Exception:
            for platform in PLATFORMS:
                out[platform] = {"ready": False, "fresh": False, "healthy": False, "failed": True}
        return out

    def _run_cycle(self) -> float | None:
        if self._stop_event.is_set():
            return
        phase = self._active_phase
        timestamps: list[float] = []
        android_raw, android_ts, android_reason, android_frame = self._read_android()
        if android_raw is None or android_ts is None:
            reason = _safe_code(android_reason or "android_source_unavailable")
            if reason in ("collection_too_slow", "android_collection_too_slow"):
                reason = "android_collection_too_slow"
            with self._cond:
                self._last_unavailable_reason = reason
                self._cond.notify_all()
            return
        with self._cond:
            self._frames_consumed += 1
            self._last_android_frame_meta = copy.deepcopy(android_frame)
        timestamps.append(float(android_ts))
        android_platform_reason: str | None = None
        if isinstance(android_raw, Mapping) and "_platform" in android_raw:
            mixed = _android_platform_raw_reason(android_raw)
            parsed_platform: dict[str, Any] | None = None
            if mixed is not None:
                android_platform_reason = mixed
            else:
                parsed_platform, platform_reason = _parse_android_platform(
                    android_raw.get("_platform"), self._android_uid,
                )
                if parsed_platform is None:
                    android_platform_reason = platform_reason or "android_platform_invalid"
            if parsed_platform is not None:
                now = float(self._clock())
                age = now - parsed_platform["start_host"]
                if not (0.0 <= age < APP_PLATFORM_MAX_AGE_S):
                    android_platform_reason = "android_platform_stale"
                else:
                    last = self._android_platform_last
                    current = (parsed_platform["seq"], parsed_platform["start_ms"],
                               parsed_platform["start_host"])
                    if last is not None and not (
                            current[0] > last[0] and current[1] > last[1] and current[2] > last[2]):
                        android_platform_reason = "android_platform_not_advancing"
                    else:
                        self._android_platform_last = current
                        # Original calibrated collection start time participates
                        # in conservative observation age.
                        timestamps.append(parsed_platform["start_host"])
        windows_raw, windows_ts, windows_reason = self._read_windows()
        timestamps.append(windows_ts)
        if android_platform_reason is not None:
            android = _unknown_android_state(android_platform_reason)
        elif android_raw is not None:
            android = _normalize_android_raw(
                android_raw, self._refs, wifi_key=self._wifi_key,
                expected_android_location=self._expected_android_location,
                android_uid=self._android_uid,
            )
        else:
            android = _unknown_android_state(android_reason or "android_source_unavailable")
        windows = _normalize_windows_raw(
            windows_raw, self._refs, expected_windows_location=self._expected_windows_location,
        ) if windows_raw is not None else _unknown_windows_state(windows_reason or "windows_source_unavailable")

        # AP observations (callbacks or built-in).
        sta: dict[str, dict[str, Any]] = {}
        sta_sources: dict[str, dict[str, Any]] = {}
        for platform, state in (("android", android), ("windows", windows)):
            entry = self._ap_for_platform(platform, state, phase, timestamps)
            sta[platform] = entry
            sta_sources["ap_" + platform] = (
                lc._status_entry("ok") if entry.get("status") == "observed"
                else lc._status_entry("unknown", _safe_code(entry.get("reason"), "sta_unknown"))
            )

        # Optional UI visibility diagnostics; never used as activity proof.
        foreground_platform: dict[str, dict[str, Any]] = {}
        for platform, state in (("android", android), ("windows", windows)):
            foreground_platform[platform] = self._foreground_for_platform(platform, state, phase, timestamps)
        fg_ok = (foreground_platform["android"].get("status") == "ok"
                 and foreground_platform["windows"].get("status") == "ok")
        foreground_public = {
            "status": "observed" if fg_ok else "unknown",
            "android": foreground_platform["android"].get("state") if foreground_platform["android"].get("status") == "ok" else "unknown",
            "windows": foreground_platform["windows"].get("state") if foreground_platform["windows"].get("status") == "ok" else "unknown",
        }

        # Explicit paired worker/service activity evidence.
        activity_platform: dict[str, dict[str, Any] | None] = {}
        for platform, state in (("android", android), ("windows", windows)):
            activity_platform[platform] = self._activity_for_platform(
                platform, state, phase, timestamps
            )
        activity_public: dict[str, Any] | None = None
        if any(entry is not None for entry in activity_platform.values()):
            def _act_known(entry: Mapping[str, Any] | None) -> bool:
                if not isinstance(entry, Mapping):
                    return False
                if entry.get("status") in ("ok", "observed"):
                    return entry.get("state") in ("active", "inactive")
                # Preserve a known inactive worker as an exact failure reason
                # even when its evidence status is unknown/fail-closed.
                return (entry.get("state") == "inactive"
                        and entry.get("reason") == "worker_inactive")

            def _act_state(entry: Mapping[str, Any] | None) -> str:
                if not _act_known(entry):
                    return "unknown"
                state = entry.get("state")
                return state if state in ("active", "inactive") else "unknown"
            act_ok = all(_act_known(entry) for entry in activity_platform.values())
            activity_public = {
                "status": "observed" if act_ok else "unknown",
                "android": _act_state(activity_platform["android"]),
                "windows": _act_state(activity_platform["windows"]),
                "evidence": "explicit",
            }

        # Android lab-UID VPN policy callback; must be fresh and bound to the
        # same UID used by the synchronized passive route lookups.
        vpn_policy, vpn_policy_source, vpn_policy_uid, _proof_time = self._vpn_policy_evidence(
            phase, timestamps, android_ts,
        )
        candidate = android.get("vpn_route_candidate")
        vpn_reconcile_status = "not_applicable"
        vpn_reconcile_reason: str | None = None
        reconciled_route_id: str | None = None
        if isinstance(candidate, Mapping) and candidate.get("applicable") is True:
            vpn_reconcile_status = "unknown"
            route_id = candidate.get("vpn_route_id")
            candidate_uid = candidate.get("uid")
            if candidate.get("status") != "observed" or not _nonempty_str(route_id):
                vpn_reconcile_reason = _safe_code(candidate.get("reason"), "android_vpn_routes_unverified")
            elif vpn_policy != "established":
                vpn_reconcile_reason = "android_vpn_policy_not_established"
            elif vpn_policy_uid is None or vpn_policy_uid != candidate_uid:
                vpn_reconcile_reason = "android_vpn_proof_uid_mismatch"
            elif (self._android_uid is not None and candidate_uid != self._android_uid):
                vpn_reconcile_reason = "android_vpn_uid_mismatch"
            elif self._android_vpn_route_failed is not None:
                vpn_reconcile_reason = self._android_vpn_route_failed
            else:
                if self._android_vpn_route_id is None:
                    self._android_vpn_route_id = route_id
                if self._android_vpn_route_id != route_id:
                    self._android_vpn_route_failed = "android_vpn_route_changed"
                    vpn_reconcile_reason = self._android_vpn_route_failed
                else:
                    reconciled_route_id = route_id
                    vpn_reconcile_status = "observed"
                    android["vpn_state"] = True
                    entry = dict(android.get("routes_entry") or {})
                    entry["vpn_route_id"] = route_id
                    android["routes_entry"] = entry
            if reconciled_route_id is None:
                android["vpn_state"] = None

        # Wi-Fi validation and routes/VPN.
        a_valid = android.get("wifi_validated")
        w_valid = windows.get("wifi_validated")
        wifi_ok = (a_valid is True and w_valid is True) if self._require_validated_wifi else True
        routes_known = (android.get("routes_status") == "ok"
                        and windows.get("routes_status") == "ok"
                        and wifi_ok)
        routes_public = {
            "status": "observed" if routes_known else "unknown",
            "android": dict(android.get("routes_entry") or {
                "internet_default_route_present": None, "default_route_id": None, "gateway_id": None
            }),
            "windows": dict(windows.get("routes_entry") or {
                "internet_default_route_present": None, "default_route_id": None, "gateway_id": None
            }),
        }
        a_vpn = android.get("vpn_state")
        w_vpn = windows.get("vpn_state")
        route_bool_known = a_vpn is not None and w_vpn is not None
        policy_known = vpn_policy == "established"
        vpn_known = route_bool_known and policy_known and wifi_ok
        vpn_public = {
            "status": "observed" if vpn_known else "unknown",
            "default_route_via_vpn": bool(a_vpn is True and w_vpn is True) if vpn_known else None,
            "android_app_policy": vpn_policy if policy_known else "unknown",
            "android_default_route_via_vpn": a_vpn,
            "windows_default_route_via_vpn": w_vpn,
            "android_route_reconciliation": vpn_reconcile_status,
        }
        if vpn_reconcile_reason is not None:
            vpn_public["android_route_reconciliation_reason"] = vpn_reconcile_reason
        if reconciled_route_id is not None:
            vpn_public["android_vpn_route_id"] = reconciled_route_id
        wifi_public = {
            "status": "observed" if isinstance(a_valid, bool) and isinstance(w_valid, bool) else "unknown",
            "android": a_valid,
            "windows": w_valid,
            "required": self._require_validated_wifi,
        }

        # Current TCP controls must be valid/frozen before any liveness action.
        tcp_public = self._update_tcp_controls(android, windows)
        tcp_current_ok = bool(
            isinstance(tcp_public, Mapping)
            and tcp_public.get("status") == "observed"
            and tcp_public.get("persistent") is True
            and self._tcp_frozen is not None
            and self._tcp_failed is None
        )

        # Monitoring readiness: own paired real reads + optional native guard feed.
        native_guard = self._native_guard_status()
        android_mon_ready = bool(android_raw is not None and android.get("status") is not None
                                 and (native_guard is None or native_guard["android"]["ready"]))
        windows_mon_ready = bool(windows_raw is not None and windows.get("status") is not None
                                 and (native_guard is None or native_guard["windows"]["ready"]))
        monitoring_ready = android_mon_ready and windows_mon_ready
        guard_failed = bool(native_guard is not None and any(native_guard[p].get("failed") for p in PLATFORMS))
        reader_failed = bool(self._reader_failures["android"] is not None or self._reader_failures["windows"] is not None)
        passive_sources_ok = bool(
            android_raw is not None and android.get("status") == "ok"
            and windows_raw is not None and windows.get("status") == "ok"
            and monitoring_ready
            and not guard_failed
            and not reader_failed
        )

        # Liveness preconditions use current real route/VPN/wifi/source observations;
        # current TCP validity is additionally required before the lab callback.
        preconditions_ok = bool(
            routes_known
            and vpn_known
            and vpn_public["default_route_via_vpn"] is True
            and a_vpn is True and w_vpn is True
            and a_valid is True and w_valid is True
            and policy_known
            and passive_sources_ok
        )
        # Capture the original passive-evidence timestamps immediately before liveness.
        passive_timestamps = tuple(timestamps)
        try:
            passive_oldest_at = (
                min(float(value) for value in passive_timestamps)
                if passive_timestamps
                and all(_is_number(value) and math.isfinite(float(value)) for value in passive_timestamps)
                else None
            )
        except (TypeError, ValueError):
            passive_oldest_at = None
        probe_begin = time.perf_counter()
        liveness, liveness_source = self._evaluate_liveness(
            phase, timestamps, preconditions_ok=preconditions_ok,
            passive_timestamps=passive_timestamps,
            passive_oldest_at=passive_oldest_at,
            current_tcp_ok=tcp_current_ok,
        )

        probe_elapsed = time.perf_counter() - probe_begin

        # Mobile / thermal / permissions / location.  Cellular counters and
        # interface set must remain strictly unchanged for the provider lifetime.
        mobile_in = android.get("mobile") or {}
        mobile_public = {
            "status": "observed" if mobile_in.get("status") == "observed" else "unknown",
            "samples": int(mobile_in.get("samples", 0)) if _is_int(mobile_in.get("samples")) else 0,
            "counter_bytes": mobile_in.get("counter_bytes") if _is_int(mobile_in.get("counter_bytes")) else None,
        }
        if mobile_in.get("reason"):
            mobile_public["reason"] = _safe_code(mobile_in.get("reason"), "source_unknown")
        if mobile_public["status"] == "observed":
            counter = mobile_in.get("counter_bytes")
            fingerprint = mobile_in.get("fingerprint")
            if _is_int(counter) and isinstance(fingerprint, tuple) and all(isinstance(x, str) for x in fingerprint):
                with self._mobile_lock:
                    if self._mobile_baseline is None:
                        self._mobile_baseline = (fingerprint, int(counter))
                    elif self._mobile_baseline[0] != fingerprint:
                        mobile_public["status"] = "unknown"
                        mobile_public["reason"] = "cellular_interfaces_changed"
                    elif self._mobile_baseline[1] != int(counter):
                        mobile_public["status"] = "unknown"
                        mobile_public["reason"] = "cellular_counter_changed"
        thermal_in = android.get("thermal") or {}
        thermal_public = {
            "status": "observed" if thermal_in.get("status") == "observed" else "unknown",
            "level": thermal_in.get("level") if _is_int(thermal_in.get("level")) else None,
        }
        if thermal_in.get("reason"):
            thermal_public["reason"] = lc._safe_reason(thermal_in.get("reason"), "source_unknown")
        perms_in = android.get("permissions") or {}
        perms_public = {
            "local_network": perms_in.get("local_network") if perms_in.get("local_network") in ("granted", "not_granted") else "unknown",
            "nearby_wifi_devices": perms_in.get("nearby_wifi_devices") if perms_in.get("nearby_wifi_devices") in ("granted", "not_granted") else "unknown",
            "installed": perms_in.get("installed") if isinstance(perms_in.get("installed"), bool) else None,
        }
        if perms_in.get("status") != "ok":
            perms_public["reason"] = lc._safe_reason(perms_in.get("reason"), "source_unknown")

        # Freshness computed after completion; store oldest component timestamp.
        # Full oldest_at includes liveness observed_at (including cached probe
        # timestamps) and remains authoritative for qualification/watchdog.
        oldest_at = min(timestamps) if timestamps else float(self._clock())
        fields: dict[str, Any] = {
            "schema": OBSERVATION_SCHEMA,
            "collector": MODULE_VERSION,
            "passive": True,
            "read_only": True,
            "fresh": False,
            "age_ms": 0,
            "duration_ms": 0,
            "monitoring": {
                "passive": True,
                "android": {
                    "passive": True, "mode": "passive",
                    "ready": android_mon_ready,
                    "fresh": android_mon_ready,
                },
                "windows": {
                    "passive": True, "mode": "passive",
                    "ready": windows_mon_ready,
                    "fresh": windows_mon_ready,
                },
            },
            "sta": {p: {k: sta[p].get(k) for k in ("status", "ap_id", "channel", "band", "association_age_s")}
                    for p in PLATFORMS},
            "vpn": vpn_public,
            "routes": routes_public,
            "tcp_sessions": tcp_public,
            "internet": dict(liveness),
            "mobile": mobile_public,
            "thermal": thermal_public,
            "foreground": foreground_public,
            "android_permissions": perms_public,
            "wifi_validation": wifi_public,
            "location": {
                "status": "observed" if (android.get("location", {}).get("status") == "ok"
                                         and windows.get("location", {}).get("status") == "ok") else "unknown",
                "android": {
                    "status": android.get("location", {}).get("status", "unknown"),
                    "mode": android.get("location", {}).get("mode") if _is_int(android.get("location", {}).get("mode")) else None,
                },
                "windows": {
                    "status": windows.get("location", {}).get("status", "unknown"),
                    "mode": windows.get("location", {}).get("mode") if windows.get("location", {}).get("mode") in ("on", "off") else "unknown",
                },
            },
            "sources": {
                "android": {k: dict(v) for k, v in (android.get("sources") or {}).items()},
                "windows": {k: dict(v) for k, v in (windows.get("sources") or {}).items()},
                "callbacks": {
                    "ap_android": dict(sta_sources["ap_android"]),
                    "ap_windows": dict(sta_sources["ap_windows"]),
                    "android_vpn_policy": dict(vpn_policy_source),
                    "liveness": dict(liveness_source),
                },
                "android_reason": android_reason,
                "windows_reason": windows_reason,
                "android_status_reason": android.get("reason"),
                "windows_status_reason": windows.get("reason"),
            },
            "native_guard": native_guard,
            "android_frame": {
                "seq": android_frame.get("seq") if isinstance(android_frame, Mapping) else None,
                "timing_source": android_frame.get("timing_source") if isinstance(android_frame, Mapping) else None,
                "collection_ms": android_frame.get("collection_ms") if isinstance(android_frame, Mapping) else None,
                "max_collection_ms": MAX_COLLECTION_MS,
            },
            "warmup": {
                "required_s": self._tcp_warmup_s,
                "elapsed_s": round(self._warmup_elapsed_s(), 3),
            },
            "run_id": self._run_id,
        }
        completed = float(self._clock())
        age_at_completion = max(0, int(round((completed - oldest_at) * 1000.0)))
        fresh_at_completion = age_at_completion <= self._max_age_ms
        if activity_public is not None:
            fields["activity"] = activity_public
        fields["age_ms"] = age_at_completion
        fields["duration_ms"] = age_at_completion
        fields["fresh"] = bool(fresh_at_completion)
        if not fresh_at_completion:
            fields["monitoring"]["android"]["fresh"] = False
            fields["monitoring"]["windows"]["fresh"] = False
            android_age = max(0, int(round((completed - float(android_ts)) * 1000.0)))
            stale_reason = "android_frame_stale" if android_age > self._max_age_ms else "observation_stale"
        else:
            stale_reason = None
        passive_age_ms = None
        if passive_oldest_at is not None:
            passive_age_ms = int(round((completed - float(passive_oldest_at)) * 1000.0))
        passive_fresh_at_completion = bool(
            passive_oldest_at is not None
            and 0 <= passive_age_ms <= self._max_age_ms
        )
        passive_ready = bool(
            passive_fresh_at_completion
            and preconditions_ok
            and passive_sources_ok
            and tcp_current_ok
            and monitoring_ready
            and not guard_failed
            and not reader_failed
        )
        with self._cond:
            if self._closed or self._stop_event.is_set():
                return
            self._snapshot_generation += 1
            self._cycle_count += 1
            with self._tcp_lock:
                tcp_settled = self._tcp_frozen is not None or self._tcp_failed is not None
            self._last_unavailable_reason = stale_reason
            self._snapshot = {
                "generation": self._snapshot_generation,
                "oldest_at": oldest_at,
                "passive_oldest_at": passive_oldest_at,
                "passive_ready": passive_ready,
                "completed_at": completed,
                "fields": fields,
                "monitoring_ready": bool(monitoring_ready),
                "tcp_settled": bool(tcp_settled),
                "settled": bool(tcp_settled and (monitoring_ready or guard_failed or reader_failed)),
                "tcp_frozen": self._tcp_frozen is not None,
                "tcp_failed": self._tcp_failed is not None,
                "frame_seq": android_frame.get("seq") if isinstance(android_frame, Mapping) else None,
                "fresh": bool(fresh_at_completion),
            }
            self._cond.notify_all()

        # Time in the synchronous callback already spaced these observations.
        # Keep the original sample timestamps and all freshness checks.
        return probe_elapsed

    # -- authorization / restoration --------------------------------------

    def _resolve_authorization(self) -> str | None:
        provider = self._authorization_provider
        if provider is not None:
            outcome, value = self._call_reader("authorization", provider, self._callback_timeout_s)
            if outcome == "ok" and _nonempty_str(value):
                return str(value)
            return None
        if _nonempty_str(self._authorization_id):
            return str(self._authorization_id)
        return None

    def _collect_restoration(self, phase: str) -> tuple[dict[str, Any], float]:
        started = float(self._clock())
        observer = self._restoration_observer
        unknown = {
            "status": "unknown", "reason": "restoration_not_injected",
            "direct_residuals": None, "trial_pairings_present": None,
        }
        if observer is None:
            return unknown, started
        outcome, value = self._call_reader(
            "restoration", lambda: observer(self._context(phase)), self._callback_timeout_s
        )
        if outcome != "ok" or not isinstance(value, Mapping):
            return unknown | {"reason": "timeout" if outcome == "timeout" else "callback_error"}, started
        if value.get("status") not in ("observed", "ok"):
            return unknown | {"reason": lc._safe_reason(value.get("reason"), "unavailable_evidence")}, started
        # A background sample may predate entry into this callback.
        if "observed_at" in value:
            sample_start = value["observed_at"]
            if (type(sample_start) not in (int, float)
                    or not 0 <= self._clock() - sample_start < self._max_age_ms / 1000):
                return unknown | {"reason": "observation_stale"}, started
            started = min(started, sample_start)
        residuals = value.get("direct_residuals")
        pairings = value.get("trial_pairings_present")
        if not isinstance(residuals, Mapping) or not isinstance(pairings, list):
            return unknown | {"reason": "invalid_evidence"}, started
        token_residuals: dict[str, list[str]] = {}
        for platform in PLATFORMS:
            items = residuals.get(platform)
            if not isinstance(items, list):
                return unknown | {"reason": "invalid_evidence"}, started
            token_residuals[platform] = [
                self._refs.ref("res", f"residual|{platform}|{index}|{item!r}")
                for index, item in enumerate(items)
            ]
        if not all(_nonempty_str(item) for item in pairings):
            return unknown | {"reason": "invalid_evidence"}, started
        token_pairings = [
            self._refs.ref("pair", f"pairing|{index}|{item}")
            for index, item in enumerate(pairings)
        ]
        return {
            "status": "observed",
            "reason": None,
            "direct_residuals": token_residuals,
            "trial_pairings_present": token_pairings,
        }, started

    def _fail_closed_observation(self, phase: str, reason: str, age_ms: int = 0) -> dict[str, Any]:
        unknown_sta = {"status": "unknown", "ap_id": None, "channel": None, "band": None, "association_age_s": None}
        obs: dict[str, Any] = {
            "schema": OBSERVATION_SCHEMA,
            "collector": MODULE_VERSION,
            "phase": phase,
            "passive": True,
            "read_only": True,
            "fresh": False,
            "age_ms": max(0, int(age_ms)),
            "duration_ms": max(0, int(age_ms)),
            "monitoring": {
                "passive": True,
                "android": {"passive": True, "mode": "passive", "ready": False, "fresh": False},
                "windows": {"passive": True, "mode": "passive", "ready": False, "fresh": False},
            },
            "sta": {p: dict(unknown_sta) for p in PLATFORMS},
            "vpn": {"status": "unknown", "default_route_via_vpn": None, "android_app_policy": "unknown"},
            "routes": {
                "status": "unknown",
                "android": {"internet_default_route_present": None, "default_route_id": None, "gateway_id": None},
                "windows": {"internet_default_route_present": None, "default_route_id": None, "gateway_id": None},
            },
            "tcp_sessions": {"status": "unknown", "persistent": False, "sessions": []},
            "internet": {"status": "unknown", "dns": "unknown", "external_tcp": "unknown"},
            "mobile": {"status": "unknown", "samples": 0, "counter_bytes": None},
            "thermal": {"status": "unknown", "level": None},
            "foreground": {"status": "unknown", "android": "unknown", "windows": "unknown"},
            "android_permissions": {"local_network": "unknown", "nearby_wifi_devices": "unknown", "installed": None},
            "wifi_validation": {"status": "unknown", "android": None, "windows": None, "required": self._require_validated_wifi},
            "sources": {"provider_reason": _safe_code(reason, "source_unknown")},
            "run_id": self._run_id,
        }
        if phase == "restoration":
            obs["direct_residuals"] = None
            obs["trial_pairings_present"] = None
        if phase in ("preflight", "during"):
            auth = self._resolve_authorization()
            if _nonempty_str(auth):
                obs["authorization_id"] = auth
        return obs

    # -- live_collector callback ------------------------------------------

    def __call__(self, phase: str) -> dict[str, Any]:
        if phase not in ("preflight", "during", "restoration"):
            raise ValueError("phase must be 'preflight', 'during' or 'restoration'")
        with self._life_lock:
            if self._closed:
                raise RuntimeError("preservation_provider_closed")
        with self._call_lock:
            self._active_phase = phase
            if not self.started:
                self.start()
            deadline = time.monotonic() + self._max_wait_s
            chosen: dict[str, Any] | None = None
            fallback: dict[str, Any] | None = None
            with self._cond:
                last_gen = self._last_returned_generation
                while True:
                    snap = self._snapshot
                    if snap is not None and snap["generation"] > last_gen and self._snapshot_fresh(snap):
                        fallback = snap
                        if snap.get("settled"):
                            chosen = snap
                            break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or self._closed:
                        break
                    self._cond.wait(timeout=min(remaining, 0.01))
                if chosen is None and fallback is not None:
                    chosen = fallback
                if chosen is None:
                    latest = self._snapshot
                    age_ms = 0
                    if latest is not None:
                        age_ms = max(0, int(round((float(self._clock()) - float(latest["oldest_at"])) * 1000.0)))
                    reason = self._last_unavailable_reason or "no_fresh_snapshot"
                    return self._fail_closed_observation(phase, reason, age_ms)
                self._last_returned_generation = int(chosen["generation"])
            obs = copy.deepcopy(chosen["fields"])
            obs["phase"] = phase
            now = float(self._clock())
            age_ms = max(0, int(round((now - float(chosen["oldest_at"])) * 1000.0)))
            if age_ms > self._max_age_ms:
                # Never return a late positive, even if the snapshot was fresh
                # when selected a moment earlier.
                return self._fail_closed_observation(phase, "observation_stale", age_ms)
            obs["age_ms"] = age_ms
            obs["duration_ms"] = age_ms
            obs["fresh"] = True
            obs["collected_at_utc"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            if phase in ("preflight", "during"):
                auth = self._resolve_authorization()
                if _nonempty_str(auth):
                    obs["authorization_id"] = auth
                obs.pop("direct_residuals", None)
                obs.pop("trial_pairings_present", None)
            else:
                obs.pop("authorization_id", None)
                restoration, restoration_started = self._collect_restoration(phase)
                obs["sources"] = dict(obs.get("sources") or {})
                obs["sources"]["restoration"] = {
                    "status": "ok" if restoration.get("status") == "observed" else "unknown",
                    "reason": restoration.get("reason"),
                }
                if restoration.get("status") == "observed":
                    obs["direct_residuals"] = copy.deepcopy(restoration["direct_residuals"])
                    obs["trial_pairings_present"] = copy.deepcopy(restoration["trial_pairings_present"])
                else:
                    obs["direct_residuals"] = None
                    obs["trial_pairings_present"] = None
                # Restoration callback observation time counts toward age.
                now = float(self._clock())
                age_ms = max(0, int(round((now - min(float(chosen["oldest_at"]), restoration_started)) * 1000.0)))
                if age_ms > self._max_age_ms:
                    return self._fail_closed_observation(phase, "observation_stale", age_ms)
                obs["age_ms"] = age_ms
                obs["duration_ms"] = age_ms
                obs["fresh"] = True
            return obs

    # Ergonomic aliases matching LiveCollector-style callers.
    def collect(self, phase: str) -> dict[str, Any]:
        return self(phase)

    def observe(self, phase: str) -> dict[str, Any]:
        return self(phase)

    # -- redacted status ---------------------------------------------------

    def report(self) -> dict[str, Any]:
        with self._cond:
            snap = self._snapshot
            generation = self._snapshot_generation
            age_ms = None
            fresh = False
            last_unavailable = self._last_unavailable_reason
            frames_consumed = self._frames_consumed
            last_frame = copy.deepcopy(self._last_android_frame_meta)
            if snap is not None:
                age_ms = max(0, int(round((float(self._clock()) - float(snap["oldest_at"])) * 1000.0)))
                fresh = age_ms <= self._max_age_ms and snap.get("passive_ready") is True
        prior_passive_fresh = self._prior_snapshot_passive_fresh(snap)
        warmup_elapsed = self._warmup_elapsed_s()
        with self._tcp_lock:
            if self._tcp_failed is not None:
                tcp_status = {"status": "failed", "reason": self._tcp_failed}
            elif self._tcp_frozen is not None:
                tcp_status = {"status": "frozen", "counts": {p: len(self._tcp_frozen[p]) for p in PLATFORMS}}
            else:
                tcp_status = {"status": "warming", "samples": self._tcp_warmup_count,
                              "elapsed_s": round(warmup_elapsed, 3), "required_s": self._tcp_warmup_s}
        with self._ap_lock:
            ap_status = {
                p: {
                    "baseline": self._ap_baseline[p] is not None,
                    "failure": self._ap_failed[p],
                }
                for p in PLATFORMS
            }
        with self._liveness_lock:
            liveness = {
                "authorization_configured": self._liveness_authorization is not None,
                "probe_failed": self._liveness_probe_failed,
                "cache_present": self._liveness_cache is not None,
            }
        return {
            "schema": "direct-preservation-live-report/1",
            "collector": MODULE_VERSION,
            "started": self.started,
            "closed": self.closed,
            "snapshot_generation": generation,
            "snapshot_age_ms": age_ms,
            "snapshot_fresh": fresh,
            "prior_snapshot_passive_fresh": prior_passive_fresh,
            "cycles": self._cycle_count,
            "frames_consumed": frames_consumed,
            "last_android_frame": last_frame,
            "last_unavailable_reason": last_unavailable,
            "collection_bound_ms": MAX_COLLECTION_MS,
            "min_warmup_s": self._tcp_warmup_s,
            "warmup_elapsed_ms": int(round(warmup_elapsed * 1000.0)),
            "timing_policy": "distinct_frames_start_of_collection_only",
            "last_cycle_error": self._last_cycle_error,
            "android_source": (
                self._android_source.report() if self._android_source is not None
                else {"mode": "injected_reader"}
            ),
            "windows_source": "injected_reader" if self._windows_reader is not None else "native_ctypes",
            "tcp_controls": tcp_status,
            "ap": ap_status,
            "callbacks": {
                "ap_android": self._ap_slots["android"].status(),
                "ap_windows": self._ap_slots["windows"].status(),
                "foreground_android": self._foreground_slots["android"].status(),
                "foreground_windows": self._foreground_slots["windows"].status(),
                "activity_android": self._activity_slots["android"].status(),
                "activity_windows": self._activity_slots["windows"].status(),
                "android_vpn_policy": self._vpn_policy_slot.status(),
                "liveness": self._liveness_slot.status(),
                "restoration_configured": self._restoration_observer is not None,
            },
            "native_guard": self._native_guard_status(),
            "liveness": liveness,
        }


# Short aliases / builder for callers that prefer a concise import name.
PreservationProvider = PreservationLiveProvider
LivePreservationProvider = PreservationLiveProvider


def build_preservation_provider(**kwargs: Any) -> PreservationLiveProvider:
    """Construct a provider without starting it (no I/O on construction)."""
    return PreservationLiveProvider(**kwargs)


__all__ = [
    "ANDROID_SCRIPT_SECTIONS",
    "DEFAULT_ANDROID_INTERVAL_MS",
    "DEFAULT_MAX_AGE_MS",
    "DEFAULT_MAX_WAIT_S",
    "DEFAULT_TCP_WARMUP_SAMPLES",
    "DEFAULT_WINDOWS_FOREGROUND_APP",
    "MAX_COLLECTION_MS",
    "MIN_WARMUP_S",
    "LivePreservationProvider",
    "LivenessAuthorization",
    "OBSERVATION_SCHEMA",
    "PLATFORMS",
    "PersistentAndroidSource",
    "PreservationConfigError",
    "PreservationLiveProvider",
    "PreservationProvider",
    "UID_ROUTE_DESTINATIONS",
    "VPN_POLICY_PROOF_MAX_AGE_S",
    "WindowsNativeReader",
    "android_preservation_args",
    "android_preservation_script",
    "build_preservation_provider",
    "parse_uid_routes",
    "uid_routes_command",
    "validate_lab_uid",
]
