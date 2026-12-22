#!/usr/bin/env python3
"""v0.6B.1 persistent native fast passive-monitor consumers and fail-closed guard.

This module is offline-safe library code.  Nothing runs on import, there is no
CLI, no transfer or activation command, no app launch, and no code that issues
a lease.  Real consumers start only when a caller explicitly starts them.

Native sample schema (exact keys, JSON object per sample line):
  {
    "version": 1,
    "endpoint": "android" | "windows",
    "seq": positive int,                  # strictly increasing, never reused
    "sampled_ms": int,                    # local elapsedRealtime / GetTickCount64
    "elapsed_ms": int,                    # native collection duration (<= 100)
    "healthy": bool,
    "reason": fixed code,                 # endpoint vocabulary; "ok" iff healthy
    "checks": {
      "wifi": bool|null, "vpn": bool|null, "routes": bool|null,
      "foreground": bool|null, "association": bool|null,
      "thermal": bool|null, "mobile": bool|null        # Android only
      # "tcp": bool|null                               # Windows only
    }
  }
Legacy non-lab checks keys are wifi, vpn, routes, foreground, association,
thermal, mobile on Android and wifi, vpn, routes, foreground, association,
tcp on Windows.  Active lab mode (active_mode=True) replaces "foreground"
with "active" in both schemas; no fallback between schemas is accepted.
Any false or null check, healthy=false, or inconsistent reason fails the fast
guard closed.  Active false/null maps to worker_inactive/worker_unknown.  Android reasons are the 23
fixed codes from WifiDirectMonitorEngine.java / WIFI-DIRECT.md
(ANDROID_SAMPLE_REASON_CODES); Windows reasons are the 29 fixed codes from
PassiveModels.cs PassiveReasonCodes (WINDOWS_SAMPLE_REASON_CODES, also
SAMPLE_REASON_CODES).  validate_sample() rejects a reason that belongs to
the other platform's vocabulary.

Persistent consumers:
  * WindowsPassiveMonitorConsumer starts
        tools/wifi_direct_windows/bin/PassiveMonitor.exe --samples N --interval-ms 50
    with a fixed argv list and shell=False, reading one JSON sample per stdout
    line.  Unexpected EOF/process exit before close is a host-loss fault.
    Optional explicit foreground ownership selection appends
        --foreground-pid PID --foreground-app-path <exact workspace ready app>
    only when both are supplied; the app path must equal
    DEFAULT_WINDOWS_FOREGROUND_APP. Default omits both flags (native foreground
    unknown), never autodetects a PID/process, and reports never include the
    command-line PID or path identifiers. Optional verify_association=True
    appends --verify-association to opt into the sampler's separate narrow
    association provider; default omits it (association remains unknown, and
    the sampler makes no location-sensitive current-connection query).
  * AndroidMonitorConsumer starts one persistent USB-only adb shell process
    already inside the separate direct-lab app UID:
        adb -d [-s USB_SERIAL] shell run-as com.fastshare.app.directlab \
            sh -c '<quoted fixed read loop>'
    The read-only loop repeatedly prints the app-private monitor file
    files/direct-bridge/monitor.json (no writes, no app launch, no am start,
    no permissions/approval automation).  The fixed script is quoted with
    shlex.quote because adb shell joins argv with spaces.  Serial validation
    rejects wireless ip:port, mDNS *_adb-tls-connect._tcp and emulator-*
    targets; every call passes -d.

Fail-closed guard and timing:
  * Only new, strictly monotonic, non-replayed samples count.  A repeated
    identical line (Android polling the same monitor.json twice before it is
    replaced) is ignored and does NOT refresh freshness; a same-seq sample
    with different content, a lower seq, or non-increasing sampled_ms fails.
  * Hard per-sample bounds: elapsed_ms <= MAX_COLLECTION_MS (100 ms) and
    effective age <= MAX_SAMPLE_AGE_MS (500 ms).  Effective age is
        max(0, (received_host_ms - (sampled_ms + elapsed_ms) - clock_offset))
        + clock_uncertainty_ms + transport_lag_allowance_ms
    where clock_offset is calibrated once from the first accepted healthy
    sample.  The first sample's own absolute transport lag is therefore
    indistinguishable from clock offset (documented limitation); subsequent
    samples cannot hide lag because the offset is never re-anchored.
  * Combined latency metric = elapsed_ms + effective_age_ms.  The guard
    records every accepted sample's collection, age and combined latency and
    reports nearest-rank p50/p95/p99/max.  TARGET_COMBINED_P99_MS (250 ms) is
    a reported performance target (p99_within_target); it is not used to
    weaken or replace the hard per-sample bounds above.
  * An independent guard watchdog thread (separate from the consumer reader
    and from DirectWatchdog) expires startup and stale-sample deadlines even
    if the pipe/reader or supervisor collector is stuck, and invokes the
    fault callback once.  Faults never become healthy again.
  * Samples are supplemental fast health guards only: they never replace the
    full DirectWatchdog collector/preflight/restoration checks, AP identity
    baselines, authorization/lease, or bridge protocol checks.

Exit/teardown:
  Consumers and guards are closed explicitly by the owner (supervisor) after
  restoration/terminal state.  Process close is bounded (terminate, bounded
  wait, kill, bounded wait) and idempotent; Python reader threads are daemon
  threads and cannot be forcibly killed if an OS pipe read never returns.

Supervisor heartbeat contract / documented remaining limits:
  * The guard exposes accepted_count (per endpoint) and the manager exposes
    accepted_counts(); a supervisor must renew host leases only when those
    counts actually increase for both endpoints (tied to new accepted
    preservation samples, never a blind timer refresh).
  * The host does not run any CLI, does not transfer payload, does not activate
    a bridge, does not issue/alter a RoleLease, and never replaces full
    collector/preflight/AP-identity/restoration gates.
  * Android's native engine allows a 500 ms collection bound, while this host
    contract enforces the stricter 100 ms elapsed_ms hard bound.  Native
    sample freshness/staleness is still 500 ms on both platforms.
  * First-sample clock calibration cannot prove that an already-existing
    monitor.json was not stale before the guard started; it only calibrates
    host-vs-device monotonic offset once.  A pre-existing unhealthy initial
    document (for example Android sampling_missing) latches the guard fault
    closed rather than waiting; the platform baseline must already be healthy
    before the host starts the fast guard.  Subsequent new samples enforce the
    strict seq/sampled_ms monotonicity and 500 ms effective-age bound.
  * Clock uncertainty and transport lag allowances are local accounting, not
    a measurement of platform receipt time.  The platform's 500 ms active
    start/renew heartbeat deadline (issued_ms + 500 ms) remains authoritative;
    transport latency and reply acceptance are not waived.
  * A blocked OS pipe read cannot be killed in Python; close terminates the
    child and bounds its joins, leaving only a daemon reader thread if the OS
    keeps readline() blocked.
  * TARGET_COMBINED_P99_MS=250 is a reported performance target and never
    overrides the per-sample hard bounds.
"""
from __future__ import annotations

import copy
import json
import math
import os
import shlex
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from direct_android_transport import (
    ANDROID_MONITOR_REL,
    ANDROID_PACKAGE,
    USB_SERIAL_RE,
    AndroidUsbConfigError,
)
from direct_android_transport import validate_usb_serial as _validate_android_usb_serial

__all__ = [
    "ALL_SAMPLE_REASON_CODES",
    "ACTIVE_ANDROID_CHECK_KEYS",
    "ACTIVE_CHECK_KEYS_BY_ENDPOINT",
    "ACTIVE_COMMON_CHECK_KEYS",
    "ACTIVE_WINDOWS_CHECK_KEYS",
    "ANDROID_CHECK_KEYS",
    "ANDROID_MONITOR_REL",
    "ANDROID_PACKAGE",
    "ANDROID_SAMPLE_REASON_CODES",
    "COMMON_CHECK_KEYS",
    "DEFAULT_CLOCK_UNCERTAINTY_MS",
    "DEFAULT_INTERVAL_MS",
    "DEFAULT_STALE_TIMEOUT_MS",
    "DEFAULT_STARTUP_TIMEOUT_MS",
    "DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS",
    "DEFAULT_WINDOWS_FOREGROUND_APP",
    "DEFAULT_WINDOWS_MONITOR",
    "MAX_COLLECTION_MS",
    "MAX_SAMPLE_AGE_MS",
    "SAMPLE_KEYS",
    "SAMPLE_REASON_CODES",
    "SAMPLE_VERSION",
    "SAMPLE_REASON_CODES_BY_ENDPOINT",
    "TARGET_COMBINED_P99_MS",
    "WINDOWS_CHECK_KEYS",
    "WINDOWS_SAMPLE_REASON_CODES",
    "AndroidMonitorConsumer",
    "FastMonitorError",
    "FastMonitorGuard",
    "FastMonitorManager",
    "FastMonitorPolicy",
    "FastSampleError",
    "WindowsPassiveMonitorConsumer",
    "android_monitor_args",
    "android_monitor_script",
    "build_fast_monitor",
    "percentile_nearest_rank",
    "validate_sample",
]

SAMPLE_VERSION = 1
MAX_COLLECTION_MS = 100
MAX_SAMPLE_AGE_MS = 500
TARGET_COMBINED_P99_MS = 250
DEFAULT_CLOCK_UNCERTAINTY_MS = 10
DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS = 10
DEFAULT_STALE_TIMEOUT_MS = 500
DEFAULT_STARTUP_TIMEOUT_MS = 1000
DEFAULT_INTERVAL_MS = 50

# ANDROID_PACKAGE (com.fastshare.app.directlab), ANDROID_MONITOR_REL and
# USB_SERIAL_RE are shared with direct_android_transport.
DEFAULT_WINDOWS_MONITOR = (
    Path(__file__).resolve().parent / "wifi_direct_windows" / "bin" / "PassiveMonitor.exe"
)
DEFAULT_WINDOWS_FOREGROUND_APP = (
    Path(__file__).resolve().parent.parent / "apps" / "windows" / "ready" / "FastShare.exe"
)

DIRECT_LAB_FOREGROUND_APP = (Path(__file__).resolve().parents[1] / "apps" / "windows" / "bin-direct-file" / "FastShare.exe")

SAMPLE_KEYS = frozenset({
    "version", "endpoint", "seq", "sampled_ms", "elapsed_ms", "healthy", "reason", "checks",
})
COMMON_CHECK_KEYS = ("wifi", "vpn", "routes", "foreground", "association")
ANDROID_CHECK_KEYS = COMMON_CHECK_KEYS + ("thermal", "mobile")
WINDOWS_CHECK_KEYS = COMMON_CHECK_KEYS + ("tcp",)
CHECK_KEYS_BY_ENDPOINT = {"android": ANDROID_CHECK_KEYS, "windows": WINDOWS_CHECK_KEYS}

# Supervised lab active mode: both real native monitors publish "active"
# instead of the old UI-visibility "foreground" check. Legacy non-lab
# diagnostics keep the existing foreground shape above.
ACTIVE_COMMON_CHECK_KEYS = ("wifi", "vpn", "routes", "active", "association")
ACTIVE_ANDROID_CHECK_KEYS = ACTIVE_COMMON_CHECK_KEYS + ("thermal", "mobile")
ACTIVE_WINDOWS_CHECK_KEYS = ACTIVE_COMMON_CHECK_KEYS + ("tcp",)
ACTIVE_CHECK_KEYS_BY_ENDPOINT = {
    "android": ACTIVE_ANDROID_CHECK_KEYS,
    "windows": ACTIVE_WINDOWS_CHECK_KEYS,
}

# Fixed sample reason vocabularies, one per native producer.  The two
# platforms use different fixed code sets and the host validates the exact
# endpoint vocabulary (not a loose union):
#   * Android: WifiDirectMonitorEngine.java / WIFI-DIRECT.md (23 codes).
#   * Windows: PassiveModels.cs PassiveReasonCodes (29 codes); the C# source
#     explicitly names tools/direct_fast_monitor.py SAMPLE_REASON_CODES.
# "ok" is valid only with healthy=true; otherwise one of the endpoint's fixed
# failure codes is required (with the corresponding check false/null).
ANDROID_SAMPLE_REASON_CODES = (
    "ok",
    "sampling_missing",
    "sampling_stale",
    "collector_stalled",
    "guard_stalled",
    "host_lost",
    "evidence_timeout",
    "p2p_evidence_lost",
    "p2p_evidence_stale",
    "wifi_unknown",
    "wifi_failed",
    "vpn_unknown",
    "vpn_failed",
    "routes_unknown",
    "routes_failed",
    "active_unknown",
    "active_lost",
    "thermal_unknown",
    "thermal_exceeded",
    "mobile_unknown",
    "mobile_changed",
    "association_unknown",
    "association_changed",
)
WINDOWS_SAMPLE_REASON_CODES = (
    "ok",
    "wifi_unavailable",
    "wifi_disconnected",
    "wifi_unknown",
    "wifi_error",
    "vpn_inactive",
    "vpn_unknown",
    "vpn_error",
    "routes_missing",
    "routes_changed",
    "routes_unknown",
    "routes_error",
    "foreground_lost",
    "foreground_unknown",
    "worker_inactive",
    "worker_unknown",
    "association_lost",
    "association_unknown",
    "association_changed",
    "permission_missing",
    "permission_unknown",
    "thermal_high",
    "thermal_unknown",
    "mobile_growth",
    "mobile_unknown",
    "tcp_lost",
    "tcp_unknown",
    "probe_failed",
    "probe_timeout",
    "unsupported",
    "internal_error",
)
# Kept for compatibility and explicitly shared with Windows PassiveReasonCodes.
SAMPLE_REASON_CODES = WINDOWS_SAMPLE_REASON_CODES
SAMPLE_REASON_CODES_BY_ENDPOINT = {
    "android": ANDROID_SAMPLE_REASON_CODES,
    "windows": WINDOWS_SAMPLE_REASON_CODES,
}
ALL_SAMPLE_REASON_CODES = tuple(dict.fromkeys(ANDROID_SAMPLE_REASON_CODES + WINDOWS_SAMPLE_REASON_CODES))
_SAMPLE_REASON_SETS = {
    endpoint: frozenset(codes) for endpoint, codes in SAMPLE_REASON_CODES_BY_ENDPOINT.items()
}


class FastMonitorError(ValueError):
    """Invalid fast-monitor configuration or lifecycle error."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class FastSampleError(ValueError):
    """Structural sample schema violation (fail-closed code)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def validate_usb_serial(serial: Any) -> str:
    try:
        return _validate_android_usb_serial(serial)
    except AndroidUsbConfigError:
        raise FastMonitorError("android_usb_serial_invalid") from None


def validate_sample(
    sample: Any, *, endpoint: str | None = None, active_mode: bool = False
) -> dict:
    """Strictly validate one fast sample; raises FastSampleError(code).

    active_mode is the explicit lab schema: checks carry "active" instead of
    "foreground". There is no fallback between the two schemas.
    """
    if type(active_mode) is not bool:
        raise FastSampleError("active_mode_invalid")
    if endpoint not in (None, "android", "windows"):
        raise FastSampleError("endpoint_invalid")
    if not isinstance(sample, Mapping):
        raise FastSampleError("sample_not_object")
    if set(sample.keys()) != SAMPLE_KEYS:
        raise FastSampleError("sample_keys_invalid")
    version = sample.get("version")
    if not _is_int(version) or version != SAMPLE_VERSION:
        raise FastSampleError("version_invalid")
    sample_endpoint = sample.get("endpoint")
    if sample_endpoint not in ("android", "windows"):
        raise FastSampleError("endpoint_invalid")
    if endpoint is not None and sample_endpoint != endpoint:
        raise FastSampleError("endpoint_mismatch")
    seq = sample.get("seq")
    if not _is_int(seq) or seq <= 0:
        raise FastSampleError("seq_invalid")
    sampled_ms = sample.get("sampled_ms")
    if not _is_int(sampled_ms) or sampled_ms < 0:
        raise FastSampleError("sampled_ms_invalid")
    elapsed_ms = sample.get("elapsed_ms")
    if not _is_int(elapsed_ms) or elapsed_ms < 0:
        raise FastSampleError("elapsed_ms_invalid")
    healthy = sample.get("healthy")
    if type(healthy) is not bool:
        raise FastSampleError("healthy_invalid")
    reason = sample.get("reason")
    if not isinstance(reason, str) or reason not in _SAMPLE_REASON_SETS[sample_endpoint]:
        raise FastSampleError("reason_invalid")
    checks = sample.get("checks")
    if not isinstance(checks, Mapping):
        raise FastSampleError("checks_invalid")
    expected_keys = (
        ACTIVE_CHECK_KEYS_BY_ENDPOINT if active_mode else CHECK_KEYS_BY_ENDPOINT
    )[sample_endpoint]
    if set(checks.keys()) != set(expected_keys):
        raise FastSampleError("checks_keys_invalid")
    normalized_checks = {}
    for key in expected_keys:
        value = checks.get(key)
        if value is not None and type(value) is not bool:
            raise FastSampleError("check_value_invalid:" + key)
        normalized_checks[key] = value
    return {
        "version": SAMPLE_VERSION,
        "endpoint": sample_endpoint,
        "seq": seq,
        "sampled_ms": sampled_ms,
        "elapsed_ms": elapsed_ms,
        "healthy": healthy,
        "reason": reason,
        "checks": normalized_checks,
    }


def percentile_nearest_rank(values: list[int], percentile: int | float) -> int | float | None:
    """Deterministic nearest-rank percentile (rank = ceil(p/100 * n))."""
    if not isinstance(percentile, (int, float)) or isinstance(percentile, bool) or not (0 <= percentile <= 100):
        raise ValueError("percentile must be between 0 and 100")
    if not values:
        return None
    ordered = sorted(values)
    if percentile == 0:
        return ordered[0]
    rank = int(math.ceil((float(percentile) / 100.0) * len(ordered)))
    rank = max(1, min(len(ordered), rank))
    return ordered[rank - 1]


@dataclass(frozen=True)
class FastMonitorPolicy:
    """Allowances and guard timeouts; hard 100/500/250 ms bounds are constants."""

    clock_uncertainty_ms: int = DEFAULT_CLOCK_UNCERTAINTY_MS
    transport_lag_allowance_ms: int = DEFAULT_TRANSPORT_LAG_ALLOWANCE_MS
    stale_timeout_ms: int = DEFAULT_STALE_TIMEOUT_MS
    startup_timeout_ms: int = DEFAULT_STARTUP_TIMEOUT_MS

    def __post_init__(self) -> None:
        for name in ("clock_uncertainty_ms", "transport_lag_allowance_ms"):
            value = getattr(self, name)
            if not _is_int(value) or value < 0:
                raise FastMonitorError("policy_invalid:" + name)
        for name in ("stale_timeout_ms", "startup_timeout_ms"):
            value = getattr(self, name)
            if not _is_int(value) or value <= 0:
                raise FastMonitorError("policy_invalid:" + name)
        if self.clock_uncertainty_ms + self.transport_lag_allowance_ms >= MAX_SAMPLE_AGE_MS:
            raise FastMonitorError("policy_invalid:allowances_exhaust_max_age")


def _default_host_clock_ms() -> int:
    return int(time.monotonic() * 1000.0)


class FastMonitorGuard:
    """Fail-closed per-endpoint fast sample guard with its own watchdog thread."""

    def __init__(
        self,
        endpoint: str,
        consumer: Any,
        *,
        policy: FastMonitorPolicy | None = None,
        host_clock_ms: Callable[[], int] | None = None,
        on_fault: Callable[[str], None] | None = None,
        active_mode: bool = False,
    ) -> None:
        if endpoint not in ("android", "windows"):
            raise FastMonitorError("endpoint_invalid")
        if type(active_mode) is not bool:
            raise FastMonitorError("active_mode_invalid")
        if not all(callable(getattr(consumer, attr, None)) for attr in ("start", "close")):
            raise FastMonitorError("consumer_invalid")
        if policy is None:
            policy = FastMonitorPolicy()
        if not isinstance(policy, FastMonitorPolicy):
            raise FastMonitorError("policy_invalid")
        if host_clock_ms is not None and not callable(host_clock_ms):
            raise FastMonitorError("host_clock_invalid")
        if on_fault is not None and not callable(on_fault):
            raise FastMonitorError("fault_handler_invalid")
        self.endpoint = endpoint
        self.consumer = consumer
        self._active_mode = active_mode
        self.policy = policy
        self._host_clock = host_clock_ms or _default_host_clock_ms
        self._cond = threading.Condition(threading.RLock())
        self._on_fault = on_fault
        self._fault_delivered = False
        self._started = False
        self._closed = False
        self._stop_requested = False
        self._start_requested = False
        self._fault_reason: str | None = None
        self._fault_at_host_ms: int | None = None
        self._started_host_ms: int | None = None
        self._last_accept_host_ms: int | None = None
        self._last_seq: int | None = None
        self._last_sampled_ms: int | None = None
        self._last_canonical: str | None = None
        self._clock_offset_ms: int | None = None
        self._samples_accepted = 0
        self._duplicates_ignored = 0
        self._metrics: list[dict] = []
        self._watchdog_thread: threading.Thread | None = None

    def calibrate(self, read_tick, resolution_ms, attempts=12):
        """Bound host minus device offset independently of the first status.

        Each clock read occurred inside the host round trip. Intersect the
        resulting intervals, accounting for tick truncation on both ends.
        """
        if not _is_int(resolution_ms) or not 1 <= resolution_ms <= 20 or not 1 <= attempts <= 32:
            raise FastMonitorError("clock_parameters_invalid")
        low = high = None
        for _ in range(attempts):
            before = self._host_clock()
            tick = read_tick()
            after = self._host_clock()
            if not _is_int(tick) or tick <= 0 or after < before:
                raise FastMonitorError("clock_read_invalid")
            a, b = before - tick - resolution_ms, after - tick + 1
            low = a if low is None else max(low, a)
            high = b if high is None else min(high, b)
        if high < low or high-low > 2*self.policy.clock_uncertainty_ms:
            raise FastMonitorError("clock_uncertain")
        with self._cond:
            if self._started or self._closed or self._clock_offset_ms is not None:
                raise FastMonitorError("clock_already_set")
            self._clock_offset_ms = (high+low)//2

    # -- fault plumbing -----------------------------------------------------

    def set_fault_handler(self, handler: Callable[[str], None] | None) -> None:
        if handler is not None and not callable(handler):
            raise FastMonitorError("fault_handler_invalid")
        deliver: str | None = None
        with self._cond:
            self._on_fault = handler
            if handler is not None and self._fault_reason is not None and not self._fault_delivered:
                self._fault_delivered = True
                deliver = self._fault_reason
        if deliver is not None:
            self._invoke_fault(handler, deliver)

    @staticmethod
    def _invoke_fault(handler: Callable[[str], None] | None, reason: str) -> None:
        if handler is None:
            return
        try:
            handler(reason)
        except Exception:
            pass

    def _record_fault_locked(self, reason: str) -> tuple[Callable[[str], None] | None, str]:
        if self._fault_reason is None:
            self._fault_reason = reason
            self._fault_at_host_ms = self._host_clock()
            if self._on_fault is not None:
                self._fault_delivered = True
                callback = self._on_fault
            else:
                callback = None
            self._cond.notify_all()
            return callback, reason
        return None, self._fault_reason

    def _report_fault(self, reason: str) -> None:
        callback: Callable[[str], None] | None = None
        actual = reason
        with self._cond:
            if self._stop_requested or self._closed or self._fault_reason is not None:
                return
            if not _nonempty_str(reason):
                reason = "internal_error"
            callback, actual = self._record_fault_locked(reason)
        if callback is not None:
            self._invoke_fault(callback, actual)

    def _on_consumer_fault(self, reason: str) -> None:
        self._report_fault(reason if _nonempty_str(reason) else "internal_error")

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        with self._cond:
            if self._closed:
                raise FastMonitorError("guard_closed")
            if self._started:
                return
            self._started = True
            self._start_requested = True
            self._stop_requested = False
            self._started_host_ms = self._host_clock()
            watchdog = threading.Thread(
                target=self._watchdog_main,
                name="direct-fast-guard-" + self.endpoint,
                daemon=True,
            )
            self._watchdog_thread = watchdog
        watchdog.start()
        try:
            self.consumer.start(self._on_emit, self._on_consumer_fault)
        except Exception as exc:
            self._report_fault("consumer_start_failed:" + type(exc).__name__)

    def close(self) -> None:
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._stop_requested = True
            self._cond.notify_all()
            watchdog = self._watchdog_thread
        try:
            self.consumer.close()
        except Exception:
            pass
        if watchdog is not None and watchdog is not threading.current_thread():
            watchdog.join(timeout=1.0)
        with self._cond:
            self._cond.notify_all()

    stop = close

    # -- sample processing --------------------------------------------------

    def _on_emit(self, sample: Any, received_ms: int | None = None) -> None:
        now = self._host_clock() if received_ms is None else received_ms
        callback: Callable[[str], None] | None = None
        failure_reason: str | None = None
        with self._cond:
            if self._stop_requested or self._closed or self._fault_reason is not None:
                return
            if not _is_int(now) or now < 0:
                callback, failure_reason = self._record_fault_locked("sample_time_invalid")
            else:
                outcome, detail = self._process_sample_locked(sample, now)
                if outcome == "fault":
                    callback, failure_reason = self._record_fault_locked(detail)
                elif outcome == "accepted":
                    self._cond.notify_all()
        if callback is not None and failure_reason is not None:
            self._invoke_fault(callback, failure_reason)

    def _process_sample_locked(self, raw: Any, received_ms: int) -> tuple[str, str | None]:
        try:
            sample = validate_sample(
                raw, endpoint=self.endpoint, active_mode=self._active_mode
            )
        except FastSampleError as exc:
            return "fault", "schema_invalid:" + exc.code
        seq = sample["seq"]
        sampled_ms = sample["sampled_ms"]
        elapsed_ms = sample["elapsed_ms"]
        healthy = sample["healthy"]
        reason = sample["reason"]
        canonical = json.dumps(sample, sort_keys=True, separators=(",", ":"))
        if self._last_seq is not None:
            if seq < self._last_seq:
                return "fault", "replay_seq_regression"
            if seq == self._last_seq:
                if canonical == self._last_canonical:
                    # Identical poll echo of the current sample: not new, does
                    # not refresh freshness and is not counted as accepted.
                    self._duplicates_ignored += 1
                    return "duplicate", None
                return "fault", "replay_same_seq_mismatch"
            if sampled_ms <= self._last_sampled_ms:
                return "fault", "sampled_ms_not_monotonic"
        # A terminal unhealthy sample is never a positive observation. Report
        # its fixed native failure reason before elapsed/age bounds so a cold
        # baseline failure reason is not hidden by collection_too_slow or stale.
        if healthy is not True:
            if reason == "ok":
                return "fault", "healthy_reason_invalid:ok"
            return "fault", "sample_unhealthy:" + reason
        if elapsed_ms > MAX_COLLECTION_MS:
            return "fault", "collection_too_slow"
        completion_ms = sampled_ms + elapsed_ms
        offset = self._clock_offset_ms
        if offset is None:
            raw_age = 0
        else:
            raw_age = received_ms - completion_ms - offset
            if raw_age < -(self.policy.clock_uncertainty_ms + self.policy.transport_lag_allowance_ms):
                return "fault", "sample_time_inconsistent"
        transport_age = max(0, raw_age)
        effective_age = (
            transport_age
            + self.policy.clock_uncertainty_ms
            + self.policy.transport_lag_allowance_ms
        )
        if effective_age > MAX_SAMPLE_AGE_MS:
            return "fault", "sample_stale"
        if reason != "ok":
            return "fault", "healthy_reason_invalid:" + reason
        check_keys = (
            ACTIVE_CHECK_KEYS_BY_ENDPOINT if self._active_mode else CHECK_KEYS_BY_ENDPOINT
        )[self.endpoint]
        for name in check_keys:
            value = sample["checks"][name]
            if self._active_mode and name == "active":
                if value is False:
                    return "fault", "worker_inactive"
                if value is None:
                    return "fault", "worker_unknown"
                continue
            if value is False:
                return "fault", "check_failed:" + name
            if value is None:
                return "fault", "check_unknown:" + name
        # Commit the first accepted healthy sample and calibrate the clock
        # offset once; the offset is never re-anchored afterwards.
        if offset is None:
            self._clock_offset_ms = received_ms - completion_ms
        self._last_seq = seq
        self._last_sampled_ms = sampled_ms
        self._last_canonical = canonical
        self._last_accept_host_ms = received_ms
        self._samples_accepted += 1
        self._metrics.append({
            "seq": seq,
            "collection_ms": elapsed_ms,
            "transport_age_ms": transport_age,
            "effective_age_ms": effective_age,
            "combined_ms": elapsed_ms + effective_age,
        })
        return "accepted", None

    # -- independent watchdog thread ---------------------------------------

    def _watchdog_main(self) -> None:
        callback: Callable[[str], None] | None = None
        reason: str | None = None
        with self._cond:
            while not self._stop_requested and not self._closed and self._fault_reason is None:
                now = self._host_clock()
                if self._last_accept_host_ms is None:
                    deadline = (self._started_host_ms or now) + self.policy.startup_timeout_ms
                    candidate = "startup_timeout"
                else:
                    deadline = self._last_accept_host_ms + self.policy.stale_timeout_ms
                    candidate = "sample_timeout"
                if now >= deadline:
                    callback, reason = self._record_fault_locked(candidate)
                    break
                wait_s = max(0.001, (deadline - now) / 1000.0)
                self._cond.wait(timeout=wait_s)
        if callback is not None and reason is not None:
            self._invoke_fault(callback, reason)

    # -- reporting ----------------------------------------------------------

    @property
    def active_mode(self) -> bool:
        return self._active_mode

    @property
    def ready(self) -> bool:
        with self._cond:
            return not self._closed and self._fault_reason is None and self._samples_accepted >= 1

    @property
    def healthy(self) -> bool:
        with self._cond:
            return (
                self._started
                and not self._closed
                and self._fault_reason is None
                and self._samples_accepted >= 1
            )

    @property
    def failure_reason(self) -> str | None:
        with self._cond:
            return self._fault_reason

    @property
    def accepted_count(self) -> int:
        """Monotonic count of new accepted healthy preservation samples."""
        with self._cond:
            return self._samples_accepted

    def wait_ready(self, timeout_s: float | None = None) -> bool:
        deadline = None if timeout_s is None else time.monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            while True:
                if self._fault_reason is not None:
                    return False
                if self._closed or self._stop_requested:
                    return False
                if self._samples_accepted >= 1:
                    return True
                if deadline is None:
                    self._cond.wait(timeout=0.05)
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(timeout=min(remaining, 0.05))

    def wait_for_next_sample(self, sequence, timeout_s):
        """Wait only for a duplicate to advance; never wait through a fault."""
        with self._cond:
            def changed():
                current = self.current_sample()
                return current is None or current[0] != sequence
            if not self._cond.wait_for(changed, timeout=timeout_s):
                return None
            return self.current_sample()

    def current_sample(self):
        """Native sequence and conservative host-monotonic collection start."""
        with self._cond:
            if (self._closed or self._stop_requested or self._fault_reason is not None
                    or self._last_accept_host_ms is None or not self._metrics):
                return None
            oldest = self._last_accept_host_ms - self._metrics[-1]["combined_ms"]
            if not 0 <= self._host_clock() - oldest < MAX_SAMPLE_AGE_MS:
                return None
            return self._last_seq, oldest / 1000.0

    def _latency_report_locked(self) -> dict:
        metrics = self._metrics
        count = len(metrics)

        def summarize(field: str) -> dict:
            values = [item[field] for item in metrics]
            if not values:
                return {"p50": None, "p95": None, "p99": None, "max": None}
            return {
                "p50": percentile_nearest_rank(values, 50),
                "p95": percentile_nearest_rank(values, 95),
                "p99": percentile_nearest_rank(values, 99),
                "max": max(values),
            }

        combined = summarize("combined_ms")
        return {
            "samples": count,
            "collection_ms": summarize("collection_ms"),
            "transport_age_ms": summarize("transport_age_ms"),
            "effective_age_ms": summarize("effective_age_ms"),
            "combined_ms": combined,
            "percentile_method": "nearest-rank",
            "target_combined_p99_ms": TARGET_COMBINED_P99_MS,
            "p99_within_target": combined["p99"] is not None and combined["p99"] <= TARGET_COMBINED_P99_MS,
        }

    def report(self) -> dict:
        with self._cond:
            return {
                "endpoint": self.endpoint,
                "started": self._started,
                "closed": self._closed,
                "ready": not self._closed and self._fault_reason is None and self._samples_accepted >= 1,
                "healthy": (
                    self._started
                    and not self._closed
                    and self._fault_reason is None
                    and self._samples_accepted >= 1
                ),
                "faulted": self._fault_reason is not None,
                "failure_reason": self._fault_reason,
                "active_mode": self._active_mode,
                "samples_accepted": self._samples_accepted,
                "duplicates_ignored": self._duplicates_ignored,
                "last_seq": self._last_seq,
                "last_sampled_ms": self._last_sampled_ms,
                "clock_offset_ms": self._clock_offset_ms,
                "policy": asdict(self.policy),
                "limits": {
                    "max_collection_ms": MAX_COLLECTION_MS,
                    "max_sample_age_ms": MAX_SAMPLE_AGE_MS,
                    "target_combined_p99_ms": TARGET_COMBINED_P99_MS,
                },
                "latency": self._latency_report_locked(),
            }


# ---------------------------------------------------------------------------
# Persistent native sample consumers
# ---------------------------------------------------------------------------


def _resolve_host_clock(host_clock_ms: Callable[[], int] | None) -> Callable[[], int]:
    if host_clock_ms is None:
        return _default_host_clock_ms
    if not callable(host_clock_ms):
        raise FastMonitorError("host_clock_invalid")
    return host_clock_ms


class _ProcessLineConsumer:
    """Shared persistent-process JSON-lines reader (private helper)."""

    endpoint = ""

    def __init__(
        self,
        *,
        popen_factory: Callable[..., Any] | None,
        host_clock_ms: Callable[[], int] | None,
        using_default_popen: bool,
    ) -> None:
        self._popen_factory = popen_factory
        self._host_clock = _resolve_host_clock(host_clock_ms)
        self._using_default_popen = using_default_popen
        self._lock = threading.RLock()
        self._process: Any = None
        self._reader_thread: threading.Thread | None = None
        self._started = False
        self._closed = False
        self._stop_requested = False
        self._emit: Callable[[Any, int], None] | None = None
        self._fault: Callable[[str], None] | None = None

    @property
    def args(self) -> list[str]:
        raise NotImplementedError

    def _popen_kwargs(self) -> dict:
        return {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "text": True,
            "encoding": "utf-8",
            "errors": "strict",
            "bufsize": 1,
            "shell": False,
        }

    def _cwd(self) -> str | None:
        return None

    def _missing_default(self) -> bool:
        return False

    def _call_fault(self, reason: str) -> None:
        callback = self._fault
        if callback is not None:
            callback(reason)

    def _call_emit(self, sample: Any, received_ms: int) -> None:
        callback = self._emit
        if callback is not None:
            callback(sample, received_ms)

    def start(self, emit: Callable[[Any, int], None], fault: Callable[[str], None]) -> None:
        with self._lock:
            if self._closed:
                raise FastMonitorError("consumer_closed")
            if self._started:
                return
            self._started = True
            self._stop_requested = False
            self._emit = emit
            self._fault = fault
        if self._using_default_popen and self._missing_default():
            self._call_fault("start_failed")
            return
        kwargs = self._popen_kwargs()
        cwd = self._cwd()
        if cwd is not None:
            kwargs["cwd"] = cwd
        try:
            process = self._popen_factory(self.args, **kwargs)
        except OSError:
            self._call_fault("start_failed")
            return
        except Exception:
            self._call_fault("start_failed")
            return
        if process is None:
            self._call_fault("start_failed")
            return
        with self._lock:
            if self._closed:
                # Closed concurrently during start: tear down the fresh process.
                self._bounded_close_process(process)
                return
            self._process = process
            reader = threading.Thread(
                target=self._reader_main,
                args=(process,),
                name="direct-fast-%s-reader" % self.endpoint,
                daemon=True,
            )
            self._reader_thread = reader
        reader.start()

    def _reader_main(self, process: Any) -> None:
        try:
            stdout = process.stdout
            while True:
                line = stdout.readline()
                if line is None or line == "":
                    break
                if self._stop_requested or self._closed:
                    return
                text = line.strip()
                if not text:
                    continue
                received_ms = self._host_clock()
                try:
                    sample = json.loads(text)
                except (json.JSONDecodeError, ValueError):
                    self._call_fault("malformed_sample")
                    return
                self._call_emit(sample, received_ms)
        except Exception:
            if not self._stop_requested and not self._closed:
                self._call_fault("transport_error")
            return
        if not self._stop_requested and not self._closed:
            # Unexpected EOF / process loss while the guard still needs samples.
            self._call_fault("host_lost")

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
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_requested = True
            process = self._process
            reader = self._reader_thread
            self._process = None
            self._reader_thread = None
        if process is not None:
            self._bounded_close_process(process)
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=0.5)


def _windows_foreground_selection_args(
    foreground_pid: int | None,
    foreground_app_path: str | Path | None,
) -> list[str]:
    if foreground_pid is None and foreground_app_path is None:
        return []
    if foreground_pid is None or foreground_app_path is None:
        raise FastMonitorError("windows_foreground_selection_incomplete")
    if not _is_int(foreground_pid) or foreground_pid <= 0 or foreground_pid > 0xFFFFFFFF:
        raise FastMonitorError("windows_foreground_pid_invalid")
    if not isinstance(foreground_app_path, (str, Path)):
        raise FastMonitorError("windows_foreground_app_path_invalid")
    if isinstance(foreground_app_path, str) and foreground_app_path.strip() == "":
        raise FastMonitorError("windows_foreground_app_path_invalid")
    try:
        candidate = Path(foreground_app_path)
        if not candidate.is_absolute():
            raise FastMonitorError("windows_foreground_app_path_invalid")
        actual = os.path.normcase(os.path.normpath(str(candidate)))
        expected_path = DEFAULT_WINDOWS_FOREGROUND_APP
        expected = os.path.normcase(os.path.normpath(str(expected_path)))
    except FastMonitorError:
        raise
    except (TypeError, ValueError, OSError):
        raise FastMonitorError("windows_foreground_app_path_invalid")
    if actual not in (expected, os.path.normcase(os.path.normpath(str(DIRECT_LAB_FOREGROUND_APP)))):
        raise FastMonitorError("windows_foreground_app_path_invalid")
    return [
        "--foreground-pid",
        str(foreground_pid),
        "--foreground-app-path",
        str(candidate),
    ]


class WindowsPassiveMonitorConsumer(_ProcessLineConsumer):
    """Persistent Windows PassiveMonitor.exe stdout JSON-lines consumer.

    Foreground ownership selection is opt-in: both foreground_pid and the exact
    DEFAULT_WINDOWS_FOREGROUND_APP path must be supplied explicitly. There is no
    PID/process autodetection and neither identifier is emitted in reports.
    """

    endpoint = "windows"

    def __init__(
        self,
        *,
        samples: int = 2000,
        interval_ms: int = DEFAULT_INTERVAL_MS,
        exe_path: str | Path | None = None,
        foreground_pid: int | None = None,
        foreground_app_path: str | Path | None = None,
        verify_association: bool = False,
        popen_factory: Callable[..., Any] | None = None,
        host_clock_ms: Callable[[], int] | None = None,
    ) -> None:
        if not _is_int(samples) or samples <= 0 or samples > 10_000_000:
            raise FastMonitorError("samples_invalid")
        if not _is_int(interval_ms) or not (1 <= interval_ms <= 1000):
            raise FastMonitorError("interval_ms_invalid")
        if type(verify_association) is not bool:
            raise FastMonitorError("verify_association_invalid")
        if popen_factory is not None and not callable(popen_factory):
            raise FastMonitorError("popen_factory_invalid")
        path = Path(exe_path) if exe_path is not None else DEFAULT_WINDOWS_MONITOR
        if not str(path):
            raise FastMonitorError("windows_monitor_path_invalid")
        foreground_args = _windows_foreground_selection_args(foreground_pid, foreground_app_path)
        self._exe_path = path
        self._args = [
            str(path),
            "--samples",
            str(samples),
            "--interval-ms",
            str(interval_ms),
        ] + foreground_args
        if verify_association:
            self._args.append("--verify-association")
        super().__init__(
            popen_factory=popen_factory or subprocess.Popen,
            host_clock_ms=host_clock_ms,
            using_default_popen=popen_factory is None,
        )

    @property
    def args(self) -> list[str]:
        return list(self._args)

    def _missing_default(self) -> bool:
        return not self._exe_path.is_file()

    def _cwd(self) -> str | None:
        return str(self._exe_path.parent)


def android_monitor_script(interval_ms: int = DEFAULT_INTERVAL_MS) -> str:
    """Fixed read-only remote loop printing monitor.json periodically.

    The loop runs once inside run-as com.fastshare.app.directlab (see
    android_monitor_args); it never invokes run-as again per sample.
    """
    if not _is_int(interval_ms) or not (10 <= interval_ms <= 1000):
        raise FastMonitorError("interval_ms_invalid")
    sleep_s = "%.3f" % (interval_ms / 1000.0)
    # Android printf is a child process. Propagate its broken pipe to the
    # shell and cap the lifetime even if adbd keeps the output pipe open.
    # No single quotes inside: shlex.quote wraps the whole script as one word.
    return (
        f"n={360000 // interval_ms}; while (( n-- )); do cat " + ANDROID_MONITOR_REL
        + ' 2>/dev/null; printf "\\n" || exit 1; sleep ' + sleep_s + "; done"
    )


def android_monitor_args(
    *,
    adb_path: str = "adb",
    serial: str | None = None,
    interval_ms: int = DEFAULT_INTERVAL_MS,
) -> list[str]:
    """USB-only persistent adb run-as argv for read-only monitor.json polling."""
    if not _nonempty_str(adb_path):
        raise FastMonitorError("android_adb_path_invalid")
    args = [adb_path, "-d"]
    if serial is not None:
        validate_usb_serial(serial)
        args.extend(["-s", serial])
    script = android_monitor_script(interval_ms)
    # adb shell joins its argv with spaces; shlex.quote keeps the loop inside
    # the run-as child "sh -c" shell (one persistent target-UID process) with
    # redirection contained.
    args.extend(["shell", "run-as", ANDROID_PACKAGE, "sh", "-c", shlex.quote(script)])
    return args


class AndroidMonitorConsumer(_ProcessLineConsumer):
    """Persistent USB-only adb shell consumer for app-private monitor.json."""

    endpoint = "android"

    def __init__(
        self,
        *,
        adb_path: str = "adb",
        serial: str | None = None,
        interval_ms: int = DEFAULT_INTERVAL_MS,
        builtin_read: bool = False,
        popen_factory: Callable[..., Any] | None = None,
        host_clock_ms: Callable[[], int] | None = None,
    ) -> None:
        if not _nonempty_str(adb_path):
            raise FastMonitorError("android_adb_path_invalid")
        if serial is not None:
            validate_usb_serial(serial)
        if popen_factory is not None and not callable(popen_factory):
            raise FastMonitorError("popen_factory_invalid")
        self._args = android_monitor_args(adb_path=adb_path, serial=serial, interval_ms=interval_ms)
        if builtin_read:
            # Android writes one compact JSON object, without a trailing LF.
            # Reset v each iteration so missing files never replay old data.
            script = (f'n={360000 // interval_ms}; while (( n-- )); do v=""; IFS= read -r v < ' + ANDROID_MONITOR_REL
                      + '; printf "%%s\\n" "$v" || exit 1; sleep %.3f; done' % (interval_ms / 1000.0))
            self._args[-1] = shlex.quote(script)
        super().__init__(
            popen_factory=popen_factory or subprocess.Popen,
            host_clock_ms=host_clock_ms,
            using_default_popen=popen_factory is None,
        )

    @property
    def args(self) -> list[str]:
        return list(self._args)

    def _missing_default(self) -> bool:
        return False


# ---------------------------------------------------------------------------
# Multi-endpoint manager and platform helper
# ---------------------------------------------------------------------------


class FastMonitorManager:
    """Owns the android+windows fast guards; aggregates faults once."""

    def __init__(self, guards: Mapping[str, FastMonitorGuard]) -> None:
        if not isinstance(guards, Mapping) or not all(name in guards for name in ("android", "windows")):
            raise FastMonitorError("fast_monitor_guards_required")
        normalized: dict[str, FastMonitorGuard] = {}
        for name in ("android", "windows"):
            guard = guards[name]
            if not isinstance(guard, FastMonitorGuard) or guard.endpoint != name:
                raise FastMonitorError("fast_monitor_guard_invalid:" + name)
            normalized[name] = guard
        self.guards = normalized
        self._cond = threading.Condition(threading.RLock())
        self._on_fault: Callable[[str], None] | None = None
        self._failure_reason: str | None = None
        self._fault_delivered = False
        self._started = False
        self._closed = False
        for name in ("android", "windows"):
            normalized[name].set_fault_handler(
                lambda reason, _name=name: self._on_guard_fault(_name, reason)
            )

    def bind_fault_handler(self, handler: Callable[[str], None] | None) -> None:
        if handler is not None and not callable(handler):
            raise FastMonitorError("fault_handler_invalid")
        deliver: str | None = None
        with self._cond:
            self._on_fault = handler
            if handler is not None and self._failure_reason is not None and not self._fault_delivered:
                self._fault_delivered = True
                deliver = self._failure_reason
        if deliver is not None:
            self._invoke_fault(handler, deliver)

    @staticmethod
    def _invoke_fault(handler: Callable[[str], None], reason: str) -> None:
        try:
            handler(reason)
        except Exception:
            pass

    def _on_guard_fault(self, endpoint: str, reason: str) -> None:
        callback = None
        failure = None
        with self._cond:
            if self._failure_reason is None:
                self._failure_reason = endpoint + ":" + reason
                failure = self._failure_reason
                if self._on_fault is not None and not self._fault_delivered:
                    self._fault_delivered = True
                    callback = self._on_fault
            self._cond.notify_all()
        if callback is not None and failure is not None:
            self._invoke_fault(callback, failure)

    def start(self) -> None:
        with self._cond:
            if self._closed:
                raise FastMonitorError("fast_monitor_closed")
            if self._started:
                return
            self._started = True
        for name in ("android", "windows"):
            try:
                self.guards[name].start()
            except Exception as exc:
                self._on_guard_fault(name, "start_failed:" + type(exc).__name__)

    @property
    def active_mode(self) -> bool:
        return all(guard.active_mode for guard in self.guards.values())

    @property
    def started(self) -> bool:
        with self._cond:
            return self._started

    @property
    def closed(self) -> bool:
        with self._cond:
            return self._closed

    @property
    def failure_reason(self) -> str | None:
        with self._cond:
            return self._failure_reason

    @property
    def ready(self) -> bool:
        with self._cond:
            if self._closed or self._failure_reason is not None:
                return False
        return all(guard.ready for guard in self.guards.values())

    @property
    def healthy(self) -> bool:
        with self._cond:
            if self._closed or self._failure_reason is not None:
                return False
        return all(guard.healthy for guard in self.guards.values())

    def accepted_counts(self) -> dict[str, int]:
        """Per-endpoint counts of new accepted preservation samples.

        Supervisors use monotonic increases of these counts (never a timer) to
        tie host lease renewals to actual newly accepted preservation samples.
        """
        return {name: self.guards[name].accepted_count for name in ("android", "windows")}

    def wait_ready(self, timeout_s: float | None = None) -> bool:
        deadline = None if timeout_s is None else time.monotonic() + max(0.0, float(timeout_s))
        while True:
            if self.failure_reason is not None:
                return False
            if self.ready:
                return True
            if self.closed:
                return False
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(0.002)

    def close(self) -> None:
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._cond.notify_all()
        for name in ("windows", "android"):
            try:
                self.guards[name].close()
            except Exception:
                pass

    def report(self) -> dict:
        endpoints = {name: self.guards[name].report() for name in ("android", "windows")}
        with self._cond:
            started = self._started
            closed = self._closed
            failure = self._failure_reason
        return {
            "configured": True,
            "active_mode": all(guard.active_mode for guard in self.guards.values()),
            "started": started,
            "closed": closed,
            "ready": all(item["ready"] for item in endpoints.values()) and failure is None,
            "healthy": started and not closed and failure is None and all(item["healthy"] for item in endpoints.values()),
            "failure_reason": failure,
            "target_combined_p99_ms": TARGET_COMBINED_P99_MS,
            "p99_within_target": {
                name: endpoints[name]["latency"]["p99_within_target"] for name in ("android", "windows")
            },
            "endpoints": endpoints,
        }


def build_fast_monitor(
    *,
    policy: FastMonitorPolicy | None = None,
    android_serial: str | None = None,
    adb_path: str = "adb",
    interval_ms: int = DEFAULT_INTERVAL_MS,
    windows_samples: int = 2000,
    windows_policy: FastMonitorPolicy | None = None,
    windows_interval_ms: int = DEFAULT_INTERVAL_MS,
    windows_monitor_path: str | Path | None = None,
    windows_foreground_pid: int | None = None,
    windows_foreground_app_path: str | Path | None = None,
    windows_verify_association: bool = False,
    active_mode: bool = False,
    android_builtin_read: bool = False,
    android_popen_factory: Callable[..., Any] | None = None,
    windows_popen_factory: Callable[..., Any] | None = None,
    host_clock_ms: Callable[[], int] | None = None,
) -> FastMonitorManager:
    """Build the real two-endpoint fast monitor (passive consumers only)."""
    if type(active_mode) is not bool:
        raise FastMonitorError("active_mode_invalid")
    if policy is None:
        policy = FastMonitorPolicy()
    android_guard = FastMonitorGuard(
        "android",
        AndroidMonitorConsumer(
            adb_path=adb_path,
            serial=android_serial,
            interval_ms=interval_ms,
            popen_factory=android_popen_factory,
            builtin_read=android_builtin_read,
            host_clock_ms=host_clock_ms,
        ),
        policy=policy,
        host_clock_ms=host_clock_ms,
        active_mode=active_mode,
    )
    windows_guard = FastMonitorGuard(
        "windows",
        WindowsPassiveMonitorConsumer(
            samples=windows_samples,
            interval_ms=windows_interval_ms,
            exe_path=windows_monitor_path,
            foreground_pid=windows_foreground_pid,
            foreground_app_path=windows_foreground_app_path,
            verify_association=windows_verify_association,
            popen_factory=windows_popen_factory,
            host_clock_ms=host_clock_ms,
        ),
        policy=windows_policy or policy,
        host_clock_ms=host_clock_ms,
        active_mode=active_mode,
    )
    return FastMonitorManager({"android": android_guard, "windows": windows_guard})
