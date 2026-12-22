"""One-shot guarded Direct lab trial composition (library only, no CLI).

This module is offline-safe at import time: it defines classes/functions only,
starts no process, opens no socket, touches no device and creates no ledger.
A trusted caller explicitly constructs the trial with already-started resources
and invokes run_direct_lab_trial(...) / DirectLabTrial.run() once.

Composition (all resources are supplied by the caller; nothing is issued,
granted, armed, discovered, provisioned or replaced here):
  * calibrated, started FastMonitorManager and previously warmed, started
    PreservationLiveProvider (the same two objects are used for qualification,
    supervisor fast monitoring and live preservation collection throughout);
  * externally supplied actual liveness observer and actual restoration
    observer bound to that provider (no fallback liveness authorization);
  * external single-use RoleLease and matching BridgeAuthorization for
    automatic-band Android GO (B1-C) or Windows GO (B1-D);
  * user-provided FileConsent, explicit OS selection callable, explicit
    Windows foreground app PID/path, USB Android serial and lab base.apk path,
    and an existing private Ledger (never created or provisioned here);
  * optional BridgePolicy/WatchdogPolicy objects used unchanged.

Restoration integration:
  * prepare_baseline() is called once before dispatch and must return True;
  * start() is called once after qualification and before dispatch;
  * a thin live_collector wrapper invokes mark_cleanup_complete() exactly once
    on the first "restoration" phase. DirectWatchdog only calls that phase after
    both bridge cleanup steps verified, and the wrapper also checks the live
    watchdog state when available. It then waits a bounded time, derived from
    the unchanged watchdog policy collector timeout, for a fresh post-cleanup
    observer sample before delegating to provider("restoration").
  * Missing observers/lifecycle methods, failed baseline/boundary, unknown
    qualification, timeout or unverified cleanup/restoration fail closed.

Qualification gate:
  direct_qualification.assess(manager, provider) is called with exactly those
  two objects. Because its API is not finalized, success is decided by an
  explicit strict predicate (qualification_report_ok) that accepts only the
  known "direct-qualification/1" report shape with ok/qualified True, no
  failures, 100 pairs/observations, all failure counters zero and bounded
  timing values. Missing, None, unexpected or unknown fields are rejected.
"""
from __future__ import annotations

import math
import os
import re
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Callable

import direct_qualification
from direct_android_transport import ANDROID_PACKAGE
from direct_bridge import (
    AndroidRunAsBridgeTransport,
    BridgeAuthorization,
    BridgePolicy,
    DirectBridgeSupervisor,
    WindowsDirectBridgeTransport,
    default_watchdog_policy,
    validate_usb_serial,
)
from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP, FastMonitorManager
from direct_file_live import LiveFile, peer_reference
from direct_file_session import FileConsent, Stop, expected_selection
from direct_java_mailbox import (
    AndroidJavaFileMailboxSession,
    AndroidJavaRadioMailboxSession,
    validate_lab_apk_path,
)
from direct_ledger import Ledger
from direct_preservation_live import PreservationLiveProvider
from direct_watchdog import LEASE_SCOPE, ROLE_ANDROID_GO, ROLE_WINDOWS_GO, STAGE_BY_ROLE, RoleLease, WatchdogPolicy

__all__ = [
    "DirectLabTrial",
    "LabTrialError",
    "SCHEMA",
    "qualification_report_ok",
    "run_direct_lab_trial",
]

SCHEMA = "direct-lab-trial/1"
ALLOWED_CONFIG = "B1-C"
ALLOWED_ROLE = ROLE_ANDROID_GO
MAX_FOREGROUND_PID = 0xFFFFFFFF
MAX_CONSENT_WINDOW_S = 180.0
RESTORATION_WAIT_MARGIN_S = 0.03

_QUALIFICATION_TOP_KEYS = frozenset({
    "schema", "ok", "qualified", "failure", "failure_reason", "failures",
    "pairs", "provider_observations", "p99_ms", "max_ms", "max_collection_ms",
    "collection_ms", "counts", "timings", "limits",
})
_QUALIFICATION_COUNT_KEYS = frozenset({
    "required_pairs", "provider_calls", "provider_observations",
    "invalid_samples", "stale_samples", "duplicate_samples",
    "collection_exceeded", "watchdog_failures", "wifi_validation_failures",
    "location_failures", "timeouts", "poll_iterations", "pairs", "guard_pairs",
    "reconciled", "android_pairs", "windows_pairs", "failures",
})
_QUALIFICATION_ZERO_COUNTS = (
    "invalid_samples", "stale_samples", "duplicate_samples",
    "collection_exceeded", "watchdog_failures", "wifi_validation_failures",
    "location_failures", "timeouts", "failures",
)
_QUALIFICATION_LIMITS = {
    "pairs": 100,
    "pair_age_p99_ms": 250,
    "pair_age_max_ms_exclusive": 500,
    "collection_max_ms": 100,
    "provider_age_max_ms_exclusive": 500,
}

# Fixed, non-sensitive operator error vocabulary.  The final code must match
# direct_lab_run's _SAFE_CODE_RE and 120-character bound and direct_desktop's
# 128-character "ERROR " line bound.
_TRIAL_CODE_RE = re.compile(r"[a-z][a-z0-9_]*(?::[a-z0-9_]+){0,4}")
_MAX_TRIAL_CODE_LEN = 120
_QUALIFICATION_ERROR_PREFIX = "qualification_failed:"
_ENDPOINTS = ("android", "windows")

# Every failure token direct_qualification.assess can emit (before the optional
# endpoint suffix and the bounded "pairs_N" suffix added by the launcher).
_QUALIFICATION_BARE_FAILURES = frozenset({
    "timeout_invalid",
    "manager_closed", "manager_invalid", "manager_not_started", "manager_failed",
    "manager_unhealthy", "manager_not_ready",
    "provider_invalid", "provider_not_started", "provider_closed", "provider_not_warmed",
    "guard_report_invalid",
    "wifi_validation_unavailable", "wifi_validation_invalid", "wifi_not_validated",
    "monitor_not_active", "worker_inactive", "worker_unknown",
    "location_off_or_unknown",
    "observation_invalid", "observation_not_fresh", "observation_age_invalid",
    "observation_stale",
    "android_frame_invalid", "android_frame_seq_invalid", "android_frame_duplicate",
    "android_frame_seq_regression", "android_frame_collection_invalid",
    "collection_too_slow:provider",
    "preservation_checks_invalid", "baseline_invalid",
    "sample_missing", "sample_time_inconsistent", "sample_stale",
    "deadline_exceeded", "provider_timeout", "provider_error", "p99_exceeded",
    "internal_error",
})
_QUALIFICATION_ENDPOINT_FAILURES = frozenset({
    "guard_closed", "guard_not_started", "guard_invalid", "guard_failed",
    "guard_unhealthy", "guard_not_ready", "guard_not_active", "monitor_not_calibrated",
    "collection_unavailable", "collection_invalid", "collection_too_slow",
    "guard_sample_error", "sample_missing", "sample_invalid", "seq_invalid",
    "sample_time_invalid", "sample_time_inconsistent", "sample_stale",
    "seq_regression", "seq_not_advancing", "sample_time_regressed",
})
# direct_qualification reduces watchdog reasons to preservation:<check>:<base>.
_WATCHDOG_PRESERVATION_CHECKS = frozenset({
    "observation_fresh", "monitoring", "sta", "vpn", "routes", "tcp_sessions",
    "internet", "mobile", "thermal", "foreground", "activity",
    "android_permissions", "authorization", "direct_residuals",
    "trial_pairings", "unknown",
})
_WATCHDOG_PRESERVATION_REASONS = frozenset({
    "observation_not_fresh", "observation_age_invalid", "observation_stale",
    "monitoring_unknown", "monitoring_not_passive", "monitoring_not_ready",
    "monitoring_not_fresh",
    "sta_unknown", "sta_incomplete", "sta_changed",
    "vpn_unknown", "vpn_default_route_not_preserved",
    "vpn_android_app_policy_not_established",
    "routes_unknown", "routes_incomplete", "routes_default_route_absent",
    "routes_changed",
    "tcp_sessions_unknown", "tcp_sessions_not_persistent", "tcp_sessions_invalid",
    "tcp_sessions_empty", "tcp_sessions_not_established", "tcp_sessions_missing",
    "internet_unknown", "internet_failed",
    "mobile_unknown", "mobile_insufficient_samples", "mobile_counter_invalid",
    "mobile_growth_detected",
    "thermal_unknown", "thermal_limit_exceeded",
    "foreground_unknown", "foreground_not_foreground",
    "worker_inactive", "worker_unknown",
    "android_permissions_unknown", "android_permission_bypass_rejected",
    "android_permission_not_granted",
    "authorization_id_missing", "authorization_mismatch",
    "direct_residuals_unknown", "trial_direct_residual",
    "trial_pairings_unknown", "trial_pairing_residual",
    "unknown",
})
_QUALIFICATION_FAILURES = frozenset(
    _QUALIFICATION_BARE_FAILURES
    | {"preservation:internet:" + code for code in direct_qualification.PROBE_FAILURES}
    | {
        code + ":" + endpoint
        for code in _QUALIFICATION_ENDPOINT_FAILURES
        for endpoint in _ENDPOINTS
    }
    | {
        "preservation:" + check + ":" + reason
        for check in _WATCHDOG_PRESERVATION_CHECKS
        for reason in _WATCHDOG_PRESERVATION_REASONS
    }
)

# Fixed fast-monitor guard fault vocabulary.  A manager failure_reason is
# "<endpoint>:<detail>"; only exact known details are ever propagated.
_FAST_SAMPLE_REASONS = {
    "android": frozenset({
        "sampling_missing", "sampling_stale", "collector_stalled", "guard_stalled",
        "host_lost", "evidence_timeout", "p2p_evidence_lost", "p2p_evidence_stale",
        "wifi_unknown", "wifi_failed", "vpn_unknown", "vpn_failed",
        "routes_unknown", "routes_failed", "active_unknown", "active_lost",
        "thermal_unknown", "thermal_exceeded", "mobile_unknown", "mobile_changed",
        "association_unknown", "association_changed",
    }),
    "windows": frozenset({
        "wifi_unavailable", "wifi_disconnected", "wifi_unknown", "wifi_error",
        "vpn_inactive", "vpn_unknown", "vpn_error", "routes_missing",
        "routes_changed", "routes_unknown", "routes_error", "foreground_lost",
        "foreground_unknown", "worker_inactive", "worker_unknown",
        "association_lost", "association_unknown",
        "association_changed", "permission_missing", "permission_unknown",
        "thermal_high", "thermal_unknown", "mobile_growth", "mobile_unknown",
        "tcp_lost", "tcp_unknown", "probe_failed", "probe_timeout",
        "unsupported", "internal_error",
    }),
}
_FAST_CHECK_KEYS = {
    "android": frozenset({
        "wifi", "vpn", "routes", "foreground", "active", "association",
        "thermal", "mobile",
    }),
    "windows": frozenset({
        "wifi", "vpn", "routes", "foreground", "active", "association", "tcp",
    }),
}
_FAST_SAMPLE_ERROR_CODES = frozenset({
    "endpoint_invalid", "sample_not_object", "sample_keys_invalid",
    "version_invalid", "endpoint_mismatch", "seq_invalid", "sampled_ms_invalid",
    "elapsed_ms_invalid", "healthy_invalid", "reason_invalid", "checks_invalid",
    "checks_keys_invalid", "active_mode_invalid",
})
_FAST_SIMPLE_FAULT_DETAILS = frozenset({
    "sample_time_invalid", "sample_stale", "collection_too_slow",
    "replay_seq_regression", "replay_same_seq_mismatch",
    "sampled_ms_not_monotonic", "sample_time_inconsistent",
    "startup_timeout", "sample_timeout", "healthy_reason_invalid:ok",
    "start_failed:RuntimeError", "start_failed:OSError", "start_failed:ValueError",
    "start_failed:TypeError", "start_failed:TimeoutError",
    "start_failed:FileNotFoundError", "start_failed:PermissionError",
    "start_failed:Exception", "worker_inactive", "worker_unknown",
})
_ALL_CHECK_KEYS = frozenset().union(*_FAST_CHECK_KEYS.values())
_FAST_FAULT_DETAILS = {
    endpoint: frozenset(
        _FAST_SIMPLE_FAULT_DETAILS
        | {
            "sample_unhealthy:" + reason
            for reason in _FAST_SAMPLE_REASONS[endpoint]
        }
        | {
            "healthy_reason_invalid:" + reason
            for reason in _FAST_SAMPLE_REASONS[endpoint]
        }
        | {
            "check_failed:" + key for key in _FAST_CHECK_KEYS[endpoint]
        }
        | {
            "check_unknown:" + key for key in _FAST_CHECK_KEYS[endpoint]
        }
        | {
            "schema_invalid:" + code for code in _FAST_SAMPLE_ERROR_CODES
        }
        | {
            "schema_invalid:check_value_invalid:" + key
            for key in _ALL_CHECK_KEYS
        }
    )
    for endpoint in _ENDPOINTS
}
_MANAGER_FAILURE_REASONS = frozenset(
    endpoint + ":" + detail
    for endpoint in _ENDPOINTS
    for detail in _FAST_FAULT_DETAILS[endpoint]
)


class LabTrialError(RuntimeError):
    """Fail-closed trial precondition/verification error with a fixed code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _require(condition: Any, code: str) -> None:
    if not condition:
        raise LabTrialError(code)


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_number(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(float(value))


def _norm_path(value: Any) -> str | None:
    if not isinstance(value, (str, Path)):
        return None
    text = str(value)
    if not text.strip() or "\x00" in text:
        return None
    try:
        candidate = Path(text)
        if not candidate.is_absolute():
            return None
        return os.path.normcase(os.path.normpath(str(candidate)))
    except (TypeError, ValueError, OSError):
        return None


def _mapping_exact(value: Any, keys: frozenset[str]) -> bool:
    return isinstance(value, Mapping) and set(value.keys()) == keys


def _safe_trial_code(code: Any) -> bool:
    return (
        type(code) is str
        and len(code) <= _MAX_TRIAL_CODE_LEN
        and _TRIAL_CODE_RE.fullmatch(code) is not None
    )


def _safe_manager_failure_reason(manager: Any, endpoint: str | None = None) -> str | None:
    try:
        reason = getattr(manager, "failure_reason", None)
    except Exception:
        return None
    if type(reason) is not str or reason not in _MANAGER_FAILURE_REASONS:
        return None
    if endpoint is not None and not reason.startswith(endpoint + ":"):
        return None
    return reason


def _safe_guard_failure_detail(endpoint: str, value: Any) -> str | None:
    if type(value) is not str or value not in _FAST_FAULT_DETAILS[endpoint]:
        return None
    return value


def _matching_guard_detail(
    manager: Any, endpoint: str, guard_reason: Any = None, *, probe_report: bool = True
) -> str | None:
    observed = guard_reason
    if observed is None and probe_report:
        try:
            guards = getattr(manager, "guards", None)
            guard = guards.get(endpoint) if isinstance(guards, Mapping) else None
            report_fn = getattr(guard, "report", None)
            report = report_fn() if callable(report_fn) else None
            if isinstance(report, Mapping):
                observed = report.get("failure_reason")
        except Exception:
            observed = None
    reason = _safe_manager_failure_reason(manager, endpoint)
    if reason is not None:
        detail = reason.split(":", 1)[1]
        if observed is not None and (type(observed) is not str or observed != detail):
            return None
        return detail
    if observed is not None:
        return _safe_guard_failure_detail(endpoint, observed)
    return None


def _validation_failure_code(
    code: str,
    manager: Any,
    *,
    endpoint: str | None = None,
    guard_reason: Any = None,
) -> str:
    candidate = code
    if code == "manager_failed":
        reason = _safe_manager_failure_reason(manager)
        if reason is not None:
            candidate = code + ":" + reason
    elif code.startswith("guard_failed") and endpoint in _ENDPOINTS:
        detail = _matching_guard_detail(
            manager, endpoint, guard_reason, probe_report=False
        )
        if detail is not None:
            candidate = code + ":" + detail
    if _safe_trial_code(candidate):
        return candidate
    return code


def _compose_qualification_failure(
    base: str, *, manager: Any = None, pairs: int | None = None
) -> str:
    if base not in _QUALIFICATION_FAILURES:
        return "not_qualified"
    enriched = base
    if manager is not None:
        if base == "manager_failed":
            reason = _safe_manager_failure_reason(manager)
            if reason is not None:
                enriched = base + ":" + reason
        elif base.startswith("guard_"):
            parts = base.split(":")
            endpoint = (
                parts[1]
                if len(parts) == 2 and parts[1] in _ENDPOINTS
                else None
            )
            if endpoint is not None:
                detail = _matching_guard_detail(manager, endpoint)
                if detail is not None:
                    enriched = base + ":" + detail
            else:
                reason = _safe_manager_failure_reason(manager)
                if reason is not None:
                    enriched = base + ":" + reason
    pair_token = None if pairs is None else "pairs_" + str(pairs)
    candidates: list[str] = []
    if pair_token is not None:
        candidates.append(enriched + ":" + pair_token)
    candidates.append(enriched)
    if enriched != base:
        if pair_token is not None:
            candidates.append(base + ":" + pair_token)
        candidates.append(base)
    for candidate in candidates:
        if _safe_trial_code(_QUALIFICATION_ERROR_PREFIX + candidate):
            return candidate
    return "not_qualified"


def _negative_qualification_details(report: Mapping[str, Any]) -> tuple[str, int] | None:
    """Validate a well-formed failed assess() report and return its fixed code."""
    try:
        failure = report.get("failure")
        if type(failure) is not str or failure not in _QUALIFICATION_FAILURES:
            return None
        if report.get("failure_reason") != failure:
            return None
        failures = report.get("failures")
        if type(failures) is not list or len(failures) != 1 or failures[0] != failure:
            return None
        pairs = report.get("pairs")
        observations = report.get("provider_observations")
        if not _is_int(pairs) or not 0 <= pairs <= 100:
            return None
        if not _is_int(observations) or not 0 <= observations <= 100:
            return None

        collection = report.get("collection_ms")
        if not _mapping_exact(collection, frozenset({"android", "windows"})):
            return None
        for name in _ENDPOINTS:
            value = collection.get(name)
            if value is not None and (not _is_number(value) or float(value) < 0.0):
                return None
        present = [
            collection.get(name)
            for name in _ENDPOINTS
            if _is_number(collection.get(name))
        ]
        expected_max_collection = max(float(value) for value in present) if present else None
        max_collection = report.get("max_collection_ms")
        if expected_max_collection is None:
            if max_collection is not None:
                return None
        elif (not _is_number(max_collection)
              or float(max_collection) != expected_max_collection):
            return None

        p99 = report.get("p99_ms")
        maximum = report.get("max_ms")
        if pairs == 0:
            if p99 is not None or maximum is not None:
                return None
        elif (not _is_number(p99) or not _is_number(maximum)
              or float(p99) < 0.0 or float(maximum) < 0.0):
            return None

        counts = report.get("counts")
        if not _mapping_exact(counts, _QUALIFICATION_COUNT_KEYS):
            return None
        if not all(_is_int(value) and value >= 0 for value in counts.values()):
            return None
        if counts.get("required_pairs") != 100:
            return None
        for key in (
            "pairs", "guard_pairs", "reconciled", "android_pairs", "windows_pairs",
        ):
            if counts.get(key) != pairs:
                return None
        if counts.get("provider_observations") != observations:
            return None
        if counts.get("failures") != len(failures):
            return None
        if counts.get("provider_calls", 0) < observations:
            return None

        timings = report.get("timings")
        if not _mapping_exact(timings, frozenset({"pair_age_ms", "collection_ms"})):
            return None
        pair_age = timings.get("pair_age_ms")
        if not _mapping_exact(pair_age, frozenset({"p99", "max"})):
            return None
        if pair_age.get("p99") != p99 or pair_age.get("max") != maximum:
            return None
        timing_collection = timings.get("collection_ms")
        if not _mapping_exact(timing_collection, frozenset({"android", "windows"})):
            return None
        for name in _ENDPOINTS:
            if timing_collection.get(name) != collection.get(name):
                return None

        limits = report.get("limits")
        if not _mapping_exact(limits, frozenset(_QUALIFICATION_LIMITS)):
            return None
        for key, expected in _QUALIFICATION_LIMITS.items():
            if not _is_int(limits.get(key)) or limits.get(key) != expected:
                return None
        return failure, pairs
    except Exception:
        return None


def _qualification_failure(report: Any, manager: Any = None) -> str | None:
    """Explicit strict success predicate for the non-final assess() API."""
    try:
        if not isinstance(report, Mapping):
            return "report_invalid"
        if set(report.keys()) != _QUALIFICATION_TOP_KEYS:
            return "report_unknown_fields"
        if report.get("schema") != "direct-qualification/1":
            return "schema_unknown"
        ok = report.get("ok")
        qualified = report.get("qualified")
        if ok is False and qualified is False:
            details = _negative_qualification_details(report)
            if details is None:
                return "not_qualified"
            failure, pairs = details
            return _compose_qualification_failure(failure, manager=manager, pairs=pairs)
        if ok is not True or qualified is not True:
            return "not_qualified"
        if report.get("failure") is not None or report.get("failure_reason") is not None:
            return "failure_present"
        failures = report.get("failures")
        if type(failures) is not list or failures != []:
            return "failures_present"
        if not _is_int(report.get("pairs")) or report.get("pairs") != 100:
            return "pairs_invalid"
        if (not _is_int(report.get("provider_observations"))
                or report.get("provider_observations") != 100):
            return "provider_observations_invalid"

        p99 = report.get("p99_ms")
        maximum = report.get("max_ms")
        max_collection = report.get("max_collection_ms")
        if not _is_number(p99) or not 0.0 <= float(p99) <= 250.0:
            return "p99_invalid"
        if not _is_number(maximum) or not 0.0 <= float(maximum) < 500.0:
            return "max_age_invalid"
        if not _is_number(max_collection) or not 0.0 <= float(max_collection) <= 100.0:
            return "max_collection_invalid"

        collection = report.get("collection_ms")
        if not _mapping_exact(collection, frozenset({"android", "windows"})):
            return "collection_invalid"
        for name in ("android", "windows"):
            value = collection.get(name)
            if not _is_number(value) or not 0.0 <= float(value) <= 100.0:
                return "collection_invalid"

        counts = report.get("counts")
        if not _mapping_exact(counts, _QUALIFICATION_COUNT_KEYS):
            return "counts_unknown_fields"
        for key, expected in (
            ("required_pairs", 100), ("provider_observations", 100),
            ("pairs", 100), ("guard_pairs", 100), ("reconciled", 100),
            ("android_pairs", 100), ("windows_pairs", 100), ("failures", 0),
        ):
            if not _is_int(counts.get(key)) or counts.get(key) != expected:
                return "counts_invalid"
        for key in _QUALIFICATION_ZERO_COUNTS:
            if not _is_int(counts.get(key)) or counts.get(key) != 0:
                return "counts_failure_nonzero"
        if not _is_int(counts.get("provider_calls")) or counts["provider_calls"] < 100:
            return "counts_invalid"
        if not _is_int(counts.get("poll_iterations")) or counts["poll_iterations"] < 100:
            return "counts_invalid"

        timings = report.get("timings")
        if not _mapping_exact(timings, frozenset({"pair_age_ms", "collection_ms"})):
            return "timings_invalid"
        pair_age = timings.get("pair_age_ms")
        if not _mapping_exact(pair_age, frozenset({"p99", "max"})):
            return "timings_invalid"
        if pair_age.get("p99") != p99 or pair_age.get("max") != maximum:
            return "timings_invalid"
        timing_collection = timings.get("collection_ms")
        if not _mapping_exact(timing_collection, frozenset({"android", "windows"})):
            return "timings_invalid"
        for name in ("android", "windows"):
            if timing_collection.get(name) != collection.get(name):
                return "timings_invalid"

        limits = report.get("limits")
        if not _mapping_exact(limits, frozenset(_QUALIFICATION_LIMITS)):
            return "limits_unknown_fields"
        for key, expected in _QUALIFICATION_LIMITS.items():
            if not _is_int(limits.get(key)) or limits.get(key) != expected:
                return "limits_invalid"
        return None
    except Exception:
        return "report_invalid"


def qualification_report_ok(report: Any) -> bool:
    """Return True only for the exact known successful qualification report."""
    return _qualification_failure(report) is None


class _RestorationCollector:
    """Thin live_collector wrapper owning the one-time restoration boundary.

    All phases delegate to the same provider object.  On the first
    "restoration" phase (which DirectWatchdog invokes only after cleanup is
    verified) it invokes restoration_observer.mark_cleanup_complete() once,
    then waits at most a bounded budget derived from the unchanged watchdog
    policy collector timeout for a fresh post-cleanup observer sample.
    """

    def __init__(
        self,
        *,
        provider: PreservationLiveProvider,
        observer: Callable[..., Any],
        policy: WatchdogPolicy,
        bridge_getter: Callable[[], Any],
    ) -> None:
        self._provider = provider
        self._observer = observer
        self._policy = policy
        self._bridge_getter = bridge_getter
        self._lock = threading.Lock()
        self.boundary_calls = 0
        self.restoration_calls = 0
        self.wait_calls = 0
        self.wait_ready_result: bool | None = None
        self.wait_budget_s: float | None = None
        self.mark_result: Any = None

    def _wait_budget(self) -> float:
        provider_reserve = (
            float(getattr(self._provider, "_max_wait_s", 0.5))
            + float(getattr(self._provider, "_callback_timeout_s", 0.2))
        )
        budget = (
            float(self._policy.collector_timeout_s)
            - provider_reserve
            - RESTORATION_WAIT_MARGIN_S
        )
        return max(0.0, budget)

    def __call__(self, phase: str) -> Any:
        if phase != "restoration":
            return self._provider(phase)

        with self._lock:
            self.restoration_calls += 1
            first = self.boundary_calls == 0
            if first:
                self.boundary_calls = 1

        if first:
            bridge = self._bridge_getter()
            watchdog = getattr(bridge, "_watchdog", None) if bridge is not None else None
            if watchdog is not None:
                state = getattr(watchdog, "state", None)
                state_value = getattr(state, "value", state)
                if (state_value != "restoration"
                        or getattr(watchdog, "_cleanup_verified", None) is not True):
                    raise LabTrialError("restoration_before_cleanup_verified")
            result = self._observer.mark_cleanup_complete()
            self.mark_result = result
            if result is not True:
                raise LabTrialError("restoration_boundary_failed")
            budget = self._wait_budget()
            self.wait_budget_s = budget
            if budget > 0.0:
                self.wait_calls += 1
                ready = self._observer.wait_ready(budget)
                self.wait_ready_result = ready is True
            else:
                self.wait_ready_result = False
        return self._provider(phase)


def valid_windows_go_address(value):
    """Accept an explicit unicast P2P device address, excluding Android redaction."""
    return (type(value) is str
            and re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value) is not None
            and not (int(value[:2], 16) & 1)
            and value not in ("00:00:00:00:00:00", "02:00:00:00:00:00"))


class DirectLabTrial:
    """Single-use context manager composing one automatic-band Direct lab trial."""

    def __init__(
        self,
        *,
        manager: FastMonitorManager,
        provider: PreservationLiveProvider,
        liveness_observer: Callable[..., Any],
        restoration_observer: Callable[..., Any],
        lease: RoleLease,
        authorization: BridgeAuthorization,
        consent: FileConsent,
        ledger: Ledger,
        confirm_selection: Callable[..., Any],
        adb_path: str,
        serial: str,
        lab_apk_path: str,
        windows_peer_id: str,
        windows_go_address: str | None = None,
        windows_foreground_pid: int | None = None,
        windows_foreground_app_path: str | Path | None = None,
        warm_windows: WindowsDirectBridgeTransport | None = None,
        bridge_policy: BridgePolicy | None = None,
        watchdog_policy: WatchdogPolicy | None = None,
        cancel_event: Any = None,
    ) -> None:
        self.manager = manager
        self.provider = provider
        self._warm_windows = warm_windows
        self.liveness_observer = liveness_observer
        self.restoration_observer = restoration_observer
        self.lease = lease
        self.authorization = authorization
        self.consent = consent
        self.ledger = ledger
        self.confirm_selection = confirm_selection
        self.adb_path = adb_path
        self.serial = serial
        self.lab_apk_path = lab_apk_path
        self.windows_peer_id = windows_peer_id
        self._windows_go_address = windows_go_address
        self._config = ALLOWED_CONFIG if windows_go_address is None else "B1-D"
        self._role = ALLOWED_ROLE if windows_go_address is None else ROLE_WINDOWS_GO
        self.windows_foreground_pid = windows_foreground_pid
        self.windows_foreground_app_path = windows_foreground_app_path
        self._effective_windows_pid: int | None = None
        self.bridge_policy = bridge_policy
        self.watchdog_policy = watchdog_policy
        self.cancel_event = cancel_event

        self._used = False
        self._depth = 0
        self._cleaned = False
        self._cleanup_errors: list[str] = []
        self._transports: dict[str, Any] = {}
        self._bridge: DirectBridgeSupervisor | None = None
        self._collector: _RestorationCollector | None = None
        self._live_file: LiveFile | None = None
        self._effective_policy: WatchdogPolicy | None = None
        self._qualification: dict[str, Any] | None = None
        self._observer_prepared = False
        self._observer_started = False
        self._selection_calls = 0
        self.report: dict[str, Any] | None = None

    # -- context management / one-shot lifecycle ---------------------------

    def __enter__(self) -> "DirectLabTrial":
        self._depth += 1
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self._depth -= 1
        if self._depth <= 0:
            self._depth = 0
            self._cleanup()
            if exc_type is None and self._cleanup_errors:
                raise LabTrialError("trial_cleanup_failed")
        return False

    def _close_best_effort(self, code: str, target: Any, method: str = "close") -> None:
        if target is None:
            return
        closer = getattr(target, method, None)
        if not callable(closer):
            return
        try:
            closer()
        except Exception as exc:
            self._cleanup_errors.append(code + ":" + type(exc).__name__)

    def _cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        live = self._live_file
        if live is not None:
            channels = getattr(live, "channels", None)
            if isinstance(channels, Mapping):
                for name in ("windows", "android"):
                    self._close_best_effort("channel_close_failed:" + name, channels.get(name))
        for name in ("android", "windows"):
            self._close_best_effort("transport_close_failed:" + name, self._transports.get(name))
        self._close_best_effort("provider_close_failed", self.provider)
        self._close_best_effort("manager_close_failed", self.manager)
        self._close_best_effort("restoration_close_failed", self.restoration_observer)

    def run(self) -> dict[str, Any]:
        if self._depth <= 0:
            with self:
                return self.run()
        return self._run_once()

    # -- validation ---------------------------------------------------------

    def _validate_common_types(self) -> None:
        _require(isinstance(self.manager, FastMonitorManager), "manager_invalid")
        _require(isinstance(self.provider, PreservationLiveProvider), "provider_invalid")
        _require(isinstance(self.authorization, BridgeAuthorization), "authorization_invalid")
        _require(isinstance(self.lease, RoleLease), "lease_invalid")
        _require(isinstance(self.consent, FileConsent), "consent_invalid")
        _require(isinstance(self.ledger, Ledger), "ledger_invalid")
        _require(callable(self.confirm_selection), "selection_callback_required")
        if self.bridge_policy is not None:
            _require(isinstance(self.bridge_policy, BridgePolicy), "bridge_policy_invalid")
        if self.watchdog_policy is not None:
            _require(isinstance(self.watchdog_policy, WatchdogPolicy), "watchdog_policy_invalid")
        if self.cancel_event is not None:
            _require(callable(getattr(self.cancel_event, "is_set", None)), "cancel_event_invalid")

    def _validate_config_and_binding(self) -> None:
        now = time.monotonic()
        authorization = self.authorization
        lease = self.lease
        consent = self.consent
        if self._windows_go_address is not None:
            _require(valid_windows_go_address(self._windows_go_address), "windows_go_address_invalid")
        _require(authorization.config == self._config, "config_not_permitted")
        _require(authorization.role == self._role, "authorization_role_mismatch")
        _require(authorization.connection_only is True, "authorization_not_connection_only")
        _require(authorization.payload_permitted is False, "authorization_payload_not_permitted")
        _require(authorization.stage_c_eligible is False, "authorization_stage_c_not_eligible")
        _require(isinstance(authorization.approval_reference, str)
                 and authorization.approval_reference.strip() != "",
                 "authorization_approval_reference_missing")

        _require(lease.role == self._role, "lease_role_mismatch")
        _require(lease.scope == LEASE_SCOPE, "lease_scope_not_allowed")
        _require(lease.stage == STAGE_BY_ROLE[self._role], "lease_stage_mismatch")
        _require(lease.stage_c_eligible is False, "lease_stage_c_not_eligible")
        _require(isinstance(lease.approval_reference, str)
                 and lease.approval_reference.strip() != ""
                 and lease.approval_reference == authorization.approval_reference,
                 "approval_reference_mismatch")
        _require(isinstance(lease.lease_id, str) and lease.lease_id.strip() != "", "lease_id_missing")
        _require(isinstance(lease.issuer, str) and lease.issuer.strip() != "", "lease_issuer_missing")
        _require(lease.consumed is False, "lease_already_consumed")
        _require(lease.revoked is False, "lease_revoked")
        _require(not lease.is_expired(now) and lease.remaining_s(now) > 0.0, "lease_expired")

        _require(consent.config == self._config, "consent_config_not_permitted")
        _require(consent.port == 45000, "port_invalid")
        _require(consent.sender in ("android", "windows"), "consent_sender_invalid")
        remaining = consent.expires - now
        _require(0.0 < remaining <= MAX_CONSENT_WINDOW_S, "consent_expiry_window_invalid")

        _require(self.ledger.config == self._config, "ledger_config_mismatch")
        try:
            self.ledger.totals()
        except Exception:
            raise LabTrialError("ledger_unavailable") from None

    def _check_provider_lease(self) -> None:
        # A dynamic callback could switch leases between qualification and start.
        bound = getattr(self.provider, "_authorization_id", None)
        _require(type(bound) is str and bound == self.lease.lease_id
                 and getattr(self.provider, "_authorization_provider", None) is None,
                 "provider_lease_mismatch")

    def _validate_observers(self) -> None:
        self._check_provider_lease()
        _require(callable(self.liveness_observer), "liveness_observer_required")
        _require(callable(self.restoration_observer), "restoration_observer_required")
        for method in ("prepare_baseline", "start", "mark_cleanup_complete", "wait_ready"):
            _require(callable(getattr(self.restoration_observer, method, None)),
                     "restoration_observer_" + method + "_required")

        slot = getattr(self.provider, "_liveness_slot", None)
        _require(slot is not None and getattr(slot, "func", None) is self.liveness_observer,
                 "liveness_observer_not_bound")
        _require(getattr(self.provider, "_liveness_authorization", None) is None,
                 "liveness_fallback_not_allowed")
        _require(getattr(self.provider, "_restoration_observer", None) is self.restoration_observer,
                 "restoration_observer_not_bound")

        try:
            report = self.provider.report()
        except Exception:
            raise LabTrialError("provider_report_unavailable") from None
        _require(isinstance(report, Mapping), "provider_report_invalid")
        _require(report.get("started") is True and report.get("closed") is False,
                 "provider_not_running")
        tcp = report.get("tcp_controls")
        _require(isinstance(tcp, Mapping) and tcp.get("status") == "frozen",
                 "provider_not_warmed")
        elapsed = report.get("warmup_elapsed_ms")
        required = report.get("min_warmup_s")
        _require(_is_int(elapsed) and _is_number(required)
                 and float(elapsed) + 1e-9 >= float(required) * 1000.0,
                 "provider_not_warmed")
        callbacks = report.get("callbacks")
        _require(isinstance(callbacks, Mapping), "provider_callbacks_unverified")
        liveness_cb = callbacks.get("liveness")
        _require(isinstance(liveness_cb, Mapping) and liveness_cb.get("configured") is True,
                 "liveness_callback_not_configured")
        _require(callbacks.get("restoration_configured") is True,
                 "restoration_callback_not_configured")
        _require(getattr(self.provider, "_fast_monitor", None) is self.manager,
                 "provider_manager_mismatch")
        _require(_is_number(getattr(self.provider, "_max_wait_s", None))
                 and _is_number(getattr(self.provider, "_callback_timeout_s", None)),
                 "provider_timing_unavailable")

    def _validate_manager(self) -> None:
        manager = self.manager
        _require(manager.started is True and manager.closed is False, "manager_not_running")
        _require(
            manager.failure_reason is None,
            _validation_failure_code("manager_failed", manager),
        )
        _require(manager.healthy is True and manager.ready is True, "manager_unhealthy")
        try:
            active_mode = manager.active_mode
        except Exception:
            active_mode = None
        _require(active_mode is True, "monitor_not_active")
        guards = manager.guards
        _require(isinstance(guards, Mapping)
                 and set(guards.keys()) == {"android", "windows"},
                 "manager_guards_invalid")
        for name in ("android", "windows"):
            guard = guards[name]
            try:
                report = guard.report()
            except Exception:
                raise LabTrialError("guard_report_unavailable:" + name) from None
            _require(isinstance(report, Mapping), "guard_report_invalid:" + name)
            _require(report.get("started") is True and report.get("closed") is False,
                     "guard_not_running:" + name)
            guard_failure = _validation_failure_code(
                "guard_failed:" + name,
                manager,
                endpoint=name,
                guard_reason=report.get("failure_reason"),
            )
            _require(report.get("failure_reason") is None and report.get("faulted") is not True,
                     guard_failure)
            _require(report.get("active_mode") is True,
                     "guard_not_active:" + name)
            _require(report.get("healthy") is True and report.get("ready") is True,
                     "guard_unhealthy:" + name)
            _require(_is_int(report.get("clock_offset_ms")), "guard_not_calibrated:" + name)

    def _validate_android_binding(self) -> None:
        _require(isinstance(self.adb_path, str) and self.adb_path.strip() != ""
                 and "\x00" not in self.adb_path, "android_adb_path_invalid")
        try:
            validate_usb_serial(self.serial)
        except Exception as exc:
            raise LabTrialError(getattr(exc, "code", "android_serial_invalid")) from None
        try:
            validated_apk = validate_lab_apk_path(self.lab_apk_path)
        except Exception as exc:
            raise LabTrialError(getattr(exc, "code", "android_lab_apk_path_invalid")) from None
        _require(validated_apk == self.lab_apk_path, "android_lab_apk_path_invalid")
        _require(getattr(self.provider, "_adb_path", None) == self.adb_path,
                 "provider_adb_path_mismatch")
        _require(getattr(self.provider, "_android_serial", None) == self.serial,
                 "provider_android_serial_mismatch")
        try:
            args = self.manager.guards["android"].consumer.args
        except Exception:
            args = None
        _require(isinstance(args, (list, tuple)) and len(args) >= 4
                 and list(args[:4]) == [self.adb_path, "-d", "-s", self.serial],
                 "manager_android_selection_unverified")
        _require(ANDROID_PACKAGE in args, "manager_android_package_unverified")

    def _validate_windows_binding(self) -> None:
        expected = _norm_path(DIRECT_LAB_FOREGROUND_APP)
        _require(expected is not None, "windows_foreground_app_path_invalid")
        try:
            args = list(self.manager.guards["windows"].consumer.args)
        except Exception:
            args = None
        _require(isinstance(args, list), "manager_windows_selection_unverified")
        _require("--verify-association" in args, "manager_windows_association_unverified")
        _require("--foreground-pid" in args, "manager_windows_pid_mismatch")
        pid_index = args.index("--foreground-pid")
        _require(pid_index + 1 < len(args)
                 and isinstance(args[pid_index + 1], str)
                 and args[pid_index + 1].isdigit()
                 and str(int(args[pid_index + 1])) == args[pid_index + 1],
                 "manager_windows_pid_mismatch")
        manager_pid = int(args[pid_index + 1])
        _require(0 < manager_pid <= MAX_FOREGROUND_PID,
                 "manager_windows_pid_mismatch")
        _require("--foreground-app-path" in args, "manager_windows_app_path_mismatch")
        path_index = args.index("--foreground-app-path")
        _require(path_index + 1 < len(args)
                 and _norm_path(args[path_index + 1]) == expected,
                 "manager_windows_app_path_mismatch")
        if self.windows_foreground_pid is not None:
            supplied_pid = self.windows_foreground_pid
            _require(_is_int(supplied_pid) and 0 < supplied_pid <= MAX_FOREGROUND_PID,
                     "windows_foreground_pid_invalid")
            _require(supplied_pid == manager_pid, "manager_windows_pid_mismatch")
            _require(getattr(self.provider, "_windows_foreground_pid", None) == supplied_pid,
                     "provider_windows_pid_mismatch")
        pid = manager_pid
        if self.windows_foreground_app_path is not None:
            supplied = _norm_path(self.windows_foreground_app_path)
            _require(supplied is not None and supplied == expected,
                     "windows_foreground_app_path_invalid")
            provider_path = _norm_path(getattr(self.provider, "_windows_foreground_app_path", None))
            _require(provider_path is not None and provider_path == expected,
                     "provider_windows_app_path_mismatch")
        else:
            provider_path = getattr(self.provider, "_windows_foreground_app_path", None)
            if provider_path is not None:
                _require(_norm_path(provider_path) == expected,
                         "provider_windows_app_path_mismatch")
        self._effective_windows_pid = pid

    def _validate_selection(self) -> None:
        peer_id = self.windows_peer_id
        _require(isinstance(peer_id, str) and peer_id.strip() != ""
                 and len(peer_id) <= 512 and "\x00" not in peer_id,
                 "windows_peer_id_invalid")
        expected = peer_reference(
            self.consent.session, self._config, self.serial, peer_id
        )
        _require(self.consent.peer_reference == expected, "selection_peer_reference_mismatch")

    def _validate_static(self) -> None:
        self._validate_common_types()
        self._validate_config_and_binding()
        self._validate_observers()
        self._validate_manager()
        self._validate_android_binding()
        self._validate_windows_binding()
        self._validate_selection()
        self._effective_policy = (
            self.watchdog_policy if self.watchdog_policy is not None
            else default_watchdog_policy()
        )

    # -- composition steps --------------------------------------------------

    def _build_bridge(self) -> None:
        android = AndroidRunAsBridgeTransport(
            poll_interval_s=0.015,
            adb_path=self.adb_path, serial=self.serial, lab_apk_path=self.lab_apk_path,
        )
        self._transports["android"] = android
        if self._warm_windows is not None:
            _require(getattr(self._warm_windows, "_baseline_ready", False) is True,
                     "windows_baseline_pending")
        effective_pid = self._effective_windows_pid or self.windows_foreground_pid
        windows = self._warm_windows or WindowsDirectBridgeTransport(
            foreground_pid=effective_pid,
            foreground_app_path=DIRECT_LAB_FOREGROUND_APP,
            verify_association=True,
        )
        self._transports["windows"] = windows

        _require(isinstance(android, AndroidRunAsBridgeTransport), "android_transport_invalid")
        session = getattr(android, "_session", None)
        _require(isinstance(session, AndroidJavaRadioMailboxSession),
                 "android_radio_java_session_required")
        _require(android._clock_session is session, "android_radio_clock_not_persistent_java")
        _require(getattr(android, "_serial", None) == self.serial
                 and getattr(android, "_adb_path", None) == self.adb_path
                 and getattr(android, "_lab_apk_path", None) == self.lab_apk_path,
                 "android_radio_binding_mismatch")
        _require(getattr(session, "_mode", None) == "radio"
                 and getattr(session, "_lab_apk_path", None) == self.lab_apk_path
                 and getattr(session, "_adb_path", None) == self.adb_path
                 and getattr(session, "_serial", None) == self.serial,
                 "android_radio_java_session_unverified")
        try:
            tokens = session.process_args()
        except Exception:
            tokens = None
        _require(isinstance(tokens, list) and len(tokens) >= 7
                 and tokens[:7] == [self.adb_path, "-d", "-s", self.serial,
                                    "shell", "run-as", ANDROID_PACKAGE]
                 and "app_process" in tokens[-1]
                 and self.lab_apk_path in tokens[-1],
                 "android_radio_java_session_unverified")

        _require(isinstance(windows, WindowsDirectBridgeTransport), "windows_transport_invalid")
        try:
            host_args = list(windows._host_args)
        except Exception:
            host_args = None
        expected_path = _norm_path(DIRECT_LAB_FOREGROUND_APP)
        _require(isinstance(host_args, list)
                 and "--verify-association" in host_args
                 and "--foreground-pid" in host_args
                 and "--foreground-app-path" in host_args,
                 "windows_transport_selection_unverified")
        pid_index = host_args.index("--foreground-pid")
        path_index = host_args.index("--foreground-app-path")
        _require(pid_index + 1 < len(host_args)
                 and host_args[pid_index + 1] == str(self._effective_windows_pid),
                 "windows_transport_pid_mismatch")
        _require(path_index + 1 < len(host_args)
                 and _norm_path(host_args[path_index + 1]) == expected_path,
                 "windows_transport_app_path_mismatch")

        collector = _RestorationCollector(
            provider=self.provider,
            observer=self.restoration_observer,
            policy=self._effective_policy,
            bridge_getter=lambda: self._bridge,
        )
        self._collector = collector
        bridge = DirectBridgeSupervisor(
            config=self._config,
            authorization=self.authorization,
            lease=self.lease,
            live_collector=collector,
            transports={"android": android, "windows": windows},
            windows_peer_id=self.windows_peer_id,
            android_client_peer_mac=self._windows_go_address or "",
            bridge_policy=self.bridge_policy,
            policy=self._effective_policy,
            cancel_event=self.cancel_event,
            session_id=self.consent.session,
            fast_monitor=self.manager,
        )
        self._bridge = bridge
        _require(isinstance(bridge, DirectBridgeSupervisor), "supervisor_invalid")
        _require(bridge.config == self._config and bridge.session == self.consent.session,
                 "supervisor_binding_mismatch")
        _require(getattr(bridge, "_fast_monitor", None) is self.manager,
                 "manager_replaced")
        _require(getattr(bridge, "_live_collector", None) is collector,
                 "collector_replaced")
        _require(getattr(bridge, "_transports", {}).get("android") is android
                 and getattr(bridge, "_transports", {}).get("windows") is windows,
                 "transport_replaced")

    def _prepare_restoration_baseline(self) -> None:
        _require(self._observer_prepared is False, "restoration_baseline_already_prepared")
        self._observer_prepared = True
        try:
            prepared = self.restoration_observer.prepare_baseline()
        except Exception:
            raise LabTrialError("restoration_baseline_failed") from None
        _require(prepared is True, "restoration_baseline_unavailable")

    def _qualify(self) -> None:
        try:
            report = direct_qualification.assess(self.manager, self.provider)
        except Exception:
            raise LabTrialError("qualification_assess_failed") from None
        failure = _qualification_failure(report, manager=self.manager)
        _require(failure is None, _QUALIFICATION_ERROR_PREFIX + str(failure))
        self._qualification = report

    def _start_restoration(self) -> None:
        _require(self._observer_prepared is True, "restoration_baseline_missing")
        _require(self._observer_started is False, "restoration_already_started")
        self._observer_started = True
        try:
            result = self.restoration_observer.start()
        except Exception:
            raise LabTrialError("restoration_start_failed") from None
        _require(result is not False, "restoration_start_failed")

    def _build_live_file(self) -> None:
        calls = self._selection_calls

        def selection_wrapper(consent: Any, serial: Any, windows_peer_id: Any) -> Any:
            self._selection_calls += 1
            return self.confirm_selection(consent, serial, windows_peer_id)

        live = LiveFile(
            self._bridge,
            self.consent,
            self.ledger,
            serial=self.serial,
            adb_path=self.adb_path,
            confirm_selection=selection_wrapper,
        )
        self._live_file = live
        _require(self._selection_calls == calls + 1, "selection_callback_not_verified")
        _require(live.bridge is self._bridge and live.consent is self.consent,
                 "live_file_binding_mismatch")

        channels = getattr(live, "channels", None)
        _require(isinstance(channels, Mapping), "live_channels_missing")
        android_channel = channels.get("android")
        _require(android_channel is not None, "live_android_channel_missing")
        file_clock = getattr(android_channel, "clock", None)
        file_pipe = getattr(android_channel, "pipe", None)
        _require(file_clock is not None and file_clock is file_pipe
                 and isinstance(file_clock, AndroidJavaFileMailboxSession),
                 "android_file_java_session_required")
        _require(getattr(file_clock, "_mode", None) == "file"
                 and getattr(file_clock, "_lab_apk_path", None) == self.lab_apk_path
                 and getattr(file_clock, "_adb_path", None) == self.adb_path
                 and getattr(file_clock, "_serial", None) == self.serial,
                 "android_file_java_session_unverified")
        _require(file_clock is not self._transports["android"]._session,
                 "android_mailboxes_shared")

    def _final_pre_dispatch_checks(self) -> None:
        self._check_provider_lease()
        now = time.monotonic()
        _require(self.lease.consumed is False and self.lease.revoked is False,
                 "lease_not_available")
        _require(not self.lease.is_expired(now) and self.lease.remaining_s(now) > 0.0,
                 "lease_expired")
        _require(now < self.consent.expires
                 and 0.0 < self.consent.expires - now <= MAX_CONSENT_WINDOW_S,
                 "consent_expired")
        _require(self.manager.healthy is True and self.manager.ready is True
                 and self.manager.failure_reason is None,
                 "manager_unhealthy")
        _require(self.provider.started is True and self.provider.closed is False,
                 "provider_not_running")
        _require(self._observer_prepared is True and self._observer_started is True,
                 "restoration_observer_not_prepared")

    # -- execution / report -------------------------------------------------

    def _verify_and_build_report(self, result: Any) -> dict[str, Any]:
        _require(isinstance(result, Mapping), "transfer_result_invalid")
        _require(result.get("signatures_verified") is True
                 and result.get("direct_counters_verified") is True,
                 "transfer_result_unverified")
        try:
            _, expected_digest = expected_selection(self.consent)
        except Exception:
            raise LabTrialError("consent_selection_invalid") from None
        _require(
            type(result.get("sender")) is str
            and result.get("sender") == self.consent.sender
            and type(result.get("bytes")) is int
            and result.get("bytes") == self.consent.size
            and type(result.get("sha256")) is str
            and result.get("sha256") == expected_digest,
            "transfer_result_mismatch",
        )
        live = self._live_file
        live_report = getattr(live, "report", None) if live is not None else None
        _require(isinstance(live_report, Mapping), "bridge_report_missing")
        _require(live_report.get("ok") is True, "bridge_report_not_ok")
        _require(live_report.get("config") == self._config
                 and live_report.get("session") == self.consent.session,
                 "bridge_report_binding_mismatch")
        bridge_section = live_report.get("bridge")
        cleanup = bridge_section.get("cleanup") if isinstance(bridge_section, Mapping) else None
        _require(isinstance(cleanup, Mapping)
                 and cleanup.get("cleanup_verified") is True,
                 "bridge_cleanup_unverified")
        restoration = live_report.get("restoration")
        _require(isinstance(restoration, Mapping)
                 and restoration.get("verified") is True,
                 "restoration_unverified")
        collector = self._collector
        _require(collector is not None and collector.boundary_calls == 1
                 and collector.mark_result is True,
                 "restoration_boundary_not_invoked_once")
        _require(self._observer_prepared is True and self._observer_started is True,
                 "restoration_observer_not_prepared")

        # Rebuild the transfer section from validated fields only. Unknown keys
        # supplied by a result mapping must never be copied into the report.
        transfer: dict[str, Any] = {
            "bytes": self.consent.size,
            "sender": self.consent.sender,
            "sha256": expected_digest,
            "signatures_verified": True,
            "direct_counters_verified": True,
        }
        if "endpoint_elapsed_ns" in result:
            elapsed = result["endpoint_elapsed_ns"]
            _require(
                _mapping_exact(elapsed, frozenset({"android", "windows"}))
                and all(_is_int(elapsed.get(end)) and elapsed.get(end) > 0
                        for end in ("android", "windows")),
                "transfer_result_unverified",
            )
            transfer["endpoint_elapsed_ns"] = {
                "android": elapsed["android"],
                "windows": elapsed["windows"],
            }
        if "sustained_benchmark" in result:
            _require(result.get("sustained_benchmark") is False,
                     "transfer_result_unverified")
            transfer["sustained_benchmark"] = False
        return {
            "schema": SCHEMA,
            "ok": True,
            "config": self._config,
            "role": self._role,
            "session": self.consent.session,
            "transfer": transfer,
            "bridge": live_report,
            "qualification": self._qualification,
            "restoration": {
                "baseline_prepared": True,
                "background_started": True,
                "cleanup_boundary_calls": collector.boundary_calls,
                "wait_calls": collector.wait_calls,
                "wait_ready": collector.wait_ready_result,
                "wait_budget_s": collector.wait_budget_s,
                "verified": True,
            },
            "cleanup": {
                "cleanup_verified": True,
                "cleanup_errors": [],
            },
        }

    def _run_once(self) -> dict[str, Any]:
        if self._used:
            raise LabTrialError("trial_already_run")
        self._used = True
        self._validate_static()
        self._build_bridge()
        self._prepare_restoration_baseline()
        self._qualify()
        self._start_restoration()
        self._build_live_file()
        self._final_pre_dispatch_checks()
        result = self._live_file.run()
        report = self._verify_and_build_report(result)
        self.report = report
        return report


def run_direct_lab_trial(
    *,
    manager: FastMonitorManager,
    provider: PreservationLiveProvider,
    liveness_observer: Callable[..., Any],
    restoration_observer: Callable[..., Any],
    lease: RoleLease,
    authorization: BridgeAuthorization,
    consent: FileConsent,
    ledger: Ledger,
    confirm_selection: Callable[..., Any],
    adb_path: str,
    serial: str,
    lab_apk_path: str,
    windows_peer_id: str,
    windows_go_address: str | None = None,
    windows_foreground_pid: int | None = None,
    windows_foreground_app_path: str | Path | None = None,
    warm_windows: WindowsDirectBridgeTransport | None = None,
    bridge_policy: BridgePolicy | None = None,
    watchdog_policy: WatchdogPolicy | None = None,
    cancel_event: Any = None,
) -> dict[str, Any]:
    """Run exactly one automatic-band Direct lab trial; returns the redacted report."""
    with DirectLabTrial(
        manager=manager,
        provider=provider,
        liveness_observer=liveness_observer,
        restoration_observer=restoration_observer,
        lease=lease,
        authorization=authorization,
        consent=consent,
        ledger=ledger,
        confirm_selection=confirm_selection,
        adb_path=adb_path,
        serial=serial,
        lab_apk_path=lab_apk_path,
        windows_peer_id=windows_peer_id,
        windows_go_address=windows_go_address,
        windows_foreground_pid=windows_foreground_pid,
        windows_foreground_app_path=windows_foreground_app_path,
        warm_windows=warm_windows,
        bridge_policy=bridge_policy,
        watchdog_policy=watchdog_policy,
        cancel_event=cancel_event,
    ) as trial:
        return trial.run()
