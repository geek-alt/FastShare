#!/usr/bin/env python3
"""Fail-closed Wi-Fi Direct diagnostic watchdog core.

This module is a reusable watchdog core for a supervised, connection-only
Wi-Fi Direct diagnostic.  It performs no hardware, radio, network, VPN,
permission, pairing or OS action itself and contains no live platform
connection: every observation and every cleanup action is supplied by the
caller through injected callables.

Core properties
---------------
* Monotonic timing only.  The injectable clock defaults to time.monotonic and
  must advance in real time for deadline waits to elapse.
* A real, independent deadline thread owns absolute expiry: lease expiry,
  preflight timeout, observation TTL, session limit, cleanup deadline and
  restoration deadline.  Collector and cleanup callbacks always run on
  separate daemon worker threads, so a hung callback cannot stop the
  deadline thread from expiring the deadline and waking the runner.
* Single-use, scoped, immutable RoleLease issued only by the external
  supervisor API (issue_role_lease).  It is bound to one role/stage (B1
  android_go or B2 windows_go), scope "connection_diagnostic", and one
  monotonic not-after instant.  It is consumed atomically by start(); reuse,
  copying, extension, revocation and expiry fail closed.  Stage C is never
  eligible and the watchdog cannot issue, renew or infer authorization.
* Strict observation checks.  Preflight must pass before the session starts;
  every "during" observation must pass against the explicit preflight
  baseline and must carry the lease authorization_id.  Missing, stale,
  unknown or changed values fail closed.  During observations are refreshed
  before observation_ttl_s or the session aborts.
* Cancellation stops the active session (blocked before session start,
  aborted during it) and still runs cleanup.  Orderly finish() is only
  honoured once at least one during observation has been accepted.
* Cleanup runs registered trial-created resource/pairing callbacks with
  per-step and total deadlines, and is verified separately from restoration.
  Restoration is a separate phase with separate evidence and its own
  deadline; cleanup success never implies restoration.
* No Stage C eligibility.  Reports always carry stage_c_eligibility
  eligible=false and payload/capacity flags false.

Observation schema (supplied by the caller's collect(phase) callback for
phase in "preflight", "during", "restoration"):

  authorization_id: lease_id (required for preflight and during; not
      required for restoration)
  fresh: True, age_ms: int 0..15000
  monitoring: {passive: True, android: {passive, mode: "passive", ready,
      fresh}, windows: {...}}
  sta: {android: {status: "observed", ap_id, channel, band,
      association_age_s}, windows: {...}}            # explicit baselines
  vpn: {status: "observed", default_route_via_vpn: True,
      android_app_policy: "established"}
  routes: {status: "observed", android: {internet_default_route_present:
      True, default_route_id, gateway_id}, windows: {...}}
  tcp_sessions: {status: "observed", persistent: True,
      sessions: [{id, state: "established"}, ...]}    # baseline persisted
  internet: {status: "passed", dns: "passed", external_tcp: "passed"}
  mobile: {status: "observed", samples: >=2, counter_bytes: int >= 0}
  thermal: {status: "observed", level: int 0..max_thermal_level}
  activity: {status: "observed", android: "active", windows: "active"}
      # Explicit paired activity evidence; foreground visibility is optional
      # diagnostics and is never inferred as activity.
  foreground: {status: "observed", android: "foreground",
      windows: "foreground"}    # legacy non-lab diagnostics only
  android_permissions: {local_network: "granted",
      nearby_wifi_devices: "granted"}

Restoration observations need the same preservation fields (without
authorization_id) plus:
  direct_residuals: {android: [], windows: []}
  trial_pairings_present: []

Returning anything that is not a mapping is an invalid observation.  Any
exception, timeout or stall fails the current phase closed.

Cleanup callbacks are zero-argument callables registered as CleanupStep
instances.  Only trial-created resources may be registered; pre-existing
pairings are rejected at registration time.  A callback may return
CleanupResult, True/"released"/"absent" (success) or False/None/"failed"
(failure); anything else, an exception or a timeout is a cleanup fault.

Integration limitations
-----------------------
* The module never observes Android or Windows itself.  The caller must
  supply an honest collector that reports real, fresh observations for the
  requested phase; the watchdog validates their structure and consistency
  against the preflight baseline and enforces its own monotonic deadlines.
* issue_role_lease() is the supervisor approval boundary.  The module cannot
  authenticate the human or system behind it; callers must keep lease
  issuance outside the monitored process and must not let the diagnostic
  code mint its own lease.
* Python threads cannot be killed.  A collector or cleanup callback that
  never returns is abandoned on a daemon worker thread after its timeout and
  reported as a fault; the watchdog still reaches a terminal state, but the
  blocked callback may remain alive until the process exits.
* Cleanup callbacks are supplied by the caller and are not sandboxed.  The
  watchdog only guarantees ordering, deadlines, result classification and
  which steps may be registered; the callbacks must undo only the
  trial-created resources they own.
* finish() must be requested by the caller while the session is running; the
  watchdog does not decide on its own that a diagnostic has gathered enough
  evidence.  Without finish(), session_limit_s aborts the session.
* Observations are trusted at the schema level: a caller that fabricates
  passing fields (for example fresh=True with an old sample) defeats the
  corresponding check.  OS-level observation integrity is out of scope.
"""
from __future__ import annotations

import copy
import itertools
import math
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any

__all__ = [
    "ALLOWED_ROLES",
    "ANDROID_REQUIRED_PERMISSIONS",
    "LEASE_SCOPE",
    "MAX_OBSERVATION_AGE_MS",
    "PLATFORMS",
    "ROLE_ANDROID_GO",
    "ROLE_WINDOWS_GO",
    "STAGE_BY_ROLE",
    "CleanupResult",
    "CleanupStep",
    "DirectWatchdog",
    "LeaseError",
    "RoleLease",
    "StageCNotEligible",
    "WatchdogConfigError",
    "WatchdogPolicy",
    "WatchdogState",
    "issue_role_lease",
]

REPORT_SCHEMA = "direct-watchdog-report/1"
MODULE_VERSION = "0.6A-watchdog/1"

ROLE_ANDROID_GO = "android_go"
ROLE_WINDOWS_GO = "windows_go"
ALLOWED_ROLES = (ROLE_ANDROID_GO, ROLE_WINDOWS_GO)
STAGE_BY_ROLE = {ROLE_ANDROID_GO: "B1", ROLE_WINDOWS_GO: "B2"}
PLATFORMS = ("android", "windows")
LEASE_SCOPE = "connection_diagnostic"
ANDROID_REQUIRED_PERMISSIONS = ("local_network", "nearby_wifi_devices")
MAX_OBSERVATION_AGE_MS = 15_000
CLEANUP_STEP_KINDS = ("resource", "pairing")
CLEANUP_RESULT_STATUSES = ("released", "absent", "failed")
CLEANUP_SUCCESS_STATUSES = ("released", "absent")
_STAGE_C_TOKENS = ("stage_c", "stage-c", "stage c", "stagec", "stage c", "capacity", "payload", "throughput")

_UNKNOWN_REASON_BASES = frozenset({
    "observation_not_fresh",
    "observation_age_invalid",
    "monitoring_unknown",
    "authorization_id_missing",
    "sta_unknown",
    "vpn_unknown",
    "routes_unknown",
    "tcp_sessions_unknown",
    "internet_unknown",
    "mobile_unknown",
    "thermal_unknown",
    "foreground_unknown",
    "worker_unknown",
    "android_permissions_unknown",
    "direct_residuals_unknown",
    "trial_pairings_unknown",
})

_THREAD_SEQ = itertools.count(1)


# ---------------------------------------------------------------------------
# Errors, enums and configuration values
# ---------------------------------------------------------------------------


class LeaseError(ValueError):
    """Raised when a role lease cannot be issued, consumed or modified."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class StageCNotEligible(LeaseError):
    """Raised for any attempt to obtain Stage C or payload/capacity scope."""


class WatchdogConfigError(ValueError):
    """Raised for invalid policy, callback or cleanup-step configuration."""


class WatchdogState(str, Enum):
    IDLE = "idle"
    PREFLIGHT = "preflight"
    RUNNING = "running"
    CLEANUP = "cleanup"
    RESTORATION = "restoration"
    BLOCKED = "blocked"
    COMPLETED = "completed"
    ABORTED = "aborted"
    CLEANUP_FAILED = "cleanup_failed"
    RESTORATION_FAILED = "restoration_failed"


_TERMINAL_STATES = frozenset({
    WatchdogState.BLOCKED,
    WatchdogState.COMPLETED,
    WatchdogState.ABORTED,
    WatchdogState.CLEANUP_FAILED,
    WatchdogState.RESTORATION_FAILED,
})


def _is_terminal(state: WatchdogState) -> bool:
    return state in _TERMINAL_STATES


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


@dataclass(frozen=True)
class WatchdogPolicy:
    """Deadlines and strict limits for one watchdog run (all monotonic seconds)."""

    observation_ttl_s: float = 1.0
    poll_interval_s: float = 0.1
    preflight_timeout_s: float = 3.0
    session_limit_s: float = 30.0
    collector_timeout_s: float = 1.0
    cleanup_timeout_s: float = 5.0
    cleanup_step_timeout_s: float = 2.0
    restoration_timeout_s: float = 5.0
    max_thermal_level: int = 0

    def __post_init__(self) -> None:
        for name in (
            "observation_ttl_s",
            "poll_interval_s",
            "preflight_timeout_s",
            "session_limit_s",
            "collector_timeout_s",
            "cleanup_timeout_s",
            "cleanup_step_timeout_s",
            "restoration_timeout_s",
        ):
            value = getattr(self, name)
            if not _is_number(value) or value <= 0:
                raise WatchdogConfigError("policy_invalid:" + name)
        if self.poll_interval_s >= self.observation_ttl_s:
            raise WatchdogConfigError("policy_invalid:poll_interval_must_be_below_observation_ttl")
        if not _is_int(self.max_thermal_level) or self.max_thermal_level < 0:
            raise WatchdogConfigError("policy_invalid:max_thermal_level")


@dataclass(frozen=True)
class CleanupResult:
    """Explicit result a cleanup callback may return."""

    status: str
    detail: str = ""

    def __post_init__(self) -> None:
        if self.status not in CLEANUP_RESULT_STATUSES:
            raise WatchdogConfigError("cleanup_result_status_invalid")
        if not isinstance(self.detail, str):
            raise WatchdogConfigError("cleanup_result_detail_invalid")


@dataclass(frozen=True)
class CleanupStep:
    """One trial-created resource or pairing cleanup callback."""

    name: str
    kind: str
    callback: Callable[[], Any]
    trial_created: bool = True

    def __post_init__(self) -> None:
        if not _nonempty_str(self.name):
            raise WatchdogConfigError("cleanup_step_name_required")
        if self.kind not in CLEANUP_STEP_KINDS:
            raise WatchdogConfigError("cleanup_step_kind_invalid")
        if not callable(self.callback):
            raise WatchdogConfigError("cleanup_step_callback_not_callable")
        if self.trial_created is not True:
            raise WatchdogConfigError("only_trial_created_resources_may_be_released")


# ---------------------------------------------------------------------------
# Single-use scoped supervisor role lease
# ---------------------------------------------------------------------------

_CREATION_TOKEN = object()
_LEASE_ID_LOCK = threading.Lock()
_ISSUED_LEASE_IDS: set = set()


class RoleLease:
    """Single-use, scoped, immutable authorization lease.

    Instances can only be obtained from issue_role_lease(), the explicit
    supervisor approval boundary.  Construction, copying, pickling and
    attribute mutation are rejected.  start() consumes the lease atomically;
    a consumed lease can never be used again.
    """

    __slots__ = (
        "_lease_id",
        "_role",
        "_stage",
        "_scope",
        "_issuer",
        "_approval_reference",
        "_issued_at",
        "_not_after",
        "_revoked",
        "_revoked_reason",
        "_consumed",
        "_consumer_callback",
        "_lock",
    )

    def __init__(self, token: Any = None, **fields: Any) -> None:
        if token is not _CREATION_TOKEN:
            raise LeaseError("lease_must_be_issued_by_supervisor")
        lock = threading.RLock()
        object.__setattr__(self, "_lock", lock)
        for key, value in fields.items():
            object.__setattr__(self, "_" + key, value)

    def __setattr__(self, name: str, value: Any) -> None:
        raise LeaseError("lease_is_immutable")

    def __delattr__(self, name: str) -> None:
        raise LeaseError("lease_is_immutable")

    def __copy__(self) -> "RoleLease":
        raise LeaseError("lease_not_copyable")

    def __deepcopy__(self, memo: Any) -> "RoleLease":
        raise LeaseError("lease_not_copyable")

    def __reduce__(self) -> Any:
        raise LeaseError("lease_not_serializable")

    def __reduce_ex__(self, protocol: Any) -> Any:
        raise LeaseError("lease_not_serializable")

    def __repr__(self) -> str:
        return "RoleLease(lease_id=%r, role=%r, stage=%r, scope=%r, consumed=%r, revoked=%r)" % (
            self._lease_id, self._role, self._stage, self._scope, self._consumed, self._revoked,
        )

    @property
    def lease_id(self) -> str:
        return self._lease_id

    @property
    def role(self) -> str:
        return self._role

    @property
    def stage(self) -> str:
        return self._stage

    @property
    def scope(self) -> str:
        return self._scope

    @property
    def issuer(self) -> str:
        return self._issuer

    @property
    def approval_reference(self) -> str:
        return self._approval_reference

    @property
    def issued_at(self) -> float:
        return self._issued_at

    @property
    def not_after(self) -> float:
        return self._not_after

    @property
    def consumed(self) -> bool:
        with self._lock:
            return self._consumed

    @property
    def revoked(self) -> bool:
        with self._lock:
            return self._revoked

    @property
    def revoked_reason(self) -> str | None:
        with self._lock:
            return self._revoked_reason

    @property
    def stage_c_eligible(self) -> bool:
        return False

    def is_expired(self, now: float) -> bool:
        return now > self._not_after

    def remaining_s(self, now: float) -> float:
        return max(0.0, self._not_after - now)

    def revoke(self, reason: str = "revoked") -> bool:
        if not _nonempty_str(reason):
            raise ValueError("revoke reason must be a non-empty string")
        with self._lock:
            if self._revoked:
                return False
            object.__setattr__(self, "_revoked", True)
            object.__setattr__(self, "_revoked_reason", reason)
            callback = self._consumer_callback
        if callback is not None:
            callback(reason)
        return True

    def _consume(self, expected_role: str, now: float, on_revoke: Callable[[str], None]) -> None:
        with self._lock:
            if self._scope != LEASE_SCOPE:
                raise LeaseError("lease_scope_not_allowed")
            if self._revoked:
                raise LeaseError("lease_revoked")
            if self._role != expected_role:
                raise LeaseError("lease_role_mismatch")
            if self._consumed:
                raise LeaseError("lease_already_consumed")
            if now > self._not_after:
                raise LeaseError("lease_expired")
            object.__setattr__(self, "_consumed", True)
            object.__setattr__(self, "_consumer_callback", on_revoke)

    def _unbind_consumer(self, callback: Callable[[str], None]) -> None:
        with self._lock:
            if self._consumer_callback == callback:
                object.__setattr__(self, "_consumer_callback", None)


def issue_role_lease(
    *,
    role: str,
    issuer: str,
    approval_reference: str,
    not_after: float,
    clock: Callable[[], float] = time.monotonic,
    stage: str | None = None,
    scope: str = LEASE_SCOPE,
    lease_id: str | None = None,
) -> RoleLease:
    """Supervisor-only approval boundary: issue one scoped connection lease.

    The caller (supervisor) asserts that a human/authorization authority has
    approved exactly this role, connection-only diagnostic scope and expiry.
    Stage C, payload transfer, capacity campaigns and any other role/scope are
    rejected here and can never be granted by the watchdog.
    """
    if role not in ALLOWED_ROLES:
        raise LeaseError("lease_role_not_allowed")
    expected_stage = STAGE_BY_ROLE[role]
    if stage is not None:
        if not _nonempty_str(stage):
            raise LeaseError("lease_stage_invalid")
        normalized = stage.strip().lower()
        if normalized == "c" or any(token in normalized for token in _STAGE_C_TOKENS):
            raise StageCNotEligible("stage_c_not_eligible")
        if stage != expected_stage:
            raise LeaseError("lease_stage_role_mismatch")
    if not isinstance(scope, str) or not scope:
        raise LeaseError("lease_scope_not_allowed")
    normalized_scope = scope.strip().lower()
    if scope != LEASE_SCOPE:
        if any(token in normalized_scope for token in _STAGE_C_TOKENS):
            raise StageCNotEligible("stage_c_not_eligible")
        raise LeaseError("lease_scope_not_allowed")
    if not _nonempty_str(issuer):
        raise LeaseError("lease_issuer_required")
    if not _nonempty_str(approval_reference):
        raise LeaseError("lease_approval_reference_required")
    if not callable(clock):
        raise LeaseError("lease_clock_invalid")
    now = clock()
    if not _is_number(now):
        raise LeaseError("lease_clock_invalid")
    if not _is_number(not_after):
        raise LeaseError("lease_not_after_invalid")
    if not_after <= now:
        raise LeaseError("lease_not_after_must_be_in_future")
    if lease_id is None:
        generated = "lease-" + secrets.token_hex(12)
    else:
        if not _nonempty_str(lease_id):
            raise LeaseError("lease_id_invalid")
        generated = lease_id
    with _LEASE_ID_LOCK:
        if generated in _ISSUED_LEASE_IDS:
            raise LeaseError("lease_id_already_issued")
        _ISSUED_LEASE_IDS.add(generated)
    return RoleLease(
        _CREATION_TOKEN,
        lease_id=generated,
        role=role,
        stage=expected_stage,
        scope=LEASE_SCOPE,
        issuer=issuer,
        approval_reference=approval_reference,
        issued_at=float(now),
        not_after=float(not_after),
        revoked=False,
        revoked_reason=None,
        consumed=False,
        consumer_callback=None,
    )


# ---------------------------------------------------------------------------
# Strict observation checks
# ---------------------------------------------------------------------------


def _check_status(reason: str | None) -> str:
    if reason is None:
        return "pass"
    return "unknown" if reason.split(":", 1)[0] in _UNKNOWN_REASON_BASES else "fail"


def _mkcheck(name: str, reason: str | None) -> dict:
    return {"check": name, "status": _check_status(reason), "reason": reason}


def _merge_reason(current: str | None, new: str | None) -> str | None:
    if new is None:
        return current
    if current is None:
        return new
    if _check_status(current) == "fail":
        return current
    if _check_status(new) == "fail":
        return new
    return current


def _first_failure(checks: Sequence[Mapping[str, Any]]) -> str | None:
    for check in checks:
        if check.get("reason") is not None:
            return check["reason"]
    return None


def _eval_freshness(obs: Mapping[str, Any]) -> str | None:
    if obs.get("fresh") is not True:
        return "observation_not_fresh"
    age = obs.get("age_ms")
    if not _is_int(age) or age < 0:
        return "observation_age_invalid"
    if age > MAX_OBSERVATION_AGE_MS:
        return "observation_stale"
    return None


def _eval_monitoring(monitoring: Any) -> str | None:
    if not isinstance(monitoring, Mapping):
        return "monitoring_unknown"
    if monitoring.get("passive") is not True:
        return "monitoring_not_passive"
    reason: str | None = None
    for platform in PLATFORMS:
        device = monitoring.get(platform)
        if not isinstance(device, Mapping):
            reason = _merge_reason(reason, "monitoring_unknown:" + platform)
            continue
        if device.get("passive") is not True or device.get("mode") != "passive":
            reason = _merge_reason(reason, "monitoring_not_passive:" + platform)
        if device.get("ready") is not True:
            reason = _merge_reason(reason, "monitoring_not_ready:" + platform)
        if device.get("fresh") is not True:
            reason = _merge_reason(reason, "monitoring_not_fresh:" + platform)
    return reason


def _eval_sta(sta: Any, baseline: Mapping[str, Any] | None = None) -> str | None:
    if not isinstance(sta, Mapping):
        return "sta_unknown"
    reason: str | None = None
    for platform in PLATFORMS:
        entry = sta.get(platform)
        if not isinstance(entry, Mapping) or entry.get("status") != "observed":
            reason = _merge_reason(reason, "sta_unknown:" + platform)
            continue
        entry_reason: str | None = None
        if (
            not _nonempty_str(entry.get("ap_id"))
            or not _is_int(entry.get("channel"))
            or entry["channel"] <= 0
            or not _nonempty_str(entry.get("band"))
            or not _is_number(entry.get("association_age_s"))
            or entry["association_age_s"] < 0
        ):
            entry_reason = "sta_incomplete:" + platform
        elif baseline is not None:
            expected = baseline[platform]
            for key in ("ap_id", "channel", "band"):
                if entry.get(key) != expected[key]:
                    entry_reason = "sta_changed:" + platform + ":" + key
                    break
        reason = _merge_reason(reason, entry_reason)
    return reason


def _eval_vpn(vpn: Any) -> str | None:
    if not isinstance(vpn, Mapping) or vpn.get("status") != "observed":
        return "vpn_unknown"
    if vpn.get("default_route_via_vpn") is not True:
        return "vpn_default_route_not_preserved"
    if vpn.get("android_app_policy") != "established":
        return "vpn_android_app_policy_not_established"
    return None


def _eval_routes(routes: Any, baseline: Mapping[str, Any] | None = None) -> str | None:
    if not isinstance(routes, Mapping) or routes.get("status") != "observed":
        return "routes_unknown"
    reason: str | None = None
    for platform in PLATFORMS:
        entry = routes.get(platform)
        if not isinstance(entry, Mapping):
            reason = _merge_reason(reason, "routes_incomplete:" + platform)
            continue
        entry_reason: str | None = None
        present = entry.get("internet_default_route_present")
        if present is False:
            entry_reason = "routes_default_route_absent:" + platform
        elif present is not True:
            entry_reason = "routes_incomplete:" + platform
        elif not _nonempty_str(entry.get("default_route_id")) or not _nonempty_str(entry.get("gateway_id")):
            entry_reason = "routes_incomplete:" + platform
        elif baseline is not None:
            expected = baseline[platform]
            for key in ("default_route_id", "gateway_id"):
                if entry.get(key) != expected[key]:
                    entry_reason = "routes_changed:" + platform + ":" + key
                    break
        reason = _merge_reason(reason, entry_reason)
    return reason


def _parse_tcp_sessions(tcp: Any) -> tuple[dict[str, str] | None, str | None]:
    if not isinstance(tcp, Mapping) or tcp.get("status") != "observed":
        return None, "tcp_sessions_unknown"
    if tcp.get("persistent") is not True:
        return None, "tcp_sessions_not_persistent"
    sessions = tcp.get("sessions")
    if not isinstance(sessions, list):
        return None, "tcp_sessions_invalid"
    if len(sessions) == 0:
        return None, "tcp_sessions_empty"
    parsed: dict[str, str] = {}
    for item in sessions:
        if not isinstance(item, Mapping):
            return None, "tcp_sessions_invalid"
        session_id = item.get("id")
        state = item.get("state")
        if not _nonempty_str(session_id) or not _nonempty_str(state) or session_id in parsed:
            return None, "tcp_sessions_invalid"
        parsed[session_id] = state
    return parsed, None


def _eval_tcp_sessions(tcp: Any, baseline: Mapping[str, str] | None = None) -> str | None:
    parsed, reason = _parse_tcp_sessions(tcp)
    if reason is not None:
        return reason
    assert parsed is not None
    if baseline is None:
        merged: str | None = None
        for session_id in sorted(parsed):
            if parsed[session_id] != "established":
                merged = _merge_reason(merged, "tcp_sessions_not_established:" + session_id)
        return merged
    merged = None
    for session_id in sorted(baseline):
        if session_id not in parsed:
            merged = _merge_reason(merged, "tcp_sessions_missing:" + session_id)
        elif parsed[session_id] != "established":
            merged = _merge_reason(merged, "tcp_sessions_not_established:" + session_id)
    return merged


def _eval_internet(net: Any) -> str | None:
    if not isinstance(net, Mapping) or net.get("status") in (None, "unknown"):
        return "internet_unknown"
    if net.get("status") != "passed":
        return "internet_failed"
    reason: str | None = None
    for key in ("dns", "external_tcp"):
        value = net.get(key)
        if value in (None, "unknown"):
            reason = _merge_reason(reason, "internet_unknown")
        elif value != "passed":
            reason = _merge_reason(reason, "internet_failed")
    return reason


def _eval_mobile(mobile: Any, baseline_counter: int | None = None) -> str | None:
    if not isinstance(mobile, Mapping) or mobile.get("status") != "observed":
        return "mobile_unknown"
    samples = mobile.get("samples")
    if not _is_int(samples):
        return "mobile_unknown"
    if samples < 2:
        return "mobile_insufficient_samples"
    counter = mobile.get("counter_bytes")
    if not _is_int(counter) or counter < 0:
        return "mobile_counter_invalid"
    if baseline_counter is not None and counter != baseline_counter:
        return "mobile_growth_detected"
    return None


def _eval_thermal(thermal: Any, max_thermal_level: int) -> str | None:
    if not isinstance(thermal, Mapping) or thermal.get("status") != "observed":
        return "thermal_unknown"
    level = thermal.get("level")
    if not _is_int(level):
        return "thermal_unknown"
    if level < 0 or level > max_thermal_level:
        return "thermal_limit_exceeded"
    return None


def _eval_foreground(foreground: Any) -> str | None:
    if not isinstance(foreground, Mapping) or foreground.get("status") != "observed":
        return "foreground_unknown"
    reason: str | None = None
    for platform in PLATFORMS:
        state = foreground.get(platform)
        if state is None or state == "unknown":
            reason = _merge_reason(reason, "foreground_unknown")
        elif state != "foreground":
            reason = _merge_reason(reason, "foreground_not_foreground:" + platform)
    return reason


def _eval_activity(activity: Any) -> str | None:
    if not isinstance(activity, Mapping) or activity.get("status") != "observed":
        return "worker_unknown"
    evidence = activity.get("evidence")
    if evidence is not None and evidence != "explicit":
        return "worker_unknown"
    reason: str | None = None
    for platform in PLATFORMS:
        state = activity.get(platform)
        if state is None or state == "unknown":
            reason = _merge_reason(reason, "worker_unknown")
        elif state != "active":
            reason = _merge_reason(reason, "worker_inactive:" + platform)
    return reason


def _eval_android_permissions(permissions: Any) -> str | None:
    if not isinstance(permissions, Mapping):
        return "android_permissions_unknown"
    for flag in ("bypass", "bypass_permissions", "auto_grant", "assumed", "elevated"):
        if permissions.get(flag) not in (None, False):
            return "android_permission_bypass_rejected"
    reason: str | None = None
    for name in ANDROID_REQUIRED_PERMISSIONS:
        value = permissions.get(name)
        if value == "granted":
            continue
        if value is None or value == "unknown":
            reason = _merge_reason(reason, "android_permissions_unknown")
        else:
            reason = _merge_reason(reason, "android_permission_not_granted:" + name)
    return reason


def _eval_residuals(obs: Mapping[str, Any]) -> str | None:
    residuals = obs.get("direct_residuals")
    if not isinstance(residuals, Mapping):
        return "direct_residuals_unknown"
    reason: str | None = None
    for platform in PLATFORMS:
        value = residuals.get(platform)
        if not isinstance(value, list):
            reason = _merge_reason(reason, "direct_residuals_unknown")
        elif len(value) > 0:
            reason = _merge_reason(reason, "trial_direct_residual:" + platform)
    return reason


def _eval_trial_pairings(obs: Mapping[str, Any]) -> str | None:
    present = obs.get("trial_pairings_present")
    if not isinstance(present, list) or not all(_nonempty_str(item) for item in present):
        return "trial_pairings_unknown"
    if len(present) > 0:
        return "trial_pairing_residual"
    return None


def _eval_observation_authorization(obs: Mapping[str, Any], lease_id: str) -> str | None:
    value = obs.get("authorization_id")
    if not _nonempty_str(value):
        return "authorization_id_missing"
    if value != lease_id:
        return "authorization_mismatch"
    return None


def _preservation_checks(
    obs: Mapping[str, Any],
    baseline: Mapping[str, Any] | None,
    lease_id: str | None,
    max_thermal_level: int,
) -> list[dict]:
    base_sta = baseline["sta"] if baseline is not None else None
    base_routes = baseline["routes"] if baseline is not None else None
    base_sessions = baseline["tcp_sessions"] if baseline is not None else None
    base_counter = baseline["mobile_counter_bytes"] if baseline is not None else None
    checks = [
        _mkcheck("observation_fresh", _eval_freshness(obs)),
        _mkcheck("monitoring", _eval_monitoring(obs.get("monitoring"))),
    ]
    if lease_id is not None:
        checks.append(_mkcheck("authorization", _eval_observation_authorization(obs, lease_id)))
    checks.extend([
        _mkcheck("sta", _eval_sta(obs.get("sta"), base_sta)),
        _mkcheck("vpn", _eval_vpn(obs.get("vpn"))),
        _mkcheck("routes", _eval_routes(obs.get("routes"), base_routes)),
        _mkcheck("tcp_sessions", _eval_tcp_sessions(obs.get("tcp_sessions"), base_sessions)),
        _mkcheck("internet", _eval_internet(obs.get("internet"))),
        _mkcheck("mobile", _eval_mobile(obs.get("mobile"), base_counter)),
        _mkcheck("thermal", _eval_thermal(obs.get("thermal"), max_thermal_level)),
    ])
    if "activity" in obs:
        checks.append(_mkcheck("activity", _eval_activity(obs.get("activity"))))
    else:
        # Legacy non-lab observations keep the old foreground requirement.
        checks.append(_mkcheck("foreground", _eval_foreground(obs.get("foreground"))))
    checks.append(
        _mkcheck("android_permissions", _eval_android_permissions(obs.get("android_permissions")))
    )
    return checks


def _evaluate_preflight(obs: Mapping[str, Any], lease_id: str, max_thermal_level: int) -> list[dict]:
    return _preservation_checks(obs, None, lease_id, max_thermal_level)


def _evaluate_during(
    obs: Mapping[str, Any],
    baseline: Mapping[str, Any],
    lease_id: str,
    max_thermal_level: int,
) -> list[dict]:
    return _preservation_checks(obs, baseline, lease_id, max_thermal_level)


def _evaluate_restoration(obs: Mapping[str, Any], baseline: Mapping[str, Any], max_thermal_level: int) -> list[dict]:
    checks = _preservation_checks(obs, baseline, None, max_thermal_level)
    checks.append(_mkcheck("direct_residuals", _eval_residuals(obs)))
    checks.append(_mkcheck("trial_pairings", _eval_trial_pairings(obs)))
    return checks


def _extract_baseline(obs: Mapping[str, Any]) -> dict:
    sessions, _ = _parse_tcp_sessions(obs["tcp_sessions"])
    assert sessions is not None
    return {
        "authorization_id": obs["authorization_id"],
        "sta": {
            platform: {key: obs["sta"][platform][key] for key in ("ap_id", "channel", "band")}
            for platform in PLATFORMS
        },
        "vpn": {"default_route_via_vpn": True, "android_app_policy": "established"},
        "routes": {
            platform: {key: obs["routes"][platform][key] for key in ("default_route_id", "gateway_id")}
            for platform in PLATFORMS
        },
        "tcp_sessions": {session_id: sessions[session_id] for session_id in sorted(sessions)},
        "mobile_counter_bytes": obs["mobile"]["counter_bytes"],
        "android_permissions": {
            name: obs["android_permissions"][name] for name in ANDROID_REQUIRED_PERMISSIONS
        },
    }


def _interpret_cleanup_result(result: Any) -> tuple[str, str]:
    if isinstance(result, CleanupResult):
        return result.status, result.detail
    if result is True:
        return "released", ""
    if result is False or result is None:
        return "failed", "callback_reported_failure"
    if isinstance(result, str):
        lowered = result.strip().lower()
        if lowered in CLEANUP_SUCCESS_STATUSES:
            return lowered, ""
        if lowered == "failed":
            return "failed", "callback_reported_failure"
        return "failed", "unknown_result"
    return "failed", "unknown_result"


# ---------------------------------------------------------------------------
# Watchdog
# ---------------------------------------------------------------------------


class _PendingCall:
    __slots__ = ("kind", "phase", "callback", "done", "result", "error")

    def __init__(self, kind: str, phase: Any, callback: Callable[..., Any]) -> None:
        self.kind = kind
        self.phase = phase
        self.callback = callback
        self.done = False
        self.result: Any = None
        self.error: str | None = None


class DirectWatchdog:
    """Fail-closed diagnostic watchdog driven by injected callbacks."""

    def __init__(
        self,
        *,
        role: str,
        lease: RoleLease | None,
        collect: Callable[[str], Any],
        cleanup_steps: Sequence[CleanupStep] = (),
        policy: WatchdogPolicy | None = None,
        clock: Callable[[], float] = time.monotonic,
        cancel_event: Any = None,
    ) -> None:
        if role not in ALLOWED_ROLES:
            raise WatchdogConfigError("unknown_role")
        if policy is None:
            policy = WatchdogPolicy()
        if not isinstance(policy, WatchdogPolicy):
            raise WatchdogConfigError("policy_invalid")
        if not callable(collect):
            raise WatchdogConfigError("collector_not_callable")
        if not callable(clock):
            raise WatchdogConfigError("clock_not_callable")
        if lease is not None and not isinstance(lease, RoleLease):
            raise WatchdogConfigError("lease_invalid_type")
        if cancel_event is not None and not callable(getattr(cancel_event, "is_set", None)):
            raise WatchdogConfigError("cancel_event_invalid")
        steps = list(cleanup_steps)
        seen_names: set = set()
        for step in steps:
            if not isinstance(step, CleanupStep):
                raise WatchdogConfigError("cleanup_step_invalid")
            if step.name in seen_names:
                raise WatchdogConfigError("cleanup_step_duplicate_name")
            seen_names.add(step.name)

        self._role = role
        self._stage = STAGE_BY_ROLE[role]
        self._lease = lease
        self._collect = collect
        self._cleanup_registry = steps
        self._policy = policy
        self._clock = clock
        self._cancel_event = cancel_event
        self._revoke_callback = self._on_lease_revoked
        self._thread_tag = "direct-watchdog-%d" % next(_THREAD_SEQ)

        self._cond = threading.Condition(threading.RLock())
        self._state = WatchdogState.IDLE
        self._terminal_reason: str | None = None
        self._abort_signal = False
        self._abort_reason: str | None = None
        self._abort_requested_at: float | None = None
        self._finish_requested = False
        self._finish_reason: str | None = None
        self._lease_consumed = False
        self._lease_deadline: float | None = None
        self._lease_revoke_reason: str | None = None

        self._started_at: float | None = None
        self._session_started_at: float | None = None
        self._ended_at: float | None = None
        self._preflight_deadline: float | None = None
        self._session_deadline: float | None = None
        self._observation_deadline: float | None = None
        self._cleanup_started_at: float | None = None
        self._cleanup_deadline: float | None = None
        self._cleanup_deadline_expired = False
        self._restoration_started_at: float | None = None
        self._restoration_deadline: float | None = None
        self._restoration_deadline_expired = False

        self._preflight_verified = False
        self._preflight_checks: list[dict] = []
        self._baseline: dict | None = None
        self._accepted_observations = 0
        self._first_observation_at: float | None = None
        self._last_observation_at: float | None = None
        self._oldest_accepted_at = None
        self._last_during_checks: list[dict] = []
        self._next_poll_at: float | None = None

        self._cleanup_attempted = False
        self._cleanup_results: list[dict] = []
        self._cleanup_verified = False
        self._restoration_attempted = False
        self._restoration_checks: list[dict] = []
        self._restoration_verified = False
        self._restoration_failure_reason: str | None = None

        self._cancel_requested = False
        self._cancel_reason: str | None = None
        self._cancel_at: float | None = None

        self._events: list[dict] = []
        self._deadline_expiries: list[dict] = []
        self._pending_call: _PendingCall | None = None
        self._stop_deadline_thread = False
        self._deadline_thread: threading.Thread | None = None
        self._runner_thread: threading.Thread | None = None

    # -- public API ---------------------------------------------------------

    @property
    def state(self) -> WatchdogState:
        with self._cond:
            return self._state

    @property
    def accepted_observations(self) -> int:
        with self._cond:
            return self._accepted_observations

    @property
    def expired_deadlines(self) -> list[dict]:
        with self._cond:
            return copy.deepcopy(self._deadline_expiries)

    def start(self) -> bool:
        """Consume the lease once and launch the runner and deadline threads."""
        with self._cond:
            if self._state is not WatchdogState.IDLE:
                return False
            now = self._clock()
            if self._lease is None:
                self._finalize_blocked_locked("lease_missing", now)
                return False
            try:
                self._lease._consume(self._role, now, self._revoke_callback)
            except LeaseError as exc:
                self._finalize_blocked_locked(exc.code, now)
                return False
            self._lease_consumed = True
            self._started_at = now
            self._lease_deadline = self._lease.not_after
            self._preflight_deadline = now + self._policy.preflight_timeout_s
            self._state = WatchdogState.PREFLIGHT
            self._record_locked("lease_consumed", self._lease.lease_id, now)
            self._record_locked("state_changed", WatchdogState.PREFLIGHT.value, now)
            deadline_thread = threading.Thread(
                target=self._deadline_main,
                name=self._thread_tag + "-deadline",
                daemon=True,
            )
            runner_thread = threading.Thread(
                target=self._runner_main,
                name=self._thread_tag + "-runner",
                daemon=True,
            )
            self._deadline_thread = deadline_thread
            self._runner_thread = runner_thread
            deadline_thread.start()
            runner_thread.start()
            self._cond.notify_all()
            return True

    def finish(self) -> bool:
        """Request orderly end of the running connection-only session."""
        with self._cond:
            if self._state is not WatchdogState.RUNNING or self._finish_requested:
                return False
            self._finish_requested = True
            self._record_locked("finish_requested", None, self._clock())
            self._cond.notify_all()
            return True

    def cancel(self, reason: str = "operator") -> bool:
        """Cancel the active session; late cancellation is recorded but ignored."""
        if not _nonempty_str(reason):
            raise ValueError("cancel reason must be a non-empty string")
        with self._cond:
            return self._request_cancel_locked(reason, self._clock())

    def wait(self, timeout: float | None = None) -> dict | None:
        """Wait for a terminal state and return the report, or None on timeout."""
        with self._cond:
            self._cond.wait_for(lambda: _is_terminal(self._state), timeout)
            if not _is_terminal(self._state):
                return None
            return self._build_report_locked()

    def join(self, timeout: float | None = None) -> bool:
        """Wait for terminal state, then briefly join runner/deadline threads."""
        report = self.wait(timeout)
        with self._cond:
            threads = (self._runner_thread, self._deadline_thread)
        if report is not None:
            for thread in threads:
                if thread is not None and thread is not threading.current_thread():
                    thread.join(timeout=2.0)
        return report is not None

    def wait_for_state(self, target: WatchdogState, timeout: float | None = None) -> bool:
        """Wait until target state is reached or the watchdog becomes terminal."""
        if not isinstance(target, WatchdogState):
            raise TypeError("target must be a WatchdogState")
        with self._cond:
            self._cond.wait_for(
                lambda: self._state is target or _is_terminal(self._state),
                timeout,
            )
            return self._state is target

    def report(self) -> dict:
        with self._cond:
            return self._build_report_locked()

    def current_observation(self):
        """Sequence and oldest accepted time; never authorizes a file by itself."""
        with self._cond:
            now = self._clock()
            if (self._state is not WatchdogState.RUNNING or self._finish_requested
                    or self._oldest_accepted_at is None or self._lease.revoked
                    or now >= self._lease.not_after or not 0 <= now - self._oldest_accepted_at < .5):
                return None
            return self._accepted_observations, self._oldest_accepted_at

    def check_observation(self, phase: str, observation: Any) -> list[dict]:
        """Side-effect-free strict check of a caller-supplied observation.

        phase must be "preflight", "during" or "restoration".  "during" and
        "restoration" are checked against the baseline captured from the
        accepted preflight observation; "during" additionally requires the
        consumed lease authorization_id.  This does not change watchdog
        state, counters, deadlines or events.  It exists so a supervisor can
        run independent bounded preservation checks (for example while
        cleanup callbacks are still running) using the same strict rules.
        """
        if phase not in ("preflight", "during", "restoration"):
            raise ValueError("unknown observation phase")
        with self._cond:
            baseline = copy.deepcopy(self._baseline)
            lease = self._lease
            max_thermal_level = self._policy.max_thermal_level
        if not isinstance(observation, Mapping):
            return [_mkcheck("observation", "observation_invalid")]
        if phase == "preflight":
            if lease is None:
                return [_mkcheck("authorization", "lease_missing")]
            return _evaluate_preflight(observation, lease.lease_id, max_thermal_level)
        if baseline is None:
            return [_mkcheck("observation", "baseline_unavailable")]
        if phase == "during":
            if lease is None:
                return [_mkcheck("authorization", "lease_missing")]
            return _evaluate_during(observation, baseline, lease.lease_id, max_thermal_level)
        return _evaluate_restoration(observation, baseline, max_thermal_level)

    # -- runner / deadline internals ----------------------------------------

    def _thread_name(self, kind: str) -> str:
        return "%s-%s-%d" % (self._thread_tag, kind, next(_THREAD_SEQ))

    def _record_locked(self, event: str, detail: Any = None, at: float | None = None) -> None:
        self._events.append({
            "at": self._clock() if at is None else at,
            "event": event,
            "detail": detail,
        })

    def _note_deadline_locked(self, name: str, at: float) -> None:
        self._deadline_expiries.append({"deadline": name, "expired_at": at})
        self._record_locked("deadline_expired", name, at)

    def _finalize_blocked_locked(self, reason: str, now: float) -> None:
        if _is_terminal(self._state):
            return
        self._state = WatchdogState.BLOCKED
        self._terminal_reason = reason
        self._ended_at = now
        self._preflight_deadline = None
        self._lease_deadline = None
        self._record_locked("terminal", "blocked:" + reason, now)
        self._cond.notify_all()

    def _request_abort_locked(self, reason: str, now: float | None = None) -> bool:
        if self._state not in (WatchdogState.PREFLIGHT, WatchdogState.RUNNING):
            return False
        if self._abort_signal:
            return False
        at = self._clock() if now is None else now
        self._abort_signal = True
        self._abort_reason = reason
        self._abort_requested_at = at
        self._record_locked("abort_requested", reason, at)
        self._cond.notify_all()
        return True

    def _request_cancel_locked(self, reason: str, now: float) -> bool:
        newly_requested = False
        if not self._cancel_requested:
            self._cancel_requested = True
            self._cancel_reason = reason
            self._cancel_at = now
            newly_requested = True
            self._record_locked("cancel_requested", reason, now)
        if self._state in (WatchdogState.PREFLIGHT, WatchdogState.RUNNING):
            self._request_abort_locked("cancelled:" + reason, now)
            return newly_requested
        if self._state in (WatchdogState.CLEANUP, WatchdogState.RESTORATION):
            self._record_locked("cancel_requested_late", reason, now)
        return False

    def _poll_cancel_event_locked(self, now: float) -> None:
        if self._cancel_event is None:
            return
        try:
            is_set = bool(self._cancel_event.is_set())
        except Exception:
            is_set = True
            reason = "cancel_event_error"
        else:
            reason = "cancel_event"
        if is_set:
            self._request_cancel_locked(reason, now)

    def _on_lease_revoked(self, reason: str) -> None:
        with self._cond:
            now = self._clock()
            self._lease_revoke_reason = reason
            self._record_locked("lease_revoked", reason, now)
            if self._state in (WatchdogState.PREFLIGHT, WatchdogState.RUNNING):
                self._request_abort_locked("authorization_revoked", now)
            else:
                self._cond.notify_all()

    def _phase_signal_locked(self, phase: str) -> bool:
        if phase in ("preflight", "during"):
            return self._abort_signal
        if phase == "restoration":
            return self._restoration_deadline_expired or self._restoration_failure_reason is not None
        if phase == "cleanup":
            return self._cleanup_deadline_expired
        return True

    def _worker_main(self, call: _PendingCall) -> None:
        result: Any = None
        error: str | None = None
        try:
            if call.kind == "collector":
                result = call.callback(call.phase)
            else:
                result = call.callback()
        except BaseException as exc:  # fail closed on any callback exception
            error = type(exc).__name__
        with self._cond:
            if self._pending_call is call:
                call.result = result
                call.error = error
                call.done = True
                self._cond.notify_all()

    def _collect_bounded(self, phase: str, budget_s: float) -> tuple[str, Any]:
        call = _PendingCall(kind="collector", phase=phase, callback=self._collect)
        deadline = self._clock() + budget_s
        with self._cond:
            if self._phase_signal_locked(phase):
                return "aborted", None
            self._pending_call = call
            worker = threading.Thread(
                target=self._worker_main,
                args=(call,),
                name=self._thread_name("collector"),
                daemon=True,
            )
            worker.start()
            while not call.done:
                if self._phase_signal_locked(phase):
                    if self._pending_call is call:
                        self._pending_call = None
                    return "aborted", None
                remaining = deadline - self._clock()
                if remaining <= 0:
                    if self._pending_call is call:
                        self._pending_call = None
                    return "timeout", None
                self._cond.wait(remaining)
            if self._pending_call is call:
                self._pending_call = None
            if call.error is not None:
                return "error", call.error
            return "ok", call.result

    # -- deadline thread ----------------------------------------------------

    def _deadline_main(self) -> None:
        with self._cond:
            while not self._stop_deadline_thread and not _is_terminal(self._state):
                now = self._clock()
                self._poll_cancel_event_locked(now)
                self._process_deadlines_locked(now)
                if self._stop_deadline_thread or _is_terminal(self._state):
                    break
                next_at = self._next_deadline_locked()
                timeout: float | None = None
                if next_at is not None:
                    timeout = max(0.0, next_at - self._clock())
                if self._cancel_event is not None:
                    cap = min(self._policy.poll_interval_s, 0.05)
                    timeout = cap if timeout is None else min(timeout, cap)
                self._cond.wait(timeout)

    def _next_deadline_locked(self) -> float | None:
        candidates: list[float] = []
        if self._state in (WatchdogState.PREFLIGHT, WatchdogState.RUNNING) and self._lease_deadline is not None:
            candidates.append(self._lease_deadline)
        if self._state is WatchdogState.PREFLIGHT and self._preflight_deadline is not None:
            candidates.append(self._preflight_deadline)
        if self._state is WatchdogState.RUNNING:
            if self._session_deadline is not None:
                candidates.append(self._session_deadline)
            if self._observation_deadline is not None:
                candidates.append(self._observation_deadline)
        if self._state is WatchdogState.CLEANUP and self._cleanup_deadline is not None:
            candidates.append(self._cleanup_deadline)
        if self._state is WatchdogState.RESTORATION and self._restoration_deadline is not None:
            candidates.append(self._restoration_deadline)
        return min(candidates) if candidates else None

    def _record_deadline_once_locked(self, name: str, now: float) -> None:
        if not any(item["deadline"] == name for item in self._deadline_expiries):
            self._note_deadline_locked(name, now)

    def _mark_cleanup_deadline_expired_locked(self, now: float) -> None:
        self._record_deadline_once_locked("cleanup_timeout", now)
        self._cleanup_deadline_expired = True
        self._cleanup_deadline = None
        self._cond.notify_all()

    def _mark_lease_expired_locked(self, now: float) -> None:
        self._record_deadline_once_locked("lease_expired", now)
        self._lease_deadline = None
        self._request_abort_locked("lease_expired", now)

    def _mark_preflight_timeout_locked(self, now: float) -> None:
        self._record_deadline_once_locked("preflight_timeout", now)
        self._preflight_deadline = None
        self._request_abort_locked("preflight_timeout", now)

    def _mark_session_limit_expired_locked(self, now: float) -> None:
        self._record_deadline_once_locked("session_limit_expired", now)
        self._session_deadline = None
        self._request_abort_locked("session_limit_expired", now)

    def _mark_observation_expired_locked(self, now: float) -> None:
        self._record_deadline_once_locked("observation_expired", now)
        self._observation_deadline = None
        self._request_abort_locked("observation_expired", now)

    def _mark_restoration_timeout_locked(self, now: float) -> None:
        self._record_deadline_once_locked("restoration_timeout", now)
        self._restoration_deadline = None
        self._restoration_deadline_expired = True
        if self._restoration_failure_reason is None:
            self._restoration_failure_reason = "restoration_timeout"
        self._cond.notify_all()

    def _process_deadlines_locked(self, now: float) -> None:
        if self._state in (WatchdogState.PREFLIGHT, WatchdogState.RUNNING):
            if self._lease_deadline is not None and now >= self._lease_deadline:
                self._mark_lease_expired_locked(now)
        if self._state is WatchdogState.PREFLIGHT:
            if self._preflight_deadline is not None and now >= self._preflight_deadline:
                self._mark_preflight_timeout_locked(now)
        if self._state is WatchdogState.RUNNING:
            if self._session_deadline is not None and now >= self._session_deadline:
                self._mark_session_limit_expired_locked(now)
            if self._observation_deadline is not None and now >= self._observation_deadline:
                self._mark_observation_expired_locked(now)
        if self._state is WatchdogState.CLEANUP:
            if self._cleanup_deadline is not None and now >= self._cleanup_deadline:
                self._mark_cleanup_deadline_expired_locked(now)
        if self._state is WatchdogState.RESTORATION:
            if self._restoration_deadline is not None and now >= self._restoration_deadline:
                self._mark_restoration_timeout_locked(now)

    # -- runner thread ------------------------------------------------------

    def _runner_main(self) -> None:
        try:
            started = False
            try:
                started = self._run_preflight()
            except BaseException as exc:
                with self._cond:
                    self._record_locked("runner_error", "preflight:" + type(exc).__name__, self._clock())
                    if self._abort_reason is None:
                        self._abort_reason = "internal_error:" + type(exc).__name__
                started = False
            if not started:
                self._finalize_blocked("preflight_failed")
                return
            try:
                self._run_during()
            except BaseException as exc:
                now = self._clock()
                with self._cond:
                    self._record_locked("runner_error", "during:" + type(exc).__name__, now)
                    self._request_abort_locked("internal_error:" + type(exc).__name__, now)
            try:
                self._run_cleanup()
            except BaseException as exc:
                now = self._clock()
                with self._cond:
                    self._record_locked("runner_error", "cleanup:" + type(exc).__name__, now)
                    self._cleanup_verified = False
                    self._cleanup_deadline = None
                    self._record_locked("cleanup_failed", "internal_error:" + type(exc).__name__, now)
                self._finalize_terminal()
                return
            if self._cleanup_verified:
                try:
                    self._run_restoration()
                except BaseException as exc:
                    now = self._clock()
                    with self._cond:
                        self._record_locked("runner_error", "restoration:" + type(exc).__name__, now)
                        self._restoration_verified = False
                        if self._restoration_failure_reason is None:
                            self._restoration_failure_reason = "internal_error:" + type(exc).__name__
                        self._restoration_deadline = None
                        self._record_locked("restoration_failed", self._restoration_failure_reason, now)
            self._finalize_terminal()
        finally:
            self._shutdown()

    def _enter_running_locked(self, now: float) -> None:
        self._state = WatchdogState.RUNNING
        self._session_started_at = now
        self._preflight_deadline = None
        self._session_deadline = now + self._policy.session_limit_s
        self._observation_deadline = now + self._policy.observation_ttl_s
        self._next_poll_at = now
        self._record_locked("session_started", None, now)
        self._record_locked("state_changed", WatchdogState.RUNNING.value, now)
        self._cond.notify_all()

    def _run_preflight(self) -> bool:
        while True:
            with self._cond:
                if self._state is not WatchdogState.PREFLIGHT:
                    return False
                now = self._clock()
                self._poll_cancel_event_locked(now)
                if self._abort_signal:
                    return False
                if self._preflight_deadline is not None and now >= self._preflight_deadline:
                    self._mark_preflight_timeout_locked(now)
                    return False
            outcome, value = self._collect_bounded("preflight", self._policy.collector_timeout_s)
            if outcome == "aborted":
                return False
            if outcome == "timeout":
                with self._cond:
                    self._request_abort_locked("collector_timeout", self._clock())
                return False
            if outcome == "error":
                with self._cond:
                    self._request_abort_locked("collector_error:" + str(value), self._clock())
                return False
            if isinstance(value, Mapping):
                checks = _evaluate_preflight(value, self._lease.lease_id, self._policy.max_thermal_level)
            else:
                checks = [_mkcheck("observation", "observation_invalid")]
            with self._cond:
                if self._state is not WatchdogState.PREFLIGHT:
                    return False
                now = self._clock()
                self._preflight_checks = checks
                if self._abort_signal:
                    return False
                if self._preflight_deadline is not None and now >= self._preflight_deadline:
                    self._mark_preflight_timeout_locked(now)
                    return False
                if self._lease.revoked:
                    self._request_abort_locked("authorization_revoked", now)
                    return False
                if (self._lease_deadline is not None and now >= self._lease_deadline) or now > self._lease.not_after:
                    self._mark_lease_expired_locked(now)
                    return False
                first_fail = _first_failure(checks)
                if first_fail is not None:
                    self._record_locked("preflight_rejected", first_fail, now)
                    self._request_abort_locked("preflight_check_failed:" + first_fail, now)
                    return False
                self._baseline = _extract_baseline(value)
                self._preflight_verified = True
                self._enter_running_locked(now)
                return True

    def _run_during(self) -> None:
        while True:
            with self._cond:
                if self._state is not WatchdogState.RUNNING:
                    return
                now = self._clock()
                self._poll_cancel_event_locked(now)
                if self._abort_signal:
                    return
                if self._lease.revoked:
                    self._request_abort_locked("authorization_revoked", now)
                    return
                if (self._lease_deadline is not None and now >= self._lease_deadline) or now > self._lease.not_after:
                    self._mark_lease_expired_locked(now)
                    return
                if self._session_deadline is not None and now >= self._session_deadline:
                    self._mark_session_limit_expired_locked(now)
                    return
                if self._observation_deadline is not None and now >= self._observation_deadline:
                    self._mark_observation_expired_locked(now)
                    return
                if self._finish_requested and self._accepted_observations >= 1:
                    self._finish_reason = "finished_by_caller"
                    self._record_locked("session_finished", "finished_by_caller", now)
                    return
                if self._next_poll_at is not None and now < self._next_poll_at:
                    self._cond.wait(max(0.0, self._next_poll_at - now))
                    continue
            collection_start = self._clock()
            outcome, value = self._collect_bounded("during", self._policy.collector_timeout_s)
            if outcome == "aborted":
                return
            if outcome == "timeout":
                with self._cond:
                    self._request_abort_locked("collector_timeout", self._clock())
                return
            if outcome == "error":
                with self._cond:
                    self._request_abort_locked("collector_error:" + str(value), self._clock())
                return
            if isinstance(value, Mapping):
                checks = _evaluate_during(
                    value, self._baseline, self._lease.lease_id, self._policy.max_thermal_level
                )
            else:
                checks = [_mkcheck("observation", "observation_invalid")]
            with self._cond:
                if self._state is not WatchdogState.RUNNING:
                    return
                now = self._clock()
                self._last_during_checks = checks
                if self._abort_signal:
                    return
                if self._lease.revoked:
                    self._request_abort_locked("authorization_revoked", now)
                    return
                if (self._lease_deadline is not None and now >= self._lease_deadline) or now > self._lease.not_after:
                    self._mark_lease_expired_locked(now)
                    return
                if self._session_deadline is not None and now >= self._session_deadline:
                    self._mark_session_limit_expired_locked(now)
                    return
                if self._observation_deadline is not None and now >= self._observation_deadline:
                    self._mark_observation_expired_locked(now)
                    return
                first_fail = _first_failure(checks)
                if first_fail is not None:
                    self._record_locked("observation_rejected", first_fail, now)
                    self._request_abort_locked("during_check_failed:" + first_fail, now)
                    return
                self._accepted_observations += 1
                if self._first_observation_at is None:
                    self._first_observation_at = now
                self._last_observation_at = now
                self._oldest_accepted_at = min(collection_start, now - value["age_ms"] / 1000.0)
                self._observation_deadline = now + self._policy.observation_ttl_s
                self._next_poll_at = now + self._policy.poll_interval_s
                self._record_locked("observation_accepted", str(self._accepted_observations), now)
                if self._finish_requested:
                    self._finish_reason = "finished_by_caller"
                    self._record_locked("session_finished", "finished_by_caller", now)
                    return

    def _begin_cleanup_locked(self, now: float) -> None:
        if self._abort_signal:
            self._finish_reason = None
            self._record_locked("session_aborted", self._abort_reason, now)
        elif self._finish_reason != "finished_by_caller":
            self._request_abort_locked("internal_incomplete", now)
            self._finish_reason = None
            self._record_locked("session_aborted", self._abort_reason, now)
        self._state = WatchdogState.CLEANUP
        self._cleanup_attempted = True
        self._cleanup_started_at = now
        self._cleanup_deadline = now + self._policy.cleanup_timeout_s
        self._cleanup_deadline_expired = False
        self._preflight_deadline = None
        self._session_deadline = None
        self._observation_deadline = None
        self._lease_deadline = None
        self._next_poll_at = None
        self._record_locked("cleanup_started", self._abort_reason or self._finish_reason, now)
        self._record_locked("state_changed", WatchdogState.CLEANUP.value, now)
        self._cond.notify_all()

    def _run_cleanup(self) -> None:
        with self._cond:
            self._begin_cleanup_locked(self._clock())
            steps = list(self._cleanup_registry)
            results: list[dict] = []
            self._cleanup_results = results
        for step in steps:
            with self._cond:
                now = self._clock()
                if self._cleanup_deadline is not None and not self._cleanup_deadline_expired and now >= self._cleanup_deadline:
                    self._mark_cleanup_deadline_expired_locked(now)
                if self._cleanup_deadline is None or self._cleanup_deadline_expired:
                    results.append({
                        "name": step.name,
                        "kind": step.kind,
                        "status": "not_attempted",
                        "detail": "cleanup_deadline_expired",
                    })
                    continue
                step_deadline = min(now + self._policy.cleanup_step_timeout_s, self._cleanup_deadline)
                call = _PendingCall(kind="cleanup", phase=step.name, callback=step.callback)
                self._pending_call = call
                worker = threading.Thread(
                    target=self._worker_main,
                    args=(call,),
                    name=self._thread_name("cleanup"),
                    daemon=True,
                )
                worker.start()
                timeout_detail: str | None = None
                while not call.done:
                    if self._cleanup_deadline_expired or self._cleanup_deadline is None:
                        timeout_detail = "cleanup_deadline_expired"
                        break
                    current = self._clock()
                    if current >= self._cleanup_deadline:
                        self._mark_cleanup_deadline_expired_locked(current)
                        timeout_detail = "cleanup_deadline_expired"
                        break
                    remaining = step_deadline - current
                    if remaining <= 0:
                        timeout_detail = "cleanup_callback_timeout"
                        break
                    self._cond.wait(remaining)
                if self._pending_call is call:
                    self._pending_call = None
                if not call.done:
                    results.append({
                        "name": step.name,
                        "kind": step.kind,
                        "status": "timeout",
                        "detail": timeout_detail or "cleanup_callback_timeout",
                    })
                    self._record_locked("cleanup_step_timeout", step.name, self._clock())
                    continue
                if call.error is not None:
                    results.append({
                        "name": step.name,
                        "kind": step.kind,
                        "status": "failed",
                        "detail": "exception:" + call.error,
                    })
                else:
                    status, detail = _interpret_cleanup_result(call.result)
                    results.append({"name": step.name, "kind": step.kind, "status": status, "detail": detail})
                self._record_locked("cleanup_step", step.name + ":" + results[-1]["status"], self._clock())
        with self._cond:
            now = self._clock()
            if self._cleanup_deadline is not None and not self._cleanup_deadline_expired and now >= self._cleanup_deadline:
                self._mark_cleanup_deadline_expired_locked(now)
            self._cleanup_verified = (
                not self._cleanup_deadline_expired
                and all(item["status"] in CLEANUP_SUCCESS_STATUSES for item in results)
            )
            self._cleanup_deadline = None
            self._record_locked(
                "cleanup_verified" if self._cleanup_verified else "cleanup_failed", None, now
            )
            self._cond.notify_all()

    def _fail_restoration_locked(self, reason: str, now: float) -> None:
        if self._restoration_failure_reason is None:
            self._restoration_failure_reason = reason
        self._restoration_verified = False
        self._restoration_deadline = None
        self._record_locked("restoration_failed", self._restoration_failure_reason, now)
        self._cond.notify_all()

    def _run_restoration(self) -> None:
        with self._cond:
            now = self._clock()
            self._state = WatchdogState.RESTORATION
            self._restoration_attempted = True
            self._restoration_started_at = now
            self._restoration_deadline = now + self._policy.restoration_timeout_s
            self._restoration_deadline_expired = False
            self._restoration_failure_reason = None
            self._record_locked("restoration_started", None, now)
            self._record_locked("state_changed", WatchdogState.RESTORATION.value, now)
            self._cond.notify_all()
        outcome, value = self._collect_bounded("restoration", self._policy.collector_timeout_s)
        with self._cond:
            now = self._clock()
            if self._restoration_deadline is not None and now >= self._restoration_deadline:
                self._mark_restoration_timeout_locked(now)
            if self._restoration_deadline_expired or outcome == "aborted":
                self._fail_restoration_locked("restoration_timeout", now)
                return
            if outcome == "timeout":
                self._fail_restoration_locked("restoration_collector_timeout", now)
                return
            if outcome == "error":
                self._fail_restoration_locked("restoration_collector_error:" + str(value), now)
                return
            obs = value
        if isinstance(obs, Mapping):
            checks = _evaluate_restoration(obs, self._baseline, self._policy.max_thermal_level)
        else:
            checks = [_mkcheck("observation", "observation_invalid")]
        with self._cond:
            self._restoration_checks = checks
            now = self._clock()
            if self._restoration_deadline is not None and now >= self._restoration_deadline:
                self._mark_restoration_timeout_locked(now)
            if self._restoration_deadline_expired:
                self._fail_restoration_locked("restoration_timeout", now)
                return
            first_fail = _first_failure(checks)
            if first_fail is not None:
                self._fail_restoration_locked("restoration_check_failed:" + first_fail, now)
                return
            self._restoration_verified = True
            self._restoration_failure_reason = None
            self._restoration_deadline = None
            self._record_locked("restoration_verified", None, now)
            self._cond.notify_all()

    def _finalize_blocked(self, default_reason: str) -> None:
        with self._cond:
            if _is_terminal(self._state):
                return
            now = self._clock()
            if self._abort_reason is None:
                self._abort_reason = default_reason
            self._state = WatchdogState.BLOCKED
            self._terminal_reason = self._abort_reason
            self._ended_at = now
            self._preflight_deadline = None
            self._lease_deadline = None
            self._record_locked("state_changed", WatchdogState.BLOCKED.value, now)
            self._record_locked("terminal", "blocked:" + self._terminal_reason, now)
            self._cond.notify_all()

    def _finalize_terminal(self) -> None:
        with self._cond:
            if _is_terminal(self._state):
                return
            now = self._clock()
            self._preflight_deadline = None
            self._session_deadline = None
            self._observation_deadline = None
            self._cleanup_deadline = None
            self._restoration_deadline = None
            self._lease_deadline = None
            if not self._cleanup_verified:
                self._state = WatchdogState.CLEANUP_FAILED
                self._terminal_reason = "cleanup_failed"
            elif not self._restoration_verified:
                self._state = WatchdogState.RESTORATION_FAILED
                self._terminal_reason = self._restoration_failure_reason or "restoration_failed"
            elif self._abort_reason is not None:
                self._state = WatchdogState.ABORTED
                self._terminal_reason = self._abort_reason
            elif (
                self._finish_reason == "finished_by_caller"
                and self._accepted_observations >= 1
                and self._preflight_verified
            ):
                self._state = WatchdogState.COMPLETED
                self._terminal_reason = None
            else:
                if self._abort_reason is None:
                    self._abort_reason = "internal_incomplete"
                self._state = WatchdogState.ABORTED
                self._terminal_reason = self._abort_reason
                self._record_locked("internal_incomplete", None, now)
            self._ended_at = now
            self._record_locked("state_changed", self._state.value, now)
            self._record_locked(
                "terminal",
                self._state.value + (":" + self._terminal_reason if self._terminal_reason else ""),
                now,
            )
            self._cond.notify_all()

    def _shutdown(self) -> None:
        with self._cond:
            self._stop_deadline_thread = True
            self._pending_call = None
            deadline_thread = self._deadline_thread
            self._cond.notify_all()
        if self._lease is not None and self._lease_consumed:
            self._lease._unbind_consumer(self._revoke_callback)
        if deadline_thread is not None and deadline_thread is not threading.current_thread():
            deadline_thread.join(timeout=2.0)

    # -- report -------------------------------------------------------------

    def _build_report_locked(self) -> dict:
        lease_info = None
        if self._lease is not None:
            lease_info = {
                "lease_id": self._lease.lease_id,
                "role": self._lease.role,
                "stage": self._lease.stage,
                "scope": self._lease.scope,
                "issuer": self._lease.issuer,
                "approval_reference": self._lease.approval_reference,
                "issued_at": self._lease.issued_at,
                "not_after": self._lease.not_after,
                "consumed": self._lease.consumed,
                "revoked": self._lease.revoked,
                "revoked_reason": self._lease.revoked_reason,
            }
        elapsed = None
        if self._started_at is not None and self._ended_at is not None:
            elapsed = self._ended_at - self._started_at
        terminal = _is_terminal(self._state)
        return {
            "schema": REPORT_SCHEMA,
            "module": "direct-watchdog",
            "module_version": MODULE_VERSION,
            "hardware_access": False,
            "network_access": False,
            "live_platform_connection": False,
            "role": self._role,
            "stage": self._stage,
            "scope": LEASE_SCOPE,
            "stage_c_eligibility": {"eligible": False, "reason": "connection_diagnostic_only"},
            "capabilities": {
                "connection_diagnostic": True,
                "payload_transfer": False,
                "capacity_campaign": False,
                "stage_c": False,
            },
            "state": self._state.value,
            "terminal": terminal,
            "ok": self._state is WatchdogState.COMPLETED,
            "reason": self._terminal_reason if terminal else None,
            "abort_reason": self._abort_reason,
            "finish_reason": self._finish_reason,
            "lease": lease_info,
            "lease_revoke_reason": self._lease_revoke_reason,
            "cancel": {
                "requested": self._cancel_requested,
                "reason": self._cancel_reason,
                "at": self._cancel_at,
            },
            "policy": asdict(self._policy),
            "limits": {
                "max_observation_age_ms": MAX_OBSERVATION_AGE_MS,
                "max_thermal_level": self._policy.max_thermal_level,
                "android_required_permissions": list(ANDROID_REQUIRED_PERMISSIONS),
            },
            "preflight": {
                "verified": self._preflight_verified,
                "checks": copy.deepcopy(self._preflight_checks),
            },
            "session": {
                "started": self._session_started_at is not None,
                "observations_accepted": self._accepted_observations,
                "first_observation_at": self._first_observation_at,
                "last_observation_at": self._last_observation_at,
                "last_checks": copy.deepcopy(self._last_during_checks),
                "baseline": copy.deepcopy(self._baseline),
            },
            "cleanup": {
                "attempted": self._cleanup_attempted,
                "verified": self._cleanup_verified,
                "steps": copy.deepcopy(self._cleanup_results),
            },
            "restoration": {
                "attempted": self._restoration_attempted,
                "verified": self._restoration_verified,
                "failure_reason": self._restoration_failure_reason,
                "checks": copy.deepcopy(self._restoration_checks),
            },
            "timing": {
                "started_at": self._started_at,
                "session_started_at": self._session_started_at,
                "cleanup_started_at": self._cleanup_started_at,
                "restoration_started_at": self._restoration_started_at,
                "ended_at": self._ended_at,
                "elapsed_s": elapsed,
            },
            "deadlines": {"expired": copy.deepcopy(self._deadline_expiries)},
            "events": copy.deepcopy(self._events),
        }
