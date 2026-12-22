#!/usr/bin/env python3
"""v0.6B connection-only direct-bridge supervisor.

This module wires the real DirectWatchdog (tools/direct_watchdog.py) to two
externally provided platform bridge transports.  It is a library only: there
is no CLI, no automatic run, no device discovery, no activation, no payload
transfer and no code that issues its own RoleLease.  Nothing runs until a
caller explicitly constructs a supervisor and calls run().

Wire compatibility
------------------
Android wire (endpoint "android"):
  Requests written to the app-private inbox contain EXACTLY these keys:
    session, config, seq, op, ttl_ms, peer, issued_ms
  No approval_reference is sent to Android; approval is handled in the
  operator-started, user-approved .WifiDirectBridgeActivity UI, backed by an
  ongoing foreground service with a notification while the lab is active.
  Leaving the Activity backgrounded or focusing another window does not grant
  or replace local approval, and the UI still reviews pairing/session and the
  actual offered file.  The activity is launched separately by the operator;
  this module never starts it.  Android requests are written by:
      adb -d [-s USB_SERIAL] shell run-as com.fastshare.app.directlab \
          sh -c '<fixed command/status loop>'
  where the fixed script is quoted as one remote shell word with
  shlex.quote.  adb shell joins its arguments with spaces, so quoting keeps
  &&, redirections and paths inside the run-as child shell (app UID) rather
  than the outer adb shell.  Two separate persistent USB-only adb shell
  processes are started lazily (see tools/direct_android_transport.py):
  a shell-UID clock-only reader that uses the shell builtin read on
  /proc/uptime (no run-as, no other file access), and a run-as
  com.fastshare.app.directlab session for every request write and status
  poll.  The compact JSON request is supplied only on stdin and atomically
  replaces files/direct-bridge/request.json inside the app-private
  directory.  Replies are read from files/direct-bridge/status.json over
  the run-as process (bounded, until a reply matching the request
  session/config/seq arrives).  issued_ms is Android elapsedRealtime read
  from /proc/uptime over the separate clock-only process.  peer is the selected
  Windows GO MAC for an Android client (B1-B/B1-D) and the empty string ""
  for an Android GO (B1-A/B1-C).  Every adb call passes -d (USB target only);
  an optional serial must be a USB serial: ip:port wireless adb serials,
  mDNS *_adb-tls-connect._tcp serials and emulator-* serials are rejected.

Windows wire (endpoint "windows"):
  Requests contain EXACTLY these keys:
    session, config, seq, op, ttl_ms, peer, issued_ms, approval_reference
  They are written as one compact JSON line to the private stdin of
  tools/wifi_direct_windows/bin/DirectBridge.exe (started with an argument
  list and shell=False), and one JSON line reply is read from stdout per
  command.  issued_ms is Windows GetTickCount64.  peer is the WinRT ID.

Common request fields:
  session           32 lowercase hex characters
  config            "B1-A" | "B1-B" | "B1-C" | "B1-D" only
  seq               positive integer, strictly increasing per endpoint
  op                "prepare" | "start" | "renew" | "status" | "stop"
  ttl_ms            integer 1000..8000
  peer              string (see above)
  issued_ms         non-negative integer (see above)
  approval_reference non-empty string, Windows wire only

Reply shape for both wires (exact keys):
  {session, config, seq, state, reason, cleanup_verified, evidence}
  state in pending|ready|starting|connected|stopping|stopped|error
  reason is a fixed platform code (see below)
  cleanup_verified is a JSON boolean
  evidence is a JSON object

Reason vocabularies match the platform sources exactly:
  Windows (ProtocolReason.cs): WINDOWS_REASON_CODES (ok, pending_consent,
    user_denied, not_foreground, permission_required, peer_invalid, not_ready,
    busy, timeout, cancelled, cleanup_failed, cleanup_unverified,
    transport_error, protocol_error, session_mismatch, seq_mismatch,
    unsupported, internal_error).
  Android (WifiDirectBridgeProtocol.java): ANDROID_REASON_CODES
    (awaiting_approval, approved, approval_denied, not_approved, starting,
    connected, already_started, renewed, stopping, stopped, expired, paused,
    adapter_refused, adapter_error, adapter_timeout, evidence_lost,
    evidence_expired, evidence_timeout, host_heartbeat_lost,
    preservation_unsafe, cleanup_unverified).
  REASON_CODES is their union for callers that do not specify an endpoint.
  validate_reply(reply, endpoint="android"|"windows") enforces the exact
  per-wire vocabulary; the supervisor always validates per endpoint.

Terminal error semantics: a bridge reply with state "error" (or Android
"stopped" + "expired"/"paused") is a failed run.  If cleanup_verified is true
on such a terminal reply it confirms only that owned resources are gone:
cleanup may be reported as confirmed/verified, but the run remains failed and
is never promoted to success or to a clean stopped/connected state.

The exact request/response key rules are enforced by validate_request() and
validate_reply().  Replies whose session, config or seq do not match the
request are stale/late replies: they are never accepted; normal operations
fail closed, while stop verification keeps polling status within its bounded
deadline so late replies cannot mask a verified stop.

Supervision model
-----------------
Caller supplies (all external, never synthesized here):
  * config "B1-A".."B1-D" and a matching BridgeAuthorization
  * an explicit external RoleLease (role must match the config, scope must be
    connection_diagnostic, approval_reference must match the authorization)
  * a live collector callable for the real DirectWatchdog: collect(phase)
    where phase is "preflight", "during" or "restoration"; it must return
    the strict observation mapping documented in direct_watchdog.py.  The
    same collector is also called with "during" for independent bounded
    cleanup-monitor samples while cleanup is running.
  * an optional connection_evidence callback.  It is invoked bounded for
    caller-side use only.  Its return value (including True or
    {"verified": true}) is NEVER treated as direct-path proof, and none of its
    returned fields are copied into the report.  This is a connection-only
    supervisor with no payload: every report explicitly states
    direct_delivery = {status: "unconfirmed", confirmed: false,
    payload_bytes: 0, reason: "connection_only_no_payload"}, both when bridge
    states reach connected and when a callback asserts success.

Lifecycle:
  1. DirectWatchdog starts with the external lease; nothing is prepared or
     started until preflight AND at least one during observation are accepted.
  2. prepare is sent to both endpoints (pending is polled with status requests
     until ready or prepare_timeout_s).  start is sent only when both are
     ready, GO endpoint first then client.  Any unknown, timeout, protocol
     error, stale reply or error state cancels the watchdog session.
  3. renew is sent to both endpoints only when DirectWatchdog accepts a NEW
     during observation (accepted_observations increases).  Both wires must
     receive a strictly extending renewal (issued+ttl beyond the prior
     deadline; Windows additionally requires issued_ms strictly greater than
     the previous lease issued_ms).  A renew error, stopping, timeout,
     unknown/stale reply or lost control cancels the watchdog.
  4. On any end (orderly finish, watchdog abort, lease loss, collector fault,
     bridge failure, cancellation) DirectWatchdog runs sequential cleanup:
     first a supervisor step that starts the independent bounded cleanup
     monitor, then stop+verify for owned client endpoint, then owned GO
     endpoint.  Untouched endpoints are skipped.  stop is verified by polling
     status until state=="stopped" with a clean reason and cleanup_verified
     true (or a terminal error/stopped-failure with cleanup_verified true,
     which confirms cleanup while the run remains failed), bounded by
     stop_timeout_s and tolerating late/stale replies.  Cleanup verifies
     separately from restoration; restoration uses the wrapped collector.
     Overall success requires BOTH endpoints to have reached "connected" via
     accepted start/renew replies and both to be connected at finish; calling
     finish() before both are connected produces ok=false
     ("bridge_not_connected_before_finish").
  5. Reports are built after transports are closed.  approval_reference,
     peer identifiers, issuer and secret-like fields are redacted; raw
     transport payloads, command output and stderr are never stored.

Collector faults:
  If the live collector raises, returns a non-mapping, or stalls during
  cleanup monitoring, the supervisor records a collector fault and cancels
  the active watchdog session (when still preflight/running), which stops
  owned bridges through cleanup.  DirectWatchdog enforces its own collector
  timeout/TTL deadlines as well.

Approval waiting:
  The supervisor never issues a lease and never extends approval.  On Android,
  prepare stages pending/awaiting_approval with a local deadline of receipt +
  ttl_ms (max 8000 ms; default ttl_ms=8000).  Status polling does NOT extend
  that deadline, and the supervisor renews only starting/connected sessions.
  The wait is therefore bounded by Android's ttl_ms expiry (stopped/expired,
  handled as prepare_aborted with cleanup confirmed), the external lease
  not_after, DirectWatchdog observation_ttl_s/session_limit_s and
  bridge_policy.prepare_timeout_s.  If approval does not arrive in time the
  session aborts and touched endpoints are stopped/verified.

Fast preservation monitor and active heartbeat:
  Real platform transports (AndroidRunAsBridgeTransport,
  WindowsDirectBridgeTransport) require an explicit FastMonitorManager or a
  two-guard mapping; constructing without one raises
  BridgeConfigError("fast_monitor_required_for_real_platforms").  The fast
  monitor is started alongside DirectWatchdog, must be ready (new accepted
  healthy samples for both endpoints) before any prepare/start, stays active
  through cleanup AND restoration, and is closed only after the watchdog
  reaches terminal state.  A fast guard fault (unhealthy/unknown/stale/
  timeout/replay/schema/host lost/...) cancels the watchdog fail-closed even
  when the full collector or consumer pipe is stuck, and remains a failure of
  the final report.  Fast samples are supplemental: they never bypass full
  preflight, AP-identity, authorization/lease or bridge protocol gates, never
  issue or alter a RoleLease, and never replace restoration checks.

  Renewal is never a blind timer refresh.  A renew is sent only when BOTH the
  full watchdog accepts a NEW during observation AND, when the fast monitor is
  configured, the fast monitor has accepted NEW healthy preservation samples
  from both endpoints since the previous renewal (accepted counts strictly
  increase for both).  Both platforms target a 500 ms active start/renew
  heartbeat independent of the up-to-8000 ms prepare/approval window: Android
  ACTIVE_HEARTBEAT_MS=500 from issued_ms for start/renew, Windows
  extending renewals plus its guardian supervisor heartbeat.  With the fast
  monitor configured the supervisor also enforces a local 500 ms active
  heartbeat window measured from each start/renew attempt; a missed renewal
  deadline cancels the run fail-closed ("active_heartbeat_timeout"), and a
  platform host_heartbeat_lost/expired reply is a terminal failure.  A
  platform cannot be revived by a late renew after its deadline.

  Remaining limits: platform receipt time is not observable by this host;
  transport latency must fit inside issued_ms+500 ms and the platform reply is
  authoritative.  Fast-sample hard bounds are elapsed_ms <= 100 ms and
  effective age <= 500 ms including local clock/lag allowances.  First-sample
  clock-offset calibration cannot prove a pre-existing monitor file was not
  stale before guard start, and an initially unhealthy Android monitor.json
  latches a fail-closed fault; the platform baseline must be healthy before
  the fast guard starts.  The fast guard cannot prove payload delivery, radio
  path quality, or future command acceptance.  Legacy renewal gating based on
  new full during observations alone remains only for callers that omit the
  optional fast monitor on non-real test transports.

Default timeouts:
  BridgePolicy defaults are aligned with the platform sources: ttl_ms=8000,
  request_timeout_s=6.0 (Windows PrepareTimeoutMs/StopTimeoutMs 5000 + IPC),
  prepare_timeout_s=10.0, stop_timeout_s=50.0 (Android
  STARTING_OR_CLEANUP_STOP_TIMEOUT_MS 45000 + margin), stop_poll_interval_s=
  0.25 (covers ~100 ms Android activity tick).  When the caller passes no
  watchdog policy, default_watchdog_policy() uses session_limit_s=180
  (Windows MaxSessionDuration 3 min), cleanup_step_timeout_s=60 and
  cleanup_timeout_s=120 so sequential stop verification fits.
"""
from __future__ import annotations

import copy
import ctypes
import json
import math
import queue
import re
import secrets
import shlex
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from direct_android_transport import (
    ANDROID_INBOX_REL,
    ANDROID_PACKAGE,
    ANDROID_REQUEST_REL,
    ANDROID_STATUS_REL,
    USB_SERIAL_RE,
    AndroidRunAsUsbSession,
    AndroidUsbClockSession,
    AndroidUsbConfigError,
    AndroidUsbTransportError,
    android_clock_session_tokens,
    android_remote_session_tokens,
)
from direct_android_transport import validate_usb_serial as _validate_android_usb_serial
from direct_fast_monitor import (
    FastMonitorError,
    FastMonitorGuard,
    FastMonitorManager,
)
from direct_watchdog import (
    ANDROID_REQUIRED_PERMISSIONS,
    LEASE_SCOPE,
    ROLE_ANDROID_GO,
    ROLE_WINDOWS_GO,
    CleanupStep,
    DirectWatchdog,
    RoleLease,
    WatchdogConfigError,
    WatchdogPolicy,
    WatchdogState,
)

__all__ = [
    "ALLOWED_CONFIGS",
    "ALLOWED_OPS",
    "ANDROID_INBOX_REL",
    "ANDROID_PACKAGE",
    "ANDROID_REQUEST_KEYS",
    "ANDROID_REASON_CODES",
    "ANDROID_REQUEST_REL",
    "ANDROID_STATUS_REL",
    "CONFIG_ROLES",
    "DEFAULT_WINDOWS_BRIDGE",
    "REASON_CODES",
    "REPLY_KEYS",
    "REPLY_STATES",
    "USB_SERIAL_RE",
    "WINDOWS_REASON_CODES",
    "WINDOWS_REQUEST_KEYS",
    "AndroidRunAsBridgeTransport",
    "BridgeAuthorization",
    "BridgeConfigError",
    "BridgePolicy",
    "BridgeProtocolError",
    "BridgeTransportError",
    "ConnectionEvidenceContext",
    "DirectBridgeSupervisor",
    "WindowsDirectBridgeTransport",
    "android_clock_session_tokens",
    "android_remote_session_tokens",
    "android_remote_write_tokens",
    "default_watchdog_policy",
    "reply_matches",
    "sanitize",
    "validate_reply",
    "validate_request",
    "validate_usb_serial",
]

MODULE_VERSION = "v0.6B"
REPORT_SCHEMA = "direct-bridge-report/1"
# Mirrors Android ACTIVE_HEARTBEAT_MS = 500 and the fast sample age bound.
ACTIVE_HEARTBEAT_TIMEOUT_S = 0.5

ROLE_ANDROID_GO_NAME = ROLE_ANDROID_GO
ROLE_WINDOWS_GO_NAME = ROLE_WINDOWS_GO

CONFIG_ROLES = {
    "B1-A": ROLE_ANDROID_GO,
    "B1-B": ROLE_WINDOWS_GO,
    "B1-C": ROLE_ANDROID_GO,
    "B1-D": ROLE_WINDOWS_GO,
}
ALLOWED_CONFIGS = ("B1-A", "B1-B", "B1-C", "B1-D")
ENDPOINTS = ("android", "windows")

ALLOWED_OPS = ("prepare", "start", "renew", "status", "stop")
TTL_MS_MIN = 1000
TTL_MS_MAX = 8000

_REQUEST_COMMON_KEYS = frozenset({"session", "config", "seq", "op", "ttl_ms", "peer", "issued_ms"})
ANDROID_REQUEST_KEYS = _REQUEST_COMMON_KEYS
WINDOWS_REQUEST_KEYS = _REQUEST_COMMON_KEYS | frozenset({"approval_reference"})
REPLY_KEYS = frozenset({"session", "config", "seq", "state", "reason", "cleanup_verified", "evidence"})
REPLY_STATES = ("pending", "ready", "starting", "connected", "stopping", "stopped", "error")
# Exact fixed vocabulary of the Windows host (ProtocolReason.cs), including
# the shared cleanup_unverified code.
WINDOWS_REASON_CODES = (
    "ok",
    "pending_consent",
    "user_denied",
    "not_foreground",
    "permission_required",
    "peer_invalid",
    "not_ready",
    "busy",
    "timeout",
    "cancelled",
    "cleanup_failed",
    "cleanup_unverified",
    "transport_error",
    "protocol_error",
    "session_mismatch",
    "seq_mismatch",
    "unsupported",
    "internal_error",
)
# Exact fixed vocabulary of the Android bridge (WifiDirectBridgeProtocol.java).
ANDROID_REASON_CODES = (
    "awaiting_approval",
    "approved",
    "approval_denied",
    "not_approved",
    "starting",
    "connected",
    "already_started",
    "renewed",
    "stopping",
    "stopped",
    "expired",
    "paused",
    "adapter_refused",
    "adapter_error",
    "adapter_timeout",
    "evidence_lost",
    "evidence_expired",
    "evidence_timeout",
    "host_heartbeat_lost",
    "preservation_unsafe",
    "cleanup_unverified",
)
# Union accepted when no endpoint/wire is specified.  Per-wire validation is
# enforced when endpoint="android" or endpoint="windows" is supplied.
REASON_CODES = tuple(dict.fromkeys(WINDOWS_REASON_CODES + ANDROID_REASON_CODES))

_SESSION_RE = re.compile(r"^[0-9a-f]{32}$")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")
_MAC_TEXT_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")

# ANDROID_PACKAGE (com.fastshare.app.directlab), the app-private relative
# paths and USB_SERIAL_RE are imported from direct_android_transport so the
# bridge and fast monitor target the same separate direct-lab package.
# Legacy fixed write script retained for injected command_runner transports.
_ANDROID_WRITE_SCRIPT = (
    "umask 077 && mkdir -p files/direct-bridge && "
    "cat > files/direct-bridge/request.json.tmp && "
    "mv -f files/direct-bridge/request.json.tmp files/direct-bridge/request.json"
)
DEFAULT_WINDOWS_BRIDGE = (
    Path(__file__).resolve().parent / "wifi_direct_windows" / "bin" / "DirectBridge.exe"
)
WINDOWS_BRIDGE_ARGS = ()  # DirectBridge.exe takes no arguments.

_SENSITIVE_KEYS = frozenset({
    "approval_reference",
    "peer",
    "issuer",
    "winrt",
    "winrt_id",
    "mac",
    "mac_address",
    "password",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "private_key",
    "credential",
    "credentials",
    "pin",
})
_SENSITIVE_KEY_TOKENS = ("approval_reference", "winrt", "mac_address", "password", "secret", "token", "private_key")


# ---------------------------------------------------------------------------
# Errors, protocol helpers and redaction
# ---------------------------------------------------------------------------


class BridgeConfigError(ValueError):
    """Invalid supervisor/authorization/policy/peer configuration."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class BridgeProtocolError(ValueError):
    """Wire protocol violation (request/reply shape or local sequencing)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class BridgeTransportError(RuntimeError):
    """Transport failure expressed as a fixed, non-sensitive code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _config_error_code(config: Any) -> str:
    if isinstance(config, str):
        upper = config.strip().upper()
        if upper in ("B2", "B3") or upper.startswith(("B2-", "B2_", "B3-", "B3_")):
            return "stage_not_permitted"
    return "config_not_allowed"


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in _SENSITIVE_KEYS:
        return True
    return any(token in lowered for token in _SENSITIVE_KEY_TOKENS)


def sanitize(value: Any, scrub: Sequence[str] = ()) -> Any:
    """Recursively redact sensitive keys/values for reports (no secrets persisted)."""
    secrets_to_scrub = [item for item in scrub if isinstance(item, str) and len(item) >= 3]
    if isinstance(value, Mapping):
        output: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if _is_sensitive_key(key_text):
                output[key_text] = "<redacted>"
            else:
                output[key_text] = sanitize(item, secrets_to_scrub)
        return output
    if isinstance(value, (list, tuple)):
        return [sanitize(item, secrets_to_scrub) for item in value]
    if isinstance(value, str):
        result = value
        for secret in sorted(secrets_to_scrub, key=len, reverse=True):
            if secret in result:
                result = result.replace(secret, "<redacted>")
        return _MAC_TEXT_RE.sub("<redacted>", result)
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else "<non-finite>"
    if isinstance(value, (bytes, bytearray)):
        return "<binary>"
    return "<unserializable:" + type(value).__name__ + ">"


def _peer_rule_reason(wire: str, config: str, peer: Any) -> str | None:
    if wire == "android":
        role = CONFIG_ROLES.get(config)
        if role == ROLE_ANDROID_GO:
            return None if peer == "" else "android_peer_must_be_empty"
        if role == ROLE_WINDOWS_GO:
            return None if _MAC_RE.fullmatch(peer) else "android_client_peer_mac_invalid"
        return "request_peer_invalid"
    return None if peer != "" else "windows_peer_required"


def validate_request(
    request: Any,
    *,
    expected_config: str | None = None,
    expected_op: str | None = None,
    wire: str | None = None,
) -> dict:
    """Validate one wire request; raises BridgeProtocolError with a fixed code.

    wire "android" requires exactly the 7 Android keys (no approval_reference);
    wire "windows" requires exactly the 8 Windows keys (with approval_reference).
    wire None accepts either exact shape.  Peer rules are enforced when wire
    is supplied: Android GO peer must be "", Android client peer must be a MAC,
    Windows peer must be a non-empty WinRT ID.
    """
    if wire not in (None, "android", "windows"):
        raise BridgeProtocolError("request_wire_invalid")
    if not isinstance(request, Mapping):
        raise BridgeProtocolError("request_not_object")
    keys = set(request.keys())
    if wire == "android":
        if "approval_reference" in keys:
            raise BridgeProtocolError("approval_reference_not_permitted_on_android_wire")
        if keys != ANDROID_REQUEST_KEYS:
            raise BridgeProtocolError("request_keys_invalid")
        includes_approval = False
    elif wire == "windows":
        if keys != WINDOWS_REQUEST_KEYS:
            raise BridgeProtocolError("request_keys_invalid")
        includes_approval = True
    else:
        if keys == ANDROID_REQUEST_KEYS:
            includes_approval = False
        elif keys == WINDOWS_REQUEST_KEYS:
            includes_approval = True
        else:
            raise BridgeProtocolError("request_keys_invalid")

    session = request.get("session")
    if not isinstance(session, str) or _SESSION_RE.fullmatch(session) is None:
        raise BridgeProtocolError("request_session_invalid")
    config = request.get("config")
    if config not in ALLOWED_CONFIGS:
        raise BridgeProtocolError(_config_error_code(config))
    seq = request.get("seq")
    if not _is_int(seq) or seq <= 0:
        raise BridgeProtocolError("request_seq_invalid")
    op = request.get("op")
    if op not in ALLOWED_OPS:
        raise BridgeProtocolError("op_not_allowed")
    ttl_ms = request.get("ttl_ms")
    if not _is_int(ttl_ms) or not (TTL_MS_MIN <= ttl_ms <= TTL_MS_MAX):
        raise BridgeProtocolError("request_ttl_ms_invalid")
    peer = request.get("peer")
    if not isinstance(peer, str) or len(peer) > 512 or "\x00" in peer:
        raise BridgeProtocolError("request_peer_invalid")
    issued_ms = request.get("issued_ms")
    if not _is_int(issued_ms) or issued_ms < 0:
        raise BridgeProtocolError("request_issued_ms_invalid")
    if includes_approval:
        if not _nonempty_str(request.get("approval_reference")):
            raise BridgeProtocolError("request_approval_reference_invalid")
    if wire is not None:
        peer_reason = _peer_rule_reason(wire, config, peer)
        if peer_reason is not None:
            raise BridgeProtocolError(peer_reason)
    if expected_config is not None and config != expected_config:
        raise BridgeProtocolError("request_config_mismatch")
    if expected_op is not None and op != expected_op:
        raise BridgeProtocolError("request_op_mismatch")
    return dict(request)


def validate_reply(reply: Any, *, endpoint: str | None = None) -> dict:
    """Validate one wire reply; raises BridgeProtocolError with a fixed code.

    endpoint may be "android", "windows" or None.  When supplied, reason must
    belong to that platform's exact fixed vocabulary; None accepts the union.
    """
    if endpoint not in (None, "android", "windows"):
        raise BridgeProtocolError("reply_endpoint_invalid")
    if not isinstance(reply, Mapping):
        raise BridgeProtocolError("reply_not_object")
    if set(reply.keys()) != REPLY_KEYS:
        raise BridgeProtocolError("reply_keys_invalid")
    session = reply.get("session")
    if not isinstance(session, str) or _SESSION_RE.fullmatch(session) is None:
        raise BridgeProtocolError("reply_session_invalid")
    config = reply.get("config")
    if config not in ALLOWED_CONFIGS:
        raise BridgeProtocolError(_config_error_code(config))
    seq = reply.get("seq")
    if not _is_int(seq) or seq <= 0:
        raise BridgeProtocolError("reply_seq_invalid")
    state = reply.get("state")
    if state not in REPLY_STATES:
        raise BridgeProtocolError("reply_state_invalid")
    reason = reply.get("reason")
    if endpoint == "android":
        allowed_reasons = ANDROID_REASON_CODES
    elif endpoint == "windows":
        allowed_reasons = WINDOWS_REASON_CODES
    else:
        allowed_reasons = REASON_CODES
    if not isinstance(reason, str) or reason not in allowed_reasons:
        raise BridgeProtocolError("reply_reason_invalid")
    cleanup_verified = reply.get("cleanup_verified")
    if type(cleanup_verified) is not bool:
        raise BridgeProtocolError("reply_cleanup_verified_invalid")
    evidence = reply.get("evidence")
    if not isinstance(evidence, dict) or not all(isinstance(key, str) for key in evidence):
        raise BridgeProtocolError("reply_evidence_invalid")
    try:
        json.dumps(evidence, allow_nan=False)
    except (TypeError, ValueError):
        raise BridgeProtocolError("reply_evidence_invalid") from None
    return dict(reply)


def reply_matches(reply: Any, request: Any) -> bool:
    """True only when session, config and seq all match the request."""
    if not isinstance(reply, Mapping) or not isinstance(request, Mapping):
        return False
    return (
        reply.get("session") == request.get("session")
        and reply.get("config") == request.get("config")
        and reply.get("seq") == request.get("seq")
    )


# ---------------------------------------------------------------------------
# Authorization, policy and evidence context
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BridgeAuthorization:
    """Externally supplied connection-only authorization matching one config."""

    config: str
    role: str
    approval_reference: str
    connection_only: bool = True
    payload_permitted: bool = False
    stage_c_eligible: bool = False

    def __post_init__(self) -> None:
        if self.config not in ALLOWED_CONFIGS:
            raise BridgeConfigError(_config_error_code(self.config))
        if self.role != CONFIG_ROLES[self.config]:
            raise BridgeConfigError("authorization_role_mismatch")
        if not _nonempty_str(self.approval_reference):
            raise BridgeConfigError("authorization_approval_reference_required")
        if self.connection_only is not True:
            raise BridgeConfigError("authorization_not_connection_only")
        if self.payload_permitted is not False:
            raise BridgeConfigError("payload_not_permitted")
        if self.stage_c_eligible is not False:
            raise BridgeConfigError("stage_c_not_eligible")


@dataclass(frozen=True)
class BridgePolicy:
    """Supervisor timing policy aligned with the Android and Windows bridges.

    Defaults are derived from the platform sources:
      * ttl_ms=8000: protocol maximum, below Android MAX_LEASE_TTL_MS (10000)
        and Windows MaxLeaseLifetime (15000); also the full Android pending
        approval window because status does not extend it.
      * request_timeout_s=6.0: exceeds Windows PrepareTimeoutMs (5000) and
        StopTimeoutMs (5000) plus IPC margin.
      * prepare_timeout_s=10.0: exceeds Windows PrepareTimeoutMs (5000) and
        covers the 8000 ms Android pending approval window plus margin.
      * stop_timeout_s=50.0: exceeds Android STARTING_OR_CLEANUP_STOP_TIMEOUT_MS
        (45000) and Windows StopTimeoutMs (5000); polling continues bounded.
      * stop_poll_interval_s=0.25: covers the ~100 ms Android activity tick and
        adb round trips without busy-polling.
    """

    ttl_ms: int = 8000
    request_timeout_s: float = 6.0
    prepare_timeout_s: float = 10.0
    prepare_poll_interval_s: float = 0.25
    stop_timeout_s: float = 50.0
    stop_poll_interval_s: float = 0.25
    cleanup_monitor_interval_s: float = 0.1
    cleanup_monitor_timeout_s: float = 0.5
    evidence_timeout_s: float = 1.0
    loop_interval_s: float = 0.01

    def __post_init__(self) -> None:
        if not _is_int(self.ttl_ms) or not (TTL_MS_MIN <= self.ttl_ms <= TTL_MS_MAX):
            raise BridgeConfigError("policy_invalid:ttl_ms")
        for name in (
            "request_timeout_s",
            "prepare_timeout_s",
            "prepare_poll_interval_s",
            "stop_timeout_s",
            "stop_poll_interval_s",
            "cleanup_monitor_interval_s",
            "cleanup_monitor_timeout_s",
            "evidence_timeout_s",
            "loop_interval_s",
        ):
            value = getattr(self, name)
            if not _is_number(value) or value <= 0:
                raise BridgeConfigError("policy_invalid:" + name)


def default_watchdog_policy() -> WatchdogPolicy:
    """Watchdog policy sized for the real bridge bounds when caller passes none.

    * session_limit_s=180 matches Windows MaxSessionDuration (3 min) and exceeds
      Android ESTABLISHMENT_TIMEOUT_MS (30 s).
    * cleanup_step_timeout_s=60 exceeds request_timeout_s (6) + stop_timeout_s
      (50) = 56 and covers Android STARTING_OR_CLEANUP_STOP_TIMEOUT_MS (45 s).
    * cleanup_timeout_s=120 exceeds cleanup_monitor_timeout_s + 2 * 56 = 112.5
      for sequential stop of both endpoints.
    All other watchdog defaults (observation_ttl_s=1.0, poll_interval_s=0.1,
    preflight_timeout_s=3.0, collector_timeout_s=1.0, restoration_timeout_s=5.0,
    max_thermal_level=0) remain strict.
    """
    return WatchdogPolicy(
        session_limit_s=180.0,
        cleanup_step_timeout_s=60.0,
        cleanup_timeout_s=120.0,
    )


@dataclass(frozen=True)
class ConnectionEvidenceContext:
    """Read-only context passed to the optional explicit evidence callback."""

    config: str
    role: str
    session: str
    go_endpoint: str
    client_endpoint: str
    states: Mapping[str, str]
    accepted_observations: int
    renewals: int


# ---------------------------------------------------------------------------
# Real transports (never executed by tests)
# ---------------------------------------------------------------------------


def _default_command_runner(args: Sequence[str], *, input_text: str | None, timeout_s: float) -> Any:
    return subprocess.run(
        list(args),
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        timeout=timeout_s,
        shell=False,
        check=False,
    )


def validate_usb_serial(serial: Any) -> str:
    """Return a validated USB-only adb serial or raise BridgeConfigError.

    Wireless adb serials (ip:port or mDNS *_adb-tls-connect._tcp) and
    emulator-* serials are rejected.  Every adb invocation also passes -d so
    only a USB-attached device can be selected.
    """
    try:
        return _validate_android_usb_serial(serial)
    except AndroidUsbConfigError as exc:
        raise BridgeConfigError(exc.code) from None


def android_remote_write_tokens() -> list[str]:
    """Legacy remote argv for the atomic request write (injected runner mode).

    adb shell concatenates its arguments with spaces before handing the string
    to the device shell.  The fixed script is therefore quoted as one remote
    shell word with shlex.quote so &&, > and the paths are interpreted by the
    run-as child shell (inside the app UID), never by the outer adb shell.
    Production transports use the persistent command/status loop from
    direct_android_transport.android_remote_session_tokens instead.
    """
    return ["shell", "run-as", ANDROID_PACKAGE, "sh", "-c", shlex.quote(_ANDROID_WRITE_SCRIPT)]


class AndroidRunAsBridgeTransport:
    """Persistent Android USB run-as app-private inbox + clock transport.

    The default path starts two separate persistent USB-only adb processes
    (see tools/direct_android_transport.py) and reuses each for its lifetime:
      * shell-UID clock-only reader for /proc/uptime (shell builtin read, no
        run-as, no other file access) supplying issued_ms;
      * run-as com.fastshare.app.directlab session for atomic request.json
        writes over stdin and status.json polling until a reply matching
        session/config/seq arrives or the timeout elapses.
    Every adb invocation carries -d (USB target only); an optional serial must
    be a USB serial and is validated against wireless/emulator forms.  No
    activity launch, permission grant or approval automation is performed
    here, and failures never fall back to another reader/transport.

    An explicitly injected command_runner uses the legacy per-command path
    (offline callers/tests only); production construction uses the persistent
    popen_factory path.
    """

    name = "android-runas-bridge"
    # Real platform transports require a configured fast passive monitor guard.
    requires_fast_monitor = True

    def __init__(
        self,
        *,
        adb_path: str = "adb",
        serial: str | None = None,
        command_runner: Callable[..., Any] | None = None,
        popen_factory: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        poll_interval_s: float = 0.05,
        command_timeout_s: float = 2.0,
        lab_apk_path: str | None = None,
    ) -> None:
        if not _nonempty_str(adb_path):
            raise BridgeConfigError("android_adb_path_invalid")
        if serial is not None:
            validate_usb_serial(serial)
        if command_runner is not None and popen_factory is not None:
            raise BridgeConfigError("android_transport_mode_conflict")
        if command_runner is not None and not callable(command_runner):
            raise BridgeConfigError("android_command_runner_invalid")
        if popen_factory is not None and not callable(popen_factory):
            raise BridgeConfigError("android_popen_factory_invalid")
        if not callable(clock) or not callable(sleep):
            raise BridgeConfigError("android_clock_invalid")
        if not _is_number(poll_interval_s) or poll_interval_s <= 0:
            raise BridgeConfigError("android_poll_interval_invalid")
        if not _is_number(command_timeout_s) or command_timeout_s <= 0:
            raise BridgeConfigError("android_command_timeout_invalid")
        self._adb_path = adb_path
        self._serial = serial
        self._runner = command_runner
        self._clock = clock
        self._sleep = sleep
        self._poll_interval_s = float(poll_interval_s)
        self._command_timeout_s = float(command_timeout_s)
        self._closed = False
        self._lock = threading.RLock()
        self._session: AndroidRunAsUsbSession | None = None
        self._clock_session: AndroidUsbClockSession | None = None
        self._lab_apk_path = lab_apk_path
        if lab_apk_path is not None:
            if command_runner is not None or not serial:
                raise BridgeConfigError("android_transport_mode_conflict")
            from direct_java_mailbox import AndroidJavaRadioMailboxSession
            self._session = AndroidJavaRadioMailboxSession(
                lab_apk_path=lab_apk_path, adb_path=adb_path, serial=serial,
                popen_factory=popen_factory, command_timeout_s=command_timeout_s)
            self._clock_session = self._session
        elif command_runner is None:
            try:
                self._session = AndroidRunAsUsbSession(
                    adb_path=adb_path,
                    serial=serial,
                    popen_factory=popen_factory,
                    command_timeout_s=float(command_timeout_s),
                )
                self._clock_session = AndroidUsbClockSession(
                    adb_path=adb_path,
                    serial=serial,
                    popen_factory=popen_factory,
                    command_timeout_s=float(command_timeout_s),
                )
            except AndroidUsbConfigError as exc:
                raise BridgeConfigError(exc.code) from None

    def _base_args(self) -> list[str]:
        # -d restricts transport selection to USB devices only.  A validated
        # USB serial narrows it further; wireless/emulator serials never pass.
        if self._session is not None:
            return self._session.base_args()
        args = [self._adb_path, "-d"]
        if self._serial is not None:
            args.extend(["-s", self._serial])
        return args

    def _run(self, args: list[str], *, input_text: str | None, timeout_s: float) -> tuple[int, str]:
        if not _is_number(timeout_s) or timeout_s <= 0:
            raise BridgeTransportError("android_timeout_invalid")
        try:
            completed = self._runner(list(args), input_text=input_text, timeout_s=float(timeout_s))
        except subprocess.TimeoutExpired:
            raise BridgeTransportError("android_command_timeout") from None
        except OSError:
            raise BridgeTransportError("android_command_failed") from None
        except Exception as exc:
            raise BridgeTransportError("android_command_error:" + type(exc).__name__) from None
        returncode = getattr(completed, "returncode", None)
        stdout = getattr(completed, "stdout", None)
        if not _is_int(returncode) or not isinstance(stdout, str):
            raise BridgeTransportError("android_command_result_invalid")
        return returncode, stdout

    def read_issued_ms(self) -> int:
        with self._lock:
            if self._closed:
                raise BridgeTransportError("android_transport_closed")
        if self._clock_session is not None:
            try:
                return self._clock_session.read_uptime(self._command_timeout_s)
            except AndroidUsbTransportError as exc:
                raise BridgeTransportError(exc.code) from None
        returncode, stdout = self._run(
            self._base_args() + ["shell", "cat", "/proc/uptime"],
            input_text=None,
            timeout_s=self._command_timeout_s,
        )
        if returncode != 0:
            raise BridgeTransportError("android_uptime_failed")
        parts = stdout.split()
        if not parts:
            raise BridgeTransportError("android_uptime_invalid")
        try:
            seconds = float(parts[0])
        except ValueError:
            raise BridgeTransportError("android_uptime_invalid") from None
        if not math.isfinite(seconds) or seconds < 0:
            raise BridgeTransportError("android_uptime_invalid")
        return int(seconds * 1000.0)

    def transact(self, request: Mapping[str, Any], *, timeout_s: float) -> Any:
        with self._lock:
            if self._closed:
                raise BridgeTransportError("android_transport_closed")
        validate_request(request, wire="android")
        if not _is_number(timeout_s) or timeout_s <= 0:
            raise BridgeTransportError("android_timeout_invalid")
        request_copy = dict(request)
        try:
            line = json.dumps(request_copy, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        except (TypeError, ValueError):
            raise BridgeTransportError("android_request_not_serializable") from None
        deadline = self._clock() + float(timeout_s)
        write_timeout = max(0.001, deadline - self._clock())
        if self._session is not None:
            try:
                self._session.write_request(line, timeout_s=write_timeout)
            except AndroidUsbTransportError as exc:
                raise BridgeTransportError(exc.code) from None
        else:
            returncode, _ = self._run(
                self._base_args() + android_remote_write_tokens(),
                input_text=line,
                timeout_s=write_timeout,
            )
            if returncode != 0:
                raise BridgeTransportError("android_write_failed")
        latest: Any = None
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                break
            if self._session is not None:
                try:
                    stdout = self._session.read_status(timeout_s=max(0.001, remaining))
                except AndroidUsbTransportError as exc:
                    raise BridgeTransportError(exc.code) from None
            else:
                returncode, stdout = self._run(
                    self._base_args() + ["shell", "run-as", ANDROID_PACKAGE, "cat", ANDROID_STATUS_REL],
                    input_text=None,
                    timeout_s=max(0.001, remaining),
                )
                if returncode != 0:
                    stdout = None
            if stdout is not None and stdout.strip():
                try:
                    parsed = json.loads(stdout)
                except (json.JSONDecodeError, ValueError):
                    parsed = None
                if parsed is not None:
                    latest = parsed
                    if isinstance(parsed, Mapping) and (
                        parsed.get("session") == request_copy["session"]
                        and parsed.get("config") == request_copy["config"]
                        and parsed.get("seq") == request_copy["seq"]
                    ):
                        return parsed
            remaining = deadline - self._clock()
            if remaining <= 0:
                break
            self._sleep(min(self._poll_interval_s, remaining))
        return latest

    def close(self) -> None:
        with self._lock:
            self._closed = True
            session = self._session
            clock_session = self._clock_session
        first_error: BaseException | None = None
        for item in (session, None if session is clock_session else clock_session):
            if item is None:
                continue
            try:
                item.close()
            except Exception as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error


def _windows_get_tick_count64() -> int:
    if not hasattr(ctypes, "windll"):
        raise BridgeTransportError("windows_tick_unavailable")
    kernel32 = ctypes.windll.kernel32
    kernel32.GetTickCount64.restype = ctypes.c_ulonglong
    return int(kernel32.GetTickCount64())


def _default_popen_factory(args: list[str], **kwargs: Any) -> Any:
    return subprocess.Popen(args, **kwargs)


class WindowsDirectBridgeTransport:
    """Windows DirectBridge.exe private stdin/stdout JSON-lines transport.

    The executable is started lazily with the argument list [exe_path] and
    shell=False; one compact JSON request line is written per command and one
    reply line is expected.  A reply timeout returns None (a late line can
    still arrive and will be rejected by stale seq/session checks).  stderr is
    discarded and never stored.  issued_ms uses GetTickCount64.
    """

    name = "windows-direct-bridge"
    # Real platform transports require a configured fast passive monitor guard.
    requires_fast_monitor = True

    def __init__(
        self,
        *,
        exe_path: str | Path | None = None,
        tick_provider: Callable[[], int] | None = None,
        popen_factory: Callable[..., Any] | None = None,
        tick_monotonic: Callable[[], float] = time.monotonic,
        tick_sleep: Callable[[float], None] = time.sleep,
        tick_wait_timeout_s: float = 0.05,
        foreground_pid: int | None = None,
        foreground_app_path: str | Path | None = None,
        verify_association: bool = False,
    ) -> None:
        path = Path(exe_path) if exe_path is not None else DEFAULT_WINDOWS_BRIDGE
        if not str(path):
            raise BridgeConfigError("windows_bridge_path_invalid")
        if tick_provider is not None and not callable(tick_provider):
            raise BridgeConfigError("windows_tick_provider_invalid")
        if popen_factory is not None and not callable(popen_factory):
            raise BridgeConfigError("windows_popen_factory_invalid")
        if not callable(tick_monotonic) or not callable(tick_sleep):
            raise BridgeConfigError("windows_tick_clock_invalid")
        if not _is_number(tick_wait_timeout_s) or tick_wait_timeout_s <= 0:
            raise BridgeConfigError("windows_tick_timeout_invalid")
        from direct_fast_monitor import _windows_foreground_selection_args
        self._host_args = _windows_foreground_selection_args(foreground_pid, foreground_app_path)
        if type(verify_association) is not bool:
            raise BridgeConfigError("verify_association_invalid")
        if verify_association:
            self._host_args.append("--verify-association")
        self._exe_path = path
        self._tick_provider = tick_provider or _windows_get_tick_count64
        self._popen_factory = popen_factory or _default_popen_factory
        self._using_default_popen = popen_factory is None
        self._tick_monotonic = tick_monotonic
        self._tick_sleep = tick_sleep
        self._tick_wait_timeout_s = float(tick_wait_timeout_s)
        self._last_issued_ms: int | None = None
        self._lock = threading.RLock()
        self._closed = False
        self._broken = False
        self._process: Any = None
        self._reader_thread: threading.Thread | None = None
        self._lines: "queue.Queue[tuple[str, Any]]" = queue.Queue()

    def _read_tick(self) -> int:
        try:
            value = self._tick_provider()
        except BridgeTransportError:
            raise
        except Exception as exc:
            raise BridgeTransportError("windows_tick_error:" + type(exc).__name__) from None
        if not _is_int(value) or value < 0:
            raise BridgeTransportError("windows_tick_invalid")
        return int(value)

    def read_issued_ms(self) -> int:
        """Return GetTickCount64 ms, strictly increasing per transport instance.

        Windows renew requires issued_ms > the previous lease issued_ms
        (DirectBridgeEngine.RenewLocked); a same-millisecond read waits briefly
        for the next tick instead of issuing a non-extending renewal.
        """
        with self._lock:
            if self._closed:
                raise BridgeTransportError("windows_transport_closed")
            value = self._read_tick()
            if self._last_issued_ms is not None and value <= self._last_issued_ms:
                deadline = self._tick_monotonic() + self._tick_wait_timeout_s
                while value <= self._last_issued_ms:
                    if self._tick_monotonic() >= deadline:
                        raise BridgeTransportError("windows_tick_not_advancing")
                    self._tick_sleep(0.001)
                    value = self._read_tick()
            self._last_issued_ms = value
            return value

    def _reader_main(self, stream: Any, sink: "queue.Queue[tuple[str, Any]]") -> None:
        try:
            while True:
                line = stream.readline()
                if line is None or line == "":
                    break
                sink.put(("line", line))
        except Exception:
            sink.put(("error", None))
        finally:
            sink.put(("eof", None))

    def begin_tcp_baseline(self):
        """Start the one-shot lab host before radio preparation."""
        with self._lock:
            if (self._process is not None or "--verify-association" not in self._host_args
                    or "--foreground-pid" not in self._host_args):
                raise BridgeTransportError("windows_baseline_invalid")
            self._host_args.append("--warm-tcp-30")
            self._ensure_started_locked()
            self._baseline_ready = False

    def finish_tcp_baseline(self, timeout_s=6.0):
        with self._lock:
            if getattr(self, "_baseline_ready", None) is not False:
                raise BridgeTransportError("windows_baseline_invalid")
            try:
                reply = self._lines.get(timeout=timeout_s)
            except queue.Empty:
                reply = None
            if reply != ("line", "tcp-ready\n") or self._process.poll() is not None:
                self._broken = True
                raise BridgeTransportError("windows_baseline_failed")
            self._baseline_ready = True

    def _ensure_started_locked(self) -> None:
        if self._closed:
            raise BridgeTransportError("windows_transport_closed")
        if self._broken:
            raise BridgeTransportError("windows_process_unavailable")
        process = self._process
        if process is not None:
            try:
                poll = process.poll()
            except Exception:
                poll = 0
            if poll is None:
                return
            self._broken = True
            raise BridgeTransportError("windows_process_unavailable")
        if self._using_default_popen and not self._exe_path.is_file():
            raise BridgeTransportError("windows_bridge_missing")
        try:
            process = self._popen_factory(
                [str(self._exe_path), *self._host_args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="strict",
                bufsize=1,
                cwd=str(self._exe_path.parent),
                shell=False,
            )
        except OSError:
            raise BridgeTransportError("windows_start_failed") from None
        self._process = process
        self._lines = queue.Queue()
        reader = threading.Thread(
            target=self._reader_main,
            args=(process.stdout, self._lines),
            name="direct-bridge-windows-reader",
            daemon=True,
        )
        self._reader_thread = reader
        reader.start()

    def transact(self, request: Mapping[str, Any], *, timeout_s: float) -> Any:
        validate_request(request, wire="windows")
        if not _is_number(timeout_s) or timeout_s <= 0:
            raise BridgeTransportError("windows_timeout_invalid")
        request_copy = dict(request)
        try:
            line = json.dumps(request_copy, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        except (TypeError, ValueError):
            raise BridgeTransportError("windows_request_not_serializable") from None
        with self._lock:
            if "--warm-tcp-30" in self._host_args and not getattr(self, "_baseline_ready", False):
                raise BridgeTransportError("windows_baseline_pending")
            self._ensure_started_locked()
            try:
                self._process.stdin.write(line)
                self._process.stdin.flush()
            except (BrokenPipeError, OSError, ValueError):
                self._broken = True
                raise BridgeTransportError("windows_write_failed") from None
            sink = self._lines
        try:
            kind, payload = sink.get(timeout=float(timeout_s))
        except queue.Empty:
            return None
        if kind == "eof":
            self._broken = True
            raise BridgeTransportError("windows_process_eof")
        if kind == "error":
            self._broken = True
            raise BridgeTransportError("windows_read_failed")
        text = payload.strip()
        try:
            return json.loads(text)
        except (json.JSONDecodeError, ValueError):
            raise BridgeTransportError("windows_reply_invalid_json") from None

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            process = self._process
            reader = self._reader_thread
            self._process = None
            self._reader_thread = None
        if process is not None:
            try:
                process.stdin.close()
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
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=0.5)


# ---------------------------------------------------------------------------
# Endpoint client and wrapped collector
# ---------------------------------------------------------------------------


class _Endpoint:
    """Per-endpoint request sequencer, issued_ms guard and serialized transport."""

    def __init__(
        self,
        name: str,
        transport: Any,
        *,
        config: str,
        session: str,
        peer: str,
        approval_reference: str,
        ttl_ms: int,
    ) -> None:
        self.name = name
        self.wire = name
        self.transport = transport
        self.config = config
        self.session = session
        self.peer = peer
        self.approval_reference = approval_reference
        self.ttl_ms = ttl_ms
        self.lock = threading.RLock()
        self._seq = 0
        self._last_issued_ms: int | None = None
        self._last_deadline_ms: int | None = None

    _RENEW_TICK_WAIT_S = 0.15

    def _read_issued_for_op(self, op: str) -> int:
        started = time.monotonic()
        while True:
            try:
                issued_ms = self.transport.read_issued_ms()
            except BridgeTransportError:
                raise
            except Exception as exc:
                raise BridgeTransportError("issued_ms_error:" + type(exc).__name__) from None
            if not _is_int(issued_ms) or issued_ms < 0:
                raise BridgeProtocolError("issued_ms_invalid")
            if self._last_issued_ms is not None and issued_ms < self._last_issued_ms:
                raise BridgeProtocolError("issued_ms_regression")
            if op == "renew" and self._last_issued_ms is not None:
                # Windows renew requires issued_ms strictly greater than the
                # previous lease issued_ms (DirectBridgeEngine.RenewLocked);
                # both wires require issued+ttl to strictly extend the prior
                # command deadline, otherwise the renewal is not extending.
                windows_ok = self.wire != "windows" or issued_ms > self._last_issued_ms
                extends = self._last_deadline_ms is None or (issued_ms + self.ttl_ms) > self._last_deadline_ms
                if not (windows_ok and extends):
                    if time.monotonic() - started >= self._RENEW_TICK_WAIT_S:
                        raise BridgeProtocolError("renew_not_extending")
                    time.sleep(0.004)
                    continue
            return issued_ms

    def transact(self, op: str, *, timeout_s: float) -> tuple[dict, Any]:
        with self.lock:
            timeout = float(timeout_s)
            if not math.isfinite(timeout) or timeout <= 0:
                raise BridgeTransportError("timeout_invalid")
            issued_ms = self._read_issued_for_op(op)
            seq = self._seq + 1
            request = {
                "session": self.session,
                "config": self.config,
                "seq": seq,
                "op": op,
                "ttl_ms": self.ttl_ms,
                "peer": self.peer,
                "issued_ms": issued_ms,
            }
            if self.wire == "windows":
                request["approval_reference"] = self.approval_reference
            validate_request(request, expected_config=self.config, expected_op=op, wire=self.wire)
            self._seq = seq
            self._last_issued_ms = issued_ms
            self._last_deadline_ms = issued_ms + self.ttl_ms
            try:
                reply = self.transport.transact(copy.deepcopy(request), timeout_s=timeout)
            except (BridgeTransportError, BridgeProtocolError):
                raise
            except Exception as exc:
                raise BridgeTransportError("transport_exception:" + type(exc).__name__) from None
            return copy.deepcopy(request), reply


class _SupervisedCollector:
    """Wraps the caller's live collector for DirectWatchdog and cleanup monitor."""

    def __init__(self, live_collector: Callable[[str], Any], supervisor: "DirectBridgeSupervisor") -> None:
        self._live = live_collector
        self._supervisor = supervisor
        # _calls_lock only protects the phase list and is never held while the
        # caller's collector runs, so report building cannot block on a stalled
        # collector.  _run_lock serializes live collector invocations.
        self._calls_lock = threading.Lock()
        self._run_lock = threading.RLock()
        self._calls: list[str] = []
        self.restoration_checks: list[dict] | None = None
        self.restoration_check_error: str | None = None

    def calls(self) -> list[str]:
        with self._calls_lock:
            return list(self._calls)

    def _call_live(self, phase: str, fault_phase: str) -> Any:
        try:
            observation = self._live(phase)
        except BaseException as exc:
            self._supervisor._on_collector_fault(fault_phase, "collector_error:" + type(exc).__name__)
            raise
        if not isinstance(observation, Mapping):
            self._supervisor._on_collector_fault(fault_phase, "observation_invalid")
        return observation

    def _invoke(self, phase: str, fault_phase: str) -> Any:
        with self._calls_lock:
            self._calls.append(phase)
        with self._run_lock:
            observation = self._call_live(phase, fault_phase)
            if phase == "restoration" and isinstance(observation, Mapping):
                watchdog = self._supervisor._watchdog
                if watchdog is not None:
                    try:
                        checks = watchdog.check_observation("restoration", observation)
                    except Exception as exc:
                        self.restoration_checks = None
                        self.restoration_check_error = "check_error:" + type(exc).__name__
                    else:
                        self.restoration_checks = copy.deepcopy(checks)
                        self.restoration_check_error = None
            return observation

    def __call__(self, phase: str) -> Any:
        return self._invoke(phase, phase)

    def bounded_check(self, phase: str, timeout_s: float) -> tuple[str, Any]:
        """Run one bounded live sample; returns ("ok"|"error"|"timeout", value)."""
        done = threading.Event()
        box: dict[str, Any] = {}

        def worker() -> None:
            try:
                box["observation"] = self._invoke(phase, "cleanup")
            except BaseException as exc:
                box["error"] = type(exc).__name__
            finally:
                done.set()

        thread = threading.Thread(target=worker, name="direct-bridge-monitor-collector", daemon=True)
        thread.start()
        if not done.wait(timeout_s):
            return "timeout", "collector_timeout"
        if "error" in box:
            return "error", box["error"]
        return "ok", box.get("observation")


# ---------------------------------------------------------------------------
# Supervisor
# ---------------------------------------------------------------------------


class DirectBridgeSupervisor:
    """Connection-only supervisor wiring DirectWatchdog to bridge transports."""

    def __init__(
        self,
        *,
        config: str,
        authorization: BridgeAuthorization,
        lease: RoleLease,
        live_collector: Callable[[str], Any],
        transports: Mapping[str, Any],
        windows_peer_id: str,
        android_client_peer_mac: str = "",
        bridge_policy: BridgePolicy | None = None,
        policy: WatchdogPolicy | None = None,
        cancel_event: Any = None,
        connection_evidence: Callable[[ConnectionEvidenceContext], Any] | None = None,
        session_id: str | None = None,
        fast_monitor: FastMonitorManager | Mapping[str, FastMonitorGuard] | None = None,
    ) -> None:
        if config not in ALLOWED_CONFIGS:
            raise BridgeConfigError(_config_error_code(config))
        self._role = CONFIG_ROLES[config]
        if not isinstance(authorization, BridgeAuthorization):
            raise BridgeConfigError("authorization_required")
        if authorization.config != config:
            raise BridgeConfigError("authorization_config_mismatch")
        if authorization.role != self._role:
            raise BridgeConfigError("authorization_role_mismatch")
        if not isinstance(lease, RoleLease):
            raise BridgeConfigError("lease_required")
        if lease.role != self._role:
            raise BridgeConfigError("lease_role_mismatch")
        if lease.scope != LEASE_SCOPE:
            raise BridgeConfigError("lease_scope_not_allowed")
        if lease.stage_c_eligible is not False:
            raise BridgeConfigError("stage_c_not_eligible")
        if lease.approval_reference != authorization.approval_reference:
            raise BridgeConfigError("lease_approval_reference_mismatch")
        if not callable(live_collector):
            raise BridgeConfigError("live_collector_required")
        if connection_evidence is not None and not callable(connection_evidence):
            raise BridgeConfigError("connection_evidence_not_callable")
        if cancel_event is not None and not callable(getattr(cancel_event, "is_set", None)):
            raise BridgeConfigError("cancel_event_invalid")
        if bridge_policy is None:
            bridge_policy = BridgePolicy()
        if not isinstance(bridge_policy, BridgePolicy):
            raise BridgeConfigError("bridge_policy_invalid")
        if policy is None:
            policy = default_watchdog_policy()
        if not isinstance(policy, WatchdogPolicy):
            raise BridgeConfigError("watchdog_policy_invalid")
        self._validate_policy_compatibility(policy, bridge_policy)

        if not _nonempty_str(windows_peer_id) or len(windows_peer_id) > 512 or "\x00" in windows_peer_id:
            raise BridgeConfigError("windows_peer_id_invalid")
        if self._role == ROLE_ANDROID_GO:
            if android_client_peer_mac != "":
                raise BridgeConfigError("android_peer_must_be_empty_for_android_go")
            android_peer = ""
        else:
            if not isinstance(android_client_peer_mac, str) or _MAC_RE.fullmatch(android_client_peer_mac) is None:
                raise BridgeConfigError("android_client_peer_mac_invalid")
            android_peer = android_client_peer_mac
        if not isinstance(transports, Mapping) or not all(name in transports for name in ENDPOINTS):
            raise BridgeConfigError("transports_required")
        for name in ENDPOINTS:
            transport = transports[name]
            if not all(callable(getattr(transport, attr, None)) for attr in ("transact", "read_issued_ms", "close")):
                raise BridgeConfigError("transport_invalid:" + name)
        normalized_fast_monitor: FastMonitorManager | None = None
        if fast_monitor is not None:
            if isinstance(fast_monitor, FastMonitorManager):
                normalized_fast_monitor = fast_monitor
            elif isinstance(fast_monitor, Mapping):
                try:
                    normalized_fast_monitor = FastMonitorManager(fast_monitor)
                except FastMonitorError:
                    raise BridgeConfigError("fast_monitor_invalid") from None
            else:
                raise BridgeConfigError("fast_monitor_invalid")
            if not all(name in normalized_fast_monitor.guards for name in ENDPOINTS):
                raise BridgeConfigError("fast_monitor_invalid")
        requires_fast_monitor = any(
            getattr(transports[name], "requires_fast_monitor", False) is True for name in ENDPOINTS
        )
        if requires_fast_monitor and normalized_fast_monitor is None:
            raise BridgeConfigError("fast_monitor_required_for_real_platforms")
        if session_id is None:
            session_id = secrets.token_hex(16)
        if not isinstance(session_id, str) or _SESSION_RE.fullmatch(session_id) is None:
            raise BridgeConfigError("session_id_invalid")

        self._config = config
        self._authorization = authorization
        self._lease = lease
        self._live_collector = live_collector
        self._transports = {"android": transports["android"], "windows": transports["windows"]}
        self._windows_peer_id = windows_peer_id
        self._android_peer = android_peer
        self._bridge_policy = bridge_policy
        self._policy = policy
        self._cancel_event = cancel_event
        self._connection_evidence_callback = connection_evidence
        self._fast_monitor = normalized_fast_monitor
        self._fast_monitor_required = requires_fast_monitor
        self._fast_monitor_failure: str | None = None
        self._fast_monitor_close_error: str | None = None
        self._session = session_id
        self._approval_reference = authorization.approval_reference
        self._scrub_values = [
            value for value in (self._approval_reference, windows_peer_id, android_peer) if value
        ]

        self._go_endpoint = "android" if self._role == ROLE_ANDROID_GO else "windows"
        self._client_endpoint = "windows" if self._role == ROLE_ANDROID_GO else "android"
        self._peers = {"android": android_peer, "windows": windows_peer_id}
        self._endpoints = {
            name: _Endpoint(
                name,
                self._transports[name],
                config=config,
                session=session_id,
                peer=self._peers[name],
                approval_reference=self._approval_reference,
                ttl_ms=bridge_policy.ttl_ms,
            )
            for name in ENDPOINTS
        }

        self._state_lock = threading.RLock()
        self._run_started = False
        self._watchdog: DirectWatchdog | None = None
        self._wrapper: _SupervisedCollector | None = None
        self._wd_final: dict | None = None
        self._owned = {"android": False, "windows": False}
        self._prepared = {"android": False, "windows": False}
        self._started = {"android": False, "windows": False}
        self._bridge_states = {"android": "unknown", "windows": "unknown"}
        # Last states reported by accepted start/renew replies (cleanup replies
        # never overwrite these), plus whether each endpoint ever reached
        # "connected".  Overall success requires both connected at finish.
        self._active_states = {"android": "unknown", "windows": "unknown"}
        self._ever_connected = {"android": False, "windows": False}
        # Terminal failures reported by a bridge (state error, or Android
        # stopped/expired or stopped/paused).  cleanup_verified true confirms
        # cleanup only; the run remains failed and is never promoted.
        self._terminal_errors: dict[str, dict] = {}
        self._terminal_cleanup_confirmed = {"android": False, "windows": False}
        self._live_evidence = {}
        self._bridge_active = False
        self._bridge_session_started = False
        self._renewals = 0
        self._last_renewed_accepted = 0
        self._last_renewed_preservation = {"android": 0, "windows": 0}
        self._heartbeat_started_at: float | None = None
        self._orchestration_failure: str | None = None
        self._requests: list[dict] = []
        self._replies: list[dict] = []
        self._late_replies: list[dict] = []
        self._invalid_replies: list[dict] = []
        self._events: list[dict] = []
        self._stop_results: dict[str, dict] = {}
        self._stop_order = [self._client_endpoint, self._go_endpoint]
        self._transport_close_errors: list[dict] = []
        self._transports_closed = False
        self._collector_faults: list[dict] = []
        # Fixed schema only.  Callback results are never copied into reports,
        # never treated as direct-path proof, and never confirm payload delivery.
        self._connection_evidence: dict = {
            "callback_configured": False,
            "callback_invoked": False,
            "callback_outcome": "not_configured",
            "callback_detail": None,
        }
        self._direct_delivery = {
            "status": "unconfirmed",
            "confirmed": False,
            "payload_bytes": 0,
            "reason": "connection_only_no_payload",
        }
        self._connection_evidence_evaluated = False

        self._monitor_lock = threading.RLock()
        self._monitor_thread: threading.Thread | None = None
        self._monitor_stop: threading.Event | None = None
        self._monitor_first_sample = threading.Event()
        self._monitor_ran = False
        self._monitor_samples = 0
        self._monitor_ok_samples = 0
        self._cleanup_monitor_failures: list[dict] = []
        self._monitor_last_checks: list[dict] | None = None
        self._watchdog_policy_compat_note = (
            "cleanup_step_timeout_s must exceed max(cleanup_monitor_timeout_s, "
            "request_timeout_s + stop_timeout_s); cleanup_timeout_s must exceed "
            "cleanup_monitor_timeout_s + 2*(request_timeout_s + stop_timeout_s)"
        )

    @staticmethod
    def _validate_policy_compatibility(policy: WatchdogPolicy, bridge_policy: BridgePolicy) -> None:
        step_need = max(bridge_policy.cleanup_monitor_timeout_s, bridge_policy.request_timeout_s + bridge_policy.stop_timeout_s)
        if policy.cleanup_step_timeout_s <= step_need:
            raise BridgeConfigError("watchdog_policy_cleanup_step_timeout_too_short")
        total_need = bridge_policy.cleanup_monitor_timeout_s + 2 * (bridge_policy.request_timeout_s + bridge_policy.stop_timeout_s)
        if policy.cleanup_timeout_s <= total_need:
            raise BridgeConfigError("watchdog_policy_cleanup_timeout_too_short")

    # -- public surface -----------------------------------------------------

    @property
    def config(self) -> str:
        return self._config

    @property
    def role(self) -> str:
        return self._role

    @property
    def session(self) -> str:
        return self._session

    def finish(self) -> bool:
        """Request orderly end of the running watchdog session."""
        watchdog = self._watchdog
        return bool(watchdog is not None and watchdog.finish())

    def cancel(self, reason: str = "operator") -> bool:
        """Cancel the active watchdog session (cleanup stops owned bridges)."""
        watchdog = self._watchdog
        return bool(watchdog is not None and watchdog.cancel(reason))

    def status(self) -> dict:
        with self._state_lock:
            watchdog = self._watchdog
            return {
                "watchdog_state": None if watchdog is None else watchdog.state.value,
                "accepted_observations": 0 if watchdog is None else watchdog.accepted_observations,
                "bridge_active": self._bridge_active,
                "session_started": self._bridge_session_started,
                "owned": dict(self._owned),
                "prepared": dict(self._prepared),
                "started": dict(self._started),
                "states": dict(self._bridge_states),
                "active_states": dict(self._active_states),
                "connected": dict(self._ever_connected),
                "terminal_errors": copy.deepcopy(self._terminal_errors),
                "fast_monitor_failure": self._fast_monitor_failure,
                "fast_monitor_ready": None if self._fast_monitor is None else self._fast_monitor.ready,
                "renewals": self._renewals,
                "failure": self._orchestration_failure,
                "session": self._session,
                "owned_endpoints": [name for name in ENDPOINTS if self._owned[name]],
            }

    def run(self) -> dict:
        """Run one supervised connection-only diagnostic; returns a redacted report."""
        with self._state_lock:
            if self._run_started:
                raise BridgeConfigError("supervisor_already_ran")
            self._run_started = True
        self._wrapper = _SupervisedCollector(self._live_collector, self)
        cleanup_steps = [
            CleanupStep(
                name="supervisor:cleanup-monitor",
                kind="resource",
                callback=self._cleanup_step_monitor,
            ),
            CleanupStep(
                name="bridge:stop:" + self._client_endpoint,
                kind="resource",
                callback=self._make_stop_callback(self._client_endpoint),
            ),
            CleanupStep(
                name="bridge:stop:" + self._go_endpoint,
                kind="resource",
                callback=self._make_stop_callback(self._go_endpoint),
            ),
        ]
        watchdog = DirectWatchdog(
            role=self._role,
            lease=self._lease,
            collect=self._wrapper,
            cleanup_steps=cleanup_steps,
            policy=self._policy,
            cancel_event=self._cancel_event,
        )
        self._watchdog = watchdog
        try:
            if self._fast_monitor is not None:
                self._fast_monitor.bind_fault_handler(self._on_fast_monitor_fault)
                try:
                    self._fast_monitor.start()
                except Exception as exc:
                    self._on_fast_monitor_fault("start_failed:" + type(exc).__name__)
            started = watchdog.start()
            if started and self._fast_monitor_failure is not None:
                # Fast monitor faulted before/while the watchdog started:
                # cancel immediately (fails closed in preflight, no bridge ops).
                try:
                    watchdog.cancel("bridge_failure:" + self._fast_monitor_failure)
                except Exception:
                    pass
            if not started:
                self._wd_final = watchdog.wait(1.0) or watchdog.report()
            else:
                try:
                    self._orchestrate()
                except BaseException as exc:
                    reason = "supervisor_error:" + type(exc).__name__
                    self._note_failure(reason)
                    try:
                        watchdog.cancel("bridge_failure:" + reason)
                    except Exception:
                        pass
                self._wd_final = self._wait_watchdog(watchdog)
                self._stop_monitor()
                watchdog.join(2.0)
        finally:
            self._stop_monitor()
            # Keep the fast monitor active through cleanup AND restoration;
            # close it only after the watchdog has reached terminal state.
            self._close_fast_monitor()
            self._close_transports()
        return self._finalize()

    # -- state / event helpers ---------------------------------------------

    def _record_event(self, event: str, detail: Any = None) -> None:
        with self._state_lock:
            self._events.append({"at": time.monotonic(), "event": event, "detail": detail})

    def _note_failure(self, reason: str) -> None:
        with self._state_lock:
            first = self._orchestration_failure is None
            if first:
                self._orchestration_failure = reason
                self._events.append({"at": time.monotonic(), "event": "orchestration_failure", "detail": reason})
        if first:
            watchdog = self._watchdog
            if watchdog is not None and watchdog.state in (WatchdogState.PREFLIGHT, WatchdogState.RUNNING):
                try:
                    watchdog.cancel("bridge_failure:" + reason)
                except Exception:
                    pass

    def _on_collector_fault(self, phase: str, reason: str) -> None:
        watchdog = self._watchdog
        cancel_requested = False
        if watchdog is not None and watchdog.state in (WatchdogState.PREFLIGHT, WatchdogState.RUNNING):
            try:
                cancel_requested = bool(watchdog.cancel("collector_fault:" + phase + ":" + reason))
            except Exception:
                cancel_requested = False
        record = {
            "at": time.monotonic(),
            "phase": phase,
            "reason": reason,
            "watchdog_cancel_requested": cancel_requested,
        }
        with self._state_lock:
            self._collector_faults.append(record)
            self._events.append({
                "at": record["at"],
                "event": "collector_fault",
                "detail": phase + ":" + reason,
            })

    def _on_fast_monitor_fault(self, monitor_reason: str) -> None:
        reason = str(monitor_reason) if monitor_reason else "internal_error"
        self._note_fast_monitor_failure(reason)

    def _note_fast_monitor_failure(self, monitor_reason: str) -> None:
        failure = "fast_monitor_fault:" + monitor_reason
        first = False
        with self._state_lock:
            if self._fast_monitor_failure is None:
                self._fast_monitor_failure = failure
                first = True
                self._events.append({
                    "at": time.monotonic(),
                    "event": "fast_monitor_fault",
                    "detail": monitor_reason,
                })
            failure = self._fast_monitor_failure
        # Fast guard faults are fail-closed: record a supervisor failure and
        # cancel an active session, even if the full collector is stuck.
        self._note_failure(failure)
        watchdog = self._watchdog
        if watchdog is not None and watchdog.state in (WatchdogState.PREFLIGHT, WatchdogState.RUNNING):
            try:
                if not watchdog.cancel("bridge_failure:" + failure):
                    # Already aborting/terminal; nothing more to cancel.
                    pass
            except Exception:
                pass

    def _fast_monitor_renewal_gate(self) -> bool:
        """Fail closed if the fast monitor faulted or is no longer healthy."""
        manager = self._fast_monitor
        if manager is None:
            return True
        failure = manager.failure_reason
        if failure is not None:
            self._on_fast_monitor_fault(failure)
            return False
        if not manager.healthy:
            self._note_failure("fast_monitor_unhealthy")
            return False
        return True

    def _active_heartbeat_deadline_expired_for(self, started_at: float | None) -> bool:
        if self._fast_monitor is None or started_at is None:
            return False
        return (time.monotonic() - started_at) >= ACTIVE_HEARTBEAT_TIMEOUT_S

    def _active_heartbeat_deadline_expired(self) -> bool:
        with self._state_lock:
            started = self._heartbeat_started_at
        return self._active_heartbeat_deadline_expired_for(started)

    def _wait_fast_monitor_ready(self) -> bool:
        manager = self._fast_monitor
        if manager is None:
            return True
        watchdog = self._watchdog
        while True:
            with self._state_lock:
                failure = self._fast_monitor_failure
            if failure is not None:
                self._note_failure(failure)
                return False
            monitor_failure = manager.failure_reason
            if monitor_failure is not None:
                self._on_fast_monitor_fault(monitor_failure)
                return False
            if manager.ready:
                return True
            if watchdog is None or watchdog.state is not WatchdogState.RUNNING:
                return False
            time.sleep(self._bridge_policy.loop_interval_s)

    def _close_fast_monitor(self) -> None:
        manager = self._fast_monitor
        if manager is None:
            return
        try:
            manager.close()
        except Exception as exc:
            self._fast_monitor_close_error = "fast_monitor_close_failed:" + type(exc).__name__
            with self._state_lock:
                self._events.append({
                    "at": time.monotonic(),
                    "event": "fast_monitor_close_error",
                    "detail": type(exc).__name__,
                })

    def _harvest_watchdog_collector_fault(self, wd_report: dict | None) -> None:
        if not isinstance(wd_report, Mapping):
            return
        abort = wd_report.get("abort_reason") or ""
        reason = None
        if abort == "collector_timeout":
            reason = "collector_timeout"
        elif isinstance(abort, str) and abort.startswith("collector_error:"):
            reason = abort
        if reason is None:
            return
        with self._state_lock:
            already = any(
                item.get("reason") == reason and item.get("phase") in ("preflight", "during", "watchdog")
                for item in self._collector_faults
            )
            if already:
                return
            record = {
                "at": time.monotonic(),
                "phase": "watchdog",
                "reason": reason,
                "watchdog_cancel_requested": False,
            }
            self._collector_faults.append(record)
            self._events.append({"at": record["at"], "event": "collector_fault", "detail": "watchdog:" + reason})

    def _wait_watchdog(self, watchdog: DirectWatchdog) -> dict:
        policy = self._policy
        limit = (
            policy.preflight_timeout_s
            + policy.session_limit_s
            + policy.cleanup_timeout_s
            + policy.restoration_timeout_s
            + 4 * policy.collector_timeout_s
            + 10.0
        )
        report = watchdog.wait(limit)
        if report is None:
            self._note_failure("watchdog_wait_timeout")
            try:
                watchdog.cancel("watchdog_wait_timeout")
            except Exception:
                pass
            report = watchdog.wait(2.0)
            if report is None:
                report = watchdog.report()
        return report

    # -- request/reply recording -------------------------------------------

    def _record_request(self, endpoint: str, request: Mapping[str, Any]) -> None:
        clean = sanitize(dict(request), self._scrub_values)
        clean["endpoint"] = endpoint
        with self._state_lock:
            self._requests.append(clean)

    def _record_reply(self, endpoint: str, reply: Mapping[str, Any], op: str) -> None:
        clean = sanitize(dict(reply), self._scrub_values)
        clean["endpoint"] = endpoint
        clean["op"] = op
        with self._state_lock:
            self._replies.append(clean)
            self._bridge_states[endpoint] = reply["state"]

    def _record_invalid_reply(self, endpoint: str, request: Mapping[str, Any], op: str, code: str) -> None:
        with self._state_lock:
            self._invalid_replies.append({"endpoint": endpoint, "op": op, "seq": request.get("seq"), "error": code})

    def _record_late_reply(self, endpoint: str, request: Mapping[str, Any], reply: Mapping[str, Any], op: str) -> None:
        with self._state_lock:
            self._late_replies.append({
                "endpoint": endpoint,
                "op": op,
                "request_seq": request.get("seq"),
                "reply_seq": reply.get("seq"),
                "reply_session_match": reply.get("session") == request.get("session"),
                "reply_config_match": reply.get("config") == request.get("config"),
                "reply_seq_match": reply.get("seq") == request.get("seq"),
                "state": reply.get("state"),
                "reason": reply.get("reason"),
            })

    # -- main orchestration (supervisor thread = caller of run) -------------

    def _ensure_running(self) -> bool:
        with self._state_lock:
            if self._orchestration_failure is not None:
                return False
        watchdog = self._watchdog
        return bool(watchdog is not None and watchdog.state is WatchdogState.RUNNING)

    def _sleep_while_running(self, seconds: float) -> bool:
        end = time.monotonic() + max(0.0, float(seconds))
        while True:
            if not self._ensure_running():
                return False
            remaining = end - time.monotonic()
            if remaining <= 0:
                return True
            time.sleep(min(remaining, 0.01))

    def _request_once(self, endpoint_name: str, op: str, timeout_s: float) -> dict | None:
        endpoint = self._endpoints[endpoint_name]
        began = time.monotonic()
        try:
            request, raw_reply = endpoint.transact(op, timeout_s=timeout_s)
        except BridgeTransportError as exc:
            self._note_failure("transport_error:" + endpoint_name + ":" + exc.code)
            return None
        except BridgeProtocolError as exc:
            self._note_failure("protocol_error:" + endpoint_name + ":" + exc.code)
            return None
        self._record_request(endpoint_name, request)
        if raw_reply is None:
            self._note_failure("timeout:" + endpoint_name + ":" + op)
            return None
        try:
            reply = validate_reply(raw_reply, endpoint=endpoint_name)
        except BridgeProtocolError as exc:
            self._record_invalid_reply(endpoint_name, request, op, exc.code)
            self._note_failure("protocol_error:" + endpoint_name + ":" + exc.code)
            return None
        self._record_reply(endpoint_name, reply, op)
        if not reply_matches(reply, request):
            self._record_late_reply(endpoint_name, request, reply, op)
            self._note_failure("stale_reply:" + endpoint_name + ":" + op)
            return None
        if op in ("start", "renew"):
            with self._state_lock:
                if reply["state"] == "connected":
                    evidence = copy.deepcopy(reply["evidence"])
                    generation = request["seq"]
                    if endpoint_name == "android" and self._fast_monitor_required:
                        generation = evidence.get("group_seq")
                        sampled = evidence.get("group_sampled_ms")
                        if not (_is_int(generation) and generation > 0 and _is_int(sampled)
                                and 0 < sampled <= request["issued_ms"] + 500):
                            self._live_evidence.pop(endpoint_name, None)
                            return reply
                        # Use the original group-query time. A later IPC poll
                        # cannot refresh it. Allow for /proc/uptime truncation.
                        began -= (max(0, request["issued_ms"] - sampled) + 10) / 1000
                    self._live_evidence[endpoint_name] = (began, generation, evidence)
                else:
                    self._live_evidence.pop(endpoint_name, None)
        return reply

    def current_path(self):
        """Private, matched, live observations only. Never serialize this data."""
        with self._state_lock:
            if (not self._bridge_active or self._orchestration_failure or self._fast_monitor is None
                    or self._watchdog is None or len(self._live_evidence) != 2
                    or any(self._active_states.get(end) != "connected" for end in ENDPOINTS)):
                return None
            samples = copy.deepcopy(self._live_evidence)
        proof = self._watchdog.current_observation()
        if proof is None or not self._fast_monitor.healthy or self._active_heartbeat_deadline_expired():
            return None
        guards = {name: guard.current_sample() for name, guard in self._fast_monitor.guards.items()}
        if not all(guards.values()):
            return None
        oldest = min(proof[1], *(v[0] for v in samples.values()), *(g[1] for g in guards.values()))
        if not 0 <= time.monotonic() - oldest < .5:
            return None
        return (oldest, proof[0], samples, guards)

    def _orchestrate(self) -> None:
        watchdog = self._watchdog
        assert watchdog is not None
        # Phase 1: wait for accepted preflight + first accepted during sample.
        while True:
            state = watchdog.state
            if state is WatchdogState.RUNNING:
                if watchdog.accepted_observations >= 1:
                    break
                time.sleep(self._bridge_policy.loop_interval_s)
                continue
            if state is WatchdogState.PREFLIGHT:
                time.sleep(self._bridge_policy.loop_interval_s)
                continue
            self._harvest_watchdog_collector_fault(watchdog.report())
            return
        # Fast monitor must be ready (fresh healthy samples for both
        # endpoints) before any prepare/start is allowed.
        if not self._wait_fast_monitor_ready():
            return
        # Phase 2: prepare both endpoints, then start GO first and client second.
        if not self._ensure_running():
            return
        # Windows pairing enumeration can consume most of Android's 8 s
        # human approval window. Prepare it first for physical sessions.
        first, second = (("windows", "android") if self._fast_monitor_required else
                         (self._go_endpoint, self._client_endpoint))
        if not self._prepare_endpoint(first):
            return
        if not self._ensure_running():
            return
        if not self._prepare_endpoint(second):
            return
        if not self._ensure_running():
            return
        # Platform active start/renew heartbeat window starts at GO start
        # command issuance (fresh issued_ms within 500 ms); prepare/approval
        # waiting is governed by the separate 8 s UI/staging TTL.
        heartbeat_started_at = time.monotonic()
        if not self._start_endpoint(self._go_endpoint):
            return
        if not self._ensure_running():
            return
        if self._active_heartbeat_deadline_expired_for(heartbeat_started_at):
            self._note_failure("active_heartbeat_timeout")
            return
        if not self._start_endpoint(self._client_endpoint):
            return
        with self._state_lock:
            self._bridge_active = True
            self._bridge_session_started = True
            self._last_renewed_accepted = watchdog.accepted_observations
            if self._fast_monitor is not None:
                self._last_renewed_preservation = self._fast_monitor.accepted_counts()
                self._heartbeat_started_at = heartbeat_started_at
            self._events.append({
                "at": time.monotonic(),
                "event": "bridge_session_started",
                "detail": self._go_endpoint + "->" + self._client_endpoint,
            })
        self._evaluate_connection_evidence()
        # Phase 3: renew only on a NEW accepted full during observation AND
        # (when configured) NEW accepted healthy preservation samples from
        # both endpoints.  Never a blind timer refresh.
        while True:
            state = watchdog.state
            if state is not WatchdogState.RUNNING:
                self._harvest_watchdog_collector_fault(watchdog.report())
                return
            with self._state_lock:
                failed = self._orchestration_failure is not None
            if failed:
                time.sleep(self._bridge_policy.loop_interval_s)
                continue
            if not self._fast_monitor_renewal_gate():
                return
            if self._active_heartbeat_deadline_expired():
                self._note_failure("active_heartbeat_timeout")
                return
            accepted = watchdog.accepted_observations
            preservation_counts = None
            preservation_new = True
            if self._fast_monitor is not None:
                preservation_counts = self._fast_monitor.accepted_counts()
                preservation_new = all(
                    preservation_counts[name] > self._last_renewed_preservation[name]
                    for name in ENDPOINTS
                )
            if accepted > self._last_renewed_accepted and preservation_new:
                renewal_started_at = time.monotonic()
                if not self._renew_pair():
                    return
                with self._state_lock:
                    self._last_renewed_accepted = accepted
                    if preservation_counts is not None:
                        self._last_renewed_preservation = preservation_counts
                    if self._fast_monitor is not None:
                        self._heartbeat_started_at = renewal_started_at
                    self._renewals += 1
                    self._events.append({
                        "at": time.monotonic(),
                        "event": "renewed",
                        "detail": "accepted=" + str(accepted) + (
                            " preservation=" + str(preservation_counts)
                            if preservation_counts is not None else ""
                        ),
                    })
                self._evaluate_connection_evidence()
                continue
            time.sleep(self._bridge_policy.loop_interval_s)

    @staticmethod
    def _is_clean_stop_reason(endpoint_name: str, reason: str) -> bool:
        if endpoint_name == "android":
            return reason == "stopped"
        return reason == "ok"

    def _record_terminal_error(self, endpoint_name: str, op: str, reply: Mapping[str, Any]) -> dict:
        """Record a bridge-terminal failure.

        cleanup_verified true confirms only cleanup; the run stays failed and
        the error state is never promoted to ready/starting/connected/stopped.
        """
        info = {
            "endpoint": endpoint_name,
            "op": op,
            "state": reply["state"],
            "reason": reply["reason"],
            "cleanup_verified": bool(reply["cleanup_verified"]),
        }
        with self._state_lock:
            self._terminal_errors[endpoint_name] = info
            if reply["cleanup_verified"] is True:
                self._terminal_cleanup_confirmed[endpoint_name] = True
            self._events.append({
                "at": time.monotonic(),
                "event": "endpoint_terminal_error",
                "detail": "%s:%s:%s:%s:cleanup_verified=%s" % (
                    endpoint_name, op, reply["state"], reply["reason"],
                    "true" if reply["cleanup_verified"] is True else "false",
                ),
            })
        return info

    def _reply_failure_kind(self, endpoint_name: str, op: str, reply: Mapping[str, Any]) -> str | None:
        state = reply["state"]
        if state == "error":
            self._record_terminal_error(endpoint_name, op, reply)
            return "error"
        if state == "stopped":
            # Any stopped reply to prepare/status/start/renew means this run did
            # not continue (e.g. Android stopped/expired or stopped/paused, or a
            # session stopped before start).  Cleanup may be verified, but the
            # run ended in failure and is never promoted to ready/connected.
            self._record_terminal_error(endpoint_name, op, reply)
            return "stopped_failure"
        if state == "stopping":
            with self._state_lock:
                self._events.append({
                    "at": time.monotonic(),
                    "event": "endpoint_stopping",
                    "detail": "%s:%s:%s" % (endpoint_name, op, reply["reason"]),
                })
            return "stopping"
        return None

    def _prepare_endpoint(self, endpoint_name: str) -> bool:
        policy = self._bridge_policy
        deadline = time.monotonic() + policy.prepare_timeout_s
        with self._state_lock:
            self._owned[endpoint_name] = True
        reply = self._request_once(endpoint_name, "prepare", policy.request_timeout_s)
        if reply is None:
            return False
        kind = self._reply_failure_kind(endpoint_name, "prepare", reply)
        if kind == "error":
            self._note_failure("bridge_error:" + endpoint_name + ":prepare:" + reply["reason"])
            return False
        if kind == "stopped_failure":
            self._note_failure("prepare_aborted:" + endpoint_name + ":" + reply["reason"])
            return False
        if kind == "stopping":
            self._note_failure("bridge_stopping:" + endpoint_name + ":prepare:" + reply["reason"])
            return False
        state = reply["state"]
        if state not in ("pending", "ready"):
            self._note_failure("unexpected_state:" + endpoint_name + ":prepare:" + state)
            return False
        while state == "pending":
            if not self._ensure_running():
                return False
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                self._note_failure("prepare_timeout:" + endpoint_name)
                return False
            if not self._sleep_while_running(min(policy.prepare_poll_interval_s, remaining)):
                return False
            if not self._ensure_running():
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._note_failure("prepare_timeout:" + endpoint_name)
                return False
            reply = self._request_once(
                endpoint_name, "status", min(policy.request_timeout_s, max(0.01, remaining))
            )
            if reply is None:
                return False
            kind = self._reply_failure_kind(endpoint_name, "status", reply)
            if kind == "error":
                self._note_failure("bridge_error:" + endpoint_name + ":status:" + reply["reason"])
                return False
            if kind == "stopped_failure":
                self._note_failure("prepare_aborted:" + endpoint_name + ":" + reply["reason"])
                return False
            if kind == "stopping":
                self._note_failure("bridge_stopping:" + endpoint_name + ":status:" + reply["reason"])
                return False
            state = reply["state"]
            if state not in ("pending", "ready"):
                self._note_failure("unexpected_state:" + endpoint_name + ":status:" + state)
                return False
        with self._state_lock:
            self._prepared[endpoint_name] = True
            self._events.append({"at": time.monotonic(), "event": "prepared", "detail": endpoint_name})
        return True

    def _start_endpoint(self, endpoint_name: str) -> bool:
        reply = self._request_once(endpoint_name, "start", self._bridge_policy.request_timeout_s)
        if reply is None:
            return False
        kind = self._reply_failure_kind(endpoint_name, "start", reply)
        if kind == "error":
            self._note_failure("bridge_error:" + endpoint_name + ":start:" + reply["reason"])
            return False
        if kind == "stopped_failure":
            self._note_failure("bridge_terminal_state:" + endpoint_name + ":start:" + reply["reason"])
            return False
        if kind == "stopping":
            self._note_failure("bridge_stopping:" + endpoint_name + ":start:" + reply["reason"])
            return False
        state = reply["state"]
        if state == "pending" and reply["reason"] == "not_approved":
            # Android reports start before local UI approval as pending/not_approved.
            self._note_failure("start_not_approved:" + endpoint_name)
            return False
        if state not in ("starting", "connected"):
            self._note_failure("unexpected_state:" + endpoint_name + ":start:" + state)
            return False
        with self._state_lock:
            self._started[endpoint_name] = True
            self._active_states[endpoint_name] = state
            if state == "connected":
                self._ever_connected[endpoint_name] = True
            self._events.append({"at": time.monotonic(), "event": "started", "detail": endpoint_name + ":" + state})
        return True

    def _renew_pair(self) -> bool:
        if not self._fast_monitor_required:
            return (self._renew_endpoint(self._go_endpoint) and self._ensure_running()
                    and self._renew_endpoint(self._client_endpoint))
        # The two transports have separate sequencing locks. Do not spend the
        # second device's lease waiting for USB round trips to the first.
        results = {}
        def renew(end):
            try:
                results[end] = (self._ensure_running() and self._fast_monitor_renewal_gate()
                                and self._watchdog.current_observation() is not None
                                and not self._active_heartbeat_deadline_expired()
                                and self._renew_endpoint(end))
            except Exception:
                results[end] = False

        worker = threading.Thread(target=renew, args=("android",), name="direct-usb-renew")
        worker.start()
        renew("windows")
        worker.join()
        if self._active_heartbeat_deadline_expired():
            self._note_failure("active_heartbeat_timeout")
            return False
        if not all(results.get(end) for end in ENDPOINTS):
            self._note_failure("paired_renewal_failed")
            return False
        return True

    def _renew_endpoint(self, endpoint_name: str) -> bool:
        reply = self._request_once(endpoint_name, "renew", self._bridge_policy.request_timeout_s)
        if reply is None:
            return False
        kind = self._reply_failure_kind(endpoint_name, "renew", reply)
        if kind == "error":
            self._note_failure("bridge_error:" + endpoint_name + ":renew:" + reply["reason"])
            return False
        if kind == "stopped_failure":
            self._note_failure("bridge_terminal_state:" + endpoint_name + ":renew:" + reply["reason"])
            return False
        if kind == "stopping":
            self._note_failure("bridge_stopping:" + endpoint_name + ":renew:" + reply["reason"])
            return False
        state = reply["state"]
        if state not in ("starting", "connected"):
            self._note_failure("unexpected_state:" + endpoint_name + ":renew:" + state)
            return False
        with self._state_lock:
            self._active_states[endpoint_name] = state
            if state == "connected":
                self._ever_connected[endpoint_name] = True
        return True

    # -- connection evidence (never inferred from bridge "connected") -------

    def _evaluate_connection_evidence(self) -> None:
        callback = self._connection_evidence_callback
        if callback is None:
            return
        with self._state_lock:
            if any(self._active_states.get(end) != "connected" for end in ENDPOINTS):
                return
            if self._connection_evidence_evaluated:
                return
            self._connection_evidence_evaluated = True
            context = ConnectionEvidenceContext(
                config=self._config,
                role=self._role,
                session=self._session,
                go_endpoint=self._go_endpoint,
                client_endpoint=self._client_endpoint,
                states=dict(self._bridge_states),
                accepted_observations=0 if self._watchdog is None else self._watchdog.accepted_observations,
                renewals=self._renewals,
            )
        done = threading.Event()
        box: dict[str, Any] = {}

        def worker() -> None:
            try:
                box["result"] = callback(context)
            except BaseException as exc:
                box["error"] = type(exc).__name__
            finally:
                done.set()

        thread = threading.Thread(target=worker, name="direct-bridge-evidence", daemon=True)
        thread.start()
        if not done.wait(self._bridge_policy.evidence_timeout_s):
            evidence = {
                "callback_configured": True,
                "callback_invoked": True,
                "callback_outcome": "timeout",
                "callback_detail": "timeout",
            }
        elif "error" in box:
            evidence = {
                "callback_configured": True,
                "callback_invoked": True,
                "callback_outcome": "error",
                "callback_detail": "callback_error:" + str(box["error"]),
            }
        else:
            # The return value (including True or {"verified": true}) is NEVER
            # used as direct-path proof and none of its fields are copied into
            # the report.  This is a connection-only supervisor with no payload.
            result = box.get("result")
            asserted = result is True or (isinstance(result, Mapping) and result.get("verified") is True)
            evidence = {
                "callback_configured": True,
                "callback_invoked": True,
                "callback_outcome": "completed",
                "callback_detail": "caller_assertion_not_accepted_as_direct_proof" if asserted else "result_not_used_for_direct_proof",
            }
        with self._state_lock:
            self._connection_evidence = evidence
            self._events.append({
                "at": time.monotonic(),
                "event": "connection_evidence_callback",
                "detail": evidence["callback_outcome"] + ":" + str(evidence["callback_detail"]),
            })

    # -- cleanup monitor (independent bounded checks during cleanup) --------

    def _cleanup_step_monitor(self) -> str:
        self._start_monitor()
        self._monitor_first_sample.wait(timeout=self._bridge_policy.cleanup_monitor_timeout_s + 0.05)
        return "released"

    def _start_monitor(self) -> None:
        with self._monitor_lock:
            if self._monitor_thread is not None:
                return
            stop_event = threading.Event()
            thread = threading.Thread(
                target=self._cleanup_monitor_loop,
                args=(stop_event,),
                name="direct-bridge-cleanup-monitor",
                daemon=True,
            )
            self._monitor_stop = stop_event
            self._monitor_thread = thread
            self._monitor_ran = True
            thread.start()
        self._record_event("cleanup_monitor_started", None)

    def _stop_monitor(self) -> None:
        with self._monitor_lock:
            stop_event = self._monitor_stop
            thread = self._monitor_thread
        if stop_event is not None:
            stop_event.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=self._bridge_policy.cleanup_monitor_timeout_s + 2.0)

    def _cleanup_monitor_loop(self, stop_event: threading.Event) -> None:
        try:
            while not stop_event.is_set():
                watchdog = self._watchdog
                if watchdog is None or watchdog.state is not WatchdogState.CLEANUP:
                    break
                wrapper = self._wrapper
                if wrapper is None:
                    break
                status, payload = wrapper.bounded_check("during", self._bridge_policy.cleanup_monitor_timeout_s)
                reason: str | None = None
                checks: list[dict] | None = None
                if status == "timeout":
                    reason = "collector_timeout"
                    self._on_collector_fault("cleanup", "collector_timeout")
                elif status == "error":
                    reason = "collector_error:" + str(payload)
                elif not isinstance(payload, Mapping):
                    reason = "observation_invalid"
                else:
                    try:
                        checks = watchdog.check_observation("during", payload)
                    except Exception as exc:
                        reason = "check_error:" + type(exc).__name__
                    else:
                        first = next((item["reason"] for item in checks if item["reason"] is not None), None)
                        if first is not None:
                            reason = first
                with self._state_lock:
                    self._monitor_samples += 1
                    if reason is None:
                        self._monitor_ok_samples += 1
                    else:
                        self._cleanup_monitor_failures.append({"at": time.monotonic(), "reason": reason})
                        self._events.append({
                            "at": time.monotonic(),
                            "event": "cleanup_monitor_failure",
                            "detail": reason,
                        })
                    self._monitor_last_checks = copy.deepcopy(checks) if checks is not None else None
                self._monitor_first_sample.set()
                if status in ("timeout", "error"):
                    break
                if stop_event.wait(self._bridge_policy.cleanup_monitor_interval_s):
                    break
        finally:
            self._monitor_first_sample.set()

    # -- sequential owned cleanup (stop + verify, late replies tolerated) ---

    def _make_stop_callback(self, endpoint_name: str) -> Callable[[], str]:
        def callback() -> str:
            return self._cleanup_step_stop(endpoint_name)
        return callback

    @staticmethod
    def _cleanup_result(
        *,
        verified: bool,
        reason: str | None = None,
        late_replies: int = 0,
        status_polls: int = 0,
        final_state: str | None = None,
        terminal_error: bool = False,
        terminal_error_reason: str | None = None,
        confirmed_by_terminal_error: bool = False,
    ) -> dict:
        result = {
            "owned": True,
            "attempted": True,
            "skipped": False,
            "stop_verified": verified,
            "reason": reason,
            "late_replies": late_replies,
            "status_polls": status_polls,
            "final_state": final_state,
            "terminal_error": terminal_error,
            "terminal_error_reason": terminal_error_reason,
        }
        if confirmed_by_terminal_error:
            result["cleanup_confirmed_by_terminal_error"] = True
        return result

    def _interpret_cleanup_reply(self, endpoint_name: str, op: str, reply: Mapping[str, Any]) -> tuple[str, str | None]:
        """Interpret a stop/status reply during cleanup.

        A terminal error/stopped-failure reply with cleanup_verified=true
        confirms cleanup but still means the run failed; it is never promoted
        to a clean run or clean stopped state.  error/stopped with
        cleanup_verified=false is an unverified cleanup failure.
        """
        state = reply["state"]
        cleanup = reply["cleanup_verified"] is True
        if state == "stopped":
            if cleanup:
                if self._is_clean_stop_reason(endpoint_name, reply["reason"]):
                    return "clean", None
                self._record_terminal_error(endpoint_name, op, reply)
                return "terminal_error_confirmed", None
            return "in_progress", "cleanup_unverified:" + endpoint_name
        if state == "error":
            self._record_terminal_error(endpoint_name, op, reply)
            if cleanup:
                return "terminal_error_confirmed", None
            return "terminal_error_unverified", "terminal_error_cleanup_unverified:" + reply["reason"]
        if state == "stopping":
            if cleanup:
                return "fatal", "cleanup_state_invalid:" + endpoint_name
            return "in_progress", "stop_incomplete:" + endpoint_name
        return "fatal", "unexpected_state:" + endpoint_name + ":" + state

    def _cleanup_step_stop(self, endpoint_name: str) -> str:
        with self._state_lock:
            owned = self._owned[endpoint_name]
        if not owned:
            with self._state_lock:
                self._stop_results[endpoint_name] = {
                    "owned": False,
                    "attempted": False,
                    "skipped": True,
                    "stop_verified": True,
                    "reason": None,
                    "late_replies": 0,
                    "status_polls": 0,
                    "terminal_error": False,
                    "terminal_error_reason": None,
                }
                self._events.append({"at": time.monotonic(), "event": "stop_skipped_not_owned", "detail": endpoint_name})
            return "absent"
        endpoint = self._endpoints[endpoint_name]
        with endpoint.lock:
            result = self._stop_and_verify_locked(endpoint)
        with self._state_lock:
            prior_error = self._terminal_errors.get(endpoint_name)
            confirmed = self._terminal_cleanup_confirmed.get(endpoint_name, False)
        if not result["stop_verified"] and confirmed:
            # A terminal error reply already carried cleanup_verified=true:
            # cleanup is confirmed, but the run remains failed (never promoted).
            result = self._cleanup_result(
                verified=True,
                reason=None,
                late_replies=result["late_replies"],
                status_polls=result["status_polls"],
                final_state=(prior_error or {}).get("state"),
                terminal_error=True,
                terminal_error_reason=(prior_error or {}).get("reason"),
                confirmed_by_terminal_error=True,
            )
        elif result["stop_verified"] and prior_error is not None:
            # Clean stop acknowledgement after an earlier terminal error: the
            # run still failed even though cleanup is now confirmed.
            result = dict(result)
            result["terminal_error"] = True
            result["terminal_error_reason"] = prior_error.get("reason")
        with self._state_lock:
            self._stop_results[endpoint_name] = result
            self._events.append({
                "at": time.monotonic(),
                "event": "stop_verified" if result["stop_verified"] else "stop_failed",
                "detail": endpoint_name + ("" if result["stop_verified"] else ":" + str(result["reason"])),
            })
        if result["stop_verified"]:
            return "released"
        return "failed"

    def _cleanup_transact(self, endpoint: _Endpoint, op: str, timeout_s: float) -> tuple[str, str | None, dict | None, dict | None]:
        try:
            request, raw_reply = endpoint.transact(op, timeout_s=timeout_s)
        except BridgeTransportError as exc:
            return "transport_error", exc.code, None, None
        except BridgeProtocolError as exc:
            return "protocol_error", exc.code, None, None
        self._record_request(endpoint.name, request)
        if raw_reply is None:
            return "timeout", "timeout", request, None
        try:
            reply = validate_reply(raw_reply, endpoint=endpoint.name)
        except BridgeProtocolError as exc:
            self._record_invalid_reply(endpoint.name, request, op, exc.code)
            return "protocol_error", exc.code, request, None
        self._record_reply(endpoint.name, reply, op)
        if not reply_matches(reply, request):
            self._record_late_reply(endpoint.name, request, reply, op)
            return "stale", "stale_reply", request, reply
        return "ok", None, request, reply

    def _stop_and_verify_locked(self, endpoint: _Endpoint) -> dict:
        policy = self._bridge_policy
        deadline = time.monotonic() + policy.stop_timeout_s
        late_replies = 0
        status_polls = 0
        last_failure: str | None = None

        remaining = deadline - time.monotonic()
        timeout = min(policy.request_timeout_s, max(0.01, remaining))
        outcome, code, request, reply = self._cleanup_transact(endpoint, "stop", timeout)
        if outcome == "stale":
            late_replies += 1
            last_failure = "stale_reply_ignored"
        elif outcome != "ok":
            return self._cleanup_result(
                verified=False, reason=outcome + ":" + str(code),
                late_replies=late_replies, status_polls=status_polls,
            )
        else:
            assert reply is not None
            kind, detail = self._interpret_cleanup_reply(endpoint.name, "stop", reply)
            if kind == "clean":
                return self._cleanup_result(
                    verified=True, late_replies=late_replies, status_polls=status_polls,
                    final_state="stopped",
                )
            if kind == "terminal_error_confirmed":
                return self._cleanup_result(
                    verified=True, late_replies=late_replies, status_polls=status_polls,
                    final_state=reply["state"], terminal_error=True,
                    terminal_error_reason=reply["reason"], confirmed_by_terminal_error=True,
                )
            if kind == "terminal_error_unverified":
                return self._cleanup_result(
                    verified=False, reason=detail, late_replies=late_replies, status_polls=status_polls,
                    final_state=reply["state"], terminal_error=True, terminal_error_reason=reply["reason"],
                )
            if kind == "fatal":
                return self._cleanup_result(
                    verified=False, reason=detail, late_replies=late_replies, status_polls=status_polls,
                )
            last_failure = detail or ("stop_incomplete:" + endpoint.name)
        # Bounded status polling until cleanup is confirmed, tolerating late replies.
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return self._cleanup_result(
                    verified=False, reason=last_failure or ("cleanup_unverified:" + endpoint.name),
                    late_replies=late_replies, status_polls=status_polls,
                )
            time.sleep(min(policy.stop_poll_interval_s, remaining))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return self._cleanup_result(
                    verified=False, reason=last_failure or ("cleanup_unverified:" + endpoint.name),
                    late_replies=late_replies, status_polls=status_polls,
                )
            outcome, code, request, reply = self._cleanup_transact(
                endpoint, "status", min(policy.request_timeout_s, max(0.01, remaining))
            )
            status_polls += 1
            if outcome == "stale":
                late_replies += 1
                last_failure = "cleanup_unverified:" + endpoint.name
                continue
            if outcome != "ok":
                return self._cleanup_result(
                    verified=False, reason=outcome + ":" + str(code),
                    late_replies=late_replies, status_polls=status_polls,
                )
            assert reply is not None
            kind, detail = self._interpret_cleanup_reply(endpoint.name, "status", reply)
            if kind == "clean":
                return self._cleanup_result(
                    verified=True, late_replies=late_replies, status_polls=status_polls,
                    final_state="stopped",
                )
            if kind == "terminal_error_confirmed":
                return self._cleanup_result(
                    verified=True, late_replies=late_replies, status_polls=status_polls,
                    final_state=reply["state"], terminal_error=True,
                    terminal_error_reason=reply["reason"], confirmed_by_terminal_error=True,
                )
            if kind == "terminal_error_unverified":
                return self._cleanup_result(
                    verified=False, reason=detail, late_replies=late_replies, status_polls=status_polls,
                    final_state=reply["state"], terminal_error=True, terminal_error_reason=reply["reason"],
                )
            if kind == "fatal":
                return self._cleanup_result(
                    verified=False, reason=detail, late_replies=late_replies, status_polls=status_polls,
                )
            last_failure = detail or ("cleanup_unverified:" + endpoint.name)

    # -- close transports and build the final redacted report ---------------

    def _close_transports(self) -> None:
        with self._state_lock:
            if self._transports_closed:
                return
            self._transports_closed = True
        for name in ENDPOINTS:
            transport = self._transports[name]
            try:
                transport.close()
            except Exception as exc:
                with self._state_lock:
                    self._transport_close_errors.append({"endpoint": name, "error": type(exc).__name__})
                    self._events.append({
                        "at": time.monotonic(),
                        "event": "transport_close_error",
                        "detail": name + ":" + type(exc).__name__,
                    })

    def _finalize(self) -> dict:
        wd_report = self._wd_final if isinstance(self._wd_final, Mapping) else (
            self._watchdog.report() if self._watchdog is not None else {}
        )
        self._harvest_watchdog_collector_fault(wd_report)
        watchdog_ok = wd_report.get("ok") is True
        if self._fast_monitor is not None:
            fast_report = self._fast_monitor.report()
            if self._fast_monitor_failure is None and fast_report.get("failure_reason"):
                with self._state_lock:
                    self._fast_monitor_failure = "fast_monitor_fault:" + str(fast_report["failure_reason"])
                    if self._orchestration_failure is None:
                        self._orchestration_failure = self._fast_monitor_failure
        else:
            fast_report = {
                "configured": False,
                "started": False,
                "closed": False,
                "ready": None,
                "healthy": None,
                "failure_reason": None,
                "endpoints": {},
            }
        with self._state_lock:
            owned = [name for name in ENDPOINTS if self._owned[name]]
            stop_results = copy.deepcopy(self._stop_results)
            monitor_failures = copy.deepcopy(self._cleanup_monitor_failures)
            orchestration_failure = self._orchestration_failure
            session_started = self._bridge_session_started
            collector_faults = copy.deepcopy(self._collector_faults)
            events = copy.deepcopy(self._events)
            requests_log = copy.deepcopy(self._requests)
            replies_log = copy.deepcopy(self._replies)
            late_replies = copy.deepcopy(self._late_replies)
            invalid_replies = copy.deepcopy(self._invalid_replies)
            bridge_states = dict(self._bridge_states)
            active_states = dict(self._active_states)
            ever_connected = dict(self._ever_connected)
            terminal_errors_snapshot = copy.deepcopy(self._terminal_errors)
            direct_delivery = copy.deepcopy(self._direct_delivery)
            prepared = dict(self._prepared)
            started = dict(self._started)
            renewals = self._renewals
            evidence = copy.deepcopy(self._connection_evidence)
            close_errors = copy.deepcopy(self._transport_close_errors)
            monitor_samples = self._monitor_samples
            monitor_ok_samples = self._monitor_ok_samples
            monitor_ran = self._monitor_ran
            monitor_last_checks = copy.deepcopy(self._monitor_last_checks)
            fast_monitor_failure = self._fast_monitor_failure
            fast_monitor_close_error = self._fast_monitor_close_error
            auth_summary = {
                "config": self._authorization.config,
                "role": self._authorization.role,
                "approval_reference": self._authorization.approval_reference,
                "connection_only": self._authorization.connection_only,
                "payload_permitted": self._authorization.payload_permitted,
                "stage_c_eligible": self._authorization.stage_c_eligible,
            }
            wrapper = self._wrapper
            stop_order = list(self._stop_order)
        collector_calls = wrapper.calls() if wrapper is not None else []
        restoration_checks = copy.deepcopy(wrapper.restoration_checks) if wrapper is not None else None
        restoration_check_error = wrapper.restoration_check_error if wrapper is not None else None

        stops_verified = True
        first_stop_failure: str | None = None
        for name in owned:
            result = stop_results.get(name)
            if not isinstance(result, Mapping) or result.get("stop_verified") is not True:
                stops_verified = False
                if first_stop_failure is None:
                    if isinstance(result, Mapping) and result.get("reason"):
                        first_stop_failure = str(result["reason"])
                    else:
                        first_stop_failure = "bridge_cleanup_unverified:" + name
        monitor_ok = len(monitor_failures) == 0
        terminal_error_list = [
            terminal_errors_snapshot[name] for name in ENDPOINTS if name in terminal_errors_snapshot
        ]
        # Both endpoints must have actually reached "connected" (via accepted
        # start/renew replies) and both must still be connected at finish.
        # finish() while either endpoint is only ready/starting/pending fails.
        both_connected = all(
            ever_connected[name] is True and active_states.get(name) == "connected"
            for name in ENDPOINTS
        )

        reason: str | None
        if orchestration_failure is not None:
            reason = orchestration_failure
        elif not watchdog_ok:
            wd_reason = wd_report.get("reason") or wd_report.get("abort_reason") or wd_report.get("state") or "watchdog_not_completed"
            reason = wd_reason
        elif terminal_error_list:
            first_error = terminal_error_list[0]
            reason = "bridge_terminal_error:" + first_error["endpoint"] + ":" + first_error["reason"]
        elif not session_started:
            reason = "bridge_session_not_started"
        elif not both_connected:
            reason = "bridge_not_connected_before_finish"
        elif not stops_verified:
            reason = first_stop_failure or "bridge_cleanup_unverified"
        elif not monitor_ok:
            reason = "cleanup_monitoring_failed:" + str(monitor_failures[0]["reason"])
        elif fast_monitor_close_error is not None:
            reason = fast_monitor_close_error
        elif close_errors:
            reason = "transport_close_failed:" + str(close_errors[0]["endpoint"])
        else:
            reason = None
        ok = reason is None and watchdog_ok

        report: dict[str, Any] = {
            "schema": REPORT_SCHEMA,
            "module": "direct-bridge",
            "module_version": MODULE_VERSION,
            "mode": "connection_only",
            "config": self._config,
            "role": self._role,
            "go_endpoint": self._go_endpoint,
            "client_endpoint": self._client_endpoint,
            "session": self._session,
            "connection_only": True,
            "direct_delivery": direct_delivery,
            "payload_permitted": False,
            "stage_c_eligible": False,
            "stage_b2_permitted": False,
            "stage_b3_permitted": False,
            "allowed_configs": list(ALLOWED_CONFIGS),
            "authorization": auth_summary,
            "transports": {
                name: getattr(self._transports[name], "name", type(self._transports[name]).__name__)
                for name in ENDPOINTS
            },
            "bridge_policy": asdict(self._bridge_policy),
            "ok": ok,
            "result": "completed" if ok else "not_completed",
            "reason": reason,
            "watchdog_state": wd_report.get("state"),
            "watchdog_abort_reason": wd_report.get("abort_reason"),
            "watchdog_finish_reason": wd_report.get("finish_reason"),
            "owned_endpoints": owned,
            "stop_order": stop_order,
            "prepared": prepared,
            "started": started,
            "connected": ever_connected,
            "active_states": active_states,
            "both_endpoints_connected": both_connected,
            "terminal_errors": terminal_error_list,
            "bridge_session_started": session_started,
            "renewals": renewals,
            "bridge": {
                "prepared": prepared,
                "started": started,
                "states": bridge_states,
                "active_states": active_states,
                "connected": ever_connected,
                "terminal_errors": terminal_error_list,
                "requests": requests_log,
                "replies": replies_log,
                "late_replies": late_replies,
                "invalid_replies": invalid_replies,
                "renewals": renewals,
                "owned_endpoints": owned,
                "cleanup": {
                    "stop_order": stop_order,
                    "results": stop_results,
                    "cleanup_verified": stops_verified,
                    "cleanup_confirmed": stops_verified,
                    "run_failed_after_cleanup_confirmed": bool(terminal_error_list and stops_verified),
                },
            },
            "cleanup_monitor": {
                "ran": monitor_ran,
                "ok": monitor_ok,
                "samples": monitor_samples,
                "ok_samples": monitor_ok_samples,
                "failures": monitor_failures,
                "last_checks": monitor_last_checks,
            },
            "restoration": {
                "attempted": bool(isinstance(wd_report.get("restoration"), Mapping) and wd_report["restoration"].get("attempted")),
                "verified": bool(isinstance(wd_report.get("restoration"), Mapping) and wd_report["restoration"].get("verified")),
                "failure_reason": (wd_report.get("restoration") or {}).get("failure_reason") if isinstance(wd_report.get("restoration"), Mapping) else None,
                "collector_calls": [phase for phase in collector_calls if phase == "restoration"],
                "checks": restoration_checks,
                "check_error": restoration_check_error,
            },
            "collector_faults": collector_faults,
            "collector_calls": collector_calls,
            "connection_evidence": evidence,
            "fast_monitor": {
                **fast_report,
                "required": self._fast_monitor_required,
                "supervisor_failure_reason": fast_monitor_failure,
                "close_error": fast_monitor_close_error,
            },
            "transport_close_errors": close_errors,
            "events": events,
            "watchdog": sanitize(wd_report, self._scrub_values),
        }
        return sanitize(report, self._scrub_values)
