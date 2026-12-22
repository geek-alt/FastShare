"""Explicitly authorized, bounded DNS/TCP liveness callback for FastShare.

This module is offline-safe at import and construction time: nothing here opens
a socket, resolves a name, starts a thread or touches durable state until the
returned callable is actually invoked.  The callable is designed to be passed
as the `liveness_probe=` callback of
`direct_preservation_live.PreservationLiveProvider`, which only invokes it
after the provider has verified the current VPN/validated-Wi-Fi preconditions.

What one check does (Windows only)
----------------------------------
* One OS-default-resolver `getaddrinfo("www.microsoft.com", 443,
  type=SOCK_STREAM)` lookup.
* One TCP connect attempt (`connect_ex`) to one validated numeric address
  returned by that lookup, on port 443.
* Nothing else: no HTTP/TLS, no send/recv, no bind, no setsockopt/interface
  selection, no proxy and no route/VPN changes.

Sharing, rate and total limits
------------------------------
* One shared 60 s total window starting at the first successful budget
  reservation for an authorization.  At 60 s the state is durably closed;
  clock rollback cannot reopen it.
* Strictly at most four checks in any rolling one second, and at most 240
  checks total.  Retries are checks and consume the same budget.
* Budget state is persisted in a private per-authorization file (0600) inside
  a private directory (0700 on POSIX; user-profile location by default on
  Windows).  The file is claimed once with an exclusive lock/claim file; a
  missing state file under an existing claim is fail-closed and is never
  silently reset.  Only timestamps, a counter and an authorization fingerprint
  are stored - never the approval reference or any network result.  A path is
  bound to one authorization: pointing another authorization at it fails
  closed.

Freshness and deadlines
-----------------------
* Each invocation has its own wall-time budget (`callback_timeout_s`, default
  0.15 s, aligned with the provider's 0.20 s default callback slot).  DNS runs
  in a daemon worker while the callback waits only until its deadline.  At
  most one check worker may be outstanding.  A lookup that finishes after the
  deadline, or after the shared window expiry, returns to a worker that does
  not create or connect a socket.  A connect result arriving after either
  deadline is discarded and is never reported as passed.
* A successful result carries `observed_at` as the monotonic time (seconds,
  float, on the configured `clock` - by default time.monotonic, the provider's
  default clock) at which that real check started.  Calls repeated strictly
  within 0.25 s of that real success may reuse the same observation with the
  original `observed_at` (the provider still applies its own max_age check);
  reuse is refused once the shared window has expired.  Failures and unknown
  outcomes are never cached as positives, and no successful result is stored
  durably.  If the provider is given a custom `clock=`, pass the same clock
  here.

Returned mapping
----------------
Fixed keys only: `status` (passed/failed/unknown), `dns`
(passed/failed/unknown), `external_tcp` (passed/failed/unknown).  A real
network attempt also includes a monotonic float `observed_at`; failures and
unknown outcomes include a fixed `reason` code.  No hostname, address,
approval reference, exception text or resolver output is returned.

Usage
-----
    auth = ProbeAuthorization(
        approval_reference="operator-approved-ticket-...",
        operator_approved=True,
    )
    probe = AuthorizedBoundedProbe(auth)  # private state under LOCALAPPDATA
    provider = PreservationLiveProvider(
        ...,
        liveness_probe=probe,
        callback_timeout_s=0.20,
        # Do not also pass liveness_authorization: the provider's built-in
        # fallback probe is outside this callback's shared 60 s / 4 per s
        # budget and must stay disabled when this callback is used.
    )

    # Offline tests or alternate private storage:
    probe = AuthorizedBoundedProbe(
        auth, state_dir=private_dir, callback_timeout_s=0.15, platform="win32",
        resolver=fake_resolver, socket_factory=FakeSocket,  # tests only
        clock=fake_monotonic, wall_clock=fake_wall,
    )
    result = probe({"phase": "during", "run_id": "..."})
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import secrets
import socket
import stat
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

try:  # pragma: no cover - platform-specific import
    import msvcrt  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    msvcrt = None  # type: ignore[assignment]
try:  # pragma: no cover - platform-specific import
    import fcntl  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]


APPROVED_HOST = "www.microsoft.com"
APPROVED_PORT = 443
TOTAL_WINDOW_S = 60.0
RATE_WINDOW_S = 1.0
MAX_CHECKS_PER_SECOND = 4
MAX_TOTAL_CHECKS = 240  # 4 checks/s * 60 s, also enforced independently
SUCCESS_REUSE_S = 0.25
DEFAULT_CALLBACK_TIMEOUT_S = 0.15
MIN_CALLBACK_TIMEOUT_S = 0.01
MAX_CALLBACK_TIMEOUT_S = 0.50

_STATE_SCHEMA = "fastshare-bounded-probe-state/1"
_STATE_MAX_BYTES = 8192
_MAX_SCAN_INFOS = 32
_PROCESS_LOCK_WAIT_S = 0.05
_OS_LOCK_WAIT_S = 0.05

_PROCESS_LOCKS: dict[str, threading.RLock] = {}
_PROCESS_LOCKS_GUARD = threading.Lock()


class BoundedProbeConfigError(ValueError):
    """Invalid probe configuration or authorization (fixed code only)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _StateFailure(Exception):
    """Internal fixed-code state failure; never exposed as a traceback."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _is_finite_number(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(float(value))


@dataclass(frozen=True)
class ProbeAuthorization:
    """Explicit operator approval for the fixed approved liveness target.

    The approval reference is sensitive and excluded from repr; it is only
    used as input to the private per-authorization fingerprint/path.
    """

    approval_reference: str = field(repr=False)
    operator_approved: bool = False

    def __post_init__(self) -> None:
        if self.operator_approved is not True:
            raise BoundedProbeConfigError("operator_approval_required")
        if (
            type(self.approval_reference) is not str
            or not self.approval_reference.strip()
            or len(self.approval_reference) > 512
        ):
            raise BoundedProbeConfigError("approval_reference_invalid")

    @classmethod
    def from_liveness_authorization(cls, authorization: Any) -> "ProbeAuthorization":
        """Convert an approved provider LivenessAuthorization with the exact target.

        Only `www.microsoft.com` for DNS and TCP port 443 is accepted; any
        extra host/port or a different target is rejected.
        """
        if getattr(authorization, "operator_approved", None) is not True:
            raise BoundedProbeConfigError("operator_approval_required")
        reference = getattr(authorization, "approval_reference", None)
        dns_names = getattr(authorization, "dns_names", None)
        tcp_targets = getattr(authorization, "tcp_targets", None)
        if not isinstance(dns_names, tuple) or dns_names != (APPROVED_HOST,):
            raise BoundedProbeConfigError("authorization_target_not_approved")
        if not isinstance(tcp_targets, tuple) or len(tcp_targets) != 1:
            raise BoundedProbeConfigError("authorization_target_not_approved")
        target = tcp_targets[0]
        if not (
            isinstance(target, tuple)
            and len(target) == 2
            and target[0] == APPROVED_HOST
            and type(target[1]) is int
            and target[1] == APPROVED_PORT
        ):
            raise BoundedProbeConfigError("authorization_target_not_approved")
        return cls(approval_reference=reference, operator_approved=True)


def default_state_dir() -> Path:
    """Private per-user directory for durable probe budget state."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Local"
        return root / "FastShare" / "bounded-probe"
    base = os.environ.get("XDG_STATE_HOME")
    root = Path(base) if base else Path.home() / ".local" / "state"
    return root / "fastshare" / "bounded-probe"


def _absolute_path(value: str | os.PathLike[str]) -> Path:
    return Path(os.path.abspath(os.fspath(value)))


def _authorization_fingerprint(approval_reference: str) -> str:
    digest = hashlib.sha256()
    digest.update(b"fastshare-bounded-probe/auth/1\0")
    digest.update(APPROVED_HOST.encode("ascii"))
    digest.update(b"\0")
    digest.update(str(APPROVED_PORT).encode("ascii"))
    digest.update(b"\0")
    digest.update(approval_reference.encode("utf-8"))
    return digest.hexdigest()


def _process_lock_for(path: Path) -> threading.RLock:
    key = os.path.normcase(os.path.abspath(os.fspath(path)))
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PROCESS_LOCKS[key] = lock
        return lock


def _clock_value(fn: Callable[[], float]) -> float | None:
    try:
        value = float(fn())
    except Exception:
        return None
    return value if math.isfinite(value) else None


def _acquire_process_lock(
    lock: threading.RLock,
    clock: Callable[[], float],
    deadline: float,
) -> bool:
    now = _clock_value(clock)
    budget = 0.0 if now is None else max(0.0, deadline - now)
    real_limit = time.monotonic() + min(_PROCESS_LOCK_WAIT_S, budget)
    while True:
        if lock.acquire(blocking=False):
            return True
        now = _clock_value(clock)
        if now is None or now >= deadline or time.monotonic() >= real_limit:
            return False
        time.sleep(0.001)


def _try_os_lock(fd: int) -> bool:
    if os.name == "nt":
        if msvcrt is None:
            return False
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    if fcntl is None:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _os_unlock(fd: int) -> None:
    try:
        if os.name == "nt":
            if msvcrt is not None:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        elif fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


def _acquire_os_lock(
    fd: int,
    clock: Callable[[], float],
    deadline: float,
) -> bool:
    now = _clock_value(clock)
    budget = 0.0 if now is None else max(0.0, deadline - now)
    real_limit = time.monotonic() + min(_OS_LOCK_WAIT_S, budget)
    while True:
        if _try_os_lock(fd):
            return True
        now = _clock_value(clock)
        if now is None or now >= deadline or time.monotonic() >= real_limit:
            return False
        time.sleep(0.001)


def _reject_json_constant(_value: str) -> Any:
    raise ValueError("non-finite json constant")


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        written = os.write(fd, view[offset:])
        if written <= 0:
            raise OSError("short write")
        offset += written


def _unknown(reason: str) -> dict[str, Any]:
    return {
        "status": "unknown",
        "dns": "unknown",
        "external_tcp": "unknown",
        "reason": reason,
    }


def _failed_dns(observed_at: float, reason: str = "dns_failed") -> dict[str, Any]:
    return {
        "status": "failed",
        "dns": "failed",
        "external_tcp": "unknown",
        "observed_at": observed_at,
        "reason": reason,
    }


def _failed_tcp(observed_at: float, reason: str = "tcp_failed") -> dict[str, Any]:
    return {
        "status": "failed",
        "dns": "passed",
        "external_tcp": "failed",
        "observed_at": observed_at,
        "reason": reason,
    }


def _passed(observed_at: float) -> dict[str, Any]:
    return {
        "status": "passed",
        "dns": "passed",
        "external_tcp": "passed",
        "observed_at": observed_at,
    }


@dataclass(frozen=True)
class _Reservation:
    allowed: bool
    reason: str | None = None
    window_started_at: float | None = None
    window_end_wall: float | None = None
    wall_now: float | None = None


@dataclass(frozen=True)
class _Target:
    family: int
    socktype: int
    proto: int
    sockaddr: tuple[Any, ...]


def _select_target(infos: Any) -> _Target | None:
    """Pick the first usable numeric stream target on the approved port.

    Scanning resolver metadata is local only.  Numeric address validation
    guarantees the later connect cannot trigger a second hidden name lookup.
    """
    if infos is None:
        return None
    try:
        iterator = iter(infos)
    except TypeError:
        return None
    for index, info in enumerate(iterator):
        if index >= _MAX_SCAN_INFOS:
            break
        if not isinstance(info, tuple) or len(info) < 5:
            continue
        family, socktype, proto, _canonname, sockaddr = info[:5]
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        if socktype != socket.SOCK_STREAM:
            continue
        if type(proto) is not int or proto < 0:
            continue
        if not isinstance(sockaddr, tuple) or len(sockaddr) < 2:
            continue
        host, port = sockaddr[0], sockaddr[1]
        if type(host) is not str or not host:
            continue
        if type(port) is not int or port != APPROVED_PORT:
            continue
        try:
            parsed = ipaddress.ip_address(host)
        except ValueError:
            continue
        expected_version = 4 if family == socket.AF_INET else 6
        if parsed.version != expected_version:
            continue
        return _Target(int(family), int(socktype), int(proto), sockaddr)
    return None


class AuthorizedBoundedProbe:
    """Callable implementing the explicitly authorized bounded liveness check."""

    def __init__(
        self,
        authorization: ProbeAuthorization,
        *,
        state_dir: str | os.PathLike[str] | None = None,
        state_path: str | os.PathLike[str] | None = None,
        callback_timeout_s: float = DEFAULT_CALLBACK_TIMEOUT_S,
        success_reuse_s: float = SUCCESS_REUSE_S,
        clock: Callable[[], float] | None = None,
        wall_clock: Callable[[], float] | None = None,
        platform: str | None = None,
        resolver: Callable[..., Any] | None = None,
        socket_factory: Callable[..., Any] | None = None,
    ) -> None:
        if not isinstance(authorization, ProbeAuthorization):
            raise BoundedProbeConfigError("authorization_required")
        if (
            not _is_finite_number(callback_timeout_s)
            or not (MIN_CALLBACK_TIMEOUT_S <= float(callback_timeout_s) <= MAX_CALLBACK_TIMEOUT_S)
        ):
            raise BoundedProbeConfigError("callback_timeout_invalid")
        if (
            not _is_finite_number(success_reuse_s)
            or not (0.0 <= float(success_reuse_s) <= SUCCESS_REUSE_S)
        ):
            raise BoundedProbeConfigError("success_reuse_invalid")
        if state_dir is not None and state_path is not None:
            raise BoundedProbeConfigError("state_path_conflict")
        if clock is not None and not callable(clock):
            raise BoundedProbeConfigError("clock_invalid")
        if wall_clock is not None and not callable(wall_clock):
            raise BoundedProbeConfigError("wall_clock_invalid")
        if platform is not None and (type(platform) is not str or not platform):
            raise BoundedProbeConfigError("platform_invalid")
        if resolver is not None and not callable(resolver):
            raise BoundedProbeConfigError("resolver_invalid")
        if socket_factory is not None and not callable(socket_factory):
            raise BoundedProbeConfigError("socket_factory_invalid")
        if state_dir is not None and (
            not isinstance(state_dir, (str, os.PathLike)) or not os.fspath(state_dir)
        ):
            raise BoundedProbeConfigError("state_dir_invalid")
        if state_path is not None and (
            not isinstance(state_path, (str, os.PathLike)) or not os.fspath(state_path)
        ):
            raise BoundedProbeConfigError("state_path_invalid")

        self._fingerprint = _authorization_fingerprint(authorization.approval_reference)
        if state_path is not None:
            path = _absolute_path(state_path)
            if not path.name:
                raise BoundedProbeConfigError("state_path_invalid")
            self._state_path = path
        else:
            root = _absolute_path(state_dir) if state_dir is not None else _absolute_path(default_state_dir())
            self._state_path = root / ("probe-" + self._fingerprint + ".json")
        self._state_dir = self._state_path.parent
        self._lock_path = self._state_path.with_name(self._state_path.name + ".lock")

        self._callback_timeout_s = float(callback_timeout_s)
        self._success_reuse_s = float(success_reuse_s)
        self._clock = clock if clock is not None else time.monotonic
        self._wall = wall_clock if wall_clock is not None else time.time
        self._platform = sys.platform if platform is None else platform
        self._resolver = resolver
        self._socket_factory = socket_factory

        self._check_lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._last_success: tuple[dict[str, Any], float, float, float] | None = None
        self._inflight = False

        self._usage_lock = threading.Lock()
        self._usage: dict[str, int] = {
            "calls": 0,
            "checks": 0,
            "passed": 0,
            "failed": 0,
            "reused": 0,
            "rate_limited": 0,
            "window_expired": 0,
            "clock_inconsistent": 0,
            "callback_deadline": 0,
            "in_flight": 0,
            "state_unavailable": 0,
            "other_rejections": 0,
        }

    # -- read-only diagnostics ------------------------------------------------

    @property
    def state_path(self) -> Path:
        return self._state_path

    @property
    def authorization_fingerprint(self) -> str:
        return self._fingerprint

    def usage(self) -> dict[str, int]:
        """Return sanitized invocation counters (no secrets or addresses)."""
        with self._usage_lock:
            return dict(self._usage)

    # -- callable contract ----------------------------------------------------

    def __call__(self, context: Mapping[str, Any] | None = None) -> dict[str, Any]:
        call_started = _clock_value(self._clock)
        if call_started is None:
            return self._reject("clock_invalid")
        if context is not None and not isinstance(context, Mapping):
            return self._reject("invalid_context")
        with self._usage_lock:
            self._usage["calls"] += 1
        if self._platform != "win32":
            return self._reject("platform_unsupported")
        deadline = call_started + self._callback_timeout_s

        if not self._check_lock.acquire(blocking=False):
            return self._reject("in_flight")
        try:
            # 1) Reuse an actual recent success with its original observed_at.
            mono_now = _clock_value(self._clock)
            if mono_now is None:
                return self._reject("clock_invalid")
            with self._cache_lock:
                cached = self._last_success
                inflight = self._inflight
            if cached is not None:
                result, observed_at, observed_wall, window_end_wall = cached
                age = mono_now - observed_at
                if age < 0.0:
                    return self._reject("clock_inconsistent")
                if age < self._success_reuse_s:
                    wall_now = _clock_value(self._wall)
                    if wall_now is None:
                        return self._reject("clock_invalid")
                    if observed_wall <= wall_now < window_end_wall:
                        with self._usage_lock:
                            self._usage["reused"] += 1
                        return dict(result)
                    if wall_now >= window_end_wall:
                        return self._reject("window_expired")
                    if wall_now < observed_wall:
                        return self._reject("clock_inconsistent")
            if inflight:
                return self._reject("in_flight")

            # 2) Reserve one durable budget slot before any network operation.
            wall_now = _clock_value(self._wall)
            if wall_now is None:
                return self._reject("clock_invalid")
            if mono_now >= deadline:
                return self._reject("callback_deadline")
            reservation = self._reserve(wall_now, deadline)
            if not reservation.allowed:
                return self._reject(reservation.reason or "state_unavailable")
            check_started = _clock_value(self._clock)
            if (
                check_started is None
                or check_started >= deadline
                or reservation.window_end_wall is None
                or reservation.wall_now is None
                or reservation.window_started_at is None
            ):
                return self._reject("callback_deadline")
            window_end_wall = reservation.window_end_wall
            reserved_wall = reservation.wall_now
            with self._cache_lock:
                self._inflight = True

            done = threading.Event()
            expired = threading.Event()
            box: dict[str, Any] = {}

            def worker() -> None:
                try:
                    box["result"] = self._network_check(
                        check_started, deadline, reserved_wall, window_end_wall, expired
                    )
                except BaseException:  # noqa: BLE001 - bounded fail-closed worker
                    box["result"] = _unknown("probe_error")
                finally:
                    with self._cache_lock:
                        self._inflight = False
                    done.set()

            try:
                thread = threading.Thread(
                    target=worker,
                    name="fastshare-bounded-probe-check",
                    daemon=True,
                )
                thread.start()
            except Exception:
                with self._cache_lock:
                    self._inflight = False
                return self._reject("thread_unavailable")

            after_start = _clock_value(self._clock)
            remaining = deadline - (after_start if after_start is not None else deadline)
            finished = done.wait(timeout=max(0.0, remaining)) if remaining > 0.0 else done.is_set()
            if not finished:
                # The event wait may expire before the next Windows clock tick.
                # A DNS worker returning after this point must not start TCP.
                expired.set()
                return self._reject("callback_deadline")
            result = box.get("result")
            if not isinstance(result, dict) or result.get("status") not in ("passed", "failed", "unknown"):
                return self._reject("probe_error")
            if result["status"] == "passed":
                with self._cache_lock:
                    self._last_success = (
                        dict(result),
                        check_started,
                        reserved_wall,
                        window_end_wall,
                    )
                with self._usage_lock:
                    self._usage["passed"] += 1
            elif result["status"] == "failed":
                with self._usage_lock:
                    self._usage["failed"] += 1
            else:
                self._record_rejection(str(result.get("reason") or "probe_unknown"))
            return dict(result)
        except Exception:  # noqa: BLE001 - callback must fail closed
            return self._reject("probe_error")
        finally:
            self._check_lock.release()

    # -- usage accounting -----------------------------------------------------

    def _record_rejection(self, reason: str) -> None:
        key = {
            "rate_limited": "rate_limited",
            "window_expired": "window_expired",
            "window_exhausted": "window_expired",
            "clock_inconsistent": "clock_inconsistent",
            "callback_deadline": "callback_deadline",
            "in_flight": "in_flight",
        }.get(reason)
        with self._usage_lock:
            if key is not None:
                self._usage[key] += 1
            elif reason.startswith("state_"):
                self._usage["state_unavailable"] += 1
            else:
                self._usage["other_rejections"] += 1

    def _reject(self, reason: str) -> dict[str, Any]:
        self._record_rejection(reason)
        return _unknown(reason)

    # -- durable budget state -------------------------------------------------

    def _ensure_private_directory(self) -> bool:
        path = self._state_dir
        try:
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
                st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return False
            if os.name != "nt" and (stat.S_IMODE(st.st_mode) & 0o077):
                return False
            return True
        except OSError:
            return False

    def _open_claim_lock(self) -> tuple[int, bool]:
        flags = os.O_RDWR | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(self._lock_path, flags | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
        except FileExistsError:
            created = False
            try:
                st = os.lstat(self._lock_path)
            except OSError:
                raise _StateFailure("state_unavailable")
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise _StateFailure("state_invalid")
            if os.name != "nt" and (stat.S_IMODE(st.st_mode) & 0o077):
                raise _StateFailure("state_invalid")
            try:
                fd = os.open(
                    self._lock_path,
                    flags | getattr(os, "O_NOFOLLOW", 0),
                )
            except OSError:
                raise _StateFailure("state_unavailable")
        except OSError:
            raise _StateFailure("state_unavailable")
        try:
            if created:
                _write_all(fd, b"\0")
                os.fsync(fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 1:
                raise _StateFailure("state_invalid")
        except _StateFailure:
            os.close(fd)
            raise
        except OSError:
            os.close(fd)
            raise _StateFailure("state_unavailable")
        return fd, created

    def _read_existing_state(self) -> tuple[dict[str, Any] | None, bool]:
        try:
            st = os.lstat(self._state_path)
        except FileNotFoundError:
            return None, False
        except OSError:
            raise _StateFailure("state_unavailable")
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise _StateFailure("state_invalid")
        if st.st_size > _STATE_MAX_BYTES:
            raise _StateFailure("state_invalid")
        if os.name != "nt" and (stat.S_IMODE(st.st_mode) & 0o077):
            raise _StateFailure("state_invalid")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self._state_path, flags)
        except OSError:
            raise _StateFailure("state_unavailable")
        try:
            st2 = os.fstat(fd)
            if not stat.S_ISREG(st2.st_mode) or st2.st_size > _STATE_MAX_BYTES:
                raise _StateFailure("state_invalid")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                total += len(chunk)
                if total > _STATE_MAX_BYTES:
                    raise _StateFailure("state_invalid")
                chunks.append(chunk)
        except _StateFailure:
            raise
        except OSError:
            raise _StateFailure("state_unavailable")
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            text = b"".join(chunks).decode("utf-8")
            state = json.loads(text, parse_constant=_reject_json_constant)
        except Exception:
            raise _StateFailure("state_invalid")
        return state, True

    @staticmethod
    def _encode_state(state: Mapping[str, Any]) -> bytes:
        return (
            json.dumps(
                dict(state),
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
            + b"\n"
        )

    def _sync_dir(self) -> None:
        if os.name == "nt":
            return
        try:
            fd = os.open(self._state_dir, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass

    def _create_state_file(self, state: Mapping[str, Any]) -> bool:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd: int | None = None
        try:
            fd = os.open(self._state_path, flags, 0o600)
            _write_all(fd, self._encode_state(state))
            os.fsync(fd)
            os.close(fd)
            fd = None
            self._sync_dir()
            return True
        except OSError:
            return False
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _update_state_file(self, state: Mapping[str, Any]) -> bool:
        tmp = self._state_dir / (
            self._state_path.name + "." + secrets.token_hex(8) + ".tmp"
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd: int | None = None
        moved = False
        try:
            fd = os.open(tmp, flags, 0o600)
            _write_all(fd, self._encode_state(state))
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(tmp, self._state_path)
            moved = True
            self._sync_dir()
            return True
        except OSError:
            return False
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if not moved:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass

    def _validate_state(self, state: Any) -> None:
        if not isinstance(state, dict):
            raise _StateFailure("state_invalid")
        expected = {
            "schema",
            "authorization",
            "window_started_at",
            "closed",
            "closed_at",
            "checks",
            "total_checks",
        }
        if set(state.keys()) != expected:
            raise _StateFailure("state_invalid")
        if state.get("schema") != _STATE_SCHEMA:
            raise _StateFailure("state_invalid")
        auth = state.get("authorization")
        if type(auth) is not str or len(auth) != 64:
            raise _StateFailure("state_invalid")
        if auth != self._fingerprint:
            raise _StateFailure("state_authorization_mismatch")
        started = state.get("window_started_at")
        if not _is_finite_number(started):
            raise _StateFailure("state_invalid")
        started = float(started)
        closed = state.get("closed")
        closed_at = state.get("closed_at")
        if type(closed) is not bool:
            raise _StateFailure("state_invalid")
        if closed:
            if not _is_finite_number(closed_at) or float(closed_at) < started:
                raise _StateFailure("state_invalid")
        elif closed_at is not None:
            raise _StateFailure("state_invalid")
        checks = state.get("checks")
        if not isinstance(checks, list) or len(checks) > MAX_CHECKS_PER_SECOND:
            raise _StateFailure("state_invalid")
        if not closed and not checks:
            raise _StateFailure("state_invalid")
        for stamp in checks:
            if not _is_finite_number(stamp):
                raise _StateFailure("state_invalid")
            value = float(stamp)
            if value < started or value >= started + TOTAL_WINDOW_S:
                raise _StateFailure("state_invalid")
        total = state.get("total_checks")
        if (
            type(total) is not int
            or not (1 <= total <= MAX_TOTAL_CHECKS)
            or total < len(checks)
        ):
            raise _StateFailure("state_invalid")

    def _reserve(self, wall_now: float, deadline: float) -> _Reservation:
        if not self._ensure_private_directory():
            return _Reservation(False, "state_unavailable")
        # A missing claim beside an existing state file indicates tampering or
        # deletion; fail closed without recreating the claim.
        try:
            lock_exists = os.path.lexists(self._lock_path)
            state_exists = os.path.lexists(self._state_path)
        except OSError:
            return _Reservation(False, "state_unavailable")
        if state_exists and not lock_exists:
            return _Reservation(False, "state_claim_missing")

        proc_lock = _process_lock_for(self._lock_path)
        if not _acquire_process_lock(proc_lock, self._clock, deadline):
            return _Reservation(False, "state_busy")
        fd: int | None = None
        locked = False
        try:
            try:
                fd, created = self._open_claim_lock()
            except _StateFailure as exc:
                return _Reservation(False, exc.code)
            if not _acquire_os_lock(fd, self._clock, deadline):
                return _Reservation(False, "state_busy")
            locked = True
            try:
                state, exists = self._read_existing_state()
            except _StateFailure as exc:
                return _Reservation(False, exc.code)
            if created and exists:
                return _Reservation(False, "state_invalid")
            if not created and not exists:
                return _Reservation(False, "state_missing")
            if created and not exists:
                initial = {
                    "schema": _STATE_SCHEMA,
                    "authorization": self._fingerprint,
                    "window_started_at": wall_now,
                    "closed": False,
                    "closed_at": None,
                    "checks": [wall_now],
                    "total_checks": 1,
                }
                if not self._create_state_file(initial):
                    return _Reservation(False, "state_unavailable")
                with self._usage_lock:
                    self._usage["checks"] += 1
                return _Reservation(
                    True,
                    None,
                    wall_now,
                    wall_now + TOTAL_WINDOW_S,
                    wall_now,
                )
            try:
                self._validate_state(state)
            except _StateFailure as exc:
                return _Reservation(False, exc.code)
            assert state is not None
            if state["closed"]:
                return _Reservation(False, "window_expired")
            started = float(state["window_started_at"])
            if wall_now < started:
                return _Reservation(False, "clock_inconsistent")
            checks = [float(x) for x in state["checks"]]
            if any(stamp > wall_now for stamp in checks):
                return _Reservation(False, "clock_inconsistent")
            if wall_now - started >= TOTAL_WINDOW_S:
                recent = [t for t in checks if wall_now - t < RATE_WINDOW_S]
                closed_state = dict(state)
                closed_state["closed"] = True
                closed_state["closed_at"] = wall_now
                closed_state["checks"] = recent
                self._update_state_file(closed_state)
                return _Reservation(False, "window_expired")
            recent = [t for t in checks if wall_now - t < RATE_WINDOW_S]
            if len(recent) >= MAX_CHECKS_PER_SECOND:
                return _Reservation(False, "rate_limited")
            if int(state["total_checks"]) >= MAX_TOTAL_CHECKS:
                exhausted = dict(state)
                exhausted["closed"] = True
                exhausted["closed_at"] = wall_now
                exhausted["checks"] = recent
                self._update_state_file(exhausted)
                return _Reservation(False, "window_exhausted")
            updated = dict(state)
            recent.append(wall_now)
            updated["checks"] = recent
            updated["total_checks"] = int(state["total_checks"]) + 1
            if not self._update_state_file(updated):
                return _Reservation(False, "state_unavailable")
            with self._usage_lock:
                self._usage["checks"] += 1
            return _Reservation(
                True,
                None,
                started,
                started + TOTAL_WINDOW_S,
                wall_now,
            )
        finally:
            if fd is not None:
                if locked:
                    _os_unlock(fd)
                try:
                    os.close(fd)
                except OSError:
                    pass
            proc_lock.release()

    # -- bounded network check ------------------------------------------------

    def _network_check(
        self,
        observed_at: float,
        deadline: float,
        reserved_wall: float,
        window_end_wall: float,
        expired: threading.Event,
    ) -> dict[str, Any]:
        def mono() -> float | None:
            value = _clock_value(self._clock)
            if value is None or value < observed_at:
                return None
            return value

        def wall() -> float | None:
            return _clock_value(self._wall)

        def window_state() -> str | None:
            w = wall()
            if w is None:
                return "clock_invalid"
            if w < reserved_wall:
                return "clock_inconsistent"
            if w >= window_end_wall:
                return "window_expired"
            return None

        def remaining() -> float | None:
            m = mono()
            if m is None:
                return None
            return 0.0 if expired.is_set() else deadline - m

        left = remaining()
        if left is None:
            return _unknown("clock_invalid")
        if left <= 0.0:
            return _unknown("callback_deadline")
        bad_window = window_state()
        if bad_window is not None:
            return _unknown(bad_window)

        resolver = self._resolver if self._resolver is not None else socket.getaddrinfo
        try:
            infos = resolver(APPROVED_HOST, APPROVED_PORT, type=socket.SOCK_STREAM)
        except Exception:
            left = remaining()
            if left is None:
                return _unknown("clock_invalid")
            if left <= 0.0:
                return _unknown("callback_deadline")
            bad_window = window_state()
            if bad_window is not None:
                return _unknown(bad_window)
            return _failed_dns(observed_at, "dns_failed")

        left = remaining()
        if left is None:
            return _unknown("clock_invalid")
        if left <= 0.0:
            # The lookup finished after our own deadline: never connect.
            return _unknown("callback_deadline")
        bad_window = window_state()
        if bad_window is not None:
            return _unknown(bad_window)

        target = _select_target(infos)
        if target is None:
            return _failed_dns(observed_at, "dns_invalid")

        left = remaining()
        if left is None:
            return _unknown("clock_invalid")
        if left <= 0.0:
            return _unknown("callback_deadline")
        bad_window = window_state()
        if bad_window is not None:
            return _unknown(bad_window)

        factory = self._socket_factory if self._socket_factory is not None else socket.socket
        sock: Any = None
        try:
            try:
                sock = factory(target.family, socket.SOCK_STREAM, target.proto)
            except Exception:
                return _unknown("socket_unavailable")

            # Final gate before any socket operation that could emit traffic.
            left = remaining()
            if left is None:
                return _unknown("clock_invalid")
            if left <= 0.0:
                return _unknown("callback_deadline")
            bad_window = window_state()
            if bad_window is not None:
                return _unknown(bad_window)
            w = wall()
            if w is None:
                return _unknown("clock_invalid")
            timeout = min(left, window_end_wall - w)
            if timeout <= 0.0:
                return _unknown("callback_deadline" if left <= 0.0 else "window_expired")
            try:
                sock.settimeout(timeout)
            except Exception:
                return _unknown("socket_unavailable")

            # Re-check immediately before the one and only connect attempt.
            left = remaining()
            if left is None:
                return _unknown("clock_invalid")
            if left <= 0.0:
                return _unknown("callback_deadline")
            bad_window = window_state()
            if bad_window is not None:
                return _unknown(bad_window)

            try:
                code = sock.connect_ex(target.sockaddr)
            except Exception:
                left = remaining()
                if left is None:
                    return _unknown("clock_invalid")
                if left <= 0.0:
                    return _unknown("callback_deadline")
                bad_window = window_state()
                if bad_window is not None:
                    return _unknown(bad_window)
                return _failed_tcp(observed_at, "tcp_failed")

            m = mono()
            if m is None:
                return _unknown("clock_inconsistent")
            if expired.is_set() or m >= deadline:
                return _unknown("callback_deadline")
            bad_window = window_state()
            if bad_window is not None:
                return _unknown(bad_window)
            if code == 0:
                return _passed(observed_at)
            return _failed_tcp(observed_at, "tcp_failed")
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def authorized_bounded_probe(
    authorization: ProbeAuthorization,
    **kwargs: Any,
) -> AuthorizedBoundedProbe:
    """Convenience factory for AuthorizedBoundedProbe (explicit auth required)."""
    return AuthorizedBoundedProbe(authorization, **kwargs)


# Descriptive alias for callers looking for the liveness callback type.
BoundedLivenessProbe = AuthorizedBoundedProbe


__all__ = [
    "APPROVED_HOST",
    "APPROVED_PORT",
    "TOTAL_WINDOW_S",
    "RATE_WINDOW_S",
    "MAX_CHECKS_PER_SECOND",
    "MAX_TOTAL_CHECKS",
    "SUCCESS_REUSE_S",
    "DEFAULT_CALLBACK_TIMEOUT_S",
    "BoundedProbeConfigError",
    "ProbeAuthorization",
    "AuthorizedBoundedProbe",
    "BoundedLivenessProbe",
    "authorized_bounded_probe",
    "default_state_dir",
]
