"""Privacy-safe, bounded activity diagnostics for the Direct lab launcher.

This recorder is diagnostic only. A fresh sample from the real guards remains
the sole authority for whether Direct activity is permitted; these log lines
are never activity proof. The recorder never starts, stops or controls devices,
processes, approvals, network traffic or app mailboxes.

The only output is %LOCALAPPDATA%/FastShare/direct-activity.jsonl, containing
at most the latest 180 compact JSON lines and replaced atomically. Log records
contain only fixed-schema sequence numbers, ages, booleans, elapsed time and
fixed status codes. Paths, PIDs, addresses, tokens, file names, raw errors and
identity values from managers or guards are never accepted into the log.
"""
from __future__ import annotations

import json
import math
import os
import stat
import tempfile
import threading
import time
from collections import deque
from collections.abc import Mapping
from pathlib import Path

ENDPOINTS = ("android", "windows")
SAMPLE_INTERVAL_S = 1.0
MAX_DURATION_S = 60 * 60
MAX_LINES = 180
MAX_LINE_BYTES = 512
MAX_AGE_MS = 86_400_000
MAX_SEQ = (1 << 63) - 1
CLOSE_JOIN_TIMEOUT_S = 2.0
_REPLACE_RETRY_TIMEOUT_S = 0.25

_LOG_DIR = "FastShare"
_LOG_NAME = "direct-activity.jsonl"
_SCHEMA_VERSION = 1
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_TERMINAL_STATUSES = frozenset(
    {"closed", "duration_limit", "storage_error", "error"}
)


class _PathRejected(Exception):
    """The fixed log location failed a symlink/reparse/type check."""


def _is_link_stat(info) -> bool:
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    return type(attributes) is int and bool(attributes & _FILE_ATTRIBUTE_REPARSE_POINT)


def _elapsed_ms(started_s: float, now_s: float) -> int:
    elapsed = (float(now_s) - float(started_s)) * 1000.0
    if not math.isfinite(elapsed) or elapsed <= 0.0:
        return 0
    return int(round(elapsed))


def _read_sample(sample, now_s: float):
    """Return only (bounded integer sequence, bounded integer age) or None."""
    if not isinstance(sample, (tuple, list)) or len(sample) != 2:
        return None
    seq, sampled_s = sample
    if type(seq) is not int or not 0 <= seq <= MAX_SEQ:
        return None
    if type(sampled_s) not in (int, float) or not math.isfinite(float(sampled_s)):
        return None
    age = (float(now_s) - float(sampled_s)) * 1000.0
    if not math.isfinite(age) or age < 0.0:
        age = 0.0
    return seq, min(MAX_AGE_MS, int(round(age)))


def _clean_existing_line(raw: bytes):
    """Keep only bounded, control-free UTF-8 lines from an existing log."""
    if raw.endswith(b"\r"):
        raw = raw[:-1]
    if not raw or len(raw) > MAX_LINE_BYTES:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(ord(character) < 0x20 for character in text):
        return None
    return text


class ActivityLog:
    """Single-use daemon sampler for lab-launcher activity diagnostics.

    Use ActivityLog().start(manager) while the real guard manager is active and
    ActivityLog().close() when done. Defaults sample once per second for at
    most one hour. interval_s and max_duration_s are bounded test/embedding
    hooks; production callers should use the defaults.
    """

    def __init__(
        self,
        *,
        env=None,
        interval_s: float = SAMPLE_INTERVAL_S,
        max_duration_s: float = MAX_DURATION_S,
    ) -> None:
        if (
            type(interval_s) not in (int, float)
            or not math.isfinite(float(interval_s))
            or not 0.0 < float(interval_s) <= SAMPLE_INTERVAL_S
        ):
            raise ValueError("interval_s must be finite and in (0, 1]")
        if (
            type(max_duration_s) not in (int, float)
            or not math.isfinite(float(max_duration_s))
            or not 0.0 < float(max_duration_s) <= MAX_DURATION_S
        ):
            raise ValueError("max_duration_s must be finite and in (0, MAX_DURATION_S]")
        if env is not None and not isinstance(env, Mapping):
            raise TypeError("env must be a mapping")
        self._env = env
        self._interval_s = float(interval_s)
        self._max_duration_s = float(max_duration_s)
        self._lock = threading.RLock()
        self._manager = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._status = "idle"
        self._lines: deque[str] = deque(maxlen=MAX_LINES)

    @property
    def status(self) -> str:
        """Fixed lifecycle/terminal code; never contains an exception string."""
        with self._lock:
            return self._status

    def start(self, manager) -> bool:
        """Validate manager shape and launch the daemon without waiting for I/O."""
        with self._lock:
            if self._thread is not None or self._status != "idle":
                return False
            try:
                guards = getattr(manager, "guards", None)
                if not isinstance(guards, Mapping):
                    raise TypeError
                if "android" not in guards or "windows" not in guards:
                    raise TypeError
            except Exception:
                self._status = "invalid_manager"
                return False
            self._manager = manager
            self._status = "starting"
            self._stop = threading.Event()
            thread = threading.Thread(
                target=self._run,
                name="fastshare-direct-activity",
                daemon=True,
            )
            self._thread = thread
            try:
                thread.start()
            except Exception:
                self._thread = None
                self._manager = None
                self._status = "error"
                return False
            return True

    def close(self) -> bool:
        """Request termination, wait briefly for the terminal line, and join."""
        with self._lock:
            thread = self._thread
            if thread is None:
                return True
            self._stop.set()
        if thread is threading.current_thread():
            return False
        thread.join(timeout=CLOSE_JOIN_TIMEOUT_S)
        return not thread.is_alive()

    # -- daemon thread -----------------------------------------------------

    def _run(self) -> None:
        started = time.monotonic()
        status = "error"
        samples = 0
        wrote_start = False
        location = None
        try:
            with self._lock:
                manager = self._manager
            if manager is None:
                raise ValueError("manager unavailable")
            location = self._prepare_location()
            self._lines = deque(self._read_existing(location), maxlen=MAX_LINES)
            self._append_event(location, self._start_event())
            wrote_start = True
            with self._lock:
                if self._status == "starting":
                    self._status = "running"

            deadline = started + self._max_duration_s
            next_tick = started + self._interval_s
            while True:
                now = time.monotonic()
                if self._stop.is_set():
                    status = "closed"
                    break
                if now >= deadline:
                    status = "duration_limit"
                    break
                target = min(next_tick, deadline)
                if target > now:
                    if self._stop.wait(target - now):
                        status = "closed"
                        break
                    continue
                self._append_event(
                    location, self._sample_event(manager, started)
                )
                samples += 1
                next_tick = time.monotonic() + self._interval_s
        except _PathRejected:
            status = "path_rejected"
        except OSError:
            status = "storage_error"
        except Exception:
            status = "error"
        finally:
            if (
                wrote_start
                and location is not None
                and status in _TERMINAL_STATUSES
            ):
                try:
                    self._append_event(
                        location,
                        self._end_event(status, started, samples),
                    )
                except _PathRejected:
                    status = "path_rejected"
                except Exception:
                    status = "storage_error"
            with self._lock:
                self._manager = None
                self._status = status

    def _start_event(self) -> dict:
        return {
            "v": _SCHEMA_VERSION,
            "event": "start",
            "elapsed_ms": 0,
            "interval_ms": max(1, int(round(self._interval_s * 1000.0))),
            "max_duration_ms": max(1, int(round(self._max_duration_s * 1000.0))),
        }

    def _end_event(self, status: str, started: float, samples: int) -> dict:
        return {
            "v": _SCHEMA_VERSION,
            "event": "end",
            "elapsed_ms": _elapsed_ms(started, time.monotonic()),
            "status": status,
            "samples": samples,
        }

    def _sample_event(self, manager, started: float) -> dict:
        now = time.monotonic()
        event = {
            "v": _SCHEMA_VERSION,
            "event": "sample",
            "elapsed_ms": _elapsed_ms(started, now),
        }
        guards = None
        try:
            candidate = getattr(manager, "guards", None)
            if isinstance(candidate, Mapping):
                guards = candidate
        except Exception:
            guards = None

        for name in ENDPOINTS:
            seq = None
            age_ms = None
            healthy = False
            guard = None
            if guards is not None:
                try:
                    guard = guards[name]
                except Exception:
                    guard = None
            if guard is not None:
                sample = None
                try:
                    sampler = getattr(guard, "current_sample", None)
                    if callable(sampler):
                        sample = sampler()
                except Exception:
                    sample = None
                parsed = _read_sample(sample, now)
                try:
                    guard_healthy = getattr(guard, "healthy", False) is True
                except Exception:
                    guard_healthy = False
                if parsed is not None:
                    seq, age_ms = parsed
                    healthy = guard_healthy
            event[name] = {
                "seq": seq,
                "age_ms": age_ms,
                "healthy": healthy,
            }

        manager_failed = True
        try:
            manager_failed = getattr(manager, "failure_reason", None) is not None
        except Exception:
            manager_failed = True
        manager_healthy = False
        if not manager_failed:
            try:
                manager_healthy = getattr(manager, "healthy", False) is True
            except Exception:
                manager_healthy = False
        event["manager_healthy"] = manager_healthy
        event["manager_failed"] = manager_failed
        return event

    # -- fixed private location and atomic bounded replace -----------------

    def _resolve_base(self) -> Path:
        source = os.environ if self._env is None else self._env
        try:
            root = source.get("LOCALAPPDATA")
        except Exception:
            raise _PathRejected() from None
        if type(root) is not str or not root.strip() or "\x00" in root:
            raise _PathRejected()
        if not os.path.isabs(root):
            raise _PathRejected()
        try:
            return Path(os.path.abspath(root))
        except (OSError, ValueError):
            raise _PathRejected() from None

    @staticmethod
    def _lstat_if_exists(path: Path):
        try:
            return os.lstat(path)
        except FileNotFoundError:
            return None

    def _verify_base_and_directory(self, base: Path, directory: Path) -> None:
        for path in (base, directory):
            info = self._lstat_if_exists(path)
            if (
                info is None
                or _is_link_stat(info)
                or not stat.S_ISDIR(info.st_mode)
            ):
                raise _PathRejected()

    def _verify_target(self, target: Path) -> None:
        info = self._lstat_if_exists(target)
        if info is not None and (
            _is_link_stat(info) or not stat.S_ISREG(info.st_mode)
        ):
            raise _PathRejected()

    def _verify_location(self, location) -> None:
        base, directory, target = location
        self._verify_base_and_directory(base, directory)
        self._verify_target(target)

    def _prepare_location(self):
        base = self._resolve_base()
        info = self._lstat_if_exists(base)
        if (
            info is None
            or _is_link_stat(info)
            or not stat.S_ISDIR(info.st_mode)
        ):
            raise _PathRejected()
        directory = base / _LOG_DIR
        info = self._lstat_if_exists(directory)
        if info is None:
            try:
                os.mkdir(directory, 0o700)
            except FileExistsError:
                pass
            info = self._lstat_if_exists(directory)
        if (
            info is None
            or _is_link_stat(info)
            or not stat.S_ISDIR(info.st_mode)
        ):
            raise _PathRejected()
        target = directory / _LOG_NAME
        self._verify_target(target)
        return base, directory, target

    def _read_existing(self, location) -> list[str]:
        self._verify_location(location)
        _base, _directory, target = location
        if self._lstat_if_exists(target) is None:
            return []
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(target, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or _is_link_stat(info):
                raise _PathRejected()
            cap = MAX_LINES * MAX_LINE_BYTES + 1
            size = info.st_size
            if size > cap:
                os.lseek(fd, -cap, os.SEEK_END)
            chunks = []
            remaining = cap
            while remaining > 0:
                chunk = os.read(fd, remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
        finally:
            os.close(fd)
        if size > cap:
            separator = data.find(b"\n")
            data = data[separator + 1:] if separator >= 0 else b""
        lines = []
        for raw in data.split(b"\n"):
            cleaned = _clean_existing_line(raw)
            if cleaned is not None:
                lines.append(cleaned)
        return lines[-MAX_LINES:]

    def _append_event(self, location, event: dict) -> None:
        line = json.dumps(
            event,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            raise ValueError("activity line exceeds bound")
        lines = list(self._lines)
        lines.append(line)
        lines = lines[-MAX_LINES:]
        self._write_lines(location, lines)
        self._lines = deque(lines, maxlen=MAX_LINES)

    def _replace(self, location, temp_path: Path, target: Path) -> None:
        """Replace atomically, briefly retrying transient Windows sharing denials."""
        deadline = time.monotonic() + _REPLACE_RETRY_TIMEOUT_S
        delay = 0.002
        while True:
            self._verify_location(location)
            try:
                os.replace(temp_path, target)
                return
            except PermissionError:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise
                time.sleep(min(delay, remaining))
                delay = min(0.02, delay * 2.0)

    def _write_lines(self, location, lines: list[str]) -> None:
        self._verify_location(location)
        _base, directory, target = location
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        fd = None
        temp_path = None
        try:
            fd, temp_name = tempfile.mkstemp(
                prefix=".direct-activity-",
                suffix=".tmp",
                dir=str(directory),
            )
            temp_path = Path(temp_name)
            info = os.lstat(temp_path)
            if _is_link_stat(info) or not stat.S_ISREG(info.st_mode):
                raise _PathRejected()
            with os.fdopen(fd, "wb") as stream:
                fd = None
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            self._replace(location, temp_path, target)
            temp_path = None
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if temp_path is not None:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
