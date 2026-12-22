"""Bounded, read-only Windows Direct-lab worker liveness checks.

The Windows lab publishes a small worker heartbeat atomically in
%LOCALAPPDATA%/FastShare/direct-bridge/worker.json.  This module checks only
that fixed private path and the exact FastShare process, using direct native
API calls and reads.  It never launches a child process, focuses a window or
sends input.  Every failure is reported as False so callers fail closed.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import stat
from typing import Any, Mapping

from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP

__all__ = [
    "MAX_WORKER_AGE_MS",
    "MAX_WORKER_BYTES",
    "WINDOWS_WORKER_VERSION",
    "WORKER_FILENAME",
    "parse_worker_record",
    "windows_bridge_directory_ready",
    "windows_worker_active",
    "windows_worker_path",
]

WINDOWS_WORKER_VERSION = 1
MAX_WORKER_AGE_MS = 500
MAX_WORKER_BYTES = 4096
WORKER_FILENAME = "worker.json"
_REPARSE_POINT = 0x0400
_BRIDGE_PARTS = ("FastShare", "direct-bridge")
_WORKER_KEYS = frozenset({"version", "pid", "seq", "tick_ms", "armed"})
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259
_CHUNK = 1024

_KERNEL32: Any = None


def _is_windows() -> bool:
    return os.name == "nt"


def _is_link_stat(info: Any) -> bool:
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    return type(attributes) is int and bool(attributes & _REPARSE_POINT)


def _localappdata_root(env: Mapping[str, str] | None = None) -> Path | None:
    source = os.environ if env is None else env
    root = source.get("LOCALAPPDATA")
    if type(root) is not str or not root.strip() or "\x00" in root:
        return None
    try:
        base = Path(root)
        if not base.is_absolute():
            return None
        return base
    except (OSError, ValueError):
        return None


def windows_worker_path(env: Mapping[str, str] | None = None) -> Path | None:
    """Return the fixed private worker.json path from LOCALAPPDATA only."""
    base = _localappdata_root(env)
    if base is None:
        return None
    for part in _BRIDGE_PARTS:
        base = base / part
    return base / WORKER_FILENAME


def windows_bridge_directory_ready(env: Mapping[str, str] | None = None) -> bool:
    """Require the fixed private LocalAppData bridge directory to be real."""
    base = _localappdata_root(env)
    if base is None:
        return False
    try:
        current = base
        for name in _BRIDGE_PARTS:
            current = current / name
            info = os.lstat(current)
            if _is_link_stat(info) or not stat.S_ISDIR(info.st_mode):
                return False
        return True
    except (OSError, ValueError):
        return False


def _read_worker_file_once(base: Path) -> bytes | None:
    parts = _BRIDGE_PARTS + (WORKER_FILENAME,)
    current = base
    final_info: os.stat_result | None = None
    try:
        for index, name in enumerate(parts):
            current = current / name
            info = os.lstat(current)
            if _is_link_stat(info):
                return None
            if index < len(parts) - 1:
                if not stat.S_ISDIR(info.st_mode):
                    return None
            else:
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_WORKER_BYTES:
                    return None
                final_info = info
    except (OSError, ValueError):
        return None
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(current, flags)
    except OSError:
        return None
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or _is_link_stat(opened)
            or opened.st_size > MAX_WORKER_BYTES
        ):
            return None
        if final_info is not None:
            try:
                same = os.path.samestat(final_info, opened)
            except AttributeError:
                same = True
            if not same:
                return None
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_WORKER_BYTES:
            chunk = os.read(fd, min(_CHUNK, MAX_WORKER_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_WORKER_BYTES:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_worker_file(env: Mapping[str, str] | None = None) -> bytes | None:
    """Read bounded worker.json bytes without following links or reparse points.

    Atomic replacement can replace the file between lstat and open. Retry a
    couple of immediate reads so a benign publish race does not look stale;
    any real link/type/schema failure still fails closed on every attempt.
    """
    base = _localappdata_root(env)
    if base is None:
        return None
    for _attempt in range(3):
        raw = _read_worker_file_once(base)
        if raw is not None:
            return raw
    return None


def _strict_json(text: str) -> Any:
    def unique_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate_key")
            result[key] = value
        return result

    def reject_constant(value: str) -> Any:
        raise ValueError("invalid_constant")

    return json.loads(
        text, object_pairs_hook=unique_pairs, parse_constant=reject_constant
    )


def parse_worker_record(raw: bytes | bytearray) -> dict[str, int | bool] | None:
    """Parse strict UTF-8 worker.json object; return None for any deviation."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_WORKER_BYTES:
        return None
    if not raw:
        return None
    try:
        text = bytes(raw).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if not text.strip():
        return None
    try:
        data = _strict_json(text)
    except Exception:
        return None
    if type(data) is not dict or set(data) != _WORKER_KEYS:
        return None
    version = data["version"]
    pid = data["pid"]
    seq = data["seq"]
    tick_ms = data["tick_ms"]
    armed = data["armed"]
    if type(version) is not int or version != WINDOWS_WORKER_VERSION:
        return None
    if type(pid) is not int or not (1 <= pid <= 0xFFFFFFFF):
        return None
    if type(seq) is not int or seq <= 0:
        return None
    if type(tick_ms) is not int or tick_ms < 0:
        return None
    if armed is not True:
        return None
    return {
        "version": version,
        "pid": pid,
        "seq": seq,
        "tick_ms": tick_ms,
        "armed": True,
    }


def _kernel32() -> Any:
    global _KERNEL32
    if _KERNEL32 is None:
        from ctypes import wintypes

        lib = ctypes.WinDLL("kernel32", use_last_error=True)
        lib.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        lib.OpenProcess.restype = wintypes.HANDLE
        lib.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        lib.GetExitCodeProcess.restype = wintypes.BOOL
        lib.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        lib.QueryFullProcessImageNameW.restype = wintypes.BOOL
        lib.CloseHandle.argtypes = [wintypes.HANDLE]
        lib.CloseHandle.restype = wintypes.BOOL
        lib.GetTickCount64.argtypes = []
        lib.GetTickCount64.restype = ctypes.c_uint64
        _KERNEL32 = lib
    return _KERNEL32


def _windows_process_image_matches(pid: int) -> bool:
    """Verify the exact live PID still maps to the fixed bin-direct-file image."""
    try:
        from ctypes import wintypes

        expected = Path(DIRECT_LAB_FOREGROUND_APP)
        if not expected.is_absolute() or "\x00" in str(expected):
            return False
        kernel32 = _kernel32()
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            status = wintypes.DWORD(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(status)):
                return False
            if int(status.value) != _STILL_ACTIVE:
                return False
            buffer = ctypes.create_unicode_buffer(32768)
            length = wintypes.DWORD(len(buffer))
            if not kernel32.QueryFullProcessImageNameW(
                handle, 0, buffer, ctypes.byref(length)
            ):
                return False
            actual = os.path.normcase(os.path.normpath(buffer.value))
            wanted = os.path.normcase(os.path.normpath(str(expected)))
            return actual == wanted
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return False


def _get_tick_count64() -> int:
    return int(_kernel32().GetTickCount64())


def windows_worker_active(pid: int, *, env: Mapping[str, str] | None = None) -> bool:
    """Return True only for the exact live FastShare worker and fresh heartbeat.

    worker.json must be a real regular file in the fixed private bridge folder,
    strict UTF-8 JSON with exactly version=1, this PID, positive seq, integer
    tick_ms and armed=true.  Its GetTickCount64 tick must be no more than
    500 ms old and never in the future.
    """
    if type(pid) is not int or not (1 <= pid <= 0xFFFFFFFF):
        return False
    if not _is_windows():
        return False
    try:
        if _windows_process_image_matches(pid) is not True:
            return False
        raw = _read_worker_file(env)
        if raw is None:
            return False
        record = parse_worker_record(raw)
        if record is None or record["pid"] != pid:
            return False
        now_ms = _get_tick_count64()
        if type(now_ms) is not int or now_ms < 0:
            return False
        age_ms = now_ms - record["tick_ms"]
        return 0 <= age_ms < MAX_WORKER_AGE_MS
    except Exception:
        return False
