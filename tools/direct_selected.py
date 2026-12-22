"""Bounded read-only metadata for one locally selected Direct file.

The sender app writes only {version, bytes, name_hex, sha256} to its own
private direct-bridge/selection.json.  This module reads that fixed location
on Windows (%LOCALAPPDATA%/FastShare/direct-bridge/selection.json) or on the
USB-attached Android lab app (adb -d -s SERIAL shell run-as PACKAGE cat
files/direct-bridge/selection.json).  No path is accepted from the operator or
from the device, JSON duplicate keys are rejected, local links/reparse points
are refused, and both reads and adb waits are bounded.

Import is offline-safe: no file, adb process or device is touched until a
read function is called.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import stat
import subprocess
import threading
from types import SimpleNamespace
from typing import Any, Callable, Mapping

from direct_android_transport import validate_usb_serial
from direct_file_session import validate_selection
from direct_ledger import FILE_CAP

__all__ = [
    "ANDROID_PACKAGE",
    "ANDROID_SELECTION_PATH",
    "MAX_METADATA_BYTES",
    "READ_TIMEOUT_S",
    "SELECTION_VERSION",
    "SelectedFile",
    "SelectedFileError",
    "adb_selection_argv",
    "android_selection_argv",
    "parse_selection",
    "read_selected_file",
    "windows_selection_path",
]

SELECTION_VERSION = 1
MAX_METADATA_BYTES = 4096
READ_TIMEOUT_S = 3.0
MAX_READ_TIMEOUT_S = 30.0
ANDROID_PACKAGE = "com.fastshare.app.directlab"
ANDROID_SELECTION_PATH = "files/direct-bridge/selection.json"
_WINDOWS_PARTS = ("FastShare", "direct-bridge", "selection.json")
_EXACT_KEYS = frozenset({"version", "bytes", "name_hex", "sha256"})
_REPARSE_POINT = 0x0400  # FILE_ATTRIBUTE_REPARSE_POINT
_WINDOWS_NO_WINDOW = 0x08000000
_CHUNK = 1024


class SelectedFileError(RuntimeError):
    """Fail-closed selection metadata error carrying a fixed safe code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class SelectedFile:
    """Validated metadata of the sender's local selection snapshot."""

    size: int
    name_hex: str
    name: str
    sha256: str

    @property
    def bytes(self) -> int:
        return self.size


def _is_link_stat(info: os.stat_result) -> bool:
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    return type(attributes) is int and bool(attributes & _REPARSE_POINT)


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


def parse_selection(raw: str | bytes | bytearray) -> SelectedFile:
    """Parse exact metadata JSON and validate the portable name and digest."""
    if isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError:
            raise SelectedFileError("selection_invalid") from None
        text = raw
    elif isinstance(raw, (bytes, bytearray)):
        encoded = bytes(raw)
        if len(encoded) > MAX_METADATA_BYTES:
            raise SelectedFileError("selection_too_large")
        try:
            text = encoded.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise SelectedFileError("selection_invalid") from None
    else:
        raise SelectedFileError("selection_invalid")
    if len(encoded) > MAX_METADATA_BYTES:
        raise SelectedFileError("selection_too_large")
    if not text.strip():
        raise SelectedFileError("selection_invalid")
    try:
        data = _strict_json(text)
    except Exception:
        raise SelectedFileError("selection_invalid") from None
    if type(data) is not dict or set(data) != _EXACT_KEYS:
        raise SelectedFileError("selection_invalid")
    version = data["version"]
    if type(version) is not int or version != SELECTION_VERSION:
        raise SelectedFileError("selection_version_invalid")
    size = data["bytes"]
    if type(size) is not int or not (1 <= size <= FILE_CAP):
        raise SelectedFileError("selection_size_invalid")
    name_hex = data["name_hex"]
    sha256 = data["sha256"]
    try:
        name = validate_selection(name_hex, sha256)
    except Exception as exc:
        reason = str(exc)
        if reason == "sha256":
            code = "selection_digest_invalid"
        elif reason in ("name_hex", "name", "name_reserved", "name_fixture"):
            code = "selection_name_invalid"
        else:
            code = "selection_invalid"
        raise SelectedFileError(code) from None
    return SelectedFile(size=size, name_hex=name_hex, name=name, sha256=sha256)


def windows_selection_path(env: Mapping[str, str] | None = None) -> Path:
    """Return the fixed local selection path from LOCALAPPDATA only."""
    source = os.environ if env is None else env
    root = source.get("LOCALAPPDATA")
    if type(root) is not str or not root.strip() or "\x00" in root:
        raise SelectedFileError("selection_missing")
    base = Path(root)
    if not base.is_absolute():
        raise SelectedFileError("selection_missing")
    for part in _WINDOWS_PARTS:
        base = base / part
    return base


def _read_windows_selection(env: Mapping[str, str] | None = None) -> bytes:
    windows_selection_path(env)  # validates LOCALAPPDATA and fixed components
    source = os.environ if env is None else env
    # Check each fixed component below the LOCALAPPDATA root for links.
    current = Path(source["LOCALAPPDATA"])
    final_info: os.stat_result | None = None
    for index, name in enumerate(_WINDOWS_PARTS):
        current = current / name
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            raise SelectedFileError("selection_missing") from None
        except OSError:
            raise SelectedFileError("selection_unavailable") from None
        if _is_link_stat(info):
            raise SelectedFileError("selection_unsafe")
        if index < len(_WINDOWS_PARTS) - 1:
            if not stat.S_ISDIR(info.st_mode):
                raise SelectedFileError("selection_unsafe")
        else:
            if not stat.S_ISREG(info.st_mode):
                raise SelectedFileError("selection_unsafe")
            if info.st_size > MAX_METADATA_BYTES:
                raise SelectedFileError("selection_too_large")
            final_info = info
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(current, flags)
    except FileNotFoundError:
        raise SelectedFileError("selection_missing") from None
    except OSError:
        raise SelectedFileError("selection_unavailable") from None
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or _is_link_stat(opened)
                or opened.st_size > MAX_METADATA_BYTES):
            raise SelectedFileError(
                "selection_too_large" if opened.st_size > MAX_METADATA_BYTES
                else "selection_unsafe"
            )
        if final_info is not None:
            try:
                same = os.path.samestat(final_info, opened)
            except AttributeError:
                same = True
            if not same:
                raise SelectedFileError("selection_unsafe")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_METADATA_BYTES:
            chunk = os.read(fd, min(_CHUNK, MAX_METADATA_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_METADATA_BYTES:
                raise SelectedFileError("selection_too_large")
            chunks.append(chunk)
        return b"".join(chunks)
    except SelectedFileError:
        raise
    except OSError:
        raise SelectedFileError("selection_unavailable") from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _valid_adb_path(adb_path: Any) -> str:
    if type(adb_path) is not str or not adb_path.strip() or "\x00" in adb_path:
        raise SelectedFileError("selection_adb_invalid")
    return adb_path


def android_selection_argv(adb_path: str, serial: str) -> list[str]:
    """Return the only allowed read-only Android selection command."""
    executable = _valid_adb_path(adb_path)
    try:
        validated = validate_usb_serial(serial)
    except Exception:
        raise SelectedFileError("selection_serial_invalid") from None
    return [
        executable, "-d", "-s", validated, "shell", "run-as",
        ANDROID_PACKAGE, "cat", ANDROID_SELECTION_PATH,
    ]


adb_selection_argv = android_selection_argv


def _run_bounded_adb(argv: list[str], timeout_s: float) -> Any:
    """Run adb with a hard wait timeout and a bounded stdout reader."""
    kwargs: dict[str, Any] = dict(
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        shell=False,
    )
    if os.name == "nt":
        kwargs["creationflags"] = _WINDOWS_NO_WINDOW
    try:
        proc = subprocess.Popen(argv, **kwargs)
    except FileNotFoundError:
        raise SelectedFileError("selection_adb_not_found") from None
    except OSError:
        raise SelectedFileError("selection_read_failed") from None
    chunks: list[bytes] = []
    state = {"size": 0, "overflow": False, "error": None}

    def pump() -> None:
        try:
            stream = proc.stdout
            while True:
                room = MAX_METADATA_BYTES + 1 - state["size"]
                if room <= 0:
                    state["overflow"] = True
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    return
                chunk = stream.read(min(_CHUNK, room))
                if not chunk:
                    return
                state["size"] += len(chunk)
                if state["size"] > MAX_METADATA_BYTES:
                    state["overflow"] = True
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    return
                chunks.append(chunk)
        except Exception as exc:  # pragma: no cover - defensive halt
            state["error"] = exc

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    timed_out = False
    try:
        returncode = proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            proc.kill()
        except Exception:
            pass
        try:
            returncode = proc.wait(timeout=1.0)
        except Exception:
            returncode = None
    reader.join(timeout=1.0)
    try:
        proc.stdout.close()
    except Exception:
        pass
    if timed_out:
        raise SelectedFileError("selection_timeout")
    if state["overflow"]:
        raise SelectedFileError("selection_too_large")
    if reader.is_alive() or state["error"] is not None or returncode is None:
        raise SelectedFileError("selection_read_failed")
    if returncode != 0:
        raise SelectedFileError("selection_read_failed")
    return SimpleNamespace(returncode=returncode, stdout=b"".join(chunks))


def read_selected_file(
    sender: str,
    *,
    adb_path: str | None = None,
    serial: str | None = None,
    timeout_s: float = READ_TIMEOUT_S,
    runner: Callable[[list[str], float], Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> SelectedFile:
    """Read and validate the sender's fixed private selection metadata."""
    if sender == "windows":
        return parse_selection(_read_windows_selection(env=env))
    if sender != "android":
        raise SelectedFileError("selection_sender_invalid")
    argv = android_selection_argv(adb_path, serial)  # type: ignore[arg-type]
    if (type(timeout_s) not in (int, float) or not math.isfinite(float(timeout_s))
            or not (0.0 < float(timeout_s) <= MAX_READ_TIMEOUT_S)):
        raise SelectedFileError("selection_timeout_invalid")
    if runner is not None and not callable(runner):
        raise SelectedFileError("selection_runner_invalid")
    active = runner if runner is not None else _run_bounded_adb
    try:
        result = active(list(argv), float(timeout_s))
    except SelectedFileError:
        raise
    except subprocess.TimeoutExpired:
        raise SelectedFileError("selection_timeout") from None
    except TimeoutError:
        raise SelectedFileError("selection_timeout") from None
    except Exception:
        raise SelectedFileError("selection_read_failed") from None
    returncode = getattr(result, "returncode", None)
    stdout = getattr(result, "stdout", None)
    if type(returncode) is not int:
        raise SelectedFileError("selection_read_failed")
    if isinstance(stdout, str):
        try:
            stdout = stdout.encode("utf-8")
        except UnicodeEncodeError:
            raise SelectedFileError("selection_invalid") from None
    elif isinstance(stdout, bytearray):
        stdout = bytes(stdout)
    if not isinstance(stdout, bytes):
        raise SelectedFileError("selection_read_failed")
    if len(stdout) > MAX_METADATA_BYTES:
        raise SelectedFileError("selection_too_large")
    if returncode != 0:
        raise SelectedFileError("selection_read_failed")
    return parse_selection(stdout)
