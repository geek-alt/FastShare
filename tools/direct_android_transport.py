#!/usr/bin/env python3
"""Persistent USB-only Android run-as command/status and clock transport.

This module is a library only.  It has no CLI, no device discovery, no
activation command, no permission or approval automation, and nothing starts
until a caller explicitly constructs and uses a session.

Transport model
---------------
Two separate persistent USB-only adb shell processes are used, on purpose:

1. App-private command/status session (run-as target app UID):
       adb -d [-s USB_SERIAL] shell run-as com.fastshare.app.directlab \
           sh -c '<quoted fixed write/status loop>'
   The child runs inside the app-private directlab UID and serves line
   commands from stdin:
     * W <id> then one JSON request line on stdin atomically replace
                    files/direct-bridge/request.json inside the app data dir
     * S <id>        read files/direct-bridge/status.json
     * Q <id>        exit
   It never reads /proc/uptime.

2. Clock-only session (shell UID, no run-as):
       adb -d [-s USB_SERIAL] shell sh -c '<quoted fixed clock loop>'
   The fixed loop only runs the shell builtin:
       read -r up idle < /proc/uptime
   for command C <id>; it does not use run-as, does not call cat, and never
   touches any file other than /proc/uptime (no app-private or status file
   access).

Responses are terminated by an ASCII record separator (0x1e) and newline and
carry the opcode, command id and a fixed status (ok/err/missing).  Command ids
let the host ignore late/stale responses after a bounded timeout instead of
confusing them with the next command.  All stdin writes are performed by a
bounded daemon writer thread so a blocked pipe write cannot exceed the
operation deadline; timeout/EOF/write/read/protocol failures fail closed and a
broken process is never restarted or replaced by a fallback path.  No caller
data is ever placed in argv; request JSON travels only on stdin.

Every adb invocation passes -d (USB target only).  An optional serial must be
a USB serial: ip:port wireless adb serials, mDNS *_adb-tls-connect._tcp
serials and emulator-* serials are rejected.  No permissions are granted, no
activity/service is started, and no Wi-Fi, VPN, route or device setting is
changed.  Deadlines are bounded per operation and polling remains bounded by
the caller's overall timeout.
"""
from __future__ import annotations

import math
import queue
import re
import shlex
import subprocess
import threading
import time
from collections.abc import Callable
from typing import Any

__all__ = [
    "ANDROID_CLOCK_SCRIPT",
    "ANDROID_INBOX_REL",
    "ANDROID_MONITOR_REL",
    "ANDROID_PACKAGE",
    "ANDROID_REMOTE_SESSION_SCRIPT",
    "ANDROID_REQUEST_REL",
    "ANDROID_STATUS_REL",
    "USB_SERIAL_RE",
    "AndroidRunAsUsbSession",
    "AndroidUsbClockSession",
    "AndroidUsbConfigError",
    "AndroidUsbTransportError",
    "android_clock_session_tokens",
    "android_remote_session_tokens",
    "validate_usb_serial",
]

# Separate debuggable direct-lab application id (not the shipping package).
ANDROID_PACKAGE = "com.fastshare.app.directlab"
ANDROID_INBOX_REL = "files/direct-bridge"
ANDROID_REQUEST_REL = "files/direct-bridge/request.json"
ANDROID_STATUS_REL = "files/direct-bridge/status.json"
ANDROID_MONITOR_REL = "files/direct-bridge/monitor.json"
# adb transport selectors: only USB targets are permitted.  Wireless adb
# serials contain ':' (ip:port) or mDNS tokens; emulators use emulator-*.
USB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

# Fixed literal remote loop executed once under run-as; no caller data is
# embedded.  Single quotes are intentionally absent so shlex.quote can wrap
# the whole script as one remote shell word.  It only handles app-private
# request/status files (never /proc/uptime).  Responses use fixed opcodes,
# incrementing host command ids and the 0x1e record separator.
ANDROID_REMOTE_SESSION_SCRIPT = (
    "umask 077; "
    "while IFS= read -r line; do "
    "op=${line%% *}; id=${line#* }; "
    "case \"$op\" in "
    "W) "
    "IFS= read -r payload || break; "
    "mkdir -p files/direct-bridge; "
    "if printf \"%s\\n\" \"$payload\" > files/direct-bridge/request.json.tmp && "
    "mv -f files/direct-bridge/request.json.tmp files/direct-bridge/request.json; then "
    "printf \"@W %s ok\\036\\n\" \"$id\"; "
    "else printf \"@W %s err\\036\\n\" \"$id\"; fi ;; "
    "S) "
    "if [ -r files/direct-bridge/status.json ]; then "
    "printf \"@S %s ok \" \"$id\"; "
    "cat files/direct-bridge/status.json 2>/dev/null; "
    "printf \"\\036\\n\"; "
    "else printf \"@S %s missing\\036\\n\" \"$id\"; fi ;; "
    "Q) break ;; "
    "*) printf \"@E %s err\\036\\n\" \"$id\" ;; "
    "esac; done"
)

# Fixed literal clock-only loop executed once under the plain adb shell UID
# (no run-as).  Single quotes are intentionally absent for shlex.quote.  The
# only file access is the shell builtin read redirection from /proc/uptime.
ANDROID_CLOCK_SCRIPT = (
    "while IFS= read -r line; do "
    "op=${line%% *}; id=${line#* }; "
    "case \"$op\" in "
    "C) "
    "if IFS=\" \" read -r up idle < /proc/uptime; then "
    "printf \"@C %s ok %s\\036\\n\" \"$id\" \"$up\"; "
    "else printf \"@C %s err\\036\\n\" \"$id\"; fi ;; "
    "Q) break ;; "
    "*) printf \"@E %s err\\036\\n\" \"$id\" ;; "
    "esac; done"
)

_RECORD_SEPARATOR = "\x1e"
_MAX_RESPONSE_CHARS = 262144
_RESPONSE_STATUSES = frozenset({"ok", "err", "missing"})


class AndroidUsbConfigError(ValueError):
    """Invalid persistent Android transport configuration (fixed code)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class AndroidUsbTransportError(RuntimeError):
    """Persistent Android transport failure (fixed, non-sensitive code)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def validate_usb_serial(serial: Any) -> str:
    """Return a validated USB-only adb serial or raise AndroidUsbConfigError."""
    if not isinstance(serial, str) or USB_SERIAL_RE.fullmatch(serial) is None:
        raise AndroidUsbConfigError("android_usb_serial_invalid")
    lowered = serial.lower()
    if lowered.startswith("emulator-") or "_adb-tls-connect" in lowered or "._tcp" in lowered:
        raise AndroidUsbConfigError("android_usb_serial_invalid")
    return serial


def android_remote_session_tokens() -> list[str]:
    """Remote argv for the persistent run-as app-private command/status loop.

    adb shell concatenates its arguments with spaces before handing the string
    to the device shell, so the fixed script is quoted as one remote shell
    word with shlex.quote.  The loop runs once inside the target app UID; no
    request/session/peer/approval data is ever included in argv.
    """
    return [
        "shell",
        "run-as",
        ANDROID_PACKAGE,
        "sh",
        "-c",
        shlex.quote(ANDROID_REMOTE_SESSION_SCRIPT),
    ]


def android_clock_session_tokens() -> list[str]:
    """Remote argv for the persistent shell-UID clock-only uptime loop.

    No run-as is used: the loop only reads /proc/uptime with the shell builtin
    read.  The fixed script is quoted as one remote shell word with
    shlex.quote because adb shell joins argv with spaces.
    """
    return [
        "shell",
        "sh",
        "-c",
        shlex.quote(ANDROID_CLOCK_SCRIPT),
    ]


def _parse_response(message: str, allowed_ops: frozenset[str]) -> tuple[str, int, str, str]:
    if not isinstance(message, str) or not message.startswith("@"):
        raise AndroidUsbTransportError("android_reply_invalid")
    text = message.rstrip("\r")
    header, sep, rest = text.partition(" ")
    if not sep or len(header) != 2:
        raise AndroidUsbTransportError("android_reply_invalid")
    op = header[1]
    if op not in allowed_ops and op != "E":
        raise AndroidUsbTransportError("android_reply_invalid")
    id_text, sep2, tail = rest.partition(" ")
    if not sep2 or not id_text.isdigit() or len(id_text) > 18:
        raise AndroidUsbTransportError("android_reply_invalid")
    status, sep3, data = tail.partition(" ")
    if status not in _RESPONSE_STATUSES:
        raise AndroidUsbTransportError("android_reply_invalid")
    return op, int(id_text), status, data if sep3 else ""


class _PersistentAdbSession:
    """Shared persistent USB-only adb process session (private base)."""

    name = "android-persistent-session"
    _allowed_ops: frozenset[str] = frozenset()

    def __init__(
        self,
        *,
        adb_path: str = "adb",
        serial: str | None = None,
        popen_factory: Callable[..., Any] | None = None,
        command_timeout_s: float = 2.0,
        close_timeout_s: float = 0.5,
    ) -> None:
        if not _nonempty_str(adb_path):
            raise AndroidUsbConfigError("android_adb_path_invalid")
        if serial is not None:
            validate_usb_serial(serial)
        if popen_factory is not None and not callable(popen_factory):
            raise AndroidUsbConfigError("android_popen_factory_invalid")
        if not _is_number(command_timeout_s) or command_timeout_s <= 0:
            raise AndroidUsbConfigError("android_command_timeout_invalid")
        if not _is_number(close_timeout_s) or close_timeout_s <= 0:
            raise AndroidUsbConfigError("android_close_timeout_invalid")
        self._adb_path = adb_path
        self._serial = serial
        self._popen_factory = popen_factory or subprocess.Popen
        self._command_timeout_s = float(command_timeout_s)
        self._close_timeout_s = float(close_timeout_s)
        self._state_lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._closed = False
        self._broken = False
        self._process: Any = None
        self._reader_thread: threading.Thread | None = None
        self._writer_thread: threading.Thread | None = None
        self._lines: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        self._outbound: "queue.Queue[str | None]" = queue.Queue()
        self._stop_event = threading.Event()
        self._next_id = 0

    def _remote_tokens(self) -> list[str]:
        raise NotImplementedError

    def base_args(self) -> list[str]:
        # -d restricts transport selection to USB devices only.  A validated
        # USB serial narrows it further; wireless/emulator serials never pass.
        args = [self._adb_path, "-d"]
        if self._serial is not None:
            args.extend(["-s", self._serial])
        return args

    def process_args(self) -> list[str]:
        return self.base_args() + self._remote_tokens()

    @staticmethod
    def _reader_main(stream: Any, sink: "queue.Queue[tuple[str, Any]]") -> None:
        buffer = ""
        try:
            while True:
                line = stream.readline()
                if line is None or line == "":
                    break
                buffer += line
                while _RECORD_SEPARATOR in buffer:
                    message, _, rest = buffer.partition(_RECORD_SEPARATOR)
                    if rest.startswith("\r\n"):
                        rest = rest[2:]
                    elif rest.startswith("\n") or rest.startswith("\r"):
                        rest = rest[1:]
                    buffer = rest
                    sink.put(("msg", message))
                    if len(buffer) > _MAX_RESPONSE_CHARS:
                        sink.put(("error", None))
                        return
                if len(buffer) > _MAX_RESPONSE_CHARS:
                    sink.put(("error", None))
                    return
            if buffer:
                sink.put(("error", None))
            sink.put(("eof", None))
        except Exception:
            sink.put(("error", None))
            sink.put(("eof", None))

    @staticmethod
    def _writer_main(
        process: Any,
        outbound: "queue.Queue[str | None]",
        sink: "queue.Queue[tuple[str, Any]]",
        stop_event: threading.Event,
    ) -> None:
        try:
            while True:
                item = outbound.get()
                if item is None or stop_event.is_set():
                    return
                try:
                    process.stdin.write(item)
                    process.stdin.flush()
                except (BrokenPipeError, OSError, ValueError):
                    if not stop_event.is_set():
                        sink.put(("write_error", None))
                    return
        except Exception:
            if not stop_event.is_set():
                sink.put(("write_error", None))

    def _ensure_started_locked(self) -> None:
        if self._closed:
            raise AndroidUsbTransportError("android_transport_closed")
        if self._broken:
            raise AndroidUsbTransportError("android_process_unavailable")
        process = self._process
        if process is not None:
            try:
                poll = process.poll()
            except Exception:
                poll = 0
            if poll is None:
                return
            self._broken = True
            raise AndroidUsbTransportError("android_process_unavailable")
        try:
            process = self._popen_factory(
                self.process_args(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="strict",
                bufsize=1,
                shell=False,
            )
        except OSError:
            raise AndroidUsbTransportError("android_start_failed") from None
        except Exception as exc:
            raise AndroidUsbTransportError(
                "android_start_failed:" + type(exc).__name__
            ) from None
        if process is None:
            raise AndroidUsbTransportError("android_start_failed")
        sink: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        outbound: "queue.Queue[str | None]" = queue.Queue()
        stop_event = threading.Event()
        reader = threading.Thread(
            target=self._reader_main,
            args=(process.stdout, sink),
            name="direct-bridge-android-reader",
            daemon=True,
        )
        writer = threading.Thread(
            target=self._writer_main,
            args=(process, outbound, sink, stop_event),
            name="direct-bridge-android-writer",
            daemon=True,
        )
        self._process = process
        self._lines = sink
        self._outbound = outbound
        self._stop_event = stop_event
        self._reader_thread = reader
        self._writer_thread = writer
        reader.start()
        writer.start()

    def _mark_broken(self) -> None:
        with self._state_lock:
            self._broken = True

    def _raise_failure_locked(self, kind: str) -> None:
        if kind == "eof":
            code = "android_process_eof"
        elif kind == "write_error":
            code = "android_command_failed"
        else:
            code = "android_read_failed"
        if self._closed:
            code = "android_transport_closed"
        raise AndroidUsbTransportError(code)

    def _command(
        self,
        op: str,
        timeout_s: float,
        *,
        payload_line: str | None = None,
    ) -> tuple[str, str]:
        if not _is_number(timeout_s) or timeout_s <= 0:
            raise AndroidUsbTransportError("android_timeout_invalid")
        if op not in self._allowed_ops:
            raise AndroidUsbTransportError("android_command_invalid")
        if payload_line is not None and ("\n" in payload_line or "\r" in payload_line):
            raise AndroidUsbTransportError("android_request_not_serializable")
        with self._io_lock:
            deadline = time.monotonic() + float(timeout_s)
            with self._state_lock:
                if self._closed:
                    raise AndroidUsbTransportError("android_transport_closed")
                self._ensure_started_locked()
                sink = self._lines
                outbound = self._outbound
                self._next_id += 1
                command_id = self._next_id
                command_text = "%s %d\n" % (op, command_id)
                if payload_line is not None:
                    command_text += payload_line + "\n"
                # Enqueue only: the daemon writer thread performs the actual
                # pipe write so a blocked stdin write is still bounded by the
                # caller/deadline wait below (and close can terminate safely).
                outbound.put(command_text)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AndroidUsbTransportError("android_command_timeout")
                try:
                    kind, message = sink.get(timeout=remaining)
                except queue.Empty:
                    raise AndroidUsbTransportError("android_command_timeout") from None
                if kind in ("eof", "error", "write_error"):
                    self._mark_broken()
                    with self._state_lock:
                        self._raise_failure_locked(kind)
                try:
                    response_op, response_id, status, data = _parse_response(
                        message, self._allowed_ops
                    )
                except AndroidUsbTransportError:
                    self._mark_broken()
                    raise
                if response_id != command_id:
                    # Late/stale reply from a timed-out earlier command: ignore.
                    continue
                if response_op != op:
                    self._mark_broken()
                    raise AndroidUsbTransportError("android_reply_invalid")
                return status, data

    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            process = self._process
            reader = self._reader_thread
            writer = self._writer_thread
            outbound = self._outbound
            stop_event = self._stop_event
            self._process = None
            self._reader_thread = None
            self._writer_thread = None
            stop_event.set()
        try:
            outbound.put_nowait(None)
        except Exception:
            pass
        if process is not None:
            # Terminate first so any blocked pipe write/read returns instead
            # of waiting on a stream lock held by the reader/writer thread.
            try:
                process.terminate()
            except Exception:
                pass
            try:
                process.wait(timeout=self._close_timeout_s)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass
                try:
                    process.wait(timeout=self._close_timeout_s)
                except Exception:
                    pass
        current = threading.current_thread()
        for thread in (reader, writer):
            if thread is not None and thread is not current:
                try:
                    thread.join(timeout=self._close_timeout_s)
                except Exception:
                    pass
        if process is not None:
            stdin = getattr(process, "stdin", None)
            if stdin is not None and (writer is None or not writer.is_alive()):
                try:
                    stdin.close()
                except Exception:
                    pass
            stdout = getattr(process, "stdout", None)
            if stdout is not None and (reader is None or not reader.is_alive()):
                try:
                    stdout.close()
                except Exception:
                    pass


class AndroidRunAsUsbSession(_PersistentAdbSession):
    """Persistent USB run-as session for app-private request/status files only."""

    name = "android-runas-usb-session"
    _allowed_ops = frozenset({"W", "S"})

    def _remote_tokens(self) -> list[str]:
        return android_remote_session_tokens()

    def write_request(self, request_line: str, timeout_s: float) -> None:
        if not isinstance(request_line, str):
            raise AndroidUsbTransportError("android_request_not_serializable")
        line = request_line[:-1] if request_line.endswith("\n") else request_line
        status, _ = self._command("W", timeout_s, payload_line=line)
        if status != "ok":
            raise AndroidUsbTransportError("android_write_failed")

    def read_status(self, timeout_s: float) -> str | None:
        status, data = self._command("S", timeout_s)
        if status == "missing":
            return None
        if status != "ok":
            raise AndroidUsbTransportError("android_command_failed")
        return data


class AndroidUsbClockSession(_PersistentAdbSession):
    """Persistent USB shell-UID clock-only reader for /proc/uptime."""

    name = "android-usb-clock-session"
    _allowed_ops = frozenset({"C"})

    def _remote_tokens(self) -> list[str]:
        return android_clock_session_tokens()

    def read_uptime(self, timeout_s: float) -> int:
        status, data = self._command("C", timeout_s)
        if status != "ok":
            raise AndroidUsbTransportError("android_uptime_failed")
        parts = data.split()
        if not parts:
            raise AndroidUsbTransportError("android_uptime_invalid")
        try:
            seconds = float(parts[0])
        except ValueError:
            raise AndroidUsbTransportError("android_uptime_invalid") from None
        if not math.isfinite(seconds) or seconds < 0:
            raise AndroidUsbTransportError("android_uptime_invalid")
        return int(seconds * 1000.0)
