#!/usr/bin/env python3
"""Opt-in persistent Android USB Java mailbox transport.

This module is a library only. It has no CLI, no device discovery, no
activation command, no permission automation and nothing starts until a caller
explicitly constructs and uses a session. It never falls back to the shell
mailbox or starts a replacement process after a failure.

The opt-in path replaces the shell command/status loop and the shell clock
loop with one persistent app_process session per private mailbox:

    adb -d [-s USB_SERIAL] shell run-as com.fastshare.app.directlab \
        sh -c 'CLASSPATH=<validated lab base.apk path> app_process \
        /system/bin com.fastshare.app.DirectUsbMailbox radio|file'

Only the validated fixed lab base.apk path and the fixed radio/file mode are
placed in the remote script; no request, status, session, peer or approval
data ever appears in argv. The Java main checks the exact non-root app UID and
private app data cwd, creates/checks the fixed private directories, and then
serves the same C/W/S/Q framing as
tools/direct_android_transport.py::_PersistentAdbSession:

  C <id>          SystemClock.elapsedRealtime() milliseconds
  W <id> + line   atomically replace the fixed request path via Os.rename
  S <id>          bounded read of the fixed status path (missing/ok/err)
  Q <id>          exit cleanly

Replies are terminated by ASCII 0x1e and newline and carry the opcode,
command id and fixed status (ok/err/missing). Command ids let the host ignore
late/stale replies. The fixed radio session only touches request.json and
status.json; the fixed file session only touches file-request.json and
file-status.json. No key material, shared preferences or arbitrary paths are
read, and no shell command is ever taken from input.

A startup readiness probe (C) runs once when the persistent process starts,
before any W/S mailbox operation is allowed. The first W/S call therefore
fails closed if the Java main rejected UID/cwd checks, did not launch, or did
not answer the probe. A broken process is never restarted or replaced.

All stdin writes are performed by a bounded daemon writer thread inherited
from _PersistentAdbSession, so a blocked pipe write cannot exceed the
operation deadline. Request payloads and status reads are bounded on both the
Python and Java sides.
"""
from __future__ import annotations

import queue
import re
import shlex
import time
from collections.abc import Callable
from typing import Any

from direct_android_transport import (
    ANDROID_PACKAGE,
    ANDROID_REQUEST_REL,
    ANDROID_STATUS_REL,
    AndroidUsbConfigError,
    AndroidUsbTransportError,
    _PersistentAdbSession,
    _is_number,
    _nonempty_str,
    _parse_response,
    validate_usb_serial,
)

__all__ = [
    "ANDROID_FILE_REQUEST_REL",
    "ANDROID_FILE_REQUEST_TMP_REL",
    "ANDROID_FILE_STATUS_REL",
    "ANDROID_JAVA_MAIN_CLASS",
    "ANDROID_JAVA_MODES",
    "ANDROID_JAVA_MODE_FILE",
    "ANDROID_JAVA_MODE_RADIO",
    "ANDROID_RADIO_REQUEST_REL",
    "ANDROID_RADIO_REQUEST_TMP_REL",
    "ANDROID_RADIO_STATUS_REL",
    "JAVA_MAILBOX_MAX_PAYLOAD_BYTES",
    "JAVA_MAILBOX_MAX_STATUS_BYTES",
    "LAB_APK_PATH_RE",
    "AndroidJavaFileMailboxSession",
    "AndroidJavaMailboxFactory",
    "AndroidJavaMailboxSession",
    "AndroidJavaRadioMailboxSession",
    "android_java_mailbox_script",
    "android_java_mailbox_tokens",
    "java_mailbox_factory",
    "validate_java_mailbox_mode",
    "validate_lab_apk_path",
]

ANDROID_JAVA_MAIN_CLASS = "com.fastshare.app.DirectUsbMailbox"
ANDROID_JAVA_MODE_RADIO = "radio"
ANDROID_JAVA_MODE_FILE = "file"
ANDROID_JAVA_MODES = (ANDROID_JAVA_MODE_RADIO, ANDROID_JAVA_MODE_FILE)

# Fixed app-private paths relative to the checked private cwd. These mirror
# the shell radio mailbox and the separate private file mailbox.
ANDROID_RADIO_REQUEST_REL = ANDROID_REQUEST_REL
ANDROID_RADIO_REQUEST_TMP_REL = "files/direct-bridge/request.json.tmp"
ANDROID_RADIO_STATUS_REL = ANDROID_STATUS_REL
ANDROID_FILE_REQUEST_REL = "files/direct-bridge/file-request.json"
ANDROID_FILE_REQUEST_TMP_REL = "files/direct-bridge/file-request.json.tmp"
ANDROID_FILE_STATUS_REL = "files/direct-bridge/file-status.json"

# Bounded framing shared with DirectUsbMailbox.java.
JAVA_MAILBOX_MAX_PAYLOAD_BYTES = 65536
JAVA_MAILBOX_MAX_STATUS_BYTES = 65536

_MAX_LAB_APK_PATH_CHARS = 512
# Package-specific base.apk only: either the Android 11+ /data/app/~~<rand>/
# <package>-<rand>/base.apk layout or the legacy /data/app/<package>-<n>/base.apk
# layout. Shell metacharacters, quotes, whitespace, traversal and split APK
# names never match.
LAB_APK_PATH_RE = re.compile(
    r"^/data/app/(?:~~[A-Za-z0-9._=-]{1,128}/)?"
    r"com\.fastshare\.app\.directlab-[A-Za-z0-9._=-]{1,128}/base\.apk$"
)


def validate_java_mailbox_mode(mode: Any) -> str:
    """Return the fixed radio/file mode or raise AndroidUsbConfigError."""
    if not isinstance(mode, str) or mode not in ANDROID_JAVA_MODES:
        raise AndroidUsbConfigError("android_java_mailbox_mode_invalid")
    return mode


def validate_lab_apk_path(path: Any) -> str:
    """Return a validated com.fastshare.app.directlab base.apk path.

    The path is a remote device path, not a host filesystem path. It must be
    the package-specific base.apk under /data/app so it can be placed safely
    in the fixed CLASSPATH prefix without shell interpretation.
    """
    if (
        not isinstance(path, str)
        or not path
        or len(path) > _MAX_LAB_APK_PATH_CHARS
        or ".." in path
        or LAB_APK_PATH_RE.fullmatch(path) is None
    ):
        raise AndroidUsbConfigError("android_lab_apk_path_invalid")
    return path


def android_java_mailbox_script(mode: Any, lab_apk_path: Any) -> str:
    """Fixed remote sh -c script for the validated lab base.apk and mode."""
    validated_mode = validate_java_mailbox_mode(mode)
    apk_path = validate_lab_apk_path(lab_apk_path)
    return "CLASSPATH=%s app_process /system/bin %s %s" % (
        apk_path,
        ANDROID_JAVA_MAIN_CLASS,
        validated_mode,
    )


def android_java_mailbox_tokens(mode: Any, lab_apk_path: Any) -> list[str]:
    """Remote argv for the persistent run-as app_process Java mailbox.

    adb shell joins its arguments with spaces before handing the string to
    the device shell, so the fixed script is quoted as one remote shell word
    with shlex.quote. Only the validated fixed base.apk path and fixed mode
    are included; no caller request/status/peer/approval data is ever placed
    in argv and no input is treated as a shell command.
    """
    script = android_java_mailbox_script(mode, lab_apk_path)
    return [
        "shell",
        "run-as",
        ANDROID_PACKAGE,
        "sh",
        "-c",
        shlex.quote(script),
    ]


def _valid_elapsed_ms(data: Any) -> bool:
    return (
        isinstance(data, str)
        and 1 <= len(data) <= 18
        and all("0" <= char <= "9" for char in data)
    )


def _validate_common(
    *,
    mode: Any,
    lab_apk_path: Any,
    adb_path: Any,
    serial: Any,
    popen_factory: Any,
    command_timeout_s: Any,
    close_timeout_s: Any,
    probe_timeout_s: Any,
) -> tuple[str, str, float]:
    validate_java_mailbox_mode(mode)
    apk_path = validate_lab_apk_path(lab_apk_path)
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
    if probe_timeout_s is None:
        probe_timeout_s = command_timeout_s
    if not _is_number(probe_timeout_s) or probe_timeout_s <= 0:
        raise AndroidUsbConfigError("android_probe_timeout_invalid")
    return validate_java_mailbox_mode(mode), apk_path, float(probe_timeout_s)


class AndroidJavaMailboxSession(_PersistentAdbSession):
    """Persistent USB Java mailbox session for one fixed private mode.

    The session supports C (clock), W (atomic fixed request write) and S
    (fixed status read). One radio session can serve both the bridge clock
    (read_uptime) and the radio mailbox (write_request/read_status); one file
    session can serve both the clock and the separate file mailbox. Each
    instance owns one persistent adb/app_process process and never restarts
    or falls back after a failure.
    """

    name = "android-java-mailbox-session"
    _allowed_ops = frozenset({"C", "W", "S"})

    def __init__(
        self,
        mode: str = ANDROID_JAVA_MODE_RADIO,
        *,
        lab_apk_path: str,
        adb_path: str = "adb",
        serial: str | None = None,
        popen_factory: Callable[..., Any] | None = None,
        command_timeout_s: float = 2.0,
        close_timeout_s: float = 0.5,
        probe_timeout_s: float | None = None,
    ) -> None:
        validated_mode, apk_path, probe_timeout = _validate_common(
            mode=mode,
            lab_apk_path=lab_apk_path,
            adb_path=adb_path,
            serial=serial,
            popen_factory=popen_factory,
            command_timeout_s=command_timeout_s,
            close_timeout_s=close_timeout_s,
            probe_timeout_s=probe_timeout_s,
        )
        super().__init__(
            adb_path=adb_path,
            serial=serial,
            popen_factory=popen_factory,
            command_timeout_s=command_timeout_s,
            close_timeout_s=close_timeout_s,
        )
        self._mode = validated_mode
        self._lab_apk_path = apk_path
        self._probe_timeout_s = probe_timeout
        self._ready = False

    def _remote_tokens(self) -> list[str]:
        return android_java_mailbox_tokens(self._mode, self._lab_apk_path)

    def _ensure_started_locked(self) -> None:
        super()._ensure_started_locked()
        if self._ready:
            return
        # Readiness probe before any mailbox activation (W/S). A C probe is
        # non-mutating and verifies the Java main passed its UID/cwd checks
        # and that the bounded framing/clock path is alive.
        deadline = time.monotonic() + self._probe_timeout_s
        sink = self._lines
        outbound = self._outbound
        self._next_id += 1
        probe_id = self._next_id
        outbound.put("C %d\n" % probe_id)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._mark_broken()
                raise AndroidUsbTransportError("android_command_timeout")
            try:
                kind, message = sink.get(timeout=remaining)
            except queue.Empty:
                self._mark_broken()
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
            if response_id != probe_id:
                # Late/stale reply: ignore until the probe deadline.
                continue
            if response_op != "C":
                self._mark_broken()
                raise AndroidUsbTransportError("android_reply_invalid")
            if status != "ok":
                self._mark_broken()
                raise AndroidUsbTransportError("android_uptime_failed")
            if not _valid_elapsed_ms(data):
                self._mark_broken()
                raise AndroidUsbTransportError("android_uptime_invalid")
            self._ready = True
            return

    def write_request(self, request_line: str, timeout_s: float) -> None:
        if not isinstance(request_line, str):
            raise AndroidUsbTransportError("android_request_not_serializable")
        line = request_line[:-1] if request_line.endswith("\n") else request_line
        if "\n" in line or "\r" in line:
            raise AndroidUsbTransportError("android_request_not_serializable")
        try:
            encoded = line.encode("utf-8")
        except UnicodeEncodeError:
            raise AndroidUsbTransportError("android_request_not_serializable") from None
        if len(encoded) > JAVA_MAILBOX_MAX_PAYLOAD_BYTES:
            raise AndroidUsbTransportError("android_request_too_large")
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

    def read_uptime(self, timeout_s: float) -> int:
        """Return SystemClock.elapsedRealtime milliseconds from C."""
        status, data = self._command("C", timeout_s)
        if status != "ok":
            raise AndroidUsbTransportError("android_uptime_failed")
        if not _valid_elapsed_ms(data):
            raise AndroidUsbTransportError("android_uptime_invalid")
        return int(data)

    def read_elapsed_realtime_ms(self, timeout_s: float) -> int:
        return self.read_uptime(timeout_s)

    def probe(self, timeout_s: float | None = None) -> int:
        """Explicit readiness probe; returns elapsedRealtime milliseconds.

        The first W/S operation also runs this probe automatically before it
        is allowed to touch a mailbox file.
        """
        if timeout_s is None:
            timeout_s = self._probe_timeout_s
        return self.read_uptime(timeout_s)

    def wait_ready(self, timeout_s: float | None = None) -> int:
        return self.probe(timeout_s)


class AndroidJavaRadioMailboxSession(AndroidJavaMailboxSession):
    """Fixed private radio mailbox session (request.json/status.json)."""

    def __init__(
        self,
        *,
        lab_apk_path: str,
        adb_path: str = "adb",
        serial: str | None = None,
        popen_factory: Callable[..., Any] | None = None,
        command_timeout_s: float = 2.0,
        close_timeout_s: float = 0.5,
        probe_timeout_s: float | None = None,
    ) -> None:
        super().__init__(
            ANDROID_JAVA_MODE_RADIO,
            lab_apk_path=lab_apk_path,
            adb_path=adb_path,
            serial=serial,
            popen_factory=popen_factory,
            command_timeout_s=command_timeout_s,
            close_timeout_s=close_timeout_s,
            probe_timeout_s=probe_timeout_s,
        )


class AndroidJavaFileMailboxSession(AndroidJavaMailboxSession):
    """Fixed private file mailbox session (file-request/file-status)."""

    def __init__(
        self,
        *,
        lab_apk_path: str,
        adb_path: str = "adb",
        serial: str | None = None,
        popen_factory: Callable[..., Any] | None = None,
        command_timeout_s: float = 2.0,
        close_timeout_s: float = 0.5,
        probe_timeout_s: float | None = None,
    ) -> None:
        super().__init__(
            ANDROID_JAVA_MODE_FILE,
            lab_apk_path=lab_apk_path,
            adb_path=adb_path,
            serial=serial,
            popen_factory=popen_factory,
            command_timeout_s=command_timeout_s,
            close_timeout_s=close_timeout_s,
            probe_timeout_s=probe_timeout_s,
        )


class AndroidJavaMailboxFactory:
    """Optional factory for AndroidRunAsBridgeTransport integration.

    Each call creates a fresh session and therefore a fresh persistent
    app_process process. radio() and file() are separate private sessions
    with distinct fixed paths. Because each session supports C/W/S, a radio
    session can serve both clock and radio mailbox roles for the bridge
    transport, and a file session can serve both clock and file mailbox roles
    for the private file channel.
    """

    def __init__(
        self,
        *,
        lab_apk_path: str,
        adb_path: str = "adb",
        serial: str | None = None,
        popen_factory: Callable[..., Any] | None = None,
        command_timeout_s: float = 2.0,
        close_timeout_s: float = 0.5,
        probe_timeout_s: float | None = None,
    ) -> None:
        _, apk_path, probe_timeout = _validate_common(
            mode=ANDROID_JAVA_MODE_RADIO,
            lab_apk_path=lab_apk_path,
            adb_path=adb_path,
            serial=serial,
            popen_factory=popen_factory,
            command_timeout_s=command_timeout_s,
            close_timeout_s=close_timeout_s,
            probe_timeout_s=probe_timeout_s,
        )
        self._lab_apk_path = apk_path
        self._adb_path = adb_path
        self._serial = serial
        self._popen_factory = popen_factory
        self._command_timeout_s = float(command_timeout_s)
        self._close_timeout_s = float(close_timeout_s)
        self._probe_timeout_s = probe_timeout

    def _kwargs(self) -> dict[str, Any]:
        return {
            "lab_apk_path": self._lab_apk_path,
            "adb_path": self._adb_path,
            "serial": self._serial,
            "popen_factory": self._popen_factory,
            "command_timeout_s": self._command_timeout_s,
            "close_timeout_s": self._close_timeout_s,
            "probe_timeout_s": self._probe_timeout_s,
        }

    def radio(self) -> AndroidJavaRadioMailboxSession:
        return AndroidJavaRadioMailboxSession(**self._kwargs())

    def file(self) -> AndroidJavaFileMailboxSession:
        return AndroidJavaFileMailboxSession(**self._kwargs())

    def __call__(self, mode: Any = ANDROID_JAVA_MODE_RADIO) -> AndroidJavaMailboxSession:
        validated_mode = validate_java_mailbox_mode(mode)
        if validated_mode == ANDROID_JAVA_MODE_FILE:
            return self.file()
        return self.radio()

    def pair(self) -> tuple[AndroidJavaRadioMailboxSession, AndroidJavaFileMailboxSession]:
        return self.radio(), self.file()


def java_mailbox_factory(
    *,
    lab_apk_path: str,
    adb_path: str = "adb",
    serial: str | None = None,
    popen_factory: Callable[..., Any] | None = None,
    command_timeout_s: float = 2.0,
    close_timeout_s: float = 0.5,
    probe_timeout_s: float | None = None,
) -> AndroidJavaMailboxFactory:
    """Return an optional factory for AndroidRunAsBridgeTransport wiring."""
    return AndroidJavaMailboxFactory(
        lab_apk_path=lab_apk_path,
        adb_path=adb_path,
        serial=serial,
        popen_factory=popen_factory,
        command_timeout_s=command_timeout_s,
        close_timeout_s=close_timeout_s,
        probe_timeout_s=probe_timeout_s,
    )
