"""Read-only operator selection of one saved Windows Wi-Fi Direct AEP.

A trusted controller constructs an OperatorSelection for one file session,
config and USB-attached Android serial. scan() verifies the USB identity with
`adb -d -s SERIAL shell getprop ro.serialno` and reads saved, paired Wi-Fi
Direct AssociationEndpoint records through WinRT FindAllAsync, then an
independent CreateFromIdAsync for each exact ID. The controller shows the
operator only per-run opaque 16-hex labels derived from a fresh random nonce
plus serial, AEP, config and session. The operator must independently confirm
OS pairing and explicitly choose one offered label; a single saved record is
never auto-selected. Device names are neither requested nor trusted.

Nothing here pairs, connects, discovers, enables a radio, changes settings,
writes files or logs identifiers. The trusted controller keeps the exact AEP
and peer_reference in memory only. A Selection is one-shot: when LiveFile
calls confirm_selection(consent, serial, selected_aep), the exact selected
AEP, serial, session, config, expiry and peer_reference are checked again,
the USB serial and saved OS pairing are re-read, and the callable is consumed
even on failure.

Trusted-controller usage (never display or persist selected_aep/peer_reference):

    run = OperatorSelection(session=session, config="B1-A", serial=serial)
    labels = run.scan()                    # verify USB + WinRT; show labels only
    selection = run.select(chosen_label,   # exact operator-entered 16-hex label
                           os_pairing_confirmed=True,   # OS pairing seen by user
                           expires=time.monotonic() + 120)
    consent = FileConsent(session, "B1-A", "android", 65536, 45000,
                          selection.expires, selection.peer_reference)
    # In memory only: construct the supervisor with windows_peer_id=selection.selected_aep.
    live = LiveFile(bridge, consent, ledger, serial=serial, adb_path="adb",
                    confirm_selection=selection.confirm_selection)
"""
from __future__ import annotations

from collections.abc import Callable
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time
from typing import Any

from direct_android_transport import AndroidUsbConfigError, validate_usb_serial
from direct_file_live import peer_reference
from direct_file_session import FileConsent
from direct_ledger import CONFIGS

__all__ = [
    "AEP_PROPERTIES",
    "AEP_PROTOCOL_GUID",
    "AEP_QUERY",
    "CANONICAL_AEP_RE",
    "LABEL_RE",
    "MAX_CONSENT_SECONDS",
    "OperatorSelection",
    "Selection",
    "SelectionError",
    "UsbSerialVerifier",
    "WindowsSavedPairingSource",
    "adb_serial_argv",
]

AEP_PROTOCOL_GUID = "0407d24e-53de-4c9a-9ba1-9ced54641188"
AEP_QUERY = (
    'System.Devices.Aep.ProtocolId:="{' + AEP_PROTOCOL_GUID + '}" AND '
    "System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#True"
)
AEP_PROPERTIES = ("System.Devices.Aep.IsPaired",)
# Windows reports saved Wi-Fi Direct AEP IDs as WiFiDirect# plus six uppercase
# colon-separated hex octets (28 characters total). Match exactly; no names,
# alternate separators, mixed case or trailing data are accepted.
CANONICAL_AEP_RE = re.compile(r"WiFiDirect#[0-9A-F]{2}(?::[0-9A-F]{2}){5}")
LABEL_RE = re.compile(r"[0-9a-f]{16}")
MAX_CONSENT_SECONDS = 180.0
_MAX_RECORDS = 64
_PS1_NAME = "direct-selection-aeps.ps1"
_LABEL_DOMAIN = b"fastshare-direct-selection-label/1\x00"
_RECORD_KEYS = frozenset({
    "id", "query_paired", "query_kind", "recheck_id", "recheck_paired", "recheck_kind",
})
_PAIRING_REASONS = frozenset({
    "winrt_unavailable", "paired_query_timeout", "paired_query_invalid",
    "paired_record_invalid", "paired_id_noncanonical", "paired_kind_invalid",
    "paired_record_duplicate", "paired_record_limit",
    "windows_selection_query_failed",
})
_WINDOWS_NO_WINDOW = 0x08000000


class SelectionError(RuntimeError):
    """Fixed-code selection failure. Never carries device identifiers."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _is_finite_number(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _validated_serial(serial: Any) -> str:
    try:
        return validate_usb_serial(serial)
    except AndroidUsbConfigError:
        raise SelectionError("android_usb_serial_invalid") from None


def _validated_clock(clock: Any) -> Callable[[], float]:
    if not callable(clock):
        raise SelectionError("clock_invalid")
    return clock


def _read_clock(clock: Callable[[], float]) -> float:
    try:
        now = clock()
    except Exception:
        raise SelectionError("clock_invalid") from None
    if not _is_finite_number(now):
        raise SelectionError("clock_invalid")
    return float(now)


def _run_process(argv: list[str], timeout: float, *, prefix: str) -> Any:
    kwargs: dict[str, Any] = dict(
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        timeout=timeout,
        check=False,
        shell=False,
        text=True,
        encoding="utf-8",
        errors="strict",
    )
    if os.name == "nt":
        kwargs["creationflags"] = _WINDOWS_NO_WINDOW
    try:
        return subprocess.run(argv, **kwargs)
    except FileNotFoundError:
        raise SelectionError(prefix + "_not_found") from None
    except subprocess.TimeoutExpired:
        raise SelectionError(prefix + "_timeout") from None
    except UnicodeError:
        raise SelectionError(prefix + "_failed") from None
    except OSError:
        raise SelectionError(prefix + "_failed") from None


def adb_serial_argv(adb_path: str, serial: str) -> list[str]:
    """Return the only allowed read-only USB identity command."""
    if type(adb_path) is not str or not adb_path.strip() or "\x00" in adb_path:
        raise SelectionError("android_adb_path_invalid")
    return [adb_path, "-d", "-s", _validated_serial(serial), "shell", "getprop", "ro.serialno"]


class UsbSerialVerifier:
    """Verify one USB-attached device identity with -d, -s and ro.serialno."""

    def __init__(
        self,
        *,
        adb_path: str = "adb",
        serial: str,
        timeout: float = 3.0,
        runner: Callable[[list[str], float], Any] | None = None,
    ) -> None:
        self._argv = adb_serial_argv(adb_path, serial)
        self._serial = self._argv[3]
        if not _is_finite_number(timeout) or not (0 < float(timeout) <= 30):
            raise SelectionError("android_timeout_invalid")
        if runner is not None and not callable(runner):
            raise SelectionError("android_runner_invalid")
        self._timeout = float(timeout)
        self._runner = runner if runner is not None else self._default_runner

    @staticmethod
    def _default_runner(argv: list[str], timeout: float) -> Any:
        return _run_process(argv, timeout, prefix="adb")

    @property
    def argv(self) -> list[str]:
        return list(self._argv)

    def verify(self) -> bool:
        try:
            result = self._runner(list(self._argv), self._timeout)
        except SelectionError:
            raise
        except Exception:
            raise SelectionError("usb_verify_failed") from None
        returncode = getattr(result, "returncode", None)
        stdout = getattr(result, "stdout", None)
        if type(returncode) is not int or type(stdout) is not str:
            raise SelectionError("usb_verify_invalid")
        if returncode != 0:
            raise SelectionError("usb_verify_failed")
        if len(stdout) > 256 or stdout.strip() != self._serial:
            raise SelectionError("usb_serial_mismatch")
        return True


def _strict_json(text: str) -> Any:
    def unique_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate_key")
            result[key] = value
        return result

    return json.loads(text, object_pairs_hook=unique_pairs)


class WindowsSavedPairingSource:
    """Run the read-only WinRT saved-AEP helper and parse its in-memory output.

    The helper's JSON is captured by the trusted controller and never shown to
    the operator, logged or written to disk. Each returned record still has to
    pass _verified_aeps before it becomes an offered candidate.
    """

    def __init__(
        self,
        *,
        powershell: str = "powershell.exe",
        script_path: str | os.PathLike[str] | None = None,
        timeout_ms: int = 20000,
        process_timeout_s: float = 60.0,
        runner: Callable[[list[str], float], Any] | None = None,
    ) -> None:
        if type(powershell) is not str or not powershell.strip() or "\x00" in powershell:
            raise SelectionError("powershell_path_invalid")
        path = Path(script_path) if script_path is not None else Path(__file__).resolve().with_name(_PS1_NAME)
        if not str(path) or "\x00" in str(path):
            raise SelectionError("powershell_script_invalid")
        if type(timeout_ms) is not int or not (500 <= timeout_ms <= 30000):
            raise SelectionError("pairing_timeout_invalid")
        if not _is_finite_number(process_timeout_s) or not (1.0 <= float(process_timeout_s) <= 120.0):
            raise SelectionError("pairing_timeout_invalid")
        if runner is not None and not callable(runner):
            raise SelectionError("pairing_runner_invalid")
        self._powershell = powershell
        self._script = path
        self._timeout_ms = timeout_ms
        self._process_timeout_s = float(process_timeout_s)
        self._runner = runner if runner is not None else _default_powershell_runner

    @property
    def argv(self) -> list[str]:
        return [
            self._powershell,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(self._script),
            "-TimeoutMs",
            str(self._timeout_ms),
        ]

    def saved_pairing_records(self) -> list[Any]:
        try:
            result = self._runner(self.argv, self._process_timeout_s)
        except SelectionError:
            raise
        except Exception:
            raise SelectionError("saved_pairing_failed") from None
        returncode = getattr(result, "returncode", None)
        stdout = getattr(result, "stdout", None)
        if type(returncode) is not int or type(stdout) is not str:
            raise SelectionError("saved_pairing_invalid")
        if returncode != 0:
            raise SelectionError("saved_pairing_source_failed")
        if len(stdout) > 65536:
            raise SelectionError("saved_pairing_invalid")
        try:
            data = _strict_json(stdout.lstrip("\ufeff").strip())
        except Exception:
            raise SelectionError("saved_pairing_invalid") from None
        if type(data) is not dict or "ok" not in data:
            raise SelectionError("saved_pairing_invalid")
        if data["ok"] is False:
            if set(data) != {"ok", "reason"} or type(data["reason"]) is not str:
                raise SelectionError("saved_pairing_invalid")
            reason = data["reason"]
            raise SelectionError(reason if reason in _PAIRING_REASONS else "saved_pairing_failed")
        if data["ok"] is not True or set(data) != {"ok", "records"} or type(data["records"]) is not list:
            raise SelectionError("saved_pairing_invalid")
        if len(data["records"]) > _MAX_RECORDS:
            raise SelectionError("saved_pairing_invalid")
        return data["records"]


def _default_powershell_runner(argv: list[str], timeout: float) -> Any:
    return _run_process(argv, timeout, prefix="powershell")


def _verified_aeps(records: Any) -> tuple[str, ...]:
    """Require FindAllAsync and independent CreateFromIdAsync agreement."""
    if type(records) not in (list, tuple) or len(records) > _MAX_RECORDS:
        raise SelectionError("saved_pairing_invalid")
    aeps: list[str] = []
    seen: set[str] = set()
    for record in records:
        if type(record) is not dict or set(record) != _RECORD_KEYS:
            raise SelectionError("saved_pairing_invalid")
        aep = record["id"]
        if type(aep) is not str or CANONICAL_AEP_RE.fullmatch(aep) is None:
            raise SelectionError("saved_pairing_invalid")
        if not (record["query_paired"] is True and record["query_kind"] is True
                and record["recheck_paired"] is True and record["recheck_kind"] is True):
            raise SelectionError("saved_pairing_invalid")
        if type(record["recheck_id"]) is not str or record["recheck_id"] != aep:
            raise SelectionError("saved_pairing_invalid")
        if aep in seen:
            raise SelectionError("saved_pairing_invalid")
        seen.add(aep)
        aeps.append(aep)
    return tuple(aeps)


def _read_verified_aeps(usb: UsbSerialVerifier, source: Any) -> tuple[str, ...]:
    usb.verify()
    try:
        records = source.saved_pairing_records()
    except SelectionError:
        raise
    except Exception:
        raise SelectionError("saved_pairing_failed") from None
    return _verified_aeps(records)


def _derive_label(nonce: bytes, *, serial: str, aep: str, config: str, session: str) -> str:
    """Per-run opaque 16-hex label bound to nonce, serial, AEP, config, session."""
    if type(nonce) is not bytes or len(nonce) < 16:
        raise SelectionError("nonce_invalid")
    mac = hmac.new(nonce, _LABEL_DOMAIN, hashlib.sha256)
    for value in (serial, aep, config, session):
        raw = value.encode("utf-8")
        mac.update(len(raw).to_bytes(4, "big"))
        mac.update(raw)
    return mac.hexdigest()[:16]


class Selection:
    """One operator-selected saved AEP. Only .label is for operator display.

    The trusted controller may read .selected_aep, .peer_reference and .expires
    in memory to configure the bridge peer id and build FileConsent. repr, str
    and redacted() never include the AEP, serial, session, config or reference.
    """

    def __init__(
        self,
        *,
        label: str,
        aep: str,
        session: str,
        config: str,
        serial: str,
        expires: float,
        usb: UsbSerialVerifier,
        source: Any,
        clock: Callable[[], float],
    ) -> None:
        self._label = label
        self._aep = aep
        self._session = session
        self._config = config
        self._serial = serial
        self._expires = float(expires)
        self._usb = usb
        self._source = source
        self._clock = clock
        self._peer_reference = peer_reference(session, config, serial, aep)
        self._lock = threading.Lock()
        self._used = False

    @property
    def label(self) -> str:
        return self._label

    @property
    def selected_aep(self) -> str:
        """Exact OS AEP for the trusted controller's in-memory bridge only."""
        return self._aep

    @property
    def expires(self) -> float:
        return self._expires

    @property
    def peer_reference(self) -> str:
        return self._peer_reference

    @property
    def consumed(self) -> bool:
        with self._lock:
            return self._used

    @property
    def confirm_selection(self) -> Callable[[Any, str, str], bool]:
        """One-shot LiveFile confirm_selection(consent, serial, selected_aep)."""
        return self._confirm

    def redacted(self) -> dict[str, str]:
        """The only operator-facing view of this selection."""
        return {"label": self._label}

    def _confirm(self, consent: Any, serial: Any, selected_aep: Any) -> bool:
        with self._lock:
            if self._used:
                return False
            self._used = True
        try:
            return self._accept(consent, serial, selected_aep) is True
        except Exception:
            return False

    def _accept(self, consent: Any, serial: Any, selected_aep: Any) -> bool:
        if type(consent) is not FileConsent:
            return False
        if type(serial) is not str or type(selected_aep) is not str:
            return False
        if serial != self._serial or selected_aep != self._aep:
            return False
        if consent.session != self._session or consent.config != self._config:
            return False
        if type(consent.peer_reference) is not str or consent.peer_reference != self._peer_reference:
            return False
        if not _is_finite_number(consent.expires) or float(consent.expires) != self._expires:
            return False
        if not (_read_clock(self._clock) < self._expires):
            return False
        if peer_reference(self._session, self._config, self._serial, self._aep) != self._peer_reference:
            return False
        # Exact saved paired AEP and USB identity must verify again at consume.
        fresh = _read_verified_aeps(self._usb, self._source)
        if not (_read_clock(self._clock) < self._expires):
            return False
        return fresh.count(self._aep) == 1

    def __repr__(self) -> str:
        with self._lock:
            used = self._used
        return f"Selection(label={self._label!r}, consumed={used})"

    __str__ = __repr__


class OperatorSelection:
    """Trusted-controller handle for one explicit operator selection run.

    scan() returns only per-run opaque 16-hex labels for operator display.
    select() requires one exact offered label, os_pairing_confirmed is True,
    and a bounded expiry. Never auto-selects, even with one saved record. Any
    select() attempt consumes the run; a fresh run uses a fresh random nonce.
    """

    def __init__(
        self,
        *,
        session: str,
        config: str,
        serial: str,
        adb_path: str = "adb",
        source: Any | None = None,
        clock: Callable[[], float] = time.monotonic,
        usb_runner: Callable[[list[str], float], Any] | None = None,
        usb_timeout: float = 3.0,
    ) -> None:
        if not (type(session) is str and re.fullmatch(r"[0-9a-f]{32}", session) and int(session, 16)):
            raise SelectionError("session_invalid")
        if config not in CONFIGS:
            raise SelectionError("config_invalid")
        _validated_serial(serial)
        _validated_clock(clock)
        if source is not None and not callable(getattr(source, "saved_pairing_records", None)):
            raise SelectionError("source_invalid")
        self._usb = UsbSerialVerifier(
            adb_path=adb_path, serial=serial, timeout=usb_timeout, runner=usb_runner,
        )
        self._source = source if source is not None else WindowsSavedPairingSource()
        self._session = session
        self._config = config
        self._serial = serial
        self._clock = clock
        self._nonce = secrets.token_bytes(32)
        self._lock = threading.RLock()
        self._candidates: dict[str, str] = {}
        self._closed = False

    @property
    def session(self) -> str:
        return self._session

    @property
    def config(self) -> str:
        return self._config

    @property
    def labels(self) -> tuple[str, ...]:
        """Current operator-facing labels only; never serial, AEP or names."""
        with self._lock:
            return tuple(sorted(self._candidates))

    def scan(self) -> tuple[str, ...]:
        """Verify USB identity and saved OS pairing; return opaque labels only."""
        with self._lock:
            if self._closed:
                raise SelectionError("selection_closed")
            self._candidates = {}
            aeps = _read_verified_aeps(self._usb, self._source)
            candidates: dict[str, str] = {}
            for aep in aeps:
                label = _derive_label(
                    self._nonce, serial=self._serial, aep=aep,
                    config=self._config, session=self._session,
                )
                if label in candidates:
                    raise SelectionError("label_collision")
                candidates[label] = aep
            self._candidates = candidates
            return tuple(sorted(candidates))

    def select(self, label: str, *, os_pairing_confirmed: bool, expires: float) -> Selection:
        """Consume this run and return the one explicitly chosen selection."""
        with self._lock:
            if self._closed:
                raise SelectionError("selection_closed")
            candidates, self._candidates = self._candidates, {}
            self._closed = True
            if os_pairing_confirmed is not True:
                raise SelectionError("os_pairing_confirmation_required")
            if type(label) is not str or LABEL_RE.fullmatch(label) is None:
                raise SelectionError("label_invalid")
            if label not in candidates:
                raise SelectionError("label_not_offered")
            aep = candidates[label]
            now = _read_clock(self._clock)
            if not _is_finite_number(expires):
                raise SelectionError("expiry_invalid")
            expiry = float(expires)
            if not (now < expiry <= now + MAX_CONSENT_SECONDS):
                raise SelectionError("expiry_invalid")
            fresh = _read_verified_aeps(self._usb, self._source)
            if aep not in fresh:
                raise SelectionError("pairing_changed")
            if not (_read_clock(self._clock) < expiry):
                raise SelectionError("expired")
            return Selection(
                label=label, aep=aep, session=self._session, config=self._config,
                serial=self._serial, expires=expiry, usb=self._usb,
                source=self._source, clock=self._clock,
            )

    def close(self) -> None:
        """Revoke any offered labels without selecting."""
        with self._lock:
            self._closed = True
            self._candidates = {}

    def __repr__(self) -> str:
        with self._lock:
            return f"OperatorSelection(offered={len(self._candidates)}, closed={self._closed})"
