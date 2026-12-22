"""Interactive local console entry point for one guarded automatic-band Direct lab trial.

Import is offline-safe: no device, socket, subprocess or ledger access occurs
until main()/run() is invoked by a local operator. The console never
auto-approves: label selection, independent OS pairing confirmation, radio
consent, file consent and the separate bounded-liveness approval are distinct
explicit prompts. The default generated 65,536-byte fixture is unchanged; with
--selected the sender's fixed private selection.json metadata is read,
validated and shown for separate explicit approval, then rechecked unchanged
before the bounded internet probe is armed. Only an existing durable ledger
and the default durable bounded-probe state directory are used; neither is
created, reset or cleared here. Output is limited to fixed fields and fixed
error codes (no secrets or addresses).
"""
from __future__ import annotations

import json
import math
import re
import secrets
import sys
import time
from collections.abc import Mapping
from pathlib import Path

import direct_lab_focus
import direct_lab_trial
import direct_selected
from direct_lab_trial import run_direct_lab_trial
from direct_app_reads import AppStreams
from direct_bounded_probe import ProbeAuthorization, authorized_bounded_probe
from direct_bridge import BridgeAuthorization, WindowsDirectBridgeTransport, validate_usb_serial
from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP
from direct_file_live import LabVpnPolicy, calibrated_monitor
from direct_file_session import FileConsent
from direct_java_mailbox import validate_lab_apk_path
from direct_ledger import CAP, FILE_CAP, Ledger
from direct_preservation_live import LivenessAuthorization, PreservationLiveProvider
from direct_restoration import PhysicalRestorationObserver
from direct_selection import OperatorSelection
from direct_watchdog import ROLE_ANDROID_GO, ROLE_WINDOWS_GO, issue_role_lease

try:
    from direct_activity_log import ActivityLog
except Exception:
    ActivityLog = None

__all__ = [
    "ActivityLog",
    "CONFIG",
    "FILE_SELECTED_CONFIRM_TOKEN",
    "FILE_SIZE",
    "GatedLivenessProbe",
    "LabRunError",
    "SCHEMA",
    "main",
    "passive_readiness_ok",
    "run",
    "windows_worker_active",
]

SCHEMA = "direct-lab-run/1"
CONFIG = "B1-C"
WINDOWS_GO_PROMPT = "Windows PC address from Android's discovered P2P peers (B1-D): "
ROLE = ROLE_ANDROID_GO
FILE_SIZE = 65536
CONSENT_WINDOW_S = 180.0
MONITOR_READY_TIMEOUT_S = 39.0
PROVIDER_READY_TIMEOUT_S = 15.0
# Leave 50 ms for dispatch, gate checks and returning the socket result.
LAB_PROBE_TIMEOUT_S = 0.220
LAB_LIVENESS_SLOT_S = LAB_PROBE_TIMEOUT_S + 0.050
ISSUER = "direct-lab-run"

OS_CONFIRM_TOKEN = "OS-PAIRING-CONFIRMED"
RADIO_CONFIRM_TOKEN = "RADIO-CONNECT-ONLY"
FILE_CONFIRM_TOKEN = "FILE-65536"
FILE_SELECTED_CONFIRM_TOKEN = "FILE-SELECTED"
LIVENESS_CONFIRM_TOKEN = "LIVENESS-WWW-MICROSOFT-443"
APPROVED_HOST = "www.microsoft.com"
APPROVED_PORT = 443

_LABEL_RE = re.compile(r"[0-9a-f]{16}")
_SAFE_CODE_RE = re.compile(r"[a-z][a-z0-9_]*(?::[a-z0-9_]+){0,4}")
_NUMBER_RE = re.compile(r"[0-9]{1,5}")


class LabRunError(RuntimeError):
    """Fail-closed operator entry error with a fixed, non-sensitive code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _require(condition: object, code: str) -> None:
    if not condition:
        raise LabRunError(code)


def _safe_error_code(exc: BaseException, default: str = "operator_error") -> str:
    code = getattr(exc, "code", None)
    if isinstance(code, str) and len(code) <= 120 and _SAFE_CODE_RE.fullmatch(code):
        return code
    if isinstance(exc, (ValueError, RuntimeError)):
        text = str(exc)
        if len(text) <= 120 and _SAFE_CODE_RE.fullmatch(text):
            return text
    return default


def _ask(input_fn, prompt: str) -> str:
    try:
        value = input_fn(prompt)
    except (EOFError, KeyboardInterrupt):
        raise LabRunError("input_closed") from None
    _require(isinstance(value, str), "input_invalid")
    return value


def _ask_required(input_fn, prompt: str, code: str = "input_required") -> str:
    value = _ask(input_fn, prompt).strip()
    _require(value != "" and "\x00" not in value and len(value) <= 512, code)
    return value


def _ask_pid(input_fn) -> int:
    text = _ask_required(input_fn, "Windows FastShare PID: ", "windows_pid_invalid")
    _require(re.fullmatch(r"[0-9]{1,10}", text) is not None, "windows_pid_invalid")
    pid = int(text)
    _require(0 < pid <= 0xFFFFFFFF, "windows_pid_invalid")
    return pid


def _ask_port(input_fn) -> int:
    text = _ask_required(input_fn, "Lab file port (45000): ", "port_invalid")
    _require(_NUMBER_RE.fullmatch(text) is not None, "port_invalid")
    port = int(text)
    _require(port == 45000, "port_invalid")
    return port


def _open_existing_ledger(input_fn, config=CONFIG):
    raw = _ask_required(
        input_fn, "Path to existing private Direct ledger file: ", "ledger_path_invalid"
    )
    path = Path(raw)
    _require(path.is_file() and not path.is_symlink(), "ledger_missing")
    ledger = Ledger(path, config)
    try:
        ledger.totals()
    except Exception:
        raise LabRunError("ledger_unavailable") from None
    return ledger


def _read_selected_or_error(sender: str, *, adb_path: str, serial: str):
    try:
        return direct_selected.read_selected_file(
            sender, adb_path=adb_path, serial=serial
        )
    except Exception as exc:
        raise LabRunError(_safe_error_code(exc, "selection_invalid")) from None


def _require_selected_budget(ledger, size: int) -> None:
    _require(type(size) is int and 0 < size <= FILE_CAP, "selection_size_invalid")
    try:
        totals = ledger.totals()
    except Exception:
        raise LabRunError("ledger_unavailable") from None
    _require(isinstance(totals, tuple) and len(totals) == 2, "ledger_unavailable")
    android_to_windows, windows_to_android = totals
    _require(
        type(android_to_windows) is int
        and type(windows_to_android) is int
        and android_to_windows >= 0
        and windows_to_android >= 0,
        "ledger_unavailable",
    )
    if ledger.config == "B1-C":
        return
    remaining = CAP - android_to_windows - windows_to_android
    _require(remaining >= size, "selection_budget_exceeded")


def _selected_file_prompt(selected_file) -> str:
    return (
        "Type "
        + FILE_SELECTED_CONFIRM_TOKEN
        + " to approve one selected direct file transfer: name "
        + selected_file.name
        + ", size "
        + str(selected_file.size)
        + " bytes, SHA-256 "
        + selected_file.sha256
        + ": "
    )


def _fresh_session() -> str:
    while True:
        session = secrets.token_hex(16)
        if int(session, 16):
            return session


def _select_pairing(input_fn, output_fn, *, session: str, serial: str, adb_path: str, config=CONFIG):
    selection_run = OperatorSelection(
        session=session, config=config, serial=serial, adb_path=adb_path
    )
    try:
        labels = selection_run.scan()
        _require(
            isinstance(labels, (tuple, list))
            and len(labels) > 0
            and all(isinstance(item, str) and _LABEL_RE.fullmatch(item) for item in labels),
            "no_saved_pairing",
        )
        output_fn("Saved pairing labels (opaque): " + ", ".join(labels))
        label = _ask_required(
            input_fn, "Enter the exact saved pairing label to select: ", "label_required"
        )
        _require(label in labels, "label_not_offered")
        confirmation = _ask(
            input_fn,
            "Independently confirm the Windows OS pairing, then type "
            + OS_CONFIRM_TOKEN
            + ": ",
        ).strip()
        _require(confirmation == OS_CONFIRM_TOKEN, "os_pairing_not_confirmed")
        expires = time.monotonic() + CONSENT_WINDOW_S
        return selection_run.select(label, os_pairing_confirmed=True, expires=expires)
    except BaseException:
        closer = getattr(selection_run, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:
                pass
        raise


class GatedLivenessProbe:
    """Callable gate enabling the bounded probe only after passive readiness."""

    def __init__(self, probe, gate) -> None:
        _require((probe is None or callable(probe)) and callable(gate), "gated_probe_invalid")
        self._probe = probe
        self._gate = gate
        self.blocked_calls = 0
        self.forwarded_calls = 0

    def arm(self, probe) -> None:
        _require(callable(probe), "gated_probe_invalid")
        _require(self._probe is None, "gated_probe_already_armed")
        self._probe = probe

    def __call__(self, context=None):
        try:
            # Warmup callbacks cannot probe and must not consume worker evidence.
            ready = self._probe is not None and self._gate() is True
        except Exception:
            ready = False
        if not ready or self._probe is None:
            self.blocked_calls += 1
            return {
                "status": "unknown",
                "dns": "unknown",
                "external_tcp": "unknown",
                "reason": "passive_not_ready",
            }
        self.forwarded_calls += 1
        return self._probe(context)


def _passive_runtime_report(manager, provider):
    """Return the provider report only for a live, warmed, frozen-tcp pair."""
    if manager is None or provider is None:
        return None
    try:
        if not (
            getattr(manager, "started", False) is True
            and getattr(manager, "closed", False) is False
            and getattr(manager, "failure_reason", None) is None
            and getattr(manager, "healthy", False) is True
            and getattr(manager, "ready", False) is True
        ):
            return None
        if not (
            getattr(provider, "started", False) is True
            and getattr(provider, "closed", False) is False
        ):
            return None
        report = provider.report()
    except Exception:
        return None
    if not isinstance(report, Mapping):
        return None
    if report.get("started") is not True or report.get("closed") is not False:
        return None
    tcp = report.get("tcp_controls")
    if not isinstance(tcp, Mapping) or tcp.get("status") != "frozen":
        return None
    elapsed = report.get("warmup_elapsed_ms")
    required = report.get("min_warmup_s")
    if type(elapsed) is not int or type(required) not in (int, float):
        return None
    if elapsed + 1e-9 < float(required) * 1000.0:
        return None
    callbacks = report.get("callbacks")
    if not isinstance(callbacks, Mapping) or callbacks.get("restoration_configured") is not True:
        return None
    return report


def passive_readiness_ok(manager, provider) -> bool:
    """Pre-arm readiness: requires full snapshot freshness including liveness age."""
    report = _passive_runtime_report(manager, provider)
    return report is not None and report.get("snapshot_fresh") is True


def live_passive_readiness_ok(manager, provider) -> bool:
    """Live in-cycle gate: uses only prior snapshot passive freshness.

    Full snapshot_fresh still governs pre-arm checks, qualification and the
    watchdog. This gate is used solely by GatedLivenessProbe inside the
    provider cycle; the provider independently revalidates the current passive
    timestamps, Wi-Fi/VPN state and frozen TCP controls before calling it.
    """
    report = _passive_runtime_report(manager, provider)
    return report is not None and report.get("prior_snapshot_passive_fresh") is True


def windows_worker_active(pid, *, tracker=None):
    """Return True only for the exact live Windows worker and fresh heartbeat."""
    if tracker is not None:
        return direct_lab_focus.windows_worker_active(pid, tracker=tracker)
    return direct_lab_focus.windows_worker_active(pid)


def _windows_worker_active(pid, *, tracker=None):
    try:
        return windows_worker_active(pid, tracker=tracker) is True
    except Exception:
        return False


def _start_activity_log(manager):
    """Best-effort activity log; logging never authorizes or affects checks."""
    if ActivityLog is None:
        return None
    log = None
    try:
        log = ActivityLog()
        log.start(manager)
        return log
    except Exception:
        if log is not None:
            _close_activity_log(log)
        return None


def _close_activity_log(log) -> None:
    if log is None:
        return
    try:
        closer = getattr(log, "close", None)
        if callable(closer):
            closer()
    except Exception:
        pass


def _close_best_effort(target) -> None:
    if target is None:
        return
    closer = getattr(target, "close", None)
    if callable(closer):
        try:
            closer()
        except Exception:
            pass


def _execute(input_fn=None, output_fn=None, *, selected=False, windows_go=False):
    """Run the interactive flow once; return (trial report, expected bytes)."""
    _require(type(selected) is bool, "selected_invalid")
    ask = input if input_fn is None else input_fn
    emit = print if output_fn is None else output_fn

    adb_path = _ask_required(ask, "Path to adb executable: ", "android_adb_path_invalid")
    serial_text = _ask_required(ask, "USB Android serial: ", "android_serial_invalid")
    try:
        serial = validate_usb_serial(serial_text)
    except Exception as exc:
        raise LabRunError(_safe_error_code(exc, "android_serial_invalid")) from None
    apk_text = _ask_required(ask, "Android lab base.apk path: ", "android_lab_apk_path_invalid")
    try:
        lab_apk_path = validate_lab_apk_path(apk_text)
    except Exception as exc:
        raise LabRunError(_safe_error_code(exc, "android_lab_apk_path_invalid")) from None
    pid = _ask_pid(ask)
    # Guidance, launcher and live callbacks may all see one publication.
    # Keep one strict sequence history across both launcher checkpoints.
    preflight_worker = direct_lab_focus.WindowsWorkerTracker()
    _require(_windows_worker_active(pid, tracker=preflight_worker), "windows_worker_unverified")
    _require(type(windows_go) is bool, "config_invalid")
    config, role = ("B1-D", ROLE_WINDOWS_GO) if windows_go else (CONFIG, ROLE)
    ledger = _open_existing_ledger(ask, config)
    address = None
    if windows_go:
        address = _ask_required(ask, WINDOWS_GO_PROMPT,
                                "windows_go_address_invalid")
        _require(direct_lab_trial.valid_windows_go_address(address), "windows_go_address_invalid")
    session = _fresh_session()
    selection = _select_pairing(
        ask, emit, session=session, serial=serial, adb_path=adb_path, config=config
    )

    radio_ref = _ask_required(
        ask,
        f"Operator approval reference for the connection-only {config} radio lease: ",
        "radio_reference_invalid",
    )
    _require(len(radio_ref) <= 512, "radio_reference_invalid")
    radio_ok = _ask(
        ask,
        "Type " + RADIO_CONFIRM_TOKEN
        + f" to authorize the single-use {config} connection-only radio lease: ",
    ).strip()
    _require(radio_ok == RADIO_CONFIRM_TOKEN, "radio_not_confirmed")

    sender_prompt = (
        "Selected file sender (android or windows): "
        if selected
        else "Generated file sender (android or windows): "
    )
    sender = _ask_required(ask, sender_prompt, "sender_invalid")
    _require(sender in ("android", "windows"), "sender_invalid")
    port = _ask_port(ask)
    selected_file = None
    if selected:
        selected_file = _read_selected_or_error(
            sender, adb_path=adb_path, serial=serial
        )
        _require_selected_budget(ledger, selected_file.size)
        file_ok = _ask(ask, _selected_file_prompt(selected_file)).strip()
        _require(file_ok == FILE_SELECTED_CONFIRM_TOKEN, "file_not_confirmed")
    else:
        file_ok = _ask(
            ask,
            "Type " + FILE_CONFIRM_TOKEN
            + " to consent to one generated 65536-byte direct-test.bin transfer: ",
        ).strip()
        _require(file_ok == FILE_CONFIRM_TOKEN, "file_not_confirmed")

    liveness_ref = _ask_required(
        ask,
        "Separate operator approval reference for bounded liveness to "
        "www.microsoft.com:443: ",
        "liveness_reference_invalid",
    )
    _require(
        len(liveness_ref) <= 512 and liveness_ref != radio_ref,
        "liveness_reference_invalid",
    )
    liveness_ok = _ask(
        ask,
        "Type " + LIVENESS_CONFIRM_TOKEN
        + " to approve Windows DNS and TCP checks to www.microsoft.com:443 "
        "over the normal route, up to 4 per second for 60 seconds, no HTTP or payload: ",
    ).strip()
    _require(liveness_ok == LIVENESS_CONFIRM_TOKEN, "liveness_not_confirmed")

    try:
        consent_kwargs = dict(
            session=session,
            config=config,
            sender=sender,
            size=selected_file.size if selected else FILE_SIZE,
            port=port,
            expires=selection.expires,
            peer_reference=selection.peer_reference,
        )
        if selected:
            consent_kwargs["name_hex"] = selected_file.name_hex
            consent_kwargs["sha256"] = selected_file.sha256
        consent = FileConsent(**consent_kwargs)
        liveness_authorization = LivenessAuthorization(
            approval_reference=liveness_ref,
            dns_names=(APPROVED_HOST,),
            tcp_targets=((APPROVED_HOST, APPROVED_PORT),),
            operator_approved=True,
        )
        probe_authorization = ProbeAuthorization.from_liveness_authorization(
            liveness_authorization
        )
    except Exception as exc:
        raise LabRunError(_safe_error_code(exc, "consent_invalid")) from None

    manager = None
    provider = None
    observer = None
    streams = None
    windows = None
    activity_log = None
    try:
        manager = calibrated_monitor(adb_path=adb_path, serial=serial, windows_pid=pid)
        policy = LabVpnPolicy(manager, serial=serial, adb_path=adb_path)
        streams = AppStreams(adb_path=adb_path, serial=serial, policy=policy)
        observer = PhysicalRestorationObserver(adb_path=adb_path, android_serial=serial)
        try:
            lease = issue_role_lease(
                role=role,
                issuer=ISSUER,
                approval_reference=radio_ref,
                not_after=selection.expires,
            )
            authorization = BridgeAuthorization(
                config=config, role=role, approval_reference=radio_ref
            )
        except Exception as exc:
            raise LabRunError(_safe_error_code(exc, "authorization_invalid")) from None

        holder = {"provider": None}

        def live_gate_ready():
            passive_ok = live_passive_readiness_ok(manager, holder["provider"]) is True
            worker_ok = _windows_worker_active(pid)
            return passive_ok and worker_ok

        gated = GatedLivenessProbe(None, live_gate_ready)
        provider = PreservationLiveProvider(
            adb_path=adb_path,
            android_serial=serial,
            android_reader=streams,
            tcp_warmup_s=30.0,
            android_vpn_policy_observer=policy,
            liveness_probe=gated,
            liveness_timeout_s=LAB_LIVENESS_SLOT_S,
            restoration_observer=observer,
            authorization_id=lease.lease_id,
            fast_monitor=manager,
        )
        holder["provider"] = provider

        windows = WindowsDirectBridgeTransport(foreground_pid=pid,
            foreground_app_path=DIRECT_LAB_FOREGROUND_APP, verify_association=True)
        windows.begin_tcp_baseline()
        manager.start()
        activity_log = _start_activity_log(manager)
        streams.__enter__()
        provider.start()
        if not manager.wait_ready(MONITOR_READY_TIMEOUT_S):
            raise LabRunError("monitor_not_ready:" + _safe_error_code(
                RuntimeError(manager.failure_reason), "startup_failed"))
        windows.finish_tcp_baseline()
        _require(provider.wait_ready(PROVIDER_READY_TIMEOUT_S) is True, "provider_not_ready")
        _require(passive_readiness_ok(manager, provider) is True, "passive_readiness_unverified")
        _require(_windows_worker_active(pid, tracker=preflight_worker), "windows_worker_unverified")
        if selected:
            current_file = _read_selected_or_error(
                sender, adb_path=adb_path, serial=serial
            )
            _require(current_file == selected_file, "selection_changed")
        _require(passive_readiness_ok(manager, provider) is True, "passive_readiness_unverified")
        gated.arm(authorized_bounded_probe(probe_authorization, callback_timeout_s=LAB_PROBE_TIMEOUT_S))

        report = run_direct_lab_trial(
            manager=manager,
            warm_windows=windows,
            provider=provider,
            liveness_observer=gated,
            restoration_observer=observer,
            lease=lease,
            authorization=authorization,
            consent=consent,
            ledger=ledger,
            confirm_selection=selection.confirm_selection,
            adb_path=adb_path,
            serial=serial,
            lab_apk_path=lab_apk_path,
            windows_peer_id=selection.selected_aep,
            windows_go_address=address,
        )
        return report, (selected_file.size if selected else FILE_SIZE)
    finally:
        _close_activity_log(activity_log)
        _close_best_effort(windows)
        _close_best_effort(provider)
        _close_best_effort(manager)
        _close_best_effort(observer)
        _close_best_effort(streams)


def run(input_fn=None, output_fn=None, *, selected=False):
    """Run the interactive console flow once and return the trial report."""
    report, _ = _execute(input_fn=input_fn, output_fn=output_fn, selected=selected)
    return report


def _finite_number(value):
    if type(value) in (int, float) and math.isfinite(float(value)):
        return value
    return None


def _redacted_summary(report, *, expected_size=FILE_SIZE, windows_go=False) -> dict:
    config, role = ("B1-D", ROLE_WINDOWS_GO) if windows_go else (CONFIG, ROLE)
    _require(
        type(expected_size) is int and 0 < expected_size <= (CAP if windows_go else FILE_CAP),
        "report_invalid",
    )
    _require(
        isinstance(report, Mapping)
        and report.get("schema") == direct_lab_trial.SCHEMA
        and report.get("config") == config and report.get("role") == role
        and report.get("ok") is True,
        "report_invalid",
    )
    transfer = report.get("transfer")
    _require(
        isinstance(transfer, Mapping) and transfer.get("bytes") == expected_size,
        "report_invalid",
    )
    qualification = (
        report.get("qualification") if isinstance(report.get("qualification"), Mapping) else {}
    )
    restoration = (
        report.get("restoration") if isinstance(report.get("restoration"), Mapping) else {}
    )
    cleanup = report.get("cleanup") if isinstance(report.get("cleanup"), Mapping) else {}
    sender = transfer.get("sender")
    pairs = qualification.get("pairs")
    observations = qualification.get("provider_observations")
    return {
        "schema": SCHEMA,
        "ok": True,
        "config": config,
        "role": role,
        "bytes": expected_size,
        "sender": sender if sender in ("android", "windows") else "unknown",
        "signatures_verified": transfer.get("signatures_verified") is True,
        "direct_counters_verified": transfer.get("direct_counters_verified") is True,
        "sustained_benchmark": False,
        "qualified": qualification.get("ok") is True
        and qualification.get("qualified") is True,
        "pairs": pairs if type(pairs) is int else 0,
        "provider_observations": observations if type(observations) is int else 0,
        "p99_ms": _finite_number(qualification.get("p99_ms")),
        "max_ms": _finite_number(qualification.get("max_ms")),
        "max_collection_ms": _finite_number(qualification.get("max_collection_ms")),
        "restoration_verified": restoration.get("verified") is True,
        "cleanup_verified": cleanup.get("cleanup_verified") is True,
    }


def main(input_fn=None, output_fn=None, *, selected=False, windows_go=False) -> int:
    emit = print if output_fn is None else output_fn
    try:
        _require(type(selected) is bool, "selected_invalid")
        _require(type(windows_go) is bool, "config_invalid")
        if windows_go:
            report, expected_size = _execute(input_fn, emit, selected=selected, windows_go=True)
        elif selected:
            report, expected_size = _execute(
                input_fn=input_fn, output_fn=emit, selected=True
            )
        else:
            report = run(input_fn=input_fn, output_fn=emit, selected=False)
            expected_size = FILE_SIZE
        summary = _redacted_summary(report, expected_size=expected_size, windows_go=windows_go)
    except LabRunError as exc:
        emit("ERROR " + exc.code)
        return 1
    except KeyboardInterrupt:
        emit("ERROR cancelled")
        return 1
    except Exception as exc:
        emit("ERROR " + _safe_error_code(exc))
        return 1
    emit(json.dumps(summary, sort_keys=True, separators=(",", ":")))
    return 0


def _cli_selected(argv) -> bool:
    args = list(argv)
    if not args:
        return False
    if args == ["--selected"]:
        return True
    raise LabRunError("cli_arguments_invalid")


if __name__ == "__main__":
    try:
        args = sys.argv[1:]
        windows_go = args[:1] == ["--windows-go"]
        _selected_mode = _cli_selected(args[1:] if windows_go else args)
    except LabRunError as exc:
        print("ERROR " + exc.code)
        raise SystemExit(1)
    raise SystemExit(main(selected=_selected_mode, windows_go=windows_go))
