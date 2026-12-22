"""Tkinter operator adapter for one guarded FastShare Direct lab trial.

Import is offline-safe: no Tk root, subprocess, device, socket, ledger or
network access happens until the command-line entry point is invoked.

The launcher supplies only the technical fields (adb path, USB serial, lab
APK path, Windows FastShare PID, existing ledger path, fixed port 45000 and
selected/generated mode). Every operator decision is a separate modal dialog
with clickable choices and a focused Cancel/Reject default. The adapter never
types or returns an approval token without an explicit affirmative click,
never chooses a pairing label automatically and never approves a prompt inside
either native app. The two approval references are freshly generated in memory
once per run for the explicit radio and bounded-liveness decisions and are
never persisted, logged or reused for another run.

After the final consent click the Tk root stays withdrawn while the trial is
active. On direct_lab_run's foreground prompt only, the adapter brings the
exact configured FastShare main window (PID and image path) to the front via
Windows UI Automation; direct_lab_run/direct_lab_focus still validates that
handoff. No approval control is ever invoked. Only the final redacted summary
or fixed error code is shown and emitted after direct_lab_run.main returns.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import direct_lab_run
from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP
from direct_file_session import validate_selection
from direct_ledger import CAP

__all__ = [
    "APPROVAL_PREFIX",
    "DesktopOperator",
    "DesktopPromptError",
    "FileApproval",
    "LaunchConfig",
    "PORT",
    "SELECTED_FILE_TOKEN",
    "TkDialogs",
    "describe_file_approval",
    "focus_fastshare_window",
    "main",
    "parse_args",
    "parse_selected_file_prompt",
    "run_desktop",
]

PORT = 45000
GENERATED_NAME = "direct-test.bin"
GENERATED_SIZE = direct_lab_run.FILE_SIZE
APPROVAL_PREFIX = "desktop"
SELECTED_FILE_TOKEN = getattr(direct_lab_run, "FILE_SELECTED_CONFIRM_TOKEN", None)

# Exact prompts used by direct_lab_run. Unknown or mismatched prompts fail
# closed in DesktopOperator.input_fn instead of guessing a value.
PROMPT_ADB = "Path to adb executable: "
PROMPT_SERIAL = "USB Android serial: "
PROMPT_APK = "Android lab base.apk path: "
PROMPT_PID = "Windows FastShare foreground PID: "
PROMPT_LEDGER = "Path to existing private Direct ledger file: "
PROMPT_LABEL = "Enter the exact saved pairing label to select: "
PROMPT_OS = (
    "Independently confirm the Windows OS pairing, then type "
    + direct_lab_run.OS_CONFIRM_TOKEN
    + ": "
)
PROMPT_RADIO_REF = "Operator approval reference for the connection-only B1-C radio lease: "
PROMPT_RADIO = (
    "Type "
    + direct_lab_run.RADIO_CONFIRM_TOKEN
    + " to authorize the single-use B1-C connection-only radio lease: "
)
PROMPT_SENDER_GENERATED = "Generated file sender (android or windows): "
PROMPT_SENDER_SELECTED = "Selected file sender (android or windows): "
PROMPT_PORT = "Lab file port (1024-65535): "
PROMPT_FILE_GENERATED = (
    "Type "
    + direct_lab_run.FILE_CONFIRM_TOKEN
    + " to consent to one generated 65536-byte direct-test.bin transfer: "
)
PROMPT_LIVENESS_REF = (
    "Separate operator approval reference for bounded liveness to "
    "www.microsoft.com:443: "
)
PROMPT_LIVENESS = (
    "Type "
    + direct_lab_run.LIVENESS_CONFIRM_TOKEN
    + " to approve Windows DNS and TCP checks to www.microsoft.com:443 "
    "over the normal route, up to 4 per second for 60 seconds, no HTTP or payload: "
)

_OUTPUT_LABELS = "Saved pairing labels (opaque): "
_FOREGROUND_PROMPT = "Switch to the Windows FastShare lab and keep both apps in front now"
_SELECTED_FILE_PREFIX = (
    "Type "
    + (SELECTED_FILE_TOKEN if isinstance(SELECTED_FILE_TOKEN, str) else "")
    + " to approve one selected direct file transfer: name "
    if isinstance(SELECTED_FILE_TOKEN, str) and SELECTED_FILE_TOKEN
    else None
)
_SELECTED_FILE_MIDDLE = ", size "
_SELECTED_FILE_TAIL = " bytes, SHA-256 "
_LABEL_RE = re.compile(r"[0-9a-f]{16}")
_ERROR_RE = re.compile(r"ERROR [a-z][a-z0-9_]*(?::[a-z0-9_]+){0,4}")
_SIZE_RE = re.compile(r"[1-9][0-9]{0,7}")
_APPROVAL_REF_RE = re.compile(r"[\x21-\x7e]{1,512}")

_SUMMARY_KEYS = frozenset(
    {
        "schema",
        "ok",
        "config",
        "role",
        "bytes",
        "sender",
        "signatures_verified",
        "direct_counters_verified",
        "sustained_benchmark",
        "qualified",
        "pairs",
        "provider_observations",
        "p99_ms",
        "max_ms",
        "max_collection_ms",
        "restoration_verified",
        "cleanup_verified",
    }
)


class DesktopPromptError(RuntimeError):
    """Fail-closed adapter error with a fixed, non-sensitive code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class LaunchConfig:
    """Technical launch fields supplied by the operator's command line."""

    adb: str
    serial: str
    apk: str
    pid: int
    ledger: str
    selected: bool = True


@dataclass(frozen=True)
class FileApproval:
    """Exact file metadata shown in the clickable transfer consent dialog."""

    selected_mode: bool
    name: str
    size: int
    sha256: str | None
    sender: str
    port: int


def parse_selected_file_prompt(prompt: Any) -> FileApproval | None:
    """Parse only the exact selected-mode file approval prompt.

    The prompt must contain the selected basename, canonical positive size and
    lowercase SHA-256. Any deviation returns None so the caller fails closed.
    """
    if _SELECTED_FILE_PREFIX is None or not isinstance(prompt, str):
        return None
    if not prompt.startswith(_SELECTED_FILE_PREFIX) or not prompt.endswith(": "):
        return None
    body = prompt[len(_SELECTED_FILE_PREFIX) : -2]
    name, separator, remainder = body.partition(_SELECTED_FILE_MIDDLE)
    if not separator:
        return None
    size_text, separator, digest = remainder.partition(_SELECTED_FILE_TAIL)
    if not separator or _SIZE_RE.fullmatch(size_text) is None:
        return None
    size = int(size_text)
    if not (1 <= size <= CAP):
        return None
    try:
        encoded = name.encode("ascii").hex()
        validated = validate_selection(encoded, digest)
    except Exception:
        return None
    if validated != name:
        return None
    return FileApproval(
        selected_mode=True,
        name=name,
        size=size,
        sha256=digest,
        sender="",
        port=PORT,
    )


def describe_file_approval(info: FileApproval) -> tuple[str, str]:
    """Return the heading and complete metadata text displayed to the user."""
    if info.selected_mode:
        heading = "Approve one selected file transfer"
        detail = (
            "Selected file name: " + info.name + "\n"
            "Size: " + str(info.size) + " bytes\n"
            "SHA-256: " + str(info.sha256) + "\n"
            "Sender: " + str(info.sender) + "\n"
            "Lab file port: " + str(info.port) + "\n\n"
            "Verify the exact name, size and SHA-256. Both native apps must still "
            "decide separately whether to send or accept this file."
        )
    else:
        heading = "Approve one generated test file transfer"
        detail = (
            "Generated test file name: " + info.name + "\n"
            "Size: " + str(info.size) + " bytes\n"
            "Contents: generated test pattern (byte[i] = i % 251)\n"
            "Sender: " + str(info.sender) + "\n"
            "Lab file port: " + str(info.port) + "\n\n"
            "This is the generated control file, not a selected document. Both "
            "native apps must still decide separately whether to send or accept it."
        )
    return heading, detail


def _fresh_approval_reference(kind: str) -> str:
    if kind not in ("radio", "liveness"):
        raise DesktopPromptError("approval_reference_invalid")
    return APPROVAL_PREFIX + "-" + kind + "-" + secrets.token_hex(16)


class DesktopOperator:
    """Stateful input_fn/output_fn bridge between direct_lab_run and dialogs."""

    def __init__(
        self,
        config: LaunchConfig,
        dialogs: Any,
        *,
        focus_fn: Callable[[int, Any], Any] | None = None,
        approval_ref_factory: Callable[[str], str] | None = None,
    ) -> None:
        self.config = config
        self.dialogs = dialogs
        self._focus_fn = focus_fn if focus_fn is not None else focus_fastshare_window
        self._approval_ref_factory = (
            approval_ref_factory
            if approval_ref_factory is not None
            else _fresh_approval_reference
        )
        self._labels: tuple[str, ...] = ()
        self._sender: str | None = None
        self._radio_ref: str | None = None
        self._liveness_ref: str | None = None
        self._final_consent_clicked = False
        self._foreground_prompt_seen = False
        self._focus_attempted = False
        self._focus_result: bool | None = None
        self._final_lines: list[str] = []

    @property
    def labels(self) -> tuple[str, ...]:
        return self._labels

    @property
    def radio_reference(self) -> str | None:
        return self._radio_ref

    @property
    def liveness_reference(self) -> str | None:
        return self._liveness_ref

    @property
    def final_consent_clicked(self) -> bool:
        return self._final_consent_clicked

    @property
    def foreground_prompt_seen(self) -> bool:
        return self._foreground_prompt_seen

    @property
    def focus_attempted(self) -> bool:
        return self._focus_attempted

    @property
    def focus_result(self) -> bool | None:
        return self._focus_result

    def _approval_reference(self, kind: str) -> str:
        attribute = "_radio_ref" if kind == "radio" else "_liveness_ref"
        existing = getattr(self, attribute)
        if existing is not None:
            return existing
        try:
            value = self._approval_ref_factory(kind)
        except DesktopPromptError:
            raise
        except Exception:
            raise DesktopPromptError("approval_reference_invalid") from None
        if (
            not isinstance(value, str)
            or _APPROVAL_REF_RE.fullmatch(value) is None
            or value != value.strip()
        ):
            raise DesktopPromptError("approval_reference_invalid")
        other = self._liveness_ref if kind == "radio" else self._radio_ref
        if other is not None and value == other:
            raise DesktopPromptError("approval_reference_invalid")
        setattr(self, attribute, value)
        return value

    def _ask_dialog(self, method: str, *args: Any) -> Any:
        dialog = getattr(self.dialogs, method, None)
        if not callable(dialog):
            raise DesktopPromptError("dialog_unavailable")
        return dialog(*args)

    def _ask_file(self, info: FileApproval) -> bool:
        # Validate the generated metadata too before showing it.
        if info.selected_mode:
            if (
                not isinstance(info.sha256, str)
                or len(info.sha256) != 64
                or parse_selected_file_prompt(
                    _SELECTED_FILE_PREFIX
                    + info.name
                    + _SELECTED_FILE_MIDDLE
                    + str(info.size)
                    + _SELECTED_FILE_TAIL
                    + info.sha256
                    + ": "
                )
                is None
            ):
                raise DesktopPromptError("unknown_prompt")
        elif (
            info.name != GENERATED_NAME
            or info.size != GENERATED_SIZE
            or info.sha256 is not None
        ):
            raise DesktopPromptError("unknown_prompt")
        return self._ask_dialog("approve_file", info) is True

    def input_fn(self, prompt: str) -> str:
        """Answer only exact known direct_lab_run prompts; else fail closed."""
        if not isinstance(prompt, str):
            raise DesktopPromptError("unknown_prompt")

        # Technical launch fields supplied on the command line.
        if prompt == PROMPT_ADB:
            return self.config.adb
        if prompt == PROMPT_SERIAL:
            return self.config.serial
        if prompt == PROMPT_APK:
            return self.config.apk
        if prompt == PROMPT_PID:
            return str(self.config.pid)
        if prompt == PROMPT_LEDGER:
            return self.config.ledger
        if prompt == PROMPT_PORT:
            return str(PORT)

        if prompt == PROMPT_LABEL:
            if not self._labels:
                return ""
            chosen = self._ask_dialog("choose_label", self._labels)
            if isinstance(chosen, str) and chosen in self._labels:
                return chosen
            return ""

        if prompt == PROMPT_OS:
            return (
                direct_lab_run.OS_CONFIRM_TOKEN
                if self._ask_dialog("confirm_os_pairing") is True
                else ""
            )

        if prompt == PROMPT_RADIO_REF:
            return self._approval_reference("radio")

        if prompt == PROMPT_RADIO:
            return (
                direct_lab_run.RADIO_CONFIRM_TOKEN
                if self._ask_dialog("approve_radio") is True
                else ""
            )

        if prompt in (PROMPT_SENDER_GENERATED, PROMPT_SENDER_SELECTED):
            if (prompt == PROMPT_SENDER_SELECTED) != self.config.selected:
                raise DesktopPromptError("unknown_prompt")
            chosen = self._ask_dialog("choose_sender")
            if chosen in ("android", "windows"):
                self._sender = chosen
                return chosen
            self._sender = None
            return ""

        if prompt == PROMPT_FILE_GENERATED:
            if self.config.selected:
                raise DesktopPromptError("unknown_prompt")
            info = FileApproval(
                selected_mode=False,
                name=GENERATED_NAME,
                size=GENERATED_SIZE,
                sha256=None,
                sender=self._sender or "unknown",
                port=PORT,
            )
            return direct_lab_run.FILE_CONFIRM_TOKEN if self._ask_file(info) else ""

        if self.config.selected and _SELECTED_FILE_PREFIX is not None:
            parsed = parse_selected_file_prompt(prompt)
            if parsed is not None:
                if not isinstance(SELECTED_FILE_TOKEN, str) or not SELECTED_FILE_TOKEN:
                    raise DesktopPromptError("unknown_prompt")
                info = FileApproval(
                    selected_mode=True,
                    name=parsed.name,
                    size=parsed.size,
                    sha256=parsed.sha256,
                    sender=self._sender or "unknown",
                    port=PORT,
                )
                return SELECTED_FILE_TOKEN if self._ask_file(info) else ""

        if prompt == PROMPT_LIVENESS_REF:
            return self._approval_reference("liveness")

        if prompt == PROMPT_LIVENESS:
            approved = self._ask_dialog("approve_liveness") is True
            if approved:
                self._final_consent_clicked = True
                return direct_lab_run.LIVENESS_CONFIRM_TOKEN
            return ""

        raise DesktopPromptError("unknown_prompt")

    def output_fn(self, line: str) -> None:
        """Capture redacted final output; focus FastShare only after consent."""
        if not isinstance(line, str):
            return
        if line.startswith(_OUTPUT_LABELS):
            raw = line[len(_OUTPUT_LABELS) :]
            labels = tuple(raw.split(", ")) if raw else ()
            if (
                labels
                and len(set(labels)) == len(labels)
                and all(_LABEL_RE.fullmatch(item) for item in labels)
            ):
                self._labels = labels
            else:
                self._labels = ()
            return
        if line == _FOREGROUND_PROMPT:
            self._foreground_prompt_seen = True
            if self._final_consent_clicked and not self._focus_attempted:
                self._focus_attempted = True
                try:
                    result = self._focus_fn(self.config.pid, DIRECT_LAB_FOREGROUND_APP)
                except Exception:
                    result = False
                self._focus_result = result is True
            return
        self._final_lines.append(line)

    def record_terminal_error(self, code: str) -> None:
        if isinstance(code, str) and _ERROR_RE.fullmatch("ERROR " + code):
            self._final_lines.append("ERROR " + code)
        else:
            self._final_lines.append("ERROR operator_error")

    def final_result(self, returncode: Any) -> tuple[int, str]:
        """Accept only a known redacted summary or a fixed safe error line."""
        rc = returncode if type(returncode) is int else 1
        candidate: str | None = None
        for line in reversed(self._final_lines):
            if not isinstance(line, str):
                continue
            if _valid_error_line(line) or _valid_summary_line(line):
                candidate = line
                break
        if rc == 0:
            if candidate is not None and _valid_summary_line(candidate):
                return 0, candidate
            return 1, "ERROR result_invalid"
        if candidate is not None and _valid_error_line(candidate):
            return 1, candidate
        return 1, "ERROR operator_error"


def _valid_error_line(line: str) -> bool:
    return len(line) <= 128 and _ERROR_RE.fullmatch(line) is not None


def _valid_summary_line(line: str) -> bool:
    if len(line) > 8192:
        return False
    try:
        data = json.loads(line)
    except Exception:
        return False
    return (
        isinstance(data, dict)
        and set(data).issubset(_SUMMARY_KEYS)
        and data.get("schema") == direct_lab_run.SCHEMA
        and data.get("ok") is True
    )


class TkDialogs:
    """Production modal dialogs. Created lazily by run_desktop when needed."""

    def __init__(self) -> None:
        import tkinter as tk

        self._tk = tk
        self._root = tk.Tk(className="FastShareDirectDesktop")
        self._root.withdraw()
        self._root.title("FastShare Direct lab")
        self._closed = False

    def _choice_dialog(
        self,
        title: str,
        heading: str,
        detail: str,
        choices: Sequence[tuple[str, Any]],
        *,
        cancel_text: str,
        default: Any,
    ) -> Any:
        tk = self._tk
        root = self._root
        if self._closed:
            return default
        top = None
        try:
            top = tk.Toplevel(root)
            top.withdraw()
            top.title(title)
            top.resizable(False, False)
            wrap = 660
            result: dict[str, Any] = {"value": default, "done": False}

            def finish(value: Any) -> None:
                if result["done"]:
                    return
                result["done"] = True
                result["value"] = value
                try:
                    top.grab_release()
                except Exception:
                    pass
                try:
                    top.destroy()
                except Exception:
                    pass

            frame = tk.Frame(top, padx=18, pady=16)
            frame.pack(fill="both", expand=True)
            tk.Label(
                frame,
                text=heading,
                font=("Segoe UI", 11, "bold"),
                anchor="w",
                justify="left",
                wraplength=wrap,
            ).pack(fill="x")
            if detail:
                tk.Label(
                    frame,
                    text=detail,
                    anchor="w",
                    justify="left",
                    wraplength=wrap,
                ).pack(fill="x", pady=(10, 12))

            for text, value in choices:
                tk.Button(
                    frame,
                    text=text,
                    anchor="w",
                    justify="left",
                    padx=10,
                    pady=6,
                    command=lambda selected=value: finish(selected),
                ).pack(fill="x", pady=(0, 6))

            cancel = tk.Button(
                frame,
                text=cancel_text,
                padx=10,
                pady=6,
                command=lambda: finish(default),
            )
            cancel.pack(anchor="e", pady=(8, 0))

            top.protocol("WM_DELETE_WINDOW", lambda: finish(default))
            top.bind("<Escape>", lambda _event: finish(default))
            top.update_idletasks()
            width = max(top.winfo_reqwidth(), 420)
            height = max(top.winfo_reqheight(), 160)
            x = max(0, (top.winfo_screenwidth() - width) // 2)
            y = max(0, (top.winfo_screenheight() - height) // 2)
            top.geometry("+" + str(x) + "+" + str(y))
            top.deiconify()
            try:
                top.grab_set()
            except Exception:
                pass
            cancel.focus_set()
            top.wait_window(top)
            try:
                root.withdraw()
            except Exception:
                pass
            return result["value"]
        except Exception:
            if top is not None:
                try:
                    top.destroy()
                except Exception:
                    pass
            try:
                root.withdraw()
            except Exception:
                pass
            return default

    def choose_label(self, labels: Sequence[str]) -> str:
        offered = tuple(
            label
            for label in labels
            if isinstance(label, str) and _LABEL_RE.fullmatch(label)
        )
        if not offered:
            return ""
        return self._choice_dialog(
            "FastShare Direct lab - saved pairing",
            "Choose one saved OS pairing",
            "These are opaque labels only. Nothing is preselected. Choose only a "
            "pairing you recognize and intend to use for this single trial.",
            [(label, label) for label in offered],
            cancel_text="Reject / Cancel",
            default="",
        )

    def confirm_os_pairing(self) -> bool:
        return (
            self._choice_dialog(
                "FastShare Direct lab - OS pairing",
                "Independently confirm the Windows OS pairing",
                "Confirm the Windows OS pairing yourself in Windows. This launcher "
                "cannot confirm or change OS pairing. Click below only after you have "
                "independently confirmed the saved pairing.",
                [("I independently confirmed the Windows OS pairing", True)],
                cancel_text="Reject / Cancel",
                default=False,
            )
            is True
        )

    def approve_radio(self) -> bool:
        return (
            self._choice_dialog(
                "FastShare Direct lab - radio lease",
                "Approve the single-use connection-only radio lease",
                "This authorizes the connection-only B1-C radio lease for this run "
                "only. It does not approve any file transfer or internet checks; "
                "those are separate decisions. No file payload is authorized here.",
                [("Approve connection-only radio lease", True)],
                cancel_text="Reject / Cancel",
                default=False,
            )
            is True
        )

    def choose_sender(self) -> str:
        chosen = self._choice_dialog(
            "FastShare Direct lab - sender",
            "Choose the file sender",
            "Select which device sends the file. Both native apps must still make "
            "every local decision themselves; the launcher never approves an app prompt.",
            [("Android sends the file", "android"), ("Windows sends the file", "windows")],
            cancel_text="Reject / Cancel",
            default="",
        )
        return chosen if chosen in ("android", "windows") else ""

    def approve_file(self, info: FileApproval) -> bool:
        if not isinstance(info, FileApproval):
            return False
        heading, detail = describe_file_approval(info)
        return (
            self._choice_dialog(
                "FastShare Direct lab - file consent",
                heading,
                detail,
                [("Approve one file transfer", True)],
                cancel_text="Reject / Cancel",
                default=False,
            )
            is True
        )

    def approve_liveness(self) -> bool:
        return (
            self._choice_dialog(
                "FastShare Direct lab - bounded internet consent",
                "Approve bounded internet liveness checks",
                "Approve Windows DNS lookups and TCP connection checks to "
                "www.microsoft.com:443 over the normal route, up to 4 per second for "
                "60 seconds. No HTTP request and no payload.\n\n"
                "This is the final consent. After you approve, the launcher brings "
                "only the configured FastShare main window to the front and starts "
                "the supervised trial. Both native apps still require their own "
                "manual decisions.",
                [("Approve bounded liveness checks", True)],
                cancel_text="Reject / Cancel",
                default=False,
            )
            is True
        )

    def _show_result(self, ok: bool, text: str) -> None:
        tk = self._tk
        root = self._root
        if self._closed:
            return
        top = None
        try:
            top = tk.Toplevel(root)
            top.withdraw()
            top.title("FastShare Direct lab result")
            top.resizable(False, False)
            frame = tk.Frame(top, padx=18, pady=16)
            frame.pack(fill="both", expand=True)
            tk.Label(
                frame,
                text="Direct lab completed" if ok else "Direct lab stopped",
                font=("Segoe UI", 11, "bold"),
                anchor="w",
                justify="left",
            ).pack(fill="x")
            tk.Label(
                frame,
                text=text,
                anchor="w",
                justify="left",
                wraplength=680,
            ).pack(fill="x", pady=(10, 14))
            close = tk.Button(frame, text="Close", padx=10, pady=6, command=top.destroy)
            close.pack(anchor="e")

            def finish(_event: Any = None) -> None:
                try:
                    top.destroy()
                except Exception:
                    pass

            top.protocol("WM_DELETE_WINDOW", finish)
            top.bind("<Escape>", finish)
            top.update_idletasks()
            width = max(top.winfo_reqwidth(), 420)
            height = max(top.winfo_reqheight(), 140)
            x = max(0, (top.winfo_screenwidth() - width) // 2)
            y = max(0, (top.winfo_screenheight() - height) // 2)
            top.geometry("+" + str(x) + "+" + str(y))
            top.deiconify()
            try:
                top.grab_set()
            except Exception:
                pass
            top.wait_window(top)
            try:
                root.withdraw()
            except Exception:
                pass
        except Exception:
            if top is not None:
                try:
                    top.destroy()
                except Exception:
                    pass

    def show_result(self, ok: bool, text: str) -> None:
        self._show_result(ok, text)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._root.destroy()
        except Exception:
            pass


# Windows UI Automation only restores and focuses the already-running FastShare
# main window after its exact PID and image path have been matched. It never
# invokes or clicks application controls.
_UIA_FOCUS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    $pidValue = 0
    if (-not [int]::TryParse($env:FASTSHARE_FOCUS_PID, [ref]$pidValue)) { exit 2 }
    if ($pidValue -le 0) { exit 2 }
    $expectedRaw = $env:FASTSHARE_FOCUS_PATH
    if ([string]::IsNullOrWhiteSpace($expectedRaw)) { exit 3 }
    $expected = [System.IO.Path]::GetFullPath($expectedRaw)
    $process = Get-Process -Id $pidValue -ErrorAction Stop
    $actual = [System.IO.Path]::GetFullPath($process.Path)
    if (-not [string]::Equals($actual, $expected, [System.StringComparison]::OrdinalIgnoreCase)) { exit 4 }
    $AE = [System.Windows.Automation.AutomationElement]
    $root = $AE::RootElement
    $pidCondition = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $pidValue)
    $windowCondition = New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, [System.Windows.Automation.ControlType]::Window)
    $condition = New-Object System.Windows.Automation.AndCondition($pidCondition, $windowCondition)
    $windows = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $condition)
    $best = $null
    $bestArea = -1.0
    foreach ($window in $windows) {
        try {
            $current = $window.Current
            if ($current.IsOffscreen) { continue }
            $rect = $current.BoundingRectangle
            $area = 0.0
            if (-not $rect.IsEmpty) { $area = [double]$rect.Width * [double]$rect.Height }
            if ($area -gt $bestArea) { $best = $window; $bestArea = $area }
        } catch { }
    }
    if ($null -eq $best) { exit 5 }
    try {
        $windowPattern = $best.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern)
        $windowPattern.SetWindowVisualState([System.Windows.Automation.WindowVisualState]::Normal)
    } catch { }
    $best.SetFocus()
    Start-Sleep -Milliseconds 80
    exit 0
} catch {
    exit 1
}
"""


def _is_windows() -> bool:
    return os.name == "nt"


def focus_fastshare_window(pid: int, expected_path: Any) -> bool:
    """Bring only the exact configured FastShare main window to the front.

    Uses Windows UI Automation through a constrained local PowerShell child.
    Failure is reported as False; direct_lab_focus still validates the handoff.
    """
    if type(pid) is not int or not (0 < pid <= 0xFFFFFFFF):
        return False
    if not isinstance(expected_path, (str, Path)) or "\x00" in str(expected_path):
        return False
    text = str(expected_path)
    if not text.strip() or not Path(text).is_absolute():
        return False
    if not _is_windows():
        return False
    executable = shutil.which("powershell.exe") or shutil.which("powershell")
    if not executable:
        return False
    environment = dict(os.environ)
    environment["FASTSHARE_FOCUS_PID"] = str(pid)
    environment["FASTSHARE_FOCUS_PATH"] = text
    kwargs: dict[str, Any] = dict(
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
        timeout=5.0,
        env=environment,
        check=False,
    )
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if creationflags:
        kwargs["creationflags"] = creationflags
    try:
        completed = subprocess.run(
            [
                executable,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _UIA_FOCUS_SCRIPT,
            ],
            **kwargs,
        )
    except Exception:
        return False
    return getattr(completed, "returncode", None) == 0


def _default_runner(*, input_fn: Callable[[str], str], output_fn: Callable[[str], None], selected: bool) -> int:
    return direct_lab_run.main(
        input_fn=input_fn, output_fn=output_fn, selected=selected
    )


def _emit_line(emit: Callable[[str], Any] | None, line: str) -> None:
    if emit is None:
        print(line)
    else:
        emit(line)


def _config_error(config: Any) -> str | None:
    if not isinstance(config, LaunchConfig):
        return "config"
    if type(config.selected) is not bool:
        return "selected"
    for name in ("adb", "serial", "apk", "ledger"):
        value = getattr(config, name)
        if (
            type(value) is not str
            or not value.strip()
            or len(value) > 4096
            or any(character in value for character in ("\x00", "\r", "\n"))
        ):
            return name
    if type(config.pid) is not int or not (0 < config.pid <= 0xFFFFFFFF):
        return "pid"
    return None


def run_desktop(
    config: LaunchConfig,
    *,
    runner: Callable[..., int] | None = None,
    dialogs: Any = None,
    focus_fn: Callable[[int, Any], Any] | None = None,
    approval_ref_factory: Callable[[str], str] | None = None,
    emit: Callable[[str], Any] | None = None,
) -> int:
    """Run direct_lab_run.main once through the Tkinter operator dialogs."""
    if _config_error(config) is not None:
        _emit_line(emit, "ERROR launch_invalid")
        return 1
    active_runner = _default_runner if runner is None else runner
    own_dialogs = dialogs is None
    if own_dialogs:
        try:
            dialogs = TkDialogs()
        except Exception:
            _emit_line(emit, "ERROR desktop_ui_unavailable")
            return 1
    operator = DesktopOperator(
        config,
        dialogs,
        focus_fn=focus_fn,
        approval_ref_factory=approval_ref_factory,
    )
    final_line = "ERROR operator_error"
    rc = 1
    try:
        try:
            result = active_runner(
                input_fn=operator.input_fn,
                output_fn=operator.output_fn,
                selected=config.selected,
            )
            rc = result if type(result) is int else 1
        except KeyboardInterrupt:
            operator.record_terminal_error("cancelled")
            rc = 1
        except Exception:
            operator.record_terminal_error("operator_error")
            rc = 1
        rc, final_line = operator.final_result(rc)
        try:
            show = getattr(dialogs, "show_result", None)
            if callable(show):
                show(rc == 0, final_line)
        except Exception:
            pass
        _emit_line(emit, final_line)
        return rc
    finally:
        closer = getattr(dialogs, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:
                pass


def _pid_argument(text: str) -> int:
    if not isinstance(text, str) or re.fullmatch(r"[0-9]{1,10}", text) is None:
        raise argparse.ArgumentTypeError("must be a positive integer PID")
    value = int(text)
    if not (0 < value <= 0xFFFFFFFF):
        raise argparse.ArgumentTypeError("must be a positive integer PID")
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="direct_desktop.py",
        description="Tkinter operator adapter for one guarded FastShare Direct lab trial.",
    )
    parser.add_argument("--adb", required=True, help="path to the adb executable")
    parser.add_argument("--serial", required=True, help="USB Android device serial")
    parser.add_argument("--apk", required=True, help="Android lab base.apk path")
    parser.add_argument("--pid", required=True, type=_pid_argument, help="FastShare foreground PID")
    parser.add_argument("--ledger", required=True, help="path to the existing private ledger")
    parser.add_argument(
        "--generated",
        action="store_true",
        help="use the existing 65,536-byte generated-file behavior instead of the default selected-file mode",
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> LaunchConfig:
    parser = _build_parser()
    args = parser.parse_args(argv)
    config = LaunchConfig(
        adb=args.adb,
        serial=args.serial,
        apk=args.apk,
        pid=args.pid,
        ledger=args.ledger,
        selected=not args.generated,
    )
    error = _config_error(config)
    if error is not None:
        parser.error("--" + error + " must be a non-empty valid value")
    return config


def main(argv: Sequence[str] | None = None) -> int:
    config = parse_args(argv)
    return run_desktop(config)


if __name__ == "__main__":
    raise SystemExit(main())
