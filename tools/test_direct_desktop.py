"""Offline tests for direct_desktop. No live Tk, device, adb, network or focus."""
import contextlib
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import direct_desktop
import direct_ledger
import direct_lab_run
import direct_lab_trial
import test_direct_lab_run as lab_fakes
from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP

ADB = r"C:\private-tools\adb.exe"
SERIAL = "USB-LAB-1"
APK = "/data/app/~~abc/com.fastshare.app.directlab-def/base.apk"
PID = 4321
LEDGER = r"C:\private-ledgers\direct-ledger.sqlite"
LABEL = "0123456789abcdef"
LABEL2 = "fedcba9876543210"
SELECTED_NAME = "Quarterly Report Final.v2.PDF"
SELECTED_SIZE = 12345
SELECTED_DIGEST = "ab" * 32
GENERATED_SIZE = 65536


def make_config(*, selected=True, **changes):
    values = dict(
        adb=ADB,
        serial=SERIAL,
        apk=APK,
        pid=PID,
        ledger=LEDGER,
        selected=selected,
    )
    values.update(changes)
    return direct_desktop.LaunchConfig(**values)


def selected_prompt(name=SELECTED_NAME, size=SELECTED_SIZE, digest=SELECTED_DIGEST):
    return (
        "Type "
        + direct_lab_run.FILE_SELECTED_CONFIRM_TOKEN
        + " to approve one selected direct file transfer: name "
        + name
        + ", size "
        + str(size)
        + " bytes, SHA-256 "
        + digest
        + ": "
    )


def good_report(size, sender="windows"):
    return {
        "schema": direct_lab_trial.SCHEMA,
        "ok": True,
        "transfer": {
            "bytes": size,
            "sender": sender,
            "signatures_verified": True,
            "direct_counters_verified": True,
        },
        "qualification": {
            "ok": True,
            "qualified": True,
            "pairs": 100,
            "provider_observations": 100,
            "p99_ms": 1.5,
            "max_ms": 2.5,
            "max_collection_ms": 1.0,
        },
        "restoration": {"verified": True},
        "cleanup": {"cleanup_verified": True},
    }


def summary_line(size=SELECTED_SIZE, sender="windows"):
    return json.dumps(
        {
            "schema": direct_lab_run.SCHEMA,
            "ok": True,
            "config": "B1-C",
            "role": "B1_ANDROID_GO",
            "bytes": size,
            "sender": sender,
            "signatures_verified": True,
            "direct_counters_verified": True,
            "sustained_benchmark": False,
            "qualified": True,
            "pairs": 100,
            "provider_observations": 100,
            "p99_ms": 1.5,
            "max_ms": 2.5,
            "max_collection_ms": 1.0,
            "restoration_verified": True,
            "cleanup_verified": True,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


class FakeDialogs:
    def __init__(self, **responses):
        self.calls = []
        self.label_calls = []
        self.file_calls = []
        self.result_calls = []
        self.active = False
        self.closed = False
        self.responses = {
            "label": "",
            "os": False,
            "radio": False,
            "sender": "",
            "file": False,
            "liveness": False,
        }
        self.responses.update(responses)

    def _record(self, name):
        if self.active:
            raise AssertionError("dialog while trial active")
        self.calls.append(name)

    def choose_label(self, labels):
        self._record("label")
        self.label_calls.append(tuple(labels))
        return self.responses["label"]

    def confirm_os_pairing(self):
        self._record("os")
        return self.responses["os"]

    def approve_radio(self):
        self._record("radio")
        return self.responses["radio"]

    def choose_sender(self):
        self._record("sender")
        return self.responses["sender"]

    def approve_file(self, info):
        self._record("file")
        self.file_calls.append(info)
        return self.responses["file"]

    def approve_liveness(self):
        self._record("liveness")
        return self.responses["liveness"]

    def show_result(self, ok, text):
        self.calls.append("show_result")
        self.result_calls.append((ok, text))

    def close(self):
        self.closed = True


class FocusRecorder:
    def __init__(self, result=True):
        self.calls = []
        self.result = result

    def __call__(self, pid, path):
        self.calls.append((pid, path))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def approve_all(dialogs, *, sender="android"):
    dialogs.responses.update(
        label=LABEL,
        os=True,
        radio=True,
        sender=sender,
        file=True,
        liveness=True,
    )
    return dialogs


def run_fake_lab(
    *,
    input_fn,
    output_fn,
    selected,
    dialogs=None,
    summary_size=None,
    sender="android",
    fail_code=None,
):
    """Drive exact direct_lab_run prompts without any device or native app."""
    captured = {}
    output_fn("Saved pairing labels (opaque): " + LABEL + ", " + LABEL2)
    captured["label"] = input_fn(direct_desktop.PROMPT_LABEL)
    captured["os"] = input_fn(direct_desktop.PROMPT_OS)
    captured["radio_ref"] = input_fn(direct_desktop.PROMPT_RADIO_REF)
    captured["radio"] = input_fn(direct_desktop.PROMPT_RADIO)
    if captured["radio"] != direct_lab_run.RADIO_CONFIRM_TOKEN:
        output_fn("ERROR radio_not_confirmed")
        return 1
    sender_prompt = (
        direct_desktop.PROMPT_SENDER_SELECTED
        if selected
        else direct_desktop.PROMPT_SENDER_GENERATED
    )
    captured["sender_prompt"] = sender_prompt
    captured["sender"] = input_fn(sender_prompt)
    if captured["sender"] not in ("android", "windows"):
        output_fn("ERROR sender_invalid")
        return 1
    captured["port"] = input_fn(direct_desktop.PROMPT_PORT)
    if selected:
        captured["file"] = input_fn(selected_prompt())
    else:
        captured["file"] = input_fn(direct_desktop.PROMPT_FILE_GENERATED)
    expected_file = (
        direct_lab_run.FILE_SELECTED_CONFIRM_TOKEN
        if selected
        else direct_lab_run.FILE_CONFIRM_TOKEN
    )
    if captured["file"] != expected_file:
        output_fn("ERROR file_not_confirmed")
        return 1
    captured["liveness_ref"] = input_fn(direct_desktop.PROMPT_LIVENESS_REF)
    captured["liveness"] = input_fn(direct_desktop.PROMPT_LIVENESS)
    if captured["liveness"] != direct_lab_run.LIVENESS_CONFIRM_TOKEN:
        output_fn("ERROR liveness_not_confirmed")
        return 1
    if dialogs is not None:
        dialogs.active = True
    output_fn(direct_lab_run.FOREGROUND_PROMPT)
    captured["active_dialog_calls"] = list(dialogs.calls) if dialogs is not None else []
    if dialogs is not None:
        dialogs.active = False
    if fail_code is not None:
        output_fn("ERROR " + fail_code)
        return 1
    size = summary_size if summary_size is not None else (
        SELECTED_SIZE if selected else GENERATED_SIZE
    )
    summary = summary_line(size=size, sender=sender)
    output_fn(summary)
    captured["summary"] = summary
    return 0


class DesktopOperatorTests(unittest.TestCase):
    def make_operator(self, dialogs, *, selected=True, focus=None, approval_ref_factory=None):
        return direct_desktop.DesktopOperator(
            make_config(selected=selected),
            dialogs,
            focus_fn=focus,
            approval_ref_factory=approval_ref_factory,
        )

    def test_technical_fields_are_exact_and_port_is_45000(self):
        dialogs = FakeDialogs()
        operator = self.make_operator(dialogs)
        self.assertEqual(operator.input_fn("Path to adb executable: "), ADB)
        self.assertEqual(operator.input_fn("USB Android serial: "), SERIAL)
        self.assertEqual(operator.input_fn("Android lab base.apk path: "), APK)
        self.assertEqual(operator.input_fn("Windows FastShare foreground PID: "), str(PID))
        self.assertEqual(
            operator.input_fn("Path to existing private Direct ledger file: "), LEDGER
        )
        self.assertEqual(operator.input_fn("Lab file port (1024-65535): "), "45000")
        self.assertEqual(dialogs.calls, [])

    def test_exact_prompts_and_explicit_clicks_never_type_tokens(self):
        dialogs = FakeDialogs()
        approve_all(dialogs, sender="windows")
        focus = FocusRecorder()
        operator = self.make_operator(dialogs, focus=focus)
        operator.output_fn("Saved pairing labels (opaque): " + LABEL + ", " + LABEL2)
        self.assertEqual(operator.labels, (LABEL, LABEL2))
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LABEL), LABEL)
        self.assertEqual(dialogs.label_calls, [(LABEL, LABEL2)])
        self.assertEqual(
            operator.input_fn(direct_desktop.PROMPT_OS), direct_lab_run.OS_CONFIRM_TOKEN
        )
        radio_ref = operator.input_fn(direct_desktop.PROMPT_RADIO_REF)
        self.assertRegex(radio_ref, r"^desktop-radio-[0-9a-f]{32}$")
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_RADIO), direct_lab_run.RADIO_CONFIRM_TOKEN)
        self.assertEqual(
            operator.input_fn(direct_desktop.PROMPT_SENDER_SELECTED), "windows"
        )
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_PORT), "45000")
        self.assertEqual(
            operator.input_fn(selected_prompt()), direct_lab_run.FILE_SELECTED_CONFIRM_TOKEN
        )
        liveness_ref = operator.input_fn(direct_desktop.PROMPT_LIVENESS_REF)
        self.assertRegex(liveness_ref, r"^desktop-liveness-[0-9a-f]{32}$")
        self.assertNotEqual(liveness_ref, radio_ref)
        self.assertEqual(
            operator.input_fn(direct_desktop.PROMPT_LIVENESS),
            direct_lab_run.LIVENESS_CONFIRM_TOKEN,
        )
        self.assertTrue(operator.final_consent_clicked)
        self.assertEqual(
            dialogs.calls,
            ["label", "os", "radio", "sender", "file", "liveness"],
        )
        self.assertEqual(len(dialogs.file_calls), 1)
        info = dialogs.file_calls[0]
        self.assertTrue(info.selected_mode)
        self.assertEqual(info.name, SELECTED_NAME)
        self.assertEqual(info.size, SELECTED_SIZE)
        self.assertEqual(info.sha256, SELECTED_DIGEST)
        self.assertEqual(info.sender, "windows")
        self.assertEqual(info.port, 45000)
        self.assertEqual(focus.calls, [])

    def test_selected_prompt_matches_direct_lab_run_formatter(self):
        helper = getattr(direct_lab_run, "_selected_file_prompt", None)
        self.assertTrue(callable(helper))
        info = SimpleNamespace(
            name=SELECTED_NAME, size=SELECTED_SIZE, sha256=SELECTED_DIGEST
        )
        self.assertEqual(selected_prompt(), helper(info))

    def test_unknown_or_mismatched_prompts_fail_closed_without_dialog(self):
        bad_selected = [
            selected_prompt(digest=SELECTED_DIGEST.upper()),
            selected_prompt(digest="a" * 63),
            selected_prompt(size=0),
            selected_prompt(size=10_000_001),
            selected_prompt(size=-1),
            selected_prompt(name="../secret.txt"),
            selected_prompt(name="CON.txt"),
            selected_prompt(name="direct-test.bin"),
            selected_prompt(name="with, comma.pdf"),
            selected_prompt() + " ",
            selected_prompt().replace("approve one", "approve a"),
            direct_desktop.PROMPT_FILE_GENERATED,
            direct_desktop.PROMPT_SENDER_GENERATED,
            "Type FILE-SELECTED to approve one selected direct file transfer: name x, size 1 bytes, SHA-256 " + "a" * 64,
        ]
        bad_generated = [
            direct_desktop.PROMPT_FILE_GENERATED + " ",
            selected_prompt(),
            direct_desktop.PROMPT_FILE_GENERATED.replace("consent", "approve"),
            direct_desktop.PROMPT_SENDER_SELECTED,
        ]
        for selected, prompts in ((True, bad_selected), (False, bad_generated)):
            for prompt in prompts:
                with self.subTest(selected=selected, prompt=prompt):
                    dialogs = FakeDialogs()
                    operator = self.make_operator(dialogs, selected=selected)
                    with self.assertRaises(direct_desktop.DesktopPromptError) as caught:
                        operator.input_fn(prompt)
                    self.assertEqual(caught.exception.code, "unknown_prompt")
                    self.assertEqual(dialogs.calls, [])
        for prompt in (None, 1, b"Path to adb executable: "):
            dialogs = FakeDialogs()
            operator = self.make_operator(dialogs)
            with self.assertRaises(direct_desktop.DesktopPromptError) as caught:
                operator.input_fn(prompt)
            self.assertEqual(caught.exception.code, "unknown_prompt")
            self.assertEqual(dialogs.calls, [])

    def test_sender_prompt_depends_on_mode_and_wrong_mode_fails_closed(self):
        self.assertEqual(
            direct_desktop.PROMPT_SENDER_GENERATED,
            "Generated file sender (android or windows): ",
        )
        self.assertEqual(
            direct_desktop.PROMPT_SENDER_SELECTED,
            "Selected file sender (android or windows): ",
        )
        self.assertNotEqual(
            direct_desktop.PROMPT_SENDER_GENERATED,
            direct_desktop.PROMPT_SENDER_SELECTED,
        )
        for selected, good, bad in (
            (
                True,
                direct_desktop.PROMPT_SENDER_SELECTED,
                direct_desktop.PROMPT_SENDER_GENERATED,
            ),
            (
                False,
                direct_desktop.PROMPT_SENDER_GENERATED,
                direct_desktop.PROMPT_SENDER_SELECTED,
            ),
        ):
            with self.subTest(selected=selected, prompt=good):
                dialogs = FakeDialogs(sender="windows")
                operator = self.make_operator(dialogs, selected=selected)
                self.assertEqual(operator.input_fn(good), "windows")
                self.assertEqual(dialogs.calls, ["sender"])
            with self.subTest(selected=selected, prompt=bad):
                dialogs = FakeDialogs(sender="windows")
                operator = self.make_operator(dialogs, selected=selected)
                with self.assertRaises(direct_desktop.DesktopPromptError) as caught:
                    operator.input_fn(bad)
                self.assertEqual(caught.exception.code, "unknown_prompt")
                self.assertEqual(dialogs.calls, [])

    def test_selected_prompt_rejects_noncanonical_size_text(self):
        prompt = selected_prompt().replace(", size 12345 bytes", ", size 012345 bytes")
        self.assertIsNone(direct_desktop.parse_selected_file_prompt(prompt))
        prompt = selected_prompt().replace(", size 12345 bytes", ", size +12345 bytes")
        self.assertIsNone(direct_desktop.parse_selected_file_prompt(prompt))

    def test_reject_cancel_defaults_and_invalid_answers_never_approve(self):
        dialogs = FakeDialogs()  # all defaults are cancel/reject
        operator = self.make_operator(dialogs, focus=FocusRecorder())
        operator.output_fn("Saved pairing labels (opaque): " + LABEL + ", " + LABEL2)
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LABEL), "")
        self.assertEqual(dialogs.label_calls, [(LABEL, LABEL2)])
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_OS), "")
        radio_ref = operator.input_fn(direct_desktop.PROMPT_RADIO_REF)
        self.assertTrue(radio_ref)
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_RADIO), "")
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_SENDER_SELECTED), "")
        self.assertEqual(operator.input_fn(selected_prompt()), "")
        self.assertEqual(
            operator.input_fn(direct_desktop.PROMPT_FILE_GENERATED)
            if not operator.config.selected
            else "",
            "",
        )
        liveness_ref = operator.input_fn(direct_desktop.PROMPT_LIVENESS_REF)
        self.assertTrue(liveness_ref)
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LIVENESS), "")
        self.assertFalse(operator.final_consent_clicked)
        operator.output_fn(direct_lab_run.FOREGROUND_PROMPT)
        self.assertEqual(operator._focus_attempted, False)
        self.assertEqual(dialogs.calls, ["label", "os", "radio", "sender", "file", "liveness"])

        # Truthy non-bool, unknown labels, unexpected senders are not approvals.
        dialogs = FakeDialogs(
            label="ffffffffffffffff", os=1, radio=1, sender="both", file=1, liveness=1
        )
        operator = self.make_operator(dialogs)
        operator.output_fn("Saved pairing labels (opaque): " + LABEL)
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LABEL), "")
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_OS), "")
        operator.input_fn(direct_desktop.PROMPT_RADIO_REF)
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_RADIO), "")
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_SENDER_SELECTED), "")
        self.assertEqual(operator.input_fn(selected_prompt()), "")
        operator.input_fn(direct_desktop.PROMPT_LIVENESS_REF)
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LIVENESS), "")
        self.assertFalse(operator.final_consent_clicked)

    def test_label_prompt_without_offered_labels_fails_closed(self):
        dialogs = FakeDialogs(label=LABEL)
        operator = self.make_operator(dialogs)
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LABEL), "")
        self.assertEqual(dialogs.calls, [])
        operator.output_fn("Saved pairing labels (opaque): not-a-label")
        self.assertEqual(operator.labels, ())
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LABEL), "")
        self.assertEqual(dialogs.calls, [])
        operator.output_fn("Saved pairing labels (opaque): " + LABEL + ", " + LABEL)
        self.assertEqual(operator.labels, ())
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LABEL), "")
        self.assertEqual(dialogs.calls, [])

    def test_generated_file_mode_shows_generated_metadata_and_token(self):
        dialogs = FakeDialogs(sender="android", file=True)
        operator = self.make_operator(dialogs, selected=False)
        self.assertEqual(
            operator.input_fn(direct_desktop.PROMPT_SENDER_GENERATED), "android"
        )
        self.assertEqual(
            operator.input_fn(direct_desktop.PROMPT_FILE_GENERATED),
            direct_lab_run.FILE_CONFIRM_TOKEN,
        )
        info = dialogs.file_calls[0]
        self.assertFalse(info.selected_mode)
        self.assertEqual(info.name, "direct-test.bin")
        self.assertEqual(info.size, GENERATED_SIZE)
        self.assertIsNone(info.sha256)
        self.assertEqual(info.sender, "android")
        self.assertEqual(info.port, 45000)
        heading, detail = direct_desktop.describe_file_approval(info)
        self.assertIn("generated", heading.lower())
        self.assertIn("direct-test.bin", detail)
        self.assertIn("65536", detail)

    def test_selected_file_dialog_text_shows_actual_name_size_and_sha256(self):
        dialogs = FakeDialogs(sender="windows", file=True)
        operator = self.make_operator(dialogs, selected=True)
        self.assertEqual(
            operator.input_fn(direct_desktop.PROMPT_SENDER_SELECTED), "windows"
        )
        self.assertEqual(
            operator.input_fn(selected_prompt()),
            direct_lab_run.FILE_SELECTED_CONFIRM_TOKEN,
        )
        heading, detail = direct_desktop.describe_file_approval(dialogs.file_calls[0])
        self.assertIn("selected", heading.lower())
        self.assertIn(SELECTED_NAME, detail)
        self.assertIn(str(SELECTED_SIZE) + " bytes", detail)
        self.assertIn(SELECTED_DIGEST, detail)
        self.assertIn("windows", detail)
        self.assertIn("45000", detail)

    def test_approval_references_once_per_run_in_memory_and_fresh(self):
        calls = []

        def factory(kind):
            calls.append(kind)
            return "ref-" + kind + "-" + str(len(calls))

        dialogs = FakeDialogs()
        operator = self.make_operator(dialogs, approval_ref_factory=factory)
        radio_ref = operator.input_fn(direct_desktop.PROMPT_RADIO_REF)
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_RADIO_REF), radio_ref)
        liveness_ref = operator.input_fn(direct_desktop.PROMPT_LIVENESS_REF)
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LIVENESS_REF), liveness_ref)
        self.assertEqual(calls, ["radio", "liveness"])
        self.assertNotEqual(radio_ref, liveness_ref)

        # Fresh references for a new run; the old run's values are not reused.
        second = self.make_operator(FakeDialogs())
        second_radio = second.input_fn(direct_desktop.PROMPT_RADIO_REF)
        second_liveness = second.input_fn(direct_desktop.PROMPT_LIVENESS_REF)
        self.assertNotEqual(second_radio, radio_ref)
        self.assertNotEqual(second_liveness, liveness_ref)
        self.assertNotEqual(second_radio, second_liveness)

        # Invalid or colliding references fail closed and are not regenerated.
        for bad in ("", " ", " leading", "trailing ", "a b", "x" * 513, None, 1):
            broken = self.make_operator(
                FakeDialogs(), approval_ref_factory=lambda _kind, value=bad: value
            )
            with self.assertRaises(direct_desktop.DesktopPromptError) as caught:
                broken.input_fn(direct_desktop.PROMPT_RADIO_REF)
            self.assertEqual(caught.exception.code, "approval_reference_invalid")
            self.assertIsNone(broken.radio_reference)

        same = self.make_operator(
            FakeDialogs(), approval_ref_factory=lambda _kind: "same-reference"
        )
        self.assertEqual(
            same.input_fn(direct_desktop.PROMPT_RADIO_REF), "same-reference"
        )
        with self.assertRaises(direct_desktop.DesktopPromptError) as caught:
            same.input_fn(direct_desktop.PROMPT_LIVENESS_REF)
        self.assertEqual(caught.exception.code, "approval_reference_invalid")
        self.assertEqual(same.radio_reference, "same-reference")
        self.assertIsNone(same.liveness_reference)

    def test_focus_is_gated_by_final_consent_click_and_foreground_prompt_once(self):
        focus = FocusRecorder()
        dialogs = FakeDialogs(label=LABEL, os=True, radio=True, sender="android", file=True)
        operator = self.make_operator(dialogs, focus=focus)
        operator.output_fn("Saved pairing labels (opaque): " + LABEL)
        for prompt in (
            direct_desktop.PROMPT_LABEL,
            direct_desktop.PROMPT_OS,
            direct_desktop.PROMPT_RADIO_REF,
            direct_desktop.PROMPT_RADIO,
            direct_desktop.PROMPT_SENDER_SELECTED,
            selected_prompt(),
            direct_desktop.PROMPT_LIVENESS_REF,
        ):
            operator.input_fn(prompt)
        operator.output_fn(direct_lab_run.FOREGROUND_PROMPT)
        self.assertEqual(focus.calls, [])
        self.assertFalse(operator.focus_attempted)
        self.assertTrue(operator.foreground_prompt_seen)

        # Rejecting the final consent never triggers focus on a later prompt.
        dialogs.responses["liveness"] = False
        self.assertEqual(operator.input_fn(direct_desktop.PROMPT_LIVENESS), "")
        operator.output_fn(direct_lab_run.FOREGROUND_PROMPT)
        self.assertEqual(focus.calls, [])
        self.assertFalse(operator.final_consent_clicked)

        # Explicit final click arms the next foreground prompt; only once.
        dialogs.responses["liveness"] = True
        self.assertEqual(
            operator.input_fn(direct_desktop.PROMPT_LIVENESS),
            direct_lab_run.LIVENESS_CONFIRM_TOKEN,
        )
        self.assertEqual(focus.calls, [])
        operator.output_fn(direct_lab_run.FOREGROUND_PROMPT)
        self.assertEqual(focus.calls, [(PID, DIRECT_LAB_FOREGROUND_APP)])
        self.assertTrue(operator.focus_attempted)
        self.assertTrue(operator.focus_result)
        operator.output_fn(direct_lab_run.FOREGROUND_PROMPT)
        self.assertEqual(focus.calls, [(PID, DIRECT_LAB_FOREGROUND_APP)])

        # Focus failure is swallowed so direct_lab_focus can fail closed.
        for result in (False, True, RuntimeError("focus failed")):
            failing_focus = FocusRecorder(result=result)
            dialogs = FakeDialogs(liveness=True)
            operator = self.make_operator(dialogs, focus=failing_focus)
            self.assertEqual(
                operator.input_fn(direct_desktop.PROMPT_LIVENESS),
                direct_lab_run.LIVENESS_CONFIRM_TOKEN,
            )
            operator.output_fn(direct_lab_run.FOREGROUND_PROMPT)
            self.assertEqual(failing_focus.calls, [(PID, DIRECT_LAB_FOREGROUND_APP)])
            self.assertIs(operator.focus_result, result is True)

    def test_final_result_accepts_only_redacted_summary_or_safe_error(self):
        operator = self.make_operator(FakeDialogs())
        secret = "SECRET-TOKEN-123"
        operator.output_fn("Saved pairing labels (opaque): " + LABEL)
        operator.output_fn(direct_lab_run.FOREGROUND_PROMPT)
        operator.output_fn(secret)
        rc, line = operator.final_result(0)
        self.assertEqual((rc, line), (1, "ERROR result_invalid"))
        self.assertNotIn(secret, line)
        rc, line = operator.final_result(1)
        self.assertEqual((rc, line), (1, "ERROR operator_error"))
        self.assertNotIn(secret, line)

        operator.output_fn("ERROR qualification_failed:not_qualified")
        self.assertEqual(
            operator.final_result(1), (1, "ERROR qualification_failed:not_qualified")
        )

        # A summary with an unexpected field is not displayed (fail closed).
        bad_summary = json.loads(summary_line())
        bad_summary[secret] = SERIAL
        operator.output_fn(json.dumps(bad_summary))
        self.assertEqual(operator.final_result(0), (1, "ERROR result_invalid"))

        good = summary_line()
        operator.output_fn(good)
        self.assertEqual(operator.final_result(0), (0, good))
        self.assertEqual(operator.final_result(True), (1, "ERROR operator_error"))

    def test_record_terminal_error_is_fixed_and_never_echoes_exception_text(self):
        operator = self.make_operator(FakeDialogs())
        operator.record_terminal_error(SERIAL + " not safe")
        self.assertEqual(operator.final_result(1), (1, "ERROR operator_error"))
        operator.record_terminal_error("cancelled")
        self.assertEqual(operator.final_result(1), (1, "ERROR cancelled"))


class DesktopRunTests(unittest.TestCase):
    def test_selected_default_runs_once_shows_result_and_focuses_after_final_click(self):
        dialogs = approve_all(FakeDialogs(label=LABEL, sender="windows"), sender="windows")
        focus = FocusRecorder()
        emitted = []
        runner_calls = []

        def runner(*, input_fn, output_fn, selected):
            runner_calls.append(selected)
            return run_fake_lab(
                input_fn=input_fn,
                output_fn=output_fn,
                selected=selected,
                dialogs=dialogs,
                sender="windows",
            )

        rc = direct_desktop.run_desktop(
            make_config(),
            runner=runner,
            dialogs=dialogs,
            focus_fn=focus,
            emit=emitted.append,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(runner_calls, [True])
        self.assertEqual(focus.calls, [(PID, DIRECT_LAB_FOREGROUND_APP)])
        self.assertEqual(len(dialogs.result_calls), 1)
        ok, text = dialogs.result_calls[0]
        self.assertTrue(ok)
        self.assertEqual(text, emitted[0])
        summary = json.loads(text)
        self.assertEqual(summary["bytes"], SELECTED_SIZE)
        self.assertEqual(summary["sender"], "windows")
        self.assertEqual(dialogs.calls.count("show_result"), 1)
        self.assertEqual(dialogs.calls[-1], "show_result")
        self.assertEqual(dialogs.closed, True)

        # No prompt UI was invoked while the trial phase was active.
        self.assertFalse(dialogs.active)
        file_info = dialogs.file_calls[0]
        self.assertEqual(file_info.name, SELECTED_NAME)
        self.assertEqual(file_info.size, SELECTED_SIZE)
        self.assertEqual(file_info.sha256, SELECTED_DIGEST)
        self.assertEqual(file_info.sender, "windows")

        # The final line and shown result contain no technical fields or secrets.
        shown = "\n".join(emitted + [text])
        for sensitive in (ADB, SERIAL, APK, LEDGER, str(PID), LABEL):
            self.assertNotIn(sensitive, shown)

    def test_generated_flag_uses_existing_generated_flow(self):
        dialogs = approve_all(FakeDialogs(sender="android"), sender="android")
        focus = FocusRecorder()
        emitted = []
        selected_values = []

        def runner(*, input_fn, output_fn, selected):
            selected_values.append(selected)
            return run_fake_lab(
                input_fn=input_fn,
                output_fn=output_fn,
                selected=selected,
                dialogs=dialogs,
                sender="android",
            )

        rc = direct_desktop.run_desktop(
            make_config(selected=False),
            runner=runner,
            dialogs=dialogs,
            focus_fn=focus,
            emit=emitted.append,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(selected_values, [False])
        self.assertEqual(dialogs.file_calls[0].selected_mode, False)
        self.assertEqual(dialogs.file_calls[0].name, "direct-test.bin")
        self.assertEqual(dialogs.file_calls[0].size, GENERATED_SIZE)
        self.assertEqual(json.loads(emitted[0])["bytes"], GENERATED_SIZE)
        self.assertEqual(focus.calls, [(PID, DIRECT_LAB_FOREGROUND_APP)])

    def test_errors_show_only_fixed_error_and_runner_is_never_retried(self):
        cases = []

        def failing_runner(*, input_fn, output_fn, selected):
            output_fn("ERROR radio_not_confirmed")
            return 1

        cases.append((failing_runner, 1, "ERROR radio_not_confirmed"))

        def raising_runner(*, input_fn, output_fn, selected):
            raise RuntimeError("SECRET-EXCEPTION-TEXT " + SERIAL)

        cases.append((raising_runner, 1, "ERROR operator_error"))

        def bad_success_runner(*, input_fn, output_fn, selected):
            output_fn("SECRET-SUCCESS-TEXT " + SERIAL)
            return 0

        cases.append((bad_success_runner, 1, "ERROR result_invalid"))

        def interrupted_runner(*, input_fn, output_fn, selected):
            raise KeyboardInterrupt

        cases.append((interrupted_runner, 1, "ERROR cancelled"))

        for runner, expected_rc, expected_line in cases:
            with self.subTest(expected_line=expected_line):
                calls = []

                def counted(**kwargs):
                    calls.append(kwargs)
                    return runner(**kwargs)

                dialogs = FakeDialogs()
                emitted = []
                rc = direct_desktop.run_desktop(
                    make_config(),
                    runner=counted,
                    dialogs=dialogs,
                    focus_fn=FocusRecorder(),
                    emit=emitted.append,
                )
                self.assertEqual(rc, expected_rc)
                self.assertEqual(len(calls), 1)
                self.assertEqual(emitted, [expected_line])
                self.assertEqual(dialogs.result_calls, [(False, expected_line)])
                self.assertTrue(dialogs.closed)
                self.assertNotIn("SECRET", emitted[0])
                self.assertNotIn(SERIAL, emitted[0])

    def test_fresh_authorization_references_for_each_run_not_reused(self):
        refs = []
        for _ in range(2):
            dialogs = approve_all(FakeDialogs(label=LABEL))
            focus = FocusRecorder()
            emitted = []

            def runner(*, input_fn, output_fn, selected):
                return run_fake_lab(
                    input_fn=input_fn,
                    output_fn=output_fn,
                    selected=selected,
                    dialogs=dialogs,
                )

            # Capture references through a fresh operator driven by the same run.
            original_operator = direct_desktop.DesktopOperator

            def capture_operator(config, dialogs_arg, **kwargs):
                operator = original_operator(config, dialogs_arg, **kwargs)
                refs.append(operator)
                return operator

            with mock.patch.object(
                direct_desktop, "DesktopOperator", side_effect=capture_operator
            ):
                rc = direct_desktop.run_desktop(
                    make_config(),
                    runner=runner,
                    dialogs=dialogs,
                    focus_fn=focus,
                    emit=emitted.append,
                )
            self.assertEqual(rc, 0)
        first, second = refs
        self.assertNotEqual(first.radio_reference, second.radio_reference)
        self.assertNotEqual(first.liveness_reference, second.liveness_reference)
        self.assertNotEqual(first.radio_reference, first.liveness_reference)
        self.assertNotEqual(second.radio_reference, second.liveness_reference)

    def test_invalid_launch_config_fails_before_ui_or_runner(self):
        for config in (
            make_config(adb=""),
            make_config(adb="   "),
            make_config(serial="bad\x00serial"),
            make_config(apk="bad\npath"),
            make_config(ledger=""),
            make_config(pid=0),
            make_config(pid=-1),
            make_config(pid=0x100000000),
            make_config(pid="4321"),
            make_config(selected=1),
            None,
        ):
            with self.subTest(config=config):
                emitted = []
                runner = mock.Mock(return_value=0)
                dialogs = FakeDialogs()
                rc = direct_desktop.run_desktop(
                    config,
                    runner=runner,
                    dialogs=dialogs,
                    focus_fn=FocusRecorder(),
                    emit=emitted.append,
                )
                self.assertEqual(rc, 1)
                self.assertEqual(emitted, ["ERROR launch_invalid"])
                runner.assert_not_called()
                self.assertEqual(dialogs.calls, [])

    def test_ui_construction_failure_fails_closed_before_runner(self):
        emitted = []
        runner = mock.Mock(return_value=0)
        with mock.patch.object(
            direct_desktop, "TkDialogs", side_effect=RuntimeError("no display")
        ):
            rc = direct_desktop.run_desktop(
                make_config(), runner=runner, emit=emitted.append
            )
        self.assertEqual(rc, 1)
        self.assertEqual(emitted, ["ERROR desktop_ui_unavailable"])
        runner.assert_not_called()


class DirectLabRunIntegrationTests(unittest.TestCase):
    def run_with_real_main(self, *, selected, dialogs):
        focus = FocusRecorder()
        emitted = []
        seen = {}
        expected_size = SELECTED_SIZE if selected else GENERATED_SIZE
        expected_sender = "windows" if selected else "android"

        def fake_execute(*, input_fn, output_fn, selected):
            seen["selected"] = selected
            output_fn("Saved pairing labels (opaque): " + LABEL + ", " + LABEL2)
            self.assertEqual(input_fn(direct_desktop.PROMPT_LABEL), LABEL)
            self.assertEqual(
                input_fn(direct_desktop.PROMPT_OS), direct_lab_run.OS_CONFIRM_TOKEN
            )
            radio_ref = input_fn(direct_desktop.PROMPT_RADIO_REF)
            self.assertRegex(radio_ref, r"^desktop-radio-[0-9a-f]{32}$")
            self.assertEqual(
                input_fn(direct_desktop.PROMPT_RADIO), direct_lab_run.RADIO_CONFIRM_TOKEN
            )
            sender_prompt = (
                direct_desktop.PROMPT_SENDER_SELECTED
                if selected
                else direct_desktop.PROMPT_SENDER_GENERATED
            )
            self.assertEqual(input_fn(sender_prompt), expected_sender)
            self.assertEqual(input_fn(direct_desktop.PROMPT_PORT), "45000")
            if selected:
                self.assertEqual(
                    input_fn(selected_prompt()),
                    direct_lab_run.FILE_SELECTED_CONFIRM_TOKEN,
                )
            else:
                self.assertEqual(
                    input_fn(direct_desktop.PROMPT_FILE_GENERATED),
                    direct_lab_run.FILE_CONFIRM_TOKEN,
                )
            liveness_ref = input_fn(direct_desktop.PROMPT_LIVENESS_REF)
            self.assertRegex(liveness_ref, r"^desktop-liveness-[0-9a-f]{32}$")
            self.assertNotEqual(liveness_ref, radio_ref)
            self.assertEqual(
                input_fn(direct_desktop.PROMPT_LIVENESS),
                direct_lab_run.LIVENESS_CONFIRM_TOKEN,
            )
            dialogs.active = True
            output_fn(direct_lab_run.FOREGROUND_PROMPT)
            dialogs.active = False
            return good_report(expected_size, sender=expected_sender), expected_size

        with mock.patch.object(direct_lab_run, "_execute", side_effect=fake_execute):
            rc = direct_desktop.run_desktop(
                make_config(selected=selected),
                dialogs=dialogs,
                focus_fn=focus,
                emit=emitted.append,
            )
        return rc, seen, focus, dialogs, emitted, expected_size

    def test_real_direct_lab_run_main_selected_and_generated(self):
        for selected in (True, False):
            with self.subTest(selected=selected):
                sender = "windows" if selected else "android"
                dialogs = approve_all(FakeDialogs(label=LABEL, sender=sender), sender=sender)
                rc, seen, focus, dialogs, emitted, size = self.run_with_real_main(
                    selected=selected, dialogs=dialogs
                )
                self.assertEqual(rc, 0)
                self.assertIs(seen["selected"], selected)
                self.assertEqual(focus.calls, [(PID, DIRECT_LAB_FOREGROUND_APP)])
                self.assertEqual(len(emitted), 1)
                summary = json.loads(emitted[0])
                self.assertEqual(summary["schema"], direct_lab_run.SCHEMA)
                self.assertEqual(summary["bytes"], size)
                self.assertEqual(summary["sender"], sender)
                self.assertTrue(summary["ok"])
                self.assertEqual(dialogs.result_calls, [(True, emitted[0])])
                self.assertTrue(dialogs.closed)

    def test_real_adapter_real_direct_lab_run_main_selected_with_fake_boundaries(self):
        """Drive real direct_lab_run.main through the real adapter.

        Only OS/device boundaries are replaced with test_direct_lab_run fakes.
        Every prompt comes from real direct_lab_run code, and the selected file
        metadata shown in the clickable dialog comes from the fixed selection file.
        """
        lab_fakes.reset_fakes()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger_path = root / "ledger.sqlite"
            direct_ledger.create(ledger_path)
            ledger_before = ledger_path.read_bytes()
            totals_before = direct_ledger.Ledger(ledger_path, "B1-C").totals()
            selection_path = (
                root / "FastShare" / "direct-bridge" / "selection.json"
            )
            selection_path.parent.mkdir(parents=True)
            selection_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "bytes": SELECTED_SIZE,
                        "name_hex": SELECTED_NAME.encode("ascii").hex(),
                        "sha256": SELECTED_DIGEST,
                    }
                ),
                encoding="utf-8",
            )

            dialogs = approve_all(
                FakeDialogs(label=LABEL, sender="windows"), sender="windows"
            )
            focus = FocusRecorder()
            emitted = []
            records = {}

            def fake_calibrated(**kwargs):
                records.setdefault("calibrated", []).append(kwargs)
                return lab_fakes.FakeManager(**kwargs)

            def fake_policy(manager, *, serial, adb_path):
                records.setdefault("policy", []).append((manager, serial, adb_path))
                return lab_fakes.FakePolicy(manager, serial=serial, adb_path=adb_path)

            def fake_streams(*, adb_path, serial, policy):
                records.setdefault("streams", []).append((adb_path, serial, policy))
                return lab_fakes.FakeStreams(
                    adb_path=adb_path, serial=serial, policy=policy
                )

            def fake_observer(*, adb_path, android_serial):
                records.setdefault("observer", []).append((adb_path, android_serial))
                return lab_fakes.FakeObserver(
                    adb_path=adb_path, android_serial=android_serial
                )

            def fake_lease(**kwargs):
                records["lease"] = kwargs
                return lab_fakes.FakeLease(kwargs.get("approval_reference"))

            def fake_probe_factory(authorization, **kwargs):
                records["probe_factory"] = (authorization, kwargs)
                return lab_fakes.FakeProbe(authorization)

            def fake_wait(pid, timeout_s=direct_lab_run.FOREGROUND_TIMEOUT_S):
                records["wait"] = (
                    pid,
                    timeout_s,
                    list(focus.calls),
                    list(dialogs.calls),
                )
                return True

            def fake_armed(pid, timeout_s=direct_lab_run.WINDOWS_LAB_ARMED_TIMEOUT_S):
                records.setdefault("armed", []).append(
                    (pid, timeout_s, list(focus.calls), list(dialogs.calls))
                )
                return True

            def fake_trial(**kwargs):
                records["trial"] = kwargs
                report = lab_fakes.good_report()
                report["transfer"]["bytes"] = SELECTED_SIZE
                report["transfer"]["sender"] = "windows"
                return report

            with contextlib.ExitStack() as stack:
                host = stack.enter_context(
                    mock.patch.object(direct_lab_run, "WindowsDirectBridgeTransport")
                ).return_value
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run, "calibrated_monitor", side_effect=fake_calibrated
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run, "LabVpnPolicy", side_effect=fake_policy
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run, "AppStreams", side_effect=fake_streams
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run,
                        "PhysicalRestorationObserver",
                        side_effect=fake_observer,
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run,
                        "PreservationLiveProvider",
                        side_effect=lambda **kwargs: lab_fakes.FakeProvider(**kwargs),
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run, "issue_role_lease", side_effect=fake_lease
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run,
                        "authorized_bounded_probe",
                        side_effect=fake_probe_factory,
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run, "OperatorSelection", lab_fakes.FakeOperatorSelection
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run, "wait_for_foreground", side_effect=fake_wait
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run, "windows_lab_armed", side_effect=fake_armed
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        direct_lab_run, "run_direct_lab_trial", side_effect=fake_trial
                    )
                )
                with mock.patch.dict(os.environ, {"LOCALAPPDATA": tmp}):
                    rc = direct_desktop.run_desktop(
                        make_config(selected=True, ledger=str(ledger_path)),
                        dialogs=dialogs,
                        focus_fn=focus,
                        emit=emitted.append,
                    )

            self.assertEqual(rc, 0)
            self.assertEqual(len(emitted), 1)
            summary = json.loads(emitted[0])
            self.assertEqual(summary["schema"], direct_lab_run.SCHEMA)
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["bytes"], SELECTED_SIZE)
            self.assertEqual(summary["sender"], "windows")
            self.assertEqual(dialogs.result_calls, [(True, emitted[0])])
            self.assertEqual(
                dialogs.calls,
                ["label", "os", "radio", "sender", "file", "liveness", "show_result"],
            )
            self.assertTrue(dialogs.closed)

            # The selected dialog received and displayed the exact approved file.
            self.assertEqual(len(dialogs.file_calls), 1)
            approved = dialogs.file_calls[0]
            self.assertTrue(approved.selected_mode)
            self.assertEqual(approved.name, SELECTED_NAME)
            self.assertEqual(approved.size, SELECTED_SIZE)
            self.assertEqual(approved.sha256, SELECTED_DIGEST)
            self.assertEqual(approved.sender, "windows")
            self.assertEqual(approved.port, 45000)
            _heading, detail = direct_desktop.describe_file_approval(approved)
            for expected in (
                SELECTED_NAME,
                str(SELECTED_SIZE) + " bytes",
                SELECTED_DIGEST,
                "windows",
                "45000",
            ):
                self.assertIn(expected, detail)

            # First arm precheck occurs before any dialog or focus; the second
            # occurs after focus and warmth, before the gated probe can be armed.
            armed = records["armed"]
            self.assertEqual(len(armed), 2)
            self.assertEqual(armed[0], (PID, 5.0, [], []))
            self.assertEqual(armed[1][:2], (PID, 5.0))
            self.assertEqual(armed[1][2], [(PID, DIRECT_LAB_FOREGROUND_APP)])
            self.assertEqual(
                armed[1][3],
                ["label", "os", "radio", "sender", "file", "liveness"],
            )

            # Real prompts reached the explicit choices in order; focus happened on
            # the foreground prompt before the real focus-validation boundary call.
            selection = lab_fakes.FakeOperatorSelection.instances[0]
            self.assertEqual(selection.select_calls[0][0], LABEL)
            self.assertIs(selection.select_calls[0][1], True)
            self.assertEqual(focus.calls, [(PID, DIRECT_LAB_FOREGROUND_APP)])
            wait_pid, wait_timeout, focus_at_wait, dialogs_at_wait = records["wait"]
            self.assertEqual((wait_pid, wait_timeout), (PID, 20.0))
            self.assertEqual(focus_at_wait, [(PID, DIRECT_LAB_FOREGROUND_APP)])
            self.assertEqual(
                dialogs_at_wait,
                ["label", "os", "radio", "sender", "file", "liveness"],
            )

            # Generated references are fresh, separate and bound to the consent.
            radio_ref = records["lease"]["approval_reference"]
            self.assertRegex(radio_ref, r"^desktop-radio-[0-9a-f]{32}$")
            probe_authorization, probe_kwargs = records["probe_factory"]
            self.assertEqual(probe_kwargs, {})
            liveness_ref = probe_authorization.approval_reference
            self.assertRegex(liveness_ref, r"^desktop-liveness-[0-9a-f]{32}$")
            self.assertNotEqual(radio_ref, liveness_ref)

            trial_kwargs = records["trial"]
            consent = trial_kwargs["consent"]
            self.assertEqual(consent.size, SELECTED_SIZE)
            self.assertEqual(consent.sender, "windows")
            self.assertEqual(consent.name_hex, SELECTED_NAME.encode("ascii").hex())
            self.assertEqual(consent.sha256, SELECTED_DIGEST)
            self.assertEqual(consent.port, 45000)
            self.assertEqual(trial_kwargs["adb_path"], ADB)
            self.assertEqual(trial_kwargs["serial"], SERIAL)
            self.assertEqual(trial_kwargs["lab_apk_path"], APK)
            self.assertEqual(trial_kwargs["windows_foreground_pid"], PID)
            self.assertEqual(records["lease"]["approval_reference"], radio_ref)

            # Fake resources closed, ledger was existing-only and unchanged, and the
            # final shown/emitted text stays redacted.
            self.assertEqual(
                records["calibrated"],
                [{"adb_path": ADB, "serial": SERIAL, "windows_pid": PID}],
            )
            self.assertTrue(lab_fakes.FakeProvider.instances[0].closed)
            self.assertTrue(lab_fakes.FakeManager.instances[0].closed)
            self.assertTrue(lab_fakes.FakeStreams.instances[0].closed)
            self.assertTrue(lab_fakes.FakeObserver.instances[0].closed)
            host.begin_tcp_baseline.assert_called_once()
            host.finish_tcp_baseline.assert_called_once()
            self.assertEqual(ledger_path.read_bytes(), ledger_before)
            self.assertEqual(
                direct_ledger.Ledger(ledger_path, "B1-C").totals(), totals_before
            )
            final_text = "\n".join(emitted + [dialogs.result_calls[0][1]])
            for sensitive in (
                ADB,
                SERIAL,
                APK,
                str(ledger_path),
                SELECTED_NAME,
                SELECTED_DIGEST,
                radio_ref,
                liveness_ref,
                LABEL,
            ):
                self.assertNotIn(sensitive, final_text)


class CliAndFocusTests(unittest.TestCase):
    def test_parse_args_default_selected_and_generated_flag(self):
        base = [
            "--adb", ADB,
            "--serial", SERIAL,
            "--apk", APK,
            "--pid", str(PID),
            "--ledger", LEDGER,
        ]
        config = direct_desktop.parse_args(base)
        self.assertEqual(
            config,
            direct_desktop.LaunchConfig(
                adb=ADB, serial=SERIAL, apk=APK, pid=PID, ledger=LEDGER, selected=True
            ),
        )
        generated = direct_desktop.parse_args(base + ["--generated"])
        self.assertFalse(generated.selected)
        self.assertEqual(
            direct_desktop.parse_args(["--generated"] + base[:2] + base[2:]),
            generated,
        )
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            direct_desktop.parse_args([])
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            direct_desktop.parse_args(base + ["--selected"])

    def test_parse_args_rejects_bad_pid_and_empty_fields_without_echoing(self):
        base = [
            "--adb", ADB,
            "--serial", SERIAL,
            "--apk", APK,
            "--pid", "4321",
            "--ledger", LEDGER,
        ]
        bad_cases = []
        for bad_pid in ("0", "-1", "+1", "1.5", "abc", "4294967296", "1" * 11, ""):
            args = list(base)
            args[args.index("--pid") + 1] = bad_pid
            bad_cases.append(args)
        for field, value in (("--adb", ""), ("--adb", "   "), ("--serial", ""),
                             ("--apk", ""), ("--ledger", ""), ("--ledger", "bad\x00x")):
            args = list(base)
            args[args.index(field) + 1] = value
            bad_cases.append(args)
        for args in bad_cases:
            with self.subTest(args=args):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
                    direct_desktop.parse_args(args)
                self.assertEqual(caught.exception.code, 2)
                text = stderr.getvalue()
                self.assertNotIn(ADB, text)
                self.assertNotIn(SERIAL, text)
                self.assertNotIn(APK, text)
                self.assertNotIn(LEDGER, text)

    def test_cli_main_passes_config_to_run_desktop(self):
        base = [
            "--adb", ADB,
            "--serial", SERIAL,
            "--apk", APK,
            "--pid", str(PID),
            "--ledger", LEDGER,
        ]
        with mock.patch.object(direct_desktop, "run_desktop", return_value=0) as run:
            self.assertEqual(direct_desktop.main(base), 0)
            config = run.call_args.args[0]
            self.assertTrue(config.selected)
            self.assertEqual(config.pid, PID)
            self.assertEqual(direct_desktop.main(base + ["--generated"]), 0)
            self.assertFalse(run.call_args.args[0].selected)

    def test_focus_helper_rejects_invalid_inputs_without_subprocess(self):
        with mock.patch.object(direct_desktop.subprocess, "run") as run:
            for pid, path in (
                (0, DIRECT_LAB_FOREGROUND_APP),
                (-1, DIRECT_LAB_FOREGROUND_APP),
                (True, DIRECT_LAB_FOREGROUND_APP),
                (PID, ""),
                (PID, None),
                (PID, Path("relative.exe")),
                (PID, "bad\x00path"),
            ):
                with self.subTest(pid=pid, path=path):
                    self.assertFalse(direct_desktop.focus_fastshare_window(pid, path))
            run.assert_not_called()

    def test_focus_helper_prepares_uiautomation_command_without_approval_clicks(self):
        completed = SimpleNamespace(returncode=0)
        with mock.patch.object(direct_desktop, "_is_windows", return_value=True), \
                mock.patch.object(direct_desktop.shutil, "which", return_value="powershell.exe") as which, \
                mock.patch.object(direct_desktop.subprocess, "run", return_value=completed) as run:
            self.assertTrue(
                direct_desktop.focus_fastshare_window(PID, DIRECT_LAB_FOREGROUND_APP)
            )
        which.assert_called_once_with("powershell.exe")
        args, kwargs = run.call_args
        argv = args[0]
        self.assertEqual(argv[0], "powershell.exe")
        self.assertIn("-NoProfile", argv)
        self.assertIn("-NonInteractive", argv)
        self.assertEqual(argv[-2], "-Command")
        script = argv[-1]
        for expected in (
            "UIAutomationClient",
            "UIAutomationTypes",
            "AutomationElement",
            "WindowPattern",
            "SetWindowVisualState",
            "SetFocus",
            "ProcessIdProperty",
            "GetFullPath",
        ):
            self.assertIn(expected, script)
        for forbidden in (
            "InvokePattern",
            "SendInput",
            "mouse_event",
            "keybd_event",
            "PostMessage",
            "SendKeys",
            "accept",
            "approve",
            "click",
        ):
            self.assertNotIn(forbidden, script)
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["env"]["FASTSHARE_FOCUS_PID"], str(PID))
        self.assertEqual(
            kwargs["env"]["FASTSHARE_FOCUS_PATH"], str(DIRECT_LAB_FOREGROUND_APP)
        )
        self.assertEqual(kwargs["stdout"], direct_desktop.subprocess.DEVNULL)
        self.assertEqual(kwargs["stderr"], direct_desktop.subprocess.DEVNULL)
        self.assertIs(kwargs["stdin"], direct_desktop.subprocess.DEVNULL)
        self.assertEqual(kwargs["timeout"], 5.0)

    def test_focus_helper_failure_returns_false(self):
        with mock.patch.object(direct_desktop, "_is_windows", return_value=False):
            self.assertFalse(
                direct_desktop.focus_fastshare_window(PID, DIRECT_LAB_FOREGROUND_APP)
            )
        with mock.patch.object(direct_desktop, "_is_windows", return_value=True), \
                mock.patch.object(direct_desktop.shutil, "which", return_value=None):
            self.assertFalse(
                direct_desktop.focus_fastshare_window(PID, DIRECT_LAB_FOREGROUND_APP)
            )
        with mock.patch.object(direct_desktop, "_is_windows", return_value=True), \
                mock.patch.object(direct_desktop.shutil, "which", return_value="powershell.exe"), \
                mock.patch.object(
                    direct_desktop.subprocess, "run",
                    return_value=SimpleNamespace(returncode=5),
                ):
            self.assertFalse(
                direct_desktop.focus_fastshare_window(PID, DIRECT_LAB_FOREGROUND_APP)
            )
        with mock.patch.object(direct_desktop, "_is_windows", return_value=True), \
                mock.patch.object(direct_desktop.shutil, "which", return_value="powershell.exe"), \
                mock.patch.object(
                    direct_desktop.subprocess, "run",
                    side_effect=direct_desktop.subprocess.TimeoutExpired("powershell", 5),
                ):
            self.assertFalse(
                direct_desktop.focus_fastshare_window(PID, DIRECT_LAB_FOREGROUND_APP)
            )

    def test_import_and_dialog_construction_do_not_start_subprocesses(self):
        # The module is already imported; constructing an operator with fake dialogs
        # performs no subprocess, filesystem, device or UI work.
        with mock.patch.object(direct_desktop.subprocess, "run") as run, \
                mock.patch.object(direct_desktop.subprocess, "Popen") as popen:
            dialogs = FakeDialogs()
            operator = direct_desktop.DesktopOperator(make_config(), dialogs)
            self.assertEqual(operator.input_fn(direct_desktop.PROMPT_PORT), "45000")
            self.assertEqual(dialogs.calls, [])
        run.assert_not_called()
        popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
