"""Focused offline tests for direct_lab_run. No device, network or subprocess."""
import contextlib
import copy
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import direct_ledger
import direct_lab_run
import direct_lab_trial
import direct_selected

REAL_LEDGER_CREATE = direct_ledger.create
from direct_bounded_probe import ProbeAuthorization
from direct_file_live import peer_reference
from direct_file_session import FileConsent
from direct_ledger import Ledger
from direct_watchdog import ROLE_ANDROID_GO

ADB = r"C:\private-tools\adb.exe"
SERIAL = "USB-LAB-1"
APK = "/data/app/~~abc/com.fastshare.app.directlab-def/base.apk"
PID = 4321
PORT = 45000
LABEL = "0123456789abcdef"
AEP = "WiFiDirect#AA:BB:CC:DD:EE:FF"
RADIO_REF = "RADIO-APPROVAL-SECRET-001"
LIVENESS_REF = "LIVENESS-APPROVAL-SECRET-002"
SESSION = "b" * 32


def good_report():
    return {
        "schema": direct_lab_trial.SCHEMA,
        "ok": True,
        "config": "B1-C",
        "role": ROLE_ANDROID_GO,
        "session": SESSION,
        "transfer": {
            "bytes": 65536,
            "sender": "android",
            "sha256": "0" * 64,
            "signatures_verified": True,
            "direct_counters_verified": True,
            "endpoint_elapsed_ns": {"android": 1, "windows": 1},
            "sustained_benchmark": False,
        },
        "bridge": {"ok": True, "cleanup": {"cleanup_verified": True}},
        "qualification": {
            "schema": "direct-qualification/1",
            "ok": True,
            "qualified": True,
            "pairs": 100,
            "provider_observations": 100,
            "p99_ms": 12.5,
            "max_ms": 40.0,
            "max_collection_ms": 9.0,
        },
        "restoration": {
            "baseline_prepared": True,
            "background_started": True,
            "cleanup_boundary_calls": 1,
            "wait_calls": 1,
            "wait_ready": True,
            "wait_budget_s": 0.5,
            "verified": True,
        },
        "cleanup": {"cleanup_verified": True, "cleanup_errors": []},
    }


class ScriptedInput:
    def __init__(self, answers):
        self.answers = list(answers)
        self.prompts = []

    def __call__(self, prompt):
        self.prompts.append(prompt)
        if not self.answers:
            raise EOFError("no more scripted input")
        return self.answers.pop(0)


class FakeSelection:
    def __init__(self, session, config, serial, label):
        self.label = label
        self.selected_aep = AEP
        self.peer_reference = peer_reference(session, config, serial, AEP)
        self.expires = None
        self.confirm_calls = []
        self.used = False

    @property
    def confirm_selection(self):
        return self._confirm

    def _confirm(self, consent, serial, aep):
        self.confirm_calls.append((consent, serial, aep))
        if self.used:
            return False
        self.used = True
        return True


class FakeOperatorSelection:
    instances = []
    scan_labels = (LABEL,)

    def __init__(self, *, session, config, serial, adb_path):
        self.session = session
        self.config = config
        self.serial = serial
        self.adb_path = adb_path
        self.labels = self.scan_labels
        self.closed = False
        self.scanned = False
        self.select_calls = []
        self.selected = None
        FakeOperatorSelection.instances.append(self)

    def scan(self):
        self.scanned = True
        return self.labels

    def select(self, label, *, os_pairing_confirmed, expires):
        self.select_calls.append((label, os_pairing_confirmed, expires))
        if os_pairing_confirmed is not True:
            raise AssertionError("os confirmation was not explicit")
        selected = FakeSelection(self.session, self.config, self.serial, label)
        selected.expires = expires
        self.selected = selected
        self.closed = True
        return selected

    def close(self):
        self.closed = True


class FakeManager:
    instances = []
    wait_ready_result = True

    def __init__(self, *, adb_path, serial, windows_pid):
        self.adb_path = adb_path
        self.serial = serial
        self.windows_pid = windows_pid
        self.events = []
        self.started = False
        self.closed = False
        self.failure_reason = None
        self.healthy = False
        self.ready = False
        FakeManager.instances.append(self)

    def start(self):
        self.events.append("start")
        self.started = True
        self.healthy = True
        self.ready = True

    def wait_ready(self, timeout_s=None):
        self.events.append(("wait_ready", timeout_s))
        return self.wait_ready_result and self.started and not self.closed

    def close(self):
        self.events.append("close")
        self.closed = True
        self.ready = False
        self.healthy = False


class FakePolicy:
    instances = []

    def __init__(self, manager, *, serial, adb_path):
        self.manager = manager
        self.serial = serial
        self.adb_path = adb_path
        self.uid = "10708"
        FakePolicy.instances.append(self)


class FakeStreams:
    instances = []

    def __init__(self, *, adb_path, serial, policy):
        self.adb_path = adb_path
        self.serial = serial
        self.policy = policy
        self.events = []
        self.entered = False
        self.closed = False
        FakeStreams.instances.append(self)

    def __enter__(self):
        self.entered = True
        self.events.append("enter")
        self.manager_started_at_enter = getattr(self.policy.manager, "started", None)
        return self

    def __call__(self):
        return {}

    def close(self):
        self.closed = True
        self.events.append("close")


class FakeObserver:
    instances = []

    def __init__(self, *, adb_path, android_serial):
        self.adb_path = adb_path
        self.android_serial = android_serial
        self.closed = False
        FakeObserver.instances.append(self)

    def close(self):
        self.closed = True


class FakeLease:
    def __init__(self, approval_reference):
        self.lease_id = "lease-fixed-0001"
        self.approval_reference = approval_reference
        self.role = ROLE_ANDROID_GO
        self.stage = "B1"
        self.scope = "connection_diagnostic"
        self.consumed = False
        self.revoked = False
        self.stage_c_eligible = False
        self.issuer = "direct-lab-run"


class FakeProbe:
    def __init__(self, authorization):
        self.authorization = authorization
        self.calls = []

    def __call__(self, context=None):
        self.calls.append(context)
        return {"status": "passed", "dns": "passed", "external_tcp": "passed"}


class FakeActivityLog:
    instances = []
    start_error = None
    close_error = None

    def __init__(self):
        self.manager = None
        self.started = False
        self.closed = False
        self.start_attempts = 0
        self.close_attempts = 0
        self.events = []
        FakeActivityLog.instances.append(self)

    def start(self, manager):
        self.start_attempts += 1
        if FakeActivityLog.start_error is not None:
            raise FakeActivityLog.start_error
        self.manager = manager
        self.started = True
        self.events.append("start")
        if isinstance(getattr(manager, "events", None), list):
            manager.events.append("activity_log_start")
        return True

    def close(self):
        self.close_attempts += 1
        if FakeActivityLog.close_error is not None:
            raise FakeActivityLog.close_error
        self.closed = True
        self.events.append("close")
        if isinstance(getattr(self.manager, "events", None), list):
            self.manager.events.append("activity_log_close")


class FakeProvider:
    instances = []
    wait_ready_result = True
    report_overrides = {}

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.events = []
        self.started = False
        self.closed = False
        FakeProvider.instances.append(self)

    def start(self):
        self.events.append("start")
        self.started = True
        self.streams_entered_at_start = getattr(
            self.kwargs.get("android_reader"), "entered", None
        )
        return self

    def wait_ready(self, timeout_s=None):
        self.events.append(("wait_ready", timeout_s))
        return self.wait_ready_result

    def report(self):
        data = {
            "started": self.started,
            "closed": self.closed,
            "snapshot_fresh": True,
            "prior_snapshot_passive_fresh": True,
            "tcp_controls": {"status": "frozen"},
            "warmup_elapsed_ms": 2500,
            "min_warmup_s": 2.0,
            "callbacks": {"restoration_configured": True},
        }
        data.update(self.report_overrides)
        return data

    def close(self):
        self.events.append("close")
        self.closed = True


def reset_fakes():
    FakeOperatorSelection.instances = []
    FakeOperatorSelection.scan_labels = (LABEL,)
    FakeManager.instances = []
    FakeManager.wait_ready_result = True
    FakePolicy.instances = []
    FakeStreams.instances = []
    FakeObserver.instances = []
    FakeActivityLog.instances = []
    FakeActivityLog.start_error = None
    FakeActivityLog.close_error = None
    FakeProvider.instances = []
    FakeProvider.wait_ready_result = True
    FakeProvider.report_overrides = {}


def make_answers(ledger_path, changes=None):
    values = [
        ADB,
        SERIAL,
        APK,
        str(PID),
        str(ledger_path),
        LABEL,
        direct_lab_run.OS_CONFIRM_TOKEN,
        RADIO_REF,
        direct_lab_run.RADIO_CONFIRM_TOKEN,
        "android",
        str(PORT),
        direct_lab_run.FILE_CONFIRM_TOKEN,
        LIVENESS_REF,
        direct_lab_run.LIVENESS_CONFIRM_TOKEN,
    ]
    for index, value in (changes or {}).items():
        values[index] = value
    return values


class GatedProbeTests(unittest.TestCase):
    def test_gate_blocks_probe_until_passive_readiness_is_true(self):
        calls = []
        probe = lambda context: calls.append(context) or {"status": "passed"}
        state = {"ready": False}
        gate = direct_lab_run.GatedLivenessProbe(probe, lambda: state["ready"])
        blocked = gate({"phase": "preflight"})
        self.assertEqual(blocked["status"], "unknown")
        self.assertEqual(blocked["reason"], "passive_not_ready")
        self.assertEqual(calls, [])
        self.assertEqual(gate.blocked_calls, 1)
        self.assertEqual(gate.forwarded_calls, 0)
        state["ready"] = True
        passed = gate({"phase": "during"})
        self.assertEqual(passed["status"], "passed")
        self.assertEqual(calls, [{"phase": "during"}])
        self.assertEqual(gate.blocked_calls, 1)
        self.assertEqual(gate.forwarded_calls, 1)

    def test_truthy_non_bool_or_raising_gate_blocks(self):
        calls = []
        probe = lambda context: calls.append(context) or {"status": "passed"}
        for gate_fn in (lambda: 1, lambda: (_ for _ in ()).throw(RuntimeError("boom"))):
            gate = direct_lab_run.GatedLivenessProbe(probe, gate_fn)
            self.assertEqual(gate({"phase": "preflight"})["status"], "unknown")
            self.assertEqual(calls, [])
            self.assertEqual(gate.blocked_calls, 1)
        worker_check = mock.Mock(return_value=True)
        unarmed = direct_lab_run.GatedLivenessProbe(None, worker_check)
        self.assertEqual(unarmed({"phase": "preflight"})["status"], "unknown")
        worker_check.assert_not_called()
        self.assertEqual(calls, [])
        unarmed.arm(probe)
        self.assertEqual(unarmed({"phase": "during"})["status"], "passed")
        self.assertEqual(calls, [{"phase": "during"}])
        with self.assertRaises(direct_lab_run.LabRunError):
            unarmed.arm(probe)

    @mock.patch.object(direct_lab_run.direct_lab_focus, "windows_worker_active", return_value=True)
    def test_windows_worker_active_delegates_exact_pid(self, helper):
        self.assertTrue(direct_lab_run.windows_worker_active(42))
        helper.assert_called_once_with(42)

    def test_passive_readiness_requires_started_ready_warm_frozen_fresh_pair(self):
        manager = SimpleNamespace(
            started=True, closed=False, failure_reason=None, healthy=True, ready=True
        )
        report = {
            "started": True,
            "closed": False,
            "snapshot_fresh": True,
            "tcp_controls": {"status": "frozen"},
            "warmup_elapsed_ms": 2500,
            "min_warmup_s": 2.0,
            "callbacks": {"restoration_configured": True},
        }
        provider = SimpleNamespace(
            started=True, closed=False, report=lambda: dict(report)
        )
        self.assertTrue(direct_lab_run.passive_readiness_ok(manager, provider))
        for attr, value in (
            ("started", False),
            ("closed", True),
            ("failure_reason", "fault"),
            ("healthy", False),
            ("ready", False),
        ):
            original = getattr(manager, attr)
            setattr(manager, attr, value)
            self.assertFalse(direct_lab_run.passive_readiness_ok(manager, provider))
            setattr(manager, attr, original)
        provider.started = False
        self.assertFalse(direct_lab_run.passive_readiness_ok(manager, provider))
        provider.started = True
        for key, value in (
            ("snapshot_fresh", False),
            ("tcp_controls", {"status": "warming"}),
            ("warmup_elapsed_ms", 100),
            ("callbacks", {"restoration_configured": False}),
            ("started", False),
        ):
            original = report[key]
            report[key] = value
            self.assertFalse(direct_lab_run.passive_readiness_ok(manager, provider))
            report[key] = original
        self.assertFalse(direct_lab_run.passive_readiness_ok(manager, None))
        self.assertFalse(direct_lab_run.passive_readiness_ok(None, provider))

        def raising():
            raise RuntimeError("report failed")

        broken = SimpleNamespace(started=True, closed=False, report=raising)
        self.assertFalse(direct_lab_run.passive_readiness_ok(manager, broken))

    def test_live_gate_uses_prior_passive_freshness_while_prearm_keeps_full_freshness(self):
        manager = SimpleNamespace(
            started=True, closed=False, failure_reason=None, healthy=True, ready=True
        )
        report = {
            "started": True,
            "closed": False,
            "snapshot_fresh": False,
            "prior_snapshot_passive_fresh": True,
            "tcp_controls": {"status": "frozen"},
            "warmup_elapsed_ms": 2500,
            "min_warmup_s": 2.0,
            "callbacks": {"restoration_configured": True},
        }
        provider = SimpleNamespace(
            started=True, closed=False, report=lambda: dict(report)
        )
        calls = []
        gate = direct_lab_run.GatedLivenessProbe(
            None, lambda: direct_lab_run.live_passive_readiness_ok(manager, provider)
        )
        gate.arm(lambda context: calls.append(context) or {"status": "passed"})
        # Cached liveness timestamp can make full snapshot_fresh false while
        # passive evidence is still fresh: pre-arm must block, live gate may pass.
        self.assertFalse(direct_lab_run.passive_readiness_ok(manager, provider))
        self.assertTrue(direct_lab_run.live_passive_readiness_ok(manager, provider))
        self.assertEqual(gate({"phase": "during"})["status"], "passed")
        self.assertEqual(gate.blocked_calls, 0)
        self.assertEqual(gate.forwarded_calls, 1)
        self.assertEqual(calls, [{"phase": "during"}])

        # Full freshness alone is not enough for the passive-only live gate.
        report["snapshot_fresh"] = True
        report["prior_snapshot_passive_fresh"] = False
        self.assertTrue(direct_lab_run.passive_readiness_ok(manager, provider))
        self.assertFalse(direct_lab_run.live_passive_readiness_ok(manager, provider))
        blocked = gate({"phase": "during"})
        self.assertEqual(blocked["status"], "unknown")
        self.assertEqual(blocked["reason"], "passive_not_ready")
        self.assertEqual(gate.blocked_calls, 1)
        self.assertEqual(gate.forwarded_calls, 1)
        self.assertEqual(calls, [{"phase": "during"}])

        report["prior_snapshot_passive_fresh"] = True
        for key, value in (
            ("tcp_controls", {"status": "warming"}),
            ("warmup_elapsed_ms", 100),
            ("callbacks", {"restoration_configured": False}),
            ("started", False),
            ("prior_snapshot_passive_fresh", 1),
            ("prior_snapshot_passive_fresh", None),
        ):
            original = report[key]
            report[key] = value
            self.assertFalse(direct_lab_run.live_passive_readiness_ok(manager, provider))
            report[key] = original
        provider.started = False
        self.assertFalse(direct_lab_run.live_passive_readiness_ok(manager, provider))
        provider.started = True
        for attr, value in (("started", False), ("closed", True),
                            ("failure_reason", "fault"), ("healthy", False), ("ready", False)):
            original = getattr(manager, attr)
            setattr(manager, attr, value)
            self.assertFalse(direct_lab_run.live_passive_readiness_ok(manager, provider))
            setattr(manager, attr, original)
        self.assertFalse(direct_lab_run.live_passive_readiness_ok(manager, None))
        self.assertFalse(direct_lab_run.live_passive_readiness_ok(None, provider))

        def raising():
            raise RuntimeError("report failed")

        broken = SimpleNamespace(started=True, closed=False, report=raising)
        self.assertFalse(direct_lab_run.live_passive_readiness_ok(manager, broken))


class OperatorConsoleTests(unittest.TestCase):
    def setUp(self):
        reset_fakes()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ledger_path = Path(self.tmp.name) / "ledger.sqlite"
        direct_ledger.create(self.ledger_path)
        self.ledger_before = self.ledger_path.read_bytes()
        self.totals_before = Ledger(self.ledger_path, "B1-C").totals()

        self.outputs = []
        self.calibrated_calls = []
        self.policy_calls = []
        self.streams_calls = []
        self.observer_calls = []
        self.lease_calls = []
        self.probe_factory_calls = []
        self.probes = []
        self.trial_calls = []
        self.trial_report = good_report()
        self.trial_exc = None
        self.trial_hook = None
        self.gate_results = []
        self.worker_calls = []
        self.worker_results = None
        self.worker_hook = None
        self.script = None

        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.host = self.stack.enter_context(mock.patch.object(direct_lab_run, "WindowsDirectBridgeTransport")).return_value
        self.stack.enter_context(
            mock.patch.object(
                direct_lab_run, "calibrated_monitor", side_effect=self._calibrated
            )
        )
        self.stack.enter_context(
            mock.patch.object(direct_lab_run, "LabVpnPolicy", side_effect=self._policy)
        )
        self.stack.enter_context(
            mock.patch.object(direct_lab_run, "AppStreams", side_effect=self._streams)
        )
        self.stack.enter_context(
            mock.patch.object(
                direct_lab_run, "PhysicalRestorationObserver", side_effect=self._observer
            )
        )
        self.stack.enter_context(
            mock.patch.object(
                direct_lab_run, "PreservationLiveProvider", side_effect=self._provider
            )
        )
        self.stack.enter_context(
            mock.patch.object(direct_lab_run, "issue_role_lease", side_effect=self._lease)
        )
        self.stack.enter_context(
            mock.patch.object(
                direct_lab_run,
                "authorized_bounded_probe",
                side_effect=self._probe_factory,
            )
        )
        self.stack.enter_context(
            mock.patch.object(
                direct_lab_run, "OperatorSelection", FakeOperatorSelection
            )
        )
        self.stack.enter_context(
            mock.patch.object(
                direct_lab_run, "windows_worker_active", side_effect=self._worker
            )
        )
        self.stack.enter_context(
            mock.patch.object(direct_lab_run, "ActivityLog", FakeActivityLog)
        )
        self.stack.enter_context(
            mock.patch.object(
                direct_lab_run, "run_direct_lab_trial", side_effect=self._trial
            )
        )
        self.create_mock = self.stack.enter_context(
            mock.patch.object(
                direct_ledger, "create", side_effect=AssertionError("must not create")
            )
        )

    def _calibrated(self, **kwargs):
        self.calibrated_calls.append(kwargs)
        return FakeManager(**kwargs)

    def _policy(self, manager, *, serial, adb_path):
        self.policy_calls.append((manager, serial, adb_path))
        return FakePolicy(manager, serial=serial, adb_path=adb_path)

    def _streams(self, *, adb_path, serial, policy):
        self.streams_calls.append((adb_path, serial, policy))
        return FakeStreams(adb_path=adb_path, serial=serial, policy=policy)

    def _observer(self, *, adb_path, android_serial):
        self.observer_calls.append((adb_path, android_serial))
        return FakeObserver(adb_path=adb_path, android_serial=android_serial)

    def _lease(self, **kwargs):
        self.lease_calls.append(kwargs)
        return FakeLease(kwargs.get("approval_reference"))

    def _probe_factory(self, authorization, **kwargs):
        self.probe_factory_calls.append((authorization, kwargs))
        probe = FakeProbe(authorization)
        self.probes.append(probe)
        return probe

    def _provider(self, **kwargs):
        return FakeProvider(**kwargs)

    def _worker(self, pid, *, tracker=None):
        provider_started = bool(
            FakeProvider.instances and FakeProvider.instances[0].started
        )
        self.worker_calls.append(
            (
                pid,
                len(self.script.prompts) if self.script is not None else None,
                provider_started,
            )
        )
        if self.worker_hook is not None:
            self.worker_hook(len(self.worker_calls))
        if self.worker_results is None:
            return True
        if not self.worker_results:
            raise AssertionError("unexpected windows_worker_active call")
        value = self.worker_results.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value

    def _trial(self, **kwargs):
        self.trial_calls.append(kwargs)
        if self.trial_hook is not None:
            self.trial_hook(kwargs)
        if self.trial_exc is not None:
            raise self.trial_exc
        return self.trial_report

    def _main(self, answers):
        self.script = ScriptedInput(answers)
        self.worker_calls = []
        return direct_lab_run.main(input_fn=self.script, output_fn=self.outputs.append)

    def test_windows_go_uses_separate_approval_and_matching_ledger(self):
        answers = make_answers(self.ledger_path, {9: "windows"})
        address = "02:11:22:33:44:55"
        answers.insert(5, address)
        script = ScriptedInput(answers)
        self.trial_report.update(config="B1-D", role="windows_go")
        rc = direct_lab_run.main(script, self.outputs.append, windows_go=True)
        self.assertEqual(rc, 0, self.outputs)
        call = self.trial_calls[0]
        self.assertEqual(call["windows_go_address"], address)
        self.assertEqual(call["authorization"].role, "windows_go")
        self.assertEqual(call["ledger"].config, "B1-D")
        self.assertEqual(call["consent"].config, "B1-D")
        self.assertIn("B1-D", script.prompts[9])
        self.assertNotIn(address, str(self.outputs))
        self.assertEqual(json.loads(self.outputs[-1])["config"], "B1-D")

    def test_successful_wiring_redacted_output_and_existing_ledger(self):
        def hook(kwargs):
            self.gate_results.append(kwargs["liveness_observer"]({"phase": "preflight"}))

        self.trial_hook = hook
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 0)
        self.assertEqual(self.script.answers, [])
        self.assertEqual(len(self.script.prompts), 14)
        self.assertEqual(self.outputs[0], "Saved pairing labels (opaque): " + LABEL)
        self.assertEqual(len(self.outputs), 2)
        summary = json.loads(self.outputs[-1])
        self.assertEqual(summary["schema"], "direct-lab-run/1")
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["config"], "B1-C")
        self.assertEqual(summary["bytes"], 65536)
        self.assertEqual(summary["sender"], "android")
        self.assertTrue(summary["signatures_verified"])
        self.assertTrue(summary["direct_counters_verified"])
        self.assertTrue(summary["qualified"])
        self.assertEqual(summary["pairs"], 100)
        self.assertEqual(summary["provider_observations"], 100)
        self.assertTrue(summary["restoration_verified"])
        self.assertTrue(summary["cleanup_verified"])

        # Actual dependency wiring.
        self.assertEqual(
            self.calibrated_calls,
            [{"adb_path": ADB, "serial": SERIAL, "windows_pid": PID}],
        )
        manager = FakeManager.instances[0]
        policy = FakePolicy.instances[0]
        self.assertEqual(self.policy_calls, [(manager, SERIAL, ADB)])
        self.assertEqual(policy.manager, manager)
        self.assertEqual(self.streams_calls, [(ADB, SERIAL, policy)])
        streams = FakeStreams.instances[0]
        self.assertTrue(streams.entered)
        self.assertEqual(
            self.observer_calls, [(ADB, SERIAL)]
        )
        observer = FakeObserver.instances[0]
        self.assertEqual(self.lease_calls[0]["role"], ROLE_ANDROID_GO)
        self.assertEqual(self.lease_calls[0]["issuer"], "direct-lab-run")
        self.assertEqual(self.lease_calls[0]["approval_reference"], RADIO_REF)
        self.assertIsInstance(self.lease_calls[0]["not_after"], float)

        provider = FakeProvider.instances[0]
        self.assertIs(provider.kwargs["android_reader"], streams)
        self.assertIs(provider.kwargs["android_vpn_policy_observer"], policy)
        self.assertIs(provider.kwargs["fast_monitor"], manager)
        self.assertIs(provider.kwargs["restoration_observer"], observer)
        self.assertEqual(provider.kwargs["adb_path"], ADB)
        self.assertEqual(provider.kwargs["android_serial"], SERIAL)
        self.assertNotIn("windows_foreground_pid", provider.kwargs)
        self.assertNotIn("windows_foreground_app_path", provider.kwargs)
        self.assertEqual(provider.kwargs["authorization_id"], "lease-fixed-0001")
        self.assertIsNone(provider.kwargs.get("authorization_provider"))
        self.assertNotIn("liveness_authorization", provider.kwargs)
        gate = provider.kwargs["liveness_probe"]
        self.assertIsInstance(gate, direct_lab_run.GatedLivenessProbe)
        self.assertEqual(self.gate_results, [
            {"status": "passed", "dns": "passed", "external_tcp": "passed"}
        ])
        self.assertEqual(len(self.probes), 1)
        self.assertEqual(self.probes[0].calls, [{"phase": "preflight"}])
        self.assertEqual(gate.forwarded_calls, 1)
        self.assertEqual(gate.blocked_calls, 0)

        # Bounded probe authorization: separate ref and default durable state only.
        self.assertEqual(len(self.probe_factory_calls), 1)
        authorization, probe_kwargs = self.probe_factory_calls[0]
        self.assertIsInstance(authorization, ProbeAuthorization)
        self.assertEqual(authorization.approval_reference, LIVENESS_REF)
        self.assertIs(authorization.operator_approved, True)
        self.assertEqual(probe_kwargs, {})
        self.assertNotEqual(LIVENESS_REF, RADIO_REF)

        # Checked before prompts, after readiness pre-arm, and in the live gate.
        self.assertEqual(self.worker_calls[0], (PID, 4, False))
        self.assertEqual(self.worker_calls[1], (PID, 14, True))
        self.assertEqual(self.worker_calls[2], (PID, 14, True))
        self.assertTrue(streams.manager_started_at_enter)
        self.assertTrue(provider.streams_entered_at_start)
        self.assertIn(("wait_ready", direct_lab_run.MONITOR_READY_TIMEOUT_S), manager.events)
        self.assertIn(("wait_ready", direct_lab_run.PROVIDER_READY_TIMEOUT_S), provider.events)
        # Diagnostic activity log starts just after manager.start() and closes
        # before manager.close().
        self.assertEqual(len(FakeActivityLog.instances), 1)
        activity_log = FakeActivityLog.instances[0]
        self.assertTrue(activity_log.started)
        self.assertTrue(activity_log.closed)
        self.assertIs(activity_log.manager, manager)
        self.assertEqual(manager.events[0], "start")
        self.assertEqual(manager.events[1], "activity_log_start")
        self.assertLess(
            manager.events.index("activity_log_close"),
            manager.events.index("close"),
        )

        # Trial kwargs and separate consents.
        self.assertEqual(len(self.trial_calls), 1)
        trial_kwargs = self.trial_calls[0]
        self.assertIs(trial_kwargs["manager"], manager)
        self.assertIs(trial_kwargs["warm_windows"], self.host)
        self.host.begin_tcp_baseline.assert_called_once()
        self.host.finish_tcp_baseline.assert_called_once()
        self.assertEqual(provider.kwargs["tcp_warmup_s"], 30.0)
        self.assertIs(trial_kwargs["provider"], provider)
        self.assertIs(trial_kwargs["liveness_observer"], gate)
        self.assertIs(trial_kwargs["restoration_observer"], observer)
        self.assertEqual(trial_kwargs["adb_path"], ADB)
        self.assertEqual(trial_kwargs["serial"], SERIAL)
        self.assertEqual(trial_kwargs["lab_apk_path"], APK)
        self.assertNotIn("windows_foreground_pid", trial_kwargs)
        self.assertNotIn("windows_foreground_app_path", trial_kwargs)
        lease = trial_kwargs["lease"]
        self.assertEqual(lease.lease_id, "lease-fixed-0001")
        self.assertEqual(lease.approval_reference, RADIO_REF)
        authorization_obj = trial_kwargs["authorization"]
        self.assertEqual(authorization_obj.config, "B1-C")
        self.assertEqual(authorization_obj.role, ROLE_ANDROID_GO)
        self.assertEqual(authorization_obj.approval_reference, RADIO_REF)
        self.assertTrue(authorization_obj.connection_only)
        self.assertFalse(authorization_obj.payload_permitted)
        self.assertFalse(authorization_obj.stage_c_eligible)

        selection_run = FakeOperatorSelection.instances[0]
        selected = selection_run.selected
        self.assertIsNotNone(selected)
        self.assertEqual(selected.label, LABEL)
        self.assertEqual(selection_run.select_calls[0][0], LABEL)
        self.assertIs(selection_run.select_calls[0][1], True)
        self.assertIsInstance(selection_run.select_calls[0][2], float)
        self.assertEqual(trial_kwargs["windows_peer_id"], AEP)

        consent = trial_kwargs["consent"]
        self.assertIsInstance(consent, FileConsent)
        self.assertEqual(consent.config, "B1-C")
        self.assertEqual(consent.size, 65536)
        self.assertEqual(consent.sender, "android")
        self.assertEqual(consent.port, PORT)
        self.assertEqual(consent.expires, selected.expires)
        self.assertEqual(consent.peer_reference, selected.peer_reference)
        self.assertEqual(len(consent.session), 32)
        self.assertRegex(consent.session, r"^[0-9a-f]{32}$")
        self.assertNotEqual(consent.session, "0" * 32)
        confirm = trial_kwargs["confirm_selection"]
        self.assertTrue(callable(confirm))
        self.assertIs(confirm(consent, SERIAL, AEP), True)
        self.assertIs(confirm(consent, SERIAL, AEP), False)
        self.assertEqual(len(selected.confirm_calls), 2)

        ledger = trial_kwargs["ledger"]
        self.assertIsInstance(ledger, Ledger)
        self.assertEqual(ledger.config, "B1-C")
        self.assertEqual(Path(ledger.path), self.ledger_path.resolve())

        # Ledger is existing-only: never created/reset and unchanged after run.
        self.create_mock.assert_not_called()
        self.assertEqual(self.ledger_path.read_bytes(), self.ledger_before)
        self.assertEqual(Ledger(self.ledger_path, "B1-C").totals(), self.totals_before)
        self.assertTrue(self.ledger_path.is_file())

        # Cleanup closes all resources.
        self.assertTrue(provider.closed)
        self.assertTrue(manager.closed)
        self.assertTrue(observer.closed)
        self.assertTrue(streams.closed)

        # No secrets or addresses in output.
        text = "\n".join(self.outputs)
        for secret in (
            SERIAL,
            RADIO_REF,
            LIVENESS_REF,
            AEP,
            consent.session,
            consent.peer_reference,
            str(self.ledger_path),
            ADB,
            APK,
            str(PID),
        ):
            self.assertNotIn(secret, text)
        self.assertIsNone(re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))
        self.assertNotIn(SESSION, text)

    def test_explicit_label_and_independent_os_confirmation_never_auto_approved(self):
        # Even with one label, omitting input fails closed without selecting.
        rc = self._main(make_answers(self.ledger_path)[:5])
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR input_closed")
        run = FakeOperatorSelection.instances[0]
        self.assertTrue(run.scanned)
        self.assertEqual(run.select_calls, [])
        self.assertTrue(run.closed)
        self.assertEqual(self.calibrated_calls, [])

        for index, value, code in (
            (5, "", "label_required"),
            (5, "ffffffffffffffff", "label_not_offered"),
            (6, "", "os_pairing_not_confirmed"),
            (6, "yes", "os_pairing_not_confirmed"),
        ):
            with self.subTest(index=index, value=value):
                reset_fakes()
                self.outputs = []
                self.calibrated_calls = []
                self.trial_calls = []
                rc = self._main(make_answers(self.ledger_path, {index: value}))
                self.assertEqual(rc, 1)
                self.assertEqual(self.outputs[-1], "ERROR " + code)
                run = FakeOperatorSelection.instances[0]
                self.assertEqual(run.select_calls, [])
                self.assertTrue(run.closed)
                self.assertEqual(self.calibrated_calls, [])
                self.assertEqual(self.trial_calls, [])

    def test_radio_file_and_liveness_consents_are_separate_and_never_auto(self):
        for index, value, code in (
            (8, "", "radio_not_confirmed"),
            (8, "yes", "radio_not_confirmed"),
            (11, "", "file_not_confirmed"),
            (11, "yes", "file_not_confirmed"),
            (13, "", "liveness_not_confirmed"),
            (13, "yes", "liveness_not_confirmed"),
            (12, RADIO_REF, "liveness_reference_invalid"),
        ):
            with self.subTest(index=index, value=value):
                reset_fakes()
                self.outputs = []
                self.calibrated_calls = []
                self.trial_calls = []
                self.probe_factory_calls = []
                rc = self._main(make_answers(self.ledger_path, {index: value}))
                self.assertEqual(rc, 1)
                self.assertEqual(self.outputs[-1], "ERROR " + code)
                self.assertEqual(self.calibrated_calls, [])
                self.assertEqual(self.trial_calls, [])
                self.assertEqual(self.probe_factory_calls, [])
                self.assertEqual(self.lease_calls, [])
                self.assertEqual(self.create_mock.call_count, 0)

    def test_missing_or_invalid_ledger_fails_without_creating_or_resetting(self):
        missing = Path(self.tmp.name) / "missing.sqlite"
        rc = self._main(make_answers(missing))
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR ledger_missing")
        self.assertFalse(missing.exists())
        self.create_mock.assert_not_called()
        self.assertEqual(self.calibrated_calls, [])

        broken = Path(self.tmp.name) / "broken.sqlite"
        broken.write_bytes(b"not a ledger")
        broken_before = broken.read_bytes()
        rc = self._main(make_answers(broken))
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR ledger_unavailable")
        self.assertEqual(broken.read_bytes(), broken_before)
        self.create_mock.assert_not_called()

        # Existing ledger remains untouched by a successful console flow.
        self.assertEqual(Ledger(self.ledger_path, "B1-C").totals(), self.totals_before)

    def test_no_foreground_prompt_or_handoff_output(self):
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.outputs), 2)
        self.assertEqual(self.outputs[0], "Saved pairing labels (opaque): " + LABEL)
        self.assertEqual(json.loads(self.outputs[1])["schema"], direct_lab_run.SCHEMA)
        text = "\n".join(self.outputs).lower()
        for forbidden in ("foreground", "in front", "focus", "window"):
            self.assertNotIn(forbidden, text)
        for line in self.script.prompts:
            self.assertNotIn("foreground", line.lower())
            self.assertNotIn("front", line.lower())
        self.assertEqual(self.calibrated_calls[0]["windows_pid"], PID)

    def test_windows_lab_not_armed_before_authorization_prompts_blocks_run(self):
        self.worker_results = [False]
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs, ["ERROR windows_worker_unverified"])
        self.assertEqual(self.worker_calls, [(PID, 4, False)])
        self.assertEqual(FakeActivityLog.instances, [])
        self.assertEqual(len(self.script.prompts), 4)
        joined_prompts = "\n".join(self.script.prompts)
        for forbidden in (
            direct_lab_run.OS_CONFIRM_TOKEN,
            direct_lab_run.RADIO_CONFIRM_TOKEN,
            direct_lab_run.FILE_CONFIRM_TOKEN,
            direct_lab_run.LIVENESS_CONFIRM_TOKEN,
            "approval reference",
        ):
            self.assertNotIn(forbidden, joined_prompts)
        self.assertEqual(FakeOperatorSelection.instances, [])
        self.assertEqual(self.calibrated_calls, [])
        self.assertEqual(self.policy_calls, [])
        self.assertEqual(self.streams_calls, [])
        self.assertEqual(self.observer_calls, [])
        self.assertEqual(self.lease_calls, [])
        self.assertEqual(self.probe_factory_calls, [])
        self.assertEqual(self.trial_calls, [])
        self.assertEqual(self.ledger_path.read_bytes(), self.ledger_before)
        self.assertEqual(self.create_mock.call_count, 0)

    def test_windows_lab_not_armed_after_warmth_blocks_probe_and_trial(self):
        self.worker_results = [True, False]
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR windows_worker_unverified")
        self.assertEqual(self.worker_calls, [(PID, 4, False), (PID, 14, True)])
        self.assertEqual(len(self.calibrated_calls), 1)
        self.assertEqual(len(self.policy_calls), 1)
        self.assertEqual(len(self.streams_calls), 1)
        self.assertEqual(len(self.observer_calls), 1)
        self.assertTrue(FakeProvider.instances[0].started)
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeManager.instances[0].closed)
        self.assertTrue(FakeStreams.instances[0].closed)
        self.assertTrue(FakeObserver.instances[0].closed)
        self.assertEqual(self.host.begin_tcp_baseline.call_count, 1)
        self.assertEqual(self.host.finish_tcp_baseline.call_count, 1)
        self.assertEqual(self.probe_factory_calls, [])
        self.assertEqual(self.probes, [])
        self.assertEqual(self.trial_calls, [])
        self.assertEqual(self.ledger_path.read_bytes(), self.ledger_before)
        # Diagnostic logging ran and closed but did not authorize the trial.
        self.assertEqual(len(FakeActivityLog.instances), 1)
        self.assertTrue(FakeActivityLog.instances[0].started)
        self.assertTrue(FakeActivityLog.instances[0].closed)

    def test_truthy_or_raising_arm_precheck_fails_closed(self):
        for value in (1, "yes", None, RuntimeError("probe failed")):
            with self.subTest(value=value):
                reset_fakes()
                self.outputs = []
                self.calibrated_calls = []
                self.policy_calls = []
                self.streams_calls = []
                self.observer_calls = []
                self.lease_calls = []
                self.probe_factory_calls = []
                self.probes = []
                self.trial_calls = []
                self.script = None
                self.worker_results = [value]
                rc = self._main(make_answers(self.ledger_path))
                self.assertEqual(rc, 1)
                self.assertEqual(self.outputs, ["ERROR windows_worker_unverified"])
                self.assertEqual(self.worker_calls, [(PID, 4, False)])
                self.assertEqual(len(self.script.prompts), 4)
                self.assertEqual(FakeOperatorSelection.instances, [])
                self.assertEqual(self.calibrated_calls, [])
                self.assertEqual(self.lease_calls, [])
                self.assertEqual(self.probe_factory_calls, [])
                self.assertEqual(self.trial_calls, [])
                self.assertEqual(self.ledger_path.read_bytes(), self.ledger_before)

    def test_second_arm_precheck_truthy_or_raising_still_blocks_probe(self):
        for value in (1, "yes", None, RuntimeError("probe failed")):
            with self.subTest(value=value):
                reset_fakes()
                self.outputs = []
                self.calibrated_calls = []
                self.policy_calls = []
                self.streams_calls = []
                self.observer_calls = []
                self.lease_calls = []
                self.probe_factory_calls = []
                self.probes = []
                self.trial_calls = []
                self.script = None
                self.worker_results = [True, value]
                rc = self._main(make_answers(self.ledger_path))
                self.assertEqual(rc, 1)
                self.assertEqual(self.outputs[-1], "ERROR windows_worker_unverified")
                self.assertEqual(self.worker_calls, [(PID, 4, False), (PID, 14, True)])
                self.assertEqual(self.probe_factory_calls, [])
                self.assertEqual(self.probes, [])
                self.assertEqual(self.trial_calls, [])
                self.assertTrue(FakeProvider.instances[0].closed)
                self.assertTrue(FakeManager.instances[0].closed)
                self.assertTrue(FakeStreams.instances[0].closed)
                self.assertTrue(FakeObserver.instances[0].closed)
                self.assertTrue(FakeActivityLog.instances[0].closed)

    def test_guidance_and_launcher_do_not_consume_each_others_heartbeat(self):
        live = direct_lab_run.direct_lab_focus.WindowsWorkerTracker()
        identity = (PID, "worker", 1)
        seq = [17]
        self.assertTrue(live.check(identity, seq[0]))

        def check(pid, *, tracker=None):
            self.assertEqual(pid, PID)
            return (tracker or live).check(identity, seq[0])

        def trial(kwargs):
            gate = kwargs["liveness_observer"]
            self.assertEqual(gate({})["status"], "passed")
            self.assertEqual(gate({})["status"], "unknown")

        self.trial_hook = trial
        original = self._worker
        def observe(pid, *, tracker=None):
            original(pid, tracker=tracker)
            if len(self.worker_calls) == 2:
                seq[0] += 1
            return check(pid, tracker=tracker)

        with mock.patch.object(direct_lab_run, "windows_worker_active", side_effect=observe):
            self.assertEqual(self._main(make_answers(self.ledger_path)), 0, self.outputs)
        self.assertEqual(len(self.probes[0].calls), 1)

    def test_live_gated_liveness_requires_worker_active_on_every_call(self):
        gate_results = []

        def hook(kwargs):
            gate = kwargs["liveness_observer"]
            gate_results.append(gate({"phase": "preflight"}))
            gate_results.append(gate({"phase": "during"}))
            gate_results.append(gate({"phase": "during"}))

        self.trial_hook = hook
        self.worker_results = [True, True, True, False, True]
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 0)
        self.assertEqual(
            [item["status"] for item in gate_results],
            ["passed", "unknown", "passed"],
        )
        # Pre-prompt, pre-arm, then one live check for each gated callback.
        self.assertEqual(
            self.worker_calls,
            [(PID, 4, False), (PID, 14, True), (PID, 14, True),
             (PID, 14, True), (PID, 14, True)],
        )
        self.assertEqual(len(self.probes), 1)
        self.assertEqual(len(self.probes[0].calls), 2)
        self.assertEqual(self.probe_factory_calls[0][1], {})
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeManager.instances[0].closed)
        self.assertTrue(FakeActivityLog.instances[0].closed)

    def test_live_gate_truthy_raising_worker_never_authorizes_probe(self):
        for value in (1, "yes", None, RuntimeError("worker probe failed")):
            with self.subTest(value=value):
                reset_fakes()
                self.outputs = []
                self.calibrated_calls = []
                self.trial_calls = []
                self.probe_factory_calls = []
                self.probes = []
                self.worker_calls = []
                self.trial_hook = None
                self.script = None
                self.worker_results = [True, True, value]
                gate_result = []

                def hook(kwargs):
                    gate_result.append(
                        kwargs["liveness_observer"]({"phase": "preflight"})
                    )

                self.trial_hook = hook
                rc = self._main(make_answers(self.ledger_path))
                self.assertEqual(rc, 0)
                self.assertEqual(gate_result[0]["status"], "unknown")
                self.assertEqual(gate_result[0]["reason"], "passive_not_ready")
                self.assertEqual(len(self.probes), 1)
                self.assertEqual(self.probes[0].calls, [])
                self.assertEqual(len(self.worker_calls), 3)
                self.assertTrue(FakeProvider.instances[0].closed)
                self.assertTrue(FakeManager.instances[0].closed)
                self.assertTrue(FakeActivityLog.instances[0].closed)

    def test_readiness_loss_during_worker_check_blocks_probe(self):
        def lose_readiness(call_number):
            if call_number == 2:
                FakeProvider.report_overrides = {"snapshot_fresh": False}

        self.worker_hook = lose_readiness
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR passive_readiness_unverified")
        self.assertEqual(self.worker_calls, [(PID, 4, False), (PID, 14, True)])
        self.assertEqual(len(self.calibrated_calls), 1)
        self.assertTrue(FakeProvider.instances[0].started)
        self.assertEqual(self.probe_factory_calls, [])
        self.assertEqual(self.probes, [])
        self.assertEqual(self.trial_calls, [])
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeManager.instances[0].closed)
        self.assertTrue(FakeStreams.instances[0].closed)
        self.assertTrue(FakeObserver.instances[0].closed)
        self.assertEqual(self.ledger_path.read_bytes(), self.ledger_before)

    def test_provider_not_ready_fails_closed_and_cleans_up(self):
        FakeProvider.wait_ready_result = False
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR provider_not_ready")
        self.assertEqual(self.trial_calls, [])
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeManager.instances[0].closed)
        self.assertTrue(FakeObserver.instances[0].closed)
        self.assertTrue(FakeStreams.instances[0].closed)

    def test_passive_readiness_unverified_blocks_trial(self):
        FakeProvider.report_overrides = {"snapshot_fresh": False}
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR passive_readiness_unverified")
        self.assertEqual(self.trial_calls, [])
        self.assertEqual(self.probes, [])
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeStreams.instances[0].closed)

    def test_trial_failure_reports_fixed_code_without_secrets(self):
        self.trial_exc = direct_lab_trial.LabTrialError(
            "qualification_failed:not_qualified"
        )
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 1)
        self.assertEqual(
            self.outputs[-1], "ERROR qualification_failed:not_qualified"
        )
        text = "\n".join(self.outputs)
        for secret in (SERIAL, RADIO_REF, LIVENESS_REF, AEP, ADB, APK):
            self.assertNotIn(secret, text)
        self.assertTrue(FakeStreams.instances[0].closed)
        self.assertTrue(FakeProvider.instances[0].closed)

    def test_activity_log_failures_never_affect_verification_or_authorize(self):
        FakeActivityLog.start_error = RuntimeError("log start failed")
        FakeActivityLog.close_error = RuntimeError("log close failed")
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.outputs), 2)
        self.assertTrue(json.loads(self.outputs[-1])["ok"])
        self.assertEqual(len(FakeActivityLog.instances), 1)
        log = FakeActivityLog.instances[0]
        self.assertEqual(log.start_attempts, 1)
        self.assertEqual(log.close_attempts, 1)
        self.assertFalse(log.started)
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeManager.instances[0].closed)
        self.assertTrue(FakeStreams.instances[0].closed)
        self.assertTrue(FakeObserver.instances[0].closed)
        self.assertEqual(self.ledger_path.read_bytes(), self.ledger_before)

        # Construction failure is also swallowed and grants nothing.
        reset_fakes()
        self.outputs = []
        self.calibrated_calls = []
        self.trial_calls = []
        self.probe_factory_calls = []
        self.script = None
        with mock.patch.object(
            direct_lab_run, "ActivityLog", side_effect=RuntimeError("log ctor failed")
        ):
            rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(self.outputs[-1])["ok"])
        self.assertTrue(FakeManager.instances[0].closed)

    def test_activity_log_close_runs_before_manager_on_trial_failure(self):
        self.trial_exc = direct_lab_trial.LabTrialError(
            "qualification_failed:not_qualified"
        )
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 1)
        self.assertEqual(
            self.outputs[-1], "ERROR qualification_failed:not_qualified"
        )
        log = FakeActivityLog.instances[0]
        self.assertTrue(log.started)
        self.assertTrue(log.closed)
        manager = FakeManager.instances[0]
        self.assertTrue(manager.closed)
        self.assertLess(
            manager.events.index("activity_log_close"),
            manager.events.index("close"),
        )
        self.assertLess(
            manager.events.index("start"),
            manager.events.index("activity_log_start"),
        )
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeStreams.instances[0].closed)
        self.assertTrue(FakeObserver.instances[0].closed)

    def test_invalid_inputs_fail_closed_before_device_setup(self):
        for index, value, code in (
            (1, "wireless:5555", "android_usb_serial_invalid"),
            (2, "/sdcard/base.apk", "android_lab_apk_path_invalid"),
            (3, "0", "windows_pid_invalid"),
            (3, "abc", "windows_pid_invalid"),
            (9, "both", "sender_invalid"),
            (10, "80", "port_invalid"),
            (10, "45001", "port_invalid"),
            (10, "70000", "port_invalid"),
            (10, "45a00", "port_invalid"),
        ):
            with self.subTest(index=index, value=value):
                reset_fakes()
                self.outputs = []
                self.calibrated_calls = []
                rc = self._main(make_answers(self.ledger_path, {index: value}))
                self.assertEqual(rc, 1)
                self.assertEqual(self.outputs[-1], "ERROR " + code)
                self.assertEqual(self.calibrated_calls, [])
                self.assertEqual(self.trial_calls, [])

    def test_selection_with_no_saved_pairing_fails_closed(self):
        FakeOperatorSelection.scan_labels = ()
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR no_saved_pairing")
        self.assertTrue(FakeOperatorSelection.instances[0].closed)
        self.assertEqual(FakeOperatorSelection.instances[0].select_calls, [])


    # -- selected mode -----------------------------------------------------

    def _write_selection_raw(self, text):
        path = Path(self.tmp.name) / "FastShare" / "direct-bridge" / "selection.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def _write_selection(
        self, *, name="Report Notes.txt", size=12345, sha256="a" * 64, version=1
    ):
        metadata = {
            "version": version,
            "bytes": size,
            "name_hex": name.encode("ascii").hex(),
            "sha256": sha256,
        }
        return self._write_selection_raw(json.dumps(metadata))

    def _selected_answers(self, *, sender="windows", ledger_path=None, changes=None):
        merged = dict(changes or {})
        merged.setdefault(9, sender)
        merged.setdefault(11, direct_lab_run.FILE_SELECTED_CONFIRM_TOKEN)
        return make_answers(ledger_path or self.ledger_path, merged)

    def _main_selected(self, answers):
        self.script = ScriptedInput(answers)
        self.worker_calls = []
        return direct_lab_run.main(
            input_fn=self.script, output_fn=self.outputs.append, selected=True
        )

    def _selected_report(self, size, sender):
        report = copy.deepcopy(good_report())
        report["transfer"]["bytes"] = size
        report["transfer"]["sender"] = sender
        self.trial_report = report
        return report

    def test_selected_windows_flow_reads_fixed_metadata_and_summary(self):
        self._write_selection(name="Report Notes.txt", size=12345, sha256="a" * 64)
        self._selected_report(12345, "windows")
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}), mock.patch.object(
            direct_selected,
            "read_selected_file",
            wraps=direct_selected.read_selected_file,
        ) as reader:
            rc = self._main_selected(self._selected_answers(sender="windows"))
        self.assertEqual(rc, 0)
        self.assertEqual(reader.call_count, 2)
        for call in reader.call_args_list:
            self.assertEqual(call.args, ("windows",))
            self.assertEqual(
                call.kwargs, {"adb_path": ADB, "serial": SERIAL}
            )
        self.assertEqual(self.script.answers, [])
        self.assertEqual(len(self.script.prompts), 14)
        self.assertEqual(
            self.script.prompts[9],
            "Selected file sender (android or windows): ",
        )
        prompt = self.script.prompts[11]
        self.assertTrue(
            prompt.startswith(
                "Type " + direct_lab_run.FILE_SELECTED_CONFIRM_TOKEN + " to "
            )
        )
        self.assertIn("Report Notes.txt", prompt)
        self.assertIn("12345", prompt)
        self.assertIn("a" * 64, prompt)

        self.assertEqual(len(self.trial_calls), 1)
        consent = self.trial_calls[0]["consent"]
        self.assertIsInstance(consent, FileConsent)
        self.assertEqual(consent.size, 12345)
        self.assertEqual(consent.sender, "windows")
        self.assertEqual(consent.name_hex, "Report Notes.txt".encode("ascii").hex())
        self.assertEqual(consent.sha256, "a" * 64)
        provider = FakeProvider.instances[0]
        self.assertEqual(provider.kwargs["tcp_warmup_s"], 30.0)
        self.assertEqual(len(self.probe_factory_calls), 1)
        self.assertEqual(self.probe_factory_calls[0][1], {})
        self.assertEqual(len(self.probes), 1)

        summary = json.loads(self.outputs[-1])
        self.assertEqual(summary["bytes"], 12345)
        self.assertEqual(summary["sender"], "windows")
        self.assertEqual(
            set(summary),
            {
                "schema", "ok", "config", "role", "bytes", "sender",
                "signatures_verified", "direct_counters_verified",
                "sustained_benchmark", "qualified", "pairs",
                "provider_observations", "p99_ms", "max_ms",
                "max_collection_ms", "restoration_verified",
                "cleanup_verified",
            },
        )
        text = "\n".join(self.outputs)
        for secret in (
            ADB, APK, SERIAL, RADIO_REF, LIVENESS_REF, AEP,
            str(self.ledger_path), self.tmp.name, "Report Notes.txt",
            "a" * 64,
        ):
            self.assertNotIn(secret, text)
        self.assertEqual(self.ledger_path.read_bytes(), self.ledger_before)
        self.assertEqual(Ledger(self.ledger_path, "B1-C").totals(), self.totals_before)
        self.assertTrue(provider.closed)
        self.assertTrue(FakeManager.instances[0].closed)

    def test_selected_android_uses_exact_adb_command_and_no_local_file(self):
        raw = json.dumps(
            {
                "version": 1,
                "bytes": 777,
                "name_hex": "x.txt".encode("ascii").hex(),
                "sha256": "b" * 64,
            }
        ).encode("utf-8")
        calls = []

        def runner(argv, timeout):
            calls.append((argv, timeout))
            return SimpleNamespace(returncode=0, stdout=raw)

        self._selected_report(777, "android")
        with mock.patch.object(direct_selected, "_run_bounded_adb", side_effect=runner):
            rc = self._main_selected(self._selected_answers(sender="android"))
        self.assertEqual(rc, 0)
        expected = [
            ADB, "-d", "-s", SERIAL, "shell", "run-as",
            "com.fastshare.app.directlab", "cat",
            "files/direct-bridge/selection.json",
        ]
        self.assertEqual(len(calls), 2)
        for argv, timeout in calls:
            self.assertEqual(argv, expected)
            self.assertEqual(timeout, direct_selected.READ_TIMEOUT_S)
        self.assertEqual(
            self.script.prompts[9],
            "Selected file sender (android or windows): ",
        )
        consent = self.trial_calls[0]["consent"]
        self.assertEqual(consent.size, 777)
        self.assertEqual(consent.sender, "android")
        self.assertEqual(consent.name_hex, "x.txt".encode("ascii").hex())
        self.assertEqual(consent.sha256, "b" * 64)
        summary = json.loads(self.outputs[-1])
        self.assertEqual(summary["bytes"], 777)
        self.assertEqual(summary["sender"], "android")

    def test_selected_invalid_metadata_fails_before_monitors(self):
        valid_name_hex = "Report Notes.txt".encode("ascii").hex()

        def document(**overrides):
            data = {
                "version": 1,
                "bytes": 10,
                "name_hex": valid_name_hex,
                "sha256": "c" * 64,
            }
            data.update(overrides)
            return json.dumps(data)

        duplicate = (
            '{"version":1,"bytes":10,"name_hex":"'
            + valid_name_hex
            + '","sha256":"'
            + "c" * 64
            + '","bytes":10}'
        )
        cases = [
            ("missing", None, "selection_missing"),
            ("malformed", "{", "selection_invalid"),
            ("duplicate", duplicate, "selection_invalid"),
            ("version", document(version=2), "selection_version_invalid"),
            ("zero", document(bytes=0), "selection_size_invalid"),
            ("over_cap", document(bytes=direct_ledger.CAP + 1), "selection_size_invalid"),
            (
                "reserved",
                document(name_hex="CON.txt".encode("ascii").hex()),
                "selection_name_invalid",
            ),
            (
                "fixture",
                document(name_hex="direct-test.bin".encode("ascii").hex()),
                "selection_name_invalid",
            ),
            (
                "traversal",
                document(name_hex="../x.txt".encode("ascii").hex()),
                "selection_name_invalid",
            ),
            ("digest", document(sha256="C" * 64), "selection_digest_invalid"),
        ]
        path = Path(self.tmp.name) / "FastShare" / "direct-bridge" / "selection.json"
        for label, text, code in cases:
            with self.subTest(label=label):
                reset_fakes()
                self.outputs = []
                self.calibrated_calls = []
                self.trial_calls = []
                self.probe_factory_calls = []
                self.script = None
                if text is None:
                    if path.exists():
                        path.unlink()
                else:
                    self._write_selection_raw(text)
                with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}):
                    rc = self._main_selected(self._selected_answers())
                self.assertEqual(rc, 1)
                self.assertEqual(self.outputs[-1], "ERROR " + code)
                self.assertEqual(self.calibrated_calls, [])
                self.assertEqual(self.trial_calls, [])
                self.assertEqual(self.probe_factory_calls, [])
                self.create_mock.assert_not_called()

    def test_selected_file_approval_is_separate_and_never_auto(self):
        self._write_selection()
        for value in ("", "yes", direct_lab_run.FILE_CONFIRM_TOKEN):
            with self.subTest(value=value):
                reset_fakes()
                self.outputs = []
                self.calibrated_calls = []
                self.trial_calls = []
                self.probe_factory_calls = []
                self.script = None
                with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}):
                    rc = self._main_selected(self._selected_answers(changes={11: value}))
                self.assertEqual(rc, 1)
                self.assertEqual(self.outputs[-1], "ERROR file_not_confirmed")
                self.assertEqual(self.calibrated_calls, [])
                self.assertEqual(self.trial_calls, [])
                self.assertEqual(self.probe_factory_calls, [])
                prompt = self.script.prompts[11]
                self.assertTrue(
                    prompt.startswith(
                        "Type " + direct_lab_run.FILE_SELECTED_CONFIRM_TOKEN + " to "
                    )
                )
                self.assertIn("Report Notes.txt", prompt)
                self.assertIn("12345", prompt)
                self.assertIn("a" * 64, prompt)

    def test_selected_remaining_ledger_budget_is_enforced_before_monitors(self):
        self._write_selection(size=101)
        Ledger(self.ledger_path, "B1-C").reserve_send(
            "android_to_windows", direct_ledger.CAP - 100
        )
        before = self.ledger_path.read_bytes()
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}):
            rc = self._main_selected(self._selected_answers())
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR selection_budget_exceeded")
        self.assertEqual(self.calibrated_calls, [])
        self.assertEqual(self.trial_calls, [])
        self.assertEqual(self.probe_factory_calls, [])
        self.assertEqual(self.ledger_path.read_bytes(), before)
        self.assertEqual(
            Ledger(self.ledger_path, "B1-C").totals(),
            (direct_ledger.CAP - 100, 0),
        )

    def test_selected_exact_remaining_budget_and_exhausted_budget(self):
        second = Path(self.tmp.name) / "ledger-second.sqlite"
        REAL_LEDGER_CREATE(second)
        Ledger(second, "B1-C").reserve_send(
            "windows_to_android", direct_ledger.CAP - 100
        )
        self._write_selection(size=100, sha256="d" * 64)
        self._selected_report(100, "windows")
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}):
            rc = self._main_selected(
                self._selected_answers(sender="windows", ledger_path=second)
            )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(self.outputs[-1])["bytes"], 100)

        reset_fakes()
        self.outputs = []
        self.calibrated_calls = []
        self.trial_calls = []
        self.probe_factory_calls = []
        self.script = None
        third = Path(self.tmp.name) / "ledger-third.sqlite"
        REAL_LEDGER_CREATE(third)
        Ledger(third, "B1-C").reserve_send("android_to_windows", direct_ledger.CAP)
        self._write_selection(size=1, sha256="e" * 64)
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}):
            rc = self._main_selected(
                self._selected_answers(sender="windows", ledger_path=third)
            )
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR selection_budget_exceeded")
        self.assertEqual(self.calibrated_calls, [])
        self.assertEqual(self.trial_calls, [])
        self.assertEqual(self.probe_factory_calls, [])

    def test_selected_metadata_rechecked_before_arming_probe_no_downgrade(self):
        self._write_selection(name="Report Notes.txt", size=12345, sha256="a" * 64)
        original = direct_selected.read_selected_file
        observed = []

        def changing(*args, **kwargs):
            result = original(*args, **kwargs)
            observed.append(result)
            if len(observed) == 1:
                self._write_selection(
                    name="Report Notes.txt", size=10, sha256="b" * 64
                )
            return result

        with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}), mock.patch.object(
            direct_selected, "read_selected_file", side_effect=changing
        ):
            rc = self._main_selected(self._selected_answers())
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR selection_changed")
        self.assertEqual(len(observed), 2)
        self.assertEqual(observed[0].size, 12345)
        self.assertEqual(observed[1].size, 10)
        self.assertEqual(len(self.calibrated_calls), 1)
        self.assertEqual(self.probe_factory_calls, [])
        self.assertEqual(self.probes, [])
        self.assertEqual(self.trial_calls, [])
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeManager.instances[0].closed)
        self.assertTrue(FakeStreams.instances[0].closed)
        self.assertTrue(FakeObserver.instances[0].closed)
        text = "\n".join(self.outputs)
        self.assertNotIn("a" * 64, text)
        self.assertNotIn("b" * 64, text)

    def test_selected_metadata_disappearing_on_recheck_blocks_probe(self):
        path = self._write_selection()
        original = direct_selected.read_selected_file
        observed = []

        def removing(*args, **kwargs):
            result = original(*args, **kwargs)
            observed.append(result)
            if len(observed) == 1:
                path.unlink()
            return result

        with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}), mock.patch.object(
            direct_selected, "read_selected_file", side_effect=removing
        ):
            rc = self._main_selected(self._selected_answers())
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR selection_missing")
        self.assertEqual(len(observed), 1)
        self.assertEqual(self.probe_factory_calls, [])
        self.assertEqual(self.probes, [])
        self.assertEqual(self.trial_calls, [])
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeStreams.instances[0].closed)

    def test_selected_summary_requires_exact_approved_size(self):
        self._write_selection(size=12345)
        self._selected_report(12344, "windows")
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}):
            rc = self._main_selected(self._selected_answers())
        self.assertEqual(rc, 1)
        self.assertEqual(self.outputs[-1], "ERROR report_invalid")
        self.assertTrue(FakeProvider.instances[0].closed)
        self.assertTrue(FakeStreams.instances[0].closed)

    def test_generated_file_prompt_text_is_unchanged(self):
        rc = self._main(make_answers(self.ledger_path))
        self.assertEqual(rc, 0)
        self.assertEqual(
            self.script.prompts[9],
            "Generated file sender (android or windows): ",
        )
        self.assertEqual(
            self.script.prompts[11],
            "Type FILE-65536 to consent to one generated 65536-byte "
            "direct-test.bin transfer: ",
        )

    def test_run_selected_returns_report_directly(self):
        self._write_selection(size=222, sha256="f" * 64)
        report = self._selected_report(222, "windows")
        self.script = ScriptedInput(self._selected_answers())
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name}):
            result = direct_lab_run.run(
                input_fn=self.script,
                output_fn=self.outputs.append,
                selected=True,
            )
        self.assertIs(result, report)
        self.assertEqual(self.trial_calls[0]["consent"].size, 222)
        self.assertEqual(self.trial_calls[0]["consent"].sha256, "f" * 64)
        self.assertEqual(
            self.outputs,
            ["Saved pairing labels (opaque): " + LABEL],
        )

    def test_cli_selected_flag_parsing(self):
        self.assertIs(direct_lab_run._cli_selected([]), False)
        self.assertIs(direct_lab_run._cli_selected(["--selected"]), True)
        for argv in (["--other"], ["--selected", "x"], ["x", "--selected"]):
            with self.assertRaises(direct_lab_run.LabRunError) as ctx:
                direct_lab_run._cli_selected(argv)
            self.assertEqual(ctx.exception.code, "cli_arguments_invalid")


if __name__ == "__main__":
    unittest.main()
