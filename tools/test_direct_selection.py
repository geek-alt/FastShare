"""Offline tests for read-only operator selection. No device, WinRT or radio commands."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import direct_bridge as db
import direct_file_live as live
import direct_selection as ds
import test_direct_bridge as fixture
from direct_file_session import FileConsent, Stop
from direct_ledger import Ledger, create

HERE = Path(__file__).resolve().parent
PS1 = HERE / "direct-selection-aeps.ps1"
SERIAL = "R58M12ABCDE"
OTHER_SERIAL = "R58M12ABCDX"
SESSION = "0123456789abcdef0123456789abcdef"
OTHER_SESSION = "fedcba9876543210fedcba9876543210"
CONFIG = "B1-A"
ADB = "adb"
AEP1 = "WiFiDirect#AA:BB:CC:DD:EE:01"
AEP2 = "WiFiDirect#AA:BB:CC:DD:EE:02"
OTHER_AEP = "WiFiDirect#11:22:33:44:55:66"
NONCE = bytes(range(32))
NOW = 1000.0
EXPIRES = 1120.0


def rec(aep=AEP1, **overrides):
    record = {
        "id": aep,
        "query_paired": True,
        "query_kind": True,
        "recheck_id": aep,
        "recheck_paired": True,
        "recheck_kind": True,
    }
    record.update(overrides)
    return record


class Clock:
    def __init__(self, now=NOW):
        self.now = float(now)

    def __call__(self):
        return self.now


class Adb:
    def __init__(self, stdout=None, returncode=0, error=None, result=None):
        self.stdout = stdout
        self.returncode = returncode
        self.error = error
        self.result = result
        self.calls = []

    def __call__(self, argv, timeout):
        self.calls.append((list(argv), timeout))
        if self.error is not None:
            raise self.error
        if self.result is not None:
            return self.result
        stdout = self.stdout if self.stdout is not None else SERIAL + "\n"
        return SimpleNamespace(returncode=self.returncode, stdout=stdout, stderr="")


class Source:
    def __init__(self, records=None, error=None):
        self.records = [rec()] if records is None else list(records)
        self.error = error
        self.calls = 0

    def saved_pairing_records(self):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return [dict(r) if type(r) is dict else r for r in self.records]


class BlockingSource(Source):
    def __init__(self, records=None):
        super().__init__(records)
        self.block_next = False
        self.entered = threading.Event()
        self.release = threading.Event()

    def saved_pairing_records(self):
        if self.block_next:
            self.block_next = False
            self.entered.set()
            if not self.release.wait(3.0):
                raise RuntimeError("test_release_timeout")
        return super().saved_pairing_records()


class SelectionTestCase(unittest.TestCase):
    def make_run(self, records=None, *, source=None, clock=None, adb=None,
                 serial=SERIAL, config=CONFIG, session=SESSION, adb_path=ADB):
        self.clock = clock if clock is not None else Clock()
        self.adb = adb if adb is not None else Adb()
        self.source = source if source is not None else Source(records)
        self.run = ds.OperatorSelection(
            session=session, config=config, serial=serial, adb_path=adb_path,
            source=self.source, clock=self.clock, usb_runner=self.adb,
        )
        return self.run

    def scan_and_select(self, records=None, *, expires=EXPIRES, **kwargs):
        run = self.make_run(records, **kwargs)
        labels = run.scan()
        self.assertEqual(len(labels), 1)
        label = labels[0]
        selection = run.select(label, os_pairing_confirmed=True, expires=expires)
        return run, label, selection

    def consent_for(self, selection, *, session=SESSION, config=CONFIG, sender="android",
                    size=65536, port=45000, expires=None, peer_reference=None):
        return FileConsent(
            session, config, sender, size, port,
            selection.expires if expires is None else expires,
            selection.peer_reference if peer_reference is None else peer_reference,
        )

    def make_bridge(self, aep):
        harness = fixture.TestFastMonitorSupervisorIntegration()
        monitor, _, _ = harness.make_fast_manager()
        android = db.AndroidRunAsBridgeTransport(
            command_runner=lambda *a, **k: None, adb_path=ADB, serial=SERIAL,
        )
        android._session = object()
        windows = db.WindowsDirectBridgeTransport(
            tick_provider=lambda: 0, popen_factory=lambda *a, **k: None,
            foreground_pid=4242, foreground_app_path=live.DIRECT_LAB_FOREGROUND_APP,
            verify_association=True,
        )
        bridge, _, _, _, _ = harness.make_supervisor(
            config=CONFIG, session_id=SESSION, windows_peer_id=aep,
            android=android, windows=windows, fast_monitor=monitor,
        )
        return bridge

    def make_livefile(self, bridge, consent, selection, ledger):
        class DummyChannel:
            def __init__(self, *args, **kwargs):
                pass

            def issued_ms(self):
                return 0

            def read(self):
                return None

            def write(self, request):
                pass

            def close(self):
                pass

        with mock.patch.object(live, "WindowsChannel", DummyChannel), \
                mock.patch.object(live, "AndroidChannel", DummyChannel):
            return live.LiveFile(
                bridge, consent, ledger, serial=SERIAL, adb_path=ADB,
                confirm_selection=selection.confirm_selection,
            )


class TestLabelsAndOperatorView(SelectionTestCase):
    def test_label_is_16_hex_and_binds_every_field(self):
        base = dict(serial=SERIAL, aep=AEP1, config=CONFIG, session=SESSION)
        label = ds._derive_label(NONCE, **base)
        self.assertEqual(len(label), 16)
        self.assertRegex(label, ds.LABEL_RE)
        self.assertEqual(label, ds._derive_label(NONCE, **base))
        self.assertNotEqual(label, ds._derive_label(bytes(32), **base))
        changes = [
            dict(base, serial=OTHER_SERIAL),
            dict(base, aep=AEP2),
            dict(base, config="B1-B"),
            dict(base, session=OTHER_SESSION),
        ]
        for changed in changes:
            self.assertNotEqual(label, ds._derive_label(NONCE, **changed))
        self.assertNotIn(":", label)
        # Length-prefixed fields prevent concatenation ambiguity.
        self.assertNotEqual(
            ds._derive_label(NONCE, serial="AB", aep=AEP1, config=CONFIG, session=SESSION),
            ds._derive_label(NONCE, serial="A", aep="B" + AEP1, config=CONFIG, session=SESSION),
        )
        for bad in (b"", b"short", "x" * 32, None):
            with self.assertRaises(ds.SelectionError) as caught:
                ds._derive_label(bad, **base)
            self.assertEqual(str(caught.exception), "nonce_invalid")

    def test_labels_are_fresh_per_run(self):
        first = self.make_run([rec()])
        first_labels = first.scan()
        second = self.make_run([rec()])
        second_labels = second.scan()
        self.assertEqual(len(first_labels), 1)
        self.assertEqual(len(second_labels), 1)
        self.assertRegex(first_labels[0], ds.LABEL_RE)
        self.assertRegex(second_labels[0], ds.LABEL_RE)
        self.assertNotEqual(first_labels, second_labels)
        # A label from one run is never offered or accepted by another run.
        run = self.make_run([rec()])
        self.assertNotIn(first_labels[0], run.scan())
        with self.assertRaises(ds.SelectionError) as caught:
            run.select(first_labels[0], os_pairing_confirmed=True, expires=EXPIRES)
        self.assertEqual(str(caught.exception), "label_not_offered")

    def test_repeat_scan_keeps_labels_within_one_run(self):
        run = self.make_run([rec(AEP1)])
        first = run.scan()
        second = run.scan()
        self.assertEqual(first, second)
        self.assertEqual(self.source.calls, 2)
        self.source.records = [rec(AEP1), rec(AEP2)]
        third = run.scan()
        self.assertEqual(len(third), 2)
        self.assertIn(first[0], third)
        self.assertEqual(len(set(third) - set(first)), 1)
        self.assertEqual(self.source.calls, 3)
        self.assertEqual(run.labels, third)

    def test_operator_views_never_expose_identifiers(self):
        run, label, selection = self.scan_and_select([rec()])
        self.assertEqual(label, selection.label)
        self.assertEqual(selection.redacted(), {"label": label})
        self.assertEqual(len(selection.redacted()), 1)
        self.assertNotIn(SERIAL, repr(run))
        self.assertNotIn(AEP1, repr(run))
        self.assertNotIn(SESSION, repr(run))
        self.assertNotIn(SERIAL, repr(selection))
        self.assertNotIn(SERIAL, str(selection))
        self.assertNotIn(AEP1, repr(selection))
        self.assertNotIn("AA:BB:CC", repr(selection))
        self.assertNotIn(SESSION, repr(selection))
        self.assertNotIn(selection.peer_reference, repr(selection))
        self.assertIn(label, repr(selection))
        self.assertEqual(run.labels, ())
        for output in (repr(run), repr(selection), str(selection), json.dumps(selection.redacted())):
            for secret in (SERIAL, AEP1, SESSION, "AA:BB:CC:DD:EE", selection.peer_reference):
                self.assertNotIn(secret, output)


class TestUsbAndSourceValidation(SelectionTestCase):
    def test_init_rejects_bad_inputs(self):
        base = dict(session=SESSION, config=CONFIG, serial=SERIAL, adb_path=ADB,
                    source=Source(), clock=Clock(), usb_runner=Adb())
        cases = [
            ("session_invalid", dict(session=None)),
            ("session_invalid", dict(session="")),
            ("session_invalid", dict(session="0" * 32)),
            ("session_invalid", dict(session=SESSION.upper())),
            ("session_invalid", dict(session="a" * 31)),
            ("session_invalid", dict(session="g" * 32)),
            ("session_invalid", dict(session=123)),
            ("config_invalid", dict(config="B1-E")),
            ("config_invalid", dict(config="")),
            ("config_invalid", dict(config=None)),
            ("android_usb_serial_invalid", dict(serial="emulator-5554")),
            ("android_usb_serial_invalid", dict(serial="192.168.1.5:5555")),
            ("android_usb_serial_invalid", dict(serial="adb-xyz._adb-tls-connect._tcp")),
            ("android_usb_serial_invalid", dict(serial="")),
            ("android_usb_serial_invalid", dict(serial="USB 1")),
            ("android_usb_serial_invalid", dict(serial="A" * 129)),
            ("android_usb_serial_invalid", dict(serial=None)),
            ("android_usb_serial_invalid", dict(serial=123)),
            ("android_adb_path_invalid", dict(adb_path="")),
            ("android_adb_path_invalid", dict(adb_path="   ")),
            ("android_adb_path_invalid", dict(adb_path=None)),
            ("android_adb_path_invalid", dict(adb_path="adb\x00x")),
            ("clock_invalid", dict(clock=None)),
            ("clock_invalid", dict(clock=5)),
            ("source_invalid", dict(source=object())),
            ("android_timeout_invalid", dict(usb_timeout=0)),
            ("android_timeout_invalid", dict(usb_timeout=-1)),
            ("android_timeout_invalid", dict(usb_timeout=31)),
            ("android_timeout_invalid", dict(usb_timeout=float("nan"))),
            ("android_timeout_invalid", dict(usb_timeout=True)),
            ("android_timeout_invalid", dict(usb_timeout="3")),
            ("android_runner_invalid", dict(usb_runner=5)),
        ]
        for code, overrides in cases:
            args = dict(base)
            args.update(overrides)
            with self.subTest(code=code, overrides=list(overrides)):
                with self.assertRaises(ds.SelectionError) as caught:
                    ds.OperatorSelection(**args)
                self.assertEqual(str(caught.exception), code)
                self.assertEqual(caught.exception.code, code)

    def test_scan_uses_exact_usb_serial_command(self):
        run = self.make_run([rec()])
        labels = run.scan()
        self.assertEqual(len(labels), 1)
        self.assertRegex(labels[0], ds.LABEL_RE)
        self.assertEqual(run.labels, labels)
        self.assertEqual(self.adb.calls, [
            ([ADB, "-d", "-s", SERIAL, "shell", "getprop", "ro.serialno"], 3.0),
        ])
        self.assertEqual(ds.adb_serial_argv(ADB, SERIAL),
                         [ADB, "-d", "-s", SERIAL, "shell", "getprop", "ro.serialno"])
        self.assertEqual(self.source.calls, 1)

    def test_usb_mismatch_and_failures_fail_closed_and_clear_labels(self):
        cases = [
            ("usb_serial_mismatch", dict(stdout="OTHER\n")),
            ("usb_serial_mismatch", dict(stdout=SERIAL + "extra\n")),
            ("usb_serial_mismatch", dict(stdout="\n")),
            ("usb_serial_mismatch", dict(stdout="A" * 300 + "\n")),
            ("usb_verify_failed", dict(returncode=1)),
            ("usb_verify_failed", dict(returncode=-1)),
            ("usb_verify_failed", dict(error=RuntimeError("boom"))),
            ("usb_verify_invalid", dict(result=SimpleNamespace(returncode=0, stdout=None))),
            ("usb_verify_invalid", dict(result=SimpleNamespace(returncode=0, stdout=b"bytes"))),
            ("usb_verify_invalid", dict(result=SimpleNamespace(returncode="0", stdout=SERIAL))),
            ("usb_verify_invalid", dict(result=object())),
            ("adb_timeout", dict(error=ds.SelectionError("adb_timeout"))),
        ]
        for code, overrides in cases:
            with self.subTest(code=code, overrides=overrides):
                run = self.make_run([rec()])
                self.assertEqual(len(run.scan()), 1)
                self.adb.error = overrides.get("error")
                self.adb.result = overrides.get("result")
                if "returncode" in overrides:
                    self.adb.returncode = overrides["returncode"]
                if "stdout" in overrides:
                    self.adb.stdout = overrides["stdout"]
                with self.assertRaises(ds.SelectionError) as caught:
                    run.scan()
                self.assertEqual(str(caught.exception), code)
                self.assertEqual(run.labels, ())

    def test_default_adb_runner_command_and_error_mapping(self):
        ok = SimpleNamespace(returncode=0, stdout=SERIAL + "\n", stderr="")
        with mock.patch.object(ds.subprocess, "run", return_value=ok) as run_mock:
            self.assertIs(ds.UsbSerialVerifier(adb_path=ADB, serial=SERIAL).verify(), True)
        argv = run_mock.call_args.args[0]
        kwargs = run_mock.call_args.kwargs
        self.assertEqual(argv, [ADB, "-d", "-s", SERIAL, "shell", "getprop", "ro.serialno"])
        self.assertIs(kwargs["shell"], False)
        self.assertIs(kwargs["check"], False)
        self.assertEqual(kwargs["timeout"], 3.0)
        self.assertIs(kwargs["text"], True)
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertIs(kwargs["stdout"], subprocess.PIPE)
        self.assertIs(kwargs["stderr"], subprocess.PIPE)
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
        if os.name == "nt":
            self.assertEqual(kwargs["creationflags"], 0x08000000)
        for error, code in (
            (FileNotFoundError(), "adb_not_found"),
            (subprocess.TimeoutExpired(argv, 1), "adb_timeout"),
            (OSError(), "adb_failed"),
        ):
            with self.subTest(code=code), \
                    mock.patch.object(ds.subprocess, "run", side_effect=error):
                with self.assertRaises(ds.SelectionError) as caught:
                    ds.UsbSerialVerifier(adb_path=ADB, serial=SERIAL).verify()
                self.assertEqual(str(caught.exception), code)

    def test_source_argv_parsing_and_default_script(self):
        seen = []

        def runner(argv, timeout):
            seen.append((list(argv), timeout))
            return SimpleNamespace(returncode=0, stdout=json.dumps({"ok": True, "records": [rec()]}), stderr="")

        source = ds.WindowsSavedPairingSource(runner=runner, timeout_ms=1234, script_path=Path("x.ps1"))
        records = source.saved_pairing_records()
        self.assertEqual(records, [rec()])
        self.assertEqual(ds._verified_aeps(records), (AEP1,))
        self.assertEqual(seen, [([
            "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-File", "x.ps1", "-TimeoutMs", "1234",
        ], 60.0)])
        default = ds.WindowsSavedPairingSource(runner=runner)
        self.assertEqual(default.argv[default.argv.index("-File") + 1], str(PS1))
        self.assertTrue(PS1.is_file())

    def test_source_rejects_bad_helper_output(self):
        cases = [
            ("saved_pairing_invalid", dict(stdout="not json")),
            ("saved_pairing_invalid", dict(stdout="")),
            ("saved_pairing_invalid", dict(stdout='{"ok":true,"ok":true,"records":[]}')),
            ("saved_pairing_invalid", dict(stdout='{"ok":false,"reason":"x","reason":"y"}')),
            ("paired_query_timeout", dict(stdout='{"ok":false,"reason":"paired_query_timeout"}')),
            ("saved_pairing_failed", dict(stdout='{"ok":false,"reason":"arbitrary_identifier"}')),
            ("saved_pairing_invalid", dict(stdout='{"ok":false,"reason":5}')),
            ("saved_pairing_invalid", dict(stdout='{"ok":false,"reason":"x","extra":1}')),
            ("saved_pairing_invalid", dict(stdout='{"ok":true,"records":{}}')),
            ("saved_pairing_invalid", dict(stdout='{"ok":1,"records":[]}')),
            ("saved_pairing_invalid", dict(stdout='{"ok":true,"records":[],"extra":[]}')),
            ("saved_pairing_invalid", dict(stdout='{"records":[]}')),
            ("saved_pairing_invalid", dict(stdout="[]")),
            ("saved_pairing_invalid", dict(stdout=" " * 65537)),
            ("saved_pairing_invalid", dict(stdout=json.dumps({"ok": True, "records": [rec()] * 65}))),
            ("saved_pairing_source_failed", dict(returncode=2, stdout='{"ok":true,"records":[]}')),
            ("saved_pairing_invalid", dict(stdout=None)),
            ("saved_pairing_invalid", dict(result=object())),
            ("saved_pairing_failed", dict(error=RuntimeError("boom"))),
            ("powershell_timeout", dict(error=ds.SelectionError("powershell_timeout"))),
        ]
        for code, overrides in cases:
            with self.subTest(code=code, overrides=str(overrides)[:80]):
                def runner(argv, timeout, _overrides=overrides):
                    if "error" in _overrides:
                        raise _overrides["error"]
                    if "result" in _overrides:
                        return _overrides["result"]
                    return SimpleNamespace(
                        returncode=_overrides.get("returncode", 0),
                        stdout=_overrides.get("stdout"),
                        stderr="",
                    )

                source = ds.WindowsSavedPairingSource(runner=runner)
                with self.assertRaises(ds.SelectionError) as caught:
                    source.saved_pairing_records()
                self.assertEqual(str(caught.exception), code)
                for secret in (AEP1, SERIAL):
                    self.assertNotIn(secret, str(caught.exception))

    def test_source_accepts_bom_and_whitespace(self):
        payload = "\ufeff" + json.dumps({"ok": True, "records": [rec()]}) + "\r\n"
        source = ds.WindowsSavedPairingSource(
            runner=lambda argv, timeout: SimpleNamespace(returncode=0, stdout=payload, stderr=""))
        self.assertEqual(source.saved_pairing_records(), [rec()])

    def test_default_powershell_runner_maps_errors(self):
        ok = SimpleNamespace(returncode=0, stdout='{"ok":true,"records":[]}', stderr="")
        with mock.patch.object(ds.subprocess, "run", return_value=ok) as run_mock:
            self.assertEqual(ds.WindowsSavedPairingSource().saved_pairing_records(), [])
        argv = run_mock.call_args.args[0]
        kwargs = run_mock.call_args.kwargs
        self.assertEqual(argv[0], "powershell.exe")
        self.assertIn("-NoProfile", argv)
        self.assertIn("-NonInteractive", argv)
        self.assertIn("-File", argv)
        self.assertEqual(kwargs["timeout"], 60.0)
        self.assertIs(kwargs["shell"], False)
        for error, code in (
            (FileNotFoundError(), "powershell_not_found"),
            (subprocess.TimeoutExpired(argv, 1), "powershell_timeout"),
            (OSError(), "powershell_failed"),
        ):
            with self.subTest(code=code), \
                    mock.patch.object(ds.subprocess, "run", side_effect=error):
                with self.assertRaises(ds.SelectionError) as caught:
                    ds.WindowsSavedPairingSource().saved_pairing_records()
                self.assertEqual(str(caught.exception), code)

    def test_source_init_validation(self):
        cases = [
            ("powershell_path_invalid", dict(powershell="")),
            ("powershell_path_invalid", dict(powershell="   ")),
            ("powershell_path_invalid", dict(powershell="power\x00shell")),
            ("powershell_path_invalid", dict(powershell=None)),
            ("powershell_script_invalid", dict(script_path="\x00")),
            ("pairing_timeout_invalid", dict(timeout_ms=499)),
            ("pairing_timeout_invalid", dict(timeout_ms=30001)),
            ("pairing_timeout_invalid", dict(timeout_ms=True)),
            ("pairing_timeout_invalid", dict(timeout_ms="20000")),
            ("pairing_timeout_invalid", dict(process_timeout_s=0)),
            ("pairing_timeout_invalid", dict(process_timeout_s=121)),
            ("pairing_timeout_invalid", dict(process_timeout_s=float("nan"))),
            ("pairing_runner_invalid", dict(runner=5)),
        ]
        for code, overrides in cases:
            with self.subTest(code=code, overrides=list(overrides)):
                with self.assertRaises(ds.SelectionError) as caught:
                    ds.WindowsSavedPairingSource(**overrides)
                self.assertEqual(str(caught.exception), code)

    def test_record_verification_requires_both_winrt_reads(self):
        self.assertEqual(ds._verified_aeps([rec(AEP1), rec(AEP2)]), (AEP1, AEP2))
        self.assertEqual(ds._verified_aeps(()), ())
        bad_records = [
            rec(query_paired=False),
            rec(query_paired=1),
            rec(query_paired="true"),
            rec(query_kind=False),
            rec(query_kind=1),
            rec(recheck_id=AEP2),
            rec(recheck_id=AEP1.lower()),
            rec(recheck_id=AEP1 + " "),
            rec(recheck_id=None),
            rec(recheck_paired=False),
            rec(recheck_paired=1),
            rec(recheck_kind=False),
            rec(recheck_kind=1),
        ]
        for bad in bad_records:
            with self.subTest(bad=bad):
                with self.assertRaises(ds.SelectionError) as caught:
                    ds._verified_aeps([bad])
                self.assertEqual(str(caught.exception), "saved_pairing_invalid")
        noncanonical = [
            AEP1.lower(),
            "WiFiDirect#AA:BB:CC:DD:EE:0G",
            "WiFiDirect#AABBCCDDEEFF",
            "WiFiDirect#AA-BB-CC-DD-EE-01",
            "WiFiDirect#AA:BB:CC:DD:EE:01 ",
            " WiFiDirect#AA:BB:CC:DD:EE:01",
            "WiFiDirect#AA:BB:CC:DD:EE:01:02",
            "WiFiDirect#AA:BB:CC:DD:EE:1",
            "WiFiDirect#AA:BB:CC:DD:EE:01\n",
            "wifiDirect#AA:BB:CC:DD:EE:01",
            "WinRT\\Device\\Bridge\\TestPeer-0001",
            "A" * 28,
            "",
            None,
        ]
        for aep in noncanonical:
            with self.subTest(aep=aep):
                if aep is None:
                    bad = rec()
                    bad["id"] = None
                else:
                    bad = rec(aep=aep) if type(aep) is str else rec()
                with self.assertRaises(ds.SelectionError) as caught:
                    ds._verified_aeps([bad])
                self.assertEqual(str(caught.exception), "saved_pairing_invalid")

    def test_record_shape_key_exactness_and_duplicates(self):
        valid = rec()
        missing = dict(valid)
        missing.pop("recheck_kind")
        cases = [
            [missing],
            [dict(valid, name="OnePlus 12")],
            [dict(valid, friendly_name="OnePlus 12")],
            [dict(valid, recheck_paired=True, extra=True)],
            ["not a record"],
            [None],
            [[AEP1]],
            {"not": "a list"},
            "not a list",
            None,
        ]
        for records in cases:
            with self.subTest(records=str(records)[:80]):
                with self.assertRaises(ds.SelectionError) as caught:
                    ds._verified_aeps(records)
                self.assertEqual(str(caught.exception), "saved_pairing_invalid")
        with self.assertRaises(ds.SelectionError) as caught:
            ds._verified_aeps([rec(AEP1), rec(AEP1)])
        self.assertEqual(str(caught.exception), "saved_pairing_invalid")
        many = [rec("WiFiDirect#AA:BB:CC:DD:%02X:%02X" % (i // 256, i % 256)) for i in range(65)]
        with self.assertRaises(ds.SelectionError) as caught:
            ds._verified_aeps(many)
        self.assertEqual(str(caught.exception), "saved_pairing_invalid")
        allowed = [rec("WiFiDirect#AA:BB:CC:DD:%02X:%02X" % (i // 256, i % 256)) for i in range(64)]
        self.assertEqual(len(ds._verified_aeps(allowed)), 64)

    def test_scan_propagates_source_errors_without_leaking(self):
        for source_error, code in (
            (ds.SelectionError("paired_query_timeout"), "paired_query_timeout"),
            (RuntimeError("sensitive " + AEP1), "saved_pairing_failed"),
        ):
            with self.subTest(code=code):
                run = self.make_run(source=Source(error=source_error))
                with self.assertRaises(ds.SelectionError) as caught:
                    run.scan()
                self.assertEqual(str(caught.exception), code)
                self.assertNotIn(AEP1, str(caught.exception))
        run = self.make_run([rec()])
        self.assertEqual(len(run.scan()), 1)
        self.source.error = ds.SelectionError("paired_query_timeout")
        with self.assertRaises(ds.SelectionError):
            run.scan()
        self.assertEqual(run.labels, ())


class TestExplicitSelection(SelectionTestCase):
    def test_single_record_is_never_auto_selected(self):
        run = self.make_run([rec()])
        labels = run.scan()
        self.assertEqual(len(labels), 1)
        self.assertRegex(labels[0], ds.LABEL_RE)
        self.assertEqual(run.labels, labels)
        self.assertFalse(hasattr(run, "confirm_selection"))
        self.assertEqual(len(self.adb.calls), 1)
        self.assertEqual(self.source.calls, 1)
        # Missing keyword is a caller error, not a selection.
        with self.assertRaises(TypeError):
            run.select(labels[0], expires=EXPIRES)
        self.assertEqual(run.labels, labels)
        # Explicitly unconfirmed selection fails and burns the run.
        with self.assertRaises(ds.SelectionError) as caught:
            run.select(labels[0], os_pairing_confirmed=False, expires=EXPIRES)
        self.assertEqual(str(caught.exception), "os_pairing_confirmation_required")
        self.assertEqual(run.labels, ())
        self.assertEqual(len(self.adb.calls), 1)
        with self.assertRaises(ds.SelectionError) as caught:
            run.select(labels[0], os_pairing_confirmed=True, expires=EXPIRES)
        self.assertEqual(str(caught.exception), "selection_closed")

    def test_confirmation_must_be_exactly_true(self):
        for value in (False, 0, 1, "true", "True", [True], {"ok": True}, None):
            with self.subTest(value=value):
                run = self.make_run([rec()])
                label = run.scan()[0]
                with self.assertRaises(ds.SelectionError) as caught:
                    run.select(label, os_pairing_confirmed=value, expires=EXPIRES)
                self.assertEqual(str(caught.exception), "os_pairing_confirmation_required")
                with self.assertRaises(ds.SelectionError):
                    run.select(label, os_pairing_confirmed=True, expires=EXPIRES)

    def test_label_must_be_exact_lowercase_hex_offered_now(self):
        run = self.make_run([rec()])
        label = run.scan()[0]
        offered = {label}
        invalid_format = [
            "0", "", "A" * 16, label.upper() if label.upper() not in offered else "A" * 16,
            " " + label, label + "\n", label[:-1], label + "0", label + ":",
            AEP1, SERIAL, 123, None,
        ]
        for bad in invalid_format:
            with self.subTest(bad=bad):
                run = self.make_run([rec()])
                run.scan()
                with self.assertRaises(ds.SelectionError) as caught:
                    run.select(bad, os_pairing_confirmed=True, expires=EXPIRES)
                self.assertEqual(str(caught.exception), "label_invalid")
                self.assertEqual(run.labels, ())
        not_offered = next("%016x" % i for i in range(1000) if "%016x" % i not in offered)
        self.assertRegex(not_offered, ds.LABEL_RE)
        run = self.make_run([rec()])
        run.scan()
        with self.assertRaises(ds.SelectionError) as caught:
            run.select(not_offered, os_pairing_confirmed=True, expires=EXPIRES)
        self.assertEqual(str(caught.exception), "label_not_offered")
        with self.assertRaises(ds.SelectionError) as caught:
            run.scan()
        self.assertEqual(str(caught.exception), "selection_closed")

    def test_zero_records_offers_nothing_and_cannot_select(self):
        run = self.make_run([])
        self.assertEqual(run.scan(), ())
        self.assertEqual(run.labels, ())
        with self.assertRaises(ds.SelectionError) as caught:
            run.select("0123456789abcdef", os_pairing_confirmed=True, expires=EXPIRES)
        self.assertEqual(str(caught.exception), "label_not_offered")

    def test_selection_binds_exact_chosen_aep_and_reference(self):
        run = self.make_run([rec(AEP1), rec(AEP2)])
        labels = run.scan()
        self.assertEqual(len(labels), 2)
        self.assertEqual(labels, tuple(sorted(labels)))
        expected = {
            ds._derive_label(run._nonce, serial=SERIAL, aep=aep, config=CONFIG, session=SESSION): aep
            for aep in (AEP1, AEP2)
        }
        self.assertEqual(set(labels), set(expected))
        self.assertEqual(len(set(expected)), 2)
        for aep in (AEP1, AEP2):
            with self.subTest(aep=aep):
                run = self.make_run([rec(AEP1), rec(AEP2)])
                run.scan()
                label = ds._derive_label(
                    run._nonce, serial=SERIAL, aep=aep, config=CONFIG, session=SESSION,
                )
                selection = run.select(label, os_pairing_confirmed=True, expires=EXPIRES)
                self.assertEqual(selection.label, label)
                self.assertEqual(selection.selected_aep, aep)
                self.assertEqual(selection.expires, EXPIRES)
                self.assertEqual(selection.peer_reference, live.peer_reference(SESSION, CONFIG, SERIAL, aep))
                self.assertNotEqual(selection.peer_reference, live.peer_reference(SESSION, CONFIG, SERIAL, OTHER_AEP))
                self.assertIs(selection.consumed, False)
                self.assertEqual(run.labels, ())
                self.assertEqual(self.adb.calls, [
                    ([ADB, "-d", "-s", SERIAL, "shell", "getprop", "ro.serialno"], 3.0),
                    ([ADB, "-d", "-s", SERIAL, "shell", "getprop", "ro.serialno"], 3.0),
                ])
                self.assertEqual(self.source.calls, 2)
                with self.assertRaises(ds.SelectionError) as caught:
                    run.select(label, os_pairing_confirmed=True, expires=EXPIRES)
                self.assertEqual(str(caught.exception), "selection_closed")
                with self.assertRaises(ds.SelectionError) as caught:
                    run.scan()
                self.assertEqual(str(caught.exception), "selection_closed")

    def test_select_reverifies_usb_and_saved_pairing(self):
        cases = [
            ("usb_serial_mismatch", "adb", 2, 1),
            ("pairing_changed", "source_empty", 2, 2),
            ("pairing_changed", "source_other", 2, 2),
            ("saved_pairing_invalid", "source_dropped_recheck", 2, 2),
            ("paired_query_timeout", "source_error_selection", 2, 2),
            ("saved_pairing_failed", "source_error_runtime", 2, 2),
        ]
        for code, action, expected_adb, expected_source in cases:
            with self.subTest(code=code, action=action):
                run = self.make_run([rec()])
                label = run.scan()[0]
                if action == "adb":
                    self.adb.stdout = OTHER_SERIAL + "\n"
                elif action == "source_empty":
                    self.source.records = []
                elif action == "source_other":
                    self.source.records = [rec(AEP2)]
                elif action == "source_dropped_recheck":
                    self.source.records = [rec(AEP1, recheck_paired=False)]
                elif action == "source_error_selection":
                    self.source.error = ds.SelectionError("paired_query_timeout")
                elif action == "source_error_runtime":
                    self.source.error = RuntimeError("boom")
                with self.assertRaises(ds.SelectionError) as caught:
                    run.select(label, os_pairing_confirmed=True, expires=EXPIRES)
                self.assertEqual(str(caught.exception), code)
                self.assertEqual(len(self.adb.calls), expected_adb)
                self.assertEqual(self.source.calls, expected_source)
                self.assertEqual(run.labels, ())

    def test_select_rejects_invalid_expiry_and_burns_run(self):
        bad_expiries = [999.0, NOW, NOW + ds.MAX_CONSENT_SECONDS + 0.001,
                        float("nan"), float("inf"), float("-inf"), True, "1120", None]
        for bad in bad_expiries:
            with self.subTest(bad=bad):
                run = self.make_run([rec()])
                label = run.scan()[0]
                with self.assertRaises(ds.SelectionError) as caught:
                    run.select(label, os_pairing_confirmed=True, expires=bad)
                self.assertEqual(str(caught.exception), "expiry_invalid")
                with self.assertRaises(ds.SelectionError) as caught:
                    run.select(label, os_pairing_confirmed=True, expires=EXPIRES)
                self.assertEqual(str(caught.exception), "selection_closed")
        for good in (NOW + 0.001, NOW + ds.MAX_CONSENT_SECONDS, float(EXPIRES)):
            with self.subTest(good=good):
                run = self.make_run([rec()])
                label = run.scan()[0]
                selection = run.select(label, os_pairing_confirmed=True, expires=good)
                self.assertEqual(selection.expires, float(good))

    def test_select_rechecks_expiry_after_external_reads(self):
        clock = Clock()

        class AdvancingSource(Source):
            def saved_pairing_records(self):
                result = super().saved_pairing_records()
                if self.calls >= 2:
                    clock.now = EXPIRES + 1.0
                return result

        run = self.make_run(source=AdvancingSource([rec()]), clock=clock)
        label = run.scan()[0]
        with self.assertRaises(ds.SelectionError) as caught:
            run.select(label, os_pairing_confirmed=True, expires=EXPIRES)
        self.assertEqual(str(caught.exception), "expired")

    def test_clock_errors_are_fixed_codes(self):
        for clock in (lambda: float("nan"), lambda: 1 / 0, lambda: "1000"):
            with self.subTest(clock=clock):
                run = self.make_run([rec()], clock=clock)
                label = run.scan()[0]
                with self.assertRaises(ds.SelectionError) as caught:
                    run.select(label, os_pairing_confirmed=True, expires=EXPIRES)
                self.assertEqual(str(caught.exception), "clock_invalid")

    def test_close_revokes_offer_without_selection(self):
        run = self.make_run([rec()])
        run.scan()
        run.close()
        self.assertEqual(run.labels, ())
        with self.assertRaises(ds.SelectionError) as caught:
            run.scan()
        self.assertEqual(str(caught.exception), "selection_closed")
        with self.assertRaises(ds.SelectionError) as caught:
            run.select("0123456789abcdef", os_pairing_confirmed=True, expires=EXPIRES)
        self.assertEqual(str(caught.exception), "selection_closed")
        run.close()

    def test_errors_never_include_identifiers(self):
        # USB mismatch error code only.
        run = self.make_run([rec()])
        self.adb.stdout = "WRONG\n"
        with self.assertRaises(ds.SelectionError) as caught:
            run.scan()
        self.assertEqual(str(caught.exception), "usb_serial_mismatch")
        for secret in (SERIAL, AEP1, "AA:BB:CC"):
            self.assertNotIn(secret, str(caught.exception))
        # Noncanonical AEP error never echoes the record.
        run = self.make_run()
        self.source.records = [rec(aep="BadName-OnePlus12")]
        with self.assertRaises(ds.SelectionError) as caught:
            run.scan()
        self.assertEqual(str(caught.exception), "saved_pairing_invalid")
        self.assertNotIn("OnePlus12", str(caught.exception))
        self.assertNotIn("BadName", str(caught.exception))


class TestConfirmSelection(SelectionTestCase):
    def test_confirm_accepts_exact_consent_and_is_one_shot(self):
        run, label, selection = self.scan_and_select([rec()])
        consent = self.consent_for(selection)
        self.assertEqual(consent.peer_reference, selection.peer_reference)
        self.assertEqual(len(self.adb.calls), 2)
        self.assertEqual(self.source.calls, 2)
        cb = selection.confirm_selection
        self.assertTrue(callable(cb))
        self.assertIs(selection.consumed, False)
        self.assertIs(cb(consent, SERIAL, AEP1), True)
        self.assertIs(selection.consumed, True)
        self.assertEqual(len(self.adb.calls), 3)
        self.assertEqual(self.source.calls, 3)
        self.assertEqual(self.adb.calls[-1], (
            [ADB, "-d", "-s", SERIAL, "shell", "getprop", "ro.serialno"], 3.0,
        ))
        self.assertIs(cb(consent, SERIAL, AEP1), False)
        self.assertIs(selection.confirm_selection(consent, SERIAL, AEP1), False)
        self.assertEqual(len(self.adb.calls), 3)
        self.assertEqual(self.source.calls, 3)
        self.assertEqual(selection.redacted(), {"label": label})

    def test_confirm_accepts_numerically_equal_integer_expiry(self):
        run, label, selection = self.scan_and_select([rec()])
        consent = self.consent_for(selection, expires=int(selection.expires))
        self.assertIs(type(consent.expires), int)
        self.assertIs(selection.confirm_selection(consent, SERIAL, AEP1), True)

    def test_confirm_binding_mismatches_consume_without_external_reads(self):
        def wrong_peer_ref():
            return live.peer_reference(SESSION, CONFIG, SERIAL, AEP2)

        cases = [
            ("wrong_serial", lambda s: (self.consent_for(s), OTHER_SERIAL, AEP1)),
            ("wrong_serial_type", lambda s: (self.consent_for(s), None, AEP1)),
            ("wrong_serial_int", lambda s: (self.consent_for(s), 123, AEP1)),
            ("wrong_aep", lambda s: (self.consent_for(s), SERIAL, AEP2)),
            ("wrong_aep_lower", lambda s: (self.consent_for(s), SERIAL, AEP1.lower())),
            ("wrong_aep_type", lambda s: (self.consent_for(s), SERIAL, None)),
            ("session", lambda s: (self.consent_for(s, session=OTHER_SESSION), SERIAL, AEP1)),
            ("config", lambda s: (self.consent_for(s, config="B1-B"), SERIAL, AEP1)),
            ("peer_reference", lambda s: (self.consent_for(s, peer_reference=wrong_peer_ref()), SERIAL, AEP1)),
            ("peer_reference_short", lambda s: (self.consent_for(s, peer_reference="x"), SERIAL, AEP1)),
            ("expires_earlier", lambda s: (self.consent_for(s, expires=s.expires - 1), SERIAL, AEP1)),
            ("expires_later", lambda s: (self.consent_for(s, expires=s.expires + 1), SERIAL, AEP1)),
            ("consent_none", lambda s: (None, SERIAL, AEP1)),
            ("consent_object", lambda s: (object(), SERIAL, AEP1)),
            ("consent_duck", lambda s: (SimpleNamespace(
                session=SESSION, config=CONFIG, sender="android", size=65536,
                port=45000, expires=s.expires, peer_reference=s.peer_reference,
            ), SERIAL, AEP1)),
        ]
        for name, build_args in cases:
            with self.subTest(name=name):
                run, label, selection = self.scan_and_select([rec()])
                consent, serial, aep = build_args(selection)
                good = self.consent_for(selection)
                cb = selection.confirm_selection
                self.assertIs(cb(consent, serial, aep), False)
                self.assertIs(selection.consumed, True)
                self.assertEqual(len(self.adb.calls), 2)
                self.assertEqual(self.source.calls, 2)
                self.assertIs(cb(good, SERIAL, AEP1), False)
                self.assertEqual(len(self.adb.calls), 2)
                self.assertEqual(self.source.calls, 2)

    def test_confirm_rejects_at_or_after_expiry_without_external_reads(self):
        for now in (EXPIRES, EXPIRES + 0.001):
            with self.subTest(now=now):
                run, label, selection = self.scan_and_select([rec()])
                consent = self.consent_for(selection)
                self.clock.now = now
                self.assertIs(selection.confirm_selection(consent, SERIAL, AEP1), False)
                self.assertEqual(len(self.adb.calls), 2)
                self.assertEqual(self.source.calls, 2)

    def test_confirm_rechecks_usb_and_saved_pairing(self):
        actions = [
            ("usb_serial_mismatch", "adb", 3, 2),
            ("usb_verify_failed", "adb_fail", 3, 2),
            ("pairing_changed", "source_empty", 3, 3),
            ("pairing_changed", "source_other", 3, 3),
            ("saved_pairing_invalid", "source_unpaired", 3, 3),
            ("saved_pairing_invalid", "source_mismatch", 3, 3),
            ("saved_pairing_failed", "source_runtime", 3, 3),
        ]
        for name, action, expected_adb, expected_source in actions:
            with self.subTest(name=name):
                run, label, selection = self.scan_and_select([rec()])
                consent = self.consent_for(selection)
                if action == "adb":
                    self.adb.stdout = OTHER_SERIAL + "\n"
                elif action == "adb_fail":
                    self.adb.returncode = 1
                elif action == "source_empty":
                    self.source.records = []
                elif action == "source_other":
                    self.source.records = [rec(AEP2)]
                elif action == "source_unpaired":
                    self.source.records = [rec(AEP1, recheck_paired=False)]
                elif action == "source_mismatch":
                    self.source.records = [rec(AEP1, recheck_id=AEP2)]
                elif action == "source_runtime":
                    self.source.error = RuntimeError("boom")
                self.assertIs(selection.confirm_selection(consent, SERIAL, AEP1), False)
                self.assertIs(selection.consumed, True)
                self.assertEqual(len(self.adb.calls), expected_adb)
                self.assertEqual(self.source.calls, expected_source)

    def test_confirm_fails_if_time_passes_during_external_reads(self):
        clock = Clock()

        class SlowSource(Source):
            def saved_pairing_records(self):
                result = super().saved_pairing_records()
                if self.calls >= 3:
                    clock.now = EXPIRES + 1.0
                return result

        run = self.make_run(source=SlowSource([rec()]), clock=clock)
        label = run.scan()[0]
        selection = run.select(label, os_pairing_confirmed=True, expires=EXPIRES)
        consent = self.consent_for(selection)
        self.assertIs(selection.confirm_selection(consent, SERIAL, AEP1), False)
        self.assertIs(selection.consumed, True)
        self.assertEqual(len(self.adb.calls), 3)
        self.assertEqual(self.source.calls, 3)

    def test_confirm_concurrent_callers_have_only_one_winner(self):
        source = BlockingSource([rec()])
        run = self.make_run(source=source)
        label = run.scan()[0]
        selection = run.select(label, os_pairing_confirmed=True, expires=EXPIRES)
        consent = self.consent_for(selection)
        source.block_next = True
        results = []

        def first():
            results.append(selection.confirm_selection(consent, SERIAL, AEP1))

        thread = threading.Thread(target=first)
        thread.start()
        self.assertTrue(source.entered.wait(2.0))
        started = time.monotonic()
        second = selection.confirm_selection(consent, SERIAL, AEP1)
        elapsed = time.monotonic() - started
        self.assertIs(second, False)
        self.assertLess(elapsed, 0.5)
        source.release.set()
        thread.join(3.0)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results, [True])
        self.assertEqual(source.calls, 3)
        self.assertEqual(len(self.adb.calls), 3)

    def test_full_offline_pipeline_with_powershell_source(self):
        ps_argv = []

        def ps_runner(argv, timeout):
            ps_argv.append((list(argv), timeout))
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"ok": True, "records": [rec(AEP1)]}),
                stderr="",
            )

        source = ds.WindowsSavedPairingSource(runner=ps_runner, timeout_ms=5000)
        run = self.make_run(source=source)
        labels = run.scan()
        self.assertEqual(len(labels), 1)
        selection = run.select(labels[0], os_pairing_confirmed=True, expires=EXPIRES)
        consent = self.consent_for(selection)
        self.assertIs(selection.confirm_selection(consent, SERIAL, AEP1), True)
        self.assertEqual(len(ps_argv), 3)
        self.assertEqual(len(self.adb.calls), 3)
        for argv, timeout in ps_argv:
            self.assertEqual(timeout, 60.0)
            for flag in ("-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                         "Bypass", "-File", "-TimeoutMs"):
                self.assertIn(flag, argv)
            self.assertEqual(argv[argv.index("-TimeoutMs") + 1], "5000")
            self.assertEqual(argv[argv.index("-File") + 1], str(PS1))
        self.assertIs(selection.confirm_selection(consent, SERIAL, AEP1), False)

    def test_livefile_consumes_matching_selection_once(self):
        clock = time.monotonic
        run = self.make_run([rec()], clock=clock)
        label = run.scan()[0]
        expires = time.monotonic() + 60.0
        selection = run.select(label, os_pairing_confirmed=True, expires=expires)
        consent = self.consent_for(selection)
        bridge = self.make_bridge(AEP1)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "budget.sqlite"
            create(path)
            ledger = Ledger(path, CONFIG)
            livefile = self.make_livefile(bridge, consent, selection, ledger)
            self.assertIs(livefile.used, False)
            self.assertIs(selection.consumed, True)
            self.assertEqual(len(self.adb.calls), 3)
            self.assertEqual(self.source.calls, 3)
            with self.assertRaises(Stop) as caught:
                self.make_livefile(bridge, consent, selection, ledger)
            self.assertEqual(str(caught.exception), "selection_unconfirmed")
            self.assertEqual(len(self.adb.calls), 3)
            self.assertEqual(self.source.calls, 3)

    def test_livefile_rejects_selection_for_other_aep_or_expiry(self):
        clock = time.monotonic
        for mode in ("other_aep", "expired", "other_expiry"):
            with self.subTest(mode=mode):
                run = self.make_run([rec()], clock=clock)
                label = run.scan()[0]
                expires = time.monotonic() + 60.0
                selection = run.select(label, os_pairing_confirmed=True, expires=expires)
                if mode == "other_aep":
                    bridge = self.make_bridge(AEP2)
                    consent = self.consent_for(
                        selection, peer_reference=live.peer_reference(SESSION, CONFIG, SERIAL, AEP2))
                else:
                    bridge = self.make_bridge(AEP1)
                    consent = self.consent_for(
                        selection, expires=expires - (1.0 if mode == "other_expiry" else 61.0))
                with tempfile.TemporaryDirectory() as d:
                    path = Path(d) / "budget.sqlite"
                    create(path)
                    ledger = Ledger(path, CONFIG)
                    with self.assertRaises(Stop) as caught:
                        self.make_livefile(bridge, consent, selection, ledger)
                    self.assertEqual(str(caught.exception), "selection_unconfirmed")
                    self.assertIs(selection.consumed, True)
                    self.assertEqual(len(self.adb.calls), 2)
                    self.assertEqual(self.source.calls, 2)


class TestReadOnlyHygiene(unittest.TestCase):
    def test_ps1_helper_is_read_only_and_uses_both_winrt_apis(self):
        text = PS1.read_text(encoding="utf-8")
        self.assertIn("FindAllAsync(", text)
        self.assertIn("CreateFromIdAsync(", text)
        self.assertEqual(text.count("$di::FindAllAsync("), 1)
        self.assertEqual(text.count("$di::CreateFromIdAsync("), 1)
        self.assertIn("DeviceInformationKind,Windows.Devices.Enumeration,ContentType=WindowsRuntime", text)
        self.assertIn("$kind::AssociationEndpoint", text)
        self.assertIn("System.Devices.Aep.ProtocolId", text)
        self.assertIn(ds.AEP_PROTOCOL_GUID, text)
        self.assertIn("$properties = [string[]]@('System.Devices.Aep.IsPaired')", text)
        self.assertIn("Pairing.IsPaired", text)
        for forbidden in (
            "FriendlyName", "PairAsync", "UnpairAsync", "ConnectAsync", "WiFiDirectDevice",
            "WiFiDirectConnectionParameters", "WiFiDirectLegacySettings", "Out-File",
            "Set-Content", "Add-Content", "New-Item", "Write-Host", "Write-Output",
            "Write-EventLog", "Start-Process", "Start-Transcript", "Invoke-WebRequest",
            "Invoke-RestMethod", "Remove-Item", "Set-NetAdapter", "Disable-NetAdapter",
            "Enable-NetAdapter", "netsh", "net use", "reg add", ".Save(", "System.IO.File",
            "ElementName",
        ):
            self.assertNotIn(forbidden, text, forbidden)
        self.assertNotIn("System.Devices.Aep.IsPresent", text)

    def test_module_has_no_logging_persistence_or_network(self):
        text = (HERE / "direct_selection.py").read_text(encoding="utf-8")
        for forbidden in (
            "import logging", "logging.", "socket", "urllib", "requests", "http.client",
            "sqlite3", "open(", "write_text", "write_bytes", "os.environ", "getenv",
            "print(", "FriendlyName", "PairAsync", "UnpairAsync", "ConnectAsync",
            "WiFiDirectDevice", "subprocess.Popen", "os.system", "os.remove", "unlink",
            "rename(", "shutil", "tempfile", "pickle",
        ):
            self.assertNotIn(forbidden, text, forbidden)
        self.assertIn("FindAllAsync", text)
        self.assertIn("CreateFromIdAsync", text)
        self.assertIn("ro.serialno", text)
        self.assertIn("-d", text)
        self.assertIn("-s", text)
        self.assertIn("os_pairing_confirmed", text)
        self.assertIn("secrets.token_bytes", text)
        self.assertIn("confirm_selection", text)
        self.assertIn("direct-selection-aeps.ps1", text)

    def test_only_allowed_commands_are_constructed(self):
        self.assertEqual(
            ds.adb_serial_argv(ADB, SERIAL),
            [ADB, "-d", "-s", SERIAL, "shell", "getprop", "ro.serialno"],
        )
        source = ds.WindowsSavedPairingSource()
        argv = source.argv
        for flag in ("-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                     "Bypass", "-File", "-TimeoutMs"):
            self.assertIn(flag, argv)
        self.assertNotIn("Pair", " ".join(argv))
        self.assertNotIn("Connect", " ".join(argv))
        self.assertEqual(ds.AEP_QUERY,
                         'System.Devices.Aep.ProtocolId:="{0407d24e-53de-4c9a-9ba1-9ced54641188}" '
                         'AND System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#True')
        self.assertEqual(ds.AEP_PROPERTIES, ("System.Devices.Aep.IsPaired",))


if __name__ == "__main__":
    unittest.main()
