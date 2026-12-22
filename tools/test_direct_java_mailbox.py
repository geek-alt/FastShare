#!/usr/bin/env python3
"""Offline tests for tools/direct_java_mailbox.py.

Run:
    python -B tools/test_direct_java_mailbox.py -v
    python -B -m pytest tools/test_direct_java_mailbox.py -q -p no:cacheprovider

No devices, network, adb, app_process or Android runtime are executed. Every
test patches subprocess.Popen/run to raise and exercises the transport only
through an injected fake persistent process factory.
"""
from __future__ import annotations

import ast
import json
import queue
import re
import shlex
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import direct_android_transport as dat  # noqa: E402
import direct_java_mailbox as djm  # noqa: E402

APK = "/data/app/~~AbC123==/com.fastshare.app.directlab-XyZ789==/base.apk"
LEGACY_APK = "/data/app/com.fastshare.app.directlab-1/base.apk"
MODULE_PATH = HERE / "direct_java_mailbox.py"
JAVA_PATH = (
    HERE.parent
    / "apps/android/app/src/debug/java/com/fastshare/app/DirectUsbMailbox.java"
)
DEBUG_MANIFEST = (
    HERE.parent
    / "apps/android/app/src/debug/AndroidManifest.xml"
)


class FakeStdout:
    def __init__(self):
        self.q = queue.Queue()
        self.closed = False

    def push(self, line):
        self.q.put(line)

    def finish(self):
        self.q.put(None)

    def close(self):
        self.closed = True
        self.finish()

    def readline(self):
        item = self.q.get()
        return "" if item is None else item


class FakeStdin:
    def __init__(self, process):
        self.process = process
        self.closed = False

    def write(self, text):
        if self.closed:
            raise ValueError("closed")
        if getattr(self.process, "block_write", False):
            self.process.write_started.set()
            self.process.write_release.wait(timeout=2.0)
            raise BrokenPipeError("blocked write")
        self.process._on_write(text)
        return len(text)

    def flush(self):
        pass

    def close(self):
        self.closed = True


def mode_from_args(args):
    script = shlex.split(" ".join(args[args.index("sh"):]))
    assert script[0] == "sh" and script[1] == "-c"
    words = shlex.split(script[2])
    return words[-1]


class FakeJavaMailboxProcess:
    """Offline stand-in for adb + run-as + app_process DirectUsbMailbox."""

    def __init__(
        self,
        args,
        kwargs,
        *,
        clock_provider=None,
        clock_values=None,
        status_provider=None,
        on_write=None,
        write_ok=True,
        status_err=False,
        silent=False,
        silent_first_c=False,
        probe_err=False,
        malformed_reply=False,
        stale_wrong_ids=0,
        block_write=False,
        eof_on_write=False,
        wait_plan=None,
        overlong_reply=False,
    ):
        self.args = list(args)
        self.kwargs = dict(kwargs)
        self.mode = mode_from_args(self.args)
        self.stdout = FakeStdout()
        self.stdin = FakeStdin(self)
        self.clock_provider = clock_provider
        self.clock_values = list(clock_values) if clock_values is not None else None
        self.status_provider = status_provider
        self.on_write = on_write
        self.write_ok = write_ok
        self.status_err = status_err
        self.silent = silent
        self.silent_first_c = silent_first_c
        self.probe_err = probe_err
        self.malformed_reply = malformed_reply
        self.stale_wrong_ids = stale_wrong_ids
        self.block_write = block_write
        self.eof_on_write = eof_on_write
        self.wait_plan = list(wait_plan) if wait_plan is not None else None
        self.overlong_reply = overlong_reply
        self.write_started = threading.Event()
        self.write_release = threading.Event()
        self.commands = []
        self.requests = []
        self.payloads = []
        self.latest_status = {}
        self.c_count = 0
        self.terminated = False
        self.killed = False
        self.waits = 0
        self._buffer = ""
        self._pending_write_id = None

    def _push_reply(self, op, command_id, status, data=None):
        if self.malformed_reply:
            self.stdout.push("not-a-protocol-line\x1e\n")
            return
        if self.overlong_reply:
            self.stdout.push("x" * (dat._MAX_RESPONSE_CHARS + 128))
            return
        message = "@%s %s %s" % (op, command_id, status)
        if data is not None:
            message += " " + data
        for _ in range(self.stale_wrong_ids):
            self.stdout.push("@%s %d %s\x1e\n" % (op, int(command_id) + 100000, status))
        self.stdout.push(message + "\x1e\n")

    def _clock_value(self):
        if self.clock_values is not None:
            return self.clock_values.pop(0) if self.clock_values else ""
        if self.clock_provider is not None:
            return self.clock_provider()
        return "123456789"

    def _on_write(self, text):
        self._buffer += text
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            if self._pending_write_id is not None:
                command_id = self._pending_write_id
                self._pending_write_id = None
                self.payloads.append(line)
                if self.eof_on_write:
                    self.stdout.finish()
                    continue
                try:
                    request = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    self._push_reply("W", command_id, "err")
                    continue
                self.requests.append(request)
                if self.write_ok:
                    if self.on_write is not None:
                        reply = self.on_write(self.mode, request)
                        if reply is not None:
                            self.latest_status[self.mode] = (
                                reply if isinstance(reply, str) else json.dumps(reply)
                            )
                    self._push_reply("W", command_id, "ok")
                else:
                    self._push_reply("W", command_id, "err")
                continue
            parts = line.split(" ", 1)
            op = parts[0]
            command_id = parts[1] if len(parts) > 1 else ""
            self.commands.append((op, command_id))
            if op == "Q":
                self.stdout.finish()
                continue
            if self.silent:
                continue
            if self.silent_first_c and op == "C" and self.c_count == 0:
                self.c_count += 1
                continue
            if self.eof_on_write:
                self.stdout.finish()
                continue
            if op == "C":
                self.c_count += 1
                if self.probe_err:
                    self._push_reply("C", command_id, "err")
                else:
                    self._push_reply("C", command_id, "ok", self._clock_value())
            elif op == "S":
                if self.status_err:
                    self._push_reply("S", command_id, "err")
                    continue
                status_text = (
                    self.status_provider(self.mode)
                    if self.status_provider is not None
                    else self.latest_status.get(self.mode)
                )
                if status_text is None:
                    self._push_reply("S", command_id, "missing")
                else:
                    self._push_reply("S", command_id, "ok", status_text)
            elif op == "W":
                self._pending_write_id = command_id
            else:
                self._push_reply("E", command_id, "err")

    def poll(self):
        return None if not self.terminated else 0

    def terminate(self):
        self.terminated = True
        self.write_release.set()
        self.stdout.finish()

    def kill(self):
        self.killed = True
        self.write_release.set()
        self.stdout.finish()

    def wait(self, timeout=None):
        self.waits += 1
        if self.wait_plan:
            outcome = self.wait_plan.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        return 0


def make_factory(**options):
    processes = []

    def factory(args, **kwargs):
        process = FakeJavaMailboxProcess(args, kwargs, **options)
        processes.append(process)
        return process

    return factory, processes


def make_echo_status():
    def on_write(mode, request):
        return json.dumps({"mode": mode, "seq": request.get("seq")})

    return on_write


def android_threads():
    return [
        thread
        for thread in threading.enumerate()
        if thread.name in ("direct-bridge-android-reader", "direct-bridge-android-writer")
        and thread.is_alive()
    ]


class JavaMailboxTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            dat.subprocess,
            "Popen",
            side_effect=AssertionError("real adb must not run"),
        )
        self.addCleanup(patcher.stop)
        patcher.start()
        patcher2 = mock.patch.object(
            dat.subprocess,
            "run",
            side_effect=AssertionError("real adb must not run"),
        )
        self.addCleanup(patcher2.stop)
        patcher2.start()
        self._threads_before = len(android_threads())

    def tearDown(self):
        deadline = time.monotonic() + 1.0
        while android_threads() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(android_threads()), self._threads_before)

    def assertErrorCode(self, code, fn, *args, **kwargs):
        with self.assertRaises((djm.AndroidUsbConfigError, djm.AndroidUsbTransportError)) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    # ------------------------------------------------------------------
    # Validation and fixed argv construction
    # ------------------------------------------------------------------

    def test_lab_apk_path_validation_is_strict_and_package_specific(self):
        for good in (
            APK,
            LEGACY_APK,
            "/data/app/~~A-b_1.2==/com.fastshare.app.directlab-0==/base.apk",
            "/data/app/~~x/com.fastshare.app.directlab-y/base.apk",
        ):
            with self.subTest(good=good):
                self.assertEqual(djm.validate_lab_apk_path(good), good)

        bad_paths = [
            None,
            5,
            "",
            " ",
            "base.apk",
            "/data/app/~~abc/com.fastshare.app.directlab-1/base.apk\n",
            "/data/app/~~abc/com.fastshare.app.directlab-1/base.apk ",
            "/data/app/~~abc/com.fastshare.app.directlab-1/base.apk;id",
            "/data/app/~~abc/com.fastshare.app.directlab-1/base.apk'",
            "/data/app/~~abc/com.fastshare.app.directlab-1/base.apk\"",
            "/data/app/~~abc/com.fastshare.app.directlab-1/$base.apk",
            "/data/app/~~abc/com.fastshare.app.directlab-1/`base.apk",
            "/data/app/~~abc/com.fastshare.app.directlab-1/../base.apk",
            "/data/app/~~abc/com.fastshare.app.directlab-1/split_config.arm64_v8a.apk",
            "/data/app/~~abc/com.fastshare.app/base.apk",
            "/data/app/~~abc/com.fastshare.app.directlab/base.apk",
            "/data/app/~~abc/com.fastshare.app.directlab-/base.apk",
            "/data/app/~~/com.fastshare.app.directlab-1/base.apk",
            "/data/app/~~abc//com.fastshare.app.directlab-1/base.apk",
            "/data/app/~~abc/other.com.fastshare.app.directlab-1/base.apk",
            "/data/local/tmp/com.fastshare.app.directlab-1/base.apk",
            "/data/app/~~abc/com.fastshare.app.directlab-1/base.apk\0",
            "/data/app/~~abc/com.fastshare.app.directlab-1/base.apk/",
            "/data/app/" + "a" * 600 + "/base.apk",
        ]
        for bad in bad_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(djm.AndroidUsbConfigError) as caught:
                    djm.validate_lab_apk_path(bad)
                self.assertEqual(caught.exception.code, "android_lab_apk_path_invalid")

    def test_mode_script_and_tokens_exact_fixed_argv(self):
        for mode in ("radio", "file"):
            with self.subTest(mode=mode):
                script = djm.android_java_mailbox_script(mode, APK)
                self.assertEqual(
                    script,
                    "CLASSPATH=%s app_process /system/bin %s %s"
                    % (APK, djm.ANDROID_JAVA_MAIN_CLASS, mode),
                )
                tokens = djm.android_java_mailbox_tokens(mode, APK)
                self.assertEqual(
                    tokens[:5],
                    ["shell", "run-as", "com.fastshare.app.directlab", "sh", "-c"],
                )
                self.assertEqual(len(tokens), 6)
                self.assertEqual(
                    shlex.split(" ".join(tokens)),
                    [
                        "shell",
                        "run-as",
                        "com.fastshare.app.directlab",
                        "sh",
                        "-c",
                        script,
                    ],
                )
                self.assertIn("CLASSPATH=" + APK, tokens[-1])
                self.assertIn("app_process /system/bin", tokens[-1])
                self.assertIn("com.fastshare.app.DirectUsbMailbox " + mode, tokens[-1])
                self.assertEqual(tokens[-1].count("'"), 2)
                self.assertNotIn(";", tokens[-1])
                self.assertNotIn("|", tokens[-1])
                self.assertNotIn("&", tokens[-1])
                self.assertNotIn("`", tokens[-1])
                self.assertNotIn("$(", tokens[-1])
                self.assertEqual(tokens.count("shell"), 1)
                self.assertEqual(tokens.count("run-as"), 1)
        for bad_mode in (None, "", "clock", "RADIO", "radio ", "radio;id", 1, "file\n"):
            with self.subTest(mode=bad_mode):
                with self.assertRaises(djm.AndroidUsbConfigError) as caught:
                    djm.android_java_mailbox_tokens(bad_mode, APK)
                self.assertEqual(caught.exception.code, "android_java_mailbox_mode_invalid")

    def test_session_and_factory_configuration_validation(self):
        factory_fn, _ = make_factory()
        bad_configs = [
            ({"adb_path": ""}, "android_adb_path_invalid"),
            ({"adb_path": " "}, "android_adb_path_invalid"),
            ({"serial": "192.168.1.5:5555"}, "android_usb_serial_invalid"),
            ({"serial": "emulator-5554"}, "android_usb_serial_invalid"),
            ({"serial": "adb-123._adb-tls-connect._tcp"}, "android_usb_serial_invalid"),
            ({"serial": "bad serial"}, "android_usb_serial_invalid"),
            ({"popen_factory": "nope"}, "android_popen_factory_invalid"),
            ({"command_timeout_s": 0}, "android_command_timeout_invalid"),
            ({"command_timeout_s": -1}, "android_command_timeout_invalid"),
            ({"command_timeout_s": float("nan")}, "android_command_timeout_invalid"),
            ({"command_timeout_s": True}, "android_command_timeout_invalid"),
            ({"close_timeout_s": 0}, "android_close_timeout_invalid"),
            ({"probe_timeout_s": 0}, "android_probe_timeout_invalid"),
            ({"probe_timeout_s": -1}, "android_probe_timeout_invalid"),
            ({"probe_timeout_s": float("inf")}, "android_probe_timeout_invalid"),
            ({"lab_apk_path": "/data/app/~~x/com.fastshare.app-1/base.apk"},
             "android_lab_apk_path_invalid"),
        ]
        for overrides, code in bad_configs:
            with self.subTest(overrides=overrides):
                kwargs = {"lab_apk_path": APK, "popen_factory": factory_fn}
                kwargs.update(overrides)
                with self.assertRaises(djm.AndroidUsbConfigError) as caught:
                    djm.AndroidJavaMailboxSession("radio", **kwargs)
                self.assertEqual(caught.exception.code, code)
                with self.assertRaises(djm.AndroidUsbConfigError) as caught:
                    djm.java_mailbox_factory(**kwargs)
                self.assertEqual(caught.exception.code, code)
        with self.assertRaises(djm.AndroidUsbConfigError) as caught:
            djm.AndroidJavaMailboxSession("clock", lab_apk_path=APK, popen_factory=factory_fn)
        self.assertEqual(caught.exception.code, "android_java_mailbox_mode_invalid")

    def test_factory_is_optional_lazy_and_creates_separate_typed_sessions(self):
        factory_fn, processes = make_factory()
        factory = djm.java_mailbox_factory(
            lab_apk_path=APK,
            adb_path="/sdk/platform-tools/adb",
            serial="USB-SERIAL-01",
            popen_factory=factory_fn,
            command_timeout_s=1.5,
            close_timeout_s=0.2,
            probe_timeout_s=0.7,
        )
        self.assertEqual(processes, [])
        radio = factory.radio()
        file_session = factory.file()
        called = factory("radio")
        called_file = factory("file")
        pair = factory.pair()
        self.assertIsInstance(radio, djm.AndroidJavaRadioMailboxSession)
        self.assertIsInstance(file_session, djm.AndroidJavaFileMailboxSession)
        self.assertIsInstance(called, djm.AndroidJavaRadioMailboxSession)
        self.assertIsInstance(called_file, djm.AndroidJavaFileMailboxSession)
        self.assertEqual(len(pair), 2)
        self.assertIsInstance(pair[0], djm.AndroidJavaRadioMailboxSession)
        self.assertIsInstance(pair[1], djm.AndroidJavaFileMailboxSession)
        self.assertEqual(len({id(item) for item in (radio, file_session, called, called_file, *pair)}), 6)
        self.assertEqual(processes, [])
        for item in (radio, file_session, called, called_file, *pair):
            self.assertEqual(item._adb_path, "/sdk/platform-tools/adb")
            self.assertEqual(item._serial, "USB-SERIAL-01")
            self.assertEqual(item._command_timeout_s, 1.5)
            self.assertEqual(item._close_timeout_s, 0.2)
            self.assertEqual(item._probe_timeout_s, 0.7)
            item.close()
        with self.assertRaises(djm.AndroidUsbConfigError) as caught:
            factory("clock")
        self.assertEqual(caught.exception.code, "android_java_mailbox_mode_invalid")

    # ------------------------------------------------------------------
    # Persistent protocol, separate radio/file paths and readiness probe
    # ------------------------------------------------------------------

    def test_radio_and_file_sessions_are_separate_and_probe_before_activation(self):
        statuses = {}
        seen_writes = []

        def on_write(mode, request):
            seen_writes.append((mode, dict(request)))
            statuses[mode] = json.dumps({"mode": mode, "seq": request["seq"]})
            return statuses[mode]

        def status_provider(mode):
            return statuses.get(mode)

        factory_fn, processes = make_factory(
            clock_provider=lambda: "987654321",
            on_write=on_write,
            status_provider=status_provider,
        )
        factory = djm.java_mailbox_factory(
            lab_apk_path=APK,
            adb_path="/sdk/adb",
            serial="USB-1",
            popen_factory=factory_fn,
        )
        radio = factory.radio()
        file_session = factory.file()
        self.addCleanup(radio.close)
        self.addCleanup(file_session.close)
        self.assertEqual(processes, [])

        # First radio write must probe C id 1, then W id 2.
        radio.write_request('{"seq":1}', 0.5)
        self.assertEqual(len(processes), 1)
        radio_proc = processes[0]
        self.assertEqual(radio_proc.mode, "radio")
        self.assertEqual(
            radio_proc.args,
            ["/sdk/adb", "-d", "-s", "USB-1"]
            + djm.android_java_mailbox_tokens("radio", APK),
        )
        self.assertEqual(radio_proc.commands, [("C", "1"), ("W", "2")])
        self.assertEqual(radio_proc.payloads, ['{"seq":1}'])
        self.assertEqual(radio_proc.requests, [{"seq": 1}])
        self.assertEqual(radio.read_status(0.5), statuses["radio"])
        self.assertEqual(radio_proc.commands, [("C", "1"), ("W", "2"), ("S", "3")])
        self.assertEqual(radio.read_uptime(0.5), 987654321)
        self.assertEqual(radio.read_elapsed_realtime_ms(0.5), 987654321)
        self.assertEqual(
            radio_proc.commands,
            [("C", "1"), ("W", "2"), ("S", "3"), ("C", "4"), ("C", "5")],
        )

        # First file operation (status read) must probe C id 1, then S id 2.
        self.assertIsNone(file_session.read_status(0.5))
        self.assertEqual(len(processes), 2)
        file_proc = processes[1]
        self.assertEqual(file_proc.mode, "file")
        self.assertEqual(file_proc.args[4:7], ["shell", "run-as", "com.fastshare.app.directlab"])
        self.assertEqual(file_proc.commands, [("C", "1"), ("S", "2")])
        self.assertIn("DirectUsbMailbox file", file_proc.args[-1])
        self.assertIn("DirectUsbMailbox radio", radio_proc.args[-1])

        file_session.write_request('{"seq":7}', 0.5)
        self.assertEqual(file_proc.commands, [("C", "1"), ("S", "2"), ("W", "3")])
        self.assertEqual(file_proc.payloads, ['{"seq":7}'])
        self.assertEqual(file_session.read_status(0.5), statuses["file"])
        self.assertEqual(radio.read_status(0.5), statuses["radio"])
        # Both processes stay alive and are reused; radio never got file data.
        self.assertEqual(len(processes), 2)
        self.assertEqual([item[0] for item in seen_writes], ["radio", "file"])
        self.assertEqual([item[1]["seq"] for item in seen_writes], [1, 7])
        self.assertEqual(radio_proc.requests, [{"seq": 1}])
        self.assertEqual(file_proc.requests, [{"seq": 7}])

        radio.close()
        file_session.close()
        self.assertTrue(radio_proc.terminated)
        self.assertTrue(file_proc.terminated)
        self.assertGreaterEqual(radio_proc.waits, 1)
        self.assertGreaterEqual(file_proc.waits, 1)

    def test_startup_probe_failures_block_activation_and_never_fallback(self):
        cases = [
            ({"probe_err": True}, "android_uptime_failed"),
            ({"clock_values": ["12.34"]}, "android_uptime_invalid"),
            ({"clock_values": ["-1"]}, "android_uptime_invalid"),
            ({"clock_values": [""]}, "android_uptime_invalid"),
            ({"malformed_reply": True}, "android_reply_invalid"),
            ({"eof_on_write": True}, "android_process_eof"),
        ]
        for options, code in cases:
            with self.subTest(options=options):
                factory_fn, processes = make_factory(**options)
                session = djm.AndroidJavaRadioMailboxSession(
                    lab_apk_path=APK,
                    popen_factory=factory_fn,
                    probe_timeout_s=0.2,
                )
                self.addCleanup(session.close)
                with self.assertRaises(djm.AndroidUsbTransportError) as caught:
                    session.write_request('{"seq":1}', 0.2)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(len(processes), 1)
                self.assertEqual(processes[0].commands, [("C", "1")])
                self.assertEqual(processes[0].payloads, [])
                # Broken process is never restarted/replaced.
                with self.assertRaises(djm.AndroidUsbTransportError) as caught:
                    session.write_request('{"seq":2}', 0.2)
                self.assertEqual(caught.exception.code, "android_process_unavailable")
                with self.assertRaises(djm.AndroidUsbTransportError) as caught:
                    session.read_status(0.2)
                self.assertEqual(caught.exception.code, "android_process_unavailable")
                self.assertEqual(len(processes), 1)
                session.close()

        # Silent probe: bounded timeout, no W/S command ever sent.
        factory_fn, processes = make_factory(silent=True)
        session = djm.AndroidJavaFileMailboxSession(
            lab_apk_path=APK,
            popen_factory=factory_fn,
            command_timeout_s=1.0,
            probe_timeout_s=0.05,
        )
        self.addCleanup(session.close)
        started = time.monotonic()
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            session.write_request('{"seq":1}', 1.0)
        self.assertEqual(caught.exception.code, "android_command_timeout")
        self.assertLess(time.monotonic() - started, 0.8)
        self.assertEqual(processes[0].commands, [("C", "1")])
        self.assertEqual(processes[0].payloads, [])
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            session.write_request('{"seq":2}', 1.0)
        self.assertEqual(caught.exception.code, "android_process_unavailable")
        self.assertEqual(len(processes), 1)
        session.close()

        # Silent first C followed by a late real C: still fail closed.
        factory_fn, processes = make_factory(silent_first_c=True)
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK,
            popen_factory=factory_fn,
            probe_timeout_s=0.05,
        )
        self.addCleanup(session.close)
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            session.write_request('{"seq":1}', 0.5)
        self.assertEqual(caught.exception.code, "android_command_timeout")
        self.assertEqual(processes[0].payloads, [])
        session.close()

    def test_stale_ids_are_ignored_during_probe_and_commands(self):
        factory_fn, processes = make_factory(
            clock_provider=lambda: "111",
            on_write=make_echo_status(),
            stale_wrong_ids=2,
        )
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK,
            popen_factory=factory_fn,
            probe_timeout_s=0.5,
        )
        self.addCleanup(session.close)
        session.write_request('{"seq":4}', 0.5)
        self.assertEqual(processes[0].commands, [("C", "1"), ("W", "2")])
        self.assertEqual(json.loads(session.read_status(0.5))["seq"], 4)
        self.assertEqual(session.read_uptime(0.5), 111)
        session.close()

    def test_clock_ms_parsing_and_explicit_probe(self):
        factory_fn, processes = make_factory(
            clock_values=["123456789", "123456790", "123456791", "123456792"]
        )
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK,
            popen_factory=factory_fn,
            probe_timeout_s=0.5,
        )
        self.addCleanup(session.close)
        # probe() starts, runs automatic C probe id 1, then C id 2.
        self.assertEqual(session.probe(0.5), 123456790)
        self.assertEqual(processes[0].commands, [("C", "1"), ("C", "2")])
        self.assertEqual(session.read_uptime(0.5), 123456791)
        self.assertEqual(session.read_elapsed_realtime_ms(0.5), 123456792)
        self.assertEqual(processes[0].commands, [("C", "1"), ("C", "2"), ("C", "3"), ("C", "4")])
        session.close()

        # Invalid C data after a valid probe is rejected without trusting it.
        for bad in (
            "12.34",
            "-1",
            "",
            "123 456",
            "1234567890123456789",
            "abc",
            "1e3",
            "\u0661\u0662\u0663",
            "123\n",
        ):
            with self.subTest(bad=bad):
                factory_fn2, processes2 = make_factory(
                    clock_values=["100", bad, "200"]
                )
                session2 = djm.AndroidJavaRadioMailboxSession(
                    lab_apk_path=APK,
                    popen_factory=factory_fn2,
                    probe_timeout_s=0.5,
                )
                self.addCleanup(session2.close)
                with self.assertRaises(djm.AndroidUsbTransportError) as caught:
                    session2.read_uptime(0.5)
                self.assertEqual(caught.exception.code, "android_uptime_invalid")
                # Process is still protocol-healthy; the next valid C works.
                self.assertEqual(session2.read_uptime(0.5), 200)
                self.assertEqual(processes2[0].commands, [("C", "1"), ("C", "2"), ("C", "3")])
                session2.close()

    def test_write_status_errors_and_payload_bounds(self):
        # Write failure reported by Java -> fixed code, no fallback.
        factory_fn, processes = make_factory(write_ok=False)
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK, popen_factory=factory_fn
        )
        self.addCleanup(session.close)
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            session.write_request('{"seq":1}', 0.5)
        self.assertEqual(caught.exception.code, "android_write_failed")
        self.assertEqual(processes[0].commands, [("C", "1"), ("W", "2")])
        session.close()

        # Missing status returns None after probe; status err fails closed.
        factory_fn, processes = make_factory(status_provider=lambda mode: None)
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK, popen_factory=factory_fn
        )
        self.addCleanup(session.close)
        self.assertIsNone(session.read_status(0.5))
        self.assertEqual(processes[0].commands, [("C", "1"), ("S", "2")])
        session.close()

        factory_fn, processes = make_factory(status_err=True)
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK, popen_factory=factory_fn
        )
        self.addCleanup(session.close)
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            session.read_status(0.5)
        self.assertEqual(caught.exception.code, "android_command_failed")
        session.close()

        # Status bytes are returned unchanged (including trailing newline).
        raw_status = '{"session":"abc","seq":9}\n'
        factory_fn, processes = make_factory(status_provider=lambda mode: raw_status)
        session = djm.AndroidJavaFileMailboxSession(
            lab_apk_path=APK, popen_factory=factory_fn
        )
        self.addCleanup(session.close)
        self.assertEqual(session.read_status(0.5), raw_status)
        session.close()

        # Payload validation happens before starting/probing any process.
        factory_fn, processes = make_factory()
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK, popen_factory=factory_fn
        )
        self.addCleanup(session.close)
        for bad in (
            5,
            None,
            '{"a":1}\n{"b":2}',
            '{"a":1}\r',
            '\ud800',
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(djm.AndroidUsbTransportError) as caught:
                    session.write_request(bad, 0.5)
                self.assertEqual(caught.exception.code, "android_request_not_serializable")
        too_large = "a" * (djm.JAVA_MAILBOX_MAX_PAYLOAD_BYTES + 1)
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            session.write_request(too_large, 0.5)
        self.assertEqual(caught.exception.code, "android_request_too_large")
        self.assertEqual(processes, [])
        # Exactly the bound is accepted, and one trailing newline is stripped.
        exact_json = '{"pad":"' + "a" * (djm.JAVA_MAILBOX_MAX_PAYLOAD_BYTES - 10) + '"}'
        self.assertEqual(len(exact_json.encode("utf-8")), djm.JAVA_MAILBOX_MAX_PAYLOAD_BYTES)
        session.write_request(exact_json + "\n", 1.0)
        self.assertEqual(processes[0].payloads, [exact_json])
        self.assertEqual(processes[0].commands, [("C", "1"), ("W", "2")])
        session.close()

    def test_response_framing_bounds_malformed_reply_and_timeout(self):
        # Overlong response without record separator is bounded and broken.
        factory_fn, processes = make_factory(overlong_reply=True)
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK, popen_factory=factory_fn, probe_timeout_s=0.5
        )
        self.addCleanup(session.close)
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            session.read_uptime(0.5)
        self.assertEqual(caught.exception.code, "android_read_failed")
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            session.read_uptime(0.5)
        self.assertEqual(caught.exception.code, "android_process_unavailable")
        session.close()

        # Unresponsive command after a good probe respects command deadline.
        factory_fn, processes = make_factory(silent=True)
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK,
            popen_factory=factory_fn,
            command_timeout_s=0.05,
            probe_timeout_s=0.05,
        )
        self.addCleanup(session.close)
        started = time.monotonic()
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            session.read_status(0.05)
        self.assertEqual(caught.exception.code, "android_command_timeout")
        self.assertLess(time.monotonic() - started, 0.8)
        session.close()

    def test_close_is_idempotent_bounded_and_closed_operations_fail(self):
        factory_fn, processes = make_factory(
            clock_provider=lambda: "555",
            on_write=make_echo_status(),
        )
        session = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK, popen_factory=factory_fn
        )
        session.write_request('{"seq":1}', 0.5)
        proc = processes[0]
        session.close()
        session.close()
        self.assertTrue(proc.terminated)
        self.assertGreaterEqual(proc.waits, 1)
        for call in (
            lambda: session.write_request('{"seq":2}', 0.2),
            lambda: session.read_status(0.2),
            lambda: session.read_uptime(0.2),
            lambda: session.probe(0.2),
        ):
            with self.assertRaises(djm.AndroidUsbTransportError) as caught:
                call()
            self.assertEqual(caught.exception.code, "android_transport_closed")
        self.assertEqual(len(processes), 1)

        # Terminate timeout uses bounded kill fallback.
        proc2 = FakeJavaMailboxProcess(
            ["adb", "-d", "shell", "run-as", "com.fastshare.app.directlab",
             "sh", "-c", "CLASSPATH=%s app_process /system/bin "
             "com.fastshare.app.DirectUsbMailbox radio" % APK],
            {},
            wait_plan=[dat.subprocess.TimeoutExpired("adb", 0.5), 0],
        )
        bounded = djm.AndroidJavaRadioMailboxSession(
            lab_apk_path=APK, popen_factory=lambda args, **kwargs: proc2
        )
        self.assertEqual(bounded.read_uptime(0.5), 123456789)
        started = time.monotonic()
        bounded.close()
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertTrue(proc2.terminated)
        self.assertTrue(proc2.killed)
        self.assertEqual(proc2.waits, 2)
        bounded.close()

        # Blocked stdin write is bounded by probe deadline and close terminates.
        factory_fn2, processes2 = make_factory(block_write=True)
        blocked = djm.AndroidJavaFileMailboxSession(
            lab_apk_path=APK,
            popen_factory=factory_fn2,
            command_timeout_s=0.05,
            probe_timeout_s=0.05,
        )
        self.addCleanup(blocked.close)
        started = time.monotonic()
        with self.assertRaises(djm.AndroidUsbTransportError) as caught:
            blocked.write_request('{"seq":1}', 0.05)
        self.assertEqual(caught.exception.code, "android_command_timeout")
        self.assertLess(time.monotonic() - started, 0.8)
        self.assertTrue(processes2[0].write_started.is_set())
        self.assertEqual(processes2[0].commands, [])
        started = time.monotonic()
        blocked.close()
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertTrue(processes2[0].terminated)
        self.assertTrue(processes2[0].write_release.is_set())

    # ------------------------------------------------------------------
    # Source and integration safety contracts
    # ------------------------------------------------------------------

    def test_java_source_contract_fixed_paths_protocol_and_no_shell_or_keys(self):
        source = JAVA_PATH.read_text(encoding="utf-8")
        self.assertIn("package com.fastshare.app;", source)
        self.assertIn("public final class DirectUsbMailbox", source)
        self.assertIn("public static void main(String[] args)", source)
        self.assertIn("SystemClock.elapsedRealtime()", source)
        self.assertIn("android.system.Os", source)
        self.assertIn("Os.getuid()", source)
        self.assertIn("Os.geteuid()", source)
        self.assertIn("uid < 10000", source)
        self.assertIn("uid != euid", source)
        self.assertIn('new File(".").getCanonicalPath()', source)
        self.assertIn('PRIVATE_CWD = "/data/user/0/com.fastshare.app.directlab"', source)
        self.assertIn('LEGACY_CWD = "/data/data/com.fastshare.app.directlab"', source)
        self.assertIn("Os.lstat(cwd)", source)
        self.assertIn("OsConstants.S_ISDIR(stat.st_mode)", source)
        self.assertIn("stat.st_uid != uid", source)
        self.assertIn("(stat.st_mode & 0077) != 0", source)
        self.assertIn("Os.lstat(path)", source)
        self.assertIn("Os.open(tmpPath", source)
        self.assertIn("Os.fstat(fd)", source)
        self.assertIn("Os.fchmod(fd, FILE_MODE)", source)
        self.assertIn("Os.write(fd", source)
        self.assertIn("Os.rename(tmpPath, requestPath)", source)
        self.assertIn("Os.remove(tmpPath)", source)
        self.assertIn("OsConstants.O_NOFOLLOW", source)
        self.assertIn("OsConstants.O_CLOEXEC", source)
        self.assertIn("OsConstants.O_EXCL", source)
        self.assertIn("OsConstants.O_RDONLY", source)
        self.assertIn("RECORD_SEPARATOR = 0x1e", source)
        self.assertIn("MAX_COMMAND_BYTES = 64", source)
        self.assertIn("MAX_PAYLOAD_BYTES = 65536", source)
        self.assertIn("MAX_STATUS_BYTES = 65536", source)
        self.assertIn("MAX_DRAIN_BYTES = 1048576", source)
        self.assertIn("MAX_ID_DIGITS = 18", source)
        self.assertIn("args.length != 1", source)
        self.assertIn("MODE_RADIO", source)
        self.assertIn("MODE_FILE", source)
        self.assertIn("RADIO_REQUEST = \"files/direct-bridge/request.json\"", source)
        self.assertIn("RADIO_REQUEST_TMP = \"files/direct-bridge/request.json.tmp\"", source)
        self.assertIn("RADIO_STATUS = \"files/direct-bridge/status.json\"", source)
        self.assertIn("FILE_REQUEST = \"files/direct-bridge/file-request.json\"", source)
        self.assertIn("FILE_REQUEST_TMP = \"files/direct-bridge/file-request.json.tmp\"", source)
        self.assertIn("FILE_STATUS = \"files/direct-bridge/file-status.json\"", source)
        self.assertIn("sendStatus(out, 'C'", source)
        self.assertIn("sendStatus(out, 'W'", source)
        self.assertIn("sendStatus(out, 'E'", source)
        self.assertIn("sendStatus(out, 'S'", source)
        self.assertIn("readAndSendStatus", source)
        self.assertIn("if (op == 'Q')", source)
        self.assertIn("if (op == 'C')", source)
        self.assertIn("if (op == 'W')", source)
        self.assertIn("if (op == 'S')", source)
        self.assertIn("LineReader", source)
        self.assertIn("TOO_LONG", source)
        self.assertIn("FATAL", source)
        self.assertIn('"@" + op', source)
        self.assertIn('" ok "', source)
        self.assertIn('"missing"', source)
        self.assertIn('"err"', source)

        lowered = source.lower()
        for forbidden in (
            "runtime.getruntime",
            "processbuilder",
            ".exec(",
            "class.forname",
            "system.getenv",
            "getenv(",
            "keystore",
            "sharedpreferences",
            "/proc/",
            "args[1]",
            "randomaccessfile",
            "filesdir",
            "getexternalfilesdir",
            "getcanonicalfile",
            "uri.parse",
            "intent",
            "activity",
            "service",
            "broadcastreceiver",
            "contentprovider",
            "exported",
        ):
            self.assertNotIn(forbidden, lowered)
        # Only fixed relative paths plus the two fixed absolute cwd constants.
        absolute_paths = set(re.findall(r'"(/[^"\n]*)"', source))
        self.assertEqual(
            absolute_paths,
            {"/data/user/0/com.fastshare.app.directlab",
             "/data/data/com.fastshare.app.directlab"},
        )
        self.assertIn('new File(".")', source)
        self.assertEqual(source.count("new File("), 1)
        # No manifest component was added for this class.
        manifest = DEBUG_MANIFEST.read_text(encoding="utf-8")
        self.assertNotIn("DirectUsbMailbox", manifest)

    def test_python_module_safety_contract_and_ast(self):
        source = MODULE_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    self.assertNotIn(func.id, ("eval", "exec", "compile", "__import__"))
                if isinstance(func, ast.Attribute):
                    self.assertNotIn(func.attr, ("system", "popen", "execv", "spawnv"))
        self.assertEqual(imported, {"__future__", "queue", "re", "shlex", "time",
                                    "collections", "typing", "direct_android_transport"})
        self.assertNotIn("__main__", source)
        self.assertNotIn("argparse", source)
        self.assertNotIn("shell=True", source)
        self.assertNotIn("/proc/uptime", source)
        self.assertNotIn("keystore", source.lower())
        self.assertNotIn("SharedPreferences", source)
        self.assertNotIn("subprocess", source)
        for name in (
            "AndroidJavaMailboxSession",
            "AndroidJavaRadioMailboxSession",
            "AndroidJavaFileMailboxSession",
            "AndroidJavaMailboxFactory",
            "java_mailbox_factory",
            "validate_lab_apk_path",
            "validate_java_mailbox_mode",
            "android_java_mailbox_script",
            "android_java_mailbox_tokens",
        ):
            self.assertIn(name, djm.__all__)
        # Tokens are fixed apart from the validated path/mode; hostile input
        # is rejected before any argv/script string is built.
        with self.assertRaises(djm.AndroidUsbConfigError):
            djm.android_java_mailbox_tokens("radio", APK + "; id")
        with self.assertRaises(djm.AndroidUsbConfigError):
            djm.android_java_mailbox_tokens("radio", "/data/app/~~x/com.fastshare.app.directlab-1/base.apk\nid")


if __name__ == "__main__":
    unittest.main()
