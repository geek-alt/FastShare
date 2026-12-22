"""Offline tests for optional AppStreams platform.json reader. No adb or device."""
import json
import re
import subprocess
import sys
import threading
import time
import unittest
from collections import deque
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import direct_app_reads as reads
import direct_parallel_reads as parallel
from direct_fast_monitor import FastMonitorPolicy

UID = "10708"
OTHER_UID = "10799"
SERIAL = "LABUSB123"
ADB = "adb"
MARKER_RE = re.compile(r"echo ([0-9a-f]{32,64}); while")
STREAM_PATTERNS = (
    ("connectivity", "dumpsys connectivity"),
    ("wifi_status", "cmd wifi status"),
    ("routes", "ip -4 route show table all"),
    ("uid_routes", "ip -4 route get 1.1.1.1 uid 10708"),
    ("tcp_ss", "ss -tan"),
    ("mobile", "/proc/net/dev"),
)
DEFAULT_SECTIONS = {
    "connectivity": "connectivity-text",
    "wifi_status": "wifi-status-text",
    "uid_routes": "uid-routes-text",
    "routes": "routes-text",
    "tcp_ss": "tcp-text",
    "mobile": "netdev-1\n@second\nnetdev-2",
}
DROPPED = ("package", "window", "location", "thermal")
EXPECTED_READS = ("connectivity", "wifi_status", "routes", "uid_routes", "tcp_ss", "mobile")
EXPECTED_RESULT_KEYS = {
    "connectivity", "wifi_status", "routes", "uid_routes", "tcp_ss",
    "net_dev_1", "net_dev_2", "_platform",
}
PLATFORM_RESULT_KEYS = {
    "version", "uid", "seq", "start_ms", "end_ms", "nearby", "local_network",
    "precise", "location", "location_mode", "foreground", "active", "thermal",
    "start_host",
}


def make_policy(offset=5000, uid=UID, uncertainty=10, lag=10):
    return SimpleNamespace(
        uid=uid,
        guard=SimpleNamespace(
            _clock_offset_ms=offset,
            policy=FastMonitorPolicy(clock_uncertainty_ms=uncertainty,
                                     transport_lag_allowance_ms=lag),
        ),
    )


def platform_dict(**overrides):
    value = {
        "version": 1, "uid": int(UID), "seq": 1,
        "start_ms": 100000, "end_ms": 100040,
        "nearby": True, "local_network": True, "precise": True,
        "location": True, "location_mode": 3, "foreground": True, "active": True,
        "thermal": 2,
    }
    value.update(overrides)
    return value


def fresh_frame(seq=1, *, age_ms=60, duration=40, offset=5000,
                min_start_ms=None, allowance=20, uid=UID, **overrides):
    """Frame whose conservative age is about age_ms at this instant."""
    now_ms = int(time.monotonic() * 1000.0)
    start_ms = now_ms + allowance - age_ms - offset
    if min_start_ms is not None:
        start_ms = max(start_ms, min_start_ms + 1)
    value = platform_dict(seq=seq, uid=int(uid), start_ms=start_ms,
                          end_ms=start_ms + duration, **overrides)
    return value, json.dumps(value, separators=(",", ":"))


def frame_json(**overrides):
    return json.dumps(platform_dict(**overrides), separators=(",", ":"))


_EOF = object()


class FakeStdin:
    def __init__(self, owner):
        self.owner = owner
        self.closed = False

    def write(self, data):
        if self.closed:
            raise ValueError("stdin_closed")
        if "\n" in data:
            self.owner.on_trigger()
        return len(data)

    def flush(self):
        pass

    def close(self):
        self.closed = True


class FakeStdout:
    def __init__(self):
        import queue
        self.queue = queue.Queue()
        self.closed = False

    def push(self, line):
        if not self.closed:
            self.queue.put(line)

    def readline(self, size=-1):
        item = self.queue.get()
        if item is _EOF:
            return ""
        if size is None or size < 0:
            return item
        return item[:size]

    def close(self):
        if not self.closed:
            self.closed = True
            self.queue.put(_EOF)


class FakeProcess:
    def __init__(self, on_trigger, initial=None):
        self.stdin = FakeStdin(self)
        self.stdout = FakeStdout()
        self.stderr = None
        self._on_trigger = on_trigger
        self.returncode = None
        self.triggers = 0
        self.terminated = False
        if initial is not None:
            self.stdout.push(initial)

    def on_trigger(self):
        if self.returncode is not None:
            return
        self.triggers += 1
        self._on_trigger(self)

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        if self.returncode is None:
            self.returncode = 0
        self.stdout.queue.put(_EOF)

    def kill(self):
        self.terminate()

    def wait(self, timeout=None):
        return self.returncode


class FakeAdb:
    """Offline adb/run-as double with a trigger-driven private platform file."""

    def __init__(self, *, serial=SERIAL, run_as_uid=UID, package_line=None,
                 sections=None, shell_start=10.0, shell_end=10.05):
        self.serial = serial
        self.run_as_uid = run_as_uid
        self.package_line = (f"package:{reads.ANDROID_PACKAGE} uid:{run_as_uid}"
                             if package_line is None else package_line)
        self.sections = dict(DEFAULT_SECTIONS)
        if sections:
            self.sections.update(sections)
        self._shell_base_start = shell_start
        self._shell_duration = shell_end - shell_start
        self.shell_start = shell_start
        self.shell_end = shell_end
        self.call_index = -1
        self.popen_calls = []
        self.check_calls = []
        self.processes = []
        self.shell_processes = {}
        self.platform_process = None
        self.platform_handler = None
        self.platform_frames = deque()

    def check_output(self, argv, timeout=None, text=None, stderr=None):
        args = list(argv)
        self.check_calls.append(args)
        if args[-1] == "getprop ro.serialno":
            return self.serial + "\n"
        if args[-4:] == ["run-as", reads.ANDROID_PACKAGE, "id", "-u"]:
            return self.run_as_uid + "\n"
        if "cmd" in args and "package" in args and "list" in args and "--user" in args:
            return self.package_line + "\n"
        raise subprocess.CalledProcessError(1, args)

    def popen(self, argv, **kwargs):
        args = list(argv)
        self.popen_calls.append((args, kwargs))
        if args[4:7] == ["shell", "run-as", reads.ANDROID_PACKAGE] and args[7:9] == ["sh", "-c"]:
            process = FakeProcess(self._platform_trigger)
            self.platform_process = process
            self.processes.append(process)
            return process
        if args[4:7] == ["shell", "-T", "sh"] and args[7] == "-c":
            script = args[8]
            found = MARKER_RE.search(script)
            if not found:
                raise AssertionError("missing stream marker wrapper")
            marker = found.group(1)
            key = None
            for name, pattern in STREAM_PATTERNS:
                if pattern in script:
                    key = name
                    break
            if key is None:
                raise AssertionError("unexpected stream script")
            process = FakeProcess(
                lambda proc, _key=key, _marker=marker: self._shell_trigger(proc, _key, _marker),
                initial=marker + "\n")
            self.shell_processes[key] = process
            self.processes.append(process)
            return process
        raise AssertionError("unexpected adb Popen: " + repr(args))

    def _shell_trigger(self, process, key, marker):
        if key == "connectivity":
            self.call_index += 1
            self.shell_start = self._shell_base_start + self.call_index
            self.shell_end = self.shell_start + self._shell_duration
        text = f"{self.sections[key]}\n{marker} {self.shell_start} {self.shell_end}\n"
        for line in text.splitlines(keepends=True):
            process.stdout.push(line)

    def _platform_trigger(self, process):
        if callable(self.platform_handler):
            line = self.platform_handler(process.triggers)
        elif self.platform_frames:
            line = self.platform_frames.popleft()
        else:
            line = None
        if line is not None:
            if not line.endswith("\n"):
                line += "\n"
            process.stdout.push(line)

    def queue_frames(self, *frames):
        self.platform_frames.extend(frames)


class AppStreamsFixture(unittest.TestCase):
    def make(self, controller=None, policy=None, **kwargs):
        if controller is None:
            controller = FakeAdb(**kwargs)
        streams = reads.AppStreams(ADB, SERIAL, policy or make_policy())
        return controller, streams

    def open(self, controller, policy=None):
        return patch.object(subprocess, "check_output", side_effect=controller.check_output), \
            patch.object(subprocess, "Popen", side_effect=controller.popen), \
            reads.AppStreams(ADB, SERIAL, policy or make_policy())


class ConfigAndParseTests(unittest.TestCase):
    def test_appstreams_inherits_and_drops_exact_shell_reads(self):
        self.assertTrue(issubclass(reads.AppStreams, parallel.PreservationStreams))
        policy = make_policy()
        streams = reads.AppStreams(ADB, SERIAL, policy)
        try:
            self.assertIsInstance(streams, parallel.PreservationStreams)
            self.assertEqual(streams.uid, UID)
            self.assertEqual(set(streams.reads), set(EXPECTED_READS))
            legacy = parallel.PreservationStreams(ADB, SERIAL, policy=policy)
            try:
                self.assertEqual(streams.reads["uid_routes"], legacy.reads["uid_routes"])
                for key in EXPECTED_READS:
                    self.assertEqual(streams.reads[key], parallel.READS[key]
                                     if key in parallel.READS else legacy.reads[key])
                for key in DROPPED:
                    self.assertIn(key, legacy.reads)
                    self.assertNotIn(key, streams.reads)
                self.assertIn("uid_routes", streams.reads)
            finally:
                legacy.close()
            # uid_routes omitted without any bound policy (AppStreams requires one).
            with self.assertRaises(ValueError):
                reads.AppStreams(ADB, SERIAL, None)
        finally:
            streams.close()
        self.assertTrue(streams.closed)
        streams.close()

    def test_policy_uid_and_calibrated_guard_required(self):
        bad_policies = (
            None,
            SimpleNamespace(uid=UID),
            SimpleNamespace(uid=UID, guard=SimpleNamespace(_clock_offset_ms=None)),
            SimpleNamespace(uid=UID, guard=SimpleNamespace(_clock_offset_ms=True)),
            SimpleNamespace(uid=UID, guard=SimpleNamespace(_clock_offset_ms=1.5)),
            SimpleNamespace(uid="10708; id", guard=SimpleNamespace(_clock_offset_ms=0)),
            SimpleNamespace(uid="1079", guard=SimpleNamespace(_clock_offset_ms=0)),
        )
        for policy in bad_policies:
            with self.subTest(policy=policy):
                with self.assertRaises(ValueError):
                    reads.AppStreams(ADB, SERIAL, policy)
        with self.assertRaises(ValueError):
            reads.AppStreams(ADB, "wireless:5555", make_policy())
        streams = reads.AppStreams(ADB, SERIAL, make_policy(offset=-12345))
        try:
            self.assertEqual(streams.uid, UID)
        finally:
            streams.close()

    def test_platform_script_and_args_are_fixed_and_builtin_only(self):
        script = reads.android_platform_script()
        self.assertEqual(reads.ANDROID_PLATFORM_REL, "files/direct-bridge/platform.json")
        self.assertTrue(script.startswith("while "))
        self.assertIn("IFS= read -r v < files/direct-bridge/platform.json", script)
        self.assertIn('printf "%s\\n" "$v"', script)
        self.assertIn('v=""', script)
        for forbidden in ("cat ", "dumpsys", "settings", "run-as", "rm ", ">", "sleep", ";"):
            if forbidden == ";":
                self.assertEqual(script.count(";"), 4)
            else:
                self.assertNotIn(forbidden, script)
        args = reads.android_platform_args(ADB, SERIAL)
        self.assertEqual(args[:9], [ADB, "-d", "-s", SERIAL, "shell", "run-as",
                                    "com.fastshare.app.directlab", "sh", "-c"])
        self.assertEqual(args[9], "'" + script + "'")
        self.assertEqual(len(args), 10)
        for bad_serial in ("", "emulator-5554", "192.168.1.5:5555", "x;y", "bad serial"):
            with self.assertRaises(ValueError):
                reads.android_platform_args(ADB, bad_serial)
        with self.assertRaises(ValueError):
            reads.android_platform_args("", SERIAL)

    def test_strict_platform_json_accepts_exact_schema_and_location_modes(self):
        for mode in (1, 2, 3):
            value = platform_dict(location_mode=mode)
            parsed = reads.parse_platform_json(json.dumps(value), UID)
            self.assertEqual(parsed, value)
            self.assertEqual(set(parsed), reads.PLATFORM_KEYS)
            self.assertEqual(reads.parse_platform_json(json.dumps(value), int(UID)), value)
        # Booleans are real booleans; false evidence is valid schema evidence.
        value = platform_dict(nearby=False, local_network=False, precise=False,
                              foreground=False, active=False, thermal=0)
        self.assertEqual(reads.parse_platform_json(json.dumps(value), UID), value)
        # Real UI visibility and service activity are independent booleans.
        background_active = platform_dict(foreground=False, active=True)
        self.assertEqual(
            reads.parse_platform_json(json.dumps(background_active), UID),
            background_active,
        )

    def test_strict_json_rejects_malformed_duplicate_extra_and_missing(self):
        valid = json.dumps(platform_dict())
        bad_texts = [
            "", "null", "[]", "not json", valid + " trailing", "NaN", "{\"version\":NaN}",
            valid[:-1] + ', "extra": 1}', json.dumps({k: v for k, v in platform_dict().items() if k != "seq"}),
            '{"version":1,"version":1}', valid.replace('"seq": 1', '"seq": 1, "seq": 1'),
            "{" + json.dumps("uid") + ":10708}",
        ]
        for text in bad_texts:
            with self.subTest(text=text[:60]):
                with self.assertRaises(ValueError):
                    reads.parse_platform_json(text, UID)
        # Exact key set: dropping any field or adding any field fails.
        for key in list(platform_dict()):
            value = platform_dict()
            del value[key]
            with self.subTest(missing=key):
                with self.assertRaises(ValueError):
                    reads.parse_platform_json(json.dumps(value), UID)
        with self.assertRaises(ValueError):
            reads.parse_platform_json(json.dumps(platform_dict(extra=True)), UID)

    def test_platform_schema_field_types_uid_and_location_rules(self):
        bad = [
            {"version": 2}, {"version": True}, {"version": 1.0}, {"version": "1"},
            {"uid": OTHER_UID}, {"uid": str(UID)}, {"uid": True}, {"uid": 999},
            {"seq": 0}, {"seq": -1}, {"seq": True}, {"seq": 1.0}, {"seq": "1"},
            {"start_ms": -1}, {"start_ms": 100050}, {"end_ms": 99999},
            {"start_ms": 100000.0}, {"end_ms": True}, {"end_ms": 100101},
            {"nearby": 1}, {"local_network": "true"}, {"precise": None},
            {"location": 1}, {"foreground": 0}, {"active": 0},
            {"active": "true"}, {"active": None}, {"location_mode": 0},
            {"location_mode": 4}, {"location_mode": True}, {"location_mode": "3"},
            {"location": False, "location_mode": 3}, {"location": False, "location_mode": 1},
            {"thermal": True}, {"thermal": "2"}, {"thermal": 2.0},
        ]
        for override in bad:
            with self.subTest(override=override):
                with self.assertRaises(ValueError):
                    reads.parse_platform_json(json.dumps(platform_dict(**override)), UID)
        # Exactly 100 ms collection is permitted; 101 ms is rejected.
        reads.parse_platform_json(json.dumps(platform_dict(end_ms=100100)), UID)
        with self.assertRaises(ValueError):
            reads.parse_platform_json(json.dumps(platform_dict(end_ms=100101)), UID)
        for bad_uid in (None, "", "10708; id", OTHER_UID):
            with self.assertRaises(ValueError):
                reads.parse_platform_json(json.dumps(platform_dict()), bad_uid)
        with self.assertRaises(ValueError):
            reads.parse_platform_json(json.dumps(platform_dict()) * 4000, UID)

    def test_platform_time_is_conservative_fresh_and_rejects_stale_future(self):
        # offset host-device; allowance default 10 + 10 = 20 ms.
        sample = platform_dict(start_ms=100000, end_ms=100040)
        host_start = reads.validate_platform_time(
            sample, offset_ms=5000, now_ms=105020)
        self.assertAlmostEqual(host_start, 104.98, places=9)
        self.assertAlmostEqual(105.020 - host_start, 0.040, places=9)
        # 249 ms effective age accepted, exactly 250 ms rejected.
        accepted = reads.validate_platform_time(sample, offset_ms=5000, now_ms=105229)
        self.assertAlmostEqual(accepted, 104.98, places=9)
        with self.assertRaises(ValueError):
            reads.validate_platform_time(sample, offset_ms=5000, now_ms=105230)
        with self.assertRaises(ValueError):
            reads.validate_platform_time(sample, offset_ms=5000, now_ms=106000)
        # Up to the allowance in the future is tolerated as clock drift.
        near_future = platform_dict(start_ms=105025, end_ms=105025)
        self.assertAlmostEqual(
            reads.validate_platform_time(near_future, offset_ms=0, now_ms=105020),
            105.005, places=9)
        far_future = platform_dict(start_ms=105041, end_ms=105045)
        with self.assertRaises(ValueError):
            reads.validate_platform_time(far_future, offset_ms=0, now_ms=105020)
        # A future collection end beyond allowance is rejected even if start is old.
        future_end = platform_dict(start_ms=100000, end_ms=105041)
        with self.assertRaises(ValueError):
            reads.validate_platform_time(future_end, offset_ms=0, now_ms=105020)
        # Invalid clock/timestamp inputs never become accepted evidence.
        for kwargs in (
            {"offset_ms": None}, {"offset_ms": True}, {"now_ms": None},
            {"uncertainty_ms": -1}, {"transport_lag_allowance_ms": True},
        ):
            base = {"offset_ms": 0, "now_ms": 105020}
            base.update(kwargs)
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    reads.validate_platform_time(sample, **base)
        with self.assertRaises(ValueError):
            reads.validate_platform_time({"start_ms": 0}, offset_ms=0, now_ms=0)


class AppStreamsIntegrationTests(AppStreamsFixture):
    def test_idle_tcp_only_reads_the_existing_tcp_pipe(self):
        controller = FakeAdb()
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                self.assertEqual(streams.read_idle_tcp().strip(), "tcp-text")
                self.assertEqual(controller.platform_process.triggers, 0)
                self.assertGreater(streams.last, 0)

    def test_enter_verifies_serial_package_uid_and_spawns_one_persistent_platform(self):
        controller = FakeAdb()
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                self.assertEqual(set(controller.shell_processes), set(EXPECTED_READS))
                self.assertNotIn("package", controller.shell_processes)
                self.assertEqual(len(controller.processes), 7)
                self.assertIsNotNone(controller.platform_process)
                # Identity checks: exact serial, app UID, package UID mapping.
                self.assertEqual(controller.check_calls[0],
                                 [ADB, "-d", "-s", SERIAL, "shell", "-T", "getprop ro.serialno"])
                self.assertIn([ADB, "-d", "-s", SERIAL, "shell", "run-as",
                               "com.fastshare.app.directlab", "id", "-u"], controller.check_calls)
                self.assertIn([ADB, "-d", "-s", SERIAL, "shell", "cmd", "package", "list",
                               "packages", "--user", "0", "-U", "com.fastshare.app.directlab"],
                              controller.check_calls)
                self.assertEqual(streams.platform_args[4:9],
                                 ["shell", "run-as", "com.fastshare.app.directlab", "sh", "-c"])
                self.assertEqual(streams.platform_args[-1], "'" + reads.android_platform_script() + "'")
                self.assertEqual(controller.platform_process.triggers, 0)
            self.assertTrue(streams.closed)
            self.assertTrue(controller.platform_process.terminated)
            self.assertTrue(all(p.terminated for p in controller.processes))

    def test_wrong_uid_or_wrong_package_fails_closed_and_closes_everything(self):
        cases = (
            ({"run_as_uid": OTHER_UID}, "android_app_uid_mismatch"),
            ({"run_as_uid": UID, "package_line": f"package:{reads.ANDROID_PACKAGE} uid:{OTHER_UID}"},
             "android_app_package_mismatch"),
            ({"run_as_uid": UID, "package_line": "package:com.fastshare.app uid:10708"},
             "android_app_package_mismatch"),
        )
        for kwargs, message in cases:
            with self.subTest(message=message, kwargs=kwargs):
                controller = FakeAdb(**kwargs)
                with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                        patch.object(subprocess, "Popen", side_effect=controller.popen):
                    streams = reads.AppStreams(ADB, SERIAL, make_policy())
                    with self.assertRaises(RuntimeError) as caught:
                        streams.__enter__()
                    self.assertEqual(str(caught.exception), message)
                self.assertTrue(streams.closed)
                self.assertIsNone(controller.platform_process)
                self.assertEqual(set(controller.shell_processes), set(EXPECTED_READS))
                self.assertTrue(all(p.terminated for p in controller.processes))

    def test_identity_command_failure_closes_started_shell_streams(self):
        controller = FakeAdb()

        def failing_check(argv, **kwargs):
            if list(argv)[-4:] == ["run-as", reads.ANDROID_PACKAGE, "id", "-u"]:
                raise subprocess.CalledProcessError(1, argv)
            return controller.check_output(argv, **kwargs)

        with patch.object(subprocess, "check_output", side_effect=failing_check), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with self.assertRaises(RuntimeError) as caught:
                streams = reads.AppStreams(ADB, SERIAL, make_policy())
                streams.__enter__()
        self.assertEqual(str(caught.exception), "android_app_unavailable")
        self.assertTrue(streams.closed)
        self.assertTrue(all(p.terminated for p in controller.processes))

    def test_serial_mismatch_is_rejected_by_inherited_enter(self):
        controller = FakeAdb(serial="OTHERDEVICE")
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with self.assertRaises(RuntimeError):
                reads.AppStreams(ADB, SERIAL, make_policy()).__enter__()
        self.assertEqual(controller.processes, [])

    def test_call_returns_raw_remaining_shell_sections_and_validated_platform(self):
        controller = FakeAdb()
        frame, text = fresh_frame(seq=7, age_ms=60, duration=40)
        now_ms = int(time.monotonic() * 1000.0)
        controller.queue_frames(text)
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                result = streams()
                self.assertEqual(set(result), EXPECTED_RESULT_KEYS)
                self.assertNotIn("package", result)
                self.assertNotIn("window", result)
                self.assertNotIn("location", result)
                self.assertNotIn("thermal", result)
                for key in ("connectivity", "wifi_status", "uid_routes", "routes", "tcp_ss"):
                    self.assertIsInstance(result[key], str)
                    self.assertTrue(result[key].startswith(DEFAULT_SECTIONS[key]))
                self.assertIn("netdev-1", result["net_dev_1"])
                self.assertTrue(result["net_dev_2"].startswith("netdev-2"))
                platform = result["_platform"]
                self.assertEqual(set(platform), PLATFORM_RESULT_KEYS)
                for key, value in frame.items():
                    self.assertEqual(platform[key], value)
                expected_start = (frame["start_ms"] + 5000 - 20) / 1000.0
                self.assertEqual(platform["start_host"], expected_start)
                age = time.monotonic() - platform["start_host"]
                self.assertTrue(0.0 <= age < 0.25, age)
                self.assertEqual(controller.platform_process.triggers, 1)
                self.assertEqual(controller.platform_process.poll(), None)
                self.assertEqual(len(controller.popen_calls), 7)
            self.assertTrue(controller.platform_process.terminated)

    def test_multiple_calls_reuse_persistent_platform_and_advance(self):
        controller = FakeAdb()
        base_now = int(time.monotonic() * 1000.0)
        base_start = base_now + 20 - 60 - 5000  # effective age ~60 ms
        frames = []
        for i in range(3):
            value = platform_dict(seq=10 + i, start_ms=base_start + i,
                                  end_ms=base_start + i + 30)
            frames.append(json.dumps(value, separators=(",", ":")))
        controller.queue_frames(*frames)
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                seen = [streams()["_platform"] for _ in range(3)]
                self.assertEqual([p["seq"] for p in seen], [10, 11, 12])
                self.assertTrue(seen[0]["start_host"] < seen[1]["start_host"] < seen[2]["start_host"])
                self.assertEqual(len(controller.processes), 7)
                self.assertEqual(controller.platform_process.triggers, 3)
            self.assertEqual(len(controller.popen_calls), 7)

    def test_duplicate_frame_waits_boundedly_for_fresh_advancing_frame(self):
        controller = FakeAdb()
        first, first_text = fresh_frame(seq=1, age_ms=60)
        second, second_text = fresh_frame(seq=2, age_ms=60, min_start_ms=first["start_ms"])
        controller.queue_frames(first_text, first_text, second_text)
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                one = streams()["_platform"]
                # Shell completion depends on processing the duplicate in parallel.
                advanced = threading.Event()
                receive, read = streams._receive_platform, streams._read
                def next_platform(deadline):
                    result = receive(deadline)
                    advanced.set()
                    return result
                def blocked_shell(process):
                    self.assertTrue(advanced.wait(.1))
                    return read(process)
                with patch.object(streams, "_receive_platform", next_platform), patch.object(
                        streams, "_read", blocked_shell):
                    two = streams()["_platform"]
                self.assertEqual(one["seq"], 1)
                self.assertEqual(two["seq"], 2)
                self.assertGreater(two["start_ms"], one["start_ms"])
                self.assertGreater(two["start_host"], one["start_host"])
                self.assertEqual(controller.platform_process.triggers, 3)
                self.assertEqual(controller.platform_process.poll(), None)
                self.assertEqual(len(controller.popen_calls), 7)

    def test_persistent_duplicate_is_rejected_within_existing_limit(self):
        controller = FakeAdb()
        first, first_text = fresh_frame(seq=1, age_ms=60)
        controller.platform_handler = lambda trigger: first_text
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            streams = reads.AppStreams(ADB, SERIAL, make_policy())
            streams.__enter__()
            self.assertEqual(streams()["_platform"]["seq"], 1)
            began = time.perf_counter()
            with self.assertRaises(RuntimeError) as caught:
                streams()
            elapsed = time.perf_counter() - began
            self.assertEqual(str(caught.exception), "android_platform_duplicate_timeout")
            self.assertGreaterEqual(elapsed, 0.05)
            self.assertLess(elapsed, 0.10)
            self.assertTrue(streams.closed)
            self.assertTrue(controller.platform_process.terminated)
            self.assertGreater(controller.platform_process.triggers, 2)
            with self.assertRaises(RuntimeError):
                streams()

    def test_sequence_regression_and_same_seq_mismatch_are_rejected(self):
        # seq regression
        controller = FakeAdb()
        first, first_text = fresh_frame(seq=5, age_ms=60)
        second, second_text = fresh_frame(seq=4, age_ms=60, min_start_ms=first["start_ms"])
        controller.queue_frames(first_text, second_text)
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                self.assertEqual(streams()["_platform"]["seq"], 5)
                with self.assertRaises(RuntimeError) as caught:
                    streams()
                self.assertEqual(str(caught.exception), "android_platform_seq_regression")
                self.assertTrue(streams.closed)
        # same seq, changed payload
        controller = FakeAdb()
        first, first_text = fresh_frame(seq=5, age_ms=60)
        changed, changed_text = fresh_frame(seq=5, age_ms=60, min_start_ms=first["start_ms"],
                                            thermal=3)
        changed["start_ms"] = first["start_ms"]
        changed["end_ms"] = first["end_ms"]
        changed_text = json.dumps(changed, separators=(",", ":"))
        controller.queue_frames(first_text, changed_text)
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                self.assertEqual(streams()["_platform"]["seq"], 5)
                with self.assertRaises(RuntimeError) as caught:
                    streams()
                self.assertEqual(str(caught.exception), "android_platform_seq_mismatch")
                self.assertTrue(streams.closed)

    def test_sequence_advance_with_non_advancing_start_ms_is_rejected(self):
        controller = FakeAdb()
        first, first_text = fresh_frame(seq=1, age_ms=60)
        second = platform_dict(seq=2, start_ms=first["start_ms"], end_ms=first["start_ms"] + 10)
        controller.queue_frames(first_text, json.dumps(second, separators=(",", ":")))
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                streams()
                with self.assertRaises(RuntimeError) as caught:
                    streams()
                self.assertEqual(str(caught.exception), "android_platform_time_regression")
                self.assertTrue(streams.closed)

    def test_invalid_stale_future_and_wrong_uid_frames_fail_closed(self):
        now_ms = int(time.monotonic() * 1000.0)
        fresh_value, fresh_text = fresh_frame(seq=1, age_ms=60)
        cases = (
            ("android_platform_json_invalid", "not-json"),
            ("android_platform_schema_invalid", json.dumps(platform_dict(extra=1))),
            ("android_platform_uid_mismatch", frame_json(uid=int(OTHER_UID))),
            ("android_platform_seq_invalid", frame_json(seq=0)),
            ("android_platform_collection_too_slow", frame_json(
                start_ms=now_ms - 5000 - 20, end_ms=now_ms - 5000 - 20 + 101)),
            ("android_platform_stale", json.dumps(platform_dict(
                seq=1, start_ms=now_ms - 5000 - 500, end_ms=now_ms - 5000 - 500 + 40),
                separators=(",", ":"))),
            ("android_platform_time_future", json.dumps(platform_dict(
                seq=1, start_ms=now_ms - 5000 + 200, end_ms=now_ms - 5000 + 240),
                separators=(",", ":"))),
            ("android_platform_location_mode_invalid", frame_json(location_mode=0)),
            ("android_platform_location_mode_invalid", frame_json(location_mode=4)),
            ("android_platform_location_disabled", frame_json(location=False)),
            ("android_platform_boolean_invalid", frame_json(nearby=1)),
            ("android_platform_thermal_invalid", frame_json(thermal=True)),
        )
        for message, text in cases:
            with self.subTest(message=message, text=text[:50]):
                controller = FakeAdb()
                controller.queue_frames(text)
                with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                        patch.object(subprocess, "Popen", side_effect=controller.popen):
                    streams = reads.AppStreams(ADB, SERIAL, make_policy())
                    streams.__enter__()
                    with self.assertRaises(RuntimeError) as caught:
                        streams()
                    self.assertEqual(str(caught.exception), message)
                    self.assertTrue(streams.closed)
                    self.assertTrue(controller.platform_process.terminated)

    def test_location_mode_1_and_2_are_accepted(self):
        for mode in (1, 2):
            controller = FakeAdb()
            value, text = fresh_frame(seq=1, age_ms=60, location_mode=mode)
            controller.queue_frames(text)
            with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                    patch.object(subprocess, "Popen", side_effect=controller.popen):
                with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                    platform = streams()["_platform"]
                    self.assertEqual(platform["location_mode"], mode)
                    self.assertIs(platform["location"], True)

    def test_platform_read_timeout_and_eof_fail_closed(self):
        # Trigger produces no line: bounded read timeout closes everything.
        controller = FakeAdb()
        controller.platform_handler = lambda trigger: None
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            streams = reads.AppStreams(ADB, SERIAL, make_policy())
            streams.__enter__()
            began = time.perf_counter()
            with self.assertRaises(TimeoutError) as caught:
                streams()
            elapsed = time.perf_counter() - began
            self.assertEqual(str(caught.exception), "android_platform_timeout")
            self.assertLess(elapsed, 0.20)
            self.assertTrue(streams.closed)
            self.assertTrue(controller.platform_process.terminated)
        # Remote process exits: EOF is an unavailable platform source.
        controller = FakeAdb()
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            streams = reads.AppStreams(ADB, SERIAL, make_policy())
            streams.__enter__()
            controller.platform_process.returncode = 1
            with self.assertRaises(RuntimeError) as caught:
                streams()
            self.assertEqual(str(caught.exception), "android_platform_unavailable")
            self.assertTrue(streams.closed)

    def test_unchanged_shell_collection_slow_and_mobile_split_failure_close(self):
        # Device /proc/uptime span over 100 ms is still rejected.
        controller = FakeAdb(shell_start=10.0, shell_end=10.101)
        value, text = fresh_frame(seq=1, age_ms=60)
        controller.queue_frames(text)
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                with self.assertRaises(RuntimeError) as caught:
                    streams()
                self.assertEqual(str(caught.exception), "android_collection_too_slow")
                self.assertTrue(streams.closed)
        # Missing @second separator is not synthesized.
        controller = FakeAdb(sections={"mobile": "only-one-read"})
        value, text = fresh_frame(seq=1, age_ms=60)
        controller.queue_frames(text)
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, make_policy()) as streams:
                with self.assertRaises(ValueError):
                    streams()
                self.assertTrue(streams.closed)

    def test_closed_or_unentered_streams_are_not_callable(self):
        streams = reads.AppStreams(ADB, SERIAL, make_policy())
        with self.assertRaises(RuntimeError) as caught:
            streams()
        self.assertEqual(str(caught.exception), "android_platform_unavailable")
        streams.close()
        with self.assertRaises(RuntimeError) as caught:
            streams()
        self.assertEqual(str(caught.exception), "android_reader_closed")

    def test_custom_guard_allowances_are_used_conservatively(self):
        controller = FakeAdb()
        # allowance = 30 + 40 = 70 ms; start_host must subtract both parts.
        policy = make_policy(uncertainty=30, lag=40)
        now_ms = int(time.monotonic() * 1000.0)
        start_ms = now_ms + 70 - 160 - 5000
        value = platform_dict(seq=1, start_ms=start_ms, end_ms=start_ms + 40)
        controller.queue_frames(json.dumps(value, separators=(",", ":")))
        with patch.object(subprocess, "check_output", side_effect=controller.check_output), \
                patch.object(subprocess, "Popen", side_effect=controller.popen):
            with reads.AppStreams(ADB, SERIAL, policy) as streams:
                platform = streams()["_platform"]
                self.assertEqual(platform["start_host"], (start_ms + 5000 - 70) / 1000.0)
                self.assertLess(time.monotonic() - platform["start_host"], 0.25)
                self.assertGreaterEqual(time.monotonic() - platform["start_host"], 0.0)


if __name__ == "__main__":
    unittest.main()
