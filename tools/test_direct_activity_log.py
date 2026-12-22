import json
import os
import stat
import tempfile
import threading
import time
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import direct_activity_log as activity


_MISSING = object()


class SimGuard:
    def __init__(
        self,
        *,
        seq=1,
        age_s=0.0,
        healthy=True,
        sample_error=None,
        return_value=_MISSING,
    ):
        self._lock = threading.Lock()
        self.seq = seq
        self.sampled_s = time.monotonic() - age_s
        self.healthy = healthy
        self.sample_error = sample_error
        self.return_value = return_value
        self.gate = None
        self.calls = 0

    def current_sample(self):
        if self.gate is not None:
            self.gate.wait(2.0)
        self.calls += 1
        if self.sample_error is not None:
            raise self.sample_error
        if self.return_value is not _MISSING:
            return self.return_value
        with self._lock:
            return self.seq, self.sampled_s


class SimManager:
    def __init__(self, guards, *, failure_reason=None, healthy=True):
        self.guards = guards
        self.failure_reason = failure_reason
        self.healthy = healthy


class ActivityLogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = {"LOCALAPPDATA": str(self.root)}
        self.directory = self.root / "FastShare"
        self.path = self.directory / "direct-activity.jsonl"

    def _log(self, **kwargs):
        kwargs.setdefault("env", self.env)
        kwargs.setdefault("interval_s", 0.01)
        kwargs.setdefault("max_duration_s", 5.0)
        return activity.ActivityLog(**kwargs)

    def _read_lines(self):
        deadline = time.monotonic() + 0.5
        while True:
            try:
                if not self.path.exists():
                    return []
                return self.path.read_text(encoding="utf-8").splitlines()
            except (FileNotFoundError, PermissionError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.002)

    def _events(self):
        return [json.loads(line) for line in self._read_lines()]

    @staticmethod
    def _wait(predicate, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.005)
        return predicate()

    def _wait_for_samples(self, count=1):
        return self._wait(
            lambda: sum(
                1
                for event in self._events()
                if event.get("event") == "sample"
            )
            >= count
        )

    def test_normal_lifecycle_logs_fixed_schema_and_joins_daemon(self):
        manager = SimManager(
            {
                "android": SimGuard(seq=7, age_s=0.2),
                "windows": SimGuard(seq=8, age_s=0.05),
            }
        )
        log = self._log()
        self.assertTrue(log.start(manager))
        thread = log._thread
        self.assertTrue(thread.daemon)
        self.assertIsNot(thread, threading.current_thread())
        self.assertTrue(self._wait_for_samples(2))
        self.assertTrue(log.close())
        self.assertEqual(log.status, "closed")
        self.assertFalse(thread.is_alive())

        events = self._events()
        self.assertEqual(events[0]["event"], "start")
        self.assertEqual(events[0]["v"], 1)
        self.assertEqual(events[0]["elapsed_ms"], 0)
        self.assertEqual(events[0]["interval_ms"], 10)
        self.assertEqual(events[0]["max_duration_ms"], 5000)

        samples = [event for event in events if event["event"] == "sample"]
        self.assertGreaterEqual(len(samples), 2)
        for event in samples:
            self.assertEqual(
                set(event),
                {
                    "v",
                    "event",
                    "elapsed_ms",
                    "android",
                    "windows",
                    "manager_healthy",
                    "manager_failed",
                },
            )
            for endpoint in activity.ENDPOINTS:
                value = event[endpoint]
                self.assertEqual(set(value), {"seq", "age_ms", "healthy"})
                self.assertIs(type(value["healthy"]), bool)
            self.assertIs(event["manager_healthy"], True)
            self.assertIs(event["manager_failed"], False)
            self.assertEqual(event["android"]["seq"], 7)
            self.assertEqual(event["windows"]["seq"], 8)
            self.assertGreaterEqual(event["android"]["age_ms"], 200)
            self.assertGreaterEqual(event["windows"]["age_ms"], 50)
            self.assertLessEqual(event["android"]["age_ms"], activity.MAX_AGE_MS)
            self.assertIs(event["android"]["healthy"], True)
            self.assertIs(event["windows"]["healthy"], True)

        elapsed = [event["elapsed_ms"] for event in events]
        self.assertEqual(elapsed, sorted(elapsed))
        end = events[-1]
        self.assertEqual(
            set(end), {"v", "event", "elapsed_ms", "status", "samples"}
        )
        self.assertEqual(end["event"], "end")
        self.assertEqual(end["status"], "closed")
        self.assertEqual(end["samples"], len(samples))
        self.assertGreaterEqual(end["elapsed_ms"], samples[-1]["elapsed_ms"])

        line_count = len(self._read_lines())
        self.assertTrue(log.close())
        self.assertEqual(len(self._read_lines()), line_count)

    def test_start_is_nonblocking_and_sampler_runs_in_background(self):
        guard = SimGuard(seq=1)
        guard.gate = threading.Event()
        manager = SimManager(
            {"android": guard, "windows": SimGuard(seq=2)}
        )
        log = self._log()
        try:
            before = time.monotonic()
            self.assertTrue(log.start(manager))
            elapsed = time.monotonic() - before
            self.assertLess(elapsed, 0.5)
            self.assertTrue(log._thread.daemon)
            self.assertEqual(log.status, "starting")
            guard.gate.set()
            self.assertTrue(
                self._wait(
                    lambda: log.status == "running" and self._wait_for_samples(1)
                )
            )
        finally:
            guard.gate.set()
            self.assertTrue(log.close())
        self.assertEqual(log.status, "closed")

    def test_failures_and_malformed_samples_never_leak_raw_values(self):
        secrets = (
            "C:\\Users\\Secret\\FastShare\\mailbox",
            "987654321",
            "203.0.113.77",
            "tok-SECRET-123",
            "private-photo.jpg",
            "device-identity-xyz",
            "raw error: permission denied",
        )
        android = SimGuard(seq=5, age_s=0.0)
        windows = SimGuard(
            healthy=True,
            sample_error=RuntimeError(secrets[6] + " " + " ".join(secrets)),
        )
        manager = SimManager(
            {"android": android, "windows": windows},
            failure_reason="windows:" + secrets[6] + " " + " ".join(secrets),
            healthy=False,
        )
        for index, secret in enumerate(secrets):
            setattr(manager, f"private_{index}", secret)
            setattr(android, f"private_{index}", secret)
            setattr(windows, f"private_{index}", secret)
        manager.path = secrets[0]
        manager.pid = secrets[1]
        manager.address = secrets[2]
        manager.token = secrets[3]
        manager.filename = secrets[4]
        manager.identity = secrets[5]

        log = self._log()
        self.assertTrue(log.start(manager))
        try:
            self.assertTrue(self._wait_for_samples(1))
        finally:
            self.assertTrue(log.close())
        self.assertEqual(log.status, "closed")

        raw = self.path.read_text(encoding="utf-8")
        for secret in secrets:
            self.assertNotIn(secret, raw)
        samples = [
            event for event in self._events() if event["event"] == "sample"
        ]
        self.assertTrue(samples)
        for sample in samples:
            self.assertEqual(sample["android"]["seq"], 5)
            self.assertIsNotNone(sample["android"]["age_ms"])
            self.assertIs(sample["android"]["healthy"], True)
            self.assertEqual(
                sample["windows"],
                {"seq": None, "age_ms": None, "healthy": False},
            )
            self.assertIs(sample["manager_healthy"], False)
            self.assertIs(sample["manager_failed"], True)

    def test_non_integer_sequence_and_bad_sample_are_logged_as_missing(self):
        secrets = ("identity-leak", "C:\\private\\file")
        manager = SimManager(
            {
                "android": SimGuard(
                    healthy=True,
                    return_value=(secrets[0], time.monotonic()),
                ),
                "windows": SimGuard(
                    healthy=True,
                    return_value=secrets[1],
                ),
            }
        )
        log = self._log()
        self.assertTrue(log.start(manager))
        try:
            self.assertTrue(self._wait_for_samples(1))
        finally:
            self.assertTrue(log.close())
        raw = self.path.read_text(encoding="utf-8")
        for secret in secrets:
            self.assertNotIn(secret, raw)
        sample = [
            event for event in self._events() if event["event"] == "sample"
        ][0]
        for endpoint in activity.ENDPOINTS:
            self.assertEqual(
                sample[endpoint],
                {"seq": None, "age_ms": None, "healthy": False},
            )

    def test_existing_log_keeps_only_latest_180_lines_and_cleans_temp(self):
        self.directory.mkdir()
        old_lines = [json.dumps({"old": index}) for index in range(250)]
        self.path.write_text("\n".join(old_lines) + "\n", encoding="utf-8")
        manager = SimManager(
            {"android": SimGuard(seq=1), "windows": SimGuard(seq=2)}
        )
        log = self._log()
        self.assertTrue(log.start(manager))
        try:
            self.assertTrue(self._wait_for_samples(2))
        finally:
            self.assertTrue(log.close())
        lines = self._read_lines()
        self.assertEqual(len(lines), activity.MAX_LINES)
        self.assertEqual(activity.MAX_LINES, 180)
        events = [json.loads(line) for line in lines]
        self.assertEqual(events[-1]["event"], "end")
        old = [event["old"] for event in events if "old" in event]
        self.assertTrue(old)
        self.assertGreater(old[0], 70)
        self.assertEqual(old, list(range(old[0], 250)))
        self.assertEqual(
            sorted(path.name for path in self.directory.iterdir()),
            ["direct-activity.jsonl"],
        )

    def test_atomic_replace_failure_preserves_old_log_and_temp_is_removed(self):
        self.directory.mkdir()
        self.path.write_text('{"old":1}\n', encoding="utf-8")
        manager = SimManager(
            {"android": SimGuard(seq=1), "windows": SimGuard(seq=2)}
        )
        log = self._log()
        raw_error = "C:\\private\\raw-error-token"
        with patch.object(
            activity.os, "replace", side_effect=OSError(raw_error)
        ) as replace:
            self.assertTrue(log.start(manager))
            self.assertTrue(
                self._wait(lambda: log.status == "storage_error")
            )
            self.assertTrue(log.close())
            replace.assert_called()
        self.assertEqual(log.status, "storage_error")
        self.assertEqual(
            self.path.read_text(encoding="utf-8"), '{"old":1}\n'
        )
        self.assertEqual(
            sorted(path.name for path in self.directory.iterdir()),
            ["direct-activity.jsonl"],
        )
        self.assertNotIn("private", self.path.read_text(encoding="utf-8"))

    def test_transient_sharing_denial_is_retried_without_losing_log(self):
        manager = SimManager(
            {"android": SimGuard(seq=1), "windows": SimGuard(seq=2)}
        )
        log = self._log()
        real_replace = os.replace
        calls = {"count": 0}

        def flaky_replace(source, target):
            calls["count"] += 1
            if calls["count"] <= 2:
                raise PermissionError(13, "Access is denied")
            return real_replace(source, target)

        with patch.object(
            activity.os, "replace", side_effect=flaky_replace
        ) as replace:
            self.assertTrue(log.start(manager))
            try:
                self.assertTrue(self._wait_for_samples(1))
            finally:
                self.assertTrue(log.close())
            self.assertGreaterEqual(replace.call_count, 5)
        self.assertEqual(log.status, "closed")
        events = self._events()
        self.assertEqual(events[0]["event"], "start")
        self.assertEqual(events[-1]["event"], "end")
        self.assertEqual(events[-1]["status"], "closed")
        self.assertEqual(
            sorted(path.name for path in self.directory.iterdir()),
            ["direct-activity.jsonl"],
        )

    def test_duration_limit_writes_one_terminal_status(self):
        manager = SimManager(
            {"android": SimGuard(seq=1), "windows": SimGuard(seq=2)}
        )
        log = self._log(interval_s=0.01, max_duration_s=0.05)
        self.assertTrue(log.start(manager))
        self.assertTrue(
            self._wait(
                lambda: log.status
                not in ("idle", "starting", "running")
            )
        )
        self.assertEqual(log.status, "duration_limit")
        self.assertTrue(log.close())
        self.assertFalse(log._thread.is_alive())
        events = self._events()
        self.assertEqual(events[0]["event"], "start")
        self.assertEqual(events[0]["max_duration_ms"], 50)
        self.assertEqual(events[-1]["event"], "end")
        self.assertEqual(events[-1]["status"], "duration_limit")
        samples = [event for event in events if event["event"] == "sample"]
        self.assertEqual(events[-1]["samples"], len(samples))
        self.assertGreaterEqual(len(samples), 1)
        self.assertGreaterEqual(events[-1]["elapsed_ms"], 45)
        self.assertLess(events[-1]["elapsed_ms"], 1000)

        line_count = len(self._read_lines())
        self.assertTrue(log.close())
        self.assertEqual(len(self._read_lines()), line_count)
        self.assertEqual(log.status, "duration_limit")

    def test_invalid_manager_and_bounds_fail_closed_without_files(self):
        log = self._log()
        self.assertFalse(log.start(None))
        self.assertEqual(log.status, "invalid_manager")
        self.assertTrue(log.close())
        self.assertFalse(self.directory.exists())

        incomplete = self._log()
        self.assertFalse(
            incomplete.start(SimpleNamespace(guards={"android": object()}))
        )
        self.assertEqual(incomplete.status, "invalid_manager")
        self.assertTrue(incomplete.close())
        self.assertFalse(self.directory.exists())

        manager = SimManager(
            {"android": SimGuard(seq=1), "windows": SimGuard(seq=2)}
        )
        single_use = self._log()
        self.assertTrue(single_use.start(manager))
        self.assertFalse(single_use.start(manager))
        self.assertTrue(single_use.close())
        self.assertEqual(single_use.status, "closed")

        for kwargs in (
            {"interval_s": 0},
            {"interval_s": -1},
            {"interval_s": 1.01},
            {"interval_s": float("nan")},
            {"interval_s": float("inf")},
            {"max_duration_s": 0},
            {"max_duration_s": -1},
            {"max_duration_s": activity.MAX_DURATION_S + 1},
            {"max_duration_s": float("nan")},
            {"max_duration_s": float("inf")},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    activity.ActivityLog(env=self.env, **kwargs)
        with self.assertRaises(TypeError):
            activity.ActivityLog(env=[])
        self.assertEqual(activity.SAMPLE_INTERVAL_S, 1.0)
        self.assertGreater(activity.MAX_DURATION_S, 0)

    def test_symlink_or_reparse_paths_are_rejected_without_writes(self):
        cases = (
            "root_reparse",
            "fastshare_reparse",
            "fastshare_file",
            "target_reparse",
            "target_link_mode",
            "target_directory",
        )
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                env = {"LOCALAPPDATA": str(root)}
                directory = root / "FastShare"
                target = directory / "direct-activity.jsonl"
                flagged = None
                target_kind = None
                if case in ("fastshare_reparse", "target_reparse", "target_link_mode", "target_directory"):
                    directory.mkdir()
                if case == "fastshare_reparse":
                    flagged = directory
                elif case == "fastshare_file":
                    directory.write_text("not a directory", encoding="utf-8")
                elif case in ("target_reparse", "target_link_mode"):
                    target.write_text('{"old":1}\n', encoding="utf-8")
                    flagged = target
                    target_kind = "file"
                elif case == "target_directory":
                    target.mkdir()
                    target_kind = "directory"
                elif case == "root_reparse":
                    flagged = root

                real_lstat = os.lstat

                def fake_lstat(path, *args, **kwargs):
                    info = real_lstat(path, *args, **kwargs)
                    if flagged is not None and os.path.normcase(
                        os.path.abspath(str(path))
                    ) == os.path.normcase(os.path.abspath(str(flagged))):
                        mode = (
                            (stat.S_IFLNK | 0o777)
                            if case == "target_link_mode"
                            else info.st_mode
                        )
                        return SimpleNamespace(
                            st_mode=mode,
                            st_size=info.st_size,
                            st_file_attributes=0x0400,
                        )
                    return info

                lstat_patch = (
                    patch.object(activity.os, "lstat", side_effect=fake_lstat)
                    if flagged is not None
                    else nullcontext()
                )
                log = activity.ActivityLog(
                    env=env, interval_s=0.01, max_duration_s=1.0
                )
                with lstat_patch:
                    self.assertTrue(
                        log.start(
                            SimManager(
                                {
                                    "android": SimGuard(seq=1),
                                    "windows": SimGuard(seq=2),
                                }
                            )
                        )
                    )
                    self.assertTrue(
                        self._wait(lambda: log.status == "path_rejected")
                    )
                    self.assertTrue(log.close())
                self.assertEqual(log.status, "path_rejected")
                if target_kind == "file":
                    self.assertEqual(
                        target.read_text(encoding="utf-8"), '{"old":1}\n'
                    )
                    self.assertEqual(
                        sorted(path.name for path in directory.iterdir()),
                        ["direct-activity.jsonl"],
                    )
                elif target_kind == "directory":
                    self.assertTrue(target.is_dir())
                    self.assertEqual(list(directory.iterdir()), [target])
                elif case == "fastshare_file":
                    self.assertEqual(
                        directory.read_text(encoding="utf-8"),
                        "not a directory",
                    )
                else:
                    self.assertFalse(target.exists())
                    if directory.exists():
                        self.assertEqual(list(directory.iterdir()), [])

    def test_invalid_localappdata_is_rejected_without_writes(self):
        for env in (
            {},
            {"LOCALAPPDATA": ""},
            {"LOCALAPPDATA": "relative"},
            {"LOCALAPPDATA": "bad\x00path"},
        ):
            with self.subTest(env=env):
                log = activity.ActivityLog(
                    env=env, interval_s=0.01, max_duration_s=1.0
                )
                self.assertTrue(
                    log.start(
                        SimManager(
                            {
                                "android": SimGuard(seq=1),
                                "windows": SimGuard(seq=2),
                            }
                        )
                    )
                )
                self.assertTrue(
                    self._wait(lambda: log.status == "path_rejected")
                )
                self.assertTrue(log.close())
                self.assertEqual(log.status, "path_rejected")

    def test_only_fixed_log_file_is_added_and_mailboxes_are_untouched(self):
        mailbox = self.directory / "direct-bridge"
        mailbox.mkdir(parents=True)
        marker = mailbox / "mailbox.json"
        marker.write_text('{"keep":true}\n', encoding="utf-8")
        unrelated = self.root / "unrelated.txt"
        unrelated.write_text("keep", encoding="utf-8")
        before = {
            path.relative_to(self.root): path.read_bytes()
            for path in self.root.rglob("*")
            if path.is_file()
        }
        manager = SimManager(
            {"android": SimGuard(seq=1), "windows": SimGuard(seq=2)}
        )
        log = self._log()
        self.assertTrue(log.start(manager))
        try:
            self.assertTrue(self._wait_for_samples(1))
        finally:
            self.assertTrue(log.close())
        after = {
            path.relative_to(self.root): path.read_bytes()
            for path in self.root.rglob("*")
            if path.is_file()
        }
        added = set(after) - set(before)
        self.assertEqual(added, {Path("FastShare/direct-activity.jsonl")})
        for relative, content in before.items():
            self.assertEqual(after[relative], content)
        self.assertEqual(
            marker.read_text(encoding="utf-8"), '{"keep":true}\n'
        )


if __name__ == "__main__":
    unittest.main()
