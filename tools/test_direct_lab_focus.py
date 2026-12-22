"""Offline tests for direct_lab_focus worker.json liveness. No devices or UI."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import direct_lab_focus as focus

PID = 42
NOW = 100000
IDENTITY = (PID, r"c:\lab\apps\windows\bin-direct-file\FastShare.exe", 1301)


def worker_record(**overrides):
    data = {
        "version": 1,
        "pid": PID,
        "seq": 7,
        "tick_ms": NOW - 100,
        "armed": True,
    }
    data.update(overrides)
    return data


class WorkerActiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bridge = self.root / "FastShare" / "direct-bridge"
        self.bridge.mkdir(parents=True)
        self.path = self.bridge / "worker.json"
        self.env = {"LOCALAPPDATA": str(self.root)}
        self.now = NOW
        self.tracker = focus.WindowsWorkerTracker()
        self.identity = IDENTITY

    def write_raw(self, raw):
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        self.path.write_bytes(raw)

    def write_json(self, **overrides):
        self.write_raw(json.dumps(worker_record(**overrides)))

    def active(self, pid=PID, *, env=None, tracker=None, identity="same"):
        ident = self.identity if identity == "same" else identity
        with mock.patch.object(focus, "_is_windows", return_value=True), \
                mock.patch.object(
                    focus, "_windows_process_identity", return_value=ident
                ) as identity_mock, \
                mock.patch.object(
                    focus, "_windows_process_image_matches",
                    return_value=ident is not None,
                ), \
                mock.patch.object(
                    focus, "_get_tick_count64", side_effect=lambda: self.now
                ):
            result = focus.windows_worker_active(
                pid,
                env=self.env if env is None else env,
                tracker=self.tracker if tracker is None else tracker,
            )
        return result, identity_mock

    def test_exact_live_worker_and_fresh_heartbeat_return_true(self):
        self.assertEqual(focus.windows_worker_path(self.env), self.path)
        self.assertTrue(focus.windows_bridge_directory_ready(env=self.env))
        self.write_json()
        before = self.path.stat()
        result, identity = self.active()
        self.assertTrue(result)
        identity.assert_called_once_with(PID)
        # Read-only: no writes or mtime change.
        after = self.path.stat()
        self.assertEqual(after.st_size, before.st_size)
        self.assertEqual(after.st_mtime_ns, before.st_mtime_ns)

    def test_benign_atomic_replace_race_is_retried_without_stale_proof(self):
        raw = json.dumps(worker_record(), separators=(",", ":")).encode("utf-8")
        with mock.patch.object(
            focus, "_read_worker_file_once", side_effect=[None, raw]
        ) as reader:
            result, _identity = self.active()
        self.assertTrue(result)
        self.assertEqual(reader.call_count, 2)

    def test_age_boundary_and_future_tick(self):
        self.write_json(seq=1, tick_ms=NOW - 499)
        self.assertTrue(self.active()[0])
        self.write_json(seq=2, tick_ms=NOW - 499)
        self.now = NOW + 1  # age becomes 500 ms
        self.assertFalse(self.active()[0])
        self.write_json(seq=3, tick_ms=NOW - 498)
        self.now = NOW - 499 - 1  # tick is one ms in the future
        self.assertFalse(self.active()[0])
        self.write_json(seq=4, tick_ms=NOW - 499)
        self.now = NOW - 499  # age 0
        self.assertTrue(self.active()[0])

    def test_exact_pid_must_match_worker_and_argument(self):
        self.write_json(pid=PID + 1, seq=1)
        self.assertFalse(self.active()[0])
        self.write_json(pid=PID, seq=2)
        self.assertTrue(self.active()[0])
        self.assertFalse(self.active(PID + 1)[0])

    def test_invalid_pid_or_non_windows_or_process_mismatch_fails_closed(self):
        self.write_json()
        for pid in (0, -1, True, None, "42", 0x100000000, 42.0):
            with self.subTest(pid=pid):
                result, identity = self.active(pid=pid)
                self.assertFalse(result)
                identity.assert_not_called()
        with mock.patch.object(focus, "_is_windows", return_value=False), \
                mock.patch.object(focus, "_windows_process_identity") as identity:
            self.assertFalse(focus.windows_worker_active(PID, env=self.env))
            identity.assert_not_called()
        with mock.patch.object(focus, "_is_windows", return_value=True), \
                mock.patch.object(focus, "_windows_process_identity", return_value=None), \
                mock.patch.object(
                    focus, "_windows_process_image_matches", return_value=False
                ), \
                mock.patch.object(focus, "_get_tick_count64") as tick:
            self.assertFalse(
                focus.windows_worker_active(
                    PID, env=self.env, tracker=focus.WindowsWorkerTracker()
                )
            )
            tick.assert_not_called()

    def test_tick_clock_failure_returns_false(self):
        self.write_json()
        with mock.patch.object(focus, "_is_windows", return_value=True), \
                mock.patch.object(
                    focus, "_windows_process_identity", return_value=IDENTITY
                ), \
                mock.patch.object(
                    focus, "_get_tick_count64", side_effect=OSError("clock")
                ):
            self.assertFalse(
                focus.windows_worker_active(
                    PID, env=self.env, tracker=self.tracker
                )
            )

    def test_strict_utf8_json_object_and_exact_schema(self):
        cases = [
            ("empty", b""),
            ("whitespace", b"  \n"),
            ("invalid_utf8", b"\xff\xfe"),
            ("utf8_bom", b"\xef\xbb\xbf" + json.dumps(worker_record()).encode()),
            ("not_object", json.dumps([worker_record()]).encode()),
            ("malformed", b"{"),
            ("duplicate_key", (
                '{"version":1,"pid":42,"seq":7,"tick_ms":99900,"armed":true,"seq":8}'
            ).encode()),
            ("nan", (
                '{"version":1,"pid":42,"seq":7,"tick_ms":NaN,"armed":true}'
            ).encode()),
            ("extra_key", json.dumps(dict(worker_record(), extra=1)).encode()),
            ("missing_key", json.dumps({"version": 1, "pid": PID, "seq": 7, "armed": True}).encode()),
        ]
        for label, raw in cases:
            with self.subTest(label=label):
                self.write_raw(raw)
                self.assertFalse(self.active()[0])
        # Oversized valid-looking object is rejected before parsing.
        self.write_raw(" " * (focus.MAX_WORKER_BYTES + 1))
        self.assertFalse(self.active()[0])

    def test_field_types_and_constraints_are_strict(self):
        invalid = [
            {"version": 2}, {"version": "1"}, {"version": True},
            {"pid": "42"}, {"pid": True}, {"pid": 0}, {"pid": 0x100000000},
            {"seq": 0}, {"seq": -1}, {"seq": True}, {"seq": 1.0}, {"seq": "7"},
            {"tick_ms": -1}, {"tick_ms": True}, {"tick_ms": 99900.0}, {"tick_ms": "99900"},
            {"armed": False}, {"armed": 1}, {"armed": "true"}, {"armed": None},
        ]
        for override in invalid:
            with self.subTest(override=override):
                self.write_json(**override)
                self.assertFalse(self.active()[0])
        self.write_json()
        self.assertTrue(self.active()[0])

    def test_missing_or_wrong_types_or_links_fail_closed(self):
        self.assertFalse(self.active()[0])
        self.path.mkdir()
        self.assertFalse(self.active()[0])
        self.path.rmdir()
        self.bridge.rmdir()
        self.bridge.write_text("not a directory", encoding="utf-8")
        self.assertFalse(self.active()[0])
        self.assertFalse(focus.windows_bridge_directory_ready(env=self.env))

    def test_reparse_point_or_symlink_on_any_component_fails_closed(self):
        self.write_json()
        real_lstat = os.lstat
        for target in (self.root / "FastShare", self.bridge, self.path):
            with self.subTest(target=target.name):
                def reparse_lstat(path, *args, _target=target, **kwargs):
                    info = real_lstat(path, *args, **kwargs)
                    if Path(path) == _target:
                        return SimpleNamespace(
                            st_mode=info.st_mode,
                            st_size=info.st_size,
                            st_file_attributes=0x0400,
                        )
                    return info

                with mock.patch.object(focus.os, "lstat", side_effect=reparse_lstat):
                    self.assertFalse(self.active()[0])

    def test_invalid_localappdata_fails_without_reading_process(self):
        for env in (
            {},
            {"LOCALAPPDATA": ""},
            {"LOCALAPPDATA": "   "},
            {"LOCALAPPDATA": r"relative\FastShare"},
            {"LOCALAPPDATA": "bad\x00root"},
        ):
            with self.subTest(env=env):
                self.assertIsNone(focus.windows_worker_path(env))
                self.assertFalse(focus.windows_bridge_directory_ready(env=env))
                result, identity = self.active(env=env)
                self.assertFalse(result)
                identity.assert_called_once_with(PID)

    def test_replay_duplicate_and_regressed_sequence_are_rejected(self):
        self.write_json(seq=5)
        self.assertTrue(self.active()[0])
        # Duplicate same fresh file is rejected.
        self.assertFalse(self.active()[0])
        # Older valid heartbeat is rejected and does not lower the tracked seq.
        self.write_json(seq=4)
        self.assertFalse(self.active()[0])
        self.write_json(seq=5)
        self.assertFalse(self.active()[0])
        # Invalid evidence is ignored: it neither advances nor resets state.
        self.write_raw(b"{")
        self.assertFalse(self.active()[0])
        self.write_json(seq=5)
        self.assertFalse(self.active()[0])
        # Strictly advancing fresh evidence is accepted.
        self.write_json(seq=6)
        self.assertTrue(self.active()[0])
        self.write_json(seq=7)
        self.assertTrue(self.active()[0])

    def test_process_loss_and_identity_change_reset_sequence_baseline(self):
        self.write_json(seq=10)
        self.assertTrue(self.active()[0])
        self.assertFalse(self.active()[0])
        # Process loss (identity unavailable and image mismatch) resets baseline.
        self.assertFalse(self.active(identity=None)[0])
        self.write_json(seq=1)
        self.assertTrue(self.active()[0])
        # New process identity with same PID/path and restarted seq is accepted.
        new_identity = (PID, IDENTITY[1], 9999)
        self.write_json(seq=1)
        self.assertTrue(self.active(identity=new_identity)[0])
        self.assertFalse(self.active(identity=new_identity)[0])
        # Original identity was pruned by the new identity for the same PID;
        # it starts fresh if observed again rather than inheriting stale seq.
        self.write_json(seq=2)
        self.assertTrue(self.active()[0])

    def test_distinct_worker_paths_do_not_share_sequence_state(self):
        self.write_json(seq=1)
        self.assertTrue(self.active()[0])
        self.assertFalse(self.active()[0])
        with tempfile.TemporaryDirectory() as other_tmp:
            other_root = Path(other_tmp)
            other_env = {"LOCALAPPDATA": str(other_root)}
            other_bridge = other_root / "FastShare" / "direct-bridge"
            other_bridge.mkdir(parents=True)
            (other_bridge / "worker.json").write_text(
                json.dumps(worker_record(seq=1)), encoding="utf-8"
            )
            self.assertTrue(self.active(env=other_env)[0])

    def test_isolated_trackers_and_default_reset_hook(self):
        self.write_json(seq=1)
        self.assertTrue(self.active(tracker=focus.WindowsWorkerTracker())[0])
        self.assertTrue(self.active(tracker=focus.WindowsWorkerTracker())[0])
        self.assertTrue(self.active()[0])
        self.assertFalse(self.active()[0])
        self.tracker.reset()
        self.assertTrue(self.active()[0])
        focus.reset_worker_tracking()
        try:
            with mock.patch.object(focus, "_is_windows", return_value=True), \
                    mock.patch.object(
                        focus, "_windows_process_identity", return_value=IDENTITY
                    ), \
                    mock.patch.object(
                        focus, "_get_tick_count64", side_effect=lambda: self.now
                    ):
                self.assertTrue(focus.windows_worker_active(PID, env=self.env))
                self.assertFalse(focus.windows_worker_active(PID, env=self.env))
                focus.reset_worker_tracking()
                self.assertTrue(focus.windows_worker_active(PID, env=self.env))
        finally:
            focus.reset_worker_tracking()

    def test_module_contains_no_powershell_uia_or_focus_operations(self):
        source = Path(focus.__file__).read_text(encoding="utf-8").lower()
        for forbidden in (
            "subprocess", "powershell", "uiautomation", "setforegroundwindow",
            "setfocus", "showwindow", "sendinput", "mouse_event", "keybd_event",
            "focus_fastshare", "wait_for_foreground",
        ):
            self.assertNotIn(forbidden, source)

    def test_parse_worker_record_accepts_exact_object_only(self):
        good = focus.parse_worker_record(json.dumps(worker_record()).encode("utf-8"))
        self.assertEqual(good, {
            "version": 1, "pid": PID, "seq": 7,
            "tick_ms": NOW - 100, "armed": True,
        })
        for raw in (
            b"\x00",
            b"null",
            b"true",
            json.dumps(worker_record(seq=True)).encode(),
            json.dumps(worker_record(pid=0x100000000)).encode(),
        ):
            with self.subTest(raw=raw):
                self.assertIsNone(focus.parse_worker_record(raw))


if __name__ == "__main__":
    unittest.main()
