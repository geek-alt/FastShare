"""Focused offline tests for direct_selected. No device, network or real adb."""
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import direct_selected
from direct_file_session import GENERATED_NAME
from direct_ledger import FILE_CAP

ADB = r"C:\private-tools\adb.exe"
SERIAL = "USB-LAB-1"
NAME = "Report Notes.txt"
NAME_HEX = NAME.encode("ascii").hex()
SHA = "a" * 64


def metadata(**overrides):
    data = {
        "version": 1,
        "bytes": 12345,
        "name_hex": NAME_HEX,
        "sha256": SHA,
    }
    data.update(overrides)
    return data


def raw_metadata(**overrides):
    return json.dumps(metadata(**overrides))


class ParseSelectionTests(unittest.TestCase):
    def test_valid_metadata_parses_exact_offer_fields(self):
        result = direct_selected.parse_selection(raw_metadata().encode("utf-8"))
        self.assertEqual(
            result,
            direct_selected.SelectedFile(
                size=12345, name_hex=NAME_HEX, name=NAME, sha256=SHA
            ),
        )
        self.assertEqual(result.bytes, 12345)
        self.assertEqual(
            direct_selected.parse_selection(raw_metadata(bytes=1)),
            direct_selected.SelectedFile(
                size=1, name_hex=NAME_HEX, name=NAME, sha256=SHA
            ),
        )
        self.assertEqual(
            direct_selected.parse_selection(raw_metadata(bytes=FILE_CAP)).size, FILE_CAP
        )
        self.assertEqual(
            direct_selected.parse_selection(
                raw_metadata(
                    bytes=10,
                    name_hex=("A" * 120).encode("ascii").hex(),
                )
            ).name,
            "A" * 120,
        )

    def test_exact_shape_and_duplicate_keys_are_required(self):
        hex_name = NAME_HEX
        duplicate = (
            '{"version":1,"bytes":10,"name_hex":"'
            + hex_name
            + '","sha256":"'
            + SHA
            + '","bytes":10}'
        )
        values = [
            "",
            "   ",
            "{",
            "[]",
            '"text"',
            duplicate,
            json.dumps(["version", 1]),
            json.dumps(
                {
                    "version": 1,
                    "bytes": 10,
                    "name_hex": hex_name,
                }
            ),
            json.dumps(
                {
                    "version": 1,
                    "bytes": 10,
                    "name_hex": hex_name,
                    "sha256": SHA,
                    "path": "C:\\private\\file.txt",
                }
            ),
            '{"version":1,"bytes":NaN,"name_hex":"'
            + hex_name
            + '","sha256":"'
            + SHA
            + '"}',
            b"\xff\xfe",
        ]
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                    direct_selected.parse_selection(value)
                self.assertEqual(ctx.exception.code, "selection_invalid")

    def test_version_size_name_and_digest_are_strictly_validated(self):
        cases = [
            (raw_metadata(version=2), "selection_version_invalid"),
            (raw_metadata(version=True), "selection_version_invalid"),
            (raw_metadata(version="1"), "selection_version_invalid"),
            (raw_metadata(bytes=0), "selection_size_invalid"),
            (raw_metadata(bytes=-1), "selection_size_invalid"),
            (raw_metadata(bytes=FILE_CAP + 1), "selection_size_invalid"),
            (raw_metadata(bytes=True), "selection_size_invalid"),
            (raw_metadata(bytes=1.5), "selection_size_invalid"),
            (raw_metadata(bytes="10"), "selection_size_invalid"),
            (raw_metadata(name_hex=(NAME + "!").encode().hex()), "selection_name_invalid"),
            (raw_metadata(name_hex="a.bin".encode().hex().upper()), "selection_name_invalid"),
            (raw_metadata(name_hex="../x.txt".encode().hex()), "selection_name_invalid"),
            (raw_metadata(name_hex="a/b.txt".encode().hex()), "selection_name_invalid"),
            (raw_metadata(name_hex="a\\b.txt".encode().hex()), "selection_name_invalid"),
            (raw_metadata(name_hex="CON.txt".encode().hex()), "selection_name_invalid"),
            (raw_metadata(name_hex="con .txt".encode().hex()), "selection_name_invalid"),
            (raw_metadata(name_hex=GENERATED_NAME.encode().hex()), "selection_name_invalid"),
            (raw_metadata(name_hex="trail.".encode().hex()), "selection_name_invalid"),
            (raw_metadata(name_hex="".encode().hex()), "selection_name_invalid"),
            (raw_metadata(name_hex="caf\u00e9.txt".encode("utf-8").hex()), "selection_name_invalid"),
            (raw_metadata(name_hex=("a" * 121).encode().hex()), "selection_name_invalid"),
            (raw_metadata(sha256=SHA.upper()), "selection_digest_invalid"),
            (raw_metadata(sha256="a" * 63), "selection_digest_invalid"),
            (raw_metadata(sha256="g" * 64), "selection_digest_invalid"),
            (raw_metadata(sha256=None), "selection_digest_invalid"),
        ]
        for raw, code in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                    direct_selected.parse_selection(raw)
                self.assertEqual(ctx.exception.code, code)

    def test_metadata_read_is_bounded(self):
        oversized = raw_metadata().encode("utf-8") + b" " * (
            direct_selected.MAX_METADATA_BYTES + 1
        )
        for value in (oversized, oversized.decode("utf-8")):
            with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                direct_selected.parse_selection(value)
            self.assertEqual(ctx.exception.code, "selection_too_large")


class AndroidSelectionTests(unittest.TestCase):
    def test_exact_adb_argv_and_input_validation(self):
        expected = [
            ADB, "-d", "-s", SERIAL, "shell", "run-as",
            "com.fastshare.app.directlab", "cat",
            "files/direct-bridge/selection.json",
        ]
        self.assertEqual(direct_selected.android_selection_argv(ADB, SERIAL), expected)
        self.assertEqual(direct_selected.adb_selection_argv(ADB, SERIAL), expected)
        for serial in (
            "", "emulator-5554", "wireless:5555", "_adb-tls-connect._tcp",
            "bad serial", "a" * 129, "serial\n",
        ):
            with self.subTest(serial=serial):
                with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                    direct_selected.android_selection_argv(ADB, serial)
                self.assertEqual(ctx.exception.code, "selection_serial_invalid")
        for adb_path in ("", "   ", "adb\x00.exe", None):
            with self.subTest(adb_path=adb_path):
                with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                    direct_selected.android_selection_argv(adb_path, SERIAL)
                self.assertEqual(ctx.exception.code, "selection_adb_invalid")

    def test_read_calls_runner_with_fixed_command_and_timeout(self):
        calls = []
        payload = raw_metadata().encode("utf-8")

        def runner(argv, timeout):
            calls.append((argv, timeout))
            return SimpleNamespace(returncode=0, stdout=payload)

        result = direct_selected.read_selected_file(
            "android", adb_path=ADB, serial=SERIAL, runner=runner
        )
        self.assertEqual(result.name, NAME)
        self.assertEqual(result.size, 12345)
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            calls[0],
            (direct_selected.android_selection_argv(ADB, SERIAL), 3.0),
        )
        text_result = direct_selected.read_selected_file(
            "android",
            adb_path=ADB,
            serial=SERIAL,
            timeout_s=7,
            runner=lambda argv, timeout: SimpleNamespace(
                returncode=0, stdout=payload.decode("utf-8")
            ),
        )
        self.assertEqual(text_result, result)

    def test_read_maps_runner_failures_and_bounds(self):
        def run_with(result=None, error=None, **kwargs):
            def runner(argv, timeout):
                if error is not None:
                    raise error
                return result

            return direct_selected.read_selected_file(
                "android", adb_path=ADB, serial=SERIAL, runner=runner, **kwargs
            )

        for result, code in (
            (SimpleNamespace(returncode=1, stdout=b"{}"), "selection_read_failed"),
            (SimpleNamespace(returncode="0", stdout=b"{}"), "selection_read_failed"),
            (SimpleNamespace(returncode=0, stdout=None), "selection_read_failed"),
            (
                SimpleNamespace(
                    returncode=0, stdout=b" " * (direct_selected.MAX_METADATA_BYTES + 1)
                ),
                "selection_too_large",
            ),
        ):
            with self.subTest(result=result):
                with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                    run_with(result=result)
                self.assertEqual(ctx.exception.code, code)
        for error, code in (
            (subprocess.TimeoutExpired("adb", 3.0), "selection_timeout"),
            (TimeoutError(), "selection_timeout"),
            (OSError("boom"), "selection_read_failed"),
            (direct_selected.SelectedFileError("selection_too_large"), "selection_too_large"),
        ):
            with self.subTest(error=error):
                with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                    run_with(error=error)
                self.assertEqual(ctx.exception.code, code)
        for timeout in (0, -1, 31, float("nan"), float("inf"), True):
            with self.subTest(timeout=timeout):
                with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                    run_with(
                        result=SimpleNamespace(returncode=0, stdout=b"{}"),
                        timeout_s=timeout,
                    )
                self.assertEqual(ctx.exception.code, "selection_timeout_invalid")
        with self.assertRaises(direct_selected.SelectedFileError) as ctx:
            direct_selected.read_selected_file(
                "android", adb_path=ADB, serial=SERIAL, runner="not-callable"
            )
        self.assertEqual(ctx.exception.code, "selection_runner_invalid")
        with self.assertRaises(direct_selected.SelectedFileError) as ctx:
            direct_selected.read_selected_file("other")
        self.assertEqual(ctx.exception.code, "selection_sender_invalid")


class FakeProcess:
    def __init__(self, stdout_bytes=b"", *, timeout=False):
        self.stdout = io.BytesIO(stdout_bytes)
        self.timeout = timeout
        self.killed = False
        self.waits = 0

    def wait(self, timeout=None):
        self.waits += 1
        if self.timeout and not self.killed:
            raise subprocess.TimeoutExpired("adb", timeout)
        if self.killed:
            return -9
        if self.timeout:
            return 0
        return 0

    def kill(self):
        self.killed = True


class BoundedAdbRunnerTests(unittest.TestCase):
    def test_bounded_runner_reads_normal_output(self):
        payload = raw_metadata().encode("utf-8")
        proc = FakeProcess(payload)
        with mock.patch.object(
            direct_selected.subprocess, "Popen", return_value=proc
        ) as popen:
            result = direct_selected._run_bounded_adb(
                direct_selected.android_selection_argv(ADB, SERIAL), 3.0
            )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, payload)
        self.assertFalse(proc.killed)
        args, kwargs = popen.call_args
        self.assertEqual(
            args[0], direct_selected.android_selection_argv(ADB, SERIAL)
        )
        self.assertIs(kwargs["shell"], False)
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)

    def test_bounded_runner_kills_on_overflow_and_timeout(self):
        proc = FakeProcess(b"x" * (direct_selected.MAX_METADATA_BYTES + 1))
        with mock.patch.object(direct_selected.subprocess, "Popen", return_value=proc):
            with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                direct_selected._run_bounded_adb(["adb"], 3.0)
        self.assertEqual(ctx.exception.code, "selection_too_large")
        self.assertTrue(proc.killed)

        proc = FakeProcess(b"", timeout=True)
        with mock.patch.object(direct_selected.subprocess, "Popen", return_value=proc):
            with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                direct_selected._run_bounded_adb(["adb"], 3.0)
        self.assertEqual(ctx.exception.code, "selection_timeout")
        self.assertTrue(proc.killed)

    def test_bounded_runner_maps_spawn_failure(self):
        with mock.patch.object(
            direct_selected.subprocess, "Popen", side_effect=FileNotFoundError
        ):
            with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                direct_selected._run_bounded_adb(["adb"], 3.0)
        self.assertEqual(ctx.exception.code, "selection_adb_not_found")
        with mock.patch.object(
            direct_selected.subprocess, "Popen", side_effect=OSError
        ):
            with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                direct_selected._run_bounded_adb(["adb"], 3.0)
        self.assertEqual(ctx.exception.code, "selection_read_failed")


class WindowsSelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = {"LOCALAPPDATA": self.tmp.name}
        self.path = (
            Path(self.tmp.name) / "FastShare" / "direct-bridge" / "selection.json"
        )
        self.path.parent.mkdir(parents=True)

    def test_fixed_path_is_read_bounded(self):
        self.assertEqual(
            direct_selected.windows_selection_path(self.env), self.path
        )
        with self.assertRaises(direct_selected.SelectedFileError) as ctx:
            direct_selected.read_selected_file("windows", env=self.env)
        self.assertEqual(ctx.exception.code, "selection_missing")
        self.path.write_text(raw_metadata(), encoding="utf-8")
        result = direct_selected.read_selected_file("windows", env=self.env)
        self.assertEqual(
            result,
            direct_selected.SelectedFile(12345, NAME_HEX, NAME, SHA),
        )

    def test_invalid_localappdata_is_rejected(self):
        for env in (
            {},
            {"LOCALAPPDATA": ""},
            {"LOCALAPPDATA": "   "},
            {"LOCALAPPDATA": "relative\\FastShare"},
            {"LOCALAPPDATA": "bad\x00root"},
        ):
            with self.subTest(env=env):
                with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                    direct_selected.read_selected_file("windows", env=env)
                self.assertEqual(ctx.exception.code, "selection_missing")

    def test_oversized_file_and_non_regular_target_rejected(self):
        self.path.write_bytes(b" " * (direct_selected.MAX_METADATA_BYTES + 1))
        with self.assertRaises(direct_selected.SelectedFileError) as ctx:
            direct_selected.read_selected_file("windows", env=self.env)
        self.assertEqual(ctx.exception.code, "selection_too_large")
        self.path.unlink()
        self.path.mkdir()
        with self.assertRaises(direct_selected.SelectedFileError) as ctx:
            direct_selected.read_selected_file("windows", env=self.env)
        self.assertEqual(ctx.exception.code, "selection_unsafe")

    def test_reparse_point_or_link_component_rejected(self):
        self.path.write_text(raw_metadata(), encoding="utf-8")
        real_lstat = os.lstat

        def reparse_lstat(target, *args, **kwargs):
            info = real_lstat(target, *args, **kwargs)
            if Path(target) == self.path.parent:
                return SimpleNamespace(
                    st_mode=info.st_mode,
                    st_size=info.st_size,
                    st_file_attributes=0x0400,
                )
            return info

        with mock.patch.object(direct_selected.os, "lstat", side_effect=reparse_lstat):
            with self.assertRaises(direct_selected.SelectedFileError) as ctx:
                direct_selected.read_selected_file("windows", env=self.env)
        self.assertEqual(ctx.exception.code, "selection_unsafe")

    def test_symlinked_target_rejected_when_supported(self):
        outside = Path(self.tmp.name) / "outside.json"
        outside.write_text(raw_metadata(), encoding="utf-8")
        try:
            os.symlink(outside, self.path)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is not permitted here")
        with self.assertRaises(direct_selected.SelectedFileError) as ctx:
            direct_selected.read_selected_file("windows", env=self.env)
        self.assertEqual(ctx.exception.code, "selection_unsafe")


if __name__ == "__main__":
    unittest.main()
