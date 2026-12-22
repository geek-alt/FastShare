import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import direct_lab_focus as focus


class ForegroundHandoff(unittest.TestCase):
    @patch.object(focus, "WindowsNativeReader")
    def test_return_from_console(self, factory):
        reader = factory.return_value
        reader._read_foreground.side_effect = [
            {"status": "ok", "state": state} for state in ("background", "foreground")]
        self.assertTrue(focus.wait_for_foreground(42))
        factory.assert_called_once_with(windows_foreground_pid=42,
                                         windows_foreground_app_path=focus.DIRECT_LAB_FOREGROUND_APP)
        reader.close.assert_called_once()

    @patch.object(focus, "WindowsNativeReader")
    def test_unknown_and_late_results_block_start(self, factory):
        reader = factory.return_value
        reader._read_foreground.return_value = {"status": "unknown", "state": "foreground"}
        self.assertFalse(focus.wait_for_foreground(42))
        reader._read_foreground.return_value = {"status": "ok", "state": "foreground"}
        with patch.object(focus.time, "perf_counter", side_effect=[0, 1, 21]):
            self.assertFalse(focus.wait_for_foreground(42))
        self.assertFalse(focus.wait_for_foreground(True))
        self.assertFalse(focus.wait_for_foreground(42, float("nan")))


class WindowsLabArmedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bridge = self.root / "FastShare" / "direct-bridge"
        self.bridge.mkdir(parents=True)
        self.env = {"LOCALAPPDATA": str(self.root)}

    def _call(self, *, returncode=0, which="powershell.exe", run_side_effect=None,
              pid=42, timeout_s=focus.WINDOWS_LAB_ARMED_TIMEOUT_S, env=None):
        completed = SimpleNamespace(returncode=returncode)
        run_kwargs = {"return_value": completed}
        if run_side_effect is not None:
            run_kwargs = {"side_effect": run_side_effect}
        with patch.object(focus, "_is_windows", return_value=True), \
                patch.object(focus.shutil, "which", return_value=which) as which_mock, \
                patch.object(focus.subprocess, "run", **run_kwargs) as run_mock:
            result = focus.windows_lab_armed(
                pid, timeout_s=timeout_s, env=self.env if env is None else env
            )
        return result, which_mock, run_mock

    def test_armed_check_is_read_only_bounded_uia_and_exact_state(self):
        self.assertEqual(
            focus.DIRECT_LAB_ARMED_STATE_TEXT,
            "Armed. Waiting for a supervisor open request in "
            "LocalAppData\\FastShare\\direct-bridge.",
        )
        result, which_mock, run_mock = self._call(timeout_s=3.5)
        self.assertTrue(result)
        which_mock.assert_called_once_with("powershell.exe")
        args, kwargs = run_mock.call_args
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
            "ProcessIdProperty",
            "ControlTypeProperty",
            "AutomationIdProperty",
            "DirectLabArmButton",
            "DirectLabStateText",
            "IsEnabled",
            "Responding",
            "GetFullPath",
            "Ordinal",
            "FASTSHARE_ARM_PID",
            "FASTSHARE_ARM_PATH",
            "FASTSHARE_ARM_STATE",
            "stateCurrent.Name",
        ):
            self.assertIn(expected, script)
        for forbidden in (
            "InvokePattern",
            "WindowPattern",
            "SetFocus",
            "SetWindowVisualState",
            "SendInput",
            "mouse_event",
            "keybd_event",
            "PostMessage",
            "SendKeys",
            "SetCursorPos",
            "SetValue",
            "ValuePattern",
            "ShowWindow",
            "click",
            "Disarm Direct lab",
            "Arm Direct lab",
            "buttonCurrent.Name",
        ):
            self.assertNotIn(forbidden, script)
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["timeout"], 3.5)
        self.assertEqual(kwargs["env"]["FASTSHARE_ARM_PID"], "42")
        self.assertEqual(
            kwargs["env"]["FASTSHARE_ARM_PATH"], str(focus.DIRECT_LAB_FOREGROUND_APP)
        )
        self.assertEqual(
            kwargs["env"]["FASTSHARE_ARM_STATE"], focus.DIRECT_LAB_ARMED_STATE_TEXT
        )
        self.assertEqual(kwargs["stdout"], focus.subprocess.DEVNULL)
        self.assertEqual(kwargs["stderr"], focus.subprocess.DEVNULL)
        self.assertIs(kwargs["stdin"], focus.subprocess.DEVNULL)
        self.assertIs(kwargs["check"], False)

    def test_disarmed_or_wrong_build_fails_even_with_stale_directory(self):
        # The directory persists after Disarm. It alone must never satisfy arming.
        for returncode in (1, 2, 3, 4, 5, 6, None):
            with self.subTest(returncode=returncode):
                result, _which, run_mock = self._call(returncode=returncode)
                self.assertFalse(result)
                run_mock.assert_called_once()

    def test_missing_or_unsafe_bridge_directory_fails_without_subprocess(self):
        cases = (
            "missing",
            "missing_fastshare",
            "file",
            "reparse_bridge",
            "reparse_fastshare",
        )
        for case in cases:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bridge = root / "FastShare" / "direct-bridge"
                    if case == "missing_fastshare":
                        pass
                    elif case == "missing":
                        (root / "FastShare").mkdir()
                    elif case == "file":
                        (root / "FastShare").mkdir()
                        bridge.write_text("not a directory", encoding="utf-8")
                    else:
                        bridge.mkdir(parents=True)
                    real_lstat = os.lstat
                    target = (
                        root / "FastShare"
                        if case == "reparse_fastshare"
                        else bridge
                    )

                    def reparse_lstat(path, *args, **kwargs):
                        info = real_lstat(path, *args, **kwargs)
                        if Path(path) == target:
                            return SimpleNamespace(
                                st_mode=info.st_mode,
                                st_size=info.st_size,
                                st_file_attributes=0x0400,
                            )
                        return info

                    lstat_patch = (
                        patch.object(focus.os, "lstat", side_effect=reparse_lstat)
                        if case.startswith("reparse")
                        else patch.object(focus.os, "lstat", wraps=real_lstat)
                    )
                    with lstat_patch, \
                            patch.object(focus, "_is_windows", return_value=True), \
                            patch.object(focus.shutil, "which", return_value="powershell.exe"), \
                            patch.object(focus.subprocess, "run") as run_mock:
                        self.assertFalse(
                            focus.windows_lab_armed(
                                42, env={"LOCALAPPDATA": str(root)}
                            )
                        )
                        run_mock.assert_not_called()

    def test_invalid_localappdata_and_relative_app_path_fail_without_subprocess(self):
        for env in (
            {},
            {"LOCALAPPDATA": ""},
            {"LOCALAPPDATA": "   "},
            {"LOCALAPPDATA": "relative\\FastShare"},
            {"LOCALAPPDATA": "bad\x00root"},
        ):
            with self.subTest(env=env):
                with patch.object(focus, "_is_windows", return_value=True), \
                        patch.object(focus.shutil, "which", return_value="powershell.exe"), \
                        patch.object(focus.subprocess, "run") as run_mock:
                    self.assertFalse(focus.windows_lab_armed(42, env=env))
                    run_mock.assert_not_called()
        with patch.object(focus, "_is_windows", return_value=True), \
                patch.object(focus, "DIRECT_LAB_FOREGROUND_APP", Path("relative.exe")), \
                patch.object(focus.shutil, "which", return_value="powershell.exe"), \
                patch.object(focus.subprocess, "run") as run_mock:
            self.assertFalse(focus.windows_lab_armed(42, env=self.env))
            run_mock.assert_not_called()

    def test_uia_availability_and_errors_fail_closed(self):
        for pid, timeout_s in (
            (0, 5.0),
            (-1, 5.0),
            (True, 5.0),
            (0x100000000, 5.0),
            (42, 0),
            (42, 21),
            (42, float("nan")),
            (42, True),
        ):
            with self.subTest(pid=pid, timeout_s=timeout_s):
                result, _which, run_mock = self._call(pid=pid, timeout_s=timeout_s)
                self.assertFalse(result)
                run_mock.assert_not_called()
        result, which_mock, run_mock = self._call(which=None)
        self.assertFalse(result)
        self.assertFalse(run_mock.called)
        with patch.object(focus, "_is_windows", return_value=False), \
                patch.object(focus.subprocess, "run") as run_mock:
            self.assertFalse(focus.windows_lab_armed(42, env=self.env))
            run_mock.assert_not_called()
        for exc in (
            focus.subprocess.TimeoutExpired("powershell.exe", 5.0),
            OSError("unavailable"),
        ):
            with self.subTest(exc=type(exc).__name__):
                result, _which, run_mock = self._call(run_side_effect=exc)
                self.assertFalse(result)
                run_mock.assert_called_once()


if __name__ == "__main__":
    unittest.main()
