import unittest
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
