"""Wait for the operator to return from the console to the Windows lab."""
import time

from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP
from direct_preservation_live import WindowsNativeReader


def wait_for_foreground(pid, timeout_s=20.0):
    """Observe the selected lab PID and image path. Never activate a window."""
    if (type(pid) is not int or pid <= 0 or type(timeout_s) not in (int, float)
            or not 0 < timeout_s <= 20):
        return False
    reader = WindowsNativeReader(windows_foreground_pid=pid,
                                 windows_foreground_app_path=DIRECT_LAB_FOREGROUND_APP)
    try:
        deadline = time.perf_counter() + timeout_s
        while time.perf_counter() < deadline:
            observation = reader._read_foreground()
            if observation.get("status") != "ok":
                return False
            remaining = deadline - time.perf_counter()
            if observation.get("state") == "foreground":
                return remaining > 0
            if remaining <= 0 or observation.get("state") != "background":
                return False
            time.sleep(min(.05, remaining))
        return False
    finally:
        reader.close()
