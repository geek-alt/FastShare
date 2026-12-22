"""Wait for the operator to return from the console to the Windows lab."""
import os
import shutil
import stat
import subprocess
import time
from pathlib import Path

from direct_fast_monitor import DIRECT_LAB_FOREGROUND_APP
from direct_preservation_live import WindowsNativeReader

WINDOWS_LAB_ARMED_TIMEOUT_S = 5.0
DIRECT_LAB_ARM_BUTTON_AUTOMATION_ID = "DirectLabArmButton"
DIRECT_LAB_STATE_AUTOMATION_ID = "DirectLabStateText"
DIRECT_LAB_ARMED_STATE_TEXT = (
    "Armed. Waiting for a supervisor open request in "
    "LocalAppData\\FastShare\\direct-bridge."
)
_REPARSE_POINT = 0x0400
_BRIDGE_PARTS = ("FastShare", "direct-bridge")

# Read-only UI Automation check. It only reads process/window properties and
# control state; it never focuses, clicks, invokes, types or otherwise changes UI.
_UIA_ARMED_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    $pidValue = 0
    if (-not [int]::TryParse($env:FASTSHARE_ARM_PID, [ref]$pidValue)) { exit 2 }
    if ($pidValue -le 0) { exit 2 }
    $expectedRaw = $env:FASTSHARE_ARM_PATH
    if ([string]::IsNullOrWhiteSpace($expectedRaw)) { exit 3 }
    $expectedState = $env:FASTSHARE_ARM_STATE
    if ([string]::IsNullOrEmpty($expectedState)) { exit 3 }
    $process = Get-Process -Id $pidValue -ErrorAction Stop
    if ($process.Responding -ne $true) { exit 4 }
    $actual = [System.IO.Path]::GetFullPath($process.Path)
    $expected = [System.IO.Path]::GetFullPath($expectedRaw)
    if (-not [string]::Equals($actual, $expected, [System.StringComparison]::OrdinalIgnoreCase)) { exit 4 }
    $AE = [System.Windows.Automation.AutomationElement]
    $root = $AE::RootElement
    $pidCondition = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $pidValue)
    $windowCondition = New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, [System.Windows.Automation.ControlType]::Window)
    $condition = New-Object System.Windows.Automation.AndCondition($pidCondition, $windowCondition)
    $windows = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $condition)
    if ($null -eq $windows -or $windows.Count -le 0) { exit 5 }
    $armed = $false
    foreach ($window in $windows) {
        try {
            $buttonCondition = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'DirectLabArmButton')
            $button = $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $buttonCondition)
            if ($null -eq $button) { continue }
            $stateCondition = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'DirectLabStateText')
            $state = $window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $stateCondition)
            if ($null -eq $state) { continue }
            $buttonCurrent = $button.Current
            $stateCurrent = $state.Current
            if ($buttonCurrent.IsEnabled -ne $true) { continue }
            if (-not [string]::Equals($stateCurrent.Name, $expectedState, [System.StringComparison]::Ordinal)) { continue }
            $armed = $true
            break
        } catch { }
    }
    if (-not $armed) { exit 6 }
    exit 0
} catch {
    exit 1
}
"""


def _is_windows():
    return os.name == "nt"


def _is_link_stat(info):
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    return type(attributes) is int and bool(attributes & _REPARSE_POINT)


def windows_bridge_directory_ready(env=None):
    """Require the fixed private LocalAppData bridge directory to be real."""
    source = os.environ if env is None else env
    root = source.get("LOCALAPPDATA")
    if type(root) is not str or not root.strip() or "\x00" in root:
        return False
    try:
        base = Path(root)
        if not base.is_absolute():
            return False
        current = base
        for name in _BRIDGE_PARTS:
            current = current / name
            info = os.lstat(current)
            if _is_link_stat(info) or not stat.S_ISDIR(info.st_mode):
                return False
        return True
    except (OSError, ValueError):
        return False


def windows_lab_armed(pid, timeout_s=WINDOWS_LAB_ARMED_TIMEOUT_S, *, env=None):
    """Observe explicit Windows lab arming without focusing or manipulating UI."""
    if (type(pid) is not int or pid <= 0 or pid > 0xFFFFFFFF
            or type(timeout_s) not in (int, float)
            or not 0 < timeout_s <= 20):
        return False
    if not _is_windows():
        return False
    if not windows_bridge_directory_ready(env=env):
        return False
    text = str(DIRECT_LAB_FOREGROUND_APP)
    if not text.strip() or "\x00" in text or not Path(text).is_absolute():
        return False
    executable = shutil.which("powershell.exe") or shutil.which("powershell")
    if not executable:
        return False
    environment = dict(os.environ)
    if env is not None:
        if "LOCALAPPDATA" in env:
            environment["LOCALAPPDATA"] = env["LOCALAPPDATA"]
        else:
            environment.pop("LOCALAPPDATA", None)
    environment["FASTSHARE_ARM_PID"] = str(pid)
    environment["FASTSHARE_ARM_PATH"] = text
    environment["FASTSHARE_ARM_STATE"] = DIRECT_LAB_ARMED_STATE_TEXT
    kwargs = dict(
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=False,
        timeout=float(timeout_s),
        env=environment,
        check=False,
    )
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if creationflags:
        kwargs["creationflags"] = creationflags
    try:
        completed = subprocess.run(
            [
                executable,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _UIA_ARMED_SCRIPT,
            ],
            **kwargs,
        )
    except Exception:
        return False
    return getattr(completed, "returncode", None) == 0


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
