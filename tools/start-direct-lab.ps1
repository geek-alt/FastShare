#requires -Version 5.1
<#
Interactive Windows PowerShell 5.1 launcher for one manual Direct lab run.

The launcher only prepares the local environment while the phone is unlocked,
starts the lab apps for manual actions, and passes fixed technical values to
tools/direct_desktop.py. Running apps and services may continue while in the
background; neither UI is focused or required to stay in front. It never
approves pairing, radio, file, liveness or transfer decisions, never changes
device settings or permissions, never installs anything, and never creates or
resets the Direct ledger.
#>
[CmdletBinding()]
param(
    [string]$AdbPath,
    [string]$Serial,
    [string]$LedgerPath,
    [string]$PythonPath,
    [switch]$WindowsGo,
    [switch]$Generated,
    [switch]$Help,
    [int]$CommandTimeoutSeconds = 15,
    [int]$WindowWaitSeconds = 20
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$script:LabPackage = 'com.fastshare.app.directlab'
$script:LabActivityComponent = 'com.fastshare.app.directlab/com.fastshare.app.WifiDirectBridgeActivity'
$script:LabApkPattern = '^/data/app/(?:~~[A-Za-z0-9._=-]{1,128}/)?com\.fastshare\.app\.directlab-[A-Za-z0-9._=-]{1,128}/base\.apk$'
$script:UsbSerialPattern = '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'

$script:ErrorMessages = @{
    'wpf_missing' = 'The fixed WPF executable is missing: apps\windows\bin-direct-file\FastShare.exe.'
    'wpf_invalid' = 'The fixed WPF executable is empty or unreadable.'
    'engine_missing' = 'The fixed engine DLL is missing: apps\windows\bin-direct-file\fastshare_engine.dll.'
    'engine_invalid' = 'The fixed engine DLL is empty or unreadable.'
    'direct_bridge_missing' = 'The native bridge helper is missing: tools\wifi_direct_windows\bin\DirectBridge.exe.'
    'direct_bridge_invalid' = 'The native bridge helper is empty or unreadable.'
    'passive_monitor_missing' = 'The passive monitor helper is missing: tools\wifi_direct_windows\bin\PassiveMonitor.exe.'
    'passive_monitor_invalid' = 'The passive monitor helper is empty or unreadable.'
    'wrapper_missing' = 'The Python wrapper is missing: tools\direct_desktop.py. Provide it before running.'
    'wrapper_invalid' = 'The Python wrapper is empty or unreadable.'
    'adb_not_found' = 'adb.exe was not found. Set ANDROID_HOME or pass -AdbPath explicitly.'
    'adb_path_invalid' = 'The explicit adb path is invalid or unreadable.'
    'python_not_found' = 'python.exe was not found on PATH. Pass -PythonPath explicitly.'
    'python_path_invalid' = 'The explicit Python path is invalid or unreadable.'
    'localappdata_unavailable' = 'LOCALAPPDATA is unavailable, so the default ledger path cannot be resolved.'
    'ledger_path_invalid' = 'The ledger path is empty or invalid.'
    'ledger_missing' = 'The existing Direct ledger file was not found. It is never created by this launcher.'
    'ledger_not_file' = 'The ledger path is not a regular file.'
    'ledger_reparse_point' = 'The ledger path is a symlink or reparse point and is refused.'
    'ledger_invalid' = 'The ledger file is empty or is not an existing SQLite ledger.'
    'ledger_unreadable' = 'The existing ledger file could not be read.'
    'input_closed' = 'Interactive input closed before an answer was received.'
    'operator_not_ready' = 'The readiness pause was not confirmed with READY. tools/direct_desktop.py was not started.'
    'usb_serial_required' = 'An exact connected USB serial must be entered.'
    'usb_serial_invalid' = 'The USB serial has an invalid format or is a wireless/emulator target.'
    'usb_serial_not_connected' = 'The entered serial is not a connected USB device in the device state.'
    'adb_devices_timeout' = 'Listing connected Android devices timed out.'
    'adb_devices_failed' = 'Listing connected Android devices failed.'
    'adb_devices_invalid' = 'The adb device list was not recognized.'
    'no_connected_usb_device' = 'No authorized USB device is connected. Unlock the phone and authorize USB debugging manually, then retry.'
    'usb_verify_timeout' = 'Verifying the selected USB serial timed out.'
    'usb_verify_failed' = 'Verifying the selected USB serial failed.'
    'usb_serial_mismatch' = 'The selected USB serial did not match the attached USB device identity.'
    'lab_package_query_timeout' = 'Querying the directlab package path timed out.'
    'lab_package_query_failed' = 'Querying the directlab package path failed.'
    'lab_package_missing' = 'The directlab package path was not returned.'
    'lab_package_ambiguous' = 'The directlab package returned more than one package path.'
    'lab_apk_path_invalid' = 'The returned directlab base.apk path is not the exact lab package base APK.'
    'display_query_timeout' = 'Querying the Android display state timed out.'
    'display_query_failed' = 'Querying the Android display state failed.'
    'display_power_unknown' = 'The Android power state could not be verified as awake and interactive.'
    'display_not_awake' = 'The Android display is not awake.'
    'display_not_interactive' = 'The Android display is not interactive.'
    'display_screen_off' = 'The Android screen is off.'
    'display_policy_unknown' = 'The Android window policy state could not be verified.'
    'display_keyguard_unknown' = 'The Android keyguard state could not be verified.'
    'display_locked' = 'The Android display is locked. Unlock the phone manually and retry.'
    'wifi_p2p_query_timeout' = 'Querying Android Wi-Fi Direct state timed out.'
    'wifi_p2p_query_failed' = 'Querying Android Wi-Fi Direct state failed.'
    'wifi_p2p_unknown' = 'Android Wi-Fi Direct state could not be verified as idle.'
    'wifi_p2p_group_active' = 'An Android Wi-Fi Direct group is already active or ambiguous.'
    'wifi_p2p_discovery_active' = 'Android Wi-Fi Direct discovery is already active.'
    'wifi_p2p_listen_active' = 'Android Wi-Fi Direct listen state is already active.'
    'wpf_launch_failed' = 'The exact Windows FastShare process could not be started.'
    'wpf_process_exited' = 'The Windows FastShare process exited during startup.'
    'wpf_window_timeout' = 'The Windows FastShare process did not remain available during startup.'
    'lab_activity_start_timeout' = 'Starting the Android lab activity timed out.'
    'lab_activity_start_failed' = 'The Android lab activity could not be started.'
    'wrapper_args_invalid' = 'The technical wrapper arguments are invalid.'
    'wrapper_launch_failed' = 'The Python wrapper could not be started.'
    'unexpected_failure' = 'The launcher stopped safely. No approval was granted.'
}

function New-LabFailure {
    param([string]$Code)
    if ([string]::IsNullOrWhiteSpace($Code)) { $Code = 'unexpected_failure' }
    throw ('LABERR:' + $Code)
}

function Get-LabErrorCode {
    param($ErrorRecord)
    $texts = New-Object System.Collections.Generic.List[string]
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) {
        if ($null -ne $ErrorRecord.Exception) { $texts.Add([string]$ErrorRecord.Exception.Message) }
        if ($null -ne $ErrorRecord.TargetObject) { $texts.Add([string]$ErrorRecord.TargetObject) }
    } elseif ($null -ne $ErrorRecord) {
        $texts.Add([string]$ErrorRecord)
    }
    foreach ($text in $texts) {
        if ($text -match '^LABERR:([a-z][a-z0-9_]*)$') { return $Matches[1] }
    }
    return 'unexpected_failure'
}

function Get-LabErrorMessage {
    param([string]$Code)
    if ($script:ErrorMessages.ContainsKey($Code)) { return $script:ErrorMessages[$Code] }
    return 'The launcher stopped safely. No approval was granted.'
}

function Get-LabUsageText {
    return @(
        'Interactive preflight and launch for one supervised Direct lab desktop run.',
        '',
        'Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\start-direct-lab.ps1 [options]',
        '',
        'Options:',
        '  -AdbPath PATH       Explicit adb executable (default: ANDROID_HOME or PATH).',
        '  -Serial SERIAL      Exact connected USB serial (otherwise chosen interactively).',
        '  -LedgerPath PATH    Existing SQLite ledger (otherwise prompt with the default).',
        '                      Default: %LOCALAPPDATA%\FastShare\direct-trials.sqlite3',
        '  -PythonPath PATH    Python executable (default: python.exe on PATH).',
        '  -WindowsGo          Windows advertises (B1-D). Select the Windows peer on Android first.',
        '  -Generated          Pass --generated to tools/direct_desktop.py.',
        '  -Help               Show this help and exit.',
        '',
        'The launcher validates fixed binaries, selects one USB serial explicitly,',
        'checks the directlab package path, unlocked display and idle group/discovery,',
        'starts or reuses the exact WPF process, starts the Android lab activity, and',
        'then runs tools/direct_desktop.py. Initial setup may launch apps while the',
        'phone is unlocked for manual actions. Running services may continue while',
        'background; neither UI is focused or required to stay in front. It never',
        'approves decisions, never changes device settings or permissions, never',
        'installs anything, and never creates or resets the ledger.'
    ) -join [Environment]::NewLine
}

function Show-LabUsage {
    Write-Host (Get-LabUsageText)
}

function ConvertTo-LabLocalPath {
    param([string]$Path, [string]$Code = 'path_invalid')
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.IndexOf([char]0) -ge 0) { New-LabFailure $Code }
    try {
        $candidate = $Path
        if (-not [System.IO.Path]::IsPathRooted($candidate)) {
            $base = (Get-Location).ProviderPath
            if ([string]::IsNullOrWhiteSpace($base)) { New-LabFailure $Code }
            $candidate = [System.IO.Path]::Combine($base, $candidate)
        }
        $full = [System.IO.Path]::GetFullPath($candidate)
    } catch {
        New-LabFailure $Code
    }
    if ([string]::IsNullOrWhiteSpace($full)) { New-LabFailure $Code }
    return $full
}

function Get-FixedLabPaths {
    param([string]$Root)
    if ([string]::IsNullOrWhiteSpace($Root)) { $Root = $script:RepoRoot }
    try { $rootFull = [System.IO.Path]::GetFullPath($Root) } catch { New-LabFailure 'unexpected_failure' }
    $wpfDir = [System.IO.Path]::Combine($rootFull, 'apps', 'windows', 'bin-direct-file')
    $toolsDir = [System.IO.Path]::Combine($rootFull, 'tools')
    $nativeDir = [System.IO.Path]::Combine($toolsDir, 'wifi_direct_windows', 'bin')
    return [pscustomobject]@{
        Root = $rootFull
        WpfDir = $wpfDir
        WpfExe = [System.IO.Path]::Combine($wpfDir, 'FastShare.exe')
        EngineDll = [System.IO.Path]::Combine($wpfDir, 'fastshare_engine.dll')
        DirectBridge = [System.IO.Path]::Combine($nativeDir, 'DirectBridge.exe')
        PassiveMonitor = [System.IO.Path]::Combine($nativeDir, 'PassiveMonitor.exe')
        Wrapper = [System.IO.Path]::Combine($toolsDir, 'direct_desktop.py')
    }
}

function Assert-LabFile {
    param([string]$Path, [string]$MissingCode, [string]$InvalidCode)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { New-LabFailure $MissingCode }
    try {
        $item = Get-Item -LiteralPath $Path -Force
    } catch {
        New-LabFailure $InvalidCode
    }
    if ($null -eq $item -or $item.PSIsContainer -or $item.Length -le 0) { New-LabFailure $InvalidCode }
}

function Assert-LabFiles {
    param([object]$Paths)
    if ($null -eq $Paths) { New-LabFailure 'unexpected_failure' }
    Assert-LabFile -Path $Paths.WpfExe -MissingCode 'wpf_missing' -InvalidCode 'wpf_invalid'
    Assert-LabFile -Path $Paths.EngineDll -MissingCode 'engine_missing' -InvalidCode 'engine_invalid'
    Assert-LabFile -Path $Paths.DirectBridge -MissingCode 'direct_bridge_missing' -InvalidCode 'direct_bridge_invalid'
    Assert-LabFile -Path $Paths.PassiveMonitor -MissingCode 'passive_monitor_missing' -InvalidCode 'passive_monitor_invalid'
    Assert-LabFile -Path $Paths.Wrapper -MissingCode 'wrapper_missing' -InvalidCode 'wrapper_invalid'
    return $Paths
}

function Test-AllowedExecutableExtension {
    param([string]$Path)
    try { $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant() } catch { return $false }
    return @('.exe', '.cmd', '.bat', '.com') -contains $ext
}

function Resolve-AdbPath {
    param([string]$ExplicitPath, [bool]$ExplicitSpecified)
    if ($ExplicitSpecified) {
        $full = ConvertTo-LabLocalPath -Path $ExplicitPath -Code 'adb_path_invalid'
        if (-not (Test-Path -LiteralPath $full -PathType Leaf) -or -not (Test-AllowedExecutableExtension -Path $full)) { New-LabFailure 'adb_path_invalid' }
        try { $item = Get-Item -LiteralPath $full -Force } catch { New-LabFailure 'adb_path_invalid' }
        if ($null -eq $item -or $item.PSIsContainer -or $item.Length -le 0) { New-LabFailure 'adb_path_invalid' }
        return $full
    }
    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($envName in @('ANDROID_HOME', 'ANDROID_SDK_ROOT')) {
        $base = [Environment]::GetEnvironmentVariable($envName)
        if (-not [string]::IsNullOrWhiteSpace($base)) {
            $candidates.Add([System.IO.Path]::Combine($base, 'platform-tools', 'adb.exe'))
        }
    }
    foreach ($commandName in @('adb.exe', 'adb')) {
        try {
            $cmd = Get-Command -Name $commandName -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace([string]$cmd.Source)) { $candidates.Add([string]$cmd.Source) }
        } catch { }
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            try { return [System.IO.Path]::GetFullPath($candidate) } catch { }
        }
    }
    New-LabFailure 'adb_not_found'
}

function Resolve-PythonPath {
    param([string]$ExplicitPath, [bool]$ExplicitSpecified)
    if ($ExplicitSpecified) {
        $full = ConvertTo-LabLocalPath -Path $ExplicitPath -Code 'python_path_invalid'
        if (-not (Test-Path -LiteralPath $full -PathType Leaf) -or -not (Test-AllowedExecutableExtension -Path $full)) { New-LabFailure 'python_path_invalid' }
        try { $item = Get-Item -LiteralPath $full -Force } catch { New-LabFailure 'python_path_invalid' }
        if ($null -eq $item -or $item.PSIsContainer -or $item.Length -le 0) { New-LabFailure 'python_path_invalid' }
        return $full
    }
    foreach ($commandName in @('python.exe', 'python')) {
        try {
            $cmd = Get-Command -Name $commandName -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace([string]$cmd.Source)) {
                $full = [System.IO.Path]::GetFullPath([string]$cmd.Source)
                if (Test-Path -LiteralPath $full -PathType Leaf) { return $full }
            }
        } catch { }
    }
    New-LabFailure 'python_not_found'
}

function Get-DefaultLedgerPath {
    param([string]$LocalAppData)
    if ([string]::IsNullOrWhiteSpace($LocalAppData)) { New-LabFailure 'localappdata_unavailable' }
    if ($LocalAppData.IndexOf([char]0) -ge 0) { New-LabFailure 'localappdata_unavailable' }
    try {
        if (-not [System.IO.Path]::IsPathRooted($LocalAppData)) { New-LabFailure 'localappdata_unavailable' }
        $base = [System.IO.Path]::GetFullPath($LocalAppData)
        return [System.IO.Path]::Combine($base, 'FastShare', 'direct-trials.sqlite3')
    } catch {
        New-LabFailure 'localappdata_unavailable'
    }
}

function Assert-ExistingLedger {
    param([string]$Path)
    $full = ConvertTo-LabLocalPath -Path $Path -Code 'ledger_path_invalid'
    if (-not (Test-Path -LiteralPath $full)) { New-LabFailure 'ledger_missing' }
    try { $item = Get-Item -LiteralPath $full -Force } catch { New-LabFailure 'ledger_missing' }
    if ($null -eq $item) { New-LabFailure 'ledger_missing' }
    if ($item.PSIsContainer) { New-LabFailure 'ledger_not_file' }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { New-LabFailure 'ledger_reparse_point' }
    if ($item.Length -lt 16) { New-LabFailure 'ledger_invalid' }
    $header = New-Object byte[] 16
    $stream = $null
    $read = 0
    try {
        $stream = [System.IO.File]::Open($full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $read = $stream.Read($header, 0, 16)
    } catch {
        New-LabFailure 'ledger_unreadable'
    } finally {
        if ($null -ne $stream) { try { $stream.Dispose() } catch { } }
    }
    if ($read -ne 16) { New-LabFailure 'ledger_invalid' }
    if ([System.Text.Encoding]::ASCII.GetString($header, 0, 15) -cne 'SQLite format 3' -or $header[15] -ne 0) { New-LabFailure 'ledger_invalid' }
    return $full
}

function Test-UsbSerial {
    param([string]$Candidate)
    if ([string]::IsNullOrEmpty($Candidate)) { return $false }
    if ($Candidate.Length -gt 128) { return $false }
    if ($Candidate -cnotmatch $script:UsbSerialPattern) { return $false }
    $lower = $Candidate.ToLowerInvariant()
    if ($lower.StartsWith('emulator-')) { return $false }
    if ($lower.Contains('_adb-tls-connect')) { return $false }
    if ($lower.Contains('._tcp')) { return $false }
    if ($Candidate.Contains(':')) { return $false }
    return $true
}

function ConvertFrom-AdbDevicesOutput {
    param([string]$Text)
    $serials = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrEmpty($Text)) { New-LabFailure 'adb_devices_invalid' }
    $normalized = $Text.Replace("`r`n", "`n").Replace("`r", "`n")
    $lines = @($normalized.Split("`n"))
    $hasHeader = $false
    foreach ($raw in $lines) {
        $line = $raw.TrimEnd()
        if ($line -match '^List of devices attached\s*$') { $hasHeader = $true; break }
    }
    if (-not $hasHeader) { New-LabFailure 'adb_devices_invalid' }
    foreach ($raw in $lines) {
        $line = $raw.Trim()
        if ($line.Length -eq 0) { continue }
        if ($line.StartsWith('*')) { continue }
        if ($line -match '^List of devices attached\s*$') { continue }
        $parts = @($line -split '\s+')
        if ($parts.Count -lt 2) { continue }
        $candidateSerial = $parts[0]
        $state = $parts[1]
        if ($state -cne 'device') { continue }
        if (-not (Test-UsbSerial $candidateSerial)) { continue }
        if (-not $serials.Contains($candidateSerial)) { $serials.Add($candidateSerial) }
    }
    return $serials.ToArray()
}

function Select-ConnectedSerial {
    param(
        [string[]]$Available,
        [string]$RequestedSerial,
        [bool]$RequestedSpecified,
        [scriptblock]$Prompt,
        [scriptblock]$Emit
    )
    $availableList = @($Available)
    if ($availableList.Count -eq 0) { New-LabFailure 'no_connected_usb_device' }
    if ($RequestedSpecified) {
        if (-not (Test-UsbSerial $RequestedSerial)) { New-LabFailure 'usb_serial_invalid' }
        if ($availableList -cnotcontains $RequestedSerial) { New-LabFailure 'usb_serial_not_connected' }
        return $RequestedSerial
    }
    if ($null -eq $Emit) { $Emit = { param($message) Write-Host $message } }
    if ($null -eq $Prompt) { $Prompt = { param($message) Read-Host $message } }
    & $Emit ('Connected USB serials (state=device): ' + ($availableList -join ', '))
    $answer = & $Prompt 'Enter the exact USB serial to use (type the serial; numbers are not accepted)'
    if ($null -eq $answer) { New-LabFailure 'input_closed' }
    $value = ([string]$answer).Trim()
    if ($value.Length -eq 0) { New-LabFailure 'usb_serial_required' }
    if (-not (Test-UsbSerial $value)) { New-LabFailure 'usb_serial_invalid' }
    if ($availableList -cnotcontains $value) { New-LabFailure 'usb_serial_not_connected' }
    return $value
}

function ConvertFrom-LabPmPathOutput {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { New-LabFailure 'lab_package_missing' }
    $normalized = $Text.Replace("`r`n", "`n").Replace("`r", "`n")
    $lines = @($normalized.Split("`n") | Where-Object { $_ -ne '' })
    if ($lines.Count -eq 0) { New-LabFailure 'lab_package_missing' }
    if ($lines.Count -ne 1) { New-LabFailure 'lab_package_ambiguous' }
    $line = [string]$lines[0]
    if (-not $line.StartsWith('package:', [System.StringComparison]::Ordinal)) { New-LabFailure 'lab_package_missing' }
    $apk = $line.Substring(8)
    [void](Assert-LabApkPathValue -Path $apk)
    return $apk
}

function Assert-LabApkPathValue {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path) -or $Path.Length -gt 512 -or $Path.Contains('..')) { New-LabFailure 'lab_apk_path_invalid' }
    if ($Path -cnotmatch $script:LabApkPattern) { New-LabFailure 'lab_apk_path_invalid' }
    return $Path
}

function Get-LabDisplayState {
    param([string]$PowerDump, [string]$PolicyDump)
    $result = [ordered]@{
        Ok = $false
        Code = 'display_power_unknown'
        Awake = $false
        Interactive = $false
        ScreenOn = $false
        KeyguardShowing = $null
    }
    if ([string]::IsNullOrWhiteSpace($PowerDump)) { return [pscustomobject]$result }
    $power = $PowerDump.Replace("`r`n", "`n").Replace("`r", "`n")
    $wake = [regex]::Matches($power, '(?m)^[ \t]*mWakefulness=([A-Za-z]+)[ \t]*$')
    if ($wake.Count -ne 1) { $result.Code = 'display_power_unknown'; return [pscustomobject]$result }
    if ($wake[0].Groups[1].Value -cne 'Awake') { $result.Code = 'display_not_awake'; return [pscustomobject]$result }
    $result.Awake = $true
    $interactive = [regex]::Matches($power, '(?m)^[ \t]*mInteractive=(true|false)[ \t]*$')
    if ($interactive.Count -gt 1) { $result.Code = 'display_power_unknown'; return [pscustomobject]$result }
    $displayPower = [regex]::Matches($power, '(?m)^[ \t]*Display Power:[ \t]*state=([A-Za-z_]+)[ \t]*$')
    if ($displayPower.Count -gt 1) { $result.Code = 'display_power_unknown'; return [pscustomobject]$result }
    if ($interactive.Count -eq 0 -and $displayPower.Count -eq 0) { $result.Code = 'display_power_unknown'; return [pscustomobject]$result }
    if ($interactive.Count -eq 1) {
        if ($interactive[0].Groups[1].Value -cne 'true') { $result.Code = 'display_not_interactive'; return [pscustomobject]$result }
        $result.Interactive = $true
    }
    if ($displayPower.Count -eq 1) {
        if ($displayPower[0].Groups[1].Value -cne 'ON') { $result.Code = 'display_screen_off'; return [pscustomobject]$result }
        $result.ScreenOn = $true
    }
    if ([string]::IsNullOrWhiteSpace($PolicyDump)) { $result.Code = 'display_policy_unknown'; return [pscustomobject]$result }
    $policy = $PolicyDump.Replace("`r`n", "`n").Replace("`r", "`n")
    $policyAwake = [regex]::Matches($policy, '(?m)\bmAwake=(true|false)\b')
    if ($policyAwake.Count -lt 1) { $result.Code = 'display_policy_unknown'; return [pscustomobject]$result }
    foreach ($match in $policyAwake) {
        if ($match.Groups[1].Value -cne 'true') { $result.Code = 'display_not_awake'; return [pscustomobject]$result }
    }
    $policyScreen = [regex]::Matches($policy, '(?m)\bmScreenOnFully=(true|false)\b')
    if ($policyScreen.Count -lt 1) { $result.Code = 'display_policy_unknown'; return [pscustomobject]$result }
    foreach ($match in $policyScreen) {
        if ($match.Groups[1].Value -cne 'true') { $result.Code = 'display_screen_off'; return [pscustomobject]$result }
    }
    $lines = @($policy.Split("`n"))
    $headers = New-Object System.Collections.Generic.List[int]
    $indents = New-Object System.Collections.Generic.List[int]
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $m = [regex]::Match([string]$lines[$i], '^([ \t]*)KeyguardServiceDelegate[ \t]*:?[ \t]*$')
        if ($m.Success) {
            $headers.Add($i)
            $indents.Add($m.Groups[1].Value.Length)
        }
    }
    if ($headers.Count -ne 1) { $result.Code = 'display_keyguard_unknown'; return [pscustomobject]$result }
    $block = New-Object System.Collections.Generic.List[string]
    $headerIndex = $headers[0]
    $headerIndent = $indents[0]
    for ($j = $headerIndex + 1; $j -lt $lines.Count; $j++) {
        $line = [string]$lines[$j]
        if ($line.Trim().Length -eq 0) { continue }
        $lead = [regex]::Match($line, '^[ \t]*').Length
        if ($lead -le $headerIndent) { break }
        $block.Add($line)
    }
    $blockText = ($block.ToArray() -join "`n")
    $showing = [regex]::Matches($blockText, '(?m)^[ \t]*showing=(true|false)[ \t]*$')
    if ($showing.Count -ne 1) { $result.Code = 'display_keyguard_unknown'; return [pscustomobject]$result }
    $keyguardShowing = ($showing[0].Groups[1].Value -ceq 'true')
    $result.KeyguardShowing = $keyguardShowing
    if ($keyguardShowing) { $result.Code = 'display_locked'; return [pscustomobject]$result }
    foreach ($field in @('showingAndNotOccluded', 'inputRestricted')) {
        $fieldMatches = [regex]::Matches($blockText, '(?m)^[ \t]*' + $field + '=(true|false)[ \t]*$')
        if ($fieldMatches.Count -gt 1) { $result.Code = 'display_keyguard_unknown'; return [pscustomobject]$result }
        if ($fieldMatches.Count -eq 1 -and $fieldMatches[0].Groups[1].Value -ceq 'true') { $result.Code = 'display_locked'; return [pscustomobject]$result }
    }
    $result.Ok = $true
    $result.Code = 'ok'
    $result.ScreenOn = $true
    return [pscustomobject]$result
}

function Get-LabWifiP2pIdleState {
    param([string]$Dump)
    $result = [ordered]@{
        Ok = $false
        Code = 'wifi_p2p_unknown'
        GroupFormed = $null
        GroupActive = $null
        Discovery = $null
        Listen = $null
    }
    if ([string]::IsNullOrWhiteSpace($Dump)) { return [pscustomobject]$result }
    $normalized = $Dump.Replace("`r`n", "`n").Replace("`r", "`n")
    $service = [regex]::Matches($normalized, '(?m)^[ \t]*WifiP2pService:.*$')
    if ($service.Count -ne 1) { return [pscustomobject]$result }
    $info = [regex]::Matches($normalized, '(?m)^[ \t]*mWifiP2pInfo[ \t]+groupFormed:[ \t]*(true|false)[ \t]+isGroupOwner:[ \t]*(true|false)(?=[ \t]|$)')
    if ($info.Count -ne 1) { return [pscustomobject]$result }
    $groupFormed = ($info[0].Groups[1].Value -ceq 'true')
    $isGroupOwner = ($info[0].Groups[2].Value -ceq 'true')
    $result.GroupFormed = $groupFormed
    if (-not $groupFormed -and $isGroupOwner) { return [pscustomobject]$result }
    if ($groupFormed) { $result.Code = 'wifi_p2p_group_active'; return [pscustomobject]$result }
    $group = [regex]::Matches($normalized, '(?m)^[ \t]*mGroup(?::)?(?:[ \t]+(.*?))?[ \t]*$')
    if ($group.Count -ne 1) { return [pscustomobject]$result }
    $groupValue = ([string]$group[0].Groups[1].Value).Trim()
    $groupActive = ($groupValue -cne 'null')
    $result.GroupActive = $groupActive
    if ($groupActive) { $result.Code = 'wifi_p2p_group_active'; return [pscustomobject]$result }
    $discovery = [regex]::Matches($normalized, '(?m)^[ \t]*mDiscoveryStarted[ \t]*:?[ \t]*(true|false)[ \t]*$')
    if ($discovery.Count -ne 1) { return [pscustomobject]$result }
    $discoveryActive = ($discovery[0].Groups[1].Value -ceq 'true')
    $result.Discovery = $discoveryActive
    if ($discoveryActive) { $result.Code = 'wifi_p2p_discovery_active'; return [pscustomobject]$result }
    $listen = [regex]::Matches($normalized, '(?m)^[ \t]*mListenStarted[ \t]*:?[ \t]*(true|false)[ \t]*$')
    if ($listen.Count -gt 1) { return [pscustomobject]$result }
    if ($listen.Count -eq 1) {
        $listenActive = ($listen[0].Groups[1].Value -ceq 'true')
        $result.Listen = $listenActive
        if ($listenActive) { $result.Code = 'wifi_p2p_listen_active'; return [pscustomobject]$result }
    }
    $result.Ok = $true
    $result.Code = 'ok'
    return [pscustomobject]$result
}

function ConvertTo-ProcessArgument {
    param([AllowNull()][string]$Argument)
    if ($null -eq $Argument) { $Argument = '' }
    if ($Argument.Length -eq 0) { return '""' }
    if ($Argument -notmatch '[\s"]') { return $Argument }
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append([char]'"')
    $backslashes = 0
    for ($i = 0; $i -lt $Argument.Length; $i++) {
        $c = $Argument[$i]
        if ($c -eq [char]'\') {
            $backslashes++
            continue
        }
        if ($c -eq [char]'"') {
            [void]$builder.Append([char]'\', $backslashes * 2 + 1)
            [void]$builder.Append([char]'"')
            $backslashes = 0
            continue
        }
        if ($backslashes -gt 0) {
            [void]$builder.Append([char]'\', $backslashes)
            $backslashes = 0
        }
        [void]$builder.Append($c)
    }
    if ($backslashes -gt 0) { [void]$builder.Append([char]'\', $backslashes * 2) }
    [void]$builder.Append([char]'"')
    return $builder.ToString()
}

function Invoke-ExternalProcess {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [int]$TimeoutSeconds = 15
    )
    $result = [ordered]@{
        Started = $false
        ExitCode = $null
        StdOut = ''
        StdErr = ''
        TimedOut = $false
    }
    if ($TimeoutSeconds -lt 1) { $TimeoutSeconds = 1 }
    if ($TimeoutSeconds -gt 300) { $TimeoutSeconds = 300 }
    $argList = @($Arguments)
    $quoted = New-Object System.Collections.Generic.List[string]
    foreach ($arg in $argList) { $quoted.Add((ConvertTo-ProcessArgument -Argument ([string]$arg))) }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $extension = ''
    try { $extension = [System.IO.Path]::GetExtension($FilePath).ToLowerInvariant() } catch { $extension = '' }
    if ($extension -eq '.cmd' -or $extension -eq '.bat') {
        $comspec = $env:ComSpec
        if ([string]::IsNullOrWhiteSpace($comspec)) { $comspec = 'cmd.exe' }
        $psi.FileName = $comspec
        $inner = '"' + $FilePath + '"'
        if ($quoted.Count -gt 0) { $inner += ' ' + ($quoted.ToArray() -join ' ') }
        $psi.Arguments = '/d /s /c "' + $inner + '"'
    } else {
        $psi.FileName = $FilePath
        $psi.Arguments = ($quoted.ToArray() -join ' ')
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $false
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $psi
    try {
        try {
            [void]$process.Start()
        } catch {
            return [pscustomobject]$result
        }
        $result.Started = $true
        $outTask = $process.StandardOutput.ReadToEndAsync()
        $errTask = $process.StandardError.ReadToEndAsync()
        $exited = $process.WaitForExit($TimeoutSeconds * 1000)
        if (-not $exited) {
            $result.TimedOut = $true
            try { $process.Kill() } catch { }
            try { [void]$process.WaitForExit(2000) } catch { }
        } else {
            try { $process.WaitForExit() } catch { }
        }
        try { $result.StdOut = [string]$outTask.GetAwaiter().GetResult() } catch { $result.StdOut = '' }
        try { $result.StdErr = [string]$errTask.GetAwaiter().GetResult() } catch { $result.StdErr = '' }
        if (-not $result.TimedOut) {
            try { $result.ExitCode = [int]$process.ExitCode } catch { $result.ExitCode = $null }
        }
    } finally {
        try { $process.Dispose() } catch { }
    }
    return [pscustomobject]$result
}

function Invoke-AdbDeviceCommand {
    param(
        [string]$AdbPath,
        [string]$Serial,
        [string[]]$ShellArgs,
        [int]$TimeoutSeconds = 15
    )
    if (-not (Test-UsbSerial $Serial)) { New-LabFailure 'usb_serial_invalid' }
    $argv = @('-d', '-s', $Serial, 'shell') + @($ShellArgs)
    return Invoke-ExternalProcess -FilePath $AdbPath -Arguments $argv -TimeoutSeconds $TimeoutSeconds
}

function Invoke-AdbDeviceQuery {
    param(
        [string]$AdbPath,
        [string]$Serial,
        [string[]]$ShellArgs,
        [int]$TimeoutSeconds,
        [string]$TimeoutCode,
        [string]$FailedCode,
        [string]$EmptyCode
    )
    $result = Invoke-AdbDeviceCommand -AdbPath $AdbPath -Serial $Serial -ShellArgs $ShellArgs -TimeoutSeconds $TimeoutSeconds
    if ([bool]$result.TimedOut) { New-LabFailure $TimeoutCode }
    if (-not [bool]$result.Started -or [int]$result.ExitCode -ne 0) { New-LabFailure $FailedCode }
    $stdout = [string]$result.StdOut
    if ([string]::IsNullOrWhiteSpace($stdout)) { New-LabFailure $EmptyCode }
    return $stdout
}

function Get-ConnectedUsbSerials {
    param([string]$AdbPath, [int]$TimeoutSeconds = 15)
    $result = Invoke-ExternalProcess -FilePath $AdbPath -Arguments @('devices', '-l') -TimeoutSeconds $TimeoutSeconds
    if ([bool]$result.TimedOut) { New-LabFailure 'adb_devices_timeout' }
    if (-not [bool]$result.Started -or [int]$result.ExitCode -ne 0) { New-LabFailure 'adb_devices_failed' }
    return @(ConvertFrom-AdbDevicesOutput -Text ([string]$result.StdOut))
}

function Confirm-UsbSerialIdentity {
    param([string]$AdbPath, [string]$Serial, [int]$TimeoutSeconds = 15)
    $stdout = Invoke-AdbDeviceQuery -AdbPath $AdbPath -Serial $Serial -ShellArgs @('getprop', 'ro.serialno') -TimeoutSeconds $TimeoutSeconds -TimeoutCode 'usb_verify_timeout' -FailedCode 'usb_verify_failed' -EmptyCode 'usb_serial_mismatch'
    $value = $stdout.Trim()
    if ($value.Length -gt 256 -or $value -cne $Serial) { New-LabFailure 'usb_serial_mismatch' }
    return $true
}

function Get-LabApkPath {
    param([string]$AdbPath, [string]$Serial, [int]$TimeoutSeconds = 15)
    $stdout = Invoke-AdbDeviceQuery -AdbPath $AdbPath -Serial $Serial -ShellArgs @('pm', 'path', $script:LabPackage) -TimeoutSeconds $TimeoutSeconds -TimeoutCode 'lab_package_query_timeout' -FailedCode 'lab_package_query_failed' -EmptyCode 'lab_package_missing'
    return ConvertFrom-LabPmPathOutput -Text $stdout
}

function Start-LabAndroidActivity {
    param([string]$AdbPath, [string]$Serial, [int]$TimeoutSeconds = 15)
    $result = Invoke-AdbDeviceCommand -AdbPath $AdbPath -Serial $Serial -ShellArgs @('am', 'start', '-n', $script:LabActivityComponent) -TimeoutSeconds $TimeoutSeconds
    if ([bool]$result.TimedOut) { New-LabFailure 'lab_activity_start_timeout' }
    if (-not [bool]$result.Started -or [int]$result.ExitCode -ne 0) { New-LabFailure 'lab_activity_start_failed' }
    $text = ([string]$result.StdOut).Replace("`r`n", "`n").Replace("`r", "`n")
    if ([string]::IsNullOrWhiteSpace($text)) { New-LabFailure 'lab_activity_start_failed' }
    if ($text -match '(?im)^[ \t]*Error:') { New-LabFailure 'lab_activity_start_failed' }
    $ok = ($text -match '(?im)^[ \t]*Status:[ \t]*ok\b') -or ($text -match '(?im)^[ \t]*Starting:[ \t]*Intent\b') -or ($text -match '(?im)^[ \t]*Warning:[ \t]*Activity not started')
    if (-not $ok) { New-LabFailure 'lab_activity_start_failed' }
    return $true
}

function Get-ProcessPathOrNull {
    param($Process)
    if ($null -eq $Process) { return $null }
    $raw = $null
    try { $raw = [string]$Process.Path } catch { $raw = $null }
    if ([string]::IsNullOrWhiteSpace($raw)) {
        try { $raw = [string]$Process.MainModule.FileName } catch { $raw = $null }
    }
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    try { return [System.IO.Path]::GetFullPath($raw) } catch { return $null }
}

function Get-FastShareProcessDecision {
    param([object[]]$Processes, [string]$WpfExe)
    $processList = @($Processes)
    $target = [System.IO.Path]::GetFullPath($WpfExe)
    $exact = New-Object System.Collections.Generic.List[object]
    foreach ($process in $processList) {
        if ($null -eq $process) { continue }
        $exited = $false
        try { $exited = [bool]$process.HasExited } catch { $exited = $false }
        if ($exited) { continue }
        $path = Get-ProcessPathOrNull -Process $process
        if ($null -eq $path) { continue }
        if (-not [string]::Equals($path, $target, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $exact.Add($process)
    }
    if ($exact.Count -eq 0) {
        return [pscustomobject]@{ Action = 'launch'; Process = $null; ProcessId = $null }
    }
    # Reuse the exact running executable regardless of window or focus state.
    $chosen = $exact[0]
    return [pscustomobject]@{ Action = 'reuse'; Process = $chosen; ProcessId = [int]$chosen.Id }
}

function Get-FastShareProcesses {
    try {
        return @(Get-Process -Name 'FastShare' -ErrorAction SilentlyContinue)
    } catch {
        return @()
    }
}

function Start-LabWpfProcess {
    param([string]$FilePath, [string]$WorkingDirectory)
    return Start-Process -FilePath $FilePath -WorkingDirectory $WorkingDirectory -PassThru
}

function Update-ProcessSnapshot {
    param($Process)
    if ($null -eq $Process) { return }
    try {
        if ($null -ne $Process.PSObject.Methods['Refresh']) { $Process.Refresh() }
    } catch { }
}

function Start-OrReuseExactWpf {
    param([string]$WpfExe, [string]$WpfDir, [int]$WindowWaitSeconds = 20)
    $null = $WindowWaitSeconds
    $target = [System.IO.Path]::GetFullPath($WpfExe)
    $existing = @(Get-FastShareProcesses)
    $decision = Get-FastShareProcessDecision -Processes $existing -WpfExe $target
    if ($decision.Action -eq 'reuse') {
        return [pscustomobject]@{ Action = 'reuse'; ProcessId = [int]$decision.ProcessId; Process = $decision.Process }
    }
    $process = $null
    try { $process = Start-LabWpfProcess -FilePath $target -WorkingDirectory $WpfDir } catch { New-LabFailure 'wpf_launch_failed' }
    if ($null -eq $process) { New-LabFailure 'wpf_launch_failed' }
    $newPid = 0
    try { $newPid = [int]$process.Id } catch { New-LabFailure 'wpf_launch_failed' }
    if ($newPid -le 0) { New-LabFailure 'wpf_launch_failed' }
    # Launching is enough for initial setup. No window handle, focus or
    # foreground state is required; the process may continue while background.
    return [pscustomobject]@{ Action = 'launch'; ProcessId = $newPid; Process = $process }
}

function New-WrapperArguments {
    param(
        [string]$AdbPath,
        [string]$Serial,
        [string]$ApkPath,
        [int]$ProcessId,
        [string]$LedgerPath,
        [switch]$Generated,
        [switch]$WindowsGo
    )
    if ([string]::IsNullOrWhiteSpace($AdbPath) -or [string]::IsNullOrWhiteSpace($LedgerPath)) { New-LabFailure 'wrapper_args_invalid' }
    if (-not (Test-UsbSerial $Serial)) { New-LabFailure 'usb_serial_invalid' }
    [void](Assert-LabApkPathValue -Path $ApkPath)
    if ($ProcessId -le 0) { New-LabFailure 'wrapper_args_invalid' }
    $list = New-Object System.Collections.Generic.List[string]
    $list.Add('--adb'); $list.Add($AdbPath)
    $list.Add('--serial'); $list.Add($Serial)
    $list.Add('--apk'); $list.Add($ApkPath)
    $list.Add('--pid'); $list.Add($ProcessId.ToString([System.Globalization.CultureInfo]::InvariantCulture))
    $list.Add('--ledger'); $list.Add($LedgerPath)
    if ($Generated) { $list.Add('--generated') }
    if ($WindowsGo) { $list.Add('--windows-go') }
    return $list.ToArray()
}

function Invoke-DirectDesktopWrapper {
    param(
        [string]$PythonPath,
        [string]$WrapperPath,
        [string[]]$WrapperArgs,
        [string]$WorkingDirectory
    )
    Push-Location -LiteralPath $WorkingDirectory
    try {
        & $PythonPath $WrapperPath @WrapperArgs
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 0 }
        return [int]$code
    } catch {
        New-LabFailure 'wrapper_launch_failed'
    } finally {
        Pop-Location
    }
}

function Show-LabOperatorInstructions {
    param([int]$ProcessId, [switch]$Generated, [scriptblock]$Emit)
    if ($null -eq $Emit) { $Emit = { param($message) Write-Host $message } }
    & $Emit 'Operator steps (manual decisions only; nothing is approved automatically):'
    & $Emit '  1. Initial setup may launch apps while the phone is unlocked for manual actions. In Windows FastShare, open Advanced and find Direct lab (debug).'
    if ($Generated) {
        & $Emit '  2. Generated mode (--generated) uses direct-test.bin; no manual file selection is required. Do not use the ordinary Send screen.'
    } else {
        & $Emit '  2. For a Windows-to-Android selected send, select the file with "Choose file..." in the Direct lab panel before arming. For an Android-to-Windows send, select the file in the Android Direct lab activity. Do not use the ordinary Send screen.'
    }
    & $Emit '  3. Click Arm Direct lab. Running services may continue while in the background; Windows FastShare does not need to stay in front.'
    & $Emit '  4. Start the Android lab connected device service manually if needed (keep the phone unlocked for manual actions). It may continue while background; the Android UI does not need to stay visible.'
    & $Emit '  5. Return to this console and type READY to open the approval dialogs. Switch back to either app only for actual approvals. Any other response cancels.'
    & $Emit '  6. Choose the paired device, transfer direction and each permission yourself. The launcher never selects peers, grants permissions, or approves transfers.'
}

function Read-LabReadyResponse {
    param([string]$PromptText)
    return (Read-Host $PromptText)
}

function Assert-LabOperatorReady {
    $answer = Read-LabReadyResponse -PromptText 'Type READY when the file is selected (or generated mode is ready), Direct lab is armed, and any needed Android lab connected device service is started; any other response cancels: '
    if ($null -eq $answer) { New-LabFailure 'operator_not_ready' }
    if (([string]$answer).Trim() -cne 'READY') { New-LabFailure 'operator_not_ready' }
    return $true
}

function Invoke-DirectLabLauncher {
    param(
        [string]$AdbPathInput,
        [bool]$AdbPathSpecified,
        [string]$SerialInput,
        [bool]$SerialSpecified,
        [string]$LedgerPathInput,
        [bool]$LedgerPathSpecified,
        [string]$PythonPathInput,
        [bool]$PythonPathSpecified,
        [switch]$WindowsGo,
        [switch]$Generated,
        [int]$CommandTimeoutSeconds = 15,
        [int]$WindowWaitSeconds = 20,
        [string]$Root,
        [string]$LocalAppData
    )
    $timeout = [Math]::Min(300, [Math]::Max(1, $CommandTimeoutSeconds))
    $windowWait = [Math]::Min(120, [Math]::Max(1, $WindowWaitSeconds))
    $paths = Get-FixedLabPaths -Root $Root
    [void](Assert-LabFiles -Paths $paths)
    $adb = Resolve-AdbPath -ExplicitPath $AdbPathInput -ExplicitSpecified $AdbPathSpecified
    $python = Resolve-PythonPath -ExplicitPath $PythonPathInput -ExplicitSpecified $PythonPathSpecified

    if ($LedgerPathSpecified) {
        $ledger = Assert-ExistingLedger -Path $LedgerPathInput
    } else {
        $defaultLedger = Get-DefaultLedgerPath -LocalAppData $LocalAppData
        Write-Host ('Default existing ledger: ' + $defaultLedger)
        $entered = Read-Host 'Press Enter to use the default existing ledger, or type an explicit ledger path'
        if ($null -eq $entered -or ([string]$entered).Trim().Length -eq 0) {
            $ledger = Assert-ExistingLedger -Path $defaultLedger
        } else {
            $ledger = Assert-ExistingLedger -Path ([string]$entered).Trim()
        }
    }

    $available = @(Get-ConnectedUsbSerials -AdbPath $adb -TimeoutSeconds $timeout)
    if ($available.Count -eq 0) { New-LabFailure 'no_connected_usb_device' }
    $chosenSerial = Select-ConnectedSerial -Available $available -RequestedSerial $SerialInput -RequestedSpecified $SerialSpecified
    [void](Confirm-UsbSerialIdentity -AdbPath $adb -Serial $chosenSerial -TimeoutSeconds $timeout)
    $apkPath = Get-LabApkPath -AdbPath $adb -Serial $chosenSerial -TimeoutSeconds $timeout

    $powerDump = Invoke-AdbDeviceQuery -AdbPath $adb -Serial $chosenSerial -ShellArgs @('dumpsys', 'power') -TimeoutSeconds $timeout -TimeoutCode 'display_query_timeout' -FailedCode 'display_query_failed' -EmptyCode 'display_power_unknown'
    $policyDump = Invoke-AdbDeviceQuery -AdbPath $adb -Serial $chosenSerial -ShellArgs @('dumpsys', 'window', 'policy') -TimeoutSeconds $timeout -TimeoutCode 'display_query_timeout' -FailedCode 'display_query_failed' -EmptyCode 'display_policy_unknown'
    $display = Get-LabDisplayState -PowerDump $powerDump -PolicyDump $policyDump
    if (-not $display.Ok) { New-LabFailure $display.Code }
    $p2pDump = Invoke-AdbDeviceQuery -AdbPath $adb -Serial $chosenSerial -ShellArgs @('dumpsys', 'wifip2p') -TimeoutSeconds $timeout -TimeoutCode 'wifi_p2p_query_timeout' -FailedCode 'wifi_p2p_query_failed' -EmptyCode 'wifi_p2p_unknown'
    $p2p = Get-LabWifiP2pIdleState -Dump $p2pDump
    if (-not $p2p.Ok) { New-LabFailure $p2p.Code }
    Write-Host 'Android preflight passed: lab package path, unlocked display, idle group and discovery.'

    $wpf = Start-OrReuseExactWpf -WpfExe $paths.WpfExe -WpfDir $paths.WpfDir -WindowWaitSeconds $windowWait
    $wpfPid = [int]$wpf.ProcessId
    if ($wpf.Action -eq 'reuse') {
        Write-Host ('Reusing exact Windows FastShare process (PID ' + $wpfPid.ToString([System.Globalization.CultureInfo]::InvariantCulture) + ').')
    } else {
        Write-Host ('Started exact Windows FastShare process (PID ' + $wpfPid.ToString([System.Globalization.CultureInfo]::InvariantCulture) + ').')
    }

    [void](Start-LabAndroidActivity -AdbPath $adb -Serial $chosenSerial -TimeoutSeconds $timeout)
    Write-Host 'Android lab activity start requested.'
    Show-LabOperatorInstructions -ProcessId $wpfPid -Generated:$Generated
    [void](Assert-LabOperatorReady)
    $wrapperArgs = @(New-WrapperArguments -AdbPath $adb -Serial $chosenSerial -ApkPath $apkPath -ProcessId $wpfPid -LedgerPath $ledger -Generated:$Generated -WindowsGo:$WindowsGo)
    Write-Host 'Starting tools/direct_desktop.py. All later decisions require manual approval.'
    $exitCode = Invoke-DirectDesktopWrapper -PythonPath $python -WrapperPath $paths.Wrapper -WrapperArgs $wrapperArgs -WorkingDirectory $paths.Root
    Write-Host ('tools/direct_desktop.py exited with code ' + ([int]$exitCode).ToString([System.Globalization.CultureInfo]::InvariantCulture) + '.')
    return [pscustomobject]@{
        ExitCode = [int]$exitCode
        ProcessId = $wpfPid
        Serial = $chosenSerial
        ApkPath = $apkPath
        LedgerPath = $ledger
        AdbPath = $adb
        WpfAction = $wpf.Action
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($Help) {
        Show-LabUsage
        exit 0
    }
    try {
        $result = Invoke-DirectLabLauncher -AdbPathInput $AdbPath -AdbPathSpecified ($PSBoundParameters.ContainsKey('AdbPath')) -SerialInput $Serial -SerialSpecified ($PSBoundParameters.ContainsKey('Serial')) -LedgerPathInput $LedgerPath -LedgerPathSpecified ($PSBoundParameters.ContainsKey('LedgerPath')) -PythonPathInput $PythonPath -PythonPathSpecified ($PSBoundParameters.ContainsKey('PythonPath')) -Generated:$Generated -WindowsGo:$WindowsGo -CommandTimeoutSeconds $CommandTimeoutSeconds -WindowWaitSeconds $WindowWaitSeconds -Root $script:RepoRoot -LocalAppData $env:LOCALAPPDATA
        exit ([int]$result.ExitCode)
    } catch {
        $code = Get-LabErrorCode -ErrorRecord $_
        $message = Get-LabErrorMessage -Code $code
        Write-Host ('ERROR [' + $code + '] ' + $message) -ForegroundColor Red
        exit 1
    }
}