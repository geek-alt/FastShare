#requires -Version 5.1
<#
Offline tests for tools/start-direct-lab.ps1.

No real device, adb, radio, WPF, DirectBridge.exe, PassiveMonitor.exe, network,
approval or production ledger is used. Mock adb and wrapper processes only run
inside temporary fixture directories created by this test script.
#>
[CmdletBinding()]
param([switch]$KeepTemp)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:T_LauncherPath = Join-Path $PSScriptRoot 'start-direct-lab.ps1'
if (-not (Test-Path -LiteralPath $script:T_LauncherPath -PathType Leaf)) {
    Write-Host 'FAIL: tools/start-direct-lab.ps1 is missing.'
    exit 1
}
. $script:T_LauncherPath

$script:T_TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('FastShareStartDirectLabTests-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:T_TempRoot -Force | Out-Null

$script:T_Pass = 0
$script:T_Fail = 0
$script:T_Failures = New-Object System.Collections.Generic.List[string]
$script:T_Overrides = @{}
$script:T_DummyProcess = $null
$script:T_EnvBackup = @{}

function Check-True {
    param($Condition, [string]$Message)
    if (-not [bool]$Condition) { throw $Message }
}

function Check-Equal {
    param($Expected, $Actual, [string]$Message)
    if ($Expected -is [string] -or $Actual -is [string]) {
        if ([string]$Expected -cne [string]$Actual) { throw ($Message + ': expected [' + [string]$Expected + '] actual [' + [string]$Actual + ']') }
        return
    }
    if ($Expected -ne $Actual) { throw ($Message + ': expected [' + [string]$Expected + '] actual [' + [string]$Actual + ']') }
}

function Check-Sequence {
    param([object[]]$Expected, [object[]]$Actual, [string]$Message)
    $e = @($Expected)
    $a = @($Actual)
    if ($e.Count -ne $a.Count) { throw ($Message + ': count expected ' + $e.Count + ' actual ' + $a.Count + ' (' + ($a -join ' | ') + ')') }
    for ($i = 0; $i -lt $e.Count; $i++) {
        if ([string]$e[$i] -cne [string]$a[$i]) { throw ($Message + ': index ' + $i + ' expected [' + [string]$e[$i] + '] actual [' + [string]$a[$i] + ']') }
    }
}

function Check-LabFailure {
    param([scriptblock]$Action, [string]$Code, [string]$Message)
    $caught = ''
    try { & $Action } catch { $caught = Get-LabErrorCode -ErrorRecord $_ }
    if ($caught -cne $Code) { throw ($Message + ': expected failure ' + $Code + ' got [' + $caught + ']') }
}

function Invoke-TestCase {
    param([string]$Name, [scriptblock]$Body)
    try {
        & $Body
        $script:T_Pass++
        Write-Host ('PASS ' + $Name)
    } catch {
        $script:T_Fail++
        $detail = ''
        try { $detail = [string]$_.Exception.Message } catch { $detail = 'unknown test error' }
        $script:T_Failures.Add($Name + ' :: ' + $detail)
        Write-Host ('FAIL ' + $Name + ' :: ' + $detail)
    } finally {
        Restore-TestOverrides
    }
}

function Set-TestOverride {
    param([string]$Name, [scriptblock]$Body)
    if (-not $script:T_Overrides.ContainsKey($Name)) {
        $existing = Get-Command -Name $Name -CommandType Function -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $existing) { $script:T_Overrides[$Name] = $existing.ScriptBlock } else { $script:T_Overrides[$Name] = $null }
    }
    Set-Item -Path ('Function:\' + $Name) -Value $Body
}

function Restore-TestOverrides {
    foreach ($name in @($script:T_Overrides.Keys)) {
        $body = $script:T_Overrides[$name]
        if ($null -eq $body) { Remove-Item -Path ('Function:\' + $name) -ErrorAction SilentlyContinue }
        else { Set-Item -Path ('Function:\' + $name) -Value $body }
    }
    $script:T_Overrides.Clear()
}

function New-MockProcessResult {
    param([string]$StdOut = '', [string]$StdErr = '', [int]$ExitCode = 0, [bool]$TimedOut = $false, [bool]$Started = $true)
    return [pscustomobject]@{ Started = $Started; ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $TimedOut }
}

function New-TestLedgerFile {
    param([string]$Path)
    $parent = Split-Path -Parent $Path
    if (-not [string]::IsNullOrWhiteSpace($parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    $bytes = New-Object byte[] 128
    $magic = [System.Text.Encoding]::ASCII.GetBytes('SQLite format 3')
    [Array]::Copy($magic, 0, $bytes, 0, 15)
    $bytes[15] = 0
    [System.IO.File]::WriteAllBytes($Path, $bytes)
    return $Path
}

function New-TestFixture {
    param([string]$Name, [string[]]$SkipRelative = @(), [string]$EmptyRelative = '')
    $root = Join-Path $script:T_TempRoot $Name
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $files = @(
        @('apps\windows\bin-direct-file\FastShare.exe', 'MZ-test-wpf'),
        @('apps\windows\bin-direct-file\fastshare_engine.dll', 'MZ-test-engine'),
        @('tools\wifi_direct_windows\bin\DirectBridge.exe', 'MZ-test-bridge'),
        @('tools\wifi_direct_windows\bin\PassiveMonitor.exe', 'MZ-test-monitor'),
        @('tools\direct_desktop.py', '# placeholder wrapper' + "`n")
    )
    foreach ($entry in $files) {
        $relative = [string]$entry[0]
        if (@($SkipRelative) -contains $relative) { continue }
        $full = [System.IO.Path]::Combine($root, $relative)
        $parent = Split-Path -Parent $full
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
        $content = [string]$entry[1]
        if ($relative -ceq $EmptyRelative) { $content = '' }
        [System.IO.File]::WriteAllText($full, $content, [System.Text.Encoding]::ASCII)
    }
    return $root
}

function Write-TestTextFile {
    param([string]$Path, [string]$Content)
    $parent = Split-Path -Parent $Path
    if (-not [string]::IsNullOrWhiteSpace($parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Content, [System.Text.Encoding]::ASCII)
}

$script:T_Serial = 'LAB123456789'
$script:T_Serial2 = 'LAB987654321'
$script:T_Apk = '/data/app/~~AbC123==/com.fastshare.app.directlab-XyZ789==/base.apk'
$script:T_ApkLegacy = '/data/app/com.fastshare.app.directlab-1/base.apk'
$script:T_Component = 'com.fastshare.app.directlab/com.fastshare.app.WifiDirectBridgeActivity'
$script:T_PowerGood = @(
    'POWER MANAGER (dumpsys power)',
    '  mWakefulness=Awake',
    '  mWakefulnessChanging=false',
    '  mInteractive=true',
    '  mInteractiveChanging=false',
    'Display Power: state=ON'
) -join "`n"
$script:T_PolicyGood = @(
    'WINDOW MANAGER POLICY STATE (dumpsys window policy)',
    '    mSafeMode=false mSystemBooted=true mDisplayEnabled=true',
    '    mScreenOnEarly=true mScreenOnFully=true mKeyguardDrawComplete=true mWindowManagerDrawComplete=true',
    '    mAwake=true',
    '    KeyguardServiceDelegate',
    '      showing=false',
    '      showingAndNotOccluded=false',
    '      inputRestricted=false',
    '      occluded=false',
    '      secure=true',
    '      dreaming=false',
    '      systemIsReady=true',
    '      deviceHasKeyguard=true',
    '    mAwake=true'
) -join "`n"
$script:T_P2pGood = @(
    'WifiP2pService:',
    ' total records=1',
    ' curState=P2pDisabledState',
    'mWifiP2pInfo groupFormed: false isGroupOwner: false groupOwnerIpAddress: none',
    'mGroup null',
    'mSavedPeerConfig ',
    ' address: ',
    'mGroups ',
    'mExternalGatewayAddress null',
    '',
    'WifiP2pMetrics:',
    'mAutonomousGroup true',
    'mDiscoveryStarted false',
    'mListenStarted false',
    'mDetailedState IDLE',
    'isP2pGcNetworkAgentEnabled false'
) -join "`n"
$script:T_DevicesText = @(
    '* daemon not running; starting now at tcp:5037',
    '* daemon started successfully',
    'List of devices attached',
    ($script:T_Serial + '    device usb:1-1 product:lab model:Lab transport_id:1'),
    ($script:T_Serial2 + '    device usb:1-2 product:lab model:Lab transport_id:2'),
    '192.0.2.77:5555    device product:wireless model:Phone transport_id:3',
    'emulator-5554    device product:sdk model:Emulator transport_id:4',
    'UNAUTH123    unauthorized usb:1-3 transport_id:5',
    'OFFLINE123    offline usb:1-4 transport_id:6'
) -join "`n"

function Assert-AllowedAdbCalls {
    param([object[]]$Calls, [string]$Serial)
    $allowed = @(
        'devices -l',
        ('-d -s ' + $Serial + ' shell getprop ro.serialno'),
        ('-d -s ' + $Serial + ' shell pm path com.fastshare.app.directlab'),
        ('-d -s ' + $Serial + ' shell dumpsys power'),
        ('-d -s ' + $Serial + ' shell dumpsys window policy'),
        ('-d -s ' + $Serial + ' shell dumpsys wifip2p'),
        ('-d -s ' + $Serial + ' shell am start -n ' + $script:T_Component)
    )
    foreach ($call in @($Calls)) {
        $joined = (@($call) -join ' ')
        Check-True ($allowed -ccontains $joined) ('unexpected adb call: ' + $joined)
    }
}

# ---------------------------------------------------------------------------
# Pure validation and parsing tests
# ---------------------------------------------------------------------------

Invoke-TestCase 'USB serial validation rejects wireless, emulator and malformed targets' {
    Check-True (Test-UsbSerial 'LAB123456789') 'normal USB serial must be accepted'
    Check-True (Test-UsbSerial 'R5CT123ABC-1') 'alphanumeric USB serial must be accepted'
    foreach ($bad in @('', '   ', '192.0.2.77:5555', 'adb-ABC._adb-tls-connect._tcp', 'adb-ABC._tcp', 'emulator-5554', 'EMULATOR-5554', 'bad serial', 'bad/serial', 'serial;id', "serial`nnext", ('A' * 129))) {
        Check-True (-not (Test-UsbSerial $bad)) ('must reject serial [' + $bad + ']')
    }
}

Invoke-TestCase 'adb devices parser returns only valid USB device-state serials' {
    $serials = @(ConvertFrom-AdbDevicesOutput -Text $script:T_DevicesText)
    Check-Sequence @($script:T_Serial, $script:T_Serial2) $serials 'connected USB serials'
    $none = @(ConvertFrom-AdbDevicesOutput -Text ("List of devices attached`r`n`r`n"))
    Check-Equal 0 $none.Count 'empty device list'
    Check-LabFailure { ConvertFrom-AdbDevicesOutput -Text 'adb server version mismatch' } 'adb_devices_invalid' 'missing header'
    Check-LabFailure { ConvertFrom-AdbDevicesOutput -Text '' } 'adb_devices_invalid' 'empty output'
}

Invoke-TestCase 'connected serial must be chosen explicitly and never auto-selected' {
    $script:T_PromptCount = 0
    $emit = { param($message) }
    $chosen = Select-ConnectedSerial -Available @($script:T_Serial) -RequestedSerial '' -RequestedSpecified $false -Prompt { param($message) $script:T_PromptCount++; return $script:T_Serial } -Emit $emit
    Check-Equal $script:T_Serial $chosen 'prompted serial'
    Check-Equal 1 $script:T_PromptCount 'single device still prompts'
    Check-Equal $script:T_Serial (Select-ConnectedSerial -Available @($script:T_Serial, $script:T_Serial2) -RequestedSerial $script:T_Serial -RequestedSpecified $true -Prompt { param($m) throw 'prompt must not run' } -Emit $emit) 'explicit serial'
    Check-LabFailure { Select-ConnectedSerial -Available @($script:T_Serial) -RequestedSerial '1' -RequestedSpecified $false -Prompt { param($m) '1' } -Emit $emit } 'usb_serial_not_connected' 'number is not a serial'
    Check-LabFailure { Select-ConnectedSerial -Available @($script:T_Serial) -RequestedSerial '' -RequestedSpecified $false -Prompt { param($m) '' } -Emit $emit } 'usb_serial_required' 'blank prompt'
    Check-LabFailure { Select-ConnectedSerial -Available @($script:T_Serial) -RequestedSerial 'OTHER123' -RequestedSpecified $true -Prompt { param($m) $script:T_Serial } -Emit $emit } 'usb_serial_not_connected' 'serial not connected'
    Check-LabFailure { Select-ConnectedSerial -Available @($script:T_Serial) -RequestedSerial '192.0.2.77:5555' -RequestedSpecified $true -Prompt { param($m) $script:T_Serial } -Emit $emit } 'usb_serial_invalid' 'wireless serial'
    Check-LabFailure { Select-ConnectedSerial -Available @() -RequestedSerial $script:T_Serial -RequestedSpecified $true -Prompt { param($m) $script:T_Serial } -Emit $emit } 'no_connected_usb_device' 'no devices'
}

Invoke-TestCase 'pm path parser accepts only one exact directlab base.apk path' {
    Check-Equal $script:T_Apk (ConvertFrom-LabPmPathOutput -Text ('package:' + $script:T_Apk + "`r`n")) 'modern package path'
    Check-Equal $script:T_ApkLegacy (ConvertFrom-LabPmPathOutput -Text ('package:' + $script:T_ApkLegacy + "`n")) 'legacy package path'
    Check-LabFailure { ConvertFrom-LabPmPathOutput -Text '' } 'lab_package_missing' 'empty pm path'
    Check-LabFailure { ConvertFrom-LabPmPathOutput -Text ('package:' + $script:T_Apk + "`npackage:/data/app/~~AbC==/com.fastshare.app.directlab-XyZ==/split_config.arm64_v8a.apk`n") } 'lab_package_ambiguous' 'split APK list'
    Check-LabFailure { ConvertFrom-LabPmPathOutput -Text ('package:' + $script:T_Apk + "`npackage:" + $script:T_ApkLegacy + "`n") } 'lab_package_ambiguous' 'duplicate package path'
    Check-LabFailure { ConvertFrom-LabPmPathOutput -Text 'package:/data/app/~~AbC==/com.fastshare.app-Other/base.apk' } 'lab_apk_path_invalid' 'wrong package'
    Check-LabFailure { ConvertFrom-LabPmPathOutput -Text 'package:/data/app/~~AbC==/com.fastshare.app.directlab-XyZ==/../base.apk' } 'lab_apk_path_invalid' 'traversal'
    Check-LabFailure { ConvertFrom-LabPmPathOutput -Text ("package:" + $script:T_Apk + ' ') } 'lab_apk_path_invalid' 'trailing space'
    Check-LabFailure { ConvertFrom-LabPmPathOutput -Text ("package:" + $script:T_Apk + "';id'") } 'lab_apk_path_invalid' 'shell characters'
    Check-LabFailure { ConvertFrom-LabPmPathOutput -Text ('/data/app/~~AbC==/com.fastshare.app.directlab-XyZ==/base.apk') } 'lab_package_missing' 'missing package prefix'
}

Invoke-TestCase 'display parser requires awake, interactive, screen on and keyguard not showing' {
    $ok = Get-LabDisplayState -PowerDump $script:T_PowerGood -PolicyDump $script:T_PolicyGood
    Check-True $ok.Ok 'good display state'
    Check-Equal 'ok' $ok.Code 'good display code'
    Check-True $ok.Awake 'awake flag'
    Check-True ($ok.KeyguardShowing -eq $false) 'keyguard showing false'
    $cases = @(
        @('display_not_awake', $script:T_PowerGood.Replace('mWakefulness=Awake', 'mWakefulness=Asleep'), $script:T_PolicyGood),
        @('display_not_interactive', $script:T_PowerGood.Replace('mInteractive=true', 'mInteractive=false'), $script:T_PolicyGood),
        @('display_screen_off', $script:T_PowerGood.Replace('state=ON', 'state=OFF'), $script:T_PolicyGood),
        @('display_power_unknown', $script:T_PowerGood.Replace('  mWakefulness=Awake', ''), $script:T_PolicyGood),
        @('display_locked', $script:T_PowerGood, $script:T_PolicyGood.Replace('showing=false', 'showing=true')),
        @('display_locked', $script:T_PowerGood, $script:T_PolicyGood.Replace('showingAndNotOccluded=false', 'showingAndNotOccluded=true')),
        @('display_locked', $script:T_PowerGood, $script:T_PolicyGood.Replace('inputRestricted=false', 'inputRestricted=true')),
        @('display_keyguard_unknown', $script:T_PowerGood, $script:T_PolicyGood.Replace('KeyguardServiceDelegate', 'OtherDelegate')),
        @('display_keyguard_unknown', $script:T_PowerGood, $script:T_PolicyGood.Replace('      showing=false', '')),
        @('display_screen_off', $script:T_PowerGood, $script:T_PolicyGood.Replace('mScreenOnFully=true', 'mScreenOnFully=false')),
        @('display_not_awake', $script:T_PowerGood, $script:T_PolicyGood.Replace('mAwake=true', 'mAwake=false')),
        @('display_policy_unknown', $script:T_PowerGood, '')
    )
    foreach ($case in $cases) {
        $state = Get-LabDisplayState -PowerDump ([string]$case[1]) -PolicyDump ([string]$case[2])
        Check-True (-not $state.Ok) ('must reject display case ' + [string]$case[0])
        Check-Equal ([string]$case[0]) $state.Code ('display failure code ' + [string]$case[0])
    }
    $empty = Get-LabDisplayState -PowerDump '' -PolicyDump ''
    Check-Equal 'display_power_unknown' $empty.Code 'empty power dump'
}

Invoke-TestCase 'Wi-Fi Direct parser requires idle group, discovery and listen state' {
    $ok = Get-LabWifiP2pIdleState -Dump $script:T_P2pGood
    Check-True $ok.Ok 'good p2p state'
    Check-Equal 'ok' $ok.Code 'good p2p code'
    Check-True ($ok.GroupFormed -eq $false) 'group not formed'
    Check-True ($ok.Discovery -eq $false) 'discovery false'
    $cases = @(
        @('wifi_p2p_group_active', $script:T_P2pGood.Replace('groupFormed: false', 'groupFormed: true')),
        @('wifi_p2p_group_active', $script:T_P2pGood.Replace('mGroup null', 'mGroup 02:00:00:00:00:00')),
        @('wifi_p2p_discovery_active', $script:T_P2pGood.Replace('mDiscoveryStarted false', 'mDiscoveryStarted true')),
        @('wifi_p2p_listen_active', $script:T_P2pGood.Replace('mListenStarted false', 'mListenStarted true')),
        @('wifi_p2p_unknown', $script:T_P2pGood.Replace('WifiP2pService:', 'OtherService:')),
        @('wifi_p2p_unknown', ($script:T_P2pGood + "`nmWifiP2pInfo groupFormed: false isGroupOwner: false")),
        @('wifi_p2p_unknown', $script:T_P2pGood.Replace('mGroup null', '')),
        @('wifi_p2p_unknown', $script:T_P2pGood.Replace('mDiscoveryStarted false', '')),
        @('wifi_p2p_unknown', $script:T_P2pGood.Replace('groupFormed: false isGroupOwner: false', 'groupFormed: false isGroupOwner: true'))
    )
    foreach ($case in $cases) {
        $state = Get-LabWifiP2pIdleState -Dump ([string]$case[1])
        Check-True (-not $state.Ok) ('must reject p2p case ' + [string]$case[0])
        Check-Equal ([string]$case[0]) $state.Code ('p2p failure code ' + [string]$case[0])
    }
    $empty = Get-LabWifiP2pIdleState -Dump ''
    Check-Equal 'wifi_p2p_unknown' $empty.Code 'empty p2p dump'
}

Invoke-TestCase 'fixed WPF, engine, native helpers and wrapper files are validated' {
    $root = New-TestFixture -Name 'files-ok'
    $paths = Get-FixedLabPaths -Root $root
    Check-Equal ([System.IO.Path]::Combine($root, 'apps\windows\bin-direct-file\FastShare.exe')) $paths.WpfExe 'fixed WPF path'
    Check-Equal ([System.IO.Path]::Combine($root, 'apps\windows\bin-direct-file\fastshare_engine.dll')) $paths.EngineDll 'fixed engine path'
    Check-Equal ([System.IO.Path]::Combine($root, 'tools\wifi_direct_windows\bin\DirectBridge.exe')) $paths.DirectBridge 'fixed bridge path'
    Check-Equal ([System.IO.Path]::Combine($root, 'tools\wifi_direct_windows\bin\PassiveMonitor.exe')) $paths.PassiveMonitor 'fixed monitor path'
    Check-Equal ([System.IO.Path]::Combine($root, 'tools\direct_desktop.py')) $paths.Wrapper 'fixed wrapper path'
    $asserted = Assert-LabFiles -Paths $paths
    Check-Equal $paths.WpfExe $asserted.WpfExe 'valid files returned'

    $missingCases = @(
        @('apps\windows\bin-direct-file\FastShare.exe', 'wpf_missing'),
        @('apps\windows\bin-direct-file\fastshare_engine.dll', 'engine_missing'),
        @('tools\wifi_direct_windows\bin\DirectBridge.exe', 'direct_bridge_missing'),
        @('tools\wifi_direct_windows\bin\PassiveMonitor.exe', 'passive_monitor_missing'),
        @('tools\direct_desktop.py', 'wrapper_missing')
    )
    foreach ($case in $missingCases) {
        $badRoot = New-TestFixture -Name ('missing-' + [string]$case[1]) -SkipRelative @([string]$case[0])
        $badPaths = Get-FixedLabPaths -Root $badRoot
        Check-LabFailure { Assert-LabFiles -Paths $badPaths } ([string]$case[1]) ('missing ' + [string]$case[0])
    }
    $emptyRoot = New-TestFixture -Name 'empty-wpf' -EmptyRelative 'apps\windows\bin-direct-file\FastShare.exe'
    Check-LabFailure { Assert-LabFiles -Paths (Get-FixedLabPaths -Root $emptyRoot) } 'wpf_invalid' 'empty WPF'
    $otherRoot = New-TestFixture -Name 'wrong-wpf' -SkipRelative @('apps\windows\bin-direct-file\FastShare.exe')
    Write-TestTextFile -Path (Join-Path $otherRoot 'apps\windows\bin\FastShare.exe') -Content 'MZ-wrong-location'
    Check-LabFailure { Assert-LabFiles -Paths (Get-FixedLabPaths -Root $otherRoot) } 'wpf_missing' 'wrong FastShare location does not satisfy fixed path'
}

Invoke-TestCase 'ledger defaults to LOCALAPPDATA FastShare and explicit paths are allowed' {
    $fakeLocal = 'C:\Temp\FakeLocalAppData'
    Check-Equal 'C:\Temp\FakeLocalAppData\FastShare\direct-trials.sqlite3' (Get-DefaultLedgerPath -LocalAppData $fakeLocal) 'default ledger path'
    Check-LabFailure { Get-DefaultLedgerPath -LocalAppData '' } 'localappdata_unavailable' 'missing LOCALAPPDATA'
    Check-LabFailure { Get-DefaultLedgerPath -LocalAppData 'relative\Local' } 'localappdata_unavailable' 'relative LOCALAPPDATA'
}

Invoke-TestCase 'existing ledger is read-only, validated and never created or reset' {
    $ledger = New-TestLedgerFile -Path (Join-Path $script:T_TempRoot 'ledger-ok\direct-trials.sqlite3')
    $before = [System.IO.File]::ReadAllBytes($ledger)
    $resolved = Assert-ExistingLedger -Path $ledger
    Check-Equal ([System.IO.Path]::GetFullPath($ledger)) $resolved 'resolved ledger path'
    $after = [System.IO.File]::ReadAllBytes($ledger)
    Check-Sequence $before $after 'ledger bytes unchanged'
    $explicit = New-TestLedgerFile -Path (Join-Path $script:T_TempRoot 'explicit elsewhere\my-ledger.sqlite3')
    Check-Equal ([System.IO.Path]::GetFullPath($explicit)) (Assert-ExistingLedger -Path $explicit) 'explicit ledger path'
    $missing = Join-Path $script:T_TempRoot 'never-created\missing.sqlite3'
    Check-LabFailure { Assert-ExistingLedger -Path $missing } 'ledger_missing' 'missing ledger'
    Check-True (-not (Test-Path -LiteralPath $missing)) 'missing ledger must not be created'
    Check-True (-not (Test-Path -LiteralPath (Split-Path -Parent $missing))) 'missing ledger parent must not be created'
    $dir = Join-Path $script:T_TempRoot 'ledger-dir'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Check-LabFailure { Assert-ExistingLedger -Path $dir } 'ledger_not_file' 'directory ledger'
    $empty = Join-Path $script:T_TempRoot 'empty.sqlite3'
    [System.IO.File]::WriteAllBytes($empty, (New-Object byte[] 0))
    Check-LabFailure { Assert-ExistingLedger -Path $empty } 'ledger_invalid' 'empty ledger'
    $text = Join-Path $script:T_TempRoot 'not-sqlite.sqlite3'
    Write-TestTextFile -Path $text -Content ('not a sqlite ledger at all' + "`n")
    Check-LabFailure { Assert-ExistingLedger -Path $text } 'ledger_invalid' 'non-SQLite ledger'
}

Invoke-TestCase 'wrapper arguments contain exact technical values and optional generated flag only' {
    $base = @(New-WrapperArguments -AdbPath 'C:\Android\adb.exe' -Serial $script:T_Serial -ApkPath $script:T_Apk -ProcessId 4321 -LedgerPath 'C:\A B\ledger.sqlite3')
    Check-Sequence @('--adb', 'C:\Android\adb.exe', '--serial', $script:T_Serial, '--apk', $script:T_Apk, '--pid', '4321', '--ledger', 'C:\A B\ledger.sqlite3') $base 'base wrapper args'
    $generated = @(New-WrapperArguments -AdbPath 'C:\Android\adb.exe' -Serial $script:T_Serial -ApkPath $script:T_Apk -ProcessId 4321 -LedgerPath 'C:\A B\ledger.sqlite3' -Generated)
    Check-Sequence (@('--adb', 'C:\Android\adb.exe', '--serial', $script:T_Serial, '--apk', $script:T_Apk, '--pid', '4321', '--ledger', 'C:\A B\ledger.sqlite3', '--generated')) $generated 'generated wrapper args'
    $windowsGo = @(New-WrapperArguments -AdbPath 'C:\Android\adb.exe' -Serial $script:T_Serial -ApkPath $script:T_Apk -ProcessId 4321 -LedgerPath 'C:\A B\ledger.sqlite3' -Generated -WindowsGo)
    Check-Sequence (@($generated) + @('--windows-go')) $windowsGo 'explicit Windows GO'
    Check-LabFailure { New-WrapperArguments -AdbPath 'adb.exe' -Serial $script:T_Serial -ApkPath $script:T_Apk -ProcessId 0 -LedgerPath 'ledger' } 'wrapper_args_invalid' 'invalid pid'
    Check-LabFailure { New-WrapperArguments -AdbPath 'adb.exe' -Serial '192.0.2.77:5555' -ApkPath $script:T_Apk -ProcessId 1 -LedgerPath 'ledger' } 'usb_serial_invalid' 'invalid serial'
    Check-LabFailure { New-WrapperArguments -AdbPath 'adb.exe' -Serial $script:T_Serial -ApkPath '/data/app/other/base.apk' -ProcessId 1 -LedgerPath 'ledger' } 'lab_apk_path_invalid' 'invalid APK'
}

Invoke-TestCase 'WPF process decision reuses only the exact executable path' {
    $wpf = 'C:\Lab\apps\windows\bin-direct-file\FastShare.exe'
    $exact = [pscustomobject]@{ Id = 111; Path = $wpf; HasExited = $false }
    $exactOther = [pscustomobject]@{ Id = 222; Path = $wpf.ToUpperInvariant(); HasExited = $false }
    $wrong = [pscustomobject]@{ Id = 333; Path = 'C:\Other\FastShare.exe'; HasExited = $false }
    $dead = [pscustomobject]@{ Id = 444; Path = $wpf; HasExited = $true }
    $d1 = Get-FastShareProcessDecision -Processes @($exact) -WpfExe $wpf
    Check-Equal 'reuse' $d1.Action 'exact process reuse without any window or focus state'
    Check-Equal 111 $d1.ProcessId 'exact PID'
    $d2 = Get-FastShareProcessDecision -Processes @($wrong) -WpfExe $wpf
    Check-Equal 'launch' $d2.Action 'wrong process is not reused'
    $d3 = Get-FastShareProcessDecision -Processes @($wrong, $exact, $exactOther) -WpfExe $wpf
    Check-Equal 'reuse' $d3.Action 'exact background process selected among several'
    Check-Equal 111 $d3.ProcessId 'exact process reused regardless of window or focus state'
    $d4 = Get-FastShareProcessDecision -Processes @($dead, $wrong) -WpfExe $wpf
    Check-Equal 'launch' $d4.Action 'exited/wrong processes are not reused'
    $d5 = Get-FastShareProcessDecision -Processes @() -WpfExe $wpf
    Check-Equal 'launch' $d5.Action 'no process launches'
}

Invoke-TestCase 'Android lab activity start uses the full directlab component without extras' {
    $script:T_AdbCalls = New-Object System.Collections.ArrayList
    $script:T_AdbMode = 'ok'
    Set-TestOverride 'Invoke-ExternalProcess' {
        param([string]$FilePath, [string[]]$Arguments, [int]$TimeoutSeconds = 15)
        [void]$script:T_AdbCalls.Add(@($Arguments))
        if ($script:T_AdbMode -eq 'errorline') {
            return New-MockProcessResult -StdOut 'Error: Activity class {com.fastshare.app.directlab/com.fastshare.app.WifiDirectBridgeActivity} does not exist.'
        }
        if ($script:T_AdbMode -eq 'warning') {
            return New-MockProcessResult -StdOut 'Warning: Activity not started, its current task has been brought to the front'
        }
        return New-MockProcessResult -StdOut 'Starting: Intent { cmp=com.fastshare.app.directlab/com.fastshare.app.WifiDirectBridgeActivity }'
    }
    Check-True (Start-LabAndroidActivity -AdbPath 'C:\fake\adb.exe' -Serial $script:T_Serial -TimeoutSeconds 5) 'activity start accepted'
    Check-Equal 1 $script:T_AdbCalls.Count 'one adb call'
    Check-Sequence @('-d', '-s', $script:T_Serial, 'shell', 'am', 'start', '-n', $script:T_Component) @($script:T_AdbCalls[0]) 'activity start argv'
    $script:T_AdbMode = 'warning'
    Check-True (Start-LabAndroidActivity -AdbPath 'C:\fake\adb.exe' -Serial $script:T_Serial -TimeoutSeconds 5) 'already-running warning accepted'
    $script:T_AdbMode = 'errorline'
    Check-LabFailure { Start-LabAndroidActivity -AdbPath 'C:\fake\adb.exe' -Serial $script:T_Serial -TimeoutSeconds 5 } 'lab_activity_start_failed' 'Error line fails even with exit 0'
}

# ---------------------------------------------------------------------------
# Orchestration tests with mocked process calls
# ---------------------------------------------------------------------------

function Initialize-OrchestrationMock {
    param([object]$Root, [hashtable]$Overrides = @{})
    $script:T_Events = New-Object System.Collections.ArrayList
    $script:T_AdbCalls = New-Object System.Collections.ArrayList
    $script:T_HostLines = New-Object System.Collections.ArrayList
    $script:T_WpfLaunches = New-Object System.Collections.ArrayList
    $script:T_WrapperCalls = New-Object System.Collections.ArrayList
    $script:T_WrapperExit = 0
    $script:T_ReadyResponse = 'READY'
    $script:T_AdbResponder = {
        param([string[]]$Arguments)
        $joined = (@($Arguments) -join ' ')
        [void]$script:T_AdbCalls.Add(@($Arguments))
        [void]$script:T_Events.Add('adb:' + $joined)
        if ($joined -eq 'devices -l') { return New-MockProcessResult -StdOut $script:T_DevicesText }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell getprop ro.serialno')) { return New-MockProcessResult -StdOut ($script:T_Serial + "`r`n") }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell pm path com.fastshare.app.directlab')) { return New-MockProcessResult -StdOut ('package:' + $script:T_Apk + "`r`n") }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell dumpsys power')) { return New-MockProcessResult -StdOut $script:T_PowerGood }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell dumpsys window policy')) { return New-MockProcessResult -StdOut $script:T_PolicyGood }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell dumpsys wifip2p')) { return New-MockProcessResult -StdOut $script:T_P2pGood }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell am start -n ' + $script:T_Component)) { return New-MockProcessResult -StdOut ('Starting: Intent { cmp=' + $script:T_Component + ' }') }
        throw ('unexpected mock adb call: ' + $joined)
    }
    if ($Overrides.ContainsKey('AdbResponder')) { $script:T_AdbResponder = $Overrides['AdbResponder'] }
    if ($Overrides.ContainsKey('ExistingProcesses')) { $script:T_ExistingProcesses = @($Overrides['ExistingProcesses']) } else { $script:T_ExistingProcesses = @() }
    $script:T_FakeAdb = Join-Path $Root 'fake-adb.exe'
    $script:T_FakePython = Join-Path $Root 'fake-python.exe'
    Write-TestTextFile -Path $script:T_FakeAdb -Content 'MZ-fake-adb'
    Write-TestTextFile -Path $script:T_FakePython -Content 'MZ-fake-python'
    $script:T_TestLedger = New-TestLedgerFile -Path (Join-Path $Root 'ledger\direct-trials.sqlite3')

    Set-TestOverride 'Invoke-ExternalProcess' {
        param([string]$FilePath, [string[]]$Arguments, [int]$TimeoutSeconds = 15)
        return (& $script:T_AdbResponder @($Arguments))
    }
    Set-TestOverride 'Get-FastShareProcesses' {
        return @($script:T_ExistingProcesses)
    }
    Set-TestOverride 'Start-LabWpfProcess' {
        param([string]$FilePath, [string]$WorkingDirectory)
        [void]$script:T_WpfLaunches.Add([pscustomobject]@{ FilePath = $FilePath; WorkingDirectory = $WorkingDirectory })
        [void]$script:T_Events.Add('wpf-launch')
        return [pscustomobject]@{ Id = 4321; Path = $FilePath; HasExited = $false }
    }
    Set-TestOverride 'Invoke-DirectDesktopWrapper' {
        param([string]$PythonPath, [string]$WrapperPath, [string[]]$WrapperArgs, [string]$WorkingDirectory)
        [void]$script:T_WrapperCalls.Add([pscustomobject]@{ PythonPath = $PythonPath; WrapperPath = $WrapperPath; WrapperArgs = @($WrapperArgs); WorkingDirectory = $WorkingDirectory })
        [void]$script:T_Events.Add('wrapper')
        return [int]$script:T_WrapperExit
    }
    Set-TestOverride 'Read-LabReadyResponse' {
        param([string]$PromptText)
        [void]$script:T_Events.Add('ready-prompt')
        return [string]$script:T_ReadyResponse
    }
}

function Invoke-MockedLauncher {
    param([object]$Root, [switch]$Generated)
    return Invoke-DirectLabLauncher -AdbPathInput $script:T_FakeAdb -AdbPathSpecified $true -SerialInput $script:T_Serial -SerialSpecified $true -LedgerPathInput $script:T_TestLedger -LedgerPathSpecified $true -PythonPathInput $script:T_FakePython -PythonPathSpecified $true -Generated:$Generated -CommandTimeoutSeconds 5 -WindowWaitSeconds 2 -Root $Root -LocalAppData (Join-Path $script:T_TempRoot 'fake-local')
}

function Invoke-MockedLauncherWithHost {
    param([object]$Root, [switch]$Generated)
    $all = @(Invoke-MockedLauncher -Root $Root -Generated:$Generated 6>&1)
    $info = @($all | Where-Object { $_ -is [System.Management.Automation.InformationRecord] })
    $objects = @($all | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] })
    $script:T_HostLines = New-Object System.Collections.ArrayList
    foreach ($record in $info) { [void]$script:T_HostLines.Add([string]$record) }
    if ($objects.Count -ne 1) { throw ('expected one launcher result, got ' + $objects.Count) }
    return $objects[0]
}

Invoke-TestCase 'orchestration checks Android state before launching, then hands exact values to wrapper' {
    $root = New-TestFixture -Name 'orch-ok'
    Initialize-OrchestrationMock -Root $root
    $result = Invoke-MockedLauncherWithHost -Root $root
    Check-Equal 0 $result.ExitCode 'launcher exit code'
    Check-Equal 4321 $result.ProcessId 'wrapper PID'
    Check-Equal 'launch' $result.WpfAction 'WPF launched'
    $expectedEvents = @(
        'adb:devices -l',
        ('adb:-d -s ' + $script:T_Serial + ' shell getprop ro.serialno'),
        ('adb:-d -s ' + $script:T_Serial + ' shell pm path com.fastshare.app.directlab'),
        ('adb:-d -s ' + $script:T_Serial + ' shell dumpsys power'),
        ('adb:-d -s ' + $script:T_Serial + ' shell dumpsys window policy'),
        ('adb:-d -s ' + $script:T_Serial + ' shell dumpsys wifip2p'),
        'wpf-launch',
        ('adb:-d -s ' + $script:T_Serial + ' shell am start -n ' + $script:T_Component),
        'ready-prompt',
        'wrapper'
    )
    Check-Sequence $expectedEvents @($script:T_Events) 'full event order'
    Assert-AllowedAdbCalls -Calls @($script:T_AdbCalls) -Serial $script:T_Serial
    Check-Equal 1 $script:T_WpfLaunches.Count 'one exact WPF launch'
    Check-Equal ([System.IO.Path]::Combine($root, 'apps\windows\bin-direct-file\FastShare.exe')) $script:T_WpfLaunches[0].FilePath 'exact WPF launch path'
    Check-Equal ([System.IO.Path]::Combine($root, 'apps\windows\bin-direct-file')) $script:T_WpfLaunches[0].WorkingDirectory 'WPF working directory'
    Check-Equal 1 $script:T_WrapperCalls.Count 'one wrapper call'
    $wc = $script:T_WrapperCalls[0]
    Check-Equal $script:T_FakePython $wc.PythonPath 'wrapper Python'
    Check-Equal ([System.IO.Path]::Combine($root, 'tools\direct_desktop.py')) $wc.WrapperPath 'wrapper script'
    Check-Equal ([System.IO.Path]::GetFullPath($root)) $wc.WorkingDirectory 'wrapper working directory'
    Check-Sequence @('--adb', $script:T_FakeAdb, '--serial', $script:T_Serial, '--apk', $script:T_Apk, '--pid', '4321', '--ledger', $script:T_TestLedger) @($wc.WrapperArgs) 'wrapper argv'
    $hostText = ($script:T_HostLines.ToArray() -join "`n")
    Check-True ($hostText -match 'Choose file') 'operator file selection instructions shown'
    Check-True ($hostText -notmatch 'Choose folder') 'no folder support assumed in instructions'
    Check-True ($hostText -match 'Direct lab \(debug\)') 'operator Direct lab navigation shown'
    Check-True ($hostText -match 'Arm Direct lab') 'operator arm instructions shown'
    Check-True ($hostText -match 'READY') 'operator readiness instruction shown'
    Check-True ($hostText -match 'Initial setup may launch apps while the phone is unlocked for manual actions') 'unlocked manual launch explanation shown'
    Check-True ($hostText -match 'Start the Android lab connected device service manually if needed') 'Android connected device service manual start explained'
    Check-True ($hostText -match 'may continue while .*background') 'background continuation explained'
    Check-True ($hostText -match 'Switch back to either app only for actual approvals') 'switch back only for actual approvals explained'
    Check-True ($hostText -notmatch 'leave Windows FastShare in front') 'no requirement to leave Windows lab in front'
    Check-True ($hostText -notmatch 'Keep both apps in front') 'no requirement to keep both apps in front'
    Check-True ($hostText -notmatch 'Keep the Android FastShare Wi-Fi Direct bridge open, unlocked, and in front') 'no requirement to keep Android UI in front'
    Check-True ($hostText -notmatch '192\.0\.2\.77') 'no wireless address printed'
    Check-True ($hostText -notmatch 'SECRET') 'no secret printed'
    Check-True ($hostText -notmatch '--generated') 'generated not mentioned in base run'
}

Invoke-TestCase 'orchestration reuses exact running WPF process and propagates wrapper exit code' {
    $root = New-TestFixture -Name 'orch-reuse'
    $exactWpf = [System.IO.Path]::Combine($root, 'apps\windows\bin-direct-file\FastShare.exe')
    $existing = [pscustomobject]@{ Id = 777; Path = $exactWpf; HasExited = $false }
    Initialize-OrchestrationMock -Root $root -Overrides @{ ExistingProcesses = @($existing) }
    $script:T_WrapperExit = 7
    $result = Invoke-MockedLauncherWithHost -Root $root -Generated
    Check-Equal 7 $result.ExitCode 'wrapper exit code propagated'
    Check-Equal 'reuse' $result.WpfAction 'existing exact WPF reused'
    Check-Equal 777 $result.ProcessId 'reused PID'
    Check-Equal 0 $script:T_WpfLaunches.Count 'no second WPF launch'
    Check-True (@($script:T_Events) -notcontains 'wpf-launch') 'no WPF launch event'
    $wc = $script:T_WrapperCalls[0]
    Check-Equal '777' (@($wc.WrapperArgs)[7]) 'wrapper gets reused PID'
    Check-Equal '--generated' (@($wc.WrapperArgs)[-1]) 'generated flag passed'
    Check-Equal 11 (@($wc.WrapperArgs).Count) 'generated arg count'
    $hostText = ($script:T_HostLines.ToArray() -join "`n")
    Check-True ($hostText -match 'Reusing exact Windows FastShare process') 'reuse message'
    Check-True ($hostText -match '--generated') 'generated note shown'
}

Invoke-TestCase 'any response other than READY cancels before invoking the Python wrapper' {
    $root = New-TestFixture -Name 'orch-cancel'
    foreach ($response in @('', 'ready', 'YES', 'READY NOW', 'READY!', '  ')) {
        Initialize-OrchestrationMock -Root $root
        $script:T_ReadyResponse = $response
        Check-LabFailure { Invoke-MockedLauncher -Root $root 6>$null } 'operator_not_ready' ('cancel response [' + $response + ']')
        Check-Equal 0 $script:T_WrapperCalls.Count ('no wrapper call for [' + $response + ']')
        $events = @($script:T_Events)
        Check-True ($events.Count -gt 0) 'events recorded before cancel'
        Check-Equal 'ready-prompt' ([string]$events[-1]) 'pause is the last step before cancel'
        Check-True ($events -notcontains 'wrapper') 'no wrapper event on cancel'
        Check-True (@($events | Where-Object { $_ -match ' am start ' }).Count -eq 1) 'lab activity was started before the readiness pause'
        Restore-TestOverrides
    }
}

Invoke-TestCase 'locked display stops before WPF, Android lab activity and wrapper' {
    $root = New-TestFixture -Name 'orch-locked'
    $lockedPolicy = $script:T_PolicyGood.Replace('showing=false', 'showing=true')
    $responder = {
        param([string[]]$Arguments)
        $joined = (@($Arguments) -join ' ')
        [void]$script:T_AdbCalls.Add(@($Arguments))
        [void]$script:T_Events.Add('adb:' + $joined)
        if ($joined -eq 'devices -l') { return New-MockProcessResult -StdOut $script:T_DevicesText }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell getprop ro.serialno')) { return New-MockProcessResult -StdOut $script:T_Serial }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell pm path com.fastshare.app.directlab')) { return New-MockProcessResult -StdOut ('package:' + $script:T_Apk) }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell dumpsys power')) { return New-MockProcessResult -StdOut $script:T_PowerGood }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell dumpsys window policy')) { return New-MockProcessResult -StdOut $lockedPolicy }
        throw ('unexpected after locked display: ' + $joined)
    }
    Initialize-OrchestrationMock -Root $root -Overrides @{ AdbResponder = $responder }
    Check-LabFailure { Invoke-MockedLauncher -Root $root } 'display_locked' 'locked display failure'
    Check-Equal 0 $script:T_WpfLaunches.Count 'no WPF launch when locked'
    Check-Equal 0 $script:T_WrapperCalls.Count 'no wrapper when locked'
    Check-True (@($script:T_Events) -notcontains 'wrapper') 'no wrapper event'
    Check-True (-not (@($script:T_Events | Where-Object { $_ -match ' am start ' }).Count -gt 0)) 'no lab activity start when locked'
}

Invoke-TestCase 'active group, discovery or listen state stops before launching' {
    foreach ($case in @(
        @('wifi_p2p_group_active', $script:T_P2pGood.Replace('groupFormed: false', 'groupFormed: true')),
        @('wifi_p2p_group_active', $script:T_P2pGood.Replace('mGroup null', 'mGroup DIRECT-ab')),
        @('wifi_p2p_discovery_active', $script:T_P2pGood.Replace('mDiscoveryStarted false', 'mDiscoveryStarted true')),
        @('wifi_p2p_listen_active', $script:T_P2pGood.Replace('mListenStarted false', 'mListenStarted true'))
    )) {
        $root = New-TestFixture -Name ('orch-p2p-' + [string]$case[0] + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
        $p2pText = [string]$case[1]
        $responder = {
            param([string[]]$Arguments)
            $joined = (@($Arguments) -join ' ')
            [void]$script:T_Events.Add('adb:' + $joined)
            if ($joined -eq 'devices -l') { return New-MockProcessResult -StdOut $script:T_DevicesText }
            if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell getprop ro.serialno')) { return New-MockProcessResult -StdOut $script:T_Serial }
            if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell pm path com.fastshare.app.directlab')) { return New-MockProcessResult -StdOut ('package:' + $script:T_Apk) }
            if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell dumpsys power')) { return New-MockProcessResult -StdOut $script:T_PowerGood }
            if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell dumpsys window policy')) { return New-MockProcessResult -StdOut $script:T_PolicyGood }
            if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell dumpsys wifip2p')) { return New-MockProcessResult -StdOut $p2pText }
            throw ('unexpected after active p2p: ' + $joined)
        }
        Initialize-OrchestrationMock -Root $root -Overrides @{ AdbResponder = $responder }
        Check-LabFailure { Invoke-MockedLauncher -Root $root } ([string]$case[0]) ('p2p stop ' + [string]$case[0])
        Check-Equal 0 $script:T_WpfLaunches.Count 'no WPF launch on active p2p'
        Check-Equal 0 $script:T_WrapperCalls.Count 'no wrapper on active p2p'
        Check-True (-not (@($script:T_Events | Where-Object { $_ -match ' am start ' }).Count -gt 0)) 'no lab activity start on active p2p'
        Restore-TestOverrides
    }
}

Invoke-TestCase 'invalid package path or missing ledger stops before device launch' {
    $root = New-TestFixture -Name 'orch-badpm'
    $responder = {
        param([string[]]$Arguments)
        $joined = (@($Arguments) -join ' ')
        [void]$script:T_Events.Add('adb:' + $joined)
        if ($joined -eq 'devices -l') { return New-MockProcessResult -StdOut $script:T_DevicesText }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell getprop ro.serialno')) { return New-MockProcessResult -StdOut $script:T_Serial }
        if ($joined -eq ('-d -s ' + $script:T_Serial + ' shell pm path com.fastshare.app.directlab')) { return New-MockProcessResult -StdOut ('package:' + $script:T_Apk + "`npackage:/data/app/~~x/com.fastshare.app.directlab-y/split_config.arm64_v8a.apk`n") }
        throw ('unexpected after bad pm path: ' + $joined)
    }
    Initialize-OrchestrationMock -Root $root -Overrides @{ AdbResponder = $responder }
    Check-LabFailure { Invoke-MockedLauncher -Root $root } 'lab_package_ambiguous' 'split package path stops'
    Check-Equal 0 $script:T_WpfLaunches.Count 'no WPF launch after bad pm path'
    Check-Equal 0 $script:T_WrapperCalls.Count 'no wrapper after bad pm path'
    Check-True (-not (@($script:T_Events | Where-Object { $_ -match 'dumpsys' }).Count -gt 0)) 'no dumpsys after bad pm path'
    Restore-TestOverrides

    $root2 = New-TestFixture -Name 'orch-noledger'
    Initialize-OrchestrationMock -Root $root2
    $missingLedger = Join-Path $root2 'never-created\missing.sqlite3'
    Check-LabFailure {
        Invoke-DirectLabLauncher -AdbPathInput $script:T_FakeAdb -AdbPathSpecified $true -SerialInput $script:T_Serial -SerialSpecified $true -LedgerPathInput $missingLedger -LedgerPathSpecified $true -PythonPathInput $script:T_FakePython -PythonPathSpecified $true -CommandTimeoutSeconds 5 -WindowWaitSeconds 2 -Root $root2 -LocalAppData (Join-Path $root2 'fake-local')
    } 'ledger_missing' 'missing ledger stops before adb'
    Check-Equal 0 $script:T_AdbCalls.Count 'no adb call when ledger missing'
    Check-Equal 0 $script:T_WpfLaunches.Count 'no WPF launch when ledger missing'
    Check-True (-not (Test-Path -LiteralPath $missingLedger)) 'missing ledger not created'
}

# ---------------------------------------------------------------------------
# End-to-end offline child-process tests with mock adb.cmd and mock Python wrapper
# ---------------------------------------------------------------------------

Invoke-TestCase 'end-to-end mock adb, reused dummy WPF process and mock wrapper' {
    $pythonCmd = Get-Command -Name 'python.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    Check-True ($null -ne $pythonCmd) 'python.exe is required for the offline mock wrapper'
    $pythonExe = [string]$pythonCmd.Source
    $powershellExe = Join-Path $PSHOME 'powershell.exe'
    Check-True (Test-Path -LiteralPath $powershellExe -PathType Leaf) 'Windows PowerShell executable available for child test'

    $root = New-TestFixture -Name 'e2e fixture'
    $fixtureLauncher = Join-Path $root 'tools\start-direct-lab.ps1'
    Copy-Item -LiteralPath $script:T_LauncherPath -Destination $fixtureLauncher -Force
    $mockAdbPy = Join-Path $root 'mock_adb.py'
    $mockAdbCmd = Join-Path $root 'mock adb.cmd'
    $mockWrapper = Join-Path $root 'tools\direct_desktop.py'
    $ledger = New-TestLedgerFile -Path (Join-Path $root 'state dir\direct-trials.sqlite3')
    $ledgerHashBefore = (Get-FileHash -LiteralPath $ledger -Algorithm SHA256).Hash

    Write-TestTextFile -Path $mockAdbPy -Content (@(
        'import json, os, sys',
        'args = sys.argv[1:]',
        'with open(os.environ["MOCK_ADB_LOG"], "a", encoding="utf-8") as f:',
        '    f.write(json.dumps(args) + "\n")',
        'serial = os.environ["MOCK_SERIAL"]',
        'def emit(path):',
        '    with open(path, "r", encoding="utf-8") as f:',
        '        sys.stdout.write(f.read())',
        'if args == ["devices", "-l"]:',
        '    print("List of devices attached")',
        '    print(serial + "\tdevice usb:1-1 product:lab model:Lab transport_id:1")',
        '    print("192.0.2.88:5555\tdevice product:wireless model:Phone transport_id:2")',
        '    sys.exit(0)',
        'if len(args) >= 5 and args[:4] == ["-d", "-s", serial, "shell"]:',
        '    cmd = args[4:]',
        '    if cmd == ["getprop", "ro.serialno"]:',
        '        print(serial); sys.exit(0)',
        '    if cmd == ["pm", "path", "com.fastshare.app.directlab"]:',
        '        print("package:" + os.environ["MOCK_APK"]); sys.exit(0)',
        '    if cmd == ["dumpsys", "power"]:',
        '        emit(os.environ["MOCK_POWER"]); sys.exit(0)',
        '    if cmd == ["dumpsys", "window", "policy"]:',
        '        emit(os.environ["MOCK_POLICY"]); sys.exit(0)',
        '    if cmd == ["dumpsys", "wifip2p"]:',
        '        emit(os.environ["MOCK_P2P"]); sys.exit(0)',
        '    component = os.environ["MOCK_COMPONENT"]',
        '    if cmd == ["am", "start", "-n", component]:',
        '        print("Starting: Intent { cmp=" + component + " }"); sys.exit(0)',
        'sys.stderr.write("unexpected mock adb command\n")',
        'sys.exit(2)'
    ) -join "`n")
    Write-TestTextFile -Path $mockAdbCmd -Content ('@echo off' + "`r`n" + '"' + $pythonExe + '" "' + $mockAdbPy + '" %*' + "`r`n")
    Write-TestTextFile -Path $mockWrapper -Content (@(
        'import json, os, sys',
        'with open(os.environ["MOCK_WRAPPER_LOG"], "w", encoding="utf-8") as f:',
        '    json.dump({"argv": sys.argv[1:], "cwd": os.getcwd()}, f)',
        'sys.exit(int(os.environ.get("MOCK_WRAPPER_EXIT", "0")))'
    ) -join "`n")

    $envNames = @('MOCK_ADB_LOG', 'MOCK_WRAPPER_LOG', 'MOCK_SERIAL', 'MOCK_APK', 'MOCK_COMPONENT', 'MOCK_POWER', 'MOCK_POLICY', 'MOCK_P2P', 'MOCK_WRAPPER_EXIT')
    $savedEnv = @{}
    foreach ($name in $envNames) {
        $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        if ($null -eq $savedEnv[$name]) { $script:T_EnvBackup[$name] = $null } else { $script:T_EnvBackup[$name] = $savedEnv[$name] }
    }
    try {
        $adbLog = Join-Path $root 'mock-adb.log'
        $wrapperLog = Join-Path $root 'mock-wrapper.json'
        $powerPath = Join-Path $root 'power.txt'
        $policyPath = Join-Path $root 'policy.txt'
        $lockedPolicyPath = Join-Path $root 'policy-locked.txt'
        $p2pPath = Join-Path $root 'p2p.txt'
        Write-TestTextFile -Path $powerPath -Content $script:T_PowerGood
        Write-TestTextFile -Path $policyPath -Content $script:T_PolicyGood
        Write-TestTextFile -Path $lockedPolicyPath -Content $script:T_PolicyGood.Replace('showing=false', 'showing=true')
        Write-TestTextFile -Path $p2pPath -Content $script:T_P2pGood

        $env:MOCK_ADB_LOG = $adbLog
        $env:MOCK_WRAPPER_LOG = $wrapperLog
        $env:MOCK_SERIAL = $script:T_Serial
        $env:MOCK_APK = $script:T_Apk
        $env:MOCK_COMPONENT = $script:T_Component
        $env:MOCK_POWER = $powerPath
        $env:MOCK_POLICY = $policyPath
        $env:MOCK_P2P = $p2pPath
        $env:MOCK_WRAPPER_EXIT = '0'

        # Start a harmless dummy process at the exact fixture WPF path so the
        # launcher exercises its real "reuse exact path" branch without starting WPF.
        $dummyWpf = Join-Path $root 'apps\windows\bin-direct-file\FastShare.exe'
        Copy-Item -LiteralPath $powershellExe -Destination $dummyWpf -Force
        $dummy = Start-Process -FilePath $dummyWpf -ArgumentList @('-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', 'Start-Sleep -Seconds 120') -PassThru -WindowStyle Hidden
        $script:T_DummyProcess = $dummy
        Start-Sleep -Milliseconds 700
        try { $dummy.Refresh() } catch { }
        Check-True (-not $dummy.HasExited) 'dummy exact-path process is running'

        $childArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $fixtureLauncher, '-AdbPath', $mockAdbCmd, '-Serial', $script:T_Serial, '-LedgerPath', $ledger, '-PythonPath', $pythonExe)
        $output1 = ('READY' | & $powershellExe @childArgs 2>&1 | Out-String)
        $code1 = $LASTEXITCODE
        Check-Equal 0 $code1 ('first child exit code; output: ' + $output1)
        Check-True (Test-Path -LiteralPath $wrapperLog -PathType Leaf) 'mock wrapper ran'
        $wrapper1 = Get-Content -LiteralPath $wrapperLog -Raw | ConvertFrom-Json
        $expectedWrapper1 = @('--adb', $mockAdbCmd, '--serial', $script:T_Serial, '--apk', $script:T_Apk, '--pid', [string]$dummy.Id, '--ledger', $ledger)
        Check-Sequence $expectedWrapper1 @($wrapper1.argv) 'end-to-end wrapper argv'
        Check-Equal ([System.IO.Path]::GetFullPath($root)) ([string]$wrapper1.cwd) 'end-to-end wrapper cwd'
        $adbCalls = @()
        foreach ($line in [System.IO.File]::ReadAllLines($adbLog)) { if ($line.Trim().Length -gt 0) { $adbCalls += ,@((ConvertFrom-Json $line)) } }
        $expectedCalls = @(
            @('devices', '-l'),
            @('-d', '-s', $script:T_Serial, 'shell', 'getprop', 'ro.serialno'),
            @('-d', '-s', $script:T_Serial, 'shell', 'pm', 'path', 'com.fastshare.app.directlab'),
            @('-d', '-s', $script:T_Serial, 'shell', 'dumpsys', 'power'),
            @('-d', '-s', $script:T_Serial, 'shell', 'dumpsys', 'window', 'policy'),
            @('-d', '-s', $script:T_Serial, 'shell', 'dumpsys', 'wifip2p'),
            @('-d', '-s', $script:T_Serial, 'shell', 'am', 'start', '-n', $script:T_Component)
        )
        Check-Equal $expectedCalls.Count $adbCalls.Count 'end-to-end adb call count'
        for ($i = 0; $i -lt $expectedCalls.Count; $i++) { Check-Sequence $expectedCalls[$i] @($adbCalls[$i]) ('end-to-end adb call ' + $i) }
        Assert-AllowedAdbCalls -Calls @($adbCalls) -Serial $script:T_Serial
        Check-True ($output1 -match 'Reusing exact Windows FastShare process') 'end-to-end reuse message'
        Check-True ($output1 -match 'Choose file') 'end-to-end file selection instructions'
        Check-True ($output1 -notmatch 'Choose folder') 'end-to-end no folder support assumed'
        Check-True ($output1 -match 'Arm Direct lab') 'end-to-end arm instructions'
        Check-True ($output1 -match 'READY') 'end-to-end readiness instruction'
        Check-True ($output1 -match 'Start the Android lab connected device service manually if needed') 'end-to-end Android service instruction'
        Check-True ($output1 -match 'Switch back to either app only for actual approvals') 'end-to-end switch back only for approvals'
        Check-True ($output1 -notmatch '192\.0\.2\.88') 'end-to-end no wireless address printed'
        Check-True ($output1 -notmatch 'SECRET-E2E') 'end-to-end no secret printed'
        $ledgerHashAfter1 = (Get-FileHash -LiteralPath $ledger -Algorithm SHA256).Hash
        Check-Equal $ledgerHashBefore $ledgerHashAfter1 'ledger unchanged after first child run'

        # Second child run: non-READY response exits without launching the wrapper.
        Remove-Item -LiteralPath $adbLog -Force
        Remove-Item -LiteralPath $wrapperLog -Force
        $outputCancel = ('NO' | & $powershellExe @childArgs 2>&1 | Out-String)
        $codeCancel = $LASTEXITCODE
        Check-Equal 1 $codeCancel ('cancel child exit code; output: ' + $outputCancel)
        Check-True ($outputCancel -match 'operator_not_ready') 'cancel child reports operator_not_ready'
        Check-True (-not (Test-Path -LiteralPath $wrapperLog)) 'wrapper did not run after non-READY response'

        # Third child run: --generated and nonzero wrapper exit code propagation.
        Remove-Item -LiteralPath $adbLog -Force
        Remove-Item -LiteralPath $wrapperLog -Force -ErrorAction SilentlyContinue
        $env:MOCK_WRAPPER_EXIT = '7'
        $childArgs2 = $childArgs + @('-Generated')
        $output2 = ('READY' | & $powershellExe @childArgs2 2>&1 | Out-String)
        $code2 = $LASTEXITCODE
        Check-Equal 7 $code2 ('second child exit code; output: ' + $output2)
        $wrapper2 = Get-Content -LiteralPath $wrapperLog -Raw | ConvertFrom-Json
        Check-Sequence (@($expectedWrapper1) + @('--generated')) @($wrapper2.argv) 'end-to-end generated wrapper argv'
        Check-True ($output2 -match '--generated') 'end-to-end generated note'

        # Fourth child run: locked display stops before WPF/activity/wrapper.
        Remove-Item -LiteralPath $adbLog -Force
        Remove-Item -LiteralPath $wrapperLog -Force -ErrorAction SilentlyContinue
        $env:MOCK_POLICY = $lockedPolicyPath
        $env:MOCK_WRAPPER_EXIT = '0'
        $output3 = ('READY' | & $powershellExe @childArgs 2>&1 | Out-String)
        $code3 = $LASTEXITCODE
        Check-Equal 1 $code3 ('locked child exit code; output: ' + $output3)
        Check-True ($output3 -match 'display_locked') 'locked child reports display_locked'
        Check-True (-not (Test-Path -LiteralPath $wrapperLog)) 'wrapper did not run when locked'
        $adbText3 = Get-Content -LiteralPath $adbLog -Raw
        Check-True ($adbText3 -notmatch 'am start') 'lab activity not started when locked'
        Check-True ($adbText3 -notmatch 'dumpsys wifip2p') 'wifip2p not queried when display check fails'
        $ledgerHashAfter3 = (Get-FileHash -LiteralPath $ledger -Algorithm SHA256).Hash
        Check-Equal $ledgerHashBefore $ledgerHashAfter3 'ledger unchanged after all child runs'
    } finally {
        if ($null -ne $script:T_DummyProcess) {
            try { if (-not $script:T_DummyProcess.HasExited) { Stop-Process -Id $script:T_DummyProcess.Id -Force -ErrorAction SilentlyContinue } } catch { }
            try { $script:T_DummyProcess.Dispose() } catch { }
            $script:T_DummyProcess = $null
        }
        foreach ($name in $envNames) {
            if ($script:T_EnvBackup.ContainsKey($name)) {
                $old = $script:T_EnvBackup[$name]
                if ($null -eq $old) { Remove-Item -Path ('Env:\' + $name) -ErrorAction SilentlyContinue } else { Set-Item -Path ('Env:\' + $name) -Value $old }
            }
        }
        $script:T_EnvBackup.Clear()
        Restore-TestOverrides
    }
}

# ---------------------------------------------------------------------------
# Summary and cleanup
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host ('Tests passed: ' + $script:T_Pass + '; failed: ' + $script:T_Fail)
if ($script:T_Fail -gt 0) {
    foreach ($failure in $script:T_Failures) { Write-Host ('  ' + $failure) }
}
if ($KeepTemp) {
    Write-Host ('Kept temporary test directory: ' + $script:T_TempRoot)
} else {
    try { Remove-Item -LiteralPath $script:T_TempRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
}
if ($script:T_Fail -gt 0) { exit 1 }
exit 0
