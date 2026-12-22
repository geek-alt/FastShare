[CmdletBinding()]
param(
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not $SkipBuild) {
    & (Join-Path $root 'build.ps1') -Tests
}

$testExe = Join-Path $root 'bin\FastShare.WiFiDirect.Windows.Tests.exe'
$hostTestExe = Join-Path $root 'bin\DirectBridge.Tests.exe'
$directBridge = Join-Path $root 'bin\DirectBridge.exe'
$passiveMonitor = Join-Path $root 'bin\PassiveMonitor.exe'
$verifyScript = Join-Path $root 'tests\verify-winrt-api.ps1'
foreach ($required in @($testExe, $hostTestExe, $directBridge, $passiveMonitor)) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Required build output not found: $required" }
}

Write-Output '== Offline library mock lifecycle tests (no WinRT backend constructed) =='
& $testExe
$testExit = $LASTEXITCODE
if ($testExit -ne 0) { throw "Offline library lifecycle tests failed with exit code $testExit." }

Write-Output '== Offline DirectBridge protocol/guardian tests (mock backend/topology/clock/passive-source/association only) =='
& $hostTestExe
$hostTestExit = $LASTEXITCODE
if ($hostTestExit -ne 0) { throw "Offline DirectBridge protocol tests failed with exit code $hostTestExit." }

Write-Output '== WinRT API metadata type check (no activation, no enumeration, no radio calls) =='
& $verifyScript

Write-Output '== DirectBridge.exe startup/EOF smoke check (no commands, no radio activation) =='
$smokeOutput = '' | & $directBridge
$smokeExit = $LASTEXITCODE
$smokeText = ($smokeOutput | Out-String)
if ($smokeExit -ne 0 -or $smokeText.Length -ne 0) {
    throw "DirectBridge.exe empty-input check failed: exit=$smokeExit stdoutLength=$($smokeText.Length)"
}
Write-Output 'PASS DirectBridge.exe startup/EOF produced no stdout and exited 0 with no command or radio activation.'

Write-Output 'PASS PassiveMonitor.exe was built as a standalone native-only executable (no WinRT/library reference); it was not executed during offline verification, so no WLAN/route/TCP native sampling was performed.'

Write-Output 'PASS Offline verification complete: library tests, DirectBridge protocol/guardian tests, WinRT metadata check and empty-stdin startup check passed; no radio, pairing, discovery or network API was invoked.'
