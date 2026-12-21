[CmdletBinding()]
param(
    [switch]$SkipBuild,
    # Output folder relative to apps\windows. Defaults to bin-next; bin\ is never touched.
    [string]$OutDir = 'bin-next'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $SkipBuild) {
    & (Join-Path $root 'build.ps1') -Tests -OutDir $OutDir
    if ($LASTEXITCODE -ne 0) { throw "Build failed with exit code $LASTEXITCODE." }
}

$outPath = [IO.Path]::GetFullPath((Join-Path $root $OutDir))
$testExe = Join-Path $outPath 'FastShare.Tests.exe'
$appExe = Join-Path $outPath 'FastShare.exe'
$engineExe = Join-Path $outPath 'ftx.exe'
foreach ($required in @($testExe, $appExe, $engineExe)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw "Required build output not found: $required" }
}

Write-Output '== Offline FastShare tests (validation, ftx arguments and escaping, bounded output parsing, layout smoke) =='
& $testExe
$testExit = $LASTEXITCODE
if ($testExit -ne 0) { throw "Offline FastShare tests failed with exit code $testExit." }
Write-Output 'PASS All offline FastShare checks passed. No discovery, network transfer, firewall rule, setting, or installation was performed.'
