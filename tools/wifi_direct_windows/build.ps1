[CmdletBinding()]
param(
    [switch]$Tests
)

$ErrorActionPreference = 'Stop'

# Offline build: no NuGet restore, no dotnet workload, no network access. This
# script only compiles the library (and optionally its offline tests) against
# the installed .NET Framework 4.8 runtime, .NET SDK Roslyn compiler and Windows
# SDK WinRT metadata. It never loads or invokes a radio API.

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'FastShare.WiFiDirect.Windows is Windows-only.'
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcDir = Join-Path $root 'src'
$testDir = Join-Path $root 'tests'
$binDir = Join-Path $root 'bin'
$null = New-Item -ItemType Directory -Force -Path $binDir

function Find-RoslynCsc {
    $dotnet = Get-Command dotnet.exe -ErrorAction SilentlyContinue
    $roots = @()
    if ($dotnet) { $roots += (Split-Path -Parent $dotnet.Source) }
    if ($env:ProgramFiles) { $roots += (Join-Path $env:ProgramFiles 'dotnet') }
    $candidates = @()
    foreach ($dotnetRoot in ($roots | Select-Object -Unique)) {
        $sdkRoot = Join-Path $dotnetRoot 'sdk'
        if (Test-Path -LiteralPath $sdkRoot) {
            $candidates += Get-ChildItem -LiteralPath $sdkRoot -Directory -ErrorAction SilentlyContinue |
                ForEach-Object { Join-Path $_.FullName 'Roslyn\bincore\csc.dll' } |
                Where-Object { Test-Path -LiteralPath $_ }
        }
        $direct = Join-Path $dotnetRoot 'Roslyn\bincore\csc.dll'
        if (Test-Path -LiteralPath $direct) { $candidates += $direct }
    }
    $selected = $candidates | Sort-Object -Descending | Select-Object -First 1
    if (-not $selected) { throw 'Roslyn csc.dll was not found under the installed dotnet SDK.' }
    if (-not (Get-Command dotnet.exe -ErrorAction SilentlyContinue)) { throw 'dotnet.exe is required to run the Roslyn compiler.' }
    return $selected
}

function Find-WindowsWinMd {
    $candidates = @()
    $kits = [Environment]::GetFolderPath('ProgramFilesX86')
    if (-not $kits) { $kits = $env:ProgramFiles }
    $unionRoot = Join-Path $kits 'Windows Kits\10\UnionMetadata'
    if (Test-Path -LiteralPath $unionRoot) {
        $candidates += Get-ChildItem -LiteralPath $unionRoot -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^\d+\.\d+' } |
            Sort-Object { [version]$_.Name } -Descending |
            ForEach-Object { Join-Path $_.FullName 'Windows.winmd' } |
            Where-Object { Test-Path -LiteralPath $_ }
    }
    $selected = $candidates | Select-Object -First 1
    if (-not $selected) { throw 'Windows SDK UnionMetadata Windows.winmd was not found; WinRT API compilation cannot be verified.' }
    return $selected
}

function Find-FrameworkDir {
    $framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
    if (-not (Test-Path -LiteralPath (Join-Path $framework 'mscorlib.dll'))) {
        $framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $framework 'mscorlib.dll'))) {
        throw '.NET Framework 4.x runtime assemblies were not found.'
    }
    return $framework
}

$csc = Find-RoslynCsc
$winmd = Find-WindowsWinMd
$fw = Find-FrameworkDir
$dotnetExe = (Get-Command dotnet.exe).Source

$frameworkRefs = @(
    (Join-Path $fw 'mscorlib.dll'),
    (Join-Path $fw 'System.dll'),
    (Join-Path $fw 'System.Core.dll'),
    (Join-Path $fw 'System.Runtime.dll')
)

function Invoke-Csc {
    param(
        [string]$Target,
        [string]$Output,
        [string[]]$References,
        [string[]]$Sources,
        [string]$MainClass = $null
    )
    $cscArgs = @($csc, '-nologo', '-noconfig', '-nostdlib+', '-langversion:7.3', '-warn:4', "-target:$Target", "-out:$Output")
    if ($MainClass) { $cscArgs += "-main:$MainClass" }
    foreach ($reference in $References) { $cscArgs += "-r:$reference" }
    $cscArgs += $Sources
    & $dotnetExe @cscArgs
    if ($LASTEXITCODE -ne 0) { throw "csc failed for $Target (exit $LASTEXITCODE)." }
}

$library = Join-Path $binDir 'FastShare.WiFiDirect.Windows.dll'
$librarySources = @(Get-ChildItem -LiteralPath $srcDir -Filter '*.cs' -File | Sort-Object Name | ForEach-Object { $_.FullName })
if ($librarySources.Count -eq 0) { throw 'No library sources found.' }

# Compiling against Windows.winmd is the real WinRT API type check. Nothing is run.
$libraryRefs = @($frameworkRefs) + @(
    (Join-Path $fw 'System.Runtime.WindowsRuntime.dll'),
    (Join-Path $fw 'System.Runtime.InteropServices.WindowsRuntime.dll'),
    $winmd
)
Invoke-Csc -Target 'library' -Output $library -References $libraryRefs -Sources $librarySources
Write-Output "Built library: $library"
Write-Output "WinRT metadata: $winmd"
Write-Output "Compiler: $csc"

# Standard host executable. It references only the library and framework
# assemblies; WinRT is reached through the library's real WinRT backend.
$passiveDir = Join-Path $srcDir 'passive'
$passiveSources = @(Get-ChildItem -LiteralPath $passiveDir -Filter '*.cs' -File -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
if ($passiveSources.Count -eq 0) { throw 'No passive monitor sources found.' }

# Standalone native passive B0 monitor. No WinRT/library reference: it links
# only framework assemblies and its own passive sources.
$passiveExe = Join-Path $binDir 'PassiveMonitor.exe'
Invoke-Csc -Target 'exe' -Output $passiveExe -References $frameworkRefs -Sources $passiveSources -MainClass 'FastShare.WiFiDirect.Windows.Passive.PassiveProgram'
Write-Output "Built passive monitor: $passiveExe"

$hostDir = Join-Path $srcDir 'host'
$hostSources = @(Get-ChildItem -LiteralPath $hostDir -Filter '*.cs' -File -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
if ($hostSources.Count -eq 0) { throw 'No host sources found.' }
$hostExe = Join-Path $binDir 'DirectBridge.exe'
$hostRefs = @($frameworkRefs) + @($library)
Invoke-Csc -Target 'exe' -Output $hostExe -References $hostRefs -Sources ($hostSources + $passiveSources) -MainClass 'FastShare.WiFiDirect.Windows.Host.Program'
Write-Output "Built host: $hostExe"

if ($Tests) {
    $testSources = @(Get-ChildItem -LiteralPath $testDir -Filter '*.cs' -File -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
    if ($testSources.Count -eq 0) { throw 'No offline test sources found.' }
    $testExe = Join-Path $binDir 'FastShare.WiFiDirect.Windows.Tests.exe'
    $testRefs = @($frameworkRefs) + @(
        (Join-Path $fw 'System.Web.Extensions.dll'),
        $library
    )
    Invoke-Csc -Target 'exe' -Output $testExe -References $testRefs -Sources $testSources
    Write-Output "Built offline tests: $testExe"

    $hostTestDir = Join-Path $testDir 'host'
    $hostCoreSources = @($hostSources | Where-Object { [IO.Path]::GetFileName($_) -ne 'Program.cs' })
    $hostTestSources = @($hostCoreSources) + @($passiveSources) + @(
        Get-ChildItem -LiteralPath $hostTestDir -Filter '*.cs' -File -ErrorAction SilentlyContinue |
            Sort-Object Name | ForEach-Object { $_.FullName }
    )
    if (-not (Test-Path -LiteralPath $hostTestDir)) { throw 'No host test directory found.' }
    $hostTestExe = Join-Path $binDir 'DirectBridge.Tests.exe'
    $hostTestRefs = @($frameworkRefs) + @($library)
    Invoke-Csc -Target 'exe' -Output $hostTestExe -References $hostTestRefs -Sources $hostTestSources -MainClass 'FastShare.WiFiDirect.Windows.Host.Tests.HostProgram'
    Write-Output "Built host offline tests: $hostTestExe"
}
