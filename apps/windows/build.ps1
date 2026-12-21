[CmdletBinding()]
param(
    [switch]$Tests,
    [string]$FtxPath,
    # Output folder relative to apps\windows. Defaults to bin-next so an existing running
    # build in bin\ (for example FastShare.exe open on the user's desktop) is never overwritten.
    [string]$OutDir = 'bin-next'
)

$ErrorActionPreference = 'Stop'

# Offline build with the installed .NET SDK Roslyn compiler (csc.dll) and the
# installed .NET Framework 4.8 WPF assemblies. No NuGet restore, no dotnet
# workload, no MSBuild, no network access and no engine changes.

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'FastShare for Windows is Windows-only.'
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = (Resolve-Path -LiteralPath (Join-Path $root '..\..')).Path
$srcDir = Join-Path $root 'src'
$testDir = Join-Path $root 'tests'
if ([string]::IsNullOrWhiteSpace($OutDir)) { throw 'OutDir must name an output folder.' }
$binDir = [IO.Path]::GetFullPath((Join-Path $root $OutDir))
$null = New-Item -ItemType Directory -Force -Path $binDir

function Find-RoslynCsc {
    $dotnet = Get-Command dotnet.exe -ErrorAction SilentlyContinue
    if (-not $dotnet) { throw 'dotnet.exe is required to run the Roslyn compiler.' }
    $roots = @((Split-Path -Parent $dotnet.Source))
    if ($env:ProgramFiles) { $roots += (Join-Path $env:ProgramFiles 'dotnet') }
    $candidates = @()
    foreach ($dotnetRoot in ($roots | Select-Object -Unique)) {
        $sdkRoot = Join-Path $dotnetRoot 'sdk'
        if (Test-Path -LiteralPath $sdkRoot) {
            $candidates += Get-ChildItem -LiteralPath $sdkRoot -Directory -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending |
                ForEach-Object { Join-Path $_.FullName 'Roslyn\bincore\csc.dll' } |
                Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
        }
        $direct = Join-Path $dotnetRoot 'Roslyn\bincore\csc.dll'
        if (Test-Path -LiteralPath $direct -PathType Leaf) { $candidates += $direct }
    }
    $selected = $candidates | Select-Object -First 1
    if (-not $selected) { throw 'Roslyn csc.dll was not found under the installed dotnet SDK.' }
    return $selected
}

function Find-FrameworkDir {
    $candidates = @(
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'),
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319')
    )
    foreach ($candidate in $candidates) {
        if ((Test-Path -LiteralPath (Join-Path $candidate 'mscorlib.dll') -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $candidate 'WPF\PresentationFramework.dll') -PathType Leaf)) {
            return $candidate
        }
    }
    throw '.NET Framework 4.8 with WPF assemblies was not found.'
}

$csc = Find-RoslynCsc
$dotnetExe = (Get-Command dotnet.exe).Source
$fw = Find-FrameworkDir
$wpf = Join-Path $fw 'WPF'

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

$references = @(
    (Find-WindowsWinMd),
    (Join-Path $fw 'System.Runtime.dll'),
    (Join-Path $fw 'System.Runtime.WindowsRuntime.dll'),
    (Join-Path $fw 'System.Runtime.InteropServices.WindowsRuntime.dll'),
    (Join-Path $fw 'mscorlib.dll'),
    (Join-Path $fw 'System.dll'),
    (Join-Path $fw 'System.Core.dll'),
    (Join-Path $fw 'System.IO.Compression.dll'),
    (Join-Path $fw 'System.Xml.dll'),
    (Join-Path $fw 'System.Xaml.dll'),
    (Join-Path $fw 'System.Runtime.Serialization.dll'),
    (Join-Path $fw 'System.Drawing.dll'),
    (Join-Path $fw 'System.Windows.Forms.dll'),
    (Join-Path $wpf 'WindowsBase.dll'),
    (Join-Path $wpf 'PresentationCore.dll'),
    (Join-Path $wpf 'PresentationFramework.dll')
)
foreach ($reference in $references) {
    if (-not (Test-Path -LiteralPath $reference -PathType Leaf)) {
        throw "Required .NET Framework reference not found: $reference"
    }
}

function Invoke-Csc {
    param(
        [string]$Target,
        [string]$Output,
        [string[]]$References,
        [string[]]$Sources,
        [string[]]$Resources,
        [string]$Manifest,
        [string]$Icon
    )
    if ($Sources.Count -eq 0) { throw "No sources supplied for $Target." }
    $compilerArgs = @(
        $csc, '-nologo', '-noconfig', '-nostdlib+', '-langversion:7.3', '-warn:4',
        '-optimize+', '-deterministic+', ('-target:' + $Target), ('-out:' + $Output)
    )
    if ($Manifest) { $compilerArgs += ('-win32manifest:' + $Manifest) }
    if ($Icon) { $compilerArgs += ('-win32icon:' + $Icon) }
    foreach ($reference in $References) { $compilerArgs += ('-r:' + $reference) }
    foreach ($resource in $Resources) { $compilerArgs += ('-resource:' + $resource) }
    $compilerArgs += $Sources
    & $dotnetExe @compilerArgs
    if ($LASTEXITCODE -ne 0) { throw "csc failed for $Target (exit $LASTEXITCODE)." }
}

function Get-OutputFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Build output missing: $Path" }
    return [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Path).Path)
}

$xamlResource = (Join-Path $srcDir 'MainWindow.xaml') + ',FastShare.MainWindow.xaml'
$appManifest = Join-Path $srcDir 'app.manifest'
$appIcon = Join-Path $srcDir 'app.ico'
if (-not (Test-Path -LiteralPath $appIcon -PathType Leaf)) { throw "Required app icon not found: $appIcon" }
$appSources = @(Get-ChildItem -LiteralPath $srcDir -Filter '*.cs' -File | Sort-Object Name | ForEach-Object { $_.FullName })
if ($appSources.Count -eq 0) { throw 'No application sources found.' }

$appExe = Join-Path $binDir 'FastShare.exe'
Invoke-Csc -Target 'winexe' -Output $appExe -References $references -Sources $appSources -Resources @($xamlResource) -Manifest $appManifest -Icon $appIcon
Write-Output ("Built WPF app: " + (Get-OutputFile $appExe))
Write-Output ("WPF metadata: " + $wpf)
Write-Output ("Compiler: " + $csc)

if (-not $FtxPath) {
    $FtxPath = Join-Path $repo 'target\release\ftx.exe'
}
if (-not (Test-Path -LiteralPath $FtxPath -PathType Leaf)) {
    throw "Existing ftx.exe was not found at $FtxPath. Build the existing Rust engine first, or pass -FtxPath."
}
$sourceFtx = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $FtxPath).Path)
$siblingFtx = Join-Path $binDir 'ftx.exe'
if ([IO.Path]::GetFullPath($sourceFtx) -ne [IO.Path]::GetFullPath($siblingFtx)) {
    Copy-Item -LiteralPath $sourceFtx -Destination $siblingFtx -Force
}
$nativeEngine = Join-Path (Split-Path -Parent $sourceFtx) 'ftx_cli.dll'
$nativeTarget = Join-Path $binDir 'fastshare_engine.dll'
if (Test-Path -LiteralPath $nativeEngine -PathType Leaf) {
    if ($nativeEngine -ne $nativeTarget) { Copy-Item -LiteralPath $nativeEngine -Destination $nativeTarget -Force }
} elseif (Test-Path -LiteralPath $nativeTarget) {
    throw 'Stale fastshare_engine.dll in output directory. Rebuild the engine or choose a clean output directory.'
}
$sourceHash = (Get-FileHash -LiteralPath $sourceFtx -Algorithm SHA256).Hash
$siblingHash = (Get-FileHash -LiteralPath $siblingFtx -Algorithm SHA256).Hash
if ($sourceHash -ne $siblingHash) {
    throw 'The sibling ftx.exe copy does not match the source engine.'
}
Write-Output ("Engine alongside app: " + (Get-OutputFile $siblingFtx))
Write-Output ("Engine SHA-256: " + $siblingHash + " (identical to the existing engine; ftx.exe was not modified)")

if ($Tests) {
    $testSources = @(Get-ChildItem -LiteralPath $testDir -Filter '*.cs' -File -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
    if ($testSources.Count -eq 0) { throw 'No offline test sources found.' }
    $coreSources = @($appSources | Where-Object {
        $name = [IO.Path]::GetFileName($_)
        $name -ne 'Program.cs' -and $name -ne 'App.cs'
    })
    $testExe = Join-Path $binDir 'FastShare.Tests.exe'
    $testSourceList = @($coreSources) + @($testSources)
    Invoke-Csc -Target 'exe' -Output $testExe -References $references -Sources $testSourceList -Resources @($xamlResource)
    Write-Output ("Built offline tests: " + (Get-OutputFile $testExe))
}
