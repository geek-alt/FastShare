param(
    [string]$NdkHome = $env:ANDROID_NDK_HOME
)

$ErrorActionPreference = "Stop"

$appRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$src = Join-Path $PSScriptRoot "tdls_smuff_probe.c"
$jniRoot = Join-Path $appRoot "app\src\debug\jniLibs"

if (-not $NdkHome) {
    $sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "C:\Android\Sdk" }
    $NdkHome = Join-Path $sdk "ndk\28.2.13676358"
}

$bin = Join-Path $NdkHome "toolchains\llvm\prebuilt\windows-x86_64\bin"
$targets = @(
    @{ Abi = "arm64-v8a"; Triple = "aarch64-linux-android26" },
    @{ Abi = "x86_64"; Triple = "x86_64-linux-android26" }
)

foreach ($t in $targets) {
    $compiler = Join-Path $bin ($t.Triple + "-clang.cmd")
    if (-not (Test-Path $compiler)) {
        throw "NDK compiler not found: $compiler"
    }
    $outDir = Join-Path $jniRoot $t.Abi
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $out = Join-Path $outDir "libfastshare_tdls_probe.so"
    & $compiler -shared -fPIC -O2 -Wall -Wextra -Werror "-Wl,-z,max-page-size=16384" -o $out $src
    if ($LASTEXITCODE -ne 0) {
        throw "Native probe build failed for $($t.Abi)"
    }
    Write-Output ("built " + $out)
}
