# Explicit device test: one USB-attached OnePlus 12, isolated identities and a generated Wi-Fi payload.
# Build both the desktop JNI and ARM64 library before running. Never uses the application profile.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][switch]$RunOnPhone)
if(!$RunOnPhone){throw 'Use -RunOnPhone only with approval to run a Wi-Fi test on the attached device'}
$ErrorActionPreference='Stop'
$rootDir=(Resolve-Path "$PSScriptRoot/../..").Path
$zxing=Get-ChildItem "$env:USERPROFILE/.gradle/caches/modules-2/files-2.1/com.google.zxing/core/3.5.3" -Recurse -Filter core-3.5.3.jar|Select-Object -First 1
if(!$zxing){throw 'Build Android first to cache ZXing 3.5.3'}
$id="FastSharePeer-"+[guid]::NewGuid().ToString('N')
$d=Join-Path ([IO.Path]::GetTempPath()) $id
$root="/data/local/tmp/$id"
New-Item -ItemType Directory $d|Out-Null
Push-Location $rootDir
try{
$ErrorActionPreference='Stop';$a=Join-Path $env:ANDROID_HOME 'platform-tools\adb.exe';if(!(Test-Path $a)){throw 'SDK missing'};if((& $a -d shell getprop ro.product.model).Trim() -ne 'CPH2581'){throw 'wrong phone'};
Copy-Item "$PSScriptRoot/PhonePeerCheck.java","$PSScriptRoot/PhoneHost.java","$PSScriptRoot/PhoneGuest.java" $d
Copy-Item apps/android/app/src/main/jniLibs/arm64-v8a/libftx_jni.so $d
$ErrorActionPreference='Stop'
$s='apps/android/app/src/main/java/com/fastshare/app'
$b="$env:ANDROID_HOME/build-tools/36.0.0"
$lib="$env:ANDROID_HOME/platforms/android-37/android.jar"
$native=(Resolve-Path target/debug).Path
$cp="$d;$($zxing.FullName)"
javac -encoding UTF-8 -cp $cp -d $d "$s/NativeBridge.java" "$s/TrustedPeers.java" "$s/PeerPin.java" "$s/PeerAddress.java" "$s/PairInvitation.java" "$s/PairingResult.java" "$s/QrLuminanceDecoder.java" "$s/PairQrCode.java" "$s/HostInvitationSupport.java" "$s/HostNetworkSelector.java" "$s/LanSubnet.java" "$d/PhonePeerCheck.java" "$d/PhoneGuest.java"
if($LASTEXITCODE){throw 'JVM'}
New-Item -ItemType Directory -Force "$d/dexbuild"|out-null
javac --release 8 -encoding UTF-8 -d "$d/dexbuild" "$s/NativeBridge.java" "$d/PhoneHost.java"
if($LASTEXITCODE){throw 'compile Android'}
$classes=(Get-ChildItem "$d/dexbuild" -Recurse -Filter '*.class').FullName
& "$b/d8.bat" --lib $lib --min-api 26 --output $d $classes
if($LASTEXITCODE){throw 'd8'}
$raw=(& $a -d shell ip -4 addr show wlan0) -join ' '
$ipmatch=[regex]::Match($raw,'inet ([0-9.]+)/([0-9]+)')
$ip=$ipmatch.Groups[1].Value
$prefix=$ipmatch.Groups[2].Value
if(!$ip -or $ip -notmatch '^10\.|^192\.168\.|^172\.(1[6-9]|2[0-9]|3[01])\.'){throw 'no LAN'}
$route=Find-NetRoute -RemoteIPAddress $ip
$best=$route|where IPAddress
if(!($route|where NextHop -eq '0.0.0.0') -or !(Get-NetAdapter -InterfaceIndex $best.InterfaceIndex|where InterfaceDescription -match 'Wi-Fi')){throw 'no WiFi'}
$pc=$best.IPAddress
if(!(& $a -d shell ip route get $pc|select-string 'dev wlan0')){throw 'route'}
if(Get-Process ftx -ErrorAction SilentlyContinue){throw 'busy'}
& $a -d shell mkdir $root
if($LASTEXITCODE){throw 'dir'}
try{
    & $a -d push "$d/classes.dex" "$root/classes.dex" |out-null
    if($LASTEXITCODE){throw 'dex'}
    & $a -d push "$d/libftx_jni.so" "$root/libftx_jni.so" |out-null
    if($LASTEXITCODE){throw 'JNI'}
    & $a -d shell chmod 444 "$root/classes.dex"
    & $a -d shell chmod 555 "$root/libftx_jni.so"
    $wd=New-Item -ItemType Directory "$d/physical-android"
    Push-Location $wd
    try {
        java "-Djava.library.path=$native" -cp $cp com.fastshare.app.PhoneGuest $a $root $ip $prefix $pc
        if($LASTEXITCODE){throw 'phone test'}
        $remote=(& $a -d shell sha256sum "$root/received/test-payload.bin").Split(' ')[0]
        if($remote -ne (Get-FileHash test-payload.bin).Hash){throw 'SHA-256'}
        'SHA-256 verified independently'
    }finally{Pop-Location}
}finally{& $a -d shell rm -rf $root}
}finally{
    Pop-Location
    Remove-Item -LiteralPath $d -Recurse -Force
}
