[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=(Resolve-Path "$PSScriptRoot/../..").Path
$work=Join-Path ([IO.Path]::GetTempPath()) ("FastSharePeer-"+[guid]::NewGuid().ToString('N'))
$zxing=Get-ChildItem "$env:USERPROFILE/.gradle/caches/modules-2/files-2.1/com.google.zxing/core/3.5.3" -Recurse -Filter core-3.5.3.jar|Select-Object -First 1
if(!$zxing){throw 'Build Android first to cache ZXing 3.5.3'}
New-Item -ItemType Directory -Path $work|Out-Null
Push-Location $root
try {
    cargo build --locked --offline -p ftx-jni
    if($LASTEXITCODE){throw 'JNI build failed'}
    $native=(Resolve-Path 'target/debug').Path
    $src='apps/android/app/src/main/java/com/fastshare/app'
    $files='NativeBridge','PeerPin','PeerAddress','TrustedPeers','PairInvitation','PairingResult','QrLuminanceDecoder','PairQrCode','HostInvitationSupport','HostNetworkSelector','LanSubnet'|ForEach-Object {"$src/$_.java"}
    javac -encoding UTF-8 -cp $zxing.FullName -d $work $files "$PSScriptRoot/PhonePeerCheck.java"
    if($LASTEXITCODE){throw 'Peer harness build failed'}
    Set-Location $work
    java "-Djava.library.path=$native" -cp "$work;$($zxing.FullName)" com.fastshare.app.PhonePeerCheck
    if($LASTEXITCODE){throw 'Peer harness failed'}
}finally{
    Pop-Location
    Remove-Item -LiteralPath $work -Recurse -Force
}