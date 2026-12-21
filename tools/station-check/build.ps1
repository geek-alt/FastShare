# From the repository root, build a standalone, offline Android 12+ station diagnostic.
$ErrorActionPreference="Stop";$temp=Join-Path $env:TEMP ("FastShare-station-"+[guid]::NewGuid());$sdk=$env:ANDROID_HOME;$bt="$sdk/build-tools/36.0.0";$platform="$sdk/platforms/android-37/android.jar";New-Item -ItemType Directory -Force "$temp/classes" | Out-Null
javac --release 11 -cp "$platform" -d "$temp/classes" tools/station-check/StationCheck.java apps/android/app/src/main/java/com/fastshare/app/WifiDirectReadiness.java;if($LASTEXITCODE){throw "Compilation failed"}
jar cf "$temp/input.jar" -C "$temp/classes" .
& "$bt/d8.bat" --min-api 31 --lib $platform --output $temp "$temp/input.jar";if($LASTEXITCODE){throw 'Station check build failed'}
& "$bt/aapt2.exe" link -I $platform --manifest tools/station-check/AndroidManifest.xml -o "$temp/test.apk";if($LASTEXITCODE){throw 'Station check build failed'}
jar uf "$temp/test.apk" -C $temp classes.dex
& "$bt/zipalign.exe" -f 4 "$temp/test.apk" "$temp/aligned.apk"
& "$bt/apksigner.bat" sign --ks "$env:USERPROFILE/.android/debug.keystore" --ks-key-alias androiddebugkey --ks-pass pass:android --out "$temp/test-signed.apk" "$temp/aligned.apk";if($LASTEXITCODE){throw 'Station check build failed'}
Write-Output "Test fixture: $temp/test-signed.apk"
