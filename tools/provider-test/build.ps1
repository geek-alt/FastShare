# Run from the repository root after compiling the Android debug Java sources.
# Builds a separate test-only APK. No permissions or network access required.
$ErrorActionPreference="Stop";$temp=Join-Path $env:TEMP ("FastShare-provider-"+[guid]::NewGuid());$sdk=$env:ANDROID_HOME;$bt="$sdk/build-tools/36.0.0";$platform="$sdk/platforms/android-37/android.jar";$c=(gi apps/android/app/build/intermediates/javac/debug/*/classes).FullName;New-Item -ItemType Directory -Force "$temp/classes" | Out-Null
javac --release 11 -cp "$c;$platform" -d "$temp/classes" tools/provider-test/ProviderTrial.java;if($LASTEXITCODE){throw 'Provider fixture build failed'}
$src="$c/com/fastshare/app";$dst="$temp/classes/com/fastshare/app";Copy-Item "$src/LocalStager*.class","$src/NativeBridge*.class" $dst -Force
jar cf "$temp/input.jar" -C "$temp/classes" .
& "$bt/d8.bat" --min-api 26 --lib $platform --output $temp "$temp/input.jar";if($LASTEXITCODE){throw 'Provider fixture build failed'}
& "$bt/aapt2.exe" link -I $platform --manifest tools/provider-test/AndroidManifest.xml -o "$temp/test.apk";if($LASTEXITCODE){throw 'Provider fixture build failed'}
jar uf "$temp/test.apk" -C $temp classes.dex
& "$bt/zipalign.exe" -f 4 "$temp/test.apk" "$temp/aligned.apk"
& "$bt/apksigner.bat" sign --ks "$env:USERPROFILE/.android/debug.keystore" --ks-key-alias androiddebugkey --ks-pass pass:android --out "$temp/test-signed.apk" "$temp/aligned.apk";if($LASTEXITCODE){throw 'Provider fixture build failed'}
Write-Output "Test fixture: $temp/test-signed.apk"
