# FastShare for Android

Android front end for FastShare 0.6.0-dev (versionCode 11, minSdk 26, targetSdk 37).

## What it does

- Choose files, a folder, or text. Folders and multi-file selections stream directly when the provider supports reopening regular files. ZIP remains optional. Text becomes Note.txt. Android’s share sheet also accepts multiple documents. Review the selected device and confirm before sending. Tap the verified status to export an available [signed receipt](../../docs/DEVELOPMENT-0.6.md#independent-receipt-verification).
- Pairs with Windows or another Android using a one-time QR invitation on either side, with a short matching code confirmed on both screens. **Enter invitation** is the manual/camera-less fallback.
- Remembers paired devices by public-key pin and remembers the selected device across restarts.
- **Receive from any trusted device** checks the actual TLS sender against saved device keys and requests explicit approval.
- Supports **Receive nearby** (bounded Wi-Fi advertisement), **Receive privately** (no advertisement), explicit Accept/Decline for every incoming file and Save a copy for verified results.
- Shows the active Wi-Fi band and hardware capabilities; 2.4 GHz connections get a yellow warning.
- Offers persistent Default, Red–green, Blue–yellow and High contrast color modes from the contrast icon beside **My key**.
- Optional **No router?** local-only hotspot mode for Android 13+; 5 GHz hosting is requested on Android 16.1+ when supported and when no other network is active.

Not included: a concurrent Wi-Fi Direct transport alongside an existing Wi-Fi connection. The ordinary flow uses your existing local Wi-Fi network.

## Permissions

Declared runtime permissions are requested only when the user takes the relevant action: camera for scanning a pairing QR; nearby Wi-Fi/devices and local network access for LAN discovery/listening/pairing; change Wi-Fi state for the optional local-only hotspot. For the optional **Advanced → Wi-Fi Direct check → Verify connection** diagnostic, Android requires Precise location to observe the connected access point. Choose **Only this time**. Normal sharing does not request location. The diagnostic does not request GPS fixes, record access-point identifiers or connect to a peer. The app does not grant permissions via ADB. For a personal build use the OS prompts.

## Build

From the repository root:

```powershell
cargo ndk -t x86_64 -t arm64-v8a -o apps/android/app/src/main/jniLibs build --locked --offline --release -p ftx-jni --features sha2-asm
cd apps/android
.\gradlew.bat --offline :app:testDebugUnitTest :app:lintRelease :app:assembleRelease
```

The Gradle task produces `app/build/outputs/apk/release/app-release-unsigned.apk`. Align with `zipalign -P 16 4` and sign with `apksigner` using your own keystore (the published development APK used the existing local debug certificate so test devices could update in place; do not use that key for a store release).

## Tests

`./gradlew.bat --offline :app:testDebugUnitTest :app:lintRelease` runs the JVM unit and regression suite. The two-emulator peer check is described in [docs/VALIDATION.md](../../docs/VALIDATION.md) and uses the disposable [tools/emulator/EmulatorPeer.java](../../tools/emulator/EmulatorPeer.java) harness.

## Layout

- `app/src/main/java/com/fastshare/app/` — UI, pairing, discovery, color-blind palettes, band status, offline hotspot and the JNI bridge.
- `app/src/main/res/` — palette, theme, launcher artwork.
- `app/src/test/` — offline JVM regression tests.
- `app/src/debug/` — diagnostics and probe activities for local research; not shipped in the signed release.
