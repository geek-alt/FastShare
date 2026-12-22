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

## Debug direct-file test (debug builds only)

`WifiDirectBridgeActivity` also integrates a debug-only direct-file protocol on
the dedicated `WifiDirectFileBridge` worker. It uses app-private
`files/direct-bridge/file-request.json` (atomically claimed once) and
`files/direct-bridge/file-status.json` (fsynced temp file + atomic rename);
nothing runs on the UI thread. A request has exactly the keys `session, seq,
op, send, local_ip, peer_ip, port, peer_pin, bytes, android_seq, windows_seq,
issued_ms, age_ms, flags`; a reply has exactly `session, seq, result`.

Only the current locally approved connected `WifiDirectBridgeCore` session is
eligible, with exact local/peer IPs, `group_member=true`, a fresh preservation
monitor sample younger than 500 ms, an alive bridge heartbeat and advancing
request/android/windows sequences. `start`/`renew` pass
`age_ms + (elapsedRealtime - issued_ms)` to `NativeBridge.directCommand`.
Terminal, cancelled, paused or guard-lost sessions are retired and cannot be
revived.

The only payload is a generated fixture of `byte[i] = i % 251` at
`files/direct-files/<session>/direct-test.bin` (send) or one offered file in
the private empty folder `files/direct-files/<session>/received` (receive).
A send start waits for a separate on-screen confirmation (reply `pending`)
before the fixture is generated or native start runs. A receive start listens
only after all file guards pass and accepts nothing until an actual native
`offer` appears; accepting or declining it requires the separate local
on-screen receive buttons. Remote requests can never accept an offer.
The screen shows progress, cancellation, the verified SHA-256 and the decoded
receipt. Completion is reported only after re-reading the fixture and matching
its size and SHA-256 to the native `done` status. Pausing, ownership loss,
heartbeat loss or monitor-guard loss cancels the native session off UI.

The ARM64 lab APK passed a physical JNI check for temporary identities and command validation. The supervised file flow remains debug-only. The receiver displays the short payload and verification intervals when the native engine supplies them. The original verified result stays visible after successful close. See [Direct lab status](../../docs/DIRECT-CONTROL.md) for radio testing.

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
