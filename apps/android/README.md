# FastShare for Android

Android front end for FastShare 0.6.1-dev (versionCode 12, minSdk 26, targetSdk 37).

## What it does

- Choose files, a folder, or text. Folders and multi-file selections stream directly when the provider supports reopening regular files. ZIP remains optional. Text becomes Note.txt. Android’s share sheet also accepts multiple documents. Review the selected device and confirm before sending. Tap the verified status to export an available [signed receipt](../../docs/DEVELOPMENT-0.6.md#independent-receipt-verification).
- Pairs with Windows or another Android using a one-time QR invitation on either side, with a short matching code confirmed on both screens. **Enter invitation** is the manual/camera-less fallback.
- Remembers paired devices by public-key pin and remembers the selected device across restarts.
- **Ready for files · 10 min** lets saved devices offer files over Wi-Fi while FastShare is open. Check the device and file details before tapping **Accept** each time. A successful transfer leaves the phone ready for the remainder of the original window. Tap **Stop** to finish early.
- Supports **Receive nearby** (bounded Wi-Fi advertisement), **Receive privately** (no advertisement), explicit Accept/Decline for every incoming file and Save a copy for verified results.
- Shows the active Wi-Fi band and hardware capabilities; 2.4 GHz connections get a yellow warning.
- Offers persistent Default, Red–green, Blue–yellow and High contrast color modes from the contrast icon beside **My key**.
- Optional **No router?** local-only hotspot mode for Android 13+; 5 GHz hosting is requested on Android 16.1+ when supported and when no other network is active.

In the regular app, select **Wi-Fi Direct** next to **Wi-Fi** and **USB** on each device. Android hosts the group for both sending and receiving. [Share files in either direction](../../README.md#wi-fi-direct-in-both-directions).

The separate debug lab supports [supervised Wi-Fi Direct file selection](../../docs/DIRECT-CONTROL.md#send-a-selected-file-between-windows-and-android) and a generated control.

## Debug direct-file test (debug builds only)

`WifiDirectBridgeActivity` also integrates a debug-only direct-file protocol on
the dedicated `WifiDirectFileBridge` worker. It uses app-private
`files/direct-bridge/file-request.json` (atomically claimed once) and
`files/direct-bridge/file-status.json` (fsynced temp file + atomic rename);
nothing runs on the UI thread. A generated-file request has exactly the keys `session, seq,
op, send, local_ip, peer_ip, port, peer_pin, bytes, android_seq, windows_seq,
issued_ms, age_ms, flags`; a reply has exactly `session, seq, result`.

The user starts the debug lab from its visible screen after existing precise
while-in-use location, Location, app notifications and the specific
`fastshare-direct-lab` notification channel are enabled/allowed. It runs in
an ongoing foreground service with a notification while active. Its active
state is a boolean independent of whether the Activity or screen is visible;
backgrounding the Activity does not pause or retire an active session. The UI
still performs the local reviews: the user confirms pairing and the radio
session, and the local receive controls are the only way to approve the actual
native offer.

Only the current locally approved connected `WifiDirectBridgeCore` session is
eligible, with exact local/peer IPs, `group_member=true`, a fresh preservation
monitor sample younger than 500 ms, an alive bridge heartbeat and advancing
request/android/windows sequences. `start`/`renew` pass
`age_ms + (elapsedRealtime - issued_ms)` to `NativeBridge.directCommand`.
Terminal, cancelled, user-stopped or guard-lost sessions are retired and cannot
be revived; hiding the Activity does not pause an active foreground-service
session.

Selected-file requests also require `name_hex` and `sha256`. Choose a local document before starting a send. The receiver can export the verified private copy with the system document picker.

The optional control payload is a generated fixture of `byte[i] = i % 251` at
`files/direct-files/<session>/direct-test.bin` (send) or one offered file in
the private empty folder `files/direct-files/<session>/received` (receive).
A send start waits for a separate local UI confirmation (reply `pending`)
before the fixture is generated or native start runs. A receive start listens
only after all file guards pass and accepts nothing until an actual native
`offer` appears; accepting or declining it requires the separate local
Accept/Decline controls. Remote requests can never accept an offer.
The screen shows progress, cancellation, the verified SHA-256 and the decoded
receipt. Completion is reported only after re-reading the file and matching
its size and SHA-256 to the native `done` status. Stopping the lab foreground
service, ownership loss, heartbeat loss or monitor-guard loss cancels the
native session off UI; hiding the Activity does not.

The ARM64 lab APK passed a physical JNI check for temporary identities and command validation. The supervised file flow remains debug-only. The receiver displays the short payload and verification intervals when the native engine supplies them. The original verified result stays visible after successful close. See [Direct lab status](../../docs/DIRECT-CONTROL.md) for radio testing.

### Selected single-file mode (debug lab only)

On the same screen the local user may tap **Select single file to send (system picker)** (ACTION_OPEN_DOCUMENT) before a trial. The picker document is copied on the direct-file worker into a private, bounded snapshot (1..10,000,000 bytes) with SHA-256 while the original basename is validated against portable ASCII rules (no trailing space/dot, no Windows reserved device stems, never `direct-test.bin`). Only then is `files/direct-bridge/selection.json` published atomically as exactly `{"version":1,"bytes":int,"name_hex":str,"sha256":str}` — never a path. The selection is consumed at most once by a matching selected-mode `open`; clearing it or restarting the lab service invalidates the staging. Merely hiding or rebinding the Activity keeps the service-owned staging, while a fresh service runtime discards any earlier staged selection. Generated-fixture requests are rejected while a local selection is staged, so a picked file can never be downgraded to `direct-test.bin`.

Every selected-mode `file-request.json` request carries both extra keys `name_hex` (lowercase hex of the original basename) and `sha256` (64 lowercase hex), or neither. The complete selected binding opened for the session — send/receive flag, byte count, local and peer addresses, port, `name_hex` and `sha256` — must stay identical for every later operation including `start`, `renew`, `cancel` and `close`; generated mode keeps its existing rules. A selected-mode `start` is the normal command plus two final tokens `NAME_HEX SHA256`. Selected send requires the matching local selection and the two extra keys; selected receive needs no local selection and accepts only an offer whose decoded name and size match, then re-verifies the private payload named exactly the original basename alongside the exact receipt. Both local SAF pickers are blocked while the radio is active or tearing down; the active state is independent of Activity visibility. After a verified selected receive, an optional **Save verified received copy** button opens ACTION_CREATE_DOCUMENT only after the host's successful file `close` (reply `ok`) and verified radio shutdown/cleanup; the private verified copy stays accessible for that save afterward, and the copy re-verifies and re-hashes the private payload while writing. Remote requests can never choose a path, a URI or a save destination. The screen displays the selected name, size and hash, local consent, progress and cancel controls.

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
