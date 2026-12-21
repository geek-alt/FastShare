# FastShare

**FastShare** is a local file-sharing app for **Android and Windows**. Pair two devices once with a short-lived QR invitation and a confirmation code, then send files directly over your local Wi-Fi. Built around a shared Rust engine (FTX v1) with pinned TLS 1.3, explicit consent, resumable checkpoints, real byte progress and SHA-256 verification.

Current release: **0.4.0** — Android 0.4.0 (versionCode 9) and Windows desktop build.

## What works

- **Pair once, remember afterwards.** The inviter displays a single-use QR invitation (valid for 90 seconds, screenshot-blocked). The other device scans it or enters the invitation text. Both screens show a short code that must match before either device saves the peer.
- **Normal Wi-Fi transfer.** On Android choose **Receive → Receive nearby** to advertise for up to 10 minutes; on the sender choose one file, select the saved device and tap **Find nearby** to refresh its address. On Windows use **Receive nearby** or the mirror flow. Every incoming file still requires an explicit **Accept** or **Decline**.
- **Receive privately.** A receiver can listen without advertising; the sender can connect using a saved or freshly discovered address.
- **Android ↔ Windows and Android ↔ Android** over the same trusted Wi-Fi LAN. Android-to-Android pairing works from either phone using **Pair device → Show my QR code**, **Scan QR code**, or **Enter invitation**.
- **Wi-Fi band guidance.** Both apps show the active band. Tapping the band shows hardware and routing-relevant capabilities; a yellow warning marks slower 2.4 GHz Wi-Fi.
- **Color-blind modes.** Tap the half-filled circle beside **My key** for Default, Red–green, Blue–yellow and High contrast palettes. Codes, arrows and symbols carry meaning without relying on color alone. QR codes remain black and white.
- **Safety rails.** No transfer or listening begins at launch. Discovery hints are never trusted as identities. Saved pins authenticate peers. Existing Wi-Fi associations, VPN policy, firewall rules, routes and router settings are not changed.

## Scope and current limits

- Transfers use the **existing Wi-Fi network** (two wireless hops through the access point). A concurrent Wi-Fi Direct peer-to-peer link is **not implemented**. The optional **No router?** flow is a separate Android local-only hotspot mode that requires leaving other Wi-Fi networks.
- **80 MB/s** is a target, not a claim. Real wireless verified transfers on the development LAN measured roughly **50–61 MB/s** in the full engine; controlled transport-only runs measured about **70–73 MB/s**. See [docs/VALIDATION.md](docs/VALIDATION.md) and [docs/NETWORK.md](docs/NETWORK.md).
- Two **physical** Android phones have not been used together for camera-scanning tests. Android-to-Android was verified on two Android 16 / API 36 emulators and with a desktop JVM client against the Android native library. Keep this in mind for production use.
- Android releases here are signed with a **development certificate** for update continuity during testing, not a Play Store production key. Windows executables are unsigned. Windows may show a SmartScreen prompt or a firewall prompt the first time an extracted copy listens on a new path.
- There is no iOS, macOS or Linux GUI in this release.

## Install

Release artifacts are attached to GitHub Releases.

### Windows 10/11 (x64)

1. Extract `FastShare-Windows-0.4.0.zip`.
2. Keep **FastShare.exe** and **ftx.exe** in the same folder.
3. Run `FastShare.exe`. The engine ships next to the UI; no admin rights or .NET installation is required beyond the Windows .NET Framework 4.8 components.

### Android 8.0+ (API 26+)

Install `FastShare-Android-0.4.0.apk`. The app is non-debuggable and signed with the development certificate described above. Android 13+ is needed for the optional local-only **No router?** mode; 5 GHz hotspot requests are available only on supported Android 16.1+ devices.

## Pair and share

![FastShare pairing options on Android](docs/images/pair-device.png)

### Pair

- **Windows receiver:** open **Pair phone**, then on Android choose **Pair device → Scan QR code** and scan the PC. Compare the code and confirm on both devices.
- **Android receiver:** choose **Pair device → Show my QR code**. On a PC choose **Pair phone**; on another Android choose **Pair device → Scan QR code**. You can also choose **Enter invitation** and paste/type the invitation text when a camera is unavailable.
- **First-time reminder:** only pair devices you can physically see. Decline if the displayed name or code does not match.

### Share

1. On the receiving device switch to **Receive**, pick the saved sender and tap **Receive nearby** (or **Receive privately**).
2. On the sending device pick one file, pick the saved recipient under **Send to**, optionally tap **Find nearby** to refresh the address, then tap **Review & send → Send now**.
3. On the receiver check the filename and size and tap **Accept** or **Decline**. Nothing is accepted before approval.
4. Wait for the verified result. On Android use **Save a copy…** to export a received file to Downloads.

To stop advertising without ending a receiving session use **Stop nearby**; **Stop** ends the listener. The receiver and sender names are remembered by public-key pin, not by discovery names alone.

## Build from source

Prerequisites: Rust (see `rust-toolchain.toml`), Android SDK platform 37, build-tools 36.0.0 and NDK 28.2.13676358 (for Android), JDK 17, and Windows with .NET Framework 4.8 + a .NET SDK-provided Roslyn compiler (for the WPF app).

```powershell
# 1. Native engine + Android JNI libraries
cargo build --locked --offline --release -p ftx-cli
$env:ANDROID_NDK_HOME = "$env:ANDROID_HOME\ndk\28.2.13676358"
cargo ndk -t x86_64 -t arm64-v8a -o apps/android/app/src/main/jniLibs build --locked --offline --release -p ftx-jni --features sha2-asm

# 2. Windows UI + offline tests (writes apps/windows/bin-next)
powershell -NoProfile -File apps/windows/run-tests.ps1

# 3. Android unit tests, lint and unsigned release APK
Set-Location apps/android
.\gradlew.bat --offline :app:testDebugUnitTest :app:lintRelease :app:assembleRelease
```

Sign and align the Android release APK with your own keystore before distributing. The test scripts are offline: they do not open live network transfers, change firewall/network settings or flash/install to a real phone.

See [docs/VALIDATION.md](docs/VALIDATION.md) for the test matrix and reproducibility notes, and [apps/windows/README.md](apps/windows/README.md) / [apps/android/README.md](apps/android/README.md) for platform details.

## Repository layout

- `crates/` — Rust workspace: protocol, transport, storage, pairing, discovery, JNI bridge, CLI, benchmarks.
- `apps/windows/` — WPF desktop UI and integration tests.
- `apps/android/` — Android app (Java + Camera2/ZXing QR, calls the shared JNI engine).
- `tools/` — isolated testing helpers, including the two-emulator Android peer harness and desktop JVM peer harness.
- `21-ftx-v1-conformance-vectors.md` — protocol conformance reference used by tests.

## License

FastShare is licensed under either of **MIT** or **Apache-2.0** at your option, matching the workspace Cargo metadata. See [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
