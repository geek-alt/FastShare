<p align="center">
  <img src="docs/images/banner.svg" alt="FastShare — Local file sharing over Wi-Fi for Android and Windows" width="100%">
</p>

<p align="center">
  <a href="https://github.com/geek-alt/FastShare/releases/latest"><img alt="Stable 0.4.0" src="https://img.shields.io/badge/stable-0.4.0-2656E8?style=flat-square"></a>
  <a href="https://github.com/geek-alt/FastShare/releases/tag/v0.6.0-dev"><img alt="Preview 0.6.0-dev" src="https://img.shields.io/badge/preview-0.6.0--dev-1449B3?style=flat-square"></a>
  <img alt="Android 8 or newer" src="https://img.shields.io/badge/Android-8%2B-087C67?style=flat-square">
  <img alt="Windows 10 and 11" src="https://img.shields.io/badge/Windows-10%20%2F%2011-1566BD?style=flat-square">
  <a href="LICENSE"><img alt="MITNC-1.0, source-available" src="https://img.shields.io/badge/license-MITNC--1.0-334766?style=flat-square"></a>
</p>

**Send files and folders between Android and Windows, or between two Android devices.** Pair once by QR code, choose what to send, and let the recipient approve the transfer. Files stay on your local Wi-Fi. No account or cloud storage is required.

<p align="center">
  <a href="#download"><strong>Stable downloads</strong></a> &nbsp; · &nbsp;
  <a href="#quick-start">Quick start</a> &nbsp; · &nbsp;
  <a href="#performance">Speed tests</a> &nbsp; · &nbsp;
  <a href="docs/DEVELOPMENT-0.6.md#independent-receipt-verification">Verify a receipt</a>
</p>

## 0.6.0 development preview

[Release notes](https://github.com/geek-alt/FastShare/releases/tag/v0.6.0-dev) · [Android APK](https://github.com/geek-alt/FastShare/releases/download/v0.6.0-dev/FastShare-Android-0.6.0-dev.apk) · [Windows x64 ZIP](https://github.com/geek-alt/FastShare/releases/download/v0.6.0-dev/FastShare-Windows-0.6.0-dev.zip) · [Checksums](https://github.com/geek-alt/FastShare/releases/download/v0.6.0-dev/SHA256SUMS.txt)

- **Send folders directly.** FastShare preserves nested paths and verifies each file with SHA-256. Supported selections need no temporary ZIP. Use ZIP for empty directories or providers that cannot reopen files.
- **Receive from any trusted device.** Open a ten-minute nearby session. The app identifies the sender by its saved key and asks before accepting each transfer.
- **Export a signed receipt.** When both devices support it, they sign the file list and completion record. Check a receipt offline with the Windows CLI or the [standalone Python verifier](tools/verify_receipt.py).
- **Transfer in process on Windows.** The x64 app uses a native DLL for ordinary transfers. Keep all three binaries together when extracting the ZIP.

This is a test build. **[0.4.0 remains the stable release](https://github.com/geek-alt/FastShare/releases/latest).** Read the [installation notes, limitations and physical test results](docs/DEVELOPMENT-0.6.md) before upgrading. The [0.5.0 preview](https://github.com/geek-alt/FastShare/releases/tag/v0.5.0-preview) is still available.

## Highlights

| Capability | What you get |
|:--|:--|
| **Pair once, remember afterwards** | Show a QR code and confirm a short matching code on both screens. The device is remembered by its public-key fingerprint. |
| **Truly local** | File data stays on your Wi-Fi network. There is no FastShare server, account or cloud upload. |
| **Approve every transfer** | Nearby discovery is only an address hint. Every incoming transfer asks **Accept** or **Decline** before data is accepted. |
| **Pinned TLS 1.3** | Paired devices authenticate each other with stored keys. An unpaired or unexpected device cannot connect silently. |
| **Verified transfers** | The receiver checks SHA-256 and shows completion only after it matches. FTX v1 checkpoints support interrupted transfers in the engine. |
| **Wi-Fi band guidance** | See the active band and hardware capabilities. A yellow warning identifies slower 2.4 GHz Wi-Fi and recommends 5 or 6 GHz. |
| **Color-blind modes** | Choose Default, Red-green, Blue-yellow or High contrast from the contrast circle beside **My key**. The choice is saved. Arrows and symbols carry meaning without relying on color. |
| **Leaves your network alone** | FastShare does not change your router, default routes, VPN policy, firewall rules or saved Wi-Fi networks. If policy blocks a local connection, it stops with guidance. |

## Screens

<p align="center">
  <img src="docs/images/pair-device.png" width="300" alt="FastShare Pair device sheet on Android with Scan QR code, Show my QR code and Enter invitation">
  &nbsp;&nbsp;&nbsp;&nbsp;
  <img src="docs/images/android-band.png" width="300" alt="FastShare Wi-Fi band details showing the active 5 GHz connection and supported hardware bands">
</p>

<p align="center">
  <sub><strong>Pair device:</strong> scan a code, show your own or enter an invitation manually. &nbsp;&nbsp;|&nbsp;&nbsp; <strong>Wi-Fi bands:</strong> see what the current connection and hardware support.</sub>
</p>

## Download

| Build | File | Notes |
|:--|:--|:--|
| **Android 8.0+** | [FastShare-Android-0.4.0.apk](https://github.com/geek-alt/FastShare/releases/download/v0.4.0/FastShare-Android-0.4.0.apk) | Version 0.4.0, versionCode 9, non-debuggable release build |
| **Windows 10/11 x64** | [FastShare-Windows-0.4.0.zip](https://github.com/geek-alt/FastShare/releases/download/v0.4.0/FastShare-Windows-0.4.0.zip) | Unzip and keep **FastShare.exe** in the same folder as **ftx.exe** |
| **Everything** | [FastShare-v0.4.0-Complete.zip](https://github.com/geek-alt/FastShare/releases/download/v0.4.0/FastShare-v0.4.0-Complete.zip) | Android APK, Windows archive, notes and licenses in one download |
| **Source** | [FastShare-0.4.0-Source.zip](https://github.com/geek-alt/FastShare/releases/download/v0.4.0/FastShare-0.4.0-Source.zip) | Source snapshot at tag **v0.4.0** |

Checksums: [SHA256SUMS.txt](https://github.com/geek-alt/FastShare/releases/download/v0.4.0/SHA256SUMS.txt) &nbsp;|&nbsp; Full test report: [docs/VALIDATION.md](docs/VALIDATION.md)

> [!NOTE]
> **Preview signing.** Android uses a local development certificate and Windows binaries are unsigned. Expect an Android install warning and possibly a Windows SmartScreen prompt. Replace both signing setups before public store distribution.

Requirements: Android 8.0 or newer; Windows 10/11 x64. The optional Android **No router?** hotspot needs Android 13+; requesting the 5 GHz hotspot band needs Android 16.1+ and supported hardware.

## Quick start

In **0.6.0-dev**, the receiver can tap **Receive from any trusted device** instead of selecting a sender in step 3. For a folder, use **Save all to folder** on Android after approval and verification.

1. **Join the same Wi-Fi.** Connect both devices to a trusted Wi-Fi network. Guest networks can block device-to-device traffic.
2. **Pair once.**
   - **Windows receiver:** open **Pair phone** on the PC, then on Android choose **Pair device** -> **Scan QR code**.
   - **Android receiver:** choose **Pair device** -> **Show my QR code**. On Windows choose **Pair phone**, or on a second Android choose **Pair device** -> **Scan QR code**.
   - **No camera?** Choose **Enter invitation** on Android and paste or type the invitation text.
   - Confirm the short code on both screens. Only then are the identities saved.
3. **Start receiving.** On the receiving device tap **Receive**, select the saved sender and tap **Receive nearby** (visible for up to 10 minutes) or **Receive privately** (no advertisement). Keep the screen open while waiting.
4. **Send.** On the sending device choose your file or prepared selection, select the saved recipient, optionally tap **Find nearby** to refresh its address, then **Review & send** -> **Send now**.
5. **Approve and verify.** On the receiver tap **Accept** or **Decline**. When both apps report completion, tap **Save a copy** on Android to export the verified file to Downloads.

> [!TIP]
> **No devices under Find nearby?** The receiver must be on the same Wi-Fi and have tapped **Receive nearby**. Guest networks often isolate clients. An already-paired device still uses its saved address when visibility is off.

### How a share works

```mermaid
flowchart LR
    A["Pair once<br/>QR code + matching confirmation"] --> B["Choose a file<br/>and a remembered device"]
    B --> C["Receiver approves<br/>Accept or Decline"]
    C --> D["Verified transfer over Wi-Fi<br/>SHA-256 check on receive"]
    style A fill:#EAF0FF,stroke:#2656E8,color:#101B38
    style B fill:#EAF0FF,stroke:#2656E8,color:#101B38
    style C fill:#EAF0FF,stroke:#2656E8,color:#101B38
    style D fill:#E4F6EE,stroke:#0F9D76,color:#101B38
```

The physical path is: **device -> your Wi-Fi router -> other device**. FastShare encrypts the connection end to end between the paired apps; the router forwards the encrypted stream. Nothing is uploaded to the internet.

## Performance

<p align="center">
  <img src="docs/images/speed.svg" alt="Bar chart of measured FastShare transfer speeds from 49.29 to 73.46 MB/s compared with the 80 MB/s target" width="100%">
</p>

These are the measured numbers on the development pair: **OnePlus 12** and a **Windows 11 PC with Intel Wi-Fi 7 BE201**, over a 5 GHz Wi-Fi network. Values are decimal MB/s (1 MB = 1,000,000 bytes).

| Measurement | PC to phone | Phone to PC | What it covers |
|:--|--:|--:|:--|
| **0.6.0-dev folder**, 512 MiB | 54.08 MB/s | 46.80 MB/s | Acceptance through completion, independent file hashes and matching signed receipts |
| **10 GB movie**, verified | 51.16 MB/s | 50.48 MB/s | Complete large-file transfers; hashes matched |
| **5 GB movie**, verified | 49.29 MB/s | 51.00 MB/s | Complete large-file transfers; hashes matched |
| **1 GB wireless trial**, verified | 51.61 MB/s | 56.84 MB/s | Generated 1 GB over Wi-Fi, pinned TLS, independent hashes |
| **1 GB matched engine** | 61.15 MB/s | 58.65 MB/s | FastShare engine, matched benchmark |
| **Pinned TLS transport only** | 73.46 MB/s | 70.37 MB/s | Controlled transfer without the file pipeline |
| **Target** | **80.00 MB/s** | **80.00 MB/s** | **Not reached yet** |

> [!IMPORTANT]
> **The sustained 80 MB/s target remains open.** The fastest verified single transfer measured 61.15 MB/s. In a separate [concurrency experiment](docs/DEVELOPMENT-0.6.md#scope-of-verification), three simultaneous sends reached 65.34 MB/s combined, including preparation. Android-to-Android throughput has not been benchmarked.

**Why it is not at 80 MB/s yet:** standard Wi-Fi sends the file through the router in two wireless hops, both sharing airtime with nearby networks. Changing the PC adapter temporarily to Wi-Fi 7 mode measured slower, so the original Wi-Fi 5 mode was restored. The next step is testing a direct wireless path while preserving normal Wi-Fi and internet access. See [docs/NETWORK.md](docs/NETWORK.md) for the research notes and [docs/VALIDATION.md](docs/VALIDATION.md) for every measured run.

## Verified and not yet

| Verified in 0.4.0 | Details |
|:--|:--|
| **Real Android-to-Windows transfers** | Files moved in both directions over Wi-Fi with independent SHA-256 matches, including file decline and payload integrity checks. |
| **Android-to-Android engine** | Two Android 16 emulators paired with QR + matching code, declined one offer and transferred verified files in both directions. |
| **Android-to-Android installed app** | Two emulator apps paired via host QR and manual invitation, confirmed matching codes, explicitly accepted a file, and saved a copy whose SHA-256 matched the original. |
| **Remembered devices** | Saved devices survive app restarts and are selected again automatically. |
| **Interface checks** | Wi-Fi band readout and warnings, four color modes, QR host/scanner logic and discoverability behavior have automated tests. |
| **Automated suites** | 640 tests pass: 284 Rust, 85 Windows and 271 Android JVM (3 skipped). Android release lint has 0 errors. |

| Not there yet | Details |
|:--|:--|
| **80 MB/s sustained speed** | The best verified single-stream result is 61.15 MB/s. |
| **Two physical Android phones** | Camera scanning and real-world Android-to-Android Wi-Fi behavior have only been verified with emulators and a desktop JVM peer so far. |
| **Concurrent Wi-Fi Direct** | Development preview in the regular apps: Windows sends one file (1 byte through 100 decimal GB) to an Android 15+ group owner. Requires saved FastShare keys. Select a nearby phone to request Windows Direct pairing in the app. The 1 GB 5 GHz Direct test reached 45.69 MB/s during payload (35.40 MB/s including approval and verification). [Bottleneck measurements](docs/DIRECT-APP.md#wi-fi-7-adapter-setting-and-direct-bottleneck-test--23-december-2026). [Setup and timing](docs/DIRECT-APP.md). |
| **Emulator discovery** | Find nearby returned no Android peer over the emulator virtual network's mDNS/NSD. The UI transfer used the saved port-9440 address. Physical Android-to-Android discovery needs a device test. |
| **Production signing** | Android uses a development certificate; Windows binaries are unsigned. |

## Security and privacy

- **Identity is a key, not a password.** First use pairs through a single-use QR invitation valid for 90 seconds and blocked from screenshots. A short code must be confirmed on both screens.
- **Only paired devices connect.** Each device remembers the other's public-key fingerprint and speaks TLS 1.3 with that pin. An advertisement or discovered name never adds trust.
- **Every transfer needs approval.** The receiver sees the sender, first filename, file count and total size before choosing **Accept** or **Decline**.
- **Integrity is checked.** The receiver verifies SHA-256 and reports completion only when it matches. FTX v1 uses checkpointed chunks and immediate acknowledgement from the receiver.
- **No accounts, ads or telemetry service.** There is no cloud component, analytics SDK or upload quota. File content stays on your local network.
- **Small permission surface.** The development build requests Precise location only for the optional Wi-Fi Direct station check. Normal sharing needs no location permission. Camera access is asked only when scanning a pairing code; local-network access is asked when a LAN action first needs it. QR invitations are protected from screenshots.
- **Your system settings stay yours.** FastShare does not alter VPN configuration, router settings, firewall policy, default routes or saved Wi-Fi profiles. If an active VPN or network policy blocks the local peer, pairing stops with a clear message instead of bypassing it.

## Under the hood

| Component | Role |
|:--|:--|
| **Rust engine** (`crates/`) | FTX v1 protocol, TLS 1.3 transport, identity and trust store, pairing protocol, discovery, chunking, checkpoints, SHA-256 verification, compression and CLI. |
| **Android app** (`apps/android/`) | Native Android UI and Camera2/ZXing local QR scanning, QR hosting, permissions, saved devices, Wi-Fi band detection, color modes and JNI bridge. |
| **Windows app** (`apps/windows/`) | WPF interface, saved devices, QR/SAS pairing, nearby search, receive consent, live progress and native DLL integration. |
| **Tools** (`tools/`) | Disposable phone-peer and emulator test harnesses used to verify both sides without touching normal app data. |

The Android app calls the shared Rust engine through JNI. The Windows development build uses `fastshare_engine.dll` for transfers and `ftx.exe` for pairing, identity, trust, discovery and fallback. Both share the same wire protocol and cryptography code.

## Build from source

```powershell
# Rust engine
cargo build --locked --offline --release -p ftx-cli

# Android native libraries + app
$env:ANDROID_NDK_HOME = "$env:ANDROID_HOME\ndk\28.2.13676358"
cargo ndk -t x86_64 -t arm64-v8a -o apps/android/app/src/main/jniLibs build --locked --offline --release -p ftx-jni --features sha2-asm
Set-Location apps/android
.\gradlew.bat --offline :app:testDebugUnitTest :app:lintRelease :app:assembleRelease

# Windows UI and offline test suite (writes apps/windows/bin-next)
Set-Location ..\..
powershell -NoProfile -File apps/windows/run-tests.ps1

# All Rust tests
cargo test --locked --offline --workspace
```

<details>
<summary>Build prerequisites and signing</summary>

- **Rust:** version pinned in `rust-toolchain.toml`. Install a C toolchain and CMake for AWS-LC. Run `cargo fetch --locked` before the first offline build.
- **Android:** JDK 17, Android SDK platform 37, build-tools 36.0.0 and NDK 28.2.13676358.
- **Windows:** Windows 10/11 with .NET Framework 4.8 and a .NET SDK-provided Roslyn compiler for WPF and the Windows SDK for WinRT metadata; no NuGet restore is needed.
- **Signing:** align the Android release APK with `zipalign -P 16 4` and sign it with `apksigner` using your own keystore. The release published here uses a local development certificate for test updates. Windows release binaries are unsigned.

See [apps/android/README.md](apps/android/README.md), [apps/windows/README.md](apps/windows/README.md) and [docs/VALIDATION.md](docs/VALIDATION.md) for details.
</details>

## Repository map

```text
apps/
  android/       Android app, tests, colors, QR pairing, Wi-Fi band status
  windows/       WPF desktop app and offline WPF integration tests
crates/          Shared Rust FTX engine, JNI bridge, CLI and library crates
docs/            Validation data, network notes and images
tools/           Isolated phone-peer and Android emulator test harnesses
21-ftx-v1-conformance-vectors.md   Protocol conformance fixtures
```

## License

FastShare is **source-available** under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE). It gives MIT-style permission to use, copy, modify, distribute and sell the work to everyone except **Anthropic, PBC and its affiliates**, which are excluded from all rights. Read [LICENSE](LICENSE) for the full terms and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for third-party components.

MITNC-1.0 is not the standard MIT license and is not OSI-approved open source. The license text follows the [MITNC-1.0 project](https://github.com/the-shop/mitnc).

**Release history:** the already-published v0.4.0 release assets were offered under MIT OR Apache-2.0; copies obtained under those terms remain covered by them. Current `main` and future releases use MITNC-1.0.

---

<p align="center">
  <strong>FastShare</strong> &middot; Local file sharing for Android and Windows<br>
  <sub>Not affiliated with Apple, Google, Samsung or Microsoft. Other product names are mentioned only for comparison.</sub>
</p>
