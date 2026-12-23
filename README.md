<p align="center">
  <img src="docs/images/banner.svg" alt="FastShare — Local file sharing over Wi-Fi for Android and Windows" width="100%">
</p>

<p align="center">
  <a href="https://github.com/geek-alt/FastShare/releases/latest"><img alt="Stable 0.4.0" src="https://img.shields.io/badge/stable-0.4.0-2656E8?style=flat-square"></a>
  <a href="https://github.com/geek-alt/FastShare/releases/tag/v0.6.1-dev"><img alt="Preview 0.6.1-dev" src="https://img.shields.io/badge/preview-0.6.1--dev-1449B3?style=flat-square"></a>
  <img alt="Android 8 or newer" src="https://img.shields.io/badge/Android-8%2B-087C67?style=flat-square">
  <img alt="Windows 10 and 11" src="https://img.shields.io/badge/Windows-10%20%2F%2011-1566BD?style=flat-square">
  <a href="LICENSE"><img alt="MITNC-1.0, source-available" src="https://img.shields.io/badge/license-MITNC--1.0-334766?style=flat-square"></a>
</p>

**Send files and folders between Android and Windows, or between two Android devices.** Pair by QR code, choose what to send and approve it on the receiving device. Transfers stay local. No account or cloud storage is required.

<p align="center">
  <a href="#download"><strong>Stable downloads</strong></a> &nbsp; · &nbsp;
  <a href="#quick-start">Quick start</a> &nbsp; · &nbsp;
  <a href="#wi-fi-direct-in-both-directions">Wi-Fi Direct</a> &nbsp; · &nbsp;
  <a href="#performance">Speed tests</a> &nbsp; · &nbsp;
  <a href="docs/DEVELOPMENT-0.6.md#independent-receipt-verification">Verify a receipt</a>
</p>

## In the current source build

**23 December 2026 · [Source 13df011](https://github.com/geek-alt/FastShare/commit/13df011e85d3e6d311e575aa48c897fecd9c140c)** — Wi-Fi Direct is now beside Wi-Fi and USB on both devices. A Windows 11 PC and a OnePlus 12 running Android 17 [sent and received verified files in both directions](#latest-device-checks). [See the 5 GHz results](#5-ghz-host-comparison).

On Android, tap **Ready for files · 10 min** once. Drop files on Windows, click **Send to [phone name]**, then tap **Accept** on the phone. Keep both devices on the same Wi-Fi and FastShare open on Android. [Set up a saved device](#quick-start).

The [source build](#build-from-source) also includes [Wi-Fi Direct setup instructions](#wi-fi-direct-in-both-directions), route estimates for both Direct hosts and [two files on one Direct connection](#send-two-files-over-one-direct-connection-development-builds). **The 0.6.1 preview downloads below predate these changes.**

## 0.6.1 development preview

[Release notes](https://github.com/geek-alt/FastShare/releases/tag/v0.6.1-dev) · [Android APK](https://github.com/geek-alt/FastShare/releases/download/v0.6.1-dev/FastShare-Android-0.6.1-dev.apk) · [Windows x64 ZIP](https://github.com/geek-alt/FastShare/releases/download/v0.6.1-dev/FastShare-Windows-0.6.1-dev.zip) · [Checksums](https://github.com/geek-alt/FastShare/releases/download/v0.6.1-dev/SHA256SUMS.txt)

- **Choose fastest on Windows.** Compare estimated completion times for local Wi-Fi and Android-hosted Wi-Fi Direct. [Preview selection rules](docs/PREVIEW-0.6.1.md#what-the-estimates-mean).
- **Send folders directly.** FastShare preserves nested paths and verifies each file with SHA-256. Supported selections need no temporary ZIP. Use ZIP for empty directories or providers that cannot reopen files.
- **Receive from any trusted device.** The 0.6.1 preview allows one approved transfer from a saved device during a ten-minute listening window.
- **Export a signed receipt.** When both devices support it, they sign the file list and completion record. Check a receipt offline with the Windows CLI or the [standalone Python verifier](tools/verify_receipt.py).
- **Transfer in process on Windows.** The x64 app uses a native DLL for ordinary transfers. Keep all three binaries together when extracting the ZIP.

This is a test build. **[0.4.0 remains the stable release](https://github.com/geek-alt/FastShare/releases/latest).** Read the [installation notes, limitations and physical test results](docs/PREVIEW-0.6.1.md) before upgrading. The [0.5.0 preview](https://github.com/geek-alt/FastShare/releases/tag/v0.5.0-preview) is still available.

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

**Current source build** · Choose files and a saved phone on Windows. Tap **Ready for files** on Android to start the ten-minute window.

<p align="center">
  <img src="docs/images/windows-send.png" width="56%" alt="Windows Send screen with numbered steps to choose files and select the saved phone">
  &nbsp;
  <img src="docs/images/android-ready.png" width="39%" alt="Android home screen showing the Ready for files button above the file chooser">
</p>

**Pairing and Wi-Fi details**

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

### From a saved Windows PC to Android

Keep both devices on the same Wi-Fi. In the updated development builds:

- **Once per session:** Tap **Ready for files · 10 min** on the phone and keep FastShare open. Only saved devices can offer files. Use **Stop** to end the session early.
- **For each send:** Drop or select files on the PC. Click **Send to [phone name]**, then tap **Accept** on the phone after checking the sender and file details. Selecting a file alone never starts a transfer.

After a successful transfer the phone waits for the next offer until the original ten minutes expire. A decline, failure or leaving the app ends readiness. Each send uses pinned TLS and its own approval. For a folder, use the regular review flow. Use **Save a copy** or **Save all to folder** to export from Android app storage.

### First-time pairing and other ways to share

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

### Choose fastest on Windows

1. In **Send → Wi-Fi**, choose a file and saved phone. Open **More options → Choose fastest**.
2. Review local Wi-Fi and Android-hosted Direct. Include Windows hosting only if you want to use that diagnostic mode with a previously associated phone. For Android hosting, start receiving on the phone first. For Windows hosting, start advertising on the PC first.
3. Confirm the route and recipient, then approve the expected offer on the phone. A different route needs fresh confirmation.

The development build estimates completion for a ready receiver. For file size $S$ in decimal MB and payload speed $V$ in MB/s:

$$
T_{success}=T_{setup}+T_{preparation}+S/V+T_{verification}
$$

Direct setup includes discovery and joining. The receiver’s time deciding whether to accept the offer is excluded. When separate measurements are unavailable, an effective speed covers preparation, data transfer and verification together. Local Wi-Fi wins ties. Direct is limited to one nonempty file up to 100 GB and a one-hour session.

| Starting estimate | Setup | Effective speed |
|---|---:|---:|
| Local Wi-Fi | 1 s | 50 MB/s (9 MB/s on 2.4 GHz) |
| Android-hosted Direct | 17 s | 58 MB/s |
| Windows-hosted Direct (opt-in) | 40 s | 35 MB/s |

These are starting assumptions. The chooser checks saved pairing records locally. The Direct dialog still requires selection of the intended phone. Timing includes discovery for attempts that reach connection setup. Discovery failures before a role is confirmed are excluded from the establishment rate, so this rate cannot measure overall first-attempt reliability.

When enough recent observations exist for each eligible route, you can model one separately confirmed fallback. If $p$ is the observed fraction of successful connection attempts, the comparison uses:

$$
E[T]=pT_{success}+(1-p)(T_{failure}+T_{fallback})
$$

Here $T_{failure}$ is the average time until setup failure and $T_{fallback}$ is the estimated successful duration of the fastest other eligible route. This assumes the second route succeeds and excludes the time you take to confirm it. The estimate never triggers a retry. The minimum of 30 setup outcomes per route is a sampling rule, not evidence that a route meets the 99% reliability goal.

```mermaid
flowchart TD
    A["Select file and saved phone"] --> B["Check eligible routes locally"]
    B --> C["Estimate LAN and each permitted Direct role"]
    C --> D{"Enough history and recovery estimate requested?"}
    D -->|Yes| E["Include the cost of one fallback"]
    D -->|No| F["Compare successful completion times"]
    E --> G["Recommend a route for review"]
    F --> G
    G --> H["Confirm recipient and route"]
    H --> I["Establish pinned TLS and request approval"]
    I --> J["Transfer and verify"]
    I --> K["Record setup outcome"]
    J --> L["Update speed history only after signed delivery"]
```

Windows stores per-device, per-route timing records under `%LOCALAPPDATA%\FastShare\route-*.csv`. These files use a hash of the saved fingerprint and contain timing and outcome data, without file names or network addresses. Forgetting the device removes its timing history on a best-effort basis.

The model considers the latest 100 setup outcomes and seven eligible verified sends in 30 days. An authenticated connection can succeed even when a file is later declined. Only full, signed deliveries with usable timing data train speed estimates. Separate timing samples and combined-rate samples are kept apart; the larger set supplies the medians, with ties favoring separate timings. Earlier Direct samples mix both owners and cannot train either role. Changing networks or radio bands can reduce accuracy.

The single-file chooser opens a fresh authenticated connection. The two-file Direct option below reuses a live connection for the second file. A saved fingerprint or Wi-Fi Direct pairing alone cannot skip setup.

### Wi-Fi Direct in both directions

Use matching source builds on Windows and Android 15 or later. Pair the devices in FastShare first. **Wi-Fi Direct** sits beside **Wi-Fi** and **USB** in the regular app. You don't need the Direct Lab app. The [0.6.1-dev preview](#061-development-preview) has the older [Windows-to-Android workflow](docs/DIRECT-APP.md).

1. **Receiver:** Choose **Receive → Wi-Fi Direct** and the saved sender. Start receiving if prompted.
2. **Sender:** Choose **Send → Wi-Fi Direct**, select files and the saved recipient, then press **Send**.
3. **Receiver:** Check the sender, file names and total size, then choose **Accept** or **Decline**. On Windows the offer expires after 60 seconds. Wait for verification before closing either app.

Android hosts the Direct group in both directions. Keep the phone app open and both devices on their usual Wi-Fi. Windows may ask which nearby phone to connect to, or request system pairing the first time. Verify the device before confirming. FastShare never switches to regular Wi-Fi automatically if Direct fails. [Pairing, routing and timing details](docs/DIRECT-APP.md).

### Send two files over one Direct connection (development builds)

Use matching Windows and Android builds with session reuse support. The first file establishes the connection. The second uses the same pinned TLS stream, Direct group and route monitoring. Both files must be selected before connecting.

1. On Android, select the saved PC in **Receive → Wi-Fi → Receive via Wi-Fi Direct**. Check **Receive two files on one connection** and start receiving.
2. On Windows, select two local files and the saved phone. Open **More options → Advanced**, then **Send via Wi-Fi Direct**. Check both file names and sizes, select the matching phone and confirm.
3. On Android, review and accept each offer separately. Each completed transfer has its own file hash, journal entry and signed receipt. If you decline the second offer, the first verified file stays saved.

The second transfer can start only after the first receipt succeeds. The existing one-hour session limit covers both files. The session closes after the second transfer or on failure. No automatic reconnect or retry occurs. A file selected later needs a fresh session. **Choose fastest** still estimates one file at a time.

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

On local Wi-Fi, the router forwards encrypted data between the devices. Wi-Fi Direct uses a separate peer link. Both paths use end-to-end encryption and keep file data off the internet.

## Performance

### Wi-Fi Direct results

#### 5 GHz host comparison

Windows sent a **1 GB file to Android** in each successful run. The host order was Windows, Android, Android, Windows, Windows, Android. All six groups formed on channel 149 (5745 MHz). Four connections reached the transfer stage, and all four files passed SHA-256 and signed receipt checks.

| Group host | Verified / attempts | Setup | Payload speed | Verified speed |
|:--|--:|--:|--:|--:|
| Android (default) | 1 / 3 | 17.912 s | 53.061 MB/s | 39.693 MB/s |
| Windows (optional) | 3 / 3 | 30.937 s | 37.217 MB/s | 29.777 MB/s |

Times and speeds are medians of successful runs. Android has just one successful sample. Its other two attempts failed during connection setup, before any file data moved. Six attempts are too few to estimate long-term reliability.

**Payload speed** covers the interval between progress reports. **Verified speed** divides the full file size by transfer time, including preparation, approval and verification. Setup is measured separately. These measurements used the earlier diagnostic workflow.

#### 1 GB channel and buffer tests

Windows 11 sent the same 1 GB file to a OnePlus 12 running Android 17. Each run used a fresh filename, pinned TLS and a separate Direct connection while both internet routes stayed on their VPNs. The destination SHA-256 and both receipt signatures verified in every run.

| Sender acknowledgements | TCP buffers | Direct channel | Payload speed | Engine time |
|:--|:--|--:|--:|--:|
| Batch | Fixed | 40 | 45.47 MB/s | 28.98 s |
| Rolling | Fixed | 40 | 52.90 MB/s | 26.23 s |
| **Rolling** | **System-managed** | **161** | **59.22 MB/s** | **23.11 s** |

Payload speed uses sender progress reports. Engine time includes preparation, approval and verification. The fastest run averaged **43.28 MB/s** over that interval, with a separate **16.56 s** for Windows connection setup.

Rolling acknowledgements cut waiting time from 2.67 s to 0.24 s on channel 40. The fastest run also used a different channel, so we can’t attribute the entire gain to buffer sizing. Current Direct builds use rolling acknowledgements and system-managed buffers by default. [Full measurements and test settings](docs/DIRECT-APP.md#direct-tcp-and-channel-comparison--23-december-2026).

The PC used Wi-Fi 7 for its router connection and Wi-Fi 6 for the measured Direct link. Android could not host a Direct group on the router’s channel 120. Same-channel performance and sustained 5 GB and 10 GB Direct speeds remain unmeasured.

#### Two files on a single Direct connection

In one Android-hosted test on channel 149, Windows sent a 1 MB file followed by a 2.499 GB file. Each had a separate approval, matching SHA-256 and independently verified signed receipt. Initial connection setup took 16.446 s. The second file began preparation 1.289 ms after the first receipt marker. Both files had already been selected.

The second file averaged **57.003 MB/s** over the progress interval and **49.249 MB/s** over 50.742 s including preparation, approval and verification. This measures a queued transfer. Reopening an idle connection and sustained speed over larger files remain untested.

### Regular Wi-Fi and engine benchmarks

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
> **80 MB/s is the next sustained-speed milestone.** The longer-term encrypted payload target is 120–125 MB/s. The fastest verified single transfer measured 61.15 MB/s. In a separate [concurrency experiment](docs/DEVELOPMENT-0.6.md#scope-of-verification), three simultaneous sends reached 65.34 MB/s combined, including preparation. Android-to-Android throughput has not been benchmarked.

Standard Wi-Fi sends data through the router, which can add a second wireless hop. Direct uses a separate device-to-device link. The [network research](docs/NETWORK.md) and [validation record](docs/VALIDATION.md) cover the earlier Wi-Fi tests.

## Verified and not yet

### Latest device checks

On 23 December 2026, the regular Windows and Android apps used the new **Wi-Fi Direct** selector. Android hosted both sessions. Each receiver showed an approval prompt before saving the file.

| Sender → receiver | File size | Destination SHA-256 | Dual-signed receipt |
|:--|--:|:--|:--|
| OnePlus 12 → Windows 11 | 1 KiB | Matched | Verified independently |
| Windows 11 → OnePlus 12 | 1 KiB | Matched | Verified independently |

These small files checked the workflow and integrity. **Android → Windows Direct throughput remains unmeasured.** Both devices retained their Wi-Fi and VPN addresses, and the temporary Direct group and listener closed after testing.

On shared Wi-Fi, one **Ready for files** session on Android handled two separate 1 KB sends from Windows. Each required approval and produced a matching hash and a distinct verified receipt.

### Automated checks

| Suite | Passed | Failed | Skipped |
|:--|--:|--:|--:|
| Windows desktop | 177 | 0 | 0 |
| Android unit tests | 438 | 0 | 3 |
| Rust CLI, library and offline subnet checks | 53 | 0 | 0 |

Android release lint reported 0 errors and 39 warnings. The physical checks covered one PC and one phone.

### Earlier verification

| Verified in 0.4.0 | Details |
|:--|:--|
| **Real Android-to-Windows transfers** | Files moved in both directions over Wi-Fi with independent SHA-256 matches, including file decline and payload integrity checks. |
| **Android-to-Android engine** | Two Android 16 emulators paired with QR + matching code, declined one offer and transferred verified files in both directions. |
| **Android-to-Android installed app** | Two emulator apps paired via host QR and manual invitation, confirmed matching codes, explicitly accepted a file, and saved a copy whose SHA-256 matched the original. |
| **Remembered devices** | Saved devices survive app restarts and are selected again automatically. |
| **Interface checks** | Wi-Fi band readout and warnings, four color modes, QR host/scanner logic and discoverability behavior have automated tests. |

### Open checks

| Remaining work | Details |
|:--|:--|
| **80 MB/s sustained speed** | The best verified single-stream result is 61.15 MB/s. |
| **Two physical Android phones** | Camera scanning and real-world Android-to-Android Wi-Fi behavior have only been verified with emulators and a desktop JVM peer so far. |
| **Wi-Fi Direct coverage** | Test a 1 GB Android → Windows file and sustained 5 GB and 10 GB transfers in both directions. The 2.499 GB reuse result covers Windows → Android only. |
| **Emulator discovery** | Find nearby returned no Android peer over the emulator virtual network's mDNS/NSD. The UI transfer used the saved port-9440 address. Physical Android-to-Android discovery needs a device test. |
| **Production signing** | Android uses a development certificate; Windows binaries are unsigned. |

## Roadmap and acceptance criteria

A result counts as verified only after the destination bytes and receipt have been checked. The targets below describe separate milestones; the best 1 GB result does not establish sustained 10 GB performance.

| Priority | Feature | Acceptance criterion | Status |
|:--|:--|:--|:--|
| P0 | Reverse Wi-Fi Direct | Verify a 1 GB Android → Windows transfer. | 1 KiB verified; 1 GB pending |
| P0 | Updated binaries | Publish matching Windows and Android packages with two-way Direct. | Source available; [0.6.1-dev preview](https://github.com/geek-alt/FastShare/releases/tag/v0.6.1-dev) supports Windows → Android Direct only |
| P0 | Reusable Direct sessions | Revalidate an idle authenticated connection in under 1 s. | Two preselected files in development; idle reuse open |
| P0 | Nearby discovery | Show the intended peer in under 2 s. | Open |
| P0 | Connection setup | Median setup below 5 s for previously associated devices. | No paired-only result yet; [5 GHz comparison](#5-ghz-host-comparison) includes pairing time |
| P0 | First-attempt reliability | At least 99% across a sufficiently large validation set. | 4 of 6 setups succeeded in the matched 5 GHz comparison; no payload failures |
| P0 | Integrity | Verify every completed file and signature and surface failures explicitly. | Four of four deliveries verified in the matched 5 GHz test |
| P1 | Remembered devices | Two or three user interactions with explicit approval. | Shared Wi-Fi: one setup tap per session, then Send and Accept after selection |
| P1 | Direct folders | Verify 1,000 files without a temporary ZIP. | Regular Wi-Fi supports folders |
| P1 | Controlled channel comparison | Measure same-channel and different-channel runs where supported. | Test phone could not host on router channel 120 |
| P1 | Automatic transport selection | Choose the supported path with the lowest estimated completion time. | Windows preview; physical prediction accuracy unmeasured |
| P1 | Physical Android-to-Android | Verify both directions between two physical phones. | Emulator coverage only |
| P1 | Sustained throughput | Sustain 120–125 MB/s of encrypted payload. Measure verified file speed separately. | Open |
| P2 | Production distribution | Sign the APK with a production key and sign the Windows executables. | Development APK certificate; unsigned Windows binaries |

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
