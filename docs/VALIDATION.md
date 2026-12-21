# Validation — FastShare 0.4.0

This file summarizes what was verified for the 0.4.0 source and release artifacts, and what was not. Numbers refer to decimal MB/s (1 MB = 1,000,000 bytes).

## Automated test runs

| Suite | Result |
|---|---:|
| Rust workspace (`cargo test --locked --offline --workspace`) | 284 passed, 0 failed |
| Windows WPF/integration (`apps/windows/run-tests.ps1`, offline, clean source) | 85 passed, 0 failed |
| Android JVM (`gradlew --offline --rerun-tasks :app:testDebugUnitTest`) | 271 passed, 3 skipped, 0 failed |
| Android release lint | 0 errors, 31 warnings |
| Android release build | Built from clean source and signed for release; 16 KiB aligned |

Skipped Android tests are intentional environment/CPU-specific checks, not failures. Rust tests include protocol/conformance, pairing, transport, storage, CLI, JNI contract tests and core transfer tests. Android tests include pairing invitation parsing, QR module layout, host result parsing, network selector, device memory, nearby search/discovery policy, color-blind palettes and contrast, Wi-Fi band observations, transfer progress/stall behavior, and offline-mode policy. Windows tests cover UI states, pairing confirmation, saved-phone restore, receive-nearby consent, file-chooser flow, color modes, band guidance, rate display and WPF runtime smoke tests.

## Real-device checks performed on the development hardware

Development hardware: OnePlus 12 (Android 17, CPH2581) and a Windows 11 x64 PC with Intel Wi-Fi 7 BE201, on the existing 5 GHz Wi-Fi network.

- **Verified file round trips:** The Windows app and Android app exchanged files with independent SHA-256 verification in both directions. A generated 134,217,729-byte file was accepted on the phone and saved to Downloads; a returned file matched the original hash. A native-engine round trip of 8,388,617 bytes also passed both directions.
- **Remembered device:** Pairing persisted across app restarts. A sole saved device is restored and selected automatically; the Android 0.4.0 UI was verified to retain the saved device after installation and after emulator reboot.
- **Nearby discovery:** Scoped mDNS discovery was verified in both directions on the real Wi-Fi LAN; a saved peer was promoted to ready, and the temporary advertisements/visibility were turned off afterwards. The Windows subnet-mask validation bug (valid netmasks rejected as host addresses) was fixed and retested in the installed app.
- **Wi-Fi bands:** 5 GHz / channel 120 was active; 6 GHz was not enabled on the PC adapter and no 6 GHz AP was advertised in cached scan results. Android reported active 5 GHz at 5600 MHz and hardware support for 2.4/5/6 GHz plus Wi-Fi + hotspot. The Windows adapter reported 5 GHz group-owner support and no 6 GHz group-owner support.
- **Speed:** Native wireless trials (1 GB random payload, pinned TLS, independent hashes) on the existing Wi-Fi measured 51.61 MB/s PC→phone and 56.84 MB/s phone→PC in first baseline trials, and 53.38 / 52.37 MB/s after restoring the original Wi-Fi 5 adapter mode. Earlier full-engine checks ranged roughly 50–61 MB/s; controlled transport-only runs reached 70–73 MB/s. **The 80 MB/s target was not reached.**
- **Wi-Fi 7 experiment:** With explicit user approval, only the Intel BE201 wireless mode was temporarily changed from 802.11ac to 802.11be. It connected and retained internet but measured slower (about 40 MB/s PC→phone and 16–26 MB/s phone→PC over four rounds). The original 802.11ac mode was restored and internet was confirmed. 6 GHz and all other adapter/network settings were left unchanged.

## Android-to-Android checks

### Two Android emulators (native engine integration)

Two freshly created, isolated Android 16 (API 36) x86_64 emulators ran on the same virtual Wi-Fi subnet (`10.0.2.16/24` and `10.0.2.17/24`), using a separate ADB server and fresh test keys. The production Java JNI bridge and identity/trust helper classes, compiled as a disposable test dex with the production native JNI library and ZXing, were driven by `tools/emulator/EmulatorPeer.java`.

Verified in that run:

- One emulator hosted a 90-second QR invitation on its Wi-Fi address; the other decoded the rendered QR pixels through the same `QrLuminanceDecoder` used for camera frames.
- Both devices displayed the same short confirmation code; each confirmed the match; both pins were persisted and reloaded by name.
- A deliberately declined file offer produced no received file and no saved output.
- A 4,194,317-byte file transferred guest→host and a 4,194,318-byte file transferred host→guest. Both directions passed SHA-256 checks, including an independent shell `sha256sum` of the written files on the emulator.
- Single-use replay, pending cancellation, overlapping-host rejection, and idle-connection deadline were also covered by the separate desktop/JNI harness in `tools/phone_peers`.

### Installed app UI on the two emulators

The signed release APK (0.4.0) was installed on both emulators:

- **Pairing UI:** Phone A opened **Pair device → Show my QR code**; its secure dialog showed the one-time QR and countdown. Phone B opened **Pair device → Enter invitation**, entered the invitation text (decoded from the host emulator's display by the same QR camera-frame decoder; screenshot protection was left on), reviewed the device summary, and joined. Both dialogs displayed matching confirmation code and both confirmed. Each app saved and selected the other device. After closing and relaunching the emulators, both apps still showed the saved device as **Saved · Selected**.
- **UI transfer:** With the updated build installed (and both apps cleared of prior test state), the same pairing flow was repeated. Phone B selected the generated **8,388,731-byte** file through the system document picker; the app showed **8.0 MiB** prepared. Phone A opened **Receive → Receive nearby** and listened on port 9440. B opened the review dialog and tapped **Send now**. A showed the incoming-offer dialog and an explicit **Accept** control; after accepting, A displayed `transfer complete — tap Save a copy to keep the received file.` and B displayed `transfer complete — the receiver confirmed the file.` A tapped **Save a copy…**, saved to Downloads, and an independent `sha256sum` on A matched the original host file: `db355be5e16f4fbb546070bf1808537e031014c875d881a69fe7d5dcf623a111` (8,388,731 bytes). The apps also showed `Copy saved — nothing was shared automatically.`
- **Emulator discovery caveat:** On the emulator virtual network, **Find nearby** completed its 8-second search but returned no Android peer over NsdManager multicast/mDNS. The UI transfer used the saved peer address from pairing (port 9440 after the join-address fix). LAN mDNS discovery was verified earlier between the physical OnePlus and Windows PC; physical Android-to-Android NSD/mDNS discovery remains to be tested on retail phones.
- **Open issues found and fixed during this UI test:** (1) the Android join flow previously saved the ephemeral QR-listener port as the peer address, so a first repeat send was refused until discovery refreshed it; it now saves the standard receive port 9440. (2) TransferGuardService could be stopped before its first `startForeground()` call when a connection failed immediately, crashing the app with `ForegroundServiceDidNotStartInTimeException`; the guard is now a tested state machine that lets the service stop itself safely. After rebuilding and reinstalling, the UI pair and transfer above passed.

The UI test used a host-side emulator framebuffer capture to obtain the QR for automation; `FLAG_SECURE` correctly keeps normal Android screenshots black. The phone's camera-scanning path itself was not exercised between two physical phones.

## Release artifact verification

- Source built from a clean checkout copy of the repository with Cargo path remapping so Windows/native release binaries contain no developer build-directory names.
- Android APK: package `com.fastshare.app`, versionName `0.4.0`, versionCode 9, minSdk 26, targetSdk 37, non-debuggable, signed with the existing local development certificate (SHA-256 `3f0578b3837cd9a2ebe8fdddbb3fd5f7605a54c6fff3e9abbbeba5d256e68f1f`, matching the previously installed 0.4.0 test build for update continuity). Both JNI ABIs are 16 KiB page-aligned and match the stripped clean JNI builds. APK SHA-256: `01459C3CF5A5B9C705C32B4BC3B7F2046600FED337751BD15ECE3DCE99F967BE`. The final APK includes two fixes found during the emulator UI run: the joining side now saves the normal receive port (9440) instead of the temporary QR-listener port, and TransferGuardService uses a start/stop state machine so a fast connection failure cannot call stopService before startForeground. Both fixes have regression tests.
- Windows build: clean `FastShare.exe` (SHA-256 `A0F88F67594263AB6FC4A1B869B09482223E2810A9BC356E2FE27CE0D39451C4`) and clean `ftx.exe` (SHA-256 `50DF44F4526CF2D1CF809F944D31F1317CE7B12D1669E3F4A4ACD4E5D0E5A2D7`). The packaged engine matches the clean CLI build. Binary string checks found no developer profile paths, keys or tokens.
- ZIP/APK entries and SHA-256 checksums are verified after packaging. See `SHA256SUMS.txt` attached to the release.

## Not verified / limitations

- No sustained **80 MB/s** verified transfer; no concurrent Wi-Fi Direct transport; no direct link along a second radio while keeping Wi-Fi/internet active.
- No physical Android-to-Android camera-scan test on two retail phones. Emulator and native integration passes cover the protocol and app logic; physical camera autofocus, Wi-Fi isolation and vendor-specific power behavior remain untested.
- Windows binaries are unsigned; Android is signed with a development certificate, not a Play Store key.
- 2.4 GHz warning variants were tested with synthetic metadata; physical 2.4 GHz and real 6 GHz connections were not available for end-to-end throughput testing. Real 6 GHz group-owner support on Windows is not exposed by the current adapter.
