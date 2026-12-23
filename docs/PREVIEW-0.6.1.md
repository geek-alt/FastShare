# FastShare 0.6.1-dev

This is a testing release. [Download the APK, Windows x64 ZIP and checksums from GitHub](https://github.com/geek-alt/FastShare/releases/tag/v0.6.1-dev). Stable 0.4.0 remains available.

## Install

- Windows 10/11 x64: extract the entire ZIP. Keep `FastShare.exe`, `fastshare_engine.dll` and `ftx.exe` together. The Windows files are unsigned. The `ftx.exe verify-receipt` command and `verify_receipt.py` can check exported receipts offline with both independently known fingerprints.
- Android 8 or newer: the APK includes arm64-v8a and x86_64. The Direct receiver requires Android 15 or newer. This non-debuggable preview uses the same development signing certificate as the published 0.6.0-dev APK, with versionCode 12. If Android refuses an update, stop and check signing compatibility. Uninstalling or clearing data removes saved identities and pairings. Downgrades may be blocked.
- Check `SHA256SUMS.txt` against the downloaded assets. In PowerShell, use `Get-FileHash .\FastShare-Windows-0.6.1-dev.zip -Algorithm SHA256` and the same command with the APK name.

## Choose a connection

1. Pair the phone and PC in FastShare using the QR code and matching confirmation code. Keep both devices on their usual Wi-Fi.
2. On Windows choose **Send → Wi-Fi**, select the file and saved phone, then click **Choose fastest**. Review the estimates. Untick **Include Wi-Fi Direct** if the phone lacks the required mode or cannot host a 5 GHz group.
3. For **Local Wi-Fi**, start **Receive nearby** or **Receive privately** on the phone. Check that the PC has a current address for the phone. For **Wi-Fi Direct**, select the PC on Android, tap **Receive via Wi-Fi Direct**, require 5 GHz and start receiving. Within two minutes, review Direct on Windows, select the correct nearby phone and confirm any system pairing prompts on both devices.
4. Check the recipient, file and route before sending. Accept the expected offer on the phone. Wait for verification. A fresh confirmation is required to try another route.

Direct currently supports one file from Windows to Android, between 1 byte and 100 decimal GB. The active session expires after one hour. A saved FastShare key and a Windows Direct association are separate. A temporary group can require fresh OS pairing. Direct stops if the peer route or network checks fail. It does not change VPN settings, router channels or firewall rules. A strict channel request can be unavailable even on devices with excellent ordinary Wi-Fi. See [the Direct guide](https://github.com/geek-alt/FastShare/blob/v0.6.1-dev/docs/DIRECT-APP.md).

## What the estimates mean

Windows adds estimated setup time to file size divided by effective speed. Local Wi-Fi wins ties. A valid private receiver address and valid local settings are required for automatic LAN selection. Direct estimates assume a compatible phone and 5 GHz connection. The app excludes Direct for a known 2.4 GHz-only Windows adapter, incompatible file size, an estimated duration of an hour or more, or when excluded by the user. Folders and multiple files go to ordinary Wi-Fi review. An estimate never authenticates a device or tests its reachability. Discovery and route verification happen in the regular approved workflow. The selector is unavailable in USB, offline and receive modes.

| Starting assumptions | Setup | Effective speed |
|---|---:|---:|
| Local Wi-Fi | 1 s | 50 MB/s, or 9 MB/s on identified 2.4 GHz Wi-Fi |
| Wi-Fi Direct | 17 s | 58 MB/s |

These are initial estimates, not guaranteed rates. Windows learns separately for each saved fingerprint and route. Setup includes application start of the send through TLS authentication, plus Direct discovery and connection time when applicable. File processing includes preparation and the interval from initial zero-byte progress through verified completion. The wait from the offer to initial progress is excluded. Device pairing dialogs during connection can increase setup time.

Only successful, full single-file Wi-Fi sends of at least 1 decimal MB with a signed receipt are eligible. Partial resumes, skipped files, missing timing events and failed sends are ignored. Windows uses separate medians for setup and speed from the latest seven eligible observations per route in the past 30 days. History follows the phone across Wi-Fi networks; a change of network or band can reduce prediction accuracy.

`%LOCALAPPDATA%\FastShare\route-*.csv` stores timestamps, setup seconds and rates. File names use a hash of the phone fingerprint and a route label. No filenames or network addresses are in these history rows. Forgetting the device removes its history on a best-effort basis. To reset all estimates, close FastShare and remove only `route-*.csv` from that directory. The optional diagnostic logs described in the Direct guide are separate.

## Evidence

Previous physical 1 GB Windows-to-OnePlus 12 tests verified up to 59.22 MB/s during payload and 43.28 MB/s including preparation, approval and verification, excluding connection setup. The selector has automated coverage; its prediction accuracy has not been measured on a new set of physical transfers. Same-channel throughput, reverse Direct, session reuse and sustained 80 MB/s remain open.
