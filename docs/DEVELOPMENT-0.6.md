# FastShare 0.6.0 development build

[0.6.0-dev](https://github.com/geek-alt/FastShare/releases/tag/v0.6.0-dev) is a prerelease for testing. [0.4.0](https://github.com/geek-alt/FastShare/releases/tag/v0.4.0) remains the latest stable build.

## Try a transfer

1. On Windows, extract the ZIP and keep FastShare.exe, fastshare_engine.dll and ftx.exe together. On Android, install the development APK only on a test device. Installing over a prior version can prevent downgrading without uninstalling and losing app data, including pairings.
2. Pair once and compare the confirmation codes. On the receiver, choose the nearby receive shortcut for any trusted device. The listener advertises for up to ten minutes on existing Wi-Fi. Each incoming offer still needs approval.
3. On the sender, choose multiple files or a folder. Use **Send now** for a uniquely named trusted peer with an address, or use the review screen. Windows requires review for recursive folders. Check hidden files before selecting a folder.
4. Accept on the receiver. Android verifies to private storage; use **Save all to folder** to export the selection through the system picker. Export needs additional storage. A failed export can leave partial copies.

## How native folders work

The FTX v1 sender reads each file for SHA-256 before making the offer and reopens it to stream the contents. Keep the selection unchanged until the transfer finishes. No sender-side ZIP copy is required for supported folders or multi-file selections. The receiver verifies each file separately. A failure can leave previously verified files in place.

- The folder walk counts up to 10,000 files and subfolders. Wire paths have up to 32 components, 255 bytes per component and 1,024 bytes in total. Use ZIP for empty directories. Windows rejects links and reparse points in the selected tree. Use a private destination and avoid concurrent edits to either tree.
- Android direct selections require regular, seekable, reopenable documents. Providers may cache data internally. Pick ZIP for virtual documents where supported. Single documents still use private staging. Android may sanitize names or disambiguate duplicate names.
- Windows accepts one named directory with the explicit CLI flag `--folder`. Loose multi-file selections must fit a 28,000-character path budget and have distinct basenames. Choose the containing folder or use ZIP for a larger selection.
- Example: `ftx.exe send --connect HOST:PORT --tls --peer PIN --identity IDENTITY_DIR --folder -- "C:\Photos"`. Substitute the authenticated receiver address, pin and local identity directory.

## Receiving from trusted devices

Use **Receive from any trusted device · 10 min** on either platform to start a single nearby session. A snapshot of saved public keys is passed to the TLS client-certificate verifier. Discovery cannot add keys. The offer identifies the authenticated peer using the local address book and a short key prefix. Verify the name and key, then accept or decline. Use the existing selected-device receive controls to restrict access further. No listener starts at app launch.

## Independent receipt verification

When both endpoints negotiate `ftx/1+receipt1` and use P-256 identities, they construct the same manifest from verified file outcomes. It includes the random transfer ID, both device certificates, TLS key exchange, original paths, sizes and SHA-256 digests in sorted order. The sender signs that manifest. The receiver verifies the signature and signs the manifest, sender signature and completion statement. The two sides exchange signatures over the existing authenticated connection. The receipt contains filenames and device keys; share it carefully.

Windows: choose **Export signed receipt**. Android: tap the verified status to open the export picker. The CLI writes proofs inside the identity directory under `receipts/`. Export only the .fsreceipt file. Never share the identity directory or any private key.

Get both SHA-256 public-key pins independently from the devices or their original pairing records. Use the actual 64 hexadecimal digits for each key. The first command runs offline on Windows. The second uses a separate Python 3.11+ implementation and the `cryptography` package. Its optional `--file` argument verifies local content even if the file was renamed.

```powershell
.\ftx.exe verify-receipt proof.fsreceipt --sender SENDER_PIN --receiver RECEIVER_PIN
python verify_receipt.py proof.fsreceipt --sender SENDER_PIN --receiver RECEIVER_PIN --file "C:\Photos\photo.jpg"
```

Signatures attest to the device keys and signed contents. They do not prove personal identity, a trusted time, or continued possession. The proof uses original paths; collision suffixes and export locations are local. A skipped file, older peer, unsupported signing identity, interrupted proof exchange or receipt storage failure can leave verified files without a signed receipt. Legacy FTX v1 remains available.

## Windows runtime

Keep the three binaries together. On x64 Windows the adjacent fastshare_engine.dll runs ordinary pinned TLS file transfers on worker threads with progress, consent and cancellation callbacks. The Windows application still uses ftx.exe for pairing, identity, trust, discovery and CLI fallback. Windows Firewall treats the application and CLI as separate executables. FastShare never modifies firewall rules.

## Scope of verification

Windows loopback tests covered pinned TLS, decline, repeated acceptance, collision renaming and independent hashes. Two disposable API 36 emulators exercised pairing, decline, bidirectional transfers and a nested two-file transfer using Android file descriptors. The descriptor harness does not exercise third-party storage providers or the system folder export UI.

The Windows executables are unsigned. The APK uses the existing Android development signing key. The in-process Windows test covered an idle cancellation, a decline and a successful nested transfer with a second trusted key. Both endpoints created identical proofs. The independent Python verifier checked file contents and rejected tampering.

On a OnePlus 12, a disposable JNI harness and the Windows engine transferred a generated 512 MiB folder over the existing 5 GHz Wi-Fi connection. Independent hashes and both signatures matched in both directions. Acceptance-to-completion throughput was 54.08 MB/s PC to phone and 46.80 MB/s phone to PC. An earlier return attempt did not connect; the listener was stopped before the successful repeat. For a separate concurrency experiment, each worker used a fresh identity, listener, journal and nested test folder. Timing includes pre-hashing and starts at the first sender command, ending when the last sender exits. The table shows total payload divided by elapsed time. The app still sends one stream per transfer.

| Simultaneous PC → phone sends | Payload per worker | Aggregate MB/s |
| ---: | ---: | ---: |
| 1 | 512 MiB | 51.39 |
| 2 | 512 MiB | 60.24 |
| 3 | 384 MiB | 65.34 |
| 4 | 256 MiB | 63.68 |

These are single observations with different workloads. None reached the sustained 80 MB/s target.

A disposable test APK exercised the production document planner against a real Android DocumentsProvider fixture on the phone, including repeated opens, duplicate leaf names, changed sizes and missing documents. The installed FastShare app and pairing were left intact. The vendor picker, third-party cloud providers and the full physical GUI flow remain unverified.
