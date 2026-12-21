# FastShare 0.6.0 development build

This is a local test build. The published stable and preview releases are unchanged.

## Try a transfer

1. On Windows, extract the ZIP and keep FastShare.exe and ftx.exe together. On Android, install the development APK only on a test device. Installing over a prior version can prevent downgrading without uninstalling and losing app data, including pairings.
2. Pair once and compare the confirmation codes. On the receiver, use the nearby receive shortcut for the saved sender. The listener advertises for up to ten minutes on existing Wi-Fi. Each incoming offer still needs approval.
3. On the sender, choose multiple files or a folder. Use **Send now** for a uniquely named trusted peer with an address, or use the review screen. Windows requires review for recursive folders. Check hidden files before selecting a folder.
4. Accept on the receiver. Android verifies to private storage; use **Save all to folder** to export the selection through the system picker. Export needs additional storage. A failed export can leave partial copies.

## How native folders work

The FTX v1 sender reads each file for SHA-256 before making the offer and reopens it to stream the contents. Keep the selection unchanged until the transfer finishes. No sender-side ZIP copy is required for supported folders or multi-file selections. The receiver verifies each file separately. A failure can leave previously verified files in place.

- The folder walk counts up to 10,000 files and subfolders. Wire paths have up to 32 components, 255 bytes per component and 1,024 bytes in total. Use ZIP for empty directories. Windows rejects links and reparse points in the selected tree. Use a private destination and avoid concurrent edits to either tree.
- Android direct selections require regular, seekable, reopenable documents. Providers may cache data internally. Pick ZIP for virtual documents where supported. Single documents still use private staging. Android may sanitize names or disambiguate duplicate names.
- Windows accepts one named directory with the explicit CLI flag `--folder`. Loose multi-file selections must fit a 28,000-character path budget and have distinct basenames. Choose the containing folder or use ZIP for a larger selection.
- Example: `ftx.exe send --connect HOST:PORT --tls --peer PIN --identity IDENTITY_DIR --folder -- "C:\Photos"`. Substitute the authenticated receiver address, pin and local identity directory.

## Scope of verification

Windows loopback tests covered pinned TLS, decline, repeated acceptance, collision renaming and independent hashes. Two disposable API 36 emulators exercised pairing, decline, bidirectional transfers and a nested two-file transfer using Android file descriptors. The descriptor harness does not exercise third-party storage providers or the system folder export UI.

The Windows executables are unsigned. The APK uses the existing Android development signing key. The listener still targets one trusted peer. Signed offline receipts, the Windows in-process engine and sustained 80 MB/s wireless throughput remain future work.
