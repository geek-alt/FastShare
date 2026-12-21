# FastShare 0.5.0 preview

Distribution is through GitHub. No store account, cloud relay, update service or background internet check is required. The source and preview use [MITNC-1.0](../LICENSE). The previous [0.4.0 release](https://github.com/geek-alt/FastShare/releases/tag/v0.4.0) retains its original terms.

## Sharing

- On Android choose files, a folder or text. You can also share one or several files or text from another app. Text is editable before preparation.
- On Windows choose or drop local files. For a folder, use **Folder as ZIP**. **Paste text** reads the clipboard only when pressed and asks before preparing the note.
- Multiple files or a folder become one ZIP on the sender. Review the selection before including a folder: it can include hidden files. Android uses the document provider's visible contents and sanitizes names. Windows rejects reparse points during bundling. Duplicate names may receive a numeric prefix. Each archive has a limit of 10,000 entries and 32 directory levels. Allow at least the size of the selection in free space. Windows uses a temporary folder and removes the bundle on replacement, removal or normal exit; a crash may leave a temporary copy. Android uses app-private staging.
- The receiver accepts or declines **one archive**, verifies the archive and can extract it separately. Review archive contents before opening. Text is a UTF-8 file named Note.txt. Receiving never writes to the clipboard.
- A receipt for one saved file records local completion time, file and size, SHA-256, the pinned peer fingerprint and TLS exchange. These are local records, unsigned and editable. A ZIP receipt covers the archive. Share receipts only if you intend to reveal the filename, hash and device fingerprint.

## Security and compatibility

The default build uses rustls and AWS-LC for TLS 1.3, both for pairing and for file transfers. Peer trust still requires explicit pairing and mutual public-key pins. Discovery supplies addresses only. The default prefers hybrid X25519MLKEM768 and can negotiate classical key exchange with older peers. Check the actual receipt before making any claim about a session. The hybrid exchange addresses confidentiality against future decryption of recorded sessions. Default device signatures remain ECDSA P-256. SHA-256 still checks file integrity. FTX v1 and its checkpoint format are unchanged.

For controlled deployments, use the same Cargo features on the Windows CLI and Android JNI builds:

| Feature | Behavior |
|---|---|
| Default | New P-256 identities, existing identities retained, legacy exchange allowed. |
| `require-hybrid` | Allow only X25519MLKEM768. Peers lacking this group cannot pair or transfer. |
| `pq-identity` | Require hybrid exchange and generate ML-DSA-65 identities for fresh identity directories. Existing keys are preserved. |

The optional identity build does not migrate existing keys or require the peer to sign with ML-DSA. A changed identity needs fresh pairing and matching-code confirmation. Keep old identities and trust stores separate when testing. A missing half of an identity causes an error instead of re-keying the device. Never copy a private key to the other peer.

See [Rustls defaults](https://docs.rs/rustls/0.23.46/rustls/manual/_05_defaults/index.html), [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

## Reproduce

Use the [normal build instructions](../README.md#build-from-source). Fetch dependencies before offline builds. AWS-LC requires a native C toolchain and CMake. Test both profiles with:

```powershell
cargo test --locked --workspace
cargo test --locked -p ftx-transport --features require-hybrid
cargo test --locked -p ftx-transport --features pq-identity
```

## Preview validation

- 286 Rust workspace tests passed. The transport suite also passed separately with each optional feature. Tests cover negotiated groups, legacy fallback, strict rejection, ML-DSA handshake, wrong pins and incomplete identity files.
- 87 Windows tests passed, including ZIP contents, duplicate names, text staging, cleanup, receipt parsing and WPF layout checks.
- Android JVM: 273 passed, 3 skipped. Release lint reported 0 errors and 31 warnings. APK signature and 16 KiB alignment verified, with arm64-v8a and x86_64 JNI.
- Two disposable API 36 emulators ran the native peer harness. QR encode/decode and matching codes established trust. One declined offer wrote no file. Accepted transfers of 4,194,318 and 4,194,319 bytes in opposite directions matched independent SHA-256 checks and the X25519MLKEM768 receipt on each side.
- The APK launched on both emulators. The Android UI staged a text share as a seven-byte note and two documents as a ZIP without sending. The folder picker opened; the OS folder access prompt was outside the test. The complete new UI flow has not been tested end to end on physical devices.
- The published 0.4.0 Windows engine and the preview exchanged a generated ZIP in both directions over loopback with existing 0.4.0 pins, explicit approval and matching independent hashes. Both mixed-version runs negotiated X25519. Preview-to-preview negotiated X25519MLKEM768.

## Choosing a sharing tool

FastShare targets repeated transfers between known Android and Windows devices. Pair once, approve each transfer, and compare the receiver's receipt with the sender's. [LocalSend](https://github.com/localsend/localsend) covers more operating systems and supports ad hoc sharing. Its [protocol](https://github.com/localsend/protocol) also supports SHA-256. FastShare's earlier [measurements](VALIDATION.md) apply to the builds tested there.

A fair speed comparison needs the same physical pair, Wi-Fi association, file, direction and timing boundaries. Alternate the order across at least five runs per direction. Record preparation separately, time acceptance through receiver completion, independently hash each saved file, and report decimal MB/s, median and range, including failures. No matched LocalSend result or sustained 80 MB/s result is available yet.
