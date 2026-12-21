# Android emulator peer harness

`EmulatorPeer.java` is a disposable test harness used for Android-to-Android validation on two isolated Android emulators. It calls the same production JNI bridge, identity/trust helpers, QR encoder/decoder and receive/send flow as the app, using the emulator's virtual Wi-Fi network.

It is not installed as part of the app and is not included in release APKs. See [docs/VALIDATION.md](../../docs/VALIDATION.md) for the verified test scope.

To run a similar check:

1. Start two AVDs (API 36 x86_64 works) on the same emulator virtual Wi-Fi network and give each a distinct port/ADB serial. Do not use the day-to-day phone for test keys.
2. Build the x86_64 `ftx-jni` library with `cargo ndk -t x86_64 ...`, compile `EmulatorPeer` with the app's Java helper classes and ZXing, and dex it with `d8`.
3. Place the dex and JNI library under `/data/local/tmp/` on both emulators and run `dalvikvm -Djava.library.path=<dir> -cp <dir>/classes.dex com.fastshare.app.EmulatorPeer host|guest <self-ip> <peer-ip> <prefix>`.
4. Drive the host and guest standard-input lines as a controller: `URI ...`, `CODE ...` / `MATCH`, then `READY ...` / `LISTEN` / `SEND`.

Run four rounds after pairing: guest to host (decline), guest to host (accept), host to guest (accept), then guest to host (accept the two-file tree). Match the sender's READY digest against the receiver's RECEIVED digest for each accepted round. The fourth round checks the second file separately and verifies that both descriptors were reopened. Wait for DONE from both peers.

For a physical test peer, compile `FolderTrial.java` with the same helper classes and use the arm64-v8a JNI library on arm64. Run from a fresh private test directory. With no arguments it initializes the test identity and reports its public pin. The receive arguments are `receive PC_PIN PORT DECOY_PIN EXPECTED_BYTES`; the harness accepts only a two-file test tree from PC_PIN with the expected total and first name `Trial/a/sample.bin`. The second file must be `Trial/b/sample.bin`. Return the verified tree with `PC_WIFI_IP PC_PIN PORT`. Compare both SHA-256 values, compare the signed receipt files byte-for-byte, and run offline verification with both expected pins. Remove the test directory after the run. Only use existing authorized routes; no configuration changes or permission grants are needed.

The tree test uses ParcelFileDescriptor with disposable local files. Testing the Android system document picker, provider grants and folder export requires a separate app-level run.
