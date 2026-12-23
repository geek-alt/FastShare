# Wi-Fi Direct in regular FastShare

The preview supports one Windows-to-Android file per approval. Both devices need their usual Wi-Fi connection. Save the FastShare peer on each device. FastShare can request Windows pairing when you choose a nearby phone. A FastShare identity and a Windows Wi-Fi Direct association are separate. No lab, USB supervisor or debug service is required. LAN, USB, folders and any-trusted receiving remain available through their existing controls.

1. Select **Receive → Wi-Fi** on Android 15 or later. Choose the saved PC, tap **Receive via Wi-Fi Direct** and review the request. Grant required permissions locally if desired, then review again. Create the group only when ready.
2. On Windows choose **Send → Wi-Fi**, the saved phone and one file. Choose **Send via Wi-Fi Direct**, select the corresponding nearby phone and confirm **Pair and send** or **Send**. Windows and Android may require system confirmation. Join within two minutes. A connection attempt lasts up to 45 seconds. Each side limits its active session to one hour.
3. Check any system pairing prompt and the file offer before accepting. A failed operation requires fresh approval. Do not retry automatically. If cleanup cannot be verified, confirm the previous group is still yours and has no clients before using **Remove idle group**. This command can also end another app's empty owner group. If the phone is missing, verify that it is ready to receive. The saved FastShare key alone cannot restore the OS pairing.

The sender checks the WinRT endpoint pair and Windows route and adapter. The receiver checks the group owner, interface, client and OS-selected source, and compares the authenticated socket peer with the P2P client address when available. If Android omits that field, the receiver requires one stable group member, the pinned TLS peer on the owner subnet, and an unforced OS route back to that peer using the owner address. A VPN-selected source stops the transfer. Android accepts a validated VPN with multiple IPv4 routes when they cover internet destinations, allowing gaps for private addresses, link-local, multicast and limited broadcast. The VPN route list must stay unchanged, and the underlying Wi-Fi must retain its default route. Android 15 introduced the client IP API. Both use the regular FTX pinned TLS, journal and receipt path with explicit source and subnet guards. A background TCP closure alone does not interrupt the regular sender. Windows must continue to report internet access on the original network, readable TCP state, the original access point and unchanged default and VPN routes. The Direct endpoints must use a separate, newly active wireless interface whose index matches the OS route. Mobile counters becoming unavailable or resetting stops the receiver. Phone-wide mobile byte increases are logged and shown as warnings; they cannot identify the app responsible. A cellular default or a Direct source mismatch still stops the operation. These checks do not prove internet liveness. No external probes, hotspot, route or firewall changes are requested. The separate [lab](DIRECT-CONTROL.md) retains its own supervisor and trial ledger.

## Physical run: OnePlus 12, 2026-12-23

Five regular-app Windows → Android attempts used the 100,000,000-byte file. No successful payload, signed delivery receipt or throughput result was recorded.

1. The PC joined and the engine exited before delivery. The receiver log was no longer available after the session interruption.
2. Android rejected invalid aggregate mobile counters during setup.
3. An authenticated offer reached Android but the client address could not be verified. Windows also reported an expired network sample.
4. Android rejected a non-Direct route to the PC.
5. The phone created the Direct group and recorded the PC joining. A kernel lookup for the regular app UID while the group was active selected the VPN tunnel for the PC. The receiver independently identified the selected source as the active VPN address and stopped before accepting data. Group removal was verified.

The saved Windows association survived. Testing further requires an environment where the existing policy routes the Direct peer over the Direct interface. The app does not change policy or retry on another network.

## Timing

After successful sends with a signed receipt, Windows appends diagnostic rows to `%LOCALAPPDATA%\FastShare\direct-send-times.csv` (best effort). Columns: UTC completion, file bytes, engine seconds, logical MB/s, observed preparation seconds, first progress to engine completion seconds, starting offset, sampled bytes, sampled seconds, sampled MB/s. Missing phase times use -1. Zero sampled rate means insufficient data. Engine time includes hashing, approval and receipt processing, excluding group setup. The progress interval excludes the final commit event; it approximates payload speed. Exclude resumed, skipped and incomplete samples from benchmarks. Independently compare received file hashes and check receipts before reporting delivery.

For a local Android update use `:app:assembleLocalUpdate` only with a matching installed developer certificate. This non-debuggable variant uses main sources and the local Android debug signing key. Never uninstall to bypass a signer mismatch.
