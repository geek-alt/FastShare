# Wi-Fi Direct in regular FastShare

The preview supports one Windows-to-Android file per approval. Both devices need their usual Wi-Fi connection. Save the FastShare peer on each device and pair the phone in Windows first. A FastShare identity and a Windows Wi-Fi Direct association are separate. No lab, USB supervisor or debug service is required. LAN, USB, folders and any-trusted receiving remain available through their existing controls.

1. Select **Receive → Wi-Fi** on Android 15 or later. Choose the saved PC, open **Advanced → Receive via Wi-Fi Direct** and review the request. Grant required permissions locally if desired, then review again. Create the group only when ready.
2. On Windows choose **Send → Wi-Fi**, the saved phone and one file. Open **Advanced → Send via Wi-Fi Direct**, select the correct Windows pairing and confirm. Join within two minutes. A connection attempt lasts up to 45 seconds. Each side limits its active session to one hour.
3. Check any system pairing prompt and the file offer before accepting. A failed operation requires fresh approval. Do not retry automatically. Check the phone settings if group removal cannot be verified.

The sender checks the WinRT endpoint pair and Windows route and adapter. The receiver checks the group owner, interface, client and OS-selected source, and compares the authenticated socket peer with the P2P client address. Android 15 introduced the client IP API. Both use the regular FTX pinned TLS, journal and receipt path with explicit source and subnet guards. Passive checks can stop a run when unrelated TCP connections close or mobile counters change. These checks do not prove internet liveness. No external probes, hotspot, route or firewall changes are requested. The separate [lab](DIRECT-CONTROL.md) retains its own supervisor and trial ledger.

## Timing

After successful sends with a signed receipt, Windows appends diagnostic rows to `%LOCALAPPDATA%\FastShare\direct-send-times.csv` (best effort). Columns: UTC completion, file bytes, engine seconds, logical MB/s, observed preparation seconds, first progress to engine completion seconds, starting offset, sampled bytes, sampled seconds, sampled MB/s. Missing phase times use -1. Zero sampled rate means insufficient data. Engine time includes hashing, approval and receipt processing, excluding group setup. The progress interval excludes the final commit event; it approximates payload speed. Exclude resumed, skipped and incomplete samples from benchmarks. Independently compare received file hashes and check receipts before reporting delivery.

For a local Android update use `:app:assembleLocalUpdate` only with a matching installed developer certificate. This non-debuggable variant uses main sources and the local Android debug signing key. Never uninstall to bypass a signer mismatch.
