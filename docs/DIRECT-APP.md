# Wi-Fi Direct in regular FastShare

The preview supports one Windows-to-Android file per approval. Both devices need their usual Wi-Fi connection. Save the FastShare peer on each device. FastShare can request Windows pairing when you choose a nearby phone. A FastShare identity and a Windows Wi-Fi Direct association are separate. No lab, USB supervisor or debug service is required. LAN, USB, folders and any-trusted receiving remain available through their existing controls.

1. Select **Receive → Wi-Fi** on Android 15 or later. Choose the saved PC, tap **Receive via Wi-Fi Direct** and review the request. Grant required permissions locally if desired, then review again. For a 5 GHz-only run, check **Require 5 GHz for this transfer** before selecting **Start receiving**. FastShare creates a temporary group, shows its frequency in MHz and stops if the group leaves 5 GHz. A new temporary group may require fresh OS pairing. Leaving the box unchecked keeps Android’s automatic band selection.
2. On Windows choose **Send → Wi-Fi**, the saved phone and one file. Choose **Send via Wi-Fi Direct**, select the corresponding nearby phone and confirm **Pair and send** or **Send**. Windows and Android may require system confirmation. Join within two minutes. A connection attempt lasts up to 45 seconds. Each side limits its active session to one hour.
3. Check any system pairing prompt and the file offer before accepting. A failed operation requires fresh approval. Do not retry automatically. If cleanup cannot be verified, confirm the previous group is still yours and has no clients before using **Remove idle group**. This command can also end another app's empty owner group. If the phone is missing, verify that it is ready to receive. The saved FastShare key alone cannot restore the OS pairing.

The sender checks the WinRT endpoint pair and Windows route and adapter. The receiver checks the group owner, interface, client and OS-selected source, and compares the authenticated socket peer with the P2P client address when available. If Android omits that field, the receiver requires one stable group member, the pinned TLS peer on the owner subnet, and an unforced OS route back to that peer using the owner address. A VPN-selected source stops the transfer. Android accepts a validated VPN with multiple IPv4 routes when they cover internet destinations, allowing gaps for private addresses, link-local, multicast and limited broadcast. The VPN route list must stay unchanged, and the underlying Wi-Fi must retain its default route. Android 15 introduced the client IP API. Both use the regular FTX pinned TLS, journal and receipt path with explicit source and subnet guards. A background TCP closure alone does not interrupt the regular sender. Windows must continue to report internet access on the original network, readable TCP state, the original access point and unchanged default and VPN routes. The Direct endpoints must use a separate, newly active wireless interface whose index matches the OS route. Mobile counters becoming unavailable or resetting stops the receiver. Phone-wide mobile byte increases are logged and shown as warnings; they cannot identify the app responsible. A cellular default or a Direct source mismatch still stops the operation. These checks do not prove internet liveness. No external probes, hotspot, route or firewall changes are requested. The separate [lab](DIRECT-CONTROL.md) retains its own supervisor and trial ledger.

## Verified regular-app transfers — 23 December 2026

Windows sent single files to a OnePlus 12 running Android 17. The phone used a validated VPN with 69 IPv4 prefixes and local access enabled. The physical Wi-Fi Direct route used the phone's P2P interface and a separate Intel wireless interface on Windows. The live TCP socket connected the two Direct addresses on port 45000. During transfer, internet route lookups still selected the VPNs. No external internet liveness probes were made. USB carried control and verification commands only.

Each row passed a separate Android SHA-256 check against the original manifest and verification of both receipt signatures against the saved identities. The samples started at offset zero. The sender measures progress in decimal MB/s, with preparation and final verification outside the sampled payload window. Times below are seconds.

| File | Sampled bytes | Payload window | MB/s | Prepare | Accept to verified¹ | Engine total | Group start to verified¹ |
|---|---:|---:|---:|---:|---:|---:|---:|
| 100 MB | 99,999,999 | 10.594 | 9.439 | 0.075 | 12.512 | 26.423 | 50.657 |
| 500 MB | 499,122,176 | 55.489 | 8.995 | 0.646 | 58.230 | 66.588 | 91.784 |
| 1 GB | 999,999,999 | 112.621 | 8.879 | 1.306 | 114.575 | 120.644 | 144.682 |

¹ Android app log timestamps, including receiver cleanup. Group start is the app's “Preparing Wi-Fi Direct” message. Engine total is the Windows timer including preparation, TLS, offer review and verification. It excludes group setup. The Windows application changed to a dedicated monitoring thread after the first 500 MB attempt missed a sampling deadline. The 100 MB result predates that scheduling change.

Phone-wide mobile counters increased slightly during setup. These counters cover all apps and do not identify the source. The file socket used the Direct network.

The five attempts yielded three verified files. One 100 MB setup stopped when mobile counters decreased; one 500 MB handshake stopped on a monitoring delay. The combined 500 MB and 1 GB payload windows averaged 8.92 MB/s. At that rate 100 decimal GB would need about 3 hours 7 minutes for payload alone, exceeding the one-hour session limit. This projection awaits 5 GB and 10 GB measurements.

## 5 GHz test — 23 December 2026

The original verified transfers used 2412 MHz. With **Require 5 GHz** selected, Android created a 5240 MHz group, but the saved Windows association did not survive the connection attempt. Fresh in-app pairing succeeded on 5805 MHz and Android verified the PC and route. Windows reported an expired network sample, and Android recorded the PC disconnecting. Neither early attempt yielded a speed measurement. Both temporary groups were removed.

After the Windows monitoring update, the saved pairing failed on 5745 MHz and a second attempt awaited OS approval. Attempt three succeeded on 5200 MHz (channel 40), with an 866.7 Mbps Windows link rate. The Direct socket and phone P2P route were observed during transfer; internet route lookups selected both VPNs. The receiver's independent SHA-256 and the dual-signed receipt matched the original 1,000,000,000-byte file.

- Windows pairing including prompt handling: 21.255 s. Opening the link: 0.202 s. Total setup to readiness: 24.585 s.
- Across 393 samples, the longest setup check was 325 ms. The resulting transfer deadline was 1,335 ms. No check exceeded 325 ms on this run, so the prior 500 ms failure was not reproduced.
- Preparation: 0.513 s. Payload progress: 998,244,352 bytes in 22.749 s (43.881 MB/s). Android approval to verification: 23.891 s. Windows engine total: 29.376 s (34.041 MB/s).
- At this single-file payload rate, 100 decimal GB would take about 38 minutes before overhead. Sustained 5 GB and 10 GB results remain unmeasured.

## Earlier blocked run: OnePlus 12, 2026-12-23

Five regular-app Windows → Android attempts used the 100,000,000-byte file. No successful payload, signed delivery receipt or throughput result was recorded.

1. The PC joined and the engine exited before delivery. The receiver log was no longer available after the session interruption.
2. Android rejected invalid aggregate mobile counters during setup.
3. An authenticated offer reached Android but the client address could not be verified. Windows also reported an expired network sample.
4. Android rejected a non-Direct route to the PC.
5. The phone created the Direct group and recorded the PC joining. A kernel lookup for the regular app UID while the group was active selected the VPN tunnel for the PC. The receiver independently identified the selected source as the active VPN address and stopped before accepting data. Group removal was verified.

The saved Windows association survived. The later successful tests used a policy that routed the Direct peer over the Direct interface. The app does not change policy or retry on another network.

## Windows connection monitoring

Windows WLAN events for the 5805 MHz run showed a failed association after 4,199 ms, then success in 481 ms. These are OS association times. They do not measure FastShare's network checks. In a separate 25-check passive desktop run without a Direct peer, the slowest check took 70 ms.

The Windows app keeps the 45-second pairing and link setup timeout. During setup it checks the original Wi-Fi, VPN, routes and internet profile and requires three consecutive fresh Direct path checks before returning the send request. The transfer monitor freezes its deadline at three times (120 ms cadence + longest successful setup check), capped at 2 seconds. This margin and cap are engineering choices. A slow transfer sample cannot increase the deadline. Elapsed checks detect delays when calls return; they cannot interrupt a blocked OS call.

After disposal, %LOCALAPPDATA%\\FastShare\\direct-monitor.log records milliseconds for completed pairing (pair), opening the device (open), time from creation to readiness (ready), component maxima and the selected deadline. A -1 marks an absent or incomplete phase; deadline=0 means no transfer budget was activated. The log stops growing at approximately 256 KiB.

## Timing

After successful sends with a signed receipt, Windows appends diagnostic rows to `%LOCALAPPDATA%\FastShare\direct-send-times.csv` (best effort). Columns: UTC completion, file bytes, engine seconds, logical MB/s, observed preparation seconds, first progress to engine completion seconds, starting offset, sampled bytes, sampled seconds, sampled MB/s. Missing phase times use -1. Zero sampled rate means insufficient data. Engine time includes hashing, approval and receipt processing, excluding group setup. The progress interval excludes the final commit event; it approximates payload speed. Exclude resumed, skipped and incomplete samples from benchmarks. Independently compare received file hashes and check receipts before reporting delivery.

For a local Android update use `:app:assembleLocalUpdate` only with a matching installed developer certificate. This non-debuggable variant uses main sources and the local Android debug signing key. Never uninstall to bypass a signer mismatch.
