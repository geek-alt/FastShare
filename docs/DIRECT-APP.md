# Wi-Fi Direct in regular FastShare

> **Current source build:** Use [Wi-Fi Direct in either direction](../README.md#wi-fi-direct-in-both-directions). Android hosts the group. When Windows receives, it listens on its verified Direct address and accepts only the phone's Direct IP. The PC sends a short unicast readiness message to the phone on UDP port 45000 for devices where Android omits the client address. This message contains no filenames, keys or file data. The transfer still requires a matching route, pinned mutual TLS and explicit approval. The steps below describe the older single-file preview. For two separately approved files, see [reuse one Direct connection](../README.md#send-two-files-over-one-direct-connection-development-builds).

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

## Direct TCP and channel comparison — 23 December 2026

All three 1,000,000,000-byte transfers from the regular Windows sender to the OnePlus 12 started at zero, used distinct file names and passed both a separate destination SHA-256 check and dual-signature receipt verification. The router stayed on 5600 MHz (channel 120). These are single runs; the buffer comparison also changed radio channel.

| Acknowledgements | Socket buffers | Direct MHz | Payload MB/s | Payload window (s) | ACK wait (s) | Engine total (s) | Engine MB/s |
|---|---|---:|---:|---:|---:|---:|---:|
| Batch | Fixed | 5200 | 45.474 | 21.952 | 2.666 | 28.984 | 34.502 |
| Rolling | Fixed | 5200 | 52.904 | 18.790 | 0.244 | 26.233 | 38.120 |
| Rolling | OS-managed | 5805 | 59.223 | 16.785 | 0.087 | 23.107 | 43.276 |

The Windows progress windows cover 998,244,352 bytes for batch and 994,050,048 bytes for rolling. Setup is separate from the engine total. For the fastest run, Windows setup took 16.562 s and Android approval to verification took 17.959 s. Direct routes, the active socket and the VPN internet routes were checked locally.

At 5200 MHz, rolling ACKs improved the measured rate by 16.3%. TCP_INFO v1 reported the sender was limited by the receiver window for 18.793 of 18.842 sampled seconds on the fixed-buffer rolling run. On the OS-managed run this fell to 4.570 of 16.762 s, with 11.009 s congestion-window limited. Median advertised send window grew from 785,408 to 3,480,064 bytes. These intervals use the first and last samples with over 1 MB sent. The counters indicate transport limits; they cannot quantify radio time-sharing.

**Channel constraint:** Android rejected a strict 5600 MHz group request. Its usable Direct group-owner list for 5 GHz was 5180, 5200, 5220, 5240, 5745, 5765, 5785 and 5805 MHz. No same-channel payload comparison was possible. The phone listed 6 GHz frequencies but the active Windows configuration exposed only 2.4 and 5 GHz. Android 17 returned null client radio details in all three sessions, so spatial streams and bandwidth remain unknown. Three additional attempts encountered stale Windows pairing before fresh pairing succeeded.

### Defaults and diagnostics

Regular Direct sends use `--direct-stream` with the existing pinned TLS subnet guard. The sender consumes validated ACKs individually at the 16-frame limit and drains all outstanding ACKs before finishing. Both ends leave socket buffer sizing to the operating system. Ordinary LAN, USB and hotspot sends retain their previous defaults. The physical comparison used the test controls; the subsequent default wiring was checked by automated tests.

For a diagnostic run, enable **Log local transfer timings** on Android and set `FASTSHARE_MEASURE_SEND=1` for the Windows process. Android logs the usable group-owner frequencies and, when available, client standard, width and spatial streams. Windows adds a local `*.tcp.csv` beside the JSON Lines measurement, sampling the transfer socket every 200 ms. For the fixed-buffer control, clear **Use system TCP buffers for this test** and set `FASTSHARE_OS_BUFFERS=0` on Windows. Set `FTX_ROLLING_ACK=0` for the batch control. Avoid persistent environment changes.

The strict channel option checks the current 5 GHz group-owner list first. An unavailable channel stops setup. If the list cannot be queried, Android decides whether it can honor the exact request. No router change or automatic band switch is performed.

## Wi-Fi 7 adapter setting and Direct bottleneck test — 23 December 2026

Windows 11, Intel BE201 and OnePlus 12, Android 17. Both runs used the regular applications, one identical decimal 1 GB file under distinct names, pinned TLS, a fresh destination, automatic 5 GHz channel selection and the same concurrent internet connections. The second run enabled stage instrumentation. Each destination passed an independent SHA-256 comparison and both receipt signatures verified. The Windows setting is an adapter capability preference; it does not force the Direct peer to negotiate that standard.

| Windows mode | Windows Direct PHY | Direct frequency | Sampled bytes | Window | Payload | Engine total |
|---|---|---:|---:|---:|---:|---:|
| 802.11ac | 802.11ac | 5200 MHz | 998,244,352 | 22.749 s | 43.881 MB/s | 29.376 s |
| 802.11be | 802.11ax | 5220 MHz | 998,244,352 | 21.848 s | 45.690 MB/s | 28.252 s |

The difference was 4.1% across two single runs on different channels. It does not isolate a causal effect. Engine time includes approval and verification; the second run also took 10.933 s for Windows setup. The Windows adapter reported 1.2 Gbps at offer time and 961 Mbps transmit during payload. The infrastructure connection used 802.11be on channel 120 (5600 MHz). Both internet route lookups still selected the VPNs. The file socket used the Direct endpoints, and the phone's P2P receive counter rose by about 1.038 GB.

### What the timings show

| Stage | Elapsed time in the second run |
|---|---:|
| Windows preparation | 0.530 s |
| Windows source reads / frame encoding | 0.212 / 0.275 s |
| Windows encrypted stream write and flush | 18.739 s |
| Windows FTX acknowledgement wait | 2.539 s |
| Android encrypted stream reads | 21.911 s |
| Android BLAKE3 / SHA-256 | 2.912 / 1.050 s |
| Android file writes / 16 flushes | 0.802 / 0.520 s |
| Android journal commits / writer queue wait | 0.062 / 0.039 s |

These are overlapping wall-clock counters across workers and devices. Do not sum them. The writer queue peaked at one chunk. Most sender time was inside stream writes and FTX acknowledgement waits. The Android writer rarely blocked the reader. Windows TCPv4 counters increased by 689,124 segments sent and eight retransmissions across the sampled interval. Those counters cover all connections and cannot measure Wi-Fi link-layer retries. The FTX acknowledgement timer is distinct from TCP acknowledgements.

An independent in-memory TLS 1.3 record check with the pinned FastShare rustls configuration processed 65,536 records of 16 KiB using AES-256-GCM. Windows encryption reached 2,551 MB/s; Android decryption reached 2,465 MB/s. These are local CPU measurements with no sockets. They make raw encryption an unlikely primary bottleneck. They do not measure scheduling or socket costs under load.

**Remaining uncertainty:** the radio and transport path is the leading suspect. Windows and Android did not expose a confirmed Direct channel width in the captured events. The link rates are consistent with a two-stream 80 MHz link, but other combinations are possible. Android rejected the separate request to host on the existing 5600 MHz station channel with generic error 0. The regular Wi-Fi channel and router were left unchanged. This prevents a controlled comparison of same-channel versus different-channel concurrency. Neither the share of airtime lost to concurrency nor the exact contribution of TCP flow control is established. The 80 MB/s target remains unverified.

### Reproducing the diagnostics

- Android: select **Require 5 GHz for this transfer** and **Log local transfer timings** in the regular receive review. Read the `FastShareTiming` Android log tag after the attempt. Durations are nanoseconds. **Require current 5 GHz Wi-Fi channel** additionally requests the connected station's frequency and stops if the channel changes. Some devices or regulatory domains reject that request.
- Windows: launch FastShare with `FASTSHARE_MEASURE_SEND=1` in its process environment. Guarded Direct and Offline Wi-Fi sends then write a unique `send-stages-*.jsonl` beside the send journal. The diagnostic includes local endpoint addresses. Keep raw logs private. Normal launches leave this off.
- CPU only: `cargo run --locked --release -p ftx-transport --features require-hybrid --example tls_records`. For Android, build the same example with `cargo ndk -t arm64-v8a build --locked --release -p ftx-transport --features require-hybrid --example tls_records` and run the resulting executable locally on the phone. The example uses ephemeral identities and checks every decrypted record.

## Windows connection monitoring

Windows WLAN events for the 5805 MHz run showed a failed association after 4,199 ms, then success in 481 ms. These are OS association times. They do not measure FastShare's network checks. In a separate 25-check passive desktop run without a Direct peer, the slowest check took 70 ms.

The Windows app keeps the 45-second pairing and link setup timeout. During setup it checks the original Wi-Fi, VPN, routes and internet profile and requires three consecutive fresh Direct path checks before returning the send request. The transfer monitor freezes its deadline at three times (120 ms cadence + longest successful setup check), capped at 2 seconds. This margin and cap are engineering choices. A slow transfer sample cannot increase the deadline. Elapsed checks detect delays when calls return; they cannot interrupt a blocked OS call.

After disposal, %LOCALAPPDATA%\\FastShare\\direct-monitor.log records milliseconds for completed pairing (pair), opening the device (open), time from creation to readiness (ready), component maxima and the selected deadline. A -1 marks an absent or incomplete phase; deadline=0 means no transfer budget was activated. The log stops growing at approximately 256 KiB.

## Timing

After successful sends with a signed receipt, Windows appends diagnostic rows to `%LOCALAPPDATA%\FastShare\direct-send-times.csv` (best effort). Columns: UTC completion, file bytes, engine seconds, logical MB/s, observed preparation seconds, first progress to engine completion seconds, starting offset, sampled bytes, sampled seconds, sampled MB/s. Missing phase times use -1. Zero sampled rate means insufficient data. Engine time includes hashing, approval and receipt processing, excluding group setup. The progress interval excludes the final commit event; it approximates payload speed. Exclude resumed, skipped and incomplete samples from benchmarks. Independently compare received file hashes and check receipts before reporting delivery.

For a local Android update use `:app:assembleLocalUpdate` only with a matching installed developer certificate. This non-debuggable variant uses main sources and the local Android debug signing key. Never uninstall to bypass a signer mismatch.
