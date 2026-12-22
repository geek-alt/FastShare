# Concurrent Wi-Fi Direct: diagnostic transport

The intended topology keeps both station links and their existing VPN policies active while a separate Wi-Fi Direct group carries local data. The application offers readiness checks. The direct data path is still experimental.

The Rust benchmark library exposes `direct::Trial::run` for one Windows client and one Android listener, independent of group ownership. Supply temporary identities, pins exchanged through an authenticated channel, and platform-verified private IPv4 endpoints. The transport binds its local address, checks the connected pair, uses mutual TLS, verifies 65,536 synthetic bytes each way and compares SHA-256 transcripts. There is no alternate route retry. A transcript alone cannot establish the radio path.

Before using a radio, the platform supervisor must validate explicit consent, paired peers and continuous preservation through formation, transfer and teardown. Only after independent membership and route checks may it supply a Lease, with observations on a common monotonic clock. Both sequence numbers must advance. Gaps of 500 ms, changes of route or session, preservation failures and cancellation invalidate the attempt. The caller must revoke on monitor failure, reserve 131,072 bytes once per attempt in the shared configuration ledger (10,000,000 bytes maximum including retries across both directions), and verify interface counters and cleanup. The Python supervisor controls the radio lifecycle and ledger for app file sessions. The synthetic Rust trial above is a separate diagnostic.

## Send a selected file between Windows and Android

This experimental path uses the Windows lab, the separate `com.fastshare.app.directlab` debug APK and a USB supervisor. Either device can send. USB carries session control, evidence and file metadata. File contents use the guarded FTX socket. The ordinary **Send** and **Receive** screens still use the existing LAN.

The default group owner is Android (B1-C). For the experimental Windows group owner path (B1-D), pass `-WindowsGo` to `tools/start-direct-lab.ps1`. Find the Windows PC in Android’s discovered peer list. Enter the PC’s P2P address in the desktop dialog, confirm the saved pairing, then select that same peer on Android when the join request arrives. Cancel if either identity is unavailable. The launcher binds the role to the radio lease, consent, and ledger configuration. Each run needs fresh approvals. Hardware interoperability and concurrent internet access still need verification.

1. Use the same build of both apps and the supervisor. Keep the existing paired Windows association and the authorized USB connection. Leave normal Wi-Fi, VPN, routing and security settings in place.
2. On the sender, choose one file in the Direct lab. Windows can also package a folder or several files as a bounded ZIP. Android receives that archive as one file. The app stages a private snapshot so the bytes cannot change when the original document is edited. B1-C accepts selected files from 1 through 100,000,000,000 bytes (100 decimal GB) per file in either direction. Each reservation remains charged and one-shot. B1-D still shares a 10,000,000-byte cumulative allowance across directions and retries. The lab accepts portable ASCII basenames up to 120 characters, with letters, digits, spaces, dots, underscores or hyphens. Start with a letter or digit and avoid trailing spaces or dots. Windows device names and `direct-test.bin` are reserved.
3. On Windows, arm **Advanced → Direct lab**. Choose the saved OS pairing, check the direction and review the exact name, size and SHA-256. Review the connection, file and internet-check permissions separately. No app accepts an incoming transfer automatically.
4. Keep the Windows lab armed and the Android lab's ongoing foreground service running through qualification, connection and teardown; neither UI needs to stay in front. Review the radio session on the phone and the transfer on both devices. Accept only the expected incoming offer. Wait for the supervisor to report verified cleanup before opening a file picker to save the received copy. Keep the signed receipt for independent verification.
5. Check the supervisor result. A local completion message alone cannot establish that the Direct interfaces carried the payload or that cleanup succeeded.

### Lab activity and lifetime

The current lab does not require either app UI to remain focused or visible.

- **Windows:** **Arm Direct lab** is an explicit user action and is not persisted across app starts. While armed, the background worker publishes `%LOCALAPPDATA%\FastShare\direct-bridge\worker.json` with exactly `version`, `pid`, `seq`, `tick_ms` and `armed`: `version` is `1`, `pid` identifies the lab process, `seq` advances on each worker tick, `tick_ms` is fresh, and `armed` is `true` only while the user has armed the lab. The supervisor binds to that live heartbeat and exact process; changing window focus does not disarm the lab.
- **Android:** the user starts the lab, which runs in an ongoing foreground service with a notification. Its active state is a boolean independent of whether the Activity or screen is visible; backgrounding the Activity does not end an active lab session. Stopping the lab or its service, guard loss or the user's cancel ends it.

The UI still performs the local reviews: the user confirms the saved pairing and session, and the receiver reviews the actual offered file before accepting or declining. Remote requests still cannot perform those approvals or choose a path. Guard lifetime and network checks are unchanged: the 500 ms active start/renew heartbeat, fresh paired preservation observations, group membership, route/VPN/adapter checks, evidence freshness (< 500 ms), and verified cleanup and restoration all still fail closed. Earlier dated observations below that mention foreground-only operation describe historical builds; they are retained as history, as are separate diagnostics that state their own foreground constraints.

While the real fast monitor runs, the launcher also keeps a bounded diagnostic log at `%LOCALAPPDATA%\FastShare\direct-activity.jsonl`: at most the latest 180 compact JSON lines, atomically replaced, sampled once per second for at most one hour. Each line records only fixed-schema elapsed time, sequence numbers, sample ages, health booleans, manager health and fixed status codes; paths, PIDs, addresses, tokens, file names and raw errors are excluded. This log is diagnostic only: it is best-effort, never authorizes activity or changes guard, consent or network decisions, and a fresh real guard sample remains the sole authority.

The sender publishes only `version`, `bytes`, `name_hex` and `sha256` in its private `direct-bridge/selection.json`. Selected requests add the last two fields to the existing mailbox format. `name_hex` is lowercase hex of the original basename's UTF-8 bytes. `sha256` is the lowercase 64-digit content digest. The file path is local to the app. Each endpoint must agree on the same metadata, the receiver must approve the actual offer, and both signed receipts must match the selection. A selection does not authorize a retry.

For a local integration check on Windows, build the release DLL and run `python -B tools/direct_selected_loopback.py target/release/ftx_cli.dll` from the repository. The release DLL rejects loopback. Two separate test processes then transfer a 262,144-byte file over localhost using the native command interface. The independent verifier checks the received bytes and both signatures and rejects a modified receipt, a changed file and swapped pins.

The hardware result is still open. Offline protocol and loopback tests cannot demonstrate concurrent radio operation, VPN compatibility on a particular device, or Wi-Fi Direct throughput.

## Read-only recheck, 22 December 2026

The OnePlus lab UID had Precise Location, Nearby devices and local network access. Windows had one exact saved paired record. There was no active group or discovery. A saved record alone cannot authenticate a FastShare peer. The passive collector had unknown station identity, app VPN policy and internet liveness, and neither app was in the foreground. No live lease was issued.

With no group, both Windows and the Android lab UID selected their VPNs for the previous Direct subnet. The Android VPN had a specific exclusion for the infrastructure LAN. Group formation can change routes, so this is a baseline only. Check the actual peer again during a session. Never add a route or change an exclusion. Run `python tools/direct_uid_route.py SERIAL PEER_IPV4` to cross-check the unforced Android UID route via USB without sending traffic. A different interface still requires independent OS membership, a same-process route check, interface counters and authenticated sockets.

Across 121 idle samples at approximately 250 ms intervals, two modem-related interfaces advanced while Direct was inactive. The earlier mobile-counter abort remains unexplained. Guard failures still terminate the experiment. USB loopback passed again with fresh identities, 65,536 bytes each way and an independently calculated transcript. Direct payload: zero bytes. There is no Direct speed measurement.

### Attempt accounting

Provision one private SQLite file outside the checkout with `direct_ledger.create(path)` before the first authorized trial. Every coordinator must use that same file. `Ledger(path, config).reserve_trial(session)` atomically charges 131,072 bytes across both directions before either socket opens. The session is a fresh 16-byte nonce; a repeated nonce is rejected. Charge only once centrally for both endpoints. For a file session, the coordinator calls `reserve_file(session, direction, size)` once before starting the listener. A failed trial consumes its reservation. Missing, invalid or busy storage must stop the attempt. The ledger cannot detect replacement with an older copy; protect the file and reconcile any storage loss before further trials.

The B1-C file limit is independent of the session deadlines. At 80 MB/s a 100 GB transfer takes at least 1,250 seconds. The short lab watchdog and 60-second network authorization cannot cover a transfer that long. A short exchange can establish correctness; sustained throughput requires separate authorization for a longer verified transfer. Use decimal MB/s, reporting acceptance-to-verification and preparation-inclusive elapsed times separately.

## Physical control

From the repository root, with an authorized USB phone:

```powershell
cargo test --locked -p ftx-bench --lib
cargo build --locked --release -p ftx-bench --example direct_control
cargo ndk -t arm64-v8a build --locked --release -p ftx-bench --example direct_control
python tools/direct_usb_control.py SERIAL
```

The example binds loopback only. The runner temporarily forwards a dynamically allocated ADB port and removes its mapping and binary. The Windows and OnePlus 12 control passed with fresh keys, matching data and an independent Python digest. This exercises the TLS exchange, not the radio or preservation supervisor.

After Location was enabled, the installed FastShare 0.4.0 check reported Wi-Fi Direct enabled, no group, Nearby Wi-Fi permission granted, VPN active and station BSSID unavailable to the app. Windows returned zero enabled interfaces via the default WinRT selector. A later paired-only AssociationEndpoint query found one saved Wi-Fi Direct record. The diagnostic adapter confirmed its exact ID and pairing status inside the five-second preparation deadline. This does not establish current reachability or bind the record to a FastShare key. The idle Android service dump alone is insufficient to determine app availability. That initial check did not attempt discovery, pairing, group formation or Wi-Fi Direct payload. Concurrent internet preservation and throughput remain unmeasured.

## In-app checks and physical discovery

- Android: **Advanced → Wi-Fi Direct check → Verify connection**. Android 12+ uses a foreground location-aware Wi-Fi callback. On Android 13+ grant Nearby devices and choose Precise location, preferably only this time. The six-second check compares the access point, app default network and routes, thermal status and mobile counters. Ordinary transfers do not request location.
- Windows: **Advanced → Check Wi-Fi Direct**. This counts saved and currently present Wi-Fi Direct associations. A two-second warm-up selects existing TCP connections that survived every observation. The monitor then requires those same connections, foreground ownership, the infrastructure access point, Wi-Fi and VPN routes for six seconds. The route checks compare selected interfaces and source addresses. The result cannot authorize a connection.
- Build the separate Android test app with `gradlew.bat --offline -PdirectLab :app:assembleDebug` from `apps/android`. Its application ID is `com.fastshare.app.directlab`. The debug bridge offers a foreground-only 18-second visibility check. This uses Android peer discovery and stops on a failed monitor sample, pause or timeout. It does not choose a peer or form a group.

### OnePlus 12 and Windows, 21 December 2026

The integrated Android status check passed with 70 samples. The debug monitor initially counted the VPN as another Wi-Fi station. It now distinguishes the physical station using NOT_VPN and the location-aware callback. The Windows check initially stopped when a short-lived TCP connection closed; control selection now precedes the measured interval.

With the phone idle Windows reported one saved record, zero reported present. During Android discovery Windows saw two nearby endpoints, one paired and present. The Windows app reported 56 stable samples. The overlapping Android observation recorded 130 distinct healthy samples over 19.93 seconds, maximum reported collection 24 ms and maximum observed gap 203 ms. The Android peer list peaked at zero; Windows did not advertise a group. Android reported discovery stopped and no remaining group. No OS pairing or adapter settings were changed.

**Historical discovery run.** Discovery is not peer authentication or group membership. The test app did not have Android 17 local network access. This run predated session-bound selection and independent Windows membership verification. This run sent zero Wi-Fi Direct payload bytes. No concurrent group or throughput was verified.

## Recheck saved pairings

Run `powershell -NoProfile -File tools/check-direct-pairings.ps1`. The output contains counts only. The optional `-BackendDll` accepts a trusted local build of the separate Windows diagnostic adapter for a timed lookup. The default check allows 20 seconds for each WinRT operation. Never select by name or automatically trust a single result. The saved-record query does not request pairing, connect, or start a transfer.

## Android access-point diagnostic

The standalone Android 12+ fixture in `tools/station-check` is separate from the shipping app. Build it from the repository root with `powershell -NoProfile -File tools/station-check/build.ps1`. It has no internet permission. It requests coarse and fine location together and checks a validated Wi-Fi network using [FLAG_INCLUDE_LOCATION_INFO](https://developer.android.com/reference/android/net/ConnectivityManager.NetworkCallback#FLAG_INCLUDE_LOCATION_INFO). Location mode and a user-granted precise permission are both required; approximate access is insufficient. The callback compares the access point in memory, unregisters on pause or timeout, and never displays the identifier. A positive result would only demonstrate visibility during this short observation. A repeat test on the OnePlus 12 with Precise access granted passed: the validated Wi-Fi access point was visible and no change was reported during the six-second check. This does not establish continuity during group formation or transfer. The later in-app check above adds an explicit foreground-only permission flow.

## File session coordinator

`tools/direct_file_session.py` coordinates one selected file or the generated `direct-test.bin` in either direction. The caller must supply independently authenticated peer selection, a live radio supervisor and two private app mailboxes. The connection lease alone gives no file consent. Each app must approve the proposed test locally; the receiver also reviews the actual FTX offer. No remote request chooses a filesystem path.

The lab launcher allows 220 ms for one authorized DNS/TCP check and 270 ms for the enclosing callback. Time in that callback counts toward the sampling delay. Evidence timestamps, freshness checks, rate limits and authorization expiry remain unchanged. A failed internet check can now report the specific callback failure for that observation.

`Ledger.reserve_file(session, direction, size)` charges the single attempt before dispatching the receiver's start command. Both apps use fresh keys. The coordinator checks the two distinct pins, waits for the receiver to listen, and starts the sender. A refusal, timeout or lost guard after reservation consumes the charge. Never reuse that session or create a new ledger to retry.

A successful report requires two matching receipts, independent signature verification against those pins, a single expected name, size and SHA-256 for the selection or deterministic test pattern, and enough Direct TX/RX bytes on the corresponding interfaces. The caller must still check teardown and restoration before reporting completion. Local endpoint elapsed times include setup and consent waits. They do not measure payload throughput.

The offline tests use isolated SQLite databases, simulated app mailboxes and real P-256 signatures. Run `python -B -m unittest discover -s tools -p "test_direct_*.py"`. Physical end-to-end qualification remains pending. The first B1-C reservation upgrades the v1 totals table transactionally, retaining all four configurations and all attempt tokens. Version 2 removes only the B1-C aggregate ceiling. Each other configuration retains its 10,000,000-byte aggregate limit across directions and retries. Use the updated launcher after migration; older launchers reject v2.

### Physical lab observations, 22 December 2026

The OnePlus 12 reported that a new Direct interface could be created without destroying another interface (`cmd wifi query-interface` with the lab UID and `DIRECT -new`). That is a capability query. No association was requested.

The installed side-by-side APK loaded the ARM64 JNI engine, created two distinct temporary identities, rejected an invalid operation and closed each session. The Windows DLL passed the same checks. Both smoke tests avoid network operations. Use `python tools/direct_jni_smoke.py SERIAL` for the installed ARM64 lab APK or `python tools/direct_dll_smoke.py PATH_TO_DLL` for a trusted local build.

One paired idle run exceeded the Windows 100 ms collection bound and was stopped. After overlapping independent checks, two new 100-pair idle runs reached 194 ms and 167 ms at the 99th percentile for the age of the older native sample. In the latter run, maximum collection times were 28 ms on Android and 43 ms on Windows. The app-private Android monitor verified a validated active VPN with the same network handle and route set, no process network binding, and the foreground lab UID. These observations cover idle native monitoring. They exclude the full platform collector, file command processing and radio setup.

The lab still requires independently authenticated OS peer selection, continuous full preservation checks, independent internet liveness and restoration evidence. Direct payload in these runs: **0 bytes**. There is no Direct throughput result.

## Lab build and measurement

Use a Windows checkout with the Rust toolchain, Android SDK/NDK, `cargo-ndk`, Windows SDK, .NET SDK and Python with `cryptography`. From the repository root:

```powershell
cargo build --locked --release -p ftx-cli
cargo ndk -t arm64-v8a -t x86_64 -o apps/android/app/src/main/jniLibs build --locked --release -p ftx-jni
powershell -NoProfile -File apps/windows/run-tests.ps1 -OutDir bin-direct-file
powershell -NoProfile -File tools/wifi_direct_windows/run-tests.ps1
python -B -m unittest discover -s tools -p 'test_direct_*.py'
Push-Location apps/android
.\gradlew.bat -PdirectLab :app:assembleDebug :app:testDebugUnitTest :app:lintDebug
Pop-Location
```

The `directLab` debug application uses a separate package and private directory. Verify the package is `com.fastshare.app.directlab` before installing an APK. Leave the normal app, device keys and paired records intact. Handle permission prompts on the phone. Arm the Windows lab and start the Android lab's ongoing foreground service; neither UI needs to stay in front during a test. `python tools/direct_idle_pair.py SERIAL PID` checks 100 distinct native sample pairs with the exact user-armed `bin-direct-file/FastShare.exe` process matched to its live `worker.json` heartbeat. This diagnostic cannot create a group, approve a transfer or qualify the full preservation checks.

The file test requires the user to arm the Windows panel, confirm the selected session on the devices and review the incoming offer. USB carries control messages and observations. The payload can travel only through the guarded FTX connection. A failed trial keeps its budget charge. The controller checks both signed receipts and Direct interface counters, then requires `ok` for the exact close command on each device before it can count radio cleanup and restoration.

### Reading a short test

The verified receiver can query `timing SESSION` before closing. Both durations start when the receiver approves the offer.

| Interval | End point |
| --- | --- |
| Payload | Last chunk checked, written and synced, with the durable checkpoint complete |
| Verified | Full-file SHA-256, publication, independent re-read, signed receipt verification and final native checks complete |

For each interval, decimal MB/s = `bytes × 1000 / nanoseconds`. The original `done` duration also includes setup and the wait for approval. A missing timing result leaves the verified receipt intact. At the 80 MB/s target, a 10 MB test lasts 125 ms. A short test cannot establish sustained speed.

### Running the supervisor

The desktop launcher requires Windows PowerShell, Python with Tkinter and `cryptography`, Android platform-tools, the matching lab APK and a provisioned private ledger. From the extracted lab directory run `powershell -NoProfile -File tools/start-direct-lab.ps1`. Complete local file selection and actually click **Arm Direct lab** in Windows FastShare before the desktop prompts; an existing `direct-bridge` directory alone is insufficient, including a stale one. The launcher checks the live armed `worker.json` heartbeat (`version` 1, `armed: true`, fresh `tick_ms`, advancing `seq` and matching `pid`) and directory, and stops with `ERROR windows_lab_not_armed` before any network use if arming is absent. The dialogs ask for the paired device, transfer direction and separate permissions. The final dialog authorizes at most 60 seconds of Windows DNS and TCP checks to `www.microsoft.com:443` at up to four checks per second. It sends no HTTP request. Focus is not part of authorization; neither lab UI needs to stay in front. A failure ends this attempt; no retry is automatic.

For the console flow, run `python tools/direct_lab_run.py --selected` from the repository with the Windows lab armed and the Android lab's foreground service started. Omit `--selected` for a 65,536-byte generated control. Select the saved OS pairing and review the connection, file and internet-check permissions separately. Arm the lab in Windows FastShare before the prompts; neither UI needs to stay in front after answering them. The console cannot approve the apps’ local prompts.

The launcher observes existing TCP sessions for 30 seconds before allowing the internet probe. Each device must have at least one connection present throughout. It freezes every surviving connection and requires them all through cleanup. The Windows passive monitor and connection host warm up alongside the paired collector. Rebuild both Windows helpers together when updating the launcher. A missing readiness signal stops the trial before a radio command.

### What the supervisor checks

| Stage | Evidence | Failure behavior |
| --- | --- | --- |
| [Peer selection](../tools/direct_selection.py) | The operator confirms the OS pairing and chooses a one-time label. The supervisor checks the USB serial and exact paired Windows association endpoint again before use. | A missing, changed, expired or reused selection stops setup. |
| [Preservation](../tools/direct_preservation_live.py) | Both station associations, Windows per-interface connectivity, validated Wi-Fi, default routes, VPN, existing TCP connections, cellular counters, user-armed Windows worker heartbeat and Android foreground-service state, thermal state, Location and grants. | An unknown value blocks the trial. A cached observation keeps its original age. |
| [Internet check](../tools/direct_bounded_probe.py) | Separate operator approval allows DNS and one TCP connection to `www.microsoft.com:443` per check through the normal Windows route. No application data is sent. | The callback requires both devices’ Wi-Fi and VPN evidence. Its private record limits the approval to 60 seconds and four checks per second across retries. |
| [Qualification](../tools/direct_qualification.py) | 100 consecutive native sample pairs and 100 distinct platform observations, after the 30-second supervised lab TCP baseline. | Each native sample must be collected within 100 ms. Both the initial pair and the latest pair must be younger than 500 ms when the platform observation returns. The p99 age of the older member of the latest pair must be at most 250 ms. |
| [Association and file](../tools/direct_file_live.py) | A radio lease, separate file consent, local UI approvals for pairing/session and the actual offer, fresh group membership, correct peer routes and matching temporary pins. | A failed observation or lost approval stops the attempt. No retries over LAN. |

On Android the system-wide default may be Wi-Fi while a VPN serves the lab app. For this case the supervisor checks two routing-table lookups for the app UID, matches the chosen tunnel against a single validated VPN, and requires that VPN to declare the validated Wi-Fi network as its only underlying network. The route lookups send no packets. A separate fresh sample from the lab app must confirm its default VPN and route set.
