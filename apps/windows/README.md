# FastShare for Windows

FastShare 0.6.1 development build. Keep `FastShare.exe`, `fastshare_engine.dll` and `ftx.exe` together. The x64 UI runs normal transfers in process. Pairing, discovery, identity and trust operations still use the CLI.

## What it does

- **Pair phone** displays a one-time QR invitation (with an explicit code confirmation on the PC).
- Remembers saved phones by public-key pin; a sole saved phone is selected automatically at startup, multiple saved phones restore the last explicit selection.
- **Receive from any trusted device** accepts offers from the saved pin list for one session and identifies the actual sender before approval.
- **Receive nearby** starts pinned TLS receive for a saved phone with a bounded ten-minute Wi-Fi advertisement; every incoming file still requires Accept/Decline. **Visible to nearby phones** is an explicit manual visibility option, never automatic.
- **Android to Windows (current source build):** On the PC, choose **Receive**, select the phone and click **Receive nearby**. Wait for **Listening**, then use **Review & send** on Android. Check the sender and file on the PC and choose **Accept file** or **Decline** within 60 seconds. Escape or expiry declines the offer. To retry after a decline, start **Receive nearby** again.
- For a saved Android phone on the same Wi-Fi, tap **Ready for files · 10 min** on the phone. Drop or pick files on Windows and click **Send to [phone name]**. Check the recipient on the button: clicking it sends the offer immediately. The phone asks you to accept each transfer. Folders and advanced transfers retain the review step.
- Rate display uses decimal MB/s from actual rolling byte counts; stalled transfers do not show stale speed or ETA.
- Shows the active Wi-Fi band and hardware capability popup; 2.4 GHz gets a yellow warning with a recommendation.
- Color modes beside **My key**: Default, Red–green, Blue–yellow, High contrast.
- Optional USB-cable (ADB) mode and local-only Offline Wi-Fi flow remain separate from normal Wi-Fi.

The default quick-receive folder is `%USERPROFILE%\Downloads\FastShare`; existing files are never overwritten. The engine uses existing routes and firewall policy. A newly extracted copy at a new path may trigger a Windows Firewall prompt.

Folders and multi-file selections stream directly by default, with ZIP as an option. [Signed receipt instructions](../../docs/DEVELOPMENT-0.6.md#independent-receipt-verification). Text travels as a UTF-8 note. After success, **Copy receipt** copies the displayed result, key exchange, peer fingerprint, timestamp and SHA-256.

### Wi-Fi Direct

In the regular app, select **Wi-Fi Direct** next to **Wi-Fi** and **USB** on each device. Android hosts the group for both sending and receiving. [Share files in either direction](../../README.md#wi-fi-direct-in-both-directions). Build the matching Rust CLI and native DLL before compiling the Windows app. An older engine cannot enforce the Direct receiver's `--require-peer-ip` check.

### Direct lab (supervised selected file or generated control)

**Advanced -> Direct lab (debug)** sits beside **Check Wi-Fi Direct**. It is disarmed at startup and does nothing until the user clicks **Arm Direct lab** (the choice is not persisted). Arming clears any old request, creates `%LOCALAPPDATA%\FastShare\direct-bridge\`, starts one background worker and lets a trusted local supervisor exchange:

- `direct-bridge\file-request.json` (supervisor -> app; atomically claimed and deleted, 4 KB cap, strict flat JSON with 14 base keys: `session`, `seq`, `op`, `send`, `local_ip`, `peer_ip`, `port`, `peer_pin`, `bytes`, `android_seq`, `windows_seq`, `issued_ms`, `age_ms`, `flags`).
- `direct-bridge\file-status.json` (app -> supervisor; temp file + atomic replace, exact keys `session`, `seq`, `result`).
- `direct-bridge\worker.json` (user-armed app -> supervisor heartbeat; exact keys `version`, `pid`, `seq`, `tick_ms`, `armed`: `version` is `1`, `pid` is the lab process, `seq` advances on each worker tick, `tick_ms` is fresh, and `armed` is `true` only while **Direct lab** remains armed).

Selected transfers add `name_hex` and `sha256` to every request. Choose the source locally before arming. Windows stages multiple files or a folder as a bounded ZIP. Wait for the supervisor to confirm cleanup before using Save As on the receiving PC. [Selection and limits](../../docs/DIRECT-CONTROL.md#send-a-selected-file-between-windows-and-android).

`op` is one of `open`, `start`, `renew`, `cancel`, `close`. `result` is `pending` until the user confirms the immutable session in the panel, then `pin <64 hex>` until start, then the actual native status (`idle`, `starting`, `listening`, `offer ...`, `progress ...`, `done ...`, `error CODE`). The elapsed time since `issued_ms` (GetTickCount64) is added to `age_ms`; open/start/renew must arrive with total age under 500 ms, exact `flags` `"11111"`, canonical private IPv4 endpoints and strictly advancing `seq`, `android_seq` and `windows_seq`. Malformed, stale, mismatched, replayed or retired-session requests are consumed without touching status.

The panel also shows the session role (whether Windows sends or receives the file) and its connection state separately from the native detail line: not yet approved, approved and waiting for supervisor start, listening for the approved peer, peer connected/offer awaiting approval, transfer in progress, verified, or stopped/cancelled. The separate supervisor host still owns the Wi-Fi Direct radio role and its own session approvals; this panel's mailbox has no radio-role or band command, and the wire stays unchanged.

The worker calls only `fastshare_engine.dll!fastshare_direct_command` (C ABI `fastshare_direct_command(input, len, output, cap) -> usize`, Cdecl, UTF-8 without terminator, 0 = error) through the same trusted search paths as `NativeTransfer`. Commands are built from validated fields (`open`, `start`, `renew`, `accept`, `decline`, `cancel`, `close`, `status`, `timing`); IPC text is never executed and no path is accepted from IPC. `accept`/`decline` are sent only after an offer is shown and the user clicks **Accept file** or **Decline**; a mismatched offer (name different from the approved basename, size not the approved size, or an offer on the send role) is cancelled, never accepted or declined on the user's behalf.

The optional generated control uses: `direct-files\<session>\direct-test.bin` with `byte[i] = i % 251` for a send, or an empty `direct-files\<session>\received\` directory for a receive. The supervisor owns connecting, exact group membership, paired observations and the durable cap. The app independently requires the live user-armed worker heartbeat (`worker.json`: fresh `tick_ms`, advancing `seq`, `armed: true` for the exact process) plus an unforced `GetBestRoute2` to the peer that returns the approved source address and selects the exact active Wi-Fi Direct virtual adapter that owns it, before start and continuously during the session. The lab UI does not need to remain in front. Loss of the armed worker heartbeat, route, adapter, evidence freshness (< 500 ms), a renew heartbeat (500 ms) or a user Cancel cancels and closes the native session. Terminal sessions and their ids are never revived. No network, route, VPN, firewall or adapter setting is changed.

The current Rust engine exports `fastshare_direct_command`. The Windows DLL smoke check creates temporary identities and validates commands without starting a radio. After verification the receiver can query `timing SESSION` before native close. A matching close acknowledgement requires a successful native close. See [Direct lab status](../../docs/DIRECT-CONTROL.md) for physical coverage.

## Build and test

**Advanced → Check Wi-Fi Direct** checks saved association endpoints, then observes the current access point, VPN routes, persistent TCP connections and foreground window. Keep FastShare in front for this separate read-only diagnostic; the Direct lab path above uses the user-armed worker heartbeat instead. No connection is attempted.

Run from the repository root (after building `ftx-cli` with Cargo):

```powershell
cargo build --locked --offline --release -p ftx-cli
powershell -NoProfile -File apps/windows/run-tests.ps1
```

The script compiles with Windows SDK `Windows.winmd`, the installed .NET Framework 4.8 WPF assemblies and Roslyn `csc.dll`, runs the offline checks, and writes `FastShare.exe`, `FastShare.Tests.exe`, `fastshare_engine.dll` and `ftx.exe` into `apps/windows/bin-next/`. It does not touch firewall rules, network profiles, running transfers or installed copies. Run `apps/windows/run-tests.ps1 -SkipBuild` to reuse the last build.

See [the preview guide](../../docs/PREVIEW-0.6.1.md) for automatic route selection, local history and regular Wi-Fi Direct sends.

## Source layout

- `src/` — WPF UI, pairing/discovery, devices, progress model, Wi-Fi band detection, theme resources.
- `tests/` — offline WPF/UI regression tests and the fake engine used to verify arguments, consent and persistence.

## Platform notes

- Tested on Windows 11 x64. Requires .NET Framework 4.8 and Windows 10/11.
- Binaries are unsigned; use your own code-signing key for public distribution.
- Windows GUI is not a Wi-Fi Direct group owner; scanning the active Wi-Fi band is read-only.
