# FastShare for Windows

FastShare 0.6.0 development build. Keep `FastShare.exe`, `fastshare_engine.dll` and `ftx.exe` together. The x64 UI runs normal transfers in process. Pairing, discovery, identity and trust operations still use the CLI.

## What it does

- **Pair phone** displays a one-time QR invitation (with an explicit code confirmation on the PC).
- Remembers saved phones by public-key pin; a sole saved phone is selected automatically at startup, multiple saved phones restore the last explicit selection.
- **Receive from any trusted device** accepts offers from the saved pin list for one session and identifies the actual sender before approval.
- **Receive nearby** starts pinned TLS receive for a saved phone with a bounded ten-minute Wi-Fi advertisement; every incoming file still requires Accept/Decline. **Visible to nearby phones** is an explicit manual visibility option, never automatic.
- Send flow: choose or drop files, select **Folder**, or use **Paste text**, then choose the saved phone, optionally **Find nearby** to refresh the address, review the file/device summary and confirm **Send now**.
- Rate display uses decimal MB/s from actual rolling byte counts; stalled transfers do not show stale speed or ETA.
- Shows the active Wi-Fi band and hardware capability popup; 2.4 GHz gets a yellow warning with a recommendation.
- Color modes beside **My key**: Default, Red–green, Blue–yellow, High contrast.
- Optional USB-cable (ADB) mode and local-only Offline Wi-Fi flow remain separate from normal Wi-Fi.

The default quick-receive folder is `%USERPROFILE%\Downloads\FastShare`; existing files are never overwritten. The engine uses existing routes and firewall policy. A newly extracted copy at a new path may trigger a Windows Firewall prompt.

Folders and multi-file selections stream directly by default, with ZIP as an option. [Signed receipt instructions](../../docs/DEVELOPMENT-0.6.md#independent-receipt-verification). Text travels as a UTF-8 note. After success, **Copy receipt** copies the displayed result, key exchange, peer fingerprint, timestamp and SHA-256.

## Build and test

**Advanced → Check Wi-Fi Direct** checks saved association endpoints, then observes the current access point, VPN routes, persistent TCP connections and foreground window. Keep FastShare in front. No connection is attempted.

Run from the repository root (after building `ftx-cli` with Cargo):

```powershell
cargo build --locked --offline --release -p ftx-cli
powershell -NoProfile -File apps/windows/run-tests.ps1
```

The script compiles with Windows SDK `Windows.winmd`, the installed .NET Framework 4.8 WPF assemblies and Roslyn `csc.dll`, runs the offline checks, and writes `FastShare.exe`, `FastShare.Tests.exe`, `fastshare_engine.dll` and `ftx.exe` into `apps/windows/bin-next/`. It does not touch firewall rules, network profiles, running transfers or installed copies. Run `apps/windows/run-tests.ps1 -SkipBuild` to reuse the last build.

## Source layout

- `src/` — WPF UI, pairing/discovery, devices, progress model, Wi-Fi band detection, theme resources.
- `tests/` — offline WPF/UI regression tests and the fake engine used to verify arguments, consent and persistence.

## Platform notes

- Tested on Windows 11 x64. Requires .NET Framework 4.8 and Windows 10/11.
- Binaries are unsigned; use your own code-signing key for public distribution.
- Windows GUI is not a Wi-Fi Direct group owner; scanning the active Wi-Fi band is read-only.
