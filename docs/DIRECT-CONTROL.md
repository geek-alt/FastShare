# Concurrent Wi-Fi Direct: diagnostic transport

The intended topology keeps both station links and their existing VPN policies active while a separate Wi-Fi Direct group carries local data. The application does not currently offer this mode.

The Rust benchmark library exposes `direct::Trial::run` for one Windows client and one Android listener, independent of group ownership. Supply temporary identities, pins exchanged through an authenticated channel, and platform-verified private IPv4 endpoints. The transport binds its local address, checks the connected pair, uses mutual TLS, verifies 65,536 synthetic bytes each way and compares SHA-256 transcripts. There is no alternate route retry. A transcript alone cannot establish the radio path.

Before using a radio, the platform supervisor must validate explicit consent, paired peers and continuous preservation through formation, transfer and teardown. Only after independent membership and route checks may it supply a Lease, with observations on a common monotonic clock. Both sequence numbers must advance. Gaps of 500 ms, changes of route or session, preservation failures and cancellation invalidate the attempt. The caller must revoke on monitor failure, reserve 131,072 bytes once per attempt in the shared configuration ledger (10,000,000 bytes maximum including retries across both directions), and verify interface counters and cleanup. The native radio monitors, ledger and group lifecycle are not wired into this library yet. No live radio command is exposed.

## Physical control

From the repository root, with an authorized USB phone:

```powershell
cargo test --locked -p ftx-bench --lib
cargo build --locked --release -p ftx-bench --example direct_control
cargo ndk -t arm64-v8a build --locked --release -p ftx-bench --example direct_control
python tools/direct_usb_control.py SERIAL
```

The example binds loopback only. The runner temporarily forwards a dynamically allocated ADB port and removes its mapping and binary. The Windows and OnePlus 12 control passed with fresh keys, matching data and an independent Python digest. This exercises the TLS exchange, not the radio or preservation supervisor.

After Location was enabled, the installed FastShare 0.4.0 check reported Wi-Fi Direct enabled, no group, Nearby Wi-Fi permission granted, VPN active and station BSSID unavailable to the app. Windows returned zero Wi-Fi Direct device interfaces via the default WinRT selector. The existing diagnostic adapter requires a pre-paired OS peer. The idle Android service dump alone is insufficient to determine app availability. No discovery, pairing, group formation or Wi-Fi Direct payload was attempted. Concurrent internet preservation and throughput remain unmeasured.
