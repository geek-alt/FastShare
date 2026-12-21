# ftx-discovery M2/M3 offline planner, discovery gates and replay simulator

Scope: `crates/ftx-discovery` only. This change is **offline and advisory**.

- No active handover is performed. `HysteresisController` returns a decision value; nothing in
  this crate opens a socket, switches a route, changes system networking or triggers a platform
  pairing prompt.
- No default behaviour of the existing live mDNS API (`Advertiser`, `browse`, `first_service`,
  `connect_first`, `Transport`) was changed. Existing Phase 3/4 callers in `ftx-cli` still compile
  unchanged.
- No dependency was added; `Cargo.toml` and `Cargo.lock` are untouched. The platform layer supplies
  16 CSPRNG bytes to `RendezvousId::from_secure_random` for an opaque advertisement id.
- All built-in replay cases are **synthetic** (`synthetic: true`, label prefix `synthetic:`,
  `route_evidence: "synthetic_trace"`) and are not device measurements or production defaults.

## What was added

| File | Contents |
|---|---|
| `src/privacy.rs` | Opaque rendezvous ids/advertisement gate, TXT allow/deny rules, consented label/fingerprint rules, TTL/expiry, log redaction, discovery-is-not-trust, initial-release auto-accept disabled, picker scan-budget state machine (10 s active, exponential backoff, 1 s rescan pulses, stop on dismissal). |
| `src/capability.rs` | Route classes from §05, capability states (`unsupported`, `denied`, `temporarily_unavailable`, `requested`, `measured`, `independently_confirmed`), capability records (platform/adapter/driver/network stamp, setup distribution, goodput, failure rate, concurrency, peer scope, revocable peer grants), environment invalidation, fail-closed eligibility (VPN-only/lockdown, local-network permission/revocation/isolation, UDP block, relay opt-in/reachability, Wi-Fi Direct/hotspot approval, TDLS prerequisites as LAN mode, never additive), bounded picker/diagnostic/large-job probe planning. |
| `src/planner.rs` | §06 cost model (`ready = max(prep, route_setup)`, pipeline `max(network, local, receiver, sender_work)`, serial handoff/commit/risk), end-to-end measured basis, prepared-file table/crossover, overlapped-setup preview (11.84 s scheduler anchor), conservative priors and distinct cold/warm × direction × workload × route histories, remaining-work helpers with replay from durable checkpoint, TDLS/LAN max helper, advisory hysteresis controller (max(1 s, 15%) saving in two estimates ≥500 ms apart, 10 s cooldown, one voluntary upgrade per file, immediate failure recovery, safe-handover preconditions/blocking). |
| `src/simulator.rs` | Deterministic trace-driven replay: checkpoint bytes/seconds, file commits, route arrival/setup/coexistence/serial approval, forced-loss triggers (at time, after active bytes, when switch starts, during takeover), fresh-session resume from durable offset with replay accounting, writer-generation gate for stale writes, policies `completion_based` / `always_lan` / `always_direct` / `best_fixed`, paired seeded trials with jitter, medians/p95, paired 95% bootstrap CI for median differences, JSON Lines stage events, independent evaluator (`recompute_verdict`), five synthetic cases. |
| `examples/route_planner.rs` | Offline runner that verifies the spec anchors, privacy gates and capability gates, prints E06 paired comparisons for every synthetic case, optionally writes deterministic JSONL events + configuration snapshot, and exits non-zero if a gate fails. |
| `tests/m2_m3.rs` | Public-API integration tests for the anchors, privacy/capability policy, hysteresis contract, takeover loss/stale writers/event recomputation and reproducible paired trials. |

## Replay model assumptions (documented in `src/simulator.rs`)

- `completion_based` starts on the earliest-ready route (ties: higher goodput), prepares coexisting
  candidates in the background, and asks the hysteresis controller every 500 ms. It is an online
  policy, so starting immediately on LAN while direct is already ready early can show **positive
  route regret** versus best-fixed direct; this is reported, not hidden.
- A route with `coexistence == false` is only prepared exclusively or serially after switch when
  `allow_serial_switch` is approved. No plan ever changes system networking.
- Durable checkpoints advance every `checkpoint_bytes` or `checkpoint_seconds`, whichever comes
  first, and at file completion. On a voluntary switch or failure, bytes sent past the receiver's
  durable offset are replayed from that offset through a fresh session (v1 `RESUME_QUERY`); replay
  bytes are counted once in `bytes_sent` (the actual resend).
- Each session gets a new writer generation; a late write from the previous generation is rejected
  and counted in `stale_writes_rejected`.
- A route loss while a handover is pending/in progress is a `takeover_failure`: it adds an
  interruption, marks the old route failed and restarts the fresh-session handshake from the loss
  instant when needed.
- With `verify_write_bps` set, effective payload throughput is `min(wire_goodput, verify_write)`
  so the simulator and the pipeline estimator agree that slow receiver storage can bind.
- `always_lan`/`always_direct` wait for and stay on that route; if the route fails permanently the
  run fails (kept in the denominator). `best_fixed` is the best single fixed route on the same
  perturbed trace.

## Synthetic cases (not device measurements)

| Case id | Scenario | Deterministic (jitter=0) result |
|---|---|---|
| `synthetic-10gb-video-late-direct` | 10 GB video; LAN 80 MB/s starts at 0.5 s; direct QUIC 120 MB/s arrives 5 s + 3 s setup | completion 88.00 s (1 handover, replay 58.9 MiB); always_lan 125.57 s; always_direct / best_fixed 91.40 s |
| `synthetic-2gb-video-early-direct-route-regret` | 2 GB video; LAN 40 MB/s at 0.1 s; direct 100 MB/s ready at 3 s | completion 26.79 s (regret +3.72 s); always_lan 50.27 s; best_fixed direct 23.07 s |
| `synthetic-forced-loss-during-takeover` | 3 GB video; LAN fails at 10.6 s inside 10.5→10.8 s takeover | completion 28.08 s (takeover failures 1, replay 7.6 MiB); always_lan fails NO_ROUTE_AVAILABLE; best_fixed direct 27.50 s |
| `synthetic-album-2000-photos-usb-arrival` | 2,000 photos (4,000,000,000 bytes); LAN 35 MB/s; USB 90 MB/s ready at 9 s; 8 MiB/1 s checkpoints | completion 55.10 s (1 handover, replay 0.1 MiB, 2,000 files committed); always_lan 118.84 s; best_fixed USB 57.49 s |
| `synthetic-receiver-bound-storage` | 1.5 GB; direct 120 MB/s ready at 4 s but receiver verify/write 45 MB/s | completion 37.77 s (no switch, 0 replay, 0 interruptions); always_lan 37.77 s; direct 37.40 s |

Paired 30-trial screen (seed from each trace; jitter 5–8% goodput / 6–10% setup; 2000 bootstrap
resamples) is reproduced in `target/m3-replay.txt`. Summary of paired median differences
(`completion_based - baseline`, negative = faster):

| Case | vs always_lan | vs always_direct | vs best_fixed |
|---|---|---|---|
| 10 GB late direct | −36.846 s [−39.175, −34.434] | −3.568 s [−3.929, −3.318] | −3.568 s [−3.929, −3.318] |
| 2 GB early direct | −23.859 s [−24.746, −22.615] | +3.859 s [3.664, 4.221] | +3.859 s [3.664, 4.221] |
| Forced loss during takeover | inconclusive (always_lan 0/30) | +0.832 s [0.652, 1.078] | +0.832 s [0.652, 1.078] |
| 2,000-photo album | −64.170 s [−65.176, −62.907] | −18.345 s [−19.646, −17.689] | −2.362 s [−2.651, −1.988] |
| Receiver-bound storage | 0.000 s [0.000, 0.000] inconclusive | −0.311 s [−0.605, 0.221] inconclusive | 0.000 s [0.000, 0.221] (tiny positive tail) |

The table shows both sides: completion-based switching wins when a better route arrives later or
storage is balanced, but pays honest route regret when a better fixed route was already viable at
start, and correctly declines a marginal upgrade when the receiver is the bottleneck. The forced-loss
case shows safe recovery with replay and a failed always_lan baseline kept in the denominator.

## Commands and observed results

```powershell
cargo test -p ftx-discovery --offline
# 53 unit tests + 6 integration tests passed (includes the 5 pre-existing discovery tests)

cargo clippy -p ftx-discovery --all-targets --offline -- -D warnings
# clean (exit 0)

cargo check -p ftx-cli --offline
# clean: existing discovery consumers still compile

cargo run -p ftx-discovery --offline --example route_planner -- --pairs 30 --bootstrap 2000 --jsonl target/m3-replay.jsonl
# exit 0; 37/37 gates passed; 5 synthetic cases; 30 pairs each; 2000 bootstrap resamples
# JSONL: 17045 events across 20 deterministic synthetic runs; independent evaluator recomputed all 20
# fnv1a64(JSONL) = 0xd27758e8d006616f
# sha256(target/m3-replay.jsonl) = 7555AA83EA9D9B31F61A0761F0CF3B1A2CD2E5914E689425BC7FB63042D6E8AA
# Two runs with the same arguments produced byte-identical JSONL and config snapshot hashes.
```

The runner writes `target/m3-replay.jsonl` (one JSON object per stage transition; unavailable
`resource_samples` are `null`) and `target/m3-replay.jsonl.config.json` (workloads, parameters,
policies, deterministic run results). The event file parses as JSON Lines (17,045 lines, 20
`run_complete` events, 19 success + the expected `NO_ROUTE_AVAILABLE` always_lan failure in the
forced-loss case).

## Deliberately not done here

- No live route manager wiring: connecting the advisory controller to real sessions, capability
  probes on Android/Windows, and an opt-in user setting is a separate reviewed change.
- No platform adapter work (NsdManager/WinRT probes), no relay implementation, no benchmark claims
  from synthetic traces. Real device traces can be added later in the same `Trace` shape with
  `synthetic: false`.

## Internet Preservation Policy (offline, advisory)

`src/preservation.rs` adds `InternetPreservationPolicy` (also reachable as
`ftx_discovery::internet_preservation`). It opens no sockets and changes no networking. It uses
`CapabilityStore::usable_record` (new read-only helper), `evaluate_candidate`, `plan_probes`,
`estimate_finish` and `order_by_earliest_finish` from the existing capability/planner APIs.
Production eligible-route ranking goes through `rank_eligible_routes` /
`InternetPreservationPolicy::rank_eligible_routes` (or `evaluate`); the planner's raw
`order_by_earliest_finish` is documented as a finish-time sorter, not a security gate.

- Automatic mode picks the shortest estimated verified completion among strictly eligible routes.
  Wireless direct candidates (TDLS, Wi-Fi Direct, DirectQuic and other non-LAN wireless direct
  routes) must be `IndependentlyConfirmed` (not `Requested`/`Measured`). Windows association
  evidence defaults to `NotChecked` and must be explicitly `Available`; Location off, unknown,
  unavailable or not-checked association disqualifies them. Automatic hotspot is disabled for this
  phase even with a valid scoped proof. Scoped proofs never override missing or failed evidence.
- Both devices must pass original-STA, internet-default-route, VPN and DNS checks, with verified
  per-socket bindings to the expected interface. `Unknown` observations fail closed.
- `internet_default_route_preserved` is composite: route intact, live public-internet
  reachability, and the existing TCP reachability control must all pass; stable DNS alone never
  suffices. `ObservedNetworkSample` / `internet_default_route_preserved_from_samples` derive it
  with `Unknown` for missing observations and `Fail` on any loss. Existing public structs and
  constructors are unchanged.
- Any actual cellular fallback or socket bound to cellular disqualifies the route in this phase,
  even with explicit approval and a generous budget. Mobile fallback budget is reporting-only and
  irrelevant to eligibility. Unknown cellular usage (`None`) fails closed even with
  `fallback_active = false`; positive usage is inconclusive unless clearly attributed unrelated.
- Wi-Fi Direct and local hotspot need a prior proof scoped to the exact platform/adapter/driver/
  channel configuration, and automatic hotspot is disabled for this phase. Automatic mode never
  runs diagnostics: it uses a checked safe existing-LAN route or pauses with
  `FirstTimeDiagnosticRequired`.
- `DiagnosticSession::explicit` is a separate, user-consented session. Its plan is offline
  (`network_changes` is always empty), and only `confirm_first_time_diagnostic` with independently
  confirmed capability evidence can record a proof.
- Proofs are revocable by peer, scope or all. On instability the policy only falls back to checked
  safe `ExistingLan` or pauses; TDLS is not a stability fallback.
- Usage examples: the module doc-tests in `src/preservation.rs` and
  `cargo run -p ftx-discovery --offline --example internet_preservation`.
- Failure tests: `tests/internet_preservation.rs` (19 integration tests). Existing simulator and
  synthetic replay labels are unchanged.

```powershell
cargo test -p ftx-discovery --offline
cargo clippy -p ftx-discovery --all-targets --offline -- -D warnings
cargo run -p ftx-discovery --offline --example internet_preservation
```
