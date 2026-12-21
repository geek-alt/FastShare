//! Offline M2/M3 runner: discovery privacy/capability gates, the §06 cost
//! model anchors, and E06 replay comparisons on synthetic traces.
//!
//! Nothing in this example opens a socket or changes any live default: it
//! exercises the offline planner, capability and privacy gates, and the replay
//! simulator. Every built-in replay workload is labelled synthetic.
//!
//! Usage:
//!   cargo run -p ftx-discovery --example route_planner
//!   cargo run -p ftx-discovery --example route_planner -- --pairs 30 --bootstrap 2000 --jsonl target/m3-replay.jsonl

#![allow(clippy::field_reassign_with_default)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ftx_discovery::capability::{
    effective_lan_mode_goodput, evaluate_candidate, plan_probes, select_routes, CapabilityRecord,
    CapabilityState, CapabilityStore, Direction, EligibilityReason, EnvironmentStamp,
    LocalNetworkPermission, NetworkPolicy, ProbePurpose, RouteCandidate, RouteClass,
};
use ftx_discovery::planner::{
    conservative_prior, crossover_bytes, estimate_prepared_file, preview_overlap,
    required_savings_s, CandidateRemaining, EstimateBasis, HandoverDecision, HandoverObservation,
    HysteresisConfig, HysteresisController, RouteCost, StayReason, SwitchKind, SwitchPreconditions,
};
use ftx_discovery::privacy::{
    audit_advertisement, audit_txt_records, is_opaque_instance, redacted_service_summary,
    trust_from_discovery_hint, AcceptanceConsent, Advertisement, AdvertisementPolicy,
    CapabilityBits, DiscoveryTrust, PrivacyViolation, RendezvousId, ScanController, ScanPolicy,
    ScanState,
};
use ftx_discovery::simulator::{
    events_to_jsonl, recompute_verdict, run_paired_trials, simulate, synthetic_cases, Policy,
    RunEvent, RunResult, TrialBatch,
};
use ftx_discovery::{DiscoveredService, Transport};

struct Args {
    pairs: usize,
    bootstrap: usize,
    jsonl: Option<PathBuf>,
    help: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        pairs: 30,
        bootstrap: 2000,
        jsonl: None,
        help: false,
    };
    let mut raw = std::env::args().skip(1);
    while let Some(arg) = raw.next() {
        match arg.as_str() {
            "--help" | "-h" => args.help = true,
            "--pairs" => {
                let value = raw
                    .next()
                    .ok_or_else(|| "--pairs needs a value".to_string())?;
                args.pairs = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --pairs value '{value}'"))?;
                if args.pairs == 0 {
                    return Err("--pairs must be at least 1".to_string());
                }
            }
            "--bootstrap" => {
                let value = raw
                    .next()
                    .ok_or_else(|| "--bootstrap needs a value".to_string())?;
                args.bootstrap = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --bootstrap value '{value}'"))?;
                if args.bootstrap == 0 {
                    return Err("--bootstrap must be at least 1".to_string());
                }
            }
            "--jsonl" => {
                let value = raw
                    .next()
                    .ok_or_else(|| "--jsonl needs a path".to_string())?;
                args.jsonl = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(args)
}

fn usage() -> &'static str {
    "Usage: cargo run -p ftx-discovery --example route_planner -- [--pairs N] [--bootstrap N] [--jsonl PATH]\n\
     \n\
     Defaults: --pairs 30 --bootstrap 2000.\n\
     All replay workloads are SYNTHETIC planning traces, not device measurements.\n\
     The runner is offline: no socket is opened and no handover or default is changed."
}

#[derive(Default)]
struct Gates {
    passed: usize,
    failed: usize,
}

impl Gates {
    fn check(&mut self, name: &str, condition: bool) {
        if condition {
            self.passed += 1;
            println!("  [PASS] {name}");
        } else {
            self.failed += 1;
            println!("  [FAIL] {name}");
        }
    }

    fn check_code(&mut self, name: &str, violations: &[PrivacyViolation], expected: &str) {
        let codes: Vec<&str> = violations.iter().map(PrivacyViolation::code).collect();
        if codes.contains(&expected) {
            self.passed += 1;
            println!("  [PASS] {name} -> {expected}");
        } else {
            self.failed += 1;
            println!("  [FAIL] {name} expected {expected}, got {codes:?}");
        }
    }
}

fn approx(actual: f64, expected: f64, tolerance: f64) -> bool {
    (actual - expected).abs() <= tolerance
}

fn scheduler_anchors(gates: &mut Gates) -> bool {
    println!("\n== §06 cost-model and scheduler anchors ==");
    let lan_setup = 0.1;
    let direct_setup = 3.0;
    let lan_bps = 40_000_000.0;
    let direct_bps = 100_000_000.0;
    let table = [
        (10.0, 0.35, 3.10, "LAN"),
        (100.0, 2.60, 4.00, "LAN"),
        (500.0, 12.60, 8.00, "Direct"),
        (1_000.0, 25.10, 13.00, "Direct"),
    ];
    println!("  payload MB | LAN s | Direct s | earliest start-to-finish route");
    let mut table_ok = true;
    for (mb, expected_lan, expected_direct, expected_choice) in table {
        let bytes = (mb * 1_000_000.0) as u64;
        let lan = estimate_prepared_file(bytes, lan_setup, lan_bps, 0.0).unwrap_or(f64::NAN);
        let direct =
            estimate_prepared_file(bytes, direct_setup, direct_bps, 0.0).unwrap_or(f64::NAN);
        let choice = if lan <= direct { "LAN" } else { "Direct" };
        println!("  {mb:>10.0} | {lan:>5.2} | {direct:>8.2} | {choice}");
        table_ok &= approx(lan, expected_lan, 1e-9)
            && approx(direct, expected_direct, 1e-9)
            && choice == expected_choice;
    }
    gates.check("spec table: 10/100 MB LAN, 500/1000 MB Direct", table_ok);

    let crossover = crossover_bytes(lan_setup, lan_bps, direct_setup, direct_bps)
        .ok()
        .flatten()
        .unwrap_or(f64::NAN);
    println!(
        "  prepared-file crossover: {:.3} MB",
        crossover / 1_000_000.0
    );
    gates.check(
        "crossover is 193.3 MB (193.333...)",
        approx(crossover / 1_000_000.0, 193.333_333_333_333_34, 1e-6),
    );

    let lan_cost = RouteCost {
        route: RouteClass::ExistingLan,
        transport: Transport::Tcp,
        remaining_route_setup_s: lan_setup,
        wire_goodput_bps: lan_bps,
        handoff_cost_s: 0.0,
        basis: EstimateBasis::MeasuredEndToEnd,
    };
    let direct_cost = RouteCost {
        route: RouteClass::DirectQuic,
        transport: Transport::Udp,
        remaining_route_setup_s: direct_setup,
        wire_goodput_bps: direct_bps,
        handoff_cost_s: 0.0,
        basis: EstimateBasis::MeasuredEndToEnd,
    };
    let preview = preview_overlap(1_000_000_000, lan_cost, direct_cost);
    if let Ok(preview) = preview {
        println!(
            "  ideal overlapped setup for 1,000 MB: LAN {:.2} s, switch {:.2} s, earliest {:.2} s; LAN moved {:.0} MB before Direct was ready",
            preview.stay_finish_s,
            preview.switch_finish_s,
            preview.earliest_finish_s,
            preview.bytes_moved_before_candidate_ready / 1_000_000.0
        );
        let ok = approx(preview.stay_finish_s, 25.10, 1e-9)
            && approx(preview.switch_finish_s, 11.84, 1e-9)
            && approx(preview.earliest_finish_s, 11.84, 1e-9)
            && approx(
                preview.bytes_moved_before_candidate_ready / 1_000_000.0,
                116.0,
                1e-9,
            )
            && approx(
                preview.remaining_bytes_at_candidate_ready / 1_000_000.0,
                884.0,
                1e-9,
            );
        gates.check(
            "overlapped scheduler unit anchor = 11.84 s (116 MB moved before ready)",
            ok,
        );
    } else {
        gates.check(
            "overlapped scheduler unit anchor = 11.84 s (116 MB moved before ready)",
            false,
        );
    }

    // Handover rule spot checks (advisory controller, nothing executed).
    let mut controller = HysteresisController::new(HysteresisConfig::default());
    controller.start(0.0, RouteClass::ExistingLan);
    let safe = SwitchPreconditions {
        candidate_authenticated: true,
        fresh_session_ready: true,
        receiver_durable_offset_known: true,
        coexistence_available: true,
        allow_serial_switch: false,
    };
    let candidate = |route: RouteClass, remaining_s: f64| CandidateRemaining {
        route,
        remaining_s,
        eligible: true,
        preconditions: safe,
    };
    let obs = |remaining_s: f64, candidate_remaining: f64| HandoverObservation {
        current_route: RouteClass::ExistingLan,
        current_healthy: true,
        current_remaining_s: remaining_s,
        candidates: vec![candidate(RouteClass::DirectQuic, candidate_remaining)],
    };
    let below = controller.observe(10.0, &obs(100.0, 86.0));
    let first = controller.observe(10.5, &obs(100.0, 85.0));
    let early = controller.observe(10.75, &obs(100.0, 85.0));
    let second = controller.observe(11.0, &obs(100.0, 85.0));
    let used = controller.observe(30.0, &obs(100.0, 10.0));
    let handover_ok = matches!(
        below,
        HandoverDecision::Stay {
            reason: StayReason::BelowThreshold { .. }
        }
    ) && matches!(
        first,
        HandoverDecision::Stay {
            reason: StayReason::AwaitingConfirmation { .. }
        }
    ) && matches!(
        early,
        HandoverDecision::Stay {
            reason: StayReason::AwaitingConfirmation { .. }
        }
    ) && matches!(
        second,
        HandoverDecision::Switch {
            kind: SwitchKind::VoluntaryUpgrade,
            savings_s,
            threshold_s,
            ..
        } if approx(savings_s, 15.0, 1e-9) && approx(threshold_s, 15.0, 1e-9)
    ) && matches!(
        used,
        HandoverDecision::Stay {
            reason: StayReason::VoluntaryUpgradeUsed
        }
    );
    println!(
        "  hysteresis: threshold at 100 s = {:.2} s; 14 s saving rejected, 15 s confirmed on the second estimate 500 ms later, one voluntary upgrade per file",
        required_savings_s(100.0)
    );
    gates.check(
        "hysteresis: max(1 s, 15%) over two estimates 500 ms apart, 1/file",
        handover_ok,
    );
    gates.check(
        "conservative priors exist for every route class and are not measurements",
        RouteClass::ALL.iter().all(|route| {
            let prior = conservative_prior(*route, Transport::Tcp, Direction::Send);
            prior.setup_s > 0.0
                && prior.goodput_bps > 0.0
                && (0.0..=1.0).contains(&prior.failure_rate)
        }),
    );

    table_ok && handover_ok
}

fn privacy_gates(gates: &mut Gates) -> bool {
    println!("\n== M2 discovery privacy and consent gates (synthetic fixtures) ==");
    let strict = AdvertisementPolicy::default();
    let synthetic_id = RendezvousId::from_bytes([
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a,
    ]);
    let ad = Advertisement::build(
        &strict,
        synthetic_id,
        1_000,
        Some(9000),
        Some(9001),
        None,
        None,
    );
    if let Ok(ad) = &ad {
        let records = ad.txt_records();
        let key_names: Vec<&str> = records.iter().map(|(key, _)| key.as_str()).collect();
        println!(
            "  strict advertisement TXT keys: {key_names:?}; instance: {}",
            ad.instance.opaque_instance()
        );
        gates.check(
            "strict advertisement carries only minimum hints (v, proto, cap) and an opaque instance id",
            is_opaque_instance(&ad.instance.opaque_instance())
                && key_names == vec!["cap", "proto", "v"]
                && audit_advertisement(ad, &strict, 1_500).is_ok(),
        );
    } else {
        gates.check("strict advertisement carries only minimum hints", false);
    }

    let label_rejected = Advertisement::build(
        &strict,
        synthetic_id,
        0,
        Some(9000),
        Some(9001),
        Some("Alice's private phone"),
        None,
    )
    .unwrap_err();
    gates.check(
        "display label without consent is rejected (LABEL_WITHOUT_CONSENT)",
        label_rejected.code() == "LABEL_WITHOUT_CONSENT",
    );

    let mut consent = AdvertisementPolicy::default();
    consent.label_consent = true;
    let labelled = Advertisement::build(
        &consent,
        synthetic_id,
        0,
        Some(9000),
        Some(9001),
        Some("Alice's phone (synthetic)"),
        None,
    );
    let unsafe_label = Advertisement::build(
        &consent,
        synthetic_id,
        0,
        Some(9000),
        Some(9001),
        Some("../secret.pdf"),
        None,
    );
    gates.check(
        "consented label is bounded/safe; path-like label rejected",
        labelled.is_ok() && unsafe_label.is_err(),
    );

    let fingerprint_rejected = Advertisement::build(
        &strict,
        synthetic_id,
        0,
        Some(9000),
        Some(9001),
        None,
        Some([0xAB; 32]),
    )
    .unwrap_err();
    gates.check(
        "strict §04 discovery rejects SPKI fingerprint disclosure without explicit Phase 4 consent",
        fingerprint_rejected.code() == "FINGERPRINT_WITHOUT_CONSENT",
    );

    let mut pairing = AdvertisementPolicy::default();
    pairing.allow_pairing_fingerprint = true;
    let pairing_ad = Advertisement::build(
        &pairing,
        synthetic_id,
        0,
        Some(9000),
        Some(9001),
        None,
        Some([0xAB; 32]),
    );
    gates.check(
        "explicit pairing policy may include fp; strict audit still rejects it",
        pairing_ad.is_ok()
            && pairing_ad
                .as_ref()
                .map(|ad| audit_advertisement(ad, &strict, 100).is_err())
                .unwrap_or(false),
    );

    let base_records = |extra_key: &str, extra_value: &str| {
        vec![
            ("v".to_string(), "1".to_string()),
            ("proto".to_string(), "1".to_string()),
            ("cap".to_string(), "0003".to_string()),
            (extra_key.to_string(), extra_value.to_string()),
        ]
    };
    let leak_cases = [
        ("device_id", "stable-device-1234", "SENSITIVE_TXT_KEY"),
        ("email", "alice@example.invalid", "SENSITIVE_TXT_KEY"),
        ("account", "account-hash-deadbeef", "SENSITIVE_TXT_KEY"),
        ("fn", "tax-return-2026.pdf", "SENSITIVE_TXT_KEY"),
        (
            "file_hash",
            "abababababababababababababababababababababababababababababababab",
            "SENSITIVE_TXT_KEY",
        ),
        ("label", "Alice's private phone", "LABEL_WITHOUT_CONSENT"),
        ("fp", &"ab".repeat(32), "FINGERPRINT_WITHOUT_CONSENT"),
        ("custom", "anything", "FORBIDDEN_TXT_KEY"),
    ];
    for (key, value, expected) in leak_cases {
        let violations = audit_txt_records(&base_records(key, value), &strict);
        gates.check_code(
            &format!("TXT leak fixture key=\"{key}\""),
            &violations,
            expected,
        );
    }

    let expired = audit_advertisement(
        ad.as_ref().unwrap(),
        &strict,
        ad.as_ref().unwrap().expires_at_ms + 1,
    )
    .unwrap_err();
    gates.check(
        "expired rendezvous advertisement is rejected (RENDEZVOUS_EXPIRED)",
        expired
            .iter()
            .any(|violation| violation.code() == "RENDEZVOUS_EXPIRED"),
    );
    let mut long_ttl = AdvertisementPolicy::default();
    long_ttl.ttl_s = 601.0;
    let long_ad = Advertisement::build(
        &long_ttl,
        synthetic_id,
        0,
        Some(9000),
        Some(9001),
        None,
        None,
    );
    gates.check(
        "rendezvous TTL above the short-lived bound is rejected",
        long_ad.err().map(|violation| violation.code()) == Some("TTL_TOO_LONG"),
    );

    let fingerprint = [0xAB; 32];
    let service = DiscoveredService {
        fullname: "Alice's private phone._fastshare._tcp.local.".to_string(),
        instance: "Alice's private phone".to_string(),
        host: "Alice-Phone.local.".to_string(),
        addresses: vec!["192.168.1.23".parse().unwrap()],
        port: 9123,
        label: Some("Alice's private phone".to_string()),
        fingerprint: Some(fingerprint),
        transport: Transport::Tcp,
    };
    let redacted = redacted_service_summary(&service);
    let redaction_ok = !redacted.contains("Alice")
        && !redacted.contains("192.168.1.23")
        && !redacted.contains(&"ab".repeat(32))
        && redacted.contains("redacted");
    gates.check(
        "default-log summary redacts label, name, address and fingerprint",
        redaction_ok,
    );
    gates.check(
        "discovery hints (even a matching fp) are never treated as trusted",
        trust_from_discovery_hint(&service, &[fingerprint]) == DiscoveryTrust::UntrustedCandidate,
    );
    gates.check(
        "automatic acceptance stays disabled in the initial release",
        !AcceptanceConsent::initial_release().automatic_accept_enabled()
            && !AcceptanceConsent {
                explicit_standing_consent: true,
            }
            .automatic_accept_enabled(),
    );

    let mut scans = ScanController::new(ScanPolicy::default());
    scans.on_share_entry(0.0);
    let active_initial = scans.is_scanning();
    let backoff_at_10 = scans.tick(10.0);
    let pulse_at_12 = scans.tick(12.0);
    let backoff_at_13 = scans.tick(13.0);
    scans.on_dismiss();
    let stopped = scans.tick(9_999.0) == ScanState::Stopped && !scans.is_scanning();
    println!("  scan budget: 10 s initial active, then quiet 2 s, 1 s rescan pulse, quiet 4 s; dismiss stops");
    gates.check(
        "scan budget is 10 s active, exponential backoff with 1 s pulses, and stops on dismissal",
        active_initial
            && backoff_at_10
                == ScanState::Backoff {
                    until_s: 12.0,
                    next_backoff_s: 2.0,
                }
            && pulse_at_12
                == ScanState::Scanning {
                    until_s: 13.0,
                    kind: ftx_discovery::privacy::ScanKind::Rescan,
                }
            && backoff_at_13
                == ScanState::Backoff {
                    until_s: 17.0,
                    next_backoff_s: 4.0,
                }
            && stopped,
    );
    gates.check(
        "capability bitset round-trips",
        CapabilityBits::parse_hex(
            &CapabilityBits::TCP_TLS
                .union(CapabilityBits::QUIC_V1)
                .to_hex(),
        ) == Some(CapabilityBits::TCP_TLS.union(CapabilityBits::QUIC_V1)),
    );
    gates.failed == 0
}

fn capability_gates(gates: &mut Gates) -> bool {
    println!("\n== M2 capability handling, VPN/permission policy and probe bounds (synthetic fixtures) ==");
    let env = EnvironmentStamp::new(
        "synthetic-build",
        "synthetic-adapter",
        "synthetic-driver",
        11,
    );
    let mut store = CapabilityStore::new(env.clone());
    let lan_record = CapabilityRecord::measured(
        &env,
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::Measured,
        Some("synthetic-peer"),
        vec![0.2, 0.3, 0.1],
        40_000_000.0,
        Some(true),
        1,
        20,
        12.0,
    );
    let record_ok = lan_record
        .as_ref()
        .map(|record| {
            store.record_observation(record.clone()).is_ok()
                && record.setup_median_s() == Some(0.2)
                && approx(record.setup_p95_s().unwrap_or(0.0), 0.3, 1e-12)
                && approx(record.failure_rate().unwrap_or(0.0), 0.05, 1e-12)
        })
        .unwrap_or(false);
    store.grant_peer_route("synthetic-peer", RouteClass::ExistingLan);
    gates.check(
        "capability record keeps setup distribution, goodput, failure rate and peer scope",
        record_ok
            && store.is_route_usable(
                RouteClass::ExistingLan,
                Transport::Tcp,
                Direction::Send,
                Some("synthetic-peer"),
            ),
    );

    let policy = NetworkPolicy::default();
    let mut state_codes = Vec::new();
    for state in [
        CapabilityState::Unsupported,
        CapabilityState::Denied,
        CapabilityState::TemporarilyUnavailable,
        CapabilityState::Requested,
    ] {
        let candidate = RouteCandidate::new(
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            state,
        )
        .with_goodput(40_000_000.0);
        state_codes.push(evaluate_candidate(&candidate, &policy).as_str());
    }
    gates.check(
        "unsupported/denied/temporarily-unavailable/requested stay distinct and ineligible",
        state_codes
            == vec![
                "ROUTE_UNSUPPORTED",
                "ROUTE_DENIED",
                "ROUTE_TEMPORARILY_UNAVAILABLE",
                "ROUTE_NOT_MEASURED",
            ],
    );

    let measured_lan = RouteCandidate::new(
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::IndependentlyConfirmed,
    )
    .with_goodput(40_000_000.0);
    let vpn_policy = NetworkPolicy {
        vpn_active: true,
        vpn_only: true,
        relay_opt_in: true,
        ..NetworkPolicy::default()
    };
    let relay_off_vpn = RouteCandidate::new(
        RouteClass::Relay,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::Measured,
    )
    .with_goodput(2_000_000.0)
    .with_relay(true, false);
    let selection = select_routes(&[measured_lan.clone(), relay_off_vpn], &vpn_policy);
    gates.check(
        "VPN-only blocks non-VPN LAN and off-tunnel relay (no fallback, VPN_POLICY_BLOCKED)",
        selection.eligible.is_empty()
            && selection.overall_failure == Some(EligibilityReason::VpnPolicyBlocked)
            && evaluate_candidate(&measured_lan, &vpn_policy)
                == EligibilityReason::VpnPolicyBlocked,
    );
    let relay_on_vpn = RouteCandidate::new(
        RouteClass::Relay,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::Measured,
    )
    .with_goodput(2_000_000.0)
    .with_relay(true, false)
    .on_vpn();
    let vpn_sel = select_routes(&[measured_lan.clone(), relay_on_vpn], &vpn_policy);
    gates.check(
        "VPN-only reports VPN_ROUTE_UNAVAILABLE rather than leaking outside the tunnel",
        vpn_sel.eligible.is_empty()
            && vpn_sel.overall_failure == Some(EligibilityReason::VpnRouteUnavailable),
    );

    let mut permission_required = NetworkPolicy::default();
    permission_required.local_network_permission = LocalNetworkPermission::Required;
    let mut permission_revoked = NetworkPolicy::default();
    permission_revoked.local_network_permission = LocalNetworkPermission::Revoked;
    gates.check(
        "local-network permission required/revoked map to distinct failure categories",
        evaluate_candidate(&measured_lan, &permission_required)
            == EligibilityReason::LocalNetworkPermissionRequired
            && evaluate_candidate(&measured_lan, &permission_revoked)
                == EligibilityReason::LocalNetworkPermissionRevoked,
    );

    let open = NetworkPolicy::default();
    let relay = RouteCandidate::new(
        RouteClass::Relay,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::Measured,
    )
    .with_goodput(2_000_000.0)
    .with_relay(true, false);
    let udp_blocked = NetworkPolicy {
        udp_blocked: true,
        ..NetworkPolicy::default()
    };
    let direct = RouteCandidate::new(
        RouteClass::DirectQuic,
        Transport::Udp,
        Direction::Send,
        CapabilityState::Measured,
    )
    .with_goodput(80_000_000.0);
    let wifi_direct = RouteCandidate::new(
        RouteClass::WifiDirect,
        Transport::Udp,
        Direction::Send,
        CapabilityState::Measured,
    )
    .with_goodput(80_000_000.0);
    gates.check(
        "relay needs explicit opt-in; UDP block and unapproved network change fail closed",
        evaluate_candidate(&relay, &open) == EligibilityReason::RelayNotOptedIn
            && evaluate_candidate(&direct, &udp_blocked) == EligibilityReason::UdpBlocked
            && evaluate_candidate(&wifi_direct, &open)
                == EligibilityReason::NetworkChangeNotApproved,
    );

    let tdls = RouteCandidate::new(
        RouteClass::Tdls,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::Measured,
    )
    .with_goodput(60_000_000.0);
    let tdls_unsupported = tdls.clone().with_tdls_support(true, true, false);
    gates.check(
        "TDLS is a LAN mode: max(LAN, TDLS) is never additive, and peer/AP/driver prerequisites are required",
        effective_lan_mode_goodput(Some(40_000_000.0), Some(60_000_000.0)) == Some(60_000_000.0)
            && effective_lan_mode_goodput(Some(40_000_000.0), Some(60_000_000.0)) != Some(100_000_000.0)
            && evaluate_candidate(&tdls_unsupported, &open) == EligibilityReason::TdlsPrerequisitesNotMet,
    );

    // Environment invalidation.
    let invalidation = store.observe_env(EnvironmentStamp::new(
        "synthetic-build",
        "synthetic-adapter",
        "synthetic-driver",
        12,
    ));
    let lan_after = store.get((RouteClass::ExistingLan, Transport::Tcp, Direction::Send));
    gates.check(
        "network-generation change invalidates measured evidence and clears stale numbers",
        invalidation == vec![(RouteClass::ExistingLan, Transport::Tcp, Direction::Send)]
            && lan_after
                .map(|record| {
                    record.state == CapabilityState::TemporarilyUnavailable
                        && record.sustained_goodput_bps.is_none()
                })
                .unwrap_or(false)
            && !store.is_route_usable(
                RouteClass::ExistingLan,
                Transport::Tcp,
                Direction::Send,
                Some("synthetic-peer"),
            ),
    );

    // Peer revocation on a fresh environment.
    let mut store2 = CapabilityStore::new(env.clone());
    if let Ok(record) = &lan_record {
        let _ = store2.record_observation(record.clone());
    }
    store2.grant_peer_route("synthetic-peer", RouteClass::ExistingLan);
    let before = store2.is_route_usable(
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        Some("synthetic-peer"),
    );
    store2.revoke_peer("synthetic-peer");
    let after = store2.is_route_usable(
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        Some("synthetic-peer"),
    );
    gates.check(
        "peer route associations are local and revocable",
        before && !after,
    );

    // Probe bounds.
    let probe_candidates = vec![
        measured_lan.clone(),
        RouteCandidate::new(
            RouteClass::Tdls,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Measured,
        )
        .with_goodput(50_000_000.0),
        direct.clone(),
        RouteCandidate::new(
            RouteClass::Usb,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Measured,
        )
        .with_goodput(90_000_000.0),
    ];
    let picker = plan_probes(
        ProbePurpose::PickerOpened { peer_paired: true },
        &probe_candidates,
        &open,
        None,
    );
    let mut preconnect_policy = open.clone();
    preconnect_policy.preconnect_enabled = true;
    let preconnect = plan_probes(
        ProbePurpose::PickerOpened { peer_paired: true },
        &probe_candidates,
        &preconnect_policy,
        None,
    );
    let unpaired = plan_probes(
        ProbePurpose::PickerOpened { peer_paired: false },
        &probe_candidates,
        &preconnect_policy,
        None,
    );
    println!(
        "  picker preflight: {:.?}, preconnect (disabled): {:?}, preconnect (enabled): {:?}",
        picker.preflight_routes, picker.preconnect_routes, preconnect.preconnect_routes
    );
    gates.check(
        "picker preflight <= 2 non-disruptive routes, no bulk probes, preconnect only when user-enabled",
        picker.preflight_routes.len() <= 2
            && picker.active_probes.is_empty()
            && picker.preconnect_routes.is_empty()
            && picker.network_changes.is_empty()
            && unpaired.preflight_routes.is_empty()
            && preconnect.preconnect_routes.len() <= 1
            && preconnect.active_probes.is_empty(),
    );
    let too_small = plan_probes(
        ProbePurpose::LargeApprovedJob {
            approved: true,
            job_bytes: 100_000_000,
            predicted_saving_fraction: 0.5,
        },
        &probe_candidates,
        &open,
        None,
    );
    let large = plan_probes(
        ProbePurpose::LargeApprovedJob {
            approved: true,
            job_bytes: 1_000_000_000,
            predicted_saving_fraction: 0.20,
        },
        &probe_candidates,
        &open,
        None,
    );
    gates.check(
        "active probes only for diagnostics or a large approved job with a clear payoff",
        too_small.active_probes.is_empty()
            && large.active_probes.len() <= 2
            && !large.active_probes.is_empty(),
    );
    gates.failed == 0
}

fn fmt_opt(value: Option<f64>, scale: f64, precision: usize, suffix: &str) -> String {
    match value {
        Some(value) => format!("{:.*}{}", precision, value / scale, suffix),
        None => "n/a".to_string(),
    }
}

fn format_batch(batch: &TrialBatch) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\n-- {} [{}] --",
        batch.trace_id,
        if batch.synthetic {
            "SYNTHETIC"
        } else {
            "RECORDED"
        }
    );
    let _ = writeln!(out, "   {}", batch.label);
    let _ = writeln!(
        out,
        "   seed={} pairs={} jitter(goodput={:.0}%, setup={:.0}%) bootstrap_resamples={}",
        batch.seed,
        batch.pairs,
        batch.jitter.goodput_pct * 100.0,
        batch.jitter.setup_pct * 100.0,
        batch.bootstrap_resamples
    );
    let _ = writeln!(
        out,
        "   {:<17} {:>7} {:>9} {:>9} {:>11} {:>9} {:>10} {:>8}",
        "policy",
        "ok/pairs",
        "median s",
        "p95 s",
        "replay MiB",
        "interrupt",
        "regret s",
        "takeover"
    );
    for policy in Policy::ALL {
        let summary = batch.summary(policy);
        let _ = writeln!(
            out,
            "   {:<17} {:>4}/{:<2} {:>9} {:>9} {:>11} {:>9} {:>10} {:>8}",
            policy.as_str(),
            summary.successes,
            summary.trials,
            fmt_opt(summary.median_elapsed_s, 1.0, 2, ""),
            fmt_opt(summary.p95_elapsed_s, 1.0, 2, ""),
            fmt_opt(summary.median_bytes_replayed, 1024.0 * 1024.0, 1, ""),
            fmt_opt(summary.median_interruptions, 1.0, 1, ""),
            fmt_opt(summary.median_route_regret_s, 1.0, 2, ""),
            summary.total_takeover_failures,
        );
    }
    let _ = writeln!(
        out,
        "   paired differences (completion_based - baseline; negative = completion_based faster):"
    );
    for comparison in &batch.comparisons {
        let verdict = if comparison.improvement_supported {
            "improvement supported (95% CI < 0)"
        } else if comparison.regression_supported {
            "regression supported (95% CI > 0)"
        } else {
            "inconclusive"
        };
        let _ = writeln!(
            out,
            "     vs {:<13} median {:<9} 95% CI [{}, {}] paired_ok={}/{} -> {}",
            comparison.baseline.as_str(),
            fmt_opt(comparison.median_difference_s, 1.0, 3, " s"),
            fmt_opt(comparison.ci95_low_s, 1.0, 3, " s"),
            fmt_opt(comparison.ci95_high_s, 1.0, 3, " s"),
            comparison.paired_successes,
            comparison.total_pairs,
            verdict
        );
    }
    out
}

fn deterministic_line(trace: &ftx_discovery::simulator::Trace) -> String {
    let completion = simulate(trace, Policy::CompletionBased);
    let lan = simulate(trace, Policy::AlwaysLan);
    let direct = simulate(trace, Policy::AlwaysDirect);
    let best = simulate(trace, Policy::BestFixed);
    format!(
        "   deterministic jitter=0 replay: completion_based {:.2} s (replay {:.1} MiB, handovers {}, takeover failures {}); always_lan {:.2} s ({}); always_direct {:.2} s ({}); best_fixed {:.2} s ({})",
        completion.elapsed_s,
        completion.bytes_replayed as f64 / (1024.0 * 1024.0),
        completion.handovers,
        completion.takeover_failures,
        lan.elapsed_s,
        if lan.success { "ok" } else { lan.reason_code.as_str() },
        direct.elapsed_s,
        if direct.success { "ok" } else { direct.reason_code.as_str() },
        best.elapsed_s,
        best.chosen_fixed_route.as_deref().unwrap_or("n/a"),
    )
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn result_json(run: &RunResult) -> String {
    format!(
        "{{\"trace_id\":{},\"policy\":{},\"variant\":{},\"synthetic\":{},\"success\":{},\"reason_code\":{},\"elapsed_s\":{},\"total_bytes\":{},\"bytes_sent\":{},\"bytes_durable\":{},\"bytes_replayed\":{},\"handovers\":{},\"voluntary_upgrades\":{},\"recovery_handovers\":{},\"interruptions\":{},\"failures\":{},\"takeover_failures\":{},\"stale_writes_rejected\":{},\"sessions\":{},\"files_committed\":{}}}",
        json_string(&run.trace_id),
        json_string(run.policy.as_str()),
        json_string(&run.variant),
        run.synthetic,
        run.success,
        json_string(&run.reason_code),
        run.elapsed_s,
        run.total_bytes,
        run.bytes_sent,
        run.bytes_durable,
        run.bytes_replayed,
        run.handovers,
        run.voluntary_upgrades,
        run.recovery_handovers,
        run.interruptions,
        run.failures,
        run.takeover_failures,
        run.stale_writes_rejected,
        run.sessions,
        run.files_committed,
    )
}

fn config_json(
    args: &Args,
    cases: &[ftx_discovery::simulator::SyntheticCase],
    deterministic: &[RunResult],
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": 1,");
    let _ = writeln!(out, "  \"tool\": \"ftx-discovery route_planner example\",");
    let _ = writeln!(out, "  \"scope\": \"offline M2/M3 planner, discovery privacy/capability gates and E06 replay; no live handover; no default changes\",");
    let _ = writeln!(out, "  \"all_builtin_cases_synthetic\": true,");
    let _ = writeln!(out, "  \"pairs\": {},", args.pairs);
    let _ = writeln!(out, "  \"bootstrap_resamples\": {},", args.bootstrap);
    let _ = writeln!(out, "  \"cases\": [");
    for (case_index, case) in cases.iter().enumerate() {
        let trace = &case.trace;
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "      \"id\": {},", json_string(&trace.id));
        let _ = writeln!(out, "      \"label\": {},", json_string(&trace.label));
        let _ = writeln!(out, "      \"synthetic\": {},", trace.synthetic);
        let _ = writeln!(out, "      \"seed\": {},", trace.seed);
        let _ = writeln!(
            out,
            "      \"direction\": {},",
            json_string(trace.direction.as_str())
        );
        let _ = writeln!(
            out,
            "      \"workload\": {},",
            json_string(trace.workload.as_str())
        );
        let _ = writeln!(out, "      \"file_count\": {},", trace.files.len());
        let _ = writeln!(out, "      \"total_bytes\": {},", trace.total_bytes());
        let _ = writeln!(out, "      \"preparation_s\": {},", trace.preparation_s);
        let _ = writeln!(out, "      \"file_commit_s\": {},", trace.file_commit_s);
        let _ = writeln!(out, "      \"final_commit_s\": {},", trace.final_commit_s);
        let _ = writeln!(out, "      \"risk_margin_s\": {},", trace.risk_margin_s);
        let _ = writeln!(
            out,
            "      \"checkpoint_bytes\": {},",
            trace.checkpoint_bytes
        );
        let _ = writeln!(
            out,
            "      \"checkpoint_seconds\": {},",
            trace.checkpoint_seconds
        );
        let _ = writeln!(out, "      \"handover_cost_s\": {},", trace.handover_cost_s);
        let _ = writeln!(
            out,
            "      \"verify_write_bps\": {},",
            trace
                .verify_write_bps
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string())
        );
        let _ = writeln!(
            out,
            "      \"local_read_bps\": {},",
            trace
                .local_read_bps
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string())
        );
        let _ = writeln!(
            out,
            "      \"jitter\": {{\"goodput_pct\": {}, \"setup_pct\": {}}},",
            case.jitter.goodput_pct, case.jitter.setup_pct
        );
        let _ = writeln!(out, "      \"routes\": [");
        for (route_index, route) in trace.routes.iter().enumerate() {
            let comma = if route_index + 1 == trace.routes.len() {
                ""
            } else {
                ","
            };
            let _ = writeln!(
                out,
                "        {{\"id\": {}, \"class\": {}, \"transport\": {}, \"arrival_s\": {}, \"setup_s\": {}, \"goodput_bps\": {}, \"coexistence\": {}, \"allow_serial_switch\": {}}}{}",
                json_string(&route.id),
                json_string(route.class.as_str()),
                json_string(match route.transport { Transport::Tcp => "tcp", Transport::Udp => "udp" }),
                route.arrival_s,
                route.setup_s,
                route.goodput_bps,
                route.coexistence,
                route.allow_serial_switch,
                comma
            );
        }
        let _ = writeln!(out, "      ]");
        let _ = writeln!(
            out,
            "    }}{}",
            if case_index + 1 == cases.len() {
                ""
            } else {
                ","
            }
        );
    }
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, "  \"deterministic_runs\": [");
    for (index, run) in deterministic.iter().enumerate() {
        let _ = writeln!(
            out,
            "    {}{}",
            result_json(run),
            if index + 1 == deterministic.len() {
                ""
            } else {
                ","
            }
        );
    }
    let _ = writeln!(out, "  ]");
    let _ = writeln!(out, "}}");
    out
}

fn write_jsonl_output(
    path: &Path,
    args: &Args,
    cases: &[ftx_discovery::simulator::SyntheticCase],
) -> Result<(usize, usize, u64), String> {
    let mut all_events: Vec<RunEvent> = Vec::new();
    let mut deterministic_runs: Vec<RunResult> = Vec::new();
    let mut runs_checked = 0usize;
    for case in cases {
        for policy in Policy::ALL {
            let run = simulate(&case.trace, policy);
            let verdict = recompute_verdict(&run.events).map_err(|error| {
                format!(
                    "evaluator rejected {} / {}: {error}",
                    case.trace.id,
                    policy.as_str()
                )
            })?;
            let identical = verdict.success == run.success
                && verdict.reason_code == run.reason_code
                && verdict.bytes_sent == run.bytes_sent
                && verdict.bytes_durable == run.bytes_durable
                && verdict.bytes_replayed == run.bytes_replayed
                && verdict.handovers == run.handovers
                && approx(verdict.elapsed_s, run.elapsed_s, 1e-9);
            if !identical {
                return Err(format!(
                    "evaluator verdict differs for {} / {}",
                    case.trace.id,
                    policy.as_str()
                ));
            }
            runs_checked += 1;
            all_events.extend(run.events.clone());
            deterministic_runs.push(run);
        }
    }
    // The event file itself is byte-for-byte deterministic for unchanged inputs.
    let jsonl = events_to_jsonl(&all_events);
    let digest = fnv1a64(jsonl.as_bytes());
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("creating {}: {error}", parent.display()))?;
        }
    }
    std::fs::write(path, jsonl.as_bytes())
        .map_err(|error| format!("writing {}: {error}", path.display()))?;
    let mut config_path = path.as_os_str().to_os_string();
    config_path.push(".config.json");
    let config_path = PathBuf::from(config_path);
    let config = config_json(args, cases, &deterministic_runs);
    std::fs::write(&config_path, config.as_bytes())
        .map_err(|error| format!("writing {}: {error}", config_path.display()))?;
    println!(
        "  JSONL events: {} events across {} deterministic synthetic runs -> {} (fnv1a64=0x{digest:016x})",
        all_events.len(),
        runs_checked,
        path.display()
    );
    println!("  configuration snapshot -> {}", config_path.display());
    Ok((all_events.len(), runs_checked, digest))
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("error: {error}\n\n{}", usage());
            return ExitCode::from(2);
        }
    };
    if args.help {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }

    println!("FastShare M2/M3 offline planner, discovery gates and replay simulator");
    println!("Scope: offline only. No live handover is performed and no default behaviour of Advertiser/browse/connect_first is changed.");
    println!(
        "All built-in replay workloads are SYNTHETIC planning traces, not device measurements."
    );

    let mut gates = Gates::default();
    scheduler_anchors(&mut gates);
    privacy_gates(&mut gates);
    capability_gates(&mut gates);

    let cases = synthetic_cases();
    for case in &cases {
        let batch = run_paired_trials(&case.trace, args.pairs, case.jitter, args.bootstrap);
        println!("\n== E06 replay comparison (synthetic paired trials) ==");
        print!("{}", format_batch(&batch));
        println!("{}", deterministic_line(&case.trace));
        // Gate: completion-based must always finish with every byte durable and verified.
        let run_ok = batch.trials.iter().all(|trial| {
            trial.completion_based.events.is_empty()
                || recompute_verdict(&trial.completion_based.events)
                    .map(|v| v.success && v.bytes_durable == trial.completion_based.total_bytes)
                    .unwrap_or(false)
        });
        if !run_ok {
            gates.failed += 1;
            println!("  [FAIL] completion_based event logs are complete and consistent");
        }
    }

    let mut evaluator_ok = true;
    if let Some(path) = &args.jsonl {
        println!("\n== Machine-readable output ==");
        match write_jsonl_output(path, &args, &cases) {
            Ok((_events, runs, _digest)) => {
                gates.passed += 1;
                println!("  [PASS] independent evaluator recomputed {runs} deterministic runs from immutable events");
            }
            Err(error) => {
                gates.failed += 1;
                evaluator_ok = false;
                println!("  [FAIL] {error}");
            }
        }
    }

    println!(
        "\n== Summary ==\n  gates passed: {}, failed: {}; replay cases: {} (all synthetic); pairs per case: {}; bootstrap resamples: {}",
        gates.passed,
        gates.failed,
        cases.len(),
        args.pairs,
        args.bootstrap
    );
    println!("  Reproduce:");
    println!("    cargo test -p ftx-discovery");
    println!(
        "    cargo run -p ftx-discovery --example route_planner -- --pairs {} --bootstrap {}{}",
        args.pairs,
        args.bootstrap,
        args.jsonl
            .as_ref()
            .map(|path| format!(" --jsonl {}", path.display()))
            .unwrap_or_default()
    );

    if gates.failed == 0 && evaluator_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
