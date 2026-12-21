//! End-to-end checks of the public M2/M3 offline API: privacy gates,
//! capability policy, cost model/hysteresis and replay simulator.

use ftx_discovery::capability::{
    effective_lan_mode_goodput, evaluate_candidate, plan_probes, select_routes, CapabilityRecord,
    CapabilityState, CapabilityStore, Direction, EligibilityReason, EnvironmentStamp,
    LocalNetworkPermission, NetworkPolicy, ProbePurpose, RouteCandidate, RouteClass,
};
use ftx_discovery::planner::{
    crossover_bytes, estimate_prepared_file, preview_overlap, CandidateRemaining, EstimateBasis,
    HandoverDecision, HandoverObservation, HysteresisConfig, HysteresisController, RouteCost,
    StayReason, SwitchKind, SwitchPreconditions,
};
use ftx_discovery::privacy::{
    audit_advertisement, audit_txt_records, redacted_service_summary, trust_from_discovery_hint,
    AcceptanceConsent, Advertisement, AdvertisementPolicy, DiscoveryTrust, RendezvousId,
    ScanController, ScanPolicy, ScanState,
};
use ftx_discovery::simulator::{
    event_to_json, events_to_jsonl, recompute_verdict, run_paired_trials, run_trial, simulate,
    synthetic_cases, FailureTrigger, Jitter, Policy, RouteProfile, Trace, WriterGate,
};
use ftx_discovery::{DiscoveredService, Transport};

const MB: f64 = 1_000_000.0;

fn close(actual: f64, expected: f64, tolerance: f64) {
    assert!(
        (actual - expected).abs() <= tolerance,
        "expected {expected}, got {actual}"
    );
}

#[test]
fn spec_section_06_anchors_hold_through_the_public_api() {
    let lan = |mb: f64| estimate_prepared_file((mb * MB) as u64, 0.1, 40.0 * MB, 0.0).unwrap();
    let direct = |mb: f64| estimate_prepared_file((mb * MB) as u64, 3.0, 100.0 * MB, 0.0).unwrap();
    close(lan(10.0), 0.35, 1e-9);
    close(direct(10.0), 3.10, 1e-9);
    close(lan(100.0), 2.60, 1e-9);
    close(direct(100.0), 4.00, 1e-9);
    close(lan(500.0), 12.60, 1e-9);
    close(direct(500.0), 8.00, 1e-9);
    close(lan(1000.0), 25.10, 1e-9);
    close(direct(1000.0), 13.00, 1e-9);
    assert!(lan(100.0) < direct(100.0));
    assert!(direct(500.0) < lan(500.0));

    let crossover = crossover_bytes(0.1, 40.0 * MB, 3.0, 100.0 * MB)
        .unwrap()
        .unwrap();
    close(crossover / MB, 193.333_333_333, 1e-6);

    let cost = |route: RouteClass, transport: Transport, setup: f64, mb_s: f64| RouteCost {
        route,
        transport,
        remaining_route_setup_s: setup,
        wire_goodput_bps: mb_s * MB,
        handoff_cost_s: 0.0,
        basis: EstimateBasis::MeasuredEndToEnd,
    };
    let preview = preview_overlap(
        1_000_000_000,
        cost(RouteClass::ExistingLan, Transport::Tcp, 0.1, 40.0),
        cost(RouteClass::DirectQuic, Transport::Udp, 3.0, 100.0),
    )
    .unwrap();
    close(preview.stay_finish_s, 25.10, 1e-9);
    close(preview.switch_finish_s, 11.84, 1e-9);
    close(preview.earliest_finish_s, 11.84, 1e-9);
    close(preview.bytes_moved_before_candidate_ready / MB, 116.0, 1e-9);
    close(preview.remaining_bytes_at_candidate_ready / MB, 884.0, 1e-9);
}

#[test]
fn discovery_privacy_gates_fail_closed_and_keep_logs_clean() {
    let strict = AdvertisementPolicy::default();
    let id = RendezvousId::from_secure_random([0x3c; 16]);
    let ad = Advertisement::build(&strict, id, 1_000, Some(9000), Some(9001), None, None).unwrap();
    let keys: Vec<String> = ad.txt_records().into_iter().map(|(key, _)| key).collect();
    assert_eq!(keys, vec!["cap", "proto", "v"]);
    assert!(audit_advertisement(&ad, &strict, 2_000).is_ok());

    // A label needs consent; a pairing fingerprint needs explicit Phase 4 consent.
    let no_label = Advertisement::build(
        &strict,
        id,
        1_000,
        Some(9000),
        Some(9001),
        Some("Desk PC"),
        None,
    )
    .unwrap_err();
    assert_eq!(no_label.code(), "LABEL_WITHOUT_CONSENT");
    let no_fp = Advertisement::build(
        &strict,
        id,
        1_000,
        Some(9000),
        Some(9001),
        None,
        Some([9; 32]),
    )
    .unwrap_err();
    assert_eq!(no_fp.code(), "FINGERPRINT_WITHOUT_CONSENT");

    // Sensitive TXT records from a hostile or buggy peer are rejected by code.
    let hostile = vec![
        ("v".to_string(), "1".to_string()),
        ("proto".to_string(), "1".to_string()),
        ("cap".to_string(), "0003".to_string()),
        ("device_id".to_string(), "stable-id".to_string()),
        ("filename".to_string(), "secret.pdf".to_string()),
    ];
    let codes: Vec<&str> = audit_txt_records(&hostile, &strict)
        .iter()
        .map(|violation| violation.code())
        .collect();
    assert!(codes.contains(&"SENSITIVE_TXT_KEY"));

    let expired = audit_advertisement(&ad, &strict, ad.expires_at_ms + 1).unwrap_err();
    assert_eq!(expired[0].code(), "RENDEZVOUS_EXPIRED");

    let fingerprint = [0x44; 32];
    let service = DiscoveredService {
        fullname: "Alice Phone._fastshare._tcp.local.".into(),
        instance: "Alice Phone".into(),
        host: "Alice-Phone.local.".into(),
        addresses: vec!["10.0.0.7".parse().unwrap()],
        port: 9000,
        label: Some("Alice Phone".into()),
        fingerprint: Some(fingerprint),
        transport: Transport::Tcp,
    };
    let summary = redacted_service_summary(&service);
    assert!(!summary.contains("Alice"));
    assert!(!summary.contains("10.0.0.7"));
    assert!(!summary.contains(&"44".repeat(32)));
    assert_eq!(
        trust_from_discovery_hint(&service, &[fingerprint]),
        DiscoveryTrust::UntrustedCandidate
    );
    assert!(!AcceptanceConsent::initial_release().automatic_accept_enabled());

    let mut scans = ScanController::new(ScanPolicy::default());
    scans.on_share_entry(0.0);
    assert!(scans.is_scanning());
    scans.tick(10.0);
    assert!(!scans.is_scanning());
    scans.tick(12.0);
    assert!(scans.is_scanning());
    scans.on_dismiss();
    assert_eq!(scans.tick(1_000.0), ScanState::Stopped);
}

#[test]
fn capability_policy_protects_vpn_permissions_and_tdls() {
    let env = EnvironmentStamp::new("build", "adapter", "driver", 1);
    let mut store = CapabilityStore::new(env.clone());
    let record = CapabilityRecord::measured(
        &env,
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::Measured,
        Some("peer"),
        vec![0.1, 0.2],
        40.0 * MB,
        Some(true),
        0,
        5,
        1.0,
    )
    .unwrap();
    store.record_observation(record).unwrap();
    store.grant_peer_route("peer", RouteClass::ExistingLan);
    assert!(store.is_route_usable(
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        Some("peer")
    ));
    let invalidated = store.observe_env(EnvironmentStamp::new("build", "adapter", "driver", 2));
    assert_eq!(invalidated.len(), 1);
    assert_eq!(
        store
            .get((RouteClass::ExistingLan, Transport::Tcp, Direction::Send))
            .unwrap()
            .state,
        CapabilityState::TemporarilyUnavailable
    );
    assert!(!store.is_route_usable(
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        Some("peer")
    ));

    let lan = RouteCandidate::new(
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::Measured,
    )
    .with_goodput(40.0 * MB);
    let vpn_only = NetworkPolicy {
        vpn_active: true,
        vpn_only: true,
        ..NetworkPolicy::default()
    };
    let selection = select_routes(std::slice::from_ref(&lan), &vpn_only);
    assert!(selection.eligible.is_empty());
    assert_eq!(
        selection.overall_failure,
        Some(EligibilityReason::VpnPolicyBlocked)
    );

    let denied = NetworkPolicy {
        local_network_permission: LocalNetworkPermission::Revoked,
        ..NetworkPolicy::default()
    };
    assert_eq!(
        evaluate_candidate(&lan, &denied),
        EligibilityReason::LocalNetworkPermissionRevoked
    );

    let tdls = RouteCandidate::new(
        RouteClass::Tdls,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::Measured,
    )
    .with_goodput(60.0 * MB);
    assert_eq!(
        effective_lan_mode_goodput(Some(40.0 * MB), Some(60.0 * MB)),
        Some(60.0 * MB)
    );
    let picker = plan_probes(
        ProbePurpose::PickerOpened { peer_paired: true },
        &[
            lan.clone(),
            tdls.clone(),
            RouteCandidate::new(
                RouteClass::DirectQuic,
                Transport::Udp,
                Direction::Send,
                CapabilityState::Measured,
            )
            .with_goodput(80.0 * MB),
        ],
        &NetworkPolicy::default(),
        None,
    );
    assert_eq!(picker.preflight_routes.len(), 2);
    assert!(picker.active_probes.is_empty());
    assert!(picker.preconnect_routes.is_empty());
    assert!(picker.network_changes.is_empty());
}

#[test]
fn hysteresis_public_contract_is_advisory_and_safe() {
    let preconditions = SwitchPreconditions {
        candidate_authenticated: true,
        fresh_session_ready: true,
        receiver_durable_offset_known: true,
        coexistence_available: true,
        allow_serial_switch: false,
    };
    let candidate = |remaining_s: f64| CandidateRemaining {
        route: RouteClass::DirectQuic,
        remaining_s,
        eligible: true,
        preconditions,
    };
    let observe = |remaining_s: f64, candidate_s: f64| HandoverObservation {
        current_route: RouteClass::ExistingLan,
        current_healthy: true,
        current_remaining_s: remaining_s,
        candidates: vec![candidate(candidate_s)],
    };
    let mut controller = HysteresisController::new(HysteresisConfig::default());
    controller.start(0.0, RouteClass::ExistingLan);
    assert!(matches!(
        controller.observe(9.0, &observe(100.0, 10.0)),
        HandoverDecision::Stay {
            reason: StayReason::CooldownActive { .. }
        }
    ));
    assert!(matches!(
        controller.observe(10.0, &observe(100.0, 86.0)),
        HandoverDecision::Stay {
            reason: StayReason::BelowThreshold { .. }
        }
    ));
    assert!(matches!(
        controller.observe(10.5, &observe(100.0, 85.0)),
        HandoverDecision::Stay {
            reason: StayReason::AwaitingConfirmation { .. }
        }
    ));
    assert!(matches!(
        controller.observe(11.0, &observe(100.0, 85.0)),
        HandoverDecision::Switch {
            kind: SwitchKind::VoluntaryUpgrade,
            ..
        }
    ));
    assert!(matches!(
        controller.observe(25.0, &observe(100.0, 5.0)),
        HandoverDecision::Stay {
            reason: StayReason::VoluntaryUpgradeUsed
        }
    ));
    controller.begin_file(26.0);
    assert!(matches!(
        controller.observe(26.0, &observe(100.0, 5.0)),
        HandoverDecision::Stay {
            reason: StayReason::AwaitingConfirmation { .. }
        }
    ));
    assert!(matches!(
        controller.observe(26.5, &observe(100.0, 5.0)),
        HandoverDecision::Switch {
            kind: SwitchKind::VoluntaryUpgrade,
            ..
        }
    ));

    // Unsafe handover is blocked rather than forced.
    let mut blocked = HysteresisController::new(HysteresisConfig::default());
    blocked.start(0.0, RouteClass::ExistingLan);
    let mut unsafe_candidate = candidate(10.0);
    unsafe_candidate.preconditions.candidate_authenticated = false;
    let obs = |candidate: CandidateRemaining| HandoverObservation {
        current_route: RouteClass::ExistingLan,
        current_healthy: true,
        current_remaining_s: 100.0,
        candidates: vec![candidate],
    };
    blocked.observe(10.0, &obs(unsafe_candidate.clone()));
    assert!(matches!(
        blocked.observe(10.5, &obs(unsafe_candidate.clone())),
        HandoverDecision::Blocked {
            kind: SwitchKind::VoluntaryUpgrade,
            ..
        }
    ));
    assert!(matches!(
        blocked.observe(11.0, &obs(unsafe_candidate)),
        HandoverDecision::Stay {
            reason: StayReason::NoEligibleCandidate
        }
    ));

    // Failure triggers immediate recovery without waiting for the cooldown.
    let mut recovery = HysteresisController::new(HysteresisConfig::default());
    recovery.start(0.0, RouteClass::ExistingLan);
    let failure = HandoverObservation {
        current_route: RouteClass::ExistingLan,
        current_healthy: false,
        current_remaining_s: 100.0,
        candidates: vec![candidate(20.0)],
    };
    assert!(matches!(
        recovery.observe(1.0, &failure),
        HandoverDecision::Switch {
            kind: SwitchKind::FailureRecovery,
            ..
        }
    ));
}

fn failing_trace() -> Trace {
    let lan = RouteProfile {
        id: "lan".into(),
        class: RouteClass::ExistingLan,
        transport: Transport::Tcp,
        arrival_s: 0.0,
        setup_s: 0.1,
        goodput_bps: 60.0 * MB,
        coexistence: true,
        allow_serial_switch: false,
        failure: Some(FailureTrigger::AtTime { t_s: 10.6 }),
        repair_s: None,
    };
    let direct = RouteProfile {
        id: "direct".into(),
        class: RouteClass::DirectQuic,
        transport: Transport::Udp,
        arrival_s: 4.0,
        setup_s: 2.0,
        goodput_bps: 140.0 * MB,
        coexistence: true,
        allow_serial_switch: false,
        failure: None,
        repair_s: None,
    };
    Trace {
        id: "integration-forced-loss".into(),
        label: "synthetic: integration forced loss during takeover".into(),
        synthetic: true,
        seed: 99,
        direction: Direction::Send,
        workload: ftx_discovery::planner::WorkloadKind::LargeFile,
        files: vec![3_000_000_000],
        control_bytes_per_file: 4096,
        preparation_s: 0.3,
        file_commit_s: 0.05,
        final_commit_s: 0.05,
        risk_margin_s: 0.05,
        checkpoint_bytes: 64 * 1024 * 1024,
        checkpoint_seconds: 1.5,
        handover_cost_s: 0.3,
        verify_write_bps: Some(300.0 * MB),
        local_read_bps: Some(180.0 * MB),
        max_time_s: 3600.0,
        routes: vec![lan, direct],
    }
}

#[test]
fn simulator_handles_takeover_loss_stale_writers_and_recomputable_events() {
    // Writer gate rejects late writes from a replaced session generation.
    let mut gate = WriterGate::new();
    let gen1 = gate.begin_generation();
    assert!(gate.apply_durable_write(gen1, 100).is_ok());
    let gen2 = gate.begin_generation();
    assert!(gate.apply_durable_write(gen1, 200).is_err());
    assert!(gate.apply_durable_write(gen2, 200).is_ok());

    let trace = failing_trace();
    assert!(trace.validate().is_ok());
    let run = simulate(&trace, Policy::CompletionBased);
    assert!(run.success);
    assert_eq!(run.takeover_failures, 1);
    assert_eq!(run.failures, 1);
    assert_eq!(run.interruptions, 2);
    assert_eq!(run.voluntary_upgrades, 1);
    assert!(run.bytes_replayed > 0);
    assert_eq!(run.bytes_durable, trace.total_bytes());
    assert_eq!(run.bytes_sent, run.total_bytes + run.bytes_replayed);
    assert!(run.stale_writes_rejected >= 1);

    let verdict = recompute_verdict(&run.events).unwrap();
    assert!(verdict.consistent && verdict.success);
    assert_eq!(verdict.bytes_durable, run.bytes_durable);
    let jsonl = events_to_jsonl(&run.events);
    assert_eq!(jsonl.lines().count(), run.events.len());
    for event in &run.events {
        let line = event_to_json(event);
        assert!(line.starts_with('{') && line.ends_with('}'));
        assert!(line.contains("\"resource_samples\":null"));
        assert!(line.contains("\"synthetic\":true"));
    }
    // A stale generation record cannot silently claim success.
    let mut tampered = run.events.clone();
    let terminal = tampered.last_mut().unwrap();
    terminal.bytes_durable -= 1;
    assert!(recompute_verdict(&tampered).is_err());

    // Always-LAN fails permanently on this trace and stays in the denominator.
    let lan = simulate(&trace, Policy::AlwaysLan);
    assert!(!lan.success);
    assert_eq!(lan.reason_code, "NO_ROUTE_AVAILABLE");
    assert!(recompute_verdict(&lan.events).is_ok());
}

#[test]
fn synthetic_cases_paired_trials_and_bootstrap_are_reproducible() {
    let cases = synthetic_cases();
    assert_eq!(cases.len(), 5);
    for case in &cases {
        assert!(case.trace.synthetic);
        assert!(case.trace.label.starts_with("synthetic:"));
        assert!(case.trace.validate().is_ok());
    }
    let album = cases
        .iter()
        .find(|case| case.trace.id == "synthetic-album-2000-photos-usb-arrival")
        .unwrap();
    assert_eq!(album.trace.files.len(), 2000);
    assert_eq!(album.trace.total_bytes(), 4_000_000_000);

    let case = cases
        .iter()
        .find(|case| case.trace.id == "synthetic-10gb-video-late-direct")
        .unwrap();
    let batch_a = run_paired_trials(&case.trace, 6, case.jitter, 300);
    let batch_b = run_paired_trials(&case.trace, 6, case.jitter, 300);
    assert_eq!(batch_a, batch_b);
    assert_eq!(batch_a.trials.len(), 6);
    for trial in &batch_a.trials {
        assert!(trial.completion_based.success);
        assert!(trial.best_fixed.success);
        assert!(trial.completion_based.bytes_durable == trial.completion_based.total_bytes);
        assert!(trial.best_fixed.elapsed_s <= trial.always_lan.elapsed_s + 1e-9);
        assert!(trial.best_fixed.elapsed_s <= trial.always_direct.elapsed_s + 1e-9);
        assert!(
            recompute_verdict(&trial.completion_based.events)
                .unwrap()
                .success
        );
    }
    let comparison = batch_a
        .comparison(Policy::CompletionBased, Policy::BestFixed)
        .unwrap();
    assert_eq!(comparison.paired_successes, 6);
    let median = comparison.median_difference_s.unwrap();
    assert!(comparison.ci95_low_s.unwrap() <= median + 1e-12);
    assert!(comparison.ci95_high_s.unwrap() >= median - 1e-12);
    assert!(
        comparison.improvement_supported,
        "late direct: overlapped start then direct beats fixed direct"
    );

    // Same trial seed and jitter reproduce identical policy results.
    let seed = ftx_discovery::simulator::mix_seed(case.trace.seed, 2);
    let a = run_trial(&case.trace, 2, &case.jitter);
    let b = run_trial(&case.trace, 2, &case.jitter);
    assert_eq!(a, b);
    assert_eq!(a.seed, seed);
    // Zero jitter leaves route parameters unchanged.
    let none = run_trial(&case.trace, 0, &Jitter::NONE);
    assert_eq!(
        none.completion_based.elapsed_s,
        simulate(&case.trace, Policy::CompletionBased).elapsed_s
    );
}
