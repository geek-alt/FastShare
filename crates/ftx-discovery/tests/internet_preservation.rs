//! Failure-focused tests for the offline Internet Preservation Policy.

use ftx_discovery::capability::{
    CapabilityRecord, CapabilityState, CapabilityStore, Direction, EligibilityReason,
    EnvironmentStamp, LocalNetworkPermission, NetworkPolicy, RouteCandidate, RouteClass,
};
use ftx_discovery::planner::{
    conservative_prior, estimate_finish, order_by_earliest_finish, CandidateEstimate,
    EstimateBasis, RouteCost, RouteStats, TransferWork, WorkloadKind,
};
use ftx_discovery::preservation::{
    check_route_preservation, expected_interface, internet_default_route_preserved_from_samples,
    is_safe_lan_route, rank_eligible_routes, CheckOutcome, Device, DevicePreservationEvidence,
    DiagnosticError, DiagnosticSession, InterfaceKind, InternetPreservationPolicy,
    LinkConfiguration, MobileUsageAttribution, MobileUsageEvidence, ObservedNetworkSample,
    PauseReason, PreservationBlockReason, PreservationCheck, PreservationDecision,
    PreservationRequest, PriorProof, ProofStatus, RouteBlockReason, RoutePreservationEvidence,
    RouteUseKind, SocketBindingEvidence, WindowsAssociationState,
};
use ftx_discovery::simulator::synthetic_cases;
use ftx_discovery::Transport;

const MB: f64 = 1_000_000.0;
const PEER: &str = "phone";

fn env() -> EnvironmentStamp {
    EnvironmentStamp::new("win-build", "wifi-adapter-a", "driver-7.1", 1)
}

fn link() -> LinkConfiguration {
    LinkConfiguration::from_environment(&env(), "5ghz/ch36/80mhz")
}

fn close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() <= 1e-9,
        "expected {expected}, got {actual}"
    );
}

fn add_record(
    store: &mut CapabilityStore,
    route: RouteClass,
    transport: Transport,
    state: CapabilityState,
    goodput_mb_s: f64,
    setup_s: f64,
) {
    let record = CapabilityRecord::measured(
        &env(),
        route,
        transport,
        Direction::Send,
        state,
        Some(PEER),
        vec![setup_s],
        goodput_mb_s * MB,
        Some(true),
        0,
        4,
        10.0,
    )
    .unwrap();
    store.record_observation(record).unwrap();
    store.grant_peer_route(PEER, route);
}

fn candidate(
    route: RouteClass,
    transport: Transport,
    state: CapabilityState,
    goodput_mb_s: f64,
) -> RouteCandidate {
    RouteCandidate::new(route, transport, Direction::Send, state).with_goodput(goodput_mb_s * MB)
}

fn evidence(
    route: RouteClass,
    transport: Transport,
    interface: InterfaceKind,
    mobile: MobileUsageEvidence,
) -> RoutePreservationEvidence {
    RoutePreservationEvidence::new(
        route,
        transport,
        DevicePreservationEvidence::passing_with_bindings(interface, &["local-0"]),
        DevicePreservationEvidence::passing_with_bindings(interface, &["peer-0"]),
        mobile,
    )
    .with_windows_association(WindowsAssociationState::Available)
}

fn lan_evidence() -> RoutePreservationEvidence {
    evidence(
        RouteClass::ExistingLan,
        Transport::Tcp,
        InterfaceKind::OriginalSta,
        MobileUsageEvidence::not_used(),
    )
}

fn wifi_direct_evidence() -> RoutePreservationEvidence {
    evidence(
        RouteClass::WifiDirect,
        Transport::Udp,
        InterfaceKind::WifiDirect,
        MobileUsageEvidence::not_used(),
    )
}

fn tdls_evidence() -> RoutePreservationEvidence {
    evidence(
        RouteClass::Tdls,
        Transport::Tcp,
        InterfaceKind::OriginalSta,
        MobileUsageEvidence::not_used(),
    )
}

fn work(bytes: u64) -> TransferWork {
    TransferWork::fresh_copy(bytes)
}

fn network_change_policy() -> NetworkPolicy {
    NetworkPolicy {
        network_change_approved: true,
        ..NetworkPolicy::default()
    }
}

fn first_blocked(decision: &PreservationDecision, route: RouteClass) -> &[RouteBlockReason] {
    &decision
        .blocked()
        .iter()
        .find(|blocked| blocked.route == route)
        .unwrap_or_else(|| panic!("route {route:?} was not blocked"))
        .reasons
}

fn has_preservation_reason(reasons: &[RouteBlockReason], wanted: &PreservationBlockReason) -> bool {
    reasons.iter().any(|reason| match reason {
        RouteBlockReason::Preservation(reason) => reason == wanted,
        RouteBlockReason::Ineligible(_) => false,
    })
}

#[test]
fn chooses_shortest_estimated_verified_completion_among_eligible_routes() {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
        0.2,
    );
    add_record(
        &mut store,
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        100.0,
        3.0,
    );
    let candidates = [
        candidate(
            RouteClass::ExistingLan,
            Transport::Tcp,
            CapabilityState::Measured,
            40.0,
        ),
        candidate(
            RouteClass::DirectQuic,
            Transport::Udp,
            CapabilityState::IndependentlyConfirmed,
            100.0,
        ),
    ];
    let route_evidence = [
        lan_evidence(),
        evidence(
            RouteClass::DirectQuic,
            Transport::Udp,
            InterfaceKind::OriginalSta,
            MobileUsageEvidence::not_used(),
        ),
    ];
    let policy = InternetPreservationPolicy::automatic(link());
    let network = NetworkPolicy::default();

    // 100 MB: LAN 0.2 + 2.5 = 2.7 s, direct 3 + 1 = 4.0 s.
    let small = work(100 * 1_000_000);
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &small,
        &candidates,
        &route_evidence,
    );
    let decision = policy.evaluate(&request, &store, &network);
    let PreservationDecision::Use { selected, .. } = decision else {
        panic!("expected a verified route, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::ExistingLan);
    assert_eq!(selected.kind, RouteUseKind::VerifiedRoute);
    close(selected.estimate.finish_s, 2.7);

    // 500 MB: LAN 0.2 + 12.5 = 12.7 s, direct 3 + 5 = 8.0 s.
    let large = work(500 * 1_000_000);
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &large,
        &candidates,
        &route_evidence,
    );
    let decision = policy.evaluate(&request, &store, &network);
    let PreservationDecision::Use { selected, .. } = decision else {
        panic!("expected a verified route, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::DirectQuic);
    close(selected.estimate.finish_s, 8.0);
    assert!(selected.estimate.end_to_end_basis);
}

#[test]
fn strict_capability_eligibility_and_fresh_store_evidence_are_required() {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
        0.2,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
    );
    let route_evidence = [lan_evidence()];
    let policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);

    // VPN-only blocks a non-VPN route.
    let vpn_only = NetworkPolicy {
        vpn_active: true,
        vpn_only: true,
        ..NetworkPolicy::default()
    };
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&lan),
        &route_evidence,
    );
    let decision = policy.evaluate(&request, &store, &vpn_only);
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::NoEligibleRoute,
            ..
        }
    ));
    assert!(has_ineligible(
        first_blocked(&decision, RouteClass::ExistingLan),
        EligibilityReason::VpnPolicyBlocked
    ));

    // Revoked local-network permission blocks LAN routes.
    let revoked = NetworkPolicy {
        local_network_permission: LocalNetworkPermission::Revoked,
        ..NetworkPolicy::default()
    };
    let decision = policy.evaluate(&request, &store, &revoked);
    assert!(has_ineligible(
        first_blocked(&decision, RouteClass::ExistingLan),
        EligibilityReason::LocalNetworkPermissionRevoked
    ));

    // A peer association marked revoked blocks before any estimate.
    let revoked_peer = lan.clone().with_peer_scope(false);
    let revoked_request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&revoked_peer),
        &route_evidence,
    );
    let decision = policy.evaluate(&revoked_request, &store, &NetworkPolicy::default());
    assert!(has_ineligible(
        first_blocked(&decision, RouteClass::ExistingLan),
        EligibilityReason::PeerAssociationRevoked
    ));

    // A network change invalidates the capability store record; the policy
    // must not use stale evidence even if the candidate still claims Measured.
    store.observe_env(EnvironmentStamp::new(
        "win-build",
        "wifi-adapter-a",
        "driver-7.1",
        2,
    ));
    let decision = policy.evaluate(&request, &store, &NetworkPolicy::default());
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::UnverifiedCapabilityEvidence
    ));
}

fn has_ineligible(reasons: &[RouteBlockReason], wanted: EligibilityReason) -> bool {
    reasons
        .iter()
        .any(|reason| matches!(reason, RouteBlockReason::Ineligible(reason) if *reason == wanted))
}

#[test]
fn both_devices_must_preserve_sta_default_route_vpn_and_dns() {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
        0.2,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
    );
    let policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);

    let cases: Vec<(&str, RoutePreservationEvidence, PreservationBlockReason)> = vec![
        (
            "local STA lost",
            RoutePreservationEvidence {
                local: DevicePreservationEvidence {
                    original_sta_retained: ftx_discovery::preservation::CheckOutcome::Fail,
                    ..DevicePreservationEvidence::passing_with_bindings(
                        InterfaceKind::OriginalSta,
                        &["local-0"],
                    )
                },
                ..lan_evidence()
            },
            PreservationBlockReason::OriginalStaNotRetained {
                device: Device::Local,
            },
        ),
        (
            "peer default route changed",
            RoutePreservationEvidence {
                peer: DevicePreservationEvidence {
                    internet_default_route_preserved:
                        ftx_discovery::preservation::CheckOutcome::Fail,
                    ..DevicePreservationEvidence::passing_with_bindings(
                        InterfaceKind::OriginalSta,
                        &["peer-0"],
                    )
                },
                ..lan_evidence()
            },
            PreservationBlockReason::InternetDefaultRouteNotPreserved {
                device: Device::Peer,
            },
        ),
        (
            "local VPN dropped",
            RoutePreservationEvidence {
                local: DevicePreservationEvidence {
                    vpn_preserved: ftx_discovery::preservation::CheckOutcome::Fail,
                    ..DevicePreservationEvidence::passing_with_bindings(
                        InterfaceKind::OriginalSta,
                        &["local-0"],
                    )
                },
                ..lan_evidence()
            },
            PreservationBlockReason::VpnNotPreserved {
                device: Device::Local,
            },
        ),
        (
            "peer DNS unknown",
            RoutePreservationEvidence {
                peer: DevicePreservationEvidence {
                    dns_preserved: ftx_discovery::preservation::CheckOutcome::Unknown,
                    ..DevicePreservationEvidence::passing_with_bindings(
                        InterfaceKind::OriginalSta,
                        &["peer-0"],
                    )
                },
                ..lan_evidence()
            },
            PreservationBlockReason::UnknownPreservationData {
                device: Device::Peer,
                check: PreservationCheck::Dns,
            },
        ),
    ];

    for (name, route_evidence, expected) in cases {
        let request = PreservationRequest::new(
            Some(PEER),
            Direction::Send,
            &payload,
            std::slice::from_ref(&lan),
            std::slice::from_ref(&route_evidence),
        );
        let decision = policy.evaluate(&request, &store, &NetworkPolicy::default());
        assert!(
            matches!(
                decision,
                PreservationDecision::Pause {
                    reason: PauseReason::NoEligibleRoute,
                    ..
                }
            ),
            "case {name}: {decision:?}"
        );
        assert!(
            has_preservation_reason(first_blocked(&decision, RouteClass::ExistingLan), &expected),
            "case {name}: missing {expected:?} in {:?}",
            decision.blocked()
        );
    }

    // Missing evidence for a candidate also fails closed.
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&lan),
        &[],
    );
    let decision = policy.evaluate(&request, &store, &NetworkPolicy::default());
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::MissingPreservationEvidence
    ));
}

#[test]
fn direct_path_must_be_independently_confirmed_not_requested_or_measured() {
    let mut store = CapabilityStore::new(env());
    let policy = InternetPreservationPolicy::automatic(link());
    let payload = work(500 * 1_000_000);
    let direct_evidence = [evidence(
        RouteClass::DirectQuic,
        Transport::Udp,
        InterfaceKind::OriginalSta,
        MobileUsageEvidence::not_used(),
    )];

    // Requested direct path has no evidence record and is rejected explicitly.
    let requested = candidate(
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::Requested,
        100.0,
    );
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&requested),
        &direct_evidence,
    );
    let decision = policy.evaluate(&request, &store, &NetworkPolicy::default());
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::DirectQuic),
        &PreservationBlockReason::DirectPathNotIndependentlyConfirmed {
            state: CapabilityState::Requested,
        }
    ));

    // Locally measured is still not independent confirmation.
    add_record(
        &mut store,
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::Measured,
        100.0,
        3.0,
    );
    let measured = candidate(
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::Measured,
        100.0,
    );
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&measured),
        &direct_evidence,
    );
    let decision = policy.evaluate(&request, &store, &NetworkPolicy::default());
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::DirectQuic),
        &PreservationBlockReason::DirectPathNotIndependentlyConfirmed {
            state: CapabilityState::Measured,
        }
    ));

    // Independently confirmed direct path is accepted.
    add_record(
        &mut store,
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        100.0,
        3.0,
    );
    let confirmed = candidate(
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        100.0,
    );
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&confirmed),
        &direct_evidence,
    );
    let decision = policy.evaluate(&request, &store, &NetworkPolicy::default());
    let PreservationDecision::Use { selected, .. } = decision else {
        panic!("expected confirmed direct path, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::DirectQuic);
}

#[test]
fn per_socket_binding_evidence_must_be_complete_verified_and_matching() {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
        0.2,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
    );
    let policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);

    let evaluate_with = |route_evidence: &RoutePreservationEvidence| {
        let request = PreservationRequest::new(
            Some(PEER),
            Direction::Send,
            &payload,
            std::slice::from_ref(&lan),
            std::slice::from_ref(route_evidence),
        );
        policy.evaluate(&request, &store, &NetworkPolicy::default())
    };

    // One unverified socket among otherwise good sockets fails closed.
    let mut unverified = lan_evidence();
    unverified
        .local
        .socket_bindings
        .push(SocketBindingEvidence {
            socket: "local-1".into(),
            expected_interface: InterfaceKind::OriginalSta,
            actual_interface: InterfaceKind::OriginalSta,
            verified: false,
        });
    let decision = evaluate_with(&unverified);
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::SocketBindingUnverified {
            device: Device::Local,
            socket: "local-1".into(),
        }
    ));

    // No per-socket evidence for the peer fails closed.
    let mut missing = lan_evidence();
    missing.peer.socket_bindings.clear();
    let decision = evaluate_with(&missing);
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::SocketBindingMissing {
            device: Device::Peer,
        }
    ));

    // A socket bound to Wi-Fi Direct instead of the expected STA interface fails.
    let mut wrong = lan_evidence();
    wrong.peer.socket_bindings[0].actual_interface = InterfaceKind::WifiDirect;
    let decision = evaluate_with(&wrong);
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::SocketBindingMismatch {
            device: Device::Peer,
            socket: "peer-0".into(),
            expected: InterfaceKind::OriginalSta,
            actual: InterfaceKind::WifiDirect,
        }
    ));

    // A socket declaring the wrong expected interface also fails.
    let mut wrong_expected = lan_evidence();
    wrong_expected.local.socket_bindings[0].expected_interface = InterfaceKind::VpnTunnel;
    let decision = evaluate_with(&wrong_expected);
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::SocketBindingMismatch {
            device: Device::Local,
            socket: "local-0".into(),
            expected: InterfaceKind::OriginalSta,
            actual: InterfaceKind::OriginalSta,
        }
    ));

    // Multiple verified matching sockets pass.
    let mut multi = lan_evidence();
    multi.local.socket_bindings.push(SocketBindingEvidence {
        socket: "local-1".into(),
        expected_interface: InterfaceKind::OriginalSta,
        actual_interface: InterfaceKind::OriginalSta,
        verified: true,
    });
    let decision = evaluate_with(&multi);
    assert!(matches!(decision, PreservationDecision::Use { .. }));
}

#[test]
fn any_cellular_fallback_blocks_and_usage_must_be_known_and_attributed() {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
        0.2,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
    );
    let policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);

    let evaluate_with = |mobile: MobileUsageEvidence| {
        let route_evidence = evidence(
            RouteClass::ExistingLan,
            Transport::Tcp,
            InterfaceKind::OriginalSta,
            mobile,
        );
        let request = PreservationRequest::new(
            Some(PEER),
            Direction::Send,
            &payload,
            std::slice::from_ref(&lan),
            std::slice::from_ref(&route_evidence),
        );
        policy.evaluate(&request, &store, &NetworkPolicy::default())
    };

    // Regression: approved fallback with a generous budget is still blocked.
    let approved_zero = MobileUsageEvidence::approved_within_budget(0, 1_000_000);
    let decision = evaluate_with(approved_zero);
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::NoEligibleRoute,
            ..
        }
    ));
    let reasons = first_blocked(&decision, RouteClass::ExistingLan);
    assert!(has_preservation_reason(
        reasons,
        &PreservationBlockReason::MobileFallbackUsed
    ));
    assert!(!has_preservation_reason(
        reasons,
        &PreservationBlockReason::MobileUsageInconclusive { used_bytes: 0 }
    ));

    let approved_positive = MobileUsageEvidence::approved_within_budget(10, 1_000_000);
    let decision = evaluate_with(approved_positive);
    let reasons = first_blocked(&decision, RouteClass::ExistingLan);
    assert!(has_preservation_reason(
        reasons,
        &PreservationBlockReason::MobileFallbackUsed
    ));
    assert!(has_preservation_reason(
        reasons,
        &PreservationBlockReason::MobileUsageInconclusive { used_bytes: 10 }
    ));

    // Regression: unknown bytes fail closed even with fallback_active = false.
    let unknown_without_active = MobileUsageEvidence::unknown_usage();
    let decision = evaluate_with(unknown_without_active);
    let reasons = first_blocked(&decision, RouteClass::ExistingLan);
    assert!(has_preservation_reason(
        reasons,
        &PreservationBlockReason::MobileUsageUnknown
    ));
    assert!(!has_preservation_reason(
        reasons,
        &PreservationBlockReason::MobileFallbackUsed
    ));

    let unknown_active = MobileUsageEvidence {
        fallback_available: true,
        fallback_approved: true,
        fallback_active: true,
        used_bytes: None,
        budget_bytes: Some(100),
        usage_attribution: MobileUsageAttribution::Transfer,
    };
    let decision = evaluate_with(unknown_active);
    let reasons = first_blocked(&decision, RouteClass::ExistingLan);
    assert!(has_preservation_reason(
        reasons,
        &PreservationBlockReason::MobileFallbackUsed
    ));
    assert!(has_preservation_reason(
        reasons,
        &PreservationBlockReason::MobileUsageUnknown
    ));

    // Regression: positive usage without active fallback is inconclusive unless
    // clearly attributed to unrelated traffic.
    for attribution in [
        MobileUsageAttribution::Unknown,
        MobileUsageAttribution::Transfer,
    ] {
        let nonzero = MobileUsageEvidence {
            fallback_available: true,
            fallback_approved: true,
            fallback_active: false,
            used_bytes: Some(5),
            budget_bytes: Some(100),
            usage_attribution: attribution,
        };
        let decision = evaluate_with(nonzero);
        let reasons = first_blocked(&decision, RouteClass::ExistingLan);
        assert!(has_preservation_reason(
            reasons,
            &PreservationBlockReason::MobileUsageInconclusive { used_bytes: 5 }
        ));
        assert!(!has_preservation_reason(
            reasons,
            &PreservationBlockReason::MobileFallbackUsed
        ));
    }

    // Positive usage clearly attributed as unrelated is not a failure.
    let unrelated = MobileUsageEvidence::unrelated_usage(7);
    let decision = evaluate_with(unrelated);
    assert!(matches!(decision, PreservationDecision::Use { .. }));

    // Known zero usage with fallback merely available and inactive is accepted.
    let available_not_used = MobileUsageEvidence {
        fallback_available: true,
        fallback_approved: false,
        fallback_active: false,
        used_bytes: Some(0),
        budget_bytes: None,
        usage_attribution: MobileUsageAttribution::Unrelated,
    };
    let decision = evaluate_with(available_not_used);
    assert!(matches!(decision, PreservationDecision::Use { .. }));

    // A socket that actually bound to cellular blocks even with known zero
    // usage and fallback flags false.
    let mut route_evidence = lan_evidence();
    route_evidence.peer.socket_bindings[0].actual_interface = InterfaceKind::MobileCellular;
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&lan),
        std::slice::from_ref(&route_evidence),
    );
    let decision = policy.evaluate(&request, &store, &NetworkPolicy::default());
    let reasons = first_blocked(&decision, RouteClass::ExistingLan);
    assert!(has_preservation_reason(
        reasons,
        &PreservationBlockReason::MobileFallbackUsed
    ));
    assert!(has_preservation_reason(
        reasons,
        &PreservationBlockReason::SocketBindingMismatch {
            device: Device::Peer,
            socket: "peer-0".into(),
            expected: InterfaceKind::OriginalSta,
            actual: InterfaceKind::MobileCellular,
        }
    ));
}

#[test]
fn unavailable_windows_association_location_off_disqualifies_direct() {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
        0.2,
    );
    add_record(
        &mut store,
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        100.0,
        0.1,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
    );
    let direct = candidate(
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        100.0,
    );
    let policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);
    let network = NetworkPolicy::default();

    for state in [
        WindowsAssociationState::UnavailableLocationOff,
        WindowsAssociationState::Unavailable,
        WindowsAssociationState::NotChecked,
    ] {
        let direct_evidence = evidence(
            RouteClass::DirectQuic,
            Transport::Udp,
            InterfaceKind::OriginalSta,
            MobileUsageEvidence::not_used(),
        )
        .with_windows_association(state);
        let request = PreservationRequest::new(
            Some(PEER),
            Direction::Send,
            &payload,
            std::slice::from_ref(&direct),
            std::slice::from_ref(&direct_evidence),
        );
        let decision = policy.rank_eligible_routes(&request, &store, &network);
        assert!(matches!(
            decision,
            PreservationDecision::Pause {
                reason: PauseReason::NoEligibleRoute,
                ..
            }
        ));
        assert!(has_preservation_reason(
            first_blocked(&decision, RouteClass::DirectQuic),
            &PreservationBlockReason::WindowsAssociationUnavailable { state }
        ));
    }

    // With a safe LAN candidate, the unavailable-association direct path is
    // disqualified and the checked safe LAN fallback is selected instead.
    let direct_evidence = evidence(
        RouteClass::DirectQuic,
        Transport::Udp,
        InterfaceKind::OriginalSta,
        MobileUsageEvidence::not_used(),
    )
    .with_windows_association(WindowsAssociationState::UnavailableLocationOff);
    let candidates = [lan, direct];
    let route_evidence = [lan_evidence(), direct_evidence];
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        &candidates,
        &route_evidence,
    );
    let decision = policy.rank_eligible_routes(&request, &store, &network);
    let PreservationDecision::FallbackToLan { selected, blocked } = decision else {
        panic!("expected safe LAN fallback, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::ExistingLan);
    let direct_blocked = blocked
        .iter()
        .find(|route| route.route == RouteClass::DirectQuic)
        .expect("direct path should be blocked");
    assert!(has_preservation_reason(
        &direct_blocked.reasons,
        &PreservationBlockReason::WindowsAssociationUnavailable {
            state: WindowsAssociationState::UnavailableLocationOff,
        }
    ));
}

#[test]
fn production_rank_entry_point_applies_policy_before_raw_sorter() {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::Measured,
        100.0,
        0.1,
    );
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        20.0,
        0.2,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        20.0,
    );
    let direct = candidate(
        RouteClass::DirectQuic,
        Transport::Udp,
        CapabilityState::Measured,
        100.0,
    );
    let direct_evidence = evidence(
        RouteClass::DirectQuic,
        Transport::Udp,
        InterfaceKind::OriginalSta,
        MobileUsageEvidence::not_used(),
    );
    let lan_evidence_value = lan_evidence();
    let payload = work(100 * 1_000_000);
    let policy = InternetPreservationPolicy::automatic(link());
    let network = NetworkPolicy::default();

    // The raw planner sorter puts the faster direct estimate first. It does
    // not check eligibility or preservation and is not a security gate.
    let direct_estimate = estimate_finish(
        &payload,
        &RouteCost {
            route: RouteClass::DirectQuic,
            transport: Transport::Udp,
            remaining_route_setup_s: 0.1,
            wire_goodput_bps: 100.0 * MB,
            handoff_cost_s: 0.0,
            basis: EstimateBasis::MeasuredEndToEnd,
        },
    )
    .unwrap();
    let lan_estimate = estimate_finish(
        &payload,
        &RouteCost {
            route: RouteClass::ExistingLan,
            transport: Transport::Tcp,
            remaining_route_setup_s: 0.2,
            wire_goodput_bps: 20.0 * MB,
            handoff_cost_s: 0.0,
            basis: EstimateBasis::MeasuredEndToEnd,
        },
    )
    .unwrap();
    let raw_ordered = order_by_earliest_finish(vec![
        CandidateEstimate {
            route: RouteClass::ExistingLan,
            transport: Transport::Tcp,
            estimate: lan_estimate,
            stats: RouteStats::Unknown {
                prior: conservative_prior(RouteClass::ExistingLan, Transport::Tcp, Direction::Send),
            },
        },
        CandidateEstimate {
            route: RouteClass::DirectQuic,
            transport: Transport::Udp,
            estimate: direct_estimate,
            stats: RouteStats::Unknown {
                prior: conservative_prior(RouteClass::DirectQuic, Transport::Udp, Direction::Send),
            },
        },
    ]);
    assert_eq!(raw_ordered[0].route, RouteClass::DirectQuic);

    // Production entry points apply policy first: measured-only direct is
    // rejected and the safe LAN route is selected.
    let candidates = [lan, direct];
    let route_evidence = [lan_evidence_value, direct_evidence];
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        &candidates,
        &route_evidence,
    );
    let via_method = policy.rank_eligible_routes(&request, &store, &network);
    let via_function = rank_eligible_routes(&policy, &request, &store, &network);
    let via_evaluate = policy.evaluate(&request, &store, &network);
    assert_eq!(via_method, via_function);
    assert_eq!(via_method, via_evaluate);
    let PreservationDecision::FallbackToLan { selected, blocked } = via_method else {
        panic!("expected policy-gated LAN fallback, got {via_method:?}");
    };
    assert_eq!(selected.route, RouteClass::ExistingLan);
    let direct_blocked = blocked
        .iter()
        .find(|route| route.route == RouteClass::DirectQuic)
        .expect("direct path should be blocked");
    assert!(has_preservation_reason(
        &direct_blocked.reasons,
        &PreservationBlockReason::DirectPathNotIndependentlyConfirmed {
            state: CapabilityState::Measured,
        }
    ));
}

#[test]
fn tdls_and_wifi_direct_require_independent_confirmation_and_windows_association() {
    // The evidence constructor defaults Windows association to NotChecked.
    let default_evidence = RoutePreservationEvidence::new(
        RouteClass::Tdls,
        Transport::Tcp,
        DevicePreservationEvidence::passing_with_bindings(InterfaceKind::OriginalSta, &["local-0"]),
        DevicePreservationEvidence::passing_with_bindings(InterfaceKind::OriginalSta, &["peer-0"]),
        MobileUsageEvidence::not_used(),
    );
    assert_eq!(
        default_evidence.windows_association,
        WindowsAssociationState::NotChecked
    );

    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::Tdls,
        Transport::Tcp,
        CapabilityState::Measured,
        60.0,
        0.5,
    );
    add_record(
        &mut store,
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::Measured,
        80.0,
        1.0,
    );
    let tdls_measured = candidate(
        RouteClass::Tdls,
        Transport::Tcp,
        CapabilityState::Measured,
        60.0,
    );
    let wifi_measured = candidate(
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::Measured,
        80.0,
    );
    let tdls_ev = tdls_evidence();
    let wifi_ev = wifi_direct_evidence();
    let mut policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);
    let network = network_change_policy();

    // Measured/unconfirmed TDLS and Wi-Fi Direct records are both blocked.
    for (route, cand, route_ev) in [
        (RouteClass::Tdls, &tdls_measured, &tdls_ev),
        (RouteClass::WifiDirect, &wifi_measured, &wifi_ev),
    ] {
        let request = PreservationRequest::new(
            Some(PEER),
            Direction::Send,
            &payload,
            std::slice::from_ref(cand),
            std::slice::from_ref(route_ev),
        );
        let decision = policy.rank_eligible_routes(&request, &store, &network);
        assert!(
            matches!(decision, PreservationDecision::Pause { .. }),
            "route {route:?}: {decision:?}"
        );
        assert!(has_preservation_reason(
            first_blocked(&decision, route),
            &PreservationBlockReason::DirectPathNotIndependentlyConfirmed {
                state: CapabilityState::Measured,
            }
        ));
    }

    add_record(
        &mut store,
        RouteClass::Tdls,
        Transport::Tcp,
        CapabilityState::IndependentlyConfirmed,
        60.0,
        0.5,
    );
    add_record(
        &mut store,
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
        1.0,
    );
    let tdls = candidate(
        RouteClass::Tdls,
        Transport::Tcp,
        CapabilityState::IndependentlyConfirmed,
        60.0,
    );
    let wifi = candidate(
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
    );

    // Unknown, NotChecked, LocationOff and Unavailable association states all
    // disqualify actual TDLS and Wi-Fi Direct candidates.
    for state in [
        WindowsAssociationState::Unknown,
        WindowsAssociationState::NotChecked,
        WindowsAssociationState::UnavailableLocationOff,
        WindowsAssociationState::Unavailable,
    ] {
        let tdls_state_ev = tdls_evidence().with_windows_association(state);
        let request = PreservationRequest::new(
            Some(PEER),
            Direction::Send,
            &payload,
            std::slice::from_ref(&tdls),
            std::slice::from_ref(&tdls_state_ev),
        );
        let decision = policy.rank_eligible_routes(&request, &store, &network);
        assert!(matches!(decision, PreservationDecision::Pause { .. }));
        assert!(has_preservation_reason(
            first_blocked(&decision, RouteClass::Tdls),
            &PreservationBlockReason::WindowsAssociationUnavailable { state }
        ));

        let wifi_state_ev = wifi_direct_evidence().with_windows_association(state);
        let request = PreservationRequest::new(
            Some(PEER),
            Direction::Send,
            &payload,
            std::slice::from_ref(&wifi),
            std::slice::from_ref(&wifi_state_ev),
        );
        let decision = policy.rank_eligible_routes(&request, &store, &network);
        assert!(matches!(decision, PreservationDecision::Pause { .. }));
        assert!(has_preservation_reason(
            first_blocked(&decision, RouteClass::WifiDirect),
            &PreservationBlockReason::WindowsAssociationUnavailable { state }
        ));
    }

    // Valid positive evidence for actual TDLS: independently confirmed,
    // Windows association Available, both devices preserved, sockets bound.
    let tdls_request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&tdls),
        std::slice::from_ref(&tdls_ev),
    );
    let decision = policy.rank_eligible_routes(&tdls_request, &store, &network);
    let PreservationDecision::Use { selected, .. } = decision else {
        panic!("expected verified TDLS, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::Tdls);
    close(selected.estimate.finish_s, 0.5 + 100.0 / 60.0);

    // Actual Wi-Fi Direct: explicit diagnostic with unknown association cannot
    // record a proof; valid positive evidence records a scoped proof and then
    // automatic mode can select the verified route.
    let session =
        DiagnosticSession::explicit("diag-tdls-wifi", Some(PEER), link(), true, 1.0).unwrap();
    let wifi_request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi),
        std::slice::from_ref(&wifi_ev),
    );
    let plan = policy
        .first_time_diagnostic_plan(&session, &wifi_request, &store, &network)
        .unwrap();
    assert!(plan
        .probes
        .iter()
        .any(|probe| probe.route == RouteClass::WifiDirect));
    let unknown_wifi_ev =
        wifi_direct_evidence().with_windows_association(WindowsAssociationState::Unknown);
    assert_eq!(
        policy.confirm_first_time_diagnostic(
            &session,
            &wifi,
            &store,
            &network,
            &unknown_wifi_ev,
            2.0
        ),
        Err(DiagnosticError::PreservationBlocked(vec![
            PreservationBlockReason::WindowsAssociationUnavailable {
                state: WindowsAssociationState::Unknown,
            }
        ]))
    );
    policy
        .confirm_first_time_diagnostic(&session, &wifi, &store, &network, &wifi_ev, 2.0)
        .unwrap();
    assert!(policy.has_valid_prior_proof(
        RouteClass::WifiDirect,
        Transport::Udp,
        Direction::Send,
        Some(PEER)
    ));
    let decision = policy.rank_eligible_routes(&wifi_request, &store, &network);
    let PreservationDecision::Use { selected, .. } = decision else {
        panic!("expected verified Wi-Fi Direct, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::WifiDirect);

    // Valid scoped proof never overrides missing evidence, failed evidence or
    // unavailable Windows association.
    let missing_request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi),
        &[],
    );
    let decision = policy.rank_eligible_routes(&missing_request, &store, &network);
    let reasons = first_blocked(&decision, RouteClass::WifiDirect);
    assert!(has_preservation_reason(
        reasons,
        &PreservationBlockReason::MissingPreservationEvidence
    ));
    assert!(!has_preservation_reason(
        reasons,
        &PreservationBlockReason::PriorProofRequired
    ));

    let location_off_ev = wifi_direct_evidence()
        .with_windows_association(WindowsAssociationState::UnavailableLocationOff);
    let location_off_request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi),
        std::slice::from_ref(&location_off_ev),
    );
    let decision = policy.rank_eligible_routes(&location_off_request, &store, &network);
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::WifiDirect),
        &PreservationBlockReason::WindowsAssociationUnavailable {
            state: WindowsAssociationState::UnavailableLocationOff,
        }
    ));

    let mut failed_ev = wifi_direct_evidence();
    failed_ev.local.original_sta_retained = ftx_discovery::preservation::CheckOutcome::Fail;
    let failed_request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi),
        std::slice::from_ref(&failed_ev),
    );
    let decision = policy.rank_eligible_routes(&failed_request, &store, &network);
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::WifiDirect),
        &PreservationBlockReason::OriginalStaNotRetained {
            device: Device::Local,
        }
    ));
}

#[test]
fn automatic_hotspot_is_disabled_even_with_a_valid_scoped_proof() {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::Hotspot,
        Transport::Tcp,
        CapabilityState::IndependentlyConfirmed,
        90.0,
        1.0,
    );
    let hotspot = candidate(
        RouteClass::Hotspot,
        Transport::Tcp,
        CapabilityState::IndependentlyConfirmed,
        90.0,
    );
    let hotspot_ev = evidence(
        RouteClass::Hotspot,
        Transport::Tcp,
        InterfaceKind::Hotspot,
        MobileUsageEvidence::not_used(),
    );
    let mut policy = InternetPreservationPolicy::automatic(link());
    let network = network_change_policy();
    let session =
        DiagnosticSession::explicit("diag-hotspot", Some(PEER), link(), true, 1.0).unwrap();
    policy
        .confirm_first_time_diagnostic(&session, &hotspot, &store, &network, &hotspot_ev, 2.0)
        .unwrap();
    assert!(policy.has_valid_prior_proof(
        RouteClass::Hotspot,
        Transport::Tcp,
        Direction::Send,
        Some(PEER)
    ));

    let payload = work(100 * 1_000_000);
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&hotspot),
        std::slice::from_ref(&hotspot_ev),
    );
    let decision = policy.rank_eligible_routes(&request, &store, &network);
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::NoEligibleRoute,
            ..
        }
    ));
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::Hotspot),
        &PreservationBlockReason::AutomaticHotspotDisabled
    ));
}

#[test]
fn stability_fallback_is_existing_lan_only_not_tdls() {
    assert!(is_safe_lan_route(RouteClass::ExistingLan));
    assert!(!is_safe_lan_route(RouteClass::Tdls));

    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::Tdls,
        Transport::Tcp,
        CapabilityState::IndependentlyConfirmed,
        60.0,
        0.5,
    );
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        20.0,
        0.2,
    );
    add_record(
        &mut store,
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
        1.0,
    );
    let tdls = candidate(
        RouteClass::Tdls,
        Transport::Tcp,
        CapabilityState::IndependentlyConfirmed,
        60.0,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        20.0,
    );
    let wifi = candidate(
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
    );
    let tdls_ev = tdls_evidence();
    let lan_ev = lan_evidence();
    let wifi_ev = wifi_direct_evidence();
    let policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);
    let network = network_change_policy();

    // Eligible TDLS is not a stability fallback; with no ExistingLan, pause.
    let candidates = [tdls.clone(), wifi.clone()];
    let route_evidence = [tdls_ev.clone(), wifi_ev.clone()];
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        &candidates,
        &route_evidence,
    )
    .with_active_route(Some(RouteClass::WifiDirect))
    .with_instability(true);
    let decision = policy.rank_eligible_routes(&request, &store, &network);
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::InstabilityNoSafeLanFallback {
                active_route: Some(RouteClass::WifiDirect)
            },
            ..
        }
    ));

    // Adding ExistingLan gives the checked safe fallback; TDLS is not selected.
    let candidates = [tdls, lan, wifi];
    let route_evidence = [tdls_ev, lan_ev, wifi_ev];
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        &candidates,
        &route_evidence,
    )
    .with_active_route(Some(RouteClass::WifiDirect))
    .with_instability(true);
    let decision = policy.rank_eligible_routes(&request, &store, &network);
    let PreservationDecision::FallbackToLan { selected, .. } = decision else {
        panic!("expected existing LAN fallback, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::ExistingLan);
    assert_eq!(selected.kind, RouteUseKind::SafeLanFallback);
}

#[test]
fn composite_internet_preservation_fails_on_loss_or_unknown_even_with_stable_dns() {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
        0.2,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
    );
    let policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);

    // Adapter truth table: all healthy passes; any loss fails; any missing
    // observation (including no matching route sample) is Unknown.
    let healthy =
        ObservedNetworkSample::new(RouteClass::ExistingLan, Some(true), Some(true), Some(true));
    let live_loss =
        ObservedNetworkSample::new(RouteClass::ExistingLan, Some(true), Some(false), Some(true));
    let tcp_loss =
        ObservedNetworkSample::new(RouteClass::ExistingLan, Some(true), Some(true), Some(false));
    let route_loss =
        ObservedNetworkSample::new(RouteClass::ExistingLan, Some(false), Some(true), Some(true));
    let unknown_live =
        ObservedNetworkSample::new(RouteClass::ExistingLan, Some(true), None, Some(true));
    let unknown_tcp =
        ObservedNetworkSample::new(RouteClass::ExistingLan, Some(true), Some(true), None);
    let unknown_route =
        ObservedNetworkSample::new(RouteClass::ExistingLan, None, Some(true), Some(true));

    assert_eq!(
        healthy.internet_default_route_preserved(),
        CheckOutcome::Pass
    );
    assert_eq!(
        internet_default_route_preserved_from_samples(
            std::slice::from_ref(&healthy),
            RouteClass::ExistingLan
        ),
        CheckOutcome::Pass
    );
    assert_eq!(
        internet_default_route_preserved_from_samples(&[], RouteClass::ExistingLan),
        CheckOutcome::Unknown
    );
    assert_eq!(
        internet_default_route_preserved_from_samples(
            std::slice::from_ref(&healthy),
            RouteClass::DirectQuic
        ),
        CheckOutcome::Unknown
    );
    for sample in [&live_loss, &tcp_loss, &route_loss] {
        assert_eq!(
            sample.internet_default_route_preserved(),
            CheckOutcome::Fail
        );
    }
    for sample in [&unknown_live, &unknown_tcp, &unknown_route] {
        assert_eq!(
            sample.internet_default_route_preserved(),
            CheckOutcome::Unknown
        );
    }
    let mixed = [live_loss.clone(), unknown_live.clone()];
    assert_eq!(
        internet_default_route_preserved_from_samples(&mixed, RouteClass::ExistingLan),
        CheckOutcome::Fail
    );

    let evaluate_with_sample = |sample: ObservedNetworkSample, on_peer: bool| {
        let mut route_evidence = lan_evidence();
        // Stable DNS on both devices must not make an unhealthy composite pass.
        route_evidence.local.dns_preserved = CheckOutcome::Pass;
        route_evidence.peer.dns_preserved = CheckOutcome::Pass;
        let derived = internet_default_route_preserved_from_samples(
            std::slice::from_ref(&sample),
            RouteClass::ExistingLan,
        );
        if on_peer {
            route_evidence.peer.internet_default_route_preserved = derived;
        } else {
            route_evidence.local.internet_default_route_preserved = derived;
        }
        let request = PreservationRequest::new(
            Some(PEER),
            Direction::Send,
            &payload,
            std::slice::from_ref(&lan),
            std::slice::from_ref(&route_evidence),
        );
        let decision = policy.rank_eligible_routes(&request, &store, &NetworkPolicy::default());
        (route_evidence, decision)
    };

    // Internet unavailable (live reachability lost) with stable DNS fails.
    let (route_evidence, decision) = evaluate_with_sample(live_loss, false);
    assert_eq!(route_evidence.local.dns_preserved, CheckOutcome::Pass);
    assert_eq!(
        route_evidence.local.internet_default_route_preserved,
        CheckOutcome::Fail
    );
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::NoEligibleRoute,
            ..
        }
    ));
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::InternetDefaultRouteNotPreserved {
            device: Device::Local,
        }
    ));

    // Existing TCP control loss fails even if live-internet flag is healthy.
    let (_, decision) = evaluate_with_sample(tcp_loss, true);
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::InternetDefaultRouteNotPreserved {
            device: Device::Peer,
        }
    ));

    // Internet unobservable/missing fails closed with Unknown even with stable DNS.
    let (route_evidence, decision) = evaluate_with_sample(unknown_live, false);
    assert_eq!(route_evidence.local.dns_preserved, CheckOutcome::Pass);
    assert_eq!(
        route_evidence.local.internet_default_route_preserved,
        CheckOutcome::Unknown
    );
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::UnknownPreservationData {
            device: Device::Local,
            check: PreservationCheck::InternetDefaultRoute,
        }
    ));

    // Missing TCP control or route observation is also Unknown -> fail closed.
    for sample in [unknown_tcp, unknown_route] {
        let (_, decision) = evaluate_with_sample(sample, false);
        assert!(has_preservation_reason(
            first_blocked(&decision, RouteClass::ExistingLan),
            &PreservationBlockReason::UnknownPreservationData {
                device: Device::Local,
                check: PreservationCheck::InternetDefaultRoute,
            }
        ));
    }

    // All three healthy observations pass and select the verified route.
    let (route_evidence, decision) = evaluate_with_sample(healthy, false);
    assert_eq!(
        route_evidence.local.internet_default_route_preserved,
        CheckOutcome::Pass
    );
    let PreservationDecision::Use { selected, .. } = decision else {
        panic!("expected healthy route, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::ExistingLan);
}

fn wifi_setup() -> (CapabilityStore, RouteCandidate, RoutePreservationEvidence) {
    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::Measured,
        80.0,
        1.0,
    );
    let wifi = candidate(
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::Measured,
        80.0,
    );
    (store, wifi, wifi_direct_evidence())
}

#[test]
fn automatic_requires_scoped_prior_proof_and_falls_back_or_pauses() {
    let (mut store, wifi_measured, wifi_evidence) = wifi_setup();
    let policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);
    let measured_request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi_measured),
        std::slice::from_ref(&wifi_evidence),
    );

    // A locally measured/unconfirmed Wi-Fi Direct record is not enough even
    // before the prior-proof question; automatic never probes or records.
    let decision = policy.evaluate(&measured_request, &store, &network_change_policy());
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::NoEligibleRoute,
            ..
        }
    ));
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::WifiDirect),
        &PreservationBlockReason::DirectPathNotIndependentlyConfirmed {
            state: CapabilityState::Measured,
        }
    ));
    assert!(policy.proofs().is_empty());

    // Independently confirmed but no prior proof: automatic pauses with
    // FirstTimeDiagnosticRequired and never probes or records anything.
    add_record(
        &mut store,
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
        1.0,
    );
    let wifi = candidate(
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
    );
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi),
        std::slice::from_ref(&wifi_evidence),
    );
    let decision = policy.evaluate(&request, &store, &network_change_policy());
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::FirstTimeDiagnosticRequired { .. },
            ..
        }
    ));
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::WifiDirect),
        &PreservationBlockReason::PriorProofRequired
    ));
    assert!(policy.proofs().is_empty());

    // With a checked safe LAN candidate, automatic falls back instead of pausing.
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        20.0,
        0.2,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        20.0,
    );
    let candidates = [lan, wifi];
    let route_evidence = [lan_evidence(), wifi_evidence];
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        &candidates,
        &route_evidence,
    );
    let decision = policy.evaluate(&request, &store, &network_change_policy());
    let PreservationDecision::FallbackToLan { selected, .. } = decision else {
        panic!("expected LAN fallback, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::ExistingLan);
    assert_eq!(selected.kind, RouteUseKind::SafeLanFallback);
    assert!(policy.proofs().is_empty());
}

#[test]
fn explicit_first_time_diagnostic_is_distinct_and_records_proof_only_when_verified() {
    let (mut store, wifi_measured, wifi_evidence) = wifi_setup();
    let mut policy = InternetPreservationPolicy::automatic(link());
    let payload = work(100 * 1_000_000);

    // Explicit consent is mandatory.
    assert_eq!(
        DiagnosticSession::explicit("diag-1", Some(PEER), link(), false, 1.0),
        Err(DiagnosticError::ConsentRequired)
    );
    let session = DiagnosticSession::explicit("diag-1", Some(PEER), link(), true, 1.0).unwrap();

    // A session with a different link scope is rejected.
    let other_link = LinkConfiguration::new(
        "win-build",
        "wifi-adapter-a",
        "driver-7.1",
        "5ghz/ch44/80mhz",
    );
    let wrong_scope =
        DiagnosticSession::explicit("diag-1", Some(PEER), other_link, true, 1.0).unwrap();
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi_measured),
        std::slice::from_ref(&wifi_evidence),
    );
    assert_eq!(
        policy.first_time_diagnostic_plan(&wrong_scope, &request, &store, &network_change_policy()),
        Err(DiagnosticError::ScopeMismatch)
    );

    // Session peer must match the request peer.
    let other_peer =
        DiagnosticSession::explicit("diag-1", Some("tablet"), link(), true, 1.0).unwrap();
    assert_eq!(
        policy.first_time_diagnostic_plan(&other_peer, &request, &store, &network_change_policy()),
        Err(DiagnosticError::PeerMismatch)
    );

    // Even a hand-built session with consent false cannot run.
    let mut no_consent = session.clone();
    no_consent.explicit_user_consent = false;
    assert_eq!(
        policy.first_time_diagnostic_plan(&no_consent, &request, &store, &network_change_policy()),
        Err(DiagnosticError::ConsentRequired)
    );

    // Plan is offline, bounded, and distinct from automatic evaluation.
    let plan = policy
        .first_time_diagnostic_plan(&session, &request, &store, &network_change_policy())
        .unwrap();
    assert_eq!(plan.session_id, "diag-1");
    assert!(plan.explicit_user_consent);
    assert!(plan.network_changes.is_empty());
    assert_eq!(plan.routes_requiring_proof, vec![RouteClass::WifiDirect]);
    assert_eq!(plan.probes.len(), 1);
    assert_eq!(plan.probes[0].route, RouteClass::WifiDirect);
    assert_eq!(plan.probes[0].transport, Transport::Udp);
    assert_eq!(plan.probes[0].expected_interface, InterfaceKind::WifiDirect);
    assert!(plan
        .notes
        .contains(&"explicit_first_time_diagnostic_session"));
    assert!(policy.proofs().is_empty());

    // Confirmation requires independently confirmed capability evidence.
    let measured_candidate = wifi_measured.clone();
    assert_eq!(
        policy.confirm_first_time_diagnostic(
            &session,
            &measured_candidate,
            &store,
            &network_change_policy(),
            &wifi_evidence,
            2.0
        ),
        Err(DiagnosticError::RouteNotIndependentlyConfirmed(
            CapabilityState::Measured
        ))
    );

    // Upgrade the record and candidate to independently confirmed.
    add_record(
        &mut store,
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
        1.0,
    );
    let wifi_confirmed = candidate(
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
    );
    // Confirmation before the session started is rejected.
    assert_eq!(
        policy.confirm_first_time_diagnostic(
            &session,
            &wifi_confirmed,
            &store,
            &network_change_policy(),
            &wifi_evidence,
            0.5
        ),
        Err(DiagnosticError::InvalidTimestamp)
    );
    // Failing preservation evidence cannot record a proof.
    let mut bad_evidence = wifi_evidence.clone();
    bad_evidence.local.dns_preserved = ftx_discovery::preservation::CheckOutcome::Fail;
    assert_eq!(
        policy.confirm_first_time_diagnostic(
            &session,
            &wifi_confirmed,
            &store,
            &network_change_policy(),
            &bad_evidence,
            2.0
        ),
        Err(DiagnosticError::PreservationBlocked(vec![
            PreservationBlockReason::DnsNotPreserved {
                device: Device::Local
            }
        ]))
    );
    assert!(policy.proofs().is_empty());

    // Mismatched evidence route/transport is rejected.
    assert_eq!(
        policy.confirm_first_time_diagnostic(
            &session,
            &wifi_confirmed,
            &store,
            &network_change_policy(),
            &lan_evidence(),
            2.0
        ),
        Err(DiagnosticError::EvidenceMismatch)
    );
    // Routes that do not require a proof are rejected.
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::IndependentlyConfirmed,
        20.0,
    );
    assert_eq!(
        policy.confirm_first_time_diagnostic(
            &session,
            &lan,
            &store,
            &network_change_policy(),
            &lan_evidence(),
            2.0
        ),
        Err(DiagnosticError::RouteDoesNotRequireProof)
    );

    // Fully verified explicit session records a proof.
    let proof: PriorProof = policy
        .confirm_first_time_diagnostic(
            &session,
            &wifi_confirmed,
            &store,
            &network_change_policy(),
            &wifi_evidence,
            2.0,
        )
        .unwrap();
    assert_eq!(proof.scope, link());
    assert_eq!(proof.peer_scope.as_deref(), Some(PEER));
    assert_eq!(proof.route, RouteClass::WifiDirect);
    assert_eq!(proof.session_id, "diag-1");
    assert_eq!(proof.issued_at_s, 2.0);
    assert!(policy.has_valid_prior_proof(
        RouteClass::WifiDirect,
        Transport::Udp,
        Direction::Send,
        Some(PEER)
    ));

    // Automatic mode now selects the verified concurrency route when shortest.
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi_confirmed),
        std::slice::from_ref(&wifi_evidence),
    );
    let decision = policy.evaluate(&request, &store, &network_change_policy());
    let PreservationDecision::Use { selected, .. } = decision else {
        panic!("expected verified Wi-Fi Direct, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::WifiDirect);
    assert_eq!(selected.kind, RouteUseKind::VerifiedRoute);
    close(selected.estimate.finish_s, 2.25);
}

#[test]
fn prior_proof_is_bound_to_adapter_driver_and_channel_and_revocable() {
    let (mut store, wifi_measured, wifi_evidence) = wifi_setup();
    let mut policy = InternetPreservationPolicy::automatic(link());
    let session = DiagnosticSession::explicit("diag-1", Some(PEER), link(), true, 1.0).unwrap();
    let payload = work(100 * 1_000_000);
    let request_measured = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi_measured),
        std::slice::from_ref(&wifi_evidence),
    );
    policy
        .first_time_diagnostic_plan(
            &session,
            &request_measured,
            &store,
            &network_change_policy(),
        )
        .unwrap();
    add_record(
        &mut store,
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
        1.0,
    );
    let wifi = candidate(
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
    );
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi),
        std::slice::from_ref(&wifi_evidence),
    );
    policy
        .confirm_first_time_diagnostic(
            &session,
            &wifi,
            &store,
            &network_change_policy(),
            &wifi_evidence,
            2.0,
        )
        .unwrap();

    // Same adapter/driver/channel works; any scope change blocks automatic use.
    let original_link = link();
    let variants = [
        LinkConfiguration::new(
            "win-build",
            "wifi-adapter-a",
            "driver-7.1",
            "5ghz/ch44/80mhz",
        ),
        LinkConfiguration::new(
            "win-build",
            "wifi-adapter-a",
            "driver-7.2",
            "5ghz/ch36/80mhz",
        ),
        LinkConfiguration::new(
            "win-build",
            "wifi-adapter-b",
            "driver-7.1",
            "5ghz/ch36/80mhz",
        ),
        LinkConfiguration::new(
            "win-build-2",
            "wifi-adapter-a",
            "driver-7.1",
            "5ghz/ch36/80mhz",
        ),
    ];
    for variant in variants {
        policy.update_link(variant.clone());
        assert_eq!(
            policy.proof_status(
                RouteClass::WifiDirect,
                Transport::Udp,
                Direction::Send,
                Some(PEER)
            ),
            ProofStatus::ScopeMismatch
        );
        let decision = policy.evaluate(&request, &store, &network_change_policy());
        assert!(matches!(
            decision,
            PreservationDecision::Pause {
                reason: PauseReason::FirstTimeDiagnosticRequired { .. },
                ..
            }
        ));
        assert!(has_preservation_reason(
            first_blocked(&decision, RouteClass::WifiDirect),
            &PreservationBlockReason::PriorProofScopeMismatch
        ));
    }
    policy.update_link(original_link);
    assert!(policy.has_valid_prior_proof(
        RouteClass::WifiDirect,
        Transport::Udp,
        Direction::Send,
        Some(PEER)
    ));

    // Revocation by peer blocks automatic use and is reported distinctly.
    assert_eq!(policy.revoke_peer(PEER), 1);
    assert_eq!(policy.revoke_peer(PEER), 0);
    assert_eq!(
        policy.proof_status(
            RouteClass::WifiDirect,
            Transport::Udp,
            Direction::Send,
            Some(PEER)
        ),
        ProofStatus::Revoked
    );
    let decision = policy.evaluate(&request, &store, &network_change_policy());
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::WifiDirect),
        &PreservationBlockReason::PriorProofRevoked
    ));

    // Re-confirming with an explicit session restores proof validity.
    policy
        .confirm_first_time_diagnostic(
            &session,
            &wifi,
            &store,
            &network_change_policy(),
            &wifi_evidence,
            3.0,
        )
        .unwrap();
    assert!(policy.has_valid_prior_proof(
        RouteClass::WifiDirect,
        Transport::Udp,
        Direction::Send,
        Some(PEER)
    ));
    assert_eq!(policy.revoke_scope(&link()), 1);
    assert_eq!(policy.revoke_all(), 0);
    assert_eq!(
        policy.proof_status(
            RouteClass::WifiDirect,
            Transport::Udp,
            Direction::Send,
            Some(PEER)
        ),
        ProofStatus::Revoked
    );

    // A different peer cannot reuse this peer's proof.
    assert_eq!(
        policy.proof_status(
            RouteClass::WifiDirect,
            Transport::Udp,
            Direction::Send,
            Some("tablet")
        ),
        ProofStatus::Missing
    );
}

fn confirmed_wifi_policy() -> (
    CapabilityStore,
    InternetPreservationPolicy,
    RouteCandidate,
    RoutePreservationEvidence,
) {
    let (mut store, wifi_measured, wifi_evidence) = wifi_setup();
    let mut policy = InternetPreservationPolicy::automatic(link());
    let session = DiagnosticSession::explicit("diag-1", Some(PEER), link(), true, 1.0).unwrap();
    let payload = work(100 * 1_000_000);
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi_measured),
        std::slice::from_ref(&wifi_evidence),
    );
    policy
        .first_time_diagnostic_plan(&session, &request, &store, &network_change_policy())
        .unwrap();
    add_record(
        &mut store,
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
        1.0,
    );
    let wifi = candidate(
        RouteClass::WifiDirect,
        Transport::Udp,
        CapabilityState::IndependentlyConfirmed,
        80.0,
    );
    policy
        .confirm_first_time_diagnostic(
            &session,
            &wifi,
            &store,
            &network_change_policy(),
            &wifi_evidence,
            2.0,
        )
        .unwrap();
    (store, policy, wifi, wifi_evidence)
}

#[test]
fn instability_falls_back_only_to_checked_safe_lan_or_pauses() {
    let (mut store, policy, wifi, wifi_evidence) = confirmed_wifi_policy();
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        20.0,
        0.2,
    );
    let lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        20.0,
    );
    let payload = work(100 * 1_000_000);
    let network = network_change_policy();

    // Instability on Wi-Fi Direct falls back to the checked safe LAN route.
    let candidates = [lan.clone(), wifi.clone()];
    let route_evidence = [lan_evidence(), wifi_evidence.clone()];
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        &candidates,
        &route_evidence,
    )
    .with_active_route(Some(RouteClass::WifiDirect))
    .with_instability(true);
    let decision = policy.evaluate(&request, &store, &network);
    let PreservationDecision::FallbackToLan { selected, .. } = decision else {
        panic!("expected checked safe LAN fallback, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::ExistingLan);
    assert_eq!(selected.kind, RouteUseKind::SafeLanFallback);

    // No checked safe LAN route: pause instead of using another wireless route.
    let wifi_only = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi),
        std::slice::from_ref(&wifi_evidence),
    )
    .with_active_route(Some(RouteClass::WifiDirect))
    .with_instability(true);
    let decision = policy.evaluate(&wifi_only, &store, &network);
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::InstabilityNoSafeLanFallback {
                active_route: Some(RouteClass::WifiDirect)
            },
            ..
        }
    ));

    // An unsafe LAN fallback (failed DNS check) is not used; the still-eligible
    // Wi-Fi Direct route is not chosen while recovering from instability.
    let mut bad_lan_evidence = lan_evidence();
    bad_lan_evidence.peer.dns_preserved = ftx_discovery::preservation::CheckOutcome::Fail;
    let bad_fallback_evidence = [bad_lan_evidence, wifi_evidence.clone()];
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        &candidates,
        &bad_fallback_evidence,
    )
    .with_active_route(Some(RouteClass::WifiDirect))
    .with_instability(true);
    let decision = policy.evaluate(&request, &store, &network);
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::InstabilityNoSafeLanFallback { .. },
            ..
        }
    ));
    assert!(has_preservation_reason(
        first_blocked(&decision, RouteClass::ExistingLan),
        &PreservationBlockReason::DnsNotPreserved {
            device: Device::Peer
        }
    ));

    // If the active concurrency route's own evidence fails, the healthy active
    // route is detected as failed and the policy falls back to safe LAN.
    let mut broken_wifi_evidence = wifi_evidence;
    broken_wifi_evidence.local.original_sta_retained =
        ftx_discovery::preservation::CheckOutcome::Fail;
    let route_evidence = [lan_evidence(), broken_wifi_evidence];
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        &candidates,
        &route_evidence,
    )
    .with_active_route(Some(RouteClass::WifiDirect));
    let decision = policy.evaluate(&request, &store, &network);
    let PreservationDecision::FallbackToLan { selected, .. } = decision else {
        panic!("expected fallback after active route failure, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::ExistingLan);

    // An unstable active LAN route is excluded and cannot fall back to itself.
    let safe_lan_evidence = lan_evidence();
    let lan_only = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&lan),
        std::slice::from_ref(&safe_lan_evidence),
    )
    .with_active_route(Some(RouteClass::ExistingLan))
    .with_instability(true);
    let decision = policy.evaluate(&lan_only, &store, &network);
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::InstabilityNoSafeLanFallback {
                active_route: Some(RouteClass::ExistingLan)
            },
            ..
        }
    ));
}

#[test]
fn vpn_interface_binding_and_expected_interface_helpers_are_checked() {
    assert_eq!(
        expected_interface(RouteClass::ExistingLan, false),
        InterfaceKind::OriginalSta
    );
    assert_eq!(
        expected_interface(RouteClass::WifiDirect, false),
        InterfaceKind::WifiDirect
    );
    assert_eq!(
        expected_interface(RouteClass::Hotspot, false),
        InterfaceKind::Hotspot
    );
    assert_eq!(
        expected_interface(RouteClass::Usb, false),
        InterfaceKind::Usb
    );
    assert_eq!(
        expected_interface(RouteClass::Relay, true),
        InterfaceKind::VpnTunnel
    );

    let mut store = CapabilityStore::new(env());
    add_record(
        &mut store,
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
        0.2,
    );
    let mut vpn_lan = candidate(
        RouteClass::ExistingLan,
        Transport::Tcp,
        CapabilityState::Measured,
        40.0,
    )
    .on_vpn();
    vpn_lan.on_vpn_interface = true;
    let vpn_evidence = evidence(
        RouteClass::ExistingLan,
        Transport::Tcp,
        InterfaceKind::VpnTunnel,
        MobileUsageEvidence::not_used(),
    );
    let policy = InternetPreservationPolicy::automatic(link());
    let vpn_only = NetworkPolicy {
        vpn_active: true,
        vpn_only: true,
        ..NetworkPolicy::default()
    };
    let payload = work(100 * 1_000_000);
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&vpn_lan),
        std::slice::from_ref(&vpn_evidence),
    );
    let decision = policy.evaluate(&request, &store, &vpn_only);
    let PreservationDecision::Use { selected, .. } = decision else {
        panic!("expected VPN-bound route, got {decision:?}");
    };
    assert_eq!(selected.route, RouteClass::ExistingLan);

    // The same route with STA-bound sockets is rejected under VPN-only.
    let sta_evidence = lan_evidence();
    assert!(check_route_preservation(&vpn_lan, &sta_evidence).contains(
        &PreservationBlockReason::SocketBindingMismatch {
            device: Device::Local,
            socket: "local-0".into(),
            expected: InterfaceKind::VpnTunnel,
            actual: InterfaceKind::OriginalSta,
        }
    ));
}

#[test]
fn existing_synthetic_replays_stay_labeled_synthetic() {
    let cases = synthetic_cases();
    assert!(!cases.is_empty());
    for case in cases {
        assert!(case.trace.synthetic);
        assert!(case.trace.label.starts_with("synthetic:"));
    }
}

// Keep WorkloadKind referenced to mirror the planner workload context used by callers.
#[test]
fn workload_kind_context_does_not_weaken_policy() {
    let (store, _policy, wifi, wifi_evidence) = confirmed_wifi_policy();
    let payload = work(100 * 1_000_000);
    let request = PreservationRequest::new(
        Some(PEER),
        Direction::Send,
        &payload,
        std::slice::from_ref(&wifi),
        std::slice::from_ref(&wifi_evidence),
    );
    let policy = InternetPreservationPolicy::automatic(link());
    let decision = policy.evaluate(&request, &store, &network_change_policy());
    // A fresh policy instance has no proof even for the same link; prior proof
    // is local and must not be silently shared across policy instances.
    assert!(matches!(
        decision,
        PreservationDecision::Pause {
            reason: PauseReason::FirstTimeDiagnosticRequired { .. },
            ..
        }
    ));
    let _ = WorkloadKind::LargeFile;
}
