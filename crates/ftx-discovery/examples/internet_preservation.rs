//! Offline Internet Preservation Policy usage example.
//!
//! Run with: cargo run -p ftx-discovery --offline --example internet_preservation
//! This example only prints advisory decisions; it never changes networking.

use ftx_discovery::capability::{
    CapabilityRecord, CapabilityState, CapabilityStore, Direction, EnvironmentStamp, NetworkPolicy,
    RouteCandidate, RouteClass,
};
use ftx_discovery::planner::TransferWork;
use ftx_discovery::preservation::{
    DevicePreservationEvidence, DiagnosticSession, InterfaceKind, InternetPreservationPolicy,
    LinkConfiguration, MobileUsageEvidence, PreservationDecision, PreservationRequest,
    RoutePreservationEvidence,
};
use ftx_discovery::Transport;

fn main() {
    let env = EnvironmentStamp::new("win-build", "wifi-adapter-a", "driver-7.1", 1);
    let link = LinkConfiguration::from_environment(&env, "5ghz/ch36/80mhz");
    let mut store = CapabilityStore::new(env.clone());
    store
        .record_observation(
            CapabilityRecord::measured(
                &env,
                RouteClass::ExistingLan,
                Transport::Tcp,
                Direction::Send,
                CapabilityState::IndependentlyConfirmed,
                Some("phone"),
                vec![0.2],
                40_000_000.0,
                Some(true),
                0,
                4,
                10.0,
            )
            .expect("valid LAN evidence"),
        )
        .expect("fresh LAN evidence");
    store.grant_peer_route("phone", RouteClass::ExistingLan);

    let lan = RouteCandidate::new(
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::IndependentlyConfirmed,
    )
    .with_goodput(40_000_000.0);
    let lan_evidence = RoutePreservationEvidence::new(
        RouteClass::ExistingLan,
        Transport::Tcp,
        DevicePreservationEvidence::passing_with_bindings(
            InterfaceKind::OriginalSta,
            &["local-lan"],
        ),
        DevicePreservationEvidence::passing_with_bindings(
            InterfaceKind::OriginalSta,
            &["peer-lan"],
        ),
        MobileUsageEvidence::not_used(),
    );

    let work = TransferWork::fresh_copy(100_000_000);
    let candidates = [lan];
    let evidence = [lan_evidence];
    let request = PreservationRequest::new(
        Some("phone"),
        Direction::Send,
        &work,
        &candidates,
        &evidence,
    );

    // Automatic mode: choose shortest verified completion, safe LAN fallback, or pause.
    let policy = InternetPreservationPolicy::automatic(link.clone());
    let decision = policy.rank_eligible_routes(&request, &store, &NetworkPolicy::default());
    match &decision {
        PreservationDecision::Use { selected, .. }
        | PreservationDecision::FallbackToLan { selected, .. } => {
            println!(
                "route={} kind={:?} estimated_finish_s={:.3}",
                selected.route.as_str(),
                selected.kind,
                selected.estimate.finish_s
            );
        }
        PreservationDecision::Pause { reason, .. } => println!("pause: {reason:?}"),
    }

    // A first-time wireless-concurrency diagnostic is an explicit, separate session.
    let session = DiagnosticSession::explicit("diag-1", Some("phone"), link, true, 1.0)
        .expect("explicit consent is required");
    let plan = policy
        .first_time_diagnostic_plan(&session, &request, &store, &NetworkPolicy::default())
        .expect("session matches current link and peer");
    println!(
        "diagnostic session {} probes={} live_network_changes={}",
        plan.session_id,
        plan.probes.len(),
        plan.network_changes.len()
    );
}
