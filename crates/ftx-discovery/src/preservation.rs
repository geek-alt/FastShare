//! Internet Preservation Policy for wireless concurrency requests.
//!
//! This module is **offline and advisory**. It never opens a socket, changes a
//! route, modifies DNS/VPN state or starts a platform diagnostic on its own.
//! It answers one question for an already-planned transfer: may this route be
//! used without taking either device off its original station (STA) connection
//! or otherwise breaking internet access, and if not, is a checked safe LAN
//! fallback available or should the transfer pause?
//!
//! It integrates with the existing capability and scheduler/planner APIs:
//! [`CapabilityStore`] and [`evaluate_candidate`] gate route eligibility,
//! [`plan_probes`] builds an explicit diagnostic plan, and
//! [`estimate_finish`] plus [`order_by_earliest_finish`] choose the shortest
//! estimated verified completion. The production ranking entry point is
//! [`rank_eligible_routes`] / [`InternetPreservationPolicy::rank_eligible_routes`];
//! the planner's raw finish-time sorter is not a security gate.
//!
//! # Policy summary
//!
//! * Automatic mode only uses routes with fresh verified capability evidence.
//!   Wireless direct candidates (TDLS, Wi-Fi Direct, DirectQuic and other
//!   non-LAN wireless direct routes) must be `IndependentlyConfirmed`, not
//!   merely `Requested` or locally `Measured`.
//! * Both devices must prove their original STA is retained, the internet
//!   default route is preserved, VPN is preserved, DNS still resolves, and every
//!   socket is bound to the expected interface. Any `Unknown` observation fails
//!   closed.
//! * `internet_default_route_preserved` is a composite field: route intact,
//!   live public-internet reachability, and the existing TCP reachability
//!   control must all pass. DNS resolution alone never satisfies it. Use
//!   `ObservedNetworkSample` / `internet_default_route_preserved_from_samples`
//!   to derive it: missing observations are `Unknown`, any loss is `Fail`.
//! * No successful route may use any cellular fallback or bind a socket to
//!   cellular, even with explicit approval and a generous budget. Mobile
//!   fallback budget is reporting-only and irrelevant to eligibility. Unknown
//!   cellular usage fails closed even when `fallback_active` is false. Positive
//!   usage is inconclusive unless clearly attributed as unrelated.
//! * A wireless direct candidate is disqualified when Windows association
//!   evidence is unavailable (for example Location services off, unknown or not
//!   checked). The evidence constructor defaults to `NotChecked`; only an
//!   explicit `Available` observation permits these routes.
//! * Automatic hotspot is disabled for this phase. Scoped prior proofs never
//!   override missing or failed preservation evidence.
//! * Wireless-concurrency routes (Wi-Fi Direct and local hotspot) need a prior
//!   proof scoped to the exact platform, adapter, driver and channel
//!   configuration. Automatic mode never runs a first-time diagnostic; it falls
//!   back to a checked safe LAN route or pauses.
//! * A first-time diagnostic is an explicit, user-consented session distinct
//!   from automatic mode. Only a fully verified session can record a prior proof.
//! * Prior proofs can be revoked by peer, by scope or all at once. Peer grants
//!   and capability records remain owned by [`CapabilityStore`].
//! * On instability the policy only falls back to a checked safe existing-LAN
//!   route; TDLS is not a stability fallback. Otherwise it pauses.
//!
//! # Usage
//!
//! ```
//! use ftx_discovery::capability::{
//!     CapabilityRecord, CapabilityState, CapabilityStore, Direction, EnvironmentStamp,
//!     NetworkPolicy, RouteCandidate, RouteClass,
//! };
//! use ftx_discovery::planner::{TransferWork, WorkloadKind};
//! use ftx_discovery::preservation::{
//!     CheckOutcome, DevicePreservationEvidence, InternetPreservationPolicy,
//!     LinkConfiguration, MobileUsageEvidence, PreservationDecision,
//!     PreservationRequest, RoutePreservationEvidence,
//! };
//! use ftx_discovery::Transport;
//!
//! let env = EnvironmentStamp::new("win-build", "wifi-adapter-1", "driver-7.1", 1);
//! let link = LinkConfiguration::from_environment(&env, "5ghz/ch36/80mhz");
//! let mut store = CapabilityStore::new(env.clone());
//! let lan_record = CapabilityRecord::measured(
//!     &env, RouteClass::ExistingLan, Transport::Tcp, Direction::Send,
//!     CapabilityState::IndependentlyConfirmed, Some("phone"), vec![0.2],
//!     40_000_000.0, Some(true), 0, 4, 10.0,
//! ).unwrap();
//! store.record_observation(lan_record).unwrap();
//! store.grant_peer_route("phone", RouteClass::ExistingLan);
//!
//! let lan_candidate = RouteCandidate::new(
//!     RouteClass::ExistingLan, Transport::Tcp, Direction::Send,
//!     CapabilityState::IndependentlyConfirmed,
//! ).with_goodput(40_000_000.0);
//! let lan_evidence = RoutePreservationEvidence::new(
//!     RouteClass::ExistingLan,
//!     Transport::Tcp,
//!     DevicePreservationEvidence::passing_with_bindings(
//!         ftx_discovery::preservation::InterfaceKind::OriginalSta, &["local-lan"]),
//!     DevicePreservationEvidence::passing_with_bindings(
//!         ftx_discovery::preservation::InterfaceKind::OriginalSta, &["peer-lan"]),
//!     MobileUsageEvidence::not_used(),
//! );
//! let work = TransferWork::fresh_copy(100_000_000);
//! let candidates = [lan_candidate];
//! let route_evidence = [lan_evidence];
//! let request = PreservationRequest::new(
//!     Some("phone"), Direction::Send, &work, &candidates, &route_evidence,
//! );
//! let policy = InternetPreservationPolicy::automatic(link);
//! // Production entry point: policy runs before the raw planner finish-time sorter.
//! let decision = policy.rank_eligible_routes(&request, &store, &NetworkPolicy::default());
//! assert!(matches!(decision, PreservationDecision::Use { .. }));
//! ```
//!
//! A first-time diagnostic is deliberately separate:
//!
//! ```
//! use ftx_discovery::capability::NetworkPolicy;
//! use ftx_discovery::planner::TransferWork;
//! use ftx_discovery::preservation::{
//!     DiagnosticSession, InternetPreservationPolicy, LinkConfiguration,
//!     PreservationRequest,
//! };
//! use ftx_discovery::capability::Direction;
//!
//! let link = LinkConfiguration::new("win-build", "wifi-adapter-1", "driver-7.1", "5ghz/ch36/80mhz");
//! let policy = InternetPreservationPolicy::automatic(link.clone());
//! let session = DiagnosticSession::explicit(
//!     "diag-1", Some("phone"), link, true, 1.0,
//! ).unwrap();
//! let work = TransferWork::fresh_copy(100_000_000);
//! let request = PreservationRequest::new(
//!     Some("phone"), Direction::Send, &work, &[], &[],
//! );
//! let plan = policy.first_time_diagnostic_plan(
//!     &session, &request, &ftx_discovery::capability::CapabilityStore::new(
//!         ftx_discovery::capability::EnvironmentStamp::new(
//!             "win-build", "wifi-adapter-1", "driver-7.1", 1)),
//!     &NetworkPolicy::default(),
//! ).unwrap();
//! assert!(plan.network_changes.is_empty());
//! ```

use crate::capability::{
    evaluate_candidate, plan_probes, CapabilityRecord, CapabilityState, CapabilityStore, Direction,
    EligibilityReason, EnvironmentStamp, NetworkPolicy, ProbePurpose, RouteCandidate, RouteClass,
};
use crate::planner::{
    conservative_prior, estimate_finish, order_by_earliest_finish, CandidateEstimate, Estimate,
    EstimateBasis, PlannerError, RouteCost, RouteStats, TransferWork,
};
use crate::Transport;

/// Exact link configuration that a prior preservation proof is valid for.
///
/// The scope is intentionally driver-specific and includes the channel
/// configuration. Any difference makes an automatic prior proof unusable until
/// a new explicit first-time diagnostic session verifies the new configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LinkConfiguration {
    pub platform_build: String,
    pub adapter_id: String,
    pub driver_id: String,
    pub channel_configuration: String,
}

impl LinkConfiguration {
    pub fn new(
        platform_build: impl Into<String>,
        adapter_id: impl Into<String>,
        driver_id: impl Into<String>,
        channel_configuration: impl Into<String>,
    ) -> Self {
        Self {
            platform_build: platform_build.into(),
            adapter_id: adapter_id.into(),
            driver_id: driver_id.into(),
            channel_configuration: channel_configuration.into(),
        }
    }

    /// Build the current link scope from a capability environment stamp plus
    /// the observed channel configuration.
    pub fn from_environment(
        env: &EnvironmentStamp,
        channel_configuration: impl Into<String>,
    ) -> Self {
        Self {
            platform_build: env.platform_build.clone(),
            adapter_id: env.adapter_revision.clone(),
            driver_id: env.driver_revision.clone(),
            channel_configuration: channel_configuration.into(),
        }
    }
}

/// Device whose internet preservation is being checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Device {
    Local,
    Peer,
}

impl Device {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Peer => "peer",
        }
    }
}

/// Tri-state observation. `Unknown` is never treated as a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckOutcome {
    Pass,
    Fail,
    Unknown,
}

impl CheckOutcome {
    pub fn is_pass(self) -> bool {
        self == Self::Pass
    }
}

/// Named preservation check for diagnostics and fail-closed reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreservationCheck {
    OriginalSta,
    InternetDefaultRoute,
    Vpn,
    Dns,
}

impl PreservationCheck {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OriginalSta => "original_sta",
            Self::InternetDefaultRoute => "internet_default_route",
            Self::Vpn => "vpn",
            Self::Dns => "dns",
        }
    }
}

/// Interface a socket is expected or observed to be bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterfaceKind {
    OriginalSta,
    WifiDirect,
    Hotspot,
    VpnTunnel,
    MobileCellular,
    Usb,
    Other,
    Unknown,
}

impl InterfaceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OriginalSta => "original_sta",
            Self::WifiDirect => "wifi_direct",
            Self::Hotspot => "local_hotspot",
            Self::VpnTunnel => "vpn_tunnel",
            Self::MobileCellular => "mobile_cellular",
            Self::Usb => "usb",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }
}

/// Per-socket binding evidence. Every socket that carries the route must be
/// verified as bound to the expected interface; one unverified or mismatched
/// socket fails the route closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketBindingEvidence {
    pub socket: String,
    pub expected_interface: InterfaceKind,
    pub actual_interface: InterfaceKind,
    pub verified: bool,
}

/// Preservation evidence for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePreservationEvidence {
    pub original_sta_retained: CheckOutcome,
    /// Composite internet-preservation field. Required semantics:
    /// - `Pass` only when the route is intact, live public-internet
    ///   reachability succeeded, and the existing public-internet TCP
    ///   reachability control passed on the original path.
    /// - `Fail` on loss of the route, live internet reachability, or the TCP
    ///   control.
    /// - `Unknown` when any required observation is missing or unobservable.
    ///
    /// Stable DNS alone is never sufficient for `Pass`. Derive this field
    /// with [`ObservedNetworkSample`] or
    /// [`internet_default_route_preserved_from_samples`] instead of setting it
    /// from DNS alone.
    pub internet_default_route_preserved: CheckOutcome,
    pub vpn_preserved: CheckOutcome,
    pub dns_preserved: CheckOutcome,
    pub socket_bindings: Vec<SocketBindingEvidence>,
}

impl DevicePreservationEvidence {
    /// Convenience constructor for fully passing evidence with verified
    /// per-socket bindings. Passing an empty socket list still fails closed.
    /// Production callers must replace `internet_default_route_preserved` with
    /// an observation-derived value rather than assuming the passing default.
    pub fn passing_with_bindings(interface: InterfaceKind, sockets: &[&str]) -> Self {
        Self {
            original_sta_retained: CheckOutcome::Pass,
            internet_default_route_preserved: CheckOutcome::Pass,
            vpn_preserved: CheckOutcome::Pass,
            dns_preserved: CheckOutcome::Pass,
            socket_bindings: sockets
                .iter()
                .map(|socket| SocketBindingEvidence {
                    socket: (*socket).to_string(),
                    expected_interface: interface,
                    actual_interface: interface,
                    verified: true,
                })
                .collect(),
        }
    }
}

/// Attribution for positive cellular usage observed during the route window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MobileUsageAttribution {
    /// Clearly attributed to unrelated background traffic, not this transfer.
    Unrelated,
    /// Attributed to this transfer or its fallback.
    Transfer,
    /// Attribution is unknown, so positive usage is inconclusive.
    Unknown,
}

impl MobileUsageAttribution {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unrelated => "unrelated",
            Self::Transfer => "transfer",
            Self::Unknown => "unknown",
        }
    }
}

/// One observed network sample used to derive the composite
/// [`DevicePreservationEvidence::internet_default_route_preserved`] field.
///
/// Each status is tri-state: `Some(true)` = observed healthy, `Some(false)` =
/// observed loss, `None` = missing or unobservable. The adapter performs no
/// I/O; callers must supply fresh observations for the route and device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedNetworkSample {
    pub route: RouteClass,
    /// Whether the expected route / default-route observation is intact.
    pub route_ok: Option<bool>,
    /// Live public-internet reachability observed on the original path.
    pub live_internet: Option<bool>,
    /// Existing public-internet TCP reachability control outcome.
    pub tcp_control: Option<bool>,
}

impl ObservedNetworkSample {
    pub fn new(
        route: RouteClass,
        route_ok: Option<bool>,
        live_internet: Option<bool>,
        tcp_control: Option<bool>,
    ) -> Self {
        Self {
            route,
            route_ok,
            live_internet,
            tcp_control,
        }
    }

    /// Derive the composite internet-default-route outcome for this sample.
    /// Any loss fails closed; any missing observation is `Unknown`; only all
    /// three healthy observations produce `Pass`.
    pub fn internet_default_route_preserved(&self) -> CheckOutcome {
        match (self.route_ok, self.live_internet, self.tcp_control) {
            (Some(false), _, _) | (_, Some(false), _) | (_, _, Some(false)) => CheckOutcome::Fail,
            (Some(true), Some(true), Some(true)) => CheckOutcome::Pass,
            _ => CheckOutcome::Unknown,
        }
    }
}

/// Adapter from observed network samples to the composite
/// [`DevicePreservationEvidence::internet_default_route_preserved`] field for
/// one route.
///
/// Samples for other routes are ignored. No matching sample is `Unknown`; any
/// matching sample with a loss is `Fail`; otherwise any matching sample with a
/// missing/unobservable input is `Unknown`; only all matching samples passing
/// route, live internet and TCP control yield `Pass`.
pub fn internet_default_route_preserved_from_samples(
    samples: &[ObservedNetworkSample],
    route: RouteClass,
) -> CheckOutcome {
    let mut saw_matching = false;
    let mut saw_unknown = false;
    for sample in samples.iter().filter(|sample| sample.route == route) {
        saw_matching = true;
        match sample.internet_default_route_preserved() {
            CheckOutcome::Fail => return CheckOutcome::Fail,
            CheckOutcome::Unknown => saw_unknown = true,
            CheckOutcome::Pass => {}
        }
    }
    if !saw_matching || saw_unknown {
        CheckOutcome::Unknown
    } else {
        CheckOutcome::Pass
    }
}

/// Mobile fallback and mobile data usage evidence for one route.
///
/// In this phase any actual mobile fallback or cellular socket binding makes a
/// route ineligible. `fallback_approved` and `budget_bytes` are retained for
/// reporting only and never make cellular fallback eligible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileUsageEvidence {
    pub fallback_available: bool,
    /// Informational only: explicit approval never permits cellular fallback here.
    pub fallback_approved: bool,
    /// Whether any traffic actually used cellular fallback.
    pub fallback_active: bool,
    /// Observed cellular bytes used. `None` is unknown and always fails closed;
    /// `Some(0)` is known zero usage.
    pub used_bytes: Option<u64>,
    /// Informational only: budget is irrelevant to eligibility.
    pub budget_bytes: Option<u64>,
    /// Required to classify positive `used_bytes` as clearly unrelated.
    pub usage_attribution: MobileUsageAttribution,
}

impl MobileUsageEvidence {
    /// Known zero cellular usage and no fallback.
    pub fn not_used() -> Self {
        Self {
            fallback_available: false,
            fallback_approved: false,
            fallback_active: false,
            used_bytes: Some(0),
            budget_bytes: None,
            usage_attribution: MobileUsageAttribution::Unrelated,
        }
    }

    /// Approved cellular fallback reported within budget. Still ineligible in
    /// this phase because any actual fallback is blocked.
    pub fn approved_within_budget(used_bytes: u64, budget_bytes: u64) -> Self {
        Self {
            fallback_available: true,
            fallback_approved: true,
            fallback_active: true,
            used_bytes: Some(used_bytes),
            budget_bytes: Some(budget_bytes),
            usage_attribution: MobileUsageAttribution::Transfer,
        }
    }

    /// Known positive cellular usage clearly attributed to unrelated traffic.
    pub fn unrelated_usage(used_bytes: u64) -> Self {
        Self {
            fallback_available: true,
            fallback_approved: false,
            fallback_active: false,
            used_bytes: Some(used_bytes),
            budget_bytes: None,
            usage_attribution: MobileUsageAttribution::Unrelated,
        }
    }

    /// Unknown cellular usage with no active fallback flag. Fails closed.
    pub fn unknown_usage() -> Self {
        Self {
            fallback_available: false,
            fallback_approved: false,
            fallback_active: false,
            used_bytes: None,
            budget_bytes: None,
            usage_attribution: MobileUsageAttribution::Unknown,
        }
    }
}

/// Availability of Windows Wi-Fi association evidence. On Windows, association
/// details can be unavailable when Location services are off; every wireless
/// direct candidate (TDLS, Wi-Fi Direct, DirectQuic, hotspot) must be
/// disqualified unless this is explicitly `Available`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowsAssociationState {
    Available,
    UnavailableLocationOff,
    Unavailable,
    Unknown,
    NotChecked,
}

impl WindowsAssociationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::UnavailableLocationOff => "unavailable_location_off",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
            Self::NotChecked => "not_checked",
        }
    }
}

/// All preservation evidence for one route candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePreservationEvidence {
    pub route: RouteClass,
    pub transport: Transport,
    pub local: DevicePreservationEvidence,
    pub peer: DevicePreservationEvidence,
    pub mobile: MobileUsageEvidence,
    /// Local Windows association state; only `Available` permits a wireless
    /// direct candidate. Defaults to `NotChecked` in [`Self::new`].
    pub windows_association: WindowsAssociationState,
}

impl RoutePreservationEvidence {
    /// Build evidence with Windows association defaulting to `NotChecked`.
    /// Wireless direct candidates must explicitly set `Available` after the
    /// association has been verified.
    pub fn new(
        route: RouteClass,
        transport: Transport,
        local: DevicePreservationEvidence,
        peer: DevicePreservationEvidence,
        mobile: MobileUsageEvidence,
    ) -> Self {
        Self {
            route,
            transport,
            local,
            peer,
            mobile,
            windows_association: WindowsAssociationState::NotChecked,
        }
    }

    /// Set the observed Windows association state for this route evidence.
    pub fn with_windows_association(mut self, state: WindowsAssociationState) -> Self {
        self.windows_association = state;
        self
    }
}

/// The interface a route is expected to bind its sockets to.
pub fn expected_interface(route: RouteClass, on_vpn_interface: bool) -> InterfaceKind {
    if on_vpn_interface {
        return InterfaceKind::VpnTunnel;
    }
    match route {
        RouteClass::ExistingLan | RouteClass::Tdls | RouteClass::DirectQuic | RouteClass::Relay => {
            InterfaceKind::OriginalSta
        }
        RouteClass::WifiDirect => InterfaceKind::WifiDirect,
        RouteClass::Hotspot => InterfaceKind::Hotspot,
        RouteClass::Usb => InterfaceKind::Usb,
    }
}

/// Routes that create a concurrent wireless link and therefore require a prior
/// first-time diagnostic proof for automatic use. Automatic hotspot remains
/// disabled for this phase regardless of proof.
pub fn requires_prior_proof(route: RouteClass) -> bool {
    matches!(route, RouteClass::WifiDirect | RouteClass::Hotspot)
}

/// Non-LAN wireless direct candidates that require independently confirmed
/// capability evidence and available Windows association evidence: TDLS,
/// Wi-Fi Direct, DirectQuic and other non-LAN wireless direct routes (hotspot
/// is covered here too, and automatic hotspot is disabled separately).
pub fn requires_direct_confirmation(route: RouteClass) -> bool {
    matches!(
        route,
        RouteClass::Tdls | RouteClass::WifiDirect | RouteClass::Hotspot | RouteClass::DirectQuic
    )
}

/// Only the existing LAN route is a checked safe stability fallback. TDLS is a
/// LAN mode but is a direct-confirmation candidate, never a stability fallback.
pub fn is_safe_lan_route(route: RouteClass) -> bool {
    matches!(route, RouteClass::ExistingLan)
}

/// Specific fail-closed reason a route was rejected by preservation checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreservationBlockReason {
    MissingPreservationEvidence,
    EvidenceMismatch,
    OriginalStaNotRetained {
        device: Device,
    },
    InternetDefaultRouteNotPreserved {
        device: Device,
    },
    VpnNotPreserved {
        device: Device,
    },
    DnsNotPreserved {
        device: Device,
    },
    UnknownPreservationData {
        device: Device,
        check: PreservationCheck,
    },
    SocketBindingMissing {
        device: Device,
    },
    SocketBindingUnverified {
        device: Device,
        socket: String,
    },
    SocketBindingMismatch {
        device: Device,
        socket: String,
        expected: InterfaceKind,
        actual: InterfaceKind,
    },
    /// Any actual cellular fallback or socket bound to cellular is ineligible.
    MobileFallbackUsed,
    /// Cellular usage bytes are unknown (`None`), even if no fallback is flagged.
    MobileUsageUnknown,
    /// Positive cellular usage is not clearly attributed to unrelated traffic.
    MobileUsageInconclusive {
        used_bytes: u64,
    },
    /// A wireless direct candidate lacks available Windows association evidence.
    WindowsAssociationUnavailable {
        state: WindowsAssociationState,
    },
    /// Automatic hotspot is disabled for this phase.
    AutomaticHotspotDisabled,
    /// A wireless direct candidate is not independently confirmed.
    DirectPathNotIndependentlyConfirmed {
        state: CapabilityState,
    },
    UnverifiedCapabilityEvidence,
    PriorProofRequired,
    PriorProofScopeMismatch,
    PriorProofRevoked,
    InvalidEstimate,
}

impl PreservationBlockReason {
    /// True for reasons that a fresh explicit first-time diagnostic can address.
    pub fn is_prior_proof_reason(&self) -> bool {
        matches!(
            self,
            Self::PriorProofRequired | Self::PriorProofScopeMismatch | Self::PriorProofRevoked
        )
    }
}

/// A route rejected either by the capability policy or by preservation checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteBlockReason {
    Ineligible(EligibilityReason),
    Preservation(PreservationBlockReason),
}

/// One rejected route with all reasons found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedRoute {
    pub route: RouteClass,
    pub transport: Transport,
    pub reasons: Vec<RouteBlockReason>,
}

/// How the selected route is being used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteUseKind {
    /// Shortest estimated verified completion among strictly eligible routes.
    VerifiedRoute,
    /// Checked safe LAN fallback after instability or an unsafe concurrency route.
    SafeLanFallback,
}

/// Selected route and its planner estimate.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedRoute {
    pub route: RouteClass,
    pub transport: Transport,
    pub estimate: Estimate,
    pub kind: RouteUseKind,
}

/// Why no route can proceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PauseReason {
    NoEligibleRoute,
    FirstTimeDiagnosticRequired { routes: Vec<RouteClass> },
    InstabilityNoSafeLanFallback { active_route: Option<RouteClass> },
}

/// Advisory result of automatic evaluation. Nothing here changes networking.
#[derive(Debug, Clone, PartialEq)]
pub enum PreservationDecision {
    /// Use the route with the shortest estimated verified completion.
    Use {
        selected: SelectedRoute,
        blocked: Vec<BlockedRoute>,
    },
    /// Use a checked safe LAN fallback instead of an unsafe/unstable route.
    FallbackToLan {
        selected: SelectedRoute,
        blocked: Vec<BlockedRoute>,
    },
    /// Pause the transfer until the cause is resolved.
    Pause {
        reason: PauseReason,
        blocked: Vec<BlockedRoute>,
    },
}

impl PreservationDecision {
    pub fn selected(&self) -> Option<&SelectedRoute> {
        match self {
            Self::Use { selected, .. } | Self::FallbackToLan { selected, .. } => Some(selected),
            Self::Pause { .. } => None,
        }
    }

    pub fn blocked(&self) -> &[BlockedRoute] {
        match self {
            Self::Use { blocked, .. }
            | Self::FallbackToLan { blocked, .. }
            | Self::Pause { blocked, .. } => blocked,
        }
    }
}

/// Inputs for one automatic preservation evaluation.
#[derive(Debug, Clone)]
pub struct PreservationRequest<'a> {
    pub peer: Option<&'a str>,
    pub direction: Direction,
    pub work: &'a TransferWork,
    /// Planner handoff cost when comparing routes; usually 0 for initial choice.
    pub handoff_cost_s: f64,
    pub candidates: &'a [RouteCandidate],
    pub evidence: &'a [RoutePreservationEvidence],
    pub active_route: Option<RouteClass>,
    /// Set by the caller when the active route is observed unstable/failed.
    pub instability: bool,
}

impl<'a> PreservationRequest<'a> {
    pub fn new(
        peer: Option<&'a str>,
        direction: Direction,
        work: &'a TransferWork,
        candidates: &'a [RouteCandidate],
        evidence: &'a [RoutePreservationEvidence],
    ) -> Self {
        Self {
            peer,
            direction,
            work,
            handoff_cost_s: 0.0,
            candidates,
            evidence,
            active_route: None,
            instability: false,
        }
    }

    pub fn with_handoff_cost(mut self, handoff_cost_s: f64) -> Self {
        self.handoff_cost_s = handoff_cost_s;
        self
    }

    pub fn with_active_route(mut self, active_route: Option<RouteClass>) -> Self {
        self.active_route = active_route;
        self
    }

    pub fn with_instability(mut self, instability: bool) -> Self {
        self.instability = instability;
        self
    }
}

/// Status of a prior preservation proof for the current link scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofStatus {
    Valid,
    Missing,
    ScopeMismatch,
    Revoked,
}

impl ProofStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Missing => "missing",
            Self::ScopeMismatch => "scope_mismatch",
            Self::Revoked => "revoked",
        }
    }
}

/// A proof recorded only by a fully verified explicit first-time diagnostic.
#[derive(Debug, Clone, PartialEq)]
pub struct PriorProof {
    pub scope: LinkConfiguration,
    pub peer_scope: Option<String>,
    pub route: RouteClass,
    pub transport: Transport,
    pub direction: Direction,
    pub session_id: String,
    pub issued_at_s: f64,
}

#[derive(Debug, Clone, PartialEq)]
struct StoredProof {
    proof: PriorProof,
    revoked: bool,
}

/// Local, revocable prior-proof store. Automatic evaluation never writes here.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PreservationProofStore {
    proofs: Vec<StoredProof>,
}

impl PreservationProofStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert(&mut self, proof: PriorProof) {
        if let Some(existing) = self.proofs.iter_mut().find(|stored| {
            stored.proof.scope == proof.scope
                && stored.proof.peer_scope == proof.peer_scope
                && stored.proof.route == proof.route
                && stored.proof.transport == proof.transport
                && stored.proof.direction == proof.direction
        }) {
            existing.proof = proof;
            existing.revoked = false;
        } else {
            self.proofs.push(StoredProof {
                proof,
                revoked: false,
            });
        }
    }

    /// Check a proof for the exact link scope, peer, route, transport and direction.
    pub fn status(
        &self,
        scope: &LinkConfiguration,
        route: RouteClass,
        transport: Transport,
        direction: Direction,
        peer: Option<&str>,
    ) -> ProofStatus {
        let mut matching = self.proofs.iter().filter(|stored| {
            stored.proof.route == route
                && stored.proof.transport == transport
                && stored.proof.direction == direction
                && stored.proof.peer_scope.as_deref() == peer
        });
        let mut saw_scope_mismatch = false;
        let mut saw_revoked = false;
        for stored in matching.by_ref() {
            if stored.proof.scope == *scope {
                if !stored.revoked {
                    return ProofStatus::Valid;
                }
                saw_revoked = true;
            } else {
                saw_scope_mismatch = true;
            }
        }
        if saw_revoked {
            ProofStatus::Revoked
        } else if saw_scope_mismatch {
            ProofStatus::ScopeMismatch
        } else {
            ProofStatus::Missing
        }
    }

    pub fn has_valid(
        &self,
        scope: &LinkConfiguration,
        route: RouteClass,
        transport: Transport,
        direction: Direction,
        peer: Option<&str>,
    ) -> bool {
        self.status(scope, route, transport, direction, peer) == ProofStatus::Valid
    }

    /// Revoke all proofs associated with a peer. Returns newly revoked count.
    pub fn revoke_peer(&mut self, peer: &str) -> usize {
        let mut count = 0;
        for stored in &mut self.proofs {
            if stored.proof.peer_scope.as_deref() == Some(peer) && !stored.revoked {
                stored.revoked = true;
                count += 1;
            }
        }
        count
    }

    /// Revoke proofs for one exact link scope. Returns newly revoked count.
    pub fn revoke_scope(&mut self, scope: &LinkConfiguration) -> usize {
        let mut count = 0;
        for stored in &mut self.proofs {
            if stored.proof.scope == *scope && !stored.revoked {
                stored.revoked = true;
                count += 1;
            }
        }
        count
    }

    /// Revoke every stored proof. Returns newly revoked count.
    pub fn revoke_all(&mut self) -> usize {
        let mut count = 0;
        for stored in &mut self.proofs {
            if !stored.revoked {
                stored.revoked = true;
                count += 1;
            }
        }
        count
    }

    pub fn proofs(&self) -> impl Iterator<Item = &PriorProof> {
        self.proofs.iter().map(|stored| &stored.proof)
    }

    pub fn len(&self) -> usize {
        self.proofs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.proofs.is_empty()
    }
}

/// An explicit, user-consented first-time diagnostic session. It is distinct
/// from automatic evaluation and can never be created implicitly by it.
#[derive(Debug, Clone, PartialEq)]
pub struct DiagnosticSession {
    pub session_id: String,
    pub peer: Option<String>,
    pub scope: LinkConfiguration,
    pub explicit_user_consent: bool,
    pub started_at_s: f64,
}

impl DiagnosticSession {
    /// Create an explicit diagnostic session. Consent must be `true`.
    pub fn explicit(
        session_id: impl Into<String>,
        peer: Option<&str>,
        scope: LinkConfiguration,
        explicit_user_consent: bool,
        started_at_s: f64,
    ) -> Result<Self, DiagnosticError> {
        if !explicit_user_consent {
            return Err(DiagnosticError::ConsentRequired);
        }
        let session_id = session_id.into();
        if session_id.trim().is_empty() {
            return Err(DiagnosticError::InvalidSession("session_id"));
        }
        if !started_at_s.is_finite() || started_at_s < 0.0 {
            return Err(DiagnosticError::InvalidSession("started_at_s"));
        }
        Ok(Self {
            session_id,
            peer: peer.map(str::to_string),
            scope,
            explicit_user_consent,
            started_at_s,
        })
    }
}

/// One probe in an explicit first-time diagnostic plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticProbe {
    pub route: RouteClass,
    pub transport: Transport,
    pub expected_interface: InterfaceKind,
    pub purpose: &'static str,
}

/// Offline diagnostic plan for an explicit first-time session. It never changes
/// networking; `network_changes` is always empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticPlan {
    pub session_id: String,
    pub peer_scope: Option<String>,
    pub scope: LinkConfiguration,
    pub explicit_user_consent: bool,
    pub routes_requiring_proof: Vec<RouteClass>,
    pub probes: Vec<DiagnosticProbe>,
    pub network_changes: Vec<RouteClass>,
    pub notes: Vec<&'static str>,
}

/// Errors from explicit diagnostic planning/confirmation.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum DiagnosticError {
    #[error("explicit user consent is required for a first-time diagnostic session")]
    ConsentRequired,
    #[error("invalid diagnostic session: {0}")]
    InvalidSession(&'static str),
    #[error("diagnostic session scope does not match the current link configuration")]
    ScopeMismatch,
    #[error("diagnostic session peer does not match the request peer")]
    PeerMismatch,
    #[error("invalid diagnostic timestamp")]
    InvalidTimestamp,
    #[error("route does not require a first-time preservation proof")]
    RouteDoesNotRequireProof,
    #[error("route is not strictly eligible: {0:?}")]
    RouteNotEligible(EligibilityReason),
    #[error("route capability evidence is not usable")]
    UnverifiedCapabilityEvidence,
    #[error("route is not independently confirmed (state: {0:?})")]
    RouteNotIndependentlyConfirmed(CapabilityState),
    #[error("preservation evidence route/transport does not match the candidate")]
    EvidenceMismatch,
    #[error("preservation checks failed: {0:?}")]
    PreservationBlocked(Vec<PreservationBlockReason>),
}

/// Offline Internet Preservation Policy. Holds the current link scope and the
/// local prior-proof store. Automatic evaluation is read-only; only an explicit
/// diagnostic session can record a proof.
#[derive(Debug, Clone, PartialEq)]
pub struct InternetPreservationPolicy {
    link: LinkConfiguration,
    proofs: PreservationProofStore,
}

impl InternetPreservationPolicy {
    pub fn automatic(link: LinkConfiguration) -> Self {
        Self {
            link,
            proofs: PreservationProofStore::new(),
        }
    }

    pub fn link(&self) -> &LinkConfiguration {
        &self.link
    }

    /// Observe a changed platform/adapter/driver/channel configuration. Existing
    /// proofs are kept for diagnostics but no longer match the new scope.
    pub fn update_link(&mut self, link: LinkConfiguration) {
        self.link = link;
    }

    pub fn proofs(&self) -> &PreservationProofStore {
        &self.proofs
    }

    pub fn proof_status(
        &self,
        route: RouteClass,
        transport: Transport,
        direction: Direction,
        peer: Option<&str>,
    ) -> ProofStatus {
        self.proofs
            .status(&self.link, route, transport, direction, peer)
    }

    pub fn has_valid_prior_proof(
        &self,
        route: RouteClass,
        transport: Transport,
        direction: Direction,
        peer: Option<&str>,
    ) -> bool {
        self.proof_status(route, transport, direction, peer) == ProofStatus::Valid
    }

    pub fn revoke_peer(&mut self, peer: &str) -> usize {
        self.proofs.revoke_peer(peer)
    }

    pub fn revoke_scope(&mut self, scope: &LinkConfiguration) -> usize {
        self.proofs.revoke_scope(scope)
    }

    pub fn revoke_all(&mut self) -> usize {
        self.proofs.revoke_all()
    }

    /// Production eligible-route ranking entry point.
    ///
    /// Applies capability eligibility, Internet Preservation Policy checks,
    /// scoped prior-proof checks and instability fallback before ordering
    /// eligible candidates by estimated completion. The raw planner sorter
    /// `planner::order_by_earliest_finish` is not a security gate and must not
    /// be used as one.
    pub fn rank_eligible_routes(
        &self,
        request: &PreservationRequest<'_>,
        store: &CapabilityStore,
        network_policy: &NetworkPolicy,
    ) -> PreservationDecision {
        self.evaluate(request, store, network_policy)
    }

    /// Automatic mode: choose the shortest estimated verified completion among
    /// strictly eligible routes, or fall back to a checked safe LAN route, or
    /// pause. Never runs diagnostics and never records a proof. This is the
    /// implementation behind [`Self::rank_eligible_routes`].
    pub fn evaluate(
        &self,
        request: &PreservationRequest<'_>,
        store: &CapabilityStore,
        network_policy: &NetworkPolicy,
    ) -> PreservationDecision {
        let mut eligible: Vec<CandidateEstimate> = Vec::new();
        let mut blocked: Vec<BlockedRoute> = Vec::new();
        let mut diagnostic_needed: Vec<RouteClass> = Vec::new();

        for candidate in request.candidates {
            let mut reasons: Vec<RouteBlockReason> = Vec::new();
            if candidate.route == RouteClass::Hotspot {
                reasons.push(RouteBlockReason::Preservation(
                    PreservationBlockReason::AutomaticHotspotDisabled,
                ));
            }
            let eligibility = evaluate_candidate(candidate, network_policy);
            if !eligibility.is_eligible() {
                if requires_direct_confirmation(candidate.route)
                    && eligibility == EligibilityReason::RouteNotMeasured
                {
                    reasons.push(RouteBlockReason::Preservation(
                        PreservationBlockReason::DirectPathNotIndependentlyConfirmed {
                            state: candidate.state,
                        },
                    ));
                } else {
                    reasons.push(RouteBlockReason::Ineligible(eligibility));
                }
            }

            let record = if eligibility.is_eligible() {
                let usable = store.usable_record(
                    candidate.route,
                    candidate.transport,
                    candidate.direction,
                    request.peer,
                );
                if usable.is_none() {
                    reasons.push(RouteBlockReason::Preservation(
                        PreservationBlockReason::UnverifiedCapabilityEvidence,
                    ));
                }
                usable
            } else {
                None
            };

            if requires_direct_confirmation(candidate.route) {
                let effective_state = record.map(|r| r.state).unwrap_or(candidate.state);
                let already_reported = reasons.iter().any(|reason| {
                    matches!(
                        reason,
                        RouteBlockReason::Preservation(
                            PreservationBlockReason::DirectPathNotIndependentlyConfirmed { .. }
                        )
                    )
                });
                if !already_reported
                    && (candidate.state != CapabilityState::IndependentlyConfirmed
                        || effective_state != CapabilityState::IndependentlyConfirmed)
                {
                    reasons.push(RouteBlockReason::Preservation(
                        PreservationBlockReason::DirectPathNotIndependentlyConfirmed {
                            state: effective_state,
                        },
                    ));
                }
            }

            if let Some(evidence) = request.evidence.iter().find(|evidence| {
                evidence.route == candidate.route && evidence.transport == candidate.transport
            }) {
                reasons.extend(
                    check_route_preservation(candidate, evidence)
                        .into_iter()
                        .map(RouteBlockReason::Preservation),
                );
            } else {
                reasons.push(RouteBlockReason::Preservation(
                    PreservationBlockReason::MissingPreservationEvidence,
                ));
            }

            if requires_prior_proof(candidate.route) {
                match self.proofs.status(
                    &self.link,
                    candidate.route,
                    candidate.transport,
                    candidate.direction,
                    request.peer,
                ) {
                    ProofStatus::Valid => {}
                    ProofStatus::Missing => reasons.push(RouteBlockReason::Preservation(
                        PreservationBlockReason::PriorProofRequired,
                    )),
                    ProofStatus::ScopeMismatch => reasons.push(RouteBlockReason::Preservation(
                        PreservationBlockReason::PriorProofScopeMismatch,
                    )),
                    ProofStatus::Revoked => reasons.push(RouteBlockReason::Preservation(
                        PreservationBlockReason::PriorProofRevoked,
                    )),
                }
            }

            let only_proof_reasons = !reasons.is_empty()
                && reasons.iter().all(|reason| match reason {
                    RouteBlockReason::Preservation(reason) => reason.is_prior_proof_reason(),
                    RouteBlockReason::Ineligible(_) => false,
                });

            if let Some(record) = record {
                if reasons.is_empty() || only_proof_reasons {
                    match estimate_route(request.work, candidate, record, request.handoff_cost_s) {
                        Ok((estimate, stats)) => {
                            if reasons.is_empty() {
                                eligible.push(CandidateEstimate {
                                    route: candidate.route,
                                    transport: candidate.transport,
                                    estimate,
                                    stats,
                                });
                            } else {
                                diagnostic_needed.push(candidate.route);
                            }
                        }
                        Err(_) => {
                            reasons.push(RouteBlockReason::Preservation(
                                PreservationBlockReason::InvalidEstimate,
                            ));
                        }
                    }
                }
            }

            if !reasons.is_empty() {
                blocked.push(BlockedRoute {
                    route: candidate.route,
                    transport: candidate.transport,
                    reasons,
                });
            }
        }

        let eligible = order_by_earliest_finish(eligible);
        let active_blocked = request
            .active_route
            .map(|active| blocked.iter().any(|route| route.route == active))
            .unwrap_or(false);
        let unstable = request.instability || active_blocked;

        if unstable {
            let fallback = eligible.iter().find(|candidate| {
                is_safe_lan_route(candidate.route)
                    && !(request.instability && request.active_route == Some(candidate.route))
            });
            if let Some(best) = fallback {
                return PreservationDecision::FallbackToLan {
                    selected: SelectedRoute {
                        route: best.route,
                        transport: best.transport,
                        estimate: best.estimate.clone(),
                        kind: RouteUseKind::SafeLanFallback,
                    },
                    blocked,
                };
            }
            return PreservationDecision::Pause {
                reason: PauseReason::InstabilityNoSafeLanFallback {
                    active_route: request.active_route,
                },
                blocked,
            };
        }

        if let Some(best) = eligible.first() {
            let any_non_lan_blocked = blocked.iter().any(|route| !is_safe_lan_route(route.route));
            let fallback = is_safe_lan_route(best.route) && any_non_lan_blocked;
            let kind = if fallback {
                RouteUseKind::SafeLanFallback
            } else {
                RouteUseKind::VerifiedRoute
            };
            let selected = SelectedRoute {
                route: best.route,
                transport: best.transport,
                estimate: best.estimate.clone(),
                kind,
            };
            return if fallback {
                PreservationDecision::FallbackToLan { selected, blocked }
            } else {
                PreservationDecision::Use { selected, blocked }
            };
        }

        diagnostic_needed.sort();
        diagnostic_needed.dedup();
        let reason = if diagnostic_needed.is_empty() {
            PauseReason::NoEligibleRoute
        } else {
            PauseReason::FirstTimeDiagnosticRequired {
                routes: diagnostic_needed,
            }
        };
        PreservationDecision::Pause { reason, blocked }
    }

    fn validate_session(&self, session: &DiagnosticSession) -> Result<(), DiagnosticError> {
        if !session.explicit_user_consent {
            return Err(DiagnosticError::ConsentRequired);
        }
        if session.session_id.trim().is_empty() {
            return Err(DiagnosticError::InvalidSession("session_id"));
        }
        if !session.started_at_s.is_finite() || session.started_at_s < 0.0 {
            return Err(DiagnosticError::InvalidSession("started_at_s"));
        }
        if session.scope != self.link {
            return Err(DiagnosticError::ScopeMismatch);
        }
        Ok(())
    }

    /// Build the offline probe plan for an explicit first-time diagnostic
    /// session. Uses the real capability `plan_probes` API; never changes
    /// networking and never records a proof.
    pub fn first_time_diagnostic_plan(
        &self,
        session: &DiagnosticSession,
        request: &PreservationRequest<'_>,
        store: &CapabilityStore,
        network_policy: &NetworkPolicy,
    ) -> Result<DiagnosticPlan, DiagnosticError> {
        self.validate_session(session)?;
        if session.peer.as_deref() != request.peer {
            return Err(DiagnosticError::PeerMismatch);
        }

        let mut routes_requiring_proof: Vec<RouteClass> = request
            .candidates
            .iter()
            .filter(|candidate| requires_prior_proof(candidate.route))
            .filter(|candidate| {
                self.proofs.status(
                    &self.link,
                    candidate.route,
                    candidate.transport,
                    candidate.direction,
                    request.peer,
                ) != ProofStatus::Valid
            })
            .map(|candidate| candidate.route)
            .collect();
        routes_requiring_proof.sort();
        routes_requiring_proof.dedup();

        let probe_plan = plan_probes(
            ProbePurpose::Diagnostics,
            request.candidates,
            network_policy,
            request.active_route,
        );
        let probes: Vec<DiagnosticProbe> = probe_plan
            .active_probes
            .iter()
            .filter(|route| requires_prior_proof(**route))
            .filter_map(|route| {
                let candidate = request
                    .candidates
                    .iter()
                    .find(|candidate| candidate.route == *route)?;
                store.usable_record(
                    candidate.route,
                    candidate.transport,
                    candidate.direction,
                    request.peer,
                )?;
                if self.proofs.status(
                    &self.link,
                    candidate.route,
                    candidate.transport,
                    candidate.direction,
                    request.peer,
                ) == ProofStatus::Valid
                {
                    return None;
                }
                Some(DiagnosticProbe {
                    route: *route,
                    transport: candidate.transport,
                    expected_interface: expected_interface(*route, candidate.on_vpn_interface),
                    purpose: "first_time_internet_preservation_diagnostic",
                })
            })
            .collect();

        let mut notes = probe_plan.notes;
        notes.push("explicit_first_time_diagnostic_session");
        notes.push("automatic_mode_never_runs_diagnostics_or_records_proofs");
        notes.push("offline_plan_only_no_live_network_change");

        Ok(DiagnosticPlan {
            session_id: session.session_id.clone(),
            peer_scope: session.peer.clone(),
            scope: session.scope.clone(),
            explicit_user_consent: session.explicit_user_consent,
            routes_requiring_proof,
            probes,
            network_changes: probe_plan.network_changes,
            notes,
        })
    }

    /// Confirm an explicit first-time diagnostic session and record a prior
    /// proof. Requires independently confirmed capability evidence, all
    /// preservation checks passing for both devices, and the session scope to
    /// match the current link configuration.
    #[allow(clippy::too_many_arguments)]
    pub fn confirm_first_time_diagnostic(
        &mut self,
        session: &DiagnosticSession,
        candidate: &RouteCandidate,
        store: &CapabilityStore,
        network_policy: &NetworkPolicy,
        evidence: &RoutePreservationEvidence,
        now_s: f64,
    ) -> Result<PriorProof, DiagnosticError> {
        self.validate_session(session)?;
        if !now_s.is_finite() || now_s < session.started_at_s {
            return Err(DiagnosticError::InvalidTimestamp);
        }
        if !requires_prior_proof(candidate.route) {
            return Err(DiagnosticError::RouteDoesNotRequireProof);
        }
        if candidate.route != evidence.route || candidate.transport != evidence.transport {
            return Err(DiagnosticError::EvidenceMismatch);
        }
        let eligibility = evaluate_candidate(candidate, network_policy);
        if !eligibility.is_eligible() {
            return Err(DiagnosticError::RouteNotEligible(eligibility));
        }
        let record = store
            .usable_record(
                candidate.route,
                candidate.transport,
                candidate.direction,
                session.peer.as_deref(),
            )
            .ok_or(DiagnosticError::UnverifiedCapabilityEvidence)?;
        if record.state != CapabilityState::IndependentlyConfirmed {
            return Err(DiagnosticError::RouteNotIndependentlyConfirmed(
                record.state,
            ));
        }
        if candidate.state != CapabilityState::IndependentlyConfirmed {
            return Err(DiagnosticError::RouteNotIndependentlyConfirmed(
                candidate.state,
            ));
        }
        let preservation = check_route_preservation(candidate, evidence);
        if !preservation.is_empty() {
            return Err(DiagnosticError::PreservationBlocked(preservation));
        }
        let proof = PriorProof {
            scope: self.link.clone(),
            peer_scope: session.peer.clone(),
            route: candidate.route,
            transport: candidate.transport,
            direction: candidate.direction,
            session_id: session.session_id.clone(),
            issued_at_s: now_s,
        };
        self.proofs.insert(proof.clone());
        Ok(proof)
    }
}

/// Production eligible-route ranking entry point.
///
/// This applies the Internet Preservation Policy before ranking by estimated
/// verified completion. The planner's `order_by_earliest_finish` is a raw
/// finish-time sorter only, not a security or eligibility gate.
pub fn rank_eligible_routes(
    policy: &InternetPreservationPolicy,
    request: &PreservationRequest<'_>,
    store: &CapabilityStore,
    network_policy: &NetworkPolicy,
) -> PreservationDecision {
    policy.rank_eligible_routes(request, store, network_policy)
}

/// Check all preservation rules for one route candidate and its evidence.
/// Returns every failed/unknown reason; an empty vector means the route is safe.
pub fn check_route_preservation(
    candidate: &RouteCandidate,
    evidence: &RoutePreservationEvidence,
) -> Vec<PreservationBlockReason> {
    let mut reasons = Vec::new();
    if candidate.route != evidence.route || candidate.transport != evidence.transport {
        reasons.push(PreservationBlockReason::EvidenceMismatch);
    }
    if requires_direct_confirmation(candidate.route)
        && evidence.windows_association != WindowsAssociationState::Available
    {
        reasons.push(PreservationBlockReason::WindowsAssociationUnavailable {
            state: evidence.windows_association,
        });
    }
    let expected = expected_interface(candidate.route, candidate.on_vpn_interface);

    for (device, device_evidence) in [
        (Device::Local, &evidence.local),
        (Device::Peer, &evidence.peer),
    ] {
        check_outcome(
            device_evidence.original_sta_retained,
            device,
            PreservationCheck::OriginalSta,
            PreservationBlockReason::OriginalStaNotRetained { device },
            &mut reasons,
        );
        check_outcome(
            device_evidence.internet_default_route_preserved,
            device,
            PreservationCheck::InternetDefaultRoute,
            PreservationBlockReason::InternetDefaultRouteNotPreserved { device },
            &mut reasons,
        );
        check_outcome(
            device_evidence.vpn_preserved,
            device,
            PreservationCheck::Vpn,
            PreservationBlockReason::VpnNotPreserved { device },
            &mut reasons,
        );
        check_outcome(
            device_evidence.dns_preserved,
            device,
            PreservationCheck::Dns,
            PreservationBlockReason::DnsNotPreserved { device },
            &mut reasons,
        );

        if device_evidence.socket_bindings.is_empty() {
            reasons.push(PreservationBlockReason::SocketBindingMissing { device });
        }
        for binding in &device_evidence.socket_bindings {
            if binding.socket.trim().is_empty() || !binding.verified {
                reasons.push(PreservationBlockReason::SocketBindingUnverified {
                    device,
                    socket: binding.socket.clone(),
                });
                continue;
            }
            if binding.actual_interface == InterfaceKind::Unknown
                || binding.expected_interface != expected
                || binding.actual_interface != expected
            {
                reasons.push(PreservationBlockReason::SocketBindingMismatch {
                    device,
                    socket: binding.socket.clone(),
                    expected,
                    actual: binding.actual_interface,
                });
            }
        }
    }

    let mobile_binding = evidence
        .local
        .socket_bindings
        .iter()
        .chain(evidence.peer.socket_bindings.iter())
        .any(|binding| binding.actual_interface == InterfaceKind::MobileCellular);
    let mobile_in_use = evidence.mobile.fallback_active || mobile_binding;
    // Approval and budget never make cellular fallback eligible in this phase.
    if mobile_in_use {
        reasons.push(PreservationBlockReason::MobileFallbackUsed);
    }
    match evidence.mobile.used_bytes {
        None => reasons.push(PreservationBlockReason::MobileUsageUnknown),
        Some(0) => {}
        Some(used_bytes) => {
            if evidence.mobile.usage_attribution != MobileUsageAttribution::Unrelated {
                reasons.push(PreservationBlockReason::MobileUsageInconclusive { used_bytes });
            }
        }
    }

    reasons
}

fn check_outcome(
    outcome: CheckOutcome,
    device: Device,
    check: PreservationCheck,
    failure: PreservationBlockReason,
    reasons: &mut Vec<PreservationBlockReason>,
) {
    match outcome {
        CheckOutcome::Pass => {}
        CheckOutcome::Fail => reasons.push(failure),
        CheckOutcome::Unknown => {
            reasons.push(PreservationBlockReason::UnknownPreservationData { device, check });
        }
    }
}

fn estimate_route(
    work: &TransferWork,
    candidate: &RouteCandidate,
    record: &CapabilityRecord,
    handoff_cost_s: f64,
) -> Result<(Estimate, RouteStats), PlannerError> {
    let prior = conservative_prior(candidate.route, candidate.transport, candidate.direction);
    let setup_s = record.setup_median_s().unwrap_or(prior.setup_s);
    let goodput_bps = record
        .sustained_goodput_bps
        .ok_or(PlannerError::InvalidRate("sustained_goodput_bps"))?;
    let cost = RouteCost {
        route: candidate.route,
        transport: candidate.transport,
        remaining_route_setup_s: setup_s,
        wire_goodput_bps: goodput_bps,
        handoff_cost_s,
        basis: EstimateBasis::MeasuredEndToEnd,
    };
    let estimate = estimate_finish(work, &cost)?;
    let stats = RouteStats::Measured {
        setup_s,
        goodput_bps,
        failure_rate: record.failure_rate().unwrap_or(0.0),
        samples: record.attempt_count as usize,
    };
    Ok((estimate, stats))
}
