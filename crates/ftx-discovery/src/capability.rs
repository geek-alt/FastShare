//! Capability records, route eligibility and probe planning (M2).
//!
//! Everything here is local, offline state. A capability record separates
//! "unsupported/denied" facts from "requested", "temporarily unavailable" and
//! verified evidence (`measured` / `independently confirmed`). Stale
//! observations are invalidated after network or driver changes, peer
//! associations are local and revocable, and eligibility preserves VPN,
//! permission and explicit-consent rules (never bypassing them).

use std::collections::{BTreeMap, BTreeSet};

use crate::{DiscoveredService, Transport};

/// Upper bound for preflight of non-disruptive routes for a paired peer.
pub const MAX_NON_DISRUPTIVE_PREFLIGHT: usize = 2;
/// At most one speculative preconnect, and only when the user enabled it.
pub const MAX_PRECONNECT_ROUTES: usize = 1;
/// Upper bound for diagnostic active probes.
pub const MAX_DIAGNOSTIC_PROBES: usize = 4;
/// Minimum job size for which a large approved job may justify active probes.
pub const ACTIVE_PROBE_MIN_JOB_BYTES: u64 = 128 * 1024 * 1024;
/// Minimum predicted saving fraction required for active probes on a large job.
pub const ACTIVE_PROBE_MIN_PAYOFF_FRACTION: f64 = 0.15;

/// Connectivity route classes from §05.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RouteClass {
    ExistingLan,
    Tdls,
    WifiDirect,
    Hotspot,
    DirectQuic,
    Relay,
    Usb,
}

impl RouteClass {
    pub const ALL: [RouteClass; 7] = [
        RouteClass::ExistingLan,
        RouteClass::Tdls,
        RouteClass::WifiDirect,
        RouteClass::Hotspot,
        RouteClass::DirectQuic,
        RouteClass::Relay,
        RouteClass::Usb,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExistingLan => "existing_lan",
            Self::Tdls => "tdls",
            Self::WifiDirect => "wifi_direct",
            Self::Hotspot => "local_hotspot",
            Self::DirectQuic => "direct_quic",
            Self::Relay => "relay",
            Self::Usb => "usb_networking",
        }
    }

    /// Local-network routes are subject to local-network permission rules.
    pub fn is_local_network(self) -> bool {
        !matches!(self, Self::Relay)
    }

    /// Routes that change system networking or trigger platform pairing prompts.
    pub fn changes_system_network(self) -> bool {
        matches!(self, Self::WifiDirect | Self::Hotspot)
    }

    /// Non-disruptive routes can be preflighted without changing networks.
    pub fn is_non_disruptive(self) -> bool {
        !self.changes_system_network()
    }

    /// External/relayed route that is only ever used with explicit opt-in.
    pub fn is_external_or_relayed(self) -> bool {
        matches!(self, Self::Relay)
    }

    /// TDLS optimizes an existing LAN beneath the application.
    pub fn is_lan_mode(self) -> bool {
        matches!(self, Self::Tdls)
    }
}

/// Transfer direction; histories and observations are kept separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Direction {
    Send,
    Receive,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Send => "send",
            Self::Receive => "receive",
        }
    }
}

/// Capability evidence states from §05.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CapabilityState {
    /// Platform/hardware/peer does not support this route.
    Unsupported,
    /// The user or platform denied the permission.
    Denied,
    /// Not currently available (or observation invalidated); may be retried later.
    TemporarilyUnavailable,
    /// A probe was requested but has not produced a verified route.
    Requested,
    /// Locally measured route.
    Measured,
    /// Route independently confirmed (for example verified over the wire).
    IndependentlyConfirmed,
}

impl CapabilityState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Denied => "denied",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::Requested => "requested",
            Self::Measured => "measured",
            Self::IndependentlyConfirmed => "independently_confirmed",
        }
    }

    /// Only measured/confirmed observations may carry traffic.
    pub fn can_carry_traffic(self) -> bool {
        matches!(self, Self::Measured | Self::IndependentlyConfirmed)
    }

    /// Terminal negative capability results (never zero-speed runs).
    pub fn is_negative(self) -> bool {
        matches!(self, Self::Unsupported | Self::Denied)
    }

    pub fn is_evidence(self) -> bool {
        self.can_carry_traffic()
    }

    pub fn evidence_rank(self) -> u8 {
        match self {
            Self::IndependentlyConfirmed => 3,
            Self::Measured => 2,
            Self::Requested => 1,
            _ => 0,
        }
    }
}

/// Environment stamp used to detect stale observations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EnvironmentStamp {
    pub platform_build: String,
    pub adapter_revision: String,
    pub driver_revision: String,
    pub network_generation: u64,
}

impl EnvironmentStamp {
    pub fn new(
        platform_build: impl Into<String>,
        adapter_revision: impl Into<String>,
        driver_revision: impl Into<String>,
        network_generation: u64,
    ) -> Self {
        Self {
            platform_build: platform_build.into(),
            adapter_revision: adapter_revision.into(),
            driver_revision: driver_revision.into(),
            network_generation,
        }
    }
}

/// Kind of environment change since the last observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvChange {
    None,
    NetworkOnly,
    DriverOrPlatform,
}

/// Classify how two environment stamps differ.
pub fn classify_env_change(old: &EnvironmentStamp, new: &EnvironmentStamp) -> EnvChange {
    if old.platform_build != new.platform_build
        || old.adapter_revision != new.adapter_revision
        || old.driver_revision != new.driver_revision
    {
        EnvChange::DriverOrPlatform
    } else if old.network_generation != new.network_generation {
        EnvChange::NetworkOnly
    } else {
        EnvChange::None
    }
}

/// Errors returned by the capability store.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum CapabilityError {
    #[error("record environment stamp is stale for {0:?}")]
    StaleEnvironment(RouteClass),
    #[error("invalid capability measurement: {0}")]
    InvalidMeasurement(&'static str),
}

/// Key identifying an observed local route.
pub type CapabilityKey = (RouteClass, Transport, Direction);

/// Stored capability observation and evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityRecord {
    pub route: RouteClass,
    pub transport: Transport,
    pub direction: Direction,
    pub state: CapabilityState,
    pub platform_build: String,
    pub adapter_revision: String,
    pub driver_revision: String,
    pub network_generation: u64,
    /// Concurrency test result, or `None` when not tested / unavailable.
    pub concurrency_result: Option<bool>,
    /// Recent setup-time samples in seconds.
    pub setup_samples_s: Vec<f64>,
    /// Sustained end-to-end goodput in bytes per second.
    pub sustained_goodput_bps: Option<f64>,
    pub failure_count: u32,
    pub attempt_count: u32,
    /// Monotonic time of the last verified observation.
    pub last_verified_s: Option<f64>,
    /// Local peer association; `None` means the observation is not peer-scoped.
    pub peer_scope: Option<String>,
    /// TDLS only: OS exposes a distinct endpoint. Throughput is never added to LAN.
    pub endpoint_distinct: bool,
}

impl CapabilityRecord {
    /// Start a record in a non-evidence state (Requested, Denied, Unsupported...).
    pub fn new(
        env: &EnvironmentStamp,
        route: RouteClass,
        transport: Transport,
        direction: Direction,
        state: CapabilityState,
    ) -> Self {
        Self {
            route,
            transport,
            direction,
            state,
            platform_build: env.platform_build.clone(),
            adapter_revision: env.adapter_revision.clone(),
            driver_revision: env.driver_revision.clone(),
            network_generation: env.network_generation,
            concurrency_result: None,
            setup_samples_s: Vec::new(),
            sustained_goodput_bps: None,
            failure_count: 0,
            attempt_count: 0,
            last_verified_s: None,
            peer_scope: None,
            endpoint_distinct: false,
        }
    }

    /// Build a measured / independently confirmed record with validated evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn measured(
        env: &EnvironmentStamp,
        route: RouteClass,
        transport: Transport,
        direction: Direction,
        state: CapabilityState,
        peer_scope: Option<&str>,
        setup_samples_s: Vec<f64>,
        sustained_goodput_bps: f64,
        concurrency_result: Option<bool>,
        failure_count: u32,
        attempt_count: u32,
        last_verified_s: f64,
    ) -> Result<Self, CapabilityError> {
        if !state.is_evidence() {
            return Err(CapabilityError::InvalidMeasurement(
                "measured record needs measured or independently_confirmed state",
            ));
        }
        if !sustained_goodput_bps.is_finite() || sustained_goodput_bps <= 0.0 {
            return Err(CapabilityError::InvalidMeasurement(
                "sustained goodput must be finite and positive",
            ));
        }
        if setup_samples_s
            .iter()
            .any(|sample| !sample.is_finite() || *sample < 0.0)
        {
            return Err(CapabilityError::InvalidMeasurement(
                "setup samples must be finite and non-negative",
            ));
        }
        if !last_verified_s.is_finite() || last_verified_s < 0.0 {
            return Err(CapabilityError::InvalidMeasurement(
                "last verified time must be finite and non-negative",
            ));
        }
        if failure_count > attempt_count || attempt_count == 0 {
            return Err(CapabilityError::InvalidMeasurement(
                "attempt count must be positive and at least the failure count",
            ));
        }
        let mut record = Self::new(env, route, transport, direction, state);
        record.peer_scope = peer_scope.map(str::to_string);
        record.setup_samples_s = setup_samples_s;
        record.sustained_goodput_bps = Some(sustained_goodput_bps);
        record.concurrency_result = concurrency_result;
        record.failure_count = failure_count;
        record.attempt_count = attempt_count;
        record.last_verified_s = Some(last_verified_s);
        Ok(record)
    }

    pub fn key(&self) -> CapabilityKey {
        (self.route, self.transport, self.direction)
    }

    pub fn is_fresh_for(&self, env: &EnvironmentStamp) -> bool {
        self.platform_build == env.platform_build
            && self.adapter_revision == env.adapter_revision
            && self.driver_revision == env.driver_revision
            && self.network_generation == env.network_generation
    }

    /// Median setup time over recorded samples.
    pub fn setup_median_s(&self) -> Option<f64> {
        median_of(&self.setup_samples_s)
    }

    /// Nearest-rank p95 setup time over recorded samples.
    pub fn setup_p95_s(&self) -> Option<f64> {
        percentile_nearest_rank(&self.setup_samples_s, 0.95)
    }

    /// Empirical failure rate, or `None` when no attempt was recorded.
    pub fn failure_rate(&self) -> Option<f64> {
        if self.attempt_count == 0 {
            None
        } else {
            Some(self.failure_count as f64 / self.attempt_count as f64)
        }
    }

    fn invalidate_measurements(&mut self) {
        self.concurrency_result = None;
        self.setup_samples_s.clear();
        self.sustained_goodput_bps = None;
        self.failure_count = 0;
        self.attempt_count = 0;
        self.last_verified_s = None;
        self.endpoint_distinct = false;
    }
}

fn median_of(samples: &[f64]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        Some((sorted[middle - 1] + sorted[middle]) / 2.0)
    } else {
        Some(sorted[middle])
    }
}

/// Nearest-rank percentile over unsorted samples.
pub fn percentile_nearest_rank(samples: &[f64], percentile: f64) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (percentile.clamp(0.0, 1.0) * sorted.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    Some(sorted[index])
}

/// Local capability store. Peer associations are stored separately and can be
/// revoked without touching global measurements; peer-scoped records are removed.
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityStore {
    env: EnvironmentStamp,
    records: BTreeMap<CapabilityKey, CapabilityRecord>,
    peer_grants: BTreeMap<String, BTreeSet<RouteClass>>,
}

impl CapabilityStore {
    pub fn new(env: EnvironmentStamp) -> Self {
        Self {
            env,
            records: BTreeMap::new(),
            peer_grants: BTreeMap::new(),
        }
    }

    pub fn env(&self) -> &EnvironmentStamp {
        &self.env
    }

    /// Record a new environment stamp and invalidate stale observations.
    ///
    /// * Network change: measured/confirmed evidence becomes
    ///   `TemporarilyUnavailable` and its numbers are cleared. Platform facts
    ///   (`Unsupported`/`Denied`) and pending `Requested` entries survive.
    /// * Driver/platform/adapter change: everything except pending requests is
    ///   invalidated and must be re-checked.
    pub fn observe_env(&mut self, new_env: EnvironmentStamp) -> Vec<CapabilityKey> {
        let change = classify_env_change(&self.env, &new_env);
        let mut invalidated = Vec::new();
        match change {
            EnvChange::None => {}
            EnvChange::NetworkOnly => {
                for (key, record) in self.records.iter_mut() {
                    if record.state.is_evidence() {
                        record.invalidate_measurements();
                        record.state = CapabilityState::TemporarilyUnavailable;
                        record.platform_build = new_env.platform_build.clone();
                        record.adapter_revision = new_env.adapter_revision.clone();
                        record.driver_revision = new_env.driver_revision.clone();
                        record.network_generation = new_env.network_generation;
                        invalidated.push(*key);
                    }
                }
            }
            EnvChange::DriverOrPlatform => {
                for (key, record) in self.records.iter_mut() {
                    if record.state != CapabilityState::Requested {
                        record.invalidate_measurements();
                        record.state = CapabilityState::TemporarilyUnavailable;
                        record.platform_build = new_env.platform_build.clone();
                        record.adapter_revision = new_env.adapter_revision.clone();
                        record.driver_revision = new_env.driver_revision.clone();
                        record.network_generation = new_env.network_generation;
                        invalidated.push(*key);
                    }
                }
            }
        }
        self.env = new_env;
        invalidated
    }

    /// Insert or replace a measured/confirmed/knowledge record stamped with the
    /// store's current environment.
    pub fn record_observation(
        &mut self,
        mut record: CapabilityRecord,
    ) -> Result<(), CapabilityError> {
        if !record.is_fresh_for(&self.env) {
            return Err(CapabilityError::StaleEnvironment(record.route));
        }
        if record.state.is_evidence() {
            let Some(goodput) = record.sustained_goodput_bps else {
                return Err(CapabilityError::InvalidMeasurement(
                    "evidence requires sustained goodput",
                ));
            };
            if !goodput.is_finite() || goodput <= 0.0 {
                return Err(CapabilityError::InvalidMeasurement(
                    "sustained goodput must be finite and positive",
                ));
            }
            if record.attempt_count == 0 || record.failure_count > record.attempt_count {
                return Err(CapabilityError::InvalidMeasurement(
                    "evidence requires valid attempt counters",
                ));
            }
            if record.last_verified_s.is_none() {
                return Err(CapabilityError::InvalidMeasurement(
                    "evidence requires last_verified_s",
                ));
            }
            if record.setup_samples_s.len() > 32 {
                let excess = record.setup_samples_s.len() - 32;
                record.setup_samples_s.drain(0..excess);
            }
        }
        self.records.insert(record.key(), record);
        Ok(())
    }

    /// Record a non-evidence state (Unsupported, Denied, TemporarilyUnavailable,
    /// Requested). Evidence states must go through `record_observation`.
    pub fn set_state(
        &mut self,
        key: CapabilityKey,
        state: CapabilityState,
    ) -> Result<(), CapabilityError> {
        if state.is_evidence() {
            return Err(CapabilityError::InvalidMeasurement(
                "use record_observation for measured states",
            ));
        }
        let record = self
            .records
            .entry(key)
            .or_insert_with(|| CapabilityRecord::new(&self.env, key.0, key.1, key.2, state));
        record.invalidate_measurements();
        record.state = state;
        record.platform_build = self.env.platform_build.clone();
        record.adapter_revision = self.env.adapter_revision.clone();
        record.driver_revision = self.env.driver_revision.clone();
        record.network_generation = self.env.network_generation;
        Ok(())
    }

    pub fn get(&self, key: CapabilityKey) -> Option<&CapabilityRecord> {
        self.records.get(&key)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> impl Iterator<Item = &CapabilityRecord> {
        self.records.values()
    }

    /// Locally grant a paired peer permission to use a route.
    pub fn grant_peer_route(&mut self, peer: &str, route: RouteClass) {
        self.peer_grants
            .entry(peer.to_string())
            .or_default()
            .insert(route);
    }

    pub fn peer_route_granted(&self, peer: &str, route: RouteClass) -> bool {
        self.peer_grants
            .get(peer)
            .map(|routes| routes.contains(&route))
            .unwrap_or(false)
    }

    /// Revoke all local associations for a peer and delete its scoped records.
    pub fn revoke_peer(&mut self, peer: &str) -> usize {
        let grants = self
            .peer_grants
            .remove(peer)
            .map(|set| set.len())
            .unwrap_or(0);
        let before = self.records.len();
        self.records
            .retain(|_, record| record.peer_scope.as_deref() != Some(peer));
        grants + (before - self.records.len())
    }

    /// Return the verified evidence record usable for this peer, if any.
    ///
    /// This applies the same fail-closed checks as [`Self::is_route_usable`]:
    /// peer grant, peer-scoped record preference, environment freshness,
    /// evidence state and positive finite goodput.
    pub fn usable_record(
        &self,
        route: RouteClass,
        transport: Transport,
        direction: Direction,
        peer: Option<&str>,
    ) -> Option<&CapabilityRecord> {
        if let Some(peer) = peer {
            if let Some(granted) = self.peer_grants.get(peer) {
                if !granted.contains(&route) {
                    return None;
                }
            }
        }
        let peer_record = peer.and_then(|p| {
            self.records.values().find(|record| {
                record.route == route
                    && record.transport == transport
                    && record.direction == direction
                    && record.peer_scope.as_deref() == Some(p)
            })
        });
        let record = peer_record.or_else(|| {
            self.records.values().find(|record| {
                record.route == route
                    && record.transport == transport
                    && record.direction == direction
                    && record.peer_scope.is_none()
            })
        })?;
        let goodput_ok = record
            .sustained_goodput_bps
            .map(|bps| bps.is_finite() && bps > 0.0)
            .unwrap_or(false);
        if record.is_fresh_for(&self.env) && record.state.can_carry_traffic() && goodput_ok {
            Some(record)
        } else {
            None
        }
    }

    /// Whether the store holds verified evidence usable for this peer (if any).
    pub fn is_route_usable(
        &self,
        route: RouteClass,
        transport: Transport,
        direction: Direction,
        peer: Option<&str>,
    ) -> bool {
        self.usable_record(route, transport, direction, peer)
            .is_some()
    }
}

/// Local-network permission state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalNetworkPermission {
    Granted,
    Required,
    Revoked,
}

/// Local policy inputs. Defaults are conservative: no VPN bypass, no relay
/// without explicit opt-in, no network-change approval, no preconnect.
#[derive(Debug, Clone, PartialEq)]
pub struct NetworkPolicy {
    pub vpn_active: bool,
    /// User requested VPN-only routing.
    pub vpn_only: bool,
    /// Platform VPN lockdown is active.
    pub vpn_lockdown: bool,
    pub local_network_permission: LocalNetworkPermission,
    pub local_network_isolated: bool,
    pub udp_blocked: bool,
    /// Explicit remote-transfer opt-in (never enabled silently).
    pub relay_opt_in: bool,
    pub relay_reachable: bool,
    /// User approved a network-changing route or its platform prompt.
    pub network_change_approved: bool,
    /// User enabled preconnect for paired peers.
    pub preconnect_enabled: bool,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            vpn_active: false,
            vpn_only: false,
            vpn_lockdown: false,
            local_network_permission: LocalNetworkPermission::Granted,
            local_network_isolated: false,
            udp_blocked: false,
            relay_opt_in: false,
            relay_reachable: false,
            network_change_approved: false,
            preconnect_enabled: false,
        }
    }
}

/// A route candidate with the facts needed for a fail-closed eligibility check.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteCandidate {
    pub route: RouteClass,
    pub transport: Transport,
    pub direction: Direction,
    pub state: CapabilityState,
    /// Candidate address/interface is bound to the VPN.
    pub on_vpn_interface: bool,
    /// Relay reachability in normal (non-VPN-only) mode.
    pub relay_reachable: bool,
    /// Relay reachability through the VPN tunnel (VPN-only mode).
    pub relay_reachable_through_vpn: bool,
    pub measured_goodput_bps: Option<f64>,
    /// Peer association has not been revoked.
    pub peer_scope_ok: bool,
    /// TDLS prerequisites; ignored for other routes.
    pub tdls_peer_support: bool,
    pub tdls_ap_support: bool,
    pub tdls_driver_support: bool,
}

impl RouteCandidate {
    pub fn new(
        route: RouteClass,
        transport: Transport,
        direction: Direction,
        state: CapabilityState,
    ) -> Self {
        Self {
            route,
            transport,
            direction,
            state,
            on_vpn_interface: false,
            relay_reachable: false,
            relay_reachable_through_vpn: false,
            measured_goodput_bps: None,
            peer_scope_ok: true,
            tdls_peer_support: true,
            tdls_ap_support: true,
            tdls_driver_support: true,
        }
    }

    pub fn with_goodput(mut self, bps: f64) -> Self {
        self.measured_goodput_bps = Some(bps);
        self
    }

    pub fn on_vpn(mut self) -> Self {
        self.on_vpn_interface = true;
        self
    }

    pub fn with_relay(mut self, reachable: bool, through_vpn: bool) -> Self {
        self.relay_reachable = reachable;
        self.relay_reachable_through_vpn = through_vpn;
        self
    }

    pub fn with_peer_scope(mut self, ok: bool) -> Self {
        self.peer_scope_ok = ok;
        self
    }

    pub fn with_tdls_support(mut self, peer: bool, ap: bool, driver: bool) -> Self {
        self.tdls_peer_support = peer;
        self.tdls_ap_support = ap;
        self.tdls_driver_support = driver;
        self
    }
}

/// Machine-readable eligibility reasons, matching §03 failure categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EligibilityReason {
    Eligible,
    PeerAssociationRevoked,
    RouteUnsupported,
    RouteDenied,
    RouteTemporarilyUnavailable,
    RouteNotMeasured,
    LocalNetworkPermissionRequired,
    LocalNetworkPermissionRevoked,
    LocalNetworkIsolated,
    VpnPolicyBlocked,
    VpnRouteUnavailable,
    UdpBlocked,
    RelayNotOptedIn,
    RelayUnreachable,
    NetworkChangeNotApproved,
    TdlsPrerequisitesNotMet,
}

impl EligibilityReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eligible => "OK",
            Self::PeerAssociationRevoked => "PEER_ASSOCIATION_REVOKED",
            Self::RouteUnsupported => "ROUTE_UNSUPPORTED",
            Self::RouteDenied => "ROUTE_DENIED",
            Self::RouteTemporarilyUnavailable => "ROUTE_TEMPORARILY_UNAVAILABLE",
            Self::RouteNotMeasured => "ROUTE_NOT_MEASURED",
            Self::LocalNetworkPermissionRequired => "LOCAL_NETWORK_PERMISSION_REQUIRED",
            Self::LocalNetworkPermissionRevoked => "LOCAL_NETWORK_PERMISSION_REVOKED",
            Self::LocalNetworkIsolated => "LOCAL_NETWORK_ISOLATED",
            Self::VpnPolicyBlocked => "VPN_POLICY_BLOCKED",
            Self::VpnRouteUnavailable => "VPN_ROUTE_UNAVAILABLE",
            Self::UdpBlocked => "UDP_BLOCKED",
            Self::RelayNotOptedIn => "RELAY_NOT_OPT_IN",
            Self::RelayUnreachable => "RELAY_UNREACHABLE",
            Self::NetworkChangeNotApproved => "NETWORK_CHANGE_NOT_APPROVED",
            Self::TdlsPrerequisitesNotMet => "TDLS_PREREQUISITES_NOT_MET",
        }
    }

    pub fn is_eligible(self) -> bool {
        self == Self::Eligible
    }
}

/// Fail-closed eligibility check for one route candidate.
pub fn evaluate_candidate(candidate: &RouteCandidate, policy: &NetworkPolicy) -> EligibilityReason {
    if !candidate.peer_scope_ok {
        return EligibilityReason::PeerAssociationRevoked;
    }

    // VPN-only / lockdown never falls back to a non-VPN path.
    if policy.vpn_only || policy.vpn_lockdown {
        if candidate.route == RouteClass::Relay {
            if !candidate.on_vpn_interface {
                return EligibilityReason::VpnPolicyBlocked;
            }
            if !candidate.relay_reachable_through_vpn {
                return EligibilityReason::VpnRouteUnavailable;
            }
        } else if !candidate.on_vpn_interface {
            return EligibilityReason::VpnPolicyBlocked;
        }
    }

    if candidate.route.is_local_network() {
        match policy.local_network_permission {
            LocalNetworkPermission::Granted => {}
            LocalNetworkPermission::Required => {
                return EligibilityReason::LocalNetworkPermissionRequired;
            }
            LocalNetworkPermission::Revoked => {
                return EligibilityReason::LocalNetworkPermissionRevoked;
            }
        }
        if policy.local_network_isolated {
            return EligibilityReason::LocalNetworkIsolated;
        }
    }

    match candidate.route {
        RouteClass::WifiDirect | RouteClass::Hotspot => {
            if !policy.network_change_approved {
                return EligibilityReason::NetworkChangeNotApproved;
            }
        }
        RouteClass::DirectQuic => {
            if policy.udp_blocked {
                return EligibilityReason::UdpBlocked;
            }
        }
        RouteClass::Relay => {
            if !policy.relay_opt_in {
                return EligibilityReason::RelayNotOptedIn;
            }
            if !policy.vpn_only && !policy.vpn_lockdown && !candidate.relay_reachable {
                return EligibilityReason::RelayUnreachable;
            }
        }
        RouteClass::Tdls => {
            if !(candidate.tdls_peer_support
                && candidate.tdls_ap_support
                && candidate.tdls_driver_support)
            {
                return EligibilityReason::TdlsPrerequisitesNotMet;
            }
        }
        RouteClass::ExistingLan | RouteClass::Usb => {}
    }

    match candidate.state {
        CapabilityState::Unsupported => return EligibilityReason::RouteUnsupported,
        CapabilityState::Denied => return EligibilityReason::RouteDenied,
        CapabilityState::TemporarilyUnavailable => {
            return EligibilityReason::RouteTemporarilyUnavailable
        }
        CapabilityState::Requested => return EligibilityReason::RouteNotMeasured,
        CapabilityState::Measured | CapabilityState::IndependentlyConfirmed => {
            let goodput_ok = candidate
                .measured_goodput_bps
                .map(|bps| bps.is_finite() && bps > 0.0)
                .unwrap_or(false);
            if !goodput_ok {
                return EligibilityReason::RouteNotMeasured;
            }
        }
    }

    EligibilityReason::Eligible
}

/// Route ordering preference for safe first-contact ordering (not a finish estimate).
pub fn route_priority(route: RouteClass) -> u8 {
    match route {
        RouteClass::ExistingLan => 0,
        RouteClass::Tdls => 1,
        RouteClass::DirectQuic => 2,
        RouteClass::Usb => 3,
        RouteClass::WifiDirect => 4,
        RouteClass::Hotspot => 5,
        RouteClass::Relay => 6,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedCandidate {
    pub route: RouteClass,
    pub transport: Transport,
    pub reason: EligibilityReason,
}

/// Result of filtering candidates through local policy.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteSelection {
    pub eligible: Vec<RouteCandidate>,
    pub blocked: Vec<BlockedCandidate>,
    /// Overall failure category when nothing is eligible
    /// (`VPN_ROUTE_UNAVAILABLE`/`VPN_POLICY_BLOCKED` under VPN-only).
    pub overall_failure: Option<EligibilityReason>,
}

/// Filter and order candidates. Verified routes are ordered LAN-first, relay last.
pub fn select_routes(candidates: &[RouteCandidate], policy: &NetworkPolicy) -> RouteSelection {
    let mut eligible = Vec::new();
    let mut blocked = Vec::new();
    for candidate in candidates {
        let reason = evaluate_candidate(candidate, policy);
        if reason.is_eligible() {
            eligible.push(candidate.clone());
        } else {
            blocked.push(BlockedCandidate {
                route: candidate.route,
                transport: candidate.transport,
                reason,
            });
        }
    }
    eligible.sort_by(|a, b| {
        route_priority(a.route)
            .cmp(&route_priority(b.route))
            .then_with(|| b.state.evidence_rank().cmp(&a.state.evidence_rank()))
    });
    let overall_failure = if !eligible.is_empty() {
        None
    } else if policy.vpn_only || policy.vpn_lockdown {
        let any_vpn = candidates
            .iter()
            .any(|candidate| candidate.on_vpn_interface);
        Some(if any_vpn {
            EligibilityReason::VpnRouteUnavailable
        } else {
            EligibilityReason::VpnPolicyBlocked
        })
    } else {
        blocked.first().map(|candidate| candidate.reason)
    };
    RouteSelection {
        eligible,
        blocked,
        overall_failure,
    }
}

/// TDLS optimizes an existing LAN route. Its rate is never added to the LAN rate;
/// the best single LAN-mode rate is used. Invalid rates are ignored.
pub fn effective_lan_mode_goodput(lan_bps: Option<f64>, tdls_bps: Option<f64>) -> Option<f64> {
    lan_bps
        .into_iter()
        .chain(tdls_bps)
        .filter(|bps| bps.is_finite() && *bps > 0.0)
        .fold(None, |best: Option<f64>, bps| {
            Some(match best {
                Some(current) if current >= bps => current,
                _ => bps,
            })
        })
}

/// Windows Mobile Hotspot and a Wi-Fi Direct group-owner session can be mutually
/// exclusive; they must never be planned concurrently.
pub fn routes_mutually_exclusive(a: RouteClass, b: RouteClass) -> bool {
    matches!(
        (a, b),
        (RouteClass::Hotspot, RouteClass::WifiDirect)
            | (RouteClass::WifiDirect, RouteClass::Hotspot)
    )
}

/// Why a probe plan is being requested.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ProbePurpose {
    PickerOpened {
        peer_paired: bool,
    },
    Diagnostics,
    LargeApprovedJob {
        approved: bool,
        job_bytes: u64,
        predicted_saving_fraction: f64,
    },
}

/// Advisory first-contact / probe plan. Plans never change networks or trigger
/// platform pairing prompts; `network_changes` is always empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbePlan {
    pub purpose: &'static str,
    pub preflight_routes: Vec<RouteClass>,
    pub preconnect_routes: Vec<RouteClass>,
    pub active_probes: Vec<RouteClass>,
    pub network_changes: Vec<RouteClass>,
    pub notes: Vec<&'static str>,
}

/// Plan bounded preflight, preconnect and active probes for a first-contact or
/// diagnostic situation.
pub fn plan_probes(
    purpose: ProbePurpose,
    candidates: &[RouteCandidate],
    policy: &NetworkPolicy,
    active_route: Option<RouteClass>,
) -> ProbePlan {
    let selection = select_routes(candidates, policy);
    let usable: Vec<&RouteCandidate> = selection
        .eligible
        .iter()
        .filter(|candidate| {
            active_route
                .map(|active| !routes_mutually_exclusive(active, candidate.route))
                .unwrap_or(true)
        })
        .collect();

    let mut plan = ProbePlan {
        purpose: match purpose {
            ProbePurpose::PickerOpened { .. } => "picker_opened",
            ProbePurpose::Diagnostics => "diagnostics",
            ProbePurpose::LargeApprovedJob { .. } => "large_approved_job",
        },
        preflight_routes: Vec::new(),
        preconnect_routes: Vec::new(),
        active_probes: Vec::new(),
        network_changes: Vec::new(),
        notes: vec!["never_changes_network_or_bypasses_vpn"],
    };

    match purpose {
        ProbePurpose::PickerOpened { peer_paired } => {
            plan.notes.push("picker_open_no_bulk_probes");
            if !peer_paired {
                plan.notes.push("unpaired_peer_no_preflight");
                return plan;
            }
            for candidate in usable
                .iter()
                .filter(|candidate| candidate.route.is_non_disruptive())
                .take(MAX_NON_DISRUPTIVE_PREFLIGHT)
            {
                plan.preflight_routes.push(candidate.route);
            }
            if policy.preconnect_enabled {
                plan.preconnect_routes.extend(
                    plan.preflight_routes
                        .iter()
                        .copied()
                        .take(MAX_PRECONNECT_ROUTES),
                );
            } else if !plan.preflight_routes.is_empty() {
                plan.notes.push("preconnect_requires_user_enabled");
            }
        }
        ProbePurpose::Diagnostics => {
            plan.notes.push("diagnostics_only");
            for candidate in usable.iter().take(MAX_DIAGNOSTIC_PROBES) {
                plan.active_probes.push(candidate.route);
            }
        }
        ProbePurpose::LargeApprovedJob {
            approved,
            job_bytes,
            predicted_saving_fraction,
        } => {
            let large_enough = job_bytes >= ACTIVE_PROBE_MIN_JOB_BYTES;
            let clear_payoff = predicted_saving_fraction.is_finite()
                && predicted_saving_fraction >= ACTIVE_PROBE_MIN_PAYOFF_FRACTION;
            if approved && large_enough && clear_payoff {
                plan.notes.push("large_approved_job_clear_payoff");
                for candidate in usable
                    .iter()
                    .filter(|candidate| candidate.route.is_non_disruptive())
                    .take(MAX_NON_DISRUPTIVE_PREFLIGHT)
                {
                    plan.active_probes.push(candidate.route);
                }
            } else {
                plan.notes.push("probe_payoff_or_approval_insufficient");
            }
        }
    }
    plan
}

/// Convert a discovered service into a locator candidate. The advertised TXT
/// fingerprint and label remain untrusted hints; observed capability evidence is
/// required before the candidate can be eligible.
pub fn candidate_hint_from_discovery(
    service: &DiscoveredService,
    route: RouteClass,
    direction: Direction,
) -> RouteCandidate {
    let transport = match (service.transport, route) {
        (_, RouteClass::DirectQuic) => Transport::Udp,
        (Transport::Tcp, _) => Transport::Tcp,
        (Transport::Udp, _) => Transport::Udp,
    };
    RouteCandidate::new(route, transport, direction, CapabilityState::Requested)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;

    fn env() -> EnvironmentStamp {
        EnvironmentStamp::new("build-a", "adapter-1", "driver-1", 7)
    }

    fn measured_candidate(route: RouteClass, transport: Transport) -> RouteCandidate {
        RouteCandidate::new(route, transport, Direction::Send, CapabilityState::Measured)
            .with_goodput(40_000_000.0)
    }

    #[test]
    fn evidence_vs_terminal_states_and_setup_statistics() {
        let env = env();
        let mut store = CapabilityStore::new(env.clone());
        assert_eq!(
            CapabilityRecord::measured(
                &env,
                RouteClass::ExistingLan,
                Transport::Tcp,
                Direction::Send,
                CapabilityState::Requested,
                None,
                vec![0.1],
                1.0,
                None,
                0,
                1,
                1.0
            ),
            Err(CapabilityError::InvalidMeasurement(
                "measured record needs measured or independently_confirmed state"
            ))
        );
        let record = CapabilityRecord::measured(
            &env,
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Measured,
            None,
            vec![0.30, 0.10, 0.20, 0.40],
            40_000_000.0,
            Some(true),
            1,
            20,
            12.5,
        )
        .unwrap();
        assert!((record.setup_median_s().unwrap() - 0.25).abs() < 1e-12);
        assert!((record.setup_p95_s().unwrap() - 0.40).abs() < 1e-12);
        assert!((record.failure_rate().unwrap() - 0.05).abs() < 1e-12);
        store.record_observation(record).unwrap();
        assert!(store.is_route_usable(
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            None
        ));
        assert!(!store.is_route_usable(
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Receive,
            None
        ));

        // Non-evidence states never carry traffic and negative results are not zero-speed runs.
        store
            .set_state(
                (RouteClass::Tdls, Transport::Tcp, Direction::Send),
                CapabilityState::Unsupported,
            )
            .unwrap();
        let unsupported = store
            .get((RouteClass::Tdls, Transport::Tcp, Direction::Send))
            .unwrap();
        assert!(unsupported.state.is_negative());
        assert_eq!(unsupported.sustained_goodput_bps, None);
        assert!(store
            .set_state(
                (RouteClass::Tdls, Transport::Tcp, Direction::Send),
                CapabilityState::Measured
            )
            .is_err());

        // Evidence inserted with a stale environment is rejected.
        let stale = CapabilityRecord::measured(
            &EnvironmentStamp::new("build-a", "adapter-1", "driver-1", 6),
            RouteClass::Usb,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Measured,
            None,
            vec![0.2],
            60_000_000.0,
            None,
            0,
            1,
            1.0,
        )
        .unwrap();
        assert_eq!(
            store.record_observation(stale),
            Err(CapabilityError::StaleEnvironment(RouteClass::Usb))
        );
    }

    #[test]
    fn network_and_driver_changes_invalidate_stale_observations() {
        let mut store = CapabilityStore::new(env());
        let record = CapabilityRecord::measured(
            &env(),
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::IndependentlyConfirmed,
            None,
            vec![0.1, 0.2],
            42_000_000.0,
            Some(true),
            0,
            3,
            5.0,
        )
        .unwrap();
        store.record_observation(record).unwrap();
        store
            .set_state(
                (RouteClass::Hotspot, Transport::Tcp, Direction::Send),
                CapabilityState::Denied,
            )
            .unwrap();
        store
            .set_state(
                (RouteClass::DirectQuic, Transport::Udp, Direction::Send),
                CapabilityState::Requested,
            )
            .unwrap();

        // Network change: measured evidence is invalidated; platform facts and requests remain.
        let network2 = EnvironmentStamp::new("build-a", "adapter-1", "driver-1", 8);
        let invalidated = store.observe_env(network2.clone());
        assert_eq!(
            invalidated,
            vec![(RouteClass::ExistingLan, Transport::Tcp, Direction::Send)]
        );
        let lan = store
            .get((RouteClass::ExistingLan, Transport::Tcp, Direction::Send))
            .unwrap();
        assert_eq!(lan.state, CapabilityState::TemporarilyUnavailable);
        assert_eq!(lan.sustained_goodput_bps, None);
        assert!(lan.setup_samples_s.is_empty());
        assert_eq!(lan.last_verified_s, None);
        assert!(!store.is_route_usable(
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            None
        ));
        assert_eq!(
            store
                .get((RouteClass::Hotspot, Transport::Tcp, Direction::Send))
                .unwrap()
                .state,
            CapabilityState::Denied
        );
        assert_eq!(
            store
                .get((RouteClass::DirectQuic, Transport::Udp, Direction::Send))
                .unwrap()
                .state,
            CapabilityState::Requested
        );

        // Driver change: everything except pending requests must be re-checked.
        let driver2 = EnvironmentStamp::new("build-a", "adapter-1", "driver-2", 8);
        let invalidated = store.observe_env(driver2);
        assert!(invalidated.contains(&(RouteClass::Hotspot, Transport::Tcp, Direction::Send)));
        assert!(invalidated.contains(&(RouteClass::ExistingLan, Transport::Tcp, Direction::Send)));
        assert_eq!(
            store
                .get((RouteClass::Hotspot, Transport::Tcp, Direction::Send))
                .unwrap()
                .state,
            CapabilityState::TemporarilyUnavailable
        );
        assert_eq!(
            store
                .get((RouteClass::DirectQuic, Transport::Udp, Direction::Send))
                .unwrap()
                .state,
            CapabilityState::Requested
        );
        assert!(store
            .observe_env(EnvironmentStamp::new("build-a", "adapter-1", "driver-2", 8))
            .is_empty());
    }

    #[test]
    fn peer_associations_are_local_and_revocable() {
        let env = env();
        let mut store = CapabilityStore::new(env.clone());
        let record = CapabilityRecord::measured(
            &env,
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Measured,
            Some("peer-phone"),
            vec![0.2],
            30_000_000.0,
            None,
            0,
            2,
            3.0,
        )
        .unwrap();
        store.record_observation(record).unwrap();
        store.grant_peer_route("peer-phone", RouteClass::ExistingLan);
        assert!(store.is_route_usable(
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            Some("peer-phone")
        ));
        assert!(!store.is_route_usable(
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            Some("other-peer")
        ));
        store.grant_peer_route("peer-phone", RouteClass::DirectQuic);
        assert_eq!(store.revoke_peer("peer-phone"), 3);
        assert!(!store.peer_route_granted("peer-phone", RouteClass::ExistingLan));
        assert!(!store.is_route_usable(
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            Some("peer-phone")
        ));
        assert!(store.is_empty());
    }

    #[test]
    fn vpn_only_never_races_or_falls_back_to_non_vpn_routes() {
        let policy = NetworkPolicy {
            vpn_active: true,
            vpn_only: true,
            ..NetworkPolicy::default()
        };
        let lan = measured_candidate(RouteClass::ExistingLan, Transport::Tcp);
        let lan_vpn = measured_candidate(RouteClass::ExistingLan, Transport::Tcp).on_vpn();
        let direct_vpn = RouteCandidate::new(
            RouteClass::DirectQuic,
            Transport::Udp,
            Direction::Send,
            CapabilityState::Measured,
        )
        .with_goodput(80_000_000.0)
        .on_vpn();
        let relay_off_vpn = RouteCandidate::new(
            RouteClass::Relay,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Measured,
        )
        .with_goodput(2_000_000.0)
        .with_relay(true, false);
        let relay_on_vpn = RouteCandidate::new(
            RouteClass::Relay,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Measured,
        )
        .with_goodput(2_000_000.0)
        .with_relay(true, false)
        .on_vpn();

        assert_eq!(
            evaluate_candidate(&lan, &policy),
            EligibilityReason::VpnPolicyBlocked
        );
        assert_eq!(
            evaluate_candidate(&lan_vpn, &policy),
            EligibilityReason::Eligible
        );
        assert_eq!(
            evaluate_candidate(&direct_vpn, &policy),
            EligibilityReason::Eligible
        );
        assert_eq!(
            evaluate_candidate(&relay_off_vpn, &policy),
            EligibilityReason::VpnPolicyBlocked
        );
        assert_eq!(
            evaluate_candidate(&relay_on_vpn, &policy),
            EligibilityReason::VpnRouteUnavailable
        );

        // No VPN candidate is usable: report policy failure, never fall back.
        let selection = select_routes(&[lan.clone(), relay_off_vpn.clone()], &policy);
        assert!(selection.eligible.is_empty());
        assert_eq!(
            selection.overall_failure,
            Some(EligibilityReason::VpnPolicyBlocked)
        );

        let mut relay_policy = policy.clone();
        relay_policy.relay_opt_in = true;
        let selection = select_routes(&[lan.clone(), relay_on_vpn], &relay_policy);
        assert!(selection.eligible.is_empty());
        assert_eq!(
            selection.overall_failure,
            Some(EligibilityReason::VpnRouteUnavailable)
        );

        // VPN lockdown behaves like VPN-only.
        let lockdown = NetworkPolicy {
            vpn_lockdown: true,
            ..NetworkPolicy::default()
        };
        assert_eq!(
            evaluate_candidate(&lan, &lockdown),
            EligibilityReason::VpnPolicyBlocked
        );
        assert_eq!(
            evaluate_candidate(&lan_vpn, &lockdown),
            EligibilityReason::Eligible
        );
    }

    #[test]
    fn permissions_relay_udp_wifi_direct_and_tdls_are_fail_closed() {
        let lan = measured_candidate(RouteClass::ExistingLan, Transport::Tcp);
        let mut policy = NetworkPolicy::default();
        policy.local_network_permission = LocalNetworkPermission::Required;
        assert_eq!(
            evaluate_candidate(&lan, &policy),
            EligibilityReason::LocalNetworkPermissionRequired
        );
        policy.local_network_permission = LocalNetworkPermission::Revoked;
        assert_eq!(
            evaluate_candidate(&lan, &policy),
            EligibilityReason::LocalNetworkPermissionRevoked
        );
        policy.local_network_permission = LocalNetworkPermission::Granted;
        policy.local_network_isolated = true;
        assert_eq!(
            evaluate_candidate(&lan, &policy),
            EligibilityReason::LocalNetworkIsolated
        );

        let mut open = NetworkPolicy::default();
        let relay = RouteCandidate::new(
            RouteClass::Relay,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Measured,
        )
        .with_goodput(3_000_000.0)
        .with_relay(true, false);
        assert_eq!(
            evaluate_candidate(&relay, &open),
            EligibilityReason::RelayNotOptedIn
        );
        open.relay_opt_in = true;
        assert_eq!(
            evaluate_candidate(&relay, &open),
            EligibilityReason::Eligible
        );
        let unreachable = relay.clone().with_relay(false, false);
        assert_eq!(
            evaluate_candidate(&unreachable, &open),
            EligibilityReason::RelayUnreachable
        );

        let direct = measured_candidate(RouteClass::DirectQuic, Transport::Udp);
        open.udp_blocked = true;
        assert_eq!(
            evaluate_candidate(&direct, &open),
            EligibilityReason::UdpBlocked
        );

        let mut open = NetworkPolicy::default();
        let wifi_direct = measured_candidate(RouteClass::WifiDirect, Transport::Udp);
        assert_eq!(
            evaluate_candidate(&wifi_direct, &open),
            EligibilityReason::NetworkChangeNotApproved
        );
        assert_eq!(
            evaluate_candidate(
                &measured_candidate(RouteClass::Hotspot, Transport::Tcp),
                &open
            ),
            EligibilityReason::NetworkChangeNotApproved
        );
        open.network_change_approved = true;
        assert_eq!(
            evaluate_candidate(&wifi_direct, &open),
            EligibilityReason::Eligible
        );

        // TDLS requires peer, AP and driver support and verified evidence.
        let tdls = measured_candidate(RouteClass::Tdls, Transport::Tcp);
        assert_eq!(
            evaluate_candidate(&tdls, &open),
            EligibilityReason::Eligible
        );
        let no_peer = measured_candidate(RouteClass::Tdls, Transport::Tcp)
            .with_tdls_support(false, true, true);
        assert_eq!(
            evaluate_candidate(&no_peer, &open),
            EligibilityReason::TdlsPrerequisitesNotMet
        );
        let requested = RouteCandidate::new(
            RouteClass::Tdls,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Requested,
        )
        .with_goodput(90_000_000.0);
        assert_eq!(
            evaluate_candidate(&requested, &open),
            EligibilityReason::RouteNotMeasured
        );

        for (state, expected) in [
            (
                CapabilityState::Unsupported,
                EligibilityReason::RouteUnsupported,
            ),
            (CapabilityState::Denied, EligibilityReason::RouteDenied),
            (
                CapabilityState::TemporarilyUnavailable,
                EligibilityReason::RouteTemporarilyUnavailable,
            ),
            (
                CapabilityState::Requested,
                EligibilityReason::RouteNotMeasured,
            ),
        ] {
            let candidate = RouteCandidate::new(
                RouteClass::ExistingLan,
                Transport::Tcp,
                Direction::Send,
                state,
            )
            .with_goodput(50_000_000.0);
            assert_eq!(
                evaluate_candidate(&candidate, &NetworkPolicy::default()),
                expected
            );
        }
        let measured_without_rate = RouteCandidate::new(
            RouteClass::ExistingLan,
            Transport::Tcp,
            Direction::Send,
            CapabilityState::Measured,
        );
        assert_eq!(
            evaluate_candidate(&measured_without_rate, &NetworkPolicy::default()),
            EligibilityReason::RouteNotMeasured
        );
        let revoked = lan.clone().with_peer_scope(false);
        assert_eq!(
            evaluate_candidate(&revoked, &NetworkPolicy::default()),
            EligibilityReason::PeerAssociationRevoked
        );
    }

    #[test]
    fn safe_ordering_prefers_lan_and_keeps_relay_last() {
        let candidates = vec![
            RouteCandidate::new(
                RouteClass::Relay,
                Transport::Tcp,
                Direction::Send,
                CapabilityState::IndependentlyConfirmed,
            )
            .with_goodput(5_000_000.0)
            .with_relay(true, false),
            measured_candidate(RouteClass::DirectQuic, Transport::Udp),
            measured_candidate(RouteClass::ExistingLan, Transport::Tcp),
            RouteCandidate::new(
                RouteClass::Usb,
                Transport::Tcp,
                Direction::Send,
                CapabilityState::IndependentlyConfirmed,
            )
            .with_goodput(90_000_000.0),
        ];
        let policy = NetworkPolicy {
            relay_opt_in: true,
            ..NetworkPolicy::default()
        };
        let selection = select_routes(&candidates, &policy);
        let order: Vec<RouteClass> = selection.eligible.iter().map(|c| c.route).collect();
        assert_eq!(
            order,
            vec![
                RouteClass::ExistingLan,
                RouteClass::DirectQuic,
                RouteClass::Usb,
                RouteClass::Relay
            ]
        );
        assert!(selection.overall_failure.is_none());
        assert!(selection.blocked.is_empty());
    }

    #[test]
    fn tdls_is_a_lan_mode_and_is_never_additive() {
        assert_eq!(
            effective_lan_mode_goodput(Some(40_000_000.0), Some(60_000_000.0)),
            Some(60_000_000.0)
        );
        assert_eq!(
            effective_lan_mode_goodput(Some(60_000_000.0), Some(40_000_000.0)),
            Some(60_000_000.0)
        );
        assert_eq!(
            effective_lan_mode_goodput(Some(40_000_000.0), None),
            Some(40_000_000.0)
        );
        assert_eq!(
            effective_lan_mode_goodput(Some(40_000_000.0), Some(f64::NAN)),
            Some(40_000_000.0)
        );
        assert_eq!(effective_lan_mode_goodput(None, Some(-1.0)), None);
        assert_eq!(
            effective_lan_mode_goodput(Some(40_000_000.0), Some(60_000_000.0)),
            Some(60_000_000.0)
        );
        assert_ne!(
            effective_lan_mode_goodput(Some(40_000_000.0), Some(60_000_000.0)),
            Some(100_000_000.0)
        );
        assert!(RouteClass::Tdls.is_lan_mode());
        assert!(routes_mutually_exclusive(
            RouteClass::Hotspot,
            RouteClass::WifiDirect
        ));
        assert!(!routes_mutually_exclusive(
            RouteClass::ExistingLan,
            RouteClass::DirectQuic
        ));
    }

    #[test]
    fn picker_preflight_is_bounded_and_never_probes_bulk() {
        let candidates = vec![
            measured_candidate(RouteClass::ExistingLan, Transport::Tcp),
            measured_candidate(RouteClass::Tdls, Transport::Tcp),
            measured_candidate(RouteClass::DirectQuic, Transport::Udp),
            RouteCandidate::new(
                RouteClass::WifiDirect,
                Transport::Udp,
                Direction::Send,
                CapabilityState::Measured,
            )
            .with_goodput(80_000_000.0),
            RouteCandidate::new(
                RouteClass::Usb,
                Transport::Tcp,
                Direction::Send,
                CapabilityState::Measured,
            )
            .with_goodput(90_000_000.0),
        ];
        let mut policy = NetworkPolicy::default();
        let unpaired = plan_probes(
            ProbePurpose::PickerOpened { peer_paired: false },
            &candidates,
            &policy,
            None,
        );
        assert!(unpaired.preflight_routes.is_empty());
        assert!(unpaired.preconnect_routes.is_empty());
        assert!(unpaired.active_probes.is_empty());

        let paired = plan_probes(
            ProbePurpose::PickerOpened { peer_paired: true },
            &candidates,
            &policy,
            None,
        );
        assert_eq!(paired.preflight_routes.len(), 2);
        assert_eq!(
            paired.preflight_routes,
            vec![RouteClass::ExistingLan, RouteClass::Tdls]
        );
        assert!(paired.preconnect_routes.is_empty());
        assert!(paired.active_probes.is_empty());
        assert!(paired.network_changes.is_empty());
        assert!(paired.notes.contains(&"preconnect_requires_user_enabled"));

        policy.preconnect_enabled = true;
        let preconnected = plan_probes(
            ProbePurpose::PickerOpened { peer_paired: true },
            &candidates,
            &policy,
            None,
        );
        assert_eq!(
            preconnected.preconnect_routes,
            vec![RouteClass::ExistingLan]
        );
        assert!(preconnected.active_probes.is_empty());
        // Hotspot/Wi-Fi Direct are never preflighted while merely opening the picker.
        assert!(!preconnected
            .preflight_routes
            .contains(&RouteClass::WifiDirect));
        assert!(preconnected.network_changes.is_empty());

        // Conflict with an active hotspot excludes Wi-Fi Direct.
        policy.network_change_approved = true;
        let conflict = plan_probes(
            ProbePurpose::PickerOpened { peer_paired: true },
            &candidates,
            &policy,
            Some(RouteClass::Hotspot),
        );
        assert!(!conflict.preflight_routes.contains(&RouteClass::WifiDirect));
    }

    #[test]
    fn active_probes_need_diagnostics_or_a_large_approved_job_with_payoff() {
        let candidates = vec![
            RouteCandidate::new(
                RouteClass::DirectQuic,
                Transport::Udp,
                Direction::Send,
                CapabilityState::Requested,
            ),
            RouteCandidate::new(
                RouteClass::Tdls,
                Transport::Tcp,
                Direction::Send,
                CapabilityState::TemporarilyUnavailable,
            ),
            measured_candidate(RouteClass::ExistingLan, Transport::Tcp),
        ];
        let policy = NetworkPolicy::default();
        // Requested/unavailable candidates are not eligible for probes here, so only verified LAN is probed.
        let small = plan_probes(
            ProbePurpose::LargeApprovedJob {
                approved: true,
                job_bytes: 100_000_000,
                predicted_saving_fraction: 0.5,
            },
            &candidates,
            &policy,
            None,
        );
        assert!(small.active_probes.is_empty());

        let low_payoff = plan_probes(
            ProbePurpose::LargeApprovedJob {
                approved: true,
                job_bytes: 1_000_000_000,
                predicted_saving_fraction: 0.05,
            },
            &candidates,
            &policy,
            None,
        );
        assert!(low_payoff.active_probes.is_empty());

        let unapproved = plan_probes(
            ProbePurpose::LargeApprovedJob {
                approved: false,
                job_bytes: 1_000_000_000,
                predicted_saving_fraction: 0.5,
            },
            &candidates,
            &policy,
            None,
        );
        assert!(unapproved.active_probes.is_empty());

        let approved = plan_probes(
            ProbePurpose::LargeApprovedJob {
                approved: true,
                job_bytes: 1_000_000_000,
                predicted_saving_fraction: 0.20,
            },
            &candidates,
            &policy,
            None,
        );
        assert_eq!(approved.active_probes, vec![RouteClass::ExistingLan]);

        let diagnostics = plan_probes(ProbePurpose::Diagnostics, &candidates, &policy, None);
        assert_eq!(diagnostics.active_probes, vec![RouteClass::ExistingLan]);
    }

    #[test]
    fn discovery_hints_are_only_locators_not_evidence() {
        let service = DiscoveredService {
            fullname: "fs-000102030405060708090a0b0c0d0e0f._fastshare._tcp.local.".into(),
            instance: "fs-000102030405060708090a0b0c0d0e0f".into(),
            host: "fs-host.local.".into(),
            addresses: vec!["192.168.1.20".parse().unwrap()],
            port: 9000,
            label: None,
            fingerprint: Some([0x11; 32]),
            transport: Transport::Tcp,
        };
        let candidate =
            candidate_hint_from_discovery(&service, RouteClass::ExistingLan, Direction::Send);
        assert_eq!(candidate.state, CapabilityState::Requested);
        assert_eq!(
            evaluate_candidate(&candidate, &NetworkPolicy::default()),
            EligibilityReason::RouteNotMeasured
        );
    }
}
