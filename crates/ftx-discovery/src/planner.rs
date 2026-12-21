//! Offline completion estimator, cost model and handover hysteresis (M3, §06).
//!
//! Nothing in this module opens a socket, changes a route or performs a
//! handover. The controller returns an advisory decision; the simulator in
//! [`crate::simulator`] and a future explicitly enabled route manager decide
//! whether any action is taken.

use std::collections::{BTreeMap, BTreeSet};

use crate::capability::{Direction, RouteClass};
use crate::Transport;

/// Decimal megabyte used by the §06 worksheet (1 MB = 1,000,000 bytes).
pub const DECIMAL_MB: f64 = 1_000_000.0;
/// Minimum absolute saving required for a voluntary upgrade.
pub const HYSTERESIS_MIN_SAVINGS_S: f64 = 1.0;
/// Minimum fractional saving of remaining time for a voluntary upgrade.
pub const HYSTERESIS_MIN_SAVINGS_FRACTION: f64 = 0.15;
/// Required spacing between the two confirming estimates.
pub const HYSTERESIS_CONFIRM_INTERVAL_S: f64 = 0.5;
/// Initial cooldown before any voluntary upgrade.
pub const HYSTERESIS_COOLDOWN_S: f64 = 10.0;
/// At most one voluntary upgrade per file.
pub const MAX_VOLUNTARY_UPGRADES_PER_FILE: u8 = 1;
/// Tolerance used for threshold/interval comparisons.
pub const EPSILON: f64 = 1e-9;
/// Maximum retained samples per history key.
pub const MAX_HISTORY_SAMPLES: usize = 32;

/// Convert decimal MB/s to bytes/s.
pub fn mb_per_s(mb: f64) -> f64 {
    mb * DECIMAL_MB
}

/// Invalid estimator input.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum PlannerError {
    #[error("invalid duration for {0}")]
    InvalidDuration(&'static str),
    #[error("invalid rate for {0}")]
    InvalidRate(&'static str),
    #[error("pipeline estimate requires {0}")]
    MissingRate(&'static str),
    #[error("invalid history sample: {0}")]
    InvalidSample(&'static str),
}

/// Remaining work for one decision instant. All byte counters are payload bytes
/// unless stated otherwise; times are seconds.
#[derive(Debug, Clone, PartialEq)]
pub struct TransferWork {
    /// Literal new payload bytes that still need to cross the wire.
    pub literal_wire_bytes: u64,
    /// Control bytes that still need to cross the wire.
    pub control_bytes: u64,
    /// Bytes that were transmitted but not durably checkpointed and must be replayed.
    pub replay_bytes: u64,
    /// Bytes satisfied by authorized local reuse.
    pub reusable_bytes: u64,
    /// Output bytes the receiver must verify and write.
    pub output_bytes: u64,
    /// Remaining local preparation time (source hashing, manifest spooling...).
    pub remaining_preparation_s: f64,
    /// Remaining sender-side work that does not overlap the network (seconds).
    pub remaining_sender_work_s: f64,
    /// Serial final publication/commit time (seconds).
    pub final_commit_s: f64,
    /// Estimator-only risk margin (seconds).
    pub risk_margin_s: f64,
}

impl TransferWork {
    /// Fresh copy of `bytes` with no reuse, replay or preparation.
    pub fn fresh_copy(bytes: u64) -> Self {
        Self {
            literal_wire_bytes: bytes,
            control_bytes: 0,
            replay_bytes: 0,
            reusable_bytes: 0,
            output_bytes: bytes,
            remaining_preparation_s: 0.0,
            remaining_sender_work_s: 0.0,
            final_commit_s: 0.0,
            risk_margin_s: 0.0,
        }
    }
}

/// Which rate the route cost represents.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EstimateBasis {
    /// `wire_goodput_bps` is the network wire rate. Local read, receiver
    /// verify/write and sender work are separate pipeline stages.
    Pipeline {
        measured_local_read_bps: Option<f64>,
        measured_verify_write_bps: Option<f64>,
    },
    /// `wire_goodput_bps` is a measured end-to-end rate. Local, receiver and
    /// sender stages are treated as already included (report as zero).
    MeasuredEndToEnd,
}

/// Route-specific inputs to the §06 cost model.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteCost {
    pub route: RouteClass,
    pub transport: Transport,
    /// Remaining route setup time from the decision instant.
    pub remaining_route_setup_s: f64,
    /// Wire goodput (Pipeline) or end-to-end goodput (MeasuredEndToEnd), bytes/s.
    pub wire_goodput_bps: f64,
    /// Serial handover cost (authenticate, drain, checkpoint, fresh session).
    pub handoff_cost_s: f64,
    pub basis: EstimateBasis,
}

/// Itemized finish estimate in seconds.
#[derive(Debug, Clone, PartialEq)]
pub struct Estimate {
    pub route: RouteClass,
    pub transport: Transport,
    pub ready_s: f64,
    pub network_s: f64,
    pub local_s: f64,
    pub receiver_s: f64,
    pub sender_work_s: f64,
    pub pipeline_s: f64,
    pub handoff_cost_s: f64,
    pub final_commit_s: f64,
    pub risk_margin_s: f64,
    pub finish_s: f64,
    pub end_to_end_basis: bool,
}

fn check_duration(value: f64, name: &'static str) -> Result<f64, PlannerError> {
    if value.is_finite() && value >= 0.0 {
        Ok(value)
    } else {
        Err(PlannerError::InvalidDuration(name))
    }
}

fn check_rate(value: f64, name: &'static str) -> Result<f64, PlannerError> {
    if value.is_finite() && value > 0.0 {
        Ok(value)
    } else {
        Err(PlannerError::InvalidRate(name))
    }
}

/// Compute an estimate with the §06 worksheet:
///
/// ```text
/// ready      = max(remaining_preparation, remaining_route_setup)
/// network    = (literal_wire_bytes + control_bytes + replay_bytes) / wire_goodput
/// local      = reusable_bytes / measured_local_read_rate
/// receiver   = output_bytes / measured_verify_and_write_rate
/// pipeline   = max(network, local, receiver, remaining_sender_work_seconds)
/// finish     = ready + pipeline + handoff_cost + final_commit + risk_margin
/// ```
///
/// With `MeasuredEndToEnd`, `wire_goodput_bps` is an end-to-end rate and the
/// local, receiver and sender stages are omitted (reported as zero) because
/// they are already included in that measurement.
pub fn estimate_finish(work: &TransferWork, cost: &RouteCost) -> Result<Estimate, PlannerError> {
    let preparation_s = check_duration(work.remaining_preparation_s, "remaining_preparation_s")?;
    let route_setup_s = check_duration(cost.remaining_route_setup_s, "remaining_route_setup_s")?;
    let sender_work_s = check_duration(work.remaining_sender_work_s, "remaining_sender_work_s")?;
    let handoff_cost_s = check_duration(cost.handoff_cost_s, "handoff_cost_s")?;
    let final_commit_s = check_duration(work.final_commit_s, "final_commit_s")?;
    let risk_margin_s = check_duration(work.risk_margin_s, "risk_margin_s")?;
    let wire_goodput_bps = check_rate(cost.wire_goodput_bps, "wire_goodput_bps")?;

    let wire_bytes =
        work.literal_wire_bytes
            .checked_add(work.control_bytes)
            .and_then(|total| total.checked_add(work.replay_bytes))
            .ok_or(PlannerError::InvalidRate("wire byte counter overflow"))? as f64;
    let network_s = wire_bytes / wire_goodput_bps;
    if !network_s.is_finite() {
        return Err(PlannerError::InvalidRate("wire_goodput_bps"));
    }

    let (local_s, receiver_s, pipeline_s, sender_stage_s, end_to_end_basis) = match cost.basis {
        EstimateBasis::Pipeline {
            measured_local_read_bps,
            measured_verify_write_bps,
        } => {
            let local_s = if work.reusable_bytes > 0 {
                let rate = measured_local_read_bps
                    .ok_or(PlannerError::MissingRate("measured_local_read_bps"))?;
                let rate = check_rate(rate, "measured_local_read_bps")?;
                work.reusable_bytes as f64 / rate
            } else {
                0.0
            };
            let receiver_s = if work.output_bytes > 0 {
                let rate = measured_verify_write_bps
                    .ok_or(PlannerError::MissingRate("measured_verify_write_bps"))?;
                let rate = check_rate(rate, "measured_verify_write_bps")?;
                work.output_bytes as f64 / rate
            } else {
                0.0
            };
            let pipeline_s = network_s.max(local_s).max(receiver_s).max(sender_work_s);
            (local_s, receiver_s, pipeline_s, sender_work_s, false)
        }
        EstimateBasis::MeasuredEndToEnd => (0.0, 0.0, network_s, 0.0, true),
    };

    let ready_s = preparation_s.max(route_setup_s);
    let finish_s = ready_s + pipeline_s + handoff_cost_s + final_commit_s + risk_margin_s;
    if !finish_s.is_finite() {
        return Err(PlannerError::InvalidDuration("finish_s"));
    }
    Ok(Estimate {
        route: cost.route,
        transport: cost.transport,
        ready_s,
        network_s,
        local_s,
        receiver_s,
        sender_work_s: sender_stage_s,
        pipeline_s,
        handoff_cost_s,
        final_commit_s,
        risk_margin_s,
        finish_s,
        end_to_end_basis,
    })
}

/// §06 prepared-file estimate with no reuse:
/// `setup + remaining_bytes / sustained_goodput + final_publication`.
pub fn estimate_prepared_file(
    bytes: u64,
    setup_s: f64,
    goodput_bps: f64,
    final_publication_s: f64,
) -> Result<f64, PlannerError> {
    let work = TransferWork {
        literal_wire_bytes: bytes,
        control_bytes: 0,
        replay_bytes: 0,
        reusable_bytes: 0,
        output_bytes: bytes,
        remaining_preparation_s: 0.0,
        remaining_sender_work_s: 0.0,
        final_commit_s: final_publication_s,
        risk_margin_s: 0.0,
    };
    let cost = RouteCost {
        route: RouteClass::ExistingLan,
        transport: Transport::Tcp,
        remaining_route_setup_s: setup_s,
        wire_goodput_bps: goodput_bps,
        handoff_cost_s: 0.0,
        basis: EstimateBasis::MeasuredEndToEnd,
    };
    Ok(estimate_finish(&work, &cost)?.finish_s)
}

/// Payload size (in bytes) where two routes produce the same prepared-file
/// finish time: `setup_a + x / goodput_a = setup_b + x / goodput_b`.
pub fn crossover_bytes(
    setup_a_s: f64,
    goodput_a_bps: f64,
    setup_b_s: f64,
    goodput_b_bps: f64,
) -> Result<Option<f64>, PlannerError> {
    let setup_a = check_duration(setup_a_s, "setup_a_s")?;
    let setup_b = check_duration(setup_b_s, "setup_b_s")?;
    let goodput_a = check_rate(goodput_a_bps, "goodput_a_bps")?;
    let goodput_b = check_rate(goodput_b_bps, "goodput_b_bps")?;
    let denominator = 1.0 / goodput_a - 1.0 / goodput_b;
    if denominator.abs() <= f64::EPSILON {
        return Ok(None);
    }
    let bytes = (setup_b - setup_a) / denominator;
    if bytes.is_finite() && bytes >= 0.0 {
        Ok(Some(bytes))
    } else {
        Ok(None)
    }
}

/// Ideal scheduler preview for overlapped route setup.
#[derive(Debug, Clone, PartialEq)]
pub struct OverlapPreview {
    pub stay_finish_s: f64,
    pub switch_finish_s: f64,
    pub earliest_finish_s: f64,
    pub bytes_moved_before_candidate_ready: f64,
    pub remaining_bytes_at_candidate_ready: f64,
}

/// Idealised overlap: the current route starts at its setup time; the candidate
/// prepares independently and becomes ready at its setup time. The current route
/// moves data until the candidate is ready, then the candidate sends only the
/// remaining bytes. No checkpoint rounding or risk margin is modelled here.
pub fn preview_overlap(
    total_bytes: u64,
    current: RouteCost,
    candidate: RouteCost,
) -> Result<OverlapPreview, PlannerError> {
    let current_setup = check_duration(current.remaining_route_setup_s, "current_setup_s")?;
    let candidate_setup = check_duration(candidate.remaining_route_setup_s, "candidate_setup_s")?;
    let current_rate = check_rate(current.wire_goodput_bps, "current_goodput_bps")?;
    let candidate_rate = check_rate(candidate.wire_goodput_bps, "candidate_goodput_bps")?;
    let handoff = check_duration(candidate.handoff_cost_s, "handoff_cost_s")?;

    let total = total_bytes as f64;
    let stay_finish_s = current_setup + total / current_rate;
    let elapsed_current = (candidate_setup - current_setup).max(0.0);
    let bytes_moved_before_candidate_ready = (current_rate * elapsed_current).min(total);
    let remaining_bytes_at_candidate_ready = total - bytes_moved_before_candidate_ready;
    let switch_finish_s =
        candidate_setup + handoff + remaining_bytes_at_candidate_ready / candidate_rate;
    Ok(OverlapPreview {
        stay_finish_s,
        switch_finish_s,
        earliest_finish_s: stay_finish_s.min(switch_finish_s),
        bytes_moved_before_candidate_ready,
        remaining_bytes_at_candidate_ready,
    })
}

/// Work remaining at a decision instant for the current file.
#[derive(Debug, Clone, PartialEq)]
pub struct RemainingTransfer {
    pub file_bytes: u64,
    /// Bytes already transmitted on the current file.
    pub sent_bytes: u64,
    /// Bytes durably checkpointed by the receiver on the current file.
    pub durable_bytes: u64,
    pub control_bytes_remaining: u64,
    pub output_bytes_remaining: u64,
    pub remaining_preparation_s: f64,
    pub remaining_sender_work_s: f64,
    pub final_commit_s: f64,
}

impl RemainingTransfer {
    fn sent_clamped(&self) -> u64 {
        self.sent_bytes.min(self.file_bytes)
    }

    fn durable_clamped(&self) -> u64 {
        self.durable_bytes.min(self.sent_clamped())
    }

    /// Work if the current path keeps carrying data: no replay.
    pub fn work_staying(&self) -> TransferWork {
        let sent = self.sent_clamped();
        TransferWork {
            literal_wire_bytes: self.file_bytes - sent,
            control_bytes: self.control_bytes_remaining,
            replay_bytes: 0,
            reusable_bytes: 0,
            output_bytes: self.output_bytes_remaining,
            remaining_preparation_s: self.remaining_preparation_s,
            remaining_sender_work_s: self.remaining_sender_work_s,
            final_commit_s: self.final_commit_s,
            risk_margin_s: 0.0,
        }
    }

    /// Work if the path switches now: bytes sent past the receiver's durable
    /// checkpoint are replayed from that durable offset (v1 `RESUME_QUERY`).
    pub fn work_switching(&self) -> TransferWork {
        let sent = self.sent_clamped();
        let durable = self.durable_clamped();
        TransferWork {
            literal_wire_bytes: self.file_bytes - sent,
            control_bytes: self.control_bytes_remaining,
            replay_bytes: sent - durable,
            reusable_bytes: 0,
            output_bytes: self.output_bytes_remaining,
            remaining_preparation_s: self.remaining_preparation_s,
            remaining_sender_work_s: self.remaining_sender_work_s,
            final_commit_s: self.final_commit_s,
            risk_margin_s: 0.0,
        }
    }
}

/// Workload classes with separate histories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum WorkloadKind {
    SinglePhoto,
    LargeFile,
    PhotoAlbum,
    Folder,
    Unknown,
}

impl WorkloadKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SinglePhoto => "single_photo",
            Self::LargeFile => "large_file",
            Self::PhotoAlbum => "photo_album",
            Self::Folder => "folder",
            Self::Unknown => "unknown",
        }
    }
}

/// Cold and warm starts are kept in distinct histories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StartCondition {
    Cold,
    Warm,
}

impl StartCondition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cold => "cold",
            Self::Warm => "warm",
        }
    }
}

/// Key for a route history: route, transport, direction, workload, cold/warm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HistoryKey {
    pub route: RouteClass,
    pub transport: Transport,
    pub direction: Direction,
    pub workload: WorkloadKind,
    pub start: StartCondition,
}

/// Conservative prior used when no measurement exists for a history key.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConservativePrior {
    pub setup_s: f64,
    pub goodput_bps: f64,
    pub failure_rate: f64,
}

/// Conservative, deliberately pessimistic planning priors (synthetic defaults,
/// not measurements). Unknown candidates always start from these until local
/// evidence replaces them.
pub fn conservative_prior(
    route: RouteClass,
    transport: Transport,
    _direction: Direction,
) -> ConservativePrior {
    let (setup_s, goodput_mb_s, failure_rate) = match (route, transport) {
        (RouteClass::ExistingLan, Transport::Tcp) => (1.0, 20.0, 0.05),
        (RouteClass::ExistingLan, Transport::Udp) => (1.5, 18.0, 0.08),
        (RouteClass::Tdls, Transport::Tcp) => (1.5, 25.0, 0.10),
        (RouteClass::Tdls, Transport::Udp) => (1.5, 25.0, 0.10),
        (RouteClass::Usb, Transport::Tcp) => (1.0, 60.0, 0.05),
        (RouteClass::Usb, Transport::Udp) => (1.0, 60.0, 0.05),
        (RouteClass::DirectQuic, Transport::Udp) => (3.0, 30.0, 0.12),
        (RouteClass::DirectQuic, Transport::Tcp) => (3.0, 25.0, 0.12),
        (RouteClass::WifiDirect, Transport::Udp) => (8.0, 20.0, 0.15),
        (RouteClass::WifiDirect, Transport::Tcp) => (8.5, 18.0, 0.15),
        (RouteClass::Hotspot, Transport::Tcp) => (12.0, 12.0, 0.20),
        (RouteClass::Hotspot, Transport::Udp) => (12.0, 12.0, 0.20),
        (RouteClass::Relay, Transport::Tcp) => (4.0, 2.0, 0.10),
        (RouteClass::Relay, Transport::Udp) => (4.5, 1.5, 0.12),
    };
    ConservativePrior {
        setup_s,
        goodput_bps: mb_per_s(goodput_mb_s),
        failure_rate,
    }
}

/// Statistics for a route: either a conservative prior or measured history.
#[derive(Debug, Clone, PartialEq)]
pub enum RouteStats {
    Unknown {
        prior: ConservativePrior,
    },
    Measured {
        setup_s: f64,
        goodput_bps: f64,
        failure_rate: f64,
        samples: usize,
    },
}

impl RouteStats {
    pub fn setup_s(&self) -> f64 {
        match self {
            Self::Unknown { prior } => prior.setup_s,
            Self::Measured { setup_s, .. } => *setup_s,
        }
    }

    pub fn goodput_bps(&self) -> f64 {
        match self {
            Self::Unknown { prior } => prior.goodput_bps,
            Self::Measured { goodput_bps, .. } => *goodput_bps,
        }
    }

    pub fn failure_rate(&self) -> f64 {
        match self {
            Self::Unknown { prior } => prior.failure_rate,
            Self::Measured { failure_rate, .. } => *failure_rate,
        }
    }

    pub fn samples(&self) -> usize {
        match self {
            Self::Unknown { .. } => 0,
            Self::Measured { samples, .. } => *samples,
        }
    }

    pub fn is_prior(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }

    pub fn confidence(&self) -> &'static str {
        if self.is_prior() {
            "conservative_prior"
        } else {
            "measured_history"
        }
    }
}

/// One passive observation recorded for a history key.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HistorySample {
    pub setup_s: f64,
    pub goodput_bps: f64,
    pub success: bool,
    pub observed_at_s: f64,
}

/// Distinct histories for cold/warm starts, direction, workload and route.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EstimateBook {
    entries: BTreeMap<HistoryKey, Vec<HistorySample>>,
}

impl EstimateBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, key: HistoryKey, sample: HistorySample) -> Result<(), PlannerError> {
        if !sample.setup_s.is_finite() || sample.setup_s < 0.0 {
            return Err(PlannerError::InvalidSample("setup_s"));
        }
        if !sample.goodput_bps.is_finite() || sample.goodput_bps <= 0.0 {
            return Err(PlannerError::InvalidSample("goodput_bps"));
        }
        if !sample.observed_at_s.is_finite() || sample.observed_at_s < 0.0 {
            return Err(PlannerError::InvalidSample("observed_at_s"));
        }
        let samples = self.entries.entry(key).or_default();
        samples.push(sample);
        if samples.len() > MAX_HISTORY_SAMPLES {
            let excess = samples.len() - MAX_HISTORY_SAMPLES;
            samples.drain(0..excess);
        }
        Ok(())
    }

    /// Look up only the exact history key; missing keys return a conservative prior.
    pub fn stats(&self, key: &HistoryKey) -> RouteStats {
        match self.entries.get(key) {
            None => RouteStats::Unknown {
                prior: conservative_prior(key.route, key.transport, key.direction),
            },
            Some(samples) => {
                let mut setups: Vec<f64> = samples
                    .iter()
                    .filter(|sample| sample.success)
                    .map(|sample| sample.setup_s)
                    .collect();
                let mut goodputs: Vec<f64> = samples
                    .iter()
                    .filter(|sample| sample.success)
                    .map(|sample| sample.goodput_bps)
                    .collect();
                let failures = samples.iter().filter(|sample| !sample.success).count();
                if goodputs.is_empty() {
                    return RouteStats::Measured {
                        setup_s: conservative_prior(key.route, key.transport, key.direction)
                            .setup_s,
                        goodput_bps: conservative_prior(key.route, key.transport, key.direction)
                            .goodput_bps,
                        failure_rate: 1.0,
                        samples: samples.len(),
                    };
                }
                setups.sort_by(f64::total_cmp);
                goodputs.sort_by(f64::total_cmp);
                RouteStats::Measured {
                    setup_s: median_sorted(&setups),
                    goodput_bps: median_sorted(&goodputs),
                    failure_rate: failures as f64 / samples.len() as f64,
                    samples: samples.len(),
                }
            }
        }
    }

    pub fn sample_count(&self, key: &HistoryKey) -> usize {
        self.entries.get(key).map(Vec::len).unwrap_or(0)
    }

    pub fn keys(&self) -> impl Iterator<Item = &HistoryKey> {
        self.entries.keys()
    }
}

fn median_sorted(sorted: &[f64]) -> f64 {
    let middle = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    } else {
        sorted[middle]
    }
}

/// A route candidate with its computed estimate and history statistics.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateEstimate {
    pub route: RouteClass,
    pub transport: Transport,
    pub estimate: Estimate,
    pub stats: RouteStats,
}

/// Deterministic earliest-finish ordering (ties: route order, then transport).
///
/// This is a raw cost-model sorter, **not** a security or eligibility gate. It
/// does not check capability state, preservation evidence, VPN/local-network
/// policy, mobile usage, Windows association availability or scoped prior
/// proofs. Production eligible-route ranking must go through
/// `preservation::rank_eligible_routes` /
/// `InternetPreservationPolicy::rank_eligible_routes`, which applies those
/// checks before calling this helper.
pub fn order_by_earliest_finish(mut candidates: Vec<CandidateEstimate>) -> Vec<CandidateEstimate> {
    candidates.sort_by(|a, b| {
        a.estimate
            .finish_s
            .total_cmp(&b.estimate.finish_s)
            .then_with(|| a.route.cmp(&b.route))
            .then_with(|| a.transport.cmp(&b.transport))
    });
    candidates
}

/// Route ordering helper for a prepared job using history statistics.
pub fn estimate_from_stats(
    work: &TransferWork,
    route: RouteClass,
    transport: Transport,
    stats: &RouteStats,
    remaining_route_setup_s: f64,
    handoff_cost_s: f64,
    basis: EstimateBasis,
) -> Result<Estimate, PlannerError> {
    let cost = RouteCost {
        route,
        transport,
        remaining_route_setup_s,
        wire_goodput_bps: stats.goodput_bps(),
        handoff_cost_s,
        basis,
    };
    estimate_finish(work, &cost)
}

/// Minimum saving required to justify a voluntary upgrade at a decision instant.
pub fn required_savings_s(current_remaining_s: f64) -> f64 {
    HYSTERESIS_MIN_SAVINGS_S.max(HYSTERESIS_MIN_SAVINGS_FRACTION * current_remaining_s.max(0.0))
}

/// Hysteresis tuning; defaults are the §06 rules.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HysteresisConfig {
    pub min_savings_s: f64,
    pub min_savings_fraction: f64,
    pub confirm_interval_s: f64,
    pub cooldown_s: f64,
    pub max_voluntary_upgrades_per_file: u8,
}

impl Default for HysteresisConfig {
    fn default() -> Self {
        Self {
            min_savings_s: HYSTERESIS_MIN_SAVINGS_S,
            min_savings_fraction: HYSTERESIS_MIN_SAVINGS_FRACTION,
            confirm_interval_s: HYSTERESIS_CONFIRM_INTERVAL_S,
            cooldown_s: HYSTERESIS_COOLDOWN_S,
            max_voluntary_upgrades_per_file: MAX_VOLUNTARY_UPGRADES_PER_FILE,
        }
    }
}

/// Whether a route switch is voluntary or forced by failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchKind {
    VoluntaryUpgrade,
    FailureRecovery,
}

impl SwitchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VoluntaryUpgrade => "voluntary_upgrade",
            Self::FailureRecovery => "failure_recovery",
        }
    }
}

/// Safety preconditions for a switch to one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchPreconditions {
    /// Candidate is authenticated (before retiring the old connection where
    /// coexistence is available).
    pub candidate_authenticated: bool,
    /// A fresh authenticated FTX v1 session can be established.
    pub fresh_session_ready: bool,
    /// The receiver's durable offset is known for `RESUME_QUERY`.
    pub receiver_durable_offset_known: bool,
    /// Candidate can be prepared/used alongside the current route.
    pub coexistence_available: bool,
    /// User approved a serial/disruptive switch when coexistence is unavailable.
    pub allow_serial_switch: bool,
}

impl SwitchPreconditions {
    pub fn safe_for_switch(&self) -> bool {
        self.blocking_reason().is_none()
    }

    pub fn blocking_reason(&self) -> Option<BlockReason> {
        if !self.candidate_authenticated {
            Some(BlockReason::CandidateNotAuthenticated)
        } else if !self.fresh_session_ready {
            Some(BlockReason::FreshSessionUnavailable)
        } else if !self.receiver_durable_offset_known {
            Some(BlockReason::DurableOffsetUnknown)
        } else if !self.coexistence_available && !self.allow_serial_switch {
            Some(BlockReason::SerialSwitchNotApproved)
        } else {
            None
        }
    }
}

/// Why a switch cannot be performed safely right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    CandidateNotAuthenticated,
    FreshSessionUnavailable,
    DurableOffsetUnknown,
    SerialSwitchNotApproved,
}

impl BlockReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CandidateNotAuthenticated => "CANDIDATE_NOT_AUTHENTICATED",
            Self::FreshSessionUnavailable => "FRESH_SESSION_UNAVAILABLE",
            Self::DurableOffsetUnknown => "DURABLE_OFFSET_UNKNOWN",
            Self::SerialSwitchNotApproved => "SERIAL_SWITCH_NOT_APPROVED",
        }
    }
}

/// One candidate as seen at a decision instant.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateRemaining {
    pub route: RouteClass,
    /// Estimated remaining seconds from now if switched to this candidate
    /// (including setup, handoff, replay and final work).
    pub remaining_s: f64,
    pub eligible: bool,
    pub preconditions: SwitchPreconditions,
}

/// Observation presented to the hysteresis controller at a decision instant.
#[derive(Debug, Clone, PartialEq)]
pub struct HandoverObservation {
    pub current_route: RouteClass,
    pub current_healthy: bool,
    /// Estimated remaining seconds if the current route keeps carrying data.
    pub current_remaining_s: f64,
    pub candidates: Vec<CandidateRemaining>,
}

/// Why the controller decided to stay on the current route.
#[derive(Debug, Clone, PartialEq)]
pub enum StayReason {
    NoEligibleCandidate,
    BelowThreshold { savings_s: f64, threshold_s: f64 },
    CooldownActive { remaining_s: f64 },
    VoluntaryUpgradeUsed,
    AwaitingConfirmation { retry_after_s: f64 },
}

impl StayReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NoEligibleCandidate => "no_eligible_candidate",
            Self::BelowThreshold { .. } => "below_threshold",
            Self::CooldownActive { .. } => "cooldown_active",
            Self::VoluntaryUpgradeUsed => "voluntary_upgrade_used",
            Self::AwaitingConfirmation { .. } => "awaiting_confirmation",
        }
    }
}

/// Advisory handover decision. It is never executed by this crate.
#[derive(Debug, Clone, PartialEq)]
pub enum HandoverDecision {
    Stay {
        reason: StayReason,
    },
    Switch {
        kind: SwitchKind,
        from: RouteClass,
        to: RouteClass,
        savings_s: f64,
        threshold_s: f64,
        current_remaining_s: f64,
        candidate_remaining_s: f64,
    },
    /// Safe handover could not be established: keep the current route and wait
    /// until the next file or reconnect after an interruption.
    Blocked {
        kind: SwitchKind,
        from: RouteClass,
        to: RouteClass,
        reason: BlockReason,
    },
}

impl HandoverDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stay { .. } => "stay",
            Self::Switch { .. } => "switch",
            Self::Blocked { .. } => "blocked",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct PendingCandidate {
    route: RouteClass,
    first_observed_s: f64,
}

/// Hysteresis controller implementing §06 handover rules.
///
/// * Stay on a healthy route unless a candidate saves at least
///   `max(1 s, 15% of remaining time)` in two consecutive estimates 500 ms apart.
/// * Begin each transfer with a 10 s cooldown and allow one voluntary upgrade
///   per file (`begin_file` resets the per-file allowance).
/// * Failures may trigger immediate recovery without threshold, cooldown or the
///   voluntary-upgrade allowance.
/// * A candidate that fails the safe-handover preconditions is skipped for the
///   rest of the file; it can be considered again on the next file or after an
///   interruption.
#[derive(Debug, Clone, PartialEq)]
pub struct HysteresisController {
    config: HysteresisConfig,
    current_route: Option<RouteClass>,
    cooldown_until_s: f64,
    voluntary_upgrades_this_file: u8,
    pending: Option<PendingCandidate>,
    blocked_this_file: BTreeSet<RouteClass>,
}

impl HysteresisController {
    pub fn new(config: HysteresisConfig) -> Self {
        Self {
            config,
            current_route: None,
            cooldown_until_s: 0.0,
            voluntary_upgrades_this_file: 0,
            pending: None,
            blocked_this_file: BTreeSet::new(),
        }
    }

    /// Start a transfer on `route` at `now_s`; the cooldown begins now.
    pub fn start(&mut self, now_s: f64, route: RouteClass) {
        self.current_route = Some(route);
        self.cooldown_until_s = now_s + self.config.cooldown_s;
        self.voluntary_upgrades_this_file = 0;
        self.pending = None;
        self.blocked_this_file.clear();
    }

    /// Begin the next file: resets the one-voluntary-upgrade allowance and
    /// clears per-file blocks. Cooldown and any in-flight confirmation streak
    /// persist so that a 500 ms confirmation is not lost between small files.
    pub fn begin_file(&mut self, _now_s: f64) {
        self.voluntary_upgrades_this_file = 0;
        self.blocked_this_file.clear();
    }

    /// Record that a failure recovery completed on `new_route` at `now_s`.
    /// Voluntary-upgrade allowance for this file is unchanged.
    pub fn on_failure_recovered(&mut self, now_s: f64, new_route: RouteClass) {
        self.current_route = Some(new_route);
        self.cooldown_until_s = now_s + self.config.cooldown_s;
        self.pending = None;
    }

    pub fn current_route(&self) -> Option<RouteClass> {
        self.current_route
    }

    pub fn voluntary_upgrades_this_file(&self) -> u8 {
        self.voluntary_upgrades_this_file
    }

    pub fn cooldown_until_s(&self) -> f64 {
        self.cooldown_until_s
    }

    pub fn blocked_this_file(&self) -> &BTreeSet<RouteClass> {
        &self.blocked_this_file
    }

    fn best_candidate<'a>(
        &self,
        candidates: &'a [CandidateRemaining],
        current_route: RouteClass,
        allow_current: bool,
    ) -> Option<&'a CandidateRemaining> {
        candidates
            .iter()
            .filter(|candidate| {
                candidate.eligible
                    && (allow_current || candidate.route != current_route)
                    && candidate.remaining_s.is_finite()
                    && candidate.remaining_s >= 0.0
                    && (allow_current || !self.blocked_this_file.contains(&candidate.route))
            })
            .min_by(|a, b| {
                a.remaining_s
                    .total_cmp(&b.remaining_s)
                    .then_with(|| a.route.cmp(&b.route))
            })
    }

    /// Observe the current state and return an advisory decision.
    pub fn observe(&mut self, now_s: f64, obs: &HandoverObservation) -> HandoverDecision {
        let current = obs.current_route;
        if !obs.current_healthy {
            let Some(best) = self.best_candidate(&obs.candidates, current, true).cloned() else {
                return HandoverDecision::Stay {
                    reason: StayReason::NoEligibleCandidate,
                };
            };
            if let Some(reason) = best.preconditions.blocking_reason() {
                self.pending = None;
                return HandoverDecision::Blocked {
                    kind: SwitchKind::FailureRecovery,
                    from: current,
                    to: best.route,
                    reason,
                };
            }
            let threshold_s = 0.0;
            let savings_s = obs.current_remaining_s - best.remaining_s;
            self.current_route = Some(best.route);
            self.cooldown_until_s = now_s + self.config.cooldown_s;
            self.pending = None;
            return HandoverDecision::Switch {
                kind: SwitchKind::FailureRecovery,
                from: current,
                to: best.route,
                savings_s,
                threshold_s,
                current_remaining_s: obs.current_remaining_s,
                candidate_remaining_s: best.remaining_s,
            };
        }

        if !obs.current_remaining_s.is_finite() || obs.current_remaining_s <= 0.0 {
            self.pending = None;
            return HandoverDecision::Stay {
                reason: StayReason::NoEligibleCandidate,
            };
        }

        let Some(best) = self
            .best_candidate(&obs.candidates, current, false)
            .cloned()
        else {
            self.pending = None;
            return HandoverDecision::Stay {
                reason: StayReason::NoEligibleCandidate,
            };
        };

        let savings_s = obs.current_remaining_s - best.remaining_s;
        let threshold_s = self
            .config
            .min_savings_s
            .max(self.config.min_savings_fraction * obs.current_remaining_s);
        if savings_s + EPSILON < threshold_s {
            self.pending = None;
            return HandoverDecision::Stay {
                reason: StayReason::BelowThreshold {
                    savings_s,
                    threshold_s,
                },
            };
        }

        if now_s + EPSILON < self.cooldown_until_s {
            self.pending = None;
            return HandoverDecision::Stay {
                reason: StayReason::CooldownActive {
                    remaining_s: self.cooldown_until_s - now_s,
                },
            };
        }

        if self.voluntary_upgrades_this_file >= self.config.max_voluntary_upgrades_per_file {
            self.pending = None;
            return HandoverDecision::Stay {
                reason: StayReason::VoluntaryUpgradeUsed,
            };
        }

        match &self.pending {
            Some(pending) if pending.route == best.route => {
                let elapsed_s = now_s - pending.first_observed_s;
                if elapsed_s + EPSILON >= self.config.confirm_interval_s {
                    if let Some(reason) = best.preconditions.blocking_reason() {
                        self.pending = None;
                        self.blocked_this_file.insert(best.route);
                        return HandoverDecision::Blocked {
                            kind: SwitchKind::VoluntaryUpgrade,
                            from: current,
                            to: best.route,
                            reason,
                        };
                    }
                    let _first = pending.first_observed_s;
                    self.pending = None;
                    self.voluntary_upgrades_this_file =
                        self.voluntary_upgrades_this_file.saturating_add(1);
                    self.current_route = Some(best.route);
                    self.cooldown_until_s = now_s + self.config.cooldown_s;
                    HandoverDecision::Switch {
                        kind: SwitchKind::VoluntaryUpgrade,
                        from: current,
                        to: best.route,
                        savings_s,
                        threshold_s,
                        current_remaining_s: obs.current_remaining_s,
                        candidate_remaining_s: best.remaining_s,
                    }
                } else {
                    HandoverDecision::Stay {
                        reason: StayReason::AwaitingConfirmation {
                            retry_after_s: (self.config.confirm_interval_s - elapsed_s).max(0.0),
                        },
                    }
                }
            }
            _ => {
                self.pending = Some(PendingCandidate {
                    route: best.route,
                    first_observed_s: now_s,
                });
                HandoverDecision::Stay {
                    reason: StayReason::AwaitingConfirmation {
                        retry_after_s: self.config.confirm_interval_s,
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(actual: f64, expected: f64, tolerance: f64) {
        assert!(
            (actual - expected).abs() <= tolerance,
            "expected {expected}, got {actual}"
        );
    }

    fn lan_cost(setup_s: f64, mb_s: f64) -> RouteCost {
        RouteCost {
            route: RouteClass::ExistingLan,
            transport: Transport::Tcp,
            remaining_route_setup_s: setup_s,
            wire_goodput_bps: mb_per_s(mb_s),
            handoff_cost_s: 0.0,
            basis: EstimateBasis::MeasuredEndToEnd,
        }
    }

    fn direct_cost(setup_s: f64, mb_s: f64) -> RouteCost {
        RouteCost {
            route: RouteClass::DirectQuic,
            transport: Transport::Udp,
            remaining_route_setup_s: setup_s,
            wire_goodput_bps: mb_per_s(mb_s),
            handoff_cost_s: 0.0,
            basis: EstimateBasis::MeasuredEndToEnd,
        }
    }

    fn safe_preconditions() -> SwitchPreconditions {
        SwitchPreconditions {
            candidate_authenticated: true,
            fresh_session_ready: true,
            receiver_durable_offset_known: true,
            coexistence_available: true,
            allow_serial_switch: false,
        }
    }

    fn candidate(route: RouteClass, remaining_s: f64) -> CandidateRemaining {
        CandidateRemaining {
            route,
            remaining_s,
            eligible: true,
            preconditions: safe_preconditions(),
        }
    }

    fn observation(
        current_route: RouteClass,
        healthy: bool,
        current_remaining_s: f64,
        candidates: Vec<CandidateRemaining>,
    ) -> HandoverObservation {
        HandoverObservation {
            current_route,
            current_healthy: healthy,
            current_remaining_s,
            candidates,
        }
    }

    #[test]
    fn spec_table_picks_earliest_start_to_finish_route() {
        // §06 illustrative payload table: LAN 0.1 s setup @ 40 MB/s, Direct 3 s @ 100 MB/s.
        let cases = [
            (10.0, 0.35, 3.10, RouteClass::ExistingLan),
            (100.0, 2.60, 4.00, RouteClass::ExistingLan),
            (500.0, 12.60, 8.00, RouteClass::DirectQuic),
            (1_000.0, 25.10, 13.00, RouteClass::DirectQuic),
        ];
        for (payload_mb, expected_lan, expected_direct, expected_route) in cases {
            let bytes = (payload_mb * DECIMAL_MB) as u64;
            let lan = estimate_prepared_file(bytes, 0.1, mb_per_s(40.0), 0.0).unwrap();
            let direct = estimate_prepared_file(bytes, 3.0, mb_per_s(100.0), 0.0).unwrap();
            approx(lan, expected_lan, 1e-9);
            approx(direct, expected_direct, 1e-9);
            let chosen = if lan <= direct {
                RouteClass::ExistingLan
            } else {
                RouteClass::DirectQuic
            };
            assert_eq!(chosen, expected_route, "payload {payload_mb} MB");

            let work = TransferWork::fresh_copy(bytes);
            let lan_est = estimate_finish(&work, &lan_cost(0.1, 40.0)).unwrap();
            let direct_est = estimate_finish(&work, &direct_cost(3.0, 100.0)).unwrap();
            let ordered = order_by_earliest_finish(vec![
                CandidateEstimate {
                    route: RouteClass::DirectQuic,
                    transport: Transport::Udp,
                    estimate: direct_est,
                    stats: RouteStats::Unknown {
                        prior: conservative_prior(
                            RouteClass::DirectQuic,
                            Transport::Udp,
                            Direction::Send,
                        ),
                    },
                },
                CandidateEstimate {
                    route: RouteClass::ExistingLan,
                    transport: Transport::Tcp,
                    estimate: lan_est,
                    stats: RouteStats::Unknown {
                        prior: conservative_prior(
                            RouteClass::ExistingLan,
                            Transport::Tcp,
                            Direction::Send,
                        ),
                    },
                },
            ]);
            assert_eq!(
                ordered[0].route, expected_route,
                "ordered payload {payload_mb} MB"
            );
        }
    }

    #[test]
    fn crossover_is_193_3_mb() {
        let crossover = crossover_bytes(0.1, mb_per_s(40.0), 3.0, mb_per_s(100.0))
            .unwrap()
            .unwrap();
        approx(crossover / DECIMAL_MB, 193.333_333_333_333_34, 1e-6);
        let below = (193.0 * DECIMAL_MB) as u64;
        let above = (194.0 * DECIMAL_MB) as u64;
        let lan_below = estimate_prepared_file(below, 0.1, mb_per_s(40.0), 0.0).unwrap();
        let direct_below = estimate_prepared_file(below, 3.0, mb_per_s(100.0), 0.0).unwrap();
        assert!(lan_below < direct_below);
        let lan_above = estimate_prepared_file(above, 0.1, mb_per_s(40.0), 0.0).unwrap();
        let direct_above = estimate_prepared_file(above, 3.0, mb_per_s(100.0), 0.0).unwrap();
        assert!(direct_above < lan_above);
        assert_eq!(
            crossover_bytes(0.1, mb_per_s(40.0), 0.1, mb_per_s(40.0)).unwrap(),
            None
        );
        // Direct with lower setup and higher rate never crosses.
        assert_eq!(
            crossover_bytes(3.0, mb_per_s(40.0), 0.1, mb_per_s(100.0)).unwrap(),
            None
        );
    }

    #[test]
    fn overlapped_scheduler_unit_test_finishes_1000mb_in_11_84s() {
        // §06: independent simultaneous setup. LAN moves 116 MB while Direct prepares.
        let preview = preview_overlap(
            (1_000.0 * DECIMAL_MB) as u64,
            lan_cost(0.1, 40.0),
            direct_cost(3.0, 100.0),
        )
        .unwrap();
        approx(preview.stay_finish_s, 25.10, 1e-9);
        approx(
            preview.bytes_moved_before_candidate_ready / DECIMAL_MB,
            116.0,
            1e-9,
        );
        approx(
            preview.remaining_bytes_at_candidate_ready / DECIMAL_MB,
            884.0,
            1e-9,
        );
        approx(preview.switch_finish_s, 11.84, 1e-9);
        approx(preview.earliest_finish_s, 11.84, 1e-9);

        // Real handoff cost and replay shift the ideal number upward.
        let mut with_handoff = direct_cost(3.0, 100.0);
        with_handoff.handoff_cost_s = 0.5;
        let costly = preview_overlap(
            (1_000.0 * DECIMAL_MB) as u64,
            lan_cost(0.1, 40.0),
            with_handoff,
        )
        .unwrap();
        approx(costly.switch_finish_s, 12.34, 1e-9);
        approx(costly.earliest_finish_s, 12.34, 1e-9);

        // 100 MB finishes faster staying on LAN; switching at t=3 would be worse.
        let small = preview_overlap(
            (100.0 * DECIMAL_MB) as u64,
            lan_cost(0.1, 40.0),
            direct_cost(3.0, 100.0),
        )
        .unwrap();
        approx(small.earliest_finish_s, 2.60, 1e-9);
        assert_eq!(small.earliest_finish_s, small.stay_finish_s);
    }

    #[test]
    fn pipeline_cost_model_sums_serial_phases_and_maxes_overlapped_ones() {
        let work = TransferWork {
            literal_wire_bytes: 100_000_000,
            control_bytes: 1_000_000,
            replay_bytes: 10_000_000,
            reusable_bytes: 500_000_000,
            output_bytes: 200_000_000,
            remaining_preparation_s: 2.0,
            remaining_sender_work_s: 1.5,
            final_commit_s: 0.5,
            risk_margin_s: 0.25,
        };
        let cost = RouteCost {
            route: RouteClass::ExistingLan,
            transport: Transport::Tcp,
            remaining_route_setup_s: 3.0,
            wire_goodput_bps: 20_000_000.0,
            handoff_cost_s: 0.5,
            basis: EstimateBasis::Pipeline {
                measured_local_read_bps: Some(100_000_000.0),
                measured_verify_write_bps: Some(50_000_000.0),
            },
        };
        let estimate = estimate_finish(&work, &cost).unwrap();
        approx(estimate.ready_s, 3.0, 1e-12);
        approx(estimate.network_s, 5.55, 1e-12);
        approx(estimate.local_s, 5.0, 1e-12);
        approx(estimate.receiver_s, 4.0, 1e-12);
        approx(estimate.sender_work_s, 1.5, 1e-12);
        approx(estimate.pipeline_s, 5.55, 1e-12);
        approx(estimate.handoff_cost_s, 0.5, 1e-12);
        approx(estimate.final_commit_s, 0.5, 1e-12);
        approx(estimate.risk_margin_s, 0.25, 1e-12);
        approx(estimate.finish_s, 3.0 + 5.55 + 0.5 + 0.5 + 0.25, 1e-12);
        assert!(!estimate.end_to_end_basis);

        // Receiver verify/write becomes the bottleneck when storage is slow.
        let mut slow_storage = cost.clone();
        slow_storage.basis = EstimateBasis::Pipeline {
            measured_local_read_bps: Some(100_000_000.0),
            measured_verify_write_bps: Some(2_000_000.0),
        };
        let bound = estimate_finish(&work, &slow_storage).unwrap();
        approx(bound.receiver_s, 100.0, 1e-12);
        approx(bound.pipeline_s, 100.0, 1e-12);
        approx(bound.finish_s, 3.0 + 100.0 + 0.5 + 0.5 + 0.25, 1e-12);

        // A measured end-to-end rate already includes local/receiver work.
        let mut e2e = cost.clone();
        e2e.basis = EstimateBasis::MeasuredEndToEnd;
        let end_to_end = estimate_finish(&work, &e2e).unwrap();
        approx(end_to_end.local_s, 0.0, 1e-12);
        approx(end_to_end.receiver_s, 0.0, 1e-12);
        approx(end_to_end.sender_work_s, 0.0, 1e-12);
        approx(end_to_end.pipeline_s, 5.55, 1e-12);
        approx(end_to_end.finish_s, 3.0 + 5.55 + 0.5 + 0.5 + 0.25, 1e-12);
        assert!(end_to_end.end_to_end_basis);
    }

    #[test]
    fn invalid_inputs_fail_closed() {
        let work = TransferWork::fresh_copy(1_000);
        let mut cost = direct_cost(1.0, 10.0);
        cost.wire_goodput_bps = 0.0;
        assert_eq!(
            estimate_finish(&work, &cost),
            Err(PlannerError::InvalidRate("wire_goodput_bps"))
        );
        cost.wire_goodput_bps = f64::NAN;
        assert!(estimate_finish(&work, &cost).is_err());
        let mut cost = direct_cost(-1.0, 10.0);
        cost.basis = EstimateBasis::MeasuredEndToEnd;
        assert_eq!(
            estimate_finish(&work, &cost),
            Err(PlannerError::InvalidDuration("remaining_route_setup_s"))
        );

        let reuse_work = TransferWork {
            literal_wire_bytes: 0,
            control_bytes: 0,
            replay_bytes: 0,
            reusable_bytes: 10,
            output_bytes: 10,
            remaining_preparation_s: 0.0,
            remaining_sender_work_s: 0.0,
            final_commit_s: 0.0,
            risk_margin_s: 0.0,
        };
        let pipeline_cost = RouteCost {
            route: RouteClass::ExistingLan,
            transport: Transport::Tcp,
            remaining_route_setup_s: 0.0,
            wire_goodput_bps: 1_000.0,
            handoff_cost_s: 0.0,
            basis: EstimateBasis::Pipeline {
                measured_local_read_bps: None,
                measured_verify_write_bps: Some(1_000.0),
            },
        };
        assert_eq!(
            estimate_finish(&reuse_work, &pipeline_cost),
            Err(PlannerError::MissingRate("measured_local_read_bps"))
        );
        assert!(estimate_prepared_file(10, 0.0, 0.0, 0.0).is_err());
        assert!(estimate_prepared_file(10, f64::INFINITY, 1.0, 0.0).is_err());
    }

    #[test]
    fn remaining_work_accounts_replay_from_durable_checkpoint() {
        let remaining = RemainingTransfer {
            file_bytes: 200,
            sent_bytes: 120,
            durable_bytes: 100,
            control_bytes_remaining: 4,
            output_bytes_remaining: 80,
            remaining_preparation_s: 0.5,
            remaining_sender_work_s: 0.0,
            final_commit_s: 0.1,
        };
        let staying = remaining.work_staying();
        assert_eq!(staying.literal_wire_bytes, 80);
        assert_eq!(staying.replay_bytes, 0);
        assert_eq!(staying.control_bytes, 4);
        assert_eq!(staying.output_bytes, 80);
        let switching = remaining.work_switching();
        assert_eq!(switching.literal_wire_bytes, 80);
        assert_eq!(switching.replay_bytes, 20);
        assert_eq!(switching.control_bytes, 4);

        // Durable offset can never exceed what was sent or the file length.
        let clamped = RemainingTransfer {
            file_bytes: 100,
            sent_bytes: 150,
            durable_bytes: 140,
            ..remaining
        };
        let still = clamped.work_staying();
        assert_eq!(still.literal_wire_bytes, 0);
        let switched = clamped.work_switching();
        assert_eq!(switched.literal_wire_bytes, 0);
        assert_eq!(switched.replay_bytes, 0);
    }

    #[test]
    fn histories_are_distinct_by_start_direction_workload_and_route() {
        let mut book = EstimateBook::new();
        let key = HistoryKey {
            route: RouteClass::ExistingLan,
            transport: Transport::Tcp,
            direction: Direction::Send,
            workload: WorkloadKind::LargeFile,
            start: StartCondition::Cold,
        };
        for (setup, goodput) in [(0.1, 40e6), (0.3, 60e6), (0.2, 50e6)] {
            book.record(
                key,
                HistorySample {
                    setup_s: setup,
                    goodput_bps: goodput,
                    success: true,
                    observed_at_s: 1.0,
                },
            )
            .unwrap();
        }
        book.record(
            key,
            HistorySample {
                setup_s: 9.0,
                goodput_bps: 1.0,
                success: false,
                observed_at_s: 2.0,
            },
        )
        .unwrap();
        let stats = book.stats(&key);
        approx(stats.setup_s(), 0.2, 1e-12);
        approx(stats.goodput_bps(), 50e6, 1e-6);
        approx(stats.failure_rate(), 0.25, 1e-12);
        assert_eq!(stats.samples(), 4);
        assert!(!stats.is_prior());
        assert_eq!(stats.confidence(), "measured_history");

        // Every dimension is a distinct history and starts from a conservative prior.
        let variants = [
            HistoryKey {
                start: StartCondition::Warm,
                ..key
            },
            HistoryKey {
                direction: Direction::Receive,
                ..key
            },
            HistoryKey {
                workload: WorkloadKind::SinglePhoto,
                ..key
            },
            HistoryKey {
                route: RouteClass::DirectQuic,
                transport: Transport::Udp,
                ..key
            },
        ];
        for variant in variants {
            assert_eq!(book.sample_count(&variant), 0);
            let prior = book.stats(&variant);
            assert!(prior.is_prior());
            assert_eq!(prior.samples(), 0);
            assert_eq!(prior.confidence(), "conservative_prior");
            assert!(prior.goodput_bps() > 0.0);
            assert!(prior.setup_s() > 0.0);
        }
        approx(
            book.stats(&HistoryKey {
                start: StartCondition::Warm,
                ..key
            })
            .goodput_bps(),
            mb_per_s(20.0),
            1e-6,
        );

        // Unknown routes begin with conservative (pessimistic) priors.
        let relay = conservative_prior(RouteClass::Relay, Transport::Tcp, Direction::Send);
        let direct = conservative_prior(RouteClass::DirectQuic, Transport::Udp, Direction::Send);
        assert!(relay.goodput_bps < direct.goodput_bps);
        assert!(relay.goodput_bps < mb_per_s(40.0));

        // All-failure history reports 100% failure and keeps prior rates.
        let failed_key = HistoryKey {
            workload: WorkloadKind::PhotoAlbum,
            ..key
        };
        book.record(
            failed_key,
            HistorySample {
                setup_s: 0.1,
                goodput_bps: 1.0,
                success: false,
                observed_at_s: 3.0,
            },
        )
        .unwrap();
        let failed = book.stats(&failed_key);
        approx(failed.failure_rate(), 1.0, 1e-12);
        approx(failed.goodput_bps(), mb_per_s(20.0), 1e-6);

        assert_eq!(
            book.record(
                key,
                HistorySample {
                    setup_s: -1.0,
                    goodput_bps: 1.0,
                    success: true,
                    observed_at_s: 0.0,
                }
            ),
            Err(PlannerError::InvalidSample("setup_s"))
        );
        assert!(EstimateBook::new().keys().next().is_none());
    }

    #[test]
    fn unknown_history_estimates_can_be_ordered_by_finish() {
        let work = TransferWork::fresh_copy((500.0 * DECIMAL_MB) as u64);
        let basis = EstimateBasis::MeasuredEndToEnd;
        let lan_stats = RouteStats::Unknown {
            prior: conservative_prior(RouteClass::ExistingLan, Transport::Tcp, Direction::Send),
        };
        let direct_stats = RouteStats::Unknown {
            prior: conservative_prior(RouteClass::DirectQuic, Transport::Udp, Direction::Send),
        };
        let lan_est = estimate_from_stats(
            &work,
            RouteClass::ExistingLan,
            Transport::Tcp,
            &lan_stats,
            lan_stats.setup_s(),
            0.0,
            basis,
        )
        .unwrap();
        let direct_est = estimate_from_stats(
            &work,
            RouteClass::DirectQuic,
            Transport::Udp,
            &direct_stats,
            direct_stats.setup_s(),
            0.0,
            basis,
        )
        .unwrap();
        // Conservative priors: LAN 1 s + 25 s = 26 s; Direct 3 s + 16.67 s = 19.67 s.
        approx(lan_est.finish_s, 26.0, 1e-9);
        approx(direct_est.finish_s, 3.0 + 500.0 / 30.0, 1e-9);
        let ordered = order_by_earliest_finish(vec![
            CandidateEstimate {
                route: RouteClass::ExistingLan,
                transport: Transport::Tcp,
                estimate: lan_est,
                stats: lan_stats,
            },
            CandidateEstimate {
                route: RouteClass::DirectQuic,
                transport: Transport::Udp,
                estimate: direct_est,
                stats: direct_stats,
            },
        ]);
        assert_eq!(ordered[0].route, RouteClass::DirectQuic);
        assert_eq!(ordered[0].stats.confidence(), "conservative_prior");
        assert_eq!(required_savings_s(100.0), 15.0);
        assert_eq!(required_savings_s(5.0), 1.0);
        assert_eq!(required_savings_s(0.0), 1.0);
    }

    #[test]
    fn hysteresis_requires_two_estimates_500ms_apart_above_threshold() {
        let mut controller = HysteresisController::new(HysteresisConfig::default());
        controller.start(0.0, RouteClass::ExistingLan);

        // 100 s remaining => threshold max(1, 15) = 15 s. Saving 14 s is not enough.
        let below = controller.observe(
            10.0,
            &observation(
                RouteClass::ExistingLan,
                true,
                100.0,
                vec![candidate(RouteClass::DirectQuic, 86.0)],
            ),
        );
        assert_eq!(
            below,
            HandoverDecision::Stay {
                reason: StayReason::BelowThreshold {
                    savings_s: 14.0,
                    threshold_s: 15.0
                }
            }
        );

        // Exactly 15 s saving qualifies and starts the confirmation window.
        let first = controller.observe(
            10.5,
            &observation(
                RouteClass::ExistingLan,
                true,
                100.0,
                vec![candidate(RouteClass::DirectQuic, 85.0)],
            ),
        );
        assert_eq!(
            first,
            HandoverDecision::Stay {
                reason: StayReason::AwaitingConfirmation { retry_after_s: 0.5 }
            }
        );

        // Too early: still waiting, no switch.
        let early = controller.observe(
            10.75,
            &observation(
                RouteClass::ExistingLan,
                true,
                100.0,
                vec![candidate(RouteClass::DirectQuic, 85.0)],
            ),
        );
        assert_eq!(
            early,
            HandoverDecision::Stay {
                reason: StayReason::AwaitingConfirmation {
                    retry_after_s: 0.25
                }
            }
        );

        // Second qualifying estimate 500 ms after the first confirms the upgrade.
        let switched = controller.observe(
            11.0,
            &observation(
                RouteClass::ExistingLan,
                true,
                100.0,
                vec![candidate(RouteClass::DirectQuic, 85.0)],
            ),
        );
        assert_eq!(
            switched,
            HandoverDecision::Switch {
                kind: SwitchKind::VoluntaryUpgrade,
                from: RouteClass::ExistingLan,
                to: RouteClass::DirectQuic,
                savings_s: 15.0,
                threshold_s: 15.0,
                current_remaining_s: 100.0,
                candidate_remaining_s: 85.0,
            }
        );
        assert_eq!(controller.current_route(), Some(RouteClass::DirectQuic));
        assert_eq!(controller.voluntary_upgrades_this_file(), 1);
        assert_eq!(controller.cooldown_until_s(), 21.0);

        // One voluntary upgrade per file: a later better route is refused.
        let again = controller.observe(
            30.0,
            &observation(
                RouteClass::DirectQuic,
                true,
                100.0,
                vec![candidate(RouteClass::WifiDirect, 10.0)],
            ),
        );
        assert_eq!(
            again,
            HandoverDecision::Stay {
                reason: StayReason::VoluntaryUpgradeUsed
            }
        );

        // Next file resets the allowance and clears pending state; cooldown has passed.
        controller.begin_file(31.0);
        let next_first = controller.observe(
            31.0,
            &observation(
                RouteClass::DirectQuic,
                true,
                100.0,
                vec![candidate(RouteClass::WifiDirect, 10.0)],
            ),
        );
        assert!(matches!(
            next_first,
            HandoverDecision::Stay {
                reason: StayReason::AwaitingConfirmation { .. }
            }
        ));
        let next_second = controller.observe(
            31.5,
            &observation(
                RouteClass::DirectQuic,
                true,
                100.0,
                vec![candidate(RouteClass::WifiDirect, 10.0)],
            ),
        );
        assert!(matches!(
            next_second,
            HandoverDecision::Switch {
                kind: SwitchKind::VoluntaryUpgrade,
                to: RouteClass::WifiDirect,
                ..
            }
        ));
        assert_eq!(controller.voluntary_upgrades_this_file(), 1);
    }

    #[test]
    fn interrupted_streak_resets_and_small_jobs_use_one_second_floor() {
        let mut controller = HysteresisController::new(HysteresisConfig::default());
        controller.start(0.0, RouteClass::ExistingLan);
        // 15 s saving at t=10, then only 14 s at t=10.5 resets the streak.
        assert!(matches!(
            controller.observe(
                10.0,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![candidate(RouteClass::DirectQuic, 85.0)]
                )
            ),
            HandoverDecision::Stay {
                reason: StayReason::AwaitingConfirmation { .. }
            }
        ));
        assert!(matches!(
            controller.observe(
                10.5,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![candidate(RouteClass::DirectQuic, 86.0)]
                )
            ),
            HandoverDecision::Stay {
                reason: StayReason::BelowThreshold { .. }
            }
        ));
        assert!(matches!(
            controller.observe(
                11.0,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![candidate(RouteClass::DirectQuic, 85.0)]
                )
            ),
            HandoverDecision::Stay {
                reason: StayReason::AwaitingConfirmation { .. }
            }
        ));
        assert!(matches!(
            controller.observe(
                11.5,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![candidate(RouteClass::DirectQuic, 85.0)]
                )
            ),
            HandoverDecision::Switch { .. }
        ));

        // Remaining 5 s => threshold max(1, 0.75) = 1 s.
        let mut small = HysteresisController::new(HysteresisConfig::default());
        small.start(0.0, RouteClass::ExistingLan);
        match small.observe(
            10.0,
            &observation(
                RouteClass::ExistingLan,
                true,
                5.0,
                vec![candidate(RouteClass::DirectQuic, 4.01)],
            ),
        ) {
            HandoverDecision::Stay {
                reason:
                    StayReason::BelowThreshold {
                        savings_s,
                        threshold_s,
                    },
            } => {
                approx(savings_s, 0.99, 1e-12);
                approx(threshold_s, 1.0, 1e-12);
            }
            other => panic!("expected below threshold, got {other:?}"),
        }
        assert!(matches!(
            small.observe(
                10.5,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    5.0,
                    vec![candidate(RouteClass::DirectQuic, 4.0)]
                )
            ),
            HandoverDecision::Stay {
                reason: StayReason::AwaitingConfirmation { .. }
            }
        ));
        assert!(matches!(
            small.observe(
                11.0,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    5.0,
                    vec![candidate(RouteClass::DirectQuic, 4.0)]
                )
            ),
            HandoverDecision::Switch { .. }
        ));
    }

    #[test]
    fn ten_second_cooldown_blocks_early_voluntary_upgrades() {
        let mut controller = HysteresisController::new(HysteresisConfig::default());
        controller.start(0.0, RouteClass::ExistingLan);
        let early = controller.observe(
            9.5,
            &observation(
                RouteClass::ExistingLan,
                true,
                100.0,
                vec![candidate(RouteClass::DirectQuic, 10.0)],
            ),
        );
        assert_eq!(
            early,
            HandoverDecision::Stay {
                reason: StayReason::CooldownActive { remaining_s: 0.5 }
            }
        );
        let still_early = controller.observe(
            9.9,
            &observation(
                RouteClass::ExistingLan,
                true,
                100.0,
                vec![candidate(RouteClass::DirectQuic, 10.0)],
            ),
        );
        assert!(matches!(
            still_early,
            HandoverDecision::Stay {
                reason: StayReason::CooldownActive { .. }
            }
        ));
        // Cooldown ends at exactly 10.0 s; first estimate starts the streak.
        let first = controller.observe(
            10.0,
            &observation(
                RouteClass::ExistingLan,
                true,
                100.0,
                vec![candidate(RouteClass::DirectQuic, 10.0)],
            ),
        );
        assert!(matches!(
            first,
            HandoverDecision::Stay {
                reason: StayReason::AwaitingConfirmation { .. }
            }
        ));
        let second = controller.observe(
            10.5,
            &observation(
                RouteClass::ExistingLan,
                true,
                100.0,
                vec![candidate(RouteClass::DirectQuic, 10.0)],
            ),
        );
        assert!(matches!(
            second,
            HandoverDecision::Switch {
                kind: SwitchKind::VoluntaryUpgrade,
                ..
            }
        ));
    }

    #[test]
    fn failures_trigger_immediate_recovery_without_threshold_or_cooldown() {
        let mut controller = HysteresisController::new(HysteresisConfig::default());
        controller.start(0.0, RouteClass::ExistingLan);
        let recovered = controller.observe(
            1.0,
            &observation(
                RouteClass::ExistingLan,
                false,
                250.0,
                vec![
                    candidate(RouteClass::DirectQuic, 120.0),
                    candidate(RouteClass::WifiDirect, 20.0),
                ],
            ),
        );
        assert_eq!(
            recovered,
            HandoverDecision::Switch {
                kind: SwitchKind::FailureRecovery,
                from: RouteClass::ExistingLan,
                to: RouteClass::WifiDirect,
                savings_s: 230.0,
                threshold_s: 0.0,
                current_remaining_s: 250.0,
                candidate_remaining_s: 20.0,
            }
        );
        assert_eq!(controller.current_route(), Some(RouteClass::WifiDirect));
        assert_eq!(controller.voluntary_upgrades_this_file(), 0);
        assert_eq!(controller.cooldown_until_s(), 11.0);

        // A failed route may recover onto its own repaired route.
        let mut repair = HysteresisController::new(HysteresisConfig::default());
        repair.start(0.0, RouteClass::ExistingLan);
        let same = repair.observe(
            5.0,
            &observation(
                RouteClass::ExistingLan,
                false,
                100.0,
                vec![candidate(RouteClass::ExistingLan, 30.0)],
            ),
        );
        assert!(matches!(
            same,
            HandoverDecision::Switch {
                kind: SwitchKind::FailureRecovery,
                to: RouteClass::ExistingLan,
                ..
            }
        ));

        // Unsafe recovery is blocked rather than forced; no eligible candidate stays.
        let mut unsafe_recovery = HysteresisController::new(HysteresisConfig::default());
        unsafe_recovery.start(0.0, RouteClass::ExistingLan);
        let mut bad = candidate(RouteClass::DirectQuic, 10.0);
        bad.preconditions.fresh_session_ready = false;
        assert_eq!(
            unsafe_recovery.observe(
                1.0,
                &observation(RouteClass::ExistingLan, false, 100.0, vec![bad])
            ),
            HandoverDecision::Blocked {
                kind: SwitchKind::FailureRecovery,
                from: RouteClass::ExistingLan,
                to: RouteClass::DirectQuic,
                reason: BlockReason::FreshSessionUnavailable,
            }
        );
        let none = unsafe_recovery.observe(
            2.0,
            &observation(RouteClass::ExistingLan, false, 100.0, vec![]),
        );
        assert_eq!(
            none,
            HandoverDecision::Stay {
                reason: StayReason::NoEligibleCandidate
            }
        );
    }

    #[test]
    fn unsafe_handover_waits_until_next_file_and_rechecks_preconditions() {
        let mut controller = HysteresisController::new(HysteresisConfig::default());
        controller.start(0.0, RouteClass::ExistingLan);
        let mut unauthenticated = candidate(RouteClass::DirectQuic, 10.0);
        unauthenticated.preconditions.candidate_authenticated = false;
        assert!(matches!(
            controller.observe(
                10.0,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![unauthenticated.clone()]
                )
            ),
            HandoverDecision::Stay {
                reason: StayReason::AwaitingConfirmation { .. }
            }
        ));
        assert_eq!(
            controller.observe(
                10.5,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![unauthenticated.clone()]
                )
            ),
            HandoverDecision::Blocked {
                kind: SwitchKind::VoluntaryUpgrade,
                from: RouteClass::ExistingLan,
                to: RouteClass::DirectQuic,
                reason: BlockReason::CandidateNotAuthenticated,
            }
        );
        assert!(controller
            .blocked_this_file()
            .contains(&RouteClass::DirectQuic));
        assert_eq!(controller.voluntary_upgrades_this_file(), 0);
        // Still the same file: the blocked candidate is skipped, so no repeated switch attempts.
        assert_eq!(
            controller.observe(
                11.0,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![unauthenticated.clone()]
                )
            ),
            HandoverDecision::Stay {
                reason: StayReason::NoEligibleCandidate
            }
        );
        // A failure still allows immediate recovery if the candidate is safe now.
        let recovered = controller.observe(
            12.0,
            &observation(
                RouteClass::ExistingLan,
                false,
                100.0,
                vec![candidate(RouteClass::DirectQuic, 10.0)],
            ),
        );
        assert!(matches!(
            recovered,
            HandoverDecision::Switch {
                kind: SwitchKind::FailureRecovery,
                to: RouteClass::DirectQuic,
                ..
            }
        ));

        // Fresh controller: next file clears the block and retries.
        let mut next = HysteresisController::new(HysteresisConfig::default());
        next.start(0.0, RouteClass::ExistingLan);
        next.observe(
            10.0,
            &observation(
                RouteClass::ExistingLan,
                true,
                100.0,
                vec![unauthenticated.clone()],
            ),
        );
        assert!(matches!(
            next.observe(
                10.5,
                &observation(RouteClass::ExistingLan, true, 100.0, vec![unauthenticated])
            ),
            HandoverDecision::Blocked { .. }
        ));
        next.begin_file(11.0);
        assert!(next.blocked_this_file().is_empty());
        assert!(matches!(
            next.observe(
                11.0,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![candidate(RouteClass::DirectQuic, 10.0)]
                )
            ),
            HandoverDecision::Stay {
                reason: StayReason::AwaitingConfirmation { .. }
            }
        ));
        assert!(matches!(
            next.observe(
                11.5,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![candidate(RouteClass::DirectQuic, 10.0)]
                )
            ),
            HandoverDecision::Switch {
                kind: SwitchKind::VoluntaryUpgrade,
                ..
            }
        ));

        // Each precondition maps to a distinct blocking reason.
        let base = SwitchPreconditions {
            candidate_authenticated: true,
            fresh_session_ready: true,
            receiver_durable_offset_known: true,
            coexistence_available: true,
            allow_serial_switch: false,
        };
        assert!(base.safe_for_switch());
        assert_eq!(
            SwitchPreconditions {
                candidate_authenticated: false,
                ..base
            }
            .blocking_reason(),
            Some(BlockReason::CandidateNotAuthenticated)
        );
        assert_eq!(
            SwitchPreconditions {
                fresh_session_ready: false,
                ..base
            }
            .blocking_reason(),
            Some(BlockReason::FreshSessionUnavailable)
        );
        assert_eq!(
            SwitchPreconditions {
                receiver_durable_offset_known: false,
                ..base
            }
            .blocking_reason(),
            Some(BlockReason::DurableOffsetUnknown)
        );
        let serial = SwitchPreconditions {
            coexistence_available: false,
            allow_serial_switch: false,
            ..base
        };
        assert_eq!(
            serial.blocking_reason(),
            Some(BlockReason::SerialSwitchNotApproved)
        );
        let approved_serial = SwitchPreconditions {
            coexistence_available: false,
            allow_serial_switch: true,
            ..base
        };
        assert!(approved_serial.safe_for_switch());
        assert_eq!(
            BlockReason::SerialSwitchNotApproved.as_str(),
            "SERIAL_SWITCH_NOT_APPROVED"
        );
    }

    #[test]
    fn ineligible_and_invalid_observations_never_switch() {
        let mut controller = HysteresisController::new(HysteresisConfig::default());
        controller.start(0.0, RouteClass::ExistingLan);
        let mut ineligible = candidate(RouteClass::DirectQuic, 1.0);
        ineligible.eligible = false;
        assert_eq!(
            controller.observe(
                10.0,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    100.0,
                    vec![ineligible, candidate(RouteClass::ExistingLan, 1.0)]
                )
            ),
            HandoverDecision::Stay {
                reason: StayReason::NoEligibleCandidate
            }
        );
        assert!(matches!(
            controller.observe(
                10.0,
                &observation(
                    RouteClass::ExistingLan,
                    true,
                    f64::NAN,
                    vec![candidate(RouteClass::DirectQuic, 1.0)]
                )
            ),
            HandoverDecision::Stay {
                reason: StayReason::NoEligibleCandidate
            }
        ));
        assert_eq!(
            StayReason::VoluntaryUpgradeUsed.as_str(),
            "voluntary_upgrade_used"
        );
        assert_eq!(SwitchKind::FailureRecovery.as_str(), "failure_recovery");
        assert!(matches!(
            HandoverDecision::Blocked {
                kind: SwitchKind::VoluntaryUpgrade,
                from: RouteClass::ExistingLan,
                to: RouteClass::DirectQuic,
                reason: BlockReason::DurableOffsetUnknown
            }
            .as_str(),
            "blocked"
        ));
    }
}
