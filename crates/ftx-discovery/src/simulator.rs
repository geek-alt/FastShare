//! Offline replay simulator for completion-based route switching (M3, E06).
//!
//! The simulator is deterministic and purely local. It never opens a socket,
//! performs a handover or changes a route. A [`Trace`] describes a transfer and
//! its candidate routes arriving at different times; each policy is replayed on
//! the same trace (and, for paired trials, the same seeded perturbation).
//!
//! Built-in workloads are **synthetic** planning scenarios, clearly labelled
//! `synthetic: true`. They are not device measurements and are not used as
//! default production parameters.
//!
//! Semantics used by the replay:
//! * The completion-based policy starts on the earliest-ready route and prepares
//!   coexisting candidates in the background. It then asks the §06 hysteresis
//!   controller for advice every 500 ms.
//! * A route with `coexistence == false` is prepared only when it becomes the
//!   active route, or serially on switch when the user approved it.
//! * Durable checkpoints advance every `checkpoint_bytes` or
//!   `checkpoint_seconds`, whichever comes first, and at file completion. When a
//!   switch or failure happens, bytes sent past the receiver's durable offset are
//!   replayed from that offset through a fresh session (v1 `RESUME_QUERY`).
//! * Each new session gets a writer generation. A late write from the previous
//!   generation is rejected before it can touch the durable offset.
//! * A failure while a handover is pending or in progress is a takeover failure:
//!   it is counted, the old route is marked failed, and the fresh-session
//!   handshake is restarted from the loss instant when needed.

use std::fmt::Write as _;

use crate::capability::{percentile_nearest_rank, Direction, RouteClass};
use crate::planner::{
    estimate_finish, CandidateRemaining, EstimateBasis, HandoverDecision, HandoverObservation,
    HysteresisConfig, HysteresisController, PlannerError, RemainingTransfer, RouteCost, SwitchKind,
    SwitchPreconditions, TransferWork, WorkloadKind,
};
use crate::Transport;

/// Schema version of emitted JSON Lines events.
pub const SIM_SCHEMA_VERSION: u32 = 1;
/// Decision cadence for the completion-based policy.
pub const DEFAULT_DECISION_INTERVAL_S: f64 = 0.5;
/// Default simulation deadline.
pub const DEFAULT_MAX_TIME_S: f64 = 3600.0;
/// Tolerance for time comparisons.
const EPS: f64 = 1e-9;

// ---------------------------------------------------------------------------
// Deterministic PRNG and trace perturbation
// ---------------------------------------------------------------------------

/// Small deterministic SplitMix64 generator for reproducible paired trials.
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    fn signed(&mut self) -> f64 {
        self.next_f64() * 2.0 - 1.0
    }
}

/// Derive the perturbation seed for one paired trial.
pub fn mix_seed(seed: u64, trial: u32) -> u64 {
    let mut rng = SplitMix64::new(seed ^ (trial as u64).wrapping_mul(0xD1B5_4A32_D192_ED03));
    rng.next_u64()
}

/// Per-trial multiplicative variation applied identically to all policies.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Jitter {
    /// Fractional ± variation of route goodput (0.08 = ±8%).
    pub goodput_pct: f64,
    /// Fractional ± variation of route arrival/setup times.
    pub setup_pct: f64,
}

impl Jitter {
    pub const NONE: Self = Self {
        goodput_pct: 0.0,
        setup_pct: 0.0,
    };

    pub fn is_none(&self) -> bool {
        self.goodput_pct == 0.0 && self.setup_pct == 0.0
    }
}

/// Apply a deterministic per-trial perturbation to a copy of `trace`.
pub fn perturb_trace(trace: &Trace, trial_seed: u64, jitter: &Jitter) -> Trace {
    let mut out = trace.clone();
    out.seed = trial_seed;
    if jitter.is_none() {
        return out;
    }
    let goodput_pct = jitter.goodput_pct.clamp(0.0, 0.95);
    let setup_pct = jitter.setup_pct.clamp(0.0, 0.95);
    let mut rng = SplitMix64::new(trial_seed ^ 0x5EED_5EED_5EED_5EED);
    for route in &mut out.routes {
        let goodput_factor = 1.0 + rng.signed() * goodput_pct;
        route.goodput_bps = (route.goodput_bps * goodput_factor).max(1.0);
        let setup_factor = (1.0 + rng.signed() * setup_pct).max(0.05);
        route.setup_s *= setup_factor;
        route.arrival_s *= setup_factor;
    }
    out
}

// ---------------------------------------------------------------------------
// Writer generation gate
// ---------------------------------------------------------------------------

/// Evidence that a write came from a stale writer generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleWriter {
    pub generation: u64,
    pub current: u64,
}

/// Exclusive writer generation gate for one transfer/file.
///
/// A new session calls [`WriterGate::begin_generation`]; writes are accepted only
/// for the current active generation. Stale generations are rejected before
/// they can reach the durable offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterGate {
    generation: u64,
    active: bool,
}

impl WriterGate {
    pub fn new() -> Self {
        Self {
            generation: 0,
            active: false,
        }
    }

    /// Grant ownership to a new session generation. Earlier generations become stale.
    pub fn begin_generation(&mut self) -> u64 {
        self.generation = self.generation.saturating_add(1);
        self.active = true;
        self.generation
    }

    /// Reject all outstanding writes until a new generation is granted.
    pub fn quiesce(&mut self) {
        self.active = false;
    }

    pub fn current_generation(&self) -> u64 {
        self.generation
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn accepts(&self, generation: u64) -> bool {
        self.active && generation == self.generation
    }

    /// Durable-write attempt: `Ok` only for the current active generation.
    /// The caller only advances its durable offset after `Ok`.
    pub fn apply_durable_write(&self, generation: u64, _offset: u64) -> Result<(), StaleWriter> {
        if self.accepts(generation) {
            Ok(())
        } else {
            Err(StaleWriter {
                generation,
                current: self.generation,
            })
        }
    }
}

impl Default for WriterGate {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Trace model
// ---------------------------------------------------------------------------

/// A single forced-loss trigger for a route. Each route fires at most once.
#[derive(Debug, Clone, PartialEq)]
pub enum FailureTrigger {
    /// Route fails when it is active at or after `t_s` (seconds since run start).
    AtTime { t_s: f64 },
    /// Route fails after sending `bytes` payload bytes in the current session.
    AfterActiveBytes { bytes: u64 },
    /// Route fails when a handover away from it starts (optionally only to `to`).
    WhenSwitchStarts { to: Option<String> },
}

/// Candidate route profile in a replay trace.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteProfile {
    pub id: String,
    pub class: RouteClass,
    pub transport: Transport,
    /// When the candidate can start preparing (seconds since run start).
    pub arrival_s: f64,
    /// Route setup duration once preparation starts.
    pub setup_s: f64,
    /// Sustained goodput in bytes per second.
    pub goodput_bps: f64,
    /// Route setup/data can coexist with another active route.
    pub coexistence: bool,
    /// User approved a serial/disruptive switch when coexistence is unavailable.
    pub allow_serial_switch: bool,
    /// Optional forced failure.
    pub failure: Option<FailureTrigger>,
    /// Time after failure until the route is usable again; `None` = never.
    pub repair_s: Option<f64>,
}

/// Synthetic or recorded transfer trace. All built-in cases set `synthetic: true`.
#[derive(Debug, Clone, PartialEq)]
pub struct Trace {
    pub id: String,
    pub label: String,
    pub synthetic: bool,
    pub seed: u64,
    pub direction: Direction,
    pub workload: WorkloadKind,
    pub files: Vec<u64>,
    pub control_bytes_per_file: u64,
    pub preparation_s: f64,
    pub file_commit_s: f64,
    pub final_commit_s: f64,
    pub risk_margin_s: f64,
    pub checkpoint_bytes: u64,
    pub checkpoint_seconds: f64,
    pub handover_cost_s: f64,
    pub verify_write_bps: Option<f64>,
    pub local_read_bps: Option<f64>,
    pub max_time_s: f64,
    pub routes: Vec<RouteProfile>,
}

impl Trace {
    pub fn total_bytes(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |total, bytes| total.saturating_add(*bytes))
    }

    pub fn route_index(&self, class: RouteClass) -> Option<usize> {
        self.routes.iter().position(|route| route.class == class)
    }

    /// Validate all simulation inputs. Invalid traces fail closed with `INVALID_TRACE`.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("trace id must not be empty".into());
        }
        if self.files.is_empty() {
            return Err("trace needs at least one file".into());
        }
        if self.files.contains(&0) {
            return Err("file sizes must be positive".into());
        }
        if self
            .files
            .iter()
            .try_fold(0u64, |total, bytes| total.checked_add(*bytes))
            .is_none()
        {
            return Err("total byte count overflows u64".into());
        }
        for (name, value) in [
            ("preparation_s", self.preparation_s),
            ("file_commit_s", self.file_commit_s),
            ("final_commit_s", self.final_commit_s),
            ("risk_margin_s", self.risk_margin_s),
            ("handover_cost_s", self.handover_cost_s),
        ] {
            if !value.is_finite() || value < 0.0 {
                return Err(format!("{name} must be finite and non-negative"));
            }
        }
        if self.checkpoint_bytes == 0 {
            return Err("checkpoint_bytes must be positive".into());
        }
        if !self.checkpoint_seconds.is_finite() || self.checkpoint_seconds <= 0.0 {
            return Err("checkpoint_seconds must be finite and positive".into());
        }
        if !self.max_time_s.is_finite() || self.max_time_s <= 0.0 {
            return Err("max_time_s must be finite and positive".into());
        }
        for (name, rate) in [
            ("verify_write_bps", self.verify_write_bps),
            ("local_read_bps", self.local_read_bps),
        ] {
            if let Some(rate) = rate {
                if !rate.is_finite() || rate <= 0.0 {
                    return Err(format!("{name} must be finite and positive when set"));
                }
            }
        }
        if self.routes.is_empty() {
            return Err("trace needs at least one route".into());
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut classes = std::collections::BTreeSet::new();
        for route in &self.routes {
            if route.id.trim().is_empty() {
                return Err("route id must not be empty".into());
            }
            if !ids.insert(route.id.as_str()) {
                return Err(format!("duplicate route id '{}'", route.id));
            }
            if !classes.insert(route.class) {
                return Err(format!("duplicate route class {}", route.class.as_str()));
            }
            for (name, value) in [("arrival_s", route.arrival_s), ("setup_s", route.setup_s)] {
                if !value.is_finite() || value < 0.0 {
                    return Err(format!(
                        "route {} {name} must be finite and non-negative",
                        route.id
                    ));
                }
            }
            if !route.goodput_bps.is_finite() || route.goodput_bps <= 0.0 {
                return Err(format!(
                    "route {} goodput must be finite and positive",
                    route.id
                ));
            }
            if let Some(repair) = route.repair_s {
                if !repair.is_finite() || repair < 0.0 {
                    return Err(format!(
                        "route {} repair_s must be finite and non-negative",
                        route.id
                    ));
                }
            }
            match &route.failure {
                Some(FailureTrigger::AtTime { t_s }) if !t_s.is_finite() || *t_s < 0.0 => {
                    return Err(format!(
                        "route {} failure time must be finite and non-negative",
                        route.id
                    ));
                }
                Some(FailureTrigger::AfterActiveBytes { bytes }) if *bytes == 0 => {
                    return Err(format!(
                        "route {} AfterActiveBytes must be positive",
                        route.id
                    ));
                }
                Some(FailureTrigger::WhenSwitchStarts { to: Some(target) })
                    if !ids.contains(target.as_str())
                        && !self.routes.iter().any(|r| r.id == *target) =>
                {
                    return Err(format!(
                        "route {} switch failure targets unknown route '{}'",
                        route.id, target
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Machine-readable events and independent evaluator
// ---------------------------------------------------------------------------

/// One stage-transition record in the JSON Lines event log (§13.D).
#[derive(Debug, Clone, PartialEq)]
pub struct RunEvent {
    pub schema_version: u32,
    pub run_id: String,
    pub variant: String,
    pub policy: String,
    pub seed: u64,
    pub trial: u32,
    pub direction: &'static str,
    pub workload_id: String,
    pub synthetic: bool,
    pub total_bytes: u64,
    pub route: Option<String>,
    pub route_evidence: String,
    pub t_s: f64,
    pub stage: &'static str,
    pub bytes_sent: u64,
    pub bytes_durable: u64,
    pub bytes_replayed: u64,
    pub handovers: u32,
    pub resource_samples: Option<&'static str>,
    pub result: Option<&'static str>,
    pub reason_code: String,
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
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
    out
}

fn json_f64(value: f64) -> String {
    if value.is_finite() {
        format!("{value}")
    } else {
        "null".to_string()
    }
}

/// Serialize one event as a single JSON object (no trailing newline).
pub fn event_to_json(event: &RunEvent) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"run_id\":\"{}\",\"variant\":\"{}\",\"policy\":\"{}\",\"seed\":{},\"trial\":{},\"direction\":\"{}\",\"workload_id\":\"{}\",\"synthetic\":{},\"total_bytes\":{},\"route\":{},\"route_evidence\":\"{}\",\"t_s\":{},\"stage\":\"{}\",\"bytes_sent\":{},\"bytes_durable\":{},\"bytes_replayed\":{},\"handovers\":{},\"resource_samples\":null,\"result\":{},\"reason_code\":\"{}\"}}",
        event.schema_version,
        json_escape(&event.run_id),
        json_escape(&event.variant),
        json_escape(&event.policy),
        event.seed,
        event.trial,
        event.direction,
        json_escape(&event.workload_id),
        event.synthetic,
        event.total_bytes,
        event
            .route
            .as_ref()
            .map(|route| format!("\"{}\"", json_escape(route)))
            .unwrap_or_else(|| "null".to_string()),
        json_escape(&event.route_evidence),
        json_f64(event.t_s),
        event.stage,
        event.bytes_sent,
        event.bytes_durable,
        event.bytes_replayed,
        event.handovers,
        event
            .result
            .map(|result| format!("\"{}\"", json_escape(result)))
            .unwrap_or_else(|| "null".to_string()),
        json_escape(&event.reason_code),
    );
    out
}

/// Serialize events as JSON Lines (each event followed by a newline).
pub fn events_to_jsonl(events: &[RunEvent]) -> String {
    let mut out = String::new();
    for event in events {
        out.push_str(&event_to_json(event));
        out.push('\n');
    }
    out
}

/// Verdict recomputed from immutable raw events alone.
#[derive(Debug, Clone, PartialEq)]
pub struct RecomputedVerdict {
    pub run_id: String,
    pub variant: String,
    pub success: bool,
    pub elapsed_s: f64,
    pub bytes_sent: u64,
    pub bytes_durable: u64,
    pub bytes_replayed: u64,
    pub handovers: u32,
    pub reason_code: String,
    pub consistent: bool,
}

/// Independently recompute a run's verdict from its JSONL-style event records.
///
/// Returns `Err` when the records are internally inconsistent (monotonicity,
/// schema, missing terminal event, success without the full durable byte count).
pub fn recompute_verdict(events: &[RunEvent]) -> Result<RecomputedVerdict, String> {
    let first = events
        .first()
        .ok_or_else(|| "empty event log".to_string())?;
    let last = events.last().ok_or_else(|| "empty event log".to_string())?;
    if first.stage != "run_start" {
        return Err("event log must start with run_start".into());
    }
    if last.stage != "run_complete" {
        return Err("event log must end with run_complete".into());
    }
    let mut previous = first;
    for event in events {
        if event.schema_version != SIM_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema version {}",
                event.schema_version
            ));
        }
        if event.run_id != first.run_id || event.variant != first.variant {
            return Err("mixed run_id or variant inside one event stream".into());
        }
        if !event.t_s.is_finite() || event.t_s < 0.0 {
            return Err("non-finite or negative event timestamp".into());
        }
        if event.t_s + EPS < previous.t_s {
            return Err("event timestamps move backwards".into());
        }
        if event.bytes_sent < previous.bytes_sent
            || event.bytes_durable < previous.bytes_durable
            || event.bytes_replayed < previous.bytes_replayed
            || event.handovers < previous.handovers
        {
            return Err("byte or handover counters move backwards".into());
        }
        if event.bytes_durable > event.total_bytes {
            return Err("durable bytes exceed total bytes".into());
        }
        previous = event;
    }
    let result = last
        .result
        .ok_or_else(|| "terminal event has no result".to_string())?;
    let success = match result {
        "success" => {
            if last.reason_code != "OK" {
                return Err("success must carry reason code OK".into());
            }
            if last.bytes_durable != last.total_bytes {
                return Err("success reported before every byte was durable".into());
            }
            // A failed route failure event must exist if there were failures; counters only.
            true
        }
        "failure" => {
            if last.reason_code == "OK" {
                return Err("failure must not carry reason code OK".into());
            }
            false
        }
        other => return Err(format!("unknown terminal result '{other}'")),
    };
    Ok(RecomputedVerdict {
        run_id: last.run_id.clone(),
        variant: last.variant.clone(),
        success,
        elapsed_s: last.t_s,
        bytes_sent: last.bytes_sent,
        bytes_durable: last.bytes_durable,
        bytes_replayed: last.bytes_replayed,
        handovers: last.handovers,
        reason_code: last.reason_code.clone(),
        consistent: true,
    })
}

// ---------------------------------------------------------------------------
// Policies, results and summaries
// ---------------------------------------------------------------------------

/// Policies compared by the E06 replay simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Policy {
    /// Start earliest-ready, prepare candidates, apply §06 hysteresis.
    CompletionBased,
    /// Best single-route policy restricted to `ExistingLan`; fixed and never switches.
    AlwaysLan,
    /// Best single-route policy restricted to `DirectQuic`; waits for it and never switches.
    AlwaysDirect,
    /// Oracle baseline: the best feasible single fixed route for this trace.
    BestFixed,
    /// Raw single-route fixed replay (used internally as the basis for the other
    /// fixed comparators; not part of [`Policy::ALL`] summaries).
    FixedRoute,
}

impl Policy {
    pub const ALL: [Policy; 4] = [
        Policy::CompletionBased,
        Policy::AlwaysLan,
        Policy::AlwaysDirect,
        Policy::BestFixed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompletionBased => "completion_based",
            Self::AlwaysLan => "always_lan",
            Self::AlwaysDirect => "always_direct",
            Self::BestFixed => "best_fixed",
            Self::FixedRoute => "fixed_route",
        }
    }
}

/// Result of replaying one policy on one trace.
#[derive(Debug, Clone, PartialEq)]
pub struct RunResult {
    pub trace_id: String,
    pub synthetic: bool,
    pub policy: Policy,
    pub variant: String,
    pub trial: u32,
    pub seed: u64,
    pub chosen_fixed_route: Option<String>,
    pub success: bool,
    pub reason_code: String,
    pub elapsed_s: f64,
    pub total_bytes: u64,
    /// Payload bytes put on the wire, including replayed bytes.
    pub bytes_sent: u64,
    pub bytes_durable: u64,
    pub bytes_replayed: u64,
    pub handovers: u32,
    pub voluntary_upgrades: u32,
    pub recovery_handovers: u32,
    /// Failures plus voluntary handovers (events that stopped payload mid-stream).
    pub interruptions: u32,
    pub failures: u32,
    pub takeover_failures: u32,
    pub replay_handovers: u32,
    pub stale_writes_rejected: u32,
    pub sessions: u32,
    pub checkpoints: u32,
    pub files_committed: u32,
    pub events: Vec<RunEvent>,
}

impl RunResult {
    pub fn elapsed_value(&self) -> Option<f64> {
        if self.success {
            Some(self.elapsed_s)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
struct RunMeta {
    policy: Policy,
    variant: String,
    trial: u32,
    seed: u64,
    run_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum RunMode {
    Completion { decision_interval_s: f64 },
    Fixed { route_idx: usize },
}

#[derive(Debug, Clone)]
struct RouteRuntime {
    profile: RouteProfile,
    prepared_at: Option<f64>,
    failed: bool,
    failure_fired: bool,
    repair_at: Option<f64>,
}

#[derive(Debug, Clone)]
struct ActiveSession {
    route_idx: usize,
    generation: u64,
    session_bytes_sent: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextEvent {
    Failure,
    Repair,
    FileComplete,
    Checkpoint,
    DecisionTick,
}

struct SimState<'a> {
    trace: &'a Trace,
    meta: &'a RunMeta,
    mode: RunMode,
    routes: Vec<RouteRuntime>,
    now: f64,
    file_idx: usize,
    completed_bytes: u64,
    sent_in_file: u64,
    durable_in_file: u64,
    last_ckpt_time: f64,
    wire_payload_sent: u64,
    bytes_replayed: u64,
    handovers: u32,
    voluntary_upgrades: u32,
    recovery_handovers: u32,
    interruptions: u32,
    failures: u32,
    takeover_failures: u32,
    replay_handovers: u32,
    stale_writes_rejected: u32,
    sessions: u32,
    checkpoints: u32,
    files_committed: u32,
    active: Option<ActiveSession>,
    gate: WriterGate,
    controller: Option<HysteresisController>,
    events: Vec<RunEvent>,
}

impl<'a> SimState<'a> {
    fn new(trace: &'a Trace, meta: &'a RunMeta, mode: RunMode) -> Self {
        let routes = trace
            .routes
            .iter()
            .cloned()
            .map(|profile| RouteRuntime {
                profile,
                prepared_at: None,
                failed: false,
                failure_fired: false,
                repair_at: None,
            })
            .collect();
        Self {
            trace,
            meta,
            mode,
            routes,
            now: 0.0,
            file_idx: 0,
            completed_bytes: 0,
            sent_in_file: 0,
            durable_in_file: 0,
            last_ckpt_time: 0.0,
            wire_payload_sent: 0,
            bytes_replayed: 0,
            handovers: 0,
            voluntary_upgrades: 0,
            recovery_handovers: 0,
            interruptions: 0,
            failures: 0,
            takeover_failures: 0,
            replay_handovers: 0,
            stale_writes_rejected: 0,
            sessions: 0,
            checkpoints: 0,
            files_committed: 0,
            active: None,
            gate: WriterGate::new(),
            controller: None,
            events: Vec::new(),
        }
    }

    fn total_bytes(&self) -> u64 {
        self.trace.total_bytes()
    }

    fn total_durable(&self) -> u64 {
        self.completed_bytes + self.durable_in_file
    }

    fn file_size(&self) -> u64 {
        self.trace.files[self.file_idx]
    }

    fn route_index_by_class(&self, class: RouteClass) -> Option<usize> {
        self.routes
            .iter()
            .position(|route| route.profile.class == class)
    }

    fn current_route_id(&self) -> Option<String> {
        self.active
            .as_ref()
            .map(|active| self.routes[active.route_idx].profile.id.clone())
    }

    fn emit_at(
        &mut self,
        t_s: f64,
        stage: &'static str,
        route: Option<String>,
        result: Option<&'static str>,
        reason_code: impl Into<String>,
    ) {
        let event = RunEvent {
            schema_version: SIM_SCHEMA_VERSION,
            run_id: self.meta.run_id.clone(),
            variant: self.meta.variant.clone(),
            policy: self.meta.policy.as_str().to_string(),
            seed: self.meta.seed,
            trial: self.meta.trial,
            direction: self.trace.direction.as_str(),
            workload_id: self.trace.id.clone(),
            synthetic: self.trace.synthetic,
            total_bytes: self.total_bytes(),
            route,
            route_evidence: if self.trace.synthetic {
                "synthetic_trace".to_string()
            } else {
                "recorded_trace".to_string()
            },
            t_s,
            stage,
            bytes_sent: self.wire_payload_sent,
            bytes_durable: self.total_durable(),
            bytes_replayed: self.bytes_replayed,
            handovers: self.handovers,
            resource_samples: None,
            result,
            reason_code: reason_code.into(),
        };
        self.events.push(event);
    }

    fn emit(
        &mut self,
        stage: &'static str,
        route: Option<String>,
        result: Option<&'static str>,
        reason_code: impl Into<String>,
    ) {
        let t = self.now;
        self.emit_at(t, stage, route, result, reason_code);
    }

    fn build_result(&self, success: bool, reason_code: &str) -> RunResult {
        RunResult {
            trace_id: self.trace.id.clone(),
            synthetic: self.trace.synthetic,
            policy: self.meta.policy,
            variant: self.meta.variant.clone(),
            trial: self.meta.trial,
            seed: self.meta.seed,
            chosen_fixed_route: None,
            success,
            reason_code: reason_code.to_string(),
            elapsed_s: self.now,
            total_bytes: self.total_bytes(),
            bytes_sent: self.wire_payload_sent,
            bytes_durable: self.total_durable(),
            bytes_replayed: self.bytes_replayed,
            handovers: self.handovers,
            voluntary_upgrades: self.voluntary_upgrades,
            recovery_handovers: self.recovery_handovers,
            interruptions: self.interruptions,
            failures: self.failures,
            takeover_failures: self.takeover_failures,
            replay_handovers: self.replay_handovers,
            stale_writes_rejected: self.stale_writes_rejected,
            sessions: self.sessions,
            checkpoints: self.checkpoints,
            files_committed: self.files_committed,
            events: self.events.clone(),
        }
    }

    fn fail_at(&mut self, t_s: f64, reason_code: &'static str) -> RunResult {
        if t_s > self.now {
            self.now = t_s;
        }
        self.gate.quiesce();
        self.emit("run_complete", None, Some("failure"), reason_code);
        self.build_result(false, reason_code)
    }

    fn finish_success(&mut self) -> RunResult {
        self.now += self.trace.final_commit_s;
        self.gate.quiesce();
        self.emit("run_complete", None, Some("success"), "OK");
        self.build_result(true, "OK")
    }

    fn basis_for(&self) -> EstimateBasis {
        match self.trace.verify_write_bps {
            Some(rate) => EstimateBasis::Pipeline {
                measured_local_read_bps: self.trace.local_read_bps,
                measured_verify_write_bps: Some(rate),
            },
            None => EstimateBasis::MeasuredEndToEnd,
        }
    }

    fn estimate_work(
        &self,
        work: &TransferWork,
        route_idx: usize,
        route_setup_s: f64,
        handoff_s: f64,
    ) -> Result<f64, PlannerError> {
        let profile = &self.routes[route_idx].profile;
        let cost = RouteCost {
            route: profile.class,
            transport: profile.transport,
            remaining_route_setup_s: route_setup_s,
            wire_goodput_bps: profile.goodput_bps,
            handoff_cost_s: handoff_s,
            basis: self.basis_for(),
        };
        estimate_finish(work, &cost).map(|estimate| estimate.finish_s)
    }

    /// Remaining finish estimate for the current file from the decision instant.
    fn estimate_remaining(
        &self,
        target_idx: usize,
        switching: bool,
        route_setup_s: f64,
        handoff_s: f64,
    ) -> Result<f64, PlannerError> {
        let file_size = self.file_size();
        let sent = self.sent_in_file.min(file_size);
        let durable = self.durable_in_file.min(sent);
        let remaining_files = self.trace.files.len() - self.file_idx;
        let later_bytes: u64 = self.trace.files[self.file_idx + 1..]
            .iter()
            .fold(0u64, |total, bytes| total.saturating_add(*bytes));
        // "Remaining time" at a decision instant covers the rest of the job so
        // that an album of small files can still justify one route upgrade.
        let remaining = RemainingTransfer {
            file_bytes: file_size,
            sent_bytes: sent,
            durable_bytes: durable,
            control_bytes_remaining: self
                .trace
                .control_bytes_per_file
                .saturating_mul(remaining_files as u64),
            output_bytes_remaining: if switching {
                (file_size - durable).saturating_add(later_bytes)
            } else {
                (file_size - sent).saturating_add(later_bytes)
            },
            remaining_preparation_s: (self.trace.preparation_s - self.now).max(0.0),
            remaining_sender_work_s: 0.0,
            final_commit_s: self.trace.file_commit_s * remaining_files as f64
                + self.trace.final_commit_s,
        };
        let mut work = if switching {
            remaining.work_switching()
        } else {
            remaining.work_staying()
        };
        work.literal_wire_bytes = work.literal_wire_bytes.saturating_add(later_bytes);
        work.risk_margin_s = self.trace.risk_margin_s;
        self.estimate_work(&work, target_idx, route_setup_s, handoff_s)
    }

    fn process_repairs(&mut self) {
        let now = self.now;
        let mut repaired = Vec::new();
        for (idx, route) in self.routes.iter_mut().enumerate() {
            if route.failed {
                if let Some(repair_at) = route.repair_at {
                    if repair_at <= now + EPS {
                        route.failed = false;
                        route.prepared_at = Some(repair_at.max(now));
                        route.repair_at = None;
                        repaired.push(idx);
                    }
                }
            }
        }
        for idx in repaired {
            let id = self.routes[idx].profile.id.clone();
            self.emit("route_repaired", Some(id), None, "ROUTE_REPAIRED");
        }
    }

    fn next_repair_time(&self) -> Option<f64> {
        self.routes
            .iter()
            .filter(|route| route.failed && route.repair_at.is_some())
            .filter_map(|route| route.repair_at)
            .filter(|time| *time > self.now + EPS)
            .min_by(f64::total_cmp)
    }

    /// Start the initial session before the main loop. Returns a terminal result
    /// only if the trace cannot start within its deadline.
    fn start_initial(&mut self) -> Option<RunResult> {
        let start_at = match self.mode {
            RunMode::Completion { .. } => {
                let mut best: Option<(usize, f64)> = None;
                for (idx, route) in self.routes.iter().enumerate() {
                    let ready = route.profile.arrival_s + route.profile.setup_s;
                    let better = match best {
                        None => true,
                        Some((best_idx, best_ready)) => {
                            if (ready - best_ready).abs() <= EPS {
                                let a = &route.profile;
                                let b = &self.routes[best_idx].profile;
                                a.goodput_bps > b.goodput_bps
                            } else {
                                ready < best_ready
                            }
                        }
                    };
                    if better {
                        best = Some((idx, ready));
                    }
                }
                let (initial_idx, ready) = best.expect("validated trace has routes");
                let profile = self.routes[initial_idx].profile.clone();
                self.routes[initial_idx].prepared_at = Some(ready);
                // Coexisting routes prepare in the background from their arrival time.
                for (idx, route) in self.routes.iter_mut().enumerate() {
                    if idx != initial_idx && route.profile.coexistence {
                        route.prepared_at = Some(route.profile.arrival_s + route.profile.setup_s);
                    }
                }
                let mut controller = HysteresisController::new(HysteresisConfig::default());
                controller.start(0.0, profile.class);
                self.controller = Some(controller);
                ready
            }
            RunMode::Fixed { route_idx } => {
                let ready = self.routes[route_idx].profile.arrival_s
                    + self.routes[route_idx].profile.setup_s;
                self.routes[route_idx].prepared_at = Some(ready);
                ready
            }
        };
        let start = start_at.max(self.trace.preparation_s);
        if start > self.trace.max_time_s + EPS {
            return Some(self.fail_at(self.trace.max_time_s, "TIMEOUT"));
        }
        let initial_idx = match self.mode {
            RunMode::Completion { .. } => self
                .routes
                .iter()
                .enumerate()
                .filter(|(_, route)| route.prepared_at.map(|p| p <= start + EPS).unwrap_or(false))
                .min_by(|(_, a), (_, b)| {
                    (a.profile.arrival_s + a.profile.setup_s)
                        .total_cmp(&(b.profile.arrival_s + b.profile.setup_s))
                        .then_with(|| b.profile.goodput_bps.total_cmp(&a.profile.goodput_bps))
                })
                .map(|(idx, _)| idx)
                .expect("initial route prepared"),
            RunMode::Fixed { route_idx } => route_idx,
        };
        self.now = start;
        self.last_ckpt_time = start;
        let generation = self.gate.begin_generation();
        self.sessions += 1;
        self.active = Some(ActiveSession {
            route_idx: initial_idx,
            generation,
            session_bytes_sent: 0,
        });
        let id = self.routes[initial_idx].profile.id.clone();
        self.emit("session_start", Some(id), None, "INITIAL_SESSION");
        self.handle_immediate_failure()
    }

    fn effective_rate_bps(&self, route_idx: usize) -> f64 {
        let wire = self.routes[route_idx].profile.goodput_bps;
        match self.trace.verify_write_bps {
            Some(receiver) => wire.min(receiver),
            None => wire,
        }
    }

    fn active_failure_time(&self, now: f64, active: &ActiveSession) -> Option<f64> {
        let route = &self.routes[active.route_idx];
        if route.failure_fired {
            return None;
        }
        match &route.profile.failure {
            Some(FailureTrigger::AtTime { t_s }) => Some(now.max(*t_s)),
            Some(FailureTrigger::AfterActiveBytes { bytes }) => {
                if *bytes <= active.session_bytes_sent {
                    Some(now)
                } else if self.sent_in_file >= self.file_size() {
                    None
                } else {
                    let need = bytes - active.session_bytes_sent;
                    let remaining = self.file_size() - self.sent_in_file;
                    if need <= remaining {
                        Some(now + need as f64 / self.effective_rate_bps(active.route_idx))
                    } else {
                        None
                    }
                }
            }
            Some(FailureTrigger::WhenSwitchStarts { .. }) | None => None,
        }
    }

    fn handle_immediate_failure(&mut self) -> Option<RunResult> {
        let active = self.active.clone()?;
        let route = &self.routes[active.route_idx];
        if route.failure_fired {
            return None;
        }
        let due = match &route.profile.failure {
            Some(FailureTrigger::AtTime { t_s }) if *t_s <= self.now + EPS => true,
            Some(FailureTrigger::AfterActiveBytes { bytes })
                if *bytes <= active.session_bytes_sent =>
            {
                true
            }
            _ => false,
        };
        if due {
            self.trigger_active_failure("ROUTE_FAILURE")
        } else {
            None
        }
    }

    fn trigger_active_failure(&mut self, reason: &'static str) -> Option<RunResult> {
        let active = self.active.take()?;
        let idx = active.route_idx;
        self.failures += 1;
        self.interruptions += 1;
        {
            let route = &mut self.routes[idx];
            route.failed = true;
            route.failure_fired = true;
            route.prepared_at = None;
            route.repair_at = route.profile.repair_s.map(|repair| self.now + repair);
        }
        let id = self.routes[idx].profile.id.clone();
        self.emit("route_failure", Some(id), None, reason);
        self.recover_from_failure(idx, active.generation)
    }

    fn recovery_candidates(
        &self,
        old_idx: usize,
        old_class: RouteClass,
    ) -> Vec<(usize, f64, CandidateRemaining)> {
        let mut candidates = Vec::new();
        let t_fail = self.now;
        let handover = self.trace.handover_cost_s;
        for (idx, route) in self.routes.iter().enumerate() {
            if idx == old_idx {
                if let Some(ready_at) = route.repair_at {
                    let wait = (ready_at - t_fail).max(0.0);
                    let remaining_s = self
                        .estimate_remaining(idx, true, wait, handover)
                        .unwrap_or(f64::INFINITY);
                    candidates.push((
                        idx,
                        ready_at,
                        CandidateRemaining {
                            route: old_class,
                            remaining_s,
                            eligible: true,
                            preconditions: SwitchPreconditions {
                                candidate_authenticated: true,
                                fresh_session_ready: true,
                                receiver_durable_offset_known: true,
                                coexistence_available: true,
                                allow_serial_switch: true,
                            },
                        },
                    ));
                }
                continue;
            }
            if route.failed {
                if let Some(repair_at) = route.repair_at {
                    if repair_at >= t_fail - EPS {
                        let wait = (repair_at - t_fail).max(0.0);
                        let remaining_s = self
                            .estimate_remaining(idx, true, wait, handover)
                            .unwrap_or(f64::INFINITY);
                        candidates.push((
                            idx,
                            repair_at,
                            CandidateRemaining {
                                route: route.profile.class,
                                remaining_s,
                                eligible: true,
                                preconditions: SwitchPreconditions {
                                    candidate_authenticated: true,
                                    fresh_session_ready: true,
                                    receiver_durable_offset_known: true,
                                    coexistence_available: true,
                                    allow_serial_switch: true,
                                },
                            },
                        ));
                    }
                }
                continue;
            }
            if let Some(prepared) = route.prepared_at {
                let ready_at = prepared.max(t_fail);
                let wait = (ready_at - t_fail).max(0.0);
                let remaining_s = self
                    .estimate_remaining(idx, true, wait, handover)
                    .unwrap_or(f64::INFINITY);
                candidates.push((
                    idx,
                    ready_at,
                    CandidateRemaining {
                        route: route.profile.class,
                        remaining_s,
                        eligible: true,
                        preconditions: SwitchPreconditions {
                            candidate_authenticated: true,
                            fresh_session_ready: true,
                            receiver_durable_offset_known: true,
                            coexistence_available: true,
                            allow_serial_switch: false,
                        },
                    },
                ));
            } else if !route.profile.coexistence && route.profile.allow_serial_switch {
                let ready_at = t_fail + route.profile.setup_s;
                let remaining_s = self
                    .estimate_remaining(idx, true, route.profile.setup_s, handover)
                    .unwrap_or(f64::INFINITY);
                candidates.push((
                    idx,
                    ready_at,
                    CandidateRemaining {
                        route: route.profile.class,
                        remaining_s,
                        eligible: true,
                        preconditions: SwitchPreconditions {
                            candidate_authenticated: true,
                            fresh_session_ready: true,
                            receiver_durable_offset_known: true,
                            coexistence_available: false,
                            allow_serial_switch: true,
                        },
                    },
                ));
            }
        }
        candidates
    }

    fn recover_from_failure(&mut self, old_idx: usize, old_generation: u64) -> Option<RunResult> {
        let t_fail = self.now;
        let old_class = self.routes[old_idx].profile.class;
        let candidates = self.recovery_candidates(old_idx, old_class);
        let target_and_ready: Option<(usize, f64)> = match self.mode {
            RunMode::Fixed { route_idx } => candidates
                .iter()
                .find(|(idx, _, _)| *idx == route_idx)
                .map(|(idx, ready_at, _)| (*idx, *ready_at)),
            RunMode::Completion { .. } => {
                if candidates.is_empty() {
                    None
                } else {
                    let current_remaining = self
                        .estimate_remaining(old_idx, false, 0.0, 0.0)
                        .unwrap_or(0.0);
                    let obs = HandoverObservation {
                        current_route: old_class,
                        current_healthy: false,
                        current_remaining_s: current_remaining,
                        candidates: candidates
                            .iter()
                            .map(|(_, _, candidate)| candidate.clone())
                            .collect(),
                    };
                    let controller = self.controller.as_mut().expect("completion has controller");
                    match controller.observe(t_fail, &obs) {
                        HandoverDecision::Switch {
                            kind: SwitchKind::FailureRecovery,
                            to,
                            ..
                        } => candidates
                            .iter()
                            .find(|(_, _, candidate)| candidate.route == to)
                            .map(|(idx, ready_at, _)| (*idx, *ready_at)),
                        _ => None,
                    }
                }
            }
        };
        let Some((target_idx, ready_at)) = target_and_ready else {
            let reason = if candidates.is_empty() {
                "NO_ROUTE_AVAILABLE"
            } else {
                "SAFE_HANDOVER_UNAVAILABLE"
            };
            return Some(self.fail_at(t_fail, reason));
        };
        let session_start = ready_at + self.trace.handover_cost_s;
        self.start_recovered_session(old_idx, old_generation, target_idx, session_start, t_fail)
    }

    fn start_recovered_session(
        &mut self,
        old_idx: usize,
        old_generation: u64,
        target_idx: usize,
        session_start: f64,
        t_fail: f64,
    ) -> Option<RunResult> {
        let new_generation = self.gate.begin_generation();
        if self
            .gate
            .apply_durable_write(old_generation, self.total_durable())
            .is_err()
        {
            self.stale_writes_rejected += 1;
        }
        let replay = self.sent_in_file.saturating_sub(self.durable_in_file);
        self.now = session_start;
        self.last_ckpt_time = session_start;
        if replay > 0 {
            self.bytes_replayed += replay;
            self.replay_handovers += 1;
        }
        self.sent_in_file = self.durable_in_file;
        {
            let target = &mut self.routes[target_idx];
            target.failed = false;
            target.prepared_at = Some(session_start);
            target.repair_at = None;
        }
        self.recovery_handovers += 1;
        self.handovers += 1;
        self.sessions += 1;
        self.active = Some(ActiveSession {
            route_idx: target_idx,
            generation: new_generation,
            session_bytes_sent: 0,
        });
        let target_class = self.routes[target_idx].profile.class;
        let target_id = self.routes[target_idx].profile.id.clone();
        let _ = old_idx;
        let _ = t_fail;
        if replay > 0 {
            self.emit_at(
                session_start,
                "replay",
                Some(target_id.clone()),
                None,
                "REPLAY_FROM_DURABLE",
            );
        }
        self.emit_at(
            session_start,
            "session_start",
            Some(target_id),
            None,
            "failure_recovery",
        );
        if let Some(controller) = self.controller.as_mut() {
            controller.on_failure_recovered(session_start, target_class);
        }
        self.handle_immediate_failure()
    }

    /// Advance time to `t` and decide the next event while a session is active.
    fn step_active(&mut self) -> Result<Option<RunResult>, ()> {
        let Some(active) = self.active.clone() else {
            return Err(());
        };
        let idx = active.route_idx;
        let file_size = self.file_size();
        let remaining = file_size.saturating_sub(self.sent_in_file);
        if remaining == 0 {
            return Ok(self.handle_file_complete());
        }
        let goodput = self.effective_rate_bps(idx);
        let mut candidates: Vec<(f64, u8, NextEvent)> = Vec::new();
        let t_file = self.now + remaining as f64 / goodput;
        candidates.push((t_file, 2, NextEvent::FileComplete));

        let checkpoint_bytes = self.trace.checkpoint_bytes;
        let durable = self.durable_in_file.min(self.sent_in_file);
        let threshold = durable.saturating_add(checkpoint_bytes);
        let t_checkpoint_bytes = if self.sent_in_file >= threshold {
            self.now
        } else if threshold >= file_size {
            // Reaching the threshold would finish the file first.
            f64::INFINITY
        } else {
            self.now + (threshold - self.sent_in_file) as f64 / goodput
        };
        candidates.push((t_checkpoint_bytes, 3, NextEvent::Checkpoint));
        let t_checkpoint_time = self.last_ckpt_time + self.trace.checkpoint_seconds;
        candidates.push((t_checkpoint_time, 3, NextEvent::Checkpoint));

        if let RunMode::Completion {
            decision_interval_s,
        } = self.mode
        {
            let next_tick = next_tick_after(self.now, decision_interval_s);
            candidates.push((next_tick, 4, NextEvent::DecisionTick));
        }
        if let Some(failure_time) = self.active_failure_time(self.now, &active) {
            candidates.push((failure_time, 0, NextEvent::Failure));
        }
        if let Some(repair_time) = self.next_repair_time() {
            candidates.push((repair_time, 1, NextEvent::Repair));
        }

        let min_time = candidates
            .iter()
            .map(|(time, _, _)| *time)
            .filter(|time| time.is_finite())
            .min_by(f64::total_cmp)
            .unwrap_or(t_file);
        // Highest priority (lowest number) among events coincident with the earliest time.
        let (next_time, _, kind) = candidates
            .iter()
            .copied()
            .filter(|(time, _, _)| *time <= min_time + EPS)
            .min_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.total_cmp(&b.0)))
            .expect("at least one candidate");
        let dt = (next_time - self.now).max(0.0);
        if next_time > self.trace.max_time_s + EPS {
            return Ok(Some(self.fail_at(self.trace.max_time_s, "TIMEOUT")));
        }
        let advance = ((goodput * dt).round() as u64).min(remaining);
        self.now = next_time;
        self.sent_in_file += advance;
        self.wire_payload_sent += advance;
        if let Some(active) = self.active.as_mut() {
            active.session_bytes_sent += advance;
        }

        match kind {
            NextEvent::Failure => Ok(self.trigger_active_failure("ROUTE_FAILURE")),
            NextEvent::Repair => {
                self.process_repairs();
                Ok(None)
            }
            NextEvent::FileComplete => Ok(self.handle_file_complete()),
            NextEvent::Checkpoint => {
                if self.sent_in_file > self.durable_in_file {
                    self.durable_in_file = self.sent_in_file;
                    self.checkpoints += 1;
                    let route = self.current_route_id();
                    self.emit("checkpoint", route, None, "DURABLE_CHECKPOINT");
                }
                self.last_ckpt_time = self.now;
                Ok(None)
            }
            NextEvent::DecisionTick => Ok(self.handle_decision_tick()),
        }
    }

    fn handle_file_complete(&mut self) -> Option<RunResult> {
        if self.sent_in_file < self.file_size() {
            return None;
        }
        let file_size = self.file_size();
        self.durable_in_file = 0;
        self.completed_bytes += file_size;
        self.files_committed += 1;
        self.checkpoints += 1;
        let route = self.current_route_id();
        self.emit("checkpoint", route.clone(), None, "FILE_DURABLE");
        self.now += self.trace.file_commit_s;
        self.emit("file_commit", route, None, "FILE_COMMITTED");
        self.file_idx += 1;
        self.sent_in_file = 0;
        self.durable_in_file = 0;
        if self.file_idx >= self.trace.files.len() {
            return Some(self.finish_success());
        }
        self.last_ckpt_time = self.now;
        if let Some(controller) = self.controller.as_mut() {
            controller.begin_file(self.now);
        }
        None
    }

    fn handle_decision_tick(&mut self) -> Option<RunResult> {
        let active = self.active.clone()?;
        let now = self.now;
        let cur_idx = active.route_idx;
        let cur_class = self.routes[cur_idx].profile.class;
        let Ok(current_remaining) = self.estimate_remaining(cur_idx, false, 0.0, 0.0) else {
            return None;
        };
        let handover = self.trace.handover_cost_s;
        let mut candidates = Vec::new();
        let mut route_for_candidate = Vec::new();
        for idx in 0..self.routes.len() {
            if idx == cur_idx || self.routes[idx].failed {
                continue;
            }
            let profile = &self.routes[idx].profile;
            let (wait, preconditions) = match self.routes[idx].prepared_at {
                Some(ready) if ready <= now + EPS => (
                    0.0,
                    SwitchPreconditions {
                        candidate_authenticated: true,
                        fresh_session_ready: true,
                        receiver_durable_offset_known: true,
                        coexistence_available: true,
                        allow_serial_switch: false,
                    },
                ),
                Some(_) => continue,
                None => {
                    if !profile.coexistence && profile.allow_serial_switch {
                        (
                            profile.setup_s,
                            SwitchPreconditions {
                                candidate_authenticated: true,
                                fresh_session_ready: true,
                                receiver_durable_offset_known: true,
                                coexistence_available: false,
                                allow_serial_switch: true,
                            },
                        )
                    } else {
                        continue;
                    }
                }
            };
            let Ok(remaining_s) = self.estimate_remaining(idx, true, wait, handover) else {
                continue;
            };
            candidates.push(CandidateRemaining {
                route: profile.class,
                remaining_s,
                eligible: true,
                preconditions,
            });
            route_for_candidate.push(idx);
        }
        let observation = HandoverObservation {
            current_route: cur_class,
            current_healthy: true,
            current_remaining_s: current_remaining,
            candidates,
        };
        let controller = self.controller.as_mut().expect("completion has controller");
        match controller.observe(now, &observation) {
            HandoverDecision::Switch {
                kind: SwitchKind::VoluntaryUpgrade,
                to,
                ..
            } => {
                if let Some(pos) = observation
                    .candidates
                    .iter()
                    .position(|candidate| candidate.route == to)
                {
                    let target_idx = route_for_candidate[pos];
                    self.perform_voluntary_handover(target_idx)
                } else {
                    None
                }
            }
            HandoverDecision::Blocked {
                kind: SwitchKind::VoluntaryUpgrade,
                to,
                reason,
                ..
            } => {
                if let Some(idx) = self.route_index_by_class(to) {
                    let id = self.routes[idx].profile.id.clone();
                    self.emit("handover_blocked", Some(id), None, reason.as_str());
                }
                None
            }
            _ => None,
        }
    }

    fn perform_voluntary_handover(&mut self, target_idx: usize) -> Option<RunResult> {
        let active = self.active.clone()?;
        let old_idx = active.route_idx;
        let request_time = self.now;
        let target_id = self.routes[target_idx].profile.id.clone();
        let target_ready_now = self.routes[target_idx]
            .prepared_at
            .map(|ready| ready <= request_time + EPS)
            .unwrap_or(false);
        let serial_setup = if target_ready_now {
            0.0
        } else if !self.routes[target_idx].profile.coexistence {
            self.routes[target_idx].profile.setup_s
        } else {
            0.0
        };
        let mut session_start = request_time + serial_setup + self.trace.handover_cost_s;

        // A route configured to fail during takeover is checked against the
        // pending handover window.
        let mut takeover_failure: Option<f64> = None;
        if !self.routes[old_idx].failure_fired {
            match self.routes[old_idx].profile.failure.clone() {
                Some(FailureTrigger::WhenSwitchStarts { to }) => {
                    let matches = to.as_deref().map(|id| id == target_id).unwrap_or(true);
                    if matches {
                        takeover_failure = Some(request_time);
                    }
                }
                Some(FailureTrigger::AtTime { t_s })
                    if t_s > request_time + EPS && t_s <= session_start + EPS =>
                {
                    takeover_failure = Some(t_s);
                }
                _ => {}
            }
        }

        let old_id = self.routes[old_idx].profile.id.clone();
        self.emit(
            "handover_start",
            Some(target_id.clone()),
            None,
            SwitchKind::VoluntaryUpgrade.as_str(),
        );

        let replay = self.sent_in_file.saturating_sub(self.durable_in_file);
        let old_generation = active.generation;
        let new_generation = self.gate.begin_generation();
        if self
            .gate
            .apply_durable_write(old_generation, self.total_durable())
            .is_err()
        {
            self.stale_writes_rejected += 1;
        }

        if let Some(fail_time) = takeover_failure {
            let old_route = &mut self.routes[old_idx];
            old_route.failed = true;
            old_route.failure_fired = true;
            old_route.prepared_at = None;
            let repair_at = old_route.profile.repair_s.map(|repair| fail_time + repair);
            old_route.repair_at = repair_at;
            self.failures += 1;
            self.interruptions += 1;
            self.takeover_failures += 1;
            self.emit_at(
                fail_time,
                "route_failure",
                Some(old_id),
                None,
                "FORCED_LOSS_DURING_TAKEOVER",
            );
            let serial_restart =
                if serial_setup > 0.0 && fail_time <= request_time + serial_setup + EPS {
                    serial_setup
                } else {
                    0.0
                };
            let restart = fail_time + serial_restart + self.trace.handover_cost_s;
            session_start = session_start.max(restart);
        } else if !self.routes[old_idx].profile.coexistence {
            self.routes[old_idx].prepared_at = None;
        }

        self.now = session_start;
        self.last_ckpt_time = session_start;
        if replay > 0 {
            self.bytes_replayed += replay;
            self.replay_handovers += 1;
        }
        self.sent_in_file = self.durable_in_file;
        {
            let target = &mut self.routes[target_idx];
            target.failed = false;
            target.prepared_at = Some(session_start);
            target.repair_at = None;
        }
        self.voluntary_upgrades += 1;
        self.handovers += 1;
        self.interruptions += 1;
        self.sessions += 1;
        self.active = Some(ActiveSession {
            route_idx: target_idx,
            generation: new_generation,
            session_bytes_sent: 0,
        });
        if replay > 0 {
            self.emit_at(
                session_start,
                "replay",
                Some(target_id.clone()),
                None,
                "REPLAY_FROM_DURABLE",
            );
        }
        self.emit_at(
            session_start,
            "session_start",
            Some(target_id),
            None,
            "voluntary_upgrade",
        );
        self.handle_immediate_failure()
    }
}

fn next_tick_after(now: f64, interval: f64) -> f64 {
    let index = (now / interval + 1e-9).floor() + 1.0;
    index * interval
}

fn run_simulation(trace: &Trace, meta: &RunMeta, mode: RunMode) -> RunResult {
    let mut state = SimState::new(trace, meta, mode);
    state.emit("run_start", None, None, "RUN_STARTED");
    if let Some(result) = state.start_initial() {
        return result;
    }
    let mut iterations: u64 = 0;
    loop {
        iterations += 1;
        if iterations > 5_000_000 {
            return state.fail_at(state.now, "SIMULATION_STEP_LIMIT");
        }
        if state.now > state.trace.max_time_s + EPS {
            return state.fail_at(state.trace.max_time_s, "TIMEOUT");
        }
        if state.active.is_none() {
            return state.fail_at(state.now, "NO_ROUTE_AVAILABLE");
        }
        state.process_repairs();
        match state.step_active() {
            Ok(Some(result)) => return result,
            Ok(None) => {}
            Err(()) => return state.fail_at(state.now, "NO_ROUTE_AVAILABLE"),
        }
    }
}

fn invalid_trace_result(trace: &Trace, meta: &RunMeta) -> RunResult {
    RunResult {
        trace_id: trace.id.clone(),
        synthetic: trace.synthetic,
        policy: meta.policy,
        variant: meta.variant.clone(),
        trial: meta.trial,
        seed: meta.seed,
        chosen_fixed_route: None,
        success: false,
        reason_code: "INVALID_TRACE".to_string(),
        elapsed_s: 0.0,
        total_bytes: trace.total_bytes(),
        bytes_sent: 0,
        bytes_durable: 0,
        bytes_replayed: 0,
        handovers: 0,
        voluntary_upgrades: 0,
        recovery_handovers: 0,
        interruptions: 0,
        failures: 0,
        takeover_failures: 0,
        replay_handovers: 0,
        stale_writes_rejected: 0,
        sessions: 0,
        checkpoints: 0,
        files_committed: 0,
        events: Vec::new(),
    }
}

fn run_fixed(
    trace: &Trace,
    route_idx: usize,
    policy: Policy,
    variant: String,
    trial: u32,
    seed: u64,
) -> RunResult {
    let meta = RunMeta {
        policy,
        run_id: format!("{}:{}:t{}", trace.id, variant, trial),
        variant,
        trial,
        seed,
    };
    let mut result = run_simulation(trace, &meta, RunMode::Fixed { route_idx });
    result.chosen_fixed_route = Some(trace.routes[route_idx].id.clone());
    result
}

fn run_completion(trace: &Trace, trial: u32, seed: u64) -> RunResult {
    let variant = Policy::CompletionBased.as_str().to_string();
    let meta = RunMeta {
        policy: Policy::CompletionBased,
        run_id: format!("{}:{}:t{}", trace.id, variant, trial),
        variant,
        trial,
        seed,
    };
    run_simulation(
        trace,
        &meta,
        RunMode::Completion {
            decision_interval_s: DEFAULT_DECISION_INTERVAL_S,
        },
    )
}

fn policy_route_missing(trace: &Trace, policy: Policy, trial: u32, seed: u64) -> RunResult {
    let variant = policy.as_str().to_string();
    RunResult {
        trace_id: trace.id.clone(),
        synthetic: trace.synthetic,
        policy,
        variant,
        trial,
        seed,
        chosen_fixed_route: None,
        success: false,
        reason_code: "POLICY_ROUTE_MISSING".to_string(),
        elapsed_s: 0.0,
        total_bytes: trace.total_bytes(),
        bytes_sent: 0,
        bytes_durable: 0,
        bytes_replayed: 0,
        handovers: 0,
        voluntary_upgrades: 0,
        recovery_handovers: 0,
        interruptions: 0,
        failures: 0,
        takeover_failures: 0,
        replay_handovers: 0,
        stale_writes_rejected: 0,
        sessions: 0,
        checkpoints: 0,
        files_committed: 0,
        events: Vec::new(),
    }
}

/// Replay one policy on one trace (trial 0, trace seed). An invalid trace fails
/// closed with `INVALID_TRACE`.
pub fn simulate(trace: &Trace, policy: Policy) -> RunResult {
    if trace.validate().is_err() {
        let variant = policy.as_str().to_string();
        let meta = RunMeta {
            policy,
            run_id: format!("{}:{}:t0", trace.id, variant),
            variant,
            trial: 0,
            seed: trace.seed,
        };
        return invalid_trace_result(trace, &meta);
    }
    match policy {
        Policy::CompletionBased => run_completion(trace, 0, trace.seed),
        Policy::AlwaysLan => trace
            .route_index(RouteClass::ExistingLan)
            .map(|idx| {
                run_fixed(
                    trace,
                    idx,
                    Policy::AlwaysLan,
                    "always_lan".to_string(),
                    0,
                    trace.seed,
                )
            })
            .unwrap_or_else(|| policy_route_missing(trace, Policy::AlwaysLan, 0, trace.seed)),
        Policy::AlwaysDirect => trace
            .route_index(RouteClass::DirectQuic)
            .map(|idx| {
                run_fixed(
                    trace,
                    idx,
                    Policy::AlwaysDirect,
                    "always_direct".to_string(),
                    0,
                    trace.seed,
                )
            })
            .unwrap_or_else(|| policy_route_missing(trace, Policy::AlwaysDirect, 0, trace.seed)),
        Policy::BestFixed => {
            let fixed_runs: Vec<RunResult> = (0..trace.routes.len())
                .map(|idx| {
                    let variant = format!("fixed:{}", trace.routes[idx].id);
                    run_fixed(trace, idx, Policy::FixedRoute, variant, 0, trace.seed)
                })
                .collect();
            match best_fixed_index(&fixed_runs) {
                Some(idx) => run_fixed(
                    trace,
                    idx,
                    Policy::BestFixed,
                    "best_fixed".to_string(),
                    0,
                    trace.seed,
                ),
                None => policy_route_missing(trace, Policy::BestFixed, 0, trace.seed),
            }
        }
        Policy::FixedRoute => match trace.routes.first() {
            Some(first) => run_fixed(
                trace,
                0,
                Policy::FixedRoute,
                format!("fixed:{}", first.id),
                0,
                trace.seed,
            ),
            None => policy_route_missing(trace, Policy::FixedRoute, 0, trace.seed),
        },
    }
}

/// Index of the best feasible fixed route: fastest successful run, otherwise
/// the fastest non-invalid failed run (failures stay in the denominator).
fn best_fixed_index(fixed_runs: &[RunResult]) -> Option<usize> {
    fixed_runs
        .iter()
        .enumerate()
        .filter(|(_, run)| run.success)
        .min_by(|(_, a), (_, b)| a.elapsed_s.total_cmp(&b.elapsed_s))
        .or_else(|| {
            fixed_runs
                .iter()
                .enumerate()
                .filter(|(_, run)| run.reason_code != "INVALID_TRACE")
                .min_by(|(_, a), (_, b)| a.elapsed_s.total_cmp(&b.elapsed_s))
        })
        .map(|(idx, _)| idx)
}

// ---------------------------------------------------------------------------
// Paired trials, summaries and bootstrap intervals
// ---------------------------------------------------------------------------

/// All policy results for one paired trial (same perturbed trace for every policy).
#[derive(Debug, Clone, PartialEq)]
pub struct TrialRuns {
    pub trace_id: String,
    pub trial: u32,
    pub seed: u64,
    pub completion_based: RunResult,
    pub always_lan: RunResult,
    pub always_direct: RunResult,
    pub fixed_runs: Vec<RunResult>,
    pub best_fixed: RunResult,
}

impl TrialRuns {
    pub fn policy(&self, policy: Policy) -> &RunResult {
        match policy {
            Policy::CompletionBased => &self.completion_based,
            Policy::AlwaysLan => &self.always_lan,
            Policy::AlwaysDirect => &self.always_direct,
            Policy::BestFixed => &self.best_fixed,
            // Raw fixed runs are not a comparison policy; expose the oracle slot.
            Policy::FixedRoute => &self.best_fixed,
        }
    }

    /// Chosen elapsed minus the best matched fixed-route elapsed, if both succeeded.
    pub fn route_regret_s(&self, policy: Policy) -> Option<f64> {
        let run = self.policy(policy);
        if run.success && self.best_fixed.success {
            Some(run.elapsed_s - self.best_fixed.elapsed_s)
        } else {
            None
        }
    }
}

/// Replay every policy on one deterministically perturbed trial.
pub fn run_trial(trace: &Trace, trial: u32, jitter: &Jitter) -> TrialRuns {
    let seed = mix_seed(trace.seed, trial);
    let perturbed = perturb_trace(trace, seed, jitter);
    if perturbed.validate().is_err() {
        let invalid = |policy: Policy, variant: &str, route_idx: Option<usize>| {
            let meta = RunMeta {
                policy,
                variant: variant.to_string(),
                trial,
                seed,
                run_id: format!("{}:{}:t{}", perturbed.id, variant, trial),
            };
            let mut result = invalid_trace_result(&perturbed, &meta);
            if let Some(idx) = route_idx {
                result.chosen_fixed_route = Some(perturbed.routes[idx].id.clone());
            }
            result
        };
        let fixed_runs: Vec<RunResult> = (0..perturbed.routes.len())
            .map(|idx| {
                invalid(
                    Policy::FixedRoute,
                    &format!("fixed:{}", perturbed.routes[idx].id),
                    Some(idx),
                )
            })
            .collect();
        return TrialRuns {
            trace_id: trace.id.clone(),
            trial,
            seed,
            completion_based: invalid(Policy::CompletionBased, "completion_based", None),
            always_lan: invalid(Policy::AlwaysLan, "always_lan", None),
            always_direct: invalid(Policy::AlwaysDirect, "always_direct", None),
            fixed_runs,
            best_fixed: invalid(Policy::BestFixed, "best_fixed", None),
        };
    }
    let fixed_runs: Vec<RunResult> = (0..perturbed.routes.len())
        .map(|idx| {
            let variant = format!("fixed:{}", perturbed.routes[idx].id);
            run_fixed(&perturbed, idx, Policy::FixedRoute, variant, trial, seed)
        })
        .collect();
    let completion_based = run_completion(&perturbed, trial, seed);
    let always_lan = perturbed
        .route_index(RouteClass::ExistingLan)
        .map(|idx| {
            run_fixed(
                &perturbed,
                idx,
                Policy::AlwaysLan,
                "always_lan".to_string(),
                trial,
                seed,
            )
        })
        .unwrap_or_else(|| policy_route_missing(&perturbed, Policy::AlwaysLan, trial, seed));
    let always_direct = perturbed
        .route_index(RouteClass::DirectQuic)
        .map(|idx| {
            run_fixed(
                &perturbed,
                idx,
                Policy::AlwaysDirect,
                "always_direct".to_string(),
                trial,
                seed,
            )
        })
        .unwrap_or_else(|| policy_route_missing(&perturbed, Policy::AlwaysDirect, trial, seed));
    let best_fixed = best_fixed_index(&fixed_runs)
        .map(|idx| {
            run_fixed(
                &perturbed,
                idx,
                Policy::BestFixed,
                "best_fixed".to_string(),
                trial,
                seed,
            )
        })
        .unwrap_or_else(|| policy_route_missing(&perturbed, Policy::BestFixed, trial, seed));
    TrialRuns {
        trace_id: trace.id.clone(),
        trial,
        seed,
        completion_based,
        always_lan,
        always_direct,
        fixed_runs,
        best_fixed,
    }
}

fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        Some((sorted[middle - 1] + sorted[middle]) / 2.0)
    } else {
        Some(sorted[middle])
    }
}

/// Nearest-rank percentile over unsorted values (0.0..=1.0).
pub fn percentile(values: &[f64], fraction: f64) -> Option<f64> {
    percentile_nearest_rank(values, fraction)
}

/// Aggregate metrics for one policy over paired trials. Failures stay in the
/// denominator; median/p95 latency is reported for successful runs separately.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicySummary {
    pub policy: Policy,
    pub trials: usize,
    pub successes: usize,
    pub failures: usize,
    pub median_elapsed_s: Option<f64>,
    pub p95_elapsed_s: Option<f64>,
    pub median_bytes_replayed: Option<f64>,
    pub median_interruptions: Option<f64>,
    pub median_route_regret_s: Option<f64>,
    pub p95_route_regret_s: Option<f64>,
    pub total_takeover_failures: u32,
    pub total_stale_writes_rejected: u32,
}

/// Summarize one policy over a batch of paired trials.
pub fn summarise_policy(trials: &[TrialRuns], policy: Policy) -> PolicySummary {
    let runs: Vec<&RunResult> = trials.iter().map(|trial| trial.policy(policy)).collect();
    let successes: Vec<&RunResult> = runs.iter().copied().filter(|run| run.success).collect();
    let latencies: Vec<f64> = successes.iter().map(|run| run.elapsed_s).collect();
    let replays: Vec<f64> = successes
        .iter()
        .map(|run| run.bytes_replayed as f64)
        .collect();
    let interruptions: Vec<f64> = successes
        .iter()
        .map(|run| run.interruptions as f64)
        .collect();
    let regrets: Vec<f64> = trials
        .iter()
        .filter_map(|trial| trial.route_regret_s(policy))
        .collect();
    PolicySummary {
        policy,
        trials: trials.len(),
        successes: successes.len(),
        failures: runs.len() - successes.len(),
        median_elapsed_s: median(&latencies),
        p95_elapsed_s: percentile(&latencies, 0.95),
        median_bytes_replayed: median(&replays),
        median_interruptions: median(&interruptions),
        median_route_regret_s: median(&regrets),
        p95_route_regret_s: percentile(&regrets, 0.95),
        total_takeover_failures: runs.iter().map(|run| run.takeover_failures).sum(),
        total_stale_writes_rejected: runs.iter().map(|run| run.stale_writes_rejected).sum(),
    }
}

/// Paired bootstrap comparison of median elapsed-time difference
/// (`candidate - baseline`; negative means the candidate is faster).
#[derive(Debug, Clone, PartialEq)]
pub struct PairedComparison {
    pub candidate: Policy,
    pub baseline: Policy,
    pub total_pairs: usize,
    pub paired_successes: usize,
    pub paired_failures: usize,
    pub median_difference_s: Option<f64>,
    pub ci95_low_s: Option<f64>,
    pub ci95_high_s: Option<f64>,
    pub bootstrap_resamples: usize,
    pub bootstrap_seed: u64,
    /// Paired 95% bootstrap interval lies entirely below zero.
    pub improvement_supported: bool,
    /// Paired 95% bootstrap interval lies entirely above zero.
    pub regression_supported: bool,
    /// Insufficient paired successes or the interval straddles zero.
    pub inconclusive: bool,
}

fn quantile_sorted(sorted: &[f64], fraction: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (fraction.clamp(0.0, 1.0) * sorted.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    Some(sorted[index])
}

/// Paired 95% bootstrap interval for the median difference, deterministic for a
/// given seed.
pub fn paired_bootstrap(
    trials: &[TrialRuns],
    candidate: Policy,
    baseline: Policy,
    resamples: usize,
    seed: u64,
) -> PairedComparison {
    let diffs: Vec<f64> = trials
        .iter()
        .filter_map(|trial| {
            let candidate_run = trial.policy(candidate);
            let baseline_run = trial.policy(baseline);
            if candidate_run.success && baseline_run.success {
                Some(candidate_run.elapsed_s - baseline_run.elapsed_s)
            } else {
                None
            }
        })
        .collect();
    let total_pairs = trials.len();
    let paired_successes = diffs.len();
    let paired_failures = total_pairs - paired_successes;
    if diffs.is_empty() {
        return PairedComparison {
            candidate,
            baseline,
            total_pairs,
            paired_successes,
            paired_failures,
            median_difference_s: None,
            ci95_low_s: None,
            ci95_high_s: None,
            bootstrap_resamples: resamples,
            bootstrap_seed: seed,
            improvement_supported: false,
            regression_supported: false,
            inconclusive: true,
        };
    }
    let median_difference_s = median(&diffs);
    let resample_count = resamples.max(1);
    let mut rng = SplitMix64::new(seed ^ 0xB007_57A9_0000_0001);
    let mut bootstrap_medians = Vec::with_capacity(resample_count);
    for _ in 0..resample_count {
        let mut sample = Vec::with_capacity(paired_successes);
        for _ in 0..paired_successes {
            let index = (rng.next_u64() % paired_successes as u64) as usize;
            sample.push(diffs[index]);
        }
        sample.sort_by(f64::total_cmp);
        let middle = sample.len() / 2;
        let median = if sample.len() % 2 == 0 {
            (sample[middle - 1] + sample[middle]) / 2.0
        } else {
            sample[middle]
        };
        bootstrap_medians.push(median);
    }
    bootstrap_medians.sort_by(f64::total_cmp);
    let ci95_low_s = quantile_sorted(&bootstrap_medians, 0.025);
    let ci95_high_s = quantile_sorted(&bootstrap_medians, 0.975);
    let improvement_supported = ci95_high_s.map(|high| high < 0.0).unwrap_or(false);
    let regression_supported = ci95_low_s.map(|low| low > 0.0).unwrap_or(false);
    let inconclusive = !improvement_supported && !regression_supported;
    PairedComparison {
        candidate,
        baseline,
        total_pairs,
        paired_successes,
        paired_failures,
        median_difference_s,
        ci95_low_s,
        ci95_high_s,
        bootstrap_resamples: resample_count,
        bootstrap_seed: seed,
        improvement_supported,
        regression_supported,
        inconclusive,
    }
}

/// Complete paired replay report for one trace.
#[derive(Debug, Clone, PartialEq)]
pub struct TrialBatch {
    pub trace_id: String,
    pub label: String,
    pub synthetic: bool,
    pub seed: u64,
    pub pairs: usize,
    pub jitter: Jitter,
    pub bootstrap_resamples: usize,
    pub trials: Vec<TrialRuns>,
    pub summaries: Vec<PolicySummary>,
    pub comparisons: Vec<PairedComparison>,
}

impl TrialBatch {
    pub fn summary(&self, policy: Policy) -> &PolicySummary {
        self.summaries
            .iter()
            .find(|summary| summary.policy == policy)
            .expect("summary exists for every policy")
    }

    pub fn comparison(&self, candidate: Policy, baseline: Policy) -> Option<&PairedComparison> {
        self.comparisons
            .iter()
            .find(|comparison| comparison.candidate == candidate && comparison.baseline == baseline)
    }
}

/// Run `pairs` paired trials on the same perturbed traces for every policy and
/// compute summaries plus paired bootstrap comparisons of completion-based
/// switching against the fixed baselines.
pub fn run_paired_trials(
    trace: &Trace,
    pairs: usize,
    jitter: Jitter,
    bootstrap_resamples: usize,
) -> TrialBatch {
    let trials: Vec<TrialRuns> = (0..pairs as u32)
        .map(|trial| run_trial(trace, trial, &jitter))
        .collect();
    let summaries: Vec<PolicySummary> = Policy::ALL
        .iter()
        .map(|policy| summarise_policy(&trials, *policy))
        .collect();
    let bootstrap_seed = trace.seed ^ 0xB007_57A9_0000_0001;
    let comparisons: Vec<PairedComparison> =
        [Policy::AlwaysLan, Policy::AlwaysDirect, Policy::BestFixed]
            .iter()
            .map(|baseline| {
                paired_bootstrap(
                    &trials,
                    Policy::CompletionBased,
                    *baseline,
                    bootstrap_resamples,
                    bootstrap_seed,
                )
            })
            .collect();
    TrialBatch {
        trace_id: trace.id.clone(),
        label: trace.label.clone(),
        synthetic: trace.synthetic,
        seed: trace.seed,
        pairs,
        jitter,
        bootstrap_resamples,
        trials,
        summaries,
        comparisons,
    }
}

// ---------------------------------------------------------------------------
// Built-in synthetic cases
// ---------------------------------------------------------------------------

/// A built-in replay scenario: trace plus the per-trial jitter to apply.
#[derive(Debug, Clone, PartialEq)]
pub struct SyntheticCase {
    pub trace: Trace,
    pub jitter: Jitter,
}

fn route(
    id: &str,
    class: RouteClass,
    transport: Transport,
    arrival_s: f64,
    setup_s: f64,
    goodput_mb_s: f64,
) -> RouteProfile {
    RouteProfile {
        id: id.to_string(),
        class,
        transport,
        arrival_s,
        setup_s,
        goodput_bps: goodput_mb_s * 1_000_000.0,
        coexistence: true,
        allow_serial_switch: false,
        failure: None,
        repair_s: None,
    }
}

fn base_trace(
    id: &str,
    label: &str,
    seed: u64,
    workload: WorkloadKind,
    files: Vec<u64>,
    routes: Vec<RouteProfile>,
) -> Trace {
    Trace {
        id: id.to_string(),
        label: label.to_string(),
        synthetic: true,
        seed,
        direction: Direction::Send,
        workload,
        files,
        control_bytes_per_file: 4096,
        preparation_s: 0.2,
        file_commit_s: 0.02,
        final_commit_s: 0.05,
        risk_margin_s: 0.05,
        checkpoint_bytes: 64 * 1024 * 1024,
        checkpoint_seconds: 2.0,
        handover_cost_s: 0.25,
        verify_write_bps: Some(250_000_000.0),
        local_read_bps: Some(180_000_000.0),
        max_time_s: DEFAULT_MAX_TIME_S,
        routes,
    }
}

fn synthetic_album_sizes(count: usize, total_bytes: u64, seed: u64) -> Vec<u64> {
    let mut rng = SplitMix64::new(seed);
    let base = total_bytes / count as u64;
    let span = (base / 4).max(1);
    let mut sizes = Vec::with_capacity(count);
    let mut sum = 0u64;
    for _ in 0..count {
        let delta = (rng.next_u64() % (2 * span + 1)) as i64 - span as i64;
        let size = (base as i64 + delta).max(1) as u64;
        sizes.push(size);
        sum += size;
    }
    // Scale proportionally to the exact total, then hand out the < count
    // rounding remainder one byte at a time so count and total stay exact.
    let mut assigned = 0u64;
    for slot in sizes.iter_mut() {
        let scaled = ((*slot as u128 * total_bytes as u128) / sum as u128) as u64;
        *slot = scaled.max(1);
        assigned += *slot;
    }
    if assigned <= total_bytes {
        let remainder = (total_bytes - assigned).min(count as u64) as usize;
        for slot in sizes.iter_mut().take(remainder) {
            *slot += 1;
        }
    }
    sizes
}

/// Built-in realistic replay cases. Every trace is explicitly labelled synthetic.
pub fn synthetic_cases() -> Vec<SyntheticCase> {
    let mut cases = Vec::new();

    // 1. 10 GB video: LAN starts immediately; direct QUIC arrives at 5 s + 3 s setup.
    let mut late_direct = base_trace(
        "synthetic-10gb-video-late-direct",
        "synthetic: 10 GB single-file video; LAN starts first, 5 GHz direct QUIC arrives at 5 s + 3 s setup",
        0x106B_0001,
        WorkloadKind::LargeFile,
        vec![10_000_000_000],
        vec![
            route("lan", RouteClass::ExistingLan, Transport::Tcp, 0.0, 0.5, 80.0),
            route("direct", RouteClass::DirectQuic, Transport::Udp, 5.0, 3.0, 120.0),
        ],
    );
    late_direct.preparation_s = 0.4;
    cases.push(SyntheticCase {
        trace: late_direct,
        jitter: Jitter {
            goodput_pct: 0.08,
            setup_pct: 0.10,
        },
    });

    // 2. 2 GB video: direct is ready early; completion starts LAN and pays route regret.
    let early_direct = base_trace(
        "synthetic-2gb-video-early-direct-route-regret",
        "synthetic: 2 GB video; LAN 40 MB/s ready at 0.1 s, direct QUIC 100 MB/s ready at 3 s; completion starts LAN and waits for the 10 s cooldown",
        0x206B_0002,
        WorkloadKind::LargeFile,
        vec![2_000_000_000],
        vec![
            route("lan", RouteClass::ExistingLan, Transport::Tcp, 0.0, 0.1, 40.0),
            route("direct", RouteClass::DirectQuic, Transport::Udp, 0.0, 3.0, 100.0),
        ],
    );
    cases.push(SyntheticCase {
        trace: early_direct,
        jitter: Jitter {
            goodput_pct: 0.06,
            setup_pct: 0.10,
        },
    });

    // 3. Forced loss during takeover: LAN dies inside the handover window.
    let mut lan_failure = route(
        "lan",
        RouteClass::ExistingLan,
        Transport::Tcp,
        0.0,
        0.1,
        60.0,
    );
    lan_failure.failure = Some(FailureTrigger::AtTime { t_s: 10.6 });
    let mut forced_loss = base_trace(
        "synthetic-forced-loss-during-takeover",
        "synthetic: 3 GB video; LAN fails at 10.6 s inside the 10.5 s -> 10.8 s direct takeover window",
        0x306B_0003,
        WorkloadKind::LargeFile,
        vec![3_000_000_000],
        vec![
            lan_failure,
            route("direct", RouteClass::DirectQuic, Transport::Udp, 4.0, 2.0, 140.0),
        ],
    );
    forced_loss.preparation_s = 0.3;
    forced_loss.checkpoint_seconds = 1.5;
    forced_loss.handover_cost_s = 0.3;
    forced_loss.verify_write_bps = Some(300_000_000.0);
    cases.push(SyntheticCase {
        trace: forced_loss,
        jitter: Jitter {
            goodput_pct: 0.05,
            setup_pct: 0.06,
        },
    });

    // 4. 2,000-photo album: small files, per-file commit cost and an 8 MiB checkpoint window.
    let mut album = base_trace(
        "synthetic-album-2000-photos-usb-arrival",
        "synthetic: 2,000-photo album (4 GB total); LAN 35 MB/s starts first, wired USB networking 90 MB/s becomes ready at 9 s",
        0x406B_0004,
        WorkloadKind::PhotoAlbum,
        synthetic_album_sizes(2000, 4_000_000_000, 0xA1B2_C3D4),
        vec![
            route("lan", RouteClass::ExistingLan, Transport::Tcp, 0.0, 0.5, 35.0),
            route("usb", RouteClass::Usb, Transport::Tcp, 8.0, 1.0, 90.0),
            route("direct", RouteClass::DirectQuic, Transport::Udp, 10.0, 3.0, 70.0),
        ],
    );
    album.preparation_s = 0.5;
    album.file_commit_s = 0.002;
    album.risk_margin_s = 0.02;
    album.checkpoint_bytes = 8 * 1024 * 1024;
    album.checkpoint_seconds = 1.0;
    album.handover_cost_s = 0.2;
    album.verify_write_bps = Some(200_000_000.0);
    album.local_read_bps = Some(200_000_000.0);
    cases.push(SyntheticCase {
        trace: album,
        jitter: Jitter {
            goodput_pct: 0.06,
            setup_pct: 0.08,
        },
    });

    // 5. Receiver-bound storage: the cost model sees the 45 MB/s write stage and
    //    refuses a pointless upgrade to a 120 MB/s network link.
    let mut receiver_bound = base_trace(
        "synthetic-receiver-bound-storage",
        "synthetic: 1.5 GB selection; direct QUIC 120 MB/s would arrive at 4 s, but receiver verify/write 45 MB/s makes it barely faster than 40 MB/s LAN",
        0x506B_0005,
        WorkloadKind::LargeFile,
        vec![1_500_000_000],
        vec![
            route("lan", RouteClass::ExistingLan, Transport::Tcp, 0.0, 0.2, 40.0),
            route("direct", RouteClass::DirectQuic, Transport::Udp, 2.0, 2.0, 120.0),
        ],
    );
    receiver_bound.verify_write_bps = Some(45_000_000.0);
    receiver_bound.local_read_bps = Some(200_000_000.0);
    cases.push(SyntheticCase {
        trace: receiver_bound,
        jitter: Jitter {
            goodput_pct: 0.05,
            setup_pct: 0.08,
        },
    });

    cases
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planner::WorkloadKind;

    fn approx(actual: f64, expected: f64, tolerance: f64) {
        assert!(
            (actual - expected).abs() <= tolerance,
            "expected {expected}, got {actual}"
        );
    }

    fn tiny_trace(files: Vec<u64>, routes: Vec<RouteProfile>) -> Trace {
        Trace {
            id: "tiny".to_string(),
            label: "test trace (synthetic)".to_string(),
            synthetic: true,
            seed: 7,
            direction: Direction::Send,
            workload: WorkloadKind::LargeFile,
            files,
            control_bytes_per_file: 0,
            preparation_s: 0.0,
            file_commit_s: 0.02,
            final_commit_s: 0.05,
            risk_margin_s: 0.0,
            checkpoint_bytes: 64 * 1024 * 1024,
            checkpoint_seconds: 2.0,
            handover_cost_s: 0.25,
            verify_write_bps: None,
            local_read_bps: None,
            max_time_s: DEFAULT_MAX_TIME_S,
            routes,
        }
    }

    fn lan_profile(setup_s: f64, mb_s: f64) -> RouteProfile {
        route(
            "lan",
            RouteClass::ExistingLan,
            Transport::Tcp,
            0.0,
            setup_s,
            mb_s,
        )
    }

    fn direct_profile(arrival_s: f64, setup_s: f64, mb_s: f64) -> RouteProfile {
        route(
            "direct",
            RouteClass::DirectQuic,
            Transport::Udp,
            arrival_s,
            setup_s,
            mb_s,
        )
    }

    #[test]
    fn invalid_traces_fail_closed() {
        let base = tiny_trace(vec![100], vec![lan_profile(0.1, 10.0)]);
        assert!(base.validate().is_ok());

        let mut no_files = base.clone();
        no_files.files.clear();
        assert!(no_files.validate().is_err());

        let mut zero_file = base.clone();
        zero_file.files = vec![0];
        assert!(zero_file.validate().is_err());

        let mut duplicate_class = base.clone();
        duplicate_class.routes.push(lan_profile(0.2, 20.0));
        assert!(duplicate_class.validate().is_err());

        let mut zero_checkpoint = base.clone();
        zero_checkpoint.checkpoint_bytes = 0;
        assert!(zero_checkpoint.validate().is_err());

        let mut zero_goodput = base.clone();
        zero_goodput.routes[0].goodput_bps = 0.0;
        assert!(zero_goodput.validate().is_err());

        let mut unknown_target = base.clone();
        unknown_target.routes[0].failure = Some(FailureTrigger::WhenSwitchStarts {
            to: Some("ghost".into()),
        });
        assert!(unknown_target.validate().is_err());

        let result = simulate(&zero_file, Policy::CompletionBased);
        assert!(!result.success);
        assert_eq!(result.reason_code, "INVALID_TRACE");
        assert!(result.events.is_empty());
        assert_eq!(result.policy, Policy::CompletionBased);

        // Missing comparator routes are reported as failures, never guessed.
        let missing_direct = simulate(&base, Policy::AlwaysDirect);
        assert!(!missing_direct.success);
        assert_eq!(missing_direct.reason_code, "POLICY_ROUTE_MISSING");
        let completion = simulate(&base, Policy::CompletionBased);
        assert!(completion.success);
        let best = simulate(&base, Policy::BestFixed);
        assert!(best.success);
        assert_eq!(best.chosen_fixed_route.as_deref(), Some("lan"));
    }

    #[test]
    fn writer_gate_rejects_stale_generations_before_durable_writes() {
        let mut gate = WriterGate::new();
        assert!(!gate.is_active());
        assert!(gate.apply_durable_write(0, 10).is_err());
        let first = gate.begin_generation();
        assert_eq!(first, 1);
        assert!(gate.accepts(first));
        assert!(gate.apply_durable_write(first, 10).is_ok());

        let second = gate.begin_generation();
        assert_eq!(second, 2);
        assert!(!gate.accepts(first));
        assert_eq!(
            gate.apply_durable_write(first, 20),
            Err(StaleWriter {
                generation: 1,
                current: 2
            })
        );
        assert!(gate.apply_durable_write(second, 20).is_ok());
        assert_eq!(gate.current_generation(), 2);

        gate.quiesce();
        assert!(!gate.is_active());
        assert!(gate.apply_durable_write(second, 30).is_err());
        assert_eq!(WriterGate::default(), WriterGate::new());
    }

    #[test]
    fn deterministic_trace_matches_the_prepared_file_cost_model() {
        // 100 MB, no preparation/reuse: LAN = 0.1 + 2.5 s, Direct = 3 + 1 s, plus commits.
        let trace = tiny_trace(
            vec![100_000_000],
            vec![lan_profile(0.1, 40.0), direct_profile(0.0, 3.0, 100.0)],
        );
        let lan = simulate(&trace, Policy::AlwaysLan);
        assert!(lan.success);
        assert_eq!(lan.reason_code, "OK");
        approx(lan.elapsed_s, 0.1 + 2.5 + 0.02 + 0.05, 1e-9);
        assert_eq!(lan.chosen_fixed_route.as_deref(), Some("lan"));
        assert_eq!(lan.bytes_durable, 100_000_000);
        assert_eq!(lan.handovers, 0);
        assert_eq!(lan.files_committed, 1);

        let direct = simulate(&trace, Policy::AlwaysDirect);
        assert!(direct.success);
        approx(direct.elapsed_s, 3.0 + 1.0 + 0.02 + 0.05, 1e-9);

        // 100 MB stays on LAN: the 500 MB/s direct link is not worth switching for.
        let completion = simulate(&trace, Policy::CompletionBased);
        assert!(completion.success);
        approx(completion.elapsed_s, lan.elapsed_s, 1e-9);
        assert_eq!(completion.voluntary_upgrades, 0);
        assert_eq!(completion.bytes_replayed, 0);

        // The BestFixed oracle picks LAN for 100 MB.
        let best = simulate(&trace, Policy::BestFixed);
        assert!(best.success);
        assert_eq!(best.chosen_fixed_route.as_deref(), Some("lan"));
        approx(best.elapsed_s, lan.elapsed_s, 1e-9);

        // 1,000 MB picks Direct (25.1 s LAN vs 13 s Direct).
        let large = tiny_trace(
            vec![1_000_000_000],
            vec![lan_profile(0.1, 40.0), direct_profile(0.0, 3.0, 100.0)],
        );
        let best_large = simulate(&large, Policy::BestFixed);
        assert!(best_large.success);
        assert_eq!(best_large.chosen_fixed_route.as_deref(), Some("direct"));
        approx(best_large.elapsed_s, 3.0 + 10.0 + 0.07, 1e-9);
    }

    #[test]
    fn completion_switches_after_cooldown_and_replays_from_durable_checkpoint() {
        let case = synthetic_cases()
            .into_iter()
            .find(|case| case.trace.id == "synthetic-2gb-video-early-direct-route-regret")
            .unwrap();
        let run = simulate(&case.trace, Policy::CompletionBased);
        assert!(run.success);
        assert_eq!(run.reason_code, "OK");
        assert_eq!(run.voluntary_upgrades, 1);
        assert_eq!(run.handovers, 1);
        assert_eq!(run.recovery_handovers, 0);
        assert_eq!(run.failures, 0);
        assert_eq!(run.interruptions, 1);
        assert!(
            run.bytes_replayed > 0,
            "uncheckpointed bytes must be replayed"
        );
        assert!(run.replay_handovers >= 1);
        assert_eq!(run.bytes_sent, run.total_bytes + run.bytes_replayed);
        assert_eq!(run.bytes_durable, run.total_bytes);
        assert_eq!(run.stale_writes_rejected, 1);
        assert_eq!(run.sessions, 2);
        assert!(run
            .events
            .iter()
            .any(|event| event.stage == "handover_start"));

        // The first two confirming estimates are 500 ms apart, after the 10 s cooldown.
        let handover = run
            .events
            .iter()
            .find(|event| event.stage == "handover_start")
            .unwrap();
        approx(handover.t_s, 10.5, 1e-9);

        // Starting on LAN at 0.1 s and waiting for the cooldown costs time
        // against starting direct from the beginning.
        let lan = simulate(&case.trace, Policy::AlwaysLan);
        let direct = simulate(&case.trace, Policy::AlwaysDirect);
        let best = simulate(&case.trace, Policy::BestFixed);
        assert!(lan.success && direct.success && best.success);
        assert_eq!(best.chosen_fixed_route.as_deref(), Some("direct"));
        assert!(run.elapsed_s < lan.elapsed_s);
        assert!(run.elapsed_s > best.elapsed_s);
        assert_eq!(lan.bytes_replayed, 0);
        assert_eq!(direct.bytes_replayed, 0);
        assert_eq!(direct.handovers, 0);

        let verdict = recompute_verdict(&run.events).unwrap();
        assert!(verdict.consistent && verdict.success);
        assert_eq!(verdict.bytes_durable, run.total_bytes);
        approx(verdict.elapsed_s, run.elapsed_s, 1e-12);
    }

    #[test]
    fn forced_loss_during_takeover_recovers_with_fresh_session_and_replay() {
        let case = synthetic_cases()
            .into_iter()
            .find(|case| case.trace.id == "synthetic-forced-loss-during-takeover")
            .unwrap();
        let run = simulate(&case.trace, Policy::CompletionBased);
        assert!(run.success);
        assert_eq!(run.takeover_failures, 1);
        assert_eq!(run.failures, 1);
        assert_eq!(run.voluntary_upgrades, 1);
        assert_eq!(
            run.interruptions, 2,
            "one forced loss plus one voluntary handover"
        );
        assert!(run.bytes_replayed > 0);
        assert_eq!(run.bytes_sent, run.total_bytes + run.bytes_replayed);
        assert_eq!(run.bytes_durable, run.total_bytes);
        assert_eq!(run.recovery_handovers, 0);
        assert!(run.events.iter().any(|event| event.stage == "route_failure"
            && event.reason_code == "FORCED_LOSS_DURING_TAKEOVER"));
        let failure = run
            .events
            .iter()
            .find(|event| event.reason_code == "FORCED_LOSS_DURING_TAKEOVER")
            .unwrap();
        approx(failure.t_s, 10.6, 1e-9);
        let session_after = run
            .events
            .iter()
            .rev()
            .find(|event| event.stage == "session_start")
            .unwrap();
        approx(session_after.t_s, 10.9, 1e-9);
        assert!(recompute_verdict(&run.events).unwrap().success);

        // Always-LAN fails permanently on the same trace; failures stay in the denominator.
        let lan = simulate(&case.trace, Policy::AlwaysLan);
        assert!(!lan.success);
        assert_eq!(lan.reason_code, "NO_ROUTE_AVAILABLE");
        assert!(lan.bytes_durable < lan.total_bytes);
        let lan_verdict = recompute_verdict(&lan.events).unwrap();
        assert!(!lan_verdict.success);
        assert_eq!(lan_verdict.reason_code, "NO_ROUTE_AVAILABLE");
        let direct = simulate(&case.trace, Policy::AlwaysDirect);
        assert!(direct.success);
        let best = simulate(&case.trace, Policy::BestFixed);
        assert!(best.success);
        assert_eq!(best.chosen_fixed_route.as_deref(), Some("direct"));
    }

    #[test]
    fn loss_on_switch_start_and_while_awaiting_confirmation_recover_immediately() {
        // Failure exactly when the voluntary switch starts.
        let mut lan = lan_profile(0.1, 60.0);
        lan.failure = Some(FailureTrigger::WhenSwitchStarts {
            to: Some("direct".into()),
        });
        let mut trace = tiny_trace(
            vec![5_000_000_000],
            vec![lan, direct_profile(4.0, 2.0, 140.0)],
        );
        trace.preparation_s = 0.2;
        trace.checkpoint_bytes = 64 * 1024 * 1024;
        let run = simulate(&trace, Policy::CompletionBased);
        assert!(run.success);
        assert_eq!(run.takeover_failures, 1);
        assert_eq!(run.voluntary_upgrades, 1);
        assert_eq!(run.interruptions, 2);
        assert!(run.bytes_replayed > 0);
        assert_eq!(run.bytes_durable, run.total_bytes);
        assert!(run
            .events
            .iter()
            .any(|event| event.reason_code == "FORCED_LOSS_DURING_TAKEOVER"
                && event.stage == "route_failure"));
        assert_eq!(
            recompute_verdict(&run.events).unwrap().bytes_durable,
            trace.total_bytes()
        );

        // LAN fails between the first estimate (10.0 s) and its confirmation (10.5 s).
        let mut lan2 = lan_profile(0.1, 40.0);
        lan2.failure = Some(FailureTrigger::AtTime { t_s: 10.25 });
        let trace2 = tiny_trace(
            vec![2_000_000_000],
            vec![lan2, direct_profile(0.0, 3.0, 100.0)],
        );
        let recovered = simulate(&trace2, Policy::CompletionBased);
        assert!(recovered.success);
        assert_eq!(
            recovered.voluntary_upgrades, 0,
            "failure recovery is not a voluntary upgrade"
        );
        assert_eq!(recovered.recovery_handovers, 1);
        assert_eq!(recovered.failures, 1);
        assert_eq!(recovered.takeover_failures, 0);
        assert_eq!(recovered.interruptions, 1);
        assert!(recovered.bytes_replayed > 0);
        let recovery_session = recovered
            .events
            .iter()
            .find(|event| event.reason_code == "failure_recovery")
            .unwrap();
        approx(recovery_session.t_s, 10.25 + trace2.handover_cost_s, 1e-9);
        assert_eq!(recovered.bytes_durable, recovered.total_bytes);
        assert!(recompute_verdict(&recovered.events).unwrap().success);
    }

    #[test]
    fn fixed_policy_repairs_same_route_or_fails_without_duplicating_bytes() {
        let mut lan = lan_profile(0.1, 40.0);
        lan.failure = Some(FailureTrigger::AtTime { t_s: 1.5 });
        lan.repair_s = Some(2.0);
        let trace = tiny_trace(
            vec![300_000_000],
            vec![lan, direct_profile(0.0, 0.5, 100.0)],
        );
        // LAN: setup 0.1, sends 1.4 s * 40 MB/s = 56 MB before failing at 1.5 s
        // (no periodic checkpoint yet), waits 2 s repair + 0.25 s fresh session, replays 56 MB.
        let lan_run = simulate(&trace, Policy::AlwaysLan);
        assert!(lan_run.success);
        assert_eq!(lan_run.failures, 1);
        assert_eq!(lan_run.recovery_handovers, 1);
        assert_eq!(lan_run.handovers, 1);
        assert_eq!(lan_run.voluntary_upgrades, 0);
        assert_eq!(lan_run.bytes_replayed, 56_000_000);
        assert_eq!(lan_run.bytes_sent, 356_000_000);
        assert_eq!(lan_run.bytes_durable, 300_000_000);
        assert_eq!(lan_run.stale_writes_rejected, 1);
        assert_eq!(lan_run.sessions, 2);
        assert!(recompute_verdict(&lan_run.events).unwrap().success);

        // Completion-based starts on early LAN and recovers immediately onto ready
        // direct at 1.5 s instead of waiting for LAN repair at 3.5 s.
        let completion = simulate(&trace, Policy::CompletionBased);
        assert!(completion.success);
        assert_eq!(completion.recovery_handovers, 1);
        assert_eq!(completion.voluntary_upgrades, 0);
        assert_eq!(completion.bytes_replayed, 56_000_000);
        let recovery = completion
            .events
            .iter()
            .find(|event| event.reason_code == "failure_recovery")
            .unwrap();
        approx(recovery.t_s, 1.5 + trace.handover_cost_s, 1e-9);
        assert!(completion.elapsed_s < lan_run.elapsed_s);
        assert!(recompute_verdict(&completion.events).unwrap().success);

        // Without repair the fixed LAN policy fails; the oracle picks direct.
        let mut no_repair = lan_profile(0.1, 40.0);
        no_repair.failure = Some(FailureTrigger::AtTime { t_s: 1.5 });
        let trace = tiny_trace(
            vec![300_000_000],
            vec![no_repair, direct_profile(0.0, 0.5, 100.0)],
        );
        let failed = simulate(&trace, Policy::AlwaysLan);
        assert!(!failed.success);
        assert_eq!(failed.reason_code, "NO_ROUTE_AVAILABLE");
        assert_eq!(failed.failures, 1);
        assert!(failed.bytes_durable < trace.total_bytes());
        let verdict = recompute_verdict(&failed.events).unwrap();
        assert!(!verdict.success);
        let best = simulate(&trace, Policy::BestFixed);
        assert!(best.success);
        assert_eq!(best.chosen_fixed_route.as_deref(), Some("direct"));
        let completion = simulate(&trace, Policy::CompletionBased);
        assert!(completion.success);
        assert_eq!(completion.recovery_handovers, 1);
    }

    #[test]
    fn serial_switch_is_modelled_only_with_approval() {
        // 10 GB LAN 40 MB/s; a faster Wi-Fi Direct route (120 MB/s) is not ready
        // in the background because it cannot coexist; it needs approval.
        let mut wifi_direct = route(
            "wifi_direct",
            RouteClass::WifiDirect,
            Transport::Udp,
            2.0,
            6.0,
            120.0,
        );
        wifi_direct.coexistence = false;
        wifi_direct.allow_serial_switch = true;
        let mut trace = tiny_trace(
            vec![10_000_000_000],
            vec![lan_profile(0.1, 40.0), wifi_direct.clone()],
        );
        trace.handover_cost_s = 0.5;
        let approved = simulate(&trace, Policy::CompletionBased);
        assert!(approved.success);
        assert_eq!(approved.voluntary_upgrades, 1);
        let handover = approved
            .events
            .iter()
            .find(|event| event.stage == "handover_start")
            .unwrap();
        approx(handover.t_s, 10.5, 1e-9);
        // Serial setup (6 s) + handshake (0.5 s) happen after the decision.
        let session = approved
            .events
            .iter()
            .rev()
            .find(|event| event.stage == "session_start")
            .unwrap();
        approx(session.t_s, 10.5 + 6.0 + 0.5, 1e-9);
        assert!(recompute_verdict(&approved.events).unwrap().success);

        // Without approval the disruptive candidate is never prepared or proposed.
        wifi_direct.allow_serial_switch = false;
        let mut blocked = trace.clone();
        blocked.routes[1] = wifi_direct;
        let refused = simulate(&blocked, Policy::CompletionBased);
        assert!(refused.success);
        assert_eq!(refused.voluntary_upgrades, 0);
        assert_eq!(refused.handovers, 0);
        approx(
            refused.elapsed_s,
            simulate(&blocked, Policy::AlwaysLan).elapsed_s,
            1e-9,
        );
    }

    #[test]
    fn album_case_commits_first_file_early_and_completes_all_2000_files() {
        let case = synthetic_cases()
            .into_iter()
            .find(|case| case.trace.id == "synthetic-album-2000-photos-usb-arrival")
            .unwrap();
        assert_eq!(case.trace.files.len(), 2000);
        assert_eq!(case.trace.total_bytes(), 4_000_000_000);
        assert!(case.trace.files.iter().all(|bytes| *bytes > 0));
        let run = simulate(&case.trace, Policy::CompletionBased);
        assert!(run.success);
        assert_eq!(run.files_committed, 2000);
        assert_eq!(run.bytes_durable, 4_000_000_000);
        assert_eq!(run.voluntary_upgrades, 1);
        assert!(
            run.bytes_replayed < 8 * 1024 * 1024 + 1,
            "small checkpoint window bounds replay"
        );
        let first_commit = run
            .events
            .iter()
            .find(|event| event.stage == "file_commit")
            .unwrap();
        assert!(first_commit.t_s < 1.0, "first file committed quickly");
        assert_eq!(
            run.events
                .iter()
                .filter(|event| event.stage == "file_commit")
                .count(),
            2000
        );
        let verdict = recompute_verdict(&run.events).unwrap();
        assert!(verdict.success);
        assert_eq!(verdict.bytes_durable, 4_000_000_000);

        let lan = simulate(&case.trace, Policy::AlwaysLan);
        let best = simulate(&case.trace, Policy::BestFixed);
        assert!(lan.success && best.success);
        assert!(run.elapsed_s < lan.elapsed_s);
        assert!(
            run.elapsed_s < best.elapsed_s,
            "overlapped start beats fixed USB"
        );
    }

    #[test]
    fn receiver_bound_case_does_not_switch_for_a_marginal_gain() {
        let case = synthetic_cases()
            .into_iter()
            .find(|case| case.trace.id == "synthetic-receiver-bound-storage")
            .unwrap();
        let run = simulate(&case.trace, Policy::CompletionBased);
        assert!(run.success);
        assert_eq!(run.voluntary_upgrades, 0);
        assert_eq!(run.handovers, 0);
        assert_eq!(run.bytes_replayed, 0);
        assert_eq!(run.interruptions, 0);
        let lan = simulate(&case.trace, Policy::AlwaysLan);
        assert!(lan.success);
        approx(run.elapsed_s, lan.elapsed_s, 1e-9);
        // Direct network alone would suggest 4 + 12.5 s; the 45 MB/s receiver binds.
        let direct = simulate(&case.trace, Policy::AlwaysDirect);
        assert!(direct.success);
        assert!(direct.elapsed_s > 4.0 + 1_500_000_000.0 / 45_000_000.0);
        assert!(direct.elapsed_s < run.elapsed_s);
        assert!(
            run.elapsed_s - direct.elapsed_s < 1.0,
            "regret from staying on LAN is small"
        );
    }

    #[test]
    fn paired_trials_and_bootstrap_are_reproducible() {
        let case = synthetic_cases()
            .into_iter()
            .find(|case| case.trace.id == "synthetic-2gb-video-early-direct-route-regret")
            .unwrap();
        let pairs = 8;
        let resamples = 200;
        let first = run_paired_trials(&case.trace, pairs, case.jitter, resamples);
        let second = run_paired_trials(&case.trace, pairs, case.jitter, resamples);
        assert_eq!(
            first, second,
            "same seed, jitter and pairs must reproduce exactly"
        );
        assert_eq!(first.trials.len(), pairs);
        assert_eq!(first.summaries.len(), 4);
        for (trial_index, trial) in first.trials.iter().enumerate() {
            assert_eq!(trial.trial, trial_index as u32);
            assert_eq!(trial.seed, mix_seed(case.trace.seed, trial_index as u32));
            assert!(trial.completion_based.success);
            assert!(trial.always_lan.success);
            assert!(trial.always_direct.success);
            assert!(trial.best_fixed.success);
            // Best fixed is never slower than the better of LAN/direct on the same trace.
            assert!(trial.best_fixed.elapsed_s <= trial.always_lan.elapsed_s + 1e-9);
            assert!(trial.best_fixed.elapsed_s <= trial.always_direct.elapsed_s + 1e-9);
            let regret = trial.route_regret_s(Policy::BestFixed).unwrap();
            approx(regret, 0.0, 1e-12);
        }
        let completion = first.summary(Policy::CompletionBased);
        assert_eq!(completion.trials, pairs);
        assert_eq!(completion.successes, pairs);
        assert_eq!(completion.failures, 0);
        assert!(completion.median_elapsed_s.is_some());
        assert!(completion.p95_elapsed_s.unwrap() >= completion.median_elapsed_s.unwrap());
        assert!(
            completion.median_route_regret_s.unwrap() > 0.0,
            "early direct makes fixed direct best"
        );
        assert!(completion.median_bytes_replayed.unwrap() > 0.0);

        for baseline in [Policy::AlwaysLan, Policy::AlwaysDirect, Policy::BestFixed] {
            let comparison = first.comparison(Policy::CompletionBased, baseline).unwrap();
            assert_eq!(comparison.total_pairs, pairs);
            assert_eq!(comparison.paired_successes, pairs);
            assert_eq!(comparison.paired_failures, 0);
            let median = comparison.median_difference_s.unwrap();
            assert!(comparison.ci95_low_s.unwrap() <= median + 1e-12);
            assert!(comparison.ci95_high_s.unwrap() >= median - 1e-12);
            assert!(comparison.ci95_low_s.unwrap() <= comparison.ci95_high_s.unwrap());
            assert_eq!(comparison.bootstrap_resamples, resamples);
            assert_eq!(
                comparison.improvement_supported,
                comparison.ci95_high_s.unwrap() < 0.0
            );
            assert_eq!(
                comparison.regression_supported,
                comparison.ci95_low_s.unwrap() > 0.0
            );
            assert_eq!(
                comparison.inconclusive,
                !comparison.improvement_supported && !comparison.regression_supported
            );
        }
        // Against always-LAN the completion policy is consistently faster.
        let vs_lan = first
            .comparison(Policy::CompletionBased, Policy::AlwaysLan)
            .unwrap();
        assert!(
            vs_lan.improvement_supported,
            "completion beats always-LAN: {vs_lan:?}"
        );
        // Against the earliest-best fixed route it is slightly slower on this trace.
        let vs_best = first
            .comparison(Policy::CompletionBased, Policy::BestFixed)
            .unwrap();
        assert!(
            vs_best.regression_supported,
            "early direct gives route regret: {vs_best:?}"
        );

        // Jitter actually perturbs the trace, deterministically per trial.
        let perturbed = perturb_trace(&case.trace, trial_seed_for(&case.trace, 3), &case.jitter);
        assert_ne!(
            perturbed.routes[0].goodput_bps,
            case.trace.routes[0].goodput_bps
        );
        let again = perturb_trace(&case.trace, trial_seed_for(&case.trace, 3), &case.jitter);
        assert_eq!(perturbed, again);
        let unperturbed = perturb_trace(&case.trace, 123, &Jitter::NONE);
        assert_eq!(unperturbed.seed, 123);
        assert_eq!(
            unperturbed.routes[0].goodput_bps,
            case.trace.routes[0].goodput_bps
        );
        // All policies in a trial share the same perturbed route parameters.
        let trial = run_trial(&case.trace, 3, &case.jitter);
        assert_eq!(trial.completion_based.seed, perturbed.seed);
        assert_eq!(trial.always_lan.seed, perturbed.seed);
        assert_eq!(trial.best_fixed.seed, perturbed.seed);
        assert_eq!(trial.always_lan.trial, 3);
    }

    fn trial_seed_for(trace: &Trace, trial: u32) -> u64 {
        mix_seed(trace.seed, trial)
    }

    #[test]
    fn all_builtin_cases_are_synthetic_valid_and_recomputable() {
        let cases = synthetic_cases();
        assert_eq!(cases.len(), 5);
        let mut ids = std::collections::BTreeSet::new();
        for case in &cases {
            assert!(
                case.trace.validate().is_ok(),
                "case {} invalid: {:?}",
                case.trace.id,
                case.trace.validate()
            );
            assert!(case.trace.synthetic);
            assert!(case.trace.label.starts_with("synthetic:"));
            assert!(ids.insert(case.trace.id.clone()));
            assert!(case.trace.route_index(RouteClass::ExistingLan).is_some());
            assert!(case.trace.route_index(RouteClass::DirectQuic).is_some());
            for policy in Policy::ALL {
                let result = simulate(&case.trace, policy);
                let expected_failure = case.trace.id == "synthetic-forced-loss-during-takeover"
                    && policy == Policy::AlwaysLan;
                if expected_failure {
                    assert!(!result.success);
                    assert_eq!(result.reason_code, "NO_ROUTE_AVAILABLE");
                    assert!(result.bytes_durable < result.total_bytes);
                } else {
                    assert!(
                        result.success,
                        "{} / {:?} failed: {}",
                        case.trace.id, policy, result.reason_code
                    );
                    assert_eq!(result.bytes_durable, case.trace.total_bytes());
                    assert_eq!(
                        result.bytes_sent,
                        result.total_bytes + result.bytes_replayed
                    );
                }
                assert!(result.bytes_sent <= result.total_bytes + result.bytes_replayed);
                let verdict = recompute_verdict(&result.events).unwrap();
                assert!(verdict.consistent);
                assert_eq!(verdict.success, result.success);
                assert_eq!(verdict.bytes_durable, result.bytes_durable);
                assert_eq!(verdict.bytes_sent, result.bytes_sent);
                assert_eq!(verdict.bytes_replayed, result.bytes_replayed);
                assert_eq!(verdict.handovers, result.handovers);
                approx(verdict.elapsed_s, result.elapsed_s, 1e-12);
                assert!(result.events.iter().all(|event| event.synthetic));
                assert!(result
                    .events
                    .iter()
                    .all(|event| event.route_evidence == "synthetic_trace"));
                // Unknown resource counters are explicit nulls in the JSON records.
                for event in &result.events {
                    let json = event_to_json(event);
                    assert!(json.contains("\"schema_version\":1"));
                    assert!(json.contains("\"synthetic\":true"));
                    assert!(json.contains("\"resource_samples\":null"));
                    assert!(!json.contains('\n'));
                    assert!(json.starts_with('{') && json.ends_with('}'));
                }
            }
        }
        let late_direct = &cases[0].trace;
        let completion = simulate(late_direct, Policy::CompletionBased);
        let lan = simulate(late_direct, Policy::AlwaysLan);
        let direct = simulate(late_direct, Policy::AlwaysDirect);
        assert!(completion.success && lan.success && direct.success);
        assert_eq!(completion.voluntary_upgrades, 1);
        assert!(completion.bytes_replayed > 0);
        assert!(
            completion.elapsed_s < direct.elapsed_s,
            "overlapped LAN start then direct beats waiting for direct"
        );
        assert!(completion.elapsed_s < lan.elapsed_s);
        assert!(recompute_verdict(&completion.events).unwrap().success);
    }

    #[test]
    fn event_jsonl_serialization_and_tamper_detection() {
        let trace = tiny_trace(
            vec![20_000_000],
            vec![lan_profile(0.1, 10.0), direct_profile(0.0, 1.0, 40.0)],
        );
        let mut trace = trace;
        trace.id = "trace-with-\"quote\"".to_string();
        let run = simulate(&trace, Policy::AlwaysLan);
        assert!(run.success);
        let jsonl = events_to_jsonl(&run.events);
        assert!(jsonl.ends_with('\n'));
        assert_eq!(jsonl.lines().count(), run.events.len());
        assert!(jsonl.contains("trace-with-\\\"quote\\\""));
        for line in jsonl.lines() {
            assert!(line.contains("\"stage\":"));
            assert!(line.contains("\"bytes_durable\":"));
        }

        // Independent evaluator agrees with the run result.
        let verdict = recompute_verdict(&run.events).unwrap();
        assert!(verdict.success);
        assert_eq!(verdict.run_id, run.events[0].run_id);
        approx(verdict.elapsed_s, run.elapsed_s, 1e-12);

        // Tampering is detected.
        let mut truncated = run.events.clone();
        truncated.pop();
        assert!(recompute_verdict(&truncated).is_err());

        let mut backwards = run.events.clone();
        let mut last = backwards.last().unwrap().clone();
        last.t_s = 0.0;
        backwards.push(last);
        assert!(recompute_verdict(&backwards).is_err());

        let mut early_success = run.events.clone();
        let last = early_success.last_mut().unwrap();
        last.bytes_durable = last.total_bytes - 1;
        assert!(recompute_verdict(&early_success).is_err());

        let mut bad_reason = run.events.clone();
        let last = bad_reason.last_mut().unwrap();
        last.reason_code = "NOT_OK".to_string();
        assert!(recompute_verdict(&bad_reason).is_err());
        assert!(recompute_verdict(&[]).is_err());
    }

    #[test]
    fn summary_and_bootstrap_edge_cases_are_inconclusive_not_invented() {
        let trace = tiny_trace(vec![100_000_000], vec![lan_profile(0.1, 40.0)]);
        let trials: Vec<TrialRuns> = (0..3)
            .map(|trial| run_trial(&trace, trial, &Jitter::NONE))
            .collect();
        assert!(trials.iter().all(|trial| !trial.always_direct.success));
        assert!(trials
            .iter()
            .all(|trial| trial.always_direct.reason_code == "POLICY_ROUTE_MISSING"));
        let summary = summarise_policy(&trials, Policy::AlwaysDirect);
        assert_eq!(summary.trials, 3);
        assert_eq!(summary.successes, 0);
        assert_eq!(summary.failures, 3);
        assert_eq!(summary.median_elapsed_s, None);
        assert_eq!(summary.p95_elapsed_s, None);
        let comparison = paired_bootstrap(
            &trials,
            Policy::CompletionBased,
            Policy::AlwaysDirect,
            50,
            9,
        );
        assert_eq!(comparison.paired_successes, 0);
        assert_eq!(comparison.paired_failures, 3);
        assert_eq!(comparison.median_difference_s, None);
        assert!(comparison.inconclusive);
        assert!(!comparison.improvement_supported);

        let same = paired_bootstrap(&trials, Policy::CompletionBased, Policy::BestFixed, 50, 9);
        assert_eq!(same.paired_successes, 3);
        assert_eq!(same.median_difference_s, Some(0.0));
        assert!(same.inconclusive);
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 0.5), Some(2.0));
        assert_eq!(percentile(&[], 0.5), None);
        assert_eq!(percentile(&[5.0], 0.95), Some(5.0));
    }
}
