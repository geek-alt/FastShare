//! Focused integration seam between Internet Preservation Policy ranking and
//! the guarded pinned TLS sender fallback.
//!
//! This module is deliberately opt-in and offline-first: it never changes a
//! route, interface, DNS or VPN state and does not auto-enable any live
//! network behavior in the ordinary CLI. A caller supplies a fresh
//! preservation request/evidence after observing instability; the real
//! `InternetPreservationPolicy::rank_eligible_routes` evaluates it, and only a
//! checked `ExistingLan` TCP fallback with the same pinned peer identity may
//! proceed. The prior writer must be closed and joined first, the accepted
//! transfer journal/manifest and durable progress must verify, and the
//! fallback then runs through the guarded pinned TLS sender with the
//! `--require-local-ip` OS route checks.
//!
//! Unsafe evidence, stale evidence, identity changes, pin failures and source
//! changes pause instead of transferring. Pin failures and changed sources
//! additionally latch the coordinator so the same session is never retried.

use std::collections::HashMap;
use std::convert::TryInto;
use std::fs::{self, File};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ftx_core::{FileRecord, Journal, StreamingSha256, TransferOutcome, CHUNK_SIZE};
use ftx_discovery::capability::{
    CapabilityStore, Direction, NetworkPolicy, RouteCandidate, RouteClass,
};
use ftx_discovery::planner::TransferWork;
use ftx_discovery::preservation::{
    BlockedRoute, InternetPreservationPolicy, LinkConfiguration, PauseReason, PreservationDecision,
    PreservationRequest, RoutePreservationEvidence, RouteUseKind,
};
use ftx_discovery::Transport;
use ftx_protocol::{manifest_digest, offer_digest, ManifestEntry, OfferConfig};

use crate::guarded_sender::{run_guarded_pinned_send, GuardedSendErrorKind, GuardedSendRequest};
use crate::local_ip;

/// Pinned peer identity: a stable peer label and authenticated SPKI pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedPeer {
    pub label: String,
    pub pin: [u8; 32],
}

impl PinnedPeer {
    pub fn new(label: impl Into<String>, pin: [u8; 32]) -> Result<Self, String> {
        let label = label.into();
        if label.trim().is_empty() {
            return Err("pinned peer label must not be empty".into());
        }
        Ok(Self { label, pin })
    }

    pub fn same_identity(&self, other: &Self) -> bool {
        self.label == other.label && self.pin == other.pin
    }

    pub fn pin_hex(&self) -> String {
        self.pin.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

/// Observed instability trigger. `sequence` is an opaque caller-supplied
/// monotonic generation for the observation; preservation evidence must have
/// been freshly captured after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedInstability {
    pub sequence: u64,
    pub active_route: Option<RouteClass>,
}

impl ObservedInstability {
    pub fn new(sequence: u64, active_route: Option<RouteClass>) -> Self {
        Self {
            sequence,
            active_route,
        }
    }
}

/// Freshly supplied preservation request inputs and evidence. The seam never
/// reuses an old decision: the real policy is called on these inputs for each
/// attempt and `sequence` must advance past both the instability observation
/// and any previously consumed evidence.
#[derive(Debug, Clone)]
pub struct FreshPreservation {
    pub sequence: u64,
    pub link: LinkConfiguration,
    pub work: TransferWork,
    pub candidates: Vec<RouteCandidate>,
    pub evidence: Vec<RoutePreservationEvidence>,
    pub store: CapabilityStore,
    pub network_policy: NetworkPolicy,
}

/// Binding to the accepted sender transfer and its durable journal.
#[derive(Debug, Clone)]
pub struct AcceptedTransfer {
    pub peer: PinnedPeer,
    pub journal_path: PathBuf,
    pub files: Vec<PathBuf>,
    /// Optional expected transfer ID; when set it must equal the latest send
    /// transfer in the journal.
    pub transfer_id: Option<[u8; 16]>,
}

impl AcceptedTransfer {
    pub fn new(peer: PinnedPeer, journal_path: impl Into<PathBuf>, files: Vec<PathBuf>) -> Self {
        Self {
            peer,
            journal_path: journal_path.into(),
            files,
            transfer_id: None,
        }
    }

    pub fn with_transfer_id(mut self, transfer_id: [u8; 16]) -> Self {
        self.transfer_id = Some(transfer_id);
        self
    }

    pub fn verify(&self) -> Result<VerifiedTransfer, FailoverPauseReason> {
        verify_accepted_transfer(self)
    }
}

/// Verified journal manifest and durable resume progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransfer {
    pub transfer_id: [u8; 16],
    pub manifest_digest: [u8; 32],
    pub offer_digest: [u8; 32],
    pub total_bytes: u64,
    pub verified_durable_bytes: u64,
    pub file_count: usize,
}

/// Concrete fallback endpoint for the same pinned peer identity.
#[derive(Debug, Clone)]
pub struct FallbackEndpoint {
    pub peer: PinnedPeer,
    pub candidates: Vec<SocketAddr>,
    pub local_identity_dir: PathBuf,
    pub timeout: Duration,
    pub bind: Option<IpAddr>,
}

impl FallbackEndpoint {
    pub fn new(
        peer: PinnedPeer,
        candidates: Vec<SocketAddr>,
        local_identity_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            peer,
            candidates,
            local_identity_dir: local_identity_dir.into(),
            timeout: Duration::from_secs(10),
            bind: None,
        }
    }
}

/// Control of the previous pinned writer. Failover must close and join it
/// before opening the fallback connection or reading durable progress.
pub trait PriorWriter {
    /// Abort/close and wait for the previous writer. Returns `Ok(true)` only
    /// after the writer is fully stopped; `Ok(false)` or `Err` pauses failover.
    fn close_and_confirm(&mut self) -> Result<bool, String>;
}

impl PriorWriter for () {
    fn close_and_confirm(&mut self) -> Result<bool, String> {
        Ok(true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailoverPauseReason {
    RetryBlockedAfterTerminalFailure,
    StalePreservationEvidence {
        supplied: u64,
        instability: u64,
    },
    ReusedPreservationEvidence {
        supplied: u64,
        last_used: u64,
    },
    PreservationPolicyPaused {
        reason: PauseReason,
        blocked: Vec<BlockedRoute>,
    },
    PreservationPolicySelectedUnsafeRoute {
        route: RouteClass,
        transport: Transport,
        kind: RouteUseKind,
    },
    PeerIdentityMismatch,
    TransferJournalInvalid(String),
    VerifiedManifestMismatch(String),
    NoVerifiedDurableProgress,
    TransferAlreadyComplete,
    PriorWriterNotClosed(String),
    RequireLocalIpRejected(String),
    RouteSourceChanged(String),
    PinRejected(String),
    SourceChanged(String),
    TransportFailed(String),
}

impl FailoverPauseReason {
    /// Pin and source-change failures are terminal for this pinned session.
    pub fn is_terminal_no_retry(&self) -> bool {
        matches!(
            self,
            Self::RetryBlockedAfterTerminalFailure
                | Self::PeerIdentityMismatch
                | Self::PinRejected(_)
                | Self::SourceChanged(_)
                | Self::RouteSourceChanged(_)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailoverOutcome {
    Resumed {
        verified: VerifiedTransfer,
        outcome: TransferOutcome,
        endpoint: SocketAddr,
        local_addr: SocketAddr,
    },
    Paused {
        reason: FailoverPauseReason,
    },
}

impl FailoverOutcome {
    pub fn is_resumed(&self) -> bool {
        matches!(self, Self::Resumed { .. })
    }

    pub fn pause_reason(&self) -> Option<&FailoverPauseReason> {
        match self {
            Self::Paused { reason } => Some(reason),
            Self::Resumed { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalHalt {
    PeerIdentityMismatch,
    PinRejected,
    SourceChanged,
}

/// Stateful, single-shot failover seam for one pinned peer session.
pub struct FailoverCoordinator {
    peer: PinnedPeer,
    required_local_ip: IpAddr,
    last_evidence_sequence: Option<u64>,
    halted: Option<TerminalHalt>,
}

impl FailoverCoordinator {
    pub fn new(peer: PinnedPeer, required_local_ip: IpAddr) -> Result<Self, String> {
        local_ip::validate_required_local(required_local_ip).map_err(|error| error.to_string())?;
        Ok(Self {
            peer,
            required_local_ip,
            last_evidence_sequence: None,
            halted: None,
        })
    }

    pub fn peer(&self) -> &PinnedPeer {
        &self.peer
    }

    pub fn required_local_ip(&self) -> IpAddr {
        self.required_local_ip
    }

    pub fn is_halted(&self) -> bool {
        self.halted.is_some()
    }

    /// Evaluate freshly supplied evidence after an instability observation and
    /// perform at most one guarded pinned TLS failover attempt.
    ///
    /// Order is intentional: policy is evaluated first (no network or writer
    /// mutation on denial), the prior writer is closed/confirmed before any
    /// fallback connection, then the accepted journal/manifest/durable
    /// progress is verified from the now-stable snapshot, and finally the
    /// guarded pinned TLS sender resumes with the `--require-local-ip` route
    /// checks.
    pub fn attempt_failover(
        &mut self,
        instability: &ObservedInstability,
        preservation: &FreshPreservation,
        accepted: &AcceptedTransfer,
        fallback: &FallbackEndpoint,
        prior_writer: &mut dyn PriorWriter,
    ) -> FailoverOutcome {
        if self.halted.is_some() {
            return Self::paused(FailoverPauseReason::RetryBlockedAfterTerminalFailure);
        }

        if !self.peer.same_identity(&accepted.peer) || !self.peer.same_identity(&fallback.peer) {
            self.halted = Some(TerminalHalt::PeerIdentityMismatch);
            return Self::paused(FailoverPauseReason::PeerIdentityMismatch);
        }

        // Fresh evidence must have been captured after the instability
        // observation and must not reuse an earlier consumed sequence.
        if preservation.sequence <= instability.sequence {
            return Self::paused(FailoverPauseReason::StalePreservationEvidence {
                supplied: preservation.sequence,
                instability: instability.sequence,
            });
        }
        if let Some(last_used) = self.last_evidence_sequence {
            if preservation.sequence <= last_used {
                return Self::paused(FailoverPauseReason::ReusedPreservationEvidence {
                    supplied: preservation.sequence,
                    last_used,
                });
            }
        }
        self.last_evidence_sequence = Some(preservation.sequence);

        // Real policy ranking entry point. Never use the raw finish sorter.
        let decision = {
            let policy = InternetPreservationPolicy::automatic(preservation.link.clone());
            let request = PreservationRequest::new(
                Some(self.peer.label.as_str()),
                Direction::Send,
                &preservation.work,
                &preservation.candidates,
                &preservation.evidence,
            )
            .with_active_route(instability.active_route)
            .with_instability(true);
            policy.rank_eligible_routes(&request, &preservation.store, &preservation.network_policy)
        };

        match &decision {
            PreservationDecision::FallbackToLan { selected, .. }
                if selected.route == RouteClass::ExistingLan
                    && selected.transport == Transport::Tcp
                    && selected.kind == RouteUseKind::SafeLanFallback => {}
            PreservationDecision::FallbackToLan { selected, .. }
            | PreservationDecision::Use { selected, .. } => {
                return Self::paused(FailoverPauseReason::PreservationPolicySelectedUnsafeRoute {
                    route: selected.route,
                    transport: selected.transport,
                    kind: selected.kind,
                });
            }
            PreservationDecision::Pause { reason, blocked } => {
                return Self::paused(FailoverPauseReason::PreservationPolicyPaused {
                    reason: reason.clone(),
                    blocked: blocked.clone(),
                });
            }
        }

        // Prior writer must be fully closed before failover and before reading
        // the journal snapshot.
        match prior_writer.close_and_confirm() {
            Ok(true) => {}
            Ok(false) => {
                return Self::paused(FailoverPauseReason::PriorWriterNotClosed(
                    "prior writer reported it is still open".into(),
                ));
            }
            Err(error) => {
                return Self::paused(FailoverPauseReason::PriorWriterNotClosed(error));
            }
        }

        let verified = match verify_accepted_transfer(accepted) {
            Ok(verified) => verified,
            Err(reason) => {
                if matches!(reason, FailoverPauseReason::SourceChanged(_)) {
                    self.halted = Some(TerminalHalt::SourceChanged);
                }
                return Self::paused(reason);
            }
        };

        // Guarded pinned TLS sender fallback: same peer pin, actual OS
        // default-route/source probe (not just policy evidence), TCP local_addr
        // verification before handshake, route watching, and resume from the
        // verified journal.
        let request = GuardedSendRequest {
            required_local_ip: self.required_local_ip,
            peer_pin: self.peer.pin,
            local_identity_dir: fallback.local_identity_dir.clone(),
            candidates: fallback.candidates.clone(),
            files: accepted.files.clone(),
            journal_path: accepted.journal_path.clone(),
            resume: true,
            timeout: fallback.timeout,
            bind: fallback.bind,
        };

        match run_guarded_pinned_send(&request) {
            Ok(sent) => FailoverOutcome::Resumed {
                verified,
                outcome: sent.outcome,
                endpoint: sent.peer_addr,
                local_addr: sent.local_addr,
            },
            Err(error) => {
                let reason = match error.kind {
                    GuardedSendErrorKind::Rejected => {
                        FailoverPauseReason::RequireLocalIpRejected(error.message)
                    }
                    GuardedSendErrorKind::RouteSourceChanged => {
                        self.halted = Some(TerminalHalt::SourceChanged);
                        FailoverPauseReason::RouteSourceChanged(error.message)
                    }
                    GuardedSendErrorKind::SourceChanged => {
                        self.halted = Some(TerminalHalt::SourceChanged);
                        FailoverPauseReason::SourceChanged(error.message)
                    }
                    GuardedSendErrorKind::PinRejected => {
                        self.halted = Some(TerminalHalt::PinRejected);
                        FailoverPauseReason::PinRejected(error.message)
                    }
                    GuardedSendErrorKind::Transport => {
                        FailoverPauseReason::TransportFailed(error.message)
                    }
                };
                Self::paused(reason)
            }
        }
    }

    fn paused(reason: FailoverPauseReason) -> FailoverOutcome {
        FailoverOutcome::Paused { reason }
    }
}

/// Verify the accepted sender transfer's journal, recomputed manifest/offer
/// digests, source files and durable resume progress.
///
/// The journal schema has no separate "accepted" bit: non-zero verified
/// durable progress that matches the recomputed manifest is the persisted
/// evidence that the peer accepted the offer and checkpointed data. A
/// completed transfer or a journal with no verified durable progress pauses
/// instead of resuming.
pub fn verify_accepted_transfer(
    accepted: &AcceptedTransfer,
) -> Result<VerifiedTransfer, FailoverPauseReason> {
    if accepted.files.is_empty() {
        return Err(FailoverPauseReason::TransferJournalInvalid(
            "no source files were supplied".into(),
        ));
    }
    let journal = Journal::open(&accepted.journal_path).map_err(|error| {
        FailoverPauseReason::TransferJournalInvalid(format!(
            "opening journal {}: {error}",
            accepted.journal_path.display()
        ))
    })?;
    let transfer = journal
        .latest_transfer("send")
        .map_err(|error| {
            FailoverPauseReason::TransferJournalInvalid(format!("reading latest send: {error}"))
        })?
        .ok_or_else(|| {
            FailoverPauseReason::TransferJournalInvalid("no previous send transfer".into())
        })?;
    let transfer_id: [u8; 16] = transfer.transfer_id.as_slice().try_into().map_err(|_| {
        FailoverPauseReason::TransferJournalInvalid("transfer ID is not 16 bytes".into())
    })?;
    if let Some(expected) = accepted.transfer_id {
        if expected != transfer_id {
            return Err(FailoverPauseReason::TransferJournalInvalid(
                "expected transfer ID does not match latest send journal entry".into(),
            ));
        }
    }
    if transfer.direction != "send" || transfer.state != "active" {
        return Err(FailoverPauseReason::TransferJournalInvalid(format!(
            "journal transfer is not an active send (direction={}, state={})",
            transfer.direction, transfer.state
        )));
    }
    if transfer.offer_digest.len() != 32 || transfer.manifest_digest.len() != 32 {
        return Err(FailoverPauseReason::VerifiedManifestMismatch(
            "journal digests must be 32 bytes".into(),
        ));
    }

    let stored = journal.list_files(&transfer_id).map_err(|error| {
        FailoverPauseReason::TransferJournalInvalid(format!("listing journal files: {error}"))
    })?;
    if stored.is_empty() || stored.len() != accepted.files.len() {
        return Err(FailoverPauseReason::TransferJournalInvalid(format!(
            "journal has {} file(s), expected {}",
            stored.len(),
            accepted.files.len()
        )));
    }
    let mut by_name: HashMap<String, FileRecord> = HashMap::new();
    for record in stored {
        if by_name
            .insert(record.relative_path.clone(), record)
            .is_some()
        {
            return Err(FailoverPauseReason::TransferJournalInvalid(
                "journal contains duplicate manifest paths".into(),
            ));
        }
    }

    let mut entries: Vec<ManifestEntry> = Vec::with_capacity(accepted.files.len());
    let mut total_bytes = 0u64;
    let mut verified_durable_bytes = 0u64;
    let mut all_complete = true;

    for path in &accepted.files {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                FailoverPauseReason::TransferJournalInvalid("source file name is not UTF-8".into())
            })?;
        let record = by_name.remove(name).ok_or_else(|| {
            FailoverPauseReason::TransferJournalInvalid(format!(
                "{name} is not part of the journal manifest"
            ))
        })?;
        if record.transfer_id.as_slice() != transfer_id {
            return Err(FailoverPauseReason::TransferJournalInvalid(format!(
                "{name} belongs to another transfer"
            )));
        }
        if record.expected_sha256.len() != 32 {
            return Err(FailoverPauseReason::VerifiedManifestMismatch(format!(
                "{name} manifest SHA-256 is not 32 bytes"
            )));
        }
        if record.chunk_size != CHUNK_SIZE {
            return Err(FailoverPauseReason::TransferJournalInvalid(format!(
                "{name} chunk size does not match FTX v1"
            )));
        }
        let expected_chunk_count = if record.expected_size == 0 {
            0
        } else {
            u32::try_from(record.expected_size.div_ceil(CHUNK_SIZE as u64)).map_err(|_| {
                FailoverPauseReason::TransferJournalInvalid(format!(
                    "{name} chunk count exceeds u32"
                ))
            })?
        };
        if record.chunk_count != expected_chunk_count {
            return Err(FailoverPauseReason::TransferJournalInvalid(format!(
                "{name} chunk count is inconsistent with its size"
            )));
        }

        let metadata = fs::metadata(path).map_err(|error| {
            FailoverPauseReason::SourceChanged(format!("source {name} is unavailable: {error}"))
        })?;
        if !metadata.is_file() {
            return Err(FailoverPauseReason::SourceChanged(format!(
                "source {name} is not a regular file"
            )));
        }
        if metadata.len() != record.expected_size {
            return Err(FailoverPauseReason::SourceChanged(format!(
                "source {name} changed size since the accepted transfer"
            )));
        }
        let digest = hash_file(path).map_err(|error| {
            FailoverPauseReason::SourceChanged(format!("hashing source {name}: {error}"))
        })?;
        if digest.as_slice() != record.expected_sha256.as_slice() {
            return Err(FailoverPauseReason::SourceChanged(format!(
                "source {name} changed content since the accepted transfer"
            )));
        }

        let skipped = record.status == "skipped";
        if record.committed && record.status != "committed" {
            return Err(FailoverPauseReason::TransferJournalInvalid(format!(
                "{name} committed flag and status disagree"
            )));
        }
        if !skipped {
            if record.durable_offset > record.expected_size {
                return Err(FailoverPauseReason::NoVerifiedDurableProgress);
            }
            if record.committed {
                if record.durable_offset != record.expected_size || !record.verified {
                    return Err(FailoverPauseReason::TransferJournalInvalid(format!(
                        "{name} committed record has inconsistent durable state"
                    )));
                }
            } else {
                if matches!(record.status.as_str(), "failed") {
                    return Err(FailoverPauseReason::TransferJournalInvalid(format!(
                        "{name} is marked failed"
                    )));
                }
                if !matches!(
                    record.status.as_str(),
                    "queued" | "receiving" | "retry_pending" | "verified" | "committing"
                ) {
                    return Err(FailoverPauseReason::TransferJournalInvalid(format!(
                        "{name} has non-resumable status {}",
                        record.status
                    )));
                }
                if record.durable_offset != 0
                    && record.durable_offset != record.expected_size
                    && record.durable_offset % CHUNK_SIZE as u64 != 0
                {
                    return Err(FailoverPauseReason::NoVerifiedDurableProgress);
                }
            }
        }

        if !record.committed && !skipped {
            all_complete = false;
        }
        let progress = if skipped {
            0
        } else if record.committed {
            record.expected_size
        } else {
            record.durable_offset
        };
        verified_durable_bytes = verified_durable_bytes
            .checked_add(progress)
            .ok_or_else(|| {
                FailoverPauseReason::TransferJournalInvalid("durable bytes overflow".into())
            })?;
        total_bytes = total_bytes
            .checked_add(record.expected_size)
            .ok_or_else(|| {
                FailoverPauseReason::TransferJournalInvalid("total bytes overflow".into())
            })?;

        entries.push(ManifestEntry {
            file_id: record.file_id.clone().into(),
            entry_type: record.entry_type,
            relative_path: record.relative_path.clone(),
            size: record.expected_size,
            chunk_size: record.chunk_size,
            chunk_count: Some(record.chunk_count),
            sha256: Some(record.expected_sha256.clone().into()),
            modified_time: None,
        });
    }
    if !by_name.is_empty() {
        return Err(FailoverPauseReason::VerifiedManifestMismatch(
            "journal contains files outside the selected source set".into(),
        ));
    }
    if total_bytes != transfer.total_bytes {
        return Err(FailoverPauseReason::VerifiedManifestMismatch(
            "journal total bytes do not match the recomputed manifest".into(),
        ));
    }
    if transfer.committed_bytes > transfer.total_bytes {
        return Err(FailoverPauseReason::TransferJournalInvalid(
            "journal committed bytes exceed total bytes".into(),
        ));
    }

    let digest = manifest_digest(&entries).map_err(|error| {
        FailoverPauseReason::VerifiedManifestMismatch(format!("manifest digest failed: {error}"))
    })?;
    if digest.as_slice() != transfer.manifest_digest.as_slice() {
        return Err(FailoverPauseReason::VerifiedManifestMismatch(
            "recomputed manifest digest does not match the journal".into(),
        ));
    }
    let entry_count = u16::try_from(entries.len()).map_err(|_| {
        FailoverPauseReason::TransferJournalInvalid("manifest exceeds u16 entry count".into())
    })?;
    let config = OfferConfig {
        transfer_id: transfer.transfer_id.clone().into(),
        entry_count,
        total_bytes,
        manifest_version: 1,
        root_mode: transfer.root_mode,
        root_name: transfer.root_name.clone(),
        collision_policy: transfer.collision_policy,
        manifest_digest: digest.clone(),
    };
    let offer = offer_digest(&config).map_err(|error| {
        FailoverPauseReason::VerifiedManifestMismatch(format!("offer digest failed: {error}"))
    })?;
    if offer.as_slice() != transfer.offer_digest.as_slice() {
        return Err(FailoverPauseReason::VerifiedManifestMismatch(
            "recomputed offer digest does not match the journal".into(),
        ));
    }
    if verified_durable_bytes == 0 {
        return Err(FailoverPauseReason::NoVerifiedDurableProgress);
    }
    if all_complete {
        return Err(FailoverPauseReason::TransferAlreadyComplete);
    }

    Ok(VerifiedTransfer {
        transfer_id,
        manifest_digest: digest
            .as_slice()
            .try_into()
            .expect("32-byte manifest digest"),
        offer_digest: offer.as_slice().try_into().expect("32-byte offer digest"),
        total_bytes,
        verified_durable_bytes,
        file_count: entries.len(),
    })
}

fn hash_file(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = StreamingSha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize())
}
