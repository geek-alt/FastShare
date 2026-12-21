//! Isolated, offline correctness model of the FastShare v0.3.0 FTX v2
//! experiment semantics (§06 handover rules, §08 v2 records, §09 recovery).
//!
//! Example-only: this file does not change the v1 wire format or any
//! production code and uses only the standard library.
//!
//! Modeled rules:
//! - Negotiation requires both peers to advertise the v2 profile. Missing or
//!   mismatched capabilities start an unchanged v1 job before data moves, or
//!   restart an active v2 job as a fresh v1 job with a new transfer ID,
//!   manifest and authorization. A v2 journal is never reinterpreted as v1.
//! - TAKEOVER compares transfer, manifest digest, expected generation and a
//!   fresh session binding in one receiver-side critical section, discards
//!   outstanding old-generation writes, persists the next generation, and
//!   only then grants the replacement session ownership.
//! - CREDIT records are per file, cumulative, monotone within a generation,
//!   bounded by file size, reserved pipeline bytes and the replay limit.
//!   Grants only increase; existing reservations are never retracted.
//! - Stale generations are rejected before enqueue and checked again before
//!   the disk write. DURABLE_ACK advances only after file flush + journal
//!   commit. Resume starts at the receiver's durable journal end and discards
//!   the uncommitted suffix.
#![allow(dead_code)]
use std::collections::{BTreeMap, HashSet, VecDeque};

type TransferId = u32;

type FileId = u16;

type SessionId = u32;

type Generation = u64;

type Digest = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
enum FlowError {
    // Negotiation and journal version boundaries.
    TransferIdReused,
    JournalVersionMismatch,
    ManifestNotFresh,
    AuthorizationNotFresh,
    NotFallbackPlan,
    // Takeover validation and persistence.
    WrongTransfer,
    WrongSession,
    ManifestDigestMismatch,
    GenerationMismatch {
        expected: Generation,
        actual: Generation,
    },
    SessionNotFresh,
    PersistFailed,
    // Write path and storage.
    StaleGeneration,
    SessionNotBound,
    UnknownFile,
    UnexpectedOffset,
    BeyondFileSize,
    BeyondCredit,
    NoWriter,
    JournalCommitFailed,
    // Credit policy.
    InvalidCreditPolicy,
}
// ---------------------------------------------------------------------------
// Profile negotiation and fallback
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wire {
    V1,
    V2,
}

/// Durable job record. `reopen` is the only way to resume a journal, so a v2
/// journal cannot be opened by a v1 job and a v1 journal cannot be opened by
/// the v2 experiment.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Journal {
    wire: Wire,
    transfer: TransferId,
    manifest_digest: Digest,
    authorization: u64,
    durable_end: u64,
}

impl Journal {
    fn reopen(&self, wire: Wire) -> Result<&Journal, FlowError> {
        if self.wire == wire {
            Ok(self)
        } else {
            Err(FlowError::JournalVersionMismatch)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    /// New job without a complete v2 advertisement pair: unchanged v1 starts
    /// before any v2 data moves.
    V1Unchanged,
    /// New or reconnected v2 job on a v2 journal.
    V2 {
        transfer: TransferId,
        reconnect: bool,
    },
    /// Active v2 job that cannot continue on v2: safe restart with a fresh v1
    /// transfer, manifest and authorization. The v2 journal is left alone.
    V1FreshRestart { transfer: TransferId },
}

fn negotiate(
    local: Wire,
    remote: Option<Wire>,
    active: Option<&Journal>,
    next_transfer: TransferId,
) -> Result<Plan, FlowError> {
    let both_v2 = local == Wire::V2 && remote == Some(Wire::V2);
    match (active, both_v2) {
        (None, true) => Ok(Plan::V2 {
            transfer: next_transfer,
            reconnect: false,
        }),
        (None, false) => Ok(Plan::V1Unchanged),
        (Some(journal), true) => {
            // Reconnect with v2 only on a v2 journal.
            journal.reopen(Wire::V2)?;
            Ok(Plan::V2 {
                transfer: journal.transfer,
                reconnect: true,
            })
        }
        (Some(journal), false) => {
            if journal.wire == Wire::V2 {
                if next_transfer == journal.transfer {
                    return Err(FlowError::TransferIdReused);
                }
                Ok(Plan::V1FreshRestart {
                    transfer: next_transfer,
                })
            } else {
                Ok(Plan::V1Unchanged)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct V1Job {
    transfer: TransferId,
    manifest_digest: Digest,
    authorization: u64,
}

/// Build the fresh v1 job required when an active v2 job cannot continue on
/// v2. The new manifest and authorization must differ from the v2 job's.
fn fresh_v1_job(
    plan: Plan,
    previous: &Journal,
    manifest_digest: Digest,
    authorization: u64,
) -> Result<V1Job, FlowError> {
    let Plan::V1FreshRestart { transfer } = plan else {
        return Err(FlowError::NotFallbackPlan);
    };
    if previous.wire != Wire::V2 {
        return Err(FlowError::JournalVersionMismatch);
    }
    if transfer == previous.transfer {
        return Err(FlowError::TransferIdReused);
    }
    if manifest_digest == previous.manifest_digest {
        return Err(FlowError::ManifestNotFresh);
    }
    if authorization == previous.authorization {
        return Err(FlowError::AuthorizationNotFresh);
    }
    Ok(V1Job {
        transfer,
        manifest_digest,
        authorization,
    })
}
// ---------------------------------------------------------------------------
// Independent bounded credit
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CreditPolicy {
    frame: u64,
    reserved_pipeline: u64,
    replay_limit: u64,
}

impl CreditPolicy {
    fn new(frame: u64, reserved_pipeline: u64, replay_limit: u64) -> Result<Self, FlowError> {
        // Reserving and replaying at least one whole frame guarantees that the
        // seeded credit for a non-empty file can always carry one frame.
        if frame == 0 || reserved_pipeline < frame || replay_limit < frame {
            return Err(FlowError::InvalidCreditPolicy);
        }
        Ok(Self {
            frame,
            reserved_pipeline,
            replay_limit,
        })
    }
}

/// `C_new = min(file_size, W + reserved_pipeline_bytes, D + replay_limit)`
/// with a stable reservation. Returns `None` when no strictly larger grant
/// can be issued; an existing reservation is never reduced.
fn next_credit_end(
    policy: &CreditPolicy,
    file_size: u64,
    written_end: u64,
    durable_end: u64,
    current_end: u64,
) -> Option<u64> {
    if file_size == 0 || current_end >= file_size {
        return None;
    }
    let mut target = file_size
        .min(written_end.saturating_add(policy.reserved_pipeline))
        .min(durable_end.saturating_add(policy.replay_limit));
    // Seed enough credit for at least one frame (or the whole small file).
    if current_end == 0 {
        target = target.max(policy.frame.min(file_size));
    }
    if target <= current_end {
        return None; // withhold until the backlog falls
    }
    let end = if target == file_size {
        file_size // final fragment ends exactly at file size
    } else {
        (target / policy.frame) * policy.frame // nonterminal whole frames
    };
    if end <= current_end {
        None
    } else {
        Some(end)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Credit {
    transfer: TransferId,
    file: FileId,
    generation: Generation,
    sequence: u64,
    /// Exclusive permitted end offset.
    end: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DurableAck {
    transfer: TransferId,
    file: FileId,
    generation: Generation,
    durable_end: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DataFrame {
    file: FileId,
    generation: Generation,
    offset: u64,
    bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Takeover {
    transfer: TransferId,
    manifest_digest: Digest,
    expected_generation: Generation,
    session: SessionId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TakeoverGrant {
    transfer: TransferId,
    manifest_digest: Digest,
    generation: Generation,
    session: SessionId,
    resumed_from: BTreeMap<FileId, u64>,
    discarded_pending: usize,
}
// ---------------------------------------------------------------------------
// Sender-side view of credit, generations and durable acknowledgements
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CreditOutcome {
    Applied,
    IgnoredStaleGeneration,
    IgnoredDuplicateSequence,
    IgnoredWrongTransfer,
    RejectedUnknownFile,
    RejectedExceedsFileSize,
    RejectedNonMonotone,
    RejectedFutureGeneration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckOutcome {
    Applied,
    IgnoredStaleGeneration,
    IgnoredWrongTransfer,
    RejectedUnknownFile,
    RejectedFutureGeneration,
    RejectedBeyondSent,
}

#[derive(Clone, Debug)]
struct SenderFile {
    size: u64,
    data: Vec<u8>,   // local source bytes for this model
    sent_end: u64,   // S
    credit_end: u64, // C within the current generation
    last_credit_seq: u64,
    durable_seen: u64,
}

struct Sender {
    transfer: TransferId,
    session: SessionId,
    generation: Generation,
    frame: u64,
    files: BTreeMap<FileId, SenderFile>,
}

impl Sender {
    fn new(
        transfer: TransferId,
        session: SessionId,
        generation: Generation,
        frame: u64,
        files: Vec<(FileId, Vec<u8>)>,
    ) -> Self {
        let files = files
            .into_iter()
            .map(|(id, data)| {
                let size = data.len() as u64;
                (
                    id,
                    SenderFile {
                        size,
                        data,
                        sent_end: 0,
                        credit_end: 0,
                        last_credit_seq: 0,
                        durable_seen: 0,
                    },
                )
            })
            .collect();
        Self {
            transfer,
            session,
            generation,
            frame,
            files,
        }
    }
    /// Adopt a granted generation, reconciling from the receiver's durable
    /// record rather than from whatever the sender last observed.
    fn adopt_grant(&mut self, grant: &TakeoverGrant) -> Result<(), FlowError> {
        if grant.transfer != self.transfer {
            return Err(FlowError::WrongTransfer);
        }
        if grant.session != self.session {
            return Err(FlowError::WrongSession);
        }
        self.generation = grant.generation;
        for (id, file) in self.files.iter_mut() {
            let resumed = *grant.resumed_from.get(id).ok_or(FlowError::UnknownFile)?;
            if resumed > file.size {
                return Err(FlowError::BeyondFileSize);
            }
            file.sent_end = resumed;
            file.durable_seen = resumed;
            file.credit_end = 0;
            file.last_credit_seq = 0;
        }
        Ok(())
    }
    fn receive_credit(&mut self, credit: &Credit) -> CreditOutcome {
        if credit.transfer != self.transfer {
            return CreditOutcome::IgnoredWrongTransfer;
        }
        let Some(file) = self.files.get_mut(&credit.file) else {
            return CreditOutcome::RejectedUnknownFile;
        };
        if credit.generation < self.generation {
            return CreditOutcome::IgnoredStaleGeneration;
        }
        if credit.generation > self.generation {
            return CreditOutcome::RejectedFutureGeneration;
        }
        if credit.sequence <= file.last_credit_seq {
            return CreditOutcome::IgnoredDuplicateSequence;
        }
        if credit.end > file.size {
            return CreditOutcome::RejectedExceedsFileSize;
        }
        if credit.end < file.credit_end {
            return CreditOutcome::RejectedNonMonotone;
        }
        file.last_credit_seq = credit.sequence;
        file.credit_end = credit.end;
        CreditOutcome::Applied
    }
    /// Produce the next frame up to the exclusive credit end and file size.
    fn next_frame(&mut self, file_id: FileId) -> Option<DataFrame> {
        let frame = self.frame;
        let generation = self.generation;
        let file = self.files.get_mut(&file_id)?;
        let permitted = file.credit_end.min(file.size);
        if file.sent_end >= permitted {
            return None;
        }
        let start = file.sent_end;
        let end = permitted.min(start.saturating_add(frame));
        let bytes = file.data[start as usize..end as usize].to_vec();
        file.sent_end = end;
        Some(DataFrame {
            file: file_id,
            generation,
            offset: start,
            bytes,
        })
    }
    fn receive_durable_ack(&mut self, ack: &DurableAck) -> AckOutcome {
        if ack.transfer != self.transfer {
            return AckOutcome::IgnoredWrongTransfer;
        }
        let Some(file) = self.files.get_mut(&ack.file) else {
            return AckOutcome::RejectedUnknownFile;
        };
        if ack.generation < self.generation {
            return AckOutcome::IgnoredStaleGeneration;
        }
        if ack.generation > self.generation {
            return AckOutcome::RejectedFutureGeneration;
        }
        if ack.durable_end > file.sent_end {
            return AckOutcome::RejectedBeyondSent;
        }
        if ack.durable_end > file.durable_seen {
            file.durable_seen = ack.durable_end;
        }
        AckOutcome::Applied
    }
}
// ---------------------------------------------------------------------------
// Receiver: ownership takeover, ordering, durable journal and credit issuer
// ---------------------------------------------------------------------------
#[derive(Clone, Debug)]
struct PendingWrite {
    generation: Generation,
    session: SessionId,
    offset: u64,
    data: Vec<u8>,
}

#[derive(Clone, Debug)]
struct ReceiverFile {
    size: u64,
    received_end: u64, // R: contiguously received/enqueued
    written_end: u64,  // W: contiguously written to staging
    flushed_end: u64,  // flushed file frontier, not durable until journal commit
    durable_end: u64,  // D: contiguous durable journal end
    staging: Vec<u8>,
    journal: Vec<u8>,
    queue: VecDeque<PendingWrite>,
    credit_sequence: u64,
    credit_end: u64,
    discarded_writes: u64,
}

struct Receiver {
    transfer: TransferId,
    manifest_digest: Digest,
    generation: Generation,
    /// Durable ownership record. Written before the in-memory grant.
    persisted_generation: Generation,
    bound_session: Option<SessionId>,
    used_sessions: HashSet<SessionId>,
    policy: CreditPolicy,
    files: BTreeMap<FileId, ReceiverFile>,
    fail_next_persist: bool,
    fail_next_journal_commit: bool,
    generation_history: Vec<Generation>,
}

impl Receiver {
    fn new(
        transfer: TransferId,
        manifest_digest: Digest,
        initial_session: SessionId,
        policy: CreditPolicy,
        files: Vec<(FileId, u64)>,
    ) -> Self {
        let mut used_sessions = HashSet::new();
        used_sessions.insert(initial_session);
        let files = files
            .into_iter()
            .map(|(id, size)| {
                (
                    id,
                    ReceiverFile {
                        size,
                        received_end: 0,
                        written_end: 0,
                        flushed_end: 0,
                        durable_end: 0,
                        staging: Vec::new(),
                        journal: Vec::new(),
                        queue: VecDeque::new(),
                        credit_sequence: 0,
                        credit_end: 0,
                        discarded_writes: 0,
                    },
                )
            })
            .collect();
        Self {
            transfer,
            manifest_digest,
            generation: 0,
            persisted_generation: 0,
            bound_session: Some(initial_session),
            used_sessions,
            policy,
            files,
            fail_next_persist: false,
            fail_next_journal_commit: false,
            generation_history: vec![0],
        }
    }
    /// TAKEOVER: compare and persist ownership under one receiver lock.
    ///
    /// Order inside the critical section: compare record -> fence old writer
    /// and quiesce/discard old-generation pending writes -> reconcile from the
    /// durable journal -> persist the next generation -> grant ownership.
    fn takeover(&mut self, req: &Takeover) -> Result<TakeoverGrant, FlowError> {
        if req.transfer != self.transfer {
            return Err(FlowError::WrongTransfer);
        }
        if req.manifest_digest != self.manifest_digest {
            return Err(FlowError::ManifestDigestMismatch);
        }
        if req.expected_generation != self.generation {
            return Err(FlowError::GenerationMismatch {
                expected: req.expected_generation,
                actual: self.generation,
            });
        }
        if self.used_sessions.contains(&req.session) {
            return Err(FlowError::SessionNotFresh);
        }
        // Quiesce: fence the old writer, discard all outstanding writes of the
        // old generation, and reconcile W/R back to the durable journal end.
        self.bound_session = None;
        let mut discarded_pending = 0usize;
        for file in self.files.values_mut() {
            discarded_pending += file.queue.len();
            file.discarded_writes += file.queue.len() as u64;
            file.queue.clear();
            file.staging.truncate(file.durable_end as usize);
            file.flushed_end = file.durable_end;
            file.written_end = file.durable_end;
            file.received_end = file.durable_end;
            file.credit_sequence = 0;
            file.credit_end = 0;
        }
        // Persist the monotonically increasing writer generation BEFORE the
        // replacement session is granted ownership. If persistence fails, no
        // ownership is granted (and the old writer stays fenced).
        if self.fail_next_persist {
            self.fail_next_persist = false;
            return Err(FlowError::PersistFailed);
        }
        let next_generation = self.generation + 1;
        self.persisted_generation = next_generation;
        self.generation = next_generation;
        self.bound_session = Some(req.session);
        self.used_sessions.insert(req.session);
        self.generation_history.push(next_generation);
        let resumed_from = self
            .files
            .iter()
            .map(|(id, file)| (*id, file.durable_end))
            .collect();
        Ok(TakeoverGrant {
            transfer: self.transfer,
            manifest_digest: self.manifest_digest,
            generation: next_generation,
            session: req.session,
            resumed_from,
            discarded_pending,
        })
    }
    /// Issue a new CREDIT for the bound writer's generation, if the formula
    /// permits a strictly larger end offset.
    fn issue_credit(&mut self, file_id: FileId) -> Result<Option<Credit>, FlowError> {
        self.bound_session.ok_or(FlowError::NoWriter)?;
        let generation = self.generation;
        let policy = self.policy;
        let file = self.files.get_mut(&file_id).ok_or(FlowError::UnknownFile)?;
        let Some(end) = next_credit_end(
            &policy,
            file.size,
            file.written_end,
            file.durable_end,
            file.credit_end,
        ) else {
            return Ok(None);
        };
        file.credit_sequence += 1;
        file.credit_end = end;
        Ok(Some(Credit {
            transfer: self.transfer,
            file: file_id,
            generation,
            sequence: file.credit_sequence,
            end,
        }))
    }
    /// Gate before enqueue: a stale generation or unbound session is rejected
    /// before any receiver state is mutated.
    fn enqueue_data(
        &mut self,
        session: SessionId,
        generation: Generation,
        file_id: FileId,
        offset: u64,
        data: &[u8],
    ) -> Result<(), FlowError> {
        if generation != self.generation {
            return Err(FlowError::StaleGeneration);
        }
        if self.bound_session != Some(session) {
            return Err(FlowError::SessionNotBound);
        }
        let file = self.files.get_mut(&file_id).ok_or(FlowError::UnknownFile)?;
        if offset != file.received_end {
            return Err(FlowError::UnexpectedOffset);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(FlowError::BeyondFileSize)?;
        if end > file.size {
            return Err(FlowError::BeyondFileSize);
        }
        if end > file.credit_end {
            return Err(FlowError::BeyondCredit);
        }
        file.queue.push_back(PendingWrite {
            generation,
            session,
            offset,
            data: data.to_vec(),
        });
        file.received_end = end;
        Ok(())
    }
    /// Move up to `max_frames` queued writes into staging. The generation and
    /// session binding are checked again immediately before the disk write.
    fn drain_writes(&mut self, file_id: FileId, max_frames: usize) -> Result<usize, FlowError> {
        let generation = self.generation;
        let bound_session = self.bound_session;
        let file = self.files.get_mut(&file_id).ok_or(FlowError::UnknownFile)?;
        let mut written = 0usize;
        while written < max_frames {
            let Some(pending) = file.queue.pop_front() else {
                break;
            };
            if pending.generation != generation || bound_session != Some(pending.session) {
                file.discarded_writes += 1;
                continue;
            }
            if pending.offset != file.written_end {
                return Err(FlowError::UnexpectedOffset);
            }
            file.staging.extend_from_slice(&pending.data);
            file.written_end = pending.offset + pending.data.len() as u64;
            written += 1;
        }
        Ok(written)
    }
    /// Flush the staged file, then commit the contiguous durable journal
    /// transaction. A DURABLE_ACK is produced only after both succeed.
    fn checkpoint(&mut self, file_id: FileId) -> Result<Option<DurableAck>, FlowError> {
        let generation = self.generation;
        let transfer = self.transfer;
        {
            let file = self.files.get(&file_id).ok_or(FlowError::UnknownFile)?;
            if file.written_end == file.flushed_end && file.flushed_end == file.durable_end {
                return Ok(None);
            }
        }
        let fail_commit = self.fail_next_journal_commit;
        if fail_commit {
            self.fail_next_journal_commit = false;
        }
        let file = self.files.get_mut(&file_id).ok_or(FlowError::UnknownFile)?;
        // 1. Flush the staged file.
        file.flushed_end = file.flushed_end.max(file.written_end);
        // 2. Commit the matching contiguous offset and bytes to the journal.
        if fail_commit {
            return Err(FlowError::JournalCommitFailed);
        }
        if file.flushed_end > file.durable_end {
            file.journal = file.staging[..file.flushed_end as usize].to_vec();
            file.durable_end = file.flushed_end;
            return Ok(Some(DurableAck {
                transfer,
                file: file_id,
                generation,
                durable_end: file.durable_end,
            }));
        }
        Ok(None)
    }
}
// ---------------------------------------------------------------------------
// Demo entry point
// ---------------------------------------------------------------------------
fn main() {
    let policy = CreditPolicy::new(1024, 4096, 2048).unwrap();
    let digest = [0x42; 32];
    let source: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let mut receiver = Receiver::new(1, digest, 1, policy, vec![(0, source.len() as u64)]);
    let mut sender = Sender::new(1, 1, 0, 1024, vec![(0, source)]);
    let credit = receiver.issue_credit(0).unwrap().expect("seed credit");
    assert_eq!(sender.receive_credit(&credit), CreditOutcome::Applied);
    while let Some(frame) = sender.next_frame(0) {
        receiver
            .enqueue_data(
                sender.session,
                frame.generation,
                frame.file,
                frame.offset,
                &frame.bytes,
            )
            .unwrap();
    }
    receiver.drain_writes(0, usize::MAX).unwrap();
    let ack = receiver.checkpoint(0).unwrap().expect("durable ack");
    println!(
        "gen={} durable={} credit_end={}",
        ack.generation, ack.durable_end, credit.end
    );
    let v2_plan = negotiate(Wire::V2, Some(Wire::V2), None, 2).unwrap();
    println!("v2 plan: {v2_plan:?}");
    let journal = Journal {
        wire: Wire::V2,
        transfer: 1,
        manifest_digest: digest,
        authorization: 7,
        durable_end: ack.durable_end,
    };
    let fallback = negotiate(Wire::V2, None, Some(&journal), 2).unwrap();
    println!("fallback plan: {fallback:?}");
}
// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    const FRAME: u64 = 1000;
    fn policy(reserved_pipeline: u64, replay_limit: u64) -> CreditPolicy {
        CreditPolicy::new(FRAME, reserved_pipeline, replay_limit).unwrap()
    }
    fn source(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 37 + 11) % 251) as u8).collect()
    }
    fn digest(byte: u8) -> Digest {
        [byte; 32]
    }
    /// Push credits, frames, staging writes and checkpoints until the file is
    /// durable at the receiver.
    fn run_to_completion(
        sender: &mut Sender,
        receiver: &mut Receiver,
        file: FileId,
    ) -> Vec<DurableAck> {
        let mut acks = Vec::new();
        for _ in 0..64 {
            if receiver.files[&file].durable_end == receiver.files[&file].size {
                break;
            }
            while let Some(credit) = receiver.issue_credit(file).unwrap() {
                assert_eq!(sender.receive_credit(&credit), CreditOutcome::Applied);
            }
            while let Some(frame) = sender.next_frame(file) {
                receiver
                    .enqueue_data(
                        sender.session,
                        frame.generation,
                        frame.file,
                        frame.offset,
                        &frame.bytes,
                    )
                    .unwrap();
            }
            receiver.drain_writes(file, usize::MAX).unwrap();
            if let Some(ack) = receiver.checkpoint(file).unwrap() {
                assert_eq!(sender.receive_durable_ack(&ack), AckOutcome::Applied);
                acks.push(ack);
            }
        }
        assert_eq!(
            receiver.files[&file].durable_end, receiver.files[&file].size,
            "model failed to converge"
        );
        acks
    }

    #[test]
    fn credit_policy_requires_frame_sized_reservations() {
        let p = policy(3000, 2000);
        assert_eq!(p.frame, 1000);
        assert_eq!(p.reserved_pipeline, 3000);
        assert_eq!(p.replay_limit, 2000);
        assert_eq!(
            CreditPolicy::new(0, 1000, 1000),
            Err(FlowError::InvalidCreditPolicy)
        );
        assert_eq!(
            CreditPolicy::new(1000, 999, 2000),
            Err(FlowError::InvalidCreditPolicy)
        );
        assert_eq!(
            CreditPolicy::new(1000, 2000, 999),
            Err(FlowError::InvalidCreditPolicy)
        );
    }

    #[test]
    fn credit_formula_is_seeded_bounded_by_both_reservations_and_withholds() {
        // Replay-bound policy: C = min(size, W + 4000, D + 2000).
        let p = policy(4000, 2000);
        assert_eq!(next_credit_end(&p, 10_000, 0, 0, 0), Some(2000));
        // Small file: the whole file is one bounded grant.
        assert_eq!(next_credit_end(&p, 600, 0, 0, 0), Some(600));
        // No increase available: withhold, never reduce the existing grant.
        assert_eq!(next_credit_end(&p, 10_000, 0, 0, 2000), None);
        // Written far ahead but nothing durable: replay limit still 2000.
        assert_eq!(next_credit_end(&p, 10_000, 3500, 0, 2000), None);
        // Durable advance opens more credit up to D + replay_limit.
        assert_eq!(next_credit_end(&p, 10_000, 3500, 2000, 2000), Some(4000));
        // Pipeline-bound policy: C = min(size, W + 3000, D + 6000).
        let p2 = policy(3000, 6000);
        assert_eq!(next_credit_end(&p2, 12_000, 0, 0, 0), Some(3000));
        assert_eq!(next_credit_end(&p2, 12_000, 1000, 1000, 3000), Some(4000));
        assert_eq!(next_credit_end(&p2, 12_000, 5000, 1000, 4000), Some(7000));
        // Target shrinks below the issued reservation: keep it, send nothing.
        assert_eq!(next_credit_end(&p2, 12_000, 2000, 0, 7000), None);
        // Final fragment reaches file size exactly.
        assert_eq!(
            next_credit_end(&p2, 12_500, 10_000, 9000, 9000),
            Some(12_500)
        );
    }

    #[test]
    fn nonterminal_credit_is_rounded_to_whole_frames() {
        let p = policy(4200, 2300);
        // Raw target 2300 rounds down to the 2000 frame boundary.
        assert_eq!(next_credit_end(&p, 10_000, 0, 0, 0), Some(2000));
        // Raw target 4300 rounds down to 4000.
        assert_eq!(next_credit_end(&p, 10_000, 2000, 2000, 2000), Some(4000));
        // Raw target 2900 rounds to 2000, which is not beyond current 2000.
        assert_eq!(next_credit_end(&p, 10_000, 600, 600, 2000), None);
        // Raw target 6300 (bounded by D + replay_limit) rounds to 6000.
        assert_eq!(next_credit_end(&p, 10_000, 8000, 4000, 4000), Some(6000));
        // Never past file size.
        assert_eq!(
            next_credit_end(&p, 10_000, 10_000, 10_000, 8000),
            Some(10_000)
        );
    }

    #[test]
    fn sender_credit_is_per_file_bounded_and_ignores_stale_or_invalid_records() {
        let mut sender = Sender::new(7, 1, 1, FRAME, vec![(0, source(4500)), (1, source(3000))]);
        let c0 = Credit {
            transfer: 7,
            file: 0,
            generation: 1,
            sequence: 1,
            end: 2000,
        };
        assert_eq!(sender.receive_credit(&c0), CreditOutcome::Applied);
        let f0a = sender.next_frame(0).unwrap();
        let f0b = sender.next_frame(0).unwrap();
        assert_eq!((f0a.offset, f0b.offset), (0, 1000));
        assert_eq!(f0a.bytes.len() as u64, FRAME);
        assert_eq!(sender.next_frame(0), None); // exhausted file 0 credit
        assert_eq!(sender.next_frame(1), None); // file 1 has its own credit
        let c1 = Credit {
            transfer: 7,
            file: 1,
            generation: 1,
            sequence: 1,
            end: 1000,
        };
        assert_eq!(sender.receive_credit(&c1), CreditOutcome::Applied);
        assert_eq!(sender.next_frame(1).unwrap().offset, 0);
        assert_eq!(sender.next_frame(1), None);
        // Duplicate sequence does not raise the credit end.
        assert_eq!(
            sender.receive_credit(&Credit {
                sequence: 1,
                end: 4000,
                ..c0
            }),
            CreditOutcome::IgnoredDuplicateSequence
        );
        // Non-monotone end within the generation is rejected.
        assert_eq!(
            sender.receive_credit(&Credit {
                sequence: 2,
                end: 1500,
                ..c0
            }),
            CreditOutcome::RejectedNonMonotone
        );
        // Credit past file size is rejected.
        assert_eq!(
            sender.receive_credit(&Credit {
                sequence: 2,
                end: 5000,
                ..c0
            }),
            CreditOutcome::RejectedExceedsFileSize
        );
        // Stale generation is ignored.
        assert_eq!(
            sender.receive_credit(&Credit {
                generation: 0,
                sequence: 99,
                end: 4500,
                ..c0
            }),
            CreditOutcome::IgnoredStaleGeneration
        );
        // A future generation is not accepted before a takeover grant.
        assert_eq!(
            sender.receive_credit(&Credit {
                generation: 2,
                sequence: 1,
                end: 4500,
                ..c0
            }),
            CreditOutcome::RejectedFutureGeneration
        );
        // Wrong transfer and unknown file are rejected without mutation.
        assert_eq!(
            sender.receive_credit(&Credit { transfer: 8, ..c0 }),
            CreditOutcome::IgnoredWrongTransfer
        );
        assert_eq!(
            sender.receive_credit(&Credit { file: 9, ..c0 }),
            CreditOutcome::RejectedUnknownFile
        );
        // All rejected records left file 0 exactly at credit end 2000.
        assert_eq!(sender.next_frame(0), None);
        assert_eq!(sender.files[&0].credit_end, 2000);
        assert_eq!(sender.files[&0].last_credit_seq, 1);
        assert_eq!(sender.files[&1].credit_end, 1000);
        // A valid higher credit is applied.
        assert_eq!(
            sender.receive_credit(&Credit {
                sequence: 2,
                end: 3000,
                ..c0
            }),
            CreditOutcome::Applied
        );
        assert_eq!(sender.next_frame(0).unwrap().offset, 2000);
        assert_eq!(sender.next_frame(0), None);
        assert_eq!(sender.files[&1].sent_end, 1000); // file 1 untouched
    }

    #[test]
    fn receiver_credit_is_independent_per_file_and_write_gate_enforces_it() {
        let p = policy(3000, 2000); // frame 1000, reserved 3000, replay 2000
        let mut receiver = Receiver::new(7, digest(1), 1, p, vec![(0, 2500), (1, 5000)]);
        let mut sender = Sender::new(7, 1, 0, FRAME, vec![(0, source(2500)), (1, source(5000))]);
        // Both files start with independent sequence spaces.
        let credit0 = receiver.issue_credit(0).unwrap().unwrap();
        let credit1 = receiver.issue_credit(1).unwrap().unwrap();
        assert_eq!(
            credit0,
            Credit {
                transfer: 7,
                file: 0,
                generation: 0,
                sequence: 1,
                end: 2000
            }
        );
        assert_eq!(
            credit1,
            Credit {
                transfer: 7,
                file: 1,
                generation: 0,
                sequence: 1,
                end: 2000
            }
        );
        assert_eq!(receiver.issue_credit(0).unwrap(), None);
        assert_eq!(sender.receive_credit(&credit0), CreditOutcome::Applied);
        assert_eq!(sender.receive_credit(&credit1), CreditOutcome::Applied);
        for file in [0, 1] {
            for _ in 0..2 {
                let frame = sender.next_frame(file).unwrap();
                receiver
                    .enqueue_data(1, 0, file, frame.offset, &frame.bytes)
                    .unwrap();
            }
        }
        assert_eq!(sender.next_frame(0), None);
        assert_eq!(sender.next_frame(1), None);
        // Receiver rejects writes beyond granted credit, file size or order.
        let tail = source(500);
        assert_eq!(
            receiver.enqueue_data(1, 0, 0, 2000, &tail),
            Err(FlowError::BeyondCredit)
        );
        assert_eq!(receiver.files[&0].received_end, 2000);
        assert_eq!(
            receiver.enqueue_data(1, 0, 1, 2000, &source(4000)),
            Err(FlowError::BeyondFileSize)
        );
        assert_eq!(
            receiver.enqueue_data(1, 0, 0, 1500, &source(500)),
            Err(FlowError::UnexpectedOffset)
        );
        assert_eq!(receiver.files[&0].queue.len(), 2);
        // Make only file 0 durable; file 1 backlog does not affect file 0.
        assert_eq!(receiver.drain_writes(0, usize::MAX).unwrap(), 2);
        let ack0 = receiver.checkpoint(0).unwrap().unwrap();
        assert_eq!(ack0.durable_end, 2000);
        assert_eq!(receiver.files[&1].written_end, 0);
        assert_eq!(receiver.files[&1].durable_end, 0);
        assert_eq!(receiver.files[&1].queue.len(), 2);
        // File 0 receives its final partial-frame grant to exactly 2500.
        let credit0_tail = receiver.issue_credit(0).unwrap().unwrap();
        assert_eq!(
            credit0_tail,
            Credit {
                transfer: 7,
                file: 0,
                generation: 0,
                sequence: 2,
                end: 2500
            }
        );
        assert_eq!(sender.receive_credit(&credit0_tail), CreditOutcome::Applied);
        let tail_frame = sender.next_frame(0).unwrap();
        assert_eq!(tail_frame.offset, 2000);
        assert_eq!(tail_frame.bytes.len(), 500);
        receiver
            .enqueue_data(1, 0, 0, tail_frame.offset, &tail_frame.bytes)
            .unwrap();
        assert_eq!(sender.next_frame(0), None);
        // File 1 still has unwritten backlog, so its credit is withheld.
        assert_eq!(receiver.issue_credit(1).unwrap(), None);
        // Draining file 1 opens its own next grant independently.
        assert_eq!(receiver.drain_writes(1, usize::MAX).unwrap(), 2);
        receiver.checkpoint(1).unwrap().unwrap();
        let credit1_next = receiver.issue_credit(1).unwrap().unwrap();
        assert_eq!(
            credit1_next,
            Credit {
                transfer: 7,
                file: 1,
                generation: 0,
                sequence: 2,
                end: 4000
            }
        );
        // File 0's ledger was not disturbed by file 1's grants.
        assert_eq!(receiver.files[&0].credit_sequence, 2);
        assert_eq!(receiver.files[&0].credit_end, 2500);
        assert_eq!(receiver.files[&1].credit_sequence, 2);
        assert_eq!(receiver.files[&1].credit_end, 4000);
    }

    #[test]
    fn takeover_persists_generation_fences_stale_writer_and_reconciles_from_durable() {
        let p = policy(3000, 2000); // frame 1000, reserved 3000, replay 2000
        let file_bytes = source(8000);
        let manifest = digest(0xAA);
        let mut receiver = Receiver::new(7, manifest, 1, p, vec![(0, 8000)]);
        let mut old_sender = Sender::new(7, 1, 0, FRAME, vec![(0, file_bytes.clone())]);
        // Generation 0 progress: C=2000, then C=4000; W=3000, R=4000, D=2000.
        let c1 = receiver.issue_credit(0).unwrap().unwrap();
        assert_eq!((c1.generation, c1.sequence, c1.end), (0, 1, 2000));
        assert_eq!(old_sender.receive_credit(&c1), CreditOutcome::Applied);
        for _ in 0..2 {
            let frame = old_sender.next_frame(0).unwrap();
            receiver
                .enqueue_data(1, 0, 0, frame.offset, &frame.bytes)
                .unwrap();
        }
        assert_eq!(receiver.drain_writes(0, 2).unwrap(), 2);
        let ack1 = receiver.checkpoint(0).unwrap().unwrap();
        assert_eq!(ack1.durable_end, 2000);
        assert_eq!(old_sender.receive_durable_ack(&ack1), AckOutcome::Applied);
        let c2 = receiver.issue_credit(0).unwrap().unwrap();
        assert_eq!((c2.generation, c2.sequence, c2.end), (0, 2, 4000));
        assert_eq!(old_sender.receive_credit(&c2), CreditOutcome::Applied);
        for _ in 0..2 {
            let frame = old_sender.next_frame(0).unwrap();
            receiver
                .enqueue_data(1, 0, 0, frame.offset, &frame.bytes)
                .unwrap();
        }
        // One old-generation write is staged, one is still pending in queue.
        assert_eq!(receiver.drain_writes(0, 1).unwrap(), 1);
        assert_eq!(receiver.files[&0].written_end, 3000);
        assert_eq!(receiver.files[&0].received_end, 4000);
        assert_eq!(receiver.files[&0].durable_end, 2000);
        assert_eq!(receiver.files[&0].queue.len(), 1);
        assert_eq!(receiver.files[&0].staging.len(), 3000);
        assert_eq!(receiver.files[&0].journal.len(), 2000);
        // Losing or invalid claimants leave ownership untouched.
        let base = Takeover {
            transfer: 7,
            manifest_digest: manifest,
            expected_generation: 0,
            session: 2,
        };
        assert_eq!(
            receiver.takeover(&Takeover {
                transfer: 8,
                ..base
            }),
            Err(FlowError::WrongTransfer)
        );
        assert_eq!(
            receiver.takeover(&Takeover {
                manifest_digest: digest(0xBB),
                ..base
            }),
            Err(FlowError::ManifestDigestMismatch)
        );
        assert_eq!(
            receiver.takeover(&Takeover {
                expected_generation: 1,
                ..base
            }),
            Err(FlowError::GenerationMismatch {
                expected: 1,
                actual: 0
            })
        );
        // The old owner's session is not fresh.
        assert_eq!(
            receiver.takeover(&Takeover { session: 1, ..base }),
            Err(FlowError::SessionNotFresh)
        );
        assert_eq!(receiver.generation, 0);
        assert_eq!(receiver.persisted_generation, 0);
        assert_eq!(receiver.bound_session, Some(1));
        assert_eq!(receiver.files[&0].queue.len(), 1);
        assert_eq!(receiver.files[&0].staging.len(), 3000);
        assert_eq!(receiver.files[&0].received_end, 4000);
        assert_eq!(receiver.files[&0].credit_end, 4000);
        assert_eq!(receiver.generation_history, vec![0]);
        // Fresh session 2 wins the takeover.
        let grant = receiver.takeover(&base).unwrap();
        assert_eq!(
            grant,
            TakeoverGrant {
                transfer: 7,
                manifest_digest: manifest,
                generation: 1,
                session: 2,
                resumed_from: BTreeMap::from([(0, 2000)]),
                discarded_pending: 1,
            }
        );
        assert_eq!(receiver.generation, 1);
        assert_eq!(receiver.persisted_generation, 1);
        assert_eq!(receiver.bound_session, Some(2));
        assert_eq!(receiver.generation_history, vec![0, 1]);
        assert!(receiver.used_sessions.contains(&1));
        assert!(receiver.used_sessions.contains(&2));
        // Quiesce + reconcile: old queue discarded, uncommitted staged suffix
        // (2000..3000) dropped, W/R/D all at the durable journal end 2000.
        let f = &receiver.files[&0];
        assert_eq!(f.queue.len(), 0);
        assert_eq!(f.discarded_writes, 1);
        assert_eq!(f.written_end, 2000);
        assert_eq!(f.received_end, 2000);
        assert_eq!(f.flushed_end, 2000);
        assert_eq!(f.durable_end, 2000);
        assert_eq!(f.staging.len(), 2000);
        assert_eq!(&f.staging[..], &file_bytes[..2000]);
        assert_eq!(&f.journal[..], &file_bytes[..2000]);
        assert_eq!(f.credit_sequence, 0);
        assert_eq!(f.credit_end, 0);
        // A claimant that lost to generation 1 is rejected.
        assert_eq!(
            receiver.takeover(&Takeover { session: 3, ..base }),
            Err(FlowError::GenerationMismatch {
                expected: 0,
                actual: 1
            })
        );
        // Stale generation, losing claimant session and stale owner generation
        // are all rejected before enqueue with no receiver mutation.
        let late = source(1000);
        assert_eq!(
            receiver.enqueue_data(1, 0, 0, 2000, &late),
            Err(FlowError::StaleGeneration)
        );
        assert_eq!(
            receiver.enqueue_data(3, 1, 0, 2000, &late),
            Err(FlowError::SessionNotBound)
        );
        assert_eq!(
            receiver.enqueue_data(2, 0, 0, 2000, &late),
            Err(FlowError::StaleGeneration)
        );
        assert_eq!(receiver.files[&0].received_end, 2000);
        assert_eq!(receiver.files[&0].queue.len(), 0);
        assert_eq!(receiver.files[&0].staging.len(), 2000);
        assert_eq!(receiver.files[&0].journal.len(), 2000);
        // New session adopts the grant and reconciles from the receiver's D.
        let mut new_sender = Sender::new(7, 2, 0, FRAME, vec![(0, file_bytes.clone())]);
        new_sender.adopt_grant(&grant).unwrap();
        assert_eq!(new_sender.generation, 1);
        assert_eq!(new_sender.files[&0].sent_end, 2000);
        assert_eq!(new_sender.files[&0].durable_seen, 2000);
        assert_eq!(new_sender.files[&0].credit_end, 0);
        // Stale generation credit is ignored by the new writer.
        assert_eq!(
            new_sender.receive_credit(&Credit {
                transfer: 7,
                file: 0,
                generation: 0,
                sequence: 3,
                end: 6000,
            }),
            CreditOutcome::IgnoredStaleGeneration
        );
        assert_eq!(new_sender.next_frame(0), None);
        // Generation 1 credit starts a new sequence space from D=2000.
        let c_new = receiver.issue_credit(0).unwrap().unwrap();
        assert_eq!(
            c_new,
            Credit {
                transfer: 7,
                file: 0,
                generation: 1,
                sequence: 1,
                end: 4000
            }
        );
        // The old generation-0 sender does not accept generation-1 credit.
        assert_eq!(
            old_sender.receive_credit(&c_new),
            CreditOutcome::RejectedFutureGeneration
        );
        assert_eq!(new_sender.receive_credit(&c_new), CreditOutcome::Applied);
        for _ in 0..2 {
            let frame = new_sender.next_frame(0).unwrap();
            assert_eq!(frame.generation, 1);
            receiver
                .enqueue_data(2, 1, 0, frame.offset, &frame.bytes)
                .unwrap();
        }
        assert_eq!(receiver.drain_writes(0, usize::MAX).unwrap(), 2);
        let ack_new = receiver.checkpoint(0).unwrap().unwrap();
        assert_eq!(
            ack_new,
            DurableAck {
                transfer: 7,
                file: 0,
                generation: 1,
                durable_end: 4000
            }
        );
        assert_eq!(
            new_sender.receive_durable_ack(&ack_new),
            AckOutcome::Applied
        );
        // A delayed old-generation durable ACK is ignored.
        assert_eq!(
            new_sender.receive_durable_ack(&DurableAck {
                generation: 0,
                durable_end: 4000,
                ..ack_new
            }),
            AckOutcome::IgnoredStaleGeneration
        );
        assert_eq!(new_sender.files[&0].durable_seen, 4000);
        // Continue to completion on generation 1.
        let acks = run_to_completion(&mut new_sender, &mut receiver, 0);
        assert!(!acks.is_empty());
        assert!(acks.iter().all(|ack| ack.generation == 1));
        assert_eq!(receiver.files[&0].durable_end, 8000);
        assert_eq!(receiver.files[&0].journal, file_bytes);
        assert_eq!(receiver.issue_credit(0).unwrap(), None);
        assert_eq!(new_sender.next_frame(0), None);
        assert_eq!(receiver.generation, 1);
        assert_eq!(receiver.persisted_generation, 1);
    }

    #[test]
    fn persist_failure_grants_nothing_and_fences_old_writer_until_retry() {
        let p = policy(3000, 2000);
        let file_bytes = source(8000);
        let manifest = digest(0xCD);
        let mut receiver = Receiver::new(7, manifest, 1, p, vec![(0, 8000)]);
        let mut old_sender = Sender::new(7, 1, 0, FRAME, vec![(0, file_bytes.clone())]);
        let c1 = receiver.issue_credit(0).unwrap().unwrap();
        assert_eq!(old_sender.receive_credit(&c1), CreditOutcome::Applied);
        for _ in 0..2 {
            let frame = old_sender.next_frame(0).unwrap();
            receiver
                .enqueue_data(1, 0, 0, frame.offset, &frame.bytes)
                .unwrap();
        }
        assert_eq!(receiver.drain_writes(0, 1).unwrap(), 1);
        assert_eq!(receiver.files[&0].queue.len(), 1);
        // Persistence of the ownership generation fails: no grant is issued.
        receiver.fail_next_persist = true;
        let req = Takeover {
            transfer: 7,
            manifest_digest: manifest,
            expected_generation: 0,
            session: 2,
        };
        assert_eq!(receiver.takeover(&req), Err(FlowError::PersistFailed));
        assert_eq!(receiver.generation, 0);
        assert_eq!(receiver.persisted_generation, 0);
        assert_eq!(receiver.bound_session, None);
        assert_eq!(receiver.generation_history, vec![0]);
        assert!(!receiver.used_sessions.contains(&2));
        // Old writer was fenced and outstanding old writes were discarded.
        assert_eq!(receiver.files[&0].queue.len(), 0);
        assert_eq!(receiver.files[&0].staging.len(), 0);
        assert_eq!(receiver.files[&0].received_end, 0);
        assert_eq!(receiver.files[&0].written_end, 0);
        assert_eq!(receiver.files[&0].durable_end, 0);
        assert_eq!(receiver.files[&0].discarded_writes, 1);
        // While unowned, no credit is issued and no writer is accepted.
        assert_eq!(receiver.issue_credit(0), Err(FlowError::NoWriter));
        assert_eq!(
            receiver.enqueue_data(1, 0, 0, 0, &source(1000)),
            Err(FlowError::SessionNotBound)
        );
        assert_eq!(receiver.files[&0].received_end, 0);
        assert_eq!(receiver.files[&0].queue.len(), 0);
        // Retry persists generation 1 and grants session 2.
        let grant = receiver.takeover(&req).unwrap();
        assert_eq!(grant.generation, 1);
        assert_eq!(grant.session, 2);
        assert_eq!(grant.discarded_pending, 0);
        assert_eq!(grant.resumed_from, BTreeMap::from([(0, 0)]));
        assert_eq!(receiver.generation, 1);
        assert_eq!(receiver.persisted_generation, 1);
        assert_eq!(receiver.bound_session, Some(2));
        assert_eq!(receiver.generation_history, vec![0, 1]);
        let mut new_sender = Sender::new(7, 2, 0, FRAME, vec![(0, file_bytes.clone())]);
        new_sender.adopt_grant(&grant).unwrap();
        let acks = run_to_completion(&mut new_sender, &mut receiver, 0);
        assert!(acks.iter().all(|ack| ack.generation == 1));
        assert_eq!(receiver.files[&0].journal, file_bytes);
    }

    #[test]
    fn failed_journal_commit_blocks_ack_and_resume_uses_receiver_durable_record() {
        // frame 1000, reserved 4000, replay 4000.
        let p = policy(4000, 4000);
        let file_bytes = source(10_000);
        let manifest = digest(0x5E);
        let mut receiver = Receiver::new(7, manifest, 1, p, vec![(0, 10_000)]);
        let mut sender1 = Sender::new(7, 1, 0, FRAME, vec![(0, file_bytes.clone())]);
        // Gen 0: C=4000, all 4 frames received, 3 staged, 1 still queued.
        let c1 = receiver.issue_credit(0).unwrap().unwrap();
        assert_eq!(c1.end, 4000);
        assert_eq!(sender1.receive_credit(&c1), CreditOutcome::Applied);
        for _ in 0..4 {
            let frame = sender1.next_frame(0).unwrap();
            receiver
                .enqueue_data(1, 0, 0, frame.offset, &frame.bytes)
                .unwrap();
        }
        assert_eq!(receiver.drain_writes(0, 3).unwrap(), 3);
        assert_eq!(receiver.files[&0].written_end, 3000);
        assert_eq!(receiver.files[&0].received_end, 4000);
        assert_eq!(receiver.files[&0].queue.len(), 1);
        // Flush succeeds, journal commit fails: no durable advance, no ACK.
        receiver.fail_next_journal_commit = true;
        assert_eq!(receiver.checkpoint(0), Err(FlowError::JournalCommitFailed));
        assert_eq!(receiver.files[&0].flushed_end, 3000);
        assert_eq!(receiver.files[&0].durable_end, 0);
        assert_eq!(receiver.files[&0].journal.len(), 0);
        assert_eq!(receiver.files[&0].staging.len(), 3000);
        assert_eq!(sender1.files[&0].durable_seen, 0);
        // Retrying the commit succeeds and produces the DURABLE_ACK for 3000.
        let ack_3000 = receiver.checkpoint(0).unwrap().unwrap();
        assert_eq!(
            ack_3000,
            DurableAck {
                transfer: 7,
                file: 0,
                generation: 0,
                durable_end: 3000
            }
        );
        assert_eq!(&receiver.files[&0].journal[..], &file_bytes[..3000]);
        assert_eq!(sender1.receive_durable_ack(&ack_3000), AckOutcome::Applied);
        // Drain the last queued frame and commit to 4000, but lose the ACK.
        assert_eq!(receiver.drain_writes(0, usize::MAX).unwrap(), 1);
        let ack_4000_lost = receiver.checkpoint(0).unwrap().unwrap();
        assert_eq!(ack_4000_lost.durable_end, 4000);
        assert_eq!(receiver.files[&0].durable_end, 4000);
        // The sender's last observed durable end is still only 3000.
        assert_eq!(sender1.files[&0].durable_seen, 3000);
        // Resume with fresh session 5: granted from the receiver's durable
        // record (4000), not from the sender's last observed ACK (3000).
        let grant1 = receiver
            .takeover(&Takeover {
                transfer: 7,
                manifest_digest: manifest,
                expected_generation: 0,
                session: 5,
            })
            .unwrap();
        assert_eq!(grant1.generation, 1);
        assert_eq!(grant1.resumed_from, BTreeMap::from([(0, 4000)]));
        assert_eq!(receiver.files[&0].written_end, 4000);
        assert_eq!(receiver.files[&0].received_end, 4000);
        assert_eq!(receiver.files[&0].durable_end, 4000);
        assert_eq!(receiver.files[&0].staging.len(), 4000);
        assert_eq!(&receiver.files[&0].journal[..], &file_bytes[..4000]);
        let mut sender5 = Sender::new(7, 5, 0, FRAME, vec![(0, file_bytes.clone())]);
        sender5.adopt_grant(&grant1).unwrap();
        assert_eq!(sender5.generation, 1);
        assert_eq!(sender5.files[&0].sent_end, 4000);
        assert_eq!(sender5.files[&0].durable_seen, 4000);
        let c_gen1 = receiver.issue_credit(0).unwrap().unwrap();
        assert_eq!(
            c_gen1,
            Credit {
                transfer: 7,
                file: 0,
                generation: 1,
                sequence: 1,
                end: 8000
            }
        );
        assert_eq!(sender5.receive_credit(&c_gen1), CreditOutcome::Applied);
        let first = sender5.next_frame(0).unwrap();
        assert_eq!(first.offset, 4000); // committed content is not resent
        receiver
            .enqueue_data(5, 1, 0, first.offset, &first.bytes)
            .unwrap();
        for _ in 0..3 {
            let frame = sender5.next_frame(0).unwrap();
            receiver
                .enqueue_data(5, 1, 0, frame.offset, &frame.bytes)
                .unwrap();
        }
        assert_eq!(receiver.files[&0].received_end, 8000);
        // Only 2 of the 4 new frames reach staging; 2 stay queued.
        assert_eq!(receiver.drain_writes(0, 2).unwrap(), 2);
        assert_eq!(receiver.files[&0].written_end, 6000);
        assert_eq!(receiver.files[&0].durable_end, 4000);
        assert_eq!(receiver.files[&0].queue.len(), 2);
        // Second takeover: generation 2 discards the uncommitted suffix
        // (both staged bytes 4000..6000 and queued frames 6000..8000).
        let grant2 = receiver
            .takeover(&Takeover {
                transfer: 7,
                manifest_digest: manifest,
                expected_generation: 1,
                session: 6,
            })
            .unwrap();
        assert_eq!(grant2.generation, 2);
        assert_eq!(grant2.resumed_from, BTreeMap::from([(0, 4000)]));
        assert_eq!(grant2.discarded_pending, 2);
        assert_eq!(receiver.generation, 2);
        assert_eq!(receiver.persisted_generation, 2);
        assert_eq!(receiver.generation_history, vec![0, 1, 2]);
        assert_eq!(receiver.files[&0].discarded_writes, 2);
        assert_eq!(receiver.files[&0].staging.len(), 4000);
        assert_eq!(receiver.files[&0].written_end, 4000);
        assert_eq!(receiver.files[&0].received_end, 4000);
        assert_eq!(receiver.files[&0].durable_end, 4000);
        assert_eq!(&receiver.files[&0].journal[..], &file_bytes[..4000]);
        let mut sender6 = Sender::new(7, 6, 0, FRAME, vec![(0, file_bytes.clone())]);
        sender6.adopt_grant(&grant2).unwrap();
        assert_eq!(sender6.generation, 2);
        assert_eq!(sender6.files[&0].sent_end, 4000);
        // Stale generation credit and acknowledgements are ignored.
        assert_eq!(
            sender6.receive_credit(&Credit {
                transfer: 7,
                file: 0,
                generation: 1,
                sequence: 2,
                end: 10_000,
            }),
            CreditOutcome::IgnoredStaleGeneration
        );
        assert_eq!(
            sender6.receive_durable_ack(&DurableAck {
                transfer: 7,
                file: 0,
                generation: 0,
                durable_end: 8000,
            }),
            AckOutcome::IgnoredStaleGeneration
        );
        assert_eq!(sender6.files[&0].durable_seen, 4000);
        assert_eq!(sender6.files[&0].credit_end, 0);
        // Finish on generation 2 from D=4000; final bytes match exactly.
        let acks = run_to_completion(&mut sender6, &mut receiver, 0);
        assert!(acks.iter().all(|ack| ack.generation == 2));
        assert_eq!(receiver.checkpoint(0).unwrap(), None);
        assert_eq!(receiver.files[&0].journal, file_bytes);
        assert_eq!(receiver.files[&0].durable_end, 10_000);
        assert_eq!(receiver.generation, 2);
    }

    #[test]
    fn writer_persists_accepted_bytes_without_fresh_network_credit() {
        let p = policy(3000, 2000);
        let file_bytes = source(5000);
        let mut receiver = Receiver::new(7, digest(9), 1, p, vec![(0, 5000)]);
        let mut sender = Sender::new(7, 1, 0, FRAME, vec![(0, file_bytes.clone())]);
        let credit = receiver.issue_credit(0).unwrap().unwrap();
        assert_eq!(credit.end, 2000);
        assert_eq!(sender.receive_credit(&credit), CreditOutcome::Applied);
        for _ in 0..2 {
            let frame = sender.next_frame(0).unwrap();
            receiver
                .enqueue_data(1, 0, 0, frame.offset, &frame.bytes)
                .unwrap();
        }
        assert_eq!(sender.next_frame(0), None);
        assert_eq!(sender.files[&0].sent_end, 2000);
        assert_eq!(receiver.files[&0].received_end, 2000);
        // No fresh CREDIT is requested or issued from here on. The writer can
        // still drain, flush and commit every already accepted byte.
        assert_eq!(receiver.drain_writes(0, usize::MAX).unwrap(), 2);
        let ack = receiver.checkpoint(0).unwrap().unwrap();
        assert_eq!(
            ack,
            DurableAck {
                transfer: 7,
                file: 0,
                generation: 0,
                durable_end: 2000
            }
        );
        assert_eq!(sender.receive_durable_ack(&ack), AckOutcome::Applied);
        let f = &receiver.files[&0];
        assert_eq!(f.durable_end, 2000);
        assert_eq!(f.written_end, 2000);
        assert_eq!(f.received_end, 2000);
        assert_eq!(f.journal, file_bytes[..2000]);
        // Sender's durable knowledge advanced without any new credit.
        assert_eq!(sender.files[&0].durable_seen, 2000);
        assert_eq!(sender.files[&0].credit_end, 2000);
        assert_eq!(sender.files[&0].sent_end, 2000);
    }

    #[test]
    fn fallback_negotiation_never_reinterprets_v2_journal_as_v1() {
        let old_manifest = digest(0xAA);
        let new_manifest = digest(0xBB);
        let journal = Journal {
            wire: Wire::V2,
            transfer: 7,
            manifest_digest: old_manifest,
            authorization: 41,
            durable_end: 4000,
        };
        let next_transfer = 9;
        // New jobs: both must advertise v2; otherwise unchanged v1 starts
        // before any data moves.
        assert_eq!(
            negotiate(Wire::V2, Some(Wire::V2), None, next_transfer),
            Ok(Plan::V2 {
                transfer: next_transfer,
                reconnect: false
            })
        );
        assert_eq!(
            negotiate(Wire::V2, None, None, next_transfer),
            Ok(Plan::V1Unchanged)
        );
        assert_eq!(
            negotiate(Wire::V2, Some(Wire::V1), None, next_transfer),
            Ok(Plan::V1Unchanged)
        );
        assert_eq!(
            negotiate(Wire::V1, Some(Wire::V2), None, next_transfer),
            Ok(Plan::V1Unchanged)
        );
        // Active v2 job with both peers still advertising v2 reconnects on v2.
        assert_eq!(
            negotiate(Wire::V2, Some(Wire::V2), Some(&journal), next_transfer),
            Ok(Plan::V2 {
                transfer: 7,
                reconnect: true
            })
        );
        assert_eq!(journal.reopen(Wire::V2), Ok(&journal));
        // Active v2 job without the v2 capability restarts as fresh v1.
        let plan = negotiate(Wire::V2, None, Some(&journal), next_transfer).unwrap();
        assert_eq!(plan, Plan::V1FreshRestart { transfer: 9 });
        // The fresh v1 transfer cannot reuse the v2 transfer ID.
        assert_eq!(
            negotiate(Wire::V2, None, Some(&journal), 7),
            Err(FlowError::TransferIdReused)
        );
        // The v2 journal is never reopened as v1.
        assert_eq!(
            journal.reopen(Wire::V1),
            Err(FlowError::JournalVersionMismatch)
        );
        // Fresh manifest and authorization are both mandatory.
        assert_eq!(
            fresh_v1_job(plan, &journal, old_manifest, 99),
            Err(FlowError::ManifestNotFresh)
        );
        assert_eq!(
            fresh_v1_job(plan, &journal, new_manifest, 41),
            Err(FlowError::AuthorizationNotFresh)
        );
        let v1 = fresh_v1_job(plan, &journal, new_manifest, 99).unwrap();
        assert_eq!(
            v1,
            V1Job {
                transfer: 9,
                manifest_digest: new_manifest,
                authorization: 99
            }
        );
        // The old v2 journal keeps its version and durable progress intact.
        assert_eq!(
            journal.reopen(Wire::V1),
            Err(FlowError::JournalVersionMismatch)
        );
        assert_eq!(journal.reopen(Wire::V2).unwrap().durable_end, 4000);
        // A v1 journal is never reinterpreted as v2, and fresh_v1_job only
        // applies to the fallback plan.
        let v1_journal = Journal {
            wire: Wire::V1,
            transfer: 3,
            manifest_digest: old_manifest,
            authorization: 41,
            durable_end: 1000,
        };
        assert_eq!(
            negotiate(Wire::V2, Some(Wire::V2), Some(&v1_journal), next_transfer),
            Err(FlowError::JournalVersionMismatch)
        );
        assert_eq!(
            negotiate(Wire::V1, None, Some(&v1_journal), next_transfer),
            Ok(Plan::V1Unchanged)
        );
        assert_eq!(
            fresh_v1_job(
                Plan::V2 {
                    transfer: 9,
                    reconnect: false
                },
                &journal,
                new_manifest,
                99
            ),
            Err(FlowError::NotFallbackPlan)
        );
    }
}
