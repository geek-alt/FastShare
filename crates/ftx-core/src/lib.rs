//! FTX v1 Phase 2 transfer engine.
//!
//! Phase 1 implemented the frame codec, offer, DATA, ACK, full-file SHA-256,
//! and commit over a development TCP stream. Phase 2 adds the SQLite journal,
//! serializable SHA-256 state, chunk hashes, and sender-side Zstandard.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ftx_path::{validate_path_set, Platform};
use ftx_protocol::file_status;
use ftx_protocol::*;
use ftx_storage::{ChunkCheckpoint, StorageError};
pub use ftx_storage::{FileRecord, Journal, TransferRecord};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};

pub mod measure;
pub mod pool;
pub mod sha256_state;
pub use measure::{
    analyze, Counters, Measure, MeasureConfig, MeasureMeta, MeasurementSummary, DOMINANT_SHARE_THRESHOLD_PCT,
};
pub use pool::BufferPool;
pub use sha256_state::{ShaStateError, StreamingSha256, SERIALIZED_LEN, STATE_FORMAT_V1};

pub const CHUNK_SIZE: u32 = 4 * 1024 * 1024;
/// Appendix A: maximum manifest entries in one transfer.
const MAX_MANIFEST_ENTRIES: usize = 10_000;
/// Bytes between durable checkpoints. `ACK.durable_offset` may lag the last
/// DATA by this much; only checkpointed bytes are resume-safe.
pub const CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;
/// DATA chunks the sender may have in flight before draining ACKs.
const ACK_WINDOW: usize = 16;
/// Queued full-size chunk jobs between the receiver reader and writer threads.
const WRITER_QUEUE_CHUNKS: usize = 4;
/// Maximum read-timeout tick suggested for callers that enable the receiver
/// checkpoint timer. The writer keeps its own monotonic deadline; the socket
/// timeout only bounds how quickly the reader notices a completed checkpoint.
pub const TIMER_TICK_MAX_MS: u64 = 50;
/// Probe size used to decide whether a chunk is worth compressing.
const COMPRESSION_PROBE: usize = 256 * 1024;
pub const APP_BUILD: &str = "FastShare/0.2.1-phase1";
const COLLISION_RENAME: u8 = 3;
const COLLISION_SKIP: u8 = 1;
const DESTINATION_FILESYSTEM: u8 = 2;

/// Experimental opt-in v1 sender scheduling. `FTX_ROLLING_ACK=1` consumes one
/// validated ACK before refilling the 16-frame window instead of draining all
/// 16 in a batch. Default off; no wire, validation, replay or journal change.
fn rolling_ack_enabled() -> bool {
    matches!(std::env::var("FTX_ROLLING_ACK").as_deref(), Ok("1"))
}

/// Thread-local transfer progress observer. Only installed inside
/// [`with_progress`]; worker threads never observe another thread's callback.
type ProgressCallback = Rc<dyn Fn(u64, u64)>;

thread_local! {
    static PROGRESS_OBSERVER: RefCell<Option<ProgressCallback>> = const { RefCell::new(None) };
}

/// Run `f` with an optional progress observer installed for this thread.
///
/// The callback receives `(logical_bytes_processed, total_bytes)` for each
/// send/receive transfer started on this thread while the scope is active.
/// Installing an observer never changes the wire protocol or public transfer
/// configs. A previously installed observer is restored when the scope exits,
/// including while unwinding from a panic.
pub fn with_progress<T, F>(callback: impl Fn(u64, u64) + 'static, f: F) -> T
where
    F: FnOnce() -> T,
{
    struct RestoreGuard {
        previous: Option<ProgressCallback>,
    }

    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            let previous = self.previous.take();
            let _ = PROGRESS_OBSERVER.try_with(|slot| {
                *slot.borrow_mut() = previous;
            });
        }
    }

    let callback: ProgressCallback = Rc::new(callback);
    let previous = PROGRESS_OBSERVER.with(|slot| slot.borrow_mut().replace(callback));
    let _guard = RestoreGuard { previous };
    f()
}

fn current_progress_observer() -> Option<ProgressCallback> {
    PROGRESS_OBSERVER
        .try_with(|slot| slot.borrow().clone())
        .ok()
        .flatten()
}

thread_local! {
    static PREPARATION_OBSERVER: RefCell<Option<ProgressCallback>> = const { RefCell::new(None) };
}

/// Run `f` with an optional source-preparation (hashing) observer installed
/// for this thread.
///
/// The callback receives `(logical_bytes_hashed, total_bytes)` while a sender
/// builds its manifest from local files. It is independent of
/// [`with_progress`], never changes hashing or integrity behaviour, and
/// restores any previously installed preparation observer on scope exit,
/// including while unwinding from a panic.
pub fn with_preparation<T, F>(callback: impl Fn(u64, u64) + 'static, f: F) -> T
where
    F: FnOnce() -> T,
{
    struct RestoreGuard {
        previous: Option<ProgressCallback>,
    }

    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            let previous = self.previous.take();
            let _ = PREPARATION_OBSERVER.try_with(|slot| {
                *slot.borrow_mut() = previous;
            });
        }
    }

    let callback: ProgressCallback = Rc::new(callback);
    let previous = PREPARATION_OBSERVER.with(|slot| slot.borrow_mut().replace(callback));
    let _guard = RestoreGuard { previous };
    f()
}

fn current_preparation_observer() -> Option<ProgressCallback> {
    PREPARATION_OBSERVER
        .try_with(|slot| slot.borrow().clone())
        .ok()
        .flatten()
}

type OfferConsentCallback = Rc<dyn Fn(&str, u64, u64) -> bool>;

thread_local! {
    static OFFER_CONSENT_OBSERVER: RefCell<Option<OfferConsentCallback>> =
        const { RefCell::new(None) };
}

/// Run `f` with an optional offer-consent observer installed for this thread.
///
/// Before a receiver creates destination/staging files, writes to its journal,
/// or sends ACCEPT for a fresh offer, the callback receives
/// `(first_relative_path, entry_count, total_bytes)`. Returning `false`
/// declines the offer and fails closed without accepting or writing files.
/// Resume queries invoke the callback after validating the journal and before
/// replaying state or writing/accepting anything; missing or invalid resume
/// state still fails closed. The previous observer is restored on scope exit,
/// including while unwinding from a panic.
pub fn with_offer_consent<T, F>(callback: impl Fn(&str, u64, u64) -> bool + 'static, f: F) -> T
where
    F: FnOnce() -> T,
{
    struct RestoreGuard {
        previous: Option<OfferConsentCallback>,
    }

    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            let previous = self.previous.take();
            let _ = OFFER_CONSENT_OBSERVER.try_with(|slot| {
                *slot.borrow_mut() = previous;
            });
        }
    }

    let callback: OfferConsentCallback = Rc::new(callback);
    let previous = OFFER_CONSENT_OBSERVER.with(|slot| slot.borrow_mut().replace(callback));
    let _guard = RestoreGuard { previous };
    f()
}

fn current_offer_consent() -> Option<OfferConsentCallback> {
    OFFER_CONSENT_OBSERVER
        .try_with(|slot| slot.borrow().clone())
        .ok()
        .flatten()
}

type PayloadCompleteCallback = Rc<dyn Fn()>;

thread_local! {
    static PAYLOAD_COMPLETE_OBSERVER: RefCell<Option<PayloadCompleteCallback>> =
        const { RefCell::new(None) };
}

/// Run `f` with an optional receiver payload-completion observer installed for
/// this thread.
///
/// The callback runs once for each non-skipped file after all of its DATA
/// frames have been accepted, written to staging and synced, and its final
/// durable checkpoint has been drained, but before the full-file SHA-256
/// comparison, `FILE_VERIFIED`, publish/rename or signed receipt exchange.
/// It is never invoked on the sender or for a skipped file. Installing an
/// observer never changes the wire protocol, integrity checks or transfer
/// configuration. The previous observer is restored on scope exit, including
/// while unwinding from a panic.
pub fn with_receiver_payload_complete<T, F>(callback: impl Fn() + 'static, f: F) -> T
where
    F: FnOnce() -> T,
{
    struct RestoreGuard {
        previous: Option<PayloadCompleteCallback>,
    }

    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            let previous = self.previous.take();
            let _ = PAYLOAD_COMPLETE_OBSERVER.try_with(|slot| {
                *slot.borrow_mut() = previous;
            });
        }
    }

    let callback: PayloadCompleteCallback = Rc::new(callback);
    let previous = PAYLOAD_COMPLETE_OBSERVER.with(|slot| slot.borrow_mut().replace(callback));
    let _guard = RestoreGuard { previous };
    f()
}

fn notify_receiver_payload_complete() {
    if let Some(callback) = PAYLOAD_COMPLETE_OBSERVER
        .try_with(|slot| slot.borrow().clone())
        .ok()
        .flatten()
    {
        callback();
    }
}

/// Per-transfer progress accounting, created only when a scoped observer is
/// installed on the calling thread.
struct TransferProgress {
    callback: ProgressCallback,
    total: u64,
    /// Bytes of files that have finished before the current file.
    base: u64,
    /// Highest logical offset reached in the current file.
    current: u64,
    active_size: u64,
    file_active: bool,
    last_done: u64,
}

impl TransferProgress {
    fn new(callback: ProgressCallback, total: u64) -> Self {
        Self {
            callback,
            total,
            base: 0,
            current: 0,
            active_size: 0,
            file_active: false,
            last_done: 0,
        }
    }

    #[inline]
    fn emit(&mut self, done: u64) {
        let done = done.min(self.total);
        // Guarantee monotonic delivery even if a caller reports an older value.
        if done < self.last_done {
            return;
        }
        self.last_done = done;
        (self.callback)(done, self.total);
    }

    /// Largest offset reported for a file before it is committed. The last
    /// logical byte is held back so a failed verification or skipped file can
    /// never report the whole transfer as complete.
    #[inline]
    fn uncommitted_cap(size: u64, offset: u64) -> u64 {
        let offset = offset.min(size);
        if size == 0 {
            0
        } else {
            offset.min(size - 1)
        }
    }

    /// Start a new logical file, or keep the high-water mark across a retry.
    fn begin_file(&mut self, size: u64, start_offset: u64) {
        if self.file_active {
            self.advance(start_offset);
            return;
        }
        self.file_active = true;
        self.active_size = size;
        self.current = Self::uncommitted_cap(size, start_offset);
        self.emit(self.base + self.current);
    }

    /// Record wire progress within the current file. Retries that restart from
    /// zero do not move progress backwards or count bytes twice.
    #[inline]
    fn advance(&mut self, offset: u64) {
        if !self.file_active {
            return;
        }
        let capped = Self::uncommitted_cap(self.active_size, offset);
        if capped > self.current {
            self.current = capped;
            self.emit(self.base + self.current);
        }
    }

    /// Finish the current file. `counted` is false when a file is skipped.
    fn finish_file(&mut self, size: u64, counted: bool) {
        if self.file_active {
            if counted {
                self.base += size;
            } else {
                // Keep already-reported resumed bytes so progress stays monotonic.
                self.base += self.current;
            }
        }
        self.file_active = false;
        self.active_size = 0;
        self.current = 0;
        self.emit(self.base);
    }

    /// Account for a file committed in an earlier attempt of a resumed transfer.
    fn add_committed_file(&mut self, size: u64) {
        self.base += size;
        self.emit(self.base);
    }
}

/// Sender-side source preparation (SHA-256 hashing) progress. Created only
/// when a scoped preparation observer is installed on the calling thread.
struct PreparationProgress {
    callback: ProgressCallback,
    total: u64,
    done: u64,
    last_done: u64,
}

impl PreparationProgress {
    fn new(callback: ProgressCallback, total: u64) -> Self {
        Self {
            callback,
            total,
            done: 0,
            last_done: 0,
        }
    }

    #[inline]
    fn emit(&mut self, done: u64) {
        let done = done.min(self.total);
        if done < self.last_done {
            return;
        }
        self.last_done = done;
        (self.callback)(done, self.total);
    }

    /// Report the initial zero-byte state before hashing begins.
    fn start(&mut self) {
        self.emit(0);
    }

    #[inline]
    fn advance(&mut self, bytes: u64) {
        if self.done >= self.total {
            return;
        }
        self.done = self.done.saturating_add(bytes).min(self.total);
        self.emit(self.done);
    }

    /// Ensure the final total is reported once all source bytes were hashed.
    fn finish(&mut self) {
        if self.done == self.total && self.last_done != self.total {
            self.emit(self.total);
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("path error: {0}")]
    Path(#[from] ftx_path::PathError),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("SHA-256 state error: {0}")]
    Sha(#[from] ShaStateError),
    #[error("peer error {code}: {text:?}")]
    Peer { code: u16, text: Option<String> },
    #[error("unexpected frame: expected {expected}, got {actual}")]
    UnexpectedFrame {
        expected: &'static str,
        actual: &'static str,
    },
    #[error("unexpected end of stream")]
    UnexpectedEof,
    #[error("invalid transfer: {0}")]
    Invalid(String),
    #[error("hash mismatch for {0}")]
    HashMismatch(String),
    #[error("peer rejected the transfer: {0:?}")]
    Rejected(Option<String>),
    #[error("unsupported feature: {0}")]
    Unsupported(String),
}

mod tree;
pub use tree::scan_folder;

/// A seekable document provider. Each call returns an independently owned
/// read handle positioned at the start; never retain an entire folder of fds.
pub trait DocumentSource: std::fmt::Debug + Send + Sync {
    fn open(&self, index: usize) -> io::Result<File>;
}

#[derive(Debug, Clone)]
pub struct SendConfig {
    pub relative_names: Option<Vec<String>>,
    pub documents: Option<Arc<dyn DocumentSource>>,
    pub transfer_id: [u8; 16],
    pub sender_label: Option<String>,
    pub resume: bool,
    /// Test hook: corrupt the first DATA payload of attempt 0.
    pub corrupt_first_attempt: bool,
    /// Refill the bounded ACK window after each validated acknowledgement.
    pub rolling_ack: bool,
    /// Opt-in stage measurement. `None` keeps the default path uninstrumented.
    pub measure: Option<Arc<Measure>>,
}

impl Default for SendConfig {
    fn default() -> Self {
        Self {
            relative_names: None,
            documents: None,
            transfer_id: random_id16(),
            sender_label: None,
            resume: false,
            corrupt_first_attempt: false,
            rolling_ack: false,
            measure: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    BeforeFileSync,
    AfterFileSync,
    BeforeJournalCommit,
    AfterJournalCommit,
    BeforeAck,
    AfterAck,
    BeforeCommit,
    AfterCommit,
}

impl FaultPoint {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "before-file-sync" => Some(Self::BeforeFileSync),
            "after-file-sync" => Some(Self::AfterFileSync),
            "before-journal" => Some(Self::BeforeJournalCommit),
            "after-journal" => Some(Self::AfterJournalCommit),
            "before-ack" => Some(Self::BeforeAck),
            "after-ack" => Some(Self::AfterAck),
            "before-commit" => Some(Self::BeforeCommit),
            "after-commit" => Some(Self::AfterCommit),
            _ => None,
        }
    }
}

/// Deterministic process-termination hook used by the crash-injection tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultPlan {
    pub point: FaultPoint,
    pub offset: u64,
}

impl FaultPlan {
    /// Read `FTX_TEST_FAULT_POINT` and `FTX_TEST_FAULT_OFFSET`.
    ///
    /// This is deliberately an environment hook, not a user-facing option. It
    /// only fires in debug builds unless `FTX_ALLOW_RELEASE_FAULT=1` is set.
    pub fn from_env() -> Option<Self> {
        let point = std::env::var("FTX_TEST_FAULT_POINT").ok()?;
        let point = FaultPoint::parse(&point)
            .unwrap_or_else(|| panic!("invalid FTX_TEST_FAULT_POINT: {point}"));
        let offset = std::env::var("FTX_TEST_FAULT_OFFSET")
            .unwrap_or_else(|_| "0".into())
            .parse::<u64>()
            .unwrap_or_else(|error| panic!("invalid FTX_TEST_FAULT_OFFSET: {error}"));
        Some(Self { point, offset })
    }
}

/// Terminate the process at a deterministic boundary for crash/resume tests.
pub fn maybe_fault(point: FaultPoint, offset: u64, plan: Option<FaultPlan>) {
    let Some(plan) = plan else { return };
    if plan.point != point || offset < plan.offset {
        return;
    }
    if !cfg!(debug_assertions)
        && std::env::var("FTX_ALLOW_RELEASE_FAULT")
            .map(|value| value != "1")
            .unwrap_or(true)
    {
        eprintln!("fault injection ignored in release build; set FTX_ALLOW_RELEASE_FAULT=1");
        return;
    }
    eprintln!("FTX_TEST_FAULT {point:?} at offset {offset}");
    std::process::exit(97);
}

#[derive(Debug, Clone)]
pub struct ReceiveConfig {
    pub collision_policy: u8,
    /// Bytes between durable checkpoints. Larger values trade crash loss for
    /// fewer fsyncs. The default stays at the reported 64 MiB control.
    pub checkpoint_bytes: u64,
    /// Experimental independent flush timer in milliseconds. `0` disables it
    /// (default, unchanged behaviour). When non-zero the writer forces a file
    /// sync and journal checkpoint at the deadline even if the sender stops
    /// sending DATA. Callers must set a socket read timeout of at most
    /// `TIMER_TICK_MAX_MS` on TCP/TLS receiver streams.
    pub checkpoint_timer_ms: u64,
    /// Test-only deterministic process termination.
    pub fault_plan: Option<FaultPlan>,
    /// Opt-in stage measurement. `None` keeps the default path uninstrumented.
    pub measure: Option<Arc<Measure>>,
}

impl Default for ReceiveConfig {
    fn default() -> Self {
        Self {
            collision_policy: COLLISION_RENAME,
            checkpoint_bytes: CHECKPOINT_BYTES,
            checkpoint_timer_ms: 0,
            fault_plan: None,
            measure: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOutcome {
    pub path: String,
    pub committed_path: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub skipped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferOutcome {
    pub transfer_id: [u8; 16],
    pub files: Vec<FileOutcome>,
    pub committed_bytes: u64,
}

#[derive(Clone)]
struct SourceFile {
    input: Input,
    path: PathBuf,
    entry: ManifestEntry,
    size: u64,
    sha256: [u8; 32],
}

#[derive(Clone)]
struct Input {
    parent_depth: usize,
    index: usize,
    documents: Option<Arc<dyn DocumentSource>>,
}

impl Input {
    fn open(&self, path: &Path) -> Result<File, CoreError> {
        if let Some(provider) = &self.documents {
            let mut file = provider.open(self.index)?;
            if !file.metadata()?.is_file() {
                return Err(CoreError::Unsupported("document must be a regular file; use ZIP for virtual documents".into()));
            }
            std::io::Seek::rewind(&mut file)?;
            return Ok(file);
        }
        // Recheck the selected tree on every reopen, including after consent.
        for parent in path.ancestors().skip(1).take(self.parent_depth) {
            tree::check_link(&fs::symlink_metadata(parent)?)?;
        }
        tree::regular(path)?;
        Ok(File::open(path)?)
    }
}

/// Send files over a single reliable byte stream.
pub fn send_files<R: Read + Write>(
    stream: &mut R,
    files: &[PathBuf],
    config: &SendConfig,
) -> Result<TransferOutcome, CoreError> {
    send_files_inner(stream, files, config, None)
}

/// Send files with a durable sender journal.
pub fn send_files_with_journal<R: Read + Write>(
    stream: &mut R,
    files: &[PathBuf],
    config: &SendConfig,
    journal: &Journal,
) -> Result<TransferOutcome, CoreError> {
    send_files_inner(stream, files, config, Some(journal))
}

fn send_files_inner<R: Read + Write>(
    stream: &mut R,
    files: &[PathBuf],
    config: &SendConfig,
    journal: Option<&Journal>,
) -> Result<TransferOutcome, CoreError> {
    if files.is_empty() {
        return Err(CoreError::Invalid("no input files".into()));
    }
    if files.len() > MAX_MANIFEST_ENTRIES {
        return Err(CoreError::Invalid(format!(
            "manifest exceeds {MAX_MANIFEST_ENTRIES} entries"
        )));
    }
    let measure = config.measure.as_deref();
    let rolling_ack = config.rolling_ack || rolling_ack_enabled();
    let prepare_start = Instant::now();
    let names = match &config.relative_names {
        Some(names) if names.len() == files.len() => names.clone(),
        Some(_) => return Err(CoreError::Invalid("source count mismatch".into())),
        None => files.iter().map(|p| p.file_name().and_then(|n| n.to_str())
            .map(str::to_owned).ok_or_else(|| CoreError::Invalid("invalid file name".into())))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let validated = validate_path_set(names.iter().map(String::as_str), local_platform())?;
    let inputs: Vec<Input> = (0..files.len()).map(|index| Input {
        parent_depth: validated[index].segments.len() - 1,
        index, documents: config.documents.clone(),
    }).collect();
    let resume_manifest = if config.resume {
        Some(build_resume_manifest(
            files, &validated, &inputs,
            journal.ok_or_else(|| CoreError::Invalid("resume requires a sender journal".into()))?,
        )?)
    } else {
        None
    };
    let (sources, entries, total_bytes, manifest_digest, transfer_id) =
        if let Some(resume) = &resume_manifest {
            (
                resume.sources.clone(),
                resume.entries.clone(),
                resume.total_bytes,
                resume.manifest_digest.clone(),
                resume.transfer_id,
            )
        } else {
            let (sources, entries, total_bytes, manifest_digest) = build_manifest(files, &validated, &inputs, measure)?;
            (
                sources,
                entries,
                total_bytes,
                manifest_digest,
                config.transfer_id,
            )
        };
    if let Some(measure) = measure {
        let prepare_ns = prepare_start.elapsed().as_nanos() as u64;
        measure.update(|counters| counters.prepare_ns += prepare_ns);
        measure.stage("prepare_done", "running", None);
    }
    let mut progress =
        current_progress_observer().map(|callback| TransferProgress::new(callback, total_bytes));

    let hello = Hello {
        protocol_min: 1,
        protocol_max: 1,
        device_id: bytes16(random_id16()),
        session_nonce: bytes32(random_id32()),
        app_build: APP_BUILD.into(),
        capabilities: vec!["ftx/1".into(), "resume".into(), "zstd".into()],
        role_hint: Some("sender".into()),
    };
    send_message(stream, FrameType::Hello, &hello)?;
    let peer_hello: Hello = recv_expect(stream, FrameType::Hello)?.parse()?;
    if peer_hello.protocol_min > 1 || peer_hello.protocol_max < 1 {
        return Err(CoreError::Unsupported(
            "peer does not support FTX v1".into(),
        ));
    }

    let capabilities = default_capabilities();
    send_message(stream, FrameType::Capabilities, &capabilities)?;
    let peer_capabilities: Capabilities = recv_expect(stream, FrameType::Capabilities)?.parse()?;
    validate_capabilities(&peer_capabilities)?;

    let offer = OfferBegin {
        transfer_id: bytes16(transfer_id),
        entry_count: entries.len() as u16,
        total_bytes,
        manifest_version: 1,
        sender_label: config.sender_label.clone(),
        root_mode: 1,
        root_name: None,
        collision_policy: 0,
        resume_supported: true,
    };
    let offer_digest = if let Some(resume) = &resume_manifest {
        resume.offer_digest.clone()
    } else {
        let offer_config = OfferConfig {
            transfer_id: bytes16(transfer_id),
            entry_count: offer.entry_count,
            total_bytes,
            manifest_version: 1,
            root_mode: offer.root_mode,
            root_name: None,
            collision_policy: offer.collision_policy,
            manifest_digest: manifest_digest.clone(),
        };
        offer_digest(&offer_config)?
    };

    if resume_manifest.is_none() {
        if let Some(journal) = journal {
            let now = now_ms();
            let transfer = TransferRecord {
                transfer_id: transfer_id.to_vec(),
                direction: "send".into(),
                state: "active".into(),
                offer_digest: offer_digest.to_vec(),
                manifest_digest: manifest_digest.to_vec(),
                root_mode: offer.root_mode,
                root_name: None,
                collision_policy: offer.collision_policy,
                total_bytes,
                committed_bytes: 0,
                destination_id: None,
                destination_kind: None,
                max_file_attempts: 3,
                created_at: now,
                updated_at: now,
            };
            if matches!(std::env::var("FTX_BATCH_MANIFEST").as_deref(), Ok("1")) {
                let files: Vec<FileRecord> = sources
                    .iter()
                    .map(|source| {
                        FileRecord::new_manifest(
                            &transfer_id,
                            &source.entry.file_id,
                            &source.entry.relative_path,
                            source.entry.entry_type,
                            source.size,
                            source
                                .entry
                                .sha256
                                .as_ref()
                                .map(|bytes| bytes.as_slice())
                                .unwrap_or(&[]),
                            CHUNK_SIZE,
                            source.entry.chunk_count.unwrap_or(0),
                            Some(source.path.to_string_lossy().to_string()),
                            None,
                        )
                    })
                    .collect();
                journal.upsert_manifest(&transfer, &files)?;
            } else {
                journal.upsert_transfer(&transfer)?;
                for source in &sources {
                    journal.upsert_file(&FileRecord::new_manifest(
                        &transfer_id,
                        &source.entry.file_id,
                        &source.entry.relative_path,
                        source.entry.entry_type,
                        source.size,
                        source
                            .entry
                            .sha256
                            .as_ref()
                            .map(|bytes| bytes.as_slice())
                            .unwrap_or(&[]),
                        CHUNK_SIZE,
                        source.entry.chunk_count.unwrap_or(0),
                        Some(source.path.to_string_lossy().to_string()),
                        None,
                    ))?;
                }
            }
        }
    }

    if let Some(resume) = resume_manifest.as_ref() {
        return send_resume_tail(
            stream,
            &sources,
            journal,
            resume,
            &manifest_digest,
            total_bytes,
            config.corrupt_first_attempt,
            measure,
            rolling_ack,
            progress.as_mut(),
        );
    }

    send_message(stream, FrameType::OfferBegin, &offer)?;
    for entry in &entries {
        send_message(stream, FrameType::ManifestEntry, entry)?;
    }
    send_message(
        stream,
        FrameType::OfferEnd,
        &OfferEnd {
            transfer_id: bytes16(transfer_id),
            entry_count: entries.len() as u16,
            total_bytes,
            manifest_digest: manifest_digest.clone(),
            offer_digest: offer_digest.clone(),
        },
    )?;

    let accept = match recv_frame(stream)? {
        frame if frame.frame_type == FrameType::Accept => frame.parse::<Accept>()?,
        frame if frame.frame_type == FrameType::Reject => {
            let reject: Reject = frame.parse()?;
            return Err(CoreError::Rejected(reject.text));
        }
        frame => return Err(unexpected(frame, FrameType::Accept)),
    };
    if accept.transfer_id != bytes16(transfer_id) || accept.offer_digest != offer_digest {
        return Err(CoreError::Invalid("ACCEPT does not match the offer".into()));
    }
    let _max_parallel = accept.max_parallel_files.clamp(1, 2);
    if let Some(measure) = measure {
        measure.stage("transfer_start", "running", None);
    }

    let mut outcomes = Vec::with_capacity(sources.len());
    let mut skipped_ids = Vec::new();
    for source in &sources {
        let outcome = send_one_file(
            stream,
            transfer_id,
            source,
            journal,
            0,
            0,
            false,
            config.corrupt_first_attempt,
            measure,
            rolling_ack,
            progress.as_mut(),
        )?;
        if outcome.skipped {
            skipped_ids.push(source.entry.file_id.clone());
        }
        outcomes.push(outcome);
    }

    let committed_bytes: u64 = outcomes
        .iter()
        .filter(|outcome| !outcome.skipped)
        .map(|outcome| outcome.size)
        .sum();
    send_message(
        stream,
        FrameType::TransferFinish,
        &TransferFinish {
            transfer_id: bytes16(transfer_id),
            offer_digest: offer_digest.clone(),
            file_count: sources.len() as u32,
            total_bytes,
            result: if skipped_ids.is_empty() { 0 } else { 1 },
            failed_file_count: 0,
            failed_file_ids: None,
            skipped_file_count: skipped_ids.len() as u32,
            skipped_file_ids: if skipped_ids.is_empty() {
                None
            } else {
                Some(skipped_ids.clone())
            },
        },
    )?;

    let terminal = recv_frame(stream)?;
    match terminal.frame_type {
        FrameType::TransferComplete => {
            if !skipped_ids.is_empty() {
                return Err(CoreError::Invalid(
                    "receiver reported COMPLETE for a transfer with skipped files".into(),
                ));
            }
            let complete: TransferComplete = terminal.parse()?;
            if complete.committed_files != sources.len() as u32
                || complete.committed_bytes != total_bytes
                || complete.manifest_digest != manifest_digest
            {
                return Err(CoreError::Invalid(
                    "TRANSFER_COMPLETE does not match the offer".into(),
                ));
            }
        }
        FrameType::TransferPartial => {
            let partial: TransferPartial = terminal.parse()?;
            if partial.skipped_file_count as usize != skipped_ids.len() {
                return Err(CoreError::Invalid(
                    "TRANSFER_PARTIAL skipped count mismatch".into(),
                ));
            }
            if !partial.failed_file_ids.is_empty() {
                return Err(CoreError::Invalid(
                    "resumable partial failure is not implemented yet".into(),
                ));
            }
        }
        FrameType::TransferFailed => {
            let failed: TransferFailed = terminal.parse()?;
            return Err(CoreError::Invalid(format!(
                "transfer failed: {}{}",
                failed.reason,
                failed
                    .text
                    .map(|text| format!(" ({text})"))
                    .unwrap_or_default()
            )));
        }
        _ => return Err(unexpected(terminal, FrameType::TransferComplete)),
    }

    if let Some(measure) = measure {
        measure.stage("transfer_complete", "ok", None);
    }
    Ok(TransferOutcome {
        transfer_id,
        files: outcomes,
        committed_bytes,
    })
}

/// Receive files over a single reliable byte stream.
pub fn receive_files<R: Read + Write>(
    stream: &mut R,
    destination: &Path,
) -> Result<TransferOutcome, CoreError> {
    receive_files_inner(stream, destination, None, &ReceiveConfig::default())
}

/// Receive files with a durable receiver journal.
pub fn receive_files_with_journal<R: Read + Write>(
    stream: &mut R,
    destination: &Path,
    journal: &Journal,
) -> Result<TransferOutcome, CoreError> {
    receive_files_inner(
        stream,
        destination,
        Some(journal),
        &ReceiveConfig::default(),
    )
}

/// Receive files with a journal and an explicit collision policy.
pub fn receive_files_with_journal_policy<R: Read + Write>(
    stream: &mut R,
    destination: &Path,
    journal: &Journal,
    config: &ReceiveConfig,
) -> Result<TransferOutcome, CoreError> {
    receive_files_inner(stream, destination, Some(journal), config)
}

/// Receive files without a journal, with an explicit collision policy.
pub fn receive_files_with_policy<R: Read + Write>(
    stream: &mut R,
    destination: &Path,
    config: &ReceiveConfig,
) -> Result<TransferOutcome, CoreError> {
    receive_files_inner(stream, destination, None, config)
}

fn receive_files_inner<R: Read + Write>(
    stream: &mut R,
    destination: &Path,
    journal: Option<&Journal>,
    config: &ReceiveConfig,
) -> Result<TransferOutcome, CoreError> {
    let measure = config.measure.as_deref();
    let peer_hello: Hello = recv_expect_tolerant(stream, FrameType::Hello, measure)?.parse()?;
    if peer_hello.protocol_min > 1 || peer_hello.protocol_max < 1 {
        return Err(CoreError::Unsupported(
            "peer does not support FTX v1".into(),
        ));
    }
    send_message(
        stream,
        FrameType::Hello,
        &Hello {
            protocol_min: 1,
            protocol_max: 1,
            device_id: bytes16(random_id16()),
            session_nonce: bytes32(random_id32()),
            app_build: APP_BUILD.into(),
            capabilities: vec!["ftx/1".into(), "resume".into(), "zstd".into()],
            role_hint: Some("receiver".into()),
        },
    )?;
    let peer_capabilities: Capabilities =
        recv_expect_tolerant(stream, FrameType::Capabilities, measure)?.parse()?;
    validate_capabilities(&peer_capabilities)?;
    send_message(stream, FrameType::Capabilities, &default_capabilities())?;

    let first = recv_frame_tolerant(stream, measure)?;
    if first.frame_type == FrameType::ResumeQuery {
        let journal = match journal {
            Some(journal) => journal,
            None => {
                send_resume_unavailable(stream)?;
                return Err(CoreError::Invalid(
                    "resume requested without a receiver journal".into(),
                ));
            }
        };
        let query: ResumeQuery = first.parse()?;
        return receive_resume(stream, destination, &query, journal, config);
    }
    if first.frame_type != FrameType::OfferBegin {
        return Err(unexpected(first, FrameType::OfferBegin));
    }
    let offer: OfferBegin = first.parse()?;
    if offer.entry_count == 0 || offer.entry_count as usize > MAX_MANIFEST_ENTRIES {
        return Err(CoreError::Invalid(
            "offer entry count must be between 1 and 10000".into(),
        ));
    }
    let mut entries = Vec::new();
    let offer_end = loop {
        let frame = recv_frame_tolerant(stream, measure)?;
        match frame.frame_type {
            FrameType::ManifestEntry => {
                if entries.len() >= offer.entry_count as usize {
                    return Err(CoreError::Invalid(
                        "manifest has more entries than declared".into(),
                    ));
                }
                entries.push(frame.parse::<ManifestEntry>()?);
            }
            FrameType::OfferEnd => break frame.parse::<OfferEnd>()?,
            FrameType::Error => return Err(peer_error(frame)?),
            _ => return Err(unexpected(frame, FrameType::ManifestEntry)),
        }
    };
    validate_offer(&offer, &entries, &offer_end)?;
    let platform = local_platform();
    let paths: Vec<&str> = entries
        .iter()
        .map(|entry| entry.relative_path.as_str())
        .collect();
    validate_path_set(paths, platform)?;
    for entry in &entries { tree::check_destination(destination, &entry.relative_path)?; }
    if let Some(consent) = current_offer_consent() {
        if !consent(
            entries[0].relative_path.as_str(),
            entries.len() as u64,
            offer.total_bytes,
        ) {
            let _ = send_message(
                stream,
                FrameType::Reject,
                &Reject {
                    transfer_id: offer.transfer_id.clone(),
                    reason: 0,
                    text: Some("offer declined".into()),
                },
            );
            return Err(CoreError::Rejected(Some("offer declined".into())));
        }
    }

    fs::create_dir_all(destination)?;
    if let Some(journal) = journal {
        let now = now_ms();
        let transfer = TransferRecord {
            transfer_id: offer.transfer_id.to_vec(),
            direction: "receive".into(),
            state: "active".into(),
            offer_digest: offer_end.offer_digest.to_vec(),
            manifest_digest: offer_end.manifest_digest.to_vec(),
            root_mode: offer.root_mode,
            root_name: offer.root_name.clone(),
            collision_policy: config.collision_policy,
            total_bytes: offer.total_bytes,
            committed_bytes: 0,
            destination_id: Some(destination.display().to_string()),
            destination_kind: Some(DESTINATION_FILESYSTEM),
            max_file_attempts: 3,
            created_at: now,
            updated_at: now,
        };
        if matches!(std::env::var("FTX_BATCH_MANIFEST").as_deref(), Ok("1")) {
            let files: Vec<FileRecord> = entries
                .iter()
                .map(|entry| {
                    let staging =
                        destination.join(format!(".ftx-part-{}", hex::encode(&entry.file_id)));
                    FileRecord::new_manifest(
                        &offer.transfer_id,
                        &entry.file_id,
                        &entry.relative_path,
                        entry.entry_type,
                        entry.size,
                        entry
                            .sha256
                            .as_ref()
                            .map(|bytes| bytes.as_slice())
                            .unwrap_or(&[]),
                        CHUNK_SIZE,
                        entry.chunk_count.unwrap_or(0),
                        None,
                        Some(staging.to_string_lossy().to_string()),
                    )
                })
                .collect();
            journal.upsert_manifest(&transfer, &files)?;
        } else {
            journal.upsert_transfer(&transfer)?;
            for entry in &entries {
                let staging =
                    destination.join(format!(".ftx-part-{}", hex::encode(&entry.file_id)));
                journal.upsert_file(&FileRecord::new_manifest(
                    &offer.transfer_id,
                    &entry.file_id,
                    &entry.relative_path,
                    entry.entry_type,
                    entry.size,
                    entry
                        .sha256
                        .as_ref()
                        .map(|bytes| bytes.as_slice())
                        .unwrap_or(&[]),
                    CHUNK_SIZE,
                    entry.chunk_count.unwrap_or(0),
                    None,
                    Some(staging.to_string_lossy().to_string()),
                ))?;
            }
        }
    }
    send_message(
        stream,
        FrameType::Accept,
        &Accept {
            transfer_id: offer.transfer_id.clone(),
            offer_digest: offer_end.offer_digest.clone(),
            collision_policy: config.collision_policy,
            destination_kind: DESTINATION_FILESYSTEM,
            destination_label: Some(destination.display().to_string()),
            max_parallel_files: 1,
            free_space_bytes: None,
            resume: false,
        },
    )?;

    if let Some(measure) = measure {
        measure.stage("transfer_start", "running", None);
    }
    let mut progress =
        current_progress_observer().map(|callback| TransferProgress::new(callback, offer.total_bytes));
    let mut outcomes = Vec::with_capacity(entries.len());
    let mut skipped_ids = Vec::new();
    for entry in &entries {
        let outcome = receive_one_file(
            stream,
            destination,
            &offer.transfer_id,
            entry,
            journal,
            config,
            progress.as_mut(),
        )?;
        if outcome.skipped {
            skipped_ids.push(entry.file_id.clone());
        }
        outcomes.push(outcome);
    }

    let finish: TransferFinish =
        recv_expect_tolerant(stream, FrameType::TransferFinish, measure)?.parse()?;
    if finish.transfer_id != offer.transfer_id || finish.offer_digest != offer_end.offer_digest {
        return Err(CoreError::Invalid(
            "TRANSFER_FINISH does not match the offer".into(),
        ));
    }
    let committed_bytes: u64 = outcomes
        .iter()
        .filter(|outcome| !outcome.skipped)
        .map(|outcome| outcome.size)
        .sum();
    if skipped_ids.is_empty() {
        send_message(
            stream,
            FrameType::TransferComplete,
            &TransferComplete {
                transfer_id: offer.transfer_id.clone(),
                offer_digest: offer_end.offer_digest.clone(),
                committed_files: outcomes.len() as u32,
                committed_bytes,
                manifest_digest: offer_end.manifest_digest.clone(),
            },
        )?;
    } else {
        send_message(
            stream,
            FrameType::TransferPartial,
            &TransferPartial {
                transfer_id: offer.transfer_id.clone(),
                offer_digest: offer_end.offer_digest.clone(),
                committed_files: outcomes.len() as u32 - skipped_ids.len() as u32,
                failed_file_count: 0,
                failed_file_ids: Vec::new(),
                skipped_file_count: skipped_ids.len() as u32,
                skipped_file_ids: skipped_ids,
                text: Some("one or more files were skipped".into()),
            },
        )?;
    }

    if let Some(measure) = measure {
        measure.stage("transfer_complete", "ok", None);
    }
    Ok(TransferOutcome {
        transfer_id: to_array16(&offer.transfer_id)?,
        files: outcomes,
        committed_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn send_resume_tail<R: Read + Write>(
    stream: &mut R,
    sources: &[SourceFile],
    journal: Option<&Journal>,
    resume: &ResumeManifest,
    manifest_digest: &Bytes,
    total_bytes: u64,
    corrupt_first_attempt: bool,
    measure: Option<&Measure>,
    rolling_ack: bool,
    mut progress: Option<&mut TransferProgress>,
) -> Result<TransferOutcome, CoreError> {
    let samples = sample_hashes(sources, &resume.files)?;
    send_message(
        stream,
        FrameType::ResumeQuery,
        &ResumeQuery {
            transfer_id: bytes16(resume.transfer_id),
            offer_digest: resume.offer_digest.clone(),
            scope: 0,
            file_id: None,
            include_commit_state: true,
            replay_committed: true,
            sample_hashes: samples,
        },
    )?;

    let mut states = Vec::new();
    loop {
        let state: ResumeState = recv_expect(stream, FrameType::ResumeState)?.parse()?;
        if state.offer_digest != resume.offer_digest || state.manifest_digest != *manifest_digest {
            return Err(CoreError::Invalid(
                "RESUME_STATE does not match the journal".into(),
            ));
        }
        if state.sample_validation == 2 {
            return Err(CoreError::Invalid(
                "resume sample validation failed; source changed".into(),
            ));
        }
        let more = state.more;
        states.extend(state.files);
        if !more {
            break;
        }
    }
    let committed_count = states.iter().filter(|state| state.committed).count();
    let mut committed = HashMap::new();
    for _ in 0..committed_count {
        let frame = recv_expect(stream, FrameType::FileCommitted)?;
        let committed_frame: FileCommitted = frame.parse()?;
        committed.insert(committed_frame.file_id.to_vec(), committed_frame);
    }

    let mut by_id: HashMap<Vec<u8>, FileState> = states
        .into_iter()
        .map(|state| (state.file_id.to_vec(), state))
        .collect();
    let mut outcomes = Vec::with_capacity(sources.len());
    let mut skipped_ids = Vec::new();
    for source in sources {
        let state = by_id
            .remove(&source.entry.file_id.to_vec())
            .ok_or_else(|| CoreError::Invalid("RESUME_STATE is missing a file".into()))?;
        if state.committed {
            let committed = committed
                .remove(&source.entry.file_id.to_vec())
                .ok_or_else(|| CoreError::Invalid("missing committed replay".into()))?;
            outcomes.push(FileOutcome {
                path: source.entry.relative_path.clone(),
                committed_path: committed.committed_path,
                size: source.size,
                sha256: source.sha256,
                skipped: false,
            });
            if let Some(progress) = progress.as_deref_mut() {
                progress.add_committed_file(source.size);
            }
            continue;
        }
        if state.status == file_status::SKIPPED {
            skipped_ids.push(source.entry.file_id.clone());
            outcomes.push(FileOutcome {
                path: source.entry.relative_path.clone(),
                committed_path: source.entry.relative_path.clone(),
                size: source.size,
                sha256: source.sha256,
                skipped: true,
            });
            continue;
        }
        if state.verified {
            return Err(CoreError::Invalid(
                "file is verified but not committed; resume is not supported for this state".into(),
            ));
        }
        outcomes.push(send_one_file(
            stream,
            resume.transfer_id,
            source,
            journal,
            state.durable_offset,
            state.attempt,
            state.durable_offset > 0,
            corrupt_first_attempt,
            measure,
            rolling_ack,
            progress.as_deref_mut(),
        )?);
    }

    let committed_bytes: u64 = outcomes
        .iter()
        .filter(|outcome| !outcome.skipped)
        .map(|outcome| outcome.size)
        .sum();
    send_message(
        stream,
        FrameType::TransferFinish,
        &TransferFinish {
            transfer_id: bytes16(resume.transfer_id),
            offer_digest: resume.offer_digest.clone(),
            file_count: sources.len() as u32,
            total_bytes,
            result: if skipped_ids.is_empty() { 0 } else { 1 },
            failed_file_count: 0,
            failed_file_ids: None,
            skipped_file_count: skipped_ids.len() as u32,
            skipped_file_ids: if skipped_ids.is_empty() {
                None
            } else {
                Some(skipped_ids.clone())
            },
        },
    )?;

    let terminal = recv_frame(stream)?;
    match terminal.frame_type {
        FrameType::TransferComplete => {
            let complete: TransferComplete = terminal.parse()?;
            if complete.committed_files != sources.len() as u32
                || complete.committed_bytes != total_bytes
            {
                return Err(CoreError::Invalid(
                    "TRANSFER_COMPLETE does not match the resumed transfer".into(),
                ));
            }
        }
        FrameType::TransferPartial => {
            let partial: TransferPartial = terminal.parse()?;
            if partial.skipped_file_count as usize != skipped_ids.len() {
                return Err(CoreError::Invalid(
                    "TRANSFER_PARTIAL skipped count mismatch".into(),
                ));
            }
        }
        FrameType::TransferFailed => {
            let failed: TransferFailed = terminal.parse()?;
            return Err(CoreError::Invalid(format!(
                "resumed transfer failed: {}",
                failed.reason
            )));
        }
        _ => return Err(unexpected(terminal, FrameType::TransferComplete)),
    }

    Ok(TransferOutcome {
        transfer_id: resume.transfer_id,
        files: outcomes,
        committed_bytes,
    })
}

fn sample_hashes(
    sources: &[SourceFile],
    files: &[FileRecord],
) -> Result<Option<Vec<SampleHash>>, CoreError> {
    use std::io::{Seek, SeekFrom};
    let by_id: HashMap<Vec<u8>, &SourceFile> = sources
        .iter()
        .map(|source| (source.entry.file_id.to_vec(), source))
        .collect();
    let mut samples = Vec::new();
    for file in files {
        if file.durable_offset == 0 || file.committed || file.status == "skipped" {
            continue;
        }
        let source = by_id
            .get(&file.file_id)
            .ok_or_else(|| CoreError::Invalid("sample source is missing".into()))?;
        let last = (file.durable_offset - 1) / CHUNK_SIZE as u64;
        let mut indexes = HashSet::new();
        indexes.insert(0u64);
        indexes.insert(last);
        for index in 1..=6u64 {
            let candidate = last.saturating_mul(index) / 7;
            indexes.insert(candidate);
        }
        let mut handle = source.input.open(&source.path)?;
        for index in indexes {
            if index > last {
                continue;
            }
            let offset = index * CHUNK_SIZE as u64;
            handle.seek(SeekFrom::Start(offset))?;
            let mut buffer = vec![0u8; CHUNK_SIZE as usize];
            let read = read_chunk(&mut handle, &mut buffer)?;
            if read == 0 {
                continue;
            }
            let hash = blake3::hash(&buffer[..read]);
            samples.push(SampleHash {
                file_id: Bytes::from(file.file_id.clone()),
                chunk_index: index,
                chunk_blake3: bytes32(*hash.as_bytes()),
            });
        }
    }
    if samples.is_empty() {
        Ok(None)
    } else {
        Ok(Some(samples))
    }
}

fn send_resume_unavailable<W: Write>(stream: &mut W) -> Result<(), CoreError> {
    send_message(
        stream,
        FrameType::Error,
        &Error {
            code: 0x0012,
            transfer_id: None,
            file_id: None,
            attempt: None,
            fatal: true,
            retryable: Some(false),
            text: Some("resume unavailable".into()),
            retry_after_ms: None,
        },
    )
}

fn receive_resume<R: Read + Write>(
    stream: &mut R,
    destination: &Path,
    query: &ResumeQuery,
    journal: &Journal,
    config: &ReceiveConfig,
) -> Result<TransferOutcome, CoreError> {
    let measure = config.measure.as_deref();
    let transfer = match journal.get_transfer(&query.transfer_id)? {
        Some(transfer) => transfer,
        None => {
            send_resume_unavailable(stream)?;
            return Err(CoreError::Invalid("no journal record for resume".into()));
        }
    };
    if transfer.offer_digest.as_slice() != query.offer_digest.as_slice() {
        return Err(CoreError::Invalid("resume offer digest mismatch".into()));
    }
    let mut files = journal.list_files(&query.transfer_id)?;
    if files.is_empty() {
        return Err(CoreError::Invalid("journal has no files for resume".into()));
    }
    if let Some(consent) = current_offer_consent() {
        if !consent(
            files[0].relative_path.as_str(),
            files.len() as u64,
            transfer.total_bytes,
        ) {
            return Err(CoreError::Rejected(Some("offer declined".into())));
        }
    }
    let mut progress = current_progress_observer()
        .map(|callback| TransferProgress::new(callback, transfer.total_bytes));
    // Reconcile a crash between the atomic rename and FILE_COMMITTED. The
    // chosen final path is persisted as `committing` before the rename.
    for file in &mut files {
        if file.status != "committing" || file.committed {
            continue;
        }
        let relative = file
            .committed_path
            .clone()
            .unwrap_or_else(|| file.relative_path.clone());
        tree::check_destination(destination, &relative)?;
        let final_path = destination.join(&relative);
        let digest = if final_path.is_file() {
            hash_file(&final_path).ok()
        } else {
            None
        };
        let valid = digest.is_some()
            && fs::metadata(&final_path)
                .map(|meta| meta.len())
                .unwrap_or(0)
                == file.expected_size
            && digest.as_ref().map(|value| value.as_slice())
                == Some(file.expected_sha256.as_slice());
        if valid {
            journal.mark_committed(
                &query.transfer_id,
                &file.file_id,
                file.attempt,
                &relative,
                file.commit_method
                    .unwrap_or(ftx_protocol::commit_method::ATOMIC_RENAME),
            )?;
            file.status = "committed".into();
            file.committed = true;
            file.verified = true;
            file.committed_path = Some(relative);
        } else {
            journal.reset_commit_state(
                &query.transfer_id,
                &file.file_id,
                file.attempt,
                file.durable_offset,
            )?;
            file.status = "receiving".into();
            file.verified = false;
            file.committed_path = None;
            file.commit_method = None;
        }
    }

    let mut sample_validation = 0u8;
    if let Some(samples) = &query.sample_hashes {
        sample_validation = 1;
        for sample in samples {
            let file = files
                .iter()
                .find(|file| file.file_id == sample.file_id.to_vec())
                .ok_or_else(|| CoreError::Invalid("sample references an unknown file".into()))?;
            if file.committed || file.status == "skipped" {
                continue;
            }
            let actual = journal.get_chunk_hash(
                &query.transfer_id,
                &sample.file_id,
                file.attempt,
                sample.chunk_index,
            )?;
            match actual {
                Some(hash) if hash == sample.chunk_blake3.to_vec() => {}
                _ => {
                    sample_validation = 2;
                    break;
                }
            }
        }
    }

    let transfer_status = if files.iter().all(|file| file.committed) {
        ftx_protocol::transfer_status::COMPLETED
    } else if files
        .iter()
        .any(|file| file.status == "failed" || file.status == "skipped")
    {
        ftx_protocol::transfer_status::PARTIAL
    } else {
        ftx_protocol::transfer_status::PAUSED
    };
    let file_count = files.len() as u32;
    let mut start = 0usize;
    while start < files.len() {
        let end = (start + 128).min(files.len());
        let chunk = &files[start..end];
        let more = end < files.len();
        let states = chunk.iter().map(file_state_from_record).collect();
        send_message(
            stream,
            FrameType::ResumeState,
            &ResumeState {
                transfer_id: query.transfer_id.clone(),
                offer_digest: transfer.offer_digest.clone().into(),
                manifest_digest: transfer.manifest_digest.clone().into(),
                transfer_status,
                collision_policy: transfer.collision_policy,
                files: states,
                file_count,
                more,
                next_index: if more { Some(end as u32) } else { None },
                destination_available: destination.exists(),
                sample_validation,
                free_space_bytes: None,
            },
        )?;
        start = end;
    }

    if query.replay_committed {
        for file in &files {
            if !file.committed {
                continue;
            }
            let committed_path = file
                .committed_path
                .clone()
                .unwrap_or_else(|| file.relative_path.clone());
            send_message(
                stream,
                FrameType::FileCommitted,
                &FileCommitted {
                    transfer_id: query.transfer_id.clone(),
                    file_id: Bytes::from(file.file_id.clone()),
                    attempt: file.attempt,
                    committed_path,
                    committed_size: file.expected_size,
                    sha256: Bytes::from(file.expected_sha256.clone()),
                    commit_method: file
                        .commit_method
                        .unwrap_or(ftx_protocol::commit_method::ATOMIC_RENAME),
                    committed_at: now_ms(),
                },
            )?;
        }
    }

    if let Some(progress) = progress.as_mut() {
        for file in &files {
            if file.committed {
                progress.add_committed_file(file.expected_size);
            }
        }
    }
    let unfinished: Vec<FileRecord> = files
        .iter()
        .filter(|file| !file.committed && file.status != "skipped")
        .cloned()
        .collect();
    let mut transferred = HashMap::new();
    let mut resume_config = config.clone();
    resume_config.collision_policy = transfer.collision_policy;
    for file in &unfinished {
        let entry = manifest_entry_from_record(file);
        let outcome = receive_one_file(
            stream,
            destination,
            &query.transfer_id,
            &entry,
            Some(journal),
            &resume_config,
            progress.as_mut(),
        )?;
        transferred.insert(file.file_id.clone(), outcome);
    }

    let finish: TransferFinish =
        recv_expect_tolerant(stream, FrameType::TransferFinish, measure)?.parse()?;
    if finish.transfer_id != query.transfer_id || finish.offer_digest != transfer.offer_digest {
        return Err(CoreError::Invalid(
            "TRANSFER_FINISH does not match the resumed transfer".into(),
        ));
    }

    files = journal.list_files(&query.transfer_id)?;
    let committed: Vec<&FileRecord> = files.iter().filter(|file| file.committed).collect();
    let failed: Vec<&FileRecord> = files
        .iter()
        .filter(|file| file.status == "failed")
        .collect();
    let skipped: Vec<&FileRecord> = files
        .iter()
        .filter(|file| file.status == "skipped")
        .collect();
    let committed_bytes: u64 = committed.iter().map(|file| file.expected_size).sum();

    if failed.is_empty() && skipped.is_empty() {
        send_message(
            stream,
            FrameType::TransferComplete,
            &TransferComplete {
                transfer_id: query.transfer_id.clone(),
                offer_digest: transfer.offer_digest.clone().into(),
                committed_files: committed.len() as u32,
                committed_bytes,
                manifest_digest: transfer.manifest_digest.clone().into(),
            },
        )?;
    } else {
        send_message(
            stream,
            FrameType::TransferPartial,
            &TransferPartial {
                transfer_id: query.transfer_id.clone(),
                offer_digest: transfer.offer_digest.clone().into(),
                committed_files: committed.len() as u32,
                failed_file_count: failed.len() as u32,
                failed_file_ids: failed
                    .iter()
                    .map(|file| Bytes::from(file.file_id.clone()))
                    .collect(),
                skipped_file_count: skipped.len() as u32,
                skipped_file_ids: skipped
                    .iter()
                    .map(|file| Bytes::from(file.file_id.clone()))
                    .collect(),
                text: Some("resumed transfer had failed or skipped files".into()),
            },
        )?;
    }

    let outcomes = files
        .iter()
        .map(|file| {
            transferred
                .remove(&file.file_id)
                .unwrap_or_else(|| FileOutcome {
                    path: file.relative_path.clone(),
                    committed_path: file
                        .committed_path
                        .clone()
                        .unwrap_or_else(|| file.relative_path.clone()),
                    size: file.expected_size,
                    sha256: file.expected_sha256.clone().try_into().unwrap_or([0u8; 32]),
                    skipped: file.status == "skipped",
                })
        })
        .collect();

    Ok(TransferOutcome {
        transfer_id: to_array16(&query.transfer_id)?,
        files: outcomes,
        committed_bytes,
    })
}

fn file_state_from_record(file: &FileRecord) -> FileState {
    let status = match file.status.as_str() {
        "receiving" => file_status::RECEIVING,
        "paused" => file_status::PAUSED,
        "verified" => file_status::VERIFIED,
        "committing" => file_status::COMMITTING,
        "committed" => file_status::COMMITTED,
        "retry_pending" => file_status::RETRY_PENDING,
        "failed" => file_status::FAILED,
        "skipped" => file_status::SKIPPED,
        _ => file_status::RECEIVING,
    };
    FileState {
        file_id: Bytes::from(file.file_id.clone()),
        attempt: file.attempt,
        durable_offset: file.durable_offset,
        chunk_count: file.chunk_count,
        status,
        verified: file.verified,
        committed: file.committed,
        commit_method: file.commit_method,
        last_chunk_blake3: file.last_chunk_blake3.clone().map(Bytes::from),
        failure_reason: file.failure_code,
        skip_reason: file.skip_reason,
    }
}

fn manifest_entry_from_record(file: &FileRecord) -> ManifestEntry {
    ManifestEntry {
        file_id: Bytes::from(file.file_id.clone()),
        entry_type: file.entry_type,
        relative_path: file.relative_path.clone(),
        size: file.expected_size,
        chunk_size: file.chunk_size,
        chunk_count: Some(file.chunk_count),
        sha256: Some(Bytes::from(file.expected_sha256.clone())),
        modified_time: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn send_one_file<S: Read + Write>(
    stream: &mut S,
    transfer_id: [u8; 16],
    source: &SourceFile,
    journal: Option<&Journal>,
    start_offset: u64,
    attempt: u16,
    _resume: bool,
    corrupt_first_attempt: bool,
    measure: Option<&Measure>,
    rolling_ack: bool,
    mut progress: Option<&mut TransferProgress>,
) -> Result<FileOutcome, CoreError> {
    use std::io::{Seek, SeekFrom};
    let entry = &source.entry;
    let mut attempt = attempt;
    let mut current_start = start_offset;
    if let Some(progress) = progress.as_deref_mut() {
        progress.begin_file(source.size, current_start);
    }
    let pool = BufferPool::new(2, CHUNK_SIZE as usize);
    let mut compressor = zstd::bulk::Compressor::new(1)
        .map_err(|error| CoreError::Invalid(format!("zstd encoder init failed: {error}")))?;
    loop {
        send_message(
            stream,
            FrameType::FileStart,
            &FileStart {
                transfer_id: bytes16(transfer_id),
                file_id: entry.file_id.clone(),
                attempt,
                start_offset: current_start,
                start_chunk: current_start / CHUNK_SIZE as u64,
                file_size: source.size,
                chunk_size: CHUNK_SIZE,
                chunk_count: entry.chunk_count.unwrap_or(0),
                expected_sha256: entry.sha256.clone().unwrap_or_default(),
                resume: current_start > 0,
            },
        )?;

        let ready = recv_frame(stream)?;
        match ready.frame_type {
            FrameType::FileSkipped => {
                let skipped: FileSkipped = ready.parse()?;
                if skipped.file_id != entry.file_id {
                    return Err(CoreError::Invalid(
                        "FILE_SKIPPED does not match the file".into(),
                    ));
                }
                if let Some(journal) = journal {
                    journal.mark_skipped(&transfer_id, &entry.file_id, skipped.reason)?;
                }
                if let Some(measure) = measure {
                    measure.stage("file_skipped", "ok", None);
                }
                if let Some(progress) = progress.as_deref_mut() {
                    progress.finish_file(source.size, false);
                }
                return Ok(FileOutcome {
                    path: entry.relative_path.clone(),
                    committed_path: entry.relative_path.clone(),
                    size: source.size,
                    sha256: source.sha256,
                    skipped: true,
                });
            }
            FrameType::Ack => {
                let ready: Ack = ready.parse()?;
                if ready.attempt != attempt
                    || ready.file_id != entry.file_id
                    || ready.durable_offset != current_start
                {
                    return Err(CoreError::Invalid(
                        "receiver did not acknowledge FILE_START".into(),
                    ));
                }
            }
            FrameType::Error => return Err(peer_error(ready)?),
            _ => return Err(unexpected(ready, FrameType::Ack)),
        }

        if let Some(measure) = measure {
            measure.stage("file_start", "running", None);
        }
        let mut file = source.input.open(&source.path)?;
        if current_start > 0 {
            file.seek(SeekFrom::Start(current_start))?;
        }
        let mut buffer = vec![0u8; CHUNK_SIZE as usize];
        let mut offset = current_start;
        let mut durable = current_start;
        let mut chunk_index = current_start / CHUNK_SIZE as u64;
        let mut in_flight = 0usize;
        let mut sent_limit = current_start;
        let drain_acks = |stream: &mut S,
                          durable: &mut u64,
                          in_flight: &mut usize,
                          sent_limit: u64,
                          limit: usize|
         -> Result<(), CoreError> {
            let wait_start = Instant::now();
            let mut acked = 0u64;
            while *in_flight > 0 && (acked as usize) < limit {
                let ack: Ack = recv_expect(stream, FrameType::Ack)?.parse()?;
                if ack.attempt != attempt
                    || ack.file_id != entry.file_id
                    || ack.durable_offset < *durable
                    || ack.durable_offset > sent_limit
                {
                    return Err(CoreError::Invalid(
                        "ACK is outside the durable window".into(),
                    ));
                }
                if ack.durable_offset > *durable {
                    *durable = ack.durable_offset;
                    if let Some(journal) = journal {
                        journal.update_file_progress(
                            &transfer_id,
                            &entry.file_id,
                            attempt,
                            *durable,
                            "receiving",
                            None,
                        )?;
                    }
                }
                *in_flight -= 1;
                acked += 1;
            }
            if let Some(measure) = measure {
                if acked > 0 {
                    let wait_ns = wait_start.elapsed().as_nanos() as u64;
                    measure.update(|counters| {
                        counters.ack_wait_ns += wait_ns;
                        counters.ack_wait_count += 1;
                        counters.ack_count += acked;
                    });
                }
            }
            Ok(())
        };
        loop {
            let read_start = Instant::now();
            let read = read_chunk(&mut file, &mut buffer)?;
            let read_ns = read_start.elapsed().as_nanos() as u64;
            if read == 0 {
                break;
            }
            if let Some(measure) = measure {
                measure.update(|counters| {
                    counters.source_read_ns += read_ns;
                    counters.source_read_bytes += read as u64;
                    counters.source_read_count += 1;
                });
            }
            let chunk = &buffer[..read];
            let hash_start = Instant::now();
            let hash = blake3::hash(chunk);
            let hash_ns = hash_start.elapsed().as_nanos() as u64;
            let probe_start = Instant::now();
            let compressible = is_compressible(chunk)?;
            let probe_ns = probe_start.elapsed().as_nanos() as u64;
            let mut compress_ns = 0u64;
            let mut compressed_attempt = false;
            let (mut codec, mut payload) = if compressible {
                compressed_attempt = true;
                let compress_start = Instant::now();
                let mut output = pool.acquire();
                // A 4 MiB pooled buffer is the v1 compressed-payload cap. If
                // compression would exceed it, fall back to raw like before.
                let compressed_ok = compressor.compress_to_buffer(chunk, &mut output).is_ok();
                compress_ns = compress_start.elapsed().as_nanos() as u64;
                if compressed_ok
                    && output.len() < chunk.len() * 95 / 100
                    && output.len() <= CHUNK_SIZE as usize
                {
                    (1, output)
                } else {
                    pool.release(output);
                    let mut raw = pool.acquire();
                    raw.extend_from_slice(chunk);
                    (0, raw)
                }
            } else {
                let mut raw = pool.acquire();
                raw.extend_from_slice(chunk);
                (0, raw)
            };
            let mut data_hash = *hash.as_bytes();
            if corrupt_first_attempt && attempt == 0 && current_start == 0 && chunk_index == 0 {
                codec = 0;
                pool.release(payload);
                let mut corrupted = pool.acquire();
                corrupted.extend_from_slice(chunk);
                if let Some(last) = corrupted.last_mut() {
                    *last ^= 0x01;
                }
                data_hash = *blake3::hash(&corrupted).as_bytes();
                payload = corrupted;
            }
            if let Some(measure) = measure {
                let payload_len = payload.len() as u64;
                let codec_zstd = codec == 1;
                measure.update(|counters| {
                    counters.hash_blake3_ns += hash_ns;
                    counters.codec_probe_ns += probe_ns;
                    counters.codec_probe_count += 1;
                    if compressed_attempt {
                        counters.codec_compress_ns += compress_ns;
                        counters.codec_compress_count += 1;
                    }
                    if codec_zstd {
                        counters.codec_zstd_chunks += 1;
                    } else {
                        counters.codec_raw_chunks += 1;
                    }
                    counters.uncompressed_bytes += read as u64;
                    counters.wire_payload_bytes += payload_len;
                });
            }
            let data = Data {
                transfer_id: bytes16(transfer_id),
                file_id: entry.file_id.clone(),
                attempt,
                chunk_index,
                offset,
                uncompressed_length: read as u32,
                codec,
                chunk_blake3: bytes32(data_hash),
            };
            let frame = Frame::new(FrameType::Data, &data, payload)?;
            if rolling_ack && in_flight >= ACK_WINDOW {
                // Rolling schedule: at the 16-frame cap, consume one validated
                // ACK before refilling the window with this DATA frame.
                if let Err(error) = drain_acks(stream, &mut durable, &mut in_flight, sent_limit, 1)
                {
                    pool.release(frame.payload);
                    return Err(error);
                }
            }
            let write_result = write_frame_measured(stream, &frame, measure, true);
            pool.release(frame.payload);
            write_result?;
            in_flight += 1;
            sent_limit = offset + read as u64;
            offset = sent_limit;
            chunk_index += 1;
            if let Some(progress) = progress.as_deref_mut() {
                progress.advance(offset);
            }
            if !rolling_ack && in_flight >= ACK_WINDOW {
                drain_acks(
                    stream,
                    &mut durable,
                    &mut in_flight,
                    sent_limit,
                    usize::MAX,
                )?;
            }
            if read < buffer.len() {
                break;
            }
        }
        // Always drain every remaining ACK before FILE_FINISH.
        drain_acks(
            stream,
            &mut durable,
            &mut in_flight,
            sent_limit,
            usize::MAX,
        )?;

        send_message(
            stream,
            FrameType::FileFinish,
            &FileFinish {
                transfer_id: bytes16(transfer_id),
                file_id: entry.file_id.clone(),
                attempt,
                expected_sha256: entry.sha256.clone().unwrap_or_default(),
                file_size: source.size,
                chunk_count: entry.chunk_count.unwrap_or(0),
            },
        )?;

        let verify_wait_start = Instant::now();
        let frame = recv_frame(stream)?;
        match frame.frame_type {
            FrameType::FileVerified => {
                let verified: FileVerified = frame.parse()?;
                if verified.sha256 != entry.sha256.clone().unwrap_or_default() {
                    return Err(CoreError::HashMismatch(entry.relative_path.clone()));
                }
                if let Some(journal) = journal {
                    journal.mark_verified(&transfer_id, &entry.file_id, attempt, source.size)?;
                }
                let committed: FileCommitted =
                    recv_expect(stream, FrameType::FileCommitted)?.parse()?;
                if committed.file_id != entry.file_id
                    || committed.sha256 != entry.sha256.clone().unwrap_or_default()
                {
                    return Err(CoreError::Invalid(
                        "FILE_COMMITTED does not match the file".into(),
                    ));
                }
                if let Some(journal) = journal {
                    journal.mark_committed(
                        &transfer_id,
                        &entry.file_id,
                        attempt,
                        &committed.committed_path,
                        committed.commit_method,
                    )?;
                }
                if let Some(measure) = measure {
                    let wait_ns = verify_wait_start.elapsed().as_nanos() as u64;
                    measure.update(|counters| counters.verify_wait_ns += wait_ns);
                    measure.stage("file_sent", "ok", None);
                }
                if let Some(progress) = progress.as_deref_mut() {
                    progress.finish_file(source.size, true);
                }
                return Ok(FileOutcome {
                    path: entry.relative_path.clone(),
                    committed_path: committed.committed_path,
                    size: source.size,
                    sha256: source.sha256,
                    skipped: false,
                });
            }
            FrameType::FileHashMismatch => {
                let mismatch: FileHashMismatch = frame.parse()?;
                if mismatch.retryable && attempt + 1 < 3 {
                    attempt += 1;
                    current_start = 0;
                    if let Some(journal) = journal {
                        journal.update_file_progress(
                            &transfer_id,
                            &entry.file_id,
                            attempt,
                            0,
                            "retry_pending",
                            None,
                        )?;
                    }
                    continue;
                }
                return Err(CoreError::HashMismatch(format!(
                    "{} (expected {}, got {})",
                    entry.relative_path,
                    hex::encode(&mismatch.expected_sha256),
                    hex::encode(&mismatch.actual_sha256)
                )));
            }
            FrameType::Error => return Err(peer_error(frame)?),
            _ => return Err(unexpected(frame, FrameType::FileVerified)),
        }
    }
}

struct ChunkJob {
    data: Data,
    payload: Vec<u8>,
    last: bool,
}

enum WriterEvent {
    Checkpoint {
        offset: u64,
        through_index: u64,
        last_hash: Vec<u8>,
        sha_state: Vec<u8>,
        timer_flush: bool,
    },
    Error(String),
}

#[allow(clippy::too_many_arguments)]
fn writer_checkpoint(
    file: &mut File,
    sha_state: &StreamingSha256,
    written: u64,
    marker: &Option<(u64, Vec<u8>)>,
    event_tx: &std::sync::mpsc::Sender<WriterEvent>,
    fault_plan: Option<FaultPlan>,
    timer_flush: bool,
    measure: Option<&Measure>,
) -> Result<(), String> {
    let Some((through_index, last_hash)) = marker.clone() else {
        return Ok(());
    };
    maybe_fault(FaultPoint::BeforeFileSync, written, fault_plan);
    let sync_start = Instant::now();
    file.sync_data().map_err(|error| error.to_string())?;
    if let Some(measure) = measure {
        let sync_ns = sync_start.elapsed().as_nanos() as u64;
        measure.update(|counters| {
            counters.file_flush_ns += sync_ns;
            counters.file_flush_count += 1;
        });
    }
    maybe_fault(FaultPoint::AfterFileSync, written, fault_plan);
    let _ = event_tx.send(WriterEvent::Checkpoint {
        offset: written,
        through_index,
        last_hash,
        sha_state: sha_state.serialize().to_vec(),
        timer_flush,
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)] // Stream context + policy + fault plan kept explicit.
fn receive_one_file<R: Read + Write>(
    stream: &mut R,
    destination: &Path,
    transfer_id: &Bytes,
    entry: &ManifestEntry,
    journal: Option<&Journal>,
    config: &ReceiveConfig,
    mut progress: Option<&mut TransferProgress>,
) -> Result<FileOutcome, CoreError> {
    use std::io::{Seek, SeekFrom};
    let collision_policy = config.collision_policy;
    let checkpoint_bytes = config.checkpoint_bytes;
    let checkpoint_timer_ms = config.checkpoint_timer_ms;
    let fault_plan = config.fault_plan;
    let measure = config.measure.as_deref();
    let start: FileStart = recv_expect_tolerant(stream, FrameType::FileStart, measure)?.parse()?;
    if start.transfer_id != *transfer_id
        || start.file_id != entry.file_id
        || start.resume != (start.start_offset > 0)
        || start.start_chunk != start.start_offset / CHUNK_SIZE as u64
        || start.file_size != entry.size
        || start.chunk_count != entry.chunk_count.unwrap_or(0)
        || start.expected_sha256 != entry.sha256.clone().unwrap_or_default()
    {
        return Err(CoreError::Invalid(
            "FILE_START does not match the manifest".into(),
        ));
    }
    let attempt = start.attempt;
    let start_offset = start.start_offset;
    if let Some(progress) = progress.as_deref_mut() {
        progress.begin_file(entry.size, start_offset);
    }

    tree::check_destination(destination, &entry.relative_path)?;
    if collision_policy == COLLISION_SKIP {
        let final_path = destination.join(&entry.relative_path);
        if final_path.exists() {
            send_message(
                stream,
                FrameType::FileSkipped,
                &FileSkipped {
                    transfer_id: transfer_id.clone(),
                    file_id: entry.file_id.clone(),
                    reason: 0x000F,
                    text: Some("destination already exists".into()),
                },
            )?;
            if let Some(journal) = journal {
                journal.mark_skipped(transfer_id, &entry.file_id, 0x000F)?;
            }
            if let Some(measure) = measure {
                measure.stage("file_skipped", "ok", None);
            }
            if let Some(progress) = progress.as_deref_mut() {
                progress.finish_file(entry.size, false);
            }
            return Ok(FileOutcome {
                path: entry.relative_path.clone(),
                committed_path: entry.relative_path.clone(),
                size: entry.size,
                sha256: entry
                    .sha256
                    .clone()
                    .unwrap_or_default()
                    .to_vec()
                    .try_into()
                    .unwrap_or([0u8; 32]),
                skipped: true,
            });
        }
    }

    let start_ack = Frame::new(
        FrameType::Ack,
        &Ack {
            transfer_id: transfer_id.clone(),
            file_id: entry.file_id.clone(),
            attempt,
            durable_offset: start_offset,
            status: file_status::RECEIVING,
            next_expected_chunk: Some(start.start_chunk),
        },
        Vec::new(),
    )?;
    write_frame_measured(stream, &start_ack, measure, false)?;
    if let Some(measure) = measure {
        measure.stage("file_start", "running", None);
    }

    let staging = destination.join(format!(".ftx-part-{}", hex::encode(&entry.file_id)));
    let mut sha_state = if start_offset == 0 {
        if staging.exists() {
            fs::remove_file(&staging)?;
        }
        if let Some(journal) = journal {
            journal.clear_chunks(transfer_id, &entry.file_id, attempt)?;
            journal.delete_hash_state(transfer_id, &entry.file_id, attempt)?;
            journal.update_file_progress(
                transfer_id,
                &entry.file_id,
                attempt,
                0,
                "receiving",
                None,
            )?;
        }
        StreamingSha256::new()
    } else {
        let journal = journal
            .ok_or_else(|| CoreError::Invalid("resume requires a receiver journal".into()))?;
        if tree::regular(&staging)?.len() < start_offset {
            return Err(CoreError::Invalid(
                "staging file is shorter than the durable offset".into(),
            ));
        }
        let (format, state, offset) = journal
            .get_hash_state(transfer_id, &entry.file_id, attempt)?
            .ok_or_else(|| CoreError::Invalid("missing serialized SHA-256 state".into()))?;
        if format != STATE_FORMAT_V1 || offset != start_offset {
            return Err(CoreError::Invalid(
                "serialized SHA-256 state does not match the durable offset".into(),
            ));
        }
        StreamingSha256::deserialize(&state)?
    };
    let mut file = if start_offset == 0 {
        fs::OpenOptions::new().write(true).create_new(true).open(&staging)?
    } else {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&staging)?
    };
    if start_offset > 0 {
        file.seek(SeekFrom::Start(start_offset))?;
    }
    let total_chunks = entry.chunk_count.unwrap_or(0) as u64;
    let (job_tx, job_rx) = std::sync::mpsc::sync_channel::<ChunkJob>(WRITER_QUEUE_CHUNKS);
    let (event_tx, event_rx) = std::sync::mpsc::channel::<WriterEvent>();
    let queue_depth = Arc::new(AtomicUsize::new(0));
    let writer_depth = Arc::clone(&queue_depth);
    let actual_sha = std::thread::scope(|scope| -> Result<[u8; 32], CoreError> {
        let writer = scope.spawn(move || -> Result<[u8; 32], String> {
            let result = (|| -> Result<[u8; 32], String> {
                let mut written = start_offset;
                let mut since_checkpoint = 0u64;
                let mut marker: Option<(u64, Vec<u8>)> = None;
                let mut decompressor = zstd::bulk::Decompressor::new()
                    .map_err(|error| format!("zstd decoder init failed: {error}"))?;
                let mut scratch = Vec::with_capacity(CHUNK_SIZE as usize);
                let timer = if checkpoint_timer_ms > 0 {
                    Some(Duration::from_millis(checkpoint_timer_ms))
                } else {
                    None
                };
                let mut deadline: Option<Instant> = None;
                loop {
                    let job = if let Some(limit) = deadline {
                        let now = Instant::now();
                        if now >= limit {
                            writer_checkpoint(
                                &mut file,
                                &sha_state,
                                written,
                                &marker,
                                &event_tx,
                                fault_plan,
                                true,
                                measure,
                            )?;
                            since_checkpoint = 0;
                            deadline = None;
                            continue;
                        }
                        match job_rx.recv_timeout(limit - now) {
                            Ok(job) => job,
                            Err(RecvTimeoutError::Timeout) => {
                                writer_checkpoint(
                                    &mut file,
                                    &sha_state,
                                    written,
                                    &marker,
                                    &event_tx,
                                    fault_plan,
                                    true,
                                    measure,
                                )?;
                                since_checkpoint = 0;
                                deadline = None;
                                continue;
                            }
                            Err(RecvTimeoutError::Disconnected) => break,
                        }
                    } else {
                        match job_rx.recv() {
                            Ok(job) => job,
                            Err(_) => break,
                        }
                    };
                    writer_depth.fetch_sub(1, Ordering::SeqCst);
                    let chunk_index = job.data.chunk_index;
                    let chunk_blake3 = job.data.chunk_blake3.to_vec();
                    let decode_start = Instant::now();
                    let chunk = decode_chunk_into(
                        &job.data,
                        &job.payload,
                        &mut decompressor,
                        &mut scratch,
                    )
                    .map_err(|error| error.to_string())?;
                    let decode_ns = decode_start.elapsed().as_nanos() as u64;
                    if chunk.len() != job.data.uncompressed_length as usize {
                        return Err("chunk length mismatch".into());
                    }
                    let hash_start = Instant::now();
                    let hash = blake3::hash(chunk);
                    let hash_ns = hash_start.elapsed().as_nanos() as u64;
                    if hash.as_bytes() != chunk_blake3.as_slice() {
                        return Err("chunk BLAKE3 mismatch".into());
                    }
                    let write_start = Instant::now();
                    file.write_all(chunk)
                        .map_err(|error| error.to_string())?;
                    let write_ns = write_start.elapsed().as_nanos() as u64;
                    let sha_start = Instant::now();
                    sha_state.update(chunk);
                    let sha_ns = sha_start.elapsed().as_nanos() as u64;
                    let chunk_len = chunk.len() as u64;
                    if let Some(measure) = measure {
                        measure.update(|counters| {
                            counters.decode_ns += decode_ns;
                            counters.decode_count += 1;
                            counters.receiver_blake3_ns += hash_ns;
                            counters.receiver_sha256_ns += sha_ns;
                            counters.file_write_ns += write_ns;
                            counters.file_write_bytes += chunk_len;
                        });
                    }
                    written += chunk_len;
                    since_checkpoint += chunk_len;
                    marker = Some((chunk_index, chunk_blake3));
                    if job.last || since_checkpoint >= checkpoint_bytes {
                        writer_checkpoint(
                            &mut file,
                            &sha_state,
                            written,
                            &marker,
                            &event_tx,
                            fault_plan,
                            false,
                            measure,
                        )?;
                        since_checkpoint = 0;
                        deadline = None;
                    } else if timer.is_some() && deadline.is_none() {
                        deadline = Some(Instant::now() + timer.expect("timer configured"));
                    }
                }
                let final_flush_start = Instant::now();
                file.flush().map_err(|error| error.to_string())?;
                file.sync_all().map_err(|error| error.to_string())?;
                if let Some(measure) = measure {
                    let flush_ns = final_flush_start.elapsed().as_nanos() as u64;
                    measure.update(|counters| {
                        counters.file_flush_ns += flush_ns;
                        counters.file_flush_count += 1;
                    });
                }
                if since_checkpoint > 0 {
                    if let Some((through_index, last_hash)) = marker {
                        let _ = event_tx.send(WriterEvent::Checkpoint {
                            offset: written,
                            through_index,
                            last_hash,
                            sha_state: sha_state.serialize().to_vec(),
                            timer_flush: false,
                        });
                    }
                }
                Ok(sha_state.finalize())
            })();
            if let Err(message) = &result {
                let _ = event_tx.send(WriterEvent::Error(message.clone()));
            }
            result
        });

        let mut expected_offset = start_offset;
        let mut chunk_index = start.start_chunk;
        let mut durable_offset = start_offset;
        let mut pending: Vec<ChunkCheckpoint> = Vec::new();
        let drain_events = |event_rx: &std::sync::mpsc::Receiver<WriterEvent>,
                            pending: &mut Vec<ChunkCheckpoint>,
                            durable: &mut u64|
         -> Result<(), CoreError> {
            while let Ok(event) = event_rx.try_recv() {
                match event {
                    WriterEvent::Checkpoint {
                        offset,
                        through_index,
                        last_hash,
                        sha_state,
                        timer_flush,
                    } => {
                        let split = pending
                            .iter()
                            .position(|chunk| chunk.chunk_index > through_index)
                            .unwrap_or(pending.len());
                        let ready: Vec<ChunkCheckpoint> = pending.drain(..split).collect();
                        if let Some(journal) = journal {
                            let rows = ready.len() as u64;
                            let commit_start = Instant::now();
                            maybe_fault(FaultPoint::BeforeJournalCommit, offset, fault_plan);
                            journal.checkpoint_chunks(
                                transfer_id,
                                &entry.file_id,
                                attempt,
                                &ready,
                                STATE_FORMAT_V1,
                                &sha_state,
                                offset,
                                Some(&last_hash),
                            )?;
                            maybe_fault(FaultPoint::AfterJournalCommit, offset, fault_plan);
                            if let Some(measure) = measure {
                                let commit_ns = commit_start.elapsed().as_nanos() as u64;
                                measure.update(|counters| {
                                    counters.journal_commit_ns += commit_ns;
                                    counters.journal_commit_count += 1;
                                    counters.journal_commit_rows += rows;
                                    if timer_flush {
                                        counters.timer_flush_count += 1;
                                    }
                                });
                            }
                        } else if timer_flush {
                            if let Some(measure) = measure {
                                measure.update(|counters| counters.timer_flush_count += 1);
                            }
                        }
                        *durable = offset;
                    }
                    WriterEvent::Error(message) => return Err(CoreError::Invalid(message)),
                }
            }
            Ok(())
        };

        let mut reader = FrameReader::new();
        loop {
            let frame = match next_frame_ticked(stream, &mut reader, measure)? {
                Incoming::Frame(frame) => frame,
                Incoming::Tick => {
                    drain_events(&event_rx, &mut pending, &mut durable_offset)?;
                    continue;
                }
            };
            match frame.frame_type {
                FrameType::Data => {
                    let data: Data = frame.parse()?;
                    if data.transfer_id != *transfer_id
                        || data.file_id != entry.file_id
                        || data.attempt != attempt
                        || data.chunk_index != chunk_index
                        || data.offset != expected_offset
                        || data.uncompressed_length as usize > CHUNK_SIZE as usize
                    {
                        return Err(CoreError::Invalid(
                            "DATA chunk does not match the stream".into(),
                        ));
                    }
                    let last = total_chunks > 0 && data.chunk_index + 1 >= total_chunks;
                    pending.push(ChunkCheckpoint {
                        chunk_index: data.chunk_index,
                        chunk_blake3: data.chunk_blake3.to_vec(),
                        uncompressed_length: data.uncompressed_length,
                    });
                    expected_offset += data.uncompressed_length as u64;
                    chunk_index += 1;
                    queue_depth.fetch_add(1, Ordering::SeqCst);
                    let queue_start = Instant::now();
                    let sent = job_tx.send(ChunkJob {
                        data,
                        payload: frame.payload,
                        last,
                    });
                    let queue_wait_ns = queue_start.elapsed().as_nanos() as u64;
                    if sent.is_err() {
                        queue_depth.fetch_sub(1, Ordering::SeqCst);
                        drain_events(&event_rx, &mut pending, &mut durable_offset)?;
                        return Err(CoreError::Invalid("receiver writer stopped".into()));
                    }
                    if let Some(progress) = progress.as_deref_mut() {
                        progress.advance(expected_offset);
                    }
                    if let Some(measure) = measure {
                        // The atomic also counts the item currently being handed
                        // to the writer, so clamp to the physical channel bound.
                        let depth = queue_depth.load(Ordering::SeqCst).min(WRITER_QUEUE_CHUNKS) as u64;
                        measure.update(|counters| {
                            counters.writer_queue_wait_ns += queue_wait_ns;
                            counters.chunks_received += 1;
                            counters.writer_depth_samples += 1;
                            counters.writer_depth_sum += depth;
                            if depth > counters.writer_depth_max {
                                counters.writer_depth_max = depth;
                            }
                        });
                    }
                    drain_events(&event_rx, &mut pending, &mut durable_offset)?;
                    maybe_fault(FaultPoint::BeforeAck, expected_offset, fault_plan);
                    let ack_frame = Frame::new(
                        FrameType::Ack,
                        &Ack {
                            transfer_id: transfer_id.clone(),
                            file_id: entry.file_id.clone(),
                            attempt,
                            durable_offset,
                            status: file_status::RECEIVING,
                            next_expected_chunk: Some(chunk_index),
                        },
                        Vec::new(),
                    )?;
                    write_frame_measured(stream, &ack_frame, measure, false)?;
                    maybe_fault(FaultPoint::AfterAck, expected_offset, fault_plan);
                }
                FrameType::FileFinish => {
                    let finish: FileFinish = frame.parse()?;
                    if finish.transfer_id != *transfer_id
                        || finish.file_id != entry.file_id
                        || finish.attempt != attempt
                        || finish.file_size != entry.size
                        || finish.chunk_count != entry.chunk_count.unwrap_or(0)
                        || finish.expected_sha256 != entry.sha256.clone().unwrap_or_default()
                    {
                        return Err(CoreError::Invalid(
                            "FILE_FINISH does not match the manifest".into(),
                        ));
                    }
                    break;
                }
                FrameType::Error => return Err(peer_error(frame)?),
                _ => return Err(unexpected(frame, FrameType::Data)),
            }
        }

        drop(job_tx);
        let joined = writer
            .join()
            .map_err(|_| CoreError::Invalid("receiver writer panicked".into()))?;
        drain_events(&event_rx, &mut pending, &mut durable_offset)?;
        if expected_offset != durable_offset {
            return Err(CoreError::Invalid(
                "durable offset does not match the received size".into(),
            ));
        }
        joined.map_err(CoreError::Invalid)
    })?;
    // The payload phase ends here: every DATA frame is received, chunk-checked,
    // written to staging, synced and represented in the durable checkpoint.
    // Full-file SHA-256 comparison, verification, publish and receipts follow.
    notify_receiver_payload_complete();
    let expected_sha = entry
        .sha256
        .as_ref()
        .ok_or_else(|| CoreError::Invalid("manifest file has no SHA-256".into()))?;
    if actual_sha.as_slice() != expected_sha.as_slice() {
        let retryable = attempt + 1 < 3;
        let mismatch = FileHashMismatch {
            transfer_id: transfer_id.clone(),
            file_id: entry.file_id.clone(),
            attempt,
            expected_sha256: expected_sha.clone(),
            actual_sha256: bytes32(actual_sha),
            actual_size: fs::metadata(&staging)?.len(),
            retryable,
        };
        send_message(stream, FrameType::FileHashMismatch, &mismatch)?;
        let _ = fs::remove_file(&staging);
        if retryable {
            if let Some(journal) = journal {
                journal.update_file_progress(
                    transfer_id,
                    &entry.file_id,
                    attempt + 1,
                    0,
                    "retry_pending",
                    None,
                )?;
            }
            return receive_one_file(
                stream,
                destination,
                transfer_id,
                entry,
                journal,
                config,
                progress,
            );
        }
        if let Some(journal) = journal {
            journal.mark_failed(transfer_id, &entry.file_id, 0x000D)?;
        }
        return Err(CoreError::HashMismatch(entry.relative_path.clone()));
    }

    let verify_start = Instant::now();
    send_message(
        stream,
        FrameType::FileVerified,
        &FileVerified {
            transfer_id: transfer_id.clone(),
            file_id: entry.file_id.clone(),
            attempt,
            sha256: bytes32(actual_sha),
            verified_bytes: entry.size,
        },
    )?;
    if let Some(journal) = journal {
        journal.mark_verified(transfer_id, &entry.file_id, attempt, entry.size)?;
    }
    if let Some(measure) = measure {
        let verify_ns = verify_start.elapsed().as_nanos() as u64;
        measure.update(|counters| counters.verify_ns += verify_ns);
        measure.stage("file_verified", "ok", None);
    }

    let publish_start = Instant::now();
    tree::check_destination(destination, &entry.relative_path)?;
    let (final_path, committed_relative) = unique_destination(destination, &entry.relative_path)?;
    if let Some(parent) = final_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(journal) = journal {
        journal.mark_committing(
            transfer_id,
            &entry.file_id,
            attempt,
            &committed_relative,
            ftx_protocol::commit_method::ATOMIC_RENAME,
        )?;
    }
    maybe_fault(FaultPoint::BeforeCommit, entry.size, fault_plan);
    let rename_start = Instant::now();
    tree::check_destination(destination, &committed_relative)?;
    fs::rename(&staging, &final_path)?;
    if let Some(measure) = measure {
        let rename_ns = rename_start.elapsed().as_nanos() as u64;
        measure.update(|counters| counters.commit_rename_ns += rename_ns);
    }
    maybe_fault(FaultPoint::AfterCommit, entry.size, fault_plan);
    send_message(
        stream,
        FrameType::FileCommitted,
        &FileCommitted {
            transfer_id: transfer_id.clone(),
            file_id: entry.file_id.clone(),
            attempt,
            committed_path: committed_relative.clone(),
            committed_size: entry.size,
            sha256: bytes32(actual_sha),
            commit_method: ftx_protocol::commit_method::ATOMIC_RENAME,
            committed_at: now_ms(),
        },
    )?;
    if let Some(journal) = journal {
        journal.mark_committed(
            transfer_id,
            &entry.file_id,
            attempt,
            &committed_relative,
            ftx_protocol::commit_method::ATOMIC_RENAME,
        )?;
    }
    if let Some(measure) = measure {
        let publish_ns = publish_start.elapsed().as_nanos() as u64;
        measure.update(|counters| counters.publish_ns += publish_ns);
        measure.stage("file_committed", "ok", None);
    }
    if let Some(progress) = progress.as_deref_mut() {
        progress.finish_file(entry.size, true);
    }

    Ok(FileOutcome {
        path: entry.relative_path.clone(),
        committed_path: committed_relative,
        size: entry.size,
        sha256: actual_sha,
        skipped: false,
    })
}

struct ResumeManifest {
    sources: Vec<SourceFile>,
    entries: Vec<ManifestEntry>,
    total_bytes: u64,
    manifest_digest: Bytes,
    transfer_id: [u8; 16],
    offer_digest: Bytes,
    files: Vec<FileRecord>,
}

fn build_resume_manifest(
    files: &[PathBuf],
    validated: &[ftx_path::ValidatedPath],
    inputs: &[Input],
    journal: &Journal,
) -> Result<ResumeManifest, CoreError> {
    let transfer = journal
        .latest_transfer("send")?
        .ok_or_else(|| CoreError::Invalid("no previous send transfer to resume".into()))?;
    let stored = journal.list_files(&transfer.transfer_id)?;
    let mut by_path: HashMap<String, FileRecord> = stored
        .into_iter()
        .map(|file| (file.relative_path.clone(), file))
        .collect();
    let mut preparation = current_preparation_observer()
        .map(|callback| PreparationProgress::new(callback, transfer.total_bytes));
    if let Some(preparation) = preparation.as_mut() {
        preparation.start();
    }
    let mut sources = Vec::with_capacity(files.len());
    let mut entries = Vec::with_capacity(files.len());
    let mut total_bytes = 0u64;
    for ((path, validated), input) in files.iter().zip(validated).zip(inputs) {
        let name = &validated.normalized;
        let stored = by_path.remove(name).ok_or_else(|| {
            CoreError::Invalid(format!("{name} is not part of the previous transfer"))
        })?;
        let metadata = input.open(path)?.metadata()?;
        if metadata.len() != stored.expected_size {
            return Err(CoreError::Invalid(format!(
                "{name} changed size since the previous transfer"
            )));
        }
        let sha256 = hash_reader(input.open(path)?, preparation.as_mut())?;
        if sha256.as_slice() != stored.expected_sha256.as_slice() {
            return Err(CoreError::Invalid(format!(
                "{name} changed content since the previous transfer"
            )));
        }
        let entry = ManifestEntry {
            file_id: Bytes::from(stored.file_id.clone()),
            entry_type: stored.entry_type,
            relative_path: stored.relative_path.clone(),
            size: stored.expected_size,
            chunk_size: stored.chunk_size,
            chunk_count: Some(stored.chunk_count),
            sha256: Some(Bytes::from(sha256.to_vec())),
            modified_time: None,
        };
        total_bytes = checked_total_bytes(total_bytes, stored.expected_size)?;
        sources.push(SourceFile {
            input: input.clone(),
            path: path.clone(),
            entry: entry.clone(),
            size: stored.expected_size,
            sha256,
        });
        entries.push(entry);
    }
    if !by_path.is_empty() {
        return Err(CoreError::Invalid(
            "not all files from the previous transfer were selected".into(),
        ));
    }
    if let Some(preparation) = preparation.as_mut() {
        preparation.finish();
    }
    let manifest_digest = manifest_digest(&entries)?;
    if manifest_digest != transfer.manifest_digest {
        return Err(CoreError::Invalid(
            "resume manifest digest does not match the journal".into(),
        ));
    }
    let config = OfferConfig {
        transfer_id: Bytes::from(transfer.transfer_id.clone()),
        entry_count: entries.len() as u16,
        total_bytes,
        manifest_version: 1,
        root_mode: transfer.root_mode,
        root_name: transfer.root_name.clone(),
        collision_policy: transfer.collision_policy,
        manifest_digest: manifest_digest.clone(),
    };
    let offer_digest = offer_digest(&config)?;
    if offer_digest.as_slice() != transfer.offer_digest.as_slice() {
        return Err(CoreError::Invalid(
            "resume offer digest does not match the journal".into(),
        ));
    }
    let files = journal.list_files(&transfer.transfer_id)?;
    Ok(ResumeManifest {
        sources,
        entries,
        total_bytes,
        manifest_digest,
        transfer_id: to_array16(&transfer.transfer_id)?,
        offer_digest,
        files,
    })
}

fn build_manifest(
    files: &[PathBuf],
    validated: &[ftx_path::ValidatedPath],
    inputs: &[Input],
    measure: Option<&Measure>,
) -> Result<(Vec<SourceFile>, Vec<ManifestEntry>, u64, Bytes), CoreError> {
    // Determine the logical byte total before hashing so preparation progress
    // always starts at (0, total).
    let mut sizes = Vec::with_capacity(files.len());
    let mut planned_total = 0u64;
    for (path,input) in files.iter().zip(inputs) {
        let size = input.open(path)?.metadata()?.len();
        planned_total = checked_total_bytes(planned_total, size)?;
        sizes.push(size);
    }
    let mut preparation = current_preparation_observer()
        .map(|callback| PreparationProgress::new(callback, planned_total));
    if let Some(preparation) = preparation.as_mut() {
        preparation.start();
    }

    let mut sources = Vec::with_capacity(files.len());
    let mut entries = Vec::with_capacity(files.len());
    let mut total_bytes = 0u64;
    for (((path, validated), size), input) in files.iter().zip(validated).zip(sizes).zip(inputs) {
        let hash_start = Instant::now();
        let sha256 = hash_reader(input.open(path)?, preparation.as_mut())?;
        if let Some(measure) = measure {
            let hash_ns = hash_start.elapsed().as_nanos() as u64;
            measure.update(|counters| counters.hash_sha256_ns += hash_ns);
        }
        let chunk_count = checked_chunk_count(size)?;
        let modified_time = None;
        let entry = ManifestEntry {
            file_id: bytes16(random_id16()),
            entry_type: 0,
            relative_path: validated.normalized.clone(),
            size,
            chunk_size: CHUNK_SIZE,
            chunk_count: Some(chunk_count),
            sha256: Some(bytes32(sha256)),
            modified_time,
        };
        total_bytes = checked_total_bytes(total_bytes, size)?;
        sources.push(SourceFile {
            input: input.clone(),
            path: path.clone(),
            entry: entry.clone(),
            size,
            sha256,
        });
        entries.push(entry);
    }
    if let Some(preparation) = preparation.as_mut() {
        preparation.finish();
    }
    let manifest_digest = manifest_digest(&entries)?;
    Ok((sources, entries, total_bytes, manifest_digest))
}

fn checked_chunk_count(size: u64) -> Result<u32, CoreError> {
    if size == 0 {
        return Ok(0);
    }
    u32::try_from(size.div_ceil(CHUNK_SIZE as u64))
        .map_err(|_| CoreError::Invalid("chunk count exceeds u32".into()))
}

fn checked_total_bytes(total: u64, size: u64) -> Result<u64, CoreError> {
    total
        .checked_add(size)
        .ok_or_else(|| CoreError::Invalid("manifest total bytes overflow".into()))
}

fn validate_offer(
    offer: &OfferBegin,
    entries: &[ManifestEntry],
    end: &OfferEnd,
) -> Result<(), CoreError> {
    if offer.transfer_id.len() != 16 {
        return Err(CoreError::Invalid("transfer ID must be 16 bytes".into()));
    }
    if end.transfer_id != offer.transfer_id {
        return Err(CoreError::Invalid("OFFER_END transfer ID mismatch".into()));
    }
    if end.manifest_digest.len() != 32 || end.offer_digest.len() != 32 {
        return Err(CoreError::Invalid("offer digests must be 32 bytes".into()));
    }
    if offer.entry_count == 0 || offer.entry_count as usize > MAX_MANIFEST_ENTRIES {
        return Err(CoreError::Invalid(
            "offer entry count must be between 1 and 10000".into(),
        ));
    }
    if offer.entry_count as usize != entries.len() || end.entry_count != offer.entry_count {
        return Err(CoreError::Invalid("manifest entry count mismatch".into()));
    }
    let mut total = 0u64;
    for entry in entries {
        total = checked_total_bytes(total, entry.size)?;
    }
    if total != offer.total_bytes || total != end.total_bytes {
        return Err(CoreError::Invalid("manifest total bytes mismatch".into()));
    }
    if offer.manifest_version != 1 {
        return Err(CoreError::Unsupported(format!(
            "manifest version {}",
            offer.manifest_version
        )));
    }
    if offer.root_mode > 1 {
        return Err(CoreError::Invalid("invalid root mode".into()));
    }
    if offer.root_mode == 0 && offer.root_name.is_none() {
        return Err(CoreError::Invalid("root_name is required".into()));
    }
    let mut file_ids = HashSet::new();
    for entry in entries {
        if entry.file_id.len() != 16 {
            return Err(CoreError::Invalid("file ID must be 16 bytes".into()));
        }
        if !file_ids.insert(entry.file_id.to_vec()) {
            return Err(CoreError::Invalid("duplicate file ID".into()));
        }
        if entry.entry_type != 0 {
            return Err(CoreError::Unsupported(
                "directory entries are not supported in Phase 1".into(),
            ));
        }
        if entry.chunk_size != CHUNK_SIZE {
            return Err(CoreError::Invalid("unsupported chunk size".into()));
        }
        let expected_count = checked_chunk_count(entry.size)?;
        if entry.chunk_count != Some(expected_count) {
            return Err(CoreError::Invalid("chunk count mismatch".into()));
        }
        if entry.sha256.as_ref().map(|bytes| bytes.len()) != Some(32) {
            return Err(CoreError::Invalid(
                "manifest SHA-256 must be 32 bytes".into(),
            ));
        }
    }
    let manifest_digest = manifest_digest(entries)?;
    if manifest_digest != end.manifest_digest {
        return Err(CoreError::Invalid("manifest digest mismatch".into()));
    }
    let config = OfferConfig {
        transfer_id: offer.transfer_id.clone(),
        entry_count: offer.entry_count,
        total_bytes: offer.total_bytes,
        manifest_version: offer.manifest_version,
        root_mode: offer.root_mode,
        root_name: offer.root_name.clone(),
        collision_policy: offer.collision_policy,
        manifest_digest: manifest_digest.clone(),
    };
    if offer_digest(&config)? != end.offer_digest {
        return Err(CoreError::Invalid("offer digest mismatch".into()));
    }
    Ok(())
}

fn decode_chunk_into<'a>(
    data: &Data,
    payload: &'a [u8],
    decompressor: &mut zstd::bulk::Decompressor<'_>,
    scratch: &'a mut Vec<u8>,
) -> Result<&'a [u8], CoreError> {
    match data.codec {
        0 => {
            if payload.len() != data.uncompressed_length as usize {
                return Err(CoreError::Invalid("raw chunk length mismatch".into()));
            }
            Ok(payload)
        }
        1 => {
            scratch.clear();
            decompressor
                .decompress_to_buffer(payload, scratch)
                .map_err(|error| CoreError::Invalid(format!("zstd decode failed: {error}")))?;
            if scratch.len() != data.uncompressed_length as usize {
                return Err(CoreError::Invalid("chunk length mismatch".into()));
            }
            Ok(&scratch[..])
        }
        _ => Err(CoreError::Unsupported(format!("codec {}", data.codec))),
    }
}

fn unique_destination(destination: &Path, relative: &str) -> Result<(PathBuf, String), CoreError> {
    let relative_path = Path::new(relative);
    let mut candidate = destination.join(relative_path);
    if !candidate.exists() {
        return Ok((candidate, relative.to_string()));
    }
    let parent = relative_path.parent().unwrap_or_else(|| Path::new(""));
    let stem = relative_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| CoreError::Invalid("invalid destination file name".into()))?;
    let extension = relative_path
        .extension()
        .and_then(|extension| extension.to_str());
    for index in 1..10_000 {
        let name = match extension {
            Some(extension) => format!("{stem} ({index}).{extension}"),
            None => format!("{stem} ({index})"),
        };
        candidate = destination.join(parent).join(&name);
        if !candidate.exists() {
            let relative = if parent.as_os_str().is_empty() {
                name
            } else {
                format!("{}/{}", parent.to_string_lossy().replace('\\', "/"), name)
            };
            return Ok((candidate, relative));
        }
    }
    Err(CoreError::Invalid("too many destination collisions".into()))
}

fn default_capabilities() -> Capabilities {
    Capabilities {
        chunk_size: CHUNK_SIZE,
        max_parallel_files: 1,
        compression: vec!["none".into(), "zstd".into()],
        hashes: vec!["sha256".into(), "blake3".into()],
        resume: true,
        max_data_payload: CHUNK_SIZE,
        max_file_attempts: 3,
        single_stream_interleave: Some(true),
    }
}

fn validate_capabilities(capabilities: &Capabilities) -> Result<(), CoreError> {
    if capabilities.chunk_size != CHUNK_SIZE {
        return Err(CoreError::Unsupported(
            "peer chunk size is not 4 MiB".into(),
        ));
    }
    if !(1..=2).contains(&capabilities.max_parallel_files) {
        return Err(CoreError::Invalid("invalid max_parallel_files".into()));
    }
    if !(1..=3).contains(&capabilities.max_file_attempts) {
        return Err(CoreError::Invalid("invalid max_file_attempts".into()));
    }
    if !capabilities.hashes.iter().any(|hash| hash == "sha256")
        || !capabilities.hashes.iter().any(|hash| hash == "blake3")
    {
        return Err(CoreError::Unsupported("peer lacks required hashes".into()));
    }
    Ok(())
}

fn send_message<W: Write, T: Serialize>(
    stream: &mut W,
    frame_type: FrameType,
    message: &T,
) -> Result<(), CoreError> {
    let frame = Frame::new(frame_type, message, Vec::new())?;
    write_frame(stream, &frame)?;
    Ok(())
}

fn recv_frame<R: Read>(stream: &mut R) -> Result<Frame, CoreError> {
    read_frame(stream)?.ok_or(CoreError::UnexpectedEof)
}

fn recv_expect<R: Read>(stream: &mut R, expected: FrameType) -> Result<Frame, CoreError> {
    let frame = recv_frame(stream)?;
    if frame.frame_type == FrameType::Error {
        return Err(peer_error(frame)?);
    }
    if frame.frame_type != expected {
        return Err(unexpected(frame, expected));
    }
    Ok(frame)
}

fn is_timeout_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Incremental frame reader that survives socket read timeouts without losing
/// partially received header or body bytes. Only used on the receiver side.
struct FrameReader {
    header: [u8; HEADER_LEN],
    header_have: usize,
    body: Vec<u8>,
    body_have: usize,
}

enum Incoming {
    Frame(Frame),
    Tick,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            header: [0u8; HEADER_LEN],
            header_have: 0,
            body: Vec::new(),
            body_have: 0,
        }
    }

    fn reset(&mut self) {
        self.header_have = 0;
        self.body.clear();
        self.body_have = 0;
    }

    fn prepare_body(&mut self) -> Result<(), CoreError> {
        let header = &self.header;
        if header[0..4] != MAGIC {
            return Err(ProtocolError::InvalidFrame("bad magic").into());
        }
        if header[4] != VERSION {
            return Err(ProtocolError::UnsupportedVersion(header[4]).into());
        }
        let frame_type = FrameType::from_u8(header[5])?;
        let flags = u16::from_be_bytes([header[6], header[7]]);
        if flags != 0 {
            return Err(ProtocolError::InvalidFrame("non-zero flags").into());
        }
        let metadata_len =
            u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
        let payload_len =
            u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
        let max_metadata = if frame_type == FrameType::Data {
            MAX_DATA_METADATA
        } else {
            MAX_CONTROL_METADATA
        };
        if metadata_len > max_metadata {
            return Err(ProtocolError::InvalidFrame("metadata length exceeds limit").into());
        }
        if frame_type == FrameType::Data {
            if payload_len > MAX_DATA_PAYLOAD {
                return Err(ProtocolError::InvalidFrame("payload length exceeds limit").into());
            }
        } else if payload_len != 0 {
            return Err(
                ProtocolError::InvalidFrame("control frame must not carry a payload").into(),
            );
        }
        let total = metadata_len
            .checked_add(payload_len)
            .ok_or(ProtocolError::InvalidFrame("frame length overflow"))?;
        self.body.clear();
        self.body.resize(total, 0);
        self.body_have = 0;
        Ok(())
    }
}

fn record_read(measure: Option<&Measure>, started: Instant, bytes: usize) {
    if let Some(measure) = measure {
        let ns = started.elapsed().as_nanos() as u64;
        measure.update(|counters| {
            counters.socket_read_ns += ns;
            counters.socket_read_bytes += bytes as u64;
            counters.socket_read_count += 1;
        });
    }
}

fn record_read_timeout(measure: Option<&Measure>, started: Instant) {
    if let Some(measure) = measure {
        let ns = started.elapsed().as_nanos() as u64;
        measure.update(|counters| {
            counters.socket_read_ns += ns;
            counters.socket_read_count += 1;
            counters.timer_ticks += 1;
        });
    }
}

fn next_frame_ticked<R: Read>(
    stream: &mut R,
    reader: &mut FrameReader,
    measure: Option<&Measure>,
) -> Result<Incoming, CoreError> {
    loop {
        if reader.header_have < HEADER_LEN {
            let started = Instant::now();
            match stream.read(&mut reader.header[reader.header_have..]) {
                Ok(0) => {
                    return Err(if reader.header_have == 0 {
                        CoreError::UnexpectedEof
                    } else {
                        CoreError::Io(io::Error::from(io::ErrorKind::UnexpectedEof))
                    });
                }
                Ok(count) => {
                    record_read(measure, started, count);
                    reader.header_have += count;
                    if reader.header_have < HEADER_LEN {
                        continue;
                    }
                    reader.prepare_body()?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if is_timeout_error(&error) => {
                    record_read_timeout(measure, started);
                    return Ok(Incoming::Tick);
                }
                Err(error) => return Err(CoreError::Io(error)),
            }
        }
        if reader.body_have < reader.body.len() {
            let started = Instant::now();
            match stream.read(&mut reader.body[reader.body_have..]) {
                Ok(0) => {
                    return Err(CoreError::Io(io::Error::from(
                        io::ErrorKind::UnexpectedEof,
                    )));
                }
                Ok(count) => {
                    record_read(measure, started, count);
                    reader.body_have += count;
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if is_timeout_error(&error) => {
                    record_read_timeout(measure, started);
                    return Ok(Incoming::Tick);
                }
                Err(error) => return Err(CoreError::Io(error)),
            }
        }
        let mut full = Vec::with_capacity(HEADER_LEN + reader.body.len());
        full.extend_from_slice(&reader.header);
        full.extend_from_slice(&reader.body);
        let frame = Frame::decode(&full)?;
        reader.reset();
        if let Some(measure) = measure {
            measure.update(|counters| counters.frames_read += 1);
        }
        return Ok(Incoming::Frame(frame));
    }
}

/// Receive one frame, retrying read-timeout ticks. Used for handshake and
/// control reads where there is no writer checkpoint to drain yet.
fn recv_frame_tolerant<R: Read>(
    stream: &mut R,
    measure: Option<&Measure>,
) -> Result<Frame, CoreError> {
    let mut reader = FrameReader::new();
    loop {
        match next_frame_ticked(stream, &mut reader, measure)? {
            Incoming::Frame(frame) => return Ok(frame),
            Incoming::Tick => continue,
        }
    }
}

fn recv_expect_tolerant<R: Read>(
    stream: &mut R,
    expected: FrameType,
    measure: Option<&Measure>,
) -> Result<Frame, CoreError> {
    let frame = recv_frame_tolerant(stream, measure)?;
    if frame.frame_type == FrameType::Error {
        return Err(peer_error(frame)?);
    }
    if frame.frame_type != expected {
        return Err(unexpected(frame, expected));
    }
    Ok(frame)
}

/// Encode and write one frame, recording encode time separately from the
/// blocking socket write. Wire bytes are identical to `write_frame`.
fn write_frame_measured<W: Write>(
    stream: &mut W,
    frame: &Frame,
    measure: Option<&Measure>,
    _data: bool,
) -> Result<(), CoreError> {
    let encode_start = Instant::now();
    let bytes = frame.encode()?;
    let encode_ns = encode_start.elapsed().as_nanos() as u64;
    let write_start = Instant::now();
    let result = stream.write_all(&bytes).and_then(|_| stream.flush());
    let write_ns = write_start.elapsed().as_nanos() as u64;
    if let Some(measure) = measure {
        let wrote = bytes.len() as u64;
        measure.update(|counters| {
            counters.encode_ns += encode_ns;
            counters.socket_write_ns += write_ns;
            counters.socket_write_count += 1;
            if result.is_ok() {
                counters.socket_write_bytes += wrote;
            }
        });
    }
    result?;
    Ok(())
}

fn peer_error(frame: Frame) -> Result<CoreError, CoreError> {
    let error: ftx_protocol::Error = frame.parse()?;
    Ok(CoreError::Peer {
        code: error.code,
        text: error.text,
    })
}

fn unexpected(frame: Frame, expected: FrameType) -> CoreError {
    CoreError::UnexpectedFrame {
        expected: expected.name(),
        actual: frame.frame_type.name(),
    }
}

fn hash_file(path: &Path) -> Result<[u8; 32], CoreError> {
    hash_reader(File::open(path)?, None)
}

fn hash_reader(
    mut file: File,
    mut preparation: Option<&mut PreparationProgress>,
) -> Result<[u8; 32], CoreError> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        if let Some(preparation) = preparation.as_deref_mut() {
            preparation.advance(read as u64);
        }
    }
    Ok(hasher.finalize().into())
}

/// Cheap probe: compress a prefix and skip the rest when it does not shrink.
///
/// Media containers are effectively incompressible, so compressing every 4 MiB
/// chunk just burns CPU on the sender and on low-power receivers.
fn is_compressible(chunk: &[u8]) -> Result<bool, CoreError> {
    let probe_len = chunk.len().min(COMPRESSION_PROBE);
    if probe_len < 32 * 1024 {
        return Ok(true);
    }
    let probe = zstd::bulk::compress(&chunk[..probe_len], 1)
        .map_err(|error| CoreError::Invalid(format!("zstd probe failed: {error}")))?;
    Ok(probe.len() < probe_len * 95 / 100)
}

fn read_chunk(file: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
    let mut read = 0;
    while read < buffer.len() {
        match file.read(&mut buffer[read..]) {
            Ok(0) => break,
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(read)
}

fn random_id16() -> [u8; 16] {
    let mut id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut id);
    id
}

fn random_id32() -> [u8; 32] {
    let mut id = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut id);
    id
}

fn bytes16(id: [u8; 16]) -> Bytes {
    Bytes::from(id.to_vec())
}

fn bytes32(id: [u8; 32]) -> Bytes {
    Bytes::from(id.to_vec())
}

fn to_array16(bytes: &[u8]) -> Result<[u8; 16], CoreError> {
    bytes
        .try_into()
        .map_err(|_| CoreError::Invalid("expected a 16-byte identifier".into()))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn local_platform() -> Platform {
    if cfg!(windows) {
        Platform::Windows
    } else {
        Platform::Android
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_count_math() {
        assert_eq!(CHUNK_SIZE, 4_194_304);
        assert_eq!((CHUNK_SIZE as u64).div_ceil(CHUNK_SIZE as u64), 1);
    }

    #[test]
    fn bytes_roundtrip() {
        let id = random_id16();
        assert_eq!(to_array16(&bytes16(id)).unwrap(), id);
    }

    struct TestStream {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl TestStream {
        fn new(input: Vec<u8>) -> Self {
            Self {
                input: std::io::Cursor::new(input),
                output: Vec::new(),
            }
        }
    }

    impl Read for TestStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for TestStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn offer_begin(entry_count: u16, total_bytes: u64) -> OfferBegin {
        OfferBegin {
            transfer_id: bytes16([9; 16]),
            entry_count,
            total_bytes,
            manifest_version: 1,
            sender_label: None,
            root_mode: 1,
            root_name: None,
            collision_policy: 0,
            resume_supported: true,
        }
    }

    fn manifest_entry(file_id: u8, path: &str, size: u64) -> ManifestEntry {
        ManifestEntry {
            file_id: bytes16([file_id; 16]),
            entry_type: 0,
            relative_path: path.into(),
            size,
            chunk_size: CHUNK_SIZE,
            chunk_count: Some(checked_chunk_count(size).unwrap_or(0)),
            sha256: Some(bytes32([4; 32])),
            modified_time: None,
        }
    }

    fn receiver_input(offer: &OfferBegin) -> Vec<u8> {
        let mut input = Vec::new();
        let hello = Hello {
            protocol_min: 1,
            protocol_max: 1,
            device_id: bytes16([1; 16]),
            session_nonce: bytes32([2; 32]),
            app_build: "test".into(),
            capabilities: vec!["ftx/1".into()],
            role_hint: Some("sender".into()),
        };
        send_message(&mut input, FrameType::Hello, &hello).unwrap();
        send_message(
            &mut input,
            FrameType::Capabilities,
            &default_capabilities(),
        )
        .unwrap();
        send_message(&mut input, FrameType::OfferBegin, offer).unwrap();
        input
    }

    #[test]
    fn manifest_entry_bounds_rejected_before_io() {
        let files = vec![PathBuf::from("nonexistent.bin"); MAX_MANIFEST_ENTRIES + 1];
        let mut stream = TestStream::new(Vec::new());
        let error = send_files(&mut stream, &files, &SendConfig::default())
            .err()
            .unwrap();
        assert!(matches!(
            error,
            CoreError::Invalid(ref message) if message.contains("10000")
        ));
        assert!(stream.output.is_empty());

        let mut stream = TestStream::new(Vec::new());
        let error = send_files(&mut stream, &[], &SendConfig::default())
            .err()
            .unwrap();
        assert!(matches!(error, CoreError::Invalid(_)));
        assert!(stream.output.is_empty());
    }

    #[test]
    fn receiver_rejects_out_of_range_entry_count_before_buffering() {
        let dir = tempfile::tempdir().unwrap();
        for count in [0u16, MAX_MANIFEST_ENTRIES as u16 + 1, u16::MAX] {
            let input = receiver_input(&offer_begin(count, 0));
            let mut stream = TestStream::new(input);
            let error = receive_files(&mut stream, dir.path()).err().unwrap();
            assert!(
                matches!(
                    error,
                    CoreError::Invalid(ref message) if message.contains("entry count")
                ),
                "entry_count {count}: {error:?}"
            );
        }
    }

    #[test]
    fn receiver_rejects_excess_entries_before_push() {
        let dir = tempfile::tempdir().unwrap();
        let mut input = receiver_input(&offer_begin(1, 1));
        let first = manifest_entry(3, "first.txt", 1);
        let mut second = manifest_entry(5, "second.txt", 1);
        second.chunk_count = Some(1);
        send_message(&mut input, FrameType::ManifestEntry, &first).unwrap();
        send_message(&mut input, FrameType::ManifestEntry, &second).unwrap();
        let end = OfferEnd {
            transfer_id: bytes16([9; 16]),
            entry_count: 1,
            total_bytes: 1,
            manifest_digest: bytes32([0; 32]),
            offer_digest: bytes32([0; 32]),
        };
        send_message(&mut input, FrameType::OfferEnd, &end).unwrap();
        let mut stream = TestStream::new(input);
        let error = receive_files(&mut stream, dir.path()).err().unwrap();
        assert!(matches!(
            error,
            CoreError::Invalid(ref message) if message.contains("more entries")
        ));
    }

    #[test]
    fn manifest_arithmetic_rejects_overflow() {
        assert_eq!(checked_chunk_count(0).unwrap(), 0);
        assert_eq!(checked_chunk_count(CHUNK_SIZE as u64).unwrap(), 1);
        let overflow_size = (u32::MAX as u64 + 1) * CHUNK_SIZE as u64;
        assert_eq!(
            checked_chunk_count(overflow_size - CHUNK_SIZE as u64).unwrap(),
            u32::MAX
        );
        assert!(matches!(
            checked_chunk_count(overflow_size),
            Err(CoreError::Invalid(ref message)) if message.contains("chunk count")
        ));
        assert_eq!(checked_total_bytes(u64::MAX - 5, 5).unwrap(), u64::MAX);
        assert!(matches!(
            checked_total_bytes(u64::MAX, 1),
            Err(CoreError::Invalid(ref message)) if message.contains("overflow")
        ));

        let mut first = manifest_entry(3, "a.txt", u64::MAX);
        first.chunk_count = Some(0);
        let second = manifest_entry(5, "b.txt", 1);
        let offer = offer_begin(2, u64::MAX);
        let end = OfferEnd {
            transfer_id: bytes16([9; 16]),
            entry_count: 2,
            total_bytes: u64::MAX,
            manifest_digest: bytes32([0; 32]),
            offer_digest: bytes32([0; 32]),
        };
        let error = validate_offer(&offer, &[first, second], &end).err().unwrap();
        assert!(matches!(
            error,
            CoreError::Invalid(ref message) if message.contains("total bytes overflow")
        ));

        let huge_size = (u32::MAX as u64 + 1) * CHUNK_SIZE as u64;
        let huge = manifest_entry(7, "huge.bin", huge_size);
        let offer = offer_begin(1, huge_size);
        let end = OfferEnd {
            transfer_id: bytes16([9; 16]),
            entry_count: 1,
            total_bytes: huge_size,
            manifest_digest: bytes32([0; 32]),
            offer_digest: bytes32([0; 32]),
        };
        let error = validate_offer(&offer, &[huge], &end).err().unwrap();
        assert!(matches!(
            error,
            CoreError::Invalid(ref message) if message.contains("chunk count")
        ));
    }
}
