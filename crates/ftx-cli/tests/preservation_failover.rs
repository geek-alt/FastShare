//! Loopback integration tests for the preservation-policy failover seam.
//!
//! All policy preservation evidence in this file is explicitly labeled
//! SIMULATED test evidence. It is not measured Windows association/STA data.
//! No test changes routes, interfaces, DNS, VPN state or the default CLI.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ftx_cli::failover::{
    AcceptedTransfer, FailoverCoordinator, FailoverOutcome, FailoverPauseReason, FallbackEndpoint,
    FreshPreservation, ObservedInstability, PinnedPeer, PriorWriter,
};
use ftx_cli::guarded_sender::{
    run_guarded_pinned_send, GuardedSendError, GuardedSendOutcome, GuardedSendRequest,
};
use ftx_core::{
    receive_files_with_journal_policy, FileRecord, Journal, ReceiveConfig, TransferOutcome,
    TransferRecord, CHUNK_SIZE,
};
use ftx_discovery::capability::{
    CapabilityRecord, CapabilityState, CapabilityStore, Direction, EnvironmentStamp, NetworkPolicy,
    RouteCandidate, RouteClass,
};
use ftx_discovery::planner::TransferWork;
use ftx_discovery::preservation::{
    CheckOutcome, Device, DevicePreservationEvidence, InterfaceKind, LinkConfiguration,
    MobileUsageEvidence, PauseReason, PreservationBlockReason, RouteBlockReason,
    RoutePreservationEvidence, WindowsAssociationState,
};
use ftx_discovery::Transport;
use ftx_protocol::{manifest_digest, offer_digest, ManifestEntry, OfferConfig};
use ftx_transport::Identity;

const PEER_LABEL: &str = "loopback-phone";
const SIMULATED_EVIDENCE_NOTE: &str =
    "SIMULATED loopback test preservation evidence; not live Windows/STA/association data";

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn write_source(path: &Path, size: usize) {
    let mut file = File::create(path).unwrap();
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut state = 0x1234_5678u32;
    let mut remaining = size;
    while remaining > 0 {
        for byte in &mut buffer {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        let count = buffer.len().min(remaining);
        file.write_all(&buffer[..count]).unwrap();
        remaining -= count;
    }
}

fn hash_file_independent(path: &Path) -> [u8; 32] {
    // Independent final-content hash (protocol SHA-256 over the whole file),
    // not taken from TransferOutcome.
    ftx_protocol::sha256(&fs::read(path).unwrap())
}

fn env() -> EnvironmentStamp {
    EnvironmentStamp::new(
        "loopback-test-build",
        "loopback-test-adapter",
        "loopback-test-driver",
        11,
    )
}

fn link(env: &EnvironmentStamp) -> LinkConfiguration {
    LinkConfiguration::from_environment(env, "loopback-test-channel")
}

fn simulated_device_evidence(
    interface: InterfaceKind,
    sockets: &[&str],
) -> DevicePreservationEvidence {
    // Explicitly labeled simulator fixture: these checks are supplied by the
    // caller as fresh evidence; production never fabricates them.
    let _ = SIMULATED_EVIDENCE_NOTE;
    DevicePreservationEvidence::passing_with_bindings(interface, sockets)
}

fn simulated_safe_evidence(
    route: RouteClass,
    transport: Transport,
    interface: InterfaceKind,
    local_sockets: &[&str],
    peer_sockets: &[&str],
) -> RoutePreservationEvidence {
    RoutePreservationEvidence::new(
        route,
        transport,
        simulated_device_evidence(interface, local_sockets),
        simulated_device_evidence(interface, peer_sockets),
        MobileUsageEvidence::not_used(),
    )
    // Explicit Windows association evidence, never the NotChecked default.
    .with_windows_association(WindowsAssociationState::Available)
}

fn add_route_record(
    store: &mut CapabilityStore,
    env: &EnvironmentStamp,
    route: RouteClass,
    transport: Transport,
    goodput_bps: f64,
    peer: &str,
) {
    store
        .record_observation(
            CapabilityRecord::measured(
                env,
                route,
                transport,
                Direction::Send,
                CapabilityState::IndependentlyConfirmed,
                Some(peer),
                vec![0.2],
                goodput_bps,
                Some(true),
                0,
                4,
                10.0,
            )
            .unwrap(),
        )
        .unwrap();
}

fn safe_policy_input(
    env: &EnvironmentStamp,
    total_bytes: u64,
    with_tdls: bool,
    sequence: u64,
) -> FreshPreservation {
    let mut store = CapabilityStore::new(env.clone());
    add_route_record(
        &mut store,
        env,
        RouteClass::ExistingLan,
        Transport::Tcp,
        80_000_000.0,
        PEER_LABEL,
    );
    store.grant_peer_route(PEER_LABEL, RouteClass::ExistingLan);
    let mut candidates = vec![RouteCandidate::new(
        RouteClass::ExistingLan,
        Transport::Tcp,
        Direction::Send,
        CapabilityState::IndependentlyConfirmed,
    )
    .with_goodput(80_000_000.0)];
    let mut evidence = vec![simulated_safe_evidence(
        RouteClass::ExistingLan,
        Transport::Tcp,
        InterfaceKind::OriginalSta,
        &["local-lan"],
        &["peer-lan"],
    )];

    if with_tdls {
        add_route_record(
            &mut store,
            env,
            RouteClass::Tdls,
            Transport::Tcp,
            120_000_000.0,
            PEER_LABEL,
        );
        store.grant_peer_route(PEER_LABEL, RouteClass::Tdls);
        candidates.push(
            RouteCandidate::new(
                RouteClass::Tdls,
                Transport::Tcp,
                Direction::Send,
                CapabilityState::IndependentlyConfirmed,
            )
            .with_goodput(120_000_000.0),
        );
        evidence.push(simulated_safe_evidence(
            RouteClass::Tdls,
            Transport::Tcp,
            InterfaceKind::OriginalSta,
            &["local-tdls"],
            &["peer-tdls"],
        ));
    }

    FreshPreservation {
        sequence,
        link: link(env),
        work: TransferWork::fresh_copy(total_bytes),
        candidates,
        evidence,
        store,
        network_policy: NetworkPolicy::default(),
    }
}

/// Seed a valid sender journal with a verified manifest and durable progress.
fn seed_verified_sender_journal(
    path: &Path,
    source: &Path,
    durable_offset: u64,
    corrupt_manifest: bool,
) {
    let bytes = fs::read(source).unwrap();
    let sha256 = ftx_protocol::sha256(&bytes);
    let size = bytes.len() as u64;
    let name = source.file_name().unwrap().to_str().unwrap().to_string();
    let chunk_count = if size == 0 {
        0
    } else {
        size.div_ceil(CHUNK_SIZE as u64) as u32
    };
    let transfer_id = [7u8; 16];
    let file_id = [9u8; 16];
    let entry = ManifestEntry {
        file_id: file_id.to_vec().into(),
        entry_type: 0,
        relative_path: name.clone(),
        size,
        chunk_size: CHUNK_SIZE,
        chunk_count: Some(chunk_count),
        sha256: Some(sha256.to_vec().into()),
        modified_time: None,
    };
    let manifest = manifest_digest(&[entry]).unwrap();
    let manifest_bytes = if corrupt_manifest {
        vec![0u8; 32]
    } else {
        manifest.to_vec()
    };
    let offer = offer_digest(&OfferConfig {
        transfer_id: transfer_id.to_vec().into(),
        entry_count: 1,
        total_bytes: size,
        manifest_version: 1,
        root_mode: 1,
        root_name: None,
        collision_policy: 0,
        manifest_digest: manifest_bytes.clone().into(),
    })
    .unwrap();
    let journal = Journal::open(path).unwrap();
    journal
        .upsert_transfer(&TransferRecord {
            transfer_id: transfer_id.to_vec(),
            direction: "send".into(),
            state: "active".into(),
            offer_digest: offer.to_vec(),
            manifest_digest: manifest_bytes,
            root_mode: 1,
            root_name: None,
            collision_policy: 0,
            total_bytes: size,
            committed_bytes: 0,
            destination_id: None,
            destination_kind: None,
            max_file_attempts: 3,
            created_at: 1,
            updated_at: 1,
        })
        .unwrap();
    journal
        .upsert_file(&FileRecord::new_manifest(
            &transfer_id,
            &file_id,
            &name,
            0,
            size,
            &sha256,
            CHUNK_SIZE,
            chunk_count,
            Some(source.to_string_lossy().to_string()),
            None,
        ))
        .unwrap();
    journal
        .update_file_progress(&transfer_id, &file_id, 0, durable_offset, "receiving", None)
        .unwrap();
}

struct SlowRead<S> {
    inner: S,
    delay_per_bytes: u64,
    delay: Duration,
}

impl<S> SlowRead<S> {
    fn new(inner: S, delay: Duration, delay_per_bytes: u64) -> Self {
        Self {
            inner,
            delay_per_bytes,
            delay,
        }
    }
}

impl<S: Read> Read for SlowRead<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        if read > 0 {
            let nanos = self.delay.as_nanos() * read as u128 / self.delay_per_bytes as u128;
            if nanos > 0 {
                thread::sleep(Duration::from_nanos(nanos as u64));
            }
        }
        Ok(read)
    }
}

impl<S: Write> Write for SlowRead<S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct LoopbackPriorWriter {
    events: Arc<Mutex<Vec<&'static str>>>,
    connection: Arc<Mutex<Option<TcpStream>>>,
    sender: Option<JoinHandle<Result<GuardedSendOutcome, GuardedSendError>>>,
    receiver: Option<JoinHandle<Result<TransferOutcome, String>>>,
}

impl PriorWriter for LoopbackPriorWriter {
    fn close_and_confirm(&mut self) -> Result<bool, String> {
        if let Some(handle) = self.connection.lock().unwrap().take() {
            let _ = handle.shutdown(Shutdown::Both);
        }
        if let Some(sender) = self.sender.take() {
            let outcome = sender
                .join()
                .map_err(|_| "prior sender panicked".to_string())?;
            if outcome.is_ok() {
                return Err("prior sender completed before interruption".into());
            }
        }
        if let Some(receiver) = self.receiver.take() {
            let outcome = receiver
                .join()
                .map_err(|_| "prior receiver panicked".to_string())?;
            if outcome.is_ok() {
                return Err("prior receiver completed before interruption".into());
            }
        }
        self.events.lock().unwrap().push("prior_closed");
        Ok(true)
    }
}

struct CountingWriter {
    calls: Arc<AtomicUsize>,
}

impl PriorWriter for CountingWriter {
    fn close_and_confirm(&mut self) -> Result<bool, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }
}

fn test_receive_config() -> ReceiveConfig {
    ReceiveConfig {
        checkpoint_bytes: 4 * 1024 * 1024,
        ..Default::default()
    }
}

fn sender_progress(journal_path: &Path) -> Option<(u64, u64)> {
    let journal = Journal::open(journal_path).ok()?;
    let transfer = journal.latest_transfer("send").ok()??;
    let files = journal.list_files(&transfer.transfer_id).ok()?;
    let progress: u64 = files
        .iter()
        .map(|file| {
            if file.status == "skipped" {
                0
            } else if file.committed {
                file.expected_size
            } else {
                file.durable_offset
            }
        })
        .sum();
    Some((progress, transfer.total_bytes))
}

#[test]
fn interrupted_pinned_loopback_session_falls_back_to_same_identity_lan_and_resumes_without_duplicate(
) {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let total = 16 * 1024 * 1024usize;
    write_source(&source, total);
    let expected_hash = hash_file_independent(&source);
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity_dir = dir.path().join("recv-id");
    let send_identity_dir = dir.path().join("send-id");
    let recv_identity = Identity::load_or_generate(&recv_identity_dir).unwrap();
    let send_identity = Identity::load_or_generate(&send_identity_dir).unwrap();
    let recv_pin = recv_identity.fingerprint();
    let send_pin = send_identity.fingerprint();
    let peer = PinnedPeer::new(PEER_LABEL, recv_pin).unwrap();
    let peer_for_accepted = peer.clone();
    let peer_for_fallback = peer.clone();

    let send_journal = dir.path().join("sender.sqlite");
    let recv_journal = dir.path().join("receiver.sqlite");

    // Endpoint A: original guarded pinned TLS session, intentionally throttled
    // so we can observe real durable progress and interrupt mid-transfer.
    let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let connection_slot: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
    let receiver_a = {
        let out = out.clone();
        let recv_journal = recv_journal.clone();
        let recv_identity = recv_identity.clone();
        let slot = Arc::clone(&connection_slot);
        thread::spawn(move || -> Result<TransferOutcome, String> {
            let (stream, _) = listener_a.accept().map_err(|error| error.to_string())?;
            *slot.lock().unwrap() = Some(stream.try_clone().map_err(|error| error.to_string())?);
            let tls = ftx_transport::accept(stream, recv_identity, send_pin)
                .map_err(|error| error.to_string())?;
            let mut slow = SlowRead::new(tls, Duration::from_millis(1), 32 * 1024);
            let journal = Journal::open(&recv_journal).map_err(|error| error.to_string())?;
            receive_files_with_journal_policy(&mut slow, &out, &journal, &test_receive_config())
                .map_err(|error| error.to_string())
        })
    };

    let sender_a = {
        let source = source.clone();
        let send_journal = send_journal.clone();
        let send_identity_dir = send_identity_dir.clone();
        thread::spawn(move || {
            run_guarded_pinned_send(&GuardedSendRequest {
                required_local_ip: ip("127.0.0.1"),
                peer_pin: recv_pin,
                local_identity_dir: send_identity_dir,
                candidates: vec![addr_a],
                files: vec![source],
                journal_path: send_journal,
                resume: false,
                timeout: Duration::from_secs(10),
                bind: None,
            })
        })
    };

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut saw_durable_progress = false;
    while Instant::now() < deadline {
        if let Some((progress, total_bytes)) = sender_progress(&send_journal) {
            if progress >= CHUNK_SIZE as u64 && progress < total_bytes {
                saw_durable_progress = true;
                break;
            }
            if progress >= total_bytes {
                panic!("pinned session completed before it could be interrupted");
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        saw_durable_progress,
        "did not observe verified durable progress before interrupt"
    );

    // Endpoint B: different address, same pinned receiver identity. The
    // fallback must not connect until the prior writer is closed.
    let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let b_accepts = Arc::new(AtomicUsize::new(0));
    let receiver_b = {
        let out = out.clone();
        let recv_journal = recv_journal.clone();
        let recv_identity = recv_identity.clone();
        let events = Arc::clone(&events);
        let b_accepts = Arc::clone(&b_accepts);
        thread::spawn(move || -> Result<TransferOutcome, String> {
            let (stream, _) = listener_b.accept().map_err(|error| error.to_string())?;
            b_accepts.fetch_add(1, Ordering::SeqCst);
            events.lock().unwrap().push("fallback_accepted");
            let mut tls = ftx_transport::accept(stream, recv_identity, send_pin)
                .map_err(|error| error.to_string())?;
            let journal = Journal::open(&recv_journal).map_err(|error| error.to_string())?;
            receive_files_with_journal_policy(&mut tls, &out, &journal, &test_receive_config())
                .map_err(|error| error.to_string())
        })
    };

    let environment = env();
    let fresh = safe_policy_input(&environment, total as u64, true, 2);
    assert_eq!(
        fresh.evidence[0].windows_association,
        WindowsAssociationState::Available
    );
    assert_eq!(
        fresh.evidence[1].windows_association,
        WindowsAssociationState::Available
    );
    let default_evidence = RoutePreservationEvidence::new(
        RouteClass::Tdls,
        Transport::Tcp,
        simulated_device_evidence(InterfaceKind::OriginalSta, &["local-default"]),
        simulated_device_evidence(InterfaceKind::OriginalSta, &["peer-default"]),
        MobileUsageEvidence::not_used(),
    );
    assert_eq!(
        default_evidence.windows_association,
        WindowsAssociationState::NotChecked,
        "the production evidence constructor defaults to NotChecked"
    );

    let accepted = AcceptedTransfer::new(peer_for_accepted, &send_journal, vec![source.clone()]);
    let fallback = FallbackEndpoint::new(peer_for_fallback, vec![addr_b], &send_identity_dir);
    let mut coordinator = FailoverCoordinator::new(peer.clone(), ip("127.0.0.1")).unwrap();
    let mut prior_writer = LoopbackPriorWriter {
        events: Arc::clone(&events),
        connection: Arc::clone(&connection_slot),
        sender: Some(sender_a),
        receiver: Some(receiver_a),
    };
    let instability = ObservedInstability::new(1, Some(RouteClass::Tdls));

    let outcome = coordinator.attempt_failover(
        &instability,
        &fresh,
        &accepted,
        &fallback,
        &mut prior_writer,
    );

    let FailoverOutcome::Resumed {
        verified,
        outcome: sent,
        endpoint,
        local_addr,
    } = outcome
    else {
        panic!("expected guarded loopback fallback, got {outcome:?}");
    };
    assert!(verified.verified_durable_bytes >= CHUNK_SIZE as u64);
    assert!(verified.verified_durable_bytes < verified.total_bytes);
    assert_eq!(verified.total_bytes, total as u64);
    assert_eq!(endpoint, addr_b);
    assert_eq!(local_addr.ip(), ip("127.0.0.1"));
    assert_eq!(sent.committed_bytes, total as u64);
    assert_eq!(sent.files.len(), 1);

    let receiver_b_outcome = receiver_b
        .join()
        .unwrap()
        .expect("fallback receiver failed");
    assert_eq!(receiver_b_outcome.committed_bytes, total as u64);
    assert_eq!(b_accepts.load(Ordering::SeqCst), 1);

    {
        let events = events.lock().unwrap();
        let prior = events
            .iter()
            .position(|event| *event == "prior_closed")
            .unwrap();
        let fallback = events
            .iter()
            .position(|event| *event == "fallback_accepted")
            .unwrap();
        assert!(
            prior < fallback,
            "prior writer must be confirmed closed before fallback connects: {events:?}"
        );
    }

    // Independent final hash and no duplicate output file.
    let destination = out.join("source.bin");
    assert_eq!(hash_file_independent(&destination), expected_hash);
    let mut names: Vec<String> = fs::read_dir(&out)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["source.bin".to_string()]);
    assert!(!out.join("source (1).bin").exists());
}

#[test]
fn unsafe_evidence_and_unconfirmed_tdls_pause_without_closing_writer_or_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let size = (CHUNK_SIZE as usize) + 100;
    write_source(&source, size);
    let journal_path = dir.path().join("sender.sqlite");
    seed_verified_sender_journal(&journal_path, &source, CHUNK_SIZE as u64, false);

    let pin = [0x42u8; 32];
    let peer = PinnedPeer::new(PEER_LABEL, pin).unwrap();
    let accepted = AcceptedTransfer::new(peer.clone(), &journal_path, vec![source.clone()]);
    assert!(accepted.verify().is_ok());
    let fallback = FallbackEndpoint::new(
        peer.clone(),
        vec!["127.0.0.1:9".parse().unwrap()],
        dir.path().join("send-id"),
    );
    let mut coordinator = FailoverCoordinator::new(peer, ip("127.0.0.1")).unwrap();
    let close_calls = Arc::new(AtomicUsize::new(0));
    let mut writer = CountingWriter {
        calls: Arc::clone(&close_calls),
    };
    let environment = env();
    let instability = ObservedInstability::new(1, Some(RouteClass::Tdls));

    // Freshness: evidence captured at the same sequence as the instability is stale.
    let stale = safe_policy_input(&environment, size as u64, true, 1);
    let outcome =
        coordinator.attempt_failover(&instability, &stale, &accepted, &fallback, &mut writer);
    assert_eq!(
        outcome.pause_reason(),
        Some(&FailoverPauseReason::StalePreservationEvidence {
            supplied: 1,
            instability: 1,
        })
    );
    assert_eq!(close_calls.load(Ordering::SeqCst), 0);

    // Unsafe ExistingLan evidence (failed internet default-route check) is
    // denied even though verified TDLS evidence is present: after instability
    // TDLS is not a safe LAN fallback.
    let mut unsafe_preservation = safe_policy_input(&environment, size as u64, true, 2);
    unsafe_preservation.evidence[0]
        .local
        .internet_default_route_preserved = CheckOutcome::Fail;
    let outcome = coordinator.attempt_failover(
        &instability,
        &unsafe_preservation,
        &accepted,
        &fallback,
        &mut writer,
    );
    let FailoverOutcome::Paused { reason } = outcome else {
        panic!("unsafe evidence unexpectedly allowed: {outcome:?}");
    };
    assert!(
        matches!(
            &reason,
            FailoverPauseReason::PreservationPolicyPaused {
                reason: PauseReason::InstabilityNoSafeLanFallback {
                    active_route: Some(RouteClass::Tdls)
                },
                blocked,
            } if blocked.iter().any(|route| {
                route.route == RouteClass::ExistingLan
                    && route.reasons.iter().any(|reason| matches!(
                        reason,
                        RouteBlockReason::Preservation(
                            PreservationBlockReason::InternetDefaultRouteNotPreserved {
                                device: Device::Local
                            }
                        )
                    ))
            })
        ),
        "unexpected denial reason: {reason:?}"
    );
    assert_eq!(close_calls.load(Ordering::SeqCst), 0);

    // Reusing consumed evidence is denied before another evaluation.
    let outcome = coordinator.attempt_failover(
        &instability,
        &unsafe_preservation,
        &accepted,
        &fallback,
        &mut writer,
    );
    assert_eq!(
        outcome.pause_reason(),
        Some(&FailoverPauseReason::ReusedPreservationEvidence {
            supplied: 2,
            last_used: 2,
        })
    );
    assert_eq!(close_calls.load(Ordering::SeqCst), 0);

    // TDLS alone with the evidence constructor's default NotChecked association
    // state fails closed. Even a fully passing TDLS record would not be a
    // stability fallback after instability (checked above).
    let mut tdls_only = safe_policy_input(&environment, size as u64, true, 3);
    tdls_only.candidates = vec![tdls_only.candidates.pop().unwrap()];
    tdls_only.evidence = vec![tdls_only
        .evidence
        .pop()
        .unwrap()
        .with_windows_association(WindowsAssociationState::NotChecked)];
    let outcome =
        coordinator.attempt_failover(&instability, &tdls_only, &accepted, &fallback, &mut writer);
    let FailoverOutcome::Paused { reason } = outcome else {
        panic!("NotChecked TDLS evidence unexpectedly allowed: {outcome:?}");
    };
    assert!(
        matches!(
            &reason,
            FailoverPauseReason::PreservationPolicyPaused { blocked, .. }
                if blocked.iter().any(|route| {
                    route.route == RouteClass::Tdls
                        && route.reasons.iter().any(|reason| matches!(
                            reason,
                            RouteBlockReason::Preservation(
                                PreservationBlockReason::WindowsAssociationUnavailable {
                                    state: WindowsAssociationState::NotChecked
                                }
                            )
                        ))
                })
        ),
        "expected Windows association denial, got {reason:?}"
    );
    assert_eq!(close_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn pin_mismatch_pauses_and_halts_without_retry() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let size = (CHUNK_SIZE as usize) + 100;
    write_source(&source, size);
    let journal_path = dir.path().join("sender.sqlite");
    seed_verified_sender_journal(&journal_path, &source, CHUNK_SIZE as u64, false);

    let recv_identity_dir = dir.path().join("recv-id");
    let wrong_identity_dir = dir.path().join("wrong-id");
    let send_identity_dir = dir.path().join("send-id");
    let recv_identity = Identity::load_or_generate(&recv_identity_dir).unwrap();
    let wrong_identity = Identity::load_or_generate(&wrong_identity_dir).unwrap();
    let send_identity = Identity::load_or_generate(&send_identity_dir).unwrap();
    let peer = PinnedPeer::new(PEER_LABEL, recv_identity.fingerprint()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let send_pin = send_identity.fingerprint();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let _ = ftx_transport::accept(stream, wrong_identity, send_pin);
    });

    let accepted = AcceptedTransfer::new(peer.clone(), &journal_path, vec![source.clone()]);
    let fallback = FallbackEndpoint::new(peer.clone(), vec![addr], &send_identity_dir);
    let mut coordinator = FailoverCoordinator::new(peer, ip("127.0.0.1")).unwrap();
    let environment = env();
    let accepted_count = Arc::new(AtomicUsize::new(0));
    let mut writer = CountingWriter {
        calls: Arc::clone(&accepted_count),
    };
    let instability = ObservedInstability::new(1, Some(RouteClass::Tdls));
    let mut fresh = safe_policy_input(&environment, size as u64, true, 2);

    let outcome =
        coordinator.attempt_failover(&instability, &fresh, &accepted, &fallback, &mut writer);
    let FailoverOutcome::Paused { reason } = outcome else {
        panic!("pin mismatch unexpectedly resumed: {outcome:?}");
    };
    assert!(
        matches!(reason, FailoverPauseReason::PinRejected(_)),
        "expected terminal pin rejection, got {reason:?}"
    );
    assert!(reason.is_terminal_no_retry());
    assert!(coordinator.is_halted());
    assert_eq!(accepted_count.load(Ordering::SeqCst), 1);
    server.join().unwrap();

    // Even with fresh evidence, this pinned session must not retry or close a
    // new prior writer after a pin failure.
    fresh.sequence = 3;
    let outcome =
        coordinator.attempt_failover(&instability, &fresh, &accepted, &fallback, &mut writer);
    assert_eq!(
        outcome.pause_reason(),
        Some(&FailoverPauseReason::RetryBlockedAfterTerminalFailure)
    );
    assert_eq!(accepted_count.load(Ordering::SeqCst), 1);
}

#[test]
fn actual_os_route_check_overrides_simulated_safe_evidence_and_halts_on_source_change() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let size = (CHUNK_SIZE as usize) + 100;
    write_source(&source, size);
    let journal_path = dir.path().join("sender.sqlite");
    seed_verified_sender_journal(&journal_path, &source, CHUNK_SIZE as u64, false);

    let peer = PinnedPeer::new(PEER_LABEL, [0x31u8; 32]).unwrap();
    let accepted = AcceptedTransfer::new(peer.clone(), &journal_path, vec![source.clone()]);
    let fallback = FallbackEndpoint::new(
        peer.clone(),
        vec!["127.0.0.1:9".parse().unwrap()],
        dir.path().join("send-id"),
    );
    // Policy evidence says ExistingLan is safe, but the actual OS route to the
    // fallback peer selects 127.0.0.1, not this required local IP.
    let mut coordinator = FailoverCoordinator::new(peer, ip("127.0.0.2")).unwrap();
    let close_calls = Arc::new(AtomicUsize::new(0));
    let mut writer = CountingWriter {
        calls: Arc::clone(&close_calls),
    };
    let environment = env();
    let instability = ObservedInstability::new(1, Some(RouteClass::Tdls));
    let mut fresh = safe_policy_input(&environment, size as u64, true, 2);

    let outcome =
        coordinator.attempt_failover(&instability, &fresh, &accepted, &fallback, &mut writer);
    let FailoverOutcome::Paused { reason } = outcome else {
        panic!("route mismatch unexpectedly resumed: {outcome:?}");
    };
    assert!(
        matches!(reason, FailoverPauseReason::RouteSourceChanged(_)),
        "expected actual-route source-change pause, got {reason:?}"
    );
    assert!(reason.is_terminal_no_retry());
    assert!(coordinator.is_halted());
    assert_eq!(close_calls.load(Ordering::SeqCst), 1);

    fresh.sequence = 3;
    let outcome =
        coordinator.attempt_failover(&instability, &fresh, &accepted, &fallback, &mut writer);
    assert_eq!(
        outcome.pause_reason(),
        Some(&FailoverPauseReason::RetryBlockedAfterTerminalFailure)
    );
    assert_eq!(close_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn different_peer_identity_is_denied_before_writer_close_or_connect() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let size = (CHUNK_SIZE as usize) + 100;
    write_source(&source, size);
    let journal_path = dir.path().join("sender.sqlite");
    seed_verified_sender_journal(&journal_path, &source, CHUNK_SIZE as u64, false);

    let peer = PinnedPeer::new(PEER_LABEL, [0x55u8; 32]).unwrap();
    let other_peer = PinnedPeer::new(PEER_LABEL, [0x66u8; 32]).unwrap();
    let accepted = AcceptedTransfer::new(peer.clone(), &journal_path, vec![source.clone()]);
    let fallback = FallbackEndpoint::new(
        other_peer,
        vec!["127.0.0.1:9".parse().unwrap()],
        dir.path().join("send-id"),
    );
    let mut coordinator = FailoverCoordinator::new(peer, ip("127.0.0.1")).unwrap();
    let close_calls = Arc::new(AtomicUsize::new(0));
    let mut writer = CountingWriter {
        calls: Arc::clone(&close_calls),
    };
    let environment = env();
    let instability = ObservedInstability::new(1, Some(RouteClass::Tdls));
    let fresh = safe_policy_input(&environment, size as u64, true, 2);

    let outcome =
        coordinator.attempt_failover(&instability, &fresh, &accepted, &fallback, &mut writer);
    assert_eq!(
        outcome.pause_reason(),
        Some(&FailoverPauseReason::PeerIdentityMismatch)
    );
    assert_eq!(close_calls.load(Ordering::SeqCst), 0);
    assert!(coordinator.is_halted());
}

#[test]
fn changed_source_and_bad_journal_pause_without_retry() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let size = (CHUNK_SIZE as usize) + 100;
    write_source(&source, size);
    let journal_path = dir.path().join("sender.sqlite");
    seed_verified_sender_journal(&journal_path, &source, CHUNK_SIZE as u64, false);

    let pin = [0x24u8; 32];
    let peer = PinnedPeer::new(PEER_LABEL, pin).unwrap();
    let accepted = AcceptedTransfer::new(peer.clone(), &journal_path, vec![source.clone()]);
    assert!(accepted.verify().is_ok());

    // Corrupt manifest digest is denied separately from changed source.
    let corrupt_path = dir.path().join("corrupt.sqlite");
    seed_verified_sender_journal(&corrupt_path, &source, CHUNK_SIZE as u64, true);
    let corrupt = AcceptedTransfer::new(peer.clone(), &corrupt_path, vec![source.clone()]);
    assert!(matches!(
        corrupt.verify(),
        Err(FailoverPauseReason::VerifiedManifestMismatch(_))
    ));

    // Durable progress beyond the manifest size is not verified progress.
    let bad_progress_path = dir.path().join("bad-progress.sqlite");
    seed_verified_sender_journal(&bad_progress_path, &source, size as u64 + 1, false);
    let bad_progress =
        AcceptedTransfer::new(peer.clone(), &bad_progress_path, vec![source.clone()]);
    assert!(matches!(
        bad_progress.verify(),
        Err(FailoverPauseReason::NoVerifiedDurableProgress)
    ));

    // Change the source content after the accepted transfer was journaled.
    {
        let mut file = fs::OpenOptions::new().write(true).open(&source).unwrap();
        file.write_all(&[0xFFu8; 16]).unwrap();
    }

    let fallback = FallbackEndpoint::new(
        peer.clone(),
        vec!["127.0.0.1:9".parse().unwrap()],
        dir.path().join("send-id"),
    );
    let mut coordinator = FailoverCoordinator::new(peer, ip("127.0.0.1")).unwrap();
    let close_calls = Arc::new(AtomicUsize::new(0));
    let mut writer = CountingWriter {
        calls: Arc::clone(&close_calls),
    };
    let environment = env();
    let instability = ObservedInstability::new(1, Some(RouteClass::Tdls));
    let mut fresh = safe_policy_input(&environment, size as u64, true, 2);

    let outcome =
        coordinator.attempt_failover(&instability, &fresh, &accepted, &fallback, &mut writer);
    let FailoverOutcome::Paused { reason } = outcome else {
        panic!("changed source unexpectedly resumed: {outcome:?}");
    };
    assert!(
        matches!(reason, FailoverPauseReason::SourceChanged(_)),
        "expected changed-source pause, got {reason:?}"
    );
    assert!(reason.is_terminal_no_retry());
    assert!(coordinator.is_halted());
    assert_eq!(close_calls.load(Ordering::SeqCst), 1);

    fresh.sequence = 3;
    let outcome =
        coordinator.attempt_failover(&instability, &fresh, &accepted, &fallback, &mut writer);
    assert_eq!(
        outcome.pause_reason(),
        Some(&FailoverPauseReason::RetryBlockedAfterTerminalFailure)
    );
    assert_eq!(close_calls.load(Ordering::SeqCst), 1);
}
