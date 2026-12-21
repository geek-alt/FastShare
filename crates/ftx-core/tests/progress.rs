//! Scoped thread-local transfer progress observer.

use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use ftx_core::{
    receive_files, receive_files_with_journal, receive_files_with_policy, send_files,
    send_files_with_journal, with_offer_consent, with_preparation, with_progress, Journal,
    ReceiveConfig, SendConfig, StreamingSha256, CHUNK_SIZE, STATE_FORMAT_V1,
};
use ftx_protocol::*;
use ftx_storage::{FileRecord, TransferRecord};

type Log = Arc<Mutex<Vec<(u64, u64)>>>;
type ConsentLog = Arc<Mutex<Vec<(String, u64, u64)>>>;

fn consent_log_new() -> ConsentLog {
    Arc::new(Mutex::new(Vec::new()))
}

fn log_new() -> Log {
    Arc::new(Mutex::new(Vec::new()))
}

fn log_snapshot(log: &Log) -> Vec<(u64, u64)> {
    log.lock().unwrap().clone()
}

fn write_pattern(path: &std::path::Path, size: usize) {
    let mut content = vec![0u8; size];
    let mut state = 0x1234_5678u32;
    for byte in content.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    fs::write(path, content).unwrap();
}

fn assert_monotonic(log: &[(u64, u64)], total: u64, label: &str) {
    assert!(!log.is_empty(), "{label}: no progress observed");
    let mut previous = 0u64;
    for &(done, seen_total) in log {
        assert_eq!(seen_total, total, "{label}: total changed");
        assert!(done <= total, "{label}: done {done} exceeds total {total}");
        assert!(
            done >= previous,
            "{label}: progress went backwards from {previous} to {done}"
        );
        previous = done;
    }
}

fn assert_completed(log: &[(u64, u64)], total: u64, label: &str) {
    assert_monotonic(log, total, label);
    assert_eq!(log[0], (0, total), "{label}: first event must start at zero");
    assert_eq!(
        *log.last().unwrap(),
        (total, total),
        "{label}: last event must be complete"
    );
}

fn run_sender_transfer_on_current_thread() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("scope.bin");
    write_pattern(&source, 2 * 1024 * 1024 + 17);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        receive_files(&mut stream, &destination).unwrap();
    });
    let mut stream = TcpStream::connect(address).unwrap();
    send_files(&mut stream, &[source], &SendConfig::default()).unwrap();
    receiver.join().unwrap();
}

#[test]
fn sender_and_receiver_report_monotonic_progress() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let chunk = CHUNK_SIZE as usize;
    let small = 4096usize;
    let large = chunk + 123;
    let first = source_dir.path().join("small.bin");
    let second = source_dir.path().join("large.bin");
    write_pattern(&first, small);
    write_pattern(&second, large);
    let paths = vec![first, second];
    let total = (small + large) as u64;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_log = log_new();
    let receiver_log_thread = Arc::clone(&receiver_log);
    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        with_progress(
            move |done, total| receiver_log_thread.lock().unwrap().push((done, total)),
            || receive_files(&mut stream, &destination),
        )
        .unwrap();
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let sender_log = log_new();
    let sender_log_thread = Arc::clone(&sender_log);
    with_progress(
        move |done, total| sender_log_thread.lock().unwrap().push((done, total)),
        || send_files(&mut stream, &paths, &SendConfig::default()),
    )
    .unwrap();
    receiver.join().unwrap();

    let sender = log_snapshot(&sender_log);
    let receiver = log_snapshot(&receiver_log);
    assert_completed(&sender, total, "sender");
    assert_completed(&receiver, total, "receiver");
    // Chunk-level progress is visible between the first and final events.
    assert!(sender.len() >= 4, "sender: only {:?}", sender);
    assert!(receiver.len() >= 4, "receiver: only {:?}", receiver);
    assert!(sender.contains(&(small as u64, total)));
    assert!(receiver.contains(&(small as u64, total)));
}

#[test]
fn zero_byte_transfer_reports_zero_total() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("empty.bin");
    fs::write(&source, b"").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_log = log_new();
    let receiver_log_thread = Arc::clone(&receiver_log);
    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        with_progress(
            move |done, total| receiver_log_thread.lock().unwrap().push((done, total)),
            || receive_files(&mut stream, &destination),
        )
        .unwrap();
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let sender_log = log_new();
    let sender_log_thread = Arc::clone(&sender_log);
    with_progress(
        move |done, total| sender_log_thread.lock().unwrap().push((done, total)),
        || send_files(&mut stream, &[source], &SendConfig::default()),
    )
    .unwrap();
    receiver.join().unwrap();

    for (label, log) in [("sender", &sender_log), ("receiver", &receiver_log)] {
        let events = log_snapshot(log);
        assert_completed(&events, 0, label);
        assert!(events.iter().all(|&event| event == (0, 0)));
    }
}

#[test]
fn invalid_input_and_skipped_file_never_fake_completion() {
    // Invalid input fails before a transfer exists, so nothing is reported.
    let invalid_log = log_new();
    let invalid_log_thread = Arc::clone(&invalid_log);
    let empty: [PathBuf; 0] = [];
    let result = with_progress(
        move |done, total| invalid_log_thread.lock().unwrap().push((done, total)),
        || {
            // Use an in-memory stream so no peer is needed.
            let mut cursor = std::io::Cursor::new(Vec::new());
            send_files(&mut cursor, &empty, &SendConfig::default())
        },
    );
    assert!(result.is_err());
    assert!(log_snapshot(&invalid_log).is_empty());

    // A skipped file is not processed bytes: progress must stay below total.
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("skip.bin");
    write_pattern(&source, 5000);
    fs::write(destination_dir.path().join("skip.bin"), b"existing").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_log = log_new();
    let receiver_log_thread = Arc::clone(&receiver_log);
    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        with_progress(
            move |done, total| receiver_log_thread.lock().unwrap().push((done, total)),
            || {
                receive_files_with_policy(
                    &mut stream,
                    &destination,
                    &ReceiveConfig {
                        collision_policy: 1,
                        ..Default::default()
                    },
                )
            },
        )
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let sender_log = log_new();
    let sender_log_thread = Arc::clone(&sender_log);
    let sent = with_progress(
        move |done, total| sender_log_thread.lock().unwrap().push((done, total)),
        || send_files(&mut stream, &[source], &SendConfig::default()),
    )
    .unwrap();
    assert!(sent.files[0].skipped);
    let received = receiver.join().unwrap().unwrap();
    assert!(received.files[0].skipped);

    let total = 5000u64;
    for (label, log) in [("sender", &sender_log), ("receiver", &receiver_log)] {
        let events = log_snapshot(log);
        assert_monotonic(&events, total, label);
        assert_eq!(events[0], (0, total));
        assert!(
            events.iter().all(|&(done, _)| done < total),
            "{label}: skipped transfer reported completion: {events:?}"
        );
    }
}

#[test]
fn progress_scope_is_thread_local_and_restores_on_panic() {
    let outer = log_new();
    let inner = log_new();
    let panicking = log_new();
    let isolated = log_new();
    let outer_for_callback = Arc::clone(&outer);
    let inner_for_scope = Arc::clone(&inner);
    let panicking_for_scope = Arc::clone(&panicking);
    let isolated_for_thread = Arc::clone(&isolated);

    with_progress(
        move |done, total| outer_for_callback.lock().unwrap().push((done, total)),
        || {
            // Nested scope temporarily replaces the outer observer.
            with_progress(
                move |done, total| inner_for_scope.lock().unwrap().push((done, total)),
                run_sender_transfer_on_current_thread,
            );
            let inner_events = log_snapshot(&inner);
            assert!(inner_events.len() > 1);
            assert_eq!(
                inner_events.last().copied().map(|(done, total)| done == total),
                Some(true)
            );

            // Another thread never sees the observer installed on this thread.
            let outer_before = log_snapshot(&outer);
            let isolated_thread = thread::spawn(move || {
                with_progress(
                    move |done, total| isolated_for_thread.lock().unwrap().push((done, total)),
                    || {},
                );
                run_sender_transfer_on_current_thread();
            });
            isolated_thread.join().unwrap();
            assert!(log_snapshot(&isolated).is_empty());
            assert_eq!(log_snapshot(&outer).len(), outer_before.len());

            // A panicking scope still restores the outer observer.
            let outer_before_panicking = log_snapshot(&outer).len();
            let panicking_guard = AssertUnwindSafe(|| {
                with_progress(
                    move |done, total| panicking_for_scope.lock().unwrap().push((done, total)),
                    || {
                        run_sender_transfer_on_current_thread();
                        panic!("intentional panic inside progress scope");
                    },
                );
            });
            assert!(std::panic::catch_unwind(panicking_guard).is_err());
            let panicking_events = log_snapshot(&panicking);
            assert!(panicking_events.len() > 1);
            assert_eq!(log_snapshot(&outer).len(), outer_before_panicking);

            // Outer observer is active again after the panic unwound.
            run_sender_transfer_on_current_thread();
            assert!(log_snapshot(&outer).len() > outer_before_panicking);
            assert_eq!(log_snapshot(&panicking).len(), panicking_events.len());
        },
    );

    let outer_events = log_snapshot(&outer);
    assert!(outer_events.len() >= 2);
}

#[test]
fn preparation_reports_hashing_progress_without_progress_crosstalk() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("prepare.bin");
    let size = 2 * CHUNK_SIZE as usize + 4099;
    write_pattern(&source, size);
    let total = size as u64;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_log = log_new();
    let receiver_log_thread = Arc::clone(&receiver_log);
    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        with_progress(
            move |done, total| receiver_log_thread.lock().unwrap().push((done, total)),
            || receive_files(&mut stream, &destination),
        )
        .unwrap();
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let preparation_log = log_new();
    let preparation_log_thread = Arc::clone(&preparation_log);
    let progress_log = log_new();
    let progress_log_thread = Arc::clone(&progress_log);
    with_preparation(
        move |done, total| preparation_log_thread.lock().unwrap().push((done, total)),
        || {
            with_progress(
                move |done, total| progress_log_thread.lock().unwrap().push((done, total)),
                || send_files(&mut stream, &[source], &SendConfig::default()),
            )
        },
    )
    .unwrap();
    receiver.join().unwrap();

    let preparation = log_snapshot(&preparation_log);
    assert_monotonic(&preparation, total, "preparation");
    assert_eq!(preparation[0], (0, total), "preparation must start at zero");
    assert_eq!(
        *preparation.last().unwrap(),
        (total, total),
        "preparation must end at total"
    );
    assert!(
        preparation.len() > 2 && preparation.iter().any(|&(done, _)| done > 0 && done < total),
        "expected intermediate hashing progress: {:?}",
        preparation.len()
    );
    // The transfer progress observer only sees transfer bytes, not preparation.
    let progress = log_snapshot(&progress_log);
    assert_completed(&progress, total, "sender progress");
    let receiver = log_snapshot(&receiver_log);
    assert_completed(&receiver, total, "receiver progress");
}

#[test]
fn preparation_handles_zero_and_invalid_sources() {
    let source_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("empty.bin");
    fs::write(&source, b"").unwrap();
    let empty_log = log_new();
    let empty_log_thread = Arc::clone(&empty_log);
    let mut cursor = std::io::Cursor::new(Vec::new());
    let result = with_preparation(
        move |done, total| empty_log_thread.lock().unwrap().push((done, total)),
        || send_files(&mut cursor, &[source], &SendConfig::default()),
    );
    assert!(result.is_err(), "in-memory stream cannot complete a transfer");
    let events = log_snapshot(&empty_log);
    assert!(!events.is_empty());
    assert!(events.iter().all(|&event| event == (0, 0)));

    // Missing source fails before a total exists; no completion is reported.
    let missing_log = log_new();
    let missing_log_thread = Arc::clone(&missing_log);
    let mut cursor = std::io::Cursor::new(Vec::new());
    let missing = source_dir.path().join("does-not-exist.bin");
    let result = with_preparation(
        move |done, total| missing_log_thread.lock().unwrap().push((done, total)),
        || send_files(&mut cursor, &[missing], &SendConfig::default()),
    );
    assert!(result.is_err());
    assert!(log_snapshot(&missing_log).is_empty());
}

#[test]
fn preparation_scope_is_thread_local_and_restores_on_panic() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("prep-scope.bin");
    write_pattern(&source, 1024 * 1024 + 7);

    // Helper closure is not reusable after move, so run explicit transfers.
    let outer = log_new();
    let inner = log_new();
    let panicking = log_new();
    let outer_cb = Arc::clone(&outer);
    let inner_cb = Arc::clone(&inner);
    let panicking_cb = Arc::clone(&panicking);

    let run_sender = |source: PathBuf| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let destination = destination_dir.path().to_path_buf();
        let receiver = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            receive_files(&mut stream, &destination).unwrap();
        });
        let mut stream = TcpStream::connect(address).unwrap();
        send_files(&mut stream, &[source], &SendConfig::default()).unwrap();
        receiver.join().unwrap();
    };

    with_preparation(
        move |done, total| outer_cb.lock().unwrap().push((done, total)),
        || {
            let inner_source = source.clone();
            with_preparation(
                move |done, total| inner_cb.lock().unwrap().push((done, total)),
                || run_sender(inner_source),
            );
            let inner_events = log_snapshot(&inner);
            assert!(!inner_events.is_empty());
            assert_eq!(
                inner_events.last().copied().map(|(done, total)| done == total),
                Some(true)
            );
            assert!(log_snapshot(&outer).is_empty());

            let panic_source = source.clone();
            let panicking_guard = AssertUnwindSafe(|| {
                with_preparation(
                    move |done, total| panicking_cb.lock().unwrap().push((done, total)),
                    || {
                        run_sender(panic_source);
                        panic!("intentional preparation panic");
                    },
                );
            });
            assert!(std::panic::catch_unwind(panicking_guard).is_err());
            let panicking_events = log_snapshot(&panicking);
            assert!(!panicking_events.is_empty());
            assert!(log_snapshot(&outer).is_empty());

            // Outer preparation observer is restored after unwinding.
            run_sender(source.clone());
            assert!(!log_snapshot(&outer).is_empty());
            assert_eq!(log_snapshot(&panicking).len(), panicking_events.len());
        },
    );
    let outer_events = log_snapshot(&outer);
    assert!(outer_events.len() > 1);
    assert_eq!(
        outer_events.last().copied().map(|(done, total)| done == total),
        Some(true)
    );
}

fn send_message<W: Write, T: serde::Serialize>(stream: &mut W, frame_type: FrameType, message: &T) {
    let frame = Frame::new(frame_type, message, Vec::new()).unwrap();
    write_frame(stream, &frame).unwrap();
}

fn recv_expect<R: std::io::Read>(stream: &mut R, expected: FrameType) -> Frame {
    let frame = read_frame(stream).unwrap().expect("frame");
    assert_eq!(frame.frame_type, expected);
    frame
}

#[test]
fn resumed_transfer_counts_already_processed_bytes() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let journal_dir = tempfile::tempdir().unwrap();
    let source_path = source_dir.path().join("resume-progress.bin");
    let size = CHUNK_SIZE as usize + 2048;
    let mut content = vec![0u8; size];
    let mut state = 0x1234_5678u32;
    for byte in content.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    fs::write(&source_path, &content).unwrap();
    let total = size as u64;

    let sender_journal_path = journal_dir.path().join("sender.sqlite");
    let receiver_journal_path = journal_dir.path().join("receiver.sqlite");

    // First attempt: accept one chunk, durably checkpoint it, then vanish.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_journal = receiver_journal_path.clone();
    let interrupter = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _hello: Hello = recv_expect(&mut stream, FrameType::Hello).parse().unwrap();
        send_message(
            &mut stream,
            FrameType::Hello,
            &Hello {
                protocol_min: 1,
                protocol_max: 1,
                device_id: Bytes::from(vec![9u8; 16]),
                session_nonce: Bytes::from(vec![8u8; 32]),
                app_build: "test".into(),
                capabilities: vec!["ftx/1".into()],
                role_hint: Some("receiver".into()),
            },
        );
        let _caps: Capabilities = recv_expect(&mut stream, FrameType::Capabilities)
            .parse()
            .unwrap();
        send_message(
            &mut stream,
            FrameType::Capabilities,
            &Capabilities {
                chunk_size: CHUNK_SIZE,
                max_parallel_files: 1,
                compression: vec!["none".into(), "zstd".into()],
                hashes: vec!["sha256".into(), "blake3".into()],
                resume: true,
                max_data_payload: CHUNK_SIZE,
                max_file_attempts: 3,
                single_stream_interleave: Some(true),
            },
        );
        let offer: OfferBegin = recv_expect(&mut stream, FrameType::OfferBegin)
            .parse()
            .unwrap();
        let mut entry = None;
        let end: OfferEnd = loop {
            let frame = read_frame(&mut stream).unwrap().unwrap();
            match frame.frame_type {
                FrameType::ManifestEntry => entry = Some(frame.parse::<ManifestEntry>().unwrap()),
                FrameType::OfferEnd => break frame.parse().unwrap(),
                other => panic!("unexpected frame {other:?}"),
            }
        };
        let entry = entry.expect("manifest entry");
        send_message(
            &mut stream,
            FrameType::Accept,
            &Accept {
                transfer_id: offer.transfer_id.clone(),
                offer_digest: end.offer_digest.clone(),
                collision_policy: 3,
                destination_kind: 2,
                destination_label: None,
                max_parallel_files: 1,
                free_space_bytes: None,
                resume: true,
            },
        );
        let start: FileStart = recv_expect(&mut stream, FrameType::FileStart)
            .parse()
            .unwrap();
        assert_eq!(start.start_offset, 0);
        send_message(
            &mut stream,
            FrameType::Ack,
            &Ack {
                transfer_id: offer.transfer_id.clone(),
                file_id: entry.file_id.clone(),
                attempt: 0,
                durable_offset: 0,
                status: file_status::RECEIVING,
                next_expected_chunk: Some(0),
            },
        );
        let data_frame = recv_expect(&mut stream, FrameType::Data);
        let data: Data = data_frame.parse().unwrap();
        let chunk = &data_frame.payload;
        assert_eq!(chunk.len(), CHUNK_SIZE as usize);

        let journal = Journal::open(&receiver_journal).unwrap();
        let staging = destination.join(format!(".ftx-part-{}", hex::encode(&entry.file_id)));
        fs::write(&staging, chunk).unwrap();
        journal
            .upsert_transfer(&TransferRecord {
                transfer_id: offer.transfer_id.to_vec(),
                direction: "receive".into(),
                state: "active".into(),
                offer_digest: end.offer_digest.to_vec(),
                manifest_digest: end.manifest_digest.to_vec(),
                root_mode: offer.root_mode,
                root_name: offer.root_name.clone(),
                collision_policy: 3,
                total_bytes: offer.total_bytes,
                committed_bytes: 0,
                destination_id: Some(destination.display().to_string()),
                destination_kind: Some(2),
                max_file_attempts: 3,
                created_at: 1,
                updated_at: 1,
            })
            .unwrap();
        journal
            .upsert_file(&FileRecord::new_manifest(
                &offer.transfer_id,
                &entry.file_id,
                &entry.relative_path,
                entry.entry_type,
                entry.size,
                entry.sha256.as_ref().unwrap(),
                CHUNK_SIZE,
                entry.chunk_count.unwrap(),
                None,
                Some(staging.to_string_lossy().to_string()),
            ))
            .unwrap();
        let mut sha = StreamingSha256::new();
        sha.update(chunk);
        journal
            .update_file_progress(
                &offer.transfer_id,
                &entry.file_id,
                0,
                chunk.len() as u64,
                "receiving",
                Some(data.chunk_blake3.as_ref()),
            )
            .unwrap();
        journal
            .record_chunk(
                &offer.transfer_id,
                &entry.file_id,
                0,
                data.chunk_index,
                data.chunk_blake3.as_ref(),
                data.uncompressed_length,
            )
            .unwrap();
        journal
            .set_hash_state(
                &offer.transfer_id,
                &entry.file_id,
                0,
                STATE_FORMAT_V1,
                &sha.serialize(),
                chunk.len() as u64,
            )
            .unwrap();
        send_message(
            &mut stream,
            FrameType::Ack,
            &Ack {
                transfer_id: offer.transfer_id.clone(),
                file_id: entry.file_id.clone(),
                attempt: 0,
                durable_offset: chunk.len() as u64,
                status: file_status::RECEIVING,
                next_expected_chunk: Some(1),
            },
        );
    });

    let mut sender_stream = TcpStream::connect(address).unwrap();
    let sender_journal = Journal::open(&sender_journal_path).unwrap();
    let first = send_files_with_journal(
        &mut sender_stream,
        std::slice::from_ref(&source_path),
        &SendConfig::default(),
        &sender_journal,
    );
    assert!(first.is_err(), "first attempt should be interrupted");
    interrupter.join().unwrap();

    // Second attempt resumes from the durable offset on both sides.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_journal = receiver_journal_path.clone();
    let receiver_log = log_new();
    let receiver_log_thread = Arc::clone(&receiver_log);
    let consent_log = consent_log_new();
    let consent_log_thread = Arc::clone(&consent_log);
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&receiver_journal).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        with_offer_consent(
            move |name, count, total| {
                consent_log_thread
                    .lock()
                    .unwrap()
                    .push((name.to_string(), count, total));
                true
            },
            || {
                with_progress(
                    move |done, total| receiver_log_thread.lock().unwrap().push((done, total)),
                    || receive_files_with_journal(&mut stream, &destination, &journal),
                )
            },
        )
    });
    let mut sender_stream = TcpStream::connect(address).unwrap();
    let sender_journal = Journal::open(&sender_journal_path).unwrap();
    let sender_log = log_new();
    let sender_log_thread = Arc::clone(&sender_log);
    let config = SendConfig {
        resume: true,
        ..Default::default()
    };
    let sent = with_progress(
        move |done, total| sender_log_thread.lock().unwrap().push((done, total)),
        || {
            send_files_with_journal(
                &mut sender_stream,
                std::slice::from_ref(&source_path),
                &config,
                &sender_journal,
            )
        },
    )
    .unwrap();
    let received = receiver.join().unwrap().unwrap();
    assert_eq!(sent.transfer_id, received.transfer_id);
    assert_eq!(
        fs::read(destination_dir.path().join("resume-progress.bin")).unwrap(),
        content
    );

    let resumed = CHUNK_SIZE as u64;
    for (label, log) in [("sender", &sender_log), ("receiver", &receiver_log)] {
        let events = log_snapshot(log);
        assert_monotonic(&events, total, label);
        // The resumed chunk is already processed logical data, so the stream
        // starts there rather than at zero.
        assert_eq!(events[0], (resumed, total), "{label}: first event");
        assert_eq!(*events.last().unwrap(), (total, total), "{label}: last event");
    }
    assert_eq!(
        consent_log.lock().unwrap().clone(),
        vec![("resume-progress.bin".to_string(), 1, total)],
        "resumed receive must ask consent with first name/count/total"
    );

    // A declined resume offer fails closed before replaying state or writing.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_journal = receiver_journal_path.clone();
    let declined_log = consent_log_new();
    let declined_log_thread = Arc::clone(&declined_log);
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&receiver_journal).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        with_offer_consent(
            move |name, count, total| {
                declined_log_thread
                    .lock()
                    .unwrap()
                    .push((name.to_string(), count, total));
                false
            },
            || receive_files_with_journal(&mut stream, &destination, &journal),
        )
    });
    let mut sender_stream = TcpStream::connect(address).unwrap();
    let sender_journal = Journal::open(&sender_journal_path).unwrap();
    let declined_send = send_files_with_journal(
        &mut sender_stream,
        std::slice::from_ref(&source_path),
        &config,
        &sender_journal,
    );
    let declined_receive = receiver.join().unwrap();
    assert!(declined_send.is_err(), "declined resume must fail sender");
    assert!(declined_receive.is_err(), "declined resume must fail receiver");
    assert_eq!(
        declined_log.lock().unwrap().clone(),
        vec![("resume-progress.bin".to_string(), 1, total)]
    );
    assert_eq!(
        fs::read(destination_dir.path().join("resume-progress.bin")).unwrap(),
        content
    );
}

mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
