//! M1 tests: opt-in measurement, checkpoint-interval comparison correctness,
//! the independent receiver flush timer, bounded writer depth and empty files.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ftx_core::{
    receive_files_with_journal_policy, send_files_with_journal, Journal, Measure, MeasureConfig,
    MeasureMeta, MeasurementSummary, ReceiveConfig, SendConfig, TransferOutcome, CHUNK_SIZE,
};
use sha2::Digest;

fn write_incompressible(path: &Path, len: usize) {
    let block_len = 1024 * 1024;
    let mut block = vec![0u8; block_len];
    let mut state = 0x9E37_79B9u32;
    for byte in &mut block {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    let mut file = File::create(path).unwrap();
    let mut remaining = len;
    while remaining > 0 {
        let count = block_len.min(remaining);
        file.write_all(&block[..count]).unwrap();
        remaining -= count;
    }
    file.sync_all().unwrap();
}

fn files_equal(left: &Path, right: &Path) -> bool {
    let left_meta = fs::metadata(left).unwrap();
    let right_meta = fs::metadata(right).unwrap();
    if left_meta.len() != right_meta.len() {
        return false;
    }
    let mut left = File::open(left).unwrap();
    let mut right = File::open(right).unwrap();
    let mut a = vec![0u8; 256 * 1024];
    let mut b = vec![0u8; 256 * 1024];
    loop {
        let an = left.read(&mut a).unwrap();
        let bn = right.read(&mut b).unwrap();
        if an != bn || a[..an] != b[..bn] {
            return false;
        }
        if an == 0 {
            return true;
        }
    }
}

fn test_meta(direction: &str, variant: &str) -> MeasureMeta {
    MeasureMeta {
        run_id: format!("m1-{direction}-{variant}"),
        variant: variant.into(),
        direction: direction.into(),
        route: "tcp-loopback".into(),
        route_evidence: "peer=127.0.0.1;loopback=true".into(),
        workload_id: "m1-test".into(),
        seed: Some(1),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_journaled(
    source: &Path,
    destination: &Path,
    recv_journal_path: &Path,
    send_journal_path: &Path,
    checkpoint_bytes: u64,
    checkpoint_timer_ms: u64,
    read_timeout: Option<Duration>,
    variant: &str,
) -> (TransferOutcome, TransferOutcome, MeasurementSummary, MeasurementSummary) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let recv_measure = Arc::new(Measure::new(
        test_meta("receive", variant),
        MeasureConfig {
            checkpoint_bytes,
            checkpoint_timer_ms,
            journal: true,
            ..Default::default()
        },
    ));
    let recv_measure_thread = Arc::clone(&recv_measure);
    let recv_dest = destination.to_path_buf();
    let recv_journal = recv_journal_path.to_path_buf();
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&recv_journal).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_nodelay(true).unwrap();
        if let Some(timeout) = read_timeout {
            stream.set_read_timeout(Some(timeout)).unwrap();
        }
        let config = ReceiveConfig {
            checkpoint_bytes,
            checkpoint_timer_ms,
            measure: Some(Arc::clone(&recv_measure_thread)),
            ..Default::default()
        };
        let result = receive_files_with_journal_policy(&mut stream, &recv_dest, &journal, &config);
        let (outcome, reason) = match &result {
            Ok(_) => ("ok", None),
            Err(error) => ("error", Some(error.to_string())),
        };
        recv_measure_thread.finish(outcome, reason.as_deref());
        result
    });

    let send_measure = Arc::new(Measure::new(
        test_meta("send", variant),
        MeasureConfig {
            checkpoint_bytes,
            checkpoint_timer_ms: 0,
            journal: true,
            ..Default::default()
        },
    ));
    let sender_journal = Journal::open(send_journal_path).unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    let config = SendConfig {
        measure: Some(Arc::clone(&send_measure)),
        ..Default::default()
    };
    let sent_result =
        send_files_with_journal(&mut stream, &[source.to_path_buf()], &config, &sender_journal);
    let (outcome, reason) = match &sent_result {
        Ok(_) => ("ok", None),
        Err(error) => ("error", Some(error.to_string())),
    };
    let sender_summary = send_measure.finish(outcome, reason.as_deref());
    let received = receiver.join().unwrap();
    let received = received.unwrap();
    let sent = sent_result.unwrap();
    let receiver_summary = recv_measure.summary().unwrap();
    (sent, received, sender_summary, receiver_summary)
}

#[test]
fn measurement_records_sender_and_receiver_stages() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("measured.bin");
    let size = 6 * 1024 * 1024;
    write_incompressible(&source, size);
    let destination = dir.path().join("out");
    fs::create_dir_all(&destination).unwrap();
    let (sent, received, sender, receiver) = run_journaled(
        &source,
        &destination,
        &dir.path().join("recv.sqlite"),
        &dir.path().join("send.sqlite"),
        64 * 1024 * 1024,
        0,
        None,
        "baseline",
    );
    assert_eq!(sent.files[0].sha256, received.files[0].sha256);
    assert!(files_equal(&source, &destination.join("measured.bin")));

    let sc = &sender.counters;
    assert_eq!(sc.source_read_count, 2);
    assert_eq!(sc.source_read_bytes, size as u64);
    assert_eq!(sc.uncompressed_bytes, size as u64);
    assert_eq!(sc.wire_payload_bytes, size as u64, "incompressible data should stay raw");
    assert_eq!(sc.codec_raw_chunks, 2);
    assert_eq!(sc.codec_zstd_chunks, 0);
    assert_eq!(sc.ack_count, 2);
    assert!(sc.ack_wait_count >= 1);
    assert!(sc.ack_wait_ns > 0);
    assert!(sc.prepare_ns > 0);
    assert!(sc.hash_sha256_ns > 0);
    assert!(sc.hash_blake3_ns > 0);
    assert!(sc.codec_probe_count == 2);
    assert!(sc.socket_write_count >= 2);
    assert!(sc.socket_write_bytes >= size as u64);
    assert!(sc.verify_wait_ns > 0);
    assert!(sender.analysis.statement.contains("dominant exposed wait") || sender.analysis.statement.contains("cannot separate"));

    let rc = &receiver.counters;
    assert_eq!(rc.chunks_received, 2);
    assert_eq!(rc.decode_count, 2);
    assert_eq!(rc.file_write_bytes, size as u64);
    assert_eq!(rc.writer_depth_samples, 2);
    assert!(rc.writer_depth_max <= 4);
    assert_eq!(rc.journal_commit_count, 1, "64 MiB checkpoint: only the end-of-file commit");
    assert_eq!(rc.journal_commit_rows, 2);
    assert!(rc.journal_commit_ns > 0);
    assert!(rc.file_flush_count >= 2, "one sync_data plus final sync_all");
    assert!(rc.file_flush_ns > 0);
    assert!(rc.verify_ns > 0);
    assert!(rc.publish_ns > 0);
    assert!(rc.commit_rename_ns > 0);
    assert!(rc.frames_read >= 2);
    assert!(rc.timer_flush_count == 0);
    assert!(rc.receiver_blake3_ns > 0);
    assert!(rc.receiver_sha256_ns > 0);

    assert!(sender.analysis.components.len() >= 7);
    assert!(receiver.analysis.components.len() >= 7);
}

#[test]
fn jsonl_events_and_summary_are_written() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("events.bin");
    write_incompressible(&source, 5 * 1024 * 1024);
    let destination = dir.path().join("out");
    fs::create_dir_all(&destination).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let recv_measure = Arc::new(Measure::new(
        test_meta("receive", "candidate"),
        MeasureConfig {
            checkpoint_bytes: 32 * 1024 * 1024,
            journal: true,
            ..Default::default()
        },
    ));
    let recv_measure_thread = Arc::clone(&recv_measure);
    let recv_dest = destination.clone();
    let recv_journal_path = dir.path().join("recv.sqlite");
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&recv_journal_path).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let config = ReceiveConfig {
            checkpoint_bytes: 32 * 1024 * 1024,
            measure: Some(Arc::clone(&recv_measure_thread)),
            ..Default::default()
        };
        let result = receive_files_with_journal_policy(&mut stream, &recv_dest, &journal, &config);
        let (outcome, reason) = match &result {
            Ok(_) => ("ok", None),
            Err(error) => ("error", Some(error.to_string())),
        };
        recv_measure_thread.finish(outcome, reason.as_deref());
        result
    });
    let send_measure = Arc::new(Measure::new(
        test_meta("send", "candidate"),
        MeasureConfig::default(),
    ));
    let send_journal = Journal::open(&dir.path().join("send.sqlite")).unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    let config = SendConfig {
        measure: Some(Arc::clone(&send_measure)),
        ..Default::default()
    };
    let sent = send_files_with_journal(&mut stream, &[source.clone()], &config, &send_journal);
    let (outcome, reason) = match &sent {
        Ok(_) => ("ok", None),
        Err(error) => ("error", Some(error.to_string())),
    };
    send_measure.finish(outcome, reason.as_deref());
    sent.unwrap();
    receiver.join().unwrap().unwrap();

    let sender_path = dir.path().join("sender.jsonl");
    let receiver_path = dir.path().join("receiver.jsonl");
    send_measure.write_jsonl(&sender_path).unwrap();
    recv_measure.write_jsonl(&receiver_path).unwrap();

    let sender_text = fs::read_to_string(&sender_path).unwrap();
    let receiver_text = fs::read_to_string(&receiver_path).unwrap();
    for (label, text, expected_stages) in [
        (
            "sender",
            sender_text.as_str(),
            vec!["run_start", "prepare_done", "transfer_start", "file_start", "file_sent", "transfer_complete", "run_summary"],
        ),
        (
            "receiver",
            receiver_text.as_str(),
            vec!["run_start", "transfer_start", "file_start", "file_verified", "file_committed", "transfer_complete", "run_summary"],
        ),
    ] {
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.len() >= expected_stages.len(), "{label}: {} lines", lines.len());
        for line in &lines {
            assert!(line.starts_with('{') && line.ends_with('}'), "{label} line not JSON object: {line}");
            for key in [
                "\"schema_version\":1",
                "\"run_id\":",
                "\"variant\":",
                "\"seed\":",
                "\"direction\":",
                "\"route\":",
                "\"route_evidence\":",
                "\"workload_id\":",
                "\"t_monotonic_ns\":",
                "\"stage\":",
                "\"bytes\":",
                "\"resources\":",
                "\"result\":",
                "\"reason_code\":",
            ] {
                assert!(line.contains(key), "{label} event missing {key}: {line}");
            }
        }
        for stage in expected_stages {
            assert!(
                text.contains(&format!("\"stage\":\"{stage}\"")),
                "{label} missing stage {stage}"
            );
        }
        let summary = lines.last().unwrap();
        assert!(summary.contains("\"type\":\"summary\""));
        assert!(summary.contains("\"durations_ns\":"));
        assert!(summary.contains("\"counts\":"));
        assert!(summary.contains("\"analysis\":"));
        assert!(summary.contains("\"dominant_exposed_wait\":"));
    }
    assert!(receiver_text.contains("\"variant\":\"candidate\""));
    assert!(receiver_text.contains("\"checkpoint_bytes\":33554432"));
    assert!(sender_text.contains("\"ack_wait\":"));
}

#[test]
fn checkpoint_interval_32mib_changes_only_journal_cadence() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let size = 36 * 1024 * 1024;
    write_incompressible(&source, size);

    let mut results = Vec::new();
    for (variant, checkpoint_bytes, expected_commits) in [
        ("baseline-64", 64 * 1024 * 1024, 1u64),
        ("candidate-32", 32 * 1024 * 1024, 2u64),
    ] {
        let destination = dir.path().join(format!("out-{variant}"));
        fs::create_dir_all(&destination).unwrap();
        let recv_journal_path = dir.path().join(format!("recv-{variant}.sqlite"));
        let send_journal_path = dir.path().join(format!("send-{variant}.sqlite"));
        let (sent, received, sender, receiver) = run_journaled(
            &source,
            &destination,
            &recv_journal_path,
            &send_journal_path,
            checkpoint_bytes,
            0,
            None,
            variant,
        );
        assert_eq!(sent.committed_bytes, size as u64);
        assert_eq!(received.committed_bytes, size as u64);
        assert_eq!(sent.files[0].sha256, received.files[0].sha256);
        assert!(files_equal(&source, &destination.join("source.bin")), "{variant}");
        let rc = &receiver.counters;
        assert_eq!(rc.journal_commit_count, expected_commits, "{variant}");
        assert_eq!(rc.journal_commit_rows, 9, "{variant}");
        assert_eq!(rc.chunks_received, 9, "{variant}");
        assert_eq!(rc.writer_depth_max <= 4, true, "{variant} writer queue exceeded bound");
        assert!(rc.writer_depth_sum <= 4 * rc.writer_depth_samples);
        assert_eq!(sender.counters.ack_count, 9, "{variant}");
        assert_eq!(sender.counters.source_read_count, 9, "{variant}");
        assert_eq!(sender.counters.wire_payload_bytes, size as u64, "{variant}");

        let recv_journal = Journal::open(&recv_journal_path).unwrap();
        let transfer = recv_journal.latest_transfer("receive").unwrap().unwrap();
        let files = recv_journal.list_files(&transfer.transfer_id).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].durable_offset, size as u64);
        assert!(files[0].committed);
        assert_eq!(files[0].status, "committed");
        results.push((receiver, sender));
    }
    let (baseline_receiver, _) = &results[0];
    let (candidate_receiver, _) = &results[1];
    assert!(baseline_receiver.counters.journal_commit_ns > 0);
    assert!(candidate_receiver.counters.journal_commit_ns > 0);
    assert!(baseline_receiver.analysis.statement.len() > 20);
    assert!(candidate_receiver.analysis.statement.len() > 20);
}

/// TCP wrapper that stalls once in flush() after the first DATA frame has been
/// written completely. This lets the receiver's timer fire between frames.
struct StallingStream {
    inner: TcpStream,
    written: u64,
    stall_after: u64,
    stall: Duration,
    stalled: Arc<AtomicBool>,
    resumed: Arc<AtomicBool>,
}

impl Read for StallingStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Write for StallingStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(buffer)?;
        self.written += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.written >= self.stall_after && !self.stalled.swap(true, Ordering::SeqCst) {
            thread::sleep(self.stall);
            self.resumed.store(true, Ordering::SeqCst);
        }
        self.inner.flush()
    }
}

#[test]
fn independent_timer_flushes_while_sender_is_stalled() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("stalled.bin");
    let size = 12 * 1024 * 1024;
    write_incompressible(&source, size);
    let destination = dir.path().join("out");
    fs::create_dir_all(&destination).unwrap();
    let recv_journal_path = dir.path().join("recv.sqlite");
    let send_journal_path = dir.path().join("send.sqlite");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let timer_ms = 150u64;
    let recv_measure = Arc::new(Measure::new(
        test_meta("receive", "timer-150ms"),
        MeasureConfig {
            checkpoint_bytes: 64 * 1024 * 1024,
            checkpoint_timer_ms: timer_ms,
            journal: true,
            ..Default::default()
        },
    ));
    let recv_measure_thread = Arc::clone(&recv_measure);
    let recv_dest = destination.clone();
    let recv_journal = recv_journal_path.clone();
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&recv_journal).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_nodelay(true).unwrap();
        stream.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let config = ReceiveConfig {
            checkpoint_bytes: 64 * 1024 * 1024,
            checkpoint_timer_ms: timer_ms,
            measure: Some(Arc::clone(&recv_measure_thread)),
            ..Default::default()
        };
        let result = receive_files_with_journal_policy(&mut stream, &recv_dest, &journal, &config);
        let (outcome, reason) = match &result {
            Ok(_) => ("ok", None),
            Err(error) => ("error", Some(error.to_string())),
        };
        recv_measure_thread.finish(outcome, reason.as_deref());
        result
    });

    let stalled = Arc::new(AtomicBool::new(false));
    let resumed = Arc::new(AtomicBool::new(false));
    let inner = TcpStream::connect(address).unwrap();
    inner.set_nodelay(true).unwrap();
    let mut stream = StallingStream {
        inner,
        written: 0,
        stall_after: 4 * 1024 * 1024,
        stall: Duration::from_millis(3000),
        stalled: Arc::clone(&stalled),
        resumed: Arc::clone(&resumed),
    };
    let send_journal = Journal::open(&send_journal_path).unwrap();
    let source_for_sender = source.clone();
    let sender = thread::spawn(move || {
        let config = SendConfig::default();
        let result = send_files_with_journal(&mut stream, &[source_for_sender], &config, &send_journal);
        result.map(|_| stream)
    });

    // While the sender is stalled after one DATA frame, the 150 ms timer must
    // force a file sync + journal checkpoint of the first 4 MiB without any
    // further DATA arriving.
    let deadline = Instant::now() + Duration::from_millis(2600);
    let mut observed = None;
    while Instant::now() < deadline {
        if let Ok(journal) = Journal::open(&recv_journal_path) {
            if let Ok(Some(transfer)) = journal.latest_transfer("receive") {
                if let Ok(files) = journal.list_files(&transfer.transfer_id) {
                    if let Some(file) = files.first() {
                        if file.durable_offset >= CHUNK_SIZE as u64 {
                            observed = Some((file.durable_offset, resumed.load(Ordering::SeqCst)));
                            break;
                        }
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    let (durable, resumed_yet) = observed.expect("timer did not checkpoint while the sender was stalled");
    assert_eq!(durable, CHUNK_SIZE as u64, "timer checkpoint should cover the first chunk");
    assert!(
        !resumed_yet,
        "durable checkpoint was only observed after the sender resumed"
    );
    assert!(stalled.load(Ordering::SeqCst));

    let sender_result = sender.join().unwrap();
    let stream = sender_result.unwrap();
    drop(stream);
    let received = receiver.join().unwrap().unwrap();
    assert_eq!(received.committed_bytes, size as u64);
    assert!(files_equal(&source, &destination.join("stalled.bin")));

    let receiver_summary = recv_measure.summary().unwrap();
    let rc = &receiver_summary.counters;
    assert!(rc.timer_flush_count >= 1, "expected a timer-driven flush");
    assert!(rc.timer_ticks >= 1, "expected read-timeout ticks while idle");
    assert_eq!(rc.chunks_received, 3);
    assert!(rc.journal_commit_count >= 2, "timer checkpoint plus final checkpoint");
    assert_eq!(rc.journal_commit_rows, 3);
    assert!(rc.file_flush_count >= 2);

    let journal = Journal::open(&recv_journal_path).unwrap();
    let transfer = journal.latest_transfer("receive").unwrap().unwrap();
    let files = journal.list_files(&transfer.transfer_id).unwrap();
    assert_eq!(files[0].durable_offset, size as u64);
    assert!(files[0].committed);
}

#[test]
fn empty_file_with_timer_and_journal_commits() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("empty.bin");
    fs::write(&source, b"").unwrap();
    let destination = dir.path().join("out");
    fs::create_dir_all(&destination).unwrap();
    let recv_journal_path = dir.path().join("recv.sqlite");
    let send_journal_path = dir.path().join("send.sqlite");
    let (sent, received, sender, receiver) = run_journaled(
        &source,
        &destination,
        &recv_journal_path,
        &send_journal_path,
        32 * 1024 * 1024,
        100,
        Some(Duration::from_millis(20)),
        "empty-timer",
    );
    assert_eq!(sent.committed_bytes, 0);
    assert_eq!(received.committed_bytes, 0);
    let final_path = destination.join("empty.bin");
    assert_eq!(fs::metadata(&final_path).unwrap().len(), 0);
    assert_eq!(
        received.files[0].sha256,
        <[u8; 32]>::try_from(sha2::Sha256::digest([]).as_slice()).unwrap()
    );
    let rc = &receiver.counters;
    assert_eq!(rc.chunks_received, 0);
    assert_eq!(rc.decode_count, 0);
    assert_eq!(rc.journal_commit_count, 0);
    assert_eq!(rc.timer_flush_count, 0);
    assert_eq!(rc.file_flush_count, 1, "final flush only");
    assert!(rc.verify_ns > 0);
    assert!(rc.publish_ns > 0);
    assert_eq!(sender.counters.source_read_count, 0);
    assert_eq!(sender.counters.ack_count, 0);
    let journal = Journal::open(&recv_journal_path).unwrap();
    let transfer = journal.latest_transfer("receive").unwrap().unwrap();
    let files = journal.list_files(&transfer.transfer_id).unwrap();
    assert_eq!(files[0].durable_offset, 0);
    assert!(files[0].committed);
}

#[test]
fn bounded_pool_and_writer_depth_stay_bounded_over_many_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("bounded.bin");
    let size = 20 * 1024 * 1024;
    write_incompressible(&source, size);
    let destination = dir.path().join("out");
    fs::create_dir_all(&destination).unwrap();
    let (_sent, _received, _sender, receiver) = run_journaled(
        &source,
        &destination,
        &dir.path().join("recv.sqlite"),
        &dir.path().join("send.sqlite"),
        8 * 1024 * 1024,
        0,
        None,
        "bounded",
    );
    let rc = &receiver.counters;
    assert_eq!(rc.chunks_received, 5);
    assert!(rc.writer_depth_max <= 4);
    assert!(rc.writer_depth_samples == 5);
    assert!(files_equal(&source, &destination.join("bounded.bin")));
}
