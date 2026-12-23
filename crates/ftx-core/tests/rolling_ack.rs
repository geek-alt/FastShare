//! Focused tests for the opt-in `FTX_ROLLING_ACK=1` v1 sender schedule.
//!
//! The scripted receiver is an in-memory stream that speaks the normal FTX v1
//! frames, queues one ACK per DATA frame, and records when the sender actually
//! reads each ACK relative to writing DATA and FILE_FINISH.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::thread;

use ftx_core::{
    receive_files_with_journal, send_files, send_files_with_journal, CoreError, Journal,
    SendConfig, CHUNK_SIZE,
};
use ftx_protocol::{
    commit_method, file_status, write_frame, Accept, Ack, Bytes, Capabilities, Data,
    Error as FtxError, FileCommitted, FileFinish, FileStart, FileVerified, Frame, FrameType,
    Hello, OfferBegin, OfferEnd, TransferComplete, TransferFinish,
};
use serde::Serialize;

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Serialize tests that mutate the process-wide `FTX_ROLLING_ACK` variable and
/// restore the previous value on drop.
struct RollingEnv {
    previous: Option<String>,
    _guard: MutexGuard<'static, ()>,
}

impl RollingEnv {
    fn set(value: Option<&str>) -> Self {
        let guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = std::env::var("FTX_ROLLING_ACK").ok();
        match value {
            Some(value) => std::env::set_var("FTX_ROLLING_ACK", value),
            None => std::env::remove_var("FTX_ROLLING_ACK"),
        }
        Self {
            previous,
            _guard: guard,
        }
    }
}

impl Drop for RollingEnv {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var("FTX_ROLLING_ACK", value),
            None => std::env::remove_var("FTX_ROLLING_ACK"),
        }
    }
}

fn write_source(path: &Path, chunks: u64) -> u64 {
    let block_len = 1024 * 1024;
    let mut block = vec![0u8; block_len];
    let mut state = 0x9E37_79B9u32;
    for byte in &mut block {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    let total = chunks * CHUNK_SIZE as u64;
    let mut file = File::create(path).unwrap();
    let mut remaining = total;
    while remaining > 0 {
        let count = block_len.min(remaining as usize);
        file.write_all(&block[..count]).unwrap();
        remaining -= count as u64;
    }
    total
}

fn files_equal(left: &Path, right: &Path) -> bool {
    if fs::metadata(left).unwrap().len() != fs::metadata(right).unwrap().len() {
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Data(u64),
    AckRead(u64),
    FileFinish,
    TransferFinish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailInjection {
    None,
    /// First per-DATA ACK carries a durable offset beyond every sent byte.
    BadAckOffset,
    /// Second per-DATA ACK regresses below the first ACK's durable offset.
    DurableRegression,
    /// First per-DATA ACK slot is answered with a fatal peer ERROR frame.
    PeerError,
}

struct ScriptedReceiver {
    inbound: Vec<u8>,
    inbound_pos: usize,
    outbound: Vec<u8>,
    read_frames: Vec<u8>,
    events: Vec<Event>,
    fail: FailInjection,
    hello_responded: bool,
    transfer_id: Option<Bytes>,
    offer_digest: Option<Bytes>,
    manifest_digest: Option<Bytes>,
    start_acks_pending: usize,
    data_acks_queued: u64,
    file_finish_seen: bool,
    transfer_finish_seen: bool,
    error_frame_sent: bool,
}

impl ScriptedReceiver {
    fn new(fail: FailInjection) -> Self {
        Self {
            inbound: Vec::new(),
            inbound_pos: 0,
            outbound: Vec::new(),
            read_frames: Vec::new(),
            events: Vec::new(),
            fail,
            hello_responded: false,
            transfer_id: None,
            offer_digest: None,
            manifest_digest: None,
            start_acks_pending: 0,
            data_acks_queued: 0,
            file_finish_seen: false,
            transfer_finish_seen: false,
            error_frame_sent: false,
        }
    }

    fn queue<T: Serialize>(&mut self, frame_type: FrameType, message: &T) {
        let frame = Frame::new(frame_type, message, Vec::new()).unwrap();
        write_frame(&mut self.inbound, &frame).unwrap();
    }

    fn consume_read_frames(&mut self) {
        loop {
            let (frame, consumed) = match Frame::decode_prefix(&self.read_frames) {
                Ok(value) => value,
                Err(_) => break,
            };
            self.read_frames.drain(..consumed);
            if frame.frame_type == FrameType::Ack {
                let ack: Ack = frame.parse().unwrap();
                if self.start_acks_pending > 0 {
                    self.start_acks_pending -= 1;
                } else {
                    self.events.push(Event::AckRead(ack.durable_offset));
                }
            }
        }
    }

    fn handle_write_frame(&mut self, frame: Frame) {
        match frame.frame_type {
            FrameType::Hello => {
                if !self.hello_responded {
                    self.hello_responded = true;
                    self.queue(
                        FrameType::Hello,
                        &Hello {
                            protocol_min: 1,
                            protocol_max: 1,
                            device_id: Bytes::from(vec![1u8; 16]),
                            session_nonce: Bytes::from(vec![2u8; 32]),
                            app_build: "rolling-probe".into(),
                            capabilities: vec!["ftx/1".into()],
                            role_hint: Some("receiver".into()),
                        },
                    );
                    self.queue(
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
                }
            }
            FrameType::OfferBegin => {
                let offer: OfferBegin = frame.parse().unwrap();
                self.transfer_id = Some(offer.transfer_id);
            }
            FrameType::OfferEnd => {
                let end: OfferEnd = frame.parse().unwrap();
                self.transfer_id = Some(end.transfer_id.clone());
                self.offer_digest = Some(end.offer_digest.clone());
                self.manifest_digest = Some(end.manifest_digest.clone());
                self.queue(
                    FrameType::Accept,
                    &Accept {
                        transfer_id: end.transfer_id,
                        offer_digest: end.offer_digest,
                        collision_policy: 3,
                        destination_kind: 2,
                        destination_label: None,
                        max_parallel_files: 1,
                        free_space_bytes: None,
                        resume: false,
                    },
                );
            }
            FrameType::FileStart => {
                let start: FileStart = frame.parse().unwrap();
                self.start_acks_pending += 1;
                self.queue(
                    FrameType::Ack,
                    &Ack {
                        transfer_id: start.transfer_id,
                        file_id: start.file_id,
                        attempt: start.attempt,
                        durable_offset: start.start_offset,
                        status: file_status::RECEIVING,
                        next_expected_chunk: Some(start.start_chunk),
                    },
                );
            }
            FrameType::Data => {
                let data: Data = frame.parse().unwrap();
                let index = data.chunk_index;
                self.events.push(Event::Data(index));
                let next = data.offset + data.uncompressed_length as u64;
                self.data_acks_queued += 1;
                let sequence = self.data_acks_queued;
                if sequence == 1 && self.fail == FailInjection::PeerError {
                    self.error_frame_sent = true;
                    self.queue(
                        FrameType::Error,
                        &FtxError {
                            code: 0x0018,
                            transfer_id: Some(data.transfer_id.clone()),
                            file_id: Some(data.file_id.clone()),
                            attempt: Some(data.attempt),
                            fatal: true,
                            retryable: Some(false),
                            text: Some("scripted peer failure".into()),
                            retry_after_ms: None,
                        },
                    );
                    return;
                }
                let durable_offset = if sequence == 1 && self.fail == FailInjection::BadAckOffset
                {
                    u64::MAX
                } else if sequence == 2 && self.fail == FailInjection::DurableRegression {
                    0
                } else {
                    next
                };
                self.queue(
                    FrameType::Ack,
                    &Ack {
                        transfer_id: data.transfer_id,
                        file_id: data.file_id,
                        attempt: data.attempt,
                        durable_offset,
                        status: file_status::RECEIVING,
                        next_expected_chunk: Some(index + 1),
                    },
                );
            }
            FrameType::FileFinish => {
                self.file_finish_seen = true;
                self.events.push(Event::FileFinish);
                let finish: FileFinish = frame.parse().unwrap();
                self.queue(
                    FrameType::FileVerified,
                    &FileVerified {
                        transfer_id: finish.transfer_id.clone(),
                        file_id: finish.file_id.clone(),
                        attempt: finish.attempt,
                        sha256: finish.expected_sha256.clone(),
                        verified_bytes: finish.file_size,
                    },
                );
                self.queue(
                    FrameType::FileCommitted,
                    &FileCommitted {
                        transfer_id: finish.transfer_id,
                        file_id: finish.file_id,
                        attempt: finish.attempt,
                        committed_path: "probe.bin".into(),
                        committed_size: finish.file_size,
                        sha256: finish.expected_sha256,
                        commit_method: commit_method::ATOMIC_RENAME,
                        committed_at: 0,
                    },
                );
            }
            FrameType::TransferFinish => {
                self.transfer_finish_seen = true;
                self.events.push(Event::TransferFinish);
                let finish: TransferFinish = frame.parse().unwrap();
                self.queue(
                    FrameType::TransferComplete,
                    &TransferComplete {
                        transfer_id: self.transfer_id.clone().unwrap(),
                        offer_digest: self.offer_digest.clone().unwrap(),
                        committed_files: 1,
                        committed_bytes: finish.total_bytes,
                        manifest_digest: self.manifest_digest.clone().unwrap(),
                    },
                );
            }
            _ => {}
        }
    }
}

impl Read for ScriptedReceiver {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let available = self.inbound.len() - self.inbound_pos;
        if available == 0 {
            return Ok(0);
        }
        let count = available.min(buf.len());
        buf[..count].copy_from_slice(&self.inbound[self.inbound_pos..self.inbound_pos + count]);
        self.read_frames
            .extend_from_slice(&self.inbound[self.inbound_pos..self.inbound_pos + count]);
        self.inbound_pos += count;
        self.consume_read_frames();
        Ok(count)
    }
}

impl Write for ScriptedReceiver {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.outbound.extend_from_slice(buf);
        loop {
            let (frame, consumed) = match Frame::decode_prefix(&self.outbound) {
                Ok(value) => value,
                Err(_) => break,
            };
            self.outbound.drain(..consumed);
            self.handle_write_frame(frame);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn ack_reads_before_each_data(events: &[Event], chunks: usize) -> Vec<u64> {
    let mut acks_read = 0u64;
    let mut before = Vec::new();
    for event in events {
        match event {
            Event::AckRead(_) => acks_read += 1,
            Event::Data(_) => before.push(acks_read),
            _ => {}
        }
    }
    assert_eq!(before.len(), chunks);
    before
}

#[test]
fn rolling_ack_consumes_one_ack_before_refilling_cap() {
    let _env = RollingEnv::set(Some("1"));
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("rolling.bin");
    let chunks = 18usize;
    let total = write_source(&source, chunks as u64);
    let mut stream = ScriptedReceiver::new(FailInjection::None);
    let outcome = send_files(
        &mut stream,
        std::slice::from_ref(&source),
        &SendConfig::default(),
    )
    .unwrap();
    assert_eq!(outcome.committed_bytes, total);
    assert_eq!(outcome.files.len(), 1);
    assert!(!outcome.files[0].skipped);
    assert_eq!(outcome.files[0].committed_path, "probe.bin");
    assert_eq!(outcome.files[0].size, total);

    let data_indices: Vec<u64> = stream
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Data(index) => Some(*index),
            _ => None,
        })
        .collect();
    assert_eq!(data_indices, (0..chunks as u64).collect::<Vec<_>>());

    let before = ack_reads_before_each_data(&stream.events, chunks);
    // Same 16-frame cap: the first 16 DATA frames are written with no ACK read.
    assert!(before[..16].iter().all(|&count| count == 0), "{before:?}");
    // At the cap, exactly one validated ACK is consumed before each refill.
    assert_eq!(before[16], 1, "{before:?}");
    assert_eq!(before[17], 2, "{before:?}");

    let finish_index = stream
        .events
        .iter()
        .position(|event| *event == Event::FileFinish)
        .expect("FILE_FINISH was not written");
    let acks_before_finish = stream.events[..finish_index]
        .iter()
        .filter(|event| matches!(event, Event::AckRead(_)))
        .count();
    assert_eq!(acks_before_finish, chunks, "all ACKs must drain before FILE_FINISH");
    assert_eq!(
        stream.events.iter().filter(|event| matches!(event, Event::AckRead(_))).count(),
        chunks
    );
    assert!(stream.transfer_finish_seen);
}

#[test]
fn default_batch_ack_drains_all_sixteen_at_cap() {
    let _env = RollingEnv::set(None);
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("batch.bin");
    let chunks = 18usize;
    let total = write_source(&source, chunks as u64);
    let mut stream = ScriptedReceiver::new(FailInjection::None);
    let outcome = send_files(
        &mut stream,
        std::slice::from_ref(&source),
        &SendConfig::default(),
    )
    .unwrap();
    assert_eq!(outcome.committed_bytes, total);
    assert_eq!(outcome.files[0].committed_path, "probe.bin");

    let before = ack_reads_before_each_data(&stream.events, chunks);
    assert!(before[..16].iter().all(|&count| count == 0), "{before:?}");
    // Default behaviour is unchanged: drain the whole batch at the 16-frame cap.
    assert_eq!(before[16], 16, "{before:?}");
    assert_eq!(before[17], 16, "{before:?}");
    let finish_index = stream
        .events
        .iter()
        .position(|event| *event == Event::FileFinish)
        .unwrap();
    assert_eq!(
        stream.events[..finish_index]
            .iter()
            .filter(|event| matches!(event, Event::AckRead(_)))
            .count(),
        chunks
    );
}

#[test]
fn rolling_ack_rejects_invalid_ack_and_never_infers_durability() {
    // ACK durable offset beyond every sent byte: rejected on first rolling consume.
    {
        let _env = RollingEnv::set(Some("1"));
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("bad-offset.bin");
        write_source(&source, 17);
        let journal_path = dir.path().join("sender.sqlite");
        let journal = Journal::open(&journal_path).unwrap();
        let mut stream = ScriptedReceiver::new(FailInjection::BadAckOffset);
        let error = send_files_with_journal(
            &mut stream,
            std::slice::from_ref(&source),
            &SendConfig::default(),
            &journal,
        )
        .unwrap_err();
        assert!(
            matches!(error, CoreError::Invalid(ref message) if message.contains("ACK is outside the durable window")),
            "{error:?}"
        );
        assert!(!stream.file_finish_seen);
        assert!(!stream.events.contains(&Event::FileFinish));
        assert_eq!(
            stream.events.iter().filter(|event| matches!(event, Event::AckRead(_))).count(),
            1
        );
        drop(journal);
        let journal = Journal::open(&journal_path).unwrap();
        let transfer = journal.latest_transfer("send").unwrap().unwrap();
        let files = journal.list_files(&transfer.transfer_id).unwrap();
        assert_eq!(files[0].durable_offset, 0, "rejected ACK must not advance durable progress");
        assert!(!files[0].committed);
    }

    // Regressing durable offset: first ACK is valid (4 MiB), second is stale (0).
    // The sender must reject it and keep only the durable offset from validated ACKs.
    {
        let _env = RollingEnv::set(Some("1"));
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("stale.bin");
        write_source(&source, 17);
        let journal_path = dir.path().join("sender.sqlite");
        let journal = Journal::open(&journal_path).unwrap();
        let mut stream = ScriptedReceiver::new(FailInjection::DurableRegression);
        let error = send_files_with_journal(
            &mut stream,
            std::slice::from_ref(&source),
            &SendConfig::default(),
            &journal,
        )
        .unwrap_err();
        assert!(
            matches!(error, CoreError::Invalid(ref message) if message.contains("ACK is outside the durable window")),
            "{error:?}"
        );
        assert!(!stream.file_finish_seen);
        assert!(!stream.events.contains(&Event::FileFinish));
        assert_eq!(
            stream.events.iter().filter(|event| matches!(event, Event::AckRead(_))).count(),
            2
        );
        drop(journal);
        let journal = Journal::open(&journal_path).unwrap();
        let transfer = journal.latest_transfer("send").unwrap().unwrap();
        let files = journal.list_files(&transfer.transfer_id).unwrap();
        assert_eq!(
            files[0].durable_offset, CHUNK_SIZE as u64,
            "durable progress must come only from validated ACK offsets"
        );
        assert!(!files[0].committed);
    }
}

#[test]
fn rolling_ack_surfaces_peer_error_without_finishing() {
    let _env = RollingEnv::set(Some("1"));
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("peer-error.bin");
    write_source(&source, 17);
    let mut stream = ScriptedReceiver::new(FailInjection::PeerError);
    let error = send_files(
        &mut stream,
        std::slice::from_ref(&source),
        &SendConfig::default(),
    )
    .unwrap_err();
    assert!(
        matches!(error, CoreError::Peer { code: 0x0018, .. }),
        "{error:?}"
    );
    assert!(stream.error_frame_sent);
    assert!(!stream.file_finish_seen);
    assert!(!stream.events.contains(&Event::FileFinish));
    assert_eq!(
        stream.events.iter().filter(|event| matches!(event, Event::AckRead(_))).count(),
        0
    );
}

#[test]
fn rolling_ack_end_to_end_commits_verified_file() {
    let _env = RollingEnv::set(None);
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let chunks = 18u64;
    let total = write_source(&source, chunks);
    let destination = dir.path().join("out");
    fs::create_dir_all(&destination).unwrap();
    let recv_journal_path = dir.path().join("recv.sqlite");
    let send_journal_path = dir.path().join("send.sqlite");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let recv_journal_for_thread = recv_journal_path.clone();
    let dest_for_thread = destination.clone();
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&recv_journal_for_thread).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_nodelay(true).unwrap();
        receive_files_with_journal(&mut stream, &dest_for_thread, &journal)
    });
    let sender_journal = Journal::open(&send_journal_path).unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    let sent = send_files_with_journal(
        &mut stream,
        std::slice::from_ref(&source),
        &SendConfig { rolling_ack: true, ..Default::default() },
        &sender_journal,
    )
    .unwrap();
    let received = receiver.join().unwrap().unwrap();
    assert_eq!(sent.committed_bytes, total);
    assert_eq!(received.committed_bytes, total);
    assert_eq!(sent.files[0].sha256, received.files[0].sha256);
    assert_eq!(received.files[0].committed_path, "source.bin");
    let committed = destination.join("source.bin");
    assert!(files_equal(&source, &committed), "committed file differs from source");

    let sender_journal = Journal::open(&send_journal_path).unwrap();
    let sender_transfer = sender_journal.latest_transfer("send").unwrap().unwrap();
    let sender_files = sender_journal.list_files(&sender_transfer.transfer_id).unwrap();
    assert!(sender_files[0].committed);
    assert_eq!(sender_files[0].durable_offset, total);

    let recv_journal = Journal::open(&recv_journal_path).unwrap();
    let recv_transfer = recv_journal.latest_transfer("receive").unwrap().unwrap();
    let recv_files = recv_journal.list_files(&recv_transfer.transfer_id).unwrap();
    assert!(recv_files[0].committed);
    assert_eq!(recv_files[0].durable_offset, total);
    assert_eq!(recv_files[0].status, "committed");
}
