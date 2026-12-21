use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use ftx_core::{
    receive_files_with_journal, send_files_with_journal, Journal, SendConfig, StreamingSha256,
    CHUNK_SIZE, STATE_FORMAT_V1,
};
use ftx_protocol::*;
use ftx_storage::{FileRecord, TransferRecord};

fn send_message<W: Write, T: serde::Serialize>(stream: &mut W, frame_type: FrameType, message: &T) {
    let frame = Frame::new(frame_type, message, Vec::new()).unwrap();
    write_frame(stream, &frame).unwrap();
}

fn recv_expect<R: Read>(stream: &mut R, expected: FrameType) -> Frame {
    let frame = read_frame(stream).unwrap().expect("frame");
    assert_eq!(frame.frame_type, expected);
    frame
}

#[test]
fn resumes_after_first_chunk() {
    check_resume("resume.bin");
}

#[test]
fn resumes_nested_path_after_first_chunk() {
    check_resume("Photos/2026/resume.bin");
}

fn check_resume(relative: &str) {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let journal_dir = tempfile::tempdir().unwrap();
    let source_path = source_dir.path().join("resume.bin");
    let mut content = vec![0u8; CHUNK_SIZE as usize + 2048];
    let mut state = 0x1234_5678u32;
    for byte in content.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    fs::write(&source_path, &content).unwrap();

    let sender_journal_path = journal_dir.path().join("sender.sqlite");
    let receiver_journal_path = journal_dir.path().join("receiver.sqlite");

    // First attempt: accept the offer, write one chunk, acknowledge it, then vanish.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_journal = receiver_journal_path.clone();
    let interrupter = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let hello: Hello = recv_expect(&mut stream, FrameType::Hello).parse().unwrap();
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
        let caps: Capabilities = recv_expect(&mut stream, FrameType::Capabilities)
            .parse()
            .unwrap();
        let _ = hello;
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
        let _ = caps;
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
        let mut state = StreamingSha256::new();
        state.update(chunk);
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
                &state.serialize(),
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
        // Drop the connection after the first durable ACK.
    });

    let mut sender_stream = TcpStream::connect(address).unwrap();
    let sender_journal = Journal::open(&sender_journal_path).unwrap();
    let first = send_files_with_journal(
        &mut sender_stream,
        std::slice::from_ref(&source_path),
        &SendConfig {
            relative_names: (relative != "resume.bin").then(|| vec![relative.to_owned()]),
            ..Default::default()
        },
        &sender_journal,
    );
    assert!(first.is_err(), "first attempt should be interrupted");
    interrupter.join().unwrap();

    // Second attempt: resume from the receiver's durable offset.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_journal = receiver_journal_path.clone();
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&receiver_journal).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        receive_files_with_journal(&mut stream, &destination, &journal)
    });
    let mut sender_stream = TcpStream::connect(address).unwrap();
    let sender_journal = Journal::open(&sender_journal_path).unwrap();
    let config = SendConfig {
        relative_names: (relative != "resume.bin").then(|| vec![relative.to_owned()]),
        resume: true,
        ..Default::default()
    };
    let sent =
        send_files_with_journal(&mut sender_stream, &[source_path], &config, &sender_journal)
            .unwrap();
    let received = receiver.join().unwrap().unwrap();
    assert_eq!(sent.transfer_id, received.transfer_id);
    assert_eq!(
        fs::read(destination_dir.path().join(relative)).unwrap(),
        content
    );
    assert_eq!(received.files[0].committed_path, relative);
}

// Local shim so the test can use the same helper name without a dependency.
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
