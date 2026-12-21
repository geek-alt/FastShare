use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;

use ftx_core::{
    receive_files, receive_files_with_journal, receive_files_with_journal_policy, send_files,
    send_files_with_journal, Journal, ReceiveConfig, SendConfig,
};
use ftx_protocol::{write_frame, Bytes, Data, Frame, FrameType};

fn roundtrip(files: Vec<(String, Vec<u8>)>) {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let mut paths = Vec::new();
    for (name, content) in &files {
        let path = source_dir.path().join(name);
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(content).unwrap();
        paths.push(path);
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        receive_files(&mut stream, &destination)
    });

    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    let sent = send_files(&mut stream, &paths, &SendConfig::default()).unwrap();
    let received = receiver.join().unwrap().unwrap();

    assert_eq!(sent.transfer_id, received.transfer_id);
    assert_eq!(sent.files.len(), files.len());
    assert_eq!(received.files.len(), files.len());

    for (name, content) in files {
        let path = destination_dir.path().join(&name);
        assert_eq!(fs::read(&path).unwrap(), content, "{name}");
    }
}

#[test]
fn transfers_small_file() {
    roundtrip(vec![("hello.txt".into(), b"hello world".to_vec())]);
}

#[test]
fn transfers_empty_file() {
    roundtrip(vec![("empty.bin".into(), Vec::new())]);
}

#[test]
fn transfers_multiple_files() {
    roundtrip(vec![
        ("one.txt".into(), b"one".to_vec()),
        ("two.bin".into(), vec![0u8; 1024]),
    ]);
}

#[test]
fn transfers_multichunk_file() {
    let mut content = vec![0u8; ftx_core::CHUNK_SIZE as usize + 123];
    for (index, byte) in content.iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    roundtrip(vec![("large.bin".into(), content)]);
}

#[test]
fn collision_renames_without_overwrite() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("same.txt");
    fs::write(&source, b"new content").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let existing = destination.join("same.txt");
    fs::write(&existing, b"old content").unwrap();

    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        receive_files(&mut stream, &destination)
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let sent = send_files(
        &mut stream,
        &[PathBuf::from(&source)],
        &SendConfig::default(),
    )
    .unwrap();
    let received = receiver.join().unwrap().unwrap();

    assert_eq!(fs::read(&existing).unwrap(), b"old content");
    assert_eq!(sent.files[0].committed_path, "same (1).txt");
    assert_eq!(received.files[0].committed_path, "same (1).txt");
    assert_eq!(
        fs::read(destination_dir.path().join("same (1).txt")).unwrap(),
        b"new content"
    );
}

#[test]
fn retries_after_hash_mismatch() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let journal_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("retry.txt");
    fs::write(&source, b"retry me").unwrap();
    let sender_journal_path = journal_dir.path().join("sender.sqlite");
    let receiver_journal_path = journal_dir.path().join("receiver.sqlite");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_journal = receiver_journal_path.clone();
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&receiver_journal).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        receive_files_with_journal(&mut stream, &destination, &journal)
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let sender_journal = Journal::open(&sender_journal_path).unwrap();
    let config = SendConfig {
        corrupt_first_attempt: true,
        ..Default::default()
    };
    let sent = send_files_with_journal(
        &mut stream,
        std::slice::from_ref(&source),
        &config,
        &sender_journal,
    )
    .unwrap();
    let received = receiver.join().unwrap().unwrap();
    assert_eq!(sent.transfer_id, received.transfer_id);
    assert_eq!(
        fs::read(destination_dir.path().join("retry.txt")).unwrap(),
        b"retry me"
    );

    let receiver_journal = Journal::open(&receiver_journal_path).unwrap();
    let transfer = receiver_journal
        .latest_transfer("receive")
        .unwrap()
        .unwrap();
    let files = receiver_journal.list_files(&transfer.transfer_id).unwrap();
    assert_eq!(files[0].attempt, 1);
    assert!(files[0].committed);
}

#[test]
fn skips_collision_when_requested() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let journal_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("skip.txt");
    fs::write(&source, b"new content").unwrap();
    let existing = destination_dir.path().join("skip.txt");
    fs::write(&existing, b"old content").unwrap();
    let sender_journal_path = journal_dir.path().join("sender.sqlite");
    let receiver_journal_path = journal_dir.path().join("receiver.sqlite");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_journal = receiver_journal_path.clone();
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&receiver_journal).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        receive_files_with_journal_policy(
            &mut stream,
            &destination,
            &journal,
            &ReceiveConfig {
                collision_policy: 1,
                ..Default::default()
            },
        )
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let sender_journal = Journal::open(&sender_journal_path).unwrap();
    let sent = send_files_with_journal(
        &mut stream,
        std::slice::from_ref(&source),
        &SendConfig::default(),
        &sender_journal,
    )
    .unwrap();
    let received = receiver.join().unwrap().unwrap();
    assert_eq!(sent.transfer_id, received.transfer_id);
    assert!(sent.files[0].skipped);
    assert!(received.files[0].skipped);
    assert_eq!(fs::read(&existing).unwrap(), b"old content");

    let receiver_journal = Journal::open(&receiver_journal_path).unwrap();
    let transfer = receiver_journal
        .latest_transfer("receive")
        .unwrap()
        .unwrap();
    let files = receiver_journal.list_files(&transfer.transfer_id).unwrap();
    assert_eq!(files[0].status, "skipped");
    assert_eq!(files[0].skip_reason, Some(0x000F));
}

#[test]
fn rejects_data_before_hello() {
    let destination_dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        receive_files(&mut stream, &destination)
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let data = Data {
        transfer_id: Bytes::from(vec![0u8; 16]),
        file_id: Bytes::from(vec![1u8; 16]),
        attempt: 0,
        chunk_index: 0,
        offset: 0,
        uncompressed_length: 1,
        codec: 0,
        chunk_blake3: Bytes::from(vec![2u8; 32]),
    };
    let frame = Frame::new(FrameType::Data, &data, vec![0u8]).unwrap();
    write_frame(&mut stream, &frame).unwrap();
    let result = receiver.join().unwrap();
    assert!(result.is_err(), "receiver accepted DATA before HELLO");
}

#[test]
fn journaled_transfer_records_committed_files() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let journal_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("journaled.txt");
    fs::write(&source, b"journaled content").unwrap();
    let sender_journal_path = journal_dir.path().join("sender.sqlite");
    let receiver_journal_path = journal_dir.path().join("receiver.sqlite");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let destination = destination_dir.path().to_path_buf();
    let receiver_journal = receiver_journal_path.clone();
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&receiver_journal).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        receive_files_with_journal(&mut stream, &destination, &journal)
    });

    let mut stream = TcpStream::connect(address).unwrap();
    let sender_journal = Journal::open(&sender_journal_path).unwrap();
    let sent = send_files_with_journal(
        &mut stream,
        &[source],
        &SendConfig::default(),
        &sender_journal,
    )
    .unwrap();
    let received = receiver.join().unwrap().unwrap();
    assert_eq!(sent.transfer_id, received.transfer_id);

    let sender_journal = Journal::open(&sender_journal_path).unwrap();
    let sender_transfer = sender_journal.latest_transfer("send").unwrap().unwrap();
    assert_eq!(sender_transfer.transfer_id, sent.transfer_id);
    let sender_files = sender_journal
        .list_files(&sender_transfer.transfer_id)
        .unwrap();
    assert_eq!(sender_files.len(), 1);
    assert!(sender_files[0].committed);

    let receiver_journal = Journal::open(&receiver_journal_path).unwrap();
    let receiver_transfer = receiver_journal
        .latest_transfer("receive")
        .unwrap()
        .unwrap();
    assert_eq!(receiver_transfer.transfer_id, received.transfer_id);
    let receiver_files = receiver_journal
        .list_files(&receiver_transfer.transfer_id)
        .unwrap();
    assert_eq!(receiver_files.len(), 1);
    assert!(receiver_files[0].committed);
    assert_eq!(receiver_files[0].status, "committed");
    assert_eq!(
        fs::read(destination_dir.path().join("journaled.txt")).unwrap(),
        b"journaled content"
    );
}

#[test]
fn native_tree_roundtrip_with_duplicate_leaf_names_and_no_archive() {
    let source = tempfile::tempdir().unwrap();
    let dest = tempfile::tempdir().unwrap();
    let root = source.path().join("Pictures");
    for name in ["one", "two"] {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("photo.jpg"), name).unwrap();
    }
    fs::write(root.join("empty.txt"), []).unwrap();
    let (paths, names) = ftx_core::scan_folder(&root).unwrap();
    assert_eq!(names, ["Pictures/empty.txt", "Pictures/one/photo.jpg", "Pictures/two/photo.jpg"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let target = dest.path().to_owned();
    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        receive_files(&mut stream, &target).unwrap()
    });
    let config = SendConfig { relative_names: Some(names), ..Default::default() };
    let mut stream = TcpStream::connect(address).unwrap();
    let sent = send_files(&mut stream, &paths, &config).unwrap();
    let received = receiver.join().unwrap();
    assert_eq!(sent.files.len(), 3);
    assert_eq!(received.files.len(), 3);
    for (a,b) in sent.files.iter().zip(received.files) {
        assert_eq!(a.sha256,b.sha256);
        assert_eq!(fs::read(dest.path().join(&a.path)).unwrap(),fs::read(source.path().join(&a.path)).unwrap());
    }
}

#[test]
fn native_tree_rejects_empty_or_non_directory() {
    let root = tempfile::tempdir().unwrap();
    assert!(ftx_core::scan_folder(root.path()).is_err());
    let file = root.path().join("test.txt");
    fs::write(&file,b"x").unwrap();
    assert!(ftx_core::scan_folder(&file).is_err());
}

#[test]
fn tree_names_preserve_unicode_and_reject_traversal_before_offer() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path().join("旅行");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("café.txt"), b"sample").unwrap();
    let (paths, names) = ftx_core::scan_folder(&root).unwrap();
    assert_eq!(names, ["旅行/café.txt"]);
    let mut stream = std::io::Cursor::new(Vec::new());
    let config = SendConfig {
        relative_names: Some(vec!["../escape".into()]),
        ..Default::default()
    };
    assert!(send_files(&mut stream, &paths, &config).is_err());
    assert!(stream.into_inner().is_empty());
}
