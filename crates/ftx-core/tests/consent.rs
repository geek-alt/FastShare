//! Receiver offer-consent hook and fail-closed behavior.

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

use ftx_core::{
    receive_files, receive_files_with_journal, send_files, with_offer_consent, CoreError, Journal,
    SendConfig,
};

type ConsentLog = Arc<Mutex<Vec<(String, u64, u64)>>>;

fn log_new() -> ConsentLog {
    Arc::new(Mutex::new(Vec::new()))
}

fn log_snapshot(log: &ConsentLog) -> Vec<(String, u64, u64)> {
    log.lock().unwrap().clone()
}

fn write_pattern(path: &Path, size: usize) {
    let mut content = vec![0u8; size];
    let mut state = 0x1234_5678u32;
    for byte in content.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    fs::write(path, content).unwrap();
}

fn run_loopback_receive() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("scope.txt");
    fs::write(&source, b"thread-local consent scope").unwrap();
    let destination = destination_dir.path().join("out");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let sender_source = source.clone();
    let sender = thread::spawn(move || {
        let mut stream = TcpStream::connect(address).unwrap();
        send_files(&mut stream, &[sender_source], &SendConfig::default())
    });
    let (mut stream, _) = listener.accept().unwrap();
    receive_files(&mut stream, &destination).unwrap();
    sender.join().unwrap().unwrap();
    assert_eq!(
        fs::read(destination.join("scope.txt")).unwrap(),
        b"thread-local consent scope"
    );
}

#[test]
fn fresh_offer_consent_receives_args_before_any_writes() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let first = source_dir.path().join("first.txt");
    let second = source_dir.path().join("second.bin");
    fs::write(&first, b"0123456789").unwrap();
    write_pattern(&second, 4096);
    let total = 10 + 4096;
    let destination = destination_dir.path().join("out");
    assert!(!destination.exists());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let consent_log = log_new();
    let consent_log_thread = Arc::clone(&consent_log);
    let destination_for_callback = destination.clone();
    let destination_for_receive = destination.clone();
    let receiver = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        with_offer_consent(
            move |name, count, total| {
                assert!(
                    !destination_for_callback.exists(),
                    "destination existed before consent"
                );
                consent_log_thread
                    .lock()
                    .unwrap()
                    .push((name.to_string(), count, total));
                true
            },
            || receive_files(&mut stream, &destination_for_receive),
        )
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let sent = send_files(&mut stream, &[first, second], &SendConfig::default()).unwrap();
    let received = receiver.join().unwrap().unwrap();
    assert_eq!(sent.transfer_id, received.transfer_id);
    assert_eq!(
        log_snapshot(&consent_log),
        vec![("first.txt".to_string(), 2, total)]
    );
    assert!(destination.join("first.txt").is_file());
    assert!(destination.join("second.bin").is_file());
}

#[test]
fn declined_offer_fails_closed_without_writes_or_accept() {
    let source_dir = tempfile::tempdir().unwrap();
    let destination_dir = tempfile::tempdir().unwrap();
    let journal_dir = tempfile::tempdir().unwrap();
    let source = source_dir.path().join("declined.bin");
    write_pattern(&source, 5000);
    let destination = destination_dir.path().join("never-created");
    let receiver_journal = journal_dir.path().join("receiver.sqlite");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let consent_log = log_new();
    let consent_log_thread = Arc::clone(&consent_log);
    let destination_for_callback = destination.clone();
    let destination_for_receive = destination.clone();
    let receiver_journal_thread = receiver_journal.clone();
    let receiver = thread::spawn(move || {
        let journal = Journal::open(&receiver_journal_thread).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let result = with_offer_consent(
            move |name, count, total| {
                assert!(!destination_for_callback.exists());
                consent_log_thread
                    .lock()
                    .unwrap()
                    .push((name.to_string(), count, total));
                false
            },
            || receive_files_with_journal(&mut stream, &destination_for_receive, &journal),
        );
        (result, journal)
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let sent = send_files(&mut stream, &[source], &SendConfig::default());
    let (received, journal) = receiver.join().unwrap();
    assert!(sent.is_err(), "sender must not succeed after decline");
    assert!(
        matches!(received, Err(CoreError::Rejected(_))),
        "receiver must report rejection, got {received:?}"
    );
    assert_eq!(
        log_snapshot(&consent_log),
        vec![("declined.bin".to_string(), 1, 5000)]
    );
    assert!(
        !destination.exists(),
        "declined offer created the destination directory"
    );
    assert!(
        journal.latest_transfer("receive").unwrap().is_none(),
        "declined offer wrote a receive journal record"
    );
}

#[test]
fn offer_consent_scope_is_thread_local_and_restores_on_panic() {
    let outer = log_new();
    let inner = log_new();
    let panicking = log_new();
    let outer_cb = Arc::clone(&outer);
    let inner_cb = Arc::clone(&inner);
    let panicking_cb = Arc::clone(&panicking);

    with_offer_consent(
        move |name, count, total| {
            outer_cb
                .lock()
                .unwrap()
                .push((name.to_string(), count, total));
            true
        },
        || {
            with_offer_consent(
                move |name, count, total| {
                    inner_cb
                        .lock()
                        .unwrap()
                        .push((name.to_string(), count, total));
                    true
                },
                run_loopback_receive,
            );
            assert_eq!(log_snapshot(&inner).len(), 1);
            assert!(log_snapshot(&outer).is_empty());

            // Another thread does not inherit this thread's consent observer.
            let outer_before = log_snapshot(&outer).len();
            thread::spawn(run_loopback_receive).join().unwrap();
            assert_eq!(log_snapshot(&outer).len(), outer_before);

            let guard = AssertUnwindSafe(|| {
                with_offer_consent(
                    move |name, count, total| {
                        panicking_cb
                            .lock()
                            .unwrap()
                            .push((name.to_string(), count, total));
                        true
                    },
                    || {
                        run_loopback_receive();
                        panic!("intentional consent panic");
                    },
                );
            });
            assert!(std::panic::catch_unwind(guard).is_err());
            assert_eq!(log_snapshot(&panicking).len(), 1);
            assert!(log_snapshot(&outer).is_empty());

            // Outer consent observer is active again after unwinding.
            run_loopback_receive();
            assert_eq!(log_snapshot(&outer).len(), 1);
            assert_eq!(log_snapshot(&panicking).len(), 1);
        },
    );
    assert_eq!(log_snapshot(&outer).len(), 1);
    assert_eq!(log_snapshot(&inner).len(), 1);
}

