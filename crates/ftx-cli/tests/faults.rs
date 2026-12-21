use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const FILE_SIZE: usize = 96 * 1024 * 1024;
const CHECKPOINT: u64 = 64 * 1024 * 1024;

fn write_source(path: &Path) {
    let mut file = File::create(path).unwrap();
    let mut state = 0x1234_5678u32;
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut remaining = FILE_SIZE;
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

fn files_equal(left: &Path, right: &Path) -> bool {
    let mut left = BufReader::new(File::open(left).unwrap());
    let mut right = BufReader::new(File::open(right).unwrap());
    let mut a = vec![0u8; 64 * 1024];
    let mut b = vec![0u8; 64 * 1024];
    loop {
        let a_read = left.read(&mut a).unwrap();
        let b_read = right.read(&mut b).unwrap();
        if a_read != b_read || a[..a_read] != b[..b_read] {
            return false;
        }
        if a_read == 0 {
            return true;
        }
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn spawn_receiver(
    port: u16,
    out: &Path,
    journal: &Path,
    fault_point: Option<&str>,
    fault_offset: u64,
    extra_args: &[&str],
) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ftx"));
    command
        .args(["receive", "--listen", &format!("127.0.0.1:{port}"), "--out"])
        .arg(out)
        .arg("--journal")
        .arg(journal)
        .args(extra_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(point) = fault_point {
        command
            .env("FTX_TEST_FAULT_POINT", point)
            .env("FTX_TEST_FAULT_OFFSET", fault_offset.to_string());
    } else {
        command.env_remove("FTX_TEST_FAULT_POINT");
        command.env_remove("FTX_TEST_FAULT_OFFSET");
    }
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(line) => {
                    let listening = line.contains("listening on");
                    let _ = sender.send(line);
                    if listening {
                        // Keep draining stdout until EOF so the child cannot
                        // block on a full pipe.
                    }
                }
                Err(_) => break,
            }
        }
    });
    let line = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("receiver did not print its listening address");
    assert!(line.contains("listening on"), "{line}");
    child
}

fn spawn_sender(port: u16, source: &Path, journal: &Path, resume: bool) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ftx"));
    command
        .args(["send", "--connect", &format!("127.0.0.1:{port}")])
        .arg("--journal")
        .arg(journal)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if resume {
        command.arg("--resume");
    }
    command.arg(source);
    command.spawn().unwrap()
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("process did not exit within {timeout:?}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn output_after_exit(child: Child) -> Output {
    child.wait_with_output().unwrap()
}

fn run_case(point: &str, offset: u64) {
    run_case_with(point, offset, &[]);
}

fn run_case_with(point: &str, offset: u64, extra_args: &[&str]) {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    write_source(&source);
    let out = directory.path().join("out");
    fs::create_dir(&out).unwrap();
    let receiver_journal = directory.path().join("receiver.sqlite");
    let sender_journal = directory.path().join("sender.sqlite");
    let port = free_port();

    let mut receiver =
        spawn_receiver(port, &out, &receiver_journal, Some(point), offset, extra_args);
    let sender = spawn_sender(port, &source, &sender_journal, false);
    let receiver_status = wait_for_exit(&mut receiver, Duration::from_secs(30));
    let receiver_output = output_after_exit(receiver);
    let sender_output = output_after_exit(sender);
    assert_eq!(
        receiver_status.code(),
        Some(97),
        "fault {point} did not fire; stderr: {}",
        String::from_utf8_lossy(&receiver_output.stderr)
    );
    assert!(
        !sender_output.status.success(),
        "sender unexpectedly succeeded after injected crash"
    );

    let mut receiver = spawn_receiver(port, &out, &receiver_journal, None, 0, extra_args);
    let sender = spawn_sender(port, &source, &sender_journal, true);
    let receiver_status = wait_for_exit(&mut receiver, Duration::from_secs(30));
    let receiver_output = output_after_exit(receiver);
    let sender_output = output_after_exit(sender);
    assert!(
        sender_output.status.success(),
        "resume failed after {point}: {} / {}",
        String::from_utf8_lossy(&sender_output.stderr),
        String::from_utf8_lossy(&receiver_output.stderr)
    );
    assert!(
        receiver_status.success(),
        "receiver failed after {point}: {}",
        String::from_utf8_lossy(&receiver_output.stderr)
    );
    assert!(
        files_equal(&source, &out.join("source.bin")),
        "resumed file differs after {point}"
    );
}

#[test]
fn before_file_sync() {
    run_case("before-file-sync", CHECKPOINT);
}

#[test]
fn after_file_sync() {
    run_case("after-file-sync", CHECKPOINT);
}

#[test]
fn before_journal_commit() {
    run_case("before-journal", CHECKPOINT);
}

#[test]
fn after_journal_commit() {
    run_case("after-journal", CHECKPOINT);
}

#[test]
fn before_ack() {
    run_case("before-ack", CHECKPOINT);
}

#[test]
fn after_ack() {
    run_case("after-ack", CHECKPOINT);
}

#[test]
fn before_journal_commit_at_32_mib_checkpoint() {
    run_case_with(
        "before-journal",
        32 * 1024 * 1024,
        &["--checkpoint-mb", "32"],
    );
}

#[test]
fn after_journal_commit_at_32_mib_checkpoint() {
    run_case_with(
        "after-journal",
        32 * 1024 * 1024,
        &["--checkpoint-mb", "32"],
    );
}

#[test]
fn before_atomic_commit() {
    run_case("before-commit", FILE_SIZE as u64);
}

#[test]
fn after_atomic_commit() {
    run_case("after-commit", FILE_SIZE as u64);
}
