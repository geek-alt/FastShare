//! v0.3.0 CLI security defaults: implicit TLS on non-loopback/discovery/VPN/pins,
//! pre-bind pin validation, and loopback-only legacy plain TCP.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn ftx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ftx"))
}

fn write_source(path: &Path, size: usize) {
    let mut file = File::create(path).unwrap();
    let mut block = vec![0u8; 64 * 1024];
    let mut state = 0x1234_5678u32;
    for byte in &mut block {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    let mut remaining = size;
    while remaining > 0 {
        let count = block.len().min(remaining);
        file.write_all(&block[..count]).unwrap();
        remaining -= count;
    }
}

fn files_equal(left: &Path, right: &Path) -> bool {
    let mut left = BufReader::new(File::open(left).unwrap());
    let mut right = BufReader::new(File::open(right).unwrap());
    let mut a = vec![0u8; 64 * 1024];
    let mut b = vec![0u8; 64 * 1024];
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

fn fingerprint(identity: &Path) -> String {
    let output = ftx()
        .args(["identity", "--identity"])
        .arg(identity)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "identity failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("process did not exit within {timeout:?}");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn run_with_timeout(mut command: Command, timeout: Duration) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn ftx");
    wait_for_exit(&mut child, timeout);
    child.wait_with_output().expect("collect ftx output")
}

struct ReceiverProc {
    child: Child,
    lines: mpsc::Receiver<String>,
    reader: Option<thread::JoinHandle<Vec<String>>>,
}

impl ReceiverProc {
    fn spawn(mut command: Command) -> Self {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn receiver");
        let stdout = child.stdout.take().expect("receiver stdout");
        let (sender, lines) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut collected = Vec::new();
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let _ = sender.send(line.clone());
                collected.push(line);
            }
            collected
        });
        Self {
            child,
            lines,
            reader: Some(reader),
        }
    }

    fn wait_for_listening(&self, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                panic!("receiver did not print a listening line");
            }
            match self.lines.recv_timeout(remaining) {
                Ok(line) if line.contains("listening on") => return line,
                Ok(_) => continue,
                Err(_) => panic!("receiver exited before printing a listening line"),
            }
        }
    }

    fn finish(mut self, timeout: Duration) -> (ExitStatus, Vec<String>, String) {
        let status = wait_for_exit(&mut self.child, timeout);
        let output = self.child.wait_with_output().expect("receiver output");
        let lines = self
            .reader
            .take()
            .expect("reader handle")
            .join()
            .expect("reader thread");
        (
            status,
            lines,
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}

fn listening_address(line: &str) -> String {
    line.split_whitespace()
        .find(|part| part.starts_with("127.0.0.1:") || part.starts_with("0.0.0.0:"))
        .unwrap_or_else(|| panic!("no listening address in {line:?}"))
        .to_string()
}

#[test]
fn receiver_rejects_missing_or_invalid_pin_before_bind_or_advertise() {
    let invalid_long = format!("{}zz", "a".repeat(62));
    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec!["--listen".into(), "0.0.0.0:0".into()],
            "--peer is required",
        ),
        (
            vec![
                "--listen".into(),
                "0.0.0.0:0".into(),
                "--advertise".into(),
            ],
            "--peer is required",
        ),
        (
            vec![
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--advertise".into(),
            ],
            "--peer is required",
        ),
        (
            vec![
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--vpn-only".into(),
            ],
            "--peer is required",
        ),
        (
            vec!["--listen".into(), "127.0.0.1:0".into(), "--tls".into()],
            "--peer is required with --tls",
        ),
        (
            vec!["--listen".into(), "127.0.0.1:0".into(), "--quic".into()],
            "--peer is required with --quic",
        ),
        (
            vec![
                "--listen".into(),
                "0.0.0.0:0".into(),
                "--advertise".into(),
                "--peer".into(),
                "bogus".into(),
            ],
            "invalid --peer pin",
        ),
        (
            vec![
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--peer".into(),
                "bogus".into(),
            ],
            "invalid --peer pin",
        ),
        (
            vec![
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--peer".into(),
                "a".repeat(63),
            ],
            "invalid --peer pin",
        ),
        (
            vec![
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--peer".into(),
                invalid_long,
            ],
            "invalid --peer pin",
        ),
        (
            vec![
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--peer".into(),
                String::new(),
            ],
            "invalid --peer pin",
        ),
    ];

    for (args, expected) in cases {
        let directory = tempfile::tempdir().unwrap();
        let identity = directory.path().join("identity");
        let out = directory.path().join("out");
        fs::create_dir(&out).unwrap();
        let mut command = ftx();
        command
            .arg("receive")
            .args(&args)
            .arg("--out")
            .arg(&out)
            .arg("--identity")
            .arg(&identity);
        let output = run_with_timeout(command, Duration::from_secs(10));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "{args:?} unexpectedly succeeded: {stdout}"
        );
        assert!(
            !stdout.contains("listening on") && !stdout.contains("advertising"),
            "{args:?} printed service output before rejecting pin: {stdout}"
        );
        assert!(
            stderr.contains(expected),
            "{args:?}: expected {expected:?} in stderr, got: {stderr}"
        );
        assert!(
            !identity.exists(),
            "{args:?} loaded an identity before rejecting the pin"
        );
    }
}

#[test]
fn sender_rejects_missing_or_invalid_pin_before_connect() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    write_source(&source, 4096);
    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "send".into(),
                "--connect".into(),
                "203.0.113.1:9".into(),
                "--timeout".into(),
                "1".into(),
            ],
            "--peer",
        ),
        (
            vec![
                "send".into(),
                "--connect".into(),
                "203.0.113.1:9".into(),
                "--timeout".into(),
                "1".into(),
                "--peer".into(),
                "bogus".into(),
            ],
            "invalid --peer pin",
        ),
        (
            vec![
                "send".into(),
                "--connect".into(),
                "127.0.0.1:1".into(),
                "--peer".into(),
                "bogus".into(),
            ],
            "invalid --peer pin",
        ),
        (
            vec![
                "send".into(),
                "--connect".into(),
                "127.0.0.1:1".into(),
                "--bind".into(),
                "0.0.0.0".into(),
                "--timeout".into(),
                "1".into(),
            ],
            "--peer",
        ),
    ];

    for (index, (args, expected)) in cases.into_iter().enumerate() {
        let identity = directory.path().join(format!("identity-{index}"));
        let mut command = ftx();
        command
            .args(&args)
            .arg("--identity")
            .arg(&identity)
            .arg(&source);
        let output = run_with_timeout(command, Duration::from_secs(10));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "{args:?} unexpectedly succeeded: {stdout}"
        );
        assert!(
            !stdout.contains("connected to") && !stdout.contains("binding outgoing"),
            "{args:?} attempted the connection before rejecting pin: {stdout}"
        );
        assert!(
            stderr.contains(expected),
            "{args:?}: expected {expected:?} in stderr, got: {stderr}"
        );
        assert!(
            !identity.exists(),
            "{args:?} loaded an identity before rejecting the pin"
        );
    }
}

#[test]
fn loopback_peer_enables_implicit_tls() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    write_source(&source, 256 * 1024);
    let out = directory.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity = directory.path().join("recv-id");
    let send_identity = directory.path().join("send-id");
    let recv_fingerprint = fingerprint(&recv_identity);
    let send_fingerprint = fingerprint(&send_identity);

    let mut receiver_command = ftx();
    receiver_command
        .args(["receive", "--listen", "127.0.0.1:0", "--out"])
        .arg(&out)
        .arg("--peer")
        .arg(&send_fingerprint)
        .arg("--identity")
        .arg(&recv_identity);
    let receiver = ReceiverProc::spawn(receiver_command);
    let address = listening_address(&receiver.wait_for_listening(Duration::from_secs(10)));

    let mut sender_command = ftx();
    sender_command
        .args(["send", "--connect", &address, "--peer"])
        .arg(&recv_fingerprint)
        .arg("--identity")
        .arg(&send_identity)
        .arg(&source);
    let sender_output = run_with_timeout(sender_command, Duration::from_secs(30));
    let sender_stdout = String::from_utf8_lossy(&sender_output.stdout);
    assert!(
        sender_output.status.success(),
        "implicit TLS sender failed: {sender_stdout} {}",
        String::from_utf8_lossy(&sender_output.stderr)
    );

    let (receiver_status, receiver_lines, receiver_stderr) =
        receiver.finish(Duration::from_secs(30));
    assert!(
        receiver_status.success(),
        "implicit TLS receiver failed: {receiver_stderr}"
    );
    assert!(
        files_equal(&source, &out.join("source.bin")),
        "implicit TLS transfer corrupted the file"
    );
    let receiver_stdout = receiver_lines.join("\n");
    assert!(
        sender_stdout.contains("identity fingerprint")
            && receiver_stdout.contains("identity fingerprint"),
        "expected TLS handshake output without --tls; sender: {sender_stdout}; receiver: {receiver_stdout}"
    );
}

#[test]
fn non_loopback_listen_with_pin_uses_implicit_tls() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    write_source(&source, 128 * 1024);
    let out = directory.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity = directory.path().join("recv-id");
    let send_identity = directory.path().join("send-id");
    let recv_fingerprint = fingerprint(&recv_identity);
    let send_fingerprint = fingerprint(&send_identity);

    let mut receiver_command = ftx();
    receiver_command
        .args(["receive", "--listen", "0.0.0.0:0", "--out"])
        .arg(&out)
        .arg("--peer")
        .arg(&send_fingerprint)
        .arg("--identity")
        .arg(&recv_identity);
    let receiver = ReceiverProc::spawn(receiver_command);
    let bound = listening_address(&receiver.wait_for_listening(Duration::from_secs(10)));
    let port = bound.rsplit_once(':').expect("bound port").1;
    let address = format!("127.0.0.1:{port}");

    let mut sender_command = ftx();
    sender_command
        .args(["send", "--connect", &address, "--peer"])
        .arg(&recv_fingerprint)
        .arg("--identity")
        .arg(&send_identity)
        .arg(&source);
    let sender_output = run_with_timeout(sender_command, Duration::from_secs(30));
    assert!(
        sender_output.status.success(),
        "sender to non-loopback listener failed: {}",
        String::from_utf8_lossy(&sender_output.stderr)
    );

    let (receiver_status, receiver_lines, receiver_stderr) =
        receiver.finish(Duration::from_secs(30));
    assert!(
        receiver_status.success(),
        "non-loopback listener failed: {receiver_stderr}"
    );
    assert!(files_equal(&source, &out.join("source.bin")));
    assert!(
        receiver_lines
            .iter()
            .any(|line| line.contains("identity fingerprint")),
        "receiver did not run TLS: {}",
        receiver_lines.join("\n")
    );
}

#[test]
fn loopback_legacy_plain_remains_without_pin() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    write_source(&source, 128 * 1024);
    let out = directory.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity = directory.path().join("recv-id");
    let send_identity = directory.path().join("send-id");

    let mut receiver_command = ftx();
    receiver_command
        .args(["receive", "--listen", "127.0.0.1:0", "--out"])
        .arg(&out)
        .arg("--identity")
        .arg(&recv_identity);
    let receiver = ReceiverProc::spawn(receiver_command);
    let address = listening_address(&receiver.wait_for_listening(Duration::from_secs(10)));

    let mut sender_command = ftx();
    sender_command
        .args(["send", "--connect", &address, "--identity"])
        .arg(&send_identity)
        .arg(&source);
    let sender_output = run_with_timeout(sender_command, Duration::from_secs(30));
    let sender_stdout = String::from_utf8_lossy(&sender_output.stdout);
    assert!(
        sender_output.status.success(),
        "legacy plain loopback sender failed: {sender_stdout} {}",
        String::from_utf8_lossy(&sender_output.stderr)
    );

    let (receiver_status, receiver_lines, receiver_stderr) =
        receiver.finish(Duration::from_secs(30));
    assert!(
        receiver_status.success(),
        "legacy plain loopback receiver failed: {receiver_stderr}"
    );
    assert!(files_equal(&source, &out.join("source.bin")));
    let receiver_stdout = receiver_lines.join("\n");
    assert!(
        !sender_stdout.contains("identity fingerprint")
            && !receiver_stdout.contains("identity fingerprint"),
        "plain loopback unexpectedly ran TLS; sender: {sender_stdout}; receiver: {receiver_stdout}"
    );
    assert!(
        !recv_identity.exists() && !send_identity.exists(),
        "plain loopback should not load identities"
    );
}

#[test]
fn pinned_receiver_does_not_downgrade_to_plain() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    write_source(&source, 4096);
    let out = directory.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity = directory.path().join("recv-id");
    let send_identity = directory.path().join("send-id");
    let send_fingerprint = fingerprint(&send_identity);

    let mut receiver_command = ftx();
    receiver_command
        .args(["receive", "--listen", "127.0.0.1:0", "--out"])
        .arg(&out)
        .arg("--peer")
        .arg(&send_fingerprint)
        .arg("--identity")
        .arg(&recv_identity);
    let receiver = ReceiverProc::spawn(receiver_command);
    let address = listening_address(&receiver.wait_for_listening(Duration::from_secs(10)));

    let mut plain_sender = ftx();
    plain_sender
        .args(["send", "--connect", &address, "--timeout", "2"])
        .arg(&source);
    let _sender_output = run_with_timeout(plain_sender, Duration::from_secs(15));
    let (receiver_status, _receiver_lines, receiver_stderr) =
        receiver.finish(Duration::from_secs(15));
    assert!(
        !receiver_status.success(),
        "pinned receiver accepted a legacy plain sender"
    );
    assert!(
        receiver_stderr.contains("TLS"),
        "expected a TLS rejection, got: {receiver_stderr}"
    );
    assert!(
        !out.join("source.bin").exists(),
        "plaintext sender wrote a file into a pinned receiver"
    );
}

#[test]
fn quic_loopback_with_pin_is_preserved() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source.bin");
    write_source(&source, 128 * 1024);
    let out = directory.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity = directory.path().join("recv-id");
    let send_identity = directory.path().join("send-id");
    let recv_fingerprint = fingerprint(&recv_identity);
    let send_fingerprint = fingerprint(&send_identity);

    let mut receiver_command = ftx();
    receiver_command
        .args(["receive", "--quic", "--listen", "127.0.0.1:0", "--out"])
        .arg(&out)
        .arg("--peer")
        .arg(&send_fingerprint)
        .arg("--identity")
        .arg(&recv_identity);
    let receiver = ReceiverProc::spawn(receiver_command);
    let address = listening_address(&receiver.wait_for_listening(Duration::from_secs(10)));

    let mut sender_command = ftx();
    sender_command
        .args(["send", "--quic", "--connect", &address, "--peer"])
        .arg(&recv_fingerprint)
        .arg("--identity")
        .arg(&send_identity)
        .arg(&source);
    let sender_output = run_with_timeout(sender_command, Duration::from_secs(30));
    assert!(
        sender_output.status.success(),
        "QUIC sender failed: {}",
        String::from_utf8_lossy(&sender_output.stderr)
    );

    let (receiver_status, receiver_lines, receiver_stderr) =
        receiver.finish(Duration::from_secs(30));
    assert!(
        receiver_status.success(),
        "QUIC receiver failed: {receiver_stderr}"
    );
    assert!(files_equal(&source, &out.join("source.bin")));
    assert!(
        receiver_lines
            .iter()
            .any(|line| line.contains("listening on") && line.contains("(QUIC)")),
        "QUIC receiver did not stay in QUIC mode: {}",
        receiver_lines.join("\n")
    );
}

#[test]
fn help_documents_security_default_and_loopback_plain() {
    for subcommand in ["send", "receive"] {
        let mut command = ftx();
        command.args([subcommand, "--help"]);
        let output = run_with_timeout(command, Duration::from_secs(10));
        assert!(
            output.status.success(),
            "{subcommand} --help failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout).to_lowercase();
        assert!(text.contains("tls"), "{subcommand} help omits TLS: {text}");
        assert!(
            text.contains("loopback"),
            "{subcommand} help omits loopback plain restriction: {text}"
        );
        assert!(
            text.contains("legacy plain"),
            "{subcommand} help omits legacy plain wording: {text}"
        );
        assert!(
            text.contains("--peer"),
            "{subcommand} help omits the trusted pin requirement: {text}"
        );
    }
}
