//! Opt-in --require-local-ip guard: loopback-only live checks plus
//! pre-connect/pre-bind rejection checks. No test mutates interfaces or routes.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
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
    fs::metadata(left).unwrap().len() == fs::metadata(right).unwrap().len()
        && fs::read(left).unwrap() == fs::read(right).unwrap()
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

fn wait_for_exit(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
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
    child.wait_with_output().expect("collect output")
}

struct Receiver {
    child: Child,
    lines: mpsc::Receiver<String>,
    reader: Option<thread::JoinHandle<Vec<String>>>,
}

impl Receiver {
    fn spawn(mut command: Command) -> Self {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn receiver");
        let stdout = child.stdout.take().expect("stdout");
        let (tx, lines) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut collected = Vec::new();
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let _ = tx.send(line.clone());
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
                Err(_) => panic!("receiver exited before listening"),
            }
        }
    }

    fn finish(mut self, timeout: Duration) -> (std::process::ExitStatus, Vec<String>, String) {
        let status = wait_for_exit(&mut self.child, timeout);
        let output = self.child.wait_with_output().expect("receiver output");
        let lines = self
            .reader
            .take()
            .expect("reader")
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
        .find(|part| part.starts_with("127.0.0.1:"))
        .unwrap_or_else(|| panic!("no listening address in {line:?}"))
        .to_string()
}

#[test]
fn guarded_loopback_tls_transfer_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    write_source(&source, 128 * 1024);
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity = dir.path().join("recv-id");
    let send_identity = dir.path().join("send-id");
    let recv_fp = fingerprint(&recv_identity);
    let send_fp = fingerprint(&send_identity);

    let mut receiver_command = ftx();
    receiver_command
        .args(["receive", "--listen", "127.0.0.1:0", "--out"])
        .arg(&out)
        .args(["--peer", &send_fp, "--require-local-ip", "127.0.0.1"])
        .arg("--identity")
        .arg(&recv_identity);
    let receiver = Receiver::spawn(receiver_command);
    let address = listening_address(&receiver.wait_for_listening(Duration::from_secs(10)));

    let mut sender_command = ftx();
    sender_command
        .args(["send", "--connect", &address, "--peer", &recv_fp])
        .args(["--require-local-ip", "127.0.0.1"])
        .arg("--identity")
        .arg(&send_identity)
        .arg(&source);
    let sender_output = run_with_timeout(sender_command, Duration::from_secs(30));
    assert!(
        sender_output.status.success(),
        "guarded sender failed: {}",
        String::from_utf8_lossy(&sender_output.stderr)
    );
    let (receiver_status, receiver_lines, receiver_stderr) =
        receiver.finish(Duration::from_secs(30));
    assert!(
        receiver_status.success(),
        "guarded receiver failed: {receiver_stderr}"
    );
    assert!(files_equal(&source, &out.join("source.bin")));
    let stdout = String::from_utf8_lossy(&sender_output.stdout);
    assert!(
        stdout.contains("identity fingerprint"),
        "guard must force TLS"
    );
    assert!(
        receiver_lines
            .iter()
            .any(|line| line.contains("identity fingerprint")),
        "receiver must authenticate before transfer"
    );
}

#[test]
fn guarded_send_rejects_configuration_before_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    write_source(&source, 1024);
    let identity = dir.path().join("identity");
    let pin = "a".repeat(64);

    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "send".into(),
                "--connect".into(),
                "127.0.0.1:9".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
            ],
            "--peer is required",
        ),
        (
            vec![
                "send".into(),
                "--connect".into(),
                "127.0.0.1:9".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
                "--peer".into(),
                "bogus".into(),
            ],
            "invalid --peer pin",
        ),
        (
            vec![
                "send".into(),
                "--connect".into(),
                "127.0.0.1:9".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
                "--peer".into(),
                pin.clone(),
                "--vpn-only".into(),
            ],
            "--vpn-only",
        ),
        (
            vec![
                "send".into(),
                "--connect".into(),
                "127.0.0.1:9".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
                "--peer".into(),
                pin.clone(),
                "--quic".into(),
            ],
            "--quic",
        ),
        (
            vec![
                "send".into(),
                "--connect".into(),
                "127.0.0.1:9".into(),
                "--require-local-ip".into(),
                "127.0.0.2".into(),
                "--bind".into(),
                "127.0.0.1".into(),
                "--peer".into(),
                pin.clone(),
            ],
            "--bind 127.0.0.1 does not match --require-local-ip 127.0.0.2",
        ),
        (
            vec![
                "send".into(),
                "--connect".into(),
                "127.0.0.1:9".into(),
                "--require-local-ip".into(),
                "127.0.0.2".into(),
                "--peer".into(),
                pin.clone(),
            ],
            "no numeric peer candidate has an OS route",
        ),
        (
            vec![
                "send".into(),
                "--connect".into(),
                "127.0.0.1:9".into(),
                "--require-local-ip".into(),
                "0.0.0.0".into(),
                "--peer".into(),
                pin.clone(),
            ],
            "wildcard",
        ),
    ];

    for (args, expected) in cases {
        let mut command = ftx();
        command
            .args(&args)
            .arg("--identity")
            .arg(&identity)
            .arg("--timeout")
            .arg("1")
            .arg(&source);
        let output = run_with_timeout(command, Duration::from_secs(10));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
        assert!(
            stderr.contains(expected),
            "{args:?}: expected {expected:?} in {stderr}"
        );
        assert!(
            !identity.exists(),
            "{args:?}: rejected guard loaded or created an identity"
        );
    }
}

#[test]
fn guarded_receive_rejects_configuration_before_binding() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let identity = dir.path().join("identity");
    let pin = "b".repeat(64);

    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "receive".into(),
                "--listen".into(),
                "0.0.0.0:0".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
                "--peer".into(),
                pin.clone(),
            ],
            "wildcard",
        ),
        (
            vec![
                "receive".into(),
                "--listen".into(),
                "[::]:0".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
                "--peer".into(),
                pin.clone(),
            ],
            "wildcard",
        ),
        (
            vec![
                "receive".into(),
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--require-local-ip".into(),
                "127.0.0.2".into(),
                "--peer".into(),
                pin.clone(),
            ],
            "does not match --require-local-ip",
        ),
        (
            vec![
                "receive".into(),
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
                "--vpn-only".into(),
                "--peer".into(),
                pin.clone(),
            ],
            "--vpn-only",
        ),
        (
            vec![
                "receive".into(),
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
                "--quic".into(),
                "--peer".into(),
                pin.clone(),
            ],
            "--quic",
        ),
        (
            vec![
                "receive".into(),
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
            ],
            "--peer is required",
        ),
        (
            vec![
                "receive".into(),
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--require-local-ip".into(),
                "127.0.0.1".into(),
                "--peer".into(),
                "bogus".into(),
            ],
            "invalid --peer pin",
        ),
        (
            vec![
                "receive".into(),
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--require-local-ip".into(),
                "0.0.0.0".into(),
                "--peer".into(),
                pin.clone(),
            ],
            "wildcard",
        ),
    ];

    for (args, expected) in cases {
        let mut command = ftx();
        command
            .args(&args)
            .arg("--out")
            .arg(&out)
            .arg("--identity")
            .arg(&identity);
        let output = run_with_timeout(command, Duration::from_secs(10));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
        assert!(
            stderr.contains(expected),
            "{args:?}: expected {expected:?} in {stderr}"
        );
        assert!(
            !stdout.contains("listening on") && !stdout.contains("identity fingerprint"),
            "{args:?}: rejected guard bound or loaded identity: {stdout}"
        );
        assert!(
            !identity.exists(),
            "{args:?}: rejected guard created an identity"
        );
    }
}
