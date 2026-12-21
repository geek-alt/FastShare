//! CLI --confirm-offer consent contract on pinned TLS receives.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn ftx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ftx"))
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

fn write_source(path: &Path, size: usize) {
    let mut file = File::create(path).unwrap();
    let mut block = vec![0u8; 1024 * 1024];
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

struct OfferRun {
    receiver_status: std::process::ExitStatus,
    sender_status: std::process::ExitStatus,
    receiver_lines: Vec<String>,
    sender_stdout: String,
    sender_stderr: String,
    receiver_stderr: String,
    _dir: tempfile::TempDir,
    out: std::path::PathBuf,
    source_name: String,
    size: u64,
}

fn run_offer_transfer(decision: &[u8], close_stdin_without_decision: bool) -> OfferRun {
    let dir = tempfile::tempdir().unwrap();
    let size = 2 * 1024 * 1024 + 17u64;
    let source_name = "device-photo.jpg".to_string();
    let source = dir.path().join(&source_name);
    write_source(&source, size as usize);
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity = dir.path().join("recv-id");
    let send_identity = dir.path().join("send-id");
    let recv_fp = fingerprint(&recv_identity);
    let send_fp = fingerprint(&send_identity);

    let mut receiver = ftx()
        .args(["receive", "--listen", "127.0.0.1:0", "--out"])
        .arg(&out)
        .args([
            "--tls",
            "--peer",
            &send_fp,
            "--confirm-offer",
            "--identity",
        ])
        .arg(&recv_identity)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut receiver_stdin: ChildStdin = receiver.stdin.take().unwrap();
    let stdout = receiver.stdout.take().unwrap();
    let (line_tx, line_rx) = mpsc::channel::<String>();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if line_tx.send(line).is_err() {
                break;
            }
        }
    });

    let mut receiver_lines = Vec::new();
    let address = loop {
        let line = line_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("receiver did not print its listening address");
        let found = line
            .split_whitespace()
            .find(|part| part.contains("127.0.0.1:"))
            .map(str::to_string);
        receiver_lines.push(line);
        if let Some(address) = found {
            break address;
        }
    };

    let mut sender = ftx()
        .args([
            "send",
            "--connect",
            &address,
            "--tls",
            "--peer",
            &recv_fp,
            "--identity",
        ])
        .arg(&send_identity)
        .arg(&source)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for the consent prompt before answering (or closing stdin).
    let offer_line = loop {
        let line = line_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("receiver did not print FTX_OFFER");
        receiver_lines.push(line.clone());
        if line.starts_with("FTX_OFFER") {
            break line;
        }
    };
    let expected = format!(
        "FTX_OFFER 1 {size} {}",
        hex::encode(source_name.as_bytes())
    );
    assert_eq!(offer_line, expected, "offer prompt mismatch");
    if !close_stdin_without_decision {
        receiver_stdin.write_all(decision).unwrap();
        receiver_stdin.flush().unwrap();
    }
    drop(receiver_stdin);

    let sender_status = wait_for_exit(&mut sender, Duration::from_secs(60));
    let sender_output = sender.wait_with_output().unwrap();
    let receiver_status = wait_for_exit(&mut receiver, Duration::from_secs(60));
    let receiver_output = receiver.wait_with_output().unwrap();
    reader.join().unwrap();
    receiver_lines.extend(line_rx.try_iter());
    OfferRun {
        receiver_status,
        sender_status,
        receiver_lines,
        sender_stdout: String::from_utf8_lossy(&sender_output.stdout).into_owned(),
        sender_stderr: String::from_utf8_lossy(&sender_output.stderr).into_owned(),
        receiver_stderr: String::from_utf8_lossy(&receiver_output.stderr).into_owned(),
        _dir: dir,
        out,
        source_name,
        size,
    }
}

#[test]
fn confirm_offer_accepts_exact_accept_and_transfers() {
    let run = run_offer_transfer(b"accept\n", false);
    assert!(
        run.receiver_status.success(),
        "receiver failed: stdout={:?} stderr={}",
        run.receiver_lines,
        run.receiver_stderr
    );
    assert!(
        run.sender_status.success(),
        "sender failed: stderr={}",
        run.sender_stderr
    );
    assert_eq!(
        run.receiver_lines
            .iter()
            .filter(|line| line.starts_with("FTX_OFFER"))
            .count(),
        1,
        "expected exactly one offer prompt: {:?}",
        run.receiver_lines
    );
    assert!(
        !run.sender_stdout.contains("FTX_OFFER"),
        "sender must not print receiver offer prompt: {}",
        run.sender_stdout
    );
    let received = run.out.join(&run.source_name);
    assert!(received.is_file(), "accepted transfer did not commit file");
    assert_eq!(fs::metadata(&received).unwrap().len(), run.size);
    let receiver = run.receiver_lines.join("\n");
    let digest = run.sender_stdout.lines().find(|line| line.starts_with("file-sha256 ")).unwrap();
    assert_eq!(digest.len(), "file-sha256 ".len() + 64);
    assert!(receiver.contains(digest));
    for output in [&run.sender_stdout, &receiver] {
        assert!(output.contains("key-exchange X25519MLKEM768"));
    }
}

#[test]
fn confirm_offer_declines_everything_else_and_writes_nothing() {
    for (decision, close) in [
        (b"yes\n".as_slice(), false),
        (b"accept \n", false),
        (b"ACCEPT\n", false),
        (b"accept", false),
        (b"accept\n".as_slice(), true),
    ] {
        let run = run_offer_transfer(decision, close);
        assert!(
            !run.receiver_status.success(),
            "receiver accepted decision {decision:?}: stdout={:?}",
            run.receiver_lines
        );
        assert!(
            !run.sender_status.success(),
            "sender succeeded after declined decision {decision:?}"
        );
        assert_eq!(
            run.receiver_lines
                .iter()
                .filter(|line| line.starts_with("FTX_OFFER"))
                .count(),
            1,
            "offer prompt must be printed before decline: {:?}",
            run.receiver_lines
        );
        let entries: Vec<_> = fs::read_dir(&run.out).unwrap().collect();
        assert!(
            entries.is_empty(),
            "declined offer wrote into destination for {decision:?}: {entries:?}"
        );
        let _ = run.sender_stderr;
        let _ = run.receiver_stderr;
    }
}

#[test]
fn confirm_offer_requires_pinned_tls_before_binding() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let output = ftx()
        .args(["receive", "--listen", "127.0.0.1:0", "--out"])
        .arg(&out)
        .args(["--confirm-offer", "--identity"])
        .arg(dir.path().join("recv-id"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "plain receiver accepted --confirm-offer"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("FTX_OFFER"), "unexpected prompt: {stdout}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--confirm-offer"),
        "missing error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!out.exists(), "receiver created destination before refusing flag");
}
