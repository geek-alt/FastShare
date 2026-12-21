//! CLI-level M1 checks: opt-in measurement flags and the TLS checkpoint timer.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn ftx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ftx"))
}

fn write_source(path: &Path, size: usize) {
    let mut file = File::create(path).unwrap();
    let block_len = 1024 * 1024;
    let mut block = vec![0u8; block_len];
    let mut state = 0x1234_5678u32;
    for byte in &mut block {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    let mut remaining = size;
    while remaining > 0 {
        let count = block_len.min(remaining);
        file.write_all(&block[..count]).unwrap();
        remaining -= count;
    }
}

fn fingerprint(identity: &Path) -> String {
    let output = ftx()
        .args(["identity", "--identity"])
        .arg(identity)
        .output()
        .unwrap();
    assert!(output.status.success(), "identity failed: {}", String::from_utf8_lossy(&output.stderr));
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

fn files_equal(left: &Path, right: &Path) -> bool {
    if fs::metadata(left).unwrap().len() != fs::metadata(right).unwrap().len() {
        return false;
    }
    let mut left = BufReader::new(File::open(left).unwrap());
    let mut right = BufReader::new(File::open(right).unwrap());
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

fn counter_from_summary(text: &str, key: &str) -> u64 {
    let marker = format!("\"{key}\":");
    let start = text.rfind(&marker).unwrap_or_else(|| panic!("missing {key}")) + marker.len();
    let digits: String = text[start..].chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().unwrap_or_else(|_| panic!("bad number for {key}: {digits:?}"))
}

#[test]
fn cli_tls_measurement_and_checkpoint_timer() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let size = 64 * 1024 * 1024;
    write_source(&source, size);
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity = dir.path().join("recv-id");
    let send_identity = dir.path().join("send-id");
    let recv_fp = fingerprint(&recv_identity);
    let send_fp = fingerprint(&send_identity);
    let recv_journal = dir.path().join("recv.sqlite");
    let send_journal = dir.path().join("send.sqlite");
    let recv_measure = dir.path().join("recv.jsonl");
    let send_measure = dir.path().join("send.jsonl");

    let mut receiver = ftx()
        .args([
            "receive",
            "--listen",
            "127.0.0.1:0",
            "--out",
        ])
        .arg(&out)
        .args([
            "--tls",
            "--peer",
            &send_fp,
            "--journal",
        ])
        .arg(&recv_journal)
        .args([
            "--checkpoint-mb",
            "32",
            "--checkpoint-timer-ms",
            "50",
            "--measure",
        ])
        .arg(&recv_measure)
        .args([
            "--measure-variant",
            "timer-32-50ms",
            "--measure-run-id",
            "cli-recv-test",
            "--measure-workload",
            "m1-cli",
        ])
        .arg("--identity")
        .arg(&recv_identity)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = receiver.stdout.take().unwrap();
    let (line_tx, line_rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if line.contains("listening on") {
                let _ = line_tx.send(line);
            }
        }
    });
    let line = line_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("receiver did not print its listening address");
    let address = line
        .split_whitespace()
        .find(|part| part.contains("127.0.0.1:"))
        .expect("listening address missing")
        .to_string();

    let mut sender = ftx()
        .args([
            "send",
            "--connect",
            &address,
            "--tls",
            "--peer",
            &recv_fp,
            "--journal",
        ])
        .arg(&send_journal)
        .arg("--identity")
        .arg(&send_identity)
        .arg("--measure")
        .arg(&send_measure)
        .args([
            "--measure-variant",
            "timer-32-50ms",
            "--measure-run-id",
            "cli-send-test",
            "--measure-workload",
            "m1-cli",
        ])
        .arg(&source)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let sender_status = wait_for_exit(&mut sender, Duration::from_secs(90));
    let sender_output = sender.wait_with_output().unwrap();
    let receiver_status = wait_for_exit(&mut receiver, Duration::from_secs(90));
    let receiver_output = receiver.wait_with_output().unwrap();
    assert!(
        sender_status.success(),
        "sender failed: {}",
        String::from_utf8_lossy(&sender_output.stderr)
    );
    assert!(
        receiver_status.success(),
        "receiver failed: {}",
        String::from_utf8_lossy(&receiver_output.stderr)
    );
    assert!(files_equal(&source, &out.join("source.bin")));

    let sender_text = fs::read_to_string(&send_measure).unwrap();
    let receiver_text = fs::read_to_string(&recv_measure).unwrap();
    for (label, text, run_id) in [
        ("sender", sender_text.as_str(), "cli-send-test"),
        ("receiver", receiver_text.as_str(), "cli-recv-test"),
    ] {
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.len() >= 5, "{label}: only {} lines", lines.len());
        for line in &lines {
            assert!(line.starts_with('{') && line.ends_with('}'), "{label}: {line}");
        }
        let summary = lines.last().unwrap();
        assert!(summary.contains("\"type\":\"summary\""), "{label} missing summary");
        assert!(summary.contains("\"variant\":\"timer-32-50ms\""), "{label} variant");
        assert!(summary.contains(&format!("\"run_id\":\"{run_id}\"")), "{label} run id");
        assert!(summary.contains("\"workload_id\":\"m1-cli\""), "{label} workload");
        assert!(summary.contains("\"analysis\":"), "{label} analysis");
        assert!(text.contains("\"stage\":\"transfer_complete\""), "{label} stage event");
    }
    assert!(sender_text.contains("\"ack_wait\":"));
    assert!(receiver_text.contains("\"timer_ticks\":"));
    // The receiver waits for HELLO while the sender hashes 64 MiB, so the
    // 50 ms socket read timeout must have ticked at least once and recovered.
    assert!(
        counter_from_summary(&receiver_text, "timer_ticks") > 0,
        "expected read-timeout ticks during TLS handshake/transfer"
    );
    assert!(
        counter_from_summary(&receiver_text, "journal_commits") >= 2,
        "expected 32 MiB checkpoint plus final commit"
    );
    assert_eq!(counter_from_summary(&receiver_text, "chunks_received"), 16);
    assert!(counter_from_summary(&receiver_text, "writer_depth_max") <= 4);
    assert_eq!(counter_from_summary(&sender_text, "acks"), 16);
}
