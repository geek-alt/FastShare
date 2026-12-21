//! CLI progress line contract: opt-in via FASTSHARE_PROGRESS=1 only.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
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

fn run_transfer(progress_env: Option<&str>) -> (String, String, u64) {
    let dir = tempfile::tempdir().unwrap();
    let size = (8 * 1024 * 1024 + 123) as u64;
    let source = dir.path().join("progress-source.bin");
    write_source(&source, size as usize);
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let recv_identity = dir.path().join("recv-id");
    let send_identity = dir.path().join("send-id");
    let recv_fp = fingerprint(&recv_identity);
    let send_fp = fingerprint(&send_identity);

    let mut recv_cmd = ftx();
    recv_cmd
        .args(["receive", "--listen", "127.0.0.1:0", "--out"])
        .arg(&out)
        .args(["--tls", "--peer", &send_fp, "--identity"])
        .arg(&recv_identity)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match progress_env {
        Some(value) => {
            recv_cmd.env("FASTSHARE_PROGRESS", value);
        }
        None => {
            recv_cmd.env_remove("FASTSHARE_PROGRESS");
        }
    }
    let mut receiver = recv_cmd.spawn().unwrap();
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
    let address = loop {
        let line = line_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("receiver did not print its listening address");
        if let Some(address) = line
            .split_whitespace()
            .find(|part| part.contains("127.0.0.1:"))
        {
            break address.to_string();
        }
    };

    let mut send_cmd = ftx();
    send_cmd
        .args(["send", "--connect", &address, "--tls", "--peer", &recv_fp, "--identity"])
        .arg(&send_identity)
        .arg(&source)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match progress_env {
        Some(value) => {
            send_cmd.env("FASTSHARE_PROGRESS", value);
        }
        None => {
            send_cmd.env_remove("FASTSHARE_PROGRESS");
        }
    }
    let mut sender = send_cmd.spawn().unwrap();
    let sender_status = wait_for_exit(&mut sender, Duration::from_secs(90));
    let sender_output = sender.wait_with_output().unwrap();
    let receiver_status = wait_for_exit(&mut receiver, Duration::from_secs(90));
    let receiver_stdout = receiver.wait_with_output().unwrap();
    let _ = receiver_stdout; // stdout was consumed by the reader thread above.
    reader.join().unwrap();
    let receiver_lines: Vec<String> = line_rx.try_iter().collect();

    assert!(
        sender_status.success(),
        "sender failed: {}",
        String::from_utf8_lossy(&sender_output.stderr)
    );
    assert!(
        receiver_status.success(),
        "receiver failed: stdout={} stderr={}",
        receiver_lines.join("\n"),
        String::from_utf8_lossy(&receiver_stdout.stderr)
    );
    assert!(out.join("progress-source.bin").is_file());
    (
        String::from_utf8_lossy(&sender_output.stdout).into_owned(),
        receiver_lines.join("\n"),
        size,
    )
}

fn tagged_lines(text: &str, tag: &str) -> Vec<(u64, u64)> {
    let mut events = Vec::new();
    for line in text.lines().filter(|line| line.starts_with(tag)) {
        let parts: Vec<&str> = line.split(' ').collect();
        assert_eq!(parts.len(), 3, "malformed {tag} line: {line:?}");
        assert_eq!(parts[0], tag, "malformed {tag} line: {line:?}");
        let done: u64 = parts[1]
            .parse()
            .unwrap_or_else(|_| panic!("bad done value: {line:?}"));
        let total: u64 = parts[2]
            .parse()
            .unwrap_or_else(|_| panic!("bad total value: {line:?}"));
        events.push((done, total));
    }
    events
}

fn assert_bracketed(events: &[(u64, u64)], size: u64, label: &str) {
    assert!(
        events.len() >= 2,
        "{label}: expected first and last: {events:?}"
    );
    assert_eq!(events[0], (0, size), "{label}: first line");
    assert_eq!(*events.last().unwrap(), (size, size), "{label}: last line");
    let mut previous = 0;
    for &(done, total) in events {
        assert_eq!(total, size);
        assert!(done >= previous && done <= size, "{label}: {events:?}");
        previous = done;
    }
}

fn line_index(text: &str, predicate: impl Fn(&str) -> bool) -> Option<usize> {
    text.lines().position(predicate)
}

#[test]
fn progress_stdout_is_opt_in_and_bracketed() {
    let (sender_out, receiver_out, size) = run_transfer(Some("1"));
    for (label, text) in [("sender", &sender_out), ("receiver", &receiver_out)] {
        let events = tagged_lines(text, "FTX_PROGRESS");
        assert_bracketed(&events, size, label);
        assert_eq!(
            text.lines().filter(|line| *line == "FTX_AUTHENTICATED").count(),
            1,
            "{label}: expected exactly one authentication marker: {text}"
        );
        let authenticated = line_index(text, |line| line == "FTX_AUTHENTICATED").unwrap();
        let first_progress = line_index(text, |line| line.starts_with("FTX_PROGRESS")).unwrap();
        assert!(
            authenticated < first_progress,
            "{label}: FTX_AUTHENTICATED must precede transfer progress"
        );
        for line in text.lines().filter(|line| line.starts_with("FTX_PROGRESS")) {
            assert!(
                !line.contains("progress-source.bin"),
                "{label}: filename leaked in progress line: {line}"
            );
        }
    }

    let preparation = tagged_lines(&sender_out, "FTX_PREPARING");
    assert_bracketed(&preparation, size, "sender preparation");
    let authenticated =
        line_index(&sender_out, |line| line == "FTX_AUTHENTICATED").unwrap();
    let first_preparing =
        line_index(&sender_out, |line| line.starts_with("FTX_PREPARING")).unwrap();
    let last_preparing = sender_out
        .lines()
        .enumerate()
        .filter(|(_, line)| line.starts_with("FTX_PREPARING"))
        .last()
        .unwrap()
        .0;
    let first_progress =
        line_index(&sender_out, |line| line.starts_with("FTX_PROGRESS")).unwrap();
    assert_eq!(
        sender_out.lines().filter(|line| *line == "FTX_WAITING").count(),
        1,
        "sender must print FTX_WAITING exactly once: {sender_out}"
    );
    let waiting = line_index(&sender_out, |line| line == "FTX_WAITING").unwrap();
    assert!(
        authenticated < first_preparing
            && last_preparing < waiting
            && waiting < first_progress,
        "sender marker order wrong: auth={authenticated} prep={first_preparing}..{last_preparing} waiting={waiting} progress={first_progress}\n{sender_out}"
    );
    assert!(
        tagged_lines(&receiver_out, "FTX_PREPARING").is_empty(),
        "receiver must not report sender preparation: {receiver_out}"
    );
    assert!(
        !receiver_out.lines().any(|line| line == "FTX_WAITING"),
        "receiver must not print sender waiting marker: {receiver_out}"
    );

    for value in [None, Some("0"), Some("true")] {
        let (sender_out, receiver_out, _) = run_transfer(value);
        for (label, text) in [("sender", &sender_out), ("receiver", &receiver_out)] {
            for marker in [
                "FTX_PROGRESS",
                "FTX_PREPARING",
                "FTX_AUTHENTICATED",
                "FTX_WAITING",
                "FTX_OFFER",
            ] {
                assert!(
                    !text.contains(marker),
                    "{label}: {marker} emitted for env {value:?}: {text}"
                );
            }
        }
    }
}
