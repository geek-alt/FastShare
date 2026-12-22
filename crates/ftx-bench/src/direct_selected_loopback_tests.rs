//! Tests-only offline loopback integration harness for the selected
//! single-file command bridge.
//!
//! This file is intentionally not compiled into the release library. Include
//! it from `crates/ftx-bench/src/lib.rs` with:
//!
//! ```ignore
//! #[cfg(test)]
//! #[path = "direct_selected_loopback_tests.rs"]
//! mod direct_selected_loopback_tests;
//! ```
//!
//! Why a `cfg(test)` harness instead of the release `fastshare_engine.dll`:
//! `FileTrial::run_selected` passes `cfg!(test)` as its loopback permission.
//! A release DLL (where `cfg!(test)` is false) therefore rejects every
//! loopback route, and that restriction must not be weakened. Under
//! `cfg(test)` the production command grammar and worker path run unchanged
//! against loopback, so this module can exercise the full selected-transfer
//! protocol on two isolated engine processes:
//!
//! * the test process only orchestrates files/processes and verifies results;
//! * child test process A is the receiver (`open`/`start receive`/`offer`/
//!   `accept`/`done`/`timing`/`close`) using `direct_native::command`;
//! * child test process B is the sender (`open`/`start send`/`renew`/
//!   `status`/`done`/`close`) using `direct_native::command`.
//!
//! Each child gets its own process-global command bridge, ledger, session set
//! and fresh temporary identity. The parent allocates one loopback port,
//! creates a deterministic generated (non-fixture) filename and payload,
//! supplies the optional two final start tokens (`NAME_HEX` and lowercase
//! `SHA256`), and checks that the two signed receipts, saved receipt files,
//! reported status lines, receiver timing, destination bytes and digest all
//! agree. This is localhost loopback only. It does not start a radio, load a
//! real application, or demonstrate Wi-Fi Direct.

use crate::direct_native::command;
use anyhow::{anyhow, bail, ensure, Context, Result};
use ftx_transport::receipt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const ARTIFACT_ENV: &str = "FASTSHARE_SELECTED_LOOPBACK_ARTIFACT_DIR";
const ROLE_ENV: &str = "FASTSHARE_SELECTED_LOOPBACK_ROLE";
const CONFIG_ENV: &str = "FASTSHARE_SELECTED_LOOPBACK_CONFIG";
const CONFIG_FILE: &str = "loopback_config.txt";
const CHILD_TEST: &str = "direct_selected_loopback_tests::selected_loopback_child";
const DEFAULT_BYTES: usize = 256 * 1024;
const MAX_CHILD_WAIT: Duration = Duration::from_secs(12);
const MAX_TRANSFER_WAIT: Duration = Duration::from_secs(20);
const PARENT_WAIT: Duration = Duration::from_secs(35);
const TICK: Duration = Duration::from_millis(30);
const AGE_MS: &str = "20";
const MAX_FILE_BYTES: u64 = crate::direct::FILE_BYTES_MAX as u64;

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

fn is_lower_hex_byte(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

fn parse_pin_hex(text: &str) -> Result<[u8; 32]> {
    ensure!(
        text.len() == 64 && text.bytes().all(is_lower_hex_byte),
        "invalid lowercase pin hex: {text:?}"
    );
    let bytes = hex::decode(text).context("decoding pin")?;
    let pin: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("pin is not 32 bytes"))?;
    ensure!(pin != [0u8; 32], "temporary pin is zero");
    Ok(pin)
}

fn read_kv(path: &Path) -> Result<HashMap<String, String>> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut map = HashMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("malformed line in {}: {line:?}", path.display()))?;
        ensure!(
            !key.is_empty() && !map.contains_key(key),
            "duplicate or empty key {key:?} in {}",
            path.display()
        );
        map.insert(key.to_owned(), value.to_owned());
    }
    Ok(map)
}

fn value(map: &HashMap<String, String>, key: &str) -> Result<String> {
    map.get(key)
        .cloned()
        .ok_or_else(|| anyhow!("missing key {key}"))
}

fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        std::process::id()
    ));
    fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path).with_context(|| format!("renaming {}", tmp.display()))?;
    Ok(())
}

fn wait_read(path: &Path, timeout: Duration) -> Result<String> {
    let deadline = Instant::now() + timeout;
    loop {
        match fs::read_to_string(path) {
            Ok(text) if !text.trim().is_empty() => return Ok(text.trim().to_owned()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", path.display()));
            }
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for {}", path.display());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn execute(line: &str) -> Result<String> {
    ensure!(
        !line.is_empty()
            && line.len() <= 4096
            && line.bytes().all(|byte| (0x20..=0x7e).contains(&byte)),
        "command is not bounded printable ASCII: {line:?}"
    );
    let reply = command(line);
    ensure!(!reply.is_empty(), "empty reply for {line:?}");
    ensure!(
        reply.len() <= 65536 && reply.bytes().all(|byte| (0x20..=0x7e).contains(&byte)),
        "malformed reply for {line:?}: {reply:?}"
    );
    Ok(reply)
}

fn ensure_eq(actual: &str, expected: &str, what: &str) -> Result<()> {
    ensure!(
        actual == expected,
        "{what}: expected {expected:?}, got {actual:?}"
    );
    Ok(())
}

fn open_session(session: &str) -> Result<(String, [u8; 32])> {
    ensure!(
        session.len() == 32 && session.bytes().all(is_lower_hex_byte),
        "invalid session token {session:?}"
    );
    let reply = execute(&format!("open {session}"))?;
    let pin = reply
        .strip_prefix("pin ")
        .ok_or_else(|| anyhow!("open failed: {reply}"))?;
    let parsed = parse_pin_hex(pin)?;
    Ok((pin.to_owned(), parsed))
}

/// Mirrors the production portable-basename check so the test harness does
/// not depend on the code under test to validate its own input filename.
fn is_portable_selected_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 120 || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if !bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b' ' | b'-'))
    {
        return false;
    }
    if matches!(bytes[bytes.len() - 1], b' ' | b'.') {
        return false;
    }
    if name.eq_ignore_ascii_case("direct-test.bin") {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(|c: char| c == ' ' || c == '.')
        .to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return false;
    }
    if stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && matches!(stem.as_bytes()[3], b'1'..=b'9')
    {
        return false;
    }
    true
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(len);
    let mut counter = 0u64;
    while output.len() < len {
        let mut hasher = Sha256::new();
        hasher.update(b"FastShare selected loopback integration payload v1");
        hasher.update(counter.to_le_bytes());
        output.extend_from_slice(&hasher.finalize());
        counter += 1;
    }
    output.truncate(len);
    output
}

fn free_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    ensure!(port != 0, "ephemeral loopback port was zero");
    Ok(port)
}

fn session_hex(tag: &str, salt: &str) -> String {
    let digest = Sha256::digest(format!("FastShare selected loopback {tag} {salt}").as_bytes());
    let mut token = hex::encode(&digest[..16]);
    if token.bytes().all(|byte| byte == b'0') {
        token.replace_range(..2, "01");
    }
    token
}

fn path_hex(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .ok_or_else(|| anyhow!("path is not valid UTF-8: {}", path.display()))?;
    ensure!(
        !text.is_empty() && !text.contains(['\0', '\n', '\r']),
        "path is not usable for the command grammar: {text:?}"
    );
    Ok(hex::encode(text.as_bytes()))
}

fn single_receipt(dir: &Path) -> Result<PathBuf> {
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("reading receipt dir {}", dir.display()))?
    {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            entries.push(entry.path());
        }
    }
    entries.sort();
    ensure!(
        entries.len() == 1,
        "expected exactly one saved receipt in {}, found {}",
        dir.display(),
        entries.len()
    );
    Ok(entries.into_iter().next().unwrap())
}

struct Done {
    elapsed_ns: u128,
    receipt: String,
}

fn parse_done(line: &str, bytes: u64, sha_hex: &str) -> Result<Done> {
    let parts: Vec<&str> = line.split(' ').collect();
    ensure!(
        parts.len() == 5 && parts[0] == "done",
        "malformed done status: {line:?}"
    );
    ensure!(
        parts[1] == bytes.to_string(),
        "done byte count mismatch: {line:?}"
    );
    ensure!(
        !parts[2].is_empty() && parts[2].bytes().all(|byte| byte.is_ascii_digit()),
        "malformed done elapsed nanoseconds: {line:?}"
    );
    let elapsed_ns = parts[2].parse::<u128>().context("done elapsed overflow")?;
    ensure!(elapsed_ns > 0, "done elapsed must be positive");
    ensure!(parts[3] == sha_hex, "done SHA-256 mismatch");
    ensure!(
        parts[4].len() >= 2 && parts[4].len() % 2 == 0 && parts[4].bytes().all(is_lower_hex_byte),
        "done receipt is not canonical lowercase hex"
    );
    let receipt_bytes = hex::decode(parts[4]).context("decoding done receipt hex")?;
    let receipt = String::from_utf8(receipt_bytes).context("receipt is not UTF-8")?;
    ensure!(
        receipt.starts_with("FastShare signed manifest v1\n"),
        "unexpected receipt header"
    );
    ensure!(
        receipt.ends_with('\n') && !receipt.contains('\r'),
        "malformed receipt framing"
    );
    Ok(Done {
        elapsed_ns,
        receipt,
    })
}

fn parse_timing(reply: &str) -> Result<(u64, u64)> {
    let parts: Vec<&str> = reply.split(' ').collect();
    ensure!(
        parts.len() == 3 && parts[0] == "timing",
        "malformed timing reply: {reply:?}"
    );
    ensure!(
        !parts[1].is_empty()
            && parts[1].bytes().all(|byte| byte.is_ascii_digit())
            && !parts[2].is_empty()
            && parts[2].bytes().all(|byte| byte.is_ascii_digit()),
        "non-decimal timing fields: {reply:?}"
    );
    let payload_ns = parts[1].parse::<u64>().context("payload timing overflow")?;
    let verified_ns = parts[2]
        .parse::<u64>()
        .context("verified timing overflow")?;
    ensure!(
        payload_ns > 0 && verified_ns > 0 && payload_ns <= verified_ns,
        "invalid receiver timing order: {reply:?}"
    );
    Ok((payload_ns, verified_ns))
}

fn truncate(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push_str("\n...[truncated]");
    }
    out
}

fn diagnostics(root: &Path) -> String {
    let mut out = String::new();
    for name in [
        "receiver_error.txt",
        "sender_error.txt",
        "receiver_child.log",
        "receiver_child.err",
        "sender_child.log",
        "sender_child.err",
        "receiver_result.txt",
        "sender_result.txt",
        "summary.txt",
    ] {
        if let Ok(text) = fs::read_to_string(root.join(name)) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                out.push_str(&format!("\n--- {name} ---\n{}\n", truncate(trimmed, 6000)));
            }
        }
    }
    out
}

fn spawn_child(exe: &Path, role: &str, config: &Path, root: &Path) -> Result<Child> {
    let log = File::create(root.join(format!("{role}_child.log")))?;
    let err = File::create(root.join(format!("{role}_child.err")))?;
    Command::new(exe)
        .arg("--exact")
        .arg(CHILD_TEST)
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(CONFIG_ENV, config)
        .env(ROLE_ENV, role)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err))
        .spawn()
        .with_context(|| format!("spawning {role} child engine"))
}

fn run_receiver(root: &Path, config: &HashMap<String, String>) -> Result<()> {
    let session = value(config, "receiver_session")?;
    let port = value(config, "port")?;
    let bytes = value(config, "bytes")?;
    let name_hex = value(config, "name_hex")?;
    let sha_hex = value(config, "sha256")?;
    let destination_hex = value(config, "destination_hex")?;

    let (pin_hex, _pin) = open_session(&session)?;
    write_atomic(&root.join("receiver_pin.txt"), &format!("{pin_hex}\n"))?;

    let sender_pin_hex = wait_read(&root.join("sender_pin.txt"), MAX_CHILD_WAIT)?;
    parse_pin_hex(&sender_pin_hex)?;

    let start = format!(
        "start {session} receive 127.0.0.1 127.0.0.1 {port} {sender_pin_hex} {bytes} \
         {destination_hex} 1 1 {AGE_MS} 11111 {name_hex} {sha_hex}"
    );
    ensure_eq(&execute(&start)?, "ok", "receiver start")?;

    let offer_expected = format!("offer {name_hex} {bytes}");
    let deadline = Instant::now() + MAX_TRANSFER_WAIT;
    let mut sequence = 1u64;
    let mut accepted = false;
    let mut announced_listening = false;
    let done_line = loop {
        let status = execute(&format!("status {session}"))?;
        if status.starts_with("done ") {
            break status;
        }
        if status.starts_with("error ") {
            bail!("receiver reached {status}");
        }
        if status == "listening" && !announced_listening {
            write_atomic(
                &root.join("receiver_listening.txt"),
                &format!("{pin_hex}\n"),
            )?;
            announced_listening = true;
        }
        if status.starts_with("offer ") {
            ensure_eq(&status, &offer_expected, "receiver offer")?;
            ensure!(!accepted, "duplicate receiver offer");
            ensure_eq(
                &execute(&format!("timing {session}"))?,
                "error state",
                "receiver timing before verified done",
            )?;
            ensure_eq(
                &execute(&format!("accept {session}"))?,
                "ok",
                "receiver accept",
            )?;
            accepted = true;
        } else {
            ensure!(
                status == "starting" || status == "listening" || status.starts_with("progress "),
                "unexpected receiver status {status:?}"
            );
        }
        if Instant::now() >= deadline {
            bail!("receiver timed out; last status {status:?}");
        }
        sequence += 1;
        let renew = execute(&format!(
            "renew {session} {sequence} {sequence} {AGE_MS} 11111"
        ))?;
        if renew != "ok" {
            let again = execute(&format!("status {session}"))?;
            if again.starts_with("done ") {
                break again;
            }
            bail!("receiver renew failed {renew:?} with status {again:?}");
        }
        thread::sleep(TICK);
    };
    ensure!(accepted, "receiver completed without an offer and accept");
    ensure!(announced_listening, "receiver never reported listening");

    let timing = execute(&format!("timing {session}"))?;
    ensure!(
        timing.starts_with("timing "),
        "receiver timing reply was {timing:?}"
    );
    parse_timing(&timing)?;
    ensure_eq(
        &execute(&format!("timing {session}"))?,
        &timing,
        "receiver timing repeat",
    )?;
    ensure_eq(
        &execute(&format!("close {session}"))?,
        "ok",
        "receiver close",
    )?;
    let post_timing = execute(&format!("timing {session}"))?;
    let post_status = execute(&format!("status {session}"))?;
    ensure_eq(&post_timing, "error session", "receiver timing after close")?;
    ensure_eq(&post_status, "error session", "receiver status after close")?;

    let result = format!(
        "pin={pin_hex}\noffer={offer_expected}\ndone={done_line}\ntiming={timing}\n\
         close=ok\npost_close_timing={post_timing}\npost_close_status={post_status}\n"
    );
    write_atomic(&root.join("receiver_result.txt"), &result)?;
    Ok(())
}

fn run_sender(root: &Path, config: &HashMap<String, String>) -> Result<()> {
    let session = value(config, "sender_session")?;
    let port = value(config, "port")?;
    let bytes = value(config, "bytes")?;
    let name_hex = value(config, "name_hex")?;
    let sha_hex = value(config, "sha256")?;
    let source_hex = value(config, "source_hex")?;

    let (pin_hex, _pin) = open_session(&session)?;
    write_atomic(&root.join("sender_pin.txt"), &format!("{pin_hex}\n"))?;

    let receiver_pin_hex = wait_read(&root.join("receiver_listening.txt"), MAX_CHILD_WAIT)?;
    parse_pin_hex(&receiver_pin_hex)?;

    let start = format!(
        "start {session} send 127.0.0.1 127.0.0.1 {port} {receiver_pin_hex} {bytes} \
         {source_hex} 1 1 {AGE_MS} 11111 {name_hex} {sha_hex}"
    );
    ensure_eq(&execute(&start)?, "ok", "sender start")?;

    let deadline = Instant::now() + MAX_TRANSFER_WAIT;
    let mut sequence = 1u64;
    let done_line = loop {
        let status = execute(&format!("status {session}"))?;
        if status.starts_with("done ") {
            break status;
        }
        if status.starts_with("error ") {
            bail!("sender reached {status}");
        }
        ensure!(
            status == "starting" || status.starts_with("progress "),
            "unexpected sender status {status:?}"
        );
        if Instant::now() >= deadline {
            bail!("sender timed out; last status {status:?}");
        }
        sequence += 1;
        let renew = execute(&format!(
            "renew {session} {sequence} {sequence} {AGE_MS} 11111"
        ))?;
        if renew != "ok" {
            let again = execute(&format!("status {session}"))?;
            if again.starts_with("done ") {
                break again;
            }
            bail!("sender renew failed {renew:?} with status {again:?}");
        }
        thread::sleep(TICK);
    };

    let timing = execute(&format!("timing {session}"))?;
    ensure_eq(&timing, "error state", "sender timing")?;
    ensure_eq(&execute(&format!("close {session}"))?, "ok", "sender close")?;
    let post_status = execute(&format!("status {session}"))?;
    ensure_eq(&post_status, "error session", "sender status after close")?;

    let result = format!(
        "pin={pin_hex}\ndone={done_line}\ntiming={timing}\nclose=ok\n\
         post_close_status={post_status}\n"
    );
    write_atomic(&root.join("sender_result.txt"), &result)?;
    Ok(())
}

/// Child engine entry point. It only acts when the parent sets both the role
/// and config environment variables; a normal full-suite test run invokes it
/// with no role and it returns immediately.
#[test]
fn selected_loopback_child() {
    let Ok(role) = std::env::var(ROLE_ENV) else {
        return;
    };
    let config_path = PathBuf::from(
        std::env::var_os(CONFIG_ENV).expect("child engine config environment variable missing"),
    );
    let root = config_path
        .parent()
        .expect("child config has no parent directory")
        .to_path_buf();
    let outcome = (|| -> Result<()> {
        let config = read_kv(&config_path)?;
        match role.as_str() {
            "receiver" => run_receiver(&root, &config),
            "sender" => run_sender(&root, &config),
            other => bail!("unknown child role {other:?}"),
        }
    })();
    if let Err(error) = outcome {
        let _ = fs::write(
            root.join(format!("{role}_error.txt")),
            format!("{error:#}\n"),
        );
        panic!("{role} child failed: {error:#}");
    }
}

/// Full selected single-file loopback integration through two isolated
/// `cfg(test)` engine processes. The parent only orchestrates and verifies.
#[test]
fn selected_loopback_end_to_end() {
    if let Err(error) = parent_run() {
        panic!("selected loopback integration failed: {error:#}");
    }
}

fn parent_run() -> Result<()> {
    let (root, owned) = match std::env::var_os(ARTIFACT_ENV) {
        Some(path) => {
            let root = PathBuf::from(path);
            fs::create_dir_all(&root)
                .with_context(|| format!("creating artifact root {}", root.display()))?;
            (root, false)
        }
        None => {
            let id = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!(
                "ftx-bench-selected-loopback-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root)?;
            (root, true)
        }
    };
    ensure!(
        root.is_absolute(),
        "artifact root must be absolute: {}",
        root.display()
    );
    let input_dir = root.join("input");
    let received_dir = root.join("received");
    let _ = fs::remove_dir_all(&received_dir);
    fs::create_dir_all(&received_dir)?;
    if input_dir.exists() {
        let _ = fs::remove_dir_all(input_dir.join("receipts"));
    }
    for name in [
        CONFIG_FILE,
        "sender_pin.txt",
        "receiver_pin.txt",
        "receiver_listening.txt",
        "receiver_result.txt",
        "sender_result.txt",
        "receiver_error.txt",
        "sender_error.txt",
        "receiver_child.log",
        "receiver_child.err",
        "sender_child.log",
        "sender_child.err",
        "summary.txt",
        "receiver_receipt.txt",
        "sender_receipt.txt",
    ] {
        let _ = fs::remove_file(root.join(name));
    }

    let (source, payload, filename, name_hex, sha_hex) = if root.join("input.txt").is_file() {
        let input = read_kv(&root.join("input.txt"))?;
        let source = PathBuf::from(value(&input, "source")?);
        ensure!(source.is_absolute(), "input source must be absolute");
        let bytes = value(&input, "bytes")?.parse::<u64>()?;
        ensure!(
            (1..=MAX_FILE_BYTES).contains(&bytes),
            "input bytes out of range: {bytes}"
        );
        let name_hex = value(&input, "name_hex")?;
        let sha_hex = value(&input, "sha256")?;
        ensure!(
            name_hex.len() >= 2
                && name_hex.len() % 2 == 0
                && name_hex.bytes().all(is_lower_hex_byte),
            "input name_hex is not canonical lowercase hex"
        );
        ensure!(
            sha_hex.len() == 64 && sha_hex.bytes().all(is_lower_hex_byte),
            "input sha256 is not canonical lowercase hex"
        );
        let name_bytes = hex::decode(&name_hex).context("decoding input name_hex")?;
        let filename = String::from_utf8(name_bytes).context("input name is not UTF-8")?;
        ensure!(
            hex::encode(filename.as_bytes()) == name_hex,
            "input name_hex is not canonical"
        );
        ensure!(
            is_portable_selected_name(&filename),
            "input filename is not a portable non-fixture basename: {filename:?}"
        );
        ensure!(
            source.file_name().and_then(|name| name.to_str()) == Some(filename.as_str()),
            "input source basename does not match name_hex"
        );
        let payload = fs::read(&source)
            .with_context(|| format!("reading input source {}", source.display()))?;
        ensure!(
            payload.len() as u64 == bytes,
            "input source size {} does not match declared {bytes}",
            payload.len()
        );
        ensure!(
            hex::encode(Sha256::digest(&payload)) == sha_hex,
            "input source SHA-256 does not match declared sha256"
        );
        (source, payload, filename, name_hex, sha_hex)
    } else {
        fs::create_dir_all(&input_dir)?;
        let _ = fs::remove_dir_all(input_dir.join("receipts"));
        let payload = deterministic_payload(DEFAULT_BYTES);
        let sha_hex = hex::encode(Sha256::digest(&payload));
        let filename = format!("Field notes {}.bin", &sha_hex[..12]);
        ensure!(
            is_portable_selected_name(&filename),
            "generated filename is not portable: {filename:?}"
        );
        let source = input_dir.join(&filename);
        fs::write(&source, &payload)?;
        let name_hex = hex::encode(filename.as_bytes());
        (source, payload, filename, name_hex, sha_hex)
    };
    let bytes = payload.len() as u64;
    ensure!(
        bytes > 0 && bytes <= MAX_FILE_BYTES,
        "payload size out of range"
    );
    ensure!(
        !filename.eq_ignore_ascii_case("direct-test.bin"),
        "selected filename must not be the generated fixture name"
    );

    let source_hex = path_hex(&source)?;
    let destination_hex = path_hex(&received_dir)?;
    let port = free_loopback_port()?;
    let salt = format!("{}-{}", std::process::id(), port);
    let receiver_session = session_hex("receiver", &salt);
    let sender_session = session_hex("sender", &salt);
    ensure!(
        receiver_session != sender_session,
        "two engine sessions collided"
    );

    let config_path = root.join(CONFIG_FILE);
    let config = format!(
        "port={port}\nbytes={bytes}\nname_hex={name_hex}\nsha256={sha_hex}\n\
         source_hex={source_hex}\ndestination_hex={destination_hex}\n\
         receiver_session={receiver_session}\nsender_session={sender_session}\n"
    );
    fs::write(&config_path, config)?;

    let exe = std::env::current_exe().context("resolving test executable")?;
    let mut receiver = spawn_child(&exe, "receiver", &config_path, &root)?;
    let mut sender = spawn_child(&exe, "sender", &config_path, &root)?;

    let deadline = Instant::now() + PARENT_WAIT;
    let mut receiver_status = None;
    let mut sender_status = None;
    loop {
        if receiver_status.is_none() {
            receiver_status = receiver.try_wait()?;
        }
        if sender_status.is_none() {
            sender_status = sender.try_wait()?;
        }
        if let Some(status) = receiver_status {
            if !status.success() {
                let _ = sender.kill();
                let _ = sender.wait();
                bail!("receiver child exited with {status}{}", diagnostics(&root));
            }
        }
        if let Some(status) = sender_status {
            if !status.success() {
                let _ = receiver.kill();
                let _ = receiver.wait();
                bail!("sender child exited with {status}{}", diagnostics(&root));
            }
        }
        if receiver_status.is_some() && sender_status.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = receiver.kill();
            let _ = sender.kill();
            let _ = receiver.wait();
            let _ = sender.wait();
            bail!(
                "timed out waiting for isolated engine children (r={receiver_status:?} s={sender_status:?}){}",
                diagnostics(&root)
            );
        }
        thread::sleep(Duration::from_millis(20));
    }

    let receiver_result = read_kv(&root.join("receiver_result.txt"))
        .with_context(|| format!("reading receiver result{}", diagnostics(&root)))?;
    let sender_result = read_kv(&root.join("sender_result.txt"))
        .with_context(|| format!("reading sender result{}", diagnostics(&root)))?;

    let receiver_pin_text = value(&receiver_result, "pin")?;
    let sender_pin_text = value(&sender_result, "pin")?;
    let receiver_pin = parse_pin_hex(&receiver_pin_text)?;
    let sender_pin = parse_pin_hex(&sender_pin_text)?;
    ensure!(
        receiver_pin != sender_pin,
        "the two isolated engine processes reused one temporary identity"
    );

    let offer = value(&receiver_result, "offer")?;
    ensure_eq(
        &offer,
        &format!("offer {name_hex} {bytes}"),
        "receiver offer status",
    )?;
    ensure!(
        !sender_result.contains_key("offer"),
        "sender unexpectedly reported a receiver offer"
    );

    let receiver_done = parse_done(&value(&receiver_result, "done")?, bytes, &sha_hex)?;
    let sender_done = parse_done(&value(&sender_result, "done")?, bytes, &sha_hex)?;
    ensure!(
        receiver_done.receipt == sender_done.receipt,
        "sender and receiver status receipts differ"
    );

    let receiver_timing = value(&receiver_result, "timing")?;
    let (payload_ns, verified_ns) = parse_timing(&receiver_timing)?;
    ensure!(
        u128::from(verified_ns) <= receiver_done.elapsed_ns,
        "verified timing {verified_ns} exceeds receiver elapsed {}",
        receiver_done.elapsed_ns
    );

    ensure_eq(&value(&receiver_result, "close")?, "ok", "receiver close")?;
    ensure_eq(
        &value(&receiver_result, "post_close_timing")?,
        "error session",
        "receiver timing after close",
    )?;
    ensure_eq(
        &value(&receiver_result, "post_close_status")?,
        "error session",
        "receiver status after close",
    )?;
    ensure_eq(
        &value(&sender_result, "timing")?,
        "error state",
        "sender timing",
    )?;
    ensure_eq(&value(&sender_result, "close")?, "ok", "sender close")?;
    ensure_eq(
        &value(&sender_result, "post_close_status")?,
        "error session",
        "sender status after close",
    )?;

    let sender_receipt_path = root.join("sender_receipt.txt");
    let receiver_receipt_path = root.join("receiver_receipt.txt");
    fs::write(&sender_receipt_path, &sender_done.receipt)?;
    fs::write(&receiver_receipt_path, &receiver_done.receipt)?;

    let saved_source_receipt = single_receipt(
        &source
            .parent()
            .ok_or_else(|| anyhow!("source has no parent directory"))?
            .join("receipts"),
    )?;
    let saved_receiver_receipt = single_receipt(&received_dir.join("receipts"))?;
    let saved_source_text = fs::read_to_string(&saved_source_receipt)?;
    let saved_receiver_text = fs::read_to_string(&saved_receiver_receipt)?;
    ensure_eq(
        &saved_source_text,
        &sender_done.receipt,
        "sender saved receipt against done status",
    )?;
    ensure_eq(
        &saved_receiver_text,
        &receiver_done.receipt,
        "receiver saved receipt against done status",
    )?;
    ensure_eq(
        &saved_source_text,
        &saved_receiver_text,
        "both saved receipts",
    )?;
    receipt::verify(&saved_source_receipt, sender_pin, receiver_pin)
        .context("verifying sender saved receipt")?;
    receipt::verify(&saved_receiver_receipt, sender_pin, receiver_pin)
        .context("verifying receiver saved receipt")?;
    ensure!(
        receipt::verify(&saved_receiver_receipt, receiver_pin, sender_pin).is_err(),
        "saved receipt verified with sender and receiver roles swapped"
    );

    let received_path = received_dir.join(&filename);
    ensure!(
        received_path.is_file(),
        "expected received file is missing: {}",
        received_path.display()
    );
    let received_bytes =
        fs::read(&received_path).with_context(|| format!("reading {}", received_path.display()))?;
    ensure!(
        received_bytes == payload,
        "received bytes differ from the generated source bytes"
    );
    ensure_eq(
        &hex::encode(Sha256::digest(&received_bytes)),
        &sha_hex,
        "received SHA-256",
    )?;
    let source_bytes = fs::read(&source)?;
    ensure_eq(
        &hex::encode(Sha256::digest(&source_bytes)),
        &sha_hex,
        "source SHA-256 after transfer",
    )?;
    ensure!(
        !received_dir.join("direct-test.bin").exists(),
        "fixture-named file appeared in destination"
    );

    let sender_close = value(&sender_result, "close")?;
    let receiver_close = value(&receiver_result, "close")?;
    let summary = format!(
        "bytes={bytes}\nname_hex={name_hex}\nsha256={sha_hex}\n\
         sender_pin={sender_pin_text}\nreceiver_pin={receiver_pin_text}\n\
         offer={offer}\nsender_done_bytes={bytes}\nreceiver_done_bytes={bytes}\n\
         sender_elapsed_ns={}\nreceiver_elapsed_ns={}\npayload_ns={payload_ns}\n\
         verified_ns={verified_ns}\nsender_close={sender_close}\nreceiver_close={receiver_close}\n\
         received={}\nsender_receipt={}\nreceiver_receipt={}\n",
        sender_done.elapsed_ns,
        receiver_done.elapsed_ns,
        received_path.display(),
        sender_receipt_path.display(),
        receiver_receipt_path.display(),
    );
    write_atomic(&root.join("summary.txt"), &summary)?;

    if owned {
        let _ = fs::remove_dir_all(&root);
    }
    Ok(())
}
