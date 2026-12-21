//! Offline-prefix CLI preflight tests. These only exercise pure flag validation
//! and must never open a socket or start discovery.

use std::process::Command;

fn ftx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ftx"))
}

fn pin() -> String {
    "ab".repeat(32)
}

fn run(args: &[String]) -> (bool, String, String) {
    let output = ftx().args(args).output().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn assert_send_rejected(args: &[String], fragment: &str) {
    let (success, _stdout, stderr) = run(args);
    assert!(!success, "send unexpectedly succeeded: {args:?}");
    assert!(
        stderr.contains(fragment),
        "missing {fragment:?} in stderr for {args:?}: {stderr}"
    );
}

fn base_send(dir: &std::path::Path) -> Vec<String> {
    let source = dir.join("payload.bin");
    std::fs::write(&source, b"offline test payload").unwrap();
    vec![
        "send".into(),
        "--connect".into(),
        "192.168.1.20:9000".into(),
        "--bind".into(),
        "192.168.1.10".into(),
        "--require-local-ip".into(),
        "192.168.1.10".into(),
        "--offline-prefix".into(),
        "24".into(),
        "--tls".into(),
        "--peer".into(),
        pin(),
        source.display().to_string(),
    ]
}

fn replace_arg(args: &mut Vec<String>, flag: &str, value: Option<&str>) {
    let pos = args.iter().position(|arg| arg == flag).unwrap();
    match value {
        Some(value) => args[pos + 1] = value.to_string(),
        None => {
            args.drain(pos..pos + 2);
        }
    }
}

fn remove_flag(args: &mut Vec<String>, flag: &str) {
    let pos = args.iter().position(|arg| arg == flag).unwrap();
    args.remove(pos);
}

fn append_args(args: &mut Vec<String>, extra: &[&str]) {
    // Insert extra flags before the trailing source path.
    let source = args.pop().unwrap();
    args.extend(extra.iter().map(|value| value.to_string()));
    args.push(source);
}

#[test]
fn offline_send_preflight_refusals_happen_before_network() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_send(dir.path());

    let mut args = base.clone();
    replace_arg(&mut args, "--require-local-ip", None);
    assert_send_rejected(&args, "--offline-prefix requires --require-local-ip");

    let mut args = base.clone();
    replace_arg(&mut args, "--bind", None);
    assert_send_rejected(&args, "unbound");

    let mut args = base.clone();
    replace_arg(&mut args, "--bind", Some("192.168.1.11"));
    assert_send_rejected(&args, "matching --require-local-ip");

    let mut args = base.clone();
    replace_arg(&mut args, "--require-local-ip", Some("127.0.0.1"));
    replace_arg(&mut args, "--bind", Some("127.0.0.1"));
    replace_arg(&mut args, "--connect", Some("127.0.0.2:9000"));
    assert_send_rejected(&args, "RFC1918");

    for (connect, fragment) in [
        ("192.168.2.20:9000", "outside local subnet"),
        ("10.0.0.20:9000", "outside local subnet"),
        ("192.168.1.10:9000", "differ from the local address"),
        ("192.168.1.0:9000", "network"),
        ("192.168.1.255:9000", "broadcast"),
        ("8.8.8.8:9000", "RFC1918"),
        ("192.168.1.20:0", "ambiguous"),
    ] {
        let mut args = base.clone();
        replace_arg(&mut args, "--connect", Some(connect));
        assert_send_rejected(&args, fragment);
    }

    for prefix in ["7", "31"] {
        let mut args = base.clone();
        replace_arg(&mut args, "--offline-prefix", Some(prefix));
        assert_send_rejected(&args, "between 8 and 30");
    }

    let mut args = base.clone();
    remove_flag(&mut args, "--tls");
    assert_send_rejected(&args, "requires explicit --tls");

    let mut args = base.clone();
    replace_arg(&mut args, "--peer", None);
    assert_send_rejected(&args, "requires an explicit --peer pin");

    let mut args = base.clone();
    replace_arg(&mut args, "--connect", None);
    assert_send_rejected(&args, "requires an explicit numeric --connect");

    let mut args = base.clone();
    append_args(&mut args, &["--to", "receiver-name"]);
    assert_send_rejected(&args, "discovery-based outbound");

    let mut args = base.clone();
    append_args(&mut args, &["--quic"]);
    assert_send_rejected(&args, "--quic");

    let mut args = base.clone();
    append_args(&mut args, &["--vpn-only"]);
    assert_send_rejected(&args, "--vpn-only");
}

fn base_receive(dir: &std::path::Path) -> Vec<String> {
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    vec![
        "receive".into(),
        "--listen".into(),
        "192.168.1.10:9000".into(),
        "--out".into(),
        out.display().to_string(),
        "--require-local-ip".into(),
        "192.168.1.10".into(),
        "--offline-prefix".into(),
        "24".into(),
        "--tls".into(),
        "--peer".into(),
        pin(),
    ]
}

fn assert_receive_rejected(args: &[String], fragment: &str) {
    let (success, _stdout, stderr) = run(args);
    assert!(!success, "receive unexpectedly succeeded: {args:?}");
    assert!(
        stderr.contains(fragment),
        "missing {fragment:?} in stderr for {args:?}: {stderr}"
    );
}

#[test]
fn offline_receive_preflight_refusals_happen_before_bind() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_receive(dir.path());

    let mut args = base.clone();
    replace_arg(&mut args, "--require-local-ip", None);
    assert_receive_rejected(&args, "--offline-prefix requires --require-local-ip");

    let mut args = base.clone();
    replace_arg(&mut args, "--listen", Some("0.0.0.0:9000"));
    assert_receive_rejected(&args, "wildcard");

    let mut args = base.clone();
    replace_arg(&mut args, "--listen", Some("192.168.1.11:9000"));
    assert_receive_rejected(&args, "same numeric IPv4");

    let mut args = base.clone();
    replace_arg(&mut args, "--listen", Some("127.0.0.1:9000"));
    assert_receive_rejected(&args, "same numeric IPv4");

    let mut args = base.clone();
    replace_arg(&mut args, "--require-local-ip", Some("127.0.0.1"));
    replace_arg(&mut args, "--listen", Some("127.0.0.1:9000"));
    assert_receive_rejected(&args, "RFC1918");

    let mut args = base.clone();
    args.push("--advertise".into());
    assert_receive_rejected(&args, "--advertise");

    let mut args = base.clone();
    remove_flag(&mut args, "--tls");
    assert_receive_rejected(&args, "requires explicit --tls");

    let mut args = base.clone();
    replace_arg(&mut args, "--peer", None);
    assert_receive_rejected(&args, "requires an explicit --peer pin");

    let mut args = base.clone();
    args.push("--quic".into());
    assert_receive_rejected(&args, "--quic");

    let mut args = base.clone();
    args.push("--vpn-only".into());
    assert_receive_rejected(&args, "--vpn-only");

    for prefix in ["7", "31"] {
        let mut args = base.clone();
        replace_arg(&mut args, "--offline-prefix", Some(prefix));
        assert_receive_rejected(&args, "between 8 and 30");
    }
}

#[test]
fn offline_prefix_is_documented_for_send_and_receive() {
    for subcommand in ["send", "receive"] {
        let output = ftx().args([subcommand, "--help"]).output().unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("--offline-prefix"),
            "{subcommand} help missing --offline-prefix: {stdout}"
        );
    }
}
