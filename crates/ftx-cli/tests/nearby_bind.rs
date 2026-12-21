//! Offline validation for `discover --nearby --bind`. No browsing starts.

use std::process::Command;

fn ftx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ftx"))
}

fn run(args: &[&str]) -> (bool, String, String) {
    let output = ftx().args(args).output().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn discover_nearby_bind_requires_strict_private_ipv4() {
    for bad in ["not-an-ip", "localhost", "8.8.8.8", "127.0.0.1", "169.254.1.1", "::1"] {
        let (success, stdout, stderr) = run(&["discover", "--nearby", "--bind", bad, "--timeout", "0"]);
        assert!(!success, "discover accepted --bind {bad}: stdout={stdout}");
        assert!(!stdout.contains("FTX_NEARBY"), "unexpected nearby output: {stdout}");
        assert!(!stderr.is_empty(), "missing error for --bind {bad}");
    }

    let (success, stdout, stderr) = run(&["discover", "--bind", "192.168.1.10", "--timeout", "0"]);
    assert!(!success, "discover accepted --bind without --nearby");
    assert!(!stdout.contains("FTX_NEARBY"));
    assert!(stderr.contains("--nearby"), "missing --nearby error: {stderr}");
}

#[test]
fn discover_help_documents_nearby_bind() {
    let output = ftx().args(["discover", "--help"]).output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--nearby"), "{stdout}");
    assert!(stdout.contains("--bind"), "{stdout}");
}
