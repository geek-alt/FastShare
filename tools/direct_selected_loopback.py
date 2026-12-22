r"""Offline selected single-file loopback integration check for FastShare.

This tool is an offline, localhost-only integration test. It never starts,
inspects, loads or commands a real FastShare application, an ADB/device
session, a Wi-Fi Direct radio, a network configuration command or any external
network traffic. Loopback success is NOT a Wi-Fi Direct claim.

What it checks
--------------
1. Two isolated copies of a native Windows fastshare_engine.dll are placed in
   separate temporary directories and loaded through ctypes. Their module
   handles and function addresses differ, each copy generates its own
   temporary identity, and session/status/busy state is not shared between
   the two module instances.
2. The release engine's loopback restriction is verified, not weakened:
   production FileTrial::run_selected passes cfg!(test) as its loopback
   permission, so a release DLL (cfg!(test) == false) must reject a loopback
   receive start and reach terminal status 'error failed'. If a release DLL
   ever accepts loopback, this test fails instead of treating it as a pass.
3. Because release loopback is forbidden, the actual selected single-file
   transfer runs through a Rust #[cfg(test)]-only harness in
   crates/ftx-bench/src/direct_selected_loopback_tests.rs. That harness is
   compiled only under cfg(test), spawns two isolated child engine processes
   (receiver and sender), and drives the real direct_native::command grammar
   on 127.0.0.1. The sender and receiver starts use the optional final two
   tokens NAME_HEX and SHA256 (canonical lowercase hex of the UTF-8 basename
   and the 64-digit content digest); status lines keep their existing shape,
   e.g. 'offer NAME_HEX BYTES' and 'done BYTES ELAPSED_NANOS SHA256 RECEIPT_HEX'.
   NOTE: the native agent owns that production change; this tool only adds the
   tests.
4. This script generates a deterministic non-fixture filename
   ('Field notes <digest prefix>.bin') and a 256 KiB pseudo-random payload,
   runs the harness with --locked --offline, then independently checks the
   produced artifacts: byte-for-byte payload comparison, source/received
   SHA-256 comparison, exact offer name/size and digest, sender/receiver done
   receipts equal and equal to the saved receipt files, receiver timing
   (0 < payload_ns <= verified_ns <= receiver_elapsed_ns), and both close
   acknowledgements followed by 'error session' status/timing.
5. The saved receipt and received file are verified with the standalone
   tools/verify_receipt.py --sender PIN --receiver PIN --file PATH, a
   different implementation from the Rust verifier. Swapped pins, a wrong
   local file and a tampered receipt must all be rejected by it.

Required include line (this tool does NOT edit existing source; add it in
crates/ftx-bench/src/lib.rs):

    #[cfg(test)]
    #[path = "direct_selected_loopback_tests.rs"]
    mod direct_selected_loopback_tests;

Usage
-----
    python -B tools/direct_selected_loopback.py [PATH_TO_DLL] [--keep-artifacts]

If PATH_TO_DLL is omitted the newest expected local build output is used:
target/release/ftx_cli.dll, then
apps/windows/bin-direct-file/fastshare_engine.dll, then
target/release/fastshare_engine.dll (all under this repository).

Requirements: Windows x64, Python 3.11+ with 'cryptography' installed for
tools/verify_receipt.py, and an installed Rust toolchain with the workspace
dependencies already available offline. The release DLL supplied here is used
only for the two-copy isolation/guard probe; the selected loopback transfer
runs in the cfg(test) Rust harness in crates/ftx-bench/src of this repository.
No commits are made and no application, device or radio is touched.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_RECEIPT = REPO_ROOT / "tools" / "verify_receipt.py"
HARNESS_MODULE = "direct_selected_loopback_tests"
HARNESS_FILE = REPO_ROOT / "crates" / "ftx-bench" / "src" / f"{HARNESS_MODULE}.rs"
LIB_RS = REPO_ROOT / "crates" / "ftx-bench" / "src" / "lib.rs"
TEST_FILTER = f"{HARNESS_MODULE}::selected_loopback_end_to_end"
INCLUDE_LINE = (
    "#[cfg(test)]\n"
    '#[path = "direct_selected_loopback_tests.rs"]\n'
    "mod direct_selected_loopback_tests;"
)
DLL_CANDIDATES = (
    REPO_ROOT / "target" / "release" / "ftx_cli.dll",
    REPO_ROOT / "apps" / "windows" / "bin-direct-file" / "fastshare_engine.dll",
    REPO_ROOT / "target" / "release" / "fastshare_engine.dll",
)
PIN_RE = re.compile(r"pin ([0-9a-f]{64})")
LOWER_HEX_RE = re.compile(r"[0-9a-f]+")
PORTABLE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,119}")
RESERVED_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
FIXTURE_NAME = "direct-test.bin"
PAYLOAD_BYTES = 256 * 1024
PAYLOAD_SEED = b"FastShare selected loopback integration payload v1"
ARTIFACT_ENV = "FASTSHARE_SELECTED_LOOPBACK_ARTIFACT_DIR"
ROLE_ENV = "FASTSHARE_SELECTED_LOOPBACK_ROLE"
CONFIG_ENV = "FASTSHARE_SELECTED_LOOPBACK_CONFIG"


class Failure(RuntimeError):
    """Bounded test failure with a safe local diagnostic."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise Failure(reason)


def require_eq(actual, expected, label: str) -> None:
    if actual != expected:
        raise Failure(f"{label}: expected {expected!r}, got {actual!r}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def tail(text: str, limit: int = 6000) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return "...[trimmed]...\n" + text[-limit:]


def find_dll(explicit: Path | None) -> Path:
    if explicit is not None:
        path = explicit.expanduser()
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        require(path.is_file(), f"engine DLL not found: {path}")
        return path
    for candidate in DLL_CANDIDATES:
        if candidate.is_file():
            return candidate.resolve()
    raise Failure(
        "No fastshare_engine.dll build output was found. Build the release "
        "engine (cargo build --locked --release -p ftx-cli) or pass the DLL "
        "path explicitly. Checked: "
        + ", ".join(str(path) for path in DLL_CANDIDATES)
    )


class Engine:
    """One loaded copy of fastshare_engine.dll with its exact C ABI wrapper."""

    def __init__(self, path: Path):
        self.path = path
        self._dll = ctypes.CDLL(str(path.resolve()))
        function = self._dll.fastshare_direct_command
        function.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        function.restype = ctypes.c_size_t
        self._function = function
        self.handle = int(self._dll._handle)
        self.address = int(ctypes.cast(function, ctypes.c_void_p).value or 0)

    def command(self, line: str) -> str:
        require(
            isinstance(line, str)
            and 0 < len(line) <= 4096
            and all(0x20 <= ord(char) <= 0x7E for char in line),
            "test constructed a non-canonical native command",
        )
        data = line.encode("ascii")
        output = ctypes.create_string_buffer(65536)
        written = int(self._function(data, len(data), output, len(output)))
        require(
            0 < written <= len(output),
            f"native command returned invalid length {written} for {line[:40]!r}",
        )
        reply = output.raw[:written].decode("ascii")
        require(
            bool(reply) and "\n" not in reply and "\r" not in reply,
            "native reply was empty or multiline",
        )
        return reply

    def unload(self) -> None:
        if self._dll is None:
            return
        handle = self.handle
        self._function = None
        self._dll = None
        try:
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(handle))
        except Exception:
            pass


def open_session(engine: Engine, session: str) -> str:
    reply = engine.command(f"open {session}")
    match = PIN_RE.fullmatch(reply)
    require(match is not None, f"open returned unexpected reply: {reply!r}")
    return match.group(1)


def safe_close(engine: Engine, session: str) -> None:
    """Best-effort cleanup that never hides the primary test verdict."""
    try:
        status = engine.command(f"status {session}")
    except Failure:
        return
    if not (status == "idle" or status.startswith(("done ", "error "))):
        try:
            engine.command(f"cancel {session}")
        except Failure:
            pass
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                status = engine.command(f"status {session}")
            except Failure:
                break
            if status.startswith(("error ", "done ")):
                break
            time.sleep(0.02)
    try:
        engine.command(f"close {session}")
    except Failure:
        pass


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    require(isinstance(port, int) and 1 <= port <= 65535, "ephemeral loopback port invalid")
    return port


def check_release_isolation_and_guard(dll_path: Path, work: Path) -> dict:
    """Load two isolated DLL copies; prove separate globals and release guard."""
    instances = work / "instances"
    path_a = instances / "a" / "fastshare_engine.dll"
    path_b = instances / "b" / "fastshare_engine.dll"
    path_a.parent.mkdir(parents=True)
    path_b.parent.mkdir(parents=True)
    shutil.copy2(dll_path, path_a)
    shutil.copy2(dll_path, path_b)
    source_digest = sha256_file(dll_path)
    require_eq(sha256_file(path_a), source_digest, "instance A copy digest")
    require_eq(sha256_file(path_b), source_digest, "instance B copy digest")

    engine_a = Engine(path_a)
    engine_b = Engine(path_b)
    try:
        require(
            engine_a.handle != engine_b.handle and engine_a.handle > 0 and engine_b.handle > 0,
            "the two DLL copies were not loaded as two distinct modules",
        )
        require(
            engine_a.address != engine_b.address and engine_a.address > 0 and engine_b.address > 0,
            "the two DLL copies resolved to the same function address",
        )

        session_a = "11" * 16
        session_b = "22" * 16
        extra_session = "33" * 16
        pin_a = open_session(engine_a, session_a)
        pin_b = open_session(engine_b, session_b)
        require(pin_a != pin_b, "the two DLL instances generated the same temporary pin")

        require_eq(engine_a.command(f"status {session_a}"), "idle", "instance A own status")
        require_eq(engine_b.command(f"status {session_b}"), "idle", "instance B own status")
        require_eq(engine_a.command(f"status {session_b}"), "error session", "instance A foreign status")
        require_eq(engine_b.command(f"status {session_a}"), "error session", "instance B foreign status")
        require_eq(
            engine_a.command(f"open {extra_session}"),
            "error busy",
            "instance A independent busy state",
        )
        require_eq(
            engine_b.command(f"open {extra_session}"),
            "error busy",
            "instance B independent busy state",
        )
        require_eq(engine_a.command(f"close {session_b}"), "error session", "instance A foreign close")
        require_eq(engine_b.command(f"status {session_b}"), "idle", "instance B survives foreign close")

        # Release loopback must be refused. Use the legacy 13-token start so
        # this guard probe does not depend on the newer selected-file tokens.
        port = free_loopback_port()
        guard_dir = work / "guard_out"
        guard_dir.mkdir()
        guard_hex = str(guard_dir.resolve()).encode("utf-8").hex()
        start = (
            f"start {session_a} receive 127.0.0.1 127.0.0.1 {port} {pin_b} "
            f"4096 {guard_hex} 1 1 20 11111"
        )
        reply = engine_a.command(start)
        require_eq(reply, "ok", "release legacy start grammar for loopback guard probe")

        sequence = 1
        status = ""
        violation = ""
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            status = engine_a.command(f"status {session_a}")
            if status.startswith("error "):
                break
            if status in ("listening", "offer") or status.startswith(("offer ", "progress ", "done ")):
                violation = status
                break
            require(status == "starting", f"unexpected release status during loopback probe: {status!r}")
            sequence += 1
            renew = engine_a.command(f"renew {session_a} {sequence} {sequence} 20 11111")
            if renew != "ok":
                status = engine_a.command(f"status {session_a}")
                if status.startswith("error "):
                    break
                raise Failure(
                    f"release loopback probe renew failed ({renew!r}) with status {status!r}"
                )
            time.sleep(0.01)
        require(
            not violation,
            "release fastshare_engine.dll unexpectedly accepted a loopback route "
            f"(status {violation!r}); release loopback must remain forbidden",
        )
        require_eq(
            status,
            "error failed",
            "release DLL loopback guard terminal status (restriction must stay intact)",
        )
        require_eq(
            engine_b.command(f"status {session_b}"),
            "idle",
            "instance B state after instance A loopback refusal",
        )
        require_eq(engine_a.command(f"close {session_a}"), "ok", "instance A close after refusal")
        require_eq(engine_a.command(f"status {session_a}"), "error session", "instance A closed")
        require_eq(engine_b.command(f"close {session_b}"), "ok", "instance B close")
        require_eq(engine_b.command(f"status {session_b}"), "error session", "instance B closed")
        require(
            not any(guard_dir.iterdir()),
            "the refused release loopback probe created destination files",
        )
        return {
            "dll_sha256": source_digest,
            "handle_a": engine_a.handle,
            "handle_b": engine_b.handle,
            "address_a": engine_a.address,
            "address_b": engine_b.address,
            "pin_a": pin_a,
            "pin_b": pin_b,
        }
    finally:
        safe_close(engine_a, "11" * 16)
        safe_close(engine_b, "22" * 16)
        engine_a.unload()
        engine_b.unload()


def deterministic_payload(size: int = PAYLOAD_BYTES) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < size:
        output.extend(
            hashlib.sha256(PAYLOAD_SEED + counter.to_bytes(8, "little")).digest()
        )
        counter += 1
    return bytes(output[:size])


def validate_portable_name(name: str) -> None:
    require(
        PORTABLE_NAME_RE.fullmatch(name) is not None
        and not name.endswith((" ", ".")),
        f"generated filename is not portable: {name!r}",
    )
    stem = name.split(".", 1)[0].strip(" ").upper()
    require(stem not in RESERVED_STEMS, f"generated filename uses a reserved stem: {name!r}")
    require(name.lower() != FIXTURE_NAME, "generated filename must not be the fixture name")


def generate_selection() -> dict:
    payload = deterministic_payload()
    digest = hashlib.sha256(payload).hexdigest()
    filename = f"Field notes {digest[:12]}.bin"
    validate_portable_name(filename)
    name_hex = filename.encode("utf-8").hex()
    require_eq(name_hex, name_hex.lower(), "canonical lowercase name_hex")
    return {
        "payload": payload,
        "filename": filename,
        "name_hex": name_hex,
        "sha256": digest,
        "bytes": len(payload),
    }


def read_kv(path: Path) -> dict:
    require(path.is_file(), f"missing artifact file: {path}")
    result = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        if not raw_line:
            continue
        require("=" in raw_line, f"malformed line in {path.name}: {raw_line[:80]!r}")
        key, value = raw_line.split("=", 1)
        require(key and key not in result, f"duplicate or empty key in {path.name}: {key!r}")
        result[key] = value
    return result


def diagnostic_summary(artifact_dir: Path) -> str:
    parts = []
    for name in (
        "receiver_error.txt",
        "sender_error.txt",
        "receiver_child.log",
        "receiver_child.err",
        "sender_child.log",
        "sender_child.err",
        "summary.txt",
    ):
        path = artifact_dir / name
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                parts.append(f"--- {name} ---\n{tail(text, 3000)}")
    return "\n".join(parts)


def run_rust_harness(artifact_dir: Path, selection: dict) -> None:
    require(HARNESS_FILE.is_file(), f"missing Rust test harness file: {HARNESS_FILE}")
    require(LIB_RS.is_file(), f"missing workspace source: {LIB_RS}")
    lib_text = LIB_RS.read_text(encoding="utf-8")
    require(
        HARNESS_MODULE in lib_text,
        "the Rust cfg(test) harness is not included in crates/ftx-bench/src/lib.rs. "
        f"Add exactly:\n{INCLUDE_LINE}",
    )
    for env_name in (ROLE_ENV, CONFIG_ENV, ARTIFACT_ENV):
        os.environ.pop(env_name, None)

    input_dir = artifact_dir / "input"
    received_dir = artifact_dir / "received"
    input_dir.mkdir(parents=True, exist_ok=True)
    received_dir.mkdir(parents=True, exist_ok=True)
    source = (input_dir / selection["filename"]).resolve()
    source.write_bytes(selection["payload"])
    (artifact_dir / "input.txt").write_text(
        "\n".join(
            (
                f"source={source}",
                f"bytes={selection['bytes']}",
                f"name_hex={selection['name_hex']}",
                f"sha256={selection['sha256']}",
            )
        )
        + "\n",
        encoding="utf-8",
    )

    cargo = shutil.which("cargo")
    require(cargo is not None, "cargo executable was not found on PATH")
    command = [
        cargo,
        "test",
        "--locked",
        "--offline",
        "-p",
        "ftx-bench",
        "--lib",
        TEST_FILTER,
        "--",
        "--exact",
        "--nocapture",
        "--test-threads=1",
    ]
    env = os.environ.copy()
    env[ARTIFACT_ENV] = str(artifact_dir.resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop(ROLE_ENV, None)
    env.pop(CONFIG_ENV, None)
    try:
        completed = subprocess.run(
            command,
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        raise Failure("cargo test of the cfg(test) loopback harness timed out") from None
    output = (completed.stdout or "") + "\n" + (completed.stderr or "")
    if completed.returncode != 0:
        extra = diagnostic_summary(artifact_dir)
        raise Failure(
            "cargo test of the cfg(test) loopback harness failed (exit "
            f"{completed.returncode}).\n{tail(output)}\n{extra}"
        )
    require(
        f"test {TEST_FILTER} ... ok" in (completed.stdout or "")
        and re.search(r"test result: ok\. 1 passed; 0 failed", completed.stdout or ""),
        "the cfg(test) loopback test did not run exactly once. Check the include "
        f"line in crates/ftx-bench/src/lib.rs:\n{INCLUDE_LINE}\n{tail(output)}",
    )


def run_verify_receipt(
    receipt: Path, sender_pin: str, receiver_pin: str, file_path: Path
) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [
            sys.executable,
            "-B",
            str(VERIFY_RECEIPT),
            str(receipt),
            "--sender",
            sender_pin,
            "--receiver",
            receiver_pin,
            "--file",
            str(file_path),
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


def verify_artifacts(artifact_dir: Path, selection: dict, work: Path) -> dict:
    filename = selection["filename"]
    payload = selection["payload"]
    name_hex = selection["name_hex"]
    sha = selection["sha256"]
    size = selection["bytes"]

    summary = read_kv(artifact_dir / "summary.txt")
    require_eq(summary.get("bytes"), str(size), "summary bytes")
    require_eq(summary.get("name_hex"), name_hex, "summary name_hex")
    require_eq(summary.get("sha256"), sha, "summary sha256")
    offer = f"offer {name_hex} {size}"
    require_eq(summary.get("offer"), offer, "summary offer status")
    require_eq(summary.get("sender_close"), "ok", "summary sender close")
    require_eq(summary.get("receiver_close"), "ok", "summary receiver close")

    sender_pin = summary.get("sender_pin", "")
    receiver_pin = summary.get("receiver_pin", "")
    require(
        re.fullmatch(r"[0-9a-f]{64}", sender_pin) is not None
        and re.fullmatch(r"[0-9a-f]{64}", receiver_pin) is not None
        and sender_pin != receiver_pin,
        "summary pins are not two distinct lowercase SHA-256 fingerprints",
    )
    try:
        sender_elapsed = int(summary["sender_elapsed_ns"])
        receiver_elapsed = int(summary["receiver_elapsed_ns"])
        payload_ns = int(summary["payload_ns"])
        verified_ns = int(summary["verified_ns"])
    except (KeyError, ValueError):
        raise Failure("summary timing fields are missing or non-decimal") from None
    require(
        0 < sender_elapsed
        and 0 < payload_ns <= verified_ns <= receiver_elapsed,
        "invalid receiver timing order or non-positive elapsed nanoseconds",
    )

    receiver_result = read_kv(artifact_dir / "receiver_result.txt")
    sender_result = read_kv(artifact_dir / "sender_result.txt")
    require_eq(receiver_result.get("pin"), receiver_pin, "receiver child pin")
    require_eq(sender_result.get("pin"), sender_pin, "sender child pin")
    require_eq(receiver_result.get("offer"), offer, "receiver child offer")
    require("offer" not in sender_result, "sender child unexpectedly reported an offer")
    require_eq(receiver_result.get("close"), "ok", "receiver child close")
    require_eq(sender_result.get("close"), "ok", "sender child close")
    require_eq(receiver_result.get("post_close_timing"), "error session", "receiver post-close timing")
    require_eq(receiver_result.get("post_close_status"), "error session", "receiver post-close status")
    require_eq(sender_result.get("timing"), "error state", "sender timing")
    require_eq(sender_result.get("post_close_status"), "error session", "sender post-close status")
    require_eq(
        receiver_result.get("timing"),
        f"timing {payload_ns} {verified_ns}",
        "receiver child timing line",
    )

    done_lines = {}
    for role, result, elapsed in (
        ("sender", sender_result, sender_elapsed),
        ("receiver", receiver_result, receiver_elapsed),
    ):
        line = result.get("done", "")
        fields = line.split(" ")
        require(
            len(fields) == 5 and fields[0] == "done",
            f"{role} done status is not the unchanged five-field shape: {line[:80]!r}",
        )
        require_eq(fields[1], str(size), f"{role} done bytes")
        require(
            fields[2].isdigit() and int(fields[2]) > 0,
            f"{role} done elapsed nanoseconds is not a positive decimal",
        )
        require_eq(int(fields[2]), elapsed, f"{role} done elapsed against summary")
        require_eq(fields[3], sha, f"{role} done SHA-256")
        require(
            len(fields[4]) >= 2
            and len(fields[4]) % 2 == 0
            and LOWER_HEX_RE.fullmatch(fields[4]) is not None,
            f"{role} done receipt is not canonical lowercase hex",
        )
        receipt_bytes = bytes.fromhex(fields[4])
        receipt_text = receipt_bytes.decode("ascii")
        require(
            receipt_text.startswith("FastShare signed manifest v1\n")
            and receipt_text.endswith("\n")
            and "\r" not in receipt_text,
            f"{role} receipt has invalid framing",
        )
        done_lines[role] = (receipt_bytes, receipt_text)

    sender_receipt_bytes, sender_receipt_text = done_lines["sender"]
    receiver_receipt_bytes, receiver_receipt_text = done_lines["receiver"]
    require_eq(sender_receipt_bytes, receiver_receipt_bytes, "sender and receiver done receipts")
    require(
        f"{name_hex} {size} {sha}".encode("ascii") in sender_receipt_bytes,
        "signed receipt does not contain the selected basename, size and digest",
    )

    sender_receipt_file = artifact_dir / "sender_receipt.txt"
    receiver_receipt_file = artifact_dir / "receiver_receipt.txt"
    require_eq(sender_receipt_file.read_bytes(), sender_receipt_bytes, "sender receipt file")
    require_eq(receiver_receipt_file.read_bytes(), receiver_receipt_bytes, "receiver receipt file")

    saved_receipts = {}
    for label, folder in (
        ("input", artifact_dir / "input" / "receipts"),
        ("received", artifact_dir / "received" / "receipts"),
    ):
        entries = sorted(folder.iterdir()) if folder.is_dir() else []
        require(
            len(entries) == 1 and entries[0].is_file(),
            f"expected exactly one saved receipt under {folder}",
        )
        saved_receipts[label] = entries[0]
        require_eq(entries[0].read_bytes(), sender_receipt_bytes, f"{label} saved receipt bytes")

    received_file = artifact_dir / "received" / filename
    require(received_file.is_file(), f"received selected file is missing: {received_file}")
    received_bytes = received_file.read_bytes()
    require(received_bytes == payload, "received file bytes differ from generated source bytes")
    require_eq(hashlib.sha256(received_bytes).hexdigest(), sha, "received file SHA-256")
    source_file = artifact_dir / "input" / filename
    source_bytes = source_file.read_bytes()
    require(source_bytes == payload, "source file bytes changed during the test")
    require_eq(hashlib.sha256(source_bytes).hexdigest(), sha, "source file SHA-256")
    require(
        not (artifact_dir / "received" / FIXTURE_NAME).exists(),
        "fixture-named file appeared in the destination directory",
    )

    # Independent verifier: positive checks on both saved receipts and the
    # received file, then negative checks (swapped pins, wrong file, tamper).
    expected_line = f"{sha} {size} {ascii(filename)}"
    for label, receipt_path in (
        ("sender receipt", sender_receipt_file),
        ("receiver receipt", receiver_receipt_file),
        ("input saved receipt", saved_receipts["input"]),
        ("received saved receipt", saved_receipts["received"]),
    ):
        completed = run_verify_receipt(receipt_path, sender_pin, receiver_pin, received_file)
        combined = (completed.stdout or "") + (completed.stderr or "")
        require(
            completed.returncode == 0
            and "Verified both signatures:" in (completed.stdout or "")
            and "Local contents match:" in (completed.stdout or "")
            and expected_line in (completed.stdout or ""),
            f"verify_receipt.py rejected {label}: {tail(combined, 2000)}",
        )

    swapped = run_verify_receipt(receiver_receipt_file, receiver_pin, sender_pin, received_file)
    require(
        swapped.returncode != 0
        and "Verification failed:" in ((swapped.stdout or "") + (swapped.stderr or "")),
        "verify_receipt.py unexpectedly accepted swapped sender/receiver pins",
    )

    wrong_file = work / "wrong-local-file.bin"
    wrong_file.write_bytes(b"not the selected file\n")
    wrong = run_verify_receipt(receiver_receipt_file, sender_pin, receiver_pin, wrong_file)
    require(
        wrong.returncode != 0
        and "Verification failed:" in ((wrong.stdout or "") + (wrong.stderr or "")),
        "verify_receipt.py unexpectedly accepted a wrong local file",
    )

    tampered_file = work / "tampered-receipt.txt"
    tampered = receiver_receipt_text
    require(sha in tampered, "signed receipt unexpectedly omitted the selected digest")
    tampered = tampered.replace(sha, ("0" if sha[0] != "0" else "1") + sha[1:], 1)
    tampered_file.write_text(tampered, encoding="ascii")
    tamper = run_verify_receipt(tampered_file, sender_pin, receiver_pin, received_file)
    require(
        tamper.returncode != 0
        and "Verification failed:" in ((tamper.stdout or "") + (tamper.stderr or "")),
        "verify_receipt.py unexpectedly accepted a receipt with a changed digest",
    )
    return {
        "sender_pin": sender_pin,
        "receiver_pin": receiver_pin,
        "offer": offer,
        "payload_ns": payload_ns,
        "verified_ns": verified_ns,
        "receiver_elapsed_ns": receiver_elapsed,
        "received_file": received_file,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline selected single-file loopback integration check for FastShare."
    )
    parser.add_argument(
        "dll",
        nargs="?",
        type=Path,
        default=None,
        help="Path to the release fastshare_engine.dll build (auto-detected if omitted).",
    )
    parser.add_argument(
        "--keep-artifacts",
        action="store_true",
        help="Keep the temporary workspace and generated artifacts after the run.",
    )
    args = parser.parse_args(argv)

    work = Path(tempfile.mkdtemp(prefix="fastshare-selected-loopback-"))
    keep = False
    try:
        dll_path = find_dll(args.dll)
        require(VERIFY_RECEIPT.is_file(), f"missing standalone verifier: {VERIFY_RECEIPT}")
        print(f"Engine DLL: {dll_path}")
        print(f"DLL SHA-256: {sha256_file(dll_path)}")
        info = check_release_isolation_and_guard(dll_path, work)
        print(
            "PASS release isolation: two DLL copies at distinct handles/addresses "
            f"(0x{info['handle_a']:x} vs 0x{info['handle_b']:x}) have separate "
            "temporary pins and independent session/busy state"
        )
        print(
            "PASS release loopback guard: receiver start reached 'error failed' "
            "without creating files; the second DLL instance stayed idle"
        )

        selection = generate_selection()
        artifact_dir = work / "artifacts"
        artifact_dir.mkdir()
        print(
            f"Selected input: filename={selection['filename']!r} "
            f"bytes={selection['bytes']} sha256={selection['sha256']}"
        )
        run_rust_harness(artifact_dir, selection)
        result = verify_artifacts(artifact_dir, selection, work)
        print(
            "PASS Rust cfg(test) loopback harness: two isolated engine child "
            f"processes completed {result['offer']!r} with matching receipts, "
            f"timing payload_ns={result['payload_ns']} verified_ns={result['verified_ns']} "
            f"<= elapsed_ns={result['receiver_elapsed_ns']}, both close='ok'"
        )
        print(
            "PASS payload and receipts: received bytes and SHA-256 match the generated "
            "source; sender/receiver/saved receipts are identical; "
            "verify_receipt.py verified both signatures and local file, and rejected "
            "swapped pins, a wrong local file and a tampered receipt"
        )
        print(
            "PASS: selected single-file loopback integration "
            "(two isolated release DLL copies + cfg(test) engine harness; "
            "localhost only, not Wi-Fi Direct)"
        )
        keep = args.keep_artifacts
        return 0
    except Failure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        keep = args.keep_artifacts
        return 1
    finally:
        if keep:
            print(f"Workspace preserved: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
