//! Process-local, one-shot native bridge for a supervised Direct file trial.
//!
//! This module exposes only a command function to trusted in-process callers.
//! It never builds a CLI, reads user input, starts radio setup, selects a
//! network or exposes raw errors. Every reply is one space-separated ASCII
//! line (no trailing newline); all binary and UTF-8 fields on the wire are
//! lower-case hex.
//!
//! Lifecycle: `open SESSION` -> `idle` -> `start ...` -> `starting` ->
//! `listening` -> optional receiver `offer NAME_UTF8_HEX BYTES` ->
//! `progress DONE TOTAL` -> terminal `done ...` or `error CODE` ->
//! optional receiver-only `timing SESSION` -> `timing PAYLOAD_NS VERIFIED_NS`
//! after verified `done` -> `close SESSION`. A session token and its worker
//! are one-shot and cannot be reused. Only one session is live in this
//! process at a time.
//!
//! Optional selected single-file mode appends exactly two FINAL tokens to
//! `start`: `NAME_HEX SHA256` (lower-case hex UTF-8 portable original
//! basename and the exact expected 32-byte digest). The 13-token generated
//! form is unchanged.
//!
//! The shared process ledger pre-debits the exact requested payload size
//! before the worker exists. The `Lease` debit closure accepts only that
//! exact session and reserved size, exactly once. Failed attempts are never
//! refunded; the coordinator maintains durable per-configuration totals.
//!
//! Production Direct file endpoints must be two distinct private IPv4
//! addresses on the fixed file port 45000, for either the Android GO (B1-C)
//! or Windows GO (B1-D) topology and either sender. Loopback is accepted only
//! by the `cfg(test)` harness and never reaches a socket in production.

use crate::direct::{Lease, Observation, Route, Supervisor, EACH, OBSERVATION_MAX_AGE};
use crate::direct_file::{
    is_portable_selected_name, FileHooks, FileReport, FileTrial, SelectedFile, FILE_PORT,
};
use ftx_transport::Identity;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Per-file limit; session replay protection remains independent of file size.
const MAX_FILE_BYTES: u64 = crate::direct::FILE_BYTES_MAX as u64;
fn valid_size(bytes: u64) -> bool {
    (1..=MAX_FILE_BYTES).contains(&bytes)
}
/// Freshness bound for ages expressed by the command grammar.
const MAX_AGE_MS: u64 = 500;
/// How often a blocked explicit approval re-checks the lease.
const OFFER_POLL: Duration = Duration::from_millis(20);
/// Bound for waiting on a revoked/cancelled worker during `close`.
const CLOSE_WAIT: Duration = Duration::from_secs(5);
/// Type-erased, one-shot debit closure held by `direct::Lease`.
type Debit = Box<dyn FnOnce([u8; 16], usize) -> bool + Send>;
type SharedLease = Arc<Lease<Debit>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn error(code: &'static str) -> String {
    format!("error {code}")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    Accepted,
    Declined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AgeMs {
    /// Canonical nonnegative decimal age in milliseconds.
    Value(u64),
    /// Negative/future or beyond u64; always a guard rejection, never accepted.
    Invalid,
}

struct Approval {
    decision: Option<Decision>,
}

enum Phase {
    Idle,
    Starting,
    Listening,
    Offer { name_hex: String, bytes: u64 },
    Progress { done: u64, total: u64 },
    Done(FileReport),
    Error(&'static str),
}

impl Phase {
    fn is_terminal(&self) -> bool {
        matches!(self, Phase::Done(_) | Phase::Error(_))
    }

    fn is_active(&self) -> bool {
        matches!(
            self,
            Phase::Starting | Phase::Listening | Phase::Offer { .. } | Phase::Progress { .. }
        )
    }
}

struct SessionState {
    phase: Phase,
    session: [u8; 16],
    route: Option<Route>,
    identity: Option<Identity>,
    lease: Option<SharedLease>,
    approval: Option<Approval>,
    cancel_requested: bool,
    guard_breached: bool,
    worker: Option<JoinHandle<()>>,
    worker_exited: bool,
}

struct Session {
    token: [u8; 16],
    state: Mutex<SessionState>,
    wake: Condvar,
}

struct BridgeState {
    current: Option<Arc<Session>>,
    seen: HashSet<[u8; 16]>,
}

struct Predebit {
    bytes: usize,
    consumed: bool,
}

struct LedgerState {
    charged: usize,
    predebts: HashMap<[u8; 16], Predebit>,
}

static COMMANDS: OnceLock<Mutex<()>> = OnceLock::new();
static BRIDGE: OnceLock<Mutex<BridgeState>> = OnceLock::new();
static LEDGER: OnceLock<Mutex<LedgerState>> = OnceLock::new();

fn commands() -> &'static Mutex<()> {
    COMMANDS.get_or_init(|| Mutex::new(()))
}

fn bridge() -> &'static Mutex<BridgeState> {
    BRIDGE.get_or_init(|| {
        Mutex::new(BridgeState {
            current: None,
            seen: HashSet::new(),
        })
    })
}

fn ledger() -> &'static Mutex<LedgerState> {
    LEDGER.get_or_init(|| {
        Mutex::new(LedgerState {
            charged: 0,
            predebts: HashMap::new(),
        })
    })
}

/// Charge one live payload reservation before its worker is created.
fn predebit(session: [u8; 16], bytes: usize) -> Result<(), &'static str> {
    if session == [0; 16] || !valid_size(bytes as u64) {
        return Err("invalid");
    }
    let mut ledger = lock(ledger());
    if ledger.predebts.contains_key(&session) {
        return Err("replay");
    }
    // The durable supervisor owns configuration-specific aggregate limits.
    ledger.charged = ledger.charged.checked_add(bytes).ok_or("budget")?;
    ledger.predebts.insert(
        session,
        Predebit {
            bytes,
            consumed: false,
        },
    );
    Ok(())
}

/// Local `Lease` debit closure: exact reserved session and size, once only.
fn consume_predebit(expected: [u8; 16], actual: [u8; 16], bytes: usize) -> bool {
    if expected == [0; 16] || expected != actual || !valid_size(bytes as u64) {
        return false;
    }
    let mut ledger = lock(ledger());
    let Some(predebit) = ledger.predebts.get_mut(&expected) else {
        return false;
    };
    if predebit.consumed || predebit.bytes != bytes {
        return false;
    }
    predebit.consumed = true;
    true
}

fn fail_locked(state: &mut SessionState, code: &'static str) {
    if !state.phase.is_terminal() {
        state.phase = Phase::Error(code);
    }
    if let Some(lease) = state.lease.take() {
        lease.revoke();
    }
}

fn guard_failure(session: &Session, state: &mut SessionState) -> String {
    state.guard_breached = true;
    fail_locked(state, "guard");
    session.wake.notify_all();
    error("guard")
}

fn lease_current(lease: &Lease<Debit>, route: Route, session: [u8; 16]) -> bool {
    Supervisor::current(lease, route, session)
}

fn current_session(token: [u8; 16]) -> Option<Arc<Session>> {
    let bridge = lock(bridge());
    bridge
        .current
        .as_ref()
        .filter(|session| session.token == token)
        .cloned()
}

fn status_text(state: &SessionState) -> String {
    match &state.phase {
        Phase::Idle => "idle".to_owned(),
        Phase::Starting => "starting".to_owned(),
        Phase::Listening => "listening".to_owned(),
        Phase::Offer { name_hex, bytes } => format!("offer {name_hex} {bytes}"),
        Phase::Progress { done, total } => format!("progress {done} {total}"),
        Phase::Done(report) => format!(
            "done {} {} {} {}",
            report.bytes,
            report.elapsed.as_nanos(),
            hex::encode(report.sha256),
            hex::encode(report.receipt.as_bytes())
        ),
        Phase::Error(code) => format!("error {code}"),
    }
}

// ---------------------------------------------------------------------------
// Strict grammar helpers
// ---------------------------------------------------------------------------

fn is_lower_hex_byte(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

fn lex(line: &str) -> Option<Vec<&str>> {
    if line.is_empty() || line.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return None;
    }
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    Some(parts)
}

fn decode_lower_hex(token: &str) -> Option<Vec<u8>> {
    let bytes = token.as_bytes();
    if bytes.is_empty()
        || bytes.len() % 2 != 0
        || !bytes.iter().all(|byte| is_lower_hex_byte(*byte))
    {
        return None;
    }
    hex::decode(token).ok()
}

fn parse_fixed_hex<const N: usize>(token: &str) -> Option<[u8; N]> {
    if token.len() != N * 2 {
        return None;
    }
    let decoded = decode_lower_hex(token)?;
    decoded.try_into().ok()
}

fn parse_session(token: &str) -> Option<[u8; 16]> {
    if token.len() != 32 {
        return None;
    }
    let session: [u8; 16] = parse_fixed_hex(token)?;
    if session == [0; 16] {
        None
    } else {
        Some(session)
    }
}

fn parse_u64_decimal(token: &str) -> Option<u64> {
    let bytes = token.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    let mut value = 0u64;
    for &byte in bytes {
        value = value.checked_mul(10)?.checked_add((byte - b'0') as u64)?;
    }
    Some(value)
}

fn parse_age_ms(token: &str) -> Option<AgeMs> {
    if let Some(magnitude) = token.strip_prefix('-') {
        // A negative age is a future-dated observation. It is recognized only
        // to reject it through the guard (with terminal revocation on renew).
        parse_u64_decimal(magnitude)?;
        return Some(AgeMs::Invalid);
    }
    if !token.bytes().all(|byte| byte.is_ascii_digit()) || token.is_empty() {
        return None;
    }
    if token.len() > 1 && token.starts_with('0') {
        return None;
    }
    Some(match parse_u64_decimal(token) {
        Some(age) => AgeMs::Value(age),
        // Stale beyond any representable monotonic age.
        None => AgeMs::Invalid,
    })
}

fn parse_ipv4(token: &str) -> Option<Ipv4Addr> {
    let address = Ipv4Addr::from_str(token).ok()?;
    // Canonical dotted quad only: no leading zeros, signs or shorthand.
    if address.to_string() != token {
        return None;
    }
    Some(address)
}

fn parse_flags(token: &str) -> Option<[bool; 5]> {
    if token.len() != 5 {
        return None;
    }
    let mut flags = [false; 5];
    for (index, byte) in token.bytes().enumerate() {
        match byte {
            b'0' => flags[index] = false,
            b'1' => flags[index] = true,
            _ => return None,
        }
    }
    Some(flags)
}

fn flags_are_true(flags: [bool; 5]) -> bool {
    // 11111 maps in order to:
    // station_and_internet_preserved, vpn_and_default_routes_unchanged,
    // both_active_and_approved (independently verified fresh worker
    // activity and manual consent on both peers, never UI focus alone),
    // both_members_and_on_link, thermal_and_cellular_ok.
    flags.iter().all(|flag| *flag)
}

fn parse_path(token: &str) -> Option<PathBuf> {
    let bytes = decode_lower_hex(token)?;
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    Some(PathBuf::from(text))
}

// ---------------------------------------------------------------------------
// Command handlers
// ---------------------------------------------------------------------------

fn open_command(token_text: &str) -> String {
    let Some(token) = parse_session(token_text) else {
        return error("invalid");
    };
    let _commands = lock(commands());
    {
        let bridge = lock(bridge());
        if bridge.current.is_some() {
            return error("busy");
        }
        if bridge.seen.contains(&token) {
            return error("replay");
        }
    }
    let identity = match Identity::generate() {
        Ok(identity) => identity,
        Err(_) => return error("failed"),
    };
    let pin = hex::encode(identity.fingerprint());
    let session = Arc::new(Session {
        token,
        state: Mutex::new(SessionState {
            phase: Phase::Idle,
            session: token,
            route: None,
            identity: Some(identity),
            lease: None,
            approval: None,
            cancel_requested: false,
            guard_breached: false,
            worker: None,
            worker_exited: true,
        }),
        wake: Condvar::new(),
    });
    let mut bridge = lock(bridge());
    bridge.seen.insert(token);
    bridge.current = Some(session);
    format!("pin {pin}")
}

struct StartRequest {
    session: [u8; 16],
    send: bool,
    route: Route,
    peer_pin: [u8; 32],
    bytes: u64,
    path: PathBuf,
    android_sequence: u64,
    windows_sequence: u64,
    age_ms: AgeMs,
    flags: [bool; 5],
    selected: Option<SelectedFile>,
}

fn parse_selected_name(token: &str) -> Option<String> {
    let bytes = decode_lower_hex(token)?;
    let name = String::from_utf8(bytes).ok()?;
    if is_portable_selected_name(&name) {
        Some(name)
    } else {
        None
    }
}

fn parse_start(parts: &[&str]) -> Option<StartRequest> {
    if parts.len() != 13 && parts.len() != 15 {
        return None;
    }
    let session = parse_session(parts[1])?;
    let send = match parts[2] {
        "send" => true,
        "receive" => false,
        _ => return None,
    };
    let local = parse_ipv4(parts[3])?;
    let peer = parse_ipv4(parts[4])?;
    let port = u16::try_from(parse_u64_decimal(parts[5])?).ok()?;
    // Production endpoints use only the fixed Direct file port. Loopback keeps
    // its historical parse path so the cfg(test) harness and the release
    // loopback guard probe still reach the worker's invalid-route failure
    // (`error failed`) before any socket is created.
    if port == 0 || (port != FILE_PORT && !(local.is_loopback() && peer.is_loopback())) {
        return None;
    }
    let peer_pin = parse_fixed_hex::<32>(parts[6])?;
    let bytes = parse_u64_decimal(parts[7])?;
    if !valid_size(bytes) {
        return None;
    }
    let path = parse_path(parts[8])?;
    let android_sequence = parse_u64_decimal(parts[9])?;
    let windows_sequence = parse_u64_decimal(parts[10])?;
    let age_ms = parse_age_ms(parts[11])?;
    let flags = parse_flags(parts[12])?;
    // Optional selected single-file mode appends exactly two FINAL tokens:
    // portable original basename (lower-case hex of UTF-8) and expected
    // lower-case hex SHA-256. The base 13-token form stays unchanged.
    let selected = if parts.len() == 15 {
        Some(SelectedFile {
            name: parse_selected_name(parts[13])?,
            sha256: parse_fixed_hex::<32>(parts[14])?,
        })
    } else {
        None
    };
    if bytes > 10_000_000 && selected.is_none() {
        return None;
    }
    let route = Route { local, peer, port };
    Some(StartRequest {
        session,
        send,
        route,
        peer_pin,
        bytes,
        path,
        android_sequence,
        windows_sequence,
        age_ms,
        flags,
        selected,
    })
}

fn start_command(parts: &[&str]) -> String {
    let Some(request) = parse_start(parts) else {
        return error("invalid");
    };
    let _commands = lock(commands());
    let Some(session) = current_session(request.session) else {
        return error("session");
    };
    let mut state = lock(&session.state);
    if !matches!(state.phase, Phase::Idle) {
        return error("state");
    }
    let age_ms = match request.age_ms {
        AgeMs::Value(age) if age < MAX_AGE_MS => age,
        _ => return error("guard"),
    };
    if request.android_sequence == 0
        || request.windows_sequence == 0
        || !flags_are_true(request.flags)
    {
        return error("guard");
    }
    let Some(oldest) = Instant::now().checked_sub(Duration::from_millis(age_ms)) else {
        return error("guard");
    };
    let initial = Observation {
        route: request.route,
        session: request.session,
        oldest,
        android_sequence: request.android_sequence,
        windows_sequence: request.windows_sequence,
        station_and_internet_preserved: request.flags[0],
        vpn_and_default_routes_unchanged: request.flags[1],
        both_active_and_approved: request.flags[2],
        both_members_and_on_link: request.flags[3],
        thermal_and_cellular_ok: request.flags[4],
    };
    let debit_session = request.session;
    let debit: Debit =
        Box::new(move |actual, bytes| consume_predebit(debit_session, actual, bytes));
    let lease = match Lease::new(initial, debit) {
        Ok(lease) => lease,
        Err(_) => return error("guard"),
    };
    let Some(bytes_usize) = usize::try_from(request.bytes).ok() else {
        return error("invalid");
    };
    // The central ledger pre-debits before any worker, socket or lease debit.
    if let Err(code) = predebit(request.session, bytes_usize) {
        return error(code);
    }
    let Some(identity) = state.identity.take() else {
        fail_locked(&mut state, "failed");
        return error("failed");
    };
    let lease = Arc::new(lease);
    let trial = FileTrial {
        route: request.route,
        session: request.session,
        peer_pin: request.peer_pin,
        send: request.send,
        path: request.path,
        bytes: request.bytes,
    };
    let selected = request.selected;
    state.phase = Phase::Starting;
    state.route = Some(request.route);
    state.lease = Some(lease.clone());
    state.approval = None;
    state.cancel_requested = false;
    state.guard_breached = false;
    let worker_session = session.clone();
    let worker_lease = lease.clone();
    let spawned = thread::Builder::new()
        .name("fastshare-direct-file".to_owned())
        .spawn(move || worker_main(worker_session, identity, trial, worker_lease, selected));
    match spawned {
        Ok(handle) => {
            state.worker = Some(handle);
            state.worker_exited = false;
        }
        Err(_) => {
            state.worker_exited = true;
            fail_locked(&mut state, "failed");
            return error("failed");
        }
    }
    "ok".to_owned()
}

struct RenewRequest {
    session: [u8; 16],
    android_sequence: u64,
    windows_sequence: u64,
    age_ms: AgeMs,
    flags: [bool; 5],
}

fn parse_renew(parts: &[&str]) -> Option<RenewRequest> {
    if parts.len() != 6 {
        return None;
    }
    Some(RenewRequest {
        session: parse_session(parts[1])?,
        android_sequence: parse_u64_decimal(parts[2])?,
        windows_sequence: parse_u64_decimal(parts[3])?,
        age_ms: parse_age_ms(parts[4])?,
        flags: parse_flags(parts[5])?,
    })
}

fn renew_command(parts: &[&str]) -> String {
    let Some(request) = parse_renew(parts) else {
        return error("invalid");
    };
    let _commands = lock(commands());
    let Some(session) = current_session(request.session) else {
        return error("session");
    };
    let mut state = lock(&session.state);
    if !state.phase.is_active() {
        return error("state");
    }
    let age_ms = match request.age_ms {
        AgeMs::Value(age) if age < MAX_AGE_MS => age,
        _ => return guard_failure(&session, &mut state),
    };
    if request.android_sequence == 0
        || request.windows_sequence == 0
        || !flags_are_true(request.flags)
    {
        return guard_failure(&session, &mut state);
    }
    let Some(lease) = state.lease.clone() else {
        return guard_failure(&session, &mut state);
    };
    let Some(route) = state.route else {
        return guard_failure(&session, &mut state);
    };
    let Some(oldest) = Instant::now().checked_sub(Duration::from_millis(age_ms)) else {
        return guard_failure(&session, &mut state);
    };
    let next = Observation {
        route,
        session: request.session,
        oldest,
        android_sequence: request.android_sequence,
        windows_sequence: request.windows_sequence,
        station_and_internet_preserved: request.flags[0],
        vpn_and_default_routes_unchanged: request.flags[1],
        both_active_and_approved: request.flags[2],
        both_members_and_on_link: request.flags[3],
        thermal_and_cellular_ok: request.flags[4],
    };
    if !lease.renew(next) {
        return guard_failure(&session, &mut state);
    }
    session.wake.notify_all();
    "ok".to_owned()
}

fn accept_command(parts: &[&str]) -> String {
    if parts.len() != 2 {
        return error("invalid");
    }
    let Some(token) = parse_session(parts[1]) else {
        return error("invalid");
    };
    let _commands = lock(commands());
    let Some(session) = current_session(token) else {
        return error("session");
    };
    let mut state = lock(&session.state);
    let bytes = match &state.phase {
        Phase::Offer { bytes, .. }
            if state
                .approval
                .as_ref()
                .is_some_and(|approval| approval.decision.is_none()) =>
        {
            *bytes
        }
        _ => return error("state"),
    };
    let Some(lease) = state.lease.clone() else {
        return guard_failure(&session, &mut state);
    };
    let Some(route) = state.route else {
        return guard_failure(&session, &mut state);
    };
    if !lease_current(&lease, route, token) {
        return guard_failure(&session, &mut state);
    }
    if let Some(approval) = state.approval.as_mut() {
        approval.decision = Some(Decision::Accepted);
    }
    state.phase = Phase::Progress {
        done: 0,
        total: bytes,
    };
    session.wake.notify_all();
    "ok".to_owned()
}

fn decline_command(parts: &[&str]) -> String {
    if parts.len() != 2 {
        return error("invalid");
    }
    let Some(token) = parse_session(parts[1]) else {
        return error("invalid");
    };
    let _commands = lock(commands());
    let Some(session) = current_session(token) else {
        return error("session");
    };
    let mut state = lock(&session.state);
    match &state.phase {
        Phase::Offer { .. }
            if state
                .approval
                .as_ref()
                .is_some_and(|approval| approval.decision.is_none()) => {}
        _ => return error("state"),
    }
    if let Some(approval) = state.approval.as_mut() {
        approval.decision = Some(Decision::Declined);
    }
    fail_locked(&mut state, "declined");
    session.wake.notify_all();
    "ok".to_owned()
}

fn cancel_command(parts: &[&str]) -> String {
    if parts.len() != 2 {
        return error("invalid");
    }
    let Some(token) = parse_session(parts[1]) else {
        return error("invalid");
    };
    let _commands = lock(commands());
    let Some(session) = current_session(token) else {
        return error("session");
    };
    let mut state = lock(&session.state);
    if !state.phase.is_active() {
        return error("state");
    }
    state.cancel_requested = true;
    fail_locked(&mut state, "cancelled");
    session.wake.notify_all();
    "ok".to_owned()
}

fn close_command(parts: &[&str]) -> String {
    if parts.len() != 2 {
        return error("invalid");
    }
    let Some(token) = parse_session(parts[1]) else {
        return error("invalid");
    };
    let _commands = lock(commands());
    let Some(session) = current_session(token) else {
        return error("session");
    };
    let handle = {
        let mut state = lock(&session.state);
        match &state.phase {
            Phase::Idle => {
                state.worker_exited = true;
                None
            }
            Phase::Done(_) | Phase::Error(_) => {
                let deadline = Instant::now() + CLOSE_WAIT;
                while !state.worker_exited {
                    let now = Instant::now();
                    if now >= deadline {
                        return error("busy");
                    }
                    let wait = (deadline - now).min(OFFER_POLL);
                    let (guard, _) = session
                        .wake
                        .wait_timeout(state, wait)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    state = guard;
                }
                state.worker.take()
            }
            _ => return error("state"),
        }
    };
    if let Some(handle) = handle {
        let _ = handle.join();
    }
    {
        let mut bridge = lock(bridge());
        if bridge
            .current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &session))
        {
            bridge.current = None;
        } else {
            return error("session");
        }
    }
    "ok".to_owned()
}

fn status_command(parts: &[&str]) -> String {
    if parts.len() != 2 {
        return error("invalid");
    }
    let Some(token) = parse_session(parts[1]) else {
        return error("invalid");
    };
    let _commands = lock(commands());
    let Some(session) = current_session(token) else {
        return error("session");
    };
    let state = lock(&session.state);
    status_text(&state)
}

/// Optional receiver timing, available only while a verified receiver
/// session is still open. The `done` status line and all wire behavior are
/// unchanged. Sends only the two bounded nanosecond intervals; never paths,
/// errors, pins, receipts or any other session data.
fn timing_command(parts: &[&str]) -> String {
    if parts.len() != 2 {
        return error("invalid");
    }
    let Some(token) = parse_session(parts[1]) else {
        return error("invalid");
    };
    let _commands = lock(commands());
    let Some(session) = current_session(token) else {
        return error("session");
    };
    let state = lock(&session.state);
    let Phase::Done(report) = &state.phase else {
        return error("state");
    };
    let (Some(payload_ns), Some(verified_ns)) = (report.payload_ns, report.verified_ns) else {
        return error("state");
    };
    let overall_ns = u64::try_from(report.elapsed.as_nanos()).unwrap_or(u64::MAX);
    if payload_ns == 0 || verified_ns == 0 || payload_ns > verified_ns || verified_ns > overall_ns {
        return error("state");
    }
    format!("timing {payload_ns} {verified_ns}")
}

fn dispatch(line: &str) -> String {
    let Some(parts) = lex(line) else {
        return error("invalid");
    };
    match parts[0] {
        "open" => {
            if parts.len() != 2 {
                error("invalid")
            } else {
                open_command(parts[1])
            }
        }
        "start" => start_command(&parts),
        "renew" => renew_command(&parts),
        "accept" => accept_command(&parts),
        "decline" => decline_command(&parts),
        "cancel" => cancel_command(&parts),
        "close" => close_command(&parts),
        "status" => status_command(&parts),
        "timing" => timing_command(&parts),
        _ => error("invalid"),
    }
}

/// Execute one bounded space-separated command and return one ASCII line.
///
/// Never panics and never includes raw OS, TLS, file or panic text.
pub fn command(line: &str) -> String {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch(line)))
        .unwrap_or_else(|_| error("panic"))
}

// ---------------------------------------------------------------------------
// Worker hooks and thread
// ---------------------------------------------------------------------------

struct WorkerHooks {
    session: Arc<Session>,
    /// Selected receiver basename; `None` keeps the generated-protocol name.
    selected_name: Option<String>,
}

impl WorkerHooks {
    fn approve_wait(&self, name: &str, bytes: u64) -> bool {
        let mut state = lock(&self.session.state);
        let expected_name = self.selected_name.as_deref().unwrap_or("direct-test.bin");
        if name != expected_name || !valid_size(bytes) {
            fail_locked(&mut state, "invalid");
            self.session.wake.notify_all();
            return false;
        }
        if state.approval.is_some()
            || !matches!(state.phase, Phase::Starting | Phase::Listening)
            || state.phase.is_terminal()
        {
            return false;
        }
        let Some(lease) = state.lease.clone() else {
            return false;
        };
        let Some(route) = state.route else {
            return false;
        };
        if !lease_current(&lease, route, state.session) {
            let _ = guard_failure(&self.session, &mut state);
            return false;
        }
        state.approval = Some(Approval { decision: None });
        state.phase = Phase::Offer {
            name_hex: hex::encode(name.as_bytes()),
            bytes,
        };
        self.session.wake.notify_all();
        loop {
            if state.phase.is_terminal() {
                return false;
            }
            if let Some(decision) = state
                .approval
                .as_ref()
                .and_then(|approval| approval.decision)
            {
                if decision == Decision::Declined {
                    return false;
                }
                let Some(lease) = state.lease.clone() else {
                    let _ = guard_failure(&self.session, &mut state);
                    return false;
                };
                let Some(route) = state.route else {
                    let _ = guard_failure(&self.session, &mut state);
                    return false;
                };
                if !lease_current(&lease, route, state.session) {
                    let _ = guard_failure(&self.session, &mut state);
                    return false;
                }
                return true;
            }
            let Some(lease) = state.lease.clone() else {
                let _ = guard_failure(&self.session, &mut state);
                return false;
            };
            let Some(route) = state.route else {
                let _ = guard_failure(&self.session, &mut state);
                return false;
            };
            if !lease_current(&lease, route, state.session) {
                let _ = guard_failure(&self.session, &mut state);
                return false;
            }
            let (guard, _) = self
                .session
                .wake
                .wait_timeout(state, OFFER_POLL)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = guard;
        }
    }
}

impl FileHooks for WorkerHooks {
    fn listening(&self) {
        let mut state = lock(&self.session.state);
        if matches!(state.phase, Phase::Starting) {
            state.phase = Phase::Listening;
            self.session.wake.notify_all();
        }
    }

    fn approve(&self, name: &str, bytes: u64) -> bool {
        self.approve_wait(name, bytes)
    }

    fn progress(&self, done: u64, total: u64) {
        let mut state = lock(&self.session.state);
        if !matches!(
            state.phase,
            Phase::Starting | Phase::Listening | Phase::Progress { .. }
        ) {
            return;
        }
        if !valid_size(total) || done > total {
            return;
        }
        state.phase = Phase::Progress { done, total };
        self.session.wake.notify_all();
    }
}

fn worker_main(
    session: Arc<Session>,
    identity: Identity,
    trial: FileTrial,
    lease: SharedLease,
    selected: Option<SelectedFile>,
) {
    let selected_name = selected.as_ref().map(|selected| selected.name.clone());
    let hooks: Arc<dyn FileHooks + Send + Sync> = Arc::new(WorkerHooks {
        session: session.clone(),
        selected_name,
    });
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match selected {
            Some(selected) => trial.run_selected(identity, lease.as_ref(), hooks, selected),
            None => trial.run(identity, lease.as_ref(), hooks),
        }
    }));
    let mut state = lock(&session.state);
    match outcome {
        Ok(Ok(report)) => {
            if !state.phase.is_terminal() {
                let current = match (state.route, state.lease.as_ref()) {
                    (Some(route), Some(lease)) => lease_current(lease, route, state.session),
                    _ => false,
                };
                if current {
                    state.phase = Phase::Done(report);
                } else {
                    state.guard_breached = true;
                    state.phase = Phase::Error("guard");
                }
            }
        }
        Ok(Err(_)) => {
            if !state.phase.is_terminal() {
                let code = if state.cancel_requested {
                    "cancelled"
                } else if state.guard_breached {
                    "guard"
                } else {
                    let current = match (state.route, state.lease.as_ref()) {
                        (Some(route), Some(lease)) => lease_current(lease, route, state.session),
                        _ => false,
                    };
                    if current {
                        "failed"
                    } else {
                        state.guard_breached = true;
                        "guard"
                    }
                };
                state.phase = Phase::Error(code);
            }
        }
        Err(_) => {
            if !state.phase.is_terminal() {
                state.phase = Phase::Error("panic");
            }
        }
    }
    if let Some(lease) = state.lease.take() {
        lease.revoke();
    }
    state.worker_exited = true;
    session.wake.notify_all();
}

// Keep these constants cross-checked with the shared direct module.
const _: () = assert!(EACH == 65_536);
const _: () = assert!(MAX_AGE_MS == OBSERVATION_MAX_AGE.as_millis() as u64);

#[cfg(test)]
pub(crate) fn reset_for_test() {
    let _commands = lock(commands());
    {
        let mut bridge = lock(bridge());
        bridge.current = None;
        bridge.seen.clear();
    }
    {
        let mut ledger = lock(ledger());
        ledger.charged = 0;
        ledger.predebts.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    struct Serial {
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Serial {
        fn new() -> Self {
            let guard = TEST_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            reset_for_test();
            Self { _guard: guard }
        }
    }

    impl Drop for Serial {
        fn drop(&mut self) {
            reset_for_test();
        }
    }

    fn unique_session(tag: u8) -> String {
        let mut bytes = [0u8; 16];
        bytes[0] = tag;
        bytes[15] = 0x5a;
        hex::encode(bytes)
    }

    fn sentence(parts: &[&str]) -> String {
        parts.join(" ")
    }

    fn valid_start(session: &str) -> String {
        let path = hex::encode(b"out.bin");
        sentence(&[
            "start",
            session,
            "receive",
            "192.168.49.2",
            "192.168.49.1",
            "45000",
            &"11".repeat(32),
            "4096",
            &path,
            "1",
            "1",
            "100",
            "11111",
        ])
    }

    fn test_payload(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| ((index * 37 + 11) % 251) as u8)
            .collect()
    }

    fn digest_of(bytes: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes).into()
    }

    fn free_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    fn single_receipt_in(dir: &std::path::Path) -> PathBuf {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        assert_eq!(entries.len(), 1, "expected one saved receipt in {dir:?}");
        entries.remove(0)
    }

    fn make_test_lease(
        route: crate::direct::Route,
        session: [u8; 16],
        bytes: usize,
        charges: Arc<Mutex<Vec<([u8; 16], usize)>>>,
    ) -> (Arc<crate::direct::Lease<Debit>>, crate::direct::Observation) {
        let initial = crate::direct::Observation {
            route,
            session,
            oldest: Instant::now() - Duration::from_millis(10),
            android_sequence: 1,
            windows_sequence: 1,
            station_and_internet_preserved: true,
            vpn_and_default_routes_unchanged: true,
            both_active_and_approved: true,
            both_members_and_on_link: true,
            thermal_and_cellular_ok: true,
        };
        let expected_session = session;
        let lease = crate::direct::Lease::new(
            initial,
            Box::new(move |actual_session, amount| {
                charges.lock().unwrap().push((actual_session, amount));
                actual_session == expected_session && amount == bytes
            }) as Debit,
        )
        .unwrap();
        (Arc::new(lease), initial)
    }

    struct LeaseRenewer {
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl LeaseRenewer {
        fn spawn(
            lease: Arc<crate::direct::Lease<Debit>>,
            initial: crate::direct::Observation,
        ) -> Self {
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_thread = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                let mut sequence = 1u64;
                let mut last = initial.oldest;
                while !stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(40));
                    if stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    let now = Instant::now();
                    if now <= last {
                        continue;
                    }
                    sequence += 1;
                    last = now;
                    let next = crate::direct::Observation {
                        oldest: now,
                        android_sequence: sequence,
                        windows_sequence: sequence,
                        ..initial
                    };
                    if !lease.renew(next) {
                        break;
                    }
                }
            });
            Self {
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for LeaseRenewer {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    struct ReceiverHooks {
        ready: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        approvals: Mutex<Vec<(String, u64)>>,
        progress: Mutex<Vec<(u64, u64)>>,
    }

    impl ReceiverHooks {
        fn new(ready: std::sync::mpsc::Sender<()>) -> Self {
            Self {
                ready: Mutex::new(Some(ready)),
                approvals: Mutex::new(Vec::new()),
                progress: Mutex::new(Vec::new()),
            }
        }

        fn approvals(&self) -> Vec<(String, u64)> {
            self.approvals.lock().unwrap().clone()
        }
    }

    impl FileHooks for ReceiverHooks {
        fn listening(&self) {
            if let Some(ready) = self.ready.lock().unwrap().take() {
                let _ = ready.send(());
            }
        }

        fn approve(&self, name: &str, bytes: u64) -> bool {
            self.approvals
                .lock()
                .unwrap()
                .push((name.to_owned(), bytes));
            true
        }

        fn progress(&self, done: u64, total: u64) {
            self.progress.lock().unwrap().push((done, total));
        }
    }

    #[test]
    fn grammar_helpers_are_strict_and_lowercase_hex_only() {
        assert_eq!(decode_lower_hex("00ff"), Some(vec![0, 255]));
        for bad in ["0F", "FF", "f", " 0", "0g", "", "é"] {
            assert!(decode_lower_hex(bad).is_none(), "bad hex {bad:?}");
        }
        assert!(parse_fixed_hex::<2>("00ff").is_some());
        assert!(parse_fixed_hex::<2>("00ff00").is_none());
        assert!(parse_session(&"00".repeat(16)).is_none());
        assert!(parse_session(&"0a".repeat(16)).is_some());
        assert!(parse_session(&"0A".repeat(16)).is_none());

        assert_eq!(parse_u64_decimal("0"), Some(0));
        assert_eq!(parse_u64_decimal("10"), Some(10));
        assert_eq!(parse_u64_decimal(&u64::MAX.to_string()), Some(u64::MAX));
        for bad in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            "1 ",
            " 1",
            "1a",
            "18446744073709551616",
        ] {
            assert!(parse_u64_decimal(bad).is_none(), "bad decimal {bad:?}");
        }
        assert_eq!(parse_age_ms("0"), Some(AgeMs::Value(0)));
        assert_eq!(parse_age_ms("499"), Some(AgeMs::Value(499)));
        assert_eq!(parse_age_ms("500"), Some(AgeMs::Value(500)));
        assert_eq!(
            parse_age_ms("18446744073709551615"),
            Some(AgeMs::Value(u64::MAX))
        );
        assert_eq!(parse_age_ms("18446744073709551616"), Some(AgeMs::Invalid));
        assert_eq!(parse_age_ms("-1"), Some(AgeMs::Invalid));
        for bad in ["", "-", "-01", "+1", "00", "050", "1a"] {
            assert!(parse_age_ms(bad).is_none(), "bad age {bad:?}");
        }

        assert_eq!(
            parse_ipv4("192.168.49.1"),
            Some(Ipv4Addr::new(192, 168, 49, 1))
        );
        for bad in [
            "192.168.049.1",
            "192.168.49",
            "192.168.049.001",
            "0x0a.1.1.1",
            "::1",
            "1.2.3.4.5",
            " 1.2.3.4",
        ] {
            assert!(parse_ipv4(bad).is_none(), "bad ip {bad:?}");
        }

        let path = parse_path(&hex::encode("文件 a.bin")).unwrap();
        assert_eq!(path, PathBuf::from("文件 a.bin"));
        for bad in ["", "0", "ff", &hex::encode("bad\0path")] {
            assert!(parse_path(bad).is_none(), "bad path {bad:?}");
        }
    }

    #[test]
    fn flags_map_exactly_to_five_observation_guards() {
        assert!(flags_are_true(parse_flags("11111").unwrap()));
        for bit in 0..5 {
            let mut token = [b'1'; 5];
            token[bit] = b'0';
            let token = std::str::from_utf8(&token).unwrap();
            assert!(!flags_are_true(parse_flags(token).unwrap()));
        }
        for bad in ["1111", "111111", "11112", "abcde", ""] {
            assert!(parse_flags(bad).is_none(), "bad flags {bad:?}");
        }
    }

    #[test]
    fn lexer_rejects_newlines_extra_spaces_and_empty_input() {
        for bad in [
            "", " open x", "open  x", "open x ", "open x\n", "open x\r", "open\tx", "open x\0",
        ] {
            assert!(lex(bad).is_none(), "lexed {bad:?}");
        }
        assert_eq!(lex("open").unwrap().len(), 1);
        assert_eq!(
            lex("status 00112233445566778899aabbccddeeff")
                .unwrap()
                .len(),
            2
        );
        for bad in ["", "\n", "open  x", "open x ", "open x\n", "OPEN x"] {
            assert!(command(bad).starts_with("error "), "{bad:?}");
            assert!(!command(bad).contains('\n'));
        }
    }

    #[test]
    fn open_status_close_lifecycle_and_no_session_reuse() {
        let _serial = Serial::new();
        let a = unique_session(1);
        let pin = command(&format!("open {a}"));
        assert!(pin.starts_with("pin "), "{pin}");
        assert_eq!(pin.len(), 4 + 64);
        assert!(pin[4..].bytes().all(is_lower_hex_byte));
        assert_eq!(command(&format!("status {a}")), "idle");
        assert_eq!(command(&format!("open {a}")), "error busy");
        let b = unique_session(2);
        assert_eq!(command(&format!("open {b}")), "error busy");
        assert_eq!(command(&format!("close {a}")), "ok");
        assert_eq!(command(&format!("status {a}")), "error session");
        assert_eq!(command(&format!("close {a}")), "error session");
        assert_eq!(command(&format!("open {a}")), "error replay");
        let pin_b = command(&format!("open {b}"));
        assert!(pin_b.starts_with("pin "));
        assert_ne!(pin, pin_b);
        assert_eq!(command(&format!("close {b}")), "ok");
    }

    #[test]
    fn start_guard_rejections_leave_session_unused_and_unbilled() {
        let _serial = Serial::new();
        let session = unique_session(3);
        assert!(command(&format!("open {session}")).starts_with("pin "));
        let valid = valid_start(&session);
        let fields: Vec<&str> = valid.split(' ').collect();
        let replace = |index: usize, value: &str| -> String {
            let mut copy = fields.clone();
            copy[index] = value;
            copy.join(" ")
        };

        // False flags, zero sequences, stale age.
        assert_eq!(command(&replace(12, "11110")), "error guard");
        assert_eq!(command(&replace(12, "11011")), "error guard");
        assert_eq!(command(&replace(9, "0")), "error guard");
        assert_eq!(command(&replace(10, "0")), "error guard");
        assert_eq!(command(&replace(11, "500")), "error guard");
        assert_eq!(command(&replace(11, "18446744073709551615")), "error guard");
        assert_eq!(command(&replace(11, "18446744073709551616")), "error guard");
        assert_eq!(command(&replace(11, "-1")), "error guard");
        assert_eq!(command(&format!("status {session}")), "idle");

        // Malformed grammar/range is invalid rather than a guard verdict.
        assert_eq!(command(&replace(2, "upload")), "error invalid");
        assert_eq!(command(&replace(3, "192.168.049.2")), "error invalid");
        assert_eq!(command(&replace(4, "192.168.49.256")), "error invalid");
        assert_eq!(command(&replace(5, "0")), "error invalid");
        assert_eq!(command(&replace(5, "9440")), "error invalid");
        assert_eq!(command(&replace(5, "45001")), "error invalid");
        assert_eq!(command(&replace(5, "65536")), "error invalid");
        assert_eq!(command(&replace(6, &"AA".repeat(32))), "error invalid");
        assert_eq!(command(&replace(7, "0")), "error invalid");
        assert_eq!(command(&replace(7, "100000000001")), "error invalid");
        assert_eq!(command(&replace(8, &hex::encode("a\0b"))), "error invalid");
        assert_eq!(command(&replace(11, "050")), "error invalid");
        assert_eq!(command(&replace(11, "+50")), "error invalid");
        assert_eq!(command(&replace(12, "1111")), "error invalid");
        assert_eq!(command(&format!("{valid} extra")), "error invalid");
        assert_eq!(command(&replace(1, &unique_session(4))), "error session");
        assert_eq!(command(&format!("status {session}")), "idle");
        assert_eq!(command(&format!("start {session}")), "error invalid");

        // Still unused: the caller may close without ever starting a worker.
        assert_eq!(command(&format!("close {session}")), "ok");
    }

    #[test]
    fn go_topologies_accept_only_fixed_file_port_and_both_directions() {
        let _serial = Serial::new();
        let session = unique_session(0x79);
        // Android GO (B1-C) and Windows GO (B1-D), with either endpoint as
        // sender/receiver. Both are private, distinct IPv4 endpoints.
        for (local, peer) in [
            ("192.168.49.1", "192.168.49.2"),
            ("192.168.49.2", "192.168.49.1"),
            ("192.168.137.1", "192.168.137.2"),
            ("192.168.137.2", "192.168.137.1"),
        ] {
            for direction in ["send", "receive"] {
                let line = format!(
                    "start {session} {direction} {local} {peer} 45000 {} 4096 {} 1 1 20 11111",
                    "11".repeat(32),
                    hex::encode("out.bin")
                );
                let parts: Vec<&str> = line.split(' ').collect();
                let parsed = parse_start(&parts).expect("GO route with port 45000 parses");
                assert_eq!(
                    parsed.route,
                    Route {
                        local: parse_ipv4(local).unwrap(),
                        peer: parse_ipv4(peer).unwrap(),
                        port: 45000,
                    }
                );
                assert_eq!(parsed.send, direction == "send");
                for wrong_port in ["0", "9440", "45001", "65535"] {
                    let bad = format!(
                        "start {session} {direction} {local} {peer} {wrong_port} {} 4096 {} 1 1 20 11111",
                        "11".repeat(32),
                        hex::encode("out.bin")
                    );
                    let bad_parts: Vec<&str> = bad.split(' ').collect();
                    assert!(
                        parse_start(&bad_parts).is_none(),
                        "wrong port {wrong_port} accepted for {direction} {local} -> {peer}"
                    );
                }
            }
        }

        assert!(command(&format!("open {session}")).starts_with("pin "));
        let bad = format!(
            "start {session} send 192.168.137.2 192.168.137.1 9440 {} 4096 {} 1 1 20 11111",
            "11".repeat(32),
            hex::encode("out.bin")
        );
        assert_eq!(command(&bad), "error invalid");
        assert_eq!(command(&format!("status {session}")), "idle");
        // Rejected grammar never reaches the ledger or spawns a worker.
        assert!(lock(ledger()).predebts.is_empty());
        assert_eq!(command(&format!("close {session}")), "ok");
    }

    #[test]
    fn predebit_ledger_checks_exact_session_size_once_and_cap() {
        let _serial = Serial::new();
        let a = [1u8; 16];
        let b = [2u8; 16];
        assert_eq!(predebit(a, 0), Err("invalid"));
        assert_eq!(predebit(a, MAX_FILE_BYTES as usize + 1), Err("invalid"));
        assert_eq!(predebit(a, 4096), Ok(()));
        assert_eq!(predebit(a, 4096), Err("replay"));
        // Wrong session or size cannot consume the reservation.
        assert!(!consume_predebit(a, b, 4096));
        assert!(!consume_predebit(a, a, 4095));
        assert!(!consume_predebit(a, a, 8192));
        assert!(consume_predebit(a, a, 4096));
        assert!(!consume_predebit(a, a, 4096));
        assert_eq!(predebit(b, 10_000_000 - 4096), Ok(()));
        assert!(consume_predebit(b, b, 10_000_000 - 4096));
        let c = [3u8; 16];
        for session in [c, [4; 16]] {
            let bytes = MAX_FILE_BYTES as usize;
            assert_eq!(predebit(session, bytes), Ok(()));
            assert!(consume_predebit(session, session, bytes));
            assert_eq!(predebit(session, bytes), Err("replay"));
        }
    }

    #[test]
    fn status_formatting_is_exact_and_hex_encodes_utf8_values() {
        let _serial = Serial::new();
        let state = SessionState {
            phase: Phase::Done(FileReport {
                bytes: 4096,
                elapsed: Duration::from_nanos(123456789),
                sha256: [0xab; 32],
                receipt: "签收 ok".to_owned(),
                payload_ns: Some(100_000_000),
                verified_ns: Some(120_000_000),
            }),
            session: [1; 16],
            route: None,
            identity: None,
            lease: None,
            approval: None,
            cancel_requested: false,
            guard_breached: false,
            worker: None,
            worker_exited: true,
        };
        assert_eq!(
            status_text(&state),
            format!(
                "done 4096 123456789 {} {}",
                "ab".repeat(32),
                hex::encode("签收 ok")
            )
        );
        assert_eq!(status_text(&state).split(' ').count(), 5);
        let state = SessionState {
            phase: Phase::Offer {
                name_hex: hex::encode("文件.bin"),
                bytes: 7,
            },
            ..state
        };
        assert_eq!(
            status_text(&state),
            format!("offer {} 7", hex::encode("文件.bin"))
        );
        let state = SessionState {
            phase: Phase::Error("guard"),
            ..state
        };
        assert_eq!(status_text(&state), "error guard");
        let state = SessionState {
            phase: Phase::Progress { done: 3, total: 7 },
            ..state
        };
        assert_eq!(status_text(&state), "progress 3 7");
    }

    #[test]
    fn unknown_commands_and_commands_on_unused_session_fail_closed() {
        let _serial = Serial::new();
        let session = unique_session(5);
        assert!(command(&format!("open {session}")).starts_with("pin "));
        for line in [
            format!("bogus {session}"),
            format!("renew {session} 1 1 100 11111"),
            format!("accept {session}"),
            format!("decline {session}"),
            format!("cancel {session}"),
            format!("start {session} 1"),
        ] {
            let reply = command(&line);
            assert!(reply.starts_with("error "), "{line} -> {reply}");
            assert!(!reply.contains('\n'));
        }
        assert_eq!(command(&format!("status {session}")), "idle");
        assert_eq!(command(&format!("close {session}")), "ok");
    }

    struct SilentHooks;

    impl FileHooks for SilentHooks {
        fn listening(&self) {}
        fn approve(&self, _name: &str, _bytes: u64) -> bool {
            true
        }
        fn progress(&self, _done: u64, _total: u64) {}
    }

    #[test]
    fn command_runs_real_loopback_file_transfer_with_receipt() {
        use crate::direct::{Lease, Observation, Route};
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::mpsc;

        static NEXT_DIR: AtomicU64 = AtomicU64::new(1);
        let _serial = Serial::new();
        let _loopback = crate::direct::LOOPBACK_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let root = std::env::temp_dir().join(format!(
            "ftx-bench-direct-native-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let out_dir = root.join("received");
        std::fs::create_dir_all(&out_dir).unwrap();
        let payload: Vec<u8> = (0..4096u32).map(|index| (index % 251) as u8).collect();
        let source = root.join("direct-test.bin");
        std::fs::write(&source, &payload).unwrap();
        let payload_hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&payload).into()
        };
        let port = {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap().port()
        };

        let receiver_session = unique_session(0x91);
        let pin_line = command(&format!("open {receiver_session}"));
        let receiver_pin: [u8; 32] =
            parse_fixed_hex(&pin_line[4..]).expect("open returned pin hex64");
        let sender_identity = Identity::generate().unwrap();
        let sender_pin = sender_identity.fingerprint();
        let out_hex = hex::encode(out_dir.to_string_lossy().as_bytes());
        let start = format!(
            "start {receiver_session} receive 127.0.0.1 127.0.0.1 {port} {} 4096 {out_hex} 1 1 20 11111",
            hex::encode(sender_pin)
        );
        assert_eq!(command(&start), "ok");

        let mut sequence = 1u64;
        let listen_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let status = command(&format!("status {receiver_session}"));
            if status == "listening" {
                break;
            }
            assert!(
                Instant::now() < listen_deadline,
                "receiver did not reach listening: {status}"
            );
            sequence += 1;
            assert_eq!(
                command(&format!(
                    "renew {receiver_session} {sequence} {sequence} 20 11111"
                )),
                "ok"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        let sender_session = [0x92u8; 16];
        let route = Route {
            local: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            port,
        };
        let sender_source = source.clone();
        let sender_pin_copy = sender_pin;
        let (tx, rx) = mpsc::channel();
        let sender_thread = std::thread::spawn(move || {
            let initial = Observation {
                route,
                session: sender_session,
                oldest: Instant::now() - Duration::from_millis(10),
                android_sequence: 1,
                windows_sequence: 1,
                station_and_internet_preserved: true,
                vpn_and_default_routes_unchanged: true,
                both_active_and_approved: true,
                both_members_and_on_link: true,
                thermal_and_cellular_ok: true,
            };
            let debit: Debit =
                Box::new(move |session, bytes| session == sender_session && bytes == 4096);
            let lease = Arc::new(Lease::new(initial, debit).unwrap());
            let stop = Arc::new(AtomicBool::new(false));
            let stop_renewer = stop.clone();
            let renew_lease = lease.clone();
            let renewer = std::thread::spawn(move || {
                let mut sequence = 1u64;
                let mut last = initial.oldest;
                while !stop_renewer.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(40));
                    let now = Instant::now();
                    if now <= last {
                        continue;
                    }
                    sequence += 1;
                    last = now;
                    let next = Observation {
                        oldest: now,
                        android_sequence: sequence,
                        windows_sequence: sequence,
                        ..initial
                    };
                    if !renew_lease.renew(next) {
                        break;
                    }
                }
            });
            let trial = FileTrial {
                route,
                session: sender_session,
                peer_pin: receiver_pin,
                send: true,
                path: sender_source,
                bytes: 4096,
            };
            let hooks: Arc<dyn FileHooks + Send + Sync> = Arc::new(SilentHooks);
            let result = trial.run(sender_identity, lease.as_ref(), hooks);
            stop.store(true, Ordering::SeqCst);
            renewer.join().unwrap();
            let _ = tx.send(result);
            sender_pin_copy
        });

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut accepted = false;
        let mut last_status = String::new();
        let done = loop {
            if Instant::now() >= deadline {
                panic!(
                    "receiver did not finish: last status={last_status:?} accepted={accepted} sender={:?}",
                    rx.try_recv()
                );
            }
            sequence += 1;
            let renew = command(&format!(
                "renew {receiver_session} {sequence} {sequence} 20 11111"
            ));
            let status = command(&format!("status {receiver_session}"));
            if status.starts_with("done ") {
                break status;
            }
            if status.starts_with("error ") {
                panic!("receiver error {status} (last renew {renew})");
            }
            if status.starts_with("offer ") {
                assert!(!accepted, "duplicate offer {status}");
                assert_eq!(
                    command(&format!("timing {receiver_session}")),
                    "error state"
                );
                assert_eq!(command(&format!("accept {receiver_session}")), "ok");
                accepted = true;
            }
            last_status = status;
            std::thread::sleep(Duration::from_millis(15));
        };
        assert!(accepted, "receiver never offered the file");
        let report = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("sender did not report within timeout")
            .expect("sender FileTrial failed");
        let _ = sender_thread.join().unwrap();
        assert_eq!(report.bytes, 4096);
        assert_eq!(report.sha256, payload_hash);
        assert_eq!(
            report.receipt,
            String::from_utf8(hex::decode(done.split(' ').nth(4).unwrap()).unwrap()).unwrap()
        );
        assert!(report.receipt.contains("FastShare signed manifest v1"));
        assert!(report.receipt.ends_with('\n'));
        let fields: Vec<&str> = done.split(' ').collect();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[0], "done");
        assert_eq!(fields[1], "4096");
        assert!(fields[2].parse::<u128>().unwrap() > 0);
        assert_eq!(fields[3], hex::encode(payload_hash));
        // Optional receiver timing is a separate command after verified done;
        // the done line itself keeps its exact five-field shape and value.
        let timing = command(&format!("timing {receiver_session}"));
        let timing_fields: Vec<&str> = timing.split(' ').collect();
        assert_eq!(timing_fields.len(), 3, "timing reply: {timing:?}");
        assert_eq!(timing_fields[0], "timing");
        let payload_ns: u64 = timing_fields[1].parse().expect("payload ns");
        let verified_ns: u64 = timing_fields[2].parse().expect("verified ns");
        let overall_ns: u64 = fields[2].parse().expect("overall elapsed ns");
        assert!(payload_ns > 0, "payload timing must be positive");
        assert!(verified_ns > 0, "verified timing must be positive");
        assert!(
            payload_ns <= verified_ns,
            "payload {payload_ns} must not exceed verified {verified_ns}"
        );
        assert!(
            verified_ns <= overall_ns,
            "verified {verified_ns} must not exceed overall {overall_ns}"
        );
        assert_eq!(command(&format!("timing {receiver_session}")), timing);
        assert_eq!(
            command(&format!("timing {receiver_session} extra")),
            "error invalid"
        );
        assert_eq!(command("timing not-a-session"), "error invalid");
        assert_eq!(command(&format!("close {receiver_session}")), "ok");
        assert_eq!(
            command(&format!("timing {receiver_session}")),
            "error session"
        );
        assert_eq!(std::fs::read(out_dir.join("direct-test.bin")).unwrap(), payload);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn timing_is_unavailable_before_verified_done_and_after_failure() {
        use crate::direct::{Lease, Observation, Route};
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        static NEXT_DIR: AtomicU64 = AtomicU64::new(1);
        let _serial = Serial::new();
        let _loopback = crate::direct::LOOPBACK_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let root = std::env::temp_dir().join(format!(
            "ftx-bench-direct-native-fail-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let out_dir = root.join("received");
        std::fs::create_dir_all(&out_dir).unwrap();
        let payload: Vec<u8> = (0..4096u32).map(|index| (index % 251) as u8).collect();
        let source = root.join("direct-test.bin");
        std::fs::write(&source, &payload).unwrap();
        let port = {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap().port()
        };

        let receiver_session = unique_session(0x93);
        let pin_line = command(&format!("open {receiver_session}"));
        let receiver_pin: [u8; 32] =
            parse_fixed_hex(&pin_line[4..]).expect("open returned pin hex64");
        let sender_identity = Identity::generate().unwrap();
        let sender_pin = sender_identity.fingerprint();
        let out_hex = hex::encode(out_dir.to_string_lossy().as_bytes());
        let start = format!(
            "start {receiver_session} receive 127.0.0.1 127.0.0.1 {port} {} 4096 {out_hex} 1 1 20 11111",
            hex::encode(sender_pin)
        );
        assert_eq!(command(&start), "ok");
        // No timing before any verified completion, even on a live session.
        assert_eq!(
            command(&format!("timing {receiver_session}")),
            "error state"
        );

        let mut sequence = 1u64;
        let listen_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let status = command(&format!("status {receiver_session}"));
            if status == "listening" {
                break;
            }
            assert!(
                Instant::now() < listen_deadline,
                "receiver did not reach listening: {status}"
            );
            sequence += 1;
            assert_eq!(
                command(&format!(
                    "renew {receiver_session} {sequence} {sequence} 20 11111"
                )),
                "ok"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        let sender_session = [0x94u8; 16];
        let route = Route {
            local: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            port,
        };
        let sender_source = source.clone();
        let sender_thread = std::thread::spawn(move || {
            let initial = Observation {
                route,
                session: sender_session,
                oldest: Instant::now() - Duration::from_millis(10),
                android_sequence: 1,
                windows_sequence: 1,
                station_and_internet_preserved: true,
                vpn_and_default_routes_unchanged: true,
                both_active_and_approved: true,
                both_members_and_on_link: true,
                thermal_and_cellular_ok: true,
            };
            let debit: Debit =
                Box::new(move |session, bytes| session == sender_session && bytes == 4096);
            let lease = Arc::new(Lease::new(initial, debit).unwrap());
            let stop = Arc::new(AtomicBool::new(false));
            let stop_renewer = stop.clone();
            let renew_lease = lease.clone();
            let renewer = std::thread::spawn(move || {
                let mut sequence = 1u64;
                let mut last = initial.oldest;
                while !stop_renewer.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(40));
                    let now = Instant::now();
                    if now <= last {
                        continue;
                    }
                    sequence += 1;
                    last = now;
                    let next = Observation {
                        oldest: now,
                        android_sequence: sequence,
                        windows_sequence: sequence,
                        ..initial
                    };
                    if !renew_lease.renew(next) {
                        break;
                    }
                }
            });
            let trial = FileTrial {
                route,
                session: sender_session,
                peer_pin: receiver_pin,
                send: true,
                path: sender_source,
                bytes: 4096,
            };
            let hooks: Arc<dyn FileHooks + Send + Sync> = Arc::new(SilentHooks);
            let result = trial.run(sender_identity, lease.as_ref(), hooks);
            stop.store(true, Ordering::SeqCst);
            renewer.join().unwrap();
            result
        });

        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            assert!(
                Instant::now() < deadline,
                "receiver never reached the offer"
            );
            sequence += 1;
            assert_eq!(
                command(&format!(
                    "renew {receiver_session} {sequence} {sequence} 20 11111"
                )),
                "ok"
            );
            let status = command(&format!("status {receiver_session}"));
            if status.starts_with("offer ") {
                break;
            }
            assert!(!status.starts_with("error "), "receiver error {status}");
            assert_eq!(
                command(&format!("timing {receiver_session}")),
                "error state"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(command(&format!("decline {receiver_session}")), "ok");
        assert_eq!(
            command(&format!("status {receiver_session}")),
            "error declined"
        );
        // A failed session never exposes timing, even after an approval hook
        // was reached, and close never turns it into a verified completion.
        assert_eq!(
            command(&format!("timing {receiver_session}")),
            "error state"
        );
        assert_eq!(command(&format!("accept {receiver_session}")), "error state");
        assert_eq!(
            command(&format!("timing {receiver_session}")),
            "error state"
        );
        assert_eq!(command(&format!("close {receiver_session}")), "ok");
        assert_eq!(
            command(&format!("timing {receiver_session}")),
            "error session"
        );
        assert!(sender_thread.join().unwrap().is_err());
        assert!(!out_dir.join("direct-test.bin").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn selected_mode_name_rules_and_start_grammar_are_strict() {
        for valid in [
            "a",
            "Z9",
            "my file.txt",
            "Trip Photo-1.final.txt",
            "A_b-c.d 2",
            "COM0",
            "LPT0",
            "console.txt",
        ] {
            assert!(is_portable_selected_name(valid), "valid {valid:?}");
        }
        let max = format!("a{}", "b".repeat(119));
        assert_eq!(max.len(), 120);
        assert!(is_portable_selected_name(&max));
        let too_long = format!("a{}", "b".repeat(120));
        assert!(!is_portable_selected_name(&too_long));
        for bad in [
            "",
            " ",
            ".",
            "..",
            ".hidden",
            "-dash",
            "_under",
            " leading",
            "trailing ",
            "trailing.",
            "a/b",
            "a\\b",
            "a:b",
            "a*b",
            "a?b",
            "a\"b",
            "a<b",
            "a>b",
            "a|b",
            "a\tb",
            "a\nb",
            "a\0b",
            "\u{00e9}",
            "\u{6587}\u{4ef6}",
            "CON",
            "con",
            "Con.txt",
            "CON .txt",
            "PRN",
            "prn.log",
            "AUX",
            "AUX.txt",
            "NUL",
            "nul.bin",
            "COM1",
            "com9.txt",
            "COM1 .txt",
            "LPT1",
            "lpt9.log",
            "direct-test.bin",
            "DIRECT-TEST.BIN",
            "Direct-Test.Bin",
        ] {
            assert!(
                !is_portable_selected_name(bad),
                "invalid selected name {bad:?}"
            );
        }

        let _serial = Serial::new();
        let session = unique_session(0x95);
        assert!(command(&format!("open {session}")).starts_with("pin "));
        let base = valid_start(&session);
        let name = "Trip Photo-1.final.txt";
        let digest = digest_of(b"selected grammar");
        let name_hex = hex::encode(name);
        let digest_hex = hex::encode(digest);
        let selected = format!("{base} {name_hex} {digest_hex}");
        let parts: Vec<&str> = selected.split(' ').collect();
        let parsed = parse_start(&parts).expect("selected start parses");
        assert_eq!(
            parsed.selected,
            Some(SelectedFile {
                name: name.to_owned(),
                sha256: digest,
            })
        );
        let base_parts: Vec<&str> = base.split(' ').collect();
        assert_eq!(parse_start(&base_parts).unwrap().selected, None);
        let partial_line = format!("{base} {name_hex}");
        let partial: Vec<&str> = partial_line.split(' ').collect();
        assert!(parse_start(&partial).is_none());
        let extra_line = format!("{selected} extra");
        let extra: Vec<&str> = extra_line.split(' ').collect();
        assert!(parse_start(&extra).is_none());

        let upper_digest = "AB".repeat(32);
        let invalid_selected = [
            (hex::encode("direct-test.bin"), digest_hex.clone()),
            (hex::encode("CON.txt"), digest_hex.clone()),
            (hex::encode("bad/name.txt"), digest_hex.clone()),
            (hex::encode("trailing."), digest_hex.clone()),
            ("5A".to_owned(), digest_hex.clone()),
            (name_hex.clone(), upper_digest),
            (name_hex.clone(), "ab".to_owned()),
            (name_hex.clone(), "0".to_owned()),
        ];
        for (name_token, digest_token) in &invalid_selected {
            let line = format!("{base} {name_token} {digest_token}");
            assert_eq!(command(&line), "error invalid", "{line}");
        }
        assert_eq!(command(&format!("status {session}")), "idle");

        let with_index = |index: usize, value: &str| -> String {
            let mut copy = parts.clone();
            copy[index] = value;
            copy.join(" ")
        };
        // Size range and guard/cap semantics are unchanged in selected mode.
        assert_eq!(command(&with_index(7, "0")), "error invalid");
        assert_eq!(command(&with_index(7, "100000000001")), "error invalid");
        assert_eq!(command(&with_index(9, "0")), "error guard");
        assert_eq!(command(&with_index(10, "0")), "error guard");
        assert_eq!(command(&with_index(11, "500")), "error guard");
        assert_eq!(command(&with_index(12, "11110")), "error guard");
        assert_eq!(command(&format!("status {session}")), "idle");
        assert_eq!(command(&format!("close {session}")), "ok");
    }

    #[test]
    fn command_runs_selected_loopback_transfer_with_original_name_and_receipt() {
        use crate::direct::Route;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::mpsc;

        static NEXT_DIR: AtomicU64 = AtomicU64::new(1);
        let _serial = Serial::new();
        let _loopback = crate::direct::LOOPBACK_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = std::env::temp_dir().join(format!(
            "ftx-bench-direct-native-selected-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let src_dir = root.join("source");
        let out_dir = root.join("received");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        let selected_name = "Trip Photo-1.final.txt";
        let payload = test_payload(8192);
        let digest = digest_of(&payload);
        let bytes = payload.len() as u64;
        let source = src_dir.join(selected_name);
        std::fs::write(&source, &payload).unwrap();
        let port = free_loopback_port();

        let receiver_session = unique_session(0x96);
        let pin_line = command(&format!("open {receiver_session}"));
        let receiver_pin: [u8; 32] =
            parse_fixed_hex(&pin_line[4..]).expect("open returned pin hex64");
        let sender_identity = Identity::generate().unwrap();
        let sender_pin = sender_identity.fingerprint();
        let sender_session = [0x97u8; 16];
        let route = Route {
            local: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            port,
        };
        let out_hex = hex::encode(out_dir.to_string_lossy().as_bytes());
        let name_hex = hex::encode(selected_name);
        let digest_hex = hex::encode(digest);
        let start = format!(
            "start {receiver_session} receive 127.0.0.1 127.0.0.1 {port} {} {bytes} {out_hex} 1 1 20 11111 {name_hex} {digest_hex}",
            hex::encode(sender_pin)
        );
        assert_eq!(command(&start), "ok");
        assert_eq!(
            command(&format!("timing {receiver_session}")),
            "error state"
        );

        let mut sequence = 1u64;
        let listen_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let status = command(&format!("status {receiver_session}"));
            if status == "listening" {
                break;
            }
            assert!(
                Instant::now() < listen_deadline,
                "receiver did not reach listening: {status}"
            );
            sequence += 1;
            let renew = command(&format!(
                "renew {receiver_session} {sequence} {sequence} 20 11111"
            ));
            assert!(renew == "ok" || renew == "error state", "renew {renew}");
            std::thread::sleep(Duration::from_millis(5));
        }

        let (tx, rx) = mpsc::channel();
        let sender_thread = std::thread::spawn(move || {
            let charges = Arc::new(Mutex::new(Vec::new()));
            let (lease, initial) =
                make_test_lease(route, sender_session, bytes as usize, charges);
            let _renewer = LeaseRenewer::spawn(Arc::clone(&lease), initial);
            let trial = FileTrial {
                route,
                session: sender_session,
                peer_pin: receiver_pin,
                send: true,
                path: source,
                bytes,
            };
            let hooks: Arc<dyn FileHooks + Send + Sync> = Arc::new(SilentHooks);
            let result = trial.run_selected(
                sender_identity,
                lease.as_ref(),
                hooks,
                SelectedFile {
                    name: selected_name.to_owned(),
                    sha256: digest,
                },
            );
            let _ = tx.send(result);
        });

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut accepted = false;
        let mut last_status = String::new();
        let done = loop {
            if Instant::now() >= deadline {
                panic!(
                    "receiver did not finish: last status={last_status:?} accepted={accepted} sender={:?}",
                    rx.try_recv()
                );
            }
            let status = command(&format!("status {receiver_session}"));
            if status.starts_with("done ") {
                break status;
            }
            if status.starts_with("error ") {
                panic!("receiver error {status} (last status {last_status:?})");
            }
            if status.starts_with("offer ") {
                assert!(!accepted, "duplicate offer {status}");
                assert_eq!(status, format!("offer {name_hex} {bytes}"));
                assert_eq!(
                    command(&format!("timing {receiver_session}")),
                    "error state"
                );
                assert!(
                    !out_dir.join(selected_name).exists(),
                    "destination must not exist before explicit local approval"
                );
                assert!(
                    !out_dir.join("receipts").exists(),
                    "receipt must not exist before explicit local approval"
                );
                assert_eq!(command(&format!("accept {receiver_session}")), "ok");
                accepted = true;
            }
            last_status = status;
            sequence += 1;
            let renew = command(&format!(
                "renew {receiver_session} {sequence} {sequence} 20 11111"
            ));
            assert!(renew == "ok" || renew == "error state", "renew {renew}");
            std::thread::sleep(Duration::from_millis(15));
        };
        assert!(accepted, "receiver never offered the selected file");
        let report = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("sender did not report within timeout")
            .expect("sender selected FileTrial failed");
        sender_thread.join().unwrap();
        assert_eq!(report.bytes, bytes);
        assert_eq!(report.sha256, digest);
        assert_eq!(report.payload_ns, None);
        assert_eq!(report.verified_ns, None);
        let fields: Vec<&str> = done.split(' ').collect();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[0], "done");
        assert_eq!(fields[1], bytes.to_string());
        assert!(fields[2].parse::<u128>().unwrap() > 0);
        assert_eq!(fields[3], digest_hex);
        assert_eq!(
            hex::decode(fields[4]).unwrap(),
            report.receipt.as_bytes()
        );
        assert!(report.receipt.starts_with("FastShare signed manifest v1\n"));
        assert!(report.receipt.contains(&name_hex));
        assert!(!report.receipt.contains(&hex::encode("direct-test.bin")));
        assert!(report.receipt.ends_with('\n'));
        assert_eq!(std::fs::read(out_dir.join(selected_name)).unwrap(), payload);
        let sender_receipt_file = single_receipt_in(&src_dir.join("receipts"));
        let receiver_receipt_file = single_receipt_in(&out_dir.join("receipts"));
        assert_eq!(
            std::fs::read_to_string(&sender_receipt_file).unwrap(),
            report.receipt
        );
        assert_eq!(
            std::fs::read_to_string(&receiver_receipt_file).unwrap(),
            report.receipt
        );
        ftx_transport::receipt::verify(&receiver_receipt_file, sender_pin, receiver_pin).unwrap();

        let timing = command(&format!("timing {receiver_session}"));
        let timing_fields: Vec<&str> = timing.split(' ').collect();
        assert_eq!(timing_fields.len(), 3, "timing reply: {timing:?}");
        assert_eq!(timing_fields[0], "timing");
        let payload_ns: u64 = timing_fields[1].parse().expect("payload ns");
        let verified_ns: u64 = timing_fields[2].parse().expect("verified ns");
        let overall_ns: u64 = fields[2].parse().expect("overall elapsed ns");
        assert!(payload_ns > 0 && verified_ns > 0);
        assert!(payload_ns <= verified_ns && verified_ns <= overall_ns);
        assert_eq!(command(&format!("close {receiver_session}")), "ok");
        assert_eq!(
            command(&format!("timing {receiver_session}")),
            "error session"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn command_runs_selected_sender_with_direct_receiver() {
        use crate::direct::Route;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::mpsc;

        static NEXT_DIR: AtomicU64 = AtomicU64::new(1);
        let _serial = Serial::new();
        let _loopback = crate::direct::LOOPBACK_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = std::env::temp_dir().join(format!(
            "ftx-bench-direct-native-selected-send-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let src_dir = root.join("source");
        let out_dir = root.join("received");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        let selected_name = "Scan 2026-01.pdf";
        let payload = test_payload(6144);
        let digest = digest_of(&payload);
        let bytes = payload.len() as u64;
        let source = src_dir.join(selected_name);
        std::fs::write(&source, &payload).unwrap();
        let port = free_loopback_port();
        let route = Route {
            local: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            port,
        };

        let sender_session = unique_session(0x98);
        let pin_line = command(&format!("open {sender_session}"));
        let sender_pin: [u8; 32] =
            parse_fixed_hex(&pin_line[4..]).expect("open returned pin hex64");
        let receiver_identity = Identity::generate().unwrap();
        let receiver_pin = receiver_identity.fingerprint();
        let receiver_session = [0x99u8; 16];
        let (ready_tx, ready_rx) = mpsc::channel();
        let recv_hooks = Arc::new(ReceiverHooks::new(ready_tx));
        let recv_hooks_thread = Arc::clone(&recv_hooks);
        let out_dir_thread = out_dir.clone();
        let receiver_thread = std::thread::spawn(move || {
            let charges = Arc::new(Mutex::new(Vec::new()));
            let (lease, initial) =
                make_test_lease(route, receiver_session, bytes as usize, charges);
            let _renewer = LeaseRenewer::spawn(Arc::clone(&lease), initial);
            let trial = FileTrial {
                route,
                session: receiver_session,
                peer_pin: sender_pin,
                send: false,
                path: out_dir_thread,
                bytes,
            };
            let hooks: Arc<dyn FileHooks + Send + Sync> = recv_hooks_thread;
            trial.run_selected(
                receiver_identity,
                lease.as_ref(),
                hooks,
                SelectedFile {
                    name: selected_name.to_owned(),
                    sha256: digest,
                },
            )
        });
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("receiver did not report listening");

        let src_hex = hex::encode(source.to_string_lossy().as_bytes());
        let name_hex = hex::encode(selected_name);
        let digest_hex = hex::encode(digest);
        let start = format!(
            "start {sender_session} send 127.0.0.1 127.0.0.1 {port} {} {bytes} {src_hex} 1 1 20 11111 {name_hex} {digest_hex}",
            hex::encode(receiver_pin)
        );
        assert_eq!(command(&start), "ok");
        let mut sequence = 1u64;
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut last_status = String::new();
        let done = loop {
            assert!(
                Instant::now() < deadline,
                "native selected sender did not finish: {last_status:?}"
            );
            let status = command(&format!("status {sender_session}"));
            if status.starts_with("done ") {
                break status;
            }
            if status.starts_with("error ") {
                panic!("sender error {status} after {last_status:?}");
            }
            last_status = status;
            sequence += 1;
            let renew = command(&format!(
                "renew {sender_session} {sequence} {sequence} 20 11111"
            ));
            assert!(renew == "ok" || renew == "error state", "renew {renew}");
            std::thread::sleep(Duration::from_millis(10));
        };
        let report = receiver_thread
            .join()
            .expect("receiver thread panicked")
            .expect("direct selected receiver failed");
        assert_eq!(report.bytes, bytes);
        assert_eq!(report.sha256, digest);
        assert_eq!(
            recv_hooks.approvals(),
            vec![(selected_name.to_owned(), bytes)]
        );
        let fields: Vec<&str> = done.split(' ').collect();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[1], bytes.to_string());
        assert_eq!(fields[3], digest_hex);
        assert_eq!(
            hex::decode(fields[4]).unwrap(),
            report.receipt.as_bytes()
        );
        assert!(report.receipt.starts_with("FastShare signed manifest v1\n"));
        assert!(report.receipt.contains(&name_hex));
        assert!(report.receipt.ends_with('\n'));
        assert_eq!(std::fs::read(out_dir.join(selected_name)).unwrap(), payload);
        let sender_receipt_file = single_receipt_in(&src_dir.join("receipts"));
        let receiver_receipt_file = single_receipt_in(&out_dir.join("receipts"));
        assert_eq!(
            std::fs::read_to_string(&receiver_receipt_file).unwrap(),
            report.receipt
        );
        ftx_transport::receipt::verify(&sender_receipt_file, sender_pin, receiver_pin).unwrap();
        // A sender report still has no receiver-only timing.
        assert_eq!(
            command(&format!("timing {sender_session}")),
            "error state"
        );
        assert_eq!(command(&format!("close {sender_session}")), "ok");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn selected_receiver_rejects_offer_name_mismatch_without_offer_or_writes() {
        use crate::direct::Route;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_DIR: AtomicU64 = AtomicU64::new(1);
        let _serial = Serial::new();
        let _loopback = crate::direct::LOOPBACK_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = std::env::temp_dir().join(format!(
            "ftx-bench-direct-native-selected-name-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let src_dir = root.join("source");
        let out_dir = root.join("received");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        let payload = test_payload(4096);
        let digest = digest_of(&payload);
        let bytes = payload.len() as u64;
        let source = src_dir.join("other.txt");
        std::fs::write(&source, &payload).unwrap();
        let port = free_loopback_port();
        let route = Route {
            local: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            port,
        };

        let receiver_session = unique_session(0x9A);
        let pin_line = command(&format!("open {receiver_session}"));
        let receiver_pin: [u8; 32] =
            parse_fixed_hex(&pin_line[4..]).expect("open returned pin hex64");
        let sender_identity = Identity::generate().unwrap();
        let sender_pin = sender_identity.fingerprint();
        let sender_session = [0x9Bu8; 16];
        let out_hex = hex::encode(out_dir.to_string_lossy().as_bytes());
        let wanted_hex = hex::encode("wanted.txt");
        let digest_hex = hex::encode(digest);
        let start = format!(
            "start {receiver_session} receive 127.0.0.1 127.0.0.1 {port} {} {bytes} {out_hex} 1 1 20 11111 {wanted_hex} {digest_hex}",
            hex::encode(sender_pin)
        );
        assert_eq!(command(&start), "ok");
        let mut sequence = 1u64;
        let listen_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let status = command(&format!("status {receiver_session}"));
            if status == "listening" {
                break;
            }
            assert!(
                Instant::now() < listen_deadline,
                "receiver did not reach listening: {status}"
            );
            sequence += 1;
            let renew = command(&format!(
                "renew {receiver_session} {sequence} {sequence} 20 11111"
            ));
            assert!(renew == "ok" || renew == "error state", "renew {renew}");
            std::thread::sleep(Duration::from_millis(5));
        }

        let sender_thread = std::thread::spawn(move || {
            let charges = Arc::new(Mutex::new(Vec::new()));
            let (lease, initial) =
                make_test_lease(route, sender_session, bytes as usize, charges);
            let _renewer = LeaseRenewer::spawn(Arc::clone(&lease), initial);
            let trial = FileTrial {
                route,
                session: sender_session,
                peer_pin: receiver_pin,
                send: true,
                path: source,
                bytes,
            };
            let hooks: Arc<dyn FileHooks + Send + Sync> = Arc::new(SilentHooks);
            trial.run_selected(
                sender_identity,
                lease.as_ref(),
                hooks,
                SelectedFile {
                    name: "other.txt".to_owned(),
                    sha256: digest,
                },
            )
        });

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut offered = false;
        let terminal = loop {
            assert!(
                Instant::now() < deadline,
                "receiver did not fail on name mismatch"
            );
            let status = command(&format!("status {receiver_session}"));
            if status.starts_with("offer ") {
                offered = true;
            }
            if status.starts_with("done ") {
                panic!("receiver accepted mismatched name: {status}");
            }
            if status.starts_with("error ") {
                break status;
            }
            sequence += 1;
            let renew = command(&format!(
                "renew {receiver_session} {sequence} {sequence} 20 11111"
            ));
            assert!(renew == "ok" || renew == "error state", "renew {renew}");
            std::thread::sleep(Duration::from_millis(15));
        };
        assert!(!offered, "mismatched offer must not reach local approval");
        assert_eq!(terminal, "error failed");
        assert_eq!(
            command(&format!("timing {receiver_session}")),
            "error state"
        );
        assert!(sender_thread.join().unwrap().is_err());
        assert!(!out_dir.join("wanted.txt").exists());
        assert!(!out_dir.join("other.txt").exists());
        assert!(!out_dir.join("receipts").exists());
        assert!(!src_dir.join("receipts").exists());
        assert_eq!(command(&format!("close {receiver_session}")), "ok");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn selected_receiver_rejects_content_digest_mismatch_before_done_and_receipt() {
        use crate::direct::Route;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_DIR: AtomicU64 = AtomicU64::new(1);
        let _serial = Serial::new();
        let _loopback = crate::direct::LOOPBACK_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = std::env::temp_dir().join(format!(
            "ftx-bench-direct-native-selected-digest-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let src_dir = root.join("source");
        let out_dir = root.join("received");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        let selected_name = "same file.txt";
        let payload = test_payload(6144);
        let digest = digest_of(&payload);
        let other_payload = test_payload(6144)
            .into_iter()
            .map(|byte| byte ^ 0x5a)
            .collect::<Vec<u8>>();
        let wrong_digest = digest_of(&other_payload);
        assert_ne!(digest, wrong_digest);
        let bytes = payload.len() as u64;
        let source = src_dir.join(selected_name);
        std::fs::write(&source, &payload).unwrap();
        let port = free_loopback_port();
        let route = Route {
            local: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            port,
        };

        let receiver_session = unique_session(0x9C);
        let pin_line = command(&format!("open {receiver_session}"));
        let receiver_pin: [u8; 32] =
            parse_fixed_hex(&pin_line[4..]).expect("open returned pin hex64");
        let sender_identity = Identity::generate().unwrap();
        let sender_pin = sender_identity.fingerprint();
        let sender_session = [0x9Du8; 16];
        let out_hex = hex::encode(out_dir.to_string_lossy().as_bytes());
        let name_hex = hex::encode(selected_name);
        let start = format!(
            "start {receiver_session} receive 127.0.0.1 127.0.0.1 {port} {} {bytes} {out_hex} 1 1 20 11111 {name_hex} {}",
            hex::encode(sender_pin),
            hex::encode(wrong_digest)
        );
        assert_eq!(command(&start), "ok");
        let mut sequence = 1u64;
        let listen_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let status = command(&format!("status {receiver_session}"));
            if status == "listening" {
                break;
            }
            assert!(
                Instant::now() < listen_deadline,
                "receiver did not reach listening: {status}"
            );
            sequence += 1;
            let renew = command(&format!(
                "renew {receiver_session} {sequence} {sequence} 20 11111"
            ));
            assert!(renew == "ok" || renew == "error state", "renew {renew}");
            std::thread::sleep(Duration::from_millis(5));
        }

        let sender_thread = std::thread::spawn(move || {
            let charges = Arc::new(Mutex::new(Vec::new()));
            let (lease, initial) =
                make_test_lease(route, sender_session, bytes as usize, charges);
            let _renewer = LeaseRenewer::spawn(Arc::clone(&lease), initial);
            let trial = FileTrial {
                route,
                session: sender_session,
                peer_pin: receiver_pin,
                send: true,
                path: source,
                bytes,
            };
            let hooks: Arc<dyn FileHooks + Send + Sync> = Arc::new(SilentHooks);
            trial.run_selected(
                sender_identity,
                lease.as_ref(),
                hooks,
                SelectedFile {
                    name: selected_name.to_owned(),
                    sha256: digest,
                },
            )
        });

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut accepted = false;
        let terminal = loop {
            assert!(
                Instant::now() < deadline,
                "receiver did not fail on digest mismatch"
            );
            let status = command(&format!("status {receiver_session}"));
            if status.starts_with("done ") {
                panic!("receiver reported success for wrong digest: {status}");
            }
            if status.starts_with("error ") {
                break status;
            }
            if status.starts_with("offer ") {
                assert!(!accepted, "duplicate offer {status}");
                assert_eq!(status, format!("offer {name_hex} {bytes}"));
                assert_eq!(command(&format!("accept {receiver_session}")), "ok");
                accepted = true;
            }
            sequence += 1;
            let renew = command(&format!(
                "renew {receiver_session} {sequence} {sequence} 20 11111"
            ));
            assert!(renew == "ok" || renew == "error state", "renew {renew}");
            std::thread::sleep(Duration::from_millis(15));
        };
        assert!(accepted, "matching name/size must still ask for approval");
        assert_eq!(terminal, "error failed");
        assert_eq!(
            command(&format!("timing {receiver_session}")),
            "error state"
        );
        assert!(sender_thread.join().unwrap().is_err());
        assert!(!out_dir.join("receipts").exists());
        assert!(!src_dir.join("receipts").exists());
        assert_eq!(command(&format!("close {receiver_session}")), "ok");
        let _ = std::fs::remove_dir_all(&root);
    }
}
