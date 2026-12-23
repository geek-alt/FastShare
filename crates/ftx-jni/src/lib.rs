//! JNI bridge used by the Android Phase 3 harness.
//!
//! The bridge exposes exactly the blocking operations the Android UI needs:
//! identity handling, one send, one receive (LAN or USB loopback), pairing as
//! an invitation joiner, progress polling, and a receiver stop flag. Results
//! are plain text so the Java side needs no JSON dependency.

mod direct_native;

use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket,
};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ftx_core::{
    receive_files_with_journal_policy, send_files_with_journal, Journal, ReceiveConfig, SendConfig,
    TransferOutcome,
};
use ftx_transport::Identity;
use jni::objects::{GlobalRef, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jlongArray, jstring};
use jni::{JNIEnv, JavaVM};

static RECEIVER_STOP: AtomicBool = AtomicBool::new(false);
static OFFLINE_STOP: AtomicBool = AtomicBool::new(false);
static HOST_STOP: AtomicBool = AtomicBool::new(false);
static NEXT_RECEIVER_GENERATION: AtomicU64 = AtomicU64::new(1);
static NEXT_OFFLINE_GENERATION: AtomicU64 = AtomicU64::new(1);
static NEXT_HOST_GENERATION: AtomicU64 = AtomicU64::new(1);
static NORMAL_SOCKET: Mutex<Option<ActiveSocket>> = Mutex::new(None);
static OFFLINE_SOCKET: Mutex<Option<ActiveSocket>> = Mutex::new(None);
static HOST_SOCKET: Mutex<Option<ActiveSocket>> = Mutex::new(None);
/// Serializes host invitations for the whole operation. Acquired with
/// `try_lock` so a concurrent start fails fast with a fixed busy error and
/// never revives an older pending host or replaces its registered socket.
static HOST_INVITATION_LOCK: Mutex<()> = Mutex::new(());
static PROGRESS_DONE: AtomicU64 = AtomicU64::new(0);
static PROGRESS_TOTAL: AtomicU64 = AtomicU64::new(0);
static PREP_AUTHENTICATED: AtomicU64 = AtomicU64::new(0);
static PREP_HASHED: AtomicU64 = AtomicU64::new(0);
static PREP_TOTAL: AtomicU64 = AtomicU64::new(0);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Inactivity bound for the TLS handshake on normal send/receive transfers.
const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(12);
/// Per-I/O inactivity bound after authentication (never an absolute transfer
/// timeout). Covers sender pre-hash and receiver offer/consent checks.
const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

const MAX_PAIR_URI_BYTES: usize = 2048;
const PAIR_DEVICE_NAME_MAX_BYTES: usize = 128;
const PAIR_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Two-sided SAS confirmation can take up to 30 s; the deadline is still
/// capped by the invitation's hard expiry and enforced on every TLS read/write.
const PAIR_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound for `hostInvitation` so the accept loop, TLS handshake and
/// pairing I/O all share one short hard deadline.
const HOST_TIMEOUT_MAX_SECONDS: u64 = 300;
const HOST_ACCEPT_POLL: Duration = Duration::from_millis(25);
/// Fixed, nonsecret error when the OS default route to the guest does not use
/// the selected Wi-Fi/local address (for example, a VPN owns the default route).
const HOST_ROUTE_UNAVAILABLE: &str = "local network route unavailable";

struct ActiveSocket {
    generation: u64,
    socket: Arc<TcpStream>,
}

#[derive(Clone, Copy)]
enum SocketScope {
    Normal,
    Offline,
    Host,
}

impl SocketScope {
    fn stop_flag(self) -> &'static AtomicBool {
        match self {
            Self::Normal => &RECEIVER_STOP,
            Self::Offline => &OFFLINE_STOP,
            Self::Host => &HOST_STOP,
        }
    }

    fn reset_stop(self) {
        self.stop_flag().store(false, Ordering::SeqCst);
    }

    fn request_stop(self) {
        self.stop_flag().store(true, Ordering::SeqCst);
    }

    fn is_stopped(self) -> bool {
        self.stop_flag().load(Ordering::SeqCst)
    }

    fn lock(self) -> MutexGuard<'static, Option<ActiveSocket>> {
        let registry = match self {
            Self::Normal => &NORMAL_SOCKET,
            Self::Offline => &OFFLINE_SOCKET,
            Self::Host => &HOST_SOCKET,
        };
        registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn next_generation(self) -> u64 {
        match self {
            Self::Normal => NEXT_RECEIVER_GENERATION.fetch_add(1, Ordering::Relaxed),
            Self::Offline => NEXT_OFFLINE_GENERATION.fetch_add(1, Ordering::Relaxed),
            Self::Host => NEXT_HOST_GENERATION.fetch_add(1, Ordering::Relaxed),
        }
    }

    fn register(self, stream: &TcpStream) -> Result<ScopedSocketGuard, BridgeError> {
        let generation = self.next_generation();
        let clone = stream
            .try_clone()
            .map_err(|error| BridgeError(format!("cloning receiver socket: {error}")))?;
        let mut active = self.lock();
        *active = Some(ActiveSocket {
            generation,
            socket: Arc::new(clone),
        });
        Ok(ScopedSocketGuard {
            scope: self,
            generation,
        })
    }

    fn shutdown_active(self) {
        // Clone the handle under the lock, then shut down without holding it.
        let socket = {
            let active = self.lock();
            active.as_ref().map(|entry| Arc::clone(&entry.socket))
        };
        if let Some(socket) = socket {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

/// Scoped ownership token for a registered socket. On drop it clears the
/// registry only if its own generation is still registered, so a stale
/// invocation can never cancel or clean up a newer one. Normal and offline
/// scopes are separate registries: stopping offline never shuts down normal
/// sessions and vice versa.
struct ScopedSocketGuard {
    scope: SocketScope,
    generation: u64,
}

impl Drop for ScopedSocketGuard {
    fn drop(&mut self) {
        let mut active = self.scope.lock();
        if active.as_ref().map(|entry| entry.generation) == Some(self.generation) {
            *active = None;
        }
    }
}

fn stop_receiver() {
    // Set the normal-scope flag first so an early-return race observes the
    // stop; then interrupt any normal accepted connection (including a silent
    // TLS handshake). Offline scope is untouched.
    SocketScope::Normal.request_stop();
    SocketScope::Normal.shutdown_active();
}

fn stop_offline() {
    // Offline stop uses only the offline-scoped flag and socket shutdown;
    // normal listeners, handshakes, sessions and flags stay untouched.
    SocketScope::Offline.request_stop();
    SocketScope::Offline.shutdown_active();
}

fn cancel_host_invitation() {
    // Dedicated host-invitation scope: never touches normal/offline receivers
    // or transfers, and safely shuts down any accepted socket/handshake.
    SocketScope::Host.request_stop();
    SocketScope::Host.shutdown_active();
}

fn set_stream_io_timeouts(stream: &TcpStream, timeout: Duration) -> Result<(), BridgeError> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| BridgeError(format!("setting read timeout: {error}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| BridgeError(format!("setting write timeout: {error}")))?;
    Ok(())
}

fn set_tls_io_timeouts(
    stream: &ftx_transport::TlsStream,
    timeout: Duration,
) -> Result<(), BridgeError> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| BridgeError(format!("setting read timeout: {error}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| BridgeError(format!("setting write timeout: {error}")))?;
    Ok(())
}

#[derive(Debug)]
struct BridgeError(String);

impl From<BridgeError> for String {
    fn from(error: BridgeError) -> Self {
        error.0
    }
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

macro_rules! fail {
    ($($arg:tt)*) => {
        return Err(BridgeError(format!($($arg)*)))
    };
}

fn text(env: &mut JNIEnv, value: JString) -> Result<String, BridgeError> {
    env.get_string(&value)
        .map(|value| value.into())
        .map_err(|error| BridgeError(format!("invalid JNI string: {error}")))
}

// The Java object owns URI grants; only one read-only descriptor crosses
// the bridge at a time. The blocking send never outlives this global ref.
#[cfg(target_os = "android")]
struct AndroidDocuments {
    vm: JavaVM,
    plan: GlobalRef,
}

#[cfg(target_os = "android")]
impl std::fmt::Debug for AndroidDocuments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AndroidDocuments")
    }
}

#[cfg(target_os = "android")]
impl ftx_core::DocumentSource for AndroidDocuments {
    fn open(&self, index: usize) -> io::Result<std::fs::File> {
        use std::os::fd::FromRawFd;
        let mut env = self.vm.attach_current_thread().map_err(io::Error::other)?;
        let result = env.call_method(self.plan.as_obj(), "detachReadFd", "(I)I",
                                     &[JValue::Int(index as jint)]);
        let fd = match result.and_then(|value| value.i()) {
            Ok(fd) if fd >= 0 => fd,
            _ => {
                let _ = env.exception_clear();
                return Err(io::Error::other("document unavailable; reselect or use ZIP"));
            }
        };
        // SAFETY: DocumentPlan.detachReadFd calls ParcelFileDescriptor.detachFd
        // on a fresh open and transfers exclusive ownership to this File.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }
}

fn send_config(env: &mut JNIEnv, plan: JObject, files: &[String]) -> Result<SendConfig, BridgeError> {
    if plan.is_null() {
        return Ok(SendConfig::default());
    }
    #[cfg(target_os = "android")]
    {
        let docs = AndroidDocuments {
            vm: env.get_java_vm().map_err(|_| BridgeError("document VM unavailable".into()))?,
            plan: env.new_global_ref(plan).map_err(|_| BridgeError("document plan unavailable".into()))?,
        };
        Ok(SendConfig {
            relative_names: Some(files.to_vec()),
            documents: Some(Arc::new(docs)),
            ..Default::default()
        })
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (env, files);
        Err(BridgeError("document plans require Android".into()))
    }
}

fn string_array(env: &mut JNIEnv, values: JObjectArray) -> Result<Vec<String>, BridgeError> {
    let length = env
        .get_array_length(&values)
        .map_err(|error| BridgeError(format!("invalid JNI array: {error}")))?;
    if length > 10_000 { fail!("too many documents"); }
    let mut items = Vec::with_capacity(length as usize);
    for index in 0..length {
        let value = env
            .get_object_array_element(&values, index)
            .map_err(|error| BridgeError(format!("invalid JNI array element: {error}")))?;
        let value = env.auto_local(JString::from(value));
        let name = env.get_string(&value).map_err(|_| BridgeError("invalid document name".into()))?;
        items.push(name.into());
    }
    Ok(items)
}

fn respond(env: &mut JNIEnv, result: Result<String, String>) -> jstring {
    let text = match result {
        Ok(value) => value,
        Err(error) => format!("ERR\n{error}"),
    };
    match env.new_string(text) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn identity_at(directory: &str) -> Result<Identity, BridgeError> {
    Identity::load_or_generate(Path::new(directory))
        .map_err(|error| BridgeError(format!("identity error: {error}")))
}

fn connect(host: &str, port: u16) -> Result<TcpStream, BridgeError> {
    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|error| BridgeError(format!("cannot resolve {host}:{port}: {error}")))?
        .collect();
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(BridgeError(format!(
        "cannot connect to {host}:{port}: {}",
        last_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| "no addresses".into())
    )))
}

fn tune_socket(stream: &TcpStream) {
    let socket = socket2::SockRef::from(stream);
    let _ = socket.set_recv_buffer_size(8 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(8 * 1024 * 1024);
}

fn outcome_lines(outcome: &TransferOutcome, stream: &ftx_transport::TlsStream, peer: [u8; 32]) -> String {
    let mut text = String::from("OK\n");
    if let [file] = outcome.files.as_slice() {
        if !file.skipped {
            text.push_str(&format!("receipt {} {} {}\n", stream.exchange_label(), hex32(file.sha256), hex32(peer)));
        }
    }
    for file in &outcome.files {
        text.push_str(&format!(
            "{} -> {} ({} bytes, {})\n",
            file.path,
            file.committed_path,
            file.size,
            if file.skipped { "skipped" } else { "saved" }
        ));
    }
    text
}

fn finish(result: std::thread::Result<Result<String, BridgeError>>) -> Result<String, String> {
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error.0),
        Err(_) => Err("panic in native bridge".into()),
    }
}

thread_local! {
    static AUTH_ADDRESS: std::cell::RefCell<String> = Default::default();
    static AUTH_PIN: std::cell::RefCell<String> = Default::default();
    static PROOF: std::cell::RefCell<String> = Default::default();
    // Opt-in for exactly two consecutive approved Direct files on one pinned
    // stream. Armed only on the receiver worker thread, consumed once by
    // receiveOffline when pinned offer consent is present, and never used by
    // ordinary LAN/USB/offline-host receive paths.
    static DIRECT_TWO_FILES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static REUSE_LOGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_authenticatedAddress(mut env: JNIEnv, _: JClass) -> jstring {
    respond(&mut env, Ok(AUTH_ADDRESS.with(|v|v.borrow().clone())))
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_authenticatedPin(mut env: JNIEnv, _: JClass) -> jstring {
    respond(&mut env, Ok(AUTH_PIN.with(|v|v.borrow().clone())))
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_signedReceipt(mut env: JNIEnv, _: JClass) -> jstring {
    respond(&mut env, Ok(PROOF.with(|v|v.borrow().clone())))
}

fn proof_file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn record_proof(path: &Path) {
    PROOF.with(|v| *v.borrow_mut() = proof_file_name(path));
}

fn save_proof(stream:&mut ftx_transport::TlsStream, id:&Identity, outcome:&TransferOutcome, dir:&str) {
    if let Ok(Some(path))=ftx_transport::receipt::finish(stream,id,outcome,Path::new(dir)) {
        record_proof(&path);
    }
}

fn save_proof_required(
    stream: &mut ftx_transport::TlsStream,
    id: &Identity,
    outcome: &TransferOutcome,
    dir: &str,
) -> Result<PathBuf, BridgeError> {
    match ftx_transport::receipt::finish(stream, id, outcome, Path::new(dir)) {
        Ok(Some(path)) => {
            record_proof(&path);
            Ok(path)
        }
        Ok(None) => Err(BridgeError("mandatory signed receipt unavailable".into())),
        Err(error) => Err(BridgeError(format!("signed receipt failed: {error}"))),
    }
}

fn reset_transfer_progress() {
    PROGRESS_DONE.store(0, Ordering::SeqCst);
    PROGRESS_TOTAL.store(0, Ordering::SeqCst);
    PREP_HASHED.store(0, Ordering::SeqCst);
    PREP_TOTAL.store(0, Ordering::SeqCst);
}

fn take_direct_two_files_flag() -> bool {
    DIRECT_TWO_FILES.with(|flag| flag.replace(false))
}

fn validate_direct_two_file_opt_in(
    armed: bool,
    callback_present: bool,
    peer_fingerprint: &str,
) -> Result<bool, BridgeError> {
    if !armed {
        return Ok(false);
    }
    if !callback_present {
        fail!("two-file Direct receive requires pinned offer consent");
    }
    if peer_fingerprint.is_empty() || peer_fingerprint.contains(',') {
        fail!("two-file Direct receive requires one pinned sender");
    }
    Ok(true)
}

fn one_saved_file_complete(outcome: &TransferOutcome) -> bool {
    match outcome.files.as_slice() {
        [file] => {
            !file.skipped
                && file.size > 0
                && outcome.committed_bytes == file.size
                && !file.committed_path.is_empty()
        }
        _ => false,
    }
}

fn format_reuse_log(
    first_proof: &str,
    second_proof: &str,
    first_ms: u128,
    second_ms: u128,
    partial: bool,
) -> String {
    format!(
        "direct_reuse=1 partial={} first_proof={} second_proof={} first_ms={} second_ms={}",
        if partial { 1 } else { 0 },
        first_proof,
        second_proof,
        first_ms,
        second_ms
    )
}

#[cfg(target_os = "android")]
fn android_log_timing(vm: &JavaVM, line: &str) {
    let Ok(mut env) = vm.attach_current_thread() else { return; };
    let _ = env.exception_clear();
    let Ok(tag) = env.new_string("FastShareTiming") else {
        let _ = env.exception_clear();
        return;
    };
    let Ok(message) = env.new_string(line) else {
        let _ = env.exception_clear();
        return;
    };
    let Ok(class) = env.find_class("android/util/Log") else {
        let _ = env.exception_clear();
        return;
    };
    let tag: JObject = tag.into();
    let message: JObject = message.into();
    if env
        .call_static_method(
            class,
            "i",
            "(Ljava/lang/String;Ljava/lang/String;)I",
            &[JValue::Object(&tag), JValue::Object(&message)],
        )
        .is_err()
    {
        let _ = env.exception_clear();
    }
}

fn log_reuse_timing(java_vm: Option<&JavaVM>, line: String) {
    REUSE_LOGS.with(|logs| logs.borrow_mut().push(line.clone()));
    #[cfg(target_os = "android")]
    if let Some(vm) = java_vm {
        android_log_timing(vm, &line);
    }
    #[cfg(not(target_os = "android"))]
    let _ = java_vm;
}

fn reset_status() {
    AUTH_ADDRESS.with(|v|v.borrow_mut().clear());
    AUTH_PIN.with(|v|v.borrow_mut().clear());
    PROOF.with(|v|v.borrow_mut().clear());
    PROGRESS_DONE.store(0, Ordering::SeqCst);
    PROGRESS_TOTAL.store(0, Ordering::SeqCst);
    PREP_AUTHENTICATED.store(0, Ordering::SeqCst);
    PREP_HASHED.store(0, Ordering::SeqCst);
    PREP_TOTAL.store(0, Ordering::SeqCst);
}

fn report_progress(done: u64, total: u64) {
    PROGRESS_TOTAL.store(total, Ordering::Release);
    PROGRESS_DONE.store(done, Ordering::Release);
}

fn report_preparation(hashed: u64, total: u64) {
    PREP_TOTAL.store(total, Ordering::Release);
    PREP_HASHED.store(hashed, Ordering::Release);
}

fn mark_authenticated() {
    PREP_AUTHENTICATED.store(1, Ordering::Release);
}

fn progress_scope<T>(work: impl FnOnce() -> T) -> T {
    ftx_core::with_progress(|done, total| report_progress(done, total), work)
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_identity(
    mut env: JNIEnv,
    _class: JClass,
    directory: JString,
) -> jstring {
    let result = finish(catch_unwind(AssertUnwindSafe(|| {
        let directory = text(&mut env, directory)?;
        let identity = identity_at(&directory)?;
        Ok(identity.fingerprint_hex())
    })));
    respond(&mut env, result)
}

/// Return the byte progress of the current regular FTX send or receive as
/// `[done, total]`, or `[0, 0]` when no progress is available.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_progress(
    env: JNIEnv,
    _class: JClass,
) -> jlongArray {
    let values = catch_unwind(AssertUnwindSafe(|| {
        [
            PROGRESS_DONE.load(Ordering::Acquire) as jlong,
            PROGRESS_TOTAL.load(Ordering::Acquire) as jlong,
        ]
    }))
    .unwrap_or([0, 0]);
    let array = match env.new_long_array(2) {
        Ok(array) => array,
        Err(_) => return std::ptr::null_mut(),
    };
    if env.set_long_array_region(&array, 0, &values).is_err() {
        return std::ptr::null_mut();
    }
    array.into_raw()
}

/// Return connection and sender pre-hash state as
/// `[authenticated (1 or 0), hashedBytes, totalBytes]`.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_preparation(
    env: JNIEnv,
    _class: JClass,
) -> jlongArray {
    let values = catch_unwind(AssertUnwindSafe(|| {
        [
            if PREP_AUTHENTICATED.load(Ordering::Acquire) != 0 {
                1
            } else {
                0
            },
            PREP_HASHED.load(Ordering::Acquire) as jlong,
            PREP_TOTAL.load(Ordering::Acquire) as jlong,
        ]
    }))
    .unwrap_or([0, 0, 0]);
    let array = match env.new_long_array(3) {
        Ok(array) => array,
        Err(_) => return std::ptr::null_mut(),
    };
    if env.set_long_array_region(&array, 0, &values).is_err() {
        return std::ptr::null_mut();
    }
    array.into_raw()
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_sendSelection(
    mut env: JNIEnv,
    _class: JClass,
    host: JString,
    port: jint,
    peer_fingerprint: JString,
    identity_dir: JString,
    journal: JString,
    files: JObjectArray,
    documents: JObject,
) -> jstring {
    let result = finish(catch_unwind(AssertUnwindSafe(|| {
        reset_status();
        let host = text(&mut env, host)?;
        let peer_fingerprint = text(&mut env, peer_fingerprint)?;
        let identity_dir = text(&mut env, identity_dir)?;
        let journal_path = text(&mut env, journal)?;
        let files = string_array(&mut env, files)?;
        if files.is_empty() {
            fail!("no files selected");
        }
        if !(1..=u16::MAX as i32).contains(&port) {
            fail!("invalid port {port}");
        }
        let peer = ftx_transport::parse_fingerprint(&peer_fingerprint)
            .map_err(|error| BridgeError(format!("invalid fingerprint: {error}")))?;
        let identity = identity_at(&identity_dir)?;
        let stream = connect(&host, port as u16)?;
        stream
            .set_nodelay(true)
            .map_err(|error| BridgeError(format!("setting TCP_NODELAY: {error}")))?;
        tune_socket(&stream);
        set_stream_io_timeouts(&stream, HANDSHAKE_IO_TIMEOUT)?;
        let mut stream = ftx_transport::receipt::connect(stream, &identity, peer)
            .map_err(|error| BridgeError(format!("TLS connect: {error}")))?;
        mark_authenticated();
        set_tls_io_timeouts(&stream, TRANSFER_IDLE_TIMEOUT)?;
        let journal = Journal::open(Path::new(&journal_path))
            .map_err(|error| BridgeError(format!("journal error: {error}")))?;
        let config = send_config(&mut env, documents, &files)?;
        let sources: Vec<PathBuf> = files.into_iter().map(PathBuf::from).collect();
        let outcome = progress_scope(|| {
            ftx_core::with_preparation(
                |hashed, total| report_preparation(hashed, total),
                || send_files_with_journal(&mut stream, &sources, &config, &journal),
            )
        })
        .map_err(|error| BridgeError(format!("send error: {error}")))?;
        save_proof(&mut stream,&identity,&outcome,&identity_dir);
        Ok(outcome_lines(&outcome, &stream, peer))
    })));
    respond(&mut env, result)
}

struct OfferConsent {
    java_vm: JavaVM,
    callback: GlobalRef,
}

fn offer_is_representable(count: u64, total_bytes: u64) -> bool {
    count <= jlong::MAX as u64 && total_bytes <= jlong::MAX as u64
}

fn confirm_offer(
    java_vm: &JavaVM,
    callback: &GlobalRef,
    first_name: &str,
    count: u64,
    total_bytes: u64,
) -> bool {
    // Values outside Java's signed long range cannot be represented to the
    // callback; fail closed rather than truncating.
    if !offer_is_representable(count, total_bytes) {
        return false;
    }
    let mut env = match java_vm.attach_current_thread() {
        Ok(env) => env,
        Err(_) => return false,
    };
    let name_string = match env.new_string(first_name) {
        Ok(value) => value,
        Err(_) => {
            let _ = env.exception_clear();
            return false;
        }
    };
    let name_object: JObject = name_string.into();
    match env.call_method(
        callback.as_obj(),
        "confirm",
        "(Ljava/lang/String;JJ)Z",
        &[
            JValue::Object(&name_object),
            JValue::Long(count as jlong),
            JValue::Long(total_bytes as jlong),
        ],
    ) {
        Ok(value) => value.z().unwrap_or(false),
        Err(_) => {
            let _ = env.exception_clear();
            false
        }
    }
}

/// Run one blocking pinned TLS handshake on a helper thread while this thread
/// watches its scope's stop flag. On Unix `shutdown` wakes the helper immediately;
/// on Windows a blocking socket read may only observe the shutdown at the
/// handshake timeout, so the watcher returns fail-closed promptly and the
/// helper exits on its bounded 12 s handshake timeout. Late helper results are
/// discarded and never touch either registry.
fn run_handshake_interruptible<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    scope: SocketScope,
    stopped: &'static str,
) -> Result<T, BridgeError> {
    let (result_tx, result_rx) = mpsc::channel();
    let handshake = std::thread::spawn(move || {
        let _ = result_tx.send(work());
    });
    loop {
        if scope.is_stopped() {
            scope.shutdown_active();
            return Err(BridgeError(stopped.into()));
        }
        match result_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(result) => {
                if scope.is_stopped() {
                    return Err(BridgeError(stopped.into()));
                }
                let _ = handshake.join();
                return Ok(result);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = handshake.join();
                fail!("TLS handshake worker stopped");
            }
        }
    }
}

#[cfg(test)]
fn accept_tls_interruptible(
    stream: TcpStream,
    identity: Identity,
    peer: [u8; 32],
    scope: SocketScope,
) -> Result<ftx_transport::TlsStream, BridgeError> {
    let result = run_handshake_interruptible(
        move || ftx_transport::accept(stream, identity, peer),
        scope,
        "receiver stopped",
    )?;
    result.map_err(|error| BridgeError(format!("TLS accept: {error}")))
}

fn connect_tls_offline_interruptible(
    stream: TcpStream,
    identity: Identity,
    peer: [u8; 32],
) -> Result<ftx_transport::TlsStream, BridgeError> {
    let result = run_handshake_interruptible(
        move || ftx_transport::receipt::connect(stream, &identity, peer),
        SocketScope::Offline,
        "offline transfer stopped",
    )?;
    result.map_err(|error| BridgeError(format!("TLS connect: {error}")))
}

thread_local! {
    // Only the calling receiver worker can arm or retrieve this measurement.
    static OS_BUFFERS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DIRECT_RCVBUF: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DIRECT_TIMING: std::cell::RefCell<Option<Arc<ftx_core::Measure>>> = Default::default();
}

/// Arm (or clear) the thread-local single-use two-file Direct opt-in. Only
/// receiveOffline consumes it, and only with pinned offer consent and one
/// pinned sender. Every other JNI entry point ignores it, so the one-file
/// default is unchanged.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_beginDirectTwoFiles(
    _: JNIEnv,
    _: JClass,
    enabled: jni::sys::jboolean,
) {
    DIRECT_TWO_FILES.with(|flag| flag.set(enabled != 0));
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_beginDirectTransfer(_: JNIEnv, _: JClass, os_buffers: jni::sys::jboolean, timing: jni::sys::jboolean) {
    OS_BUFFERS.with(|v| v.set(os_buffers != 0));
    DIRECT_RCVBUF.with(|v| v.set(0));
    DIRECT_TIMING.with(|slot| slot.take());
    if timing == 0 { return; }
    let meta = ftx_core::MeasureMeta {
        direction: "receive".into(),
        route: "wifi-direct".into(),
        ..Default::default()
    };
    let config = ftx_core::MeasureConfig { journal: true, ..Default::default() };
    DIRECT_TIMING.with(|slot| {
        slot.replace(Some(Arc::new(ftx_core::Measure::new(meta, config))));
    });
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_endDirectTiming(mut env: JNIEnv, _: JClass) -> jstring {
    OS_BUFFERS.with(|v| v.set(false));
    let rcvbuf = DIRECT_RCVBUF.with(|v| v.replace(0));
    let text = DIRECT_TIMING.with(|slot| slot.take()).map(|m| {
        let c = m.snapshot();
        format!("rcvbuf={rcvbuf} ns read={} blake3={} sha256={} write={} flush={} journal={} queue_wait={} decode={} verify={} flush_count={} peak_depth={} bytes={}",
            c.socket_read_ns, c.receiver_blake3_ns, c.receiver_sha256_ns, c.file_write_ns,
            c.file_flush_ns, c.journal_commit_ns, c.writer_queue_wait_ns, c.decode_ns,
            c.verify_ns, c.file_flush_count, c.writer_depth_max, c.file_write_bytes)
    }).unwrap_or_default();
    respond(&mut env, Ok(text))
}

fn notify_first_transfer_complete(consent: &OfferConsent, proof_file: &str) -> bool {
    let Ok(mut env) = consent.java_vm.attach_current_thread() else {
        return false;
    };
    let name = match env.new_string(proof_file) {
        Ok(value) => value,
        Err(_) => {
            let _ = env.exception_clear();
            return false;
        }
    };
    let name_object: JObject = name.into();
    match env.call_method(
        consent.callback.as_obj(),
        "firstTransferComplete",
        "(Ljava/lang/String;)Z",
        &[JValue::Object(&name_object)],
    ) {
        Ok(value) => value.z().unwrap_or(false),
        Err(_) => {
            let _ = env.exception_clear();
            false
        }
    }
}

type OfferApproval = Rc<dyn Fn(&str, u64, u64) -> bool>;

fn receive_with_approval(
    stream: &mut ftx_transport::TlsStream,
    out_dir: &str,
    journal: &Journal,
    config: &ReceiveConfig,
    approval: OfferApproval,
) -> Result<TransferOutcome, BridgeError> {
    progress_scope(|| {
        ftx_core::with_offer_consent(
            move |first_name, count, total_bytes| approval(first_name, count, total_bytes),
            || receive_files_with_journal_policy(stream, Path::new(out_dir), journal, config),
        )
    })
    .map_err(|error| BridgeError(format!("receive error: {error}")))
}

/// Receive exactly two consecutive ordinary FTX transfers from one pinned
/// sender on the already-authenticated TLS stream, using the caller's journal
/// and receive config. Each transfer uses the ordinary offer-consent hook for
/// a fresh independent approval. The second transfer starts only after the
/// first produced one complete saved file and its mandatory dual-signed
/// receipt, the receipt's 8 s timeout was restored to the bounded transfer
/// idle timeout, progress was reset, and the caller reset its offer/approval
/// UI state. On second-file failure the error explicitly reports partial
/// completion because the first file and receipt remain saved.
#[allow(clippy::too_many_arguments)]
fn receive_two_files_after_accept(
    stream: &mut ftx_transport::TlsStream,
    out_dir: &str,
    identity_dir: &str,
    identity: &Identity,
    journal: &Journal,
    config: &ReceiveConfig,
    peer: [u8; 32],
    approval: OfferApproval,
    on_first_receipt: &dyn Fn(&str) -> bool,
    java_vm: Option<&JavaVM>,
) -> Result<String, BridgeError> {
    let first_started = Instant::now();
    let first = receive_with_approval(stream, out_dir, journal, config, Rc::clone(&approval))?;
    if !one_saved_file_complete(&first) {
        fail!("The first file did not complete as one saved file; the second file was not received.");
    }
    let first_proof = match save_proof_required(stream, identity, &first, identity_dir) {
        Ok(path) => path,
        Err(error) => {
            log_reuse_timing(
                java_vm,
                format_reuse_log("none", "none", first_started.elapsed().as_millis(), 0, true),
            );
            fail!(
                "Partial completion: the first file was saved, but its mandatory signed receipt was not completed; the second file was not received: {error}"
            );
        }
    };
    let first_proof_name = proof_file_name(&first_proof);
    let first_ms = first_started.elapsed().as_millis();
    // receipt::finish sets both timeouts to 8 s. Restore the bounded idle
    // timeout before waiting for the sender's second file so its pre-hash of a
    // large file (~2.5 GB) and the new Java approval can finish in time.
    if let Err(error) = set_tls_io_timeouts(stream, TRANSFER_IDLE_TIMEOUT) {
        log_reuse_timing(
            java_vm,
            format_reuse_log(&first_proof_name, "none", first_ms, 0, true),
        );
        fail!("Partial completion: the first file was saved with its signed receipt, but the second file could not start: {error}");
    }
    reset_transfer_progress();
    if !on_first_receipt(&first_proof_name) {
        log_reuse_timing(
            java_vm,
            format_reuse_log(&first_proof_name, "none", first_ms, 0, true),
        );
        fail!("Partial completion: the first file was saved with its signed receipt, but the second file was not started because the receiver state could not be reset.");
    }
    let second_started = Instant::now();
    let second = match receive_with_approval(stream, out_dir, journal, config, Rc::clone(&approval)) {
        Ok(outcome) => outcome,
        Err(error) => {
            let second_ms = second_started.elapsed().as_millis();
            log_reuse_timing(
                java_vm,
                format_reuse_log(&first_proof_name, "none", first_ms, second_ms, true),
            );
            fail!("Partial completion: the first file was saved with its signed receipt, but the second file failed: {error}");
        }
    };
    if !one_saved_file_complete(&second) {
        let second_ms = second_started.elapsed().as_millis();
        log_reuse_timing(
            java_vm,
            format_reuse_log(&first_proof_name, "none", first_ms, second_ms, true),
        );
        fail!("Partial completion: the first file was saved with its signed receipt, but the second file did not complete as one saved file.");
    }
    let second_proof = match save_proof_required(stream, identity, &second, identity_dir) {
        Ok(path) => path,
        Err(error) => {
            let second_ms = second_started.elapsed().as_millis();
            log_reuse_timing(
                java_vm,
                format_reuse_log(&first_proof_name, "none", first_ms, second_ms, true),
            );
            fail!("Partial completion: the first file was saved with its signed receipt, and the second file was saved, but its mandatory signed receipt was not completed: {error}");
        }
    };
    let second_proof_name = proof_file_name(&second_proof);
    let second_ms = second_started.elapsed().as_millis();
    log_reuse_timing(
        java_vm,
        format_reuse_log(&first_proof_name, &second_proof_name, first_ms, second_ms, false),
    );
    Ok(outcome_lines(&second, stream, peer))
}

fn receive_on(
    bind_host: &str,
    port: u16,
    out_dir: &str,
    identity_dir: &str,
    journal_path: &str,
    peer_fingerprint: &str,
    consent: Option<OfferConsent>,
    scope: SocketScope,
    offline: Option<OfflineNetwork>,
    two_files: bool,
) -> Result<String, BridgeError> {
    if peer_fingerprint.contains(',') && (consent.is_none() || offline.is_some() || bind_host != "0.0.0.0") {
        fail!("multiple pins require LAN consent");
    }
    let peers = peer_fingerprint.split(',').map(ftx_transport::parse_fingerprint)
        .collect::<Result<Vec<_>,_>>().map_err(|e|BridgeError(format!("invalid fingerprint: {e}")))?;
    if peers.is_empty() || peers.len()>64 { fail!("invalid trusted device count"); }
    std::fs::create_dir_all(out_dir)
        .map_err(|error| BridgeError(format!("creating {out_dir}: {error}")))?;
    scope.reset_stop();
    let listener = match offline {
        Some(offline) => TcpListener::bind(SocketAddr::from((offline.local_ip, port))),
        None => TcpListener::bind((bind_host, port)),
    }
    .map_err(|error| BridgeError(format!("binding {bind_host}:{port}: {error}")))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| BridgeError(format!("setting non-blocking accept: {error}")))?;
    let (stream, peer_addr) = loop {
        if scope.is_stopped() {
            fail!("receiver stopped");
        }
        match listener.accept() {
            Ok(accepted) => break accepted,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => fail!("accept failed: {error}"),
        }
    };
    if let Some(offline) = offline {
        // Offline mode listens only on local_ip and accepts only same-subnet
        // RFC1918 peers, never the network/broadcast/unspecified/self address.
        match stream.local_addr() {
            Ok(local) if local.ip() == IpAddr::V4(offline.local_ip) => {}
            _ => {
                let _ = stream.shutdown(Shutdown::Both);
                fail!("offline listener mismatch");
            }
        }
        let peer_allowed = match peer_addr.ip() {
            IpAddr::V4(peer_ip) => offline.allows_peer(peer_ip),
            IpAddr::V6(_) => false,
        };
        if !peer_allowed {
            let _ = stream.shutdown(Shutdown::Both);
            fail!("offline peer not allowed");
        }
    }
    stream
        .set_nonblocking(false)
        .map_err(|error| BridgeError(format!("restoring blocking mode: {error}")))?;
    let profiling = offline.is_some() && consent.is_some() && DIRECT_TIMING.with(|slot| slot.borrow().is_some());
    if offline.is_none() || consent.is_none() || !OS_BUFFERS.with(|v| v.get()) {
        tune_socket(&stream);
    }
    if profiling {
        let size = socket2::SockRef::from(&stream).recv_buffer_size().unwrap_or_default();
        DIRECT_RCVBUF.with(|v| v.set(size));
    }
    // Register the accepted socket before any blocking TLS work so the
    // matching stop call can interrupt a silent handshake. Normal and offline
    // calls use separate scoped registries.
    let _socket_guard = scope.register(&stream)?;
    if scope.is_stopped() {
        fail!("receiver stopped");
    }
    set_stream_io_timeouts(&stream, HANDSHAKE_IO_TIMEOUT)?;
    let identity = identity_at(identity_dir)?;
    if scope.is_stopped() {
        fail!("receiver stopped");
    }
    let signer=identity.clone();
    let (mut stream,peer)=run_handshake_interruptible(
        move || ftx_transport::receipt::accept(stream,&signer,peers),scope,"receiver stopped"
    )?.map_err(|e|BridgeError(format!("TLS accept: {e}")))?;
    AUTH_ADDRESS.with(|v|*v.borrow_mut()=peer_addr.ip().to_string());
    AUTH_PIN.with(|v|*v.borrow_mut()=hex32(peer));
    if scope.is_stopped() {
        fail!("receiver stopped");
    }
    mark_authenticated();
    // Idle inactivity timeout, not an absolute transfer deadline: resets on
    // every successful I/O and covers waiting through sender pre-hash and
    // offer/consent review.
    set_tls_io_timeouts(&stream, TRANSFER_IDLE_TIMEOUT)?;
    let journal = Journal::open(Path::new(journal_path))
        .map_err(|error| BridgeError(format!("journal error: {error}")))?;
    let mut config = ReceiveConfig::default();
    if offline.is_some() && consent.is_some() {
        config.measure = DIRECT_TIMING.with(|slot| slot.borrow().clone());
    }
    if two_files {
        if offline.is_none() {
            fail!("two-file receive requires the Direct offline pinned listener");
        }
        let Some(consent) = consent else {
            fail!("two-file receive requires pinned offer consent");
        };
        let consent = Rc::new(consent);
        let approval: OfferApproval = {
            let consent = Rc::clone(&consent);
            Rc::new(move |first_name, count, total_bytes| {
                confirm_offer(
                    &consent.java_vm,
                    &consent.callback,
                    first_name,
                    count,
                    total_bytes,
                )
            })
        };
        let reset_approval = {
            let consent = Rc::clone(&consent);
            move |proof_file: &str| notify_first_transfer_complete(&consent, proof_file)
        };
        return receive_two_files_after_accept(
            &mut stream,
            out_dir,
            identity_dir,
            &identity,
            &journal,
            &config,
            peer,
            approval,
            &reset_approval,
            Some(&consent.java_vm),
        );
    }
    let outcome = match consent {
        Some(consent) => progress_scope(|| {
            ftx_core::with_offer_consent(
                move |first_name, count, total_bytes| {
                    confirm_offer(
                        &consent.java_vm,
                        &consent.callback,
                        first_name,
                        count,
                        total_bytes,
                    )
                },
                || {
                    receive_files_with_journal_policy(
                        &mut stream,
                        Path::new(out_dir),
                        &journal,
                        &config,
                    )
                },
            )
        }),
        None => progress_scope(|| {
            receive_files_with_journal_policy(&mut stream, Path::new(out_dir), &journal, &config)
        }),
    }
    .map_err(|error| BridgeError(format!("receive error: {error}")))?;
    save_proof(&mut stream,&identity,&outcome,identity_dir);
    Ok(outcome_lines(&outcome, &stream, peer))
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_receive(
    mut env: JNIEnv,
    _class: JClass,
    port: jint,
    out_dir: JString,
    identity_dir: JString,
    journal: JString,
    peer_fingerprint: JString,
) -> jstring {
    let result = finish(catch_unwind(AssertUnwindSafe(|| {
        reset_status();
        let out_dir = text(&mut env, out_dir)?;
        let identity_dir = text(&mut env, identity_dir)?;
        let journal_path = text(&mut env, journal)?;
        let peer_fingerprint = text(&mut env, peer_fingerprint)?;
        if !(1..=u16::MAX as i32).contains(&port) {
            fail!("invalid port {port}");
        }
        receive_on(
            "0.0.0.0",
            port as u16,
            &out_dir,
            &identity_dir,
            &journal_path,
            &peer_fingerprint,
            None,
            SocketScope::Normal,
            None,
            false,
        )
    })));
    respond(&mut env, result)
}

/// USB receiver: identical to `receive`, but the listener is hard-wired to
/// loopback (`127.0.0.1`) so it can only be reached through ADB forwarding.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_receiveUsb(
    mut env: JNIEnv,
    _class: JClass,
    port: jint,
    out_dir: JString,
    identity_dir: JString,
    journal: JString,
    peer_fingerprint: JString,
) -> jstring {
    let result = finish(catch_unwind(AssertUnwindSafe(|| {
        reset_status();
        let out_dir = text(&mut env, out_dir)?;
        let identity_dir = text(&mut env, identity_dir)?;
        let journal_path = text(&mut env, journal)?;
        let peer_fingerprint = text(&mut env, peer_fingerprint)?;
        if !(1..=u16::MAX as i32).contains(&port) {
            fail!("invalid port {port}");
        }
        receive_on(
            "127.0.0.1",
            port as u16,
            &out_dir,
            &identity_dir,
            &journal_path,
            &peer_fingerprint,
            None,
            SocketScope::Normal,
            None,
            false,
        )
    })));
    respond(&mut env, result)
}

/// Receive with explicit user approval of the validated offer before any file
/// is accepted. Uses the same pinned `receive_on` path as `receive`/`receiveUsb`;
/// `usb` selects loopback-only binding. A null callback, callback exception,
/// or decline fails closed. Peer-provided names are never logged.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_receiveApproved(
    mut env: JNIEnv,
    _class: JClass,
    port: jint,
    out_dir: JString,
    identity_dir: JString,
    journal: JString,
    peer_fingerprint: JString,
    usb: jboolean,
    callback: JObject,
) -> jstring {
    let result = finish(catch_unwind(AssertUnwindSafe(|| {
        reset_status();
        if callback.as_raw().is_null() {
            fail!("offer confirmation required");
        }
        let out_dir = text(&mut env, out_dir)?;
        let identity_dir = text(&mut env, identity_dir)?;
        let journal_path = text(&mut env, journal)?;
        let peer_fingerprint = text(&mut env, peer_fingerprint)?;
        if !(1..=u16::MAX as i32).contains(&port) {
            fail!("invalid port {port}");
        }
        let java_vm = env
            .get_java_vm()
            .map_err(|_| BridgeError("offer confirmation unavailable".into()))?;
        let callback_ref = env
            .new_global_ref(&callback)
            .map_err(|_| BridgeError("offer confirmation unavailable".into()))?;
        let consent = OfferConsent {
            java_vm,
            callback: callback_ref,
        };
        let bind_host = if usb != 0 { "127.0.0.1" } else { "0.0.0.0" };
        receive_on(
            bind_host,
            port as u16,
            &out_dir,
            &identity_dir,
            &journal_path,
            &peer_fingerprint,
            Some(consent),
            SocketScope::Normal,
            None,
            false,
        )
    })));
    respond(&mut env, result)
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_stopReceiver(
    _env: JNIEnv,
    _class: JClass,
) {
    stop_receiver();
}

#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_stopOffline(
    _env: JNIEnv,
    _class: JClass,
) {
    stop_offline();
}

enum OfflineConnectFailure {
    Create(io::Error),
    Bind(io::Error),
    Connect(io::Error),
}

fn connect_offline_with_timeout(
    local_ip: Ipv4Addr,
    host: Ipv4Addr,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, OfflineConnectFailure> {
    // No DNS, no address fallback, and no route or VPN changes: bind the exact
    // numeric local hotspot address as the source before connecting.
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(OfflineConnectFailure::Create)?;
    let local_addr: socket2::SockAddr = SocketAddr::from((local_ip, 0)).into();
    socket
        .bind(&local_addr)
        .map_err(OfflineConnectFailure::Bind)?;
    let remote_addr: socket2::SockAddr = SocketAddr::from((host, port)).into();
    socket
        .connect_timeout(&remote_addr, timeout)
        .map_err(OfflineConnectFailure::Connect)?;
    Ok(socket.into())
}

fn connect_offline_from(
    local_ip: Ipv4Addr,
    host: Ipv4Addr,
    port: u16,
) -> Result<TcpStream, BridgeError> {
    match connect_offline_with_timeout(local_ip, host, port, CONNECT_TIMEOUT) {
        Ok(stream) => Ok(stream),
        Err(OfflineConnectFailure::Create(error)) => {
            Err(BridgeError(format!("creating offline socket: {error}")))
        }
        Err(OfflineConnectFailure::Bind(error)) => {
            Err(BridgeError(format!("binding offline source {local_ip}: {error}")))
        }
        Err(OfflineConnectFailure::Connect(error)) => Err(BridgeError(format!(
            "cannot connect offline to {host}:{port}: {error}"
        ))),
    }
}

fn offline_endpoints_match(stream: &TcpStream, local_ip: Ipv4Addr, host: Ipv4Addr) -> bool {
    matches!(stream.local_addr(), Ok(address) if address.ip() == IpAddr::V4(local_ip))
        && matches!(stream.peer_addr(), Ok(address) if address.ip() == IpAddr::V4(host))
}

/// Offline-only sender: strict RFC1918 same-subnet numeric IPv4, exact source
/// bind via socket2, no DNS/fallback, same pinned mutual TLS, progress,
/// preparation, timeouts and journal as regular send. No offer consent on a
/// sender. `stopOffline` cancels this scoped socket and handshake.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_sendOfflineSelection(
    mut env: JNIEnv,
    _class: JClass,
    local_ip: JString,
    prefix_length: jint,
    host: JString,
    port: jint,
    peer_fingerprint: JString,
    identity_dir: JString,
    journal: JString,
    files: JObjectArray,
    documents: JObject,
) -> jstring {
    let result = finish(catch_unwind(AssertUnwindSafe(|| {
        reset_status();
        SocketScope::Offline.reset_stop();
        let local_ip_text = text(&mut env, local_ip)?;
        let host_text = text(&mut env, host)?;
        let peer_fingerprint = text(&mut env, peer_fingerprint)?;
        let identity_dir = text(&mut env, identity_dir)?;
        let journal_path = text(&mut env, journal)?;
        let files = string_array(&mut env, files)?;
        if files.is_empty() {
            fail!("no files selected");
        }
        if !(1..=u16::MAX as i32).contains(&port) {
            fail!("invalid port {port}");
        }
        let network = OfflineNetwork::parse(&local_ip_text, prefix_length)?;
        let host = network.remote(&host_text)?;
        let peer = ftx_transport::parse_fingerprint(&peer_fingerprint)
            .map_err(|error| BridgeError(format!("invalid fingerprint: {error}")))?;
        let identity = identity_at(&identity_dir)?;
        let stream = connect_offline_from(network.local_ip, host, port as u16)?;
        let _offline_guard = SocketScope::Offline.register(&stream)?;
        if SocketScope::Offline.is_stopped() {
            fail!("offline transfer stopped");
        }
        stream
            .set_nodelay(true)
            .map_err(|error| BridgeError(format!("setting TCP_NODELAY: {error}")))?;
        tune_socket(&stream);
        set_stream_io_timeouts(&stream, HANDSHAKE_IO_TIMEOUT)?;
        let mut stream = connect_tls_offline_interruptible(stream, identity.clone(), peer)?;
        if SocketScope::Offline.is_stopped() {
            fail!("offline transfer stopped");
        }
        mark_authenticated();
        set_tls_io_timeouts(&stream, TRANSFER_IDLE_TIMEOUT)?;
        let journal = Journal::open(Path::new(&journal_path))
            .map_err(|error| BridgeError(format!("journal error: {error}")))?;
        let config = send_config(&mut env, documents, &files)?;
        let sources: Vec<PathBuf> = files.into_iter().map(PathBuf::from).collect();
        let outcome = progress_scope(|| {
            ftx_core::with_preparation(
                |hashed, total| report_preparation(hashed, total),
                || send_files_with_journal(&mut stream, &sources, &config, &journal),
            )
        })
        .map_err(|error| BridgeError(format!("send error: {error}")))?;
        save_proof(&mut stream,&identity,&outcome,&identity_dir);
        Ok(outcome_lines(&outcome, &stream, peer))
    })));
    respond(&mut env, result)
}

/// Offline-only receiver with explicit offer approval: listens only on the
/// validated local RFC1918 address, verifies accepted local and peer endpoints
/// against the same subnet, and uses the offline-scoped stop registry.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_receiveOffline(
    mut env: JNIEnv,
    _class: JClass,
    local_ip: JString,
    prefix_length: jint,
    port: jint,
    out_dir: JString,
    identity_dir: JString,
    journal: JString,
    peer_fingerprint: JString,
    callback: JObject,
) -> jstring {
    let result = finish(catch_unwind(AssertUnwindSafe(|| {
        // Single-use thread-local opt-in: consume it on every receiveOffline
        // entry (success or failure) so a stale value can never leak to a later
        // transfer on this worker thread. It is honored only with pinned offer
        // consent and exactly one pinned sender (Direct receive).
        let two_files_armed = take_direct_two_files_flag();
        reset_status();
        if callback.as_raw().is_null() {
            fail!("offer confirmation required");
        }
        let local_ip_text = text(&mut env, local_ip)?;
        let out_dir = text(&mut env, out_dir)?;
        let identity_dir = text(&mut env, identity_dir)?;
        let journal_path = text(&mut env, journal)?;
        let peer_fingerprint = text(&mut env, peer_fingerprint)?;
        let two_files = validate_direct_two_file_opt_in(two_files_armed, true, &peer_fingerprint)?;
        if !(1..=u16::MAX as i32).contains(&port) {
            fail!("invalid port {port}");
        }
        let network = OfflineNetwork::parse(&local_ip_text, prefix_length)?;
        let java_vm = env
            .get_java_vm()
            .map_err(|_| BridgeError("offer confirmation unavailable".into()))?;
        let callback_ref = env
            .new_global_ref(&callback)
            .map_err(|_| BridgeError("offer confirmation unavailable".into()))?;
        let consent = OfferConsent {
            java_vm,
            callback: callback_ref,
        };
        let bind_host = network.local_ip.to_string();
        receive_on(
            &bind_host,
            port as u16,
            &out_dir,
            &identity_dir,
            &journal_path,
            &peer_fingerprint,
            Some(consent),
            SocketScope::Offline,
            Some(network),
            two_files,
        )
    })));
    respond(&mut env, result)
}

/// Fixed, peer-independent pairing failure text.
#[derive(Debug)]
struct PairFailure(&'static str);

fn pair_friendly_failure() -> PairFailure {
    PairFailure("pairing failed")
}

fn hex32(bytes: [u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

fn is_private_lan_v4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
}

/// Validated RFC1918 IPv4 hotspot subnet for offline-only transfers.
#[derive(Clone, Copy)]
struct OfflineNetwork {
    local_ip: Ipv4Addr,
    mask: u32,
    network: u32,
    broadcast: u32,
}

impl OfflineNetwork {
    fn parse(local_ip: &str, prefix_length: jint) -> Result<Self, BridgeError> {
        if !(8..=30).contains(&prefix_length) {
            fail!("invalid offline prefix length");
        }
        let local_ip: Ipv4Addr = local_ip
            .parse()
            .map_err(|_| BridgeError("invalid offline local address".into()))?;
        if !is_private_lan_v4(local_ip) || local_ip.is_unspecified() {
            fail!("invalid offline local address");
        }
        let mask = u32::MAX << (32 - prefix_length as u32);
        let network = u32::from(local_ip) & mask;
        let broadcast = network | !mask;
        let local_bits = u32::from(local_ip);
        if local_bits == network || local_bits == broadcast {
            fail!("invalid offline local address");
        }
        Ok(Self {
            local_ip,
            mask,
            network,
            broadcast,
        })
    }

    fn remote(&self, host: &str) -> Result<Ipv4Addr, BridgeError> {
        let host_ip: Ipv4Addr = host
            .parse()
            .map_err(|_| BridgeError("invalid offline host address".into()))?;
        if !is_private_lan_v4(host_ip) || host_ip.is_unspecified() {
            fail!("invalid offline host address");
        }
        if host_ip == self.local_ip {
            fail!("offline host is self");
        }
        let bits = u32::from(host_ip);
        if bits & self.mask != self.network {
            fail!("offline host is off-subnet");
        }
        if bits == self.network || bits == self.broadcast {
            fail!("invalid offline host address");
        }
        Ok(host_ip)
    }

    fn allows_peer(&self, peer: Ipv4Addr) -> bool {
        if !is_private_lan_v4(peer) || peer.is_unspecified() || peer == self.local_ip {
            return false;
        }
        let bits = u32::from(peer);
        bits & self.mask == self.network && bits != self.network && bits != self.broadcast
    }
}

fn offline_pair_network(local_ip: &str, prefix_length: jint) -> Result<OfflineNetwork, PairFailure> {
    OfflineNetwork::parse(local_ip, prefix_length)
        .map_err(|_| PairFailure("invalid offline network"))
}

fn offline_pair_host(network: &OfflineNetwork, host: &str) -> Result<Ipv4Addr, PairFailure> {
    network
        .remote(host)
        .map_err(|_| PairFailure("offline host not allowed"))
}

fn pair_host(host: &str) -> Option<Ipv4Addr> {
    let address: Ipv4Addr = host.parse().ok()?;
    if is_private_lan_v4(address) || address.is_loopback() {
        Some(address)
    } else {
        None
    }
}

fn valid_device_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= PAIR_DEVICE_NAME_MAX_BYTES
        && !name.chars().any(|character| character.is_control())
}

fn parse_pair_invitation(uri: &str) -> Result<(ftx_pairing::Invitation, Ipv4Addr), PairFailure> {
    let trimmed = uri.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PAIR_URI_BYTES
        || !trimmed.starts_with("ftx://pair?")
    {
        return Err(PairFailure("invalid invitation"));
    }
    let invitation =
        ftx_pairing::Invitation::parse(trimmed).map_err(|_| PairFailure("invalid invitation"))?;
    let host = pair_host(&invitation.host).ok_or(PairFailure("invalid invitation"))?;
    if invitation.port == 0 {
        return Err(PairFailure("invalid invitation"));
    }
    Ok((invitation, host))
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn io_is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn transport_failure(
    error: &ftx_transport::TransportError,
    invitation: &ftx_pairing::Invitation,
    deadline: Instant,
) -> PairFailure {
    match error {
        ftx_transport::TransportError::Io(io_error)
            if io_is_timeout(io_error)
                || deadline.saturating_duration_since(Instant::now()).is_zero() =>
        {
            if invitation.is_expired() {
                PairFailure("invitation expired")
            } else {
                PairFailure("pairing timed out")
            }
        }
        _ => PairFailure("secure connection failed"),
    }
}

fn pairing_failure(
    error: &ftx_pairing::PairingError,
    invitation: &ftx_pairing::Invitation,
    deadline: Instant,
) -> PairFailure {
    match error {
        ftx_pairing::PairingError::Expired => PairFailure("invitation expired"),
        ftx_pairing::PairingError::SasMismatch => PairFailure("pairing declined"),
        ftx_pairing::PairingError::Rejected(_) => PairFailure("pairing rejected"),
        ftx_pairing::PairingError::Io(io_error)
            if io_is_timeout(io_error)
                || deadline.saturating_duration_since(Instant::now()).is_zero() =>
        {
            if invitation.is_expired() {
                PairFailure("invitation expired")
            } else {
                PairFailure("pairing timed out")
            }
        }
        _ => PairFailure("pairing failed"),
    }
}

/// End-to-end deadline wrapper: every blocking TLS read/write is given only the
/// time left until the pairing deadline, so a trickling peer cannot extend it.
struct DeadlineStream {
    inner: ftx_transport::TlsStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pairing timed out",
            ))
        } else {
            Ok(remaining)
        }
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.remaining()?;
        self.inner.set_read_timeout(Some(remaining))?;
        self.inner.read(buffer)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let remaining = self.remaining()?;
        self.inner.set_write_timeout(Some(remaining))?;
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        let remaining = self.remaining()?;
        self.inner.set_write_timeout(Some(remaining))?;
        self.inner.flush()
    }
}

fn confirm_sas(java_vm: &JavaVM, callback: &GlobalRef, sas: &str) -> bool {
    let mut env = match java_vm.attach_current_thread() {
        Ok(env) => env,
        Err(_) => return false,
    };
    let sas_string = match env.new_string(sas) {
        Ok(value) => value,
        Err(_) => {
            let _ = env.exception_clear();
            return false;
        }
    };
    let sas_object: JObject = sas_string.into();
    match env.call_method(
        callback.as_obj(),
        "confirm",
        "(Ljava/lang/String;)Z",
        &[JValue::Object(&sas_object)],
    ) {
        Ok(value) => value.z().unwrap_or(false),
        Err(_) => {
            let _ = env.exception_clear();
            false
        }
    }
}

fn join_invitation_impl(
    env: &mut JNIEnv,
    uri: JString,
    identity_dir: JString,
    device_name: JString,
    callback: JObject,
    offline: Option<(&str, jint)>,
) -> Result<String, PairFailure> {
    let started = Instant::now();
    if callback.as_raw().is_null() {
        return Err(pair_friendly_failure());
    }
    let offline = match offline {
        Some((local_ip, prefix_length)) => {
            SocketScope::Offline.reset_stop();
            Some(offline_pair_network(local_ip, prefix_length)?)
        }
        None => None,
    };
    let uri = text(env, uri).map_err(|_| PairFailure("invalid invitation"))?;
    let identity_dir = text(env, identity_dir).map_err(|_| pair_friendly_failure())?;
    let device_name = text(env, device_name).map_err(|_| PairFailure("invalid device name"))?;
    if !valid_device_name(&device_name) {
        return Err(PairFailure("invalid device name"));
    }

    let (invitation, parsed_host) = parse_pair_invitation(&uri)?;
    let host = match offline {
        Some(network) => offline_pair_host(&network, &invitation.host)?,
        None => parsed_host,
    };
    let now = unix_seconds();
    if now > invitation.expires_at {
        return Err(PairFailure("invitation expired"));
    }
    let expiry_budget = Duration::from_secs(invitation.expires_at.saturating_sub(now))
        .max(Duration::from_millis(1));
    let deadline = started + PAIR_TOTAL_TIMEOUT.min(expiry_budget);

    let identity = Identity::load_or_generate(Path::new(&identity_dir))
        .map_err(|_| pair_friendly_failure())?;
    let local_fingerprint = identity.fingerprint();
    let java_vm = env.get_java_vm().map_err(|_| pair_friendly_failure())?;
    let callback_ref = env
        .new_global_ref(&callback)
        .map_err(|_| pair_friendly_failure())?;

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(PairFailure("pairing timed out"));
    }
    if offline.is_some() && SocketScope::Offline.is_stopped() {
        return Err(PairFailure("pairing cancelled"));
    }
    let connect_timeout = remaining.min(PAIR_CONNECT_TIMEOUT);
    let stream = match offline {
        Some(network) => connect_offline_with_timeout(
            network.local_ip,
            host,
            invitation.port,
            connect_timeout,
        )
        .map_err(|failure| match failure {
            OfflineConnectFailure::Connect(error) if io_is_timeout(&error) => {
                PairFailure("pairing timed out")
            }
            _ => PairFailure("connection failed"),
        })?,
        None => {
            let address = SocketAddr::new(IpAddr::V4(host), invitation.port);
            TcpStream::connect_timeout(&address, connect_timeout).map_err(|error| {
                if io_is_timeout(&error) {
                    PairFailure("pairing timed out")
                } else {
                    PairFailure("connection failed")
                }
            })?
        }
    };
    if let Some(network) = offline {
        if !offline_endpoints_match(&stream, network.local_ip, host) {
            return Err(PairFailure("connection failed"));
        }
        if SocketScope::Offline.is_stopped() {
            return Err(PairFailure("pairing cancelled"));
        }
    }
    let _offline_guard = match offline {
        Some(_) => Some(
            SocketScope::Offline
                .register(&stream)
                .map_err(|_| pair_friendly_failure())?,
        ),
        None => None,
    };
    if offline.is_some() && SocketScope::Offline.is_stopped() {
        return Err(PairFailure("pairing cancelled"));
    }
    stream
        .set_nodelay(true)
        .map_err(|_| PairFailure("connection failed"))?;
    tune_socket(&stream);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(PairFailure("pairing timed out"));
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| PairFailure("connection failed"))?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|_| PairFailure("connection failed"))?;
    if invitation.is_expired() {
        return Err(PairFailure("invitation expired"));
    }
    if offline.is_some() && SocketScope::Offline.is_stopped() {
        return Err(PairFailure("pairing cancelled"));
    }

    // Pinned TLS 1.3: the joiner trusts only the invitation's SPKI fingerprint.
    let tls = match offline {
        Some(_) => {
            let fingerprint = invitation.fingerprint;
            let result = run_handshake_interruptible(
                move || ftx_transport::connect(stream, identity, fingerprint),
                SocketScope::Offline,
                "pairing cancelled",
            )
            .map_err(|_| PairFailure("pairing cancelled"))?;
            result.map_err(|error| transport_failure(&error, &invitation, deadline))?
        }
        None => ftx_transport::connect(stream, identity, invitation.fingerprint)
            .map_err(|error| transport_failure(&error, &invitation, deadline))?,
    };
    if offline.is_some() && SocketScope::Offline.is_stopped() {
        return Err(PairFailure("pairing cancelled"));
    }
    if invitation.is_expired() {
        return Err(PairFailure("invitation expired"));
    }
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Err(PairFailure("pairing timed out"));
    }
    let mut stream = DeadlineStream {
        inner: tls,
        deadline,
    };
    let confirm = |sas: &str| confirm_sas(&java_vm, &callback_ref, sas);
    let outcome = ftx_pairing::joiner(
        &mut stream,
        &invitation,
        local_fingerprint,
        &device_name,
        confirm,
    )
    .map_err(|error| pairing_failure(&error, &invitation, deadline))?;
    if offline.is_some() && SocketScope::Offline.is_stopped() {
        return Err(PairFailure("pairing cancelled"));
    }
    Ok(format!(
        "OK\n{}\n{}",
        hex32(outcome.peer_fingerprint),
        host
    ))
}

/// Validated host-side pairing network. On Android only strict RFC1918
/// private IPv4 hosts/guests are accepted. Desktop builds additionally allow
/// the same-machine JVM test loopback case `127.0.0.1/8` (and only that
/// loopback host with /8) so two separate identities can pair locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HostNetwork {
    local_ip: Ipv4Addr,
    mask: u32,
    network: u32,
    broadcast: u32,
    loopback_test: bool,
}

#[cfg(not(target_os = "android"))]
const HOST_ALLOW_LOOPBACK_TEST: bool = true;
#[cfg(target_os = "android")]
const HOST_ALLOW_LOOPBACK_TEST: bool = false;

impl HostNetwork {
    fn parse(local_ip: &str, prefix_length: jint) -> Result<Self, PairFailure> {
        let local_ip: Ipv4Addr = local_ip
            .parse()
            .map_err(|_| PairFailure("invalid local address"))?;
        Self::parse_ipv4(local_ip, prefix_length, HOST_ALLOW_LOOPBACK_TEST)
    }

    fn parse_ipv4(
        local_ip: Ipv4Addr,
        prefix_length: jint,
        allow_loopback_test: bool,
    ) -> Result<Self, PairFailure> {
        if !(8..=30).contains(&prefix_length) {
            return Err(PairFailure("invalid prefix length"));
        }
        if allow_loopback_test && local_ip == Ipv4Addr::LOCALHOST {
            if prefix_length != 8 {
                return Err(PairFailure("invalid local address"));
            }
            let mask = u32::MAX << 24;
            let network = u32::from(local_ip) & mask;
            let broadcast = network | !mask;
            return Ok(Self {
                local_ip,
                mask,
                network,
                broadcast,
                loopback_test: true,
            });
        }
        if !is_private_lan_v4(local_ip) || local_ip.is_unspecified() {
            return Err(PairFailure("invalid local address"));
        }
        let mask = u32::MAX << (32 - prefix_length as u32);
        let bits = u32::from(local_ip);
        let network = bits & mask;
        let broadcast = network | !mask;
        if bits == network || bits == broadcast {
            return Err(PairFailure("invalid local address"));
        }
        Ok(Self {
            local_ip,
            mask,
            network,
            broadcast,
            loopback_test: false,
        })
    }

    fn allows_peer(&self, peer: IpAddr) -> bool {
        let IpAddr::V4(peer) = peer else {
            return false;
        };
        let bits = u32::from(peer);
        if bits & self.mask != self.network || bits == self.network || bits == self.broadcast {
            return false;
        }
        if self.loopback_test {
            // Same-machine JVM validation connects from 127.0.0.1 to
            // 127.0.0.1, so the matching loopback guest is allowed here only.
            return peer.is_loopback();
        }
        is_private_lan_v4(peer) && !peer.is_unspecified() && peer != self.local_ip
    }
}

fn host_timeout(timeout_seconds: jint) -> Result<Duration, PairFailure> {
    if timeout_seconds < 1 || timeout_seconds as u64 > HOST_TIMEOUT_MAX_SECONDS {
        return Err(PairFailure("invalid timeout"));
    }
    Ok(Duration::from_secs(timeout_seconds as u64))
}

/// Ask the OS which local IPv4 it would select for the default unbound route
/// to `peer`. This binds wildcard `0.0.0.0:0` and `connect`s a UDP socket
/// (which performs route selection without sending any packet). It never binds
/// the Wi-Fi address explicitly and never changes routes, VPN, or policy.
fn host_default_route_probe(peer: SocketAddr) -> Option<IpAddr> {
    let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).ok()?;
    socket.connect(peer).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(address) => Some(IpAddr::V4(address)),
        IpAddr::V6(_) => None,
    }
}

fn route_probe_matches(selected: Option<IpAddr>, local_ip: Ipv4Addr) -> bool {
    selected == Some(IpAddr::V4(local_ip))
}

fn host_route_selects_local(peer: SocketAddr, local_ip: Ipv4Addr) -> bool {
    route_probe_matches(host_default_route_probe(peer), local_ip)
}

fn make_host_invitation(
    local_ip: Ipv4Addr,
    port: u16,
    local_fingerprint: [u8; 32],
    display_name: &str,
    timeout_seconds: u64,
) -> ftx_pairing::Invitation {
    ftx_pairing::Invitation::with_lifetime(
        local_ip.to_string(),
        port,
        local_fingerprint,
        display_name,
        timeout_seconds,
    )
}

fn host_success_response(
    peer_fingerprint: [u8; 32],
    peer_ip: Ipv4Addr,
    peer_name: &str,
) -> Result<String, PairFailure> {
    // Never allow a peer-controlled display name to inject extra lines.
    if !valid_device_name(peer_name) {
        return Err(pair_friendly_failure());
    }
    Ok(format!(
        "OK\n{}\n{}\n{}",
        hex32(peer_fingerprint),
        peer_ip,
        peer_name
    ))
}

fn show_invitation(java_vm: &JavaVM, callback: &GlobalRef, uri: &str) -> bool {
    let mut env = match java_vm.attach_current_thread() {
        Ok(env) => env,
        Err(_) => return false,
    };
    let uri_string = match env.new_string(uri) {
        Ok(value) => value,
        Err(_) => {
            let _ = env.exception_clear();
            return false;
        }
    };
    let uri_object: JObject = uri_string.into();
    match env.call_method(
        callback.as_obj(),
        "show",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&uri_object)],
    ) {
        Ok(_) => true,
        Err(_) => {
            let _ = env.exception_clear();
            false
        }
    }
}

fn accept_pairing_interruptible_host(
    stream: TcpStream,
    identity: Identity,
    deadline: Instant,
) -> Result<(ftx_transport::TlsStream, [u8; 32]), PairFailure> {
    let (result_tx, result_rx) = mpsc::channel();
    let handshake = std::thread::spawn(move || {
        let _ = result_tx.send(ftx_transport::accept_pairing(stream, identity));
    });
    loop {
        if SocketScope::Host.is_stopped() {
            SocketScope::Host.shutdown_active();
            return Err(PairFailure("pairing cancelled"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            SocketScope::Host.shutdown_active();
            return Err(PairFailure("pairing timed out"));
        }
        match result_rx.recv_timeout(remaining.min(HOST_ACCEPT_POLL)) {
            Ok(result) => {
                if SocketScope::Host.is_stopped() {
                    return Err(PairFailure("pairing cancelled"));
                }
                if Instant::now() >= deadline {
                    return Err(PairFailure("pairing timed out"));
                }
                let _ = handshake.join();
                return result.map_err(|_| PairFailure("secure connection failed"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = handshake.join();
                return Err(PairFailure("secure connection failed"));
            }
        }
    }
}

struct HostInvitationReservation {
    _guard: MutexGuard<'static, ()>,
}

fn try_reserve_host_invitation() -> Result<HostInvitationReservation, PairFailure> {
    match HOST_INVITATION_LOCK.try_lock() {
        Ok(guard) => Ok(HostInvitationReservation { _guard: guard }),
        Err(std::sync::TryLockError::WouldBlock) => Err(PairFailure("pairing busy")),
        Err(std::sync::TryLockError::Poisoned(poisoned)) => Ok(HostInvitationReservation {
            _guard: poisoned.into_inner(),
        }),
    }
}

fn host_invitation_impl(
    env: &mut JNIEnv,
    local_ip: JString,
    prefix: jint,
    identity_dir: JString,
    display_name: JString,
    timeout_seconds: jint,
    ready: JObject,
    confirmation: JObject,
) -> Result<String, PairFailure> {
    // Hold the exclusive reservation for the entire operation, before touching
    // the host stop flag or socket registry. cancelHostInvitation never takes
    // this lock, so cancellation remains non-blocking.
    let _reservation = try_reserve_host_invitation()?;
    let started = Instant::now();
    if ready.as_raw().is_null() || confirmation.as_raw().is_null() {
        return Err(pair_friendly_failure());
    }
    let timeout = host_timeout(timeout_seconds)?;
    let deadline = started + timeout;
    SocketScope::Host.reset_stop();
    let local_ip_text = text(env, local_ip).map_err(|_| PairFailure("invalid local address"))?;
    let network = HostNetwork::parse(&local_ip_text, prefix)?;
    let identity_dir = text(env, identity_dir).map_err(|_| pair_friendly_failure())?;
    let display_name = text(env, display_name).map_err(|_| PairFailure("invalid device name"))?;
    if !valid_device_name(&display_name) {
        return Err(PairFailure("invalid device name"));
    }
    let identity = Identity::load_or_generate(Path::new(&identity_dir))
        .map_err(|_| pair_friendly_failure())?;
    let local_fingerprint = identity.fingerprint();
    let java_vm = env.get_java_vm().map_err(|_| pair_friendly_failure())?;
    let ready_ref = env
        .new_global_ref(&ready)
        .map_err(|_| pair_friendly_failure())?;
    let confirmation_ref = env
        .new_global_ref(&confirmation)
        .map_err(|_| pair_friendly_failure())?;

    // Bind the exact validated private address; never a wildcard.
    let listener = TcpListener::bind(SocketAddr::from((network.local_ip, 0)))
        .map_err(|_| PairFailure("binding failed"))?;
    let local = listener
        .local_addr()
        .map_err(|_| PairFailure("binding failed"))?;
    if local.ip() != IpAddr::V4(network.local_ip) || local.port() == 0 {
        return Err(PairFailure("binding failed"));
    }
    listener
        .set_nonblocking(true)
        .map_err(|_| PairFailure("binding failed"))?;
    let invitation = make_host_invitation(
        network.local_ip,
        local.port(),
        local_fingerprint,
        &display_name,
        timeout.as_secs(),
    );
    let uri = invitation.to_uri();
    if !show_invitation(&java_vm, &ready_ref, &uri) {
        return Err(pair_friendly_failure());
    }

    let (stream, peer_addr) = loop {
        if SocketScope::Host.is_stopped() {
            return Err(PairFailure("pairing cancelled"));
        }
        if Instant::now() >= deadline {
            return Err(PairFailure("pairing timed out"));
        }
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                if !network.allows_peer(peer_addr.ip()) {
                    // Reject the invalid endpoint before any TLS bytes and keep
                    // waiting for a valid guest until the hard deadline.
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let local_matches = matches!(
                    stream.local_addr(),
                    Ok(address) if address.ip() == IpAddr::V4(network.local_ip)
                );
                if !local_matches {
                    let _ = stream.shutdown(Shutdown::Both);
                    return Err(PairFailure("pairing failed"));
                }
                if !host_route_selects_local(peer_addr, network.local_ip) {
                    let _ = stream.shutdown(Shutdown::Both);
                    return Err(PairFailure(HOST_ROUTE_UNAVAILABLE));
                }
                break (stream, peer_addr);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(PairFailure("pairing timed out"));
                }
                std::thread::sleep(remaining.min(HOST_ACCEPT_POLL));
            }
            Err(_) => return Err(PairFailure("connection failed")),
        }
    };
    let peer_ip = match peer_addr.ip() {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => return Err(PairFailure("connection failed")),
    };
    if SocketScope::Host.is_stopped() {
        return Err(PairFailure("pairing cancelled"));
    }
    if Instant::now() >= deadline {
        return Err(PairFailure("pairing timed out"));
    }
    stream
        .set_nonblocking(false)
        .map_err(|_| PairFailure("connection failed"))?;
    stream
        .set_nodelay(true)
        .map_err(|_| PairFailure("connection failed"))?;
    tune_socket(&stream);
    let _host_guard = SocketScope::Host
        .register(&stream)
        .map_err(|_| pair_friendly_failure())?;
    if SocketScope::Host.is_stopped() {
        return Err(PairFailure("pairing cancelled"));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(PairFailure("pairing timed out"));
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| PairFailure("connection failed"))?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|_| PairFailure("connection failed"))?;

    // Pinned pairing TLS: unknown client certificate is accepted only to read
    // its SPKI fingerprint, which ftx_pairing::inviter binds to the proof.
    let (tls, peer_fingerprint) =
        accept_pairing_interruptible_host(stream, identity, deadline)?;
    if SocketScope::Host.is_stopped() {
        return Err(PairFailure("pairing cancelled"));
    }
    if invitation.is_expired() {
        return Err(PairFailure("invitation expired"));
    }
    if Instant::now() >= deadline {
        return Err(PairFailure("pairing timed out"));
    }
    if !host_route_selects_local(peer_addr, network.local_ip) {
        return Err(PairFailure(HOST_ROUTE_UNAVAILABLE));
    }
    let mut stream = DeadlineStream {
        inner: tls,
        deadline,
    };
    let route_failed = std::cell::Cell::new(false);
    let confirm = |sas: &str| {
        if SocketScope::Host.is_stopped() || Instant::now() >= deadline {
            return false;
        }
        // Never allow a positive SAS confirmation unless the OS default route
        // still selects this host's Wi-Fi/local address for this guest.
        if !host_route_selects_local(peer_addr, network.local_ip) {
            route_failed.set(true);
            return false;
        }
        let accepted = confirm_sas(&java_vm, &confirmation_ref, sas);
        if !accepted {
            return false;
        }
        if SocketScope::Host.is_stopped() || Instant::now() >= deadline {
            return false;
        }
        if !host_route_selects_local(peer_addr, network.local_ip) {
            route_failed.set(true);
            return false;
        }
        true
    };
    let outcome = match ftx_pairing::inviter(
        &mut stream,
        &invitation,
        local_fingerprint,
        &display_name,
        peer_fingerprint,
        confirm,
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            if SocketScope::Host.is_stopped() {
                return Err(PairFailure("pairing cancelled"));
            }
            if route_failed.get() {
                return Err(PairFailure(HOST_ROUTE_UNAVAILABLE));
            }
            return Err(pairing_failure(&error, &invitation, deadline));
        }
    };
    if SocketScope::Host.is_stopped() {
        return Err(PairFailure("pairing cancelled"));
    }
    if Instant::now() >= deadline {
        return Err(PairFailure("pairing timed out"));
    }
    if !host_route_selects_local(peer_addr, network.local_ip) {
        return Err(PairFailure(HOST_ROUTE_UNAVAILABLE));
    }
    host_success_response(outcome.peer_fingerprint, peer_ip, &outcome.peer_name)
}

fn respond_pair(env: &mut JNIEnv, result: Result<String, PairFailure>) -> jstring {
    let text = match result {
        Ok(value) => value,
        Err(error) => format!("ERR\n{}", error.0),
    };
    match env.new_string(text) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Join an inviter from a bounded `ftx://pair` invitation. Returns
/// `OK\n<64-hex peer SPKI>\n<host>` or `ERR\n<fixed safe text>`.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_joinInvitation(
    mut env: JNIEnv,
    _class: JClass,
    uri: JString,
    identity_dir: JString,
    device_name: JString,
    callback: JObject,
) -> jstring {
    let result = match catch_unwind(AssertUnwindSafe(|| {
        join_invitation_impl(&mut env, uri, identity_dir, device_name, callback, None)
    })) {
        Ok(result) => result,
        Err(_) => Err(pair_friendly_failure()),
    };
    respond_pair(&mut env, result)
}

/// Join an inviter from a bounded `ftx://pair` invitation restricted to an
/// explicit offline RFC1918 subnet. The invitation host must be a valid
/// same-subnet host, the TCP client binds the exact local IPv4 before
/// connecting, endpoints are verified before TLS, and the socket is registered
/// in the offline scope so `stopOffline` cancels it and the result fails closed
/// if stopped. Returns the same `OK`/`ERR` format as `joinInvitation`.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_joinInvitationOffline(
    mut env: JNIEnv,
    _class: JClass,
    local_ip: JString,
    prefix_length: jint,
    uri: JString,
    identity_dir: JString,
    device_name: JString,
    callback: JObject,
) -> jstring {
    let result = match catch_unwind(AssertUnwindSafe(|| {
        let local_ip = text(&mut env, local_ip).map_err(|_| PairFailure("invalid offline network"))?;
        join_invitation_impl(
            &mut env,
            uri,
            identity_dir,
            device_name,
            callback,
            Some((&local_ip, prefix_length)),
        )
    })) {
        Ok(result) => result,
        Err(_) => Err(pair_friendly_failure()),
    };
    respond_pair(&mut env, result)
}

/// Host a QR pairing invitation on the validated private IPv4 interface.
/// Calls `ready.show(uri)` once, accepts one valid same-subnet guest before
/// the hard deadline, performs pairing TLS + `ftx_pairing::inviter`, and
/// returns `OK\n<64hex pin>\n<remote IP>\n<single-line peer name>` only after
/// mutual confirmation, or `ERR\n<fixed nonsecret error>`.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_hostInvitation(
    mut env: JNIEnv,
    _class: JClass,
    local_ip: JString,
    prefix: jint,
    identity_dir: JString,
    display_name: JString,
    timeout_seconds: jint,
    ready: JObject,
    confirmation: JObject,
) -> jstring {
    let result = match catch_unwind(AssertUnwindSafe(|| {
        host_invitation_impl(
            &mut env,
            local_ip,
            prefix,
            identity_dir,
            display_name,
            timeout_seconds,
            ready,
            confirmation,
        )
    })) {
        Ok(result) => result,
        Err(_) => Err(pair_friendly_failure()),
    };
    respond_pair(&mut env, result)
}

/// Cancel the active host invitation and interrupt its accept loop, TLS
/// handshake or pairing I/O. Dedicated to host invitations; never touches
/// normal or offline receivers/transfers.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_cancelHostInvitation(
    _env: JNIEnv,
    _class: JClass,
) {
    cancel_host_invitation();
}

/// Experiment A/B/C receiver for on-device measurements.
#[no_mangle]
pub extern "system" fn Java_com_fastshare_app_NativeBridge_bench(
    mut env: JNIEnv,
    _class: JClass,
    mode: JString,
    port: jint,
    out_dir: JString,
    identity_dir: JString,
    journal: JString,
    peer_fingerprint: JString,
) -> jstring {
    let result = finish(catch_unwind(AssertUnwindSafe(|| {
        let mode = text(&mut env, mode)?;
        let mode = ftx_bench::Mode::parse(&mode)
            .ok_or_else(|| BridgeError(format!("unknown bench mode {mode}")))?;
        let out_dir = text(&mut env, out_dir)?;
        let identity_dir = text(&mut env, identity_dir)?;
        let journal = text(&mut env, journal)?;
        let peer_fingerprint = text(&mut env, peer_fingerprint)?;
        let peer = ftx_transport::parse_fingerprint(&peer_fingerprint)
            .map_err(|error| BridgeError(format!("invalid fingerprint: {error}")))?;
        if !(1..=u16::MAX as i32).contains(&port) {
            fail!("invalid port {port}");
        }
        std::fs::create_dir_all(&out_dir)
            .map_err(|error| BridgeError(format!("creating {out_dir}: {error}")))?;
        RECEIVER_STOP.store(false, Ordering::SeqCst);
        let listener = TcpListener::bind(("0.0.0.0", port as u16))
            .map_err(|error| BridgeError(format!("binding port {port}: {error}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| BridgeError(format!("setting non-blocking accept: {error}")))?;
        let (mut stream, _) = loop {
            if RECEIVER_STOP.load(Ordering::SeqCst) {
                fail!("bench receiver stopped");
            }
            match listener.accept() {
                Ok(accepted) => break accepted,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(error) => fail!("accept failed: {error}"),
            }
        };
        stream
            .set_nonblocking(false)
            .map_err(|error| BridgeError(format!("restoring blocking mode: {error}")))?;
        let output = Path::new(&out_dir).join("bench.bin");
        let checkpoint_mb = 64;
        let started = Instant::now();
        if mode == ftx_bench::Mode::Raw {
            ftx_bench::run_server(
                &mut stream,
                mode,
                &output,
                checkpoint_mb,
                Some(Path::new(&journal)),
            )
            .map_err(|error| BridgeError(format!("bench receive: {error}")))?;
        } else {
            let identity = identity_at(&identity_dir)?;
            tune_socket(&stream);
            let mut tls = ftx_transport::accept(stream, identity, peer)
                .map_err(|error| BridgeError(format!("TLS accept: {error}")))?;
            ftx_bench::run_server(
                &mut tls,
                mode,
                &output,
                checkpoint_mb,
                Some(Path::new(&journal)),
            )
            .map_err(|error| BridgeError(format!("bench receive: {error}")))?;
        }
        let elapsed = started.elapsed().as_secs_f64();
        let bytes: u64 = std::fs::read_dir(&out_dir)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .filter_map(|entry| entry.metadata().ok())
                    .filter(|meta| meta.is_file())
                    .map(|meta| meta.len())
                    .sum()
            })
            .unwrap_or(0);
        Ok(format!(
            "OK\nelapsed={elapsed:.3}s throughput={:.1} MB/s bytes={bytes}",
            bytes as f64 / 1_048_576.0 / elapsed.max(0.001)
        ))
    })));
    respond(&mut env, result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    static RECEIVER_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn test_temp_dir(tag: &str) -> PathBuf {
        static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "ftx-jni-test-{}-{}-{}",
            std::process::id(),
            tag,
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn free_loopback_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    fn invitation_uri(host: &str, port: u16, lifetime: u64) -> String {
        ftx_pairing::Invitation::with_lifetime(host, port, [0xab; 32], "Peer", lifetime).to_uri()
    }

    #[test]
    fn pair_host_accepts_rfc1918_and_loopback_only() {
        for host in [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "127.0.0.1",
        ] {
            assert!(pair_host(host).is_some(), "{host} should be accepted");
        }
        for host in [
            "",
            "0.0.0.0",
            "255.255.255.255",
            "8.8.8.8",
            "172.15.255.255",
            "172.32.0.1",
            "192.167.1.1",
            "192.169.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.1",
            "example.com",
            "192.168.1.1.example",
            "192.168.1.1:80",
            "192.168.01.1",
            "::1",
            "[::1]",
            "::ffff:192.168.1.1",
            " 192.168.1.1",
            "192.168.1.1 ",
        ] {
            assert!(pair_host(host).is_none(), "{host} should be rejected");
        }
    }

    #[test]
    fn invitation_parsing_is_strict_and_bounded() {
        let uri = invitation_uri("192.168.1.20", 9410, 120);
        let (invitation, host) = parse_pair_invitation(&uri).expect("valid invitation");
        assert_eq!(host, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(invitation.port, 9410);

        let loopback = invitation_uri("127.0.0.1", 9411, 120);
        let (_, host) = parse_pair_invitation(&loopback).expect("loopback invitation");
        assert_eq!(host, Ipv4Addr::LOCALHOST);

        let public = invitation_uri("8.8.8.8", 9410, 120);
        assert!(parse_pair_invitation(&public).is_err());
        let wildcard = invitation_uri("0.0.0.0", 9410, 120);
        assert!(parse_pair_invitation(&wildcard).is_err());
        let name = invitation_uri("printer.local", 9410, 120);
        assert!(parse_pair_invitation(&name).is_err());
        let zero_port = invitation_uri("192.168.1.20", 0, 120);
        assert!(parse_pair_invitation(&zero_port).is_err());

        assert!(parse_pair_invitation("").is_err());
        assert!(parse_pair_invitation("https://pair?v=1").is_err());
        assert!(parse_pair_invitation(&format!("{uri}&extra=1")).is_err());
        assert!(parse_pair_invitation(&format!("{uri}&name={}", "a".repeat(MAX_PAIR_URI_BYTES))).is_err());
        assert!(parse_pair_invitation("ftx://pair?").is_err());
    }

    #[test]
    fn device_name_is_bounded_and_printable() {
        assert!(valid_device_name("Pixel 9"));
        assert!(valid_device_name(&"a".repeat(PAIR_DEVICE_NAME_MAX_BYTES)));
        assert!(!valid_device_name(""));
        assert!(!valid_device_name(&"a".repeat(PAIR_DEVICE_NAME_MAX_BYTES + 1)));
        assert!(!valid_device_name("line\nbreak"));
        assert!(!valid_device_name("nul\0byte"));
    }

    #[test]
    fn hex32_is_lowercase_64_characters() {
        let text = hex32([0xab; 32]);
        assert_eq!(text.len(), 64);
        assert_eq!(text, "ab".repeat(32));
        assert_eq!(hex32([0x00; 32]), "0".repeat(64));
    }

    #[test]
    fn stop_interrupts_silent_tls_handshake_and_cleans_registry() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *SocketScope::Normal.lock() = None;
        SocketScope::Normal.reset_stop();

        let root = test_temp_dir("silent-handshake");
        let identity_dir = root.join("identity");
        let out_dir = root.join("out");
        let journal = root.join("receiver.journal");
        // Pre-generate the identity so the receiver reaches the TLS accept
        // promptly and blocks on the silent client.
        Identity::load_or_generate(&identity_dir).unwrap();
        let port = free_loopback_port();
        let peer_fingerprint = "22".repeat(32);
        let identity_dir_arg = identity_dir.to_string_lossy().into_owned();
        let out_dir_arg = out_dir.to_string_lossy().into_owned();
        let journal_arg = journal.to_string_lossy().into_owned();

        let (result_tx, result_rx) = mpsc::channel();
        let receiver = thread::spawn(move || {
            let result = receive_on(
                "127.0.0.1",
                port,
                &out_dir_arg,
                &identity_dir_arg,
                &journal_arg,
                &peer_fingerprint,
                None,
                SocketScope::Normal,
                None,
                false,
            );
            let _ = result_tx.send(result);
        });

        let connect_deadline = Instant::now() + Duration::from_secs(5);
        let silent_client = loop {
            match TcpStream::connect(("127.0.0.1", port)) {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < connect_deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("could not connect to test receiver: {error}"),
            }
        };

        let register_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if SocketScope::Normal.lock().is_some() {
                break;
            }
            if Instant::now() >= register_deadline {
                panic!("receiver did not register the accepted socket");
            }
            thread::sleep(Duration::from_millis(5));
        }
        // Let the receiver enter the blocking TLS handshake with no bytes sent.
        thread::sleep(Duration::from_millis(50));

        let started = Instant::now();
        stop_receiver();
        let result = result_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stopReceiver did not interrupt the silent TLS handshake promptly");
        let elapsed = started.elapsed();
        drop(silent_client);
        receiver.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);
        SocketScope::Normal.reset_stop();

        assert!(result.is_err(), "stopped handshake must fail closed");
        assert!(
            elapsed < Duration::from_secs(5),
            "stop took {elapsed:?}, expected prompt shutdown"
        );
        assert!(
            SocketScope::Normal.lock().is_none(),
            "receiver guard must clear its registry entry on exit"
        );
    }

    #[test]
    fn receiver_registry_uses_generation_ownership_and_cleans_up() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *SocketScope::Normal.lock() = None;

        let listener1 = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client1 = TcpStream::connect(listener1.local_addr().unwrap()).unwrap();
        let (mut server1, _) = listener1.accept().unwrap();
        let listener2 = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client2 = TcpStream::connect(listener2.local_addr().unwrap()).unwrap();
        let (server2, _) = listener2.accept().unwrap();

        let guard1 = SocketScope::Normal.register(&server1).unwrap();
        let generation1 = guard1.generation;
        let guard2 = SocketScope::Normal.register(&server2).unwrap();
        let generation2 = guard2.generation;
        assert_ne!(generation1, generation2);
        assert_eq!(
            SocketScope::Normal.lock().as_ref().map(|entry| entry.generation),
            Some(generation2)
        );

        // A stale guard from an older invocation must not clear the newer one.
        drop(guard1);
        assert_eq!(
            SocketScope::Normal.lock().as_ref().map(|entry| entry.generation),
            Some(generation2)
        );

        // Stopping shuts down only the registered socket and leaves the entry
        // owned by its guard until that guard is dropped.
        SocketScope::Normal.shutdown_active();
        assert_eq!(
            SocketScope::Normal.lock().as_ref().map(|entry| entry.generation),
            Some(generation2)
        );
        server1.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
        client1.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        server1.write_all(b"ok").unwrap();
        let mut received = [0u8; 2];
        client1.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"ok");
        client2.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut byte = [0u8; 1];
        match client2.read(&mut byte) {
            Ok(0) | Err(_) => {}
            Ok(read) => panic!("shutdown receiver socket still delivered {read} bytes"),
        }

        drop(guard2);
        assert!(SocketScope::Normal.lock().is_none());
    }

    #[test]
    fn offline_validation_accepts_rfc1918_same_subnet_only() {
        for (local, prefix, host) in [
            ("192.168.43.1", 24, "192.168.43.2"),
            ("192.168.43.254", 24, "192.168.43.1"),
            ("10.0.0.5", 8, "10.255.255.254"),
            ("172.16.0.5", 20, "172.16.15.254"),
            ("172.31.255.1", 30, "172.31.255.2"),
        ] {
            let network = OfflineNetwork::parse(local, prefix)
                .unwrap_or_else(|error| panic!("{local}/{prefix} should be valid: {error}"));
            assert_eq!(network.remote(host).unwrap().to_string(), host);
        }

        // Invalid local addresses: non-RFC1918, malformed/non-numeric, network
        // or broadcast of the chosen prefix, and invalid prefix lengths.
        for local in [
            "",
            " ",
            "localhost",
            "192.168.1.1 ",
            " 192.168.1.1",
            "192.168.01.1",
            "192.168.1",
            "192.168.1.1.1",
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "172.32.0.1",
            "8.8.8.8",
            "255.255.255.255",
            "::ffff:192.168.1.1",
            "fe80::1",
            "192.168.1.0",
            "192.168.1.255",
        ] {
            assert!(
                OfflineNetwork::parse(local, 24).is_err(),
                "{local:?} should be rejected as offline local address"
            );
        }
        for prefix in [-1, 0, 1, 7, 31, 32, 33, 64] {
            assert!(
                OfflineNetwork::parse("192.168.1.5", prefix).is_err(),
                "prefix {prefix} should be rejected"
            );
        }

        let network = OfflineNetwork::parse("192.168.43.1", 24).unwrap();
        for host in [
            "",
            "192.168.43.1",   // self
            "192.168.43.0",   // network
            "192.168.43.255", // broadcast
            "192.168.44.2",   // off-subnet
            "10.0.0.2",       // off-subnet private
            "192.168.1.2",    // off-subnet private
            "192.168.43.02",  // non-canonical numeric
            "192.168.43.2:9", // not numeric IPv4
            "peer.local",
            "0.0.0.0",
            "127.0.0.1",
            "169.254.43.2",
            "8.8.8.8",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
        ] {
            assert!(
                network.remote(host).is_err(),
                "{host:?} should be rejected as offline host"
            );
        }

        // Accepted peer endpoint validation mirrors host validation.
        assert!(network.allows_peer(Ipv4Addr::new(192, 168, 43, 2)));
        for peer in [
            Ipv4Addr::new(192, 168, 43, 1),
            Ipv4Addr::new(192, 168, 43, 0),
            Ipv4Addr::new(192, 168, 43, 255),
            Ipv4Addr::new(192, 168, 44, 2),
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(8, 8, 8, 8),
        ] {
            assert!(!network.allows_peer(peer), "{peer} should be rejected as peer");
        }

        // /30 exposes exactly two usable hosts and rejects both edge addresses.
        let point = OfflineNetwork::parse("172.31.255.1", 30).unwrap();
        assert!(point.remote("172.31.255.2").is_ok());
        assert!(point.remote("172.31.255.0").is_err());
        assert!(point.remote("172.31.255.3").is_err());
        assert!(OfflineNetwork::parse("172.31.255.0", 30).is_err());
        assert!(OfflineNetwork::parse("172.31.255.3", 30).is_err());
    }

    #[test]
    fn stop_offline_interrupts_offline_handshake_without_touching_normal_scope() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *SocketScope::Normal.lock() = None;
        *SocketScope::Offline.lock() = None;
        SocketScope::Normal.reset_stop();
        SocketScope::Offline.reset_stop();

        let normal_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut normal_client = TcpStream::connect(normal_listener.local_addr().unwrap()).unwrap();
        let (mut normal_server, _) = normal_listener.accept().unwrap();
        let normal_guard = SocketScope::Normal.register(&normal_server).unwrap();

        let root = test_temp_dir("offline-cancel");
        let identity_dir = root.join("identity");
        let identity = Identity::load_or_generate(&identity_dir).unwrap();
        let offline_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let offline_addr = offline_listener.local_addr().unwrap();
        let (result_tx, result_rx) = mpsc::channel();
        let receiver = thread::spawn(move || {
            let (stream, _) = offline_listener.accept().unwrap();
            let guard = SocketScope::Offline.register(&stream).unwrap();
            let result =
                accept_tls_interruptible(stream, identity, [0x22; 32], SocketScope::Offline);
            drop(guard);
            let _ = result_tx.send(result);
        });

        let silent_client = TcpStream::connect(offline_addr).unwrap();
        let register_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if SocketScope::Offline.lock().is_some() {
                break;
            }
            if Instant::now() >= register_deadline {
                panic!("offline handshake did not register its socket");
            }
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(50));

        let started = Instant::now();
        stop_offline();
        let result = result_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stopOffline did not interrupt the silent offline handshake promptly");
        let elapsed = started.elapsed();
        drop(silent_client);
        receiver.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);

        assert!(result.is_err(), "stopped offline handshake must fail closed");
        assert!(SocketScope::Offline.is_stopped());
        assert!(
            !SocketScope::Normal.is_stopped(),
            "stopOffline must not set the normal-scope stop flag"
        );
        assert!(elapsed < Duration::from_secs(5));
        assert!(SocketScope::Offline.lock().is_none());
        assert_eq!(
            SocketScope::Normal.lock().as_ref().map(|entry| entry.generation),
            Some(normal_guard.generation),
            "stopOffline must not clear or shut down the normal scope"
        );

        // The normal-scope socket remains usable despite stopOffline.
        normal_server
            .set_write_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        normal_client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        normal_server.write_all(b"ok").unwrap();
        let mut received = [0u8; 2];
        normal_client.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"ok");

        drop(normal_guard);
        assert!(SocketScope::Normal.lock().is_none());
    }

    #[test]
    fn normal_listener_and_handshake_survive_stop_offline() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *SocketScope::Normal.lock() = None;
        *SocketScope::Offline.lock() = None;
        SocketScope::Normal.reset_stop();
        SocketScope::Offline.reset_stop();

        let root = test_temp_dir("normal-survives-offline-stop");
        let identity_dir = root.join("identity");
        let out_dir = root.join("out");
        let journal = root.join("receiver.journal");
        Identity::load_or_generate(&identity_dir).unwrap();
        let port = free_loopback_port();
        let peer_fingerprint = "22".repeat(32);
        let identity_dir_arg = identity_dir.to_string_lossy().into_owned();
        let out_dir_arg = out_dir.to_string_lossy().into_owned();
        let journal_arg = journal.to_string_lossy().into_owned();
        let (result_tx, result_rx) = mpsc::channel();
        let receiver = thread::spawn(move || {
            let result = receive_on(
                "127.0.0.1",
                port,
                &out_dir_arg,
                &identity_dir_arg,
                &journal_arg,
                &peer_fingerprint,
                None,
                SocketScope::Normal,
                None,
                false,
            );
            let _ = result_tx.send(result);
        });

        // Normal listener must keep running while the offline stop flag is set.
        stop_offline();
        thread::sleep(Duration::from_millis(250));
        assert!(
            matches!(result_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "stopOffline must not stop a normal accept loop"
        );
        assert!(!receiver.is_finished());

        let connect_deadline = Instant::now() + Duration::from_secs(5);
        let silent_client = loop {
            match TcpStream::connect(("127.0.0.1", port)) {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < connect_deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("could not connect to normal test receiver: {error}"),
            }
        };
        let register_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if SocketScope::Normal.lock().is_some() {
                break;
            }
            if Instant::now() >= register_deadline {
                panic!("normal receiver did not register the accepted socket");
            }
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(50));

        // Normal silent handshake must also survive stopOffline.
        stop_offline();
        thread::sleep(Duration::from_millis(250));
        assert!(
            matches!(result_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "stopOffline must not cancel a normal silent handshake"
        );
        assert!(SocketScope::Normal.lock().is_some());
        assert!(SocketScope::Offline.is_stopped());
        assert!(!SocketScope::Normal.is_stopped());

        let started = Instant::now();
        stop_receiver();
        let result = result_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stopReceiver did not interrupt the normal handshake promptly");
        let elapsed = started.elapsed();
        drop(silent_client);
        receiver.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);
        SocketScope::Normal.reset_stop();
        SocketScope::Offline.reset_stop();

        assert!(result.is_err());
        assert!(elapsed < Duration::from_secs(5));
        assert!(SocketScope::Normal.lock().is_none());
    }

    #[test]
    fn offline_listener_and_handshake_survive_stop_receiver() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *SocketScope::Normal.lock() = None;
        *SocketScope::Offline.lock() = None;
        SocketScope::Normal.reset_stop();
        SocketScope::Offline.reset_stop();

        let root = test_temp_dir("offline-survives-normal-stop");
        let identity_dir = root.join("identity");
        let out_dir = root.join("out");
        let journal = root.join("receiver.journal");
        Identity::load_or_generate(&identity_dir).unwrap();
        let port = free_loopback_port();
        let peer_fingerprint = "22".repeat(32);
        let identity_dir_arg = identity_dir.to_string_lossy().into_owned();
        let out_dir_arg = out_dir.to_string_lossy().into_owned();
        let journal_arg = journal.to_string_lossy().into_owned();
        let (result_tx, result_rx) = mpsc::channel();
        let receiver = thread::spawn(move || {
            let result = receive_on(
                "127.0.0.1",
                port,
                &out_dir_arg,
                &identity_dir_arg,
                &journal_arg,
                &peer_fingerprint,
                None,
                SocketScope::Offline,
                None,
                false,
            );
            let _ = result_tx.send(result);
        });

        // Offline-scope accept loop must keep running while normal stop is set.
        stop_receiver();
        thread::sleep(Duration::from_millis(250));
        assert!(
            matches!(result_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "stopReceiver must not stop an offline accept loop"
        );
        assert!(!receiver.is_finished());

        let connect_deadline = Instant::now() + Duration::from_secs(5);
        let silent_client = loop {
            match TcpStream::connect(("127.0.0.1", port)) {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < connect_deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("could not connect to offline-scope test receiver: {error}"),
            }
        };
        let register_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if SocketScope::Offline.lock().is_some() {
                break;
            }
            if Instant::now() >= register_deadline {
                panic!("offline-scope receiver did not register the accepted socket");
            }
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(50));

        // Offline silent handshake must also survive stopReceiver.
        stop_receiver();
        thread::sleep(Duration::from_millis(250));
        assert!(
            matches!(result_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "stopReceiver must not cancel an offline silent handshake"
        );
        assert!(SocketScope::Offline.lock().is_some());
        assert!(SocketScope::Normal.is_stopped());
        assert!(!SocketScope::Offline.is_stopped());

        let started = Instant::now();
        stop_offline();
        let result = result_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stopOffline did not interrupt the offline handshake promptly");
        let elapsed = started.elapsed();
        drop(silent_client);
        receiver.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);

        assert!(result.is_err());
        assert!(elapsed < Duration::from_secs(5));
        assert!(SocketScope::Offline.lock().is_none());
        assert!(
            SocketScope::Normal.is_stopped(),
            "offline scope must not reset or alter the normal stop flag"
        );
        SocketScope::Normal.reset_stop();
        SocketScope::Offline.reset_stop();
    }

    #[test]
    fn offline_pairing_validates_network_and_host_strictly() {
        let network = offline_pair_network("192.168.43.5", 24).unwrap();
        assert_eq!(
            offline_pair_host(&network, "192.168.43.10").unwrap(),
            Ipv4Addr::new(192, 168, 43, 10)
        );
        for host in [
            "192.168.43.5",   // self
            "192.168.43.0",   // network
            "192.168.43.255", // broadcast
            "192.168.44.10",  // off-subnet
            "10.0.0.1",       // off-subnet private
            "127.0.0.1",      // loopback not allowed offline
            "8.8.8.8",
            "0.0.0.0",
            "192.168.43.005",
            "peer.local",
        ] {
            assert!(
                offline_pair_host(&network, host).is_err(),
                "offline pairing should reject host {host:?}"
            );
        }
        for (local, prefix) in [
            ("192.168.43.5", -1),
            ("192.168.43.5", 0),
            ("192.168.43.5", 1),
            ("192.168.43.5", 7),
            ("192.168.43.5", 31),
            ("192.168.43.5", 32),
            ("127.0.0.1", 24),
            ("8.8.8.8", 24),
            ("192.168.43.0", 24),
            ("192.168.43.255", 24),
            ("not-an-ip", 24),
        ] {
            assert!(
                offline_pair_network(local, prefix).is_err(),
                "offline pairing should reject network {local}/{prefix}"
            );
        }
        let wide = offline_pair_network("10.1.2.3", 8).unwrap();
        assert!(offline_pair_host(&wide, "10.255.255.254").is_ok());
        assert!(offline_pair_host(&wide, "11.0.0.1").is_err());
    }

    #[test]
    fn offline_pairing_endpoint_check_requires_exact_local_and_peer_ip() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert!(offline_endpoints_match(
            &client,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST
        ));
        assert!(offline_endpoints_match(
            &server,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST
        ));
        assert!(!offline_endpoints_match(
            &client,
            Ipv4Addr::new(127, 0, 0, 2),
            Ipv4Addr::LOCALHOST
        ));
        assert!(!offline_endpoints_match(
            &client,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(127, 0, 0, 2)
        ));
        assert!(!offline_endpoints_match(
            &client,
            Ipv4Addr::new(192, 168, 43, 5),
            Ipv4Addr::new(192, 168, 43, 10)
        ));
    }

    #[test]
    fn offer_values_must_fit_java_signed_long() {
        assert!(offer_is_representable(0, 0));
        assert!(offer_is_representable(1, jlong::MAX as u64));
        assert!(!offer_is_representable(jlong::MAX as u64 + 1, 0));
        assert!(!offer_is_representable(1, jlong::MAX as u64 + 1));
        assert!(!offer_is_representable(u64::MAX, u64::MAX));
    }

    #[test]
    fn reset_clears_progress_and_preparation_and_auth_is_separate() {
        reset_status();
        report_progress(25, 100);
        report_preparation(40, 200);
        assert_eq!(PROGRESS_DONE.load(Ordering::Acquire), 25);
        assert_eq!(PROGRESS_TOTAL.load(Ordering::Acquire), 100);
        assert_eq!(PREP_AUTHENTICATED.load(Ordering::Acquire), 0);
        assert_eq!(PREP_HASHED.load(Ordering::Acquire), 40);
        assert_eq!(PREP_TOTAL.load(Ordering::Acquire), 200);

        mark_authenticated();
        assert_eq!(PREP_AUTHENTICATED.load(Ordering::Acquire), 1);
        assert_eq!(PREP_HASHED.load(Ordering::Acquire), 40);
        assert_eq!(PREP_TOTAL.load(Ordering::Acquire), 200);

        reset_status();
        assert_eq!(PROGRESS_DONE.load(Ordering::Acquire), 0);
        assert_eq!(PROGRESS_TOTAL.load(Ordering::Acquire), 0);
        assert_eq!(PREP_AUTHENTICATED.load(Ordering::Acquire), 0);
        assert_eq!(PREP_HASHED.load(Ordering::Acquire), 0);
        assert_eq!(PREP_TOTAL.load(Ordering::Acquire), 0);
    }

    #[test]
    fn host_network_accepts_private_same_subnet_and_rejects_edges() {
        let network = HostNetwork::parse("192.168.43.1", 24).unwrap();
        assert!(network.allows_peer("192.168.43.2".parse().unwrap()));
        assert!(network.allows_peer("192.168.43.254".parse().unwrap()));
        for peer in [
            "192.168.43.1",   // self
            "192.168.43.0",   // network
            "192.168.43.255", // broadcast
            "192.168.44.2",   // off-subnet
            "10.0.0.1",       // private but off-subnet
            "127.0.0.1",      // loopback never allowed on Android semantics
            "8.8.8.8",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
        ] {
            assert!(
                !network.allows_peer(peer.parse().unwrap()),
                "host must reject peer {peer}"
            );
        }
        for (local, prefix) in [
            ("192.168.43.0", 24),
            ("192.168.43.255", 24),
            ("0.0.0.0", 24),
            ("8.8.8.8", 24),
            ("127.0.0.1", 24),
            ("169.254.1.1", 24),
            ("192.168.43.1", 7),
            ("192.168.43.1", 31),
            ("192.168.43.1", 32),
            ("not-an-ip", 24),
        ] {
            assert!(
                HostNetwork::parse(local, prefix).is_err(),
                "host must reject local {local}/{prefix}"
            );
        }
        assert!(HostNetwork::parse("10.1.2.3", 8).is_ok());
        assert!(HostNetwork::parse("172.16.5.4", 12).is_ok());
    }

    #[test]
    fn host_network_loopback_test_mode_is_desktop_only_127_0_0_1_slash_8() {
        // Android semantics reject loopback entirely.
        assert!(HostNetwork::parse_ipv4(Ipv4Addr::LOCALHOST, 8, false).is_err());
        // Desktop JVM validation allows only 127.0.0.1 with /8, and allows the
        // matching same-machine loopback guest that joinInvitation produces.
        let desktop = HostNetwork::parse_ipv4(Ipv4Addr::LOCALHOST, 8, true).unwrap();
        assert!(desktop.allows_peer("127.0.0.1".parse().unwrap()));
        assert!(desktop.allows_peer("127.0.0.2".parse().unwrap()));
        for peer in [
            "127.0.0.0",
            "127.255.255.255",
            "10.0.0.1",
            "192.168.1.2",
            "8.8.8.8",
            "::1",
        ] {
            assert!(
                !desktop.allows_peer(peer.parse().unwrap()),
                "loopback test host must reject peer {peer}"
            );
        }
        assert!(HostNetwork::parse_ipv4(Ipv4Addr::LOCALHOST, 24, true).is_err());
        assert!(HostNetwork::parse_ipv4("127.0.0.2".parse().unwrap(), 8, true).is_err());
        assert!(HostNetwork::parse_ipv4(Ipv4Addr::LOCALHOST, 7, true).is_err());
        #[cfg(not(target_os = "android"))]
        assert!(HostNetwork::parse("127.0.0.1", 8).is_ok());
        #[cfg(target_os = "android")]
        assert!(HostNetwork::parse("127.0.0.1", 8).is_err());
    }

    #[test]
    fn host_timeout_is_bounded() {
        assert_eq!(host_timeout(90).unwrap(), Duration::from_secs(90));
        assert!(host_timeout(1).is_ok());
        assert!(host_timeout(HOST_TIMEOUT_MAX_SECONDS as jint).is_ok());
        for bad in [-1, 0, HOST_TIMEOUT_MAX_SECONDS as jint + 1, jint::MAX] {
            assert!(host_timeout(bad).is_err(), "timeout {bad} must be rejected");
        }
    }

    #[test]
    fn host_invitation_uses_display_name_and_success_format_is_exact() {
        let invitation = make_host_invitation(
            Ipv4Addr::new(192, 168, 43, 1),
            9410,
            [0x11; 32],
            "My Phone",
            90,
        );
        let parsed = ftx_pairing::Invitation::parse(&invitation.to_uri()).unwrap();
        assert_eq!(parsed.host, "192.168.43.1");
        assert_eq!(parsed.port, 9410);
        assert_eq!(parsed.name, "My Phone");
        assert_eq!(parsed.fingerprint, [0x11; 32]);

        let response = host_success_response(
            [0xab; 32],
            Ipv4Addr::new(192, 168, 43, 2),
            "Pixel 9",
        )
        .unwrap();
        assert_eq!(
            response,
            format!("OK\n{}\n192.168.43.2\nPixel 9", "ab".repeat(32))
        );
        assert_eq!(response.lines().count(), 4);
        for bad in [
            "",
            "line\nbreak",
            "line\rbreak",
            "nul\0byte",
            &"a".repeat(PAIR_DEVICE_NAME_MAX_BYTES + 1),
        ] {
            assert!(
                host_success_response([0; 32], Ipv4Addr::LOCALHOST, bad).is_err(),
                "peer name {bad:?} must not break single-line output"
            );
        }
    }

    #[test]
    fn host_cancel_scope_is_dedicated_and_concurrent_safe() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        SocketScope::Normal.reset_stop();
        SocketScope::Offline.reset_stop();
        SocketScope::Host.reset_stop();
        *SocketScope::Host.lock() = None;

        cancel_host_invitation();
        assert!(SocketScope::Host.is_stopped());
        assert!(!SocketScope::Normal.is_stopped());
        assert!(!SocketScope::Offline.is_stopped());
        assert!(SocketScope::Host.lock().is_none());

        let threads: Vec<_> = (0..4)
            .map(|_| thread::spawn(cancel_host_invitation))
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        SocketScope::Host.reset_stop();
        assert!(!SocketScope::Host.is_stopped());

        stop_receiver();
        stop_offline();
        assert!(!SocketScope::Host.is_stopped());
        SocketScope::Normal.reset_stop();
        SocketScope::Offline.reset_stop();
        SocketScope::Host.reset_stop();
    }

    #[test]
    fn host_route_probe_requires_exact_local_ipv4() {
        let local = Ipv4Addr::new(192, 168, 43, 1);
        assert!(route_probe_matches(
            Some(IpAddr::V4(local)),
            local
        ));
        assert!(!route_probe_matches(
            Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2))),
            local
        ));
        assert!(!route_probe_matches(None, local));
        assert!(!route_probe_matches(
            Some(IpAddr::V6("::1".parse().unwrap())),
            local
        ));
        assert_eq!(HOST_ROUTE_UNAVAILABLE, "local network route unavailable");
    }

    #[test]
    fn host_route_probe_accepts_matching_loopback_test_route_without_sending() {
        // UDP connect only asks the OS for a route; it sends no packet.
        let peer = SocketAddr::from(([127, 0, 0, 1], 9));
        assert!(host_route_selects_local(peer, Ipv4Addr::LOCALHOST));
        assert!(!host_route_selects_local(
            peer,
            Ipv4Addr::new(192, 168, 43, 1)
        ));
    }

    #[test]
    fn host_invitation_reservation_rejects_concurrent_start_and_cancel_does_not_block() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        SocketScope::Normal.reset_stop();
        SocketScope::Offline.reset_stop();
        SocketScope::Host.reset_stop();
        *SocketScope::Host.lock() = None;

        // Simulate the active host holding the reservation before reset_stop.
        let reservation = try_reserve_host_invitation().expect("first host reservation");
        SocketScope::Host.reset_stop();

        // A concurrent start must fail fast with the fixed busy error.
        let busy = try_reserve_host_invitation()
            .err()
            .expect("concurrent host start must be rejected");
        assert_eq!(busy.0, "pairing busy");

        // Cancellation never waits on the host reservation and stays in the
        // dedicated host scope.
        let started = Instant::now();
        thread::spawn(cancel_host_invitation).join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(SocketScope::Host.is_stopped());
        assert!(!SocketScope::Normal.is_stopped());
        assert!(!SocketScope::Offline.is_stopped());

        // The old host still owns the reservation; a restart cannot revive it.
        assert!(try_reserve_host_invitation().is_err());
        assert!(SocketScope::Host.is_stopped());

        // Only after the old host finishes may a new host reserve and reset.
        drop(reservation);
        let next = try_reserve_host_invitation().expect("reservation after previous host ended");
        SocketScope::Host.reset_stop();
        assert!(!SocketScope::Host.is_stopped());
        assert!(try_reserve_host_invitation().is_err());
        drop(next);
        SocketScope::Host.reset_stop();
    }

    #[test]
    fn direct_two_file_flag_is_thread_local_and_single_use() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = take_direct_two_files_flag();
        assert!(!take_direct_two_files_flag());

        DIRECT_TWO_FILES.with(|flag| flag.set(true));
        let other = thread::spawn(take_direct_two_files_flag).join().unwrap();
        assert!(!other, "another worker thread must not see this thread's opt-in");
        assert!(take_direct_two_files_flag());
        assert!(!take_direct_two_files_flag()); // consumed exactly once

        let other = thread::spawn(|| {
            DIRECT_TWO_FILES.with(|flag| flag.set(true));
            take_direct_two_files_flag()
        })
        .join()
        .unwrap();
        assert!(other);
        assert!(!take_direct_two_files_flag());
    }

    #[test]
    fn direct_two_file_opt_in_requires_pinned_single_sender_consent() {
        let pin = "ab".repeat(32);
        assert!(!validate_direct_two_file_opt_in(false, false, "").unwrap());
        assert!(!validate_direct_two_file_opt_in(false, true, &pin).unwrap());
        assert!(validate_direct_two_file_opt_in(true, true, &pin).unwrap());
        assert!(validate_direct_two_file_opt_in(true, false, &pin).is_err());
        assert!(validate_direct_two_file_opt_in(true, true, "").is_err());
        assert!(validate_direct_two_file_opt_in(
            true,
            true,
            &format!("{pin},{pin}")
        )
        .is_err());
    }

    #[test]
    fn two_file_completion_requires_one_complete_saved_file_and_safe_log() {
        let file = |name: &str, size: u64, skipped: bool| ftx_core::FileOutcome {
            path: name.into(),
            committed_path: name.into(),
            size,
            sha256: [0x11; 32],
            skipped,
        };
        let outcome = |files: Vec<ftx_core::FileOutcome>, committed_bytes: u64| TransferOutcome {
            transfer_id: [0x22; 16],
            files,
            committed_bytes,
        };
        assert!(one_saved_file_complete(&outcome(vec![file("a.bin", 3, false)], 3)));
        assert!(!one_saved_file_complete(&outcome(vec![file("a.bin", 3, true)], 3)));
        assert!(!one_saved_file_complete(&outcome(vec![file("a.bin", 0, false)], 0)));
        assert!(!one_saved_file_complete(&outcome(vec![file("a.bin", 3, false)], 2)));
        assert!(!one_saved_file_complete(&outcome(
            vec![file("a.bin", 3, false), file("b.bin", 3, false)],
            6
        )));
        assert!(!one_saved_file_complete(&outcome(vec![], 0)));

        let first = format!("{}.fsreceipt", "11".repeat(32));
        let second = format!("{}.fsreceipt", "22".repeat(32));
        let line = format_reuse_log(&first, &second, 123, 456, false);
        assert_eq!(
            line,
            format!("direct_reuse=1 partial=0 first_proof={first} second_proof={second} first_ms=123 second_ms=456")
        );
        assert!(!line.contains('/') && !line.contains('\\'));
        assert!(format_reuse_log(&first, "none", 1, 0, true).contains("partial=1"));
    }

    fn run_two_file_transfer(approve_second: bool) -> (Result<String, String>, usize, usize, PathBuf, PathBuf) {
        let root = test_temp_dir(if approve_second { "two-file-ok" } else { "two-file-partial" });
        let receiver_dir = root.join("receiver-id");
        let sender_dir = root.join("sender-id");
        std::fs::create_dir_all(&receiver_dir).unwrap();
        std::fs::create_dir_all(&sender_dir).unwrap();
        let receiver_identity = Identity::load_or_generate(&receiver_dir).unwrap();
        let sender_identity = Identity::load_or_generate(&sender_dir).unwrap();
        let sender_pin = sender_identity.fingerprint();
        let receiver_pin = receiver_identity.fingerprint();
        let out_dir = root.join("out");
        let first_path = root.join("first.bin");
        let second_path = root.join("second.bin");
        std::fs::write(&first_path, b"first direct file payload").unwrap();
        std::fs::write(&second_path, b"second direct file payload").unwrap();
        let receiver_journal_path = root.join("receiver.journal");
        let sender_journal_path = root.join("sender.journal");
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let out_dir_arg = out_dir.to_string_lossy().into_owned();
        let receiver_dir_arg = receiver_dir.to_string_lossy().into_owned();
        let first_path_client = first_path.clone();
        let second_path_client = second_path.clone();
        let sender_dir_arg = sender_dir.to_string_lossy().into_owned();

        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let (mut tls, peer) =
                ftx_transport::receipt::accept(tcp, &receiver_identity, vec![sender_pin]).unwrap();
            assert_eq!(peer, sender_pin);
            let journal = Journal::open(&receiver_journal_path).unwrap();
            let calls = Rc::new(std::cell::RefCell::new(0usize));
            let calls_for_consent = Rc::clone(&calls);
            let approval: OfferApproval = Rc::new(move |_name, count, bytes| {
                assert_eq!(count, 1);
                assert!(bytes > 0);
                let mut value = calls_for_consent.borrow_mut();
                *value += 1;
                *value == 1 || approve_second
            });
            let reset_calls = Rc::new(std::cell::RefCell::new(0usize));
            let reset_for_callback = Rc::clone(&reset_calls);
            let on_first = move |proof: &str| {
                assert!(proof.ends_with(".fsreceipt"));
                *reset_for_callback.borrow_mut() += 1;
                true
            };
            let result = receive_two_files_after_accept(
                &mut tls,
                &out_dir_arg,
                &receiver_dir_arg,
                &receiver_identity,
                &journal,
                &ReceiveConfig::default(),
                peer,
                approval,
                &on_first,
                None,
            )
            .map_err(|error| error.0);
            let call_count = *calls.borrow();
            let reset_count = *reset_calls.borrow();
            let response = (
                result,
                call_count,
                reset_count,
                out_dir_arg,
                receiver_dir_arg,
            );
            response
        });
        let client = thread::spawn(move || {
            let tcp = TcpStream::connect(address).unwrap();
            let mut tls = ftx_transport::receipt::connect(tcp, &sender_identity, receiver_pin).unwrap();
            let journal = Journal::open(&sender_journal_path).unwrap();
            let paths = [first_path_client, second_path_client];
            let mut sent = 0usize;
            let mut second_error = String::new();
            for (index, path) in paths.iter().enumerate() {
                let mut config = SendConfig::default();
                config.rolling_ack = true;
                let outcome = match ftx_core::send_files_with_journal(
                    &mut tls,
                    std::slice::from_ref(path),
                    &config,
                    &journal,
                ) {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        assert_eq!(index, 1, "first send must succeed: {error}");
                        second_error = error.to_string();
                        break;
                    }
                };
                let proof = ftx_transport::receipt::finish(
                    &mut tls,
                    &sender_identity,
                    &outcome,
                    Path::new(&sender_dir_arg),
                )
                .unwrap();
                assert!(proof.is_some());
                sent += 1;
                if index == 0 {
                    // The sender, like the receiver, restores a bounded wait
                    // after receipt::finish set its 8 s socket timeouts.
                    tls.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
                    tls.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
                }
            }
            (sent, second_error)
        });
        let (result, calls, resets, out, receiver_dir_out) = server.join().unwrap();
        let (sent, _second_error) = client.join().unwrap();
        if approve_second {
            assert_eq!(sent, 2);
        } else {
            assert_eq!(sent, 1);
        }
        (result, calls, resets, PathBuf::from(out), PathBuf::from(receiver_dir_out))
    }

    #[test]
    fn two_files_reuse_one_pinned_stream_journal_and_require_both_receipts() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (result, calls, resets, out_dir, receiver_dir) = run_two_file_transfer(true);
        let root = out_dir.parent().unwrap().to_path_buf();
        let output = result.expect("both files must complete");
        assert!(output.starts_with("OK\n"), "unexpected output: {output}");
        assert!(output.contains("second.bin"), "second verified UI result: {output}");
        assert!(!output.contains("first.bin"), "first is not repeated in second UI: {output}");
        assert_eq!(calls, 2, "two independent approvals");
        assert_eq!(resets, 1, "one reset between files");
        assert_eq!(
            std::fs::read(out_dir.join("first.bin")).unwrap(),
            b"first direct file payload"
        );
        assert_eq!(
            std::fs::read(out_dir.join("second.bin")).unwrap(),
            b"second direct file payload"
        );
        let receiver_pin = Identity::load_or_generate(&receiver_dir).unwrap().fingerprint();
        let sender_pin = Identity::load_or_generate(&root.join("sender-id"))
            .unwrap()
            .fingerprint();
        let proofs: Vec<_> = std::fs::read_dir(receiver_dir.join("receipts"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(proofs.len(), 2, "each file has its own signed receipt");
        for path in &proofs {
            let report = ftx_transport::receipt::verify(path, sender_pin, receiver_pin)
                .expect("receipt must verify with both device pins");
            assert!(report.contains("first.bin") || report.contains("second.bin"));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn second_file_decline_or_failure_reports_explicit_partial_completion() {
        let _serial = RECEIVER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (result, calls, resets, out_dir, receiver_dir) = run_two_file_transfer(false);
        let error = result.expect_err("declined second file must fail closed");
        assert!(error.starts_with("Partial completion:"), "explicit partial: {error}");
        assert!(error.contains("first file was saved"), "first saved stated: {error}");
        assert_eq!(calls, 2, "second offer still required its own approval");
        assert_eq!(resets, 1);
        assert!(out_dir.join("first.bin").is_file(), "first file stays saved");
        assert!(!out_dir.join("second.bin").exists(), "declined second file not saved");
        let proofs = std::fs::read_dir(receiver_dir.join("receipts")).unwrap().count();
        assert_eq!(proofs, 1, "first receipt remains valid");
        let _ = std::fs::remove_dir_all(out_dir.parent().unwrap());
    }
}
