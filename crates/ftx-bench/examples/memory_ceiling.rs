//! M0 N1/N2 Windows loopback memory-only transport ceiling baseline.
//!
//! N1 measures raw TCP over IPv4 loopback. N2 runs the same memory path through
//! the production `ftx-transport` connect/accept functions: TLS 1.3 mutual
//! authentication with SPKI SHA-256 fingerprint pins and ALPN `ftx/1`.
//!
//! Methodology:
//! - No payload touches the filesystem. Each endpoint owns separate reusable
//!   buffers allocated once before warmup; their size never depends on transfer
//!   length. The sender holds one buffer, the receiver holds a receive buffer and
//!   an independently generated expected buffer.
//! - Before any timing, the reusable sender and expected buffers are pre-filled
//!   with a deterministic pseudorandom BLAKE3 XOF base block. Before each chunk,
//!   sender and receiver independently write the same 32-byte keyed tweak at
//!   the chunk start (or the whole chunk when it is shorter). Every chunk is
//!   therefore distinct, while bulk payload generation is outside the timed
//!   transport path. N1 and N2 apply no compression.
//! - N1 and N2 runs are matched in payload length and per-repeat seed. When both
//!   are selected, their order alternates between N2-first and N1-first repeats.
//! - N2 credentials are freshly generated in memory for this invocation only.
//!   No identity file is read or written and no non-loopback address is used.
//! - Setup (bind, TCP connect/accept, TLS handshake and mutual pin checks,
//!   socket options, thread start, and both endpoints ready) is timed separately.
//! - Transfer time starts when the sender begins sending and ends at the
//!   receiver's monotonic completion instant, only after every received chunk
//!   has been byte-compared against the expected bytes (pre-filled base plus the
//!   same independently applied per-chunk tweak).
//!   The sender still waits for and validates the receiver's completion ACK;
//!   the later ACK receipt time is recorded separately.
//! - Warmup trials execute the complete path and exact-delivery check but are
//!   excluded from the summary. Measured trials and summary are emitted as JSON
//!   Lines on stdout (or `--output`).
//!
//! Examples:
//!   cargo run --release -p ftx-bench --example memory_ceiling -- --variant both --bytes 67108864 --repeats 3 --warmup 1
//!   cargo run --release -p ftx-bench --example memory_ceiling -- --variant n2 --bytes 1048576 --buffer-bytes 262144 --repeats 2 --warmup 1 --output n2.jsonl

use std::cmp;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, ValueEnum};
use ftx_transport::{Identity, TlsStream};
use socket2::{Domain, Protocol, Socket, Type};

const SCHEMA_VERSION: u64 = 1;
const LOOPBACK_IP: [u8; 4] = [127, 0, 0, 1];
const ACK_LEN: usize = 25;
const TWEAK_PREFIX_BYTES: usize = 32;
const ACK_OK: u8 = 0;
const ACK_MISMATCH: u8 = 1;
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(120);
const SETUP_CHANNEL_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_BUFFER_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_REPEATS: u32 = 3;
const DEFAULT_WARMUP: u32 = 1;
const DEFAULT_SEED: u64 = 0x4D30_4E31_4E32_0001;
const UNKNOWN_RESOURCES_JSON: &str =
    r#"{"cpu_ns":null,"rss_bytes":null,"socket_bytes":null,"thermal":null}"#;

#[derive(Debug, Parser)]
#[command(
    name = "memory_ceiling",
    version,
    about = "M0 N1/N2 memory-only Windows loopback TCP and pinned mutual-TLS baseline"
)]
struct Cli {
    /// Variant to run: n1 (raw TCP), n2 (pinned mutual TLS), or both.
    #[arg(long, value_enum, default_value_t = VariantArg::Both)]
    variant: VariantArg,

    /// Payload bytes transferred and verified in every trial.
    #[arg(
        long = "bytes",
        value_name = "BYTES",
        value_parser = parse_positive_u64,
        default_value_t = DEFAULT_PAYLOAD_BYTES
    )]
    payload_bytes: u64,

    /// Reusable per-buffer bytes (sender has one, receiver has two).
    #[arg(
        long = "buffer-bytes",
        value_name = "BYTES",
        value_parser = parse_buffer_bytes,
        default_value_t = DEFAULT_BUFFER_BYTES
    )]
    buffer_bytes: usize,

    /// Measured repetitions per selected variant.
    #[arg(
        long,
        value_name = "COUNT",
        value_parser = clap::value_parser!(u32).range(1..),
        default_value_t = DEFAULT_REPEATS
    )]
    repeats: u32,

    /// Warmup trials per selected variant, run before all measured trials and excluded from summaries.
    #[arg(long, value_name = "COUNT", default_value_t = DEFAULT_WARMUP)]
    warmup: u32,

    /// Base workload seed (decimal, or 0x-prefixed hexadecimal).
    #[arg(long, value_name = "SEED", value_parser = parse_seed_arg, default_value_t = DEFAULT_SEED)]
    seed: u64,

    /// Write JSON Lines to this file instead of stdout.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum VariantArg {
    N1,
    N2,
    Both,
}

impl VariantArg {
    fn id(self) -> &'static str {
        match self {
            Self::N1 => "n1",
            Self::N2 => "n2",
            Self::Both => "both",
        }
    }

    fn variants(self) -> Vec<Variant> {
        match self {
            Self::N1 => vec![Variant::N1],
            Self::N2 => vec![Variant::N2],
            Self::Both => vec![Variant::N1, Variant::N2],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    N1,
    N2,
}

impl Variant {
    fn id(self) -> &'static str {
        match self {
            Self::N1 => "n1",
            Self::N2 => "n2",
        }
    }

    fn workload_id(self) -> &'static str {
        match self {
            Self::N1 => "m0-n1-raw-tcp-loopback-memory",
            Self::N2 => "m0-n2-pinned-mutual-tls-loopback-memory",
        }
    }

    fn transport(self) -> &'static str {
        match self {
            Self::N1 => "raw-tcp",
            Self::N2 => "ftx-transport-tls13-mutual-pinned",
        }
    }

    fn authentication(self) -> &'static str {
        match self {
            Self::N1 => "none",
            Self::N2 => "mutual-tls-1.3-spki-sha256-pin",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Warmup,
    Measured,
}

impl Phase {
    fn id(self) -> &'static str {
        match self {
            Self::Warmup => "warmup",
            Self::Measured => "measured",
        }
    }
}

struct TlsMaterial {
    client: Identity,
    server: Identity,
    client_pin: [u8; 32],
    server_pin: [u8; 32],
    client_pin_hex: String,
    server_pin_hex: String,
}

impl TlsMaterial {
    /// Generate disposable identities in memory. Nothing is loaded from or persisted to disk.
    fn generate() -> Result<Self> {
        let client = Identity::generate().map_err(|error| {
            anyhow!("generating ephemeral in-memory TLS client identity: {error}")
        })?;
        let server = Identity::generate().map_err(|error| {
            anyhow!("generating ephemeral in-memory TLS server identity: {error}")
        })?;
        let client_pin = client.fingerprint();
        let server_pin = server.fingerprint();
        let client_pin_hex = client.fingerprint_hex();
        let server_pin_hex = server.fingerprint_hex();
        Ok(Self {
            client,
            server,
            client_pin,
            server_pin,
            client_pin_hex,
            server_pin_hex,
        })
    }
}

struct BenchBuffers {
    send: Vec<u8>,
    recv: Vec<u8>,
    expected: Vec<u8>,
}

impl BenchBuffers {
    /// Allocate and pre-fill the reusable buffers before warmup or measurement.
    fn new(buffer_bytes: usize, base_seed: u64) -> Self {
        let mut send = vec![0u8; buffer_bytes];
        fill_base_block(&base_payload_key(base_seed), &mut send);
        let expected = send.clone();
        Self {
            send,
            recv: vec![0u8; buffer_bytes],
            expected,
        }
    }
}

struct TrialSpec {
    trial_id: String,
    variant: Variant,
    phase: Phase,
    index: u32,
    seed: u64,
    payload_bytes: u64,
    buffer_bytes: usize,
}

impl TrialSpec {
    fn new(
        run_id: &str,
        variant: Variant,
        phase: Phase,
        index: u32,
        seed: u64,
        payload_bytes: u64,
        buffer_bytes: usize,
    ) -> Self {
        let trial_id = format!("{run_id}:{}:{}:{index:04}", variant.id(), phase.id());
        Self {
            trial_id,
            variant,
            phase,
            index,
            seed,
            payload_bytes,
            buffer_bytes,
        }
    }
}

struct TrialMeasurement {
    variant: Variant,
    setup_ns: u64,
    transfer_ns: u64,
    sender_write_ns: u64,
    receiver_span_ns: u64,
    completion_ack_ns: u64,
}

struct TrialRun {
    setup_ns: u64,
    transfer_start: Instant,
    sender_write_done_at: Instant,
    sender_ack_at: Instant,
    receiver: ReceiverOutcome,
    route_evidence: String,
}

struct SenderOutcome {
    write_done_at: Instant,
    ack_received_at: Instant,
    ack_received: u64,
    ack_verified: u64,
}

struct ReceiverOutcome {
    started_at: Instant,
    verified_at: Instant,
    received_bytes: u64,
    verified_bytes: u64,
}

struct ReceiverReturn {
    outcome: Result<ReceiverOutcome>,
    recv_buf: Vec<u8>,
    expected_buf: Vec<u8>,
}

struct ReceiverJob {
    variant: Variant,
    listener: TcpListener,
    barrier: Arc<Barrier>,
    ready_tx: mpsc::Sender<std::result::Result<Instant, String>>,
    tls_server: Option<(Identity, [u8; 32])>,
    payload_key: [u8; 32],
    payload_bytes: u64,
    recv_buf: Vec<u8>,
    expected_buf: Vec<u8>,
}

#[derive(Clone, Copy)]
struct Clock {
    epoch: Instant,
}

impl Clock {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn ns(&self, at: Instant) -> u64 {
        duration_ns(at.saturating_duration_since(self.epoch))
    }
}

struct EventLog {
    writer: BufWriter<Box<dyn Write>>,
}

impl EventLog {
    fn open(path: Option<&PathBuf>) -> Result<Self> {
        let writer: Box<dyn Write> = match path {
            Some(path) => Box::new(
                File::create(path)
                    .with_context(|| format!("creating JSONL output {}", path.display()))?,
            ),
            None => Box::new(io::stdout()),
        };
        Ok(Self {
            writer: BufWriter::new(writer),
        })
    }

    fn emit(&mut self, line: String) -> Result<()> {
        self.writer
            .write_all(line.as_bytes())
            .context("writing JSONL event")?;
        self.writer.flush().context("flushing JSONL event")?;
        Ok(())
    }
}

struct JsonLine {
    buffer: String,
}

impl JsonLine {
    fn new() -> Self {
        let mut buffer = String::with_capacity(768);
        buffer.push('{');
        Self { buffer }
    }

    fn begin_field(&mut self, key: &str) {
        if self.buffer.len() > 1 {
            self.buffer.push(',');
        }
        self.buffer.push('"');
        self.buffer.push_str(&json_escape(key));
        self.buffer.push_str("\":");
    }

    fn string(&mut self, key: &str, value: &str) -> &mut Self {
        self.begin_field(key);
        self.buffer.push('"');
        self.buffer.push_str(&json_escape(value));
        self.buffer.push('"');
        self
    }

    fn opt_string(&mut self, key: &str, value: Option<&str>) -> &mut Self {
        match value {
            Some(value) => self.string(key, value),
            None => self.null(key),
        }
    }

    fn u64(&mut self, key: &str, value: u64) -> &mut Self {
        self.begin_field(key);
        self.buffer.push_str(&value.to_string());
        self
    }

    fn bool(&mut self, key: &str, value: bool) -> &mut Self {
        self.begin_field(key);
        self.buffer.push_str(if value { "true" } else { "false" });
        self
    }

    fn raw(&mut self, key: &str, raw_json: &str) -> &mut Self {
        self.begin_field(key);
        self.buffer.push_str(raw_json);
        self
    }

    fn null(&mut self, key: &str) -> &mut Self {
        self.begin_field(key);
        self.buffer.push_str("null");
        self
    }

    fn finish(mut self) -> String {
        self.buffer.push_str("}\n");
        self.buffer
    }
}

struct EventMeta<'a> {
    stage: &'a str,
    result: &'a str,
    reason_code: &'a str,
    bytes_sent: u64,
    bytes_received: u64,
    bytes_verified: u64,
    route_evidence: Option<&'a str>,
}

enum Conn {
    Tcp(TcpStream),
    Tls(TlsStream),
}

impl Read for Conn {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buffer),
            Self::Tls(stream) => stream.read(buffer),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buffer),
            Self::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct AckFrame {
    status: u8,
    received: u64,
    verified: u64,
    detail: u64,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let clock = Clock::new();
    let mut log = EventLog::open(cli.output.as_ref())?;
    let run_id = format!(
        "memory-ceiling-pid{}-seed{:016x}",
        std::process::id(),
        cli.seed
    );
    let variants = cli.variant.variants();

    let identity_started = Instant::now();
    let tls = if variants.contains(&Variant::N2) {
        Some(TlsMaterial::generate()?)
    } else {
        None
    };
    let identity_generation_ns = duration_ns(identity_started.elapsed());

    log.emit(config_line(
        &clock,
        clock.now(),
        &run_id,
        &cli,
        &variants,
        identity_generation_ns,
        tls.as_ref(),
    ))?;

    // All three buffers are allocated once and reused across every warmup and measured trial.
    let mut buffers = BenchBuffers::new(cli.buffer_bytes, cli.seed);
    let mut measured: Vec<TrialMeasurement> = Vec::new();

    for warmup_index in 0..cli.warmup {
        let seed = derive_trial_seed(cli.seed, Phase::Warmup, warmup_index);
        for &variant in &variants {
            let spec = TrialSpec::new(
                &run_id,
                variant,
                Phase::Warmup,
                warmup_index,
                seed,
                cli.payload_bytes,
                cli.buffer_bytes,
            );
            let _ = run_trial(&clock, &mut log, &run_id, &spec, tls.as_ref(), &mut buffers)?;
        }
    }

    for repeat in 0..cli.repeats {
        let seed = derive_trial_seed(cli.seed, Phase::Measured, repeat);
        let mut order = variants.clone();
        if order.len() == 2 && repeat % 2 == 1 {
            order.reverse();
        }
        for variant in order {
            let spec = TrialSpec::new(
                &run_id,
                variant,
                Phase::Measured,
                repeat,
                seed,
                cli.payload_bytes,
                cli.buffer_bytes,
            );
            let measurement =
                run_trial(&clock, &mut log, &run_id, &spec, tls.as_ref(), &mut buffers)?;
            measured.push(measurement);
        }
    }

    for &variant in &variants {
        let samples: Vec<&TrialMeasurement> = measured
            .iter()
            .filter(|measurement| measurement.variant == variant)
            .collect();
        log.emit(summary_line(
            &clock,
            clock.now(),
            &run_id,
            &cli,
            variant,
            &samples,
        ))?;
    }
    Ok(())
}

fn run_trial(
    clock: &Clock,
    log: &mut EventLog,
    run_id: &str,
    spec: &TrialSpec,
    tls: Option<&TlsMaterial>,
    buffers: &mut BenchBuffers,
) -> Result<TrialMeasurement> {
    let trial_started_at = clock.now();
    let start_line = event_line(
        clock,
        trial_started_at,
        run_id,
        spec,
        EventMeta {
            stage: "trial_start",
            result: "pending",
            reason_code: "in_progress",
            bytes_sent: 0,
            bytes_received: 0,
            bytes_verified: 0,
            route_evidence: Some("planned:127.0.0.1 IPv4 loopback only"),
        },
    );
    log.emit(start_line.finish())?;

    // Start setup timing after the trial_start record, so JSONL I/O is not charged to setup.
    let setup_start = clock.now();
    match run_trial_inner(clock, log, run_id, spec, tls, buffers, setup_start) {
        Ok(run) => {
            let result = finish_trial(clock, log, run_id, spec, &run);
            if let Err(error) = &result {
                emit_trial_failed(clock, log, run_id, spec, error);
            }
            result
        }
        Err(error) => {
            emit_trial_failed(clock, log, run_id, spec, &error);
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_trial_inner(
    clock: &Clock,
    log: &mut EventLog,
    run_id: &str,
    spec: &TrialSpec,
    tls: Option<&TlsMaterial>,
    buffers: &mut BenchBuffers,
    setup_start: Instant,
) -> Result<TrialRun> {
    let mut send_buf = std::mem::take(&mut buffers.send);
    let recv_buf = std::mem::take(&mut buffers.recv);
    let expected_buf = std::mem::take(&mut buffers.expected);
    let payload_key = payload_key(spec.seed);

    let listener = TcpListener::bind(SocketAddr::from((LOOPBACK_IP, 0)))
        .context("binding IPv4 loopback listener 127.0.0.1:0")?;
    let server_addr = listener.local_addr().context("reading listener address")?;
    if !server_addr.ip().is_loopback() {
        bail!("refusing non-loopback listener address {server_addr}");
    }

    let tcp = connect_loopback(server_addr)?;
    let client_local = tcp.local_addr().context("reading sender local address")?;
    let client_peer = tcp.peer_addr().context("reading sender peer address")?;
    if !client_local.ip().is_loopback() || !client_peer.ip().is_loopback() {
        bail!("loopback baseline refused non-loopback socket {client_local} -> {client_peer}");
    }
    let route_evidence = format!(
        "ipv4-loopback;listener={server_addr};sender_local={client_local};sender_peer={client_peer};transport={}",
        spec.variant.transport()
    );

    let (ready_tx, ready_rx) = mpsc::channel::<std::result::Result<Instant, String>>();
    let start_barrier = Arc::new(Barrier::new(2));
    let receiver_job = ReceiverJob {
        variant: spec.variant,
        listener,
        barrier: Arc::clone(&start_barrier),
        ready_tx,
        tls_server: match (spec.variant, tls) {
            (Variant::N2, Some(material)) => Some((material.server.clone(), material.client_pin)),
            _ => None,
        },
        payload_key,
        payload_bytes: spec.payload_bytes,
        recv_buf,
        expected_buf,
    };
    let receiver_handle = thread::spawn(move || receiver_worker(receiver_job));

    // The receiver thread is already accepting, so the sender handshake can run
    // concurrently for both raw TCP and the blocking pinned TLS connect.
    let sender_conn = match spec.variant {
        Variant::N1 => Conn::Tcp(tcp),
        Variant::N2 => {
            let material =
                tls.ok_or_else(|| anyhow!("N2 trial requires in-memory TLS material"))?;
            let stream = ftx_transport::connect(tcp, material.client.clone(), material.server_pin)
                .context("pinned mutual TLS connect (sender)")?;
            Conn::Tls(stream)
        }
    };
    let sender_setup_done_at = Instant::now();
    let receiver_setup_done_at = wait_receiver_setup(&ready_rx)?;
    let setup_end = cmp::max(sender_setup_done_at, receiver_setup_done_at);

    let result = run_connected_trial(
        clock,
        log,
        run_id,
        spec,
        &route_evidence,
        setup_start,
        setup_end,
        sender_conn,
        &mut send_buf,
        &payload_key,
        start_barrier,
        receiver_handle,
        buffers,
    );
    // Reuse the sender allocation in the next trial even if this trial failed.
    buffers.send = send_buf;
    result
}

fn wait_receiver_setup(
    ready_rx: &mpsc::Receiver<std::result::Result<Instant, String>>,
) -> Result<Instant> {
    match ready_rx.recv_timeout(SETUP_CHANNEL_TIMEOUT) {
        Ok(Ok(done_at)) => Ok(done_at),
        Ok(Err(message)) => bail!("receiver setup failed: {message}"),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            bail!("timed out after {SETUP_CHANNEL_TIMEOUT:?} waiting for receiver setup")
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            bail!("receiver setup channel closed before the receiver was ready")
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_connected_trial(
    clock: &Clock,
    log: &mut EventLog,
    run_id: &str,
    spec: &TrialSpec,
    route_evidence: &str,
    setup_start: Instant,
    setup_end: Instant,
    mut sender_conn: Conn,
    send_buf: &mut [u8],
    payload_key: &[u8; 32],
    start_barrier: Arc<Barrier>,
    receiver_handle: thread::JoinHandle<ReceiverReturn>,
    buffers: &mut BenchBuffers,
) -> Result<TrialRun> {
    let setup_ns = duration_ns(setup_end.saturating_duration_since(setup_start));
    let mut setup_line = event_line(
        clock,
        setup_end,
        run_id,
        spec,
        EventMeta {
            stage: "setup_complete",
            result: "pending",
            reason_code: "setup_complete",
            bytes_sent: 0,
            bytes_received: 0,
            bytes_verified: 0,
            route_evidence: Some(route_evidence),
        },
    );
    setup_line
        .u64("elapsed_ns", setup_ns)
        .u64("setup_ns", setup_ns);
    log.emit(setup_line.finish())?;

    // Release both endpoints only after setup has been timed and recorded.
    start_barrier.wait();
    let transfer_event_at = clock.now();
    let mut start_line = event_line(
        clock,
        transfer_event_at,
        run_id,
        spec,
        EventMeta {
            stage: "transfer_start",
            result: "pending",
            reason_code: "transfer_started",
            bytes_sent: 0,
            bytes_received: 0,
            bytes_verified: 0,
            route_evidence: Some(route_evidence),
        },
    );
    start_line.u64("setup_ns", setup_ns);
    log.emit(start_line.finish())?;

    let transfer_start = Instant::now();
    let sender_result =
        sender_transfer(&mut sender_conn, payload_key, spec.payload_bytes, send_buf);
    let sender_ack_at = sender_result
        .as_ref()
        .map(|outcome| outcome.ack_received_at)
        .unwrap_or_else(|_| Instant::now());
    // Closing the sender socket unblocks any receiver still waiting for input after
    // a sender-side failure, including one in the middle of a TLS read.
    drop(sender_conn);
    let receiver_return = receiver_handle
        .join()
        .map_err(|_| anyhow!("receiver worker thread panicked"))?;
    // Return the reusable receiver buffers even when verification failed.
    buffers.recv = receiver_return.recv_buf;
    buffers.expected = receiver_return.expected_buf;

    let receiver_outcome = match receiver_return.outcome {
        Ok(outcome) => outcome,
        Err(error) => return Err(error.context("receiver failed")),
    };
    let sender_outcome = match sender_result {
        Ok(outcome) => outcome,
        Err(error) => return Err(error.context("sender failed")),
    };
    if receiver_outcome.received_bytes != spec.payload_bytes
        || receiver_outcome.verified_bytes != spec.payload_bytes
    {
        bail!(
            "receiver byte counters disagree with payload: received {} verified {} expected {}",
            receiver_outcome.received_bytes,
            receiver_outcome.verified_bytes,
            spec.payload_bytes
        );
    }
    if sender_outcome.ack_received != spec.payload_bytes
        || sender_outcome.ack_verified != spec.payload_bytes
    {
        bail!(
            "receiver ACK counters disagree with payload: received {} verified {} expected {}",
            sender_outcome.ack_received,
            sender_outcome.ack_verified,
            spec.payload_bytes
        );
    }
    if sender_outcome.write_done_at < transfer_start
        || receiver_outcome.verified_at < transfer_start
        || sender_outcome.ack_received_at < receiver_outcome.verified_at
    {
        bail!("monotonic timing invariant violated");
    }

    Ok(TrialRun {
        setup_ns,
        transfer_start,
        sender_write_done_at: sender_outcome.write_done_at,
        sender_ack_at,
        receiver: receiver_outcome,
        route_evidence: route_evidence.to_owned(),
    })
}

fn finish_trial(
    clock: &Clock,
    log: &mut EventLog,
    run_id: &str,
    spec: &TrialSpec,
    run: &TrialRun,
) -> Result<TrialMeasurement> {
    if run.sender_ack_at < run.receiver.verified_at {
        bail!("completion ACK observed before receiver verification (monotonic clock invariant)");
    }
    let transfer_ns = duration_ns(
        run.receiver
            .verified_at
            .saturating_duration_since(run.transfer_start),
    );
    let sender_write_ns = duration_ns(
        run.sender_write_done_at
            .saturating_duration_since(run.transfer_start),
    );
    let receiver_span_ns = duration_ns(
        run.receiver
            .verified_at
            .saturating_duration_since(run.receiver.started_at),
    );
    let completion_ack_ns = duration_ns(
        run.sender_ack_at
            .saturating_duration_since(run.transfer_start),
    );

    let mut line = event_line(
        clock,
        run.sender_ack_at,
        run_id,
        spec,
        EventMeta {
            stage: "transfer_complete",
            result: "ok",
            reason_code: "exact_delivery_verified",
            bytes_sent: spec.payload_bytes,
            bytes_received: run.receiver.received_bytes,
            bytes_verified: run.receiver.verified_bytes,
            route_evidence: Some(&run.route_evidence),
        },
    );
    line.u64("elapsed_ns", transfer_ns)
        .u64("transfer_ns", transfer_ns)
        .u64("setup_ns", run.setup_ns)
        .u64("sender_write_ns", sender_write_ns)
        .u64("receiver_span_ns", receiver_span_ns)
        .u64("completion_ack_ns", completion_ack_ns)
        .u64("receiver_verified_ns", clock.ns(run.receiver.verified_at))
        .u64("sender_ack_ns", clock.ns(run.sender_ack_at));
    log.emit(line.finish())?;

    Ok(TrialMeasurement {
        variant: spec.variant,
        setup_ns: run.setup_ns,
        transfer_ns,
        sender_write_ns,
        receiver_span_ns,
        completion_ack_ns,
    })
}

fn emit_trial_failed(
    clock: &Clock,
    log: &mut EventLog,
    run_id: &str,
    spec: &TrialSpec,
    error: &anyhow::Error,
) {
    let mut line = event_line(
        clock,
        clock.now(),
        run_id,
        spec,
        EventMeta {
            stage: "trial_failed",
            result: "failed",
            reason_code: "trial_failed",
            bytes_sent: 0,
            bytes_received: 0,
            bytes_verified: 0,
            route_evidence: None,
        },
    );
    line.string("error", &format!("{error:#}"));
    let _ = log.emit(line.finish());
}

fn receiver_worker(job: ReceiverJob) -> ReceiverReturn {
    let ReceiverJob {
        variant,
        listener,
        barrier,
        ready_tx,
        tls_server,
        payload_key,
        payload_bytes,
        mut recv_buf,
        mut expected_buf,
    } = job;

    let setup = (|| -> Result<(Conn, Instant)> {
        let (tcp, peer_addr) = listener
            .accept()
            .context("accepting loopback connection on receiver")?;
        configure_tcp(&tcp)
            .with_context(|| format!("configuring accepted socket from {peer_addr}"))?;
        let local_addr = tcp.local_addr().context("reading accepted local address")?;
        if !peer_addr.ip().is_loopback() || !local_addr.ip().is_loopback() {
            bail!("receiver refused non-loopback connection {local_addr} <- {peer_addr}");
        }
        let connection = match variant {
            Variant::N1 => Conn::Tcp(tcp),
            Variant::N2 => {
                let (identity, expected_client_pin) = tls_server
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing in-memory server TLS identity"))?;
                let stream = ftx_transport::accept(tcp, identity.clone(), *expected_client_pin)
                    .context("pinned mutual TLS accept (receiver)")?;
                Conn::Tls(stream)
            }
        };
        Ok((connection, Instant::now()))
    })();

    let (mut connection, ready_at) = match setup {
        Ok(ready) => ready,
        Err(error) => {
            let _ = ready_tx.send(Err(format!("{error:#}")));
            return ReceiverReturn {
                outcome: Err(error),
                recv_buf,
                expected_buf,
            };
        }
    };
    if ready_tx.send(Ok(ready_at)).is_err() {
        return ReceiverReturn {
            outcome: Err(anyhow!("sender stopped before receiving setup readiness")),
            recv_buf,
            expected_buf,
        };
    }

    barrier.wait();
    let started_at = Instant::now();
    let mut verified = 0u64;
    let mut remaining = payload_bytes;

    while remaining > 0 {
        let want = remaining.min(recv_buf.len() as u64) as usize;
        if let Err(error) = connection.read_exact(&mut recv_buf[..want]) {
            return ReceiverReturn {
                outcome: Err(anyhow!(
                    "receiver read failed after {verified} bytes were received and verified: {error}"
                )),
                recv_buf,
                expected_buf,
            };
        }

        let received = verified + want as u64;
        tweak_chunk(&mut expected_buf[..want], &payload_key, verified);
        if let Some(index) = recv_buf[..want]
            .iter()
            .zip(expected_buf[..want].iter())
            .position(|(actual, expected)| actual != expected)
        {
            let mismatch_at = verified + index as u64;
            let actual = recv_buf[index];
            let expected = expected_buf[index];
            let _ = write_ack(
                &mut connection,
                ACK_MISMATCH,
                received,
                verified,
                mismatch_at,
            )
            .and_then(|_| connection.flush().context("flushing mismatch ACK"));
            return ReceiverReturn {
                outcome: Err(anyhow!(
                    "exact delivery check failed at byte {mismatch_at}: received 0x{actual:02x}, expected 0x{expected:02x}"
                )),
                recv_buf,
                expected_buf,
            };
        }

        verified = received;
        remaining -= want as u64;
    }

    let verified_at = Instant::now();
    if let Err(error) = write_ack(&mut connection, ACK_OK, verified, verified, 0).and_then(|_| {
        connection
            .flush()
            .context("flushing receiver completion ACK")
    }) {
        return ReceiverReturn {
            outcome: Err(error),
            recv_buf,
            expected_buf,
        };
    }

    ReceiverReturn {
        outcome: Ok(ReceiverOutcome {
            started_at,
            verified_at,
            received_bytes: verified,
            verified_bytes: verified,
        }),
        recv_buf,
        expected_buf,
    }
}

fn sender_transfer(
    conn: &mut Conn,
    payload_key: &[u8; 32],
    payload_bytes: u64,
    send_buf: &mut [u8],
) -> Result<SenderOutcome> {
    let mut sent = 0u64;
    let mut remaining = payload_bytes;
    while remaining > 0 {
        let want = remaining.min(send_buf.len() as u64) as usize;
        tweak_chunk(&mut send_buf[..want], payload_key, sent);
        conn.write_all(&send_buf[..want])
            .with_context(|| format!("sending payload chunk at byte {sent}"))?;
        sent += want as u64;
        remaining -= want as u64;
    }
    conn.flush().context("flushing sender payload")?;
    let write_done_at = Instant::now();

    let mut ack_bytes = [0u8; ACK_LEN];
    conn.read_exact(&mut ack_bytes)
        .context("waiting for receiver completion ACK")?;
    let ack_received_at = Instant::now();
    let ack = decode_ack(&ack_bytes);
    match ack.status {
        ACK_OK => {
            if ack.received != payload_bytes || ack.verified != payload_bytes {
                bail!(
                    "receiver ACK byte counts disagree with payload: received {} verified {} expected {payload_bytes}",
                    ack.received,
                    ack.verified
                );
            }
        }
        ACK_MISMATCH => bail!(
            "receiver rejected payload at byte {} (received {}, verified {})",
            ack.detail,
            ack.received,
            ack.verified
        ),
        other => bail!("receiver returned unknown ACK status {other}"),
    }

    Ok(SenderOutcome {
        write_done_at,
        ack_received_at,
        ack_received: ack.received,
        ack_verified: ack.verified,
    })
}

fn connect_loopback(server: SocketAddr) -> Result<TcpStream> {
    if !server.ip().is_loopback() {
        bail!("refusing non-loopback destination {server}");
    }
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
        .context("creating sender loopback TCP socket")?;
    let local = SocketAddr::from((LOOPBACK_IP, 0));
    socket
        .bind(&local.into())
        .with_context(|| format!("binding sender socket to loopback address {local}"))?;
    socket
        .connect(&server.into())
        .with_context(|| format!("connecting sender socket to loopback address {server}"))?;
    let stream: TcpStream = socket.into();
    configure_tcp(&stream).context("configuring sender loopback socket")?;
    Ok(stream)
}

fn configure_tcp(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;
    Ok(())
}

fn encode_ack(status: u8, received: u64, verified: u64, detail: u64) -> [u8; ACK_LEN] {
    let mut frame = [0u8; ACK_LEN];
    frame[0] = status;
    frame[1..9].copy_from_slice(&received.to_le_bytes());
    frame[9..17].copy_from_slice(&verified.to_le_bytes());
    frame[17..25].copy_from_slice(&detail.to_le_bytes());
    frame
}

fn decode_ack(frame: &[u8; ACK_LEN]) -> AckFrame {
    AckFrame {
        status: frame[0],
        received: u64::from_le_bytes(frame[1..9].try_into().expect("8-byte received field")),
        verified: u64::from_le_bytes(frame[9..17].try_into().expect("8-byte verified field")),
        detail: u64::from_le_bytes(frame[17..25].try_into().expect("8-byte detail field")),
    }
}

fn write_ack(conn: &mut Conn, status: u8, received: u64, verified: u64, detail: u64) -> Result<()> {
    let frame = encode_ack(status, received, verified, detail);
    conn.write_all(&frame).context("writing receiver ACK frame")
}

/// Key for the pseudorandom base block shared by the pre-filled reusable buffers.
fn base_payload_key(base_seed: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ftx-bench/memory-ceiling/base/v1");
    hasher.update(&base_seed.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Fill the reusable base block once, before warmup and measured timing.
fn fill_base_block(key: &[u8; 32], out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"base-block");
    let mut reader = hasher.finalize_xof();
    reader.fill(out);
}

/// Derive the per-trial key used by both endpoints for the per-chunk tweak.
fn payload_key(seed: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ftx-bench/memory-ceiling/payload/v1");
    hasher.update(&seed.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Write the unique prefix for one chunk. Both endpoints apply this independently:
/// the sender to the reusable send buffer, the receiver to the expected buffer.
fn tweak_chunk(chunk: &mut [u8], key: &[u8; 32], offset: u64) {
    let len = chunk.len().min(TWEAK_PREFIX_BYTES);
    if len == 0 {
        return;
    }
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"chunk-tweak-v1");
    hasher.update(&offset.to_le_bytes());
    let digest = hasher.finalize();
    chunk[..len].copy_from_slice(&digest.as_bytes()[..len]);
}

fn derive_trial_seed(base: u64, phase: Phase, index: u32) -> u64 {
    let domain = match phase {
        Phase::Warmup => 0x5741_524D_5550_0001u64,
        Phase::Measured => 0x4D45_4153_5552_0001u64,
    };
    splitmix64(base ^ domain ^ (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn event_line(
    clock: &Clock,
    at: Instant,
    run_id: &str,
    spec: &TrialSpec,
    meta: EventMeta<'_>,
) -> JsonLine {
    let mut line = JsonLine::new();
    line.u64("schema_version", SCHEMA_VERSION)
        .string("kind", "event")
        .u64("timestamp_ns", clock.ns(at))
        .string("run_id", run_id)
        .string("trial_id", &spec.trial_id)
        .string("variant", spec.variant.id())
        .string("workload_id", spec.variant.workload_id())
        .string("transport", spec.variant.transport())
        .u64("seed", spec.seed)
        .string("direction", "sender->receiver")
        .string("route", "loopback")
        .opt_string("route_evidence", meta.route_evidence)
        .string("stage", meta.stage)
        .string("phase", spec.phase.id())
        .bool("measured", spec.phase == Phase::Measured)
        .u64("iteration", spec.index as u64)
        .u64("payload_bytes", spec.payload_bytes)
        .u64("buffer_bytes", spec.buffer_bytes as u64)
        .u64("bytes_sent", meta.bytes_sent)
        .u64("bytes_received", meta.bytes_received)
        .u64("bytes_verified", meta.bytes_verified)
        .bool("peer_authenticated", spec.variant == Variant::N2)
        .string("authentication", spec.variant.authentication())
        .raw("resources", UNKNOWN_RESOURCES_JSON)
        .string("result", meta.result)
        .string("reason_code", meta.reason_code);
    line
}

fn config_line(
    clock: &Clock,
    at: Instant,
    run_id: &str,
    cli: &Cli,
    variants: &[Variant],
    identity_generation_ns: u64,
    tls: Option<&TlsMaterial>,
) -> String {
    let selected_variants = format!(
        "[{}]",
        variants
            .iter()
            .map(|variant| format!("\"{}\"", variant.id()))
            .collect::<Vec<_>>()
            .join(",")
    );
    let mut line = JsonLine::new();
    line.u64("schema_version", SCHEMA_VERSION)
        .string("kind", "config")
        .u64("timestamp_ns", clock.ns(at))
        .string("run_id", run_id)
        .string("variant", cli.variant.id())
        .raw("selected_variants", &selected_variants)
        .u64("base_seed", cli.seed)
        .string("direction", "sender->receiver")
        .string("route", "loopback")
        .string(
            "route_evidence",
            "IPv4 loopback only; listener 127.0.0.1:0; sender source 127.0.0.1:0; no external addresses",
        )
        .u64("payload_bytes", cli.payload_bytes)
        .u64("buffer_bytes", cli.buffer_bytes as u64)
        .u64("sender_buffers", 1)
        .u64("receiver_buffers", 2)
        .string(
            "buffer_policy",
            "allocated once before warmup and reused in every trial; count and size are independent of payload length",
        )
        .string(
            "payload_source",
            "reusable buffers pre-filled once before timing with a BLAKE3 XOF pseudorandom base block; before each chunk sender and receiver independently overwrite its first 32 bytes (or the chunk length if smaller) with a keyed BLAKE3 tweak of the byte offset, making every chunk distinct; bulk generation is outside the timed loop and N1/N2 apply no compression",
        )
        .string(
            "exact_delivery_check",
            "receiver byte-compares every chunk against expected bytes (shared pre-filled base plus the same independently applied tweak), checks exact byte count, then sends a completion ACK that the sender validates",
        )
        .string(
            "timing",
            "setup_ns covers bind through TCP setup and, for N2, both sides of TLS 1.3 mutual authentication and pin checks; transfer_ns uses one monotonic clock from sender start to receiver verified completion; completion_ack_ns is recorded separately",
        )
        .u64("repeats", cli.repeats as u64)
        .u64("warmup", cli.warmup as u64)
        .string(
            "warmup_policy",
            "full path and exact-delivery check, excluded from measured summary",
        )
        .string(
            "order_policy",
            "warmups N1 then N2 per round; measured pairs alternate N1/N2 order by repeat index and share the same length and seed within a pair",
        )
        .string("n1_transport", "raw TCP over IPv4 loopback with TCP_NODELAY")
        .string(
            "n2_transport",
            "production ftx-transport connect/accept: TLS 1.3 mutual authentication, SPKI SHA-256 certificate pins, ALPN ftx/1",
        )
        .string(
            "credentials",
            "ephemeral in-memory rcgen identities generated for this invocation only; never loaded from or written to disk",
        )
        .u64("identity_generation_ns", identity_generation_ns)
        .opt_string(
            "tls_client_pin_sha256_spki",
            tls.map(|material| material.client_pin_hex.as_str()),
        )
        .opt_string(
            "tls_server_pin_sha256_spki",
            tls.map(|material| material.server_pin_hex.as_str()),
        )
        .string("os", std::env::consts::OS)
        .string("arch", std::env::consts::ARCH)
        .string("harness_version", env!("CARGO_PKG_VERSION"))
        .raw("resources", UNKNOWN_RESOURCES_JSON);
    line.finish()
}

fn summary_line(
    clock: &Clock,
    at: Instant,
    run_id: &str,
    cli: &Cli,
    variant: Variant,
    samples: &[&TrialMeasurement],
) -> String {
    let setup: Vec<u64> = samples.iter().map(|sample| sample.setup_ns).collect();
    let transfer: Vec<u64> = samples.iter().map(|sample| sample.transfer_ns).collect();
    let sender_write: Vec<u64> = samples
        .iter()
        .map(|sample| sample.sender_write_ns)
        .collect();
    let receiver_span: Vec<u64> = samples
        .iter()
        .map(|sample| sample.receiver_span_ns)
        .collect();
    let completion_ack: Vec<u64> = samples
        .iter()
        .map(|sample| sample.completion_ack_ns)
        .collect();

    let payload_mib = cli.payload_bytes as f64 / 1_048_576.0;
    let payload_mb = cli.payload_bytes as f64 / 1_000_000.0;
    let goodput_mib: Vec<f64> = samples
        .iter()
        .map(|sample| payload_mib / (sample.transfer_ns.max(1) as f64 / 1_000_000_000.0))
        .collect();
    let goodput_mb: Vec<f64> = samples
        .iter()
        .map(|sample| payload_mb / (sample.transfer_ns.max(1) as f64 / 1_000_000_000.0))
        .collect();

    let mut line = JsonLine::new();
    line.u64("schema_version", SCHEMA_VERSION)
        .string("kind", "summary")
        .u64("timestamp_ns", clock.ns(at))
        .string("run_id", run_id)
        .string("variant", variant.id())
        .string("workload_id", variant.workload_id())
        .string("transport", variant.transport())
        .string("authentication", variant.authentication())
        .string("direction", "sender->receiver")
        .string("route", "loopback")
        .u64("base_seed", cli.seed)
        .u64("payload_bytes", cli.payload_bytes)
        .u64("buffer_bytes", cli.buffer_bytes as u64)
        .u64("samples", samples.len() as u64)
        .u64("failures", 0)
        .u64("warmup_trials_excluded", cli.warmup as u64)
        .string("percentile_method", "median; p95 is nearest-rank")
        .raw("setup_ns", &summarize_u64(&setup))
        .raw("transfer_ns", &summarize_u64(&transfer))
        .raw("sender_write_ns", &summarize_u64(&sender_write))
        .raw("receiver_span_ns", &summarize_u64(&receiver_span))
        .raw("completion_ack_ns", &summarize_u64(&completion_ack))
        .raw("goodput_mib_per_s", &summarize_f64(goodput_mib))
        .raw("goodput_mb_per_s", &summarize_f64(goodput_mb))
        .raw("resources", UNKNOWN_RESOURCES_JSON)
        .string("result", "ok")
        .string("reason_code", "exact_delivery_verified");
    line.finish()
}

fn p95_index(len: usize) -> usize {
    let rank = (95usize * len).div_ceil(100);
    rank.saturating_sub(1).min(len - 1)
}

fn median_u64(sorted: &[u64]) -> u64 {
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[middle]
    } else {
        sorted[middle - 1] + (sorted[middle] - sorted[middle - 1]) / 2
    }
}

fn median_f64(sorted: &[f64]) -> f64 {
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[middle]
    } else {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    }
}

fn summarize_u64(values: &[u64]) -> String {
    if values.is_empty() {
        return "null".to_string();
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    format!(
        "{{\"min\":{},\"median\":{},\"p95\":{},\"max\":{}}}",
        sorted[0],
        median_u64(&sorted),
        sorted[p95_index(sorted.len())],
        sorted[sorted.len() - 1]
    )
}

fn summarize_f64(mut values: Vec<f64>) -> String {
    if values.is_empty() {
        return "null".to_string();
    }
    values.sort_by(|left, right| left.partial_cmp(right).unwrap_or(cmp::Ordering::Equal));
    format!(
        "{{\"min\":{:.3},\"median\":{:.3},\"p95\":{:.3},\"max\":{:.3}}}",
        values[0],
        median_f64(&values),
        values[p95_index(values.len())],
        values[values.len() - 1]
    )
}

fn duration_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn json_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                escaped.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => escaped.push(other),
        }
    }
    escaped
}

fn parse_positive_u64(value: &str) -> std::result::Result<u64, String> {
    let parsed = value
        .trim()
        .parse::<u64>()
        .map_err(|_| "expected a positive decimal integer".to_string())?;
    if parsed == 0 {
        Err("must be at least 1".to_string())
    } else {
        Ok(parsed)
    }
}

fn parse_buffer_bytes(value: &str) -> std::result::Result<usize, String> {
    let parsed = value
        .trim()
        .parse::<usize>()
        .map_err(|_| "expected a decimal byte count".to_string())?;
    if parsed == 0 || parsed > MAX_BUFFER_BYTES {
        Err(format!(
            "buffer size must be between 1 and {MAX_BUFFER_BYTES} bytes"
        ))
    } else {
        Ok(parsed)
    }
}

fn parse_seed_arg(value: &str) -> std::result::Result<u64, String> {
    let trimmed = value.trim();
    let (radix, digits) = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        (16, hex)
    } else {
        (10, trimmed)
    };
    if digits.is_empty() {
        return Err("expected a decimal or 0x-prefixed u64 seed".to_string());
    }
    u64::from_str_radix(digits, radix)
        .map_err(|_| "expected a decimal or 0x-prefixed u64 seed".to_string())
}
