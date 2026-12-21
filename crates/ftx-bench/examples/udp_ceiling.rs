//! M0 N0 SMUFF-style UDP offered-load ceiling probe (IPv4 loopback only).
//!
//! This is a bounded, diagnostic-only sweep. It sends sequence-numbered UDP
//! datagrams with paced payloads from one loopback socket to another and reports
//! where receiver-observed loss, duplicate/reordering and jitter begin to rise.
//! It never broadcasts, multicasts, opens a non-loopback target, or offers a
//! product data path. Every record is labelled `ipv4-loopback-only`.
//!
//! Per sweep step:
//! - A warmup phase runs first at the same target rate; its record has
//!   `measured:false` and is excluded from the measured summary.
//! - A measured phase follows. Each datagram carries a globally unique sequence
//!   number, phase/step identifiers and the sender's monotonic send timestamp.
//! - `actual_offered_payload_bps` is the sender's accepted payload bits divided
//!   by its actual pacing window (last attempt slot end minus phase start), not
//!   the requested target.
//! - `delivered_goodput_bps` is unique delivered payload bits divided by the
//!   same sender window. Peak rate is computed from receiver arrival timestamps.
//! - Loss is `sent_packets - unique_sequences_received`; duplicates and reorder
//!   events are counted separately by the receiver.
//! - Jitter is RFC 3550 interarrival jitter derived from one-way delay
//!   (`arrival_ns - send_ns`, shared monotonic clock). Delay percentiles are
//!   also reported.
//! - `sender_pacing_shortfall` is true when send failures occur or actual
//!   offered payload rate falls below the whole-packet sender plan by more than
//!   `--pacing-tolerance-pct`. Quantization from target to whole packets is
//!   reported separately.
//!
//! Examples:
//!   cargo run --release -p ftx-bench --example udp_ceiling -- --rates-mbps 10,50,100,200,400,800 --measure-seconds 2 --warmup-seconds 0.5 --output n0.jsonl
//!   cargo run --release -p ftx-bench --example udp_ceiling -- --rates-mbps 1,5 --payload-bytes 512 --measure-seconds 0.5 --warmup-seconds 0.2 --output n0-smoke.jsonl

use std::cmp;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;

const SCHEMA_VERSION: u64 = 1;
const LOOPBACK_IP: [u8; 4] = [127, 0, 0, 1];
const HEADER_MAGIC: [u8; 4] = *b"FXN0";
const HEADER_VERSION: u8 = 1;
const HEADER_LEN: usize = 32;
const MIN_PAYLOAD_BYTES: usize = HEADER_LEN;
const MAX_PAYLOAD_BYTES: usize = 65_507;
const MIN_PHASE_SECONDS: f64 = 0.01;
const MAX_PHASE_SECONDS: f64 = 30.0;
const MAX_SWEEP_RATES: usize = 16;
const MAX_RATE_MBPS: f64 = 10_000.0;
const MAX_PACKETS_PER_PHASE: u64 = 2_000_000;
const MAX_TOTAL_PACKETS: u64 = 6_000_000;
const ONE_SECOND_NS: u64 = 1_000_000_000;
const RECV_POLL_TIMEOUT: Duration = Duration::from_millis(20);
const DRAIN_QUIET: Duration = Duration::from_millis(250);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const SEND_TIMEOUT: Duration = Duration::from_millis(200);
const PACE_SPIN_MARGIN: Duration = Duration::from_millis(1);
const DEFAULT_RATES_MBPS: &str = "10,50,100,200,400,800";
const DEFAULT_PAYLOAD_BYTES: usize = 1200;
const DEFAULT_WARMUP_SECONDS: f64 = 0.5;
const DEFAULT_MEASURE_SECONDS: f64 = 2.0;
const DEFAULT_PACING_TOLERANCE_PCT: f64 = 1.0;
const DEFAULT_SEED: u64 = 0x5544_5030;

const ROUTE: &str = "ipv4-loopback-only";
const DIAGNOSTIC_ONLY_WARNING: &str =
    "IPv4 loopback only: diagnostic N0 offered-load probe for this host and socket path, not LAN, Wi-Fi, radio/PHY, or user transfer throughput.";
const METRIC_DEFINITIONS_JSON: &str = concat!(
    r#"{"target_offered_payload_bps":"requested Mbps rate converted to payload bits per second","#,
    r#""planned_offered_payload_bps":"whole-packet sender plan: planned packets * payload bytes * 8 / planned window","#,
    r#""actual_offered_payload_bps":"sender accepted payload bytes * 8 / actual pacing window; actual window is measured from phase start through the final planned slot end","#,
    r#""delivered_goodput_bps":"receiver unique payload bytes * 8 / sender actual pacing window","#,
    r#""unique_sequences":"distinct valid sequence numbers received in this phase","#,
    r#""loss_packets":"sender sent packets minus receiver unique sequences; includes packets that never arrived","#,
    r#""loss_ratio":"loss_packets / sender sent packets","#,
    r#""duplicate_datagrams":"valid arrivals whose sequence was already seen in this phase","#,
    r#""reorder_events":"unique arrivals with sequence below the highest sequence already seen in this phase","#,
    r#""reorder_ratio":"reorder_events / unique_sequences","#,
    r#""jitter_rfc3550_ms":"RFC 3550 smoothed mean deviation of one-way delay (arrival_ns - send_ns) between successive unique arrivals, using the shared monotonic clock","#,
    r#""one_way_delay_ms":"min/median/p95/p99/max of arrival_ns - send_ns over unique arrivals","#,
    r#""peak_window_payload_bps":"max unique payload bits in any sliding window of min(1 second, sender actual pacing window), divided by that window","#,
    r#""peak_one_second_payload_bps":"same sliding one-second rate when the sender window is at least one second; null otherwise","#,
    r#""sender_pacing_shortfall":"true when send failures occur or actual_offered_payload_bps trails planned_offered_payload_bps by more than pacing_tolerance_pct"}"#
);
const UNKNOWN_RESOURCES_JSON: &str =
    r#"{"cpu_ns":null,"rss_bytes":null,"socket_bytes":null,"thermal":null}"#;

#[derive(Debug, Parser)]
#[command(
    name = "udp_ceiling",
    version,
    about = "M0 N0 diagnostic UDP offered-load sweep on IPv4 loopback only"
)]
struct Cli {
    /// Comma-separated target offered payload rates in Mbps (decimal, 1..=16 values).
    #[arg(
        long = "rates-mbps",
        value_name = "LIST",
        value_delimiter = ',',
        value_parser = parse_rate_mbps,
        default_value = DEFAULT_RATES_MBPS
    )]
    rates_mbps: Vec<f64>,

    /// UDP payload bytes per datagram, including the 32-byte diagnostic header (32..=65507).
    #[arg(
        long = "payload-bytes",
        value_name = "BYTES",
        value_parser = parse_payload_bytes,
        default_value_t = DEFAULT_PAYLOAD_BYTES
    )]
    payload_bytes: usize,

    /// Warmup seconds at each step's target rate; 0 disables warmup (0 or 0.01..=30).
    #[arg(
        long = "warmup-seconds",
        value_name = "SECONDS",
        value_parser = parse_warmup_seconds,
        default_value_t = DEFAULT_WARMUP_SECONDS
    )]
    warmup_seconds: f64,

    /// Measured seconds per step after its warmup (0.01..=30).
    #[arg(
        long = "measure-seconds",
        value_name = "SECONDS",
        value_parser = parse_measure_seconds,
        default_value_t = DEFAULT_MEASURE_SECONDS
    )]
    measure_seconds: f64,

    /// Sender pacing shortfall tolerance in percent of the whole-packet plan (0..=100).
    #[arg(
        long = "pacing-tolerance-pct",
        value_name = "PERCENT",
        value_parser = parse_tolerance_pct,
        default_value_t = DEFAULT_PACING_TOLERANCE_PCT
    )]
    pacing_tolerance_pct: f64,

    /// Base payload seed for the pre-filled pseudo-random body (decimal or 0x hex).
    #[arg(long = "seed", value_name = "SEED", value_parser = parse_seed_arg, default_value_t = DEFAULT_SEED)]
    seed: u64,

    /// Write JSON Lines to this file instead of stdout.
    #[arg(long = "output", value_name = "PATH")]
    output: Option<PathBuf>,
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

    fn wire(self) -> u8 {
        match self {
            Self::Warmup => 0,
            Self::Measured => 1,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PhasePlan {
    planned_packets: u64,
    interval_ns: u64,
    planned_window_ns: u64,
}

#[derive(Clone, Copy, Debug)]
struct StepPlan {
    index: u32,
    target_rate_mbps: f64,
    target_offered_payload_bps: f64,
    warmup: Option<PhasePlan>,
    measured: PhasePlan,
}

#[derive(Debug)]
struct SenderPhaseStats {
    planned_packets: u64,
    sent_packets: u64,
    failed_sends: u64,
    sent_payload_bytes: u64,
    planned_window_ns: u64,
    actual_window_ns: u64,
    planned_offered_payload_bps: f64,
    actual_offered_payload_bps: f64,
    target_quantization_gap_pct: f64,
    pacing_deficit_vs_plan_pct: f64,
    pacing_deficit_vs_target_pct: f64,
    max_lateness_ms: f64,
    mean_lateness_ms: f64,
    pacing_shortfall: bool,
    pacing_shortfall_reason: Option<String>,
}

#[derive(Debug)]
struct StepSenderStats {
    warmup: Option<SenderPhaseStats>,
    measured: SenderPhaseStats,
}

#[derive(Debug)]
struct SenderSweep {
    steps: Vec<StepSenderStats>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DatagramHeader {
    phase: u8,
    step_index: u32,
    payload_bytes: u32,
    seq: u64,
    send_ns: u64,
}

#[derive(Default)]
struct PhaseAccumulator {
    seen: HashSet<u64>,
    max_seq_seen: Option<u64>,
    unique_packets: u64,
    unique_payload_bytes: u64,
    duplicates: u64,
    reorder_events: u64,
    arrivals_ns: Vec<u64>,
    delays_ns: Vec<i64>,
}

impl PhaseAccumulator {
    fn observe(&mut self, seq: u64, send_ns: u64, arrival_ns: u64, payload_len: u64) {
        if !self.seen.insert(seq) {
            self.duplicates += 1;
            return;
        }
        self.unique_packets += 1;
        self.unique_payload_bytes += payload_len;
        if let Some(max_seq) = self.max_seq_seen {
            if seq < max_seq {
                self.reorder_events += 1;
            }
        }
        if self.max_seq_seen.map_or(true, |max_seq| seq > max_seq) {
            self.max_seq_seen = Some(seq);
        }
        self.arrivals_ns.push(arrival_ns);
        let delay_ns =
            (arrival_ns as i128 - send_ns as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        self.delays_ns.push(delay_ns);
    }
}

#[derive(Default)]
struct ReceiverStep {
    warmup: PhaseAccumulator,
    measured: PhaseAccumulator,
}

struct ReceiverSweep {
    steps: Vec<ReceiverStep>,
    malformed_datagrams: u64,
    foreign_datagrams: u64,
}

struct ReceiverJob {
    clock: Clock,
    payload_bytes: usize,
    step_count: usize,
    sender_done: Arc<AtomicBool>,
    ready_tx: mpsc::Sender<std::result::Result<(SocketAddr, Instant), String>>,
    arm_rx: mpsc::Receiver<SocketAddr>,
    armed_tx: mpsc::Sender<()>,
}

#[derive(Debug)]
struct DelayStats {
    min: f64,
    median: f64,
    p95: f64,
    p99: f64,
    max: f64,
}

#[derive(Debug)]
struct ReceiverMetrics {
    unique_sequences: u64,
    delivered_payload_bytes: u64,
    delivered_goodput_bps: f64,
    loss_packets: u64,
    loss_ratio: f64,
    duplicate_datagrams: u64,
    duplicate_ratio: f64,
    reorder_events: u64,
    reorder_ratio: f64,
    jitter_rfc3550_ms: Option<f64>,
    delay_ms: Option<DelayStats>,
    peak_window_payload_bps: f64,
    peak_window_ms: f64,
    peak_window_is_one_second: bool,
    peak_one_second_payload_bps: Option<f64>,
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
            .context("writing JSONL record")?;
        self.writer.flush().context("flushing JSONL record")?;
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

    fn raw_f64(&mut self, key: &str, value: f64, decimals: usize) -> &mut Self {
        if value.is_finite() {
            self.begin_field(key);
            self.buffer.push_str(&format!("{:.*}", decimals, value));
            self
        } else {
            self.null(key)
        }
    }

    fn opt_f64(&mut self, key: &str, value: Option<f64>, decimals: usize) -> &mut Self {
        match value {
            Some(value) => self.raw_f64(key, value, decimals),
            None => self.null(key),
        }
    }

    fn null(&mut self, key: &str) -> &mut Self {
        self.begin_field(key);
        self.buffer.push_str("null");
        self
    }

    fn finish_inline(mut self) -> String {
        self.buffer.push('}');
        self.buffer
    }

    fn finish(mut self) -> String {
        self.buffer.push_str("}\n");
        self.buffer
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let steps = build_plan(&cli)?;
    let clock = Clock::new();
    let mut log = EventLog::open(cli.output.as_ref())?;
    let run_id = format!(
        "udp-ceiling-pid{}-seed{:016x}",
        std::process::id(),
        cli.seed
    );

    log.emit(config_line(&clock, clock.now(), &run_id, &cli, &steps))?;

    // Payload buffer allocation and pre-fill happen before startup timing and are
    // reused for every datagram in the sweep.
    let mut send_buf = vec![0u8; cli.payload_bytes];
    fill_payload_body(&mut send_buf[HEADER_LEN..], cli.seed);

    let sender_done = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) =
        mpsc::channel::<std::result::Result<(SocketAddr, Instant), String>>();
    let (arm_tx, arm_rx) = mpsc::channel::<SocketAddr>();
    let (armed_tx, armed_rx) = mpsc::channel::<()>();
    let receiver_job = ReceiverJob {
        clock,
        payload_bytes: cli.payload_bytes,
        step_count: steps.len(),
        sender_done: Arc::clone(&sender_done),
        ready_tx,
        arm_rx,
        armed_tx,
    };

    let startup_start = clock.now();
    let receiver_handle = thread::spawn(move || receiver_worker(receiver_job));

    let (receiver_addr, receiver_ready_at) = match ready_rx.recv_timeout(STARTUP_TIMEOUT) {
        Ok(Ok(ready)) => ready,
        Ok(Err(message)) => bail!("receiver startup failed: {message}"),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            bail!("timed out after {STARTUP_TIMEOUT:?} waiting for receiver socket bind")
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            bail!("receiver startup channel closed before bind")
        }
    };
    if !receiver_addr.ip().is_loopback() {
        bail!("refusing non-loopback receiver address {receiver_addr}");
    }

    let sender_socket = UdpSocket::bind(SocketAddr::from((LOOPBACK_IP, 0)))
        .context("binding sender UDP socket to 127.0.0.1:0")?;
    let sender_addr = sender_socket
        .local_addr()
        .context("reading sender UDP address")?;
    if !sender_addr.ip().is_loopback() {
        bail!("refusing non-loopback sender address {sender_addr}");
    }
    sender_socket
        .set_write_timeout(Some(SEND_TIMEOUT))
        .context("setting sender UDP write timeout")?;
    let sender_ready_at = clock.now();

    arm_tx
        .send(sender_addr)
        .map_err(|_| anyhow!("receiver exited before sender could be armed"))?;
    match armed_rx.recv_timeout(STARTUP_TIMEOUT) {
        Ok(()) => {}
        Err(mpsc::RecvTimeoutError::Timeout) => {
            bail!("timed out after {STARTUP_TIMEOUT:?} waiting for receiver to arm")
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            bail!("receiver exited before confirming it was armed")
        }
    }
    let armed_at = clock.now();
    let startup_end = cmp::max(cmp::max(receiver_ready_at, sender_ready_at), armed_at);
    let startup_ns = duration_ns(startup_end.saturating_duration_since(startup_start));
    let startup_evidence = format!(
        "IPv4 loopback only; sender={sender_addr}; receiver={receiver_addr}; no broadcast, multicast, or external target"
    );
    log.emit(startup_line(
        &clock,
        startup_end,
        &run_id,
        startup_ns,
        sender_addr,
        receiver_addr,
        &startup_evidence,
    ))?;

    let mut next_seq = 0u64;
    let sender_result = run_sender_sweep(
        &sender_socket,
        receiver_addr,
        &clock,
        &steps,
        &cli,
        &mut send_buf,
        &mut next_seq,
    );
    sender_done.store(true, Ordering::Release);
    let receiver_result = receiver_handle
        .join()
        .map_err(|_| anyhow!("receiver worker thread panicked"))?;
    let sender_sweep = sender_result?;
    let receiver_sweep = receiver_result?;

    let mut summary_entries: Vec<String> = Vec::with_capacity(steps.len());
    let mut measured_shortfall_steps: Vec<u32> = Vec::new();
    let mut warmup_shortfall_steps: Vec<u32> = Vec::new();
    let mut warmup_phase_count = 0u64;

    for (index, step) in steps.iter().enumerate() {
        let sender_step = &sender_sweep.steps[index];
        let receiver_step = &receiver_sweep.steps[index];

        if let (Some(warmup_sender), Some(_)) = (&sender_step.warmup, &step.warmup) {
            warmup_phase_count += 1;
            let receiver_metrics =
                compute_receiver_metrics(&receiver_step.warmup, warmup_sender, cli.payload_bytes);
            if warmup_sender.pacing_shortfall {
                warmup_shortfall_steps.push(step.index);
            }
            log.emit(phase_line(
                &clock,
                clock.now(),
                &run_id,
                &cli,
                step,
                Phase::Warmup,
                warmup_sender,
                &receiver_metrics,
            ))?;
        }

        let receiver_metrics = compute_receiver_metrics(
            &receiver_step.measured,
            &sender_step.measured,
            cli.payload_bytes,
        );
        if sender_step.measured.pacing_shortfall {
            measured_shortfall_steps.push(step.index);
        }
        log.emit(phase_line(
            &clock,
            clock.now(),
            &run_id,
            &cli,
            step,
            Phase::Measured,
            &sender_step.measured,
            &receiver_metrics,
        ))?;
        summary_entries.push(summary_entry_json(
            step,
            &sender_step.measured,
            &receiver_metrics,
        ));
    }

    log.emit(summary_line(
        &clock,
        clock.now(),
        &run_id,
        &steps,
        &summary_entries,
        &measured_shortfall_steps,
        &warmup_shortfall_steps,
        warmup_phase_count,
        &receiver_sweep,
    ))?;
    Ok(())
}

fn build_plan(cli: &Cli) -> Result<Vec<StepPlan>> {
    validate_rate_count(&cli.rates_mbps).map_err(|message| anyhow!(message))?;
    let mut steps = Vec::with_capacity(cli.rates_mbps.len());
    let mut total_packets: u64 = 0;
    for (index, &target_rate_mbps) in cli.rates_mbps.iter().enumerate() {
        let warmup = if cli.warmup_seconds > 0.0 {
            Some(plan_phase(
                target_rate_mbps,
                cli.warmup_seconds,
                cli.payload_bytes,
            ))
        } else {
            None
        };
        let measured = plan_phase(target_rate_mbps, cli.measure_seconds, cli.payload_bytes);
        for (phase_name, plan) in [("warmup", warmup.as_ref()), ("measured", Some(&measured))] {
            let Some(plan) = plan else { continue };
            if plan.planned_packets > MAX_PACKETS_PER_PHASE {
                bail!(
                    "step {index} ({target_rate_mbps} Mbps, {phase_name}) needs {} packets; per-phase bound is {} (reduce duration/rate or increase payload size)",
                    plan.planned_packets,
                    MAX_PACKETS_PER_PHASE
                );
            }
            total_packets = total_packets
                .checked_add(plan.planned_packets)
                .context("planned packet count overflow")?;
        }
        if total_packets > MAX_TOTAL_PACKETS {
            bail!(
                "sweep plans {total_packets} packets; bounded diagnostic limit is {MAX_TOTAL_PACKETS} (reduce rates/durations or increase payload size)"
            );
        }
        steps.push(StepPlan {
            index: index as u32,
            target_rate_mbps,
            target_offered_payload_bps: target_rate_mbps * 1_000_000.0,
            warmup,
            measured,
        });
    }
    if steps.is_empty() {
        bail!("at least one target rate is required");
    }
    Ok(steps)
}

fn plan_phase(target_rate_mbps: f64, duration_seconds: f64, payload_bytes: usize) -> PhasePlan {
    let duration_ns = seconds_to_ns(duration_seconds);
    let packet_bits = payload_bytes as f64 * 8.0;
    let raw_packets =
        (target_rate_mbps * 1_000_000.0 * duration_ns as f64 / 1e9 / packet_bits).floor();
    let planned_packets = if raw_packets.is_finite() && raw_packets >= 1.0 {
        raw_packets as u64
    } else {
        1
    };
    let interval_ns = (duration_ns / planned_packets).max(1);
    let planned_window_ns = interval_ns.saturating_mul(planned_packets).max(1);
    PhasePlan {
        planned_packets,
        interval_ns,
        planned_window_ns,
    }
}

fn run_sender_sweep(
    socket: &UdpSocket,
    receiver_addr: SocketAddr,
    clock: &Clock,
    steps: &[StepPlan],
    cli: &Cli,
    send_buf: &mut [u8],
    next_seq: &mut u64,
) -> Result<SenderSweep> {
    if !receiver_addr.ip().is_loopback() {
        bail!("refusing non-loopback UDP target {receiver_addr}");
    }
    let mut sender_steps = Vec::with_capacity(steps.len());
    for step in steps {
        let warmup = match &step.warmup {
            Some(plan) => Some(send_phase(
                socket,
                receiver_addr,
                clock,
                step,
                Phase::Warmup,
                plan,
                cli,
                send_buf,
                next_seq,
            )?),
            None => None,
        };
        let measured = send_phase(
            socket,
            receiver_addr,
            clock,
            step,
            Phase::Measured,
            &step.measured,
            cli,
            send_buf,
            next_seq,
        )?;
        sender_steps.push(StepSenderStats { warmup, measured });
    }
    Ok(SenderSweep {
        steps: sender_steps,
    })
}

#[allow(clippy::too_many_arguments)]
fn send_phase(
    socket: &UdpSocket,
    receiver_addr: SocketAddr,
    clock: &Clock,
    step: &StepPlan,
    phase: Phase,
    plan: &PhasePlan,
    cli: &Cli,
    send_buf: &mut [u8],
    next_seq: &mut u64,
) -> Result<SenderPhaseStats> {
    if send_buf.len() != cli.payload_bytes {
        bail!(
            "send buffer length {} differs from payload_bytes {}",
            send_buf.len(),
            cli.payload_bytes
        );
    }
    if plan.planned_packets == 0 {
        bail!("sender phase plan has zero packets");
    }

    let payload_bytes = cli.payload_bytes;
    let phase_start = clock.now();
    let mut sent_packets = 0u64;
    let mut failed_sends = 0u64;
    let mut max_lateness_ns = 0u64;
    let mut total_lateness_ns = 0u64;
    let mut window_end_at = phase_start;

    for packet_index in 0..plan.planned_packets {
        let offset_ns = packet_index.saturating_mul(plan.interval_ns);
        let deadline = phase_start + Duration::from_nanos(offset_ns);
        wait_until(deadline);

        let send_at = clock.now();
        let late_ns = duration_ns(send_at.saturating_duration_since(deadline));
        if late_ns > max_lateness_ns {
            max_lateness_ns = late_ns;
        }
        total_lateness_ns = total_lateness_ns.saturating_add(late_ns);

        let seq = *next_seq;
        *next_seq = (*next_seq).wrapping_add(1);
        let header = encode_header(
            phase.wire(),
            step.index,
            payload_bytes as u32,
            seq,
            clock.ns(send_at),
        );
        send_buf[..HEADER_LEN].copy_from_slice(&header);

        match socket.send_to(send_buf, receiver_addr) {
            Ok(written) if written == payload_bytes => sent_packets += 1,
            Ok(_) | Err(_) => failed_sends += 1,
        }
        // A blocking or timed-out send extends the phase window through its completion.
        let attempt_window_end = cmp::max(
            send_at + Duration::from_nanos(plan.interval_ns),
            clock.now(),
        );
        if attempt_window_end > window_end_at {
            window_end_at = attempt_window_end;
        }
    }

    let actual_window_ns = duration_ns(window_end_at.saturating_duration_since(phase_start)).max(1);
    let stats = finalize_sender_stats(
        plan.planned_packets,
        sent_packets,
        failed_sends,
        payload_bytes,
        step.target_offered_payload_bps,
        plan.planned_window_ns,
        actual_window_ns,
        max_lateness_ns,
        total_lateness_ns,
        cli.pacing_tolerance_pct,
    );

    // Hold the full phase window before the next phase so warmup and measured
    // packet trains do not overlap; this wait is outside the pacing loop.
    wait_until(phase_start + Duration::from_nanos(plan.planned_window_ns));
    Ok(stats)
}

fn wait_until(deadline: Instant) {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining > PACE_SPIN_MARGIN {
            thread::sleep(remaining - PACE_SPIN_MARGIN);
        } else {
            std::hint::spin_loop();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_sender_stats(
    planned_packets: u64,
    sent_packets: u64,
    failed_sends: u64,
    payload_bytes: usize,
    target_offered_payload_bps: f64,
    planned_window_ns: u64,
    actual_window_ns: u64,
    max_lateness_ns: u64,
    total_lateness_ns: u64,
    pacing_tolerance_pct: f64,
) -> SenderPhaseStats {
    let payload_bits_per_packet = payload_bytes as f64 * 8.0;
    let planned_offered_payload_bps = if planned_window_ns > 0 {
        planned_packets as f64 * payload_bits_per_packet / (planned_window_ns as f64 / 1e9)
    } else {
        0.0
    };
    let actual_offered_payload_bps = if actual_window_ns > 0 {
        sent_packets as f64 * payload_bits_per_packet / (actual_window_ns as f64 / 1e9)
    } else {
        0.0
    };
    let target_quantization_gap_pct = if target_offered_payload_bps > 0.0 {
        ((target_offered_payload_bps - planned_offered_payload_bps).max(0.0)
            / target_offered_payload_bps)
            * 100.0
    } else {
        0.0
    };
    let pacing_deficit_vs_plan_pct = if planned_offered_payload_bps > 0.0 {
        ((planned_offered_payload_bps - actual_offered_payload_bps).max(0.0)
            / planned_offered_payload_bps)
            * 100.0
    } else {
        0.0
    };
    let pacing_deficit_vs_target_pct = if target_offered_payload_bps > 0.0 {
        ((target_offered_payload_bps - actual_offered_payload_bps).max(0.0)
            / target_offered_payload_bps)
            * 100.0
    } else {
        0.0
    };

    let mut shortfall_reasons: Vec<&'static str> = Vec::new();
    if failed_sends > 0 {
        shortfall_reasons.push("send_failures");
    }
    if sent_packets < planned_packets {
        shortfall_reasons.push("sent_less_than_planned");
    }
    if pacing_deficit_vs_plan_pct > pacing_tolerance_pct + 1e-9 {
        shortfall_reasons.push("actual_offered_below_plan");
    }
    let pacing_shortfall = !shortfall_reasons.is_empty();
    let pacing_shortfall_reason = if shortfall_reasons.is_empty() {
        None
    } else {
        Some(shortfall_reasons.join(";"))
    };
    let mean_lateness_ms = if planned_packets > 0 {
        total_lateness_ns as f64 / planned_packets as f64 / 1e6
    } else {
        0.0
    };

    SenderPhaseStats {
        planned_packets,
        sent_packets,
        failed_sends,
        sent_payload_bytes: sent_packets.saturating_mul(payload_bytes as u64),
        planned_window_ns,
        actual_window_ns,
        planned_offered_payload_bps,
        actual_offered_payload_bps,
        target_quantization_gap_pct,
        pacing_deficit_vs_plan_pct,
        pacing_deficit_vs_target_pct,
        max_lateness_ms: max_lateness_ns as f64 / 1e6,
        mean_lateness_ms,
        pacing_shortfall,
        pacing_shortfall_reason,
    }
}

fn receiver_worker(job: ReceiverJob) -> Result<ReceiverSweep> {
    let ReceiverJob {
        clock,
        payload_bytes,
        step_count,
        sender_done,
        ready_tx,
        arm_rx,
        armed_tx,
    } = job;

    let socket = match UdpSocket::bind(SocketAddr::from((LOOPBACK_IP, 0))) {
        Ok(socket) => socket,
        Err(error) => {
            let _ = ready_tx.send(Err(format!(
                "binding receiver UDP socket 127.0.0.1:0: {error}"
            )));
            return Err(anyhow!("binding receiver UDP socket 127.0.0.1:0: {error}"));
        }
    };
    let receiver_addr = match socket.local_addr() {
        Ok(address) => address,
        Err(error) => {
            let _ = ready_tx.send(Err(format!("reading receiver UDP address: {error}")));
            return Err(anyhow!("reading receiver UDP address: {error}"));
        }
    };
    if !receiver_addr.ip().is_loopback() {
        let message = format!("receiver refused non-loopback bind address {receiver_addr}");
        let _ = ready_tx.send(Err(message.clone()));
        bail!(message);
    }
    if let Err(error) = socket.set_read_timeout(Some(RECV_POLL_TIMEOUT)) {
        let message = format!("setting receiver UDP read timeout: {error}");
        let _ = ready_tx.send(Err(message.clone()));
        bail!(message);
    }
    let receiver_ready_at = clock.now();
    if ready_tx
        .send(Ok((receiver_addr, receiver_ready_at)))
        .is_err()
    {
        bail!("sender stopped before receiver readiness");
    }

    let expected_sender_addr = match arm_rx.recv_timeout(STARTUP_TIMEOUT) {
        Ok(address) => address,
        Err(error) => bail!("waiting for sender arm: {error}"),
    };
    if !expected_sender_addr.ip().is_loopback() {
        bail!("receiver refused non-loopback sender arm {expected_sender_addr}");
    }
    armed_tx
        .send(())
        .map_err(|_| anyhow!("sender withdrew before receiver was armed"))?;

    let mut accumulators: Vec<ReceiverStep> =
        (0..step_count).map(|_| ReceiverStep::default()).collect();
    let mut recv_buf = vec![0u8; MAX_PAYLOAD_BYTES + 1];
    let mut malformed_datagrams = 0u64;
    let mut foreign_datagrams = 0u64;
    let mut quiet_anchor: Option<Instant> = None;

    loop {
        match socket.recv_from(&mut recv_buf) {
            Ok((len, from)) => {
                let arrival = clock.now();
                if from != expected_sender_addr {
                    foreign_datagrams += 1;
                    continue;
                }
                quiet_anchor = None;
                let Some(header) = decode_header(&recv_buf[..len]) else {
                    malformed_datagrams += 1;
                    continue;
                };
                if len != payload_bytes
                    || header.payload_bytes as usize != payload_bytes
                    || header.step_index as usize >= step_count
                {
                    malformed_datagrams += 1;
                    continue;
                }
                let slot = &mut accumulators[header.step_index as usize];
                let accumulator = if header.phase == Phase::Warmup.wire() {
                    &mut slot.warmup
                } else {
                    &mut slot.measured
                };
                accumulator.observe(header.seq, header.send_ns, clock.ns(arrival), len as u64);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                if sender_done.load(Ordering::Acquire) {
                    let now = Instant::now();
                    let anchor = *quiet_anchor.get_or_insert(now);
                    if now.saturating_duration_since(anchor) >= DRAIN_QUIET {
                        break;
                    }
                } else {
                    quiet_anchor = None;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(anyhow!("receiver UDP recv_from failed: {error}")),
        }
    }

    Ok(ReceiverSweep {
        steps: accumulators,
        malformed_datagrams,
        foreign_datagrams,
    })
}

fn encode_header(
    phase: u8,
    step_index: u32,
    payload_bytes: u32,
    seq: u64,
    send_ns: u64,
) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(&HEADER_MAGIC);
    header[4] = HEADER_VERSION;
    header[5] = phase;
    header[6..8].copy_from_slice(&0u16.to_le_bytes());
    header[8..12].copy_from_slice(&step_index.to_le_bytes());
    header[12..16].copy_from_slice(&payload_bytes.to_le_bytes());
    header[16..24].copy_from_slice(&seq.to_le_bytes());
    header[24..32].copy_from_slice(&send_ns.to_le_bytes());
    header
}

fn decode_header(bytes: &[u8]) -> Option<DatagramHeader> {
    if bytes.len() < HEADER_LEN {
        return None;
    }
    let magic: [u8; 4] = bytes[0..4].try_into().ok()?;
    if magic != HEADER_MAGIC || bytes[4] != HEADER_VERSION {
        return None;
    }
    let phase = bytes[5];
    if phase > Phase::Measured.wire() {
        return None;
    }
    let flags = u16::from_le_bytes(bytes[6..8].try_into().ok()?);
    if flags != 0 {
        return None;
    }
    Some(DatagramHeader {
        phase,
        step_index: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
        payload_bytes: u32::from_le_bytes(bytes[12..16].try_into().ok()?),
        seq: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
        send_ns: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
    })
}

fn fill_payload_body(body: &mut [u8], seed: u64) {
    if body.is_empty() {
        return;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ftx-bench/udp-ceiling/payload/v1");
    hasher.update(&seed.to_le_bytes());
    let mut reader = hasher.finalize_xof();
    reader.fill(body);
}

fn compute_receiver_metrics(
    accumulator: &PhaseAccumulator,
    sender: &SenderPhaseStats,
    payload_bytes: usize,
) -> ReceiverMetrics {
    let unique_sequences = accumulator.unique_packets;
    let delivered_payload_bytes = accumulator.unique_payload_bytes;
    let sent_packets = sender.sent_packets;
    let loss_packets = sent_packets.saturating_sub(unique_sequences);
    let loss_ratio = if sent_packets > 0 {
        loss_packets as f64 / sent_packets as f64
    } else {
        0.0
    };
    let total_arrivals = unique_sequences.saturating_add(accumulator.duplicates);
    let duplicate_ratio = if total_arrivals > 0 {
        accumulator.duplicates as f64 / total_arrivals as f64
    } else {
        0.0
    };
    let reorder_ratio = if unique_sequences > 0 {
        accumulator.reorder_events as f64 / unique_sequences as f64
    } else {
        0.0
    };

    let window_ns = sender.actual_window_ns.max(1);
    let window_seconds = window_ns as f64 / 1e9;
    let delivered_goodput_bps = delivered_payload_bytes as f64 * 8.0 / window_seconds;

    let peak_window_ns = window_ns.min(ONE_SECOND_NS);
    let peak_bytes = max_bytes_in_window(
        &accumulator.arrivals_ns,
        payload_bytes as u64,
        peak_window_ns,
    );
    let peak_window_payload_bps = peak_bytes as f64 * 8.0 / (peak_window_ns as f64 / 1e9);
    let peak_window_is_one_second = window_ns >= ONE_SECOND_NS;
    let peak_one_second_payload_bps = if peak_window_is_one_second {
        Some(peak_window_payload_bps)
    } else {
        None
    };

    let (jitter_rfc3550_ms, delay_ms) = if accumulator.delays_ns.is_empty() {
        (None, None)
    } else {
        let jitter = if accumulator.delays_ns.len() >= 2 {
            Some(rfc3550_jitter_ns(&accumulator.delays_ns) / 1e6)
        } else {
            None
        };
        let mut delays_ms: Vec<f64> = accumulator
            .delays_ns
            .iter()
            .map(|delay_ns| *delay_ns as f64 / 1e6)
            .collect();
        delays_ms.sort_by(|left, right| left.partial_cmp(right).unwrap_or(cmp::Ordering::Equal));
        let stats = DelayStats {
            min: delays_ms[0],
            median: median_f64(&delays_ms),
            p95: percentile_f64(&delays_ms, 95.0),
            p99: percentile_f64(&delays_ms, 99.0),
            max: delays_ms[delays_ms.len() - 1],
        };
        (jitter, Some(stats))
    };

    ReceiverMetrics {
        unique_sequences,
        delivered_payload_bytes,
        delivered_goodput_bps,
        loss_packets,
        loss_ratio,
        duplicate_datagrams: accumulator.duplicates,
        duplicate_ratio,
        reorder_events: accumulator.reorder_events,
        reorder_ratio,
        jitter_rfc3550_ms,
        delay_ms,
        peak_window_payload_bps,
        peak_window_ms: peak_window_ns as f64 / 1e6,
        peak_window_is_one_second,
        peak_one_second_payload_bps,
    }
}

fn max_bytes_in_window(arrivals_ns: &[u64], packet_bytes: u64, width_ns: u64) -> u64 {
    if arrivals_ns.is_empty() || width_ns == 0 {
        return 0;
    }
    let mut left = 0usize;
    let mut current = 0u64;
    let mut best = 0u64;
    for right in 0..arrivals_ns.len() {
        current = current.saturating_add(packet_bytes);
        while left < right && arrivals_ns[right].saturating_sub(arrivals_ns[left]) >= width_ns {
            current = current.saturating_sub(packet_bytes);
            left += 1;
        }
        best = best.max(current);
    }
    best
}

fn rfc3550_jitter_ns(delays_ns: &[i64]) -> f64 {
    if delays_ns.len() < 2 {
        return 0.0;
    }
    let mut jitter = 0.0f64;
    let mut previous = delays_ns[0] as f64;
    for &delay in &delays_ns[1..] {
        let current = delay as f64;
        let delta = (current - previous).abs();
        jitter += (delta - jitter) / 16.0;
        previous = current;
    }
    jitter
}

fn percentile_f64(sorted: &[f64], percentile: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = ((percentile / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn median_f64(sorted: &[f64]) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[middle]
    } else {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    }
}

fn config_line(clock: &Clock, at: Instant, run_id: &str, cli: &Cli, steps: &[StepPlan]) -> String {
    let rates_json = format!(
        "[{}]",
        steps
            .iter()
            .map(|step| format!("{:.3}", step.target_rate_mbps))
            .collect::<Vec<_>>()
            .join(",")
    );
    let mut line = JsonLine::new();
    line.u64("schema_version", SCHEMA_VERSION)
        .string("kind", "config")
        .string("diagnostic", "N0 UDP offered-load ceiling (SMUFF line-rate probe)")
        .u64("timestamp_ns", clock.ns(at))
        .string("run_id", run_id)
        .string("route", ROUTE)
        .bool("loopback_only", true)
        .bool("diagnostic_only", true)
        .string("warning", DIAGNOSTIC_ONLY_WARNING)
        .string("transport", "raw-udp-datagrams")
        .string("direction", "sender->receiver")
        .u64("payload_bytes", cli.payload_bytes as u64)
        .u64("datagram_header_bytes", HEADER_LEN as u64)
        .u64("payload_body_bytes", (cli.payload_bytes - HEADER_LEN) as u64)
        .u64("payload_seed", cli.seed)
        .raw("rates_mbps", &rates_json)
        .raw_f64("warmup_seconds", cli.warmup_seconds, 6)
        .bool("warmup_enabled", cli.warmup_seconds > 0.0)
        .raw_f64("measure_seconds", cli.measure_seconds, 6)
        .raw_f64("pacing_tolerance_pct", cli.pacing_tolerance_pct, 6)
        .raw_f64("peak_window_seconds", 1.0, 3)
        .string(
            "buffer_policy",
            "one sender payload buffer and one receiver receive buffer, allocated and pre-filled before startup_ns and reused for every datagram; no payload buffer scales with offered rate or sweep length",
        )
        .string(
            "startup_policy",
            "startup_ns covers UDP socket binds/options, receiver thread readiness, and sender/receiver arming before the first warmup datagram; recorded once in a separate startup record",
        )
        .string(
            "warmup_policy",
            "each step sends its warmup phase at the same target rate before its measured phase; warmup records have measured=false and are excluded from the measured summary",
        )
        .string(
            "shortfall_rule",
            "sender_pacing_shortfall = failed_sends > 0 OR sent_packets < planned_packets OR actual_offered_payload_bps trails planned_offered_payload_bps by more than pacing_tolerance_pct; target-to-whole-packet quantization is reported separately as target_quantization_gap_pct",
        )
        .string(
            "pacing_policy",
            "hybrid sleep/spin pacing to absolute per-packet deadlines; missed deadlines are caught up without dropping planned packets, so lateness and actual offered rate expose sender shortfall",
        )
        .string(
            "peak_window_policy",
            "peak window is min(1 second, sender actual pacing window); peak_one_second_payload_bps is null and peak_window_is_one_second is false when the phase window is shorter than 1 second",
        )
        .string(
            "bounds",
            "routes: IPv4 127.0.0.1 only, no broadcast/multicast/external target; 1..=16 rates each >0 and <=10000 Mbps; payload 32..=65507 bytes; warmup 0 or 0.01..=30 s; measure 0.01..=30 s; <=2000000 packets per phase; <=6000000 packets per sweep",
        )
        .raw("metric_definitions", METRIC_DEFINITIONS_JSON)
        .raw("resources", UNKNOWN_RESOURCES_JSON)
        .string("os", std::env::consts::OS)
        .string("arch", std::env::consts::ARCH)
        .string("harness_version", env!("CARGO_PKG_VERSION"));
    line.finish()
}

fn startup_line(
    clock: &Clock,
    at: Instant,
    run_id: &str,
    startup_ns: u64,
    sender_addr: SocketAddr,
    receiver_addr: SocketAddr,
    route_evidence: &str,
) -> String {
    let mut line = JsonLine::new();
    line.u64("schema_version", SCHEMA_VERSION)
        .string("kind", "startup")
        .u64("timestamp_ns", clock.ns(at))
        .string("run_id", run_id)
        .string("route", ROUTE)
        .bool("loopback_only", true)
        .bool("diagnostic_only", true)
        .string("warning", DIAGNOSTIC_ONLY_WARNING)
        .u64("startup_ns", startup_ns)
        .raw_f64("startup_ms", startup_ns as f64 / 1e6, 6)
        .string("sender_addr", &sender_addr.to_string())
        .string("receiver_addr", &receiver_addr.to_string())
        .string("route_evidence", route_evidence)
        .bool("warmup_excluded_from_measured", true)
        .raw("resources", UNKNOWN_RESOURCES_JSON)
        .string("result", "ok")
        .string("reason_code", "startup_ready");
    line.finish()
}

#[allow(clippy::too_many_arguments)]
fn phase_line(
    clock: &Clock,
    at: Instant,
    run_id: &str,
    cli: &Cli,
    step: &StepPlan,
    phase: Phase,
    sender: &SenderPhaseStats,
    receiver: &ReceiverMetrics,
) -> String {
    let measured = phase == Phase::Measured;
    let shortfall = sender.pacing_shortfall;
    let sender_json = sender_object_json(sender);
    let receiver_json = receiver_object_json(receiver);
    let mut line = JsonLine::new();
    line.u64("schema_version", SCHEMA_VERSION)
        .string("kind", "phase")
        .string("diagnostic", "N0 UDP offered-load ceiling")
        .u64("timestamp_ns", clock.ns(at))
        .string("run_id", run_id)
        .string("route", ROUTE)
        .bool("loopback_only", true)
        .bool("diagnostic_only", true)
        .string("transport", "raw-udp-datagrams")
        .string("direction", "sender->receiver")
        .string("phase", phase.id())
        .bool("measured", measured)
        .bool("excluded_from_measured_summary", !measured)
        .u64("step_index", step.index as u64)
        .raw_f64("target_rate_mbps", step.target_rate_mbps, 3)
        .raw_f64(
            "target_offered_payload_bps",
            step.target_offered_payload_bps,
            3,
        )
        .u64("payload_bytes", cli.payload_bytes as u64)
        .u64("datagram_header_bytes", HEADER_LEN as u64)
        .u64("window_ns", sender.actual_window_ns)
        .raw_f64("window_ms", sender.actual_window_ns as f64 / 1e6, 6)
        .bool("sender_pacing_shortfall", shortfall)
        .string(
            "pacing_shortfall_label",
            if shortfall {
                "SENDER_PACING_SHORTFALL"
            } else {
                "none"
            },
        )
        .raw("sender", &sender_json)
        .raw("receiver", &receiver_json)
        .raw("resources", UNKNOWN_RESOURCES_JSON)
        .string("result", "ok")
        .string(
            "reason_code",
            if shortfall {
                "sender_pacing_shortfall"
            } else {
                "ok"
            },
        );
    line.finish()
}

fn sender_object_json(sender: &SenderPhaseStats) -> String {
    let mut line = JsonLine::new();
    line.u64("planned_packets", sender.planned_packets)
        .u64("sent_packets", sender.sent_packets)
        .u64("failed_sends", sender.failed_sends)
        .u64("unique_sequences_sent", sender.sent_packets)
        .u64("sent_payload_bytes", sender.sent_payload_bytes)
        .u64("planned_window_ns", sender.planned_window_ns)
        .u64("actual_window_ns", sender.actual_window_ns)
        .raw_f64(
            "planned_offered_payload_bps",
            sender.planned_offered_payload_bps,
            3,
        )
        .raw_f64(
            "planned_offered_mbps",
            sender.planned_offered_payload_bps / 1e6,
            6,
        )
        .raw_f64(
            "actual_offered_payload_bps",
            sender.actual_offered_payload_bps,
            3,
        )
        .raw_f64(
            "actual_offered_mbps",
            sender.actual_offered_payload_bps / 1e6,
            6,
        )
        .raw_f64(
            "target_quantization_gap_pct",
            sender.target_quantization_gap_pct,
            6,
        )
        .raw_f64(
            "pacing_deficit_vs_plan_pct",
            sender.pacing_deficit_vs_plan_pct,
            6,
        )
        .raw_f64(
            "pacing_deficit_vs_target_pct",
            sender.pacing_deficit_vs_target_pct,
            6,
        )
        .raw_f64("max_lateness_ms", sender.max_lateness_ms, 6)
        .raw_f64("mean_lateness_ms", sender.mean_lateness_ms, 6)
        .bool("pacing_shortfall", sender.pacing_shortfall)
        .opt_string(
            "pacing_shortfall_reason",
            sender.pacing_shortfall_reason.as_deref(),
        );
    line.finish_inline()
}

fn receiver_object_json(receiver: &ReceiverMetrics) -> String {
    let mut line = JsonLine::new();
    line.u64("unique_sequences", receiver.unique_sequences)
        .u64("delivered_payload_bytes", receiver.delivered_payload_bytes)
        .raw_f64("delivered_goodput_bps", receiver.delivered_goodput_bps, 3)
        .raw_f64(
            "delivered_goodput_mbps",
            receiver.delivered_goodput_bps / 1e6,
            6,
        )
        .u64("loss_packets", receiver.loss_packets)
        .raw_f64("loss_ratio", receiver.loss_ratio, 9)
        .u64("duplicate_datagrams", receiver.duplicate_datagrams)
        .raw_f64("duplicate_ratio", receiver.duplicate_ratio, 9)
        .u64("reorder_events", receiver.reorder_events)
        .raw_f64("reorder_ratio", receiver.reorder_ratio, 9)
        .opt_f64("jitter_rfc3550_ms", receiver.jitter_rfc3550_ms, 6);
    match &receiver.delay_ms {
        Some(delay) => {
            let mut delay_json = JsonLine::new();
            delay_json
                .raw_f64("min", delay.min, 6)
                .raw_f64("median", delay.median, 6)
                .raw_f64("p95", delay.p95, 6)
                .raw_f64("p99", delay.p99, 6)
                .raw_f64("max", delay.max, 6);
            line.raw("one_way_delay_ms", &delay_json.finish_inline());
        }
        None => {
            line.null("one_way_delay_ms");
        }
    }
    line.raw_f64(
        "peak_window_payload_bps",
        receiver.peak_window_payload_bps,
        3,
    )
    .raw_f64(
        "peak_window_mbps",
        receiver.peak_window_payload_bps / 1e6,
        6,
    )
    .raw_f64("peak_window_ms", receiver.peak_window_ms, 6)
    .bool(
        "peak_window_is_one_second",
        receiver.peak_window_is_one_second,
    )
    .opt_f64(
        "peak_one_second_payload_bps",
        receiver.peak_one_second_payload_bps,
        3,
    )
    .opt_f64(
        "peak_one_second_mbps",
        receiver.peak_one_second_payload_bps.map(|rate| rate / 1e6),
        6,
    );
    line.finish_inline()
}

fn summary_entry_json(
    step: &StepPlan,
    sender: &SenderPhaseStats,
    receiver: &ReceiverMetrics,
) -> String {
    let mut line = JsonLine::new();
    line.u64("step_index", step.index as u64)
        .raw_f64("target_rate_mbps", step.target_rate_mbps, 3)
        .raw_f64(
            "actual_offered_payload_bps",
            sender.actual_offered_payload_bps,
            3,
        )
        .raw_f64(
            "actual_offered_mbps",
            sender.actual_offered_payload_bps / 1e6,
            6,
        )
        .raw_f64("delivered_goodput_bps", receiver.delivered_goodput_bps, 3)
        .raw_f64(
            "delivered_goodput_mbps",
            receiver.delivered_goodput_bps / 1e6,
            6,
        )
        .opt_f64(
            "peak_one_second_payload_bps",
            receiver.peak_one_second_payload_bps,
            3,
        )
        .opt_f64(
            "peak_one_second_mbps",
            receiver.peak_one_second_payload_bps.map(|rate| rate / 1e6),
            6,
        )
        .raw_f64(
            "peak_window_payload_bps",
            receiver.peak_window_payload_bps,
            3,
        )
        .raw_f64("peak_window_ms", receiver.peak_window_ms, 6)
        .bool(
            "peak_window_is_one_second",
            receiver.peak_window_is_one_second,
        )
        .u64("unique_sequences", receiver.unique_sequences)
        .u64("loss_packets", receiver.loss_packets)
        .raw_f64("loss_ratio", receiver.loss_ratio, 9)
        .u64("duplicate_datagrams", receiver.duplicate_datagrams)
        .raw_f64("duplicate_ratio", receiver.duplicate_ratio, 9)
        .u64("reorder_events", receiver.reorder_events)
        .raw_f64("reorder_ratio", receiver.reorder_ratio, 9)
        .opt_f64("jitter_rfc3550_ms", receiver.jitter_rfc3550_ms, 6)
        .bool("sender_pacing_shortfall", sender.pacing_shortfall)
        .string(
            "pacing_shortfall_label",
            if sender.pacing_shortfall {
                "SENDER_PACING_SHORTFALL"
            } else {
                "none"
            },
        )
        .opt_string(
            "pacing_shortfall_reason",
            sender.pacing_shortfall_reason.as_deref(),
        );
    line.finish_inline()
}

#[allow(clippy::too_many_arguments)]
fn summary_line(
    clock: &Clock,
    at: Instant,
    run_id: &str,
    steps: &[StepPlan],
    summary_entries: &[String],
    measured_shortfall_steps: &[u32],
    warmup_shortfall_steps: &[u32],
    warmup_phase_count: u64,
    receiver_sweep: &ReceiverSweep,
) -> String {
    let shortfall_detected =
        !measured_shortfall_steps.is_empty() || !warmup_shortfall_steps.is_empty();
    let mut line = JsonLine::new();
    line.u64("schema_version", SCHEMA_VERSION)
        .string("kind", "summary")
        .string("diagnostic", "N0 UDP offered-load ceiling")
        .u64("timestamp_ns", clock.ns(at))
        .string("run_id", run_id)
        .string("route", ROUTE)
        .bool("loopback_only", true)
        .bool("diagnostic_only", true)
        .string("warning", DIAGNOSTIC_ONLY_WARNING)
        .u64("steps", steps.len() as u64)
        .u64("warmup_phases", warmup_phase_count)
        .u64("measured_phases", summary_entries.len() as u64)
        .bool("warmup_excluded_from_measured", true)
        .bool("sender_pacing_shortfall_detected", shortfall_detected)
        .raw(
            "measured_pacing_shortfall_steps",
            &u32_array_json(measured_shortfall_steps),
        )
        .raw(
            "warmup_pacing_shortfall_steps",
            &u32_array_json(warmup_shortfall_steps),
        )
        .u64("malformed_datagrams", receiver_sweep.malformed_datagrams)
        .u64(
            "foreign_datagrams_ignored",
            receiver_sweep.foreign_datagrams,
        )
        .raw("measured", &format!("[{}]", summary_entries.join(",")))
        .raw("resources", UNKNOWN_RESOURCES_JSON)
        .string("result", "ok")
        .string(
            "reason_code",
            if shortfall_detected {
                "sender_pacing_shortfall"
            } else {
                "ok"
            },
        );
    line.finish()
}

fn u32_array_json(values: &[u32]) -> String {
    format!(
        "[{}]",
        values
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn seconds_to_ns(seconds: f64) -> u64 {
    (seconds.max(0.0) * 1e9).round().max(1.0) as u64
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

fn validate_rate_count(rates: &[f64]) -> std::result::Result<(), String> {
    if rates.is_empty() {
        Err("at least one target rate is required".to_string())
    } else if rates.len() > MAX_SWEEP_RATES {
        Err(format!(
            "at most {MAX_SWEEP_RATES} rates are allowed in one sweep"
        ))
    } else {
        Ok(())
    }
}

fn parse_rate_mbps(value: &str) -> std::result::Result<f64, String> {
    let part = value.trim();
    let rate = part
        .parse::<f64>()
        .map_err(|_| format!("invalid rate '{part}' (expected a number in Mbps)"))?;
    if !rate.is_finite() || rate <= 0.0 || rate > MAX_RATE_MBPS {
        return Err(format!(
            "each rate must be finite, > 0, and <= {MAX_RATE_MBPS} Mbps; got '{part}'"
        ));
    }
    Ok(rate)
}

fn parse_seconds_number(value: &str) -> std::result::Result<f64, String> {
    let seconds = value
        .trim()
        .parse::<f64>()
        .map_err(|_| "expected a number of seconds".to_string())?;
    if !seconds.is_finite() || seconds < 0.0 {
        return Err("seconds must be finite and non-negative".to_string());
    }
    Ok(seconds)
}

fn parse_warmup_seconds(value: &str) -> std::result::Result<f64, String> {
    let seconds = parse_seconds_number(value)?;
    if seconds == 0.0 || (MIN_PHASE_SECONDS..=MAX_PHASE_SECONDS).contains(&seconds) {
        Ok(seconds)
    } else {
        Err(format!(
            "warmup seconds must be 0 or between {MIN_PHASE_SECONDS} and {MAX_PHASE_SECONDS}"
        ))
    }
}

fn parse_measure_seconds(value: &str) -> std::result::Result<f64, String> {
    let seconds = parse_seconds_number(value)?;
    if (MIN_PHASE_SECONDS..=MAX_PHASE_SECONDS).contains(&seconds) {
        Ok(seconds)
    } else {
        Err(format!(
            "measure seconds must be between {MIN_PHASE_SECONDS} and {MAX_PHASE_SECONDS}"
        ))
    }
}

fn parse_payload_bytes(value: &str) -> std::result::Result<usize, String> {
    let bytes = value
        .trim()
        .parse::<usize>()
        .map_err(|_| "expected a decimal byte count".to_string())?;
    if (MIN_PAYLOAD_BYTES..=MAX_PAYLOAD_BYTES).contains(&bytes) {
        Ok(bytes)
    } else {
        Err(format!(
            "payload bytes must be between {MIN_PAYLOAD_BYTES} and {MAX_PAYLOAD_BYTES}"
        ))
    }
}

fn parse_tolerance_pct(value: &str) -> std::result::Result<f64, String> {
    let tolerance = value
        .trim()
        .parse::<f64>()
        .map_err(|_| "expected a percentage number".to_string())?;
    if tolerance.is_finite() && (0.0..=100.0).contains(&tolerance) {
        Ok(tolerance)
    } else {
        Err("pacing tolerance percent must be finite and between 0 and 100".to_string())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(left: f64, right: f64, epsilon: f64) {
        assert!(
            (left - right).abs() <= epsilon,
            "expected {right}, got {left} (epsilon {epsilon})"
        );
    }

    fn no_shortfall_sender(sent: u64, window_ns: u64) -> SenderPhaseStats {
        finalize_sender_stats(
            sent,
            sent,
            0,
            1200,
            sent as f64 * 9600.0 / (window_ns as f64 / 1e9),
            window_ns,
            window_ns,
            0,
            0,
            1.0,
        )
    }

    #[test]
    fn config_json_is_a_single_labelled_line() {
        let cli = Cli {
            rates_mbps: vec![10.0, 50.0],
            payload_bytes: 1200,
            warmup_seconds: 0.5,
            measure_seconds: 2.0,
            pacing_tolerance_pct: 1.0,
            seed: DEFAULT_SEED,
            output: None,
        };
        let steps = build_plan(&cli).expect("plan");
        let clock = Clock::new();
        let line = config_line(&clock, clock.now(), "test-run", &cli, &steps);
        assert!(line.ends_with('\n'));
        assert_eq!(
            line.matches('\n').count(),
            1,
            "config must be one JSONL line"
        );
        assert!(line.contains("\"loopback_only\":true"));
        assert!(line.contains("\"diagnostic_only\":true"));
        assert!(line.contains("\"route\":\"ipv4-loopback-only\""));
        assert!(line.contains("\"rates_mbps\":[10.000,50.000]"));
    }

    #[test]
    fn header_round_trips_and_rejects_bad_fields() {
        let header = encode_header(1, 7, 1200, 0x0123_4567_89AB_CDEF, 98_765_432_100);
        let decoded = decode_header(&header).expect("valid header");
        assert_eq!(
            decoded,
            DatagramHeader {
                phase: 1,
                step_index: 7,
                payload_bytes: 1200,
                seq: 0x0123_4567_89AB_CDEF,
                send_ns: 98_765_432_100,
            }
        );
        assert!(decode_header(&header[..HEADER_LEN - 1]).is_none());
        let mut bad = header;
        bad[0] ^= 0xFF;
        assert!(decode_header(&bad).is_none());
        let mut bad_phase = header;
        bad_phase[5] = 2;
        assert!(decode_header(&bad_phase).is_none());
    }

    #[test]
    fn plan_uses_whole_packets_and_reports_quantization() {
        let plan = plan_phase(10.0, 1.0, 1200);
        assert_eq!(plan.planned_packets, 1041);
        assert_eq!(
            plan.planned_window_ns,
            plan.interval_ns * plan.planned_packets
        );
        let stats = finalize_sender_stats(
            plan.planned_packets,
            plan.planned_packets,
            0,
            1200,
            10_000_000.0,
            plan.planned_window_ns,
            plan.planned_window_ns,
            0,
            0,
            1.0,
        );
        assert!(!stats.pacing_shortfall);
        assert!(stats.pacing_shortfall_reason.is_none());
        approx(stats.planned_offered_payload_bps, 9_993_608.254_72, 1.0);
        approx(stats.target_quantization_gap_pct, 0.063_917_45, 1e-6);
    }

    #[test]
    fn sender_shortfall_flags_failures_and_deficit() {
        let on_time = finalize_sender_stats(
            100,
            100,
            0,
            1200,
            10_000_000.0,
            1_000_000_000,
            1_000_000_000,
            0,
            0,
            1.0,
        );
        assert!(!on_time.pacing_shortfall);
        assert!(on_time.pacing_shortfall_reason.is_none());

        let failed = finalize_sender_stats(
            100,
            98,
            2,
            1200,
            10_000_000.0,
            1_000_000_000,
            1_000_000_000,
            0,
            0,
            1.0,
        );
        assert!(failed.pacing_shortfall);
        let reason = failed.pacing_shortfall_reason.as_deref().unwrap();
        assert!(reason.contains("send_failures"), "{reason}");
        assert!(reason.contains("sent_less_than_planned"), "{reason}");

        let late = finalize_sender_stats(
            100,
            100,
            0,
            1200,
            10_000_000.0,
            1_000_000_000,
            1_020_000_000,
            2_000_000,
            4_000_000,
            1.0,
        );
        assert!(late.pacing_shortfall);
        let reason = late.pacing_shortfall_reason.as_deref().unwrap();
        assert_eq!(reason, "actual_offered_below_plan");
        approx(late.pacing_deficit_vs_plan_pct, 1.960_784, 1e-5);
        approx(late.max_lateness_ms, 2.0, 1e-9);
        approx(late.mean_lateness_ms, 0.04, 1e-9);
        assert!(late.pacing_deficit_vs_target_pct > 0.0);
    }

    #[test]
    fn accumulator_reports_unique_loss_duplicates_and_reorder() {
        let mut accumulator = PhaseAccumulator::default();
        // Arrival order: 10, 11, 13, 12, duplicate 12. Five sent, one missing, one reordered.
        for (seq, arrival_ns) in [
            (10, 5_000_000u64),
            (11, 8_000_000),
            (13, 12_000_000),
            (12, 15_000_000),
            (12, 16_000_000),
        ] {
            accumulator.observe(seq, 1_000_000, arrival_ns, 1200);
        }
        let sender = no_shortfall_sender(5, ONE_SECOND_NS);
        let metrics = compute_receiver_metrics(&accumulator, &sender, 1200);
        assert_eq!(metrics.unique_sequences, 4);
        assert_eq!(metrics.delivered_payload_bytes, 4800);
        assert_eq!(metrics.loss_packets, 1);
        approx(metrics.loss_ratio, 0.2, 1e-12);
        assert_eq!(metrics.duplicate_datagrams, 1);
        approx(metrics.duplicate_ratio, 0.2, 1e-12);
        assert_eq!(metrics.reorder_events, 1);
        approx(metrics.reorder_ratio, 0.25, 1e-12);
        approx(metrics.delivered_goodput_bps, 38_400.0, 1e-6);
        assert!(metrics.peak_window_is_one_second);
        assert!(metrics.peak_one_second_payload_bps.is_some());
        approx(metrics.peak_window_ms, 1000.0, 1e-9);
        let delay = metrics.delay_ms.expect("delay stats");
        approx(delay.min, 4.0, 1e-9);
        approx(delay.max, 14.0, 1e-9);
        assert!(metrics.jitter_rfc3550_ms.is_some());
    }

    #[test]
    fn short_window_marks_one_second_peak_unavailable() {
        let mut accumulator = PhaseAccumulator::default();
        accumulator.observe(1, 0, 100_000_000, 1200);
        accumulator.observe(2, 0, 300_000_000, 1200);
        let sender = no_shortfall_sender(2, 500_000_000);
        let metrics = compute_receiver_metrics(&accumulator, &sender, 1200);
        assert!(!metrics.peak_window_is_one_second);
        assert!(metrics.peak_one_second_payload_bps.is_none());
        approx(metrics.peak_window_ms, 500.0, 1e-9);
        approx(metrics.peak_window_payload_bps, 38_400.0, 1e-6);
        approx(metrics.delivered_goodput_bps, 38_400.0, 1e-6);
    }

    #[test]
    fn peak_window_is_a_sliding_one_second_maximum() {
        let arrivals = [0u64, 500_000_000, 999_000_000, 1_000_000_000, 1_500_000_000];
        // [0, 1s) holds three packets; [0.5s, 1.5s) holds three (1.5s is the excluded right edge).
        assert_eq!(max_bytes_in_window(&arrivals, 1200, ONE_SECOND_NS), 3600);
        let four_in_a_second = [0u64, 100_000_000, 500_000_000, 999_000_000];
        assert_eq!(
            max_bytes_in_window(&four_in_a_second, 1200, ONE_SECOND_NS),
            4800
        );
        assert_eq!(max_bytes_in_window(&[], 1200, ONE_SECOND_NS), 0);
    }

    #[test]
    fn rfc3550_jitter_matches_expected_sequence() {
        let delays = [10_000_000i64, 12_000_000, 10_000_000];
        // J1 = 2ms/16 = 0.125ms; J2 = 0.125 + (2 - 0.125)/16 = 0.2421875ms.
        approx(rfc3550_jitter_ns(&delays) / 1e6, 0.242_187_5, 1e-12);
        approx(rfc3550_jitter_ns(&delays[..1]), 0.0, 0.0);
    }

    #[test]
    fn parsing_rejects_out_of_bound_configuration() {
        assert_eq!(parse_rate_mbps("10").unwrap(), 10.0);
        assert_eq!(parse_rate_mbps("50.5").unwrap(), 50.5);
        for bad in ["", "0", "-1", "nan", "inf", "10001"] {
            assert!(
                parse_rate_mbps(bad).is_err(),
                "rate parser should reject {bad:?}"
            );
        }
        assert!(validate_rate_count(&[]).is_err());
        assert!(validate_rate_count(&[10.0; MAX_SWEEP_RATES]).is_ok());
        assert!(validate_rate_count(&[10.0; MAX_SWEEP_RATES + 1]).is_err());
        assert_eq!(parse_payload_bytes("32").unwrap(), 32);
        assert_eq!(parse_payload_bytes("65507").unwrap(), 65507);
        assert!(parse_payload_bytes("31").is_err());
        assert!(parse_payload_bytes("65508").is_err());
        assert_eq!(parse_warmup_seconds("0").unwrap(), 0.0);
        assert!(parse_warmup_seconds("0.001").is_err());
        assert!(parse_warmup_seconds("31").is_err());
        assert!(parse_measure_seconds("0").is_err());
        assert!(parse_measure_seconds("0.009").is_err());
        assert_eq!(parse_measure_seconds("0.01").unwrap(), 0.01);
        assert!(parse_measure_seconds("30.1").is_err());
        assert_eq!(parse_tolerance_pct("0").unwrap(), 0.0);
        assert_eq!(parse_tolerance_pct("100").unwrap(), 100.0);
        assert!(parse_tolerance_pct("100.1").is_err());
        assert_eq!(parse_seed_arg("0x55445030").unwrap(), 0x5544_5030);
        assert_eq!(parse_seed_arg("1430540336").unwrap(), 0x5544_5030);
    }
}
