//! Throughput isolation harness for Experiment A.

use std::fs::File;
use std::io::{BufReader, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use ftx_bench::{run_client, run_client_with, run_server, run_server_with, Mode};
use ftx_core::{
    Measure, MeasureConfig, MeasureMeta, MeasurementSummary, TIMER_TICK_MAX_MS,
};
use ftx_transport::Identity;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliMode {
    Raw,
    Tls,
    Journal,
    Full,
}

impl From<CliMode> for Mode {
    fn from(mode: CliMode) -> Self {
        match mode {
            CliMode::Raw => Mode::Raw,
            CliMode::Tls => Mode::Tls,
            CliMode::Journal => Mode::Journal,
            CliMode::Full => Mode::Full,
        }
    }
}

#[derive(Debug, Parser)]
#[command(name = "ftx-bench", about = "FastShare throughput isolation harness")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Receive one benchmark stream.
    Receive {
        #[arg(long, value_enum)]
        mode: CliMode,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = ".ftx-identity")]
        identity: PathBuf,
        #[arg(long)]
        peer: Option<String>,
        #[arg(long, default_value = "64")]
        checkpoint_mb: u64,
        /// Experimental independent flush timer in milliseconds (0 = off).
        #[arg(long, default_value = "0")]
        checkpoint_timer_ms: u64,
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Opt-in measurement JSON Lines output path (full mode only).
        #[arg(long)]
        measure: Option<PathBuf>,
        #[arg(long, default_value = "baseline")]
        variant: String,
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long, default_value = "bench")]
        workload: String,
        #[arg(long, default_value = "bench-tls-loopback")]
        route: String,
        #[arg(long)]
        route_evidence: Option<String>,
    },
    /// Send one benchmark stream.
    Send {
        #[arg(long, value_enum)]
        mode: CliMode,
        #[arg(long)]
        connect: String,
        #[arg(long)]
        bind: Option<std::net::IpAddr>,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = ".ftx-identity")]
        identity: PathBuf,
        #[arg(long)]
        peer: Option<String>,
        #[arg(long, default_value = "64")]
        checkpoint_mb: u64,
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Opt-in measurement JSON Lines output path (full mode only).
        #[arg(long)]
        measure: Option<PathBuf>,
        #[arg(long, default_value = "baseline")]
        variant: String,
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long, default_value = "bench")]
        workload: String,
        #[arg(long, default_value = "bench-tls-loopback")]
        route: String,
        #[arg(long)]
        route_evidence: Option<String>,
    },
    /// E01: run the same case with only the checkpoint interval (and optional
    /// timer) changed, verify every output independently and compare waits.
    E01 {
        /// Source file transferred unchanged in every arm.
        #[arg(long)]
        file: PathBuf,
        /// Directory for per-arm outputs, journals and JSONL measurement files.
        #[arg(long, default_value = "ftx-bench-e01")]
        dir: PathBuf,
        /// Arms as label=checkpoint_mb:timer_ms, comma separated.
        #[arg(long, default_value = "baseline=64:0,candidate=32:0")]
        arms: String,
        /// Repeat every arm this many times.
        #[arg(long, default_value = "1")]
        repeat: u32,
        /// Use TLS 1.3 with freshly generated identities.
        #[arg(long)]
        tls: bool,
        /// Write the comparison report as JSON.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Time SHA-256 and BLAKE3 over a file.
    Hash {
        #[arg(long)]
        file: PathBuf,
    },
    /// Time the zstd probe decision against full compression.
    Compress {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "512")]
        megabytes: u64,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Receive {
            mode,
            listen,
            out,
            identity,
            peer,
            checkpoint_mb,
            checkpoint_timer_ms,
            journal,
            measure,
            variant,
            run_id,
            workload,
            route,
            route_evidence,
        } => receive(
            mode.into(),
            &listen,
            &out,
            &identity,
            peer.as_deref(),
            checkpoint_mb,
            checkpoint_timer_ms,
            journal.as_deref(),
            MeasureOptions {
                path: measure,
                variant,
                run_id,
                workload,
                route,
                route_evidence,
            },
        ),
        Command::Send {
            mode,
            connect,
            bind,
            file,
            identity,
            peer,
            checkpoint_mb,
            journal,
            measure,
            variant,
            run_id,
            workload,
            route,
            route_evidence,
        } => send(
            mode.into(),
            &connect,
            bind,
            &file,
            &identity,
            peer.as_deref(),
            checkpoint_mb,
            journal.as_deref(),
            MeasureOptions {
                path: measure,
                variant,
                run_id,
                workload,
                route,
                route_evidence,
            },
        ),
        Command::E01 {
            file,
            dir,
            arms,
            repeat,
            tls,
            report,
        } => run_e01(&file, &dir, &arms, repeat, tls, report.as_deref()),
        Command::Hash { file } => hash_bench(&file),
        Command::Compress { file, megabytes } => compress_bench(&file, megabytes),
    }
}

/// CLI measurement options shared by bench send and receive.
struct MeasureOptions {
    path: Option<PathBuf>,
    variant: String,
    run_id: Option<String>,
    workload: String,
    route: String,
    route_evidence: Option<String>,
}

fn tick_timeout(timer_ms: u64) -> Option<Duration> {
    if timer_ms == 0 {
        None
    } else {
        Some(Duration::from_millis(timer_ms.min(TIMER_TICK_MAX_MS).max(1)))
    }
}

fn default_run_id() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("bench-{}-{millis}", std::process::id())
}

fn measure_handle(
    options: MeasureOptions,
    direction: &str,
    evidence: String,
    config: MeasureConfig,
) -> Option<(PathBuf, Arc<Measure>)> {
    let path = options.path?;
    let meta = MeasureMeta {
        run_id: options.run_id.unwrap_or_else(default_run_id),
        variant: options.variant,
        direction: direction.to_string(),
        route: options.route,
        route_evidence: options.route_evidence.unwrap_or(evidence),
        workload_id: options.workload,
        seed: None,
    };
    Some((path, Arc::new(Measure::new(meta, config))))
}

fn finish_measure(
    handle: &Option<(PathBuf, Arc<Measure>)>,
    result: &Result<()>,
) -> Result<Option<MeasurementSummary>> {
    let Some((path, measure)) = handle else {
        return Ok(None);
    };
    let (outcome, reason) = match result {
        Ok(()) => ("ok", None),
        Err(error) => ("error", Some(error.to_string())),
    };
    let summary = measure.finish(outcome, reason.as_deref());
    measure
        .write_jsonl(path)
        .with_context(|| format!("writing measurement {}", path.display()))?;
    print_measure_line(path, &summary);
    Ok(Some(summary))
}

fn print_measure_line(path: &Path, summary: &MeasurementSummary) {
    let c = &summary.counters;
    println!(
        "measure[{}] {} -> {} elapsed={:.3}ms dominant={} journal_commit={:.3}ms file_flush={:.3}ms publish={:.3}ms ack_wait={:.3}ms socket_write={:.3}ms",
        summary.meta.direction,
        summary.meta.variant,
        path.display(),
        c.total_ns as f64 / 1_000_000.0,
        summary
            .analysis
            .dominant_exposed_wait
            .as_deref()
            .unwrap_or("inseparable"),
        c.journal_commit_ns as f64 / 1_000_000.0,
        c.file_flush_ns as f64 / 1_000_000.0,
        c.publish_ns as f64 / 1_000_000.0,
        c.ack_wait_ns as f64 / 1_000_000.0,
        c.socket_write_ns as f64 / 1_000_000.0,
    );
    println!("  {}", summary.analysis.statement);
}

fn receive(
    mode: Mode,
    listen: &str,
    out: &Path,
    identity_dir: &Path,
    peer: Option<&str>,
    checkpoint_mb: u64,
    checkpoint_timer_ms: u64,
    journal: Option<&Path>,
    measure_options: MeasureOptions,
) -> Result<()> {
    let listener = TcpListener::bind(listen).with_context(|| format!("binding {listen}"))?;
    println!("bench receiver listening on {}", listener.local_addr()?);
    let (mut stream, peer_addr) = listener.accept().context("accepting")?;
    stream.set_nodelay(true)?;
    let config = MeasureConfig {
        chunk_size: ftx_core::CHUNK_SIZE,
        checkpoint_bytes: checkpoint_mb.max(1) * 1024 * 1024,
        checkpoint_timer_ms,
        journal: journal.is_some(),
        ..Default::default()
    };
    let measure = if mode == Mode::Full {
        measure_handle(
            measure_options,
            "receive",
            format!(
                "peer={peer_addr};transport=tls;loopback={}",
                peer_addr.ip().is_loopback()
            ),
            config,
        )
    } else {
        if measure_options.path.is_some() {
            eprintln!("note: --measure records the full engine only; {mode:?} is a diagnostic control");
        }
        None
    };
    let start = Instant::now();
    let result: Result<()> = (|| {
        if mode == Mode::Raw {
            run_server(&mut stream, mode, out, checkpoint_mb, journal)?;
        } else {
            let identity = Identity::load_or_generate(identity_dir)?;
            let peer = peer.ok_or_else(|| anyhow::anyhow!("--peer is required for TLS modes"))?;
            let peer = ftx_transport::parse_fingerprint(peer)?;
            let mut tls = ftx_transport::accept(stream, identity, peer)?;
            if let Some(timeout) = tick_timeout(checkpoint_timer_ms) {
                tls.set_read_timeout(Some(timeout))
                    .context("setting TLS read timeout for checkpoint timer")?;
            }
            run_server_with(
                &mut tls,
                mode,
                out,
                checkpoint_mb,
                journal,
                measure.as_ref().map(|(_, handle)| Arc::clone(handle)),
                checkpoint_timer_ms,
            )?;
        }
        Ok(())
    })();
    finish_measure(&measure, &result)?;
    result?;
    report(mode, out, start.elapsed().as_secs_f64());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn send(
    mode: Mode,
    connect: &str,
    bind: Option<std::net::IpAddr>,
    file: &Path,
    identity_dir: &Path,
    peer: Option<&str>,
    checkpoint_mb: u64,
    journal: Option<&Path>,
    measure_options: MeasureOptions,
) -> Result<()> {
    let address: SocketAddr = connect
        .parse()
        .with_context(|| format!("invalid address {connect}"))?;
    let mut stream = match bind {
        Some(bind) => connect_bound(address, bind)?,
        None => TcpStream::connect_timeout(&address, Duration::from_secs(10))?,
    };
    stream.set_nodelay(true)?;
    let local_addr = stream.local_addr().ok();
    let config = MeasureConfig {
        chunk_size: ftx_core::CHUNK_SIZE,
        checkpoint_bytes: checkpoint_mb.max(1) * 1024 * 1024,
        checkpoint_timer_ms: 0,
        journal: journal.is_some(),
        ..Default::default()
    };
    let measure = if mode == Mode::Full {
        measure_handle(
            measure_options,
            "send",
            format!(
                "local={};peer={address};transport=tls;loopback={}",
                local_addr
                    .map(|addr| addr.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                address.ip().is_loopback()
            ),
            config,
        )
    } else {
        if measure_options.path.is_some() {
            eprintln!("note: --measure records the full engine only; {mode:?} is a diagnostic control");
        }
        None
    };
    let start = Instant::now();
    let result: Result<()> = (|| {
        if mode == Mode::Raw {
            run_client(&mut stream, mode, file, checkpoint_mb, journal)?;
        } else {
            let identity = Identity::load_or_generate(identity_dir)?;
            let peer = peer.ok_or_else(|| anyhow::anyhow!("--peer is required for TLS modes"))?;
            let peer = ftx_transport::parse_fingerprint(peer)?;
            let mut tls = ftx_transport::connect(stream, identity, peer)?;
            run_client_with(
                &mut tls,
                mode,
                file,
                checkpoint_mb,
                journal,
                measure.as_ref().map(|(_, handle)| Arc::clone(handle)),
            )?;
        }
        Ok(())
    })();
    finish_measure(&measure, &result)?;
    result?;
    report(mode, file, start.elapsed().as_secs_f64());
    Ok(())
}

fn report(mode: Mode, path: &Path, elapsed: f64) {
    let bytes = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    let label = if mode == Mode::Full { "file" } else { "output" };
    println!(
        "mode={mode:?} {label}={} bytes elapsed={elapsed:.3}s throughput={:.1} MiB/s",
        bytes,
        bytes as f64 / 1_048_576.0 / elapsed
    );
}

fn connect_bound(address: SocketAddr, bind_ip: std::net::IpAddr) -> Result<TcpStream> {
    if bind_ip.is_ipv4() != address.is_ipv4() {
        anyhow::bail!("--bind address family does not match the peer address");
    }
    let domain = if address.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.bind(&SocketAddr::new(bind_ip, 0).into())?;
    socket.connect(&address.into())?;
    socket.set_nodelay(true)?;
    Ok(socket.into())
}

fn hash_bench(path: &Path) -> Result<()> {
    let total = std::fs::metadata(path)?.len();
    let start = Instant::now();
    let sha = sha256_file(path)?;
    let sha_elapsed = start.elapsed().as_secs_f64();
    println!(
        "SHA-256: {:.1} MiB/s ({} bytes, digest {})",
        total as f64 / 1_048_576.0 / sha_elapsed,
        total,
        hex::encode(&sha[..8])
    );
    let start = Instant::now();
    let mut reader = BufReader::new(File::open(path)?);
    let mut buffer = vec![0u8; 4 * 1024 * 1024];
    let mut hasher = blake3::Hasher::new();
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "BLAKE3: {:.1} MiB/s (digest {})",
        total as f64 / 1_048_576.0 / elapsed,
        hex::encode(&digest.as_bytes()[..8])
    );
    Ok(())
}

fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().into())
}

fn compress_bench(path: &Path, megabytes: u64) -> Result<()> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut buffer = vec![0u8; 4 * 1024 * 1024];
    let mut remaining = megabytes * 1024 * 1024;
    let mut full_time = Duration::ZERO;
    let mut probe_time = Duration::ZERO;
    let mut full_bytes = 0usize;
    let mut probe_bytes = 0usize;
    while remaining > 0 {
        let want = buffer.len().min(remaining as usize);
        let mut read = 0;
        while read < want {
            let count = reader.read(&mut buffer[read..want])?;
            if count == 0 {
                break;
            }
            read += count;
        }
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        let start = Instant::now();
        let compressed = zstd::bulk::compress(chunk, 1)?;
        full_time += start.elapsed();
        let compressible = compressed.len() < chunk.len() * 95 / 100;
        let start = Instant::now();
        let probe_len = chunk.len().min(256 * 1024);
        let probe = zstd::bulk::compress(&chunk[..probe_len], 1)?;
        let skip = probe.len() >= probe_len * 95 / 100;
        if !skip {
            let _ = zstd::bulk::compress(chunk, 1)?;
        }
        probe_time += start.elapsed();
        full_bytes += if compressible {
            compressed.len()
        } else {
            chunk.len()
        };
        probe_bytes += if skip { chunk.len() } else { compressed.len() };
        remaining = remaining.saturating_sub(read as u64);
    }
    println!("full compress+send-size: {full_bytes} bytes in {full_time:.3?}");
    println!("probe decision+send-size: {probe_bytes} bytes in {probe_time:.3?}");
    Ok(())
}

#[derive(Debug, Clone)]
struct ArmSpec {
    label: String,
    checkpoint_mb: u64,
    timer_ms: u64,
}

#[derive(Debug, Clone)]
struct ArmRun {
    spec: ArmSpec,
    wall_s: f64,
    verified: bool,
    bytes: u64,
    sender: MeasurementSummary,
    receiver: MeasurementSummary,
    sender_events: PathBuf,
    receiver_events: PathBuf,
}

struct ArmAggregate<'a> {
    spec: &'a ArmSpec,
    median_wall_s: f64,
    min_wall_s: f64,
    max_wall_s: f64,
    throughput_mbs: f64,
    median_run: &'a ArmRun,
    run_count: usize,
}

fn lcg_next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state >> 11
}

/// Deterministic 95% bootstrap interval for the median of paired differences.
fn bootstrap_ci95_median(differences: &[f64]) -> Option<(f64, f64)> {
    if differences.len() < 2 {
        return None;
    }
    let mut state = 0x5EED_1234_ABCD_9876u64;
    let mut medians = Vec::with_capacity(2000);
    for _ in 0..2000 {
        let mut sample = Vec::with_capacity(differences.len());
        for _ in 0..differences.len() {
            let index = (lcg_next(&mut state) as usize) % differences.len();
            sample.push(differences[index]);
        }
        medians.push(median(&sample));
    }
    medians.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let low_index = (0.025 * medians.len() as f64) as usize;
    let high_index = ((0.975 * medians.len() as f64) as usize).min(medians.len() - 1);
    Some((medians[low_index], medians[high_index]))
}

fn parse_arms(text: &str) -> Result<Vec<ArmSpec>> {
    let mut arms = Vec::new();
    for raw in text.split(',').map(str::trim).filter(|item| !item.is_empty()) {
        let (label, spec) = raw
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("arm must be label=checkpoint_mb:timer_ms, got {raw}"))?;
        let (mb, ms) = spec
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("arm must be label=checkpoint_mb:timer_ms, got {raw}"))?;
        let label = label.trim();
        if label.is_empty() {
            anyhow::bail!("arm label cannot be empty");
        }
        if arms.iter().any(|arm: &ArmSpec| arm.label == label) {
            anyhow::bail!("duplicate arm label {label}");
        }
        arms.push(ArmSpec {
            label: label.to_string(),
            checkpoint_mb: mb.trim().parse().with_context(|| format!("bad checkpoint_mb in {raw}"))?,
            timer_ms: ms.trim().parse().with_context(|| format!("bad timer_ms in {raw}"))?,
        });
    }
    if arms.is_empty() {
        anyhow::bail!("at least one arm is required");
    }
    Ok(arms)
}

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    } else {
        sorted[middle]
    }
}

fn run_e01_arm(
    file: &Path,
    dir: &Path,
    spec: &ArmSpec,
    repeat: u32,
    tls: bool,
    bytes: u64,
) -> Result<ArmRun> {
    let tag = format!("{}-r{repeat}", spec.label);
    let out_dir = dir.join(format!("out-{tag}"));
    if out_dir.exists() {
        std::fs::remove_dir_all(&out_dir)?;
    }
    std::fs::create_dir_all(&out_dir)?;
    let file_name = file
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("source file has no name"))?;
    let output = out_dir.join(file_name);
    let recv_journal_path = dir.join(format!("recv-{tag}.sqlite"));
    let send_journal_path = dir.join(format!("send-{tag}.sqlite"));
    for journal in [&recv_journal_path, &send_journal_path] {
        let _ = std::fs::remove_file(journal);
        let _ = std::fs::remove_file(format!("{}-wal", journal.display()));
        let _ = std::fs::remove_file(format!("{}-shm", journal.display()));
    }
    let sender_events = dir.join(format!("sender-{tag}.jsonl"));
    let receiver_events = dir.join(format!("receiver-{tag}.jsonl"));
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let (receiver_identity, sender_identity) = if tls {
        (Some(Identity::generate()?), Some(Identity::generate()?))
    } else {
        (None, None)
    };
    let receiver_fingerprint = receiver_identity.as_ref().map(Identity::fingerprint);
    let sender_fingerprint = sender_identity.as_ref().map(Identity::fingerprint);
    let route = if tls { "tls-loopback" } else { "tcp-loopback" };
    let workload_id = format!("e01:{}:{bytes}", file_name.to_string_lossy());
    let recv_config = MeasureConfig {
        chunk_size: ftx_core::CHUNK_SIZE,
        checkpoint_bytes: spec.checkpoint_mb.max(1) * 1024 * 1024,
        checkpoint_timer_ms: spec.timer_ms,
        journal: true,
        ..Default::default()
    };
    let recv_measure = Arc::new(Measure::new(
        MeasureMeta {
            run_id: format!("e01-{tag}-recv"),
            variant: spec.label.clone(),
            direction: "receive".into(),
            route: route.into(),
            route_evidence: format!("peer={address};loopback=true;e01=checkpoint_interval_only"),
            workload_id: workload_id.clone(),
            seed: None,
        },
        recv_config.clone(),
    ));
    let recv_measure_thread = Arc::clone(&recv_measure);
    let recv_journal_thread = recv_journal_path.clone();
    let receiver_events_thread = receiver_events.clone();
    // Full mode takes a destination directory; the committed file keeps the source name.
    let destination_thread = out_dir.clone();
    let checkpoint_mb = spec.checkpoint_mb;
    let timer_ms = spec.timer_ms;
    let wall_start = Instant::now();
    let receiver = std::thread::spawn(move || -> Result<MeasurementSummary, String> {
        let (mut stream, _) = listener.accept().map_err(|error| format!("accept: {error}"))?;
        stream.set_nodelay(true).map_err(|error| error.to_string())?;
        let result: std::result::Result<(), String> = if let Some(identity) = receiver_identity {
            let peer = sender_fingerprint.ok_or_else(|| "missing sender fingerprint".to_string())?;
            let mut tls_stream = ftx_transport::accept(stream, identity, peer)
                .map_err(|error| format!("TLS accept: {error}"))?;
            if let Some(timeout) = tick_timeout(timer_ms) {
                tls_stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|error| error.to_string())?;
            }
            run_server_with(
                &mut tls_stream,
                Mode::Full,
                &destination_thread,
                checkpoint_mb,
                Some(&recv_journal_thread),
                Some(Arc::clone(&recv_measure_thread)),
                timer_ms,
            )
            .map_err(|error| error.to_string())
        } else {
            if let Some(timeout) = tick_timeout(timer_ms) {
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|error| error.to_string())?;
            }
            run_server_with(
                &mut stream,
                Mode::Full,
                &destination_thread,
                checkpoint_mb,
                Some(&recv_journal_thread),
                Some(Arc::clone(&recv_measure_thread)),
                timer_ms,
            )
            .map_err(|error| error.to_string())
        };
        let (outcome, reason) = match &result {
            Ok(()) => ("ok", None),
            Err(error) => ("error", Some(error.as_str())),
        };
        let summary = recv_measure_thread.finish(outcome, reason);
        recv_measure_thread
            .write_jsonl(&receiver_events_thread)
            .map_err(|error| format!("writing receiver measurement: {error}"))?;
        result?;
        Ok(summary)
    });

    let send_measure = Arc::new(Measure::new(
        MeasureMeta {
            run_id: format!("e01-{tag}-send"),
            variant: spec.label.clone(),
            direction: "send".into(),
            route: route.into(),
            route_evidence: format!("local->peer={address};loopback=true;e01=checkpoint_interval_only"),
            workload_id: workload_id.clone(),
            seed: None,
        },
        MeasureConfig {
            checkpoint_timer_ms: 0,
            ..recv_config.clone()
        },
    ));
    let send_result: std::result::Result<(), String> = (|| {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(10))
            .map_err(|error| error.to_string())?;
        stream.set_nodelay(true).map_err(|error| error.to_string())?;
        if let Some(identity) = sender_identity {
            let peer = receiver_fingerprint
                .ok_or_else(|| "missing receiver fingerprint".to_string())?;
            let mut tls_stream = ftx_transport::connect(stream, identity, peer)
                .map_err(|error| format!("TLS connect: {error}"))?;
            run_client_with(
                &mut tls_stream,
                Mode::Full,
                file,
                checkpoint_mb,
                Some(&send_journal_path),
                Some(Arc::clone(&send_measure)),
            )
            .map_err(|error| error.to_string())?;
        } else {
            run_client_with(
                &mut stream,
                Mode::Full,
                file,
                checkpoint_mb,
                Some(&send_journal_path),
                Some(Arc::clone(&send_measure)),
            )
            .map_err(|error| error.to_string())?;
        }
        Ok(())
    })();
    let (send_outcome, send_reason) = match &send_result {
        Ok(()) => ("ok", None),
        Err(error) => ("error", Some(error.as_str())),
    };
    let sender_summary = send_measure.finish(send_outcome, send_reason);
    send_measure
        .write_jsonl(&sender_events)
        .with_context(|| format!("writing sender measurement {}", sender_events.display()))?;
    let receiver_summary = receiver
        .join()
        .map_err(|_| anyhow::anyhow!("receiver thread panicked"))?
        .map_err(|error| anyhow::anyhow!(error))?;
    let wall_s = wall_start.elapsed().as_secs_f64();
    send_result.map_err(|error| anyhow::anyhow!(error))?;
    let source_digest = sha256_file(file)?;
    let output_digest = sha256_file(&output)?;
    let output_len = std::fs::metadata(&output)?.len();
    let verified = output_len == bytes && source_digest == output_digest;
    Ok(ArmRun {
        spec: spec.clone(),
        wall_s,
        verified,
        bytes,
        sender: sender_summary,
        receiver: receiver_summary,
        sender_events,
        receiver_events,
    })
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", other as u32)),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn opt_json(value: Option<&str>) -> String {
    match value {
        Some(value) => json_string(value),
        None => "null".into(),
    }
}

fn component_deltas(baseline: &ArmRun, arm: &ArmRun) -> Vec<(&'static str, i64)> {
    let b = &baseline;
    let a = &arm;
    vec![
        (
            "ack_wait",
            a.sender.counters.ack_wait_ns as i64 - b.sender.counters.ack_wait_ns as i64,
        ),
        (
            "verify_wait",
            a.sender.counters.verify_wait_ns as i64 - b.sender.counters.verify_wait_ns as i64,
        ),
        (
            "socket_write",
            a.sender.counters.socket_write_ns as i64 - b.sender.counters.socket_write_ns as i64,
        ),
        (
            "journal_commit",
            a.receiver.counters.journal_commit_ns as i64
                - b.receiver.counters.journal_commit_ns as i64,
        ),
        (
            "file_flush",
            a.receiver.counters.file_flush_ns as i64 - b.receiver.counters.file_flush_ns as i64,
        ),
        (
            "publish",
            a.receiver.counters.publish_ns as i64 - b.receiver.counters.publish_ns as i64,
        ),
        (
            "writer_queue_wait",
            a.receiver.counters.writer_queue_wait_ns as i64
                - b.receiver.counters.writer_queue_wait_ns as i64,
        ),
        (
            "socket_read",
            a.receiver.counters.socket_read_ns as i64 - b.receiver.counters.socket_read_ns as i64,
        ),
        (
            "file_write",
            a.receiver.counters.file_write_ns as i64 - b.receiver.counters.file_write_ns as i64,
        ),
        (
            "decode",
            a.receiver.counters.decode_ns as i64 - b.receiver.counters.decode_ns as i64,
        ),
        (
            "receiver_sha256",
            a.receiver.counters.receiver_sha256_ns as i64
                - b.receiver.counters.receiver_sha256_ns as i64,
        ),
    ]
}

fn run_e01(
    file: &Path,
    dir: &Path,
    arms_text: &str,
    repeat: u32,
    tls: bool,
    report: Option<&Path>,
) -> Result<()> {
    let arms = parse_arms(arms_text)?;
    let repeat = repeat.max(1);
    let bytes = std::fs::metadata(file)?.len();
    std::fs::create_dir_all(dir)?;
    let mut runs: Vec<ArmRun> = Vec::new();
    for round in 0..repeat {
        for spec in &arms {
            let run = run_e01_arm(file, dir, spec, round, tls, bytes)?;
            println!(
                "run arm={} repeat={} elapsed={:.3}s verified={} dominant={}",
                run.spec.label,
                round,
                run.wall_s,
                run.verified,
                run.receiver
                    .analysis
                    .dominant_exposed_wait
                    .as_deref()
                    .unwrap_or("inseparable")
            );
            if !run.verified {
                anyhow::bail!(
                    "E01 verification failed for arm {} repeat {round}",
                    run.spec.label
                );
            }
            runs.push(run);
        }
    }

    let mut aggregates: Vec<ArmAggregate<'_>> = Vec::new();
    for spec in &arms {
        let arm_runs: Vec<&ArmRun> = runs.iter().filter(|run| run.spec.label == spec.label).collect();
        let wall_values: Vec<f64> = arm_runs.iter().map(|run| run.wall_s).collect();
        let median_wall = median(&wall_values);
        let min_wall = wall_values.iter().copied().fold(f64::INFINITY, f64::min);
        let max_wall = wall_values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let mut sorted = arm_runs.clone();
        sorted.sort_by(|a, b| a.wall_s.partial_cmp(&b.wall_s).unwrap_or(std::cmp::Ordering::Equal));
        let median_run = sorted[sorted.len() / 2];
        aggregates.push(ArmAggregate {
            spec,
            median_wall_s: median_wall,
            min_wall_s: min_wall,
            max_wall_s: max_wall,
            throughput_mbs: bytes as f64 / 1_000_000.0 / median_wall.max(1e-9),
            median_run,
            run_count: arm_runs.len(),
        });
    }

    println!(
        "E01 checkpoint comparison: file={} bytes={} tls={} repeats={} (metrics from median-elapsed run per arm)",
        file.display(),
        bytes,
        tls,
        repeat
    );
    println!(
        "{:<12} {:>8} {:>8} {:>10} {:>9} {:>9} {:>9} {:>8} {:>11} {:>12} {:>11} {:>10} {:>10} {:>7} {:>6} {:<18} {:<18}",
        "arm",
        "ckpt_MiB",
        "timer_ms",
        "median_s",
        "min_s",
        "max_s",
        "MB/s(dec)",
        "verified",
        "ack_wait_ms",
        "sock_write_ms",
        "journal_ms",
        "flush_ms",
        "publish_ms",
        "timers",
        "wq_max",
        "sender_wait",
        "receiver_wait"
    );
    for aggregate in &aggregates {
        let run = aggregate.median_run;
        let sc = &run.sender.counters;
        let rc = &run.receiver.counters;
        println!(
            "{:<12} {:>8} {:>8} {:>10.3} {:>9.3} {:>9.3} {:>9.1} {:>8} {:>11.3} {:>12.3} {:>11.3} {:>10.3} {:>10.3} {:>7} {:>6} {:<18} {:<18}",
            aggregate.spec.label,
            aggregate.spec.checkpoint_mb,
            aggregate.spec.timer_ms,
            aggregate.median_wall_s,
            aggregate.min_wall_s,
            aggregate.max_wall_s,
            aggregate.throughput_mbs,
            run.verified,
            sc.ack_wait_ns as f64 / 1_000_000.0,
            sc.socket_write_ns as f64 / 1_000_000.0,
            rc.journal_commit_ns as f64 / 1_000_000.0,
            rc.file_flush_ns as f64 / 1_000_000.0,
            rc.publish_ns as f64 / 1_000_000.0,
            rc.timer_flush_count,
            rc.writer_depth_max,
            run.sender
                .analysis
                .dominant_exposed_wait
                .as_deref()
                .unwrap_or("inseparable"),
            run.receiver
                .analysis
                .dominant_exposed_wait
                .as_deref()
                .unwrap_or("inseparable")
        );
    }
    println!(
        "note: E01 table throughput is decimal MB/s (1,000,000 bytes/s) and checkpoints are MiB; sender socket_write includes payload transmission; receiver file_flush (writer thread) and journal_commit (reader thread) can overlap; unavailable counters are zero, never invented"
    );

    let baseline = &aggregates[0];
    let arm_count = arms.len();
    let mut comparisons_json = String::from("[");
    for (index, arm) in aggregates.iter().skip(1).enumerate() {
        let arm_index = index + 1;
        let base_run = baseline.median_run;
        let arm_run = arm.median_run;
        let delta_ms = (arm.median_wall_s - baseline.median_wall_s) * 1000.0;
        let delta_pct = if baseline.median_wall_s > 0.0 {
            (arm.median_wall_s - baseline.median_wall_s) / baseline.median_wall_s * 100.0
        } else {
            0.0
        };
        let paired: Vec<f64> = (0..repeat as usize)
            .map(|round| {
                runs[round * arm_count + arm_index].wall_s - runs[round * arm_count].wall_s
            })
            .collect();
        let paired_median_ms = median(&paired) * 1000.0;
        let paired_pct = if baseline.median_wall_s > 0.0 {
            paired_median_ms / (baseline.median_wall_s * 1000.0) * 100.0
        } else {
            0.0
        };
        let ci = bootstrap_ci95_median(&paired);
        let ci_includes_zero = ci.map(|(lo, hi)| lo <= 0.0 && hi >= 0.0).unwrap_or(true);
        let deltas = component_deltas(base_run, arm_run);
        let (largest_name, largest_delta) = deltas
            .iter()
            .max_by_key(|(_, delta)| delta.abs())
            .copied()
            .unwrap_or(("none", 0));
        let base_dominant = base_run
            .receiver
            .analysis
            .dominant_exposed_wait
            .as_deref()
            .unwrap_or("inseparable");
        let arm_dominant = arm_run
            .receiver
            .analysis
            .dominant_exposed_wait
            .as_deref()
            .unwrap_or("inseparable");
        let (separable, inconclusive, verdict) = if paired.len() < 5 {
            (
                false,
                true,
                format!(
                    "inconclusive: only {} pair(s), fewer than 5; observed median elapsed change {:+.1}% ({:+.1} ms); largest measured component change: {} ({:+.1} ms); dominant exposed wait baseline={}, {}={}",
                    paired.len(),
                    delta_pct,
                    delta_ms,
                    largest_name,
                    largest_delta as f64 / 1_000_000.0,
                    base_dominant,
                    arm.spec.label,
                    arm_dominant
                ),
            )
        } else if ci_includes_zero {
            let (lo, hi) = ci.unwrap_or((0.0, 0.0));
            (
                false,
                true,
                format!(
                    "inconclusive: paired 95% bootstrap CI for median elapsed difference includes 0 ({:+.1} to {:+.1} ms; paired median {:+.1} ms, {:+.1}% vs baseline median); the data cannot separate a checkpoint-interval effect on this case; dominant exposed wait baseline={}, {}={}",
                    lo * 1000.0,
                    hi * 1000.0,
                    paired_median_ms,
                    paired_pct,
                    base_dominant,
                    arm.spec.label,
                    arm_dominant
                ),
            )
        } else if paired_pct.abs() < 5.0 {
            let (lo, hi) = ci.unwrap_or((0.0, 0.0));
            (
                false,
                true,
                format!(
                    "data cannot separate a checkpoint-interval effect below the 5% threshold: paired median elapsed change {:+.1}% ({:+.1} ms), paired 95% CI {:+.1} to {:+.1} ms; dominant exposed wait baseline={}, {}={}",
                    paired_pct,
                    paired_median_ms,
                    lo * 1000.0,
                    hi * 1000.0,
                    base_dominant,
                    arm.spec.label,
                    arm_dominant
                ),
            )
        } else {
            let (lo, hi) = ci.unwrap_or((0.0, 0.0));
            (
                true,
                false,
                format!(
                    "separable: paired median elapsed changed {:+.1}% ({:+.1} ms), paired 95% bootstrap CI {:+.1} to {:+.1} ms; largest measured component change: {} ({:+.1} ms); dominant exposed wait baseline={}, {}={}",
                    paired_pct,
                    paired_median_ms,
                    lo * 1000.0,
                    hi * 1000.0,
                    largest_name,
                    largest_delta as f64 / 1_000_000.0,
                    base_dominant,
                    arm.spec.label,
                    arm_dominant
                ),
            )
        };
        let line = format!(
            "{} vs {}: {}",
            arm.spec.label, baseline.spec.label, verdict
        );
        println!("{line}");
        println!("  baseline analysis: {}", base_run.receiver.analysis.statement);
        println!("  {} analysis: {}", arm.spec.label, arm_run.receiver.analysis.statement);
        if index > 0 {
            comparisons_json.push(',');
        }
        let ci_json = match ci {
            Some((lo, hi)) => format!("[{:.3},{:.3}]", lo * 1000.0, hi * 1000.0),
            None => "null".into(),
        };
        comparisons_json.push_str(&format!(
            "{{\"baseline\":{},\"arm\":{},\"elapsed_delta_ms\":{:.3},\"elapsed_delta_pct\":{:.3},\"paired_median_delta_ms\":{:.3},\"pairs\":{},\"bootstrap_ci95_ms\":{},\"inconclusive\":{},\"separable\":{},\"largest_component\":{},\"largest_component_delta_ms\":{:.3},\"baseline_dominant_wait\":{},\"arm_dominant_wait\":{},\"verdict\":{}}}",
            json_string(&baseline.spec.label),
            json_string(&arm.spec.label),
            delta_ms,
            delta_pct,
            paired_median_ms,
            paired.len(),
            ci_json,
            inconclusive,
            separable,
            json_string(largest_name),
            largest_delta as f64 / 1_000_000.0,
            opt_json(base_run.receiver.analysis.dominant_exposed_wait.as_deref()),
            opt_json(arm_run.receiver.analysis.dominant_exposed_wait.as_deref()),
            json_string(&line)
        ));
    }
    comparisons_json.push(']');

    if let Some(report_path) = report {
        let mut arms_json = String::from("[");
        for (index, aggregate) in aggregates.iter().enumerate() {
            if index > 0 {
                arms_json.push(',');
            }
            let run = aggregate.median_run;
            let sc = &run.sender.counters;
            let rc = &run.receiver.counters;
            arms_json.push_str(&format!(
                "{{\"label\":{},\"checkpoint_mb\":{},\"timer_ms\":{},\"repeats\":{},\"elapsed_s\":{:.6},\"elapsed_min_s\":{:.6},\"elapsed_max_s\":{:.6},\"throughput_mb_s\":{:.3},\"verified\":{},\"bytes\":{},\"sender_events\":{},\"receiver_events\":{},\"sender_durations_ns\":{{\"total\":{},\"prepare\":{},\"source_read\":{},\"hash_blake3\":{},\"hash_sha256\":{},\"codec_probe\":{},\"codec_compress\":{},\"encode\":{},\"socket_write\":{},\"ack_wait\":{},\"verify_wait\":{}}},\"receiver_durations_ns\":{{\"total\":{},\"socket_read\":{},\"decode\":{},\"receiver_blake3\":{},\"receiver_sha256\":{},\"file_write\":{},\"writer_queue_wait\":{},\"file_flush\":{},\"journal_commit\":{},\"verify\":{},\"publish\":{},\"commit_rename\":{}}},\"sender_counts\":{{\"acks\":{},\"ack_waits\":{},\"chunks_raw\":{},\"chunks_zstd\":{},\"source_reads\":{}}},\"receiver_counts\":{{\"chunks_received\":{},\"frames_read\":{},\"timer_ticks\":{},\"timer_flushes\":{},\"file_flushes\":{},\"journal_commits\":{},\"journal_commit_rows\":{},\"writer_depth_samples\":{},\"writer_depth_sum\":{},\"writer_depth_max\":{}}},\"sender_analysis\":{{\"dominant_exposed_wait\":{},\"dominant_share_pct\":{:.3},\"statement\":{}}},\"receiver_analysis\":{{\"dominant_exposed_wait\":{},\"dominant_share_pct\":{:.3},\"statement\":{}}}}}",
                json_string(&aggregate.spec.label),
                aggregate.spec.checkpoint_mb,
                aggregate.spec.timer_ms,
                aggregate.run_count,
                aggregate.median_wall_s,
                aggregate.min_wall_s,
                aggregate.max_wall_s,
                aggregate.throughput_mbs,
                run.verified,
                run.bytes,
                json_string(&run.sender_events.display().to_string()),
                json_string(&run.receiver_events.display().to_string()),
                sc.total_ns,
                sc.prepare_ns,
                sc.source_read_ns,
                sc.hash_blake3_ns,
                sc.hash_sha256_ns,
                sc.codec_probe_ns,
                sc.codec_compress_ns,
                sc.encode_ns,
                sc.socket_write_ns,
                sc.ack_wait_ns,
                sc.verify_wait_ns,
                rc.total_ns,
                rc.socket_read_ns,
                rc.decode_ns,
                rc.receiver_blake3_ns,
                rc.receiver_sha256_ns,
                rc.file_write_ns,
                rc.writer_queue_wait_ns,
                rc.file_flush_ns,
                rc.journal_commit_ns,
                rc.verify_ns,
                rc.publish_ns,
                rc.commit_rename_ns,
                sc.ack_count,
                sc.ack_wait_count,
                sc.codec_raw_chunks,
                sc.codec_zstd_chunks,
                sc.source_read_count,
                rc.chunks_received,
                rc.frames_read,
                rc.timer_ticks,
                rc.timer_flush_count,
                rc.file_flush_count,
                rc.journal_commit_count,
                rc.journal_commit_rows,
                rc.writer_depth_samples,
                rc.writer_depth_sum,
                rc.writer_depth_max,
                opt_json(run.sender.analysis.dominant_exposed_wait.as_deref()),
                run.sender.analysis.dominant_share_pct,
                json_string(&run.sender.analysis.statement),
                opt_json(run.receiver.analysis.dominant_exposed_wait.as_deref()),
                run.receiver.analysis.dominant_share_pct,
                json_string(&run.receiver.analysis.statement)
            ));
        }
        arms_json.push(']');
        let json = format!(
            "{{\"schema_version\":1,\"experiment\":\"E01\",\"file\":{},\"bytes\":{},\"tls\":{},\"repeats\":{},\"arms\":{},\"comparisons\":{},\"note\":\"Same case; only checkpoint interval (and optional timer) differs between arms. Raw per-stage events are in sender_events and receiver_events.\"}}",
            json_string(&file.display().to_string()),
            bytes,
            tls,
            repeat,
            arms_json,
            comparisons_json
        );
        std::fs::write(report_path, json)
            .with_context(|| format!("writing report {}", report_path.display()))?;
        println!("report -> {}", report_path.display());
    }
    Ok(())
}
