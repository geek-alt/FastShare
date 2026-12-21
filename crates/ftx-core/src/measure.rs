//! Opt-in measurement for the FTX transfer engine.
//!
//! The ticket asks for stage timings without changing default behaviour: every
//! entry point here is inert unless the caller installs a `Measure` handle in
//! `SendConfig` or `ReceiveConfig`. Results are emitted as local JSON Lines
//! records (one envelope per stage transition plus a final summary) so a
//! separate evaluator can recompute the verdict from immutable raw events.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

/// Schema version for measurement JSON Lines records.
pub const MEASURE_SCHEMA_VERSION: u32 = 1;
/// A wait component must explain at least this share of engine elapsed time
/// before it is named as dominant. Below it the report says the data cannot
/// separate a dominant wait.
pub const DOMINANT_SHARE_THRESHOLD_PCT: f64 = 5.0;

/// Run identity and context attached to every event.
#[derive(Debug, Clone)]
pub struct MeasureMeta {
    pub run_id: String,
    pub variant: String,
    pub direction: String,
    pub route: String,
    pub route_evidence: String,
    pub workload_id: String,
    pub seed: Option<u64>,
}

impl Default for MeasureMeta {
    fn default() -> Self {
        Self {
            run_id: format!("run-{}", std::process::id()),
            variant: "baseline".into(),
            direction: "unknown".into(),
            route: "loopback".into(),
            route_evidence: "unspecified".into(),
            workload_id: "unspecified".into(),
            seed: None,
        }
    }
}

/// Configuration snapshot recorded with the run.
#[derive(Debug, Clone)]
pub struct MeasureConfig {
    pub chunk_size: u32,
    pub checkpoint_bytes: u64,
    pub checkpoint_timer_ms: u64,
    pub ack_window_chunks: usize,
    pub writer_queue_chunks: usize,
    pub compression: bool,
    pub journal: bool,
}

impl Default for MeasureConfig {
    fn default() -> Self {
        Self {
            chunk_size: 4 * 1024 * 1024,
            checkpoint_bytes: 64 * 1024 * 1024,
            checkpoint_timer_ms: 0,
            ack_window_chunks: 16,
            writer_queue_chunks: 4,
            compression: true,
            journal: false,
        }
    }
}

/// Raw counters. All durations are nanoseconds on the local monotonic clock.
/// Unavailable counters stay at zero and are emitted as zero (never invented).
#[derive(Debug, Clone, Default)]
pub struct Counters {
    pub total_ns: u64,
    pub prepare_ns: u64,
    // Sender
    pub source_read_ns: u64,
    pub source_read_bytes: u64,
    pub source_read_count: u64,
    pub hash_blake3_ns: u64,
    pub hash_sha256_ns: u64,
    pub codec_probe_ns: u64,
    pub codec_probe_count: u64,
    pub codec_compress_ns: u64,
    pub codec_compress_count: u64,
    pub codec_raw_chunks: u64,
    pub codec_zstd_chunks: u64,
    pub uncompressed_bytes: u64,
    pub wire_payload_bytes: u64,
    pub encode_ns: u64,
    pub socket_write_ns: u64,
    pub socket_write_bytes: u64,
    pub socket_write_count: u64,
    pub ack_wait_ns: u64,
    pub ack_wait_count: u64,
    pub ack_count: u64,
    pub verify_wait_ns: u64,
    // Receiver
    pub socket_read_ns: u64,
    pub socket_read_bytes: u64,
    pub socket_read_count: u64,
    pub timer_ticks: u64,
    pub frames_read: u64,
    pub chunks_received: u64,
    pub decode_ns: u64,
    pub decode_count: u64,
    pub receiver_blake3_ns: u64,
    pub receiver_sha256_ns: u64,
    pub file_write_ns: u64,
    pub file_write_bytes: u64,
    pub writer_queue_wait_ns: u64,
    pub writer_depth_samples: u64,
    pub writer_depth_sum: u64,
    pub writer_depth_max: u64,
    pub file_flush_ns: u64,
    pub file_flush_count: u64,
    pub timer_flush_count: u64,
    pub journal_commit_ns: u64,
    pub journal_commit_count: u64,
    pub journal_commit_rows: u64,
    pub verify_ns: u64,
    pub publish_ns: u64,
    pub commit_rename_ns: u64,
}

/// One measured wait or phase in the dominance analysis.
#[derive(Debug, Clone)]
pub struct WaitComponent {
    pub name: &'static str,
    pub ns: u64,
    pub share_pct: f64,
}

/// Derived verdict for a single run.
#[derive(Debug, Clone)]
pub struct Analysis {
    pub dominant_exposed_wait: Option<String>,
    pub dominant_share_pct: f64,
    pub separable: bool,
    pub statement: String,
    pub components: Vec<WaitComponent>,
}

/// Final summary for a run.
#[derive(Debug, Clone)]
pub struct MeasurementSummary {
    pub meta: MeasureMeta,
    pub config: MeasureConfig,
    pub counters: Counters,
    pub analysis: Analysis,
    pub result: String,
    pub reason: Option<String>,
}

#[derive(Debug)]
struct Inner {
    events: Vec<String>,
    counters: Counters,
    finished: Option<MeasurementSummary>,
}

/// Measurement handle. Cheap to ignore when not installed.
#[derive(Debug)]
pub struct Measure {
    meta: MeasureMeta,
    config: MeasureConfig,
    start: Instant,
    inner: Mutex<Inner>,
}

impl Measure {
    /// Create a handle and record the `run_start` event.
    pub fn new(meta: MeasureMeta, config: MeasureConfig) -> Self {
        let measure = Self {
            meta,
            config,
            start: Instant::now(),
            inner: Mutex::new(Inner {
                events: Vec::new(),
                counters: Counters::default(),
                finished: None,
            }),
        };
        let line = measure.event_line("run_start", "running", None);
        measure.lock().events.push(line);
        measure
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Nanoseconds since the measurement handle was created.
    pub fn elapsed_ns(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }

    /// Update raw counters. This is the only hot-path entry point.
    pub fn update(&self, update: impl FnOnce(&mut Counters)) {
        let mut inner = self.lock();
        update(&mut inner.counters);
    }

    /// Snapshot raw counters without finishing the run.
    pub fn snapshot(&self) -> Counters {
        self.lock().counters.clone()
    }

    /// Append one stage-transition event.
    pub fn stage(&self, stage: &str, result: &str, reason: Option<&str>) {
        let line = self.event_line(stage, result, reason);
        self.lock().events.push(line);
    }

    /// Compute the verdict, record `run_summary` and return the summary.
    /// Calling this more than once returns the first summary unchanged.
    pub fn finish(&self, result: &str, reason: Option<&str>) -> MeasurementSummary {
        let elapsed = self.elapsed_ns();
        let mut inner = self.lock();
        if let Some(summary) = &inner.finished {
            return summary.clone();
        }
        inner.counters.total_ns = elapsed;
        let analysis = analyze(&inner.counters);
        let summary = MeasurementSummary {
            meta: self.meta.clone(),
            config: self.config.clone(),
            counters: inner.counters.clone(),
            analysis,
            result: result.to_string(),
            reason: reason.map(str::to_string),
        };
        let line = self.summary_line(&summary, elapsed);
        inner.events.push(line);
        inner.finished = Some(summary.clone());
        summary
    }

    /// Summary if `finish` has been called.
    pub fn summary(&self) -> Option<MeasurementSummary> {
        self.lock().finished.clone()
    }

    /// Write all collected events (including the summary when finished) as JSON Lines.
    pub fn write_jsonl(&self, path: &Path) -> io::Result<()> {
        let inner = self.lock();
        let mut file = File::create(path)?;
        for line in &inner.events {
            file.write_all(line.as_bytes())?;
            file.write_all(b"\n")?;
        }
        file.flush()
    }

    fn bytes_json(&self, counters: &Counters) -> String {
        format!(
            "{{\"wire_payload\":{},\"uncompressed\":{},\"source_read\":{},\"socket_write\":{},\"socket_read\":{},\"file_write\":{}}}",
            counters.wire_payload_bytes,
            counters.uncompressed_bytes,
            counters.source_read_bytes,
            counters.socket_write_bytes,
            counters.socket_read_bytes,
            counters.file_write_bytes
        )
    }

    fn resources_json(&self, counters: &Counters) -> String {
        format!(
            "{{\"chunk_size\":{},\"checkpoint_bytes\":{},\"checkpoint_timer_ms\":{},\"ack_window_chunks\":{},\"writer_queue_chunks\":{},\"max_writer_depth\":{},\"timer_flushes\":{},\"journal_commits\":{}}}",
            self.config.chunk_size,
            self.config.checkpoint_bytes,
            self.config.checkpoint_timer_ms,
            self.config.ack_window_chunks,
            self.config.writer_queue_chunks,
            counters.writer_depth_max,
            counters.timer_flush_count,
            counters.journal_commit_count
        )
    }

    fn config_json(&self) -> String {
        format!(
            "{{\"compression\":{},\"journal\":{}}}",
            self.config.compression, self.config.journal
        )
    }

    fn event_line(&self, stage: &str, result: &str, reason: Option<&str>) -> String {
        let t = self.elapsed_ns();
        let counters = self.lock().counters.clone();
        let seed = match self.meta.seed {
            Some(value) => value.to_string(),
            None => "null".into(),
        };
        format!(
            "{{\"schema_version\":{},\"type\":\"event\",\"run_id\":{},\"variant\":{},\"seed\":{},\"direction\":{},\"route\":{},\"route_evidence\":{},\"workload_id\":{},\"t_monotonic_ns\":{},\"stage\":{},\"bytes\":{},\"resources\":{},\"config\":{},\"result\":{},\"reason_code\":{}}}",
            MEASURE_SCHEMA_VERSION,
            json_string(&self.meta.run_id),
            json_string(&self.meta.variant),
            seed,
            json_string(&self.meta.direction),
            json_string(&self.meta.route),
            json_string(&self.meta.route_evidence),
            json_string(&self.meta.workload_id),
            t,
            json_string(stage),
            self.bytes_json(&counters),
            self.resources_json(&counters),
            self.config_json(),
            json_string(result),
            json_optional(reason)
        )
    }

    fn summary_line(&self, summary: &MeasurementSummary, elapsed: u64) -> String {
        let c = &summary.counters;
        let seed = match summary.meta.seed {
            Some(value) => value.to_string(),
            None => "null".into(),
        };
        let durations = format!(
            "{{\"total\":{},\"prepare\":{},\"source_read\":{},\"hash_blake3\":{},\"hash_sha256\":{},\"codec_probe\":{},\"codec_compress\":{},\"encode\":{},\"socket_write\":{},\"ack_wait\":{},\"verify_wait\":{},\"socket_read\":{},\"decode\":{},\"receiver_blake3\":{},\"receiver_sha256\":{},\"file_write\":{},\"writer_queue_wait\":{},\"file_flush\":{},\"journal_commit\":{},\"verify\":{},\"publish\":{},\"commit_rename\":{}}}",
            c.total_ns,
            c.prepare_ns,
            c.source_read_ns,
            c.hash_blake3_ns,
            c.hash_sha256_ns,
            c.codec_probe_ns,
            c.codec_compress_ns,
            c.encode_ns,
            c.socket_write_ns,
            c.ack_wait_ns,
            c.verify_wait_ns,
            c.socket_read_ns,
            c.decode_ns,
            c.receiver_blake3_ns,
            c.receiver_sha256_ns,
            c.file_write_ns,
            c.writer_queue_wait_ns,
            c.file_flush_ns,
            c.journal_commit_ns,
            c.verify_ns,
            c.publish_ns,
            c.commit_rename_ns
        );
        let counts = format!(
            "{{\"source_reads\":{},\"codec_probes\":{},\"codec_compress\":{},\"raw_chunks\":{},\"zstd_chunks\":{},\"socket_writes\":{},\"socket_reads\":{},\"ack_waits\":{},\"acks\":{},\"frames_read\":{},\"chunks_received\":{},\"decode\":{},\"writer_depth_samples\":{},\"writer_depth_sum\":{},\"writer_depth_max\":{},\"timer_ticks\":{},\"timer_flushes\":{},\"file_flushes\":{},\"journal_commits\":{},\"journal_commit_rows\":{}}}",
            c.source_read_count,
            c.codec_probe_count,
            c.codec_compress_count,
            c.codec_raw_chunks,
            c.codec_zstd_chunks,
            c.socket_write_count,
            c.socket_read_count,
            c.ack_wait_count,
            c.ack_count,
            c.frames_read,
            c.chunks_received,
            c.decode_count,
            c.writer_depth_samples,
            c.writer_depth_sum,
            c.writer_depth_max,
            c.timer_ticks,
            c.timer_flush_count,
            c.file_flush_count,
            c.journal_commit_count,
            c.journal_commit_rows
        );
        let mut components = String::from("[");
        for (index, component) in summary.analysis.components.iter().enumerate() {
            if index > 0 {
                components.push(',');
            }
            components.push_str(&format!(
                "{{\"name\":{},\"ns\":{},\"share_pct\":{:.3}}}",
                json_string(component.name),
                component.ns,
                component.share_pct
            ));
        }
        components.push(']');
        let dominant = match &summary.analysis.dominant_exposed_wait {
            Some(name) => json_string(name),
            None => "null".into(),
        };
        let analysis = format!(
            "{{\"dominant_exposed_wait\":{},\"dominant_share_pct\":{:.3},\"separable\":{},\"threshold_pct\":{:.1},\"statement\":{},\"components\":{}}}",
            dominant,
            summary.analysis.dominant_share_pct,
            summary.analysis.separable,
            DOMINANT_SHARE_THRESHOLD_PCT,
            json_string(&summary.analysis.statement),
            components
        );
        format!(
            "{{\"schema_version\":{},\"type\":\"summary\",\"run_id\":{},\"variant\":{},\"seed\":{},\"direction\":{},\"route\":{},\"route_evidence\":{},\"workload_id\":{},\"t_monotonic_ns\":{},\"stage\":\"run_summary\",\"bytes\":{},\"resources\":{},\"config\":{},\"result\":{},\"reason_code\":{},\"durations_ns\":{},\"counts\":{},\"analysis\":{}}}",
            MEASURE_SCHEMA_VERSION,
            json_string(&summary.meta.run_id),
            json_string(&summary.meta.variant),
            seed,
            json_string(&summary.meta.direction),
            json_string(&summary.meta.route),
            json_string(&summary.meta.route_evidence),
            json_string(&summary.meta.workload_id),
            elapsed,
            self.bytes_json(c),
            self.resources_json(c),
            self.config_json(),
            json_string(&summary.result),
            json_optional(summary.reason.as_deref()),
            durations,
            counts,
            analysis
        )
    }
}

/// Derive the dominant exposed wait from measured counters.
///
/// Only blocking/wait components are candidates. Data-path phases such as
/// source reads and payload encoding are reported but not called "waits".
/// `socket_write` is a candidate because it is the sender's observed stall,
/// with the explicit caveat that it also contains ordinary transmission time.
pub fn analyze(counters: &Counters) -> Analysis {
    let total = counters.total_ns.max(1) as f64;
    let raw: [(&'static str, u64); 7] = [
        ("ack_wait", counters.ack_wait_ns),
        ("verify_wait", counters.verify_wait_ns),
        ("socket_write", counters.socket_write_ns),
        ("journal_commit", counters.journal_commit_ns),
        ("file_flush", counters.file_flush_ns),
        ("publish", counters.publish_ns),
        ("writer_queue_wait", counters.writer_queue_wait_ns),
    ];
    let components: Vec<WaitComponent> = raw
        .iter()
        .map(|(name, ns)| WaitComponent {
            name,
            ns: *ns,
            share_pct: *ns as f64 * 100.0 / total,
        })
        .collect();
    let dominant = components
        .iter()
        .max_by_key(|component| component.ns)
        .cloned()
        .unwrap_or(WaitComponent {
            name: "none",
            ns: 0,
            share_pct: 0.0,
        });
    let separable = dominant.ns > 0 && dominant.share_pct >= DOMINANT_SHARE_THRESHOLD_PCT;
    let (dominant_exposed_wait, statement) = if separable {
        (
            Some(dominant.name.to_string()),
            format!(
                "dominant exposed wait: {} ({:.1}% of engine elapsed, {:.3} ms of {:.3} ms); socket_write includes payload transmission, and writer-thread file_flush can overlap reader-thread journal_commit",
                dominant.name,
                dominant.share_pct,
                dominant.ns as f64 / 1_000_000.0,
                counters.total_ns as f64 / 1_000_000.0
            ),
        )
    } else {
        (
            None,
            format!(
                "no single exposed wait reaches {:.1}% of engine elapsed; the data cannot separate a dominant wait on this run (largest candidate {} at {:.1}%)",
                DOMINANT_SHARE_THRESHOLD_PCT, dominant.name, dominant.share_pct
            ),
        )
    };
    Analysis {
        dominant_exposed_wait,
        dominant_share_pct: dominant.share_pct,
        separable,
        statement,
        components,
    }
}

fn json_optional(value: Option<&str>) -> String {
    match value {
        Some(value) => json_string(value),
        None => "null".into(),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_style_handle_records_events_and_summary() {
        let meta = MeasureMeta {
            run_id: "test-run".into(),
            variant: "candidate".into(),
            direction: "receive".into(),
            route: "tcp-loopback".into(),
            route_evidence: "peer=127.0.0.1".into(),
            workload_id: "unit".into(),
            seed: Some(7),
        };
        let config = MeasureConfig {
            checkpoint_bytes: 32 * 1024 * 1024,
            checkpoint_timer_ms: 2000,
            journal: true,
            ..Default::default()
        };
        let measure = Measure::new(meta, config);
        measure.stage("transfer_start", "running", None);
        measure.update(|c| {
            c.journal_commit_ns = 250_000;
            c.file_flush_ns = 100_000;
            c.socket_write_ns = 400_000;
        });
        let summary = measure.finish("ok", None);
        assert_eq!(summary.analysis.dominant_exposed_wait.as_deref(), Some("socket_write"));
        assert!(summary.analysis.dominant_share_pct >= DOMINANT_SHARE_THRESHOLD_PCT);
        assert_eq!(summary.counters.socket_write_ns, 400_000);
        assert_eq!(summary.counters.journal_commit_ns, 250_000);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.jsonl");
        measure.write_jsonl(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("\"stage\":\"run_start\""));
        assert!(lines[1].contains("\"stage\":\"transfer_start\""));
        assert!(lines[2].contains("\"type\":\"summary\""));
        assert!(lines[2].contains("\"dominant_exposed_wait\":\"socket_write\""));
        assert!(lines[2].contains("\"checkpoint_bytes\":33554432"));
    }

    #[test]
    fn small_waits_are_reported_as_inseparable() {
        let mut counters = Counters::default();
        counters.total_ns = 1_000_000_000;
        counters.ack_wait_ns = 10_000_000;
        counters.journal_commit_ns = 5_000_000;
        let analysis = analyze(&counters);
        assert!(!analysis.separable);
        assert!(analysis.dominant_exposed_wait.is_none());
        assert!(analysis.statement.contains("cannot separate"));
    }

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(json_string("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        assert_eq!(json_optional(None), "null");
    }
}
