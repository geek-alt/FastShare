//! Isolated experimental M5/E08 offline reuse example.
//!
//! Scope and honest labelling:
//! - Offline, synthetic, local files only. There is no socket, no FTX frame, and
//!   no wire-format change anywhere in this file.
//! - Three strategies are compared on the same deterministic fixtures:
//!     1. full_copy          - read the new source and write every byte literally
//!     2. exact_reuse        - whole-file SHA-256 comparison of an authorized base;
//!                             on equality, copy the verified base locally
//!     3. serial_cdc_reuse   - experimental serial Gear-hash content-defined
//!                             chunking (normalized masks, prototype SplitMix64
//!                             Gear table) with strong BLAKE3 per chunk
//! - The chunker is NOT the pinned production FastCDC implementation and its
//!   parameter-set IDs / golden offsets belong only to this prototype. It is
//!   not compatible with any production delta format. Parallel boundary
//!   checks, streaming match pages and parallel reconstruction are later E08
//!   stages and are deliberately not claimed here.
//! - Memory is bounded: fixed working buffers, one chunk buffer per side, and a
//!   capped in-memory chunk index that spills sorted runs to local disk and is
//!   merged with bounded fan-in when the cap is exceeded. A counting global
//!   allocator reports peak heap bytes per run.
//! - Every run publishes to a distinct staging file, renames it to the
//!   destination, and then an independent reader recomputes SHA-256 over both
//!   the source and the published destination.
//! - JSON Lines stage events and a config snapshot are written locally. A
//!   separate evaluator function re-reads those raw records and independently
//!   re-hashes each destination.
//!
//! Run:
//!   cargo run --release -p ftx-bench --example e08_delta_offline -- --size-mib 8 --pairs 3
//!   cargo run --release -p ftx-bench --example e08_delta_offline -- --evaluate target/e08-offline/<run-id>
//!   cargo run --release -p ftx-bench --example e08_delta_offline -- --self-test
//!   cargo test -p ftx-bench --example e08_delta_offline

use std::alloc::{GlobalAlloc, Layout, System};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Counting global allocator (peak heap per run)
// ---------------------------------------------------------------------------

struct CountingAlloc;

static HEAP_CURRENT: AtomicUsize = AtomicUsize::new(0);
static HEAP_PEAK: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn heap_add(delta: usize) {
    let now = HEAP_CURRENT.fetch_add(delta, AtomicOrdering::Relaxed).wrapping_add(delta);
    let mut peak = HEAP_PEAK.load(AtomicOrdering::Relaxed);
    while now > peak {
        match HEAP_PEAK.compare_exchange_weak(
            peak,
            now,
            AtomicOrdering::Relaxed,
            AtomicOrdering::Relaxed,
        ) {
            Ok(_) => break,
            Err(observed) => peak = observed,
        }
    }
}

#[inline]
fn heap_sub(delta: usize) {
    let _ = HEAP_CURRENT.fetch_sub(delta, AtomicOrdering::Relaxed);
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            heap_add(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        heap_sub(layout.size());
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc_zeroed(layout);
        if !ptr.is_null() {
            heap_add(layout.size());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                heap_add(new_size - layout.size());
            } else {
                heap_sub(layout.size() - new_size);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn heap_current() -> usize {
    HEAP_CURRENT.load(AtomicOrdering::Relaxed)
}

fn heap_peak() -> usize {
    HEAP_PEAK.load(AtomicOrdering::Relaxed)
}

fn reset_heap_peak() {
    HEAP_PEAK.store(HEAP_CURRENT.load(AtomicOrdering::Relaxed), AtomicOrdering::Relaxed);
}

// ---------------------------------------------------------------------------
// Labels, constants and deterministic PRNG
// ---------------------------------------------------------------------------

const SCHEMA_VERSION: u32 = 1;
const EXPERIMENT_ID: &str = "M5/E08-offline-delta-reuse";
const ALGORITHM_LABEL: &str = "experimental serial Gear-hash content-defined chunking with normalized masks and a prototype SplitMix64 Gear table; NOT pinned FastCDC and NOT an FTX wire feature";
const DIRECTION: &str = "offline_local";
const ROUTE: &str = "local_filesystem";
const ROUTE_EVIDENCE: &str = "synthetic_local_files_only";

const VARIANT_FULL_COPY: &str = "full_copy";
const VARIANT_EXACT_REUSE: &str = "exact_reuse";
const VARIANT_SERIAL_CDC: &str = "serial_cdc_reuse";
const VARIANTS: [&str; 3] = [VARIANT_FULL_COPY, VARIANT_EXACT_REUSE, VARIANT_SERIAL_CDC];

const GEAR_SEED: u64 = 0x4530_3800_4745_4152; // "E08\0GEAR"

/// SplitMix64: small, deterministic, no external dependency.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }
}

fn mix64(a: u64, b: u64) -> u64 {
    Rng::new(a ^ b.rotate_left(32) ^ 0xD1B5_4A32_D192_ED03).next_u64()
}

// ---------------------------------------------------------------------------
// Experimental serial CDC prototype (NOT pinned FastCDC)
// ---------------------------------------------------------------------------

/// Prototype Gear table: 256 u64 values derived from a fixed SplitMix64 seed.
/// This is intentionally labelled as a prototype table, not FastCDC's table.
fn gear_table() -> [u64; 256] {
    let mut rng = Rng::new(GEAR_SEED);
    let mut table = [0u64; 256];
    for value in &mut table {
        *value = rng.next_u64();
    }
    table
}

#[derive(Clone, Copy, Debug)]
struct CdcParams {
    preset_id: &'static str,
    min_size: usize,
    normal_size: usize,
    max_size: usize,
    mask_s: u64,
    mask_l: u64,
}

fn cdc_preset(name: &str) -> Result<CdcParams> {
    let (preset_id, min_size, normal_size, max_size): (&'static str, usize, usize, usize) = match name {
        "mixed" | "mixed-16k-64k-256k" => {
            ("proto-gear-nc-16k-64k-256k-v1", 16 * 1024, 64 * 1024, 256 * 1024)
        }
        "large" | "large-64k-256k-1024k" => (
            "proto-gear-nc-64k-256k-1024k-v1",
            64 * 1024,
            256 * 1024,
            1024 * 1024,
        ),
        other => bail!("unknown preset '{other}' (expected 'mixed' or 'large')"),
    };
    if !normal_size.is_power_of_two() {
        bail!("prototype target size must be a power of two");
    }
    let bits = normal_size.trailing_zeros();
    if min_size == 0 || min_size >= normal_size || normal_size > max_size || max_size > 64 * 1024 * 1024 || bits < 4 || bits > 30 {
        bail!("invalid prototype CDC parameters");
    }
    // Normalized chunking level 1: harder mask before the target size, easier mask after it.
    let mask_s = (1u64 << (bits + 1)) - 1;
    let mask_l = (1u64 << (bits - 1)) - 1;
    Ok(CdcParams {
        preset_id,
        min_size,
        normal_size,
        max_size,
        mask_s,
        mask_l,
    })
}

/// Find the cut index for one chunk buffer. Returns a value in 1..=buf.len().
///
/// Prototype rule (published as a label, not as FastCDC conformance):
///   fp = 0; for each byte i (1-based): fp = (fp << 1) + GEAR[byte]
///   if i >= min_size: test (fp & mask) == 0, mask = mask_s if i < target else mask_l
///   stop at the first hit, otherwise cut at max_size or at EOF.
fn find_cut(buf: &[u8], params: &CdcParams, gear: &[u64; 256]) -> usize {
    debug_assert!(!buf.is_empty() && buf.len() <= params.max_size);
    let mut fp = 0u64;
    for (idx, &byte) in buf.iter().enumerate() {
        let i = idx + 1;
        fp = (fp << 1).wrapping_add(gear[byte as usize]);
        if i >= params.min_size {
            let mask = if i < params.normal_size { params.mask_s } else { params.mask_l };
            if fp & mask == 0 {
                return i;
            }
        }
    }
    buf.len()
}

/// Stream a file through the serial prototype chunker with fixed heap buffers.
fn for_each_chunk<F>(path: &Path, params: &CdcParams, mut on_chunk: F) -> Result<u64>
where
    F: FnMut(u64, &[u8]) -> Result<()>,
{
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let gear = gear_table();
    let mut buf = vec![0u8; params.max_size];
    let mut filled = 0usize;
    let mut offset = 0u64;
    loop {
        while filled < buf.len() {
            let n = file.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let cut = find_cut(&buf[..filled], params, &gear);
        on_chunk(offset, &buf[..cut])?;
        offset += cut as u64;
        buf.copy_within(cut..filled, 0);
        filled -= cut;
    }
    Ok(offset)
}

// ---------------------------------------------------------------------------
// Hashing and staging helpers
// ---------------------------------------------------------------------------

fn blake3_of(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Fresh-read SHA-256 over a file using one bounded 64 KiB buffer.
fn sha256_file(path: &Path) -> Result<([u8; 32], u64)> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().into(), total))
}

struct FinishedStaging {
    path: PathBuf,
    digest: [u8; 32],
    bytes: u64,
    literal_bytes: u64,
    reused_bytes: u64,
}

/// Staging writer that only accepts contiguous output in increasing absolute
/// offset order and advances SHA-256 only over that ordered output.
struct OrderedStaging {
    file: File,
    path: PathBuf,
    offset: u64,
    expected_len: u64,
    hasher: Sha256,
    literal_bytes: u64,
    reused_bytes: u64,
}

impl OrderedStaging {
    fn create(path: &Path, expected_len: u64) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(path).with_context(|| format!("creating staging {}", path.display()))?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            offset: 0,
            expected_len,
            hasher: Sha256::new(),
            literal_bytes: 0,
            reused_bytes: 0,
        })
    }

    fn write_next(&mut self, bytes: &[u8], from_base: bool) -> Result<()> {
        let end = self
            .offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| anyhow!("output offset overflow"))?;
        if end > self.expected_len {
            bail!("write beyond expected output length: {end} > {}", self.expected_len);
        }
        self.file.seek(SeekFrom::Start(self.offset))?;
        self.file.write_all(bytes)?;
        self.hasher.update(bytes);
        self.offset = end;
        if from_base {
            self.reused_bytes += bytes.len() as u64;
        } else {
            self.literal_bytes += bytes.len() as u64;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<FinishedStaging> {
        if self.offset != self.expected_len {
            bail!("output gap at finish: wrote {} of {} bytes", self.offset, self.expected_len);
        }
        self.file.flush()?;
        self.file.sync_all()?;
        let digest: [u8; 32] = self.hasher.finalize().into();
        Ok(FinishedStaging {
            path: self.path,
            digest,
            bytes: self.offset,
            literal_bytes: self.literal_bytes,
            reused_bytes: self.reused_bytes,
        })
    }
}

/// Publish staging to the destination. This experiment gives each variant its
/// own synthetic destination and replaces that destination on each pair.
fn publish_staging(staging: &Path, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    if dest.exists() {
        fs::remove_file(dest).with_context(|| format!("removing prior destination {}", dest.display()))?;
    }
    fs::rename(staging, dest)
        .with_context(|| format!("publishing {} -> {}", staging.display(), dest.display()))?;
    Ok(())
}

fn write_literals_from_source(
    source: &Path,
    staging_path: &Path,
    expected_len: u64,
    read_src: &mut u64,
) -> Result<FinishedStaging> {
    let mut src = File::open(source)?;
    let mut staging = OrderedStaging::create(staging_path, expected_len)?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        staging.write_next(&buf[..n], false)?;
        *read_src += n as u64;
    }
    staging.finish()
}

fn try_reuse_copy(
    base: &Path,
    staging_path: &Path,
    expected_len: u64,
    read_base: &mut u64,
) -> Result<Option<FinishedStaging>> {
    let mut src = match File::open(base) {
        Ok(file) => file,
        Err(_) => return Ok(None),
    };
    let mut staging = OrderedStaging::create(staging_path, expected_len)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut ok = true;
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                ok = false;
                break;
            }
        };
        *read_base += n as u64;
        if staging.write_next(&buf[..n], true).is_err() {
            ok = false;
            break;
        }
    }
    if !ok {
        drop(staging);
        let _ = fs::remove_file(staging_path);
        return Ok(None);
    }
    match staging.finish() {
        Ok(finished) => Ok(Some(finished)),
        Err(_) => {
            let _ = fs::remove_file(staging_path);
            Ok(None)
        }
    }
}

struct FinalCheck {
    ok: bool,
    sha_source: [u8; 32],
    sha_output: [u8; 32],
    bytes_read_source: u64,
}

fn final_sha256_check(
    source: &Path,
    dest: &Path,
    expected_len: u64,
    streamed: [u8; 32],
) -> Result<FinalCheck> {
    let (sha_source, source_len) = sha256_file(source)?;
    let (sha_output, output_len) = sha256_file(dest)?;
    let ok = streamed == sha_source
        && sha_source == sha_output
        && source_len == expected_len
        && output_len == expected_len;
    Ok(FinalCheck {
        ok,
        sha_source,
        sha_output,
        bytes_read_source: source_len,
    })
}

// ---------------------------------------------------------------------------
// Bounded chunk index: in-memory up to a cap, then sorted runs + bounded merge
// ---------------------------------------------------------------------------

const INDEX_FANIN: usize = 8;
const INDEX_IO_BUF: usize = 16 * 1024;
const INDEX_RECORD_BYTES: usize = 44;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IndexEntry {
    hash: [u8; 32],
    offset: u64,
    len: u32,
}

fn encode_entry(entry: &IndexEntry) -> [u8; INDEX_RECORD_BYTES] {
    let mut bytes = [0u8; INDEX_RECORD_BYTES];
    bytes[..32].copy_from_slice(&entry.hash);
    bytes[32..40].copy_from_slice(&entry.offset.to_le_bytes());
    bytes[40..44].copy_from_slice(&entry.len.to_le_bytes());
    bytes
}

fn decode_entry(bytes: &[u8; INDEX_RECORD_BYTES]) -> IndexEntry {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes[..32]);
    let mut off = [0u8; 8];
    off.copy_from_slice(&bytes[32..40]);
    let mut le = [0u8; 4];
    le.copy_from_slice(&bytes[40..44]);
    IndexEntry {
        hash,
        offset: u64::from_le_bytes(off),
        len: u32::from_le_bytes(le),
    }
}

fn write_entry<W: Write>(writer: &mut W, entry: &IndexEntry) -> io::Result<()> {
    writer.write_all(&encode_entry(entry))
}

fn read_entry<R: Read>(reader: &mut R) -> io::Result<Option<IndexEntry>> {
    let mut bytes = [0u8; INDEX_RECORD_BYTES];
    let mut filled = 0usize;
    while filled < INDEX_RECORD_BYTES {
        let n = reader.read(&mut bytes[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short index record"));
        }
        filled += n;
    }
    Ok(Some(decode_entry(&bytes)))
}

fn sort_dedup(entries: &mut Vec<IndexEntry>) {
    entries.sort_by(|a, b| {
        a.hash
            .cmp(&b.hash)
            .then(a.offset.cmp(&b.offset))
            .then(a.len.cmp(&b.len))
    });
    entries.dedup_by(|later, earlier| later.hash == earlier.hash);
}

/// Merge sorted runs with at most INDEX_FANIN open readers of fixed buffer size.
fn merge_runs(inputs: &[PathBuf], output: &Path) -> Result<u64> {
    let mut readers = Vec::with_capacity(inputs.len());
    let mut heads: Vec<Option<IndexEntry>> = Vec::with_capacity(inputs.len());
    for path in inputs {
        let mut reader = BufReader::with_capacity(INDEX_IO_BUF, File::open(path)?);
        let head = read_entry(&mut reader)?;
        readers.push(reader);
        heads.push(head);
    }
    let mut writer = BufWriter::with_capacity(INDEX_IO_BUF, File::create(output)?);
    let mut last_hash: Option<[u8; 32]> = None;
    let mut count = 0u64;
    loop {
        let mut best: Option<(usize, IndexEntry)> = None;
        for (i, head) in heads.iter().enumerate() {
            if let Some(entry) = head {
                let better = match &best {
                    None => true,
                    Some((_, current)) => {
                        (entry.hash, entry.offset, entry.len) < (current.hash, current.offset, current.len)
                    }
                };
                if better {
                    best = Some((i, *entry));
                }
            }
        }
        let Some((i, entry)) = best else { break };
        heads[i] = read_entry(&mut readers[i])?;
        if last_hash == Some(entry.hash) {
            continue;
        }
        last_hash = Some(entry.hash);
        write_entry(&mut writer, &entry)?;
        count += 1;
    }
    writer.flush()?;
    Ok(count)
}

struct ChunkIndex {
    cap_entries: usize,
    spill_dir: PathBuf,
    mem: Vec<IndexEntry>,
    runs: Vec<PathBuf>,
    next_run_id: u64,
    runs_written: u64,
}

impl ChunkIndex {
    fn new(cap_entries: usize, spill_dir: &Path) -> Result<Self> {
        if cap_entries < 2 {
            bail!("--index-entries must be at least 2");
        }
        Ok(Self {
            cap_entries,
            spill_dir: spill_dir.to_path_buf(),
            mem: Vec::new(),
            runs: Vec::new(),
            next_run_id: 0,
            runs_written: 0,
        })
    }

    fn add(&mut self, entry: IndexEntry) -> Result<()> {
        if self.mem.len() >= self.cap_entries {
            self.flush_mem_run()?;
        }
        self.mem.push(entry);
        Ok(())
    }

    fn flush_mem_run(&mut self) -> Result<()> {
        if self.mem.is_empty() {
            return Ok(());
        }
        sort_dedup(&mut self.mem);
        fs::create_dir_all(&self.spill_dir)?;
        let path = self.spill_dir.join(format!("run-{:06}.idx", self.next_run_id));
        self.next_run_id += 1;
        let mut writer = BufWriter::with_capacity(INDEX_IO_BUF, File::create(&path)?);
        for entry in &self.mem {
            write_entry(&mut writer, entry)?;
        }
        writer.flush()?;
        self.runs.push(path);
        self.runs_written += 1;
        self.mem.clear();
        Ok(())
    }

    fn finalize(mut self) -> Result<FinalIndex> {
        if self.runs.is_empty() {
            let mut entries = std::mem::take(&mut self.mem);
            sort_dedup(&mut entries);
            let count = entries.len() as u64;
            return Ok(FinalIndex {
                backing: IndexBacking::Memory(entries),
                record_count: count,
                mode: "in-memory",
                runs_written: 0,
            });
        }
        self.flush_mem_run()?;
        let mut runs = std::mem::take(&mut self.runs);
        while runs.len() > INDEX_FANIN {
            let mut next = Vec::new();
            for group in runs.chunks(INDEX_FANIN) {
                if group.len() == 1 {
                    next.push(group[0].clone());
                    continue;
                }
                let out = self.spill_dir.join(format!("merge-{:06}.idx", self.next_run_id));
                self.next_run_id += 1;
                merge_runs(group, &out)?;
                for old in group {
                    let _ = fs::remove_file(old);
                }
                next.push(out);
            }
            runs = next;
        }
        let final_path = self.spill_dir.join("index-sorted.idx");
        if runs.len() == 1 {
            let only = &runs[0];
            if fs::rename(only, &final_path).is_err() {
                fs::copy(only, &final_path)?;
            }
        } else {
            merge_runs(&runs, &final_path)?;
        }
        for old in &runs {
            let _ = fs::remove_file(old);
        }
        let count = fs::metadata(&final_path)?.len() / INDEX_RECORD_BYTES as u64;
        let file = File::open(&final_path)?;
        Ok(FinalIndex {
            backing: IndexBacking::Disk { file },
            record_count: count,
            mode: "spilled-sorted-file",
            runs_written: self.runs_written,
        })
    }
}

enum IndexBacking {
    Memory(Vec<IndexEntry>),
    Disk { file: File },
}

struct FinalIndex {
    backing: IndexBacking,
    record_count: u64,
    mode: &'static str,
    runs_written: u64,
}

impl FinalIndex {
    fn lookup(&mut self, hash: &[u8; 32], len: u32) -> Result<Option<(u64, u32)>> {
        let record_count = self.record_count;
        match &mut self.backing {
            IndexBacking::Memory(entries) => {
                let idx = entries.partition_point(|entry| entry.hash < *hash);
                if let Some(entry) = entries.get(idx) {
                    if entry.hash == *hash && entry.len == len {
                        return Ok(Some((entry.offset, entry.len)));
                    }
                }
                Ok(None)
            }
            IndexBacking::Disk { file } => {
                let mut lo = 0u64;
                let mut hi = record_count;
                let mut record = [0u8; INDEX_RECORD_BYTES];
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    file.seek(SeekFrom::Start(mid * INDEX_RECORD_BYTES as u64))?;
                    file.read_exact(&mut record)?;
                    let entry = decode_entry(&record);
                    match entry.hash.cmp(hash) {
                        Ordering::Less => lo = mid + 1,
                        Ordering::Greater => hi = mid,
                        Ordering::Equal => {
                            if entry.len == len {
                                return Ok(Some((entry.offset, entry.len)));
                            }
                            return Ok(None);
                        }
                    }
                }
                Ok(None)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Run metrics and JSONL events
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    AfterBaseAuthorized,
    AfterBaseIndexed,
    AfterBaseIdentityChecked,
}

type Hook<'a> = &'a mut dyn FnMut(Stage) -> Result<()>;

struct RunContext<'a> {
    run_id: &'a str,
    workload_id: &'a str,
    pair_index: usize,
    seed: u64,
    planned_pairs: usize,
    dest: &'a Path,
    temp_dir: &'a Path,
}

#[derive(Clone, Debug)]
struct StageRecord {
    stage: &'static str,
    elapsed_ms: f64,
    result: &'static str,
    reason_code: &'static str,
    literal_bytes: u64,
    reused_bytes: u64,
    bytes_read_source: u64,
    bytes_read_base: u64,
    bytes_written_staging: u64,
    peak_heap_bytes: u64,
}

#[derive(Clone, Debug)]
struct RunMetrics {
    run_id: String,
    workload_id: String,
    variant: &'static str,
    pair_index: usize,
    seed: u64,
    planned_pairs: usize,
    source_path: String,
    base_path: String,
    destination_path: String,
    source_bytes: u64,
    base_bytes: u64,
    literal_bytes: u64,
    reused_bytes: u64,
    bytes_read_source: u64,
    bytes_read_base: u64,
    bytes_written_staging: u64,
    base_chunks: u64,
    target_chunks: u64,
    matched_chunks: u64,
    fallback_chunks: u64,
    exact_match: Option<bool>,
    stale_detected: bool,
    result: &'static str,
    reason_code: &'static str,
    index_mode: &'static str,
    index_records: u64,
    index_limit_entries: usize,
    index_runs_written: u64,
    sha256_source: String,
    sha256_streamed_output: String,
    sha256_output: String,
    sha256_match: bool,
    published_verified: bool,
    total_ms: f64,
    peak_heap_bytes: u64,
    stages: Vec<StageRecord>,
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

#[allow(clippy::too_many_arguments)]
fn push_stage(
    stages: &mut Vec<StageRecord>,
    stage: &'static str,
    start: Instant,
    baseline: usize,
    result: &'static str,
    reason_code: &'static str,
    literal_bytes: u64,
    reused_bytes: u64,
    bytes_read_source: u64,
    bytes_read_base: u64,
    bytes_written_staging: u64,
) {
    stages.push(StageRecord {
        stage,
        elapsed_ms: elapsed_ms(start),
        result,
        reason_code,
        literal_bytes,
        reused_bytes,
        bytes_read_source,
        bytes_read_base,
        bytes_written_staging,
        peak_heap_bytes: heap_peak().saturating_sub(baseline) as u64,
    });
}

// ---------------------------------------------------------------------------
// Strategy 1: full copy
// ---------------------------------------------------------------------------

fn run_full_copy(ctx: &RunContext<'_>, source: &Path) -> Result<RunMetrics> {
    let start = Instant::now();
    let baseline = heap_current();
    reset_heap_peak();

    let source_bytes = fs::metadata(source)?.len();
    let mut stages = Vec::new();
    let staging_path = ctx.temp_dir.join("staging.bin");
    let mut staging = OrderedStaging::create(&staging_path, source_bytes)?;
    let mut src = File::open(source)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut read_src = 0u64;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        staging.write_next(&buf[..n], false)?;
        read_src += n as u64;
    }
    let finished = staging.finish()?;
    push_stage(
        &mut stages, "reconstruct_literals", start, baseline, "ok", "full_copy_literals",
        finished.literal_bytes, finished.reused_bytes, read_src, 0, finished.bytes,
    );
    publish_staging(&finished.path, ctx.dest)?;
    push_stage(
        &mut stages, "publish", start, baseline, "ok", "staging_renamed",
        finished.literal_bytes, finished.reused_bytes, read_src, 0, finished.bytes,
    );

    let check = final_sha256_check(source, ctx.dest, source_bytes, finished.digest)?;
    read_src += check.bytes_read_source;
    let sha256_match = check.ok;
    let result = if sha256_match { "ok" } else { "failed" };
    let reason = if sha256_match { "verified_sha256" } else { "sha256_mismatch" };
    push_stage(
        &mut stages, "independent_verify", start, baseline, result, reason,
        finished.literal_bytes, finished.reused_bytes, read_src, 0, finished.bytes,
    );
    let total_ms = elapsed_ms(start);
    let peak_heap_bytes = heap_peak().saturating_sub(baseline) as u64;
    let sha256_source = hex::encode(check.sha_source);
    let sha256_output = hex::encode(check.sha_output);
    let sha256_streamed_output = hex::encode(finished.digest);

    Ok(RunMetrics {
        run_id: ctx.run_id.to_string(),
        workload_id: ctx.workload_id.to_string(),
        variant: VARIANT_FULL_COPY,
        pair_index: ctx.pair_index,
        seed: ctx.seed,
        planned_pairs: ctx.planned_pairs,
        source_path: source.display().to_string(),
        base_path: String::new(),
        destination_path: ctx.dest.display().to_string(),
        source_bytes,
        base_bytes: 0,
        literal_bytes: finished.literal_bytes,
        reused_bytes: finished.reused_bytes,
        bytes_read_source: read_src,
        bytes_read_base: 0,
        bytes_written_staging: finished.bytes,
        base_chunks: 0,
        target_chunks: 0,
        matched_chunks: 0,
        fallback_chunks: 0,
        exact_match: None,
        stale_detected: false,
        result,
        reason_code: "full_copy_verified_or_failed",
        index_mode: "n/a",
        index_records: 0,
        index_limit_entries: 0,
        index_runs_written: 0,
        sha256_source,
        sha256_streamed_output,
        sha256_output,
        sha256_match,
        published_verified: sha256_match,
        total_ms,
        peak_heap_bytes,
        stages,
    })
}

// ---------------------------------------------------------------------------
// Strategy 2: whole-file exact match (SHA-256) with local copy-out of the base
// ---------------------------------------------------------------------------

fn run_exact_reuse(
    ctx: &RunContext<'_>,
    source: &Path,
    base: &Path,
    hook: Hook<'_>,
) -> Result<RunMetrics> {
    let start = Instant::now();
    let baseline = heap_current();
    reset_heap_peak();

    let mut stages = Vec::new();
    let mut read_src = 0u64;
    let mut read_base = 0u64;
    let staging_path = ctx.temp_dir.join("staging.bin");
    let _ = fs::remove_file(&staging_path);

    // Authorize the candidate base: whole-file SHA-256 + exact length.
    let base_auth = sha256_file(base);
    let (base_auth_sha, base_auth_len, base_available) = match base_auth {
        Ok((sha, len)) => {
            read_base += len;
            (Some(sha), Some(len), true)
        }
        Err(_) => (None, None, false),
    };
    let base_bytes = base_auth_len.unwrap_or(0);
    push_stage(
        &mut stages, "authorize_base", start, baseline,
        if base_available { "ok" } else { "fallback" },
        if base_available { "base_sha256_recorded" } else { "base_unavailable" },
        0, 0, 0, read_base, 0,
    );
    hook(Stage::AfterBaseAuthorized)?;

    // Hash the new source version.
    let (src_sha, src_len) = sha256_file(source)?;
    read_src += src_len;
    let source_bytes = src_len;

    let hashes_equal = base_available
        && base_auth_len == Some(src_len)
        && base_auth_sha.map(|sha| sha == src_sha).unwrap_or(false);

    let mut stale_detected = false;
    let mut exact_match = Some(hashes_equal);
    let reason_code: &'static str;
    let finished: FinishedStaging;

    if hashes_equal {
        let auth_len = base_auth_len.unwrap_or(0);
        let reuse_attempt = try_reuse_copy(base, &staging_path, auth_len, &mut read_base)?;
        match reuse_attempt {
            Some(copied) if copied.digest == src_sha && copied.bytes == src_len => {
                finished = copied;
                reason_code = "exact_whole_file_reuse";
            }
            _ => {
                // The authorized base changed/was removed between hashing and copy-out.
                stale_detected = true;
                exact_match = Some(false);
                let _ = fs::remove_file(&staging_path);
                finished = write_literals_from_source(source, &staging_path, src_len, &mut read_src)?;
                reason_code = "stale_base_copy_fallback";
            }
        }
    } else {
        finished = write_literals_from_source(source, &staging_path, src_len, &mut read_src)?;
        reason_code = if base_available { "no_exact_match" } else { "base_unavailable_fallback" };
    }

    let literal_bytes = finished.literal_bytes;
    let reused_bytes = finished.reused_bytes;
    push_stage(
        &mut stages, "reconstruct", start, baseline,
        if stale_detected { "fallback" } else { "ok" }, reason_code,
        literal_bytes, reused_bytes, read_src, read_base, finished.bytes,
    );
    publish_staging(&finished.path, ctx.dest)?;
    push_stage(
        &mut stages, "publish", start, baseline, "ok", "staging_renamed",
        literal_bytes, reused_bytes, read_src, read_base, finished.bytes,
    );

    let check = final_sha256_check(source, ctx.dest, source_bytes, finished.digest)?;
    read_src += check.bytes_read_source;
    let sha256_match = check.ok;
    let result = if sha256_match { "ok" } else { "failed" };
    let verify_reason = if sha256_match { "verified_sha256" } else { "sha256_mismatch" };
    push_stage(
        &mut stages, "independent_verify", start, baseline, result, verify_reason,
        literal_bytes, reused_bytes, read_src, read_base, finished.bytes,
    );
    let total_ms = elapsed_ms(start);
    let peak_heap_bytes = heap_peak().saturating_sub(baseline) as u64;
    let sha256_source = hex::encode(check.sha_source);
    let sha256_output = hex::encode(check.sha_output);
    let sha256_streamed_output = hex::encode(finished.digest);

    Ok(RunMetrics {
        run_id: ctx.run_id.to_string(),
        workload_id: ctx.workload_id.to_string(),
        variant: VARIANT_EXACT_REUSE,
        pair_index: ctx.pair_index,
        seed: ctx.seed,
        planned_pairs: ctx.planned_pairs,
        source_path: source.display().to_string(),
        base_path: base.display().to_string(),
        destination_path: ctx.dest.display().to_string(),
        source_bytes,
        base_bytes,
        literal_bytes,
        reused_bytes,
        bytes_read_source: read_src,
        bytes_read_base: read_base,
        bytes_written_staging: finished.bytes,
        base_chunks: 0,
        target_chunks: 0,
        matched_chunks: 0,
        fallback_chunks: 0,
        exact_match,
        stale_detected,
        result,
        reason_code,
        index_mode: "n/a",
        index_records: 0,
        index_limit_entries: 0,
        index_runs_written: 0,
        sha256_source,
        sha256_streamed_output,
        sha256_output,
        sha256_match,
        published_verified: sha256_match,
        total_ms,
        peak_heap_bytes,
        stages,
    })
}

// ---------------------------------------------------------------------------
// Strategy 3: serial prototype CDC chunk reuse
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn run_serial_cdc_reuse(
    ctx: &RunContext<'_>,
    source: &Path,
    base: &Path,
    params: &CdcParams,
    index_cap_entries: usize,
    hook: Hook<'_>,
) -> Result<RunMetrics> {
    let start = Instant::now();
    let baseline = heap_current();
    reset_heap_peak();

    let mut stages = Vec::new();
    let mut read_src = 0u64;
    let mut read_base = 0u64;

    fs::create_dir_all(ctx.temp_dir)?;
    let spill_dir = ctx.temp_dir.join("index-spill");
    let _ = fs::remove_dir_all(&spill_dir);
    fs::create_dir_all(&spill_dir)?;

    // ---- Stage 1: stream base -> chunks + bounded index + authorized SHA-256
    let mut index = ChunkIndex::new(index_cap_entries, &spill_dir)?;
    let mut base_hasher = Sha256::new();
    let mut base_chunks = 0u64;
    let index_scan = for_each_chunk(base, params, |offset, chunk| {
        base_hasher.update(chunk);
        let hash = blake3_of(chunk);
        index.add(IndexEntry {
            hash,
            offset,
            len: chunk.len() as u32,
        })?;
        base_chunks += 1;
        Ok(())
    });
    let base_available = index_scan.is_ok();
    let authorized_base_len = match &index_scan {
        Ok(total) => *total,
        Err(_) => 0,
    };
    read_base += authorized_base_len;
    let authorized_base_sha: Option<[u8; 32]> = if base_available {
        Some(base_hasher.finalize().into())
    } else {
        None
    };
    let mut final_index = index.finalize()?;
    let index_mode = final_index.mode;
    let index_records = final_index.record_count;
    let index_runs_written = final_index.runs_written;
    let base_bytes = authorized_base_len;

    push_stage(
        &mut stages, "index_base", start, baseline,
        if base_available { "ok" } else { "fallback" },
        if base_available { "base_chunked_and_sha256_recorded" } else { "base_unavailable" },
        0, 0, 0, read_base, 0,
    );
    hook(Stage::AfterBaseIndexed)?;

    // ---- Stage 2: recheck authorized base identity before reusing any byte
    let mut identity_ok = false;
    if base_available {
        if let Ok((sha, len)) = sha256_file(base) {
            read_base += len;
            identity_ok = len == authorized_base_len && Some(sha) == authorized_base_sha;
        }
    }
    let mut stale_detected = !identity_ok;
    push_stage(
        &mut stages, "verify_base_identity", start, baseline,
        if identity_ok { "ok" } else { "fallback" },
        if identity_ok { "base_identity_matches_authorized_sha256" } else { "stale_or_unavailable_base_identity" },
        0, 0, 0, read_base, 0,
    );
    hook(Stage::AfterBaseIdentityChecked)?;

    let mut base_file = if identity_ok { File::open(base).ok() } else { None };
    if identity_ok && base_file.is_none() {
        identity_ok = false;
        stale_detected = true;
    }

    // ---- Stage 3: stream target chunks, decide in order, reconstruct in order
    let source_bytes = fs::metadata(source)?.len();
    let staging_path = ctx.temp_dir.join("staging.bin");
    let _ = fs::remove_file(&staging_path);
    let mut staging = OrderedStaging::create(&staging_path, source_bytes)?;
    let mut base_buf = vec![0u8; params.max_size];
    let mut target_chunks = 0u64;
    let mut matched_chunks = 0u64;
    let mut fallback_chunks = 0u64;
    let mut chunk_mismatch = false;

    for_each_chunk(source, params, |_, chunk| {
        target_chunks += 1;
        read_src += chunk.len() as u64;
        let len = chunk.len() as u32;
        let mut used_base = false;
        let mut candidate_failed = false;
        if identity_ok {
            let hash = blake3_of(chunk);
            if let Some((base_offset, base_len)) = final_index.lookup(&hash, len)? {
                let n = base_len as usize;
                let mut verified = false;
                if let Some(file) = base_file.as_mut() {
                    let read_result = file
                        .seek(SeekFrom::Start(base_offset))
                        .and_then(|_| file.read_exact(&mut base_buf[..n]));
                    if read_result.is_ok() {
                        read_base += n as u64;
                        if n == chunk.len() && blake3_of(&base_buf[..n]) == hash {
                            verified = true;
                        }
                    }
                }
                if verified {
                    staging.write_next(&base_buf[..n], true)?;
                    matched_chunks += 1;
                    used_base = true;
                } else {
                    candidate_failed = true;
                    chunk_mismatch = true;
                }
            }
        }
        if !used_base {
            if candidate_failed {
                fallback_chunks += 1;
            }
            staging.write_next(chunk, false)?;
        }
        Ok(())
    })?;

    let finished = staging.finish()?;
    if chunk_mismatch {
        stale_detected = true;
    }
    let literal_bytes = finished.literal_bytes;
    let reused_bytes = finished.reused_bytes;
    let reason_code: &'static str = if chunk_mismatch {
        "stale_base_chunk_fallback"
    } else if !identity_ok {
        if base_available {
            "stale_base_identity_fallback"
        } else {
            "base_unavailable_fallback"
        }
    } else if target_chunks == 0 {
        "empty_file_verified"
    } else if matched_chunks == target_chunks && literal_bytes == 0 {
        "full_chunk_reuse"
    } else if matched_chunks == 0 {
        "zero_reuse"
    } else {
        "partial_reuse"
    };
    push_stage(
        &mut stages, "reconstruct", start, baseline,
        if stale_detected { "fallback" } else { "ok" }, reason_code,
        literal_bytes, reused_bytes, read_src, read_base, finished.bytes,
    );
    publish_staging(&finished.path, ctx.dest)?;
    push_stage(
        &mut stages, "publish", start, baseline, "ok", "staging_renamed",
        literal_bytes, reused_bytes, read_src, read_base, finished.bytes,
    );

    let check = final_sha256_check(source, ctx.dest, source_bytes, finished.digest)?;
    read_src += check.bytes_read_source;
    let sha256_match = check.ok;
    let result = if sha256_match { "ok" } else { "failed" };
    let verify_reason = if sha256_match { "verified_sha256" } else { "sha256_mismatch" };
    push_stage(
        &mut stages, "independent_verify", start, baseline, result, verify_reason,
        literal_bytes, reused_bytes, read_src, read_base, finished.bytes,
    );
    let total_ms = elapsed_ms(start);
    let peak_heap_bytes = heap_peak().saturating_sub(baseline) as u64;
    let sha256_source = hex::encode(check.sha_source);
    let sha256_output = hex::encode(check.sha_output);
    let sha256_streamed_output = hex::encode(finished.digest);

    Ok(RunMetrics {
        run_id: ctx.run_id.to_string(),
        workload_id: ctx.workload_id.to_string(),
        variant: VARIANT_SERIAL_CDC,
        pair_index: ctx.pair_index,
        seed: ctx.seed,
        planned_pairs: ctx.planned_pairs,
        source_path: source.display().to_string(),
        base_path: base.display().to_string(),
        destination_path: ctx.dest.display().to_string(),
        source_bytes,
        base_bytes,
        literal_bytes,
        reused_bytes,
        bytes_read_source: read_src,
        bytes_read_base: read_base,
        bytes_written_staging: finished.bytes,
        base_chunks,
        target_chunks,
        matched_chunks,
        fallback_chunks,
        exact_match: None,
        stale_detected,
        result,
        reason_code,
        index_mode,
        index_records,
        index_limit_entries: index_cap_entries,
        index_runs_written,
        sha256_source,
        sha256_streamed_output,
        sha256_output,
        sha256_match,
        published_verified: sha256_match,
        total_ms,
        peak_heap_bytes,
        stages,
    })
}

// ---------------------------------------------------------------------------
// JSONL event emission + minimal JSON field extraction for the evaluator
// ---------------------------------------------------------------------------

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn emit_run_events(out: &mut impl Write, m: &RunMetrics) -> Result<()> {
    let schema = SCHEMA_VERSION;
    let experiment = EXPERIMENT_ID;
    let run_id = json_escape(&m.run_id);
    let variant = m.variant;
    let seed = m.seed;
    let direction = DIRECTION;
    let route = ROUTE;
    let route_evidence = ROUTE_EVIDENCE;
    let workload_id = json_escape(&m.workload_id);
    let pair_index = m.pair_index;
    let planned_pairs = m.planned_pairs;

    for stage in &m.stages {
        let name = stage.stage;
        let ts = stage.elapsed_ms;
        let lit = stage.literal_bytes;
        let reused = stage.reused_bytes;
        let rds = stage.bytes_read_source;
        let rdb = stage.bytes_read_base;
        let wst = stage.bytes_written_staging;
        let peak = stage.peak_heap_bytes;
        let result = stage.result;
        let reason = stage.reason_code;
        writeln!(
            out,
            "{{\"schema_version\":{schema},\"experiment\":\"{experiment}\",\"run_id\":\"{run_id}\",\"variant\":\"{variant}\",\"seed\":{seed},\"direction\":\"{direction}\",\"route\":\"{route}\",\"route_evidence\":\"{route_evidence}\",\"workload_id\":\"{workload_id}\",\"pair_index\":{pair_index},\"planned_pairs\":{planned_pairs},\"stage\":\"{name}\",\"timestamp_monotonic_ms\":{ts:.3},\"byte_counters\":{{\"literal_bytes\":{lit},\"reused_bytes\":{reused},\"bytes_read_source\":{rds},\"bytes_read_base\":{rdb},\"bytes_written_staging\":{wst}}},\"resource_samples\":{{\"peak_heap_bytes\":{peak}}},\"result\":\"{result}\",\"reason_code\":\"{reason}\"}}"
        )?;
    }

    let source_path = json_escape(&m.source_path);
    let base_path = json_escape(&m.base_path);
    let destination_path = json_escape(&m.destination_path);
    let source_bytes = m.source_bytes;
    let base_bytes = m.base_bytes;
    let literal_bytes = m.literal_bytes;
    let reused_bytes = m.reused_bytes;
    let bytes_read_source = m.bytes_read_source;
    let bytes_read_base = m.bytes_read_base;
    let bytes_written_staging = m.bytes_written_staging;
    let base_chunks = m.base_chunks;
    let target_chunks = m.target_chunks;
    let matched_chunks = m.matched_chunks;
    let fallback_chunks = m.fallback_chunks;
    let exact_match_json = match m.exact_match {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    };
    let stale_detected = m.stale_detected;
    let index_mode = json_escape(m.index_mode);
    let index_records = m.index_records;
    let index_limit_entries = m.index_limit_entries;
    let index_runs_written = m.index_runs_written;
    let sha256_source = &m.sha256_source;
    let sha256_streamed_output = &m.sha256_streamed_output;
    let sha256_output = &m.sha256_output;
    let sha256_match = m.sha256_match;
    let published_verified = m.published_verified;
    let total_ms = m.total_ms;
    let peak_heap_bytes = m.peak_heap_bytes;
    let result = m.result;
    let reason_code = m.reason_code;
    writeln!(
        out,
        "{{\"schema_version\":{schema},\"experiment\":\"{experiment}\",\"run_id\":\"{run_id}\",\"variant\":\"{variant}\",\"seed\":{seed},\"direction\":\"{direction}\",\"route\":\"{route}\",\"route_evidence\":\"{route_evidence}\",\"workload_id\":\"{workload_id}\",\"pair_index\":{pair_index},\"planned_pairs\":{planned_pairs},\"stage\":\"run_complete\",\"timestamp_monotonic_ms\":{total_ms:.3},\"source_path\":\"{source_path}\",\"base_path\":\"{base_path}\",\"destination_path\":\"{destination_path}\",\"source_bytes\":{source_bytes},\"base_bytes\":{base_bytes},\"base_chunks\":{base_chunks},\"target_chunks\":{target_chunks},\"matched_chunks\":{matched_chunks},\"fallback_chunks\":{fallback_chunks},\"exact_match\":{exact_match_json},\"stale_detected\":{stale_detected},\"index_mode\":\"{index_mode}\",\"index_records\":{index_records},\"index_limit_entries\":{index_limit_entries},\"index_runs_written\":{index_runs_written},\"sha256_source\":\"{sha256_source}\",\"sha256_streamed_output\":\"{sha256_streamed_output}\",\"sha256_output\":\"{sha256_output}\",\"sha256_match\":{sha256_match},\"published_verified\":{published_verified},\"byte_counters\":{{\"literal_bytes\":{literal_bytes},\"reused_bytes\":{reused_bytes},\"bytes_read_source\":{bytes_read_source},\"bytes_read_base\":{bytes_read_base},\"bytes_written_staging\":{bytes_written_staging}}},\"resource_samples\":{{\"peak_heap_bytes\":{peak_heap_bytes}}},\"result\":\"{result}\",\"reason_code\":\"{reason_code}\"}}"
    )?;
    Ok(())
}

fn extract_json_string(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = line.find(&needle)? + needle.len();
    let bytes = line.as_bytes();
    let mut out = String::new();
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some(out);
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= bytes.len() {
                        return None;
                    }
                    let hex_digits = &line[i + 1..i + 5];
                    let code = u32::from_str_radix(hex_digits, 16).ok()?;
                    out.push(char::from_u32(code)?);
                    i += 4;
                }
                _ => return None,
            }
            i += 1;
        } else {
            let ch = line[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn extract_json_u64(line: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse().ok()
}

fn extract_json_bool(line: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\":");
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Read the simple string array written into config.json (workload ids).
fn extract_config_workloads(text: &str) -> Option<Vec<String>> {
    let key = "\"workloads\":";
    let start = text.find(key)? + key.len();
    let rest = text[start..].trim_start();
    let rest = rest.strip_prefix('[')?;
    let end = rest.find(']')?;
    let bytes = rest.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < end {
        if bytes[i] == b'"' {
            let s = i + 1;
            let mut j = s;
            while j < end && bytes[j] != b'"' {
                j += 1;
            }
            if j >= end {
                return None;
            }
            out.push(rest[s..j].to_string());
            i = j + 1;
        } else {
            i += 1;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Synthetic deterministic fixtures (local files only, streaming generation)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum WorkloadKind {
    Identical,
    /// One contiguous replaced region covering ~5% of bytes (centered).
    Reuse95,
    /// Two contiguous replaced regions covering ~50% of bytes total.
    Reuse50,
    ZeroReuseRecompressed,
    ShiftedInsertOneByte,
    RandomOverwrites,
}

struct Workload {
    id: &'static str,
    intended: &'static str,
    stale: bool,
    kind: WorkloadKind,
}

const WORKLOADS: &[Workload] = &[
    Workload { id: "identical", intended: "100% reusable", stale: false, kind: WorkloadKind::Identical },
    Workload { id: "reuse-95", intended: "~95% reusable (one centered 5% region replaced)", stale: false, kind: WorkloadKind::Reuse95 },
    Workload { id: "reuse-50", intended: "~50% reusable (two 25% regions replaced)", stale: false, kind: WorkloadKind::Reuse50 },
    Workload { id: "zero-reuse-recompressed", intended: "0% reusable (recompressed simulation)", stale: false, kind: WorkloadKind::ZeroReuseRecompressed },
    Workload { id: "shifted-insert-1b", intended: "shifted: +1 byte at start", stale: false, kind: WorkloadKind::ShiftedInsertOneByte },
    Workload { id: "random-overwrites", intended: "32 scattered overwrites (~8%)", stale: false, kind: WorkloadKind::RandomOverwrites },
    Workload { id: "stale-base", intended: "~50% before stale injection", stale: true, kind: WorkloadKind::Reuse50 },
];

fn fill_rng_bytes(rng: &mut Rng, out: &mut [u8]) {
    let mut i = 0usize;
    while i < out.len() {
        let word = rng.next_u64().to_le_bytes();
        let take = (out.len() - i).min(8);
        out[i..i + take].copy_from_slice(&word[..take]);
        i += take;
    }
}

fn generate_base(path: &Path, seed: u64, len: u64) -> Result<()> {
    let mut out = BufWriter::with_capacity(64 * 1024, File::create(path)?);
    let mut rng = Rng::new(seed);
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let n = remaining.min(buf.len() as u64) as usize;
        fill_rng_bytes(&mut rng, &mut buf[..n]);
        out.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    out.flush()?;
    Ok(())
}

fn copy_n<R: Read, W: Write>(reader: &mut R, writer: &mut W, mut remaining: u64) -> Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            bail!("unexpected end of base fixture while copying");
        }
        writer.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

fn write_random_bytes<W: Write>(writer: &mut W, rng: &mut Rng, mut remaining: u64) -> Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let n = remaining.min(buf.len() as u64) as usize;
        fill_rng_bytes(rng, &mut buf[..n]);
        writer.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

/// One streaming pass over base -> source, replacing merged ranges with fresh
/// deterministic bytes and copying everything else unchanged.
fn write_with_overwrites(
    base_path: &Path,
    source_path: &Path,
    mut ranges: Vec<(u64, u64)>,
    seed: u64,
) -> Result<()> {
    ranges.sort_by_key(|r| r.0);
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        if start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(base_path)?);
    let mut writer = BufWriter::with_capacity(64 * 1024, File::create(source_path)?);
    let mut pos = 0u64;
    for (start, end) in merged {
        if start > pos {
            copy_n(&mut reader, &mut writer, start - pos)?;
        }
        // Consume (skip) the replaced base bytes before writing the new bytes;
        // the output length stays equal to the base length.
        copy_n(&mut reader, &mut io::sink(), end - start)?;
        let mut rng = Rng::new(mix64(seed, start ^ 0x9E37_79B9_7F4A_7C15));
        write_random_bytes(&mut writer, &mut rng, end - start)?;
        pos = end;
    }
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    Ok(())
}

fn xor_keystream_copy(base_path: &Path, source_path: &Path, key_seed: u64) -> Result<()> {
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(base_path)?);
    let mut writer = BufWriter::with_capacity(64 * 1024, File::create(source_path)?);
    let mut rng = Rng::new(key_seed);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let mut i = 0usize;
        while i < n {
            let word = rng.next_u64().to_le_bytes();
            let take = (n - i).min(8);
            for k in 0..take {
                buf[i + k] ^= word[k];
            }
            i += take;
        }
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    Ok(())
}

fn shifted_insert_copy(base_path: &Path, source_path: &Path, prefix_byte: u8) -> Result<()> {
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(base_path)?);
    let mut writer = BufWriter::with_capacity(64 * 1024, File::create(source_path)?);
    writer.write_all(&[prefix_byte])?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    Ok(())
}

fn generate_source(
    workload: &Workload,
    base_path: &Path,
    source_path: &Path,
    seed: u64,
    len: u64,
    workload_index: usize,
) -> Result<()> {
    match workload.kind {
        WorkloadKind::Identical => {
            fs::copy(base_path, source_path)?;
        }
        WorkloadKind::Reuse95 => {
            // One contiguous replaced region of ~5% of bytes, centered.
            let each = (len * 5 / 100).min(len);
            let start = (len - each) / 2;
            let ranges = if each == 0 { Vec::new() } else { vec![(start, start + each)] };
            write_with_overwrites(base_path, source_path, ranges, mix64(seed, 0xAF12_0000 ^ workload_index as u64))?;
        }
        WorkloadKind::Reuse50 => {
            // Two contiguous replaced regions of ~25% each: [len/4, len/2) and [3len/4, len).
            let quarter = len / 4;
            let ranges = if quarter == 0 {
                Vec::new()
            } else {
                vec![(quarter, 2 * quarter), (3 * quarter, 4 * quarter)]
            };
            write_with_overwrites(base_path, source_path, ranges, mix64(seed, 0xAF12_0000 ^ workload_index as u64))?;
        }
        WorkloadKind::ZeroReuseRecompressed => {
            xor_keystream_copy(base_path, source_path, mix64(seed, 0x2EC0_0000 ^ workload_index as u64))?;
        }
        WorkloadKind::ShiftedInsertOneByte => {
            shifted_insert_copy(base_path, source_path, 0xA5)?;
        }
        WorkloadKind::RandomOverwrites => {
            if len == 0 {
                fs::copy(base_path, source_path)?;
            } else {
                let count = 32u64;
                let each = (len / 400).max(1).min(len);
                let mut rng = Rng::new(mix64(seed, 0x0F3A_0000 ^ workload_index as u64));
                let mut ranges = Vec::new();
                for _ in 0..count {
                    let pos = if len == each { 0 } else { rng.next_u64() % (len - each + 1) };
                    ranges.push((pos, pos + each));
                }
                write_with_overwrites(base_path, source_path, ranges, mix64(seed, 0x0F5A_0000 ^ workload_index as u64))?;
            }
        }
    }
    Ok(())
}

/// Mutate a base file in place at three interior regions (same length).
fn inject_stale_mutation(base: &Path, seed: u64, len: u64) -> Result<()> {
    if len == 0 {
        let mut file = OpenOptions::new().append(true).open(base)?;
        file.write_all(&[0xA5])?;
        file.flush()?;
        return Ok(());
    }
    let mut file = OpenOptions::new().write(true).open(base)?;
    let regions = 3u64;
    let each = (len / 64).clamp(1, 8192).min(len);
    for i in 0..regions {
        let span = len.saturating_sub(each);
        let pos = if span == 0 { 0 } else { span * (i + 1) / (regions + 1) };
        let mut rng = Rng::new(mix64(seed, i ^ 0x57A1_E000));
        let mut buf = vec![0u8; each as usize];
        fill_rng_bytes(&mut rng, &mut buf);
        file.seek(SeekFrom::Start(pos))?;
        file.write_all(&buf)?;
    }
    file.flush()?;
    Ok(())
}

fn copy_file(src: &Path, dst: &Path) -> Result<()> {
    fs::copy(src, dst).with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Suite configuration, execution and reporting
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct SuiteConfig {
    run_id: String,
    seed: u64,
    size_bytes: u64,
    pairs: usize,
    index_entries: usize,
    preset_name: String,
    workloads: Vec<String>,
}

fn write_config_snapshot(path: &Path, cfg: &SuiteConfig, params: &CdcParams) -> Result<()> {
    let selected: Vec<&Workload> = WORKLOADS
        .iter()
        .filter(|w| cfg.workloads.is_empty() || cfg.workloads.iter().any(|id| id == w.id))
        .collect();
    let workloads_json = selected
        .iter()
        .map(|w| format!("\"{}\"", json_escape(w.id)))
        .collect::<Vec<_>>()
        .join(",");
    let text = format!(
        "{{\n  \"schema_version\": {SCHEMA_VERSION},\n  \"experiment\": \"{EXPERIMENT_ID}\",\n  \"run_id\": \"{}\",\n  \"algorithm_label\": \"{}\",\n  \"seed\": {},\n  \"size_bytes\": {},\n  \"pairs\": {},\n  \"preset\": \"{}\",\n  \"preset_id\": \"{}\",\n  \"cdc_min_bytes\": {},\n  \"cdc_target_bytes\": {},\n  \"cdc_max_bytes\": {},\n  \"cdc_mask_s\": {},\n  \"cdc_mask_l\": {},\n  \"gear_seed_hex\": \"{:016x}\",\n  \"index_entry_budget\": {},\n  \"direction\": \"{DIRECTION}\",\n  \"route\": \"{ROUTE}\",\n  \"route_evidence\": \"{ROUTE_EVIDENCE}\",\n  \"workloads\": [{}],\n  \"network_wire_bytes\": null,\n  \"notes\": \"Offline synthetic local files only. No FTX wire change. Serial CDC prototype only; parallel boundary comparison, streaming match pages and parallel reconstruction are not implemented in this E08 stage.\"\n}}\n",
        json_escape(&cfg.run_id),
        json_escape(ALGORITHM_LABEL),
        cfg.seed,
        cfg.size_bytes,
        cfg.pairs,
        json_escape(&cfg.preset_name),
        params.preset_id,
        params.min_size,
        params.normal_size,
        params.max_size,
        params.mask_s,
        params.mask_l,
        GEAR_SEED,
        cfg.index_entries,
        workloads_json,
    );
    fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn execute_suite(cfg: &SuiteConfig, out_dir: &Path, verbose: bool) -> Result<EvalReport> {
    fs::create_dir_all(out_dir)?;
    let src_dir = out_dir.join("src");
    let dest_dir = out_dir.join("dest");
    let work_root = out_dir.join("work");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&dest_dir)?;
    fs::create_dir_all(&work_root)?;
    let params = cdc_preset(&cfg.preset_name)?;
    write_config_snapshot(&out_dir.join("config.json"), cfg, &params)?;

    let events_path = out_dir.join("events.jsonl");
    let mut events = BufWriter::new(File::create(&events_path)?);
    let mut results: Vec<RunMetrics> = Vec::new();

    if verbose {
        println!("=== M5/E08 offline reuse experiment (experimental; offline synthetic local files only; no FTX wire change) ===");
        println!("algorithm: {ALGORITHM_LABEL}");
        println!("           golden offsets / preset IDs below belong only to this prototype, not to production FastCDC");
        println!(
            "preset={} ({}) min={} target={} max={} mask_s=0x{:x} mask_l=0x{:x}",
            cfg.preset_name, params.preset_id, params.min_size, params.normal_size, params.max_size, params.mask_s, params.mask_l
        );
        println!(
            "run_id={} seed=0x{:x} size_bytes={} pairs={} index_entry_budget={}",
            cfg.run_id, cfg.seed, cfg.size_bytes, cfg.pairs, cfg.index_entries
        );
        println!(
            "policy note: this run uses pairs={}; spec section 13 suggests >=5 pairs to screen, >=30 pairs for promotion, >=100 observations for release p95 (small runs are screening/inconclusive only)",
            cfg.pairs
        );
        println!();
    }

    for (wi, workload) in WORKLOADS.iter().enumerate() {
        if !cfg.workloads.is_empty() && !cfg.workloads.iter().any(|id| id == workload.id) {
            continue;
        }
        let base_fixture = src_dir.join(format!("{}-base.bin", workload.id));
        let source_fixture = src_dir.join(format!("{}-source.bin", workload.id));
        let base_seed = mix64(cfg.seed, 0xBA5E_0000 ^ wi as u64);
        generate_base(&base_fixture, base_seed, cfg.size_bytes)?;
        generate_source(workload, &base_fixture, &source_fixture, cfg.seed, cfg.size_bytes, wi)?;
        let schema = SCHEMA_VERSION;
        let experiment = EXPERIMENT_ID;
        let run_id = json_escape(&cfg.run_id);
        let seed = cfg.seed;
        let direction = DIRECTION;
        let route = ROUTE;
        let route_evidence = ROUTE_EVIDENCE;
        let wid = json_escape(workload.id);
        let src_path_json = json_escape(&source_fixture.display().to_string());
        let base_path_json = json_escape(&base_fixture.display().to_string());
        writeln!(
            &mut events,
            "{{\"schema_version\":{schema},\"experiment\":\"{experiment}\",\"run_id\":\"{run_id}\",\"variant\":\"fixtures\",\"seed\":{seed},\"direction\":\"{direction}\",\"route\":\"{route}\",\"route_evidence\":\"{route_evidence}\",\"workload_id\":\"{wid}\",\"stage\":\"fixture_generated\",\"timestamp_monotonic_ms\":0.0,\"source_path\":\"{src_path_json}\",\"base_path\":\"{base_path_json}\",\"source_bytes\":{},\"byte_counters\":{{\"literal_bytes\":0,\"reused_bytes\":0,\"bytes_read_source\":0,\"bytes_read_base\":0,\"bytes_written_staging\":0}},\"resource_samples\":{{\"peak_heap_bytes\":null}},\"result\":\"ok\",\"reason_code\":\"deterministic_synthetic_fixture\"}}",
            cfg.size_bytes + if matches!(workload.kind, WorkloadKind::ShiftedInsertOneByte) { 1 } else { 0 }
        )?;

        for pair in 0..cfg.pairs {
            // Randomized paired order (spec section 13 D): baseline and candidates run in paired rounds.
            let mut order: Vec<&'static str> = VARIANTS.to_vec();
            let mut rng = Rng::new(mix64(cfg.seed ^ 0x0D3E_0000, ((wi as u64) << 32) ^ pair as u64));
            for i in (1..order.len()).rev() {
                let j = rng.next_usize(i + 1);
                order.swap(i, j);
            }
            for variant in order {
                let run_tag = format!("{}__{}__p{}", workload.id, variant, pair);
                let temp_dir = work_root.join(&run_tag);
                let _ = fs::remove_dir_all(&temp_dir);
                fs::create_dir_all(&temp_dir)?;
                let dest = dest_dir.join(format!("{}__{}.bin", workload.id, variant));
                let run_base = if workload.stale {
                    let copy = temp_dir.join("base-authorized.bin");
                    copy_file(&base_fixture, &copy)?;
                    copy
                } else {
                    base_fixture.clone()
                };
                let mut hook: Box<dyn FnMut(Stage) -> Result<()>> = if workload.stale {
                    let target = run_base.clone();
                    let seed = cfg.seed;
                    let len = cfg.size_bytes;
                    Box::new(move |stage: Stage| {
                        if matches!(stage, Stage::AfterBaseAuthorized | Stage::AfterBaseIndexed) {
                            inject_stale_mutation(&target, seed ^ 0x57A1_E000, len)?;
                        }
                        Ok(())
                    })
                } else {
                    Box::new(|_: Stage| Ok(()))
                };
                let ctx = RunContext {
                    run_id: &cfg.run_id,
                    workload_id: workload.id,
                    pair_index: pair,
                    seed: cfg.seed,
                    planned_pairs: cfg.pairs,
                    dest: &dest,
                    temp_dir: &temp_dir,
                };
                let outcome = match variant {
                    VARIANT_FULL_COPY => run_full_copy(&ctx, &source_fixture),
                    VARIANT_EXACT_REUSE => run_exact_reuse(&ctx, &source_fixture, &run_base, &mut *hook),
                    VARIANT_SERIAL_CDC => run_serial_cdc_reuse(
                        &ctx, &source_fixture, &run_base, &params, cfg.index_entries, &mut *hook,
                    ),
                    other => bail!("unknown variant {other}"),
                };
                let metrics = outcome.with_context(|| {
                    format!("strategy failed: workload={} variant={variant} pair={pair}", workload.id)
                })?;
                emit_run_events(&mut events, &metrics)?;
                results.push(metrics);
                let _ = fs::remove_dir_all(&temp_dir);
            }
        }
    }
    events.flush()?;
    drop(events);
    let _ = fs::remove_dir_all(&work_root);

    if verbose {
        print_run_report(cfg, &params, &results);
    }
    let report = evaluate_events_file(&events_path)?;
    if verbose {
        print_eval_report(&report, false);
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// Reporting helpers (median, nearest-rank p95, paired bootstrap CI)
// ---------------------------------------------------------------------------

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return f64::NAN;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

fn p95_nearest_rank(values: &[f64]) -> f64 {
    if values.is_empty() {
        return f64::NAN;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let rank = (0.95_f64 * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn bootstrap_ci_median(diffs: &[f64], seed: u64) -> (f64, f64) {
    if diffs.len() < 2 {
        return (f64::NAN, f64::NAN);
    }
    const RESAMPLES: usize = 2000;
    let mut rng = Rng::new(seed);
    let mut medians = Vec::with_capacity(RESAMPLES);
    let mut sample = vec![0.0f64; diffs.len()];
    for _ in 0..RESAMPLES {
        for slot in sample.iter_mut() {
            *slot = diffs[rng.next_usize(diffs.len())];
        }
        medians.push(median(&sample));
    }
    medians.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let lo_idx = (0.025 * medians.len() as f64).floor() as usize;
    let hi_idx = ((0.975 * medians.len() as f64).ceil() as usize).saturating_sub(1).min(medians.len() - 1);
    (medians[lo_idx], medians[hi_idx])
}

fn collect_runs<'a>(results: &'a [RunMetrics], workload: &str, variant: &str) -> Vec<&'a RunMetrics> {
    let mut runs: Vec<&RunMetrics> = results
        .iter()
        .filter(|m| m.workload_id == workload && m.variant == variant)
        .collect();
    runs.sort_by_key(|m| m.pair_index);
    runs
}

fn paired_diffs(results: &[RunMetrics], workload: &str, candidate: &str, baseline: &str) -> Vec<f64> {
    let base = collect_runs(results, workload, baseline);
    let cand = collect_runs(results, workload, candidate);
    let mut diffs = Vec::new();
    for c in &cand {
        if let Some(b) = base.iter().find(|b| b.pair_index == c.pair_index) {
            diffs.push(c.total_ms - b.total_ms);
        }
    }
    diffs
}

fn speed_verdict(n: usize, base_median_ms: f64, diff_median_ms: f64, ci_low: f64) -> &'static str {
    if n < 5 {
        return "inconclusive (screening needs >=5 pairs)";
    }
    let improvement = if base_median_ms > 0.0 { -diff_median_ms / base_median_ms } else { 0.0 };
    let positive = improvement >= 0.10 && ci_low > 0.0;
    if n < 30 {
        if positive { "screen-positive (promotion needs >=30 pairs and all gates)" } else { "not-supported at screening" }
    } else if positive {
        "promotion-eligible-by-pairs (still subject to all promotion gates)"
    } else {
        "not-supported"
    }
}

fn print_run_report(cfg: &SuiteConfig, params: &CdcParams, results: &[RunMetrics]) {
    println!(
        "{:<24} {:<30} {:<17} {:>2} {:>4} {:>10} {:>9} {:>11} {:>11} {:>11} {:<7} {:<18} {:>7}",
        "workload", "intended", "variant", "n", "fail", "median_ms", "p95_ms", "literal_B", "reused_B", "chunks_m/t", "stale", "index_mode", "sha256"
    );
    let mut max_peak = 0u64;
    for workload in WORKLOADS {
        if !cfg.workloads.is_empty() && !cfg.workloads.iter().any(|id| id == workload.id) {
            continue;
        }
        for variant in VARIANTS {
            let runs = collect_runs(results, workload.id, variant);
            if runs.is_empty() {
                continue;
            }
            let times: Vec<f64> = runs.iter().map(|m| m.total_ms).collect();
            let failures = runs.iter().filter(|m| m.result != "ok" || !m.sha256_match).count();
            let last = runs.last().unwrap();
            for m in &runs {
                max_peak = max_peak.max(m.peak_heap_bytes);
            }
            let chunk_label = if variant == VARIANT_SERIAL_CDC {
                format!("{}/{}", last.matched_chunks, last.target_chunks)
            } else {
                "-".to_string()
            };
            let stale_label = if variant == VARIANT_FULL_COPY { "-" } else if last.stale_detected { "yes" } else { "no" };
            let sha_label = if failures == 0 && last.sha256_match { "OK" } else { "FAIL" };
            println!(
                "{:<24} {:<30} {:<17} {:>2} {:>4} {:>10.3} {:>9.3} {:>11} {:>11} {:>11} {:<7} {:<18} {:>7}",
                workload.id,
                workload.intended,
                variant,
                runs.len(),
                failures,
                median(&times),
                p95_nearest_rank(&times),
                last.literal_bytes,
                last.reused_bytes,
                chunk_label,
                stale_label,
                last.index_mode,
                sha_label
            );
        }
    }
    println!();
    println!("paired differences (candidate - full_copy, same workload and pair; local monotonic clock):");
    println!(
        "{:<24} {:<17} {:>2} {:>15} {:>15} {:>12} {:>12}  {}",
        "workload", "candidate", "n", "median_diff_ms", "base_median_ms", "boot95_low", "boot95_high", "verdict"
    );
    for workload in WORKLOADS {
        if !cfg.workloads.is_empty() && !cfg.workloads.iter().any(|id| id == workload.id) {
            continue;
        }
        let base_runs = collect_runs(results, workload.id, VARIANT_FULL_COPY);
        let base_times: Vec<f64> = base_runs.iter().map(|m| m.total_ms).collect();
        let base_median = median(&base_times);
        for candidate in [VARIANT_EXACT_REUSE, VARIANT_SERIAL_CDC] {
            let diffs = paired_diffs(results, workload.id, candidate, VARIANT_FULL_COPY);
            if diffs.is_empty() {
                continue;
            }
            let diff_median = median(&diffs);
            let (ci_low, ci_high) = bootstrap_ci_median(&diffs, mix64(cfg.seed, 0xB007_57A9 ^ diffs.len() as u64));
            let verdict = speed_verdict(diffs.len(), base_median, diff_median, ci_low);
            let ci_low_s = if ci_low.is_nan() { "n/a".to_string() } else { format!("{ci_low:.3}") };
            let ci_high_s = if ci_high.is_nan() { "n/a".to_string() } else { format!("{ci_high:.3}") };
            println!(
                "{:<24} {:<17} {:>2} {:>15.3} {:>15.3} {:>12} {:>12}  {}",
                workload.id, candidate, diffs.len(), diff_median, base_median, ci_low_s, ci_high_s, verdict
            );
        }
    }
    println!();
    println!(
        "preset_id={} max_peak_heap_observed={} bytes; literal_bytes = output bytes taken from new source, reused_bytes = output bytes copied from verified base; no network bytes exist in this offline example",
        params.preset_id, max_peak
    );
    println!("note: exact_reuse copies the verified base locally (no reflink/hardlink modeled); serial_cdc_reuse is serial only");
    println!();
}

// ---------------------------------------------------------------------------
// Separate evaluator: reads JSONL records and re-hashes destinations fresh
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct EvalRecord {
    workload_id: String,
    variant: String,
    pair_index: usize,
    planned_pairs: usize,
    source_path: String,
    destination_path: String,
    source_bytes: u64,
    literal_bytes: u64,
    reused_bytes: u64,
    sha256_source: String,
    sha256_streamed_output: String,
    sha256_output: String,
    result: String,
    reason_code: String,
}

#[derive(Debug, Clone)]
struct EvalReport {
    passed: bool,
    runs_checked: usize,
    events_file: String,
    failures: Vec<String>,
}

fn print_eval_report(report: &EvalReport, verbose: bool) {
    if report.passed {
        println!(
            "evaluator: PASS - {} run_complete records independently re-hashed from source and destination files; SHA-256 equal, streamed SHA-256 equal, literal+reused == bytes, all results ok",
            report.runs_checked
        );
    } else {
        println!(
            "evaluator: FAIL - {} run_complete records checked, {} failures (events: {})",
            report.runs_checked,
            report.failures.len(),
            report.events_file
        );
        for failure in &report.failures {
            println!("  - {failure}");
        }
    }
    if verbose {
        println!("events_file={}", report.events_file);
    }
}

fn evaluate_run_path(path: &Path) -> Result<EvalReport> {
    let events = if path.is_dir() { path.join("events.jsonl") } else { path.to_path_buf() };
    evaluate_events_file(&events)
}

fn evaluate_events_file(events_path: &Path) -> Result<EvalReport> {
    let reader = BufReader::new(File::open(events_path).with_context(|| format!("opening {}", events_path.display()))?);
    let mut records: Vec<EvalRecord> = Vec::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if extract_json_string(&line, "stage").as_deref() != Some("run_complete") {
            continue;
        }
        let Some(workload_id) = extract_json_string(&line, "workload_id") else { bail!("run_complete missing workload_id"); };
        let Some(variant) = extract_json_string(&line, "variant") else { bail!("run_complete missing variant"); };
        let Some(source_path) = extract_json_string(&line, "source_path") else { bail!("run_complete missing source_path"); };
        let Some(destination_path) = extract_json_string(&line, "destination_path") else { bail!("run_complete missing destination_path"); };
        let Some(sha256_source) = extract_json_string(&line, "sha256_source") else { bail!("run_complete missing sha256_source"); };
        let Some(sha256_streamed_output) = extract_json_string(&line, "sha256_streamed_output") else { bail!("run_complete missing sha256_streamed_output"); };
        let Some(sha256_output) = extract_json_string(&line, "sha256_output") else { bail!("run_complete missing sha256_output"); };
        let Some(result) = extract_json_string(&line, "result") else { bail!("run_complete missing result"); };
        let Some(reason_code) = extract_json_string(&line, "reason_code") else { bail!("run_complete missing reason_code"); };
        let Some(source_bytes) = extract_json_u64(&line, "source_bytes") else { bail!("run_complete missing source_bytes"); };
        let Some(literal_bytes) = extract_json_u64(&line, "literal_bytes") else { bail!("run_complete missing literal_bytes"); };
        let Some(reused_bytes) = extract_json_u64(&line, "reused_bytes") else { bail!("run_complete missing reused_bytes"); };
        let Some(pair_index) = extract_json_u64(&line, "pair_index") else { bail!("run_complete missing pair_index"); };
        let Some(planned_pairs) = extract_json_u64(&line, "planned_pairs") else { bail!("run_complete missing planned_pairs"); };
        if extract_json_bool(&line, "sha256_match") != Some(true) {
            bail!("run_complete record for {workload_id}/{variant} pair {pair_index} does not report sha256_match=true");
        }
        records.push(EvalRecord {
            workload_id,
            variant,
            pair_index: pair_index as usize,
            planned_pairs: planned_pairs as usize,
            source_path,
            destination_path,
            source_bytes,
            literal_bytes,
            reused_bytes,
            sha256_source,
            sha256_streamed_output,
            sha256_output,
            result,
            reason_code,
        });
    }

    let mut failures = Vec::new();
    if records.is_empty() {
        failures.push("no run_complete records found".to_string());
    }
    let mut counts: HashMap<(String, String), usize> = HashMap::new();
    for rec in &records {
        let label = format!("{} [{} pair {}]", rec.workload_id, rec.variant, rec.pair_index);
        *counts.entry((rec.workload_id.clone(), rec.variant.clone())).or_default() += 1;

        let src_result = sha256_file(Path::new(&rec.source_path));
        let dst_result = sha256_file(Path::new(&rec.destination_path));
        match (src_result, dst_result) {
            (Ok((src_sha, src_len)), Ok((dst_sha, dst_len))) => {
                let src_hex = hex::encode(src_sha);
                let dst_hex = hex::encode(dst_sha);
                if src_len != rec.source_bytes || dst_len != rec.source_bytes {
                    failures.push(format!("{label}: length mismatch (recorded {}, source {}, destination {})", rec.source_bytes, src_len, dst_len));
                }
                if src_hex != rec.sha256_source {
                    failures.push(format!("{label}: recorded source SHA-256 does not match independent source hash"));
                }
                if rec.sha256_output != dst_hex || dst_hex != src_hex {
                    failures.push(format!("{label}: destination SHA-256 differs from source/recorded output"));
                }
                if rec.sha256_streamed_output != dst_hex {
                    failures.push(format!("{label}: streamed output SHA-256 differs from independent destination hash"));
                }
                if rec.literal_bytes.checked_add(rec.reused_bytes) != Some(dst_len) {
                    failures.push(format!("{label}: literal_bytes ({}) + reused_bytes ({}) != destination bytes ({})", rec.literal_bytes, rec.reused_bytes, dst_len));
                }
                if rec.result != "ok" {
                    failures.push(format!("{label}: result is '{}' (reason '{}')", rec.result, rec.reason_code));
                }
                if rec.variant == VARIANT_FULL_COPY && rec.reused_bytes != 0 {
                    failures.push(format!("{label}: full_copy reported reused_bytes={}", rec.reused_bytes));
                }
            }
            (Err(err), _) | (_, Err(err)) => {
                failures.push(format!("{label}: independent hashing failed: {err:#}"));
            }
        }
    }
    for ((workload, variant), count) in &counts {
        let planned = records
            .iter()
            .find(|r| &r.workload_id == workload && &r.variant == variant)
            .map(|r| r.planned_pairs)
            .unwrap_or(0);
        if *count != planned {
            failures.push(format!("coverage: {workload}/{variant} has {count} records, planned {planned}"));
        }
    }
    // If the immutable config snapshot sits beside the events file, also require
    // every configured workload to have every strategy for every planned pair.
    if let Some(parent) = events_path.parent() {
        if let Ok(text) = fs::read_to_string(parent.join("config.json")) {
            if let (Some(planned), Some(workloads)) = (extract_json_u64(&text, "pairs"), extract_config_workloads(&text)) {
                for workload in workloads {
                    for variant in VARIANTS {
                        let n = counts.get(&(workload.clone(), variant.to_string())).copied().unwrap_or(0);
                        if n != planned as usize {
                            failures.push(format!("coverage: {workload}/{variant} has {n} run_complete records, config planned {planned}"));
                        }
                    }
                }
            }
        }
    }
    Ok(EvalReport {
        passed: failures.is_empty(),
        runs_checked: records.len(),
        events_file: events_path.display().to_string(),
        failures,
    })
}

// ---------------------------------------------------------------------------
// Shared test bodies (callable from --self-test and from cargo test)
// ---------------------------------------------------------------------------

static TEST_DIR_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> Result<Self> {
        let n = TEST_DIR_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let path = std::env::temp_dir().join(format!("ftx-e08-{}-{}-{}", name, std::process::id(), n));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn chunk_boundaries(path: &Path, params: &CdcParams) -> Result<Vec<(u64, u32)>> {
    let mut out = Vec::new();
    for_each_chunk(path, params, |offset, chunk| {
        out.push((offset, chunk.len() as u32));
        Ok(())
    })?;
    Ok(out)
}

fn workload_by_id(id: &str) -> &'static Workload {
    WORKLOADS.iter().find(|w| w.id == id).expect("known workload")
}

fn single_ctx<'a>(
    run_id: &'a str,
    workload_id: &'a str,
    dest: &'a Path,
    temp_dir: &'a Path,
) -> RunContext<'a> {
    RunContext {
        run_id,
        workload_id,
        pair_index: 0,
        seed: 0xE08,
        planned_pairs: 1,
        dest,
        temp_dir,
    }
}

fn assert_output_matches_source(metrics: &RunMetrics, source: &Path, dest: &Path) -> Result<()> {
    assert_eq!(metrics.result, "ok", "strategy result for {}: {:?}", metrics.workload_id, metrics.reason_code);
    assert!(metrics.sha256_match, "streamed/fresh SHA-256 mismatch");
    assert!(metrics.published_verified, "publication verification flag false");
    let (src_sha, src_len) = sha256_file(source)?;
    let (dst_sha, dst_len) = sha256_file(dest)?;
    assert_eq!(src_sha, dst_sha, "final destination SHA-256 must equal source SHA-256");
    assert_eq!(src_len, dst_len);
    assert_eq!(metrics.source_bytes, src_len);
    assert_eq!(metrics.literal_bytes + metrics.reused_bytes, dst_len);
    assert_eq!(metrics.sha256_source, hex::encode(src_sha));
    assert_eq!(metrics.sha256_output, hex::encode(dst_sha));
    assert_eq!(metrics.sha256_streamed_output, hex::encode(dst_sha));
    Ok(())
}

// Hard-coded golden values for this prototype are filled in after the first
// run; they intentionally pin this experimental implementation only.
// Fixture: 1 MiB of SplitMix64 bytes from seed 0xE08_601D, mixed preset
// proto-gear-nc-16k-64k-256k-v1. Offsets only; chunk lengths follow from the
// next offset and the fixture length.
const GOLDEN_MIXED_1MIB_OFFSETS: &[u64] = &[
    0, 84551, 223416, 349335, 453593, 522192, 592559, 727755, 811376, 889747, 970351, 1030676,
];
// Same fixture, large preset proto-gear-nc-64k-256k-1024k-v1.
const GOLDEN_LARGE_1MIB_OFFSETS: &[u64] = &[0, 522192, 889747, 976607];
const GOLDEN_GEAR_0: u64 = 10_401_696_469_279_768_158;
const GOLDEN_GEAR_1: u64 = 12_941_376_730_362_494_068;
const GOLDEN_GEAR_255: u64 = 14_537_635_356_138_010_290;

fn test_golden_boundaries_and_presets() -> Result<()> {
    let dir = TestDir::new("golden")?;
    let mixed = cdc_preset("mixed")?;
    let large = cdc_preset("large")?;
    assert_eq!(mixed.preset_id, "proto-gear-nc-16k-64k-256k-v1");
    assert_eq!((mixed.min_size, mixed.normal_size, mixed.max_size), (16 * 1024, 64 * 1024, 256 * 1024));
    assert_eq!(mixed.mask_s, (1u64 << 17) - 1);
    assert_eq!(mixed.mask_l, (1u64 << 15) - 1);
    assert_eq!(large.preset_id, "proto-gear-nc-64k-256k-1024k-v1");
    assert_eq!((large.min_size, large.normal_size, large.max_size), (64 * 1024, 256 * 1024, 1024 * 1024));
    assert_eq!(large.mask_s, (1u64 << 19) - 1);
    assert_eq!(large.mask_l, (1u64 << 17) - 1);
    assert!(cdc_preset("fastcdc-official").is_err());

    let gear = gear_table();
    let gear_again = gear_table();
    assert_eq!(gear, gear_again, "prototype Gear table must be deterministic");
    assert_eq!(gear[0], GOLDEN_GEAR_0);
    assert_eq!(gear[1], GOLDEN_GEAR_1);
    assert_eq!(gear[255], GOLDEN_GEAR_255);

    let fixture = dir.path().join("golden.bin");
    generate_base(&fixture, 0xE08_601D, 1024 * 1024)?;
    let first = chunk_boundaries(&fixture, &mixed)?;
    let second = chunk_boundaries(&fixture, &mixed)?;
    assert_eq!(first, second, "serial boundary list must be deterministic");
    let offsets: Vec<u64> = first.iter().map(|(offset, _)| *offset).collect();
    assert_eq!(offsets, GOLDEN_MIXED_1MIB_OFFSETS, "golden offsets drifted for the prototype mixed preset");
    let mut expected_offset = 0u64;
    for (i, (offset, len)) in first.iter().enumerate() {
        assert_eq!(*offset, expected_offset);
        assert!(*len > 0 && *len as usize <= mixed.max_size);
        let is_last = i + 1 == first.len();
        if !is_last {
            assert!(*len as usize >= mixed.min_size);
        }
        expected_offset += *len as u64;
    }
    assert_eq!(expected_offset, 1024 * 1024);

    let large_chunks = chunk_boundaries(&fixture, &large)?;
    let large_again = chunk_boundaries(&fixture, &large)?;
    assert_eq!(large_chunks, large_again, "large preset boundary list must be deterministic");
    let large_offsets: Vec<u64> = large_chunks.iter().map(|(offset, _)| *offset).collect();
    assert_eq!(large_offsets, GOLDEN_LARGE_1MIB_OFFSETS, "golden offsets drifted for the prototype large preset");
    let mut total = 0u64;
    for (i, (offset, len)) in large_chunks.iter().enumerate() {
        assert_eq!(*offset, total);
        assert!(*len > 0 && *len as usize <= large.max_size);
        if i + 1 < large_chunks.len() {
            assert!(*len as usize >= large.min_size);
        }
        total += *len as u64;
    }
    assert_eq!(total, 1024 * 1024);
    Ok(())
}

fn test_empty_and_tiny_files_all_strategies() -> Result<()> {
    let dir = TestDir::new("tiny")?;
    let params = cdc_preset("mixed")?;
    let mut noop = |_: Stage| Ok(());
    let sizes = [0u64, 1, 17, 16 * 1024 - 1, 16 * 1024, 64 * 1024, 200_000];
    for (idx, &len) in sizes.iter().enumerate() {
        let base = dir.path().join(format!("base-{len}.bin"));
        let source = dir.path().join(format!("source-{len}.bin"));
        generate_base(&base, 0x1000 + len, len)?;
        let shifted = idx % 2 == 1;
        if shifted {
            shifted_insert_copy(&base, &source, 0xA5)?;
        } else {
            copy_file(&base, &source)?;
        }
        let source_len = fs::metadata(&source)?.len();
        let expected_sha = sha256_file(&source)?.0;

        // full_copy
        {
            let dest = dir.path().join(format!("dest-{len}-full.bin"));
            let temp = dir.path().join(format!("tmp-{len}-full"));
            fs::create_dir_all(&temp)?;
            let ctx = single_ctx("t-tiny", "tiny", &dest, &temp);
            let m = run_full_copy(&ctx, &source)?;
            assert_output_matches_source(&m, &source, &dest)?;
            assert_eq!(m.reused_bytes, 0);
            assert_eq!(m.literal_bytes, source_len);
            assert_eq!(m.sha256_output, hex::encode(expected_sha));
            let _ = fs::remove_dir_all(&temp);
        }
        // exact_reuse
        {
            let dest = dir.path().join(format!("dest-{len}-exact.bin"));
            let temp = dir.path().join(format!("tmp-{len}-exact"));
            fs::create_dir_all(&temp)?;
            let ctx = single_ctx("t-tiny", "tiny", &dest, &temp);
            let m = run_exact_reuse(&ctx, &source, &base, &mut noop)?;
            assert_output_matches_source(&m, &source, &dest)?;
            if !shifted {
                assert_eq!(m.exact_match, Some(true));
                assert_eq!(m.reused_bytes, source_len);
                assert_eq!(m.literal_bytes, 0);
                assert_eq!(m.reason_code, "exact_whole_file_reuse");
            } else {
                assert_eq!(m.exact_match, Some(false));
                assert_eq!(m.reused_bytes, 0);
                assert_eq!(m.literal_bytes, source_len);
                assert_eq!(m.reason_code, "no_exact_match");
            }
            let _ = fs::remove_dir_all(&temp);
        }
        // serial_cdc_reuse
        {
            let dest = dir.path().join(format!("dest-{len}-cdc.bin"));
            let temp = dir.path().join(format!("tmp-{len}-cdc"));
            fs::create_dir_all(&temp)?;
            let ctx = single_ctx("t-tiny", "tiny", &dest, &temp);
            let m = run_serial_cdc_reuse(&ctx, &source, &base, &params, 64, &mut noop)?;
            assert_output_matches_source(&m, &source, &dest)?;
            assert_eq!(m.reused_bytes + m.literal_bytes, source_len);
            if !shifted {
                assert_eq!(m.matched_chunks, m.target_chunks);
                if len == 0 {
                    assert_eq!(m.target_chunks, 0);
                    assert_eq!(m.reason_code, "empty_file_verified");
                } else {
                    assert_eq!(m.reused_bytes, source_len);
                    assert_eq!(m.literal_bytes, 0);
                    assert_eq!(m.reason_code, "full_chunk_reuse");
                }
            } else {
                assert!(m.literal_bytes > 0, "shifted insertion must leave at least one literal chunk");
                if len >= 200_000 {
                    assert!(m.reused_bytes > 0, "shifted insertion should resynchronize for len={len}");
                }
            }
            let _ = fs::remove_dir_all(&temp);
        }
    }
    Ok(())
}

fn test_shifted_insertion_and_zero_reuse() -> Result<()> {
    let dir = TestDir::new("shifted-zero")?;
    let params = cdc_preset("mixed")?;
    let mut noop = |_: Stage| Ok(());
    let len = 1024 * 1024u64;
    let base = dir.path().join("base.bin");
    generate_base(&base, 0x51F7_ED00, len)?;

    // Shifted one-byte insertion at the start.
    let shifted = dir.path().join("shifted.bin");
    shifted_insert_copy(&base, &shifted, 0xA5)?;
    assert_eq!(fs::metadata(&shifted)?.len(), len + 1);
    {
        let dest = dir.path().join("dest-shifted-cdc.bin");
        let temp = dir.path().join("tmp-shifted-cdc");
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-shift", "shifted-insert-1b", &dest, &temp);
        let m = run_serial_cdc_reuse(&ctx, &shifted, &base, &params, 4096, &mut noop)?;
        assert_output_matches_source(&m, &shifted, &dest)?;
        assert_eq!(m.reason_code, "partial_reuse");
        assert!(!m.stale_detected);
        assert!(m.matched_chunks > 1);
        assert!(m.target_chunks > m.matched_chunks, "first shifted chunk(s) must be literal");
        assert!(m.literal_bytes > 0);
        assert!(m.reused_bytes > len / 2, "CDC must resynchronize after the one-byte shift");
        assert!(
            m.reused_bytes >= len.saturating_sub(2 * params.max_size as u64),
            "expected resynchronization within two maximum chunks; literal={} reused={}",
            m.literal_bytes,
            m.reused_bytes
        );
        assert_eq!(m.literal_bytes + m.reused_bytes, len + 1);
        assert_eq!(m.index_mode, "in-memory");
        println!(
            "shifted-insert-1b: target_chunks={} matched={} literal_bytes={} reused_bytes={} reason={}",
            m.target_chunks, m.matched_chunks, m.literal_bytes, m.reused_bytes, m.reason_code
        );
        let _ = fs::remove_dir_all(&temp);
    }
    {
        let dest = dir.path().join("dest-shifted-exact.bin");
        let temp = dir.path().join("tmp-shifted-exact");
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-shift", "shifted-insert-1b", &dest, &temp);
        let m = run_exact_reuse(&ctx, &shifted, &base, &mut noop)?;
        assert_output_matches_source(&m, &shifted, &dest)?;
        assert_eq!(m.exact_match, Some(false));
        assert_eq!(m.reused_bytes, 0);
        assert_eq!(m.literal_bytes, len + 1);
        assert_eq!(m.reason_code, "no_exact_match");
        let _ = fs::remove_dir_all(&temp);
    }

    // Zero reuse: fully "recompressed" data (every byte re-encoded).
    let zero = dir.path().join("zero.bin");
    let zero_workload = workload_by_id("zero-reuse-recompressed");
    generate_source(zero_workload, &base, &zero, 0xE08, len, 3)?;
    assert_ne!(sha256_file(&base)?.0, sha256_file(&zero)?.0);
    {
        let dest = dir.path().join("dest-zero-cdc.bin");
        let temp = dir.path().join("tmp-zero-cdc");
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-zero", "zero-reuse-recompressed", &dest, &temp);
        let m = run_serial_cdc_reuse(&ctx, &zero, &base, &params, 4096, &mut noop)?;
        assert_output_matches_source(&m, &zero, &dest)?;
        assert_eq!(m.reason_code, "zero_reuse");
        assert_eq!(m.matched_chunks, 0);
        assert_eq!(m.reused_bytes, 0);
        assert_eq!(m.literal_bytes, len);
        assert!(!m.stale_detected);
        let _ = fs::remove_dir_all(&temp);
    }
    {
        let dest = dir.path().join("dest-zero-exact.bin");
        let temp = dir.path().join("tmp-zero-exact");
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-zero", "zero-reuse-recompressed", &dest, &temp);
        let m = run_exact_reuse(&ctx, &zero, &base, &mut noop)?;
        assert_output_matches_source(&m, &zero, &dest)?;
        assert_eq!(m.exact_match, Some(false));
        assert_eq!(m.reused_bytes, 0);
        assert_eq!(m.literal_bytes, len);
        let _ = fs::remove_dir_all(&temp);
    }

    // The large proposed preset must also reconstruct correctly with bounded buffers.
    {
        let dest = dir.path().join("dest-shifted-large.bin");
        let temp = dir.path().join("tmp-shifted-large");
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-shift-large", "shifted-insert-1b", &dest, &temp);
        let large = cdc_preset("large")?;
        let m = run_serial_cdc_reuse(&ctx, &shifted, &base, &large, 4096, &mut noop)?;
        assert_output_matches_source(&m, &shifted, &dest)?;
        assert!(m.reused_bytes > len / 2);
        assert!(m.peak_heap_bytes <= 4 * 1024 * 1024, "large preset peak {} exceeds 4 MiB", m.peak_heap_bytes);
        let _ = fs::remove_dir_all(&temp);
    }
    Ok(())
}

fn test_stale_base_identity_and_copy_fallback() -> Result<()> {
    let dir = TestDir::new("stale-identity")?;
    let params = cdc_preset("mixed")?;
    let len = 512 * 1024u64;
    let base = dir.path().join("base.bin");
    generate_base(&base, 0x57A1_E000, len)?;
    let workload = workload_by_id("stale-base");
    let source = dir.path().join("source.bin");
    generate_source(workload, &base, &source, 0xE08, len, 0)?;
    let source_len = fs::metadata(&source)?.len();

    // (a) base mutated after indexing: identity recheck must catch it and fall back to literals.
    {
        let base_copy = dir.path().join("base-a.bin");
        copy_file(&base, &base_copy)?;
        let mut fired = false;
        let target = base_copy.clone();
        let mut hook = |stage: Stage| -> Result<()> {
            if stage == Stage::AfterBaseIndexed {
                fired = true;
                inject_stale_mutation(&target, 0xDEAD, len)?;
            }
            Ok(())
        };
        let dest = dir.path().join("dest-cdc-stale-a.bin");
        let temp = dir.path().join("tmp-cdc-stale-a");
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-stale", "stale-base", &dest, &temp);
        let m = run_serial_cdc_reuse(&ctx, &source, &base_copy, &params, 4096, &mut hook)?;
        assert!(fired);
        assert_output_matches_source(&m, &source, &dest)?;
        assert!(m.stale_detected);
        assert_eq!(m.reason_code, "stale_base_identity_fallback");
        assert_eq!(m.reused_bytes, 0);
        assert_eq!(m.matched_chunks, 0);
        assert_eq!(m.fallback_chunks, 0);
        assert_eq!(m.literal_bytes, source_len);
        let _ = fs::remove_dir_all(&temp);
    }

    // (b) base removed after indexing: same safe literal fallback.
    {
        let base_copy = dir.path().join("base-b.bin");
        copy_file(&base, &base_copy)?;
        let mut fired = false;
        let target = base_copy.clone();
        let mut hook = |stage: Stage| -> Result<()> {
            if stage == Stage::AfterBaseIndexed {
                fired = true;
                fs::remove_file(&target)?;
            }
            Ok(())
        };
        let dest = dir.path().join("dest-cdc-stale-b.bin");
        let temp = dir.path().join("tmp-cdc-stale-b");
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-stale", "stale-base", &dest, &temp);
        let m = run_serial_cdc_reuse(&ctx, &source, &base_copy, &params, 4096, &mut hook)?;
        assert!(fired);
        assert_output_matches_source(&m, &source, &dest)?;
        assert!(m.stale_detected);
        assert_eq!(m.reason_code, "stale_base_identity_fallback");
        assert_eq!(m.reused_bytes, 0);
        assert_eq!(m.literal_bytes, source_len);
        let _ = fs::remove_dir_all(&temp);
    }

    // (c) exact reuse: authorized base mutated between hashing and copy-out.
    {
        let base_copy = dir.path().join("base-c.bin");
        copy_file(&base, &base_copy)?;
        let identical = dir.path().join("identical-source.bin");
        copy_file(&base, &identical)?;
        let mut fired = false;
        let target = base_copy.clone();
        let mut hook = |stage: Stage| -> Result<()> {
            if stage == Stage::AfterBaseAuthorized {
                fired = true;
                inject_stale_mutation(&target, 0xBEEF, len)?;
            }
            Ok(())
        };
        let dest = dir.path().join("dest-exact-stale-c.bin");
        let temp = dir.path().join("tmp-exact-stale-c");
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-stale", "identical", &dest, &temp);
        let m = run_exact_reuse(&ctx, &identical, &base_copy, &mut hook)?;
        assert!(fired);
        assert_output_matches_source(&m, &identical, &dest)?;
        assert_eq!(m.exact_match, Some(false));
        assert!(m.stale_detected);
        assert_eq!(m.reason_code, "stale_base_copy_fallback");
        assert_eq!(m.reused_bytes, 0);
        assert_eq!(m.literal_bytes, len);
        let _ = fs::remove_dir_all(&temp);
    }
    Ok(())
}

fn test_stale_base_after_identity_check_falls_back_per_chunk() -> Result<()> {
    let dir = TestDir::new("stale-chunks")?;
    let params = cdc_preset("mixed")?;
    let len = 1024 * 1024u64;
    let base = dir.path().join("base.bin");
    generate_base(&base, 0x1DEA_0000, len)?;
    let source = dir.path().join("shifted.bin");
    shifted_insert_copy(&base, &source, 0xA5)?;
    let source_len = fs::metadata(&source)?.len();

    let base_copy = dir.path().join("base-authorized.bin");
    copy_file(&base, &base_copy)?;
    let mut fired = false;
    let target = base_copy.clone();
    // Mutation occurs after the identity recheck has already passed: only
    // per-chunk BLAKE3 verification on read can catch it.
    let mut hook = |stage: Stage| -> Result<()> {
        if stage == Stage::AfterBaseIdentityChecked {
            fired = true;
            inject_stale_mutation(&target, 0xC0DE, len)?;
        }
        Ok(())
    };
    let dest = dir.path().join("dest.bin");
    let temp = dir.path().join("tmp");
    fs::create_dir_all(&temp)?;
    let ctx = single_ctx("t-stale-chunks", "shifted-insert-1b", &dest, &temp);
    let m = run_serial_cdc_reuse(&ctx, &source, &base_copy, &params, 4096, &mut hook)?;
    assert!(fired);
    assert_output_matches_source(&m, &source, &dest)?;
    assert!(m.stale_detected);
    assert_eq!(m.reason_code, "stale_base_chunk_fallback");
    assert!(m.fallback_chunks > 0, "mutated base chunks must fail BLAKE3 verification");
    assert!(m.matched_chunks > 0, "unaffected base chunks should still be reusable");
    assert!(m.reused_bytes > 0);
    assert!(m.literal_bytes > 0);
    assert_eq!(m.literal_bytes + m.reused_bytes, source_len);
    println!(
        "stale-after-identity: target_chunks={} matched={} fallback_chunks={} literal_bytes={} reused_bytes={}",
        m.target_chunks, m.matched_chunks, m.fallback_chunks, m.literal_bytes, m.reused_bytes
    );
    let _ = fs::remove_dir_all(&temp);
    Ok(())
}

fn test_spilled_index_equivalence_and_bounded_memory() -> Result<()> {
    let dir = TestDir::new("spill-memory")?;
    let params = cdc_preset("mixed")?;
    let mut noop = |_: Stage| Ok(());
    let len = 2 * 1024 * 1024u64;
    let base = dir.path().join("base.bin");
    generate_base(&base, 0x5B11_0000, len)?;
    let source = dir.path().join("shifted.bin");
    shifted_insert_copy(&base, &source, 0xA5)?;

    let mut run_with_cap = |cap: usize, tag: &str| -> Result<RunMetrics> {
        let dest = dir.path().join(format!("dest-{tag}.bin"));
        let temp = dir.path().join(format!("tmp-{tag}"));
        let _ = fs::remove_dir_all(&temp);
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-spill", "shifted-insert-1b", &dest, &temp);
        let m = run_serial_cdc_reuse(&ctx, &source, &base, &params, cap, &mut noop)?;
        assert_output_matches_source(&m, &source, &dest)?;
        let _ = fs::remove_dir_all(&temp);
        Ok(m)
    };
    let memory = run_with_cap(4096, "memory")?;
    let spilled = run_with_cap(2, "spilled")?;
    assert_eq!(memory.index_mode, "in-memory");
    assert_eq!(spilled.index_mode, "spilled-sorted-file");
    assert_eq!(memory.index_records, spilled.index_records);
    assert!(spilled.index_runs_written > INDEX_FANIN as u64, "cap=2 must force multi-pass merge, runs={}", spilled.index_runs_written);
    assert_eq!(memory.base_chunks, spilled.base_chunks);
    assert_eq!(memory.target_chunks, spilled.target_chunks);
    assert_eq!(memory.matched_chunks, spilled.matched_chunks);
    assert_eq!(memory.reused_bytes, spilled.reused_bytes);
    assert_eq!(memory.literal_bytes, spilled.literal_bytes);
    assert!(memory.reused_bytes > len / 2);
    println!(
        "spill-test: base_chunks={} matched={} runs_written={} peak_memory={} peak_spilled={}",
        memory.base_chunks, memory.matched_chunks, spilled.index_runs_written, memory.peak_heap_bytes, spilled.peak_heap_bytes
    );
    assert!(memory.peak_heap_bytes <= 4 * 1024 * 1024);
    assert!(spilled.peak_heap_bytes <= 4 * 1024 * 1024);

    // Bounded memory must not grow with file size: 512 KiB vs 2 MiB with the same budget.
    let mut peaks = Vec::new();
    for (i, &size) in [512 * 1024u64, 2 * 1024 * 1024u64].iter().enumerate() {
        let base_small = dir.path().join(format!("mem-base-{i}.bin"));
        let source_small = dir.path().join(format!("mem-source-{i}.bin"));
        generate_base(&base_small, 0x4E40_0000 + i as u64, size)?;
        let wl = workload_by_id("reuse-50");
        generate_source(wl, &base_small, &source_small, 0xE08, size, 2)?;
        let dest = dir.path().join(format!("mem-dest-{i}.bin"));
        let temp = dir.path().join(format!("mem-tmp-{i}"));
        let _ = fs::remove_dir_all(&temp);
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-mem", "reuse-50", &dest, &temp);
        let m = run_serial_cdc_reuse(&ctx, &source_small, &base_small, &params, 2, &mut noop)?;
        assert_output_matches_source(&m, &source_small, &dest)?;
        assert_eq!(m.index_mode, "spilled-sorted-file");
        assert!(m.peak_heap_bytes <= 4 * 1024 * 1024, "peak {} exceeds bound", m.peak_heap_bytes);
        peaks.push(m.peak_heap_bytes);
        let _ = fs::remove_dir_all(&temp);
    }
    assert!(
        peaks[1] <= peaks[0] + 512 * 1024,
        "peak heap must stay bounded as the file grows: 512KiB -> {} bytes, 2MiB -> {} bytes",
        peaks[0], peaks[1]
    );
    println!("bounded-memory: peak for 512KiB={} bytes, 2MiB={} bytes (index budget 2 entries, both spilled)", peaks[0], peaks[1]);

    // Full copy and exact reuse also keep working buffers bounded.
    let big_source = dir.path().join("mem-source-1.bin");
    let big_base = dir.path().join("mem-base-1.bin");
    let dest = dir.path().join("mem-dest-full.bin");
    let temp = dir.path().join("mem-tmp-full");
    fs::create_dir_all(&temp)?;
    let ctx = single_ctx("t-mem", "full", &dest, &temp);
    let full = run_full_copy(&ctx, &big_source)?;
    assert_output_matches_source(&full, &big_source, &dest)?;
    assert!(full.peak_heap_bytes <= 1024 * 1024);
    let dest = dir.path().join("mem-dest-exact.bin");
    let ctx = single_ctx("t-mem", "exact", &dest, &temp);
    let exact = run_exact_reuse(&ctx, &big_source, &big_base, &mut noop)?;
    assert_output_matches_source(&exact, &big_source, &dest)?;
    assert!(exact.peak_heap_bytes <= 1024 * 1024);
    let _ = fs::remove_dir_all(&temp);
    Ok(())
}

fn test_reuse_ratios_and_final_sha256() -> Result<()> {
    let dir = TestDir::new("ratios")?;
    let params = cdc_preset("mixed")?;
    let mut noop = |_: Stage| Ok(());
    // 4 MiB keeps chunk-granularity overhead small enough to observe the
    // intended ~95% / ~50% byte-reuse shapes; actual measured reuse is asserted
    // and printed below rather than assumed exactly equal to intended.
    let len = 4 * 1024 * 1024u64;
    let base = dir.path().join("base.bin");
    generate_base(&base, 0x8A71_0000, len)?;

    let cases: [(&str, f64, f64); 4] = [
        ("identical", 1.0, 1.0),
        ("reuse-95", 0.85, 0.99),
        ("reuse-50", 0.35, 0.58),
        ("zero-reuse-recompressed", 0.0, 0.0),
    ];
    for (idx, (id, low, high)) in cases.iter().enumerate() {
        let workload = workload_by_id(id);
        let source = dir.path().join(format!("source-{id}.bin"));
        generate_source(workload, &base, &source, 0xE08, len, idx)?;
        let source_len = fs::metadata(&source)?.len();
        let dest = dir.path().join(format!("dest-{id}-cdc.bin"));
        let temp = dir.path().join(format!("tmp-{id}-cdc"));
        fs::create_dir_all(&temp)?;
        let ctx = single_ctx("t-ratio", id, &dest, &temp);
        let m = run_serial_cdc_reuse(&ctx, &source, &base, &params, 4096, &mut noop)?;
        assert_output_matches_source(&m, &source, &dest)?;
        assert!(!m.stale_detected);
        let ratio = m.reused_bytes as f64 / source_len as f64;
        assert!(
            ratio >= *low - 1e-9 && ratio <= *high + 1e-9,
            "{id}: actual reuse ratio {ratio:.4} outside intended [{low}, {high}] (reused={} literal={} matched={}/{})",
            m.reused_bytes, m.literal_bytes, m.matched_chunks, m.target_chunks
        );
        assert_eq!(m.literal_bytes + m.reused_bytes, source_len);
        println!(
            "workload {id}: actual_reuse={:.2}% ({}/{} bytes) matched_chunks={}/{}",
            ratio * 100.0, m.reused_bytes, source_len, m.matched_chunks, m.target_chunks
        );

        // Compare whole-file exact match and full copy on the same fixture.
        let dest_exact = dir.path().join(format!("dest-{id}-exact.bin"));
        let temp_exact = dir.path().join(format!("tmp-{id}-exact"));
        fs::create_dir_all(&temp_exact)?;
        let ctx_exact = single_ctx("t-ratio", id, &dest_exact, &temp_exact);
        let exact = run_exact_reuse(&ctx_exact, &source, &base, &mut noop)?;
        assert_output_matches_source(&exact, &source, &dest_exact)?;
        if *id == "identical" {
            assert_eq!(exact.exact_match, Some(true));
            assert_eq!(exact.reused_bytes, source_len);
            assert_eq!(exact.literal_bytes, 0);
        } else {
            assert_eq!(exact.exact_match, Some(false));
            assert_eq!(exact.reused_bytes, 0);
            assert_eq!(exact.literal_bytes, source_len);
        }
        let dest_full = dir.path().join(format!("dest-{id}-full.bin"));
        let ctx_full = single_ctx("t-ratio", id, &dest_full, &temp);
        let full = run_full_copy(&ctx_full, &source)?;
        assert_output_matches_source(&full, &source, &dest_full)?;
        assert_eq!(full.literal_bytes, source_len);
        let _ = fs::remove_dir_all(&temp);
        let _ = fs::remove_dir_all(&temp_exact);
    }
    Ok(())
}

fn test_fixture_determinism_and_overwrite_shapes() -> Result<()> {
    let dir = TestDir::new("fixtures")?;
    let a = dir.path().join("a.bin");
    let b = dir.path().join("b.bin");
    let c = dir.path().join("c.bin");
    generate_base(&a, 0xDE7E_0000, 300_000)?;
    generate_base(&b, 0xDE7E_0000, 300_000)?;
    generate_base(&c, 0xDE7E_0001, 300_000)?;
    assert_eq!(sha256_file(&a)?.0, sha256_file(&b)?.0, "same seed must generate the same base");
    assert_ne!(sha256_file(&a)?.0, sha256_file(&c)?.0, "different seed must generate different data");

    for workload in WORKLOADS {
        let base = dir.path().join(format!("{}-base.bin", workload.id));
        let s1 = dir.path().join(format!("{}-s1.bin", workload.id));
        let s2 = dir.path().join(format!("{}-s2.bin", workload.id));
        generate_base(&base, 1234, 200_000)?;
        generate_source(workload, &base, &s1, 77, 200_000, 0)?;
        generate_source(workload, &base, &s2, 77, 200_000, 0)?;
        let h1 = sha256_file(&s1)?.0;
        let h2 = sha256_file(&s2)?.0;
        assert_eq!(h1, h2, "{} source generation must be deterministic", workload.id);
        let len1 = fs::metadata(&s1)?.len();
        if matches!(workload.kind, WorkloadKind::ShiftedInsertOneByte) {
            assert_eq!(len1, 200_001);
            let mut prefix = [0u8; 1];
            File::open(&s1)?.read_exact(&mut prefix)?;
            assert_eq!(prefix[0], 0xA5);
        } else {
            assert_eq!(len1, 200_000);
        }
        if matches!(workload.kind, WorkloadKind::Identical) {
            assert_eq!(h1, sha256_file(&base)?.0);
        }
        if matches!(workload.kind, WorkloadKind::ZeroReuseRecompressed) {
            assert_ne!(h1, sha256_file(&base)?.0);
        }
    }
    Ok(())
}

fn test_suite_and_evaluator_detect_tampering() -> Result<()> {
    let dir = TestDir::new("suite")?;
    let out = dir.path().join("run");
    let cfg = SuiteConfig {
        run_id: "test-run".to_string(),
        seed: 0xE08,
        size_bytes: 256 * 1024,
        pairs: 1,
        index_entries: 64,
        preset_name: "mixed".to_string(),
        workloads: vec![
            "identical".to_string(),
            "shifted-insert-1b".to_string(),
            "zero-reuse-recompressed".to_string(),
            "stale-base".to_string(),
        ],
    };
    let report = execute_suite(&cfg, &out, false)?;
    assert!(report.passed, "fresh suite must pass evaluator: {:?}", report.failures);
    assert_eq!(report.runs_checked, 4 * 3);
    assert!(out.join("events.jsonl").exists());
    assert!(out.join("config.json").exists());

    // Tamper one published destination byte (same length, different digest).
    let dest = out.join("dest").join("shifted-insert-1b__serial_cdc_reuse.bin");
    let mut file = OpenOptions::new().read(true).write(true).open(&dest)?;
    let mut first = [0u8; 1];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut first)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&[first[0] ^ 0xFF])?;
    file.flush()?;
    drop(file);

    let tampered = evaluate_events_file(&out.join("events.jsonl"))?;
    assert!(!tampered.passed, "evaluator must reject a tampered destination");
    assert!(
        tampered.failures.iter().any(|f| f.contains("shifted-insert-1b") && f.contains("serial_cdc_reuse")),
        "failure list should name the tampered run: {:?}",
        tampered.failures
    );
    // Also check deletion of a destination is caught.
    let dest_zero = out.join("dest").join("zero-reuse-recompressed__serial_cdc_reuse.bin");
    fs::remove_file(&dest_zero)?;
    let missing = evaluate_events_file(&out.join("events.jsonl"))?;
    assert!(!missing.passed);
    assert!(missing.failures.iter().any(|f| f.contains("zero-reuse-recompressed")));

    // `--evaluate` path resolution works for a run directory.
    let by_dir = evaluate_run_path(&out)?;
    assert!(!by_dir.passed);
    Ok(())
}

const SELF_TESTS: &[(&str, fn() -> Result<()>)] = &[
    ("test_golden_boundaries_and_presets", test_golden_boundaries_and_presets),
    ("test_empty_and_tiny_files_all_strategies", test_empty_and_tiny_files_all_strategies),
    ("test_shifted_insertion_and_zero_reuse", test_shifted_insertion_and_zero_reuse),
    ("test_stale_base_identity_and_copy_fallback", test_stale_base_identity_and_copy_fallback),
    ("test_stale_base_after_identity_check_falls_back_per_chunk", test_stale_base_after_identity_check_falls_back_per_chunk),
    ("test_spilled_index_equivalence_and_bounded_memory", test_spilled_index_equivalence_and_bounded_memory),
    ("test_reuse_ratios_and_final_sha256", test_reuse_ratios_and_final_sha256),
    ("test_fixture_determinism_and_overwrite_shapes", test_fixture_determinism_and_overwrite_shapes),
    ("test_suite_and_evaluator_detect_tampering", test_suite_and_evaluator_detect_tampering),
];

fn run_self_tests() -> Result<()> {
    let mut failed = 0usize;
    let started = Instant::now();
    for (name, function) in SELF_TESTS {
        let one = Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(*function));
        match outcome {
            Ok(Ok(())) => println!("PASS {name} ({:.2}s)", one.elapsed().as_secs_f64()),
            Ok(Err(err)) => {
                failed += 1;
                println!("FAIL {name}: {err:#}");
            }
            Err(panic) => {
                failed += 1;
                let message = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "panic".to_string());
                println!("FAIL {name}: assertion panicked: {message}");
            }
        }
    }
    if failed > 0 {
        bail!("{failed} of {} self-tests failed", SELF_TESTS.len());
    }
    println!("all {} self-tests passed in {:.2}s", SELF_TESTS.len(), started.elapsed().as_secs_f64());
    Ok(())
}

#[cfg(test)]
mod tests {
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    macro_rules! test_case {
        ($name:ident) => {
            #[test]
            fn $name() {
                let _guard = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                super::$name().expect(concat!(stringify!($name), " failed"));
            }
        };
    }

    test_case!(test_golden_boundaries_and_presets);
    test_case!(test_empty_and_tiny_files_all_strategies);
    test_case!(test_shifted_insertion_and_zero_reuse);
    test_case!(test_stale_base_identity_and_copy_fallback);
    test_case!(test_stale_base_after_identity_check_falls_back_per_chunk);
    test_case!(test_spilled_index_equivalence_and_bounded_memory);
    test_case!(test_reuse_ratios_and_final_sha256);
    test_case!(test_fixture_determinism_and_overwrite_shapes);
    test_case!(test_suite_and_evaluator_detect_tampering);
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(
    name = "e08-delta-offline",
    about = "M5/E08 isolated offline reuse experiment (synthetic local files only; no FTX wire change)"
)]
struct Cli {
    /// Synthetic file size in MiB.
    #[arg(long, default_value_t = 8)]
    size_mib: u64,
    /// Number of paired rounds per workload (screen >=5, promotion >=30 per spec section 13 D).
    #[arg(long, default_value_t = 3)]
    pairs: usize,
    /// Deterministic workload seed (decimal or 0x-prefixed hex).
    #[arg(long, default_value = "0xE08")]
    seed: String,
    /// Proposed CDC preset for the prototype: mixed (16/64/256 KiB) or large (64/256/1024 KiB).
    #[arg(long, default_value = "mixed")]
    preset: String,
    /// Index entry budget before spilling sorted runs to local disk (>= 2).
    #[arg(long, default_value_t = 4096)]
    index_entries: usize,
    /// Optional comma-separated workload ids to run (default: all).
    #[arg(long, value_delimiter = ',')]
    workloads: Vec<String>,
    /// Local directory where run artifacts (events.jsonl, config.json, src, dest) are kept.
    #[arg(long, default_value = "target/e08-offline")]
    work_dir: PathBuf,
    /// Remove this run's artifacts after the evaluator passes.
    #[arg(long)]
    cleanup: bool,
    /// Evaluate an existing run directory (or events.jsonl) and exit; no new run.
    #[arg(long)]
    evaluate: Option<PathBuf>,
    /// Run the built-in test bodies and exit.
    #[arg(long)]
    self_test: bool,
}

fn parse_seed(text: &str) -> Result<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).with_context(|| format!("invalid hex seed '{text}'"))
    } else {
        text.parse::<u64>().with_context(|| format!("invalid decimal seed '{text}'"))
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.self_test {
        return run_self_tests();
    }
    if let Some(path) = &cli.evaluate {
        let report = evaluate_run_path(path)?;
        print_eval_report(&report, true);
        if !report.passed {
            bail!("evaluator verdict: FAIL");
        }
        return Ok(());
    }
    if cli.pairs == 0 {
        bail!("--pairs must be at least 1");
    }
    if cli.size_mib == 0 {
        bail!("--size-mib must be at least 1");
    }
    if cli.index_entries < 2 {
        bail!("--index-entries must be at least 2");
    }
    for id in &cli.workloads {
        if !WORKLOADS.iter().any(|w| w.id == id) {
            bail!("unknown workload '{id}' (known: {})", WORKLOADS.iter().map(|w| w.id).collect::<Vec<_>>().join(", "));
        }
    }
    let seed = parse_seed(&cli.seed)?;
    let _params = cdc_preset(&cli.preset)?;
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    let run_id = format!("e08-{now_ms:x}-{seed:016x}");
    let out_dir = cli.work_dir.join(&run_id);
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)?;
    }
    let cfg = SuiteConfig {
        run_id,
        seed,
        size_bytes: cli.size_mib * 1024 * 1024,
        pairs: cli.pairs,
        index_entries: cli.index_entries,
        preset_name: cli.preset.clone(),
        workloads: cli.workloads.clone(),
    };
    let report = execute_suite(&cfg, &out_dir, true)?;
    println!("artifacts: {}", out_dir.display());
    if !report.passed {
        bail!("evaluator verdict: FAIL");
    }
    if cli.cleanup {
        fs::remove_dir_all(&out_dir)?;
        println!("artifacts removed (--cleanup)");
    } else {
        println!(
            "re-evaluate with: cargo run --release -p ftx-bench --example e08_delta_offline -- --evaluate {}",
            out_dir.display()
        );
    }
    Ok(())
}