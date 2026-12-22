//! Shared benchmark protocol for desktop and Android (JNI) measurements.
//!
//! Modes:
//!   Raw/Tls  — length-prefixed 4 MiB block stream, file write only.
//!   Journal  — the same stream plus BLAKE3 + SHA-256 + 64 MiB durable checkpoints.
//!   Full     — the production FTX engine.
//!
//! The caller owns transport setup (TCP/TLS); this module only runs the mode.

pub mod direct;
pub mod direct_file;
pub mod direct_native;
pub mod direct_supervisor;

#[cfg(test)]
#[path = "direct_selected_loopback_tests.rs"]
mod direct_selected_loopback_tests;

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use ftx_core::{
    receive_files_with_journal_policy, send_files_with_journal, Journal, Measure, ReceiveConfig,
    SendConfig, CHUNK_SIZE,
};
use ftx_storage::{ChunkCheckpoint, FileRecord, TransferRecord};
use sha2::{Digest, Sha256};

/// Confirmation sent by the raw/tls/journal receiver after it has read the
/// terminal zero-length block, flushed the destination file and committed the
/// final journal checkpoint. It belongs to the diagnostic block-stream harness
/// only; the production FTX wire and full mode are untouched.
///
/// Senders fail closed: EOF or any error before the exact confirmation is a
/// failed transfer, so old diagnostic receivers that do not send FTXOK must be
/// updated. The receiver still sends the confirmation best-effort so older
/// senders that never read it keep working.
const BLOCK_STREAM_CONFIRM: &[u8; 5] = b"FTXOK";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Raw,
    Tls,
    Journal,
    Full,
}

impl Mode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "raw" => Some(Self::Raw),
            "tls" => Some(Self::Tls),
            "journal" => Some(Self::Journal),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Run one benchmark receiver over an established stream.
pub fn run_server<R: Read + Write>(
    stream: &mut R,
    mode: Mode,
    out: &Path,
    checkpoint_mb: u64,
    journal: Option<&Path>,
) -> Result<()> {
    run_server_with(stream, mode, out, checkpoint_mb, journal, None, 0)
}

/// Run one benchmark receiver with optional opt-in measurement and an
/// experimental checkpoint timer (milliseconds, 0 = off).
pub fn run_server_with<R: Read + Write>(
    stream: &mut R,
    mode: Mode,
    out: &Path,
    checkpoint_mb: u64,
    journal: Option<&Path>,
    measure: Option<Arc<Measure>>,
    checkpoint_timer_ms: u64,
) -> Result<()> {
    match mode {
        Mode::Raw | Mode::Tls => {
            let mut file = File::create(out)?;
            copy_blocks(stream, &mut file, false, 0, None)?;
            confirm_block_stream(stream);
        }
        Mode::Journal => {
            let mut file = File::create(out)?;
            let journal = journal.ok_or_else(|| anyhow::anyhow!("journal mode needs --journal"))?;
            copy_blocks(stream, &mut file, true, checkpoint_mb, Some(journal))?;
            confirm_block_stream(stream);
        }
        Mode::Full => {
            let journal = journal.ok_or_else(|| anyhow::anyhow!("full mode needs --journal"))?;
            let journal = Journal::open(journal)?;
            let config = ReceiveConfig {
                checkpoint_bytes: checkpoint_mb.max(1) * 1024 * 1024,
                checkpoint_timer_ms,
                measure,
                ..Default::default()
            };
            receive_files_with_journal_policy(stream, out, &journal, &config)?;
        }
    }
    Ok(())
}

/// Run one benchmark sender over an established stream.
pub fn run_client<R: Read + Write>(
    stream: &mut R,
    mode: Mode,
    file: &Path,
    checkpoint_mb: u64,
    journal: Option<&Path>,
) -> Result<()> {
    run_client_with(stream, mode, file, checkpoint_mb, journal, None)
}

/// Run one benchmark sender with optional opt-in measurement.
pub fn run_client_with<R: Read + Write>(
    stream: &mut R,
    mode: Mode,
    file: &Path,
    checkpoint_mb: u64,
    journal: Option<&Path>,
    measure: Option<Arc<Measure>>,
) -> Result<()> {
    match mode {
        Mode::Raw | Mode::Tls | Mode::Journal => {
            let mut reader = BufReader::new(File::open(file)?);
            write_blocks(stream, &mut reader)?;
        }
        Mode::Full => {
            let journal = journal.ok_or_else(|| anyhow::anyhow!("full mode needs --journal"))?;
            let journal = Journal::open(journal)?;
            let config = SendConfig {
                measure,
                ..Default::default()
            };
            send_files_with_journal(stream, &[file.to_path_buf()], &config, &journal)?;
        }
    }
    let _ = checkpoint_mb;
    Ok(())
}

fn copy_blocks<R: Read>(
    stream: &mut R,
    file: &mut File,
    hash: bool,
    checkpoint_mb: u64,
    journal: Option<&Path>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut buffer = vec![0u8; CHUNK_SIZE as usize];
    let checkpoint_bytes = checkpoint_mb.max(1) * 1024 * 1024;
    let mut durable = 0u64;
    let mut offset = 0u64;
    let mut index = 0u64;
    let mut pending: Vec<ChunkCheckpoint> = Vec::new();
    let mut sha = Sha256::new();
    let journal = if hash {
        match journal {
            Some(path) => Some(bench_journal(path)?),
            None => None,
        }
    } else {
        None
    };
    loop {
        let mut length = [0u8; 4];
        // The stream is only complete after the explicit zero-length terminal
        // block. EOF or a transport error here (for example a TLS connection
        // closed before the sender flushed the tail) is a truncated transfer,
        // never a successful end of stream.
        reader.read_exact(&mut length).with_context(|| {
            format!(
                "block stream ended at offset {offset} before the terminal zero-length block"
            )
        })?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 {
            break;
        }
        if length > buffer.len() {
            anyhow::bail!("oversized block {length}");
        }
        reader.read_exact(&mut buffer[..length])?;
        file.write_all(&buffer[..length])?;
        if hash {
            let hash = blake3::hash(&buffer[..length]);
            sha.update(&buffer[..length]);
            pending.push(ChunkCheckpoint {
                chunk_index: index,
                chunk_blake3: hash.as_bytes().to_vec(),
                uncompressed_length: length as u32,
            });
        }
        offset += length as u64;
        index += 1;
        if hash && (offset - durable >= checkpoint_bytes) {
            file.sync_data()?;
            if let Some((transfer_id, journal, file_id)) = journal.as_ref() {
                let last = pending.last().map(|chunk| chunk.chunk_blake3.clone());
                let digest = sha.clone().finalize();
                journal.checkpoint_chunks(
                    transfer_id,
                    file_id,
                    0,
                    &pending,
                    1,
                    &digest,
                    offset,
                    last.as_deref(),
                )?;
            }
            pending.clear();
            durable = offset;
        }
    }
    file.flush()?;
    file.sync_all()?;
    if hash {
        if let Some((transfer_id, journal, file_id)) = journal.as_ref() {
            if durable < offset {
                file.sync_data()?;
                let last = pending.last().map(|chunk| chunk.chunk_blake3.clone());
                let digest = sha.clone().finalize();
                journal.checkpoint_chunks(
                    transfer_id,
                    file_id,
                    0,
                    &pending,
                    1,
                    &digest,
                    offset,
                    last.as_deref(),
                )?;
            }
        }
        let _ = sha.finalize();
    }
    Ok(())
}

/// (transfer_id, Journal, file_id) for the journal mode.
fn bench_journal(path: &Path) -> Result<(Vec<u8>, Journal, Vec<u8>)> {
    let journal = Journal::open(path)?;
    let transfer_id = vec![0xB1; 16];
    let file_id = vec![0xB2; 16];
    journal.upsert_transfer(&TransferRecord {
        transfer_id: transfer_id.clone(),
        direction: "receive".into(),
        state: "active".into(),
        offer_digest: vec![0; 32],
        manifest_digest: vec![0; 32],
        root_mode: 1,
        root_name: None,
        collision_policy: 3,
        total_bytes: 0,
        committed_bytes: 0,
        destination_id: None,
        destination_kind: Some(2),
        max_file_attempts: 3,
        created_at: 1,
        updated_at: 1,
    })?;
    journal.upsert_file(&FileRecord::new_manifest(
        &transfer_id,
        &file_id,
        "bench.bin",
        0,
        0,
        &[0; 32],
        CHUNK_SIZE,
        0,
        None,
        None,
    ))?;
    Ok((transfer_id, journal, file_id))
}

fn write_blocks<W: Read + Write>(stream: &mut W, reader: &mut BufReader<File>) -> Result<()> {
    let mut buffer = vec![0u8; CHUNK_SIZE as usize];
    loop {
        let mut read = 0;
        while read < buffer.len() {
            let count = reader.read(&mut buffer[read..])?;
            if count == 0 {
                break;
            }
            read += count;
        }
        if read == 0 {
            break;
        }
        stream.write_all(&(read as u32).to_be_bytes())?;
        stream.write_all(&buffer[..read])?;
        if read < buffer.len() {
            break;
        }
    }
    // Always emit and flush the terminal zero-length block, including after a
    // short final fragment, then wait for the receiver's confirmation.
    stream.write_all(&0u32.to_be_bytes())?;
    stream.flush()?;
    await_block_stream_confirmation(stream)
        .context("awaiting receiver confirmation for the terminal block")
}

/// Best-effort acknowledgement that the terminal block arrived and the
/// receiver's output is durable. A peer that predates the confirmation never
/// reads it (and may already have closed), so a write failure here must not
/// turn a successful benchmark transfer into an error.
fn confirm_block_stream<W: Write>(stream: &mut W) {
    let _ = stream
        .write_all(BLOCK_STREAM_CONFIRM)
        .and_then(|()| stream.flush());
}

/// Wait until the receiver confirms the terminal block with the exact FTXOK
/// token. This fails closed: a clean EOF, a TLS UnexpectedEof, or any other
/// error before all five bytes arrive is a failed transfer. There is no
/// implicit downgrade for diagnostic receivers that do not send FTXOK; those
/// peers must be updated.
///
/// Reading the confirmation also keeps the sender alive until the receiver has
/// consumed the whole stream. That matters for TLS: a sender that closes right
/// after writing leaves the server's TLS 1.3 session tickets unread, which can
/// make TCP reset the connection and discard the tail of the transfer.
fn await_block_stream_confirmation<R: Read>(stream: &mut R) -> Result<()> {
    let mut confirm = [0u8; BLOCK_STREAM_CONFIRM.len()];
    let mut filled = 0;
    while filled < confirm.len() {
        match stream.read(&mut confirm[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(error).context(
                    "reading FTXOK block-stream confirmation from receiver (the peer may be an old diagnostic binary that must be updated)",
                );
            }
        }
    }
    if filled == 0 {
        anyhow::bail!(
            "receiver closed without sending the FTXOK confirmation of the terminal block; update the peer (old diagnostic receivers are not accepted)"
        );
    }
    if filled != confirm.len() {
        anyhow::bail!(
            "truncated block-stream confirmation: {filled} of {} bytes (FTXOK required)",
            confirm.len()
        );
    }
    if &confirm != BLOCK_STREAM_CONFIRM {
        anyhow::bail!("invalid block-stream confirmation from receiver (FTXOK required)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempFile(PathBuf);

    impl TempFile {
        fn new(tag: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ftx-bench-unit-{tag}-{}-{id}.bin",
                std::process::id()
            ));
            let _ = fs::remove_file(&path);
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
            let _ = fs::remove_file(format!("{}-wal", self.0.display()));
            let _ = fs::remove_file(format!("{}-shm", self.0.display()));
            let _ = fs::remove_file(format!("{}-journal", self.0.display()));
        }
    }

    fn patterned(len: usize) -> Vec<u8> {
        (0..len).map(|index| ((index * 31 + 7) % 251) as u8).collect()
    }

    fn encode_blocks(payload: &[u8], include_terminal: bool) -> Vec<u8> {
        let mut stream = Vec::new();
        for chunk in payload.chunks(CHUNK_SIZE as usize) {
            stream.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
            stream.extend_from_slice(chunk);
        }
        if include_terminal {
            stream.extend_from_slice(&0u32.to_be_bytes());
        }
        stream
    }

    struct CaptureStream {
        written: Vec<u8>,
        input: Cursor<Vec<u8>>,
    }

    impl std::io::Write for CaptureStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for CaptureStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }

    #[test]
    fn receiver_rejects_stream_truncated_before_terminal_block() {
        let payload = patterned(2 * CHUNK_SIZE as usize + 1);
        let stream = encode_blocks(&payload, false);
        let out = TempFile::new("truncated");
        let mut file = File::create(out.path()).unwrap();
        let error = copy_blocks(&mut Cursor::new(stream), &mut file, false, 0, None).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("terminal zero-length block"), "{message}");
        assert!(message.contains("before the terminal"), "{message}");
    }

    #[test]
    fn receiver_rejects_truncated_terminal_empty_stream_and_short_payload() {
        let payload = patterned(7000);
        let mut short_terminal = encode_blocks(&payload, true);
        short_terminal.truncate(short_terminal.len() - 2);
        let out = TempFile::new("short-terminal");
        let mut file = File::create(out.path()).unwrap();
        assert!(copy_blocks(&mut Cursor::new(short_terminal), &mut file, false, 0, None).is_err());

        // An empty stream is a missing terminal block, not an empty file.
        let out = TempFile::new("empty-stream");
        let mut file = File::create(out.path()).unwrap();
        assert!(copy_blocks(&mut Cursor::new(Vec::new()), &mut file, false, 0, None).is_err());

        let mut short_payload = Vec::new();
        short_payload.extend_from_slice(&100u32.to_be_bytes());
        short_payload.extend_from_slice(&[0u8; 40]);
        let out = TempFile::new("short-payload");
        let mut file = File::create(out.path()).unwrap();
        assert!(copy_blocks(&mut Cursor::new(short_payload), &mut file, false, 0, None).is_err());
    }

    #[test]
    fn receiver_accepts_complete_stream_with_terminal_block() {
        for payload in [
            Vec::new(),
            patterned(1),
            patterned(CHUNK_SIZE as usize + 1),
        ] {
            let stream = encode_blocks(&payload, true);
            let out = TempFile::new("complete");
            {
                let mut file = File::create(out.path()).unwrap();
                copy_blocks(&mut Cursor::new(stream), &mut file, false, 0, None).unwrap();
            }
            assert_eq!(fs::read(out.path()).unwrap(), payload);
        }
    }

    #[test]
    fn four_mib_plus_one_round_trips_with_terminal_block_and_confirmation() {
        let payload = patterned(CHUNK_SIZE as usize + 1);
        let src = TempFile::new("src");
        fs::write(src.path(), &payload).unwrap();
        let mut stream = CaptureStream {
            written: Vec::new(),
            input: Cursor::new(BLOCK_STREAM_CONFIRM.to_vec()),
        };
        {
            let mut reader = BufReader::new(File::open(src.path()).unwrap());
            write_blocks(&mut stream, &mut reader).unwrap();
        }
        let framed = stream.written;
        assert_eq!(framed.len(), 2 * 4 + payload.len() + 4);
        assert_eq!(&framed[..4], &CHUNK_SIZE.to_be_bytes());
        assert_eq!(
            &framed[4 + CHUNK_SIZE as usize..8 + CHUNK_SIZE as usize],
            &1u32.to_be_bytes()
        );
        assert_eq!(framed[8 + CHUNK_SIZE as usize], payload[payload.len() - 1]);
        assert_eq!(&framed[framed.len() - 4..], &0u32.to_be_bytes());

        let out = TempFile::new("roundtrip");
        {
            let mut file = File::create(out.path()).unwrap();
            copy_blocks(&mut Cursor::new(framed), &mut file, false, 0, None).unwrap();
        }
        assert_eq!(fs::read(out.path()).unwrap(), payload);
    }

    struct EofAfterWrite {
        written: Vec<u8>,
    }

    impl std::io::Write for EofAfterWrite {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for EofAfterWrite {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed connection without sending TLS close_notify",
            ))
        }
    }

    #[test]
    fn sender_requires_exact_ftxok_and_rejects_eof_and_bad_confirmations() {
        let src = TempFile::new("sender-src");
        fs::write(src.path(), b"abc").unwrap();

        // Clean EOF after the terminal block (old raw receiver): fail closed.
        let mut legacy_eof = CaptureStream {
            written: Vec::new(),
            input: Cursor::new(Vec::new()),
        };
        {
            let mut reader = BufReader::new(File::open(src.path()).unwrap());
            let error = write_blocks(&mut legacy_eof, &mut reader).unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("FTXOK confirmation"), "{message}");
            assert!(message.contains("not accepted"), "{message}");
        }
        assert_eq!(
            &legacy_eof.written[legacy_eof.written.len() - 4..],
            &0u32.to_be_bytes()
        );
        assert_eq!(&legacy_eof.written[..4], &3u32.to_be_bytes());

        // TLS-style UnexpectedEof before any confirmation byte: fail closed.
        let mut legacy_tls = EofAfterWrite {
            written: Vec::new(),
        };
        {
            let mut reader = BufReader::new(File::open(src.path()).unwrap());
            let error = write_blocks(&mut legacy_tls, &mut reader).unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("reading FTXOK block-stream confirmation"), "{message}");
        }
        assert_eq!(
            &legacy_tls.written[legacy_tls.written.len() - 4..],
            &0u32.to_be_bytes()
        );

        let mut wrong = CaptureStream {
            written: Vec::new(),
            input: Cursor::new(b"NOPE!".to_vec()),
        };
        {
            let mut reader = BufReader::new(File::open(src.path()).unwrap());
            let error = write_blocks(&mut wrong, &mut reader).unwrap_err();
            assert!(format!("{error:#}").contains("invalid block-stream confirmation"));
        }

        let mut partial = CaptureStream {
            written: Vec::new(),
            input: Cursor::new(b"FT".to_vec()),
        };
        {
            let mut reader = BufReader::new(File::open(src.path()).unwrap());
            let error = write_blocks(&mut partial, &mut reader).unwrap_err();
            assert!(format!("{error:#}").contains("truncated block-stream confirmation"));
        }
    }

    #[test]
    fn server_confirms_only_after_terminal_block() {
        let payload = patterned(1234);
        let out = TempFile::new("server-confirm");
        let framed = encode_blocks(&payload, true);
        let mut stream = CaptureStream {
            written: Vec::new(),
            input: Cursor::new(framed),
        };
        run_server(&mut stream, Mode::Raw, out.path(), 64, None).unwrap();
        assert_eq!(stream.written, BLOCK_STREAM_CONFIRM.to_vec());
        assert_eq!(fs::read(out.path()).unwrap(), payload);

        let truncated = encode_blocks(&payload, false);
        let out = TempFile::new("server-truncated");
        let mut stream = CaptureStream {
            written: Vec::new(),
            input: Cursor::new(truncated),
        };
        assert!(run_server(&mut stream, Mode::Raw, out.path(), 64, None).is_err());
        assert!(stream.written.is_empty());
    }
}
