//! Regression tests for the raw/tls/journal diagnostic block stream.
//!
//! These cover the failure where a TLS sender closed before the receiver had
//! consumed the tail of the stream, the receiver treated the resulting EOF as
//! a clean end, and both processes exited 0 with the final fragment missing.
//! Senders now fail closed unless the receiver returns the exact FTXOK
//! confirmation, while receivers still tolerate old senders that never read it.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use ftx_bench::{run_client, run_server, Mode};
use ftx_transport::Identity;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);
const FOUR_MIB: usize = 4 * 1024 * 1024;

struct TempPath(PathBuf);

impl TempPath {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let name = format!("ftx-bench-it-{tag}-{}-{id}", std::process::id());
        Self(std::env::temp_dir().join(name))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(format!("{}-wal", self.0.display()));
        let _ = fs::remove_file(format!("{}-shm", self.0.display()));
        let _ = fs::remove_file(format!("{}-journal", self.0.display()));
    }
}

fn pattern(len: usize) -> Vec<u8> {
    let mut value = 0x1234_5678u32;
    (0..len)
        .map(|_| {
            value = value.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (value >> 24) as u8
        })
        .collect()
}

fn encode_blocks(payload: &[u8], include_terminal: bool) -> Vec<u8> {
    let mut stream = Vec::new();
    for chunk in payload.chunks(FOUR_MIB) {
        stream.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        stream.extend_from_slice(chunk);
    }
    if include_terminal {
        stream.extend_from_slice(&0u32.to_be_bytes());
    }
    stream
}

fn read_block_stream_to_terminal<R: Read>(stream: &mut R) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = vec![0u8; FOUR_MIB];
    loop {
        let mut length = [0u8; 4];
        stream.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 {
            break;
        }
        stream.read_exact(&mut buffer[..length])?;
        out.extend_from_slice(&buffer[..length]);
    }
    Ok(out)
}

fn tls_listener() -> (TcpListener, Identity, Identity) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_identity = Identity::generate().unwrap();
    let client_identity = Identity::generate().unwrap();
    (listener, server_identity, client_identity)
}

/// Half-close the underlying TCP write side so the peer observes EOF without
/// the client's unread TLS session tickets turning close() into a TCP reset.
fn tls_half_close_write(tls: &mut ftx_transport::TlsStream) {
    match tls {
        ftx_transport::TlsStream::Client(stream) => {
            let _ = stream.sock.shutdown(std::net::Shutdown::Write);
        }
        ftx_transport::TlsStream::Server(stream) => {
            let _ = stream.sock.shutdown(std::net::Shutdown::Write);
        }
    }
}

#[test]
fn raw_four_mib_plus_one_round_trip_preserves_final_byte() {
    let payload = pattern(FOUR_MIB + 1);
    let src = TempPath::new("raw-src");
    let dst = TempPath::new("raw-dst");
    fs::write(&src.0, &payload).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let dst_thread = dst.0.clone();
    let server = thread::spawn(move || -> anyhow::Result<()> {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_nodelay(true).unwrap();
        run_server(&mut stream, Mode::Raw, &dst_thread, 64, None)
    });
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    run_client(&mut stream, Mode::Raw, &src.0, 64, None).unwrap();
    server.join().unwrap().unwrap();
    assert_eq!(fs::read(&dst.0).unwrap(), payload);
}

#[test]
fn journal_four_mib_plus_one_round_trip_preserves_final_byte() {
    let payload = pattern(FOUR_MIB + 1);
    let src = TempPath::new("journal-src");
    let dst = TempPath::new("journal-dst");
    let recv_journal = TempPath::new("journal-recv");
    fs::write(&src.0, &payload).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let dst_thread = dst.0.clone();
    let journal_thread = recv_journal.0.clone();
    let server = thread::spawn(move || -> anyhow::Result<()> {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_nodelay(true).unwrap();
        run_server(
            &mut stream,
            Mode::Journal,
            &dst_thread,
            1,
            Some(&journal_thread),
        )
    });
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    run_client(&mut stream, Mode::Journal, &src.0, 1, None).unwrap();
    server.join().unwrap().unwrap();
    assert_eq!(fs::read(&dst.0).unwrap(), payload);
    assert!(recv_journal.path().is_file());
}

#[test]
fn tls_four_mib_plus_one_round_trip_preserves_final_byte() {
    let payload = pattern(FOUR_MIB + 1);
    let src = TempPath::new("tls-src");
    let dst = TempPath::new("tls-dst");
    fs::write(&src.0, &payload).unwrap();

    let (listener, server_identity, client_identity) = tls_listener();
    let address = listener.local_addr().unwrap();
    let client_pin = client_identity.fingerprint();
    let server_pin = server_identity.fingerprint();
    let dst_thread = dst.0.clone();
    let server = thread::spawn(move || -> anyhow::Result<()> {
        let (stream, _) = listener.accept().unwrap();
        stream.set_nodelay(true).unwrap();
        let mut tls = ftx_transport::accept(stream, server_identity, client_pin)?;
        run_server(&mut tls, Mode::Tls, &dst_thread, 64, None)
    });
    let stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    let mut tls = ftx_transport::connect(stream, client_identity, server_pin).unwrap();
    run_client(&mut tls, Mode::Tls, &src.0, 64, None).unwrap();
    drop(tls);
    server.join().unwrap().unwrap();
    let received = fs::read(&dst.0).unwrap();
    assert_eq!(received.len(), FOUR_MIB + 1);
    assert_eq!(received, payload);
}

#[test]
fn tls_receiver_rejects_stream_without_terminal_block() {
    let payload = pattern(FOUR_MIB + 1);
    let framed = encode_blocks(&payload, false);
    let dst = TempPath::new("tls-trunc-dst");

    let (listener, server_identity, client_identity) = tls_listener();
    let address = listener.local_addr().unwrap();
    let client_pin = client_identity.fingerprint();
    let server_pin = server_identity.fingerprint();
    let dst_thread = dst.0.clone();
    let server = thread::spawn(move || -> anyhow::Result<()> {
        let (stream, _) = listener.accept().unwrap();
        stream.set_nodelay(true).unwrap();
        let mut tls = ftx_transport::accept(stream, server_identity, client_pin)?;
        run_server(&mut tls, Mode::Tls, &dst_thread, 64, None)
    });
    let stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    let mut tls = ftx_transport::connect(stream, client_identity, server_pin).unwrap();
    tls.write_all(&framed).unwrap();
    tls.flush().unwrap();
    tls_half_close_write(&mut tls);
    // Drain server tickets / close so the client does not reset the connection
    // before the receiver has observed the missing terminal block.
    let mut sink = [0u8; 1024];
    loop {
        match tls.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(_) => continue,
        }
    }
    drop(tls);

    let result = server.join().unwrap();
    let error = match result {
        Ok(()) => panic!("truncated TLS stream must not succeed"),
        Err(error) => error,
    };
    let message = format!("{error:#}");
    assert!(message.contains("terminal zero-length block"), "{message}");
}

#[test]
fn tls_sender_rejects_receiver_without_ftxok_confirmation() {
    let payload = pattern(FOUR_MIB + 1);
    let src = TempPath::new("tls-legacy-recv-src");
    fs::write(&src.0, &payload).unwrap();

    let (listener, server_identity, client_identity) = tls_listener();
    let address = listener.local_addr().unwrap();
    let client_pin = client_identity.fingerprint();
    let server_pin = server_identity.fingerprint();
    let expected = payload.clone();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_nodelay(true).unwrap();
        let mut tls = ftx_transport::accept(stream, server_identity, client_pin).unwrap();
        let received = read_block_stream_to_terminal(&mut tls).unwrap();
        assert_eq!(received, expected);
        // Old diagnostic receiver: closes after the terminal block with no FTXOK.
    });
    let stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    let mut tls = ftx_transport::connect(stream, client_identity, server_pin).unwrap();
    let error = run_client(&mut tls, Mode::Tls, &src.0, 64, None)
        .expect_err("TLS sender must fail closed without FTXOK");
    let message = format!("{error:#}");
    assert!(message.contains("FTXOK"), "{message}");
    assert!(message.contains("reading FTXOK block-stream confirmation"), "{message}");
    server.join().unwrap();
}

#[test]
fn raw_sender_rejects_receiver_without_ftxok_confirmation() {
    let payload = pattern(FOUR_MIB + 1);
    let src = TempPath::new("raw-legacy-recv-src");
    fs::write(&src.0, &payload).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let expected = payload.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let received = read_block_stream_to_terminal(&mut stream).unwrap();
        assert_eq!(received, expected);
        // Old diagnostic receiver: closes after the terminal block with no FTXOK.
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let error = run_client(&mut stream, Mode::Raw, &src.0, 64, None)
        .expect_err("raw sender must fail closed without FTXOK");
    let message = format!("{error:#}");
    assert!(message.contains("closed without sending the FTXOK confirmation"), "{message}");
    assert!(message.contains("not accepted"), "{message}");
    server.join().unwrap();
}

#[test]
fn raw_receiver_tolerates_legacy_sender_that_closes_without_reading_confirmation() {
    let payload = pattern(70_001);
    let framed = encode_blocks(&payload, true);
    let dst = TempPath::new("raw-legacy-send-dst");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let dst_thread = dst.0.clone();
    let server = thread::spawn(move || -> anyhow::Result<()> {
        let (mut stream, _) = listener.accept().unwrap();
        run_server(&mut stream, Mode::Raw, &dst_thread, 64, None)
    });
    let mut stream = TcpStream::connect(address).unwrap();
    stream.write_all(&framed).unwrap();
    stream.flush().unwrap();
    drop(stream);
    server.join().unwrap().unwrap();
    assert_eq!(fs::read(&dst.0).unwrap(), payload);
}
