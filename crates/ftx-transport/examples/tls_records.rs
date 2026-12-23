//! Isolate local TLS record processing with ephemeral identities and no sockets.
//! This is a CPU diagnostic, never a wireless speed measurement.
use ftx_transport::{client_rustls_config, server_rustls_config, Identity};
use rustls::{ClientConnection, Connection, ServerConnection};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

fn drain(from: &mut Connection, wire: &mut Vec<u8>) -> anyhow::Result<()> {
    wire.clear();
    while from.wants_write() {
        anyhow::ensure!(from.write_tls(wire)? > 0, "no TLS output progress");
    }
    Ok(())
}

fn feed(to: &mut Connection, mut wire: &[u8]) -> anyhow::Result<()> {
    while !wire.is_empty() {
        anyhow::ensure!(to.read_tls(&mut wire)? > 0, "no TLS input progress");
        to.process_new_packets()?;
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let a = Identity::generate()?;
    let b = Identity::generate()?;
    let mut tx = Connection::Client(ClientConnection::new(
        client_rustls_config(&a, b.fingerprint())?.into(),
        "fastshare".try_into()?,
    )?);
    let mut rx = Connection::Server(ServerConnection::new(
        server_rustls_config(&b, a.fingerprint())?.into(),
    )?);
    let mut wire = Vec::with_capacity(17000);
    for _ in 0..16 {
        drain(&mut tx, &mut wire)?;
        feed(&mut rx, &wire)?;
        drain(&mut rx, &mut wire)?;
        feed(&mut tx, &wire)?;
        if !tx.is_handshaking() && !rx.is_handshaking() && !tx.wants_write() {
            break;
        }
    }
    anyhow::ensure!(!tx.is_handshaking() && !rx.is_handshaking());
    let mut input = [0u8; 16384];
    let mut output = [0u8; 16384];
    let mut encrypt = Duration::ZERO;
    let mut decrypt = Duration::ZERO;
    const RECORDS: u32 = 65536;
    for i in 0..RECORDS {
        input[..4].copy_from_slice(&i.to_le_bytes());
        let start = Instant::now();
        tx.writer().write_all(&input)?;
        drain(&mut tx, &mut wire)?;
        encrypt += start.elapsed();
        let start = Instant::now();
        feed(&mut rx, &wire)?;
        rx.reader().read_exact(&mut output)?;
        decrypt += start.elapsed();
        anyhow::ensure!(input == output, "record mismatch");
    }
    let mb = f64::from(RECORDS) * input.len() as f64 / 1e6;
    println!(
        "{:?}: {:.3} MB in memory; encrypt {:.1} MB/s, decrypt {:.1} MB/s",
        tx.negotiated_cipher_suite().map(|s| s.suite()),
        mb,
        mb / encrypt.as_secs_f64(),
        mb / decrypt.as_secs_f64()
    );
    Ok(())
}
