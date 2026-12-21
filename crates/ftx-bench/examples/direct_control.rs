//! Loopback-only control for the diagnostic protocol. Android always listens.
use anyhow::{ensure, Result};
use ftx_transport::Identity;
use std::{
    io::{self, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::Duration,
};
fn main() -> Result<()> {
    let identity = Identity::generate()?;
    let port = std::env::args()
        .nth(1)
        .map(|p| p.parse::<u16>())
        .transpose()?;
    let listener = if port.is_none() {
        Some(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?)
    } else {
        None
    };
    println!(
        "{} {}",
        identity.fingerprint_hex(),
        match &listener {
            Some(l) => l.local_addr()?.port(),
            None => 0,
        }
    );
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let (pin, id) = line
        .trim()
        .split_once(' ')
        .ok_or_else(|| anyhow::anyhow!("missing pin"))?;
    let pin = hex::decode(pin)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("pin length"))?;
    let id = hex::decode(id)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("session length"))?;
    let stream = match listener {
        Some(l) => l.accept()?.0,
        None => TcpStream::connect_timeout(
            &(Ipv4Addr::LOCALHOST, port.unwrap()).into(),
            Duration::from_secs(3),
        )?,
    };
    ensure!(stream.peer_addr()?.ip().is_loopback(), "nonlocal control");
    let proof = ftx_bench::direct::loopback_control(stream, identity, pin, id, port.is_none())?;
    println!("OK {}", hex::encode(proof));
    Ok(())
}
