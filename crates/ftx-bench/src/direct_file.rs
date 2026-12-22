//! Real Direct file data plane over one pinned receipt-TLS connection.
//!
//! One `FileTrial` moves exactly one real regular file of `bytes` bytes
//! (up to 100 GB per selected file) on one direct `Route`. The sender is the TCP client; the
//! receiver is the TCP listener bound to `route.local:route.port`. There is no
//! DNS, alternate route, plaintext fallback, retry or network/permission
//! configuration in this module.
//!
//! Reused production pieces:
//! - `ftx_core::send_files` / `receive_files_with_policy` for the FTX/1
//!   manifest, consent point, chunk framing, checkpoints, BLAKE3 chunk checks
//!   and SHA-256 verification.
//! - `ftx_transport::receipt::connect/accept/finish/verify` for exact peer-pin
//!   TLS 1.3 and the dual-signed manifest receipt.
//! - `direct::Lease`, `Route` and the same-process OS-selected IPv4 source
//!   guard. The lease observation must stay fresh (< 500 ms) for the whole
//!   attempt; the watchdog polls it every 20 ms and shuts the socket down when
//!   the lease is revoked, expires, loses route/session agreement, or is denied.
//!
//! Budget contract: before any socket bind/connect, `Lease::reserve_file`
//! atomically charges the exact declared payload `bytes` once through the
//! single-use lease callback. Invalid sizes outside the approved sizes and repeated
//! reservations fail closed without invoking the callback. The diagnostic
//! `reserve_pair` 131,072-byte behavior is unchanged and shares the same
//! one-shot callback, so one lease can never fuel both a diagnostic trial and
//! a file attempt.
//!
//! Hooks contract (`FileHooks: Sync`):
//! - `listening()` is called once on the receiver after the listener is bound,
//!   before accepting the sender. It is never called on the sender.
//! - `approve(name, bytes)` is called on the receiver at the FTX manifest
//!   consent point, with the real single-file manifest name and total size,
//!   before destination/staging files or directories are created. Returning
//!   `false` declines the offer (the receiver sends FTX REJECT and no file is
//!   accepted). Multi-file offers or totals that differ from `FileTrial::bytes`
//!   are rejected without calling `approve`. It is never called on the sender.
//! - `progress(done, total)` forwards the production transfer progress observer
//!   on both ends; values are monotonic and final `done == total == bytes`.
//!   That final FTX progress event is emitted only after the core has verified,
//!   published and committed the file, so it is not used as the payload-phase
//!   boundary.
//!
//! Report contract: `FileReport::sha256` is the verified SHA-256 of the single
//! file (independently re-hashed from the source/destination file and checked
//! against the core outcome). `FileReport::receipt` is the complete signed
//! manifest receipt text, including its final newline; the same receipt is
//! also left saved on disk by [`ftx_transport::receipt::finish`] under
//! `<source parent>/receipts/` on the sender and `<destination>/receipts/` on
//! the receiver, then checked with exact sender/receiver pins using
//! [`ftx_transport::receipt::verify`]. `elapsed` is local monotonic time from
//! the start of `run` through receipt verification.
//!
//! Receiver timing contract: `FileReport::payload_ns` is the local monotonic
//! interval from the return of the receiver's `approve` hook (after it returns
//! true) until the FTX receiver payload phase completes: every DATA frame is
//! accepted, BLAKE3-checked, written to staging, synced and covered by the
//! final durable checkpoint, before full-file SHA-256 comparison, publish and
//! receipt exchange. `FileReport::verified_ns` runs from the same approval
//! return until full verification succeeds, ending at the same instant as
//! `elapsed` (after independent SHA-256 re-read and saved receipt verify).
//! Both are `Some` only on a verified receiver success, `None` on the sender
//! or on any failed attempt (which returns no report at all).
//!
//! Loopback routes are accepted only when this crate itself is compiled under
//! `cfg(test)` for the integration tests below; production builds require two
//! distinct private IPv4 endpoints on the fixed Direct file port 45000.

use crate::direct::{
    probe_os_selected_source, validate_connected, Lease, Route, Supervisor, FILE_BYTES_MAX,
};
use anyhow::{anyhow, ensure, Context, Result};
use ftx_core::{receive_files_with_policy, send_files, ReceiveConfig, SendConfig, TransferOutcome};
use ftx_transport::Identity;
use sha2::{Digest, Sha256};
use socket2::{Domain, Socket, Type};
use std::cell::RefCell;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Fixed TCP port for every Direct file transfer, for both group-owner
/// topologies (Android GO and Windows GO) and either sender.
pub const FILE_PORT: u16 = 45_000;
const TICK: Duration = Duration::from_millis(20);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_millis(300);
const TRANSFER_READ_POLL: Duration = Duration::from_millis(100);

/// Optional selected single-file binding: the exact portable original
/// basename and the exact expected 32-byte SHA-256 of the file content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedFile {
    pub name: String,
    pub sha256: [u8; 32],
}

/// One real file attempt over a direct route. `path` is the source regular
/// file when `send`, or the destination directory when receiving.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileTrial {
    pub route: Route,
    pub session: [u8; 16],
    pub peer_pin: [u8; 32],
    pub send: bool,
    pub path: PathBuf,
    pub bytes: u64,
}

/// Synchronous observer hooks supplied by the caller/platform. They must not
/// block indefinitely because the watchdog/lease freshness clock keeps ticking.
pub trait FileHooks: Sync {
    fn listening(&self);
    fn approve(&self, name: &str, bytes: u64) -> bool;
    fn progress(&self, done: u64, total: u64);
}

/// Verified successful file attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileReport {
    pub bytes: u64,
    /// Overall local monotonic time from the start of `run` through full
    /// verification (independent SHA-256 re-read and signed receipt check).
    pub elapsed: Duration,
    pub sha256: [u8; 32],
    /// Full dual-signed manifest receipt text, including the final newline.
    pub receipt: String,
    /// Receiver only: monotonic nanoseconds from the return of the receiver's
    /// `approve` hook until the accepted file's payload phase completed (all
    /// DATA frames accepted, written to staging, synced and covered by the
    /// final durable checkpoint; before full-file SHA-256 comparison and
    /// publish). `None` on the sender or when that phase was not observed.
    pub payload_ns: Option<u64>,
    /// Receiver only: monotonic nanoseconds from the return of the receiver's
    /// `approve` hook until full verification succeeded (same endpoint as
    /// `elapsed`). `None` on the sender or when approval was not observed.
    pub verified_ns: Option<u64>,
}

/// Receiver phase clocks captured by the hooks installed in `exchange`.
/// Both instants are monotonic and are read on the receiver's transfer thread.
#[derive(Clone, Copy, Default)]
struct ReceiverPhaseState {
    approval_returned: Option<Instant>,
    payload_completed: Option<Instant>,
}

impl ReceiverPhaseState {
    fn finish(self, verified_at: Instant) -> (Option<u64>, Option<u64>) {
        let Some(approval) = self.approval_returned else {
            return (None, None);
        };
        let payload_ns = self
            .payload_completed
            .and_then(|payload| payload.checked_duration_since(approval))
            .and_then(|elapsed| u64::try_from(elapsed.as_nanos()).ok());
        let verified_ns = verified_at
            .checked_duration_since(approval)
            .and_then(|elapsed| u64::try_from(elapsed.as_nanos()).ok());
        (payload_ns, verified_ns)
    }
}

impl FileTrial {
    /// Run this end of one file attempt under `lease` using `identity` (its
    /// temporary identity is supplied by value; the peer must pin its
    /// fingerprint and this trial pins `peer_pin`).
    pub fn run<F: FnOnce([u8; 16], usize) -> bool + Send>(
        self,
        identity: Identity,
        lease: &Lease<F>,
        hooks: Arc<dyn FileHooks + Send + Sync>,
    ) -> Result<FileReport> {
        let probe = |route: &Route| probe_os_selected_source(route);
        self.run_inner(identity, lease, hooks, cfg!(test), &probe, None)
    }

    /// Run an optional selected single-file attempt. The sender binds the
    /// exact portable source basename and content SHA-256 before any socket
    /// I/O; the receiver requires the exact same offer name and size, explicit
    /// local approval, and the expected digest before success or receipt.
    pub fn run_selected<F: FnOnce([u8; 16], usize) -> bool + Send>(
        self,
        identity: Identity,
        lease: &Lease<F>,
        hooks: Arc<dyn FileHooks + Send + Sync>,
        selected: SelectedFile,
    ) -> Result<FileReport> {
        let probe = |route: &Route| probe_os_selected_source(route);
        self.run_inner(
            identity,
            lease,
            hooks,
            cfg!(test),
            &probe,
            Some(selected),
        )
    }

    #[cfg(test)]
    fn run_with_probe<F: FnOnce([u8; 16], usize) -> bool + Send>(
        self,
        identity: Identity,
        lease: &Lease<F>,
        hooks: Arc<dyn FileHooks + Send + Sync>,
        probe: &(dyn Fn(&Route) -> Result<Ipv4Addr> + Sync),
    ) -> Result<FileReport> {
        self.run_inner(identity, lease, hooks, true, probe, None)
    }

    fn run_inner<F: FnOnce([u8; 16], usize) -> bool + Send>(
        self,
        identity: Identity,
        lease: &Lease<F>,
        hooks: Arc<dyn FileHooks + Send + Sync>,
        allow_loopback: bool,
        probe: &(dyn Fn(&Route) -> Result<Ipv4Addr> + Sync),
        selected: Option<SelectedFile>,
    ) -> Result<FileReport> {
        let started = Instant::now();
        let r = self.route;
        validate_route(r, allow_loopback)?;

        let local_pin = identity.fingerprint();
        ensure!(self.session != [0; 16], "invalid session");
        ensure!(
            self.peer_pin != [0; 32] && self.peer_pin != local_pin,
            "invalid peer pin"
        );
        ensure!(
            (1..=FILE_BYTES_MAX as u64).contains(&self.bytes),
            "file size out of range"
        );
        let charged = self.bytes as usize;

        let ok = || lease.current(r, self.session);
        ensure!(
            ok() && lease.reserve_file(self.session, charged) && ok(),
            "guard or budget denied"
        );
        let active = || ok();
        ensure!(active(), "trial revoked before file validation");
        validate_path(&self)?;
        if let Some(selected) = selected.as_ref() {
            validate_selected(&self, selected)?;
        }

        // Same-process OS-selected source must match before any TCP bind/connect.
        ensure!(active(), "trial revoked before bind/connect");
        check_source(probe, r)?;

        let stream = if self.send {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
            socket.bind(&SocketAddr::from((r.local, 0)).into())?;
            ensure!(active(), "connect revoked");
            socket.connect_timeout(&SocketAddr::from((r.peer, r.port)).into(), CONNECT_TIMEOUT)?;
            socket.into()
        } else {
            let listener = TcpListener::bind(SocketAddrV4::new(r.local, r.port))?;
            listener.set_nonblocking(true)?;
            hooks.listening();
            loop {
                ensure!(active(), "listener revoked");
                match listener.accept() {
                    Ok((socket, _)) => {
                        // Accepted sockets may inherit nonblocking mode on
                        // Windows; blocking TLS IO needs the mode restored.
                        socket.set_nonblocking(false)?;
                        break socket;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(TICK)
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        };
        validate_connected(&stream, r, !self.send)?;
        ensure!(active(), "trial revoked before exchange");
        // Re-check immediately before the TLS/FTX exchange.
        check_source(probe, r)?;

        let stop = stream.try_clone()?;
        let halted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let exchange_active = || ok() && !halted.load(std::sync::atomic::Ordering::SeqCst);
        let result = std::thread::scope(|scope| -> Result<([u8; 32], String, Option<ReceiverPhaseState>)> {
            let (tx, rx) = mpsc::channel::<()>();
            let active_ref = &active;
            let exchange_active_ref = &exchange_active;
            let halted_watchdog = Arc::clone(&halted);
            let watchdog = scope.spawn(move || -> Result<()> {
                let watch = || -> Result<()> {
                    if !active_ref() {
                        halted_watchdog.store(true, std::sync::atomic::Ordering::SeqCst);
                        let _ = stop.shutdown(Shutdown::Both);
                        return Err(anyhow!("lease revoked during exchange"));
                    }
                    if let Err(error) = check_source(probe, r) {
                        halted_watchdog.store(true, std::sync::atomic::Ordering::SeqCst);
                        let _ = stop.shutdown(Shutdown::Both);
                        return Err(error.context("same-process source changed during exchange"));
                    }
                    Ok(())
                };
                loop {
                    match rx.recv_timeout(TICK) {
                        Ok(()) => return Ok(()),
                        Err(mpsc::RecvTimeoutError::Timeout) => watch()?,
                        Err(mpsc::RecvTimeoutError::Disconnected) => return watch(),
                    }
                }
            });
            let inner = self.exchange(
                identity,
                stream,
                exchange_active_ref,
                Arc::clone(&hooks),
                selected.as_ref(),
            );
            let _ = tx.send(());
            let watchdog_result = watchdog
                .join()
                .unwrap_or_else(|_| Err(anyhow!("watchdog thread panicked")));
            if let Err(error) = watchdog_result {
                return Err(error);
            }
            if !active() {
                return Err(anyhow!("supervisor stopped"));
            }
            inner
        });

        ensure!(active(), "trial revoked after exchange");
        // And again after the exchange, before reporting success.
        check_source(probe, r)?;
        ensure!(ok(), "lease revoked after exchange");
        let (sha256, receipt, receiver_phase) = result?;
        // Same endpoint as `elapsed`, after all verification and guards.
        let verified_at = Instant::now();
        let elapsed = verified_at.duration_since(started);
        let (payload_ns, verified_ns) = receiver_phase
            .map(|phase| phase.finish(verified_at))
            .unwrap_or((None, None));
        Ok(FileReport {
            bytes: self.bytes,
            elapsed,
            sha256,
            receipt,
            payload_ns,
            verified_ns,
        })
    }

    fn exchange(
        &self,
        identity: Identity,
        stream: TcpStream,
        exchange_active: &(dyn Fn() -> bool + Sync),
        hooks: Arc<dyn FileHooks + Send + Sync>,
        selected: Option<&SelectedFile>,
    ) -> Result<([u8; 32], String, Option<ReceiverPhaseState>)> {
        stream.set_read_timeout(Some(HANDSHAKE_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(HANDSHAKE_IO_TIMEOUT))?;
        let mut tls = if self.send {
            ftx_transport::receipt::connect(stream, &identity, self.peer_pin)
                .context("receipt TLS connect")?
        } else {
            let (tls, actual) =
                ftx_transport::receipt::accept(stream, &identity, vec![self.peer_pin])
                    .context("receipt TLS accept")?;
            ensure!(actual == self.peer_pin, "peer pin mismatch");
            tls
        };
        ensure!(exchange_active(), "lease revoked after TLS handshake");

        // Keep transfer I/O polling so cancellation/expiry is observed even
        // when an underlying blocking socket call is not interrupted by
        // shutdown. rustls keeps partial TLS input/output across timeouts;
        // ActiveTls retries the same operation only while the lease is live.
        tls.set_read_timeout(Some(TRANSFER_READ_POLL))?;
        tls.set_write_timeout(Some(TRANSFER_READ_POLL))?;

        // Receiver phase clocks: approval returns (after the caller's hook
        // returns true), then the real FTX receiver payload-complete observer
        // fires after all payload DATA is written, synced and checkpointed but
        // before full-file SHA-256 comparison and publish.
        let receiver_phase = Rc::new(RefCell::new(ReceiverPhaseState::default()));
        let outcome = {
            let mut guarded = ActiveTls {
                inner: &mut tls,
                active: exchange_active,
            };
            if self.send {
                let mut config = SendConfig::default();
                if let Some(selected) = selected {
                    // The manifest and signed receipt keep the exact original
                    // selected basename.
                    config.relative_names = Some(vec![selected.name.clone()]);
                }
                let progress_hooks = Arc::clone(&hooks);
                ftx_core::with_progress(
                    move |done, total| progress_hooks.progress(done, total),
                    || send_files(&mut guarded, std::slice::from_ref(&self.path), &config),
                )
                .map_err(anyhow::Error::from)
                .context("sending file")?
            } else {
                let config = ReceiveConfig::default();
                let expected = self.bytes;
                let selected_name: Option<String> =
                    selected.map(|selected| selected.name.clone());
                let approve_hooks = Arc::clone(&hooks);
                let progress_hooks = Arc::clone(&hooks);
                let approve_phase = Rc::clone(&receiver_phase);
                let payload_phase = Rc::clone(&receiver_phase);
                ftx_core::with_offer_consent(
                    move |name, count, total| {
                        let offered = count == 1
                            && total == expected
                            && selected_name
                                .as_deref()
                                .map_or(true, |selected| name == selected);
                        let approved = offered && approve_hooks.approve(name, total);
                        if approved {
                            approve_phase.borrow_mut().approval_returned = Some(Instant::now());
                        }
                        approved
                    },
                    || {
                        ftx_core::with_receiver_payload_complete(
                            move || {
                                let mut phase = payload_phase.borrow_mut();
                                if phase.approval_returned.is_some() {
                                    phase.payload_completed = Some(Instant::now());
                                }
                            },
                            || {
                                ftx_core::with_progress(
                                    move |done, total| progress_hooks.progress(done, total),
                                    || receive_files_with_policy(&mut guarded, &self.path, &config),
                                )
                            },
                        )
                    },
                )
                .map_err(anyhow::Error::from)
                .context("receiving file")?
            }
        };
        let receiver_phase = if self.send {
            None
        } else {
            Some(*receiver_phase.borrow())
        };

        ensure!(exchange_active(), "lease revoked after file transfer");
        let sha256 = verify_outcome(self, &outcome, selected)?;
        ensure!(exchange_active(), "lease revoked before signed receipt");

        let receipt_dir = if self.send {
            receipt_dir_for_source(&self.path)
        } else {
            self.path.clone()
        };
        let receipt_path =
            ftx_transport::receipt::finish(&mut tls, &identity, &outcome, &receipt_dir)
                .context("signed receipt exchange")?
                .ok_or_else(|| anyhow!("signed receipt unavailable"))?;
        ensure!(exchange_active(), "lease revoked after signed receipt");

        let receipt = fs::read_to_string(&receipt_path)
            .with_context(|| format!("reading saved receipt {}", receipt_path.display()))?;
        ensure!(
            receipt.ends_with('\n'),
            "signed receipt missing final newline"
        );
        let (sender_pin, receiver_pin) = if self.send {
            (identity.fingerprint(), self.peer_pin)
        } else {
            (self.peer_pin, identity.fingerprint())
        };
        ftx_transport::receipt::verify(&receipt_path, sender_pin, receiver_pin)
            .with_context(|| format!("verifying saved receipt {}", receipt_path.display()))?;
        Ok((sha256, receipt, receiver_phase))
    }
}

/// Retry timeout reads while the lease is live; return promptly once inactive.
/// rustls retains partial TLS records across a socket read timeout, so retrying
/// the same untouched buffer is safe.
struct ActiveTls<'a> {
    inner: &'a mut ftx_transport::TlsStream,
    active: &'a (dyn Fn() -> bool + Sync),
}

impl Read for ActiveTls<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            if !(self.active)() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "direct file lease inactive",
                ));
            }
            match self.inner.read(buffer) {
                Ok(count) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if !(self.active)() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "direct file lease inactive",
                        ));
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl Write for ActiveTls<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        loop {
            if !(self.active)() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "direct file lease inactive",
                ));
            }
            match self.inner.write(buffer) {
                Ok(count) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if !(self.active)() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "direct file lease inactive",
                        ));
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            if !(self.active)() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "direct file lease inactive",
                ));
            }
            match self.inner.flush() {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if !(self.active)() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "direct file lease inactive",
                        ));
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Exact Direct file endpoint validation. Production routes must be two
/// distinct private IPv4 endpoints on [`FILE_PORT`]; loopback exists only for
/// the `cfg(test)` harness. No DNS, alternate port or fallback route.
pub(crate) fn validate_route(route: Route, allow_loopback: bool) -> Result<()> {
    let loopback = allow_loopback
        && route.local.is_loopback()
        && route.peer.is_loopback()
        && route.port != 0;
    let route_ok = if loopback {
        true
    } else {
        route.local.is_private()
            && route.peer.is_private()
            && route.local != route.peer
            && route.port == FILE_PORT
    };
    ensure!(route_ok, "invalid route");
    Ok(())
}

fn check_source(probe: &(dyn Fn(&Route) -> Result<Ipv4Addr> + Sync), route: Route) -> Result<()> {
    let selected = probe(&route)?;
    ensure!(
        selected == route.local,
        "OS-selected source {selected} does not match route local {}",
        route.local
    );
    Ok(())
}

fn receipt_dir_for_source(source: &Path) -> PathBuf {
    source
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// Portable selected basename: ASCII `[A-Za-z0-9][A-Za-z0-9._ -]{0,119}`,
/// no trailing space or dot, no Windows reserved device stem and never the
/// generated-protocol name `direct-test.bin` (case-insensitive).
pub(crate) fn is_portable_selected_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 120 || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if !bytes[1..].iter().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b' ' | b'-')
    }) {
        return false;
    }
    if matches!(bytes[bytes.len() - 1], b' ' | b'.') {
        return false;
    }
    if name.eq_ignore_ascii_case("direct-test.bin") {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(|c: char| c == ' ' || c == '.')
        .to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return false;
    }
    if stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && matches!(stem.as_bytes()[3], b'1'..=b'9')
    {
        return false;
    }
    true
}

fn validate_selected(trial: &FileTrial, selected: &SelectedFile) -> Result<()> {
    ensure!(
        is_portable_selected_name(&selected.name),
        "selected file name is not portable"
    );
    if trial.send {
        let source_name = trial
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| anyhow!("selected source has no UTF-8 basename"))?;
        ensure!(
            source_name == selected.name,
            "selected source basename {} does not match {}",
            source_name,
            selected.name
        );
        let digest = sha256_regular(&trial.path, trial.bytes)?;
        ensure!(
            digest == selected.sha256,
            "selected source SHA-256 does not match expected digest"
        );
    }
    Ok(())
}

fn validate_path(trial: &FileTrial) -> Result<()> {
    if trial.send {
        let metadata = fs::symlink_metadata(&trial.path)
            .with_context(|| format!("source file {}", trial.path.display()))?;
        ensure!(
            metadata.file_type().is_file(),
            "source must be a regular file: {}",
            trial.path.display()
        );
        ensure!(
            metadata.len() == trial.bytes,
            "source size {} does not match declared {} bytes",
            metadata.len(),
            trial.bytes
        );
    } else {
        match fs::symlink_metadata(&trial.path) {
            Ok(metadata) => ensure!(
                metadata.file_type().is_dir(),
                "destination must be a directory: {}",
                trial.path.display()
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn verify_outcome(
    trial: &FileTrial,
    outcome: &TransferOutcome,
    selected: Option<&SelectedFile>,
) -> Result<[u8; 32]> {
    ensure!(
        outcome.files.len() == 1,
        "expected exactly one file outcome, got {}",
        outcome.files.len()
    );
    let file = &outcome.files[0];
    ensure!(!file.skipped, "file was skipped");
    ensure!(
        file.size == trial.bytes,
        "outcome size {} does not match declared {} bytes",
        file.size,
        trial.bytes
    );
    if let Some(selected) = selected {
        ensure!(
            file.path == selected.name,
            "outcome name does not match selected file"
        );
    }
    let actual_path = if trial.send {
        trial.path.clone()
    } else {
        ensure!(
            !file.committed_path.is_empty(),
            "missing committed destination path"
        );
        trial.path.join(&file.committed_path)
    };
    let digest = sha256_regular(&actual_path, trial.bytes)?;
    ensure!(digest == file.sha256, "SHA-256 verification failed");
    if let Some(selected) = selected {
        ensure!(
            digest == selected.sha256,
            "selected SHA-256 does not match expected digest"
        );
    }
    Ok(digest)
}

fn sha256_regular(path: &Path, expected_len: u64) -> Result<[u8; 32]> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("verifying {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file(),
        "verification target must be a regular file: {}",
        path.display()
    );
    ensure!(
        metadata.len() == expected_len,
        "size mismatch for {}: {} != {}",
        path.display(),
        metadata.len(),
        expected_len
    );
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| anyhow!("file size overflow"))?;
        hasher.update(&buffer[..count]);
    }
    ensure!(
        total == expected_len,
        "file size changed while verifying {}: {} != {}",
        path.display(),
        total,
        expected_len
    );
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::{Observation, OBSERVATION_MAX_AGE};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Mutex, MutexGuard};
    use std::time::Duration;

    type Debit = Box<dyn FnOnce([u8; 16], usize) -> bool + Send>;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "ftx-bench-direct-file-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn serial() -> MutexGuard<'static, ()> {
        crate::direct::LOOPBACK_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn free_port() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    fn loopback_route(port: u16) -> Route {
        Route {
            local: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            port,
        }
    }

    fn observation(route: Route, session: [u8; 16], age: Duration) -> Observation {
        Observation {
            route,
            session,
            oldest: Instant::now().checked_sub(age).unwrap_or_else(Instant::now),
            android_sequence: 1,
            windows_sequence: 1,
            station_and_internet_preserved: true,
            vpn_and_default_routes_unchanged: true,
            both_active_and_approved: true,
            both_members_and_on_link: true,
            thermal_and_cellular_ok: true,
        }
    }

    fn generated(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ len as u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state & 0xff) as u8
            })
            .collect()
    }

    fn make_lease(
        route: Route,
        session: [u8; 16],
        expected: usize,
        charges: Arc<Mutex<Vec<([u8; 16], usize)>>>,
        age: Duration,
    ) -> (Arc<Lease<Debit>>, Observation) {
        let initial = observation(route, session, age);
        let lease = Lease::new(
            initial,
            Box::new(move |session, bytes| {
                charges.lock().unwrap().push((session, bytes));
                bytes == expected
            }) as Debit,
        )
        .unwrap();
        (Arc::new(lease), initial)
    }

    struct Renewer {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Renewer {
        fn spawn(lease: Arc<Lease<Debit>>, initial: Observation) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_thread = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                let mut sequence = 1u64;
                let mut last = initial.oldest;
                while !stop_thread.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(80));
                    if stop_thread.load(Ordering::SeqCst) {
                        break;
                    }
                    let now = Instant::now();
                    if now <= last {
                        continue;
                    }
                    sequence += 1;
                    let next = Observation {
                        oldest: now,
                        android_sequence: sequence,
                        windows_sequence: sequence,
                        ..initial
                    };
                    last = now;
                    if !lease.renew(next) {
                        break;
                    }
                }
            });
            Self {
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for Renewer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    struct TestHooks {
        listening: AtomicBool,
        approve_result: bool,
        require_name: Option<String>,
        approvals: Mutex<Vec<(String, u64)>>,
        progress: Mutex<Vec<(u64, u64)>>,
        ready: Option<Mutex<Option<mpsc::Sender<()>>>>,
        tamper_on_complete: Option<PathBuf>,
    }

    impl TestHooks {
        fn new(approve_result: bool, require_name: Option<&str>) -> Self {
            Self {
                listening: AtomicBool::new(false),
                approve_result,
                require_name: require_name.map(str::to_owned),
                approvals: Mutex::new(Vec::new()),
                progress: Mutex::new(Vec::new()),
                ready: None,
                tamper_on_complete: None,
            }
        }

        fn with_ready(mut self, ready: mpsc::Sender<()>) -> Self {
            self.ready = Some(Mutex::new(Some(ready)));
            self
        }

        fn with_tamper_on_complete(mut self, path: PathBuf) -> Self {
            self.tamper_on_complete = Some(path);
            self
        }

        fn approvals(&self) -> Vec<(String, u64)> {
            self.approvals.lock().unwrap().clone()
        }

        fn progress(&self) -> Vec<(u64, u64)> {
            self.progress.lock().unwrap().clone()
        }

        fn is_listening(&self) -> bool {
            self.listening.load(Ordering::SeqCst)
        }
    }

    fn as_hooks(hooks: &Arc<TestHooks>) -> Arc<dyn FileHooks + Send + Sync> {
        hooks.clone()
    }

    impl FileHooks for TestHooks {
        fn listening(&self) {
            self.listening.store(true, Ordering::SeqCst);
            if let Some(ready) = &self.ready {
                if let Ok(mut slot) = ready.lock() {
                    if let Some(tx) = slot.take() {
                        let _ = tx.send(());
                    }
                }
            }
        }

        fn approve(&self, name: &str, bytes: u64) -> bool {
            self.approvals
                .lock()
                .unwrap()
                .push((name.to_owned(), bytes));
            if let Some(required) = &self.require_name {
                if name != required {
                    return false;
                }
            }
            self.approve_result
        }

        fn progress(&self, done: u64, total: u64) {
            self.progress.lock().unwrap().push((done, total));
            if done == total {
                if let Some(path) = &self.tamper_on_complete {
                    // Simulate post-payload corruption before full verification.
                    let _ = fs::write(path, b"corrupted after payload");
                }
            }
        }
    }

    fn single_receipt(dir: &Path) -> PathBuf {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        assert_eq!(entries.len(), 1, "expected one saved receipt in {dir:?}");
        entries.remove(0)
    }

    fn assert_progress(hooks: &TestHooks, bytes: u64) {
        let progress = hooks.progress();
        assert!(!progress.is_empty(), "progress must be reported");
        assert!(
            progress.windows(2).all(|pair| pair[1].0 >= pair[0].0),
            "progress must be monotonic: {progress:?}"
        );
        assert!(
            progress.iter().all(|(_, total)| *total == bytes),
            "progress total must equal declared bytes: {progress:?}"
        );
        assert_eq!(progress.last(), Some(&(bytes, bytes)));
    }

    #[test]
    fn lease_file_reservations_are_exact_bounded_and_single_use() {
        let route = loopback_route(4444);
        let session = [0x31; 16];
        for bytes in [0usize, 1, 65_536, FILE_BYTES_MAX, FILE_BYTES_MAX + 1] {
            let calls = Arc::new(Mutex::new(Vec::<usize>::new()));
            let recorded = Arc::clone(&calls);
            let lease = Lease::new(
                observation(route, session, Duration::ZERO),
                Box::new(move |_, amount| {
                    recorded.lock().unwrap().push(amount);
                    true
                }) as Debit,
            )
            .unwrap();
            let first = lease.reserve_file(session, bytes);
            let second = lease.reserve_file(session, bytes);
            if (1..=FILE_BYTES_MAX).contains(&bytes) {
                assert!(first, "valid {bytes} must reserve");
                assert!(!second, "reservation must be single use");
                assert_eq!(*calls.lock().unwrap(), vec![bytes]);
                assert!(!lease.reserve_pair(session, crate::direct::EACH));
            } else {
                assert!(!first, "out-of-range {bytes} must be denied");
                assert!(!second);
                assert!(calls.lock().unwrap().is_empty());
            }
        }

        // Wrong session and stale observation never invoke the callback.
        for (wrong_session, stale) in [(true, false), (false, true)] {
            let calls = Arc::new(Mutex::new(0usize));
            let recorded = Arc::clone(&calls);
            let age = if stale {
                OBSERVATION_MAX_AGE + Duration::from_millis(20)
            } else {
                Duration::ZERO
            };
            // Stale cannot even construct a lease, so test wrong session here
            // and separately prove stale reservation is denied after waiting.
            if stale {
                assert!(Lease::new(
                    observation(route, session, age),
                    Box::new(move |_, _| {
                        *recorded.lock().unwrap() += 1;
                        true
                    }) as Debit,
                )
                .is_err());
                continue;
            }
            let lease = Lease::new(
                observation(route, session, age),
                Box::new(move |_, _| {
                    *recorded.lock().unwrap() += 1;
                    true
                }) as Debit,
            )
            .unwrap();
            let attempted = if wrong_session { [0x32; 16] } else { session };
            assert!(!lease.reserve_file(attempted, 1024));
            assert_eq!(*calls.lock().unwrap(), 0);
        }

        // A lease that ages past 500 ms cannot reserve.
        let calls = Arc::new(Mutex::new(0usize));
        let recorded = Arc::clone(&calls);
        let lease = Lease::new(
            observation(route, session, Duration::ZERO),
            Box::new(move |_, _| {
                *recorded.lock().unwrap() += 1;
                true
            }) as Debit,
        )
        .unwrap();
        std::thread::sleep(OBSERVATION_MAX_AGE + Duration::from_millis(30));
        assert!(!lease.reserve_file(session, 1024));
        assert_eq!(*calls.lock().unwrap(), 0);

        // Diagnostic reservation still requires exactly EACH and 2*EACH bytes,
        // and consumes the same one-shot callback as file reservation.
        let calls = Arc::new(Mutex::new(Vec::<usize>::new()));
        let recorded = Arc::clone(&calls);
        let lease = Lease::new(
            observation(route, session, Duration::ZERO),
            Box::new(move |_, amount| {
                recorded.lock().unwrap().push(amount);
                true
            }) as Debit,
        )
        .unwrap();
        assert!(!lease.reserve_pair(session, crate::direct::EACH + 1));
        assert!(calls.lock().unwrap().is_empty());

        let calls = Arc::new(Mutex::new(Vec::<usize>::new()));
        let recorded = Arc::clone(&calls);
        let lease = Lease::new(
            observation(route, session, Duration::ZERO),
            Box::new(move |_, amount| {
                recorded.lock().unwrap().push(amount);
                true
            }) as Debit,
        )
        .unwrap();
        assert!(lease.reserve_pair(session, crate::direct::EACH));
        assert_eq!(*calls.lock().unwrap(), vec![2 * crate::direct::EACH]);
        assert!(!lease.reserve_file(session, 1024));
    }

    #[test]
    fn loopback_transfers_generated_file_verifies_both_ends_and_receipts() {
        let _serial = serial();
        let port = free_port();
        let route = loopback_route(port);
        let session = [0x41; 16];
        let bytes = 512 * 1024u64;
        let payload = generated(bytes as usize);

        let src_dir = TempDir::new("src");
        let dst_dir = TempDir::new("dst");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, &payload).unwrap();

        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_pin = receiver_id.fingerprint();

        let send_charges = Arc::new(Mutex::new(Vec::new()));
        let recv_charges = Arc::new(Mutex::new(Vec::new()));
        let (send_lease, send_initial) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&send_charges),
            Duration::ZERO,
        );
        let (recv_lease, recv_initial) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&recv_charges),
            Duration::ZERO,
        );
        let send_renew = Renewer::spawn(Arc::clone(&send_lease), send_initial);
        let recv_renew = Renewer::spawn(Arc::clone(&recv_lease), recv_initial);

        let (ready_tx, ready_rx) = mpsc::channel();
        let recv_hooks =
            Arc::new(TestHooks::new(true, Some("direct-test.bin")).with_ready(ready_tx));
        let send_hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")));

        let (send_result, recv_result) = std::thread::scope(|scope| {
            let recv_lease_thread = Arc::clone(&recv_lease);
            let recv_hooks_thread = Arc::clone(&recv_hooks);
            let recv_path = dst_dir.path().to_path_buf();
            let receiver = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin: sender_pin,
                    send: false,
                    path: recv_path,
                    bytes,
                }
                .run(
                    receiver_id,
                    recv_lease_thread.as_ref(),
                    as_hooks(&recv_hooks_thread),
                )
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receiver did not report listening");
            let send_result = FileTrial {
                route,
                session,
                peer_pin: receiver_pin,
                send: true,
                path: src.clone(),
                bytes,
            }
            .run(sender_id, send_lease.as_ref(), as_hooks(&send_hooks));
            if send_result.is_err() {
                recv_lease.revoke();
            }
            let recv_result = receiver.join().expect("receiver thread panicked");
            (send_result, recv_result)
        });
        drop(send_renew);
        drop(recv_renew);

        let send_report = send_result.unwrap();
        let recv_report = recv_result.unwrap();
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        assert_eq!(send_report.bytes, bytes);
        assert_eq!(recv_report.bytes, bytes);
        assert_eq!(send_report.sha256, digest);
        assert_eq!(recv_report.sha256, digest);
        // Receiver-only phase timing: approval return through payload
        // completion, then through full verification, both monotonic and
        // bounded by the overall elapsed time. The sender has no receiver
        // approval phase and must never claim receiver timing.
        assert_eq!(send_report.payload_ns, None);
        assert_eq!(send_report.verified_ns, None);
        let payload_ns = recv_report
            .payload_ns
            .expect("receiver payload phase timing");
        let verified_ns = recv_report
            .verified_ns
            .expect("receiver verified phase timing");
        let elapsed_ns = u64::try_from(recv_report.elapsed.as_nanos()).unwrap();
        assert!(payload_ns > 0, "payload phase must be positive");
        assert!(verified_ns > 0, "verified phase must be positive");
        assert!(
            payload_ns <= verified_ns,
            "payload {payload_ns} must not exceed verified {verified_ns}"
        );
        assert!(
            verified_ns <= elapsed_ns,
            "verified {verified_ns} must not exceed overall {elapsed_ns}"
        );
        assert_eq!(
            fs::read(dst_dir.path().join("direct-test.bin")).unwrap(),
            payload
        );
        assert_eq!(send_report.receipt, recv_report.receipt);
        assert!(send_report
            .receipt
            .starts_with("FastShare signed manifest v1\n"));
        assert!(send_report
            .receipt
            .contains(&hex::encode(b"direct-test.bin")));
        assert!(send_report.receipt.ends_with('\n'));

        let send_receipt_file = single_receipt(&src_dir.path().join("receipts"));
        let recv_receipt_file = single_receipt(&dst_dir.path().join("receipts"));
        assert_eq!(
            fs::read_to_string(&send_receipt_file).unwrap(),
            send_report.receipt
        );
        assert_eq!(
            fs::read_to_string(&recv_receipt_file).unwrap(),
            recv_report.receipt
        );
        ftx_transport::receipt::verify(&send_receipt_file, sender_pin, receiver_pin).unwrap();
        ftx_transport::receipt::verify(&recv_receipt_file, sender_pin, receiver_pin).unwrap();
        assert!(
            ftx_transport::receipt::verify(&recv_receipt_file, receiver_pin, sender_pin).is_err()
        );

        assert!(!send_hooks.is_listening());
        assert!(recv_hooks.is_listening());
        assert!(send_hooks.approvals().is_empty());
        assert_eq!(
            recv_hooks.approvals(),
            vec![("direct-test.bin".to_owned(), bytes)]
        );
        assert_progress(&send_hooks, bytes);
        assert_progress(&recv_hooks, bytes);

        assert_eq!(
            *send_charges.lock().unwrap(),
            vec![(session, bytes as usize)]
        );
        assert_eq!(
            *recv_charges.lock().unwrap(),
            vec![(session, bytes as usize)]
        );
    }

    #[test]
    fn declined_manifest_creates_no_destination_and_fails_both_ends() {
        let _serial = serial();
        let port = free_port();
        let route = loopback_route(port);
        let session = [0x42; 16];
        let bytes = 64 * 1024u64;
        let payload = generated(bytes as usize);
        let src_dir = TempDir::new("decline-src");
        let dst_dir = TempDir::new("decline-dst");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, &payload).unwrap();

        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_pin = receiver_id.fingerprint();
        let send_charges = Arc::new(Mutex::new(Vec::new()));
        let recv_charges = Arc::new(Mutex::new(Vec::new()));
        let (send_lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&send_charges),
            Duration::ZERO,
        );
        let (recv_lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&recv_charges),
            Duration::ZERO,
        );
        let (ready_tx, ready_rx) = mpsc::channel();
        let recv_hooks =
            Arc::new(TestHooks::new(false, Some("direct-test.bin")).with_ready(ready_tx));
        let send_hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")));

        let (send_result, recv_result) = std::thread::scope(|scope| {
            let recv_lease_thread = Arc::clone(&recv_lease);
            let recv_hooks_thread = Arc::clone(&recv_hooks);
            let recv_path = dst_dir.path().to_path_buf();
            let receiver = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin: sender_pin,
                    send: false,
                    path: recv_path,
                    bytes,
                }
                .run(
                    receiver_id,
                    recv_lease_thread.as_ref(),
                    as_hooks(&recv_hooks_thread),
                )
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receiver did not report listening");
            let send_result = FileTrial {
                route,
                session,
                peer_pin: receiver_pin,
                send: true,
                path: src.clone(),
                bytes,
            }
            .run(sender_id, send_lease.as_ref(), as_hooks(&send_hooks));
            let recv_result = receiver.join().expect("receiver thread panicked");
            (send_result, recv_result)
        });

        let send_error = send_result.unwrap_err();
        let recv_error = recv_result.unwrap_err();
        assert!(
            format!("{recv_error:#}").contains("offer declined")
                || format!("{recv_error:#}").contains("receiving file"),
            "{recv_error:#}"
        );
        assert!(!format!("{send_error:#}").is_empty());
        assert_eq!(
            recv_hooks.approvals(),
            vec![("direct-test.bin".to_owned(), bytes)]
        );
        assert!(!dst_dir.path().join("direct-test.bin").exists());
        assert!(!dst_dir.path().join("receipts").exists());
        assert!(!src_dir.path().join("receipts").exists());
        assert_eq!(
            *send_charges.lock().unwrap(),
            vec![(session, bytes as usize)]
        );
        assert_eq!(
            *recv_charges.lock().unwrap(),
            vec![(session, bytes as usize)]
        );
    }

    #[test]
    fn sender_declared_size_must_match_source_before_network() {
        let _serial = serial();
        let route = loopback_route(free_port());
        let session = [0x43; 16];
        let src_dir = TempDir::new("size-src");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, generated(1000)).unwrap();
        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(route, session, 999, Arc::clone(&charges), Duration::ZERO);
        let hooks = TestHooks::new(true, Some("direct-test.bin"));
        let error = FileTrial {
            route,
            session,
            peer_pin: Identity::generate().unwrap().fingerprint(),
            send: true,
            path: src,
            bytes: 999,
        }
        .run(
            Identity::generate().unwrap(),
            lease.as_ref(),
            as_hooks(&Arc::new(hooks)),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("size"), "{error:#}");
        assert_eq!(*charges.lock().unwrap(), vec![(session, 999)]);
    }

    #[test]
    fn receiver_rejects_offer_size_mismatch_without_approval() {
        let _serial = serial();
        let port = free_port();
        let route = loopback_route(port);
        let session = [0x44; 16];
        let sender_bytes = 48 * 1024u64;
        let receiver_bytes = sender_bytes - 1;
        let payload = generated(sender_bytes as usize);
        let src_dir = TempDir::new("mismatch-src");
        let dst_dir = TempDir::new("mismatch-dst");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, &payload).unwrap();

        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_pin = receiver_id.fingerprint();
        let send_charges = Arc::new(Mutex::new(Vec::new()));
        let recv_charges = Arc::new(Mutex::new(Vec::new()));
        let (send_lease, _) = make_lease(
            route,
            session,
            sender_bytes as usize,
            Arc::clone(&send_charges),
            Duration::ZERO,
        );
        let (recv_lease, _) = make_lease(
            route,
            session,
            receiver_bytes as usize,
            Arc::clone(&recv_charges),
            Duration::ZERO,
        );
        let (ready_tx, ready_rx) = mpsc::channel();
        let recv_hooks =
            Arc::new(TestHooks::new(true, Some("direct-test.bin")).with_ready(ready_tx));
        let send_hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")));

        let (send_result, recv_result) = std::thread::scope(|scope| {
            let recv_lease_thread = Arc::clone(&recv_lease);
            let recv_hooks_thread = Arc::clone(&recv_hooks);
            let recv_path = dst_dir.path().to_path_buf();
            let receiver = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin: sender_pin,
                    send: false,
                    path: recv_path,
                    bytes: receiver_bytes,
                }
                .run(
                    receiver_id,
                    recv_lease_thread.as_ref(),
                    as_hooks(&recv_hooks_thread),
                )
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receiver did not report listening");
            let send_result = FileTrial {
                route,
                session,
                peer_pin: receiver_pin,
                send: true,
                path: src.clone(),
                bytes: sender_bytes,
            }
            .run(sender_id, send_lease.as_ref(), as_hooks(&send_hooks));
            let recv_result = receiver.join().expect("receiver thread panicked");
            (send_result, recv_result)
        });

        let send_error = send_result.unwrap_err();
        let recv_error = recv_result.unwrap_err();
        assert!(!format!("{send_error:#}").is_empty());
        assert!(
            format!("{recv_error:#}").contains("offer declined")
                || format!("{recv_error:#}").contains("receiving file"),
            "{recv_error:#}"
        );
        assert!(recv_hooks.approvals().is_empty());
        assert!(!dst_dir.path().join("direct-test.bin").exists());
        assert_eq!(
            *send_charges.lock().unwrap(),
            vec![(session, sender_bytes as usize)]
        );
        assert_eq!(
            *recv_charges.lock().unwrap(),
            vec![(session, receiver_bytes as usize)]
        );
    }

    #[test]
    fn revocation_stops_receiver_waiting_for_sender() {
        let _serial = serial();
        let route = loopback_route(free_port());
        let session = [0x45; 16];
        let dst_dir = TempDir::new("revoke-listen");
        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(route, session, 1024, Arc::clone(&charges), Duration::ZERO);
        let (ready_tx, ready_rx) = mpsc::channel();
        let hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")).with_ready(ready_tx));
        let receiver_id = Identity::generate().unwrap();
        let peer_pin = Identity::generate().unwrap().fingerprint();
        let path = dst_dir.path().to_path_buf();

        let result = std::thread::scope(|scope| {
            let lease_thread = Arc::clone(&lease);
            let hooks_thread = Arc::clone(&hooks);
            let receiver = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin,
                    send: false,
                    path,
                    bytes: 1024,
                }
                .run(receiver_id, lease_thread.as_ref(), as_hooks(&hooks_thread))
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receiver did not report listening");
            let started = Instant::now();
            lease.revoke();
            let result = receiver.join().expect("receiver thread panicked");
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "revocation took {:?}",
                started.elapsed()
            );
            result
        });
        let error = result.unwrap_err();
        assert!(
            format!("{error:#}").contains("listener revoked")
                || format!("{error:#}").contains("guard")
                || format!("{error:#}").contains("revoked"),
            "{error:#}"
        );
        assert!(hooks.is_listening());
        assert_eq!(*charges.lock().unwrap(), vec![(session, 1024)]);
    }

    #[test]
    fn lease_freshness_expiry_stops_listener_within_500ms_bound() {
        let _serial = serial();
        let route = loopback_route(free_port());
        let session = [0x46; 16];
        let dst_dir = TempDir::new("expire-listen");
        let charges = Arc::new(Mutex::new(Vec::new()));
        let created = Instant::now();
        let (lease, _) = make_lease(route, session, 1024, Arc::clone(&charges), Duration::ZERO);
        let (ready_tx, ready_rx) = mpsc::channel();
        let hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")).with_ready(ready_tx));
        let receiver_id = Identity::generate().unwrap();
        let peer_pin = Identity::generate().unwrap().fingerprint();
        let path = dst_dir.path().to_path_buf();
        let result = std::thread::scope(|scope| {
            let lease_thread = Arc::clone(&lease);
            let hooks_thread = Arc::clone(&hooks);
            let receiver = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin,
                    send: false,
                    path,
                    bytes: 1024,
                }
                .run(receiver_id, lease_thread.as_ref(), as_hooks(&hooks_thread))
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receiver did not report listening");
            std::thread::sleep(Duration::from_millis(50));
            assert!(!receiver.is_finished(), "lease must still be fresh");
            receiver.join().expect("receiver thread panicked")
        });
        let elapsed = created.elapsed();
        assert!(
            elapsed >= OBSERVATION_MAX_AGE - Duration::from_millis(50),
            "listener stopped before 500 ms fresh window: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(2), "expiry took {elapsed:?}");
        let error = result.unwrap_err();
        assert!(
            format!("{error:#}").contains("listener revoked")
                || format!("{error:#}").contains("revoked")
                || format!("{error:#}").contains("guard"),
            "{error:#}"
        );
    }

    #[test]
    fn revocation_interrupts_blocked_tls_handshake() {
        let _serial = serial();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let route = loopback_route(port);
        let session = [0x47; 16];
        let bytes = 32 * 1024u64;
        let src_dir = TempDir::new("revoke-handshake");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, generated(bytes as usize)).unwrap();
        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&charges),
            Duration::ZERO,
        );
        let hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")));
        let sender_id = Identity::generate().unwrap();
        let peer_pin = Identity::generate().unwrap().fingerprint();
        let (accepted_tx, accepted_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let (result, elapsed) = std::thread::scope(|scope| {
            let holder = scope.spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let _ = accepted_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
                drop(stream);
            });
            let lease_thread = Arc::clone(&lease);
            let hooks_thread = Arc::clone(&hooks);
            let path = src.clone();
            let sender = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin,
                    send: true,
                    path,
                    bytes,
                }
                .run(sender_id, lease_thread.as_ref(), as_hooks(&hooks_thread))
            });
            accepted_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("raw listener did not accept");
            std::thread::sleep(Duration::from_millis(40));
            let started = Instant::now();
            lease.revoke();
            let result = sender.join().expect("sender thread panicked");
            let elapsed = started.elapsed();
            let _ = release_tx.send(());
            holder.join().expect("holder thread panicked");
            (result, elapsed)
        });
        assert!(result.is_err());
        assert!(elapsed < Duration::from_secs(1), "cancel took {elapsed:?}");
        assert_eq!(*charges.lock().unwrap(), vec![(session, bytes as usize)]);
    }

    #[test]
    fn revocation_interrupts_blocked_core_transfer_after_tls() {
        let _serial = serial();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let route = loopback_route(port);
        let session = [0x4A; 16];
        let bytes = 32 * 1024u64;
        let src_dir = TempDir::new("revoke-transfer");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, generated(bytes as usize)).unwrap();

        let sender_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_id = Identity::generate().unwrap();
        let receiver_pin = receiver_id.fingerprint();
        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&charges),
            Duration::ZERO,
        );
        let hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")));
        let (tls_tx, tls_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let (result, elapsed) = std::thread::scope(|scope| {
            let holder = scope.spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                // Complete the same receipt-TLS handshake, then deliberately
                // stop reading instead of running the FTX receiver.
                let _tls = ftx_transport::receipt::accept(stream, &receiver_id, vec![sender_pin])
                    .expect("receiver TLS handshake");
                let _ = tls_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
            });
            let lease_thread = Arc::clone(&lease);
            let hooks_thread = Arc::clone(&hooks);
            let path = src.clone();
            let sender = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin: receiver_pin,
                    send: true,
                    path,
                    bytes,
                }
                .run(sender_id, lease_thread.as_ref(), as_hooks(&hooks_thread))
            });
            tls_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receipt TLS did not complete");
            // Let the core sender reach its blocked FTX offer-wait read.
            std::thread::sleep(Duration::from_millis(50));
            let started = Instant::now();
            lease.revoke();
            let result = sender.join().expect("sender thread panicked");
            let elapsed = started.elapsed();
            let _ = release_tx.send(());
            holder.join().expect("holder thread panicked");
            (result, elapsed)
        });
        assert!(result.is_err());
        assert!(elapsed < Duration::from_secs(1), "cancel took {elapsed:?}");
        let error = result.unwrap_err();
        assert!(
            format!("{error:#}").contains("supervisor stopped")
                || format!("{error:#}").contains("lease")
                || format!("{error:#}").contains("revoked"),
            "{error:#}"
        );
        assert_eq!(*charges.lock().unwrap(), vec![(session, bytes as usize)]);
    }

    #[test]
    fn live_source_mismatch_during_exchange_stops_watchdog() {
        let _serial = serial();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let route = loopback_route(port);
        let session = [0x4B; 16];
        let bytes = 32 * 1024u64;
        let src_dir = TempDir::new("live-source");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, generated(bytes as usize)).unwrap();

        let sender_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_id = Identity::generate().unwrap();
        let receiver_pin = receiver_id.fingerprint();
        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&charges),
            Duration::ZERO,
        );
        let hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")));
        let (tls_tx, tls_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let probe_calls = Arc::new(AtomicU64::new(0));
        let probe_counter = Arc::clone(&probe_calls);
        let probe = move |route: &Route| -> Result<Ipv4Addr> {
            let call = probe_counter.fetch_add(1, Ordering::SeqCst);
            if call == 2 {
                Ok(Ipv4Addr::new(127, 0, 0, 2))
            } else {
                Ok(route.local)
            }
        };

        let (result, elapsed) = std::thread::scope(|scope| {
            let holder = scope.spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let _tls = ftx_transport::receipt::accept(stream, &receiver_id, vec![sender_pin])
                    .expect("receiver TLS handshake");
                let _ = tls_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
            });
            let lease_thread = Arc::clone(&lease);
            let hooks_thread = Arc::clone(&hooks);
            let sender_path = src.clone();
            let sender = scope.spawn(move || {
                let started = Instant::now();
                let result = FileTrial {
                    route,
                    session,
                    peer_pin: receiver_pin,
                    send: true,
                    path: sender_path,
                    bytes,
                }
                .run_with_probe(
                    sender_id,
                    lease_thread.as_ref(),
                    as_hooks(&hooks_thread),
                    &probe,
                );
                (result, started.elapsed())
            });
            tls_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receipt TLS did not complete");
            let (result, elapsed) = sender.join().expect("sender thread panicked");
            let _ = release_tx.send(());
            holder.join().expect("holder thread panicked");
            (result, elapsed)
        });

        let error = result.unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("same-process source changed during exchange")
                && message.contains("OS-selected source"),
            "{message}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "watchdog took {elapsed:?}"
        );
        assert_eq!(probe_calls.load(Ordering::SeqCst), 4);
        assert_eq!(*charges.lock().unwrap(), vec![(session, bytes as usize)]);
    }

    #[test]
    fn pin_mismatch_fails_closed_without_plaintext_fallback() {
        let _serial = serial();
        let port = free_port();
        let route = loopback_route(port);
        let session = [0x48; 16];
        let bytes = 32 * 1024u64;
        let payload = generated(bytes as usize);
        let src_dir = TempDir::new("pin-src");
        let dst_dir = TempDir::new("pin-dst");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, &payload).unwrap();

        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let send_charges = Arc::new(Mutex::new(Vec::new()));
        let recv_charges = Arc::new(Mutex::new(Vec::new()));
        let (send_lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&send_charges),
            Duration::ZERO,
        );
        let (recv_lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&recv_charges),
            Duration::ZERO,
        );
        let (ready_tx, ready_rx) = mpsc::channel();
        let recv_hooks =
            Arc::new(TestHooks::new(true, Some("direct-test.bin")).with_ready(ready_tx));
        let send_hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")));

        let (send_result, recv_result) = std::thread::scope(|scope| {
            let recv_lease_thread = Arc::clone(&recv_lease);
            let recv_hooks_thread = Arc::clone(&recv_hooks);
            let recv_path = dst_dir.path().to_path_buf();
            let receiver = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin: sender_pin,
                    send: false,
                    path: recv_path,
                    bytes,
                }
                .run(
                    receiver_id,
                    recv_lease_thread.as_ref(),
                    as_hooks(&recv_hooks_thread),
                )
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receiver did not report listening");
            // Sender pins the wrong peer identity; receiver pins the real
            // sender. TLS must fail closed, never falling back to plain TCP.
            let send_result = FileTrial {
                route,
                session,
                peer_pin: [0xAA; 32],
                send: true,
                path: src.clone(),
                bytes,
            }
            .run(sender_id, send_lease.as_ref(), as_hooks(&send_hooks));
            let recv_result = receiver.join().expect("receiver thread panicked");
            (send_result, recv_result)
        });
        assert!(send_result.is_err());
        assert!(recv_result.is_err());
        assert!(!dst_dir.path().join("direct-test.bin").exists());
        assert!(!dst_dir.path().join("receipts").exists());
        assert!(recv_hooks.approvals().is_empty());
        assert_eq!(
            *send_charges.lock().unwrap(),
            vec![(session, bytes as usize)]
        );
        assert_eq!(
            *recv_charges.lock().unwrap(),
            vec![(session, bytes as usize)]
        );
    }

    #[test]
    fn route_source_mismatch_fails_before_network_io() {
        let _serial = serial();
        let port = free_port();
        // OS selects 127.0.0.1 as source for peer 127.0.0.1; declaring
        // 127.0.0.2 as the same-process route local must fail closed before
        // TCP bind/connect.
        let declared_route = Route {
            local: Ipv4Addr::new(127, 0, 0, 2),
            peer: Ipv4Addr::LOCALHOST,
            port,
        };
        let session = [0x49; 16];
        let src_dir = TempDir::new("source-mismatch");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, generated(64)).unwrap();
        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(
            declared_route,
            session,
            64,
            Arc::clone(&charges),
            Duration::ZERO,
        );
        let hooks = TestHooks::new(true, Some("direct-test.bin"));
        let error = FileTrial {
            route: declared_route,
            session,
            peer_pin: Identity::generate().unwrap().fingerprint(),
            send: true,
            path: src,
            bytes: 64,
        }
        .run(
            Identity::generate().unwrap(),
            lease.as_ref(),
            as_hooks(&Arc::new(hooks)),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("OS-selected source"),
            "{error:#}"
        );
        assert_eq!(*charges.lock().unwrap(), vec![(session, 64)]);
    }

    #[test]
    fn file_route_validation_accepts_go_topologies_only_on_fixed_port() {
        let go_routes = [
            // Android GO (B1-C), client on either side of the pair.
            (Ipv4Addr::new(192, 168, 49, 1), Ipv4Addr::new(192, 168, 49, 2)),
            (Ipv4Addr::new(192, 168, 49, 2), Ipv4Addr::new(192, 168, 49, 1)),
            // Windows GO (B1-D), Android client on either side of the pair.
            (Ipv4Addr::new(192, 168, 137, 1), Ipv4Addr::new(192, 168, 137, 2)),
            (Ipv4Addr::new(192, 168, 137, 2), Ipv4Addr::new(192, 168, 137, 1)),
        ];
        for (local, peer) in go_routes {
            validate_route(
                Route {
                    local,
                    peer,
                    port: FILE_PORT,
                },
                false,
            )
            .unwrap_or_else(|error| panic!("{local} -> {peer}: {error:#}"));
            for port in [0u16, 9440, FILE_PORT - 1, FILE_PORT + 1, u16::MAX] {
                let error = validate_route(Route { local, peer, port }, false).unwrap_err();
                assert!(format!("{error:#}").contains("invalid route"));
            }
        }

        let bad_routes = [
            // Public, link-local, unspecified, broadcast and equal endpoints.
            Route {
                local: Ipv4Addr::new(8, 8, 8, 8),
                peer: Ipv4Addr::new(192, 168, 137, 2),
                port: FILE_PORT,
            },
            Route {
                local: Ipv4Addr::new(192, 168, 137, 1),
                peer: Ipv4Addr::new(8, 8, 8, 8),
                port: FILE_PORT,
            },
            Route {
                local: Ipv4Addr::new(169, 254, 1, 1),
                peer: Ipv4Addr::new(169, 254, 1, 2),
                port: FILE_PORT,
            },
            Route {
                local: Ipv4Addr::UNSPECIFIED,
                peer: Ipv4Addr::new(192, 168, 49, 2),
                port: FILE_PORT,
            },
            Route {
                local: Ipv4Addr::BROADCAST,
                peer: Ipv4Addr::new(192, 168, 49, 2),
                port: FILE_PORT,
            },
            Route {
                local: Ipv4Addr::new(192, 168, 137, 1),
                peer: Ipv4Addr::new(192, 168, 137, 1),
                port: FILE_PORT,
            },
            // Production never accepts loopback, even on the fixed port.
            Route {
                local: Ipv4Addr::LOCALHOST,
                peer: Ipv4Addr::LOCALHOST,
                port: FILE_PORT,
            },
        ];
        for route in bad_routes {
            let error = validate_route(route, false).unwrap_err();
            assert!(
                format!("{error:#}").contains("invalid route"),
                "accepted {route:?}"
            );
        }

        // Loopback remains available only to the cfg(test) harness, with any
        // nonzero port, and is still rejected when loopback is not allowed.
        let loopback = loopback_route(40_201);
        validate_route(loopback, true).unwrap();
        assert!(validate_route(loopback, false).is_err());
        assert!(validate_route(loopback_route(0), true).is_err());
    }

    #[test]
    fn windows_go_file_trial_rejects_wrong_port_before_reserve_or_probe() {
        let route = Route {
            local: Ipv4Addr::new(192, 168, 137, 1),
            peer: Ipv4Addr::new(192, 168, 137, 2),
            port: 9440,
        };
        let session = [0x77; 16];
        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(route, session, 128, Arc::clone(&charges), Duration::ZERO);
        let probe_calls = AtomicU64::new(0);
        let probe = |_route: &Route| -> Result<Ipv4Addr> {
            probe_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Ipv4Addr::new(192, 168, 137, 1))
        };
        let hooks = Arc::new(TestHooks::new(true, None));
        let error = FileTrial {
            route,
            session,
            peer_pin: Identity::generate().unwrap().fingerprint(),
            send: true,
            path: PathBuf::from("unused.bin"),
            bytes: 128,
        }
        .run_with_probe(
            Identity::generate().unwrap(),
            lease.as_ref(),
            as_hooks(&hooks),
            &probe,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("invalid route"), "{error:#}");
        assert_eq!(probe_calls.load(Ordering::SeqCst), 0);
        assert!(charges.lock().unwrap().is_empty());
        assert!(!hooks.is_listening());
    }

    #[test]
    fn receiver_failure_before_verified_done_returns_no_report_or_timing() {
        let _serial = serial();
        let port = free_port();
        let route = loopback_route(port);
        let session = [0x4C; 16];
        let bytes = 4096u64;
        let payload = generated(bytes as usize);
        let src_dir = TempDir::new("fail-verify-src");
        let dst_dir = TempDir::new("fail-verify-dst");
        let src = src_dir.path().join("direct-test.bin");
        fs::write(&src, &payload).unwrap();

        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_pin = receiver_id.fingerprint();
        let send_charges = Arc::new(Mutex::new(Vec::new()));
        let recv_charges = Arc::new(Mutex::new(Vec::new()));
        let (send_lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&send_charges),
            Duration::ZERO,
        );
        let (recv_lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&recv_charges),
            Duration::ZERO,
        );
        let (ready_tx, ready_rx) = mpsc::channel();
        let recv_hooks = Arc::new(
            TestHooks::new(true, Some("direct-test.bin"))
                .with_ready(ready_tx)
                .with_tamper_on_complete(dst_dir.path().join("direct-test.bin")),
        );
        let send_hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")));

        let (send_result, recv_result) = std::thread::scope(|scope| {
            let recv_lease_thread = Arc::clone(&recv_lease);
            let recv_hooks_thread = Arc::clone(&recv_hooks);
            let recv_path = dst_dir.path().to_path_buf();
            let receiver = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin: sender_pin,
                    send: false,
                    path: recv_path,
                    bytes,
                }
                .run(
                    receiver_id,
                    recv_lease_thread.as_ref(),
                    as_hooks(&recv_hooks_thread),
                )
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receiver did not report listening");
            let send_result = FileTrial {
                route,
                session,
                peer_pin: receiver_pin,
                send: true,
                path: src.clone(),
                bytes,
            }
            .run(sender_id, send_lease.as_ref(), as_hooks(&send_hooks));
            let recv_result = receiver.join().expect("receiver thread panicked");
            (send_result, recv_result)
        });

        // The receiver approved and reported final payload progress, then the
        // destination failed full verification. No FileReport exists, so the
        // failed attempt cannot expose payload or verified timing.
        assert!(recv_result.is_err());
        assert!(send_result.is_err());
        let message = format!("{:#}", recv_result.unwrap_err());
        assert!(
            message.contains("verifying")
                || message.contains("SHA-256")
                || message.contains("size mismatch"),
            "{message}"
        );
        assert_eq!(recv_hooks.progress().last(), Some(&(bytes, bytes)));
        assert_eq!(
            recv_hooks.approvals(),
            vec![("direct-test.bin".to_owned(), bytes)]
        );
        assert!(!dst_dir.path().join("receipts").exists());
        assert!(!src_dir.path().join("receipts").exists());
    }

    #[test]
    fn selected_sender_rejects_name_and_digest_mismatch_before_network() {
        let _serial = serial();
        let route = loopback_route(free_port());
        let session = [0x4Du8; 16];
        let bytes = 1024u64;
        let payload = generated(bytes as usize);
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let src_dir = TempDir::new("selected-src");
        let dst_dir = TempDir::new("selected-dst");
        let src = src_dir.path().join("actual.bin");
        fs::write(&src, &payload).unwrap();

        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&charges),
            Duration::ZERO,
        );
        let hooks = Arc::new(TestHooks::new(true, Some("expected.bin")));
        let error = FileTrial {
            route,
            session,
            peer_pin: Identity::generate().unwrap().fingerprint(),
            send: true,
            path: src.clone(),
            bytes,
        }
        .run_selected(
            Identity::generate().unwrap(),
            lease.as_ref(),
            as_hooks(&hooks),
            SelectedFile {
                name: "expected.bin".to_owned(),
                sha256: digest,
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("basename"), "{error:#}");
        assert_eq!(*charges.lock().unwrap(), vec![(session, bytes as usize)]);
        assert!(!src_dir.path().join("receipts").exists());

        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&charges),
            Duration::ZERO,
        );
        let hooks = Arc::new(TestHooks::new(true, Some("actual.bin")));
        let error = FileTrial {
            route,
            session,
            peer_pin: Identity::generate().unwrap().fingerprint(),
            send: true,
            path: src.clone(),
            bytes,
        }
        .run_selected(
            Identity::generate().unwrap(),
            lease.as_ref(),
            as_hooks(&hooks),
            SelectedFile {
                name: "actual.bin".to_owned(),
                sha256: [0x5A; 32],
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("SHA-256"), "{error:#}");
        assert_eq!(*charges.lock().unwrap(), vec![(session, bytes as usize)]);
        assert!(!src_dir.path().join("receipts").exists());

        // Direct callers cannot bypass selected-name portability either.
        let charges = Arc::new(Mutex::new(Vec::new()));
        let (lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&charges),
            Duration::ZERO,
        );
        let hooks = Arc::new(TestHooks::new(true, Some("direct-test.bin")));
        let error = FileTrial {
            route,
            session,
            peer_pin: Identity::generate().unwrap().fingerprint(),
            send: false,
            path: dst_dir.path().to_path_buf(),
            bytes,
        }
        .run_selected(
            Identity::generate().unwrap(),
            lease.as_ref(),
            as_hooks(&hooks),
            SelectedFile {
                name: "direct-test.bin".to_owned(),
                sha256: digest,
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("not portable"), "{error:#}");
        assert_eq!(*charges.lock().unwrap(), vec![(session, bytes as usize)]);
        assert!(!dst_dir.path().join("receipts").exists());
    }

    #[test]
    fn selected_receiver_rejects_offer_name_mismatch_without_approval() {
        let _serial = serial();
        let port = free_port();
        let route = loopback_route(port);
        let session = [0x4Eu8; 16];
        let bytes = 16 * 1024u64;
        let payload = generated(bytes as usize);
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let src_dir = TempDir::new("selected-name-src");
        let dst_dir = TempDir::new("selected-name-dst");
        let src = src_dir.path().join("other.txt");
        fs::write(&src, &payload).unwrap();

        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_pin = receiver_id.fingerprint();
        let send_charges = Arc::new(Mutex::new(Vec::new()));
        let recv_charges = Arc::new(Mutex::new(Vec::new()));
        let (send_lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&send_charges),
            Duration::ZERO,
        );
        let (recv_lease, _) = make_lease(
            route,
            session,
            bytes as usize,
            Arc::clone(&recv_charges),
            Duration::ZERO,
        );
        let (ready_tx, ready_rx) = mpsc::channel();
        let recv_hooks =
            Arc::new(TestHooks::new(true, Some("wanted.txt")).with_ready(ready_tx));
        let send_hooks = Arc::new(TestHooks::new(true, Some("other.txt")));

        let (send_result, recv_result) = std::thread::scope(|scope| {
            let recv_lease_thread = Arc::clone(&recv_lease);
            let recv_hooks_thread = Arc::clone(&recv_hooks);
            let recv_path = dst_dir.path().to_path_buf();
            let receiver = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin: sender_pin,
                    send: false,
                    path: recv_path,
                    bytes,
                }
                .run_selected(
                    receiver_id,
                    recv_lease_thread.as_ref(),
                    as_hooks(&recv_hooks_thread),
                    SelectedFile {
                        name: "wanted.txt".to_owned(),
                        sha256: digest,
                    },
                )
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receiver did not report listening");
            let send_result = FileTrial {
                route,
                session,
                peer_pin: receiver_pin,
                send: true,
                path: src.clone(),
                bytes,
            }
            .run_selected(
                sender_id,
                send_lease.as_ref(),
                as_hooks(&send_hooks),
                SelectedFile {
                    name: "other.txt".to_owned(),
                    sha256: digest,
                },
            );
            let recv_result = receiver.join().expect("receiver thread panicked");
            (send_result, recv_result)
        });

        let send_error = send_result.unwrap_err();
        let recv_error = recv_result.unwrap_err();
        assert!(!format!("{send_error:#}").is_empty());
        assert!(
            format!("{recv_error:#}").contains("offer declined")
                || format!("{recv_error:#}").contains("receiving file"),
            "{recv_error:#}"
        );
        assert!(recv_hooks.approvals().is_empty());
        assert!(send_hooks.approvals().is_empty());
        assert!(!dst_dir.path().join("wanted.txt").exists());
        assert!(!dst_dir.path().join("other.txt").exists());
        assert!(!dst_dir.path().join("receipts").exists());
        assert!(!src_dir.path().join("receipts").exists());
        assert_eq!(
            *send_charges.lock().unwrap(),
            vec![(session, bytes as usize)]
        );
        assert_eq!(
            *recv_charges.lock().unwrap(),
            vec![(session, bytes as usize)]
        );
    }

    #[test]
    fn selected_receiver_rejects_offer_size_mismatch_without_approval() {
        let _serial = serial();
        let port = free_port();
        let route = loopback_route(port);
        let session = [0x4Fu8; 16];
        let sender_bytes = 16 * 1024u64;
        let receiver_bytes = sender_bytes - 1;
        let payload = generated(sender_bytes as usize);
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let src_dir = TempDir::new("selected-size-src");
        let dst_dir = TempDir::new("selected-size-dst");
        let src = src_dir.path().join("wanted.txt");
        fs::write(&src, &payload).unwrap();

        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_pin = receiver_id.fingerprint();
        let send_charges = Arc::new(Mutex::new(Vec::new()));
        let recv_charges = Arc::new(Mutex::new(Vec::new()));
        let (send_lease, _) = make_lease(
            route,
            session,
            sender_bytes as usize,
            Arc::clone(&send_charges),
            Duration::ZERO,
        );
        let (recv_lease, _) = make_lease(
            route,
            session,
            receiver_bytes as usize,
            Arc::clone(&recv_charges),
            Duration::ZERO,
        );
        let (ready_tx, ready_rx) = mpsc::channel();
        let recv_hooks =
            Arc::new(TestHooks::new(true, Some("wanted.txt")).with_ready(ready_tx));
        let send_hooks = Arc::new(TestHooks::new(true, Some("wanted.txt")));

        let (send_result, recv_result) = std::thread::scope(|scope| {
            let recv_lease_thread = Arc::clone(&recv_lease);
            let recv_hooks_thread = Arc::clone(&recv_hooks);
            let recv_path = dst_dir.path().to_path_buf();
            let receiver = scope.spawn(move || {
                FileTrial {
                    route,
                    session,
                    peer_pin: sender_pin,
                    send: false,
                    path: recv_path,
                    bytes: receiver_bytes,
                }
                .run_selected(
                    receiver_id,
                    recv_lease_thread.as_ref(),
                    as_hooks(&recv_hooks_thread),
                    SelectedFile {
                        name: "wanted.txt".to_owned(),
                        sha256: digest,
                    },
                )
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receiver did not report listening");
            let send_result = FileTrial {
                route,
                session,
                peer_pin: receiver_pin,
                send: true,
                path: src.clone(),
                bytes: sender_bytes,
            }
            .run_selected(
                sender_id,
                send_lease.as_ref(),
                as_hooks(&send_hooks),
                SelectedFile {
                    name: "wanted.txt".to_owned(),
                    sha256: digest,
                },
            );
            let recv_result = receiver.join().expect("receiver thread panicked");
            (send_result, recv_result)
        });

        let send_error = send_result.unwrap_err();
        let recv_error = recv_result.unwrap_err();
        assert!(!format!("{send_error:#}").is_empty());
        assert!(
            format!("{recv_error:#}").contains("offer declined")
                || format!("{recv_error:#}").contains("receiving file"),
            "{recv_error:#}"
        );
        assert!(recv_hooks.approvals().is_empty());
        assert!(send_hooks.approvals().is_empty());
        assert!(!dst_dir.path().join("wanted.txt").exists());
        assert!(!dst_dir.path().join("receipts").exists());
        assert!(!src_dir.path().join("receipts").exists());
        assert_eq!(
            *send_charges.lock().unwrap(),
            vec![(session, sender_bytes as usize)]
        );
        assert_eq!(
            *recv_charges.lock().unwrap(),
            vec![(session, receiver_bytes as usize)]
        );
    }
}
