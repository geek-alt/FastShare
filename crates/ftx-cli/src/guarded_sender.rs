//! Guarded pinned TLS sender used by the preservation failover seam.
//!
//! The ordinary CLI sender remains in `main.rs`; this library helper carries
//! the same `--require-local-ip` invariants (authenticated TLS pin, actual OS
//! route probe, stream `local_addr` verification before handshake and route
//! watching during transfer) so failover can reuse them without touching the
//! default CLI path.

use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use ftx_core::{send_files_with_journal, Journal, SendConfig, TransferOutcome};
use ftx_discovery::connect_first;
use ftx_transport::{Identity, TransportError};

use crate::local_ip;

#[derive(Debug, Clone)]
pub struct GuardedSendRequest {
    /// Exact local source IP required by `--require-local-ip`.
    pub required_local_ip: IpAddr,
    /// Authenticated peer identity pin (SPKI SHA-256).
    pub peer_pin: [u8; 32],
    /// Directory containing the sender's own pinned identity.
    pub local_identity_dir: PathBuf,
    /// Numeric peer candidates for this route.
    pub candidates: Vec<SocketAddr>,
    /// Source files belonging to the accepted transfer.
    pub files: Vec<PathBuf>,
    /// Durable sender journal.
    pub journal_path: PathBuf,
    /// Resume from the receiver/journal verified durable offset.
    pub resume: bool,
    /// Connect timeout for racing candidates.
    pub timeout: Duration,
    /// Optional explicit bind; must match `required_local_ip`.
    pub bind: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedSendOutcome {
    pub outcome: TransferOutcome,
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedSendErrorKind {
    /// Invalid guard configuration or rejected candidate.
    Rejected,
    /// The OS-selected local source address changed or did not match.
    RouteSourceChanged,
    /// TLS authentication/pinning failed; must not be retried.
    PinRejected,
    /// Source file content/size or resume sample changed; must not be retried.
    SourceChanged,
    /// Other transport/protocol failure; pause rather than silently retry.
    Transport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedSendError {
    pub kind: GuardedSendErrorKind,
    pub message: String,
}

impl GuardedSendError {
    fn new(kind: GuardedSendErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for GuardedSendError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for GuardedSendError {}

/// Run one guarded pinned TLS sender attempt (initial attempt or failover).
///
/// No network mutation is performed: the actual OS default-route/source
/// selection is probed with connected UDP sockets that send no packets (never
/// trusting offline policy evidence for this check), and the TCP stream must
/// already use the required local address before the TLS handshake starts.
pub fn run_guarded_pinned_send(
    request: &GuardedSendRequest,
) -> Result<GuardedSendOutcome, GuardedSendError> {
    local_ip::preflight_send(request.required_local_ip, request.bind, false, false).map_err(
        |error| GuardedSendError::new(GuardedSendErrorKind::Rejected, error.to_string()),
    )?;

    let candidates =
        local_ip::filter_route_matching(request.required_local_ip, &request.candidates).map_err(
            |error| {
                GuardedSendError::new(GuardedSendErrorKind::RouteSourceChanged, error.to_string())
            },
        )?;

    let stream =
        connect_candidates(&candidates, request.bind, request.timeout).map_err(|error| {
            GuardedSendError::new(GuardedSendErrorKind::Transport, error.to_string())
        })?;
    let local_addr = stream.local_addr().map_err(|error| {
        GuardedSendError::new(GuardedSendErrorKind::Transport, error.to_string())
    })?;
    let peer_addr = stream.peer_addr().map_err(|error| {
        GuardedSendError::new(GuardedSendErrorKind::Transport, error.to_string())
    })?;

    // Fail closed before the TLS handshake if the selected TCP source differs,
    // or if the actual OS route to this peer no longer selects it.
    local_ip::verify_tcp_endpoint(request.required_local_ip, local_addr, peer_addr).map_err(
        |error| GuardedSendError::new(GuardedSendErrorKind::RouteSourceChanged, error.to_string()),
    )?;
    local_ip::verify_route_to_peer(request.required_local_ip, peer_addr).map_err(|error| {
        GuardedSendError::new(GuardedSendErrorKind::RouteSourceChanged, error.to_string())
    })?;

    stream.set_nodelay(true).map_err(|error| {
        GuardedSendError::new(GuardedSendErrorKind::Transport, error.to_string())
    })?;

    let watch_handle = stream.try_clone().map_err(|error| {
        GuardedSendError::new(GuardedSendErrorKind::Transport, error.to_string())
    })?;
    let watcher = local_ip::spawn_route_watch(request.required_local_ip, peer_addr, move || {
        let _ = watch_handle.shutdown(Shutdown::Both);
    });

    let result: Result<TransferOutcome, GuardedSendError> = (|| {
        let identity =
            Identity::load_or_generate(&request.local_identity_dir).map_err(|error| {
                GuardedSendError::new(
                    GuardedSendErrorKind::Rejected,
                    format!("loading local identity: {error}"),
                )
            })?;
        let mut tls = ftx_transport::connect(stream, identity, request.peer_pin)
            .map_err(classify_tls_error)?;
        let journal = Journal::open(&request.journal_path).map_err(|error| {
            GuardedSendError::new(
                GuardedSendErrorKind::Transport,
                format!("opening journal: {error}"),
            )
        })?;
        let config = SendConfig {
            resume: request.resume,
            ..Default::default()
        };
        send_files_with_journal(&mut tls, &request.files, &config, &journal)
            .map_err(classify_core_error)
    })();

    let route_changed = watcher.finish();
    match result {
        Ok(_outcome) if route_changed => Err(GuardedSendError::new(
            GuardedSendErrorKind::RouteSourceChanged,
            "local route changed during the transfer; attempt aborted",
        )),
        Ok(outcome) => Ok(GuardedSendOutcome {
            outcome,
            local_addr,
            peer_addr,
        }),
        Err(error) if route_changed => Err(GuardedSendError::new(
            GuardedSendErrorKind::RouteSourceChanged,
            format!("local route changed during the transfer: {}", error.message),
        )),
        Err(error) => Err(error),
    }
}

fn connect_candidates(
    candidates: &[SocketAddr],
    bind: Option<IpAddr>,
    timeout: Duration,
) -> io::Result<TcpStream> {
    if let Some(bind_ip) = bind {
        let mut last_error = None;
        for &address in candidates {
            match connect_bound(address, bind_ip) {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        return Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "no candidate addresses")
        }));
    }
    connect_first(candidates, timeout)
}

fn connect_bound(address: SocketAddr, bind_ip: IpAddr) -> io::Result<TcpStream> {
    if bind_ip.is_ipv4() != address.is_ipv4() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bind address family does not match the peer address",
        ));
    }
    let domain = if address.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.bind(&SocketAddr::new(bind_ip, 0).into())?;
    socket.connect(&address.into())?;
    Ok(socket.into())
}

fn classify_tls_error(error: TransportError) -> GuardedSendError {
    // A TLS handshake failure is treated as a pin/authentication failure so
    // the failover seam never retries it.
    GuardedSendError::new(
        GuardedSendErrorKind::PinRejected,
        format!("pinned TLS handshake failed: {error}"),
    )
}

fn classify_core_error(error: ftx_core::CoreError) -> GuardedSendError {
    let message = error.to_string();
    let lowered = message.to_ascii_lowercase();
    if lowered.contains("changed content")
        || lowered.contains("changed size")
        || lowered.contains("source changed")
        || lowered.contains("sample validation failed")
    {
        return GuardedSendError::new(GuardedSendErrorKind::SourceChanged, message);
    }
    GuardedSendError::new(GuardedSendErrorKind::Transport, message)
}
