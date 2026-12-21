//! Experimental two-peer diagnostic: N0 paced UDP capacity, N1 raw TCP and N2
//! mutual pinned TLS in-memory synthetic baseline on one explicit subnet.
//!
//! This is diagnostic-only. It never transfers user data, never opens a
//! non-private or non-same-subnet target, never broadcasts or multicasts, and
//! never changes routes, interfaces, firewall rules or security settings.
//!
//! Safety model:
//! - Both peers require explicit numeric --local and --peer addresses. Each is
//!   a private unicast address (RFC 1918 IPv4 or ULA IPv6) in the same
//!   --prefix-len subnet, or both are loopback in the same address family.
//!   Wildcard, multicast, broadcast, link-local, public and mixed-subnet
//!   endpoints are refused before any socket is bound.
//! - Before binding, the sender asks the OS which source address an unbound
//!   (wildcard) UDP connect would select for the peer and refuses a mismatch.
//!   No packets are sent by that probe. The check is repeated before data
//!   socket setup and periodically during setup/load by a route watcher that
//!   aborts on a route change.
//! - Every real socket is bound to the explicit local address; the receiver
//!   binds its control and data listeners to specific local addresses, never a
//!   wildcard. Connected TCP endpoints are checked for the exact local/peer IP
//!   before any handshake or application bytes, and accepted peers must match
//!   the explicit peer IP.
//! - Endpoints are authorized before load by a mutual pinned TLS control
//!   channel using ftx_transport (TLS 1.3, SPKI SHA-256 pins, ALPN ftx/1).
//!   Identities are generated ephemerally in memory; nothing is read from or
//!   written to identity files. The receiver validates the entire run config
//!   over that channel before binding its data endpoint. N2 uses a separate
//!   ftx_transport mutual pinned TLS data connection; N1 uses raw TCP only
//!   after the same control authorization.
//! - N0 carries a 32-byte sequence header plus a deterministic BLAKE3 XOF
//!   synthetic body. N1/N2 send deterministic synthetic chunks from reusable
//!   pre-filled buffers with a keyed per-chunk tweak and byte-exact receiver
//!   verification. All variants derive the same planned packet count, chunk
//!   length, rate and pacing window from the same flags; both peers must match
//!   the plan exactly or the run is refused before load.
//! - Setup and transfer are timed separately on each peer. setup_ns runs from
//!   local setup start (before binding the control endpoint) through START
//!   readiness, including control authorization, config agreement, data
//!   endpoint setup and, for N2, the data TLS handshake. transfer_ns begins at
//!   START: sender pacing window on senders, receiver verification/observation
//!   span on receivers. N0 delivered payload rate divides receiver-unique
//!   verified bytes by the sender's actual pacing window; N1/N2 divide
//!   receiver-verified bytes by the receiver's verified completion span.
//!   Pacing shortfall is a sender outcome reported separately from loss.
//! - v0.4 pacing methodology and accounting: previous physical 400 Mbps /
//!   1200-byte N0 runs used 24 us slots (125,000 packets over 3 s), but the
//!   legacy sender completed only about 84k-112k packets with zero failed
//!   sends. It polled the clock in a tight spin over the last 1 ms of every
//!   slot, sent overdue packets without a catch-up bound, and cut off the
//!   remaining slots at the planned window end. Those slots were unsent, not
//!   lost in the network, and the old reporting did not separate them.
//!   Default --pacer legacy preserves that behavior. Opt-in --pacer hybrid
//!   keeps absolute deadlines (start + index * interval), spends long waits
//!   in coarse sleeps and only the last <= 1 ms in a bounded final spin, and
//!   caps consecutive catch-up sends at 32 packets. If a slot is still at
//!   least one whole interval overdue after that cap, the remaining overdue
//!   slots are skipped to the next future absolute deadline and counted as
//!   unsent, never as missing; schedule debt is not carried forward. Both
//!   peers negotiate the pacer in CONFIG and reject a mismatch before load.
//!   Sender bytes are exact at payload_bytes: planned_bytes = bytes_sent +
//!   failed_send_bytes + unsent_bytes. unsent_packets were never attempted;
//!   missing_packets (equal to loss_packets) were sent but not received and
//!   verified. pacing_shortfall is accompanied by pacing_shortfall_reason,
//!   offered_shortfall_bps and offered_shortfall_pct. The receiver also times
//!   delivery independently: receiver_delivery_span_ns spans first to last
//!   unique verified arrival and receiver_sustained_delivered_bps divides
//!   verified bytes by that span (old delivered_goodput_bps still divides by
//!   the sender window). peak_one_second_payload_bps is the exact rolling
//!   one-second peak from receiver arrivals, computed online in O(n) time
//!   with a bounded deque; peak_window_payload_bps/peak_window_ns retain the
//!   best window of min(1 s, planned window).
//! - Sender and receiver each emit one JSON record with per-run byte counts,
//!   timeouts and metrics but no identifiers (no addresses, ports, pins,
//!   hostnames, run IDs or seeds). Output files are created 0600 on Unix (and
//!   tightened to 0600 if they already existed). Detailed errors go only to
//!   stderr.
//!
//! Pin exchange: each peer prints its ephemeral local pin to stderr. Pass the
//! other peer's pin with --peer-pin <64 hex>, or use --peer-pin - to read one
//! line from stdin after the local pin is printed.
//!
//! Loopback smoke commands (two terminals, PowerShell):
//!   cargo run --release -p ftx-bench --example wireless_capacity -- receiver --local 127.0.0.1 --peer 127.0.0.1 --control-port 47800 --data-port 47801 --variant n0 --rate-mbps 1 --seconds 0.25 --payload-bytes 512 --peer-pin -
//!   # copy the receiver pin from terminal A, then in terminal B:
//!   cargo run --release -p ftx-bench --example wireless_capacity -- sender --local 127.0.0.1 --peer 127.0.0.1 --control-port 47800 --data-port 47801 --variant n0 --rate-mbps 1 --seconds 0.25 --payload-bytes 512 --peer-pin <RECEIVER_PIN>
//!   # paste the sender pin printed by terminal B into terminal A's stdin.
//! Repeat the same two commands with --variant n1 (raw TCP) and --variant n2
//! (mutual pinned TLS data) for the matched baseline. Add `--pacer hybrid` to
//! both peers to opt into the v0.4 absolute-deadline hybrid pacer; omitting it
//! keeps the legacy pacer for compatibility.
//!
//! Authorized private-subnet two-peer example (both hosts, same subnet):
//!   sender:   ... sender   --local 192.168.1.10 --peer 192.168.1.20 --prefix-len 24 --control-port 47800 --data-port 47801 --variant n0 --rate-mbps 50 --seconds 2 --payload-bytes 1200 --timeout-ms 20000 --peer-pin <RECEIVER_PIN>
//!   receiver: ... receiver --local 192.168.1.20 --peer 192.168.1.10 --prefix-len 24 --control-port 47800 --data-port 47801 --variant n0 --rate-mbps 50 --seconds 2 --payload-bytes 1200 --timeout-ms 20000 --peer-pin -
//! (The sender also prints its pin; supply it to the receiver's stdin.)
//!
//! Loopback-only tests:
//!   cargo test -p ftx-bench --example wireless_capacity
//!   cargo run --release -p ftx-bench --example wireless_capacity -- --help

use std::cmp;
use std::collections::VecDeque;
use std::error::Error as StdError;
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ftx_transport::{Identity, TlsStream};
use socket2::{Domain, Protocol, Socket, Type};

const SCHEMA_VERSION: u64 = 1;
const DIAGNOSTIC: &str = "wireless-capacity-two-peer";

const UDP_HEADER_LEN: usize = 32;
const UDP_HEADER_MAGIC: [u8; 4] = *b"FXW0";
const UDP_HEADER_VERSION: u8 = 1;
const TWEAK_PREFIX_BYTES: usize = 32;

const FRAME_MAGIC: [u8; 4] = *b"FXCW";
const FRAME_VERSION: u8 = 1;
const FRAME_HEADER_LEN: usize = 8;
const MAX_FRAME_PAYLOAD: usize = 256;
const CONFIG_PAYLOAD_LEN: usize = 46;
const DONE_PAYLOAD_LEN: usize = 41;
const FINAL_PAYLOAD_LEN: usize = 113;
const ERROR_PAYLOAD_LEN: usize = 9;

const ERR_CONFIG_MISMATCH: u8 = 1;
const ERR_DATA_VERIFY: u8 = 2;
const ERR_PROTOCOL: u8 = 3;
const ERR_TIMEOUT: u8 = 4;
const ERR_ROUTE_CHANGED: u8 = 5;

const MIN_RATE_MBPS: f64 = 0.1;
const MAX_RATE_MBPS: f64 = 10_000.0;
const MIN_SECONDS: f64 = 0.05;
const MAX_SECONDS: f64 = 30.0;
const MIN_PAYLOAD_BYTES: usize = 64;
const MAX_PAYLOAD_BYTES: usize = 65_507;
const MAX_PACKETS_PER_RUN: u64 = 1_000_000;
const MIN_PORT: u16 = 1024;
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_DRAIN_MS: u64 = 5_000;

const DEFAULT_CONTROL_PORT: u16 = 47_800;
const DEFAULT_DATA_PORT: u16 = 47_801;
const DEFAULT_RATE_MBPS: f64 = 10.0;
const DEFAULT_SECONDS: f64 = 2.0;
const DEFAULT_PAYLOAD_BYTES: usize = 1200;
const DEFAULT_TIMEOUT_MS: u64 = 20_000;
const DEFAULT_DRAIN_MS: u64 = 250;

const ROUTE_WATCH_INTERVAL: Duration = Duration::from_millis(200);
const ROUTE_CHECK_INTERVAL_MS: u64 = 200;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const IDLE_SLEEP: Duration = Duration::from_millis(1);
const UDP_SEND_TIMEOUT: Duration = Duration::from_millis(100);
const PACE_SPIN_MARGIN: Duration = Duration::from_millis(1);
const PACE_SLEEP_SLICE: Duration = Duration::from_millis(10);
const PACING_TOLERANCE_FRACTION: f64 = 0.01;
const ONE_SECOND_NS: u64 = 1_000_000_000;

// Hybrid pacer: coarse sleep until the bounded final spin window, then a
// tight final spin, and a cap on consecutive catch-up sends. Deadlines remain
// absolute (start + index * interval); overdue debt is never accumulated.
const HYBRID_SPIN_BUDGET_NS: u64 = 1_000_000;
const HYBRID_SLEEP_SLICE_NS: u64 = 10_000_000;
const HYBRID_MAX_CATCH_UP_PACKETS: u64 = 32;

#[derive(Debug, Parser)]
#[command(
    name = "wireless_capacity",
    version,
    about = "Experimental two-peer diagnostic: N0 paced UDP, N1 raw TCP, N2 mutual pinned TLS (synthetic memory data only)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Load-generating peer (TLS client on the control channel).
    Sender(CommonArgs),
    /// Verifying peer (TLS server on the control channel; binds explicit local IPs).
    Receiver(CommonArgs),
}

#[derive(Debug, Args)]
struct CommonArgs {
    /// Explicit concrete local private-unicast or loopback IP to bind (never wildcard).
    #[arg(long, value_name = "IP")]
    local: IpAddr,
    /// Explicit concrete peer private-unicast or loopback IP in the same subnet.
    #[arg(long, value_name = "IP")]
    peer: IpAddr,
    /// Subnet prefix length shared by local and peer; required for non-loopback private pairs.
    #[arg(long, value_name = "BITS")]
    prefix_len: Option<u8>,
    /// Control TCP port (receiver binds it; both peers use the same value).
    #[arg(long, default_value_t = DEFAULT_CONTROL_PORT)]
    control_port: u16,
    /// Receiver data port: UDP for n0, TCP for n1/n2.
    #[arg(long, default_value_t = DEFAULT_DATA_PORT)]
    data_port: u16,
    /// Variant: n0 paced UDP, n1 raw TCP, n2 mutual pinned TLS data.
    #[arg(long, value_enum, default_value_t = VariantArg::N0)]
    variant: VariantArg,
    /// Target offered payload rate in Mbps (0.1..=10000, decimal).
    #[arg(long, default_value_t = DEFAULT_RATE_MBPS)]
    rate_mbps: f64,
    /// Pacing/transfer window in seconds (0.05..=30).
    #[arg(long, default_value_t = DEFAULT_SECONDS)]
    seconds: f64,
    /// Payload bytes per datagram/chunk including the 32-byte N0 header (64..=65507).
    #[arg(long, default_value_t = DEFAULT_PAYLOAD_BYTES)]
    payload_bytes: usize,
    /// Setup/control/data I/O timeout in milliseconds (100..=120000).
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
    timeout_ms: u64,
    /// Extra receiver observation window after pacing ends, in milliseconds (0..=5000).
    #[arg(long, default_value_t = DEFAULT_DRAIN_MS)]
    drain_ms: u64,
    /// Pacing method for the transfer schedule: legacy (default compatibility) or hybrid.
    #[arg(long, value_enum, default_value_t = PacerArg::Legacy)]
    pacer: PacerArg,
    /// Expected peer SPKI SHA-256 pin (64 hex chars), or '-' to read one line from stdin after printing this peer's pin.
    #[arg(long, value_name = "HEX64|-")]
    peer_pin: String,
    /// Write the single JSON run record to this file instead of stdout.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum VariantArg {
    N0,
    N1,
    N2,
}

impl VariantArg {
    fn variant(self) -> Variant {
        match self {
            Self::N0 => Variant::N0,
            Self::N1 => Variant::N1,
            Self::N2 => Variant::N2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum PacerArg {
    /// Default compatibility pacer: preserved v0.3 relative sleep + 1 ms spin margin loop.
    Legacy,
    /// Opt-in absolute-deadline pacer: coarse wait + bounded final spin, capped catch-up.
    Hybrid,
}

impl PacerArg {
    fn pacer(self) -> Pacer {
        match self {
            Self::Legacy => Pacer::Legacy,
            Self::Hybrid => Pacer::Hybrid,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pacer {
    Legacy,
    Hybrid,
}

impl Pacer {
    fn id(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Hybrid => "hybrid",
        }
    }

    fn wire(self) -> u8 {
        match self {
            Self::Legacy => 0,
            Self::Hybrid => 1,
        }
    }

    fn from_wire(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Legacy),
            1 => Some(Self::Hybrid),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    N0,
    N1,
    N2,
}

impl Variant {
    fn id(self) -> &'static str {
        match self {
            Self::N0 => "n0",
            Self::N1 => "n1",
            Self::N2 => "n2",
        }
    }

    fn wire(self) -> u8 {
        match self {
            Self::N0 => 0,
            Self::N1 => 1,
            Self::N2 => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Sender,
    Receiver,
}

impl Role {
    fn id(self) -> &'static str {
        match self {
            Self::Sender => "sender",
            Self::Receiver => "receiver",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteClass {
    Loopback,
    PrivateSameSubnet,
}

impl RouteClass {
    fn id(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::PrivateSameSubnet => "private_same_subnet",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Plan {
    planned_packets: u64,
    planned_bytes: u64,
    interval_ns: u64,
    planned_window_ns: u64,
}

#[derive(Clone, Debug)]
struct RunConfig {
    role: Role,
    variant: Variant,
    pacer: Pacer,
    local: IpAddr,
    peer: IpAddr,
    route_class: RouteClass,
    control_port: u16,
    data_port: u16,
    payload_bytes: usize,
    rate_mbps: f64,
    plan: Plan,
    timeout: Duration,
    drain: Duration,
}

// ---------------------------------------------------------------------------
// Address, subnet, plan and CLI validation
// ---------------------------------------------------------------------------

fn is_private_v4(address: Ipv4Addr) -> bool {
    address.is_private()
}

fn is_ula_v6(address: Ipv6Addr) -> bool {
    (address.segments()[0] & 0xfe00) == 0xfc00
}

fn check_v4_subnet_host(address: Ipv4Addr, prefix_len: u8, label: &str) -> Result<(), String> {
    if !(1..=32).contains(&prefix_len) {
        return Err(format!(
            "--prefix-len for IPv4 must be in 1..=32, got {prefix_len}"
        ));
    }
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    };
    let host_mask = !mask;
    let bits = u32::from(address);
    if prefix_len <= 30 {
        if bits & host_mask == 0 {
            return Err(format!(
                "{label} {address}/{prefix_len} is the subnet network address, not a unicast host"
            ));
        }
        if bits & host_mask == host_mask {
            return Err(format!(
                "{label} {address}/{prefix_len} is the subnet broadcast address; refusing broadcast"
            ));
        }
    }
    Ok(())
}

fn check_v6_subnet_host(address: Ipv6Addr, prefix_len: u8, label: &str) -> Result<(), String> {
    if !(1..=128).contains(&prefix_len) {
        return Err(format!(
            "--prefix-len for IPv6 must be in 1..=128, got {prefix_len}"
        ));
    }
    if prefix_len <= 126 {
        let host_mask = if prefix_len == 0 {
            u128::MAX
        } else {
            u128::MAX >> prefix_len
        };
        if u128::from(address) & host_mask == 0 {
            return Err(format!(
                "{label} {address}/{prefix_len} is the subnet network address, not a unicast host"
            ));
        }
    }
    Ok(())
}

fn validate_endpoint_pair(
    local: IpAddr,
    peer: IpAddr,
    prefix_len: Option<u8>,
) -> Result<RouteClass, String> {
    match (local, peer) {
        (IpAddr::V4(local), IpAddr::V4(peer)) => {
            if local.is_loopback() || peer.is_loopback() {
                if !(local.is_loopback() && peer.is_loopback()) {
                    return Err("loopback and non-loopback endpoints cannot be paired".into());
                }
                if let Some(prefix_len) = prefix_len {
                    check_v4_subnet_host(local, prefix_len, "local")?;
                    check_v4_subnet_host(peer, prefix_len, "peer")?;
                    let mask = u32::MAX << (32 - prefix_len);
                    if u32::from(local) & mask != u32::from(peer) & mask {
                        return Err("loopback local and peer are not in the stated subnet".into());
                    }
                }
                return Ok(RouteClass::Loopback);
            }
            if !is_private_v4(local) {
                return Err(format!(
                    "local {local} is not a private unicast address (RFC 1918) or loopback"
                ));
            }
            if !is_private_v4(peer) {
                return Err(format!(
                    "peer {peer} is not a private unicast address (RFC 1918) or loopback"
                ));
            }
            let prefix_len = prefix_len.ok_or_else(|| {
                "--prefix-len is required for non-loopback private pairs (same-subnet check)"
                    .to_string()
            })?;
            check_v4_subnet_host(local, prefix_len, "local")?;
            check_v4_subnet_host(peer, prefix_len, "peer")?;
            let mask = u32::MAX << (32 - prefix_len);
            if u32::from(local) & mask != u32::from(peer) & mask {
                return Err(format!(
                    "local {local} and peer {peer} are not in the same /{prefix_len} subnet; refusing"
                ));
            }
            Ok(RouteClass::PrivateSameSubnet)
        }
        (IpAddr::V6(local), IpAddr::V6(peer)) => {
            if local.is_loopback() || peer.is_loopback() {
                if !(local.is_loopback() && peer.is_loopback()) {
                    return Err("loopback and non-loopback endpoints cannot be paired".into());
                }
                if let Some(prefix_len) = prefix_len {
                    check_v6_subnet_host(local, prefix_len, "local")?;
                    check_v6_subnet_host(peer, prefix_len, "peer")?;
                    let mask = u128::MAX << (128 - prefix_len);
                    if u128::from(local) & mask != u128::from(peer) & mask {
                        return Err("loopback local and peer are not in the stated subnet".into());
                    }
                }
                return Ok(RouteClass::Loopback);
            }
            if !is_ula_v6(local) {
                return Err(format!(
                    "local {local} is not a private unicast address (IPv6 ULA fc00::/7) or loopback"
                ));
            }
            if !is_ula_v6(peer) {
                return Err(format!(
                    "peer {peer} is not a private unicast address (IPv6 ULA fc00::/7) or loopback"
                ));
            }
            let prefix_len = prefix_len.ok_or_else(|| {
                "--prefix-len is required for non-loopback private pairs (same-subnet check)"
                    .to_string()
            })?;
            check_v6_subnet_host(local, prefix_len, "local")?;
            check_v6_subnet_host(peer, prefix_len, "peer")?;
            let mask = u128::MAX << (128 - prefix_len);
            if u128::from(local) & mask != u128::from(peer) & mask {
                return Err(format!(
                    "local {local} and peer {peer} are not in the same /{prefix_len} subnet; refusing"
                ));
            }
            Ok(RouteClass::PrivateSameSubnet)
        }
        _ => Err("local and peer must use the same address family".into()),
    }
}

fn compute_plan(rate_mbps: f64, seconds: f64, payload_bytes: usize) -> Result<Plan, String> {
    if !rate_mbps.is_finite() || !(MIN_RATE_MBPS..=MAX_RATE_MBPS).contains(&rate_mbps) {
        return Err(format!(
            "--rate-mbps must be a finite value in {MIN_RATE_MBPS}..={MAX_RATE_MBPS}"
        ));
    }
    if !seconds.is_finite() || !(MIN_SECONDS..=MAX_SECONDS).contains(&seconds) {
        return Err(format!(
            "--seconds must be a finite value in {MIN_SECONDS}..={MAX_SECONDS}"
        ));
    }
    if !(MIN_PAYLOAD_BYTES..=MAX_PAYLOAD_BYTES).contains(&payload_bytes) {
        return Err(format!(
            "--payload-bytes must be in {MIN_PAYLOAD_BYTES}..={MAX_PAYLOAD_BYTES}"
        ));
    }
    let duration_ns = (seconds * 1e9).round();
    if !duration_ns.is_finite() || duration_ns < 1.0 {
        return Err("run window rounds to zero nanoseconds; refusing".into());
    }
    let duration_ns = duration_ns as u64;
    let packet_bits = payload_bytes as f64 * 8.0;
    let raw_packets = (rate_mbps * 1e6 * (duration_ns as f64 / 1e9) / packet_bits).floor();
    if !raw_packets.is_finite() || raw_packets < 1.0 {
        return Err(
            "requested rate, window and payload plan fewer than one whole packet; refusing impossible request (increase rate/seconds or reduce payload)".into(),
        );
    }
    if raw_packets > MAX_PACKETS_PER_RUN as f64 {
        return Err(format!(
            "plan needs {raw_packets:.0} packets, above bounded diagnostic limit {MAX_PACKETS_PER_RUN}; reduce rate/seconds or increase payload"
        ));
    }
    let planned_packets = raw_packets as u64;
    let interval_ns = (duration_ns / planned_packets).max(1);
    let planned_window_ns = interval_ns
        .checked_mul(planned_packets)
        .ok_or_else(|| "planned pacing window overflowed".to_string())?;
    let planned_bytes = planned_packets
        .checked_mul(payload_bytes as u64)
        .ok_or_else(|| "planned byte count overflowed".to_string())?;
    Ok(Plan {
        planned_packets,
        planned_bytes,
        interval_ns,
        planned_window_ns,
    })
}

fn build_config(role: Role, args: &CommonArgs) -> Result<RunConfig> {
    if args.control_port < MIN_PORT {
        bail!("--control-port must be in {MIN_PORT}..=65535");
    }
    if args.data_port < MIN_PORT {
        bail!("--data-port must be in {MIN_PORT}..=65535");
    }
    if args.control_port == args.data_port {
        bail!("--control-port and --data-port must differ");
    }
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&args.timeout_ms) {
        bail!("--timeout-ms must be in {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}");
    }
    if args.drain_ms > MAX_DRAIN_MS {
        bail!("--drain-ms must be in 0..={MAX_DRAIN_MS}");
    }
    let route_class = validate_endpoint_pair(args.local, args.peer, args.prefix_len)
        .map_err(|message| anyhow!(message))?;
    let plan = compute_plan(args.rate_mbps, args.seconds, args.payload_bytes)
        .map_err(|message| anyhow!(message))?;
    Ok(RunConfig {
        role,
        variant: args.variant.variant(),
        pacer: args.pacer.pacer(),
        local: args.local,
        peer: args.peer,
        route_class,
        control_port: args.control_port,
        data_port: args.data_port,
        payload_bytes: args.payload_bytes,
        rate_mbps: args.rate_mbps,
        plan,
        timeout: Duration::from_millis(args.timeout_ms),
        drain: Duration::from_millis(args.drain_ms),
    })
}

// ---------------------------------------------------------------------------
// OS route guard and periodic route watcher
// ---------------------------------------------------------------------------

/// Ask the OS which source address an unbound (wildcard) UDP connect selects.
/// UDP connect only sets the default destination and sends no packets.
fn probe_route(peer: SocketAddr) -> io::Result<IpAddr> {
    let unspecified = match peer {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let socket = UdpSocket::bind(SocketAddr::new(unspecified, 0))?;
    socket.connect(peer)?;
    Ok(socket.local_addr()?.ip())
}

fn require_route(local: IpAddr, peer: SocketAddr, code: &'static str) -> Result<(), Failure> {
    match probe_route(peer) {
        Ok(source) if source == local => Ok(()),
        Ok(source) => Err(Failure::new(
            code,
            false,
            format!(
                "OS route to peer selects local source {source}, but explicit --local is {local}; refusing"
            ),
        )),
        Err(error) => Err(Failure::new(
            code,
            false,
            format!("OS route probe failed ({error}); refusing wrong/unknown route"),
        )),
    }
}

struct RouteWatch {
    stop: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RouteWatch {
    fn spawn(local: IpAddr, peer: SocketAddr, interval: Duration) -> Self {
        Self::spawn_with_probe(
            interval,
            move || matches!(probe_route(peer), Ok(source) if source == local),
            || {},
        )
    }

    fn spawn_with_probe<P, F>(interval: Duration, mut probe: P, abort: F) -> Self
    where
        P: FnMut() -> bool + Send + 'static,
        F: FnOnce() + Send + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_failed = Arc::clone(&failed);
        let handle = thread::spawn(move || {
            let mut abort = Some(abort);
            loop {
                if thread_stop.load(Ordering::Relaxed) {
                    break;
                }
                if !probe() {
                    thread_failed.store(true, Ordering::Release);
                    if let Some(abort) = abort.take() {
                        abort();
                    }
                    break;
                }
                let mut slept = Duration::ZERO;
                while slept < interval && !thread_stop.load(Ordering::Relaxed) {
                    let slice = (interval - slept).min(Duration::from_millis(10));
                    thread::sleep(slice);
                    slept += slice;
                }
            }
        });
        Self {
            stop,
            failed,
            handle: Some(handle),
        }
    }

    fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    fn finish(mut self) -> bool {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.failed()
    }
}

impl Drop for RouteWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Failures and reports
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Failure {
    code: &'static str,
    timed_out: bool,
    detail: String,
}

impl Failure {
    fn new(code: &'static str, timed_out: bool, detail: impl Into<String>) -> Self {
        Self {
            code,
            timed_out,
            detail: detail.into(),
        }
    }

    fn timeout(detail: impl Into<String>) -> Self {
        Self::new("timeout", true, detail)
    }

    fn protocol(detail: impl Into<String>) -> Self {
        Self::new("protocol_error", false, detail)
    }

    fn route_changed(detail: impl Into<String>) -> Self {
        Self::new("route_changed", false, detail)
    }
}

fn error_is_timeout(error: &(dyn StdError + 'static)) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(error) = current {
        if let Some(io_error) = error.downcast_ref::<io::Error>() {
            if matches!(
                io_error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                return true;
            }
        }
        current = error.source();
    }
    false
}

fn io_failure(label: &'static str, error: io::Error) -> Failure {
    let timed_out = matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    );
    Failure::new(
        if timed_out { "timeout" } else { "io_error" },
        timed_out,
        format!("{label}: {error}"),
    )
}

fn tls_failure(
    code: &'static str,
    label: &'static str,
    error: ftx_transport::TransportError,
) -> Failure {
    let timed_out = error_is_timeout(&error);
    Failure::new(
        if timed_out { "timeout" } else { code },
        timed_out,
        format!("{label}: {error}"),
    )
}

fn duration_ns(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}

fn bps(bytes: u64, window_ns: u64) -> f64 {
    if window_ns == 0 {
        0.0
    } else {
        bytes as f64 * 8.0 * 1e9 / window_ns as f64
    }
}

#[derive(Clone, Debug, PartialEq)]
struct PacingAssessment {
    shortfall: bool,
    reason: Option<String>,
    offered_shortfall_bps: f64,
    offered_shortfall_pct: f64,
}

fn assess_pacing(
    plan: &Plan,
    sent_packets: u64,
    sent_bytes: u64,
    failed_sends: u64,
    unsent_packets: u64,
    actual_window_ns: u64,
) -> PacingAssessment {
    let planned_offered = bps(plan.planned_bytes, plan.planned_window_ns);
    let actual_offered = bps(sent_bytes, actual_window_ns.max(1));
    let mut reasons: Vec<&'static str> = Vec::new();
    if failed_sends > 0 {
        reasons.push("send_failures");
    }
    if unsent_packets > 0 {
        reasons.push("unsent_packets");
    }
    if sent_packets < plan.planned_packets && failed_sends == 0 && unsent_packets == 0 {
        reasons.push("sent_less_than_planned");
    }
    if actual_offered < planned_offered * (1.0 - PACING_TOLERANCE_FRACTION) {
        reasons.push("offered_below_plan");
    }
    let deficit = (planned_offered - actual_offered).max(0.0);
    let deficit_pct = if planned_offered > 0.0 {
        deficit / planned_offered * 100.0
    } else {
        0.0
    };
    PacingAssessment {
        shortfall: !reasons.is_empty(),
        reason: if reasons.is_empty() {
            None
        } else {
            Some(reasons.join(";"))
        },
        offered_shortfall_bps: deficit,
        offered_shortfall_pct: deficit_pct,
    }
}

fn receiver_sustained_bps(bytes_verified: u64, delivery_span_ns: u64) -> f64 {
    if bytes_verified == 0 || delivery_span_ns == 0 {
        0.0
    } else {
        bps(bytes_verified, delivery_span_ns.max(1))
    }
}

/// A slot is in catch-up when its absolute deadline is at least one whole
/// interval in the past (not merely spin/clock quantization). Consecutive
/// catch-up sends are capped; once the cap is reached the pacer skips the
/// still-overdue slots to the next future absolute deadline, counting them
/// as unsent rather than sending an unbounded burst.
fn hybrid_is_catch_up(late_ns: u64, interval_ns: u64) -> bool {
    interval_ns > 0 && late_ns >= interval_ns
}

fn hybrid_catch_up_exceeded(catch_up_sent: u64, max_packets: u64) -> bool {
    max_packets > 0 && catch_up_sent >= max_packets
}

/// First absolute slot strictly in the future of `elapsed_ns`, clamped to the
/// planned packet count. Skipped slots in between are unsent, never missing.
fn hybrid_resync_index(elapsed_ns: u64, interval_ns: u64, planned_packets: u64) -> u64 {
    if interval_ns == 0 {
        return planned_packets;
    }
    elapsed_ns
        .div_euclid(interval_ns)
        .saturating_add(1)
        .min(planned_packets)
}

/// Streaming exact sliding-window peak. Each arrival is pushed and expired at
/// most once (O(n) time over the run); retained state holds only arrivals
/// inside the window, never the whole run.
#[derive(Clone, Debug)]
struct RollingWindowPeak {
    window_ns: u64,
    arrivals_ns: VecDeque<u64>,
    best_packets: u64,
}

impl RollingWindowPeak {
    fn new(window_ns: u64) -> Self {
        Self {
            window_ns,
            arrivals_ns: VecDeque::new(),
            best_packets: 0,
        }
    }

    fn push(&mut self, arrival_ns: u64) -> u64 {
        if self.window_ns == 0 {
            return 0;
        }
        self.arrivals_ns.push_back(arrival_ns);
        while let Some(&oldest) = self.arrivals_ns.front() {
            // Match the prior half-open window: [t, t + window_ns).
            if arrival_ns.saturating_sub(oldest) >= self.window_ns {
                self.arrivals_ns.pop_front();
            } else {
                break;
            }
        }
        let retained = self.arrivals_ns.len() as u64;
        if retained > self.best_packets {
            self.best_packets = retained;
        }
        self.best_packets
    }

    fn best_packets(&self) -> u64 {
        if self.window_ns == 0 {
            0
        } else {
            self.best_packets
        }
    }

    fn best_bps(&self, payload_bytes: usize) -> f64 {
        if self.window_ns == 0 {
            return 0.0;
        }
        self.best_packets() as f64 * payload_bytes as f64 * 8.0 * 1e9 / self.window_ns as f64
    }

    #[cfg(test)]
    fn retained_len(&self) -> usize {
        self.arrivals_ns.len()
    }
}

#[derive(Debug)]
struct RunReport {
    role: Role,
    variant: Variant,
    status: &'static str,
    reason_code: &'static str,
    timed_out: bool,
    detail: Option<String>,
    route_class: RouteClass,
    payload_bytes: usize,
    rate_mbps: f64,
    plan: Plan,
    timeout_ms: u64,
    drain_ms: u64,
    peer_authorized: bool,
    data_authenticated: bool,
    bytes_sent: u64,
    bytes_received: u64,
    bytes_verified: u64,
    setup_ns: u64,
    transfer_ns: u64,
    sender_window_ns: Option<u64>,
    receiver_transfer_ns: Option<u64>,
    offered_payload_bps: Option<f64>,
    delivered_goodput_bps: Option<f64>,
    planned_packets_sent: Option<u64>,
    failed_sends: Option<u64>,
    pacing_shortfall: Option<bool>,
    unique_packets: Option<u64>,
    loss_packets: Option<u64>,
    duplicate_datagrams: Option<u64>,
    reorder_events: Option<u64>,
    malformed_datagrams: Option<u64>,
    foreign_datagrams: Option<u64>,
    peak_window_payload_bps: Option<f64>,
    peak_window_ns: Option<u64>,
    peak_one_second_payload_bps: Option<f64>,
    receiver_delivery_span_ns: Option<u64>,
    receiver_sustained_delivered_bps: Option<f64>,
    unsent_packets: Option<u64>,
    unsent_bytes: Option<u64>,
    missing_packets: Option<u64>,
    missing_bytes: Option<u64>,
    failed_send_bytes: Option<u64>,
    offered_shortfall_bps: Option<f64>,
    offered_shortfall_pct: Option<f64>,
    pacing_shortfall_reason: Option<String>,
    pacing_late_packets: Option<u64>,
    pacing_max_lateness_ns: Option<u64>,
    pacing_resyncs: Option<u64>,
    pacing_resync_skipped_packets: Option<u64>,
    pacer: Pacer,
}

impl RunReport {
    fn new(role: Role, cfg: &RunConfig) -> Self {
        Self {
            role,
            variant: cfg.variant,
            pacer: cfg.pacer,
            status: "failed",
            reason_code: "not_started",
            timed_out: false,
            detail: None,
            route_class: cfg.route_class,
            payload_bytes: cfg.payload_bytes,
            rate_mbps: cfg.rate_mbps,
            plan: cfg.plan,
            timeout_ms: duration_ms(cfg.timeout),
            drain_ms: duration_ms(cfg.drain),
            peer_authorized: false,
            data_authenticated: false,
            bytes_sent: 0,
            bytes_received: 0,
            bytes_verified: 0,
            setup_ns: 0,
            transfer_ns: 0,
            sender_window_ns: None,
            receiver_transfer_ns: None,
            offered_payload_bps: None,
            delivered_goodput_bps: None,
            planned_packets_sent: None,
            failed_sends: None,
            pacing_shortfall: None,
            unique_packets: None,
            loss_packets: None,
            duplicate_datagrams: None,
            reorder_events: None,
            malformed_datagrams: None,
            foreign_datagrams: None,
            peak_window_payload_bps: None,
            peak_window_ns: None,
            peak_one_second_payload_bps: None,
            receiver_delivery_span_ns: None,
            receiver_sustained_delivered_bps: None,
            unsent_packets: None,
            unsent_bytes: None,
            missing_packets: None,
            missing_bytes: None,
            failed_send_bytes: None,
            offered_shortfall_bps: None,
            offered_shortfall_pct: None,
            pacing_shortfall_reason: None,
            pacing_late_packets: None,
            pacing_max_lateness_ns: None,
            pacing_resyncs: None,
            pacing_resync_skipped_packets: None,
        }
    }

    fn failed_before(cfg: &RunConfig, code: &'static str, timed_out: bool, detail: String) -> Self {
        let mut report = Self::new(cfg.role, cfg);
        report.status = "failed";
        report.reason_code = code;
        report.timed_out = timed_out;
        report.detail = Some(detail);
        report
    }

    fn to_json(&self) -> String {
        let planned_offered = bps(self.plan.planned_bytes, self.plan.planned_window_ns);
        let planned_window_ns = self.plan.planned_window_ns;
        let mut timeouts = JsonLine::new();
        timeouts
            .u64("io_timeout_ms", self.timeout_ms)
            .u64("drain_ms", self.drain_ms)
            .u64("route_check_interval_ms", ROUTE_CHECK_INTERVAL_MS)
            .bool("timed_out", self.timed_out);
        let mut line = JsonLine::new();
        line.u64("schema_version", SCHEMA_VERSION)
            .string("kind", "run")
            .string("diagnostic", DIAGNOSTIC)
            .string("role", self.role.id())
            .string("variant", self.variant.id())
            .string("status", self.status)
            .string("reason_code", self.reason_code)
            .bool("timed_out", self.timed_out)
            .string("route_class", self.route_class.id())
            .bool("peer_authorized", self.peer_authorized)
            .bool("data_authenticated", self.data_authenticated)
            .u64("payload_bytes", self.payload_bytes as u64)
            .raw_f64("target_rate_mbps", self.rate_mbps, 6)
            .u64("planned_packets", self.plan.planned_packets)
            .u64("planned_bytes", self.plan.planned_bytes)
            .u64("interval_ns", self.plan.interval_ns)
            .u64("planned_window_ns", planned_window_ns)
            .raw_f64("planned_offered_payload_bps", planned_offered, 3)
            .u64("bytes_sent", self.bytes_sent)
            .u64("bytes_received", self.bytes_received)
            .u64("bytes_verified", self.bytes_verified)
            .u64("setup_ns", self.setup_ns)
            .u64("transfer_ns", self.transfer_ns)
            .opt_u64("sender_window_ns", self.sender_window_ns)
            .opt_u64("receiver_transfer_ns", self.receiver_transfer_ns)
            .opt_f64("offered_payload_bps", self.offered_payload_bps, 3)
            .opt_f64("delivered_goodput_bps", self.delivered_goodput_bps, 3)
            .opt_u64("sent_packets", self.planned_packets_sent)
            .opt_u64("failed_sends", self.failed_sends)
            .opt_bool("pacing_shortfall", self.pacing_shortfall)
            .opt_u64("unique_packets", self.unique_packets)
            .opt_u64("loss_packets", self.loss_packets)
            .opt_u64("duplicate_datagrams", self.duplicate_datagrams)
            .opt_u64("reorder_events", self.reorder_events)
            .opt_u64("malformed_datagrams", self.malformed_datagrams)
            .opt_u64("foreign_datagrams", self.foreign_datagrams)
            .opt_f64("peak_window_payload_bps", self.peak_window_payload_bps, 3)
            .opt_u64("peak_window_ns", self.peak_window_ns)
            .opt_f64("peak_one_second_payload_bps", self.peak_one_second_payload_bps, 3)
            .opt_u64("receiver_delivery_span_ns", self.receiver_delivery_span_ns)
            .opt_f64(
                "receiver_sustained_delivered_bps",
                self.receiver_sustained_delivered_bps,
                3,
            )
            .opt_u64("unsent_packets", self.unsent_packets)
            .opt_u64("unsent_bytes", self.unsent_bytes)
            .opt_u64("missing_packets", self.missing_packets)
            .opt_u64("missing_bytes", self.missing_bytes)
            .opt_u64("failed_send_bytes", self.failed_send_bytes)
            .opt_f64("offered_shortfall_bps", self.offered_shortfall_bps, 3)
            .opt_f64("offered_shortfall_pct", self.offered_shortfall_pct, 6)
            .opt_string(
                "pacing_shortfall_reason",
                self.pacing_shortfall_reason.as_deref(),
            )
            .opt_u64("pacing_late_packets", self.pacing_late_packets)
            .opt_u64("pacing_max_lateness_ns", self.pacing_max_lateness_ns)
            .opt_u64("pacing_resyncs", self.pacing_resyncs)
            .opt_u64(
                "pacing_resync_skipped_packets",
                self.pacing_resync_skipped_packets,
            )
            .string("pacer", self.pacer.id())
            .raw("timeouts", &timeouts.finish_inline());
        line.finish()
    }
}

fn duration_ms(duration: Duration) -> u64 {
    duration.as_millis().min(u64::MAX as u128) as u64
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

    fn u64(&mut self, key: &str, value: u64) -> &mut Self {
        self.begin_field(key);
        self.buffer.push_str(&value.to_string());
        self
    }

    fn opt_u64(&mut self, key: &str, value: Option<u64>) -> &mut Self {
        match value {
            Some(value) => self.u64(key, value),
            None => self.null(key),
        }
    }

    fn bool(&mut self, key: &str, value: bool) -> &mut Self {
        self.begin_field(key);
        self.buffer.push_str(if value { "true" } else { "false" });
        self
    }

    fn opt_bool(&mut self, key: &str, value: Option<bool>) -> &mut Self {
        match value {
            Some(value) => self.bool(key, value),
            None => self.null(key),
        }
    }

    fn opt_string(&mut self, key: &str, value: Option<&str>) -> &mut Self {
        match value {
            Some(value) => self.string(key, value),
            None => self.null(key),
        }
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

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", character as u32))
            }
            character => out.push(character),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Control protocol frames and payloads
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameKind {
    Config,
    Ready,
    Armed,
    Start,
    Done,
    Final,
    Error,
}

impl FrameKind {
    fn wire(self) -> u8 {
        match self {
            Self::Config => 1,
            Self::Ready => 2,
            Self::Armed => 3,
            Self::Start => 4,
            Self::Done => 5,
            Self::Final => 6,
            Self::Error => 7,
        }
    }

    fn from_wire(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Config),
            2 => Some(Self::Ready),
            3 => Some(Self::Armed),
            4 => Some(Self::Start),
            5 => Some(Self::Done),
            6 => Some(Self::Final),
            7 => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Frame {
    kind: FrameKind,
    payload: Vec<u8>,
}

fn encode_frame(kind: FrameKind, payload: &[u8]) -> Vec<u8> {
    assert!(
        payload.len() <= MAX_FRAME_PAYLOAD,
        "control payload exceeds bounded frame size"
    );
    let mut bytes = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    bytes.extend_from_slice(&FRAME_MAGIC);
    bytes.push(FRAME_VERSION);
    bytes.push(kind.wire());
    bytes.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn write_frame<W: Write>(
    writer: &mut W,
    kind: FrameKind,
    payload: &[u8],
    label: &'static str,
) -> Result<(), Failure> {
    let bytes = encode_frame(kind, payload);
    writer
        .write_all(&bytes)
        .map_err(|error| io_failure(label, error))?;
    writer.flush().map_err(|error| io_failure(label, error))?;
    Ok(())
}

fn read_until<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: Instant,
    watch: Option<&RouteWatch>,
    label: &'static str,
) -> Result<(), Failure> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if let Some(watch) = watch {
            if watch.failed() {
                return Err(Failure::route_changed(format!(
                    "route changed while {label}"
                )));
            }
        }
        if Instant::now() >= deadline {
            return Err(Failure::timeout(format!("timed out while {label}")));
        }
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(Failure::protocol(format!(
                    "peer closed the connection while {label}"
                )))
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                thread::sleep(IDLE_SLEEP);
            }
            Err(error) => return Err(io_failure(label, error)),
        }
    }
    Ok(())
}

fn read_exact_counted<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: Instant,
    watch: &RouteWatch,
    label: &'static str,
    total_read: &mut u64,
) -> Result<(), Failure> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if watch.failed() {
            return Err(Failure::route_changed(format!(
                "route changed while {label}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(Failure::timeout(format!("timed out while {label}")));
        }
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(Failure::protocol(format!(
                    "peer closed the data connection while {label}"
                )))
            }
            Ok(count) => {
                filled += count;
                *total_read += count as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                thread::sleep(IDLE_SLEEP);
            }
            Err(error) => return Err(io_failure(label, error)),
        }
    }
    Ok(())
}

fn read_frame_until<R: Read>(
    reader: &mut R,
    deadline: Instant,
    watch: Option<&RouteWatch>,
) -> Result<Frame, Failure> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    read_until(
        reader,
        &mut header,
        deadline,
        watch,
        "reading control frame header",
    )?;
    if header[..4] != FRAME_MAGIC {
        return Err(Failure::protocol("bad control frame magic"));
    }
    if header[4] != FRAME_VERSION {
        return Err(Failure::protocol("unsupported control frame version"));
    }
    let kind = FrameKind::from_wire(header[5])
        .ok_or_else(|| Failure::protocol("unknown control frame kind"))?;
    let length = u16::from_le_bytes([header[6], header[7]]) as usize;
    if length > MAX_FRAME_PAYLOAD {
        return Err(Failure::protocol(
            "control frame exceeds bounded payload length",
        ));
    }
    let mut payload = vec![0u8; length];
    if length > 0 {
        read_until(
            reader,
            &mut payload,
            deadline,
            watch,
            "reading control frame payload",
        )?;
    }
    Ok(Frame { kind, payload })
}

fn put_u32(out: &mut [u8], value: u32) {
    out[..4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut [u8], value: u64) {
    out[..8].copy_from_slice(&value.to_le_bytes());
}

fn get_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().expect("u32 field"))
}

fn get_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().expect("u64 field"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConfigPayload {
    variant: u8,
    payload_bytes: u32,
    planned_packets: u64,
    planned_bytes: u64,
    interval_ns: u64,
    planned_window_ns: u64,
    rate_mbps_bits: u64,
    pacer: u8,
}

impl ConfigPayload {
    fn from_cfg(cfg: &RunConfig) -> Self {
        Self {
            variant: cfg.variant.wire(),
            payload_bytes: cfg.payload_bytes as u32,
            planned_packets: cfg.plan.planned_packets,
            planned_bytes: cfg.plan.planned_bytes,
            interval_ns: cfg.plan.interval_ns,
            planned_window_ns: cfg.plan.planned_window_ns,
            rate_mbps_bits: cfg.rate_mbps.to_bits(),
            pacer: cfg.pacer.wire(),
        }
    }

    fn encode(&self) -> [u8; CONFIG_PAYLOAD_LEN] {
        let mut out = [0u8; CONFIG_PAYLOAD_LEN];
        out[0] = self.variant;
        put_u32(&mut out[1..5], self.payload_bytes);
        put_u64(&mut out[5..13], self.planned_packets);
        put_u64(&mut out[13..21], self.planned_bytes);
        put_u64(&mut out[21..29], self.interval_ns);
        put_u64(&mut out[29..37], self.planned_window_ns);
        put_u64(&mut out[37..45], self.rate_mbps_bits);
        out[45] = self.pacer;
        out
    }

    fn decode(payload: &[u8]) -> Result<Self, Failure> {
        if payload.len() != CONFIG_PAYLOAD_LEN {
            return Err(Failure::protocol("malformed CONFIG payload length"));
        }
        let pacer = payload[45];
        if Pacer::from_wire(pacer).is_none() {
            return Err(Failure::protocol("unknown pacer identifier in CONFIG"));
        }
        Ok(Self {
            variant: payload[0],
            payload_bytes: get_u32(&payload[1..5]),
            planned_packets: get_u64(&payload[5..13]),
            planned_bytes: get_u64(&payload[13..21]),
            interval_ns: get_u64(&payload[21..29]),
            planned_window_ns: get_u64(&payload[29..37]),
            rate_mbps_bits: get_u64(&payload[37..45]),
            pacer,
        })
    }

    fn mismatch_field(&self, expected: &Self) -> Option<&'static str> {
        if self.variant != expected.variant {
            Some("variant")
        } else if self.payload_bytes != expected.payload_bytes {
            Some("payload_bytes")
        } else if self.planned_packets != expected.planned_packets {
            Some("planned_packets")
        } else if self.planned_bytes != expected.planned_bytes {
            Some("planned_bytes")
        } else if self.interval_ns != expected.interval_ns {
            Some("interval_ns")
        } else if self.planned_window_ns != expected.planned_window_ns {
            Some("planned_window_ns")
        } else if self.rate_mbps_bits != expected.rate_mbps_bits {
            Some("rate_mbps")
        } else if self.pacer != expected.pacer {
            Some("pacer")
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DonePayload {
    sent_packets: u64,
    sent_bytes: u64,
    actual_window_ns: u64,
    failed_sends: u64,
    pacing_shortfall: u8,
    unsent_packets: u64,
}

impl DonePayload {
    fn encode(&self) -> [u8; DONE_PAYLOAD_LEN] {
        let mut out = [0u8; DONE_PAYLOAD_LEN];
        put_u64(&mut out[0..8], self.sent_packets);
        put_u64(&mut out[8..16], self.sent_bytes);
        put_u64(&mut out[16..24], self.actual_window_ns);
        put_u64(&mut out[24..32], self.failed_sends);
        out[32] = self.pacing_shortfall;
        put_u64(&mut out[33..41], self.unsent_packets);
        out
    }

    fn decode(payload: &[u8]) -> Result<Self, Failure> {
        if payload.len() != DONE_PAYLOAD_LEN {
            return Err(Failure::protocol("malformed DONE payload length"));
        }
        Ok(Self {
            sent_packets: get_u64(&payload[0..8]),
            sent_bytes: get_u64(&payload[8..16]),
            actual_window_ns: get_u64(&payload[16..24]),
            failed_sends: get_u64(&payload[24..32]),
            pacing_shortfall: payload[32],
            unsent_packets: get_u64(&payload[33..41]),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct FinalPayload {
    bytes_received: u64,
    bytes_verified: u64,
    received_packets: u64,
    duplicates: u64,
    reorder_events: u64,
    malformed: u64,
    foreign: u64,
    loss_packets: u64,
    receiver_transfer_ns: u64,
    sender_window_ns: u64,
    peak_window_bps_bits: u64,
    status: u8,
    peak_window_ns: u64,
    peak_one_second_bps_bits: u64,
    receiver_delivery_span_ns: u64,
}

impl FinalPayload {
    fn encode(&self) -> [u8; FINAL_PAYLOAD_LEN] {
        let mut out = [0u8; FINAL_PAYLOAD_LEN];
        put_u64(&mut out[0..8], self.bytes_received);
        put_u64(&mut out[8..16], self.bytes_verified);
        put_u64(&mut out[16..24], self.received_packets);
        put_u64(&mut out[24..32], self.duplicates);
        put_u64(&mut out[32..40], self.reorder_events);
        put_u64(&mut out[40..48], self.malformed);
        put_u64(&mut out[48..56], self.foreign);
        put_u64(&mut out[56..64], self.loss_packets);
        put_u64(&mut out[64..72], self.receiver_transfer_ns);
        put_u64(&mut out[72..80], self.sender_window_ns);
        put_u64(&mut out[80..88], self.peak_window_bps_bits);
        out[88] = self.status;
        put_u64(&mut out[89..97], self.peak_window_ns);
        put_u64(&mut out[97..105], self.peak_one_second_bps_bits);
        put_u64(&mut out[105..113], self.receiver_delivery_span_ns);
        out
    }

    fn decode(payload: &[u8]) -> Result<Self, Failure> {
        if payload.len() != FINAL_PAYLOAD_LEN {
            return Err(Failure::protocol("malformed FINAL payload length"));
        }
        Ok(Self {
            bytes_received: get_u64(&payload[0..8]),
            bytes_verified: get_u64(&payload[8..16]),
            received_packets: get_u64(&payload[16..24]),
            duplicates: get_u64(&payload[24..32]),
            reorder_events: get_u64(&payload[32..40]),
            malformed: get_u64(&payload[40..48]),
            foreign: get_u64(&payload[48..56]),
            loss_packets: get_u64(&payload[56..64]),
            receiver_transfer_ns: get_u64(&payload[64..72]),
            sender_window_ns: get_u64(&payload[72..80]),
            peak_window_bps_bits: get_u64(&payload[80..88]),
            status: payload[88],
            peak_window_ns: get_u64(&payload[89..97]),
            peak_one_second_bps_bits: get_u64(&payload[97..105]),
            receiver_delivery_span_ns: get_u64(&payload[105..113]),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ErrorPayload {
    code: u8,
    detail: u64,
}

impl ErrorPayload {
    fn encode(&self) -> [u8; ERROR_PAYLOAD_LEN] {
        let mut out = [0u8; ERROR_PAYLOAD_LEN];
        out[0] = self.code;
        put_u64(&mut out[1..9], self.detail);
        out
    }

    fn decode(payload: &[u8]) -> Result<Self, Failure> {
        if payload.len() != ERROR_PAYLOAD_LEN {
            return Err(Failure::protocol("malformed ERROR payload length"));
        }
        Ok(Self {
            code: payload[0],
            detail: get_u64(&payload[1..9]),
        })
    }
}

fn error_from_control(frame: &Frame) -> Failure {
    match ErrorPayload::decode(&frame.payload) {
        Ok(error) => {
            let (code, timed_out) = match error.code {
                ERR_CONFIG_MISMATCH => ("config_mismatch", false),
                ERR_DATA_VERIFY => ("data_verify_mismatch", false),
                ERR_TIMEOUT => ("timeout", true),
                ERR_ROUTE_CHANGED => ("route_changed", false),
                _ => ("protocol_error", false),
            };
            Failure::new(
                code,
                timed_out,
                format!(
                    "peer reported error code {} detail {}",
                    error.code, error.detail
                ),
            )
        }
        Err(failure) => failure,
    }
}

fn error_code_for_failure(failure: &Failure) -> u8 {
    match failure.code {
        "timeout" => ERR_TIMEOUT,
        "data_verify_mismatch" => ERR_DATA_VERIFY,
        "route_changed" => ERR_ROUTE_CHANGED,
        _ => ERR_PROTOCOL,
    }
}

// ---------------------------------------------------------------------------
// Sockets, TLS control channel, transport helpers
// ---------------------------------------------------------------------------

enum Conn {
    Tcp(TcpStream),
    Tls(Box<TlsStream>),
}

impl Conn {
    fn configure(&self, timeout: Duration) -> Result<(), Failure> {
        let result = match self {
            Self::Tcp(stream) => stream
                .set_read_timeout(Some(POLL_INTERVAL))
                .and_then(|()| stream.set_write_timeout(Some(timeout))),
            Self::Tls(stream) => stream
                .set_read_timeout(Some(POLL_INTERVAL))
                .and_then(|()| stream.set_write_timeout(Some(timeout))),
        };
        result.map_err(|error| {
            Failure::new(
                "io_error",
                false,
                format!("configuring data connection timeouts: {error}"),
            )
        })
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

fn configure_tcp(stream: &TcpStream, timeout: Duration) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(())
}

fn configure_tls_control(control: &TlsStream, timeout: Duration) -> Result<(), Failure> {
    control
        .set_read_timeout(Some(POLL_INTERVAL))
        .and_then(|()| control.set_write_timeout(Some(timeout)))
        .map_err(|error| {
            Failure::new(
                "io_error",
                false,
                format!("configuring control channel timeouts: {error}"),
            )
        })
}

fn bind_tcp_source(local: IpAddr, local_port: u16) -> Result<Socket, Failure> {
    let domain = match local {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(|error| {
        Failure::new("io_error", false, format!("creating TCP socket: {error}"))
    })?;
    let bind_addr = SocketAddr::new(local, local_port);
    socket.bind(&bind_addr.into()).map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("binding TCP source to explicit local address: {error}"),
        )
    })?;
    Ok(socket)
}

fn connect_tcp_until(
    cfg: &RunConfig,
    local_port: u16,
    peer_addr: SocketAddr,
    deadline: Instant,
    watch: &RouteWatch,
    label: &'static str,
) -> Result<TcpStream, Failure> {
    loop {
        if watch.failed() {
            return Err(Failure::route_changed(format!(
                "route changed before {label}"
            )));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(Failure::timeout(format!("timed out during {label}")));
        }
        let remaining = deadline.saturating_duration_since(now);
        let socket = bind_tcp_source(cfg.local, local_port)?;
        match socket.connect_timeout(&peer_addr.into(), remaining) {
            Ok(()) => {
                let stream: TcpStream = socket.into();
                let local_actual = stream.local_addr().map_err(|error| {
                    Failure::new(
                        "io_error",
                        false,
                        format!("reading local address after {label}: {error}"),
                    )
                })?;
                let peer_actual = stream.peer_addr().map_err(|error| {
                    Failure::new(
                        "io_error",
                        false,
                        format!("reading peer address after {label}: {error}"),
                    )
                })?;
                if local_actual.ip() != cfg.local
                    || (local_port != 0 && local_actual.port() != local_port)
                {
                    return Err(Failure::new(
                        "wrong_route",
                        false,
                        format!(
                            "connected socket local endpoint {local_actual} differs from explicit local {}:{local_port}; refusing",
                            cfg.local
                        ),
                    ));
                }
                if peer_actual != peer_addr {
                    return Err(Failure::new(
                        "wrong_route",
                        false,
                        format!(
                            "connected socket peer {peer_actual} differs from explicit peer {peer_addr}; refusing"
                        ),
                    ));
                }
                configure_tcp(&stream, cfg.timeout).map_err(|error| {
                    Failure::new(
                        "io_error",
                        false,
                        format!("configuring TCP socket for {label}: {error}"),
                    )
                })?;
                return Ok(stream);
            }
            Err(error) => {
                let kind = error.kind();
                if matches!(
                    kind,
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::AddrNotAvailable
                ) {
                    if Instant::now() >= deadline {
                        return Err(Failure::timeout(format!("timed out during {label}")));
                    }
                    if !matches!(kind, io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                        thread::sleep(IDLE_SLEEP);
                    }
                    continue;
                }
                return Err(io_failure(label, error));
            }
        }
    }
}

fn accept_tcp_until(
    listener: &TcpListener,
    deadline: Instant,
    watch: &RouteWatch,
    label: &'static str,
) -> Result<(TcpStream, SocketAddr), Failure> {
    listener.set_nonblocking(true).map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("setting listener non-blocking for {label}: {error}"),
        )
    })?;
    loop {
        if watch.failed() {
            return Err(Failure::route_changed(format!(
                "route changed during {label}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(Failure::timeout(format!("timed out during {label}")));
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                stream.set_nonblocking(false).map_err(|error| {
                    Failure::new(
                        "io_error",
                        false,
                        format!("restoring blocking mode after {label}: {error}"),
                    )
                })?;
                return Ok((stream, peer));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(io_failure(label, error)),
        }
    }
}

fn verify_accepted_endpoint(
    stream: &TcpStream,
    accepted_peer: SocketAddr,
    expected_local: SocketAddr,
    cfg: &RunConfig,
) -> Result<(), Failure> {
    let local = stream.local_addr().map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("reading accepted local endpoint: {error}"),
        )
    })?;
    let peer = stream.peer_addr().map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("reading accepted peer endpoint: {error}"),
        )
    })?;
    if local != expected_local {
        return Err(Failure::new(
            "wrong_route",
            false,
            format!(
                "accepted connection local endpoint {local} differs from explicit local {expected_local}; refusing"
            ),
        ));
    }
    if peer.ip() != cfg.peer || accepted_peer.ip() != cfg.peer {
        return Err(Failure::new(
            "peer_mismatch",
            false,
            format!(
                "accepted connection from {peer} (accept reported {accepted_peer}), expected explicit peer {}; refusing",
                cfg.peer
            ),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Synthetic in-memory payload generation
// ---------------------------------------------------------------------------

fn derive_key(domain: &[u8]) -> [u8; 32] {
    *blake3::hash(domain).as_bytes()
}

fn n0_body_key() -> [u8; 32] {
    derive_key(b"ftx-bench/wireless-capacity/v1/n0-body")
}

fn stream_chunk_key() -> [u8; 32] {
    derive_key(b"ftx-bench/wireless-capacity/v1/stream-chunk")
}

fn fill_base_block(key: &[u8; 32], out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"base-block");
    let mut reader = hasher.finalize_xof();
    reader.fill(out);
}

fn tweak_chunk(chunk: &mut [u8], key: &[u8; 32], offset: u64) {
    let len = chunk.len().min(TWEAK_PREFIX_BYTES);
    if len == 0 {
        return;
    }
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"chunk-tweak-v1");
    hasher.update(&offset.to_le_bytes());
    let digest = hasher.finalize();
    chunk[..len].copy_from_slice(&digest.as_bytes()[..len]);
}

fn write_udp_header(buf: &mut [u8], seq: u64, planned_packets: u64, send_ns: u64) {
    buf[..4].copy_from_slice(&UDP_HEADER_MAGIC);
    buf[4] = UDP_HEADER_VERSION;
    buf[5..8].fill(0);
    put_u64(&mut buf[8..16], seq);
    put_u64(&mut buf[16..24], planned_packets);
    put_u64(&mut buf[24..32], send_ns);
}

fn parse_udp_header(buf: &[u8]) -> Option<(u64, u64)> {
    if buf.len() < UDP_HEADER_LEN
        || buf[..4] != UDP_HEADER_MAGIC
        || buf[4] != UDP_HEADER_VERSION
        || buf[5..8] != [0u8; 3]
    {
        return None;
    }
    Some((get_u64(&buf[8..16]), get_u64(&buf[16..24])))
}

// ---------------------------------------------------------------------------
// Sending and receiving
// ---------------------------------------------------------------------------

fn wait_until(target: Instant, watch: &RouteWatch) -> Result<(), Failure> {
    loop {
        if watch.failed() {
            return Err(Failure::route_changed("route changed while pacing"));
        }
        let now = Instant::now();
        if now >= target {
            return Ok(());
        }
        let remaining = target.saturating_duration_since(now);
        if remaining > PACE_SPIN_MARGIN {
            thread::sleep((remaining - PACE_SPIN_MARGIN).min(PACE_SLEEP_SLICE));
        } else {
            std::hint::spin_loop();
        }
    }
}

/// Opt-in hybrid wait: absolute `target` deadline, coarse sleeping until the
/// final bounded spin window, then a tight final spin that cannot exceed the
/// spin budget because it is entered only when at most `HYBRID_SPIN_BUDGET_NS`
/// remain. Returns the clock reading at (or after) the deadline.
fn wait_until_hybrid(target: Instant, watch: &RouteWatch) -> Result<Instant, Failure> {
    let spin_budget = Duration::from_nanos(HYBRID_SPIN_BUDGET_NS);
    let sleep_slice = Duration::from_nanos(HYBRID_SLEEP_SLICE_NS);
    loop {
        if watch.failed() {
            return Err(Failure::route_changed("route changed while pacing"));
        }
        let now = Instant::now();
        if now >= target {
            return Ok(now);
        }
        let remaining = target.saturating_duration_since(now);
        if remaining > spin_budget {
            let sleep_for = (remaining - spin_budget).min(sleep_slice);
            thread::sleep(sleep_for);
            continue;
        }
        loop {
            std::hint::spin_loop();
            if watch.failed() {
                return Err(Failure::route_changed("route changed while pacing"));
            }
            let spun_now = Instant::now();
            if spun_now >= target {
                return Ok(spun_now);
            }
        }
    }
}

fn run_peer(role: Role, cfg: &RunConfig, identity: Identity, peer_pin: [u8; 32]) -> RunReport {
    let mut report = RunReport::new(role, cfg);
    let outcome = match role {
        Role::Sender => sender_session(cfg, identity, peer_pin, &mut report),
        Role::Receiver => receiver_session(cfg, identity, peer_pin, &mut report),
    };
    match outcome {
        Ok(()) => {
            report.status = "ok";
            report.reason_code = "ok";
            report.timed_out = false;
            report.detail = None;
        }
        Err(failure) => {
            report.status = "failed";
            report.reason_code = failure.code;
            report.timed_out = failure.timed_out;
            report.detail = Some(failure.detail);
        }
    }
    report
}

fn sender_session(
    cfg: &RunConfig,
    identity: Identity,
    peer_pin: [u8; 32],
    report: &mut RunReport,
) -> Result<(), Failure> {
    let peer_control = SocketAddr::new(cfg.peer, cfg.control_port);
    require_route(cfg.local, peer_control, "wrong_route")?;
    let setup_start = Instant::now();
    let watch = RouteWatch::spawn(cfg.local, peer_control, ROUTE_WATCH_INTERVAL);
    let outcome = sender_session_inner(cfg, identity, peer_pin, report, setup_start, &watch);
    let fired = watch.finish();
    match outcome {
        Ok(()) if fired => Err(Failure::route_changed(
            "route changed before the run completed",
        )),
        other => other,
    }
}

fn sender_session_inner(
    cfg: &RunConfig,
    identity: Identity,
    peer_pin: [u8; 32],
    report: &mut RunReport,
    setup_start: Instant,
    watch: &RouteWatch,
) -> Result<(), Failure> {
    let data_identity = identity.clone();
    let setup_deadline = setup_start + cfg.timeout;
    let peer_control = SocketAddr::new(cfg.peer, cfg.control_port);
    let tcp = connect_tcp_until(
        cfg,
        0,
        peer_control,
        setup_deadline,
        watch,
        "control connect",
    )?;
    require_route(cfg.local, peer_control, "wrong_route")?;
    let mut control = ftx_transport::connect(tcp, identity, peer_pin)
        .map_err(|error| tls_failure("control_auth_failed", "control pinned TLS connect", error))?;
    report.peer_authorized = true;
    configure_tls_control(&control, cfg.timeout)?;
    write_frame(
        &mut control,
        FrameKind::Config,
        &ConfigPayload::from_cfg(cfg).encode(),
        "sending config",
    )?;
    let frame = read_frame_until(&mut control, setup_deadline, Some(watch))?;
    match frame.kind {
        FrameKind::Ready => {}
        FrameKind::Error => return Err(error_from_control(&frame)),
        _ => return Err(Failure::protocol("expected READY from receiver")),
    }
    match cfg.variant {
        Variant::N0 => sender_n0(
            cfg,
            &mut control,
            report,
            setup_start,
            setup_deadline,
            watch,
        ),
        Variant::N1 | Variant::N2 => sender_stream(
            cfg,
            &mut control,
            data_identity,
            peer_pin,
            report,
            setup_start,
            setup_deadline,
            watch,
        ),
    }
}

fn sender_n0(
    cfg: &RunConfig,
    control: &mut TlsStream,
    report: &mut RunReport,
    setup_start: Instant,
    setup_deadline: Instant,
    watch: &RouteWatch,
) -> Result<(), Failure> {
    let peer_data = SocketAddr::new(cfg.peer, cfg.data_port);
    require_route(cfg.local, peer_data, "wrong_route")?;
    let udp = UdpSocket::bind(SocketAddr::new(cfg.local, 0)).map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("binding UDP data socket to explicit local IP: {error}"),
        )
    })?;
    let local_udp = udp.local_addr().map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("reading UDP data local address: {error}"),
        )
    })?;
    if local_udp.ip() != cfg.local || local_udp.port() == 0 {
        return Err(Failure::new(
            "wrong_route",
            false,
            format!(
                "UDP data socket bound to {local_udp}, expected explicit local {}; refusing",
                cfg.local
            ),
        ));
    }
    require_route(cfg.local, peer_data, "wrong_route")?;
    udp.connect(peer_data).map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("connecting UDP data socket to explicit peer: {error}"),
        )
    })?;
    let connected_peer = udp.peer_addr().map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("reading connected UDP peer: {error}"),
        )
    })?;
    let bound_again = udp.local_addr().map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("re-reading UDP data local address: {error}"),
        )
    })?;
    if connected_peer != peer_data || bound_again.ip() != cfg.local {
        return Err(Failure::new(
            "wrong_route",
            false,
            "connected UDP endpoint differs from explicit local/peer; refusing".to_string(),
        ));
    }
    udp.set_write_timeout(Some(UDP_SEND_TIMEOUT))
        .map_err(|error| {
            Failure::new(
                "io_error",
                false,
                format!("setting UDP write timeout: {error}"),
            )
        })?;
    let frame = read_frame_until(control, setup_deadline, Some(watch))?;
    match frame.kind {
        FrameKind::Armed => {}
        FrameKind::Error => return Err(error_from_control(&frame)),
        _ => return Err(Failure::protocol("expected ARMED from receiver")),
    }
    report.setup_ns = duration_ns(Instant::now().saturating_duration_since(setup_start));
    let sender_port = bound_again.port();
    write_frame(
        control,
        FrameKind::Start,
        &sender_port.to_le_bytes(),
        "sending start",
    )?;
    let start = Instant::now();

    let payload_bytes = cfg.payload_bytes;
    let mut send_buf = vec![0u8; payload_bytes];
    fill_base_block(&n0_body_key(), &mut send_buf);
    let plan = &cfg.plan;
    let planned_end = start + Duration::from_nanos(plan.planned_window_ns);
    let payload_bytes_u64 = payload_bytes as u64;
    let mut sent_packets = 0u64;
    let mut sent_bytes = 0u64;
    let mut failed_sends = 0u64;
    let mut last_attempt = start;
    let mut hybrid_stats: Option<(u64, u64, u64, u64)> = None;
    match cfg.pacer {
        Pacer::Legacy => {
            for index in 0..plan.planned_packets {
                let slot = start + Duration::from_nanos(index.saturating_mul(plan.interval_ns));
                wait_until(slot, watch)?;
                if Instant::now() > planned_end {
                    break;
                }
                if watch.failed() {
                    return Err(Failure::route_changed("route changed during UDP pacing"));
                }
                let send_ns = duration_ns(Instant::now().saturating_duration_since(start));
                write_udp_header(&mut send_buf, index, plan.planned_packets, send_ns);
                match udp.send(&send_buf[..payload_bytes]) {
                    Ok(count) if count == payload_bytes => {
                        sent_packets += 1;
                        sent_bytes = sent_bytes.saturating_add(count as u64);
                    }
                    _ => failed_sends += 1,
                }
                last_attempt = Instant::now();
            }
        }
        Pacer::Hybrid => {
            let mut index = 0u64;
            let mut late_packets = 0u64;
            let mut max_lateness_ns = 0u64;
            let mut resyncs = 0u64;
            let mut resync_skipped_packets = 0u64;
            let mut skipped_total = 0u64;
            let mut window_tail_unsent = 0u64;
            let mut catch_up_sent = 0u64;
            while index < plan.planned_packets {
                let deadline_ns = index.saturating_mul(plan.interval_ns);
                let slot = start + Duration::from_nanos(deadline_ns);
                let reached = wait_until_hybrid(slot, watch)?;
                if reached > planned_end {
                    window_tail_unsent = plan.planned_packets - index;
                    break;
                }
                let late_ns = duration_ns(reached.saturating_duration_since(slot));
                let catching_up = hybrid_is_catch_up(late_ns, plan.interval_ns);
                if catching_up
                    && hybrid_catch_up_exceeded(catch_up_sent, HYBRID_MAX_CATCH_UP_PACKETS)
                {
                    let elapsed_ns = duration_ns(reached.saturating_duration_since(start));
                    let next_index = hybrid_resync_index(
                        elapsed_ns,
                        plan.interval_ns,
                        plan.planned_packets,
                    );
                    let skipped = next_index.saturating_sub(index);
                    resyncs += 1;
                    skipped_total = skipped_total.saturating_add(skipped);
                    resync_skipped_packets = resync_skipped_packets.saturating_add(skipped);
                    catch_up_sent = 0;
                    index = next_index;
                    continue;
                }
                if watch.failed() {
                    return Err(Failure::route_changed("route changed during UDP pacing"));
                }
                let send_ns = duration_ns(reached.saturating_duration_since(start));
                write_udp_header(&mut send_buf, index, plan.planned_packets, send_ns);
                match udp.send(&send_buf[..payload_bytes]) {
                    Ok(count) if count == payload_bytes => {
                        sent_packets += 1;
                        sent_bytes = sent_bytes.saturating_add(count as u64);
                    }
                    _ => failed_sends += 1,
                }
                if late_ns > 0 {
                    late_packets += 1;
                    if late_ns > max_lateness_ns {
                        max_lateness_ns = late_ns;
                    }
                }
                if catching_up {
                    catch_up_sent = catch_up_sent.saturating_add(1);
                } else {
                    catch_up_sent = 0;
                }
                last_attempt = Instant::now();
                index += 1;
            }
            debug_assert_eq!(
                plan.planned_packets,
                sent_packets + failed_sends + skipped_total + window_tail_unsent
            );
            hybrid_stats = Some((late_packets, max_lateness_ns, resyncs, resync_skipped_packets));
        }
    }
    let window_ns =
        duration_ns(cmp::max(last_attempt, planned_end).saturating_duration_since(start)).max(1);
    debug_assert_eq!(sent_bytes, sent_packets.saturating_mul(payload_bytes_u64));
    let unsent_packets = plan
        .planned_packets
        .saturating_sub(sent_packets)
        .saturating_sub(failed_sends);
    let failed_send_bytes = failed_sends.saturating_mul(payload_bytes_u64);
    let unsent_bytes = unsent_packets.saturating_mul(payload_bytes_u64);
    debug_assert_eq!(
        plan.planned_bytes,
        sent_bytes
            .saturating_add(failed_send_bytes)
            .saturating_add(unsent_bytes)
    );
    let assessment = assess_pacing(
        plan,
        sent_packets,
        sent_bytes,
        failed_sends,
        unsent_packets,
        window_ns,
    );
    let shortfall = assessment.shortfall;
    report.bytes_sent = sent_bytes;
    report.transfer_ns = window_ns;
    report.sender_window_ns = Some(window_ns);
    report.offered_payload_bps = Some(bps(sent_bytes, window_ns));
    report.planned_packets_sent = Some(sent_packets);
    report.failed_sends = Some(failed_sends);
    report.pacing_shortfall = Some(shortfall);
    report.pacing_shortfall_reason = assessment.reason;
    report.offered_shortfall_bps = Some(assessment.offered_shortfall_bps);
    report.offered_shortfall_pct = Some(assessment.offered_shortfall_pct);
    report.unsent_packets = Some(unsent_packets);
    report.unsent_bytes = Some(unsent_bytes);
    report.failed_send_bytes = Some(failed_send_bytes);
    if let Some((late_packets, max_lateness_ns, resyncs, resync_skipped_packets)) = hybrid_stats {
        report.pacing_late_packets = Some(late_packets);
        report.pacing_max_lateness_ns = Some(max_lateness_ns);
        report.pacing_resyncs = Some(resyncs);
        report.pacing_resync_skipped_packets = Some(resync_skipped_packets.min(unsent_packets));
    }
    let done = DonePayload {
        sent_packets,
        sent_bytes,
        actual_window_ns: window_ns,
        failed_sends,
        pacing_shortfall: u8::from(shortfall),
        unsent_packets,
    };
    write_frame(control, FrameKind::Done, &done.encode(), "sending UDP done")?;
    let final_deadline =
        start + Duration::from_nanos(window_ns) + cfg.drain + UDP_SEND_TIMEOUT + cfg.timeout;
    let frame = read_frame_until(control, final_deadline, Some(watch))?;
    let final_payload = match frame.kind {
        FrameKind::Final => FinalPayload::decode(&frame.payload)?,
        FrameKind::Error => return Err(error_from_control(&frame)),
        _ => return Err(Failure::protocol("expected FINAL from receiver")),
    };
    if final_payload.status != 0 {
        return Err(Failure::new(
            "data_verify_mismatch",
            false,
            "receiver reported non-ok final status",
        ));
    }
    if final_payload.received_packets > sent_packets
        || final_payload.bytes_received > sent_bytes
        || final_payload.bytes_verified > final_payload.bytes_received
    {
        return Err(Failure::protocol(
            "receiver byte/packet counts exceed sender counts",
        ));
    }
    if final_payload.loss_packets != sent_packets - final_payload.received_packets {
        return Err(Failure::protocol(
            "receiver loss count disagrees with sender/receiver packet counts",
        ));
    }
    if final_payload.peak_window_ns == 0 || final_payload.peak_window_ns > ONE_SECOND_NS {
        return Err(Failure::protocol(
            "receiver peak window is outside 1..=1000000000 ns",
        ));
    }
    if final_payload.receiver_delivery_span_ns > final_payload.receiver_transfer_ns {
        return Err(Failure::protocol(
            "receiver delivery span exceeds receiver transfer span",
        ));
    }
    report.bytes_received = final_payload.bytes_received;
    report.bytes_verified = final_payload.bytes_verified;
    report.unique_packets = Some(final_payload.received_packets);
    report.loss_packets = Some(final_payload.loss_packets);
    report.missing_packets = Some(final_payload.loss_packets);
    report.missing_bytes =
        Some(final_payload.loss_packets.saturating_mul(payload_bytes_u64));
    report.duplicate_datagrams = Some(final_payload.duplicates);
    report.reorder_events = Some(final_payload.reorder_events);
    report.malformed_datagrams = Some(final_payload.malformed);
    report.foreign_datagrams = Some(final_payload.foreign);
    report.peak_window_payload_bps = Some(f64::from_bits(final_payload.peak_window_bps_bits));
    report.peak_window_ns = Some(final_payload.peak_window_ns);
    report.peak_one_second_payload_bps = Some(f64::from_bits(
        final_payload.peak_one_second_bps_bits,
    ));
    report.receiver_delivery_span_ns = Some(final_payload.receiver_delivery_span_ns);
    report.receiver_sustained_delivered_bps = Some(receiver_sustained_bps(
        final_payload.bytes_verified,
        final_payload.receiver_delivery_span_ns,
    ));
    report.receiver_transfer_ns = Some(final_payload.receiver_transfer_ns);
    report.delivered_goodput_bps = Some(bps(final_payload.bytes_verified, window_ns));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sender_stream(
    cfg: &RunConfig,
    control: &mut TlsStream,
    data_identity: Identity,
    peer_pin: [u8; 32],
    report: &mut RunReport,
    setup_start: Instant,
    setup_deadline: Instant,
    watch: &RouteWatch,
) -> Result<(), Failure> {
    let peer_data = SocketAddr::new(cfg.peer, cfg.data_port);
    require_route(cfg.local, peer_data, "wrong_route")?;
    let tcp = connect_tcp_until(cfg, 0, peer_data, setup_deadline, watch, "data connect")?;
    require_route(cfg.local, peer_data, "wrong_route")?;
    let mut conn = match cfg.variant {
        Variant::N1 => Conn::Tcp(tcp),
        Variant::N2 => {
            let tls = ftx_transport::connect(tcp, data_identity, peer_pin).map_err(|error| {
                tls_failure("data_auth_failed", "data pinned TLS connect", error)
            })?;
            report.data_authenticated = true;
            Conn::Tls(Box::new(tls))
        }
        Variant::N0 => unreachable!("sender_stream handles n1/n2 only"),
    };
    conn.configure(cfg.timeout)?;
    let frame = read_frame_until(control, setup_deadline, Some(watch))?;
    match frame.kind {
        FrameKind::Armed => {}
        FrameKind::Error => return Err(error_from_control(&frame)),
        _ => return Err(Failure::protocol("expected ARMED from receiver")),
    }
    report.setup_ns = duration_ns(Instant::now().saturating_duration_since(setup_start));
    write_frame(control, FrameKind::Start, &[], "sending start")?;
    let start = Instant::now();

    let payload_bytes = cfg.payload_bytes;
    let chunk_key = stream_chunk_key();
    let mut send_buf = vec![0u8; payload_bytes];
    fill_base_block(&chunk_key, &mut send_buf);
    let plan = &cfg.plan;
    let planned_end = start + Duration::from_nanos(plan.planned_window_ns);
    let mut sent_chunks = 0u64;
    let mut sent_bytes = 0u64;
    for index in 0..plan.planned_packets {
        let slot = start + Duration::from_nanos(index.saturating_mul(plan.interval_ns));
        match cfg.pacer {
            Pacer::Legacy => wait_until(slot, watch)?,
            // A stream cannot skip bytes without breaking verification; hybrid
            // pacing uses absolute deadlines and bounded waits but never drops
            // chunks, so catch-up is uncapped for contiguous stream variants.
            Pacer::Hybrid => {
                wait_until_hybrid(slot, watch)?;
            }
        }
        if watch.failed() {
            return Err(Failure::route_changed("route changed during stream pacing"));
        }
        tweak_chunk(&mut send_buf, &chunk_key, sent_bytes);
        conn.write_all(&send_buf)
            .map_err(|error| io_failure("writing paced synthetic chunk", error))?;
        sent_chunks += 1;
        sent_bytes += payload_bytes as u64;
        if watch.failed() {
            return Err(Failure::route_changed("route changed during stream pacing"));
        }
    }
    conn.flush()
        .map_err(|error| io_failure("flushing synthetic stream", error))?;
    let write_done = Instant::now();
    let window_ns =
        duration_ns(cmp::max(write_done, planned_end).saturating_duration_since(start)).max(1);
    let assessment = assess_pacing(plan, sent_chunks, sent_bytes, 0, 0, window_ns);
    let shortfall = assessment.shortfall;
    report.bytes_sent = sent_bytes;
    report.transfer_ns = window_ns;
    report.sender_window_ns = Some(window_ns);
    report.planned_packets_sent = Some(sent_chunks);
    report.failed_sends = Some(0);
    report.pacing_shortfall = Some(shortfall);
    report.pacing_shortfall_reason = assessment.reason;
    report.offered_shortfall_bps = Some(assessment.offered_shortfall_bps);
    report.offered_shortfall_pct = Some(assessment.offered_shortfall_pct);
    report.offered_payload_bps = Some(bps(sent_bytes, window_ns));
    report.unsent_packets = Some(0);
    report.unsent_bytes = Some(0);
    report.failed_send_bytes = Some(0);

    let final_deadline = Instant::now() + cfg.drain + cfg.timeout;
    let frame = read_frame_until(control, final_deadline, Some(watch))?;
    let final_payload = match frame.kind {
        FrameKind::Final => FinalPayload::decode(&frame.payload)?,
        FrameKind::Error => return Err(error_from_control(&frame)),
        _ => return Err(Failure::protocol("expected FINAL from receiver")),
    };
    if final_payload.status != 0 {
        return Err(Failure::new(
            "data_verify_mismatch",
            false,
            "receiver reported non-ok final status",
        ));
    }
    if final_payload.bytes_received != sent_bytes || final_payload.bytes_verified != sent_bytes {
        return Err(Failure::new(
            "data_verify_mismatch",
            false,
            format!(
                "receiver counts disagree with sender: sent {sent_bytes}, received {}, verified {}",
                final_payload.bytes_received, final_payload.bytes_verified
            ),
        ));
    }
    if final_payload.receiver_delivery_span_ns != final_payload.receiver_transfer_ns {
        return Err(Failure::protocol(
            "stream receiver delivery span disagrees with verified transfer span",
        ));
    }
    let receiver_span_ns = final_payload.receiver_transfer_ns.max(1);
    report.bytes_received = final_payload.bytes_received;
    report.bytes_verified = final_payload.bytes_verified;
    report.missing_packets = Some(0);
    report.missing_bytes = Some(0);
    report.receiver_transfer_ns = Some(final_payload.receiver_transfer_ns);
    report.receiver_delivery_span_ns = Some(final_payload.receiver_delivery_span_ns);
    report.receiver_sustained_delivered_bps = Some(receiver_sustained_bps(
        final_payload.bytes_verified,
        final_payload.receiver_delivery_span_ns,
    ));
    report.delivered_goodput_bps = Some(bps(final_payload.bytes_verified, receiver_span_ns));
    Ok(())
}

fn receiver_session(
    cfg: &RunConfig,
    identity: Identity,
    client_pin: [u8; 32],
    report: &mut RunReport,
) -> Result<(), Failure> {
    let peer_control = SocketAddr::new(cfg.peer, cfg.control_port);
    require_route(cfg.local, peer_control, "wrong_route")?;
    let setup_start = Instant::now();
    let watch = RouteWatch::spawn(cfg.local, peer_control, ROUTE_WATCH_INTERVAL);
    let outcome = receiver_session_inner(cfg, identity, client_pin, report, setup_start, &watch);
    let fired = watch.finish();
    match outcome {
        Ok(()) if fired => Err(Failure::route_changed(
            "route changed before the run completed",
        )),
        other => other,
    }
}

fn receiver_session_inner(
    cfg: &RunConfig,
    identity: Identity,
    client_pin: [u8; 32],
    report: &mut RunReport,
    setup_start: Instant,
    watch: &RouteWatch,
) -> Result<(), Failure> {
    let data_identity = identity.clone();
    let setup_deadline = setup_start + cfg.timeout;
    let control_addr = SocketAddr::new(cfg.local, cfg.control_port);
    let listener = TcpListener::bind(control_addr).map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("binding control listener to explicit local address: {error}"),
        )
    })?;
    let bound = listener.local_addr().map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("reading control listener address: {error}"),
        )
    })?;
    if bound != control_addr {
        return Err(Failure::new(
            "wrong_route",
            false,
            format!("control listener bound to {bound}, expected {control_addr}; refusing"),
        ));
    }
    let (tcp, accepted_peer) =
        accept_tcp_until(&listener, setup_deadline, watch, "control accept")?;
    verify_accepted_endpoint(&tcp, accepted_peer, control_addr, cfg)?;
    let mut control = ftx_transport::accept(tcp, identity, client_pin)
        .map_err(|error| tls_failure("control_auth_failed", "control pinned TLS accept", error))?;
    report.peer_authorized = true;
    configure_tls_control(&control, cfg.timeout)?;
    let frame = read_frame_until(&mut control, setup_deadline, Some(watch))?;
    if frame.kind != FrameKind::Config {
        return Err(Failure::protocol("expected CONFIG as first control frame"));
    }
    let incoming = ConfigPayload::decode(&frame.payload)?;
    let expected = ConfigPayload::from_cfg(cfg);
    if let Some(field) = incoming.mismatch_field(&expected) {
        let payload = ErrorPayload {
            code: ERR_CONFIG_MISMATCH,
            detail: 0,
        };
        let _ = write_frame(
            &mut control,
            FrameKind::Error,
            &payload.encode(),
            "sending config mismatch",
        );
        return Err(Failure::new(
            "config_mismatch",
            false,
            format!("peer config differs from local config ({field}); refusing load before binding data endpoint"),
        ));
    }
    match cfg.variant {
        Variant::N0 => receiver_n0(
            cfg,
            &mut control,
            report,
            setup_start,
            setup_deadline,
            watch,
        ),
        Variant::N1 | Variant::N2 => receiver_stream(
            cfg,
            &mut control,
            data_identity,
            client_pin,
            report,
            setup_start,
            setup_deadline,
            watch,
        ),
    }
}

fn receiver_n0(
    cfg: &RunConfig,
    control: &mut TlsStream,
    report: &mut RunReport,
    setup_start: Instant,
    setup_deadline: Instant,
    watch: &RouteWatch,
) -> Result<(), Failure> {
    let data_addr = SocketAddr::new(cfg.local, cfg.data_port);
    require_route(
        cfg.local,
        SocketAddr::new(cfg.peer, cfg.data_port),
        "wrong_route",
    )?;
    let udp = UdpSocket::bind(data_addr).map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("binding UDP data socket to explicit local address: {error}"),
        )
    })?;
    let bound = udp.local_addr().map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("reading UDP data address: {error}"),
        )
    })?;
    if bound != data_addr {
        return Err(Failure::new(
            "wrong_route",
            false,
            format!("UDP data socket bound to {bound}, expected {data_addr}; refusing"),
        ));
    }
    write_frame(control, FrameKind::Ready, &[], "sending ready")?;
    write_frame(control, FrameKind::Armed, &[], "sending armed")?;
    let frame = read_frame_until(control, setup_deadline, Some(watch))?;
    match frame.kind {
        FrameKind::Start => {}
        FrameKind::Error => return Err(error_from_control(&frame)),
        _ => return Err(Failure::protocol("expected START from sender")),
    }
    if frame.payload.len() != 2 {
        return Err(Failure::protocol(
            "N0 START frame must carry the sender UDP port",
        ));
    }
    let sender_port = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
    if sender_port == 0 {
        return Err(Failure::protocol(
            "sender UDP port in START must be non-zero",
        ));
    }
    let sender_data = SocketAddr::new(cfg.peer, sender_port);
    let start = Instant::now();
    report.setup_ns = duration_ns(start.saturating_duration_since(setup_start));

    let plan = &cfg.plan;
    let payload_bytes = cfg.payload_bytes;
    let drain_deadline =
        start + Duration::from_nanos(plan.planned_window_ns) + cfg.drain + UDP_SEND_TIMEOUT;
    let body_key = n0_body_key();
    let mut expected = vec![0u8; payload_bytes];
    fill_base_block(&body_key, &mut expected);
    let mut buf = vec![0u8; payload_bytes];
    let mut seen = vec![false; plan.planned_packets as usize];
    let legacy_peak_window_ns = cmp::min(ONE_SECOND_NS, plan.planned_window_ns).max(1);
    let mut one_second_peak = RollingWindowPeak::new(ONE_SECOND_NS);
    let mut legacy_peak = if legacy_peak_window_ns == ONE_SECOND_NS {
        None
    } else {
        Some(RollingWindowPeak::new(legacy_peak_window_ns))
    };
    let mut first_arrival_ns: Option<u64> = None;
    let mut last_arrival_ns = 0u64;
    let mut max_seq: Option<u64> = None;
    let mut unique = 0u64;
    let mut duplicates = 0u64;
    let mut reorder = 0u64;
    let mut malformed = 0u64;
    let mut foreign = 0u64;

    loop {
        if watch.failed() {
            return Err(Failure::route_changed("route changed during UDP receive"));
        }
        let now = Instant::now();
        if now >= drain_deadline {
            break;
        }
        let remaining = drain_deadline.saturating_duration_since(now);
        let wait = remaining
            .min(Duration::from_millis(20))
            .max(Duration::from_millis(1));
        if let Err(error) = udp.set_read_timeout(Some(wait)) {
            if Instant::now() >= drain_deadline {
                break;
            }
            return Err(Failure::new(
                "io_error",
                false,
                format!("setting UDP read timeout: {error}"),
            ));
        }
        match udp.recv_from(&mut buf) {
            Ok((len, source)) => {
                let arrival = Instant::now();
                if source != sender_data {
                    foreign += 1;
                    continue;
                }
                if len != payload_bytes {
                    malformed += 1;
                    continue;
                }
                let Some((seq, header_planned)) = parse_udp_header(&buf) else {
                    malformed += 1;
                    continue;
                };
                if header_planned != plan.planned_packets || seq >= plan.planned_packets {
                    malformed += 1;
                    continue;
                }
                if buf[UDP_HEADER_LEN..] != expected[UDP_HEADER_LEN..] {
                    malformed += 1;
                    continue;
                }
                if seen[seq as usize] {
                    duplicates += 1;
                    continue;
                }
                seen[seq as usize] = true;
                if let Some(max) = max_seq {
                    if seq < max {
                        reorder += 1;
                    }
                }
                if max_seq.is_none_or(|max| seq > max) {
                    max_seq = Some(seq);
                }
                unique += 1;
                let payload_len = payload_bytes as u64;
                report.bytes_received += payload_len;
                report.bytes_verified += payload_len;
                let arrival_ns = duration_ns(arrival.saturating_duration_since(start));
                if first_arrival_ns.is_none() {
                    first_arrival_ns = Some(arrival_ns);
                }
                last_arrival_ns = arrival_ns;
                one_second_peak.push(arrival_ns);
                if let Some(tracker) = legacy_peak.as_mut() {
                    tracker.push(arrival_ns);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(io_failure("receiving UDP datagram", error)),
        }
    }

    let observation_ns = duration_ns(Instant::now().saturating_duration_since(start)).max(1);
    let done_deadline = drain_deadline + cfg.timeout;
    let frame = read_frame_until(control, done_deadline, Some(watch))?;
    let done = match frame.kind {
        FrameKind::Done => DonePayload::decode(&frame.payload)?,
        FrameKind::Error => return Err(error_from_control(&frame)),
        _ => return Err(Failure::protocol("expected DONE after N0 receive window")),
    };
    let payload_bytes_u64 = payload_bytes as u64;
    if done.sent_packets > plan.planned_packets
        || done.sent_bytes != done.sent_packets.saturating_mul(payload_bytes_u64)
        || done.actual_window_ns == 0
        || done
            .sent_packets
            .saturating_add(done.failed_sends)
            .saturating_add(done.unsent_packets)
            != plan.planned_packets
    {
        return Err(Failure::protocol(
            "sender DONE counters disagree with the negotiated plan",
        ));
    }
    if unique > done.sent_packets {
        return Err(Failure::protocol(
            "receiver observed more unique datagrams than the sender reported sending",
        ));
    }
    let loss = done.sent_packets - unique;
    let unique_bytes = unique.saturating_mul(payload_bytes_u64);
    let assessment = assess_pacing(
        plan,
        done.sent_packets,
        done.sent_bytes,
        done.failed_sends,
        done.unsent_packets,
        done.actual_window_ns,
    );
    if (done.pacing_shortfall != 0) != assessment.shortfall {
        return Err(Failure::protocol(
            "sender DONE shortfall flag disagrees with the negotiated plan",
        ));
    }
    let one_second_peak_bps = one_second_peak.best_bps(payload_bytes);
    let peak_bps = if legacy_peak_window_ns == ONE_SECOND_NS {
        one_second_peak_bps
    } else {
        legacy_peak
            .as_ref()
            .map(|tracker| tracker.best_bps(payload_bytes))
            .unwrap_or(0.0)
    };
    let delivery_span_ns = if unique == 0 {
        0
    } else {
        last_arrival_ns.saturating_sub(first_arrival_ns.unwrap_or(last_arrival_ns))
    };
    let sustained_bps = receiver_sustained_bps(unique_bytes, delivery_span_ns);
    let unsent_bytes = done.unsent_packets.saturating_mul(payload_bytes_u64);
    let failed_send_bytes = done.failed_sends.saturating_mul(payload_bytes_u64);
    let missing_bytes = loss.saturating_mul(payload_bytes_u64);
    let final_payload = FinalPayload {
        bytes_received: unique_bytes,
        bytes_verified: unique_bytes,
        received_packets: unique,
        duplicates,
        reorder_events: reorder,
        malformed,
        foreign,
        loss_packets: loss,
        receiver_transfer_ns: observation_ns,
        sender_window_ns: done.actual_window_ns,
        peak_window_bps_bits: peak_bps.to_bits(),
        status: 0,
        peak_window_ns: legacy_peak_window_ns,
        peak_one_second_bps_bits: one_second_peak_bps.to_bits(),
        receiver_delivery_span_ns: delivery_span_ns,
    };
    write_frame(
        control,
        FrameKind::Final,
        &final_payload.encode(),
        "sending final",
    )?;
    report.bytes_received = unique_bytes;
    report.bytes_verified = unique_bytes;
    report.unique_packets = Some(unique);
    report.loss_packets = Some(loss);
    report.missing_packets = Some(loss);
    report.missing_bytes = Some(missing_bytes);
    report.unsent_packets = Some(done.unsent_packets);
    report.unsent_bytes = Some(unsent_bytes);
    report.failed_send_bytes = Some(failed_send_bytes);
    report.duplicate_datagrams = Some(duplicates);
    report.reorder_events = Some(reorder);
    report.malformed_datagrams = Some(malformed);
    report.foreign_datagrams = Some(foreign);
    report.planned_packets_sent = Some(done.sent_packets);
    report.failed_sends = Some(done.failed_sends);
    report.pacing_shortfall = Some(assessment.shortfall);
    report.pacing_shortfall_reason = assessment.reason;
    report.offered_shortfall_bps = Some(assessment.offered_shortfall_bps);
    report.offered_shortfall_pct = Some(assessment.offered_shortfall_pct);
    report.peak_window_payload_bps = Some(peak_bps);
    report.peak_window_ns = Some(legacy_peak_window_ns);
    report.peak_one_second_payload_bps = Some(one_second_peak_bps);
    report.receiver_delivery_span_ns = Some(delivery_span_ns);
    report.receiver_sustained_delivered_bps = Some(sustained_bps);
    report.sender_window_ns = Some(done.actual_window_ns);
    report.receiver_transfer_ns = Some(observation_ns);
    report.transfer_ns = observation_ns;
    report.offered_payload_bps = Some(bps(done.sent_bytes, done.actual_window_ns));
    report.delivered_goodput_bps = Some(bps(unique_bytes, done.actual_window_ns));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn receiver_stream(
    cfg: &RunConfig,
    control: &mut TlsStream,
    data_identity: Identity,
    client_pin: [u8; 32],
    report: &mut RunReport,
    setup_start: Instant,
    setup_deadline: Instant,
    watch: &RouteWatch,
) -> Result<(), Failure> {
    let data_addr = SocketAddr::new(cfg.local, cfg.data_port);
    require_route(
        cfg.local,
        SocketAddr::new(cfg.peer, cfg.data_port),
        "wrong_route",
    )?;
    let listener = TcpListener::bind(data_addr).map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("binding data listener to explicit local address: {error}"),
        )
    })?;
    let bound = listener.local_addr().map_err(|error| {
        Failure::new(
            "io_error",
            false,
            format!("reading data listener address: {error}"),
        )
    })?;
    if bound != data_addr {
        return Err(Failure::new(
            "wrong_route",
            false,
            format!("data listener bound to {bound}, expected {data_addr}; refusing"),
        ));
    }
    write_frame(control, FrameKind::Ready, &[], "sending ready")?;
    let (tcp, accepted_peer) = accept_tcp_until(&listener, setup_deadline, watch, "data accept")?;
    verify_accepted_endpoint(&tcp, accepted_peer, data_addr, cfg)?;
    let mut conn = match cfg.variant {
        Variant::N1 => {
            configure_tcp(&tcp, cfg.timeout).map_err(|error| {
                Failure::new(
                    "io_error",
                    false,
                    format!("configuring raw TCP data socket: {error}"),
                )
            })?;
            Conn::Tcp(tcp)
        }
        Variant::N2 => {
            configure_tcp(&tcp, cfg.timeout).map_err(|error| {
                Failure::new(
                    "io_error",
                    false,
                    format!("configuring TLS data socket: {error}"),
                )
            })?;
            let tls = ftx_transport::accept(tcp, data_identity, client_pin).map_err(|error| {
                tls_failure("data_auth_failed", "data pinned TLS accept", error)
            })?;
            report.data_authenticated = true;
            Conn::Tls(Box::new(tls))
        }
        Variant::N0 => unreachable!("receiver_stream handles n1/n2 only"),
    };
    conn.configure(cfg.timeout)?;
    write_frame(control, FrameKind::Armed, &[], "sending armed")?;
    let frame = read_frame_until(control, setup_deadline, Some(watch))?;
    match frame.kind {
        FrameKind::Start => {}
        FrameKind::Error => return Err(error_from_control(&frame)),
        _ => return Err(Failure::protocol("expected START from sender")),
    }
    if !frame.payload.is_empty() {
        return Err(Failure::protocol("START frame must be empty for n1/n2"));
    }
    let start = Instant::now();
    report.setup_ns = duration_ns(start.saturating_duration_since(setup_start));

    let planned_bytes = cfg.plan.planned_bytes;
    let payload_bytes = cfg.payload_bytes;
    let deadline =
        start + Duration::from_nanos(cfg.plan.planned_window_ns) + cfg.drain + cfg.timeout;
    let chunk_key = stream_chunk_key();
    let mut recv_buf = vec![0u8; payload_bytes];
    let mut expected = vec![0u8; payload_bytes];
    fill_base_block(&chunk_key, &mut expected);
    let mut verified = 0u64;
    let mut chunks = 0u64;
    let receive_result: Result<(), Failure> = (|| {
        while verified < planned_bytes {
            if watch.failed() {
                return Err(Failure::route_changed(
                    "route changed during stream receive",
                ));
            }
            let want = cmp::min(payload_bytes as u64, planned_bytes - verified) as usize;
            read_exact_counted(
                &mut conn,
                &mut recv_buf[..want],
                deadline,
                watch,
                "receiving synthetic stream",
                &mut report.bytes_received,
            )?;
            tweak_chunk(&mut expected[..want], &chunk_key, verified);
            if let Some(index) = recv_buf[..want]
                .iter()
                .zip(expected[..want].iter())
                .position(|(actual, expected)| actual != expected)
            {
                let at = verified + index as u64;
                return Err(Failure::new(
                    "data_verify_mismatch",
                    false,
                    format!("receiver synthetic verification failed at byte {at}"),
                ));
            }
            verified += want as u64;
            chunks += 1;
        }
        Ok(())
    })();
    if let Err(failure) = receive_result {
        let payload = ErrorPayload {
            code: error_code_for_failure(&failure),
            detail: verified,
        };
        let _ = write_frame(
            control,
            FrameKind::Error,
            &payload.encode(),
            "sending error",
        );
        return Err(failure);
    }
    let verified_at = Instant::now();
    let transfer_ns = duration_ns(verified_at.saturating_duration_since(start)).max(1);
    if report.bytes_received != planned_bytes {
        return Err(Failure::protocol(
            "stream receiver byte count disagrees with planned bytes",
        ));
    }
    report.bytes_verified = verified;
    report.transfer_ns = transfer_ns;
    report.receiver_transfer_ns = Some(transfer_ns);
    report.receiver_delivery_span_ns = Some(transfer_ns);
    report.receiver_sustained_delivered_bps = Some(receiver_sustained_bps(verified, transfer_ns));
    report.loss_packets = Some(0);
    report.missing_packets = Some(0);
    report.missing_bytes = Some(0);
    report.unsent_packets = Some(0);
    report.unsent_bytes = Some(0);
    report.failed_send_bytes = Some(0);
    report.delivered_goodput_bps = Some(bps(verified, transfer_ns));
    let final_payload = FinalPayload {
        bytes_received: report.bytes_received,
        bytes_verified: verified,
        received_packets: chunks,
        duplicates: 0,
        reorder_events: 0,
        malformed: 0,
        foreign: 0,
        loss_packets: 0,
        receiver_transfer_ns: transfer_ns,
        sender_window_ns: 0,
        peak_window_bps_bits: 0.0f64.to_bits(),
        status: 0,
        peak_window_ns: 0,
        peak_one_second_bps_bits: 0.0f64.to_bits(),
        receiver_delivery_span_ns: transfer_ns,
    };
    write_frame(
        control,
        FrameKind::Final,
        &final_payload.encode(),
        "sending final",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Pin exchange, output and entry point
// ---------------------------------------------------------------------------

fn parse_pin_strict(value: &str) -> Result<[u8; 32], String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(
            "peer pin must be exactly 64 hexadecimal characters (SPKI SHA-256)".to_string(),
        );
    }
    ftx_transport::parse_fingerprint(trimmed).map_err(|error| format!("invalid peer pin: {error}"))
}

enum PinReadError {
    Timeout(String),
    Invalid(String),
    Io(String),
}

fn resolve_peer_pin(arg: &str, timeout: Duration) -> Result<[u8; 32], PinReadError> {
    if arg != "-" {
        return parse_pin_strict(arg).map_err(PinReadError::Invalid);
    }
    eprintln!(
        "waiting up to {} ms for one peer pin line on stdin...",
        timeout.as_millis()
    );
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        let result = io::stdin().read_line(&mut line);
        let _ = tx.send((result, line));
    });
    match rx.recv_timeout(timeout) {
        Ok((Ok(_), line)) => parse_pin_strict(&line).map_err(PinReadError::Invalid),
        Ok((Err(error), _)) => Err(PinReadError::Io(format!(
            "reading peer pin from stdin: {error}"
        ))),
        Err(_) => Err(PinReadError::Timeout(format!(
            "timed out after {timeout:?} waiting for peer pin on stdin"
        ))),
    }
}

fn open_output(path: Option<&PathBuf>) -> Result<Box<dyn Write>> {
    match path {
        None => Ok(Box::new(io::stdout())),
        Some(path) => {
            let mut options = OpenOptions::new();
            options.create(true).truncate(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options
                .open(path)
                .with_context(|| format!("opening JSON output {}", path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("securing JSON output mode {}", path.display()))?;
            }
            Ok(Box::new(BufWriter::new(file)))
        }
    }
}

fn write_report(output: &mut dyn Write, report: &RunReport) -> Result<()> {
    output
        .write_all(report.to_json().as_bytes())
        .context("writing JSON run record")?;
    output.flush().context("flushing JSON run record")?;
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let (role, args) = match &cli.command {
        Command::Sender(args) => (Role::Sender, args),
        Command::Receiver(args) => (Role::Receiver, args),
    };
    let cfg = build_config(role, args)?;
    let mut output = open_output(args.output.as_ref())?;
    let identity = match Identity::generate() {
        Ok(identity) => identity,
        Err(error) => {
            let report = RunReport::failed_before(
                &cfg,
                "identity_error",
                false,
                format!("generating ephemeral in-memory identity: {error}"),
            );
            write_report(output.as_mut(), &report)?;
            bail!("generating ephemeral in-memory identity failed: {error}");
        }
    };
    eprintln!(
        "wireless_capacity {} local ephemeral pin (SPKI SHA-256): {}",
        role.id(),
        identity.fingerprint_hex()
    );
    let peer_pin = match resolve_peer_pin(&args.peer_pin, cfg.timeout) {
        Ok(pin) => pin,
        Err(error) => {
            let (code, timed_out, detail) = match error {
                PinReadError::Timeout(message) => ("timeout", true, message),
                PinReadError::Invalid(message) => ("peer_pin_invalid", false, message),
                PinReadError::Io(message) => ("peer_pin_invalid", false, message),
            };
            let report = RunReport::failed_before(&cfg, code, timed_out, detail.clone());
            write_report(output.as_mut(), &report)?;
            bail!("{detail}");
        }
    };
    let report = run_peer(role, &cfg, identity, peer_pin);
    write_report(output.as_mut(), &report)?;
    if report.status != "ok" {
        let detail = report
            .detail
            .clone()
            .unwrap_or_else(|| report.reason_code.to_string());
        bail!(
            "{} {} run failed ({}): {detail}",
            role.id(),
            cfg.variant.id(),
            report.reason_code
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests (loopback only; no live network)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn test_config(
        role: Role,
        variant: Variant,
        control_port: u16,
        data_port: u16,
        rate_mbps: f64,
        seconds: f64,
        payload_bytes: usize,
        timeout_ms: u64,
    ) -> RunConfig {
        RunConfig {
            role,
            variant,
            pacer: Pacer::Legacy,
            local: ip("127.0.0.1"),
            peer: ip("127.0.0.1"),
            route_class: RouteClass::Loopback,
            control_port,
            data_port,
            payload_bytes,
            rate_mbps,
            plan: compute_plan(rate_mbps, seconds, payload_bytes).unwrap(),
            timeout: Duration::from_millis(timeout_ms),
            drain: Duration::from_millis(50),
        }
    }

    fn pick_ports(variant: Variant) -> (u16, u16) {
        loop {
            let control = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let control_port = control.local_addr().unwrap().port();
            let data_port = match variant {
                Variant::N0 => {
                    let data = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                    data.local_addr().unwrap().port()
                }
                Variant::N1 | Variant::N2 => {
                    let data = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                    data.local_addr().unwrap().port()
                }
            };
            drop(control);
            if control_port >= MIN_PORT && data_port >= MIN_PORT && control_port != data_port {
                return (control_port, data_port);
            }
        }
    }

    fn common_args(local: &str, peer: &str) -> CommonArgs {
        CommonArgs {
            local: ip(local),
            peer: ip(peer),
            prefix_len: None,
            control_port: DEFAULT_CONTROL_PORT,
            data_port: DEFAULT_DATA_PORT,
            variant: VariantArg::N0,
            rate_mbps: DEFAULT_RATE_MBPS,
            seconds: DEFAULT_SECONDS,
            payload_bytes: DEFAULT_PAYLOAD_BYTES,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            drain_ms: DEFAULT_DRAIN_MS,
            pacer: PacerArg::Legacy,
            peer_pin: "-".to_string(),
            output: None,
        }
    }

    fn run_pair_n0(rate_mbps: f64, seconds: f64, payload_bytes: usize) -> (RunReport, RunReport) {
        run_pair_n0_with_pacers(Pacer::Legacy, Pacer::Legacy, rate_mbps, seconds, payload_bytes)
    }

    fn run_pair_n0_with_pacers(
        sender_pacer: Pacer,
        receiver_pacer: Pacer,
        rate_mbps: f64,
        seconds: f64,
        payload_bytes: usize,
    ) -> (RunReport, RunReport) {
        let (control_port, data_port) = pick_ports(Variant::N0);
        let sender_identity = Identity::generate().unwrap();
        let receiver_identity = Identity::generate().unwrap();
        let sender_pin = sender_identity.fingerprint();
        let receiver_pin = receiver_identity.fingerprint();
        let mut recv_cfg = test_config(
            Role::Receiver,
            Variant::N0,
            control_port,
            data_port,
            rate_mbps,
            seconds,
            payload_bytes,
            4000,
        );
        recv_cfg.pacer = receiver_pacer;
        let mut send_cfg = test_config(
            Role::Sender,
            Variant::N0,
            control_port,
            data_port,
            rate_mbps,
            seconds,
            payload_bytes,
            4000,
        );
        send_cfg.pacer = sender_pacer;
        let recv_handle = thread::spawn(move || {
            run_peer(Role::Receiver, &recv_cfg, receiver_identity, sender_pin)
        });
        let sender_report = run_peer(Role::Sender, &send_cfg, sender_identity, receiver_pin);
        let receiver_report = recv_handle.join().expect("receiver thread");
        (sender_report, receiver_report)
    }

    fn run_pair_stream(
        variant: Variant,
        rate_mbps: f64,
        seconds: f64,
        payload_bytes: usize,
    ) -> (RunReport, RunReport) {
        let (control_port, data_port) = pick_ports(variant);
        let sender_identity = Identity::generate().unwrap();
        let receiver_identity = Identity::generate().unwrap();
        let sender_pin = sender_identity.fingerprint();
        let receiver_pin = receiver_identity.fingerprint();
        let recv_cfg = test_config(
            Role::Receiver,
            variant,
            control_port,
            data_port,
            rate_mbps,
            seconds,
            payload_bytes,
            4000,
        );
        let send_cfg = test_config(
            Role::Sender,
            variant,
            control_port,
            data_port,
            rate_mbps,
            seconds,
            payload_bytes,
            4000,
        );
        let recv_handle = thread::spawn(move || {
            run_peer(Role::Receiver, &recv_cfg, receiver_identity, sender_pin)
        });
        let sender_report = run_peer(Role::Sender, &send_cfg, sender_identity, receiver_pin);
        let receiver_report = recv_handle.join().expect("receiver thread");
        (sender_report, receiver_report)
    }

    fn assert_n0_accounting(sender: &RunReport, receiver: &RunReport) {
        assert_eq!(sender.role, Role::Sender);
        assert_eq!(receiver.role, Role::Receiver);
        assert_eq!(sender.variant, Variant::N0);
        assert_eq!(receiver.variant, Variant::N0);
        assert_eq!(sender.pacer, receiver.pacer);
        assert_eq!(sender.plan, receiver.plan);
        let payload = sender.payload_bytes as u64;
        let sent_packets = sender.planned_packets_sent.unwrap();
        let failed = sender.failed_sends.unwrap();
        let unsent = sender.unsent_packets.unwrap();
        assert_eq!(sent_packets + failed + unsent, sender.plan.planned_packets);
        assert_eq!(receiver.planned_packets_sent, Some(sent_packets));
        assert_eq!(receiver.failed_sends, Some(failed));
        assert_eq!(receiver.unsent_packets, Some(unsent));
        assert_eq!(sender.unsent_bytes, Some(unsent * payload));
        assert_eq!(receiver.unsent_bytes, Some(unsent * payload));
        assert_eq!(sender.failed_send_bytes, Some(failed * payload));
        assert_eq!(receiver.failed_send_bytes, Some(failed * payload));
        assert_eq!(
            sender.plan.planned_bytes,
            sender.bytes_sent
                + sender.failed_send_bytes.unwrap()
                + sender.unsent_bytes.unwrap()
        );
        assert_eq!(sender.bytes_sent, sent_packets * payload);
        assert_eq!(receiver.bytes_sent, 0);
        let unique = sender.unique_packets.unwrap();
        assert_eq!(receiver.unique_packets, Some(unique));
        let missing = sent_packets.saturating_sub(unique);
        assert_eq!(sender.loss_packets, Some(missing));
        assert_eq!(receiver.loss_packets, Some(missing));
        assert_eq!(sender.missing_packets, Some(missing));
        assert_eq!(receiver.missing_packets, Some(missing));
        assert_eq!(sender.missing_bytes, Some(missing * payload));
        assert_eq!(receiver.missing_bytes, Some(missing * payload));
        assert_eq!(sender.bytes_received, receiver.bytes_received);
        assert_eq!(sender.bytes_verified, receiver.bytes_verified);
        assert_eq!(receiver.bytes_received, unique * payload);
        assert_eq!(receiver.bytes_verified, unique * payload);
        assert_eq!(
            sender.bytes_sent,
            sender.bytes_verified + sender.missing_bytes.unwrap()
        );
        assert_eq!(sender.pacing_shortfall, receiver.pacing_shortfall);
        assert_eq!(
            sender.pacing_shortfall_reason,
            receiver.pacing_shortfall_reason
        );
        let planned_offered = bps(sender.plan.planned_bytes, sender.plan.planned_window_ns);
        let offered = sender.offered_payload_bps.unwrap();
        let expected_shortfall = (planned_offered - offered).max(0.0);
        for report in [sender, receiver] {
            approx(
                report.offered_shortfall_bps.unwrap(),
                expected_shortfall,
                1e-9,
            );
            approx(
                report.offered_shortfall_pct.unwrap(),
                expected_shortfall / planned_offered * 100.0,
                1e-9,
            );
            let span = report.receiver_delivery_span_ns.unwrap();
            let expected_sustained = receiver_sustained_bps(report.bytes_verified, span);
            approx(
                report.receiver_sustained_delivered_bps.unwrap(),
                expected_sustained,
                1e-9,
            );
            assert!(span <= report.receiver_transfer_ns.unwrap());
            assert_eq!(
                report.peak_one_second_payload_bps.is_some(),
                true,
                "exact one-second peak must be reported"
            );
            assert!(report.peak_one_second_payload_bps.unwrap() >= 0.0);
            let peak_ns = report.peak_window_ns.unwrap();
            assert!(peak_ns >= 1 && peak_ns <= ONE_SECOND_NS);
        }
        assert_eq!(sender.receiver_delivery_span_ns, receiver.receiver_delivery_span_ns);
        assert_eq!(sender.receiver_transfer_ns, receiver.receiver_transfer_ns);
        assert_eq!(sender.peak_window_ns, receiver.peak_window_ns);
        approx(
            sender.peak_one_second_payload_bps.unwrap(),
            receiver.peak_one_second_payload_bps.unwrap(),
            0.0,
        );
        if sender.pacer == Pacer::Hybrid {
            assert!(sender.pacing_late_packets.is_some());
            assert!(sender.pacing_max_lateness_ns.is_some());
            assert!(sender.pacing_resyncs.is_some());
            assert!(
                sender.pacing_resync_skipped_packets.unwrap() <= unsent,
                "resync skips are a subset of unsent packets"
            );
        } else {
            assert_eq!(sender.pacing_late_packets, None);
            assert_eq!(sender.pacing_resyncs, None);
        }
    }

    #[test]
    fn cli_defaults_are_safe_and_bounded() {
        let cli = Cli::try_parse_from([
            "wireless_capacity",
            "sender",
            "--local",
            "127.0.0.1",
            "--peer",
            "127.0.0.1",
            "--peer-pin",
            "-",
        ])
        .unwrap();
        let args = match cli.command {
            Command::Sender(args) => args,
            Command::Receiver(_) => panic!("expected sender"),
        };
        assert_eq!(args.variant, VariantArg::N0);
        assert_eq!(args.control_port, DEFAULT_CONTROL_PORT);
        assert_eq!(args.data_port, DEFAULT_DATA_PORT);
        assert_eq!(args.rate_mbps, DEFAULT_RATE_MBPS);
        assert_eq!(args.seconds, DEFAULT_SECONDS);
        assert_eq!(args.payload_bytes, DEFAULT_PAYLOAD_BYTES);
        assert_eq!(args.timeout_ms, DEFAULT_TIMEOUT_MS);
        assert_eq!(args.drain_ms, DEFAULT_DRAIN_MS);
        assert_eq!(args.pacer, PacerArg::Legacy);
        assert!(DEFAULT_RATE_MBPS <= 10.0);
        let default_cfg = build_config(Role::Sender, &args).unwrap();
        assert_eq!(default_cfg.pacer, Pacer::Legacy);
        // --pacer is opt-in; hybrid is parsed only when explicitly requested.
        let hybrid_cli = Cli::try_parse_from([
            "wireless_capacity",
            "receiver",
            "--local",
            "127.0.0.1",
            "--peer",
            "127.0.0.1",
            "--pacer",
            "hybrid",
            "--peer-pin",
            "-",
        ])
        .unwrap();
        let hybrid_args = match hybrid_cli.command {
            Command::Receiver(args) => args,
            Command::Sender(_) => panic!("expected receiver"),
        };
        assert_eq!(hybrid_args.pacer, PacerArg::Hybrid);
        assert_eq!(
            build_config(Role::Receiver, &hybrid_args).unwrap().pacer,
            Pacer::Hybrid
        );
        assert!(Cli::try_parse_from([
            "wireless_capacity",
            "sender",
            "--local",
            "127.0.0.1",
            "--peer",
            "127.0.0.1",
            "--pacer",
            "turbo",
            "--peer-pin",
            "-",
        ])
        .is_err());
        // Address flags are mandatory: no implicit peer, no wildcard defaults.
        assert!(Cli::try_parse_from(["wireless_capacity", "sender", "--peer-pin", "-"]).is_err());
        let wildcard = common_args("0.0.0.0", "127.0.0.1");
        assert!(build_config(Role::Sender, &wildcard).is_err());
    }

    #[test]
    fn endpoint_policy_accepts_only_private_same_subnet_or_loopback() {
        assert_eq!(
            validate_endpoint_pair(ip("127.0.0.1"), ip("127.0.0.1"), None).unwrap(),
            RouteClass::Loopback
        );
        assert_eq!(
            validate_endpoint_pair(ip("127.0.0.1"), ip("127.0.0.2"), None).unwrap(),
            RouteClass::Loopback
        );
        assert_eq!(
            validate_endpoint_pair(ip("::1"), ip("::1"), None).unwrap(),
            RouteClass::Loopback
        );
        assert_eq!(
            validate_endpoint_pair(ip("192.168.1.10"), ip("192.168.1.20"), Some(24)).unwrap(),
            RouteClass::PrivateSameSubnet
        );
        assert!(validate_endpoint_pair(ip("10.1.2.3"), ip("10.200.4.5"), Some(8)).is_ok());
        assert!(validate_endpoint_pair(ip("172.16.0.5"), ip("172.31.255.4"), Some(12)).is_ok());
        assert!(validate_endpoint_pair(ip("fd00::1"), ip("fd00::2"), Some(64)).is_ok());
        assert!(validate_endpoint_pair(ip("192.168.1.255"), ip("192.168.1.20"), Some(24)).is_err());

        let rejected = [
            ("0.0.0.0", "127.0.0.1", None),
            ("127.0.0.1", "0.0.0.0", None),
            ("127.0.0.1", "192.168.1.2", Some(24)),
            ("192.168.1.2", "127.0.0.1", Some(24)),
            ("192.168.1.2", "192.168.1.3", None),
            ("192.168.1.2", "192.168.2.3", Some(24)),
            ("8.8.8.8", "8.8.8.8", Some(32)),
            ("169.254.1.2", "169.254.1.3", Some(24)),
            ("100.64.0.1", "100.64.0.2", Some(24)),
            ("224.0.0.1", "224.0.0.2", Some(24)),
            ("255.255.255.255", "255.255.255.255", Some(32)),
            ("192.168.1.0", "192.168.1.5", Some(24)),
            ("192.168.1.5", "192.168.1.255", Some(24)),
            ("192.168.1.5", "192.168.1.6", Some(0)),
            ("192.168.1.5", "192.168.1.6", Some(33)),
            ("fe80::1", "fe80::2", Some(64)),
            ("ff02::1", "ff02::2", Some(64)),
            ("2001:db8::1", "2001:db8::2", Some(64)),
            ("fd00::1", "fd00::2", None),
            ("fd00::1", "fd01::2", Some(64)),
            ("192.168.1.2", "fd00::2", Some(24)),
            ("::1", "127.0.0.1", None),
            ("::1", "::2", None),
        ];
        for (local, peer, prefix_len) in rejected {
            assert!(
                validate_endpoint_pair(ip(local), ip(peer), prefix_len).is_err(),
                "should reject {local} {peer} {prefix_len:?}"
            );
        }
    }

    #[test]
    fn plan_is_matched_and_refuses_impossible_or_unbounded_requests() {
        assert!(compute_plan(0.1, 0.05, 1200).is_err());
        assert!(compute_plan(f64::NAN, 1.0, 1200).is_err());
        assert!(compute_plan(0.0, 1.0, 1200).is_err());
        assert!(compute_plan(20_000.0, 1.0, 1200).is_err());
        assert!(compute_plan(10.0, 0.01, 1200).is_err());
        assert!(compute_plan(10.0, 1.0, 32).is_err());
        assert!(compute_plan(10.0, 1.0, 70_000).is_err());
        assert!(compute_plan(10_000.0, 30.0, 64).is_err());

        let plan = compute_plan(10.0, 1.0, 1200).unwrap();
        assert_eq!(plan.planned_packets, 1041);
        assert_eq!(plan.planned_bytes, 1_249_200);
        assert_eq!(plan.interval_ns, 1_000_000_000 / 1041);
        assert_eq!(plan.planned_window_ns, plan.interval_ns * 1041);
        assert!(plan.planned_window_ns <= 1_000_000_000);
        let again = compute_plan(10.0, 1.0, 1200).unwrap();
        assert_eq!(plan, again);
        for variant in [Variant::N0, Variant::N1, Variant::N2] {
            let cfg = test_config(Role::Sender, variant, 47800, 47801, 10.0, 1.0, 1200, 20_000);
            assert_eq!(cfg.plan, plan);
            assert_eq!(cfg.payload_bytes, 1200);
        }
    }

    #[test]
    fn config_validation_refuses_bad_ports_timeouts_and_mismatch() {
        let mut args = common_args("127.0.0.1", "127.0.0.1");
        assert!(build_config(Role::Sender, &args).is_ok());
        args.control_port = 80;
        assert!(build_config(Role::Sender, &args).is_err());
        args.control_port = DEFAULT_CONTROL_PORT;
        args.data_port = args.control_port;
        assert!(build_config(Role::Sender, &args).is_err());
        args.data_port = DEFAULT_DATA_PORT;
        args.timeout_ms = 99;
        assert!(build_config(Role::Sender, &args).is_err());
        args.timeout_ms = 120_001;
        assert!(build_config(Role::Sender, &args).is_err());
        args.timeout_ms = DEFAULT_TIMEOUT_MS;
        args.drain_ms = 5_001;
        assert!(build_config(Role::Sender, &args).is_err());
        args.drain_ms = DEFAULT_DRAIN_MS;
        args.rate_mbps = f64::INFINITY;
        assert!(build_config(Role::Sender, &args).is_err());
        args.rate_mbps = DEFAULT_RATE_MBPS;
        args.peer = ip("10.0.0.1");
        assert!(build_config(Role::Sender, &args).is_err());
        args.peer = ip("127.0.0.1");
        args.prefix_len = Some(24);
        assert!(build_config(Role::Sender, &args).is_ok());
        args.pacer = PacerArg::Hybrid;
        assert_eq!(
            build_config(Role::Sender, &args).unwrap().pacer,
            Pacer::Hybrid
        );
    }

    fn approx(left: f64, right: f64, tolerance: f64) {
        let scale = left.abs().max(right.abs()).max(1.0);
        assert!(
            (left - right).abs() <= tolerance * scale,
            "expected {left} ~= {right} (tolerance {tolerance})"
        );
    }

    fn peak_window_packets_reference(arrivals_ns: &[u64], window_ns: u64) -> u64 {
        if arrivals_ns.is_empty() || window_ns == 0 {
            return 0;
        }
        let mut best = 0u64;
        for start in 0..arrivals_ns.len() {
            let limit = arrivals_ns[start].saturating_add(window_ns);
            let mut count = 0u64;
            for &arrival in &arrivals_ns[start..] {
                if arrival < limit {
                    count += 1;
                } else {
                    break;
                }
            }
            best = best.max(count);
        }
        best
    }

    #[test]
    fn pacing_assessment_reports_offered_shortfall_and_distinguishes_unsent() {
        let plan = compute_plan(400.0, 3.0, 1200).unwrap();
        assert_eq!(plan.planned_packets, 125_000);
        assert_eq!(plan.planned_bytes, 150_000_000);
        assert_eq!(plan.interval_ns, 24_000);
        assert_eq!(plan.planned_window_ns, 3_000_000_000);

        let complete = assess_pacing(&plan, 125_000, 150_000_000, 0, 0, 3_000_000_000);
        assert!(!complete.shortfall);
        assert_eq!(complete.reason, None);
        approx(complete.offered_shortfall_bps, 0.0, 1e-9);
        approx(complete.offered_shortfall_pct, 0.0, 1e-9);

        let unsent = assess_pacing(&plan, 120_000, 144_000_000, 0, 5_000, 3_000_000_000);
        assert!(unsent.shortfall);
        assert_eq!(
            unsent.reason.as_deref(),
            Some("unsent_packets;offered_below_plan")
        );
        approx(unsent.offered_shortfall_bps, 16_000_000.0, 1e-9);
        approx(unsent.offered_shortfall_pct, 4.0, 1e-9);

        let failed = assess_pacing(&plan, 124_999, 149_998_800, 1, 0, 3_000_000_000);
        assert!(failed.shortfall);
        assert_eq!(failed.reason.as_deref(), Some("send_failures"));
        approx(failed.offered_shortfall_bps, 3_200.0, 1e-9);

        let slow = assess_pacing(&plan, 125_000, 150_000_100, 0, 0, 3_060_000_000);
        assert!(slow.shortfall);
        assert_eq!(slow.reason.as_deref(), Some("offered_below_plan"));
        assert!(slow.offered_shortfall_bps > 0.0);
        assert!(slow.offered_shortfall_pct > 1.0);

        let complete_but_short = assess_pacing(&plan, 124_990, 149_988_000, 0, 10, 3_000_000_000);
        assert!(complete_but_short.shortfall);
        assert_eq!(
            complete_but_short.reason.as_deref(),
            Some("unsent_packets")
        );
    }

    #[test]
    fn hybrid_catch_up_cap_and_resync_stay_absolute_and_bounded() {
        assert_eq!(HYBRID_MAX_CATCH_UP_PACKETS, 32);
        assert!(HYBRID_SPIN_BUDGET_NS > 0 && HYBRID_SPIN_BUDGET_NS <= 1_000_000);
        assert!(!hybrid_is_catch_up(0, 24_000));
        assert!(!hybrid_is_catch_up(23_999, 24_000));
        assert!(hybrid_is_catch_up(24_000, 24_000));
        assert!(hybrid_is_catch_up(100_000, 24_000));
        assert!(!hybrid_is_catch_up(100, 0));
        assert!(!hybrid_catch_up_exceeded(31, 32));
        assert!(hybrid_catch_up_exceeded(32, 32));
        assert!(!hybrid_catch_up_exceeded(100, 0));

        assert_eq!(hybrid_resync_index(0, 24_000, 125_000), 1);
        assert_eq!(hybrid_resync_index(24_000, 24_000, 125_000), 2);
        assert_eq!(hybrid_resync_index(24_001, 24_000, 125_000), 2);
        assert_eq!(hybrid_resync_index(3_000_000_000, 24_000, 125_000), 125_000);
        assert_eq!(hybrid_resync_index(5, 0, 125_000), 125_000);

        // Absolute deadlines never accumulate drift: every slot is
        // index * interval regardless of where a resync lands.
        let index = 10u64;
        let interval = 24_000u64;
        let elapsed = index * interval + 100_000;
        let next = hybrid_resync_index(elapsed, interval, 125_000);
        assert!(next > index);
        assert!(next * interval > elapsed);
        assert!(next * interval <= elapsed + interval);
        assert_eq!(next * interval % interval, 0);
        let skipped = next - index;
        assert_eq!(skipped, 5);
        assert!(hybrid_is_catch_up(100_000, interval));
    }

    #[test]
    fn rolling_one_second_peak_is_exact_linear_and_bounded() {
        assert_eq!(RollingWindowPeak::new(0).push(10), 0);
        assert_eq!(RollingWindowPeak::new(ONE_SECOND_NS).best_packets(), 0);

        // Half-open [t, t + window): arrivals exactly one window apart are
        // not counted together.
        let mut boundary = RollingWindowPeak::new(ONE_SECOND_NS);
        for arrival in [0u64, 1_000_000_000, 2_000_000_000] {
            boundary.push(arrival);
        }
        assert_eq!(boundary.best_packets(), 1);
        let mut cluster = RollingWindowPeak::new(ONE_SECOND_NS);
        for arrival in [
            0u64,
            100,
            200,
            1_000_000_000,
            1_000_000_001,
            1_500_000_000,
        ] {
            cluster.push(arrival);
        }
        assert_eq!(cluster.best_packets(), 4);
        assert_eq!(cluster.retained_len(), 3);
        assert!(cluster.retained_len() < 6);

        let payload_bytes = 1200usize;
        let mut all_in_window = RollingWindowPeak::new(ONE_SECOND_NS);
        for index in 0..5u64 {
            all_in_window.push(index * 100_000_000);
        }
        assert_eq!(all_in_window.best_packets(), 5);
        approx(
            all_in_window.best_bps(payload_bytes),
            5.0 * payload_bytes as f64 * 8.0,
            1e-9,
        );

        // Deterministic mixed bursts/gaps compared against an independent
        // brute-force exact reference for two window sizes.
        let mut arrivals = Vec::new();
        let mut at = 0u64;
        let mut state = 0x1234_5678_9abc_def0u64;
        for index in 0..900u64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let gap = match index % 4 {
                0 => 0,
                1 => 1_000 + state % 20_000,
                2 => 50_000 + state % 250_000,
                _ => 3_000_000 + state % 4_000_000,
            };
            at = at.saturating_add(gap);
            arrivals.push(at);
        }
        for window_ns in [ONE_SECOND_NS, 250_000_000u64] {
            let expected_packets = peak_window_packets_reference(&arrivals, window_ns);
            let mut tracker = RollingWindowPeak::new(window_ns);
            let mut observed_best = 0u64;
            let mut observed_max_retained = 0usize;
            for &arrival in &arrivals {
                observed_best = tracker.push(arrival);
                observed_max_retained = observed_max_retained.max(tracker.retained_len());
            }
            assert_eq!(observed_best, expected_packets);
            assert_eq!(tracker.best_packets(), expected_packets);
            assert_eq!(
                tracker.retained_len(),
                arrivals
                    .iter()
                    .filter(|&&arrival| at - arrival < window_ns)
                    .count()
            );
            assert!(observed_max_retained < arrivals.len());
            approx(
                tracker.best_bps(payload_bytes),
                expected_packets as f64 * payload_bytes as f64 * 8.0 * 1e9
                    / window_ns as f64,
                1e-9,
            );
        }
    }

    #[test]
    fn receiver_sustained_rate_uses_independent_span() {
        approx(
            receiver_sustained_bps(120_000, 2_500_000_000),
            120_000.0 * 8.0 / 2.5,
            1e-9,
        );
        approx(receiver_sustained_bps(120_000, 1_000_000), 960_000_000.0, 1e-9);
        approx(receiver_sustained_bps(0, 1_000_000), 0.0, 1e-9);
        approx(receiver_sustained_bps(1200, 0), 0.0, 1e-9);
    }

    #[test]
    fn hybrid_wait_respects_deadline_route_and_spin_bound() {
        let healthy = RouteWatch::spawn(
            ip("127.0.0.1"),
            SocketAddr::new(ip("127.0.0.1"), 47_800),
            Duration::from_millis(5),
        );
        let target = Instant::now() + Duration::from_millis(3);
        let returned = wait_until_hybrid(target, &healthy).unwrap();
        assert!(returned >= target);
        assert!(!healthy.finish());

        // Coarse wait for a longer interval still returns at/after the
        // absolute deadline and is not an open-ended busy wait.
        let coarse_start = Instant::now();
        let coarse_target = coarse_start + Duration::from_millis(25);
        let returned = wait_until_hybrid(coarse_target, &RouteWatch::spawn(
            ip("127.0.0.1"),
            SocketAddr::new(ip("127.0.0.1"), 47_800),
            Duration::from_millis(50),
        ))
        .unwrap();
        assert!(returned >= coarse_target);
        assert!(duration_ns(returned.saturating_duration_since(coarse_start)) >= 25_000_000);
        assert!(duration_ns(returned.saturating_duration_since(coarse_start)) < 2_000_000_000);

        let allow = Arc::new(AtomicBool::new(false));
        let probe_allow = Arc::clone(&allow);
        let failed_watch = RouteWatch::spawn_with_probe(
            Duration::from_millis(5),
            move || probe_allow.load(Ordering::Acquire),
            || {},
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while !failed_watch.failed() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(failed_watch.failed());
        let failure =
            wait_until_hybrid(Instant::now() + Duration::from_secs(1), &failed_watch).unwrap_err();
        assert_eq!(failure.code, "route_changed");
        assert!(!failure.timed_out);
        assert!(failed_watch.finish());
    }

    #[test]
    fn pin_parser_requires_exact_hex() {
        let identity = Identity::generate().unwrap();
        let hex = identity.fingerprint_hex();
        assert_eq!(parse_pin_strict(&hex).unwrap(), identity.fingerprint());
        assert_eq!(
            parse_pin_strict(&format!("  {hex}\n")).unwrap(),
            identity.fingerprint()
        );
        assert!(parse_pin_strict("").is_err());
        assert!(parse_pin_strict("zzzz").is_err());
        assert!(parse_pin_strict(&hex[..63]).is_err());
        assert!(parse_pin_strict(&format!("{hex}00")).is_err());
        assert!(parse_pin_strict(&format!("g{hex}")).is_err());
    }

    #[test]
    fn route_probe_selects_loopback_and_refuses_wrong_explicit_local() {
        let peer = SocketAddr::new(ip("127.0.0.1"), 47800);
        assert_eq!(probe_route(peer).unwrap(), ip("127.0.0.1"));
        assert!(require_route(ip("127.0.0.1"), peer, "wrong_route").is_ok());
        let failure = require_route(ip("127.0.0.2"), peer, "wrong_route").unwrap_err();
        assert_eq!(failure.code, "wrong_route");
        assert!(!failure.timed_out);

        // Full peer preflight refuses before binding any socket.
        let (control_port, data_port) = pick_ports(Variant::N0);
        let mut cfg = test_config(
            Role::Sender,
            Variant::N0,
            control_port,
            data_port,
            1.0,
            0.25,
            512,
            1000,
        );
        cfg.local = ip("127.0.0.2");
        let identity = Identity::generate().unwrap();
        let report = run_peer(Role::Sender, &cfg, identity, [0u8; 32]);
        assert_eq!(report.status, "failed");
        assert_eq!(report.reason_code, "wrong_route");
        assert_eq!(report.bytes_sent, 0);
        assert_eq!(report.bytes_received, 0);
        assert!(!report.peer_authorized);
    }

    #[test]
    fn periodic_route_watch_detects_change_and_healthy_watch_stays_quiet() {
        let healthy = RouteWatch::spawn(
            ip("127.0.0.1"),
            SocketAddr::new(ip("127.0.0.1"), 47800),
            Duration::from_millis(5),
        );
        thread::sleep(Duration::from_millis(20));
        assert!(!healthy.finish());

        let allow = Arc::new(AtomicBool::new(true));
        let abort_fired = Arc::new(AtomicBool::new(false));
        let probe_allow = Arc::clone(&allow);
        let abort_flag = Arc::clone(&abort_fired);
        let watch = RouteWatch::spawn_with_probe(
            Duration::from_millis(5),
            move || probe_allow.load(Ordering::Acquire),
            move || abort_flag.store(true, Ordering::Release),
        );
        thread::sleep(Duration::from_millis(20));
        allow.store(false, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !watch.failed() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(watch.failed(), "route watcher did not observe change");
        assert!(abort_fired.load(Ordering::Acquire));
        assert!(watch.finish());
    }

    #[test]
    fn frame_and_payload_roundtrips_and_malformed_rejection() {
        let mut bytes = encode_frame(FrameKind::Config, &[1, 2, 3]);
        bytes.extend_from_slice(&encode_frame(FrameKind::Start, &[]));
        let mut cursor = Cursor::new(bytes);
        let deadline = Instant::now() + Duration::from_secs(1);
        let first = read_frame_until(&mut cursor, deadline, None).unwrap();
        assert_eq!(first.kind, FrameKind::Config);
        assert_eq!(first.payload, vec![1, 2, 3]);
        let second = read_frame_until(&mut cursor, deadline, None).unwrap();
        assert_eq!(second.kind, FrameKind::Start);
        assert!(second.payload.is_empty());

        let mut bad_magic = encode_frame(FrameKind::Start, &[]);
        bad_magic[0] = b'X';
        let failure = read_frame_until(&mut Cursor::new(bad_magic), deadline, None).unwrap_err();
        assert_eq!(failure.code, "protocol_error");

        let mut bad_version = encode_frame(FrameKind::Start, &[]);
        bad_version[4] = 9;
        assert_eq!(
            read_frame_until(&mut Cursor::new(bad_version), deadline, None)
                .unwrap_err()
                .code,
            "protocol_error"
        );

        let mut oversized = encode_frame(FrameKind::Start, &[]);
        oversized[6..8].copy_from_slice(&((MAX_FRAME_PAYLOAD as u16) + 1).to_le_bytes());
        assert_eq!(
            read_frame_until(&mut Cursor::new(oversized), deadline, None)
                .unwrap_err()
                .code,
            "protocol_error"
        );

        let mut truncated = encode_frame(FrameKind::Ready, &[]);
        truncated.pop();
        assert_eq!(
            read_frame_until(&mut Cursor::new(truncated), deadline, None)
                .unwrap_err()
                .code,
            "protocol_error"
        );

        let cfg = test_config(
            Role::Sender,
            Variant::N2,
            47800,
            47801,
            10.0,
            1.0,
            1200,
            20_000,
        );
        let config = ConfigPayload::from_cfg(&cfg);
        let decoded = ConfigPayload::decode(&config.encode()).unwrap();
        assert_eq!(decoded, config);
        assert!(decoded.mismatch_field(&config).is_none());
        let mut other_cfg = cfg.clone();
        other_cfg.plan.planned_packets += 1;
        let other = ConfigPayload::from_cfg(&other_cfg);
        assert_eq!(decoded.mismatch_field(&other), Some("planned_packets"));
        let mut pacer_cfg = cfg.clone();
        pacer_cfg.pacer = Pacer::Hybrid;
        assert_eq!(
            decoded.mismatch_field(&ConfigPayload::from_cfg(&pacer_cfg)),
            Some("pacer")
        );
        let mut bad_pacer = config.encode();
        bad_pacer[45] = 2;
        assert_eq!(
            ConfigPayload::decode(&bad_pacer).unwrap_err().code,
            "protocol_error"
        );
        assert_eq!(Pacer::from_wire(Pacer::Legacy.wire()), Some(Pacer::Legacy));
        assert_eq!(Pacer::from_wire(Pacer::Hybrid.wire()), Some(Pacer::Hybrid));
        assert_eq!(Pacer::from_wire(2), None);
        assert!(ConfigPayload::decode(&[0u8; 4]).is_err());

        let done = DonePayload {
            sent_packets: 7,
            sent_bytes: 8400,
            actual_window_ns: 123,
            failed_sends: 1,
            pacing_shortfall: 1,
            unsent_packets: 2,
        };
        assert_eq!(DonePayload::decode(&done.encode()).unwrap(), done);

        let final_payload = FinalPayload {
            bytes_received: 1,
            bytes_verified: 2,
            received_packets: 3,
            duplicates: 4,
            reorder_events: 5,
            malformed: 6,
            foreign: 7,
            loss_packets: 8,
            receiver_transfer_ns: 9,
            sender_window_ns: 10,
            peak_window_bps_bits: 11.5f64.to_bits(),
            status: 0,
            peak_window_ns: 1_000_000_000,
            peak_one_second_bps_bits: 12.25f64.to_bits(),
            receiver_delivery_span_ns: 13,
        };
        assert_eq!(
            FinalPayload::decode(&final_payload.encode()).unwrap(),
            final_payload
        );

        let error = ErrorPayload {
            code: ERR_DATA_VERIFY,
            detail: 42,
        };
        assert_eq!(ErrorPayload::decode(&error.encode()).unwrap(), error);
        assert!(ErrorPayload::decode(&[0u8; 3]).is_err());
    }

    struct StalledReader;

    impl Read for StalledReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::WouldBlock, "stalled"))
        }
    }

    #[test]
    fn frame_read_timeout_is_bounded_and_typed() {
        let deadline = Instant::now() + Duration::from_millis(30);
        let failure = read_frame_until(&mut StalledReader, deadline, None).unwrap_err();
        assert_eq!(failure.code, "timeout");
        assert!(failure.timed_out);
        assert!(Instant::now() >= deadline);
    }

    #[test]
    fn json_report_has_counts_timeouts_and_no_identifiers() {
        let cfg = test_config(
            Role::Sender,
            Variant::N2,
            47800,
            47801,
            10.0,
            1.0,
            1200,
            20_000,
        );
        let mut report = RunReport::new(Role::Sender, &cfg);
        report.status = "ok";
        report.reason_code = "ok";
        report.peer_authorized = true;
        report.data_authenticated = true;
        report.bytes_sent = 1_249_200;
        report.bytes_received = 1_249_200;
        report.bytes_verified = 1_249_200;
        report.setup_ns = 1000;
        report.transfer_ns = 2_000_000;
        report.offered_payload_bps = Some(1.0);
        report.delivered_goodput_bps = Some(1.0);
        report.peak_one_second_payload_bps = Some(88.0);
        report.receiver_delivery_span_ns = Some(2_000_000);
        report.receiver_sustained_delivered_bps = Some(99.0);
        report.unsent_packets = Some(2);
        report.unsent_bytes = Some(2400);
        report.missing_packets = Some(1);
        report.missing_bytes = Some(1200);
        report.failed_send_bytes = Some(0);
        report.offered_shortfall_bps = Some(1000.5);
        report.offered_shortfall_pct = Some(0.25);
        report.pacing_shortfall_reason = Some("unsent_packets".to_string());
        report.pacing_late_packets = Some(3);
        report.pacing_max_lateness_ns = Some(4000);
        report.pacing_resyncs = Some(1);
        report.pacing_resync_skipped_packets = Some(2);
        let json = report.to_json();
        assert!(json.ends_with('\n'));
        assert_eq!(json.matches('\n').count(), 1);
        for required in [
            "\"bytes_sent\":1249200",
            "\"bytes_received\":1249200",
            "\"bytes_verified\":1249200",
            "\"planned_bytes\":1249200",
            "\"timeouts\":{",
            "\"io_timeout_ms\":20000",
            "\"drain_ms\":50",
            "\"timed_out\":false",
            "\"setup_ns\":1000",
            "\"transfer_ns\":2000000",
            "\"peer_authorized\":true",
            "\"data_authenticated\":true",
            "\"peak_one_second_payload_bps\":88.000",
            "\"receiver_delivery_span_ns\":2000000",
            "\"receiver_sustained_delivered_bps\":99.000",
            "\"unsent_packets\":2",
            "\"unsent_bytes\":2400",
            "\"missing_packets\":1",
            "\"missing_bytes\":1200",
            "\"failed_send_bytes\":0",
            "\"offered_shortfall_bps\":1000.500",
            "\"offered_shortfall_pct\":0.250000",
            "\"pacing_shortfall_reason\":\"unsent_packets\"",
            "\"pacing_late_packets\":3",
            "\"pacing_max_lateness_ns\":4000",
            "\"pacing_resyncs\":1",
            "\"pacing_resync_skipped_packets\":2",
            "\"pacer\":\"legacy\"",
        ] {
            assert!(json.contains(required), "missing {required} in {json}");
        }
        for old_key in [
            "schema_version",
            "kind",
            "diagnostic",
            "role",
            "variant",
            "status",
            "reason_code",
            "timed_out",
            "route_class",
            "peer_authorized",
            "data_authenticated",
            "payload_bytes",
            "target_rate_mbps",
            "planned_packets",
            "planned_bytes",
            "interval_ns",
            "planned_window_ns",
            "planned_offered_payload_bps",
            "bytes_sent",
            "bytes_received",
            "bytes_verified",
            "setup_ns",
            "transfer_ns",
            "sender_window_ns",
            "receiver_transfer_ns",
            "offered_payload_bps",
            "delivered_goodput_bps",
            "sent_packets",
            "failed_sends",
            "pacing_shortfall",
            "unique_packets",
            "loss_packets",
            "duplicate_datagrams",
            "reorder_events",
            "malformed_datagrams",
            "foreign_datagrams",
            "peak_window_payload_bps",
            "peak_window_ns",
            "timeouts",
        ] {
            assert!(
                json.contains(&format!("\"{old_key}\":")),
                "missing legacy field {old_key} in {json}"
            );
        }
        for forbidden in [
            "127.0.0.1",
            "47800",
            "47801",
            "::",
            "run_id",
            "trial_id",
            "hostname",
            "peer_pin",
            "spki",
            "seed",
            "pid",
            "pin_sha",
        ] {
            assert!(
                !json.contains(forbidden),
                "identifier {forbidden} leaked in {json}"
            );
        }
        let hex_pin = Identity::generate().unwrap().fingerprint_hex();
        assert!(!json.contains(&hex_pin));
    }

    #[test]
    fn n0_loopback_two_peer_smoke() {
        let (sender, receiver) = run_pair_n0(1.0, 0.25, 512);
        assert_eq!(sender.status, "ok", "sender detail: {:?}", sender.detail);
        assert_eq!(
            receiver.status, "ok",
            "receiver detail: {:?}",
            receiver.detail
        );
        assert!(sender.peer_authorized && receiver.peer_authorized);
        assert!(!sender.data_authenticated && !receiver.data_authenticated);
        assert_eq!(sender.pacer, Pacer::Legacy);
        assert_eq!(receiver.pacer, Pacer::Legacy);
        assert_eq!(sender.plan.planned_packets, compute_plan(1.0, 0.25, 512).unwrap().planned_packets);
        assert!(sender.bytes_sent > 0);
        assert_eq!(sender.bytes_received, receiver.bytes_received);
        assert_eq!(sender.bytes_verified, receiver.bytes_verified);
        assert_eq!(receiver.bytes_received, receiver.bytes_verified);
        assert_eq!(sender.loss_packets, Some(0));
        assert_eq!(receiver.loss_packets, Some(0));
        assert_eq!(sender.planned_packets_sent, receiver.planned_packets_sent);
        assert_eq!(sender.duplicate_datagrams, Some(0));
        assert!(sender.offered_payload_bps.unwrap() > 0.0);
        assert!(sender.delivered_goodput_bps.unwrap() > 0.0);
        assert!(receiver.sender_window_ns.unwrap() > 0);
        assert!(sender.setup_ns > 0 && receiver.setup_ns > 0);
        assert!(sender.transfer_ns > 0 && receiver.transfer_ns > 0);
        // Sub-second legacy best-window peak is divided by the shorter planned
        // window, while the exact 1-second peak is divided by 1 s.
        assert!(receiver.peak_window_ns.unwrap() < ONE_SECOND_NS);
        assert!(receiver.peak_one_second_payload_bps.unwrap() > 0.0);
        assert!(
            receiver.peak_one_second_payload_bps.unwrap()
                <= receiver.peak_window_payload_bps.unwrap() + 1.0
        );
        assert!(receiver.receiver_delivery_span_ns.unwrap() > 0);
        assert!(receiver.receiver_sustained_delivered_bps.unwrap() > 0.0);
        assert_n0_accounting(&sender, &receiver);
        let json = sender.to_json();
        assert!(json.contains("\"pacer\":\"legacy\""));
        assert!(json.contains("\"receiver_sustained_delivered_bps\":"));
        assert!(json.contains("\"peak_one_second_payload_bps\":"));
        assert!(!json.contains("127.0.0.1"));
    }

    #[test]
    fn n0_hybrid_400_mbps_1200_byte_loopback_is_accounted_and_consistent() {
        let (sender, receiver) = run_pair_n0_with_pacers(
            Pacer::Hybrid,
            Pacer::Hybrid,
            400.0,
            3.0,
            1200,
        );
        assert_eq!(sender.status, "ok", "sender detail: {:?}", sender.detail);
        assert_eq!(
            receiver.status, "ok",
            "receiver detail: {:?}",
            receiver.detail
        );
        assert_eq!(sender.pacer, Pacer::Hybrid);
        assert_eq!(receiver.pacer, Pacer::Hybrid);
        assert_eq!(sender.plan.planned_packets, 125_000);
        assert_eq!(sender.plan.interval_ns, 24_000);
        assert_eq!(sender.plan.planned_window_ns, 3_000_000_000);
        assert!(sender.peer_authorized && receiver.peer_authorized);
        assert!(!sender.data_authenticated && !receiver.data_authenticated);
        assert!(sender.pacing_late_packets.is_some());
        assert!(sender.pacing_resyncs.is_some());
        assert!(sender.pacing_resync_skipped_packets.unwrap() <= sender.unsent_packets.unwrap());
        // The exact 1-second peak is receiver-timed and independent of the
        // legacy min(1 s, planned window) peak.
        assert!(receiver.peak_one_second_payload_bps.unwrap() > 0.0);
        assert!(receiver.receiver_sustained_delivered_bps.unwrap() > 0.0);
        assert!(receiver.receiver_delivery_span_ns.unwrap() > 0);
        assert_n0_accounting(&sender, &receiver);
        let receiver_json = receiver.to_json();
        assert!(receiver_json.contains("\"pacer\":\"hybrid\""));
        assert!(receiver_json.contains("\"unsent_packets\":"));
        assert!(receiver_json.contains("\"missing_packets\":"));
        assert!(receiver_json.contains("\"peak_one_second_payload_bps\":"));
        assert!(!receiver_json.contains("127.0.0.1"));
    }

    #[test]
    fn pacer_mismatch_is_refused_before_load() {
        let (sender, receiver) = run_pair_n0_with_pacers(Pacer::Hybrid, Pacer::Legacy, 1.0, 0.25, 512);
        assert_eq!(sender.status, "failed");
        assert_eq!(
            sender.reason_code, "config_mismatch",
            "detail: {:?}",
            sender.detail
        );
        assert_eq!(receiver.status, "failed");
        assert_eq!(
            receiver.reason_code, "config_mismatch",
            "detail: {:?}",
            receiver.detail
        );
        assert!(receiver
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("pacer")));
        assert!(sender.peer_authorized && receiver.peer_authorized);
        assert_eq!(sender.bytes_sent, 0);
        assert_eq!(sender.bytes_received, 0);
        assert_eq!(receiver.bytes_sent, 0);
        assert_eq!(receiver.bytes_received, 0);
        assert_eq!(receiver.bytes_verified, 0);
        assert_eq!(sender.pacer, Pacer::Hybrid);
        assert_eq!(receiver.pacer, Pacer::Legacy);
    }

    #[test]
    fn n1_raw_tcp_loopback_two_peer_smoke() {
        let (sender, receiver) = run_pair_stream(Variant::N1, 1.0, 0.25, 512);
        assert_eq!(sender.status, "ok", "sender detail: {:?}", sender.detail);
        assert_eq!(
            receiver.status, "ok",
            "receiver detail: {:?}",
            receiver.detail
        );
        assert!(sender.peer_authorized && receiver.peer_authorized);
        assert!(!sender.data_authenticated && !receiver.data_authenticated);
        let planned = sender.plan.planned_bytes;
        assert!(planned > 0);
        assert_eq!(sender.bytes_sent, planned);
        assert_eq!(sender.bytes_received, planned);
        assert_eq!(sender.bytes_verified, planned);
        assert_eq!(receiver.bytes_sent, 0);
        assert_eq!(receiver.bytes_received, planned);
        assert_eq!(receiver.bytes_verified, planned);
        assert!(sender.delivered_goodput_bps.unwrap() > 0.0);
        assert!(receiver.delivered_goodput_bps.unwrap() > 0.0);
        assert!(sender.setup_ns > 0 && receiver.setup_ns > 0);
    }

    #[test]
    fn n2_mutual_pinned_tls_loopback_two_peer_smoke() {
        let (sender, receiver) = run_pair_stream(Variant::N2, 1.0, 0.25, 512);
        assert_eq!(sender.status, "ok", "sender detail: {:?}", sender.detail);
        assert_eq!(
            receiver.status, "ok",
            "receiver detail: {:?}",
            receiver.detail
        );
        assert!(sender.peer_authorized && receiver.peer_authorized);
        assert!(sender.data_authenticated && receiver.data_authenticated);
        let planned = sender.plan.planned_bytes;
        assert_eq!(sender.bytes_sent, planned);
        assert_eq!(sender.bytes_verified, planned);
        assert_eq!(receiver.bytes_received, planned);
        assert_eq!(receiver.bytes_verified, planned);
        assert!(sender.delivered_goodput_bps.unwrap() > 0.0);
        let json = receiver.to_json();
        assert!(json.contains("\"data_authenticated\":true"));
        assert!(!json.contains("127.0.0.1"));
    }

    #[test]
    fn wrong_pin_is_refused_before_any_load() {
        let (control_port, data_port) = pick_ports(Variant::N0);
        let sender_identity = Identity::generate().unwrap();
        let receiver_identity = Identity::generate().unwrap();
        let client_pin = sender_identity.fingerprint();
        let recv_cfg = test_config(
            Role::Receiver,
            Variant::N0,
            control_port,
            data_port,
            1.0,
            0.25,
            512,
            1500,
        );
        let send_cfg = test_config(
            Role::Sender,
            Variant::N0,
            control_port,
            data_port,
            1.0,
            0.25,
            512,
            1500,
        );
        let recv_handle = thread::spawn(move || {
            run_peer(Role::Receiver, &recv_cfg, receiver_identity, client_pin)
        });
        let sender = run_peer(Role::Sender, &send_cfg, sender_identity, [0u8; 32]);
        let receiver = recv_handle.join().unwrap();
        assert_eq!(sender.status, "failed");
        assert_eq!(
            sender.reason_code, "control_auth_failed",
            "detail: {:?}",
            sender.detail
        );
        assert!(!sender.peer_authorized);
        assert_eq!(sender.bytes_sent, 0);
        assert_eq!(receiver.status, "failed");
        assert_eq!(
            receiver.reason_code, "control_auth_failed",
            "detail: {:?}",
            receiver.detail
        );
        assert!(!receiver.peer_authorized);
        assert_eq!(receiver.bytes_received, 0);
        assert_eq!(sender.bytes_received, 0);
        assert_eq!(sender.bytes_verified, 0);
        assert!(!sender.to_json().contains("127.0.0.1"));
    }

    #[test]
    fn mismatched_config_is_refused_before_load() {
        let (control_port, data_port) = pick_ports(Variant::N1);
        let sender_identity = Identity::generate().unwrap();
        let receiver_identity = Identity::generate().unwrap();
        let sender_pin = sender_identity.fingerprint();
        let receiver_pin = receiver_identity.fingerprint();
        let recv_cfg = test_config(
            Role::Receiver,
            Variant::N1,
            control_port,
            data_port,
            2.0,
            0.25,
            512,
            1500,
        );
        let send_cfg = test_config(
            Role::Sender,
            Variant::N1,
            control_port,
            data_port,
            1.0,
            0.25,
            512,
            1500,
        );
        let recv_handle = thread::spawn(move || {
            run_peer(Role::Receiver, &recv_cfg, receiver_identity, sender_pin)
        });
        let sender = run_peer(Role::Sender, &send_cfg, sender_identity, receiver_pin);
        let receiver = recv_handle.join().unwrap();
        assert_eq!(sender.status, "failed");
        assert_eq!(
            sender.reason_code, "config_mismatch",
            "detail: {:?}",
            sender.detail
        );
        assert_eq!(receiver.status, "failed");
        assert_eq!(
            receiver.reason_code, "config_mismatch",
            "detail: {:?}",
            receiver.detail
        );
        assert!(sender.peer_authorized && receiver.peer_authorized);
        assert_eq!(sender.bytes_sent, 0);
        assert_eq!(sender.bytes_received, 0);
        assert_eq!(receiver.bytes_sent, 0);
        assert_eq!(receiver.bytes_received, 0);
        assert_eq!(receiver.bytes_verified, 0);
    }

    #[test]
    fn receiver_times_out_without_peer_and_reports_timeout() {
        let (control_port, data_port) = pick_ports(Variant::N0);
        let cfg = test_config(
            Role::Receiver,
            Variant::N0,
            control_port,
            data_port,
            1.0,
            0.25,
            512,
            150,
        );
        let identity = Identity::generate().unwrap();
        let report = run_peer(Role::Receiver, &cfg, identity, [7u8; 32]);
        assert_eq!(report.status, "failed");
        assert_eq!(report.reason_code, "timeout");
        assert!(report.timed_out);
        assert_eq!(report.bytes_sent, 0);
        assert_eq!(report.bytes_received, 0);
        assert_eq!(report.bytes_verified, 0);
        let json = report.to_json();
        assert!(json.contains("\"timed_out\":true"));
        assert!(json.contains("\"reason_code\":\"timeout\""));
        assert!(!json.contains("127.0.0.1"));
    }
}
