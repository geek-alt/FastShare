use std::cell::RefCell;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ftx_core::{
    receive_files_with_journal_policy, receive_files_with_policy, send_files,
    send_files_with_journal, FaultPlan, Journal, Measure, MeasureConfig, MeasureMeta, ReceiveConfig,
    SendConfig, TransferOutcome, CHUNK_SIZE, TIMER_TICK_MAX_MS,
};
use ftx_discovery::{
    browse, browse_on, connect_first, first_service, Advertiser, DiscoveredService, Transport,
};
use ftx_pairing::{fingerprint_hex, Invitation, TrustStore};
use ftx_quic::{connect as quic_connect, QuicListener};
use ftx_transport::Identity;

use watch::NetworkWatch;

#[cfg(windows)]
mod tcp_info;

#[derive(Debug, Parser)]
#[command(name = "ftx", version, about = "FastShare FTX v1 Phase 1 CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Verify a dual-signed receipt against independently known device fingerprints.
    VerifyReceipt {
        file: PathBuf,
        #[arg(long)] sender: String,
        #[arg(long)] receiver: String,
    },
    /// Discover FastShare receivers on the local network.
    Discover {
        /// Browse duration in seconds.
        #[arg(long, default_value = "3")]
        timeout: u64,
        /// Emit only untrusted nearby TCP hints: FTX_NEARBY <64hex_fp> <ipv4> <port>.
        #[arg(long)]
        nearby: bool,
        /// Scope --nearby browsing to this local RFC1918 IPv4 interface (strict numeric; requires --nearby).
        #[arg(long, value_name = "IP")]
        bind: Option<IpAddr>,
    },
    /// List local interface addresses for --bind selection.
    Interfaces,
    /// Generate or print the local TLS identity fingerprint.
    Identity {
        /// Identity directory.
        #[arg(long, default_value = ".ftx-identity")]
        identity: PathBuf,
    },
    /// Pair two devices with a short-lived invitation and SAS.
    Pair {
        #[command(subcommand)]
        action: PairAction,
    },
    /// Inspect or edit the paired-peer trust store.
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },
    /// Print or apply scoped Windows firewall rules for a listener port.
    Firewall {
        /// Listener port.
        #[arg(long)]
        port: u16,
        /// Include the UDP/QUIC rule.
        #[arg(long)]
        quic: bool,
        /// Program path the rule is scoped to (defaults to this executable).
        #[arg(long)]
        program: Option<PathBuf>,
        /// Add the rules (requires an elevated terminal).
        #[arg(long)]
        apply: bool,
        /// Delete the rules instead of adding them.
        #[arg(long)]
        remove: bool,
    },
    /// Send one or more files to a listening receiver.
    ///
    /// TLS 1.3 with a trusted peer pin is implicit for non-loopback targets,
    /// discovery (--to), VPN (--vpn-only or non-loopback --bind), and explicit
    /// --peer. Legacy plain TCP is allowed only for explicit loopback sends
    /// with no pin, discovery, or VPN.
    Send {
        /// Receiver address, for example 127.0.0.1:9000. Non-loopback targets require TLS and a trusted pin.
        #[arg(long)]
        connect: Option<String>,
        /// Discover a receiver by instance name or label (always TLS; pin comes from --peer or the trust store).
        #[arg(long)]
        to: Option<String>,
        /// Bind the outbound connection to this local address (non-loopback enables TLS and requires a pin).
        #[arg(long)]
        bind: Option<IpAddr>,
        /// Require the OS-selected local source IP for the numeric peer to equal this IP (implies TLS and --peer; rejects --vpn-only, --quic, and --bind mismatch).
        #[arg(long, value_name = "IP")]
        require_local_ip: Option<IpAddr>,
        /// Restrict this pinned TLS TCP send to a different RFC1918 host in the same private IPv4 subnet (8..30); requires --require-local-ip, matching --bind, and explicit --tls/--peer.
        #[arg(long, value_name = "PREFIX")]
        offline_prefix: Option<u8>,
        /// Use rolling ACKs and OS-managed TCP buffers for the guarded Direct sender.
        #[arg(long, requires = "offline_prefix")]
        direct_stream: bool,
        /// With --direct-stream, send exactly two selected regular files as consecutive
        /// transfers on one pinned TLS stream (Windows; no resume, retry, or folder).
        #[arg(long, requires = "direct_stream")]
        direct_reuse: bool,
        /// Bind to the first detected VPN interface address (enables TLS and requires a pin).
        #[arg(long)]
        vpn_only: bool,
        /// Discovery timeout and per-candidate connect timeout in seconds.
        #[arg(long, default_value = "5")]
        timeout: u64,
        /// Resume the latest send transfer from the journal.
        #[arg(long)]
        resume: bool,
        /// Retry the transfer after a connection/network failure.
        #[arg(long, default_value = "0")]
        retry: u32,
        /// Abort the attempt when a local interface changes, so --retry can resume.
        #[arg(long)]
        watch_network: bool,
        /// Force TLS 1.3 with mutual authentication (implicit for secure-default sends; requires --peer).
        #[arg(long)]
        tls: bool,
        /// Use QUIC v1 with mutual authentication (requires --peer).
        #[arg(long)]
        quic: bool,
        /// Identity directory.
        #[arg(long, default_value = ".ftx-identity")]
        identity: PathBuf,
        /// Expected peer SPKI SHA-256 fingerprint (64 hex chars); enables TLS and is required for non-loopback, discovery, VPN, and QUIC sends.
        #[arg(long)]
        peer: Option<String>,
        /// Optional SQLite journal path.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Trust store used when --peer is omitted.
        #[arg(long, default_value = ".ftx-trust.sqlite")]
        trust: PathBuf,
        /// Write opt-in stage measurement JSON Lines to this path.
        #[arg(long)]
        measure: Option<PathBuf>,
        /// Variant label recorded in measurement events.
        #[arg(long, default_value = "baseline")]
        measure_variant: String,
        /// Run ID recorded in measurement events (default: generated).
        #[arg(long)]
        measure_run_id: Option<String>,
        /// Workload ID recorded in measurement events.
        #[arg(long, default_value = "cli")]
        measure_workload: String,
        /// Route label recorded in measurement events (default: derived).
        #[arg(long)]
        measure_route: Option<String>,
        /// Route evidence recorded in measurement events (default: derived).
        #[arg(long)]
        measure_route_evidence: Option<String>,
        /// Recursively stream one named folder, without staging an archive.
        #[arg(long)]
        folder: bool,
        /// Regular files, or one directory with --folder.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Listen for one sender and write files into an output directory.
    ///
    /// TLS 1.3 with a trusted peer pin is implicit for non-loopback --listen,
    /// --advertise (discovery), VPN, and explicit --peer. Legacy plain TCP is
    /// allowed only for explicit loopback listeners with no pin, advertising,
    /// or VPN. Missing or invalid required pins fail before binding or
    /// advertising.
    Receive {
        /// Listen address. Use port 0 to let the OS choose. Non-loopback addresses require TLS and --peer.
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        /// Destination directory.
        #[arg(long)]
        out: PathBuf,
        /// Collision policy: rename or skip.
        #[arg(long, default_value = "rename")]
        collision: String,
        /// Require explicit stdin consent to the offered manifest on pinned TLS receives.
        #[arg(long)]
        confirm_offer: bool,
        /// Advertise this receiver over mDNS (always TLS; requires --peer before binding).
        #[arg(long)]
        advertise: bool,
        /// Require the selected local IP to equal this concrete listen IP (implies TLS and --peer; rejects wildcard listen, --vpn-only, and --quic).
        #[arg(long, value_name = "IP")]
        require_local_ip: Option<IpAddr>,
        /// Restrict this pinned TLS TCP receiver to different RFC1918 hosts in the same private IPv4 subnet (8..30); requires --require-local-ip, matching --listen, and explicit --tls/--peer; rejects --advertise.
        #[arg(long, value_name = "PREFIX")]
        offline_prefix: Option<u8>,
        /// Only accept the expected Wi-Fi Direct peer IP on a pinned, approval-gated offline link.
        #[arg(long, value_name = "IP", requires_all = ["offline_prefix", "confirm_offer"])]
        require_peer_ip: Option<IpAddr>,
        /// Bind the listener to the first detected VPN interface address (enables TLS and requires --peer).
        #[arg(long)]
        vpn_only: bool,
        /// mDNS instance name/label.
        #[arg(long)]
        name: Option<String>,
        /// Force TLS 1.3 with mutual authentication (implicit for secure-default receives; requires --peer).
        #[arg(long)]
        tls: bool,
        /// Use QUIC v1 with mutual authentication (requires --peer).
        #[arg(long)]
        quic: bool,
        /// Identity directory.
        #[arg(long, default_value = ".ftx-identity")]
        identity: PathBuf,
        /// Expected peer SPKI SHA-256 fingerprint (64 hex chars); enables TLS and is required for non-loopback, advertising, VPN, and QUIC receives.
        #[arg(long)]
        peer: Option<String>,
        /// Optional SQLite journal path.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Delete staging files that the journal does not reference before accepting.
        #[arg(long)]
        clean_staging: bool,
        /// Durable checkpoint interval in MiB (larger means fewer fsyncs).
        #[arg(long, default_value = "64")]
        checkpoint_mb: u64,
        /// Experimental independent flush timer in milliseconds (0 = off, default).
        /// Supported on TCP and TLS receivers only.
        #[arg(long, default_value = "0")]
        checkpoint_timer_ms: u64,
        /// Write opt-in stage measurement JSON Lines to this path.
        #[arg(long)]
        measure: Option<PathBuf>,
        /// Variant label recorded in measurement events.
        #[arg(long, default_value = "baseline")]
        measure_variant: String,
        /// Run ID recorded in measurement events (default: generated).
        #[arg(long)]
        measure_run_id: Option<String>,
        /// Workload ID recorded in measurement events.
        #[arg(long, default_value = "cli")]
        measure_workload: String,
        /// Route label recorded in measurement events (default: derived).
        #[arg(long)]
        measure_route: Option<String>,
        /// Route evidence recorded in measurement events (default: derived).
        #[arg(long)]
        measure_route_evidence: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum PairAction {
    /// Create a short-lived invitation and wait for one device.
    Invite {
        /// Address to listen on; port 0 chooses a port.
        #[arg(long, default_value = "0.0.0.0:0")]
        bind: String,
        /// Host advertised in the invitation (defaults to a LAN address).
        #[arg(long)]
        host: Option<String>,
        /// Display name advertised to the other device.
        #[arg(long)]
        name: Option<String>,
        /// Identity directory.
        #[arg(long, default_value = ".ftx-identity")]
        identity: PathBuf,
        /// Trust store to write the paired peer into.
        #[arg(long, default_value = ".ftx-trust.sqlite")]
        trust: PathBuf,
        /// Invitation lifetime in seconds.
        #[arg(long, default_value = "120")]
        timeout: u64,
        /// Accept the SAS without prompting (automation only).
        #[arg(long)]
        yes: bool,
    },
    /// Redeem an invitation URI and pair with the inviter.
    Join {
        /// The ftx://pair?... URI (the QR payload).
        uri: String,
        /// Identity directory.
        #[arg(long, default_value = ".ftx-identity")]
        identity: PathBuf,
        /// Trust store to write the paired peer into.
        #[arg(long, default_value = ".ftx-trust.sqlite")]
        trust: PathBuf,
        /// Accept the SAS without prompting (automation only).
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum TrustAction {
    /// List paired peers.
    List {
        #[arg(long, default_value = ".ftx-trust.sqlite")]
        trust: PathBuf,
    },
    /// Remove a paired peer.
    Remove {
        /// SPKI SHA-256 fingerprint (hex).
        fingerprint: String,
        #[arg(long, default_value = ".ftx-trust.sqlite")]
        trust: PathBuf,
    },
}

#[allow(dead_code)]
fn main() -> Result<()> {
    execute(Cli::parse())
}

fn execute(cli: Cli) -> Result<()> {
    match cli.command {
        Command::VerifyReceipt { file, sender, receiver } => {
            println!("{}",ftx_transport::receipt::verify(&file,parse_peer_pin(&sender)?,parse_peer_pin(&receiver)?)?);
            Ok(())
        }
        Command::Interfaces => {
            for interface in if_addrs::get_if_addrs().context("listing interfaces")? {
                let ip = match interface.addr {
                    if_addrs::IfAddr::V4(address) => IpAddr::V4(address.ip),
                    if_addrs::IfAddr::V6(address) => IpAddr::V6(address.ip),
                };
                let marker = if vpn::is_vpn_name(&interface.name) {
                    " [vpn]"
                } else {
                    ""
                };
                println!("{} {}{}", interface.name, ip, marker);
            }
            Ok(())
        }
        Command::Identity { identity } => {
            let identity = Identity::load_or_generate(&identity)
                .with_context(|| format!("loading identity {}", identity.display()))?;
            println!("{}", identity.fingerprint_hex());
            Ok(())
        }
        Command::Pair { action } => run_pair(action),
        Command::Trust { action } => run_trust(action),
        Command::Firewall {
            port,
            quic,
            program,
            apply,
            remove,
        } => {
            let program = match program {
                Some(path) => path,
                None => std::env::current_exe().context("resolving the current executable")?,
            };
            let program = program.display().to_string();
            let mut protocols = vec![("TCP", "tcp")];
            if quic {
                protocols.push(("UDP", "udp"));
            }
            let mut failed = false;
            for (label, protocol) in protocols {
                let name = format!("FastShare {label} {port}");
                if remove {
                    let args = vec![
                        "advfirewall".to_string(),
                        "firewall".to_string(),
                        "delete".to_string(),
                        "rule".to_string(),
                        format!("name={name}"),
                    ];
                    println!("netsh advfirewall firewall delete rule name=\"{name}\"");
                    failed |= !run_netsh(&args)?;
                    continue;
                }
                let args = vec![
                    "advfirewall".to_string(),
                    "firewall".to_string(),
                    "add".to_string(),
                    "rule".to_string(),
                    format!("name={name}"),
                    "dir=in".to_string(),
                    "action=allow".to_string(),
                    format!("protocol={protocol}"),
                    format!("localport={port}"),
                    "profile=private".to_string(),
                    format!("program={program}"),
                ];
                println!(
                    "netsh advfirewall firewall add rule name=\"{name}\" dir=in action=allow protocol={protocol} localport={port} profile=private program=\"{program}\""
                );
                if apply {
                    failed |= !run_netsh(&args)?;
                }
            }
            if !apply && !remove {
                println!(
                    "# Re-run with --apply in an elevated terminal to add these rules, or --remove to delete them."
                );
            }
            if failed {
                anyhow::bail!("one or more firewall rules failed; run from an elevated terminal");
            }
            Ok(())
        }
        Command::Discover {
            timeout,
            nearby,
            bind,
        } => {
            let timeout = Duration::from_secs(timeout);
            if nearby {
                let scoped = match bind {
                    Some(IpAddr::V4(address)) if local_ip::is_rfc1918_ipv4(address) => {
                        Some(address)
                    }
                    Some(other) => anyhow::bail!(
                        "discover --nearby --bind requires a concrete RFC1918 private IPv4 address, got {other}"
                    ),
                    None => None,
                };
                let services = browse_on(Transport::Tcp, timeout, scoped)
                    .context("browsing mDNS")?;
                for line in nearby_tcp_lines(&services) {
                    println!("{line}");
                    let _ = std::io::stdout().flush();
                }
                return Ok(());
            }
            if bind.is_some() {
                anyhow::bail!("discover --bind is only supported with --nearby");
            }
            for transport in [Transport::Tcp, Transport::Udp] {
                let services = browse(transport, timeout).context("browsing mDNS")?;
                for service in services {
                    let addresses = service
                        .addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!(
                        "{} {:?} port={} label={:?} addresses=[{}]",
                        service.instance, service.transport, service.port, service.label, addresses
                    );
                }
            }
            Ok(())
        }
        Command::Send {
            connect,
            to,
            bind,
            require_local_ip,
            offline_prefix,
            direct_stream,
            direct_reuse,
            vpn_only,
            timeout,
            resume,
            retry,
            watch_network,
            tls,
            quic,
            identity,
            peer,
            journal,
            trust,
            measure,
            measure_variant,
            measure_run_id,
            measure_workload,
            measure_route,
            measure_route_evidence,
            folder,
            files,
        } => {
            if direct_reuse {
                validate_direct_reuse_flags(direct_stream, offline_prefix, folder, resume, retry)?;
            }
            let (files, relative_names) = if folder {
                if files.len() != 1 { anyhow::bail!("--folder requires exactly one directory"); }
                let (paths, names) = ftx_core::scan_folder(&files[0])?;
                (paths, Some(names))
            } else {
                (files, None)
            };
            if let Some(prefix) = offline_prefix {
                let required = require_local_ip.ok_or_else(|| {
                    anyhow::anyhow!(
                        "--offline-prefix requires --require-local-ip <IPv4>"
                    )
                })?;
                local_ip::preflight_offline_send(
                    required,
                    prefix,
                    bind,
                    to.is_some(),
                    connect.is_some(),
                    vpn_only,
                    quic,
                    tls,
                    peer.is_some(),
                )?;
                let address = connect
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("--offline-prefix requires --connect"))?;
                let target: SocketAddr = address
                    .parse()
                    .with_context(|| format!("invalid address {address}"))?;
                local_ip::validate_offline_target(required, prefix, target)?;
            }
            if let Some(required) = require_local_ip {
                local_ip::preflight_send(required, bind, vpn_only, quic)?;
            }
            let direct_reuse_sizes = if direct_reuse {
                Some(validate_direct_reuse_files(&files)?)
            } else {
                None
            };
            let measure_args = MeasureArgs {
                path: measure,
                variant: measure_variant,
                run_id: measure_run_id,
                workload: measure_workload,
                route: measure_route,
                route_evidence: measure_route_evidence,
            };
            let mut last_error = None;
            for attempt in 0..=retry {
                let auto_resume = attempt > 0
                    && journal
                        .as_deref()
                        .map(|path| has_resumable_send(path, &files, relative_names.as_deref()))
                        .unwrap_or(false);
                let resume = resume || auto_resume;
                if attempt > 0 {
                    eprintln!(
                        "attempt {}/{}: {}",
                        attempt + 1,
                        retry + 1,
                        if resume {
                            "resuming from the journal"
                        } else {
                            "starting from the beginning"
                        }
                    );
                }
                let result: Result<()> = (|| {
                    let mut discovered_fingerprint: Option<[u8; 32]> = None;
                    let candidates: Vec<SocketAddr> = match (connect.as_deref(), to.as_deref()) {
                        (Some(address), None) => vec![address
                            .parse()
                            .with_context(|| format!("invalid address {address}"))?],
                        (None, Some(name)) => {
                            let transport = if quic { Transport::Udp } else { Transport::Tcp };
                            let service =
                                first_service(transport, Duration::from_secs(timeout), Some(name))
                                    .context("discovering receiver")?
                                    .ok_or_else(|| anyhow::anyhow!("no receiver named {name}"))?;
                            discovered_fingerprint = service.fingerprint;
                            let sockets = service.socket_addrs();
                            if sockets.is_empty() {
                                anyhow::bail!("receiver has no address");
                            }
                            println!(
                                "discovered {} at {} candidate(s)",
                                service.label.as_deref().unwrap_or(&service.instance),
                                sockets.len()
                            );
                            sockets
                        }
                        _ => anyhow::bail!("use exactly one of --connect or --to"),
                    };
                    if let Some(prefix) = offline_prefix {
                        let required = require_local_ip.expect("offline preflight");
                        for candidate in &candidates {
                            local_ip::validate_offline_target(required, prefix, *candidate)?;
                        }
                    }
                    let (candidates, bind_ip) = if vpn_only {
                        if bind.is_some() {
                            anyhow::bail!("use either --bind or --vpn-only, not both");
                        }
                        select_vpn_route(candidates)?
                    } else {
                        (candidates, bind)
                    };
                    if tls && quic {
                        anyhow::bail!("use either --tls or --quic, not both");
                    }
                    let candidates = if let Some(required) = require_local_ip {
                        local_ip::filter_route_matching(required, &candidates)?
                    } else {
                        candidates
                    };
                    // TLS is implicit unless this is an explicit loopback transfer
                    // with no pin, discovery, or VPN involved.
                    let secure = tls
                        || quic
                        || peer.is_some()
                        || to.is_some()
                        || vpn_only
                        || require_local_ip.is_some()
                        || bind_ip.is_some_and(|ip| !ip.is_loopback())
                        || candidates
                            .iter()
                            .any(|address| !address.ip().is_loopback());
                    let use_tls = secure && !quic;
                    if require_local_ip.is_some() && peer.is_none() && to.is_none() {
                        anyhow::bail!(
                            "--peer is required with --require-local-ip (authenticated pinning is mandatory)"
                        );
                    }
                    let peer_pin = resolve_peer_pin(
                        peer.as_deref(),
                        discovered_fingerprint,
                        secure,
                        &trust,
                        to.as_deref(),
                    )?;
                    let required_peer = if secure {
                        let pin = peer_pin.as_deref().ok_or_else(|| {
                            if require_local_ip.is_some() {
                                anyhow::anyhow!(
                                    "--peer is required with --require-local-ip (authenticated pinning is mandatory)"
                                )
                            } else {
                                anyhow::anyhow!(
                                    "--peer is required: TLS is enforced for non-loopback, discovery, VPN, and explicit-pin sends (legacy plain TCP is loopback-only)"
                                )
                            }
                        })?;
                        Some(parse_peer_pin(pin)?)
                    } else {
                        None
                    };
                    let outcome = if quic {
                        let identity = Identity::load_or_generate(&identity)
                            .with_context(|| format!("loading identity {}", identity.display()))?;
                        println!("identity fingerprint {}", identity.fingerprint_hex());
                        let peer_fingerprint = required_peer.ok_or_else(|| {
                            anyhow::anyhow!("--peer is required with --quic")
                        })?;
                        let local = match bind_ip {
                            Some(ip) => SocketAddr::new(ip, 0),
                            None if candidates[0].is_ipv4() => "0.0.0.0:0".parse().unwrap(),
                            None => "[::]:0".parse().unwrap(),
                        };
                        println!("QUIC local {local}, peer {}", candidates[0]);
                        let mut stream =
                            quic_connect(candidates[0], local, &identity, peer_fingerprint)
                                .context("QUIC connect")?;
                        emit_authenticated();
                        let watcher = watch_network.then(|| {
                            let connection = stream.connection_handle();
                            NetworkWatch::spawn(None, move || {
                                connection.close(0u32.into(), b"network-change");
                            })
                        });
                        let loopback = candidates[0].ip().is_loopback() && local.ip().is_loopback();
                        let default_route = if loopback {
                            "quic-loopback"
                        } else {
                            "quic-lan"
                        };
                        let handle = build_measure(
                            &measure_args,
                            "send",
                            default_route,
                            format!(
                                "local={local};peer={};transport=quic;loopback={loopback}",
                                candidates[0]
                            ),
                            0,
                            0,
                            journal.is_some(),
                        );
                        let outcome = send_outcome(
                            &mut stream,
                            &files,
                            relative_names.as_deref(),
                            resume,
                            journal.as_deref(),
                            handle.as_ref(),
                            false,
                        )?;
                        stream.finish().context("finishing QUIC stream")?;
                        report_watch(watcher);
                        outcome
                    } else {
                        let stream = if let Some(bind_ip) = bind_ip {
                            println!("binding outgoing connection to {bind_ip}");
                            connect_bound_any(&candidates, bind_ip)?
                        } else {
                            connect_first(&candidates, Duration::from_secs(timeout))?
                        };
                        register_socket(&stream)?;
                        let local_addr = stream.local_addr()?;
                        let peer_addr = stream.peer_addr()?;
                        println!("connected to {peer_addr}");
                        if let Some(required) = require_local_ip {
                            local_ip::verify_tcp_endpoint(required, local_addr, peer_addr)?;
                            local_ip::verify_route_to_peer(required, peer_addr)?;
                            if let Some(prefix) = offline_prefix {
                                local_ip::verify_offline_endpoint(
                                    required, prefix, local_addr, peer_addr,
                                )?;
                            }
                        }
                        stream.set_nodelay(true)?;
                        let profile = offline_prefix.is_some() && use_tls && measure_args.path.is_some();
                        let os_buffers = if profile {
                            match std::env::var("FASTSHARE_OS_BUFFERS").as_deref() {
                                Ok("0") => false,
                                Ok("1") => true,
                                _ => direct_stream,
                            }
                        } else { direct_stream };
                        if !os_buffers {
                            tune_socket(&stream);
                        }
                        let watcher = if let Some(required) = require_local_ip {
                            let handle = stream.try_clone().context("cloning the socket")?;
                            Some(local_ip::spawn_route_watch(required, peer_addr, move || {
                                let _ = handle.shutdown(Shutdown::Both);
                            }))
                        } else if watch_network {
                            let handle = stream.try_clone().context("cloning the socket")?;
                            Some(NetworkWatch::spawn(Some(local_addr.ip()), move || {
                                let _ = handle.shutdown(Shutdown::Both);
                            }))
                        } else {
                            None
                        };
                        #[cfg(windows)]
                        let monitor = measure_args.path.as_deref().filter(|_| profile)
                            .and_then(|path| tcp_info::Monitor::start(&stream, path));
                        let transfer: Result<TransferOutcome> = (|| {
                            let mut plain = Some(stream);
                            let mut signer = None;
                            let mut tls_stream = if use_tls {
                                let identity =
                                    Identity::load_or_generate(&identity).with_context(|| {
                                        format!("loading identity {}", identity.display())
                                    })?;
                                println!("identity fingerprint {}", identity.fingerprint_hex());
                                let peer_fingerprint = required_peer.expect("TLS peer pin");
                                let stream = plain.take().expect("plain stream");
                                let tls_stream =
                                    ftx_transport::receipt::connect(stream, &identity, peer_fingerprint)
                                        .context("TLS connect")?;
                                signer = Some(identity);
                                println!("key-exchange {}", tls_stream.exchange_label());
                                emit_authenticated();
                                Some(tls_stream)
                            } else {
                                None
                            };
                            let protocol = if use_tls { "tls" } else { "tcp" };
                            let loopback =
                                local_addr.ip().is_loopback() && peer_addr.ip().is_loopback();
                            let default_route = if loopback {
                                format!("{protocol}-loopback")
                            } else {
                                format!("{protocol}-lan")
                            };
                            let evidence = format!(
                                "local={local_addr};peer={peer_addr};transport={protocol};loopback={loopback}"
                            );
                            if let Some(tls_stream) = tls_stream.as_mut() {
                                let rolling_ack = direct_stream && !(profile && std::env::var("FTX_ROLLING_ACK").as_deref() == Ok("0"));
                                if direct_reuse {
                                    let sizes = direct_reuse_sizes.expect("direct reuse preflight");
                                    send_direct_reuse(
                                        tls_stream,
                                        signer.as_ref().expect("TLS signer"),
                                        &identity,
                                        &files,
                                        sizes,
                                        journal.as_deref(),
                                        &measure_args,
                                        &default_route,
                                        evidence,
                                        rolling_ack,
                                        print_flushed,
                                    )
                                } else {
                                    let handle = build_measure(
                                        &measure_args,
                                        "send",
                                        &default_route,
                                        evidence,
                                        0,
                                        0,
                                        journal.is_some(),
                                    );
                                    let result = send_outcome(
                                        tls_stream,
                                        &files,
                                        relative_names.as_deref(),
                                        resume,
                                        journal.as_deref(),
                                        handle.as_ref(),
                                        rolling_ack,
                                    )?;
                                    save_proof(tls_stream, signer.as_ref().unwrap(), &result, &identity);
                                    Ok(result)
                                }
                            } else {
                                let handle = build_measure(
                                    &measure_args,
                                    "send",
                                    &default_route,
                                    evidence,
                                    0,
                                    0,
                                    journal.is_some(),
                                );
                                send_outcome(
                                    plain.as_mut().expect("plain stream"),
                                    &files,
                                    relative_names.as_deref(),
                                    resume,
                                    journal.as_deref(),
                                    handle.as_ref(),
                                    false,
                                )
                            }
                        })();
                        #[cfg(windows)]
                        if let Some(monitor) = monitor { monitor.finish(); }
                        report_watch(watcher);
                        transfer?
                    };
                    println!("transfer {} complete", hex_id(&outcome.transfer_id));
                    for file in outcome.files {
                        if !file.skipped {
                            println!("file-sha256 {}", hex_id(&file.sha256));
                        }
                        let label = if file.skipped { "skipped" } else { "saved" };
                        println!(
                            "{} -> {} ({} bytes, {})",
                            file.path, file.committed_path, file.size, label
                        );
                    }
                    Ok(())
                })();
                match result {
                    Ok(()) => return Ok(()),
                    Err(error) => {
                        if attempt < retry {
                            eprintln!("attempt {} failed: {error:#}", attempt + 1);
                            std::thread::sleep(Duration::from_secs(1));
                        }
                        last_error = Some(error);
                    }
                }
            }
            Err(last_error.unwrap_or_else(|| anyhow::anyhow!("send failed")))
        }
        Command::Receive {
            listen,
            out,
            collision,
            confirm_offer,
            advertise,
            require_local_ip,
            offline_prefix,
            require_peer_ip,
            vpn_only,
            name,
            tls,
            quic,
            identity,
            peer: peer_pin,
            journal,
            clean_staging,
            checkpoint_mb,
            checkpoint_timer_ms,
            measure,
            measure_variant,
            measure_run_id,
            measure_workload,
            measure_route,
            measure_route_evidence,
        } => {
            let requested: SocketAddr = listen
                .parse()
                .with_context(|| format!("invalid listen address {listen}"))?;
            if let Some(prefix) = offline_prefix {
                let required = require_local_ip.ok_or_else(|| {
                    anyhow::anyhow!(
                        "--offline-prefix requires --require-local-ip <IPv4>"
                    )
                })?;
                local_ip::preflight_offline_receive(
                    required,
                    prefix,
                    requested,
                    vpn_only,
                    quic,
                    tls,
                    peer_pin.is_some(),
                    advertise,
                )?;
                if let Some(expected) = require_peer_ip {
                    local_ip::validate_offline_peer(required, prefix, expected)?;
                }
            }
            if let Some(required) = require_local_ip {
                local_ip::preflight_receive(required, requested, vpn_only, quic)?;
            }
            if tls && quic {
                anyhow::bail!("use either --tls or --quic, not both");
            }
            if quic && checkpoint_timer_ms > 0 {
                anyhow::bail!(
                    "--checkpoint-timer-ms is supported on TCP and TLS receivers only; QUIC reads are blocking"
                );
            }
            // TLS is implicit unless this is an explicit loopback receiver
            // with no pin, advertising, or VPN involved.
            let implicit_tls = tls
                || quic
                || peer_pin.is_some()
                || advertise
                || require_local_ip.is_some()
                || vpn_only
                || !requested.ip().is_loopback();
            let use_tls = implicit_tls && !quic;
            if confirm_offer && (!use_tls || peer_pin.is_none()) {
                anyhow::bail!(
                    "--confirm-offer requires pinned TLS (not plain TCP or QUIC) with --peer"
                );
            }
            let trusted = if confirm_offer && !quic && offline_prefix.is_none() {
                peer_pin.as_deref().filter(|v|v.contains(',')).map(|v|v.split(',').map(parse_peer_pin).collect::<Result<Vec<_>>>()).transpose()?
            } else {None};
            if trusted.as_ref().is_some_and(|pins|pins.len()>256) {anyhow::bail!("too many trusted devices");}
            let peer_fingerprint = if implicit_tls {
                let peer = peer_pin.as_deref().ok_or_else(|| {
                    if quic {
                        anyhow::anyhow!("--peer is required with --quic")
                    } else if tls {
                        anyhow::anyhow!("--peer is required with --tls")
                    } else if require_local_ip.is_some() {
                        anyhow::anyhow!(
                            "--peer is required with --require-local-ip (authenticated pinning is mandatory)"
                        )
                    } else {
                        anyhow::anyhow!(
                            "--peer is required: TLS is enforced for non-loopback listens, advertising, VPN, and pinned receivers (legacy plain TCP is loopback-only)"
                        )
                    }
                })?;
                Some(if let Some(pins)=&trusted { pins[0] } else {parse_peer_pin(peer)?})
            } else {
                None
            };
            let bind_address = if vpn_only {
                SocketAddr::new(first_vpn_address()?, requested.port())
            } else {
                requested
            };
            let measure_args = MeasureArgs {
                path: measure,
                variant: measure_variant,
                run_id: measure_run_id,
                workload: measure_workload,
                route: measure_route,
                route_evidence: measure_route_evidence,
            };
            if clean_staging {
                clean_staging_files(&out, journal.as_deref())?;
            }
            let policy = match collision.as_str() {
                "rename" => 3,
                "skip" => 1,
                other => anyhow::bail!("unknown collision policy: {other}"),
            };
            let checkpoint_bytes = checkpoint_mb.max(1) * 1024 * 1024;
            let fault_plan = if native_session() {None} else {FaultPlan::from_env()};
            let tick_timeout = if checkpoint_timer_ms > 0 {
                Some(Duration::from_millis(
                    checkpoint_timer_ms.min(TIMER_TICK_MAX_MS).max(1),
                ))
            } else {
                None
            };
            let local_identity = if implicit_tls {
                Some(
                    Identity::load_or_generate(&identity)
                        .with_context(|| format!("loading identity {}", identity.display()))?,
                )
            } else {
                None
            };
            let advertise_fingerprint = local_identity.as_ref().map(Identity::fingerprint_hex);
            let outcome = if quic {
                let identity = local_identity.clone().expect("QUIC identity");
                println!("identity fingerprint {}", identity.fingerprint_hex());
                let peer_fingerprint = peer_fingerprint.expect("QUIC receiver pin");
                let listener = QuicListener::bind(bind_address, &identity, peer_fingerprint)
                    .context("binding QUIC listener")?;
                let address = listener.local_addr()?;
                println!("listening on {address} (QUIC)");
                let _advertiser = if advertise {
                    if address.ip().is_loopback() {
                        eprintln!("warning: advertising a loopback receiver; use --listen 0.0.0.0:PORT for LAN discovery");
                    }
                    let name = name.unwrap_or_else(|| format!("FastShare-{}", std::process::id()));
                    let advertiser = Advertiser::start_with_fingerprint(
                        Transport::Udp,
                        address.port(),
                        &name,
                        Some(name.clone()),
                        advertise_fingerprint.as_deref(),
                    )
                    .context("advertising mDNS UDP service")?;
                    println!("advertising {}", advertiser.fullname());
                    Some(advertiser)
                } else {
                    None
                };
                let mut stream = listener.accept().context("accepting a QUIC sender")?;
                emit_authenticated();
                let loopback = address.ip().is_loopback();
                let default_route = if loopback {
                    "quic-loopback"
                } else {
                    "quic-lan"
                };
                let handle = build_measure(
                    &measure_args,
                    "receive",
                    default_route,
                    format!("local={address};transport=quic;loopback={loopback}"),
                    checkpoint_bytes,
                    0,
                    journal.is_some(),
                );
                let outcome = receive_outcome(
                    &mut stream,
                    &out,
                    policy,
                    checkpoint_bytes,
                    0,
                    fault_plan,
                    false,
                    journal.as_deref(),
                    handle.as_ref(),
                )?;
                stream.finish().context("finishing QUIC stream")?;
                outcome
            } else {
                let listener = TcpListener::bind(bind_address)
                    .with_context(|| format!("binding {bind_address}"))?;
                let address = listener.local_addr()?;
                println!("listening on {address}");
                let _advertiser = if advertise {
                    if address.ip().is_loopback() {
                        eprintln!("warning: advertising a loopback receiver; use --listen 0.0.0.0:PORT for LAN discovery");
                    }
                    let name = name.unwrap_or_else(|| format!("FastShare-{}", std::process::id()));
                    let advertiser = Advertiser::start_tcp_with_fingerprint_on(
                        address.port(),
                        &name,
                        Some(name.clone()),
                        advertise_fingerprint.as_deref(),
                        advertiser_bind_for(address.ip()),
                    )
                    .context("advertising mDNS service")?;
                    println!("advertising {}", advertiser.fullname());
                    Some(advertiser)
                } else {
                    None
                };
                let (stream, peer_addr) = match require_peer_ip {
                    Some(ip) => accept_direct_sender(&listener, SocketAddr::new(ip, address.port()))?,
                    None => accept_sender(&listener).context("accepting a sender")?,
                };
                verify_expected_sender(require_peer_ip, peer_addr.ip())?;
                register_socket(&stream)?;
                stream.set_nodelay(true)?;
                tune_socket(&stream);
                println!("accepted {peer_addr}");
                if let Some(required) = require_local_ip {
                    let local_addr = stream.local_addr()?;
                    local_ip::verify_tcp_endpoint(required, local_addr, peer_addr)?;
                    local_ip::verify_route_to_peer(required, peer_addr)?;
                    if let Some(prefix) = offline_prefix {
                        local_ip::verify_offline_endpoint(
                            required, prefix, local_addr, peer_addr,
                        )?;
                    }
                }
                let watcher = if let Some(required) = require_local_ip {
                    let handle = stream.try_clone().context("cloning the socket")?;
                    Some(local_ip::spawn_route_watch(required, peer_addr, move || {
                        let _ = handle.shutdown(Shutdown::Both);
                    }))
                } else {
                    None
                };
                let transfer: Result<TransferOutcome> = (|| {
                    let mut plain = Some(stream);
                    let mut tls_stream = if use_tls {
                        let identity = local_identity.clone().expect("TLS identity");
                        println!("identity fingerprint {}", identity.fingerprint_hex());
                        let peer_fingerprint = peer_fingerprint.expect("TLS receiver pin");
                        let stream = plain.take().expect("plain stream");
                        let (tls_stream, actual) =
                            ftx_transport::receipt::accept(stream, &identity, trusted.clone().unwrap_or_else(||vec![peer_fingerprint]))
                                .context("TLS accept")?;
                        if trusted.is_some() { println!("FTX_TRUSTED {}",hex::encode(actual)); }
                        println!("key-exchange {}", tls_stream.exchange_label());
                        emit_authenticated();
                        Some(tls_stream)
                    } else {
                        None
                    };
                    if let Some(timeout) = tick_timeout {
                        if let Some(tls_stream) = tls_stream.as_ref() {
                            tls_stream
                                .set_read_timeout(Some(timeout))
                                .context("setting TLS read timeout for checkpoint timer")?;
                        } else if let Some(plain_stream) = plain.as_ref() {
                            plain_stream
                                .set_read_timeout(Some(timeout))
                                .context("setting TCP read timeout for checkpoint timer")?;
                        }
                    }
                    let protocol = if use_tls { "tls" } else { "tcp" };
                    let loopback = address.ip().is_loopback() && peer_addr.ip().is_loopback();
                    let default_route = if loopback {
                        format!("{protocol}-loopback")
                    } else {
                        format!("{protocol}-lan")
                    };
                    let handle = build_measure(
                        &measure_args,
                        "receive",
                        &default_route,
                        format!(
                            "local={address};peer={peer_addr};transport={protocol};loopback={loopback}"
                        ),
                        checkpoint_bytes,
                        checkpoint_timer_ms,
                        journal.is_some(),
                    );
                    if let Some(tls_stream) = tls_stream.as_mut() {
                        let result = receive_outcome(
                            tls_stream,
                            &out,
                            policy,
                            checkpoint_bytes,
                            checkpoint_timer_ms,
                            fault_plan,
                            confirm_offer,
                            journal.as_deref(),
                            handle.as_ref(),
                        )?;
                        save_proof(tls_stream,local_identity.as_ref().unwrap(),&result,&identity);
                        Ok(result)
                    } else {
                        receive_outcome(
                            plain.as_mut().expect("plain stream"),
                            &out,
                            policy,
                            checkpoint_bytes,
                            checkpoint_timer_ms,
                            fault_plan,
                            false,
                            journal.as_deref(),
                            handle.as_ref(),
                        )
                    }
                })();
                report_watch(watcher);
                transfer?
            };
            println!("transfer {} complete", hex_id(&outcome.transfer_id));
            for file in outcome.files {
                if !file.skipped {
                    println!("file-sha256 {}", hex_id(&file.sha256));
                }
                let label = if file.skipped { "skipped" } else { "saved" };
                println!(
                    "{} -> {} ({} bytes, {})",
                    file.path, file.committed_path, file.size, label
                );
            }
            Ok(())
        }
    }
}

fn hex_id(id: &[u8]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// CLI measurement options shared by send and receive.
struct MeasureArgs {
    path: Option<PathBuf>,
    variant: String,
    run_id: Option<String>,
    workload: String,
    route: Option<String>,
    route_evidence: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn build_measure(
    args: &MeasureArgs,
    direction: &str,
    default_route: &str,
    evidence: String,
    checkpoint_bytes: u64,
    checkpoint_timer_ms: u64,
    journal: bool,
) -> Option<(PathBuf, Arc<Measure>)> {
    let path = args.path.clone()?;
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let meta = MeasureMeta {
        run_id: args
            .run_id
            .clone()
            .unwrap_or_else(|| format!("cli-{}-{millis}", std::process::id())),
        variant: args.variant.clone(),
        direction: direction.to_string(),
        route: args
            .route
            .clone()
            .unwrap_or_else(|| default_route.to_string()),
        route_evidence: args.route_evidence.clone().unwrap_or(evidence),
        workload_id: args.workload.clone(),
        seed: None,
    };
    let config = MeasureConfig {
        chunk_size: CHUNK_SIZE,
        checkpoint_bytes,
        checkpoint_timer_ms,
        ack_window_chunks: 16,
        writer_queue_chunks: 4,
        compression: true,
        journal,
    };
    Some((path, Arc::new(Measure::new(meta, config))))
}

fn finish_measure(
    handle: Option<&(PathBuf, Arc<Measure>)>,
    result: &Result<TransferOutcome>,
) -> Result<()> {
    let Some((path, measure)) = handle else {
        return Ok(());
    };
    let (outcome, reason) = match result {
        Ok(_) => ("ok", None),
        Err(error) => ("error", Some(format!("{error:#}"))),
    };
    let summary = measure.finish(outcome, reason.as_deref());
    measure
        .write_jsonl(path)
        .with_context(|| format!("writing measurement {}", path.display()))?;
    println!(
        "measurement {} -> {} (variant={}, elapsed={:.3} ms, dominant exposed wait: {})",
        summary.meta.direction,
        path.display(),
        summary.meta.variant,
        summary.counters.total_ns as f64 / 1_000_000.0,
        summary
            .analysis
            .dominant_exposed_wait
            .as_deref()
            .unwrap_or("inseparable")
    );
    println!("  {}", summary.analysis.statement);
    Ok(())
}

/// Opt-in stdout progress controlled only by `FASTSHARE_PROGRESS=1`.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(200);

fn progress_enabled() -> bool {
    native_session() || matches!(std::env::var("FASTSHARE_PROGRESS").as_deref(), Ok("1"))
}

fn print_flushed(line: &str) {
    println!("{line}");
    let _ = std::io::stdout().flush();
}

/// Throttles progress updates and always prints the first, complete, and latest
/// values. Lines are flushed immediately.
struct ProgressPrinter {
    tag: &'static str,
    emit_waiting: bool,
    waiting_emitted: bool,
    last_emit: Option<Instant>,
    last: Option<(u64, u64)>,
    shown: Option<(u64, u64)>,
}

impl ProgressPrinter {
    fn new(tag: &'static str, emit_waiting: bool) -> Self {
        Self {
            tag,
            emit_waiting,
            waiting_emitted: false,
            last_emit: None,
            last: None,
            shown: None,
        }
    }

    fn on_update(&mut self, done: u64, total: u64) {
        self.last = Some((done, total));
        if self.shown != Some((done, total)) {
            let now = Instant::now();
            let due = self
                .last_emit
                .map(|last| now.saturating_duration_since(last) >= PROGRESS_INTERVAL)
                .unwrap_or(true);
            // Always surface completion immediately, even inside the throttle window.
            if due || done == total {
                self.print(done, total, now);
            }
        }
        if self.emit_waiting && done == total && !self.waiting_emitted {
            self.waiting_emitted = true;
            print_flushed("FTX_WAITING");
        }
    }

    fn print(&mut self, done: u64, total: u64, now: Instant) {
        println!("{} {done} {total}", self.tag);
        let _ = std::io::stdout().flush();
        self.last_emit = Some(now);
        self.shown = Some((done, total));
    }

    fn finish(&mut self) {
        if let Some((done, total)) = self.last {
            if self.shown != Some((done, total)) {
                let now = Instant::now();
                self.print(done, total, now);
            }
        }
    }
}

/// Emit the one-time authentication marker only for opt-in progress runs.
fn emit_authenticated() {
    if progress_enabled() {
        print_flushed("FTX_AUTHENTICATED");
    }
}

/// Run a transfer with the core progress observer only when the CLI env flag is
/// enabled. With the flag unset the transfer path is completely unchanged.
fn with_cli_progress<T>(f: impl FnOnce() -> T) -> T {
    if !progress_enabled() {
        return f();
    }
    let printer = Rc::new(RefCell::new(ProgressPrinter::new("FTX_PROGRESS", false)));
    let update = Rc::clone(&printer);
    let result = ftx_core::with_progress(
        move |done, total| {
            update.borrow_mut().on_update(done, total);
        },
        f,
    );
    printer.borrow_mut().finish();
    result
}

/// Run sender preparation with the core hashing observer only when the CLI env
/// flag is enabled.
fn with_cli_preparation<T>(f: impl FnOnce() -> T) -> T {
    if !progress_enabled() {
        return f();
    }
    let printer = Rc::new(RefCell::new(ProgressPrinter::new("FTX_PREPARING", true)));
    let update = Rc::clone(&printer);
    let result = ftx_core::with_preparation(
        move |done, total| {
            update.borrow_mut().on_update(done, total);
        },
        f,
    );
    printer.borrow_mut().finish();
    result
}

/// Exact stdin decision: only "accept" terminated by a newline consents.
fn offer_decision_accepts(line: &str) -> bool {
    line == "accept\n" || line == "accept\r\n"
}

// Some Android group owners omit the client DHCP address. Send only a fixed
// readiness hint to the selected owner, never a filename, pin or credential.
// The hint is not authentication: TCP still requires exact endpoints, pinned
// mutual TLS and an explicit offer decision.
fn accept_direct_sender(listener: &TcpListener, owner: SocketAddr) -> Result<(TcpStream, SocketAddr)> {
    let local = listener.local_addr()?.ip();
    local_ip::verify_route_to_peer(local, owner)?;
    let udp = std::net::UdpSocket::bind(SocketAddr::new(local, 0))?;
    udp.set_nonblocking(true)?;
    std::thread::scope(|scope| {
        let (stop, done) = std::sync::mpsc::channel::<()>();
        scope.spawn(move || {
            for delay in [0, 300, 600] {
                if !matches!(
                    done.recv_timeout(Duration::from_millis(delay)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) || local_ip::verify_route_to_peer(local, owner).is_err() {
                    break;
                }
                // Best effort: Android may already know the client address.
                let _ = udp.send_to(b"FTX-DIRECT-READY/1", owner);
            }
        });
        let accepted = accept_sender(listener).context("accepting the Wi-Fi Direct sender");
        drop(stop);
        accepted
    })
}

fn verify_expected_sender(expected: Option<IpAddr>, actual: IpAddr) -> Result<()> {
    if expected.is_some_and(|ip| ip != actual) {
        anyhow::bail!("Incoming connection did not match the selected Wi-Fi Direct peer");
    }
    Ok(())
}

fn confirm_offer_on_stdin(first_name: &str, count: u64, total: u64) -> bool {
    if native_session() {
        return native_confirm(&format!("FTX_OFFER {count} {total} {}",hex::encode(first_name.as_bytes())));
    }
    print_flushed(&format!(
        "FTX_OFFER {count} {total} {}",
        hex::encode(first_name.as_bytes())
    ));
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(_) => offer_decision_accepts(&line),
        Err(_) => false,
    }
}

fn with_cli_offer_consent<T>(enabled: bool, f: impl FnOnce() -> T) -> T {
    if !enabled {
        return f();
    }
    ftx_core::with_offer_consent(confirm_offer_on_stdin, f)
}

/// TCP advertisers bound to a concrete RFC1918 IPv4 scope mDNS to that
/// interface and publish only that address. Wildcard, loopback, IPv6, and
/// non-private binds keep the legacy all-interface/addr_auto behaviour.
fn advertiser_bind_for(bound: IpAddr) -> Option<Ipv4Addr> {
    match bound {
        IpAddr::V4(address) if local_ip::is_rfc1918_ipv4(address) => Some(address),
        _ => None,
    }
}

/// Untrusted nearby hints from validated TCP mDNS advertisements: require both
/// a valid fingerprint TXT record and a private IPv4 address. Never used for
/// authentication; callers must still pin/confirm the device.
fn nearby_tcp_lines(services: &[DiscoveredService]) -> Vec<String> {
    let mut lines = Vec::new();
    for service in services {
        if service.transport != Transport::Tcp || service.port == 0 {
            continue;
        }
        let Some(fingerprint) = service.fingerprint else {
            continue;
        };
        let mut addresses: Vec<Ipv4Addr> = service
            .addresses
            .iter()
            .filter_map(|address| match address {
                IpAddr::V4(address) if address.is_private() => Some(*address),
                _ => None,
            })
            .collect();
        addresses.sort_unstable();
        let Some(address) = addresses.first() else {
            continue;
        };
        lines.push(format!(
            "FTX_NEARBY {} {} {}",
            hex::encode(fingerprint),
            address,
            service.port
        ));
    }
    lines.sort();
    lines
}

fn save_proof(stream:&mut ftx_transport::TlsStream,id:&Identity,out:&TransferOutcome,dir:&Path) {
    match ftx_transport::receipt::finish(stream,id,out,dir) {
        Ok(Some(path)) => println!("FTX_RECEIPT {}",path.file_name().unwrap().to_string_lossy()),
        Err(err) => eprintln!("Verified files, signed receipt unavailable: {err}"),
        _ => {}
    }
}

const DIRECT_REUSE_MAX_BYTES: u64 = 100_000_000_000;

fn validate_direct_reuse_flags(
    direct_stream: bool,
    offline_prefix: Option<u8>,
    folder: bool,
    resume: bool,
    retry: u32,
) -> Result<()> {
    if !direct_stream {
        anyhow::bail!("--direct-reuse requires --direct-stream");
    }
    if offline_prefix.is_none() {
        anyhow::bail!("--direct-reuse requires --offline-prefix");
    }
    if folder {
        anyhow::bail!("--direct-reuse cannot be used with --folder");
    }
    if resume {
        anyhow::bail!("--direct-reuse cannot be used with --resume");
    }
    if retry != 0 {
        anyhow::bail!("--direct-reuse cannot be used with --retry");
    }
    Ok(())
}

#[cfg(unix)]
fn same_file_identity(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file_identity(_: &std::fs::Metadata, _: &std::fs::Metadata) -> bool {
    false
}

fn validate_direct_reuse_files(files: &[PathBuf]) -> Result<[u64; 2]> {
    if files.len() != 2 {
        anyhow::bail!(
            "--direct-reuse requires exactly two selected regular file arguments (got {})",
            files.len()
        );
    }
    let mut sizes = [0u64; 2];
    let mut selected: Vec<(PathBuf, std::fs::Metadata)> = Vec::with_capacity(2);
    for (index, file) in files.iter().enumerate() {
        let metadata = std::fs::symlink_metadata(file)
            .with_context(|| format!("inspecting selected file {}", file.display()))?;
        #[cfg(windows)]
        let reparse = {
            use std::os::windows::fs::MetadataExt;
            metadata.file_attributes() & 0x400 != 0
        };
        #[cfg(not(windows))]
        let reparse = false;
        if reparse || metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            anyhow::bail!(
                "--direct-reuse requires regular file arguments: {} is not a regular file",
                file.display()
            );
        }
        let size = metadata.len();
        if !(1..=DIRECT_REUSE_MAX_BYTES).contains(&size) {
            anyhow::bail!(
                "--direct-reuse file {} must be 1..=100000000000 bytes (got {size})",
                file.display()
            );
        }
        let resolved = std::fs::canonicalize(file)
            .with_context(|| format!("resolving selected file {}", file.display()))?;
        if selected
            .iter()
            .any(|(seen, meta)| seen == &resolved || same_file_identity(meta, &metadata))
        {
            anyhow::bail!(
                "--direct-reuse requires two distinct files: {} duplicates an earlier argument",
                file.display()
            );
        }
        selected.push((resolved, metadata));
        sizes[index] = size;
    }
    Ok(sizes)
}

fn validate_reuse_complete(
    outcome: &TransferOutcome,
    expected_size: u64,
    label: &str,
) -> Result<()> {
    if outcome.files.len() != 1 {
        anyhow::bail!(
            "{label} direct-reuse transfer returned {} file outcomes instead of 1",
            outcome.files.len()
        );
    }
    let file = &outcome.files[0];
    if file.skipped {
        anyhow::bail!("{label} direct-reuse transfer was skipped");
    }
    if file.size != expected_size || outcome.committed_bytes != expected_size {
        anyhow::bail!(
            "{label} direct-reuse transfer did not complete its {expected_size}-byte file (committed {} bytes, outcome size {})",
            outcome.committed_bytes,
            file.size
        );
    }
    Ok(())
}

fn finish_required_receipt(
    stream: &mut ftx_transport::TlsStream,
    id: &Identity,
    outcome: &TransferOutcome,
    dir: &Path,
    label: &str,
) -> Result<String> {
    let path = ftx_transport::receipt::finish(stream, id, outcome, dir)
        .with_context(|| format!("signing {label} receipt"))?
        .ok_or_else(|| anyhow::anyhow!("{label} signed receipt unavailable"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("{label} receipt filename is not valid UTF-8"))?;
    let Some(hash) = name.strip_suffix(".fsreceipt") else {
        anyhow::bail!("{label} receipt has an unexpected filename");
    };
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        anyhow::bail!("{label} receipt has an unexpected filename");
    }
    Ok(name.to_string())
}

#[allow(clippy::too_many_arguments)]
fn send_direct_reuse(
    tls_stream: &mut ftx_transport::TlsStream,
    signer: &Identity,
    receipt_dir: &Path,
    files: &[PathBuf],
    expected_sizes: [u64; 2],
    journal_path: Option<&Path>,
    measure_args: &MeasureArgs,
    default_route: &str,
    route_evidence: String,
    rolling_ack: bool,
    emit: impl Fn(&str),
) -> Result<TransferOutcome> {
    anyhow::ensure!(files.len() == 2, "--direct-reuse requires exactly two files");
    let first = send_outcome(
        tls_stream,
        &files[..1],
        None,
        false,
        journal_path,
        None,
        rolling_ack,
    )
    .context("sending first direct-reuse file")?;
    validate_reuse_complete(&first, expected_sizes[0], "first")?;
    let first_receipt =
        finish_required_receipt(tls_stream, signer, &first, receipt_dir, "first")?;
    emit(&format!("FTX_RECEIPT {first_receipt}"));
    emit(&format!("FTX_REUSED {first_receipt}"));
    tls_stream
        .set_read_timeout(None)
        .context("restoring socket read timeout after first receipt")?;
    tls_stream
        .set_write_timeout(None)
        .context("restoring socket write timeout after first receipt")?;
    let measure = build_measure(
        measure_args,
        "send",
        default_route,
        route_evidence,
        0,
        0,
        journal_path.is_some(),
    );
    let second = send_outcome(
        tls_stream,
        &files[1..],
        None,
        false,
        journal_path,
        measure.as_ref(),
        rolling_ack,
    )
    .context("sending second direct-reuse file")?;
    validate_reuse_complete(&second, expected_sizes[1], "second")?;
    let second_receipt =
        finish_required_receipt(tls_stream, signer, &second, receipt_dir, "second")?;
    emit(&format!("FTX_RECEIPT {second_receipt}"));
    Ok(second)
}

fn send_outcome<S: Read + Write>(
    stream: &mut S,
    files: &[PathBuf],
    relative_names: Option<&[String]>,
    resume: bool,
    journal_path: Option<&Path>,
    measure: Option<&(PathBuf, Arc<Measure>)>,
    rolling_ack: bool,
) -> Result<TransferOutcome> {
    let config = SendConfig {
        rolling_ack,
        relative_names: relative_names.map(|names| names.to_vec()),
        resume,
        measure: measure.map(|(_, handle)| Arc::clone(handle)),
        ..Default::default()
    };
    let result = with_cli_preparation(|| {
        with_cli_progress(|| {
            if let Some(path) = journal_path {
                let journal = Journal::open(path)
                    .with_context(|| format!("opening journal {}", path.display()))?;
                send_files_with_journal(stream, files, &config, &journal)
                    .context("sending files with journal")
            } else {
                send_files(stream, files, &config).context("sending files")
            }
        })
    });
    finish_measure(measure, &result)?;
    result
}

#[allow(clippy::too_many_arguments)]
fn receive_outcome<S: Read + Write>(
    stream: &mut S,
    destination: &Path,
    collision_policy: u8,
    checkpoint_bytes: u64,
    checkpoint_timer_ms: u64,
    fault_plan: Option<FaultPlan>,
    confirm_offer: bool,
    journal_path: Option<&Path>,
    measure: Option<&(PathBuf, Arc<Measure>)>,
) -> Result<TransferOutcome> {
    let config = ReceiveConfig {
        collision_policy,
        checkpoint_bytes,
        checkpoint_timer_ms,
        fault_plan,
        measure: measure.map(|(_, handle)| Arc::clone(handle)),
    };
    let result = with_cli_offer_consent(confirm_offer, || {
        with_cli_progress(|| {
            if let Some(path) = journal_path {
                let journal = Journal::open(path)
                    .with_context(|| format!("opening journal {}", path.display()))?;
                receive_files_with_journal_policy(stream, destination, &journal, &config)
                    .context("receiving files with journal")
            } else {
                receive_files_with_policy(stream, destination, &config)
                    .context("receiving files")
            }
        })
    });
    finish_measure(measure, &result)?;
    result
}

/// True when the journal holds an incomplete send transfer for exactly these files.
///
/// Retrying without such a record must not enable resume, because the core would
/// reject it with "no previous send transfer to resume".
fn has_resumable_send(journal_path: &Path, files: &[PathBuf], names: Option<&[String]>) -> bool {
    let Ok(journal) = Journal::open(journal_path) else {
        return false;
    };
    let Ok(Some(transfer)) = journal.latest_transfer("send") else {
        return false;
    };
    let Ok(stored) = journal.list_files(&transfer.transfer_id) else {
        return false;
    };
    if stored.len() != files.len() || stored.iter().all(|file| file.committed) {
        return false;
    }
    let stored: HashSet<&str> = stored
        .iter()
        .map(|file| file.relative_path.as_str())
        .collect();
    if let Some(names) = names {
        return names.iter().all(|name| stored.contains(name.as_str()));
    }
    files.iter().all(|path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .map(|name| stored.contains(name))
            .unwrap_or(false)
    })
}

/// Pick the first candidate whose OS route leaves through a VPN adapter, and
/// bind to the source address of that route.
fn select_vpn_route(candidates: Vec<SocketAddr>) -> Result<(Vec<SocketAddr>, Option<IpAddr>)> {
    let mut rejected = Vec::new();
    for candidate in candidates {
        match vpn::route_to(candidate.ip()) {
            Ok(route) if vpn::is_vpn_name(&route.interface) => {
                println!(
                    "route to {candidate} uses VPN interface {} ({})",
                    route.interface, route.source
                );
                return Ok((vec![candidate], Some(route.source)));
            }
            Ok(route) => rejected.push(format!("{} via {}", candidate, route.interface)),
            Err(error) => rejected.push(format!("{candidate} ({error})")),
        }
    }
    anyhow::bail!(
        "no candidate route uses a VPN interface ({}); use --bind to override",
        rejected.join(", ")
    )
}

/// Parse a required peer pin strictly: exactly 64 hexadecimal characters.
fn parse_peer_pin(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("invalid --peer pin: expected 64 hexadecimal characters");
    }
    ftx_transport::parse_fingerprint(value)
        .map_err(|error| anyhow::anyhow!("invalid --peer pin: {error}"))
}

fn resolve_peer_pin(
    explicit: Option<&str>,
    discovered: Option<[u8; 32]>,
    authenticated: bool,
    trust: &Path,
    label: Option<&str>,
) -> Result<Option<String>> {
    if let Some(value) = explicit {
        return Ok(Some(value.to_string()));
    }
    if !authenticated {
        return Ok(None);
    }
    let fingerprint = discovered.ok_or_else(|| {
        anyhow::anyhow!("the receiver did not publish a fingerprint; pass --peer")
    })?;
    let store = TrustStore::open(trust)
        .with_context(|| format!("opening trust store {}", trust.display()))?;
    if !store.contains(fingerprint)? {
        anyhow::bail!(
            "PAIRING_REQUIRED: {} is not paired; run `ftx pair join <uri>` or pass --peer",
            label.unwrap_or("the receiver")
        );
    }
    Ok(Some(fingerprint_hex(fingerprint)))
}

fn run_pair(action: PairAction) -> Result<()> {
    match action {
        PairAction::Invite {
            bind,
            host,
            name,
            identity,
            trust,
            timeout,
            yes,
        } => pair_invite(bind, host, name, identity, trust, timeout, yes),
        PairAction::Join {
            uri,
            identity,
            trust,
            yes,
        } => pair_join(uri, identity, trust, yes),
    }
}

fn pair_invite(
    bind: String,
    host: Option<String>,
    name: Option<String>,
    identity_dir: PathBuf,
    trust: PathBuf,
    timeout: u64,
    yes: bool,
) -> Result<()> {
    let identity = Identity::load_or_generate(&identity_dir)
        .with_context(|| format!("loading identity {}", identity_dir.display()))?;
    let local_fingerprint = identity.fingerprint();
    let requested: SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid bind address {bind}"))?;
    let listener = TcpListener::bind(requested).with_context(|| format!("binding {requested}"))?;
    let address = listener.local_addr()?;
    let advertised_host = host.unwrap_or_else(|| default_advertised_host(address.ip()));
    let name = name.unwrap_or_else(default_device_name);
    let invitation = Invitation::with_lifetime(
        advertised_host,
        address.port(),
        local_fingerprint,
        &name,
        timeout,
    );
    let uri = invitation.to_uri();
    println!("invitation: {uri}");
    if let Ok(code) = qrcode::QrCode::new(uri.as_bytes()) {
        let image = code.render::<qrcode::render::unicode::Dense1x2>().build();
        println!("{image}");
    }
    println!(
        "local fingerprint {}",
        ftx_pairing::fingerprint_hex(local_fingerprint)
    );
    println!("waiting up to {timeout}s for the other device...");

    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let (stream, peer) = loop {
        match listener.accept() {
            Ok(accepted) => break accepted,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    anyhow::bail!("pairing timed out");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error).context("accepting a pairing connection"),
        }
    };
    listener.set_nonblocking(false)?;
    println!("incoming pairing from {peer}");
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let (mut tls, peer_fingerprint) =
        ftx_transport::accept_pairing(stream, identity).context("pairing TLS accept")?;
    let outcome = ftx_pairing::inviter(
        &mut tls,
        &invitation,
        local_fingerprint,
        &name,
        peer_fingerprint,
        |sas| confirm_sas(sas, yes),
    )?;
    let store = TrustStore::open(&trust)
        .with_context(|| format!("opening trust store {}", trust.display()))?;
    store.insert(outcome.peer_fingerprint, &outcome.peer_name)?;
    println!(
        "paired with {} ({})",
        outcome.peer_name,
        ftx_pairing::fingerprint_hex(outcome.peer_fingerprint)
    );
    Ok(())
}

fn pair_join(uri: String, identity_dir: PathBuf, trust: PathBuf, yes: bool) -> Result<()> {
    let invitation = Invitation::parse(&uri)?;
    let identity = Identity::load_or_generate(&identity_dir)
        .with_context(|| format!("loading identity {}", identity_dir.display()))?;
    let local_fingerprint = identity.fingerprint();
    let addresses: Vec<SocketAddr> = (invitation.host.as_str(), invitation.port)
        .to_socket_addrs()
        .with_context(|| format!("resolving {}:{}", invitation.host, invitation.port))?
        .collect();
    let address = addresses
        .first()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("invitation host did not resolve"))?;
    println!(
        "joining {} at {address} (fingerprint {})",
        invitation.name,
        ftx_pairing::fingerprint_hex(invitation.fingerprint)
    );
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(10))
        .with_context(|| format!("connecting to {address}"))?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut tls = ftx_transport::connect(stream, identity, invitation.fingerprint)
        .context("pairing TLS connect")?;
    let name = default_device_name();
    let outcome = ftx_pairing::joiner(&mut tls, &invitation, local_fingerprint, &name, |sas| {
        confirm_sas(sas, yes)
    })?;
    let store = TrustStore::open(&trust)
        .with_context(|| format!("opening trust store {}", trust.display()))?;
    store.insert(outcome.peer_fingerprint, &outcome.peer_name)?;
    println!(
        "paired with {} ({})",
        outcome.peer_name,
        ftx_pairing::fingerprint_hex(outcome.peer_fingerprint)
    );
    Ok(())
}

fn confirm_sas(sas: &str, yes: bool) -> bool {
    println!("SAS: {sas}");
    if yes {
        println!("SAS auto-confirmed (--yes)");
        return true;
    }
    print!("Does the other device show the same SAS? [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn default_advertised_host(bind: IpAddr) -> String {
    if !bind.is_unspecified() {
        return bind.to_string();
    }
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return "127.0.0.1".into();
    };
    let mut fallback = None;
    for interface in interfaces {
        let if_addrs::IfAddr::V4(address) = interface.addr else {
            continue;
        };
        if address.ip.is_loopback() || address.ip.is_link_local() {
            continue;
        }
        if address.ip.is_private() {
            return address.ip.to_string();
        }
        fallback.get_or_insert(address.ip);
    }
    fallback
        .map(|address| address.to_string())
        .unwrap_or_else(|| "127.0.0.1".into())
}

fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "FastShare".into())
}

fn run_trust(action: TrustAction) -> Result<()> {
    match action {
        TrustAction::List { trust } => {
            let store = TrustStore::open(&trust)
                .with_context(|| format!("opening trust store {}", trust.display()))?;
            let peers = store.list()?;
            if peers.is_empty() {
                println!("no paired peers");
            }
            for peer in peers {
                println!(
                    "{}  {}  paired_at_ms={}",
                    ftx_pairing::fingerprint_hex(peer.fingerprint),
                    peer.name,
                    peer.paired_at
                );
            }
            Ok(())
        }
        TrustAction::Remove { fingerprint, trust } => {
            let fingerprint = ftx_transport::parse_fingerprint(&fingerprint)?;
            let store = TrustStore::open(&trust)
                .with_context(|| format!("opening trust store {}", trust.display()))?;
            if store.remove(fingerprint)? {
                println!("removed {}", ftx_pairing::fingerprint_hex(fingerprint));
            } else {
                println!("not found");
            }
            Ok(())
        }
    }
}

fn tune_socket(stream: &TcpStream) {
    let socket = socket2::SockRef::from(stream);
    let _ = socket.set_recv_buffer_size(8 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(8 * 1024 * 1024);
}

fn report_watch(watcher: Option<NetworkWatch>) {
    if watcher.map(NetworkWatch::finish).unwrap_or(false) {
        eprintln!("local interface changed during the transfer; the attempt was aborted");
    }
}

fn run_netsh(args: &[String]) -> Result<bool> {
    let output = std::process::Command::new("netsh")
        .args(args)
        .output()
        .context("running netsh")?;
    if output.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    eprintln!("netsh failed ({}): {detail}", output.status);
    Ok(false)
}

/// Remove `.ftx-part-*` files that no journal record still needs.
///
/// With a journal, staging paths recorded for uncommitted files are kept so
/// those transfers can resume. Without a journal, every staging file is orphaned.
fn clean_staging_files(destination: &Path, journal_path: Option<&Path>) -> Result<()> {
    if !destination.exists() {
        return Ok(());
    }
    let referenced: HashSet<PathBuf> = match journal_path {
        Some(path) => {
            let journal = Journal::open(path)
                .with_context(|| format!("opening journal {}", path.display()))?;
            journal
                .staging_paths()
                .context("listing journaled staging paths")?
                .into_iter()
                .map(PathBuf::from)
                .collect()
        }
        None => HashSet::new(),
    };
    let mut removed = 0usize;
    for entry in std::fs::read_dir(destination)
        .with_context(|| format!("reading {}", destination.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(".ftx-part-") {
            continue;
        }
        let path = entry.path();
        if referenced.contains(&path) {
            continue;
        }
        std::fs::remove_file(&path)
            .with_context(|| format!("removing stale staging file {}", path.display()))?;
        removed += 1;
    }
    if removed > 0 {
        println!(
            "removed {removed} stale staging file(s) from {}",
            destination.display()
        );
    }
    Ok(())
}

fn first_vpn_address() -> Result<IpAddr> {
    let mut fallback = None;
    for interface in if_addrs::get_if_addrs().context("listing interfaces")? {
        if !vpn::is_vpn_name(&interface.name) {
            continue;
        }
        let ip = match interface.addr {
            if_addrs::IfAddr::V4(address) => IpAddr::V4(address.ip),
            if_addrs::IfAddr::V6(address) => IpAddr::V6(address.ip),
        };
        if ip.is_loopback() {
            continue;
        }
        if ip.is_ipv4() {
            return Ok(ip);
        }
        fallback = Some(ip);
    }
    fallback.ok_or_else(|| anyhow::anyhow!("no VPN interface address detected"))
}

fn connect_bound_any(candidates: &[SocketAddr], bind_ip: IpAddr) -> Result<TcpStream> {
    let mut last_error = None;
    for address in candidates {
        match connect_bound(*address, bind_ip) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no candidate addresses")))
}

fn connect_bound(address: SocketAddr, bind_ip: IpAddr) -> Result<TcpStream> {
    if bind_ip.is_ipv4() != address.is_ipv4() {
        anyhow::bail!("--bind address family does not match the receiver address");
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
#[cfg(test)]
mod tests {
    use super::*;
    use ftx_core::{FileRecord, TransferRecord};

    #[test]
    fn direct_receive_requires_exact_peer_before_tls() {
        let expected = "192.168.49.1".parse().unwrap();
        let other = "192.168.49.3".parse().unwrap();
        assert!(verify_expected_sender(Some(expected), expected).is_ok());
        assert!(verify_expected_sender(Some(expected), other).is_err());
        assert!(verify_expected_sender(None, other).is_ok());
    }

    #[test]
    fn direct_receive_requires_offline_consent_and_same_subnet() {
        let args = ["ftx", "receive", "--out", "inbox", "--require-peer-ip", "192.168.50.1"];
        for extra in [vec![], vec!["--confirm-offer"], vec!["--offline-prefix", "24"]] {
            assert!(Cli::try_parse_from(args.into_iter().chain(extra)).is_err());
        }
        let cli = Cli::try_parse_from(args.into_iter().chain([
            "--offline-prefix", "24", "--confirm-offer", "--tls", "--peer", &"ab".repeat(32),
            "--listen", "192.168.49.2:45000", "--require-local-ip", "192.168.49.2",
        ])).unwrap();
        let error = execute(cli).unwrap_err().to_string();
        assert!(error.contains("subnet"), "{error}");
    }

    fn seed_send_journal(path: &Path, file_name: &str, committed: bool) {
        let journal = Journal::open(path).unwrap();
        journal
            .upsert_transfer(&TransferRecord {
                transfer_id: vec![7; 16],
                direction: "send".into(),
                state: "active".into(),
                offer_digest: vec![1; 32],
                manifest_digest: vec![2; 32],
                root_mode: 1,
                root_name: None,
                collision_policy: 3,
                total_bytes: 10,
                committed_bytes: 0,
                destination_id: None,
                destination_kind: None,
                max_file_attempts: 3,
                created_at: 1,
                updated_at: 1,
            })
            .unwrap();
        let mut record = FileRecord::new_manifest(
            &[7; 16],
            &[8; 16],
            file_name,
            0,
            10,
            &[0; 32],
            1 << 20,
            1,
            None,
            None,
        );
        record.committed = committed;
        journal.upsert_file(&record).unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("ftx-cli-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn detects_resumable_send_transfers() {
        let dir = scratch("resume-detect");
        let journal = dir.join("journal.sqlite");
        let source = dir.join("sample.bin");
        std::fs::write(&source, b"0123456789").unwrap();
        seed_send_journal(&journal, "sample.bin", false);
        assert!(has_resumable_send(&journal, std::slice::from_ref(&source), None));
        assert!(!has_resumable_send(&journal, &[dir.join("other.bin")], None));
        seed_send_journal(&journal, "sample.bin", true);
        assert!(!has_resumable_send(&journal, &[source], None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn nearby_service(
        transport: Transport,
        fingerprint: Option<[u8; 32]>,
        addresses: Vec<IpAddr>,
        port: u16,
    ) -> DiscoveredService {
        DiscoveredService {
            fullname: "service._fastshare._tcp.local.".into(),
            instance: "service".into(),
            host: "service.local.".into(),
            addresses,
            port,
            label: None,
            fingerprint,
            transport,
        }
    }

    #[test]
    fn advertiser_scope_only_applies_to_concrete_rfc1918_ipv4() {
        for valid in ["10.0.0.5", "172.16.4.2", "192.168.1.10"] {
            let ip: IpAddr = valid.parse().unwrap();
            assert_eq!(
                advertiser_bind_for(ip),
                match ip {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                },
                "{valid} should scope advertising"
            );
        }
        for legacy in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "8.8.8.8",
            "100.64.0.1",
            "::",
            "::1",
            "fe80::1",
        ] {
            let ip: IpAddr = legacy.parse().unwrap();
            assert_eq!(advertiser_bind_for(ip), None, "{legacy} must stay legacy");
        }
    }

    #[test]
    fn nearby_filter_requires_tcp_fp_and_private_ipv4() {
        let fp = [0xAB; 32];
        let fp_hex = "ab".repeat(32);
        let valid = nearby_service(
            Transport::Tcp,
            Some(fp),
            vec![
                "8.8.8.8".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
                "fe80::1".parse().unwrap(),
                "192.168.1.7".parse().unwrap(),
            ],
            9000,
        );
        assert_eq!(
            nearby_tcp_lines(&[valid]),
            vec![format!("FTX_NEARBY {fp_hex} 192.168.1.7 9000")]
        );

        let skipped = vec![
            nearby_service(Transport::Udp, Some(fp), vec!["192.168.1.7".parse().unwrap()], 9000),
            nearby_service(Transport::Tcp, None, vec!["192.168.1.7".parse().unwrap()], 9000),
            nearby_service(Transport::Tcp, Some(fp), vec!["8.8.8.8".parse().unwrap()], 9000),
            nearby_service(Transport::Tcp, Some(fp), vec!["127.0.0.1".parse().unwrap()], 9000),
            nearby_service(Transport::Tcp, Some(fp), vec!["192.168.1.7".parse().unwrap()], 0),
        ];
        assert!(nearby_tcp_lines(&skipped).is_empty());
    }

    #[test]
    fn offer_consent_requires_exact_accept_line() {
        assert!(offer_decision_accepts("accept\n"));
        assert!(offer_decision_accepts("accept\r\n"));
        for rejected in [
            "",
            "accept",
            "accept \n",
            " accept\n",
            "ACCEPT\n",
            "yes\n",
            "\n",
            "accept\naccept\n",
        ] {
            assert!(!offer_decision_accepts(rejected), "accepted {rejected:?}");
        }
    }

    #[test]
    fn missing_journal_is_not_resumable() {
        let dir = scratch("resume-missing");
        assert!(!has_resumable_send(&dir.join("absent.sqlite"), &[], None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleans_only_unreferenced_staging_files() {
        let dir = scratch("clean-staging");
        let journal_path = dir.join("journal.sqlite");
        let staged = dir.join(".ftx-part-aa");
        let orphan = dir.join(".ftx-part-bb");
        std::fs::write(&staged, b"keep").unwrap();
        std::fs::write(&orphan, b"drop").unwrap();
        std::fs::write(dir.join("user.txt"), b"user").unwrap();

        let journal = Journal::open(&journal_path).unwrap();
        journal
            .upsert_transfer(&TransferRecord {
                transfer_id: vec![9; 16],
                direction: "receive".into(),
                state: "active".into(),
                offer_digest: vec![1; 32],
                manifest_digest: vec![2; 32],
                root_mode: 1,
                root_name: None,
                collision_policy: 3,
                total_bytes: 4,
                committed_bytes: 0,
                destination_id: None,
                destination_kind: None,
                max_file_attempts: 3,
                created_at: 1,
                updated_at: 1,
            })
            .unwrap();
        journal
            .upsert_file(&FileRecord::new_manifest(
                &[9; 16],
                &[4; 16],
                "sample.bin",
                0,
                4,
                &[0; 32],
                1 << 20,
                1,
                None,
                Some(staged.to_string_lossy().to_string()),
            ))
            .unwrap();
        drop(journal);

        clean_staging_files(&dir, Some(&journal_path)).unwrap();
        assert!(staged.exists(), "journaled staging file was removed");
        assert!(!orphan.exists(), "orphan staging file survived");
        assert!(dir.join("user.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_reuse_validation_requires_two_distinct_bounded_regular_files_and_no_folder_resume_retry() {
        let dir = scratch("direct-reuse-validation");
        let first = dir.join("first.bin");
        let second = dir.join("second.bin");
        let empty = dir.join("empty.bin");
        std::fs::write(&first, b"a").unwrap();
        std::fs::write(&second, b"bb").unwrap();
        std::fs::write(&empty, b"").unwrap();

        assert_eq!(
            validate_direct_reuse_files(&[first.clone(), second.clone()]).unwrap(),
            [1, 2]
        );
        assert!(validate_direct_reuse_files(&[first.clone()]).is_err());
        assert!(
            validate_direct_reuse_files(&[first.clone(), second.clone(), first.clone()]).is_err()
        );
        assert!(validate_direct_reuse_files(&[first.clone(), first.clone()]).is_err());
        let alias = dir.join(".").join("first.bin");
        assert!(validate_direct_reuse_files(&[first.clone(), alias]).is_err());
        assert!(validate_direct_reuse_files(&[first.clone(), empty]).is_err());
        assert!(validate_direct_reuse_files(&[first.clone(), dir.clone()]).is_err());

        assert!(validate_direct_reuse_flags(true, Some(24), false, false, 0).is_ok());
        assert!(validate_direct_reuse_flags(false, Some(24), false, false, 0).is_err());
        assert!(validate_direct_reuse_flags(true, None, false, false, 0).is_err());
        assert!(validate_direct_reuse_flags(true, Some(24), true, false, 0).is_err());
        assert!(validate_direct_reuse_flags(true, Some(24), false, true, 0).is_err());
        assert!(validate_direct_reuse_flags(true, Some(24), false, false, 1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_outcome(transfer_id: u8, size: u64) -> TransferOutcome {
        TransferOutcome {
            transfer_id: [transfer_id; 16],
            committed_bytes: size,
            files: vec![ftx_core::FileOutcome {
                path: "file.bin".into(),
                committed_path: "file.bin".into(),
                size,
                sha256: [transfer_id; 32],
                skipped: false,
            }],
        }
    }

    #[test]
    fn direct_reuse_requires_complete_non_skipped_single_outcomes() {
        let good = test_outcome(1, 5);
        assert!(validate_reuse_complete(&good, 5, "first").is_ok());
        let mut skipped = good.clone();
        skipped.files[0].skipped = true;
        assert!(validate_reuse_complete(&skipped, 5, "first").is_err());
        let mut short = good.clone();
        short.committed_bytes = 4;
        assert!(validate_reuse_complete(&short, 5, "first").is_err());
        assert!(validate_reuse_complete(&good, 6, "first").is_err());
        let mut two = good.clone();
        two.files
            .push(ftx_core::FileOutcome {
                path: "other.bin".into(),
                committed_path: "other.bin".into(),
                size: 0,
                sha256: [2; 32],
                skipped: false,
            });
        assert!(validate_reuse_complete(&two, 5, "first").is_err());
    }

    fn spawn_test_receiver(
        listener: TcpListener,
        receiver: Identity,
        sender_pin: [u8; 32],
        out: PathBuf,
        receipt_dir: PathBuf,
        decisions: Vec<bool>,
    ) -> std::thread::JoinHandle<Result<(Vec<TransferOutcome>, Vec<PathBuf>, usize)>> {
        std::thread::spawn(move || {
            let (raw, _) = listener.accept()?;
            let (mut tls, _) =
                ftx_transport::receipt::accept(raw, &receiver, vec![sender_pin])?;
            let mut outcomes = Vec::new();
            let mut receipts = Vec::new();
            let mut offers = 0usize;
            for approve in decisions {
                offers += 1;
                let outcome = ftx_core::with_offer_consent(
                    move |_, _, _| approve,
                    || {
                        ftx_core::receive_files_with_policy(
                            &mut tls,
                            &out,
                            &ftx_core::ReceiveConfig::default(),
                        )
                    },
                );
                match outcome {
                    Ok(outcome) => {
                        let receipt = ftx_transport::receipt::finish(
                            &mut tls,
                            &receiver,
                            &outcome,
                            &receipt_dir,
                        )
                        .context("signing receiver loopback receipt")?
                        .ok_or_else(|| anyhow::anyhow!("receiver signed receipt unavailable"))?;
                        outcomes.push(outcome);
                        receipts.push(receipt);
                    }
                    Err(error) if !approve => {
                        let _ = error;
                        break;
                    }
                    Err(error) => {
                        return Err(anyhow::Error::from(error).context("receiver loopback transfer"))
                    }
                }
            }
            Ok((outcomes, receipts, offers))
        })
    }

    #[test]
    fn direct_reuse_two_consecutive_loopback_tls_transfers_have_separate_approvals_and_receipts() {
        let dir = scratch("direct-reuse-two");
        let first_path = dir.join("first.bin");
        let second_path = dir.join("second.bin");
        let first_data = vec![0x11u8; 12_001];
        let second_data = vec![0x22u8; 23_456];
        std::fs::write(&first_path, &first_data).unwrap();
        std::fs::write(&second_path, &second_data).unwrap();
        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_pin = receiver_id.fingerprint();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let receiver_receipt_root = dir.join("receiver-receipts");
        let server = spawn_test_receiver(
            listener,
            receiver_id,
            sender_pin,
            out.clone(),
            receiver_receipt_root.clone(),
            vec![true, true],
        );
        let raw = TcpStream::connect(address).unwrap();
        let mut tls = ftx_transport::receipt::connect(raw, &sender_id, receiver_pin).unwrap();
        let measure_path = dir.join("second.jsonl");
        let measure_args = MeasureArgs {
            path: Some(measure_path.clone()),
            variant: "direct-reuse-test".into(),
            run_id: Some("second-only-run".into()),
            workload: "focused".into(),
            route: None,
            route_evidence: None,
        };
        let sizes =
            validate_direct_reuse_files(&[first_path.clone(), second_path.clone()]).unwrap();
        let emitted = Rc::new(RefCell::new(Vec::<String>::new()));
        let sink = Rc::clone(&emitted);
        let second = send_direct_reuse(
            &mut tls,
            &sender_id,
            &dir,
            &[first_path.clone(), second_path.clone()],
            sizes,
            None,
            &measure_args,
            "tls-loopback",
            "test loopback".into(),
            true,
            |line| sink.borrow_mut().push(line.to_string()),
        )
        .unwrap();
        let (outcomes, receiver_receipts, offers) = server.join().unwrap().unwrap();

        assert_eq!(offers, 2, "each file must be a separate approved transfer");
        assert_eq!(outcomes.len(), 2);
        assert_eq!(second.transfer_id, outcomes[1].transfer_id);
        assert_ne!(outcomes[0].transfer_id, outcomes[1].transfer_id);
        let lines = emitted.borrow().clone();
        assert_eq!(lines.len(), 3, "first receipt, matching reuse marker, and second receipt are emitted: {lines:?}");
        let first_name = receiver_receipts[0].file_name().unwrap().to_str().unwrap();
        let second_name = receiver_receipts[1].file_name().unwrap().to_str().unwrap();
        assert_eq!(lines[0], format!("FTX_RECEIPT {first_name}"));
        assert_eq!(lines[1], format!("FTX_REUSED {first_name}"));
        assert_eq!(lines[2], format!("FTX_RECEIPT {second_name}"));
        for name in [first_name, second_name] {
            let hash = name.strip_suffix(".fsreceipt").unwrap();
            assert!(
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "unexpected receipt filename {name}"
            );
        }
        let sender_receipts = dir.join("receipts");
        for name in [first_name, second_name] {
            for receipt in [
                sender_receipts.join(name),
                receiver_receipt_root.join("receipts").join(name),
            ] {
                assert!(receipt.is_file(), "missing receipt {}", receipt.display());
                ftx_transport::receipt::verify(&receipt, sender_pin, receiver_pin).unwrap();
            }
        }
        assert_eq!(std::fs::read(out.join("first.bin")).unwrap(), first_data);
        assert_eq!(std::fs::read(out.join("second.bin")).unwrap(), second_data);
        let measurement = std::fs::read_to_string(&measure_path).unwrap();
        assert!(measurement.contains(r#""run_id":"second-only-run""#));
        assert!(measurement.contains(&format!(r#""source_read":{}"#, second_data.len())));
        assert!(!measurement.contains(&format!(r#""source_read":{}"#, first_data.len())));
        assert_eq!(
            measurement
                .lines()
                .filter(|line| line.contains(r#""stage":"run_start""#))
                .count(),
            1,
            "measurement must contain only the second transfer run"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_reuse_second_decline_stops_without_second_receipt_or_success_marker() {
        let dir = scratch("direct-reuse-decline");
        let first_path = dir.join("first.bin");
        let second_path = dir.join("second.bin");
        std::fs::write(&first_path, b"first payload").unwrap();
        std::fs::write(&second_path, b"second payload").unwrap();
        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_pin = receiver_id.fingerprint();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let server = spawn_test_receiver(
            listener,
            receiver_id,
            sender_pin,
            out.clone(),
            dir.join("receiver-receipts"),
            vec![true, false],
        );
        let raw = TcpStream::connect(address).unwrap();
        let mut tls = ftx_transport::receipt::connect(raw, &sender_id, receiver_pin).unwrap();
        let sizes =
            validate_direct_reuse_files(&[first_path.clone(), second_path.clone()]).unwrap();
        let emitted = Rc::new(RefCell::new(Vec::<String>::new()));
        let sink = Rc::clone(&emitted);
        let error = send_direct_reuse(
            &mut tls,
            &sender_id,
            &dir,
            &[first_path.clone(), second_path.clone()],
            sizes,
            None,
            &MeasureArgs {
                path: None,
                variant: "baseline".into(),
                run_id: None,
                workload: "focused".into(),
                route: None,
                route_evidence: None,
            },
            "tls-loopback",
            "test decline".into(),
            true,
            |line| sink.borrow_mut().push(line.to_string()),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("second direct-reuse file"),
            "unexpected error: {error:#}"
        );
        let (outcomes, receipts, offers) = server.join().unwrap().unwrap();
        assert_eq!(offers, 2);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(receipts.len(), 1);
        let lines = emitted.borrow().clone();
        assert_eq!(
            lines.len(),
            2,
            "second decline must retain only the first receipt/reuse pair: {lines:?}"
        );
        let first_name = receipts[0].file_name().unwrap().to_str().unwrap();
        assert_eq!(lines[0], format!("FTX_RECEIPT {first_name}"));
        assert_eq!(lines[1], format!("FTX_REUSED {first_name}"));
        assert!(out.join("first.bin").is_file());
        assert!(!out.join("second.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_reuse_first_decline_stops_before_second_transfer_or_marker() {
        let dir = scratch("direct-reuse-first-decline");
        let first_path = dir.join("first.bin");
        let second_path = dir.join("second.bin");
        std::fs::write(&first_path, b"first payload").unwrap();
        std::fs::write(&second_path, b"second payload").unwrap();
        let sender_id = Identity::generate().unwrap();
        let receiver_id = Identity::generate().unwrap();
        let sender_pin = sender_id.fingerprint();
        let receiver_pin = receiver_id.fingerprint();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let server = spawn_test_receiver(
            listener,
            receiver_id,
            sender_pin,
            out.clone(),
            dir.join("receiver-receipts"),
            vec![false],
        );
        let raw = TcpStream::connect(address).unwrap();
        let mut tls = ftx_transport::receipt::connect(raw, &sender_id, receiver_pin).unwrap();
        let sizes =
            validate_direct_reuse_files(&[first_path.clone(), second_path.clone()]).unwrap();
        let emitted = Rc::new(RefCell::new(Vec::<String>::new()));
        let sink = Rc::clone(&emitted);
        let error = send_direct_reuse(
            &mut tls,
            &sender_id,
            &dir,
            &[first_path.clone(), second_path.clone()],
            sizes,
            None,
            &MeasureArgs {
                path: None,
                variant: "baseline".into(),
                run_id: None,
                workload: "focused".into(),
                route: None,
                route_evidence: None,
            },
            "tls-loopback",
            "test first decline".into(),
            true,
            |line| sink.borrow_mut().push(line.to_string()),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("first direct-reuse file"));
        let (outcomes, receipts, offers) = server.join().unwrap().unwrap();
        assert_eq!(offers, 1);
        assert!(outcomes.is_empty());
        assert!(receipts.is_empty());
        assert!(emitted.borrow().is_empty(), "first decline must emit no marker");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
