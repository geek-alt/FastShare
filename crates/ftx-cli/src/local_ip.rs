//! Opt-in local source-IP guard for direct TCP/TLS send and receive.
//!
//! The guard never changes routes or interfaces. It only asks the OS which
//! source address an ordinary connected UDP socket would select for the peer
//! (connecting a UDP socket sends no packets), and then verifies that the
//! selected TCP stream really uses the requested local IP before any TLS
//! handshake or application bytes are sent.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use anyhow::{Context, Result};

use crate::watch::NetworkWatch;

/// How often a guarded transfer re-checks the OS route and interface set.
pub const ROUTE_WATCH_INTERVAL: Duration = Duration::from_millis(200);

/// Narrow prefix range accepted by `--offline-prefix`. Prefixes shorter than 8
/// are too broad to be meaningfully local; /31 and /32 have no unambiguous
/// separate unicast peer hosts.
pub const OFFLINE_PREFIX_MIN: u8 = 8;
pub const OFFLINE_PREFIX_MAX: u8 = 30;

/// The source address the OS would choose to reach a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteProbe {
    pub destination: IpAddr,
    pub source: IpAddr,
}

/// Validate the local IP requested through `--require-local-ip`.
pub fn validate_required_local(ip: IpAddr) -> Result<()> {
    if ip.is_unspecified() {
        anyhow::bail!("--require-local-ip must be a concrete numeric local IP, not wildcard {ip}");
    }
    if ip.is_multicast() {
        anyhow::bail!("--require-local-ip {ip} must be a unicast address, not multicast");
    }
    if let IpAddr::V4(v4) = ip {
        if v4.is_broadcast() {
            anyhow::bail!("--require-local-ip {ip} must be a unicast address, not broadcast");
        }
    }
    Ok(())
}

/// Validate a peer as a concrete, finite, numeric unicast IP (not a wildcard,
/// multicast, or broadcast address).
pub fn validate_peer_ip(ip: IpAddr) -> Result<()> {
    if ip.is_unspecified() {
        anyhow::bail!("peer must be a concrete numeric unicast IP, not wildcard {ip}");
    }
    if ip.is_multicast() {
        anyhow::bail!("peer must be a unicast numeric IP, not multicast {ip}");
    }
    if let IpAddr::V4(v4) = ip {
        if v4.is_broadcast() {
            anyhow::bail!("peer must be a unicast numeric IP, not broadcast {ip}");
        }
    }
    Ok(())
}

/// Validate send-side flag combinations before discovery or connecting.
pub fn preflight_send(
    required: IpAddr,
    bind: Option<IpAddr>,
    vpn_only: bool,
    quic: bool,
) -> Result<()> {
    validate_required_local(required)?;
    if vpn_only {
        anyhow::bail!(
            "--vpn-only conflicts with --require-local-ip; direct OS routing is required"
        );
    }
    if quic {
        anyhow::bail!(
            "--quic is not supported with --require-local-ip because the local stream address cannot be verified before the QUIC handshake"
        );
    }
    if let Some(bind) = bind {
        if bind != required {
            anyhow::bail!("--bind {bind} does not match --require-local-ip {required}");
        }
    }
    Ok(())
}

/// Validate receive-side flags before binding, advertising, or loading keys.
pub fn preflight_receive(
    required: IpAddr,
    listen: SocketAddr,
    vpn_only: bool,
    quic: bool,
) -> Result<()> {
    validate_required_local(required)?;
    if vpn_only {
        anyhow::bail!(
            "--vpn-only conflicts with --require-local-ip; direct OS routing is required"
        );
    }
    if quic {
        anyhow::bail!(
            "--quic is not supported with --require-local-ip because the local stream address cannot be verified before the QUIC handshake"
        );
    }
    if listen.ip().is_unspecified() {
        anyhow::bail!(
            "--require-local-ip rejects wildcard receive address {listen}; use a concrete --listen IP matching {required}"
        );
    }
    if listen.ip() != required {
        anyhow::bail!(
            "--listen {} does not match --require-local-ip {required}",
            listen.ip()
        );
    }
    Ok(())
}

/// True only for RFC1918 private IPv4 ranges: 10/8, 172.16/12, 192.168/16.
pub fn is_rfc1918_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, _, _] = address.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

/// A validated RFC1918 local address and its offline IPv4 subnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineSubnet {
    pub prefix: u8,
    pub local: Ipv4Addr,
    pub network: Ipv4Addr,
    pub broadcast: Ipv4Addr,
    mask: u32,
}

impl OfflineSubnet {
    /// True when `ip` is a usable peer host in this subnet: RFC1918 unicast
    /// IPv4, on-subnet, not the network/broadcast address, and not the local
    /// address itself.
    pub fn contains_peer(&self, ip: IpAddr) -> bool {
        let IpAddr::V4(v4) = ip else {
            return false;
        };
        let bits = u32::from(v4);
        is_rfc1918_ipv4(v4)
            && (bits & self.mask) == u32::from(self.network)
            && v4 != self.network
            && v4 != self.broadcast
            && v4 != self.local
    }
}

/// Validate the local address and prefix for `--offline-prefix`.
pub fn validate_offline_local(required: IpAddr, prefix: u8) -> Result<OfflineSubnet> {
    if !(OFFLINE_PREFIX_MIN..=OFFLINE_PREFIX_MAX).contains(&prefix) {
        anyhow::bail!(
            "--offline-prefix must be between {OFFLINE_PREFIX_MIN} and {OFFLINE_PREFIX_MAX} (got {prefix})"
        );
    }
    validate_required_local(required)?;
    let IpAddr::V4(local) = required else {
        anyhow::bail!(
            "--offline-prefix requires a concrete RFC1918 IPv4 --require-local-ip, got {required}"
        );
    };
    if !is_rfc1918_ipv4(local) {
        anyhow::bail!(
            "--offline-prefix requires an RFC1918 private unicast IPv4 local address, got {local}"
        );
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    let bits = u32::from(local);
    let network = Ipv4Addr::from(bits & mask);
    let broadcast = Ipv4Addr::from((bits & mask) | !mask);
    if local == network || local == broadcast {
        anyhow::bail!(
            "--require-local-ip {local} is the {} address of {network}/{prefix}; use a host address",
            if local == network { "network" } else { "broadcast" }
        );
    }
    Ok(OfflineSubnet {
        prefix,
        local,
        network,
        broadcast,
        mask,
    })
}

/// Validate an explicit numeric IPv4 peer against an offline subnet.
pub fn validate_offline_peer(required: IpAddr, prefix: u8, peer: IpAddr) -> Result<OfflineSubnet> {
    let subnet = validate_offline_local(required, prefix)?;
    validate_peer_ip(peer)?;
    let IpAddr::V4(v4) = peer else {
        anyhow::bail!(
            "--offline-prefix requires an RFC1918 IPv4 peer in {}/{}, got {peer}",
            subnet.network,
            subnet.prefix
        );
    };
    if !is_rfc1918_ipv4(v4) {
        anyhow::bail!(
            "--offline-prefix requires an RFC1918 private unicast IPv4 peer, got {v4}"
        );
    }
    if v4 == subnet.network || v4 == subnet.broadcast {
        anyhow::bail!(
            "--offline-prefix refuses peer {v4}: it is the {} address of {}/{}",
            if v4 == subnet.network { "network" } else { "broadcast" },
            subnet.network,
            subnet.prefix
        );
    }
    if (u32::from(v4) & subnet.mask) != u32::from(subnet.network) {
        anyhow::bail!(
            "--offline-prefix refuses peer {v4}: outside local subnet {}/{}",
            subnet.network,
            subnet.prefix
        );
    }
    if v4 == subnet.local {
        anyhow::bail!(
            "--offline-prefix refuses peer {v4}: it must differ from the local address (self)"
        );
    }
    Ok(subnet)
}

/// Validate an offline send target before any connection attempt.
pub fn validate_offline_target(required: IpAddr, prefix: u8, target: SocketAddr) -> Result<()> {
    if target.port() == 0 {
        anyhow::bail!("--offline-prefix requires a concrete peer port; port 0 is ambiguous");
    }
    validate_offline_peer(required, prefix, target.ip())?;
    Ok(())
}

/// Validate receive-side offline flags before binding, advertising, or loading keys.
#[allow(clippy::too_many_arguments)]
pub fn preflight_offline_receive(
    required: IpAddr,
    prefix: u8,
    listen: SocketAddr,
    vpn_only: bool,
    quic: bool,
    tls: bool,
    peer_pin_present: bool,
    advertise: bool,
) -> Result<()> {
    validate_offline_local(required, prefix)?;
    if listen.ip().is_unspecified() {
        anyhow::bail!(
            "--offline-prefix refuses wildcard --listen {listen}; bind the concrete local IP {required}"
        );
    }
    if listen.ip() != required {
        anyhow::bail!(
            "--offline-prefix requires --listen with the same numeric IPv4 as --require-local-ip {required}, got {}",
            listen.ip()
        );
    }
    if vpn_only {
        anyhow::bail!("--offline-prefix forbids --vpn-only; use the bound RFC1918 interface only");
    }
    if quic {
        anyhow::bail!("--offline-prefix requires pinned TLS over TCP; --quic is not allowed");
    }
    if advertise {
        anyhow::bail!(
            "--offline-prefix rejects --advertise; offline receivers must not advertise across other interfaces"
        );
    }
    if !tls {
        anyhow::bail!("--offline-prefix requires explicit --tls");
    }
    if !peer_pin_present {
        anyhow::bail!("--offline-prefix requires an explicit --peer pin");
    }
    Ok(())
}

/// Validate send-side offline flags before any discovery or connection attempt.
#[allow(clippy::too_many_arguments)]
pub fn preflight_offline_send(
    required: IpAddr,
    prefix: u8,
    bind: Option<IpAddr>,
    to_present: bool,
    connect_present: bool,
    vpn_only: bool,
    quic: bool,
    tls: bool,
    peer_pin_present: bool,
) -> Result<()> {
    validate_offline_local(required, prefix)?;
    let Some(bind) = bind else {
        anyhow::bail!(
            "--offline-prefix requires an explicit --bind {required} (unbound sends are refused)"
        );
    };
    if bind != required {
        anyhow::bail!(
            "--offline-prefix requires --bind {required} matching --require-local-ip, got {bind}"
        );
    }
    if vpn_only {
        anyhow::bail!("--offline-prefix forbids --vpn-only; use the bound RFC1918 interface only");
    }
    if quic {
        anyhow::bail!("--offline-prefix requires pinned TLS over TCP; --quic is not allowed");
    }
    if to_present {
        anyhow::bail!(
            "--offline-prefix forbids discovery-based outbound endpoints (--to); use explicit --connect"
        );
    }
    if !connect_present {
        anyhow::bail!("--offline-prefix requires an explicit numeric --connect peer");
    }
    if !tls {
        anyhow::bail!("--offline-prefix requires explicit --tls");
    }
    if !peer_pin_present {
        anyhow::bail!("--offline-prefix requires an explicit --peer pin");
    }
    Ok(())
}

/// Validate both endpoints of an established TCP stream before any TLS
/// handshake. Existing local-IP checks remain in force separately.
pub fn verify_offline_endpoint(
    required: IpAddr,
    prefix: u8,
    local: SocketAddr,
    peer: SocketAddr,
) -> Result<()> {
    let subnet = validate_offline_local(required, prefix)?;
    validate_peer_ip(peer.ip())?;
    if local.port() == 0 || peer.port() == 0 {
        anyhow::bail!(
            "--offline-prefix refuses ambiguous port 0 endpoint (local {local}, peer {peer})"
        );
    }
    if local.ip() != required {
        anyhow::bail!(
            "refusing offline transfer: TCP stream local address is {} but --require-local-ip requires {required}",
            local.ip()
        );
    }
    if !subnet.contains_peer(peer.ip()) {
        validate_offline_peer(required, prefix, peer.ip())?;
        anyhow::bail!(
            "--offline-prefix refuses endpoint peer {}: not a usable RFC1918 host in {}/{} different from {required}",
            peer.ip(),
            subnet.network,
            subnet.prefix
        );
    }
    Ok(())
}

/// Ask the OS which local source address would be selected for `peer`.
///
/// This uses an ordinary UDP `connect`, which only updates the socket's
/// default destination in the kernel and sends no packets.
pub fn probe_route(peer: SocketAddr) -> io::Result<RouteProbe> {
    validate_peer_ip(peer.ip())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let bind = match peer {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(peer)?;
    let source = socket.local_addr()?.ip();
    Ok(RouteProbe {
        destination: peer.ip(),
        source,
    })
}

/// Keep only concrete numeric candidates whose OS route selects `required`.
pub fn filter_route_matching(
    required: IpAddr,
    candidates: &[SocketAddr],
) -> Result<Vec<SocketAddr>> {
    validate_required_local(required)?;
    if candidates.is_empty() {
        anyhow::bail!("no peer candidates available for --require-local-ip {required}");
    }
    let mut approved = Vec::new();
    let mut rejected = Vec::new();
    for &candidate in candidates {
        if let Err(error) = validate_peer_ip(candidate.ip()) {
            rejected.push(format!("{candidate}: {error}"));
            continue;
        }
        match probe_route(candidate) {
            Ok(route) if route.source == required => approved.push(candidate),
            Ok(route) => rejected.push(format!(
                "{candidate} routes via local {}, not {required}",
                route.source
            )),
            Err(error) => rejected.push(format!("{candidate} route probe failed: {error}")),
        }
    }
    if approved.is_empty() {
        anyhow::bail!(
            "--require-local-ip {required}: no numeric peer candidate has an OS route selecting that local IP ({})",
            rejected.join("; ")
        );
    }
    Ok(approved)
}

/// Verify an established TCP stream's actual local and peer addresses before
/// any TLS handshake or transfer bytes are sent.
pub fn verify_tcp_endpoint(required: IpAddr, local: SocketAddr, peer: SocketAddr) -> Result<()> {
    validate_required_local(required)?;
    validate_peer_ip(peer.ip())?;
    if local.ip() != required {
        anyhow::bail!(
            "refusing transfer: TCP stream local address is {} but --require-local-ip requires {required}",
            local.ip()
        );
    }
    Ok(())
}

/// Re-probe the OS route to the actual peer and require the requested source.
pub fn verify_route_to_peer(required: IpAddr, peer: SocketAddr) -> Result<()> {
    validate_required_local(required)?;
    validate_peer_ip(peer.ip())?;
    let route = probe_route(peer).with_context(|| format!("probing OS route to {peer}"))?;
    if route.source != required {
        anyhow::bail!(
            "refusing transfer: OS route to {peer} selects local {} but --require-local-ip requires {required}",
            route.source
        );
    }
    Ok(())
}

/// Watch for interface changes, loss of the required local address, or a
/// change in the OS-selected route source to `peer`, aborting conservatively.
pub fn spawn_route_watch<F>(required_local: IpAddr, peer: SocketAddr, abort: F) -> NetworkWatch
where
    F: FnOnce() + Send + 'static,
{
    NetworkWatch::spawn_with_probe(
        Some(required_local),
        ROUTE_WATCH_INTERVAL,
        move || match probe_route(peer) {
            Ok(route) => route.source == required_local,
            Err(_) => false,
        },
        abort,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn rejects_non_concrete_local_addresses() {
        for value in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
            assert!(
                validate_required_local(ip(value)).is_err(),
                "{value} should be rejected as a required local IP"
            );
        }
        assert!(validate_required_local(ip("127.0.0.1")).is_ok());
        assert!(validate_required_local(ip("::1")).is_ok());
        assert!(validate_required_local(ip("192.168.1.10")).is_ok());
    }

    #[test]
    fn rejects_non_concrete_peer_addresses() {
        for value in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
            assert!(
                validate_peer_ip(ip(value)).is_err(),
                "{value} should be rejected as a peer"
            );
        }
        assert!(validate_peer_ip(ip("127.0.0.1")).is_ok());
    }

    #[test]
    fn send_preflight_rejects_conflicts_and_bind_mismatch() {
        let required = ip("127.0.0.1");
        assert!(preflight_send(required, None, false, false).is_ok());
        assert!(preflight_send(required, Some(required), false, false).is_ok());
        let error = preflight_send(required, Some(ip("127.0.0.2")), false, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("--bind") && error.contains("--require-local-ip"));
        let error = preflight_send(required, None, true, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("--vpn-only"));
        let error = preflight_send(required, None, false, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("--quic"));
        assert!(preflight_send(ip("0.0.0.0"), None, false, false).is_err());
    }

    #[test]
    fn receive_preflight_rejects_wildcard_and_mismatch() {
        let required = ip("127.0.0.1");
        assert!(preflight_receive(required, addr("127.0.0.1:9000"), false, false).is_ok());
        let error = preflight_receive(required, addr("0.0.0.0:9000"), false, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("wildcard"));
        let error = preflight_receive(required, addr("[::]:9000"), false, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("wildcard"));
        let error = preflight_receive(required, addr("127.0.0.2:9000"), false, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not match"));
        let error = preflight_receive(required, addr("127.0.0.1:9000"), true, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("--vpn-only"));
        let error = preflight_receive(required, addr("127.0.0.1:9000"), false, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("--quic"));
    }

    #[test]
    fn loopback_route_probe_selects_loopback() {
        let peer = addr("127.0.0.1:9000");
        let route = probe_route(peer).unwrap();
        assert_eq!(route.destination, ip("127.0.0.1"));
        assert_eq!(route.source, ip("127.0.0.1"));
    }

    #[test]
    fn candidate_filter_requires_matching_os_route_source() {
        let candidate = addr("127.0.0.1:9000");
        assert_eq!(
            filter_route_matching(ip("127.0.0.1"), &[candidate]).unwrap(),
            vec![candidate]
        );
        let error = filter_route_matching(ip("127.0.0.2"), &[candidate])
            .unwrap_err()
            .to_string();
        assert!(error.contains("--require-local-ip 127.0.0.2"));
        assert!(filter_route_matching(ip("127.0.0.1"), &[]).is_err());
    }

    #[test]
    fn endpoint_check_requires_exact_local_ip_and_numeric_peer() {
        let required = ip("127.0.0.1");
        assert!(
            verify_tcp_endpoint(required, addr("127.0.0.1:40000"), addr("127.0.0.1:9000")).is_ok()
        );
        let error = verify_tcp_endpoint(required, addr("127.0.0.2:40000"), addr("127.0.0.1:9000"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("local address"));
        assert!(
            verify_tcp_endpoint(required, addr("127.0.0.1:40000"), addr("0.0.0.0:9000")).is_err()
        );
    }

    #[test]
    fn peer_route_recheck_rejects_mismatch() {
        let peer = addr("127.0.0.1:9000");
        assert!(verify_route_to_peer(ip("127.0.0.1"), peer).is_ok());
        assert!(verify_route_to_peer(ip("127.0.0.2"), peer).is_err());
    }

    #[test]
    fn offline_prefix_range_and_local_address_are_strict() {
        for prefix in [8u8, 16, 24, 30] {
            assert!(
                validate_offline_local(ip("192.168.1.10"), prefix).is_ok(),
                "/{prefix} should be accepted"
            );
        }
        for prefix in [0u8, 7, 31, 32, 255] {
            assert!(
                validate_offline_local(ip("192.168.1.10"), prefix).is_err(),
                "/{prefix} should be rejected"
            );
        }
        for local in [
            "127.0.0.1",
            "169.254.1.10",
            "8.8.8.8",
            "172.32.0.1",
            "192.169.1.1",
            "192.0.2.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
        ] {
            assert!(
                validate_offline_local(ip(local), 24).is_err(),
                "{local} must not be an offline local address"
            );
        }
        // Network and broadcast addresses of the chosen prefix are refused.
        for (local, prefix) in [
            ("192.168.1.0", 24),
            ("192.168.1.255", 24),
            ("10.0.0.0", 8),
            ("10.255.255.255", 8),
            ("172.16.0.0", 12),
            ("172.31.255.255", 12),
        ] {
            assert!(
                validate_offline_local(ip(local), prefix).is_err(),
                "{local}/{prefix} is not a host address"
            );
        }
        for local in ["10.1.2.3", "172.16.5.4", "192.168.1.10"] {
            assert!(validate_offline_local(ip(local), 8).is_ok());
        }
    }

    #[test]
    fn offline_peer_must_be_different_private_host_in_same_subnet() {
        let required = ip("192.168.1.10");
        assert!(validate_offline_peer(required, 24, ip("192.168.1.20")).is_ok());
        assert!(validate_offline_peer(required, 24, ip("192.168.1.254")).is_ok());
        for peer in [
            "192.168.1.10",  // self
            "192.168.1.0",   // network
            "192.168.1.255", // broadcast
            "192.168.2.20",  // off subnet
            "10.0.0.1",      // private but off subnet
            "8.8.8.8",       // public
            "127.0.0.1",     // loopback
            "169.254.1.1",   // link-local
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "2001:db8::1",
        ] {
            assert!(
                validate_offline_peer(required, 24, ip(peer)).is_err(),
                "peer {peer} must be refused"
            );
        }
        // /30 has exactly two host addresses; only the other host is a peer.
        let local = ip("192.168.1.1");
        assert!(validate_offline_peer(local, 30, ip("192.168.1.2")).is_ok());
        for peer in ["192.168.1.0", "192.168.1.1", "192.168.1.3", "192.168.1.4"] {
            assert!(validate_offline_peer(local, 30, ip(peer)).is_err());
        }
        assert!(validate_offline_local(ip("192.168.1.3"), 30).is_err());
        // /8 broadcast/network boundaries are exact.
        assert!(validate_offline_peer(ip("10.1.2.3"), 8, ip("10.200.1.2")).is_ok());
        for peer in ["10.0.0.0", "10.255.255.255"] {
            assert!(validate_offline_peer(ip("10.1.2.3"), 8, ip(peer)).is_err());
        }
    }

    #[test]
    fn offline_send_preflight_requires_bound_pinned_tls_tcp_and_explicit_peer() {
        let required = ip("192.168.1.10");
        assert!(
            preflight_offline_send(required, 24, Some(required), false, true, false, false, true, true)
                .is_ok()
        );
        let error = preflight_offline_send(required, 24, None, false, true, false, false, true, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("unbound") && error.contains("--bind"));
        assert!(
            preflight_offline_send(required, 24, Some(ip("192.168.1.11")), false, true, false, false, true, true)
                .is_err()
        );
        for (to, connect, vpn, quic, tls, peer) in [
            (true, true, false, false, true, true),
            (false, false, false, false, true, true),
            (false, true, true, false, true, true),
            (false, true, false, true, true, true),
            (false, true, false, false, false, true),
            (false, true, false, false, true, false),
        ] {
            assert!(
                preflight_offline_send(required, 24, Some(required), to, connect, vpn, quic, tls, peer)
                    .is_err()
            );
        }
        assert!(
            preflight_offline_send(ip("127.0.0.1"), 24, Some(ip("127.0.0.1")), false, true, false, false, true, true)
                .is_err()
        );
        assert!(
            preflight_offline_send(required, 31, Some(required), false, true, false, false, true, true)
                .is_err()
        );
        let target = addr("192.168.1.20:9000");
        assert!(validate_offline_target(required, 24, target).is_ok());
        assert!(validate_offline_target(required, 24, addr("192.168.1.20:0")).is_err());
        assert!(validate_offline_target(required, 24, addr("192.168.2.20:9000")).is_err());
        assert!(validate_offline_target(required, 24, addr("192.168.1.10:9000")).is_err());
    }

    #[test]
    fn offline_receive_preflight_requires_bound_ip_no_advertising_and_pinned_tls() {
        let required = ip("192.168.1.10");
        let listen = addr("192.168.1.10:9000");
        assert!(
            preflight_offline_receive(required, 24, listen, false, false, true, true, false).is_ok()
        );
        assert!(preflight_offline_receive(
            required,
            24,
            addr("0.0.0.0:9000"),
            false,
            false,
            true,
            true,
            false
        )
        .is_err());
        assert!(preflight_offline_receive(
            required,
            24,
            addr("[::]:9000"),
            false,
            false,
            true,
            true,
            false
        )
        .is_err());
        assert!(preflight_offline_receive(
            ip("127.0.0.1"),
            24,
            addr("127.0.0.1:9000"),
            false,
            false,
            true,
            true,
            false
        )
        .is_err());
        for (wrong_listen, vpn, quic, tls, peer, advertise) in [
            (addr("192.168.1.11:9000"), false, false, true, true, false),
            (listen, true, false, true, true, false),
            (listen, false, true, true, true, false),
            (listen, false, false, false, true, false),
            (listen, false, false, true, false, false),
            (listen, false, false, true, true, true),
        ] {
            assert!(
                preflight_offline_receive(required, 24, wrong_listen, vpn, quic, tls, peer, advertise)
                    .is_err()
            );
        }
        assert!(
            preflight_offline_receive(required, 7, listen, false, false, true, true, false).is_err()
        );
        assert!(
            preflight_offline_receive(required, 31, listen, false, false, true, true, false).is_err()
        );
    }

    #[test]
    fn offline_endpoint_check_refuses_wildcard_mismatch_and_bad_peers() {
        let required = ip("192.168.1.10");
        let local = addr("192.168.1.10:40000");
        let peer = addr("192.168.1.20:9000");
        assert!(verify_offline_endpoint(required, 24, local, peer).is_ok());
        for bad_local in ["0.0.0.0:40000", "192.168.1.11:40000", "[::]:40000"] {
            assert!(
                verify_offline_endpoint(required, 24, addr(bad_local), peer).is_err(),
                "local {bad_local} must be refused"
            );
        }
        for bad_peer in [
            "192.168.1.20:0",
            "192.168.1.10:9000",
            "192.168.1.0:9000",
            "192.168.1.255:9000",
            "192.168.2.20:9000",
            "8.8.8.8:9000",
            "127.0.0.1:9000",
            "0.0.0.0:9000",
            "[::1]:9000",
        ] {
            assert!(
                verify_offline_endpoint(required, 24, local, addr(bad_peer)).is_err(),
                "peer {bad_peer} must be refused"
            );
        }
    }
}
