//! mDNS/DNS-SD discovery for Phase 3.
//!
//! This desktop implementation uses `mdns-sd`. The Android adapter must use
//! `NsdManager` instead; the service type and TXT properties are shared.

pub mod capability;
pub mod planner;
pub mod preservation;
pub mod privacy;
pub mod simulator;

/// Descriptive alias for the Internet Preservation Policy module.
pub use preservation as internet_preservation;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};

pub const TCP_SERVICE: &str = "_fastshare._tcp.local.";
pub const UDP_SERVICE: &str = "_fastshare._udp.local.";

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("mDNS error: {0}")]
    Mdns(#[from] mdns_sd::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub fn service_type(self) -> &'static str {
        match self {
            Self::Tcp => TCP_SERVICE,
            Self::Udp => UDP_SERVICE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredService {
    pub fullname: String,
    pub instance: String,
    pub host: String,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub label: Option<String>,
    /// SPKI fingerprint advertised in the `fp` TXT record, when present.
    pub fingerprint: Option<[u8; 32]>,
    pub transport: Transport,
}

impl DiscoveredService {
    pub fn socket_addrs(&self) -> Vec<std::net::SocketAddr> {
        let mut addresses = self.addresses.clone();
        addresses.sort_by_key(|address| address_rank(*address));
        addresses
            .into_iter()
            .map(|address| std::net::SocketAddr::new(address, self.port))
            .collect()
    }
}

fn address_rank(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(address) => {
            if address.is_loopback() {
                4
            } else if address.is_link_local() {
                3
            } else if address.is_private() {
                1
            } else {
                2
            }
        }
        IpAddr::V6(address) => {
            if address.is_loopback() {
                4
            } else if address.is_unicast_link_local() {
                3
            } else {
                1
            }
        }
    }
}

fn build_service_info(
    transport: Transport,
    port: u16,
    instance: &str,
    label: Option<String>,
    fingerprint: Option<&str>,
    bind: Option<Ipv4Addr>,
) -> Result<ServiceInfo, DiscoveryError> {
    let instance = sanitize_instance(instance);
    let host = format!("{instance}.local.");
    let mut properties = HashMap::new();
    properties.insert("v".to_string(), "1".to_string());
    properties.insert("proto".to_string(), "1".to_string());
    if let Some(label) = label {
        properties.insert("label".to_string(), label);
    }
    if let Some(fingerprint) = fingerprint {
        properties.insert("fp".to_string(), fingerprint.to_string());
    }
    let info = match bind {
        // Publish only the selected address and never enable addr_auto.
        Some(bind) => ServiceInfo::new(
            transport.service_type(),
            &instance,
            &host,
            IpAddr::V4(bind),
            port,
            properties,
        )?,
        // Legacy wildcard/non-private receivers keep announcing all host addresses.
        None => ServiceInfo::new(
            transport.service_type(),
            &instance,
            &host,
            "",
            port,
            properties,
        )?
        .enable_addr_auto(),
    };
    Ok(info)
}

/// Advertise a receiver while the value is alive.
pub struct Advertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

impl Advertiser {
    pub fn start_tcp(
        port: u16,
        instance: &str,
        label: Option<String>,
    ) -> Result<Self, DiscoveryError> {
        Self::start(Transport::Tcp, port, instance, label)
    }

    pub fn start_tcp_with_fingerprint(
        port: u16,
        instance: &str,
        label: Option<String>,
        fingerprint: Option<&str>,
    ) -> Result<Self, DiscoveryError> {
        Self::start_with_fingerprint(Transport::Tcp, port, instance, label, fingerprint)
    }

    /// Start a TCP advertiser scoped to one local private IPv4 interface.
    ///
    /// With `Some(bind)` the daemon disables all interfaces, enables only
    /// `bind`, and publishes a service whose only address is `bind` (without
    /// `addr_auto`). `None` preserves the legacy wildcard/non-private
    /// behaviour of advertising on all interfaces with `addr_auto`.
    pub fn start_tcp_with_fingerprint_on(
        port: u16,
        instance: &str,
        label: Option<String>,
        fingerprint: Option<&str>,
        bind: Option<Ipv4Addr>,
    ) -> Result<Self, DiscoveryError> {
        Self::start_with_fingerprint_on(Transport::Tcp, port, instance, label, fingerprint, bind)
    }

    pub fn start(
        transport: Transport,
        port: u16,
        instance: &str,
        label: Option<String>,
    ) -> Result<Self, DiscoveryError> {
        Self::start_with_fingerprint(transport, port, instance, label, None)
    }

    pub fn start_with_fingerprint(
        transport: Transport,
        port: u16,
        instance: &str,
        label: Option<String>,
        fingerprint: Option<&str>,
    ) -> Result<Self, DiscoveryError> {
        Self::start_with_fingerprint_on(transport, port, instance, label, fingerprint, None)
    }

    pub fn start_with_fingerprint_on(
        transport: Transport,
        port: u16,
        instance: &str,
        label: Option<String>,
        fingerprint: Option<&str>,
        bind: Option<Ipv4Addr>,
    ) -> Result<Self, DiscoveryError> {
        let daemon = ServiceDaemon::new()?;
        if let Some(bind) = bind {
            // Selection commands are queued before Register on the same daemon
            // channel, so the service is announced only on this interface.
            daemon.disable_interface(IfKind::All)?;
            daemon.enable_interface(IfKind::Addr(IpAddr::V4(bind)))?;
        }
        let info = build_service_info(transport, port, instance, label, fingerprint, bind)?;
        let fullname = info.get_fullname().to_string();
        daemon.register(info)?;
        Ok(Self { daemon, fullname })
    }

    pub fn fullname(&self) -> &str {
        &self.fullname
    }

    pub fn shutdown(&self) -> Result<(), DiscoveryError> {
        self.daemon.shutdown()?;
        Ok(())
    }
}

impl Drop for Advertiser {
    fn drop(&mut self) {
        let _ = self.daemon.shutdown();
    }
}

fn service_from_info(info: &ServiceInfo, transport: Transport) -> DiscoveredService {
    DiscoveredService {
        fullname: info.get_fullname().to_string(),
        instance: info
            .get_fullname()
            .split('.')
            .next()
            .unwrap_or("")
            .to_string(),
        host: info.get_hostname().to_string(),
        addresses: info.get_addresses().iter().copied().collect(),
        port: info.get_port(),
        // mdns-sd TXT lookups are case-insensitive; Android publishes these keys.
        label: info.get_property_val_str("label").map(str::to_string),
        fingerprint: parse_fingerprint_txt(info.get_property_val_str("fp")),
        transport,
    }
}

/// Collect resolved services until the deadline or the event stream ends.
/// Returning as soon as the deadline/stream ends never waits for daemon
/// termination, so already-resolved services are always returned.
fn collect_resolved(
    transport: Transport,
    timeout: Duration,
    mut next_event: impl FnMut(Duration) -> Option<ServiceEvent>,
) -> Vec<DiscoveredService> {
    let deadline = Instant::now() + timeout;
    let mut found = HashMap::<String, DiscoveredService>::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Some(event) = next_event(remaining) else {
            break;
        };
        if let ServiceEvent::ServiceResolved(info) = event {
            let service = service_from_info(&info, transport);
            // DNS-SD names are case-insensitive; keep one entry per service.
            found.insert(service.fullname.to_ascii_lowercase(), service);
        }
    }
    found.into_values().collect()
}

/// Browse one transport until the timeout expires.
pub fn browse(
    transport: Transport,
    timeout: Duration,
) -> Result<Vec<DiscoveredService>, DiscoveryError> {
    browse_on(transport, timeout, None)
}

/// Browse one transport, optionally scoped to a single local IPv4 interface.
pub fn browse_on(
    transport: Transport,
    timeout: Duration,
    bind: Option<Ipv4Addr>,
) -> Result<Vec<DiscoveredService>, DiscoveryError> {
    let daemon = ServiceDaemon::new()?;
    if let Some(bind) = bind {
        daemon.disable_interface(IfKind::All)?;
        daemon.enable_interface(IfKind::Addr(IpAddr::V4(bind)))?;
    }
    let receiver = daemon.browse(transport.service_type())?;
    let services = collect_resolved(transport, timeout, |remaining| {
        receiver.recv_timeout(remaining).ok()
    });
    // Do not block on daemon shutdown; resolved services are already collected.
    let _ = daemon.shutdown();
    Ok(services)
}

fn service_matches(service: &DiscoveredService, wanted: &str) -> bool {
    service.instance.eq_ignore_ascii_case(wanted)
        || service
            .label
            .as_deref()
            .map(|label| label.eq_ignore_ascii_case(wanted))
            .unwrap_or(false)
}

/// Browse a transport and return the first matching name or label.
pub fn first_service(
    transport: Transport,
    timeout: Duration,
    name_or_label: Option<&str>,
) -> Result<Option<DiscoveredService>, DiscoveryError> {
    let services = browse(transport, timeout)?;
    Ok(services
        .into_iter()
        .find(|service| match name_or_label {
            None => true,
            Some(wanted) => service_matches(service, wanted),
        }))
}

/// Browse TCP services and return the first matching name or label.
pub fn first_tcp(
    timeout: Duration,
    name_or_label: Option<&str>,
) -> Result<Option<DiscoveredService>, DiscoveryError> {
    first_service(Transport::Tcp, timeout, name_or_label)
}

/// Race a small set of candidate addresses, staggered like Happy Eyeballs.
pub fn connect_first(addresses: &[SocketAddr], timeout: Duration) -> io::Result<TcpStream> {
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no candidate addresses",
        ));
    }
    let candidates: Vec<SocketAddr> = addresses.iter().copied().take(8).collect();
    let (sender, receiver) = mpsc::channel();
    for (index, address) in candidates.iter().copied().enumerate() {
        let sender = sender.clone();
        thread::spawn(move || {
            if index > 0 {
                thread::sleep(Duration::from_millis(250 * index as u64));
            }
            let result = TcpStream::connect_timeout(&address, timeout);
            let _ = sender.send((address, result));
        });
    }
    drop(sender);
    let deadline = Instant::now() + timeout + Duration::from_millis(250 * candidates.len() as u64);
    let mut last_error = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match receiver.recv_timeout(remaining) {
            Ok((_, Ok(stream))) => return Ok(stream),
            Ok((_, Err(error))) => last_error = Some(error),
            Err(_) => break,
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::TimedOut, "all candidate connections failed")
    }))
}

/// Parse the 64-hex `fp` TXT record into an SPKI fingerprint.
pub fn parse_fingerprint_txt(value: Option<&str>) -> Option<[u8; 32]> {
    let cleaned: String = value?
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect();
    if cleaned.len() != 64 {
        return None;
    }
    let bytes = (0..cleaned.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&cleaned[index..index + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    bytes.try_into().ok()
}

fn sanitize_instance(instance: &str) -> String {
    let mut cleaned: String = instance
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        cleaned = "FastShare".into();
    }
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_instance_names() {
        assert_eq!(sanitize_instance("My PC (1)"), "My-PC--1-");
        assert_eq!(sanitize_instance(""), "FastShare");
    }

    #[test]
    fn service_types_match_the_spec() {
        assert_eq!(Transport::Tcp.service_type(), "_fastshare._tcp.local.");
        assert_eq!(Transport::Udp.service_type(), "_fastshare._udp.local.");
    }

    #[test]
    fn prefers_private_routable_addresses() {
        assert!(
            address_rank("192.168.1.10".parse().unwrap())
                < address_rank("169.254.1.10".parse().unwrap())
        );
        assert!(
            address_rank("169.254.1.10".parse().unwrap())
                < address_rank("127.0.0.1".parse().unwrap())
        );
    }

    #[test]
    fn parses_advertised_fingerprints() {
        let text = "ab".repeat(32);
        assert_eq!(parse_fingerprint_txt(Some(&text)), Some([0xAB; 32]));
        assert_eq!(parse_fingerprint_txt(Some("abcd")), None);
        assert_eq!(parse_fingerprint_txt(None), None);
    }

    #[test]
    fn scoped_advertisement_publishes_only_bound_private_ip_without_addr_auto() {
        let fingerprint = "ab".repeat(32);
        let bind = Ipv4Addr::new(192, 168, 1, 10);
        let info = build_service_info(
            Transport::Tcp,
            9000,
            "FastShare",
            Some("FastShare".into()),
            Some(&fingerprint),
            Some(bind),
        )
        .unwrap();
        assert_eq!(info.get_addresses().len(), 1);
        assert!(info.get_addresses().contains(&IpAddr::V4(bind)));
        assert!(!info.is_addr_auto());
        assert_eq!(info.get_property_val_str("v"), Some("1"));
        assert_eq!(info.get_property_val_str("proto"), Some("1"));
        assert_eq!(info.get_property_val_str("label"), Some("FastShare"));
        assert_eq!(info.get_property_val_str("fp"), Some(fingerprint.as_str()));
        assert_eq!(info.get_port(), 9000);
    }

    #[test]
    fn legacy_advertisement_keeps_addr_auto_for_wildcard_or_nonprivate() {
        let info = build_service_info(
            Transport::Tcp,
            9000,
            "FastShare",
            Some("FastShare".into()),
            None,
            None,
        )
        .unwrap();
        assert!(info.is_addr_auto());
        assert!(info.get_addresses().is_empty());
        assert_eq!(info.get_property_val_str("v"), Some("1"));
        assert_eq!(info.get_property_val_str("proto"), Some("1"));
        assert_eq!(info.get_property_val_str("label"), Some("FastShare"));
    }

    fn android_service(instance: &str, port: u16) -> ServiceInfo {
        let mut properties = HashMap::new();
        properties.insert("v".to_string(), "1".to_string());
        properties.insert("proto".to_string(), "1".to_string());
        properties.insert("label".to_string(), "Pixel 9".to_string());
        properties.insert("fp".to_string(), "0123456789abcdef".repeat(4));
        ServiceInfo::new(
            TCP_SERVICE,
            instance,
            &format!("{instance}.local."),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            port,
            properties,
        )
        .unwrap()
    }

    #[test]
    fn receives_android_txt_records_and_matches_case_insensitively() {
        let info = android_service("Pixel-9", 9000);
        let service = service_from_info(&info, Transport::Tcp);
        assert_eq!(service.instance, "Pixel-9");
        assert_eq!(service.label.as_deref(), Some("Pixel 9"));
        assert_eq!(
            service.fingerprint,
            parse_fingerprint_txt(Some(&"0123456789abcdef".repeat(4)))
        );
        assert!(service.fingerprint.is_some());
        assert_eq!(service.port, 9000);
        assert!(service.addresses.contains(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))));
        assert!(service_matches(&service, "pixel-9"));
        assert!(service_matches(&service, "pixel 9"));
        assert!(!service_matches(&service, "other-device"));
    }

    #[test]
    fn collect_resolved_returns_services_without_waiting_for_shutdown() {
        let events = vec![
            ServiceEvent::ServiceResolved(android_service("Pixel-9", 9000)),
            ServiceEvent::ServiceResolved(android_service("pixel-9", 9001)),
            ServiceEvent::ServiceResolved(android_service("Other-Device", 9002)),
        ];
        let mut events = events.into_iter();
        let started = Instant::now();
        let services = collect_resolved(Transport::Tcp, Duration::from_secs(5), |_| {
            events.next()
        });
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "collect_resolved waited for timeout after event stream ended"
        );
        assert_eq!(services.len(), 2, "case-insensitive fullname dedup");
        let ports: Vec<u16> = services.iter().map(|service| service.port).collect();
        assert!(ports.contains(&9001));
        assert!(ports.contains(&9002));
    }

    #[test]
    fn races_candidate_addresses() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let good = listener.local_addr().unwrap();
        let bad: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let stream = connect_first(&[bad, good], Duration::from_millis(500)).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), good);
    }
}
