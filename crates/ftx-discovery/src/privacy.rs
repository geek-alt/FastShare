//! Discovery privacy gates, consent defaults and scan-budget handling (M2).
//!
//! These types are intentionally offline and advisory: they validate what an
//! advertisement or received TXT record would be allowed to disclose, and they
//! model the picker's scan budget. They do not start, stop or reconfigure any
//! live mDNS/BLE radio; the existing desktop `Advertiser`/`browse` API in the
//! crate root keeps its previous behaviour.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::DiscoveredService;

/// Initial active scan budget on share-sheet entry (§04.1).
pub const ACTIVE_SCAN_BUDGET_S: f64 = 10.0;
/// First quiet period after the active scan budget expires.
pub const BACKOFF_INITIAL_S: f64 = 2.0;
/// Exponential backoff multiplier while the picker stays open.
pub const BACKOFF_MULTIPLIER: f64 = 2.0;
/// Upper bound for the quiet period between rescan pulses.
pub const BACKOFF_MAX_S: f64 = 60.0;
/// Short rescan pulse after a backoff period.
pub const RESCAN_PULSE_S: f64 = 1.0;

/// Size of a short-lived opaque rendezvous identifier.
pub const RENDEZVOUS_ID_BYTES: usize = 16;
/// Default lifetime of an advertisement / rendezvous identifier.
pub const DEFAULT_RENDEZVOUS_TTL_S: f64 = 120.0;
/// Hard upper bound for advertised rendezvous lifetime.
pub const MAX_RENDEZVOUS_TTL_S: f64 = 600.0;
/// Maximum UTF-8 bytes in an optional consented display label.
pub const MAX_LABEL_BYTES: usize = 64;
/// DNS-SD TXT strings are limited to 255 bytes each.
pub const MAX_TXT_VALUE_BYTES: usize = 255;
/// Maximum number of TXT records this implementation will emit or inspect.
pub const MAX_TXT_RECORDS: usize = 8;

/// Automatic acceptance of future offers is disabled in the initial release.
pub const AUTO_ACCEPT_BUILD_ENABLED: bool = false;

/// 128-bit opaque rendezvous identifier.
///
/// The platform layer must supply 16 bytes from its CSPRNG via
/// [`RendezvousId::from_secure_random`]. This crate stays free of additional
/// random-number dependencies so that the existing discovery build and its
/// lockfile do not change.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RendezvousId([u8; RENDEZVOUS_ID_BYTES]);

impl RendezvousId {
    /// Construct from bytes produced by a platform CSPRNG.
    pub const fn from_secure_random(bytes: [u8; RENDEZVOUS_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Construct from explicit bytes (tests and deterministic fixtures).
    pub const fn from_bytes(bytes: [u8; RENDEZVOUS_ID_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; RENDEZVOUS_ID_BYTES] {
        &self.0
    }

    /// Lower-case hexadecimal encoding (32 characters).
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(RENDEZVOUS_ID_BYTES * 2);
        for byte in self.0 {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    /// Opaque DNS-SD instance label: `fs-` followed by 32 hex characters.
    pub fn opaque_instance(&self) -> String {
        format!("fs-{}", self.to_hex())
    }
}

impl fmt::Debug for RendezvousId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RendezvousId({})", self.to_hex())
    }
}

/// True when `instance` has the canonical opaque form `fs-<32 lower hex>`.
pub fn is_opaque_instance(instance: &str) -> bool {
    let Some(rest) = instance.strip_prefix("fs-") else {
        return false;
    };
    rest.len() == RENDEZVOUS_ID_BYTES * 2
        && rest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Minimum protocol hints that may be advertised as a capability bitset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilityBits(pub u16);

impl CapabilityBits {
    pub const NONE: Self = Self(0);
    pub const TCP_TLS: Self = Self(1 << 0);
    pub const QUIC_V1: Self = Self(1 << 1);
    pub const RECEIVE_MODE: Self = Self(1 << 2);
    pub const WIFI_DIRECT_EXPERIMENT: Self = Self(1 << 3);
    pub const RELAY_SUPPORTED: Self = Self(1 << 4);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn to_hex(self) -> String {
        format!("{:04x}", self.0)
    }

    /// Parse a 1-4 digit hexadecimal capability hint.
    pub fn parse_hex(value: &str) -> Option<Self> {
        if value.is_empty() || value.len() > 4 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u16::from_str_radix(value, 16).ok().map(Self)
    }
}

/// Local disclosure choices for an advertisement built by this device.
#[derive(Debug, Clone, PartialEq)]
pub struct AdvertisementPolicy {
    /// User permits showing an optional display label in discovery.
    pub label_consent: bool,
    /// Explicit Phase 4 pairing mode may include the device SPKI fingerprint.
    /// Strict §04 discovery keeps this disabled.
    pub allow_pairing_fingerprint: bool,
    /// Lifetime of the advertisement and its opaque instance identifier.
    pub ttl_s: f64,
    /// FTX protocol major version (TXT key `v`).
    pub protocol_version: u8,
    /// FTX protocol hint/revision (TXT key `proto`).
    pub protocol_hint: u8,
    /// Minimum capability bitset advertised as TXT key `cap`.
    pub capabilities: CapabilityBits,
    /// Advertise a TCP/TLS listener.
    pub advertise_tcp: bool,
    /// Advertise a QUIC/UDP listener.
    pub advertise_udp: bool,
}

impl Default for AdvertisementPolicy {
    fn default() -> Self {
        Self {
            label_consent: false,
            allow_pairing_fingerprint: false,
            ttl_s: DEFAULT_RENDEZVOUS_TTL_S,
            protocol_version: 1,
            protocol_hint: 1,
            capabilities: CapabilityBits::TCP_TLS.union(CapabilityBits::QUIC_V1),
            advertise_tcp: true,
            advertise_udp: true,
        }
    }
}

/// A privacy-checked discovery advertisement (data only, never sent by itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    pub instance: RendezvousId,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub protocol_version: u8,
    pub protocol_hint: u8,
    pub capabilities: CapabilityBits,
    pub tcp_port: Option<u16>,
    pub udp_port: Option<u16>,
    pub label: Option<String>,
    pub pairing_fingerprint: Option<[u8; 32]>,
}

impl Advertisement {
    /// Build an advertisement and immediately run the privacy gate over it.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        policy: &AdvertisementPolicy,
        instance: RendezvousId,
        now_ms: u64,
        tcp_port: Option<u16>,
        udp_port: Option<u16>,
        label: Option<&str>,
        pairing_fingerprint: Option<[u8; 32]>,
    ) -> Result<Self, PrivacyViolation> {
        if !policy.ttl_s.is_finite() || policy.ttl_s <= 0.0 {
            return Err(PrivacyViolation::TtlInvalid);
        }
        if policy.ttl_s > MAX_RENDEZVOUS_TTL_S {
            return Err(PrivacyViolation::TtlTooLong {
                ttl_ms: (policy.ttl_s * 1000.0) as u64,
            });
        }
        if label.is_some() && !policy.label_consent {
            return Err(PrivacyViolation::LabelWithoutConsent);
        }
        if pairing_fingerprint.is_some() && !policy.allow_pairing_fingerprint {
            return Err(PrivacyViolation::FingerprintWithoutExplicitConsent);
        }
        if policy.advertise_tcp != tcp_port.is_some() {
            return Err(if policy.advertise_tcp {
                PrivacyViolation::MissingTransportPort("tcp")
            } else {
                PrivacyViolation::TransportNotPermitted("tcp")
            });
        }
        if policy.advertise_udp != udp_port.is_some() {
            return Err(if policy.advertise_udp {
                PrivacyViolation::MissingTransportPort("udp")
            } else {
                PrivacyViolation::TransportNotPermitted("udp")
            });
        }
        if tcp_port == Some(0) || udp_port == Some(0) {
            return Err(PrivacyViolation::InvalidPort);
        }
        if !policy.advertise_tcp && !policy.advertise_udp {
            return Err(PrivacyViolation::NoTransportAdvertised);
        }
        if policy.capabilities.is_empty() {
            return Err(PrivacyViolation::EmptyCapabilityHints);
        }
        if let Some(label) = label {
            validate_label(label)?;
        }
        let advertisement = Self {
            instance,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add((policy.ttl_s * 1000.0).round() as u64),
            protocol_version: policy.protocol_version,
            protocol_hint: policy.protocol_hint,
            capabilities: policy.capabilities,
            tcp_port,
            udp_port,
            label: label.map(str::to_string),
            pairing_fingerprint,
        };
        if let Err(violations) = audit_advertisement(&advertisement, policy, now_ms) {
            return Err(violations
                .into_iter()
                .next()
                .unwrap_or(PrivacyViolation::TtlInvalid));
        }
        Ok(advertisement)
    }

    /// TXT records in deterministic (sorted) order. SRV carries the ports.
    pub fn txt_records(&self) -> Vec<(String, String)> {
        let mut records = BTreeMap::new();
        records.insert("v".to_string(), self.protocol_version.to_string());
        records.insert("proto".to_string(), self.protocol_hint.to_string());
        records.insert("cap".to_string(), self.capabilities.to_hex());
        if let Some(label) = &self.label {
            records.insert("label".to_string(), label.clone());
        }
        if let Some(fingerprint) = &self.pairing_fingerprint {
            records.insert("fp".to_string(), hex_fingerprint(fingerprint));
        }
        records.into_iter().collect()
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms > self.expires_at_ms
    }
}

fn hex_fingerprint(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Reasons an advertisement or TXT record fails the discovery privacy gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivacyViolation {
    ForbiddenTxtKey(String),
    SensitiveTxtKey(String),
    DuplicateTxtKey(String),
    TooManyTxtRecords(usize),
    ValueTooLong { key: String, bytes: usize },
    MalformedTxtValue { key: String, why: &'static str },
    NonOpaqueInstance(String),
    LabelWithoutConsent,
    LabelTooLong { bytes: usize },
    LabelUnsafe(&'static str),
    FingerprintWithoutExplicitConsent,
    MissingTransportPort(&'static str),
    TransportNotPermitted(&'static str),
    InvalidPort,
    NoTransportAdvertised,
    EmptyCapabilityHints,
    TtlInvalid,
    TtlTooLong { ttl_ms: u64 },
    Expired { age_ms: u64 },
    IssuedInFuture { skew_ms: u64 },
    ProtocolHintMismatch,
}

impl PrivacyViolation {
    /// Stable machine-readable gate code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ForbiddenTxtKey(_) => "FORBIDDEN_TXT_KEY",
            Self::SensitiveTxtKey(_) => "SENSITIVE_TXT_KEY",
            Self::DuplicateTxtKey(_) => "DUPLICATE_TXT_KEY",
            Self::TooManyTxtRecords(_) => "TOO_MANY_TXT_RECORDS",
            Self::ValueTooLong { .. } => "TXT_VALUE_TOO_LONG",
            Self::MalformedTxtValue { .. } => "MALFORMED_TXT_VALUE",
            Self::NonOpaqueInstance(_) => "NON_OPAQUE_INSTANCE",
            Self::LabelWithoutConsent => "LABEL_WITHOUT_CONSENT",
            Self::LabelTooLong { .. } => "LABEL_TOO_LONG",
            Self::LabelUnsafe(_) => "LABEL_UNSAFE",
            Self::FingerprintWithoutExplicitConsent => "FINGERPRINT_WITHOUT_CONSENT",
            Self::MissingTransportPort(_) => "MISSING_TRANSPORT_PORT",
            Self::TransportNotPermitted(_) => "TRANSPORT_NOT_PERMITTED",
            Self::InvalidPort => "INVALID_PORT",
            Self::NoTransportAdvertised => "NO_TRANSPORT_ADVERTISED",
            Self::EmptyCapabilityHints => "EMPTY_CAPABILITY_HINTS",
            Self::TtlInvalid => "TTL_INVALID",
            Self::TtlTooLong { .. } => "TTL_TOO_LONG",
            Self::Expired { .. } => "RENDEZVOUS_EXPIRED",
            Self::IssuedInFuture { .. } => "ISSUED_IN_FUTURE",
            Self::ProtocolHintMismatch => "PROTOCOL_HINT_MISMATCH",
        }
    }
}

impl fmt::Display for PrivacyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenTxtKey(key) => write!(f, "forbidden TXT key '{key}'"),
            Self::SensitiveTxtKey(key) => write!(f, "sensitive TXT key '{key}'"),
            Self::DuplicateTxtKey(key) => write!(f, "duplicate TXT key '{key}'"),
            Self::TooManyTxtRecords(count) => write!(f, "too many TXT records ({count})"),
            Self::ValueTooLong { key, bytes } => {
                write!(f, "TXT value for '{key}' is {bytes} bytes")
            }
            Self::MalformedTxtValue { key, why } => {
                write!(f, "malformed TXT value for '{key}': {why}")
            }
            Self::NonOpaqueInstance(instance) => write!(f, "instance '{instance}' is not opaque"),
            Self::LabelWithoutConsent => write!(f, "label advertised without consent"),
            Self::LabelTooLong { bytes } => write!(f, "label is {bytes} bytes"),
            Self::LabelUnsafe(why) => write!(f, "label unsafe: {why}"),
            Self::FingerprintWithoutExplicitConsent => {
                write!(f, "pairing fingerprint advertised without explicit consent")
            }
            Self::MissingTransportPort(transport) => write!(f, "missing port for {transport}"),
            Self::TransportNotPermitted(transport) => {
                write!(f, "port disclosed for non-advertised {transport}")
            }
            Self::InvalidPort => write!(f, "port must be non-zero"),
            Self::NoTransportAdvertised => write!(f, "at least one transport must be advertised"),
            Self::EmptyCapabilityHints => write!(f, "capability hints must not be empty"),
            Self::TtlInvalid => write!(f, "TTL must be finite and positive"),
            Self::TtlTooLong { ttl_ms } => {
                write!(f, "TTL {ttl_ms} ms exceeds the short-lived limit")
            }
            Self::Expired { age_ms } => write!(f, "rendezvous expired {age_ms} ms ago"),
            Self::IssuedInFuture { skew_ms } => write!(f, "issued {skew_ms} ms in the future"),
            Self::ProtocolHintMismatch => write!(f, "protocol hint differs from local policy"),
        }
    }
}

const SENSITIVE_TXT_KEYS: &[&str] = &[
    "id",
    "device",
    "device_id",
    "deviceid",
    "uuid",
    "mac",
    "serial",
    "account",
    "email",
    "phone",
    "number",
    "user",
    "user_name",
    "username",
    "name",
    "hostname",
    "host",
    "fn",
    "filename",
    "file",
    "file_name",
    "path",
    "hash",
    "file_hash",
    "file_fp",
    "content_hash",
    "sha256",
    "key",
    "spki",
    "token",
    "secret",
];

const BIDI_CONTROLS: &[char] = &[
    '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}',
    '\u{2069}',
];

/// Validate an optional display label against injection and path tricks.
pub fn validate_label(label: &str) -> Result<(), PrivacyViolation> {
    if label.len() > MAX_LABEL_BYTES {
        return Err(PrivacyViolation::LabelTooLong { bytes: label.len() });
    }
    if label.trim().is_empty() {
        return Err(PrivacyViolation::LabelUnsafe("empty"));
    }
    if label.chars().any(char::is_control) {
        return Err(PrivacyViolation::LabelUnsafe("control character"));
    }
    if label.contains('/') || label.contains('\\') || label.contains(':') {
        return Err(PrivacyViolation::LabelUnsafe("path separator"));
    }
    if label.contains("..") {
        return Err(PrivacyViolation::LabelUnsafe("path traversal"));
    }
    if label.chars().any(|c| BIDI_CONTROLS.contains(&c)) {
        return Err(PrivacyViolation::LabelUnsafe("bidi control"));
    }
    Ok(())
}

/// Summary of a successful privacy audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyReport {
    pub records_checked: usize,
    pub allowed_keys: Vec<String>,
    pub checks_passed: usize,
}

/// Audit raw TXT records as if they were about to be advertised or just received.
pub fn audit_txt_records(
    records: &[(String, String)],
    policy: &AdvertisementPolicy,
) -> Vec<PrivacyViolation> {
    let mut violations = Vec::new();
    if records.len() > MAX_TXT_RECORDS {
        violations.push(PrivacyViolation::TooManyTxtRecords(records.len()));
    }
    let mut seen = BTreeSet::new();
    for (key, value) in records {
        if !seen.insert(key.as_str()) {
            violations.push(PrivacyViolation::DuplicateTxtKey(key.clone()));
            continue;
        }
        if value.len() > MAX_TXT_VALUE_BYTES {
            violations.push(PrivacyViolation::ValueTooLong {
                key: key.clone(),
                bytes: value.len(),
            });
            continue;
        }
        match key.as_str() {
            "v" => {
                if value.parse::<u8>().ok() != Some(policy.protocol_version) {
                    violations.push(PrivacyViolation::MalformedTxtValue {
                        key: key.clone(),
                        why: "unexpected protocol version",
                    });
                }
            }
            "proto" => {
                if value.parse::<u8>().ok() != Some(policy.protocol_hint) {
                    violations.push(PrivacyViolation::ProtocolHintMismatch);
                }
            }
            "cap" => {
                if CapabilityBits::parse_hex(value).is_none() {
                    violations.push(PrivacyViolation::MalformedTxtValue {
                        key: key.clone(),
                        why: "capability bitset must be 1-4 hex digits",
                    });
                }
            }
            "label" => {
                if !policy.label_consent {
                    violations.push(PrivacyViolation::LabelWithoutConsent);
                } else if let Err(violation) = validate_label(value) {
                    violations.push(violation);
                }
            }
            "fp" => {
                if !policy.allow_pairing_fingerprint {
                    violations.push(PrivacyViolation::FingerprintWithoutExplicitConsent);
                } else if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    violations.push(PrivacyViolation::MalformedTxtValue {
                        key: key.clone(),
                        why: "fingerprint must be 64 hex characters",
                    });
                }
            }
            other => {
                let lower = other.to_ascii_lowercase();
                if SENSITIVE_TXT_KEYS.contains(&lower.as_str()) {
                    violations.push(PrivacyViolation::SensitiveTxtKey(other.to_string()));
                } else {
                    violations.push(PrivacyViolation::ForbiddenTxtKey(other.to_string()));
                }
            }
        }
    }
    violations
}

/// Full privacy audit of an advertisement at time `now_ms`.
pub fn audit_advertisement(
    advertisement: &Advertisement,
    policy: &AdvertisementPolicy,
    now_ms: u64,
) -> Result<PrivacyReport, Vec<PrivacyViolation>> {
    let mut violations = Vec::new();
    let _ = is_opaque_instance(&advertisement.instance.opaque_instance());

    if advertisement.expires_at_ms <= advertisement.issued_at_ms {
        violations.push(PrivacyViolation::TtlInvalid);
    } else {
        let ttl_ms = advertisement.expires_at_ms - advertisement.issued_at_ms;
        if ttl_ms > (MAX_RENDEZVOUS_TTL_S * 1000.0) as u64 {
            violations.push(PrivacyViolation::TtlTooLong { ttl_ms });
        }
    }
    if advertisement.issued_at_ms > now_ms.saturating_add(60_000) {
        violations.push(PrivacyViolation::IssuedInFuture {
            skew_ms: advertisement.issued_at_ms - now_ms,
        });
    }
    if now_ms > advertisement.expires_at_ms {
        violations.push(PrivacyViolation::Expired {
            age_ms: now_ms - advertisement.expires_at_ms,
        });
    }
    if advertisement.protocol_version != policy.protocol_version
        || advertisement.protocol_hint != policy.protocol_hint
    {
        violations.push(PrivacyViolation::ProtocolHintMismatch);
    }
    if advertisement.capabilities.is_empty() {
        violations.push(PrivacyViolation::EmptyCapabilityHints);
    }
    if advertisement.label.is_some() && !policy.label_consent {
        violations.push(PrivacyViolation::LabelWithoutConsent);
    }
    if advertisement.pairing_fingerprint.is_some() && !policy.allow_pairing_fingerprint {
        violations.push(PrivacyViolation::FingerprintWithoutExplicitConsent);
    }
    match (policy.advertise_tcp, advertisement.tcp_port) {
        (true, None) => violations.push(PrivacyViolation::MissingTransportPort("tcp")),
        (_, Some(0)) => violations.push(PrivacyViolation::InvalidPort),
        (false, Some(_)) => violations.push(PrivacyViolation::TransportNotPermitted("tcp")),
        _ => {}
    }
    match (policy.advertise_udp, advertisement.udp_port) {
        (true, None) => violations.push(PrivacyViolation::MissingTransportPort("udp")),
        (_, Some(0)) => violations.push(PrivacyViolation::InvalidPort),
        (false, Some(_)) => violations.push(PrivacyViolation::TransportNotPermitted("udp")),
        _ => {}
    }
    if let Some(label) = &advertisement.label {
        if let Err(violation) = validate_label(label) {
            violations.push(violation);
        }
    }

    let records = advertisement.txt_records();
    for violation in audit_txt_records(&records, policy) {
        if !violations.contains(&violation) {
            violations.push(violation);
        }
    }

    if violations.is_empty() {
        Ok(PrivacyReport {
            records_checked: records.len(),
            allowed_keys: records.into_iter().map(|(key, _)| key).collect(),
            checks_passed: 10,
        })
    } else {
        Err(violations)
    }
}

fn transport_name(transport: crate::Transport) -> &'static str {
    match transport {
        crate::Transport::Tcp => "tcp",
        crate::Transport::Udp => "udp",
    }
}

/// Default-log-safe summary of a discovered service.
///
/// Labels, instance/host names, addresses and fingerprints are redacted; only
/// transport type, port, presence flags and address count remain.
pub fn redacted_service_summary(service: &DiscoveredService) -> String {
    format!(
        "service transport={} port={} label={} fingerprint={} addresses={}",
        transport_name(service.transport),
        service.port,
        if service.label.is_some() {
            "present(redacted)"
        } else {
            "none"
        },
        if service.fingerprint.is_some() {
            "present(redacted)"
        } else {
            "none"
        },
        service.addresses.len()
    )
}

/// Result of asking whether discovery data proves peer trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryTrust {
    /// A locator only; an authenticated pinned handshake is still required.
    UntrustedCandidate,
}

/// Discovery hints (even a matching `fp` TXT value) never establish trust.
pub fn trust_from_discovery_hint(
    _service: &DiscoveredService,
    _verified_pins: &[[u8; 32]],
) -> DiscoveryTrust {
    DiscoveryTrust::UntrustedCandidate
}

/// Standing consent for automatic acceptance of future offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AcceptanceConsent {
    pub explicit_standing_consent: bool,
}

impl AcceptanceConsent {
    /// Initial-release default: automatic acceptance disabled.
    pub const fn initial_release() -> Self {
        Self {
            explicit_standing_consent: false,
        }
    }

    /// Automatic acceptance requires both explicit standing consent and a build
    /// that enables the policy. The initial release keeps it disabled.
    pub fn automatic_accept_enabled(&self) -> bool {
        AUTO_ACCEPT_BUILD_ENABLED && self.explicit_standing_consent
    }
}

/// Picker scan-budget parameters.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScanPolicy {
    pub active_budget_s: f64,
    pub initial_backoff_s: f64,
    pub backoff_multiplier: f64,
    pub max_backoff_s: f64,
    pub rescan_pulse_s: f64,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            active_budget_s: ACTIVE_SCAN_BUDGET_S,
            initial_backoff_s: BACKOFF_INITIAL_S,
            backoff_multiplier: BACKOFF_MULTIPLIER,
            max_backoff_s: BACKOFF_MAX_S,
            rescan_pulse_s: RESCAN_PULSE_S,
        }
    }
}

/// Whether a scanning window is the initial budget or an exponential rescan pulse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanKind {
    Initial,
    Rescan,
}

/// Offline state of the picker's discovery radio budget.
#[derive(Debug, Clone, PartialEq)]
pub enum ScanState {
    Idle,
    Scanning { until_s: f64, kind: ScanKind },
    Backoff { until_s: f64, next_backoff_s: f64 },
    Stopped,
}

impl ScanState {
    pub fn is_scanning(&self) -> bool {
        matches!(self, Self::Scanning { .. })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Scanning {
                kind: ScanKind::Initial,
                ..
            } => "scanning_initial",
            Self::Scanning {
                kind: ScanKind::Rescan,
                ..
            } => "scanning_rescan",
            Self::Backoff { .. } => "backoff",
            Self::Stopped => "stopped",
        }
    }
}

/// Deterministic scan-budget state machine for a picker session.
///
/// `on_share_entry` starts a 10 s active scan. After the budget expires while
/// the picker remains open, the controller backs off exponentially and emits
/// one-second rescan pulses. Dismissal or peer selection stops scanning at once
/// and keeps it stopped until a new share entry.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanController {
    policy: ScanPolicy,
    state: ScanState,
    next_backoff_s: f64,
}

impl ScanController {
    pub fn new(policy: ScanPolicy) -> Self {
        Self {
            next_backoff_s: policy.initial_backoff_s,
            policy,
            state: ScanState::Idle,
        }
    }

    pub fn state(&self) -> &ScanState {
        &self.state
    }

    pub fn is_scanning(&self) -> bool {
        self.state.is_scanning()
    }

    /// Start the initial active budget on share-sheet entry.
    pub fn on_share_entry(&mut self, now_s: f64) {
        if matches!(self.state, ScanState::Idle | ScanState::Stopped) {
            self.next_backoff_s = self.policy.initial_backoff_s;
            self.state = ScanState::Scanning {
                until_s: now_s + self.policy.active_budget_s,
                kind: ScanKind::Initial,
            };
        }
    }

    /// Advance the state machine to `now_s`, returning the resulting state.
    pub fn tick(&mut self, now_s: f64) -> ScanState {
        for _ in 0..10_000 {
            match self.state {
                ScanState::Scanning { until_s, kind } if now_s >= until_s => {
                    let backoff_s = match kind {
                        ScanKind::Initial => {
                            self.next_backoff_s = self.policy.initial_backoff_s;
                            self.next_backoff_s
                        }
                        ScanKind::Rescan => {
                            self.next_backoff_s = (self.next_backoff_s
                                * self.policy.backoff_multiplier)
                                .min(self.policy.max_backoff_s);
                            self.next_backoff_s
                        }
                    };
                    self.state = ScanState::Backoff {
                        until_s: until_s + backoff_s,
                        next_backoff_s: backoff_s,
                    };
                }
                ScanState::Backoff { until_s, .. } if now_s >= until_s => {
                    self.state = ScanState::Scanning {
                        until_s: until_s + self.policy.rescan_pulse_s,
                        kind: ScanKind::Rescan,
                    };
                }
                _ => break,
            }
        }
        self.state.clone()
    }

    /// Stop scanning immediately on dismissal, selection or cancellation.
    pub fn stop(&mut self) {
        self.state = ScanState::Stopped;
    }

    pub fn on_dismiss(&mut self) {
        self.stop();
    }

    pub fn on_peer_selected(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;
    use crate::{DiscoveredService, Transport};
    use std::net::IpAddr;

    fn synthetic_id(byte: u8) -> RendezvousId {
        RendezvousId::from_bytes([byte; 16])
    }

    fn strict_ad() -> Advertisement {
        Advertisement::build(
            &AdvertisementPolicy::default(),
            synthetic_id(0x5a),
            1_000,
            Some(9000),
            Some(9001),
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn opaque_instance_ids_are_random_looking_and_canonical() {
        let id = synthetic_id(0xab);
        assert_eq!(id.to_hex(), "ab".repeat(16));
        let instance = id.opaque_instance();
        assert_eq!(instance, format!("fs-{}", "ab".repeat(16)));
        assert!(is_opaque_instance(&instance));
        assert!(!is_opaque_instance("My PC"));
        assert!(!is_opaque_instance("fs-ABCDEF"));
        assert!(!is_opaque_instance(&format!("fs-{}", "AB".repeat(16))));
        assert!(!is_opaque_instance(&format!("fs-{}", "a".repeat(31))));
    }

    #[test]
    fn strict_advertisement_contains_only_minimum_hints() {
        let ad = strict_ad();
        let records = ad.txt_records();
        let keys: Vec<&str> = records.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, vec!["cap", "proto", "v"]);
        assert!(!keys.contains(&"label"));
        assert!(!keys.contains(&"fp"));
        assert!(ad.txt_records().iter().any(|(key, _)| key == "cap"));
        assert!(audit_advertisement(&ad, &AdvertisementPolicy::default(), 1_500).is_ok());
        assert_eq!(ad.instance.opaque_instance(), ad.instance.opaque_instance());
    }

    #[test]
    fn label_requires_consent_and_is_bounded() {
        let strict = AdvertisementPolicy::default();
        let err = Advertisement::build(
            &strict,
            synthetic_id(1),
            0,
            Some(9000),
            Some(9001),
            Some("Alice's Phone"),
            None,
        )
        .unwrap_err();
        assert_eq!(err.code(), "LABEL_WITHOUT_CONSENT");

        let mut consented = AdvertisementPolicy::default();
        consented.label_consent = true;
        let ad = Advertisement::build(
            &consented,
            synthetic_id(1),
            0,
            Some(9000),
            Some(9001),
            Some("Alice's Phone"),
            None,
        )
        .unwrap();
        assert!(ad
            .txt_records()
            .iter()
            .any(|(k, v)| k == "label" && v == "Alice's Phone"));
        assert!(audit_advertisement(&ad, &consented, 1_000).is_ok());

        for bad in [
            "../secret",
            "a/b",
            "line\nbreak",
            "   ",
            "paid\u{202e}txt",
            &"x".repeat(65),
        ] {
            assert!(
                Advertisement::build(
                    &consented,
                    synthetic_id(1),
                    0,
                    Some(9000),
                    Some(9001),
                    Some(bad),
                    None
                )
                .is_err(),
                "label {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn pairing_fingerprint_needs_explicit_phase4_consent() {
        let strict = AdvertisementPolicy::default();
        assert_eq!(
            Advertisement::build(
                &strict,
                synthetic_id(2),
                0,
                Some(9000),
                Some(9001),
                None,
                Some([7; 32])
            )
            .unwrap_err()
            .code(),
            "FINGERPRINT_WITHOUT_CONSENT"
        );

        let mut pairing = AdvertisementPolicy::default();
        pairing.label_consent = false;
        pairing.allow_pairing_fingerprint = true;
        let ad = Advertisement::build(
            &pairing,
            synthetic_id(2),
            0,
            Some(9000),
            Some(9001),
            None,
            Some([7; 32]),
        )
        .unwrap();
        assert!(ad
            .txt_records()
            .iter()
            .any(|(k, v)| k == "fp" && v == &"07".repeat(32)));
        assert!(audit_advertisement(&ad, &pairing, 100).is_ok());
        // An advertisement with fp still fails a strict audit.
        assert_eq!(
            audit_advertisement(&ad, &strict, 100)
                .unwrap_err()
                .iter()
                .map(PrivacyViolation::code)
                .collect::<Vec<_>>(),
            vec!["FINGERPRINT_WITHOUT_CONSENT"]
        );
    }

    #[test]
    fn sensitive_txt_keys_and_values_are_rejected_with_codes() {
        let policy = AdvertisementPolicy::default();
        let base = |extra: (&str, &str)| {
            let mut records = vec![
                ("v".to_string(), "1".to_string()),
                ("proto".to_string(), "1".to_string()),
                ("cap".to_string(), "0003".to_string()),
            ];
            records.push((extra.0.to_string(), extra.1.to_string()));
            records
        };
        let code_for = |extra: (&str, &str)| {
            let violations = audit_txt_records(&base(extra), &policy);
            violations
                .first()
                .map(PrivacyViolation::code)
                .unwrap_or("OK")
        };
        assert_eq!(code_for(("device_id", "stable-1234")), "SENSITIVE_TXT_KEY");
        assert_eq!(
            code_for(("email", "a@example.invalid")),
            "SENSITIVE_TXT_KEY"
        );
        assert_eq!(code_for(("account", "deadbeef")), "SENSITIVE_TXT_KEY");
        assert_eq!(code_for(("fn", "tax-return.pdf")), "SENSITIVE_TXT_KEY");
        assert_eq!(
            code_for(("file_hash", &"ab".repeat(32))),
            "SENSITIVE_TXT_KEY"
        );
        assert_eq!(code_for(("foo", "bar")), "FORBIDDEN_TXT_KEY");
        assert_eq!(code_for(("label", "desk")), "LABEL_WITHOUT_CONSENT");
        assert_eq!(
            code_for(("fp", &"ab".repeat(32))),
            "FINGERPRINT_WITHOUT_CONSENT"
        );
        let malformed_cap = audit_txt_records(
            &[
                ("v".to_string(), "1".to_string()),
                ("proto".to_string(), "1".to_string()),
                ("cap".to_string(), "zz".to_string()),
            ],
            &policy,
        );
        assert_eq!(malformed_cap[0].code(), "MALFORMED_TXT_VALUE");
        let malformed_proto = audit_txt_records(
            &[
                ("v".to_string(), "1".to_string()),
                ("proto".to_string(), "9".to_string()),
                ("cap".to_string(), "0003".to_string()),
            ],
            &policy,
        );
        assert_eq!(malformed_proto[0].code(), "PROTOCOL_HINT_MISMATCH");

        let mut long = base(("foo", "x"));
        long[3].1 = "x".repeat(256);
        assert_eq!(
            audit_txt_records(&long, &policy)[0].code(),
            "TXT_VALUE_TOO_LONG"
        );

        let mut too_many = Vec::new();
        for index in 0..9 {
            too_many.push((format!("k{index}"), "v".to_string()));
        }
        assert!(audit_txt_records(&too_many, &policy)
            .iter()
            .any(|v| v.code() == "TOO_MANY_TXT_RECORDS"));

        let duplicate = vec![
            ("v".to_string(), "1".to_string()),
            ("v".to_string(), "1".to_string()),
        ];
        assert_eq!(
            audit_txt_records(&duplicate, &policy)[0].code(),
            "DUPLICATE_TXT_KEY"
        );
    }

    #[test]
    fn expired_and_long_lived_rendezvous_are_rejected() {
        let policy = AdvertisementPolicy::default();
        let ad = strict_ad();
        let expired = audit_advertisement(&ad, &policy, ad.expires_at_ms + 1).unwrap_err();
        assert_eq!(expired[0].code(), "RENDEZVOUS_EXPIRED");

        let mut too_long = policy.clone();
        too_long.ttl_s = MAX_RENDEZVOUS_TTL_S + 1.0;
        assert_eq!(
            Advertisement::build(&too_long, synthetic_id(3), 0, Some(9000), None, None, None)
                .unwrap_err()
                .code(),
            "TTL_TOO_LONG"
        );

        let mut no_transport = AdvertisementPolicy::default();
        no_transport.advertise_tcp = false;
        no_transport.advertise_udp = false;
        assert_eq!(
            Advertisement::build(&no_transport, synthetic_id(3), 0, None, None, None, None)
                .unwrap_err()
                .code(),
            "NO_TRANSPORT_ADVERTISED"
        );
    }

    #[test]
    fn log_summary_and_discovery_trust_never_leak_or_imply_trust() {
        let fingerprint = [0xAB; 32];
        let service = DiscoveredService {
            fullname: "My Secret Phone._fastshare._tcp.local.".to_string(),
            instance: "My Secret Phone".to_string(),
            host: "My-Secret-Phone.local.".to_string(),
            addresses: vec![
                "192.168.1.23".parse::<IpAddr>().unwrap(),
                "fe80::1".parse::<IpAddr>().unwrap(),
            ],
            port: 9123,
            label: Some("Alice's private phone".to_string()),
            fingerprint: Some(fingerprint),
            transport: Transport::Tcp,
        };
        let summary = redacted_service_summary(&service);
        assert_eq!(
            summary,
            "service transport=tcp port=9123 label=present(redacted) fingerprint=present(redacted) addresses=2"
        );
        for secret in [
            "Alice",
            "private phone",
            "My Secret Phone",
            "192.168.1.23",
            "fe80::1",
            &"ab".repeat(32),
        ] {
            assert!(!summary
                .to_ascii_lowercase()
                .contains(&secret.to_ascii_lowercase()));
        }
        assert_eq!(
            trust_from_discovery_hint(&service, &[fingerprint]),
            DiscoveryTrust::UntrustedCandidate
        );
    }

    #[test]
    fn automatic_acceptance_stays_disabled_in_the_initial_release() {
        assert!(!AcceptanceConsent::initial_release().automatic_accept_enabled());
        let consented = AcceptanceConsent {
            explicit_standing_consent: true,
        };
        assert!(!consented.automatic_accept_enabled());
    }

    #[test]
    fn capability_bits_round_trip_and_validate() {
        let bits = CapabilityBits::TCP_TLS.union(CapabilityBits::QUIC_V1);
        assert_eq!(bits.to_hex(), "0003");
        assert!(bits.contains(CapabilityBits::QUIC_V1));
        assert!(!bits.contains(CapabilityBits::RELAY_SUPPORTED));
        assert_eq!(CapabilityBits::parse_hex("0003"), Some(bits));
        assert_eq!(CapabilityBits::parse_hex(""), None);
        assert_eq!(CapabilityBits::parse_hex("00001"), None);
        assert_eq!(CapabilityBits::parse_hex("zz"), None);
    }

    #[test]
    fn scan_budget_backs_off_and_stops_on_dismissal() {
        let mut scans = ScanController::new(ScanPolicy::default());
        assert_eq!(scans.tick(0.0), ScanState::Idle);
        assert!(!scans.is_scanning());

        scans.on_share_entry(100.0);
        assert!(scans.is_scanning());
        assert_eq!(
            scans.tick(109.9),
            ScanState::Scanning {
                until_s: 110.0,
                kind: ScanKind::Initial
            }
        );
        assert!(scans.is_scanning());

        // Initial 10 s budget ends at 110; quiet until 112.
        assert_eq!(
            scans.tick(110.0),
            ScanState::Backoff {
                until_s: 112.0,
                next_backoff_s: 2.0
            }
        );
        assert!(!scans.is_scanning());
        assert_eq!(
            scans.tick(111.9),
            ScanState::Backoff {
                until_s: 112.0,
                next_backoff_s: 2.0
            }
        );

        // 1 s pulse from 112 to 113, then 4 s quiet.
        assert_eq!(
            scans.tick(112.0),
            ScanState::Scanning {
                until_s: 113.0,
                kind: ScanKind::Rescan
            }
        );
        assert!(scans.is_scanning());
        assert_eq!(
            scans.tick(113.0),
            ScanState::Backoff {
                until_s: 117.0,
                next_backoff_s: 4.0
            }
        );
        assert_eq!(
            scans.tick(117.0),
            ScanState::Scanning {
                until_s: 118.0,
                kind: ScanKind::Rescan
            }
        );
        assert_eq!(
            scans.tick(118.0),
            ScanState::Backoff {
                until_s: 126.0,
                next_backoff_s: 8.0
            }
        );
        // A late tick advances through all pending transitions deterministically.
        let late = scans.clone().tick(1000.0);
        assert!(matches!(
            late,
            ScanState::Scanning {
                kind: ScanKind::Rescan,
                ..
            } | ScanState::Backoff { .. }
        ));

        // Dismissal stops immediately and stays stopped.
        scans.on_dismiss();
        assert_eq!(scans.tick(118.5), ScanState::Stopped);
        assert_eq!(scans.tick(9_999.0), ScanState::Stopped);
        assert!(!scans.is_scanning());

        // A new share entry starts a fresh initial budget.
        scans.on_share_entry(10_000.0);
        assert_eq!(
            scans.tick(10_000.0),
            ScanState::Scanning {
                until_s: 10_010.0,
                kind: ScanKind::Initial
            }
        );
        scans.on_peer_selected();
        assert_eq!(scans.tick(10_001.0), ScanState::Stopped);
    }
}
