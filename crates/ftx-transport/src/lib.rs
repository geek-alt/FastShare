//! TLS 1.3 direct transport with SPKI fingerprint pinning.
//!
//! Phase 3 uses self-signed device certificates and explicit peer pins. The
//! Phase 4 pairing flow replaces the manual fingerprint exchange.

use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, Once};
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName, ServerConfig,
    ServerConnection, SignatureScheme, StreamOwned,
};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("TLS error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("invalid certificate: {0}")]
    Certificate(String),
    #[error("peer fingerprint mismatch: expected {expected}, got {actual}")]
    FingerprintMismatch { expected: String, actual: String },
    #[error("peer did not present a certificate")]
    MissingPeerCertificate,
}

pub struct Identity {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    fingerprint: [u8; 32],
}

impl Clone for Identity {
    fn clone(&self) -> Self {
        Self {
            cert: self.cert.clone(),
            key: self.key.clone_key(),
            fingerprint: self.fingerprint,
        }
    }
}

impl Identity {
    pub fn generate() -> Result<Self, TransportError> {
        let certified = generate_simple_self_signed(vec!["fastshare".to_string()])?;
        let cert = CertificateDer::from(certified.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        let fingerprint = spki_fingerprint(cert.as_ref())?;
        Ok(Self {
            cert,
            key,
            fingerprint,
        })
    }

    pub fn load_or_generate(directory: &Path) -> Result<Self, TransportError> {
        let cert_path = directory.join("identity.cert.der");
        let key_path = directory.join("identity.key.der");
        if cert_path.exists() && key_path.exists() {
            let cert = CertificateDer::from(fs::read(cert_path)?);
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fs::read(key_path)?));
            let fingerprint = spki_fingerprint(cert.as_ref())?;
            Ok(Self {
                cert,
                key,
                fingerprint,
            })
        } else {
            fs::create_dir_all(directory)?;
            let identity = Self::generate()?;
            fs::write(cert_path, identity.cert.as_ref())?;
            fs::write(key_path, identity.key.secret_der())?;
            Ok(identity)
        }
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub fn fingerprint_hex(&self) -> String {
        self.fingerprint
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

pub fn parse_fingerprint(value: &str) -> Result<[u8; 32], TransportError> {
    let cleaned: String = value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect();
    let bytes = (0..cleaned.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&cleaned[index..index + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::Certificate("invalid fingerprint".into()))?;
    bytes
        .try_into()
        .map_err(|_| TransportError::Certificate("fingerprint must be 32 bytes".into()))
}

pub fn spki_fingerprint(cert_der: &[u8]) -> Result<[u8; 32], TransportError> {
    let (_, certificate) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|error| TransportError::Certificate(error.to_string()))?;
    let spki = certificate.public_key().raw;
    let mut hasher = Sha256::new();
    hasher.update(spki);
    Ok(hasher.finalize().into())
}

pub enum TlsStream {
    Client(StreamOwned<ClientConnection, TcpStream>),
    Server(StreamOwned<ServerConnection, TcpStream>),
}

impl Read for TlsStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.read(buffer),
            Self::Server(stream) => stream.read(buffer),
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.write(buffer),
            Self::Server(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.flush(),
            Self::Server(stream) => stream.flush(),
        }
    }
}

impl TlsStream {
    /// Set the socket read timeout on the underlying TCP stream.
    ///
    /// rustls keeps partially received TLS records in its internal deframer
    /// buffer, so a `WouldBlock`/`TimedOut` return can be retried safely.
    /// This is used by the opt-in receiver checkpoint timer.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.sock.set_read_timeout(timeout),
            Self::Server(stream) => stream.sock.set_read_timeout(timeout),
        }
    }

    /// Set the socket write timeout on the underlying TCP stream.
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.sock.set_write_timeout(timeout),
            Self::Server(stream) => stream.sock.set_write_timeout(timeout),
        }
    }
}

pub fn client_rustls_config(
    identity: &Identity,
    peer_fingerprint: [u8; 32],
) -> Result<rustls::ClientConfig, TransportError> {
    install_provider();
    let mut config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerCertVerifier::new(peer_fingerprint)))
        .with_client_auth_cert(vec![identity.cert.clone()], identity.key.clone_key())?;
    config.alpn_protocols = vec![b"ftx/1".to_vec()];
    Ok(config)
}

pub fn server_rustls_config(
    identity: &Identity,
    peer_fingerprint: [u8; 32],
) -> Result<rustls::ServerConfig, TransportError> {
    install_provider();
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(PinnedClientCertVerifier::new(peer_fingerprint)))
        .with_single_cert(vec![identity.cert.clone()], identity.key.clone_key())?;
    config.alpn_protocols = vec![b"ftx/1".to_vec()];
    Ok(config)
}

pub fn connect(
    stream: TcpStream,
    identity: Identity,
    peer_fingerprint: [u8; 32],
) -> Result<TlsStream, TransportError> {
    install_provider();
    let config = client_rustls_config(&identity, peer_fingerprint)?;
    let server_name = ServerName::try_from("fastshare")
        .map_err(|_| TransportError::Certificate("invalid server name".into()))?;
    let connection = ClientConnection::new(Arc::new(config), server_name)?;
    let mut stream = StreamOwned::new(connection, stream);
    stream.conn.complete_io(&mut stream.sock)?;
    check_peer(stream.conn.peer_certificates(), peer_fingerprint)?;
    Ok(TlsStream::Client(stream))
}

pub fn accept(
    stream: TcpStream,
    identity: Identity,
    peer_fingerprint: [u8; 32],
) -> Result<TlsStream, TransportError> {
    install_provider();
    let config = server_rustls_config(&identity, peer_fingerprint)?;
    let connection = ServerConnection::new(Arc::new(config))?;
    let mut stream = StreamOwned::new(connection, stream);
    stream.conn.complete_io(&mut stream.sock)?;
    check_peer(stream.conn.peer_certificates(), peer_fingerprint)?;
    Ok(TlsStream::Server(stream))
}

pub fn accept_pairing(
    stream: TcpStream,
    identity: Identity,
) -> Result<(TlsStream, [u8; 32]), TransportError> {
    install_provider();
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(PairingClientCertVerifier::new()))
        .with_single_cert(vec![identity.cert.clone()], identity.key.clone_key())?;
    config.alpn_protocols = vec![b"ftx/1".to_vec()];
    let connection = ServerConnection::new(Arc::new(config))?;
    let mut stream = StreamOwned::new(connection, stream);
    stream.conn.complete_io(&mut stream.sock)?;
    let certificate = stream
        .conn
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .ok_or(TransportError::MissingPeerCertificate)?;
    let fingerprint = spki_fingerprint(certificate.as_ref())?;
    Ok((TlsStream::Server(stream), fingerprint))
}

fn check_peer(
    certificates: Option<&[CertificateDer<'_>]>,
    expected: [u8; 32],
) -> Result<(), TransportError> {
    let certificate = certificates
        .and_then(|certificates| certificates.first())
        .ok_or(TransportError::MissingPeerCertificate)?;
    let actual = spki_fingerprint(certificate.as_ref())?;
    if actual != expected {
        return Err(TransportError::FingerprintMismatch {
            expected: expected.iter().map(|byte| format!("{byte:02x}")).collect(),
            actual: actual.iter().map(|byte| format!("{byte:02x}")).collect(),
        });
    }
    Ok(())
}

fn install_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = ring::default_provider().install_default();
    });
}

#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl PinnedServerCertVerifier {
    pub fn new(expected: [u8; 32]) -> Self {
        Self {
            expected,
            provider: Arc::new(ring::default_provider()),
        }
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = spki_fingerprint(end_entity.as_ref())
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        if actual != self.expected {
            return Err(rustls::Error::General("peer fingerprint mismatch".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
pub struct PinnedClientCertVerifier {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl PinnedClientCertVerifier {
    pub fn new(expected: [u8; 32]) -> Self {
        Self {
            expected,
            provider: Arc::new(ring::default_provider()),
        }
    }
}

impl ClientCertVerifier for PinnedClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let actual = spki_fingerprint(end_entity.as_ref())
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        if actual != self.expected {
            return Err(rustls::Error::General("peer fingerprint mismatch".into()));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

#[derive(Debug)]
pub struct PairingClientCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl PairingClientCertVerifier {
    pub fn new() -> Self {
        Self {
            provider: Arc::new(ring::default_provider()),
        }
    }
}

impl Default for PairingClientCertVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientCertVerifier for PairingClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // Only valid inside the secret-gated first-pairing window. The pairing
        // protocol verifies the claimed fingerprint and the secret proof.
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_identity_has_stable_fingerprint() {
        let identity = Identity::generate().unwrap();
        assert_eq!(identity.fingerprint(), identity.fingerprint());
        assert_eq!(
            parse_fingerprint(&identity.fingerprint_hex()).unwrap(),
            identity.fingerprint()
        );
    }

    #[test]
    fn rejects_invalid_fingerprint() {
        assert!(parse_fingerprint("xyz").is_err());
    }
}
