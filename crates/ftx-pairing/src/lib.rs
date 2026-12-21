//! FastShare Phase 4 pairing.
//!
//! Implements the specification's Option C (secret-gated rendezvous) with a
//! strong improvement over a bare token: the invitation secret authenticates
//! both sides with HMAC proofs over a transcript that binds both SPKI
//! fingerprints, both nonces, both display names, and the expiry. The SAS is
//! derived from the same transcript so a user can detect a MITM that learned
//! the QR code.
//!
//! The transport remains TLS 1.3 with pinned SPKI fingerprints; the pairing
//! handshake runs inside that channel.
//!
//! ## Two-sided SAS confirmation
//!
//! Pairing never prompts the inviter before the joiner can show the SAS.
//! After verifying the joiner's proof, the inviter first writes and flushes an
//! authenticated challenge: a v1 `PairResponse` carrying the transcript-bound
//! inviter proof, both nonces, both names, both fingerprints and the expiry.
//! For v1 wire compatibility its `accepted` field is `true`, but it is only a
//! challenge: the inviter's `confirm` callback has not run yet and no trust
//! may be stored from it. Only after flushing the challenge does the inviter
//! call `confirm`, while the joiner verifies the proof, derives the same SAS
//! from the same transcript and calls its own `confirm` concurrently. Both
//! users can therefore compare the SAS at the same time.
//!
//! Success requires explicit approval from both sides. The inviter writes
//! `PairResult { stored: true }` and returns `Ok` only when its own callback
//! accepted and the joiner's `PairConfirm { accepted: true }` arrived. The
//! joiner returns `Ok` only when its own callback accepted and it read
//! `stored: true`. Either decline stores nothing and fails closed with
//! `PairingError::SasMismatch`. Pre-challenge failures keep the original wire
//! rejection path: invalid proof or an expired invitation still receives
//! `PairResponse { accepted: false, reason }` and yields `Rejected` on the
//! joiner and `InvalidProof` / `Expired` on the inviter. The message types and
//! proofs are unchanged, so old and new v1 inviters and joiners interoperate.

use std::io::{self, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

mod trust;
pub use trust::{TrustStore, TrustedPeer};

/// Invitation lifetime required by the specification.
pub const DEFAULT_LIFETIME_SECONDS: u64 = 120;
/// Upper bound for one pairing frame.
const MAX_FRAME: usize = 64 * 1024;
pub const PROTOCOL_VERSION: u8 = 1;

#[derive(Debug, thiserror::Error)]
pub enum PairingError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid invitation: {0}")]
    InvalidInvitation(String),
    #[error("invitation expired")]
    Expired,
    #[error("invalid pairing message: {0}")]
    InvalidMessage(String),
    #[error("pairing secret proof failed")]
    InvalidProof,
    #[error("peer fingerprint does not match the invitation")]
    FingerprintMismatch,
    #[error("pairing rejected: {0}")]
    Rejected(String),
    #[error("SAS mismatch; pairing aborted")]
    SasMismatch,
    #[error("trust store error: {0}")]
    Storage(#[from] rusqlite::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub host: String,
    pub port: u16,
    pub secret: [u8; 16],
    pub nonce: [u8; 16],
    pub fingerprint: [u8; 32],
    pub expires_at: u64,
    pub name: String,
}

impl Invitation {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        fingerprint: [u8; 32],
        name: impl Into<String>,
    ) -> Self {
        Self::with_lifetime(host, port, fingerprint, name, DEFAULT_LIFETIME_SECONDS)
    }

    pub fn with_lifetime(
        host: impl Into<String>,
        port: u16,
        fingerprint: [u8; 32],
        name: impl Into<String>,
        lifetime_seconds: u64,
    ) -> Self {
        let mut secret = [0u8; 16];
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut secret);
        rand::thread_rng().fill_bytes(&mut nonce);
        Self {
            host: host.into(),
            port,
            secret,
            nonce,
            fingerprint,
            expires_at: now() + lifetime_seconds.max(1),
            name: name.into(),
        }
    }

    pub fn to_uri(&self) -> String {
        format!(
            "ftx://pair?v=1&h={}&p={}&s={}&n={}&f={}&e={}&name={}",
            encode(&self.host),
            self.port,
            URL_SAFE_NO_PAD.encode(self.secret),
            URL_SAFE_NO_PAD.encode(self.nonce),
            URL_SAFE_NO_PAD.encode(self.fingerprint),
            self.expires_at,
            encode(&self.name),
        )
    }

    pub fn parse(uri: &str) -> Result<Self, PairingError> {
        let trimmed = uri.trim();
        let query = trimmed
            .strip_prefix("ftx://pair?")
            .ok_or_else(|| invalid("expected ftx://pair?..."))?;
        let mut host = None;
        let mut port = None;
        let mut secret = None;
        let mut nonce = None;
        let mut fingerprint = None;
        let mut expires_at = None;
        let mut name = None;
        let mut version = None;
        for pair in query.split('&') {
            let (key, value) = pair
                .split_once('=')
                .ok_or_else(|| invalid("malformed query parameter"))?;
            let value = decode(value)?;
            match key {
                "v" => version = Some(value),
                "h" => host = Some(value),
                "p" => port = Some(value.parse::<u16>().map_err(|_| invalid("bad port"))?),
                "s" => secret = Some(decode_array16(&value)?),
                "n" => nonce = Some(decode_array16(&value)?),
                "f" => fingerprint = Some(decode_array32(&value)?),
                "e" => expires_at = Some(value.parse::<u64>().map_err(|_| invalid("bad expiry"))?),
                "name" => name = Some(value),
                other => return Err(invalid(&format!("unknown parameter {other}"))),
            }
        }
        if version.as_deref() != Some("1") {
            return Err(invalid("unsupported invitation version"));
        }
        Ok(Self {
            host: host.ok_or_else(|| invalid("missing host"))?,
            port: port.ok_or_else(|| invalid("missing port"))?,
            secret: secret.ok_or_else(|| invalid("missing secret"))?,
            nonce: nonce.ok_or_else(|| invalid("missing nonce"))?,
            fingerprint: fingerprint.ok_or_else(|| invalid("missing fingerprint"))?,
            expires_at: expires_at.ok_or_else(|| invalid("missing expiry"))?,
            name: name.ok_or_else(|| invalid("missing name"))?,
        })
    }

    pub fn is_expired(&self) -> bool {
        now() > self.expires_at
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingOutcome {
    pub peer_fingerprint: [u8; 32],
    pub peer_name: String,
    pub sas: String,
}

#[derive(Serialize, Deserialize)]
struct PairRequest {
    version: u8,
    joiner_fingerprint: Vec<u8>,
    joiner_name: String,
    joiner_nonce: Vec<u8>,
    proof: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PairResponse {
    version: u8,
    accepted: bool,
    reason: Option<String>,
    inviter_fingerprint: Vec<u8>,
    inviter_name: String,
    inviter_nonce: Vec<u8>,
    proof: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PairConfirm {
    accepted: bool,
}

#[derive(Serialize, Deserialize)]
struct PairResult {
    stored: bool,
}

/// Run the inviter side over an authenticated TLS stream.
///
/// After verifying the joiner's request and proof, this sends and flushes an
/// authenticated challenge before invoking `confirm(&sas)`. The joiner can
/// verify that challenge and display the same SAS while the inviter user is
/// deciding. The inviter returns `Ok` only when `confirm` returns true and the
/// joiner's `PairConfirm` also accepts; either rejection returns
/// `PairingError::SasMismatch` and stores nothing. Invalid proof and expiry
/// keep the original pre-challenge rejection response and errors.
///
/// `peer_fingerprint` must be the SPKI fingerprint of the TLS client
/// certificate. The caller stores the returned peer only after `Ok`.
pub fn inviter<S, F>(
    stream: &mut S,
    invitation: &Invitation,
    inviter_fingerprint: [u8; 32],
    inviter_name: &str,
    peer_fingerprint: [u8; 32],
    confirm: F,
) -> Result<PairingOutcome, PairingError>
where
    S: Read + Write,
    F: FnOnce(&str) -> bool,
{
    let request: PairRequest = read_message(stream)?;
    if request.version != PROTOCOL_VERSION {
        return Err(invalid("unsupported pairing version"));
    }
    let joiner_fingerprint = array32(&request.joiner_fingerprint)?;
    let joiner_nonce = array16(&request.joiner_nonce)?;
    if joiner_fingerprint != peer_fingerprint {
        return Err(PairingError::FingerprintMismatch);
    }
    if invitation.is_expired() {
        reject(
            stream,
            "invitation expired",
            inviter_fingerprint,
            inviter_name,
            invitation,
        )?;
        return Err(PairingError::Expired);
    }
    if request.joiner_name.len() > 128 {
        return Err(invalid("joiner name is too long"));
    }
    let transcript = transcript(
        inviter_fingerprint,
        &invitation.nonce,
        inviter_name,
        &joiner_fingerprint,
        &joiner_nonce,
        &request.joiner_name,
        invitation.expires_at,
    );
    if verify_proof(
        &invitation.secret,
        &transcript,
        b"ftx-pair-joiner",
        &request.proof,
    )
    .is_err()
    {
        reject(
            stream,
            "invalid pairing secret",
            inviter_fingerprint,
            inviter_name,
            invitation,
        )?;
        return Err(PairingError::InvalidProof);
    }

    let sas = derive_sas(&transcript, &invitation.secret);

    // Authenticated challenge. The proof, nonces, names, fingerprints and
    // expiry bind this frame to the transcript, so the joiner can verify the
    // inviter and derive the same SAS before prompting its own user. The v1
    // wire field stays `accepted: true` so existing joiners will proceed to
    // their confirmation callback; it is not final approval. Success below
    // still requires both confirmation callbacks to accept.
    let challenge = PairResponse {
        version: PROTOCOL_VERSION,
        accepted: true,
        reason: None,
        inviter_fingerprint: inviter_fingerprint.to_vec(),
        inviter_name: inviter_name.to_string(),
        inviter_nonce: invitation.nonce.to_vec(),
        proof: proof_keyed(&invitation.secret, &transcript, b"ftx-pair-inviter"),
    };
    write_message(stream, &challenge)?;

    // Only now prompt the inviter user. The joiner side can already show the
    // same SAS, so both callbacks run concurrently instead of deadlocking.
    let own_accept = confirm(&sas);

    let peer_accept = match read_message::<_, PairConfirm>(stream) {
        Ok(confirmation) => confirmation.accepted,
        Err(error) => {
            if !own_accept {
                // Fail closed as a rejection even if the peer disappeared;
                // best effort to tell a still-connected peer it was declined.
                let _ = write_message(stream, &PairResult { stored: false });
                return Err(PairingError::SasMismatch);
            }
            return Err(error);
        }
    };
    let both_accept = own_accept && peer_accept;
    write_message(
        stream,
        &PairResult {
            stored: both_accept,
        },
    )?;
    if !both_accept {
        return Err(PairingError::SasMismatch);
    }
    Ok(PairingOutcome {
        peer_fingerprint: joiner_fingerprint,
        peer_name: request.joiner_name,
        sas,
    })
}

/// Run the joiner side over a TLS stream pinned to the invitation fingerprint.
///
/// The joiner verifies the inviter's authenticated challenge and proof before
/// calling `confirm(&sas)`. It sends its `PairConfirm` decision and returns
/// `Ok` only when its own callback accepted and the inviter's final
/// `PairResult { stored: true }` confirms that both sides approved. A decline
/// on either side fails closed with `PairingError::SasMismatch`; pre-challenge
/// rejections (expired invitation, invalid secret proof) remain
/// `PairingError::Rejected`.
pub fn joiner<S, F>(
    stream: &mut S,
    invitation: &Invitation,
    joiner_fingerprint: [u8; 32],
    joiner_name: &str,
    confirm: F,
) -> Result<PairingOutcome, PairingError>
where
    S: Read + Write,
    F: FnOnce(&str) -> bool,
{
    if joiner_name.len() > 128 {
        return Err(invalid("joiner name is too long"));
    }
    let mut joiner_nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut joiner_nonce);
    let transcript = transcript(
        invitation.fingerprint,
        &invitation.nonce,
        &invitation.name,
        &joiner_fingerprint,
        &joiner_nonce,
        joiner_name,
        invitation.expires_at,
    );
    let request = PairRequest {
        version: PROTOCOL_VERSION,
        joiner_fingerprint: joiner_fingerprint.to_vec(),
        joiner_name: joiner_name.to_string(),
        joiner_nonce: joiner_nonce.to_vec(),
        proof: proof_keyed(&invitation.secret, &transcript, b"ftx-pair-joiner"),
    };
    write_message(stream, &request)?;

    let response: PairResponse = read_message(stream)?;
    if response.version != PROTOCOL_VERSION {
        return Err(invalid("unsupported pairing version"));
    }
    if !response.accepted {
        return Err(PairingError::Rejected(
            response.reason.unwrap_or_else(|| "declined".into()),
        ));
    }
    if array32(&response.inviter_fingerprint)? != invitation.fingerprint
        || array16(&response.inviter_nonce)? != invitation.nonce
        || response.inviter_name != invitation.name
    {
        return Err(PairingError::FingerprintMismatch);
    }
    verify_proof(
        &invitation.secret,
        &transcript,
        b"ftx-pair-inviter",
        &response.proof,
    )?;

    let sas = derive_sas(&transcript, &invitation.secret);
    let accepted = confirm(&sas);
    write_message(stream, &PairConfirm { accepted })?;
    let result: PairResult = read_message(stream)?;
    if !accepted || !result.stored {
        return Err(PairingError::SasMismatch);
    }
    Ok(PairingOutcome {
        peer_fingerprint: invitation.fingerprint,
        peer_name: invitation.name.clone(),
        sas,
    })
}

fn reject<W: Write>(
    stream: &mut W,
    reason: &str,
    inviter_fingerprint: [u8; 32],
    inviter_name: &str,
    invitation: &Invitation,
) -> Result<(), PairingError> {
    let response = PairResponse {
        version: PROTOCOL_VERSION,
        accepted: false,
        reason: Some(reason.into()),
        inviter_fingerprint: inviter_fingerprint.to_vec(),
        inviter_name: inviter_name.to_string(),
        inviter_nonce: invitation.nonce.to_vec(),
        proof: Vec::new(),
    };
    write_message(stream, &response)
}

#[allow(clippy::too_many_arguments)]
fn transcript(
    inviter_fingerprint: [u8; 32],
    inviter_nonce: &[u8; 16],
    inviter_name: &str,
    joiner_fingerprint: &[u8; 32],
    joiner_nonce: &[u8; 16],
    joiner_name: &str,
    expires_at: u64,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(256);
    bytes.extend_from_slice(b"FTX-PAIR-v1");
    for part in [
        inviter_fingerprint.as_slice(),
        inviter_nonce.as_slice(),
        inviter_name.as_bytes(),
        joiner_fingerprint.as_slice(),
        joiner_nonce.as_slice(),
        joiner_name.as_bytes(),
    ] {
        bytes.extend_from_slice(&(part.len() as u32).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    bytes.extend_from_slice(&expires_at.to_be_bytes());
    bytes
}

fn proof_keyed(secret: &[u8; 16], transcript: &[u8], role: &[u8]) -> Vec<u8> {
    let hkdf = Hkdf::<Sha256>::new(Some(transcript), secret);
    let mut key = [0u8; 32];
    hkdf.expand(role, &mut key)
        .expect("32 bytes is a valid HKDF output length");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC accepts any key");
    mac.update(b"ftx-pair-proof-v1");
    mac.update(transcript);
    mac.finalize().into_bytes().to_vec()
}

fn verify_proof(
    secret: &[u8; 16],
    transcript: &[u8],
    role: &[u8],
    proof: &[u8],
) -> Result<(), PairingError> {
    let hkdf = Hkdf::<Sha256>::new(Some(transcript), secret);
    let mut key = [0u8; 32];
    hkdf.expand(role, &mut key)
        .expect("32 bytes is a valid HKDF output length");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC accepts any key");
    mac.update(b"ftx-pair-proof-v1");
    mac.update(transcript);
    mac.verify_slice(proof)
        .map_err(|_| PairingError::InvalidProof)
}

fn derive_sas(transcript: &[u8], secret: &[u8; 16]) -> String {
    let hkdf = Hkdf::<Sha256>::new(Some(transcript), secret);
    let mut bytes = [0u8; 8];
    hkdf.expand(b"ftx-pair-sas-v1", &mut bytes)
        .expect("8 bytes is a valid HKDF output length");
    // Crockford base32, 10 characters = 50 bits.
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut value = u64::from_be_bytes(bytes);
    let mut characters = [b'0'; 10];
    for index in (0..10).rev() {
        characters[index] = ALPHABET[(value & 31) as usize];
        value >>= 5;
    }
    let text = String::from_utf8_lossy(&characters).into_owned();
    format!("{}-{}", &text[..5], &text[5..])
}

fn write_message<W: Write, T: Serialize>(stream: &mut W, message: &T) -> Result<(), PairingError> {
    let mut bytes = Vec::new();
    ciborium::into_writer(message, &mut bytes)
        .map_err(|error| invalid(&format!("encode failed: {error}")))?;
    if bytes.len() > MAX_FRAME {
        return Err(invalid("pairing message is too large"));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

fn read_message<R: Read, T: DeserializeOwned>(stream: &mut R) -> Result<T, PairingError> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(invalid("invalid pairing message length"));
    }
    let mut bytes = vec![0u8; length];
    stream.read_exact(&mut bytes)?;
    ciborium::from_reader(&bytes[..]).map_err(|error| invalid(&format!("decode failed: {error}")))
}

fn encode(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

fn decode(value: &str) -> Result<String, PairingError> {
    percent_decode_str(value)
        .decode_utf8()
        .map(|value| value.into_owned())
        .map_err(|_| invalid("invalid UTF-8 in invitation"))
}

fn decode_array16(value: &str) -> Result<[u8; 16], PairingError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| invalid("invalid base64"))?;
    bytes.try_into().map_err(|_| invalid("expected 16 bytes"))
}

fn decode_array32(value: &str) -> Result<[u8; 32], PairingError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| invalid("invalid base64"))?;
    bytes.try_into().map_err(|_| invalid("expected 32 bytes"))
}

fn array16(bytes: &[u8]) -> Result<[u8; 16], PairingError> {
    bytes.try_into().map_err(|_| invalid("expected 16 bytes"))
}

fn array32(bytes: &[u8]) -> Result<[u8; 32], PairingError> {
    bytes.try_into().map_err(|_| invalid("expected 32 bytes"))
}

fn invalid(message: &str) -> PairingError {
    PairingError::InvalidMessage(message.into())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Hex form used in mDNS TXT records.
pub fn fingerprint_hex(fingerprint: [u8; 32]) -> String {
    hex::encode(fingerprint)
}

pub fn parse_fingerprint_hex(value: &str) -> Option<[u8; 32]> {
    let cleaned: String = value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect();
    if cleaned.len() != 64 {
        return None;
    }
    let bytes = hex::decode(cleaned).ok()?;
    bytes.try_into().ok()
}
