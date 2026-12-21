use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

use crate::canonical::canonical_metadata;
use crate::error::ProtocolError;
use crate::messages::{Bytes, ManifestEntry};

/// SHA-256 over arbitrary bytes.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// SHA-256 over the concatenation of the canonical `MANIFEST_ENTRY` metadata.
pub fn manifest_digest(entries: &[ManifestEntry]) -> Result<Bytes, ProtocolError> {
    let mut hasher = Sha256::new();
    for entry in entries {
        let encoded = canonical_metadata(entry)?;
        hasher.update(encoded);
    }
    Ok(ByteBuf::from(hasher.finalize().to_vec()))
}

/// The semantic offer configuration bound by `offer_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferConfig {
    pub transfer_id: Bytes,
    pub entry_count: u16,
    pub total_bytes: u64,
    pub manifest_version: u16,
    pub root_mode: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_name: Option<String>,
    pub collision_policy: u8,
    pub manifest_digest: Bytes,
}

/// SHA-256 over the canonical offer configuration.
pub fn offer_digest(config: &OfferConfig) -> Result<Bytes, ProtocolError> {
    let encoded = canonical_metadata(config)?;
    Ok(ByteBuf::from(sha256(&encoded).to_vec()))
}
