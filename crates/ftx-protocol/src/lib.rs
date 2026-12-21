//! FTX v1 wire protocol.
//!
//! The normative schema is `16-ftx-v1-normative-appendix.md`; the binary
//! fixtures are `21-ftx-v1-conformance-vectors.md`. This crate implements the
//! frame codec and the v1 message schemas used by the Phase 1 CLI.

pub mod canonical;
pub mod digest;
pub mod error;
pub mod frame;
pub mod messages;

pub use canonical::{canonical_encode, to_value, validate_value};
pub use digest::{manifest_digest, offer_digest, sha256, OfferConfig};
pub use error::ProtocolError;
pub use frame::{read_frame, write_frame, Frame, FrameType};
pub use messages::*;

/// FTX v1 magic bytes.
pub const MAGIC: [u8; 4] = *b"FTX1";
/// FTX v1 protocol version.
pub const VERSION: u8 = 1;
/// Fixed frame header size.
pub const HEADER_LEN: usize = 16;
/// Maximum control-frame metadata.
pub const MAX_CONTROL_METADATA: usize = 16 * 1024;
/// Maximum DATA metadata.
pub const MAX_DATA_METADATA: usize = 1024;
/// Maximum DATA payload.
pub const MAX_DATA_PAYLOAD: usize = 4 * 1024 * 1024;
/// Maximum CBOR nesting depth.
pub const MAX_CBOR_DEPTH: usize = 8;
/// Maximum ordinary CBOR map entries.
pub const MAX_MAP_ENTRIES: usize = 64;
/// Maximum CBOR array entries accepted by the generic parser.
pub const MAX_ARRAY_ENTRIES: usize = 10_000;
/// Maximum text string bytes.
pub const MAX_TEXT_BYTES: usize = 1024;
/// Maximum byte string bytes in metadata.
pub const MAX_BYTES_BYTES: usize = 8 * 1024;
