use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid frame: {0}")]
    InvalidFrame(&'static str),
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported frame type 0x{0:02x}")]
    UnsupportedFrame(u8),
    #[error("CBOR error: {0}")]
    Cbor(String),
    #[error("schema error: {0}")]
    Schema(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ProtocolError {
    pub fn cbor(error: impl std::fmt::Display) -> Self {
        Self::Cbor(error.to_string())
    }
}
