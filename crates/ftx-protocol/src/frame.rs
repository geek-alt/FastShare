use std::io::{self, Read, Write};

use ciborium::value::Value;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::canonical::{canonical_metadata, validate_value};
use crate::error::ProtocolError;
use crate::{
    HEADER_LEN, MAGIC, MAX_CONTROL_METADATA, MAX_DATA_METADATA, MAX_DATA_PAYLOAD, VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    Hello = 0x01,
    Capabilities = 0x02,
    OfferBegin = 0x10,
    ManifestEntry = 0x11,
    OfferEnd = 0x12,
    Accept = 0x13,
    Reject = 0x14,
    FileStart = 0x20,
    Data = 0x21,
    Ack = 0x22,
    ResumeQuery = 0x23,
    ResumeState = 0x24,
    FileFinish = 0x25,
    FileVerified = 0x26,
    FileHashMismatch = 0x27,
    FileCommitted = 0x28,
    FileSkipped = 0x29,
    Pause = 0x30,
    Cancel = 0x31,
    TransferFinish = 0x32,
    TransferComplete = 0x33,
    TransferPartial = 0x34,
    TransferFailed = 0x35,
    Ping = 0x40,
    Pong = 0x41,
    Error = 0x7F,
}

impl FrameType {
    pub const ALL: [FrameType; 26] = [
        FrameType::Hello,
        FrameType::Capabilities,
        FrameType::OfferBegin,
        FrameType::ManifestEntry,
        FrameType::OfferEnd,
        FrameType::Accept,
        FrameType::Reject,
        FrameType::FileStart,
        FrameType::Data,
        FrameType::Ack,
        FrameType::ResumeQuery,
        FrameType::ResumeState,
        FrameType::FileFinish,
        FrameType::FileVerified,
        FrameType::FileHashMismatch,
        FrameType::FileCommitted,
        FrameType::FileSkipped,
        FrameType::Pause,
        FrameType::Cancel,
        FrameType::TransferFinish,
        FrameType::TransferComplete,
        FrameType::TransferPartial,
        FrameType::TransferFailed,
        FrameType::Ping,
        FrameType::Pong,
        FrameType::Error,
    ];

    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x01 => Ok(Self::Hello),
            0x02 => Ok(Self::Capabilities),
            0x10 => Ok(Self::OfferBegin),
            0x11 => Ok(Self::ManifestEntry),
            0x12 => Ok(Self::OfferEnd),
            0x13 => Ok(Self::Accept),
            0x14 => Ok(Self::Reject),
            0x20 => Ok(Self::FileStart),
            0x21 => Ok(Self::Data),
            0x22 => Ok(Self::Ack),
            0x23 => Ok(Self::ResumeQuery),
            0x24 => Ok(Self::ResumeState),
            0x25 => Ok(Self::FileFinish),
            0x26 => Ok(Self::FileVerified),
            0x27 => Ok(Self::FileHashMismatch),
            0x28 => Ok(Self::FileCommitted),
            0x29 => Ok(Self::FileSkipped),
            0x30 => Ok(Self::Pause),
            0x31 => Ok(Self::Cancel),
            0x32 => Ok(Self::TransferFinish),
            0x33 => Ok(Self::TransferComplete),
            0x34 => Ok(Self::TransferPartial),
            0x35 => Ok(Self::TransferFailed),
            0x40 => Ok(Self::Ping),
            0x41 => Ok(Self::Pong),
            0x7F => Ok(Self::Error),
            other => Err(ProtocolError::UnsupportedFrame(other)),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn is_control(self) -> bool {
        !matches!(self, FrameType::Data)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Hello => "HELLO",
            Self::Capabilities => "CAPABILITIES",
            Self::OfferBegin => "OFFER_BEGIN",
            Self::ManifestEntry => "MANIFEST_ENTRY",
            Self::OfferEnd => "OFFER_END",
            Self::Accept => "ACCEPT",
            Self::Reject => "REJECT",
            Self::FileStart => "FILE_START",
            Self::Data => "DATA",
            Self::Ack => "ACK",
            Self::ResumeQuery => "RESUME_QUERY",
            Self::ResumeState => "RESUME_STATE",
            Self::FileFinish => "FILE_FINISH",
            Self::FileVerified => "FILE_VERIFIED",
            Self::FileHashMismatch => "FILE_HASH_MISMATCH",
            Self::FileCommitted => "FILE_COMMITTED",
            Self::FileSkipped => "FILE_SKIPPED",
            Self::Pause => "PAUSE",
            Self::Cancel => "CANCEL",
            Self::TransferFinish => "TRANSFER_FINISH",
            Self::TransferComplete => "TRANSFER_COMPLETE",
            Self::TransferPartial => "TRANSFER_PARTIAL",
            Self::TransferFailed => "TRANSFER_FAILED",
            Self::Ping => "PING",
            Self::Pong => "PONG",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub metadata: Vec<u8>,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new<T: Serialize>(
        frame_type: FrameType,
        message: &T,
        payload: Vec<u8>,
    ) -> Result<Self, ProtocolError> {
        let metadata = canonical_metadata(message)?;
        let frame = Self {
            frame_type,
            metadata,
            payload,
        };
        frame.check_limits()?;
        Ok(frame)
    }

    pub fn metadata_value(&self) -> Result<Value, ProtocolError> {
        let value: Value =
            ciborium::from_reader(&self.metadata[..]).map_err(ProtocolError::cbor)?;
        validate_value(&value)?;
        Ok(value)
    }

    pub fn parse<T: DeserializeOwned>(&self) -> Result<T, ProtocolError> {
        let value = self.metadata_value()?;
        let message = value
            .deserialized()
            .map_err(|error| ProtocolError::Schema(error.to_string()))?;
        Ok(message)
    }

    pub fn check_limits(&self) -> Result<(), ProtocolError> {
        if self.frame_type == FrameType::Data {
            if self.metadata.len() > MAX_DATA_METADATA {
                return Err(ProtocolError::InvalidFrame("DATA metadata exceeds 1 KiB"));
            }
            if self.payload.len() > MAX_DATA_PAYLOAD {
                return Err(ProtocolError::InvalidFrame("DATA payload exceeds 4 MiB"));
            }
        } else {
            if self.metadata.len() > MAX_CONTROL_METADATA {
                return Err(ProtocolError::InvalidFrame(
                    "control metadata exceeds 16 KiB",
                ));
            }
            if !self.payload.is_empty() {
                return Err(ProtocolError::InvalidFrame(
                    "control frame must not carry a payload",
                ));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.check_limits()?;
        let metadata_len = u32::try_from(self.metadata.len())
            .map_err(|_| ProtocolError::InvalidFrame("metadata length overflow"))?;
        let payload_len = u32::try_from(self.payload.len())
            .map_err(|_| ProtocolError::InvalidFrame("payload length overflow"))?;
        let mut output = Vec::with_capacity(HEADER_LEN + self.metadata.len() + self.payload.len());
        output.extend_from_slice(&MAGIC);
        output.push(VERSION);
        output.push(self.frame_type.as_u8());
        output.extend_from_slice(&0u16.to_be_bytes());
        output.extend_from_slice(&metadata_len.to_be_bytes());
        output.extend_from_slice(&payload_len.to_be_bytes());
        output.extend_from_slice(&self.metadata);
        output.extend_from_slice(&self.payload);
        Ok(output)
    }

    pub fn decode_prefix(buffer: &[u8]) -> Result<(Self, usize), ProtocolError> {
        if buffer.len() < HEADER_LEN {
            return Err(ProtocolError::InvalidFrame("truncated header"));
        }
        if buffer[0..4] != MAGIC {
            return Err(ProtocolError::InvalidFrame("bad magic"));
        }
        let version = buffer[4];
        if version != VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let frame_type = FrameType::from_u8(buffer[5])?;
        let flags = u16::from_be_bytes([buffer[6], buffer[7]]);
        if flags != 0 {
            return Err(ProtocolError::InvalidFrame("non-zero flags"));
        }
        let metadata_len =
            u32::from_be_bytes([buffer[8], buffer[9], buffer[10], buffer[11]]) as usize;
        let payload_len =
            u32::from_be_bytes([buffer[12], buffer[13], buffer[14], buffer[15]]) as usize;
        let max_metadata = if frame_type == FrameType::Data {
            MAX_DATA_METADATA
        } else {
            MAX_CONTROL_METADATA
        };
        if metadata_len > max_metadata {
            return Err(ProtocolError::InvalidFrame("metadata length exceeds limit"));
        }
        if frame_type == FrameType::Data {
            if payload_len > MAX_DATA_PAYLOAD {
                return Err(ProtocolError::InvalidFrame("payload length exceeds limit"));
            }
        } else if payload_len != 0 {
            return Err(ProtocolError::InvalidFrame(
                "control frame must not carry a payload",
            ));
        }
        let total = HEADER_LEN
            .checked_add(metadata_len)
            .and_then(|value| value.checked_add(payload_len))
            .ok_or(ProtocolError::InvalidFrame("frame length overflow"))?;
        if buffer.len() < total {
            return Err(ProtocolError::InvalidFrame("truncated frame"));
        }
        let metadata = buffer[HEADER_LEN..HEADER_LEN + metadata_len].to_vec();
        let payload =
            buffer[HEADER_LEN + metadata_len..HEADER_LEN + metadata_len + payload_len].to_vec();
        let frame = Self {
            frame_type,
            metadata,
            payload,
        };
        frame.check_limits()?;
        Ok((frame, total))
    }

    pub fn decode(buffer: &[u8]) -> Result<Self, ProtocolError> {
        let (frame, consumed) = Self::decode_prefix(buffer)?;
        if consumed != buffer.len() {
            return Err(ProtocolError::InvalidFrame("trailing bytes after frame"));
        }
        Ok(frame)
    }
}

/// Read one frame from a stream. Returns `None` on a clean EOF before the header.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Frame>, ProtocolError> {
    let mut header = [0u8; HEADER_LEN];
    if !read_exact_or_eof(reader, &mut header)? {
        return Ok(None);
    }
    if header[0..4] != MAGIC {
        return Err(ProtocolError::InvalidFrame("bad magic"));
    }
    if header[4] != VERSION {
        return Err(ProtocolError::UnsupportedVersion(header[4]));
    }
    let frame_type = FrameType::from_u8(header[5])?;
    let flags = u16::from_be_bytes([header[6], header[7]]);
    if flags != 0 {
        return Err(ProtocolError::InvalidFrame("non-zero flags"));
    }
    let metadata_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    let payload_len = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    let max_metadata = if frame_type == FrameType::Data {
        MAX_DATA_METADATA
    } else {
        MAX_CONTROL_METADATA
    };
    if metadata_len > max_metadata {
        return Err(ProtocolError::InvalidFrame("metadata length exceeds limit"));
    }
    if frame_type == FrameType::Data {
        if payload_len > MAX_DATA_PAYLOAD {
            return Err(ProtocolError::InvalidFrame("payload length exceeds limit"));
        }
    } else if payload_len != 0 {
        return Err(ProtocolError::InvalidFrame(
            "control frame must not carry a payload",
        ));
    }
    let mut metadata = vec![0u8; metadata_len];
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut metadata)?;
    reader.read_exact(&mut payload)?;
    let frame = Frame {
        frame_type,
        metadata,
        payload,
    };
    frame.check_limits()?;
    Ok(Some(frame))
}

/// Write one frame to a stream.
pub fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> Result<(), ProtocolError> {
    writer.write_all(&frame.encode()?)?;
    writer.flush()?;
    Ok(())
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buffer: &mut [u8]) -> io::Result<bool> {
    let mut read = 0;
    while read < buffer.len() {
        match reader.read(&mut buffer[read..]) {
            Ok(0) if read == 0 => return Ok(false),
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}
