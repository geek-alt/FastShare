use std::collections::HashSet;

use ciborium::value::Value;
use serde::Serialize;

use crate::error::ProtocolError;
use crate::{MAX_ARRAY_ENTRIES, MAX_BYTES_BYTES, MAX_CBOR_DEPTH, MAX_MAP_ENTRIES, MAX_TEXT_BYTES};

/// Serialize a typed value into a CBOR `Value`.
pub fn to_value<T: Serialize>(value: &T) -> Result<Value, ProtocolError> {
    let mut buffer = Vec::new();
    ciborium::into_writer(value, &mut buffer).map_err(ProtocolError::cbor)?;
    let value: Value = ciborium::from_reader(&buffer[..]).map_err(ProtocolError::cbor)?;
    Ok(value)
}

/// Encode a `Value` using the deterministic canonical form from RFC 8949.
pub fn canonical_encode(value: &Value) -> Result<Vec<u8>, ProtocolError> {
    let mut output = Vec::new();
    encode_into(value, &mut output)?;
    Ok(output)
}

/// Encode a typed value directly to canonical CBOR.
pub fn canonical_metadata<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    canonical_encode(&to_value(value)?)
}

fn encode_into(value: &Value, output: &mut Vec<u8>) -> Result<(), ProtocolError> {
    match value {
        Value::Integer(integer) => {
            let integer = i128::from(*integer);
            if integer >= 0 {
                let value = u64::try_from(integer)
                    .map_err(|_| ProtocolError::Schema("integer too large".into()))?;
                head(0, value, output);
            } else {
                let magnitude = (-1 - integer) as u128;
                let value = u64::try_from(magnitude)
                    .map_err(|_| ProtocolError::Schema("negative integer too large".into()))?;
                head(1, value, output);
            }
        }
        Value::Bytes(bytes) => {
            head(2, bytes.len() as u64, output);
            output.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            head(3, text.len() as u64, output);
            output.extend_from_slice(text.as_bytes());
        }
        Value::Array(items) => {
            head(4, items.len() as u64, output);
            for item in items {
                encode_into(item, output)?;
            }
        }
        Value::Map(entries) => {
            head(5, entries.len() as u64, output);
            let mut encoded = Vec::with_capacity(entries.len());
            for (key, value) in entries {
                let mut key_bytes = Vec::new();
                encode_into(key, &mut key_bytes)?;
                let mut value_bytes = Vec::new();
                encode_into(value, &mut value_bytes)?;
                encoded.push((key_bytes, value_bytes));
            }
            encoded.sort_by(|left, right| {
                left.0
                    .len()
                    .cmp(&right.0.len())
                    .then_with(|| left.0.cmp(&right.0))
            });
            for (key, value) in encoded {
                output.extend_from_slice(&key);
                output.extend_from_slice(&value);
            }
        }
        Value::Bool(value) => output.push(if *value { 0xf5 } else { 0xf4 }),
        Value::Null => output.push(0xf6),
        Value::Tag(_, _) => {
            return Err(ProtocolError::Schema("CBOR tags are not allowed".into()));
        }
        Value::Float(_) => {
            return Err(ProtocolError::Schema("CBOR floats are not allowed".into()));
        }
        _ => {
            return Err(ProtocolError::Schema("unsupported CBOR value".into()));
        }
    }
    Ok(())
}

fn head(major: u8, value: u64, output: &mut Vec<u8>) {
    if value < 24 {
        output.push((major << 5) | value as u8);
    } else if value <= u8::MAX as u64 {
        output.push((major << 5) | 24);
        output.push(value as u8);
    } else if value <= u16::MAX as u64 {
        output.push((major << 5) | 25);
        output.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        output.push((major << 5) | 26);
        output.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        output.push((major << 5) | 27);
        output.extend_from_slice(&value.to_be_bytes());
    }
}

/// Validate the generic CBOR shape limits and reject duplicate map keys.
pub fn validate_value(value: &Value) -> Result<(), ProtocolError> {
    validate_at(value, 0)
}

fn validate_at(value: &Value, depth: usize) -> Result<(), ProtocolError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(ProtocolError::Schema("CBOR nesting too deep".into()));
    }
    match value {
        Value::Bytes(bytes) => {
            if bytes.len() > MAX_BYTES_BYTES {
                return Err(ProtocolError::Schema("CBOR byte string too large".into()));
            }
        }
        Value::Text(text) => {
            if text.len() > MAX_TEXT_BYTES {
                return Err(ProtocolError::Schema("CBOR text string too large".into()));
            }
        }
        Value::Array(items) => {
            if items.len() > MAX_ARRAY_ENTRIES {
                return Err(ProtocolError::Schema("CBOR array too large".into()));
            }
            for item in items {
                validate_at(item, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            if entries.len() > MAX_MAP_ENTRIES {
                return Err(ProtocolError::Schema("CBOR map too large".into()));
            }
            let mut keys = HashSet::with_capacity(entries.len());
            for (key, item) in entries {
                if !matches!(key, Value::Text(_)) {
                    return Err(ProtocolError::Schema("CBOR map key is not text".into()));
                }
                let key_bytes = canonical_encode(key)?;
                if !keys.insert(key_bytes) {
                    return Err(ProtocolError::Schema("duplicate CBOR map key".into()));
                }
                validate_at(item, depth + 1)?;
            }
        }
        Value::Tag(_, _) => {
            return Err(ProtocolError::Schema("CBOR tags are not allowed".into()));
        }
        Value::Float(_) => {
            return Err(ProtocolError::Schema("CBOR floats are not allowed".into()));
        }
        Value::Integer(_) | Value::Bool(_) | Value::Null => {}
        _ => {
            return Err(ProtocolError::Schema("unsupported CBOR value".into()));
        }
    }
    Ok(())
}
