use std::fs;
use std::path::PathBuf;

use ftx_protocol::*;

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("21-ftx-v1-conformance-vectors.md")
}

fn backticks(line: &str) -> Vec<&str> {
    let mut values = Vec::new();
    let mut rest = line;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        if let Some(end) = rest.find('`') {
            values.push(&rest[..end]);
            rest = &rest[end + 1..];
        } else {
            break;
        }
    }
    values
}

fn parse_frame_vectors(markdown: &str) -> Vec<(String, u8, String)> {
    let mut result = Vec::new();
    let mut current: Option<(String, u8)> = None;
    for line in markdown.lines() {
        if line.starts_with("### 3.") {
            let values = backticks(line);
            if values.len() >= 2 {
                let name = values[0].to_string();
                let code = u8::from_str_radix(
                    values[1].trim_start_matches("0x").trim_start_matches("0X"),
                    16,
                )
                .expect("frame code");
                current = Some((name, code));
            }
        } else if let Some((name, code)) = &current {
            if line.starts_with("| Full frame |") {
                let values = backticks(line);
                if let Some(hex) = values.first() {
                    result.push((name.clone(), *code, hex.to_string()));
                }
                current = None;
            }
        }
    }
    result
}

fn parse_invalid_vectors(markdown: &str) -> Vec<(String, String, String)> {
    let mut result = Vec::new();
    let mut in_invalid = false;
    for line in markdown.lines() {
        if line.starts_with("## 4. Invalid vectors") {
            in_invalid = true;
            continue;
        }
        if in_invalid && line.starts_with("## ") {
            break;
        }
        if !in_invalid || !line.starts_with('|') || line.contains("---") {
            continue;
        }
        let columns: Vec<&str> = line.split('|').map(str::trim).collect();
        if columns.len() < 6 {
            continue;
        }
        let name = columns[1].trim_matches('`');
        let hex = columns[3].trim_matches('`');
        let error = columns[4].trim_matches('`');
        if name == "Name" || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        result.push((name.to_string(), hex.to_string(), error.to_string()));
    }
    result
}

fn parse_by_name(name: &str, frame: &Frame) {
    match name {
        "HELLO" => {
            frame.parse::<Hello>().unwrap();
        }
        "CAPABILITIES" => {
            frame.parse::<Capabilities>().unwrap();
        }
        "OFFER_BEGIN" => {
            frame.parse::<OfferBegin>().unwrap();
        }
        "MANIFEST_ENTRY" => {
            frame.parse::<ManifestEntry>().unwrap();
        }
        "OFFER_END" => {
            frame.parse::<OfferEnd>().unwrap();
        }
        "ACCEPT" => {
            frame.parse::<Accept>().unwrap();
        }
        "REJECT" => {
            frame.parse::<Reject>().unwrap();
        }
        "FILE_START" => {
            frame.parse::<FileStart>().unwrap();
        }
        "DATA" => {
            frame.parse::<Data>().unwrap();
        }
        "ACK" => {
            frame.parse::<Ack>().unwrap();
        }
        "RESUME_QUERY" => {
            frame.parse::<ResumeQuery>().unwrap();
        }
        "RESUME_STATE" => {
            frame.parse::<ResumeState>().unwrap();
        }
        "FILE_FINISH" => {
            frame.parse::<FileFinish>().unwrap();
        }
        "FILE_VERIFIED" => {
            frame.parse::<FileVerified>().unwrap();
        }
        "FILE_HASH_MISMATCH" => {
            frame.parse::<FileHashMismatch>().unwrap();
        }
        "FILE_COMMITTED" => {
            frame.parse::<FileCommitted>().unwrap();
        }
        "FILE_SKIPPED" => {
            frame.parse::<FileSkipped>().unwrap();
        }
        "PAUSE" => {
            frame.parse::<Pause>().unwrap();
        }
        "CANCEL" => {
            frame.parse::<Cancel>().unwrap();
        }
        "TRANSFER_FINISH" => {
            frame.parse::<TransferFinish>().unwrap();
        }
        "TRANSFER_COMPLETE" => {
            frame.parse::<TransferComplete>().unwrap();
        }
        "TRANSFER_PARTIAL" => {
            frame.parse::<TransferPartial>().unwrap();
        }
        "TRANSFER_FAILED" => {
            frame.parse::<TransferFailed>().unwrap();
        }
        "PING" => {
            frame.parse::<Ping>().unwrap();
        }
        "PONG" => {
            frame.parse::<Pong>().unwrap();
        }
        "ERROR" => {
            frame.parse::<Error>().unwrap();
        }
        other => panic!("unexpected frame name {other}"),
    }
}

#[test]
fn every_generated_frame_decodes_and_reencodes_canonically() {
    let markdown = fs::read_to_string(fixture_path()).expect("read fixtures");
    let vectors = parse_frame_vectors(&markdown);
    assert_eq!(vectors.len(), 26, "expected all 26 frame vectors");
    for (name, code, hex) in vectors {
        let bytes = hex::decode(&hex).expect("hex");
        let frame = Frame::decode(&bytes).unwrap_or_else(|error| {
            panic!("{name} failed to decode: {error}");
        });
        assert_eq!(frame.frame_type.as_u8(), code, "{name} type code");
        let value = frame
            .metadata_value()
            .unwrap_or_else(|error| panic!("{name} metadata invalid: {error}"));
        let canonical = canonical_encode(&value).expect("canonical encode");
        assert_eq!(
            canonical, frame.metadata,
            "{name} metadata is not canonical"
        );
        parse_by_name(&name, &frame);
        assert_eq!(Frame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }
}

#[test]
fn invalid_vectors_are_rejected() {
    let markdown = fs::read_to_string(fixture_path()).expect("read fixtures");
    let vectors = parse_invalid_vectors(&markdown);
    assert_eq!(vectors.len(), 10, "expected all invalid vectors");
    for (name, hex, expected) in vectors {
        let bytes = hex::decode(&hex).expect("hex");
        let result = Frame::decode(&bytes).and_then(|frame| {
            frame.metadata_value()?;
            Ok(frame)
        });
        match expected.as_str() {
            "UNSUPPORTED_VERSION" => assert!(
                matches!(result, Err(ProtocolError::UnsupportedVersion(_))),
                "{name} should be an unsupported version, got {result:?}"
            ),
            "UNSUPPORTED_FRAME" => assert!(
                matches!(result, Err(ProtocolError::UnsupportedFrame(_))),
                "{name} should be an unsupported frame, got {result:?}"
            ),
            "INVALID_FRAME" => {
                assert!(result.is_err(), "{name} should be rejected, got {result:?}")
            }
            other => panic!("unexpected expected error {other}"),
        }
    }
}

#[test]
fn frame_type_count_and_codes_are_stable() {
    assert_eq!(FrameType::ALL.len(), 26);
    for frame_type in FrameType::ALL {
        assert_eq!(FrameType::from_u8(frame_type.as_u8()).unwrap(), frame_type);
    }
}
