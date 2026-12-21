//! Cross-platform path validation for FTX v1 (`17-path-and-filename-rules.md`).

use std::collections::HashSet;
use unicode_normalization::UnicodeNormalization;

pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_SEGMENT_BYTES: usize = 255;
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Android,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPath {
    pub normalized: String,
    pub segments: Vec<String>,
}

impl ValidatedPath {
    pub fn as_str(&self) -> &str {
        &self.normalized
    }

    pub fn file_name(&self) -> &str {
        self.segments.last().map(String::as_str).unwrap_or("")
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path is empty")]
    Empty,
    #[error("path is absolute")]
    Absolute,
    #[error("path contains a traversal segment")]
    Traversal,
    #[error("path contains an empty segment")]
    EmptySegment,
    #[error("path exceeds {MAX_PATH_BYTES} bytes")]
    TooLong,
    #[error("path segment exceeds {MAX_SEGMENT_BYTES} bytes")]
    SegmentTooLong,
    #[error("path exceeds {MAX_DEPTH} segments")]
    TooDeep,
    #[error("path contains a control character")]
    ControlCharacter,
    #[error("path contains a bidirectional control character")]
    BidiControl,
    #[error("path contains a Windows-reserved character")]
    ReservedCharacter,
    #[error("path uses a Windows-reserved name")]
    ReservedName,
    #[error("path segment ends with a dot or space")]
    TrailingDotOrSpace,
    #[error("path collides with another path")]
    Collision,
    #[error("path contains a NUL byte")]
    Nul,
}

pub fn validate_relative_path(path: &str, platform: Platform) -> Result<ValidatedPath, PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    if path.contains('\0') {
        return Err(PathError::Nul);
    }
    if path.starts_with('/') || path.starts_with('\\') || has_drive_prefix(path) {
        return Err(PathError::Absolute);
    }
    if path.contains('\\') {
        return Err(PathError::ReservedCharacter);
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong);
    }

    let normalized: String = path.nfc().collect();
    let segments: Vec<&str> = normalized.split('/').collect();
    if segments.len() > MAX_DEPTH {
        return Err(PathError::TooDeep);
    }

    let mut owned = Vec::with_capacity(segments.len());
    for segment in segments {
        if segment.is_empty() {
            return Err(PathError::EmptySegment);
        }
        if segment == "." || segment == ".." {
            return Err(PathError::Traversal);
        }
        if segment.len() > MAX_SEGMENT_BYTES {
            return Err(PathError::SegmentTooLong);
        }
        if segment.chars().any(char::is_control) {
            return Err(PathError::ControlCharacter);
        }
        if segment.chars().any(is_bidi_control) {
            return Err(PathError::BidiControl);
        }
        if segment
            .chars()
            .any(|character| matches!(character, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        {
            return Err(PathError::ReservedCharacter);
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(PathError::TrailingDotOrSpace);
        }
        if platform == Platform::Windows && is_reserved_name(segment) {
            return Err(PathError::ReservedName);
        }
        owned.push(segment.to_string());
    }

    Ok(ValidatedPath {
        normalized,
        segments: owned,
    })
}

/// Validate a set of relative paths and reject exact, case, and file/directory collisions.
pub fn validate_path_set<'a, I>(
    paths: I,
    platform: Platform,
) -> Result<Vec<ValidatedPath>, PathError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen: HashSet<Vec<String>> = HashSet::new();
    let mut validated = Vec::new();
    for path in paths {
        let path = validate_relative_path(path, platform)?;
        let folded: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.to_lowercase())
            .collect();
        for existing in &seen {
            if is_prefix(existing, &folded) || is_prefix(&folded, existing) {
                return Err(PathError::Collision);
            }
        }
        if !seen.insert(folded) {
            return Err(PathError::Collision);
        }
        validated.push(path);
    }
    Ok(validated)
}

fn is_prefix(left: &[String], right: &[String]) -> bool {
    left.len() <= right.len() && left.iter().zip(right).all(|(a, b)| a == b)
}

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_reserved_name(segment: &str) -> bool {
    let base = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_path() {
        let path = validate_relative_path("Photos/cat.jpg", Platform::Windows).unwrap();
        assert_eq!(path.as_str(), "Photos/cat.jpg");
        assert_eq!(path.file_name(), "cat.jpg");
    }

    #[test]
    fn rejects_traversal() {
        assert_eq!(
            validate_relative_path("../secret", Platform::Android),
            Err(PathError::Traversal)
        );
        assert_eq!(
            validate_relative_path("a/../b", Platform::Android),
            Err(PathError::Traversal)
        );
    }

    #[test]
    fn rejects_absolute_and_drive_paths() {
        assert_eq!(
            validate_relative_path("/etc/passwd", Platform::Android),
            Err(PathError::Absolute)
        );
        assert_eq!(
            validate_relative_path("C:\\Windows", Platform::Windows),
            Err(PathError::Absolute)
        );
    }

    #[test]
    fn rejects_windows_reserved_names_and_characters() {
        assert_eq!(
            validate_relative_path("CON.txt", Platform::Windows),
            Err(PathError::ReservedName)
        );
        assert_eq!(
            validate_relative_path("foo:bar.txt", Platform::Windows),
            Err(PathError::ReservedCharacter)
        );
        assert_eq!(
            validate_relative_path("foo.", Platform::Windows),
            Err(PathError::TrailingDotOrSpace)
        );
    }

    #[test]
    fn rejects_empty_segments_and_controls() {
        assert_eq!(
            validate_relative_path("a//b", Platform::Android),
            Err(PathError::EmptySegment)
        );
        assert_eq!(
            validate_relative_path("a/\u{0007}b", Platform::Android),
            Err(PathError::ControlCharacter)
        );
        assert_eq!(
            validate_relative_path("a/\u{202E}b", Platform::Android),
            Err(PathError::BidiControl)
        );
    }

    #[test]
    fn rejects_case_and_prefix_collisions() {
        assert_eq!(
            validate_path_set(["Photo.jpg", "photo.jpg"], Platform::Windows),
            Err(PathError::Collision)
        );
        assert_eq!(
            validate_path_set(["a", "a/b"], Platform::Android),
            Err(PathError::Collision)
        );
    }

    #[test]
    fn normalizes_nfc() {
        let decomposed = "cafe\u{0301}.txt";
        let path = validate_relative_path(decomposed, Platform::Android).unwrap();
        assert_eq!(path.as_str(), "caf\u{00e9}.txt");
    }
}
