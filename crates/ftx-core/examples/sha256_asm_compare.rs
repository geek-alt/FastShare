//! Compare RustCrypto's standard `sha2::Sha256` with FTX's serializable
//! `StreamingSha256` over a deterministic 1 GB in-memory buffer.
//!
//! Build with `--features sha2-asm` to opt into sha2's established `asm`
//! feature on Android arm64 (runtime-detected AArch64 SHA-256); without it,
//! Android arm64 uses sha2's default software backend. The feature is a no-op
//! on every other target. Both standard `Sha256` and `StreamingSha256` (via
//! `sha2::compress256`) use whichever backend is compiled in.
//!
//! The 1 GB reference digest below was computed independently with Python
//! 3.12 `hashlib.sha256` (OpenSSL) over the same byte pattern, and the "abc"
//! vector is the NIST FIPS 180-4 example.

use std::time::{Duration, Instant};

use ftx_core::{StreamingSha256, SERIALIZED_LEN, STATE_FORMAT_V1};
use sha2::{Digest, Sha256};

/// Decimal 1 GB.
const TOTAL_BYTES: usize = 1_000_000_000;
/// Update slice size; matches the FTX DATA chunk size.
const UPDATE_BYTES: usize = 4 * 1024 * 1024;
/// Non-block-aligned split for serialize/resume: 400,000,013 % 64 == 13.
const RESUME_AT: usize = 400_000_013;

/// FIPS 180-4 test vector for `b"abc"`.
const KNOWN_ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// Independent Python/OpenSSL reference for `data[i] = (i % 256) as u8` over
/// exactly 1,000,000,000 bytes.
const KNOWN_GB_SHA256: &str = "3ccaf267e1dcae06529a76a4d586e7a4f616b19b2c4da9e8abad6a2d6a6ad13a";

fn deterministic_gb() -> Vec<u8> {
    let pattern: [u8; 256] = std::array::from_fn(|index| index as u8);
    let mut data = vec![0u8; TOTAL_BYTES];
    for chunk in data.chunks_mut(pattern.len()) {
        let len = chunk.len();
        chunk.copy_from_slice(&pattern[..len]);
    }
    data
}

fn hash_standard(data: &[u8]) -> ([u8; 32], Duration) {
    let started = Instant::now();
    let mut hasher = Sha256::new();
    for chunk in data.chunks(UPDATE_BYTES) {
        hasher.update(chunk);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    (digest, started.elapsed())
}

fn hash_streaming(data: &[u8]) -> ([u8; 32], Duration) {
    let started = Instant::now();
    let mut hasher = StreamingSha256::new();
    for chunk in data.chunks(UPDATE_BYTES) {
        hasher.update(chunk);
    }
    let digest = hasher.finalize();
    (digest, started.elapsed())
}

fn hash_streaming_resumed(data: &[u8]) -> ([u8; 32], Duration) {
    let started = Instant::now();
    let mut hasher = StreamingSha256::new();
    for chunk in data[..RESUME_AT].chunks(UPDATE_BYTES) {
        hasher.update(chunk);
    }
    let serialized = hasher.serialize();
    assert_eq!(serialized.len(), SERIALIZED_LEN);
    drop(hasher);

    let mut restored =
        StreamingSha256::deserialize(&serialized).expect("serialized FTX SHA-256 state");
    assert_eq!(
        restored.serialize(),
        serialized,
        "serialized state must round-trip byte-for-byte"
    );
    for chunk in data[RESUME_AT..].chunks(UPDATE_BYTES) {
        restored.update(chunk);
    }
    let digest = restored.finalize();
    (digest, started.elapsed())
}

fn mb_per_s(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 / 1_000_000.0 / elapsed.as_secs_f64()
}

fn main() {
    // Independent known-answer check for both implementations.
    let abc_standard: [u8; 32] = Sha256::digest(b"abc").into();
    let mut abc_streaming = StreamingSha256::new();
    abc_streaming.update(b"abc");
    let abc_streaming = abc_streaming.finalize();
    assert_eq!(hex::encode(abc_standard), KNOWN_ABC_SHA256);
    assert_eq!(hex::encode(abc_streaming), KNOWN_ABC_SHA256);

    assert_eq!(STATE_FORMAT_V1, 1);
    assert_eq!(SERIALIZED_LEN, 105);
    assert_ne!(
        RESUME_AT % 64,
        0,
        "resume must exercise a partial block buffer"
    );

    let data = deterministic_gb();
    let (standard, standard_time) = hash_standard(&data);
    let (streaming, streaming_time) = hash_streaming(&data);
    let (resumed, resumed_time) = hash_streaming_resumed(&data);

    let standard_hex = hex::encode(standard);
    let streaming_hex = hex::encode(streaming);
    let resumed_hex = hex::encode(resumed);
    assert_eq!(standard_hex, KNOWN_GB_SHA256, "sha2::Sha256 mismatch");
    assert_eq!(streaming_hex, KNOWN_GB_SHA256, "StreamingSha256 mismatch");
    assert_eq!(
        resumed_hex, KNOWN_GB_SHA256,
        "serialized/resumed StreamingSha256 mismatch"
    );

    // True only when this build is Android arm64 with the opt-in feature, which
    // is exactly when Cargo enables sha2's `asm` feature in ftx-core.
    let feature_requested = cfg!(feature = "sha2-asm");
    let asm_active = cfg!(all(
        feature = "sha2-asm",
        target_os = "android",
        target_arch = "aarch64"
    ));

    println!(
        concat!(
            "{{\"bytes\":{},\"chunk_bytes\":{},\"resume_at\":{},\"serialized_bytes\":{},",
            "\"target_arch\":\"{}\",\"target_os\":\"{}\",",
            "\"feature_sha2_asm\":{},\"sha2_asm_active\":{},",
            "\"standard_ms\":{:.3},\"standard_mb_s\":{:.3},",
            "\"streaming_ms\":{:.3},\"streaming_mb_s\":{:.3},",
            "\"resume_ms\":{:.3},\"resume_mb_s\":{:.3},",
            "\"standard_sha256\":\"{}\",\"streaming_sha256\":\"{}\",\"resumed_sha256\":\"{}\",",
            "\"known_abc_sha256\":\"{}\",\"expected_sha256\":\"{}\",",
            "\"known_vector_ok\":true,\"verified\":true}}"
        ),
        TOTAL_BYTES,
        UPDATE_BYTES,
        RESUME_AT,
        SERIALIZED_LEN,
        std::env::consts::ARCH,
        std::env::consts::OS,
        feature_requested,
        asm_active,
        standard_time.as_secs_f64() * 1e3,
        mb_per_s(TOTAL_BYTES, standard_time),
        streaming_time.as_secs_f64() * 1e3,
        mb_per_s(TOTAL_BYTES, streaming_time),
        resumed_time.as_secs_f64() * 1e3,
        mb_per_s(TOTAL_BYTES, resumed_time),
        standard_hex,
        streaming_hex,
        resumed_hex,
        KNOWN_ABC_SHA256,
        KNOWN_GB_SHA256,
    );
}
