//! A serializable SHA-256 state for durable resume.
//!
//! `sha2` does not expose serialization, so this wraps its public
//! `compress256` block function with the standard state/buffer/length layout
//! documented in `06 §7` (105 bytes).

use sha2::compress256;
use sha2::digest::generic_array::GenericArray;
use sha2::digest::typenum::U64;

const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub const STATE_FORMAT_V1: u16 = 1;
pub const SERIALIZED_LEN: usize = 32 + 64 + 1 + 8;

const BLOCK_LEN: usize = 64;
/// Whole blocks copied into one bounded stack batch before calling
/// `sha2::compress256`. Batching amortizes per-call backend dispatch and state
/// load/store on large payloads; the temporary is fixed at 2 KiB.
const BLOCKS_PER_BATCH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamingSha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Default for StreamingSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSha256 {
    pub fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if data.is_empty() {
            return;
        }

        // A deserialized state may carry a full block in its buffer. The
        // original update compresses it before consuming non-empty input.
        if self.buffer_len == BLOCK_LEN {
            compress_block(&mut self.state, &self.buffer);
            self.buffer = [0u8; BLOCK_LEN];
            self.buffer_len = 0;
        }

        if self.buffer_len != 0 {
            let remaining = BLOCK_LEN - self.buffer_len;
            if data.len() < remaining {
                // Keep the prior backing bytes after the new partial data.
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..].copy_from_slice(&data[..remaining]);
            compress_block(&mut self.state, &self.buffer);
            self.buffer = [0u8; BLOCK_LEN];
            self.buffer_len = 0;
            data = &data[remaining..];
        }

        if data.len() >= BLOCK_LEN {
            let mut blocks = [GenericArray::<u8, U64>::default(); BLOCKS_PER_BATCH];
            while data.len() >= BLOCK_LEN {
                let count = (data.len() / BLOCK_LEN).min(BLOCKS_PER_BATCH);
                for (slot, chunk) in blocks[..count]
                    .iter_mut()
                    .zip(data[..count * BLOCK_LEN].chunks_exact(BLOCK_LEN))
                {
                    slot.copy_from_slice(chunk);
                }
                compress256(&mut self.state, &blocks[..count]);
                data = &data[count * BLOCK_LEN..];
            }
            // A compressed whole block always leaves a zeroed backing buffer,
            // even when that block came from a previously serialized state.
            self.buffer = [0u8; BLOCK_LEN];
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    pub fn finalize(&self) -> [u8; 32] {
        let mut state = self.state;
        let mut buffer = self.buffer;
        let mut buffer_len = self.buffer_len;
        let total_bits = self.total_len.wrapping_mul(8);

        // A deserialized state may have a full block buffered. Compress it
        // before writing the padding block instead of indexing past the buffer.
        if buffer_len == BLOCK_LEN {
            compress_block(&mut state, &buffer);
            buffer = [0u8; BLOCK_LEN];
            buffer_len = 0;
        }

        buffer[buffer_len] = 0x80;
        buffer_len += 1;
        if buffer_len > 56 {
            buffer[buffer_len..].fill(0);
            compress_block(&mut state, &buffer);
            buffer = [0u8; 64];
        } else {
            buffer[buffer_len..56].fill(0);
        }
        buffer[56..64].copy_from_slice(&total_bits.to_be_bytes());
        compress_block(&mut state, &buffer);

        let mut output = [0u8; 32];
        for (index, word) in state.iter().enumerate() {
            output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        output
    }

    /// Serialize the 105-byte v1 state (state, buffer, buffer length, total length).
    pub fn serialize(&self) -> [u8; SERIALIZED_LEN] {
        let mut output = [0u8; SERIALIZED_LEN];
        for (index, word) in self.state.iter().enumerate() {
            output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        output[32..96].copy_from_slice(&self.buffer);
        output[96] = self.buffer_len as u8;
        output[97..105].copy_from_slice(&self.total_len.to_be_bytes());
        output
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, ShaStateError> {
        if bytes.len() != SERIALIZED_LEN {
            return Err(ShaStateError::InvalidLength(bytes.len()));
        }
        let mut state = [0u32; 8];
        for (index, word) in state.iter_mut().enumerate() {
            *word = u32::from_be_bytes([
                bytes[index * 4],
                bytes[index * 4 + 1],
                bytes[index * 4 + 2],
                bytes[index * 4 + 3],
            ]);
        }
        let mut buffer = [0u8; 64];
        buffer.copy_from_slice(&bytes[32..96]);
        let buffer_len = bytes[96] as usize;
        if buffer_len > 64 {
            return Err(ShaStateError::InvalidBufferLength(buffer_len));
        }
        let mut total = [0u8; 8];
        total.copy_from_slice(&bytes[97..105]);
        Ok(Self {
            state,
            buffer,
            buffer_len,
            total_len: u64::from_be_bytes(total),
        })
    }
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let block = GenericArray::<u8, U64>::from_slice(block);
    compress256(state, std::slice::from_ref(block));
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ShaStateError {
    #[error("SHA-256 state has invalid length {0}")]
    InvalidLength(usize),
    #[error("SHA-256 state has invalid buffer length {0}")]
    InvalidBufferLength(usize),
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::digest::generic_array::GenericArray;
    use sha2::digest::typenum::U64;
    use sha2::{compress256, Digest, Sha256};

    /// Test-only copy of the original per-block update/finalize behavior. It
    /// is the differential oracle for exact 105-byte V1 serialization and for
    /// backing-buffer bytes that are not consumed by the hash.
    #[derive(Clone)]
    struct LegacyStreamingSha256 {
        state: [u32; 8],
        buffer: [u8; 64],
        buffer_len: usize,
        total_len: u64,
    }

    impl LegacyStreamingSha256 {
        fn new() -> Self {
            Self {
                state: INITIAL_STATE,
                buffer: [0u8; 64],
                buffer_len: 0,
                total_len: 0,
            }
        }

        fn deserialize(bytes: &[u8]) -> Self {
            assert_eq!(bytes.len(), SERIALIZED_LEN);
            let mut state = [0u32; 8];
            for (index, word) in state.iter_mut().enumerate() {
                *word = u32::from_be_bytes([
                    bytes[index * 4],
                    bytes[index * 4 + 1],
                    bytes[index * 4 + 2],
                    bytes[index * 4 + 3],
                ]);
            }
            let mut buffer = [0u8; 64];
            buffer.copy_from_slice(&bytes[32..96]);
            let buffer_len = bytes[96] as usize;
            assert!(buffer_len <= 64);
            let mut total = [0u8; 8];
            total.copy_from_slice(&bytes[97..105]);
            Self {
                state,
                buffer,
                buffer_len,
                total_len: u64::from_be_bytes(total),
            }
        }

        fn update(&mut self, mut data: &[u8]) {
            self.total_len = self.total_len.wrapping_add(data.len() as u64);
            while !data.is_empty() {
                let remaining = 64 - self.buffer_len;
                let take = remaining.min(data.len());
                self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
                self.buffer_len += take;
                data = &data[take..];
                if self.buffer_len == 64 {
                    self.compress_buffer();
                }
            }
        }

        fn compress_buffer(&mut self) {
            let block = GenericArray::<u8, U64>::clone_from_slice(&self.buffer);
            compress256(&mut self.state, &[block]);
            self.buffer = [0u8; 64];
            self.buffer_len = 0;
        }

        fn finalize(&self) -> [u8; 32] {
            assert!(
                self.buffer_len < 64,
                "legacy finalize expects < 64 buffered bytes"
            );
            let mut state = self.state;
            let mut buffer = self.buffer;
            let mut buffer_len = self.buffer_len;
            let total_bits = self.total_len.wrapping_mul(8);

            buffer[buffer_len] = 0x80;
            buffer_len += 1;
            if buffer_len > 56 {
                buffer[buffer_len..].fill(0);
                let block = GenericArray::<u8, U64>::clone_from_slice(&buffer);
                compress256(&mut state, &[block]);
                buffer = [0u8; 64];
            } else {
                buffer[buffer_len..56].fill(0);
            }
            buffer[56..64].copy_from_slice(&total_bits.to_be_bytes());
            let block = GenericArray::<u8, U64>::clone_from_slice(&buffer);
            compress256(&mut state, &[block]);

            let mut output = [0u8; 32];
            for (index, word) in state.iter().enumerate() {
                output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
            }
            output
        }

        fn serialize(&self) -> [u8; SERIALIZED_LEN] {
            let mut output = [0u8; SERIALIZED_LEN];
            for (index, word) in self.state.iter().enumerate() {
                output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
            }
            output[32..96].copy_from_slice(&self.buffer);
            output[96] = self.buffer_len as u8;
            output[97..105].copy_from_slice(&self.total_len.to_be_bytes());
            output
        }
    }

    fn pattern(len: usize, seed: u32) -> Vec<u8> {
        (0..len)
            .map(|index| {
                ((index as u32)
                    .wrapping_mul(37)
                    .wrapping_add(seed.wrapping_mul(101))
                    .wrapping_add((index >> 8) as u32)
                    & 0xff) as u8
            })
            .collect()
    }

    fn assert_same_serialization(
        fast: &StreamingSha256,
        legacy: &LegacyStreamingSha256,
        context: &str,
    ) {
        assert_eq!(
            fast.serialize(),
            legacy.serialize(),
            "105-byte V1 state mismatch: {context}"
        );
    }

    struct TestRng(u64);

    impl TestRng {
        fn new(seed: u64) -> Self {
            Self(seed | 1)
        }

        fn next_u64(&mut self) -> u64 {
            let mut value = self.0;
            value ^= value >> 12;
            value ^= value << 25;
            value ^= value >> 27;
            self.0 = value;
            value.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, bound: u64) -> usize {
            if bound <= 1 {
                0
            } else {
                (self.next_u64() % bound) as usize
            }
        }
    }

    #[test]
    fn matches_one_shot_for_lengths() {
        for length in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 1024, 10_000] {
            let data: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
            let mut streaming = StreamingSha256::new();
            streaming.update(&data);
            let expected = Sha256::digest(&data);
            assert_eq!(
                streaming.finalize().to_vec(),
                expected.to_vec(),
                "length {length}"
            );
        }
    }

    #[test]
    fn roundtrips_serialized_state() {
        let data: Vec<u8> = (0..2048).map(|index| (index % 251) as u8).collect();
        let mut streaming = StreamingSha256::new();
        streaming.update(&data[..777]);
        let state = streaming.serialize();
        let mut restored = StreamingSha256::deserialize(&state).unwrap();
        restored.update(&data[777..]);
        assert_eq!(restored.finalize().to_vec(), Sha256::digest(&data).to_vec());
    }

    #[test]
    fn rejects_bad_state_lengths() {
        assert_eq!(
            StreamingSha256::deserialize(&[0u8; 10]),
            Err(ShaStateError::InvalidLength(10))
        );
    }

    #[test]
    fn zero_size_updates_preserve_exact_state_and_hash() {
        assert_eq!(SERIALIZED_LEN, 105);
        let mut fast = StreamingSha256::new();
        let mut legacy = LegacyStreamingSha256::new();
        let initial = fast.serialize();
        let mut expected_initial = [0u8; SERIALIZED_LEN];
        for (index, word) in INITIAL_STATE.iter().enumerate() {
            expected_initial[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        assert_eq!(initial, expected_initial);
        assert_eq!(initial, legacy.serialize());

        for _ in 0..4 {
            fast.update(&[]);
            legacy.update(&[]);
            assert_eq!(fast.serialize(), initial);
            assert_eq!(fast.serialize(), legacy.serialize());
        }
        let empty_expected = Sha256::digest(b"");
        assert_eq!(
            hex::encode(fast.finalize()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(fast.finalize().as_slice(), empty_expected.as_slice());
        assert_eq!(legacy.finalize().as_slice(), empty_expected.as_slice());

        let prefix = pattern(19, 3);
        fast.update(&prefix);
        legacy.update(&prefix);
        let partial = fast.serialize();
        assert_eq!(partial, legacy.serialize());
        fast.update(&[]);
        legacy.update(&[]);
        assert_eq!(fast.serialize(), partial);
        let prefix_expected = Sha256::digest(&prefix);
        assert_eq!(fast.finalize().as_slice(), prefix_expected.as_slice());

        let block = pattern(64, 4);
        fast.update(&block);
        legacy.update(&block);
        let after_block = fast.serialize();
        assert_eq!(after_block, legacy.serialize());
        assert_eq!(after_block[96], 19);
        assert_eq!(&after_block[97..105], &83u64.to_be_bytes());
        fast.update(&[]);
        legacy.update(&[]);
        assert_eq!(fast.serialize(), after_block);
        let combined = [prefix.as_slice(), block.as_slice()].concat();
        let combined_expected = Sha256::digest(&combined);
        assert_eq!(fast.finalize().as_slice(), combined_expected.as_slice());

        let exact_block = pattern(64, 5);
        let mut boundary = StreamingSha256::new();
        let mut boundary_legacy = LegacyStreamingSha256::new();
        boundary.update(&exact_block);
        boundary_legacy.update(&exact_block);
        let at_block = boundary.serialize();
        assert_eq!(at_block, boundary_legacy.serialize());
        assert_eq!(&at_block[32..96], &[0u8; 64]);
        assert_eq!(at_block[96], 0);
        assert_eq!(&at_block[97..105], &64u64.to_be_bytes());
        boundary.update(&[]);
        boundary_legacy.update(&[]);
        assert_eq!(boundary.serialize(), at_block);
        let exact_expected = Sha256::digest(&exact_block);
        assert_eq!(boundary.finalize().as_slice(), exact_expected.as_slice());
    }

    #[test]
    fn exhaustive_short_lengths_and_two_way_splits_match_legacy_and_sha256() {
        for len in 0..=130usize {
            let data = pattern(len, len as u32);
            let expected = Sha256::digest(&data);
            for split in 0..=len {
                let mut fast = StreamingSha256::new();
                let mut legacy = LegacyStreamingSha256::new();
                fast.update(&data[..split]);
                legacy.update(&data[..split]);
                assert_same_serialization(
                    &fast,
                    &legacy,
                    &format!("length {len} split {split} prefix"),
                );
                fast.update(&data[split..]);
                legacy.update(&data[split..]);
                assert_same_serialization(
                    &fast,
                    &legacy,
                    &format!("length {len} split {split} suffix"),
                );
                assert_eq!(
                    fast.finalize().as_slice(),
                    expected.as_slice(),
                    "length {len} split {split} hash"
                );
                assert_eq!(
                    legacy.finalize().as_slice(),
                    expected.as_slice(),
                    "legacy length {len} split {split} hash"
                );
            }
        }
    }

    #[test]
    fn resume_at_block_and_padding_boundaries_matches_legacy_and_sha256() {
        let data = pattern(4096 + 73, 9);
        let expected = Sha256::digest(&data);
        let mut boundaries = vec![
            0usize,
            1,
            2,
            7,
            31,
            32,
            33,
            54,
            55,
            56,
            57,
            62,
            63,
            64,
            65,
            66,
            118,
            119,
            120,
            121,
            126,
            127,
            128,
            129,
            130,
            191,
            192,
            193,
            255,
            256,
            257,
            511,
            512,
            513,
            575,
            576,
            577,
            1000,
            2047,
            2048,
            2049,
            data.len() - 1,
            data.len(),
        ];
        boundaries.sort_unstable();
        boundaries.dedup();

        for offset in boundaries {
            let mut fast = StreamingSha256::new();
            let mut legacy = LegacyStreamingSha256::new();
            for chunk in data[..offset].chunks(13) {
                fast.update(chunk);
                legacy.update(chunk);
            }
            let state = fast.serialize();
            assert_eq!(state, legacy.serialize(), "prefix offset {offset}");
            let mut resumed = StreamingSha256::deserialize(&state).unwrap();
            let mut legacy_resumed = LegacyStreamingSha256::deserialize(&state);
            assert_eq!(resumed.serialize(), state, "roundtrip offset {offset}");

            for chunk in data[offset..].chunks(11) {
                fast.update(chunk);
                legacy.update(chunk);
                resumed.update(chunk);
                legacy_resumed.update(chunk);
                assert_same_serialization(
                    &fast,
                    &legacy,
                    &format!("active offset {offset} resumed at {}", offset + chunk.len()),
                );
                assert_eq!(
                    resumed.serialize(),
                    legacy.serialize(),
                    "resumed state offset {offset}"
                );
                assert_same_serialization(&resumed, &legacy_resumed, "resumed reference");
            }
            assert_eq!(fast.serialize(), resumed.serialize(), "offset {offset}");
            assert_eq!(
                fast.finalize().as_slice(),
                expected.as_slice(),
                "offset {offset}"
            );
            assert_eq!(
                resumed.finalize().as_slice(),
                expected.as_slice(),
                "offset {offset}"
            );
            assert_eq!(
                legacy.finalize().as_slice(),
                expected.as_slice(),
                "offset {offset}"
            );
        }
    }

    #[test]
    fn preserves_deserialized_buffer_bytes_for_arbitrary_updates() {
        let data = pattern(800, 23);
        let base_appends = [
            0usize, 1, 2, 5, 17, 31, 54, 55, 56, 62, 63, 64, 65, 66, 127, 128, 300,
        ];

        for buffer_len in 0..64usize {
            let prefix_len = 128 + buffer_len;
            let mut base = LegacyStreamingSha256::new();
            base.update(&data[..prefix_len]);
            assert_eq!(base.buffer_len, buffer_len);
            let mut raw = base.serialize();
            for index in buffer_len..64 {
                raw[32 + index] = 0xA5u8.wrapping_add((index as u8).wrapping_mul(29));
            }
            let raw = raw;
            let fresh = || {
                (
                    StreamingSha256::deserialize(&raw).unwrap(),
                    LegacyStreamingSha256::deserialize(&raw),
                )
            };
            let (fast, legacy) = fresh();
            assert_eq!(fast.serialize(), raw);
            assert_eq!(legacy.serialize(), raw);
            let prefix_expected = Sha256::digest(&data[..prefix_len]);
            assert_eq!(fast.finalize().as_slice(), prefix_expected.as_slice());
            assert_eq!(legacy.finalize().as_slice(), prefix_expected.as_slice());

            let remaining = 64 - buffer_len;
            let mut appends = base_appends.to_vec();
            appends.push(remaining.saturating_sub(1));
            appends.push(remaining);
            appends.push(remaining + 1);
            appends.sort_unstable();
            appends.dedup();

            for append_len in appends {
                let (mut fast, mut legacy) = fresh();
                let suffix = &data[prefix_len..prefix_len + append_len];
                let mut offset = 0;
                let mut first_step = true;
                while offset < suffix.len() {
                    let take = (suffix.len() - offset).min(if first_step { 17 } else { 67 });
                    let chunk = &suffix[offset..offset + take];
                    fast.update(chunk);
                    legacy.update(chunk);
                    assert_eq!(
                        fast.serialize(),
                        legacy.serialize(),
                        "buffer_len {buffer_len} append {append_len} at {}",
                        offset + take
                    );
                    offset += take;
                    first_step = false;
                }
                if suffix.is_empty() {
                    fast.update(&[]);
                    legacy.update(&[]);
                    assert_eq!(fast.serialize(), raw);
                    assert_eq!(legacy.serialize(), raw);
                }
                let expected = Sha256::digest(&data[..prefix_len + append_len]);
                assert_eq!(fast.serialize(), legacy.serialize());
                assert_eq!(
                    fast.finalize().as_slice(),
                    expected.as_slice(),
                    "buffer_len {buffer_len} append {append_len}"
                );
                assert_eq!(
                    legacy.finalize().as_slice(),
                    expected.as_slice(),
                    "legacy buffer_len {buffer_len} append {append_len}"
                );
            }
        }

        // Explicitly check that a partial update keeps unused prior suffix
        // bytes verbatim, while consuming a full block resets the backing
        // buffer exactly as before.
        let mut base = LegacyStreamingSha256::new();
        base.update(&data[..138]);
        assert_eq!(base.buffer_len, 10);
        let mut raw = base.serialize();
        for index in 10..64 {
            raw[32 + index] = 0x5Au8.wrapping_add(index as u8);
        }
        let mut fast = StreamingSha256::deserialize(&raw).unwrap();
        fast.update(&data[138..143]);
        let partial = fast.serialize();
        assert_eq!(&partial[32..47], &data[128..143]);
        assert_eq!(&partial[47..96], &raw[47..96]);

        let mut base = LegacyStreamingSha256::new();
        base.update(&data[..128]);
        let mut raw = base.serialize();
        for index in 0..64 {
            raw[32 + index] = 0xC3u8.wrapping_add(index as u8);
        }
        let mut fast = StreamingSha256::deserialize(&raw).unwrap();
        let mut legacy = LegacyStreamingSha256::deserialize(&raw);
        fast.update(&data[128..192]);
        legacy.update(&data[128..192]);
        assert_eq!(fast.serialize(), legacy.serialize());
        assert_eq!(&fast.serialize()[32..96], &[0u8; 64]);
    }

    #[test]
    fn handles_deserialized_full_block_buffer_and_resume() {
        let data = pattern(800, 41);
        let mut before_block = LegacyStreamingSha256::new();
        before_block.update(&data[..128]);
        assert_eq!(before_block.buffer_len, 0);
        let mut raw = before_block.serialize();
        raw[32..96].copy_from_slice(&data[128..192]);
        raw[96] = 64;
        raw[97..105].copy_from_slice(&192u64.to_be_bytes());

        let mut fast = StreamingSha256::deserialize(&raw).unwrap();
        let mut legacy = LegacyStreamingSha256::deserialize(&raw);
        assert_eq!(fast.serialize(), raw);
        assert_eq!(legacy.serialize(), raw);
        fast.update(&[]);
        legacy.update(&[]);
        assert_eq!(fast.serialize(), raw);
        assert_eq!(legacy.serialize(), raw);
        let buffered_expected = Sha256::digest(&data[..192]);
        assert_eq!(fast.finalize().as_slice(), buffered_expected.as_slice());

        for append_len in [1usize, 2, 7, 55, 63, 64, 65, 128, 300] {
            let mut fast = StreamingSha256::deserialize(&raw).unwrap();
            let mut legacy = LegacyStreamingSha256::deserialize(&raw);
            for chunk in data[192..192 + append_len].chunks(9) {
                fast.update(chunk);
                legacy.update(chunk);
                assert_eq!(fast.serialize(), legacy.serialize());
            }
            let expected = Sha256::digest(&data[..192 + append_len]);
            assert_eq!(fast.finalize().as_slice(), expected.as_slice());
            assert_eq!(
                legacy.finalize().as_slice(),
                expected.as_slice(),
                "append {append_len}"
            );
        }
    }

    #[test]
    fn randomized_update_splits_match_legacy_and_sha256() {
        let lengths = [
            0usize,
            1,
            7,
            55,
            56,
            57,
            63,
            64,
            65,
            127,
            128,
            129,
            255,
            256,
            1000,
            2048,
            2049,
            8192 + 13,
            100_000 + 7,
        ];
        let mut rng = TestRng::new(0x5eed_cafe_f00d_1234);
        for (case, &len) in lengths.iter().enumerate() {
            let data = pattern(len, 0x1234 ^ case as u32);
            let expected = Sha256::digest(&data);
            for round in 0..4 {
                let mut fast = StreamingSha256::new();
                let mut legacy = LegacyStreamingSha256::new();
                let mut offset = 0usize;
                while offset < len {
                    if rng.below(8) == 0 {
                        fast.update(&[]);
                        legacy.update(&[]);
                        assert_same_serialization(
                            &fast,
                            &legacy,
                            &format!("empty chunk len {len} round {round}"),
                        );
                    }
                    let remaining = len - offset;
                    let max = remaining.min(if rng.below(4) == 0 { 9000 } else { 300 });
                    let take = 1 + rng.below(max as u64);
                    let chunk = &data[offset..offset + take];
                    fast.update(chunk);
                    legacy.update(chunk);
                    offset += take;
                    assert_same_serialization(
                        &fast,
                        &legacy,
                        &format!("len {len} round {round} offset {offset}"),
                    );
                }
                fast.update(&[]);
                legacy.update(&[]);
                assert_same_serialization(
                    &fast,
                    &legacy,
                    &format!("len {len} round {round} final"),
                );
                assert_eq!(fast.finalize().as_slice(), expected.as_slice());
                assert_eq!(legacy.finalize().as_slice(), expected.as_slice());
            }
        }
    }

    #[test]
    fn multi_mebibyte_matches_legacy_sha256_and_resume() {
        const LEN: usize = 2 * 1024 * 1024 + 13;
        const RESUME: usize = 1_234_567;
        let data = pattern(LEN, 77);
        let expected = Sha256::digest(&data);

        let mut fast = StreamingSha256::new();
        fast.update(&data);
        let mut legacy = LegacyStreamingSha256::new();
        legacy.update(&data);
        assert_eq!(fast.serialize(), legacy.serialize());
        assert_eq!(fast.finalize().as_slice(), expected.as_slice());
        assert_eq!(legacy.finalize().as_slice(), expected.as_slice());

        let mut fast = StreamingSha256::new();
        let mut legacy = LegacyStreamingSha256::new();
        for chunk in data[..RESUME].chunks(131_071) {
            fast.update(chunk);
            legacy.update(chunk);
        }
        assert_ne!(RESUME % 64, 0);
        let state = fast.serialize();
        assert_eq!(state, legacy.serialize());
        let mut resumed = StreamingSha256::deserialize(&state).unwrap();
        let mut legacy_resumed = LegacyStreamingSha256::deserialize(&state);
        assert_eq!(resumed.serialize(), state);
        for chunk in data[RESUME..].chunks(65_537) {
            fast.update(chunk);
            legacy.update(chunk);
            resumed.update(chunk);
            legacy_resumed.update(chunk);
            assert_same_serialization(&fast, &legacy, "multi-MiB active");
            assert_same_serialization(&resumed, &legacy, "multi-MiB resumed");
            assert_same_serialization(&resumed, &legacy_resumed, "multi-MiB legacy resumed");
        }
        assert_eq!(fast.serialize(), resumed.serialize());
        assert_eq!(fast.finalize().as_slice(), expected.as_slice());
        assert_eq!(resumed.finalize().as_slice(), expected.as_slice());
        assert_eq!(legacy.finalize().as_slice(), expected.as_slice());
    }
}
