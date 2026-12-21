//! Tiny functional interop check for FTX's 105-byte V1 serialized SHA-256 state.
//!
//! Uses only the existing `StreamingSha256` API. No timing, benchmark, or
//! network. One build exports V1 states for fixed deterministic payload
//! prefixes; the opposite build imports those state files, resumes the suffix,
//! finalizes, and checks the digest against independent Python/OpenSSL
//! `hashlib.sha256` references.
//!
//! ```text
//! checkpoint_interop export <state-dir>
//! checkpoint_interop import <state-dir>
//! ```
//!
//! Run `export` under the baseline build, then `import` that directory under
//! the `--features sha2-asm` build (and vice versa). State files are raw
//! 105-byte V1 states named `<case>.v1.state`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ftx_core::{StreamingSha256, SERIALIZED_LEN, STATE_FORMAT_V1};

/// One fixed deterministic payload with a fixed prefix/split point.
struct Case {
    name: &'static str,
    len: usize,
    split: usize,
    /// Independent reference: Python 3.12 `hashlib.sha256` (OpenSSL).
    known_sha256: &'static str,
}

/// Odd, block-unaligned update chunks so `update` buffering is exercised too.
const PREFIX_CHUNK: usize = 19;
const SUFFIX_CHUNK: usize = 23;

// Covers empty, buffered partial prefixes, the 56-byte padding boundary, exact
// 64-byte block boundaries, and multi-block payloads. split % 64 is the
// imported state's buffered byte count.
const CASES: &[Case] = &[
    Case {
        name: "empty",
        len: 0,
        split: 0,
        known_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    Case {
        name: "buffered_partial",
        len: 55,
        split: 7,
        known_sha256: "d643d8ca488d0db0668617a149d6fd5485e54f53726f9711b95c464ed252e43e",
    },
    Case {
        name: "pad_boundary",
        len: 56,
        split: 56,
        known_sha256: "c1c8aa7589f4b1f5f6c31798938334105600796f00c7a250eed9d21697307010",
    },
    Case {
        name: "block_boundary",
        len: 64,
        split: 64,
        known_sha256: "4eb13c2833fb1abb469f21b7e81763071474c2c2d0b8219c316c4c0af0ea587f",
    },
    Case {
        name: "block_plus_one",
        len: 65,
        split: 64,
        known_sha256: "4fc7aade0732624e8380f1c9c37d6a277269e9beab232b1b33108f5f5446fb04",
    },
    Case {
        name: "buffered_63_resume_1",
        len: 128,
        split: 127,
        known_sha256: "bb5eb7b4ddfd6804dea38ff8d0fc7493d15cf875651edc3ef55c3350dc5b7d3c",
    },
    Case {
        name: "multi_block",
        len: 130,
        split: 77,
        known_sha256: "8df73e511f54cda3b0cd87bd99d68e51cf832f6b4030dadb547bf0bd89c5f929",
    },
    Case {
        name: "multi_block_uneven",
        len: 300,
        split: 129,
        known_sha256: "2f8c3711fac4e79867c93b9c5907ee23cb6d69b150200192aa0d52b86bdf07a7",
    },
    Case {
        name: "longer_multi_block",
        len: 1000,
        split: 500,
        known_sha256: "24d418415c509feff05b6791b6f0871b8a4c86f4626b58ca764567c0b89adc73",
    },
];

/// Fixed deterministic payload: `data[i] = ((i * 37 + 11) % 251) as u8`.
fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 37 + 11) % 251) as u8).collect()
}

fn hash_chunks(hasher: &mut StreamingSha256, data: &[u8], chunk: usize) {
    for part in data.chunks(chunk) {
        hasher.update(part);
    }
}

fn state_file(dir: &Path, case: &Case) -> PathBuf {
    dir.join(format!("{}.v1.state", case.name))
}

fn run_export(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    for case in CASES {
        if case.split > case.len {
            return Err(format!("{}: split exceeds length", case.name));
        }
        let data = payload(case.len);
        let mut hasher = StreamingSha256::new();
        hash_chunks(&mut hasher, &data[..case.split], PREFIX_CHUNK);
        let state = hasher.serialize();
        if state.len() != SERIALIZED_LEN {
            return Err(format!("{}: state is {} bytes", case.name, state.len()));
        }

        // Export-side sanity: this build alone still matches the reference.
        let mut complete = hasher.clone();
        hash_chunks(&mut complete, &data[case.split..], SUFFIX_CHUNK);
        let digest = hex::encode(complete.finalize());
        if digest != case.known_sha256 {
            return Err(format!(
                "{}: export self-check got {digest}, expected {}",
                case.name, case.known_sha256
            ));
        }

        let path = state_file(dir, case);
        fs::write(&path, state).map_err(|e| format!("write {}: {e}", path.display()))?;
        println!(
            "exported {} len={} split={} state=v{} bytes={} file={}",
            case.name,
            case.len,
            case.split,
            STATE_FORMAT_V1,
            SERIALIZED_LEN,
            path.display()
        );
    }
    println!(
        "exported {} V1 states to {}; independent references matched",
        CASES.len(),
        dir.display()
    );
    Ok(())
}

fn run_import(dir: &Path) -> Result<(), String> {
    for case in CASES {
        if case.split > case.len {
            return Err(format!("{}: split exceeds length", case.name));
        }
        let path = state_file(dir, case);
        let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if bytes.len() != SERIALIZED_LEN {
            return Err(format!(
                "{}: expected {} state bytes, got {}",
                path.display(),
                SERIALIZED_LEN,
                bytes.len()
            ));
        }
        let mut restored =
            StreamingSha256::deserialize(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        if restored.serialize().as_slice() != bytes.as_slice() {
            return Err(format!(
                "{}: deserialized state did not re-serialize identically",
                path.display()
            ));
        }

        let data = payload(case.len);
        hash_chunks(&mut restored, &data[case.split..], SUFFIX_CHUNK);
        let digest = hex::encode(restored.finalize());
        if digest != case.known_sha256 {
            return Err(format!(
                "{}: resumed digest {digest}, expected {}",
                case.name, case.known_sha256
            ));
        }
        println!(
            "verified {} len={} split={} state=v{} resumed_bytes={} sha256={}",
            case.name,
            case.len,
            case.split,
            STATE_FORMAT_V1,
            case.len - case.split,
            digest
        );
    }
    println!(
        "import-verified {} V1 states from {} against independent SHA-256 references",
        CASES.len(),
        dir.display()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 2 || (args[0] != "export" && args[0] != "import") {
        eprintln!("usage: checkpoint_interop <export|import> <state-dir>");
        return ExitCode::from(2);
    }
    if STATE_FORMAT_V1 != 1 || SERIALIZED_LEN != 105 {
        eprintln!(
            "unexpected FTX V1 state constants: version={STATE_FORMAT_V1} len={SERIALIZED_LEN}"
        );
        return ExitCode::from(2);
    }

    let dir = Path::new(&args[1]);
    let result = if args[0] == "export" {
        run_export(dir)
    } else {
        run_import(dir)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("checkpoint_interop: {error}");
            ExitCode::from(1)
        }
    }
}
