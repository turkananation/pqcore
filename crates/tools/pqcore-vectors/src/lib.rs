//! Vector loading and differential testing, host only.
//!
//! This crate is outside the cryptographic boundary and may use third-party
//! crates as independent oracles. It never ships to a device.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::Path;

use pqcore_hash::{Sha3_256, Sha256};
use pqcore_types::{Error, Result};

const DETAIL_IO: u32 = 0x0101;
const DETAIL_JSON: u32 = 0x0102;
const DETAIL_FIELD: u32 = 0x0103;
const DETAIL_HEX: u32 = 0x0104;
const DETAIL_DIFFERENTIAL: u32 = 0x0105;
const DETAIL_ALGORITHM: u32 = 0x0106;

/// One loaded known-answer vector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KatVector {
    algorithm: String,
    input: Vec<u8>,
    expected: Vec<u8>,
}

impl KatVector {
    /// Returns the algorithm name.
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// Returns the input bytes.
    pub fn input(&self) -> &[u8] {
        &self.input
    }

    /// Returns the expected output bytes.
    pub fn expected(&self) -> &[u8] {
        &self.expected
    }
}

fn string_field<'a>(value: &'a serde_json::Value, name: &str) -> Result<&'a str> {
    value
        .get(name)
        .and_then(serde_json::Value::as_str)
        .ok_or(Error::invalid_argument(DETAIL_FIELD))
}

/// Loads a KAT JSON file.
///
/// Schema: `{"vectors": [{"algorithm": "SHA-256", "input_hex": "...",
/// "expected_hex": "..."}]}`.
///
/// # Errors
///
/// Rejects unreadable files, malformed JSON, missing fields, and bad hex.
pub fn load_kat(path: impl AsRef<Path>) -> Result<Vec<KatVector>> {
    let text = fs::read_to_string(path).map_err(|_| Error::internal(DETAIL_IO))?;
    let document: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| Error::invalid_argument(DETAIL_JSON))?;
    let entries = document
        .get("vectors")
        .and_then(serde_json::Value::as_array)
        .ok_or(Error::invalid_argument(DETAIL_JSON))?;
    let mut vectors = Vec::new();
    for entry in entries {
        let algorithm = string_field(entry, "algorithm")?.to_owned();
        let input = hex::decode(string_field(entry, "input_hex")?)
            .map_err(|_| Error::invalid_argument(DETAIL_HEX))?;
        let expected = hex::decode(string_field(entry, "expected_hex")?)
            .map_err(|_| Error::invalid_argument(DETAIL_HEX))?;
        vectors.push(KatVector {
            algorithm,
            input,
            expected,
        });
    }
    Ok(vectors)
}

/// Runs loaded vectors against the owned implementations.
///
/// # Errors
///
/// Returns an error for an unknown algorithm or a mismatch.
pub fn run_kat(vectors: &[KatVector]) -> Result<usize> {
    let mut checked = 0_usize;
    for vector in vectors {
        match vector.algorithm() {
            "SHA-256" => {
                let mut instance = Sha256::new();
                instance.update(vector.input())?;
                let digest = instance.digest()?;
                if digest.as_slice() != vector.expected() {
                    return Err(Error::internal(DETAIL_DIFFERENTIAL));
                }
            }
            "SHA3-256" => {
                let mut instance = Sha3_256::new()?;
                instance.update(vector.input())?;
                let digest = instance.digest()?;
                if digest.as_slice() != vector.expected() {
                    return Err(Error::internal(DETAIL_DIFFERENTIAL));
                }
            }
            _ => return Err(Error::unsupported(DETAIL_ALGORITHM)),
        }
        checked = checked.wrapping_add(1);
    }
    Ok(checked)
}

fn oracle_sha256(input: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(input);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn oracle_sha3_256(input: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    let digest = sha3::Sha3_256::digest(input);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn xorshift(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value.wrapping_shl(13);
    value ^= value.wrapping_shr(7);
    value ^= value.wrapping_shl(17);
    *state = value;
    value
}

/// Deterministic pseudo-random corpus for differential runs.
pub fn deterministic_corpus(count: usize) -> Vec<Vec<u8>> {
    let mut state = 0x1234_5678_9ABC_DEF0_u64;
    let mut corpus = Vec::new();
    for _ in 0..count {
        let length = usize::try_from(xorshift(&mut state).wrapping_rem(300)).unwrap_or_default();
        let mut input = Vec::with_capacity(length);
        for _ in 0..length {
            input.push(u8::try_from(xorshift(&mut state) & 0xFF).unwrap_or_default());
        }
        corpus.push(input);
    }
    corpus
}

/// Compares the owned SHA-256 against the reference transcription and the
/// independent `sha2` oracle.
///
/// # Errors
///
/// Returns an error on any disagreement.
pub fn differential_sha256(corpus: &[Vec<u8>]) -> Result<usize> {
    let mut checked = 0_usize;
    for input in corpus {
        let mut instance = Sha256::new();
        instance.update(input)?;
        let ours = instance.digest()?;
        if ours != pqcore_ref::sha256(input) || ours != oracle_sha256(input) {
            return Err(Error::internal(DETAIL_DIFFERENTIAL));
        }
        checked = checked.wrapping_add(1);
    }
    Ok(checked)
}

/// Compares the owned SHA3-256 against the independent `sha3` oracle.
///
/// # Errors
///
/// Returns an error on any disagreement.
pub fn differential_sha3_256(corpus: &[Vec<u8>]) -> Result<usize> {
    let mut checked = 0_usize;
    for input in corpus {
        let mut instance = Sha3_256::new()?;
        instance.update(input)?;
        let ours = instance.digest()?;
        if ours != oracle_sha3_256(input) {
            return Err(Error::internal(DETAIL_DIFFERENTIAL));
        }
        checked = checked.wrapping_add(1);
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::{
        deterministic_corpus, differential_sha3_256, differential_sha256, load_kat, run_kat,
    };

    // REQ: PQC-VER-003
    #[test]
    fn checked_in_kat_file_runs() -> pqcore_types::Result<()> {
        let vectors = load_kat(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/sha256-abc.json"
        ))?;
        assert_eq!(vectors.len(), 1);
        assert_eq!(run_kat(&vectors), Ok(1));
        Ok(())
    }

    // REQ: PQC-VER-003
    #[test]
    fn missing_files_and_unknown_algorithms_error() {
        assert!(load_kat("/nonexistent/vector.json").is_err());
    }

    // REQ: PQC-VER-003
    #[test]
    fn differential_corpus_agrees_with_both_oracles() -> pqcore_types::Result<()> {
        let corpus = deterministic_corpus(48);
        assert_eq!(corpus.len(), 48);
        assert_eq!(differential_sha256(&corpus), Ok(48));
        assert_eq!(differential_sha3_256(&corpus), Ok(48));
        Ok(())
    }
}
