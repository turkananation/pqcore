//! Host-only SP 800-185 conformance: cSHAKE, KMAC, TupleHash, ParallelHash.
//!
//! The constructions under test live in `pqcore_hash::sp800_185`; this
//! host-only harness only parses the copied NIST example corpus in
//! `testdata/sp800185/` and compares the production output. It is not part of
//! the on-device boundary.
//!
//! Every result is a conformance check against published examples, not a
//! claim of CMVP or FIPS 140 validation.

use std::fs;
use std::path::{Path, PathBuf};

use pqcore_hash::{CShake, Kmac, ParallelHash, SHAKE128_RATE, SHAKE256_RATE, TupleHash};
use pqcore_types::error::{Error, Result};
use serde_json::Value;

const DETAIL_IO: u32 = 0x0501;
const DETAIL_JSON: u32 = 0x0502;
const DETAIL_SCHEMA: u32 = 0x0503;
const DETAIL_FIELD: u32 = 0x0504;
const DETAIL_DIFFERENTIAL: u32 = 0x0505;

/// Samples whose published NIST expected value is disputed upstream.
///
/// Empty until a mismatch is confirmed to be an upstream example error rather
/// than an implementation error. Entries use `FUNCTION-SAMPLE` keys.
pub const KNOWN_DISPUTED: &[&str] = &[];

/// Path to the checked-in SP 800-185 corpus, relative to this crate.
pub const SP800185_CORPUS_RELATIVE: &str = "../../../testdata/sp800185";

/// SHA-256 pin for the checked-in SP 800-185 corpus.
pub const SP800185_FILE_HASH: &str =
    "0056e00d723727c929f41e0ac7459b1ace27752e7cea4b43e128202daf1d31dc";

/// Returns the checked-in corpus directory.
pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(SP800185_CORPUS_RELATIVE)
}

fn internal(detail: u32) -> Error {
    Error::internal(detail)
}

fn invalid(detail: u32) -> Error {
    Error::invalid_argument(detail)
}

fn verify_corpus_hash(path: &Path) -> Result<()> {
    let bytes = fs::read(path).map_err(|_| internal(DETAIL_IO))?;
    let digest = <sha2::Sha256 as sha2::Digest>::digest(&bytes);
    if hex::encode(digest) != SP800185_FILE_HASH {
        return Err(internal(DETAIL_DIFFERENTIAL));
    }
    Ok(())
}

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    hex::decode(text).map_err(|_| invalid(DETAIL_FIELD))
}

fn string<'a>(object: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(DETAIL_FIELD))
}

fn integer(object: &serde_json::Map<String, Value>, key: &str) -> Result<usize> {
    let raw = object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid(DETAIL_FIELD))?;
    usize::try_from(raw).map_err(|_| internal(DETAIL_FIELD))
}

fn hex_array(object: &serde_json::Map<String, Value>, key: &str) -> Result<Vec<Vec<u8>>> {
    let values = object
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(DETAIL_FIELD))?;
    let mut out = Vec::new();
    for value in values {
        out.push(hex_bytes(
            value.as_str().ok_or_else(|| invalid(DETAIL_FIELD))?,
        )?);
    }
    Ok(out)
}

struct Sample<'a> {
    function: &'a str,
    rate: usize,
    expected: Vec<u8>,
    customization: &'a [u8],
}

fn parse_sample(sample: &Value) -> Result<Sample<'_>> {
    let object = sample.as_object().ok_or_else(|| invalid(DETAIL_SCHEMA))?;
    let function = string(object, "function")?;
    let security_bits = integer(object, "securityBits")?;
    let rate = integer(object, "rateBytes")?;
    let expected_rate = match security_bits {
        128 => SHAKE128_RATE,
        256 => SHAKE256_RATE,
        _ => return Err(invalid(DETAIL_FIELD)),
    };
    if rate != expected_rate {
        return Err(invalid(DETAIL_FIELD));
    }
    let output_bits = integer(object, "outputBitLength")?;
    let output_length = output_bits
        .checked_add(7)
        .ok_or_else(|| internal(DETAIL_FIELD))?
        .wrapping_div(8);
    let expected = hex_bytes(string(object, "outputHex")?)?;
    if expected.len() != output_length {
        return Err(invalid(DETAIL_FIELD));
    }
    Ok(Sample {
        function,
        rate,
        expected,
        customization: string(object, "customization")?.as_bytes(),
    })
}

fn compute_sample(
    object: &serde_json::Map<String, Value>,
    sample: &Sample<'_>,
    actual: &mut [u8],
) -> Result<()> {
    let rate = sample.rate;
    let customization = sample.customization;
    match sample.function {
        "cSHAKE" => {
            let data = hex_bytes(string(object, "dataHex")?)?;
            let mut hasher = CShake::new(rate, b"", customization)?;
            hasher.update(&data)?;
            hasher.squeeze(actual)
        }
        "KMAC" | "KMACXOF" => {
            let key = hex_bytes(string(object, "keyHex")?)?;
            let data = hex_bytes(string(object, "dataHex")?)?;
            let mut hasher = Kmac::new(rate, &key, customization)?;
            hasher.update(&data)?;
            if sample.function == "KMACXOF" {
                let mut reader = hasher.finalize_xof()?;
                reader.squeeze(actual)
            } else {
                hasher.finalize(actual)
            }
        }
        "TupleHash" | "TupleHashXOF" => {
            let tuples = hex_array(object, "tuplesHex")?;
            let mut hasher = TupleHash::new(rate, customization)?;
            for tuple in &tuples {
                hasher.update(tuple)?;
            }
            if sample.function == "TupleHashXOF" {
                let mut reader = hasher.finalize_xof()?;
                reader.squeeze(actual)
            } else {
                hasher.finalize(actual)
            }
        }
        "ParallelHash" | "ParallelHashXOF" => {
            let data = hex_bytes(string(object, "dataHex")?)?;
            let block_size = integer(object, "blockSize")?;
            let mut hasher = ParallelHash::new(rate, block_size, customization)?;
            hasher.update(&data)?;
            if sample.function == "ParallelHashXOF" {
                let mut reader = hasher.finalize_xof()?;
                reader.squeeze(actual)
            } else {
                hasher.finalize(actual)
            }
        }
        _ => Err(invalid(DETAIL_FIELD)),
    }
}

fn run_sample(sample: &Value) -> Result<()> {
    let object = sample.as_object().ok_or_else(|| invalid(DETAIL_SCHEMA))?;
    let parsed = parse_sample(sample)?;
    let mut actual = vec![0_u8; parsed.expected.len()];
    compute_sample(object, &parsed, &mut actual)?;
    if actual == parsed.expected {
        Ok(())
    } else {
        Err(internal(DETAIL_DIFFERENTIAL))
    }
}

fn read_json(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path).map_err(|_| internal(DETAIL_IO))?;
    serde_json::from_str(&text).map_err(|_| invalid(DETAIL_JSON))
}

/// Runs every sample in the checked-in SP 800-185 corpus.
///
/// Returns the number of samples executed. Samples whose published expected
/// value is disputed upstream are executed and compared like every other
/// sample; their mismatch is reported separately and only accepted when it is
/// listed in [`KNOWN_DISPUTED`].
///
/// # Errors
///
/// Returns an error for an unreadable corpus, a corpus hash mismatch, schema
/// drift, or any output mismatch outside the documented disputed set.
pub fn run_corpus() -> Result<usize> {
    let path = corpus_dir().join("examples.json");
    verify_corpus_hash(&path)?;
    let document = read_json(&path)?;
    let root = document.as_object().ok_or_else(|| invalid(DETAIL_SCHEMA))?;
    if string(root, "schema")? != "pqcrypto-sp800185-examples-v1" {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let samples = root
        .get("samples")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
    let mut disputed_seen = Vec::new();
    for sample in samples {
        match run_sample(sample) {
            Ok(()) => {}
            Err(_) => {
                let key = disputed_key(sample)?;
                if !KNOWN_DISPUTED.contains(&key.as_str()) {
                    return Err(internal(DETAIL_DIFFERENTIAL));
                }
                disputed_seen.push(key);
            }
        }
    }
    for known in KNOWN_DISPUTED {
        if !disputed_seen.iter().any(|seen| seen == known) {
            return Err(internal(DETAIL_DIFFERENTIAL));
        }
    }
    Ok(samples.len())
}

fn disputed_key(sample: &Value) -> Result<String> {
    let object = sample.as_object().ok_or_else(|| invalid(DETAIL_SCHEMA))?;
    let function = string(object, "function")?;
    let index = integer(object, "sample")?;
    Ok(format!("{function}-{index}"))
}
