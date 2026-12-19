//! Host-only SP 800-185 conformance: cSHAKE, KMAC, TupleHash, ParallelHash.
//!
//! These functions are not needed by the FIPS 203/204/205 algorithms in the
//! boundary, so this implementation lives in the host-only vector harness
//! rather than increasing the validated module surface. It is checked against
//! the copied NIST example corpus in `testdata/sp800185/`.
//!
//! Every function here is a conformance implementation, not a claim of CMVP or
//! FIPS 140 validation.

use std::fs;
use std::path::{Path, PathBuf};

use pqcore_hash::{KeccakSponge, SHAKE128_RATE, SHAKE256_RATE};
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

fn minimal_encode(value: u64) -> (usize, [u8; 8]) {
    let bytes = value.to_be_bytes();
    let mut length = 1_usize;
    for index in 0..8 {
        if bytes.get(index).copied().unwrap_or(0) != 0 {
            length = 8_usize.wrapping_sub(index);
            break;
        }
    }
    (length, bytes)
}

fn left_encode(value: u64, out: &mut Vec<u8>) -> Result<()> {
    let (length, bytes) = minimal_encode(value);
    out.push(u8::try_from(length).map_err(|_| internal(DETAIL_FIELD))?);
    let tail = bytes
        .get(8_usize.wrapping_sub(length)..)
        .ok_or_else(|| internal(DETAIL_FIELD))?;
    out.extend_from_slice(tail);
    Ok(())
}

fn right_encode(value: u64, out: &mut Vec<u8>) -> Result<()> {
    let (length, bytes) = minimal_encode(value);
    let tail = bytes
        .get(8_usize.wrapping_sub(length)..)
        .ok_or_else(|| internal(DETAIL_FIELD))?;
    out.extend_from_slice(tail);
    out.push(u8::try_from(length).map_err(|_| internal(DETAIL_FIELD))?);
    Ok(())
}

fn encode_string(bytes: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let bit_length = bytes
        .len()
        .checked_mul(8)
        .ok_or_else(|| internal(DETAIL_FIELD))?;
    left_encode(
        u64::try_from(bit_length).map_err(|_| internal(DETAIL_FIELD))?,
        out,
    )?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn pad_to_width(bytes: &mut Vec<u8>, width: usize) -> Result<()> {
    if width == 0 {
        return Err(invalid(DETAIL_FIELD));
    }
    while !bytes.len().is_multiple_of(width) {
        bytes.push(0);
    }
    Ok(())
}

fn bytepad(input: &[u8], width: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    left_encode(
        u64::try_from(width).map_err(|_| internal(DETAIL_FIELD))?,
        &mut out,
    )?;
    out.extend_from_slice(input);
    pad_to_width(&mut out, width)?;
    Ok(out)
}

fn cshake_prefix(rate: usize, function_name: &[u8], customization: &[u8]) -> Result<Vec<u8>> {
    let mut prefix = Vec::new();
    if !function_name.is_empty() || !customization.is_empty() {
        left_encode(
            u64::try_from(rate).map_err(|_| internal(DETAIL_FIELD))?,
            &mut prefix,
        )?;
        encode_string(function_name, &mut prefix)?;
        encode_string(customization, &mut prefix)?;
        pad_to_width(&mut prefix, rate)?;
    }
    Ok(prefix)
}

fn cshake(
    rate: usize,
    function_name: &[u8],
    customization: &[u8],
    message: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut sponge = KeccakSponge::new(rate, 0x04)?;
    let prefix = cshake_prefix(rate, function_name, customization)?;
    sponge.absorb(&prefix)?;
    sponge.absorb(message)?;
    sponge.finalize()?;
    sponge.squeeze(out)
}

fn output_bits(length: usize) -> Result<u64> {
    u64::try_from(length)
        .map_err(|_| internal(DETAIL_FIELD))?
        .checked_mul(8)
        .ok_or_else(|| internal(DETAIL_FIELD))
}

fn finish(mut sponge: KeccakSponge, out: &mut [u8]) -> Result<()> {
    sponge.finalize()?;
    sponge.squeeze(out)
}

fn kmac(
    rate: usize,
    key: &[u8],
    message: &[u8],
    customization: &[u8],
    out: &mut [u8],
    xof: bool,
) -> Result<()> {
    let mut sponge = KeccakSponge::new(rate, 0x04)?;
    let prefix = cshake_prefix(rate, b"KMAC", customization)?;
    sponge.absorb(&prefix)?;
    let mut encoded_key = Vec::new();
    encode_string(key, &mut encoded_key)?;
    let padded_key = bytepad(&encoded_key, rate)?;
    sponge.absorb(&padded_key)?;
    sponge.absorb(message)?;
    let mut suffix = Vec::new();
    right_encode(if xof { 0 } else { output_bits(out.len())? }, &mut suffix)?;
    sponge.absorb(&suffix)?;
    finish(sponge, out)
}

fn tuple_hash(
    rate: usize,
    elements: &[&[u8]],
    customization: &[u8],
    out: &mut [u8],
    xof: bool,
) -> Result<()> {
    let mut sponge = KeccakSponge::new(rate, 0x04)?;
    let prefix = cshake_prefix(rate, b"TupleHash", customization)?;
    sponge.absorb(&prefix)?;
    let mut encoded = Vec::new();
    for element in elements {
        encode_string(element, &mut encoded)?;
    }
    right_encode(if xof { 0 } else { output_bits(out.len())? }, &mut encoded)?;
    sponge.absorb(&encoded)?;
    finish(sponge, out)
}

fn parallel_hash(
    rate: usize,
    inner_bytes: usize,
    message: &[u8],
    block_size: usize,
    customization: &[u8],
    out: &mut [u8],
    xof: bool,
) -> Result<()> {
    if block_size == 0 || inner_bytes == 0 || inner_bytes > 200 {
        return Err(invalid(DETAIL_FIELD));
    }
    let block_count = message.len().div_ceil(block_size);
    let mut encoded = Vec::new();
    left_encode(
        u64::try_from(block_size).map_err(|_| internal(DETAIL_FIELD))?,
        &mut encoded,
    )?;
    for index in 0..block_count {
        let start = index
            .checked_mul(block_size)
            .ok_or_else(|| internal(DETAIL_FIELD))?;
        let end = start
            .checked_add(block_size)
            .unwrap_or(message.len())
            .min(message.len());
        let block = message
            .get(start..end)
            .ok_or_else(|| internal(DETAIL_FIELD))?;
        let mut inner = KeccakSponge::new(rate, 0x1F)?;
        inner.absorb(block)?;
        for _ in block.len()..block_size {
            inner.absorb(&[0])?;
        }
        inner.finalize()?;
        let mut digest = vec![0_u8; inner_bytes];
        inner.squeeze(&mut digest)?;
        encoded.extend_from_slice(&digest);
    }
    right_encode(
        u64::try_from(block_count).map_err(|_| internal(DETAIL_FIELD))?,
        &mut encoded,
    )?;
    right_encode(if xof { 0 } else { output_bits(out.len())? }, &mut encoded)?;
    let mut outer = KeccakSponge::new(rate, 0x04)?;
    let prefix = cshake_prefix(rate, b"ParallelHash", customization)?;
    outer.absorb(&prefix)?;
    outer.absorb(&encoded)?;
    finish(outer, out)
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
    inner_bytes: usize,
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
    let inner_bytes = match security_bits {
        128 => 32,
        256 => 64,
        _ => return Err(invalid(DETAIL_FIELD)),
    };
    Ok(Sample {
        function,
        rate,
        expected,
        customization: string(object, "customization")?.as_bytes(),
        inner_bytes,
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
            cshake(rate, b"", customization, &data, actual)
        }
        "KMAC" | "KMACXOF" => {
            let key = hex_bytes(string(object, "keyHex")?)?;
            let data = hex_bytes(string(object, "dataHex")?)?;
            kmac(
                rate,
                &key,
                &data,
                customization,
                actual,
                sample.function == "KMACXOF",
            )
        }
        "TupleHash" | "TupleHashXOF" => {
            let tuples = hex_array(object, "tuplesHex")?;
            let elements: Vec<&[u8]> = tuples.iter().map(Vec::as_slice).collect();
            tuple_hash(
                rate,
                &elements,
                customization,
                actual,
                sample.function == "TupleHashXOF",
            )
        }
        "ParallelHash" | "ParallelHashXOF" => {
            let data = hex_bytes(string(object, "dataHex")?)?;
            let block_size = integer(object, "blockSize")?;
            parallel_hash(
                rate,
                sample.inner_bytes,
                &data,
                block_size,
                customization,
                actual,
                sample.function == "ParallelHashXOF",
            )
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
/// Returns an error for an unreadable corpus, schema drift, or any output
/// mismatch outside the documented disputed set.
pub fn run_corpus() -> Result<usize> {
    let document = read_json(&corpus_dir().join("examples.json"))?;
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
