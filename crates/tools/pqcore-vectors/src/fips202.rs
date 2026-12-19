//! Host-only FIPS 202 corpus validation and independent oracle checks.
//!
//! The strict parsers fail on missing or unknown fields, duplicate records,
//! truncated hex, wrong bit lengths, and unused-bit leakage. Non-byte-aligned
//! message records are counted and validated rather than silently skipped.

use std::fs;
use std::path::{Path, PathBuf};

use pqcore_hash::{
    BitSponge, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, named_rate,
};
use pqcore_types::error::{Error, Result};
use serde_json::Value;

use crate::oracle::{oracle_fips202, oracle_fips202_bits};

const DETAIL_IO: u32 = 0x0201;
const DETAIL_JSON: u32 = 0x0202;
const DETAIL_SCHEMA: u32 = 0x0203;
const DETAIL_FIELD: u32 = 0x0204;
const DETAIL_HEX: u32 = 0x0205;
const DETAIL_HASH: u32 = 0x0206;
const DETAIL_DIFFERENTIAL: u32 = 0x0207;
const DETAIL_BITS: u32 = 0x0208;
const DETAIL_DUPLICATE: u32 = 0x0209;

/// Path to the checked-in FIPS 202 corpus, relative to this crate.
pub const FIPS202_CORPUS_RELATIVE: &str = "../../../testdata/fips202";

/// SHA-256 pins for the checked-in FIPS 202 corpus files.
pub const FIPS202_FILE_HASHES: [(&str, &str); 4] = [
    (
        "all_examples.json",
        "3b8785a5245bdca5f736eff36f67f9041299b6de6a7ae37377669fe278225938",
    ),
    (
        "byte_aligned_vectors.json",
        "c9e28aa2ee2a1e71beaceb4986f297b444df8035690e3356159267e2800bbb67",
    ),
    (
        "shake_truncation.json",
        "8ba4aaac8571cc3831b54932b591dab60be00cad8d8cb95ff362e0525d0af48f",
    ),
    (
        "manifest.json",
        "b3d890ca6972bf9db69900710f1e4124214485bcb46a7ea8b10737146c32ec41",
    ),
];

/// The six FIPS 202 functions covered by this crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fips202Function {
    /// SHA3-224.
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128.
    Shake128,
    /// SHAKE256.
    Shake256,
}

impl Fips202Function {
    /// Parses an exact FIPS 202 function name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "SHA3-224" => Some(Self::Sha3_224),
            "SHA3-256" => Some(Self::Sha3_256),
            "SHA3-384" => Some(Self::Sha3_384),
            "SHA3-512" => Some(Self::Sha3_512),
            "SHAKE128" => Some(Self::Shake128),
            "SHAKE256" => Some(Self::Shake256),
            _ => None,
        }
    }

    /// Returns the canonical name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha3_224 => "SHA3-224",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
            Self::Shake128 => "SHAKE128",
            Self::Shake256 => "SHAKE256",
        }
    }

    /// Returns the fixed digest length, or `None` for SHAKE.
    pub const fn digest_bytes(self) -> Option<usize> {
        match self {
            Self::Sha3_224 => Some(28),
            Self::Sha3_256 => Some(32),
            Self::Sha3_384 => Some(48),
            Self::Sha3_512 => Some(64),
            Self::Shake128 | Self::Shake256 => None,
        }
    }
}

/// One normalized byte-aligned vector ready to execute.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fips202Vector {
    function: Fips202Function,
    message: Vec<u8>,
    message_bits: usize,
    expected: Vec<u8>,
    output_bits: usize,
}

impl Fips202Vector {
    /// Returns the function under test.
    pub const fn function(&self) -> Fips202Function {
        self.function
    }

    /// Returns the message bytes.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Returns the expected output bytes.
    pub fn expected(&self) -> &[u8] {
        &self.expected
    }

    /// Returns the message length in bits.
    pub const fn message_bits(&self) -> usize {
        self.message_bits
    }

    /// Returns the output length in bits.
    pub const fn output_bits(&self) -> usize {
        self.output_bits
    }
}

/// Strict validation summary for one corpus file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CorpusReport {
    /// Vectors prepared for execution.
    pub runnable: usize,
    /// Non-byte-aligned message records validated and skipped.
    pub skipped_non_byte_messages: usize,
}

/// Returns the checked-in corpus directory.
pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(FIPS202_CORPUS_RELATIVE)
}

fn internal(detail: u32) -> Error {
    Error::internal(detail)
}

fn invalid(detail: u32) -> Error {
    Error::invalid_argument(detail)
}

fn read_json(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path).map_err(|_| internal(DETAIL_IO))?;
    serde_json::from_str(&text).map_err(|_| invalid(DETAIL_JSON))
}

/// Verifies every corpus file against its checked-in SHA-256 pin.
///
/// # Errors
///
/// Returns an error for unreadable files or any hash mismatch.
pub fn verify_corpus_hashes() -> Result<usize> {
    let directory = corpus_dir();
    for (file, expected) in FIPS202_FILE_HASHES {
        let path = directory.join(file);
        let bytes = fs::read(&path).map_err(|_| internal(DETAIL_IO))?;
        let digest = <sha2::Sha256 as sha2::Digest>::digest(&bytes);
        let actual = hex::encode(digest);
        if actual != expected {
            return Err(internal(DETAIL_HASH));
        }
    }
    Ok(FIPS202_FILE_HASHES.len())
}

fn object(value: &Value) -> Result<&serde_json::Map<String, Value>> {
    value.as_object().ok_or_else(|| invalid(DETAIL_JSON))
}

fn exact_keys(object: &serde_json::Map<String, Value>, expected: &[&str]) -> Result<()> {
    if object.len() != expected.len() {
        return Err(invalid(DETAIL_SCHEMA));
    }
    for key in expected {
        if !object.contains_key(*key) {
            return Err(invalid(DETAIL_SCHEMA));
        }
    }
    Ok(())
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

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(invalid(DETAIL_HEX));
    }
    hex::decode(text).map_err(|_| invalid(DETAIL_HEX))
}

fn validate_source_metadata(object: &serde_json::Map<String, Value>) -> Result<()> {
    let url = string(object, "sourcePdf")?;
    let hash = string(object, "sourceSha256")?;
    if !url.starts_with("https://csrc.nist.gov/") || hash.len() != 64 {
        return Err(invalid(DETAIL_FIELD));
    }
    let decoded = hex_bytes(hash)?;
    if decoded.len() != 32 {
        return Err(invalid(DETAIL_HEX));
    }
    Ok(())
}

fn check_output_bits(actual: &[u8], expected: &[u8], output_bits: usize) -> Result<()> {
    let rounded = output_bits
        .checked_add(7)
        .ok_or_else(|| internal(DETAIL_BITS))?;
    let needed = rounded.wrapping_div(8);
    if actual.len() != needed || expected.len() != needed {
        return Err(invalid(DETAIL_BITS));
    }
    let complete = output_bits.wrapping_div(8);
    let full_actual = actual
        .get(..complete)
        .ok_or_else(|| internal(DETAIL_BITS))?;
    let full_expected = expected
        .get(..complete)
        .ok_or_else(|| internal(DETAIL_BITS))?;
    if full_actual != full_expected {
        return Err(internal(DETAIL_DIFFERENTIAL));
    }
    let remainder = output_bits.wrapping_rem(8);
    if remainder == 0 {
        return Ok(());
    }
    let shift = u32::try_from(remainder).map_err(|_| internal(DETAIL_BITS))?;
    let mask = u8::try_from(
        1_u16
            .checked_shl(shift)
            .ok_or_else(|| internal(DETAIL_BITS))?
            .wrapping_sub(1),
    )
    .map_err(|_| internal(DETAIL_BITS))?;
    let last_actual = *actual.get(complete).ok_or_else(|| internal(DETAIL_BITS))?;
    let last_expected = *expected
        .get(complete)
        .ok_or_else(|| internal(DETAIL_BITS))?;
    if last_expected & !mask != 0 || last_actual & mask != last_expected {
        return Err(internal(DETAIL_DIFFERENTIAL));
    }
    Ok(())
}

fn bits_to_bytes(bits: &str, bit_length: usize) -> Result<Vec<u8>> {
    if bits.len() != bit_length {
        return Err(invalid(DETAIL_BITS));
    }
    let mut out = vec![0_u8; bit_length.div_ceil(8)];
    for (index, bit) in bits.bytes().enumerate() {
        match bit {
            b'0' => {}
            b'1' => {
                let slot = out
                    .get_mut(index.wrapping_div(8))
                    .ok_or_else(|| internal(DETAIL_BITS))?;
                let shift =
                    u32::try_from(index.wrapping_rem(8)).map_err(|_| internal(DETAIL_BITS))?;
                let value = 1_u8
                    .checked_shl(shift)
                    .ok_or_else(|| internal(DETAIL_BITS))?;
                *slot |= value;
            }
            _ => return Err(invalid(DETAIL_BITS)),
        }
    }
    Ok(out)
}

fn validate_bits(bits: &str, bit_length: usize) -> Result<()> {
    if bits.len() != bit_length || !bits.as_bytes().iter().all(|bit| matches!(bit, b'0' | b'1')) {
        return Err(invalid(DETAIL_BITS));
    }
    Ok(())
}

fn parse_example(record: &Value) -> Result<Option<Fips202Vector>> {
    let object = object(record)?;
    exact_keys(
        object,
        &[
            "function",
            "messageBits",
            "messageBitLength",
            "outputHex",
            "outputBitLength",
            "sourcePdf",
            "sourceSha256",
        ],
    )?;
    validate_source_metadata(object)?;
    let function =
        Fips202Function::parse(string(object, "function")?).ok_or_else(|| invalid(DETAIL_FIELD))?;
    let message_bits = string(object, "messageBits")?;
    let message_bit_length = integer(object, "messageBitLength")?;
    let output_bits = integer(object, "outputBitLength")?;
    validate_bits(message_bits, message_bit_length)?;
    if let Some(fixed) = function.digest_bytes() {
        if output_bits != fixed.wrapping_mul(8) {
            return Err(invalid(DETAIL_BITS));
        }
    } else if output_bits != 4096 {
        return Err(invalid(DETAIL_BITS));
    }
    let expected = hex_bytes(string(object, "outputHex")?)?;
    let rounded = output_bits
        .checked_add(7)
        .ok_or_else(|| internal(DETAIL_BITS))?;
    if expected.len() != rounded.wrapping_div(8) {
        return Err(invalid(DETAIL_BITS));
    }
    let message = bits_to_bytes(message_bits, message_bit_length)?;
    Ok(Some(Fips202Vector {
        function,
        message,
        message_bits: message_bit_length,
        expected,
        output_bits,
    }))
}

/// Parses `all_examples.json` strictly and returns byte-aligned vectors.
///
/// # Errors
///
/// Returns an error for schema drift, duplicates, bad hex, or bad bit lengths.
pub fn parse_examples(path: &Path) -> Result<(Vec<Fips202Vector>, CorpusReport)> {
    let document = read_json(path)?;
    let root = object(&document)?;
    exact_keys(
        root,
        &["schema", "source", "sourcePage", "retrieved", "vectors"],
    )?;
    if string(root, "schema")? != "pqcrypto-fips202-examples-v1" {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let records = root
        .get("vectors")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
    if records.len() != 36 {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let mut vectors = Vec::new();
    let mut seen: Vec<(Fips202Function, usize)> = Vec::new();
    let mut skipped = 0_usize;
    for record in records {
        let object = object(record)?;
        let function = Fips202Function::parse(string(object, "function")?)
            .ok_or_else(|| invalid(DETAIL_FIELD))?;
        let message_bit_length = integer(object, "messageBitLength")?;
        let key = (function, message_bit_length);
        if seen.contains(&key) {
            return Err(invalid(DETAIL_DUPLICATE));
        }
        seen.push(key);
        match parse_example(record)? {
            Some(vector) => vectors.push(vector),
            None => skipped = skipped.wrapping_add(1),
        }
    }
    if vectors.len() != 36 || skipped != 0 {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let runnable = vectors.len();
    Ok((
        vectors,
        CorpusReport {
            runnable,
            skipped_non_byte_messages: skipped,
        },
    ))
}

fn parse_byte_aligned_record(record: &Value) -> Result<Fips202Vector> {
    let object = object(record)?;
    let function =
        Fips202Function::parse(string(object, "function")?).ok_or_else(|| invalid(DETAIL_FIELD))?;
    let mut message = hex_bytes(string(object, "messageHex")?)?;
    if let Some(repeats) = object.get("messageRepeats") {
        let count = usize::try_from(repeats.as_u64().ok_or_else(|| invalid(DETAIL_FIELD))?)
            .map_err(|_| internal(DETAIL_FIELD))?;
        let original = message;
        message = Vec::new();
        for _ in 0..count {
            message.extend_from_slice(&original);
        }
        exact_keys(
            object,
            &[
                "function",
                "messageHex",
                "messageRepeats",
                "outputHex",
                "sourcePdf",
                "sourceSha256",
            ],
        )?;
    } else {
        exact_keys(
            object,
            &[
                "function",
                "messageHex",
                "outputHex",
                "sourcePdf",
                "sourceSha256",
            ],
        )?;
    }
    validate_source_metadata(object)?;
    let expected = hex_bytes(string(object, "outputHex")?)?;
    let output_bits = expected
        .len()
        .checked_mul(8)
        .ok_or_else(|| internal(DETAIL_BITS))?;
    if let Some(fixed) = function.digest_bytes() {
        if expected.len() != fixed {
            return Err(invalid(DETAIL_BITS));
        }
    } else if expected.len() != 64 {
        return Err(invalid(DETAIL_BITS));
    }
    let message_bits = message
        .len()
        .checked_mul(8)
        .ok_or_else(|| internal(DETAIL_BITS))?;
    Ok(Fips202Vector {
        function,
        message,
        message_bits,
        expected,
        output_bits,
    })
}

/// Parses `byte_aligned_vectors.json` strictly.
///
/// # Errors
///
/// Returns an error for schema drift, duplicates, bad hex, or wrong lengths.
pub fn parse_byte_aligned(path: &Path) -> Result<Vec<Fips202Vector>> {
    let document = read_json(path)?;
    let root = object(&document)?;
    exact_keys(root, &["schema", "source", "retrieved", "vectors"])?;
    if string(root, "schema")? != "pqcrypto-fips202-byte-v1" {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let records = root
        .get("vectors")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
    if records.len() != 12 {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let mut vectors = Vec::new();
    let mut seen: Vec<(Fips202Function, usize)> = Vec::new();
    for record in records {
        let vector = parse_byte_aligned_record(record)?;
        let key = (vector.function, vector.message.len());
        if seen.contains(&key) {
            return Err(invalid(DETAIL_DUPLICATE));
        }
        seen.push(key);
        vectors.push(vector);
    }
    Ok(vectors)
}

/// Parses `shake_truncation.json` strictly.
///
/// # Errors
///
/// Returns an error for schema drift, duplicate lengths, or inconsistent bits.
pub fn parse_truncation(path: &Path) -> Result<Vec<Fips202Vector>> {
    let document = read_json(path)?;
    let root = object(&document)?;
    exact_keys(
        root,
        &[
            "schema",
            "source",
            "sourcePage",
            "retrieved",
            "note",
            "vectors",
        ],
    )?;
    if string(root, "schema")? != "pqcrypto-fips202-shake-truncation-v1" {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let records = root
        .get("vectors")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
    if records.len() != 9 {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let mut vectors = Vec::new();
    let mut seen: Vec<usize> = Vec::new();
    for record in records {
        vectors.push(parse_truncation_record(record, &mut seen)?);
    }
    Ok(vectors)
}

fn parse_truncation_record(record: &Value, seen: &mut Vec<usize>) -> Result<Fips202Vector> {
    let object = object(record)?;
    exact_keys(
        object,
        &[
            "function",
            "messageBits",
            "messageBitLength",
            "outputBitLength",
            "outputHex",
            "sourcePdf",
            "sourceSha256",
        ],
    )?;
    validate_source_metadata(object)?;
    if Fips202Function::parse(string(object, "function")?) != Some(Fips202Function::Shake128) {
        return Err(invalid(DETAIL_FIELD));
    }
    validate_bits(
        string(object, "messageBits")?,
        integer(object, "messageBitLength")?,
    )?;
    if integer(object, "messageBitLength")? != 0 {
        return Err(invalid(DETAIL_BITS));
    }
    let output_bits = integer(object, "outputBitLength")?;
    if !(4088..=4096).contains(&output_bits) || seen.contains(&output_bits) {
        return Err(invalid(DETAIL_DUPLICATE));
    }
    seen.push(output_bits);
    let expected = hex_bytes(string(object, "outputHex")?)?;
    let rounded = output_bits
        .checked_add(7)
        .ok_or_else(|| internal(DETAIL_BITS))?;
    if expected.len() != rounded.wrapping_div(8) {
        return Err(invalid(DETAIL_BITS));
    }
    Ok(Fips202Vector {
        function: Fips202Function::Shake128,
        message: Vec::new(),
        message_bits: 0,
        expected,
        output_bits,
    })
}

fn compute_ours(vector: &Fips202Vector) -> Result<Vec<u8>> {
    if !vector.message_bits.is_multiple_of(8) {
        return compute_ours_bits(vector);
    }
    let length = vector.expected.len();
    match vector.function {
        Fips202Function::Sha3_224 => digest_ours::<28>(&vector.message, length, |input| {
            let mut h = Sha3_224::new()?;
            h.update(input)?;
            h.digest()
        }),
        Fips202Function::Sha3_256 => digest_ours::<32>(&vector.message, length, |input| {
            let mut h = Sha3_256::new()?;
            h.update(input)?;
            h.digest()
        }),
        Fips202Function::Sha3_384 => digest_ours::<48>(&vector.message, length, |input| {
            let mut h = Sha3_384::new()?;
            h.update(input)?;
            h.digest()
        }),
        Fips202Function::Sha3_512 => digest_ours::<64>(&vector.message, length, |input| {
            let mut h = Sha3_512::new()?;
            h.update(input)?;
            h.digest()
        }),
        Fips202Function::Shake128 => {
            let mut h = Shake128::new()?;
            h.update(&vector.message)?;
            let mut reader = h.finalize()?;
            let mut out = vec![0_u8; length];
            reader.squeeze(&mut out)?;
            Ok(out)
        }
        Fips202Function::Shake256 => {
            let mut h = Shake256::new()?;
            h.update(&vector.message)?;
            let mut reader = h.finalize()?;
            let mut out = vec![0_u8; length];
            reader.squeeze(&mut out)?;
            Ok(out)
        }
    }
}

fn compute_ours_bits(vector: &Fips202Vector) -> Result<Vec<u8>> {
    let rate = named_rate(vector.function.name()).ok_or_else(|| invalid(DETAIL_FIELD))?;
    let (domain, domain_bits) = match vector.function {
        Fips202Function::Shake128 | Fips202Function::Shake256 => (0x1F_u8, 5_u32),
        Fips202Function::Sha3_224
        | Fips202Function::Sha3_256
        | Fips202Function::Sha3_384
        | Fips202Function::Sha3_512 => (0x06_u8, 3_u32),
    };
    let mut sponge = BitSponge::new(rate, domain, domain_bits)?;
    sponge.absorb_bits(&vector.message, vector.message_bits)?;
    sponge.finalize()?;
    let mut out = vec![0_u8; vector.expected.len()];
    sponge.squeeze_bits(&mut out, vector.output_bits)?;
    Ok(out)
}

fn digest_ours<const N: usize>(
    message: &[u8],
    expected_length: usize,
    run: impl FnOnce(&[u8]) -> Result<[u8; N]>,
) -> Result<Vec<u8>> {
    if expected_length != N {
        return Err(invalid(DETAIL_BITS));
    }
    let digest = run(message)?;
    Ok(digest.to_vec())
}

fn compute_oracle(vector: &Fips202Vector) -> Result<Vec<u8>> {
    if !vector.message_bits.is_multiple_of(8) {
        return oracle_fips202_bits(
            vector.function.name(),
            &vector.message,
            vector.message_bits,
            vector.output_bits,
        );
    }
    let length = vector.expected.len();
    if let Some(fixed) = vector.function.digest_bytes() {
        if fixed != length {
            return Err(invalid(DETAIL_BITS));
        }
        let digest = match vector.function {
            Fips202Function::Sha3_224 => {
                <sha3::Sha3_224 as sha3::Digest>::digest(&vector.message).to_vec()
            }
            Fips202Function::Sha3_256 => {
                <sha3::Sha3_256 as sha3::Digest>::digest(&vector.message).to_vec()
            }
            Fips202Function::Sha3_384 => {
                <sha3::Sha3_384 as sha3::Digest>::digest(&vector.message).to_vec()
            }
            Fips202Function::Sha3_512 => {
                <sha3::Sha3_512 as sha3::Digest>::digest(&vector.message).to_vec()
            }
            Fips202Function::Shake128 | Fips202Function::Shake256 => Vec::new(),
        };
        let independent = oracle_fips202(vector.function.name(), &vector.message, length)?;
        if digest != independent {
            return Err(internal(DETAIL_DIFFERENTIAL));
        }
        return Ok(independent);
    }
    oracle_fips202(vector.function.name(), &vector.message, length)
}

/// Runs one vector against our implementation, the oracle, and the expected
/// output bits.
///
/// # Errors
///
/// Returns an error on any disagreement or invalid output length.
pub fn run_vector(vector: &Fips202Vector) -> Result<()> {
    let ours = compute_ours(vector)?;
    let oracle = compute_oracle(vector)?;
    if ours != oracle {
        return Err(internal(DETAIL_DIFFERENTIAL));
    }
    check_output_bits(&ours, &vector.expected, vector.output_bits)
}

/// Runs the complete checked-in FIPS 202 corpus.
///
/// # Errors
///
/// Returns an error for hash mismatches, schema drift, or any vector failure.
pub fn run_corpus() -> Result<CorpusReport> {
    let checked = verify_corpus_hashes()?;
    if checked != FIPS202_FILE_HASHES.len() {
        return Err(internal(DETAIL_HASH));
    }
    let directory = corpus_dir();
    let (examples, report) = parse_examples(&directory.join("all_examples.json"))?;
    let byte_aligned = parse_byte_aligned(&directory.join("byte_aligned_vectors.json"))?;
    let truncation = parse_truncation(&directory.join("shake_truncation.json"))?;
    for vector in examples
        .iter()
        .chain(byte_aligned.iter())
        .chain(truncation.iter())
    {
        run_vector(vector)?;
    }
    Ok(report)
}

/// Returns the number of vectors in the checked-in corpus.
pub fn corpus_vector_count() -> Result<usize> {
    let directory = corpus_dir();
    let (examples, _) = parse_examples(&directory.join("all_examples.json"))?;
    let byte_aligned = parse_byte_aligned(&directory.join("byte_aligned_vectors.json"))?;
    let truncation = parse_truncation(&directory.join("shake_truncation.json"))?;
    let mut total = examples.len();
    total = total
        .checked_add(byte_aligned.len())
        .ok_or_else(|| internal(DETAIL_BITS))?;
    total = total
        .checked_add(truncation.len())
        .ok_or_else(|| internal(DETAIL_BITS))?;
    Ok(total)
}
