//! Host-only ML-DSA ACVP corpus validation.
//!
//! The runner consumes the checked-in Dart `pqcrypto` FIPS 204 ACVP
//! prompt/expectedResults pairs for `keyGen`, `sigGen`, and `sigVer`. It
//! rejects schema drift, duplicate fields, bad hex, wrong lengths, and
//! mismatched prompt/result identifiers, and executes every case.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqcore_mldsa::{MlDsa44, MlDsa65, MlDsa87, PreHash, PublicKey, SignatureBytes};
use pqcore_secret::SecretBytes;
use pqcore_types::error::{Error, Result};
use serde_json::Value;

const DETAIL_IO: u32 = 0x0401;
const DETAIL_JSON: u32 = 0x0402;
const DETAIL_SCHEMA: u32 = 0x0403;
const DETAIL_FIELD: u32 = 0x0404;
const DETAIL_HEX: u32 = 0x0405;
const DETAIL_HASH: u32 = 0x0406;
const DETAIL_DIFFERENTIAL: u32 = 0x0407;
const DETAIL_LENGTH: u32 = 0x0408;
const DETAIL_ORDER: u32 = 0x0409;

/// Path to the checked-in ML-DSA corpus, relative to this crate.
pub const MLDSA_CORPUS_RELATIVE: &str = "../../../testdata/mldsa";

/// SHA-256 pins for the checked-in ML-DSA ACVP corpus files.
pub const MLDSA_FILE_HASHES: [(&str, &str); 6] = [
    (
        "acvp/ML-DSA-keyGen-FIPS204/prompt.json",
        "43e81ad820e495dbcad086fe27c1008393a8c32100bbbff77c558c3f06dcefef",
    ),
    (
        "acvp/ML-DSA-keyGen-FIPS204/expectedResults.json",
        "361f47ca19d592adcc66ff2cb591686ad785fea157b295648738bed6921a68df",
    ),
    (
        "acvp/ML-DSA-sigGen-FIPS204/prompt.json",
        "447749d72817b211160d243311ce32302f3023e59c355b0f70be2bd3e9e7830d",
    ),
    (
        "acvp/ML-DSA-sigGen-FIPS204/expectedResults.json",
        "228d011bbe274aeb93e22eea1e0d57b78f43795cf6a64fb5ef1e626485a0bedb",
    ),
    (
        "acvp/ML-DSA-sigVer-FIPS204/prompt.json",
        "e2cba4589389756fa0bea1a7e6837138bf0a81f9d14234c9ee8f6d33caa1654e",
    ),
    (
        "acvp/ML-DSA-sigVer-FIPS204/expectedResults.json",
        "e1d84ef1b2f35196278ab0b0ed6a46ec62cc03d2dfa92c564199e1999bfb8ea6",
    ),
];

/// ML-DSA parameter sets used by the corpus runner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlDsaParameterSet {
    /// ML-DSA-44.
    D44,
    /// ML-DSA-65.
    D65,
    /// ML-DSA-87.
    D87,
}

impl MlDsaParameterSet {
    /// Parses an exact ACVP parameter-set name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ML-DSA-44" => Some(Self::D44),
            "ML-DSA-65" => Some(Self::D65),
            "ML-DSA-87" => Some(Self::D87),
            _ => None,
        }
    }

    /// Returns the canonical name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::D44 => "ML-DSA-44",
            Self::D65 => "ML-DSA-65",
            Self::D87 => "ML-DSA-87",
        }
    }

    /// Returns the public-key byte length.
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::D44 => 1312,
            Self::D65 => 1952,
            Self::D87 => 2592,
        }
    }

    /// Returns the secret-key byte length.
    pub const fn secret_key_bytes(self) -> usize {
        match self {
            Self::D44 => 2560,
            Self::D65 => 4032,
            Self::D87 => 4896,
        }
    }

    /// Returns the signature byte length.
    pub const fn signature_bytes(self) -> usize {
        match self {
            Self::D44 => 2420,
            Self::D65 => 3309,
            Self::D87 => 4627,
        }
    }
}

/// Counts of ACVP cases executed per mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AcvpReport {
    /// Key-generation cases.
    pub keygen: usize,
    /// Signature-generation cases.
    pub siggen: usize,
    /// Signature-verification cases.
    pub sigver: usize,
}

impl AcvpReport {
    /// Adds another report into this one.
    pub fn merge(&mut self, other: Self) {
        self.keygen = self.keygen.wrapping_add(other.keygen);
        self.siggen = self.siggen.wrapping_add(other.siggen);
        self.sigver = self.sigver.wrapping_add(other.sigver);
    }

    /// Total number of executed cases.
    pub const fn total(&self) -> usize {
        self.keygen
            .wrapping_add(self.siggen)
            .wrapping_add(self.sigver)
    }
}

/// Returns the checked-in ML-DSA corpus directory.
pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(MLDSA_CORPUS_RELATIVE)
}

fn internal(detail: u32) -> Error {
    Error::internal(detail)
}

fn invalid(detail: u32) -> Error {
    Error::invalid_argument(detail)
}

fn mismatch() -> Error {
    internal(DETAIL_DIFFERENTIAL)
}

fn require_len(actual: usize, expected: usize) -> Result<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(invalid(DETAIL_LENGTH))
    }
}

/// Verifies every checked-in ML-DSA ACVP file against its SHA-256 pin.
///
/// # Errors
///
/// Returns an error for unreadable files or any hash mismatch.
pub fn verify_corpus_hashes() -> Result<usize> {
    let directory = corpus_dir();
    for (file, expected) in MLDSA_FILE_HASHES {
        let path = directory.join(file);
        let bytes = fs::read(&path).map_err(|_| internal(DETAIL_IO))?;
        let digest = <sha2::Sha256 as sha2::Digest>::digest(&bytes);
        if hex::encode(digest) != expected {
            return Err(internal(DETAIL_HASH));
        }
    }
    Ok(MLDSA_FILE_HASHES.len())
}

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(invalid(DETAIL_HEX));
    }
    hex::decode(text).map_err(|_| invalid(DETAIL_HEX))
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    require_len(bytes.len(), N)?;
    bytes.try_into().map_err(|_| invalid(DETAIL_LENGTH))
}

fn secret_from_bytes<const N: usize>(bytes: &[u8]) -> Result<SecretBytes<N>> {
    Ok(SecretBytes::from_array(fixed(bytes)?))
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
    usize::try_from(raw).map_err(|_| invalid(DETAIL_FIELD))
}

fn boolean(object: &serde_json::Map<String, Value>, key: &str) -> Result<bool> {
    object
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid(DETAIL_FIELD))
}

fn read_json(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path).map_err(|_| internal(DETAIL_IO))?;
    serde_json::from_str(&text).map_err(|_| invalid(DETAIL_JSON))
}

fn arrays<'a>(document: &'a Value, key: &str) -> Result<&'a Vec<Value>> {
    object(document)?
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(DETAIL_SCHEMA))
}

fn validate_header(document: &Value, mode: &str) -> Result<()> {
    let root = object(document)?;
    exact_keys(
        root,
        &[
            "algorithm",
            "isSample",
            "mode",
            "revision",
            "testGroups",
            "vsId",
        ],
    )?;
    if string(root, "algorithm")? != "ML-DSA"
        || string(root, "mode")? != mode
        || string(root, "revision")? != "FIPS204"
    {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let _ = integer(root, "vsId")?;
    let _ = boolean(root, "isSample")?;
    Ok(())
}

fn parse_hex_field(object: &serde_json::Map<String, Value>, key: &str) -> Result<Vec<u8>> {
    hex_bytes(string(object, key)?)
}

fn test_array(group: &serde_json::Map<String, Value>) -> Result<&Vec<Value>> {
    group
        .get("tests")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(DETAIL_SCHEMA))
}

fn expected_by_id(group: &serde_json::Map<String, Value>) -> Result<BTreeMap<usize, &Value>> {
    let mut expected = BTreeMap::new();
    for test in test_array(group)? {
        let object = object(test)?;
        let id = integer(object, "tcId")?;
        if expected.insert(id, test).is_some() {
            return Err(invalid(DETAIL_SCHEMA));
        }
    }
    Ok(expected)
}

fn group_id(group: &serde_json::Map<String, Value>) -> Result<usize> {
    integer(group, "tgId")
}

fn check_group_pair(
    prompt_group: &serde_json::Map<String, Value>,
    result_group: &serde_json::Map<String, Value>,
) -> Result<()> {
    if group_id(prompt_group)? != group_id(result_group)? {
        return Err(invalid(DETAIL_ORDER));
    }
    Ok(())
}

/// Maps an ACVP `hashAlg` name to a FIPS 204 Table 2 pre-hash.
fn prehash(name: &str) -> Option<PreHash> {
    match name {
        "SHA2-224" => Some(PreHash::Sha224),
        "SHA2-256" => Some(PreHash::Sha256),
        "SHA2-384" => Some(PreHash::Sha384),
        "SHA2-512" => Some(PreHash::Sha512),
        "SHA2-512/224" => Some(PreHash::Sha512_224),
        "SHA2-512/256" => Some(PreHash::Sha512_256),
        "SHA3-224" => Some(PreHash::Sha3_224),
        "SHA3-256" => Some(PreHash::Sha3_256),
        "SHA3-384" => Some(PreHash::Sha3_384),
        "SHA3-512" => Some(PreHash::Sha3_512),
        "SHAKE-128" => Some(PreHash::Shake128),
        "SHAKE-256" => Some(PreHash::Shake256),
        _ => None,
    }
}

/// How a signature case feeds the implementation.
enum SigningInput {
    External {
        message: Vec<u8>,
        context: Vec<u8>,
        prehash: Option<PreHash>,
    },
    Internal {
        message: Vec<u8>,
    },
    ExternalMu {
        mu: [u8; 64],
    },
}

fn check_keypair<const SK: usize>(
    actual_pk: &[u8],
    actual_sk: &SecretBytes<SK>,
    expected_pk: &[u8],
    expected_sk: &[u8],
) -> Result<()> {
    if actual_pk != expected_pk || actual_sk.as_secret_slice() != expected_sk {
        return Err(mismatch());
    }
    Ok(())
}

macro_rules! sign_with_secret {
    ($level:ty, $sig_n:expr, $secret:expr, $rnd:expr, $input:expr) => {{
        let mut signature = SignatureBytes::<$sig_n>::zeroed();
        match $input {
            SigningInput::External {
                message,
                context,
                prehash,
            } => match prehash {
                Some(prehash) => {
                    <$level>::hash_sign($secret, message, context, *prehash, $rnd, &mut signature)?
                }
                None => <$level>::sign($secret, message, context, $rnd, &mut signature)?,
            },
            SigningInput::Internal { message } => {
                <$level>::sign_internal($secret, message, $rnd, &mut signature)?
            }
            SigningInput::ExternalMu { mu } => {
                <$level>::sign_external_mu($secret, mu, $rnd, &mut signature)?
            }
        }
        signature.as_bytes().to_vec()
    }};
}

macro_rules! try_sign_at {
    ($level:ty, $sk_n:expr, $sig_n:expr, $sk:expr, $rnd:expr, $input:expr) => {{
        let secret: SecretBytes<$sk_n> = secret_from_bytes($sk)?;
        sign_with_secret!($level, $sig_n, &secret, $rnd, $input)
    }};
}

macro_rules! seed_sign_at {
    ($level:ty, $sig_n:expr, $seed:expr, $rnd:expr, $input:expr, $expected_pk:expr) => {{
        let (pk, sk) = <$level>::keygen_derand($seed)?;
        if let Some(expected) = $expected_pk {
            if expected != pk.as_bytes() {
                return Err(mismatch());
            }
        }
        sign_with_secret!($level, $sig_n, &sk, $rnd, $input)
    }};
}

fn try_sign(
    set: MlDsaParameterSet,
    secret_key: &[u8],
    rnd: &[u8; 32],
    input: &SigningInput,
) -> Result<Vec<u8>> {
    match set {
        MlDsaParameterSet::D44 => Ok(try_sign_at!(MlDsa44, 2560, 2420, secret_key, rnd, input)),
        MlDsaParameterSet::D65 => Ok(try_sign_at!(MlDsa65, 4032, 3309, secret_key, rnd, input)),
        MlDsaParameterSet::D87 => Ok(try_sign_at!(MlDsa87, 4896, 4627, secret_key, rnd, input)),
    }
}

fn sign_case(
    set: MlDsaParameterSet,
    secret_key: &[u8],
    rnd: &[u8; 32],
    input: &SigningInput,
    expected: &[u8],
) -> Result<()> {
    require_len(expected.len(), set.signature_bytes())?;
    if try_sign(set, secret_key, rnd, input)? != expected {
        return Err(mismatch());
    }
    Ok(())
}

macro_rules! try_verify_at {
    ($level:ty, $pk_n:expr, $sig_n:expr, $pk:expr, $input:expr, $signature:expr) => {{
        let public_key = PublicKey::<$pk_n>::from_bytes($pk)?;
        let signature = SignatureBytes::<$sig_n>::from_bytes($signature)?;
        match $input {
            SigningInput::External {
                message,
                context,
                prehash,
            } => match prehash {
                Some(prehash) => {
                    <$level>::hash_verify(&public_key, message, context, *prehash, &signature)
                }
                None => <$level>::verify(&public_key, message, context, &signature),
            },
            SigningInput::Internal { message } => {
                <$level>::verify_internal(&public_key, message, &signature)
            }
            SigningInput::ExternalMu { mu } => {
                <$level>::verify_external_mu(&public_key, mu, &signature)
            }
        }
    }};
}

fn try_verify(
    set: MlDsaParameterSet,
    public_key: &[u8],
    input: &SigningInput,
    signature: &[u8],
) -> Result<()> {
    match set {
        MlDsaParameterSet::D44 => {
            try_verify_at!(MlDsa44, 1312, 2420, public_key, input, signature)
        }
        MlDsaParameterSet::D65 => {
            try_verify_at!(MlDsa65, 1952, 3309, public_key, input, signature)
        }
        MlDsaParameterSet::D87 => {
            try_verify_at!(MlDsa87, 2592, 4627, public_key, input, signature)
        }
    }
}

fn verify_case(
    set: MlDsaParameterSet,
    public_key: &[u8],
    input: &SigningInput,
    signature: &[u8],
    expected: bool,
) -> Result<()> {
    require_len(public_key.len(), set.public_key_bytes())?;
    require_len(signature.len(), set.signature_bytes())?;
    if try_verify(set, public_key, input, signature).is_ok() == expected {
        Ok(())
    } else {
        Err(mismatch())
    }
}

fn keygen_group(
    prompt_group: &serde_json::Map<String, Value>,
    result_group: &serde_json::Map<String, Value>,
) -> Result<usize> {
    exact_keys(prompt_group, &["parameterSet", "testType", "tests", "tgId"])?;
    exact_keys(result_group, &["tests", "tgId"])?;
    check_group_pair(prompt_group, result_group)?;
    if string(prompt_group, "testType")? != "AFT" {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let set = MlDsaParameterSet::parse(string(prompt_group, "parameterSet")?)
        .ok_or_else(|| invalid(DETAIL_FIELD))?;
    let expected = expected_by_id(result_group)?;
    let mut count = 0_usize;
    for test in test_array(prompt_group)? {
        let object = object(test)?;
        exact_keys(object, &["seed", "tcId"])?;
        let id = integer(object, "tcId")?;
        let want = expected
            .get(&id)
            .ok_or_else(|| invalid(DETAIL_ORDER))?
            .as_object()
            .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
        exact_keys(want, &["pk", "sk", "tcId"])?;
        if integer(want, "tcId")? != id {
            return Err(invalid(DETAIL_ORDER));
        }
        let seed: [u8; 32] = fixed(&parse_hex_field(object, "seed")?)?;
        let expected_pk = parse_hex_field(want, "pk")?;
        let expected_sk = parse_hex_field(want, "sk")?;
        require_len(expected_pk.len(), set.public_key_bytes())?;
        require_len(expected_sk.len(), set.secret_key_bytes())?;
        match set {
            MlDsaParameterSet::D44 => {
                let (pk, sk) = MlDsa44::keygen_derand(&seed)?;
                check_keypair(pk.as_bytes(), &sk, &expected_pk, &expected_sk)?;
            }
            MlDsaParameterSet::D65 => {
                let (pk, sk) = MlDsa65::keygen_derand(&seed)?;
                check_keypair(pk.as_bytes(), &sk, &expected_pk, &expected_sk)?;
            }
            MlDsaParameterSet::D87 => {
                let (pk, sk) = MlDsa87::keygen_derand(&seed)?;
                check_keypair(pk.as_bytes(), &sk, &expected_pk, &expected_sk)?;
            }
        }
        count = count.wrapping_add(1);
    }
    if count != expected.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    Ok(count)
}

/// Runs the checked-in ACVP keyGen prompt/expectedResults pair.
///
/// # Errors
///
/// Rejects schema drift, prompt/result pairing errors, and any byte mismatch.
pub fn run_acvp_keygen() -> Result<usize> {
    let directory = corpus_dir().join("acvp/ML-DSA-keyGen-FIPS204");
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    validate_header(&prompt, "keyGen")?;
    validate_header(&results, "keyGen")?;
    let prompt_groups = arrays(&prompt, "testGroups")?;
    let result_groups = arrays(&results, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    let mut total = 0_usize;
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        total = total.wrapping_add(keygen_group(object(prompt_group)?, object(result_group)?)?);
    }
    Ok(total)
}

fn signing_group_fields(
    group: &serde_json::Map<String, Value>,
    with_deterministic: bool,
) -> Result<(MlDsaParameterSet, &'static str, Option<bool>)> {
    let set = MlDsaParameterSet::parse(string(group, "parameterSet")?)
        .ok_or_else(|| invalid(DETAIL_FIELD))?;
    let interface = string(group, "signatureInterface")?;
    match interface {
        "external" => {
            let keys: &[&str] = if with_deterministic {
                &[
                    "deterministic",
                    "parameterSet",
                    "preHash",
                    "signatureInterface",
                    "testType",
                    "tests",
                    "tgId",
                ]
            } else {
                &[
                    "parameterSet",
                    "preHash",
                    "signatureInterface",
                    "testType",
                    "tests",
                    "tgId",
                ]
            };
            exact_keys(group, keys)?;
            let prehash = string(group, "preHash")?;
            if prehash != "pure" && prehash != "preHash" {
                return Err(invalid(DETAIL_FIELD));
            }
            Ok((set, "external", None))
        }
        "internal" => {
            let keys: &[&str] = if with_deterministic {
                &[
                    "deterministic",
                    "externalMu",
                    "parameterSet",
                    "signatureInterface",
                    "testType",
                    "tests",
                    "tgId",
                ]
            } else {
                &[
                    "externalMu",
                    "parameterSet",
                    "signatureInterface",
                    "testType",
                    "tests",
                    "tgId",
                ]
            };
            exact_keys(group, keys)?;
            Ok((set, "internal", Some(boolean(group, "externalMu")?)))
        }
        _ => Err(invalid(DETAIL_FIELD)),
    }
}

fn signing_input(
    object: &serde_json::Map<String, Value>,
    interface: &str,
    external_mu: Option<bool>,
) -> Result<SigningInput> {
    if interface == "external" {
        let prehash = match object.get("hashAlg") {
            Some(_) => {
                Some(prehash(string(object, "hashAlg")?).ok_or_else(|| invalid(DETAIL_FIELD))?)
            }
            None => None,
        };
        return Ok(SigningInput::External {
            message: parse_hex_field(object, "message")?,
            context: parse_hex_field(object, "context")?,
            prehash,
        });
    }
    match external_mu {
        Some(true) => Ok(SigningInput::ExternalMu {
            mu: fixed(&parse_hex_field(object, "mu")?)?,
        }),
        Some(false) => Ok(SigningInput::Internal {
            message: parse_hex_field(object, "message")?,
        }),
        None => Err(invalid(DETAIL_SCHEMA)),
    }
}

fn signing_case_keys(
    object: &serde_json::Map<String, Value>,
    interface: &str,
    external_mu: Option<bool>,
    hedged: bool,
) -> Result<Vec<&'static str>> {
    let mut keys = Vec::new();
    keys.push("sk");
    match interface {
        "external" => {
            keys.push("context");
            keys.push("message");
            if object.contains_key("hashAlg") {
                keys.push("hashAlg");
            }
        }
        "internal" => match external_mu {
            Some(true) => keys.push("mu"),
            Some(false) => keys.push("message"),
            None => return Err(invalid(DETAIL_SCHEMA)),
        },
        _ => return Err(invalid(DETAIL_FIELD)),
    }
    if hedged {
        keys.push("rnd");
    }
    keys.push("tcId");
    Ok(keys)
}

fn siggen_group(
    prompt_group: &serde_json::Map<String, Value>,
    result_group: &serde_json::Map<String, Value>,
) -> Result<usize> {
    exact_keys(result_group, &["tests", "tgId"])?;
    check_group_pair(prompt_group, result_group)?;
    let (set, interface, external_mu) = signing_group_fields(prompt_group, true)?;
    if string(prompt_group, "testType")? != "AFT" {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let deterministic = boolean(prompt_group, "deterministic")?;
    let expected = expected_by_id(result_group)?;
    let mut count = 0_usize;
    for test in test_array(prompt_group)? {
        let object = object(test)?;
        let keys = signing_case_keys(object, interface, external_mu, !deterministic)?;
        exact_keys(object, &keys)?;
        let id = integer(object, "tcId")?;
        let want = expected
            .get(&id)
            .ok_or_else(|| invalid(DETAIL_ORDER))?
            .as_object()
            .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
        exact_keys(want, &["signature", "tcId"])?;
        if integer(want, "tcId")? != id {
            return Err(invalid(DETAIL_ORDER));
        }
        let secret_key = parse_hex_field(object, "sk")?;
        require_len(secret_key.len(), set.secret_key_bytes())?;
        let rnd: [u8; 32] = if deterministic {
            [0_u8; 32]
        } else {
            fixed(&parse_hex_field(object, "rnd")?)?
        };
        let input = signing_input(object, interface, external_mu)?;
        let signature = parse_hex_field(want, "signature")?;
        sign_case(set, &secret_key, &rnd, &input, &signature)?;
        count = count.wrapping_add(1);
    }
    if count != expected.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    Ok(count)
}

/// Runs the checked-in ACVP sigGen prompt/expectedResults pair.
///
/// # Errors
///
/// Rejects schema drift, prompt/result pairing errors, and any byte mismatch.
pub fn run_acvp_siggen() -> Result<usize> {
    let directory = corpus_dir().join("acvp/ML-DSA-sigGen-FIPS204");
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    validate_header(&prompt, "sigGen")?;
    validate_header(&results, "sigGen")?;
    let prompt_groups = arrays(&prompt, "testGroups")?;
    let result_groups = arrays(&results, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    let mut total = 0_usize;
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        total = total.wrapping_add(siggen_group(object(prompt_group)?, object(result_group)?)?);
    }
    Ok(total)
}

fn verification_case_keys(
    object: &serde_json::Map<String, Value>,
    interface: &str,
    external_mu: Option<bool>,
) -> Result<Vec<&'static str>> {
    let mut keys = vec!["pk"];
    match interface {
        "external" => {
            keys.push("context");
            keys.push("message");
            if object.contains_key("hashAlg") {
                keys.push("hashAlg");
            }
        }
        "internal" => match external_mu {
            Some(true) => keys.push("mu"),
            Some(false) => keys.push("message"),
            None => return Err(invalid(DETAIL_SCHEMA)),
        },
        _ => return Err(invalid(DETAIL_FIELD)),
    }
    keys.push("signature");
    keys.push("tcId");
    Ok(keys)
}

fn sigver_group(
    prompt_group: &serde_json::Map<String, Value>,
    result_group: &serde_json::Map<String, Value>,
) -> Result<usize> {
    exact_keys(result_group, &["tests", "tgId"])?;
    check_group_pair(prompt_group, result_group)?;
    let (set, interface, external_mu) = signing_group_fields(prompt_group, false)?;
    if string(prompt_group, "testType")? != "AFT" {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let expected = expected_by_id(result_group)?;
    let mut count = 0_usize;
    for test in test_array(prompt_group)? {
        let object = object(test)?;
        exact_keys(
            object,
            &verification_case_keys(object, interface, external_mu)?,
        )?;
        let id = integer(object, "tcId")?;
        let want = expected
            .get(&id)
            .ok_or_else(|| invalid(DETAIL_ORDER))?
            .as_object()
            .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
        exact_keys(want, &["tcId", "testPassed"])?;
        if integer(want, "tcId")? != id {
            return Err(invalid(DETAIL_ORDER));
        }
        let public_key = parse_hex_field(object, "pk")?;
        let signature = parse_hex_field(object, "signature")?;
        let input = signing_input(object, interface, external_mu)?;
        verify_case(
            set,
            &public_key,
            &input,
            &signature,
            boolean(want, "testPassed")?,
        )?;
        count = count.wrapping_add(1);
    }
    if count != expected.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    Ok(count)
}

/// Runs the checked-in ACVP sigVer prompt/expectedResults pair.
///
/// # Errors
///
/// Rejects schema drift, prompt/result pairing errors, and any mismatch
/// between the expected and actual verification outcome.
pub fn run_acvp_sigver() -> Result<usize> {
    let directory = corpus_dir().join("acvp/ML-DSA-sigVer-FIPS204");
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    validate_header(&prompt, "sigVer")?;
    validate_header(&results, "sigVer")?;
    let prompt_groups = arrays(&prompt, "testGroups")?;
    let result_groups = arrays(&results, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    let mut total = 0_usize;
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        total = total.wrapping_add(sigver_group(object(prompt_group)?, object(result_group)?)?);
    }
    Ok(total)
}

/// Executes all three ACVP prompt/result pairs and combines their counts.
///
/// # Errors
///
/// Propagates schema, pairing, or differential failures.
pub fn run_acvp_corpus() -> Result<AcvpReport> {
    Ok(AcvpReport {
        keygen: run_acvp_keygen()?,
        siggen: run_acvp_siggen()?,
        sigver: run_acvp_sigver()?,
    })
}

/// Path to the checked-in Wycheproof corpus, relative to this crate.
pub const WYCHEPROOF_CORPUS_RELATIVE: &str = "../../../testdata/wycheproof";

/// SHA-256 pins for the checked-in ML-DSA Wycheproof files.
pub const WYCHEPROOF_MLDSA_FILE_HASHES: [(&str, &str); 9] = [
    (
        "mldsa/mldsa_44_sign_noseed_test.json",
        "82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442",
    ),
    (
        "mldsa/mldsa_44_sign_seed_test.json",
        "cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd",
    ),
    (
        "mldsa/mldsa_44_verify_test.json",
        "f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e",
    ),
    (
        "mldsa/mldsa_65_sign_noseed_test.json",
        "a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223",
    ),
    (
        "mldsa/mldsa_65_sign_seed_test.json",
        "e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0",
    ),
    (
        "mldsa/mldsa_65_verify_test.json",
        "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034",
    ),
    (
        "mldsa/mldsa_87_sign_noseed_test.json",
        "911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad",
    ),
    (
        "mldsa/mldsa_87_sign_seed_test.json",
        "6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e",
    ),
    (
        "mldsa/mldsa_87_verify_test.json",
        "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14",
    ),
];

/// Counts of Wycheproof cases executed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WycheproofReport {
    /// Seed-based signing cases.
    pub sign_seed: usize,
    /// Expanded-key signing cases.
    pub sign_noseed: usize,
    /// Verification cases.
    pub verify: usize,
    /// Cases that could not be executed because the API rejects the input
    /// shape before any cryptographic operation (counted as expected
    /// rejections, not silently dropped).
    pub rejected_shape: usize,
}

impl WycheproofReport {
    /// Total number of executed cases.
    pub const fn total(&self) -> usize {
        self.sign_seed
            .wrapping_add(self.sign_noseed)
            .wrapping_add(self.verify)
            .wrapping_add(self.rejected_shape)
    }
}

/// Returns the checked-in Wycheproof corpus directory.
pub fn wycheproof_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(WYCHEPROOF_CORPUS_RELATIVE)
}

/// Verifies every checked-in ML-DSA Wycheproof file against its SHA-256 pin.
///
/// # Errors
///
/// Returns an error for unreadable files or any hash mismatch.
pub fn verify_wycheproof_hashes() -> Result<usize> {
    let directory = wycheproof_dir();
    for (file, expected) in WYCHEPROOF_MLDSA_FILE_HASHES {
        let bytes = fs::read(directory.join(file)).map_err(|_| internal(DETAIL_IO))?;
        let digest = <sha2::Sha256 as sha2::Digest>::digest(&bytes);
        if hex::encode(digest) != expected {
            return Err(internal(DETAIL_HASH));
        }
    }
    Ok(WYCHEPROOF_MLDSA_FILE_HASHES.len())
}

fn optional_hex(object: &serde_json::Map<String, Value>, key: &str) -> Result<Option<Vec<u8>>> {
    match object.get(key) {
        Some(Value::String(text)) => Ok(Some(hex_bytes(text)?)),
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err(invalid(DETAIL_FIELD)),
    }
}

/// Wycheproof expected result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Expected {
    Valid,
    Invalid,
    Acceptable,
}

fn expected_result(object: &serde_json::Map<String, Value>) -> Result<Expected> {
    match string(object, "result")? {
        "valid" => Ok(Expected::Valid),
        "invalid" => Ok(Expected::Invalid),
        "acceptable" => Ok(Expected::Acceptable),
        _ => Err(invalid(DETAIL_FIELD)),
    }
}

fn level_from_algorithm(name: &str) -> Result<MlDsaParameterSet> {
    match name {
        "ML-DSA-44" => Ok(MlDsaParameterSet::D44),
        "ML-DSA-65" => Ok(MlDsaParameterSet::D65),
        "ML-DSA-87" => Ok(MlDsaParameterSet::D87),
        _ => Err(invalid(DETAIL_FIELD)),
    }
}

fn wycheproof_input(object: &serde_json::Map<String, Value>) -> Result<SigningInput> {
    if object.contains_key("mu") && !object.contains_key("msg") {
        return Ok(SigningInput::ExternalMu {
            mu: fixed(&optional_hex(object, "mu")?.unwrap_or_default())?,
        });
    }
    Ok(SigningInput::External {
        message: optional_hex(object, "msg")?.unwrap_or_default(),
        context: optional_hex(object, "ctx")?.unwrap_or_default(),
        prehash: None,
    })
}

fn wycheproof_rnd(object: &serde_json::Map<String, Value>) -> Result<[u8; 32]> {
    match optional_hex(object, "rnd")? {
        Some(bytes) => fixed(&bytes),
        None => Ok([0_u8; 32]),
    }
}

fn context_is_valid(input: &SigningInput) -> bool {
    match input {
        SigningInput::External { context, .. } => context.len() <= 255,
        SigningInput::Internal { .. } | SigningInput::ExternalMu { .. } => true,
    }
}

fn check_sign_expectation(
    outcome: Result<Vec<u8>>,
    expected: Expected,
    expected_signature: &[u8],
) -> Result<()> {
    match expected {
        Expected::Valid => {
            if outcome? != expected_signature {
                return Err(mismatch());
            }
        }
        Expected::Invalid => {
            if outcome.is_ok() {
                return Err(mismatch());
            }
        }
        Expected::Acceptable => {}
    }
    Ok(())
}

fn check_verify_expectation(outcome: Result<()>, expected: Expected) -> Result<()> {
    match expected {
        Expected::Valid => outcome,
        Expected::Invalid => {
            if outcome.is_ok() {
                Err(mismatch())
            } else {
                Ok(())
            }
        }
        Expected::Acceptable => Ok(()),
    }
}

fn wycheproof_sign_outcome(
    set: MlDsaParameterSet,
    secret_key: Option<&(Vec<u8>, bool)>,
    rnd: Result<[u8; 32]>,
    input: &SigningInput,
    public_key: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let (bytes, is_seed) = secret_key.ok_or_else(|| internal(DETAIL_LENGTH))?;
    let rnd = rnd?;
    if !*is_seed {
        return try_sign(set, bytes, &rnd, input);
    }
    let seed: [u8; 32] = fixed(bytes)?;
    match set {
        MlDsaParameterSet::D44 => Ok(seed_sign_at!(MlDsa44, 2420, &seed, &rnd, input, public_key)),
        MlDsaParameterSet::D65 => Ok(seed_sign_at!(MlDsa65, 3309, &seed, &rnd, input, public_key)),
        MlDsaParameterSet::D87 => Ok(seed_sign_at!(MlDsa87, 4627, &seed, &rnd, input, public_key)),
    }
}

fn wycheproof_sign_file(path: &Path) -> Result<(usize, usize)> {
    let document = read_json(path)?;
    let root = object(&document)?;
    let set = level_from_algorithm(string(root, "algorithm")?)?;
    let mut executed = 0_usize;
    let mut rejected = 0_usize;
    for group in arrays(&document, "testGroups")? {
        let group = object(group)?;
        if string(group, "type")? != "MlDsaSign" {
            return Err(invalid(DETAIL_SCHEMA));
        }
        let public_key = optional_hex(group, "publicKey")?;
        let secret_key = match optional_hex(group, "privateKey")? {
            Some(bytes) => Some((bytes, false)),
            None => optional_hex(group, "privateSeed")?.map(|bytes| (bytes, true)),
        };
        for test in test_array(group)? {
            let test = object(test)?;
            let expected = expected_result(test)?;
            let signature = optional_hex(test, "sig")?.unwrap_or_default();
            let input = match wycheproof_input(test) {
                Ok(input) => input,
                Err(_) => {
                    if expected == Expected::Valid {
                        return Err(mismatch());
                    }
                    rejected = rejected.wrapping_add(1);
                    continue;
                }
            };
            if !context_is_valid(&input) {
                if expected == Expected::Valid {
                    return Err(mismatch());
                }
                rejected = rejected.wrapping_add(1);
                continue;
            }
            let outcome = wycheproof_sign_outcome(
                set,
                secret_key.as_ref(),
                wycheproof_rnd(test),
                &input,
                public_key.as_deref(),
            );
            check_sign_expectation(outcome, expected, &signature)?;
            executed = executed.wrapping_add(1);
        }
    }
    Ok((executed, rejected))
}

fn wycheproof_verify_file(path: &Path) -> Result<(usize, usize)> {
    let document = read_json(path)?;
    let root = object(&document)?;
    let set = level_from_algorithm(string(root, "algorithm")?)?;
    let mut executed = 0_usize;
    let mut rejected = 0_usize;
    for group in arrays(&document, "testGroups")? {
        let group = object(group)?;
        if string(group, "type")? != "MlDsaVerify" {
            return Err(invalid(DETAIL_SCHEMA));
        }
        let public_key = optional_hex(group, "publicKey")?.unwrap_or_default();
        for test in test_array(group)? {
            let test = object(test)?;
            let expected = expected_result(test)?;
            let signature = optional_hex(test, "sig")?.unwrap_or_default();
            let input = wycheproof_input(test)?;
            if public_key.len() != set.public_key_bytes()
                || signature.len() != set.signature_bytes()
                || !context_is_valid(&input)
            {
                if expected == Expected::Valid {
                    return Err(mismatch());
                }
                rejected = rejected.wrapping_add(1);
                continue;
            }
            let outcome = try_verify(set, &public_key, &input, &signature);
            check_verify_expectation(outcome, expected)?;
            executed = executed.wrapping_add(1);
        }
    }
    Ok((executed, rejected))
}

fn wycheproof_files(kind: &str) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for number in [44_u8, 65, 87] {
        let name = format!("mldsa_{number}_{kind}_test.json");
        files.push(wycheproof_dir().join("mldsa").join(name));
    }
    Ok(files)
}

fn run_wycheproof_files(kind: &str) -> Result<(usize, usize)> {
    let mut executed = 0_usize;
    let mut rejected = 0_usize;
    for path in wycheproof_files(kind)? {
        let (count, shape) = if kind == "verify" {
            wycheproof_verify_file(&path)?
        } else {
            wycheproof_sign_file(&path)?
        };
        executed = executed.wrapping_add(count);
        rejected = rejected.wrapping_add(shape);
    }
    Ok((executed, rejected))
}

/// Runs every ML-DSA Wycheproof corpus file.
///
/// # Errors
///
/// Propagates schema, encoding, or differential failures.
pub fn run_wycheproof_corpus() -> Result<WycheproofReport> {
    let (sign_seed, seed_rejected) = run_wycheproof_files("sign_seed")?;
    let (sign_noseed, noseed_rejected) = run_wycheproof_files("sign_noseed")?;
    let (verify, verify_rejected) = run_wycheproof_files("verify")?;
    Ok(WycheproofReport {
        sign_seed,
        sign_noseed,
        verify,
        rejected_shape: seed_rejected
            .wrapping_add(noseed_rejected)
            .wrapping_add(verify_rejected),
    })
}
