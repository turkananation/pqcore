//! Host-only SLH-DSA ACVP corpus validation.
//!
//! The runner consumes the checked-in NIST ACVP-Server FIPS 205
//! prompt/expectedResults pairs for `keyGen`, `sigGen`, and `sigVer`. It
//! rejects schema drift, bad hex, wrong lengths, and mismatched
//! prompt/result identifiers, and executes every case for all twelve
//! parameter sets.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqcore_secret::SecretBytes;
use pqcore_slhdsa::{
    PreHash, PublicKey, SignatureBytes, SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f,
    SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s,
    SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
};
use pqcore_types::error::{Error, Result};
use serde_json::{Map, Value};

const DETAIL_IO: u32 = 0x0501;
const DETAIL_JSON: u32 = 0x0502;
const DETAIL_SCHEMA: u32 = 0x0503;
const DETAIL_FIELD: u32 = 0x0504;
const DETAIL_HEX: u32 = 0x0505;
const DETAIL_HASH: u32 = 0x0506;
const DETAIL_DIFFERENTIAL: u32 = 0x0507;
const DETAIL_LENGTH: u32 = 0x0508;
const DETAIL_ORDER: u32 = 0x0509;

/// Path to the checked-in SLH-DSA corpus, relative to this crate.
pub const SLHDSA_CORPUS_RELATIVE: &str = "../../../testdata/slhdsa";

/// SHA-256 pins for the checked-in SLH-DSA ACVP corpus files.
pub const SLHDSA_FILE_HASHES: [(&str, &str); 6] = [
    (
        "acvp/SLH-DSA-keyGen-FIPS205/prompt.json",
        "bce170976f257ee3dfc8c54ea46722ccb553539847daa6d8048f0216cc28b51c",
    ),
    (
        "acvp/SLH-DSA-keyGen-FIPS205/expectedResults.json",
        "f35f74b6676d6b369c87e88c36698f28c14d5929d31e507d910288c69258afee",
    ),
    (
        "acvp/SLH-DSA-sigGen-FIPS205/prompt.json",
        "afa673eacdf0aec53512a159159b7632684adfcd0d88f8640a7f6f5796aacdc8",
    ),
    (
        "acvp/SLH-DSA-sigGen-FIPS205/expectedResults.json",
        "71e8e0f7e4b0cfd1747314299204d9d4d50968d200a4ae873921eaa7aabeaad1",
    ),
    (
        "acvp/SLH-DSA-sigVer-FIPS205/prompt.json",
        "4e7beb1233e47baa0acdd36417c66c45811aa40a4e32ffdb1a35d93b13b289fb",
    ),
    (
        "acvp/SLH-DSA-sigVer-FIPS205/expectedResults.json",
        "259f5e2a0665de0adc0fefa45b5db3a2a6ed13c3c44d14bdaf64a80aee12c687",
    ),
];

/// Counts of SLH-DSA ACVP cases executed per operation.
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
    /// Total number of executed cases.
    pub const fn total(&self) -> usize {
        self.keygen
            .wrapping_add(self.siggen)
            .wrapping_add(self.sigver)
    }
}

/// Returns the checked-in SLH-DSA corpus directory.
pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(SLHDSA_CORPUS_RELATIVE)
}

fn internal(detail: u32) -> Error {
    Error::internal(detail)
}

fn invalid(detail: u32) -> Error {
    Error::invalid_argument(detail)
}

fn object(value: &Value) -> Result<&Map<String, Value>> {
    value.as_object().ok_or_else(|| invalid(DETAIL_JSON))
}

fn array<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a Vec<Value>> {
    object
        .get(key)
        .and_then(Value::as_array)
        .ok_or(Error::invalid_argument(DETAIL_SCHEMA))
}

fn integer(object: &Map<String, Value>, key: &str) -> Result<u64> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(Error::invalid_argument(DETAIL_FIELD))
}

fn boolean(object: &Map<String, Value>, key: &str) -> Result<bool> {
    object
        .get(key)
        .and_then(Value::as_bool)
        .ok_or(Error::invalid_argument(DETAIL_FIELD))
}

fn string<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(Error::invalid_argument(DETAIL_FIELD))
}

fn optional_string<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(invalid(DETAIL_HEX));
    }
    hex::decode(text).map_err(|_| invalid(DETAIL_HEX))
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| invalid(DETAIL_LENGTH))
}

fn read_json(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path).map_err(|_| internal(DETAIL_IO))?;
    serde_json::from_str(&text).map_err(|_| invalid(DETAIL_JSON))
}

fn validate_header(value: &Value, operation: &str) -> Result<()> {
    let document = object(value)?;
    if string(document, "algorithm")? != "SLH-DSA" || string(document, "mode")? != operation {
        return Err(invalid(DETAIL_SCHEMA));
    }
    Ok(())
}

/// Verifies every checked-in SLH-DSA ACVP file against its SHA-256 pin.
///
/// # Errors
///
/// Returns an error for unreadable files or any hash mismatch.
pub fn verify_corpus_hashes() -> Result<usize> {
    let directory = corpus_dir();
    for (file, expected) in SLHDSA_FILE_HASHES {
        let path = directory.join(file);
        let bytes = fs::read(&path).map_err(|_| internal(DETAIL_IO))?;
        let digest = <sha2::Sha256 as sha2::Digest>::digest(&bytes);
        if hex::encode(digest) != expected {
            return Err(internal(DETAIL_HASH));
        }
    }
    Ok(SLHDSA_FILE_HASHES.len())
}

/// One SLH-DSA parameter set, used by the corpus dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ParameterSet {
    /// SLH-DSA-SHA2-128s.
    Sha2_128s,
    /// SLH-DSA-SHA2-128f.
    Sha2_128f,
    /// SLH-DSA-SHA2-192s.
    Sha2_192s,
    /// SLH-DSA-SHA2-192f.
    Sha2_192f,
    /// SLH-DSA-SHA2-256s.
    Sha2_256s,
    /// SLH-DSA-SHA2-256f.
    Sha2_256f,
    /// SLH-DSA-SHAKE-128s.
    Shake128s,
    /// SLH-DSA-SHAKE-128f.
    Shake128f,
    /// SLH-DSA-SHAKE-192s.
    Shake192s,
    /// SLH-DSA-SHAKE-192f.
    Shake192f,
    /// SLH-DSA-SHAKE-256s.
    Shake256s,
    /// SLH-DSA-SHAKE-256f.
    Shake256f,
}

impl ParameterSet {
    /// Parses an exact ACVP parameter-set name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "SLH-DSA-SHA2-128s" => Some(Self::Sha2_128s),
            "SLH-DSA-SHA2-128f" => Some(Self::Sha2_128f),
            "SLH-DSA-SHA2-192s" => Some(Self::Sha2_192s),
            "SLH-DSA-SHA2-192f" => Some(Self::Sha2_192f),
            "SLH-DSA-SHA2-256s" => Some(Self::Sha2_256s),
            "SLH-DSA-SHA2-256f" => Some(Self::Sha2_256f),
            "SLH-DSA-SHAKE-128s" => Some(Self::Shake128s),
            "SLH-DSA-SHAKE-128f" => Some(Self::Shake128f),
            "SLH-DSA-SHAKE-192s" => Some(Self::Shake192s),
            "SLH-DSA-SHAKE-192f" => Some(Self::Shake192f),
            "SLH-DSA-SHAKE-256s" => Some(Self::Shake256s),
            "SLH-DSA-SHAKE-256f" => Some(Self::Shake256f),
            _ => None,
        }
    }

    /// Returns the canonical name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha2_128s => "SLH-DSA-SHA2-128s",
            Self::Sha2_128f => "SLH-DSA-SHA2-128f",
            Self::Sha2_192s => "SLH-DSA-SHA2-192s",
            Self::Sha2_192f => "SLH-DSA-SHA2-192f",
            Self::Sha2_256s => "SLH-DSA-SHA2-256s",
            Self::Sha2_256f => "SLH-DSA-SHA2-256f",
            Self::Shake128s => "SLH-DSA-SHAKE-128s",
            Self::Shake128f => "SLH-DSA-SHAKE-128f",
            Self::Shake192s => "SLH-DSA-SHAKE-192s",
            Self::Shake192f => "SLH-DSA-SHAKE-192f",
            Self::Shake256s => "SLH-DSA-SHAKE-256s",
            Self::Shake256f => "SLH-DSA-SHAKE-256f",
        }
    }
}

#[derive(Clone, Copy)]
enum Interface {
    Internal,
    Pure,
    PreHash(PreHash),
}

trait Level {
    fn keygen(xi: &[u8]) -> Result<(Vec<u8>, Vec<u8>)>;
    fn sign(
        sk: &[u8],
        message: &[u8],
        context: &[u8],
        interface: Interface,
        opt_rand: Option<&[u8]>,
    ) -> Result<Vec<u8>>;
    fn verify(
        pk: &[u8],
        message: &[u8],
        context: &[u8],
        interface: Interface,
        signature: &[u8],
    ) -> Result<()>;
}

macro_rules! level {
    ($type:ident, $n:expr, $pk:expr, $sk:expr, $sig:expr, $seed:expr) => {
        impl Level for $type {
            fn keygen(xi: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
                let xi: [u8; $seed] = fixed(xi)?;
                let (public_key, secret_key) = <$type>::keygen_derand(&xi)?;
                Ok((
                    public_key.as_bytes().to_vec(),
                    secret_key.as_secret_slice().to_vec(),
                ))
            }

            fn sign(
                sk: &[u8],
                message: &[u8],
                context: &[u8],
                interface: Interface,
                opt_rand: Option<&[u8]>,
            ) -> Result<Vec<u8>> {
                let n: usize = $n;
                let secret = SecretBytes::<$sk>::from_array(fixed(sk)?);
                let mut signature = SignatureBytes::<$sig>::zeroed();
                match interface {
                    Interface::Internal => {
                        let randomizer: [u8; $n] = match opt_rand {
                            Some(value) => fixed(value)?,
                            None => secret
                                .as_secret_slice()
                                .get(n.wrapping_mul(2)..n.wrapping_mul(3))
                                .and_then(|value| value.try_into().ok())
                                .ok_or(Error::invalid_length(DETAIL_LENGTH))?,
                        };
                        <$type>::sign_internal(&secret, message, &randomizer, &mut signature)?;
                    }
                    Interface::Pure => match opt_rand {
                        Some(value) => <$type>::sign(
                            &secret,
                            message,
                            context,
                            &fixed(value)?,
                            &mut signature,
                        )?,
                        None => {
                            <$type>::sign_deterministic(&secret, message, context, &mut signature)?
                        }
                    },
                    Interface::PreHash(prehash) => match opt_rand {
                        // ACVP vectors intentionally exercise weak pre-hash/category
                        // combinations; use the non-production entry point.
                        Some(value) => <$type>::hash_sign_allow_weak_prehash(
                            &secret,
                            message,
                            context,
                            prehash,
                            &fixed(value)?,
                            &mut signature,
                        )?,
                        None => <$type>::hash_sign_deterministic_allow_weak_prehash(
                            &secret,
                            message,
                            context,
                            prehash,
                            &mut signature,
                        )?,
                    },
                }
                Ok(signature.as_bytes().to_vec())
            }

            fn verify(
                pk: &[u8],
                message: &[u8],
                context: &[u8],
                interface: Interface,
                signature: &[u8],
            ) -> Result<()> {
                let public_key = PublicKey::<$pk>::from_bytes(pk)?;
                let signature = SignatureBytes::<$sig>::from_bytes(signature)?;
                match interface {
                    Interface::Internal => {
                        <$type>::verify_internal(&public_key, message, &signature)
                    }
                    Interface::Pure => <$type>::verify(&public_key, message, context, &signature),
                    Interface::PreHash(prehash) => <$type>::hash_verify_allow_weak_prehash(
                        &public_key,
                        message,
                        context,
                        prehash,
                        &signature,
                    ),
                }
            }
        }
    };
}

level!(SlhDsaSha2_128s, 16, 32, 64, 7856, 48);
level!(SlhDsaSha2_128f, 16, 32, 64, 17088, 48);
level!(SlhDsaSha2_192s, 24, 48, 96, 16224, 72);
level!(SlhDsaSha2_192f, 24, 48, 96, 35664, 72);
level!(SlhDsaSha2_256s, 32, 64, 128, 29792, 96);
level!(SlhDsaSha2_256f, 32, 64, 128, 49856, 96);
level!(SlhDsaShake128s, 16, 32, 64, 7856, 48);
level!(SlhDsaShake128f, 16, 32, 64, 17088, 48);
level!(SlhDsaShake192s, 24, 48, 96, 16224, 72);
level!(SlhDsaShake192f, 24, 48, 96, 35664, 72);
level!(SlhDsaShake256s, 32, 64, 128, 29792, 96);
level!(SlhDsaShake256f, 32, 64, 128, 49856, 96);

fn prehash(name: &str) -> Result<PreHash> {
    match name {
        "SHA2-224" => Ok(PreHash::Sha224),
        "SHA2-256" => Ok(PreHash::Sha256),
        "SHA2-384" => Ok(PreHash::Sha384),
        "SHA2-512" => Ok(PreHash::Sha512),
        "SHA2-512/224" => Ok(PreHash::Sha512_224),
        "SHA2-512/256" => Ok(PreHash::Sha512_256),
        "SHA3-224" => Ok(PreHash::Sha3_224),
        "SHA3-256" => Ok(PreHash::Sha3_256),
        "SHA3-384" => Ok(PreHash::Sha3_384),
        "SHA3-512" => Ok(PreHash::Sha3_512),
        "SHAKE-128" => Ok(PreHash::Shake128),
        "SHAKE-256" => Ok(PreHash::Shake256),
        _ => Err(invalid(DETAIL_FIELD)),
    }
}

fn interface(group: &Map<String, Value>, test: &Map<String, Value>) -> Result<Interface> {
    match string(group, "signatureInterface")? {
        "internal" => Ok(Interface::Internal),
        "external" => match string(group, "preHash")? {
            "pure" => Ok(Interface::Pure),
            "preHash" => Ok(Interface::PreHash(prehash(string(test, "hashAlg")?)?)),
            _ => Err(invalid(DETAIL_FIELD)),
        },
        _ => Err(invalid(DETAIL_FIELD)),
    }
}

macro_rules! dispatch {
    ($parameter:expr, $call:ident($($argument:expr),*)) => {
        match $parameter {
            ParameterSet::Sha2_128s => $call::<SlhDsaSha2_128s>($($argument),*),
            ParameterSet::Sha2_128f => $call::<SlhDsaSha2_128f>($($argument),*),
            ParameterSet::Sha2_192s => $call::<SlhDsaSha2_192s>($($argument),*),
            ParameterSet::Sha2_192f => $call::<SlhDsaSha2_192f>($($argument),*),
            ParameterSet::Sha2_256s => $call::<SlhDsaSha2_256s>($($argument),*),
            ParameterSet::Sha2_256f => $call::<SlhDsaSha2_256f>($($argument),*),
            ParameterSet::Shake128s => $call::<SlhDsaShake128s>($($argument),*),
            ParameterSet::Shake128f => $call::<SlhDsaShake128f>($($argument),*),
            ParameterSet::Shake192s => $call::<SlhDsaShake192s>($($argument),*),
            ParameterSet::Shake192f => $call::<SlhDsaShake192f>($($argument),*),
            ParameterSet::Shake256s => $call::<SlhDsaShake256s>($($argument),*),
            ParameterSet::Shake256f => $call::<SlhDsaShake256f>($($argument),*),
        }
    };
}

fn keygen_case<P: Level>(test: &Map<String, Value>, expected: &Map<String, Value>) -> Result<()> {
    let mut xi = Vec::new();
    xi.extend_from_slice(&hex_bytes(string(test, "skSeed")?)?);
    xi.extend_from_slice(&hex_bytes(string(test, "skPrf")?)?);
    xi.extend_from_slice(&hex_bytes(string(test, "pkSeed")?)?);
    let (public_key, secret_key) = P::keygen(&xi)?;
    if public_key != hex_bytes(string(expected, "pk")?)?
        || secret_key != hex_bytes(string(expected, "sk")?)?
    {
        return Err(internal(DETAIL_DIFFERENTIAL));
    }
    Ok(())
}

fn siggen_case<P: Level>(
    group: &Map<String, Value>,
    test: &Map<String, Value>,
    expected: &Map<String, Value>,
) -> Result<()> {
    let context = match optional_string(test, "context") {
        Some(text) => hex_bytes(text)?,
        None => Vec::new(),
    };
    let opt_rand = match optional_string(test, "additionalRandomness") {
        Some(text) => Some(hex_bytes(text)?),
        None => None,
    };
    let signature = P::sign(
        &hex_bytes(string(test, "sk")?)?,
        &hex_bytes(string(test, "message")?)?,
        &context,
        interface(group, test)?,
        opt_rand.as_deref(),
    )?;
    if signature != hex_bytes(string(expected, "signature")?)? {
        return Err(internal(DETAIL_DIFFERENTIAL));
    }
    Ok(())
}

fn sigver_case<P: Level>(
    group: &Map<String, Value>,
    test: &Map<String, Value>,
    expected: &Map<String, Value>,
) -> Result<()> {
    let context = match optional_string(test, "context") {
        Some(text) => hex_bytes(text)?,
        None => Vec::new(),
    };
    let result = P::verify(
        &hex_bytes(string(test, "pk")?)?,
        &hex_bytes(string(test, "message")?)?,
        &context,
        interface(group, test)?,
        &hex_bytes(string(test, "signature")?)?,
    );
    if result.is_ok() != boolean(expected, "testPassed")? {
        return Err(internal(DETAIL_DIFFERENTIAL));
    }
    Ok(())
}

type JsonPair<'a> = (&'a Map<String, Value>, &'a Map<String, Value>);

fn paired_groups<'a>(
    prompt: &'a Value,
    results: &'a Value,
    operation: &str,
) -> Result<Vec<JsonPair<'a>>> {
    validate_header(prompt, operation)?;
    validate_header(results, operation)?;
    let prompt_groups = array(object(prompt)?, "testGroups")?;
    let result_groups = array(object(results)?, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    let mut pairs = Vec::new();
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        let prompt_group = object(prompt_group)?;
        let result_group = object(result_group)?;
        if integer(prompt_group, "tgId")? != integer(result_group, "tgId")? {
            return Err(invalid(DETAIL_ORDER));
        }
        pairs.push((prompt_group, result_group));
    }
    Ok(pairs)
}

fn paired_tests<'a>(
    prompt_group: &'a Map<String, Value>,
    result_group: &'a Map<String, Value>,
) -> Result<Vec<JsonPair<'a>>> {
    let prompt_tests = array(prompt_group, "tests")?;
    let result_tests = array(result_group, "tests")?;
    if prompt_tests.len() != result_tests.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    let mut by_id = BTreeMap::new();
    for test in result_tests {
        let test = object(test)?;
        by_id.insert(integer(test, "tcId")?, test);
    }
    let mut pairs = Vec::new();
    for test in prompt_tests {
        let test = object(test)?;
        let id = integer(test, "tcId")?;
        let expected = by_id
            .get(&id)
            .ok_or(Error::invalid_argument(DETAIL_ORDER))?;
        pairs.push((test, *expected));
    }
    Ok(pairs)
}

/// One paired prompt/expected case, in corpus order.
struct Case<'a> {
    parameter: ParameterSet,
    group: &'a Map<String, Value>,
    test: &'a Map<String, Value>,
    expected: &'a Map<String, Value>,
}

fn worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
}

/// Executes every case, sharding contiguous ranges across worker threads.
///
/// Outcomes are returned in case order so the caller reports the first
/// failure deterministically.
fn execute<F>(cases: &[Case<'_>], visit: &F) -> Vec<Result<()>>
where
    F: Fn(
            ParameterSet,
            &Map<String, Value>,
            &Map<String, Value>,
            &Map<String, Value>,
        ) -> Result<()>
        + Sync,
{
    let workers = worker_count().min(cases.len().max(1));
    if workers < 2 {
        return cases
            .iter()
            .map(|case| visit(case.parameter, case.group, case.test, case.expected))
            .collect();
    }
    let shard = cases
        .len()
        .wrapping_add(workers)
        .wrapping_sub(1)
        .checked_div(workers)
        .unwrap_or(1)
        .max(1);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in cases.chunks(shard) {
            handles.push(scope.spawn(move || {
                chunk
                    .iter()
                    .map(|case| visit(case.parameter, case.group, case.test, case.expected))
                    .collect::<Vec<_>>()
            }));
        }
        let mut outcomes = Vec::with_capacity(cases.len());
        for handle in handles {
            match handle.join() {
                Ok(chunk) => outcomes.extend(chunk),
                Err(_) => outcomes.push(Err(internal(DETAIL_ORDER))),
            }
        }
        outcomes
    })
}

fn run<F>(operation: &str, file: &str, visit: F) -> Result<usize>
where
    F: Fn(
            ParameterSet,
            &Map<String, Value>,
            &Map<String, Value>,
            &Map<String, Value>,
        ) -> Result<()>
        + Sync,
{
    let directory = corpus_dir().join("acvp").join(file);
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    let pairs = paired_groups(&prompt, &results, operation)?;
    let mut cases = Vec::new();
    for (prompt_group, result_group) in pairs {
        let parameter = ParameterSet::parse(string(prompt_group, "parameterSet")?)
            .ok_or(Error::invalid_argument(DETAIL_FIELD))?;
        for (test, expected) in paired_tests(prompt_group, result_group)? {
            cases.push(Case {
                parameter,
                group: prompt_group,
                test,
                expected,
            });
        }
    }
    let mut count = 0_usize;
    for outcome in execute(&cases, &visit) {
        outcome?;
        count = count.wrapping_add(1);
    }
    Ok(count)
}

/// Runs the checked-in ACVP keyGen prompt/expectedResults pair.
///
/// # Errors
///
/// Rejects schema drift, pairing errors, or any key mismatch.
pub fn run_acvp_keygen() -> Result<usize> {
    run(
        "keyGen",
        "SLH-DSA-keyGen-FIPS205",
        |parameter, _group, test, expected| dispatch!(parameter, keygen_case(test, expected)),
    )
}

/// Runs the checked-in ACVP sigGen prompt/expectedResults pair.
///
/// # Errors
///
/// Rejects schema drift, pairing errors, or any signature mismatch.
pub fn run_acvp_siggen() -> Result<usize> {
    run(
        "sigGen",
        "SLH-DSA-sigGen-FIPS205",
        |parameter, group, test, expected| dispatch!(parameter, siggen_case(group, test, expected)),
    )
}

/// Runs the checked-in ACVP sigVer prompt/expectedResults pair.
///
/// # Errors
///
/// Rejects schema drift, pairing errors, or any verification mismatch.
pub fn run_acvp_sigver() -> Result<usize> {
    run(
        "sigVer",
        "SLH-DSA-sigVer-FIPS205",
        |parameter, group, test, expected| dispatch!(parameter, sigver_case(group, test, expected)),
    )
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
