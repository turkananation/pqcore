//! Host-only ML-KEM KAT and NIST ACVP corpus validation.
//!
//! The KAT parser consumes the checked-in Dart `pqcrypto` FIPS 203 corpus
//! (`kat_MLKEM_{512,768,1024}.rsp`). The ACVP runner executes the checked-in
//! `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` prompt/
//! expectedResults pairs. Both parsers reject schema drift, duplicate fields,
//! bad hex, wrong lengths, and mismatched prompt/result identifiers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqcore_mlkem::{
    MlKem512, MlKem512Ciphertext, MlKem512EncapsulationKey, MlKem768, MlKem768Ciphertext,
    MlKem768EncapsulationKey, MlKem1024, MlKem1024Ciphertext, MlKem1024EncapsulationKey,
};
use pqcore_secret::SecretBytes;
use pqcore_types::error::{Error, Result};
use serde_json::Value;

const DETAIL_IO: u32 = 0x0301;
const DETAIL_JSON: u32 = 0x0302;
const DETAIL_SCHEMA: u32 = 0x0303;
const DETAIL_FIELD: u32 = 0x0304;
const DETAIL_HEX: u32 = 0x0305;
const DETAIL_HASH: u32 = 0x0306;
const DETAIL_DIFFERENTIAL: u32 = 0x0307;
const DETAIL_LENGTH: u32 = 0x0308;
const DETAIL_ORDER: u32 = 0x0309;

/// Path to the checked-in ML-KEM corpus, relative to this crate.
pub const MLKEM_CORPUS_RELATIVE: &str = "../../../testdata/mlkem";

/// SHA-256 pins for the checked-in ML-KEM corpus files.
pub const MLKEM_FILE_HASHES: [(&str, &str); 7] = [
    (
        "kat_MLKEM_512.rsp",
        "783106e35afb1ab9aba557630f5380f3ffa40b83abfbe75a03059b5986702017",
    ),
    (
        "kat_MLKEM_768.rsp",
        "6ecab47c229a80b85afd8e9b1b76e604317b2505ac35382b0e288116e1ba860a",
    ),
    (
        "kat_MLKEM_1024.rsp",
        "ed23c551c53761649a2dd9573eda2f49f58285675d639fe8c0d585e21f37896c",
    ),
    (
        "acvp/ML-KEM-keyGen-FIPS203/prompt.json",
        "3f9ce34f6c836c77958bad2729e837c3b213f44ac36c3065976e7acca6389523",
    ),
    (
        "acvp/ML-KEM-keyGen-FIPS203/expectedResults.json",
        "a253d0ad91c95ebea5b409673defef0aa49d65d4ed72286399e2e798ddf073a4",
    ),
    (
        "acvp/ML-KEM-encapDecap-FIPS203/prompt.json",
        "998e22dfb12efb14ce9fdff911ca634b13612819a1806f25da69adba7e16db91",
    ),
    (
        "acvp/ML-KEM-encapDecap-FIPS203/expectedResults.json",
        "9089ec6ff2424da9f2782b89b2f831a329a3e28d6e5e24b802b78ff36ac61cdf",
    ),
];

/// ML-KEM parameter sets used by the corpus runners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlKemParameterSet {
    /// ML-KEM-512.
    K512,
    /// ML-KEM-768.
    K768,
    /// ML-KEM-1024.
    K1024,
}

impl MlKemParameterSet {
    /// Parses an exact ACVP parameter-set name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ML-KEM-512" => Some(Self::K512),
            "ML-KEM-768" => Some(Self::K768),
            "ML-KEM-1024" => Some(Self::K1024),
            _ => None,
        }
    }

    /// Returns the canonical name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::K512 => "ML-KEM-512",
            Self::K768 => "ML-KEM-768",
            Self::K1024 => "ML-KEM-1024",
        }
    }

    /// Returns the public-key byte length.
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::K512 => 800,
            Self::K768 => 1184,
            Self::K1024 => 1568,
        }
    }

    /// Returns the decapsulation-key byte length.
    pub const fn secret_key_bytes(self) -> usize {
        match self {
            Self::K512 => 1632,
            Self::K768 => 2400,
            Self::K1024 => 3168,
        }
    }

    /// Returns the ciphertext byte length.
    pub const fn ciphertext_bytes(self) -> usize {
        match self {
            Self::K512 => 768,
            Self::K768 => 1088,
            Self::K1024 => 1568,
        }
    }
}

/// Counts of ACVP cases executed for one `encapDecap` group family.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AcvpReport {
    /// Key-generation cases.
    pub keygen: usize,
    /// Encapsulation cases.
    pub encapsulation: usize,
    /// Decapsulation cases.
    pub decapsulation: usize,
    /// Encapsulation-key check cases.
    pub encapsulation_key_check: usize,
    /// Decapsulation-key check cases.
    pub decapsulation_key_check: usize,
}

impl AcvpReport {
    /// Adds another report into this one.
    pub fn merge(&mut self, other: Self) {
        self.keygen = self.keygen.wrapping_add(other.keygen);
        self.encapsulation = self.encapsulation.wrapping_add(other.encapsulation);
        self.decapsulation = self.decapsulation.wrapping_add(other.decapsulation);
        self.encapsulation_key_check = self
            .encapsulation_key_check
            .wrapping_add(other.encapsulation_key_check);
        self.decapsulation_key_check = self
            .decapsulation_key_check
            .wrapping_add(other.decapsulation_key_check);
    }

    /// Total number of executed cases.
    pub const fn total(&self) -> usize {
        self.keygen
            .wrapping_add(self.encapsulation)
            .wrapping_add(self.decapsulation)
            .wrapping_add(self.encapsulation_key_check)
            .wrapping_add(self.decapsulation_key_check)
    }
}

/// Returns the checked-in ML-KEM corpus directory.
pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(MLKEM_CORPUS_RELATIVE)
}

fn internal(detail: u32) -> Error {
    Error::internal(detail)
}

fn invalid(detail: u32) -> Error {
    Error::invalid_argument(detail)
}

fn require_len(actual: usize, expected: usize) -> Result<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(invalid(DETAIL_LENGTH))
    }
}

/// Verifies every checked-in ML-KEM corpus file against its SHA-256 pin.
///
/// # Errors
///
/// Returns an error for unreadable files or any hash mismatch.
pub fn verify_corpus_hashes() -> Result<usize> {
    let directory = corpus_dir();
    for (file, expected) in MLKEM_FILE_HASHES {
        let path = directory.join(file);
        let bytes = fs::read(&path).map_err(|_| internal(DETAIL_IO))?;
        let digest = <sha2::Sha256 as sha2::Digest>::digest(&bytes);
        if hex::encode(digest) != expected {
            return Err(internal(DETAIL_HASH));
        }
    }
    Ok(MLKEM_FILE_HASHES.len())
}

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(invalid(DETAIL_HEX));
    }
    hex::decode(text).map_err(|_| invalid(DETAIL_HEX))
}

fn fixed_32(bytes: &[u8]) -> Result<[u8; 32]> {
    require_len(bytes.len(), 32)?;
    bytes.try_into().map_err(|_| invalid(DETAIL_LENGTH))
}

fn fixed_48(bytes: &[u8]) -> Result<[u8; 48]> {
    require_len(bytes.len(), 48)?;
    bytes.try_into().map_err(|_| invalid(DETAIL_LENGTH))
}

fn mismatch() -> Error {
    internal(DETAIL_DIFFERENTIAL)
}

struct KatRecord {
    d: [u8; 32],
    z: [u8; 32],
    msg: [u8; 32],
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: [u8; 32],
    ct_n: Vec<u8>,
    ss_n: [u8; 32],
}

fn kat_field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| invalid(DETAIL_FIELD))
}

fn finish_kat_record(
    fields: &BTreeMap<String, String>,
    expected_count: usize,
    set: MlKemParameterSet,
) -> Result<KatRecord> {
    if fields.len() != 11 {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let count_text = kat_field(fields, "count")?;
    let count = count_text
        .parse::<usize>()
        .map_err(|_| invalid(DETAIL_FIELD))?;
    if count != expected_count {
        return Err(invalid(DETAIL_ORDER));
    }
    let pk = hex_bytes(kat_field(fields, "pk")?)?;
    let sk = hex_bytes(kat_field(fields, "sk")?)?;
    let ct = hex_bytes(kat_field(fields, "ct")?)?;
    let ct_n = hex_bytes(kat_field(fields, "ct_n")?)?;
    require_len(pk.len(), set.public_key_bytes())?;
    require_len(sk.len(), set.secret_key_bytes())?;
    require_len(ct.len(), set.ciphertext_bytes())?;
    require_len(ct_n.len(), set.ciphertext_bytes())?;
    let _ = fixed_48(&hex_bytes(kat_field(fields, "seed")?)?)?;
    Ok(KatRecord {
        d: fixed_32(&hex_bytes(kat_field(fields, "d")?)?)?,
        z: fixed_32(&hex_bytes(kat_field(fields, "z")?)?)?,
        msg: fixed_32(&hex_bytes(kat_field(fields, "msg")?)?)?,
        pk,
        sk,
        ct,
        ss: fixed_32(&hex_bytes(kat_field(fields, "ss")?)?)?,
        ct_n,
        ss_n: fixed_32(&hex_bytes(kat_field(fields, "ss_n")?)?)?,
    })
}

fn parse_kat_line(fields: &mut BTreeMap<String, String>, line: &str) -> Result<()> {
    const KEYS: [&str; 11] = [
        "count", "z", "d", "msg", "seed", "pk", "sk", "ct", "ss", "ct_n", "ss_n",
    ];
    let (key, value) = line
        .split_once(" = ")
        .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
    if !KEYS.contains(&key) || fields.contains_key(key) {
        return Err(invalid(DETAIL_SCHEMA));
    }
    fields.insert(key.to_owned(), value.to_owned());
    Ok(())
}

fn run_kat_record(record: &KatRecord, set: MlKemParameterSet) -> Result<()> {
    match set {
        MlKemParameterSet::K512 => run_kat_512(record),
        MlKemParameterSet::K768 => run_kat_768(record),
        MlKemParameterSet::K1024 => run_kat_1024(record),
    }
}

fn check_kat_keypair(pk: &[u8], sk: &[u8], record: &KatRecord) -> Result<()> {
    if pk != record.pk.as_slice() || sk != record.sk.as_slice() {
        return Err(mismatch());
    }
    Ok(())
}

fn run_kat_512(record: &KatRecord) -> Result<()> {
    let (pk, sk) = MlKem512::keygen_derand(&record.d, &record.z)?;
    check_kat_keypair(pk.as_bytes(), sk.as_secret_slice(), record)?;
    let (ct, ss) = MlKem512::encaps_derand(&pk, &record.msg)?;
    if ct.as_bytes() != record.ct.as_slice() || ss.as_secret_slice() != record.ss.as_slice() {
        return Err(mismatch());
    }
    let valid = MlKem512::decaps(&sk, &ct)?;
    if valid.as_secret_slice() != record.ss.as_slice() {
        return Err(mismatch());
    }
    let invalid = MlKem512Ciphertext::from_bytes(&record.ct_n)?;
    let rejected = MlKem512::decaps(&sk, &invalid)?;
    if rejected.as_secret_slice() != record.ss_n.as_slice() {
        return Err(mismatch());
    }
    Ok(())
}

fn run_kat_768(record: &KatRecord) -> Result<()> {
    let (pk, sk) = MlKem768::keygen_derand(&record.d, &record.z)?;
    check_kat_keypair(pk.as_bytes(), sk.as_secret_slice(), record)?;
    let (ct, ss) = MlKem768::encaps_derand(&pk, &record.msg)?;
    if ct.as_bytes() != record.ct.as_slice() || ss.as_secret_slice() != record.ss.as_slice() {
        return Err(mismatch());
    }
    let valid = MlKem768::decaps(&sk, &ct)?;
    if valid.as_secret_slice() != record.ss.as_slice() {
        return Err(mismatch());
    }
    let invalid = MlKem768Ciphertext::from_bytes(&record.ct_n)?;
    let rejected = MlKem768::decaps(&sk, &invalid)?;
    if rejected.as_secret_slice() != record.ss_n.as_slice() {
        return Err(mismatch());
    }
    Ok(())
}

fn run_kat_1024(record: &KatRecord) -> Result<()> {
    let (pk, sk) = MlKem1024::keygen_derand(&record.d, &record.z)?;
    check_kat_keypair(pk.as_bytes(), sk.as_secret_slice(), record)?;
    let (ct, ss) = MlKem1024::encaps_derand(&pk, &record.msg)?;
    if ct.as_bytes() != record.ct.as_slice() || ss.as_secret_slice() != record.ss.as_slice() {
        return Err(mismatch());
    }
    let valid = MlKem1024::decaps(&sk, &ct)?;
    if valid.as_secret_slice() != record.ss.as_slice() {
        return Err(mismatch());
    }
    let invalid = MlKem1024Ciphertext::from_bytes(&record.ct_n)?;
    let rejected = MlKem1024::decaps(&sk, &invalid)?;
    if rejected.as_secret_slice() != record.ss_n.as_slice() {
        return Err(mismatch());
    }
    Ok(())
}

/// Runs one checked-in `.rsp` KAT file and returns the number of records.
///
/// # Errors
///
/// Rejects schema drift, inconsistent counts, wrong lengths, or any byte
/// mismatch against the deterministic keygen/encaps/decaps outputs.
pub fn run_kat_file(path: &Path, set: MlKemParameterSet) -> Result<usize> {
    let text = fs::read_to_string(path).map_err(|_| internal(DETAIL_IO))?;
    let mut fields = BTreeMap::new();
    let mut count = 0_usize;
    for line in text.lines() {
        if line.is_empty() {
            if !fields.is_empty() {
                let record = finish_kat_record(&fields, count, set)?;
                run_kat_record(&record, set)?;
                fields.clear();
                count = count.wrapping_add(1);
            }
        } else {
            if line.starts_with("count = ") && !fields.is_empty() {
                let record = finish_kat_record(&fields, count, set)?;
                run_kat_record(&record, set)?;
                fields.clear();
                count = count.wrapping_add(1);
            }
            parse_kat_line(&mut fields, line)?;
        }
    }
    if !fields.is_empty() {
        let record = finish_kat_record(&fields, count, set)?;
        run_kat_record(&record, set)?;
        count = count.wrapping_add(1);
    }
    Ok(count)
}

/// Runs all three checked-in KAT files and returns the total vector count.
///
/// # Errors
///
/// Propagates file, schema, or differential failures.
pub fn run_kat_corpus() -> Result<usize> {
    let directory = corpus_dir();
    let mut total = 0_usize;
    for (file, set) in [
        ("kat_MLKEM_512.rsp", MlKemParameterSet::K512),
        ("kat_MLKEM_768.rsp", MlKemParameterSet::K768),
        ("kat_MLKEM_1024.rsp", MlKemParameterSet::K1024),
    ] {
        let count = run_kat_file(&directory.join(file), set)?;
        require_len(count, 1000)?;
        total = total.wrapping_add(count);
    }
    Ok(total)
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
    if string(root, "algorithm")? != "ML-KEM"
        || string(root, "mode")? != mode
        || string(root, "revision")? != "FIPS203"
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

fn keygen_case(
    set: MlKemParameterSet,
    d: &[u8],
    z: &[u8],
    expected_ek: &[u8],
    expected_dk: &[u8],
) -> Result<()> {
    require_len(d.len(), 32)?;
    require_len(z.len(), 32)?;
    let d = fixed_32(d)?;
    let z = fixed_32(z)?;
    match set {
        MlKemParameterSet::K512 => {
            let (ek, dk) = MlKem512::keygen_derand(&d, &z)?;
            if ek.as_bytes() != expected_ek || dk.as_secret_slice() != expected_dk {
                return Err(mismatch());
            }
        }
        MlKemParameterSet::K768 => {
            let (ek, dk) = MlKem768::keygen_derand(&d, &z)?;
            if ek.as_bytes() != expected_ek || dk.as_secret_slice() != expected_dk {
                return Err(mismatch());
            }
        }
        MlKemParameterSet::K1024 => {
            let (ek, dk) = MlKem1024::keygen_derand(&d, &z)?;
            if ek.as_bytes() != expected_ek || dk.as_secret_slice() != expected_dk {
                return Err(mismatch());
            }
        }
    }
    Ok(())
}

fn encap_case(
    set: MlKemParameterSet,
    ek: &[u8],
    message: &[u8],
    expected_ct: &[u8],
    expected_ss: &[u8],
) -> Result<()> {
    require_len(message.len(), 32)?;
    let message = fixed_32(message)?;
    match set {
        MlKemParameterSet::K512 => {
            let key = MlKem512EncapsulationKey::from_bytes(ek)?;
            let (ct, ss) = MlKem512::encaps_derand(&key, &message)?;
            if ct.as_bytes() != expected_ct || ss.as_secret_slice() != expected_ss {
                return Err(mismatch());
            }
        }
        MlKemParameterSet::K768 => {
            let key = MlKem768EncapsulationKey::from_bytes(ek)?;
            let (ct, ss) = MlKem768::encaps_derand(&key, &message)?;
            if ct.as_bytes() != expected_ct || ss.as_secret_slice() != expected_ss {
                return Err(mismatch());
            }
        }
        MlKemParameterSet::K1024 => {
            let key = MlKem1024EncapsulationKey::from_bytes(ek)?;
            let (ct, ss) = MlKem1024::encaps_derand(&key, &message)?;
            if ct.as_bytes() != expected_ct || ss.as_secret_slice() != expected_ss {
                return Err(mismatch());
            }
        }
    }
    Ok(())
}

fn decap_case(
    set: MlKemParameterSet,
    dk: &[u8],
    ciphertext: &[u8],
    expected_ss: &[u8],
) -> Result<()> {
    require_len(expected_ss.len(), 32)?;
    match set {
        MlKemParameterSet::K512 => {
            let secret = secret_from_bytes::<1632>(dk)?;
            let ct = MlKem512Ciphertext::from_bytes(ciphertext)?;
            let ss = MlKem512::decaps(&secret, &ct)?;
            if ss.as_secret_slice() != expected_ss {
                return Err(mismatch());
            }
        }
        MlKemParameterSet::K768 => {
            let secret = secret_from_bytes::<2400>(dk)?;
            let ct = MlKem768Ciphertext::from_bytes(ciphertext)?;
            let ss = MlKem768::decaps(&secret, &ct)?;
            if ss.as_secret_slice() != expected_ss {
                return Err(mismatch());
            }
        }
        MlKemParameterSet::K1024 => {
            let secret = secret_from_bytes::<3168>(dk)?;
            let ct = MlKem1024Ciphertext::from_bytes(ciphertext)?;
            let ss = MlKem1024::decaps(&secret, &ct)?;
            if ss.as_secret_slice() != expected_ss {
                return Err(mismatch());
            }
        }
    }
    Ok(())
}

fn secret_from_bytes<const N: usize>(bytes: &[u8]) -> Result<SecretBytes<N>> {
    require_len(bytes.len(), N)?;
    let array: [u8; N] = bytes.try_into().map_err(|_| invalid(DETAIL_LENGTH))?;
    Ok(SecretBytes::from_array(array))
}

fn validate_case(set: MlKemParameterSet, key_kind: &str, key: &[u8], expected: bool) -> Result<()> {
    let actual = match key_kind {
        "encapsulationKeyCheck" => match set {
            MlKemParameterSet::K512 => MlKem512::validate_encapsulation_key(key).is_ok(),
            MlKemParameterSet::K768 => MlKem768::validate_encapsulation_key(key).is_ok(),
            MlKemParameterSet::K1024 => MlKem1024::validate_encapsulation_key(key).is_ok(),
        },
        "decapsulationKeyCheck" => match set {
            MlKemParameterSet::K512 => MlKem512::validate_decapsulation_key(key).is_ok(),
            MlKemParameterSet::K768 => MlKem768::validate_decapsulation_key(key).is_ok(),
            MlKemParameterSet::K1024 => MlKem1024::validate_decapsulation_key(key).is_ok(),
        },
        _ => return Err(invalid(DETAIL_FIELD)),
    };
    if actual != expected {
        return Err(mismatch());
    }
    Ok(())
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
    let _ = integer(result_group, "tgId")?;
    Ok(())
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
    let set = MlKemParameterSet::parse(string(prompt_group, "parameterSet")?)
        .ok_or_else(|| invalid(DETAIL_FIELD))?;
    let expected = expected_by_id(result_group)?;
    let mut count = 0_usize;
    for test in test_array(prompt_group)? {
        let object = object(test)?;
        exact_keys(object, &["d", "tcId", "z"])?;
        let id = integer(object, "tcId")?;
        let want = expected
            .get(&id)
            .ok_or_else(|| invalid(DETAIL_ORDER))?
            .as_object()
            .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
        exact_keys(want, &["dk", "ek", "tcId"])?;
        if integer(want, "tcId")? != id {
            return Err(invalid(DETAIL_ORDER));
        }
        keygen_case(
            set,
            &parse_hex_field(object, "d")?,
            &parse_hex_field(object, "z")?,
            &parse_hex_field(want, "ek")?,
            &parse_hex_field(want, "dk")?,
        )?;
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
    let directory = corpus_dir().join("acvp/ML-KEM-keyGen-FIPS203");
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

fn encapsulation_group(
    prompt_group: &serde_json::Map<String, Value>,
    result_group: &serde_json::Map<String, Value>,
    set: MlKemParameterSet,
) -> Result<usize> {
    let expected = expected_by_id(result_group)?;
    let mut count = 0_usize;
    for test in test_array(prompt_group)? {
        let object = object(test)?;
        exact_keys(object, &["ek", "m", "tcId"])?;
        let id = integer(object, "tcId")?;
        let want = expected
            .get(&id)
            .ok_or_else(|| invalid(DETAIL_ORDER))?
            .as_object()
            .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
        exact_keys(want, &["c", "k", "tcId"])?;
        if integer(want, "tcId")? != id {
            return Err(invalid(DETAIL_ORDER));
        }
        encap_case(
            set,
            &parse_hex_field(object, "ek")?,
            &parse_hex_field(object, "m")?,
            &parse_hex_field(want, "c")?,
            &parse_hex_field(want, "k")?,
        )?;
        count = count.wrapping_add(1);
    }
    if count != expected.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    Ok(count)
}

fn decapsulation_group(
    prompt_group: &serde_json::Map<String, Value>,
    result_group: &serde_json::Map<String, Value>,
    set: MlKemParameterSet,
) -> Result<usize> {
    let expected = expected_by_id(result_group)?;
    let mut count = 0_usize;
    for test in test_array(prompt_group)? {
        let object = object(test)?;
        exact_keys(object, &["c", "dk", "tcId"])?;
        let id = integer(object, "tcId")?;
        let want = expected
            .get(&id)
            .ok_or_else(|| invalid(DETAIL_ORDER))?
            .as_object()
            .ok_or_else(|| invalid(DETAIL_SCHEMA))?;
        exact_keys(want, &["k", "tcId"])?;
        if integer(want, "tcId")? != id {
            return Err(invalid(DETAIL_ORDER));
        }
        decap_case(
            set,
            &parse_hex_field(object, "dk")?,
            &parse_hex_field(object, "c")?,
            &parse_hex_field(want, "k")?,
        )?;
        count = count.wrapping_add(1);
    }
    if count != expected.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    Ok(count)
}

fn key_check_group(
    prompt_group: &serde_json::Map<String, Value>,
    result_group: &serde_json::Map<String, Value>,
    function: &str,
    set: MlKemParameterSet,
) -> Result<usize> {
    let field = if function == "encapsulationKeyCheck" {
        "ek"
    } else {
        "dk"
    };
    let expected = expected_by_id(result_group)?;
    let mut count = 0_usize;
    for test in test_array(prompt_group)? {
        let object = object(test)?;
        exact_keys(object, &[field, "tcId"])?;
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
        validate_case(
            set,
            function,
            &parse_hex_field(object, field)?,
            boolean(want, "testPassed")?,
        )?;
        count = count.wrapping_add(1);
    }
    if count != expected.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    Ok(count)
}

fn encap_decap_group(
    prompt_group: &serde_json::Map<String, Value>,
    result_group: &serde_json::Map<String, Value>,
) -> Result<AcvpReport> {
    exact_keys(
        prompt_group,
        &["function", "parameterSet", "testType", "tests", "tgId"],
    )?;
    exact_keys(result_group, &["tests", "tgId"])?;
    check_group_pair(prompt_group, result_group)?;
    let set = MlKemParameterSet::parse(string(prompt_group, "parameterSet")?)
        .ok_or_else(|| invalid(DETAIL_FIELD))?;
    let function = string(prompt_group, "function")?;
    let test_type = string(prompt_group, "testType")?;
    let expected_type = if function == "encapsulation" {
        "AFT"
    } else {
        "VAL"
    };
    if test_type != expected_type {
        return Err(invalid(DETAIL_SCHEMA));
    }
    let count = match function {
        "encapsulation" => {
            let value = encapsulation_group(prompt_group, result_group, set)?;
            AcvpReport {
                encapsulation: value,
                ..AcvpReport::default()
            }
        }
        "decapsulation" => {
            let value = decapsulation_group(prompt_group, result_group, set)?;
            AcvpReport {
                decapsulation: value,
                ..AcvpReport::default()
            }
        }
        "encapsulationKeyCheck" => {
            let value = key_check_group(prompt_group, result_group, function, set)?;
            AcvpReport {
                encapsulation_key_check: value,
                ..AcvpReport::default()
            }
        }
        "decapsulationKeyCheck" => {
            let value = key_check_group(prompt_group, result_group, function, set)?;
            AcvpReport {
                decapsulation_key_check: value,
                ..AcvpReport::default()
            }
        }
        _ => return Err(invalid(DETAIL_FIELD)),
    };
    Ok(count)
}

/// Runs the checked-in ACVP encapDecap prompt/expectedResults pair.
///
/// # Errors
///
/// Rejects schema drift, prompt/result pairing errors, and any mismatch.
pub fn run_acvp_encapdecap() -> Result<AcvpReport> {
    let directory = corpus_dir().join("acvp/ML-KEM-encapDecap-FIPS203");
    let prompt = read_json(&directory.join("prompt.json"))?;
    let results = read_json(&directory.join("expectedResults.json"))?;
    validate_header(&prompt, "encapDecap")?;
    validate_header(&results, "encapDecap")?;
    let prompt_groups = arrays(&prompt, "testGroups")?;
    let result_groups = arrays(&results, "testGroups")?;
    if prompt_groups.len() != result_groups.len() {
        return Err(invalid(DETAIL_ORDER));
    }
    let mut report = AcvpReport::default();
    for (prompt_group, result_group) in prompt_groups.iter().zip(result_groups.iter()) {
        let group = encap_decap_group(object(prompt_group)?, object(result_group)?)?;
        report.merge(group);
    }
    Ok(report)
}

/// Executes both ACVP prompt/result pairs and combines their counts.
///
/// # Errors
///
/// Propagates schema, pairing, or differential failures.
pub fn run_acvp_corpus() -> Result<AcvpReport> {
    let keygen = run_acvp_keygen()?;
    let mut report = run_acvp_encapdecap()?;
    report.merge(AcvpReport {
        keygen,
        ..AcvpReport::default()
    });
    Ok(report)
}

/// SHA-256 pins for the checked-in ML-KEM Wycheproof files.
pub const WYCHEPROOF_MLKEM_FILE_HASHES: [(&str, &str); 9] = [
    (
        "mlkem/mlkem_512_test.json",
        "18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20",
    ),
    (
        "mlkem/mlkem_512_encaps_test.json",
        "85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c",
    ),
    (
        "mlkem/mlkem_512_keygen_seed_test.json",
        "877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85",
    ),
    (
        "mlkem/mlkem_768_test.json",
        "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90",
    ),
    (
        "mlkem/mlkem_768_encaps_test.json",
        "9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713",
    ),
    (
        "mlkem/mlkem_768_keygen_seed_test.json",
        "fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4",
    ),
    (
        "mlkem/mlkem_1024_test.json",
        "17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a",
    ),
    (
        "mlkem/mlkem_1024_encaps_test.json",
        "da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e",
    ),
    (
        "mlkem/mlkem_1024_keygen_seed_test.json",
        "cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5",
    ),
];

/// Counts of ML-KEM Wycheproof cases executed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WycheproofReport {
    /// Key-generation-from-seed cases.
    pub keygen: usize,
    /// Encapsulation cases (including expected key rejections).
    pub encaps: usize,
    /// Decapsulation cases (including expected rejections).
    pub decaps: usize,
    /// Cases skipped because the vector deliberately uses a malformed input
    /// shape that the typed API rejects before any operation.
    pub rejected_shape: usize,
}

impl WycheproofReport {
    /// Total number of executed cases.
    pub const fn total(&self) -> usize {
        self.keygen
            .wrapping_add(self.encaps)
            .wrapping_add(self.decaps)
            .wrapping_add(self.rejected_shape)
    }
}

fn wycheproof_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/wycheproof")
}

/// Verifies every checked-in ML-KEM Wycheproof file against its SHA-256 pin.
///
/// # Errors
///
/// Returns an error for unreadable files or any hash mismatch.
pub fn verify_wycheproof_hashes() -> Result<usize> {
    let directory = wycheproof_dir();
    for (file, expected) in WYCHEPROOF_MLKEM_FILE_HASHES {
        let bytes = fs::read(directory.join(file)).map_err(|_| internal(DETAIL_IO))?;
        let digest = <sha2::Sha256 as sha2::Digest>::digest(&bytes);
        if hex::encode(digest) != expected {
            return Err(internal(DETAIL_HASH));
        }
    }
    Ok(WYCHEPROOF_MLKEM_FILE_HASHES.len())
}

fn optional_hex(object: &serde_json::Map<String, Value>, key: &str) -> Result<Option<Vec<u8>>> {
    match object.get(key) {
        Some(Value::String(text)) => Ok(Some(hex_bytes(text)?)),
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err(invalid(DETAIL_FIELD)),
    }
}

fn wycheproof_set(group: &serde_json::Map<String, Value>) -> Result<MlKemParameterSet> {
    MlKemParameterSet::parse(string(group, "parameterSet")?).ok_or_else(|| invalid(DETAIL_FIELD))
}

fn wycheproof_expects_invalid(object: &serde_json::Map<String, Value>) -> Result<bool> {
    match string(object, "result")? {
        "valid" => Ok(false),
        "invalid" | "acceptable" => Ok(true),
        _ => Err(invalid(DETAIL_FIELD)),
    }
}

fn wycheproof_file(level: u16, kind: &str) -> PathBuf {
    wycheproof_dir()
        .join("mlkem")
        .join(format!("mlkem_{level}_{kind}.json"))
}

fn run_wycheproof_keygen_file(path: &Path) -> Result<usize> {
    let document = read_json(path)?;
    let mut count = 0_usize;
    for group in arrays(&document, "testGroups")? {
        let group = object(group)?;
        let set = wycheproof_set(group)?;
        for test in test_array(group)? {
            let test = object(test)?;
            if wycheproof_expects_invalid(test)? {
                return Err(mismatch());
            }
            let seed = optional_hex(test, "seed")?.ok_or_else(|| invalid(DETAIL_FIELD))?;
            require_len(seed.len(), 64)?;
            let d = fixed_32(seed.get(..32).ok_or_else(|| invalid(DETAIL_LENGTH))?)?;
            let z = fixed_32(seed.get(32..).ok_or_else(|| invalid(DETAIL_LENGTH))?)?;
            let expected_ek = parse_hex_field(test, "ek")?;
            let expected_dk = parse_hex_field(test, "dk")?;
            match set {
                MlKemParameterSet::K512 => {
                    let (ek, dk) = MlKem512::keygen_derand(&d, &z)?;
                    check_keypair_bytes(
                        ek.as_bytes(),
                        dk.as_secret_slice(),
                        &expected_ek,
                        &expected_dk,
                    )?;
                }
                MlKemParameterSet::K768 => {
                    let (ek, dk) = MlKem768::keygen_derand(&d, &z)?;
                    check_keypair_bytes(
                        ek.as_bytes(),
                        dk.as_secret_slice(),
                        &expected_ek,
                        &expected_dk,
                    )?;
                }
                MlKemParameterSet::K1024 => {
                    let (ek, dk) = MlKem1024::keygen_derand(&d, &z)?;
                    check_keypair_bytes(
                        ek.as_bytes(),
                        dk.as_secret_slice(),
                        &expected_ek,
                        &expected_dk,
                    )?;
                }
            }
            count = count.wrapping_add(1);
        }
    }
    Ok(count)
}

fn run_wycheproof_encaps_file(path: &Path) -> Result<(usize, usize)> {
    let document = read_json(path)?;
    let mut count = 0_usize;
    let mut rejected = 0_usize;
    for group in arrays(&document, "testGroups")? {
        let group = object(group)?;
        let set = wycheproof_set(group)?;
        for test in test_array(group)? {
            let test = object(test)?;
            let expected_invalid = wycheproof_expects_invalid(test)?;
            let ek = parse_hex_field(test, "ek")?;
            let message = fixed_32(&optional_hex(test, "m")?.unwrap_or_default())?;
            // `from_bytes` checks the length only; `encaps_derand` performs the
            // full FIPS 203 modulus validation, which is what Wycheproof tests.
            let outcome = match set {
                MlKemParameterSet::K512 => MlKem512EncapsulationKey::from_bytes(&ek)
                    .and_then(|key| MlKem512::encaps_derand(&key, &message))
                    .map(|(c, k)| (c.as_bytes().to_vec(), k.as_secret_slice().to_vec())),
                MlKemParameterSet::K768 => MlKem768EncapsulationKey::from_bytes(&ek)
                    .and_then(|key| MlKem768::encaps_derand(&key, &message))
                    .map(|(c, k)| (c.as_bytes().to_vec(), k.as_secret_slice().to_vec())),
                MlKemParameterSet::K1024 => MlKem1024EncapsulationKey::from_bytes(&ek)
                    .and_then(|key| MlKem1024::encaps_derand(&key, &message))
                    .map(|(c, k)| (c.as_bytes().to_vec(), k.as_secret_slice().to_vec())),
            };
            if expected_invalid {
                if outcome.is_ok() {
                    return Err(mismatch());
                }
                rejected = rejected.wrapping_add(1);
                continue;
            }
            let (actual_c, actual_k) = outcome?;
            if actual_c != parse_hex_field(test, "c")? || actual_k != parse_hex_field(test, "K")? {
                return Err(mismatch());
            }
            count = count.wrapping_add(1);
        }
    }
    Ok((count, rejected))
}

fn check_keypair_bytes(
    actual_pk: &[u8],
    actual_sk: &[u8],
    expected_pk: &[u8],
    expected_sk: &[u8],
) -> Result<()> {
    if actual_pk != expected_pk || actual_sk != expected_sk {
        return Err(mismatch());
    }
    Ok(())
}

fn decaps_wycheproof_case(
    set: MlKemParameterSet,
    seed: &[u8],
    ciphertext: &[u8],
    expected_ek: &[u8],
    expected_k: &[u8],
) -> Result<()> {
    let d = fixed_32(seed.get(..32).ok_or_else(|| invalid(DETAIL_LENGTH))?)?;
    let z = fixed_32(seed.get(32..).ok_or_else(|| invalid(DETAIL_LENGTH))?)?;
    match set {
        MlKemParameterSet::K512 => {
            let (ek, dk) = MlKem512::keygen_derand(&d, &z)?;
            if ek.as_bytes() != expected_ek {
                return Err(mismatch());
            }
            let ciphertext = MlKem512Ciphertext::from_bytes(ciphertext)?;
            if MlKem512::decaps(&dk, &ciphertext)?.as_secret_slice() != expected_k {
                return Err(mismatch());
            }
        }
        MlKemParameterSet::K768 => {
            let (ek, dk) = MlKem768::keygen_derand(&d, &z)?;
            if ek.as_bytes() != expected_ek {
                return Err(mismatch());
            }
            let ciphertext = MlKem768Ciphertext::from_bytes(ciphertext)?;
            if MlKem768::decaps(&dk, &ciphertext)?.as_secret_slice() != expected_k {
                return Err(mismatch());
            }
        }
        MlKemParameterSet::K1024 => {
            let (ek, dk) = MlKem1024::keygen_derand(&d, &z)?;
            if ek.as_bytes() != expected_ek {
                return Err(mismatch());
            }
            let ciphertext = MlKem1024Ciphertext::from_bytes(ciphertext)?;
            if MlKem1024::decaps(&dk, &ciphertext)?.as_secret_slice() != expected_k {
                return Err(mismatch());
            }
        }
    }
    Ok(())
}

fn run_wycheproof_decaps_file(path: &Path) -> Result<(usize, usize)> {
    let document = read_json(path)?;
    let mut count = 0_usize;
    let mut rejected = 0_usize;
    for group in arrays(&document, "testGroups")? {
        let group = object(group)?;
        let set = wycheproof_set(group)?;
        for test in test_array(group)? {
            let test = object(test)?;
            let expected_invalid = wycheproof_expects_invalid(test)?;
            let seed = optional_hex(test, "seed")?.unwrap_or_default();
            let ciphertext = optional_hex(test, "c")?.unwrap_or_default();
            let expected_k = optional_hex(test, "K")?.unwrap_or_default();
            if seed.len() != 64
                || ciphertext.len() != set.ciphertext_bytes()
                || expected_k.is_empty()
            {
                if !expected_invalid {
                    return Err(mismatch());
                }
                rejected = rejected.wrapping_add(1);
                continue;
            }
            if expected_invalid {
                return Err(mismatch());
            }
            let expected_ek = parse_hex_field(test, "ek")?;
            decaps_wycheproof_case(set, &seed, &ciphertext, &expected_ek, &expected_k)?;
            count = count.wrapping_add(1);
        }
    }
    Ok((count, rejected))
}

/// Runs every checked-in ML-KEM Wycheproof corpus file.
///
/// # Errors
///
/// Propagates schema, encoding, or differential failures.
pub fn run_wycheproof_corpus() -> Result<WycheproofReport> {
    let mut report = WycheproofReport::default();
    for level in [512_u16, 768, 1024] {
        report.keygen = report
            .keygen
            .wrapping_add(run_wycheproof_keygen_file(&wycheproof_file(
                level,
                "keygen_seed_test",
            ))?);
        let (encaps, encaps_rejected) =
            run_wycheproof_encaps_file(&wycheproof_file(level, "encaps_test"))?;
        report.encaps = report.encaps.wrapping_add(encaps);
        let (decaps, decaps_rejected) =
            run_wycheproof_decaps_file(&wycheproof_file(level, "test"))?;
        report.decaps = report.decaps.wrapping_add(decaps);
        report.rejected_shape = report
            .rejected_shape
            .wrapping_add(encaps_rejected)
            .wrapping_add(decaps_rejected);
    }
    Ok(report)
}
