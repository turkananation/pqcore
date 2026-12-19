//! Checked-in Dart `pqcrypto` ML-KEM KAT smoke tests.
//!
//! The full 3000-vector corpus is executed by the host-only
//! `pqcore-vectors` harness. This test exercises the first checked-in record
//! for all three parameter sets from the public crate API so the algorithm
//! crate itself also has direct corpus evidence.

use std::collections::BTreeMap;
use std::fs;

use pqcore_mlkem::{
    MlKem512, MlKem512Ciphertext, MlKem768, MlKem768Ciphertext, MlKem1024, MlKem1024Ciphertext,
};
use pqcore_types::{Error, Result};

const CORPUS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/mlkem");

struct Record {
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

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(Error::invalid_argument(0x0A3F));
    }
    let mut out = Vec::new();
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let text = core::str::from_utf8(pair).map_err(|_| Error::invalid_argument(0x0A40))?;
        let byte = u8::from_str_radix(text, 16).map_err(|_| Error::invalid_argument(0x0A41))?;
        out.push(byte);
    }
    Ok(out)
}

fn field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| Error::invalid_argument(0x0A42))
}

fn fixed<const N: usize>(fields: &BTreeMap<String, String>, key: &str) -> Result<[u8; N]> {
    let bytes = hex_bytes(field(fields, key)?)?;
    if bytes.len() != N {
        return Err(Error::invalid_length(0x0A43));
    }
    bytes.try_into().map_err(|_| Error::invalid_length(0x0A44))
}

fn lengths(fields: &BTreeMap<String, String>, pk: usize, sk: usize, ct: usize) -> Result<()> {
    if fields.len() != 11 {
        return Err(Error::invalid_argument(0x0A45));
    }
    if field(fields, "count")? != "0" || field(fields, "seed")?.len() != 96 {
        return Err(Error::invalid_argument(0x0A46));
    }
    if hex_bytes(field(fields, "pk")?)?.len() != pk
        || hex_bytes(field(fields, "sk")?)?.len() != sk
        || hex_bytes(field(fields, "ct")?)?.len() != ct
        || hex_bytes(field(fields, "ct_n")?)?.len() != ct
    {
        return Err(Error::invalid_length(0x0A47));
    }
    Ok(())
}

fn parse_first(file: &str, pk: usize, sk: usize, ct: usize) -> Result<Record> {
    const KEYS: [&str; 11] = [
        "count", "z", "d", "msg", "seed", "pk", "sk", "ct", "ss", "ct_n", "ss_n",
    ];
    let text =
        fs::read_to_string(format!("{CORPUS_DIR}/{file}")).map_err(|_| Error::internal(0x0A48))?;
    let mut fields = BTreeMap::new();
    for line in text.lines().take(11) {
        let (key, value) = line
            .split_once(" = ")
            .ok_or_else(|| Error::invalid_argument(0x0A49))?;
        if !KEYS.contains(&key) || fields.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(Error::invalid_argument(0x0A4A));
        }
    }
    lengths(&fields, pk, sk, ct)?;
    Ok(Record {
        d: fixed(&fields, "d")?,
        z: fixed(&fields, "z")?,
        msg: fixed(&fields, "msg")?,
        pk: hex_bytes(field(&fields, "pk")?)?,
        sk: hex_bytes(field(&fields, "sk")?)?,
        ct: hex_bytes(field(&fields, "ct")?)?,
        ss: fixed(&fields, "ss")?,
        ct_n: hex_bytes(field(&fields, "ct_n")?)?,
        ss_n: fixed(&fields, "ss_n")?,
    })
}

fn check_512(record: &Record) -> Result<()> {
    let (pk, sk) = MlKem512::keygen_derand(&record.d, &record.z)?;
    if pk.as_bytes() != record.pk.as_slice() || sk.as_secret_slice() != record.sk.as_slice() {
        return Err(Error::internal(0x0A4B));
    }
    let (ct, ss) = MlKem512::encaps_derand(&pk, &record.msg)?;
    if ct.as_bytes() != record.ct.as_slice() || ss.as_secret_slice() != record.ss.as_slice() {
        return Err(Error::internal(0x0A4C));
    }
    if MlKem512::decaps(&sk, &ct)?.as_secret_slice() != record.ss.as_slice() {
        return Err(Error::internal(0x0A4D));
    }
    let invalid = MlKem512Ciphertext::from_bytes(&record.ct_n)?;
    if MlKem512::decaps(&sk, &invalid)?.as_secret_slice() != record.ss_n.as_slice() {
        return Err(Error::internal(0x0A4E));
    }
    Ok(())
}

fn check_768(record: &Record) -> Result<()> {
    let (pk, sk) = MlKem768::keygen_derand(&record.d, &record.z)?;
    if pk.as_bytes() != record.pk.as_slice() || sk.as_secret_slice() != record.sk.as_slice() {
        return Err(Error::internal(0x0A4F));
    }
    let (ct, ss) = MlKem768::encaps_derand(&pk, &record.msg)?;
    if ct.as_bytes() != record.ct.as_slice() || ss.as_secret_slice() != record.ss.as_slice() {
        return Err(Error::internal(0x0A50));
    }
    if MlKem768::decaps(&sk, &ct)?.as_secret_slice() != record.ss.as_slice() {
        return Err(Error::internal(0x0A51));
    }
    let invalid = MlKem768Ciphertext::from_bytes(&record.ct_n)?;
    if MlKem768::decaps(&sk, &invalid)?.as_secret_slice() != record.ss_n.as_slice() {
        return Err(Error::internal(0x0A52));
    }
    Ok(())
}

fn check_1024(record: &Record) -> Result<()> {
    let (pk, sk) = MlKem1024::keygen_derand(&record.d, &record.z)?;
    if pk.as_bytes() != record.pk.as_slice() || sk.as_secret_slice() != record.sk.as_slice() {
        return Err(Error::internal(0x0A53));
    }
    let (ct, ss) = MlKem1024::encaps_derand(&pk, &record.msg)?;
    if ct.as_bytes() != record.ct.as_slice() || ss.as_secret_slice() != record.ss.as_slice() {
        return Err(Error::internal(0x0A54));
    }
    if MlKem1024::decaps(&sk, &ct)?.as_secret_slice() != record.ss.as_slice() {
        return Err(Error::internal(0x0A55));
    }
    let invalid = MlKem1024Ciphertext::from_bytes(&record.ct_n)?;
    if MlKem1024::decaps(&sk, &invalid)?.as_secret_slice() != record.ss_n.as_slice() {
        return Err(Error::internal(0x0A56));
    }
    Ok(())
}

// REQ: PQC-ALG-001
#[test]
fn dart_kat_first_vector_matches_for_every_level() -> Result<()> {
    let record512 = parse_first("kat_MLKEM_512.rsp", 800, 1632, 768)?;
    check_512(&record512)?;
    let record768 = parse_first("kat_MLKEM_768.rsp", 1184, 2400, 1088)?;
    check_768(&record768)?;
    let record1024 = parse_first("kat_MLKEM_1024.rsp", 1568, 3168, 1568)?;
    check_1024(&record1024)?;
    Ok(())
}
