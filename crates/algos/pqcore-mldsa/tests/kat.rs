//! ML-DSA KAT smoke tests against the Dart `pqcrypto` corpus.
//!
//! The host-only `pqcore-vectors` harness executes the ACVP corpus.
//! This test checks the first record of the deterministic pure keygen files
//! and one signature record from the pure (deterministic and hedged), raw, and
//! hashed KAT files so the algorithm crate has direct corpus evidence.

use std::collections::BTreeMap;
use std::fs;

use pqcore_hash::{Sha256, Sha384, Sha512};
use pqcore_mldsa::engine::{keygen, sign, verify};
use pqcore_mldsa::packing::signature_bytes;
use pqcore_mldsa::params::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use pqcore_types::{Error, Result};

const CORPUS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/mldsa");

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(Error::invalid_argument(0x01A0));
    }
    let mut out = Vec::new();
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let pair = core::str::from_utf8(pair).map_err(|_| Error::invalid_argument(0x01A1))?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| Error::invalid_argument(0x01A2))?);
    }
    Ok(out)
}

fn field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| Error::invalid_argument(0x01A3))
}

fn fixed<const N: usize>(fields: &BTreeMap<String, String>, key: &str) -> Result<[u8; N]> {
    let bytes = hex_bytes(field(fields, key)?)?;
    bytes.try_into().map_err(|_| Error::invalid_length(0x01A4))
}

fn first_record(file: &str) -> Result<BTreeMap<String, String>> {
    let text =
        fs::read_to_string(format!("{CORPUS_DIR}/{file}")).map_err(|_| Error::internal(0x01A5))?;
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if line.starts_with("count = 1") {
            break;
        }
        let Some((key, value)) = line.split_once(" = ") else {
            continue;
        };
        fields.insert(key.to_owned(), value.to_owned());
    }
    Ok(fields)
}

fn check<P: MlDsaParams, const KK: usize, const LL: usize>(file: &str) -> Result<()> {
    let fields = first_record(file)?;
    let xi = fixed::<32>(&fields, "xi")?;
    let expected_pk = hex_bytes(field(&fields, "pk")?)?;
    let expected_sk = hex_bytes(field(&fields, "sk")?)?;
    assert_eq!(expected_pk.len(), P::PUBLIC_KEY_BYTES);
    assert_eq!(expected_sk.len(), P::SECRET_KEY_BYTES);
    let mut public_key = vec![0_u8; P::PUBLIC_KEY_BYTES];
    let mut secret_key = vec![0_u8; P::SECRET_KEY_BYTES];
    keygen::<P, KK, LL>(&xi, &mut public_key, &mut secret_key)?;
    assert_eq!(public_key, expected_pk, "public key mismatch for {file}");
    for (index, (actual, expected)) in secret_key.iter().zip(expected_sk.iter()).enumerate() {
        assert_eq!(
            actual, expected,
            "secret key mismatch for {file} at byte {index}"
        );
    }
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn keygen_matches_the_dart_kat_corpus() -> Result<()> {
    check::<MlDsa44, 4, 4>("kat_MLDSA_44_det_pure.rsp")?;
    check::<MlDsa65, 6, 5>("kat_MLDSA_65_det_pure.rsp")?;
    check::<MlDsa87, 8, 7>("kat_MLDSA_87_det_pure.rsp")
}

/// Message-preparation flavour of a KAT file.
#[derive(Clone, Copy)]
enum Flavour {
    Raw,
    Pure,
    Hashed,
}

fn decimal(fields: &BTreeMap<String, String>, key: &str) -> Result<usize> {
    field(fields, key)?
        .parse::<usize>()
        .map_err(|_| Error::invalid_argument(0x01A6))
}

fn prehash(flavour: Flavour, level: u8, message: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if let Flavour::Hashed = flavour {
        return match level {
            0 => Ok((
                vec![
                    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
                ],
                sha256(message)?,
            )),
            1 => Ok((
                vec![
                    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
                ],
                sha384(message)?,
            )),
            _ => Ok((
                vec![
                    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
                ],
                sha512(message)?,
            )),
        };
    }
    Ok((Vec::new(), message.to_vec()))
}

fn sha256(message: &[u8]) -> Result<Vec<u8>> {
    let mut hasher = Sha256::new();
    hasher.update(message)?;
    Ok(hasher.digest()?.to_vec())
}

fn sha384(message: &[u8]) -> Result<Vec<u8>> {
    let mut hasher = Sha384::new();
    hasher.update(message)?;
    Ok(hasher.digest()?.to_vec())
}

fn sha512(message: &[u8]) -> Result<Vec<u8>> {
    let mut hasher = Sha512::new();
    hasher.update(message)?;
    Ok(hasher.digest()?.to_vec())
}

fn prepared_message(
    flavour: Flavour,
    level: u8,
    context: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    if let Flavour::Raw = flavour {
        return Ok(message.to_vec());
    }
    let (oid, body) = prehash(flavour, level, message)?;
    let domain = if oid.is_empty() { 0_u8 } else { 1_u8 };
    let mut prepared = Vec::new();
    prepared.push(domain);
    prepared.push(u8::try_from(context.len()).map_err(|_| Error::invalid_argument(0x01A7))?);
    prepared.extend_from_slice(context);
    prepared.extend_from_slice(&oid);
    prepared.extend_from_slice(&body);
    Ok(prepared)
}

fn check_signature<P: MlDsaParams, const KK: usize, const LL: usize>(
    file: &str,
    level: u8,
    flavour: Flavour,
) -> Result<()> {
    let fields = first_record(file)?;
    let xi = fixed::<32>(&fields, "xi")?;
    let message = hex_bytes(field(&fields, "msg")?)?;
    let context = match fields.get("ctx") {
        Some(value) => hex_bytes(value)?,
        None => Vec::new(),
    };
    let combined = hex_bytes(field(&fields, "sm")?)?;
    let mlen = decimal(&fields, "mlen")?;
    let smlen = decimal(&fields, "smlen")?;
    let signature_length = smlen
        .checked_sub(mlen)
        .ok_or_else(|| Error::invalid_length(0x01A8))?;
    let expected = combined
        .get(..signature_length)
        .ok_or_else(|| Error::invalid_length(0x01A9))?;
    let rnd = match fields.get("rng") {
        Some(value) => hex_bytes(value)?
            .try_into()
            .map_err(|_| Error::invalid_length(0x01AA))?,
        None => [0_u8; 32],
    };
    let mut public_key = vec![0_u8; P::PUBLIC_KEY_BYTES];
    let mut secret_key = vec![0_u8; P::SECRET_KEY_BYTES];
    keygen::<P, KK, LL>(&xi, &mut public_key, &mut secret_key)?;
    let prepared = prepared_message(flavour, level, &context, &message)?;
    let mut signature = vec![0_u8; signature_bytes::<P>()?];
    sign::<P, KK, LL>(&secret_key, &[&prepared], &rnd, &mut signature)?;
    assert_eq!(signature, expected, "signature mismatch for {file}");
    verify::<P>(&public_key, &[&prepared], &signature)?;
    let mut tampered = signature.clone();
    if let Some(first) = tampered.first_mut() {
        *first ^= 0x01;
    }
    assert!(verify::<P>(&public_key, &[&prepared], &tampered).is_err());
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn signatures_match_the_dart_kat_corpus() -> Result<()> {
    check_signature::<MlDsa44, 4, 4>("kat_MLDSA_44_det_pure.rsp", 0, Flavour::Pure)?;
    check_signature::<MlDsa65, 6, 5>("kat_MLDSA_65_det_pure.rsp", 1, Flavour::Pure)?;
    check_signature::<MlDsa87, 8, 7>("kat_MLDSA_87_det_pure.rsp", 2, Flavour::Pure)?;
    check_signature::<MlDsa44, 4, 4>("kat_MLDSA_44_hedged_pure.rsp", 0, Flavour::Pure)?;
    check_signature::<MlDsa65, 6, 5>("kat_MLDSA_65_hedged_pure.rsp", 1, Flavour::Pure)?;
    check_signature::<MlDsa87, 8, 7>("kat_MLDSA_87_hedged_pure.rsp", 2, Flavour::Pure)?;
    check_signature::<MlDsa44, 4, 4>("kat_MLDSA_44_det_raw.rsp", 0, Flavour::Raw)?;
    check_signature::<MlDsa65, 6, 5>("kat_MLDSA_65_det_raw.rsp", 1, Flavour::Raw)?;
    check_signature::<MlDsa87, 8, 7>("kat_MLDSA_87_det_raw.rsp", 2, Flavour::Raw)?;
    check_signature::<MlDsa44, 4, 4>("kat_MLDSA_44_det_hashed.rsp", 0, Flavour::Hashed)?;
    check_signature::<MlDsa65, 6, 5>("kat_MLDSA_65_det_hashed.rsp", 1, Flavour::Hashed)?;
    check_signature::<MlDsa87, 8, 7>("kat_MLDSA_87_det_hashed.rsp", 2, Flavour::Hashed)?;
    Ok(())
}
