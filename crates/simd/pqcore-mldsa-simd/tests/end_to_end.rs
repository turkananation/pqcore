//! End-to-end KAT tests that run key generation, signing, and verification
//! through [`SimdMlDsaKernel`].
//!
//! The corpus is the checked-in Dart `pqcrypto` ML-DSA KAT set. Running the
//! full algorithms through the lane-structured kernel checks that the kernel
//! composes with the engine, not just that individual polynomial operations
//! agree.

use std::collections::BTreeMap;
use std::fs;

use pqcore_mldsa::engine::{keygen_with_kernel, sign_with_kernel, verify_with_kernel};
use pqcore_mldsa::packing::signature_bytes;
use pqcore_mldsa::params::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use pqcore_mldsa_simd::SimdMlDsaKernel;
use pqcore_types::{Error, Result};

const CORPUS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/mldsa");
const DETAIL_HEX: u32 = 0x0D01;
const DETAIL_FIELD: u32 = 0x0D02;

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(Error::invalid_argument(DETAIL_HEX));
    }
    let mut out = Vec::new();
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let pair = core::str::from_utf8(pair).map_err(|_| Error::invalid_argument(DETAIL_HEX))?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| Error::invalid_argument(DETAIL_HEX))?);
    }
    Ok(out)
}

fn first_record(file: &str) -> Result<BTreeMap<String, String>> {
    let text = fs::read_to_string(format!("{CORPUS_DIR}/{file}"))
        .map_err(|_| Error::internal(DETAIL_FIELD))?;
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if line.starts_with("count = 1") {
            break;
        }
        if let Some((key, value)) = line.split_once(" = ") {
            fields.insert(key.to_owned(), value.to_owned());
        }
    }
    Ok(fields)
}

fn field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| Error::invalid_argument(DETAIL_FIELD))
}

fn fixed32(fields: &BTreeMap<String, String>, key: &str) -> Result<[u8; 32]> {
    hex_bytes(field(fields, key)?)?
        .try_into()
        .map_err(|_| Error::invalid_length(DETAIL_FIELD))
}

fn decimal(fields: &BTreeMap<String, String>, key: &str) -> Result<usize> {
    field(fields, key)?
        .parse::<usize>()
        .map_err(|_| Error::invalid_argument(DETAIL_FIELD))
}

fn prepared_message(fields: &BTreeMap<String, String>) -> Result<Vec<u8>> {
    let message = hex_bytes(field(fields, "msg")?)?;
    let context = match fields.get("ctx") {
        Some(value) => hex_bytes(value)?,
        None => Vec::new(),
    };
    let length = u8::try_from(context.len()).map_err(|_| Error::invalid_length(DETAIL_FIELD))?;
    let mut prepared = vec![0_u8, length];
    prepared.extend_from_slice(&context);
    prepared.extend_from_slice(&message);
    Ok(prepared)
}

fn check<P: MlDsaParams, const KK: usize, const LL: usize>(file: &str) -> Result<()> {
    let kernel = SimdMlDsaKernel::new();
    let fields = first_record(file)?;
    let xi = fixed32(&fields, "xi")?;
    let mut public_key = vec![0_u8; P::PUBLIC_KEY_BYTES];
    let mut secret_key = vec![0_u8; P::SECRET_KEY_BYTES];
    keygen_with_kernel::<P, _, KK, LL>(&kernel, &xi, &mut public_key, &mut secret_key)?;
    assert_eq!(public_key, hex_bytes(field(&fields, "pk")?)?);
    assert_eq!(secret_key, hex_bytes(field(&fields, "sk")?)?);

    let prepared = prepared_message(&fields)?;
    let combined = hex_bytes(field(&fields, "sm")?)?;
    let mlen = decimal(&fields, "mlen")?;
    let smlen = decimal(&fields, "smlen")?;
    let signature_length = smlen
        .checked_sub(mlen)
        .ok_or_else(|| Error::invalid_length(DETAIL_FIELD))?;
    let expected = combined
        .get(..signature_length)
        .ok_or_else(|| Error::invalid_length(DETAIL_FIELD))?;
    let rnd = match fields.get("rng") {
        Some(value) => hex_bytes(value)?
            .try_into()
            .map_err(|_| Error::invalid_length(DETAIL_FIELD))?,
        None => [0_u8; 32],
    };
    let mut signature = vec![0_u8; signature_bytes::<P>()?];
    sign_with_kernel::<P, _, KK, LL>(&kernel, &secret_key, &[&prepared], &rnd, &mut signature)?;
    assert_eq!(signature, expected);
    verify_with_kernel::<P, _>(&kernel, &public_key, &[&prepared], &signature)?;
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn kat_round_trips_through_the_simd_kernel() -> Result<()> {
    check::<MlDsa44, 4, 4>("kat_MLDSA_44_det_pure.rsp")?;
    check::<MlDsa65, 6, 5>("kat_MLDSA_65_det_pure.rsp")?;
    check::<MlDsa87, 8, 7>("kat_MLDSA_87_det_pure.rsp")
}
