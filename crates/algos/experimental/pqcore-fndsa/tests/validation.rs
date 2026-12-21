#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Negative tests for the strict decoders: wrong headers, lengths, and
//! non-canonical encodings must be rejected without panicking.

mod common;

use common::parse_records;
use pqcore_fndsa::{FnDsa512, FnDsa512PublicKey, FnDsa512Signature};

fn first_record() -> common::Record {
    parse_records("falcon512-KAT.rsp")
        .into_iter()
        .next()
        .expect("record")
}

#[test]
fn public_key_rejects_wrong_header() {
    let record = first_record();
    let mut encoded = record.public_key.clone();
    encoded[0] = 0x0A;
    assert!(FnDsa512::validate_public_key(&encoded).is_err());
    assert!(FnDsa512PublicKey::from_bytes(&encoded).is_ok());
}

#[test]
fn public_key_rejects_wrong_lengths() {
    let record = first_record();
    let mut short = record.public_key.clone();
    short.pop();
    assert!(FnDsa512::validate_public_key(&short).is_err());
    let mut long = record.public_key.clone();
    long.push(0);
    assert!(FnDsa512::validate_public_key(&long).is_err());
}

#[test]
fn public_key_rejects_non_canonical_coefficients() {
    let record = first_record();
    let mut encoded = record.public_key.clone();
    // 0xFFFF is 16383, above q = 12289, in the first 14-bit slot.
    encoded[1] = 0xFF;
    encoded[2] = 0xFF;
    assert!(FnDsa512::validate_public_key(&encoded).is_err());
}

#[test]
fn secret_key_rejects_wrong_header_and_length() {
    let record = first_record();
    assert!(FnDsa512::validate_secret_key(&record.secret_key).is_ok());
    let mut wrong_header = record.secret_key.clone();
    wrong_header[0] = 0x51;
    assert!(FnDsa512::validate_secret_key(&wrong_header).is_err());
    let mut short = record.secret_key.clone();
    short.pop();
    assert!(FnDsa512::validate_secret_key(&short).is_err());
    let mut long = record.secret_key.clone();
    long.push(0);
    assert!(FnDsa512::validate_secret_key(&long).is_err());
}

#[test]
fn padded_signature_rejects_nonzero_padding() {
    let record = first_record();
    let (nonce, sampler_seed) = {
        let mut seed = [0_u8; 48];
        seed.copy_from_slice(&record.seed);
        let mut drbg = common::Drbg::init(&seed);
        let mut keygen_seed = [0_u8; 48];
        drbg.fill(&mut keygen_seed);
        let mut nonce = [0_u8; 40];
        drbg.fill(&mut nonce);
        let mut sampler = [0_u8; 48];
        drbg.fill(&mut sampler);
        (nonce, sampler)
    };
    let secret_key = pqcore_secret::SecretBytes::<1281>::from_array(
        record
            .secret_key
            .clone()
            .try_into()
            .expect("secret key length"),
    );
    let mut signature = FnDsa512Signature::zeroed();
    FnDsa512::sign_with_seed(
        &secret_key,
        &record.message,
        &nonce,
        &sampler_seed,
        &mut signature,
    )
    .expect("sign");
    FnDsa512::validate_signature(signature.as_bytes()).expect("valid");
    let mut corrupted = [0_u8; 666];
    corrupted.copy_from_slice(signature.as_bytes());
    corrupted[665] = 1;
    assert!(FnDsa512::validate_signature(&corrupted).is_err());
}

/// Bounded randomized robustness campaign: arbitrary byte strings must never
/// panic any public decoder or verifier.
#[test]
fn arbitrary_inputs_never_panic() {
    let record = first_record();
    let public_key = FnDsa512PublicKey::from_bytes(&record.public_key).expect("public key");
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut buffer = [0_u8; 1400];
    for _ in 0..2000 {
        for byte in buffer.iter_mut() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = u8::try_from((state >> 33) & 0xFF).unwrap_or(0);
        }
        let length = usize::try_from(state % 1400).unwrap_or(0);
        let data = &buffer[..length];
        let _ = FnDsa512::validate_public_key(data);
        let _ = FnDsa512::validate_secret_key(data);
        let _ = FnDsa512::validate_signature(data);
        if let Ok(signature) = FnDsa512Signature::from_bytes(data.get(..666).unwrap_or(&[])) {
            let _ = FnDsa512::verify(&public_key, data, &signature);
        }
    }
}
