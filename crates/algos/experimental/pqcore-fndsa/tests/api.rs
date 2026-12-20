#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Typed API tests over the official corpus keys.
//!
//! Each parameter set signs with a KAT secret key, verifies the padded
//! signature, and checks that tampering, truncation, and wrong headers are
//! rejected.

mod common;

use common::{Drbg, parse_records};
use pqcore_fndsa::{
    FnDsa512, FnDsa512PublicKey, FnDsa512Signature, FnDsa1024, FnDsa1024PublicKey,
    FnDsa1024Signature,
};
use pqcore_secret::SecretBytes;

/// Replays the KAT generator to recover the nonce and sampler seed for one
/// record.
fn kat_randomness(record: &common::Record) -> ([u8; 40], [u8; 48]) {
    let mut seed = [0_u8; 48];
    seed.copy_from_slice(&record.seed);
    let mut drbg = Drbg::init(&seed);
    let mut keygen_seed = [0_u8; 48];
    drbg.fill(&mut keygen_seed);
    let mut nonce = [0_u8; 40];
    drbg.fill(&mut nonce);
    let mut sampler_seed = [0_u8; 48];
    drbg.fill(&mut sampler_seed);
    (nonce, sampler_seed)
}

macro_rules! api_tests {
    ($name:ident, $level:ident, $pk:ident, $sig:ident, $sk:expr, $sig_len:expr, $file:expr) => {
        #[test]
        fn $name() {
            let records = parse_records($file);
            let record = records.first().expect("record");
            let (nonce, sampler_seed) = kat_randomness(record);
            let secret_key: SecretBytes<$sk> = SecretBytes::from_array(
                record
                    .secret_key
                    .clone()
                    .try_into()
                    .expect("secret key length"),
            );
            let public_key: $pk = $pk::from_bytes(&record.public_key).expect("public key");
            $level::validate_public_key(&record.public_key).expect("validate pk");
            $level::validate_secret_key(&record.secret_key).expect("validate sk");

            let mut signature = $sig::zeroed();
            $level::sign_with_seed(
                &secret_key,
                &record.message,
                &nonce,
                &sampler_seed,
                &mut signature,
            )
            .expect("sign");
            $level::verify(&public_key, &record.message, &signature).expect("verify");
            $level::validate_signature(signature.as_bytes()).expect("validate sig");

            // Wrong message.
            let mut wrong_message = record.message.clone();
            wrong_message.push(0);
            assert!($level::verify(&public_key, &wrong_message, &signature).is_err());

            // Tampered signature.
            let mut tampered = [0_u8; $sig_len];
            tampered.copy_from_slice(signature.as_bytes());
            let position = $sig_len / 2;
            tampered[position] ^= 0x01;
            let tampered = $sig::from_bytes(&tampered).expect("length");
            assert!($level::verify(&public_key, &record.message, &tampered).is_err());

            // Truncated and wrong-length encodings.
            assert!($sig::from_bytes(&[0_u8; 7]).is_err());
            assert!($pk::from_bytes(&[0_u8; 7]).is_err());
            assert!($level::validate_signature(&[0_u8; 7]).is_err());
            assert!($level::validate_public_key(&[0_u8; 7]).is_err());

            // Wrong header.
            let mut wrong_header = [0_u8; $sig_len];
            wrong_header.copy_from_slice(signature.as_bytes());
            wrong_header[0] = 0;
            assert!($level::validate_signature(&wrong_header).is_err());

            // Deterministic mode is reproducible.
            let mut first = $sig::zeroed();
            let mut second = $sig::zeroed();
            $level::sign_deterministic(&secret_key, &record.message, &mut first)
                .expect("deterministic sign");
            $level::sign_deterministic(&secret_key, &record.message, &mut second)
                .expect("deterministic sign");
            assert_eq!(first.as_bytes(), second.as_bytes());
            $level::verify(&public_key, &record.message, &first).expect("verify deterministic");
        }
    };
}

api_tests!(
    fn_dsa_512_api_roundtrip,
    FnDsa512,
    FnDsa512PublicKey,
    FnDsa512Signature,
    1281,
    666,
    "falcon512-KAT.rsp"
);
api_tests!(
    fn_dsa_1024_api_roundtrip,
    FnDsa1024,
    FnDsa1024PublicKey,
    FnDsa1024Signature,
    2305,
    1280,
    "falcon1024-KAT.rsp"
);
