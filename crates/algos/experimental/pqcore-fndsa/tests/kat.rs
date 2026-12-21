#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Official Falcon round-3 KAT consumption.
//!
//! Every record of both `.rsp` files is parsed and verified; parsing fails on
//! missing or unknown fields, duplicate counts, odd hex, or a record-count
//! mismatch. Verification uses the public key, nonce, message and compressed
//! signature exactly as encoded by the NIST generator.

mod common;

use common::{Drbg, parse_records, split_aggregate};
use pqcore_fndsa::engine::{decode_public_key, encode_compressed_signature, verify_decoded};
use pqcore_fndsa::{FnDsa512, FnDsa1024};
use pqcore_secret::SecretBytes;

/// Checks KAT signing for one parameter set: replay the generator DRBG, sign
/// with the KAT secret key, verify, and compare the compressed encoding.
macro_rules! kat_sign_test {
    ($name:ident, $level:ident, $n:expr, $sk:expr, $sig:expr, $file:expr, $logn:expr) => {
        #[test]
        fn $name() {
            let records = parse_records($file);
            assert_eq!(records.len(), 100);
            let mut matched = 0_usize;
            let mut failures: Vec<String> = Vec::new();
            for record in &records {
                let mut seed = [0_u8; 48];
                seed.copy_from_slice(&record.seed);
                let mut drbg = Drbg::init(&seed);
                // Key generation consumes 48 bytes, then signing a 40-byte
                // nonce and a 48-byte sampler seed.
                let mut keygen_seed = [0_u8; 48];
                drbg.fill(&mut keygen_seed);
                let mut nonce = [0_u8; 40];
                drbg.fill(&mut nonce);
                let mut sampler_seed = [0_u8; 48];
                drbg.fill(&mut sampler_seed);

                let (aggregate_nonce, message, body) = split_aggregate(&record.signed_message);
                if aggregate_nonce != nonce {
                    failures.push(format!("record {}: nonce mismatch", record.count));
                    continue;
                }
                let secret_key: SecretBytes<$sk> = SecretBytes::from_array(
                    record
                        .secret_key
                        .clone()
                        .try_into()
                        .unwrap_or_else(|_| panic!("record {} secret key length", record.count)),
                );
                // Decode the private key and hash the message exactly like
                // the NIST wrapper, then run the sampler directly.
                let sk_bytes = {
                    let mut bytes = [0_u8; $sk];
                    let secret = secret_key;
                    bytes.copy_from_slice(secret.as_secret_slice());
                    bytes
                };
                let (f, g, big_f) =
                    pqcore_fndsa::engine::decode_secret_key::<$n>(&sk_bytes, $logn)
                        .unwrap_or_else(|e| panic!("record {} sk decode {e:?}", record.count));
                let big_g = pqcore_fndsa::engine::complete_private_key::<$n>(
                    &f, &g, &big_f, $logn,
                )
                .unwrap_or_else(|e| panic!("record {} sk complete {e:?}", record.count));
                let mut reader = pqcore_fndsa::engine::hash_message(&nonce, &message)
                    .unwrap_or_else(|e| panic!("record {} hash {e:?}", record.count));
                let mut point = [0_u16; $n];
                pqcore_fndsa::hash::hash_to_point_vartime(&mut reader, &mut point)
                    .unwrap_or_else(|e| panic!("record {} hash-to-point {e:?}", record.count));
                let s2 = match pqcore_fndsa::engine::sign_with_seed::<$n>(
                    &f,
                    &g,
                    &big_f,
                    &big_g,
                    &point,
                    &sampler_seed,
                    $logn,
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        failures.push(format!(
                            "record {}: signing failed ({error:?})",
                            record.count
                        ));
                        continue;
                    }
                };
                let public_key = decode_public_key::<$n>(&record.public_key, $logn)
                    .unwrap_or_else(|e| panic!("record {} pk decode {e:?}", record.count));
                let mut nonce_check = [0_u8; 40];
                nonce_check.copy_from_slice(&nonce);
                if let Err(error) =
                    verify_decoded::<$n>(&public_key, &nonce_check, &message, &s2, $logn)
                {
                    failures.push(format!(
                        "record {}: produced signature does not verify ({error:?})",
                        record.count
                    ));
                    continue;
                }
                let mut compressed = [0_u8; 1536];
                let written =
                    encode_compressed_signature::<$n>(&s2, $logn, &mut compressed)
                        .unwrap_or_else(|e| panic!("record {} sig encode {e:?}", record.count));
                if compressed[..written] == body[..] {
                    matched += 1;
                } else {
                    let first_diff = compressed[..written]
                        .iter()
                        .zip(body.iter())
                        .position(|(a, b)| a != b);
                    failures.push(format!(
                        "record {}: signature bytes differ (kat {} bytes, ours {} bytes, first diff {:?})",
                        record.count,
                        body.len(),
                        written,
                        first_diff
                    ));
                }
            }
            assert_eq!(matched, 100, "KAT sign mismatches: {failures:?}");
        }
    };
}

kat_sign_test!(
    falcon512_kat_all_records_sign,
    FnDsa512,
    512,
    1281,
    666,
    "falcon512-KAT.rsp",
    9
);
kat_sign_test!(
    falcon1024_kat_all_records_sign,
    FnDsa1024,
    1024,
    2305,
    1280,
    "falcon1024-KAT.rsp",
    10
);

/// Checks KAT key generation for one parameter set, public and secret key.
macro_rules! kat_keygen_test {
    ($name:ident, $level:ident, $file:expr) => {
        #[test]
        fn $name() {
            let records = parse_records($file);
            assert_eq!(records.len(), 100);
            let mut matched = 0_usize;
            let mut failures: Vec<String> = Vec::new();
            for record in &records {
                let mut drbg_seed = [0_u8; 48];
                drbg_seed.copy_from_slice(&record.seed);
                let mut drbg = Drbg::init(&drbg_seed);
                let mut seed = [0_u8; 48];
                drbg.fill(&mut seed);
                match $level::keygen_derand(&seed) {
                    Ok((public_key, secret_key)) => {
                        let public_ok = public_key.as_bytes() == record.public_key.as_slice();
                        let secret_ok =
                            secret_key.as_secret_slice() == record.secret_key.as_slice();
                        if public_ok && secret_ok {
                            matched += 1;
                        } else {
                            failures.push(format!(
                                "record {}: pk match {}, sk match {}",
                                record.count, public_ok, secret_ok
                            ));
                        }
                    }
                    Err(error) => failures.push(format!("record {}: {error:?}", record.count)),
                }
            }
            assert_eq!(matched, 100, "KAT keygen mismatches: {failures:?}");
        }
    };
}

kat_keygen_test!(
    falcon512_kat_all_records_keygen,
    FnDsa512,
    "falcon512-KAT.rsp"
);
kat_keygen_test!(
    falcon1024_kat_all_records_keygen,
    FnDsa1024,
    "falcon1024-KAT.rsp"
);

#[test]
fn ntru_solves_the_kat_key() {
    let records = parse_records("falcon512-KAT.rsp");
    let record = records.first().expect("record");
    let (f, g, big_f) =
        pqcore_fndsa::engine::decode_secret_key::<512>(&record.secret_key, 9).expect("sk");
    let mut f_ext = [0_i8; 1024];
    let mut g_ext = [0_i8; 1024];
    f_ext[..512].copy_from_slice(&f);
    g_ext[..512].copy_from_slice(&g);
    let (solved_f, _) = pqcore_fndsa::keygen::solve_ntru_reference(&f_ext, &g_ext, 9, 127)
        .unwrap_or_else(|stage| panic!("NTRU solve failed at stage {stage}"));
    assert_eq!(solved_f[..512], big_f[..]);
}
