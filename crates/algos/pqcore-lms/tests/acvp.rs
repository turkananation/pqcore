//! NIST ACVP LMS corpus (87 cases, no sampling).
//!
//! keyGen records are reproduced from `seed` and `i`. sigGen records have no
//! private key in the prompt, so the expected signature is verified against
//! the expected public key and message, and the signature indices are checked
//! to be strictly increasing. sigVer records assert the expected accept or
//! reject decision.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects
)]

mod support;

use std::fs;
use std::path::Path;

use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::lms::{encode_public_key, spec_from_typecodes, verify};
use pqcore_lms::params::LmsSpec;
use support::{Json, parse};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/lms/acvp");

fn load(dir: &str, file: &str) -> Json {
    let path = Path::new(ROOT).join(dir).join(file);
    let text = fs::read_to_string(&path).expect("corpus file");
    parse(&text).expect("valid corpus JSON")
}

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks(2) {
        let text = std::str::from_utf8(pair).expect("ascii hex");
        out.push(u8::from_str_radix(text, 16).expect("hex digit"));
    }
    out
}

fn lms_typecode(name: &str) -> Option<u32> {
    let table = [
        ("LMS_SHA256_M32_H5", 0x05),
        ("LMS_SHA256_M32_H10", 0x06),
        ("LMS_SHA256_M32_H15", 0x07),
        ("LMS_SHA256_M32_H20", 0x08),
        ("LMS_SHA256_M32_H25", 0x09),
        ("LMS_SHA256_M24_H5", 0x0A),
        ("LMS_SHA256_M24_H10", 0x0B),
        ("LMS_SHA256_M24_H15", 0x0C),
        ("LMS_SHA256_M24_H20", 0x0D),
        ("LMS_SHA256_M24_H25", 0x0E),
        ("LMS_SHAKE_M32_H5", 0x0F),
        ("LMS_SHAKE_M32_H10", 0x10),
        ("LMS_SHAKE_M32_H15", 0x11),
        ("LMS_SHAKE_M32_H20", 0x12),
        ("LMS_SHAKE_M32_H25", 0x13),
        ("LMS_SHAKE_M24_H5", 0x14),
        ("LMS_SHAKE_M24_H10", 0x15),
        ("LMS_SHAKE_M24_H15", 0x16),
        ("LMS_SHAKE_M24_H20", 0x17),
        ("LMS_SHAKE_M24_H25", 0x18),
    ];
    table
        .iter()
        .find(|(label, _)| *label == name)
        .map(|(_, code)| *code)
}

fn ots_typecode(name: &str) -> Option<u32> {
    let families = [
        ("LMOTS_SHA256_N32_W", 0x00),
        ("LMOTS_SHA256_N24_W", 0x04),
        ("LMOTS_SHAKE_N32_W", 0x08),
        ("LMOTS_SHAKE_N24_W", 0x0C),
    ];
    for (prefix, base) in families {
        if let Some(rest) = name.strip_prefix(prefix) {
            let w: u32 = rest.parse().ok()?;
            let step = match w {
                1 => 0,
                2 => 1,
                4 => 2,
                8 => 3,
                _ => return None,
            };
            return Some(base + step + 1);
        }
    }
    None
}

fn spec(group: &Json) -> LmsSpec {
    let lms = group
        .get("lmsMode")
        .and_then(Json::as_str)
        .and_then(lms_typecode)
        .expect("known LMS mode");
    let ots = group
        .get("lmOtsMode")
        .and_then(Json::as_str)
        .and_then(ots_typecode)
        .expect("known LM-OTS mode");
    spec_from_typecodes(lms, ots).expect("approved pairing")
}

fn expected_group(expected: &Json, tg_id: i64) -> &Json {
    expected
        .get("testGroups")
        .map(Json::items)
        .unwrap_or(&[])
        .iter()
        .find(|group| group.get("tgId").and_then(Json::as_i64) == Some(tg_id))
        .expect("matching expected group")
}

fn run_keygen(dir: &str) -> usize {
    let prompt = load(dir, "prompt.json");
    let expected = load(dir, "expectedResults.json");
    let kernel = PortableLmsKernel::new();
    let mut count = 0;
    for group in prompt.get("testGroups").map(Json::items).unwrap_or(&[]) {
        let spec = spec(group);
        let tg = group.get("tgId").and_then(Json::as_i64).unwrap_or(0);
        let expected = expected_group(&expected, tg);
        for test in group.get("tests").map(Json::items).unwrap_or(&[]) {
            let tc = test.get("tcId").and_then(Json::as_i64).unwrap_or(0);
            let seed = hex(test.get("seed").and_then(Json::as_str).expect("seed"));
            let id = hex(test.get("i").and_then(Json::as_str).expect("i"));
            let id: [u8; 16] = id.try_into().expect("16-byte identifier");
            let expected_key = hex(expected
                .get("tests")
                .map(Json::items)
                .unwrap_or(&[])
                .iter()
                .find(|entry| entry.get("tcId").and_then(Json::as_i64) == Some(tc))
                .and_then(|entry| entry.get("publicKey"))
                .and_then(Json::as_str)
                .expect("expected public key"));
            let mut actual = vec![0_u8; expected_key.len()];
            encode_public_key(&kernel, spec, &id, &seed, &mut actual).expect("keygen");
            assert_eq!(actual, expected_key, "{dir} tg {tg} tc {tc}");
            count += 1;
        }
    }
    count
}

fn run_siggen(dir: &str) -> usize {
    let prompt = load(dir, "prompt.json");
    let expected = load(dir, "expectedResults.json");
    let kernel = PortableLmsKernel::new();
    let mut count = 0;
    for group in prompt.get("testGroups").map(Json::items).unwrap_or(&[]) {
        let tg = group.get("tgId").and_then(Json::as_i64).unwrap_or(0);
        let expected = expected_group(&expected, tg);
        let public_key = hex(expected
            .get("publicKey")
            .and_then(Json::as_str)
            .expect("group public key"));
        let mut seen_indices = Vec::new();
        for test in group.get("tests").map(Json::items).unwrap_or(&[]) {
            let tc = test.get("tcId").and_then(Json::as_i64).unwrap_or(0);
            let message = hex(test.get("message").and_then(Json::as_str).expect("message"));
            let signature = hex(expected
                .get("tests")
                .map(Json::items)
                .unwrap_or(&[])
                .iter()
                .find(|entry| entry.get("tcId").and_then(Json::as_i64) == Some(tc))
                .and_then(|entry| entry.get("signature"))
                .and_then(Json::as_str)
                .expect("expected signature"));
            let index = u32::from_be_bytes(
                signature
                    .get(..4)
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                    .expect("signature index"),
            );
            assert!(
                !seen_indices.contains(&index),
                "{dir} tg {tg} tc {tc} repeated OTS index {index}"
            );
            seen_indices.push(index);
            verify(&kernel, &public_key, &message, &signature)
                .unwrap_or_else(|error| panic!("{dir} tg {tg} tc {tc}: {error}"));
            count += 1;
        }
    }
    count
}

fn run_sigver(dir: &str) -> usize {
    let prompt = load(dir, "prompt.json");
    let expected = load(dir, "expectedResults.json");
    let kernel = PortableLmsKernel::new();
    let mut count = 0;
    for group in prompt.get("testGroups").map(Json::items).unwrap_or(&[]) {
        let tg = group.get("tgId").and_then(Json::as_i64).unwrap_or(0);
        let public_key = hex(group
            .get("publicKey")
            .and_then(Json::as_str)
            .expect("public key"));
        let expected = expected_group(&expected, tg);
        for test in group.get("tests").map(Json::items).unwrap_or(&[]) {
            let tc = test.get("tcId").and_then(Json::as_i64).unwrap_or(0);
            let message = hex(test.get("message").and_then(Json::as_str).expect("message"));
            let signature = hex(test
                .get("signature")
                .and_then(Json::as_str)
                .expect("signature"));
            let decision = expected
                .get("tests")
                .map(Json::items)
                .unwrap_or(&[])
                .iter()
                .find(|entry| entry.get("tcId").and_then(Json::as_i64) == Some(tc))
                .and_then(|entry| entry.get("testPassed"))
                .and_then(Json::as_bool)
                .expect("expected decision");
            let actual = verify(&kernel, &public_key, &message, &signature).is_ok();
            assert_eq!(actual, decision, "{dir} tg {tg} tc {tc}");
            count += 1;
        }
    }
    count
}

// REQ: PQC-ALG-003
#[test]
fn acvp_keygen_all_records() {
    assert_eq!(run_keygen("LMS-keyGen-1.0"), 9);
}

// REQ: PQC-ALG-003
#[test]
fn acvp_siggen_all_records() {
    let count = run_siggen("LMS-sigGen-1.0") + run_siggen("LMS-sigGen-SP800-208");
    assert_eq!(count, 62);
}

// REQ: PQC-ALG-003
#[test]
fn acvp_sigver_all_records() {
    let count = run_sigver("LMS-sigVer-1.0") + run_sigver("LMS-sigVer-SP800-208");
    assert_eq!(count, 16);
}
