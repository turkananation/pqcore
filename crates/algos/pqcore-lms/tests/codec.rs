//! Strict-codec negatives for LMS/HSS.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects
)]

use pqcore_lms::codec::{hss_public_key, hss_signature, lms_public_key, lms_signature};
use pqcore_lms::hss::{self, HssSpec, MAX_LEVELS};
use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::params::{LmOtsParams, LmsHash, LmsSpec};
use pqcore_types::Result;
use pqcore_types::traits::Rbg;

struct CountingRbg(u8);

impl Rbg for CountingRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

fn level() -> LmsSpec {
    LmsSpec {
        ots: LmOtsParams::new(LmsHash::Sha256, 1),
        ots_typecode: 0x01,
        lms_typecode: 0x05,
        height: 5,
    }
}

fn fixture() -> (Vec<u8>, Vec<u8>) {
    let kernel = PortableLmsKernel::new();
    let level = level();
    let list = [level; MAX_LEVELS];
    let hss = HssSpec::new(list.get(..2).unwrap_or(&[level])).expect("spec");
    let mut ids = [[0_u8; 16]; MAX_LEVELS];
    ids[0] = [1; 16];
    ids[1] = [2; 16];
    let seeds = [[3_u8; 32]; MAX_LEVELS];
    let seed_refs: [&[u8]; MAX_LEVELS] = [
        &seeds[0], &seeds[1], &seeds[2], &seeds[3], &seeds[4], &seeds[5], &seeds[6], &seeds[7],
    ];
    let mut public = vec![0_u8; hss.public_key_bytes().expect("pk")];
    hss::public_key(&kernel, &hss, &ids[0], &seeds[0], &mut public).expect("public");
    let mut signature = vec![0_u8; hss::signature_bytes(&hss).expect("sig")];
    hss::sign(
        &kernel,
        &hss,
        &ids,
        &seed_refs,
        &[1, 2, 0, 0, 0, 0, 0, 0],
        &mut CountingRbg(0),
        b"codec",
        &mut signature,
    )
    .expect("sign");
    (public, signature)
}

// REQ: PQC-ALG-004
#[test]
fn hss_public_key_rejects_bad_level_counts() {
    let (public, _) = fixture();
    let mut zero = public.clone();
    zero[..4].copy_from_slice(&0_u32.to_be_bytes());
    assert!(hss_public_key(&zero).is_err());
    let mut nine = public.clone();
    nine[..4].copy_from_slice(&9_u32.to_be_bytes());
    assert!(hss_public_key(&nine).is_err());
    let mut truncated = public;
    truncated.pop();
    assert!(hss_public_key(&truncated).is_err());
}

// REQ: PQC-ALG-004
#[test]
fn hss_signature_rejects_level_mismatch_and_trailing_bytes() {
    let (public, signature) = fixture();
    let key = hss_public_key(&public).expect("pk");
    assert!(hss_signature(&key, &signature).is_ok());
    let mut wrong = signature.clone();
    wrong[..4].copy_from_slice(&0_u32.to_be_bytes());
    assert!(hss_signature(&key, &wrong).is_err());
    let mut trailing = signature.clone();
    trailing.push(0);
    assert!(hss_signature(&key, &trailing).is_err());
    let mut truncated = signature;
    truncated.pop();
    assert!(hss_signature(&key, &truncated).is_err());
}

// REQ: PQC-ALG-004
#[test]
fn lms_codec_rejects_typecode_mismatch_and_bad_index() {
    let kernel = PortableLmsKernel::new();
    let level = level();
    let id = [1_u8; 16];
    let seed = [2_u8; 32];
    let mut public = [0_u8; 56];
    pqcore_lms::lms::encode_public_key(&kernel, level, &id, &seed, &mut public).expect("pk");
    let parsed = lms_public_key(&public).expect("parse");
    assert_eq!(parsed.spec, level);
    let mut mismatched = public;
    mismatched[7] = 0x05;
    assert!(lms_public_key(&mismatched).is_err());

    let mut signature = [0_u8; 8684];
    pqcore_lms::lms::sign(
        &kernel,
        level,
        &id,
        &seed,
        7,
        &[9_u8; 32],
        b"codec",
        &mut signature,
    )
    .expect("sign");
    assert!(lms_signature(&signature, level).is_ok());
    let mut bad_index = signature;
    bad_index[..4].copy_from_slice(&32_u32.to_be_bytes());
    assert!(lms_signature(&bad_index, level).is_err());
    let mut bad_type = signature;
    let ots_len = level.ots.signature_bytes();
    bad_type[4 + ots_len..8 + ots_len].copy_from_slice(&0x06_u32.to_be_bytes());
    assert!(lms_signature(&bad_type, level).is_err());
}
