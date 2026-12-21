//! HSS multi-level round trips across every hash family.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects
)]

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

/// A real (typecode-consistent) LMS set: height 5, `w = 1`.
///
/// The typecodes are the IANA values, so verification resolves the same
/// parameters the signer used.
fn spec(hash: LmsHash, ots_typecode: u32) -> LmsSpec {
    LmsSpec {
        ots: LmOtsParams::new(hash, 1),
        ots_typecode,
        lms_typecode: match hash {
            LmsHash::Sha256 => 0x05,
            LmsHash::Sha256_192 => 0x0A,
            LmsHash::Shake256 => 0x0F,
            LmsHash::Shake256_192 => 0x14,
        },
        height: 5,
    }
}

fn ots_typecode(hash: LmsHash) -> u32 {
    match hash {
        LmsHash::Sha256 => 0x01,
        LmsHash::Sha256_192 => 0x05,
        LmsHash::Shake256 => 0x09,
        LmsHash::Shake256_192 => 0x0D,
    }
}

fn roundtrip(hash: LmsHash, levels: usize) {
    let kernel = PortableLmsKernel::new();
    let level = spec(hash, ots_typecode(hash));
    let list = [level; MAX_LEVELS];
    let hss = HssSpec::new(list.get(..levels).unwrap_or(&[level])).expect("spec");
    let mut ids = [[0_u8; 16]; MAX_LEVELS];
    let mut seeds = [[0_u8; 32]; MAX_LEVELS];
    for index in 0..levels {
        if let Some(id) = ids.get_mut(index) {
            id[0] = u8::try_from(index).unwrap_or(0).wrapping_add(1);
        }
        if let Some(seed) = seeds.get_mut(index) {
            seed[0] = u8::try_from(index).unwrap_or(0).wrapping_add(0x40);
        }
    }
    let seed_refs: [&[u8]; MAX_LEVELS] = [
        &seeds[0], &seeds[1], &seeds[2], &seeds[3], &seeds[4], &seeds[5], &seeds[6], &seeds[7],
    ];
    let public_len = hss.public_key_bytes().expect("pk length");
    let mut public = vec![0_u8; public_len];
    hss::public_key(&kernel, &hss, &ids[0], &seeds[0], &mut public).expect("public key");

    for round in 0..2_u32 {
        let mut index = [0_u32; MAX_LEVELS];
        for (level, slot) in index.iter_mut().enumerate().take(levels) {
            *slot = round.wrapping_add(u32::try_from(level).unwrap_or(0)) % 32;
        }
        let mut signature = vec![0_u8; hss::signature_bytes(&hss).expect("sig length")];
        let written = hss::sign(
            &kernel,
            &hss,
            &ids,
            &seed_refs,
            &index,
            &mut CountingRbg(0),
            b"hss roundtrip",
            &mut signature,
        )
        .expect("sign");
        assert_eq!(written, signature.len());
        hss::verify(&kernel, &public, b"hss roundtrip", &signature)
            .unwrap_or_else(|error| panic!("{hash:?} L={levels}: {error}"));
        assert!(
            hss::verify(&kernel, &public, b"hss roundtrip!", &signature).is_err(),
            "message binding"
        );
    }
}

// REQ: PQC-ALG-004
#[test]
fn hss_roundtrip_every_hash_and_level_count() {
    for hash in LmsHash::ALL {
        for levels in [1_usize, 2, 3, 8] {
            roundtrip(hash, levels);
        }
    }
}
