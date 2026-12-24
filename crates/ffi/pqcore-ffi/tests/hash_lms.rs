//! SHA3-256 and LMS/HSS C ABI coverage.
//!
//! The LMS signer used here is the non-approved development feature of
//! `pqcore-lms`; it exists only to produce a signature that the exported
//! verification entry point can check.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use pqcore_ffi::ffi::{
    pqcore_module_create, pqcore_module_declare_entropy_source, pqcore_module_destroy,
    pqcore_module_finalize, pqcore_module_instantiate_drbg, pqcore_module_integrity_check,
    pqcore_module_self_test, pqcore_module_sha3_256,
};
use pqcore_ffi::lms::{pqcore_hss_public_key_levels, pqcore_hss_verify, pqcore_lms_verify};
use pqcore_ffi::types::{
    PQCORE_ENTROPY_CLASS_OS_CSPRNG, PqcoreConstBuffer, PqcoreModule, PqcoreServiceOutput,
};
use pqcore_lms::hss::{self, HssSpec, MAX_LEVELS};
use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::lms;
use pqcore_lms::params::{LmOtsParams, LmsHash, LmsSpec};
use pqcore_types::traits::Rbg;

const EMPTY_SHA256: [u8; 32] = [
    0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F, 0xB9, 0x24,
    0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B, 0x78, 0x52, 0xB8, 0x55,
];

struct CountingRbg(u8);

impl Rbg for CountingRbg {
    fn fill(&mut self, out: &mut [u8]) -> pqcore_types::Result<()> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

fn initialized() -> PqcoreModule {
    let mut handle = 0;
    // SAFETY: `handle` is a live stack value valid for one write.
    assert!(unsafe { pqcore_module_create(&mut handle) }.is_ok());
    let empty = 0_u8;
    // SAFETY: the zero-length image is valid and the digest is 32 bytes.
    let integrity =
        unsafe { pqcore_module_integrity_check(handle, &empty, 0, EMPTY_SHA256.as_ptr()) };
    assert!(integrity.is_ok());
    assert!(pqcore_module_self_test(handle).is_ok());
    let mut seed = [0_u8; 48];
    for (index, slot) in seed.iter_mut().enumerate() {
        *slot = u8::try_from(index).unwrap_or_default();
    }
    // SAFETY: `seed` is live for 48 bytes.
    assert!(unsafe { pqcore_module_instantiate_drbg(handle, seed.as_ptr(), 48) }.is_ok());
    assert!(
        pqcore_module_declare_entropy_source(handle, PQCORE_ENTROPY_CLASS_OS_CSPRNG, 256).is_ok()
    );
    assert!(pqcore_module_finalize(handle).is_ok());
    handle
}

fn const_buffer(bytes: &[u8]) -> PqcoreConstBuffer {
    PqcoreConstBuffer {
        data: bytes.as_ptr(),
        len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        reserved: 0,
    }
}

fn service() -> PqcoreServiceOutput {
    PqcoreServiceOutput {
        indicator: 9,
        reserved: [9; 3],
        written: 0,
    }
}

fn decode_hex(text: &str) -> [u8; 32] {
    let nibble = |byte: u8| -> u8 {
        match byte {
            b'0'..=b'9' => byte.wrapping_sub(b'0'),
            b'a'..=b'f' => byte.wrapping_sub(b'a').wrapping_add(10),
            _ => 0,
        }
    };
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        if let [high, low] = pair {
            *slot = nibble(*high).wrapping_shl(4) | nibble(*low);
        }
    }
    out
}

// REQ: PQC-PORT-007
#[test]
fn sha3_256_matches_known_answers() {
    let handle = initialized();
    let mut output = service();
    let mut digest = [0_u8; 32];
    // SAFETY: "abc" is live for 3 bytes and digest is 32 bytes.
    let error = unsafe {
        pqcore_module_sha3_256(handle, b"abc".as_ptr(), 3, digest.as_mut_ptr(), &mut output)
    };
    assert!(error.is_ok());
    assert_eq!(
        digest,
        decode_hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    );
    // The registry marks SHA-256 approved, so the indicator is 0 (Approved).
    assert_eq!(output.indicator, 0);

    let mut empty_digest = [0_u8; 32];
    let empty_input = 0_u8;
    // SAFETY: a zero-length input may pass any pointer; digest is 32 bytes.
    let error = unsafe {
        pqcore_module_sha3_256(
            handle,
            &empty_input,
            0,
            empty_digest.as_mut_ptr(),
            &mut output,
        )
    };
    assert!(error.is_ok());
    assert_eq!(
        empty_digest,
        decode_hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    );
    assert!(pqcore_module_destroy(handle).is_ok());
}

// REQ: PQC-ALG-004
#[test]
#[allow(clippy::too_many_lines)]
fn lms_and_hss_verification_roundtrip() {
    let handle = initialized();
    let kernel = PortableLmsKernel::new();
    let spec = LmsSpec {
        ots: LmOtsParams::new(LmsHash::Sha256, 1),
        ots_typecode: 0x01,
        lms_typecode: 0x05,
        height: 5,
    };
    let id = [0x11_u8; 16];
    let seed = [0x22_u8; 32];
    let message = b"pqfirmware lms image prefix";
    let mut output = service();

    // Plain LMS.
    let mut public = [0_u8; 56];
    lms::encode_public_key(&kernel, spec, &id, &seed, &mut public).expect("lms public key");
    let mut signature = vec![0_u8; lms::tree_params(spec).signature_bytes()];
    lms::sign(
        &kernel,
        spec,
        &id,
        &seed,
        0,
        &[0_u8; 32],
        message,
        &mut signature,
    )
    .expect("lms sign");
    // SAFETY: every buffer is live for its length and the service output is valid.
    let error = unsafe {
        pqcore_lms_verify(
            handle,
            const_buffer(&public),
            const_buffer(message),
            const_buffer(&signature),
            &mut output,
        )
    };
    assert!(error.is_ok());
    // SAFETY: as above, with a tampered message.
    let error = unsafe {
        pqcore_lms_verify(
            handle,
            const_buffer(&public),
            const_buffer(b"pqfirmware lms image prefiX"),
            const_buffer(&signature),
            &mut output,
        )
    };
    assert!(!error.is_ok(), "tampered LMS message must be rejected");

    // HSS with one level.
    let hss_spec = HssSpec::new(&[spec; MAX_LEVELS][..1]).expect("hss spec");
    let mut ids = [[0_u8; 16]; MAX_LEVELS];
    let mut seeds = [[0_u8; 32]; MAX_LEVELS];
    for index in 0..1 {
        ids[index] = id;
        seeds[index] = seed;
    }
    let seed_refs: [&[u8]; MAX_LEVELS] = [
        &seeds[0], &seeds[1], &seeds[2], &seeds[3], &seeds[4], &seeds[5], &seeds[6], &seeds[7],
    ];
    let public_len = hss_spec.public_key_bytes().expect("hss pk length");
    let mut hss_public = vec![0_u8; public_len];
    hss::public_key(&kernel, &hss_spec, &ids[0], &seeds[0], &mut hss_public).expect("hss pk");

    let mut levels = 0_u32;
    // SAFETY: the public key is live for its length and `levels` is one u32.
    let error = unsafe {
        pqcore_hss_public_key_levels(
            hss_public.as_ptr(),
            u32::try_from(hss_public.len()).unwrap_or(u32::MAX),
            &mut levels,
        )
    };
    assert!(error.is_ok());
    assert_eq!(levels, 1);

    let index = [0_u32; MAX_LEVELS];
    let mut hss_signature = vec![0_u8; hss::signature_bytes(&hss_spec).expect("sig length")];
    let written = hss::sign(
        &kernel,
        &hss_spec,
        &ids,
        &seed_refs,
        &index,
        &mut CountingRbg(0),
        message,
        &mut hss_signature,
    )
    .expect("hss sign");
    assert_eq!(written, hss_signature.len());
    // SAFETY: every buffer is live for its length and the service output is valid.
    let error = unsafe {
        pqcore_hss_verify(
            handle,
            const_buffer(&hss_public),
            const_buffer(message),
            const_buffer(&hss_signature),
            &mut output,
        )
    };
    assert!(error.is_ok());
    // SAFETY: as above, with a tampered signature.
    hss_signature[0] ^= 0xFF;
    // SAFETY: every buffer is live for its length and the service output is valid.
    let error = unsafe {
        pqcore_hss_verify(
            handle,
            const_buffer(&hss_public),
            const_buffer(message),
            const_buffer(&hss_signature),
            &mut output,
        )
    };
    assert!(!error.is_ok(), "tampered HSS signature must be rejected");
    assert!(pqcore_module_destroy(handle).is_ok());
}
