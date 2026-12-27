//! HQC C ABI tests: per-set roundtrip and official KAT decapsulation.
//!
//! The HQC v5.1 KEM produces a 32-byte shared secret for every parameter set
//! (HQC-1/3/5), matching the official `PQCkemKAT_32.rsp` `ss` fields and the
//! `pqcore-hqc` `Kem::SHARED_SECRET_BYTES` constant.

#![allow(
    clippy::as_conversions,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::fs;
use std::path::Path;

use pqcore_ffi::error::{PQCORE_INVALID_LENGTH, PqcoreError};
use pqcore_ffi::ffi::{
    pqcore_module_create, pqcore_module_declare_entropy_source, pqcore_module_destroy,
    pqcore_module_finalize, pqcore_module_instantiate_drbg, pqcore_module_integrity_check,
    pqcore_module_self_test,
};
use pqcore_ffi::hqc::{
    pqcore_hqc128_decaps, pqcore_hqc128_encaps, pqcore_hqc128_keygen, pqcore_hqc192_decaps,
    pqcore_hqc192_encaps, pqcore_hqc192_keygen, pqcore_hqc256_decaps, pqcore_hqc256_encaps,
    pqcore_hqc256_keygen,
};
use pqcore_ffi::types::{
    PQCORE_ENTROPY_CLASS_OS_CSPRNG, PqcoreBuffer, PqcoreConstBuffer, PqcoreModule,
    PqcoreServiceOutput,
};

const IMAGE: &[u8] = b"pqcore-ffi-image";

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte.wrapping_sub(b'0'),
        b'a'..=b'f' => byte.wrapping_sub(b'a').wrapping_add(10),
        b'A'..=b'F' => byte.wrapping_sub(b'A').wrapping_add(10),
        _ => 0,
    }
}

fn expected_digest() -> [u8; 32] {
    let text = "b83070ee715ffe92126d632a94902a87d77d9cb4b6a160f17e183866717ee72e";
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        if let [high, low] = pair {
            *slot = nibble(*high).wrapping_shl(4) | nibble(*low);
        }
    }
    out
}

fn service() -> PqcoreServiceOutput {
    PqcoreServiceOutput {
        indicator: 9,
        reserved: [9; 3],
        written: 0,
    }
}

fn const_buffer(bytes: &[u8]) -> PqcoreConstBuffer {
    PqcoreConstBuffer {
        data: bytes.as_ptr(),
        len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        reserved: 0,
    }
}

fn output_buffer(bytes: &mut [u8]) -> PqcoreBuffer {
    PqcoreBuffer {
        data: bytes.as_mut_ptr(),
        len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        reserved: 0,
    }
}

fn initialized() -> PqcoreModule {
    let mut handle = 0;
    // SAFETY: `handle` is a live stack value valid for one write.
    assert!(unsafe { pqcore_module_create(&mut handle) }.is_ok());
    let expected = expected_digest();
    // SAFETY: the image is live for its length and `expected` is 32 bytes.
    assert!(
        // SAFETY: FFI call with live handle/buffers/pointers for this test case.
        unsafe {
            pqcore_module_integrity_check(
                handle,
                IMAGE.as_ptr(),
                u32::try_from(IMAGE.len()).unwrap_or_default(),
                expected.as_ptr(),
            )
        }
        .is_ok()
    );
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

fn hex_bytes(text: &str) -> Vec<u8> {
    let bytes = text.trim().as_bytes();
    assert!(bytes.len().is_multiple_of(2), "odd hex length");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let a = pair.first().copied().unwrap_or(0);
        let b = pair.get(1).copied().unwrap_or(0);
        out.push(nibble(a).wrapping_shl(4) | nibble(b));
    }
    out
}

fn first_kat(label: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/hqc")
        .join(label)
        .join("PQCkemKAT_32.rsp");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read HQC KAT {}: {e}", path.display()));
    let mut sk = None;
    let mut ct = None;
    let mut ss = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            if line.trim().is_empty() && sk.is_some() {
                break;
            }
            continue;
        };
        match key.trim() {
            "sk" if sk.is_none() => sk = Some(hex_bytes(value)),
            "ct" if ct.is_none() => ct = Some(hex_bytes(value)),
            "ss" if ss.is_none() => ss = Some(hex_bytes(value)),
            _ => {}
        }
    }
    (
        sk.unwrap_or_else(|| panic!("sk missing in {}", path.display())),
        ct.unwrap_or_else(|| panic!("ct missing in {}", path.display())),
        ss.unwrap_or_else(|| panic!("ss missing in {}", path.display())),
    )
}

macro_rules! check_roundtrip {
    ($handle:expr, $keygen:path, $encaps:path, $decaps:path, $ek_len:expr, $ct_len:expr) => {{
        let mut ek = vec![0_u8; $ek_len];
        let mut dk = [0_u8; 32];
        let mut ct = vec![0_u8; $ct_len];
        let mut ss1 = [0_u8; 32];
        let mut ss2 = [0_u8; 32];
        let mut svc = service();
        // SAFETY: FFI call with live handle/buffers/pointers for this test case.
        let error = unsafe {
            $keygen(
                $handle,
                output_buffer(&mut ek),
                output_buffer(&mut dk),
                &mut svc,
            )
        };
        assert!(error.is_ok(), "keygen failed: {error:?}");
        assert_eq!(svc.written, u32::try_from($ek_len + 32).unwrap_or(u32::MAX));
        assert_eq!(svc.indicator, 1, "HQC is experimental/non-approved");

        let mut svc = service();
        // SAFETY: FFI call with live handle/buffers/pointers for this test case.
        let error = unsafe {
            $encaps(
                $handle,
                const_buffer(&ek),
                output_buffer(&mut ct),
                output_buffer(&mut ss1),
                &mut svc,
            )
        };
        assert!(error.is_ok(), "encaps failed: {error:?}");
        assert_eq!(svc.written, u32::try_from($ct_len + 32).unwrap_or(u32::MAX));

        let mut svc = service();
        // SAFETY: FFI call with live handle/buffers/pointers for this test case.
        let error = unsafe {
            $decaps(
                $handle,
                const_buffer(&dk),
                const_buffer(&ct),
                output_buffer(&mut ss2),
                &mut svc,
            )
        };
        assert!(error.is_ok(), "decaps failed: {error:?}");
        assert_eq!(svc.written, 32);
        assert_eq!(ss1, ss2, "shared secret mismatch");

        ct[$ct_len - 1] ^= 0xFF;
        let mut rejected = [0_u8; 32];
        let mut svc = service();
        // SAFETY: FFI call with live handle/buffers/pointers for this test case.
        let error = unsafe {
            $decaps(
                $handle,
                const_buffer(&dk),
                const_buffer(&ct),
                output_buffer(&mut rejected),
                &mut svc,
            )
        };
        assert!(error.is_ok(), "tampered decaps failed: {error:?}");
        assert_ne!(rejected, ss1, "tampered ciphertext kept shared secret");

        // A short shared-secret buffer is rejected, never a panic.
        let mut short = [0_u8; 16];
        let mut svc = service();
        // SAFETY: FFI call with live handle/buffers/pointers for this test case.
        let error = unsafe {
            $encaps(
                $handle,
                const_buffer(&ek),
                output_buffer(&mut ct),
                output_buffer(&mut short),
                &mut svc,
            )
        };
        assert_eq!(error.code, PQCORE_INVALID_LENGTH);
    }};
}

macro_rules! check_kat {
    ($handle:expr, $label:expr, $decaps:path) => {{
        let (sk, ct, expected) = first_kat($label);
        assert_eq!(sk.len(), 32);
        assert_eq!(expected.len(), 32, "KAT shared secret is 32 bytes");
        let mut ss = [0_u8; 32];
        let mut svc = service();
        // SAFETY: FFI call with live handle/buffers/pointers for this test case.
        let error = unsafe {
            $decaps(
                $handle,
                const_buffer(&sk),
                const_buffer(&ct),
                output_buffer(&mut ss),
                &mut svc,
            )
        };
        assert!(error.is_ok(), "{} KAT decaps failed: {error:?}", $label);
        assert_eq!(svc.written, 32);
        assert_eq!(
            ss.as_slice(),
            expected.as_slice(),
            "{} KAT mismatch",
            $label
        );
    }};
}

#[test]
fn hqc_roundtrip_all_sets() {
    let handle = initialized();
    check_roundtrip!(
        handle,
        pqcore_hqc128_keygen,
        pqcore_hqc128_encaps,
        pqcore_hqc128_decaps,
        2241,
        4433
    );
    check_roundtrip!(
        handle,
        pqcore_hqc192_keygen,
        pqcore_hqc192_encaps,
        pqcore_hqc192_decaps,
        4514,
        8978
    );
    check_roundtrip!(
        handle,
        pqcore_hqc256_keygen,
        pqcore_hqc256_encaps,
        pqcore_hqc256_decaps,
        7237,
        14421
    );
    assert!(pqcore_module_destroy(handle).is_ok());
}

#[test]
fn hqc_decaps_matches_official_kat() {
    let handle = initialized();
    check_kat!(handle, "hqc-1", pqcore_hqc128_decaps);
    check_kat!(handle, "hqc-3", pqcore_hqc192_decaps);
    check_kat!(handle, "hqc-5", pqcore_hqc256_decaps);
    assert!(pqcore_module_destroy(handle).is_ok());
}

#[test]
fn hqc_service_null_pointer_is_invalid_argument() {
    let handle = initialized();
    let mut ek = [0_u8; 2241];
    let mut dk = [0_u8; 32];
    // SAFETY: FFI call with live handle/buffers/pointers for this test case.
    let error: PqcoreError = unsafe {
        pqcore_hqc128_keygen(
            handle,
            output_buffer(&mut ek),
            output_buffer(&mut dk),
            core::ptr::null_mut(),
        )
    };
    assert_eq!(error.code, -1);
    assert_eq!(error.detail, 0x1001);
    assert!(pqcore_module_destroy(handle).is_ok());
}
