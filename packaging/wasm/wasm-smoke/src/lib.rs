//! Executable wasm smoke sequence for the C ABI and the host entropy adapter.
//!
//! This is packaging glue, not part of the PQCore workspace. It is built as a
//! cdylib for `wasm32-unknown-unknown` and `wasm32-wasip1` and driven by
//! `packaging/wasm/test-wasm.mjs` under Node. The host supplies WebCrypto
//! bytes through the `env.pqcore_host_fill` import.

use pqcore_ffi::error::{PQCORE_INVALID_ARGUMENT, PQCORE_OK};
use pqcore_ffi::ffi::{
    pqcore_abi_version, pqcore_module_create, pqcore_module_destroy, pqcore_module_finalize,
    pqcore_module_instantiate_drbg, pqcore_module_integrity_check, pqcore_module_random_bytes,
    pqcore_module_self_test, pqcore_module_sha256, pqcore_module_state, pqcore_module_zeroize,
};
use pqcore_ffi::types::{
    PQCORE_ABI_VERSION, PQCORE_STATE_UNINITIALIZED, PqcoreModule, PqcoreServiceOutput,
};
use pqcore_hash::Sha256;
use pqcore_platform_wasm::HostEntropy;
use pqcore_types::Entropy;

// WebCrypto-backed host fill supplied by the JavaScript harness.
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn pqcore_host_fill(pointer: *mut u8, length: usize) -> i32;
}

fn host_fill(out: &mut [u8]) -> pqcore_types::Result<()> {
    // SAFETY: `out` is a live slice and the host writes exactly its range in
    // linear memory.
    let status = unsafe { pqcore_host_fill(out.as_mut_ptr(), out.len()) };
    if status == 0 {
        Ok(())
    } else {
        Err(pqcore_types::Error::entropy_failure(0x0F01))
    }
}

fn image_digest(image: &[u8]) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(image).ok()?;
    hasher.digest().ok()
}

/// Runs the smoke sequence. Returns 0 on success, otherwise the failed step.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_wasm_smoke() -> u32 {
    if pqcore_abi_version() != PQCORE_ABI_VERSION {
        return 1;
    }

    let mut handle: PqcoreModule = 0;
    // SAFETY: `handle` is a live stack value valid for one write.
    let error = unsafe { pqcore_module_create(&mut handle) };
    if error.code != PQCORE_OK || handle == 0 {
        return 2;
    }

    let mut state = 0xFF;
    // SAFETY: `state` is a live stack value valid for one write.
    let error = unsafe { pqcore_module_state(handle, &mut state) };
    if error.code != PQCORE_OK || state != PQCORE_STATE_UNINITIALIZED {
        return 3;
    }

    let image = b"pqcore-wasm-image";
    let Some(expected) = image_digest(image) else {
        return 4;
    };
    let Ok(length) = u32::try_from(image.len()) else {
        return 4;
    };
    // SAFETY: the image is live for `length` reads and `expected` is 32 bytes.
    let error =
        unsafe { pqcore_module_integrity_check(handle, image.as_ptr(), length, expected.as_ptr()) };
    if error.code != PQCORE_OK {
        return 4;
    }
    if pqcore_module_self_test(handle).code != PQCORE_OK {
        return 5;
    }

    // The host entropy adapter must fill the DRBG seed material.
    let mut seed = [0_u8; 48];
    let mut host = HostEntropy::new(host_fill);
    if host.fill(&mut seed).is_err() {
        return 6;
    }
    // SAFETY: `seed` is live for 48 bytes.
    let error = unsafe { pqcore_module_instantiate_drbg(handle, seed.as_ptr(), 48) };
    if error.code != PQCORE_OK {
        return 7;
    }
    if pqcore_module_finalize(handle).code != PQCORE_OK {
        return 8;
    }

    let mut digest = [0_u8; 32];
    let mut service = PqcoreServiceOutput {
        indicator: 0xFF,
        reserved: [0xFF; 3],
        written: 0,
    };
    // SAFETY: all pointers reference live stack values.
    let error = unsafe {
        pqcore_module_sha256(
            handle,
            b"abc".as_ptr(),
            3,
            digest.as_mut_ptr(),
            &mut service,
        )
    };
    if error.code != PQCORE_OK || service.written != 32 {
        return 9;
    }
    const ABC_DIGEST: [u8; 32] = [
        0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22,
        0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00,
        0x15, 0xAD,
    ];
    if digest != ABC_DIGEST {
        return 10;
    }

    let mut random = [0_u8; 32];
    let mut random_service = PqcoreServiceOutput {
        indicator: 0xFF,
        reserved: [0xFF; 3],
        written: 0,
    };
    // SAFETY: all pointers reference live stack values.
    let error =
        unsafe { pqcore_module_random_bytes(handle, random.as_mut_ptr(), 32, &mut random_service) };
    if error.code != PQCORE_OK || random_service.written != 32 {
        return 11;
    }

    if pqcore_module_zeroize(handle).code != PQCORE_OK {
        return 12;
    }
    if pqcore_module_destroy(handle).code != PQCORE_OK {
        return 13;
    }
    if pqcore_module_destroy(handle).code != PQCORE_INVALID_ARGUMENT {
        return 14;
    }
    // SAFETY: null is explicitly part of the tested contract.
    if unsafe { pqcore_module_create(core::ptr::null_mut()) }.code != PQCORE_INVALID_ARGUMENT {
        return 15;
    }
    0
}
