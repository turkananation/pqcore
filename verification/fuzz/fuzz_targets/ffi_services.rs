#![no_main]

//! ABI-layer fuzz target for the ML-KEM/ML-DSA exports.
//!
//! The algorithm crates have their own content fuzzers. This target exercises
//! the C ABI boundary instead: arbitrary handles, arbitrary key/ciphertext
//! contents, and arbitrary reserved fields on descriptors whose data pointers
//! and lengths are real. It must never panic, dereference an unchecked
//! pointer, or read past a buffer.

use libfuzzer_sys::fuzz_target;
use pqcore_ffi::ffi::{pqcore_module_create, pqcore_module_destroy};
use pqcore_ffi::mldsa::{
    pqcore_mldsa44_keygen, pqcore_mldsa44_sign, pqcore_mldsa44_verify,
};
use pqcore_ffi::mlkem::{
    pqcore_mlkem512_decaps, pqcore_mlkem512_encaps, pqcore_mlkem512_keygen,
};
use pqcore_ffi::types::{
    PqcoreBuffer, PqcoreConstBuffer, PqcoreModule, PqcoreServiceOutput,
};

fn handle(data: &[u8]) -> u64 {
    let mut bytes = [0_u8; 8];
    for (slot, byte) in bytes.iter_mut().zip(data.iter()) {
        *slot = *byte;
    }
    u64::from_le_bytes(bytes)
}

fn reserved(data: &[u8]) -> u32 {
    match data.first() {
        Some(byte) if *byte & 1 == 1 => 1,
        _ => 0,
    }
}

fn fill(buffer: &mut [u8], data: &[u8]) {
    for (slot, byte) in buffer.iter_mut().zip(data.iter()) {
        *slot = *byte;
    }
}

fn out_buffer(bytes: &mut [u8], reserved: u32) -> PqcoreBuffer {
    PqcoreBuffer {
        data: bytes.as_mut_ptr(),
        len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        reserved,
    }
}

fn in_buffer(bytes: &[u8], reserved: u32) -> PqcoreConstBuffer {
    PqcoreConstBuffer {
        data: bytes.as_ptr(),
        len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        reserved,
    }
}

fuzz_target!(|data: &[u8]| {
    let arbitrary = handle(data);
    let reserved = reserved(data);

    let mut created: PqcoreModule = 0;
    // SAFETY: `created` is a live stack value valid for one write.
    let created_ok = unsafe { pqcore_module_create(&mut created) }.is_ok();

    let mut service = PqcoreServiceOutput {
        indicator: 0,
        reserved: [0; 3],
        written: 0,
    };

    let mut ek = [0_u8; 800];
    let mut dk = [0_u8; 1632];
    let mut ct = [0_u8; 768];
    let mut shared = [0_u8; 32];
    let mut pk = [0_u8; 1312];
    let mut sk = [0_u8; 2560];
    let mut signature = [0_u8; 2420];
    fill(&mut ek, data);
    fill(&mut dk, data);
    fill(&mut ct, data);
    fill(&mut pk, data);
    fill(&mut sk, data);
    fill(&mut signature, data);

    // SAFETY: every descriptor pairs a live stack buffer with its own length;
    // handles are arbitrary and must be rejected by generation checks. Only
    // the reserved field and buffer contents are fuzzed, never pointer
    // validity or a claimed length larger than the real allocation.
    unsafe {
        let _ = pqcore_mlkem512_keygen(
            arbitrary,
            out_buffer(&mut ek, reserved),
            out_buffer(&mut dk, reserved),
            &mut service,
        );
        let _ = pqcore_mlkem512_encaps(
            arbitrary,
            in_buffer(&ek, reserved),
            out_buffer(&mut ct, reserved),
            out_buffer(&mut shared, reserved),
            &mut service,
        );
        let _ = pqcore_mlkem512_decaps(
            arbitrary,
            in_buffer(&dk, reserved),
            in_buffer(&ct, reserved),
            out_buffer(&mut shared, reserved),
            &mut service,
        );
        let _ = pqcore_mldsa44_keygen(
            arbitrary,
            out_buffer(&mut pk, reserved),
            out_buffer(&mut sk, reserved),
            &mut service,
        );
        let _ = pqcore_mldsa44_sign(
            arbitrary,
            in_buffer(&sk, reserved),
            in_buffer(data, reserved),
            in_buffer(data, reserved),
            out_buffer(&mut signature, reserved),
            &mut service,
        );
        let _ = pqcore_mldsa44_verify(
            arbitrary,
            in_buffer(&pk, reserved),
            in_buffer(data, reserved),
            in_buffer(data, reserved),
            in_buffer(&signature, reserved),
            &mut service,
        );

        if created_ok {
            let _ = pqcore_mlkem512_keygen(
                created,
                out_buffer(&mut ek, reserved),
                out_buffer(&mut dk, reserved),
                &mut service,
            );
            let _ = pqcore_mldsa44_verify(
                created,
                in_buffer(&pk, reserved),
                in_buffer(data, reserved),
                in_buffer(data, reserved),
                in_buffer(&signature, reserved),
                &mut service,
            );
            let _ = pqcore_module_destroy(created);
        }
    }
});
