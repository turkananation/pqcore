#![no_main]

// REQ: PQC-ALG-001

use libfuzzer_sys::fuzz_target;
use pqcore_hqc::{Hqc128, Hqc128EncapsulationKey};

const MAX_INPUT: usize = 1 << 20;
const PK_BYTES: usize = 2241;

fn array32(input: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (slot, byte) in out.iter_mut().zip(input.iter()) {
        *slot = *byte;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let seed = array32(data);
    let message = array32(data.get(32..).unwrap_or_default());
    let mut message16 = [0_u8; 16];
    for (slot, byte) in message16.iter_mut().zip(message.iter()) {
        *slot = *byte;
    }
    let salt = array32(data.get(64..).unwrap_or_default());
    let mut salt16 = [0_u8; 16];
    for (slot, byte) in salt16.iter_mut().zip(salt.iter()) {
        *slot = *byte;
    }
    if let Ok((ek, dk)) = Hqc128::keygen_derand(&seed) {
        if let Ok((ct, first)) = Hqc128::encaps_derand(&ek, &message16, &salt16) {
            let _ = Hqc128::validate_ciphertext(ct.as_bytes());
            if let Ok(second) = Hqc128::decaps(&dk, &ct) {
                assert!(
                    first.ct_eq(&second),
                    "encaps/decaps shared secrets must match"
                );
            }
        }
    }
    // Arbitrary encapsulation keys exercise the parser, including wrong lengths.
    if let Some(bytes) = data.get(..PK_BYTES) {
        let _ = Hqc128::validate_encapsulation_key(bytes);
        if let Ok(ek) = Hqc128EncapsulationKey::from_bytes(bytes) {
            let _ = Hqc128::encaps_derand(&ek, &message16, &salt16);
        }
    }
});
