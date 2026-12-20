#![no_main]

// REQ: PQC-ALG-001

use libfuzzer_sys::fuzz_target;
use pqcore_hqc::{Hqc128, Hqc128Ciphertext};

const MAX_INPUT: usize = 1 << 20;
const CT_BYTES: usize = 4433;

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
    // Malformed ciphertext parsing: any length is either rejected or accepted.
    let _ = Hqc128::validate_ciphertext(data);
    let _ = Hqc128Ciphertext::from_bytes(data);
    let seed = array32(data);
    if let Ok((_ek, dk)) = Hqc128::keygen_derand(&seed) {
        let ciphertext_bytes = data.get(32..).unwrap_or_default();
        if let Ok(ciphertext) = Hqc128Ciphertext::from_bytes(ciphertext_bytes) {
            if let Ok(first) = Hqc128::decaps(&dk, &ciphertext) {
                if let Ok(second) = Hqc128::decaps(&dk, &ciphertext) {
                    assert!(first.ct_eq(&second), "decaps must be deterministic");
                }
            }
        }
        // Truncated and over-long ciphertexts are rejected by length.
        if let Some(short) = data.get(32..32 + CT_BYTES - 1) {
            assert!(Hqc128Ciphertext::from_bytes(short).is_err());
        }
    }
});
