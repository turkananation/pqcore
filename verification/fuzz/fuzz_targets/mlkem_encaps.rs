#![no_main]

// REQ: PQC-ALG-001

use libfuzzer_sys::fuzz_target;
use pqcore_mlkem::{MlKem512, MlKem768, MlKem1024};

const MAX_INPUT: usize = 1 << 20;
const D: [u8; 32] = [0x5A; 32];
const Z: [u8; 32] = [0xA5; 32];

fn array32(input: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (slot, byte) in out.iter_mut().zip(input.iter()) {
        *slot = *byte;
    }
    out
}

macro_rules! encaps_level {
    ($level:ident, $message:expr) => {
        if let Ok((public_key, secret_key)) = $level::keygen_derand(&D, &Z) {
            if let Ok((ciphertext, first)) = $level::encaps_derand(&public_key, $message) {
                let _ = $level::validate_ciphertext(ciphertext.as_bytes());
                if let Ok(second) = $level::decaps(&secret_key, &ciphertext) {
                    assert!(
                        first.ct_eq(&second),
                        concat!(
                            stringify!($level),
                            ": encaps/decaps shared secrets must match"
                        )
                    );
                }
            }
        }
    };
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    // Short inputs are zero-padded into the 32-byte encapsulation message.
    let message = array32(data.get(1..).unwrap_or_default());
    match data.first().copied().unwrap_or(0) % 3 {
        0 => encaps_level!(MlKem512, &message),
        1 => encaps_level!(MlKem768, &message),
        _ => encaps_level!(MlKem1024, &message),
    }
});
