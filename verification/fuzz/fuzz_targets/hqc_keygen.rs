#![no_main]

// REQ: PQC-ALG-001

use libfuzzer_sys::fuzz_target;
use pqcore_hqc::{Hqc128, Hqc192, Hqc256};

const MAX_INPUT: usize = 1 << 20;

fn array32(input: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (slot, byte) in out.iter_mut().zip(input.iter()) {
        *slot = *byte;
    }
    out
}

macro_rules! keygen_level {
    ($level:ident, $pk:literal, $seed:expr) => {
        if let Ok((public_key, secret_key)) = $level::keygen_derand($seed) {
            let _ = $level::validate_encapsulation_key(public_key.as_bytes());
            let _ = $level::validate_decapsulation_key(secret_key.as_secret_slice());
            assert_eq!(public_key.as_bytes().len(), $pk);
        }
    };
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let seed = array32(data);
    keygen_level!(Hqc128, 2241, &seed);
    keygen_level!(Hqc192, 4514, &seed);
    keygen_level!(Hqc256, 7237, &seed);
});
