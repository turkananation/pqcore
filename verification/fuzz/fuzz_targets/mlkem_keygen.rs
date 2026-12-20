#![no_main]

// REQ: PQC-ALG-001

use libfuzzer_sys::fuzz_target;
use pqcore_mlkem::{MlKem512, MlKem768, MlKem1024};

const MAX_INPUT: usize = 1 << 20;

fn array32(input: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (slot, byte) in out.iter_mut().zip(input.iter()) {
        *slot = *byte;
    }
    out
}

macro_rules! keygen_level {
    ($level:ident, $d:expr, $z:expr) => {
        if let Ok((public_key, secret_key)) = $level::keygen_derand($d, $z) {
            let _ = $level::validate_encapsulation_key(public_key.as_bytes());
            let _ = $level::validate_decapsulation_key(secret_key.as_secret_slice());
        }
    };
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    // Short inputs are zero-padded into the two 32-byte FIPS 203 seeds.
    let d = array32(data);
    let z = array32(data.get(32..).unwrap_or_default());
    keygen_level!(MlKem512, &d, &z);
    keygen_level!(MlKem768, &d, &z);
    keygen_level!(MlKem1024, &d, &z);
});
