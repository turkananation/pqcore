#![no_main]

use libfuzzer_sys::fuzz_target;

use pqcore_mlkem::{
    MlKem512, MlKem512Ciphertext, MlKem768, MlKem768Ciphertext, MlKem1024, MlKem1024Ciphertext,
};
use pqcore_secret::SecretBytes;

const MAX_INPUT: usize = 1 << 20;
const SEED_BYTES: usize = 32;
const SK_512: usize = 1632;
const CT_512: usize = 768;
const SK_768: usize = 2400;
const CT_768: usize = 1088;
const SK_1024: usize = 3168;
const CT_1024: usize = 1568;

macro_rules! decaps_level {
    ($level:ident, $ciphertext:ty, $sk_bytes:expr, $ct_bytes:expr, $data:expr) => {{
        if let Some((secret_key, rest)) = $data.split_at_checked($sk_bytes) {
            if let Some(ciphertext) = rest.get(..$ct_bytes) {
                if let Ok(secret) = <[u8; $sk_bytes]>::try_from(secret_key) {
                    let decapsulation_key = SecretBytes::from_array(secret);
                    let _ = $level::validate_decapsulation_key(decapsulation_key.as_secret_slice());
                    let _ = $level::validate_ciphertext(ciphertext);
                    if let Ok(ciphertext) = <$ciphertext>::from_bytes(ciphertext) {
                        let _ = $level::decaps(&decapsulation_key, &ciphertext);
                    }
                }
            }
        }
    }};
}

// REQ: PQC-ALG-001
fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let Some((seed, rest)) = data.split_at_checked(SEED_BYTES) else {
        return;
    };
    match seed.first().copied().unwrap_or(0) % 3 {
        0 => decaps_level!(MlKem512, MlKem512Ciphertext, SK_512, CT_512, rest),
        1 => decaps_level!(MlKem768, MlKem768Ciphertext, SK_768, CT_768, rest),
        _ => decaps_level!(MlKem1024, MlKem1024Ciphertext, SK_1024, CT_1024, rest),
    }
});
