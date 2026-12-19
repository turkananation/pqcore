#![no_main]

use libfuzzer_sys::fuzz_target;

use pqcore_mlkem::{MlKem512, MlKem512Ciphertext};
use pqcore_secret::SecretBytes;

const SECRET_KEY_BYTES: usize = 1632;
const CIPHERTEXT_BYTES: usize = 768;
const SEED_BYTES: usize = 32;

// REQ: PQC-ALG-001
fuzz_target!(|data: &[u8]| {
    let Some((_seed, rest)) = data.split_at_checked(SEED_BYTES) else {
        return;
    };
    let Some((secret_key, rest)) = rest.split_at_checked(SECRET_KEY_BYTES) else {
        return;
    };
    let Some((ciphertext, _)) = rest.split_at_checked(CIPHERTEXT_BYTES) else {
        return;
    };
    let mut secret = [0_u8; SECRET_KEY_BYTES];
    secret.copy_from_slice(secret_key);
    let decapsulation_key = SecretBytes::from_array(secret);
    let Ok(ciphertext) = MlKem512Ciphertext::from_bytes(ciphertext) else {
        return;
    };
    let _ = MlKem512::decaps(&decapsulation_key, &ciphertext);
});
