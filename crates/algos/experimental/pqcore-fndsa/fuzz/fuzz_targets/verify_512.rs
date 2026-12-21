#![no_main]

//! Arbitrary public key, signature and message must never panic.

use libfuzzer_sys::fuzz_target;
use pqcore_fndsa::{FnDsa512, FnDsa512PublicKey, FnDsa512Signature};

fuzz_target!(|data: &[u8]| {
    let (key_bytes, rest) = data.split_at(data.len().min(897));
    let (signature_bytes, message) = rest.split_at(rest.len().min(666));
    if let (Ok(key), Ok(signature)) = (
        FnDsa512PublicKey::from_bytes(key_bytes),
        FnDsa512Signature::from_bytes(signature_bytes),
    ) {
        let _ = FnDsa512::verify(&key, message, &signature);
    }
});
