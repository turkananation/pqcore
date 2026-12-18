#![no_main]

// REQ: PQC-VER-002

use libfuzzer_sys::fuzz_target;
use pqcore_hash::{KeccakSponge, Sha256, hmac_sha256};

fuzz_target!(|data: &[u8]| {
    let mut sponge = match KeccakSponge::new(136, 0x06) {
        Ok(sponge) => sponge,
        Err(_) => return,
    };
    if sponge.absorb(data).is_err() {
        return;
    }
    if sponge.finalize().is_err() {
        return;
    }
    let mut output = [0_u8; 64];
    let _ = sponge.squeeze(&mut output);

    let mut hasher = Sha256::new();
    if hasher.update(data).is_err() {
        return;
    }
    let _ = hasher.digest();
    let _ = hmac_sha256(b"fuzz-key", data);
});
