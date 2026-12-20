#![no_main]

// REQ: PQC-ALG-002

use libfuzzer_sys::fuzz_target;
use pqcore_mldsa::{
    MlDsa44, MlDsa44PublicKey, MlDsa65, MlDsa65PublicKey, MlDsa87, MlDsa87PublicKey,
};

const MAX_INPUT: usize = 1 << 20;

fn seed(data: &[u8]) -> [u8; 32] {
    let mut seed = [0_u8; 32];
    for (slot, byte) in seed.iter_mut().zip(data.iter()) {
        *slot = *byte;
    }
    seed
}

macro_rules! keygen_level {
    ($level:ident, $public_key:ty, $xi:expr) => {
        if let Ok((public_key, secret_key)) = $level::keygen_derand($xi) {
            assert_eq!(public_key.as_bytes().len(), $level::PUBLIC_KEY_BYTES);
            assert_eq!(secret_key.len(), $level::SECRET_KEY_BYTES);
            let _ = <$public_key>::from_bytes(public_key.as_bytes());
        }
    };
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    // Short inputs are zero-padded into the 32-byte FIPS 204 key seed.
    let xi = seed(data);
    keygen_level!(MlDsa44, MlDsa44PublicKey, &xi);
    keygen_level!(MlDsa65, MlDsa65PublicKey, &xi);
    keygen_level!(MlDsa87, MlDsa87PublicKey, &xi);
});
