#![no_main]

// REQ: PQC-ALG-002

use libfuzzer_sys::fuzz_target;
use pqcore_mldsa::{
    MlDsa44, MlDsa44Signature, MlDsa65, MlDsa65Signature, MlDsa87, MlDsa87Signature,
};

const MAX_INPUT: usize = 1 << 20;
const KEY_SEED: [u8; 32] = [0x3C; 32];

fn array32(input: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (slot, byte) in out.iter_mut().zip(input.iter()) {
        *slot = *byte;
    }
    out
}

macro_rules! sign_level {
    ($level:ident, $signature:ty, $message:expr, $context:expr, $rnd:expr) => {{
        if let Ok((public_key, secret_key)) = $level::keygen_derand(&KEY_SEED) {
            let mut signature = <$signature>::zeroed();
            if $level::sign(&secret_key, $message, $context, $rnd, &mut signature).is_ok() {
                assert!(
                    $level::verify(&public_key, $message, $context, &signature).is_ok(),
                    concat!(stringify!($level), ": a fresh signature must verify")
                );
            }
        }
    }};
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    // Short inputs are zero-padded into the 32-byte signing randomness.
    let rnd = array32(data);
    let context_len = usize::from(data.get(32).copied().unwrap_or(0));
    let rest = data.get(33..).unwrap_or_default();
    let split = context_len.min(rest.len());
    let (context, message) = rest.split_at(split);
    match rnd[0] % 3 {
        0 => sign_level!(MlDsa44, MlDsa44Signature, message, context, &rnd),
        1 => sign_level!(MlDsa65, MlDsa65Signature, message, context, &rnd),
        _ => sign_level!(MlDsa87, MlDsa87Signature, message, context, &rnd),
    }
});
