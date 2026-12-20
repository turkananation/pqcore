#![no_main]

// REQ: PQC-ALG-002

use libfuzzer_sys::fuzz_target;
use pqcore_mldsa::{
    MlDsa44, MlDsa44PublicKey, MlDsa44Signature, MlDsa65, MlDsa65PublicKey, MlDsa65Signature,
    MlDsa87, MlDsa87PublicKey, MlDsa87Signature,
};

const MAX_INPUT: usize = 1 << 20;

fn fill_cyclic(out: &mut [u8], data: &[u8]) {
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = data.get(index % data.len().max(1)).copied().unwrap_or(0);
    }
}

macro_rules! verify_level {
    ($level:ident, $public_key:ty, $signature:ty, $pk_bytes:literal, $sig_bytes:literal, $data:expr, $message:expr, $context:expr) => {{
        let mut public_key_bytes = [0_u8; $pk_bytes];
        fill_cyclic(&mut public_key_bytes, $data);
        let mut signature_bytes = [0_u8; $sig_bytes];
        fill_cyclic(&mut signature_bytes, $data.get(1..).unwrap_or_default());
        if let (Ok(public_key), Ok(signature)) = (
            <$public_key>::from_bytes(&public_key_bytes),
            <$signature>::from_bytes(&signature_bytes),
        ) {
            // Both outcomes are acceptable: arbitrary bytes are usually
            // rejected, and a panic is the only failure signal we care about.
            let _ = $level::verify(&public_key, $message, $context, &signature);
            let _ = $level::verify_internal(&public_key, $message, &signature);
        }
    }};
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let context_len = usize::from(data.get(1).copied().unwrap_or(0));
    let rest = data.get(2..).unwrap_or_default();
    let split = context_len.min(rest.len());
    let (context, message) = rest.split_at(split);
    match data.first().copied().unwrap_or(0) % 3 {
        0 => verify_level!(
            MlDsa44,
            MlDsa44PublicKey,
            MlDsa44Signature,
            1312,
            2420,
            data,
            message,
            context
        ),
        1 => verify_level!(
            MlDsa65,
            MlDsa65PublicKey,
            MlDsa65Signature,
            1952,
            3309,
            data,
            message,
            context
        ),
        _ => verify_level!(
            MlDsa87,
            MlDsa87PublicKey,
            MlDsa87Signature,
            2592,
            4627,
            data,
            message,
            context
        ),
    }
});
