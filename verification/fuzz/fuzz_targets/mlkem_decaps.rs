#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

use pqcore_mlkem::{
    MlKem512, MlKem512Ciphertext, MlKem768, MlKem768Ciphertext, MlKem1024, MlKem1024Ciphertext,
};
use pqcore_secret::SecretBytes;

const MAX_INPUT: usize = 1 << 20;
// Fixed seeds for the structurally valid base key used by the mutation path.
const D: [u8; 32] = [0x3C; 32];
const Z: [u8; 32] = [0xC3; 32];
const SK_512: usize = 1632;
const CT_512: usize = 768;
// Packed secret polynomial vector: k * 384 bytes.
const S_512: usize = 2 * 384;
const SK_768: usize = 2400;
const CT_768: usize = 1088;
const S_768: usize = 3 * 384;
const SK_1024: usize = 3168;
const CT_1024: usize = 1568;
const S_1024: usize = 4 * 384;

// Copies at most `N` bytes, zero-padding the rest. Short fuzz inputs still
// reach the full decapsulation path instead of waiting for the fuzzer to grow
// an input to the exact key-plus-ciphertext length.
fn array<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut out = [0_u8; N];
    for (slot, byte) in out.iter_mut().zip(input.iter()) {
        *slot = *byte;
    }
    out
}

fn base_512() -> &'static [u8; SK_512] {
    static BASE: OnceLock<[u8; SK_512]> = OnceLock::new();
    BASE.get_or_init(|| {
        let (_, secret) = MlKem512::keygen_derand(&D, &Z).expect("fixed ML-KEM-512 keygen");
        let mut bytes = [0_u8; SK_512];
        bytes.copy_from_slice(secret.as_secret_slice());
        bytes
    })
}

fn base_768() -> &'static [u8; SK_768] {
    static BASE: OnceLock<[u8; SK_768]> = OnceLock::new();
    BASE.get_or_init(|| {
        let (_, secret) = MlKem768::keygen_derand(&D, &Z).expect("fixed ML-KEM-768 keygen");
        let mut bytes = [0_u8; SK_768];
        bytes.copy_from_slice(secret.as_secret_slice());
        bytes
    })
}

fn base_1024() -> &'static [u8; SK_1024] {
    static BASE: OnceLock<[u8; SK_1024]> = OnceLock::new();
    BASE.get_or_init(|| {
        let (_, secret) = MlKem1024::keygen_derand(&D, &Z).expect("fixed ML-KEM-1024 keygen");
        let mut bytes = [0_u8; SK_1024];
        bytes.copy_from_slice(secret.as_secret_slice());
        bytes
    })
}

macro_rules! decaps_level {
    ($level:ident, $ciphertext:ty, $sk_bytes:expr, $ct_bytes:expr, $s_bytes:expr, $base:ident, $data:expr) => {{
        // Fully arbitrary key and ciphertext through the public validation API.
        let raw_secret: [u8; $sk_bytes] = array($data);
        let decapsulation_key = SecretBytes::from_array(raw_secret);
        let _ = $level::validate_decapsulation_key(decapsulation_key.as_secret_slice());
        let raw_ciphertext: [u8; $ct_bytes] = array($data.get($sk_bytes..).unwrap_or_default());
        let _ = $level::validate_ciphertext(&raw_ciphertext);
        if let Ok(ciphertext) = <$ciphertext>::from_bytes(&raw_ciphertext) {
            let _ = $level::decaps(&decapsulation_key, &ciphertext);
        }

        // Structurally valid key with an arbitrary secret polynomial vector:
        // the embedded public key, its hash, and z stay valid, so decapsulation
        // arithmetic and implicit rejection run on fuzz bytes for every input.
        let mut secret = *$base();
        if let Some(slot) = secret.get_mut(..$s_bytes) {
            slot.copy_from_slice(&array::<$s_bytes>($data));
        }
        let ciphertext: [u8; $ct_bytes] = array($data.get($s_bytes..).unwrap_or_default());
        if let Ok(ciphertext) = <$ciphertext>::from_bytes(&ciphertext) {
            let _ = $level::decaps(&SecretBytes::from_array(secret), &ciphertext);
        }
    }};
}

// REQ: PQC-ALG-001
fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => decaps_level!(
            MlKem512,
            MlKem512Ciphertext,
            SK_512,
            CT_512,
            S_512,
            base_512,
            rest
        ),
        1 => decaps_level!(
            MlKem768,
            MlKem768Ciphertext,
            SK_768,
            CT_768,
            S_768,
            base_768,
            rest
        ),
        _ => decaps_level!(
            MlKem1024,
            MlKem1024Ciphertext,
            SK_1024,
            CT_1024,
            S_1024,
            base_1024,
            rest
        ),
    }
});
