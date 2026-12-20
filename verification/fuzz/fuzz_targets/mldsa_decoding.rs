#![no_main]

// REQ: PQC-ALG-002

use libfuzzer_sys::fuzz_target;
use pqcore_mldsa::ntt::N;
use pqcore_mldsa::packing::{
    pack_bits, pk_decode, pk_encode, sig_decode, sig_encode, signature_bytes, sk_decode, sk_encode,
    unpack_bits, w1_encode,
};
use pqcore_mldsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};

const MAX_INPUT: usize = 1 << 20;
const MAX_K: usize = 8;
const MAX_L: usize = 7;
const MAX_VALUES: usize = 256;
const MAX_PACKED: usize = 1024;

fn fill_cyclic(out: &mut [u8], data: &[u8]) {
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = data.get(index % data.len().max(1)).copied().unwrap_or(0);
    }
}

fn decode_level<P: MlDsaParams>(data: &[u8]) {
    // Raw bit packing round trip.
    let bits = 1 + usize::from(data.first().copied().unwrap_or(0)) % 32;
    let count = usize::from(data.get(1).copied().unwrap_or(0));
    let packed_len = count.saturating_mul(bits).div_ceil(8);
    let mut values = [0_i32; MAX_VALUES];
    let mut packed = [0_u8; MAX_PACKED];
    if let (Some(values), Some(packed)) = (values.get_mut(..count), packed.get_mut(..packed_len)) {
        fill_cyclic(packed, data);
        if pack_bits(values, bits, packed).is_ok() {
            let mut unpacked = [0_i32; MAX_VALUES];
            if let Some(unpacked) = unpacked.get_mut(..count) {
                let _ = unpack_bits(packed, bits, unpacked);
            }
        }
    }

    // Public key decode/encode.
    let mut rho = [0_u8; 32];
    let mut t1 = [[0_i32; N]; MAX_K];
    let mut public_key = vec![0_u8; P::PUBLIC_KEY_BYTES];
    fill_cyclic(&mut public_key, data);
    if pk_decode::<P>(
        &public_key,
        &mut rho,
        t1.get_mut(..P::K).unwrap_or_default(),
    )
    .is_ok()
    {
        let mut encoded = vec![0_u8; P::PUBLIC_KEY_BYTES];
        if pk_encode::<P>(&rho, t1.get(..P::K).unwrap_or_default(), &mut encoded).is_ok() {
            assert_eq!(encoded, public_key, "public key packing roundtrip");
        }
    }

    // Secret key decode/encode.
    let mut key = [0_u8; 32];
    let mut tr = [0_u8; 64];
    let mut s1 = [[0_i32; N]; MAX_L];
    let mut s2 = [[0_i32; N]; MAX_K];
    let mut t0 = [[0_i32; N]; MAX_K];
    let mut secret_key = vec![0_u8; P::SECRET_KEY_BYTES];
    fill_cyclic(&mut secret_key, data);
    if sk_decode::<P>(
        &secret_key,
        &mut rho,
        &mut key,
        &mut tr,
        s1.get_mut(..P::L).unwrap_or_default(),
        s2.get_mut(..P::K).unwrap_or_default(),
        t0.get_mut(..P::K).unwrap_or_default(),
    )
    .is_ok()
    {
        let mut encoded = vec![0_u8; P::SECRET_KEY_BYTES];
        if sk_encode::<P>(
            &rho,
            &key,
            &tr,
            s1.get(..P::L).unwrap_or_default(),
            s2.get(..P::K).unwrap_or_default(),
            t0.get(..P::K).unwrap_or_default(),
            &mut encoded,
        )
        .is_ok()
        {
            assert_eq!(encoded, secret_key, "secret key packing roundtrip");
        }
    }

    // Signature decode/encode.
    let Ok(signature_len) = signature_bytes::<P>() else {
        return;
    };
    let mut signature = vec![0_u8; signature_len];
    fill_cyclic(&mut signature, data);
    let mut c_tilde = [0_u8; 64];
    let mut z = [[0_i32; N]; MAX_L];
    let mut hint = [[0_i32; N]; MAX_K];
    if sig_decode::<P>(
        &signature,
        c_tilde.get_mut(..P::C_TILDE_BYTES).unwrap_or_default(),
        z.get_mut(..P::L).unwrap_or_default(),
        hint.get_mut(..P::K).unwrap_or_default(),
    )
    .is_ok()
    {
        let mut encoded = vec![0_u8; signature_len];
        if sig_encode::<P>(
            c_tilde.get(..P::C_TILDE_BYTES).unwrap_or_default(),
            z.get(..P::L).unwrap_or_default(),
            hint.get(..P::K).unwrap_or_default(),
            &mut encoded,
        )
        .is_ok()
        {
            assert_eq!(encoded, signature, "signature packing roundtrip");
        }
    }

    // `w1` packing used by the challenge hash.
    let w1_len = 32_usize.saturating_mul(P::W1_BITS).saturating_mul(P::K);
    let mut w1 = vec![0_u8; w1_len];
    let _ = w1_encode::<P>(t1.get(..P::K).unwrap_or_default(), &mut w1);
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    match data.first().copied().unwrap_or(0) % 3 {
        0 => decode_level::<MlDsa44>(data),
        1 => decode_level::<MlDsa65>(data),
        _ => decode_level::<MlDsa87>(data),
    }
});
