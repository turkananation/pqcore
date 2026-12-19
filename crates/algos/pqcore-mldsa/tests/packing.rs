//! ML-DSA packing roundtrip tests.

use pqcore_mldsa::ntt::N;
use pqcore_mldsa::packing::{
    pack_bits, pk_decode, pk_encode, sig_decode, sig_encode, sk_decode, sk_encode, unpack_bits,
    w1_encode,
};
use pqcore_mldsa::params::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use pqcore_types::Result;

struct Lcg(u32);

impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }

    fn value(&mut self, bound: u32) -> i32 {
        i32::try_from(self.next().checked_rem(bound).unwrap_or_default()).unwrap_or_default()
    }
}

// REQ: PQC-ALG-002
#[test]
fn bit_packing_roundtrips_for_every_width() -> Result<()> {
    let mut generator = Lcg(7);
    for bits in [3_usize, 4, 6, 10, 13, 18, 20] {
        let limit = 1_u32
            .checked_shl(u32::try_from(bits).unwrap_or(32))
            .unwrap_or(u32::MAX);
        let values: [i32; 37] = core::array::from_fn(|_| generator.value(limit));
        let mut packed = [0_u8; 128];
        let length = values
            .len()
            .wrapping_mul(bits)
            .wrapping_add(7)
            .wrapping_div(8);
        let target = packed.get_mut(..length).unwrap_or_default();
        pack_bits(&values, bits, target)?;
        let mut decoded = [0_i32; 37];
        unpack_bits(target, bits, &mut decoded)?;
        assert_eq!(decoded, values);
    }
    Ok(())
}

fn public_key_roundtrip<P: MlDsaParams>() -> Result<()> {
    let mut generator = Lcg(11);
    let mut rho = [0_u8; 32];
    for slot in rho.iter_mut() {
        *slot = u8::try_from(generator.next() & 0xFF).unwrap_or_default();
    }
    let mut t1 = [[0_i32; N]; 8];
    for poly in t1.iter_mut().take(P::K) {
        for coefficient in poly.iter_mut() {
            *coefficient = generator.value(1024);
        }
    }
    let mut encoded = [0_u8; 2592];
    let target = encoded.get_mut(..P::PUBLIC_KEY_BYTES).unwrap_or_default();
    pk_encode::<P>(&rho, &t1, target)?;
    let mut decoded_rho = [0_u8; 32];
    let mut decoded_t1 = [[0_i32; N]; 8];
    pk_decode::<P>(target, &mut decoded_rho, &mut decoded_t1)?;
    assert_eq!(decoded_rho, rho);
    for index in 0..P::K {
        assert_eq!(decoded_t1.get(index), t1.get(index));
    }
    Ok(())
}

fn secret_key_roundtrip<P: MlDsaParams>() -> Result<()> {
    let mut generator = Lcg(13);
    let rho = [1_u8; 32];
    let key = [2_u8; 32];
    let tr = [3_u8; 64];
    let bound = i32::try_from(P::ETA).unwrap_or_default();
    let mut s1 = [[0_i32; N]; 7];
    let mut s2 = [[0_i32; N]; 8];
    let mut t0 = [[0_i32; N]; 8];
    for poly in s1.iter_mut().take(P::L) {
        for coefficient in poly.iter_mut() {
            *coefficient = generator
                .value(u32::try_from(bound.wrapping_mul(2).wrapping_add(1)).unwrap_or(1))
                .wrapping_sub(bound);
        }
    }
    for poly in s2.iter_mut().take(P::K) {
        for coefficient in poly.iter_mut() {
            *coefficient = generator
                .value(u32::try_from(bound.wrapping_mul(2).wrapping_add(1)).unwrap_or(1))
                .wrapping_sub(bound);
        }
    }
    for poly in t0.iter_mut().take(P::K) {
        for coefficient in poly.iter_mut() {
            *coefficient = generator.value(8192).wrapping_sub(4096);
        }
    }
    let mut encoded = [0_u8; 4896];
    let target = encoded.get_mut(..P::SECRET_KEY_BYTES).unwrap_or_default();
    sk_encode::<P>(&rho, &key, &tr, &s1, &s2, &t0, target)?;
    let mut decoded_rho = [0_u8; 32];
    let mut decoded_key = [0_u8; 32];
    let mut decoded_tr = [0_u8; 64];
    let mut decoded_s1 = [[0_i32; N]; 7];
    let mut decoded_s2 = [[0_i32; N]; 8];
    let mut decoded_t0 = [[0_i32; N]; 8];
    sk_decode::<P>(
        target,
        &mut decoded_rho,
        &mut decoded_key,
        &mut decoded_tr,
        &mut decoded_s1,
        &mut decoded_s2,
        &mut decoded_t0,
    )?;
    assert_eq!(decoded_rho, rho);
    assert_eq!(decoded_key, key);
    assert_eq!(decoded_tr, tr);
    for index in 0..P::L {
        assert_eq!(decoded_s1.get(index), s1.get(index));
    }
    for index in 0..P::K {
        assert_eq!(decoded_s2.get(index), s2.get(index));
        assert_eq!(decoded_t0.get(index), t0.get(index));
    }
    Ok(())
}

fn signature_roundtrip<P: MlDsaParams>() -> Result<()> {
    let c_tilde: [u8; 64] = core::array::from_fn(|index| u8::try_from(index).unwrap_or_default());
    let mut z = [[0_i32; N]; 7];
    for poly in z.iter_mut().take(P::L) {
        for coefficient in poly.iter_mut() {
            *coefficient = 1;
        }
    }
    let mut hint = [[0_i32; N]; 8];
    if let Some(poly) = hint.first_mut() {
        if let Some(first) = poly.get_mut(3) {
            *first = 1;
        }
        if let Some(second) = poly.get_mut(9) {
            *second = 1;
        }
    }
    let length = pqcore_mldsa::packing::signature_bytes::<P>()?;
    let mut encoded = [0_u8; 4627];
    let target = encoded.get_mut(..length).unwrap_or_default();
    sig_encode::<P>(
        c_tilde.get(..P::C_TILDE_BYTES).unwrap_or_default(),
        &z,
        &hint,
        target,
    )?;
    let mut decoded_c = [0_u8; 64];
    let mut decoded_z = [[0_i32; N]; 7];
    let mut decoded_hint = [[0_i32; N]; 8];
    sig_decode::<P>(
        target,
        decoded_c.get_mut(..P::C_TILDE_BYTES).unwrap_or_default(),
        &mut decoded_z,
        &mut decoded_hint,
    )?;
    assert_eq!(
        decoded_c.get(..P::C_TILDE_BYTES),
        c_tilde.get(..P::C_TILDE_BYTES)
    );
    for index in 0..P::L {
        assert_eq!(decoded_z.get(index), z.get(index));
    }
    assert_eq!(decoded_hint.first(), hint.first());
    Ok(())
}

fn w1_roundtrip<P: MlDsaParams>() -> Result<()> {
    let w1 = [[1_i32; N]; 8];
    let length = P::K.wrapping_mul(P::W1_BITS).wrapping_mul(32);
    let mut encoded = [0_u8; 1024];
    let target = encoded.get_mut(..length).unwrap_or_default();
    w1_encode::<P>(&w1, target)?;
    let mut decoded = [0_i32; N];
    let poly_bytes = N.wrapping_mul(P::W1_BITS).wrapping_div(8);
    unpack_bits(
        target.get(..poly_bytes).unwrap_or_default(),
        P::W1_BITS,
        &mut decoded,
    )?;
    assert_eq!(decoded, [1_i32; N]);
    Ok(())
}

// REQ: PQC-ALG-002
#[test]
fn key_and_signature_packing_roundtrips_for_all_levels() -> Result<()> {
    for level in 0..3_u8 {
        match level {
            0 => {
                public_key_roundtrip::<MlDsa44>()?;
                secret_key_roundtrip::<MlDsa44>()?;
                signature_roundtrip::<MlDsa44>()?;
                w1_roundtrip::<MlDsa44>()?;
            }
            1 => {
                public_key_roundtrip::<MlDsa65>()?;
                secret_key_roundtrip::<MlDsa65>()?;
                signature_roundtrip::<MlDsa65>()?;
                w1_roundtrip::<MlDsa65>()?;
            }
            _ => {
                public_key_roundtrip::<MlDsa87>()?;
                secret_key_roundtrip::<MlDsa87>()?;
                signature_roundtrip::<MlDsa87>()?;
                w1_roundtrip::<MlDsa87>()?;
            }
        }
    }
    Ok(())
}
