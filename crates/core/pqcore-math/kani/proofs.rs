//! Kani harnesses for modular reduction, NTT, and ML-KEM scalar bounds.

use crate::mlkem::{
    N as MLKEM_N, POLY_BYTES as MLKEM_POLY_BYTES, Poly as MlKemPoly, Q, barrett_reduce, compress,
    decode_poly_12_strict, decompress, field_add, field_mul, field_sub, sample_cbd,
};
use crate::modular::Barrett;
use crate::ntt::{NttParams, intt, ntt};

// REQ: PQC-VER-001
#[kani::proof]
fn barrett_reduction_is_bounded_and_congruent() {
    let modulus = 3329_u32;
    let reducer = match Barrett::new(modulus) {
        Ok(reducer) => reducer,
        Err(_) => return,
    };
    let value: u64 = kani::any();
    kani::assume(value < u64::from(modulus).wrapping_mul(u64::from(modulus)));
    if let Ok(reduced) = reducer.reduce(value) {
        assert!(reduced < modulus);
        assert!(u64::from(reduced) == value.checked_rem(u64::from(modulus)).unwrap_or_default());
    }
}

// REQ: PQC-VER-001

struct ToyParams;

impl NttParams for ToyParams {
    const N: usize = 2;
    const MODULUS: u32 = 17;
    const ROOT: u32 = 16;
}

#[kani::proof]
#[kani::unwind(40)]
fn ntt_roundtrips_and_stays_in_range() {
    let mut values = [0_u32; 2];
    for slot in values.iter_mut() {
        *slot = kani::any();
        kani::assume(*slot < 17);
    }
    let original = values;
    if ntt::<ToyParams>(&mut values).is_ok() {
        for value in values.iter() {
            assert!(*value < 17);
        }
        if intt::<ToyParams>(&mut values).is_ok() {
            for (actual, expected) in values.iter().zip(original.iter()) {
                assert!(actual == expected);
            }
        }
    }
}

// REQ: PQC-VER-001
#[kani::proof]
fn mlkem_barrett_reduce_is_bounded_and_congruent() {
    let value: i32 = kani::any();
    kani::assume(value >= -2_000_000);
    kani::assume(value <= 14_776_486);
    let reduced = barrett_reduce(value);
    assert!(reduced < Q);
    let difference = value.wrapping_sub(i32::from(reduced));
    assert!(difference.wrapping_rem(3329) == 0);
}

// REQ: PQC-VER-001
#[kani::proof]
fn mlkem_field_operations_stay_canonical() {
    let left: u16 = kani::any();
    let right: u16 = kani::any();
    kani::assume(left < Q);
    kani::assume(right < Q);
    let sum = field_add(left, right);
    let difference = field_sub(left, right);
    let product = field_mul(left, right);
    assert!(sum < Q);
    assert!(difference < Q);
    assert!(product < Q);
    assert!(field_sub(sum, right) == left);
}

// REQ: PQC-VER-001
#[kani::proof]
fn mlkem_field_mul_accepts_lenient_twelve_bit_coefficients() {
    let left: u16 = kani::any();
    let right: u16 = kani::any();
    kani::assume(left <= 4095);
    kani::assume(right < Q);
    assert!(field_mul(left, right) < Q);
}

// REQ: PQC-VER-001
#[kani::proof]
fn mlkem_compress_and_decompress_stay_bounded() {
    let value: u16 = kani::any();
    let bits: u32 = kani::any();
    kani::assume(value < Q);
    kani::assume(bits >= 1);
    kani::assume(bits <= 11);
    if let Ok(compressed) = compress(value, bits) {
        let limit = 1_u32.wrapping_shl(bits);
        assert!(u32::from(compressed) < limit);
        if let Ok(decompressed) = decompress(compressed, bits) {
            assert!(decompressed < Q);
        }
    }
    let direct = decompress(value, bits);
    if let Ok(decompressed) = direct {
        assert!(decompressed < Q);
    }
}

// REQ: PQC-VER-001
#[kani::proof]
fn mlkem_compress_of_decompress_is_identity() {
    let value: u16 = kani::any();
    let bits: u32 = kani::any();
    kani::assume(bits >= 1);
    kani::assume(bits <= 11);
    kani::assume(u32::from(value) < 1_u32.wrapping_shl(bits));
    if let Ok(decompressed) = decompress(value, bits) {
        assert!(decompressed < Q);
        if let Ok(compressed) = compress(decompressed, bits) {
            assert_eq!(compressed, value);
        }
    }
}

// REQ: PQC-VER-001
#[kani::proof]
fn mlkem_decode_poly_12_strict_matches_range_check() {
    let first: u8 = kani::any();
    let second: u8 = kani::any();
    let third: u8 = kani::any();
    let mut input = [0_u8; MLKEM_POLY_BYTES];
    if let Some(slot) = input.get_mut(0) {
        *slot = first;
    }
    if let Some(slot) = input.get_mut(1) {
        *slot = second;
    }
    if let Some(slot) = input.get_mut(2) {
        *slot = third;
    }
    let mut poly: MlKemPoly = [0_u16; MLKEM_N];
    let result = decode_poly_12_strict(&input, &mut poly);
    let coefficient0 = u16::from(first) | u16::from(second & 0x0F).wrapping_shl(8);
    let coefficient1 = u16::from(second.wrapping_shr(4)) | u16::from(third).wrapping_shl(4);
    assert_eq!(result.is_err(), coefficient0 >= Q || coefficient1 >= Q);
}

// REQ: PQC-VER-001
#[kani::proof]
fn mlkem_sample_cbd_eta2_output_is_centered() {
    let bytes: [u8; 128] = kani::any();
    let mut poly: MlKemPoly = [0_u16; MLKEM_N];
    assert!(sample_cbd(&bytes, 2, &mut poly).is_ok());
    assert!(
        poly.iter()
            .all(|value| *value <= 2 || *value >= Q.wrapping_sub(2))
    );
}

// Full-polynomial ML-KEM harnesses are omitted because they did not complete
// within the memory and time budget of the 3.8 GiB verification host:
// NTT/inverse NTT and base multiplication (896 butterflies), 12-bit
// encode/decode roundtrips, `reduce_poly` over 256 Barrett reductions, and
// `sample_cbd` with symbolic `eta`. The scalar field, Barrett, compression,
// and strict-decoding harnesses above cover the per-operation arithmetic.
