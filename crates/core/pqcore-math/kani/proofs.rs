//! Kani harnesses for modular reduction, NTT, and ML-KEM scalar bounds.

use crate::mlkem::{Q, barrett_reduce, compress, decompress, field_add, field_mul, field_sub};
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
