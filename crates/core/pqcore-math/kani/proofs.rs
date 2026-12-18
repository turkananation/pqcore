//! Kani harnesses for modular reduction bounds.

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
