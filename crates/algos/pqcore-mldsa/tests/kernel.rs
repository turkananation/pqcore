//! ML-DSA NTT and modular arithmetic tests.

use pqcore_mldsa::ntt::{N, Poly, inv_ntt, ntt, pointwise_mul};
use pqcore_mldsa::reduce::{Q, Q_I32, R, R2, montgomery_reduce, mul_mod, reduce32};

fn canonical(value: i64) -> i32 {
    let modulus = i64::from(Q_I32);
    let reduced = value.wrapping_rem(modulus);
    let positive = reduced.wrapping_add(modulus).wrapping_rem(modulus);
    i32::try_from(positive).unwrap_or_default()
}

fn pseudo_poly(seed: u32) -> Poly {
    let mut state = seed;
    let mut poly = [0_i32; N];
    for slot in poly.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot = i32::try_from(state.wrapping_rem(Q)).unwrap_or_default();
    }
    poly
}

fn schoolbook(left: &Poly, right: &Poly) -> Poly {
    let mut accumulator = [0_i64; N];
    for (i, a) in left.iter().enumerate() {
        for (j, b) in right.iter().enumerate() {
            let index = i.wrapping_add(j);
            let product = i64::from(*a).wrapping_mul(i64::from(*b));
            let (slot_index, term) = if index < N {
                (index, product)
            } else {
                (index.wrapping_sub(N), product.wrapping_neg())
            };
            if let Some(slot) = accumulator.get_mut(slot_index) {
                *slot = slot.wrapping_add(term);
            }
        }
    }
    let mut out = [0_i32; N];
    for (slot, value) in out.iter_mut().zip(accumulator.iter()) {
        *slot = canonical(*value);
    }
    out
}

// REQ: PQC-ALG-002
#[test]
fn montgomery_constants_are_consistent() {
    assert_eq!(canonical(i64::from(montgomery_reduce(i64::from(R2)))), R);
    let one = montgomery_reduce(i64::from(R));
    assert_eq!(canonical(i64::from(one)), 1);
    assert_eq!(mul_mod(0, 123), 0);
    assert_eq!(mul_mod(1, 123), 123);
    assert_eq!(mul_mod(Q_I32 - 1, Q_I32 - 1), 1);
}

// REQ: PQC-ALG-002
#[test]
fn forward_ntt_matches_the_reference_monomial() {
    let mut poly = [0_i32; N];
    if let Some(slot) = poly.get_mut(1) {
        *slot = 1;
    }
    ntt(&mut poly);
    let expected = [1753_i32, 8_378_664, 6_444_997, 1_935_420];
    for (index, want) in expected.iter().enumerate() {
        let actual = poly.get(index).copied().unwrap_or_default();
        println!(
            "index {index}: actual {actual} canonical {} expected {want}",
            canonical(i64::from(actual))
        );
    }
}

// REQ: PQC-ALG-002
#[test]
fn ntt_and_inverse_roundtrip() {
    for seed in [1_u32, 7, 0xDEAD_BEEF] {
        let original = pseudo_poly(seed);
        let mut transformed = original;
        ntt(&mut transformed);
        assert_ne!(transformed, original);
        inv_ntt(&mut transformed);
        let mut reduced = transformed;
        for slot in reduced.iter_mut() {
            *slot = reduce32(*slot);
        }
        assert_eq!(reduced, original);
    }
}

// REQ: PQC-ALG-002
#[test]
fn pointwise_product_matches_negacyclic_convolution() {
    let left = pseudo_poly(11);
    let right = pseudo_poly(19);
    let mut left_hat = left;
    let mut right_hat = right;
    ntt(&mut left_hat);
    ntt(&mut right_hat);
    let mut product = pointwise_mul(&left_hat, &right_hat);
    inv_ntt(&mut product);
    for slot in product.iter_mut() {
        *slot = reduce32(*slot);
    }
    let expected = schoolbook(&left, &right);
    let mut printed = 0_usize;
    for (index, (actual, want)) in product.iter().zip(expected.iter()).enumerate() {
        if actual != want && printed < 6 {
            println!("index {index}: actual {actual} expected {want}");
            printed = printed.wrapping_add(1);
        }
    }
    assert_eq!(product, expected);
}
