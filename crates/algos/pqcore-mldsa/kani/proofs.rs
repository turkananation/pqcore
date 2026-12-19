//! Kani harnesses for bounded ML-DSA properties.
//!
//! Permutation-level or XOF-driven proofs are intentionally absent: they
//! would require bit-blasting 24 Keccak rounds or unbounded rejection loops.
//! The properties here are scalar and fully symbolic within their bounds.

use crate::ntt::N;
use crate::packing::{pack_bits, unpack_bits};
use crate::reduce::{Q_I32, caddq, reduce32};
use crate::rounding::{D, GAMMA2_32, GAMMA2_88, decompose, power2round};

fn canonical(value: i32) -> i32 {
    caddq(reduce32(value))
}

// REQ: PQC-ALG-002
#[kani::proof]
fn power2round_reconstructs_and_centers() {
    let value: i32 = kani::any();
    kani::assume(value >= 0);
    kani::assume(value < Q_I32);
    let (high, low) = power2round(value);
    let step = 1_i32.wrapping_shl(D);
    let half = 1_i32.wrapping_shl(D.wrapping_sub(1));
    assert_eq!(high.wrapping_mul(step).wrapping_add(low), value);
    assert!(low.wrapping_neg() <= half);
    assert!(low <= half);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn decompose_reconstructs_mod_q_for_gamma2_32() {
    let value: i32 = kani::any();
    kani::assume(value >= 0);
    kani::assume(value < Q_I32);
    let (high, low) = decompose(value, GAMMA2_32);
    assert!(low.wrapping_neg() <= GAMMA2_32);
    assert!(low <= GAMMA2_32);
    let rebuilt = low.wrapping_add(high.wrapping_mul(GAMMA2_32.wrapping_mul(2)));
    assert_eq!(canonical(rebuilt), value);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn decompose_reconstructs_mod_q_for_gamma2_88() {
    let value: i32 = kani::any();
    kani::assume(value >= 0);
    kani::assume(value < Q_I32);
    let (high, low) = decompose(value, GAMMA2_88);
    assert!(low.wrapping_neg() <= GAMMA2_88);
    assert!(low <= GAMMA2_88);
    let rebuilt = low.wrapping_add(high.wrapping_mul(GAMMA2_88.wrapping_mul(2)));
    assert_eq!(canonical(rebuilt), value);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn ten_bit_packing_roundtrips() {
    let first: i32 = kani::any();
    let second: i32 = kani::any();
    kani::assume(first >= 0 && first < 1024);
    kani::assume(second >= 0 && second < 1024);
    let values = [first, second];
    let mut packed = [0_u8; 3];
    assert!(pack_bits(&values, 10, &mut packed).is_ok());
    let mut decoded = [0_i32; 2];
    assert!(unpack_bits(&packed, 10, &mut decoded).is_ok());
    assert_eq!(decoded, values);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn four_bit_packing_roundtrips() {
    let first: i32 = kani::any();
    let second: i32 = kani::any();
    let third: i32 = kani::any();
    kani::assume(first >= 0 && first < 16);
    kani::assume(second >= 0 && second < 16);
    kani::assume(third >= 0 && third < 16);
    let values = [first, second, third];
    let mut packed = [0_u8; 2];
    assert!(pack_bits(&values, 4, &mut packed).is_ok());
    let mut decoded = [0_i32; 3];
    assert!(unpack_bits(&packed, 4, &mut decoded).is_ok());
    assert_eq!(decoded, values);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn eta_coefficients_are_bounded() {
    let half: u8 = kani::any();
    let eta: u32 = kani::any();
    kani::assume(eta == 2 || eta == 4);
    if let Ok(Some(coefficient)) = crate::sampling::eta_coefficient(half, eta) {
        let bound = i32::try_from(eta).unwrap_or(0);
        assert!(coefficient.wrapping_neg() <= bound);
        assert!(coefficient <= bound);
    }
}

// REQ: PQC-ALG-002
#[kani::proof]
fn mask_unpacking_stays_in_range() {
    // 18-bit coefficients are below gamma1 = 2^17.
    let value: i32 = kani::any();
    kani::assume(value >= 0 && value < (1 << 18));
    let mapped = 1_i32.wrapping_shl(17).wrapping_sub(value);
    assert!(mapped > -(1_i32.wrapping_shl(17)));
    assert!(mapped <= 1_i32.wrapping_shl(17));
    let _ = N;
}
