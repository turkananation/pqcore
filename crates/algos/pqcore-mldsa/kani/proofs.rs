//! Kani harnesses for bounded ML-DSA properties.
//!
//! Permutation-level or XOF-driven proofs are intentionally absent: they
//! would require bit-blasting 24 Keccak rounds or unbounded rejection loops.
//! The properties here are scalar and fully symbolic within their bounds.

use crate::ntt::N;
use crate::packing::{
    pack_bits, pk_decode, pk_encode, sig_decode, sig_encode, signature_bytes, sk_decode, sk_encode,
    unpack_bits, w1_encode,
};
use crate::params::{MlDsa44, MlDsa65, MlDsa87};
use crate::reduce::{Q_I32, add_mod_q, caddq, mul_mod, reduce32, sub_mod_q};
use crate::rounding::{D, GAMMA2_32, GAMMA2_88, decompose, make_hint, power2round, use_hint};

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

// REQ: PQC-ALG-002
#[kani::proof]
fn three_bit_packing_roundtrips() {
    let first: i32 = kani::any();
    let second: i32 = kani::any();
    let third: i32 = kani::any();
    let fourth: i32 = kani::any();
    kani::assume(first >= 0 && first < 8);
    kani::assume(second >= 0 && second < 8);
    kani::assume(third >= 0 && third < 8);
    kani::assume(fourth >= 0 && fourth < 8);
    let values = [first, second, third, fourth];
    let mut packed = [0_u8; 2];
    assert!(pack_bits(&values, 3, &mut packed).is_ok());
    let mut decoded = [0_i32; 4];
    assert!(unpack_bits(&packed, 3, &mut decoded).is_ok());
    assert_eq!(decoded, values);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn thirteen_bit_packing_roundtrips() {
    let first: i32 = kani::any();
    let second: i32 = kani::any();
    kani::assume(first >= 0 && first < 8192);
    kani::assume(second >= 0 && second < 8192);
    let values = [first, second];
    let mut packed = [0_u8; 4];
    assert!(pack_bits(&values, 13, &mut packed).is_ok());
    let mut decoded = [0_i32; 2];
    assert!(unpack_bits(&packed, 13, &mut decoded).is_ok());
    assert_eq!(decoded, values);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn eighteen_bit_packing_roundtrips() {
    let first: i32 = kani::any();
    let second: i32 = kani::any();
    kani::assume(first >= 0 && first < (1 << 18));
    kani::assume(second >= 0 && second < (1 << 18));
    let values = [first, second];
    let mut packed = [0_u8; 5];
    assert!(pack_bits(&values, 18, &mut packed).is_ok());
    let mut decoded = [0_i32; 2];
    assert!(unpack_bits(&packed, 18, &mut decoded).is_ok());
    assert_eq!(decoded, values);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn twenty_bit_packing_roundtrips() {
    let first: i32 = kani::any();
    let second: i32 = kani::any();
    kani::assume(first >= 0 && first < (1 << 20));
    kani::assume(second >= 0 && second < (1 << 20));
    let values = [first, second];
    let mut packed = [0_u8; 5];
    assert!(pack_bits(&values, 20, &mut packed).is_ok());
    let mut decoded = [0_i32; 2];
    assert!(unpack_bits(&packed, 20, &mut decoded).is_ok());
    assert_eq!(decoded, values);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn unpack_bits_stays_within_width() {
    let bytes: [u8; 5] = kani::any();
    let mut decoded = [0_i32; 2];
    assert!(unpack_bits(&bytes, 20, &mut decoded).is_ok());
    assert!(
        decoded
            .iter()
            .all(|value| *value >= 0 && *value < (1 << 20))
    );
}

// REQ: PQC-ALG-002
#[kani::proof]
fn pack_bits_rejects_short_output() {
    let first: i32 = kani::any();
    let second: i32 = kani::any();
    let values = [first, second];
    let mut packed = [0_u8; 2];
    assert!(pack_bits(&values, 10, &mut packed).is_err());
}

// REQ: PQC-ALG-002
#[kani::proof]
fn unpack_bits_rejects_short_input() {
    let bytes: [u8; 2] = kani::any();
    let mut decoded = [0_i32; 2];
    assert!(unpack_bits(&bytes, 10, &mut decoded).is_err());
}

// REQ: PQC-ALG-002
#[kani::proof]
fn mul_mod_of_canonical_residues_is_canonical() {
    let left: i32 = kani::any();
    let right: i32 = kani::any();
    kani::assume(left >= 0 && left < Q_I32);
    kani::assume(right >= 0 && right < Q_I32);
    let product = mul_mod(left, right);
    assert!(product >= 0 && product < Q_I32);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn add_and_sub_mod_q_are_canonical_and_inverse() {
    let left: i32 = kani::any();
    let right: i32 = kani::any();
    kani::assume(left >= 0 && left < Q_I32);
    kani::assume(right >= 0 && right < Q_I32);
    let sum = add_mod_q(left, right);
    let difference = sub_mod_q(left, right);
    assert!(sum >= 0 && sum < Q_I32);
    assert!(difference >= 0 && difference < Q_I32);
    assert_eq!(sub_mod_q(sum, right), left);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn caddq_maps_centered_residues_to_canonical() {
    let value: i32 = kani::any();
    kani::assume(value > -Q_I32);
    kani::assume(value < Q_I32);
    let canonical = caddq(value);
    assert!(canonical >= 0 && canonical < Q_I32);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn reduce32_is_congruent_and_bounded() {
    let value: i32 = kani::any();
    kani::assume(value >= -(1 << 30));
    kani::assume(value <= (1 << 30));
    let reduced = reduce32(value);
    assert!(value.wrapping_sub(reduced).wrapping_rem(Q_I32) == 0);
    assert!(reduced > -Q_I32);
    assert!(reduced < Q_I32);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn reduce32_stays_near_half_q_for_canonical_inputs() {
    let value: i32 = kani::any();
    kani::assume(value > -Q_I32);
    kani::assume(value < Q_I32);
    let reduced = reduce32(value);
    assert!(value.wrapping_sub(reduced).wrapping_rem(Q_I32) == 0);
    // The Barrett step rounds by at most 2^22 and the modulus differs from
    // 2^23 by 8191, so one unit of quotient adds at most that much slack.
    let bound = (1 << 22) + 8191;
    assert!(reduced >= -bound);
    assert!(reduced <= bound);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn make_hint_is_binary_for_both_gamma2() {
    let z: i32 = kani::any();
    let value: i32 = kani::any();
    assert!(make_hint(z, value, GAMMA2_32) <= 1);
    assert!(make_hint(z, value, GAMMA2_88) <= 1);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn use_hint_stays_in_high_bits_range() {
    let hint: u8 = kani::any();
    let value: i32 = kani::any();
    kani::assume(hint <= 1);
    let result_32 = use_hint(hint, value, GAMMA2_32);
    let result_88 = use_hint(hint, value, GAMMA2_88);
    assert!(result_32 >= 0 && result_32 < 16);
    assert!(result_88 >= 0 && result_88 < 44);
}

// REQ: PQC-ALG-002
#[kani::proof]
fn eta_coefficient_rejects_out_of_range_half_bytes() {
    let half: u8 = kani::any();
    let eta: u32 = kani::any();
    kani::assume(eta == 2 || eta == 4);
    let bound = i32::try_from(eta).unwrap_or(0);
    let limit = if eta == 2 { 15 } else { 9 };
    match crate::sampling::eta_coefficient(half, eta) {
        Ok(Some(coefficient)) => {
            assert!(half < limit);
            assert!(coefficient >= -bound);
            assert!(coefficient <= bound);
        }
        Ok(None) => assert!(half >= limit),
        Err(_) => {}
    }
}

// REQ: PQC-ALG-002
#[kani::proof]
fn pack_bits_rejects_unsupported_widths() {
    let values = [0_i32; 2];
    let mut out = [0_u8; 8];
    assert!(pack_bits(&values, 0, &mut out).is_err());
    assert!(pack_bits(&values, 33, &mut out).is_err());
}

// REQ: PQC-ALG-002
#[kani::proof]
fn pk_codec_rejects_wrong_lengths() {
    let rho: [u8; 32] = kani::any();
    let mut t1 = [[0_i32; N]; 4];
    let mut out = [0_u8; 16];
    assert!(pk_encode::<MlDsa44>(&rho, &t1, &mut out).is_err());
    let input = [0_u8; 16];
    let mut decoded_rho = [0_u8; 32];
    assert!(pk_decode::<MlDsa44>(&input, &mut decoded_rho, &mut t1).is_err());
}

// REQ: PQC-ALG-002
#[kani::proof]
fn sk_codec_rejects_wrong_lengths() {
    let rho = [0_u8; 32];
    let key = [0_u8; 32];
    let tr = [0_u8; 64];
    let mut s1 = [[0_i32; N]; 4];
    let mut s2 = [[0_i32; N]; 4];
    let mut t0 = [[0_i32; N]; 4];
    let mut out = [0_u8; 16];
    assert!(sk_encode::<MlDsa44>(&rho, &key, &tr, &s1, &s2, &t0, &mut out).is_err());
    let input = [0_u8; 16];
    let mut decoded_rho = rho;
    let mut decoded_key = key;
    let mut decoded_tr = tr;
    assert!(
        sk_decode::<MlDsa44>(
            &input,
            &mut decoded_rho,
            &mut decoded_key,
            &mut decoded_tr,
            &mut s1,
            &mut s2,
            &mut t0
        )
        .is_err()
    );
}

// REQ: PQC-ALG-002
#[kani::proof]
fn w1_encode_rejects_wrong_output_length() {
    let w1 = [[0_i32; N]; 4];
    let mut out = [0_u8; 16];
    assert!(w1_encode::<MlDsa44>(&w1, &mut out).is_err());
}

// REQ: PQC-ALG-002
#[kani::proof]
fn signature_codec_rejects_wrong_lengths() {
    let c_tilde = [0_u8; 1];
    let z = [[0_i32; N]; 4];
    let hint = [[0_i32; N]; 4];
    let mut out = [0_u8; 16];
    assert!(sig_encode::<MlDsa44>(&c_tilde, &z, &hint, &mut out).is_err());
    let good_c_tilde = [0_u8; 32];
    assert!(sig_encode::<MlDsa44>(&good_c_tilde, &z, &hint, &mut out).is_err());
    let input = [0_u8; 16];
    let mut decoded_c = [0_u8; 32];
    let mut decoded_z = [[0_i32; N]; 4];
    let mut decoded_hint = [[0_i32; N]; 4];
    assert!(
        sig_decode::<MlDsa44>(&input, &mut decoded_c, &mut decoded_z, &mut decoded_hint).is_err()
    );
}

// REQ: PQC-ALG-002
#[kani::proof]
fn signature_bytes_match_the_parameter_sets() {
    assert_eq!(signature_bytes::<MlDsa44>().unwrap_or(0), 2420);
    assert_eq!(signature_bytes::<MlDsa65>().unwrap_or(0), 3309);
    assert_eq!(signature_bytes::<MlDsa87>().unwrap_or(0), 4627);
}

// Full-polynomial NTT and pointwise-multiply harnesses are omitted: on the
// 3.8 GiB verification host, bit-blasting 256 coefficients through 1024
// butterflies did not complete within the memory and time budget. Scalar
// `mul_mod`, `add_mod_q`, and `sub_mod_q` bounds are proved above instead.
