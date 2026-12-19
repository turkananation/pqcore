//! ML-DSA rounding and hint functions (FIPS 204 Algorithms 4 to 7).

use pqcore_ct::eq_mask_u32;

use crate::reduce::Q_I32;

/// Number of dropped low bits in `t`.
pub const D: u32 = 13;

/// `gamma2 = (q - 1) / 32`, used by ML-DSA-44.
pub const GAMMA2_32: i32 = 261_888;
/// `gamma2 = (q - 1) / 88`, used by ML-DSA-65 and ML-DSA-87.
pub const GAMMA2_88: i32 = 95_232;

/// Splits `value` into high bits and a centered low part in
/// `(-2^(D-1), 2^(D-1)]`.
pub fn power2round(value: i32) -> (i32, i32) {
    let low = value & (1_i32.wrapping_shl(D).wrapping_sub(1));
    let half = 1_i32.wrapping_shl(D.wrapping_sub(1));
    let negative = half.wrapping_sub(low).wrapping_shr(31);
    let low = low.wrapping_sub(1_i32.wrapping_shl(D) & negative);
    let high = value.wrapping_sub(low).wrapping_shr(D);
    (high, low)
}

/// Splits `value` into high and centered low parts for `gamma2`.
pub fn decompose(value: i32, gamma2: i32) -> (i32, i32) {
    let value = crate::reduce::caddq(crate::reduce::reduce32(value));
    let mut high = value.wrapping_add(127).wrapping_shr(7);
    if gamma2 == GAMMA2_32 {
        high = high
            .wrapping_mul(1025)
            .wrapping_add(1_i32.wrapping_shl(21))
            .wrapping_shr(22)
            & 15;
    } else {
        high = high
            .wrapping_mul(11275)
            .wrapping_add(1_i32.wrapping_shl(23))
            .wrapping_shr(24);
        high ^= 43_i32.wrapping_sub(high).wrapping_shr(31) & high;
    }
    let mut low = value.wrapping_sub(high.wrapping_mul(gamma2.wrapping_mul(2)));
    low = low.wrapping_sub(
        Q_I32
            .wrapping_sub(1)
            .wrapping_shr(1)
            .wrapping_sub(low)
            .wrapping_shr(31)
            & Q_I32,
    );
    (high, low)
}

/// Returns the high bits of `value`.
pub fn high_bits(value: i32, gamma2: i32) -> i32 {
    decompose(value, gamma2).0
}

/// Returns the low bits of `value`.
pub fn low_bits(value: i32, gamma2: i32) -> i32 {
    decompose(value, gamma2).1
}

/// Computes one hint bit without branching on secret coefficients.
///
/// Returns 1 exactly when adding `z` to `value` changes its high bits, which
/// is FIPS 204 Algorithm 7 expressed through Algorithm 5.
pub fn make_hint(z: i32, value: i32, gamma2: i32) -> u8 {
    let before = high_bits(value, gamma2);
    let after = high_bits(value.wrapping_add(z), gamma2);
    let equal_mask = eq_mask_u32(
        u32::from_ne_bytes(before.to_ne_bytes()),
        u32::from_ne_bytes(after.to_ne_bytes()),
    );
    let [hint, _, _, _] = (!equal_mask).to_le_bytes();
    hint & 1
}

/// Applies a hint to a high-bits value during verification.
pub fn use_hint(hint: u8, value: i32, gamma2: i32) -> i32 {
    let (high, low) = decompose(value, gamma2);
    if hint == 0 {
        return high;
    }
    let modulus = if gamma2 == GAMMA2_32 { 16 } else { 44 };
    if low > 0 {
        let adjusted = high.wrapping_add(1);
        if adjusted >= modulus {
            adjusted.wrapping_sub(modulus)
        } else {
            adjusted
        }
    } else {
        let adjusted = high.wrapping_sub(1);
        if adjusted < 0 {
            adjusted.wrapping_add(modulus)
        } else {
            adjusted
        }
    }
}
