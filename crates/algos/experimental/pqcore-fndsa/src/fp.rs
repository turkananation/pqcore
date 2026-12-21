//! Fixed-point real arithmetic for FN-DSA.
//!
//! # Representation
//!
//! A real number is stored as an [`i128`] holding `value * 2^64`, i.e. there
//! are [`FRAC_BITS`] = 64 fractional bits. The representable range is
//! `[-2^63, 2^63)` and the resolution is `2^-64`. Every operation is exact
//! integer arithmetic followed by one explicit rounding step; no hardware
//! floating point is used anywhere.
//!
//! # Scaling and error analysis
//!
//! Let `fl(x)` be the stored value. For a real `x` in range,
//! `|fl(x) - x| <= 2^-65`.
//!
//! * Addition and subtraction do not round: the error of a sum is the sum of
//!   the input errors (at most two ulps).
//! * Multiplication computes the exact 256-bit product and rounds once to
//!   the nearest multiple of `2^-64` (ties to even), so the result has at
//!   most `1/2` ulp of rounding error plus the propagated input errors.
//! * Division computes an exact 192-bit dividend, an exact 128-bit quotient
//!   and remainder, then rounds to nearest (ties to even); at most `1/2` ulp.
//! * Square root returns the floor of the exact square root at 64 fractional
//!   bits, i.e. at most one ulp below the true value.
//!
//! An FFT of size `n` performs `log2(n)` layers with one complex product per
//! butterfly; the accumulated absolute error is bounded by
//! `O(log2(n) * max|coefficient| * 2^-64)`. For `n <= 1024` and the Falcon
//! coefficient ranges (Gram-matrix entries below `2^40`), the bound stays
//! below `2^-38`, which is many orders of magnitude below the `q/2` decision
//! margins used by the sampler and by the integer norm checks. The worked
//! bound is in `docs/FN_DSA_FIXED_POINT.md`.
//!
//! # Saturation
//!
//! Inputs that cannot occur in FN-DSA (magnitudes at or beyond `2^63`) are
//! saturated rather than allowed to wrap or panic. The reachable ranges are
//! analysed in the document above, so saturation is unreachable for valid
//! parameters; it exists to keep malformed input from becoming a panic.

/// Fixed-point real with 64 fractional bits.
pub type Fp = i128;

/// Number of fractional bits.
pub const FRAC_BITS: u32 = 64;

/// The value `1`.
pub const ONE: Fp = 1_i128 << FRAC_BITS;

/// The value `0`.
pub const ZERO: Fp = 0;

const LIMB_BITS: u32 = 64;
const DROPPED_MASK: u64 = (1_u64 << 63) - 1;

/// Multiplies two 128-bit unsigned integers into four 64-bit limbs
/// (little-endian).
fn mul_u128(left: u128, right: u128) -> [u64; 4] {
    let a0 = u64::try_from(left & u128::from(u64::MAX)).unwrap_or(0);
    let a1 = u64::try_from(left >> LIMB_BITS).unwrap_or(0);
    let b0 = u64::try_from(right & u128::from(u64::MAX)).unwrap_or(0);
    let b1 = u64::try_from(right >> LIMB_BITS).unwrap_or(0);
    let a = [a0, a1];
    let b = [b0, b1];
    let mut out = [0_u64; 4];
    for i in 0..2_usize {
        let mut carry: u128 = 0;
        for j in 0..2_usize {
            let ai: u128 = u128::from(a.get(i).copied().unwrap_or(0));
            let bj: u128 = u128::from(b.get(j).copied().unwrap_or(0));
            let existing: u128 = u128::from(out.get(i.wrapping_add(j)).copied().unwrap_or(0));
            let product = ai.wrapping_mul(bj);
            let sum = product.wrapping_add(existing).wrapping_add(carry);
            if let Some(slot) = out.get_mut(i.wrapping_add(j)) {
                *slot = u64::try_from(sum & u128::from(u64::MAX)).unwrap_or(0);
            }
            carry = sum >> LIMB_BITS;
        }
        if let Some(slot) = out.get_mut(i.wrapping_add(2)) {
            *slot = u64::try_from(carry).unwrap_or(0);
        }
    }
    out
}

/// Returns the high 64 bits of the 128-bit product `left * right`.
pub(crate) fn mul_high_u64(left: u64, right: u64) -> u64 {
    let product = u128::from(left).wrapping_mul(u128::from(right));
    u64::try_from(product >> LIMB_BITS).unwrap_or(0)
}

/// Converts an unsigned 128-bit value to a signed one, saturating.
fn u128_to_i128_saturating(value: u128) -> i128 {
    if value > i128::MAX as u128 {
        i128::MAX
    } else {
        i128::try_from(value).unwrap_or(i128::MAX)
    }
}

/// Converts a signed 128-bit value to `i64`, saturating.
fn i128_to_i64_saturating(value: i128) -> i64 {
    if value > i128::from(i64::MAX) {
        i64::MAX
    } else if value < i128::from(i64::MIN) {
        i64::MIN
    } else {
        i64::try_from(value).unwrap_or(0)
    }
}

/// Addition (`x + y`), saturating on overflow.
///
/// Branchless: the overflow mask and the saturated value are selected with
/// bitwise operations so the result never depends on a conditional jump.
pub fn fp_add(x: Fp, y: Fp) -> Fp {
    let sum = x.wrapping_add(y);
    let overflow = ((x ^ sum) & (y ^ sum)) >> 127;
    let saturation = i128::MAX.wrapping_add(x >> 127);
    (sum & !overflow) | (saturation & overflow)
}

/// Subtraction (`x - y`), saturating on overflow.
pub fn fp_sub(x: Fp, y: Fp) -> Fp {
    let difference = x.wrapping_sub(y);
    let overflow = ((x ^ y) & (x ^ difference)) >> 127;
    let saturation = i128::MAX.wrapping_add(x >> 127);
    (difference & !overflow) | (saturation & overflow)
}

/// Negation, saturating `i128::MIN` to `i128::MAX`.
pub fn fp_neg(x: Fp) -> Fp {
    let negated = x.wrapping_neg();
    let minimum = 0_i128.wrapping_sub(i128::from(x == i128::MIN));
    (negated & !minimum) | (i128::MAX & minimum)
}

/// Absolute value as an unsigned integer, branchless (including `MIN`).
fn magnitude(x: Fp) -> u128 {
    let mask = x >> 127;
    u128::from_ne_bytes((x ^ mask).wrapping_sub(mask).to_ne_bytes())
}

/// Halves `x` (exact: one extra bit of precision is dropped with truncation
/// towards minus infinity, matching an arithmetic right shift).
pub fn fp_half(x: Fp) -> Fp {
    x >> 1
}

/// Doubles `x`, saturating.
pub fn fp_double(x: Fp) -> Fp {
    x.saturating_mul(2)
}

/// Multiplication with one round-to-nearest-even step at 64 fractional bits.
///
/// Branchless: rounding, overflow saturation and the final sign application
/// are all mask selections.
pub fn fp_mul(x: Fp, y: Fp) -> Fp {
    let sign = (x ^ y) >> 127;
    let product = mul_u128(magnitude(x), magnitude(y));
    let dropped = product.first().copied().unwrap_or(0);
    let mut value = u128::from(product.get(1).copied().unwrap_or(0))
        | (u128::from(product.get(2).copied().unwrap_or(0)) << LIMB_BITS);
    let high = product.get(3).copied().unwrap_or(0);
    let round_bit = u128::from(dropped >> 63);
    let sticky = u128::from((dropped & DROPPED_MASK) != 0);
    let odd = value & 1;
    value = value.wrapping_add(round_bit & (sticky | odd));
    let overflow = i128::from(high != 0) | i128::from(value > i128::MAX as u128);
    let positive = i128::from_ne_bytes(value.to_ne_bytes());
    let signed = (positive ^ sign).wrapping_sub(sign);
    let saturated = i128::MAX.wrapping_add(sign & 1);
    // The barrier stops the optimizer from turning the mask blend back into
    // a conditional branch.
    let overflow_mask = pqcore_ct::optimization_barrier(0_i128.wrapping_sub(overflow));
    signed.wrapping_add(saturated.wrapping_sub(signed) & overflow_mask)
}

/// Squaring, same rounding as [`fp_mul`].
pub fn fp_sqr(x: Fp) -> Fp {
    fp_mul(x, x)
}

/// Division `x / y` with round-to-nearest-even at 64 fractional bits.
///
/// A zero divisor saturates to the largest magnitude with the sign of `x`.
pub fn fp_div(x: Fp, y: Fp) -> Fp {
    if y == 0 {
        return if x < 0 { i128::MIN } else { i128::MAX };
    }
    let negative = (x < 0) ^ (y < 0);
    let ux = x.unsigned_abs();
    let uy = y.unsigned_abs();
    // Dividend is `ux << 64`, a 192-bit value in three limbs.
    let limbs = [
        0_u64,
        u64::try_from(ux & u128::from(u64::MAX)).unwrap_or(0),
        u64::try_from(ux >> LIMB_BITS).unwrap_or(0),
    ];
    let mut remainder: u128 = 0;
    let mut quotient: u128 = 0;
    for index in (0..192_u32).rev() {
        let limb = limbs.get((index / 64) as usize).copied().unwrap_or(0);
        let bit = (limb >> (index % 64)) & 1;
        let overflow = remainder >> 127;
        remainder = (remainder << 1) | u128::from(bit);
        let subtract = overflow != 0 || remainder >= uy;
        if subtract {
            remainder = remainder.wrapping_sub(uy);
            if let Some(set) = 1_u128.checked_shl(index) {
                quotient |= set;
            }
        }
    }
    let half = uy >> 1;
    let round_up = remainder > half || (remainder == half && (uy & 1) == 0 && (quotient & 1) == 1);
    if round_up {
        quotient = quotient.wrapping_add(1);
    }
    if quotient > i128::MAX as u128 {
        return if negative { i128::MIN } else { i128::MAX };
    }
    let signed = i128::try_from(quotient).unwrap_or(i128::MAX);
    if negative {
        signed.saturating_neg()
    } else {
        signed
    }
}

/// Reciprocal `1 / x`, same rounding as [`fp_div`].
pub fn fp_inv(x: Fp) -> Fp {
    fp_div(ONE, x)
}

/// Square root of a non-negative value, rounded down to 64 fractional bits.
///
/// A negative input returns zero; FN-DSA never takes the square root of a
/// negative value (every operand is a squared norm).
pub fn fp_sqrt(x: Fp) -> Fp {
    if x <= 0 {
        return 0;
    }
    let radicand = x.unsigned_abs();
    // Integer square root of `radicand << 64` (192-bit radicand, 96-bit root).
    let mut remainder: u128 = 0;
    let mut root: u128 = 0;
    for index in (0..96_u32).rev() {
        // The radicand is `x << 64`: the lowest 64 bits are zero and the
        // remaining 128 bits are `radicand`.
        let shift = index.wrapping_mul(2);
        let pair = if (64..192).contains(&shift) {
            (radicand >> shift.wrapping_sub(64)) & 0x3
        } else {
            0
        };
        remainder = (remainder << 2) | pair;
        let trial = (root << 2) | 1;
        if remainder >= trial {
            remainder = remainder.wrapping_sub(trial);
            root = (root << 1) | 1;
        } else {
            root <<= 1;
        }
    }
    u128_to_i128_saturating(root)
}

/// Rounds to the nearest integer, ties to even, saturating to `i64`.
pub fn fp_rint(x: Fp) -> i64 {
    let floor = x >> FRAC_BITS;
    let fraction = x & (ONE - 1);
    let half = 1_i128 << (FRAC_BITS - 1);
    let round_up = fraction > half || (fraction == half && (floor & 1) == 1);
    let rounded = if round_up {
        floor.saturating_add(1)
    } else {
        floor
    };
    i128_to_i64_saturating(rounded)
}

/// Truncates towards zero, saturating to `i64`.
pub fn fp_trunc(x: Fp) -> i64 {
    let magnitude = x.unsigned_abs() >> FRAC_BITS;
    let value = u128_to_i128_saturating(magnitude);
    i128_to_i64_saturating(if x < 0 { -value } else { value })
}

/// Floors towards minus infinity, saturating to `i64`.
pub fn fp_floor(x: Fp) -> i64 {
    i128_to_i64_saturating(x >> FRAC_BITS)
}

/// Converts an integer to fixed point.
pub fn fp_of(value: i64) -> Fp {
    i128::from(value).saturating_mul(ONE)
}

/// Computes `value * 2^exponent` with round-to-nearest-even on a right shift.
pub fn fp_scaled(value: i64, exponent: i32) -> Fp {
    let source = i128::from(value);
    let shift = exponent.saturating_add(FRAC_BITS as i32);
    if shift >= 0 {
        let amount = shift as u32;
        if amount >= 128 {
            return if source < 0 { i128::MIN } else { i128::MAX };
        }
        let maximum = i128::MAX >> amount;
        let minimum = i128::MIN >> amount;
        if source > maximum {
            return i128::MAX;
        }
        if source < minimum {
            return i128::MIN;
        }
        return source << amount;
    }
    let amount = shift.unsigned_abs();
    if amount >= 128 {
        return 0;
    }
    let negative = source < 0;
    let magnitude = source.unsigned_abs();
    let mut shifted = magnitude >> amount;
    let dropped = magnitude & ((1_u128 << amount) - 1);
    let half = 1_u128 << (amount - 1);
    if dropped > half || (dropped == half && (shifted & 1) == 1) {
        shifted = shifted.wrapping_add(1);
    }
    let signed = u128_to_i128_saturating(shifted);
    if negative { -signed } else { signed }
}

/// Left shift with saturation.
pub fn fp_shl(x: Fp, shift: u32) -> Fp {
    if shift >= 127 {
        return if x < 0 { i128::MIN } else { i128::MAX };
    }
    let maximum = i128::MAX >> shift;
    let minimum = i128::MIN >> shift;
    if x > maximum {
        i128::MAX
    } else if x < minimum {
        i128::MIN
    } else {
        x << shift
    }
}

/// Rounds `x / 2^amount` to the nearest integer, ties to even.
pub fn fp_round_shift(x: Fp, amount: u32) -> Fp {
    if amount == 0 {
        return x;
    }
    if amount >= 127 {
        return 0;
    }
    let truncated = x >> amount;
    let mask = (1_i128 << amount) - 1;
    let remainder = x & mask;
    let half = 1_i128 << (amount - 1);
    if remainder > half || (remainder == half && (truncated & 1) == 1) {
        truncated.wrapping_add(1)
    } else {
        truncated
    }
}

/// Returns `true` when `x < y`.
pub fn fp_lt(x: Fp, y: Fp) -> bool {
    x < y
}

/// Computes `2^63 * exp(-x) * ccs` for `0 <= x < ln(2)`.
///
/// This is a direct integer port of the FACCT polynomial used by the Falcon
/// reference implementation; all products are 64-bit and keep the high half,
/// so the result is identical for identical inputs.
pub fn fp_expm_p63(x: Fp, ccs: Fp) -> u64 {
    const C: [u64; 13] = [
        0x0000_0004_7411_83A3,
        0x0000_0036_548C_FC06,
        0x0000_024F_DCBF_140A,
        0x0000_171D_939D_E045,
        0x0000_D00C_F58F_6F84,
        0x0006_8068_1CF7_96E3,
        0x002D_82D8_305B_0FEA,
        0x0111_1111_0E06_6FD0,
        0x0555_5555_5507_0F00,
        0x1555_5555_5581_FF00,
        0x4000_0000_0002_B400,
        0x7FFF_FFFF_FFFF_4800,
        0x8000_0000_0000_0000,
    ];
    let mut y = C.first().copied().unwrap_or(0);
    // `trunc(x * 2^63)` for a non-negative value is the stored raw value
    // shifted right by one bit, exactly the integer scaling the reference
    // implementation obtains through binary64.
    let x_bits = u64::try_from(x.unsigned_abs() >> 1).unwrap_or(u64::MAX);
    let z = x_bits.wrapping_shl(1);
    for constant in C.iter().skip(1) {
        let product = mul_high_u64(z, y);
        y = constant.wrapping_sub(product);
    }
    let ccs_bits = u64::try_from(ccs.unsigned_abs() >> 1).unwrap_or(u64::MAX);
    mul_high_u64(ccs_bits.wrapping_shl(1), y)
}

impl crate::real::Real for Fp {
    fn radd(self, other: Self) -> Self {
        fp_add(self, other)
    }

    fn rsub(self, other: Self) -> Self {
        fp_sub(self, other)
    }

    fn rmul(self, other: Self) -> Self {
        fp_mul(self, other)
    }

    fn rdiv(self, other: Self) -> Self {
        fp_div(self, other)
    }

    fn rsqrt(self) -> Self {
        fp_sqrt(self)
    }

    fn rneg(self) -> Self {
        fp_neg(self)
    }

    fn rhalf(self) -> Self {
        fp_half(self)
    }

    fn rdouble(self) -> Self {
        fp_double(self)
    }

    fn rlt(self, other: Self) -> bool {
        fp_lt(self, other)
    }

    fn round(self) -> i64 {
        fp_rint(self)
    }

    fn truncate(self) -> i64 {
        fp_trunc(self)
    }

    fn floor_value(self) -> i64 {
        fp_floor(self)
    }

    fn of_integer(value: i64) -> Self {
        fp_of(value)
    }

    fn scaled_integer(value: i64, exponent: i32) -> Self {
        fp_scaled(value, exponent)
    }

    fn expm_p63(self, ccs: Self) -> u64 {
        fp_expm_p63(self, ccs)
    }

    fn gm(index: usize) -> Self {
        crate::tables::GM_TAB.get(index).copied().unwrap_or(0)
    }

    fn p2(index: usize) -> Self {
        crate::tables::P2_TAB.get(index).copied().unwrap_or(ONE)
    }

    fn inv_sigma(index: usize) -> Self {
        crate::tables::INV_SIGMA.get(index).copied().unwrap_or(ONE)
    }

    fn sigma_min(index: usize) -> Self {
        crate::tables::SIGMA_MIN.get(index).copied().unwrap_or(ONE)
    }

    fn q_value() -> Self {
        crate::tables::Q_FP
    }

    fn inverse_of_q() -> Self {
        crate::tables::INVERSE_OF_Q
    }

    fn inv_2sqrsigma0() -> Self {
        crate::tables::INV_2SQRSIGMA0
    }

    fn log_two() -> Self {
        crate::tables::LOG2
    }

    fn inverse_log_two() -> Self {
        crate::tables::INV_LOG2
    }

    fn bnorm_max() -> Self {
        crate::tables::BNORM_MAX
    }

    fn one() -> Self {
        ONE
    }

    fn zero() -> Self {
        0
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing,
        clippy::unreachable
    )]

    use super::*;

    #[test]
    fn constants_are_exact() {
        assert_eq!(ONE >> FRAC_BITS, 1);
        assert_eq!(fp_of(12_289), 12_289 * ONE);
    }

    #[test]
    fn multiplication_and_division_roundtrip() {
        let a = fp_of(12345);
        let b = fp_of(-678);
        let product = fp_mul(a, b);
        assert_eq!(product, fp_of(12345 * -678));
        assert_eq!(fp_div(product, b), a);
    }

    #[test]
    fn fractional_values_are_accurate() {
        let one_third = fp_div(ONE, fp_of(3));
        // 3 * (1/3) must be 1 to within one ulp.
        let back = fp_mul(one_third, fp_of(3));
        assert!((back - ONE).abs() <= 1);
        let root_two = fp_sqrt(fp_of(2));
        let square = fp_sqr(root_two);
        assert!((square - 2 * ONE).abs() <= 4);
        assert_eq!(fp_sqrt(fp_of(4)), fp_of(2));
        assert_eq!(fp_sqrt(fp_of(9)), fp_of(3));
    }

    #[test]
    fn rounding_helpers_are_consistent() {
        assert_eq!(fp_rint(fp_of(3)), 3);
        assert_eq!(fp_rint(fp_of(-3)), -3);
        assert_eq!(fp_floor(fp_div(fp_of(-7), fp_of(2))), -4);
        assert_eq!(fp_trunc(fp_div(fp_of(-7), fp_of(2))), -3);
        assert_eq!(fp_rint(fp_scaled(3, -1)), 2);
        assert_eq!(fp_rint(fp_scaled(5, -1)), 2);
        assert_eq!(fp_rint(fp_scaled(-3, -1)), -2);
    }

    #[test]
    fn scaled_matches_powers_of_two() {
        assert_eq!(fp_scaled(1, 10), fp_of(1024));
        assert_eq!(fp_scaled(1024, -10), fp_of(1));
        assert_eq!(fp_scaled(3, -1), fp_div(fp_of(3), fp_of(2)));
    }

    #[test]
    fn expm_matches_reference_constant_scale() {
        // exp(0) * (1/2) == 2^62 (the polynomial is exact at zero).
        assert_eq!(fp_expm_p63(0, fp_half(ONE)), 0x4000_0000_0000_0000);
    }

    #[test]
    fn saturation_never_wraps() {
        assert_eq!(fp_mul(i128::MAX, i128::MAX), i128::MAX);
        assert_eq!(fp_mul(i128::MIN, i128::MAX), i128::MIN);
        assert_eq!(fp_add(i128::MAX, 1), i128::MAX);
    }
}
