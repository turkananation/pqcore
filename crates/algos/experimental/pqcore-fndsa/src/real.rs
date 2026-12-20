//! Real-number abstraction over the two integer-only representations.
//!
//! Signing uses [`crate::fp::Fp`] fixed point (fast, 64 fractional bits).
//! Key generation uses [`crate::softfloat::SoftF64`], an integer-only
//! binary64 emulation with the dynamic range the NTRU solver needs. Both
//! implement [`Real`], and the FFT is generic over it.

/// A real number implemented with integer-only arithmetic.
pub trait Real: Copy + Default {
    /// Addition.
    fn radd(self, other: Self) -> Self;
    /// Subtraction.
    fn rsub(self, other: Self) -> Self;
    /// Multiplication.
    fn rmul(self, other: Self) -> Self;
    /// Division.
    fn rdiv(self, other: Self) -> Self;
    /// Square root of a non-negative value.
    fn rsqrt(self) -> Self;
    /// Negation.
    fn rneg(self) -> Self;
    /// Halving.
    fn rhalf(self) -> Self;
    /// Doubling.
    fn rdouble(self) -> Self;
    /// Strict comparison.
    fn rlt(self, other: Self) -> bool;
    /// Rounds to the nearest integer, ties to even.
    fn round(self) -> i64;
    /// Truncates towards zero.
    fn truncate(self) -> i64;
    /// Floors towards minus infinity.
    fn floor_value(self) -> i64;
    /// Converts an integer.
    fn of_integer(value: i64) -> Self;
    /// Computes `value * 2^exponent`.
    fn scaled_integer(value: i64, exponent: i32) -> Self;
    /// Computes `2^63 * exp(-self) * ccs` for `0 <= self < ln(2)`.
    fn expm_p63(self, ccs: Self) -> u64;
    /// FFT twiddle factor.
    fn gm(index: usize) -> Self;
    /// Inverse-FFT power of two.
    fn p2(index: usize) -> Self;
    /// `1/sigma` for a degree.
    fn inv_sigma(index: usize) -> Self;
    /// `sigma_min` for a degree.
    fn sigma_min(index: usize) -> Self;
    /// The modulus `q` as a real.
    fn q_value() -> Self;
    /// `1/q`.
    fn inverse_of_q() -> Self;
    /// `1/(2*sigma_0^2)`.
    fn inv_2sqrsigma0() -> Self;
    /// `ln(2)`.
    fn log_two() -> Self;
    /// `1/ln(2)`.
    fn inverse_log_two() -> Self;
    /// Key-generation norm bound.
    fn bnorm_max() -> Self;
    /// The value one.
    fn one() -> Self;
    /// The value zero.
    fn zero() -> Self;
}
