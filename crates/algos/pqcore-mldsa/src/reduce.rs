//! Modular arithmetic for ML-DSA (FIPS 204).
//!
//! All reductions are division-free and use wrapping arithmetic with
//! documented bounds. Montgomery reduction uses `R = 2^32`.

/// ML-DSA modulus `q = 2^23 - 2^13 + 1`.
pub const Q: u32 = 8_380_417;
/// `q` as a signed value.
pub const Q_I32: i32 = 8_380_417;
const Q_I64: i64 = 8_380_417;
/// `-q^{-1} mod 2^32`.
const QINV: i32 = 58_728_449;
/// `2^32 mod q`.
pub const R: i32 = 4_193_792;
/// `2^64 mod q`.
pub const R2: i32 = 2_365_951;
/// `256^{-1} mod q`.
pub const INV_256: i32 = 8_347_681;

fn low_i32(value: i64) -> i32 {
    let [b0, b1, b2, b3, _, _, _, _] = value.to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}

/// Montgomery reduction: returns `value * 2^-32 mod q` as a signed residue.
///
/// The result lies in `(-q, q)`. Inputs are bounded by the ML-DSA kernel so
/// the intermediate `i64` cannot overflow.
pub fn montgomery_reduce(value: i64) -> i32 {
    let factor = low_i32(value).wrapping_mul(QINV);
    let difference = value.wrapping_sub(i64::from(factor).wrapping_mul(Q_I64));
    low_i32(difference.wrapping_shr(32))
}

/// Maps a signed representative to `[0, q)`.
///
/// The mask is passed through an optimization barrier so the compiler cannot
/// rewrite the branchless select as a conditional branch on the sign bit.
pub fn caddq(value: i32) -> i32 {
    let mask = pqcore_ct::optimization_barrier(value.wrapping_shr(31));
    value.wrapping_add(mask & Q_I32)
}

/// Subtracts `q` when the value is at least `q`.
///
/// Like [`caddq`], the mask is opaque to the optimizer.
pub fn csubq(value: i32) -> i32 {
    let shifted = value.wrapping_sub(Q_I32);
    let mask = pqcore_ct::optimization_barrier(!shifted.wrapping_shr(31));
    value.wrapping_sub(Q_I32 & mask)
}

/// Reduces with Barrett reduction to a signed representative congruent to
/// `value` modulo `q`.
///
/// For inputs bounded by `|value| <= 2^30` the result satisfies
/// `|result| < q` (proved in `kani/proofs.rs`). It is centered to within one
/// Barrett rounding step, not strictly `(-q/2, q/2]`: boundary values can
/// land one unit outside. The result is not canonical: callers that need
/// `[0, q)` apply [`caddq`]. Keeping the signed form is what makes
/// absolute-value norm checks and signed additions correct.
pub fn reduce32(value: i32) -> i32 {
    let rounded = value.wrapping_add(1_i32.wrapping_shl(22)).wrapping_shr(23);
    value.wrapping_sub(rounded.wrapping_mul(Q_I32))
}

/// Multiplies two residues modulo `q`, returning a canonical value.
pub fn mul_mod(left: i32, right: i32) -> i32 {
    let product = montgomery_reduce(i64::from(left).wrapping_mul(i64::from(right)));
    caddq(montgomery_reduce(
        i64::from(product).wrapping_mul(i64::from(R2)),
    ))
}

/// Adds two residues modulo `q`.
pub fn add_mod_q(left: i32, right: i32) -> i32 {
    csubq(caddq(left).wrapping_add(caddq(right)))
}

/// Subtracts two residues modulo `q`.
pub fn sub_mod_q(left: i32, right: i32) -> i32 {
    caddq(caddq(left).wrapping_sub(caddq(right)))
}
