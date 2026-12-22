//! aarch64 NEON ML-KEM polynomial kernels.
//!
//! The vector arithmetic reproduces the portable kernel exactly, mirroring the
//! AVX2 module: two-step 16-bit Montgomery multiplication for `a*b mod q`,
//! exact reduction for every `u16`, and 16-bit emulation of the portable
//! 32-bit `caddq`/`csubq` for addition and subtraction.
//!
//! NEON is mandatory on aarch64, so the kernels need no runtime detection;
//! the `#[target_feature(enable = "neon")]` attribute is still required by the
//! intrinsic API and every entry point keeps a scalar fallback in the parent
//! module.

use core::arch::aarch64::{
    int32x4_t, uint16x8_t, vaddq_s32, vaddq_u16, vandq_s32, vandq_u16, vbslq_u16, vcgeq_u16,
    vcltq_u16, vcombine_s32, vcombine_u16, vdupq_n_s32, vdupq_n_u16, vdupq_n_u64, vget_low_s16,
    vget_low_s32, vget_low_u16, vld1_u16, vld1q_u16, vmovn_s32, vmull_high_s16, vmull_high_s32,
    vmull_high_u16, vmull_s16, vmull_s32, vmull_u16, vmulq_s32, vmulq_u16, vorrq_u16, vpaddq_s32,
    vreinterpret_u16_s16, vreinterpretq_s16_u16, vreinterpretq_u16_s16, vreinterpretq_u16_u64,
    vrev32q_u16, vshrn_high_n_u32, vshrn_n_s64, vshrn_n_u32, vshrq_n_s16, vshrq_n_s32, vst1q_u16,
    vsubq_s64, vsubq_u16, vzip1_u16, vzip1q_u16, vzip2_u16,
};

/// `q^-1 mod 2^32` for the 32-bit Montgomery helper.
const QINV32: i32 = 62_209;
/// `2^32 mod q` for the 32-bit Montgomery helper.
const R2_32: i32 = 1353;

use crate::GAMMAS;

/// ML-KEM modulus in a 16-bit lane.
const Q16: u16 = 3329;
/// ML-KEM modulus as a 32-bit value.
const Q32: i32 = 3329;
/// `q^-1 mod 2^16`.
const QINV16: u16 = 62_209;
/// `2^32 mod q`.
const R2_16: u16 = 1353;

/// Mask selecting the odd 16-bit lanes.
#[target_feature(enable = "neon")]
fn odd_mask() -> uint16x8_t {
    vreinterpretq_u16_u64(vdupq_n_u64(0xFFFF_0000_FFFF_0000))
}

#[target_feature(enable = "neon")]
fn broadcast(value: u16) -> uint16x8_t {
    vdupq_n_u16(value)
}

/// High 16 bits of the unsigned 16x16 products.
#[target_feature(enable = "neon")]
fn mul_high(left: uint16x8_t, right: uint16x8_t) -> uint16x8_t {
    let low = vmull_u16(vget_low_u16(left), vget_low_u16(right));
    let high = vmull_high_u16(left, right);
    vshrn_high_n_u32(vshrn_n_u32::<16>(low), high, 16)
}

/// One 16-bit Montgomery reduction of a 32-bit product.
#[target_feature(enable = "neon")]
fn montgomery_mul(left: uint16x8_t, right: uint16x8_t) -> uint16x8_t {
    let low = vmulq_u16(left, right);
    let high = mul_high(left, right);
    let factor = vmulq_u16(low, broadcast(QINV16));
    let quotient = mul_high(factor, broadcast(Q16));
    vsubq_u16(high, quotient)
}

/// Maps a signed 16-bit residue into `[0, q)`.
#[target_feature(enable = "neon")]
fn caddq(value: uint16x8_t) -> uint16x8_t {
    let mask = vreinterpretq_u16_s16(vshrq_n_s16::<15>(vreinterpretq_s16_u16(value)));
    vaddq_u16(value, vandq_u16(mask, broadcast(Q16)))
}

/// Canonical `a * b mod q`.
#[target_feature(enable = "neon")]
fn mul_mod(left: uint16x8_t, right: uint16x8_t) -> uint16x8_t {
    // Lift the first signed representative before the second reduction: the
    // 16-bit Montgomery identity is exact for a non-negative 32-bit product.
    let product = caddq(montgomery_mul(left, right));
    caddq(montgomery_mul(product, broadcast(R2_16)))
}

/// Exact `a + b` with the portable kernel's `csubq` semantics on 16 bits.
#[target_feature(enable = "neon")]
fn add_mod(left: uint16x8_t, right: uint16x8_t) -> uint16x8_t {
    let sum = vaddq_u16(left, right);
    let carry = vcltq_u16(sum, left);
    let at_least_q = vcgeq_u16(sum, broadcast(Q16));
    let condition = vorrq_u16(carry, at_least_q);
    vsubq_u16(sum, vandq_u16(condition, broadcast(Q16)))
}

/// Exact `a - b` with the portable kernel's `caddq` semantics on 16 bits.
#[target_feature(enable = "neon")]
fn sub_mod(left: uint16x8_t, right: uint16x8_t) -> uint16x8_t {
    let difference = vsubq_u16(left, right);
    let borrow = vcltq_u16(left, right);
    vaddq_u16(difference, vandq_u16(borrow, broadcast(Q16)))
}

/// One 32-bit Montgomery reduction over four 32-bit lanes.
#[target_feature(enable = "neon")]
fn montgomery_mul32(value: int32x4_t) -> int32x4_t {
    let factor = vmulq_s32(value, vdupq_n_s32(QINV32));
    let factor = vandq_s32(factor, vdupq_n_s32(0xFFFF));
    let quotient_low = vmull_s32(vget_low_s32(factor), vget_low_s32(vdupq_n_s32(Q32)));
    let quotient_high = vmull_high_s32(factor, vdupq_n_s32(Q32));
    let one = vdupq_n_s32(1);
    let value_low = vmull_s32(vget_low_s32(value), vget_low_s32(one));
    let value_high = vmull_high_s32(value, one);
    let reduced_low = vshrn_n_s64::<16>(vsubq_s64(value_low, quotient_low));
    let reduced_high = vshrn_n_s64::<16>(vsubq_s64(value_high, quotient_high));
    vcombine_s32(reduced_low, reduced_high)
}

/// Maps a signed 32-bit residue into `[0, q)`.
#[target_feature(enable = "neon")]
fn caddq32(value: int32x4_t) -> int32x4_t {
    let mask = vshrq_n_s32::<31>(value);
    vaddq_s32(value, vandq_s32(mask, vdupq_n_s32(Q32)))
}

/// Exact `value mod q` for a 32-bit value, in 32-bit lanes.
#[target_feature(enable = "neon")]
fn reduce32(value: int32x4_t) -> int32x4_t {
    let first = caddq32(montgomery_mul32(value));
    let scaled = vmulq_s32(first, vdupq_n_s32(R2_32));
    caddq32(montgomery_mul32(scaled))
}

/// # Safety
///
/// `chunk` must point to 8 initialized `u16` values.
#[target_feature(enable = "neon")]
unsafe fn load(chunk: &[u16; 8]) -> uint16x8_t {
    // SAFETY: 8 u16 values are 16 readable bytes.
    unsafe { vld1q_u16(chunk.as_ptr()) }
}

/// # Safety
///
/// `chunk` must point to 8 writable `u16` values.
#[target_feature(enable = "neon")]
unsafe fn store(chunk: &mut [u16; 8], value: uint16x8_t) {
    // SAFETY: 8 u16 values are 16 writable bytes.
    unsafe { vst1q_u16(chunk.as_mut_ptr(), value) };
}

/// ML-KEM forward butterfly block.
///
/// # Safety
///
/// `even`/`odd` must be equal-length non-empty multiples of 8.
#[target_feature(enable = "neon")]
pub(super) unsafe fn butterfly_forward(even: &mut [u16], odd: &mut [u16], zeta: u16) {
    let zeta = broadcast(zeta);
    for (low_chunk, high_chunk) in even
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(odd.as_chunks_mut::<8>().0.iter_mut())
    {
        // SAFETY: both chunks are 8-element u16 buffers.
        let low = unsafe { load(low_chunk) };
        // SAFETY: both chunks are 8-element u16 buffers.
        let high = unsafe { load(high_chunk) };
        let product = mul_mod(zeta, high);
        let new_low = add_mod(low, product);
        let new_high = sub_mod(low, product);
        // SAFETY: both chunks are 8-element u16 buffers.
        unsafe { store(low_chunk, new_low) };
        // SAFETY: both chunks are 8-element u16 buffers.
        unsafe { store(high_chunk, new_high) };
    }
}

/// ML-KEM inverse butterfly block.
///
/// # Safety
///
/// `even`/`odd` must be equal-length non-empty multiples of 8.
#[target_feature(enable = "neon")]
pub(super) unsafe fn butterfly_inverse(even: &mut [u16], odd: &mut [u16], zeta: u16) {
    let zeta = broadcast(zeta);
    for (low_chunk, high_chunk) in even
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(odd.as_chunks_mut::<8>().0.iter_mut())
    {
        // SAFETY: both chunks are 8-element u16 buffers.
        let low = unsafe { load(low_chunk) };
        // SAFETY: both chunks are 8-element u16 buffers.
        let high = unsafe { load(high_chunk) };
        let sum = add_mod(low, high);
        let product = mul_mod(zeta, sub_mod(high, low));
        // SAFETY: both chunks are 8-element u16 buffers.
        unsafe { store(low_chunk, sum) };
        // SAFETY: both chunks are 8-element u16 buffers.
        unsafe { store(high_chunk, product) };
    }
}

/// Reduces every coefficient into `[0, q)`.
///
/// # Safety
///
/// `poly` must be a multiple of 8 `u16` values.
#[target_feature(enable = "neon")]
pub(super) unsafe fn reduce(poly: &mut [u16]) {
    let one = broadcast(1);
    let r2 = broadcast(R2_16);
    for chunk in poly.as_chunks_mut::<8>().0 {
        // SAFETY: the chunk is an 8-element u16 buffer.
        let value = unsafe { load(chunk) };
        let first = caddq(montgomery_mul(value, one));
        let reduced = caddq(montgomery_mul(first, r2));
        // SAFETY: the chunk is an 8-element u16 buffer.
        unsafe { store(chunk, reduced) };
    }
}

/// Adds `addend` coefficient-wise.
///
/// # Safety
///
/// Both slices must be equal-length multiples of 8.
#[target_feature(enable = "neon")]
pub(super) unsafe fn add_assign(poly: &mut [u16], addend: &[u16]) {
    for (chunk, other) in poly
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(addend.as_chunks::<8>().0.iter())
    {
        // SAFETY: both chunks are 8-element u16 buffers.
        let value = unsafe { load(chunk) };
        // SAFETY: both chunks are 8-element u16 buffers.
        let other = unsafe { load(other) };
        let sum = add_mod(value, other);
        // SAFETY: the chunk is an 8-element u16 buffer.
        unsafe { store(chunk, sum) };
    }
}

/// Subtracts `subtrahend` coefficient-wise.
///
/// # Safety
///
/// Both slices must be equal-length multiples of 8.
#[target_feature(enable = "neon")]
pub(super) unsafe fn sub_assign(poly: &mut [u16], subtrahend: &[u16]) {
    for (chunk, other) in poly
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(subtrahend.as_chunks::<8>().0.iter())
    {
        // SAFETY: both chunks are 8-element u16 buffers.
        let value = unsafe { load(chunk) };
        // SAFETY: both chunks are 8-element u16 buffers.
        let other = unsafe { load(other) };
        let difference = sub_mod(value, other);
        // SAFETY: the chunk is an 8-element u16 buffer.
        unsafe { store(chunk, difference) };
    }
}

/// Scales every coefficient by `factor`.
///
/// # Safety
///
/// `poly` must be a multiple of 8 `u16` values.
#[target_feature(enable = "neon")]
pub(super) unsafe fn scale(poly: &mut [u16], factor: u16) {
    let factor = broadcast(factor);
    for chunk in poly.as_chunks_mut::<8>().0 {
        // SAFETY: the chunk is an 8-element u16 buffer.
        let value = unsafe { load(chunk) };
        let scaled = mul_mod(value, factor);
        // SAFETY: the chunk is an 8-element u16 buffer.
        unsafe { store(chunk, scaled) };
    }
}

/// Adds `left * right` into `accumulator` in the NTT domain.
///
/// # Safety
///
/// All three slices must be 256 `u16` values.
#[target_feature(enable = "neon")]
pub(super) unsafe fn base_mul_add(accumulator: &mut [u16], left: &[u16], right: &[u16]) {
    for (((output, left), right), gamma) in accumulator
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(left.as_chunks::<8>().0.iter())
        .zip(right.as_chunks::<8>().0.iter())
        .zip(GAMMAS.as_chunks::<4>().0.iter())
    {
        // SAFETY: every operand is an 8-element u16 buffer.
        let left_vector = unsafe { load(left) };
        // SAFETY: every operand is an 8-element u16 buffer.
        let right_vector = unsafe { load(right) };
        // SAFETY: every operand is an 8-element u16 buffer.
        let accumulator_vector = unsafe { load(output) };
        // SAFETY: the gamma chunk is 4 u16 values (8 readable bytes).
        let gamma_half = unsafe { vld1_u16(gamma.as_ptr()) };
        let gamma_wide = vcombine_u16(gamma_half, gamma_half);
        let gamma = vzip1q_u16(gamma_wide, gamma_wide);

        let odd_products = mul_mod(left_vector, gamma);
        let left_scaled = vbslq_u16(odd_mask(), odd_products, left_vector);
        let swapped = vrev32q_u16(right_vector);
        let first = pairwise_sum(left_scaled, right_vector);
        let second = pairwise_sum(left_vector, swapped);
        let first = reduce32(first);
        let second = reduce32(second);
        let first = vreinterpret_u16_s16(vmovn_s32(first));
        let second = vreinterpret_u16_s16(vmovn_s32(second));
        let packed = vcombine_u16(vzip1_u16(first, second), vzip2_u16(first, second));
        let sum = vaddq_u16(accumulator_vector, packed);
        // SAFETY: every operand is an 8-element u16 buffer.
        unsafe { store(output, sum) };
    }
}

/// Adjacent pairwise sums of the 16-bit products of two vectors.
#[target_feature(enable = "neon")]
fn pairwise_sum(left: uint16x8_t, right: uint16x8_t) -> int32x4_t {
    let left = vreinterpretq_s16_u16(left);
    let right = vreinterpretq_s16_u16(right);
    vpaddq_s32(
        vmull_s16(vget_low_s16(left), vget_low_s16(right)),
        vmull_high_s16(left, right),
    )
}

#[cfg(test)]
mod tests {
    use super::{add_mod, base_mul_add, load, mul_mod, reduce, store, sub_mod};
    use pqcore_math::mlkem::{
        N, Poly, Q, barrett_reduce, base_mul_add as portable_base_mul_add, field_add, field_mul,
        field_sub,
    };

    fn edge_values() -> [u16; 8] {
        [
            0,
            1,
            2,
            Q.wrapping_sub(1),
            Q.wrapping_sub(2),
            17,
            32_000,
            65_535,
        ]
    }

    #[test]
    fn vector_modular_arithmetic_matches_scalar() {
        let left = edge_values();
        let mut right = edge_values();
        right.reverse();
        // SAFETY: both buffers are 8 initialized u16 values.
        let a = unsafe { load(&left) };
        // SAFETY: both buffers are 8 initialized u16 values.
        let b = unsafe { load(&right) };
        // SAFETY: NEON is part of the aarch64 baseline.
        let added = unsafe { add_mod(a, b) };
        // SAFETY: NEON is part of the aarch64 baseline.
        let subtracted = unsafe { sub_mod(a, b) };
        // SAFETY: NEON is part of the aarch64 baseline.
        let multiplied = unsafe { mul_mod(a, b) };
        let mut added_out = [0_u16; 8];
        let mut subtracted_out = [0_u16; 8];
        let mut multiplied_out = [0_u16; 8];
        // SAFETY: all buffers are 8-element u16 arrays.
        unsafe { store(&mut added_out, added) };
        // SAFETY: all buffers are 8-element u16 arrays.
        unsafe { store(&mut subtracted_out, subtracted) };
        // SAFETY: all buffers are 8-element u16 arrays.
        unsafe { store(&mut multiplied_out, multiplied) };
        for index in 0..8 {
            let (Some(&x), Some(&y)) = (left.get(index), right.get(index)) else {
                continue;
            };
            assert_eq!(added_out.get(index), Some(&field_add(x, y)), "add {x} {y}");
            assert_eq!(
                subtracted_out.get(index),
                Some(&field_sub(x, y)),
                "sub {x} {y}"
            );
            if x < Q && y < Q {
                assert_eq!(
                    multiplied_out.get(index),
                    Some(&field_mul(x, y)),
                    "mul {x} {y}"
                );
            }
        }
    }

    #[test]
    fn reduce_matches_portable_for_every_pattern() {
        let mut poly = [0_u16; 256];
        for (index, slot) in poly.iter_mut().enumerate() {
            *slot = u16::try_from(index.wrapping_mul(257).wrapping_add(13)).unwrap_or(0);
        }
        let expected = poly;
        // SAFETY: 256 initialized u16 values.
        unsafe { reduce(&mut poly) };
        for (value, original) in poly.iter().zip(expected.iter()) {
            assert_eq!(*value, barrett_reduce(i32::from(*original)));
        }
    }

    #[test]
    fn base_mul_add_matches_portable() {
        let mut left = [0_u16; N];
        let mut right = [0_u16; N];
        for index in 0..N {
            if let Some(slot) = left.get_mut(index) {
                *slot = u16::try_from(index.wrapping_mul(7) % usize::from(Q)).unwrap_or(0);
            }
            if let Some(slot) = right.get_mut(index) {
                *slot = u16::try_from(index.wrapping_mul(11) % usize::from(Q)).unwrap_or(0);
            }
        }
        let mut expected: Poly = [0_u16; N];
        portable_base_mul_add(&mut expected, &left, &right);
        let mut actual = [0_u16; N];
        // SAFETY: all three slices are 256 u16 values.
        unsafe { base_mul_add(&mut actual, &left, &right) };
        for (index, (got, want)) in actual.iter().zip(expected.iter()).enumerate() {
            assert_eq!(got, want, "index {index}");
        }
    }
}
