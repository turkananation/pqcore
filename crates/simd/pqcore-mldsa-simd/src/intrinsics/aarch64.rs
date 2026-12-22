//! aarch64 NEON ML-DSA polynomial kernels.
//!
//! Mirrors the AVX2 module with 128-bit vectors: signed 32-bit Montgomery
//! multiplication with `R = 2^32` (64-bit products for the even and odd
//! lanes), Barrett reduction, and the same wrapping `caddq`/`csubq`
//! composition as the portable kernel, so results are bit-identical.
//!
//! NEON is mandatory on aarch64; the `#[target_feature(enable = "neon")]`
//! attribute is still required by the intrinsic API and the scalar lane code
//! in the parent module remains the fallback.

use core::arch::aarch64::{
    int32x2_t, int32x4_t, int64x2_t, vaddq_s32, vandq_s32, vcombine_s32, vdup_n_s32, vdupq_n_s32,
    vget_low_s32, vld1q_s32, vmovn_s64, vmul_s32, vmull_high_s32, vmull_s32, vmulq_s32, vmvnq_s32,
    vshrn_n_s64, vshrq_n_s32, vst1q_s32, vsubq_s32, vsubq_s64, vzip1_s32, vzip2_s32,
};

/// ML-DSA modulus.
const Q32: i32 = 8_380_417;
/// `-q^-1 mod 2^32`.
const QINV32: i32 = 58_728_449;
/// `2^64 mod q`.
const R2_32: i32 = 2_365_951;
/// Barrett rounding constant `2^22`.
const ROUNDING: i32 = 1 << 22;

/// Maps a signed representative into `[0, q)`.
#[target_feature(enable = "neon")]
fn caddq(value: int32x4_t) -> int32x4_t {
    let mask = vshrq_n_s32::<31>(value);
    vaddq_s32(value, vandq_s32(mask, vdupq_n_s32(Q32)))
}

/// Subtracts `q` when the value is at least `q`.
#[target_feature(enable = "neon")]
fn csubq(value: int32x4_t) -> int32x4_t {
    let shifted = vsubq_s32(value, vdupq_n_s32(Q32));
    let negative = vshrq_n_s32::<31>(shifted);
    let mask = vmvnq_s32(negative);
    vsubq_s32(value, vandq_s32(mask, vdupq_n_s32(Q32)))
}

/// Adds two residues modulo `q`, exactly as `add_mod_q` does.
#[target_feature(enable = "neon")]
fn add_mod(left: int32x4_t, right: int32x4_t) -> int32x4_t {
    csubq(vaddq_s32(caddq(left), caddq(right)))
}

/// Subtracts two residues modulo `q`, exactly as `sub_mod_q` does.
#[target_feature(enable = "neon")]
fn sub_mod(left: int32x4_t, right: int32x4_t) -> int32x4_t {
    caddq(vsubq_s32(caddq(left), caddq(right)))
}

/// Barrett reduction, exactly as `reduce32` does.
#[target_feature(enable = "neon")]
fn reduce32(value: int32x4_t) -> int32x4_t {
    let shifted = vaddq_s32(value, vdupq_n_s32(ROUNDING));
    let rounded = vshrq_n_s32::<23>(shifted);
    vsubq_s32(value, vmulq_s32(rounded, vdupq_n_s32(Q32)))
}

/// One 64-bit Montgomery reduction over two 64-bit lanes.
#[target_feature(enable = "neon")]
fn montgomery_reduce(product: int64x2_t) -> int32x2_t {
    let factor = vmul_s32(vmovn_s64(product), vdup_n_s32(QINV32));
    let quotient = vmull_s32(factor, vdup_n_s32(Q32));
    vshrn_n_s64::<32>(vsubq_s64(product, quotient))
}

/// Signed Montgomery product `a * b * 2^-32 mod q` over four i32 lanes.
#[target_feature(enable = "neon")]
fn montgomery_product(left: int32x4_t, right: int32x4_t) -> int32x4_t {
    let even = montgomery_reduce(vmull_s32(vget_low_s32(left), vget_low_s32(right)));
    let odd = montgomery_reduce(vmull_high_s32(left, right));
    vcombine_s32(vzip1_s32(even, odd), vzip2_s32(even, odd))
}

/// Multiplies two residues modulo `q`, exactly as `mul_mod` does.
#[target_feature(enable = "neon")]
fn mul_mod(left: int32x4_t, right: int32x4_t) -> int32x4_t {
    let product = montgomery_product(left, right);
    let scaled = montgomery_product(product, vdupq_n_s32(R2_32));
    caddq(scaled)
}

/// # Safety
///
/// `chunk` must point to 4 initialized `i32` values.
#[target_feature(enable = "neon")]
unsafe fn load(chunk: &[i32; 4]) -> int32x4_t {
    // SAFETY: 4 i32 values are 16 readable bytes.
    unsafe { vld1q_s32(chunk.as_ptr()) }
}

/// # Safety
///
/// `chunk` must point to 4 writable `i32` values.
#[target_feature(enable = "neon")]
unsafe fn store(chunk: &mut [i32; 4], value: int32x4_t) {
    // SAFETY: 4 i32 values are 16 writable bytes.
    unsafe { vst1q_s32(chunk.as_mut_ptr(), value) };
}

/// ML-DSA forward butterfly block.
///
/// # Safety
///
/// `even`/`odd` must be equal-length non-empty multiples of 4.
#[target_feature(enable = "neon")]
pub(super) unsafe fn butterfly_forward(even: &mut [i32], odd: &mut [i32], twiddle: i32) {
    let twiddle = vdupq_n_s32(twiddle);
    for (low_chunk, high_chunk) in even
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(odd.as_chunks_mut::<4>().0.iter_mut())
    {
        // SAFETY: both chunks are 4-element i32 buffers.
        let low = unsafe { load(low_chunk) };
        // SAFETY: both chunks are 4-element i32 buffers.
        let high = unsafe { load(high_chunk) };
        let product = mul_mod(twiddle, high);
        let new_low = add_mod(low, product);
        let new_high = sub_mod(low, product);
        // SAFETY: both chunks are 4-element i32 buffers.
        unsafe { store(low_chunk, new_low) };
        // SAFETY: both chunks are 4-element i32 buffers.
        unsafe { store(high_chunk, new_high) };
    }
}

/// ML-DSA inverse butterfly block.
///
/// # Safety
///
/// `even`/`odd` must be equal-length non-empty multiples of 4.
#[target_feature(enable = "neon")]
pub(super) unsafe fn butterfly_inverse(even: &mut [i32], odd: &mut [i32], twiddle: i32) {
    let twiddle = vdupq_n_s32(twiddle);
    for (low_chunk, high_chunk) in even
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(odd.as_chunks_mut::<4>().0.iter_mut())
    {
        // SAFETY: both chunks are 4-element i32 buffers.
        let low = unsafe { load(low_chunk) };
        // SAFETY: both chunks are 4-element i32 buffers.
        let high = unsafe { load(high_chunk) };
        let sum = add_mod(low, high);
        let product = mul_mod(twiddle, sub_mod(low, high));
        // SAFETY: both chunks are 4-element i32 buffers.
        unsafe { store(low_chunk, sum) };
        // SAFETY: both chunks are 4-element i32 buffers.
        unsafe { store(high_chunk, product) };
    }
}

/// Multiplies two polynomials pointwise.
///
/// # Safety
///
/// All three slices must be equal-length multiples of 4 `i32` values.
#[target_feature(enable = "neon")]
pub(super) unsafe fn pointwise_mul(output: &mut [i32], left: &[i32], right: &[i32]) {
    for ((out, left), right) in output
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(left.as_chunks::<4>().0.iter())
        .zip(right.as_chunks::<4>().0.iter())
    {
        // SAFETY: every operand is a 4-element i32 buffer.
        let left = unsafe { load(left) };
        // SAFETY: every operand is a 4-element i32 buffer.
        let right = unsafe { load(right) };
        let product = mul_mod(left, right);
        // SAFETY: every operand is a 4-element i32 buffer.
        unsafe { store(out, product) };
    }
}

/// Applies Barrett reduction to every coefficient.
///
/// # Safety
///
/// `poly` must be a multiple of 4 `i32` values.
#[target_feature(enable = "neon")]
pub(super) unsafe fn reduce(poly: &mut [i32]) {
    for chunk in poly.as_chunks_mut::<4>().0 {
        // SAFETY: the chunk is a 4-element i32 buffer.
        let value = unsafe { load(chunk) };
        let reduced = reduce32(value);
        // SAFETY: the chunk is a 4-element i32 buffer.
        unsafe { store(chunk, reduced) };
    }
}

/// Applies `caddq` to every coefficient.
///
/// # Safety
///
/// `poly` must be a multiple of 4 `i32` values.
#[target_feature(enable = "neon")]
pub(super) unsafe fn caddq_poly(poly: &mut [i32]) {
    for chunk in poly.as_chunks_mut::<4>().0 {
        // SAFETY: the chunk is a 4-element i32 buffer.
        let value = unsafe { load(chunk) };
        let canonical = caddq(value);
        // SAFETY: the chunk is a 4-element i32 buffer.
        unsafe { store(chunk, canonical) };
    }
}

/// Applies `csubq` to every coefficient.
///
/// # Safety
///
/// `poly` must be a multiple of 4 `i32` values.
#[target_feature(enable = "neon")]
pub(super) unsafe fn csubq_poly(poly: &mut [i32]) {
    for chunk in poly.as_chunks_mut::<4>().0 {
        // SAFETY: the chunk is a 4-element i32 buffer.
        let value = unsafe { load(chunk) };
        let reduced = csubq(value);
        // SAFETY: the chunk is a 4-element i32 buffer.
        unsafe { store(chunk, reduced) };
    }
}

/// Scales every coefficient by `factor`.
///
/// # Safety
///
/// `poly` must be a multiple of 4 `i32` values.
#[target_feature(enable = "neon")]
pub(super) unsafe fn scale(poly: &mut [i32], factor: i32) {
    let factor = vdupq_n_s32(factor);
    for chunk in poly.as_chunks_mut::<4>().0 {
        // SAFETY: the chunk is a 4-element i32 buffer.
        let value = unsafe { load(chunk) };
        let scaled = mul_mod(value, factor);
        // SAFETY: the chunk is a 4-element i32 buffer.
        unsafe { store(chunk, scaled) };
    }
}
