//! x86_64 AVX2 ML-KEM polynomial kernels.
//!
//! The vector arithmetic reproduces the portable kernel exactly:
//!
//! - multiplication uses two 16-bit Montgomery reductions with `R = 2^16`
//!   and `R^2 mod q`, which yields the unique canonical residue `a*b mod q`;
//! - reduction uses the same two-step Montgomery reduction, exact for every
//!   `u16` input;
//! - addition and subtraction reproduce the portable 32-bit `caddq`/`csubq`
//!   result, including the wrapped-sum carry case, so they are exact for
//!   arbitrary `u16` inputs and not just canonical coefficients.

use core::sync::atomic::{AtomicU8, Ordering};

use core::arch::x86_64::{
    __cpuid, __cpuid_count, __m128i, __m256i, _mm_loadu_si128, _mm256_add_epi16, _mm256_add_epi32,
    _mm256_and_si256, _mm256_andnot_si256, _mm256_blend_epi16, _mm256_cmpeq_epi16,
    _mm256_loadu_si256, _mm256_madd_epi16, _mm256_max_epu16, _mm256_min_epu16, _mm256_mulhi_epu16,
    _mm256_mullo_epi16, _mm256_mullo_epi32, _mm256_or_si256, _mm256_packus_epi32, _mm256_set_m128i,
    _mm256_set1_epi16, _mm256_set1_epi32, _mm256_shuffle_epi8, _mm256_srai_epi16,
    _mm256_srai_epi32, _mm256_storeu_si256, _mm256_sub_epi16, _mm256_sub_epi32, _xgetbv,
};

use crate::GAMMAS;

/// ML-KEM modulus as a signed 16-bit value.
const Q16: i16 = 3329;
/// ML-KEM modulus as a 32-bit value.
const Q32: i32 = 3329;
/// `q^-1 mod 2^16` (the bit pattern of `-3327`).
const QINV16: i16 = -3327;
/// `q^-1 mod 2^16` widened.
const QINV32: i32 = 62_209;
/// `2^32 mod q`.
const R2_16: i16 = 1353;
/// `2^32 mod q` widened.
const R2_32: i32 = 1353;

/// Byte mask that duplicates each adjacent `u16` inside every 128-bit lane.
const DUPLICATE_MASK: [u8; 32] = [
    0, 1, 0, 1, 2, 3, 2, 3, 4, 5, 4, 5, 6, 7, 6, 7, 8, 9, 8, 9, 10, 11, 10, 11, 12, 13, 12, 13, 14,
    15, 14, 15,
];
/// Byte mask that swaps adjacent `u16` pairs inside every 128-bit lane.
const SWAP_MASK: [u8; 32] = [
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14,
    15, 12, 13,
];
/// Byte mask that interleaves the two 4-element halves of each 128-bit lane.
const INTERLEAVE_MASK: [u8; 32] = [
    0, 1, 8, 9, 2, 3, 10, 11, 4, 5, 12, 13, 6, 7, 14, 15, 0, 1, 8, 9, 2, 3, 10, 11, 4, 5, 12, 13,
    6, 7, 14, 15,
];

/// Reads the extended control register 0.
///
/// # Safety
///
/// The CPU must have `XSAVE`/`OSXSAVE` enabled and the OS must have enabled
/// the XMM/YMM state, otherwise the `XGETBV` instruction faults.
#[target_feature(enable = "xsave")]
unsafe fn read_xcr0() -> u64 {
    // SAFETY: the caller guarantees OSXSAVE is set, so XGETBV is available.
    unsafe { _xgetbv(0) }
}

/// Returns whether the CPU and operating system support AVX2.
/// Cached AVX2 support: 0 unknown, 1 supported, 2 unsupported.
static AVX2: AtomicU8 = AtomicU8::new(0);

/// Returns whether the CPU and operating system support AVX2.
///
/// The CPUID/XGETBV probe is cached because kernels query support once per
/// butterfly block and CPUID is a serializing instruction.
pub(super) fn avx2_supported() -> bool {
    match AVX2.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let supported = detect_avx2();
            AVX2.store(if supported { 1 } else { 2 }, Ordering::Relaxed);
            supported
        }
    }
}

fn detect_avx2() -> bool {
    // SAFETY: CPUID is available on every x86_64 CPU, and XGETBV is executed
    // only after CPUID reports OSXSAVE.
    unsafe {
        let leaf1 = __cpuid(1);
        if leaf1.ecx & (1 << 27) == 0 || leaf1.ecx & (1 << 28) == 0 {
            return false;
        }
        if read_xcr0() & 0x6 != 0x6 {
            return false;
        }
        let leaf7 = __cpuid_count(7, 0);
        leaf7.ebx & (1 << 5) != 0
    }
}

#[target_feature(enable = "avx2")]
fn broadcast(value: u16) -> __m256i {
    _mm256_set1_epi16(i16::from_ne_bytes(value.to_ne_bytes()))
}

#[target_feature(enable = "avx2")]
fn constant_dup_mask() -> __m256i {
    // SAFETY: DUPLICATE_MASK is 32 initialized bytes and the load has no
    // alignment requirement.
    unsafe { _mm256_loadu_si256(DUPLICATE_MASK.as_ptr().cast()) }
}

#[target_feature(enable = "avx2")]
fn constant_swap_mask() -> __m256i {
    // SAFETY: SWAP_MASK is 32 initialized bytes and the load has no alignment
    // requirement.
    unsafe { _mm256_loadu_si256(SWAP_MASK.as_ptr().cast()) }
}

#[target_feature(enable = "avx2")]
fn constant_interleave_mask() -> __m256i {
    // SAFETY: INTERLEAVE_MASK is 32 initialized bytes and the load has no
    // alignment requirement.
    unsafe { _mm256_loadu_si256(INTERLEAVE_MASK.as_ptr().cast()) }
}

/// One 16-bit Montgomery reduction of a 32-bit product.
#[target_feature(enable = "avx2")]
fn montgomery_mul(a: __m256i, b: __m256i) -> __m256i {
    let low = _mm256_mullo_epi16(a, b);
    let high = _mm256_mulhi_epu16(a, b);
    let factor = _mm256_mullo_epi16(low, _mm256_set1_epi16(QINV16));
    let quotient = _mm256_mulhi_epu16(factor, _mm256_set1_epi16(Q16));
    _mm256_sub_epi16(high, quotient)
}

/// Maps a signed 16-bit residue into `[0, q)`.
#[target_feature(enable = "avx2")]
fn caddq(value: __m256i) -> __m256i {
    let mask = _mm256_srai_epi16(value, 15);
    _mm256_add_epi16(value, _mm256_and_si256(mask, _mm256_set1_epi16(Q16)))
}

/// Canonical `a * b mod q`.
#[target_feature(enable = "avx2")]
fn mul_mod(a: __m256i, b: __m256i) -> __m256i {
    // The first reduction may return a negative representative. Lift it into
    // [0, q) before the second reduction: the 16-bit Montgomery identity is
    // exact for a non-negative 32-bit product, and lifting preserves the
    // residue.
    let product = caddq(montgomery_mul(a, b));
    let scaled = montgomery_mul(product, _mm256_set1_epi16(R2_16));
    caddq(scaled)
}

/// Exact `a + b` with the portable kernel's `csubq` semantics on 16 bits.
#[target_feature(enable = "avx2")]
fn add_mod(a: __m256i, b: __m256i) -> __m256i {
    let sum = _mm256_add_epi16(a, b);
    let equal = _mm256_cmpeq_epi16(sum, a);
    let at_most = _mm256_cmpeq_epi16(_mm256_min_epu16(sum, a), sum);
    let carry = _mm256_andnot_si256(equal, at_most);
    let at_least_q = _mm256_cmpeq_epi16(_mm256_max_epu16(sum, _mm256_set1_epi16(Q16)), sum);
    let condition = _mm256_or_si256(carry, at_least_q);
    _mm256_sub_epi16(sum, _mm256_and_si256(condition, _mm256_set1_epi16(Q16)))
}

/// Exact `a - b` with the portable kernel's `caddq` semantics on 16 bits.
#[target_feature(enable = "avx2")]
fn sub_mod(a: __m256i, b: __m256i) -> __m256i {
    let difference = _mm256_sub_epi16(a, b);
    let equal = _mm256_cmpeq_epi16(a, b);
    let at_most = _mm256_cmpeq_epi16(_mm256_min_epu16(a, b), a);
    let borrow = _mm256_andnot_si256(equal, at_most);
    _mm256_add_epi16(difference, _mm256_and_si256(borrow, _mm256_set1_epi16(Q16)))
}

/// One 32-bit Montgomery reduction, returning a signed residue.
#[target_feature(enable = "avx2")]
fn montgomery_mul32(value: __m256i) -> __m256i {
    let factor = _mm256_mullo_epi32(value, _mm256_set1_epi32(QINV32));
    let factor = _mm256_and_si256(factor, _mm256_set1_epi32(0xFFFF));
    let product = _mm256_mullo_epi32(factor, _mm256_set1_epi32(Q32));
    let difference = _mm256_sub_epi32(value, product);
    _mm256_srai_epi32(difference, 16)
}

/// Maps a signed 32-bit residue into `[0, q)`.
#[target_feature(enable = "avx2")]
fn caddq32(value: __m256i) -> __m256i {
    let mask = _mm256_srai_epi32(value, 31);
    _mm256_add_epi32(value, _mm256_and_si256(mask, _mm256_set1_epi32(Q32)))
}

/// Exact `value mod q` for a non-negative 32-bit value, in 32-bit lanes.
#[target_feature(enable = "avx2")]
fn reduce32(value: __m256i) -> __m256i {
    let first = caddq32(montgomery_mul32(value));
    let scaled = _mm256_mullo_epi32(first, _mm256_set1_epi32(R2_32));
    caddq32(montgomery_mul32(scaled))
}

/// # Safety
///
/// `chunk` must point to 16 initialized `u16` values.
#[target_feature(enable = "avx2")]
unsafe fn load(chunk: &[u16; 16]) -> __m256i {
    // SAFETY: 16 u16 values are 32 readable bytes and the load is unaligned.
    unsafe { _mm256_loadu_si256(chunk.as_ptr().cast()) }
}

/// # Safety
///
/// `chunk` must point to 16 writable `u16` values.
#[target_feature(enable = "avx2")]
unsafe fn store(chunk: &mut [u16; 16], value: __m256i) {
    // SAFETY: 16 u16 values are 32 writable bytes and the store is unaligned.
    unsafe { _mm256_storeu_si256(chunk.as_mut_ptr().cast(), value) };
}

/// ML-KEM forward butterfly block.
///
/// # Safety
///
/// The CPU must support AVX2, and `even`/`odd` must be equal-length non-empty
/// multiples of 16.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn butterfly_forward(even: &mut [u16], odd: &mut [u16], zeta: u16) {
    let zeta = broadcast(zeta);
    for (low_chunk, high_chunk) in even
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(odd.as_chunks_mut::<16>().0.iter_mut())
    {
        // SAFETY: both chunks are 16-element u16 buffers.
        let low = unsafe { load(low_chunk) };
        // SAFETY: both chunks are 16-element u16 buffers.
        let high = unsafe { load(high_chunk) };
        let product = mul_mod(zeta, high);
        let new_low = add_mod(low, product);
        let new_high = sub_mod(low, product);
        // SAFETY: both chunks are 16-element u16 buffers.
        unsafe { store(low_chunk, new_low) };
        // SAFETY: both chunks are 16-element u16 buffers.
        unsafe { store(high_chunk, new_high) };
    }
}

/// ML-KEM inverse butterfly block.
///
/// # Safety
///
/// The CPU must support AVX2, and `even`/`odd` must be equal-length non-empty
/// multiples of 16.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn butterfly_inverse(even: &mut [u16], odd: &mut [u16], zeta: u16) {
    let zeta = broadcast(zeta);
    for (low_chunk, high_chunk) in even
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(odd.as_chunks_mut::<16>().0.iter_mut())
    {
        // SAFETY: both chunks are 16-element u16 buffers.
        let low = unsafe { load(low_chunk) };
        // SAFETY: both chunks are 16-element u16 buffers.
        let high = unsafe { load(high_chunk) };
        let sum = add_mod(low, high);
        let product = mul_mod(zeta, sub_mod(high, low));
        // SAFETY: both chunks are 16-element u16 buffers.
        unsafe { store(low_chunk, sum) };
        // SAFETY: both chunks are 16-element u16 buffers.
        unsafe { store(high_chunk, product) };
    }
}

/// Reduces every coefficient into `[0, q)`.
///
/// # Safety
///
/// The CPU must support AVX2 and `poly` must be a multiple of 16 `u16` values.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn reduce(poly: &mut [u16]) {
    let one = _mm256_set1_epi16(1);
    let r2 = _mm256_set1_epi16(R2_16);
    for chunk in poly.as_chunks_mut::<16>().0 {
        // SAFETY: the chunk is a 16-element u16 buffer.
        let value = unsafe { load(chunk) };
        let first = caddq(montgomery_mul(value, one));
        let reduced = caddq(montgomery_mul(first, r2));
        // SAFETY: the chunk is a 16-element u16 buffer.
        unsafe { store(chunk, reduced) };
    }
}

/// Adds `addend` coefficient-wise.
///
/// # Safety
///
/// The CPU must support AVX2 and both slices must be equal-length multiples
/// of 16.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn add_assign(poly: &mut [u16], addend: &[u16]) {
    for (chunk, other) in poly
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(addend.as_chunks::<16>().0.iter())
    {
        // SAFETY: both chunks are 16-element u16 buffers.
        let value = unsafe { load(chunk) };
        // SAFETY: both chunks are 16-element u16 buffers.
        let other = unsafe { load(other) };
        // SAFETY: the chunk is a 16-element u16 buffer.
        let sum = add_mod(value, other);
        // SAFETY: the chunk is a 16-element u16 buffer.
        unsafe { store(chunk, sum) };
    }
}

/// Subtracts `subtrahend` coefficient-wise.
///
/// # Safety
///
/// The CPU must support AVX2 and both slices must be equal-length multiples
/// of 16.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn sub_assign(poly: &mut [u16], subtrahend: &[u16]) {
    for (chunk, other) in poly
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(subtrahend.as_chunks::<16>().0.iter())
    {
        // SAFETY: both chunks are 16-element u16 buffers.
        let value = unsafe { load(chunk) };
        // SAFETY: both chunks are 16-element u16 buffers.
        let other = unsafe { load(other) };
        // SAFETY: the chunk is a 16-element u16 buffer.
        let difference = sub_mod(value, other);
        // SAFETY: the chunk is a 16-element u16 buffer.
        unsafe { store(chunk, difference) };
    }
}

/// Scales every coefficient by `factor`.
///
/// # Safety
///
/// The CPU must support AVX2 and `poly` must be a multiple of 16 `u16` values.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn scale(poly: &mut [u16], factor: u16) {
    let factor = broadcast(factor);
    for chunk in poly.as_chunks_mut::<16>().0 {
        // SAFETY: the chunk is a 16-element u16 buffer.
        let value = unsafe { load(chunk) };
        // SAFETY: the chunk is a 16-element u16 buffer.
        let scaled = mul_mod(value, factor);
        // SAFETY: the chunk is a 16-element u16 buffer.
        unsafe { store(chunk, scaled) };
    }
}

/// Adds `left * right` into `accumulator` in the NTT domain.
///
/// # Safety
///
/// The CPU must support AVX2 and all three slices must be 256 `u16` values.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn base_mul_add(accumulator: &mut [u16], left: &[u16], right: &[u16]) {
    let dup_mask = constant_dup_mask();
    let swap_mask = constant_swap_mask();
    let interleave_mask = constant_interleave_mask();
    for (((output, left), right), gamma) in accumulator
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(left.as_chunks::<16>().0.iter())
        .zip(right.as_chunks::<16>().0.iter())
        .zip(GAMMAS.as_chunks::<8>().0.iter())
    {
        // SAFETY: every operand is a 16-element u16 buffer.
        let left_vector = unsafe { load(left) };
        // SAFETY: every operand is a 16-element u16 buffer.
        let right_vector = unsafe { load(right) };
        // SAFETY: every operand is a 16-element u16 buffer.
        let accumulator_vector = unsafe { load(output) };
        // SAFETY: the gamma chunk is 8 u16 values (16 readable bytes).
        let gamma_vector = unsafe { _mm_loadu_si128(gamma.as_ptr().cast::<__m128i>()) };
        let gamma_vector = _mm256_set_m128i(gamma_vector, gamma_vector);
        let gamma_vector = _mm256_shuffle_epi8(gamma_vector, dup_mask);

        // `left_scaled` keeps the even coefficients and replaces each odd
        // coefficient with `odd * gamma mod q`.
        let odd_products = mul_mod(left_vector, gamma_vector);
        let left_scaled = _mm256_blend_epi16(left_vector, odd_products, 0xAA);
        let first = _mm256_madd_epi16(left_scaled, right_vector);
        let swapped = _mm256_shuffle_epi8(right_vector, swap_mask);
        let second = _mm256_madd_epi16(left_vector, swapped);

        let first = reduce32(first);
        let second = reduce32(second);
        let packed = _mm256_packus_epi32(first, second);
        let interleaved = _mm256_shuffle_epi8(packed, interleave_mask);
        let sum = _mm256_add_epi16(accumulator_vector, interleaved);
        // SAFETY: every operand is a 16-element u16 buffer.
        unsafe { store(output, sum) };
    }
}

#[cfg(test)]
mod tests {
    use super::{
        add_mod, avx2_supported, butterfly_forward, load, mul_mod, reduce, store, sub_mod,
    };
    use pqcore_math::mlkem::{Q, field_add, field_mul, field_sub};

    #[test]
    fn avx2_detected_on_this_host() {
        assert!(avx2_supported());
    }

    #[test]
    fn vector_modular_arithmetic_matches_scalar() {
        if !avx2_supported() {
            return;
        }
        let mut left = [0_u16; 16];
        let mut right = [0_u16; 16];
        for (index, slot) in left.iter_mut().enumerate() {
            let value = u16::try_from(index.wrapping_mul(197).wrapping_add(1)).unwrap_or(0);
            *slot = value;
        }
        right.fill(Q.wrapping_sub(1));
        let right_tail = [0_u16, 1, 2, 3, 4, 5, 6, 7];
        for (slot, value) in right.iter_mut().skip(8).zip(right_tail) {
            *slot = value;
        }
        // SAFETY: both buffers are 16 initialized u16 values and AVX2 is present.
        let a = unsafe { load(&left) };
        // SAFETY: both buffers are 16 initialized u16 values and AVX2 is present.
        let b = unsafe { load(&right) };
        // SAFETY: AVX2 is present on this host.
        let added = unsafe { add_mod(a, b) };
        // SAFETY: AVX2 is present on this host.
        let subtracted = unsafe { sub_mod(a, b) };
        // SAFETY: AVX2 is present on this host.
        let multiplied = unsafe { mul_mod(a, b) };
        let mut added_out = [0_u16; 16];
        let mut subtracted_out = [0_u16; 16];
        let mut multiplied_out = [0_u16; 16];
        // SAFETY: all buffers are 16-element u16 arrays and AVX2 is present.
        unsafe { store(&mut added_out, added) };
        // SAFETY: all buffers are 16-element u16 arrays and AVX2 is present.
        unsafe { store(&mut subtracted_out, subtracted) };
        // SAFETY: all buffers are 16-element u16 arrays and AVX2 is present.
        unsafe { store(&mut multiplied_out, multiplied) };
        for index in 0..16 {
            let (Some(&x), Some(&y)) = (left.get(index), right.get(index)) else {
                continue;
            };
            assert_eq!(added_out.get(index), Some(&field_add(x, y)), "add {x} {y}");
            assert_eq!(
                subtracted_out.get(index),
                Some(&field_sub(x, y)),
                "sub {x} {y}"
            );
            assert_eq!(
                multiplied_out.get(index),
                Some(&field_mul(x, y)),
                "mul {x} {y}"
            );
        }
    }

    #[test]
    fn reduce_matches_scalar_for_every_byte_pattern() {
        if !avx2_supported() {
            return;
        }
        let mut poly = [0_u16; 256];
        for (index, slot) in poly.iter_mut().enumerate() {
            let value = u16::try_from(index.wrapping_mul(257).wrapping_add(13)).unwrap_or(0);
            *slot = value;
        }
        let expected = poly;
        // SAFETY: 256 initialized u16 values and AVX2 is present.
        unsafe { reduce(&mut poly) };
        for (value, original) in poly.iter().zip(expected.iter()) {
            assert_eq!(
                *value,
                pqcore_math::mlkem::barrett_reduce(i32::from(*original))
            );
        }
    }

    #[test]
    fn butterfly_matches_scalar() {
        if !avx2_supported() {
            return;
        }
        let mut even = [0_u16; 16];
        let mut odd = [0_u16; 16];
        for index in 0..16 {
            if let Some(slot) = even.get_mut(index) {
                *slot = u16::try_from(index.wrapping_mul(31).wrapping_add(5)).unwrap_or(0);
            }
            if let Some(slot) = odd.get_mut(index) {
                *slot = u16::try_from(index.wrapping_mul(17).wrapping_add(9)).unwrap_or(0);
            }
        }
        let mut expected_even = even;
        let mut expected_odd = odd;
        let zeta = 1729_u16;
        for index in 0..16 {
            let (Some(low), Some(high)) =
                (expected_even.get_mut(index), expected_odd.get_mut(index))
            else {
                continue;
            };
            let product = field_mul(zeta, *high);
            let current = *low;
            *high = field_sub(current, product);
            *low = field_add(current, product);
        }
        // SAFETY: both slices are 16 initialized u16 values and AVX2 is present.
        unsafe { butterfly_forward(&mut even, &mut odd, zeta) };
        assert_eq!(even, expected_even);
        assert_eq!(odd, expected_odd);
    }
}
