//! x86_64 AVX2 ML-DSA polynomial kernels.
//!
//! Coefficients are 32-bit signed residues. Every vector helper performs the
//! same wrapping 32-bit operations as the portable kernel (Montgomery
//! multiplication with `R = 2^32`, Barrett reduction, `caddq`/`csubq`), so
//! the results are bit-identical, not merely congruent.

use core::sync::atomic::{AtomicU8, Ordering};

use core::arch::x86_64::{
    __cpuid, __cpuid_count, __m256i, _mm256_add_epi32, _mm256_and_si256, _mm256_andnot_si256,
    _mm256_blend_epi32, _mm256_loadu_si256, _mm256_mul_epi32, _mm256_mullo_epi32,
    _mm256_set1_epi32, _mm256_set1_epi64x, _mm256_slli_epi64, _mm256_srai_epi32, _mm256_srli_epi64,
    _mm256_storeu_si256, _mm256_sub_epi32, _mm256_sub_epi64, _xgetbv,
};

/// ML-DSA modulus.
const Q32: i32 = 8_380_417;
/// `-q^-1 mod 2^32`.
const QINV32: i32 = 58_728_449;
/// `2^64 mod q`.
const R2_32: i32 = 2_365_951;
/// Barrett rounding constant `2^22`.
const ROUNDING: i32 = 1 << 22;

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
fn modulus() -> __m256i {
    _mm256_set1_epi32(Q32)
}

/// Maps a signed representative into `[0, q)`.
#[target_feature(enable = "avx2")]
fn caddq(value: __m256i) -> __m256i {
    let mask = _mm256_srai_epi32(value, 31);
    _mm256_add_epi32(value, _mm256_and_si256(mask, modulus()))
}

/// Subtracts `q` when the value is at least `q`.
#[target_feature(enable = "avx2")]
fn csubq(value: __m256i) -> __m256i {
    let shifted = _mm256_sub_epi32(value, modulus());
    let negative = _mm256_srai_epi32(shifted, 31);
    _mm256_sub_epi32(value, _mm256_andnot_si256(negative, modulus()))
}

/// Adds two residues modulo `q`, exactly as `add_mod_q` does.
#[target_feature(enable = "avx2")]
fn add_mod(left: __m256i, right: __m256i) -> __m256i {
    csubq(_mm256_add_epi32(caddq(left), caddq(right)))
}

/// Subtracts two residues modulo `q`, exactly as `sub_mod_q` does.
#[target_feature(enable = "avx2")]
fn sub_mod(left: __m256i, right: __m256i) -> __m256i {
    caddq(_mm256_sub_epi32(caddq(left), caddq(right)))
}

/// Barrett reduction, exactly as `reduce32` does.
#[target_feature(enable = "avx2")]
fn reduce32(value: __m256i) -> __m256i {
    let shifted = _mm256_add_epi32(value, _mm256_set1_epi32(ROUNDING));
    let rounded = _mm256_srai_epi32(shifted, 23);
    _mm256_sub_epi32(value, _mm256_mullo_epi32(rounded, modulus()))
}

/// One 64-bit Montgomery reduction over four 64-bit lanes.
///
/// The input is a signed 64-bit product; the output holds the signed 32-bit
/// residue zero-extended in the low half of each 64-bit lane.
#[target_feature(enable = "avx2")]
fn montgomery_reduce(product: __m256i) -> __m256i {
    let factor = _mm256_mullo_epi32(product, _mm256_set1_epi32(QINV32));
    // Signed 32x32->64 multiply: `factor`'s low 32 bits are the signed
    // Montgomery factor, matching the scalar `i64::from(factor)`.
    let quotient = _mm256_mul_epi32(factor, _mm256_set1_epi64x(i64::from(Q32)));
    let difference = _mm256_sub_epi64(product, quotient);
    _mm256_srli_epi64(difference, 32)
}

/// Signed Montgomery product `a * b * 2^-32 mod q` over eight i32 lanes.
#[target_feature(enable = "avx2")]
fn montgomery_product(left: __m256i, right: __m256i) -> __m256i {
    let even = montgomery_reduce(_mm256_mul_epi32(left, right));
    let left_high = _mm256_srli_epi64(left, 32);
    let right_high = _mm256_srli_epi64(right, 32);
    let odd = montgomery_reduce(_mm256_mul_epi32(left_high, right_high));
    _mm256_blend_epi32(even, _mm256_slli_epi64(odd, 32), 0xAA)
}

/// Multiplies two residues modulo `q`, exactly as `mul_mod` does.
#[target_feature(enable = "avx2")]
fn mul_mod(left: __m256i, right: __m256i) -> __m256i {
    let product = montgomery_product(left, right);
    let scaled = montgomery_product(product, _mm256_set1_epi32(R2_32));
    caddq(scaled)
}

/// # Safety
///
/// `chunk` must point to 8 initialized `i32` values.
#[target_feature(enable = "avx2")]
unsafe fn load(chunk: &[i32; 8]) -> __m256i {
    // SAFETY: 8 i32 values are 32 readable bytes and the load is unaligned.
    unsafe { _mm256_loadu_si256(chunk.as_ptr().cast()) }
}

/// # Safety
///
/// `chunk` must point to 8 writable `i32` values.
#[target_feature(enable = "avx2")]
unsafe fn store(chunk: &mut [i32; 8], value: __m256i) {
    // SAFETY: 8 i32 values are 32 writable bytes and the store is unaligned.
    unsafe { _mm256_storeu_si256(chunk.as_mut_ptr().cast(), value) };
}

/// ML-DSA forward butterfly block.
///
/// # Safety
///
/// The CPU must support AVX2, and `even`/`odd` must be equal-length non-empty
/// multiples of 8.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn butterfly_forward(even: &mut [i32], odd: &mut [i32], twiddle: i32) {
    let twiddle = _mm256_set1_epi32(twiddle);
    for (low_chunk, high_chunk) in even
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(odd.as_chunks_mut::<8>().0.iter_mut())
    {
        // SAFETY: both chunks are 8-element i32 buffers.
        let low = unsafe { load(low_chunk) };
        // SAFETY: both chunks are 8-element i32 buffers.
        let high = unsafe { load(high_chunk) };
        let product = mul_mod(twiddle, high);
        let new_low = add_mod(low, product);
        let new_high = sub_mod(low, product);
        // SAFETY: both chunks are 8-element i32 buffers.
        unsafe { store(low_chunk, new_low) };
        // SAFETY: both chunks are 8-element i32 buffers.
        unsafe { store(high_chunk, new_high) };
    }
}

/// ML-DSA inverse butterfly block.
///
/// # Safety
///
/// The CPU must support AVX2, and `even`/`odd` must be equal-length non-empty
/// multiples of 8.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn butterfly_inverse(even: &mut [i32], odd: &mut [i32], twiddle: i32) {
    let twiddle = _mm256_set1_epi32(twiddle);
    for (low_chunk, high_chunk) in even
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(odd.as_chunks_mut::<8>().0.iter_mut())
    {
        // SAFETY: both chunks are 8-element i32 buffers.
        let low = unsafe { load(low_chunk) };
        // SAFETY: both chunks are 8-element i32 buffers.
        let high = unsafe { load(high_chunk) };
        let sum = add_mod(low, high);
        let product = mul_mod(twiddle, sub_mod(low, high));
        // SAFETY: both chunks are 8-element i32 buffers.
        unsafe { store(low_chunk, sum) };
        // SAFETY: both chunks are 8-element i32 buffers.
        unsafe { store(high_chunk, product) };
    }
}

/// Multiplies two polynomials pointwise.
///
/// # Safety
///
/// The CPU must support AVX2 and all three slices must be multiples of 8
/// `i32` values.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn pointwise_mul(output: &mut [i32], left: &[i32], right: &[i32]) {
    for ((out, left), right) in output
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(left.as_chunks::<8>().0.iter())
        .zip(right.as_chunks::<8>().0.iter())
    {
        // SAFETY: every operand is an 8-element i32 buffer.
        let left = unsafe { load(left) };
        // SAFETY: every operand is an 8-element i32 buffer.
        let right = unsafe { load(right) };
        let product = mul_mod(left, right);
        // SAFETY: every operand is an 8-element i32 buffer.
        unsafe { store(out, product) };
    }
}

/// Applies Barrett reduction to every coefficient.
///
/// # Safety
///
/// The CPU must support AVX2 and `poly` must be a multiple of 8 `i32` values.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn reduce(poly: &mut [i32]) {
    for chunk in poly.as_chunks_mut::<8>().0 {
        // SAFETY: the chunk is an 8-element i32 buffer.
        let value = unsafe { load(chunk) };
        // SAFETY: the chunk is an 8-element i32 buffer.
        let result = reduce32(value);
        // SAFETY: the chunk is an 8-element i32 buffer.
        unsafe { store(chunk, result) };
    }
}

/// Applies `caddq` to every coefficient.
///
/// # Safety
///
/// The CPU must support AVX2 and `poly` must be a multiple of 8 `i32` values.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn caddq_poly(poly: &mut [i32]) {
    for chunk in poly.as_chunks_mut::<8>().0 {
        // SAFETY: the chunk is an 8-element i32 buffer.
        let value = unsafe { load(chunk) };
        // SAFETY: the chunk is an 8-element i32 buffer.
        let result = caddq(value);
        // SAFETY: the chunk is an 8-element i32 buffer.
        unsafe { store(chunk, result) };
    }
}

/// Applies `csubq` to every coefficient.
///
/// # Safety
///
/// The CPU must support AVX2 and `poly` must be a multiple of 8 `i32` values.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn csubq_poly(poly: &mut [i32]) {
    for chunk in poly.as_chunks_mut::<8>().0 {
        // SAFETY: the chunk is an 8-element i32 buffer.
        let value = unsafe { load(chunk) };
        // SAFETY: the chunk is an 8-element i32 buffer.
        let result = csubq(value);
        // SAFETY: the chunk is an 8-element i32 buffer.
        unsafe { store(chunk, result) };
    }
}

/// Scales every coefficient by `factor`.
///
/// # Safety
///
/// The CPU must support AVX2 and `poly` must be a multiple of 8 `i32` values.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn scale(poly: &mut [i32], factor: i32) {
    let factor = _mm256_set1_epi32(factor);
    for chunk in poly.as_chunks_mut::<8>().0 {
        // SAFETY: the chunk is an 8-element i32 buffer.
        let value = unsafe { load(chunk) };
        let scaled = mul_mod(value, factor);
        // SAFETY: the chunk is an 8-element i32 buffer.
        unsafe { store(chunk, scaled) };
    }
}

#[cfg(test)]
mod tests {
    use super::{add_mod, avx2_supported, caddq, csubq, load, mul_mod, reduce32, store, sub_mod};
    use pqcore_mldsa::reduce::{
        Q_I32, add_mod_q, caddq as scalar_caddq, csubq as scalar_csubq, mul_mod as scalar_mul_mod,
        reduce32 as scalar_reduce32, sub_mod_q,
    };

    #[test]
    fn avx2_detected_on_this_host() {
        assert!(avx2_supported());
    }

    fn pseudo_poly(seed: u64) -> [i32; 256] {
        let mut state = seed;
        let mut poly = [0_i32; 256];
        for slot in poly.iter_mut() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let word = u32::try_from(state.wrapping_shr(32) & 0xFFFF_FFFF).unwrap_or(0);
            let residue = i32::try_from(
                word.checked_rem(u32::try_from(Q_I32).unwrap_or(1))
                    .unwrap_or(0),
            )
            .unwrap_or(0);
            *slot = residue.wrapping_sub(Q_I32.wrapping_shr(1));
        }
        poly
    }

    #[test]
    fn vector_pointwise_matches_scalar_on_pseudorandom_polynomials() {
        if !avx2_supported() {
            return;
        }
        let left = pseudo_poly(1);
        let right = pseudo_poly(2);
        let mut output = [0_i32; 256];
        // SAFETY: all three buffers are 256 initialized i32 values and AVX2 is present.
        unsafe { super::pointwise_mul(&mut output, &left, &right) };
        for index in 0..256 {
            let (Some(&x), Some(&y), Some(&got)) =
                (left.get(index), right.get(index), output.get(index))
            else {
                continue;
            };
            assert_eq!(got, scalar_mul_mod(x, y), "index {index} x {x} y {y}");
        }
    }

    #[test]
    fn vector_mul_mod_matches_scalar_over_a_grid() {
        if !avx2_supported() {
            return;
        }
        let mut state = 0x1234_5678_9ABC_DEF0_u64;
        for _ in 0..2000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let word_x = u32::try_from(state.wrapping_shr(32) & 0xFFFF_FFFF).unwrap_or(0);
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let word_y = u32::try_from(state.wrapping_shr(32) & 0xFFFF_FFFF).unwrap_or(0);
            let x = i32::from_ne_bytes(word_x.to_ne_bytes());
            let y = i32::from_ne_bytes(word_y.to_ne_bytes());
            let left = [x; 8];
            let right = [y; 8];
            // SAFETY: both buffers are 8 initialized i32 values and AVX2 is present.
            let a = unsafe { load(&left) };
            // SAFETY: both buffers are 8 initialized i32 values and AVX2 is present.
            let b = unsafe { load(&right) };
            // SAFETY: AVX2 is present on this host.
            let got = unsafe { mul_mod(a, b) };
            let mut out = [0_i32; 8];
            // SAFETY: the output is an 8-element i32 buffer and AVX2 is present.
            unsafe { store(&mut out, got) };
            // SAFETY: AVX2 is present on this host.
            let first = unsafe { super::montgomery_product(a, b) };
            let mut first_out = [0_i32; 8];
            // SAFETY: the output is an 8-element i32 buffer and AVX2 is present.
            unsafe { store(&mut first_out, first) };
            let want_first =
                pqcore_mldsa::reduce::montgomery_reduce(i64::from(x).wrapping_mul(i64::from(y)));
            assert_eq!(
                first_out.first().copied(),
                Some(want_first),
                "first {x} {y}"
            );
            let want = scalar_mul_mod(x, y);
            assert_eq!(out.first().copied(), Some(want), "mul {x} {y}");
        }
    }

    #[test]
    fn vector_arithmetic_matches_scalar() {
        if !avx2_supported() {
            return;
        }
        let values = [
            0,
            1,
            -1,
            2,
            -2,
            Q_I32 - 1,
            Q_I32 - 2,
            -Q_I32,
            Q_I32 / 2,
            -(Q_I32 / 2),
            12_345,
            -12_345,
            i32::MAX,
            i32::MIN,
        ];
        let mut left = [0_i32; 8];
        let mut right = [0_i32; 8];
        for (index, slot) in left.iter_mut().enumerate() {
            *slot = values.get(index).copied().unwrap_or(0);
        }
        for (index, slot) in right.iter_mut().enumerate() {
            *slot = values
                .get(index.wrapping_add(7) % values.len())
                .copied()
                .unwrap_or(0);
        }
        // SAFETY: both buffers are 8 initialized i32 values and AVX2 is present.
        let a = unsafe { load(&left) };
        // SAFETY: both buffers are 8 initialized i32 values and AVX2 is present.
        let b = unsafe { load(&right) };
        // SAFETY: AVX2 is present on this host.
        let results = [
            unsafe { add_mod(a, b) },
            unsafe { sub_mod(a, b) },
            unsafe { mul_mod(a, b) },
            unsafe { reduce32(a) },
            unsafe { caddq(a) },
            unsafe { csubq(a) },
        ];
        let mut outputs = [[0_i32; 8]; 6];
        for (output, value) in outputs.iter_mut().zip(results.iter()) {
            // SAFETY: every output is an 8-element i32 buffer and AVX2 is present.
            unsafe { store(output, *value) };
        }
        for index in 0..8 {
            let (Some(&x), Some(&y)) = (left.get(index), right.get(index)) else {
                continue;
            };
            let [add, sub, mul, reduce, canonical, subtract] = outputs
                .each_ref()
                .map(|output| output.get(index).copied().unwrap_or(0));
            assert_eq!(add, add_mod_q(x, y), "add {x} {y}");
            assert_eq!(sub, sub_mod_q(x, y), "sub {x} {y}");
            assert_eq!(mul, scalar_mul_mod(x, y), "mul {x} {y}");
            assert_eq!(reduce, scalar_reduce32(x), "reduce {x}");
            assert_eq!(canonical, scalar_caddq(x), "caddq {x}");
            assert_eq!(subtract, scalar_csubq(x), "csubq {x}");
        }
    }
}
