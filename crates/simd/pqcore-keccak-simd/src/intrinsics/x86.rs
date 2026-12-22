//! x86_64 AVX2 four-buffer Keccak-f\[1600\] kernel.
//!
//! Four independent states are transposed into 25 YMM lane vectors and all 24
//! rounds run on the lane vectors. This is the classic four-way Keccak
//! structure: `theta`, `rho`/`pi`, and `chi` become element-wise vector
//! operations, and `iota` xors the round constant into lane 0.

use core::sync::atomic::{AtomicU8, Ordering};

use core::arch::x86_64::{
    __cpuid, __cpuid_count, __m256i, _mm256_andnot_si256, _mm256_loadu_si256, _mm256_or_si256,
    _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_slli_epi64, _mm256_srli_epi64,
    _mm256_storeu_si256, _mm256_xor_si256, _xgetbv,
};

use super::LANES;
use crate::ROUND_CONSTANTS;

/// Rotates each 64-bit lane left by a compile-time amount.
macro_rules! rotl {
    ($value:expr, 0) => {
        $value
    };
    ($value:expr, $amount:literal) => {
        _mm256_or_si256(
            _mm256_slli_epi64($value, $amount),
            _mm256_srli_epi64($value, 64 - $amount),
        )
    };
}

/// Reads the extended control register 0.
///
/// # Safety
///
/// The CPU must have `XSAVE`/`OSXSAVE` enabled and the OS must have enabled
/// the XMM/YMM state, otherwise the `XGETBV` instruction faults. Callers check
/// CPUID leaf 1 first.
#[target_feature(enable = "xsave")]
unsafe fn read_xcr0() -> u64 {
    // SAFETY: the caller guarantees OSXSAVE is set, so XGETBV is available.
    unsafe { _xgetbv(0) }
}

/// Returns whether the CPU and operating system support AVX2.
///
/// In a `no_std` crate `is_x86_feature_detected!` is unavailable, so this
/// performs the same checks directly: CPUID leaf 1 for `OSXSAVE`/`AVX`, XCR0
/// for the XMM/YMM state, and CPUID leaf 7 for AVX2.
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
fn xor(first: __m256i, second: __m256i) -> __m256i {
    _mm256_xor_si256(first, second)
}

#[target_feature(enable = "avx2")]
fn xor5(
    first: __m256i,
    second: __m256i,
    third: __m256i,
    fourth: __m256i,
    fifth: __m256i,
) -> __m256i {
    xor(xor(xor(xor(first, second), third), fourth), fifth)
}

#[target_feature(enable = "avx2")]
fn chi_lane(first: __m256i, second: __m256i, third: __m256i) -> __m256i {
    _mm256_xor_si256(first, _mm256_andnot_si256(second, third))
}

#[rustfmt::skip]
#[target_feature(enable = "avx2")]
fn theta(lanes: [__m256i; LANES]) -> [__m256i; LANES] {
    let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24] = lanes;
    let c0 = xor5(l0, l5, l10, l15, l20);
    let c1 = xor5(l1, l6, l11, l16, l21);
    let c2 = xor5(l2, l7, l12, l17, l22);
    let c3 = xor5(l3, l8, l13, l18, l23);
    let c4 = xor5(l4, l9, l14, l19, l24);
    let d0 = xor(c4, rotl!(c1, 1));
    let d1 = xor(c0, rotl!(c2, 1));
    let d2 = xor(c1, rotl!(c3, 1));
    let d3 = xor(c2, rotl!(c4, 1));
    let d4 = xor(c3, rotl!(c0, 1));
    [xor(l0, d0), xor(l1, d1), xor(l2, d2), xor(l3, d3), xor(l4, d4),
     xor(l5, d0), xor(l6, d1), xor(l7, d2), xor(l8, d3), xor(l9, d4),
     xor(l10, d0), xor(l11, d1), xor(l12, d2), xor(l13, d3), xor(l14, d4),
     xor(l15, d0), xor(l16, d1), xor(l17, d2), xor(l18, d3), xor(l19, d4),
     xor(l20, d0), xor(l21, d1), xor(l22, d2), xor(l23, d3), xor(l24, d4)]
}

#[rustfmt::skip]
#[target_feature(enable = "avx2")]
fn rho_pi(lanes: [__m256i; LANES]) -> [__m256i; LANES] {
    let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24] = lanes;
    [l0, rotl!(l6, 44), rotl!(l12, 43), rotl!(l18, 21), rotl!(l24, 14),
     rotl!(l3, 28), rotl!(l9, 20), rotl!(l10, 3), rotl!(l16, 45), rotl!(l22, 61),
     rotl!(l1, 1), rotl!(l7, 6), rotl!(l13, 25), rotl!(l19, 8), rotl!(l20, 18),
     rotl!(l4, 27), rotl!(l5, 36), rotl!(l11, 10), rotl!(l17, 15), rotl!(l23, 56),
     rotl!(l2, 62), rotl!(l8, 55), rotl!(l14, 39), rotl!(l15, 41), rotl!(l21, 2)]
}

#[rustfmt::skip]
#[target_feature(enable = "avx2")]
fn chi(lanes: [__m256i; LANES]) -> [__m256i; LANES] {
    let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24] = lanes;
    [chi_lane(l0, l1, l2), chi_lane(l1, l2, l3), chi_lane(l2, l3, l4), chi_lane(l3, l4, l0), chi_lane(l4, l0, l1),
     chi_lane(l5, l6, l7), chi_lane(l6, l7, l8), chi_lane(l7, l8, l9), chi_lane(l8, l9, l5), chi_lane(l9, l5, l6),
     chi_lane(l10, l11, l12), chi_lane(l11, l12, l13), chi_lane(l12, l13, l14), chi_lane(l13, l14, l10), chi_lane(l14, l10, l11),
     chi_lane(l15, l16, l17), chi_lane(l16, l17, l18), chi_lane(l17, l18, l19), chi_lane(l18, l19, l15), chi_lane(l19, l15, l16),
     chi_lane(l20, l21, l22), chi_lane(l21, l22, l23), chi_lane(l22, l23, l24), chi_lane(l23, l24, l20), chi_lane(l24, l20, l21)]
}

#[target_feature(enable = "avx2")]
fn iota(lanes: [__m256i; LANES], round_constant: u64) -> [__m256i; LANES] {
    let [
        l0,
        l1,
        l2,
        l3,
        l4,
        l5,
        l6,
        l7,
        l8,
        l9,
        l10,
        l11,
        l12,
        l13,
        l14,
        l15,
        l16,
        l17,
        l18,
        l19,
        l20,
        l21,
        l22,
        l23,
        l24,
    ] = lanes;
    let constant = _mm256_set1_epi64x(i64::from_ne_bytes(round_constant.to_ne_bytes()));
    [
        xor(l0, constant),
        l1,
        l2,
        l3,
        l4,
        l5,
        l6,
        l7,
        l8,
        l9,
        l10,
        l11,
        l12,
        l13,
        l14,
        l15,
        l16,
        l17,
        l18,
        l19,
        l20,
        l21,
        l22,
        l23,
        l24,
    ]
}

#[target_feature(enable = "avx2")]
fn round(lanes: [__m256i; LANES], round_constant: u64) -> [__m256i; LANES] {
    iota(chi(rho_pi(theta(lanes))), round_constant)
}

/// Permutes four independent states held lane-major in `flat`.
///
/// # Safety
///
/// The CPU and OS must support AVX2 (see [`avx2_supported`]) and `flat` must
/// be exactly `LANES * 4` initialized `u64` values.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn permute4(flat: &mut [u64]) {
    let (groups, remainder) = flat.as_chunks_mut::<4>();
    if groups.len() != LANES || !remainder.is_empty() {
        return;
    }
    let mut state = [_mm256_setzero_si256(); LANES];
    for (slot, group) in state.iter_mut().zip(groups.iter()) {
        // SAFETY: `group` is a [u64; 4], i.e. 32 readable bytes, and
        // `_mm256_loadu_si256` has no alignment requirement.
        *slot = unsafe { _mm256_loadu_si256(group.as_ptr().cast()) };
    }
    for constant in ROUND_CONSTANTS {
        state = round(state, constant);
    }
    for (group, value) in groups.iter_mut().zip(state.iter()) {
        // SAFETY: `group` is a [u64; 4], i.e. 32 writable bytes, and
        // `_mm256_storeu_si256` has no alignment requirement.
        unsafe { _mm256_storeu_si256(group.as_mut_ptr().cast(), *value) };
    }
}

#[cfg(test)]
mod tests {
    use super::{avx2_supported, permute4};
    use pqcore_hash::keccak::{State, keccak_f1600};

    fn seed() -> State {
        core::array::from_fn(|index| {
            u64::try_from(index.wrapping_add(1))
                .unwrap_or(0)
                .wrapping_mul(0x0102_0304_0506_0708)
        })
    }

    #[test]
    fn avx2_detected_on_this_host() {
        assert!(avx2_supported());
    }

    #[test]
    fn avx2_matches_scalar_for_four_copies() {
        if !avx2_supported() {
            return;
        }
        let input = seed();
        let mut flat = [0_u64; 100];
        for (lane, group) in flat.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let value = input.get(lane).copied().unwrap_or(0);
            *group = [value; 4];
        }
        // SAFETY: the host supports AVX2 and the buffer is 100 initialized u64s.
        unsafe { permute4(&mut flat) };
        let mut expected = input;
        keccak_f1600(&mut expected);
        for (lane, group) in flat.as_chunks::<4>().0.iter().enumerate() {
            let want = expected.get(lane).copied().unwrap_or(0);
            for value in group {
                assert_eq!(*value, want, "lane {lane}");
            }
        }
    }
}
