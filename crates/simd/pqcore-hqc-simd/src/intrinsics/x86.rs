//! x86_64 PCLMULQDQ carry-less multiplication for the HQC base case.
//!
//! One `pclmulqdq` computes a 64x64 -> 128-bit carry-less product, replacing
//! the 64-iteration bit loop of the portable schoolbook. The result is XORed
//! into the caller's accumulator exactly like the portable version (which is
//! also XOR-accumulating), so outputs are bit-identical.

use core::arch::x86_64::{
    __cpuid, __m128i, _mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_set_epi64x, _mm_srli_si128,
};
use core::sync::atomic::{AtomicU8, Ordering};

/// Cached PCLMULQDQ support: 0 unknown, 1 supported, 2 unsupported.
static PCLMUL: AtomicU8 = AtomicU8::new(0);

/// Returns whether the CPU supports PCLMULQDQ.
pub(super) fn pclmul_supported() -> bool {
    match PCLMUL.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let leaf = __cpuid(1);
            let supported = leaf.ecx & (1 << 1) != 0;
            PCLMUL.store(if supported { 1 } else { 2 }, Ordering::Relaxed);
            supported
        }
    }
}

/// Carry-less 64x64 product of two words as (low, high).
#[target_feature(enable = "pclmulqdq")]
fn product(left: u64, right: u64) -> (u64, u64) {
    let left = _mm_set_epi64x(0, i64::from_ne_bytes(left.to_ne_bytes()));
    let right = _mm_set_epi64x(0, i64::from_ne_bytes(right.to_ne_bytes()));
    let result: __m128i = _mm_clmulepi64_si128(left, right, 0x00);
    let low = _mm_cvtsi128_si64(result);
    let high = _mm_cvtsi128_si64(_mm_srli_si128::<8>(result));
    (
        u64::from_ne_bytes(low.to_ne_bytes()),
        u64::from_ne_bytes(high.to_ne_bytes()),
    )
}

/// XORs the carry-less product of `left` and `right` into `result`.
///
/// # Safety
///
/// The CPU must support PCLMULQDQ and `result` must have at least
/// `left.len() + right.len()` initialized words.
#[target_feature(enable = "pclmulqdq")]
pub(super) unsafe fn schoolbook_xor(result: &mut [u64], left: &[u64], right: &[u64]) {
    for slot in result.iter_mut() {
        *slot = 0;
    }
    for (left_index, left_word) in left.iter().enumerate() {
        for (right_index, right_word) in right.iter().enumerate() {
            let (low, high) = product(*left_word, *right_word);
            let position = left_index.wrapping_add(right_index);
            if let Some(slot) = result.get_mut(position) {
                *slot ^= low;
            }
            if let Some(slot) = result.get_mut(position.wrapping_add(1)) {
                *slot ^= high;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{pclmul_supported, product, schoolbook_xor};

    fn portable(result: &mut [u64], left: &[u64], right: &[u64]) {
        for (left_index, left_word) in left.iter().enumerate() {
            for bit in 0..64_u32 {
                let mask = 0_u64.wrapping_sub((left_word >> bit) & 1);
                let high_shift = 64_u32.wrapping_sub(bit);
                for (right_index, right_word) in right.iter().enumerate() {
                    let position = left_index.wrapping_add(right_index);
                    let low = right_word.wrapping_shl(bit) & mask;
                    let high = if bit == 0 {
                        0
                    } else {
                        right_word.wrapping_shr(high_shift) & mask
                    };
                    if let Some(slot) = result.get_mut(position) {
                        *slot ^= low;
                    }
                    if let Some(slot) = result.get_mut(position.wrapping_add(1)) {
                        *slot ^= high;
                    }
                }
            }
        }
    }

    #[test]
    fn pclmul_detected_on_this_host() {
        assert!(pclmul_supported());
    }

    #[test]
    fn product_matches_bit_loop() {
        if !pclmul_supported() {
            return;
        }
        for left in [
            0_u64,
            1,
            2,
            u64::MAX,
            0x0123_4567_89AB_CDEF,
            0x8000_0000_0000_0000,
        ] {
            for right in [0_u64, 1, 3, u64::MAX, 0x0FED_CBA9_8765_4321] {
                // SAFETY: PCLMULQDQ is supported on this host.
                let (low, high) = unsafe { product(left, right) };
                let mut expected = [0_u64; 2];
                portable(&mut expected, &[left], &[right]);
                assert_eq!([low, high], expected, "left {left} right {right}");
            }
        }
    }

    #[test]
    fn carry_less_product_matches_portable() {
        if !pclmul_supported() {
            return;
        }
        let left = [
            0_u64,
            1,
            u64::MAX,
            0x0123_4567_89AB_CDEF,
            0x8000_0000_0000_0001,
        ];
        let right = [u64::MAX, 0x0FED_CBA9_8765_4321, 2, 0];
        let mut expected = [0_u64; 10];
        portable(&mut expected, &left, &right);
        let mut actual = [0_u64; 10];
        // SAFETY: the host supports PCLMULQDQ and the buffer holds the full
        // product length.
        unsafe { schoolbook_xor(&mut actual, &left, &right) };
        assert_eq!(actual, expected);
    }
}
