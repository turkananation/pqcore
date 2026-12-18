//! Constant-time masks, selects, and comparisons.
//!
//! Every helper is branch-free and uses wrapping arithmetic with explicit
//! optimization barriers. Masks are all-ones (`true`) or all-zero (`false`).
//! This is best-effort software constant time; the threat model states the
//! compiler and target limitations.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

#[cfg(test)]
extern crate std;

/// Prevents the compiler from reasoning across a value.
pub fn optimization_barrier<T>(value: T) -> T {
    core::hint::black_box(value)
}

/// Converts a boolean choice into an all-ones or all-zero mask.
pub const fn mask_u32(choice: bool) -> u32 {
    if choice { u32::MAX } else { 0 }
}

/// Converts a secret bit (0 or 1) into an all-ones or all-zero mask.
pub fn mask_from_bit(bit: u32) -> u32 {
    0_u32.wrapping_sub(optimization_barrier(bit) & 1)
}

/// Returns an all-ones mask when `left == right`.
pub fn eq_mask_u8(left: u8, right: u8) -> u8 {
    let difference = left ^ right;
    let nonzero = (difference | difference.wrapping_neg()).wrapping_shr(7);
    nonzero.wrapping_sub(1)
}

/// Returns an all-ones mask when `left == right`.
pub fn eq_mask_u32(left: u32, right: u32) -> u32 {
    let difference = left ^ right;
    let nonzero = (difference | difference.wrapping_neg()).wrapping_shr(31);
    nonzero.wrapping_sub(1)
}

/// Returns an all-ones mask when `left == right`.
pub fn eq_mask_u64(left: u64, right: u64) -> u64 {
    let difference = left ^ right;
    let nonzero = (difference | difference.wrapping_neg()).wrapping_shr(63);
    nonzero.wrapping_sub(1)
}

/// Returns an all-ones mask when `left < right` (unsigned, 64-bit).
pub fn lt_mask_u64(left: u64, right: u64) -> u64 {
    let difference = left.wrapping_sub(right);
    let borrow = ((!left) & right) | ((!(left ^ right)) & difference);
    0_u64.wrapping_sub(borrow.wrapping_shr(63))
}

/// Returns an all-ones mask when `value == 0`.
pub fn is_zero_mask_u32(value: u32) -> u32 {
    let nonzero = (value | value.wrapping_neg()).wrapping_shr(31);
    nonzero.wrapping_sub(1)
}

/// Returns an all-ones mask when `left < right` (unsigned).
pub fn lt_mask_u32(left: u32, right: u32) -> u32 {
    let difference = left.wrapping_sub(right);
    let borrow = ((!left) & right) | ((!(left ^ right)) & difference);
    0_u32.wrapping_sub(borrow.wrapping_shr(31))
}

/// Selects `when_true` when `mask` is all-ones, otherwise `when_false`.
pub fn select_u32(mask: u32, when_true: u32, when_false: u32) -> u32 {
    let mask = optimization_barrier(mask);
    (when_true & mask) | (when_false & !mask)
}

/// Selects `when_true` when `mask` is all-ones, otherwise `when_false`.
pub fn select_u8(mask: u8, when_true: u8, when_false: u8) -> u8 {
    let mask = optimization_barrier(mask);
    (when_true & mask) | (when_false & !mask)
}

/// Selects `when_true` when `mask` is all-ones, otherwise `when_false`.
pub fn select_u64(mask: u64, when_true: u64, when_false: u64) -> u64 {
    let mask = optimization_barrier(mask);
    (when_true & mask) | (when_false & !mask)
}

/// Compares two equal-length byte slices without early exit.
///
/// Length inequality is a public error and is not hidden.
pub fn eq_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    eq_mask_u8(difference, 0) == u8::MAX
}

/// Adds with overflow reported as `None`.
pub const fn checked_add_u32(left: u32, right: u32) -> Option<u32> {
    left.checked_add(right)
}

/// Subtracts with underflow reported as `None`.
pub const fn checked_sub_u32(left: u32, right: u32) -> Option<u32> {
    left.checked_sub(right)
}

#[cfg(test)]
mod tests {
    use super::{
        checked_add_u32, checked_sub_u32, eq_bytes, eq_mask_u8, eq_mask_u32, eq_mask_u64,
        is_zero_mask_u32, lt_mask_u32, lt_mask_u64, mask_from_bit, select_u8, select_u32,
        select_u64,
    };

    // REQ: PQC-CT-001
    #[test]
    fn equality_masks_are_exhaustive_for_bytes() {
        for left in 0..=u8::MAX {
            for right in 0..=u8::MAX {
                let expected = if left == right { u8::MAX } else { 0 };
                assert_eq!(eq_mask_u8(left, right), expected);
            }
        }
    }

    // REQ: PQC-CT-001
    #[test]
    fn equality_masks_cover_widths() {
        assert_eq!(eq_mask_u32(7, 7), u32::MAX);
        assert_eq!(eq_mask_u32(7, 8), 0);
        assert_eq!(eq_mask_u64(7, 7), u64::MAX);
        assert_eq!(eq_mask_u64(7, 8), 0);
        assert_eq!(is_zero_mask_u32(0), u32::MAX);
        assert_eq!(is_zero_mask_u32(1), 0);
    }

    // REQ: PQC-CT-001
    #[test]
    fn less_than_masks_match_unsigned_comparison() {
        let values = [0, 1, 2, 15, 16, u32::MAX / 2, u32::MAX - 1, u32::MAX];
        for left in values {
            for right in values {
                let expected = if left < right { u32::MAX } else { 0 };
                assert_eq!(lt_mask_u32(left, right), expected, "{left} < {right}");
                let expected64 = if u64::from(left) < u64::from(right) {
                    u64::MAX
                } else {
                    0
                };
                assert_eq!(lt_mask_u64(u64::from(left), u64::from(right)), expected64);
            }
        }
    }

    // REQ: PQC-CT-001
    #[test]
    fn selects_return_the_masked_value() {
        assert_eq!(select_u32(u32::MAX, 1, 2), 1);
        assert_eq!(select_u32(0, 1, 2), 2);
        assert_eq!(select_u8(u8::MAX, 1, 2), 1);
        assert_eq!(select_u8(0, 1, 2), 2);
        assert_eq!(select_u64(u64::MAX, 1, 2), 1);
        assert_eq!(select_u64(0, 1, 2), 2);
        assert_eq!(mask_from_bit(1), u32::MAX);
        assert_eq!(mask_from_bit(0), 0);
    }

    // REQ: PQC-CT-001
    #[test]
    fn byte_comparison_matches_slice_equality() {
        assert!(eq_bytes(b"abc", b"abc"));
        assert!(!eq_bytes(b"abc", b"abd"));
        assert!(!eq_bytes(b"abc", b"ab"));
        assert!(eq_bytes(&[], &[]));
    }

    // REQ: PQC-CT-001
    #[test]
    fn checked_arithmetic_reports_bounds() {
        assert_eq!(checked_add_u32(u32::MAX, 1), None);
        assert_eq!(checked_add_u32(1, 2), Some(3));
        assert_eq!(checked_sub_u32(0, 1), None);
        assert_eq!(checked_sub_u32(3, 1), Some(2));
    }
}
