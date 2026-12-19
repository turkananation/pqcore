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

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

/// Prevents the compiler from reasoning across a value.
pub fn optimization_barrier<T>(value: T) -> T {
    core::hint::black_box(value)
}

/// Converts a boolean choice into an all-ones or all-zero mask without a
/// branch on the choice.
pub fn mask_u32(choice: bool) -> u32 {
    0_u32.wrapping_sub(u32::from(choice))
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
