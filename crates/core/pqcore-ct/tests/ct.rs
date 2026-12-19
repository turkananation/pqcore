//! Constant-time helper tests.

use pqcore_ct::{
    checked_add_u32, checked_sub_u32, eq_bytes, eq_mask_u8, eq_mask_u32, eq_mask_u64,
    is_zero_mask_u32, lt_mask_u32, lt_mask_u64, mask_from_bit, select_u8, select_u32, select_u64,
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
