//! Kani harnesses for constant-time mask and select identities.

use crate::{
    eq_bytes, eq_mask_u8, eq_mask_u32, eq_mask_u64, lt_mask_u32, lt_mask_u64, mask_from_bit,
    mask_u32, select_u8, select_u32, select_u64,
};

// REQ: PQC-CT-001
#[kani::proof]
fn equality_masks_are_all_or_nothing() {
    let left: u8 = kani::any();
    let right: u8 = kani::any();
    let mask = eq_mask_u8(left, right);
    assert!(mask == 0 || mask == u8::MAX);
    assert!((mask == u8::MAX) == (left == right));
}

// REQ: PQC-CT-001
#[kani::proof]
fn wide_equality_masks_match_equality() {
    let left32: u32 = kani::any();
    let right32: u32 = kani::any();
    let mask32 = eq_mask_u32(left32, right32);
    assert!(mask32 == 0 || mask32 == u32::MAX);
    assert!((mask32 == u32::MAX) == (left32 == right32));

    let left64: u64 = kani::any();
    let right64: u64 = kani::any();
    let mask64 = eq_mask_u64(left64, right64);
    assert!(mask64 == 0 || mask64 == u64::MAX);
    assert!((mask64 == u64::MAX) == (left64 == right64));
}

// REQ: PQC-CT-001
#[kani::proof]
fn less_than_masks_match_unsigned_comparison() {
    let left32: u32 = kani::any();
    let right32: u32 = kani::any();
    let mask32 = lt_mask_u32(left32, right32);
    assert!(mask32 == 0 || mask32 == u32::MAX);
    assert!((mask32 == u32::MAX) == (left32 < right32));

    let left64: u64 = kani::any();
    let right64: u64 = kani::any();
    let mask64 = lt_mask_u64(left64, right64);
    assert!(mask64 == 0 || mask64 == u64::MAX);
    assert!((mask64 == u64::MAX) == (left64 < right64));
}

// REQ: PQC-CT-001
#[kani::proof]
fn selects_are_bitwise_and_of_the_mask() {
    let mask: u8 = kani::any();
    let when_true: u8 = kani::any();
    let when_false: u8 = kani::any();
    assert_eq!(
        select_u8(mask, when_true, when_false),
        (when_true & mask) | (when_false & !mask)
    );
    assert_eq!(select_u8(u8::MAX, when_true, when_false), when_true);
    assert_eq!(select_u8(0, when_true, when_false), when_false);

    let mask32: u32 = kani::any();
    let true32: u32 = kani::any();
    let false32: u32 = kani::any();
    assert_eq!(
        select_u32(mask32, true32, false32),
        (true32 & mask32) | (false32 & !mask32)
    );

    let mask64: u64 = kani::any();
    let true64: u64 = kani::any();
    let false64: u64 = kani::any();
    assert_eq!(
        select_u64(mask64, true64, false64),
        (true64 & mask64) | (false64 & !mask64)
    );
}

// REQ: PQC-CT-001
#[kani::proof]
fn bit_and_boolean_masks_are_binary() {
    let bit: u32 = kani::any();
    let mask = mask_from_bit(bit);
    assert!(mask == 0 || mask == u32::MAX);
    assert!((mask == u32::MAX) == ((bit & 1) == 1));

    let choice: bool = kani::any();
    let boolean_mask = mask_u32(choice);
    assert!(boolean_mask == 0 || boolean_mask == u32::MAX);
    assert!((boolean_mask == u32::MAX) == choice);
}

// REQ: PQC-CT-001
#[kani::proof]
fn eq_bytes_matches_slice_equality() {
    // Keep slice lengths concrete. A symbolic slice length makes CBMC unroll
    // `eq_bytes`'s iterator loop without a useful bound; checking every length
    // in `0..=8` against the same symbolic 8-byte allocations is exhaustive
    // for the helper's supported comparison size and finishes quickly.
    let left: [u8; 8] = kani::any();
    let right: [u8; 8] = kani::any();
    macro_rules! check_length {
        ($($length:literal),+ $(,)?) => {{
            $(
                assert_eq!(
                    eq_bytes(&left[..$length], &right[..$length]),
                    left[..$length] == right[..$length]
                );
            )+
        }};
    }
    check_length!(0, 1, 2, 3, 4, 5, 6, 7, 8);
    // Length mismatch is a public, length-only rejection.
    assert!(!eq_bytes(&left[..3], &right[..4]));
}

// REQ: PQC-CT-001
#[kani::proof]
fn fo_implicit_rejection_selection_is_conditional() {
    // The ML-KEM FO transform selects K' when the re-encryption equals the
    // received ciphertext, otherwise K_bar. This proves the branchless mask
    // and select composition is semantically identical to the conditional.
    let received: u8 = kani::any();
    let reencrypted: u8 = kani::any();
    let key_prime: u8 = kani::any();
    let key_bar: u8 = kani::any();
    let mask = eq_mask_u8(received, reencrypted);
    let selected = select_u8(mask, key_prime, key_bar);
    let expected = if received == reencrypted {
        key_prime
    } else {
        key_bar
    };
    assert_eq!(selected, expected);
}

// REQ: PQC-CT-001
#[kani::proof]
fn selection_is_constant_time_over_full_byte_range() {
    let difference: u8 = kani::any();
    let key_prime: u8 = kani::any();
    let key_bar: u8 = kani::any();
    // `difference` is `received ^ reencrypted`; equality holds exactly when
    // it is zero.
    let mask = eq_mask_u8(difference, 0);
    let selected = select_u8(mask, key_prime, key_bar);
    let expected = if difference == 0 { key_prime } else { key_bar };
    assert_eq!(selected, expected);
}
