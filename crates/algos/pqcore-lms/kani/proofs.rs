//! Kani harnesses for bounded LMS/HSS properties.
//!
//! Full Merkle-tree correctness, signature unforgeability, collision
//! resistance, filesystem durability, and side-channel freedom are outside
//! what a bounded model checker can establish and are not attempted.

use crate::lmots::coef;
use crate::params::LmOtsParams;

fn width_max(w: u32) -> u32 {
    match w {
        1 => 1,
        2 => 3,
        4 => 15,
        _ => 255,
    }
}

// REQ: PQC-ALG-004
#[kani::proof]
fn lmots_digits_in_range() {
    let bytes: [u8; 32] = kani::any();
    let w: u32 = kani::any();
    let i: usize = kani::any();
    kani::assume(matches!(w, 1 | 2 | 4 | 8));
    kani::assume(i < 256);
    assert!(u32::from(coef(&bytes, i, w)) <= width_max(w));
}

// REQ: PQC-ALG-004
#[kani::proof]
fn lmots_checksum_no_overflow() {
    // The checksum is sum((2^w - 1) - coef) over n*8/w digits, shifted by ls.
    // Its maximum is digits * (2^w - 1) << ls; prove it fits u16 for every
    // approved (n = 32, w) row so the final cast cannot truncate.
    let rows: [(u32, u32, u32); 4] = [(256, 1, 7), (128, 3, 6), (64, 15, 4), (32, 255, 0)];
    for (digits, max_digit, shift) in rows {
        let bound = digits.wrapping_mul(max_digit).wrapping_shl(shift);
        assert!(bound <= u32::from(u16::MAX));
    }
}

// REQ: PQC-ALG-004
#[cfg(feature = "signing")]
#[kani::proof]
#[kani::unwind(4)]
fn level_counter_never_wraps() {
    let first: u32 = kani::any();
    let second: u32 = kani::any();
    kani::assume(first < 4);
    kani::assume(second < 8);
    let mut index = [0_u32; 8];
    index[0] = first;
    index[1] = second;
    let Ok(counter) = crate::state::LevelCounter::from_index(2, &[2, 3], &index, false) else {
        return;
    };
    match counter.next() {
        Err(_) => {
            // Only the very last index can fail.
            assert!(counter.index().first().copied() == Some(3));
            assert!(counter.index().get(1).copied() == Some(7));
        }
        Ok(next) => {
            let current_pair = (
                counter.index().first().copied().unwrap_or(0),
                counter.index().get(1).copied().unwrap_or(0),
            );
            let next_pair = (
                next.index().first().copied().unwrap_or(0),
                next.index().get(1).copied().unwrap_or(0),
            );
            if next.is_exhausted() {
                assert!(current_pair == (3, 7));
            } else {
                assert!(next_pair > current_pair);
            }
        }
    }
}

// REQ: PQC-ALG-004
#[kani::proof]
fn hss_signature_length_never_overflows() {
    // Maximum encoded HSS signature: L = 8, every LMS signature at its
    // largest approved size, and seven nested public keys.
    let mut total = 4_usize;
    for level in 0..8_usize {
        total = total.saturating_add(9324);
        if level < 7 {
            total = total.saturating_add(56);
        }
    }
    assert!(total <= 75_000);
    assert_eq!(total, 74_988);
}
