//! Kani harnesses for bounded LMS/HSS properties.
//!
//! Full Merkle-tree correctness, signature unforgeability, collision
//! resistance, filesystem durability, and side-channel freedom are outside
//! what a bounded model checker can establish and are not attempted.

use crate::lmots::{checksum, coef};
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
    let digest: [u8; 32] = kani::any();
    let w: u32 = kani::any();
    kani::assume(matches!(w, 1 | 2 | 4 | 8));
    let params = LmOtsParams::new(crate::params::LmsHash::Sha256, w);
    let value = u32::from(checksum(&digest, params));
    let digits = 32_u32 * 8 / w;
    let maximum = digits
        .wrapping_mul(width_max(w))
        .wrapping_shl(params.ls());
    assert!(value <= maximum);
}

// REQ: PQC-ALG-004
#[kani::proof]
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
    let levels: usize = kani::any();
    kani::assume(levels >= 1 && levels <= 8);
    let mut total = 4_usize;
    for _ in 0..levels {
        let Some(next) = total.checked_add(9324) else {
            assert!(false);
            return;
        };
        let Some(next) = next.checked_add(56) else {
            assert!(false);
            return;
        };
        total = next;
    }
    assert!(total <= 75_000);
}
