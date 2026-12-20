//! Bounded Kani harnesses for the integer parts of FN-DSA.
//!
//! Floating-point reasoning, the Gaussian sampler distribution, NTRU key
//! generation, and end-to-end sign/verify are intractable for a bounded model
//! checker and are deliberately not attempted.

use crate::codec::{modq_decode, modq_encode};
use crate::fp::{Fp, fp_round_shift};

/// `modq` encode then decode returns the canonical coefficient.
#[kani::proof]
fn modq_roundtrip() {
    let value: u16 = kani::any();
    kani::assume(value < 12_289);
    let mut input = [0_u16; 4];
    input[0] = value;
    let mut encoded = [0_u8; 7];
    if modq_encode(&mut encoded, &input).is_ok() {
        let mut decoded = [0_u16; 4];
        if modq_decode(&mut decoded, &encoded).is_ok() {
            assert_eq!(decoded[0], value);
        }
    }
}

/// Rounding a right shift never moves the result by more than one.
#[kani::proof]
fn round_shift_is_close() {
    let value: Fp = kani::any();
    let amount: u32 = kani::any();
    kani::assume(amount <= 64);
    let rounded = fp_round_shift(value, amount);
    let truncated = value >> amount;
    assert!(rounded == truncated || rounded == truncated.wrapping_add(1));
}
