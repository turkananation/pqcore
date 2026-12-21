//! Bounded Kani harnesses for the HQC building blocks.
//!
//! These proofs cover small instances of the arithmetic and codec. The full
//! duplicated-RM/RS decoder over `n`, the sampler's rejection distribution and
//! termination, the decoding failure rate, and any end-to-end KEM property are
//! intractable for a bounded model checker and are not attempted. Three
//! harnesses were removed because CBMC did not finish them within 300 seconds
//! each: the Hadamard self-inverse property (the transform is fixed at 128
//! points, and even four symbolic entries is too large), the duplicated-RM
//! roundtrip (384-bit expansion plus Hadamard plus peak search), and the
//! peak-search argmax over 128 symbolic coefficients (even bounded to
//! `[-16, 16]`).

use crate::kernel::{HqcKernel, PortableHqcKernel};
use crate::params::SHAPE_128;
use crate::poly::{get_bit, set_bit, truncate_bits};

/// Volatile zeroization over thousands of words is irrelevant to the
/// functional property and is stubbed out; this requires `-Z stubbing`.
fn no_zeroize_u64(_: &mut [u64]) {}

/// A cyclic multiplication by the monomial `X^a` rotates by `a` positions.
#[kani::proof]
#[kani::stub(pqcore_secret::zeroize_volatile_u64, no_zeroize_u64)]
fn mul_by_monomial_rotates() {
    const N: usize = 8;
    let position: usize = kani::any();
    kani::assume(position < N);
    let amount: usize = kani::any();
    kani::assume(amount < N);
    let mut left = [0_u8; 1];
    let mut right = [0_u8; 1];
    let mut out = [0_u8; 1];
    assert!(set_bit(&mut left, position).is_ok());
    assert!(set_bit(&mut right, amount).is_ok());
    let kernel = PortableHqcKernel::new();
    assert!(kernel.mul(N, &mut out, &left, &right).is_ok());
    let expected = position.wrapping_add(amount).checked_rem(N).unwrap_or(0);
    for index in 0..N {
        assert_eq!(get_bit(&out, index), u8::from(index == expected));
    }
}

/// Truncation never leaves a bit set at or beyond the requested length.
#[kani::proof]
fn truncate_bounds() {
    const BITS: usize = 5;
    let value: u8 = kani::any();
    let mut vector = [value; 1];
    assert!(truncate_bits(&mut vector, BITS).is_ok());
    for index in BITS..8 {
        assert_eq!(get_bit(&vector, index), 0);
    }
}

/// Rotating by `r` and then by `n - r` restores the vector.
#[kani::proof]
fn rotate_is_involution() {
    const N: usize = 11;
    let kernel = PortableHqcKernel::new();
    let input: [u8; 2] = [kani::any(), kani::any()];
    let amount: usize = kani::any();
    kani::assume(amount < N);
    let mut forward = [0_u8; 2];
    let mut backward = [0_u8; 2];
    assert!(kernel.rotate(N, &mut forward, &input, amount).is_ok());
    assert!(
        kernel
            .rotate(N, &mut backward, &forward, N.wrapping_sub(amount))
            .is_ok()
    );
    // Bits at or beyond N are outside the vector and are not preserved.
    for index in 0..N {
        assert_eq!(get_bit(&backward, index), get_bit(&input, index));
    }
}

/// Writing a distinct support yields exactly that Hamming weight.
#[kani::proof]
fn write_support_exact_weight() {
    let mut vector = [0_u8; 2];
    let support = [3_u32, 9_u32];
    assert!(crate::poly::write_support(&mut vector, &support, support.len()).is_ok());
    let weight: u32 = vector.iter().map(|byte| u32::from(byte.count_ones())).sum();
    assert_eq!(weight, 2);
}

/// Length validation of all encoded inputs returns a typed error, never panics.
#[kani::proof]
fn length_validation_never_panics() {
    let bytes = [kani::any::<u8>(); 8];
    let length: usize = kani::any();
    kani::assume(length <= bytes.len());
    let slice = bytes.get(..length).unwrap_or(&[]);
    let _ = crate::Hqc128::validate_ciphertext(slice);
    let _ = crate::Hqc128::validate_encapsulation_key(slice);
    let _ = crate::Hqc128::validate_decapsulation_key(slice);
    let shape = SHAPE_128;
    assert_eq!(shape.n1, 46);
}
