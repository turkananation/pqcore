//! Bit-identical differential tests against the portable scalar kernel.
//!
//! Every kernel operation is compared for all three parameter sets over edge
//! inputs (all-zero, all-ones including unused high bits, single-bit at both
//! ends, alternating, and a deterministic pseudorandom pattern).

use pqcore_hqc::{Hqc128, Hqc192, Hqc256, HqcKernel, HqcParams, PortableHqcKernel};
use pqcore_hqc_simd::SimdHqcKernel;
use pqcore_types::Result;

/// Largest encoded vector in bytes (HQC-256).
const MAX_VEC_BYTES: usize = 7205;
/// Largest code length in bytes (HQC-256).
const MAX_CODE_BYTES: usize = 7200;
/// Number of distinct edge patterns.
const PATTERNS: usize = 6;

/// Fills `buffer` with edge pattern `kind`.
fn fill(buffer: &mut [u8], kind: usize) {
    let length = buffer.len();
    for (index, slot) in buffer.iter_mut().enumerate() {
        *slot = match kind {
            0 => 0,
            1 => 0xFF,
            2 => u8::from(index == 0),
            3 => {
                if index.wrapping_add(1) == length {
                    0x80
                } else {
                    0
                }
            }
            4 => {
                if index.is_multiple_of(2) {
                    0xAA
                } else {
                    0x55
                }
            }
            _ => u8::try_from(index.wrapping_mul(181).wrapping_add(17) & 0xFF).unwrap_or(0),
        };
    }
}

/// Copies `source` into the start of `target`.
fn copy(target: &mut [u8], source: &[u8]) {
    for (slot, value) in target.iter_mut().zip(source.iter()) {
        *slot = *value;
    }
}

fn check_mul<P: HqcParams>() -> Result<()> {
    let portable = PortableHqcKernel::new();
    let lane = SimdHqcKernel::new();
    let vector_bytes = P::N.div_ceil(8);
    let mut left = [0_u8; MAX_VEC_BYTES];
    let mut right = [0_u8; MAX_VEC_BYTES];
    let mut expected = [0_u8; MAX_VEC_BYTES];
    let mut actual = [0_u8; MAX_VEC_BYTES];
    for pattern in 0..PATTERNS {
        fill(left.get_mut(..vector_bytes).unwrap_or(&mut []), pattern);
        fill(
            right.get_mut(..vector_bytes).unwrap_or(&mut []),
            pattern.wrapping_add(1) % PATTERNS,
        );
        let left_slice = left.get(..vector_bytes).unwrap_or(&[]);
        let right_slice = right.get(..vector_bytes).unwrap_or(&[]);
        portable.mul(
            P::N,
            expected.get_mut(..vector_bytes).unwrap_or(&mut []),
            left_slice,
            right_slice,
        )?;
        lane.mul(
            P::N,
            actual.get_mut(..vector_bytes).unwrap_or(&mut []),
            left_slice,
            right_slice,
        )?;
        assert_eq!(expected, actual, "mul pattern {pattern}");
        let bits = P::N1.wrapping_mul(P::N2_BITS);
        portable.mul_truncate(
            P::N,
            expected.get_mut(..vector_bytes).unwrap_or(&mut []),
            left_slice,
            right_slice,
            bits,
        )?;
        lane.mul_truncate(
            P::N,
            actual.get_mut(..vector_bytes).unwrap_or(&mut []),
            left_slice,
            right_slice,
            bits,
        )?;
        assert_eq!(expected, actual, "mul_truncate pattern {pattern}");
    }
    Ok(())
}

fn check_vector_ops<P: HqcParams>() -> Result<()> {
    let portable = PortableHqcKernel::new();
    let lane = SimdHqcKernel::new();
    let vector_bytes = P::N.div_ceil(8);
    let mut left = [0_u8; MAX_VEC_BYTES];
    let mut right = [0_u8; MAX_VEC_BYTES];
    let mut expected = [0_u8; MAX_VEC_BYTES];
    let mut actual = [0_u8; MAX_VEC_BYTES];
    for pattern in 0..PATTERNS {
        fill(left.get_mut(..vector_bytes).unwrap_or(&mut []), pattern);
        fill(
            right.get_mut(..vector_bytes).unwrap_or(&mut []),
            pattern.wrapping_add(2) % PATTERNS,
        );
        let left_slice = left.get(..vector_bytes).unwrap_or(&[]);
        let right_slice = right.get(..vector_bytes).unwrap_or(&[]);
        copy(&mut expected, left_slice);
        copy(&mut actual, left_slice);
        portable.xor_assign(
            expected.get_mut(..vector_bytes).unwrap_or(&mut []),
            right_slice,
        )?;
        lane.xor_assign(
            actual.get_mut(..vector_bytes).unwrap_or(&mut []),
            right_slice,
        )?;
        assert_eq!(expected, actual, "xor pattern {pattern}");
        for amount in [0_usize, 1, P::N.wrapping_div(2), P::N.wrapping_sub(1)] {
            portable.rotate(
                P::N,
                expected.get_mut(..vector_bytes).unwrap_or(&mut []),
                left_slice,
                amount,
            )?;
            lane.rotate(
                P::N,
                actual.get_mut(..vector_bytes).unwrap_or(&mut []),
                left_slice,
                amount,
            )?;
            assert_eq!(expected, actual, "rotate {amount} pattern {pattern}");
        }
    }
    Ok(())
}

fn check_hadamard() -> Result<()> {
    let portable = PortableHqcKernel::new();
    let lane = SimdHqcKernel::new();
    let patterns: [[i32; 128]; 5] = [
        [0; 128],
        [1; 128],
        {
            let mut values = [0_i32; 128];
            for (index, slot) in values.iter_mut().enumerate() {
                *slot = if index.is_multiple_of(2) { 1 } else { -1 };
            }
            values
        },
        {
            let mut values = [0_i32; 128];
            for (index, slot) in values.iter_mut().enumerate() {
                *slot = i32::try_from(index).unwrap_or(0).wrapping_sub(64);
            }
            values
        },
        {
            let mut values = [0_i32; 128];
            for (index, slot) in values.iter_mut().enumerate() {
                *slot = i32::try_from(index.wrapping_mul(37).checked_rem(19).unwrap_or(0))
                    .unwrap_or(0)
                    .wrapping_sub(9);
            }
            values
        },
    ];
    for (pattern, values) in patterns.iter().enumerate() {
        let mut expected = *values;
        let mut actual = *values;
        portable.hadamard(&mut expected)?;
        lane.hadamard(&mut actual)?;
        assert_eq!(expected, actual, "hadamard pattern {pattern}");
    }
    Ok(())
}

fn check_rm_expand<P: HqcParams>() -> Result<()> {
    let portable = PortableHqcKernel::new();
    let lane = SimdHqcKernel::new();
    let mut word = [0_u8; MAX_CODE_BYTES];
    let length = P::N2_BYTES;
    for pattern in 0..PATTERNS {
        fill(word.get_mut(..length).unwrap_or(&mut []), pattern);
        let mut expected = [0_i32; 128];
        let mut actual = [0_i32; 128];
        portable.rm_expand_sum(word.get(..length).unwrap_or(&[]), &mut expected)?;
        lane.rm_expand_sum(word.get(..length).unwrap_or(&[]), &mut actual)?;
        assert_eq!(expected, actual, "expand_sum pattern {pattern}");
    }
    Ok(())
}

fn check_syndromes<P: HqcParams>() -> Result<()> {
    let portable = PortableHqcKernel::new();
    let lane = SimdHqcKernel::new();
    let mut received = [0_u8; 90];
    let length = P::N1;
    let syndrome_length = P::T1.wrapping_mul(2);
    for pattern in 0..PATTERNS {
        fill(received.get_mut(..length).unwrap_or(&mut []), pattern);
        let mut expected = [0_u8; 58];
        let mut actual = [0_u8; 58];
        portable.rs_syndromes(
            received.get(..length).unwrap_or(&[]),
            expected.get_mut(..syndrome_length).unwrap_or(&mut []),
            P::T1,
        )?;
        lane.rs_syndromes(
            received.get(..length).unwrap_or(&[]),
            actual.get_mut(..syndrome_length).unwrap_or(&mut []),
            P::T1,
        )?;
        assert_eq!(expected, actual, "syndromes pattern {pattern}");
    }
    Ok(())
}

#[test]
fn differential_hqc128() -> Result<()> {
    check_mul::<Hqc128>()?;
    check_vector_ops::<Hqc128>()?;
    check_hadamard()?;
    check_rm_expand::<Hqc128>()?;
    check_syndromes::<Hqc128>()?;
    Ok(())
}

#[test]
fn differential_hqc192() -> Result<()> {
    check_mul::<Hqc192>()?;
    check_vector_ops::<Hqc192>()?;
    check_rm_expand::<Hqc192>()?;
    check_syndromes::<Hqc192>()?;
    Ok(())
}

#[test]
fn differential_hqc256() -> Result<()> {
    check_mul::<Hqc256>()?;
    check_vector_ops::<Hqc256>()?;
    check_rm_expand::<Hqc256>()?;
    check_syndromes::<Hqc256>()?;
    Ok(())
}

#[test]
fn kernel_rejects_wrong_lengths() {
    let lane = SimdHqcKernel::new();
    let mut out = [0_u8; 8];
    assert!(lane.mul(17, &mut out, &[0_u8; 3], &[0_u8; 3]).is_err());
    assert!(lane.xor_assign(&mut out, &[0_u8; 3]).is_err());
    assert!(lane.rotate(17, &mut out, &[0_u8; 3], 1).is_err());
    let mut sums = [0_i32; 128];
    assert!(lane.rm_expand_sum(&[0_u8; 15], &mut sums).is_err());
    let mut syndromes = [0_u8; 8];
    assert!(lane.rs_syndromes(&[0_u8; 8], &mut syndromes, 3).is_err());
}

/// Runs the marker-level kernel entry points through both backends and
/// requires byte-identical key pairs, ciphertexts, and shared secrets.
///
/// HQC-128 is the representative set: the kernel differential tests above
/// cover the arithmetic of all three sets, and this test covers the public
/// wiring.
#[test]
fn kem_entry_points_match_portable() -> Result<()> {
    let portable = PortableHqcKernel::new();
    let lane = SimdHqcKernel::new();
    let seed = [0x5A_u8; 32];
    let (public_portable, secret_portable) =
        pqcore_hqc::Hqc128::keygen_derand_with_kernel(&portable, &seed)?;
    let (public_lane, secret_lane) = pqcore_hqc::Hqc128::keygen_derand_with_kernel(&lane, &seed)?;
    assert_eq!(public_portable.as_bytes(), public_lane.as_bytes());
    assert_eq!(
        secret_portable.as_secret_slice(),
        secret_lane.as_secret_slice()
    );

    let message = [0xA5_u8; 16];
    let salt = [0x3C_u8; 16];
    let (ciphertext_portable, shared_portable) = pqcore_hqc::Hqc128::encaps_derand_with_kernel(
        &portable,
        &public_portable,
        &message,
        &salt,
    )?;
    let (ciphertext_lane, shared_lane) =
        pqcore_hqc::Hqc128::encaps_derand_with_kernel(&lane, &public_lane, &message, &salt)?;
    assert_eq!(ciphertext_portable.as_bytes(), ciphertext_lane.as_bytes());
    assert_eq!(
        shared_portable.as_secret_slice(),
        shared_lane.as_secret_slice()
    );

    let decapsulated_portable =
        pqcore_hqc::Hqc128::decaps_with_kernel(&portable, &secret_portable, &ciphertext_portable)?;
    let decapsulated_lane =
        pqcore_hqc::Hqc128::decaps_with_kernel(&lane, &secret_lane, &ciphertext_lane)?;
    assert_eq!(
        decapsulated_portable.as_secret_slice(),
        decapsulated_lane.as_secret_slice()
    );
    assert_eq!(
        decapsulated_portable.as_secret_slice(),
        shared_portable.as_secret_slice()
    );
    Ok(())
}
