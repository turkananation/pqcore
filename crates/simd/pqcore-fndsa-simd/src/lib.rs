//! Safe lane-structured backend for FN-DSA.
//!
//! This crate is the backend half of the FN-DSA kernel split. It is
//! `no_std`, allocation-free, `forbid(unsafe_code)`, uses no architecture
//! intrinsics and no assembly. Element-wise operations are written as
//! explicit fixed-width lane groups so a compiler can auto-vectorize them
//! without data-dependent shuffles; the transforms delegate to the portable
//! kernel, whose butterfly layout is already lane-friendly.
//!
//! Every result is bit-identical to [`pqcore_fndsa::kernel::PortableFnDsaKernel`].
//! No speedup is claimed: the backend exists to be differentially tested, and
//! a target that cannot reproduce the portable bits is unsupported rather than
//! allowed to differ.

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

use pqcore_fndsa::fp::{Fp, fp_add, fp_mul, fp_sub};
use pqcore_fndsa::kernel::{FnDsaKernel, PortableFnDsaKernel};
use pqcore_types::{Error, Result};

/// Detail value for a backend length error.
pub const DETAIL_LENGTH: u32 = 0x0F80;

/// Lane width used by the element-wise kernels.
pub const LANES: usize = 4;

/// Lane-structured portable backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct SimdFnDsaKernel {
    portable: PortableFnDsaKernel,
}

impl SimdFnDsaKernel {
    /// Creates the backend.
    pub const fn new() -> Self {
        Self {
            portable: PortableFnDsaKernel,
        }
    }
}

/// Element-wise complex product over four lanes.
fn poly_mul_fft_lanes(a: &mut [Fp], b: &[Fp], logn: u32) -> Result<()> {
    let n = 1_usize
        .checked_shl(logn)
        .ok_or_else(|| Error::invalid_argument(DETAIL_LENGTH))?;
    let half = n >> 1;
    if a.len() != n || b.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut index = 0_usize;
    while index < half {
        let lanes = LANES.min(half.saturating_sub(index));
        for lane in 0..lanes {
            let position = index.wrapping_add(lane);
            let a_re = a.get(position).copied().unwrap_or(0);
            let a_im = a.get(position.wrapping_add(half)).copied().unwrap_or(0);
            let b_re = b.get(position).copied().unwrap_or(0);
            let b_im = b.get(position.wrapping_add(half)).copied().unwrap_or(0);
            let real = fp_sub(fp_mul(a_re, b_re), fp_mul(a_im, b_im));
            let imag = fp_add(fp_mul(a_re, b_im), fp_mul(a_im, b_re));
            if let Some(slot) = a.get_mut(position) {
                *slot = real;
            }
            if let Some(slot) = a.get_mut(position.wrapping_add(half)) {
                *slot = imag;
            }
        }
        index = index.wrapping_add(LANES);
    }
    Ok(())
}

/// Element-wise lane helper for `a += b` or `a -= b`.
fn poly_lane_op(a: &mut [Fp], b: &[Fp], subtract: bool) -> Result<()> {
    if a.len() != b.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    for chunk in 0..a.len().div_ceil(LANES) {
        for lane in 0..LANES {
            let index = chunk.wrapping_mul(LANES).wrapping_add(lane);
            let Some(slot) = a.get_mut(index) else {
                continue;
            };
            let other = b.get(index).copied().unwrap_or(0);
            *slot = if subtract {
                slot.saturating_sub(other)
            } else {
                slot.saturating_add(other)
            };
        }
    }
    Ok(())
}

impl FnDsaKernel for SimdFnDsaKernel {
    fn fft(&self, values: &mut [Fp], logn: u32) -> Result<()> {
        self.portable.fft(values, logn)
    }

    fn ifft(&self, values: &mut [Fp], logn: u32) -> Result<()> {
        self.portable.ifft(values, logn)
    }

    fn poly_mul_fft(&self, a: &mut [Fp], b: &[Fp], logn: u32) -> Result<()> {
        poly_mul_fft_lanes(a, b, logn)
    }

    fn add_assign(&self, a: &mut [Fp], b: &[Fp]) -> Result<()> {
        poly_lane_op(a, b, false)
    }

    fn sub_assign(&self, a: &mut [Fp], b: &[Fp]) -> Result<()> {
        poly_lane_op(a, b, true)
    }

    fn ntt(&self, values: &mut [u16], logn: u32) -> Result<()> {
        self.portable.ntt(values, logn)
    }

    fn inv_ntt(&self, values: &mut [u16], logn: u32) -> Result<()> {
        self.portable.inv_ntt(values, logn)
    }

    fn poly_mul_ntt(&self, a: &mut [u16], b: &[u16], logn: u32) -> Result<()> {
        self.portable.poly_mul_ntt(a, b, logn)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::expect_used,
        clippy::indexing_slicing
    )]

    use super::*;
    use pqcore_fndsa::fp::fp_of;

    #[test]
    fn matches_portable_kernel() {
        let portable = PortableFnDsaKernel;
        let backend = SimdFnDsaKernel::new();
        let logn = 5_u32;
        let n = 1_usize << logn;
        let mut left = [0 as Fp; 32];
        let mut right = [0 as Fp; 32];
        let mut left_direct = [0 as Fp; 32];
        let mut right_direct = [0 as Fp; 32];
        for index in 0..n {
            let value = fp_of(index as i64 * 17 - 3);
            left[index] = value;
            left_direct[index] = value;
            right[index] = fp_of(index as i64 * 5 + 1);
            right_direct[index] = fp_of(index as i64 * 5 + 1);
        }
        portable.fft(&mut left_direct, logn).expect("fft");
        backend.fft(&mut left, logn).expect("fft");
        assert_eq!(left, left_direct);
        portable
            .poly_mul_fft(&mut left_direct, &right_direct, logn)
            .expect("mul");
        backend.poly_mul_fft(&mut left, &right, logn).expect("mul");
        assert_eq!(left, left_direct);

        let mut sum_a = left;
        let mut sum_b = left;
        portable.add_assign(&mut sum_a, &right).expect("add");
        backend.add_assign(&mut sum_b, &right).expect("add");
        assert_eq!(sum_a, sum_b);

        let mut diff_a = left;
        let mut diff_b = left;
        portable.sub_assign(&mut diff_a, &right).expect("sub");
        backend.sub_assign(&mut diff_b, &right).expect("sub");
        assert_eq!(diff_a, diff_b);

        let mut ntt_a = [0_u16; 32];
        let mut ntt_b = [0_u16; 32];
        for index in 0..n {
            ntt_a[index] = u16::try_from(index * 7 + 3).unwrap_or(0);
            ntt_b[index] = ntt_a[index];
        }
        portable.ntt(&mut ntt_a, logn).expect("ntt");
        backend.ntt(&mut ntt_b, logn).expect("ntt");
        assert_eq!(ntt_a, ntt_b);
        portable.inv_ntt(&mut ntt_a, logn).expect("intt");
        backend.inv_ntt(&mut ntt_b, logn).expect("intt");
        assert_eq!(ntt_a, ntt_b);
    }

    #[test]
    fn rejects_bad_lengths() {
        let backend = SimdFnDsaKernel::new();
        assert!(backend.fft(&mut [0 as Fp; 3], 2).is_err());
        assert!(
            backend
                .poly_mul_fft(&mut [0 as Fp; 4], &[0 as Fp; 5], 2)
                .is_err()
        );
        assert!(
            backend
                .add_assign(&mut [0 as Fp; 4], &[0 as Fp; 5])
                .is_err()
        );
    }
}
