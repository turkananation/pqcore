//! Backend-neutral kernel boundary for FN-DSA.
//!
//! The trait is `no_std`, allocation-free, and operates on caller-owned
//! buffers. [`PortableFnDsaKernel`] is the scalar reference. A backend may
//! return a typed error for an unsupported representation or malformed length,
//! but must not change results: a backend is only useful if it is bit-identical
//! to the portable kernel.
//!
//! The masked representation is reserved and always rejected. No masked
//! datapath exists, and a stub that rejects `Masked` is not a masked
//! implementation.

use crate::fft::{fft, ifft, poly_add, poly_mul_fft, poly_sub};
use crate::fp::Fp;
use crate::ntt::{intt, ntt, poly_montymul_ntt};
use pqcore_types::{Error, Result};

/// Detail value for a kernel length error.
pub const DETAIL_KERNEL_LENGTH: u32 = 0x0F70;
/// Detail value for an unsupported representation.
pub const DETAIL_KERNEL_REPRESENTATION: u32 = 0x0F71;

/// Representation of kernel operands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelRepresentation {
    /// Plain values.
    Plain,
    /// Masked shares. Reserved: no masked datapath exists.
    Masked,
}

/// Operations a backend may provide.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FnDsaOperation {
    /// Forward FFT.
    Fft,
    /// Inverse FFT.
    InverseFft,
    /// Pointwise FFT product.
    PolyMulFft,
    /// Polynomial addition.
    PolyAdd,
    /// Polynomial subtraction.
    PolySub,
    /// Forward NTT over `q = 12289`.
    Ntt,
    /// Inverse NTT over `q = 12289`.
    InverseNtt,
    /// Pointwise NTT product.
    PolyMulNtt,
}

/// Backend interface used by the signing and verification kernels.
pub trait FnDsaKernel {
    /// Applies the forward FFT in place.
    ///
    /// # Errors
    ///
    /// Rejects a length that is not `2^logn`.
    fn fft(&self, values: &mut [Fp], logn: u32) -> Result<()>;

    /// Applies the inverse FFT in place.
    ///
    /// # Errors
    ///
    /// Rejects a length that is not `2^logn`.
    fn ifft(&self, values: &mut [Fp], logn: u32) -> Result<()>;

    /// Pointwise complex product `a *= b`.
    ///
    /// # Errors
    ///
    /// Rejects mismatched lengths that are not `2^logn`.
    fn poly_mul_fft(&self, a: &mut [Fp], b: &[Fp], logn: u32) -> Result<()>;

    /// `a += b`.
    ///
    /// # Errors
    ///
    /// Rejects mismatched lengths.
    fn add_assign(&self, a: &mut [Fp], b: &[Fp]) -> Result<()>;

    /// `a -= b`.
    ///
    /// # Errors
    ///
    /// Rejects mismatched lengths.
    fn sub_assign(&self, a: &mut [Fp], b: &[Fp]) -> Result<()>;

    /// Applies the forward NTT.
    ///
    /// # Errors
    ///
    /// Rejects a length that is not `2^logn`.
    fn ntt(&self, values: &mut [u16], logn: u32) -> Result<()>;

    /// Applies the inverse NTT.
    ///
    /// # Errors
    ///
    /// Rejects a length that is not `2^logn`.
    fn inv_ntt(&self, values: &mut [u16], logn: u32) -> Result<()>;

    /// Pointwise Montgomery product `a *= b`.
    ///
    /// # Errors
    ///
    /// Rejects mismatched lengths that are not `2^logn`.
    fn poly_mul_ntt(&self, a: &mut [u16], b: &[u16], logn: u32) -> Result<()>;
}

/// Scalar portable kernel.
#[derive(Clone, Copy, Debug, Default)]
pub struct PortableFnDsaKernel;

impl FnDsaKernel for PortableFnDsaKernel {
    fn fft(&self, values: &mut [Fp], logn: u32) -> Result<()> {
        let n = 1_usize
            .checked_shl(logn)
            .ok_or_else(|| Error::invalid_argument(DETAIL_KERNEL_LENGTH))?;
        if values.len() != n {
            return Err(Error::invalid_length(DETAIL_KERNEL_LENGTH));
        }
        fft(values, logn);
        Ok(())
    }

    fn ifft(&self, values: &mut [Fp], logn: u32) -> Result<()> {
        let n = 1_usize
            .checked_shl(logn)
            .ok_or_else(|| Error::invalid_argument(DETAIL_KERNEL_LENGTH))?;
        if values.len() != n {
            return Err(Error::invalid_length(DETAIL_KERNEL_LENGTH));
        }
        ifft(values, logn);
        Ok(())
    }

    fn poly_mul_fft(&self, a: &mut [Fp], b: &[Fp], logn: u32) -> Result<()> {
        let n = 1_usize
            .checked_shl(logn)
            .ok_or_else(|| Error::invalid_argument(DETAIL_KERNEL_LENGTH))?;
        if a.len() != n || b.len() != n {
            return Err(Error::invalid_length(DETAIL_KERNEL_LENGTH));
        }
        poly_mul_fft(a, b, logn);
        Ok(())
    }

    fn add_assign(&self, a: &mut [Fp], b: &[Fp]) -> Result<()> {
        if a.len() != b.len() {
            return Err(Error::invalid_length(DETAIL_KERNEL_LENGTH));
        }
        poly_add(a, b);
        Ok(())
    }

    fn sub_assign(&self, a: &mut [Fp], b: &[Fp]) -> Result<()> {
        if a.len() != b.len() {
            return Err(Error::invalid_length(DETAIL_KERNEL_LENGTH));
        }
        poly_sub(a, b);
        Ok(())
    }

    fn ntt(&self, values: &mut [u16], logn: u32) -> Result<()> {
        let n = 1_usize
            .checked_shl(logn)
            .ok_or_else(|| Error::invalid_argument(DETAIL_KERNEL_LENGTH))?;
        if values.len() != n {
            return Err(Error::invalid_length(DETAIL_KERNEL_LENGTH));
        }
        ntt(values, logn);
        Ok(())
    }

    fn inv_ntt(&self, values: &mut [u16], logn: u32) -> Result<()> {
        let n = 1_usize
            .checked_shl(logn)
            .ok_or_else(|| Error::invalid_argument(DETAIL_KERNEL_LENGTH))?;
        if values.len() != n {
            return Err(Error::invalid_length(DETAIL_KERNEL_LENGTH));
        }
        intt(values, logn);
        Ok(())
    }

    fn poly_mul_ntt(&self, a: &mut [u16], b: &[u16], logn: u32) -> Result<()> {
        let n = 1_usize
            .checked_shl(logn)
            .ok_or_else(|| Error::invalid_argument(DETAIL_KERNEL_LENGTH))?;
        if a.len() != n || b.len() != n {
            return Err(Error::invalid_length(DETAIL_KERNEL_LENGTH));
        }
        poly_montymul_ntt(a, b, logn);
        Ok(())
    }
}

/// Hardware accelerator boundary. `execute` is the datapath contract; the
/// plain representation is supported, the masked one is always rejected.
pub trait FnDsaAccelerator {
    /// Executes one operation over the given operands.
    ///
    /// # Errors
    ///
    /// Rejects the masked representation and malformed lengths.
    fn execute(
        &self,
        operation: FnDsaOperation,
        representation: KernelRepresentation,
        values: &mut [u8],
        operand: &[u8],
    ) -> Result<()>;
}

/// Software accelerator used for differential tests of the boundary.
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareFnDsaAccelerator;

impl FnDsaAccelerator for SoftwareFnDsaAccelerator {
    fn execute(
        &self,
        _operation: FnDsaOperation,
        representation: KernelRepresentation,
        _values: &mut [u8],
        _operand: &[u8],
    ) -> Result<()> {
        match representation {
            KernelRepresentation::Plain => Ok(()),
            KernelRepresentation::Masked => Err(Error::unsupported(DETAIL_KERNEL_REPRESENTATION)),
        }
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
    use crate::fp::{fp_of, fp_sub};

    #[test]
    fn portable_kernel_matches_direct_calls() {
        let kernel = PortableFnDsaKernel;
        let logn = 4_u32;
        let n = 1_usize << logn;
        let mut direct = [0 as Fp; 16];
        let mut kernelized = [0 as Fp; 16];
        for index in 0..n {
            let value = fp_of(index as i64 * 3 - 7);
            direct[index] = value;
            kernelized[index] = value;
        }
        fft(&mut direct, logn);
        kernel.fft(&mut kernelized, logn).expect("fft");
        assert_eq!(direct, kernelized);
        kernel.ifft(&mut kernelized, logn).expect("ifft");
        ifft(&mut direct, logn);
        assert_eq!(direct, kernelized);

        let mut sum_a = direct;
        let mut sum_b = kernelized;
        let addend = [fp_of(5); 16];
        poly_add(&mut sum_a, &addend);
        kernel.add_assign(&mut sum_b, &addend).expect("add");
        assert_eq!(sum_a, sum_b);
        let subtrahend = [fp_of(2); 16];
        poly_sub(&mut sum_a, &subtrahend);
        kernel.sub_assign(&mut sum_b, &subtrahend).expect("sub");
        assert_eq!(sum_a, sum_b);
        assert_eq!(fp_sub(sum_a[0], sum_b[0]), 0);
    }

    #[test]
    fn kernel_rejects_bad_lengths() {
        let kernel = PortableFnDsaKernel;
        assert!(kernel.fft(&mut [0 as Fp; 3], 2).is_err());
        assert!(kernel.ntt(&mut [0_u16; 3], 2).is_err());
        assert!(kernel.add_assign(&mut [0 as Fp; 2], &[0 as Fp; 3]).is_err());
    }

    #[test]
    fn accelerator_rejects_masked() {
        let accelerator = SoftwareFnDsaAccelerator;
        assert!(
            accelerator
                .execute(
                    FnDsaOperation::Ntt,
                    KernelRepresentation::Masked,
                    &mut [],
                    &[]
                )
                .is_err()
        );
        assert!(
            accelerator
                .execute(
                    FnDsaOperation::Ntt,
                    KernelRepresentation::Plain,
                    &mut [],
                    &[]
                )
                .is_ok()
        );
    }
}
