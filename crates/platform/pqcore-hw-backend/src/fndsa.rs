//! FN-DSA polynomial accelerator boundary.
//!
//! This module mirrors the NTT hardware seam for the FN-DSA kernel:
//! [`FnDsaOperation`] names the offloaded operations, [`FnDsaAccelerator`] is
//! the datapath contract, [`HwFnDsaKernel`] adapts an accelerator to
//! [`pqcore_fndsa::kernel::FnDsaKernel`], and [`SoftwareFnDsaAccelerator`] is
//! the bit-identical software reference used for differential tests.
//!
//! Values travel as [`i128`] words. FFT-domain values are the FN-DSA
//! fixed-point representation; NTT-domain values are the `q = 12289`
//! coefficients widened losslessly from `u16`.
//!
//! Only [`KernelRepresentation::Plain`] is supported. The masked
//! representation is the reserved seam for PQC-HW-008 and is always rejected.
//! No real hardware, speedup, or side-channel resistance is claimed.

use pqcore_fndsa::fft::{fft, ifft, poly_add, poly_mul_fft, poly_sub};
use pqcore_fndsa::kernel::FnDsaKernel;
use pqcore_fndsa::ntt::{intt, ntt, poly_montymul_ntt};
use pqcore_types::error::{Error, Result};

use crate::KernelRepresentation;

const DETAIL_LENGTH: u32 = 0x0B04;
const DETAIL_REPRESENTATION: u32 = 0x0B02;

/// Maximum supported FN-DSA ring degree.
const MAX_DEGREE: usize = 1024;

/// FN-DSA kernel operation requested from an accelerator.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FnDsaOperation {
    /// Forward FFT.
    Fft = 0,
    /// Inverse FFT.
    InverseFft = 1,
    /// Pointwise FFT product.
    PolyMulFft = 2,
    /// Polynomial addition.
    PolyAdd = 3,
    /// Polynomial subtraction.
    PolySub = 4,
    /// Forward NTT over `q = 12289`.
    NttForward = 5,
    /// Inverse NTT over `q = 12289`.
    NttInverse = 6,
    /// Pointwise NTT product.
    PolyMulNtt = 7,
}

/// Datapath accelerator that executes one FN-DSA kernel operation.
pub trait FnDsaAccelerator {
    /// Executes `operation` over `values`.
    ///
    /// For pointwise products, `operand` is the second factor and must have
    /// exactly `values.len()` elements; every other operation ignores it.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported representations, wrong lengths,
    /// or datapath failures.
    fn execute(
        &self,
        operation: FnDsaOperation,
        representation: KernelRepresentation,
        values: &mut [i128],
        operand: &[i128],
    ) -> Result<()>;
}

/// Hardware-backed FN-DSA kernel for accelerator `A`.
#[derive(Clone)]
pub struct HwFnDsaKernel<A: FnDsaAccelerator> {
    accelerator: A,
}

impl<A: FnDsaAccelerator> HwFnDsaKernel<A> {
    /// Creates the backend.
    pub const fn new(accelerator: A) -> Self {
        Self { accelerator }
    }

    /// Returns the accelerator.
    pub const fn accelerator(&self) -> &A {
        &self.accelerator
    }
}

/// Returns `logn` for a power-of-two length, or a length error.
fn degree(values: &[i128]) -> Result<u32> {
    if values.is_empty() || !values.len().is_power_of_two() || values.len() > MAX_DEGREE {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    Ok(values.len().trailing_zeros())
}

/// Widens `u16` coefficients into the datapath word type.
fn widen<'a>(values: &[u16], buffer: &'a mut [i128; MAX_DEGREE]) -> &'a mut [i128] {
    let length = values.len().min(MAX_DEGREE);
    for (index, value) in values.iter().take(length).enumerate() {
        if let Some(slot) = buffer.get_mut(index) {
            *slot = i128::from(*value);
        }
    }
    buffer.get_mut(..length).unwrap_or(&mut [])
}

/// Narrows datapath words back to modulus coefficients.
fn narrow(values: &[i128], out: &mut [u16]) {
    for (slot, value) in out.iter_mut().zip(values.iter()) {
        *slot = u16::try_from(*value & 0xFFFF).unwrap_or(0);
    }
}

impl<A: FnDsaAccelerator> FnDsaKernel for HwFnDsaKernel<A> {
    fn fft(&self, values: &mut [pqcore_fndsa::fp::Fp], logn: u32) -> Result<()> {
        if values.len() != 1_usize.checked_shl(logn).unwrap_or(0) {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        self.accelerator.execute(
            FnDsaOperation::Fft,
            KernelRepresentation::Plain,
            values,
            &[],
        )
    }

    fn ifft(&self, values: &mut [pqcore_fndsa::fp::Fp], logn: u32) -> Result<()> {
        if values.len() != 1_usize.checked_shl(logn).unwrap_or(0) {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        self.accelerator.execute(
            FnDsaOperation::InverseFft,
            KernelRepresentation::Plain,
            values,
            &[],
        )
    }

    fn poly_mul_fft(
        &self,
        a: &mut [pqcore_fndsa::fp::Fp],
        b: &[pqcore_fndsa::fp::Fp],
        logn: u32,
    ) -> Result<()> {
        if a.len() != 1_usize.checked_shl(logn).unwrap_or(0) || b.len() != a.len() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        self.accelerator.execute(
            FnDsaOperation::PolyMulFft,
            KernelRepresentation::Plain,
            a,
            b,
        )
    }

    fn add_assign(&self, a: &mut [pqcore_fndsa::fp::Fp], b: &[pqcore_fndsa::fp::Fp]) -> Result<()> {
        if a.len() != b.len() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        self.accelerator
            .execute(FnDsaOperation::PolyAdd, KernelRepresentation::Plain, a, b)
    }

    fn sub_assign(&self, a: &mut [pqcore_fndsa::fp::Fp], b: &[pqcore_fndsa::fp::Fp]) -> Result<()> {
        if a.len() != b.len() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        self.accelerator
            .execute(FnDsaOperation::PolySub, KernelRepresentation::Plain, a, b)
    }

    fn ntt(&self, values: &mut [u16], logn: u32) -> Result<()> {
        if values.len() != 1_usize.checked_shl(logn).unwrap_or(0) {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut buffer = [0_i128; MAX_DEGREE];
        let mut widened = [0_u16; MAX_DEGREE];
        widened
            .get_mut(..values.len())
            .unwrap_or(&mut [])
            .copy_from_slice(values);
        let words = widen(widened.get(..values.len()).unwrap_or(&[]), &mut buffer);
        self.accelerator.execute(
            FnDsaOperation::NttForward,
            KernelRepresentation::Plain,
            words,
            &[],
        )?;
        narrow(words, values);
        Ok(())
    }

    fn inv_ntt(&self, values: &mut [u16], logn: u32) -> Result<()> {
        if values.len() != 1_usize.checked_shl(logn).unwrap_or(0) {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut buffer = [0_i128; MAX_DEGREE];
        let words = widen(values, &mut buffer);
        self.accelerator.execute(
            FnDsaOperation::NttInverse,
            KernelRepresentation::Plain,
            words,
            &[],
        )?;
        narrow(words, values);
        Ok(())
    }

    fn poly_mul_ntt(&self, a: &mut [u16], b: &[u16], logn: u32) -> Result<()> {
        if a.len() != 1_usize.checked_shl(logn).unwrap_or(0) || b.len() != a.len() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut buffer_a = [0_i128; MAX_DEGREE];
        let mut buffer_b = [0_i128; MAX_DEGREE];
        let words_a = widen(a, &mut buffer_a);
        let words_b = widen(b, &mut buffer_b);
        self.accelerator.execute(
            FnDsaOperation::PolyMulNtt,
            KernelRepresentation::Plain,
            words_a,
            words_b,
        )?;
        narrow(words_a, a);
        Ok(())
    }
}

/// Software accelerator implementing the same boundary as hardware.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SoftwareFnDsaAccelerator;

impl SoftwareFnDsaAccelerator {
    /// Creates the stateless software accelerator.
    pub const fn new() -> Self {
        Self
    }
}

impl FnDsaAccelerator for SoftwareFnDsaAccelerator {
    #[allow(clippy::too_many_lines)]
    fn execute(
        &self,
        operation: FnDsaOperation,
        representation: KernelRepresentation,
        values: &mut [i128],
        operand: &[i128],
    ) -> Result<()> {
        if !matches!(representation, KernelRepresentation::Plain) {
            return Err(Error::unsupported(DETAIL_REPRESENTATION));
        }
        match operation {
            FnDsaOperation::Fft => {
                fft(values, degree(values)?);
                Ok(())
            }
            FnDsaOperation::InverseFft => {
                ifft(values, degree(values)?);
                Ok(())
            }
            FnDsaOperation::PolyMulFft => {
                if values.len() != operand.len() {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                poly_mul_fft(values, operand, degree(values)?);
                Ok(())
            }
            FnDsaOperation::PolyAdd => {
                poly_add(values, operand);
                Ok(())
            }
            FnDsaOperation::PolySub => {
                poly_sub(values, operand);
                Ok(())
            }
            FnDsaOperation::NttForward => {
                let mut buffer = [0_u16; MAX_DEGREE];
                narrow(values, buffer.get_mut(..values.len()).unwrap_or(&mut []));
                ntt(
                    buffer.get_mut(..values.len()).unwrap_or(&mut []),
                    degree(values)?,
                );
                for (slot, value) in values.iter_mut().zip(buffer.iter()) {
                    *slot = i128::from(*value);
                }
                Ok(())
            }
            FnDsaOperation::NttInverse => {
                let mut buffer = [0_u16; MAX_DEGREE];
                narrow(values, buffer.get_mut(..values.len()).unwrap_or(&mut []));
                intt(
                    buffer.get_mut(..values.len()).unwrap_or(&mut []),
                    degree(values)?,
                );
                for (slot, value) in values.iter_mut().zip(buffer.iter()) {
                    *slot = i128::from(*value);
                }
                Ok(())
            }
            FnDsaOperation::PolyMulNtt => {
                if values.len() != operand.len() {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                let mut left = [0_u16; MAX_DEGREE];
                let mut right = [0_u16; MAX_DEGREE];
                narrow(values, left.get_mut(..values.len()).unwrap_or(&mut []));
                narrow(operand, right.get_mut(..operand.len()).unwrap_or(&mut []));
                poly_montymul_ntt(
                    left.get_mut(..values.len()).unwrap_or(&mut []),
                    right.get(..values.len()).unwrap_or(&[]),
                    degree(values)?,
                );
                for (slot, value) in values.iter_mut().zip(left.iter()) {
                    *slot = i128::from(*value);
                }
                Ok(())
            }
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
    use pqcore_fndsa::fp::fp_of;
    use pqcore_fndsa::kernel::PortableFnDsaKernel;

    #[test]
    fn hardware_adapter_matches_portable_kernel() {
        let portable = PortableFnDsaKernel;
        let hardware = HwFnDsaKernel::new(SoftwareFnDsaAccelerator::new());
        let logn = 4_u32;
        let n = 1_usize << logn;
        let mut left = [0 as pqcore_fndsa::fp::Fp; 16];
        let mut reference = [0 as pqcore_fndsa::fp::Fp; 16];
        for index in 0..n {
            left[index] = fp_of(index as i64 * 11 - 5);
            reference[index] = left[index];
        }
        portable.fft(&mut reference, logn).expect("fft");
        hardware.fft(&mut left, logn).expect("fft");
        assert_eq!(left, reference);
        portable.ifft(&mut reference, logn).expect("ifft");
        hardware.ifft(&mut left, logn).expect("ifft");
        assert_eq!(left, reference);

        let mut coefficients = [0_u16; 16];
        let mut coefficient_reference = [0_u16; 16];
        for index in 0..n {
            coefficients[index] = u16::try_from(index * 13 + 1).unwrap_or(0);
            coefficient_reference[index] = coefficients[index];
        }
        portable.ntt(&mut coefficient_reference, logn).expect("ntt");
        hardware.ntt(&mut coefficients, logn).expect("ntt");
        assert_eq!(coefficients, coefficient_reference);
        portable
            .inv_ntt(&mut coefficient_reference, logn)
            .expect("intt");
        hardware.inv_ntt(&mut coefficients, logn).expect("intt");
        assert_eq!(coefficients, coefficient_reference);
    }

    #[test]
    fn masked_representation_is_rejected() {
        let hardware = HwFnDsaKernel::new(SoftwareFnDsaAccelerator::new());
        let mut values = [0 as pqcore_fndsa::fp::Fp; 4];
        let result = hardware.accelerator().execute(
            FnDsaOperation::Fft,
            KernelRepresentation::Masked,
            &mut values,
            &[],
        );
        assert!(result.is_err());
    }
}
