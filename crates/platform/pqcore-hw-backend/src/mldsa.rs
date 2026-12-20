//! ML-DSA polynomial accelerator boundary.
//!
//! This module mirrors the NTT hardware seam for the ML-DSA polynomial
//! kernel: [`MlDsaOperation`] names the offloaded operations,
//! [`MlDsaAccelerator`] is the datapath contract, [`HwMlDsaKernel`] adapts an
//! accelerator to [`pqcore_mldsa::kernel::MlDsaKernel`], and
//! [`SoftwareMlDsaAccelerator`] is the bit-identical software reference used
//! for differential tests.
//!
//! Only [`KernelRepresentation::Plain`] is supported. The masked
//! representation is the reserved seam for PQC-HW-008 and is always rejected.
//! No real hardware, speedup, or side-channel resistance is claimed.

use pqcore_mldsa::kernel::MlDsaKernel;
use pqcore_mldsa::ntt::{Poly, inv_ntt, ntt};
use pqcore_mldsa::reduce::{caddq, csubq, mul_mod, reduce32};
use pqcore_types::error::{Error, Result};

use crate::KernelRepresentation;

const DETAIL_LENGTH: u32 = 0x0B03;
const DETAIL_REPRESENTATION: u32 = 0x0B02;

/// ML-DSA kernel operation requested from an accelerator.
///
/// The first four variants are the polynomial arithmetic offloaded by the
/// accelerator; the canonicalization pair completes the
/// [`MlDsaKernel`] contract.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlDsaOperation {
    /// Forward NTT over `N` coefficients.
    NttForward = 0,
    /// Inverse NTT with `256^-1 mod q` scaling over `N` coefficients.
    NttInverse = 1,
    /// Coefficient-wise product of `values` and the operand.
    PointwiseMultiply = 2,
    /// Barrett reduction of every coefficient to a signed representative.
    Reduce = 3,
    /// Maps signed representatives into `[0, q)`.
    CaddQ = 4,
    /// Subtracts `q` from coefficients that are at least `q`.
    CsubQ = 5,
}

/// Datapath accelerator that executes one ML-DSA kernel operation.
///
/// The receiver is shared so an accelerator can be used through
/// [`HwMlDsaKernel`], which implements the shared-reference [`MlDsaKernel`]
/// contract. A stateful hardware driver supplies its own interior mutability.
pub trait MlDsaAccelerator {
    /// Executes `operation` over `values`.
    ///
    /// For [`MlDsaOperation::PointwiseMultiply`], `operand` is the second
    /// factor and must have exactly `values.len()` coefficients; every other
    /// operation ignores it.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported representations, wrong lengths,
    /// or datapath failures.
    fn execute(
        &self,
        operation: MlDsaOperation,
        representation: KernelRepresentation,
        values: &mut [i32],
        operand: &[i32],
    ) -> Result<()>;
}

/// Hardware-backed ML-DSA polynomial kernel for accelerator `A`.
#[derive(Clone)]
pub struct HwMlDsaKernel<A: MlDsaAccelerator> {
    accelerator: A,
}

impl<A: MlDsaAccelerator> HwMlDsaKernel<A> {
    /// Creates the backend.
    pub const fn new(accelerator: A) -> Self {
        Self { accelerator }
    }

    /// Returns the accelerator.
    pub const fn accelerator(&self) -> &A {
        &self.accelerator
    }

    /// Returns the accelerator mutably.
    pub fn accelerator_mut(&mut self) -> &mut A {
        &mut self.accelerator
    }
}

impl<A: MlDsaAccelerator> MlDsaKernel for HwMlDsaKernel<A> {
    fn ntt(&self, poly: &mut Poly) -> Result<()> {
        self.accelerator.execute(
            MlDsaOperation::NttForward,
            KernelRepresentation::Plain,
            poly,
            &[],
        )
    }

    fn inv_ntt(&self, poly: &mut Poly) -> Result<()> {
        self.accelerator.execute(
            MlDsaOperation::NttInverse,
            KernelRepresentation::Plain,
            poly,
            &[],
        )
    }

    fn pointwise_mul(&self, output: &mut Poly, left: &Poly, right: &Poly) -> Result<()> {
        for (slot, value) in output.iter_mut().zip(left.iter()) {
            *slot = *value;
        }
        self.accelerator.execute(
            MlDsaOperation::PointwiseMultiply,
            KernelRepresentation::Plain,
            output,
            right,
        )
    }

    fn reduce(&self, poly: &mut Poly) -> Result<()> {
        self.accelerator.execute(
            MlDsaOperation::Reduce,
            KernelRepresentation::Plain,
            poly,
            &[],
        )
    }

    fn caddq(&self, poly: &mut Poly) -> Result<()> {
        self.accelerator.execute(
            MlDsaOperation::CaddQ,
            KernelRepresentation::Plain,
            poly,
            &[],
        )
    }

    fn csubq(&self, poly: &mut Poly) -> Result<()> {
        self.accelerator.execute(
            MlDsaOperation::CsubQ,
            KernelRepresentation::Plain,
            poly,
            &[],
        )
    }
}

/// Software accelerator implementing the same boundary as hardware.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SoftwareMlDsaAccelerator;

impl SoftwareMlDsaAccelerator {
    /// Creates the stateless software accelerator.
    pub const fn new() -> Self {
        Self
    }
}

impl MlDsaAccelerator for SoftwareMlDsaAccelerator {
    fn execute(
        &self,
        operation: MlDsaOperation,
        representation: KernelRepresentation,
        values: &mut [i32],
        operand: &[i32],
    ) -> Result<()> {
        if !matches!(representation, KernelRepresentation::Plain) {
            return Err(Error::unsupported(DETAIL_REPRESENTATION));
        }
        match operation {
            MlDsaOperation::NttForward => {
                ntt(poly_mut(values)?);
                Ok(())
            }
            MlDsaOperation::NttInverse => {
                inv_ntt(poly_mut(values)?);
                Ok(())
            }
            MlDsaOperation::PointwiseMultiply => {
                if values.len() != operand.len() {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                for (value, other) in values.iter_mut().zip(operand.iter()) {
                    *value = mul_mod(*value, *other);
                }
                Ok(())
            }
            MlDsaOperation::Reduce => {
                for value in values.iter_mut() {
                    *value = reduce32(*value);
                }
                Ok(())
            }
            MlDsaOperation::CaddQ => {
                for value in values.iter_mut() {
                    *value = caddq(*value);
                }
                Ok(())
            }
            MlDsaOperation::CsubQ => {
                for value in values.iter_mut() {
                    *value = csubq(*value);
                }
                Ok(())
            }
        }
    }
}

fn poly_mut(values: &mut [i32]) -> Result<&mut Poly> {
    <&mut Poly>::try_from(values).map_err(|_| Error::invalid_length(DETAIL_LENGTH))
}
