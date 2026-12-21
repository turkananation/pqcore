//! ML-KEM polynomial accelerator boundary.
//!
//! This module mirrors the NTT hardware seam for the ML-KEM polynomial
//! kernel: [`MlKemOperation`] names the offloaded operations,
//! [`MlKemAccelerator`] is the datapath contract, [`HwMlKemKernel`] adapts an
//! accelerator to [`pqcore_math::MlKemKernel`], and
//! [`SoftwareMlKemAccelerator`] is the bit-identical software reference used
//! for differential tests.
//!
//! Only [`KernelRepresentation::Plain`] is supported. The masked
//! representation is the reserved seam for PQC-HW-008 and is always rejected.
//! No real hardware, speedup, or side-channel resistance is claimed.

use pqcore_math::MlKemKernel;
use pqcore_math::mlkem::{
    Poly, base_mul_add, field_add, field_sub, inv_ntt, ntt, reduce_poly, sample_cbd,
};
use pqcore_types::error::{Error, Result};

use crate::KernelRepresentation;

const DETAIL_LENGTH: u32 = 0x0B06;
const DETAIL_REPRESENTATION: u32 = 0x0B02;

/// ML-KEM kernel operation requested from an accelerator.
///
/// `values` is the working buffer. `left` and `right` are the additional
/// polynomial inputs documented per variant.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlKemOperation {
    /// Forward NTT in place over `values`.
    NttForward = 0,
    /// Inverse NTT with `128^-1 mod q` scaling in place over `values`.
    NttInverse = 1,
    /// Adds `left * right` in the NTT domain into `values`.
    BaseMulAdd = 2,
    /// Reduces every coefficient of `values` into `[0, q)`.
    Reduce = 3,
    /// Adds `right` coefficient-wise into `values` with modular reduction.
    AddAssign = 4,
    /// Subtracts `right` coefficient-wise from `values` with modular
    /// reduction.
    SubAssign = 5,
}

/// Datapath accelerator that executes one ML-KEM kernel operation.
///
/// The receiver is shared so an accelerator can be used through
/// [`HwMlKemKernel`], which implements the shared-reference
/// [`MlKemKernel`] contract. A stateful hardware driver supplies its own
/// interior mutability.
pub trait MlKemAccelerator {
    /// Executes `operation` over `values`.
    ///
    /// [`MlKemOperation::BaseMulAdd`] reads both `left` and `right`, which
    /// must have exactly `values.len()` coefficients. [`MlKemOperation::AddAssign`]
    /// and [`MlKemOperation::SubAssign`] read `right`. The NTT and reduction
    /// operations ignore both extra buffers.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported representations, wrong lengths,
    /// or datapath failures.
    fn execute(
        &self,
        operation: MlKemOperation,
        representation: KernelRepresentation,
        values: &mut [u16],
        left: &[u16],
        right: &[u16],
    ) -> Result<()>;

    /// Samples a polynomial from centered binomial bytes.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported representations, wrong lengths,
    /// or an unsupported `eta`.
    fn sample_cbd(
        &self,
        representation: KernelRepresentation,
        bytes: &[u8],
        eta: u32,
        poly: &mut [u16],
    ) -> Result<()>;
}

/// Hardware-backed ML-KEM polynomial kernel for accelerator `A`.
#[derive(Clone)]
pub struct HwMlKemKernel<A: MlKemAccelerator> {
    accelerator: A,
}

impl<A: MlKemAccelerator> HwMlKemKernel<A> {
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

impl<A: MlKemAccelerator> MlKemKernel for HwMlKemKernel<A> {
    fn ntt(&self, poly: &mut Poly) -> Result<()> {
        self.accelerator.execute(
            MlKemOperation::NttForward,
            KernelRepresentation::Plain,
            poly,
            &[],
            &[],
        )
    }

    fn inv_ntt(&self, poly: &mut Poly) -> Result<()> {
        self.accelerator.execute(
            MlKemOperation::NttInverse,
            KernelRepresentation::Plain,
            poly,
            &[],
            &[],
        )
    }

    fn base_mul_add(&self, accumulator: &mut Poly, left: &Poly, right: &Poly) -> Result<()> {
        self.accelerator.execute(
            MlKemOperation::BaseMulAdd,
            KernelRepresentation::Plain,
            accumulator,
            left,
            right,
        )
    }

    fn reduce(&self, poly: &mut Poly) -> Result<()> {
        self.accelerator.execute(
            MlKemOperation::Reduce,
            KernelRepresentation::Plain,
            poly,
            &[],
            &[],
        )
    }

    fn add_assign(&self, poly: &mut Poly, addend: &Poly) -> Result<()> {
        self.accelerator.execute(
            MlKemOperation::AddAssign,
            KernelRepresentation::Plain,
            poly,
            &[],
            addend,
        )
    }

    fn sub_assign(&self, poly: &mut Poly, subtrahend: &Poly) -> Result<()> {
        self.accelerator.execute(
            MlKemOperation::SubAssign,
            KernelRepresentation::Plain,
            poly,
            &[],
            subtrahend,
        )
    }

    fn sample_cbd(&self, bytes: &[u8], eta: u32, poly: &mut Poly) -> Result<()> {
        self.accelerator
            .sample_cbd(KernelRepresentation::Plain, bytes, eta, poly)
    }
}

/// Software accelerator implementing the same boundary as hardware.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SoftwareMlKemAccelerator;

impl SoftwareMlKemAccelerator {
    /// Creates the stateless software accelerator.
    pub const fn new() -> Self {
        Self
    }

    fn check_lengths(values: &[u16], extra: &[u16]) -> Result<()> {
        if extra.len() == values.len() {
            Ok(())
        } else {
            Err(Error::invalid_length(DETAIL_LENGTH))
        }
    }
}

impl MlKemAccelerator for SoftwareMlKemAccelerator {
    fn execute(
        &self,
        operation: MlKemOperation,
        representation: KernelRepresentation,
        values: &mut [u16],
        left: &[u16],
        right: &[u16],
    ) -> Result<()> {
        if !matches!(representation, KernelRepresentation::Plain) {
            return Err(Error::unsupported(DETAIL_REPRESENTATION));
        }
        let length = values.len();
        let poly = poly_mut(values)?;
        match operation {
            MlKemOperation::NttForward => {
                ntt(poly);
                Ok(())
            }
            MlKemOperation::NttInverse => {
                inv_ntt(poly);
                Ok(())
            }
            MlKemOperation::BaseMulAdd => {
                if left.len() != length || right.len() != length {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                let left = poly_ref(left)?;
                let right = poly_ref(right)?;
                base_mul_add(poly, left, right);
                Ok(())
            }
            MlKemOperation::Reduce => {
                reduce_poly(poly);
                Ok(())
            }
            MlKemOperation::AddAssign => {
                Self::check_lengths(values, right)?;
                for (value, other) in values.iter_mut().zip(right.iter()) {
                    *value = field_add(*value, *other);
                }
                Ok(())
            }
            MlKemOperation::SubAssign => {
                Self::check_lengths(values, right)?;
                for (value, other) in values.iter_mut().zip(right.iter()) {
                    *value = field_sub(*value, *other);
                }
                Ok(())
            }
        }
    }

    fn sample_cbd(
        &self,
        representation: KernelRepresentation,
        bytes: &[u8],
        eta: u32,
        poly: &mut [u16],
    ) -> Result<()> {
        if !matches!(representation, KernelRepresentation::Plain) {
            return Err(Error::unsupported(DETAIL_REPRESENTATION));
        }
        sample_cbd(bytes, eta, poly_mut(poly)?)
    }
}

fn poly_mut(values: &mut [u16]) -> Result<&mut Poly> {
    <&mut Poly>::try_from(values).map_err(|_| Error::invalid_length(DETAIL_LENGTH))
}

fn poly_ref(values: &[u16]) -> Result<&Poly> {
    <&Poly>::try_from(values).map_err(|_| Error::invalid_length(DETAIL_LENGTH))
}
