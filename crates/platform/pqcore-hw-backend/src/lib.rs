//! Hardware kernel backend.
//!
//! Kernels are the unit of hardware translation (PQC-HW-001). [`HwNtt`]
//! implements the software NTT kernel trait by offloading to a
//! [`KernelAccelerator`]. [`SoftwareKernel`] is the bit-identical reference
//! accelerator used for differential tests (PQC-HW-004). The representation
//! parameter reserves the masked/shared seam required by PQC-HW-008 without
//! claiming a masked implementation.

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

#[cfg(test)]
extern crate std;

use core::marker::PhantomData;

use pqcore_math::{NttKernel, NttParams, intt, ntt};
use pqcore_types::error::{Error, Result};

const DETAIL_REPRESENTATION: u32 = 0x0B02;

/// Kernel operation requested from an accelerator.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelOperation {
    /// Forward NTT.
    NttForward = 0,
    /// Inverse NTT.
    NttInverse = 1,
}

/// Secret representation accepted by a kernel interface.
///
/// Only [`KernelRepresentation::Plain`] is implemented in v1; the masked
/// variant is the reserved seam for PQC-HW-008.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelRepresentation {
    /// Unmasked values.
    Plain = 0,
    /// Masked or shared values (reserved, unsupported).
    Masked = 1,
}

/// Datapath accelerator that executes one kernel operation.
pub trait KernelAccelerator {
    /// Executes `operation` over `values`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported representations or datapath
    /// failures.
    fn execute(
        &mut self,
        operation: KernelOperation,
        representation: KernelRepresentation,
        values: &mut [u32],
    ) -> Result<()>;
}

/// Hardware-backed NTT kernel for `P`.
pub struct HwNtt<P: NttParams, A: KernelAccelerator> {
    accelerator: A,
    _params: PhantomData<P>,
}

impl<P: NttParams, A: KernelAccelerator> HwNtt<P, A> {
    /// Creates the backend.
    pub const fn new(accelerator: A) -> Self {
        Self {
            accelerator,
            _params: PhantomData,
        }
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

impl<P: NttParams, A: KernelAccelerator> NttKernel for HwNtt<P, A> {
    fn forward(&mut self, values: &mut [u32]) -> Result<()> {
        self.accelerator.execute(
            KernelOperation::NttForward,
            KernelRepresentation::Plain,
            values,
        )
    }

    fn inverse(&mut self, values: &mut [u32]) -> Result<()> {
        self.accelerator.execute(
            KernelOperation::NttInverse,
            KernelRepresentation::Plain,
            values,
        )
    }
}

/// Software accelerator implementing the same kernel interface.
pub struct SoftwareKernel<P: NttParams> {
    _params: PhantomData<P>,
}

impl<P: NttParams> SoftwareKernel<P> {
    /// Creates the software accelerator.
    pub const fn new() -> Self {
        Self {
            _params: PhantomData,
        }
    }
}

impl<P: NttParams> Default for SoftwareKernel<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: NttParams> KernelAccelerator for SoftwareKernel<P> {
    fn execute(
        &mut self,
        operation: KernelOperation,
        representation: KernelRepresentation,
        values: &mut [u32],
    ) -> Result<()> {
        if !matches!(representation, KernelRepresentation::Plain) {
            return Err(Error::unsupported(DETAIL_REPRESENTATION));
        }
        match operation {
            KernelOperation::NttForward => ntt::<P>(values),
            KernelOperation::NttInverse => intt::<P>(values),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HwNtt, KernelAccelerator, KernelOperation, KernelRepresentation, SoftwareKernel};
    use pqcore_math::{NttKernel, NttParams, ntt};
    use pqcore_types::Result;

    struct ToyParams;

    impl NttParams for ToyParams {
        const N: usize = 8;
        const MODULUS: u32 = 17;
        const ROOT: u32 = 2;
    }

    // REQ: PQC-HW-004
    #[test]
    fn hardware_backend_is_bit_identical_to_software() -> Result<()> {
        let mut original = [0_u32; 8];
        for (index, slot) in original.iter_mut().enumerate() {
            *slot = u32::try_from(index.wrapping_rem(17)).unwrap_or_default();
        }

        let mut direct = original;
        ntt::<ToyParams>(&mut direct)?;

        let mut accelerated = original;
        let mut backend = HwNtt::<ToyParams, SoftwareKernel<ToyParams>>::new(SoftwareKernel::new());
        backend.forward(&mut accelerated)?;
        assert_eq!(direct, accelerated);

        backend.inverse(&mut accelerated)?;
        assert_eq!(accelerated, original);
        Ok(())
    }

    // REQ: PQC-HW-004
    #[test]
    fn masked_representation_is_reserved_but_unsupported() {
        let mut kernel = SoftwareKernel::<ToyParams>::new();
        let mut values = [0_u32; 8];
        assert!(
            kernel
                .execute(
                    KernelOperation::NttForward,
                    KernelRepresentation::Masked,
                    &mut values
                )
                .is_err()
        );
    }
}
