//! Keccak accelerator boundary.
//!
//! [`KeccakAccelerator`] is the datapath contract for Keccak-f\[1600\]
//! offload, [`HwKeccakKernel`] adapts an accelerator to
//! [`pqcore_hash::KeccakKernel`], and [`SoftwareKeccakAccelerator`] is the
//! bit-identical software reference used for differential tests.
//!
//! Only [`KernelRepresentation::Plain`] is supported. The masked
//! representation is the reserved seam for PQC-HW-008 and is always rejected.
//! No real hardware, speedup, or side-channel resistance is claimed.

use pqcore_hash::KeccakKernel;
use pqcore_hash::keccak::{State, keccak_f1600};
use pqcore_types::error::{Error, Result};

use crate::KernelRepresentation;

const DETAIL_REPRESENTATION: u32 = 0x0B20;
const DETAIL_LENGTH: u32 = 0x0B21;

/// Keccak operation requested from an accelerator.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeccakOperation {
    /// One state permutation.
    Permute = 0,
    /// Two independent state permutations.
    PermuteX2 = 1,
    /// Four independent state permutations.
    PermuteX4 = 2,
}

impl KeccakOperation {
    /// Returns the number of states the operation processes.
    pub const fn state_count(self) -> usize {
        match self {
            Self::Permute => 1,
            Self::PermuteX2 => 2,
            Self::PermuteX4 => 4,
        }
    }
}

/// Datapath accelerator that executes Keccak operations.
///
/// The receiver is shared so an accelerator can be used through
/// [`HwKeccakKernel`]. A stateful hardware driver supplies its own interior
/// mutability.
pub trait KeccakAccelerator {
    /// Executes `operation` over `states`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for unsupported representations, a state count
    /// that does not match the operation, or datapath failures.
    fn execute(
        &self,
        operation: KeccakOperation,
        representation: KernelRepresentation,
        states: &mut [&mut State],
    ) -> Result<()>;
}

/// Hardware-backed Keccak kernel for accelerator `A`.
#[derive(Clone)]
pub struct HwKeccakKernel<A: KeccakAccelerator> {
    accelerator: A,
}

impl<A: KeccakAccelerator> HwKeccakKernel<A> {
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

impl<A: KeccakAccelerator> KeccakKernel for HwKeccakKernel<A> {
    fn permute(&self, state: &mut State) -> Result<()> {
        self.accelerator.execute(
            KeccakOperation::Permute,
            KernelRepresentation::Plain,
            &mut [state],
        )
    }

    fn permute_x2(&self, mut states: [&mut State; 2]) -> Result<()> {
        self.accelerator.execute(
            KeccakOperation::PermuteX2,
            KernelRepresentation::Plain,
            &mut states,
        )
    }

    fn permute_x4(&self, mut states: [&mut State; 4]) -> Result<()> {
        self.accelerator.execute(
            KeccakOperation::PermuteX4,
            KernelRepresentation::Plain,
            &mut states,
        )
    }
}

/// Software accelerator implementing the same boundary as hardware.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SoftwareKeccakAccelerator;

impl SoftwareKeccakAccelerator {
    /// Creates the stateless software accelerator.
    pub const fn new() -> Self {
        Self
    }
}

impl KeccakAccelerator for SoftwareKeccakAccelerator {
    fn execute(
        &self,
        operation: KeccakOperation,
        representation: KernelRepresentation,
        states: &mut [&mut State],
    ) -> Result<()> {
        if !matches!(representation, KernelRepresentation::Plain) {
            return Err(Error::unsupported(DETAIL_REPRESENTATION));
        }
        if states.len() != operation.state_count() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        for state in states.iter_mut() {
            keccak_f1600(state);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{HwKeccakKernel, KeccakAccelerator, SoftwareKeccakAccelerator};
    use crate::KernelRepresentation;
    use pqcore_hash::KeccakKernel;
    use pqcore_hash::PortableKeccakKernel;
    use pqcore_hash::keccak::{State, keccak_f1600};
    use pqcore_types::Result;

    fn edge_state(scale: u64) -> State {
        core::array::from_fn(|index| {
            u64::try_from(index.wrapping_add(1))
                .unwrap_or(0)
                .wrapping_mul(scale)
        })
    }

    fn reference(state: &State) -> State {
        let mut out = *state;
        keccak_f1600(&mut out);
        out
    }

    #[test]
    fn hardware_adapter_matches_portable() -> Result<()> {
        let adapter = HwKeccakKernel::new(SoftwareKeccakAccelerator::new());
        let base = edge_state(0x0102_0304_0506_0708);

        let mut single = base;
        adapter.permute(&mut single)?;
        assert_eq!(single, reference(&base));

        let mut first = edge_state(3);
        let mut second = edge_state(5);
        let expected_first = reference(&first);
        let expected_second = reference(&second);
        adapter.permute_x2([&mut first, &mut second])?;
        assert_eq!(first, expected_first);
        assert_eq!(second, expected_second);

        let mut states = [
            edge_state(7),
            edge_state(11),
            edge_state(13),
            edge_state(17),
        ];
        let expected = states.map(|state| reference(&state));
        let [first, second, third, fourth] = states.each_mut();
        adapter.permute_x4([first, second, third, fourth])?;
        assert_eq!(states, expected);

        let portable = PortableKeccakKernel::new();
        let mut from_hw = edge_state(19);
        let mut from_portable = from_hw;
        adapter.permute(&mut from_hw)?;
        portable.permute(&mut from_portable)?;
        assert_eq!(from_hw, from_portable);
        Ok(())
    }

    #[test]
    fn masked_representation_is_rejected() {
        let accelerator = SoftwareKeccakAccelerator::new();
        let mut state = [0_u64; 25];
        assert!(
            accelerator
                .execute(
                    super::KeccakOperation::Permute,
                    KernelRepresentation::Masked,
                    &mut [&mut state],
                )
                .is_err()
        );
    }

    #[test]
    fn sponge_over_hardware_adapter_matches_default() -> Result<()> {
        let mut default = pqcore_hash::KeccakSponge::new(136, 0x06)?;
        let mut adapted = pqcore_hash::KeccakSponge::new_with_kernel(
            HwKeccakKernel::new(SoftwareKeccakAccelerator::new()),
            136,
            0x06,
        )?;
        default.absorb(b"adapter")?;
        adapted.absorb(b"adapter")?;
        default.finalize()?;
        adapted.finalize()?;
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        default.squeeze(&mut first)?;
        adapted.squeeze(&mut second)?;
        assert_eq!(first, second);
        Ok(())
    }

    #[test]
    fn state_count_must_match_operation() {
        let accelerator = SoftwareKeccakAccelerator::new();
        let mut first = [0_u64; 25];
        let mut second = [0_u64; 25];
        assert!(
            accelerator
                .execute(
                    super::KeccakOperation::PermuteX2,
                    KernelRepresentation::Plain,
                    &mut [&mut first],
                )
                .is_err()
        );
        assert!(
            accelerator
                .execute(
                    super::KeccakOperation::Permute,
                    KernelRepresentation::Plain,
                    &mut [&mut first, &mut second],
                )
                .is_err()
        );
    }
}
