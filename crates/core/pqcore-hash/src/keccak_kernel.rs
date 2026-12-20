//! Backend-neutral Keccak-f\[1600\] permutation contract.
//!
//! [`KeccakKernel`] is the seam between the sponge and accelerated Keccak
//! implementations. The scalar reference is [`PortableKeccakKernel`], which
//! wraps [`crate::keccak::keccak_f1600`]. Separate backend crates (for example
//! `pqcore-keccak-simd`) implement the same contract and are differentially
//! tested for bit-identical output.
//!
//! Keccak-f\[1600\] is serial within one state, so the multi-state entry points
//! ([`KeccakKernel::permute_x2`] and [`KeccakKernel::permute_x4`]) are the
//! interesting acceleration surface: each state is permuted independently and
//! a backend may interleave them. The default implementations simply loop over
//! the scalar permutation, which is always correct.

use pqcore_types::error::Result;

use crate::keccak::{STATE_LANES, State, keccak_f1600};

/// Backend-neutral Keccak-f\[1600\] permutation contract.
///
/// Implementations must return exactly the same state as
/// [`crate::keccak::keccak_f1600`] for every input. This is a bit-identical
/// contract, not an approximation: differential tests compare every lane.
/// Methods return [`Result`] so hardware or accelerated backends can report
/// typed failures instead of panicking; the portable backend is infallible.
pub trait KeccakKernel {
    /// Applies all 24 Keccak-f\[1600\] rounds to one state in place.
    ///
    /// # Errors
    ///
    /// Returns a typed error if the backend cannot complete the permutation.
    fn permute(&self, state: &mut State) -> Result<()>;

    /// Applies Keccak-f\[1600\] to two independent states.
    ///
    /// The default implementation permutes each state with
    /// [`KeccakKernel::permute`].
    ///
    /// # Errors
    ///
    /// Returns the first error from the scalar permutation.
    fn permute_x2(&self, states: [&mut State; 2]) -> Result<()> {
        for state in states {
            self.permute(state)?;
        }
        Ok(())
    }

    /// Applies Keccak-f\[1600\] to four independent states.
    ///
    /// The default implementation permutes each state with
    /// [`KeccakKernel::permute`].
    ///
    /// # Errors
    ///
    /// Returns the first error from the scalar permutation.
    fn permute_x4(&self, states: [&mut State; 4]) -> Result<()> {
        for state in states {
            self.permute(state)?;
        }
        Ok(())
    }

    /// Permutes `WIDTH` independent states held in lane-major form.
    ///
    /// `lanes[lane][buffer]` is lane `lane` of buffer `buffer`. This layout is
    /// what a multi-buffer backend vectorizes, so ParallelHash absorbs,
    /// permutes, and squeezes directly in it. The default implementation
    /// extracts each buffer into a [`State`], permutes it with
    /// [`KeccakKernel::permute`], and writes it back; accelerated backends
    /// override it to run the round on the lane vectors directly.
    ///
    /// # Errors
    ///
    /// Returns the first error from the scalar permutation.
    fn permute_lanes<const WIDTH: usize>(
        &self,
        lanes: &mut [[u64; WIDTH]; STATE_LANES],
    ) -> Result<()> {
        for buffer in 0..WIDTH {
            let mut state = [0_u64; STATE_LANES];
            for (lane, slot) in lanes.iter().zip(state.iter_mut()) {
                *slot = lane.get(buffer).copied().unwrap_or(0);
            }
            self.permute(&mut state)?;
            for (lane, value) in lanes.iter_mut().zip(state.iter()) {
                if let Some(slot) = lane.get_mut(buffer) {
                    *slot = *value;
                }
            }
        }
        Ok(())
    }
}

/// Scalar Keccak kernel wrapping [`keccak_f1600`].
///
/// The multi-state entry points use the trait defaults, so every call is the
/// portable permutation applied state by state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortableKeccakKernel;

impl PortableKeccakKernel {
    /// Creates the stateless portable kernel.
    pub const fn new() -> Self {
        Self
    }
}

impl KeccakKernel for PortableKeccakKernel {
    fn permute(&self, state: &mut State) -> Result<()> {
        keccak_f1600(state);
        Ok(())
    }
}
