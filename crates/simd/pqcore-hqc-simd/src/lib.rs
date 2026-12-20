//! Lane-structured HQC arithmetic backend.
//!
//! This crate is a separate, `no_std`, allocation-free, safe-Rust backend for
//! the [`pqcore_hqc::HqcKernel`] contract. Independent polynomial
//! multiplications and field operations are grouped into fixed-size lanes so
//! compilers can auto-vectorize the arithmetic. It contains no architecture
//! intrinsics and no assembly, and makes no speedup or side-channel claim: the
//! evidence in this pass is bit-identical differential testing against
//! [`pqcore_hqc::PortableHqcKernel`] for all three parameter sets.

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

mod gf;
mod mul;
mod rm;

use pqcore_hqc::HqcKernel;
use pqcore_types::Result;

/// Number of 64-bit words processed together by the lane helpers.
const LANES: usize = 4;

/// Safe lane-structured backend implementing [`HqcKernel`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdHqcKernel;

impl SimdHqcKernel {
    /// Creates the stateless backend.
    pub const fn new() -> Self {
        Self
    }
}

impl HqcKernel for SimdHqcKernel {
    fn mul(&self, n: usize, out: &mut [u8], left: &[u8], right: &[u8]) -> Result<()> {
        mul::kernel_mul(n, out, left, right)
    }

    fn mul_truncate(
        &self,
        n: usize,
        out: &mut [u8],
        left: &[u8],
        right: &[u8],
        bits: usize,
    ) -> Result<()> {
        self.mul(n, out, left, right)?;
        let full = bits / 8;
        let remainder = bits % 8;
        if let Some(tail) = out.get_mut(full..) {
            for byte in tail.iter_mut() {
                *byte = 0;
            }
        }
        if remainder != 0 {
            let mask = 1_u8
                .checked_shl(u32::try_from(remainder).unwrap_or(0))
                .and_then(|value| value.checked_sub(1))
                .unwrap_or(0);
            if let Some(byte) = out.get_mut(full) {
                *byte &= mask;
            }
        }
        Ok(())
    }

    fn xor_assign(&self, target: &mut [u8], other: &[u8]) -> Result<()> {
        if target.len() != other.len() {
            return Err(pqcore_types::Error::invalid_length(0x1201));
        }
        let (target_lanes, target_tail) = target.as_chunks_mut::<LANES>();
        let (other_lanes, other_tail) = other.as_chunks::<LANES>();
        for (target_lane, other_lane) in target_lanes.iter_mut().zip(other_lanes.iter()) {
            for (slot, value) in target_lane.iter_mut().zip(other_lane.iter()) {
                *slot ^= *value;
            }
        }
        for (slot, value) in target_tail.iter_mut().zip(other_tail.iter()) {
            *slot ^= *value;
        }
        Ok(())
    }

    fn rotate(&self, n: usize, out: &mut [u8], input: &[u8], amount: usize) -> Result<()> {
        if input.len() != n.div_ceil(8) || out.len() != n.div_ceil(8) {
            return Err(pqcore_types::Error::invalid_length(0x1201));
        }
        for byte in out.iter_mut() {
            *byte = 0;
        }
        let shift = amount.checked_rem(n).unwrap_or(0);
        let offset = n.wrapping_sub(shift);
        for position in 0..n {
            let source = position.wrapping_add(offset).checked_rem(n).unwrap_or(0);
            if get_bit(input, source) == 1 {
                set_bit(out, position)?;
            }
        }
        Ok(())
    }

    fn hadamard(&self, values: &mut [i32; 128]) -> Result<()> {
        rm::hadamard(values)
    }

    fn rm_expand_sum(&self, word: &[u8], sums: &mut [i32; 128]) -> Result<()> {
        rm::expand_and_sum(word, sums)
    }

    fn rs_syndromes(&self, received: &[u8], syndromes: &mut [u8], t1: usize) -> Result<()> {
        gf::syndromes(received, syndromes, t1)
    }
}

/// Returns one bit of a little-endian bit string.
fn get_bit(vector: &[u8], position: usize) -> u8 {
    match vector.get(position / 8) {
        Some(byte) => (byte >> (position % 8)) & 1,
        None => 0,
    }
}

/// Sets one bit of a little-endian bit string.
fn set_bit(vector: &mut [u8], position: usize) -> Result<()> {
    let shift = u32::try_from(position % 8).unwrap_or(0);
    let byte = vector
        .get_mut(position / 8)
        .ok_or_else(|| pqcore_types::Error::internal(0x1202))?;
    *byte |= 1_u8.wrapping_shl(shift);
    Ok(())
}
