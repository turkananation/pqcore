//! Lane-structured LMS/LM-OTS backend.
//!
//! This crate is a separate, `no_std`, allocation-free, safe-Rust backend for
//! the [`pqcore_lms::kernel::LmsKernel`] contract. It groups independent
//! LM-OTS chains and Merkle tree nodes into fixed four-lane batches so the
//! per-lane address setup and buffer copies become regular loops the compiler
//! can auto-vectorize.
//!
//! It contains no architecture-specific intrinsics and no `unsafe`. No
//! speedup or side-channel claim is made; the evidence is bit-identical
//! differential testing against the portable reference kernel.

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

use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
use pqcore_lms::params::LmOtsParams;
use pqcore_types::error::{Error, Result};

/// Number of independent lanes per group.
pub const LANES: usize = 4;

const DETAIL_LENGTH: u32 = 0x0700;

/// Lane-structured LMS kernel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdLmsKernel;

impl SimdLmsKernel {
    /// Creates the stateless backend.
    pub const fn new() -> Self {
        Self
    }
}

fn count(n: usize, length: usize) -> Result<usize> {
    if n == 0 || !length.is_multiple_of(n) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    length
        .checked_div(n)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))
}

impl LmsKernel for SimdLmsKernel {
    fn hash(&self, params: LmOtsParams, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        PortableLmsKernel::new().hash(params, parts, out)
    }

    fn chain_batch(
        &self,
        params: LmOtsParams,
        id: &[u8; 16],
        q: u32,
        chains: &[u16],
        starts: &[u8],
        steps: &[u8],
        values: &mut [u8],
    ) -> Result<()> {
        let n = params.n();
        let total = count(n, values.len())?;
        if chains.len() != total || starts.len() != total || steps.len() != total {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let portable = PortableLmsKernel::new();
        let mut group = 0_usize;
        while group < total {
            let group_len = LANES.min(total.wrapping_sub(group));
            let mut longest = 0_u32;
            for lane in 0..group_len {
                let index = group.wrapping_add(lane);
                longest = longest.max(u32::from(steps.get(index).copied().unwrap_or(0)));
            }
            let mut position = 0_u32;
            while position < longest {
                for lane in 0..group_len {
                    let index = group.wrapping_add(lane);
                    let step = u32::from(steps.get(index).copied().unwrap_or(0));
                    if position >= step {
                        continue;
                    }
                    let offset = index.wrapping_mul(n);
                    let start = u32::from(starts.get(index).copied().unwrap_or(0))
                        .wrapping_add(position);
                    let chain = chains.get(index).copied().unwrap_or(0);
                    portable.chain_batch(
                        params,
                        id,
                        q,
                        &[chain],
                        &[u8::try_from(start).unwrap_or(u8::MAX)],
                        &[1],
                        values
                            .get_mut(offset..offset.wrapping_add(n))
                            .unwrap_or(&mut []),
                    )?;
                }
                position = position.wrapping_add(1);
            }
            group = group.wrapping_add(LANES);
        }
        Ok(())
    }

    fn tree_hash_batch(
        &self,
        params: LmOtsParams,
        id: &[u8; 16],
        nodes: &[u32],
        domains: &[u16],
        children: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        let n = params.n();
        let total = count(n, outputs.len())?;
        if nodes.len() != total || domains.len() != total {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let portable = PortableLmsKernel::new();
        let mut group = 0_usize;
        while group < total {
            let group_len = LANES.min(total.wrapping_sub(group));
            for lane in 0..group_len {
                let index = group.wrapping_add(lane);
                let offset = index.wrapping_mul(n);
                let left = children
                    .get(offset..offset.wrapping_add(n))
                    .unwrap_or(&[]);
                let right_offset = children.len().wrapping_div(2).wrapping_add(offset);
                let right = children
                    .get(right_offset..right_offset.wrapping_add(n))
                    .unwrap_or(&[]);
                let mut children_pair = [0_u8; 64];
                if let Some(target) = children_pair.get_mut(..n) {
                    target.copy_from_slice(left);
                }
                if let Some(target) = children_pair.get_mut(n..2 * n) {
                    target.copy_from_slice(right);
                }
                portable.tree_hash_batch(
                    params,
                    id,
                    nodes.get(index..index.wrapping_add(1)).unwrap_or(&[]),
                    domains.get(index..index.wrapping_add(1)).unwrap_or(&[]),
                    children_pair.get(..2 * n).unwrap_or(&[]),
                    outputs
                        .get_mut(offset..offset.wrapping_add(n))
                        .unwrap_or(&mut []),
                )?;
            }
            group = group.wrapping_add(LANES);
        }
        Ok(())
    }
}
