//! Lane-structured XMSS/WOTS+ backend.
//!
//! This crate is a separate, `no_std`, allocation-free, safe-Rust backend for
//! the [`pqcore_xmss::kernel::XmssKernel`] contract. Independent WOTS+ chains,
//! L-tree nodes, and Merkle tree nodes are processed in fixed four-lane
//! groups so the per-lane address setup and buffer copies become regular
//! loops the compiler can auto-vectorize.
//!
//! No architecture intrinsics and no `unsafe` are used. No speedup or
//! side-channel claim is made; the evidence is bit-identical differential
//! testing against the portable reference kernel.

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

use pqcore_types::error::{Error, Result};
use pqcore_xmss::address::Address;
use pqcore_xmss::kernel::{PortableXmssKernel, XmssKernel};
use pqcore_xmss::params::XmssHash;

/// Number of independent lanes per group.
pub const LANES: usize = 4;

const DETAIL_LENGTH: u32 = 0x0800;

/// Lane-structured XMSS kernel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdXmssKernel;

impl SimdXmssKernel {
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

impl XmssKernel for SimdXmssKernel {
    fn f(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
        PortableXmssKernel::new().f(hash, key, message, out)
    }

    fn h(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
        PortableXmssKernel::new().h(hash, key, message, out)
    }

    fn h_msg(&self, hash: XmssHash, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        PortableXmssKernel::new().h_msg(hash, key, parts, out)
    }

    fn prf(&self, hash: XmssHash, key: &[u8], address: &[u8; 32], out: &mut [u8]) -> Result<()> {
        PortableXmssKernel::new().prf(hash, key, address, out)
    }

    fn prf_keygen(
        &self,
        hash: XmssHash,
        key: &[u8],
        seed: &[u8],
        address: &[u8; 32],
        out: &mut [u8],
    ) -> Result<()> {
        PortableXmssKernel::new().prf_keygen(hash, key, seed, address, out)
    }

    fn chain_batch(
        &self,
        hash: XmssHash,
        address: Address,
        seed: &[u8],
        starts: &[u32],
        steps: &[u32],
        values: &mut [u8],
    ) -> Result<()> {
        let n = hash.n();
        let total = count(n, values.len())?;
        if starts.len() != total || steps.len() != total || seed.len() != n {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let portable = PortableXmssKernel::new();
        let mut group = 0_usize;
        while group < total {
            let group_len = LANES.min(total.wrapping_sub(group));
            let mut longest = 0_u32;
            for lane in 0..group_len {
                let index = group.wrapping_add(lane);
                longest = longest.max(steps.get(index).copied().unwrap_or(0));
            }
            let mut position = 0_u32;
            while position < longest {
                for lane in 0..group_len {
                    let index = group.wrapping_add(lane);
                    if position >= steps.get(index).copied().unwrap_or(0) {
                        continue;
                    }
                    let offset = index.wrapping_mul(n);
                    let start = starts
                        .get(index)
                        .copied()
                        .unwrap_or(0)
                        .wrapping_add(position);
                    portable.chain_batch(
                        hash,
                        address,
                        seed,
                        &[start],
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

    fn ltree_batch(
        &self,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        let n = hash.n();
        let total = count(n, outputs.len())?;
        if left.len() != outputs.len() || right.len() != outputs.len() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let portable = PortableXmssKernel::new();
        let mut group = 0_usize;
        while group < total {
            let group_len = LANES.min(total.wrapping_sub(group));
            for lane in 0..group_len {
                let index = group.wrapping_add(lane);
                let offset = index.wrapping_mul(n);
                portable.ltree_batch(
                    hash,
                    address,
                    left.get(offset..offset.wrapping_add(n)).unwrap_or(&[]),
                    right.get(offset..offset.wrapping_add(n)).unwrap_or(&[]),
                    seed,
                    outputs
                        .get_mut(offset..offset.wrapping_add(n))
                        .unwrap_or(&mut []),
                )?;
            }
            group = group.wrapping_add(LANES);
        }
        Ok(())
    }

    fn tree_hash_batch(
        &self,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        let n = hash.n();
        let total = count(n, outputs.len())?;
        if left.len() != outputs.len() || right.len() != outputs.len() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let portable = PortableXmssKernel::new();
        let mut group = 0_usize;
        while group < total {
            let group_len = LANES.min(total.wrapping_sub(group));
            for lane in 0..group_len {
                let index = group.wrapping_add(lane);
                let offset = index.wrapping_mul(n);
                portable.tree_hash_batch(
                    hash,
                    address,
                    left.get(offset..offset.wrapping_add(n)).unwrap_or(&[]),
                    right.get(offset..offset.wrapping_add(n)).unwrap_or(&[]),
                    seed,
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
