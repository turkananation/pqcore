//! Lane-structured SLH-DSA backend.
//!
//! This crate is a separate, `no_std`, allocation-free, safe-Rust backend for
//! the [`pqcore_slhdsa::kernel::SlhDsaKernel`] contract. It batches independent
//! WOTS+ chains, FORS leaves, and tree nodes into fixed-size lane groups so
//! the per-lane address setup and buffer copies become regular loops the
//! compiler can auto-vectorize.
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

mod multibuffer;

use pqcore_slhdsa::SlhDsaParams;
use pqcore_slhdsa::address::Address;
use pqcore_slhdsa::kernel::{PortableSlhDsaKernel, SlhDsaKernel, WotsChainBatch};
use pqcore_slhdsa::params::HashFamily;
use pqcore_types::error::{Error, Result};

/// Number of independent buffers processed per lane group.
pub const LANES: usize = 4;

const MAX_N: usize = 32;
const DETAIL_LENGTH: u32 = 0x0600;

/// Lane-structured SLH-DSA kernel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SimdSlhDsaKernel;

impl SimdSlhDsaKernel {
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

impl SlhDsaKernel for SimdSlhDsaKernel {
    fn f<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        PortableSlhDsaKernel::new().f::<P>(pk_seed, address, message, out)
    }

    fn h<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        PortableSlhDsaKernel::new().h::<P>(pk_seed, address, message, out)
    }

    fn t<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        PortableSlhDsaKernel::new().t::<P>(pk_seed, address, message, out)
    }

    fn prf<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        sk_seed: &[u8],
        address: &Address,
        out: &mut [u8],
    ) -> Result<()> {
        PortableSlhDsaKernel::new().prf::<P>(pk_seed, sk_seed, address, out)
    }

    fn prf_msg<P: SlhDsaParams>(
        &self,
        sk_prf: &[u8],
        opt_rand: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        PortableSlhDsaKernel::new().prf_msg::<P>(sk_prf, opt_rand, message, out)
    }

    fn h_msg<P: SlhDsaParams>(
        &self,
        randomizer: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        PortableSlhDsaKernel::new().h_msg::<P>(randomizer, pk_seed, pk_root, message, out)
    }

    fn wots_chain_batch<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        batch: &mut WotsChainBatch<'_>,
    ) -> Result<()> {
        let n = P::N;
        let inputs = batch.inputs;
        let chains = batch.chains;
        let starts = batch.starts;
        let steps = batch.steps;
        let outputs = &mut *batch.outputs;
        let total = count(n, inputs.len())?;
        if chains.len() != total
            || starts.len() != total
            || steps.len() != total
            || outputs.len() != inputs.len()
        {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let w = 1_u32
            .checked_shl(u32::try_from(P::LG_W).unwrap_or(0))
            .unwrap_or(0);
        for index in 0..total {
            let end = starts
                .get(index)
                .copied()
                .unwrap_or(0)
                .checked_add(steps.get(index).copied().unwrap_or(0))
                .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
            if end >= w {
                return Err(Error::invalid_length(DETAIL_LENGTH));
            }
        }
        let portable = PortableSlhDsaKernel::new();
        let mut lanes = Lanes::new(n);
        let mut group = 0_usize;
        while group < total {
            let group_len = LANES.min(total.wrapping_sub(group));
            lanes.prepare(inputs, chains, steps, group, group_len, address);
            lanes.advance::<P>(&portable, pk_seed, starts, steps, group, group_len)?;
            lanes.emit(outputs, group, group_len);
            group = group.wrapping_add(LANES);
        }
        Ok(())
    }

    fn tree_hash_batch<P: SlhDsaParams>(
        &self,
        left: &[u8],
        right: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        let n = P::N;
        let total = count(n, left.len())?;
        if right.len() != left.len() || outputs.len() != left.len() || addresses.len() != total {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let portable = PortableSlhDsaKernel::new();
        let mut pair = [0_u8; MAX_N * 2];
        let mut group = 0_usize;
        while group < total {
            let group_len = LANES.min(total.wrapping_sub(group));
            for lane in 0..group_len {
                let index = group.wrapping_add(lane);
                let offset = index.wrapping_mul(n);
                let Some(address) = addresses.get(index) else {
                    return Err(Error::internal(DETAIL_LENGTH));
                };
                let left = left.get(offset..offset.wrapping_add(n)).unwrap_or(&[]);
                let right = right.get(offset..offset.wrapping_add(n)).unwrap_or(&[]);
                if let Some(target) = pair.get_mut(..n) {
                    target.copy_from_slice(left);
                }
                if let Some(target) = pair.get_mut(n..n.wrapping_mul(2)) {
                    target.copy_from_slice(right);
                }
                portable.h::<P>(
                    pk_seed,
                    address,
                    pair.get(..n.wrapping_mul(2)).unwrap_or(&[]),
                    outputs
                        .get_mut(offset..offset.wrapping_add(n))
                        .unwrap_or(&mut []),
                )?;
            }
            group = group.wrapping_add(LANES);
        }
        Ok(())
    }

    fn fors_leaf_batch<P: SlhDsaParams>(
        &self,
        secrets: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        let n = P::N;
        let total = count(n, secrets.len())?;
        if outputs.len() != secrets.len() || addresses.len() != total {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let portable = PortableSlhDsaKernel::new();
        let mut group = 0_usize;
        while group < total {
            let group_len = LANES.min(total.wrapping_sub(group));
            for lane in 0..group_len {
                let index = group.wrapping_add(lane);
                let offset = index.wrapping_mul(n);
                let Some(address) = addresses.get(index) else {
                    return Err(Error::internal(DETAIL_LENGTH));
                };
                portable.f::<P>(
                    pk_seed,
                    address,
                    secrets.get(offset..offset.wrapping_add(n)).unwrap_or(&[]),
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

/// Fixed-size lane group used to batch independent WOTS+ chains.
struct Lanes {
    n: usize,
    current: [[u8; MAX_N]; LANES],
    next: [[u8; MAX_N]; LANES],
    addresses: [Address; LANES],
    longest: u32,
}

impl Lanes {
    fn new(n: usize) -> Self {
        Self {
            n,
            current: [[0_u8; MAX_N]; LANES],
            next: [[0_u8; MAX_N]; LANES],
            addresses: [Address::new(); LANES],
            longest: 0,
        }
    }

    fn prepare(
        &mut self,
        inputs: &[u8],
        chains: &[u32],
        steps: &[u32],
        group: usize,
        group_len: usize,
        address: &Address,
    ) {
        self.longest = 0;
        for lane in 0..group_len {
            let index = group.wrapping_add(lane);
            let offset = index.wrapping_mul(self.n);
            if let (Some(target), Some(source)) = (
                self.current
                    .get_mut(lane)
                    .and_then(|buffer| buffer.get_mut(..self.n)),
                inputs.get(offset..offset.wrapping_add(self.n)),
            ) {
                target.copy_from_slice(source);
            }
            if let Some(lane_address) = self.addresses.get_mut(lane) {
                *lane_address = *address;
                lane_address.set_chain(chains.get(index).copied().unwrap_or(0));
            }
            self.longest = self.longest.max(steps.get(index).copied().unwrap_or(0));
        }
    }

    fn advance<P: SlhDsaParams>(
        &mut self,
        portable: &PortableSlhDsaKernel,
        pk_seed: &[u8],
        starts: &[u32],
        steps: &[u32],
        base: usize,
        group_len: usize,
    ) -> Result<()> {
        let mut position = 0_u32;
        let chains = (starts, steps);
        while position < self.longest {
            self.step::<P>(portable, pk_seed, chains, base, group_len, position)?;
            position = position.wrapping_add(1);
        }
        Ok(())
    }

    /// Hashes one chain position for every lane in the group.
    fn step<P: SlhDsaParams>(
        &mut self,
        portable: &PortableSlhDsaKernel,
        pk_seed: &[u8],
        chains: (&[u32], &[u32]),
        group: usize,
        group_len: usize,
        position: u32,
    ) -> Result<()> {
        let (starts, steps) = chains;
        for lane in 0..group_len {
            let index = group.wrapping_add(lane);
            if position >= steps.get(index).copied().unwrap_or(0) {
                continue;
            }
            let Some(lane_address) = self.addresses.get_mut(lane) else {
                return Err(Error::internal(DETAIL_LENGTH));
            };
            lane_address.set_hash(
                starts
                    .get(index)
                    .copied()
                    .unwrap_or(0)
                    .wrapping_add(position),
            );
        }
        let mut hashed_four_way = false;
        if P::FAMILY == HashFamily::Shake && multibuffer::available() {
            hashed_four_way = self.try_hash_four_way::<P>(pk_seed)?;
        }
        if !hashed_four_way {
            for lane in 0..group_len {
                let index = group.wrapping_add(lane);
                if position >= steps.get(index).copied().unwrap_or(0) {
                    continue;
                }
                let Some(lane_address) = self.addresses.get_mut(lane) else {
                    return Err(Error::internal(DETAIL_LENGTH));
                };
                let source = self
                    .current
                    .get(lane)
                    .and_then(|buffer| buffer.get(..P::N))
                    .unwrap_or(&[]);
                let target = self
                    .next
                    .get_mut(lane)
                    .and_then(|buffer| buffer.get_mut(..P::N))
                    .unwrap_or(&mut []);
                portable.f::<P>(pk_seed, lane_address, source, target)?;
            }
        }
        for lane in 0..group_len {
            let index = group.wrapping_add(lane);
            if position < steps.get(index).copied().unwrap_or(0)
                && let (Some(target), Some(source)) = (
                    self.current
                        .get_mut(lane)
                        .and_then(|buffer| buffer.get_mut(..P::N)),
                    self.next.get(lane).and_then(|buffer| buffer.get(..P::N)),
                )
            {
                target.copy_from_slice(source);
            }
        }
        Ok(())
    }

    /// Hashes the four lane buffers with the four-way SHAKE sponge.
    fn try_hash_four_way<P: SlhDsaParams>(&mut self, pk_seed: &[u8]) -> Result<bool> {
        let n = P::N;
        let messages = self
            .current
            .each_ref()
            .map(|buffer| buffer.get(..n).unwrap_or(&[]));
        let addresses = self.addresses.each_ref();
        let outputs = self
            .next
            .each_mut()
            .map(|buffer| buffer.get_mut(..n).unwrap_or(&mut []));
        multibuffer::tweakable_f_x4(pk_seed, addresses, messages, outputs)
    }

    fn emit(&self, outputs: &mut [u8], group: usize, group_len: usize) {
        for lane in 0..group_len {
            let index = group.wrapping_add(lane);
            let offset = index.wrapping_mul(self.n);
            if let (Some(target), Some(source)) = (
                outputs.get_mut(offset..offset.wrapping_add(self.n)),
                self.current
                    .get(lane)
                    .and_then(|buffer| buffer.get(..self.n)),
            ) {
                target.copy_from_slice(source);
            }
        }
    }
}
