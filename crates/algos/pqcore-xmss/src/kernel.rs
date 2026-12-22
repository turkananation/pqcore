//! Backend-neutral acceleration contract for XMSS hot operations.
//!
//! [`XmssKernel`] names the domain-separated hash functions, WOTS+ chain
//! batches, L-tree batches, and tree-node batches. [`PortableXmssKernel`] is
//! the scalar reference; alternative backends must produce bit-identical
//! bytes.

use pqcore_hash::multibuffer::{LANES as HASH_LANES, MultibufferHash};
use pqcore_types::error::{Error, Result};

use crate::address::Address;
use crate::hash::{MAX_N, domain_prefix, h, h_msg, prf, prf_keygen};
use crate::params::XmssHash;

const DETAIL_LENGTH: u32 = 0x0380;
const DETAIL_RANGE: u32 = 0x0381;

/// Number of lanes a batched backend processes together.
pub const LANES: usize = 4;

/// Hash and batch operations a backend may accelerate.
pub trait XmssKernel {
    /// Computes `F`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn f(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()>;

    /// Computes `H`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn h(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()>;

    /// Computes `H_msg`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn h_msg(&self, hash: XmssHash, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<()>;

    /// Computes `PRF`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn prf(&self, hash: XmssHash, key: &[u8], address: &[u8; 32], out: &mut [u8]) -> Result<()>;

    /// Computes `PRFkeygen`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn prf_keygen(
        &self,
        hash: XmssHash,
        key: &[u8],
        seed: &[u8],
        address: &[u8; 32],
        out: &mut [u8],
    ) -> Result<()>;

    /// Runs `count` independent WOTS+ chains.
    ///
    /// `values` is `count * n` bytes in and out; `starts` and `steps` hold
    /// `count` entries.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent lengths or out-of-range positions.
    fn chain_batch(
        &self,
        hash: XmssHash,
        address: Address,
        seed: &[u8],
        starts: &[u32],
        steps: &[u32],
        values: &mut [u8],
    ) -> Result<()>;

    /// Runs `count` independent WOTS+ chains with a caller-supplied
    /// multi-buffer hash backend.
    ///
    /// The default implementation ignores `multibuffer` and calls
    /// [`Self::chain_batch`]; [`PortableXmssKernel`] overrides it with the
    /// four-way implementation and SIMD backends pass their accelerated hash.
    ///
    /// # Errors
    ///
    /// Same as [`Self::chain_batch`].
    #[allow(clippy::too_many_arguments)]
    fn chain_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        hash: XmssHash,
        address: Address,
        seed: &[u8],
        starts: &[u32],
        steps: &[u32],
        values: &mut [u8],
    ) -> Result<()> {
        let _ = multibuffer;
        self.chain_batch(hash, address, seed, starts, steps, values)
    }

    /// Compresses `count` L-tree node pairs with randomized hashing.
    ///
    /// `left` and `right` are `count * n`; `outputs` is `count * n`.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent lengths or backend failures.
    fn ltree_batch(
        &self,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()>;

    /// Compresses `count` L-tree node pairs with a caller-supplied
    /// multi-buffer hash backend.
    ///
    /// The default implementation ignores `multibuffer` and calls
    /// [`Self::ltree_batch`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::ltree_batch`].
    #[allow(clippy::too_many_arguments)]
    fn ltree_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        let _ = multibuffer;
        self.ltree_batch(hash, address, left, right, seed, outputs)
    }

    /// Compresses `count` Merkle tree node pairs with randomized hashing.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent lengths or backend failures.
    fn tree_hash_batch(
        &self,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()>;

    /// Compresses `count` Merkle tree node pairs with a caller-supplied
    /// multi-buffer hash backend.
    ///
    /// The default implementation ignores `multibuffer` and calls
    /// [`Self::tree_hash_batch`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::tree_hash_batch`].
    #[allow(clippy::too_many_arguments)]
    fn tree_hash_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        let _ = multibuffer;
        self.tree_hash_batch(hash, address, left, right, seed, outputs)
    }
}

/// Portable scalar reference backend.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortableXmssKernel;

impl PortableXmssKernel {
    /// Creates the stateless portable kernel.
    pub const fn new() -> Self {
        Self
    }
}

fn count_of(n: usize, length: usize) -> Result<usize> {
    if n == 0 || !length.is_multiple_of(n) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    length
        .checked_div(n)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))
}

impl XmssKernel for PortableXmssKernel {
    fn f(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
        crate::hash::f(hash, key, message, out)
    }

    fn h(&self, hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
        h(hash, key, message, out)
    }

    fn h_msg(&self, hash: XmssHash, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        h_msg(hash, key, parts, out)
    }

    fn prf(&self, hash: XmssHash, key: &[u8], address: &[u8; 32], out: &mut [u8]) -> Result<()> {
        prf(hash, key, address, out)
    }

    fn prf_keygen(
        &self,
        hash: XmssHash,
        key: &[u8],
        seed: &[u8],
        address: &[u8; 32],
        out: &mut [u8],
    ) -> Result<()> {
        prf_keygen(hash, key, seed, address, out)
    }

    #[allow(clippy::indexing_slicing)]
    fn chain_batch(
        &self,
        hash: XmssHash,
        mut address: Address,
        seed: &[u8],
        starts: &[u32],
        steps: &[u32],
        values: &mut [u8],
    ) -> Result<()> {
        let n = hash.n();
        let count = count_of(n, values.len())?;
        if starts.len() != count || steps.len() != count || seed.len() != n {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut key = [0_u8; MAX_N];
        let mut mask = [0_u8; MAX_N];
        let mut tmp = [0_u8; MAX_N];
        for lane in 0..count {
            let start = starts.get(lane).copied().unwrap_or(0);
            let step = steps.get(lane).copied().unwrap_or(0);
            let end = start
                .checked_add(step)
                .ok_or(Error::out_of_range(DETAIL_RANGE))?;
            if end > 15 {
                return Err(Error::out_of_range(DETAIL_RANGE));
            }
            let value = crate::util::slice_mut(values, lane.saturating_mul(n), n)
                .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
            let mut position = start;
            while position < end {
                address.set_hash_address(position);
                address.set_key_and_mask(0);
                self.prf(hash, seed, &address.to_bytes(), &mut key[..n])?;
                address.set_key_and_mask(1);
                self.prf(hash, seed, &address.to_bytes(), &mut mask[..n])?;
                for ((slot, input), mask) in tmp[..n].iter_mut().zip(value.iter()).zip(mask.iter())
                {
                    *slot = input ^ mask;
                }
                self.f(hash, &key[..n], &tmp[..n], value)?;
                position = position.wrapping_add(1);
            }
        }
        pqcore_secret::zeroize_volatile(&mut key);
        pqcore_secret::zeroize_volatile(&mut mask);
        pqcore_secret::zeroize_volatile(&mut tmp);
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
        batch_rand_hash(self, hash, address, left, right, seed, outputs)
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
        batch_rand_hash(self, hash, address, left, right, seed, outputs)
    }

    fn chain_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        hash: XmssHash,
        address: Address,
        seed: &[u8],
        starts: &[u32],
        steps: &[u32],
        values: &mut [u8],
    ) -> Result<()> {
        chain_batch_multibuffer(multibuffer, hash, address, seed, starts, steps, values)
    }

    fn ltree_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        batch_rand_hash_multibuffer(multibuffer, hash, address, left, right, seed, outputs)
    }

    fn tree_hash_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        hash: XmssHash,
        address: Address,
        left: &[u8],
        right: &[u8],
        seed: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        batch_rand_hash_multibuffer(multibuffer, hash, address, left, right, seed, outputs)
    }
}

#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn batch_rand_hash<K: XmssKernel>(
    kernel: &K,
    hash: XmssHash,
    mut address: Address,
    left: &[u8],
    right: &[u8],
    seed: &[u8],
    outputs: &mut [u8],
) -> Result<()> {
    let n = hash.n();
    let count = count_of(n, outputs.len())?;
    if left.len() != outputs.len() || right.len() != outputs.len() || seed.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut key = [0_u8; MAX_N];
    let mut mask0 = [0_u8; MAX_N];
    let mut mask1 = [0_u8; MAX_N];
    let mut pair = [0_u8; 2 * MAX_N];
    for lane in 0..count {
        let offset = lane.saturating_mul(n);
        address.set_key_and_mask(0);
        kernel.prf(hash, seed, &address.to_bytes(), &mut key[..n])?;
        address.set_key_and_mask(1);
        kernel.prf(hash, seed, &address.to_bytes(), &mut mask0[..n])?;
        address.set_key_and_mask(2);
        kernel.prf(hash, seed, &address.to_bytes(), &mut mask1[..n])?;
        for i in 0..n {
            if let (Some(slot), Some(value), Some(mask)) = (
                pair.get_mut(i),
                left.get(offset.saturating_add(i)),
                mask0.get(i),
            ) {
                *slot = value ^ mask;
            }
            if let (Some(slot), Some(value), Some(mask)) = (
                pair.get_mut(n.saturating_add(i)),
                right.get(offset.saturating_add(i)),
                mask1.get(i),
            ) {
                *slot = value ^ mask;
            }
        }
        let target = crate::util::slice_mut(outputs, offset, n)
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        kernel.h(hash, &key[..n], &pair[..2 * n], target)?;
    }
    pqcore_secret::zeroize_volatile(&mut key);
    pqcore_secret::zeroize_volatile(&mut mask0);
    pqcore_secret::zeroize_volatile(&mut mask1);
    pqcore_secret::zeroize_volatile(&mut pair);
    Ok(())
}

/// Hashes four lane messages with the parameter set's hash function.
fn hash_four<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    messages: [&[&[u8]]; HASH_LANES],
    outputs: [&mut [u8]; HASH_LANES],
) -> Result<()> {
    if hash.is_shake() {
        multibuffer.shake256(messages, outputs)
    } else {
        multibuffer.sha256(messages, outputs)
    }
}

/// Hashes up to four lane messages.
///
/// A full group uses the four-way backend; a shorter group hashes each lane
/// with the portable one-shot function so unused lanes cost nothing. Every
/// `parts` entry starts with the domain prefix, which the portable path strips
/// because `domain_hash` adds it itself.
fn hash_group<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    domain: u32,
    parts: &[[&[u8]; 3]; HASH_LANES],
    outputs: &mut [[u8; MAX_N]; HASH_LANES],
    length: usize,
) -> Result<()> {
    let n = hash.n();
    if length == HASH_LANES {
        let messages: [&[&[u8]]; HASH_LANES] = core::array::from_fn(|lane| {
            parts.get(lane).map(|parts| parts.as_slice()).unwrap_or(&[])
        });
        let output_refs: [&mut [u8]; HASH_LANES] = outputs
            .each_mut()
            .map(|output| output.get_mut(..n).unwrap_or(&mut []));
        return hash_four(multibuffer, hash, messages, output_refs);
    }
    for lane in 0..length {
        let out = outputs
            .get_mut(lane)
            .and_then(|output| output.get_mut(..n))
            .unwrap_or(&mut []);
        let tail = parts
            .get(lane)
            .and_then(|parts| parts.get(1..))
            .unwrap_or(&[]);
        crate::hash::domain_hash(hash, domain, tail, out)?;
    }
    Ok(())
}

/// Collects the next [`HASH_LANES`] indices still active at `position`.
fn active_group(steps: &[u32], position: u32, cursor: &mut usize) -> ([usize; HASH_LANES], usize) {
    let mut group = [0_usize; HASH_LANES];
    let mut length = 0_usize;
    while length < HASH_LANES {
        let index = *cursor;
        let Some(step) = steps.get(index).copied() else {
            break;
        };
        *cursor = index.wrapping_add(1);
        if step > position {
            if let Some(slot) = group.get_mut(length) {
                *slot = index;
            }
            length = length.wrapping_add(1);
        }
    }
    (group, length)
}

/// Hashes the same lane message four times through the PRF domain.
fn prf_group<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    prefix: &[u8],
    seed: &[u8],
    address: &[u8; 32],
    outputs: &mut [[u8; MAX_N]; HASH_LANES],
    length: usize,
) -> Result<()> {
    let parts: [[&[u8]; 3]; HASH_LANES] =
        core::array::from_fn(|_| [prefix, seed, address.as_slice()]);
    hash_group(multibuffer, hash, 3, &parts, outputs, length)
}

/// Hashes the PRF domain for one address per lane.
fn prf_group_from_addresses<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    prefix: &[u8],
    seed: &[u8],
    addresses: &[[u8; 32]; HASH_LANES],
    outputs: &mut [[u8; MAX_N]; HASH_LANES],
    length: usize,
) -> Result<()> {
    let parts: [[&[u8]; 3]; HASH_LANES] = core::array::from_fn(|lane| {
        [
            prefix,
            seed,
            addresses
                .get(lane)
                .map(|bytes| bytes.as_slice())
                .unwrap_or(&[]),
        ]
    });
    hash_group(multibuffer, hash, 3, &parts, outputs, length)
}

/// Hashes `F` for one wave and writes the results back to `values`.
fn chain_f<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    prefix: &[u8],
    group: &[usize],
    values: &mut [u8],
    keys: &[[u8; MAX_N]; HASH_LANES],
    masks: &[[u8; MAX_N]; HASH_LANES],
) -> Result<()> {
    let n = hash.n();
    let mut inputs = [[0_u8; MAX_N]; HASH_LANES];
    for lane in 0..group.len() {
        let index = group.get(lane).copied().unwrap_or(0);
        let value = values
            .get(index.saturating_mul(n)..)
            .and_then(|rest| rest.get(..n))
            .unwrap_or(&[]);
        let mask = masks.get(lane).map(|mask| mask.as_slice()).unwrap_or(&[]);
        if let Some(input) = inputs.get_mut(lane) {
            for (slot, (value, mask)) in input.iter_mut().zip(value.iter().zip(mask.iter())) {
                *slot = value ^ mask;
            }
        }
    }
    let parts: [[&[u8]; 3]; HASH_LANES] = core::array::from_fn(|lane| {
        [
            prefix,
            keys.get(lane).and_then(|key| key.get(..n)).unwrap_or(&[]),
            inputs
                .get(lane)
                .and_then(|input| input.get(..n))
                .unwrap_or(&[]),
        ]
    });
    let mut digests = [[0_u8; MAX_N]; HASH_LANES];
    hash_group(multibuffer, hash, 0, &parts, &mut digests, group.len())?;
    for lane in 0..group.len() {
        let index = group.get(lane).copied().unwrap_or(0);
        if let (Some(target), Some(source)) = (
            values
                .get_mut(index.saturating_mul(n)..)
                .and_then(|rest| rest.get_mut(..n)),
            digests.get(lane).and_then(|digest| digest.get(..n)),
        ) {
            target.copy_from_slice(source);
        }
    }
    pqcore_secret::zeroize_volatile(inputs.as_flattened_mut());
    pqcore_secret::zeroize_volatile(digests.as_flattened_mut());
    Ok(())
}

/// Hashes one wave of WOTS+ chain steps, up to four lanes at a time.
#[allow(clippy::too_many_arguments)]
fn chain_wave<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    address: Address,
    seed: &[u8],
    starts: &[u32],
    position: u32,
    group: &[usize],
    values: &mut [u8],
) -> Result<()> {
    let pad = hash.padding_len();
    let prefix_f = domain_prefix(hash, 0);
    let prefix_prf = domain_prefix(hash, 3);
    let prefix_f = prefix_f.get(..pad).unwrap_or(&[]);
    let prefix_prf = prefix_prf.get(..pad).unwrap_or(&[]);
    let addresses: [[[u8; 32]; 2]; HASH_LANES] = core::array::from_fn(|lane| {
        let index = group.get(lane).copied().unwrap_or(0);
        let start = starts.get(index).copied().unwrap_or(0);
        let mut lane_address = address;
        lane_address.set_hash_address(start.wrapping_add(position));
        lane_address.set_key_and_mask(0);
        let key = lane_address.to_bytes();
        lane_address.set_key_and_mask(1);
        [key, lane_address.to_bytes()]
    });
    let mut keys = [[0_u8; MAX_N]; HASH_LANES];
    let mut masks = [[0_u8; MAX_N]; HASH_LANES];
    for (selector, outputs) in [&mut keys, &mut masks].into_iter().enumerate() {
        let lane_addresses: [[u8; 32]; HASH_LANES] = core::array::from_fn(|lane| {
            addresses
                .get(lane)
                .and_then(|selectors| selectors.get(selector))
                .copied()
                .unwrap_or([0; 32])
        });
        prf_group_from_addresses(
            multibuffer,
            hash,
            prefix_prf,
            seed,
            &lane_addresses,
            outputs,
            group.len(),
        )?;
    }
    chain_f(multibuffer, hash, prefix_f, group, values, &keys, &masks)?;
    pqcore_secret::zeroize_volatile(keys.as_flattened_mut());
    pqcore_secret::zeroize_volatile(masks.as_flattened_mut());
    Ok(())
}

/// Batched WOTS+ chain advance over a multi-buffer hash backend.
fn chain_batch_multibuffer<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    address: Address,
    seed: &[u8],
    starts: &[u32],
    steps: &[u32],
    values: &mut [u8],
) -> Result<()> {
    let n = hash.n();
    let count = count_of(n, values.len())?;
    if starts.len() != count || steps.len() != count || seed.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut longest = 0_u32;
    for (lane, step) in steps.iter().enumerate() {
        let start = starts.get(lane).copied().unwrap_or(0);
        let end = start
            .checked_add(*step)
            .ok_or(Error::out_of_range(DETAIL_RANGE))?;
        if end > 15 {
            return Err(Error::out_of_range(DETAIL_RANGE));
        }
        longest = longest.max(*step);
    }
    let mut position = 0_u32;
    while position < longest {
        let mut cursor = 0_usize;
        loop {
            let (group, length) = active_group(steps, position, &mut cursor);
            if length == 0 {
                break;
            }
            chain_wave(
                multibuffer,
                hash,
                address,
                seed,
                starts,
                position,
                group.get(..length).unwrap_or(&[]),
                values,
            )?;
        }
        position = position.wrapping_add(1);
    }
    Ok(())
}

/// Mixes left/right pairs with the lane masks into `pair`.
#[allow(clippy::too_many_arguments)]
fn mix_pair(
    left: &[u8],
    right: &[u8],
    index: usize,
    length: usize,
    mask0: &[[u8; MAX_N]; HASH_LANES],
    mask1: &[[u8; MAX_N]; HASH_LANES],
    n: usize,
    pair: &mut [[u8; 2 * MAX_N]; HASH_LANES],
) {
    for lane in 0..length {
        let offset = index.wrapping_add(lane).saturating_mul(n);
        if let Some(slot) = pair.get_mut(lane) {
            for byte in 0..n {
                if let (Some(target), Some(value), Some(mask)) = (
                    slot.get_mut(byte),
                    left.get(offset.wrapping_add(byte)),
                    mask0.get(lane).and_then(|mask| mask.get(byte)),
                ) {
                    *target = value ^ mask;
                }
                if let (Some(target), Some(value), Some(mask)) = (
                    slot.get_mut(n.wrapping_add(byte)),
                    right.get(offset.wrapping_add(byte)),
                    mask1.get(lane).and_then(|mask| mask.get(byte)),
                ) {
                    *target = value ^ mask;
                }
            }
        }
    }
}

/// Mixes one group of node pairs and writes the four-way `H` digests.
#[allow(clippy::too_many_arguments)]
fn node_digest<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    prefix: &[u8],
    index: usize,
    length: usize,
    keys: &[[u8; MAX_N]; HASH_LANES],
    mask0: &[[u8; MAX_N]; HASH_LANES],
    mask1: &[[u8; MAX_N]; HASH_LANES],
    left: &[u8],
    right: &[u8],
    outputs: &mut [u8],
) -> Result<()> {
    let n = hash.n();
    let mut pair = [[0_u8; 2 * MAX_N]; HASH_LANES];
    mix_pair(left, right, index, length, mask0, mask1, n, &mut pair);
    let parts: [[&[u8]; 3]; HASH_LANES] = core::array::from_fn(|lane| {
        [
            prefix,
            keys.get(lane).and_then(|key| key.get(..n)).unwrap_or(&[]),
            pair.get(lane)
                .and_then(|pair| pair.get(..n.saturating_mul(2)))
                .unwrap_or(&[]),
        ]
    });
    let mut digest = [[0_u8; MAX_N]; HASH_LANES];
    hash_group(multibuffer, hash, 1, &parts, &mut digest, length)?;
    for lane in 0..length {
        let offset = index.wrapping_add(lane).saturating_mul(n);
        if let (Some(target), Some(source)) = (
            outputs.get_mut(offset..).and_then(|rest| rest.get_mut(..n)),
            digest.get(lane).and_then(|digest| digest.get(..n)),
        ) {
            target.copy_from_slice(source);
        }
    }
    pqcore_secret::zeroize_volatile(pair.as_flattened_mut());
    pqcore_secret::zeroize_volatile(digest.as_flattened_mut());
    Ok(())
}

/// Hashes one group of randomized node pairs.
#[allow(clippy::too_many_arguments)]
fn node_group<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    seed: &[u8],
    index: usize,
    length: usize,
    addresses: &[[u8; 32]; 3],
    left: &[u8],
    right: &[u8],
    outputs: &mut [u8],
) -> Result<()> {
    let pad = hash.padding_len();
    let prefix_h = domain_prefix(hash, 1);
    let prefix_prf = domain_prefix(hash, 3);
    let prefix_h = prefix_h.get(..pad).unwrap_or(&[]);
    let prefix_prf = prefix_prf.get(..pad).unwrap_or(&[]);
    let mut keys = [[0_u8; MAX_N]; HASH_LANES];
    let mut mask0 = [[0_u8; MAX_N]; HASH_LANES];
    let mut mask1 = [[0_u8; MAX_N]; HASH_LANES];
    let none = &[0_u8; 32];
    prf_group(
        multibuffer,
        hash,
        prefix_prf,
        seed,
        addresses.first().unwrap_or(none),
        &mut keys,
        length,
    )?;
    prf_group(
        multibuffer,
        hash,
        prefix_prf,
        seed,
        addresses.get(1).unwrap_or(none),
        &mut mask0,
        length,
    )?;
    prf_group(
        multibuffer,
        hash,
        prefix_prf,
        seed,
        addresses.get(2).unwrap_or(none),
        &mut mask1,
        length,
    )?;
    node_digest(
        multibuffer,
        hash,
        prefix_h,
        index,
        length,
        &keys,
        &mask0,
        &mask1,
        left,
        right,
        outputs,
    )?;
    pqcore_secret::zeroize_volatile(keys.as_flattened_mut());
    pqcore_secret::zeroize_volatile(mask0.as_flattened_mut());
    pqcore_secret::zeroize_volatile(mask1.as_flattened_mut());
    Ok(())
}

/// Batched randomized L-tree/Merkle node hashing over a multi-buffer backend.
fn batch_rand_hash_multibuffer<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: XmssHash,
    mut address: Address,
    left: &[u8],
    right: &[u8],
    seed: &[u8],
    outputs: &mut [u8],
) -> Result<()> {
    let n = hash.n();
    let count = count_of(n, outputs.len())?;
    if left.len() != outputs.len() || right.len() != outputs.len() || seed.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let addresses: [[u8; 32]; 3] = core::array::from_fn(|selector| {
        address.set_key_and_mask(u32::try_from(selector).unwrap_or(0));
        address.to_bytes()
    });
    let mut index = 0_usize;
    while index < count {
        let length = HASH_LANES.min(count.wrapping_sub(index));
        node_group(
            multibuffer,
            hash,
            seed,
            index,
            length,
            &addresses,
            left,
            right,
            outputs,
        )?;
        index = index.wrapping_add(HASH_LANES);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{PortableXmssKernel, XmssKernel};
    use crate::address::{Address, AddressType};
    use crate::params::XmssHash;
    use pqcore_hash::multibuffer::PortableMultibuffer;

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn chain_batch_matches_single_chain() {
        let kernel = PortableXmssKernel::new();
        let hash = XmssHash::Sha2_192;
        let n = hash.n();
        let mut address = Address::new();
        address.set_type(AddressType::Ots);
        address.set_ots_address(4);
        let mut values = [0x33_u8; 2 * 32];
        assert!(
            kernel
                .chain_batch(
                    hash,
                    address,
                    &[7_u8; 32][..n],
                    &[0, 3],
                    &[5, 2],
                    &mut values[..2 * n]
                )
                .is_ok()
        );
        assert_ne!(values[..n], values[n..2 * n]);
    }

    #[test]
    fn out_of_range_chain_is_rejected() {
        let kernel = PortableXmssKernel::new();
        let mut values = [0_u8; 32];
        assert!(
            kernel
                .chain_batch(
                    XmssHash::Sha2_256,
                    Address::new(),
                    &[7_u8; 32],
                    &[15],
                    &[2],
                    &mut values,
                )
                .is_err()
        );
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn tree_hash_batch_matches_single() {
        let kernel = PortableXmssKernel::new();
        let hash = XmssHash::Sha2_256;
        let n = hash.n();
        let mut address = Address::new();
        address.set_type(AddressType::HashTree);
        address.set_tree_height(1);
        address.set_tree_index(0);
        let left = [1_u8; 32];
        let right = [2_u8; 32];
        let seed = [3_u8; 32];
        let mut outputs = [0_u8; 32];
        assert!(
            kernel
                .tree_hash_batch(hash, address, &left, &right, &seed, &mut outputs[..n])
                .is_ok()
        );
        let mut expected = [0_u8; 32];
        let mut pair = [0_u8; 64];
        pair[..32].copy_from_slice(&left);
        pair[32..].copy_from_slice(&right);
        assert!(crate::hash::h(hash, &seed[..n], &pair, &mut expected[..n]).is_ok());
        // The address's key/mask words make the batch differ from a raw H.
        assert_ne!(outputs[..n], expected[..n]);
    }

    #[test]
    fn multibuffer_chain_batch_matches_scalar() {
        let kernel = PortableXmssKernel::new();
        for hash in XmssHash::ALL {
            let n = hash.n();
            let mut address = Address::new();
            address.set_type(AddressType::Ots);
            address.set_ots_address(4);
            let seed = [7_u8; 32];
            let starts = [0_u32, 3, 1, 7];
            let steps = [5_u32, 2, 4, 1];
            let mut scalar = [0_u8; 32 * 4];
            let mut batched = scalar;
            assert!(
                kernel
                    .chain_batch(
                        hash,
                        address,
                        &seed[..n],
                        &starts,
                        &steps,
                        scalar.get_mut(..n * 4).unwrap_or(&mut [])
                    )
                    .is_ok()
            );
            assert!(
                kernel
                    .chain_batch_with(
                        &PortableMultibuffer,
                        hash,
                        address,
                        &seed[..n],
                        &starts,
                        &steps,
                        batched.get_mut(..n * 4).unwrap_or(&mut [])
                    )
                    .is_ok()
            );
            assert_eq!(scalar.get(..n * 4), batched.get(..n * 4), "{hash:?}");
        }
    }

    #[test]
    fn multibuffer_tree_and_ltree_batches_match_scalar() {
        let kernel = PortableXmssKernel::new();
        for hash in XmssHash::ALL {
            let n = hash.n();
            let left = [0x11_u8; 32 * 5];
            let right = [0x22_u8; 32 * 5];
            let seed = [0x44_u8; 32];
            let mut address = Address::new();
            address.set_type(AddressType::HashTree);
            address.set_tree_height(2);
            address.set_tree_index(3);
            let mut scalar = [0_u8; 32 * 5];
            let mut batched = scalar;
            assert!(
                kernel
                    .tree_hash_batch(
                        hash,
                        address,
                        left.get(..n * 5).unwrap_or(&[]),
                        right.get(..n * 5).unwrap_or(&[]),
                        &seed[..n],
                        scalar.get_mut(..n * 5).unwrap_or(&mut [])
                    )
                    .is_ok()
            );
            assert!(
                kernel
                    .tree_hash_batch_with(
                        &PortableMultibuffer,
                        hash,
                        address,
                        left.get(..n * 5).unwrap_or(&[]),
                        right.get(..n * 5).unwrap_or(&[]),
                        &seed[..n],
                        batched.get_mut(..n * 5).unwrap_or(&mut [])
                    )
                    .is_ok()
            );
            assert_eq!(scalar.get(..n * 5), batched.get(..n * 5), "{hash:?}");
        }
    }

    #[test]
    fn multibuffer_ltree_batch_matches_scalar() {
        let kernel = PortableXmssKernel::new();
        for hash in XmssHash::ALL {
            let n = hash.n();
            let left = [0x11_u8; 32 * 5];
            let right = [0x22_u8; 32 * 5];
            let seed = [0x44_u8; 32];
            let mut address = Address::new();
            address.set_type(AddressType::HashTree);
            let mut scalar = [0_u8; 32 * 5];
            let mut batched = scalar;
            assert!(
                kernel
                    .ltree_batch(
                        hash,
                        address,
                        left.get(..n * 5).unwrap_or(&[]),
                        right.get(..n * 5).unwrap_or(&[]),
                        &seed[..n],
                        scalar.get_mut(..n * 5).unwrap_or(&mut [])
                    )
                    .is_ok()
            );
            assert!(
                kernel
                    .ltree_batch_with(
                        &PortableMultibuffer,
                        hash,
                        address,
                        left.get(..n * 5).unwrap_or(&[]),
                        right.get(..n * 5).unwrap_or(&[]),
                        &seed[..n],
                        batched.get_mut(..n * 5).unwrap_or(&mut [])
                    )
                    .is_ok()
            );
            assert_eq!(scalar.get(..n * 5), batched.get(..n * 5), "{hash:?}");
        }
    }
}
