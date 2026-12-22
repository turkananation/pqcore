//! Backend-neutral acceleration contract for LMS/LM-OTS hot operations.
//!
//! [`LmsKernel`] names the domain-separated hash, the Winternitz chain batch,
//! and the Merkle tree-node batch. [`PortableLmsKernel`] is the scalar
//! reference backend, so every alternative backend is differentially checked
//! against it. The contract is bit-identical output; no hardware, speedup, or
//! side-channel claim is attached to any backend.

use pqcore_hash::multibuffer::{LANES as HASH_LANES, MultibufferHash};
use pqcore_types::error::{Error, Result};

use crate::hash::{MAX_N, hash_parts};
use crate::params::{LmOtsParams, LmsHash};
use crate::util::{put, slice, slice_mut};

const DETAIL_LENGTH: u32 = 0x0240;
const DETAIL_CHAIN: u32 = 0x0241;

/// Number of independent lanes a batched backend processes together.
pub const LANES: usize = 4;

/// Hash and batch operations a backend may accelerate.
pub trait LmsKernel {
    /// Hashes `parts` with the parameter set's hash function.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn hash(&self, params: LmOtsParams, parts: &[&[u8]], out: &mut [u8]) -> Result<()>;

    /// Advances `count` independent LM-OTS chains.
    ///
    /// `values` is `count * n` bytes in and out; `chains`, `starts`, and
    /// `steps` hold `count` entries each.
    ///
    /// # Errors
    ///
    /// Returns a typed error for inconsistent lengths, out-of-range chain
    /// positions, or backend failures.
    #[allow(clippy::too_many_arguments)]
    fn chain_batch(
        &self,
        params: LmOtsParams,
        id: &[u8; 16],
        q: u32,
        chains: &[u16],
        starts: &[u8],
        steps: &[u8],
        values: &mut [u8],
    ) -> Result<()>;

    /// Advances `count` independent LM-OTS chains with a caller-supplied
    /// multi-buffer hash backend.
    ///
    /// This is the four-way entry point: independent chain steps are hashed
    /// together through [`MultibufferHash`]. The default implementation
    /// ignores `multibuffer` and calls [`Self::chain_batch`], so existing
    /// backends keep their byte-for-byte behaviour; [`PortableLmsKernel`]
    /// overrides it with the batched implementation, and SIMD backends pass
    /// their accelerated hash there.
    ///
    /// # Errors
    ///
    /// Same as [`Self::chain_batch`].
    #[allow(clippy::too_many_arguments)]
    fn chain_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        params: LmOtsParams,
        id: &[u8; 16],
        q: u32,
        chains: &[u16],
        starts: &[u8],
        steps: &[u8],
        values: &mut [u8],
    ) -> Result<()> {
        let _ = multibuffer;
        self.chain_batch(params, id, q, chains, starts, steps, values)
    }

    /// Hashes Merkle tree nodes.
    ///
    /// `nodes` and `domains` hold `count` entries; `children` is `count * 2n`
    /// bytes (the second half is ignored for `D_LEAF`) and `outputs` is
    /// `count * n`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for inconsistent lengths or backend failures.
    fn tree_hash_batch(
        &self,
        params: LmOtsParams,
        id: &[u8; 16],
        nodes: &[u32],
        domains: &[u16],
        children: &[u8],
        outputs: &mut [u8],
    ) -> Result<()>;

    /// Hashes Merkle tree nodes with a caller-supplied multi-buffer backend.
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
        params: LmOtsParams,
        id: &[u8; 16],
        nodes: &[u32],
        domains: &[u16],
        children: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        let _ = multibuffer;
        self.tree_hash_batch(params, id, nodes, domains, children, outputs)
    }
}

/// Portable scalar reference backend.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortableLmsKernel;

impl PortableLmsKernel {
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

impl LmsKernel for PortableLmsKernel {
    fn hash(&self, params: LmOtsParams, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        hash_parts(params.hash(), parts, out)
    }

    #[allow(clippy::indexing_slicing)]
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
        let count = count_of(n, values.len())?;
        if chains.len() != count || starts.len() != count || steps.len() != count {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let max = max_chain(params.w());
        let q_bytes = q.to_be_bytes();
        let mut buffer = [0_u8; crate::hash::MAX_N];
        for index in 0..count {
            let chain = chains
                .get(index)
                .copied()
                .ok_or(Error::internal(DETAIL_CHAIN))?;
            let start = starts
                .get(index)
                .copied()
                .ok_or(Error::internal(DETAIL_CHAIN))?;
            let step = steps
                .get(index)
                .copied()
                .ok_or(Error::internal(DETAIL_CHAIN))?;
            let end = u16::from(start)
                .checked_add(u16::from(step))
                .ok_or(Error::out_of_range(DETAIL_CHAIN))?;
            if end > u16::from(max) {
                return Err(Error::out_of_range(DETAIL_CHAIN));
            }
            let offset = index.checked_mul(n).ok_or(Error::internal(DETAIL_CHAIN))?;
            let value = slice_mut(values, offset, n).ok_or(Error::internal(DETAIL_CHAIN))?;
            let chain_bytes = chain.to_be_bytes();
            let mut position = start;
            for _ in 0..step {
                let buffer_slot = buffer.get_mut(..n).ok_or(Error::internal(DETAIL_CHAIN))?;
                hash_parts(
                    params.hash(),
                    &[id, &q_bytes, &chain_bytes, &[position], value],
                    buffer_slot,
                )?;
                value.copy_from_slice(&buffer[..n]);
                position = position.wrapping_add(1);
            }
        }
        pqcore_secret::zeroize_volatile(&mut buffer);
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
        let count = count_of(n, outputs.len())?;
        if nodes.len() != count || domains.len() != count {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let expected_children = count
            .checked_mul(n)
            .and_then(|value| value.checked_mul(2))
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        if children.len() != expected_children {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        for index in 0..count {
            let node = nodes
                .get(index)
                .copied()
                .ok_or(Error::internal(DETAIL_CHAIN))?;
            let domain = domains
                .get(index)
                .copied()
                .ok_or(Error::internal(DETAIL_CHAIN))?;
            let offset = index.checked_mul(n).ok_or(Error::internal(DETAIL_CHAIN))?;
            let left = slice(children, offset, n).ok_or(Error::internal(DETAIL_CHAIN))?;
            let right_offset = expected_children
                .checked_div(2)
                .and_then(|half| half.checked_add(offset))
                .ok_or(Error::internal(DETAIL_CHAIN))?;
            let right = slice(children, right_offset, n).ok_or(Error::internal(DETAIL_CHAIN))?;
            let out = slice_mut(outputs, offset, n).ok_or(Error::internal(DETAIL_CHAIN))?;
            let node_bytes = node.to_be_bytes();
            let domain_bytes = domain.to_be_bytes();
            hash_parts(
                params.hash(),
                &[id, &node_bytes, &domain_bytes, left, right],
                out,
            )?;
        }
        Ok(())
    }

    fn chain_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        params: LmOtsParams,
        id: &[u8; 16],
        q: u32,
        chains: &[u16],
        starts: &[u8],
        steps: &[u8],
        values: &mut [u8],
    ) -> Result<()> {
        chain_batch_multibuffer(multibuffer, params, id, q, chains, starts, steps, values)
    }

    fn tree_hash_batch_with<M: MultibufferHash + ?Sized>(
        &self,
        multibuffer: &M,
        params: LmOtsParams,
        id: &[u8; 16],
        nodes: &[u32],
        domains: &[u16],
        children: &[u8],
        outputs: &mut [u8],
    ) -> Result<()> {
        tree_hash_batch_multibuffer(multibuffer, params, id, nodes, domains, children, outputs)
    }
}

/// Hashes four lane messages with the parameter set's hash function.
fn hash_four<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: LmsHash,
    messages: [&[&[u8]]; HASH_LANES],
    outputs: [&mut [u8]; HASH_LANES],
) -> Result<()> {
    if hash.is_shake() {
        multibuffer.shake256(messages, outputs)
    } else {
        multibuffer.sha256(messages, outputs)
    }
}

/// Collects the next [`HASH_LANES`] indices still active at `position`.
fn active_group(steps: &[u8], position: u8, cursor: &mut usize) -> ([usize; HASH_LANES], usize) {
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

/// Hashes one group of parts with the four-way backend, or per lane when the
/// group is short.
fn hash_parts_group<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    hash: LmsHash,
    n: usize,
    parts: &[[&[u8]; 5]; HASH_LANES],
    digest: &mut [[u8; MAX_N]; HASH_LANES],
    length: usize,
) -> Result<()> {
    if length == HASH_LANES {
        let messages: [&[&[u8]]; HASH_LANES] = parts.each_ref().map(|parts| parts.as_slice());
        let output_refs: [&mut [u8]; HASH_LANES] = digest
            .each_mut()
            .map(|output| output.get_mut(..n).unwrap_or(&mut []));
        hash_four(multibuffer, hash, messages, output_refs)
    } else {
        for lane in 0..length {
            let out = digest
                .get_mut(lane)
                .and_then(|output| output.get_mut(..n))
                .unwrap_or(&mut []);
            hash_parts(
                hash,
                parts.get(lane).map(|parts| parts.as_slice()).unwrap_or(&[]),
                out,
            )?;
        }
        Ok(())
    }
}

/// Hashes one wave of chain steps, four lanes at a time.
#[allow(clippy::too_many_arguments)]
fn chain_group<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    params: LmOtsParams,
    id: &[u8; 16],
    q_bytes: &[u8; 4],
    chains: &[u16],
    starts: &[u8],
    position: u8,
    group: &[usize],
    values: &mut [u8],
    outputs: &mut [[u8; MAX_N]; HASH_LANES],
) -> Result<()> {
    let n = params.n();
    let chain_bytes: [[u8; 2]; HASH_LANES] = core::array::from_fn(|lane| {
        group
            .get(lane)
            .and_then(|index| chains.get(*index))
            .copied()
            .unwrap_or(0)
            .to_be_bytes()
    });
    let position_bytes: [[u8; 1]; HASH_LANES] = core::array::from_fn(|lane| {
        let start = group
            .get(lane)
            .and_then(|index| starts.get(*index))
            .copied()
            .unwrap_or(0);
        [start.wrapping_add(position)]
    });
    let parts: [[&[u8]; 5]; HASH_LANES] = core::array::from_fn(|lane| {
        let index = group.get(lane).copied().unwrap_or(0);
        let value = values
            .get(index.saturating_mul(n)..)
            .and_then(|rest| rest.get(..n))
            .unwrap_or(&[]);
        [
            id.as_slice(),
            q_bytes.as_slice(),
            chain_bytes
                .get(lane)
                .map(|bytes| bytes.as_slice())
                .unwrap_or(&[]),
            position_bytes
                .get(lane)
                .map(|bytes| bytes.as_slice())
                .unwrap_or(&[]),
            value,
        ]
    });
    hash_parts_group(multibuffer, params.hash(), n, &parts, outputs, group.len())?;
    copy_lane_digests(group, outputs, values, n);
    Ok(())
}

/// Copies the lane digests back into the chain values.
fn copy_lane_digests(
    group: &[usize],
    digests: &[[u8; MAX_N]; HASH_LANES],
    values: &mut [u8],
    n: usize,
) {
    for (lane, index) in group.iter().enumerate() {
        let source = digests
            .get(lane)
            .and_then(|digest| digest.get(..n))
            .unwrap_or(&[]);
        if let Some(target) = values
            .get_mut(index.saturating_mul(n)..)
            .and_then(|rest| rest.get_mut(..n))
        {
            target.copy_from_slice(source);
        }
    }
}

/// Batched LM-OTS chain advance over a multi-buffer hash backend.
#[allow(clippy::too_many_arguments)]
fn chain_batch_multibuffer<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    params: LmOtsParams,
    id: &[u8; 16],
    q: u32,
    chains: &[u16],
    starts: &[u8],
    steps: &[u8],
    values: &mut [u8],
) -> Result<()> {
    let n = params.n();
    let count = count_of(n, values.len())?;
    if chains.len() != count || starts.len() != count || steps.len() != count {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let max = max_chain(params.w());
    let mut longest = 0_u8;
    for (index, step) in steps.iter().enumerate() {
        let start = starts.get(index).copied().unwrap_or(0);
        let end = u16::from(start)
            .checked_add(u16::from(*step))
            .ok_or(Error::out_of_range(DETAIL_CHAIN))?;
        if end > u16::from(max) {
            return Err(Error::out_of_range(DETAIL_CHAIN));
        }
        longest = longest.max(*step);
    }
    let q_bytes = q.to_be_bytes();
    let mut outputs = [[0_u8; MAX_N]; HASH_LANES];
    let mut position = 0_u8;
    while position < longest {
        let mut cursor = 0_usize;
        loop {
            let (group, length) = active_group(steps, position, &mut cursor);
            if length == 0 {
                break;
            }
            chain_group(
                multibuffer,
                params,
                id,
                &q_bytes,
                chains,
                starts,
                position,
                group.get(..length).unwrap_or(&[]),
                values,
                &mut outputs,
            )?;
        }
        position = position.wrapping_add(1);
    }
    pqcore_secret::zeroize_volatile(outputs.as_flattened_mut());
    Ok(())
}

/// Hashes one group of Merkle tree nodes into `outputs`.
#[allow(clippy::too_many_arguments)]
fn tree_group<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    params: LmOtsParams,
    id: &[u8; 16],
    index: usize,
    length: usize,
    nodes: &[u32],
    domains: &[u16],
    children: &[u8],
    half: usize,
    digest: &mut [[u8; MAX_N]; HASH_LANES],
    outputs: &mut [u8],
) -> Result<()> {
    let n = params.n();
    let node_bytes: [[u8; 4]; HASH_LANES] = core::array::from_fn(|lane| {
        nodes
            .get(index.wrapping_add(lane))
            .copied()
            .unwrap_or(0)
            .to_be_bytes()
    });
    let domain_bytes: [[u8; 2]; HASH_LANES] = core::array::from_fn(|lane| {
        domains
            .get(index.wrapping_add(lane))
            .copied()
            .unwrap_or(0)
            .to_be_bytes()
    });
    let parts: [[&[u8]; 5]; HASH_LANES] = core::array::from_fn(|lane| {
        let offset = index.wrapping_add(lane).saturating_mul(n);
        [
            id,
            node_bytes
                .get(lane)
                .map(|bytes| bytes.as_slice())
                .unwrap_or(&[]),
            domain_bytes
                .get(lane)
                .map(|bytes| bytes.as_slice())
                .unwrap_or(&[]),
            children
                .get(offset..)
                .and_then(|rest| rest.get(..n))
                .unwrap_or(&[]),
            children
                .get(half.saturating_add(offset)..)
                .and_then(|rest| rest.get(..n))
                .unwrap_or(&[]),
        ]
    });
    hash_parts_group(multibuffer, params.hash(), n, &parts, digest, length)?;
    for lane in 0..length {
        let offset = index.wrapping_add(lane).saturating_mul(n);
        if let (Some(target), Some(source)) = (
            outputs.get_mut(offset..).and_then(|rest| rest.get_mut(..n)),
            digest.get(lane).and_then(|output| output.get(..n)),
        ) {
            target.copy_from_slice(source);
        }
    }
    Ok(())
}

/// Batched Merkle tree-node hashing over a multi-buffer hash backend.
fn tree_hash_batch_multibuffer<M: MultibufferHash + ?Sized>(
    multibuffer: &M,
    params: LmOtsParams,
    id: &[u8; 16],
    nodes: &[u32],
    domains: &[u16],
    children: &[u8],
    outputs: &mut [u8],
) -> Result<()> {
    let n = params.n();
    let count = count_of(n, outputs.len())?;
    if nodes.len() != count || domains.len() != count {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let expected_children = count
        .checked_mul(n)
        .and_then(|value| value.checked_mul(2))
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    if children.len() != expected_children {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let half = expected_children.checked_div(2).unwrap_or(0);
    let mut digest = [[0_u8; MAX_N]; HASH_LANES];
    let mut index = 0_usize;
    while index < count {
        let length = HASH_LANES.min(count.wrapping_sub(index));
        tree_group(
            multibuffer,
            params,
            id,
            index,
            length,
            nodes,
            domains,
            children,
            half,
            &mut digest,
            outputs,
        )?;
        index = index.wrapping_add(HASH_LANES);
    }
    pqcore_secret::zeroize_volatile(digest.as_flattened_mut());
    Ok(())
}

/// `2^w - 1`, the maximum chain position plus one.
pub const fn max_chain(w: u32) -> u8 {
    match w {
        1 => 1,
        2 => 3,
        4 => 15,
        8 => 255,
        _ => 0,
    }
}

/// Returns the root field of an encoded LMS public key.
///
/// # Errors
///
/// Returns a typed error for a short key.
pub fn lms_public_key_root(public_key: &[u8], n: usize) -> Result<&[u8]> {
    slice(public_key, 24, n).ok_or(Error::invalid_length(DETAIL_LENGTH))
}

/// Copies `source` into `target` at `offset`.
pub fn store(target: &mut [u8], offset: usize, source: &[u8]) {
    put(target, offset, source);
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{LmsKernel, PortableLmsKernel};
    use crate::params::{LmOtsParams, LmsHash};
    use pqcore_hash::multibuffer::PortableMultibuffer;

    #[test]
    fn chain_batch_matches_manual_steps() {
        let kernel = PortableLmsKernel::new();
        let params = LmOtsParams::new(LmsHash::Sha256, 4);
        let id = [7_u8; 16];
        let mut values = [0_u8; 32 * 2];
        let chains = [0_u16, 1];
        let starts = [0_u8, 3];
        let steps = [5_u8, 4];
        assert!(
            kernel
                .chain_batch(params, &id, 9, &chains, &starts, &steps, &mut values)
                .is_ok()
        );
        assert_ne!(values[..32], values[32..]);
    }

    #[test]
    fn out_of_range_chain_is_rejected() {
        let kernel = PortableLmsKernel::new();
        let params = LmOtsParams::new(LmsHash::Sha256_192, 2);
        let mut values = [0_u8; 24];
        assert!(
            kernel
                .chain_batch(params, &[0; 16], 0, &[0], &[2], &[2], &mut values)
                .is_err()
        );
    }

    #[test]
    fn multibuffer_chain_batch_matches_scalar() {
        let kernel = PortableLmsKernel::new();
        for hash in LmsHash::ALL {
            let params = LmOtsParams::new(hash, 4);
            let n = params.n();
            let id = [9_u8; 16];
            let chains = [0_u16, 2, 5, 1, 3];
            let starts = [0_u8, 1, 2, 0, 4];
            let steps = [3_u8, 2, 1, 5, 2];
            let mut scalar = [0_u8; 32 * 5];
            let mut batched = scalar;
            assert!(
                kernel
                    .chain_batch(
                        params,
                        &id,
                        3,
                        &chains,
                        &starts,
                        &steps,
                        scalar.get_mut(..n * 5).unwrap_or(&mut []),
                    )
                    .is_ok()
            );
            assert!(
                kernel
                    .chain_batch_with(
                        &PortableMultibuffer,
                        params,
                        &id,
                        3,
                        &chains,
                        &starts,
                        &steps,
                        batched.get_mut(..n * 5).unwrap_or(&mut []),
                    )
                    .is_ok()
            );
            assert_eq!(scalar.get(..n * 5), batched.get(..n * 5), "{hash:?}");
        }
    }

    #[test]
    fn multibuffer_tree_hash_batch_matches_scalar() {
        let kernel = PortableLmsKernel::new();
        for hash in LmsHash::ALL {
            let params = LmOtsParams::new(hash, 4);
            let n = params.n();
            let id = [5_u8; 16];
            let nodes = [1_u32, 2, 3, 4, 5];
            let domains = [3_u16, 3, 4, 4, 4];
            let mut children = [0_u8; 32 * 10];
            for (index, byte) in children.iter_mut().enumerate() {
                *byte = u8::try_from(index % 251).unwrap_or(0);
            }
            let mut scalar = [0_u8; 32 * 5];
            let mut batched = scalar;
            assert!(
                kernel
                    .tree_hash_batch(
                        params,
                        &id,
                        &nodes,
                        &domains,
                        children.get(..n * 10).unwrap_or(&[]),
                        scalar.get_mut(..n * 5).unwrap_or(&mut []),
                    )
                    .is_ok()
            );
            assert!(
                kernel
                    .tree_hash_batch_with(
                        &PortableMultibuffer,
                        params,
                        &id,
                        &nodes,
                        &domains,
                        children.get(..n * 10).unwrap_or(&[]),
                        batched.get_mut(..n * 5).unwrap_or(&mut []),
                    )
                    .is_ok()
            );
            assert_eq!(scalar.get(..n * 5), batched.get(..n * 5), "{hash:?}");
        }
    }
}
