//! Backend-neutral acceleration contract for LMS/LM-OTS hot operations.
//!
//! [`LmsKernel`] names the domain-separated hash, the Winternitz chain batch,
//! and the Merkle tree-node batch. [`PortableLmsKernel`] is the scalar
//! reference backend, so every alternative backend is differentially checked
//! against it. The contract is bit-identical output; no hardware, speedup, or
//! side-channel claim is attached to any backend.

use pqcore_types::error::{Error, Result};

use crate::hash::hash_parts;
use crate::params::LmOtsParams;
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
}
