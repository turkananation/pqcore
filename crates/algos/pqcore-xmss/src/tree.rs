//! Merkle tree hashing and authentication paths (RFC 8391 Section 4.1.6).

use pqcore_types::error::{Error, Result};

use crate::address::{Address, AddressType};
use crate::hash::MAX_N;
use crate::kernel::XmssKernel;
use crate::ltree::{MAX_WOTS_KEY, ltree, rand_hash};
use crate::params::WotspParams;
use crate::util::slice_mut;
use crate::wots::pk_gen;

/// Maximum per-layer tree height for the approved sets (`h/d <= 20`).
pub const MAX_TREE_HEIGHT: usize = 20;
const STACK: usize = MAX_TREE_HEIGHT + 1;

const DETAIL_LENGTH: u32 = 0x0330;
const DETAIL_RANGE: u32 = 0x0331;

/// Computes the root of the subtree of `height` starting at leaf `start`.
///
/// # Errors
///
/// Rejects a misaligned start or out-of-range height and propagates hash
/// failures.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects
)]
#[allow(clippy::indexing_slicing)]
pub fn treehash<K: XmssKernel>(
    kernel: &K,
    wots: WotspParams,
    s_xmss: &[u8],
    seed: &[u8],
    mut address: Address,
    start: u64,
    height: u32,
    out: &mut [u8],
) -> Result<()> {
    let n = wots.n();
    if out.len() != n || height > u32::try_from(MAX_TREE_HEIGHT).unwrap_or(0) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let leaves = 1_u64
        .checked_shl(height)
        .ok_or(Error::internal(DETAIL_RANGE))?;
    if !start.is_multiple_of(leaves) {
        return Err(Error::invalid_argument(DETAIL_RANGE));
    }
    let count = usize::try_from(leaves).map_err(|_| Error::internal(DETAIL_RANGE))?;
    let mut stack = [[0_u8; MAX_N]; STACK];
    let mut heights = [0_u32; STACK];
    let mut sp = 0_usize;
    for i in 0..count {
        let offset = u64::try_from(i).map_err(|_| Error::internal(DETAIL_RANGE))?;
        let leaf_index = start
            .checked_add(offset)
            .ok_or(Error::internal(DETAIL_RANGE))?;
        let leaf_u32 = u32::try_from(leaf_index).map_err(|_| Error::internal(DETAIL_RANGE))?;
        address.set_type(AddressType::Ots);
        address.set_ots_address(leaf_u32);
        let mut pk = [0_u8; MAX_WOTS_KEY];
        let pk_slice = pk
            .get_mut(..wots.len().saturating_mul(n))
            .ok_or(Error::internal(DETAIL_LENGTH))?;
        pk_gen(kernel, wots, s_xmss, seed, address, pk_slice)?;
        address.set_type(AddressType::LTree);
        address.set_ltree_address(leaf_u32);
        ltree(kernel, wots, seed, address, pk_slice)?;
        let mut node = [0_u8; MAX_N];
        {
            let leaf = pk_slice.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
            node.get_mut(..n)
                .ok_or(Error::internal(DETAIL_LENGTH))?
                .copy_from_slice(leaf);
        }
        pqcore_secret::zeroize_volatile(&mut pk);
        let mut node_height = 0_u32;
        let mut node_index = leaf_u32;
        while sp > 0 && heights.get(sp.wrapping_sub(1)).copied() == Some(node_height) {
            sp = sp.checked_sub(1).ok_or(Error::internal(DETAIL_RANGE))?;
            let left = stack
                .get(sp)
                .copied()
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let parent = node_index.wrapping_shr(1);
            address.set_type(AddressType::HashTree);
            address.set_tree_height(node_height);
            address.set_tree_index(parent);
            let mut parent_node = [0_u8; MAX_N];
            rand_hash(
                kernel,
                wots.hash(),
                address,
                &left[..n],
                &node[..n],
                seed,
                &mut parent_node[..n],
            )?;
            node.get_mut(..n)
                .ok_or(Error::internal(DETAIL_LENGTH))?
                .copy_from_slice(&parent_node[..n]);
            pqcore_secret::zeroize_volatile(&mut parent_node);
            node_index = parent;
            node_height = node_height
                .checked_add(1)
                .ok_or(Error::internal(DETAIL_RANGE))?;
        }
        let target = stack.get_mut(sp).ok_or(Error::internal(DETAIL_RANGE))?;
        target.copy_from_slice(&node);
        if let Some(slot) = heights.get_mut(sp) {
            *slot = node_height;
        }
        sp = sp.checked_add(1).ok_or(Error::internal(DETAIL_RANGE))?;
        pqcore_secret::zeroize_volatile(&mut node);
    }
    let top = sp.checked_sub(1).ok_or(Error::internal(DETAIL_RANGE))?;
    let root = stack.get(top).ok_or(Error::internal(DETAIL_RANGE))?;
    out.copy_from_slice(root.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
    for row in stack.iter_mut() {
        pqcore_secret::zeroize_volatile(row);
    }
    Ok(())
}

/// Builds an authentication path for `q` (`h * n` bytes).
///
/// # Errors
///
/// Rejects a wrong output length and propagates hash failures.
#[allow(clippy::indexing_slicing)]
#[allow(clippy::too_many_arguments)]
pub fn auth_path<K: XmssKernel>(
    kernel: &K,
    wots: WotspParams,
    s_xmss: &[u8],
    seed: &[u8],
    address: Address,
    q: u32,
    height: u32,
    out: &mut [u8],
) -> Result<()> {
    let n = wots.n();
    let expected = usize::try_from(height).unwrap_or(0).saturating_mul(n);
    if out.len() != expected {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    for level in 0..height {
        let sibling = q.checked_shr(level).unwrap_or(0) ^ 1;
        let start = u64::from(sibling)
            .checked_shl(level)
            .ok_or(Error::internal(DETAIL_RANGE))?;
        let offset = usize::try_from(level).unwrap_or(0).saturating_mul(n);
        let target = slice_mut(out, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?;
        treehash(kernel, wots, s_xmss, seed, address, start, level, target)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{auth_path, treehash};
    use crate::address::{Address, AddressType};
    use crate::kernel::PortableXmssKernel;
    use crate::params::{WotspParams, XmssHash};

    #[test]
    fn root_is_independent_of_start_when_height_is_zero() {
        let kernel = PortableXmssKernel::new();
        let wots = WotspParams::new(XmssHash::Sha2_256);
        let seed = [1_u8; 32];
        let s_xmss = [2_u8; 32];
        let mut address = Address::new();
        address.set_type(AddressType::Ots);
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        assert!(treehash(&kernel, wots, &s_xmss, &seed, address, 0, 0, &mut first).is_ok());
        assert!(treehash(&kernel, wots, &s_xmss, &seed, address, 1, 0, &mut second).is_ok());
        assert_ne!(first, second);
    }

    #[test]
    fn auth_path_has_one_node_per_level() {
        let kernel = PortableXmssKernel::new();
        let wots = WotspParams::new(XmssHash::Sha2_192);
        let mut address = Address::new();
        address.set_type(AddressType::Ots);
        let mut path = [0_u8; 3 * 24];
        assert!(
            auth_path(
                &kernel,
                wots,
                &[3_u8; 24],
                &[4_u8; 24],
                address,
                5,
                3,
                &mut path
            )
            .is_ok()
        );
    }

    #[test]
    fn misaligned_subtree_is_rejected() {
        let kernel = PortableXmssKernel::new();
        let wots = WotspParams::new(XmssHash::Sha2_256);
        let mut out = [0_u8; 32];
        assert!(
            treehash(
                &kernel,
                wots,
                &[0_u8; 32],
                &[0_u8; 32],
                Address::new(),
                1,
                2,
                &mut out
            )
            .is_err()
        );
    }
}

/// Highest tree height with a materialized node cache.
pub const MAX_CACHED_HEIGHT: u32 = 10;
/// Nodes in a cached tree of height [`MAX_CACHED_HEIGHT`].
pub const CACHED_NODES: usize = 2047;

/// Full-node cache for a small XMSS tree.
///
/// Node `r` (1-based) lives at `(r-1)*n`. At height 10 this is 64 KiB for
/// `n = 32`.
#[derive(Clone)]
pub struct TreeCache {
    nodes: [u8; CACHED_NODES * MAX_N],
    height: u32,
    ready: bool,
}

#[allow(clippy::indexing_slicing)]
impl TreeCache {
    /// Creates an empty cache.
    pub const fn new() -> Self {
        Self {
            nodes: [0; CACHED_NODES * MAX_N],
            height: 0,
            ready: false,
        }
    }

    /// Returns `true` when a tree is materialized.
    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    /// Materializes the tree at the address's layer/tree.
    ///
    /// # Errors
    ///
    /// Rejects heights above [`MAX_CACHED_HEIGHT`] and propagates hash
    /// failures.
    #[allow(clippy::too_many_arguments, clippy::arithmetic_side_effects)]
    #[allow(clippy::too_many_lines)]
    pub fn build<K: XmssKernel>(
        &mut self,
        kernel: &K,
        wots: WotspParams,
        s_xmss: &[u8],
        seed: &[u8],
        mut address: Address,
        height: u32,
    ) -> Result<()> {
        if height > MAX_CACHED_HEIGHT {
            return Err(Error::unsupported(DETAIL_RANGE));
        }
        let n = wots.n();
        let leaves = 1_usize
            .checked_shl(height)
            .ok_or(Error::internal(DETAIL_RANGE))?;
        let total = leaves
            .checked_mul(2)
            .and_then(|value| value.checked_sub(1))
            .ok_or(Error::internal(DETAIL_RANGE))?;
        if total > CACHED_NODES {
            return Err(Error::internal(DETAIL_RANGE));
        }
        for q in 0..leaves {
            let node_num = leaves.checked_add(q).ok_or(Error::internal(DETAIL_RANGE))?;
            let q_u32 = u32::try_from(q).map_err(|_| Error::internal(DETAIL_RANGE))?;
            let offset = node_num
                .checked_sub(1)
                .and_then(|value| value.checked_mul(n))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            address.set_type(AddressType::Ots);
            address.set_ots_address(q_u32);
            let mut pk = [0_u8; MAX_WOTS_KEY];
            let pk_slice = pk
                .get_mut(..wots.len().saturating_mul(n))
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            pk_gen(kernel, wots, s_xmss, seed, address, pk_slice)?;
            address.set_type(AddressType::LTree);
            address.set_ltree_address(q_u32);
            ltree(kernel, wots, seed, address, pk_slice)?;
            if let (Some(target), Some(leaf)) = (
                self.nodes.get_mut(offset..offset.saturating_add(n)),
                pk_slice.get(..n),
            ) {
                target.copy_from_slice(leaf);
            }
            pqcore_secret::zeroize_volatile(&mut pk);
        }
        address.set_type(AddressType::HashTree);
        for level in 0..height {
            let start = 1_usize
                .checked_shl(height.saturating_sub(level).saturating_sub(1))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let end = 1_usize
                .checked_shl(height.saturating_sub(level))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            for r in start..end {
                let left_index = r.checked_mul(2).ok_or(Error::internal(DETAIL_RANGE))?;
                let left_offset = left_index
                    .checked_sub(1)
                    .and_then(|value| value.checked_mul(n))
                    .ok_or(Error::internal(DETAIL_RANGE))?;
                let mut pair = [0_u8; MAX_N * 2];
                {
                    let left = crate::util::slice(&self.nodes, left_offset, n)
                        .ok_or(Error::internal(DETAIL_RANGE))?;
                    crate::util::put(&mut pair, 0, left);
                }
                {
                    let right = crate::util::slice(&self.nodes, left_offset.saturating_add(n), n)
                        .ok_or(Error::internal(DETAIL_RANGE))?;
                    crate::util::put(&mut pair, n, right);
                }
                let target_offset = r
                    .checked_sub(1)
                    .and_then(|value| value.checked_mul(n))
                    .ok_or(Error::internal(DETAIL_RANGE))?;
                address.set_tree_height(level);
                let position = r.checked_sub(start).ok_or(Error::internal(DETAIL_RANGE))?;
                address.set_tree_index(
                    u32::try_from(position).map_err(|_| Error::internal(DETAIL_RANGE))?,
                );
                if let Some(target) = self
                    .nodes
                    .get_mut(target_offset..target_offset.saturating_add(n))
                {
                    rand_hash(
                        kernel,
                        wots.hash(),
                        address,
                        pair.get(..n).unwrap_or(&[]),
                        pair.get(n..).unwrap_or(&[]),
                        seed,
                        target,
                    )?;
                }
                pqcore_secret::zeroize_volatile(&mut pair);
            }
        }
        self.height = height;
        self.ready = true;
        Ok(())
    }

    /// Returns the root when ready.
    ///
    /// # Errors
    ///
    /// Returns an invalid-state error when the cache is empty.
    pub fn root(&self, n: usize) -> Result<&[u8]> {
        if !self.ready {
            return Err(Error::invalid_state(DETAIL_RANGE));
        }
        crate::util::slice(&self.nodes, 0, n).ok_or(Error::internal(DETAIL_RANGE))
    }

    /// Copies the authentication path for `q` into `out` (`h * n` bytes).
    ///
    /// # Errors
    ///
    /// Rejects an empty cache, `q >= 2^h`, or a wrong output length.
    pub fn auth_path(&self, n: usize, q: u32, out: &mut [u8]) -> Result<()> {
        if !self.ready {
            return Err(Error::invalid_state(DETAIL_RANGE));
        }
        let h = self.height;
        if u64::from(q) >= 1_u64.checked_shl(h).unwrap_or(0)
            || out.len() != usize::try_from(h).unwrap_or(0).saturating_mul(n)
        {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let leaves = 1_usize
            .checked_shl(h)
            .ok_or(Error::internal(DETAIL_RANGE))?;
        for level in 0..h {
            let sibling = usize::try_from(q)
                .unwrap_or(0)
                .checked_shr(level)
                .unwrap_or(0)
                ^ 1;
            let node_num = leaves
                .checked_shr(level)
                .and_then(|value| value.checked_add(sibling))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let offset = node_num
                .checked_sub(1)
                .and_then(|value| value.checked_mul(n))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let source =
                crate::util::slice(&self.nodes, offset, n).ok_or(Error::internal(DETAIL_RANGE))?;
            let target_offset = usize::try_from(level).unwrap_or(0).saturating_mul(n);
            crate::util::put(out, target_offset, source);
        }
        Ok(())
    }
}

impl Default for TreeCache {
    fn default() -> Self {
        Self::new()
    }
}
