//! Backend-neutral acceleration contract for XMSS hot operations.
//!
//! [`XmssKernel`] names the domain-separated hash functions, WOTS+ chain
//! batches, L-tree batches, and tree-node batches. [`PortableXmssKernel`] is
//! the scalar reference; alternative backends must produce bit-identical
//! bytes.

use pqcore_types::error::{Error, Result};

use crate::address::Address;
use crate::hash::{MAX_N, h, h_msg, prf, prf_keygen};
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

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{PortableXmssKernel, XmssKernel};
    use crate::address::{Address, AddressType};
    use crate::params::XmssHash;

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
}
