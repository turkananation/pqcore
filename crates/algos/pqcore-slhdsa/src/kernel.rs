//! Backend-neutral acceleration contract for the SLH-DSA hot operations.
//!
//! [`SlhDsaKernel`] names the hash primitives and the batched tree operations
//! that dominate WOTS+, FORS, and the XMSS/hypertree traversal.
//! [`PortableSlhDsaKernel`] is the reference backend that delegates to the
//! crate's own hash suite and tree code, so every alternative backend can be
//! differentially checked against it.
//!
//! Addresses cross the boundary as the crate's typed 32-byte FIPS 205
//! [`Address`]. The contract is allocation-free and panic-free; no hardware,
//! speedup, or side-channel claim is attached to any backend.

use pqcore_types::error::{Error, Result};

use crate::address::Address;
use crate::hashing::Hashes;
use crate::params::SlhDsaParams;
use crate::util::{MAX_N, put, slice, slice_mut};

const DETAIL_LENGTH: u32 = 0x0300;

/// Hash and tree operations that a backend may accelerate.
///
/// Every method is generic over the parameter set so one backend serves all
/// twelve FIPS 205 sets.
pub trait SlhDsaKernel {
    /// Computes `F`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn f<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()>;

    /// Computes `H`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn h<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()>;

    /// Computes `T_len`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn t<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()>;

    /// Computes `PRF`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn prf<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        sk_seed: &[u8],
        address: &Address,
        out: &mut [u8],
    ) -> Result<()>;

    /// Computes `PRF_msg`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn prf_msg<P: SlhDsaParams>(
        &self,
        sk_prf: &[u8],
        opt_rand: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()>;

    /// Computes `H_msg`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for wrong lengths or backend failures.
    fn h_msg<P: SlhDsaParams>(
        &self,
        randomizer: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()>;

    /// Computes a batch of independent WOTS+ chain endpoints.
    ///
    /// `address` is the base WOTS_HASH address with the key pair already set;
    /// each element of `batch` has its own chain, start, and step count.
    ///
    /// # Errors
    ///
    /// Returns a typed error for inconsistent lengths, out-of-range chain
    /// positions, or backend failures.
    fn wots_chain_batch<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        batch: &mut WotsChainBatch<'_>,
    ) -> Result<()>;

    /// Computes a batch of tree-node compressions `H(left || right)`.
    ///
    /// Each entry has its own address, which carries the tree height and
    /// index. All buffers are `count * n` bytes except `addresses`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for inconsistent lengths or backend failures.
    fn tree_hash_batch<P: SlhDsaParams>(
        &self,
        left: &[u8],
        right: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()>;

    /// Computes a batch of FORS leaf hashes `F(secret)`.
    ///
    /// Each entry has its own FORS_TREE address with height zero and the tree
    /// index set. All buffers are `count * n` bytes except `addresses`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for inconsistent lengths or backend failures.
    fn fors_leaf_batch<P: SlhDsaParams>(
        &self,
        secrets: &[u8],
        pk_seed: &[u8],
        addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()>;
}

/// One batched WOTS+ chain request.
///
/// `inputs` and `outputs` are `count * n` bytes; `chains`, `starts`, and
/// `steps` hold `count` entries.
pub struct WotsChainBatch<'a> {
    /// Concatenated `count * n` chain inputs.
    pub inputs: &'a [u8],
    /// Chain index for each element.
    pub chains: &'a [u32],
    /// Starting position for each element.
    pub starts: &'a [u32],
    /// Number of hash steps for each element.
    pub steps: &'a [u32],
    /// Concatenated `count * n` chain outputs.
    pub outputs: &'a mut [u8],
}

/// Portable reference backend built on the crate's hash suite.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortableSlhDsaKernel;

impl PortableSlhDsaKernel {
    /// Creates the stateless portable kernel.
    pub const fn new() -> Self {
        Self
    }
}

fn batch_count(n: usize, length: usize) -> Result<usize> {
    if n == 0 || !length.is_multiple_of(n) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    length
        .checked_div(n)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))
}

impl SlhDsaKernel for PortableSlhDsaKernel {
    fn f<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        Hashes::new::<P>().f(pk_seed, address, message, out)
    }

    fn h<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        Hashes::new::<P>().h(pk_seed, address, message, out)
    }

    fn t<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        Hashes::new::<P>().t(pk_seed, address, message, out)
    }

    fn prf<P: SlhDsaParams>(
        &self,
        pk_seed: &[u8],
        sk_seed: &[u8],
        address: &Address,
        out: &mut [u8],
    ) -> Result<()> {
        Hashes::new::<P>().prf(pk_seed, sk_seed, address, out)
    }

    fn prf_msg<P: SlhDsaParams>(
        &self,
        sk_prf: &[u8],
        opt_rand: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        Hashes::new::<P>().prf_msg(sk_prf, opt_rand, message, out)
    }

    fn h_msg<P: SlhDsaParams>(
        &self,
        randomizer: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        Hashes::new::<P>().h_msg(randomizer, pk_seed, pk_root, message, out)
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
        let count = batch_count(n, inputs.len())?;
        if chains.len() != count
            || starts.len() != count
            || steps.len() != count
            || outputs.len() != inputs.len()
        {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let hashes = crate::hashing::SeededHashes::new::<P>(pk_seed)?;
        let mut base = *address;
        let mut current = [0_u8; MAX_N];
        let mut next = [0_u8; MAX_N];
        let w = 1_u32
            .checked_shl(u32::try_from(P::LG_W).unwrap_or(0))
            .unwrap_or(0);
        for index in 0..count {
            let offset = index.wrapping_mul(n);
            let input = slice(inputs, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?;
            let output = slice_mut(outputs, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?;
            let start = starts.get(index).copied().unwrap_or(0);
            let step_count = steps.get(index).copied().unwrap_or(0);
            let end = start
                .checked_add(step_count)
                .ok_or(Error::out_of_range(DETAIL_LENGTH))?;
            if end >= w {
                return Err(Error::out_of_range(DETAIL_LENGTH));
            }
            current
                .get_mut(..n)
                .ok_or(Error::internal(DETAIL_LENGTH))?
                .copy_from_slice(input);
            base.set_chain(chains.get(index).copied().unwrap_or(0));
            let mut position = start;
            while position < end {
                base.set_hash(position);
                hashes.f(
                    pk_seed,
                    &base,
                    current.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
                    next.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
                )?;
                current
                    .get_mut(..n)
                    .ok_or(Error::internal(DETAIL_LENGTH))?
                    .copy_from_slice(next.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
                position = position.wrapping_add(1);
            }
            output.copy_from_slice(current.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
            pqcore_secret::zeroize_volatile(&mut current);
            pqcore_secret::zeroize_volatile(&mut next);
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
        let count = batch_count(n, left.len())?;
        if right.len() != left.len() || outputs.len() != left.len() || addresses.len() != count {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let hashes = crate::hashing::SeededHashes::new::<P>(pk_seed)?;
        let mut pair = [0_u8; MAX_N * 2];
        for index in 0..count {
            let offset = index.wrapping_mul(n);
            let left = slice(left, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?;
            let right = slice(right, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?;
            put(&mut pair, 0, left);
            put(&mut pair, n, right);
            let address = *addresses.get(index).ok_or(Error::internal(DETAIL_LENGTH))?;
            hashes.h(
                pk_seed,
                &address,
                pair.get(..n.wrapping_mul(2))
                    .ok_or(Error::internal(DETAIL_LENGTH))?,
                slice_mut(outputs, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?,
            )?;
        }
        pqcore_secret::zeroize_volatile(&mut pair);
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
        let count = batch_count(n, secrets.len())?;
        if outputs.len() != secrets.len() || addresses.len() != count {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let hashes = crate::hashing::SeededHashes::new::<P>(pk_seed)?;
        for index in 0..count {
            let offset = index.wrapping_mul(n);
            let address = *addresses.get(index).ok_or(Error::internal(DETAIL_LENGTH))?;
            hashes.f(
                pk_seed,
                &address,
                slice(secrets, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?,
                slice_mut(outputs, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{PortableSlhDsaKernel, SlhDsaKernel};
    use crate::address::{Address, AddressType};
    use crate::params::{SlhDsaParams, SlhDsaSha2_128f};
    use pqcore_types::Result;

    #[test]
    fn batched_operations_match_single_calls() -> Result<()> {
        let kernel = PortableSlhDsaKernel::new();
        let n = SlhDsaSha2_128f::N;
        let pk_seed = [7_u8; 16];
        let mut address = Address::new();
        address.set_type_and_clear(AddressType::WotsHash);
        address.set_key_pair(2);
        let inputs = [9_u8; 16 * 3];
        let chains = [1_u32, 4, 7];
        let starts = [0_u32, 2, 5];
        let steps = [3_u32, 4, 2];
        let mut batched = [0_u8; 16 * 3];
        kernel.wots_chain_batch::<SlhDsaSha2_128f>(
            &pk_seed,
            &address,
            &mut super::WotsChainBatch {
                inputs: &inputs,
                chains: &chains,
                starts: &starts,
                steps: &steps,
                outputs: &mut batched,
            },
        )?;
        let mut single = [0_u8; 16];
        let mut expected = [0_u8; 16 * 3];
        let mut base = address;
        for index in 0..3 {
            base.set_chain(chains.get(index).copied().unwrap_or(0));
            crate::wots::chain::<SlhDsaSha2_128f, _>(
                &PortableSlhDsaKernel::new(),
                inputs.get(index * n..index * n + n).unwrap_or(&[]),
                starts.get(index).copied().unwrap_or(0),
                steps.get(index).copied().unwrap_or(0),
                &pk_seed,
                &base,
                &mut single,
            )?;
            expected
                .get_mut(index * n..index * n + n)
                .unwrap_or(&mut [])
                .copy_from_slice(&single);
        }
        assert_eq!(batched, expected);
        Ok(())
    }

    #[test]
    fn tree_hash_batch_matches_h() -> Result<()> {
        let kernel = PortableSlhDsaKernel::new();
        let pk_seed = [3_u8; 16];
        let left = [1_u8; 32];
        let right = [2_u8; 32];
        let mut first = Address::new();
        first.set_type_and_clear(AddressType::Tree);
        first.set_tree_height(1);
        first.set_tree_index(0);
        let mut second = first;
        second.set_tree_index(1);
        let addresses: [Address; 2] = [first, second];
        let mut batched = [0_u8; 32];
        kernel.tree_hash_batch::<SlhDsaSha2_128f>(
            &left,
            &right,
            &pk_seed,
            &addresses,
            &mut batched,
        )?;
        let hashes = crate::hashing::Hashes::new::<SlhDsaSha2_128f>();
        let mut pair = [0_u8; 32];
        pair.get_mut(..16)
            .unwrap_or(&mut [])
            .copy_from_slice(&left[..16]);
        pair.get_mut(16..)
            .unwrap_or(&mut [])
            .copy_from_slice(&right[..16]);
        let mut expected = [0_u8; 16];
        hashes.h(&pk_seed, &first, &pair, &mut expected)?;
        assert_eq!(batched.get(..16), Some(&expected[..]));
        Ok(())
    }
}
