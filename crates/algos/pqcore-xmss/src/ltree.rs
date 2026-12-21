//! L-tree compression of a WOTS+ public key (RFC 8391 Section 4.1.5).

use pqcore_types::error::{Error, Result};

use crate::address::Address;
use crate::hash::MAX_N;
use crate::kernel::XmssKernel;
use crate::params::{WotspParams, XmssHash};
use crate::wots::MAX_LEN;

const DETAIL_LENGTH: u32 = 0x0320;

/// Randomized tree hash `H(KEY, (LEFT ^ BM_0) || (RIGHT ^ BM_1))`.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn rand_hash<K: XmssKernel>(
    kernel: &K,
    hash: XmssHash,
    mut address: Address,
    left: &[u8],
    right: &[u8],
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = hash.n();
    if left.len() != n || right.len() != n || seed.len() != n || out.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut key = [0_u8; MAX_N];
    let mut mask0 = [0_u8; MAX_N];
    let mut mask1 = [0_u8; MAX_N];
    address.set_key_and_mask(0);
    kernel.prf(
        hash,
        seed,
        &address.to_bytes(),
        key.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    address.set_key_and_mask(1);
    kernel.prf(
        hash,
        seed,
        &address.to_bytes(),
        mask0.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    address.set_key_and_mask(2);
    kernel.prf(
        hash,
        seed,
        &address.to_bytes(),
        mask1.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut pair = [0_u8; 2 * MAX_N];
    {
        let target = pair.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
        for ((slot, value), mask) in target.iter_mut().zip(left.iter()).zip(mask0.iter()) {
            *slot = value ^ mask;
        }
    }
    {
        let target = pair
            .get_mut(n..n.saturating_mul(2))
            .ok_or(Error::internal(DETAIL_LENGTH))?;
        for ((slot, value), mask) in target.iter_mut().zip(right.iter()).zip(mask1.iter()) {
            *slot = value ^ mask;
        }
    }
    let result = kernel.h(
        hash,
        key.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        pair.get(..n.saturating_mul(2))
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        out,
    );
    pqcore_secret::zeroize_volatile(&mut key);
    pqcore_secret::zeroize_volatile(&mut mask0);
    pqcore_secret::zeroize_volatile(&mut mask1);
    pqcore_secret::zeroize_volatile(&mut pair);
    result
}

/// Compresses `len` WOTS+ public values to one leaf in place.
///
/// On return `pk[..n]` holds the L-tree root.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
#[allow(clippy::too_many_lines)]
#[allow(clippy::indexing_slicing)]
pub fn ltree<K: XmssKernel>(
    kernel: &K,
    wots: WotspParams,
    seed: &[u8],
    mut address: Address,
    pk: &mut [u8],
) -> Result<()> {
    let n = wots.n();
    let len = wots.len();
    if pk.len() != len.saturating_mul(n) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let hash = wots.hash();
    address.set_tree_height(0);
    let mut len_prime = len;
    let mut height = 0_u32;
    while len_prime > 1 {
        let half = len_prime.wrapping_div(2);
        for i in 0..half {
            let left_offset = i.saturating_mul(2).saturating_mul(n);
            let mut left = [0_u8; MAX_N];
            let mut right = [0_u8; MAX_N];
            {
                let value = pk
                    .get(left_offset..left_offset.saturating_add(n))
                    .ok_or(Error::internal(DETAIL_LENGTH))?;
                left.get_mut(..n)
                    .ok_or(Error::internal(DETAIL_LENGTH))?
                    .copy_from_slice(value);
            }
            {
                let value = pk
                    .get(
                        left_offset.saturating_add(n)
                            ..left_offset.saturating_add(2_usize.saturating_mul(n)),
                    )
                    .ok_or(Error::internal(DETAIL_LENGTH))?;
                right
                    .get_mut(..n)
                    .ok_or(Error::internal(DETAIL_LENGTH))?
                    .copy_from_slice(value);
            }
            let index = u32::try_from(i).map_err(|_| Error::internal(DETAIL_LENGTH))?;
            address.set_tree_index(index);
            let target = pk
                .get_mut(i.saturating_mul(n)..i.saturating_mul(n).saturating_add(n))
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            rand_hash(kernel, hash, address, &left[..n], &right[..n], seed, target)?;
            pqcore_secret::zeroize_volatile(&mut left);
            pqcore_secret::zeroize_volatile(&mut right);
        }
        if len_prime % 2 == 1 {
            let last_offset = len_prime.wrapping_sub(1).saturating_mul(n);
            let mut last = [0_u8; MAX_N];
            {
                let value = pk
                    .get(last_offset..last_offset.saturating_add(n))
                    .ok_or(Error::internal(DETAIL_LENGTH))?;
                last.get_mut(..n)
                    .ok_or(Error::internal(DETAIL_LENGTH))?
                    .copy_from_slice(value);
            }
            let target_offset = half.saturating_mul(n);
            let target = pk
                .get_mut(target_offset..target_offset.saturating_add(n))
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            target.copy_from_slice(&last[..n]);
        }
        len_prime = len_prime.saturating_add(1).wrapping_div(2);
        height = height.wrapping_add(1);
        address.set_tree_height(height);
    }
    Ok(())
}

/// Buffer size for one WOTS+ public key.
pub const MAX_WOTS_KEY: usize = MAX_LEN * MAX_N;

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{ltree, rand_hash};
    use crate::address::{Address, AddressType};
    use crate::kernel::PortableXmssKernel;
    use crate::params::{WotspParams, XmssHash};

    #[test]
    fn rand_hash_is_deterministic_and_address_sensitive() {
        let kernel = PortableXmssKernel::new();
        let hash = XmssHash::Sha2_256;
        let mut address = Address::new();
        address.set_type(AddressType::HashTree);
        address.set_tree_index(1);
        let left = [1_u8; 32];
        let right = [2_u8; 32];
        let seed = [3_u8; 32];
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        assert!(rand_hash(&kernel, hash, address, &left, &right, &seed, &mut first).is_ok());
        assert!(rand_hash(&kernel, hash, address, &left, &right, &seed, &mut second).is_ok());
        assert_eq!(first, second);
        address.set_tree_index(2);
        assert!(rand_hash(&kernel, hash, address, &left, &right, &seed, &mut second).is_ok());
        assert_ne!(first, second);
    }

    #[test]
    fn ltree_reduces_to_one_node_for_every_hash() {
        let kernel = PortableXmssKernel::new();
        for hash in XmssHash::ALL {
            let wots = WotspParams::new(hash);
            let n = wots.n();
            let len = wots.len();
            let mut pk = [0_u8; super::MAX_WOTS_KEY];
            for (i, byte) in pk[..len * n].iter_mut().enumerate() {
                *byte = u8::try_from(i % 251).unwrap_or(0);
            }
            let mut address = Address::new();
            address.set_type(AddressType::LTree);
            assert!(ltree(&kernel, wots, &[4_u8; 32][..n], address, &mut pk[..len * n]).is_ok());
            assert_ne!(pk[..n], [0_u8; 32][..n]);
        }
    }
}
