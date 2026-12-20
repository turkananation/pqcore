//! FIPS 205 Algorithms 9-11: XMSS node generation, signing, and public-key
//! recovery.

use pqcore_types::error::{Error, Result};

use crate::address::{Address, AddressType};
use crate::kernel::SlhDsaKernel;
use crate::params::SlhDsaParams;
use crate::util::{MAX_N, put, slice};
use crate::wots;

const DETAIL_LENGTH: u32 = 0x01E0;
const DETAIL_RANGE: u32 = 0x01E1;

/// FIPS 205 Algorithm 9: computes the XMSS node at `index` and `height`.
pub(crate) fn node<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    sk_seed: &[u8],
    index: u32,
    height: u32,
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    if sk_seed.len() != n || pk_seed.len() != n || out.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let height_usize = usize::try_from(height).unwrap_or(usize::MAX);
    if height_usize > P::H_PRIME {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    let shift = P::H_PRIME.wrapping_sub(height_usize);
    let count = 1_u32
        .checked_shl(u32::try_from(shift).unwrap_or(32))
        .unwrap_or(0);
    if index >= count {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    node_inner::<P, _>(kernel, sk_seed, index, height, pk_seed, address, out)
}

fn node_inner<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    sk_seed: &[u8],
    index: u32,
    height: u32,
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    if height == 0 {
        let mut wots_address = *address;
        wots_address.set_type_and_clear(AddressType::WotsHash);
        wots_address.set_key_pair(index);
        return wots::pk_gen::<P, _>(kernel, sk_seed, pk_seed, &wots_address, out);
    }
    let child_height = height.wrapping_sub(1);
    let left_index = index.checked_mul(2).ok_or(Error::overflow(DETAIL_RANGE))?;
    let right_index = left_index
        .checked_add(1)
        .ok_or(Error::overflow(DETAIL_RANGE))?;
    let mut left = [0_u8; MAX_N];
    let mut right = [0_u8; MAX_N];
    node_inner::<P, _>(
        kernel,
        sk_seed,
        left_index,
        child_height,
        pk_seed,
        address,
        left.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    node_inner::<P, _>(
        kernel,
        sk_seed,
        right_index,
        child_height,
        pk_seed,
        address,
        right.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut tree_address = *address;
    tree_address.set_type_and_clear(AddressType::Tree);
    tree_address.set_tree_height(height);
    tree_address.set_tree_index(index);
    let mut pair = [0_u8; MAX_N * 2];
    put(&mut pair, 0, left.get(..n).unwrap_or(&[]));
    put(&mut pair, n, right.get(..n).unwrap_or(&[]));
    let result = kernel.h::<P>(
        pk_seed,
        &tree_address,
        pair.get(..n.wrapping_mul(2))
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        out,
    );
    pqcore_secret::zeroize_volatile(&mut left);
    pqcore_secret::zeroize_volatile(&mut right);
    pqcore_secret::zeroize_volatile(&mut pair);
    result
}

/// FIPS 205 Algorithm 10: signs a message under one XMSS tree.
pub(crate) fn sign<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    message: &[u8],
    sk_seed: &[u8],
    leaf_index: u32,
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let leaf_count = 1_u32
        .checked_shl(u32::try_from(P::H_PRIME).unwrap_or(32))
        .unwrap_or(0);
    if leaf_index >= leaf_count {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    let signature_length = P::LEN
        .checked_add(P::H_PRIME)
        .and_then(|elements| elements.checked_mul(n))
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if sk_seed.len() != n || pk_seed.len() != n || out.len() != signature_length {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let xmss_address = *address;
    let mut auth = [0_u8; MAX_N];
    for height in 0..P::H_PRIME {
        let index = leaf_index.wrapping_shr(u32::try_from(height).unwrap_or(0)) ^ 1;
        node::<P, _>(
            kernel,
            sk_seed,
            index,
            u32::try_from(height).unwrap_or(0),
            pk_seed,
            &xmss_address,
            auth.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        let offset = P::LEN
            .checked_add(height)
            .and_then(|elements| elements.checked_mul(n))
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        put(out, offset, auth.get(..n).unwrap_or(&[]));
        pqcore_secret::zeroize_volatile(&mut auth);
    }
    let mut wots_address = *address;
    wots_address.set_type_and_clear(AddressType::WotsHash);
    wots_address.set_key_pair(leaf_index);
    let wots_length = P::LEN
        .checked_mul(n)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    wots::sign::<P, _>(
        kernel,
        message,
        sk_seed,
        pk_seed,
        &wots_address,
        out.get_mut(..wots_length)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )
}

/// FIPS 205 Algorithm 11: recovers the XMSS public key from a signature.
pub(crate) fn pk_from_signature<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    signature: &[u8],
    message: &[u8],
    leaf_index: u32,
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let leaf_count = 1_u32
        .checked_shl(u32::try_from(P::H_PRIME).unwrap_or(32))
        .unwrap_or(0);
    if leaf_index >= leaf_count {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    let signature_length = P::LEN
        .checked_add(P::H_PRIME)
        .and_then(|elements| elements.checked_mul(n))
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if pk_seed.len() != n || out.len() != n || signature.len() != signature_length {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let wots_length = P::LEN
        .checked_mul(n)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let mut wots_address = *address;
    wots_address.set_type_and_clear(AddressType::WotsHash);
    wots_address.set_key_pair(leaf_index);
    let mut current = [0_u8; MAX_N];
    wots::pk_from_signature::<P, _>(
        kernel,
        signature
            .get(..wots_length)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        message,
        pk_seed,
        &wots_address,
        current.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut tree_address = *address;
    tree_address.set_type_and_clear(AddressType::Tree);
    fold_auth_path::<P, _>(
        kernel,
        signature,
        pk_seed,
        leaf_index,
        &mut tree_address,
        &mut current,
    )?;
    out.copy_from_slice(current.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
    pqcore_secret::zeroize_volatile(&mut current);
    Ok(())
}

fn fold_auth_path<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    signature: &[u8],
    pk_seed: &[u8],
    leaf_index: u32,
    tree_address: &mut Address,
    current: &mut [u8; MAX_N],
) -> Result<()> {
    let n = P::N;
    let mut next = [0_u8; MAX_N];
    let mut pair = [0_u8; MAX_N * 2];
    for height in 0..P::H_PRIME {
        let offset = P::LEN
            .checked_add(height)
            .and_then(|elements| elements.checked_mul(n))
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        let auth = slice(signature, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?;
        tree_address.set_tree_height(u32::try_from(height.wrapping_add(1)).unwrap_or(0));
        let tree_index = leaf_index.wrapping_shr(u32::try_from(height).unwrap_or(0));
        tree_address.set_tree_index(tree_index.wrapping_shr(1));
        if tree_index & 1 == 0 {
            put(&mut pair, 0, current.get(..n).unwrap_or(&[]));
            put(&mut pair, n, auth);
        } else {
            put(&mut pair, 0, auth);
            put(&mut pair, n, current.get(..n).unwrap_or(&[]));
        }
        kernel.h::<P>(
            pk_seed,
            tree_address,
            pair.get(..n.wrapping_mul(2))
                .ok_or(Error::internal(DETAIL_LENGTH))?,
            next.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        pqcore_secret::zeroize_volatile(current);
        current
            .get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(next.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
        pqcore_secret::zeroize_volatile(&mut next);
        pqcore_secret::zeroize_volatile(&mut pair);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{node, pk_from_signature, sign};
    use crate::address::Address;
    use crate::kernel::PortableSlhDsaKernel;
    use crate::params::{SlhDsaParams, SlhDsaSha2_128f};
    use pqcore_types::Result;

    #[test]
    fn signature_recovers_the_tree_root() -> Result<()> {
        let hashes = PortableSlhDsaKernel::new();
        let sk_seed = [1_u8; 16];
        let pk_seed = [2_u8; 16];
        let message = [3_u8; 16];
        let address = Address::new();
        let mut root = [0_u8; 16];
        node::<SlhDsaSha2_128f, _>(
            &hashes,
            &sk_seed,
            0,
            u32::try_from(SlhDsaSha2_128f::H_PRIME).unwrap_or(0),
            &pk_seed,
            &address,
            &mut root,
        )?;
        let mut signature = [0_u8; 608]; // (len 35 + h' 3) * n 16
        sign::<SlhDsaSha2_128f, _>(
            &hashes,
            &message,
            &sk_seed,
            5,
            &pk_seed,
            &address,
            &mut signature,
        )?;
        let mut recovered = [0_u8; 16];
        pk_from_signature::<SlhDsaSha2_128f, _>(
            &hashes,
            &signature,
            &message,
            5,
            &pk_seed,
            &address,
            &mut recovered,
        )?;
        // The recovered value is the leaf-5 path root, which equals the root
        // computed over the whole tree.
        assert_eq!(root, recovered);
        Ok(())
    }
}
