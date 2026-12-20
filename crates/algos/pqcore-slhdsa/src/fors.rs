//! FIPS 205 Algorithms 14-17: FORS secret generation, node generation,
//! signing, and public-key recovery.

use pqcore_types::error::{Error, Result};

use crate::address::{Address, AddressType};
use crate::kernel::SlhDsaKernel;
use crate::params::SlhDsaParams;
use crate::util::{MAX_FORS_TREES, MAX_N, base2b, ceil_div, put, slice};

const DETAIL_LENGTH: u32 = 0x01F0;
const DETAIL_RANGE: u32 = 0x01F1;

/// Returns the FORS tree count `t = 2^a`.
pub(crate) fn tree_size<P: SlhDsaParams>() -> u32 {
    1_u32
        .checked_shl(u32::try_from(P::A).unwrap_or(32))
        .unwrap_or(0)
}

/// Returns the FORS message digest length `ceil(k * a / 8)`.
pub(crate) fn message_bytes<P: SlhDsaParams>() -> usize {
    ceil_div(P::K.wrapping_mul(P::A), 8)
}

/// FIPS 205 Algorithm 14: derives one FORS secret element.
fn secret_key_element<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    sk_seed: &[u8],
    pk_seed: &[u8],
    address: &Address,
    index: u32,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    if sk_seed.len() != n || pk_seed.len() != n || out.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let key_pair = address.key_pair();
    let mut secret_address = *address;
    secret_address.set_type_and_clear(AddressType::ForsPrf);
    secret_address.set_key_pair(key_pair);
    secret_address.set_tree_index(index);
    kernel.prf::<P>(pk_seed, sk_seed, &secret_address, out)
}

/// FIPS 205 Algorithm 15: computes a FORS tree node.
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
    if height_usize > P::A {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    let per_tree = 1_u32
        .checked_shl(u32::try_from(P::A.wrapping_sub(height_usize)).unwrap_or(32))
        .unwrap_or(0);
    let count = u32::try_from(P::K)
        .unwrap_or(0)
        .checked_mul(per_tree)
        .ok_or(Error::overflow(DETAIL_RANGE))?;
    if index >= count {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    node_inner::<P, _>(kernel, sk_seed, index, height, pk_seed, address, out)
}

fn leaf_node<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    index: u32,
    sk_seed: &[u8],
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let key_pair = address.key_pair();
    let mut secret = [0_u8; MAX_N];
    secret_key_element::<P, _>(
        kernel,
        sk_seed,
        pk_seed,
        address,
        index,
        secret.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut tree_address = *address;
    tree_address.set_type_and_clear(AddressType::ForsTree);
    tree_address.set_key_pair(key_pair);
    tree_address.set_tree_height(0);
    tree_address.set_tree_index(index);
    let result = kernel.f::<P>(
        pk_seed,
        &tree_address,
        secret.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        out,
    );
    pqcore_secret::zeroize_volatile(&mut secret);
    result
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
    let key_pair = address.key_pair();
    if height == 0 {
        return leaf_node::<P, _>(kernel, index, sk_seed, pk_seed, address, out);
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
    tree_address.set_type_and_clear(AddressType::ForsTree);
    tree_address.set_key_pair(key_pair);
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

/// FIPS 205 Algorithm 16: signs a FORS message digest.
pub(crate) fn sign<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    message_digest: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let signature_length = P::K
        .checked_mul(P::A.wrapping_add(1))
        .and_then(|elements| elements.checked_mul(n))
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if message_digest.len() != message_bytes::<P>()
        || sk_seed.len() != n
        || pk_seed.len() != n
        || out.len() != signature_length
    {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut indices = [0_u32; MAX_FORS_TREES];
    if !base2b(
        message_digest,
        P::A,
        indices
            .get_mut(..P::K)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    ) {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    let fors_address = *address;
    for tree in 0..P::K {
        let index = indices.get(tree).copied().unwrap_or(0);
        sign_tree::<P, _>(kernel, tree, index, sk_seed, pk_seed, &fors_address, out)?;
    }
    Ok(())
}

fn sign_tree<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    tree: usize,
    index: u32,
    sk_seed: &[u8],
    pk_seed: &[u8],
    fors_address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let t = tree_size::<P>();
    let tree_offset = u32::try_from(tree).unwrap_or(0).wrapping_mul(t);
    let secret_index = tree_offset.wrapping_add(index);
    let mut secret = [0_u8; MAX_N];
    secret_key_element::<P, _>(
        kernel,
        sk_seed,
        pk_seed,
        fors_address,
        secret_index,
        secret.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let base = tree
        .checked_mul(P::A.wrapping_add(1))
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    put(out, base.wrapping_mul(n), secret.get(..n).unwrap_or(&[]));
    pqcore_secret::zeroize_volatile(&mut secret);
    let mut auth = [0_u8; MAX_N];
    for level in 0..P::A {
        let span = 1_u32
            .checked_shl(u32::try_from(P::A.wrapping_sub(level)).unwrap_or(32))
            .unwrap_or(0);
        let bit = index.wrapping_shr(u32::try_from(level).unwrap_or(0)) ^ 1;
        let auth_index = u32::try_from(tree)
            .unwrap_or(0)
            .wrapping_mul(span)
            .wrapping_add(bit);
        node::<P, _>(
            kernel,
            sk_seed,
            auth_index,
            u32::try_from(level).unwrap_or(0),
            pk_seed,
            fors_address,
            auth.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        let offset = base.wrapping_add(level).wrapping_add(1).wrapping_mul(n);
        put(out, offset, auth.get(..n).unwrap_or(&[]));
        pqcore_secret::zeroize_volatile(&mut auth);
    }
    Ok(())
}

/// FIPS 205 Algorithm 17: recovers the FORS public key from a signature.
pub(crate) fn pk_from_signature<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    signature: &[u8],
    message_digest: &[u8],
    pk_seed: &[u8],
    address: &Address,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let signature_length = P::K
        .checked_mul(P::A.wrapping_add(1))
        .and_then(|elements| elements.checked_mul(n))
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if message_digest.len() != message_bytes::<P>()
        || pk_seed.len() != n
        || out.len() != n
        || signature.len() != signature_length
    {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut indices = [0_u32; MAX_FORS_TREES];
    if !base2b(
        message_digest,
        P::A,
        indices
            .get_mut(..P::K)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    ) {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    let key_pair = address.key_pair();
    let mut roots = [0_u8; MAX_FORS_TREES * MAX_N];
    for tree in 0..P::K {
        let index = indices.get(tree).copied().unwrap_or(0);
        recover_tree::<P, _>(kernel, tree, index, signature, pk_seed, address, &mut roots)?;
    }
    let mut roots_address = *address;
    roots_address.set_type_and_clear(AddressType::ForsRoots);
    roots_address.set_key_pair(key_pair);
    let roots_length = P::K.checked_mul(n).ok_or(Error::overflow(DETAIL_LENGTH))?;
    let result = kernel.t::<P>(
        pk_seed,
        &roots_address,
        roots
            .get(..roots_length)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        out,
    );
    pqcore_secret::zeroize_volatile(&mut roots);
    result
}

fn recover_tree<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    tree: usize,
    index: u32,
    signature: &[u8],
    pk_seed: &[u8],
    address: &Address,
    roots: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let key_pair = address.key_pair();
    let t = tree_size::<P>();
    let tree_offset = u32::try_from(tree).unwrap_or(0).wrapping_mul(t);
    let mut tree_index = tree_offset.wrapping_add(index);
    let signature_offset = tree
        .checked_mul(P::A.wrapping_add(1))
        .and_then(|elements| elements.checked_mul(n))
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let mut tree_address = *address;
    tree_address.set_type_and_clear(AddressType::ForsTree);
    tree_address.set_key_pair(key_pair);
    tree_address.set_tree_height(0);
    tree_address.set_tree_index(tree_index);
    let mut current = [0_u8; MAX_N];
    kernel.f::<P>(
        pk_seed,
        &tree_address,
        slice(signature, signature_offset, n).ok_or(Error::internal(DETAIL_LENGTH))?,
        current.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut next = [0_u8; MAX_N];
    let mut pair = [0_u8; MAX_N * 2];
    for level in 0..P::A {
        let auth_offset = signature_offset
            .checked_add(level.wrapping_add(1).wrapping_mul(n))
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        let auth = slice(signature, auth_offset, n).ok_or(Error::internal(DETAIL_LENGTH))?;
        tree_address.set_tree_height(u32::try_from(level.wrapping_add(1)).unwrap_or(0));
        tree_index = tree_index.wrapping_shr(1);
        tree_address.set_tree_index(tree_index);
        let bit = index.wrapping_shr(u32::try_from(level).unwrap_or(0)) & 1;
        if bit == 0 {
            put(&mut pair, 0, current.get(..n).unwrap_or(&[]));
            put(&mut pair, n, auth);
        } else {
            put(&mut pair, 0, auth);
            put(&mut pair, n, current.get(..n).unwrap_or(&[]));
        }
        kernel.h::<P>(
            pk_seed,
            &tree_address,
            pair.get(..n.wrapping_mul(2))
                .ok_or(Error::internal(DETAIL_LENGTH))?,
            next.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        pqcore_secret::zeroize_volatile(&mut current);
        current
            .get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(next.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
        pqcore_secret::zeroize_volatile(&mut next);
        pqcore_secret::zeroize_volatile(&mut pair);
    }
    let target = crate::wots::element_mut(roots, tree, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    target.copy_from_slice(current.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
    pqcore_secret::zeroize_volatile(&mut current);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{message_bytes, pk_from_signature, sign};
    use crate::address::{Address, AddressType};
    use crate::kernel::PortableSlhDsaKernel;
    use crate::params::{SlhDsaParams, SlhDsaSha2_128f};
    use pqcore_types::Result;

    #[test]
    fn signature_recovers_the_fors_public_key() -> Result<()> {
        let hashes = PortableSlhDsaKernel::new();
        let sk_seed = [1_u8; 16];
        let pk_seed = [2_u8; 16];
        let digest = [3_u8; 25];
        assert_eq!(digest.len(), message_bytes::<SlhDsaSha2_128f>());
        let mut address = Address::new();
        address.set_tree(0);
        address.set_type_and_clear(AddressType::ForsTree);
        address.set_key_pair(1);
        let signature_length = SlhDsaSha2_128f::K * (SlhDsaSha2_128f::A + 1) * 16;
        let mut signature = [0_u8; 3696]; // k 33 * (a 6 + 1) * n 16
        assert_eq!(signature.len(), signature_length);
        sign::<SlhDsaSha2_128f, _>(
            &hashes,
            &digest,
            &sk_seed,
            &pk_seed,
            &address,
            &mut signature,
        )?;
        let mut recovered = [0_u8; 16];
        pk_from_signature::<SlhDsaSha2_128f, _>(
            &hashes,
            &signature,
            &digest,
            &pk_seed,
            &address,
            &mut recovered,
        )?;
        let mut tampered = signature;
        if let Some(byte) = tampered.first_mut() {
            *byte ^= 1;
        }
        let mut rejected = [0_u8; 16];
        pk_from_signature::<SlhDsaSha2_128f, _>(
            &hashes,
            &tampered,
            &digest,
            &pk_seed,
            &address,
            &mut rejected,
        )?;
        assert_ne!(recovered, rejected);
        Ok(())
    }
}
