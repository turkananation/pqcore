//! FIPS 205 Algorithms 12-13: hypertree signing and verification.

use pqcore_ct::eq_bytes;
use pqcore_types::error::{Error, ErrorCode, Result};

use crate::address::Address;
use crate::kernel::SlhDsaKernel;
use crate::params::SlhDsaParams;
use crate::util::{MAX_N, low_mask};
use crate::xmss;

const DETAIL_LENGTH: u32 = 0x0200;
const DETAIL_VERIFY: u32 = 0x0201;

fn xmss_signature_bytes<P: SlhDsaParams>() -> Option<usize> {
    P::LEN
        .checked_add(P::H_PRIME)
        .and_then(|elements| elements.checked_mul(P::N))
}

fn hypertree_signature_bytes<P: SlhDsaParams>() -> Option<usize> {
    P::D.checked_mul(P::LEN)
        .and_then(|elements| elements.checked_add(P::H))
        .and_then(|elements| elements.checked_mul(P::N))
}

/// FIPS 205 Algorithm 12: signs under the full hypertree.
pub(crate) fn sign<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    message: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    tree_index: u64,
    leaf_index: u32,
    out: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let xmss_length = xmss_signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    let total = hypertree_signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    if message.len() != n || sk_seed.len() != n || pk_seed.len() != n || out.len() != total {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut current_tree = tree_index;
    let mut current_leaf = leaf_index;
    let mut address = Address::new();
    let mut current_root = [0_u8; MAX_N];
    for layer in 0..P::D {
        if layer > 0 {
            current_leaf = u32::try_from(current_tree & low_mask(P::H_PRIME)).unwrap_or(0);
            current_tree = current_tree.wrapping_shr(u32::try_from(P::H_PRIME).unwrap_or(0));
        }
        address.set_layer(u32::try_from(layer).unwrap_or(0));
        address.set_tree(current_tree);
        let offset = layer
            .checked_mul(xmss_length)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        let signature = segment_mut(out, offset, xmss_length)?;
        let mut root_copy = [0_u8; MAX_N];
        let input: &[u8] = if layer == 0 {
            message
        } else {
            node_mut(&mut root_copy, n)?.copy_from_slice(node_ref(&current_root, n)?);
            node_ref(&root_copy, n)?
        };
        xmss::sign::<P, _>(
            kernel,
            input,
            sk_seed,
            current_leaf,
            pk_seed,
            &address,
            signature,
        )?;
        if layer < P::D.saturating_sub(1) {
            advance_root::<P, _>(
                kernel,
                signature,
                input,
                &mut current_root,
                current_leaf,
                pk_seed,
                &address,
            )?;
        }
    }
    pqcore_secret::zeroize_volatile(&mut current_root);
    Ok(())
}

/// FIPS 205 Algorithm 13: verifies a hypertree signature.
pub(crate) fn verify<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    message: &[u8],
    signature: &[u8],
    pk_seed: &[u8],
    tree_index: u64,
    leaf_index: u32,
    pk_root: &[u8],
) -> Result<()> {
    let n = P::N;
    let xmss_length = xmss_signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    let total = hypertree_signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    if message.len() != n || pk_seed.len() != n || pk_root.len() != n || signature.len() != total {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut current_tree = tree_index;
    let mut current_leaf = leaf_index;
    let mut address = Address::new();
    let mut current_root = [0_u8; MAX_N];
    for layer in 0..P::D {
        if layer > 0 {
            current_leaf = u32::try_from(current_tree & low_mask(P::H_PRIME)).unwrap_or(0);
            current_tree = current_tree.wrapping_shr(u32::try_from(P::H_PRIME).unwrap_or(0));
        }
        address.set_layer(u32::try_from(layer).unwrap_or(0));
        address.set_tree(current_tree);
        let offset = layer
            .checked_mul(xmss_length)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        let mut root_copy = [0_u8; MAX_N];
        let input: &[u8] = if layer == 0 {
            message
        } else {
            node_mut(&mut root_copy, n)?.copy_from_slice(node_ref(&current_root, n)?);
            node_ref(&root_copy, n)?
        };
        advance_root::<P, _>(
            kernel,
            segment(signature, offset, xmss_length)?,
            input,
            &mut current_root,
            current_leaf,
            pk_seed,
            &address,
        )?;
    }
    let matches = eq_bytes(node_ref(&current_root, n)?, pk_root);
    pqcore_secret::zeroize_volatile(&mut current_root);
    if matches {
        Ok(())
    } else {
        Err(Error::new(ErrorCode::AuthenticationFailed, DETAIL_VERIFY))
    }
}

fn node_ref(node: &[u8; MAX_N], n: usize) -> Result<&[u8]> {
    node.get(..n).ok_or(Error::internal(DETAIL_LENGTH))
}

fn node_mut(node: &mut [u8; MAX_N], n: usize) -> Result<&mut [u8]> {
    node.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))
}

fn segment(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8]> {
    crate::util::slice(bytes, offset, length).ok_or(Error::internal(DETAIL_LENGTH))
}

fn segment_mut(bytes: &mut [u8], offset: usize, length: usize) -> Result<&mut [u8]> {
    crate::util::slice_mut(bytes, offset, length).ok_or(Error::internal(DETAIL_LENGTH))
}

fn advance_root<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    signature: &[u8],
    message: &[u8],
    current_root: &mut [u8; MAX_N],
    current_leaf: u32,
    pk_seed: &[u8],
    address: &Address,
) -> Result<()> {
    let n = P::N;
    let mut next_root = [0_u8; MAX_N];
    xmss::pk_from_signature::<P, _>(
        kernel,
        signature,
        message,
        current_leaf,
        pk_seed,
        address,
        node_mut(&mut next_root, n)?,
    )?;
    pqcore_secret::zeroize_volatile(current_root);
    node_mut(current_root, n)?.copy_from_slice(node_ref(&next_root, n)?);
    pqcore_secret::zeroize_volatile(&mut next_root);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{hypertree_signature_bytes, sign, verify};
    use crate::kernel::PortableSlhDsaKernel;
    use crate::params::{SlhDsaParams, SlhDsaSha2_128f};
    use pqcore_types::Result;

    #[test]
    fn hypertree_roundtrip_accepts_and_rejects() -> Result<()> {
        let hashes = PortableSlhDsaKernel::new();
        let sk_seed = [1_u8; 16];
        let pk_seed = [2_u8; 16];
        let message = [3_u8; 16];
        let length = hypertree_signature_bytes::<SlhDsaSha2_128f>().unwrap_or(0);
        let mut signature = [0_u8; 13376]; // (d 22 * len 35 + h 66) * n 16
        let signature = signature.get_mut(..length).unwrap_or_default();
        sign::<SlhDsaSha2_128f, _>(&hashes, &message, &sk_seed, &pk_seed, 0, 0, signature)?;
        let mut root = [0_u8; 16];
        let mut top = crate::address::Address::new();
        top.set_layer(u32::try_from(SlhDsaSha2_128f::D.saturating_sub(1)).unwrap_or(0));
        crate::xmss::node::<SlhDsaSha2_128f, _>(
            &hashes,
            &sk_seed,
            0,
            u32::try_from(SlhDsaSha2_128f::H_PRIME).unwrap_or(0),
            &pk_seed,
            &top,
            &mut root,
        )?;
        verify::<SlhDsaSha2_128f, _>(&hashes, &message, signature, &pk_seed, 0, 0, &root)?;
        if let Some(byte) = signature.first_mut() {
            *byte ^= 1;
        }
        assert!(
            verify::<SlhDsaSha2_128f, _>(&hashes, &message, signature, &pk_seed, 0, 0, &root,)
                .is_err()
        );
        Ok(())
    }
}
