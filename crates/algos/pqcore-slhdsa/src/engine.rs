//! FIPS 205 Algorithms 18-20: SLH-DSA key generation, signing, and
//! verification over already-formatted messages.

use pqcore_types::error::{Error, Result};

use crate::address::{Address, AddressType};
use crate::fors;
use crate::ht;
use crate::kernel::SlhDsaKernel;
use crate::params::SlhDsaParams;
use crate::util::{
    MAX_DIGEST, MAX_N, MAX_SIGNATURE, ceil_div, low_mask, put, slice, slice_mut, to_u64,
};
use crate::xmss;

const DETAIL_LENGTH: u32 = 0x0210;
const DETAIL_PARAMS: u32 = 0x0211;
const DETAIL_FAULT: u32 = 0x0212;

/// Returns the WOTS+ signature length `k * (a + 1) * n`.
pub(crate) fn fors_signature_bytes<P: SlhDsaParams>() -> Option<usize> {
    P::K.checked_mul(P::A.checked_add(1)?)?.checked_mul(P::N)
}

/// Returns the hypertree signature length `(d * len + h) * n`.
pub(crate) fn hypertree_signature_bytes<P: SlhDsaParams>() -> Option<usize> {
    P::D.checked_mul(P::LEN)?
        .checked_add(P::H)?
        .checked_mul(P::N)
}

/// Returns the encoded signature length.
pub(crate) fn signature_bytes<P: SlhDsaParams>() -> Option<usize> {
    fors_signature_bytes::<P>()?
        .checked_add(hypertree_signature_bytes::<P>()?)?
        .checked_add(P::N)
}

/// FIPS 205 Algorithm 18: derives a key pair from `xi`.
pub(crate) fn keygen<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    xi: &[u8],
    public_key: &mut [u8],
    secret_key: &mut [u8],
) -> Result<()> {
    let n = P::N;
    if xi.len() != n.wrapping_mul(3)
        || public_key.len() != n.wrapping_mul(2)
        || secret_key.len() != n.wrapping_mul(4)
    {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let sk_seed = slice(xi, 0, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let sk_prf = slice(xi, n, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let pk_seed = slice(xi, n.wrapping_mul(2), n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let mut address = Address::new();
    address.set_layer(u32::try_from(P::D.saturating_sub(1)).unwrap_or(0));
    let mut root = [0_u8; MAX_N];
    let result = xmss::node::<P, _>(
        kernel,
        sk_seed,
        0,
        u32::try_from(P::H_PRIME).unwrap_or(0),
        pk_seed,
        &address,
        root.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    );
    if let Err(error) = result {
        pqcore_secret::zeroize_volatile(&mut root);
        return Err(error);
    }
    put(public_key, 0, pk_seed);
    put(public_key, n, root.get(..n).unwrap_or(&[]));
    put(secret_key, 0, sk_seed);
    put(secret_key, n, sk_prf);
    put(secret_key, n.wrapping_mul(2), pk_seed);
    put(secret_key, n.wrapping_mul(3), root.get(..n).unwrap_or(&[]));
    pqcore_secret::zeroize_volatile(&mut root);
    Ok(())
}

fn split_digest<P: SlhDsaParams>(
    digest: &[u8],
    tree_index: &mut u64,
    leaf_index: &mut u32,
) -> Result<usize> {
    let fors_message_length = fors::message_bytes::<P>();
    let tree_bytes = ceil_div(P::H.saturating_sub(P::H_PRIME), 8);
    let leaf_bytes = ceil_div(P::H_PRIME, 8);
    let total = fors_message_length
        .checked_add(tree_bytes)
        .and_then(|value| value.checked_add(leaf_bytes))
        .ok_or(Error::overflow(DETAIL_PARAMS))?;
    if digest.len() < total {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let tree =
        slice(digest, fors_message_length, tree_bytes).ok_or(Error::internal(DETAIL_PARAMS))?;
    let leaf = slice(
        digest,
        fors_message_length.wrapping_add(tree_bytes),
        leaf_bytes,
    )
    .ok_or(Error::internal(DETAIL_PARAMS))?;
    *tree_index = to_u64(tree) & low_mask(P::H.saturating_sub(P::H_PRIME));
    *leaf_index = u32::try_from(to_u64(leaf) & low_mask(P::H_PRIME)).unwrap_or(0);
    Ok(fors_message_length)
}

fn fors_address(tree_index: u64, leaf_index: u32) -> Address {
    let mut address = Address::new();
    address.set_tree(tree_index);
    address.set_type_and_clear(AddressType::ForsTree);
    address.set_key_pair(leaf_index);
    address
}

/// FIPS 205 Algorithm 19: signs a formatted message.
///
/// The secret-dependent computation runs twice and the two encodings are
/// compared before the signature is released, so a fault during signing is
/// detected instead of leaking key material.
#[allow(clippy::too_many_lines)]
pub(crate) fn sign<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    secret_key: &[u8],
    message: &[&[u8]],
    opt_rand: Option<&[u8]>,
    signature: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let total = signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    if secret_key.len() != n.wrapping_mul(4) || signature.len() != total {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let sk_seed = slice(secret_key, 0, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let sk_prf = slice(secret_key, n, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let pk_seed = slice(secret_key, n.wrapping_mul(2), n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let pk_root = slice(secret_key, n.wrapping_mul(3), n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let randomizer_input = match opt_rand {
        Some(value) if value.len() == n => value,
        Some(_) => return Err(Error::invalid_length(DETAIL_LENGTH)),
        None => pk_seed,
    };
    kernel.prf_msg::<P>(
        sk_prf,
        randomizer_input,
        message,
        slice_mut(signature, 0, n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut digest = [0_u8; MAX_DIGEST];
    let randomizer = slice(signature, 0, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    kernel.h_msg::<P>(
        randomizer,
        pk_seed,
        pk_root,
        message,
        digest
            .get_mut(..P::M)
            .ok_or(Error::internal(DETAIL_PARAMS))?,
    )?;
    let mut tree_index = 0_u64;
    let mut leaf_index = 0_u32;
    let fors_message_length = split_digest::<P>(&digest, &mut tree_index, &mut leaf_index)?;
    let result = sign_digest::<P, _>(
        kernel,
        digest
            .get(..fors_message_length)
            .ok_or(Error::internal(DETAIL_PARAMS))?,
        sk_seed,
        pk_seed,
        tree_index,
        leaf_index,
        signature,
    );
    if result.is_err() {
        pqcore_secret::zeroize_volatile(&mut digest);
        return result;
    }
    // Redundant recompute-and-compare: a single verification would not catch a
    // fault that leaks key material before the final signature is checked.
    let length = signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    let mut redundant = [0_u8; MAX_SIGNATURE];
    let check = sign_digest::<P, _>(
        kernel,
        digest
            .get(..fors_message_length)
            .ok_or(Error::internal(DETAIL_PARAMS))?,
        sk_seed,
        pk_seed,
        tree_index,
        leaf_index,
        redundant
            .get_mut(..length)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    );
    let consistent = match check {
        Ok(()) => {
            let first = signature
                .get(n..length)
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            let second = redundant
                .get(n..length)
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            pqcore_ct::eq_bytes(first, second)
        }
        Err(_) => false,
    };
    pqcore_secret::zeroize_volatile(&mut redundant);
    pqcore_secret::zeroize_volatile(&mut digest);
    if !consistent {
        pqcore_secret::zeroize_volatile(signature);
        return Err(Error::internal(DETAIL_FAULT));
    }
    Ok(())
}

fn sign_digest<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    message_digest: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    tree_index: u64,
    leaf_index: u32,
    signature: &mut [u8],
) -> Result<()> {
    let n = P::N;
    let fors_address = fors_address(tree_index, leaf_index);
    let fors_length = fors_signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    let ht_length = hypertree_signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    let fors_offset = n;
    let ht_offset = fors_offset
        .checked_add(fors_length)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let fors_signature =
        slice_mut(signature, fors_offset, fors_length).ok_or(Error::internal(DETAIL_LENGTH))?;
    fors::sign::<P, _>(
        kernel,
        message_digest,
        sk_seed,
        pk_seed,
        &fors_address,
        fors_signature,
    )?;
    let mut fors_public_key = [0_u8; MAX_N];
    fors::pk_from_signature::<P, _>(
        kernel,
        fors_signature,
        message_digest,
        pk_seed,
        &fors_address,
        fors_public_key
            .get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let ht_signature =
        slice_mut(signature, ht_offset, ht_length).ok_or(Error::internal(DETAIL_LENGTH))?;
    let result = ht::sign::<P, _>(
        kernel,
        fors_public_key
            .get(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        sk_seed,
        pk_seed,
        tree_index,
        leaf_index,
        ht_signature,
    );
    pqcore_secret::zeroize_volatile(&mut fors_public_key);
    result
}

/// FIPS 205 Algorithm 20: verifies a formatted message.
pub(crate) fn verify<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    public_key: &[u8],
    message: &[&[u8]],
    signature: &[u8],
) -> Result<()> {
    let n = P::N;
    let total = signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    if public_key.len() != n.wrapping_mul(2) || signature.len() != total {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let pk_seed = slice(public_key, 0, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let pk_root = slice(public_key, n, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let randomizer = slice(signature, 0, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    let mut digest = [0_u8; MAX_DIGEST];
    kernel.h_msg::<P>(
        randomizer,
        pk_seed,
        pk_root,
        message,
        digest
            .get_mut(..P::M)
            .ok_or(Error::internal(DETAIL_PARAMS))?,
    )?;
    let mut tree_index = 0_u64;
    let mut leaf_index = 0_u32;
    let fors_message_length = split_digest::<P>(&digest, &mut tree_index, &mut leaf_index)?;
    let result = verify_digest::<P, _>(
        kernel,
        digest
            .get(..fors_message_length)
            .ok_or(Error::internal(DETAIL_PARAMS))?,
        pk_seed,
        pk_root,
        tree_index,
        leaf_index,
        signature,
    );
    pqcore_secret::zeroize_volatile(&mut digest);
    result
}

fn verify_digest<P: SlhDsaParams, K: SlhDsaKernel>(
    kernel: &K,
    message_digest: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    tree_index: u64,
    leaf_index: u32,
    signature: &[u8],
) -> Result<()> {
    let n = P::N;
    let fors_address = fors_address(tree_index, leaf_index);
    let fors_length = fors_signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    let ht_length = hypertree_signature_bytes::<P>().ok_or(Error::overflow(DETAIL_LENGTH))?;
    let fors_offset = n;
    let ht_offset = fors_offset
        .checked_add(fors_length)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let fors_signature =
        slice(signature, fors_offset, fors_length).ok_or(Error::internal(DETAIL_LENGTH))?;
    let ht_signature =
        slice(signature, ht_offset, ht_length).ok_or(Error::internal(DETAIL_LENGTH))?;
    let mut fors_public_key = [0_u8; MAX_N];
    fors::pk_from_signature::<P, _>(
        kernel,
        fors_signature,
        message_digest,
        pk_seed,
        &fors_address,
        fors_public_key
            .get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let result = ht::verify::<P, _>(
        kernel,
        fors_public_key
            .get(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        ht_signature,
        pk_seed,
        tree_index,
        leaf_index,
        pk_root,
    );
    pqcore_secret::zeroize_volatile(&mut fors_public_key);
    result
}
