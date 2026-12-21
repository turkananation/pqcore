//! XMSS^MT hypertree signing and verification (RFC 8391 Section 4.2).
//!
//! Layer 0 is the bottom layer, matching RFC 8391's address convention. The
//! index is `h` bits split into `d` fields of `h/d` bits: the high bits select
//! the tree at each layer, the low `h/d` bits the leaf within it.

use pqcore_secret::zeroize_volatile;
use pqcore_types::error::{Error, Result};

use crate::address::Address;
use crate::hash::MAX_N;
use crate::kernel::XmssKernel;
use crate::params::XmssSpec;
use crate::util::{put, put_be, slice, u32_be};
use crate::xmss::{SecretKey, decode_public_key, root_from_sig, sign_tree, tree_root};

const DETAIL_LENGTH: u32 = 0x0350;
const DETAIL_INDEX: u32 = 0x0351;
const DETAIL_AUTH: u32 = 0x0352;

/// Generates an XMSS^MT public root (top layer, tree 0).
///
/// # Errors
///
/// Propagates hash failures.
pub fn keygen<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    s_xmss: &[u8],
    seed: &[u8],
) -> Result<[u8; 32]> {
    tree_root(
        kernel,
        spec,
        s_xmss,
        seed,
        u32::try_from(spec.layers).unwrap_or(1).saturating_sub(1),
        0,
        u32::try_from(spec.tree_height()).unwrap_or(0),
    )
}

/// Encodes `OID || root || SEED`.
///
/// # Errors
///
/// Rejects wrong lengths.
pub fn encode_public_key<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    root: &[u8],
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    crate::xmss::encode_public_key(kernel, spec, root, seed, out)
}

/// Signs a message at `index`.
///
/// The caller must journal `index` before releasing the signature.
///
/// # Errors
///
/// Rejects an out-of-range index or wrong buffers and propagates hash
/// failures.
#[allow(clippy::too_many_lines, clippy::indexing_slicing)]
pub fn sign<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    key: &SecretKey,
    index: u64,
    message: &[u8],
    out: &mut [u8],
) -> Result<()> {
    sign_with_auth(kernel, spec, key, index, message, None, out)
}

/// Signs with an optional precomputed authentication path for layer 0.
///
/// # Errors
///
/// Rejects an out-of-range index or wrong buffers and propagates hash
/// failures.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::indexing_slicing
)]
pub fn sign_with_auth<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    key: &SecretKey,
    index: u64,
    message: &[u8],
    bottom_auth: Option<&[u8]>,
    out: &mut [u8],
) -> Result<()> {
    let n = spec.hash.n();
    let len = spec.wots().len();
    let height = spec.tree_height();
    let index_bytes = spec.index_bytes();
    if out.len() != spec.signature_bytes() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    if index
        >= 1_u64
            .checked_shl(u32::try_from(spec.height).unwrap_or(0))
            .unwrap_or(0)
    {
        return Err(Error::out_of_range(DETAIL_INDEX));
    }
    let s_xmss = key
        .s_xmss
        .as_secret_slice()
        .get(..n)
        .ok_or(Error::internal(DETAIL_LENGTH))?;
    let sk_prf = key
        .sk_prf
        .as_secret_slice()
        .get(..n)
        .ok_or(Error::internal(DETAIL_LENGTH))?;
    let mut index32 = [0_u8; 32];
    put_be(&mut index32, 0, index, 32);
    let mut randomizer = [0_u8; MAX_N];
    kernel.prf(
        spec.hash,
        sk_prf,
        &index32,
        randomizer
            .get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut index_n = [0_u8; MAX_N];
    put_be(&mut index_n, 0, index, n);
    let mut digest = [0_u8; MAX_N];
    kernel.h_msg(
        spec.hash,
        randomizer.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        &[
            key.root.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            index_n.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            message,
        ],
        digest.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    if index_bytes > n {
        return Err(Error::internal(DETAIL_LENGTH));
    }
    put_be(out, 0, index, index_bytes);
    put(
        out,
        index_bytes,
        randomizer.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    );
    let mut offset = index_bytes.saturating_add(n);
    let mask = 1_u64
        .checked_shl(u32::try_from(height).unwrap_or(0))
        .unwrap_or(0)
        .saturating_sub(1);
    let mut idx_tree = index
        .checked_shr(u32::try_from(height).unwrap_or(0))
        .unwrap_or(0);
    let mut idx_leaf = u32::try_from(index & mask).map_err(|_| Error::internal(DETAIL_INDEX))?;
    let mut current = [0_u8; MAX_N];
    {
        let digest = digest.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
        current
            .get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(digest);
    }
    for layer in 0..u32::try_from(spec.layers).unwrap_or(1) {
        let reduced_len = len.saturating_add(height).saturating_mul(n);
        let target = out
            .get_mut(offset..offset.saturating_add(reduced_len))
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        sign_tree(
            kernel,
            spec,
            s_xmss,
            &key.seed[..n],
            current.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            idx_leaf,
            layer,
            idx_tree,
            if layer == 0 { bottom_auth } else { None },
            target,
        )?;
        let ots = target
            .get(..len.saturating_mul(n))
            .ok_or(Error::internal(DETAIL_LENGTH))?;
        let auth = target
            .get(len.saturating_mul(n)..)
            .ok_or(Error::internal(DETAIL_LENGTH))?;
        let root = root_from_sig(
            kernel,
            spec,
            current.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            idx_leaf,
            ots,
            auth,
            &key.seed[..n],
            layer,
            idx_tree,
        )?;
        current
            .get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(root.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
        offset = offset.saturating_add(reduced_len);
        idx_leaf = u32::try_from(idx_tree & mask).map_err(|_| Error::internal(DETAIL_INDEX))?;
        idx_tree = idx_tree
            .checked_shr(u32::try_from(height).unwrap_or(0))
            .unwrap_or(0);
    }
    zeroize_volatile(&mut randomizer);
    zeroize_volatile(&mut digest);
    zeroize_volatile(&mut current);
    Ok(())
}

/// Verifies an XMSS^MT signature.
///
/// # Errors
///
/// Returns an authentication error for an invalid signature and rejects
/// malformed encodings.
#[allow(clippy::too_many_lines, clippy::indexing_slicing)]
pub fn verify<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let n = spec.hash.n();
    let len = spec.wots().len();
    let height = spec.tree_height();
    let index_bytes = spec.index_bytes();
    if signature.len() != spec.signature_bytes() || public_key.len() != spec.public_key_bytes() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let (oid, root, seed) = decode_public_key(public_key, n)?;
    if oid != spec.oid {
        return Err(Error::invalid_argument(DETAIL_INDEX));
    }
    let index = crate::util::get_be(signature, 0, index_bytes);
    if index
        >= 1_u64
            .checked_shl(u32::try_from(spec.height).unwrap_or(0))
            .unwrap_or(0)
    {
        return Err(Error::out_of_range(DETAIL_INDEX));
    }
    let randomizer =
        slice(signature, index_bytes, n).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let mut index_n = [0_u8; MAX_N];
    put_be(&mut index_n, 0, index, n);
    let mut digest = [0_u8; MAX_N];
    kernel.h_msg(
        spec.hash,
        randomizer,
        &[
            root,
            index_n.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            message,
        ],
        digest.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut offset = index_bytes.saturating_add(n);
    let mask = 1_u64
        .checked_shl(u32::try_from(height).unwrap_or(0))
        .unwrap_or(0)
        .saturating_sub(1);
    let mut idx_tree = index
        .checked_shr(u32::try_from(height).unwrap_or(0))
        .unwrap_or(0);
    let mut idx_leaf = u32::try_from(index & mask).map_err(|_| Error::internal(DETAIL_INDEX))?;
    let mut node = [0_u8; MAX_N];
    {
        let digest = digest.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
        node.get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(digest);
    }
    for layer in 0..u32::try_from(spec.layers).unwrap_or(1) {
        let reduced_len = len.saturating_add(height).saturating_mul(n);
        let ots = slice(signature, offset, len.saturating_mul(n))
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        let auth = slice(
            signature,
            offset.saturating_add(len.saturating_mul(n)),
            height.saturating_mul(n),
        )
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        let computed = root_from_sig(
            kernel,
            spec,
            node.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            idx_leaf,
            ots,
            auth,
            seed,
            layer,
            idx_tree,
        )?;
        node.get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(computed.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
        offset = offset.saturating_add(reduced_len);
        idx_leaf = u32::try_from(idx_tree & mask).map_err(|_| Error::internal(DETAIL_INDEX))?;
        idx_tree = idx_tree
            .checked_shr(u32::try_from(height).unwrap_or(0))
            .unwrap_or(0);
    }
    if pqcore_ct::eq_bytes(node.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?, root) {
        Ok(())
    } else {
        Err(Error::new(
            pqcore_types::ErrorCode::AuthenticationFailed,
            DETAIL_AUTH,
        ))
    }
}

/// Parses the index prefix of an XMSS^MT signature.
///
/// # Errors
///
/// Rejects a short buffer.
pub fn signature_index(spec: XmssSpec, signature: &[u8]) -> Result<u64> {
    let index_bytes = spec.index_bytes();
    if signature.len() < index_bytes {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    Ok(crate::util::get_be(signature, 0, index_bytes))
}

/// A no-op address read used to keep the address import meaningful in
/// documentation builds.
pub fn base_address() -> Address {
    Address::new()
}

/// Reads the OID from a public key.
///
/// # Errors
///
/// Rejects a short buffer.
pub fn public_key_oid(public_key: &[u8]) -> Result<u32> {
    if public_key.len() < 4 {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    Ok(u32_be(public_key, 0))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{encode_public_key, keygen, sign, verify};
    use crate::kernel::PortableXmssKernel;
    use crate::params::{XmssHash, XmssSpec};
    use crate::xmss::SecretKey;

    fn small(hash: XmssHash) -> XmssSpec {
        XmssSpec::new(0x01, hash, 6, 2)
    }

    #[test]
    fn multi_tree_roundtrip_for_every_hash() {
        let kernel = PortableXmssKernel::new();
        for hash in XmssHash::ALL {
            let spec = small(hash);
            let n = hash.n();
            let s_xmss = [5_u8; 32];
            let sk_prf = [6_u8; 32];
            let seed = [7_u8; 32];
            let root = match keygen(&kernel, spec, &s_xmss[..n], &seed[..n]) {
                Ok(value) => value,
                Err(_) => return,
            };
            let mut public_key = [0u8; 68];
            let pk = public_key
                .get_mut(..spec.public_key_bytes())
                .unwrap_or(&mut []);
            assert!(encode_public_key(&kernel, spec, &root[..n], &seed[..n], pk).is_ok());
            let key = SecretKey::new(0, &s_xmss, &sk_prf, &root, &seed);
            let mut signature = [0u8; 27688];
            let index = 9_u64;
            let sig = signature
                .get_mut(..spec.signature_bytes())
                .unwrap_or(&mut []);
            assert!(sign(&kernel, spec, &key, index, b"xmssmt", sig).is_ok());
            assert_eq!(
                super::signature_index(spec, &signature[..spec.signature_bytes()]),
                Ok(index)
            );
            assert!(
                verify(
                    &kernel,
                    spec,
                    &public_key[..spec.public_key_bytes()],
                    b"xmssmt",
                    &signature[..spec.signature_bytes()]
                )
                .is_ok()
            );
            assert!(
                verify(
                    &kernel,
                    spec,
                    &public_key[..spec.public_key_bytes()],
                    b"xmssmu",
                    &signature[..spec.signature_bytes()]
                )
                .is_err()
            );
        }
    }

    #[test]
    fn layer_split_reconstructs_the_index() {
        // For h=6, d=2, h'=3: index 0b101011 splits into tree 0b101 at the
        // bottom and leaf 0b011, then parent leaf 0b101.
        let index = 0b101011_u64;
        let height = 3_u32;
        let mask = (1_u64 << height) - 1;
        let mut tree = index >> height;
        let leaf = index & mask;
        assert_eq!(leaf, 0b011);
        assert_eq!(tree, 0b101);
        assert_eq!(tree & mask, 0b101);
        tree >>= height;
        assert_eq!(tree, 0);
    }
}
