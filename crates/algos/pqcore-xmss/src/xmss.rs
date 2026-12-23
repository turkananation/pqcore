//! Single-tree XMSS signing and verification (RFC 8391 Section 4.1).
//!
//! Every hash call goes through [`XmssKernel`]; `PortableXmssKernel` is the
//! scalar reference used by the convenience entry points.

use pqcore_secret::{SecretBytes, zeroize_volatile};
use pqcore_types::error::{Error, Result};

use crate::address::{Address, AddressType};
use crate::hash::MAX_N;
use crate::kernel::XmssKernel;
use crate::params::XmssSpec;
use crate::tree::{auth_path, treehash};
use crate::util::{put, put_be, slice, slice_mut, u32_be, u64_be};
use crate::wots::{MAX_LEN, pk_from_sig, sign as wots_sign};

/// Largest XMSS signature element count `len + h`.
pub const MAX_SIG_ELEMENTS: usize = MAX_LEN + 20;

const DETAIL_LENGTH: u32 = 0x0340;
const DETAIL_INDEX: u32 = 0x0341;
const DETAIL_AUTH: u32 = 0x0342;

/// Static and mutable XMSS key material.
///
/// `s_xmss` and `sk_prf` are secret; `root` and `seed` are public.
pub struct SecretKey {
    /// Leaf index of the next unused WOTS+ key.
    pub index: u64,
    /// Secret WOTS+ key-generation seed.
    pub s_xmss: SecretBytes<32>,
    /// Secret message-randomizer key.
    pub sk_prf: SecretBytes<32>,
    /// Merkle root.
    pub root: [u8; 32],
    /// Public hash seed.
    pub seed: [u8; 32],
}

impl SecretKey {
    /// Creates a secret key.
    pub fn new(
        index: u64,
        s_xmss: &[u8; 32],
        sk_prf: &[u8; 32],
        root: &[u8; 32],
        seed: &[u8; 32],
    ) -> Self {
        Self {
            index,
            s_xmss: SecretBytes::from_array(*s_xmss),
            sk_prf: SecretBytes::from_array(*sk_prf),
            root: *root,
            seed: *seed,
        }
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SecretKey")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

/// Computes one tree root at `(layer, tree)`.
///
/// # Errors
///
/// Propagates hash failures.
pub fn tree_root<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    s_xmss: &[u8],
    seed: &[u8],
    layer: u32,
    tree: u64,
    height: u32,
) -> Result<[u8; 32]> {
    let mut address = Address::new();
    address.set_layer(layer);
    address.set_tree(tree);
    address.set_type(AddressType::Ots);
    let mut root = [0_u8; MAX_N];
    treehash(
        kernel,
        spec.wots(),
        s_xmss,
        seed,
        address,
        0,
        height,
        root.get_mut(..spec.hash.n())
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut out = [0_u8; 32];
    out.get_mut(..spec.hash.n())
        .ok_or(Error::internal(DETAIL_LENGTH))?
        .copy_from_slice(
            root.get(..spec.hash.n())
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        );
    Ok(out)
}

/// Generates an XMSS key pair's public root.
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
        u32::try_from(spec.layers).unwrap_or(0).saturating_sub(1),
        0,
        u32::try_from(spec.tree_height()).unwrap_or(0),
    )
}

/// Encodes a public key `OID || root || SEED`.
///
/// # Errors
///
/// Rejects a wrong output length.
pub fn encode_public_key<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    root: &[u8],
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = spec.hash.n();
    if out.len() != spec.public_key_bytes() || root.len() != n || seed.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    put(out, 0, &spec.oid.to_be_bytes());
    put(out, 4, root);
    put(out, 4_usize.saturating_add(n), seed);
    let _ = kernel;
    Ok(())
}

/// Parses `OID || root || SEED`, returning `(oid, root, seed)`.
///
/// # Errors
///
/// Rejects a wrong length.
pub fn decode_public_key(public_key: &[u8], n: usize) -> Result<(u32, &[u8], &[u8])> {
    if public_key.len() != 4_usize.saturating_add(n.saturating_mul(2)) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let oid = u32_be(public_key, 0);
    let root = slice(public_key, 4, n).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let seed = slice(public_key, 4_usize.saturating_add(n), n)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    Ok((oid, root, seed))
}

/// Signs one `n`-byte message digest in tree `(layer, tree)` at leaf
/// `index_leaf`, writing `sig_ots || auth`.
///
/// # Errors
///
/// Rejects an out-of-range leaf and propagates hash failures.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines, clippy::indexing_slicing)]
pub fn sign_tree<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    s_xmss: &[u8],
    seed: &[u8],
    digest: &[u8],
    index_leaf: u32,
    layer: u32,
    tree: u64,
    auth_override: Option<&[u8]>,
    out: &mut [u8],
) -> Result<()> {
    let n = spec.hash.n();
    let len = spec.wots().len();
    let height = u32::try_from(spec.tree_height()).unwrap_or(0);
    let expected = usize::try_from(u32::try_from(len).unwrap_or(0).saturating_add(height))
        .unwrap_or(0)
        .saturating_mul(n);
    if out.len() != expected {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    if u64::from(index_leaf) >= 1_u64.checked_shl(height).unwrap_or(0) {
        return Err(Error::out_of_range(DETAIL_INDEX));
    }
    let mut address = Address::new();
    address.set_layer(layer);
    address.set_tree(tree);
    address.set_type(AddressType::Ots);
    address.set_ots_address(index_leaf);
    let ots = slice_mut(out, 0, len.saturating_mul(n)).ok_or(Error::internal(DETAIL_LENGTH))?;
    wots_sign(kernel, spec.wots(), s_xmss, seed, address, digest, ots)?;
    let auth = slice_mut(
        out,
        len.saturating_mul(n),
        usize::try_from(height).unwrap_or(0).saturating_mul(n),
    )
    .ok_or(Error::internal(DETAIL_LENGTH))?;
    match auth_override {
        Some(value) if value.len() == auth.len() => {
            auth.copy_from_slice(value);
            Ok(())
        }
        Some(_) => Err(Error::invalid_length(DETAIL_AUTH)),
        None => auth_path(
            kernel,
            spec.wots(),
            s_xmss,
            seed,
            address,
            index_leaf,
            height,
            auth,
        ),
    }
}

/// Recomputes a tree root from a reduced signature.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
pub fn root_from_sig<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    digest: &[u8],
    index_leaf: u32,
    ots_sig: &[u8],
    auth: &[u8],
    seed: &[u8],
    layer: u32,
    tree: u64,
) -> Result<[u8; 32]> {
    let n = spec.hash.n();
    let len = spec.wots().len();
    let height = spec.tree_height();
    if ots_sig.len() != len.saturating_mul(n)
        || auth.len() != height.saturating_mul(n)
        || u64::from(index_leaf)
            >= 1_u64
                .checked_shl(u32::try_from(height).unwrap_or(0))
                .unwrap_or(0)
    {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut address = Address::new();
    address.set_layer(layer);
    address.set_tree(tree);
    address.set_type(AddressType::Ots);
    address.set_ots_address(index_leaf);
    let mut pk = [0_u8; MAX_LEN * MAX_N];
    pk_from_sig(
        kernel,
        spec.wots(),
        seed,
        address,
        digest,
        ots_sig,
        pk.get_mut(..len.saturating_mul(n))
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    address.set_type(AddressType::LTree);
    address.set_ltree_address(index_leaf);
    crate::ltree::ltree(
        kernel,
        spec.wots(),
        seed,
        address,
        pk.get_mut(..len.saturating_mul(n))
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    address.set_type(AddressType::HashTree);
    address.set_tree_index(index_leaf);
    let mut node = [0_u8; MAX_N];
    {
        let leaf = pk.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?;
        node.get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(leaf);
    }
    let mut parent = [0_u8; MAX_N];
    for level in 0..height {
        let path = slice(auth, level.saturating_mul(n), n).ok_or(Error::internal(DETAIL_AUTH))?;
        let level_u32 = u32::try_from(level).map_err(|_| Error::internal(DETAIL_AUTH))?;
        address.set_tree_height(level_u32);
        let shifted = index_leaf
            .checked_shr(level_u32)
            .ok_or(Error::internal(DETAIL_AUTH))?;
        address.set_tree_index(shifted.wrapping_shr(1));
        if (index_leaf >> level_u32) & 1 == 0 {
            crate::ltree::rand_hash(
                kernel,
                spec.hash,
                address,
                node.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
                path,
                seed,
                parent.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            )?;
        } else {
            crate::ltree::rand_hash(
                kernel,
                spec.hash,
                address,
                path,
                node.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
                seed,
                parent.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            )?;
        }
        node.get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(parent.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
    }
    let mut out = [0_u8; 32];
    out.get_mut(..n)
        .ok_or(Error::internal(DETAIL_LENGTH))?
        .copy_from_slice(node.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
    zeroize_volatile(&mut pk);
    Ok(out)
}

/// Computes `H_msg(R || root || toByte(index, n) || message)`.
fn message_digest<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    randomizer: &[u8],
    root: &[u8],
    index: u64,
    message: &[u8],
) -> Result<[u8; MAX_N]> {
    let n = spec.hash.n();
    if randomizer.len() != n || root.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut index_part = [0_u8; MAX_N];
    put_be(&mut index_part, 0, index, n);
    let mut digest = [0_u8; MAX_N];
    kernel.h_msg(
        spec.hash,
        randomizer,
        &[
            root,
            index_part.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            message,
        ],
        digest.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    Ok(digest)
}

/// Signs one message with a single-tree XMSS key at `index`.
///
/// The caller is responsible for journalling `index` before releasing the
/// signature; this function does not mutate state.
///
/// # Errors
///
/// Rejects an out-of-range index, wrong buffers, or hash failures.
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

/// Signs with an optional precomputed authentication path for the bottom
/// tree.
///
/// # Errors
///
/// Rejects an out-of-range index, wrong buffers, or hash failures.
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
    auth: Option<&[u8]>,
    out: &mut [u8],
) -> Result<()> {
    let n = spec.hash.n();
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
    let mut digest = message_digest(
        kernel,
        spec,
        randomizer.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        key.root.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        index,
        message,
    )?;
    put(out, 0, &u32::try_from(index).unwrap_or(0).to_be_bytes());
    put(
        out,
        4,
        randomizer.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    );
    sign_tree(
        kernel,
        spec,
        s_xmss,
        &key.seed[..n],
        digest.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        u32::try_from(index).unwrap_or(0),
        0,
        0,
        auth,
        out.get_mut(4_usize.saturating_add(n)..)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    zeroize_volatile(&mut randomizer);
    zeroize_volatile(&mut digest);
    Ok(())
}

/// Verifies a single-tree XMSS signature.
///
/// # Errors
///
/// Returns an authentication error for an invalid signature and rejects
/// malformed encodings.
pub fn verify<K: XmssKernel>(
    kernel: &K,
    spec: XmssSpec,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let n = spec.hash.n();
    if signature.len() != spec.signature_bytes() || public_key.len() != spec.public_key_bytes() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let (oid, root, seed) = decode_public_key(public_key, n)?;
    if oid != spec.oid {
        return Err(Error::invalid_argument(DETAIL_INDEX));
    }
    let index = u64::from(u32_be(signature, 0));
    if index
        >= 1_u64
            .checked_shl(u32::try_from(spec.height).unwrap_or(0))
            .unwrap_or(0)
    {
        return Err(Error::out_of_range(DETAIL_INDEX));
    }
    let randomizer = slice(signature, 4, n).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let digest = message_digest(kernel, spec, randomizer, root, index, message)?;
    let len = spec.wots().len();
    let ots = slice(signature, 4_usize.saturating_add(n), len.saturating_mul(n))
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let height = spec.tree_height();
    let auth = slice(
        signature,
        4_usize
            .saturating_add(n)
            .saturating_add(len.saturating_mul(n)),
        height.saturating_mul(n),
    )
    .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let computed = root_from_sig(
        kernel,
        spec,
        digest.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        u32::try_from(index).unwrap_or(0),
        ots,
        auth,
        seed,
        0,
        0,
    )?;
    if pqcore_ct::eq_bytes(
        computed.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        root,
    ) {
        Ok(())
    } else {
        Err(Error::new(
            pqcore_types::ErrorCode::AuthenticationFailed,
            DETAIL_AUTH,
        ))
    }
}

/// Reads a 64-bit index from `bytes` (big-endian, `length` bytes).
pub fn index_from_bytes(bytes: &[u8], length: usize) -> u64 {
    crate::util::get_be(bytes, 0, length)
}

/// Reads `h` bytes of the signature index for XMSS^MT.
///
/// # Errors
///
/// Rejects a short buffer.
pub fn read_mt_index(signature: &[u8], index_bytes: usize) -> Result<u64> {
    if signature.len() < index_bytes {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    Ok(u64_be(signature, 0))
}

/// Writes the index prefix of an XMSS^MT signature.
///
/// # Errors
///
/// Rejects a short output buffer.
pub fn write_mt_index(out: &mut [u8], index: u64, index_bytes: usize) -> Result<()> {
    if out.len() < index_bytes {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    put_be(out, 0, index, index_bytes);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{SecretKey, encode_public_key, keygen, sign, verify};
    use crate::kernel::PortableXmssKernel;
    use crate::params::{XmssHash, XmssSpec};

    fn small(hash: XmssHash) -> XmssSpec {
        XmssSpec::new(0x01, hash, 4, 1)
    }

    #[test]
    fn sign_verify_roundtrip_for_every_hash() {
        let kernel = PortableXmssKernel::new();
        for hash in XmssHash::ALL {
            let spec = small(hash);
            let n = hash.n();
            let s_xmss = [1_u8; 32];
            let sk_prf = [2_u8; 32];
            let seed = [3_u8; 32];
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
            let mut signature = [0u8; 2820];
            let sig = signature
                .get_mut(..spec.signature_bytes())
                .unwrap_or(&mut []);
            let result = sign(&kernel, spec, &key, 5, b"xmss", sig);
            assert!(result.is_ok(), "{hash:?}: {result:?}");
            assert!(
                verify(
                    &kernel,
                    spec,
                    &public_key[..spec.public_key_bytes()],
                    b"xmss",
                    &signature[..spec.signature_bytes()]
                )
                .is_ok()
            );
            assert!(
                verify(
                    &kernel,
                    spec,
                    &public_key[..spec.public_key_bytes()],
                    b"xmsr",
                    &signature[..spec.signature_bytes()]
                )
                .is_err()
            );
            let mut tampered = signature;
            if let Some(byte) = tampered.get_mut(50) {
                *byte ^= 1;
            }
            assert!(
                verify(
                    &kernel,
                    spec,
                    &public_key[..spec.public_key_bytes()],
                    b"xmss",
                    &tampered[..spec.signature_bytes()]
                )
                .is_err()
            );
        }
    }

    #[test]
    fn index_range_is_enforced() {
        let kernel = PortableXmssKernel::new();
        let spec = small(XmssHash::Sha2_256);
        let key = SecretKey::new(0, &[1_u8; 32], &[2_u8; 32], &[3_u8; 32], &[4_u8; 32]);
        let mut signature = [0u8; 2820];
        assert!(
            sign(
                &kernel,
                spec,
                &key,
                1 << 4,
                b"m",
                signature
                    .get_mut(..spec.signature_bytes())
                    .unwrap_or(&mut [])
            )
            .is_err()
        );
    }
}
