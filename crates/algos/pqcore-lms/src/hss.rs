//! HSS: hierarchical LMS (RFC 8554 Section 6).
//!
//! The public key is `u32str(L) || pub[0]`. A signature is
//! `u32str(Nspk) || (sig[0] || pub[1]) || ... || (sig[Nspk-1] || pub[Nspk]) ||
//! sig[Nspk]` with `Nspk + 1 == L`. Level 0 is the root.

use pqcore_types::error::{Error, Result};
use pqcore_types::traits::Rbg;

use crate::hash::MAX_N;
use crate::kernel::LmsKernel;
use crate::lms::{self, encode_public_key, spec_from_typecodes, tree_params};
use crate::params::LmsSpec;
use crate::util::{put, slice, u32_be};
use pqcore_secret::SecretBytes;

/// Maximum HSS levels (RFC 8554 Section 6).
pub const MAX_LEVELS: usize = 8;
/// Maximum encoded LMS public key (SHA-256 sets).
pub const MAX_LMS_PUBLIC_KEY: usize = 56;
/// Maximum encoded LMS signature (any approved set).
pub const MAX_LMS_SIGNATURE: usize = 9324;
/// Maximum HSS public key.
pub const MAX_HSS_PUBLIC_KEY: usize = 4 + MAX_LMS_PUBLIC_KEY;
/// Maximum HSS signature for L=8 and the largest LMS signature.
pub const MAX_HSS_SIGNATURE: usize =
    4 + 7 * (MAX_LMS_SIGNATURE + MAX_LMS_PUBLIC_KEY) + MAX_LMS_SIGNATURE;

const DETAIL_LENGTH: u32 = 0x0230;
const DETAIL_LEVELS: u32 = 0x0231;
const DETAIL_AUTH: u32 = 0x0232;
const DETAIL_PARAMS: u32 = 0x0233;

/// A fixed list of up to eight per-level LMS specifications.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HssSpec {
    levels: usize,
    level: [LmsSpec; MAX_LEVELS],
}

impl HssSpec {
    /// Creates an HSS specification.
    ///
    /// # Errors
    ///
    /// Rejects an empty or over-long level list, invalid parameters, or
    /// levels that mix hash functions (SP 800-208 Section 4).
    pub fn new(level: &[LmsSpec]) -> Result<Self> {
        if level.is_empty() || level.len() > MAX_LEVELS {
            return Err(Error::invalid_argument(DETAIL_LEVELS));
        }
        let mut specs = [level.first().copied().unwrap_or(LmsSpec {
            ots: crate::params::LmOtsParams::new(crate::params::LmsHash::Sha256, 8),
            ots_typecode: 0,
            lms_typecode: 0,
            height: 0,
        }); MAX_LEVELS];
        let family = level
            .first()
            .map(|value| value.ots.hash())
            .ok_or(Error::invalid_argument(DETAIL_LEVELS))?;
        for (index, spec) in level.iter().enumerate() {
            if !spec.check() || spec.ots.hash() != family {
                return Err(Error::invalid_argument(DETAIL_PARAMS));
            }
            if let Some(slot) = specs.get_mut(index) {
                *slot = *spec;
            }
        }
        Ok(Self {
            levels: level.len(),
            level: specs,
        })
    }

    /// Number of levels `L`.
    pub const fn levels(&self) -> usize {
        self.levels
    }

    /// Returns level `index`.
    ///
    /// # Errors
    ///
    /// Rejects an index at or beyond `L`.
    pub fn level(&self, index: usize) -> Result<LmsSpec> {
        if index >= self.levels {
            return Err(Error::invalid_argument(DETAIL_LEVELS));
        }
        self.level
            .get(index)
            .copied()
            .ok_or(Error::invalid_argument(DETAIL_LEVELS))
    }

    /// Encoded HSS public-key length.
    ///
    /// # Errors
    ///
    /// Rejects an empty specification.
    pub fn public_key_bytes(&self) -> Result<usize> {
        let top = self.level(0)?;
        4_usize
            .checked_add(tree_params(top).public_key_bytes())
            .ok_or(Error::overflow(DETAIL_LENGTH))
    }
}

/// Computes the HSS public key for a top-level LMS tree.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn public_key<K: LmsKernel>(
    kernel: &K,
    spec: &HssSpec,
    id: &[u8; 16],
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let expected = spec.public_key_bytes()?;
    if out.len() != expected {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let levels =
        u32::try_from(spec.levels()).map_err(|_| Error::invalid_argument(DETAIL_LEVELS))?;
    put(out, 0, &levels.to_be_bytes());
    let top = spec.level(0)?;
    let key = out.get_mut(4..).ok_or(Error::internal(DETAIL_LENGTH))?;
    encode_public_key(kernel, top, id, seed, key)
}

/// Returns the LMS signature length implied by an encoded LMS public key.
///
/// # Errors
///
/// Rejects unknown or mismatched typecodes.
pub fn lms_signature_bytes(public_key: &[u8]) -> Result<usize> {
    let lms = u32_be(public_key, 0);
    let ots = u32_be(public_key, 4);
    let spec = spec_from_typecodes(lms, ots)?;
    Ok(tree_params(spec).signature_bytes())
}

/// Returns the LMS public-key length implied by an encoded LMS public key.
///
/// # Errors
///
/// Rejects unknown or mismatched typecodes.
pub fn lms_public_key_bytes(public_key: &[u8]) -> Result<usize> {
    let lms = u32_be(public_key, 0);
    let ots = u32_be(public_key, 4);
    let spec = spec_from_typecodes(lms, ots)?;
    Ok(tree_params(spec).public_key_bytes())
}

/// Verifies an encoded HSS signature.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] for an invalid signature and
/// rejects malformed encodings.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::ErrorCode::AuthenticationFailed
pub fn verify<K: LmsKernel>(
    kernel: &K,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let levels = usize::try_from(u32_be(public_key, 0))
        .map_err(|_| Error::invalid_argument(DETAIL_LEVELS))?;
    if !(1..=MAX_LEVELS).contains(&levels) {
        return Err(Error::invalid_argument(DETAIL_LEVELS));
    }
    let top = slice(public_key, 4, public_key.len().saturating_sub(4))
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let mut current = top;
    let nspk = usize::try_from(u32_be(signature, 0))
        .map_err(|_| Error::invalid_argument(DETAIL_LEVELS))?;
    if nspk.checked_add(1).ok_or(Error::overflow(DETAIL_LEVELS))? != levels {
        return Err(Error::invalid_argument(DETAIL_LEVELS));
    }
    let mut offset = 4_usize;
    for _ in 0..nspk {
        let sig_len = lms_signature_bytes(current)?;
        let sig = slice(signature, offset, sig_len).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        offset = offset
            .checked_add(sig_len)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        let next_len = lms_public_key_bytes(
            signature
                .get(offset..)
                .ok_or(Error::invalid_length(DETAIL_LENGTH))?,
        )?;
        let next =
            slice(signature, offset, next_len).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        lms::verify(kernel, current, next, sig)?;
        offset = offset
            .checked_add(next_len)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        current = next;
    }
    let final_len = lms_signature_bytes(current)?;
    let final_sig =
        slice(signature, offset, final_len).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    offset = offset
        .checked_add(final_len)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if offset != signature.len() {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    lms::verify(kernel, current, message, final_sig)
}

/// Signs one message with an explicitly reserved index vector.
///
/// `index[l]` is the reserved leaf at level `l`; the tree at level `l` is
/// selected by the mixed-radix prefix of the lower indices. The caller MUST
/// make the reservation durable before calling this function (see
/// `state`).
///
/// This is the stateless primitive: it re-signs every level on every call.
/// Each index vector must be used at most once. Use `state::HssSigner` for
/// stateful signing, which caches each parent signature and derives a distinct
/// child tree per parent leaf.
///
/// # Errors
///
/// Rejects wrong lengths, an index outside a tree, or hash failures.
#[allow(
    clippy::indexing_slicing,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]
pub fn sign<K: LmsKernel, R: Rbg>(
    kernel: &K,
    spec: &HssSpec,
    id: &[[u8; 16]; MAX_LEVELS],
    seed: &[&[u8]; MAX_LEVELS],
    index: &[u32; MAX_LEVELS],
    rbg: &mut R,
    message: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    sign_with_auth(kernel, spec, id, seed, index, rbg, message, None, out)
}

/// Signs with an optional precomputed authentication path for the bottom LMS
/// tree.
///
/// # Errors
///
/// Rejects wrong lengths, an index outside a tree, or hash failures.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines, clippy::indexing_slicing)]
pub fn sign_with_auth<K: LmsKernel, R: Rbg>(
    kernel: &K,
    spec: &HssSpec,
    id: &[[u8; 16]; MAX_LEVELS],
    seed: &[&[u8]; MAX_LEVELS],
    index: &[u32; MAX_LEVELS],
    rbg: &mut R,
    message: &[u8],
    bottom_auth: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize> {
    let levels = spec.levels();
    let header = u32::try_from(levels.wrapping_sub(1))
        .map_err(|_| Error::invalid_argument(DETAIL_LEVELS))?;
    put(out, 0, &header.to_be_bytes());
    let mut offset = 4_usize;
    let mut child_public = [0_u8; MAX_LMS_PUBLIC_KEY];
    for level in 0..levels {
        let current = spec.level(level)?;
        let leaf = index
            .get(level)
            .copied()
            .ok_or(Error::invalid_argument(DETAIL_LEVELS))?;
        if u64::from(leaf) >= 1_u64.checked_shl(current.height).unwrap_or(0) {
            return Err(Error::out_of_range(DETAIL_LEVELS));
        }
        let id_value = id
            .get(level)
            .ok_or(Error::invalid_argument(DETAIL_LEVELS))?;
        let seed_value = seed
            .get(level)
            .copied()
            .ok_or(Error::invalid_argument(DETAIL_LEVELS))?;
        let message_for_level: &[u8] = if level.wrapping_add(1) == levels {
            message
        } else {
            let next = spec.level(level.wrapping_add(1))?;
            let next_id = id
                .get(level.wrapping_add(1))
                .ok_or(Error::invalid_argument(DETAIL_LEVELS))?;
            let next_seed = seed
                .get(level.wrapping_add(1))
                .copied()
                .ok_or(Error::invalid_argument(DETAIL_LEVELS))?;
            let next_key = child_public
                .get_mut(..tree_params(next).public_key_bytes())
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            encode_public_key(kernel, next, next_id, next_seed, next_key)?;
            next_key
        };
        let mut randomizer = [0_u8; 32];
        rbg.fill(
            randomizer
                .get_mut(..current.ots.n())
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        let sig_len = tree_params(current).signature_bytes();
        let target = out
            .get_mut(offset..offset.saturating_add(sig_len))
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        if level.wrapping_add(1) == levels {
            lms::sign_with_auth(
                kernel,
                current,
                id_value,
                seed_value,
                leaf,
                &randomizer[..current.ots.n()],
                message_for_level,
                bottom_auth,
                target,
            )?;
        } else {
            lms::sign(
                kernel,
                current,
                id_value,
                seed_value,
                leaf,
                &randomizer[..current.ots.n()],
                message_for_level,
                target,
            )?;
        }
        pqcore_secret::zeroize_volatile(&mut randomizer);
        offset = offset
            .checked_add(sig_len)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        if level.wrapping_add(1) < levels {
            let pub_len = tree_params(spec.level(level.wrapping_add(1))?).public_key_bytes();
            let source = child_public
                .get(..pub_len)
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            put(out, offset, source);
            offset = offset
                .checked_add(pub_len)
                .ok_or(Error::overflow(DETAIL_LENGTH))?;
        }
    }
    pqcore_secret::zeroize_volatile(&mut child_public);
    Ok(offset)
}

/// Exact HSS signature length for `spec` and a message.
///
/// # Errors
///
/// Rejects an empty specification or arithmetic overflow.
pub fn signature_bytes(spec: &HssSpec) -> Result<usize> {
    let mut total = 4_usize;
    for level in 0..spec.levels() {
        total = total
            .checked_add(tree_params(spec.level(level)?).signature_bytes())
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        if level.wrapping_add(1) < spec.levels() {
            total = total
                .checked_add(tree_params(spec.level(level.wrapping_add(1))?).public_key_bytes())
                .ok_or(Error::overflow(DETAIL_LENGTH))?;
        }
    }
    Ok(total)
}

/// Validates an HSS signature's level structure without verifying hashes.
///
/// # Errors
///
/// Rejects a malformed or truncated encoding.
pub fn parse(public_key: &[u8], signature: &[u8]) -> Result<usize> {
    let levels = usize::try_from(u32_be(public_key, 0))
        .map_err(|_| Error::invalid_argument(DETAIL_LEVELS))?;
    if !(1..=MAX_LEVELS).contains(&levels) {
        return Err(Error::invalid_argument(DETAIL_LEVELS));
    }
    let top = slice(public_key, 4, public_key.len().saturating_sub(4))
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let mut current = top;
    let nspk = usize::try_from(u32_be(signature, 0))
        .map_err(|_| Error::invalid_argument(DETAIL_LEVELS))?;
    if nspk.checked_add(1).ok_or(Error::overflow(DETAIL_LEVELS))? != levels {
        return Err(Error::invalid_argument(DETAIL_LEVELS));
    }
    let mut offset = 4_usize;
    for _ in 0..nspk {
        offset = offset
            .checked_add(lms_signature_bytes(current)?)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        let current_len = lms_public_key_bytes(
            signature
                .get(offset..)
                .ok_or(Error::invalid_length(DETAIL_LENGTH))?,
        )?;
        current =
            slice(signature, offset, current_len).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        offset = offset
            .checked_add(current_len)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
    }
    offset = offset
        .checked_add(lms_signature_bytes(current)?)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    if offset != signature.len() {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    Ok(levels)
}

/// Returns the number of levels declared by an HSS public key.
///
/// # Errors
///
/// Rejects an out-of-range level count.
pub fn levels(public_key: &[u8]) -> Result<usize> {
    let levels = usize::try_from(u32_be(public_key, 0))
        .map_err(|_| Error::invalid_argument(DETAIL_LEVELS))?;
    if !(1..=MAX_LEVELS).contains(&levels) {
        return Err(Error::invalid_argument(DETAIL_LEVELS));
    }
    Ok(levels)
}

/// Constant-time comparison helper re-exported for stateful code.
pub fn same_root(left: &[u8], right: &[u8]) -> bool {
    pqcore_ct::eq_bytes(left, right)
}

/// Fails with an authentication error.
pub fn authentication_error() -> Error {
    Error::new(pqcore_types::ErrorCode::AuthenticationFailed, DETAIL_AUTH)
}

/// Domain separation for the HSS v2 child-seed derivation.
pub const D_CHILD_SEED: &[u8] = b"PQCore-HSS-v2-child-seed";
/// Domain separation for the HSS v2 child-identifier derivation.
pub const D_CHILD_ID: &[u8] = b"PQCore-HSS-v2-child-id";

/// Offset of the index prefix inside one cache entry.
const CACHE_PREFIX_OFFSET: usize = 0;
/// Offset of the child public key inside one cache entry.
const CACHE_PUBLIC_OFFSET: usize = 32;
/// Offset of the parent randomizer `C` inside one cache entry.
const CACHE_RANDOMIZER_OFFSET: usize = CACHE_PUBLIC_OFFSET + MAX_LMS_PUBLIC_KEY;
/// Offset of the signature commitment inside one cache entry.
const CACHE_COMMITMENT_OFFSET: usize = CACHE_RANDOMIZER_OFFSET + 32;

/// One cached parent entry: index prefix, child public key, `C`, commitment.
///
/// The prefix is `index[0..=level]` big-endian. It binds the entry to the exact
/// parent key and child tree. `C` is the randomizer that was used for the one
/// parent signature over this child key; it is persisted and never regenerated,
/// so the parent OTS key always signs the same digest. The commitment is
/// SHA-256 of the encoded parent signature and detects a faulty recomputation.
pub const CACHE_ENTRY_BYTES: usize = CACHE_COMMITMENT_OFFSET + 32;
/// Cache bytes for every parent level of a hierarchy.
pub const MAX_CACHE_BYTES: usize = (MAX_LEVELS - 1) * CACHE_ENTRY_BYTES;

/// Returns `index[0..=level]` as 32 big-endian bytes.
fn prefix_bytes(index: &[u32; MAX_LEVELS], level: usize) -> [u8; 32] {
    let mut prefix = [0_u8; 32];
    let (words, _) = prefix.as_chunks_mut::<4>();
    for (position, slot) in words.iter_mut().enumerate() {
        if position > level {
            break;
        }
        let value = index.get(position).copied().unwrap_or(0);
        slot.copy_from_slice(&value.to_be_bytes());
    }
    prefix
}

/// Borrowed fields of one cache entry.
struct CacheEntry<'a> {
    prefix: &'a [u8],
    public: &'a [u8],
    randomizer: &'a [u8],
    commitment: &'a [u8],
}

/// Returns the cache entry for `level`.
fn cache_entry(cache: &[u8], level: usize) -> Result<CacheEntry<'_>> {
    let start = level
        .checked_mul(CACHE_ENTRY_BYTES)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let entry =
        slice(cache, start, CACHE_ENTRY_BYTES).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    Ok(CacheEntry {
        prefix: entry
            .get(CACHE_PREFIX_OFFSET..CACHE_PUBLIC_OFFSET)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        public: entry
            .get(CACHE_PUBLIC_OFFSET..CACHE_RANDOMIZER_OFFSET)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        randomizer: entry
            .get(CACHE_RANDOMIZER_OFFSET..CACHE_COMMITMENT_OFFSET)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
        commitment: entry
            .get(CACHE_COMMITMENT_OFFSET..)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    })
}

/// SHA-256 commitment to an encoded parent signature.
fn commitment(signature: &[u8]) -> Result<[u8; 32]> {
    let mut hasher = pqcore_hash::Sha256::new();
    hasher.update(signature)?;
    hasher.digest()
}

/// Returns whether a cache entry carries a signature commitment.
///
/// An unwritten entry is all zeros, including its index prefix for the very
/// first index, so the prefix alone cannot distinguish "valid for [0]" from
/// "empty".
fn cache_entry_valid(cached_commitment: &[u8]) -> bool {
    cached_commitment.iter().any(|byte| *byte != 0)
}

/// Derives `n` bytes of domain-separated child material.
fn derive_bytes(
    hash: crate::params::LmsHash,
    domain: &[u8],
    parent_id: &[u8; 16],
    parent_seed: &[u8],
    parent_level: u32,
    parent_leaf: u32,
    out: &mut [u8],
) -> Result<()> {
    let n = hash.n();
    if parent_seed.len() != n || out.is_empty() || out.len() > n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut wide = [0_u8; MAX_N];
    {
        let mut hasher = crate::hash::Hasher::new(hash)?;
        hasher.update(domain)?;
        hasher.update(parent_seed)?;
        hasher.update(parent_id)?;
        hasher.update(&parent_level.to_be_bytes())?;
        hasher.update(&parent_leaf.to_be_bytes())?;
        hasher.finish(wide.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?)?;
    }
    out.copy_from_slice(
        wide.get(..out.len())
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    );
    pqcore_secret::zeroize_volatile(&mut wide);
    Ok(())
}

/// Derives a child tree's identifier and seed from its parent.
///
/// The derivation binds the parent identifier, seed, level, and leaf, so each
/// parent leaf selects a distinct child tree at every level.
///
/// # Errors
///
/// Rejects a parent seed whose length is not the hash's `n`.
pub fn derive_child(
    hash: crate::params::LmsHash,
    parent_id: &[u8; 16],
    parent_seed: &[u8],
    parent_level: u32,
    parent_leaf: u32,
) -> Result<([u8; 16], [u8; 32])> {
    let mut id = [0_u8; 16];
    derive_bytes(
        hash,
        D_CHILD_ID,
        parent_id,
        parent_seed,
        parent_level,
        parent_leaf,
        &mut id,
    )?;
    let mut seed = [0_u8; 32];
    derive_bytes(
        hash,
        D_CHILD_SEED,
        parent_id,
        parent_seed,
        parent_level,
        parent_leaf,
        &mut seed,
    )?;
    Ok((id, seed))
}

/// Per-level LMS identifiers and seeds derived for one HSS index vector.
pub struct HssKeys {
    ids: [[u8; 16]; MAX_LEVELS],
    seeds: [SecretBytes<32>; MAX_LEVELS],
    levels: usize,
}

impl HssKeys {
    /// Derives every level's identifier and seed from the root material.
    ///
    /// Level `l + 1` comes from level `l`'s seed, identifier, and reserved
    /// leaf, so the bottom tree depends on the whole parent prefix.
    ///
    /// # Errors
    ///
    /// Rejects a seed shorter than the hash's `n` or a bad index.
    #[allow(clippy::too_many_lines)]
    pub fn derive(
        spec: &HssSpec,
        root_id: &[u8; 16],
        root_seed: &[u8],
        index: &[u32; MAX_LEVELS],
    ) -> Result<Self> {
        let levels = spec.levels();
        if levels == 0 || levels > MAX_LEVELS {
            return Err(Error::invalid_argument(DETAIL_LEVELS));
        }
        let hash = spec.level(0)?.ots.hash();
        let n = hash.n();
        if root_seed.len() < n {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut keys = Self {
            ids: [[0_u8; 16]; MAX_LEVELS],
            seeds: [const { SecretBytes::zeroed() }; MAX_LEVELS],
            levels,
        };
        if let Some(slot) = keys.ids.get_mut(0) {
            *slot = *root_id;
        }
        let mut seed = [0_u8; 32];
        seed.get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(root_seed.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
        if let Some(slot) = keys.seeds.get_mut(0) {
            *slot = SecretBytes::from_array(seed);
        }
        pqcore_secret::zeroize_volatile(&mut seed);
        for level in 1..levels {
            let parent_id = keys
                .ids
                .get(level.wrapping_sub(1))
                .copied()
                .ok_or(Error::internal(DETAIL_LEVELS))?;
            let mut parent_seed = [0_u8; 32];
            parent_seed
                .get_mut(..n)
                .ok_or(Error::internal(DETAIL_LENGTH))?
                .copy_from_slice(
                    keys.seeds
                        .get(level.wrapping_sub(1))
                        .ok_or(Error::internal(DETAIL_LEVELS))?
                        .as_secret_slice()
                        .get(..n)
                        .ok_or(Error::internal(DETAIL_LENGTH))?,
                );
            let leaf = index.get(level.wrapping_sub(1)).copied().unwrap_or(0);
            let parent_level =
                u32::try_from(level.wrapping_sub(1)).map_err(|_| Error::internal(DETAIL_LEVELS))?;
            let (id, child_seed) = derive_child(
                hash,
                &parent_id,
                parent_seed.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
                parent_level,
                leaf,
            )?;
            pqcore_secret::zeroize_volatile(&mut parent_seed);
            if let Some(slot) = keys.ids.get_mut(level) {
                *slot = id;
            }
            if let Some(slot) = keys.seeds.get_mut(level) {
                *slot = SecretBytes::from_array(child_seed);
            }
        }
        Ok(keys)
    }

    /// Number of levels.
    pub const fn levels(&self) -> usize {
        self.levels
    }

    /// Identifier `I` for `level`.
    ///
    /// # Errors
    ///
    /// Rejects a level at or beyond `L`.
    pub fn id(&self, level: usize) -> Result<&[u8; 16]> {
        if level >= self.levels {
            return Err(Error::invalid_argument(DETAIL_LEVELS));
        }
        self.ids.get(level).ok_or(Error::internal(DETAIL_LEVELS))
    }

    /// Seed for `level`.
    ///
    /// # Errors
    ///
    /// Rejects a level at or beyond `L`.
    pub fn seed(&self, level: usize) -> Result<&[u8]> {
        if level >= self.levels {
            return Err(Error::invalid_argument(DETAIL_LEVELS));
        }
        self.seeds
            .get(level)
            .map(SecretBytes::as_secret_slice)
            .ok_or(Error::internal(DETAIL_LEVELS))
    }
}

/// Writes the encoded public key of the tree at `level + 1`.
fn child_public_key<K: LmsKernel>(
    kernel: &K,
    spec: &HssSpec,
    keys: &HssKeys,
    level: usize,
    out: &mut [u8],
) -> Result<usize> {
    let next_level = level.checked_add(1).ok_or(Error::overflow(DETAIL_LEVELS))?;
    let next = spec.level(next_level)?;
    let length = tree_params(next).public_key_bytes();
    let target = out
        .get_mut(..length)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    encode_public_key(
        kernel,
        next,
        keys.id(next_level)?,
        keys.seed(next_level)?,
        target,
    )?;
    Ok(length)
}

/// Fills the parent-signature cache for `index`, signing only changed entries.
///
/// `previous` is the cache of the reserved index. An entry is reused when its
/// stored index prefix equals `index[0..=level]`, so one parent OTS key is
/// signed at most once per leaf and no tree is recomputed for a reused entry.
///
/// # Errors
///
/// Rejects wrong cache lengths, an index outside a tree, or hash failures.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn prepare_cache<K: LmsKernel, R: Rbg>(
    kernel: &K,
    spec: &HssSpec,
    keys: &HssKeys,
    index: &[u32; MAX_LEVELS],
    previous: &[u8],
    rbg: &mut R,
    out: &mut [u8],
) -> Result<()> {
    if out.len() != MAX_CACHE_BYTES || (!previous.is_empty() && previous.len() != MAX_CACHE_BYTES) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    if previous.is_empty() {
        for byte in out.iter_mut() {
            *byte = 0;
        }
    } else {
        out.copy_from_slice(previous);
    }
    for level in 0..spec.levels().saturating_sub(1) {
        let current = spec.level(level)?;
        let leaf = index.get(level).copied().unwrap_or(0);
        if u64::from(leaf) >= 1_u64.checked_shl(current.height).unwrap_or(0) {
            return Err(Error::out_of_range(DETAIL_LEVELS));
        }
        let prefix = prefix_bytes(index, level);
        let old = cache_entry(out, level)?;
        if old.prefix == prefix && cache_entry_valid(old.commitment) {
            continue;
        }
        let mut child = [0_u8; MAX_LMS_PUBLIC_KEY];
        let public_length = child_public_key(kernel, spec, keys, level, &mut child)?;
        let mut randomizer = [0_u8; 32];
        rbg.fill(
            randomizer
                .get_mut(..current.ots.n())
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        let signature_length = tree_params(current).signature_bytes();
        let mut signature = [0_u8; MAX_LMS_SIGNATURE];
        lms::sign(
            kernel,
            current,
            keys.id(level)?,
            keys.seed(level)?,
            leaf,
            randomizer
                .get(..current.ots.n())
                .ok_or(Error::internal(DETAIL_LENGTH))?,
            child
                .get(..public_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
            signature
                .get_mut(..signature_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        let tag = commitment(
            signature
                .get(..signature_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        let mut entry = [0_u8; CACHE_ENTRY_BYTES];
        put(&mut entry, CACHE_PREFIX_OFFSET, &prefix);
        put(
            &mut entry,
            CACHE_PUBLIC_OFFSET,
            child
                .get(..public_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        );
        put(
            &mut entry,
            CACHE_RANDOMIZER_OFFSET,
            randomizer
                .get(..current.ots.n())
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        );
        put(&mut entry, CACHE_COMMITMENT_OFFSET, &tag);
        pqcore_secret::zeroize_volatile(&mut randomizer);
        pqcore_secret::zeroize_volatile(&mut signature);
        let start = level
            .checked_mul(CACHE_ENTRY_BYTES)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        let target = out
            .get_mut(
                start
                    ..start
                        .checked_add(CACHE_ENTRY_BYTES)
                        .ok_or(Error::overflow(DETAIL_LENGTH))?,
            )
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        target.copy_from_slice(&entry);
        pqcore_secret::zeroize_volatile(&mut entry);
    }
    Ok(())
}

/// Checks that every cached parent entry belongs to `index`.
///
/// The journal tag already authenticates the bytes; this catches a cache that
/// is authentic but stale (for example a restored older journal record).
///
/// # Errors
///
/// Fails closed when an entry's index prefix does not match `index`.
pub fn check_cache(levels: usize, index: &[u32; MAX_LEVELS], cache: &[u8]) -> Result<()> {
    if cache.len() != MAX_CACHE_BYTES || !(1..=MAX_LEVELS).contains(&levels) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    for level in 0..levels.saturating_sub(1) {
        let prefix = prefix_bytes(index, level);
        let cached = cache_entry(cache, level)?;
        if cached.prefix != prefix || !cache_entry_valid(cached.commitment) {
            return Err(Error::new(
                pqcore_types::ErrorCode::IntegrityFailed,
                DETAIL_AUTH,
            ));
        }
    }
    Ok(())
}

/// Signs one HSS message using cached parent signatures.
///
/// Only the bottom tree runs LM-OTS signing; every parent level copies the
/// cached signature and child public key after checking the cached index
/// prefix. A mismatch fails closed instead of re-signing.
///
/// # Errors
///
/// Rejects wrong lengths, an index outside a tree, a stale cache, or hash
/// failures.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn sign_with_cache<K: LmsKernel, R: Rbg>(
    kernel: &K,
    spec: &HssSpec,
    keys: &HssKeys,
    index: &[u32; MAX_LEVELS],
    cache: &[u8],
    rbg: &mut R,
    message: &[u8],
    bottom_auth: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize> {
    let levels = spec.levels();
    if cache.len() != MAX_CACHE_BYTES {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let header = u32::try_from(levels.wrapping_sub(1))
        .map_err(|_| Error::invalid_argument(DETAIL_LEVELS))?;
    put(out, 0, &header.to_be_bytes());
    let mut offset = 4_usize;
    for level in 0..levels {
        let current = spec.level(level)?;
        let leaf = index.get(level).copied().unwrap_or(0);
        if u64::from(leaf) >= 1_u64.checked_shl(current.height).unwrap_or(0) {
            return Err(Error::out_of_range(DETAIL_LEVELS));
        }
        let signature_length = tree_params(current).signature_bytes();
        let next_offset = offset
            .checked_add(signature_length)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        let target = out
            .get_mut(offset..next_offset)
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        let mut child = [0_u8; MAX_LMS_PUBLIC_KEY];
        let mut public_length = 0_usize;
        if level.wrapping_add(1) == levels {
            let mut randomizer = [0_u8; 32];
            rbg.fill(
                randomizer
                    .get_mut(..current.ots.n())
                    .ok_or(Error::internal(DETAIL_LENGTH))?,
            )?;
            lms::sign_with_auth(
                kernel,
                current,
                keys.id(level)?,
                keys.seed(level)?,
                leaf,
                randomizer
                    .get(..current.ots.n())
                    .ok_or(Error::internal(DETAIL_LENGTH))?,
                message,
                bottom_auth,
                target,
            )?;
            pqcore_secret::zeroize_volatile(&mut randomizer);
        } else {
            let prefix = prefix_bytes(index, level);
            let cached = cache_entry(cache, level)?;
            if cached.prefix != prefix || !cache_entry_valid(cached.commitment) {
                return Err(Error::new(
                    pqcore_types::ErrorCode::IntegrityFailed,
                    DETAIL_AUTH,
                ));
            }
            let next = spec.level(level.wrapping_add(1))?;
            public_length = tree_params(next).public_key_bytes();
            let child_public = cached
                .public
                .get(..public_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            let mut signature = [0_u8; MAX_LMS_SIGNATURE];
            lms::sign(
                kernel,
                current,
                keys.id(level)?,
                keys.seed(level)?,
                leaf,
                cached
                    .randomizer
                    .get(..current.ots.n())
                    .ok_or(Error::internal(DETAIL_LENGTH))?,
                child_public,
                signature
                    .get_mut(..signature_length)
                    .ok_or(Error::internal(DETAIL_LENGTH))?,
            )?;
            let tag = commitment(
                signature
                    .get(..signature_length)
                    .ok_or(Error::internal(DETAIL_LENGTH))?,
            )?;
            let verified = pqcore_ct::eq_bytes(&tag, cached.commitment);
            if !verified {
                pqcore_secret::zeroize_volatile(&mut signature);
                return Err(Error::new(
                    pqcore_types::ErrorCode::IntegrityFailed,
                    DETAIL_PARAMS,
                ));
            }
            target.copy_from_slice(
                signature
                    .get(..signature_length)
                    .ok_or(Error::internal(DETAIL_LENGTH))?,
            );
            pqcore_secret::zeroize_volatile(&mut signature);
            child
                .get_mut(..public_length)
                .ok_or(Error::internal(DETAIL_LENGTH))?
                .copy_from_slice(child_public);
        }
        offset = next_offset;
        if level.wrapping_add(1) < levels {
            put(
                out,
                offset,
                child
                    .get(..public_length)
                    .ok_or(Error::internal(DETAIL_LENGTH))?,
            );
            offset = offset
                .checked_add(public_length)
                .ok_or(Error::overflow(DETAIL_LENGTH))?;
        }
    }
    Ok(offset)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{HssSpec, MAX_LEVELS, levels, parse, public_key, sign, signature_bytes, verify};
    use crate::kernel::PortableLmsKernel;
    use crate::lms::spec_from_typecodes;
    use pqcore_types::traits::Rbg;
    use pqcore_types::{Error, Result};

    struct CountingRbg(u8);

    impl Rbg for CountingRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for byte in out.iter_mut() {
                self.0 = self.0.wrapping_add(1);
                *byte = self.0;
            }
            Ok(())
        }
    }

    fn spec(levels: usize) -> HssSpec {
        let level = spec_from_typecodes(0x05, 0x04).unwrap_or(crate::params::LmsSpec {
            ots: crate::params::LmOtsParams::new(crate::params::LmsHash::Sha256, 8),
            ots_typecode: 4,
            lms_typecode: 5,
            height: 5,
        });
        let list = [level; MAX_LEVELS];
        match HssSpec::new(list.get(..levels).unwrap_or(&[])) {
            Ok(value) => value,
            Err(_) => HssSpec {
                levels: 1,
                level: [level; MAX_LEVELS],
            },
        }
    }

    #[test]
    #[allow(clippy::indexing_slicing, clippy::too_many_lines)]
    fn two_level_sign_verify_and_strict_parse() {
        let kernel = PortableLmsKernel::new();
        let hss = spec(2);
        let mut ids = [[0_u8; 16]; MAX_LEVELS];
        ids[0] = [1; 16];
        ids[1] = [2; 16];
        let seeds = [
            [3_u8; 32], [4_u8; 32], [0; 32], [0; 32], [0; 32], [0; 32], [0; 32], [0; 32],
        ];
        let seed_refs: [&[u8]; MAX_LEVELS] = [
            &seeds[0], &seeds[1], &seeds[2], &seeds[3], &seeds[4], &seeds[5], &seeds[6], &seeds[7],
        ];
        let mut public = [0_u8; 60];
        let public_len = hss.public_key_bytes().unwrap_or(0);
        assert!(public_key(&kernel, &hss, &ids[0], &seeds[0], &mut public[..public_len]).is_ok());
        assert_eq!(levels(&public[..public_len]), Ok(2));
        let index = [1_u32, 2, 0, 0, 0, 0, 0, 0];
        let mut signature = [0_u8; super::MAX_HSS_SIGNATURE];
        let sig_len = match sign(
            &kernel,
            &hss,
            &ids,
            &seed_refs,
            &index,
            &mut CountingRbg(0),
            b"hss message",
            &mut signature,
        ) {
            Ok(value) => value,
            Err(_) => return,
        };
        assert_eq!(sig_len, signature_bytes(&hss).unwrap_or(0));
        assert_eq!(
            parse(&public[..public_len], &signature[..sig_len])
                .map_err(|error| (error.code(), error.detail())),
            Ok(2),
            "sig_len={sig_len} expected={:?}",
            signature_bytes(&hss)
        );
        assert!(
            verify(
                &kernel,
                &public[..public_len],
                b"hss message",
                &signature[..sig_len]
            )
            .is_ok()
        );
        assert!(
            verify(
                &kernel,
                &public[..public_len],
                b"other",
                &signature[..sig_len]
            )
            .is_err()
        );
        signature[100] ^= 1;
        assert!(
            verify(
                &kernel,
                &public[..public_len],
                b"hss message",
                &signature[..sig_len]
            )
            .is_err()
        );
        let _: Error = super::authentication_error();
    }

    #[test]
    fn public_key_length_and_level_count_are_strict() {
        let kernel = PortableLmsKernel::new();
        let hss = spec(1);
        let mut public = [0_u8; 60];
        assert!(public_key(&kernel, &hss, &[0; 16], &[0; 32], &mut public[..59]).is_err());
        assert!(public_key(&kernel, &hss, &[0; 16], &[0; 32], &mut public[..60]).is_ok());
        assert!(levels(&public[..60]).is_ok());
        let mut bad = public;
        bad[3] = 9;
        assert!(levels(&bad[..60]).is_err());
    }
}
