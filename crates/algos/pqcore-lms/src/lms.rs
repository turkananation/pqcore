//! LMS Merkle trees (RFC 8554 Section 5).
//!
//! Node `r` is `H(I || u32str(r) || u16str(D_LEAF) || OTS_PUB_HASH[r-2^h])` for
//! leaves and `H(I || u32str(r) || u16str(D_INTR) || T[2r] || T[2r+1])` for
//! interior nodes. The root is `T[1]`.

use pqcore_types::error::{Error, Result};

use crate::hash::MAX_N;
use crate::kernel::{LmsKernel, lms_public_key_root};
use crate::lmots::{self, D_INTR, D_LEAF};
use crate::params::LmsSpec;
use crate::util::{put, slice, slice_mut, u32_be};

const DETAIL_LENGTH: u32 = 0x0220;
const DETAIL_RANGE: u32 = 0x0221;
const DETAIL_AUTH: u32 = 0x0222;

/// Highest tree height with a materialized node cache (2 MiB at `n = 32`).
pub const MAX_CACHED_HEIGHT: u32 = 10;
/// Nodes in a cached tree of height [`MAX_CACHED_HEIGHT`].
pub const CACHED_NODES: usize = 2047;

/// Full-node cache for a small LMS tree.
///
/// Node `r` (1-based) lives at `(r-1)*n`. At height 10 this is 64 KiB for
/// `n = 32`; the cache is only built when `h <= MAX_CACHED_HEIGHT`.
#[derive(Clone)]
pub struct TreeCache {
    nodes: [u8; CACHED_NODES * MAX_N],
    height: u32,
    ready: bool,
}

impl TreeCache {
    /// Creates an empty cache.
    pub const fn new() -> Self {
        Self {
            nodes: [0; CACHED_NODES * MAX_N],
            height: 0,
            ready: false,
        }
    }

    /// Returns `true` when a tree is materialized.
    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    /// Discards the cache.
    pub fn clear(&mut self) {
        pqcore_secret::zeroize_volatile(&mut self.nodes);
        self.height = 0;
        self.ready = false;
    }

    /// Materializes the tree for `spec`, identifier `id`, and `seed`.
    ///
    /// # Errors
    ///
    /// Rejects heights above [`MAX_CACHED_HEIGHT`] and propagates hash
    /// failures.
    pub fn build<K: LmsKernel>(
        &mut self,
        kernel: &K,
        spec: LmsSpec,
        id: &[u8; 16],
        seed: &[u8],
    ) -> Result<()> {
        if spec.height > MAX_CACHED_HEIGHT {
            return Err(Error::unsupported(DETAIL_RANGE));
        }
        let n = spec.ots.n();
        let leaves = 1_usize
            .checked_shl(spec.height)
            .ok_or(Error::internal(DETAIL_RANGE))?;
        let total = leaves
            .checked_mul(2)
            .and_then(|value| value.checked_sub(1))
            .ok_or(Error::internal(DETAIL_RANGE))?;
        if total > CACHED_NODES {
            return Err(Error::internal(DETAIL_RANGE));
        }
        for q in 0..leaves {
            let node_num = leaves.checked_add(q).ok_or(Error::internal(DETAIL_RANGE))?;
            let q_u32 = u32::try_from(q).map_err(|_| Error::internal(DETAIL_RANGE))?;
            let offset = node_num
                .checked_sub(1)
                .and_then(|value| value.checked_mul(n))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let target =
                slice_mut(&mut self.nodes, offset, n).ok_or(Error::internal(DETAIL_RANGE))?;
            leaf(kernel, spec, id, q_u32, seed, target)?;
        }
        let mut r = leaves.checked_sub(1).ok_or(Error::internal(DETAIL_RANGE))?;
        while r >= 1 {
            let left_index = r.checked_mul(2).ok_or(Error::internal(DETAIL_RANGE))?;
            let mut pair = [0_u8; MAX_N * 2];
            let left_offset = left_index
                .checked_sub(1)
                .and_then(|value| value.checked_mul(n))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            {
                let left =
                    slice(&self.nodes, left_offset, n).ok_or(Error::internal(DETAIL_RANGE))?;
                put(&mut pair, 0, left);
            }
            {
                let right = slice(&self.nodes, left_offset.saturating_add(n), n)
                    .ok_or(Error::internal(DETAIL_RANGE))?;
                put(&mut pair, n, right);
            }
            let r_u32 = u32::try_from(r).map_err(|_| Error::internal(DETAIL_RANGE))?;
            let target_offset = r
                .checked_sub(1)
                .and_then(|value| value.checked_mul(n))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let target = slice_mut(&mut self.nodes, target_offset, n)
                .ok_or(Error::internal(DETAIL_RANGE))?;
            interior(kernel, spec, id, r_u32, &pair, target)?;
            pqcore_secret::zeroize_volatile(&mut pair);
            r = r.checked_sub(1).ok_or(Error::internal(DETAIL_RANGE))?;
        }
        self.height = spec.height;
        self.ready = true;
        Ok(())
    }

    /// Returns the root when the cache is ready.
    ///
    /// # Errors
    ///
    /// Returns an invalid-state error when the cache is empty.
    pub fn root(&self, spec: LmsSpec) -> Result<&[u8]> {
        if !self.ready {
            return Err(Error::invalid_state(DETAIL_RANGE));
        }
        let n = spec.ots.n();
        slice(&self.nodes, 0, n).ok_or(Error::internal(DETAIL_RANGE))
    }

    /// Copies the authentication path for `q` into `out` (`h * n` bytes).
    ///
    /// # Errors
    ///
    /// Rejects an empty cache, `q >= 2^h`, or a wrong output length.
    pub fn auth_path(&self, spec: LmsSpec, q: u32, out: &mut [u8]) -> Result<()> {
        if !self.ready {
            return Err(Error::invalid_state(DETAIL_RANGE));
        }
        let n = spec.ots.n();
        let h = spec.height;
        if u64::from(q) >= 1_u64.checked_shl(h).unwrap_or(0)
            || out.len() != usize::try_from(h).unwrap_or(0).saturating_mul(n)
        {
            return Err(Error::invalid_length(DETAIL_AUTH));
        }
        let leaves = 1_usize
            .checked_shl(h)
            .ok_or(Error::internal(DETAIL_RANGE))?;
        for level in 0..h {
            let shift = level;
            let sibling = usize::try_from(q)
                .unwrap_or(0)
                .checked_shr(shift)
                .unwrap_or(0)
                ^ 1;
            let node_num = leaves
                .checked_shr(shift)
                .and_then(|value| value.checked_add(sibling))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let offset = node_num
                .checked_sub(1)
                .and_then(|value| value.checked_mul(n))
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let source = slice(&self.nodes, offset, n).ok_or(Error::internal(DETAIL_RANGE))?;
            let target_offset = usize::try_from(level).unwrap_or(0).saturating_mul(n);
            put(out, target_offset, source);
        }
        Ok(())
    }
}

impl Default for TreeCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Computes the LMS leaf hash of the LM-OTS public key at `q`.
///
/// # Errors
///
/// Propagates kernel or LM-OTS failures.
#[allow(clippy::indexing_slicing)]
pub fn leaf<K: LmsKernel>(
    kernel: &K,
    spec: LmsSpec,
    id: &[u8; 16],
    q: u32,
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = spec.ots.n();
    if out.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut ots_hash = [0_u8; MAX_N];
    lmots::ots_public_key(
        kernel,
        spec.ots,
        id,
        q,
        seed,
        ots_hash
            .get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let node_num = 1_u32
        .checked_shl(spec.height)
        .and_then(|value| value.checked_add(q))
        .ok_or(Error::internal(DETAIL_RANGE))?;
    kernel.hash(
        spec.ots,
        &[
            id,
            &node_num.to_be_bytes(),
            &D_LEAF.to_be_bytes(),
            &ots_hash[..n],
        ],
        out,
    )?;
    pqcore_secret::zeroize_volatile(&mut ots_hash);
    Ok(())
}

/// Computes an interior LMS node.
///
/// # Errors
///
/// Propagates kernel failures.
pub fn interior<K: LmsKernel>(
    kernel: &K,
    spec: LmsSpec,
    id: &[u8; 16],
    node_num: u32,
    children: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = spec.ots.n();
    let left = slice(children, 0, n).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let right = slice(children, n, n).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    kernel.hash(
        spec.ots,
        &[
            id,
            &node_num.to_be_bytes(),
            &D_INTR.to_be_bytes(),
            left,
            right,
        ],
        out,
    )
}

/// Computes the root of the subtree of `height` starting at leaf `start`.
///
/// # Errors
///
/// Rejects a misaligned start or an out-of-range height and propagates hash
/// failures.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
pub fn subtree_root<K: LmsKernel>(
    kernel: &K,
    spec: LmsSpec,
    id: &[u8; 16],
    seed: &[u8],
    start: u32,
    height: u32,
    out: &mut [u8],
) -> Result<()> {
    let n = spec.ots.n();
    if out.len() != n || height > spec.height {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let leaves = 1_u64
        .checked_shl(height)
        .ok_or(Error::internal(DETAIL_RANGE))?;
    if u64::from(start) % leaves != 0 {
        return Err(Error::invalid_argument(DETAIL_RANGE));
    }
    let count = usize::try_from(leaves).map_err(|_| Error::internal(DETAIL_RANGE))?;
    let mut stack = [[0_u8; MAX_N]; 26];
    let mut stack_nodes = [0_u32; 26];
    let mut stack_heights = [0_u8; 26];
    let mut sp = 0_usize;
    for i in 0..count {
        let q = u32::try_from(u64::from(start).saturating_add(u64::try_from(i).unwrap_or(0)))
            .map_err(|_| Error::internal(DETAIL_RANGE))?;
        let leaf_num = 1_u32
            .checked_shl(spec.height)
            .and_then(|value| value.checked_add(q))
            .ok_or(Error::internal(DETAIL_RANGE))?;
        let mut node = [0_u8; MAX_N];
        leaf(
            kernel,
            spec,
            id,
            q,
            seed,
            node.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        let mut node_num = leaf_num;
        let mut node_height = 0_u8;
        while sp > 0 && stack_heights.get(sp.wrapping_sub(1)).copied() == Some(node_height) {
            let left_index = sp.checked_sub(1).ok_or(Error::internal(DETAIL_RANGE))?;
            let left = stack
                .get(left_index)
                .copied()
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let left_num = stack_nodes
                .get(left_index)
                .copied()
                .ok_or(Error::internal(DETAIL_RANGE))?;
            node_num = left_num
                .checked_shr(1)
                .ok_or(Error::internal(DETAIL_RANGE))?;
            let mut pair = [0_u8; MAX_N * 2];
            put(&mut pair, 0, &left[..n]);
            put(&mut pair, n, &node[..n]);
            interior(
                kernel,
                spec,
                id,
                node_num,
                &pair,
                node.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
            )?;
            pqcore_secret::zeroize_volatile(&mut pair);
            pqcore_secret::zeroize_volatile(
                stack
                    .get_mut(left_index)
                    .ok_or(Error::internal(DETAIL_RANGE))?,
            );
            sp = left_index;
            node_height = node_height
                .checked_add(1)
                .ok_or(Error::internal(DETAIL_RANGE))?;
        }
        let slot = stack.get_mut(sp).ok_or(Error::internal(DETAIL_RANGE))?;
        slot.copy_from_slice(&node);
        if let Some(slot) = stack_nodes.get_mut(sp) {
            *slot = node_num;
        }
        if let Some(slot) = stack_heights.get_mut(sp) {
            *slot = node_height;
        }
        sp = sp.checked_add(1).ok_or(Error::internal(DETAIL_RANGE))?;
        pqcore_secret::zeroize_volatile(&mut node);
    }
    let top = sp.checked_sub(1).ok_or(Error::internal(DETAIL_RANGE))?;
    let root = stack.get(top).ok_or(Error::internal(DETAIL_RANGE))?;
    out.copy_from_slice(root.get(..n).ok_or(Error::internal(DETAIL_LENGTH))?);
    for row in stack.iter_mut() {
        pqcore_secret::zeroize_volatile(row);
    }
    Ok(())
}

/// Computes the LMS root `T[1]`.
///
/// # Errors
///
/// Propagates hash failures.
pub fn root<K: LmsKernel>(
    kernel: &K,
    spec: LmsSpec,
    id: &[u8; 16],
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    subtree_root(kernel, spec, id, seed, 0, spec.height, out)
}

/// Encodes an LMS public key `u32(lms) || u32(ots) || I || T[1]`.
///
/// # Errors
///
/// Rejects a wrong output length.
pub fn encode_public_key<K: LmsKernel>(
    kernel: &K,
    spec: LmsSpec,
    id: &[u8; 16],
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let n = spec.ots.n();
    if out.len() != 24_usize.saturating_add(n) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    put(out, 0, &spec.lms_typecode.to_be_bytes());
    put(out, 4, &spec.ots_typecode.to_be_bytes());
    put(out, 8, id);
    let root_slot = slice_mut(out, 24, n).ok_or(Error::internal(DETAIL_LENGTH))?;
    root(kernel, spec, id, seed, root_slot)
}

/// Encodes an LMS signature for leaf `q`.
///
/// # Errors
///
/// Rejects `q >= 2^h` or wrong buffer lengths and propagates hash failures.
#[allow(clippy::too_many_arguments)]
pub fn sign<K: LmsKernel>(
    kernel: &K,
    spec: LmsSpec,
    id: &[u8; 16],
    seed: &[u8],
    q: u32,
    randomizer: &[u8],
    message: &[u8],
    out: &mut [u8],
) -> Result<()> {
    sign_with_auth(kernel, spec, id, seed, q, randomizer, message, None, out)
}

/// Signs with an optional precomputed authentication path.
///
/// `auth` must be exactly `h * n` bytes when present. It is the traversal
/// cache's authentication path for leaf `q`, so the signer does not recompute
/// the tree.
///
/// # Errors
///
/// Rejects `q >= 2^h`, wrong buffer lengths, or a malformed auth path.
#[allow(clippy::too_many_arguments)]
pub fn sign_with_auth<K: LmsKernel>(
    kernel: &K,
    spec: LmsSpec,
    id: &[u8; 16],
    seed: &[u8],
    q: u32,
    randomizer: &[u8],
    message: &[u8],
    auth: Option<&[u8]>,
    out: &mut [u8],
) -> Result<()> {
    let n = spec.ots.n();
    if u64::from(q) >= 1_u64.checked_shl(spec.height).unwrap_or(0)
        || out.len() != tree_params(spec).signature_bytes()
    {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    put(out, 0, &q.to_be_bytes());
    let ots_len = spec.ots.signature_bytes();
    let ots_slot = slice_mut(out, 4, ots_len).ok_or(Error::internal(DETAIL_LENGTH))?;
    lmots::sign(
        kernel,
        spec.ots,
        spec.ots_typecode,
        id,
        q,
        seed,
        randomizer,
        message,
        ots_slot,
    )?;
    let type_offset = 4_usize.saturating_add(ots_len);
    put(out, type_offset, &spec.lms_typecode.to_be_bytes());
    let path_offset = type_offset.saturating_add(4);
    let path = slice_mut(
        out,
        path_offset,
        usize::try_from(spec.height).unwrap_or(0).saturating_mul(n),
    )
    .ok_or(Error::internal(DETAIL_LENGTH))?;
    match auth {
        Some(auth) if auth.len() == path.len() => {
            path.copy_from_slice(auth);
            Ok(())
        }
        Some(_) => Err(Error::invalid_length(DETAIL_AUTH)),
        None => build_auth_path(kernel, spec, id, seed, q, path),
    }
}

fn build_auth_path<K: LmsKernel>(
    kernel: &K,
    spec: LmsSpec,
    id: &[u8; 16],
    seed: &[u8],
    q: u32,
    out: &mut [u8],
) -> Result<()> {
    let n = spec.ots.n();
    for level in 0..spec.height {
        let sibling = (q.checked_shr(level).unwrap_or(0)) ^ 1;
        let start = sibling
            .checked_shl(level)
            .ok_or(Error::internal(DETAIL_RANGE))?;
        let offset = usize::try_from(level).unwrap_or(0).saturating_mul(n);
        let target = slice_mut(out, offset, n).ok_or(Error::internal(DETAIL_LENGTH))?;
        subtree_root(kernel, spec, id, seed, start, level, target)?;
    }
    Ok(())
}

/// Verifies an encoded LMS signature over `message`.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] for an invalid signature and
/// rejects malformed encodings.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::ErrorCode::AuthenticationFailed
#[allow(clippy::indexing_slicing, clippy::too_many_lines)]
pub fn verify<K: LmsKernel>(
    kernel: &K,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let lms_typecode = u32_be(public_key, 0);
    let ots_typecode = u32_be(public_key, 4);
    let spec = spec_from_typecodes(lms_typecode, ots_typecode)?;
    let n = spec.ots.n();
    if public_key.len() != 24_usize.saturating_add(n) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let id_slice = slice(public_key, 8, 16).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let id: [u8; 16] = id_slice
        .try_into()
        .map_err(|_| Error::invalid_length(DETAIL_LENGTH))?;
    let expected_root = lms_public_key_root(public_key, n)?;
    if signature.len() != tree_params(spec).signature_bytes() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let q = u32_be(signature, 0);
    if u64::from(q) >= 1_u64.checked_shl(spec.height).unwrap_or(0) {
        return Err(Error::out_of_range(DETAIL_RANGE));
    }
    let ots_len = spec.ots.signature_bytes();
    let ots_sig = slice(signature, 4, ots_len).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let type_offset = 4_usize.saturating_add(ots_len);
    if u32_be(signature, type_offset) != lms_typecode {
        return Err(Error::new(
            pqcore_types::ErrorCode::AuthenticationFailed,
            DETAIL_AUTH,
        ));
    }
    let mut node = [0_u8; MAX_N];
    lmots::pk_from_signature(
        kernel,
        spec.ots,
        ots_typecode,
        &id,
        q,
        message,
        ots_sig,
        node.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let leaves = 1_u32
        .checked_shl(spec.height)
        .ok_or(Error::internal(DETAIL_RANGE))?;
    let mut node_num = leaves.checked_add(q).ok_or(Error::internal(DETAIL_RANGE))?;
    let mut pair = [0_u8; MAX_N * 2];
    put(&mut pair, 0, &node[..n]);
    let mut hashed = [0_u8; MAX_N];
    kernel.hash(
        spec.ots,
        &[
            &id,
            &node_num.to_be_bytes(),
            &D_LEAF.to_be_bytes(),
            &pair[..n],
        ],
        hashed.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    node.get_mut(..n)
        .ok_or(Error::internal(DETAIL_LENGTH))?
        .copy_from_slice(&hashed[..n]);
    let path_offset = type_offset.saturating_add(4);
    for level in 0..spec.height {
        let path_node = slice(
            signature,
            path_offset.saturating_add(usize::try_from(level).unwrap_or(0).saturating_mul(n)),
            n,
        )
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        let parent = node_num
            .checked_shr(1)
            .ok_or(Error::internal(DETAIL_RANGE))?;
        let mut children = [0_u8; MAX_N * 2];
        if (node_num & 1) == 0 {
            put(&mut children, 0, &node[..n]);
            put(&mut children, n, path_node);
        } else {
            put(&mut children, 0, path_node);
            put(&mut children, n, &node[..n]);
        }
        interior(
            kernel,
            spec,
            &id,
            parent,
            &children,
            hashed.get_mut(..n).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        node.get_mut(..n)
            .ok_or(Error::internal(DETAIL_LENGTH))?
            .copy_from_slice(&hashed[..n]);
        node_num = parent;
        pqcore_secret::zeroize_volatile(&mut children);
    }
    pqcore_secret::zeroize_volatile(&mut hashed);
    pqcore_secret::zeroize_volatile(&mut pair);
    if pqcore_ct::eq_bytes(&node[..n], expected_root) {
        Ok(())
    } else {
        Err(Error::new(
            pqcore_types::ErrorCode::AuthenticationFailed,
            DETAIL_AUTH,
        ))
    }
}

/// Tree parameters for a runtime LMS spec.
pub fn tree_params(spec: LmsSpec) -> crate::params::LmsTreeParams {
    crate::params::LmsTreeParams::new(spec.ots, spec.height)
}

/// Resolves an LMS/LM-OTS typecode pair to a runtime specification.
///
/// # Errors
///
/// Rejects unknown typecodes and mismatched hash families.
pub fn spec_from_typecodes(lms_typecode: u32, ots_typecode: u32) -> Result<LmsSpec> {
    let (hash, height) = match lms_typecode {
        0x05 => (crate::params::LmsHash::Sha256, 5),
        0x06 => (crate::params::LmsHash::Sha256, 10),
        0x07 => (crate::params::LmsHash::Sha256, 15),
        0x08 => (crate::params::LmsHash::Sha256, 20),
        0x09 => (crate::params::LmsHash::Sha256, 25),
        0x0A => (crate::params::LmsHash::Sha256_192, 5),
        0x0B => (crate::params::LmsHash::Sha256_192, 10),
        0x0C => (crate::params::LmsHash::Sha256_192, 15),
        0x0D => (crate::params::LmsHash::Sha256_192, 20),
        0x0E => (crate::params::LmsHash::Sha256_192, 25),
        0x0F => (crate::params::LmsHash::Shake256, 5),
        0x10 => (crate::params::LmsHash::Shake256, 10),
        0x11 => (crate::params::LmsHash::Shake256, 15),
        0x12 => (crate::params::LmsHash::Shake256, 20),
        0x13 => (crate::params::LmsHash::Shake256, 25),
        0x14 => (crate::params::LmsHash::Shake256_192, 5),
        0x15 => (crate::params::LmsHash::Shake256_192, 10),
        0x16 => (crate::params::LmsHash::Shake256_192, 15),
        0x17 => (crate::params::LmsHash::Shake256_192, 20),
        0x18 => (crate::params::LmsHash::Shake256_192, 25),
        _ => return Err(Error::unsupported(DETAIL_RANGE)),
    };
    let (ots_hash, w) = match ots_typecode {
        0x01 => (crate::params::LmsHash::Sha256, 1),
        0x02 => (crate::params::LmsHash::Sha256, 2),
        0x03 => (crate::params::LmsHash::Sha256, 4),
        0x04 => (crate::params::LmsHash::Sha256, 8),
        0x05 => (crate::params::LmsHash::Sha256_192, 1),
        0x06 => (crate::params::LmsHash::Sha256_192, 2),
        0x07 => (crate::params::LmsHash::Sha256_192, 4),
        0x08 => (crate::params::LmsHash::Sha256_192, 8),
        0x09 => (crate::params::LmsHash::Shake256, 1),
        0x0A => (crate::params::LmsHash::Shake256, 2),
        0x0B => (crate::params::LmsHash::Shake256, 4),
        0x0C => (crate::params::LmsHash::Shake256, 8),
        0x0D => (crate::params::LmsHash::Shake256_192, 1),
        0x0E => (crate::params::LmsHash::Shake256_192, 2),
        0x0F => (crate::params::LmsHash::Shake256_192, 4),
        0x10 => (crate::params::LmsHash::Shake256_192, 8),
        _ => return Err(Error::unsupported(DETAIL_RANGE)),
    };
    if hash != ots_hash {
        return Err(Error::invalid_argument(DETAIL_RANGE));
    }
    Ok(LmsSpec {
        ots: crate::params::LmOtsParams::new(ots_hash, w),
        ots_typecode,
        lms_typecode,
        height,
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{TreeCache, encode_public_key, sign, spec_from_typecodes, subtree_root, verify};
    use crate::kernel::PortableLmsKernel;

    fn spec() -> crate::params::LmsSpec {
        match spec_from_typecodes(0x05, 0x04) {
            Ok(value) => value,
            Err(_) => crate::params::LmsSpec {
                ots: crate::params::LmOtsParams::new(crate::params::LmsHash::Sha256, 8),
                ots_typecode: 4,
                lms_typecode: 5,
                height: 5,
            },
        }
    }

    #[test]
    fn subtree_roots_and_cache_agree() {
        let kernel = PortableLmsKernel::new();
        let spec = spec();
        let id = [4_u8; 16];
        let seed = [6_u8; 32];
        let mut cached = TreeCache::new();
        assert!(cached.build(&kernel, spec, &id, &seed).is_ok());
        let mut root = [0_u8; 32];
        assert!(cached.root(spec).is_ok());
        if let Ok(value) = cached.root(spec) {
            root.copy_from_slice(value);
        }
        let mut computed = [0_u8; 32];
        assert!(subtree_root(&kernel, spec, &id, &seed, 0, 5, &mut computed).is_ok());
        assert_eq!(root, computed);
    }

    #[test]
    fn lms_sign_verify_roundtrip_and_rejection() {
        let kernel = PortableLmsKernel::new();
        let spec = spec();
        let id = [1_u8; 16];
        let seed = [2_u8; 32];
        let mut public_key = [0_u8; 56];
        assert!(encode_public_key(&kernel, spec, &id, &seed, &mut public_key).is_ok());
        let mut signature = [0_u8; 1292];
        assert!(
            sign(
                &kernel,
                spec,
                &id,
                &seed,
                3,
                &[9_u8; 32],
                b"hello",
                &mut signature,
            )
            .is_ok()
        );
        assert!(verify(&kernel, &public_key, b"hello", &signature).is_ok());
        assert!(verify(&kernel, &public_key, b"hellp", &signature).is_err());
        signature[200] ^= 1;
        assert!(verify(&kernel, &public_key, b"hello", &signature).is_err());
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn auth_path_matches_naive_subtrees() {
        let kernel = PortableLmsKernel::new();
        let spec = spec();
        let id = [8_u8; 16];
        let seed = [9_u8; 32];
        let mut cache = TreeCache::new();
        assert!(cache.build(&kernel, spec, &id, &seed).is_ok());
        let mut path = [0_u8; 5 * 32];
        assert!(cache.auth_path(spec, 13, &mut path).is_ok());
        for level in 0..5_u32 {
            let sibling = (13_u32.checked_shr(level).unwrap_or(0)) ^ 1;
            let start = sibling.checked_shl(level).unwrap_or(0);
            let mut expected = [0_u8; 32];
            assert!(subtree_root(&kernel, spec, &id, &seed, start, level, &mut expected).is_ok());
            let offset = usize::try_from(level).unwrap_or(0) * 32;
            assert_eq!(&path[offset..offset + 32], &expected);
        }
    }
}
