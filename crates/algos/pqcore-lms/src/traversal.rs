//! Authentication-path traversal cache for one LMS tree.
//!
//! This is the equivalent-efficient-traversal option for LMS: for `h <= 10`
//! the full tree is materialized (64 KiB at `n = 32`) and the authentication
//! path for any leaf is a set of `h` copies. The authentication path for the
//! next unused leaf is persisted in the HMAC-tagged journal record, so a
//! restart resumes without recomputing the tree. Heights above 10 fall back to
//! deterministic subtree recomputation and are documented as impractical.

use pqcore_secret::SecretBytes;
use pqcore_types::error::{Error, Result};

use crate::kernel::PortableLmsKernel;
use crate::lms::{self, MAX_CACHED_HEIGHT, TreeCache};
use crate::params::LmsSpec;

/// Maximum persisted authentication-path length (`h = 25`, `n = 32`).
pub const AUTH_BYTES: usize = 800;

const DETAIL_STATE: u32 = 0x0270;

/// Cached traversal for one LMS tree.
pub struct LmsTraversal {
    spec: LmsSpec,
    id: [u8; 16],
    seed: SecretBytes<32>,
    cache: TreeCache,
    tree: u64,
    leaf: u32,
    cached: bool,
}

impl LmsTraversal {
    /// Creates a traversal for `spec`.
    pub fn new(spec: LmsSpec, id: &[u8; 16], seed: &[u8]) -> Self {
        Self {
            spec,
            id: *id,
            seed: SecretBytes::from_array(seed.try_into().unwrap_or([0; 32])),
            cache: TreeCache::new(),
            tree: 0,
            leaf: 0,
            cached: false,
        }
    }

    /// Rebinds the traversal to a tree identifier and seed.
    ///
    /// The materialized cache is discarded when either value changes, so a
    /// changed bottom tree is always derived from the new key material.
    ///
    /// # Errors
    ///
    /// Rejects a seed that is not exactly 32 bytes.
    pub fn rekey(&mut self, id: &[u8; 16], seed: &[u8]) -> Result<()> {
        let mut array = [0_u8; 32];
        if seed.len() != array.len() {
            return Err(Error::invalid_length(DETAIL_STATE));
        }
        array.copy_from_slice(seed);
        let same = self.id == *id && pqcore_ct::eq_bytes(self.seed.as_secret_slice(), &array);
        if !same {
            self.id = *id;
            self.seed = SecretBytes::from_array(array);
            self.cache.clear();
            self.cached = false;
        }
        Ok(())
    }

    /// Points the traversal at `(tree, leaf)`.
    ///
    /// The tree cache is rebuilt when the tree changes; it is only
    /// materialized for `h <= 10`.
    ///
    /// # Errors
    ///
    /// Rejects an out-of-range leaf and propagates hash failures.
    pub fn configure(&mut self, tree: u64, leaf: u32) -> Result<()> {
        if u64::from(leaf) >= 1_u64.checked_shl(spec_height(self.spec)).unwrap_or(0) {
            return Err(Error::out_of_range(DETAIL_STATE));
        }
        if self.tree != tree || !self.cached {
            self.tree = tree;
            self.cached = false;
            if spec_height(self.spec) <= MAX_CACHED_HEIGHT {
                let kernel = PortableLmsKernel::new();
                self.cache.build(
                    &kernel,
                    self.spec,
                    &self.id,
                    self.seed
                        .as_secret_slice()
                        .get(..self.spec.ots.n())
                        .unwrap_or(&[]),
                )?;
                self.cached = true;
            }
        }
        self.leaf = leaf;
        Ok(())
    }

    /// Returns the tree number.
    pub const fn tree(&self) -> u64 {
        self.tree
    }

    /// Returns the next unused leaf.
    pub const fn leaf(&self) -> u32 {
        self.leaf
    }

    /// Advances to the next leaf.
    ///
    /// # Errors
    ///
    /// Rejects advancing past the tree.
    pub fn advance(&mut self) -> Result<()> {
        self.leaf = self
            .leaf
            .checked_add(1)
            .ok_or(Error::overflow(DETAIL_STATE))?;
        Ok(())
    }

    /// Writes the authentication path for `leaf` (`h * n` bytes).
    ///
    /// # Errors
    ///
    /// Rejects wrong lengths and propagates hash failures.
    pub fn auth_path(&self, leaf: u32, out: &mut [u8]) -> Result<()> {
        let n = self.spec.ots.n();
        let expected = usize::try_from(spec_height(self.spec))
            .unwrap_or(0)
            .saturating_mul(n);
        if out.len() != expected {
            return Err(Error::invalid_length(DETAIL_STATE));
        }
        if self.cached {
            return self.cache.auth_path(self.spec, leaf, out);
        }
        let kernel = PortableLmsKernel::new();
        let seed = self.seed.as_secret_slice();
        for level in 0..spec_height(self.spec) {
            let sibling = leaf.checked_shr(level).unwrap_or(0) ^ 1;
            let start = sibling
                .checked_shl(level)
                .ok_or(Error::internal(DETAIL_STATE))?;
            let offset = usize::try_from(level).unwrap_or(0).saturating_mul(n);
            let target = out
                .get_mut(offset..offset.saturating_add(n))
                .ok_or(Error::internal(DETAIL_STATE))?;
            lms::subtree_root(
                &kernel,
                self.spec,
                &self.id,
                seed.get(..n).unwrap_or(&[]),
                start,
                level,
                target,
            )?;
        }
        Ok(())
    }

    /// Returns `true` when a full tree is cached.
    pub const fn is_cached(&self) -> bool {
        self.cached
    }
}

fn spec_height(spec: LmsSpec) -> u32 {
    spec.height
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::LmsTraversal;
    use crate::params::{LmOtsParams, LmsHash, LmsSpec};

    fn spec() -> LmsSpec {
        LmsSpec {
            ots: LmOtsParams::new(LmsHash::Sha256, 8),
            ots_typecode: 0x04,
            lms_typecode: 0x05,
            height: 3,
        }
    }

    #[test]
    fn authentication_path_is_deterministic() {
        let mut first = LmsTraversal::new(spec(), &[1_u8; 16], &[2_u8; 32]);
        let mut second = LmsTraversal::new(spec(), &[1_u8; 16], &[2_u8; 32]);
        assert!(first.configure(0, 0).is_ok());
        assert!(second.configure(0, 0).is_ok());
        let mut left = [0_u8; super::AUTH_BYTES];
        let mut right = [0_u8; super::AUTH_BYTES];
        let length = 3 * 32;
        assert!(
            first
                .auth_path(0, left.get_mut(..length).unwrap_or(&mut []))
                .is_ok()
        );
        assert!(
            second
                .auth_path(0, right.get_mut(..length).unwrap_or(&mut []))
                .is_ok()
        );
        assert_eq!(left, right);
    }
}
