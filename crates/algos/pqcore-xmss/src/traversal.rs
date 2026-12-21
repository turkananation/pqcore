//! Authentication-path traversal cache for one XMSS tree.
//!
//! For `h' <= 10` the full tree is materialized (64 KiB at `n = 32`) and the
//! authentication path is a set of `h'` copies. The path for the next unused
//! leaf is persisted in the HMAC-tagged journal record, so a restart resumes
//! without recomputing the tree. Taller trees fall back to deterministic
//! subtree recomputation.

use pqcore_secret::SecretBytes;
use pqcore_types::error::{Error, Result};

use crate::address::{Address, AddressType};
use crate::kernel::PortableXmssKernel;
use crate::params::XmssSpec;
use crate::tree::{MAX_CACHED_HEIGHT, TreeCache, auth_path};

/// Maximum persisted authentication-path length (`h' = 20`, `n = 32`).
pub const AUTH_BYTES: usize = 20 * 32;

const DETAIL_STATE: u32 = 0x0390;

/// Cached traversal for one XMSS tree.
pub struct XmssTraversal {
    spec: XmssSpec,
    seed: SecretBytes<32>,
    cache: TreeCache,
    tree: u64,
    leaf: u32,
    cached: bool,
}

impl XmssTraversal {
    /// Creates a traversal for `spec`.
    pub fn new(spec: XmssSpec, seed: &[u8]) -> Self {
        Self {
            spec,
            seed: SecretBytes::from_array(seed.try_into().unwrap_or([0; 32])),
            cache: TreeCache::new(),
            tree: 0,
            leaf: 0,
            cached: false,
        }
    }

    /// Points the traversal at `(tree, leaf)`.
    ///
    /// # Errors
    ///
    /// Rejects an out-of-range leaf and propagates hash failures.
    pub fn configure(&mut self, tree: u64, leaf: u32, s_xmss: &[u8]) -> Result<()> {
        let height = u32::try_from(self.spec.tree_height()).unwrap_or(0);
        if u64::from(leaf) >= 1_u64.checked_shl(height).unwrap_or(0) {
            return Err(Error::out_of_range(DETAIL_STATE));
        }
        if self.tree != tree || !self.cached {
            self.tree = tree;
            self.cached = false;
            if height <= MAX_CACHED_HEIGHT {
                let n = self.spec.hash.n();
                let mut address = Address::new();
                address.set_type(AddressType::Ots);
                self.cache.build(
                    &PortableXmssKernel::new(),
                    self.spec.wots(),
                    s_xmss,
                    self.seed.as_secret_slice().get(..n).unwrap_or(&[]),
                    address,
                    height,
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

    /// Writes the authentication path for `leaf`.
    ///
    /// # Errors
    ///
    /// Rejects wrong lengths and propagates hash failures.
    pub fn auth_path(&self, leaf: u32, s_xmss: &[u8], out: &mut [u8]) -> Result<()> {
        let n = self.spec.hash.n();
        let height = usize::try_from(self.spec.tree_height()).unwrap_or(0);
        if out.len() != height.saturating_mul(n) {
            return Err(Error::invalid_length(DETAIL_STATE));
        }
        if self.cached {
            return self.cache.auth_path(n, leaf, out);
        }
        let mut address = Address::new();
        address.set_type(AddressType::Ots);
        auth_path(
            &PortableXmssKernel::new(),
            self.spec.wots(),
            s_xmss,
            self.seed.as_secret_slice().get(..n).unwrap_or(&[]),
            address,
            leaf,
            u32::try_from(height).unwrap_or(0),
            out,
        )
    }

    /// Returns `true` when a full tree is cached.
    pub const fn is_cached(&self) -> bool {
        self.cached
    }
}
