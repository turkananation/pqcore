//! Durable state and reserve-before-sign for XMSS/XMSS^MT.
//!
//! The index is the only irrecoverable state; tree contents and
//! authentication paths are recomputable from the key seeds. [`Journal`]
//! writes and syncs the successor index through [`StateStore::advance`]
//! before handing out a [`ReservedIndex`], which has no public constructor
//! and is neither `Clone` nor `Copy`.

use pqcore_ct::eq_bytes;
use pqcore_hash::hmac_sha256;
use pqcore_secret::{SecretBytes, zeroize_volatile};
use pqcore_types::error::{Error, Result};
use pqcore_types::traits::{Rbg, StateStore};

use crate::kernel::PortableXmssKernel;
use crate::params::XmssSpec;
use crate::traversal::XmssTraversal;
use crate::util::{put, u64_be};
use crate::xmss::{self, SecretKey};
use crate::xmssmt;

/// Journal magic.
pub const MAGIC: [u8; 8] = *b"PQC-XMS1";
/// Journal format version.
pub const VERSION: u16 = 1;
/// Encoded record length.
pub const RECORD_BYTES: usize =
    8 + 2 + 4 + 32 + 8 + 8 + 1 + 4 + 8 + crate::traversal::AUTH_BYTES + 32;
/// Parameter identifier for XMSS records.
pub const PARAMS_XMSS: u32 = 2;

const TAG_OFFSET: usize = RECORD_BYTES - 32;
const DETAIL_STATE: u32 = 0x0370;
const DETAIL_EXHAUSTED: u32 = 0x0371;
const DETAIL_STORE: u32 = 0x0372;
const DETAIL_TAG: u32 = 0x0373;

/// Monotonic leaf-index counter that never wraps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexCounter {
    index: u64,
    capacity: u64,
    exhausted: bool,
}

impl IndexCounter {
    /// Creates a counter for a tree of `height` bits.
    ///
    /// # Errors
    ///
    /// Rejects heights above 60.
    pub fn new(height: u32) -> Result<Self> {
        if height == 0 || height > 60 {
            return Err(Error::invalid_argument(DETAIL_STATE));
        }
        let capacity = 1_u64
            .checked_shl(height)
            .ok_or(Error::invalid_argument(DETAIL_STATE))?;
        Ok(Self {
            index: 0,
            capacity,
            exhausted: false,
        })
    }

    /// Rebuilds a counter from durable values.
    ///
    /// # Errors
    ///
    /// Rejects an index at or beyond capacity unless exhausted.
    pub fn from_index(height: u32, index: u64, exhausted: bool) -> Result<Self> {
        let counter = Self::new(height)?;
        if !exhausted && index >= counter.capacity {
            return Err(Error::out_of_range(DETAIL_STATE));
        }
        Ok(Self {
            index,
            capacity: counter.capacity,
            exhausted,
        })
    }

    /// Current next-unused index.
    pub const fn index(&self) -> u64 {
        self.index
    }

    /// Returns whether the space is exhausted.
    pub const fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Returns the successor state.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidState`] once exhausted.
    ///
    /// [`ErrorCode::InvalidState`]: pqcore_types::ErrorCode::InvalidState
    pub fn next(&self) -> Result<Self> {
        if self.exhausted {
            return Err(Error::invalid_state(DETAIL_EXHAUSTED));
        }
        let incremented = self
            .index
            .checked_add(1)
            .ok_or(Error::overflow(DETAIL_STATE))?;
        if incremented < self.capacity {
            Ok(Self {
                index: incremented,
                capacity: self.capacity,
                exhausted: false,
            })
        } else {
            Ok(Self {
                index: self.index,
                capacity: self.capacity,
                exhausted: true,
            })
        }
    }
}

/// HMAC-tagged journal record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateRecord {
    /// Parameter identifier.
    pub params: u32,
    /// Key identity.
    pub key_id: [u8; 32],
    /// Monotonic generation.
    pub generation: u64,
    /// Next-unused index.
    pub index: u64,
    /// Exhaustion marker.
    pub exhausted: bool,
    /// Leaf the persisted authentication path belongs to.
    pub auth_leaf: u32,
    /// Tree the persisted authentication path belongs to.
    pub auth_tree: u64,
    /// Persisted authentication path.
    pub auth: [u8; crate::traversal::AUTH_BYTES],
}

impl StateRecord {
    /// Encodes the record with an HMAC-SHA-256 tag.
    ///
    /// # Errors
    ///
    /// Propagates HMAC failures.
    pub fn encode(&self, device_key: &[u8], out: &mut [u8; RECORD_BYTES]) -> Result<()> {
        put(out, 0, &MAGIC);
        put(out, 8, &VERSION.to_be_bytes());
        put(out, 10, &self.params.to_be_bytes());
        put(out, 14, &self.key_id);
        put(out, 46, &self.generation.to_be_bytes());
        put(out, 54, &self.index.to_be_bytes());
        put(out, 62, &[u8::from(self.exhausted)]);
        put(out, 63, &self.auth_leaf.to_be_bytes());
        put(out, 67, &self.auth_tree.to_be_bytes());
        put(out, 75, &self.auth);
        let header = out.get(..TAG_OFFSET).ok_or(Error::internal(DETAIL_STATE))?;
        let tag = hmac_sha256(device_key, header)?;
        put(out, TAG_OFFSET, &tag);
        Ok(())
    }

    /// Decodes and authenticates a record.
    ///
    /// # Errors
    ///
    /// Rejects wrong length, magic, version, and tag.
    pub fn decode(bytes: &[u8], device_key: &[u8]) -> Result<Self> {
        if bytes.len() != RECORD_BYTES {
            return Err(Error::invalid_length(DETAIL_STATE));
        }
        if bytes.get(..8) != Some(&MAGIC[..]) {
            return Err(Error::invalid_argument(DETAIL_STATE));
        }
        let version = bytes
            .get(8..10)
            .and_then(|value| <[u8; 2]>::try_from(value).ok())
            .map(u16::from_be_bytes)
            .unwrap_or(0);
        if version != VERSION {
            return Err(Error::unsupported(DETAIL_STATE));
        }
        let header = bytes
            .get(..TAG_OFFSET)
            .ok_or(Error::internal(DETAIL_STATE))?;
        let tag = hmac_sha256(device_key, header)?;
        let stored = bytes
            .get(TAG_OFFSET..)
            .ok_or(Error::internal(DETAIL_STATE))?;
        if !eq_bytes(&tag, stored) {
            return Err(Error::new(
                pqcore_types::ErrorCode::IntegrityFailed,
                DETAIL_TAG,
            ));
        }
        let key_id: [u8; 32] = bytes
            .get(14..46)
            .and_then(|value| value.try_into().ok())
            .ok_or(Error::internal(DETAIL_STATE))?;
        let mut auth = [0_u8; crate::traversal::AUTH_BYTES];
        if let Some(source) = crate::util::slice(bytes, 75, crate::traversal::AUTH_BYTES) {
            if let Some(target) = auth.get_mut(..source.len()) {
                target.copy_from_slice(source);
            }
        }
        Ok(Self {
            params: crate::util::u32_be(bytes, 10),
            key_id,
            generation: u64_be(bytes, 46),
            index: u64_be(bytes, 54),
            exhausted: bytes.get(62).copied().unwrap_or(0) != 0,
            auth_leaf: crate::util::u32_be(bytes, 63),
            auth_tree: u64_be(bytes, 67),
            auth,
        })
    }
}

/// A durable index reservation. Not constructible or duplicable.
#[must_use]
pub struct ReservedIndex {
    index: u64,
    generation: u64,
    auth_leaf: u32,
    auth_tree: u64,
    auth: [u8; crate::traversal::AUTH_BYTES],
}

impl ReservedIndex {
    /// Reserved leaf index.
    pub const fn index(&self) -> u64 {
        self.index
    }

    /// Durable generation.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Leaf the reserved authentication path belongs to.
    pub const fn auth_leaf(&self) -> u32 {
        self.auth_leaf
    }

    /// Tree the reserved authentication path belongs to.
    pub const fn auth_tree(&self) -> u64 {
        self.auth_tree
    }

    /// Reserved authentication path.
    pub fn auth(&self) -> &[u8] {
        &self.auth
    }
}

impl core::fmt::Debug for ReservedIndex {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ReservedIndex")
            .field("index", &self.index)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Compare-and-swap journal over a [`StateStore`].
pub struct Journal<S: StateStore> {
    store: S,
    device_key: SecretBytes<32>,
    expected: [u8; RECORD_BYTES],
    durable: StateRecord,
    counter: IndexCounter,
}

impl<S: StateStore> Journal<S> {
    /// Opens an existing journal.
    ///
    /// # Errors
    ///
    /// Rejects missing, unauthenticated, or mismatched records.
    pub fn open(
        mut store: S,
        key_id: &[u8; 32],
        device_key: &[u8; 32],
        height: u32,
    ) -> Result<Self> {
        let mut bytes = [0_u8; RECORD_BYTES];
        if store.read(&mut bytes)? != RECORD_BYTES {
            return Err(Error::not_initialized(DETAIL_STORE));
        }
        let record = StateRecord::decode(&bytes, device_key)?;
        if record.params != PARAMS_XMSS || &record.key_id != key_id {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let counter = IndexCounter::from_index(height, record.index, record.exhausted)?;
        Ok(Self {
            store,
            device_key: SecretBytes::from_array(*device_key),
            expected: bytes,
            durable: record,
            counter,
        })
    }

    /// Provisions a fresh journal into an empty store.
    ///
    /// # Errors
    ///
    /// Rejects a non-empty store or a failed write.
    pub fn provision(
        mut store: S,
        key_id: &[u8; 32],
        device_key: &[u8; 32],
        height: u32,
        auth_leaf: u32,
        auth_tree: u64,
        auth: &[u8],
    ) -> Result<Self> {
        let counter = IndexCounter::new(height)?;
        let mut initial_auth = [0_u8; crate::traversal::AUTH_BYTES];
        let length = auth.len().min(crate::traversal::AUTH_BYTES);
        if let (Some(source), Some(target)) = (auth.get(..length), initial_auth.get_mut(..length)) {
            target.copy_from_slice(source);
        }
        let record = StateRecord {
            params: PARAMS_XMSS,
            key_id: *key_id,
            generation: 0,
            index: 0,
            exhausted: false,
            auth_leaf,
            auth_tree,
            auth: initial_auth,
        };
        let mut encoded = [0_u8; RECORD_BYTES];
        record.encode(device_key, &mut encoded)?;
        let mut probe = [0_u8; RECORD_BYTES];
        if store.read(&mut probe)? != 0 {
            return Err(Error::invalid_state(DETAIL_STORE));
        }
        store.advance(&[], &encoded)?;
        Ok(Self {
            store,
            device_key: SecretBytes::from_array(*device_key),
            expected: encoded,
            durable: record,
            counter,
        })
    }

    /// Current durable generation.
    pub const fn generation(&self) -> u64 {
        self.durable.generation
    }

    /// Current durable next-unused index.
    pub const fn index(&self) -> u64 {
        self.counter.index()
    }

    /// Durable authentication-path leaf.
    pub const fn auth_leaf(&self) -> u32 {
        self.durable.auth_leaf
    }

    /// Durable authentication-path tree.
    pub const fn auth_tree(&self) -> u64 {
        self.durable.auth_tree
    }

    /// Durable authentication path.
    pub fn auth(&self) -> &[u8] {
        &self.durable.auth
    }

    /// Returns the next index without advancing.
    ///
    /// # Errors
    ///
    /// Fails on overflow.
    pub fn next_index(&self) -> Result<u64> {
        self.counter.next().map(|next| next.index())
    }

    /// Returns the store.
    pub fn into_store(self) -> S {
        self.store
    }

    /// Durably advances the index and returns the reserved value.
    ///
    /// # Errors
    ///
    /// Fails closed on exhaustion or a failed durable write.
    pub fn reserve(
        &mut self,
        auth_leaf: u32,
        auth_tree: u64,
        auth: &[u8],
    ) -> Result<ReservedIndex> {
        let reserved = self.counter.index();
        let next = self.counter.next()?;
        let generation = self
            .durable
            .generation
            .checked_add(1)
            .ok_or(Error::overflow(DETAIL_STATE))?;
        let mut next_auth = [0_u8; crate::traversal::AUTH_BYTES];
        let source = auth
            .get(..crate::traversal::AUTH_BYTES)
            .ok_or(Error::invalid_length(DETAIL_STATE))?;
        next_auth.copy_from_slice(source);
        let record = StateRecord {
            params: self.durable.params,
            key_id: self.durable.key_id,
            generation,
            index: next.index(),
            exhausted: next.is_exhausted(),
            auth_leaf,
            auth_tree,
            auth: next_auth,
        };
        let mut encoded = [0_u8; RECORD_BYTES];
        record.encode(self.device_key.as_secret_slice(), &mut encoded)?;
        self.store.advance(&self.expected, &encoded)?;
        let reserved_auth_leaf = self.durable.auth_leaf;
        let reserved_auth_tree = self.durable.auth_tree;
        let reserved_auth = self.durable.auth;
        self.expected = encoded;
        self.durable = record;
        self.counter = next;
        Ok(ReservedIndex {
            index: reserved,
            generation,
            auth_leaf: reserved_auth_leaf,
            auth_tree: reserved_auth_tree,
            auth: reserved_auth,
        })
    }
}

/// Signer that releases a signature only after a durable reservation.
pub trait StatefulSigner {
    /// Signature output.
    type Signature: ?Sized;

    /// Reserves the next index durably.
    ///
    /// # Errors
    ///
    /// Fails closed when state cannot be made durable.
    fn reserve(&mut self) -> Result<ReservedIndex>;

    /// Signs with a reservation.
    ///
    /// # Errors
    ///
    /// Rejects foreign reservations and signing failures.
    fn sign_reserved(
        &mut self,
        reserved: ReservedIndex,
        message: &[u8],
        out: &mut Self::Signature,
    ) -> Result<()>;
}

/// Software XMSS/XMSS^MT signer over a durable journal.
pub struct XmssSigner<S: StateStore, R: Rbg> {
    journal: Journal<S>,
    /// XMSS signing is deterministic, so the RBG is only needed for key
    /// generation; it is retained for API symmetry with the LMS signer.
    _rbg: R,
    spec: XmssSpec,
    key: SecretKey,
    traversal: XmssTraversal,
}

impl<S: StateStore, R: Rbg> XmssSigner<S, R> {
    fn shape(&self, index: u64) -> Result<(u64, u32)> {
        if self.spec.layers == 1 {
            Ok((0, u32::try_from(index).map_err(|_| Error::internal(DETAIL_STATE))?))
        } else {
            let height = u32::try_from(self.spec.tree_height()).unwrap_or(0);
            let mask = 1_u64.checked_shl(height).unwrap_or(0).saturating_sub(1);
            let tree = index.checked_shr(height).unwrap_or(0);
            let leaf = u32::try_from(index & mask).map_err(|_| Error::internal(DETAIL_STATE))?;
            Ok((tree, leaf))
        }
    }

    fn configure(&mut self, index: u64) -> Result<()> {
        let (tree, leaf) = self.shape(index)?;
        let n = self.spec.hash.n();
        let s_xmss = self.key.s_xmss.as_secret_slice();
        self.traversal
            .configure(tree, leaf, s_xmss.get(..n).ok_or(Error::internal(DETAIL_STATE))?)
    }

    fn auth_for(&self, index: u64) -> Result<[u8; crate::traversal::AUTH_BYTES]> {
        let (_, leaf) = self.shape(index)?;
        let n = self.spec.hash.n();
        let height = usize::try_from(self.spec.tree_height()).unwrap_or(0);
        let s_xmss = self.key.s_xmss.as_secret_slice();
        let mut auth = [0_u8; crate::traversal::AUTH_BYTES];
        self.traversal.auth_path(
            leaf,
            s_xmss.get(..n).ok_or(Error::internal(DETAIL_STATE))?,
            auth.get_mut(..height.saturating_mul(n))
                .ok_or(Error::internal(DETAIL_STATE))?,
        )?;
        Ok(auth)
    }

    fn restore(&mut self) -> Result<()> {
        let index = self.journal.index();
        self.configure(index)?;
        let (tree, leaf) = self.shape(index)?;
        if self.journal.auth_leaf() != leaf || self.journal.auth_tree() != tree {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let expected = self.auth_for(index)?;
        if !eq_bytes(&expected, self.journal.auth()) {
            return Err(Error::new(
                pqcore_types::ErrorCode::IntegrityFailed,
                DETAIL_TAG,
            ));
        }
        Ok(())
    }

    /// Opens an existing signer.
    ///
    /// # Errors
    ///
    /// Rejects a mismatched journal.
    pub fn open(
        store: S,
        rbg: R,
        spec: XmssSpec,
        key: SecretKey,
        key_id: &[u8; 32],
        device_key: &[u8; 32],
    ) -> Result<Self> {
        let journal = Journal::open(
            store,
            key_id,
            device_key,
            u32::try_from(spec.height).map_err(|_| Error::invalid_argument(DETAIL_STATE))?,
        )?;
        let traversal = XmssTraversal::new(spec, &key.seed[..spec.hash.n()]);
        let mut signer = Self {
            journal,
            _rbg: rbg,
            spec,
            key,
            traversal,
        };
        signer.restore()?;
        Ok(signer)
    }

    /// Provisions a fresh signer.
    ///
    /// # Errors
    ///
    /// Rejects an invalid specification or failed write.
    pub fn provision(
        store: S,
        rbg: R,
        spec: XmssSpec,
        key: SecretKey,
        key_id: &[u8; 32],
        device_key: &[u8; 32],
    ) -> Result<Self> {
        let mut traversal = XmssTraversal::new(spec, &key.seed[..spec.hash.n()]);
        let n = spec.hash.n();
        let s_xmss = key.s_xmss.as_secret_slice();
        traversal.configure(
            0,
            0,
            s_xmss.get(..n).ok_or(Error::internal(DETAIL_STATE))?,
        )?;
        let height = usize::try_from(spec.tree_height()).unwrap_or(0);
        let mut auth = [0_u8; crate::traversal::AUTH_BYTES];
        traversal.auth_path(
            0,
            s_xmss.get(..n).ok_or(Error::internal(DETAIL_STATE))?,
            auth.get_mut(..height.saturating_mul(n))
                .ok_or(Error::internal(DETAIL_STATE))?,
        )?;
        let journal = Journal::provision(
            store,
            key_id,
            device_key,
            u32::try_from(spec.height).map_err(|_| Error::invalid_argument(DETAIL_STATE))?,
            0,
            0,
            &auth,
        )?;
        Ok(Self {
            journal,
            _rbg: rbg,
            spec,
            key,
            traversal,
        })
    }

    /// Current durable generation.
    pub const fn generation(&self) -> u64 {
        self.journal.generation()
    }

    /// Current durable next-unused index.
    pub const fn index(&self) -> u64 {
        self.journal.index()
    }

    /// Returns the store.
    pub fn into_store(self) -> S {
        self.journal.into_store()
    }

    /// Signs and returns the encoded length.
    ///
    /// # Errors
    ///
    /// Fails closed when the reservation cannot be made durable.
    pub fn sign(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize> {
        let reserved = self.reserve()?;
        self.sign_reserved(reserved, message, out)?;
        Ok(self.spec.signature_bytes())
    }
}

impl<S: StateStore, R: Rbg> StatefulSigner for XmssSigner<S, R> {
    type Signature = [u8];

    fn reserve(&mut self) -> Result<ReservedIndex> {
        let next = self.journal.next_index()?;
        self.configure(next)?;
        let auth = self.auth_for(next)?;
        let (tree, leaf) = self.shape(next)?;
        self.journal.reserve(leaf, tree, &auth)
    }

    fn sign_reserved(
        &mut self,
        reserved: ReservedIndex,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        let (tree, leaf) = self.shape(reserved.index())?;
        let n = self.spec.hash.n();
        let height = usize::try_from(self.spec.tree_height()).unwrap_or(0);
        let width = height.saturating_mul(n);
        let auth = if reserved.auth_leaf() == leaf && reserved.auth_tree() == tree {
            reserved.auth().get(..width)
        } else {
            None
        };
        let kernel = PortableXmssKernel::new();
        if self.spec.layers == 1 {
            xmss::sign_with_auth(
                &kernel,
                self.spec,
                &self.key,
                reserved.index(),
                message,
                auth,
                out,
            )
        } else {
            xmssmt::sign_with_auth(
                &kernel,
                self.spec,
                &self.key,
                reserved.index(),
                message,
                auth,
                out,
            )
        }
    }
}

/// Zeroizes a partial signature on failure.
pub fn discard(out: &mut [u8]) {
    zeroize_volatile(out);
}
