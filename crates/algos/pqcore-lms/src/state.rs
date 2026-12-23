//! Durable state, reserve-before-sign, and stateful signing for HSS/LMS.
//!
//! The irrecoverable state of a stateful HBS key is the index vector. Tree
//! contents and authentication paths are recomputable from the key seeds, so
//! this module journals only the authoritative index vector plus a generation
//! counter. [`Journal::reserve`] writes and syncs the *next* index through
//! [`StateStore::advance`] before returning a [`ReservedIndex`]; a signature is
//! only released after that reservation succeeded.
//!
//! The typestate makes "sign without reservation" unrepresentable:
//! [`ReservedIndex`] has private fields, no public constructor, and is neither
//! `Clone` nor `Copy`. Every reservation also consumes a
//! [`pqcore_abi::ReservationToken`], bound to the signer's
//! [`ReservationBinding`] and to the exact journal generation, so a replayed or
//! skipped token is rejected before the durable advance.

use pqcore_abi::{KeyHandle, ReservationToken, ReservedSignature};
use pqcore_ct::eq_bytes;
use pqcore_hash::hmac_sha256;
use pqcore_secret::{SecretBytes, zeroize_volatile};
use pqcore_types::error::{Error, Result};
use pqcore_types::traits::{Rbg, StateStore};

use crate::hss::{self, HssSpec, MAX_LEVELS};
use crate::kernel::{LmsKernel, PortableLmsKernel};
use crate::lms;
use crate::params::LmsSpec;
use crate::traversal::LmsTraversal;
use crate::util::{put, slice, u32_be};

/// Journal magic (HSS v2 record).
pub const MAGIC: [u8; 8] = *b"PQC-HBS2";
/// Journal format version.
pub const VERSION: u16 = 2;
/// Bytes before the cached parent signatures.
const CACHE_OFFSET: usize = 8 + 2 + 4 + 32 + 8 + 1 + 32 + 4 + 8 + 800;
/// Encoded journal record length.
///
/// Header (87) || auth leaf (4) || auth tree (8) || auth path (800) ||
/// cached parent signatures || tag (32).
pub const RECORD_BYTES: usize = CACHE_OFFSET + hss::MAX_CACHE_BYTES + 32;
/// Parameter identifier for LMS/HSS records.
pub const PARAMS_LMS: u32 = 1;

const TAG_OFFSET: usize = RECORD_BYTES - 32;
const DETAIL_STATE: u32 = 0x0260;
const DETAIL_EXHAUSTED: u32 = 0x0261;
const DETAIL_STORE: u32 = 0x0262;
const DETAIL_TAG: u32 = 0x0263;
const DETAIL_RESERVATION: u32 = 0x0264;
const DETAIL_TOKEN: u32 = 0x0265;

/// Reservation identity accepted by a signer.
///
/// A [`ReservationToken`] is only valid for this key and epoch, and only at the
/// exact reservation ordinal recorded in the journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReservationBinding {
    key: KeyHandle,
    epoch: u64,
}

impl ReservationBinding {
    /// Creates a binding.
    ///
    /// # Errors
    ///
    /// Rejects the "no key" handle and epoch zero, matching the authority's
    /// provisioning rules.
    pub const fn new(key: KeyHandle, epoch: u64) -> Result<Self> {
        if key.is_none() {
            return Err(Error::invalid_argument(DETAIL_TOKEN));
        }
        if epoch == 0 {
            return Err(Error::invalid_argument(DETAIL_TOKEN));
        }
        Ok(Self { key, epoch })
    }

    /// Returns the bound key handle.
    pub const fn key(self) -> KeyHandle {
        self.key
    }

    /// Returns the bound ceremony epoch.
    pub const fn epoch(self) -> u64 {
        self.epoch
    }
}

/// Authoritative HSS index vector with per-level exhaustion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LevelCounter {
    index: [u32; MAX_LEVELS],
    heights: [u32; MAX_LEVELS],
    levels: usize,
    exhausted: bool,
}

impl LevelCounter {
    /// Creates the zero counter.
    ///
    /// # Errors
    ///
    /// Rejects an empty or over-long level list and heights outside `1..=25`.
    pub fn new(levels: usize, heights: &[u32]) -> Result<Self> {
        if levels == 0 || levels > MAX_LEVELS || heights.len() != levels {
            return Err(Error::invalid_argument(DETAIL_STATE));
        }
        let mut height_array = [0_u32; MAX_LEVELS];
        for (slot, height) in height_array.iter_mut().zip(heights.iter()) {
            if !(1..=25).contains(height) {
                return Err(Error::invalid_argument(DETAIL_STATE));
            }
            *slot = *height;
        }
        Ok(Self {
            index: [0; MAX_LEVELS],
            heights: height_array,
            levels,
            exhausted: false,
        })
    }

    /// Rebuilds a counter from a durable index vector.
    ///
    /// # Errors
    ///
    /// Rejects any index at or beyond its tree capacity.
    pub fn from_index(
        levels: usize,
        heights: &[u32],
        index: &[u32; MAX_LEVELS],
        exhausted: bool,
    ) -> Result<Self> {
        let mut counter = Self::new(levels, heights)?;
        counter.exhausted = exhausted;
        if exhausted {
            return Ok(counter);
        }
        for level in 0..levels {
            let value = index.get(level).copied().unwrap_or(0);
            let height = counter.heights.get(level).copied().unwrap_or(0);
            if u64::from(value) >= 1_u64.checked_shl(height).unwrap_or(0) {
                return Err(Error::out_of_range(DETAIL_STATE));
            }
        }
        Ok(Self {
            index: *index,
            heights: counter.heights,
            levels,
            exhausted,
        })
    }

    /// Current next-unused index vector.
    pub const fn index(&self) -> &[u32; MAX_LEVELS] {
        &self.index
    }

    /// Number of levels.
    pub const fn levels(&self) -> usize {
        self.levels
    }

    /// Returns `true` once every index has been reserved.
    pub const fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Returns the next index vector with carry from the bottom level.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidState`] once the whole hierarchy is
    /// exhausted; counters never wrap.
    ///
    /// [`ErrorCode::InvalidState`]: pqcore_types::ErrorCode::InvalidState
    pub fn next(&self) -> Result<Self> {
        if self.exhausted {
            return Err(Error::invalid_state(DETAIL_EXHAUSTED));
        }
        let mut next = *self;
        let mut level = self.levels;
        loop {
            if level == 0 {
                // The last index was reserved: record exhaustion durably.
                next.exhausted = true;
                return Ok(next);
            }
            let position = level.wrapping_sub(1);
            let value = next.index.get(position).copied().unwrap_or(0);
            let capacity = 1_u32
                .checked_shl(next.heights.get(position).copied().unwrap_or(0))
                .unwrap_or(0);
            let incremented = value.checked_add(1).ok_or(Error::overflow(DETAIL_STATE))?;
            if incremented < capacity {
                if let Some(slot) = next.index.get_mut(position) {
                    *slot = incremented;
                }
                return Ok(next);
            }
            if let Some(slot) = next.index.get_mut(position) {
                *slot = 0;
            }
            level = position;
        }
    }
}

/// HMAC-tagged journal record.
#[derive(Clone, Eq, PartialEq)]
pub struct StateRecord {
    /// Parameter identifier (1 for LMS/HSS).
    pub params: u32,
    /// Key identity.
    pub key_id: [u8; 32],
    /// Monotonic generation.
    pub generation: u64,
    /// Number of levels; the high bit records exhaustion.
    pub levels: u8,
    /// Index vector.
    pub index: [u32; MAX_LEVELS],
    /// Whether the index space is exhausted.
    pub exhausted: bool,
    /// Leaf the persisted authentication path belongs to.
    pub auth_leaf: u32,
    /// Tree the persisted authentication path belongs to.
    pub auth_tree: u64,
    /// Persisted authentication path for `auth_leaf`.
    pub auth: [u8; crate::traversal::AUTH_BYTES],
    /// Cached parent signatures and child public keys, one per parent level.
    pub cache: [u8; hss::MAX_CACHE_BYTES],
}

impl StateRecord {
    /// Encodes the record and appends an HMAC-SHA-256 tag with `device_key`.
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
        let levels = if self.exhausted {
            self.levels | 0x80
        } else {
            self.levels
        };
        put(out, 54, &[levels]);
        for (level, value) in self.index.iter().enumerate() {
            let offset = 55_usize.saturating_add(level.saturating_mul(4));
            put(out, offset, &value.to_be_bytes());
        }
        put(out, 87, &self.auth_leaf.to_be_bytes());
        put(out, 91, &self.auth_tree.to_be_bytes());
        put(out, 99, &self.auth);
        put(out, CACHE_OFFSET, &self.cache);
        let header = out.get(..TAG_OFFSET).ok_or(Error::internal(DETAIL_STATE))?;
        let tag = hmac_sha256(device_key, header)?;
        put(out, TAG_OFFSET, &tag);
        Ok(())
    }

    /// Decodes and authenticates a record.
    ///
    /// # Errors
    ///
    /// Rejects wrong lengths, magic, version, level counts, and tags.
    pub fn decode(bytes: &[u8], device_key: &[u8]) -> Result<Self> {
        if bytes.len() != RECORD_BYTES {
            return Err(Error::invalid_length(DETAIL_STATE));
        }
        if slice(bytes, 0, 8) != Some(&MAGIC[..]) {
            return Err(Error::invalid_argument(DETAIL_STATE));
        }
        let version = crate::util::u16_be(bytes, 8);
        if version != VERSION {
            return Err(Error::unsupported(DETAIL_STATE));
        }
        let header = slice(bytes, 0, TAG_OFFSET).ok_or(Error::internal(DETAIL_STATE))?;
        let tag = hmac_sha256(device_key, header)?;
        let stored = slice(bytes, TAG_OFFSET, 32).ok_or(Error::internal(DETAIL_STATE))?;
        if !eq_bytes(&tag, stored) {
            return Err(Error::new(
                pqcore_types::ErrorCode::IntegrityFailed,
                DETAIL_TAG,
            ));
        }
        let key_slice = slice(bytes, 14, 32).ok_or(Error::internal(DETAIL_STATE))?;
        let key_id: [u8; 32] = key_slice
            .try_into()
            .map_err(|_| Error::internal(DETAIL_STATE))?;
        let generation = slice(bytes, 46, 8)
            .and_then(|value| <[u8; 8]>::try_from(value).ok())
            .map(u64::from_be_bytes)
            .ok_or(Error::internal(DETAIL_STATE))?;
        let levels = bytes.get(54).copied().unwrap_or(0);
        let exhausted = levels & 0x80 != 0;
        let mut index = [0_u32; MAX_LEVELS];
        for (level, slot) in index.iter_mut().enumerate() {
            *slot = u32_be(bytes, 55_usize.saturating_add(level.saturating_mul(4)));
        }
        let mut auth = [0_u8; crate::traversal::AUTH_BYTES];
        if let (Some(source), Some(target)) = (
            crate::util::slice(bytes, 99, crate::traversal::AUTH_BYTES),
            Some(&mut auth[..]),
        ) {
            target.copy_from_slice(source);
        }
        let mut cache = [0_u8; hss::MAX_CACHE_BYTES];
        if let Some(source) = crate::util::slice(bytes, CACHE_OFFSET, hss::MAX_CACHE_BYTES) {
            cache.copy_from_slice(source);
        }
        Ok(Self {
            params: u32_be(bytes, 10),
            key_id,
            generation,
            levels: levels & 0x7F,
            index,
            exhausted,
            auth_leaf: u32_be(bytes, 87),
            auth_tree: crate::util::u64_be(bytes, 91),
            auth,
            cache,
        })
    }
}

impl core::fmt::Debug for StateRecord {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StateRecord")
            .field("params", &self.params)
            .field("generation", &self.generation)
            .field("levels", &self.levels)
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

/// A reservation that has already been made durable.
///
/// No public constructor, not `Clone`, not `Copy`: the only way to obtain one
/// is [`Journal::reserve`], and consuming it is the only way to sign.
#[must_use]
pub struct ReservedIndex {
    index: [u32; MAX_LEVELS],
    levels: usize,
    generation: u64,
    token_index: u64,
    params: u32,
    auth_leaf: u32,
    auth_tree: u64,
    auth: [u8; crate::traversal::AUTH_BYTES],
    cache: [u8; hss::MAX_CACHE_BYTES],
}

impl ReservedIndex {
    /// Reserved index vector (the value the signature must use).
    pub const fn index(&self) -> &[u32; MAX_LEVELS] {
        &self.index
    }

    /// Number of levels.
    pub const fn levels(&self) -> usize {
        self.levels
    }

    /// Durable generation this reservation belongs to.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Authority index of the token that authorized this reservation.
    pub const fn token_index(&self) -> u64 {
        self.token_index
    }

    /// Parameter identifier.
    pub const fn params(&self) -> u32 {
        self.params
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

    /// Cached parent signatures for the reserved index.
    pub fn cache(&self) -> &[u8] {
        &self.cache
    }
}

impl core::fmt::Debug for ReservedIndex {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ReservedIndex")
            .field("index", &self.index)
            .field("generation", &self.generation)
            .field("token_index", &self.token_index)
            .finish_non_exhaustive()
    }
}

/// Two-slot-style journal over any [`StateStore`].
///
/// The store owns the physical slots; this type owns the compare-and-swap
/// discipline: it only advances from the exact bytes it last observed, and it
/// never accepts a record with a lower generation.
pub struct Journal<S: StateStore> {
    store: S,
    device_key: SecretBytes<32>,
    binding: ReservationBinding,
    durable: StateRecord,
    expected: [u8; RECORD_BYTES],
    counter: LevelCounter,
}

impl<S: StateStore> Journal<S> {
    /// Opens an existing journal.
    ///
    /// # Anti-rollback
    ///
    /// The HMAC tag authenticates a record but does not establish that it is
    /// the newest one: an attacker who can restore an older authentic record
    /// is accepted here. Rollback resistance comes from the external
    /// reservation authority: its monotonic counter must never go backwards,
    /// and [`Self::reserve`] rejects a token whose index differs from the
    /// journal generation. Deployments MUST keep that counter in a separate
    /// security domain (TPM, secure element, OTP) and document its rollback
    /// policy; see `docs/planning/LMS_XMSS.md` Section 8.3.
    ///
    /// # Errors
    ///
    /// Rejects an unreadable, unauthenticated, or mismatched record.
    pub fn open(
        mut store: S,
        params: u32,
        key_id: &[u8; 32],
        device_key: &[u8; 32],
        heights: &[u32],
        binding: ReservationBinding,
    ) -> Result<Self> {
        let mut bytes = [0_u8; RECORD_BYTES];
        let length = store.read(&mut bytes)?;
        if length != RECORD_BYTES {
            return Err(Error::not_initialized(DETAIL_STORE));
        }
        let record = StateRecord::decode(&bytes, device_key)?;
        if record.params != params || &record.key_id != key_id {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let levels = usize::from(record.levels & 0x7F);
        let counter = LevelCounter::from_index(levels, heights, &record.index, record.exhausted)?;
        Ok(Self {
            store,
            device_key: SecretBytes::from_array(*device_key),
            binding,
            durable: record,
            expected: bytes,
            counter,
        })
    }

    /// Provisions a fresh journal into an empty store.
    ///
    /// The store must report zero bytes for an empty state and accept an empty
    /// `expected` slice as "no prior record".
    ///
    /// # Errors
    ///
    /// Rejects a non-empty store or a failed write.
    #[allow(clippy::too_many_arguments)]
    pub fn provision(
        mut store: S,
        params: u32,
        key_id: &[u8; 32],
        device_key: &[u8; 32],
        heights: &[u32],
        auth_leaf: u32,
        auth_tree: u64,
        auth: &[u8],
        cache: &[u8],
        binding: ReservationBinding,
    ) -> Result<Self> {
        let counter = LevelCounter::new(heights.len(), heights)?;
        let mut initial_auth = [0_u8; crate::traversal::AUTH_BYTES];
        let length = auth.len().min(crate::traversal::AUTH_BYTES);
        let source = auth
            .get(..length)
            .ok_or(Error::invalid_length(DETAIL_STATE))?;
        if let Some(target) = initial_auth.get_mut(..length) {
            target.copy_from_slice(source);
        }
        let mut initial_cache = [0_u8; hss::MAX_CACHE_BYTES];
        let cache_slot = initial_cache
            .get_mut(..cache.len().min(hss::MAX_CACHE_BYTES))
            .ok_or(Error::invalid_length(DETAIL_STATE))?;
        cache_slot.copy_from_slice(
            cache
                .get(..cache_slot.len())
                .ok_or(Error::invalid_length(DETAIL_STATE))?,
        );
        let record = StateRecord {
            params,
            key_id: *key_id,
            generation: 0,
            levels: u8::try_from(heights.len())
                .map_err(|_| Error::invalid_argument(DETAIL_STATE))?,
            index: *counter.index(),
            exhausted: false,
            auth_leaf,
            auth_tree,
            auth: initial_auth,
            cache: initial_cache,
        };
        let mut encoded = [0_u8; RECORD_BYTES];
        record.encode(device_key, &mut encoded)?;
        let mut probe = [0_u8; RECORD_BYTES];
        let length = store.read(&mut probe)?;
        if length != 0 {
            return Err(Error::invalid_state(DETAIL_STORE));
        }
        store.advance(&[], &encoded)?;
        Ok(Self {
            store,
            device_key: SecretBytes::from_array(*device_key),
            binding,
            durable: record,
            expected: encoded,
            counter,
        })
    }

    /// Current durable generation.
    pub const fn generation(&self) -> u64 {
        self.durable.generation
    }

    /// Current durable next-unused index.
    pub const fn index(&self) -> &[u32; MAX_LEVELS] {
        self.counter.index()
    }

    /// Number of levels.
    pub const fn levels(&self) -> usize {
        self.counter.levels()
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

    /// Durable parent-signature cache.
    pub fn cache(&self) -> &[u8] {
        &self.durable.cache
    }

    /// Returns the next index vector without advancing.
    ///
    /// # Errors
    ///
    /// Fails only on arithmetic overflow.
    pub fn next_index(&self) -> Result<[u32; MAX_LEVELS]> {
        self.counter.next().map(|next| *next.index())
    }

    /// Returns the store.
    pub fn into_store(self) -> S {
        self.store
    }

    /// Durably advances the index and returns the reserved value.
    ///
    /// The returned index is the value that was durable *before* this call;
    /// the store now holds its successor. If the store fails, no reservation
    /// exists and the caller must not sign. The token must be the next one
    /// issued by the durable authority: its index equals the current journal
    /// generation, so a replayed or skipped token is rejected before any
    /// advance.
    ///
    /// # Errors
    ///
    /// Returns an exhaustion error at the end of the hierarchy, an argument or
    /// state error for a foreign or stale token, or the store's error when the
    /// write is not durable.
    pub fn reserve(
        &mut self,
        token: &ReservationToken,
        auth_leaf: u32,
        auth_tree: u64,
        auth: &[u8],
        cache: &[u8],
    ) -> Result<ReservedIndex> {
        self.check_token(token)?;
        let reserved = self.counter;
        let next = self.counter.next()?;
        let generation = self
            .durable
            .generation
            .checked_add(1)
            .ok_or(Error::overflow(DETAIL_STATE))?;
        let mut next_auth = [0_u8; crate::traversal::AUTH_BYTES];
        let source = auth
            .get(..crate::traversal::AUTH_BYTES)
            .ok_or(Error::invalid_length(DETAIL_RESERVATION))?;
        next_auth.copy_from_slice(source);
        let mut next_cache = [0_u8; hss::MAX_CACHE_BYTES];
        if let Some(target) = next_cache.get_mut(..cache.len()) {
            target.copy_from_slice(cache);
        } else {
            return Err(Error::invalid_length(DETAIL_RESERVATION));
        }
        let record = StateRecord {
            params: self.durable.params,
            key_id: self.durable.key_id,
            generation,
            levels: self.durable.levels,
            index: *next.index(),
            exhausted: next.exhausted,
            auth_leaf,
            auth_tree,
            auth: next_auth,
            cache: next_cache,
        };
        let mut encoded = [0_u8; RECORD_BYTES];
        record.encode(self.device_key.as_secret_slice(), &mut encoded)?;
        self.store.advance(&self.expected, &encoded)?;
        let previous = core::mem::replace(&mut self.durable, record);
        self.expected = encoded;
        self.counter = next;
        Ok(ReservedIndex {
            index: *reserved.index(),
            levels: reserved.levels(),
            generation,
            token_index: token.index(),
            params: previous.params,
            auth_leaf: previous.auth_leaf,
            auth_tree: previous.auth_tree,
            auth: previous.auth,
            cache: previous.cache,
        })
    }

    /// Rejects a token that is not the next durable reservation.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidArgument`] for a foreign key or epoch and
    /// [`ErrorCode::InvalidState`] for a replayed, stale, or skipped token.
    ///
    /// [`ErrorCode::InvalidArgument`]: pqcore_types::ErrorCode::InvalidArgument
    /// [`ErrorCode::InvalidState`]: pqcore_types::ErrorCode::InvalidState
    fn check_token(&self, token: &ReservationToken) -> Result<()> {
        if token.key() != self.binding.key() {
            return Err(Error::invalid_argument(DETAIL_TOKEN));
        }
        if token.epoch() != self.binding.epoch() {
            return Err(Error::invalid_argument(DETAIL_TOKEN));
        }
        if token.index() != self.durable.generation {
            return Err(Error::invalid_state(DETAIL_TOKEN));
        }
        let expected = self
            .durable
            .generation
            .checked_add(1)
            .ok_or(Error::overflow(DETAIL_TOKEN))?;
        if token.sequence() != expected {
            return Err(Error::invalid_state(DETAIL_TOKEN));
        }
        Ok(())
    }

    /// Rejects an expected record that is not the durable one.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidState`] on any mismatch.
    ///
    /// [`ErrorCode::InvalidState`]: pqcore_types::ErrorCode::InvalidState
    pub fn check_expected(&self, expected: &[u8]) -> Result<()> {
        if eq_bytes(expected, &self.expected) {
            Ok(())
        } else {
            Err(Error::invalid_state(DETAIL_STATE))
        }
    }
}

/// Signer whose every signature consumes a durable reservation.
pub trait StatefulSigner {
    /// Signature output, usually `[u8]`.
    type Signature: ?Sized;

    /// Durably reserves the next index for a valid authority token.
    ///
    /// # Errors
    ///
    /// Fails closed when the token does not match or the state cannot be made
    /// durable.
    fn reserve(&mut self, token: &ReservationToken) -> Result<ReservedIndex>;

    /// Signs with a reservation and releases the signature.
    ///
    /// # Errors
    ///
    /// Rejects a reservation from another journal or parameter set.
    fn release(
        &mut self,
        reserved: ReservedIndex,
        message: &[u8],
        out: &mut Self::Signature,
    ) -> Result<()>;
}

/// Software HSS signer: durable journal plus root identifier and seed.
///
/// Every level's LMS identifier and seed are derived from the root and the
/// reserved index vector; parent signatures are cached in the journal (v2) so
/// one parent OTS key signs exactly one digest.
pub struct HssSigner<S: StateStore, R: Rbg> {
    journal: Journal<S>,
    rbg: R,
    spec: HssSpec,
    root_id: [u8; 16],
    root_seed: SecretBytes<32>,
    traversal: LmsTraversal,
}

impl<S: StateStore, R: Rbg> HssSigner<S, R> {
    fn heights(&self) -> Result<[u32; MAX_LEVELS]> {
        let mut heights = [0_u32; MAX_LEVELS];
        for level in 0..self.spec.levels() {
            if let Some(slot) = heights.get_mut(level) {
                *slot = self.spec.level(level)?.height;
            }
        }
        Ok(heights)
    }

    fn bottom_level(&self) -> usize {
        self.spec.levels().saturating_sub(1)
    }

    fn tree_number(&self, index: &[u32; MAX_LEVELS], level: usize) -> Result<u64> {
        let heights = self.heights()?;
        let mut tree = 0_u64;
        for position in 0..level {
            let height = heights.get(position).copied().unwrap_or(0);
            tree = tree
                .checked_shl(height)
                .ok_or(Error::overflow(DETAIL_STATE))?
                .wrapping_add(u64::from(index.get(position).copied().unwrap_or(0)));
        }
        Ok(tree)
    }

    fn configure_traversal(&mut self, index: &[u32; MAX_LEVELS]) -> Result<()> {
        let level = self.bottom_level();
        let tree = self.tree_number(index, level)?;
        let leaf = index.get(level).copied().unwrap_or(0);
        let keys = hss::HssKeys::derive(
            &self.spec,
            &self.root_id,
            self.root_seed.as_secret_slice(),
            index,
        )?;
        self.traversal.rekey(keys.id(level)?, keys.seed(level)?)?;
        self.traversal.configure(tree, leaf)
    }

    fn auth_for(&self, index: &[u32; MAX_LEVELS]) -> Result<[u8; crate::traversal::AUTH_BYTES]> {
        let bottom = self.spec.level(self.bottom_level())?;
        let n = bottom.ots.n();
        let height = usize::try_from(bottom.height).unwrap_or(0);
        let mut auth = [0_u8; crate::traversal::AUTH_BYTES];
        let leaf = index.get(self.bottom_level()).copied().unwrap_or(0);
        self.traversal.auth_path(
            leaf,
            auth.get_mut(..height.saturating_mul(n))
                .ok_or(Error::internal(DETAIL_STATE))?,
        )?;
        Ok(auth)
    }

    fn restore_traversal(&mut self) -> Result<()> {
        let index = *self.journal.index();
        self.configure_traversal(&index)?;
        let level = self.bottom_level();
        let leaf = index.get(level).copied().unwrap_or(0);
        let tree = self.tree_number(&index, level)?;
        if self.journal.auth_leaf() != leaf || self.journal.auth_tree() != tree {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let expected = self.auth_for(&index)?;
        if !eq_bytes(&expected, self.journal.auth()) {
            return Err(Error::new(
                pqcore_types::ErrorCode::IntegrityFailed,
                DETAIL_STATE,
            ));
        }
        hss::check_cache(self.spec.levels(), &index, self.journal.cache())?;
        Ok(())
    }

    /// Opens a signer over an existing journal.
    ///
    /// # Errors
    ///
    /// Rejects a journal whose level count, traversal state, or cached parent
    /// signatures do not match the derived keys.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        store: S,
        rbg: R,
        spec: HssSpec,
        root_id: &[u8; 16],
        root_seed: SecretBytes<32>,
        key_id: &[u8; 32],
        device_key: &[u8; 32],
        binding: ReservationBinding,
    ) -> Result<Self> {
        let mut heights = [0_u32; MAX_LEVELS];
        for level in 0..spec.levels() {
            if let Some(slot) = heights.get_mut(level) {
                *slot = spec.level(level)?.height;
            }
        }
        let journal = Journal::open(
            store,
            PARAMS_LMS,
            key_id,
            device_key,
            heights
                .get(..spec.levels())
                .ok_or(Error::invalid_argument(DETAIL_STATE))?,
            binding,
        )?;
        if journal.levels() != spec.levels() {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let index = *journal.index();
        let keys = hss::HssKeys::derive(&spec, root_id, root_seed.as_secret_slice(), &index)?;
        let bottom_level = spec.levels().saturating_sub(1);
        let bottom = spec.level(bottom_level)?;
        let traversal = LmsTraversal::new(bottom, keys.id(bottom_level)?, keys.seed(bottom_level)?);
        let mut signer = Self {
            journal,
            rbg,
            spec,
            root_id: *root_id,
            root_seed,
            traversal,
        };
        signer.restore_traversal()?;
        Ok(signer)
    }

    /// Provisions a fresh signer into an empty store.
    ///
    /// # Errors
    ///
    /// Rejects an invalid specification or failed write.
    #[allow(clippy::too_many_arguments)]
    pub fn provision(
        store: S,
        mut rbg: R,
        spec: HssSpec,
        root_id: &[u8; 16],
        root_seed: SecretBytes<32>,
        key_id: &[u8; 32],
        device_key: &[u8; 32],
        binding: ReservationBinding,
    ) -> Result<Self> {
        let mut heights = [0_u32; MAX_LEVELS];
        for level in 0..spec.levels() {
            if let Some(slot) = heights.get_mut(level) {
                *slot = spec.level(level)?.height;
            }
        }
        let index = [0_u32; MAX_LEVELS];
        let keys = hss::HssKeys::derive(&spec, root_id, root_seed.as_secret_slice(), &index)?;
        let bottom_level = spec.levels().saturating_sub(1);
        let bottom = spec.level(bottom_level)?;
        let mut traversal =
            LmsTraversal::new(bottom, keys.id(bottom_level)?, keys.seed(bottom_level)?);
        traversal.configure(0, 0)?;
        let n = bottom.ots.n();
        let height = usize::try_from(bottom.height).unwrap_or(0);
        let mut auth = [0_u8; crate::traversal::AUTH_BYTES];
        traversal.auth_path(
            0,
            auth.get_mut(..height.saturating_mul(n))
                .ok_or(Error::internal(DETAIL_STATE))?,
        )?;
        let kernel = PortableLmsKernel::new();
        let mut cache = [0_u8; hss::MAX_CACHE_BYTES];
        hss::prepare_cache(&kernel, &spec, &keys, &index, &[], &mut rbg, &mut cache)?;
        let journal = Journal::provision(
            store,
            PARAMS_LMS,
            key_id,
            device_key,
            heights
                .get(..spec.levels())
                .ok_or(Error::invalid_argument(DETAIL_STATE))?,
            0,
            0,
            &auth,
            &cache,
            binding,
        )?;
        Ok(Self {
            journal,
            rbg,
            spec,
            root_id: *root_id,
            root_seed,
            traversal,
        })
    }

    /// Returns the journal generation.
    pub const fn generation(&self) -> u64 {
        self.journal.generation()
    }

    /// Returns the durable next-unused index.
    pub const fn index(&self) -> &[u32; MAX_LEVELS] {
        self.journal.index()
    }

    /// Returns the store.
    pub fn into_store(self) -> S {
        self.journal.into_store()
    }

    /// Signs one message and returns the encoded length.
    ///
    /// # Errors
    ///
    /// Fails closed when the token does not match or the reservation cannot be
    /// made durable.
    pub fn sign(
        &mut self,
        token: &ReservationToken,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<usize> {
        let reserved = self.reserve(token)?;
        self.release(reserved, message, out)?;
        hss::signature_bytes(&self.spec)
    }
}

impl<S: StateStore, R: Rbg> StatefulSigner for HssSigner<S, R> {
    type Signature = [u8];

    fn reserve(&mut self, token: &ReservationToken) -> Result<ReservedIndex> {
        let next = self.journal.next_index()?;
        let keys = hss::HssKeys::derive(
            &self.spec,
            &self.root_id,
            self.root_seed.as_secret_slice(),
            &next,
        )?;
        let kernel = PortableLmsKernel::new();
        let mut cache = [0_u8; hss::MAX_CACHE_BYTES];
        hss::prepare_cache(
            &kernel,
            &self.spec,
            &keys,
            &next,
            self.journal.cache(),
            &mut self.rbg,
            &mut cache,
        )?;
        self.configure_traversal(&next)?;
        let auth = self.auth_for(&next)?;
        let level = self.bottom_level();
        self.journal.reserve(
            token,
            next.get(level).copied().unwrap_or(0),
            self.tree_number(&next, level)?,
            &auth,
            &cache,
        )
    }

    fn release(&mut self, reserved: ReservedIndex, message: &[u8], out: &mut [u8]) -> Result<()> {
        if reserved.params() != PARAMS_LMS || reserved.levels() != self.spec.levels() {
            return Err(Error::invalid_argument(DETAIL_RESERVATION));
        }
        let index = *reserved.index();
        let level = self.bottom_level();
        let leaf = index.get(level).copied().unwrap_or(0);
        let tree = self.tree_number(&index, level)?;
        let bottom = self.spec.level(level)?;
        let height = usize::try_from(bottom.height).unwrap_or(0);
        let width = height.saturating_mul(bottom.ots.n());
        let auth = if reserved.auth_leaf() == leaf && reserved.auth_tree() == tree {
            reserved.auth().get(..width)
        } else {
            None
        };
        let keys = hss::HssKeys::derive(
            &self.spec,
            &self.root_id,
            self.root_seed.as_secret_slice(),
            &index,
        )?;
        let kernel = PortableLmsKernel::new();
        let written = hss::sign_with_cache(
            &kernel,
            &self.spec,
            &keys,
            &index,
            reserved.cache(),
            &mut self.rbg,
            message,
            auth,
            out,
        )?;
        if written > out.len() {
            return Err(Error::internal(DETAIL_RESERVATION));
        }
        Ok(())
    }
}

impl<S: StateStore, R: Rbg> ReservedSignature for HssSigner<S, R> {
    type Signature = [u8];
    type Error = Error;

    fn sign_reserved(
        &mut self,
        token: &ReservationToken,
        message: &[u8],
        out: &mut [u8],
    ) -> core::result::Result<(), Error> {
        let reserved = StatefulSigner::reserve(self, token)?;
        StatefulSigner::release(self, reserved, message, out)
    }
}

/// Signs one LMS-level message with a reservation.
///
/// # Errors
///
/// Rejects a multi-level reservation and propagates signing failures.
#[allow(clippy::too_many_arguments)]
pub fn sign_single_level<K: LmsKernel>(
    kernel: &K,
    spec: LmsSpec,
    id: &[u8; 16],
    seed: &[u8],
    reserved: &ReservedIndex,
    randomizer: &[u8],
    message: &[u8],
    out: &mut [u8],
) -> Result<()> {
    if reserved.levels() != 1 {
        return Err(Error::invalid_argument(DETAIL_RESERVATION));
    }
    let index = reserved.index().first().copied().unwrap_or(0);
    lms::sign(kernel, spec, id, seed, index, randomizer, message, out)
}

/// Zeroizes a reserved signature buffer on failure.
pub fn discard(out: &mut [u8]) {
    zeroize_volatile(out);
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{LevelCounter, MAX_LEVELS, PARAMS_LMS, RECORD_BYTES, StateRecord};

    fn record() -> StateRecord {
        let mut index = [0_u32; MAX_LEVELS];
        index[0] = 1;
        index[1] = 2;
        StateRecord {
            params: PARAMS_LMS,
            key_id: [7_u8; 32],
            generation: 9,
            levels: 2,
            index,
            exhausted: false,
            auth_leaf: 3,
            auth_tree: 4,
            auth: [0x5A; crate::traversal::AUTH_BYTES],
            cache: [0_u8; crate::hss::MAX_CACHE_BYTES],
        }
    }

    #[test]
    fn state_record_roundtrip() {
        let key = [0x5A_u8; 32];
        let record = record();
        let mut bytes = [0_u8; RECORD_BYTES];
        assert!(record.encode(&key, &mut bytes).is_ok());
        assert_eq!(
            StateRecord::decode(&bytes, &key).map(|decoded| decoded.generation),
            Ok(9)
        );
        let Ok(decoded) = StateRecord::decode(&bytes, &key) else {
            return;
        };
        assert_eq!(decoded, record);
    }

    #[test]
    fn tampered_state_record_is_rejected() {
        let key = [0x5A_u8; 32];
        let mut bytes = [0_u8; RECORD_BYTES];
        assert!(record().encode(&key, &mut bytes).is_ok());
        if let Some(byte) = bytes.get_mut(20) {
            *byte ^= 1;
        }
        assert!(StateRecord::decode(&bytes, &key).is_err());
        assert!(StateRecord::decode(&bytes, &[0_u8; 32]).is_err());
    }

    #[test]
    fn exhaustion_flag_roundtrips() {
        let key = [0x11_u8; 32];
        let mut record = record();
        record.exhausted = true;
        let mut bytes = [0_u8; RECORD_BYTES];
        assert!(record.encode(&key, &mut bytes).is_ok());
        let Ok(decoded) = StateRecord::decode(&bytes, &key) else {
            return;
        };
        assert!(decoded.exhausted);
    }

    #[test]
    fn counter_stops_at_capacity() {
        let Ok(counter) = LevelCounter::new(1, &[2]) else {
            return;
        };
        let Ok(one) = counter.next() else {
            return;
        };
        let Ok(two) = one.next() else {
            return;
        };
        let Ok(three) = two.next() else {
            return;
        };
        assert_eq!(three.index().first().copied(), Some(3));
        let Ok(last) = three.next() else {
            return;
        };
        assert!(last.is_exhausted());
        assert!(last.next().is_err());
    }
}
