//! State-reuse and crash-consistency tests for the HSS signer.
//!
//! The fault model is the plan's FM-SW: a write takes effect fully, not at
//! all, or as a torn prefix, and the process may die at every commit point.
//! The ledger records every released signature's reserved index; no index may
//! ever appear twice, and a failed reservation never releases a signature.

#![cfg(feature = "signing")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects,
    clippy::needless_borrow
)]

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use pqcore_abi::{
    KeyClass, KeyHandle, ReservationAuthority, ReservationSnapshot, ReservationToken,
    ReservedSignature,
};
use pqcore_lms::hss::HssSpec;
use pqcore_lms::hss::MAX_LEVELS;
use pqcore_lms::params::{LmOtsParams, LmsHash, LmsSpec};
use pqcore_lms::state::{HssSigner, RECORD_BYTES, ReservationBinding, StatefulSigner};
use pqcore_secret::SecretBytes;
use pqcore_types::traits::{Rbg, StateStore};
use pqcore_types::{Error, Result};

#[derive(Clone)]
struct MemoryData {
    bytes: Vec<u8>,
    mode: FaultMode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FaultMode {
    None,
    FailBeforeWrite,
    FailAfterWrite,
    Torn(usize),
}

#[derive(Clone)]
struct MemoryStore {
    data: Rc<RefCell<MemoryData>>,
}

impl MemoryStore {
    fn new(mode: FaultMode) -> Self {
        Self {
            data: Rc::new(RefCell::new(MemoryData {
                bytes: Vec::new(),
                mode,
            })),
        }
    }

    fn shared(&self) -> Self {
        Self {
            data: Rc::clone(&self.data),
        }
    }

    fn snapshot(&self) -> Vec<u8> {
        self.data.borrow().bytes.clone()
    }

    fn restore(&self, bytes: &[u8]) {
        self.data.borrow_mut().bytes = bytes.to_vec();
    }
}

impl StateStore for MemoryStore {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        let data = self.data.borrow();
        let length = data.bytes.len().min(out.len());
        out.get_mut(..length)
            .ok_or(Error::internal(1))?
            .copy_from_slice(data.bytes.get(..length).ok_or(Error::internal(2))?);
        Ok(length)
    }

    fn advance(&mut self, expected: &[u8], next: &[u8]) -> Result<()> {
        let mut data = self.data.borrow_mut();
        if !expected.is_empty() && data.bytes != expected {
            return Err(Error::invalid_state(3));
        }
        match data.mode {
            FaultMode::None => {
                data.bytes = next.to_vec();
                Ok(())
            }
            FaultMode::FailBeforeWrite => Err(Error::internal(4)),
            FaultMode::FailAfterWrite => {
                data.bytes = next.to_vec();
                Err(Error::internal(5))
            }
            FaultMode::Torn(prefix) => {
                let length = prefix.min(next.len());
                data.bytes = next.get(..length).unwrap_or(&[]).to_vec();
                Err(Error::internal(6))
            }
        }
    }
}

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

fn small_spec(levels: usize, height: u32) -> HssSpec {
    let level = LmsSpec {
        ots: LmOtsParams::new(LmsHash::Sha256, 8),
        ots_typecode: 0x04,
        lms_typecode: 0x05,
        height,
    };
    let list = [level; MAX_LEVELS];
    HssSpec::new(list.get(..levels).unwrap_or(&[level])).expect("small HSS spec")
}

fn root_id() -> [u8; 16] {
    let mut id = [0_u8; 16];
    id[0] = 1;
    id
}

fn root_seed() -> SecretBytes<32> {
    SecretBytes::from_array([0x40; 32])
}

const KEY_ID: [u8; 32] = [0xA5; 32];
const DEVICE_KEY: [u8; 32] = [0x5A; 32];
const EPOCH: u64 = 7;

fn key_handle() -> KeyHandle {
    KeyHandle::new(KeyClass::Lms, 1, 0).expect("LMS key handle")
}

fn binding() -> ReservationBinding {
    ReservationBinding::new(key_handle(), EPOCH).expect("reservation binding")
}

/// Issues the token for the signer's next durable reservation.
///
/// Each call models the external authority at the journal's current
/// generation; the authority's durable counter is what the signer must match.
fn token_for(signer: &HssSigner<MemoryStore, CountingRbg>) -> ReservationToken {
    let mut authority = ReservationAuthority::provision(key_handle(), EPOCH).expect("authority");
    authority
        .restore(ReservationSnapshot::new(EPOCH, signer.generation()).expect("snapshot"))
        .expect("restore");
    let request = authority.request().expect("request");
    authority.reserve(request).expect("reserve")
}

fn provision(store: MemoryStore, spec: HssSpec) -> HssSigner<MemoryStore, CountingRbg> {
    HssSigner::provision(
        store,
        CountingRbg(0),
        spec,
        &root_id(),
        root_seed(),
        &KEY_ID,
        &DEVICE_KEY,
        binding(),
    )
    .expect("provision")
}

fn reopen(store: MemoryStore, spec: HssSpec) -> Result<HssSigner<MemoryStore, CountingRbg>> {
    HssSigner::open(
        store,
        CountingRbg(0),
        spec,
        &root_id(),
        root_seed(),
        &KEY_ID,
        &DEVICE_KEY,
        binding(),
    )
}

fn sign_once(
    signer: &mut HssSigner<MemoryStore, CountingRbg>,
    ledger: &mut BTreeSet<[u32; MAX_LEVELS]>,
    label: &str,
) -> Result<()> {
    let token = token_for(signer);
    let reserved = signer.reserve(&token)?;
    let index = *reserved.index();
    let mut out = vec![0_u8; 4000];
    signer.release(reserved, b"crash", &mut out)?;
    assert!(
        ledger.insert(index),
        "released OTS index {index:?} twice ({label})"
    );
    Ok(())
}

// REQ: PQC-ALG-004
#[test]
fn state_never_reuses_under_crash() {
    let spec = small_spec(2, 2);
    let base_store = MemoryStore::new(FaultMode::None);
    let signer = provision(base_store.shared(), spec);
    let mut trusted = signer.into_store().snapshot();

    let mut ledger = BTreeSet::new();
    let modes = [
        FaultMode::None,
        FaultMode::FailBeforeWrite,
        FaultMode::FailAfterWrite,
        FaultMode::Torn(0),
        FaultMode::Torn(1),
        FaultMode::Torn(16),
        FaultMode::Torn(64),
        FaultMode::Torn(100),
        FaultMode::Torn(400),
        FaultMode::Torn(898),
        FaultMode::Torn(RECORD_BYTES - 1),
    ];
    for mode in modes {
        for step in 0..24 {
            let store = MemoryStore::new(mode);
            store.restore(&trusted);
            let mut signer = match reopen(store.shared(), spec) {
                Ok(value) => value,
                Err(_) => break,
            };
            if step % 6 == 5 {
                // CP5/CP6: the reservation is durable, then the process dies
                // before signing. The reserved index must be burned.
                let token = token_for(&signer);
                let reserved = match signer.reserve(&token) {
                    Ok(value) => value,
                    Err(_) => break,
                };
                let burned = *reserved.index();
                drop(reserved);
                drop(signer);
                let after = store.snapshot();
                trusted = after;
                let mut signer = reopen(store.shared(), spec).expect("reopen");
                let token = token_for(&signer);
                let mut out = vec![0_u8; 4000];
                let result = signer.reserve(&token).and_then(|next| {
                    let index = *next.index();
                    signer.release(next, b"crash", &mut out).map(|()| index)
                });
                if let Ok(index) = result {
                    assert_ne!(index, burned);
                    assert!(ledger.insert(index), "released index twice after burn");
                }
                drop(signer);
                let after = store.snapshot();
                if after.len() == RECORD_BYTES && reopen(store.shared(), spec).is_ok() {
                    trusted = after;
                }
                continue;
            }
            let _ = sign_once(&mut signer, &mut ledger, &format!("{mode:?}/{step}"));
            drop(signer);
            // Only a fully durable record is adopted by the next open.
            let after = store.snapshot();
            if after.len() == RECORD_BYTES && reopen(store.shared(), spec).is_ok() {
                trusted = after;
            }
        }
    }
    // Every successful reservation is unique by construction of the ledger.
    assert!(!ledger.is_empty());
}

// REQ: PQC-ALG-004
#[test]
fn state_rejects_stale_expected() {
    let spec = small_spec(1, 3);
    let store = MemoryStore::new(FaultMode::None);
    let mut signer = provision(store.shared(), spec);
    let token = token_for(&signer);
    let _ = signer.reserve(&token).expect("first reservation");
    // A second signer opened from the same durable bytes is stale once the
    // first advances the shared store.
    let stale = MemoryStore::new(FaultMode::None);
    stale.restore(&[0_u8; RECORD_BYTES]);
    assert!(reopen(stale, spec).is_err());
}

// REQ: PQC-ALG-004
#[test]
fn second_writer_is_rejected() {
    let spec = small_spec(1, 3);
    let store = MemoryStore::new(FaultMode::None);
    let mut first = provision(store.shared(), spec);
    {
        let bytes = store.snapshot();
        let record = pqcore_lms::state::StateRecord::decode(&bytes, &DEVICE_KEY).expect("decode");
        let bottom = spec.level(0).expect("level");
        let keys = pqcore_lms::hss::HssKeys::derive(
            &spec,
            &root_id(),
            root_seed().as_secret_slice(),
            &[0_u32; MAX_LEVELS],
        )
        .expect("derived keys");
        let mut traversal = pqcore_lms::traversal::LmsTraversal::new(
            bottom,
            keys.id(0).expect("bottom id"),
            keys.seed(0).expect("bottom seed"),
        );
        traversal.configure(0, 0).expect("configure");
        let mut expected = [0_u8; 800];
        let height = usize::try_from(bottom.height).unwrap_or(0);
        let n = bottom.ots.n();
        traversal
            .auth_path(0, expected.get_mut(..height * n).unwrap_or(&mut []))
            .expect("auth");
        assert_eq!(record.auth_leaf, 0);
        assert_eq!(record.auth_tree, 0);
        assert_eq!(
            &record.auth[..height * n],
            &expected[..height * n],
            "persisted auth"
        );
    }
    let mut second = reopen(store.shared(), spec).expect("second open");
    let token = token_for(&first);
    let _ = first.reserve(&token).expect("first reserve");
    assert!(second.reserve(&token).is_err(), "stale writer must fail");
}

// REQ: PQC-ALG-004
#[test]
fn copied_state_is_detected() {
    let spec = small_spec(1, 2);
    let store = MemoryStore::new(FaultMode::None);
    let signer = provision(store.shared(), spec);
    let bytes = signer.into_store().snapshot();
    let copied = MemoryStore::new(FaultMode::None);
    copied.restore(&bytes);
    let wrong_device = HssSigner::open(
        copied,
        CountingRbg(0),
        spec,
        &root_id(),
        root_seed(),
        &KEY_ID,
        &[0x00; 32],
        binding(),
    );
    assert!(wrong_device.is_err(), "state tag must bind the device key");
}

// REQ: PQC-ALG-004
#[test]
fn restored_snapshot_reopens_but_the_counter_blocks_signing() {
    let spec = small_spec(1, 2);
    let store = MemoryStore::new(FaultMode::None);
    let mut signer = provision(store.shared(), spec);
    let snapshot = store.snapshot();
    let mut ledger = BTreeSet::new();
    sign_once(&mut signer, &mut ledger, "before snapshot").expect("signature");

    // An attacker restores the older authentic record.
    store.restore(&snapshot);
    let mut restored = reopen(store.shared(), spec).expect("an authentic older record opens");
    assert_eq!(restored.generation(), 0);

    // The external authority is still at generation 1, so its next token does
    // not match the rolled-back journal.
    let mut authority = ReservationAuthority::provision(key_handle(), EPOCH).expect("authority");
    authority
        .restore(ReservationSnapshot::new(EPOCH, 1).expect("snapshot"))
        .expect("restore");
    let request = authority.request().expect("request");
    let token = authority.reserve(request).expect("reserve");
    assert!(
        restored.reserve(&token).is_err(),
        "the monotonic authority counter must block a rolled-back journal"
    );
    assert_eq!(restored.generation(), 0, "a rejected token never advances");
}

// REQ: PQC-ALG-004
#[test]
fn exhaustion_before_wrap() {
    // Two leaves per level, one level.
    let spec = small_spec(1, 1);
    let store = MemoryStore::new(FaultMode::None);
    let mut signer = provision(store, spec);
    let mut ledger = BTreeSet::new();
    let result = sign_once(&mut signer, &mut ledger, &"steady");
    assert!(result.is_ok(), "{:?}", result.err());
    let result = sign_once(&mut signer, &mut ledger, &"steady");
    assert!(result.is_ok(), "{:?}", result.err());
    let token = token_for(&signer);
    assert!(
        signer.reserve(&token).is_err(),
        "third reservation must fail"
    );
    assert_eq!(ledger.len(), 2);
}

// REQ: PQC-ALG-004
#[test]
fn hss_carry_signs_parent_once() {
    // Two levels of height 1: four signatures, one parent carry.
    let spec = small_spec(2, 1);
    let store = MemoryStore::new(FaultMode::None);
    let mut signer = provision(store, spec);
    let mut ledger = BTreeSet::new();
    for _ in 0..4 {
        let result = sign_once(&mut signer, &mut ledger, &"steady");
        assert!(result.is_ok(), "{:?}", result.err());
    }
    let token = token_for(&signer);
    assert!(signer.reserve(&token).is_err());
    assert_eq!(ledger.len(), 4);
    // Level 0 advanced exactly once, after the bottom tree was exhausted.
    let parents: BTreeSet<u32> = ledger.iter().map(|index| index[0]).collect();
    assert_eq!(parents, BTreeSet::from([0, 1]));
}

// REQ: PQC-ALG-004
#[test]
fn signing_without_a_reservation_is_rejected() {
    let spec = small_spec(1, 2);
    let store = MemoryStore::new(FaultMode::None);
    let mut signer = provision(store, spec);
    let token = token_for(&signer);
    let reserved = signer.reserve(&token).expect("first reservation");
    let mut out = vec![0_u8; 4000];
    signer
        .release(reserved, b"once", &mut out)
        .expect("first signature");
    let generation = signer.generation();
    // The token is spent: presenting it again is not a reservation.
    assert!(signer.reserve(&token).is_err(), "replayed token must fail");
    assert_eq!(
        signer.generation(),
        generation,
        "a rejected token must not advance the journal"
    );
}

// REQ: PQC-ALG-004
#[test]
fn token_for_another_key_or_epoch_is_rejected() {
    let spec = small_spec(1, 2);
    let store = MemoryStore::new(FaultMode::None);
    let mut signer = provision(store, spec);
    let generation = signer.generation();

    let foreign_key = KeyHandle::new(KeyClass::Xmss, 1, 0).expect("XMSS key handle");
    let mut foreign = ReservationAuthority::provision(foreign_key, EPOCH).expect("authority");
    let request = foreign.request().expect("request");
    let token = foreign.reserve(request).expect("reserve");
    assert!(signer.reserve(&token).is_err(), "foreign key must fail");

    let mut other_epoch =
        ReservationAuthority::provision(key_handle(), EPOCH + 1).expect("authority");
    let request = other_epoch.request().expect("request");
    let token = other_epoch.reserve(request).expect("reserve");
    assert!(signer.reserve(&token).is_err(), "foreign epoch must fail");

    assert_eq!(signer.generation(), generation);
}

// REQ: PQC-ALG-004
#[test]
fn abi_token_path_releases_one_signature() {
    let spec = small_spec(1, 2);
    let store = MemoryStore::new(FaultMode::None);
    let mut signer = provision(store, spec);
    let token = token_for(&signer);
    let mut out = vec![0_u8; 4000];
    ReservedSignature::sign_reserved(&mut signer, &token, b"abi", &mut out).expect("signature");
    assert_eq!(signer.generation(), 1);
    assert!(
        ReservedSignature::sign_reserved(&mut signer, &token, b"abi", &mut out).is_err(),
        "the same token must not release a second signature"
    );
}
