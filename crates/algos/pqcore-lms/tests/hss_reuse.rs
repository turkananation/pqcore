//! P0 regression: one LM-OTS key must never sign two digests.
//!
//! Two levels of height 1, all four messages of the hierarchy. For every
//! level of every signature, record `(I, leaf)` and the LM-OTS digest that key
//! signed (the digest includes `C`). Assert:
//!
//! 1. one `(I, leaf)` maps to exactly one digest, and
//! 2. the two bottom trees (one per top-level leaf) have different public keys.
//!
//! This is the regression test for the v2 signer: it failed before the parent
//! signature cache and the per-parent tree derivation were added.

#![cfg(feature = "signing")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use pqcore_abi::{
    KeyClass, KeyHandle, ReservationAuthority, ReservationSnapshot, ReservationToken,
};
use pqcore_lms::hash::hash_parts;
use pqcore_lms::hss::{self, HssKeys, HssSpec, MAX_LEVELS};
use pqcore_lms::lmots::D_MESG;
use pqcore_lms::lms::tree_params;
use pqcore_lms::params::{LmOtsParams, LmsHash, LmsSpec};
use pqcore_lms::state::{HssSigner, ReservationBinding, StatefulSigner};
use pqcore_secret::SecretBytes;
use pqcore_types::traits::{Rbg, StateStore};
use pqcore_types::{Error, Result};

#[derive(Clone)]
struct MemoryStore {
    bytes: Rc<RefCell<Vec<u8>>>,
}

impl MemoryStore {
    fn new() -> Self {
        Self {
            bytes: Rc::new(RefCell::new(Vec::new())),
        }
    }
}

impl StateStore for MemoryStore {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        let data = self.bytes.borrow();
        let length = data.len().min(out.len());
        out[..length].copy_from_slice(&data[..length]);
        Ok(length)
    }

    fn advance(&mut self, expected: &[u8], next: &[u8]) -> Result<()> {
        let mut data = self.bytes.borrow_mut();
        if !expected.is_empty() && data.as_slice() != expected {
            return Err(Error::invalid_state(1));
        }
        *data = next.to_vec();
        Ok(())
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

fn small_spec() -> HssSpec {
    let level = LmsSpec {
        ots: LmOtsParams::new(LmsHash::Sha256, 8),
        ots_typecode: 0x04,
        lms_typecode: 0x05,
        height: 1,
    };
    HssSpec::new(&[level; 2]).expect("two-level HSS spec")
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

fn token_for(signer: &HssSigner<MemoryStore, CountingRbg>) -> ReservationToken {
    let mut authority = ReservationAuthority::provision(key_handle(), EPOCH).expect("authority");
    authority
        .restore(ReservationSnapshot::new(EPOCH, signer.generation()).expect("snapshot"))
        .expect("restore");
    let request = authority.request().expect("request");
    authority.reserve(request).expect("reserve")
}

#[derive(Debug)]
struct Observation {
    level: usize,
    id: [u8; 16],
    q: u32,
    message: Vec<u8>,
    digest: Vec<u8>,
}

/// Records `(level, I, q, digest)` for every LMS level of one HSS signature.
fn observe(
    signature: &[u8],
    spec: &HssSpec,
    index: &[u32; MAX_LEVELS],
    message: &[u8],
) -> Vec<Observation> {
    let keys = HssKeys::derive(spec, &root_id(), root_seed().as_secret_slice(), index)
        .expect("derived keys");
    let mut observations = Vec::new();
    let mut offset = 4_usize; // u32 Nspk
    for level in 0..spec.levels() {
        let current = spec.level(level).expect("level spec");
        let sig_len = tree_params(current).signature_bytes();
        let lms_sig = &signature[offset..offset + sig_len];
        offset += sig_len;
        let message_for_level: Vec<u8> = if level + 1 == spec.levels() {
            message.to_vec()
        } else {
            let next = spec.level(level + 1).expect("next spec");
            let pub_len = tree_params(next).public_key_bytes();
            let child = signature[offset..offset + pub_len].to_vec();
            offset += pub_len;
            child
        };
        let id = *keys.id(level).expect("level id");
        let n = current.ots.n();
        let q = u32::from_be_bytes([lms_sig[0], lms_sig[1], lms_sig[2], lms_sig[3]]);
        let c = &lms_sig[8..8 + n];
        let mut digest = vec![0_u8; n];
        hash_parts(
            current.ots.hash(),
            &[
                &id,
                &q.to_be_bytes(),
                &D_MESG.to_be_bytes(),
                c,
                &message_for_level,
            ],
            &mut digest,
        )
        .expect("digest");
        observations.push(Observation {
            level,
            id,
            q,
            message: message_for_level,
            digest,
        });
    }
    observations
}

#[test]
fn one_ots_key_never_signs_two_digests() {
    let spec = small_spec();
    let mut signer = HssSigner::provision(
        MemoryStore::new(),
        CountingRbg(0),
        spec,
        &root_id(),
        root_seed(),
        &KEY_ID,
        &DEVICE_KEY,
        binding(),
    )
    .expect("provision");

    let messages: [&[u8]; 4] = [b"m00", b"m01", b"m10", b"m11"];
    let mut digests: BTreeMap<([u8; 16], u32), BTreeSet<Vec<u8>>> = BTreeMap::new();
    // Bottom public key per top-level leaf: level-0 signs it, level 1 embeds it.
    let mut bottom_keys: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut bottom_ids: BTreeMap<u32, [u8; 16]> = BTreeMap::new();

    for (round, message) in messages.iter().enumerate() {
        let token = token_for(&signer);
        let reserved = signer.reserve(&token).expect("reserve");
        let index = *reserved.index();
        let parent = index[0];
        let mut out = vec![0_u8; hss::signature_bytes(&spec).expect("sig length")];
        signer
            .release(reserved, message, &mut out)
            .expect("release");
        for observation in observe(&out, &spec, &index, message) {
            digests
                .entry((observation.id, observation.q))
                .or_default()
                .insert(observation.digest);
            if observation.level == 1 {
                bottom_ids.insert(parent, observation.id);
            } else {
                bottom_keys.insert(parent, observation.message.clone());
            }
        }
        assert!(round < 4);
    }

    for ((key_id, q), seen) in &digests {
        assert_eq!(
            seen.len(),
            1,
            "OTS key (I={:02x?}, q={q}) signed {} distinct digests",
            &key_id[..4],
            seen.len()
        );
    }
    // The two bottom trees must be distinct: different I and different public key.
    assert_ne!(
        bottom_ids.get(&0),
        bottom_ids.get(&1),
        "bottom tree identifier repeats across parent leaves"
    );
    assert_ne!(
        bottom_keys.get(&0),
        bottom_keys.get(&1),
        "bottom tree public key repeats across parent leaves"
    );
}
