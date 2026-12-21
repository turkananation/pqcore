//! State-reuse and crash-consistency tests for the XMSS signer.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use pqcore_types::traits::{Rbg, StateStore};
use pqcore_types::{Error, Result};
use pqcore_xmss::params::{XmssHash, XmssSpec};
use pqcore_xmss::state::{RECORD_BYTES, StatefulSigner, XmssSigner};
use pqcore_xmss::xmss::SecretKey;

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

const KEY_ID: [u8; 32] = [0x11; 32];
const DEVICE_KEY: [u8; 32] = [0x22; 32];

fn spec() -> XmssSpec {
    XmssSpec::new(0x01, XmssHash::Sha2_256, 3, 1)
}

fn key() -> SecretKey {
    SecretKey::new(0, &[0x33; 32], &[0x44; 32], &[0x55; 32], &[0x66; 32])
}

fn provision(store: MemoryStore) -> XmssSigner<MemoryStore, CountingRbg> {
    XmssSigner::provision(store, CountingRbg(0), spec(), key(), &KEY_ID, &DEVICE_KEY)
        .expect("provision")
}

fn reopen(store: MemoryStore) -> Result<XmssSigner<MemoryStore, CountingRbg>> {
    XmssSigner::open(store, CountingRbg(0), spec(), key(), &KEY_ID, &DEVICE_KEY)
}

fn sign_once(
    signer: &mut XmssSigner<MemoryStore, CountingRbg>,
    ledger: &mut BTreeSet<u64>,
) -> Result<()> {
    let reserved = signer.reserve()?;
    let index = reserved.index();
    let mut out = vec![0_u8; spec().signature_bytes()];
    signer.sign_reserved(reserved, b"crash", &mut out)?;
    assert!(ledger.insert(index), "released index {index} twice");
    Ok(())
}

// REQ: PQC-ALG-004
#[test]
fn state_never_reuses_under_crash() {
    let base = MemoryStore::new(FaultMode::None);
    let signer = provision(base.shared());
    let mut trusted = signer.into_store().snapshot();
    let mut ledger = BTreeSet::new();
    let modes = [
        FaultMode::None,
        FaultMode::FailBeforeWrite,
        FaultMode::FailAfterWrite,
        FaultMode::Torn(0),
        FaultMode::Torn(16),
        FaultMode::Torn(64),
        FaultMode::Torn(70),
        FaultMode::Torn(200),
        FaultMode::Torn(500),
        FaultMode::Torn(RECORD_BYTES - 1),
    ];
    for mode in modes {
        for step in 0..16 {
            let store = MemoryStore::new(mode);
            store.restore(&trusted);
            let mut signer = match reopen(store.shared()) {
                Ok(value) => value,
                Err(_) => break,
            };
            if step % 5 == 4 {
                let reserved = match signer.reserve() {
                    Ok(value) => value,
                    Err(_) => break,
                };
                let burned = reserved.index();
                drop(reserved);
                let mut second = reopen(store.shared()).expect("reopen");
                if let Ok(reserved) = second.reserve() {
                    let index = reserved.index();
                    let mut out = vec![0_u8; spec().signature_bytes()];
                    if second.sign_reserved(reserved, b"crash", &mut out).is_ok() {
                        assert_ne!(index, burned);
                        assert!(ledger.insert(index));
                    }
                }
            } else {
                let _ = sign_once(&mut signer, &mut ledger);
            }
            drop(signer);
            let after = store.snapshot();
            if after.len() == RECORD_BYTES && reopen(store.shared()).is_ok() {
                trusted = after;
            }
        }
    }
    assert!(!ledger.is_empty());
}

// REQ: PQC-ALG-004
#[test]
fn second_writer_is_rejected() {
    let store = MemoryStore::new(FaultMode::None);
    let mut first = provision(store.shared());
    let mut second = reopen(store.shared()).expect("second open");
    let _ = first.reserve().expect("first reserve");
    assert!(second.reserve().is_err());
}

// REQ: PQC-ALG-004
#[test]
fn copied_state_is_detected() {
    let store = MemoryStore::new(FaultMode::None);
    let signer = provision(store.shared());
    let bytes = signer.into_store().snapshot();
    let copied = MemoryStore::new(FaultMode::None);
    copied.restore(&bytes);
    assert!(
        XmssSigner::open(copied, CountingRbg(0), spec(), key(), &KEY_ID, &[0x99; 32],).is_err()
    );
}

// REQ: PQC-ALG-004
#[test]
fn exhaustion_before_wrap() {
    let store = MemoryStore::new(FaultMode::None);
    let mut signer = provision(store);
    let mut ledger = BTreeSet::new();
    for _ in 0..8 {
        assert!(sign_once(&mut signer, &mut ledger).is_ok());
    }
    assert!(signer.reserve().is_err());
    assert_eq!(ledger.len(), 8);
    assert_eq!(
        ledger.iter().copied().collect::<Vec<_>>(),
        (0..8).collect::<Vec<_>>()
    );
}
