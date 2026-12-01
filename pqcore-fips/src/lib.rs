//! FIPS 140-3 oriented support for the pqcore cryptographic module.
//!
//! This crate will eventually provide:
//! - Module state machine (Power-on → Self-Test → Operational / Error)
//! - Pre-operational self-tests (POST) and Conditional Algorithm Self-Tests (CASTs)
//! - Approved-mode indicator
//! - CSP zeroization helpers already present in pqcore-common
//!
//! Status: scaffold only. No actual self-tests or CMVP claims yet.

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

use core::sync::atomic::{AtomicU8, Ordering};
use pqcore_common::error::Result;

/// Module operational state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ModuleState {
    /// Module has not yet been initialized / self-tested.
    Uninitialized = 0,
    /// Self-tests are running.
    SelfTest = 1,
    /// Module is operational and may perform approved services.
    Operational = 2,
    /// A self-test or integrity check failed; services are inhibited.
    Error = 3,
}

static MODULE_STATE: AtomicU8 = AtomicU8::new(ModuleState::Uninitialized as u8);

/// Return the current module state.
pub fn state() -> ModuleState {
    match MODULE_STATE.load(Ordering::SeqCst) {
        0 => ModuleState::Uninitialized,
        1 => ModuleState::SelfTest,
        2 => ModuleState::Operational,
        _ => ModuleState::Error,
    }
}

/// Returns true if the module is currently in the Operational state.
pub fn is_operational() -> bool {
    state() == ModuleState::Operational
}

/// Run pre-operational self-tests (placeholder).
///
/// On success the module transitions to Operational.
/// On failure it transitions to Error and returns `Err(Error::SelfTest)`.
pub fn run_post() -> Result<()> {
    MODULE_STATE.store(ModuleState::SelfTest as u8, Ordering::SeqCst);

    // TODO: real KAT / CAST execution for ML-KEM, ML-DSA, hashes, etc.
    // For now we succeed so the rest of the scaffold remains usable.

    MODULE_STATE.store(ModuleState::Operational as u8, Ordering::SeqCst);
    Ok(())
}

/// Explicitly put the module into the Error state (e.g. after detecting a fault).
pub fn enter_error_state() {
    MODULE_STATE.store(ModuleState::Error as u8, Ordering::SeqCst);
}
