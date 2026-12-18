//! Generated algorithm registry tables.
//!
//! `registry/algorithms.toml` is the single source of truth; `generated.rs` is
//! produced by `cargo xtask registry-generate` and checked for freshness by
//! `cargo xtask registry-check`. This crate performs no I/O and holds no policy
//! beyond decoding the generated rows.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

#[cfg(test)]
extern crate std;

/// Generated tables from the registry.
pub mod generated;

use pqcore_types::AlgId;

/// Algorithm family kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlgorithmKind {
    /// Key encapsulation mechanism.
    Kem = 0,
    /// Digital signature.
    Signature = 1,
    /// Stateful hash-based signature.
    StatefulSignature = 2,
    /// Fixed-output hash.
    Hash = 3,
    /// Message authentication code.
    Mac = 4,
    /// Extendable-output function.
    Xof = 5,
    /// Deterministic random bit generator.
    Drbg = 6,
}

impl AlgorithmKind {
    /// Returns the registry text name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kem => "kem",
            Self::Signature => "signature",
            Self::StatefulSignature => "stateful-signature",
            Self::Hash => "hash",
            Self::Mac => "mac",
            Self::Xof => "xof",
            Self::Drbg => "drbg",
        }
    }
}

/// Approval status of this module's implementation.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalStatus {
    /// Approved with committed evidence.
    Approved = 0,
    /// Approved subject to a named condition.
    ApprovedConditional = 1,
    /// No approval evidence yet.
    Draft = 2,
    /// Explicitly outside the approved mode.
    NonApproved = 3,
}

impl ApprovalStatus {
    /// Returns `true` only for [`ApprovalStatus::Approved`].
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::Approved)
    }
}

/// One generated registry row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlgorithmEntry {
    /// Registry text identifier.
    pub id: &'static str,
    /// Opaque numeric identifier.
    pub algorithm_id: AlgId,
    /// Algorithm family kind.
    pub kind: AlgorithmKind,
    /// Standard or specification.
    pub standard: &'static str,
    /// NIST security category, or zero when not asserted.
    pub security_category: u8,
    /// Evidence-backed approval status.
    pub approval: ApprovalStatus,
    /// Evidence file paths.
    pub evidence: &'static [&'static str],
    /// CAVP certificate reference, or empty.
    pub cavp_cert: &'static str,
}

impl AlgorithmEntry {
    /// Returns `true` when this row is approved.
    pub const fn is_approved(&self) -> bool {
        self.approval.is_approved()
    }
}

pub use generated::ALGORITHMS;

/// Finds a row by text id.
pub fn find(id: &str) -> Option<&'static AlgorithmEntry> {
    ALGORITHMS.iter().find(|entry| entry.id == id)
}

/// Finds a row by numeric id.
pub fn find_by_id(algorithm_id: AlgId) -> Option<&'static AlgorithmEntry> {
    ALGORITHMS
        .iter()
        .find(|entry| entry.algorithm_id == algorithm_id)
}

/// Returns `true` when the numeric id is registered and approved.
pub fn is_approved(algorithm_id: AlgId) -> bool {
    match find_by_id(algorithm_id) {
        Some(entry) => entry.is_approved(),
        None => false,
    }
}

/// Counts approved rows.
pub fn approved_count() -> usize {
    ALGORITHMS
        .iter()
        .filter(|entry| entry.is_approved())
        .count()
}

#[cfg(test)]
mod tests;
