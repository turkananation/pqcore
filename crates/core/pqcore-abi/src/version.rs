//! Shared ABI version and compatibility rule.
//!
//! Each C header keeps its own integer ABI version (all are 1 today). This
//! constant versions the *shared contracts* in this crate: the key-handle
//! encoding, the canonical status values, the reservation protocol, and the
//! entropy callback shape.
//!
//! # Compatibility rule
//!
//! - Adding an exported function or a new native-status row is additive and
//!   does **not** bump the version.
//! - Changing a struct layout, a canonical numeric value, a bit field, or the
//!   meaning of an existing value **does** bump the version.
//! - A consumer and a producer are compatible only when both report the same
//!   version. There is no minor field to negotiate, so a mismatch is rejected
//!   rather than guessed. The N-1 rule applies to native headers, not to this
//!   shared contract.

/// Version of the shared ABI contracts in this crate.
pub const ABI_VERSION: u32 = 1;

/// Result of comparing a peer's reported version with [`ABI_VERSION`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Compatibility {
    /// The peer reports the same version.
    Compatible = 0,
    /// The peer reports a different version.
    Incompatible = 1,
}

impl Compatibility {
    /// Returns `true` for [`Compatibility::Compatible`].
    pub const fn is_compatible(self) -> bool {
        matches!(self, Self::Compatible)
    }
}

/// Checks a peer's reported shared ABI version.
///
/// Returns [`Compatibility::Compatible`] only when `peer` equals
/// [`ABI_VERSION`]; see the [module documentation](self) for why there is no
/// range negotiation.
pub const fn check_compatibility(peer: u32) -> Compatibility {
    if peer == ABI_VERSION {
        Compatibility::Compatible
    } else {
        Compatibility::Incompatible
    }
}
