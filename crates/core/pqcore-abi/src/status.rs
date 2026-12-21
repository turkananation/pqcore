//! Canonical status classes and exhaustive per-ABI mappings.
//!
//! The four existing C ABIs number their errors differently and the numbers
//! collide: `-5` is `UNSUPPORTED` in `pqcore` but `OUT_OF_RANGE` in
//! `pqverify`, `pqforge_hal`, and `pqfoundry`; `-7` is `INVALID_STATE` in
//! `pqcore`, `SAMPLING_EXHAUSTED` in `pqverify`, and `AUTHENTICATION_FAILED` in
//! `pqfoundry`. Translation is therefore **by semantic class, never by
//! number**.
//!
//! Each native table below is the authoritative mapping for one ABI. Native
//! codes stay unchanged in their own ABI; this crate only classifies them.

/// Canonical status class shared across the stack.
///
/// Numeric values are stable and are deliberately **positive**: no value can
/// be confused with a native ABI code, all of which are zero or negative.
/// These values are class identifiers, not replacement wire codes.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Operation completed successfully.
    Ok = 0,
    /// A caller-supplied argument failed validation.
    InvalidArgument = 1,
    /// The operation is not valid for the current lifecycle or object state.
    InvalidState = 2,
    /// A buffer or encoding has the wrong length.
    Length = 3,
    /// A value is outside its permitted range.
    Range = 4,
    /// Checked arithmetic overflowed.
    Overflow = 5,
    /// The operation or algorithm is not supported.
    Unsupported = 6,
    /// Authentication or signature verification failed.
    Unauthenticated = 7,
    /// A replay was detected.
    Replay = 8,
    /// A rollback was detected.
    Rollback = 9,
    /// A policy, quorum, or authorization requirement was not met.
    Policy = 10,
    /// A finite resource (index space, samples) is exhausted.
    Exhausted = 11,
    /// The operation was interrupted.
    Interrupted = 12,
    /// The entropy source failed.
    Entropy = 13,
    /// A self-test failed.
    SelfTest = 14,
    /// An integrity check failed.
    Integrity = 15,
    /// An internal invariant was violated.
    Internal = 16,
}

impl Status {
    /// Returns the stable numeric class identifier.
    pub const fn value(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::InvalidArgument => 1,
            Self::InvalidState => 2,
            Self::Length => 3,
            Self::Range => 4,
            Self::Overflow => 5,
            Self::Unsupported => 6,
            Self::Unauthenticated => 7,
            Self::Replay => 8,
            Self::Rollback => 9,
            Self::Policy => 10,
            Self::Exhausted => 11,
            Self::Interrupted => 12,
            Self::Entropy => 13,
            Self::SelfTest => 14,
            Self::Integrity => 15,
            Self::Internal => 16,
        }
    }

    /// Decodes a canonical numeric value.
    ///
    /// Native negative ABI codes are not canonical values and return `None`.
    pub const fn from_value(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::InvalidArgument),
            2 => Some(Self::InvalidState),
            3 => Some(Self::Length),
            4 => Some(Self::Range),
            5 => Some(Self::Overflow),
            6 => Some(Self::Unsupported),
            7 => Some(Self::Unauthenticated),
            8 => Some(Self::Replay),
            9 => Some(Self::Rollback),
            10 => Some(Self::Policy),
            11 => Some(Self::Exhausted),
            12 => Some(Self::Interrupted),
            13 => Some(Self::Entropy),
            14 => Some(Self::SelfTest),
            15 => Some(Self::Integrity),
            16 => Some(Self::Internal),
            _ => None,
        }
    }

    /// Returns a stable short name for logs and documentation.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::InvalidArgument => "invalid-argument",
            Self::InvalidState => "invalid-state",
            Self::Length => "length",
            Self::Range => "range",
            Self::Overflow => "overflow",
            Self::Unsupported => "unsupported",
            Self::Unauthenticated => "unauthenticated",
            Self::Replay => "replay",
            Self::Rollback => "rollback",
            Self::Policy => "policy",
            Self::Exhausted => "exhausted",
            Self::Interrupted => "interrupted",
            Self::Entropy => "entropy",
            Self::SelfTest => "self-test",
            Self::Integrity => "integrity",
            Self::Internal => "internal",
        }
    }

    /// Returns `true` for [`Status::Ok`].
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    /// Returns `true` for every non-success class.
    pub const fn is_failure(self) -> bool {
        !self.is_ok()
    }
}

/// One of the four C ABI surfaces that own a native status numbering.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Host {
    /// `pqcore.h`, `pqcore_error_t`.
    Pqcore = 1,
    /// `pqverify.h`, `pqverify_error_t`.
    Pqverify = 2,
    /// `pqforge_hal.h`, `pqforge_error_t`.
    PqforgeHal = 3,
    /// `pqfoundry.h`, `pqfoundry_error_t`.
    Pqfoundry = 4,
}

impl Host {
    /// Returns a stable short name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pqcore => "pqcore",
            Self::Pqverify => "pqverify",
            Self::PqforgeHal => "pqforge-hal",
            Self::Pqfoundry => "pqfoundry",
        }
    }
}

/// One native status code and its canonical class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeStatus {
    /// Owning ABI.
    pub host: Host,
    /// Native numeric code, unchanged in the owning ABI.
    pub native: i32,
    /// Canonical class used for cross-layer decisions.
    pub canonical: Status,
}

impl NativeStatus {
    /// Creates a table row.
    pub const fn new(host: Host, native: i32, canonical: Status) -> Self {
        Self {
            host,
            native,
            canonical,
        }
    }
}

/// Native `pqcore` statuses.
pub const PQCORE_NATIVE_STATUS: &[NativeStatus] = &[
    NativeStatus::new(Host::Pqcore, 0, Status::Ok),
    NativeStatus::new(Host::Pqcore, -1, Status::InvalidArgument),
    NativeStatus::new(Host::Pqcore, -2, Status::Length),
    NativeStatus::new(Host::Pqcore, -3, Status::Range),
    NativeStatus::new(Host::Pqcore, -4, Status::Overflow),
    NativeStatus::new(Host::Pqcore, -5, Status::Unsupported),
    NativeStatus::new(Host::Pqcore, -6, Status::InvalidState),
    NativeStatus::new(Host::Pqcore, -7, Status::InvalidState),
    NativeStatus::new(Host::Pqcore, -8, Status::SelfTest),
    NativeStatus::new(Host::Pqcore, -9, Status::Integrity),
    NativeStatus::new(Host::Pqcore, -10, Status::Entropy),
    NativeStatus::new(Host::Pqcore, -11, Status::Unauthenticated),
    NativeStatus::new(Host::Pqcore, -12, Status::Internal),
];

/// Native `pqverify` statuses.
pub const PQVERIFY_NATIVE_STATUS: &[NativeStatus] = &[
    NativeStatus::new(Host::Pqverify, 0, Status::Ok),
    NativeStatus::new(Host::Pqverify, -1, Status::InvalidArgument),
    NativeStatus::new(Host::Pqverify, -2, Status::InvalidState),
    NativeStatus::new(Host::Pqverify, -4, Status::Length),
    NativeStatus::new(Host::Pqverify, -5, Status::Range),
    NativeStatus::new(Host::Pqverify, -6, Status::Overflow),
    NativeStatus::new(Host::Pqverify, -7, Status::Exhausted),
    NativeStatus::new(Host::Pqverify, -16, Status::Unsupported),
    NativeStatus::new(Host::Pqverify, -18, Status::Internal),
];

/// Native `pqforge_hal` statuses.
pub const PQFORGE_HAL_NATIVE_STATUS: &[NativeStatus] = &[
    NativeStatus::new(Host::PqforgeHal, 0, Status::Ok),
    NativeStatus::new(Host::PqforgeHal, -1, Status::InvalidArgument),
    NativeStatus::new(Host::PqforgeHal, -2, Status::InvalidState),
    NativeStatus::new(Host::PqforgeHal, -4, Status::Length),
    NativeStatus::new(Host::PqforgeHal, -5, Status::Range),
    NativeStatus::new(Host::PqforgeHal, -6, Status::Overflow),
    NativeStatus::new(Host::PqforgeHal, -16, Status::Unsupported),
    NativeStatus::new(Host::PqforgeHal, -18, Status::Internal),
];

/// Native `pqfoundry` statuses.
pub const PQFOUNDRY_NATIVE_STATUS: &[NativeStatus] = &[
    NativeStatus::new(Host::Pqfoundry, 0, Status::Ok),
    NativeStatus::new(Host::Pqfoundry, -1, Status::InvalidArgument),
    NativeStatus::new(Host::Pqfoundry, -2, Status::InvalidState),
    NativeStatus::new(Host::Pqfoundry, -4, Status::Length),
    NativeStatus::new(Host::Pqfoundry, -5, Status::Range),
    NativeStatus::new(Host::Pqfoundry, -6, Status::Overflow),
    NativeStatus::new(Host::Pqfoundry, -7, Status::Unauthenticated),
    NativeStatus::new(Host::Pqfoundry, -8, Status::Replay),
    NativeStatus::new(Host::Pqfoundry, -9, Status::Rollback),
    NativeStatus::new(Host::Pqfoundry, -10, Status::Policy),
    NativeStatus::new(Host::Pqfoundry, -11, Status::Exhausted),
    NativeStatus::new(Host::Pqfoundry, -12, Status::Policy),
    NativeStatus::new(Host::Pqfoundry, -13, Status::Interrupted),
    NativeStatus::new(Host::Pqfoundry, -16, Status::Unsupported),
    NativeStatus::new(Host::Pqfoundry, -18, Status::Internal),
];

/// Canonicalizes a `pqcore` native status.
///
/// `pqcore` has no separate "not initialized" class; `-6` maps to
/// [`Status::InvalidState`] because the object cannot serve the request.
pub const fn from_pqcore(native: i32) -> Option<Status> {
    match native {
        0 => Some(Status::Ok),
        -1 => Some(Status::InvalidArgument),
        -2 => Some(Status::Length),
        -3 => Some(Status::Range),
        -4 => Some(Status::Overflow),
        -5 => Some(Status::Unsupported),
        -6 => Some(Status::InvalidState),
        -7 => Some(Status::InvalidState),
        -8 => Some(Status::SelfTest),
        -9 => Some(Status::Integrity),
        -10 => Some(Status::Entropy),
        -11 => Some(Status::Unauthenticated),
        -12 => Some(Status::Internal),
        _ => None,
    }
}

/// Canonicalizes a `pqverify` native status.
pub const fn from_pqverify(native: i32) -> Option<Status> {
    match native {
        0 => Some(Status::Ok),
        -1 => Some(Status::InvalidArgument),
        -2 => Some(Status::InvalidState),
        -4 => Some(Status::Length),
        -5 => Some(Status::Range),
        -6 => Some(Status::Overflow),
        -7 => Some(Status::Exhausted),
        -16 => Some(Status::Unsupported),
        -18 => Some(Status::Internal),
        _ => None,
    }
}

/// Canonicalizes a `pqforge_hal` native status.
pub const fn from_pqforge_hal(native: i32) -> Option<Status> {
    match native {
        0 => Some(Status::Ok),
        -1 => Some(Status::InvalidArgument),
        -2 => Some(Status::InvalidState),
        -4 => Some(Status::Length),
        -5 => Some(Status::Range),
        -6 => Some(Status::Overflow),
        -16 => Some(Status::Unsupported),
        -18 => Some(Status::Internal),
        _ => None,
    }
}

/// Canonicalizes a `pqfoundry` native status.
///
/// `QUORUM_NOT_MET` (`-10`) maps to [`Status::Policy`]: the approval policy was
/// not satisfied. It is not an authentication failure of the request itself.
pub const fn from_pqfoundry(native: i32) -> Option<Status> {
    match native {
        0 => Some(Status::Ok),
        -1 => Some(Status::InvalidArgument),
        -2 => Some(Status::InvalidState),
        -4 => Some(Status::Length),
        -5 => Some(Status::Range),
        -6 => Some(Status::Overflow),
        -7 => Some(Status::Unauthenticated),
        -8 => Some(Status::Replay),
        -9 => Some(Status::Rollback),
        -10 => Some(Status::Policy),
        -11 => Some(Status::Exhausted),
        -12 => Some(Status::Policy),
        -13 => Some(Status::Interrupted),
        -16 => Some(Status::Unsupported),
        -18 => Some(Status::Internal),
        _ => None,
    }
}

/// Canonicalizes a native status from any host.
pub const fn canon_from_host(host: Host, native: i32) -> Option<Status> {
    match host {
        Host::Pqcore => from_pqcore(native),
        Host::Pqverify => from_pqverify(native),
        Host::PqforgeHal => from_pqforge_hal(native),
        Host::Pqfoundry => from_pqfoundry(native),
    }
}
