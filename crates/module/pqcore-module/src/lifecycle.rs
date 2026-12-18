//! Module lifecycle states.
//!
//! The runtime state machine is mirrored by the typestate service view: only
//! [`crate::Operational`] exposes approved-mode services.

/// Runtime lifecycle state (PQC-FIPS-002).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleState {
    /// No integrity check has run.
    Uninitialized = 0,
    /// Integrity check and self-tests are in progress.
    SelfTesting = 1,
    /// Services are available.
    Operational = 2,
    /// A failure is latched; no service is available.
    Error = 3,
}

impl LifecycleState {
    /// Returns the stable C ABI value.
    pub const fn raw(self) -> u8 {
        match self {
            Self::Uninitialized => 0,
            Self::SelfTesting => 1,
            Self::Operational => 2,
            Self::Error => 3,
        }
    }

    /// Returns the documentation name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::SelfTesting => "self-testing",
            Self::Operational => "operational",
            Self::Error => "error",
        }
    }

    /// Returns `true` only for [`LifecycleState::Operational`].
    pub const fn is_operational(self) -> bool {
        matches!(self, Self::Operational)
    }
}
