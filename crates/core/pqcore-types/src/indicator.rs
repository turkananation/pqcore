//! Approved-service indicator returned by every module service.

/// Whether a service is approved for use in the module's approved mode.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceIndicator {
    /// The service uses an approved algorithm in an approved mode.
    Approved = 0,
    /// The service is outside the approved mode, for example an experimental
    /// algorithm or a hardware-restricted operation.
    NonApproved = 1,
}

impl ServiceIndicator {
    /// Returns `true` for [`ServiceIndicator::Approved`].
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::Approved)
    }

    /// Returns the wire value.
    pub const fn raw(self) -> u8 {
        match self {
            Self::Approved => 0,
            Self::NonApproved => 1,
        }
    }
}
