//! Common error type for pqcore crates.

/// Library-level error.
///
/// Most public cryptographic operations are designed to be infallible
/// (especially decapsulation / verification paths that must stay
/// constant-time). Errors are therefore reserved for:
/// - invalid public parameters / key sizes
/// - RNG failures
/// - self-test / FIPS module failures
/// - programming errors that are not secret-dependent
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input length or format was invalid (public information).
    InvalidLength,
    /// Key or ciphertext failed a public validity check.
    InvalidKey,
    /// Random number generator failed to provide the requested entropy.
    Rng,
    /// A required self-test (POST / CAST) failed.
    SelfTest,
    /// The cryptographic module is not in the operational / approved state.
    ModuleState,
    /// Generic failure (should be rare in the public API).
    Other,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidLength => write!(f, "invalid length"),
            Error::InvalidKey => write!(f, "invalid key or ciphertext"),
            Error::Rng => write!(f, "RNG failure"),
            Error::SelfTest => write!(f, "self-test failure"),
            Error::ModuleState => write!(f, "module not in operational state"),
            Error::Other => write!(f, "other error"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// Convenient result alias.
pub type Result<T> = core::result::Result<T, Error>;
