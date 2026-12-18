//! Parameter-set metadata shared by every algorithm family.

use crate::alg_id::AlgId;

/// Compile-time metadata for one parameter set.
///
/// Implemented by marker types in algorithm crates. Sizes are byte lengths of
/// the canonical encodings; zero means the size is not asserted yet, and a
/// security category of zero means no category is asserted.
pub trait ParameterSet {
    /// Registry identifier.
    const ALG_ID: AlgId;
    /// Human-readable parameter-set name.
    const NAME: &'static str;
    /// NIST security category, or zero when not asserted.
    const SECURITY_CATEGORY: u8;
    /// Encoded public-key size in bytes.
    const PUBLIC_KEY_BYTES: usize;
    /// Encoded secret-key size in bytes.
    const SECRET_KEY_BYTES: usize;
}
