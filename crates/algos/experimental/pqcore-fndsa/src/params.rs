//! FN-DSA parameter sets and size metadata.
//!
//! The values follow Falcon v1.2 for the two degrees the registry names.
//! FIPS 206 is not public, so everything FIPS-specific is marked provisional;
//! nothing here asserts a security category.

use pqcore_types::{AlgId, ParameterSet};

/// Maximum bit width of `f` and `g` coefficients, from the Falcon reference
/// tables (indexed by `logn`).
pub const fn max_fg_bits(logn: u32) -> u8 {
    match logn {
        1..=5 => 8,
        6 | 7 => 7,
        8 | 9 => 6,
        10 => 5,
        _ => 0,
    }
}

/// Maximum bit width of a signature coefficient (indexed by `logn`).
pub const fn max_sig_bits(logn: u32) -> u8 {
    match logn {
        1 => 10,
        2 | 3 => 11,
        4..=10 => 12,
        _ => 0,
    }
}

/// Parameters of one FN-DSA degree.
///
/// The ring is `Z_q[x]/(x^N + 1)` with `N = 2^LOGN` and `q = 12289`.
pub trait FnDsaParams: ParameterSet + Sized {
    /// Base-2 logarithm of the ring degree.
    const LOGN: u32;
    /// Ring degree `2^LOGN`.
    const N: usize;
    /// Modulus.
    const Q: u16 = 12_289;
    /// Nominal Gaussian parameter (scaled by 1000 for documentation).
    const SIGMA_MILLI: u32;
    /// Inclusive squared-norm bound `floor(beta^2)`.
    const BETA_SQUARED: u32;
    /// Encoded public key length.
    const PK_BYTES: usize;
    /// Encoded secret key length.
    const SK_BYTES: usize;
    /// Fixed-length padded signature length.
    const PADDED_SIG_BYTES: usize;
    /// Theoretical maximum compressed signature length.
    const COMPRESSED_MAX_BYTES: usize;
    /// Constant-time signature length (variable-length format, padded to a
    /// fixed size by the reference API).
    const CT_SIG_BYTES: usize;
    /// Maximum bit width of `f` and `g` coefficients.
    const MAX_FG_BITS: u8;
    /// Maximum bit width of `F` and `G` coefficients.
    const MAX_FG_LARGE_BITS: u8 = 8;
    /// Maximum bit width of a signature coefficient.
    const MAX_SIG_BITS: u8;
}

/// FN-DSA-512 (Falcon-512), registry id 21.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FnDsa512;

impl ParameterSet for FnDsa512 {
    const ALG_ID: AlgId = AlgId::from_registry(21);
    const NAME: &'static str = "FN-DSA-512";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 897;
    const SECRET_KEY_BYTES: usize = 1281;
}

impl FnDsaParams for FnDsa512 {
    const LOGN: u32 = 9;
    const N: usize = 512;
    const SIGMA_MILLI: u32 = 165_736;
    const BETA_SQUARED: u32 = 34_034_726;
    const PK_BYTES: usize = 897;
    const SK_BYTES: usize = 1281;
    const PADDED_SIG_BYTES: usize = 666;
    const COMPRESSED_MAX_BYTES: usize = 752;
    const CT_SIG_BYTES: usize = 809;
    const MAX_FG_BITS: u8 = max_fg_bits(Self::LOGN);
    const MAX_SIG_BITS: u8 = max_sig_bits(Self::LOGN);
}

/// FN-DSA-1024 (Falcon-1024), registry id 22.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FnDsa1024;

impl ParameterSet for FnDsa1024 {
    const ALG_ID: AlgId = AlgId::from_registry(22);
    const NAME: &'static str = "FN-DSA-1024";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 1793;
    const SECRET_KEY_BYTES: usize = 2305;
}

impl FnDsaParams for FnDsa1024 {
    const LOGN: u32 = 10;
    const N: usize = 1024;
    const SIGMA_MILLI: u32 = 168_388;
    const BETA_SQUARED: u32 = 70_265_242;
    const PK_BYTES: usize = 1793;
    const SK_BYTES: usize = 2305;
    const PADDED_SIG_BYTES: usize = 1280;
    const COMPRESSED_MAX_BYTES: usize = 1462;
    const CT_SIG_BYTES: usize = 1577;
    const MAX_FG_BITS: u8 = max_fg_bits(Self::LOGN);
    const MAX_SIG_BITS: u8 = max_sig_bits(Self::LOGN);
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing,
        clippy::unreachable
    )]

    use super::*;

    #[test]
    fn sizes_match_the_plan() {
        assert_eq!(FnDsa512::N, 512);
        assert_eq!(FnDsa512::PK_BYTES, 897);
        assert_eq!(FnDsa512::SK_BYTES, 1281);
        assert_eq!(FnDsa512::PADDED_SIG_BYTES, 666);
        assert_eq!(FnDsa1024::N, 1024);
        assert_eq!(FnDsa1024::PK_BYTES, 1793);
        assert_eq!(FnDsa1024::SK_BYTES, 2305);
        assert_eq!(FnDsa1024::PADDED_SIG_BYTES, 1280);
    }

    #[test]
    fn registry_ids_are_stable() {
        assert_eq!(FnDsa512::ALG_ID, AlgId::from_registry(21));
        assert_eq!(FnDsa1024::ALG_ID, AlgId::from_registry(22));
    }
}
