//! ML-DSA parameter sets (FIPS 204 Table 1 and Table 2).

use pqcore_types::{AlgId, ParameterSet};

/// Compile-time ML-DSA parameters.
pub trait MlDsaParams: ParameterSet {
    /// Rows of `A`.
    const K: usize;
    /// Columns of `A`.
    const L: usize;
    /// Secret coefficient bound.
    const ETA: u32;
    /// Number of +/-1 entries in the challenge.
    const TAU: u32;
    /// `TAU * ETA`.
    const BETA: i32;
    /// Maximum Hamming weight of the hint.
    const OMEGA: usize;
    /// Mask coefficient bound.
    const GAMMA1: i32;
    /// Low-order rounding range.
    const GAMMA2: i32;
    /// Challenge hash length in bytes (`lambda / 4`).
    const C_TILDE_BYTES: usize;
    /// Bits per packed `s1`/`s2` coefficient.
    const ETA_BITS: usize;
    /// Bits per packed `z` coefficient.
    const Z_BITS: usize;
    /// Bits per packed `w1` coefficient.
    const W1_BITS: usize;
}

/// ML-DSA-44 marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlDsa44;

/// ML-DSA-65 marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlDsa65;

/// ML-DSA-87 marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlDsa87;

impl ParameterSet for MlDsa44 {
    const ALG_ID: AlgId = AlgId::from_registry(4);
    const NAME: &'static str = "ML-DSA-44";
    const SECURITY_CATEGORY: u8 = 2;
    const PUBLIC_KEY_BYTES: usize = 1312;
    const SECRET_KEY_BYTES: usize = 2560;
}

impl MlDsaParams for MlDsa44 {
    const K: usize = 4;
    const L: usize = 4;
    const ETA: u32 = 2;
    const TAU: u32 = 39;
    const BETA: i32 = 78;
    const OMEGA: usize = 80;
    const GAMMA1: i32 = 131_072;
    const GAMMA2: i32 = 95_232;
    const C_TILDE_BYTES: usize = 32;
    const ETA_BITS: usize = 3;
    const Z_BITS: usize = 18;
    const W1_BITS: usize = 6;
}

impl ParameterSet for MlDsa65 {
    const ALG_ID: AlgId = AlgId::from_registry(5);
    const NAME: &'static str = "ML-DSA-65";
    const SECURITY_CATEGORY: u8 = 3;
    const PUBLIC_KEY_BYTES: usize = 1952;
    const SECRET_KEY_BYTES: usize = 4032;
}

impl MlDsaParams for MlDsa65 {
    const K: usize = 6;
    const L: usize = 5;
    const ETA: u32 = 4;
    const TAU: u32 = 49;
    const BETA: i32 = 196;
    const OMEGA: usize = 55;
    const GAMMA1: i32 = 524_288;
    const GAMMA2: i32 = 261_888;
    const C_TILDE_BYTES: usize = 48;
    const ETA_BITS: usize = 4;
    const Z_BITS: usize = 20;
    const W1_BITS: usize = 4;
}

impl ParameterSet for MlDsa87 {
    const ALG_ID: AlgId = AlgId::from_registry(6);
    const NAME: &'static str = "ML-DSA-87";
    const SECURITY_CATEGORY: u8 = 5;
    const PUBLIC_KEY_BYTES: usize = 2592;
    const SECRET_KEY_BYTES: usize = 4896;
}

impl MlDsaParams for MlDsa87 {
    const K: usize = 8;
    const L: usize = 7;
    const ETA: u32 = 2;
    const TAU: u32 = 60;
    const BETA: i32 = 120;
    const OMEGA: usize = 75;
    const GAMMA1: i32 = 524_288;
    const GAMMA2: i32 = 261_888;
    const C_TILDE_BYTES: usize = 64;
    const ETA_BITS: usize = 3;
    const Z_BITS: usize = 20;
    const W1_BITS: usize = 4;
}
