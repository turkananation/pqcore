//! Parameter metadata for HQC-128, HQC-192, and HQC-256.
//!
//! The marker names are the registry names. The HQC specification calls the
//! same parameter sets HQC-1, HQC-3, and HQC-5; the mapping is
//! `HQC-128 = HQC-1`, `HQC-192 = HQC-3`, and `HQC-256 = HQC-5`.
//!
//! Every value is taken from HQC specification v5.1 (Tables 4, 6, 7, 8, and 9).

use pqcore_types::{AlgId, ParameterSet};

/// Largest ambient length in bits over all parameter sets (HQC-5).
///
/// Only the tests and the fallback workspace size use it now: the kernel
/// instantiates one word count per parameter set.
#[cfg(test)]
pub(crate) const MAX_WORDS: usize = 901;
/// Largest code length in bytes over all parameter sets.
pub(crate) const MAX_N1N2_BYTES: usize = 7200;
/// Largest shortened Reed-Solomon length.
pub(crate) const MAX_N1: usize = 90;
/// Largest Reed-Solomon correction capacity.
pub(crate) const MAX_T1: usize = 29;
/// Largest Reed-Solomon parity length (`2 * t1`).
pub(crate) const MAX_PARITY: usize = 58;
/// Largest weight used by the fixed-weight samplers.
pub(crate) const MAX_OMEGA_R: usize = 150;
/// Largest message length in bytes (`k / 8`).
pub(crate) const MAX_K_BYTES: usize = 32;
/// Largest encapsulation key in bytes.
pub(crate) const MAX_PK_BYTES: usize = 7237;

/// HQC parameter-set metadata.
///
/// Implemented by the [`Hqc128`], [`Hqc192`], and [`Hqc256`] markers. Lengths
/// that the specification derives (`n1 * n2`, `ell`, parity length, and the
/// encoded key and ciphertext sizes) are computed internally from these
/// values.
///
/// [`Hqc128`]: crate::Hqc128
/// [`Hqc192`]: crate::Hqc192
/// [`Hqc256`]: crate::Hqc256
pub trait HqcParams: ParameterSet {
    /// Ambient vector length `n` in bits (a primitive prime).
    const N: usize;
    /// Shortened Reed-Solomon length `n1` in bytes.
    const N1: usize;
    /// Duplicated Reed-Muller block length `n2` in bytes.
    const N2_BYTES: usize;
    /// Duplicated Reed-Muller block length `n2'` in bits.
    const N2_BITS: usize;
    /// Message length `k` in bits.
    const K: usize;
    /// Message length `k / 8` in bytes.
    const K_BYTES: usize;
    /// Shortened Reed-Solomon dimension `k1` in bytes (equal to `k / 8`).
    const K1: usize;
    /// Shortened Reed-Solomon correction capacity `t1`.
    const T1: usize;
    /// Weight of `x` and `y`.
    const OMEGA: usize;
    /// Weight of `r1` and `r2`.
    const OMEGA_R: usize;
    /// Weight of `e`.
    const OMEGA_E: usize;
    /// Number of Reed-Muller codeword repetitions.
    const RM_MULTIPLICITY: usize;
    /// Rejection threshold for the uniform fixed-weight sampler.
    const REJECTION_THRESHOLD: u32;
    /// Mask for the unused high bits of the last vector byte.
    const MASK_N: u8;
    /// Coefficients of the shortened Reed-Solomon generator polynomial.
    const RS_GENERATOR: &'static [u8];
}

/// Runtime parameter shape threaded through the allocation-free engine.
///
/// All fields are derived from one [`HqcParams`] implementation at compile
/// time, so a wrong literal cannot desynchronize the metadata.
#[derive(Clone, Copy)]
pub(crate) struct Shape {
    /// Ambient vector length in bits.
    pub(crate) n: usize,
    /// Shortened Reed-Solomon length.
    pub(crate) n1: usize,
    /// Duplicated Reed-Muller block length in bytes.
    pub(crate) n2_bytes: usize,
    /// Concatenated code length in bytes.
    pub(crate) n1n2_bytes: usize,
    /// Message length in bytes.
    pub(crate) k_bytes: usize,
    /// Shortened Reed-Solomon dimension in bytes.
    pub(crate) k1: usize,
    /// Shortened Reed-Solomon correction capacity.
    pub(crate) t1: usize,
    /// Reed-Solomon parity length (`n1 - k1`).
    pub(crate) parity: usize,
    /// Reed-Solomon generator polynomial coefficients.
    pub(crate) rs_generator: &'static [u8],
    /// Weight of `x` and `y`.
    pub(crate) omega: usize,
    /// Weight of `r1` and `r2`.
    pub(crate) omega_r: usize,
    /// Weight of `e`.
    pub(crate) omega_e: usize,
    /// Number of Reed-Muller repetitions.
    pub(crate) rm_multiplicity: usize,
    /// Rejection threshold of the uniform fixed-weight sampler.
    pub(crate) rejection_threshold: u32,
    /// Encapsulation key length in bytes.
    pub(crate) pk_bytes: usize,
    /// Ciphertext length in bytes.
    pub(crate) ct_bytes: usize,
    /// Decapsulation key length in bytes.
    pub(crate) sk_bytes: usize,
}

impl Shape {
    /// Derives the runtime shape from one parameter-set implementation.
    pub(crate) const fn of<P: HqcParams>() -> Self {
        Self {
            n: P::N,
            n1: P::N1,
            n2_bytes: P::N2_BYTES,
            n1n2_bytes: P::N1.saturating_mul(P::N2_BYTES),
            k_bytes: P::K_BYTES,
            k1: P::K1,
            t1: P::T1,
            parity: P::N1.saturating_sub(P::K1),
            rs_generator: P::RS_GENERATOR,
            omega: P::OMEGA,
            omega_r: P::OMEGA_R,
            omega_e: P::OMEGA_E,
            rm_multiplicity: P::RM_MULTIPLICITY,
            rejection_threshold: P::REJECTION_THRESHOLD,
            pk_bytes: P::PUBLIC_KEY_BYTES,
            ct_bytes: P::N
                .div_ceil(8)
                .saturating_add(P::N1.saturating_mul(P::N2_BYTES))
                .saturating_add(16),
            sk_bytes: P::SECRET_KEY_BYTES,
        }
    }
}

/// HQC-128 parameter set (specification name HQC-1, NIST category 1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hqc128;

impl ParameterSet for Hqc128 {
    // Numeric id from registry/algorithms.toml; xtask cross-checks it.
    const ALG_ID: AlgId = AlgId::from_registry(23);
    const NAME: &'static str = "HQC-128";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 2241;
    const SECRET_KEY_BYTES: usize = 32;
}

impl HqcParams for Hqc128 {
    const N: usize = 17_669;
    const N1: usize = 46;
    const N2_BYTES: usize = 48;
    const N2_BITS: usize = 384;
    const K: usize = 128;
    const K_BYTES: usize = 16;
    const K1: usize = 16;
    const T1: usize = 15;
    const OMEGA: usize = 67;
    const OMEGA_R: usize = 76;
    const OMEGA_E: usize = 76;
    const RM_MULTIPLICITY: usize = 3;
    const REJECTION_THRESHOLD: u32 = 16_767_881;
    const MASK_N: u8 = 0x1F;
    const RS_GENERATOR: &'static [u8] = &[
        74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87, 113,
        104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1,
    ];
}

/// HQC-192 parameter set (specification name HQC-3, NIST category 3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hqc192;

impl ParameterSet for Hqc192 {
    const ALG_ID: AlgId = AlgId::from_registry(24);
    const NAME: &'static str = "HQC-192";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 4514;
    const SECRET_KEY_BYTES: usize = 32;
}

impl HqcParams for Hqc192 {
    const N: usize = 35_851;
    const N1: usize = 56;
    const N2_BYTES: usize = 80;
    const N2_BITS: usize = 640;
    const K: usize = 192;
    const K_BYTES: usize = 24;
    const K1: usize = 24;
    const T1: usize = 16;
    const OMEGA: usize = 101;
    const OMEGA_R: usize = 114;
    const OMEGA_E: usize = 114;
    const RM_MULTIPLICITY: usize = 5;
    const REJECTION_THRESHOLD: u32 = 16_742_417;
    const MASK_N: u8 = 0x07;
    const RS_GENERATOR: &'static [u8] = &[
        56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112, 11, 231, 1,
        144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1,
    ];
}

/// HQC-256 parameter set (specification name HQC-5, NIST category 5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hqc256;

impl ParameterSet for Hqc256 {
    const ALG_ID: AlgId = AlgId::from_registry(25);
    const NAME: &'static str = "HQC-256";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 7237;
    const SECRET_KEY_BYTES: usize = 32;
}

impl HqcParams for Hqc256 {
    const N: usize = 57_637;
    const N1: usize = 90;
    const N2_BYTES: usize = 80;
    const N2_BITS: usize = 640;
    const K: usize = 256;
    const K_BYTES: usize = 32;
    const K1: usize = 32;
    const T1: usize = 29;
    const OMEGA: usize = 132;
    const OMEGA_R: usize = 150;
    const OMEGA_E: usize = 150;
    const RM_MULTIPLICITY: usize = 5;
    const REJECTION_THRESHOLD: u32 = 16_772_367;
    const MASK_N: u8 = 0x1F;
    const RS_GENERATOR: &'static [u8] = &[
        35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82,
        164, 117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5,
        142, 213, 238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1,
    ];
}

/// Runtime shape of HQC-128.
pub(crate) const SHAPE_128: Shape = Shape::of::<Hqc128>();
/// Runtime shape of HQC-192.
pub(crate) const SHAPE_192: Shape = Shape::of::<Hqc192>();
/// Runtime shape of HQC-256.
pub(crate) const SHAPE_256: Shape = Shape::of::<Hqc256>();
