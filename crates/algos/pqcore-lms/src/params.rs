//! LMS/LM-OTS parameter sets (RFC 8554, RFC 9858, SP 800-208).
//!
//! The numeric typecodes are the IANA values: LM-OTS `0x01..=0x10` and LMS
//! `0x05..=0x18`. `p`, `ls`, and every encoded size are taken from the RFC
//! tables by exact match rather than recomputed with unchecked arithmetic.

use pqcore_types::{AlgId, ParameterSet};

/// Hash function approved for LMS by SP 800-208 Section 2.3.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LmsHash {
    /// SHA-256 truncated to 256 bits.
    Sha256,
    /// SHA-256 truncated to the leftmost 192 bits.
    Sha256_192,
    /// SHAKE256 with a 256-bit output.
    Shake256,
    /// SHAKE256 with a 192-bit output.
    Shake256_192,
}

impl LmsHash {
    /// Every approved hash function.
    pub const ALL: [Self; 4] = [
        Self::Sha256,
        Self::Sha256_192,
        Self::Shake256,
        Self::Shake256_192,
    ];

    /// Output length `n` in bytes.
    pub const fn n(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake256 => 32,
            Self::Sha256_192 | Self::Shake256_192 => 24,
        }
    }

    /// Returns `true` for the two SHAKE256 instantiations.
    pub const fn is_shake(self) -> bool {
        matches!(self, Self::Shake256 | Self::Shake256_192)
    }
}

/// LM-OTS parameters `n`, `w`, `p`, and `ls` (RFC 8554 Section 4.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LmOtsParams {
    hash: LmsHash,
    w: u32,
}

impl LmOtsParams {
    /// Creates a parameter tuple for `hash` and Winternitz width `w`.
    ///
    /// # Errors
    ///
    /// `new` is total for every `w` in `{1,2,4,8}`; an unsupported width
    /// produces a value whose [`Self::is_valid`] is false.
    pub const fn new(hash: LmsHash, w: u32) -> Self {
        Self { hash, w }
    }

    /// Hash function.
    pub const fn hash(self) -> LmsHash {
        self.hash
    }

    /// Output length `n` in bytes.
    pub const fn n(self) -> usize {
        self.hash.n()
    }

    /// Winternitz width `w` in bits.
    pub const fn w(self) -> u32 {
        self.w
    }

    /// Returns `true` when `w` is one of the RFC 8554 values.
    pub const fn is_valid(self) -> bool {
        matches!(self.w, 1 | 2 | 4 | 8)
    }

    /// Number of `n`-byte elements in an LM-OTS signature.
    pub const fn p(self) -> usize {
        match (self.hash.n(), self.w) {
            (32, 1) => 265,
            (32, 2) => 133,
            (32, 4) => 67,
            (32, 8) => 34,
            (24, 1) => 200,
            (24, 2) => 101,
            (24, 4) => 51,
            (24, 8) => 26,
            _ => 0,
        }
    }

    /// Checksum left shift `ls`.
    pub const fn ls(self) -> u32 {
        match (self.hash.n(), self.w) {
            (32, 1) => 7,
            (32, 2) => 6,
            (32, 4) => 4,
            (32, 8) => 0,
            (24, 1) => 8,
            (24, 2) => 6,
            (24, 4) => 4,
            (24, 8) => 0,
            _ => 0,
        }
    }

    /// Encoded LM-OTS signature length `4 + n*(p+1)`.
    pub const fn signature_bytes(self) -> usize {
        match (self.hash.n(), self.w) {
            (32, 1) => 8516,
            (32, 2) => 4292,
            (32, 4) => 2180,
            (32, 8) => 1124,
            (24, 1) => 4828,
            (24, 2) => 2452,
            (24, 4) => 1252,
            (24, 8) => 652,
            _ => 0,
        }
    }
}

/// LMS tree parameters (RFC 8554 Section 5.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LmsTreeParams {
    ots: LmOtsParams,
    height: u32,
}

impl LmsTreeParams {
    /// Creates a tree parameter tuple.
    pub const fn new(ots: LmOtsParams, height: u32) -> Self {
        Self { ots, height }
    }

    /// LM-OTS parameters used by every leaf.
    pub const fn ots(self) -> LmOtsParams {
        self.ots
    }

    /// Tree height `h`.
    pub const fn height(self) -> u32 {
        self.height
    }

    /// Node size `m = n`.
    pub const fn m(self) -> usize {
        self.ots.n()
    }

    /// Encoded LMS public-key length `24 + n`.
    pub const fn public_key_bytes(self) -> usize {
        match self.ots.n() {
            32 => 56,
            24 => 48,
            _ => 0,
        }
    }

    /// Encoded LMS signature length `12 + n*(p + 1 + h)`.
    #[allow(clippy::too_many_lines)]
    pub const fn signature_bytes(self) -> usize {
        match (self.ots.n(), self.ots.w(), self.height) {
            (32, 1, 1) => 8556,
            (32, 1, 2) => 8588,
            (32, 1, 3) => 8620,
            (32, 1, 4) => 8652,
            (32, 2, 1) => 4332,
            (32, 2, 2) => 4364,
            (32, 2, 3) => 4396,
            (32, 2, 4) => 4428,
            (32, 4, 1) => 2220,
            (32, 4, 2) => 2252,
            (32, 4, 3) => 2284,
            (32, 4, 4) => 2316,
            (32, 8, 1) => 1164,
            (32, 8, 2) => 1196,
            (32, 8, 3) => 1228,
            (32, 8, 4) => 1260,
            (24, 1, 1) => 4860,
            (24, 1, 2) => 4884,
            (24, 1, 3) => 4908,
            (24, 1, 4) => 4932,
            (24, 2, 1) => 2484,
            (24, 2, 2) => 2508,
            (24, 2, 3) => 2532,
            (24, 2, 4) => 2556,
            (24, 4, 1) => 1284,
            (24, 4, 2) => 1308,
            (24, 4, 3) => 1332,
            (24, 4, 4) => 1356,
            (24, 8, 1) => 684,
            (24, 8, 2) => 708,
            (24, 8, 3) => 732,
            (24, 8, 4) => 756,
            (32, 1, 5) => 8684,
            (32, 1, 10) => 8844,
            (32, 1, 15) => 9004,
            (32, 1, 20) => 9164,
            (32, 1, 25) => 9324,
            (32, 2, 5) => 4460,
            (32, 2, 10) => 4620,
            (32, 2, 15) => 4780,
            (32, 2, 20) => 4940,
            (32, 2, 25) => 5100,
            (32, 4, 5) => 2348,
            (32, 4, 10) => 2508,
            (32, 4, 15) => 2668,
            (32, 4, 20) => 2828,
            (32, 4, 25) => 2988,
            (32, 8, 5) => 1292,
            (32, 8, 10) => 1452,
            (32, 8, 15) => 1612,
            (32, 8, 20) => 1772,
            (32, 8, 25) => 1932,
            (24, 1, 5) => 4956,
            (24, 1, 10) => 5076,
            (24, 1, 15) => 5196,
            (24, 1, 20) => 5316,
            (24, 1, 25) => 5436,
            (24, 2, 5) => 2580,
            (24, 2, 10) => 2700,
            (24, 2, 15) => 2820,
            (24, 2, 20) => 2940,
            (24, 2, 25) => 3060,
            (24, 4, 5) => 1380,
            (24, 4, 10) => 1500,
            (24, 4, 15) => 1620,
            (24, 4, 20) => 1740,
            (24, 4, 25) => 1860,
            (24, 8, 5) => 780,
            (24, 8, 10) => 900,
            (24, 8, 15) => 1020,
            (24, 8, 20) => 1140,
            (24, 8, 25) => 1260,
            _ => 0,
        }
    }

    /// HSS public-key length `28 + n` (a one-level HSS key).
    pub const fn hss_public_key_bytes(self) -> usize {
        match self.ots.n() {
            32 => 60,
            24 => 52,
            _ => 0,
        }
    }
}

/// Marker for an LM-OTS parameter set.
pub trait LmOtsSet {
    /// IANA LM-OTS typecode.
    const TYPECODE: u32;
    /// Parameter tuple.
    const PARAMS: LmOtsParams;
}

/// Marker for an LMS tree parameter set.
pub trait LmsTreeSet {
    /// IANA LMS typecode.
    const TYPECODE: u32;
    /// Tree height.
    const HEIGHT: u32;
}

/// Full LMS specification: one LM-OTS set and one tree set.
pub trait LmsParams {
    /// LM-OTS typecode.
    const OTS_TYPECODE: u32;
    /// LMS typecode.
    const LMS_TYPECODE: u32;
    /// LM-OTS parameters.
    const OTS: LmOtsParams;
    /// Tree height.
    const HEIGHT: u32;

    /// Returns the runtime specification.
    fn spec() -> LmsSpec {
        LmsSpec {
            ots: Self::OTS,
            ots_typecode: Self::OTS_TYPECODE,
            lms_typecode: Self::LMS_TYPECODE,
            height: Self::HEIGHT,
        }
    }
}

/// Runtime LMS specification used by the engines and codecs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LmsSpec {
    /// LM-OTS parameters.
    pub ots: LmOtsParams,
    /// LM-OTS typecode.
    pub ots_typecode: u32,
    /// LMS typecode.
    pub lms_typecode: u32,
    /// Tree height.
    pub height: u32,
}

impl LmsSpec {
    /// Validates the parameter combination.
    ///
    /// Approved LMS heights are 5, 10, 15, 20, and 25. Heights 1-4 are
    /// accepted for bounded tests and tiny models; no wire typecode maps to
    /// them.
    pub fn check(&self) -> bool {
        self.ots.is_valid()
            && (1..=25).contains(&self.height)
            && self.lms_typecode != 0
            && self.ots_typecode != 0
    }
}

/// Generic typed LMS specification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpecLmsParams<O: LmOtsSet, T: LmsTreeSet> {
    _marker: core::marker::PhantomData<(O, T)>,
}

impl<O: LmOtsSet, T: LmsTreeSet> LmsParams for SpecLmsParams<O, T> {
    const OTS_TYPECODE: u32 = O::TYPECODE;
    const LMS_TYPECODE: u32 = T::TYPECODE;
    const OTS: LmOtsParams = O::PARAMS;
    const HEIGHT: u32 = T::HEIGHT;
}

macro_rules! lmots_set {
    ($(#[$meta:meta])* $name:ident, $typecode:expr, $hash:expr, $w:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name;

        impl LmOtsSet for $name {
            const TYPECODE: u32 = $typecode;
            const PARAMS: LmOtsParams = LmOtsParams::new($hash, $w);
        }
    };
}

macro_rules! lms_tree_set {
    ($(#[$meta:meta])* $name:ident, $typecode:expr, $height:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name;

        impl LmsTreeSet for $name {
            const TYPECODE: u32 = $typecode;
            const HEIGHT: u32 = $height;
        }
    };
}

lmots_set!(
    /// LMOTS_SHA256_N32_W1.
    LmOtsSha256N32W1,
    0x01,
    LmsHash::Sha256,
    1
);
lmots_set!(
    /// LMOTS_SHA256_N32_W2.
    LmOtsSha256N32W2,
    0x02,
    LmsHash::Sha256,
    2
);
lmots_set!(
    /// LMOTS_SHA256_N32_W4.
    LmOtsSha256N32W4,
    0x03,
    LmsHash::Sha256,
    4
);
lmots_set!(
    /// LMOTS_SHA256_N32_W8.
    LmOtsSha256N32W8,
    0x04,
    LmsHash::Sha256,
    8
);
lmots_set!(
    /// LMOTS_SHA256_N24_W1.
    LmOtsSha256N24W1,
    0x05,
    LmsHash::Sha256_192,
    1
);
lmots_set!(
    /// LMOTS_SHA256_N24_W2.
    LmOtsSha256N24W2,
    0x06,
    LmsHash::Sha256_192,
    2
);
lmots_set!(
    /// LMOTS_SHA256_N24_W4.
    LmOtsSha256N24W4,
    0x07,
    LmsHash::Sha256_192,
    4
);
lmots_set!(
    /// LMOTS_SHA256_N24_W8.
    LmOtsSha256N24W8,
    0x08,
    LmsHash::Sha256_192,
    8
);
lmots_set!(
    /// LMOTS_SHAKE_N32_W1.
    LmOtsShakeN32W1,
    0x09,
    LmsHash::Shake256,
    1
);
lmots_set!(
    /// LMOTS_SHAKE_N32_W2.
    LmOtsShakeN32W2,
    0x0A,
    LmsHash::Shake256,
    2
);
lmots_set!(
    /// LMOTS_SHAKE_N32_W4.
    LmOtsShakeN32W4,
    0x0B,
    LmsHash::Shake256,
    4
);
lmots_set!(
    /// LMOTS_SHAKE_N32_W8.
    LmOtsShakeN32W8,
    0x0C,
    LmsHash::Shake256,
    8
);
lmots_set!(
    /// LMOTS_SHAKE_N24_W1.
    LmOtsShakeN24W1,
    0x0D,
    LmsHash::Shake256_192,
    1
);
lmots_set!(
    /// LMOTS_SHAKE_N24_W2.
    LmOtsShakeN24W2,
    0x0E,
    LmsHash::Shake256_192,
    2
);
lmots_set!(
    /// LMOTS_SHAKE_N24_W4.
    LmOtsShakeN24W4,
    0x0F,
    LmsHash::Shake256_192,
    4
);
lmots_set!(
    /// LMOTS_SHAKE_N24_W8.
    LmOtsShakeN24W8,
    0x10,
    LmsHash::Shake256_192,
    8
);

lms_tree_set!(
    /// LMS_SHA256_M32_H5.
    LmsTreeSha256M32H5,
    0x05,
    5
);
lms_tree_set!(
    /// LMS_SHA256_M32_H10.
    LmsTreeSha256M32H10,
    0x06,
    10
);
lms_tree_set!(
    /// LMS_SHA256_M32_H15.
    LmsTreeSha256M32H15,
    0x07,
    15
);
lms_tree_set!(
    /// LMS_SHA256_M32_H20.
    LmsTreeSha256M32H20,
    0x08,
    20
);
lms_tree_set!(
    /// LMS_SHA256_M32_H25.
    LmsTreeSha256M32H25,
    0x09,
    25
);
lms_tree_set!(
    /// LMS_SHA256_M24_H5.
    LmsTreeSha256M24H5,
    0x0A,
    5
);
lms_tree_set!(
    /// LMS_SHA256_M24_H10.
    LmsTreeSha256M24H10,
    0x0B,
    10
);
lms_tree_set!(
    /// LMS_SHA256_M24_H15.
    LmsTreeSha256M24H15,
    0x0C,
    15
);
lms_tree_set!(
    /// LMS_SHA256_M24_H20.
    LmsTreeSha256M24H20,
    0x0D,
    20
);
lms_tree_set!(
    /// LMS_SHA256_M24_H25.
    LmsTreeSha256M24H25,
    0x0E,
    25
);
lms_tree_set!(
    /// LMS_SHAKE_M32_H5.
    LmsTreeShakeM32H5,
    0x0F,
    5
);
lms_tree_set!(
    /// LMS_SHAKE_M32_H10.
    LmsTreeShakeM32H10,
    0x10,
    10
);
lms_tree_set!(
    /// LMS_SHAKE_M32_H15.
    LmsTreeShakeM32H15,
    0x11,
    15
);
lms_tree_set!(
    /// LMS_SHAKE_M32_H20.
    LmsTreeShakeM32H20,
    0x12,
    20
);
lms_tree_set!(
    /// LMS_SHAKE_M32_H25.
    LmsTreeShakeM32H25,
    0x13,
    25
);
lms_tree_set!(
    /// LMS_SHAKE_M24_H5.
    LmsTreeShakeM24H5,
    0x14,
    5
);
lms_tree_set!(
    /// LMS_SHAKE_M24_H10.
    LmsTreeShakeM24H10,
    0x15,
    10
);
lms_tree_set!(
    /// LMS_SHAKE_M24_H15.
    LmsTreeShakeM24H15,
    0x16,
    15
);
lms_tree_set!(
    /// LMS_SHAKE_M24_H20.
    LmsTreeShakeM24H20,
    0x17,
    20
);
lms_tree_set!(
    /// LMS_SHAKE_M24_H25.
    LmsTreeShakeM24H25,
    0x18,
    25
);

/// The registry marker `LMS-SHA256-M32-H10`.
///
/// The registry row names only the LMS tree. Its `StatefulSignature`
/// implementation uses the representative pairing documented in
/// [`crate::REPRESENTATIVE_OTS_TYPECODE`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LmsSha256M32H10;

impl ParameterSet for LmsSha256M32H10 {
    // Numeric id from registry/algorithms.toml; xtask cross-checks it.
    const ALG_ID: AlgId = AlgId::from_registry(19);
    const NAME: &'static str = "LMS-SHA256-M32-H10";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 0;
    const SECRET_KEY_BYTES: usize = 0;
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{
        LmOtsParams, LmOtsSet, LmOtsSha256N32W1, LmsHash, LmsSpec, LmsTreeSet, LmsTreeSha256M32H5,
    };

    #[test]
    fn rfc_tables_match_every_combination() {
        let expected = [
            (32, 1, 265, 7, 8516),
            (32, 2, 133, 6, 4292),
            (32, 4, 67, 4, 2180),
            (32, 8, 34, 0, 1124),
            (24, 1, 200, 8, 4828),
            (24, 2, 101, 6, 2452),
            (24, 4, 51, 4, 1252),
            (24, 8, 26, 0, 652),
        ];
        for hash in LmsHash::ALL {
            for w in [1_u32, 2, 4, 8] {
                let params = LmOtsParams::new(hash, w);
                let row = expected
                    .iter()
                    .find(|(n, width, ..)| *n == hash.n() && *width == w)
                    .copied();
                let Some((n, width, p, ls, sig)) = row else {
                    continue;
                };
                assert_eq!((params.n(), params.w()), (n, width));
                assert_eq!(params.p(), p);
                assert_eq!(params.ls(), ls);
                assert_eq!(params.signature_bytes(), sig);
            }
        }
    }

    #[test]
    fn typecodes_and_sizes_are_consistent() {
        assert_eq!(LmOtsSha256N32W1::TYPECODE, 1);
        assert_eq!(LmsTreeSha256M32H5::TYPECODE, 5);
        assert_eq!(LmsTreeSha256M32H5::HEIGHT, 5);
        let spec = LmsSpec {
            ots: LmOtsSha256N32W1::PARAMS,
            ots_typecode: LmOtsSha256N32W1::TYPECODE,
            lms_typecode: LmsTreeSha256M32H5::TYPECODE,
            height: LmsTreeSha256M32H5::HEIGHT,
        };
        assert!(spec.check());
        let tree = super::LmsTreeParams::new(spec.ots, spec.height);
        assert_eq!(tree.public_key_bytes(), 56);
        assert_eq!(tree.signature_bytes(), 8684);
    }

    #[test]
    fn marker_sizes_cover_the_range_in_the_plan() {
        let min = super::LmsTreeParams::new(LmOtsParams::new(LmsHash::Sha256_192, 8), 5);
        let max = super::LmsTreeParams::new(LmOtsParams::new(LmsHash::Sha256, 1), 25);
        assert_eq!(min.signature_bytes(), 780);
        assert_eq!(max.signature_bytes(), 9324);
    }
}
