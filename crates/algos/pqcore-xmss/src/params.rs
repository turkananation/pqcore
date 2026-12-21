//! XMSS/XMSS^MT parameter sets (RFC 8391, SP 800-208 Sections 5 and 10).
//!
//! OIDs come from SP 800-208 Tables 10-17 and the IANA XMSS registry. The
//! XMSS and XMSS^MT OID namespaces are separate and overlap numerically, so a
//! specification always carries its layer count (one layer means XMSS).

use pqcore_types::{AlgId, ParameterSet};

/// Hash function approved for XMSS by SP 800-208.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XmssHash {
    /// SHA-256 with 256-bit output.
    Sha2_256,
    /// SHA-256 truncated to 192 bits.
    Sha2_192,
    /// SHAKE256 with 256-bit output.
    Shake256_256,
    /// SHAKE256 with 192-bit output.
    Shake256_192,
}

impl XmssHash {
    /// Every approved hash function.
    pub const ALL: [Self; 4] = [
        Self::Sha2_256,
        Self::Sha2_192,
        Self::Shake256_256,
        Self::Shake256_192,
    ];

    /// Output length `n`.
    pub const fn n(self) -> usize {
        match self {
            Self::Sha2_256 | Self::Shake256_256 => 32,
            Self::Sha2_192 | Self::Shake256_192 => 24,
        }
    }

    /// Domain-separation prefix length: 32 bytes for 256-bit sets, 4 for
    /// 192-bit sets (SP 800-208 Section 5).
    pub const fn padding_len(self) -> usize {
        match self {
            Self::Sha2_256 | Self::Shake256_256 => 32,
            Self::Sha2_192 | Self::Shake256_192 => 4,
        }
    }

    /// Returns `true` for SHAKE256 instantiations.
    pub const fn is_shake(self) -> bool {
        matches!(self, Self::Shake256_256 | Self::Shake256_192)
    }
}

/// WOTS+ parameters for one hash function.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WotspParams {
    hash: XmssHash,
}

impl WotspParams {
    /// Creates WOTS+ parameters.
    pub const fn new(hash: XmssHash) -> Self {
        Self { hash }
    }

    /// Hash function.
    pub const fn hash(self) -> XmssHash {
        self.hash
    }

    /// `n`, the element size.
    pub const fn n(self) -> usize {
        self.hash.n()
    }

    /// Winternitz parameter (always 16 for the approved sets).
    pub const fn w(self) -> u32 {
        16
    }

    /// `len_1 = ceil(8n / lg(w))`.
    pub const fn len1(self) -> usize {
        match self.n() {
            32 => 64,
            24 => 48,
            _ => 0,
        }
    }

    /// `len_2 = floor(lg(len_1*(w-1))/lg(w)) + 1`.
    pub const fn len2(self) -> usize {
        match self.n() {
            32 => 3,
            24 => 3,
            _ => 0,
        }
    }

    /// `len = len_1 + len_2`.
    pub const fn len(self) -> usize {
        match self.n() {
            32 => 67,
            24 => 51,
            _ => 0,
        }
    }

    /// Returns `true` when no approved WOTS+ length exists.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
}

/// Runtime XMSS/XMSS^MT specification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XmssSpec {
    /// Numeric OID within the XMSS or XMSS^MT namespace.
    pub oid: u32,
    /// Hash function.
    pub hash: XmssHash,
    /// Total hypertree height `h`.
    pub height: usize,
    /// Number of layers `d`.
    pub layers: usize,
}

impl XmssSpec {
    /// Creates a specification.
    pub const fn new(oid: u32, hash: XmssHash, height: usize, layers: usize) -> Self {
        Self {
            oid,
            hash,
            height,
            layers,
        }
    }

    /// Returns `true` for XMSS^MT.
    pub const fn is_multi_tree(self) -> bool {
        self.layers > 1
    }

    /// Per-layer tree height `h' = h / d`.
    #[allow(clippy::arithmetic_side_effects)]
    pub const fn tree_height(self) -> usize {
        if self.layers == 0 {
            0
        } else {
            self.height.wrapping_div(self.layers)
        }
    }

    /// Signature index length: 4 bytes for XMSS, `ceil(h/8)` for XMSS^MT.
    pub const fn index_bytes(self) -> usize {
        if self.layers == 1 {
            4
        } else {
            self.height.div_ceil(8)
        }
    }

    /// WOTS+ parameters.
    pub const fn wots(self) -> WotspParams {
        WotspParams::new(self.hash)
    }

    /// Encoded public-key length `4 + 2n`.
    pub const fn public_key_bytes(self) -> usize {
        4_usize.saturating_add(self.hash.n().saturating_mul(2))
    }

    /// Encoded signature length `ceil(h/8) + n*(1 + d*len + h)`.
    pub const fn signature_bytes(self) -> usize {
        let n = self.hash.n();
        let len = self.wots().len();
        self.index_bytes()
            .saturating_add(n)
            .saturating_add(self.layers.saturating_mul(len).saturating_mul(n))
            .saturating_add(self.height.saturating_mul(n))
    }

    /// Implementation-defined secret-key length: `ceil(h/8) + 4n`
    /// (index, `S_XMSS`, `SK_PRF`, root, `SEED`).
    pub const fn secret_key_bytes(self) -> usize {
        self.index_bytes()
            .saturating_add(self.hash.n().saturating_mul(4))
    }

    /// Validates structural invariants.
    #[allow(clippy::arithmetic_side_effects)]
    pub const fn is_valid(self) -> bool {
        self.layers >= 1
            && self.layers <= 12
            && self.height >= self.layers
            && self.height <= 60
            && self.height.is_multiple_of(self.layers)
            && self.hash.n() != 0
            && self.oid != 0
    }

    /// Every SP 800-208-approved parameter set (44 entries).
    pub const CATALOG: [Self; 44] = [
        // XMSS SHA-256 (OIDs 1-3).
        Self::new(0x01, XmssHash::Sha2_256, 10, 1),
        Self::new(0x02, XmssHash::Sha2_256, 16, 1),
        Self::new(0x03, XmssHash::Sha2_256, 20, 1),
        // XMSSMT SHA-256 (OIDs 1-8).
        Self::new(0x01, XmssHash::Sha2_256, 20, 2),
        Self::new(0x02, XmssHash::Sha2_256, 20, 4),
        Self::new(0x03, XmssHash::Sha2_256, 40, 2),
        Self::new(0x04, XmssHash::Sha2_256, 40, 4),
        Self::new(0x05, XmssHash::Sha2_256, 40, 8),
        Self::new(0x06, XmssHash::Sha2_256, 60, 3),
        Self::new(0x07, XmssHash::Sha2_256, 60, 6),
        Self::new(0x08, XmssHash::Sha2_256, 60, 12),
        // XMSS SHA-256/192 (OIDs 0x0D-0x0F).
        Self::new(0x0D, XmssHash::Sha2_192, 10, 1),
        Self::new(0x0E, XmssHash::Sha2_192, 16, 1),
        Self::new(0x0F, XmssHash::Sha2_192, 20, 1),
        // XMSSMT SHA-256/192 (OIDs 0x21-0x28).
        Self::new(0x21, XmssHash::Sha2_192, 20, 2),
        Self::new(0x22, XmssHash::Sha2_192, 20, 4),
        Self::new(0x23, XmssHash::Sha2_192, 40, 2),
        Self::new(0x24, XmssHash::Sha2_192, 40, 4),
        Self::new(0x25, XmssHash::Sha2_192, 40, 8),
        Self::new(0x26, XmssHash::Sha2_192, 60, 3),
        Self::new(0x27, XmssHash::Sha2_192, 60, 6),
        Self::new(0x28, XmssHash::Sha2_192, 60, 12),
        // XMSS SHAKE256/256 (OIDs 0x10-0x12).
        Self::new(0x10, XmssHash::Shake256_256, 10, 1),
        Self::new(0x11, XmssHash::Shake256_256, 16, 1),
        Self::new(0x12, XmssHash::Shake256_256, 20, 1),
        // XMSSMT SHAKE256/256 (OIDs 0x29-0x30).
        Self::new(0x29, XmssHash::Shake256_256, 20, 2),
        Self::new(0x2A, XmssHash::Shake256_256, 20, 4),
        Self::new(0x2B, XmssHash::Shake256_256, 40, 2),
        Self::new(0x2C, XmssHash::Shake256_256, 40, 4),
        Self::new(0x2D, XmssHash::Shake256_256, 40, 8),
        Self::new(0x2E, XmssHash::Shake256_256, 60, 3),
        Self::new(0x2F, XmssHash::Shake256_256, 60, 6),
        Self::new(0x30, XmssHash::Shake256_256, 60, 12),
        // XMSS SHAKE256/192 (OIDs 0x13-0x15).
        Self::new(0x13, XmssHash::Shake256_192, 10, 1),
        Self::new(0x14, XmssHash::Shake256_192, 16, 1),
        Self::new(0x15, XmssHash::Shake256_192, 20, 1),
        // XMSSMT SHAKE256/192 (OIDs 0x31-0x38).
        Self::new(0x31, XmssHash::Shake256_192, 20, 2),
        Self::new(0x32, XmssHash::Shake256_192, 20, 4),
        Self::new(0x33, XmssHash::Shake256_192, 40, 2),
        Self::new(0x34, XmssHash::Shake256_192, 40, 4),
        Self::new(0x35, XmssHash::Shake256_192, 40, 8),
        Self::new(0x36, XmssHash::Shake256_192, 60, 3),
        Self::new(0x37, XmssHash::Shake256_192, 60, 6),
        Self::new(0x38, XmssHash::Shake256_192, 60, 12),
    ];

    /// Looks up a specification by OID, hash, height, and layers.
    pub fn lookup(oid: u32, hash: XmssHash, height: usize, layers: usize) -> Option<Self> {
        Self::CATALOG.iter().copied().find(|spec| {
            spec.oid == oid && spec.hash == hash && spec.height == height && spec.layers == layers
        })
    }

    /// Looks up a single-tree XMSS specification by OID and hash.
    pub fn lookup_xmss(oid: u32, hash: XmssHash) -> Option<Self> {
        Self::CATALOG
            .iter()
            .copied()
            .find(|spec| spec.layers == 1 && spec.oid == oid && spec.hash == hash)
    }

    /// Looks up an XMSS^MT specification by OID, hash, height, and layers.
    pub fn lookup_mt(oid: u32, hash: XmssHash, height: usize, layers: usize) -> Option<Self> {
        if layers == 1 {
            return None;
        }
        Self::lookup(oid, hash, height, layers)
    }
}

/// Compile-time XMSS parameters.
pub trait XmssParams {
    /// Numeric OID.
    const OID: u32;
    /// Hash function.
    const HASH: XmssHash;
    /// Total height.
    const HEIGHT: usize;
    /// Number of layers.
    const LAYERS: usize;
    /// WOTS+ chain count.
    const WOTS_LEN: usize;
    /// Signature length.
    const SIG_BYTES: usize;
    /// Public-key length.
    const PK_BYTES: usize;

    /// Returns the runtime specification.
    fn spec() -> XmssSpec {
        XmssSpec::new(Self::OID, Self::HASH, Self::HEIGHT, Self::LAYERS)
    }
}

/// Generic specification marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpecXmssParams<S: XmssSpecHolder> {
    _marker: core::marker::PhantomData<S>,
}

/// Holder of a runtime specification for [`SpecXmssParams`].
pub trait XmssSpecHolder {
    /// The specification.
    const SPEC: XmssSpec;
}

impl<S: XmssSpecHolder> XmssParams for SpecXmssParams<S> {
    const OID: u32 = S::SPEC.oid;
    const HASH: XmssHash = S::SPEC.hash;
    const HEIGHT: usize = S::SPEC.height;
    const LAYERS: usize = S::SPEC.layers;
    const WOTS_LEN: usize = S::SPEC.wots().len();
    const SIG_BYTES: usize = S::SPEC.signature_bytes();
    const PK_BYTES: usize = S::SPEC.public_key_bytes();
}

/// The registry marker `XMSS-SHA2-256-H10`.
///
/// The registry row names the RFC 8391 set `XMSS-SHA2_10_256` (OID 1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XmssSha2_256H10;

impl ParameterSet for XmssSha2_256H10 {
    // Numeric id from registry/algorithms.toml; xtask cross-checks it.
    const ALG_ID: AlgId = AlgId::from_registry(20);
    const NAME: &'static str = "XMSS-SHA2-256-H10";
    const SECURITY_CATEGORY: u8 = 0;
    const PUBLIC_KEY_BYTES: usize = 0;
    const SECRET_KEY_BYTES: usize = 0;
}

impl XmssSpecHolder for XmssSha2_256H10 {
    const SPEC: XmssSpec = XmssSpec::new(0x01, XmssHash::Sha2_256, 10, 1);
}

impl XmssParams for XmssSha2_256H10 {
    const OID: u32 = 0x01;
    const HASH: XmssHash = XmssHash::Sha2_256;
    const HEIGHT: usize = 10;
    const LAYERS: usize = 1;
    const WOTS_LEN: usize = 67;
    const SIG_BYTES: usize = 2500;
    const PK_BYTES: usize = 68;
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{WotspParams, XmssHash, XmssSpec};

    #[test]
    fn wots_lengths_match_the_plan() {
        assert_eq!(WotspParams::new(XmssHash::Sha2_256).len(), 67);
        assert_eq!(WotspParams::new(XmssHash::Sha2_192).len(), 51);
        assert_eq!(WotspParams::new(XmssHash::Shake256_256).len(), 67);
        assert_eq!(WotspParams::new(XmssHash::Shake256_192).len(), 51);
        for hash in XmssHash::ALL {
            let params = WotspParams::new(hash);
            assert_eq!(params.len(), params.len1() + params.len2());
        }
    }

    #[test]
    fn catalog_has_every_approved_set() {
        assert_eq!(XmssSpec::CATALOG.len(), 44);
        for spec in XmssSpec::CATALOG {
            assert!(spec.is_valid(), "{spec:?}");
        }
        // 12 XMSS sets and 32 XMSS^MT sets.
        assert_eq!(
            XmssSpec::CATALOG
                .iter()
                .filter(|spec| spec.layers == 1)
                .count(),
            12
        );
        assert_eq!(
            XmssSpec::CATALOG
                .iter()
                .filter(|spec| spec.layers > 1)
                .count(),
            32
        );
        // OIDs are unique within each namespace.
        for hash in XmssHash::ALL {
            for layers in [1_usize, 2] {
                let mut seen = [false; 64];
                for spec in XmssSpec::CATALOG
                    .iter()
                    .filter(|spec| spec.hash == hash && (spec.layers == 1) == (layers == 1))
                {
                    if let Some(slot) = seen.get_mut(usize::try_from(spec.oid).unwrap_or(0)) {
                        assert!(!*slot, "duplicate OID {} for {hash:?}", spec.oid);
                        *slot = true;
                    }
                }
            }
        }
    }

    #[test]
    fn sizes_match_the_plan_examples() {
        let xmss = XmssSpec::new(1, XmssHash::Sha2_256, 10, 1);
        assert_eq!(xmss.public_key_bytes(), 68);
        assert_eq!(xmss.signature_bytes(), 2500);
        let mt20_2 = XmssSpec::new(1, XmssHash::Sha2_256, 20, 2);
        assert_eq!(mt20_2.signature_bytes(), 4963);
        let mt40_8 = XmssSpec::new(5, XmssHash::Sha2_256, 40, 8);
        assert_eq!(mt40_8.signature_bytes(), 18469);
        let mt60_12 = XmssSpec::new(8, XmssHash::Sha2_256, 60, 12);
        assert_eq!(mt60_12.signature_bytes(), 27688);
        let min = XmssSpec::new(0x31, XmssHash::Shake256_192, 20, 2);
        assert_eq!(min.signature_bytes(), 2955);
        let xmss_min = XmssSpec::new(0x0D, XmssHash::Sha2_192, 10, 1);
        assert_eq!(xmss_min.signature_bytes(), 1492);
        let xmss_max = XmssSpec::new(0x03, XmssHash::Sha2_256, 20, 1);
        assert_eq!(xmss_max.signature_bytes(), 2820);
    }
}
