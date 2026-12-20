//! SLH-DSA parameter sets (FIPS 205 Table 2).
//!
//! Every dependent size is derived from these constants by the implementation;
//! the tests cross-check the derivations against FIPS 205 Equations 5.1-5.4.

use pqcore_types::{AlgId, ParameterSet};

/// Hash family instantiated by a parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HashFamily {
    /// SHA-256/SHA-512 with MGF1 and HMAC.
    Sha2,
    /// SHAKE256.
    Shake,
}

/// Compile-time SLH-DSA parameters.
pub trait SlhDsaParams: ParameterSet {
    /// Security parameter `n`, in bytes.
    const N: usize;
    /// Total hypertree height `h`.
    const H: usize;
    /// Number of XMSS layers `d`.
    const D: usize;
    /// Per-layer tree height `h' = h / d`.
    const H_PRIME: usize;
    /// FORS tree height `a`.
    const A: usize;
    /// Number of FORS trees `k`.
    const K: usize;
    /// `lg(w)`, the Winternitz parameter in bits.
    const LG_W: usize;
    /// Message digest length `m`, in bytes.
    const M: usize;
    /// WOTS+ chain count `len`.
    const LEN: usize;
    /// Hash family.
    const FAMILY: HashFamily;
}

macro_rules! slhdsa_params {
    (
        $(#[$meta:meta])*
        $name:ident,
        $alg:expr,
        $label:expr,
        $category:expr,
        $n:expr,
        $h:expr,
        $d:expr,
        $hp:expr,
        $a:expr,
        $k:expr,
        $m:expr,
        $len:expr,
        $family:expr,
        $pk:expr,
        $sk:expr
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name;

        impl ParameterSet for $name {
            const ALG_ID: AlgId = AlgId::from_registry($alg);
            const NAME: &'static str = $label;
            const SECURITY_CATEGORY: u8 = $category;
            const PUBLIC_KEY_BYTES: usize = $pk;
            const SECRET_KEY_BYTES: usize = $sk;
        }

        impl SlhDsaParams for $name {
            const N: usize = $n;
            const H: usize = $h;
            const D: usize = $d;
            const H_PRIME: usize = $hp;
            const A: usize = $a;
            const K: usize = $k;
            const LG_W: usize = 4;
            const M: usize = $m;
            const LEN: usize = $len;
            const FAMILY: HashFamily = $family;
        }
    };
}

slhdsa_params!(
    /// SLH-DSA-SHA2-128s.
    SlhDsaSha2_128s,
    7,
    "SLH-DSA-SHA2-128s",
    1,
    16,
    63,
    7,
    9,
    12,
    14,
    30,
    35,
    HashFamily::Sha2,
    32,
    64
);
slhdsa_params!(
    /// SLH-DSA-SHA2-128f.
    SlhDsaSha2_128f,
    8,
    "SLH-DSA-SHA2-128f",
    1,
    16,
    66,
    22,
    3,
    6,
    33,
    34,
    35,
    HashFamily::Sha2,
    32,
    64
);
slhdsa_params!(
    /// SLH-DSA-SHA2-192s.
    SlhDsaSha2_192s,
    9,
    "SLH-DSA-SHA2-192s",
    3,
    24,
    63,
    7,
    9,
    14,
    17,
    39,
    51,
    HashFamily::Sha2,
    48,
    96
);
slhdsa_params!(
    /// SLH-DSA-SHA2-192f.
    SlhDsaSha2_192f,
    10,
    "SLH-DSA-SHA2-192f",
    3,
    24,
    66,
    22,
    3,
    8,
    33,
    42,
    51,
    HashFamily::Sha2,
    48,
    96
);
slhdsa_params!(
    /// SLH-DSA-SHA2-256s.
    SlhDsaSha2_256s,
    11,
    "SLH-DSA-SHA2-256s",
    5,
    32,
    64,
    8,
    8,
    14,
    22,
    47,
    67,
    HashFamily::Sha2,
    64,
    128
);
slhdsa_params!(
    /// SLH-DSA-SHA2-256f.
    SlhDsaSha2_256f,
    12,
    "SLH-DSA-SHA2-256f",
    5,
    32,
    68,
    17,
    4,
    9,
    35,
    49,
    67,
    HashFamily::Sha2,
    64,
    128
);
slhdsa_params!(
    /// SLH-DSA-SHAKE-128s.
    SlhDsaShake128s,
    13,
    "SLH-DSA-SHAKE-128s",
    1,
    16,
    63,
    7,
    9,
    12,
    14,
    30,
    35,
    HashFamily::Shake,
    32,
    64
);
slhdsa_params!(
    /// SLH-DSA-SHAKE-128f.
    SlhDsaShake128f,
    14,
    "SLH-DSA-SHAKE-128f",
    1,
    16,
    66,
    22,
    3,
    6,
    33,
    34,
    35,
    HashFamily::Shake,
    32,
    64
);
slhdsa_params!(
    /// SLH-DSA-SHAKE-192s.
    SlhDsaShake192s,
    15,
    "SLH-DSA-SHAKE-192s",
    3,
    24,
    63,
    7,
    9,
    14,
    17,
    39,
    51,
    HashFamily::Shake,
    48,
    96
);
slhdsa_params!(
    /// SLH-DSA-SHAKE-192f.
    SlhDsaShake192f,
    16,
    "SLH-DSA-SHAKE-192f",
    3,
    24,
    66,
    22,
    3,
    8,
    33,
    42,
    51,
    HashFamily::Shake,
    48,
    96
);
slhdsa_params!(
    /// SLH-DSA-SHAKE-256s.
    SlhDsaShake256s,
    17,
    "SLH-DSA-SHAKE-256s",
    5,
    32,
    64,
    8,
    8,
    14,
    22,
    47,
    67,
    HashFamily::Shake,
    64,
    128
);
slhdsa_params!(
    /// SLH-DSA-SHAKE-256f.
    SlhDsaShake256f,
    18,
    "SLH-DSA-SHAKE-256f",
    5,
    32,
    68,
    17,
    4,
    9,
    35,
    49,
    67,
    HashFamily::Shake,
    64,
    128
);
