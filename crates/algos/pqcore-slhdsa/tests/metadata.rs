//! SLH-DSA metadata tests (FIPS 205 Table 2).

use pqcore_slhdsa::{
    SlhDsaSha2_128f, SlhDsaSha2_128fSignature, SlhDsaSha2_128s, SlhDsaSha2_128sSignature,
    SlhDsaSha2_192f, SlhDsaSha2_192fSignature, SlhDsaSha2_192s, SlhDsaSha2_192sSignature,
    SlhDsaSha2_256f, SlhDsaSha2_256fSignature, SlhDsaSha2_256s, SlhDsaSha2_256sSignature,
    SlhDsaShake128f, SlhDsaShake128fSignature, SlhDsaShake128s, SlhDsaShake128sSignature,
    SlhDsaShake192f, SlhDsaShake192fSignature, SlhDsaShake192s, SlhDsaShake192sSignature,
    SlhDsaShake256f, SlhDsaShake256fSignature, SlhDsaShake256s, SlhDsaShake256sSignature,
};
use pqcore_types::ParameterSet;
use pqcore_types::traits::Signature;

macro_rules! check {
    (
        $type:ty,
        $signature:ty,
        $id:expr,
        $name:expr,
        $category:expr,
        $pk:expr,
        $sk:expr,
        $sig:expr
    ) => {{
        assert_eq!(<$type as ParameterSet>::ALG_ID.raw(), $id);
        assert_eq!(<$type as ParameterSet>::NAME, $name);
        assert_eq!(<$type as ParameterSet>::SECURITY_CATEGORY, $category);
        assert_eq!(<$type as ParameterSet>::PUBLIC_KEY_BYTES, $pk);
        assert_eq!(<$type as ParameterSet>::SECRET_KEY_BYTES, $sk);
        assert_eq!(<$type as Signature>::SIGNATURE_BYTES, $sig);
        assert_eq!(<$signature>::zeroed().as_bytes().len(), $sig);
    }};
}

// REQ: PQC-ALG-003
#[test]
fn sha2_parameter_sets_report_fips_205_sizes() {
    check!(
        SlhDsaSha2_128s,
        SlhDsaSha2_128sSignature,
        7,
        "SLH-DSA-SHA2-128s",
        1,
        32,
        64,
        7856
    );
    check!(
        SlhDsaSha2_128f,
        SlhDsaSha2_128fSignature,
        8,
        "SLH-DSA-SHA2-128f",
        1,
        32,
        64,
        17088
    );
    check!(
        SlhDsaSha2_192s,
        SlhDsaSha2_192sSignature,
        9,
        "SLH-DSA-SHA2-192s",
        3,
        48,
        96,
        16224
    );
    check!(
        SlhDsaSha2_192f,
        SlhDsaSha2_192fSignature,
        10,
        "SLH-DSA-SHA2-192f",
        3,
        48,
        96,
        35664
    );
    check!(
        SlhDsaSha2_256s,
        SlhDsaSha2_256sSignature,
        11,
        "SLH-DSA-SHA2-256s",
        5,
        64,
        128,
        29792
    );
    check!(
        SlhDsaSha2_256f,
        SlhDsaSha2_256fSignature,
        12,
        "SLH-DSA-SHA2-256f",
        5,
        64,
        128,
        49856
    );
}

// REQ: PQC-ALG-003
#[test]
fn shake_parameter_sets_report_fips_205_sizes() {
    check!(
        SlhDsaShake128s,
        SlhDsaShake128sSignature,
        13,
        "SLH-DSA-SHAKE-128s",
        1,
        32,
        64,
        7856
    );
    check!(
        SlhDsaShake128f,
        SlhDsaShake128fSignature,
        14,
        "SLH-DSA-SHAKE-128f",
        1,
        32,
        64,
        17088
    );
    check!(
        SlhDsaShake192s,
        SlhDsaShake192sSignature,
        15,
        "SLH-DSA-SHAKE-192s",
        3,
        48,
        96,
        16224
    );
    check!(
        SlhDsaShake192f,
        SlhDsaShake192fSignature,
        16,
        "SLH-DSA-SHAKE-192f",
        3,
        48,
        96,
        35664
    );
    check!(
        SlhDsaShake256s,
        SlhDsaShake256sSignature,
        17,
        "SLH-DSA-SHAKE-256s",
        5,
        64,
        128,
        29792
    );
    check!(
        SlhDsaShake256f,
        SlhDsaShake256fSignature,
        18,
        "SLH-DSA-SHAKE-256f",
        5,
        64,
        128,
        49856
    );
}
