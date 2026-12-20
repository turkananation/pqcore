//! End-to-end KAT tests that run key generation, encapsulation, and
//! decapsulation through [`SimdMlKemKernel`].
//!
//! The corpus is the checked-in Dart `pqcrypto` ML-KEM KAT set. Running the
//! full algorithms through the lane-structured kernel checks that the kernel
//! composes with the engine, not just that individual polynomial operations
//! agree.

use std::collections::BTreeMap;
use std::fs;

use pqcore_mlkem::{MlKem512, MlKem512Ciphertext};
use pqcore_mlkem_simd::SimdMlKemKernel;
use pqcore_types::{Error, Result};

const CORPUS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/mlkem/kat_MLKEM_512.rsp"
);
const DETAIL_FIELD: u32 = 0x0D21;
const DETAIL_HEX: u32 = 0x0D22;

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(Error::invalid_argument(DETAIL_HEX));
    }
    let mut out = Vec::new();
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let pair = core::str::from_utf8(pair).map_err(|_| Error::invalid_argument(DETAIL_HEX))?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| Error::invalid_argument(DETAIL_HEX))?);
    }
    Ok(out)
}

fn first_record() -> Result<BTreeMap<String, String>> {
    let text = fs::read_to_string(CORPUS_PATH).map_err(|_| Error::internal(DETAIL_FIELD))?;
    let mut fields = BTreeMap::new();
    for line in text.lines().take(11) {
        let (key, value) = line
            .split_once(" = ")
            .ok_or_else(|| Error::invalid_argument(DETAIL_FIELD))?;
        fields.insert(key.to_owned(), value.to_owned());
    }
    Ok(fields)
}

fn field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| Error::invalid_argument(DETAIL_FIELD))
}

fn fixed<const N: usize>(fields: &BTreeMap<String, String>, key: &str) -> Result<[u8; N]> {
    hex_bytes(field(fields, key)?)?
        .try_into()
        .map_err(|_| Error::invalid_length(DETAIL_FIELD))
}

// REQ: PQC-ALG-001
#[test]
fn kat_round_trips_through_the_simd_kernel() -> Result<()> {
    let kernel = SimdMlKemKernel::new();
    let fields = first_record()?;
    let d = fixed::<32>(&fields, "d")?;
    let z = fixed::<32>(&fields, "z")?;
    let message = fixed::<32>(&fields, "msg")?;
    let (pk, sk) = MlKem512::keygen_derand_with_kernel(&kernel, &d, &z)?;
    assert_eq!(pk.as_bytes(), hex_bytes(field(&fields, "pk")?)?.as_slice());
    assert_eq!(
        sk.as_secret_slice(),
        hex_bytes(field(&fields, "sk")?)?.as_slice()
    );
    let (ct, ss) = MlKem512::encaps_derand_with_kernel(&kernel, &pk, &message)?;
    assert_eq!(ct.as_bytes(), hex_bytes(field(&fields, "ct")?)?.as_slice());
    assert_eq!(
        ss.as_secret_slice(),
        hex_bytes(field(&fields, "ss")?)?.as_slice()
    );
    let decapsulated = MlKem512::decaps_with_kernel(&kernel, &sk, &ct)?;
    assert_eq!(decapsulated.as_secret_slice(), ss.as_secret_slice());
    let invalid = MlKem512Ciphertext::from_bytes(&hex_bytes(field(&fields, "ct_n")?)?)?;
    assert_eq!(
        MlKem512::decaps_with_kernel(&kernel, &sk, &invalid)?.as_secret_slice(),
        hex_bytes(field(&fields, "ss_n")?)?.as_slice()
    );
    Ok(())
}
