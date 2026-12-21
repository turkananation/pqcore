//! Catalog coverage, round trips, and strict-codec negatives for XMSS.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects
)]

use pqcore_xmss::codec::{public_key, signature};
use pqcore_xmss::kernel::PortableXmssKernel;
use pqcore_xmss::params::{XmssHash, XmssSpec};
use pqcore_xmss::xmss::{self, SecretKey};
use pqcore_xmss::xmssmt;

fn key(
    spec: XmssSpec,
    index: u64,
    root: &[u8; 32],
    s_xmss: &[u8; 32],
    seed: &[u8; 32],
) -> SecretKey {
    let mut sk_prf = [0_u8; 32];
    let n = spec.hash.n();
    sk_prf[..n].fill(0x22);
    SecretKey::new(index, s_xmss, &sk_prf, root, seed)
}

fn run(spec: XmssSpec) {
    let kernel = PortableXmssKernel::new();
    let n = spec.hash.n();
    let mut s_xmss = [0_u8; 32];
    let mut seed = [0_u8; 32];
    s_xmss[..n].fill(0x44);
    seed[..n].fill(0x55);
    let root = if spec.layers == 1 {
        xmss::keygen(&kernel, spec, &s_xmss[..n], &seed[..n]).expect("keygen")
    } else {
        xmssmt::keygen(&kernel, spec, &s_xmss[..n], &seed[..n]).expect("keygen")
    };
    let mut public_key_bytes = vec![0_u8; spec.public_key_bytes()];
    if spec.layers == 1 {
        xmss::encode_public_key(&kernel, spec, &root[..n], &seed[..n], &mut public_key_bytes)
            .expect("encode");
    } else {
        xmssmt::encode_public_key(&kernel, spec, &root[..n], &seed[..n], &mut public_key_bytes)
            .expect("encode");
    }
    let parsed = public_key(&public_key_bytes, spec).expect("parse pk");
    assert_eq!(parsed.root, &root[..n]);
    assert_eq!(parsed.seed, &seed[..n]);
    let index = 3_u64;
    let key = key(spec, index, &root, &s_xmss, &seed);
    let mut sig = vec![0_u8; spec.signature_bytes()];
    if spec.layers == 1 {
        xmss::sign(&kernel, spec, &key, index, b"catalog", &mut sig)
            .unwrap_or_else(|error| panic!("{spec:?} sign: {error}"));
        xmss::verify(&kernel, spec, &public_key_bytes, b"catalog", &sig)
            .unwrap_or_else(|error| panic!("{spec:?} verify: {error}"));
        xmss::verify(&kernel, spec, &public_key_bytes, b"other", &sig)
            .expect_err("message binding");
    } else {
        xmssmt::sign(&kernel, spec, &key, index, b"catalog", &mut sig)
            .unwrap_or_else(|error| panic!("{spec:?} sign: {error}"));
        xmssmt::verify(&kernel, spec, &public_key_bytes, b"catalog", &sig)
            .unwrap_or_else(|error| panic!("{spec:?} verify: {error}"));
        xmssmt::verify(&kernel, spec, &public_key_bytes, b"other", &sig)
            .expect_err("message binding");
    }
    let parsed = signature(&sig, spec).expect("parse sig");
    assert_eq!(parsed.index, index);
    // Tampering with each field class is rejected.
    for offset in [
        0_usize,
        spec.index_bytes(),
        spec.index_bytes() + n,
        sig.len() - 1,
    ] {
        let mut bad = sig.clone();
        if let Some(byte) = bad.get_mut(offset) {
            *byte ^= 0x01;
        }
        let result = if spec.layers == 1 {
            xmss::verify(&kernel, spec, &public_key_bytes, b"catalog", &bad)
        } else {
            xmssmt::verify(&kernel, spec, &public_key_bytes, b"catalog", &bad)
        };
        assert!(result.is_err(), "tamper at {offset}");
    }
}

// REQ: PQC-ALG-004
#[test]
fn all_44_catalog_entries_have_exact_metadata() {
    assert_eq!(XmssSpec::CATALOG.len(), 44);
    for spec in XmssSpec::CATALOG {
        assert!(spec.is_valid(), "{spec:?}");
        let n = spec.hash.n();
        assert_eq!(spec.public_key_bytes(), 4 + 2 * n);
        assert_eq!(
            spec.signature_bytes(),
            spec.index_bytes() + n * (1 + spec.layers * spec.wots().len() + spec.height)
        );
        assert_eq!(
            spec.index_bytes(),
            if spec.layers == 1 {
                4
            } else {
                spec.height.div_ceil(8)
            }
        );
        assert_eq!(spec.wots().len(), if n == 32 { 67 } else { 51 });
        assert_eq!(spec.secret_key_bytes(), spec.index_bytes() + 4 * n);
    }
}

// REQ: PQC-ALG-004
#[test]
fn roundtrip_for_every_hash_and_layer_count() {
    for hash in XmssHash::ALL {
        for layers in [1_usize, 2, 3, 4, 6, 8, 12] {
            let height = if layers == 1 { 4 } else { layers * 2 };
            let spec = XmssSpec::new(0x01, hash, height, layers);
            run(spec);
        }
    }
}

// REQ: PQC-ALG-004
#[test]
fn codec_rejects_malformed_encodings() {
    let spec = XmssSpec::new(0x01, XmssHash::Sha2_256, 10, 1);
    let short = [0_u8; 67];
    assert!(public_key(&short, spec).is_err());
    let mut wrong_oid = [0_u8; 68];
    wrong_oid[3] = 0x02;
    assert!(public_key(&wrong_oid, spec).is_err());
    let mut sig = vec![0_u8; spec.signature_bytes()];
    sig[2] = 0x04;
    assert!(signature(&sig, spec).is_err(), "index 2^10 is out of range");
    sig[2] = 0;
    assert!(signature(&sig, spec).is_ok());
    let mut trailing = sig.clone();
    trailing.push(0);
    assert!(signature(&trailing, spec).is_err());
}
