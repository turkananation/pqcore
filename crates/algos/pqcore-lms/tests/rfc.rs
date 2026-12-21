//! RFC 8554 Appendix F and RFC 9858 Appendix A vectors.
//!
//! Every record is verified. Where the RFC publishes the private key and the
//! tree is small enough to regenerate (`h <= 10`), the public key is
//! recomputed, and for single-level signatures the signature is recomputed
//! with the RFC's own `C` randomizer and compared byte-for-byte.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqcore_lms::hss;
use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::lms::{encode_public_key, sign, spec_from_typecodes, tree_params};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/lms");

type Record = BTreeMap<String, String>;

fn records(file: &str) -> Vec<(String, Record)> {
    let path = Path::new(ROOT).join(file);
    let text = fs::read_to_string(path).expect("corpus file");
    let mut out = Vec::new();
    let mut name = String::new();
    let mut record = Record::new();
    for line in text.lines() {
        if let Some(inner) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if !name.is_empty() {
                out.push((name.clone(), core::mem::take(&mut record)));
            }
            name = inner.to_owned();
        } else if let Some((key, value)) = line.split_once(" = ") {
            record.insert(key.to_owned(), value.to_owned());
        }
    }
    if !name.is_empty() {
        out.push((name, record));
    }
    out
}

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd hex length");
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(pair, 16).expect("hex")
        })
        .collect()
}

fn field<'a>(record: &'a Record, key: &str) -> &'a str {
    record.get(key).map(String::as_str).expect(key)
}

fn run(name: &str, record: &Record) {
    let kernel = PortableLmsKernel::new();
    let public_key = hex(field(record, "public_key"));
    let message = hex(field(record, "message"));
    let signature = hex(field(record, "signature"));
    hss::verify(&kernel, &public_key, &message, &signature)
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    let levels = hss::levels(&public_key).expect("levels");
    let top = &public_key[4..];
    let lms_tc = u32::from_be_bytes(top[..4].try_into().expect("type"));
    let ots_tc = u32::from_be_bytes(top[4..8].try_into().expect("ots type"));
    let spec = spec_from_typecodes(lms_tc, ots_tc)
        .unwrap_or_else(|error| panic!("{name}: spec {lms_tc:x} {ots_tc:x}: {error}"));
    if let Some(seed_text) = record.get("seed0") {
        if spec.height <= 10 {
            let seed = hex(seed_text);
            let id = hex(field(record, "i0"));
            let id: [u8; 16] = id.try_into().expect("identifier");
            let mut expected = vec![0_u8; top.len()];
            encode_public_key(&kernel, spec, &id, &seed, &mut expected).expect("keygen");
            assert_eq!(expected, top, "{name}: regenerated top public key");
        }
    }
    if levels == 1 && spec.height <= 10 {
        if let Some(seed_text) = record.get("seed0") {
            let seed = hex(seed_text);
            let id = hex(field(record, "i0"));
            let id: [u8; 16] = id.try_into().expect("identifier");
            let inner = &signature[4..];
            let q = u32::from_be_bytes(inner[..4].try_into().expect("q"));
            let n = spec.ots.n();
            let c = &inner[8..8 + n];
            let mut regenerated = vec![0_u8; tree_params(spec).signature_bytes()];
            sign(&kernel, spec, &id, &seed, q, c, &message, &mut regenerated).expect("re-sign");
            assert_eq!(regenerated, inner, "{name}: regenerated signature");
        }
    }
}

// REQ: PQC-ALG-003
#[test]
fn rfc8554_appendix_f() {
    let records = records("rfc8554_appendix_f.txt");
    assert_eq!(records.len(), 2);
    for (name, record) in &records {
        run(name, record);
    }
}

// REQ: PQC-ALG-003
#[test]
fn rfc9858_appendix_a() {
    let records = records("rfc9858_appendix_a.txt");
    assert_eq!(records.len(), 4);
    for (name, record) in &records {
        run(name, record);
    }
}
