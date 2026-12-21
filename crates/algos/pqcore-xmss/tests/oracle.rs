//! Third-party XMSS/XMSS^MT oracle corpus from the pinned CC0 reference.
//!
//! Every record is verified. Records with a per-layer tree height of at most
//! five are also re-signed at the same index with the same seed and compared
//! byte for byte. Taller trees are expensive to re-sign with the pure-Rust
//! treehash (the full corpus took about 27 minutes in release), so they are
//! covered by the ignored `oracle_resigns_tall_trees` test while their
//! signatures are still verified here. The corpus covers the SHA-256 family
//! only, as `testdata/xmss/README.md` explains.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::path::Path;

use pqcore_types::Result;
use pqcore_xmss::kernel::PortableXmssKernel;
use pqcore_xmss::params::{XmssHash, XmssSpec};
use pqcore_xmss::xmss::{self, SecretKey};
use pqcore_xmss::xmssmt;

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/xmss/oracle.txt"
);

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(pair, 16).expect("hex")
        })
        .collect()
}

fn mt_oid(oid: u32) -> Option<(usize, usize)> {
    Some(match oid {
        1 => (20, 2),
        2 => (20, 4),
        3 => (40, 2),
        4 => (40, 4),
        5 => (40, 8),
        6 => (60, 3),
        7 => (60, 6),
        8 => (60, 12),
        _ => return None,
    })
}

struct Record {
    kind: String,
    oid: u32,
    index: u64,
    pk: Vec<u8>,
    sig: Vec<u8>,
    msg: Vec<u8>,
    spec: XmssSpec,
}

fn records() -> Vec<Record> {
    let text = fs::read_to_string(Path::new(CORPUS)).expect("oracle corpus");
    let mut out = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line == "DONE" {
            continue;
        }
        let mut fields = line.split(' ');
        let kind = fields.next().expect("kind").to_owned();
        let oid: u32 = fields.next().expect("oid").parse().expect("oid");
        let index: u64 = fields.next().expect("index").parse().expect("index");
        let pk = hex(fields.next().expect("pk"));
        let sig = hex(fields.next().expect("sig"));
        let msg = hex(fields.next().expect("msg"));
        let spec = if kind == "xmss" {
            XmssSpec::lookup_xmss(oid, XmssHash::Sha2_256).expect("xmss spec")
        } else {
            let (height, layers) = mt_oid(oid).expect("mt oid");
            XmssSpec::lookup_mt(oid, XmssHash::Sha2_256, height, layers).expect("mt spec")
        };
        out.push(Record {
            kind,
            oid,
            index,
            pk,
            sig,
            msg,
            spec,
        });
    }
    out
}

fn public_key(record: &Record) -> Vec<u8> {
    let mut public_key = vec![0_u8; record.spec.public_key_bytes()];
    public_key[..4].copy_from_slice(&record.spec.oid.to_be_bytes());
    public_key[4..].copy_from_slice(&record.pk);
    public_key
}

fn verify(record: &Record) -> Result<()> {
    let kernel = PortableXmssKernel::new();
    let public_key = public_key(record);
    if record.spec.layers == 1 {
        xmss::verify(&kernel, record.spec, &public_key, &record.msg, &record.sig)
    } else {
        xmssmt::verify(&kernel, record.spec, &public_key, &record.msg, &record.sig)
    }
}

fn resign(record: &Record) -> Vec<u8> {
    let n = record.spec.hash.n();
    let mut seed = [0_u8; 96];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = u8::try_from(i % 256).unwrap_or(0);
    }
    let mut s_xmss = [0_u8; 32];
    s_xmss[..n].copy_from_slice(&seed[..n]);
    let mut sk_prf = [0_u8; 32];
    sk_prf[..n].copy_from_slice(&seed[n..2 * n]);
    let mut public_seed = [0_u8; 32];
    public_seed[..n].copy_from_slice(&record.pk[n..2 * n]);
    let mut root = [0_u8; 32];
    root[..n].copy_from_slice(&record.pk[..n]);
    let key = SecretKey::new(record.index, &s_xmss, &sk_prf, &root, &public_seed);
    let mut regenerated = vec![0_u8; record.spec.signature_bytes()];
    let kernel = PortableXmssKernel::new();
    let result: Result<()> = if record.spec.layers == 1 {
        xmss::sign(
            &kernel,
            record.spec,
            &key,
            record.index,
            &record.msg,
            &mut regenerated,
        )
    } else {
        xmssmt::sign(
            &kernel,
            record.spec,
            &key,
            record.index,
            &record.msg,
            &mut regenerated,
        )
    };
    result.unwrap_or_else(|error| panic!("{} {}: re-sign: {error}", record.kind, record.oid));
    regenerated
}

// REQ: PQC-ALG-003
#[test]
fn oracle_records_verify_and_short_trees_resign() {
    let records = records();
    assert_eq!(records.len(), 8);
    let mut resigned = 0;
    for record in &records {
        verify(record).unwrap_or_else(|error| panic!("{} {}: {error}", record.kind, record.oid));
        if record.spec.tree_height() <= 5 {
            assert_eq!(
                resign(record),
                record.sig,
                "{} {}: regenerated signature",
                record.kind,
                record.oid
            );
            resigned += 1;
        }
    }
    assert_eq!(resigned, 3);
}

// REQ: PQC-ALG-003
#[test]
#[ignore = "re-signing tall trees costs minutes; run with --ignored in release"]
fn oracle_resigns_tall_trees() {
    for record in records() {
        if record.spec.tree_height() > 10 {
            assert_eq!(resign(&record), record.sig);
        }
    }
}
