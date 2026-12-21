//! Kani harnesses for bounded XMSS/XMSS^MT properties.
//!
//! Full Merkle-tree correctness, signature unforgeability, collision
//! resistance, filesystem durability, and side-channel freedom are outside
//! what a bounded model checker can establish and are not attempted.

use crate::params::{WotspParams, XmssHash, XmssSpec};

// REQ: PQC-ALG-004
#[kani::proof]
fn wots_len_formula() {
    let hash: u8 = kani::any();
    kani::assume(hash <= 3);
    let hash = match hash {
        0 => XmssHash::Sha2_256,
        1 => XmssHash::Sha2_192,
        2 => XmssHash::Shake256_256,
        _ => XmssHash::Shake256_192,
    };
    let wots = WotspParams::new(hash);
    assert_eq!(wots.len(), wots.len1() + wots.len2());
    assert_eq!(wots.len(), if hash.n() == 32 { 67 } else { 51 });
}

// REQ: PQC-ALG-004
#[kani::proof]
fn xmss_index_bytes_represent_every_index() {
    for spec in XmssSpec::CATALOG {
        assert!(spec.index_bytes().saturating_mul(8) >= spec.height);
    }
}

// REQ: PQC-ALG-004
#[kani::proof]
#[kani::unwind(13)]
fn xmssmt_index_split_reconstructs() {
    let height: usize = kani::any();
    let layers: usize = kani::any();
    kani::assume(layers >= 1 && layers <= 12);
    kani::assume(height >= layers && height <= 60);
    kani::assume(height % layers == 0);
    let index: u64 = kani::any();
    kani::assume(index < (1_u64 << height));
    let tree_height = height / layers;
    let mask = (1_u64 << tree_height) - 1;
    let mut tree = index >> tree_height;
    let mut rebuilt = index & mask;
    let mut shift = tree_height;
    for _ in 0..layers {
        let leaf = tree & mask;
        rebuilt |= leaf << shift;
        shift += tree_height;
        tree >>= tree_height;
    }
    assert_eq!(rebuilt, index);
}
