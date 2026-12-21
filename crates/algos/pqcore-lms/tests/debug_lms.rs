//! Temporary debug harness.

use pqcore_lms::kernel::PortableLmsKernel;
use pqcore_lms::lms::{
    encode_public_key, interior, sign, spec_from_typecodes, subtree_root,
};
use pqcore_lms::lmots::{ots_public_key, pk_from_signature};

#[test]
fn debug_lms_chain() {
    let kernel = PortableLmsKernel::new();
    let spec = spec_from_typecodes(0x05, 0x04).expect("spec");
    let id = [1u8; 16];
    let seed = [2u8; 32];
    let mut pk = [0u8; 56];
    encode_public_key(&kernel, spec, &id, &seed, &mut pk).expect("pk");
    let mut sig = [0u8; 1292];
    sign(&kernel, spec, &id, &seed, 3, &[9u8; 32], b"hello", &mut sig).expect("sign");
    let ots_len = spec.ots.signature_bytes();
    let mut kc = [0u8; 32];
    pk_from_signature(&kernel, spec.ots, 4, &id, 3, b"hello", &sig[4..4 + ots_len], &mut kc)
        .expect("kc");
    let mut ko = [0u8; 32];
    ots_public_key(&kernel, spec.ots, &id, 3, &seed, &mut ko).expect("ko");
    assert_eq!(kc, ko);
    let h = spec.height;
    let leaves = 1u32 << h;
    let mut node_num = leaves + 3;
    let mut node = [0u8; 32];
    {
        let domain = pqcore_lms::lmots::D_LEAF.to_be_bytes();
        let mut hasher = pqcore_lms::hash::Hasher::new(spec.ots.hash()).expect("hasher");
        hasher.update(&id).expect("id");
        hasher.update(&node_num.to_be_bytes()).expect("num");
        hasher.update(&domain).expect("domain");
        hasher.update(&kc).expect("kc");
        hasher.finish(&mut node).expect("finish");
    }
    let path_off = 4 + ots_len + 4;
    {
        let mut l2 = [0u8; 32];
        let mut l3 = [0u8; 32];
        let mut p01 = [0u8; 32];
        subtree_root(&kernel, spec, &id, &seed, 2, 0, &mut l2).expect("l2");
        subtree_root(&kernel, spec, &id, &seed, 3, 0, &mut l3).expect("l3");
        subtree_root(&kernel, spec, &id, &seed, 2, 1, &mut p01).expect("p01");
        println!("leaf2={l2:02x?}\nleaf3={l3:02x?}\np01={p01:02x?}");
        println!("path0={:02x?}", &sig[path_off..path_off+32]);
        let mut hn = [0u8; 32];
        {
            let domain = pqcore_lms::lmots::D_LEAF.to_be_bytes();
            let mut hasher = pqcore_lms::hash::Hasher::new(spec.ots.hash()).expect("hasher");
            hasher.update(&id).expect("id");
            hasher.update(&35u32.to_be_bytes()).expect("num");
            hasher.update(&domain).expect("domain");
            hasher.update(&kc).expect("kc");
            hasher.finish(&mut hn).expect("finish");
        }
        println!("hashed_leaf3={hn:02x?}");
    }
    for level in 0..h {
        let path = &sig[path_off + (level as usize) * 32..path_off + (level as usize) * 32 + 32];
        let parent = node_num >> 1;
        let mut children = [0u8; 64];
        if node_num & 1 == 0 {
            children[..32].copy_from_slice(&node);
            children[32..].copy_from_slice(path);
        } else {
            children[..32].copy_from_slice(path);
            children[32..].copy_from_slice(&node);
        }
        let mut out = [0u8; 32];
        interior(&kernel, spec, &id, parent, &children, &mut out).expect("interior");
        let mut expected = [0u8; 32];
        subtree_root(&kernel, spec, &id, &seed, (3u32 >> (level + 1)) << (level + 1), level + 1, &mut expected)
            .expect("sub");
        println!("level {level}: got={out:02x?}\n           exp={expected:02x?}");
        node = out;
        node_num = parent;
    }
    println!("root={:02x?}", &pk[24..]);
}
