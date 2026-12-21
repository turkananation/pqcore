//! SLH-DSA parameter derivation tests (FIPS 205 Equations 5.1-5.4).

use pqcore_slhdsa::{
    SlhDsaParams, SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s,
    SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f,
    SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
};
use pqcore_types::traits::Signature;

fn ceil_div(value: usize, divisor: usize) -> usize {
    value
        .wrapping_add(divisor.wrapping_sub(1))
        .checked_div(divisor)
        .unwrap_or(0)
}

/// FIPS 205 Algorithm 1.
fn len2(n: usize, lg_w: usize) -> usize {
    let w = 1_usize
        .checked_shl(u32::try_from(lg_w).unwrap_or(0))
        .unwrap_or(0);
    let mut checksum = ceil_div(n.wrapping_mul(8), lg_w).wrapping_mul(w.wrapping_sub(1));
    let mut result = 0_usize;
    loop {
        result = result.wrapping_add(1);
        checksum = checksum.checked_div(w).unwrap_or(0);
        if checksum == 0 {
            return result;
        }
    }
}

fn check<P: SlhDsaParams + Signature>() {
    let n = P::N;
    let h = P::H;
    let d = P::D;
    let hp = P::H_PRIME;
    let a = P::A;
    let k = P::K;
    let lg_w = P::LG_W;
    assert_eq!(lg_w, 4);
    assert_eq!(h.checked_rem(d), Some(0));
    assert_eq!(hp, h.checked_div(d).unwrap_or(0));
    assert_eq!(
        P::LEN,
        ceil_div(n.wrapping_mul(8), lg_w).wrapping_add(len2(n, lg_w))
    );
    let m = ceil_div(k.wrapping_mul(a), 8)
        .wrapping_add(ceil_div(h.wrapping_sub(hp), 8))
        .wrapping_add(ceil_div(hp, 8));
    assert_eq!(P::M, m);
    assert_eq!(P::PUBLIC_KEY_BYTES, n.wrapping_mul(2));
    assert_eq!(P::SECRET_KEY_BYTES, n.wrapping_mul(4));
    let fors = k.wrapping_mul(a.wrapping_add(1)).wrapping_mul(n);
    let ht = d.wrapping_mul(P::LEN).wrapping_add(h).wrapping_mul(n);
    assert_eq!(
        <P as Signature>::SIGNATURE_BYTES,
        n.wrapping_add(fors).wrapping_add(ht)
    );
}

// REQ: PQC-ALG-003
#[test]
fn derived_sizes_match_fips_205() {
    check::<SlhDsaSha2_128s>();
    check::<SlhDsaSha2_128f>();
    check::<SlhDsaSha2_192s>();
    check::<SlhDsaSha2_192f>();
    check::<SlhDsaSha2_256s>();
    check::<SlhDsaSha2_256f>();
    check::<SlhDsaShake128s>();
    check::<SlhDsaShake128f>();
    check::<SlhDsaShake192s>();
    check::<SlhDsaShake192f>();
    check::<SlhDsaShake256s>();
    check::<SlhDsaShake256f>();
}
