//! Integer NTT over `q = 12289`, Montgomery arithmetic, and verification.
//!
//! This is the integer-only part of FN-DSA: it is used for verification, for
//! recomputing public keys from private keys, and for completing a private
//! key. Every routine is branch-free with respect to values; loop lengths
//! depend only on the public degree.

use crate::tables::{GM_B, IGM_B};
use pqcore_types::{Error, Result};

/// Modulus.
pub const Q: u32 = 12_289;
const Q0I: u32 = 12_287;
const R: u32 = 4091;
const R2: u32 = 10_952;

/// Detail value for a malformed polynomial.
pub const DETAIL_POLY: u32 = 0x0F10;

/// Accepts the aggregate signature when its squared norm is at most this
/// bound (indexed by `logn`), matching the specification's
/// `floor(beta^2)`.
pub const L2_BOUND: [u32; 11] = [
    0, 101_498, 208_714, 428_865, 892_039, 1_852_696, 3_842_630, 7_959_734, 16_468_416, 34_034_726,
    70_265_242,
];

fn at(values: &[u16], index: usize) -> u16 {
    values.get(index).copied().unwrap_or(0)
}

fn put(values: &mut [u16], index: usize, value: u16) {
    if let Some(slot) = values.get_mut(index) {
        *slot = value;
    }
}

fn gm(index: usize) -> u16 {
    GM_B.get(index).copied().unwrap_or(0)
}

fn igm(index: usize) -> u16 {
    IGM_B.get(index).copied().unwrap_or(0)
}

/// Reduces a small signed integer modulo `q`.
pub fn mq_conv_small(value: i32) -> u32 {
    let mut y = u32::from_ne_bytes(value.to_ne_bytes());
    y = y.wrapping_add(Q & 0_u32.wrapping_sub(y >> 31));
    y
}

/// Addition modulo `q`; both operands must be in `0..q`.
pub fn mq_add(x: u32, y: u32) -> u32 {
    let mut d = x.wrapping_add(y).wrapping_sub(Q);
    d = d.wrapping_add(Q & 0_u32.wrapping_sub(d >> 31));
    d
}

/// Subtraction modulo `q`; both operands must be in `0..q`.
pub fn mq_sub(x: u32, y: u32) -> u32 {
    let mut d = x.wrapping_sub(y);
    d = d.wrapping_add(Q & 0_u32.wrapping_sub(d >> 31));
    d
}

/// Division by two modulo `q`.
pub fn mq_rshift1(x: u32) -> u32 {
    let value = x.wrapping_add(Q & 0_u32.wrapping_sub(x & 1));
    value >> 1
}

/// Montgomery multiplication: `x*y/R mod q`.
pub fn mq_montymul(x: u32, y: u32) -> u32 {
    let z = x.wrapping_mul(y);
    let w = z.wrapping_mul(Q0I) & 0xFFFF;
    let mut z = z.wrapping_add(w.wrapping_mul(Q)) >> 16;
    z = z.wrapping_sub(Q);
    z.wrapping_add(Q & 0_u32.wrapping_sub(z >> 31))
}

/// Montgomery squaring.
pub fn mq_montysqr(x: u32) -> u32 {
    mq_montymul(x, x)
}

/// Division `x/y` modulo `q` via Fermat inversion.
pub fn mq_div_12289(x: u32, y: u32) -> u32 {
    let y0 = mq_montymul(y, R2);
    let y1 = mq_montysqr(y0);
    let y2 = mq_montymul(y1, y0);
    let y3 = mq_montymul(y2, y1);
    let y4 = mq_montysqr(y3);
    let y5 = mq_montysqr(y4);
    let y6 = mq_montysqr(y5);
    let y7 = mq_montysqr(y6);
    let y8 = mq_montysqr(y7);
    let y9 = mq_montymul(y8, y2);
    let y10 = mq_montymul(y9, y8);
    let y11 = mq_montysqr(y10);
    let y12 = mq_montysqr(y11);
    let y13 = mq_montymul(y12, y9);
    let y14 = mq_montysqr(y13);
    let y15 = mq_montysqr(y14);
    let y16 = mq_montymul(y15, y10);
    let y17 = mq_montysqr(y16);
    let y18 = mq_montymul(y17, y0);
    mq_montymul(y18, x)
}

/// Forward NTT in place.
pub fn ntt(a: &mut [u16], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let mut t = n;
    let mut m = 1_usize;
    while m < n {
        let ht = t >> 1;
        let mut i = 0_usize;
        let mut j1 = 0_usize;
        while i < m {
            let s = u32::from(gm(m.wrapping_add(i)));
            let j2 = j1.wrapping_add(ht);
            let mut j = j1;
            while j < j2 {
                let u = u32::from(at(a, j));
                let v = mq_montymul(u32::from(at(a, j.wrapping_add(ht))), s);
                put(a, j, u16::try_from(mq_add(u, v) & 0xFFFF).unwrap_or(0));
                put(
                    a,
                    j.wrapping_add(ht),
                    u16::try_from(mq_sub(u, v) & 0xFFFF).unwrap_or(0),
                );
                j = j.wrapping_add(1);
            }
            i = i.wrapping_add(1);
            j1 = j1.wrapping_add(t);
        }
        t = ht;
        m = m.wrapping_shl(1);
    }
}

/// Inverse NTT in place.
pub fn intt(a: &mut [u16], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let mut t = 1_usize;
    let mut m = n;
    while m > 1 {
        let hm = m >> 1;
        let dt = t << 1;
        let mut i = 0_usize;
        let mut j1 = 0_usize;
        while i < hm {
            let s = u32::from(igm(hm.wrapping_add(i)));
            let j2 = j1.wrapping_add(t);
            let mut j = j1;
            while j < j2 {
                let u = u32::from(at(a, j));
                let v = u32::from(at(a, j.wrapping_add(t)));
                put(a, j, u16::try_from(mq_add(u, v) & 0xFFFF).unwrap_or(0));
                let w = mq_sub(u, v);
                put(
                    a,
                    j.wrapping_add(t),
                    u16::try_from(mq_montymul(w, s) & 0xFFFF).unwrap_or(0),
                );
                j = j.wrapping_add(1);
            }
            i = i.wrapping_add(1);
            j1 = j1.wrapping_add(dt);
        }
        t = dt;
        m = hm;
    }
    let mut ni = R;
    let mut m = n;
    while m > 1 {
        ni = mq_rshift1(ni);
        m >>= 1;
    }
    for u in 0..n {
        put(
            a,
            u,
            u16::try_from(mq_montymul(u32::from(at(a, u)), ni) & 0xFFFF).unwrap_or(0),
        );
    }
}

/// Converts a polynomial to Montgomery representation.
pub fn poly_tomonty(f: &mut [u16], logn: u32) {
    let n = f.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    for u in 0..n {
        put(
            f,
            u,
            u16::try_from(mq_montymul(u32::from(at(f, u)), R2) & 0xFFFF).unwrap_or(0),
        );
    }
}

/// Pointwise Montgomery product in NTT representation: `f *= g`.
pub fn poly_montymul_ntt(f: &mut [u16], g: &[u16], logn: u32) {
    let n = f.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    for u in 0..n {
        put(
            f,
            u,
            u16::try_from(mq_montymul(u32::from(at(f, u)), u32::from(at(g, u))) & 0xFFFF)
                .unwrap_or(0),
        );
    }
}

/// `f -= g`.
pub fn poly_sub(f: &mut [u16], g: &[u16], logn: u32) {
    let n = f.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    for u in 0..n {
        put(
            f,
            u,
            u16::try_from(mq_sub(u32::from(at(f, u)), u32::from(at(g, u)))).unwrap_or(0),
        );
    }
}

/// Converts a public key to NTT + Montgomery representation in place.
pub fn to_ntt_monty(h: &mut [u16], logn: u32) {
    ntt(h, logn);
    poly_tomonty(h, logn);
}

/// Compares the aggregate vector `(s1, s2)` against the norm bound.
pub fn is_short(s1: &[i16], s2: &[i16], logn: u32) -> bool {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    let mut sum: u32 = 0;
    let mut aggregate: u32 = 0;
    for u in 0..n {
        let z = i32::from(s1.get(u).copied().unwrap_or(0));
        let square = z.wrapping_mul(z);
        sum = sum.wrapping_add(u32::from_ne_bytes(square.to_ne_bytes()));
        aggregate |= sum;
        let z = i32::from(s2.get(u).copied().unwrap_or(0));
        let square = z.wrapping_mul(z);
        sum = sum.wrapping_add(u32::from_ne_bytes(square.to_ne_bytes()));
        aggregate |= sum;
    }
    sum |= 0_u32.wrapping_sub(aggregate >> 31);
    sum <= L2_BOUND.get(logn as usize).copied().unwrap_or(0)
}

/// Compares `(s1, s2)` with a precomputed saturated norm for `s1`.
pub fn is_short_half(squared_norm: u32, s2: &[i16], logn: u32) -> bool {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    let mut sum = squared_norm;
    let mut aggregate: u32 = 0_u32.wrapping_sub(sum >> 31);
    for u in 0..n {
        let z = i32::from(s2.get(u).copied().unwrap_or(0));
        let square = z.wrapping_mul(z);
        sum = sum.wrapping_add(u32::from_ne_bytes(square.to_ne_bytes()));
        aggregate |= sum;
    }
    sum |= 0_u32.wrapping_sub(aggregate >> 31);
    sum <= L2_BOUND.get(logn as usize).copied().unwrap_or(0)
}

/// Verifies `s2*h - c0` is short; `h` is in NTT+Montgomery form.
pub fn verify_raw(c0: &[u16], s2: &[i16], h: &[u16], logn: u32, tmp: &mut [u16]) -> bool {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    if tmp.len() < n || c0.len() < n || h.len() < n || s2.len() < n {
        return false;
    }
    for u in 0..n {
        let w = u32::from_ne_bytes(i32::from(s2.get(u).copied().unwrap_or(0)).to_ne_bytes());
        let w = w.wrapping_add(Q & 0_u32.wrapping_sub(w >> 31));
        put(tmp, u, u16::try_from(w & 0xFFFF).unwrap_or(0));
    }
    ntt(tmp, logn);
    poly_montymul_ntt(tmp, h, logn);
    intt(tmp, logn);
    poly_sub(tmp, c0, logn);
    let mut s1 = [0_i16; 1024];
    for u in 0..n {
        let mut w = i32::from(tmp.get(u).copied().unwrap_or(0));
        let adjust = i32::try_from(
            Q & 0_u32
                .wrapping_sub(((Q >> 1).wrapping_sub(u32::from_ne_bytes(w.to_ne_bytes()))) >> 31),
        )
        .unwrap_or(0);
        w = w.wrapping_sub(adjust);
        let bits = u16::try_from(w & 0xFFFF).unwrap_or(0);
        if let Some(slot) = s1.get_mut(u) {
            *slot = i16::from_ne_bytes(bits.to_ne_bytes());
        }
    }
    is_short(s1.get(..n).unwrap_or(&[]), s2, logn)
}

/// Computes `h = g/f mod q`; returns `false` when `f` is not invertible.
pub fn compute_public(h: &mut [u16], f: &[i8], g: &[i8], logn: u32, tmp: &mut [u16]) -> bool {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    if tmp.len() < n || h.len() < n || f.len() < n || g.len() < n {
        return false;
    }
    for u in 0..n {
        put(
            tmp,
            u,
            u16::try_from(mq_conv_small(i32::from(f.get(u).copied().unwrap_or(0)))).unwrap_or(0),
        );
        put(
            h,
            u,
            u16::try_from(mq_conv_small(i32::from(g.get(u).copied().unwrap_or(0)))).unwrap_or(0),
        );
    }
    ntt(h, logn);
    ntt(tmp, logn);
    for u in 0..n {
        let denominator = u32::from(at(tmp, u));
        if denominator == 0 {
            return false;
        }
        put(
            h,
            u,
            u16::try_from(mq_div_12289(u32::from(at(h, u)), denominator)).unwrap_or(0),
        );
    }
    intt(h, logn);
    true
}

/// Recomputes `G = (q + g*F)/f` and checks it fits in `i8`.
pub fn complete_private(
    big_g: &mut [i8],
    f: &[i8],
    g: &[i8],
    big_f: &[i8],
    logn: u32,
    tmp: &mut [u16],
) -> bool {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    if tmp.len() < n.wrapping_mul(2)
        || big_g.len() < n
        || f.len() < n
        || g.len() < n
        || big_f.len() < n
    {
        return false;
    }
    let (t1, t2) = tmp.split_at_mut(n);
    let t2 = t2.get_mut(..n).unwrap_or(&mut []);
    for u in 0..n {
        put(
            t1,
            u,
            u16::try_from(mq_conv_small(i32::from(g.get(u).copied().unwrap_or(0)))).unwrap_or(0),
        );
        put(
            t2,
            u,
            u16::try_from(mq_conv_small(i32::from(big_f.get(u).copied().unwrap_or(0))))
                .unwrap_or(0),
        );
    }
    ntt(t1, logn);
    ntt(t2, logn);
    poly_tomonty(t1, logn);
    poly_montymul_ntt(t1, t2, logn);
    for u in 0..n {
        put(
            t2,
            u,
            u16::try_from(mq_conv_small(i32::from(f.get(u).copied().unwrap_or(0)))).unwrap_or(0),
        );
    }
    ntt(t2, logn);
    for u in 0..n {
        let denominator = u32::from(at(t2, u));
        if denominator == 0 {
            return false;
        }
        put(
            t1,
            u,
            u16::try_from(mq_div_12289(u32::from(at(t1, u)), denominator)).unwrap_or(0),
        );
    }
    intt(t1, logn);
    for u in 0..n {
        let w = u32::from(at(t1, u));
        let w = w.wrapping_sub(Q & !0_u32.wrapping_sub((w.wrapping_sub(Q >> 1)) >> 31));
        let signed = i32::from_ne_bytes(w.to_ne_bytes());
        if !(-127..=127).contains(&signed) {
            return false;
        }
        if let Some(slot) = big_g.get_mut(u) {
            *slot = i8::try_from(signed).unwrap_or(0);
        }
    }
    true
}

/// Returns `true` when `s2` is invertible modulo `phi` and `q`.
pub fn is_invertible(s2: &[i16], logn: u32, tmp: &mut [u16]) -> bool {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    if tmp.len() < n || s2.len() < n {
        return false;
    }
    for u in 0..n {
        let w = u32::from_ne_bytes(i32::from(s2.get(u).copied().unwrap_or(0)).to_ne_bytes());
        let w = w.wrapping_add(Q & 0_u32.wrapping_sub(w >> 31));
        put(tmp, u, u16::try_from(w & 0xFFFF).unwrap_or(0));
    }
    ntt(tmp, logn);
    let mut aggregate: u32 = 0;
    for u in 0..n {
        aggregate |= u32::from(at(tmp, u)).wrapping_sub(1);
    }
    aggregate >> 31 == 0
}

/// Counts zeroes of the NTT of `sig` (used by key generation).
pub fn count_nttzero(sig: &[i16], logn: u32, tmp: &mut [u16]) -> u32 {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    if tmp.len() < n || sig.len() < n {
        return 0;
    }
    for u in 0..n {
        let w = u32::from_ne_bytes(i32::from(sig.get(u).copied().unwrap_or(0)).to_ne_bytes());
        let w = w.wrapping_add(Q & 0_u32.wrapping_sub(w >> 31));
        put(tmp, u, u16::try_from(w & 0xFFFF).unwrap_or(0));
    }
    ntt(tmp, logn);
    let mut count: u32 = 0;
    for u in 0..n {
        count = count.wrapping_add(u32::from(at(tmp, u)).wrapping_sub(1) >> 31);
    }
    count
}

/// Recovers `h = (c0 - s1)/s2` and checks the signature is short.
pub fn verify_recover(
    h: &mut [u16],
    c0: &[u16],
    s1: &[i16],
    s2: &[i16],
    logn: u32,
    tmp: &mut [u16],
) -> bool {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    if tmp.len() < n || h.len() < n || c0.len() < n || s1.len() < n || s2.len() < n {
        return false;
    }
    for u in 0..n {
        let mut w = u32::from_ne_bytes(i32::from(s2.get(u).copied().unwrap_or(0)).to_ne_bytes());
        w = w.wrapping_add(Q & 0_u32.wrapping_sub(w >> 31));
        put(tmp, u, u16::try_from(w & 0xFFFF).unwrap_or(0));
        let mut w = u32::from_ne_bytes(i32::from(s1.get(u).copied().unwrap_or(0)).to_ne_bytes());
        w = w.wrapping_add(Q & 0_u32.wrapping_sub(w >> 31));
        w = mq_sub(u32::from(at(c0, u)), w);
        put(h, u, u16::try_from(w & 0xFFFF).unwrap_or(0));
    }
    ntt(tmp, logn);
    ntt(h, logn);
    let mut aggregate: u32 = 0;
    for u in 0..n {
        aggregate |= u32::from(at(tmp, u)).wrapping_sub(1);
        put(
            h,
            u,
            u16::try_from(mq_div_12289(u32::from(at(h, u)), u32::from(at(tmp, u)))).unwrap_or(0),
        );
    }
    intt(h, logn);
    let short = is_short(s1, s2, logn);
    let combined = !aggregate & 0_u32.wrapping_sub(u32::from(short));
    combined >> 31 != 0
}

/// Checks a decoded signature's coefficient range.
///
/// # Errors
///
/// Rejects coefficients that cannot be encoded, or an out-of-range modulus.
pub fn check_signature_coefficients(signature: &[i16]) -> Result<()> {
    for value in signature {
        if *value < -2047 || *value > 2047 {
            return Err(Error::out_of_range(DETAIL_POLY));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing,
        clippy::unreachable
    )]

    use super::*;

    fn schoolbook(a: &[u32], b: &[u32]) -> [i64; 16] {
        let n = a.len();
        let mut out = [0_i64; 16];
        for i in 0..n {
            for j in 0..n {
                let product = i64::from(a.get(i).copied().unwrap_or(0))
                    .wrapping_mul(i64::from(b.get(j).copied().unwrap_or(0)));
                let index = i.wrapping_add(j);
                if index < n {
                    if let Some(slot) = out.get_mut(index) {
                        *slot = slot.wrapping_add(product);
                    }
                } else if let Some(slot) = out.get_mut(index.wrapping_sub(n)) {
                    *slot = slot.wrapping_sub(product);
                }
            }
        }
        out
    }

    #[test]
    fn ntt_multiplies_negacyclically() {
        let logn = 4_u32;
        let n = 1_usize << logn;
        let mut a = [0_u16; 16];
        let mut b = [0_u16; 16];
        let mut a_int = [0_u32; 16];
        let mut b_int = [0_u32; 16];
        for index in 0..n {
            let av = u32::try_from(index.wrapping_mul(7).wrapping_add(3))
                .unwrap_or(0)
                .wrapping_rem(Q);
            let bv = u32::try_from(index.wrapping_mul(5).wrapping_add(1))
                .unwrap_or(0)
                .wrapping_rem(Q);
            a_int[index] = av;
            b_int[index] = bv;
            a[index] = u16::try_from(av).unwrap_or(0);
            b[index] = u16::try_from(bv).unwrap_or(0);
        }
        let expected = schoolbook(&a_int, &b_int);
        ntt(&mut a, logn);
        // The verification path keeps the second operand in NTT+Montgomery
        // form, so the pointwise product lands back in the plain domain.
        to_ntt_monty(&mut b, logn);
        poly_montymul_ntt(&mut a, &b, logn);
        intt(&mut a, logn);
        for index in 0..n {
            let value = u32::from(a[index]).wrapping_rem(Q);
            let wanted = u32::try_from(expected[index].rem_euclid(i64::from(Q))).unwrap_or(0);
            assert_eq!(value, wanted, "index {index}");
        }
    }

    #[test]
    fn montgomery_identities() {
        let x = 1234_u32;
        let y = 5678_u32;
        let montgomery = mq_montymul(x, y);
        let recovered = u64::from(montgomery)
            .wrapping_mul(u64::from(R))
            .wrapping_rem(u64::from(Q));
        let direct = u64::from(x)
            .wrapping_mul(u64::from(y))
            .wrapping_rem(u64::from(Q));
        assert_eq!(recovered, direct);
        assert_eq!(mq_div_12289(x.wrapping_mul(y).wrapping_rem(Q), y), x);
    }

    #[test]
    fn norm_bound_edges() {
        let mut s = [0_i16; 512];
        assert!(is_short(&s, &s, 9));
        s[0] = 1;
        assert!(is_short(&s, &[0_i16; 512], 9));
        // A vector just under the bound is accepted, just over is rejected.
        s[0] = 5833;
        assert!(is_short(&s, &[0_i16; 512], 9));
        s[0] = 5834;
        assert!(!is_short(&s, &[0_i16; 512], 9));
    }
}
