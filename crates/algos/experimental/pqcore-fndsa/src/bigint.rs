//! Bounded multi-precision integers and modular arithmetic for FN-DSA key
//! generation.
//!
//! This is a fixed-layout port of the Falcon v1.2 key-generation helpers. Big
//! integers are arrays of 31-bit words stored in `u32` values: the top bit of
//! every word is zero so carries are easy to track. Signed values use two's
//! complement. Nothing here allocates, and every loop bound depends only on
//! public lengths.

use crate::tables::SmallPrime;

/// Mask for a 31-bit word.
pub(crate) const M31: u32 = 0x7FFF_FFFF;

/// Reads a word, or zero out of range.
fn at(values: &[u32], index: usize) -> u32 {
    values.get(index).copied().unwrap_or(0)
}

/// Writes a word, ignoring out-of-range writes.
fn put(values: &mut [u32], index: usize, value: u32) {
    if let Some(slot) = values.get_mut(index) {
        *slot = value;
    }
}

/// Reduces a small signed integer modulo a small prime `p`, with
/// `-p < x < p`.
pub(crate) fn modp_set(x: i32, p: u32) -> u32 {
    let mut w = u32::from_ne_bytes(x.to_ne_bytes());
    w = w.wrapping_add(p & 0_u32.wrapping_sub(w >> 31));
    w
}

/// Normalizes a modular integer around zero.
pub(crate) fn modp_norm(x: u32, p: u32) -> i32 {
    let adjust = p & (((x.wrapping_sub((p.wrapping_add(1)) >> 1)) >> 31).wrapping_sub(1));
    i32::from_ne_bytes(x.wrapping_sub(adjust).to_ne_bytes())
}

/// Computes `-1/p mod 2^31` for an odd 31-bit `p`.
pub(crate) fn modp_ninv31(p: u32) -> u32 {
    let mut y = 2_u32.wrapping_sub(p);
    y = y.wrapping_mul(2_u32.wrapping_sub(p.wrapping_mul(y)));
    y = y.wrapping_mul(2_u32.wrapping_sub(p.wrapping_mul(y)));
    y = y.wrapping_mul(2_u32.wrapping_sub(p.wrapping_mul(y)));
    y = y.wrapping_mul(2_u32.wrapping_sub(p.wrapping_mul(y)));
    0x7FFF_FFFF & y.wrapping_neg()
}

/// Computes `R = 2^31 mod p` for `2^30 < p < 2^31`.
pub(crate) fn modp_r(p: u32) -> u32 {
    (1_u32 << 31).wrapping_sub(p)
}

/// Addition modulo `p`.
pub(crate) fn modp_add(a: u32, b: u32, p: u32) -> u32 {
    let mut d = a.wrapping_add(b).wrapping_sub(p);
    d = d.wrapping_add(p & 0_u32.wrapping_sub(d >> 31));
    d
}

/// Subtraction modulo `p`.
pub(crate) fn modp_sub(a: u32, b: u32, p: u32) -> u32 {
    let mut d = a.wrapping_sub(b);
    d = d.wrapping_add(p & 0_u32.wrapping_sub(d >> 31));
    d
}

/// Montgomery multiplication modulo `p`; `p0i = -1/p mod 2^31`.
pub(crate) fn modp_montymul(a: u32, b: u32, p: u32, p0i: u32) -> u32 {
    let z = u64::from(a).wrapping_mul(u64::from(b));
    let w = (z.wrapping_mul(u64::from(p0i)) & u64::from(M31)).wrapping_mul(u64::from(p));
    let reduced = (z.wrapping_add(w) >> 31).wrapping_sub(u64::from(p));
    let mut d = u32::try_from(reduced & u64::from(u32::MAX)).unwrap_or(0);
    d = d.wrapping_add(p & 0_u32.wrapping_sub(d >> 31));
    d
}

/// Computes `R2 = 2^62 mod p`.
pub(crate) fn modp_r2(p: u32, p0i: u32) -> u32 {
    let mut z = modp_r(p);
    z = modp_add(z, z, p);
    z = modp_montymul(z, z, p, p0i);
    z = modp_montymul(z, z, p, p0i);
    z = modp_montymul(z, z, p, p0i);
    z = modp_montymul(z, z, p, p0i);
    z = modp_montymul(z, z, p, p0i);
    (z.wrapping_add(p & 0_u32.wrapping_sub(z & 1))) >> 1
}

/// Computes `2^(31*x) mod p`.
pub(crate) fn modp_rx(x: u32, p: u32, p0i: u32, r2: u32) -> u32 {
    let exponent = x.wrapping_sub(1);
    let mut r = r2;
    let mut z = modp_r(p);
    let mut i = 0_u32;
    while (1_u32 << i) <= exponent {
        if exponent & (1_u32 << i) != 0 {
            z = modp_montymul(z, r, p, p0i);
        }
        r = modp_montymul(r, r, p, p0i);
        i = i.wrapping_add(1);
    }
    z
}

/// Division modulo a prime `p`.
pub(crate) fn modp_div(a: u32, b: u32, p: u32, p0i: u32, r: u32) -> u32 {
    let e = p.wrapping_sub(2);
    let mut z = r;
    for i in (0..=30_u32).rev() {
        z = modp_montymul(z, z, p, p0i);
        let z2 = modp_montymul(z, b, p, p0i);
        z ^= (z ^ z2) & 0_u32.wrapping_sub((e >> i) & 1);
    }
    z = modp_montymul(z, 1, p, p0i);
    modp_montymul(a, z, p, p0i)
}

/// Reverses the low ten bits of `x`.
pub(crate) const fn rev10(x: u32) -> u32 {
    let mut value = x & 0x3FF;
    let mut reversed = 0_u32;
    let mut index = 0_u32;
    while index < 10 {
        reversed = (reversed << 1) | (value & 1);
        value >>= 1;
        index = index.wrapping_add(1);
    }
    reversed
}

/// Computes NTT and inverse-NTT twiddle tables for degree `2^logn`.
pub(crate) fn modp_mkgm2(gm: &mut [u32], igm: &mut [u32], logn: u32, g: u32, p: u32, p0i: u32) {
    let n = 1_usize << logn;
    let r2 = modp_r2(p, p0i);
    let mut root = modp_montymul(g, r2, p, p0i);
    let mut k = logn;
    while k < 10 {
        root = modp_montymul(root, root, p, p0i);
        k = k.wrapping_add(1);
    }
    let inverse = modp_div(r2, root, p, p0i, modp_r(p));
    let shift = 10_u32.wrapping_sub(logn);
    let mut x1 = modp_r(p);
    let mut x2 = modp_r(p);
    for u in 0..n {
        let v = rev10(u32::try_from(u).unwrap_or(0).wrapping_shl(shift));
        let v = usize::try_from(v).unwrap_or(0);
        put(gm, v, x1);
        put(igm, v, x2);
        x1 = modp_montymul(x1, root, p, p0i);
        x2 = modp_montymul(x2, inverse, p, p0i);
    }
}

/// NTT over a polynomial with a given stride.
pub(crate) fn modp_ntt2_ext(a: &mut [u32], stride: usize, gm: &[u32], logn: u32, p: u32, p0i: u32) {
    if logn == 0 {
        return;
    }
    let n = 1_usize << logn;
    let mut t = n;
    let mut m = 1_usize;
    while m < n {
        let ht = t >> 1;
        let mut u = 0_usize;
        let mut v1 = 0_usize;
        while u < m {
            let s = at(gm, m.wrapping_add(u));
            let mut r1 = v1.wrapping_mul(stride);
            let mut r2 = r1.wrapping_add(ht.wrapping_mul(stride));
            for _ in 0..ht {
                let x = at(a, r1);
                let y = modp_montymul(at(a, r2), s, p, p0i);
                put(a, r1, modp_add(x, y, p));
                put(a, r2, modp_sub(x, y, p));
                r1 = r1.wrapping_add(stride);
                r2 = r2.wrapping_add(stride);
            }
            u = u.wrapping_add(1);
            v1 = v1.wrapping_add(t);
        }
        t = ht;
        m = m.wrapping_shl(1);
    }
}

/// Inverse NTT over a polynomial with a given stride.
pub(crate) fn modp_intt2_ext(
    a: &mut [u32],
    stride: usize,
    igm: &[u32],
    logn: u32,
    p: u32,
    p0i: u32,
) {
    if logn == 0 {
        return;
    }
    let n = 1_usize << logn;
    let mut t = 1_usize;
    let mut m = n;
    while m > 1 {
        let hm = m >> 1;
        let dt = t << 1;
        let mut u = 0_usize;
        let mut v1 = 0_usize;
        while u < hm {
            let s = at(igm, hm.wrapping_add(u));
            let mut r1 = v1.wrapping_mul(stride);
            let mut r2 = r1.wrapping_add(t.wrapping_mul(stride));
            for _ in 0..t {
                let x = at(a, r1);
                let y = at(a, r2);
                put(a, r1, modp_add(x, y, p));
                put(a, r2, modp_montymul(modp_sub(x, y, p), s, p, p0i));
                r1 = r1.wrapping_add(stride);
                r2 = r2.wrapping_add(stride);
            }
            u = u.wrapping_add(1);
            v1 = v1.wrapping_add(dt);
        }
        t = dt;
        m = hm;
    }
    let ni = 1_u32 << (31_u32.wrapping_sub(logn));
    let mut r = 0_usize;
    for _ in 0..n {
        put(a, r, modp_montymul(at(a, r), ni, p, p0i));
        r = r.wrapping_add(stride);
    }
}

/// Computes `f' = f0^2 - X*f1^2` in place (first half).
pub(crate) fn modp_poly_rec_res(f: &mut [u32], logn: u32, p: u32, p0i: u32, r2: u32) {
    let hn = 1_usize << logn.saturating_sub(1);
    for u in 0..hn {
        let w0 = at(f, u << 1);
        let w1 = at(f, (u << 1).wrapping_add(1));
        let value = modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i);
        put(f, u, value);
    }
}

// ---------------------------------------------------------------------
// Big integers
// ---------------------------------------------------------------------

/// `a -= b` (same length), conditionally on `ctl`; returns the carry.
pub(crate) fn zint_sub(a: &mut [u32], b: &[u32], ctl: u32) -> u32 {
    let mut carry = 0_u32;
    let mask = 0_u32.wrapping_sub(ctl);
    for index in 0..a.len() {
        let aw = at(a, index);
        let w = aw.wrapping_sub(at(b, index)).wrapping_sub(carry);
        carry = w >> 31;
        let updated = aw ^ ((w & M31) ^ aw) & mask;
        put(a, index, updated);
    }
    carry
}

/// Multiplies a big integer by a small value; returns the carry word.
pub(crate) fn zint_mul_small(m: &mut [u32], x: u32) -> u32 {
    let mut carry = 0_u32;
    for index in 0..m.len() {
        let z = u64::from(at(m, index))
            .wrapping_mul(u64::from(x))
            .wrapping_add(u64::from(carry));
        put(m, index, u32::try_from(z & u64::from(M31)).unwrap_or(0));
        carry = u32::try_from(z >> 31).unwrap_or(0);
    }
    carry
}

/// Reduces an unsigned big integer modulo a small prime.
pub(crate) fn zint_mod_small_unsigned(d: &[u32], p: u32, p0i: u32, r2: u32) -> u32 {
    let mut x = 0_u32;
    for index in (0..d.len()).rev() {
        x = modp_montymul(x, r2, p, p0i);
        let mut w = at(d, index).wrapping_sub(p);
        w = w.wrapping_add(p & 0_u32.wrapping_sub(w >> 31));
        x = modp_add(x, w, p);
    }
    x
}

/// Reduces a signed big integer modulo a small prime; `rx = 2^(31*dlen)`.
pub(crate) fn zint_mod_small_signed(d: &[u32], p: u32, p0i: u32, r2: u32, rx: u32) -> u32 {
    if d.is_empty() {
        return 0;
    }
    let z = zint_mod_small_unsigned(d, p, p0i, r2);
    let sign = at(d, d.len().wrapping_sub(1)) >> 30;
    modp_sub(z, rx & 0_u32.wrapping_sub(sign), p)
}

/// `x += y*s`; `x` has one more word than `y`.
pub(crate) fn zint_add_mul_small(x: &mut [u32], y: &[u32], s: u32) {
    let mut carry = 0_u32;
    let len = y.len();
    for index in 0..len {
        let z = u64::from(at(y, index))
            .wrapping_mul(u64::from(s))
            .wrapping_add(u64::from(at(x, index)))
            .wrapping_add(u64::from(carry));
        put(x, index, u32::try_from(z & u64::from(M31)).unwrap_or(0));
        carry = u32::try_from(z >> 31).unwrap_or(0);
    }
    put(x, len, carry);
}

/// Normalizes a big integer around zero (two's complement).
pub(crate) fn zint_norm_zero(x: &mut [u32], p: &[u32]) {
    let mut result = 0_u32;
    let mut borrow = 0_u32;
    for index in (0..x.len()).rev() {
        let wx = at(x, index);
        let wp = (at(p, index) >> 1) | (borrow << 30);
        borrow = at(p, index) & 1;
        let mut cc = wp.wrapping_sub(wx);
        cc = cc.wrapping_neg().wrapping_shr(31) | 0_u32.wrapping_sub(cc >> 31);
        result |= cc & ((result & 1).wrapping_sub(1));
    }
    zint_sub(x, p, result >> 31);
}

/// Rebuilds integers from their RNS representation.
pub(crate) fn zint_rebuild_crt(
    xx: &mut [u32],
    xlen: usize,
    xstride: usize,
    num: usize,
    primes: &[SmallPrime],
    normalize_signed: bool,
    tmp: &mut [u32],
) {
    if xlen == 0 {
        return;
    }
    put(tmp, 0, primes.first().map(|prime| prime.p).unwrap_or(0));
    for u in 1..xlen {
        let prime = primes
            .get(u)
            .copied()
            .unwrap_or(SmallPrime { p: 0, g: 0, s: 0 });
        let p = prime.p;
        let s = prime.s;
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        for v in 0..num {
            let base = v.wrapping_mul(xstride);
            let xp = at(xx, base.wrapping_add(u));
            let xq = zint_mod_small_unsigned(
                xx.get(base..).unwrap_or(&[]).get(..u).unwrap_or(&[]),
                p,
                p0i,
                r2,
            );
            let xr = modp_montymul(s, modp_sub(xp, xq, p), p, p0i);
            let (target, product) = xx.split_at_mut(base);
            let _ = target;
            let x_slice = product.get_mut(..).unwrap_or(&mut []);
            zint_add_mul_small(x_slice, tmp.get(..u).unwrap_or(&[]), xr);
        }
        let target = tmp.get_mut(..u).unwrap_or(&mut []);
        let carry = zint_mul_small(target, p);
        put(tmp, u, carry);
    }
    if normalize_signed {
        for v in 0..num {
            let base = v.wrapping_mul(xstride);
            let (_, tail) = xx.split_at_mut(base);
            let x = tail.get_mut(..xlen).unwrap_or(&mut []);
            zint_norm_zero(x, tmp.get(..xlen).unwrap_or(&[]));
        }
    }
}

/// Conditionally negates a big integer.
pub(crate) fn zint_negate(a: &mut [u32], ctl: u32) {
    let mut carry = ctl;
    let mask = 0_u32.wrapping_sub(ctl) >> 1;
    for index in 0..a.len() {
        let aw = at(a, index);
        let updated = aw ^ mask;
        let value = updated.wrapping_add(carry);
        put(a, index, value & M31);
        carry = value >> 31;
    }
}

/// Replaces `(a, b)` with `((a*xa + b*xb)/2^31, (a*ya + b*yb)/2^31)`.
///
/// Returns a bit mask telling which outputs were negated.
pub(crate) fn zint_co_reduce(
    a: &mut [u32],
    b: &mut [u32],
    xa: i64,
    xb: i64,
    ya: i64,
    yb: i64,
) -> u32 {
    let len = a.len();
    let mut cca: i64 = 0;
    let mut ccb: i64 = 0;
    let uxa = u64::from_ne_bytes(xa.to_ne_bytes());
    let uxb = u64::from_ne_bytes(xb.to_ne_bytes());
    let uya = u64::from_ne_bytes(ya.to_ne_bytes());
    let uyb = u64::from_ne_bytes(yb.to_ne_bytes());
    for u in 0..len {
        let wa = at(a, u);
        let wb = at(b, u);
        let za = u64::from(wa)
            .wrapping_mul(uxa)
            .wrapping_add(u64::from(wb).wrapping_mul(uxb))
            .wrapping_add(u64::from_ne_bytes(cca.to_ne_bytes()));
        let zb = u64::from(wa)
            .wrapping_mul(uya)
            .wrapping_add(u64::from(wb).wrapping_mul(uyb))
            .wrapping_add(u64::from_ne_bytes(ccb.to_ne_bytes()));
        if u > 0 {
            put(
                a,
                u.wrapping_sub(1),
                u32::try_from(za & u64::from(M31)).unwrap_or(0),
            );
            put(
                b,
                u.wrapping_sub(1),
                u32::try_from(zb & u64::from(M31)).unwrap_or(0),
            );
        }
        cca = i64::from_ne_bytes(za.to_ne_bytes()) >> 31;
        ccb = i64::from_ne_bytes(zb.to_ne_bytes()) >> 31;
    }
    put(a, len.wrapping_sub(1), low32(cca));
    put(b, len.wrapping_sub(1), low32(ccb));
    let nega = u32::try_from(u64::from_ne_bytes(cca.to_ne_bytes()) >> 63).unwrap_or(0);
    let negb = u32::try_from(u64::from_ne_bytes(ccb.to_ne_bytes()) >> 63).unwrap_or(0);
    zint_negate(a, nega);
    zint_negate(b, negb);
    nega | (negb << 1)
}

/// Finishes a modular reduction; `m` must be odd.
pub(crate) fn zint_finish_mod(a: &mut [u32], m: &[u32], neg: u32) {
    let len = a.len();
    let mut carry = 0_u32;
    for index in 0..len {
        carry = at(a, index).wrapping_sub(at(m, index)).wrapping_sub(carry) >> 31;
    }
    let xm = 0_u32.wrapping_sub(neg) >> 1;
    let ym = 0_u32.wrapping_sub(neg | (1_u32.wrapping_sub(carry)));
    let mut carry = neg;
    for index in 0..len {
        let aw = at(a, index);
        let mw = (at(m, index) ^ xm) & ym;
        let value = aw.wrapping_sub(mw).wrapping_sub(carry);
        put(a, index, value & M31);
        carry = value >> 31;
    }
}

/// `(a, b) = ((a*xa + b*xb)/2^31 mod m, (a*ya + b*yb)/2^31 mod m)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn zint_co_reduce_mod(
    a: &mut [u32],
    b: &mut [u32],
    m: &[u32],
    m0i: u32,
    xa: i64,
    xb: i64,
    ya: i64,
    yb: i64,
) {
    let len = a.len();
    let mut cca: i64 = 0;
    let mut ccb: i64 = 0;
    let uxa = u32::try_from(xa & i64::from(u32::MAX)).unwrap_or(0);
    let uxb = u32::try_from(xb & i64::from(u32::MAX)).unwrap_or(0);
    let uya = u32::try_from(ya & i64::from(u32::MAX)).unwrap_or(0);
    let uyb = u32::try_from(yb & i64::from(u32::MAX)).unwrap_or(0);
    let fa = (at(a, 0)
        .wrapping_mul(uxa)
        .wrapping_add(at(b, 0).wrapping_mul(uxb)))
    .wrapping_mul(m0i)
        & M31;
    let fb = (at(a, 0)
        .wrapping_mul(uya)
        .wrapping_add(at(b, 0).wrapping_mul(uyb)))
    .wrapping_mul(m0i)
        & M31;
    let xa64 = u64::from_ne_bytes(xa.to_ne_bytes());
    let xb64 = u64::from_ne_bytes(xb.to_ne_bytes());
    let ya64 = u64::from_ne_bytes(ya.to_ne_bytes());
    let yb64 = u64::from_ne_bytes(yb.to_ne_bytes());
    for u in 0..len {
        let wa = at(a, u);
        let wb = at(b, u);
        let za = u64::from(wa)
            .wrapping_mul(xa64)
            .wrapping_add(u64::from(wb).wrapping_mul(xb64))
            .wrapping_add(u64::from(at(m, u)).wrapping_mul(u64::from(fa)))
            .wrapping_add(u64::from_ne_bytes(cca.to_ne_bytes()));
        let zb = u64::from(wa)
            .wrapping_mul(ya64)
            .wrapping_add(u64::from(wb).wrapping_mul(yb64))
            .wrapping_add(u64::from(at(m, u)).wrapping_mul(u64::from(fb)))
            .wrapping_add(u64::from_ne_bytes(ccb.to_ne_bytes()));
        if u > 0 {
            put(
                a,
                u.wrapping_sub(1),
                u32::try_from(za & u64::from(M31)).unwrap_or(0),
            );
            put(
                b,
                u.wrapping_sub(1),
                u32::try_from(zb & u64::from(M31)).unwrap_or(0),
            );
        }
        cca = i64::from_ne_bytes(za.to_ne_bytes()) >> 31;
        ccb = i64::from_ne_bytes(zb.to_ne_bytes()) >> 31;
    }
    put(a, len.wrapping_sub(1), low32(cca));
    put(b, len.wrapping_sub(1), low32(ccb));
    let nega = u32::try_from(u64::from_ne_bytes(cca.to_ne_bytes()) >> 63).unwrap_or(0);
    let negb = u32::try_from(u64::from_ne_bytes(ccb.to_ne_bytes()) >> 63).unwrap_or(0);
    zint_finish_mod(a, m, nega);
    zint_finish_mod(b, m, negb);
}

/// Extended binary GCD of two odd big integers of the same length.
///
/// Returns `true` when the GCD is one; `u` and `v` then satisfy
/// `x*u - y*v = 1`. `tmp` must hold four extra values of the same length.
#[allow(clippy::too_many_lines)]
pub(crate) fn zint_bezout(
    u: &mut [u32],
    v: &mut [u32],
    x: &[u32],
    y: &[u32],
    tmp: &mut [u32],
) -> bool {
    let len = x.len();
    if len == 0
        || y.len() != len
        || u.len() != len
        || v.len() != len
        || tmp.len() < len.wrapping_mul(4)
    {
        return false;
    }
    let (u1, rest) = tmp.split_at_mut(len);
    let (v1, rest) = rest.split_at_mut(len);
    let (a, b) = rest.split_at_mut(len);

    let x0i = modp_ninv31(at(x, 0));
    let y0i = modp_ninv31(at(y, 0));

    a.get_mut(..len)
        .unwrap_or(&mut [])
        .copy_from_slice(x.get(..len).unwrap_or(&[]));
    b.get_mut(..len)
        .unwrap_or(&mut [])
        .copy_from_slice(y.get(..len).unwrap_or(&[]));
    for slot in u.iter_mut() {
        *slot = 0;
    }
    put(u, 0, 1);
    for slot in v.iter_mut() {
        *slot = 0;
    }
    u1.get_mut(..len)
        .unwrap_or(&mut [])
        .copy_from_slice(y.get(..len).unwrap_or(&[]));
    v1.get_mut(..len)
        .unwrap_or(&mut [])
        .copy_from_slice(x.get(..len).unwrap_or(&[]));
    if let Some(first) = v1.first_mut() {
        *first = first.wrapping_sub(1);
    }

    let mut num = 62_u32
        .wrapping_mul(u32::try_from(len).unwrap_or(0))
        .wrapping_add(30);
    while num >= 30 {
        let mut c0: u32 = u32::MAX;
        let mut c1: u32 = u32::MAX;
        let mut a0: u32 = 0;
        let mut a1: u32 = 0;
        let mut b0: u32 = 0;
        let mut b1: u32 = 0;
        for j in (0..len).rev() {
            let aw = at(a, j);
            let bw = at(b, j);
            a0 ^= (a0 ^ aw) & c0;
            a1 ^= (a1 ^ aw) & c1;
            b0 ^= (b0 ^ bw) & c0;
            b1 ^= (b1 ^ bw) & c1;
            c1 = c0;
            c0 &= (aw | bw).wrapping_add(M31).wrapping_shr(31).wrapping_sub(1);
        }
        a1 |= a0 & c1;
        a0 &= !c1;
        b1 |= b0 & c1;
        b0 &= !c1;
        let mut a_hi = (u64::from(a0) << 31).wrapping_add(u64::from(a1));
        let mut b_hi = (u64::from(b0) << 31).wrapping_add(u64::from(b1));
        let mut a_lo = at(a, 0);
        let mut b_lo = at(b, 0);
        let mut pa: i64 = 1;
        let mut pb: i64 = 0;
        let mut qa: i64 = 0;
        let mut qb: i64 = 1;
        for i in 0..31_u32 {
            let rz = b_hi.wrapping_sub(a_hi);
            let rt = u32::try_from((rz ^ ((a_hi ^ b_hi) & (a_hi ^ rz))) >> 63).unwrap_or(0);
            let oa = (a_lo >> i) & 1;
            let ob = (b_lo >> i) & 1;
            let cab = oa & ob & rt;
            let cba = oa & ob & !rt;
            let ca = cab | (oa ^ 1);
            a_lo = a_lo.wrapping_sub(b_lo & 0_u32.wrapping_sub(cab));
            a_hi = a_hi.wrapping_sub(b_hi & 0_u64.wrapping_sub(u64::from(cab)));
            pa = pa.wrapping_sub(qa & 0_i64.wrapping_sub(i64::from(cab)));
            pb = pb.wrapping_sub(qb & 0_i64.wrapping_sub(i64::from(cab)));
            b_lo = b_lo.wrapping_sub(a_lo & 0_u32.wrapping_sub(cba));
            b_hi = b_hi.wrapping_sub(a_hi & 0_u64.wrapping_sub(u64::from(cba)));
            qa = qa.wrapping_sub(pa & 0_i64.wrapping_sub(i64::from(cba)));
            qb = qb.wrapping_sub(pb & 0_i64.wrapping_sub(i64::from(cba)));
            a_lo = a_lo.wrapping_add(a_lo & ca.wrapping_sub(1));
            pa = pa.wrapping_add(pa & (i64::from(ca).wrapping_sub(1)));
            pb = pb.wrapping_add(pb & (i64::from(ca).wrapping_sub(1)));
            a_hi ^= (a_hi ^ (a_hi >> 1)) & 0_u64.wrapping_sub(u64::from(ca));
            b_lo = b_lo.wrapping_add(b_lo & 0_u32.wrapping_sub(ca));
            qa = qa.wrapping_add(qa & 0_i64.wrapping_sub(i64::from(ca)));
            qb = qb.wrapping_add(qb & 0_i64.wrapping_sub(i64::from(ca)));
            b_hi ^= (b_hi ^ (b_hi >> 1)) & (u64::from(ca).wrapping_sub(1));
        }
        let r = zint_co_reduce(a, b, pa, pb, qa, qb);
        pa = pa.wrapping_sub(pa.wrapping_mul(2) & 0_i64.wrapping_sub(i64::from(r & 1)));
        pb = pb.wrapping_sub(pb.wrapping_mul(2) & 0_i64.wrapping_sub(i64::from(r & 1)));
        qa = qa.wrapping_sub(qa.wrapping_mul(2) & 0_i64.wrapping_sub(i64::from(r >> 1)));
        qb = qb.wrapping_sub(qb.wrapping_mul(2) & 0_i64.wrapping_sub(i64::from(r >> 1)));
        zint_co_reduce_mod(u, u1, y, y0i, pa, pb, qa, qb);
        zint_co_reduce_mod(v, v1, x, x0i, pa, pb, qa, qb);
        num = num.wrapping_sub(30);
    }
    let mut rc = at(a, 0) ^ 1;
    for j in 1..len {
        rc |= at(a, j);
    }
    let ok = 1_u32.wrapping_sub((rc | rc.wrapping_neg()) >> 31);
    (ok & at(x, 0) & at(y, 0)) != 0
}

/// `x += k*y*2^sc` with `sch = sc/31`, `scl = sc%31`.
pub(crate) fn zint_add_scaled_mul_small(x: &mut [u32], y: &[u32], k: i32, sch: u32, scl: u32) {
    if y.is_empty() {
        return;
    }
    let ylen = y.len();
    let ysign = 0_u32.wrapping_sub(at(y, ylen.wrapping_sub(1)) >> 30) >> 1;
    let mut tw = 0_u32;
    let mut carry: i32 = 0;
    let mut index = usize::try_from(sch).unwrap_or(0);
    while index < x.len() {
        let v = index.wrapping_sub(usize::try_from(sch).unwrap_or(0));
        let wy = if v < ylen { at(y, v) } else { ysign };
        let wys = ((wy << scl) & M31) | tw;
        tw = wy >> 31_u32.wrapping_sub(scl);
        let product = i64::from(wys).wrapping_mul(i64::from(k));
        let sum = product
            .wrapping_add(i64::from(at(x, index)))
            .wrapping_add(i64::from(carry));
        let z = u64::from_ne_bytes(sum.to_ne_bytes());
        put(x, index, u32::try_from(z & u64::from(M31)).unwrap_or(0));
        let ccu = u32::try_from((z >> 31) & u64::from(u32::MAX)).unwrap_or(0);
        carry = i32::from_ne_bytes(ccu.to_ne_bytes());
        index = index.wrapping_add(1);
    }
}

/// `x -= y*2^sc` with `sch = sc/31`, `scl = sc%31`.
pub(crate) fn zint_sub_scaled(x: &mut [u32], y: &[u32], sch: u32, scl: u32) {
    if y.is_empty() {
        return;
    }
    let ylen = y.len();
    let ysign = 0_u32.wrapping_sub(at(y, ylen.wrapping_sub(1)) >> 30) >> 1;
    let mut tw = 0_u32;
    let mut carry = 0_u32;
    let mut index = usize::try_from(sch).unwrap_or(0);
    while index < x.len() {
        let v = index.wrapping_sub(usize::try_from(sch).unwrap_or(0));
        let wy = if v < ylen { at(y, v) } else { ysign };
        let wys = ((wy << scl) & M31) | tw;
        tw = wy >> 31_u32.wrapping_sub(scl);
        let w = at(x, index).wrapping_sub(wys).wrapping_sub(carry);
        put(x, index, w & M31);
        carry = w >> 31;
        index = index.wrapping_add(1);
    }
}

/// Low 32 bits of a signed 64-bit value reinterpreted as unsigned.
fn low32(value: i64) -> u32 {
    u32::try_from(u64::from_ne_bytes(value.to_ne_bytes()) & u64::from(u32::MAX)).unwrap_or(0)
}

/// Converts a one-word signed big integer into a signed value.
pub(crate) fn zint_one_to_plain(x: &[u32]) -> i32 {
    let w = at(x, 0);
    let w = w | ((w & 0x4000_0000) << 1);
    i32::from_ne_bytes(w.to_ne_bytes())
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

    #[test]
    fn bit_reversal_is_an_involution() {
        for value in [0_u32, 1, 2, 511, 512, 1023] {
            assert_eq!(rev10(rev10(value)), value);
        }
        assert_eq!(rev10(1), 512);
        assert_eq!(rev10(512), 1);
    }

    #[test]
    fn montgomery_roundtrip() {
        let p = 2_147_473_409_u32;
        let p0i = modp_ninv31(p);
        let x = 12_345_u32;
        let encoded = modp_montymul(x, modp_r2(p, p0i), p, p0i);
        let decoded = modp_montymul(encoded, 1, p, p0i);
        assert_eq!(decoded, x);
    }

    #[test]
    fn crt_rebuilds_a_small_value() {
        // Rebuild the value 42 from one prime: the first word is 42.
        let mut data = [42_u32, 0];
        let mut tmp = [0_u32; 2];
        zint_rebuild_crt(
            &mut data,
            1,
            1,
            1,
            &[SmallPrime {
                p: 2_147_473_409,
                g: 1,
                s: 1,
            }],
            false,
            &mut tmp,
        );
        assert_eq!(data[0], 42);
    }

    #[test]
    fn rx_and_signed_mod_match_the_reference() {
        let p = 2_147_473_409_u32;
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        assert_eq!(p0i, 2_042_615_807);
        assert_eq!(r2, 104_837_121);
        assert_eq!(modp_rx(1, p, p0i, r2), 10_239);
        assert_eq!(modp_rx(2, p, p0i, r2), 104_837_121);
        let rx = modp_rx(3, p, p0i, r2);
        let positive = [123_456_789_u32, 987_654_321, 1_073_741_823];
        assert_eq!(
            zint_mod_small_signed(&positive, p, p0i, r2, rx),
            1_077_954_820
        );
        let negative = [123_456_789_u32, 987_654_321, 1_073_741_824];
        assert_eq!(
            zint_mod_small_signed(&negative, p, p0i, r2, rx),
            1_492_214_522
        );
    }

    #[test]
    fn add_scaled_matches_the_reference() {
        let mut x = [
            1_752_941_942_u32,
            2_125_406_603,
            268_044_474,
            1_352_650_580,
            1_460_606_294,
        ];
        let y = [327_084_594_u32, 2_067_866_114];
        zint_add_scaled_mul_small(&mut x, &y, 388_442_189, 0, 22);
        assert_eq!(
            x,
            [
                721_143_158,
                1_579_012_780,
                764_012_258,
                1_352_622_452,
                1_460_606_294
            ]
        );
    }

    #[allow(clippy::type_complexity)]
    const ZSUB_CASES: [([u32; 5], [u32; 3], u32, u32, [u32; 5]); 12] = [
        (
            [1059165278, 2052263231, 1946856753, 585718673, 572045545],
            [297257219, 865189864, 691615764],
            4,
            24,
            [1059165278, 2052263231, 1946856753, 585718673, 521713897],
        ),
        (
            [903112195, 1200753075, 416493632, 1364743280, 487145949],
            [135788962, 1916433405, 336694899],
            1,
            22,
            [903112195, 1595017651, 428811331, 878655286, 486488342],
        ),
        (
            [2061790936, 778533793, 1346905654, 462178098, 1722498653],
            [1714798704, 148702040, 1667177945],
            3,
            27,
            [2061790936, 778533793, 1346905654, 462178098, 541581910],
        ),
        (
            [498251752, 348975517, 613053350, 1624676875, 1573350173],
            [810833939, 947389209, 29865307],
            2,
            8,
            [498251752, 348975517, 1345478822, 1758691498, 370282412],
        ),
        (
            [198072445, 424221335, 1399456288, 1632991010, 2131508780],
            [1418701544, 1198084704, 1975654304],
            1,
            8,
            [198072445, 161362583, 1779933559, 524146323, 2131508801],
        ),
        (
            [893177972, 145986654, 1423097357, 481104668, 947658074],
            [140699851, 123567808, 1273565856],
            1,
            12,
            [893177972, 1512498270, 2095496448, 193139248, 947659741],
        ),
        (
            [1966451359, 1114044133, 1278221363, 941580660, 920731355],
            [796155785, 865689300, 24405683],
            2,
            12,
            [1966451359, 1114044133, 104303667, 573709190, 1886783592],
        ),
        (
            [508842921, 659324198, 691651910, 1340235523, 468348808],
            [612489165, 1879835718, 1138305781],
            0,
            15,
            [846058409, 623466660, 331273530, 1340250922, 468348808],
        ),
        (
            [144881832, 111953135, 1254356576, 1978308432, 2006562577],
            [1551854399, 1485670178, 1570150867],
            4,
            20,
            [144881832, 111953135, 1254356576, 1978308432, 1135195921],
        ),
        (
            [1265473725, 1175177121, 1371860317, 1747852354, 1904021848],
            [1776170758, 464124515, 370762476],
            0,
            26,
            [862820541, 918345193, 552050058, 1736266027, 1904021848],
        ),
        (
            [1036807616, 1935340406, 439576485, 49889372, 898616131],
            [1810865851, 167469555, 725878104],
            4,
            23,
            [1036807616, 1935340406, 439576485, 49889372, 1477430083],
        ),
        (
            [2018382881, 758509603, 1578488628, 134334200, 722196205],
            [707308254, 769428482, 237703421],
            0,
            25,
            [1011749921, 680349048, 1667129604, 130620084, 722196205],
        ),
    ];

    #[allow(clippy::type_complexity)]
    const ZS_CASES: [([u32; 12], [u32; 5], u32, u32, [u32; 12]); 16] = [
        (
            [
                1724882992, 301167773, 1762018234, 664543405, 950767375, 556451411, 973315619,
                1939561909, 574358090, 442144824, 420086955, 468184434,
            ],
            [1554472788, 420953771, 1214954193, 2058996677, 149861468],
            1,
            13,
            [
                1724882992, 638121117, 19975312, 1346501224, 2134039796, 1251944356, 973315047,
                1939561909, 574358090, 442144824, 420086955, 468184434,
            ],
        ),
        (
            [
                803964540, 1278521950, 1936090864, 575637528, 753083202, 2141324541, 275815814,
                521253361, 1150765254, 1118672969, 69351979, 534901370,
            ],
            [2122635289, 2069971235, 43166793, 3368515, 718269653],
            1,
            26,
            [
                803964540, 1748283998, 1668431919, 2054454799, 550407647, 731933131, 253369888,
                521253361, 1150765254, 1118672969, 69351979, 534901370,
            ],
        ),
        (
            [
                124481420, 47359481, 1724617214, 23515398, 207701230, 629638484, 1837424140,
                1151819340, 1647738854, 1717673836, 1799770268, 1059878674,
            ],
            [207924272, 1019151500, 687698567, 323294376, 1059084870],
            0,
            11,
            [
                1644818316, 179193138, 2067224114, 1489079926, 160371641, 629637474, 1837424140,
                1151819340, 1647738854, 1717673836, 1799770268, 1059878674,
            ],
        ),
        (
            [
                88389457, 59130441, 1140225012, 796720941, 1913787125, 1737266374, 1945728436,
                369983071, 1310198758, 241841012, 892393290, 777805275,
            ],
            [807725519, 1413670311, 590113912, 2139597268, 879457169],
            1,
            9,
            [
                88389457, 968008777, 1043014963, 1453592028, 1656646248, 279277768, 1945728227,
                369983071, 1310198758, 241841012, 892393290, 777805275,
            ],
        ),
        (
            [
                563975292, 1736256101, 529665478, 1258761680, 1868296774, 861069955, 1866387667,
                1372709281, 5720167, 1935336101, 35859327, 1060134622,
            ],
            [1258702642, 193106817, 613682608, 1529755166, 1560328254],
            1,
            11,
            [
                563975292, 893622885, 183894294, 714714392, 2108358653, 764472528, 1866388227,
                1372709281, 5720167, 1935336101, 35859327, 1060134622,
            ],
        ),
        (
            [
                1556444751, 569783657, 1578354014, 1463844466, 1037375135, 1095590201, 716316143,
                1523413069, 743975510, 756810887, 956313063, 1834877694,
            ],
            [2126830134, 959411315, 1410443358, 57802473, 1834975767],
            0,
            18,
            [
                1944942159, 1344683842, 1016724450, 1536810469, 897121039, 1095628349, 716316143,
                1523413069, 743975510, 756810887, 956313063, 1834877694,
            ],
        ),
        (
            [
                682353571, 778217825, 1493783669, 814474575, 1259250023, 1366007138, 335831063,
                6654962, 237457524, 813499333, 1593244355, 356680232,
            ],
            [916926913, 129806703, 116956536, 1946856349, 23628424],
            0,
            28,
            [
                413918115, 932037417, 1477557831, 1605161376, 1015892979, 1363053585, 335831063,
                6654962, 237457524, 813499333, 1593244355, 356680232,
            ],
        ),
        (
            [
                379221052, 331630987, 960514487, 414402112, 2055648795, 1023800184, 2072265307,
                1034770549, 1800367935, 1504352490, 354684905, 939956435,
            ],
            [1522998205, 743514610, 602414202, 97754966, 519115200],
            1,
            18,
            [
                379221052, 617630091, 829780862, 650765239, 2100139738, 1980089563, 2072201938,
                1034770549, 1800367935, 1504352490, 354684905, 939956435,
            ],
        ),
        (
            [
                986488049, 41442534, 1926328572, 1067410334, 1208219921, 12079008, 1290252223,
                136354739, 2107775448, 1353206091, 1579010582, 417408937,
            ],
            [1294212267, 1812598154, 1506609496, 1345183989, 5057693],
            0,
            17,
            [
                24550641, 1734551638, 1612693715, 2108947562, 1858648153, 12078699, 1290252223,
                136354739, 2107775448, 1353206091, 1579010582, 417408937,
            ],
        ),
        (
            [
                1960958031, 659941903, 1607880612, 1701437671, 1052994245, 261431179, 969313964,
                1333332615, 1921215365, 106564562, 1892045013, 807157384,
            ],
            [2025206881, 796971299, 1763510052, 17768090, 1773931419],
            0,
            1,
            [
                58027917, 1213482952, 228344155, 1665901490, 1800098703, 261431179, 969313964,
                1333332615, 1921215365, 106564562, 1892045013, 807157384,
            ],
        ),
        (
            [
                1786089107, 299688563, 1393916630, 528868375, 1184018425, 1833322604, 1244917613,
                878007202, 196965337, 830813788, 703036727, 641381446,
            ],
            [1801503527, 371079466, 1965829805, 1854062637, 697743961],
            0,
            18,
            [
                1574538899, 758220653, 408996324, 516831926, 1563114467, 1833237430, 1244917613,
                878007202, 196965337, 830813788, 703036727, 641381446,
            ],
        ),
        (
            [
                159649055, 2025222225, 1235178098, 835862347, 90662590, 728765239, 1796559744,
                752368316, 130535066, 2024665812, 1628925552, 682658224,
            ],
            [978846048, 651256641, 209813461, 1837493531, 257076336],
            0,
            13,
            [
                156765471, 1280197051, 430221502, 1949228075, 802769756, 728764258, 1796559744,
                752368316, 130535066, 2024665812, 1628925552, 682658224,
            ],
        ),
        (
            [
                947497890, 1309106975, 1279771160, 1931824225, 587657892, 1810118624, 1200157019,
                659194816, 1798503154, 697388651, 2069385335, 1498901623,
            ],
            [1285064768, 1516496439, 1350533011, 435311730, 1203617967],
            0,
            15,
            [
                1952033698, 1525388934, 209577908, 1223424994, 1118787762, 1810133026, 1200157019,
                659194816, 1798503154, 697388651, 2069385335, 1498901623,
            ],
        ),
        (
            [
                653715691, 2056218300, 907122045, 124835124, 1909258657, 1727080119, 199396651,
                1993318184, 631015269, 327997338, 390683081, 1909237445,
            ],
            [65315918, 156421410, 2057021877, 843752772, 781497946],
            1,
            4,
            [
                653715691, 1011163612, 551863133, 1572223459, 1294116177, 2108014865, 199396645,
                1993318184, 631015269, 327997338, 390683081, 1909237445,
            ],
        ),
        (
            [
                1317957594, 545638119, 1248627848, 1658213464, 2007566860, 1829479086, 865576507,
                824597226, 1129837968, 742021213, 916033007, 949136725,
            ],
            [374967314, 733590615, 941093849, 2061882346, 447898003],
            1,
            9,
            [
                1317957594, 1835901671, 1459871278, 854499753, 738276652, 138967747, 865576401,
                824597226, 1129837968, 742021213, 916033007, 949136725,
            ],
        ),
        (
            [
                482651508, 412647705, 926280500, 2051008496, 335508314, 1529216960, 207496026,
                1081262579, 405993735, 1101022318, 944108984, 1651147498,
            ],
            [1884977059, 1421059913, 404324417, 1170180727, 1084371521],
            1,
            20,
            [
                482651508, 510165273, 1117249509, 1982157179, 1821143082, 923617230, 208015124,
                1081262579, 405993735, 1101022318, 944108984, 1651147498,
            ],
        ),
    ];

    #[allow(clippy::type_complexity)]
    const ZS2_CASES: [([u32; 12], [u32; 5], u32, u32, [u32; 12]); 16] = [
        (
            [
                1724882992, 301167773, 1762018234, 664543405, 950767375, 556451411, 973315619,
                1939561909, 574358090, 442144824, 420086955, 468184434,
            ],
            [1554472788, 420953771, 1214954193, 2058996677, 149861468],
            3,
            13,
            [
                1724882992, 301167773, 1762018234, 1001496749, 1356208101, 1238409229, 9104392,
                487571207, 574357519, 442144824, 420086955, 468184434,
            ],
        ),
        (
            [
                803964540, 1278521950, 1936090864, 575637528, 753083202, 2141324541, 275815814,
                521253361, 1150765254, 1118672969, 69351979, 534901370,
            ],
            [2122635289, 2069971235, 43166793, 3368515, 718269653],
            9,
            26,
            [
                803964540, 1278521950, 1936090864, 575637528, 753083202, 2141324541, 275815814,
                521253361, 1150765254, 1588435017, 1949176682, 2013718640,
            ],
        ),
        (
            [
                124481420, 47359481, 1724617214, 23515398, 207701230, 629638484, 1837424140,
                1151819340, 1647738854, 1717673836, 1799770268, 1059878674,
            ],
            [207924272, 1019151500, 687698567, 323294376, 1059084870],
            10,
            11,
            [
                124481420, 47359481, 1724617214, 23515398, 207701230, 629638484, 1837424140,
                1151819340, 1647738854, 1717673836, 1172623516, 1191712332,
            ],
        ),
        (
            [
                88389457, 59130441, 1140225012, 796720941, 1913787125, 1737266374, 1945728436,
                369983071, 1310198758, 241841012, 892393290, 777805275,
            ],
            [807725519, 1413670311, 590113912, 2139597268, 879457169],
            7,
            9,
            [
                88389457, 59130441, 1140225012, 796720941, 1913787125, 1737266374, 1945728436,
                1278861407, 1212988709, 898712099, 635252413, 1467300317,
            ],
        ),
        (
            [
                563975292, 1736256101, 529665478, 1258761680, 1868296774, 861069955, 1866387667,
                1372709281, 5720167, 1935336101, 35859327, 1060134622,
            ],
            [1258702642, 193106817, 613682608, 1529755166, 1560328254],
            1,
            11,
            [
                563975292, 893622885, 183894294, 714714392, 2108358653, 764472528, 1866388227,
                1372709281, 5720167, 1935336101, 35859327, 1060134622,
            ],
        ),
        (
            [
                1556444751, 569783657, 1578354014, 1463844466, 1037375135, 1095590201, 716316143,
                1523413069, 743975510, 756810887, 956313063, 1834877694,
            ],
            [2126830134, 959411315, 1410443358, 57802473, 1834975767],
            0,
            18,
            [
                1944942159, 1344683842, 1016724450, 1536810469, 897121039, 1095628349, 716316143,
                1523413069, 743975510, 756810887, 956313063, 1834877694,
            ],
        ),
        (
            [
                682353571, 778217825, 1493783669, 814474575, 1259250023, 1366007138, 335831063,
                6654962, 237457524, 813499333, 1593244355, 356680232,
            ],
            [916926913, 129806703, 116956536, 1946856349, 23628424],
            2,
            28,
            [
                682353571, 778217825, 1225348213, 968294167, 1243024185, 9210291, 92474020,
                3701409, 237457524, 813499333, 1593244355, 356680232,
            ],
        ),
        (
            [
                379221052, 331630987, 960514487, 414402112, 2055648795, 1023800184, 2072265307,
                1034770549, 1800367935, 1504352490, 354684905, 939956435,
            ],
            [1522998205, 743514610, 602414202, 97754966, 519115200],
            11,
            18,
            [
                379221052, 331630987, 960514487, 414402112, 2055648795, 1023800184, 2072265307,
                1034770549, 1800367935, 1504352490, 354684905, 1225955539,
            ],
        ),
        (
            [
                986488049, 41442534, 1926328572, 1067410334, 1208219921, 12079008, 1290252223,
                136354739, 2107775448, 1353206091, 1579010582, 417408937,
            ],
            [1294212267, 1812598154, 1506609496, 1345183989, 5057693],
            2,
            17,
            [
                986488049, 41442534, 964391164, 613035790, 894585065, 1053616236, 1940680455,
                136354430, 2107775448, 1353206091, 1579010582, 417408937,
            ],
        ),
        (
            [
                1960958031, 659941903, 1607880612, 1701437671, 1052994245, 261431179, 969313964,
                1333332615, 1921215365, 106564562, 1892045013, 807157384,
            ],
            [2025206881, 796971299, 1763510052, 17768090, 1773931419],
            8,
            1,
            [
                1960958031, 659941903, 1607880612, 1701437671, 1052994245, 261431179, 969313964,
                1333332615, 18285251, 660105611, 512508556, 771621203,
            ],
        ),
        (
            [
                1786089107, 299688563, 1393916630, 528868375, 1184018425, 1833322604, 1244917613,
                878007202, 196965337, 830813788, 703036727, 641381446,
            ],
            [1801503527, 371079466, 1965829805, 1854062637, 697743961],
            0,
            18,
            [
                1574538899, 758220653, 408996324, 516831926, 1563114467, 1833237430, 1244917613,
                878007202, 196965337, 830813788, 703036727, 641381446,
            ],
        ),
        (
            [
                159649055, 2025222225, 1235178098, 835862347, 90662590, 728765239, 1796559744,
                752368316, 130535066, 2024665812, 1628925552, 682658224,
            ],
            [978846048, 651256641, 209813461, 1837493531, 257076336],
            4,
            13,
            [
                159649055, 2025222225, 1235178098, 835862347, 87779006, 2131223713, 991603147,
                1865734044, 842642232, 2024664831, 1628925552, 682658224,
            ],
        ),
        (
            [
                947497890, 1309106975, 1279771160, 1931824225, 587657892, 1810118624, 1200157019,
                659194816, 1798503154, 697388651, 2069385335, 1498901623,
            ],
            [1285064768, 1516496439, 1350533011, 435311730, 1203617967],
            8,
            15,
            [
                947497890, 1309106975, 1279771160, 1931824225, 587657892, 1810118624, 1200157019,
                659194816, 655555314, 913670611, 999192083, 790502392,
            ],
        ),
        (
            [
                653715691, 2056218300, 907122045, 124835124, 1909258657, 1727080119, 199396651,
                1993318184, 631015269, 327997338, 390683081, 1909237445,
            ],
            [65315918, 156421410, 2057021877, 843752772, 781497946],
            11,
            4,
            [
                653715691, 2056218300, 907122045, 124835124, 1909258657, 1727080119, 199396651,
                1993318184, 631015269, 327997338, 390683081, 864182757,
            ],
        ),
        (
            [
                1317957594, 545638119, 1248627848, 1658213464, 2007566860, 1829479086, 865576507,
                824597226, 1129837968, 742021213, 916033007, 949136725,
            ],
            [374967314, 733590615, 941093849, 2061882346, 447898003],
            5,
            9,
            [
                1317957594, 545638119, 1248627848, 1658213464, 2007566860, 972258990, 1076819938,
                20883515, 2008031408, 1198993521, 916032900, 949136725,
            ],
        ),
        (
            [
                482651508, 412647705, 926280500, 2051008496, 335508314, 1529216960, 207496026,
                1081262579, 405993735, 1101022318, 944108984, 1651147498,
            ],
            [1884977059, 1421059913, 404324417, 1170180727, 1084371521],
            11,
            20,
            [
                482651508, 412647705, 926280500, 2051008496, 335508314, 1529216960, 207496026,
                1081262579, 405993735, 1101022318, 944108984, 1748665066,
            ],
        ),
    ];

    #[test]
    fn zint_sub_scaled_wide_shift_matches_the_reference() {
        for (initial, y, sch, scl, expected) in ZS2_CASES {
            let mut x = initial;
            zint_sub_scaled(&mut x, &y, sch, scl);
            assert_eq!(x, expected, "sch={sch} scl={scl}");
        }
    }

    #[test]
    fn zint_sub_scaled_large_matches_the_reference() {
        for (initial, y, sch, scl, expected) in ZS_CASES {
            let mut x = initial;
            zint_sub_scaled(&mut x, &y, sch, scl);
            assert_eq!(x, expected, "sch={sch} scl={scl}");
        }
    }

    #[test]
    fn zint_sub_scaled_matches_the_reference() {
        for (initial, y, sch, scl, expected) in ZSUB_CASES {
            let mut x = initial;
            zint_sub_scaled(&mut x, &y, sch, scl);
            assert_eq!(x, expected, "sch={sch} scl={scl}");
        }
    }

    #[test]
    fn modp_ntt_matches_the_reference() {
        let p = 2_147_473_409_u32;
        let p0i = modp_ninv31(p);
        let mut gm = [0_u32; 8];
        let mut igm = [0_u32; 8];
        modp_mkgm2(&mut gm, &mut igm, 3, 383_167_813, p, p0i);
        assert_eq!(
            gm,
            [
                10_239,
                1_211_775_442,
                844_192_849,
                380_966_363,
                1_642_906_936,
                510_722_630,
                1_508_861_108,
                414_755_385
            ]
        );
        assert_eq!(
            igm,
            [
                10_239,
                935_697_967,
                1_766_507_046,
                1_303_280_560,
                1_732_718_024,
                638_612_301,
                1_636_750_779,
                504_566_473
            ]
        );
        let mut a = [0_u32; 8];
        for (index, slot) in a.iter_mut().enumerate() {
            *slot = u32::try_from(index.wrapping_mul(1_234_567).wrapping_add(11)).unwrap_or(0);
        }
        modp_ntt2_ext(&mut a, 1, &gm, 3, p, p0i);
        assert_eq!(
            a,
            [
                648_184_530,
                866_973_220,
                1_796_780_828,
                1_619_017_844,
                941_739_584,
                876_510_493,
                2_083_126_066,
                1_905_034_568
            ]
        );
        modp_intt2_ext(&mut a, 1, &igm, 3, p, p0i);
        assert_eq!(
            a,
            [
                11, 1_234_578, 2_469_145, 3_703_712, 4_938_279, 6_172_846, 7_407_413, 8_641_980
            ]
        );
    }

    const CRT_CASES: [([u32; 24], [u32; 24]); 8] = [
        (
            [
                1102243489, 536584692, 1930072612, 308851488, 81015904, 296379623, 1036346996,
                1325183399, 827850143, 1987829923, 1001288695, 740061246, 985695670, 269959987,
                1223940747, 258891161, 1298390658, 987530435, 1310393890, 1982575772, 246751849,
                212216768, 983300313, 769551241,
            ],
            [
                179912224, 850334903, 274932284, 1967746103, 1142323919, 737236185, 282481637,
                1778241863, 6738422, 1596672808, 204857048, 631098816, 1793864191, 235734866,
                1365063975, 912987514, 359122536, 1430106753, 302554277, 272792424, 2032768503,
                1384155106, 1496954914, 203389426,
            ],
        ),
        (
            [
                1052917286, 1423944096, 15561887, 1554342953, 918738898, 1699919139, 520057521,
                555923839, 2011161970, 1010464772, 290489493, 1884595206, 1789320811, 139026149,
                546480343, 333726820, 1852789081, 42845559, 1801772912, 1845379022, 2008548699,
                1865483797, 887947748, 1906135902,
            ],
            [
                1385572652, 331770571, 495187312, 1360862004, 1507352007, 1422987915, 1334358431,
                1967951301, 1624189995, 1352131180, 38446218, 257011336, 380841543, 1085897622,
                847103308, 963243003, 1570879376, 42317, 2057551015, 559024747, 16923360,
                1613897283, 194952012, 155493135,
            ],
        ),
        (
            [
                1441664919, 377270780, 1983186868, 1042033131, 1126554201, 1044166962, 927354865,
                369734093, 620174094, 1294320264, 369782411, 76643805, 1091338870, 1973590833,
                423414498, 683068115, 651877109, 1046434440, 541668012, 1220732029, 201925362,
                1737909137, 1715945524, 378553466,
            ],
            [
                1984083563, 821210565, 71241709, 1762111495, 301438183, 42820133, 11925883,
                23115814, 476453374, 780607539, 1916920982, 537790051, 7939456, 1458868818,
                283509583, 311601472, 877561776, 2093046939, 330237115, 1122421783, 1012164939,
                1552886037, 417109893, 39305544,
            ],
        ),
        (
            [
                462683390, 148092655, 471693043, 412907337, 890329083, 816925565, 996006138,
                1121224628, 1118546673, 1760334186, 116291702, 595837201, 2091305391, 784752172,
                1822837286, 1086322038, 678566158, 426777195, 414652850, 2084486993, 1178138237,
                722578628, 1328622350, 1635377254,
            ],
            [
                2141635835, 1411233900, 876868680, 570641396, 466844298, 1046018226, 1407543769,
                1878899264, 85062036, 1947787011, 376583384, 183250929, 13385610, 454194065,
                1169851699, 1435590818, 506179621, 1954112192, 1493390187, 35324428, 686847430,
                1848863040, 305895925, 755250247,
            ],
        ),
        (
            [
                778345218, 1197413613, 1163917801, 600068301, 1922385029, 1771787304, 2001564037,
                595082677, 533385727, 1982803684, 94561653, 1075038969, 594205270, 1010636094,
                1915413173, 600497859, 376151811, 1805927795, 885585282, 889520394, 1706500580,
                1144714838, 239807332, 398551157,
            ],
            [
                23639286, 568203685, 1952866582, 1267355313, 948277927, 820770333, 2062837037,
                732986210, 731043398, 752685999, 205121138, 902820884, 657685520, 1196375042,
                1615544460, 298608793, 1530854074, 1072074879, 706370804, 674248941, 1767047535,
                808574843, 146930530, 1587962124,
            ],
        ),
        (
            [
                1114820881, 781442080, 1677366050, 1157389426, 734768970, 1352498806, 465684980,
                946643991, 1036289980, 346133093, 258556779, 303841255, 649662350, 1624709493,
                250839076, 787001585, 157644546, 2095710988, 859121641, 529156856, 1850098213,
                1285985785, 757932561, 177114283,
            ],
            [
                964664843, 1737377651, 1060697141, 1819905408, 186875817, 182160331, 1648036106,
                1725296296, 2118584494, 822170903, 1436782792, 1149811250, 431520982, 1136435037,
                848629676, 1565278806, 1797016394, 947596443, 302212624, 1510237782, 1776335597,
                623656263, 1889659497, 1912557095,
            ],
        ),
        (
            [
                1115300361, 1351859454, 599914550, 492352909, 319607471, 35583083, 371051457,
                1788140518, 547700487, 333737261, 1874290515, 945184668, 125316848, 911304771,
                728256000, 231625574, 1443448624, 1339776385, 1307961559, 457169574, 1186361280,
                1642724097, 1959886594, 313269613,
            ],
            [
                37443667, 314040922, 2045624720, 629091172, 2081556651, 313786420, 410295897,
                290068685, 1855414921, 1971398580, 942455202, 886735840, 13957624, 1936457122,
                1601740346, 364962041, 320615373, 1302334329, 1458120457, 856268628, 2073264001,
                1688692457, 2113352635, 1822197665,
            ],
        ),
        (
            [
                947730976, 1947901109, 1517887426, 2120556427, 526637608, 2035429995, 739478253,
                303601145, 504059108, 223213386, 2112055893, 163533961, 653484215, 476049832,
                610788342, 718748578, 617376096, 353034680, 1644198900, 1067744313, 560980865,
                260704023, 470845790, 60701222,
            ],
            [
                1829025117, 384476618, 1689433128, 1064570782, 1165373798, 725590008, 913596989,
                2076187513, 1435598700, 35965828, 652914750, 948540801, 1085643571, 1248466209,
                547485322, 1687224165, 1676414199, 2098351891, 253121803, 1279492933, 94214280,
                1071848747, 1241353389, 338640906,
            ],
        ),
    ];

    #[test]
    fn random_crt_matches_the_reference() {
        let primes = [
            SmallPrime {
                p: 2_147_473_409,
                g: 383_167_813,
                s: 10_239,
            },
            SmallPrime {
                p: 2_147_389_441,
                g: 211_808_905,
                s: 471_403_745,
            },
            SmallPrime {
                p: 2_147_387_393,
                g: 37_672_282,
                s: 1_329_335_065,
            },
        ];
        for (initial, expected) in CRT_CASES {
            let mut data = initial;
            let mut tmp = [0_u32; 3];
            zint_rebuild_crt(&mut data, 3, 3, 8, &primes, true, &mut tmp);
            assert_eq!(data, expected);
        }
    }

    #[test]
    fn crt_matches_the_reference() {
        // Values produced by the Falcon v1.2 reference `zint_rebuild_CRT`
        // for this input and the first three primes.
        let mut data = [
            123_456_789_u32,
            987_654_321,
            555_555_555,
            42,
            424_242,
            7_777_777,
        ];
        let mut tmp = [0_u32; 3];
        let primes = [
            SmallPrime {
                p: 2_147_473_409,
                g: 383_167_813,
                s: 10_239,
            },
            SmallPrime {
                p: 2_147_389_441,
                g: 211_808_905,
                s: 471_403_745,
            },
            SmallPrime {
                p: 2_147_387_393,
                g: 37_672_282,
                s: 1_329_335_065,
            },
        ];
        zint_rebuild_crt(&mut data, 3, 3, 2, &primes, true, &mut tmp);
        assert_eq!(&data[..3], &[570_190_516, 141_181_933, 55_285_719]);
        assert_eq!(&data[3..], &[1_608_295_905, 1_386_022_233, 31_982_722]);
    }

    #[test]
    fn mul_small_and_mod_agree() {
        let p = 2_147_473_409_u32;
        let p0i = modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let mut value = [123_456_u32, 7_654_321];
        let big = 123_456_u64.wrapping_add(u64::from(7_654_321_u32) << 31);
        let expected = u32::try_from(big.wrapping_rem(u64::from(p))).unwrap_or(0);
        assert_eq!(zint_mod_small_unsigned(&value, p, p0i, r2), expected);
        let carry = zint_mul_small(&mut value, 3);
        let big = big.wrapping_mul(3);
        let expected = u32::try_from(big.wrapping_rem(u64::from(p))).unwrap_or(0);
        assert_eq!(zint_mod_small_unsigned(&value, p, p0i, r2), expected);
        assert_eq!(carry, u32::try_from(big >> 62).unwrap_or(0));
    }
}
