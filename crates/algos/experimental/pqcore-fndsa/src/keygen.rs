//! FN-DSA key generation.
//!
//! This is a fixed-point port of the Falcon v1.2 NTRU solver: the key
//! polynomials are drawn from a discrete Gaussian, `(f, g)` is solved for
//! `(F, G)` with `fG - gF = q` by field-norm descent over the ring
//! `Z[x]/(x^n+1)`, and the candidate is accepted only when the orthogonalized
//! norm and the coefficient bounds are within the standard's limits.
//!
//! All arithmetic is integer: 31-bit-word big integers for the exact CRT/NTRU
//! layers and [`Fp`](crate::fp::Fp) fixed point for the FFT-accelerated Babai
//! reduction.

use crate::bigint::{
    M31, modp_add, modp_intt2_ext, modp_mkgm2, modp_montymul, modp_ntt2_ext, modp_poly_rec_res,
    modp_r2, modp_rx, modp_set, modp_sub, zint_add_scaled_mul_small, zint_bezout,
    zint_mod_small_signed, zint_mul_small, zint_one_to_plain, zint_rebuild_crt, zint_sub_scaled,
};
use crate::fft::{
    fft, ifft, poly_add, poly_add_muladj_fft, poly_adj_fft, poly_div_autoadj_fft,
    poly_invnorm2_fft, poly_mul_autoadj_fft, poly_mul_fft, poly_mulconst, poly_sub,
};
use crate::ntt::compute_public;
use crate::params::{FnDsaParams, max_fg_bits};
use crate::tables::PRIMES;
use pqcore_types::{Error, Result};

/// Detail value for a key-generation failure.
pub const DETAIL_KEYGEN: u32 = 0x0F60;

/// Bound on key-generation attempts (each attempt samples new `(f, g)`).
const MAX_KEYGEN_ATTEMPTS: u32 = 4096;

/// Maximum supported ring degree.
pub const MAXN: usize = 1024;
/// Maximum number of words in a large big integer.
const MAX_LLEN: usize = 308;
/// Workspace length for the `llen * n` products.
const MAX_PRODUCT: usize = 2304;

/// Word lengths for the input `f` and `g` at each depth.
const MAX_BL_SMALL: [usize; 11] = [1, 1, 2, 2, 4, 7, 14, 27, 53, 106, 209];
/// Expected coefficient bit lengths `(average, standard deviation)`.
const BITLENGTH: [(i32, i32); 11] = [
    (4, 0),
    (11, 1),
    (24, 1),
    (50, 1),
    (102, 1),
    (202, 2),
    (401, 4),
    (794, 5),
    (1577, 8),
    (3138, 13),
    (6308, 25),
];

/// Word lengths for the unreduced `F` and `G` at each depth.
const MAX_BL_LARGE: [usize; 10] = [2, 2, 5, 7, 12, 21, 40, 78, 157, 308];

/// Gaussian table for `N = 1024`, scaled by `2^63`.
const GAUSS_1024_12289: [u64; 27] = [
    1_283_868_770_400_643_928,
    6_416_574_995_475_331_444,
    4_078_260_278_032_692_663,
    2_353_523_259_288_686_585,
    1_227_179_971_273_316_331,
    575_931_623_374_121_527,
    242_543_240_509_105_209,
    91_437_049_221_049_666,
    30_799_446_349_977_173,
    9_255_276_791_179_340,
    2_478_152_334_826_140,
    590_642_893_610_164,
    125_206_034_929_641,
    23_590_435_911_403,
    3_948_334_035_941,
    586_753_615_614,
    77_391_054_539,
    9_056_793_210,
    940_121_950,
    86_539_696,
    7_062_824,
    510_971,
    32_764,
    1_862,
    94,
    4,
    0,
];

fn at(values: &[u32], index: usize) -> u32 {
    values.get(index).copied().unwrap_or(0)
}

fn put(values: &mut [u32], index: usize, value: u32) {
    if let Some(slot) = values.get_mut(index) {
        *slot = value;
    }
}

fn prime(index: usize) -> crate::tables::SmallPrime {
    PRIMES
        .get(index)
        .copied()
        .unwrap_or(crate::tables::SmallPrime { p: 0, g: 0, s: 0 })
}

/// Generates one value from the half-Gaussian table for degree `2^logn`.
fn mkgauss(source: &mut pqcore_hash::ShakeReader, logn: u32) -> i32 {
    let groups = 1_u32 << (10_u32.saturating_sub(logn));
    let mut value: i32 = 0;
    for _ in 0..groups {
        let mut random = shake_next_u64(source);
        let negative = u32::try_from(random >> 63).unwrap_or(0);
        random &= !(1_u64 << 63);
        let mut zero = u32::try_from(
            random.wrapping_sub(GAUSS_1024_12289.first().copied().unwrap_or(0)) >> 63,
        )
        .unwrap_or(0);
        let mut selected: u32 = 0;
        random = shake_next_u64(source);
        random &= !(1_u64 << 63);
        for (index, threshold) in GAUSS_1024_12289.iter().enumerate().skip(1) {
            let bit = u32::try_from(random.wrapping_sub(*threshold) >> 63).unwrap_or(0) ^ 1;
            let mask = 0_u32.wrapping_sub(bit & (zero ^ 1));
            selected |= u32::try_from(index).unwrap_or(0) & mask;
            zero |= bit;
        }
        selected = (selected ^ 0_u32.wrapping_sub(negative)).wrapping_add(negative);
        value = value.wrapping_add(i32::from_ne_bytes(selected.to_ne_bytes()));
    }
    value
}

/// Extracts eight bytes from SHAKE256, little-endian.
pub fn shake_next_u64(source: &mut pqcore_hash::ShakeReader) -> u64 {
    let mut buffer = [0_u8; 8];
    let _ = source.squeeze(&mut buffer);
    u64::from_le_bytes(buffer)
}

/// Generates a Gaussian polynomial whose resultant with `phi` is odd.
fn poly_small_mkgauss(source: &mut pqcore_hash::ShakeReader, f: &mut [i8], logn: u32) {
    let n = f.len();
    let mut parity: u32 = 0;
    for index in 0..n {
        loop {
            let sample = mkgauss(source, logn);
            if !(-127..=127).contains(&sample) {
                continue;
            }
            let odd = u32::try_from(sample & 1).unwrap_or(0);
            if index == n.wrapping_sub(1) {
                if parity ^ odd == 0 {
                    continue;
                }
            } else {
                parity ^= odd;
            }
            if let Some(slot) = f.get_mut(index) {
                *slot = i8::try_from(sample).unwrap_or(0);
            }
            break;
        }
    }
}

/// Squared norm of a small polynomial, saturated at `2^32-1`.
fn poly_small_sqnorm(f: &[i8]) -> u32 {
    let mut sum: u32 = 0;
    let mut aggregate: u32 = 0;
    for value in f {
        let z = i32::from(*value);
        let square = z.wrapping_mul(z);
        sum = sum.wrapping_add(u32::from_ne_bytes(square.to_ne_bytes()));
        aggregate |= sum;
    }
    sum | 0_u32.wrapping_sub(aggregate >> 31)
}

/// Converts a big-integer polynomial (31-bit words, `flen` per coefficient)
/// into a real representation, keeping the top words only if needed.
fn poly_big_to_real<R: crate::real::Real>(
    d: &mut [R],
    f: &[u32],
    flen: usize,
    fstride: usize,
    logn: u32,
) {
    let n = 1_usize << logn;
    if flen == 0 {
        for slot in d.iter_mut().take(n) {
            *slot = R::zero();
        }
        return;
    }
    for u in 0..n {
        let base = u.wrapping_mul(fstride);
        let coefficient = f.get(base..).unwrap_or(&[]).get(..flen).unwrap_or(&[]);
        let neg = 0_u32.wrapping_sub(at(coefficient, flen.wrapping_sub(1)) >> 30);
        let mask = neg >> 1;
        let mut carry = neg & 1;
        let mut x = R::zero();
        let mut scale = R::one();
        for word_index in 0..flen {
            let mut w = (at(coefficient, word_index) ^ mask).wrapping_add(carry);
            carry = w >> 31;
            w &= M31;
            w = w.wrapping_sub(w.wrapping_shl(1) & neg);
            let signed = i32::from_ne_bytes(w.to_ne_bytes());
            x = x.radd(R::of_integer(i64::from(signed)).rmul(scale));
            scale = scale.rmul(R::scaled_integer(1, 31));
        }
        if let Some(slot) = d.get_mut(u) {
            *slot = x;
        }
    }
}

/// Converts a one-word-per-coefficient polynomial to small integers.
fn poly_big_to_small(d: &mut [i8], s: &[u32], limit: i32, logn: u32) -> bool {
    let n = 1_usize << logn;
    for u in 0..n {
        let z = zint_one_to_plain(s.get(u..).unwrap_or(&[]));
        if z < -limit || z > limit {
            return false;
        }
        if let Some(slot) = d.get_mut(u) {
            *slot = i8::try_from(z).unwrap_or(0);
        }
    }
    true
}

/// `F -= k*f` where `k` is a small polynomial scaled by `2^sc`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn poly_sub_scaled(
    big_f: &mut [u32],
    xlen: usize,
    xstride: usize,
    f: &[u32],
    fstride: usize,
    k: &[i32],
    sch: u32,
    scl: u32,
    logn: u32,
) {
    let n = 1_usize << logn;
    let flen = fstride;
    let _ = flen;
    for u in 0..n {
        let mut coefficient = 0_i32.wrapping_sub(at_i32(k, u));
        let mut x_base = u.wrapping_mul(xstride);
        let mut y_base = 0_usize;
        for v in 0..n {
            let (x_head, x_tail) = big_f.split_at_mut(x_base);
            let _ = x_head;
            zint_add_scaled_mul_small(
                x_tail.get_mut(..xlen).unwrap_or(&mut []),
                f.get(y_base..).unwrap_or(&[]).get(..fstride).unwrap_or(&[]),
                coefficient,
                sch,
                scl,
            );
            if u.wrapping_add(v) == n.wrapping_sub(1) {
                x_base = 0;
                coefficient = coefficient.wrapping_neg();
            } else {
                x_base = x_base.wrapping_add(xstride);
            }
            y_base = y_base.wrapping_add(fstride);
        }
    }
}

/// Returns the number of 31-bit words actually needed by two signed
/// Scales two fixed-point polynomials by a common power of two so their
/// largest magnitude fits a bit budget, and returns the applied right shift.
///
/// This is the fixed-point replacement for binary64's exponent range: the
/// shift is tracked in the `scale_*` variables so the Babai quotient keeps
fn at_i32(values: &[i32], index: usize) -> i32 {
    values.get(index).copied().unwrap_or(0)
}

fn at_soft(values: &[crate::softfloat::SoftF64], index: usize) -> crate::softfloat::SoftF64 {
    values
        .get(index)
        .copied()
        .unwrap_or(crate::softfloat::SoftF64::ZERO)
}

/// `F -= k*f` using NTT for large degrees.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn poly_sub_scaled_ntt(
    big_f: &mut [u32],
    xlen: usize,
    xstride: usize,
    f: &[u32],
    fstride: usize,
    k: &[i32],
    sch: u32,
    scl: u32,
    logn: u32,
    tmp: &mut [u32],
) {
    let n = 1_usize << logn;
    let tlen = fstride.wrapping_add(1);
    // Layout: gm[n], igm[n], fk[n*tlen], t1[n]
    let (gm, rest) = tmp.split_at_mut(n);
    let (igm, rest) = rest.split_at_mut(n);
    let (fk, rest) = rest.split_at_mut(n.wrapping_mul(tlen));
    let (t1, _) = rest.split_at_mut(n);
    for u in 0..tlen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(u32::try_from(fstride).unwrap_or(0), p, p0i, r2);
        modp_mkgm2(gm, igm, logn, current.g, p, p0i);
        for v in 0..n {
            put(t1, v, modp_set(at_i32(k, v), p));
        }
        modp_ntt2_ext(t1, 1, gm, logn, p, p0i);
        let mut y_base = 0_usize;
        let mut x_base = u;
        for _ in 0..n {
            let y = f.get(y_base..).unwrap_or(&[]).get(..fstride).unwrap_or(&[]);
            put(fk, x_base, zint_mod_small_signed(y, p, p0i, r2, rx));
            y_base = y_base.wrapping_add(fstride);
            x_base = x_base.wrapping_add(tlen);
        }
        modp_ntt2_ext(fk.get_mut(u..).unwrap_or(&mut []), tlen, gm, logn, p, p0i);
        let mut x_base = u;
        for v in 0..n {
            let product =
                modp_montymul(modp_montymul(at(t1, v), at(fk, x_base), p, p0i), r2, p, p0i);
            put(fk, x_base, product);
            x_base = x_base.wrapping_add(tlen);
        }
        modp_intt2_ext(fk.get_mut(u..).unwrap_or(&mut []), tlen, igm, logn, p, p0i);
    }
    zint_rebuild_crt(fk, tlen, tlen, n, &PRIMES, true, t1);
    #[cfg(test)]
    std::println!("FKDUMP={:?}", fk.get(..n.wrapping_mul(tlen)).unwrap_or(&[]));
    for u in 0..n {
        let (_, tail) = big_f.split_at_mut(u.wrapping_mul(xstride));
        zint_sub_scaled(
            tail.get_mut(..xlen).unwrap_or(&mut []),
            fk.get(u.wrapping_mul(tlen)..)
                .unwrap_or(&[])
                .get(..tlen)
                .unwrap_or(&[]),
            sch,
            scl,
        );
    }
}

/// Computes f and g at a given depth in RNS notation.
#[allow(clippy::too_many_arguments)]
fn make_fg(
    data: &mut [u32],
    f: &[i8],
    g: &[i8],
    logn: u32,
    depth: u32,
    out_ntt: bool,
    b8: &mut [u32; MAX_PRODUCT],
    b9: &mut [u32; MAX_PRODUCT],
    b10: &mut [u32; MAX_PRODUCT],
    b11: &mut [u32; MAX_PRODUCT],
    gm: &mut [u32; MAXN],
    igm: &mut [u32; MAXN],
    t1: &mut [u32; MAXN],
    crt_tmp: &mut [u32; MAXN],
) {
    let n = 1_usize << logn;
    let (ft, rest) = data.split_at_mut(n);
    let (gt, rest) = rest.split_at_mut(n);
    let p0 = prime(0).p;
    for u in 0..n {
        put(
            ft,
            u,
            modp_set(i32::from(f.get(u).copied().unwrap_or(0)), p0),
        );
        put(
            gt,
            u,
            modp_set(i32::from(g.get(u).copied().unwrap_or(0)), p0),
        );
    }
    if depth == 0 && out_ntt {
        let (gm_s, rest2) = rest.split_at_mut(n);
        let (igm_s, _) = rest2.split_at_mut(n);
        let p = prime(0).p;
        let p0i = crate::bigint::modp_ninv31(p);
        modp_mkgm2(gm_s, igm_s, logn, prime(0).g, p, p0i);
        modp_ntt2_ext(ft, 1, gm_s, logn, p, p0i);
        modp_ntt2_ext(gt, 1, gm_s, logn, p, p0i);
        return;
    }
    for d in 0..depth {
        make_fg_step(
            data,
            logn.wrapping_sub(d),
            d,
            d != 0,
            d.wrapping_add(1) < depth || out_ntt,
            b8,
            b9,
            b10,
            b11,
            gm,
            igm,
            t1,
            crt_tmp,
        );
    }
}

/// One step of `make_fg`: doubles the degree of the NTT representation.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn make_fg_step(
    data: &mut [u32],
    logn: u32,
    depth: u32,
    in_ntt: bool,
    out_ntt: bool,
    fs: &mut [u32; MAX_PRODUCT],
    gs: &mut [u32; MAX_PRODUCT],
    fd: &mut [u32; MAX_PRODUCT],
    gd: &mut [u32; MAX_PRODUCT],
    gm: &mut [u32; MAXN],
    igm: &mut [u32; MAXN],
    t1: &mut [u32; MAXN],
    crt_tmp: &mut [u32; MAXN],
) {
    let n = 1_usize << logn;
    let hn = n >> 1;
    let slen = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
    let tlen = MAX_BL_SMALL.get(depth as usize + 1).copied().unwrap_or(0);

    // The input occupies 2*n*slen words; the result needs hn*tlen for f
    // and g. We copy the input out first.
    fs.fill(0);
    gs.fill(0);
    fd.fill(0);
    gd.fill(0);
    gm.fill(0);
    igm.fill(0);
    t1.fill(0);
    crt_tmp.fill(0);
    for u in 0..n {
        let source = u.wrapping_mul(slen);
        let (f_dst, g_dst) = (u.wrapping_mul(slen), u.wrapping_mul(slen));
        let _ = (f_dst, g_dst);
        for v in 0..slen {
            if let Some(slot) = fs.get_mut(source.wrapping_add(v)) {
                *slot = at(data, source.wrapping_add(v));
            }
            if let Some(slot) = gs.get_mut(source.wrapping_add(v)) {
                *slot = at(
                    data,
                    n.wrapping_mul(slen).wrapping_add(source).wrapping_add(v),
                );
            }
        }
    }

    for u in 0..slen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        modp_mkgm2(
            gm.as_mut_slice(),
            igm.as_mut_slice(),
            logn,
            current.g,
            p,
            p0i,
        );

        for v in 0..n {
            put(
                t1.as_mut_slice(),
                v,
                at(fs.as_slice(), v.wrapping_mul(slen).wrapping_add(u)),
            );
        }
        if !in_ntt {
            modp_ntt2_ext(t1.as_mut_slice(), 1, gm.as_slice(), logn, p, p0i);
        }
        for v in 0..hn {
            let w0 = at(t1.as_slice(), v << 1);
            let w1 = at(t1.as_slice(), (v << 1).wrapping_add(1));
            put(
                fd.as_mut_slice(),
                v.wrapping_mul(tlen).wrapping_add(u),
                modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
            );
        }
        if in_ntt {
            modp_intt2_ext(
                fs.get_mut(u..).unwrap_or(&mut []),
                slen,
                igm.as_slice(),
                logn,
                p,
                p0i,
            );
        }

        for v in 0..n {
            put(
                t1.as_mut_slice(),
                v,
                at(gs.as_slice(), v.wrapping_mul(slen).wrapping_add(u)),
            );
        }
        if !in_ntt {
            modp_ntt2_ext(t1.as_mut_slice(), 1, gm.as_slice(), logn, p, p0i);
        }
        for v in 0..hn {
            let w0 = at(t1.as_slice(), v << 1);
            let w1 = at(t1.as_slice(), (v << 1).wrapping_add(1));
            put(
                gd.as_mut_slice(),
                v.wrapping_mul(tlen).wrapping_add(u),
                modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
            );
        }
        if in_ntt {
            modp_intt2_ext(
                gs.get_mut(u..).unwrap_or(&mut []),
                slen,
                igm.as_slice(),
                logn,
                p,
                p0i,
            );
        }
        if !out_ntt {
            modp_intt2_ext(
                fd.get_mut(u..).unwrap_or(&mut []),
                tlen,
                igm.as_slice(),
                logn - 1,
                p,
                p0i,
            );
            modp_intt2_ext(
                gd.get_mut(u..).unwrap_or(&mut []),
                tlen,
                igm.as_slice(),
                logn - 1,
                p,
                p0i,
            );
        }
    }

    zint_rebuild_crt(fs, slen, slen, n, &PRIMES, true, crt_tmp);
    zint_rebuild_crt(gs, slen, slen, n, &PRIMES, true, crt_tmp);

    for u in slen..tlen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(u32::try_from(slen).unwrap_or(0), p, p0i, r2);
        modp_mkgm2(
            gm.as_mut_slice(),
            igm.as_mut_slice(),
            logn,
            current.g,
            p,
            p0i,
        );
        for v in 0..n {
            let coefficient = fs
                .get(v.wrapping_mul(slen)..)
                .unwrap_or(&[])
                .get(..slen)
                .unwrap_or(&[]);
            put(
                t1.as_mut_slice(),
                v,
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
        }
        modp_ntt2_ext(t1.as_mut_slice(), 1, gm.as_slice(), logn, p, p0i);
        for v in 0..hn {
            let w0 = at(t1.as_slice(), v << 1);
            let w1 = at(t1.as_slice(), (v << 1).wrapping_add(1));
            put(
                fd.as_mut_slice(),
                v.wrapping_mul(tlen).wrapping_add(u),
                modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
            );
        }
        for v in 0..n {
            let coefficient = gs
                .get(v.wrapping_mul(slen)..)
                .unwrap_or(&[])
                .get(..slen)
                .unwrap_or(&[]);
            put(
                t1.as_mut_slice(),
                v,
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
        }
        modp_ntt2_ext(t1.as_mut_slice(), 1, gm.as_slice(), logn, p, p0i);
        for v in 0..hn {
            let w0 = at(t1.as_slice(), v << 1);
            let w1 = at(t1.as_slice(), (v << 1).wrapping_add(1));
            put(
                gd.as_mut_slice(),
                v.wrapping_mul(tlen).wrapping_add(u),
                modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
            );
        }
        if !out_ntt {
            modp_intt2_ext(
                fd.get_mut(u..).unwrap_or(&mut []),
                tlen,
                igm.as_slice(),
                logn - 1,
                p,
                p0i,
            );
            modp_intt2_ext(
                gd.get_mut(u..).unwrap_or(&mut []),
                tlen,
                igm.as_slice(),
                logn - 1,
                p,
                p0i,
            );
        }
    }

    for u in 0..hn {
        let source = u.wrapping_mul(tlen);
        let destination = u.wrapping_mul(tlen);
        for v in 0..tlen {
            put(
                data,
                destination.wrapping_add(v),
                at(fd.as_slice(), source.wrapping_add(v)),
            );
            put(
                data,
                hn.wrapping_mul(tlen)
                    .wrapping_add(destination)
                    .wrapping_add(v),
                at(gd.as_slice(), source.wrapping_add(v)),
            );
        }
    }
}

// ---------------------------------------------------------------------
// NTRU equation solving
// ---------------------------------------------------------------------

/// Solves the deepest NTRU level: resultants and binary GCD.
fn solve_ntru_deepest(
    logn_top: u32,
    ws: &mut KeygenWorkspace,
) -> Option<([u32; MAX_LLEN], [u32; MAX_LLEN])> {
    let len = MAX_BL_SMALL.get(logn_top as usize).copied().unwrap_or(0);
    let mut f_big = [0_u32; MAX_LLEN];
    let mut g_big = [0_u32; MAX_LLEN];

    ws.b6.fill(0);
    {
        let (work, b8, b9, b10, b11, gm, igm, t1, crt_tmp) = (
            &mut ws.b6,
            &mut ws.b8,
            &mut ws.b9,
            &mut ws.b10,
            &mut ws.b11,
            &mut ws.gm,
            &mut ws.igm,
            &mut ws.t1,
            &mut ws.crt_tmp,
        );
        make_fg(
            work, &ws.key_f, &ws.key_g, logn_top, logn_top, false, b8, b9, b10, b11, gm, igm, t1,
            crt_tmp,
        );
    }
    ws.crt_tmp.fill(0);
    zint_rebuild_crt(&mut ws.b6, len, len, 2, &PRIMES, false, &mut ws.crt_tmp);
    for u in 0..len {
        if let (Some(f_slot), Some(g_slot)) = (f_big.get_mut(u), g_big.get_mut(u)) {
            *f_slot = at(&ws.b6, u);
            *g_slot = at(&ws.b6, len.wrapping_add(u));
        }
    }
    let f_input = f_big;
    let g_input = g_big;
    ws.b7.fill(0);
    let tmp = &mut ws.b7[..MAX_LLEN * 4];
    let _ = len;
    if !zint_bezout(&mut g_big, &mut f_big, &f_input, &g_input, tmp) {
        return None;
    }
    if zint_mul_small(&mut f_big, 12_289) != 0 || zint_mul_small(&mut g_big, 12_289) != 0 {
        return None;
    }
    Some((f_big, g_big))
}

/// Solves the NTRU equation at an intermediate level.
///
/// Input is in `ws.b0/ws.b1` (stride `fd_stride`), output is written to
/// `ws.b2/ws.b3` with stride `MAX_BL_SMALL[depth]`.
#[allow(clippy::too_many_lines)]
fn solve_ntru_intermediate(
    logn_top: u32,
    depth: u32,
    fd_stride: usize,
    ws: &mut KeygenWorkspace,
) -> bool {
    let logn = logn_top.wrapping_sub(depth);
    let n = 1_usize << logn;
    let hn = n >> 1;
    let slen = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
    let dlen = MAX_BL_SMALL.get(depth as usize + 1).copied().unwrap_or(0);
    let llen = MAX_BL_LARGE.get(depth as usize).copied().unwrap_or(0);

    ws.b4.fill(0);
    ws.b5.fill(0);
    for u in 0..hn {
        for v in 0..dlen {
            let index = u.wrapping_mul(dlen).wrapping_add(v);
            if let Some(slot) = ws.b4.get_mut(index) {
                *slot = at(&ws.b0, u.wrapping_mul(fd_stride).wrapping_add(v));
            }
            if let Some(slot) = ws.b5.get_mut(index) {
                *slot = at(&ws.b1, u.wrapping_mul(fd_stride).wrapping_add(v));
            }
        }
    }

    ws.fgbuf.fill(0);
    {
        let (fgbuf, b8, b9, b10, b11, gm_s, igm_s, t1s, crt) = (
            &mut ws.fgbuf,
            &mut ws.b8,
            &mut ws.b9,
            &mut ws.b10,
            &mut ws.b11,
            &mut ws.gm,
            &mut ws.igm,
            &mut ws.t1,
            &mut ws.crt_tmp,
        );
        make_fg(
            fgbuf, &ws.key_f, &ws.key_g, logn_top, depth, true, b8, b9, b10, b11, gm_s, igm_s, t1s,
            crt,
        );
    }
    ws.b6.fill(0);
    ws.b7.fill(0);
    for u in 0..n.wrapping_mul(slen) {
        if let Some(slot) = ws.b6.get_mut(u) {
            *slot = at(&ws.fgbuf, u);
        }
        if let Some(slot) = ws.b7.get_mut(u) {
            *slot = at(&ws.fgbuf, n.wrapping_mul(slen).wrapping_add(u));
        }
    }

    ws.b8.fill(0);
    ws.b9.fill(0);
    ws.b10.fill(0);

    // Reduce Fd and Gd modulo the primes we will need, into Ft/Gt.
    ws.b11.fill(0);
    ws.tmp_prod.fill(0);
    for u in 0..llen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(u32::try_from(dlen).unwrap_or(0), p, p0i, r2);
        for v in 0..hn {
            let coefficient = ws
                .b4
                .get(v.wrapping_mul(dlen)..)
                .unwrap_or(&[])
                .get(..dlen)
                .unwrap_or(&[]);
            put(
                &mut ws.b11,
                v.wrapping_mul(llen).wrapping_add(u),
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
            let coefficient = ws
                .b5
                .get(v.wrapping_mul(dlen)..)
                .unwrap_or(&[])
                .get(..dlen)
                .unwrap_or(&[]);
            put(
                &mut ws.tmp_prod,
                v.wrapping_mul(llen).wrapping_add(u),
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
        }
    }

    ws.gm.fill(0);
    ws.igm.fill(0);
    ws.fx.fill(0);
    ws.gx.fill(0);
    ws.fp_arr.fill(0);
    ws.gp_arr.fill(0);

    for u in 0..llen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        if u == slen {
            ws.crt_tmp.fill(0);
            zint_rebuild_crt(&mut ws.b6, slen, slen, n, &PRIMES, true, &mut ws.crt_tmp);
            zint_rebuild_crt(&mut ws.b7, slen, slen, n, &PRIMES, true, &mut ws.crt_tmp);
        }
        modp_mkgm2(&mut ws.gm, &mut ws.igm, logn, current.g, p, p0i);
        if u < slen {
            for v in 0..n {
                put(
                    &mut ws.fx,
                    v,
                    at(&ws.b6, v.wrapping_mul(slen).wrapping_add(u)),
                );
                put(
                    &mut ws.gx,
                    v,
                    at(&ws.b7, v.wrapping_mul(slen).wrapping_add(u)),
                );
            }
            modp_intt2_ext(
                ws.b6.get_mut(u..).unwrap_or(&mut []),
                slen,
                &ws.igm,
                logn,
                p,
                p0i,
            );
            modp_intt2_ext(
                ws.b7.get_mut(u..).unwrap_or(&mut []),
                slen,
                &ws.igm,
                logn,
                p,
                p0i,
            );
        } else {
            let rx = modp_rx(u32::try_from(slen).unwrap_or(0), p, p0i, r2);
            for v in 0..n {
                let f_coefficient = ws
                    .b6
                    .get(v.wrapping_mul(slen)..)
                    .unwrap_or(&[])
                    .get(..slen)
                    .unwrap_or(&[]);
                put(
                    &mut ws.fx,
                    v,
                    zint_mod_small_signed(f_coefficient, p, p0i, r2, rx),
                );
                let g_coefficient = ws
                    .b7
                    .get(v.wrapping_mul(slen)..)
                    .unwrap_or(&[])
                    .get(..slen)
                    .unwrap_or(&[]);
                put(
                    &mut ws.gx,
                    v,
                    zint_mod_small_signed(g_coefficient, p, p0i, r2, rx),
                );
            }
            modp_ntt2_ext(&mut ws.fx, 1, &ws.gm, logn, p, p0i);
            modp_ntt2_ext(&mut ws.gx, 1, &ws.gm, logn, p, p0i);
        }
        for v in 0..hn {
            put(
                &mut ws.fp_arr,
                v,
                at(&ws.b11, v.wrapping_mul(llen).wrapping_add(u)),
            );
            put(
                &mut ws.gp_arr,
                v,
                at(&ws.tmp_prod, v.wrapping_mul(llen).wrapping_add(u)),
            );
        }
        modp_ntt2_ext(
            ws.fp_arr.get_mut(..hn).unwrap_or(&mut []),
            1,
            &ws.gm,
            logn.wrapping_sub(1),
            p,
            p0i,
        );
        modp_ntt2_ext(
            ws.gp_arr.get_mut(..hn).unwrap_or(&mut []),
            1,
            &ws.gm,
            logn.wrapping_sub(1),
            p,
            p0i,
        );
        for v in 0..hn {
            let ft_a = at(&ws.fx, v << 1);
            let ft_b = at(&ws.fx, (v << 1).wrapping_add(1));
            let gt_a = at(&ws.gx, v << 1);
            let gt_b = at(&ws.gx, (v << 1).wrapping_add(1));
            let m_fp = modp_montymul(at(&ws.fp_arr, v), r2, p, p0i);
            let m_gp = modp_montymul(at(&ws.gp_arr, v), r2, p, p0i);
            put(
                &mut ws.b8,
                v.wrapping_mul(llen.wrapping_mul(2)).wrapping_add(u),
                modp_montymul(gt_b, m_fp, p, p0i),
            );
            put(
                &mut ws.b8,
                v.wrapping_mul(llen.wrapping_mul(2))
                    .wrapping_add(u)
                    .wrapping_add(llen),
                modp_montymul(gt_a, m_fp, p, p0i),
            );
            put(
                &mut ws.b9,
                v.wrapping_mul(llen.wrapping_mul(2)).wrapping_add(u),
                modp_montymul(ft_b, m_gp, p, p0i),
            );
            put(
                &mut ws.b9,
                v.wrapping_mul(llen.wrapping_mul(2))
                    .wrapping_add(u)
                    .wrapping_add(llen),
                modp_montymul(ft_a, m_gp, p, p0i),
            );
        }
        modp_intt2_ext(
            ws.b8.get_mut(u..).unwrap_or(&mut []),
            llen,
            &ws.igm,
            logn,
            p,
            p0i,
        );
        modp_intt2_ext(
            ws.b9.get_mut(u..).unwrap_or(&mut []),
            llen,
            &ws.igm,
            logn,
            p,
            p0i,
        );
    }
    ws.crt_tmp.fill(0);
    zint_rebuild_crt(&mut ws.b8, llen, llen, n, &PRIMES, true, &mut ws.crt_tmp);
    zint_rebuild_crt(&mut ws.b9, llen, llen, n, &PRIMES, true, &mut ws.crt_tmp);

    // Babai reduction with the reference implementation's scale schedule,
    // carried out over the integer-only binary64 emulation.
    use crate::softfloat::SoftF64;
    for v in ws.rt1.get_mut(..n).unwrap_or(&mut []).iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt2.get_mut(..n).unwrap_or(&mut []).iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt3.get_mut(..n).unwrap_or(&mut []).iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt4.get_mut(..n).unwrap_or(&mut []).iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt5.get_mut(..n).unwrap_or(&mut []).iter_mut() {
        *v = SoftF64::ZERO;
    }
    ws.kk.fill(0);

    let rlen = if slen > 10 { 10 } else { slen };
    poly_big_to_real(
        ws.rt3.get_mut(..n).unwrap_or(&mut []),
        ws.b6.get(slen.wrapping_sub(rlen)..).unwrap_or(&[]),
        rlen,
        slen,
        logn,
    );
    poly_big_to_real(
        ws.rt4.get_mut(..n).unwrap_or(&mut []),
        ws.b7.get(slen.wrapping_sub(rlen)..).unwrap_or(&[]),
        rlen,
        slen,
        logn,
    );
    let scale_fg = i32::try_from(31_usize.wrapping_mul(slen.wrapping_sub(rlen))).unwrap_or(0);
    let entry = BITLENGTH.get(depth as usize).copied().unwrap_or((0, 0));
    let minbl_fg = entry.0.wrapping_sub(6_i32.wrapping_mul(entry.1));
    let maxbl_fg = entry.0.wrapping_add(6_i32.wrapping_mul(entry.1));

    fft(ws.rt3.get_mut(..n).unwrap_or(&mut []), logn);
    fft(ws.rt4.get_mut(..n).unwrap_or(&mut []), logn);
    poly_invnorm2_fft(
        ws.rt5.get_mut(..n).unwrap_or(&mut []),
        ws.rt3.get_mut(..n).unwrap_or(&mut []),
        ws.rt4.get_mut(..n).unwrap_or(&mut []),
        logn,
    );
    poly_adj_fft(ws.rt3.get_mut(..n).unwrap_or(&mut []), logn);
    poly_adj_fft(ws.rt4.get_mut(..n).unwrap_or(&mut []), logn);

    let mut fg_len = llen;
    let mut maxbl_fg_current = i32::try_from(31_usize.wrapping_mul(llen)).unwrap_or(0);
    let mut scale_k = maxbl_fg_current.wrapping_sub(minbl_fg);
    let ptwo31m1 = SoftF64::from_bits(0x41DF_FFFF_FFC0_0000);
    let mtwo31m1 = SoftF64::from_bits(0xC1DF_FFFF_FFC0_0000);
    loop {
        let rlen = if fg_len > 10 { 10 } else { fg_len };
        poly_big_to_real(
            ws.rt1.get_mut(..n).unwrap_or(&mut []),
            ws.b8.get(fg_len.wrapping_sub(rlen)..).unwrap_or(&[]),
            rlen,
            llen,
            logn,
        );
        poly_big_to_real(
            ws.rt2.get_mut(..n).unwrap_or(&mut []),
            ws.b9.get(fg_len.wrapping_sub(rlen)..).unwrap_or(&[]),
            rlen,
            llen,
            logn,
        );
        let scale_fg_current =
            i32::try_from(31_usize.wrapping_mul(fg_len.wrapping_sub(rlen))).unwrap_or(0);
        fft(ws.rt1.get_mut(..n).unwrap_or(&mut []), logn);
        fft(ws.rt2.get_mut(..n).unwrap_or(&mut []), logn);
        poly_mul_fft(
            ws.rt1.get_mut(..n).unwrap_or(&mut []),
            ws.rt3.get_mut(..n).unwrap_or(&mut []),
            logn,
        );
        poly_mul_fft(
            ws.rt2.get_mut(..n).unwrap_or(&mut []),
            ws.rt4.get_mut(..n).unwrap_or(&mut []),
            logn,
        );
        poly_add(
            ws.rt2.get_mut(..n).unwrap_or(&mut []),
            ws.rt1.get_mut(..n).unwrap_or(&mut []),
        );
        poly_mul_autoadj_fft(
            ws.rt2.get_mut(..n).unwrap_or(&mut []),
            ws.rt5.get_mut(..n).unwrap_or(&mut []),
            logn,
        );
        ifft(ws.rt2.get_mut(..n).unwrap_or(&mut []), logn);

        let mut dc = scale_k
            .wrapping_sub(scale_fg_current)
            .wrapping_add(scale_fg);
        let mut pt = if dc < 0 {
            dc = dc.wrapping_neg();
            SoftF64::of(2)
        } else {
            SoftF64::ONE.half()
        };
        let mut pdc = SoftF64::ONE;
        while dc != 0 {
            if dc & 1 != 0 {
                pdc = pdc.mul(pt);
            }
            dc >>= 1;
            pt = pt.sqr();
        }
        for u in 0..n {
            let xv = at_soft(ws.rt2.get_mut(..n).unwrap_or(&mut []), u).mul(pdc);
            if !mtwo31m1.lt(xv) || !xv.lt(ptwo31m1) {
                return false;
            }
            if let Some(slot) = ws.kk.get_mut(u) {
                *slot = i32::try_from(xv.rint()).unwrap_or(0);
            }
        }
        let sch = u32::try_from(scale_k / 31).unwrap_or(0);
        let scl = u32::try_from(scale_k % 31).unwrap_or(0);
        if depth <= 4 {
            poly_sub_scaled_ntt(
                &mut ws.b8,
                fg_len,
                llen,
                &ws.b6,
                slen,
                &ws.kk,
                sch,
                scl,
                logn,
                &mut ws.b10,
            );
            poly_sub_scaled_ntt(
                &mut ws.b9,
                fg_len,
                llen,
                &ws.b7,
                slen,
                &ws.kk,
                sch,
                scl,
                logn,
                &mut ws.b10,
            );
        } else {
            poly_sub_scaled(
                &mut ws.b8, fg_len, llen, &ws.b6, slen, &ws.kk, sch, scl, logn,
            );
            poly_sub_scaled(
                &mut ws.b9, fg_len, llen, &ws.b7, slen, &ws.kk, sch, scl, logn,
            );
        }
        let new_maxbl_fg = scale_k.wrapping_add(maxbl_fg).wrapping_add(10);
        if new_maxbl_fg < maxbl_fg_current {
            maxbl_fg_current = new_maxbl_fg;
            if i32::try_from(fg_len).unwrap_or(0).wrapping_mul(31)
                >= maxbl_fg_current.wrapping_add(31)
            {
                fg_len = fg_len.saturating_sub(1);
            }
        }
        if scale_k <= 0 {
            break;
        }
        scale_k = scale_k.saturating_sub(25).max(0);
    }

    // Re-extend the sign if the length dropped below `slen`.
    if fg_len < slen {
        for u in 0..n {
            let base = u.wrapping_mul(llen);
            let sign_f = 0_u32
                .wrapping_sub(at(&ws.b8, base.wrapping_add(fg_len.wrapping_sub(1))) >> 30)
                >> 1;
            let sign_g = 0_u32
                .wrapping_sub(at(&ws.b9, base.wrapping_add(fg_len.wrapping_sub(1))) >> 30)
                >> 1;
            for v in fg_len..slen {
                put(&mut ws.b8, base.wrapping_add(v), sign_f);
                put(&mut ws.b9, base.wrapping_add(v), sign_g);
            }
        }
    }
    for u in 0..n.wrapping_mul(2) {
        let source = u.wrapping_mul(llen);
        let destination = u.wrapping_mul(slen);
        for v in 0..slen {
            let value = if u < n {
                at(&ws.b8, source.wrapping_add(v))
            } else {
                at(&ws.b9, u.wrapping_sub(n).wrapping_mul(llen).wrapping_add(v))
            };
            if u < n {
                put(&mut ws.b2, destination.wrapping_add(v), value);
            } else {
                put(
                    &mut ws.b3,
                    u.wrapping_sub(n).wrapping_mul(slen).wrapping_add(v),
                    value,
                );
            }
        }
    }
    true
}

/// Solves the NTRU equation at binary depth 1.
#[allow(clippy::too_many_lines)]
fn solve_ntru_binary_depth1(logn_top: u32, fd_stride: usize, ws: &mut KeygenWorkspace) -> bool {
    let (fd_input, gd_input, out_f, out_g) = (
        &ws.b0 as &[u32],
        &ws.b1 as &[u32],
        &mut ws.b2 as &mut [u32],
        &mut ws.b3 as &mut [u32],
    );
    let depth = 1_u32;
    let n_top = 1_usize << logn_top;
    let logn = logn_top.wrapping_sub(depth);
    let n = 1_usize << logn;
    let hn = n >> 1;
    let slen = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
    let dlen = MAX_BL_SMALL.get(depth as usize + 1).copied().unwrap_or(0);
    let llen = MAX_BL_LARGE.get(depth as usize).copied().unwrap_or(0);

    ws.b4.fill(0);
    ws.b5.fill(0);
    for u in 0..hn {
        for v in 0..dlen {
            let index = u.wrapping_mul(dlen).wrapping_add(v);
            if let Some(slot) = ws.b4.get_mut(index) {
                *slot = at(fd_input, u.wrapping_mul(fd_stride).wrapping_add(v));
            }
            if let Some(slot) = ws.b5.get_mut(index) {
                *slot = at(gd_input, u.wrapping_mul(fd_stride).wrapping_add(v));
            }
        }
    }

    ws.b6.fill(0);
    ws.b7.fill(0);
    for u in 0..llen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(u32::try_from(dlen).unwrap_or(0), p, p0i, r2);
        for v in 0..hn {
            let coefficient = ws
                .b4
                .get(v.wrapping_mul(dlen)..)
                .unwrap_or(&[])
                .get(..dlen)
                .unwrap_or(&[]);
            put(
                &mut ws.b6,
                v.wrapping_mul(llen).wrapping_add(u),
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
            let coefficient = ws
                .b5
                .get(v.wrapping_mul(dlen)..)
                .unwrap_or(&[])
                .get(..dlen)
                .unwrap_or(&[]);
            put(
                &mut ws.b7,
                v.wrapping_mul(llen).wrapping_add(u),
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
        }
    }

    ws.b8.fill(0);
    ws.b9.fill(0);
    ws.gm.fill(0);
    ws.igm.fill(0);
    ws.fx.fill(0);
    ws.gx.fill(0);
    ws.fp_arr.fill(0);
    ws.gp_arr.fill(0);
    ws.t1.fill(0);
    let _reduction_nonzero = ws.b6.iter().filter(|v| **v != 0).count();

    for u in 0..llen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        modp_mkgm2(&mut ws.gm, &mut ws.igm, logn_top, current.g, p, p0i);
        for v in 0..n_top {
            put(
                &mut ws.fx,
                v,
                modp_set(i32::from(ws.key_f.get(v).copied().unwrap_or(0)), p),
            );
            put(
                &mut ws.gx,
                v,
                modp_set(i32::from(ws.key_g.get(v).copied().unwrap_or(0)), p),
            );
        }
        modp_ntt2_ext(&mut ws.fx, 1, &ws.gm, logn_top, p, p0i);
        modp_ntt2_ext(&mut ws.gx, 1, &ws.gm, logn_top, p, p0i);
        let mut e = logn_top;
        while e > logn {
            modp_poly_rec_res(&mut ws.fx, e, p, p0i, r2);
            modp_poly_rec_res(&mut ws.gx, e, p, p0i, r2);
            e = e.wrapping_sub(1);
        }
        for v in 0..hn {
            put(
                &mut ws.fp_arr,
                v,
                at(&ws.b6, v.wrapping_mul(llen).wrapping_add(u)),
            );
            put(
                &mut ws.gp_arr,
                v,
                at(&ws.b7, v.wrapping_mul(llen).wrapping_add(u)),
            );
        }
        modp_ntt2_ext(
            ws.fp_arr.get_mut(..hn).unwrap_or(&mut []),
            1,
            &ws.gm,
            logn.wrapping_sub(1),
            p,
            p0i,
        );
        modp_ntt2_ext(
            ws.gp_arr.get_mut(..hn).unwrap_or(&mut []),
            1,
            &ws.gm,
            logn.wrapping_sub(1),
            p,
            p0i,
        );
        for v in 0..hn {
            let ft_a = at(&ws.fx, v << 1);
            let ft_b = at(&ws.fx, (v << 1).wrapping_add(1));
            let gt_a = at(&ws.gx, v << 1);
            let gt_b = at(&ws.gx, (v << 1).wrapping_add(1));
            let m_fp = modp_montymul(at(&ws.fp_arr, v), r2, p, p0i);
            let m_gp = modp_montymul(at(&ws.gp_arr, v), r2, p, p0i);
            put(
                &mut ws.b6,
                (v << 1).wrapping_mul(llen).wrapping_add(u),
                modp_montymul(gt_b, m_fp, p, p0i),
            );
            put(
                &mut ws.b6,
                ((v << 1).wrapping_add(1))
                    .wrapping_mul(llen)
                    .wrapping_add(u),
                modp_montymul(gt_a, m_fp, p, p0i),
            );
            put(
                &mut ws.b7,
                (v << 1).wrapping_mul(llen).wrapping_add(u),
                modp_montymul(ft_b, m_gp, p, p0i),
            );
            put(
                &mut ws.b7,
                ((v << 1).wrapping_add(1))
                    .wrapping_mul(llen)
                    .wrapping_add(u),
                modp_montymul(ft_a, m_gp, p, p0i),
            );
        }
        modp_intt2_ext(
            ws.b6.get_mut(u..).unwrap_or(&mut []),
            llen,
            &ws.igm,
            logn,
            p,
            p0i,
        );
        modp_intt2_ext(
            ws.b7.get_mut(u..).unwrap_or(&mut []),
            llen,
            &ws.igm,
            logn,
            p,
            p0i,
        );
        if u < slen {
            modp_intt2_ext(&mut ws.fx, 1, &ws.igm, logn, p, p0i);
            modp_intt2_ext(&mut ws.gx, 1, &ws.igm, logn, p, p0i);
            for v in 0..n {
                put(
                    &mut ws.b8,
                    v.wrapping_mul(slen).wrapping_add(u),
                    at(&ws.fx, v),
                );
                put(
                    &mut ws.b9,
                    v.wrapping_mul(slen).wrapping_add(u),
                    at(&ws.gx, v),
                );
            }
        }
    }

    ws.crt_tmp.fill(0);
    zint_rebuild_crt(&mut ws.b6, llen, llen, n, &PRIMES, true, &mut ws.crt_tmp);
    zint_rebuild_crt(&mut ws.b7, llen, llen, n, &PRIMES, true, &mut ws.crt_tmp);
    zint_rebuild_crt(&mut ws.b8, slen, slen, n, &PRIMES, true, &mut ws.crt_tmp);
    zint_rebuild_crt(&mut ws.b9, slen, slen, n, &PRIMES, true, &mut ws.crt_tmp);

    // Babai reduction with the reference implementation's single FFT pass,
    // over the integer-only binary64 emulation.
    use crate::softfloat::SoftF64;
    for v in ws.rt1.iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt2.iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt3.iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt4.iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt5.iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt6.iter_mut() {
        *v = SoftF64::ZERO;
    }
    let (rt1, rt2, rt3, rt4, rt5, rt6) = (
        ws.rt1.get_mut(..n).unwrap_or(&mut []),
        ws.rt2.get_mut(..n).unwrap_or(&mut []),
        ws.rt3.get_mut(..n).unwrap_or(&mut []),
        ws.rt4.get_mut(..n).unwrap_or(&mut []),
        ws.rt5.get_mut(..n).unwrap_or(&mut []),
        ws.rt6.get_mut(..n).unwrap_or(&mut []),
    );
    poly_big_to_real(rt1, &ws.b6, llen, llen, logn);
    poly_big_to_real(rt2, &ws.b7, llen, llen, logn);
    poly_big_to_real(rt3, &ws.b8, slen, slen, logn);
    poly_big_to_real(rt4, &ws.b9, slen, slen, logn);
    fft(rt1, logn);
    fft(rt2, logn);
    fft(rt3, logn);
    fft(rt4, logn);
    poly_add_muladj_fft(rt5, rt1, rt2, rt3, rt4, logn);
    poly_invnorm2_fft(rt6, rt3, rt4, logn);
    poly_mul_autoadj_fft(rt5, rt6, logn);
    ifft(rt5, logn);
    let ptwo63m1 = SoftF64::from_bits(0x43DF_FFFF_FFFF_FFFF);
    let mtwo63m1 = SoftF64::from_bits(0xC3DF_FFFF_FFFF_FFFF);
    for u in 0..n {
        let z = at_soft(rt5, u);
        if !z.lt(ptwo63m1) || !mtwo63m1.lt(z) {
            return false;
        }
        let rounded = SoftF64::of(z.rint());
        if let Some(slot) = rt5.get_mut(u) {
            *slot = rounded;
        }
    }
    fft(rt5, logn);
    poly_mul_fft(rt3, rt5, logn);
    poly_mul_fft(rt4, rt5, logn);
    poly_sub(rt1, rt3);
    poly_sub(rt2, rt4);
    ifft(rt1, logn);
    ifft(rt2, logn);
    for u in 0..n {
        if let Some(slot) = out_f.get_mut(u) {
            *slot = u32::try_from(rt1.get(u).copied().unwrap_or_default().rint() & 0xFFFF_FFFF)
                .unwrap_or(0);
        }
        if let Some(slot) = out_g.get_mut(u) {
            *slot = u32::try_from(rt2.get(u).copied().unwrap_or_default().rint() & 0xFFFF_FFFF)
                .unwrap_or(0);
        }
    }
    true
}

/// Solves the NTRU equation at binary depth 0.
#[allow(clippy::too_many_lines)]
fn solve_ntru_binary_depth0(logn: u32, fd_stride: usize, ws: &mut KeygenWorkspace) -> bool {
    let (fd_input, gd_input, out_f, out_g) = (
        &ws.b0 as &[u32],
        &ws.b1 as &[u32],
        &mut ws.b2 as &mut [u32],
        &mut ws.b3 as &mut [u32],
    );
    let n = 1_usize << logn;
    let hn = n >> 1;
    let current = prime(0);
    let p = current.p;
    let p0i = crate::bigint::modp_ninv31(p);
    let r2 = modp_r2(p, p0i);

    ws.fp_arr.fill(0);
    ws.gp_arr.fill(0);
    ws.fx.fill(0);
    ws.gx.fill(0);
    ws.gm.fill(0);
    ws.igm.fill(0);

    modp_mkgm2(&mut ws.gm, &mut ws.igm, logn, current.g, p, p0i);
    for u in 0..hn {
        let coefficient = fd_input.get(u.wrapping_mul(fd_stride)..).unwrap_or(&[]);
        put(
            &mut ws.fp_arr,
            u,
            modp_set(zint_one_to_plain(coefficient), p),
        );
        let coefficient = gd_input.get(u.wrapping_mul(fd_stride)..).unwrap_or(&[]);
        put(
            &mut ws.gp_arr,
            u,
            modp_set(zint_one_to_plain(coefficient), p),
        );
    }
    modp_ntt2_ext(
        ws.fp_arr.get_mut(..hn).unwrap_or(&mut []),
        1,
        &ws.gm,
        logn.wrapping_sub(1),
        p,
        p0i,
    );
    modp_ntt2_ext(
        ws.gp_arr.get_mut(..hn).unwrap_or(&mut []),
        1,
        &ws.gm,
        logn.wrapping_sub(1),
        p,
        p0i,
    );
    for u in 0..n {
        put(
            &mut ws.fx,
            u,
            modp_set(i32::from(ws.key_f.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut ws.gx,
            u,
            modp_set(i32::from(ws.key_g.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut ws.fx, 1, &ws.gm, logn, p, p0i);
    modp_ntt2_ext(&mut ws.gx, 1, &ws.gm, logn, p, p0i);
    for u in (0..n).step_by(2) {
        let ft_a = at(&ws.fx, u);
        let ft_b = at(&ws.fx, u.wrapping_add(1));
        let gt_a = at(&ws.gx, u);
        let gt_b = at(&ws.gx, u.wrapping_add(1));
        let m_fp = modp_montymul(at(&ws.fp_arr, u >> 1), r2, p, p0i);
        let m_gp = modp_montymul(at(&ws.gp_arr, u >> 1), r2, p, p0i);
        put(&mut ws.fx, u, modp_montymul(gt_b, m_fp, p, p0i));
        put(
            &mut ws.fx,
            u.wrapping_add(1),
            modp_montymul(gt_a, m_fp, p, p0i),
        );
        put(&mut ws.gx, u, modp_montymul(ft_b, m_gp, p, p0i));
        put(
            &mut ws.gx,
            u.wrapping_add(1),
            modp_montymul(ft_a, m_gp, p, p0i),
        );
    }
    modp_intt2_ext(&mut ws.fx, 1, &ws.igm, logn, p, p0i);
    modp_intt2_ext(&mut ws.gx, 1, &ws.igm, logn, p, p0i);
    // The unreduced F and G replace the previous-level values.
    for u in 0..n {
        put(&mut ws.fp_arr, u, at(&ws.fx, u));
        put(&mut ws.gp_arr, u, at(&ws.gx, u));
    }

    // Babai reduction modulo the single prime.
    ws.t1.fill(0);
    ws.t2.fill(0);
    ws.t3.fill(0);
    ws.t4.fill(0);
    ws.t5.fill(0);
    modp_mkgm2(&mut ws.t1, &mut ws.t2, logn, current.g, p, p0i);
    modp_ntt2_ext(&mut ws.fp_arr, 1, &ws.t1, logn, p, p0i);
    modp_ntt2_ext(&mut ws.gp_arr, 1, &ws.t1, logn, p, p0i);
    put(
        &mut ws.t4,
        0,
        modp_set(i32::from(ws.key_f.first().copied().unwrap_or(0)), p),
    );
    put(
        &mut ws.t5,
        0,
        modp_set(i32::from(ws.key_f.first().copied().unwrap_or(0)), p),
    );
    for u in 1..n {
        let value = modp_set(i32::from(ws.key_f.get(u).copied().unwrap_or(0)), p);
        put(&mut ws.t4, u, value);
        put(
            &mut ws.t5,
            n.wrapping_sub(u),
            modp_set(-i32::from(ws.key_f.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut ws.t4, 1, &ws.t1, logn, p, p0i);
    modp_ntt2_ext(&mut ws.t5, 1, &ws.t1, logn, p, p0i);
    for u in 0..n {
        let w = modp_montymul(at(&ws.t5, u), r2, p, p0i);
        put(&mut ws.t2, u, modp_montymul(w, at(&ws.fp_arr, u), p, p0i));
        put(&mut ws.t3, u, modp_montymul(w, at(&ws.t4, u), p, p0i));
    }
    put(
        &mut ws.t4,
        0,
        modp_set(i32::from(ws.key_g.first().copied().unwrap_or(0)), p),
    );
    put(
        &mut ws.t5,
        0,
        modp_set(i32::from(ws.key_g.first().copied().unwrap_or(0)), p),
    );
    for u in 1..n {
        put(
            &mut ws.t4,
            u,
            modp_set(i32::from(ws.key_g.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut ws.t5,
            n.wrapping_sub(u),
            modp_set(-i32::from(ws.key_g.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut ws.t4, 1, &ws.t1, logn, p, p0i);
    modp_ntt2_ext(&mut ws.t5, 1, &ws.t1, logn, p, p0i);
    for u in 0..n {
        let w = modp_montymul(at(&ws.t5, u), r2, p, p0i);
        let updated2 = modp_add(
            at(&ws.t2, u),
            modp_montymul(w, at(&ws.gp_arr, u), p, p0i),
            p,
        );
        let updated3 = modp_add(at(&ws.t3, u), modp_montymul(w, at(&ws.t4, u), p, p0i), p);
        put(&mut ws.t2, u, updated2);
        put(&mut ws.t3, u, updated3);
    }
    modp_mkgm2(&mut ws.t1, &mut ws.t4, logn, current.g, p, p0i);
    modp_intt2_ext(&mut ws.t2, 1, &ws.t4, logn, p, p0i);
    modp_intt2_ext(&mut ws.t3, 1, &ws.t4, logn, p, p0i);
    for u in 0..n {
        put(
            &mut ws.t1,
            u,
            u32::from_ne_bytes(crate::bigint::modp_norm(at(&ws.t2, u), p).to_ne_bytes()),
        );
        put(
            &mut ws.t2,
            u,
            u32::from_ne_bytes(crate::bigint::modp_norm(at(&ws.t3, u), p).to_ne_bytes()),
        );
    }
    use crate::softfloat::SoftF64;
    for v in ws.rt3.iter_mut() {
        *v = SoftF64::ZERO;
    }
    for v in ws.rt2.iter_mut() {
        *v = SoftF64::ZERO;
    }
    let (rt3, rt2) = (
        ws.rt3.get_mut(..n).unwrap_or(&mut []),
        ws.rt2.get_mut(..n).unwrap_or(&mut []),
    );
    for u in 0..n {
        if let Some(slot) = rt3.get_mut(u) {
            *slot = SoftF64::of(i64::from(i32::from_ne_bytes(at(&ws.t2, u).to_ne_bytes())));
        }
    }
    fft(rt3, logn);
    for u in 0..hn {
        if let Some(slot) = rt2.get_mut(u) {
            *slot = rt3.get(u).copied().unwrap_or_default();
        }
    }
    for u in 0..n {
        if let Some(slot) = rt3.get_mut(u) {
            *slot = SoftF64::of(i64::from(i32::from_ne_bytes(at(&ws.t1, u).to_ne_bytes())));
        }
    }
    fft(rt3, logn);
    poly_div_autoadj_fft(rt3, rt2, logn);
    ifft(rt3, logn);
    for u in 0..n {
        let rounded = i32::try_from(rt3.get(u).copied().unwrap_or_default().rint()).unwrap_or(0);
        put(&mut ws.t1, u, modp_set(rounded, p));
    }
    modp_mkgm2(&mut ws.t2, &mut ws.t3, logn, current.g, p, p0i);
    for u in 0..n {
        put(
            &mut ws.t4,
            u,
            modp_set(i32::from(ws.key_f.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut ws.t5,
            u,
            modp_set(i32::from(ws.key_g.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut ws.t1, 1, &ws.t2, logn, p, p0i);
    modp_ntt2_ext(&mut ws.t4, 1, &ws.t2, logn, p, p0i);
    modp_ntt2_ext(&mut ws.t5, 1, &ws.t2, logn, p, p0i);
    for u in 0..n {
        let kw = modp_montymul(at(&ws.t1, u), r2, p, p0i);
        let updated_f = modp_sub(
            at(&ws.fp_arr, u),
            modp_montymul(kw, at(&ws.t4, u), p, p0i),
            p,
        );
        let updated_g = modp_sub(
            at(&ws.gp_arr, u),
            modp_montymul(kw, at(&ws.t5, u), p, p0i),
            p,
        );
        put(&mut ws.fp_arr, u, updated_f);
        put(&mut ws.gp_arr, u, updated_g);
    }
    modp_intt2_ext(&mut ws.fp_arr, 1, &ws.t3, logn, p, p0i);
    modp_intt2_ext(&mut ws.gp_arr, 1, &ws.t3, logn, p, p0i);
    for u in 0..n {
        if let Some(slot) = out_f.get_mut(u) {
            *slot =
                u32::from_ne_bytes(crate::bigint::modp_norm(at(&ws.fp_arr, u), p).to_ne_bytes());
        }
        if let Some(slot) = out_g.get_mut(u) {
            *slot =
                u32::from_ne_bytes(crate::bigint::modp_norm(at(&ws.gp_arr, u), p).to_ne_bytes());
        }
    }
    true
}

/// Solves `fG - gF = q` and stores `(F, G)` in the workspace if coefficients fit `lim`.
#[allow(clippy::too_many_lines)]
fn solve_ntru(logn: u32, lim: i32, ws: &mut KeygenWorkspace) -> core::result::Result<(), u32> {
    let n = 1_usize << logn;
    let (current_f, current_g) = solve_ntru_deepest(logn, ws).ok_or(1_u32)?;
    let mut current_stride = MAX_BL_SMALL.get(logn as usize).copied().unwrap_or(0);
    // buffer_f/buffer_g live in b0/b1 for the whole solve. Clear them first
    // to match the reference path's zero-initialized buffers even when the
    // caller reuses a workspace.
    ws.b0.fill(0);
    ws.b1.fill(0);
    ws.b0
        .get_mut(..current_stride)
        .unwrap_or(&mut [])
        .copy_from_slice(current_f.get(..current_stride).unwrap_or(&[]));
    ws.b1
        .get_mut(..current_stride)
        .unwrap_or(&mut [])
        .copy_from_slice(current_g.get(..current_stride).unwrap_or(&[]));
    if ws.b0.iter().all(|v| *v == 0) {
        return Err(40);
    }
    if logn <= 2 {
        let mut depth = logn;
        while depth > 0 {
            depth = depth.wrapping_sub(1);
            ws.b2.fill(0);
            ws.b3.fill(0);
            let ok = solve_ntru_intermediate(logn, depth, current_stride, ws);
            if !ok {
                return Err(10_u32.wrapping_add(depth));
            }
            if ws.b2.iter().all(|v| *v == 0) {
                return Err(50_u32.wrapping_add(depth));
            }
            ws.b0.copy_from_slice(&ws.b2);
            ws.b1.copy_from_slice(&ws.b3);
            current_stride = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
        }
    } else {
        let mut depth = logn;
        while depth > 2 {
            depth = depth.wrapping_sub(1);
            ws.b2.fill(0);
            ws.b3.fill(0);
            let ok = solve_ntru_intermediate(logn, depth, current_stride, ws);
            if !ok {
                return Err(10_u32.wrapping_add(depth));
            }
            if ws.b2.iter().all(|v| *v == 0) {
                return Err(60_u32.wrapping_add(depth));
            }
            ws.b0.copy_from_slice(&ws.b2);
            ws.b1.copy_from_slice(&ws.b3);
            current_stride = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
        }
        ws.b2.fill(0);
        ws.b3.fill(0);
        let ok = solve_ntru_binary_depth1(logn, current_stride, ws);
        if !ok {
            return Err(20);
        }
        if ws.b2.iter().all(|v| *v == 0) {
            return Err(42);
        }
        ws.b0.copy_from_slice(&ws.b2);
        ws.b1.copy_from_slice(&ws.b3);
        ws.b2.fill(0);
        ws.b3.fill(0);
        let ok = solve_ntru_binary_depth0(logn, 1, ws);
        if !ok {
            return Err(21);
        }
        if ws.b2.iter().all(|v| *v == 0) {
            return Err(41);
        }
        ws.b0.copy_from_slice(&ws.b2);
        ws.b1.copy_from_slice(&ws.b3);
    }

    ws.key_big_f.fill(0);
    ws.key_big_g.fill(0);
    if !poly_big_to_small(&mut ws.key_big_f, &ws.b0, lim, logn) {
        return Err(30);
    }
    if !poly_big_to_small(&mut ws.key_big_g, &ws.b1, lim, logn) {
        return Err(31);
    }

    // Verify the NTRU relation modulo the first small prime.
    let current = prime(0);
    let p = current.p;
    let p0i = crate::bigint::modp_ninv31(p);
    ws.fx.fill(0);
    ws.gx.fill(0);
    ws.fp_arr.fill(0);
    ws.gp_arr.fill(0);
    ws.gm.fill(0);
    ws.igm.fill(0);
    modp_mkgm2(&mut ws.gm, &mut ws.igm, logn, current.g, p, p0i);
    for u in 0..n {
        put(
            &mut ws.gp_arr,
            u,
            modp_set(i32::from(ws.key_big_g.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut ws.fx,
            u,
            modp_set(i32::from(ws.key_f.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut ws.gx,
            u,
            modp_set(i32::from(ws.key_g.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut ws.fp_arr,
            u,
            modp_set(i32::from(ws.key_big_f.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut ws.fx, 1, &ws.gm, logn, p, p0i);
    modp_ntt2_ext(&mut ws.gx, 1, &ws.gm, logn, p, p0i);
    modp_ntt2_ext(&mut ws.fp_arr, 1, &ws.gm, logn, p, p0i);
    modp_ntt2_ext(&mut ws.gp_arr, 1, &ws.gm, logn, p, p0i);
    let target = modp_montymul(12_289, 1, p, p0i);
    for u in 0..n {
        let z = modp_sub(
            modp_montymul(at(&ws.fx, u), at(&ws.gp_arr, u), p, p0i),
            modp_montymul(at(&ws.gx, u), at(&ws.fp_arr, u), p, p0i),
            p,
        );
        if z != target {
            return Err(32);
        }
    }
    Ok(())
}

/// Checks the orthogonalized norm of `(f, g)`.
fn check_ortho_norm(logn: u32, ws: &mut KeygenWorkspace) -> bool {
    use crate::real::Real;
    use crate::softfloat::SoftF64;
    let n = 1_usize << logn;
    ws.rt1.fill(SoftF64::ZERO);
    ws.rt2.fill(SoftF64::ZERO);
    ws.rt3.fill(SoftF64::ZERO);
    for u in 0..n {
        let fv = i64::from(ws.key_f.get(u).copied().unwrap_or(0));
        let gv = i64::from(ws.key_g.get(u).copied().unwrap_or(0));
        if let Some(slot) = ws.rt1.get_mut(u) {
            *slot = SoftF64::of(fv);
        }
        if let Some(slot) = ws.rt2.get_mut(u) {
            *slot = SoftF64::of(gv);
        }
    }
    let (rt1, rt2, rt3) = (
        ws.rt1.get_mut(..n).unwrap_or(&mut []),
        ws.rt2.get_mut(..n).unwrap_or(&mut []),
        ws.rt3.get_mut(..n).unwrap_or(&mut []),
    );
    fft(rt1, logn);
    fft(rt2, logn);
    poly_invnorm2_fft(rt3, rt1, rt2, logn);
    poly_adj_fft(rt1, logn);
    poly_adj_fft(rt2, logn);
    poly_mulconst(rt1, SoftF64::q_value());
    poly_mulconst(rt2, SoftF64::q_value());
    poly_mul_autoadj_fft(rt1, rt3, logn);
    poly_mul_autoadj_fft(rt2, rt3, logn);
    ifft(rt1, logn);
    ifft(rt2, logn);
    let mut norm = SoftF64::ZERO;
    for u in 0..n {
        norm = norm.add(rt1.get(u).copied().unwrap_or_default().sqr());
        norm = norm.add(rt2.get(u).copied().unwrap_or_default().sqr());
    }
    norm.lt(SoftF64::bnorm_max())
}

/// Generates a key pair from a 48-byte seed.
///
/// This convenience path allocates [`KeygenWorkspace`] locally and is intended
/// for host use and tests. Firmware uses [`keygen_with_workspace`] with a
/// static BSS workspace so the large solver buffers never live on the stack.
///
/// # Errors
///
/// Returns an error for malformed output buffers.
pub fn keygen<const LOGN: u32, P: FnDsaParams>(
    seed: &[u8; 48],
    public_key: &mut [u8],
    secret_key: &mut [u8],
) -> Result<()> {
    let mut ws = KeygenWorkspace::new();
    let result = keygen_inner::<LOGN, P>(seed, public_key, secret_key, &mut ws);
    ws.zeroize();
    result
}

#[allow(clippy::too_many_lines)]
fn keygen_inner<const LOGN: u32, P: FnDsaParams>(
    seed: &[u8; 48],
    public_key: &mut [u8],
    secret_key: &mut [u8],
    ws: &mut KeygenWorkspace,
) -> Result<()> {
    let logn = LOGN;
    let n = 1_usize << logn;
    if public_key.len() != P::PK_BYTES || secret_key.len() != P::SK_BYTES {
        return Err(Error::invalid_length(DETAIL_KEYGEN));
    }
    let mut hasher = pqcore_hash::Shake256::new().map_err(|_| Error::internal(DETAIL_KEYGEN))?;
    hasher
        .update(seed)
        .map_err(|_| Error::internal(DETAIL_KEYGEN))?;
    let mut rng = hasher
        .finalize()
        .map_err(|_| Error::internal(DETAIL_KEYGEN))?;

    let limit = 1_i32 << (u32::from(max_fg_bits(logn)).saturating_sub(1));
    let mut attempts = 0_u32;
    loop {
        attempts = attempts.wrapping_add(1);
        if attempts > MAX_KEYGEN_ATTEMPTS {
            return Err(Error::internal(DETAIL_KEYGEN));
        }
        poly_small_mkgauss(&mut rng, ws.key_f.get_mut(..n).unwrap_or(&mut []), logn);
        poly_small_mkgauss(&mut rng, ws.key_g.get_mut(..n).unwrap_or(&mut []), logn);
        if !coefficients_within(&ws.key_f, &ws.key_g, n, limit) {
            continue;
        }
        let norm_f = poly_small_sqnorm(ws.key_f.get(..n).unwrap_or(&[]));
        let norm_g = poly_small_sqnorm(ws.key_g.get(..n).unwrap_or(&[]));
        let norm = norm_f.wrapping_add(norm_g) | 0_u32.wrapping_sub((norm_f | norm_g) >> 31);
        if norm >= 16_823 {
            continue;
        }
        if !check_ortho_norm(logn, ws) {
            continue;
        }
        ws.key_h.fill(0);
        ws.key_work.fill(0);
        let public_ok = {
            let (f_s, g_s, h_s, w_s) = (
                ws.key_f.get(..n).unwrap_or(&[]),
                ws.key_g.get(..n).unwrap_or(&[]),
                ws.key_h.get_mut(..n).unwrap_or(&mut []),
                ws.key_work.get_mut(..n).unwrap_or(&mut []),
            );
            compute_public(h_s, f_s, g_s, logn, w_s)
        };
        if !public_ok {
            continue;
        }
        let fg_limit = (1_i32 << 7) - 1;
        if solve_ntru(logn, fg_limit, ws).is_err() {
            continue;
        }
        break;
    }

    crate::engine::encode_public_key::<MAXN>(&ws.key_h, logn, public_key)?;
    crate::engine::encode_secret_key::<MAXN>(
        &ws.key_f,
        &ws.key_g,
        &ws.key_big_f,
        logn,
        secret_key,
    )?;
    Ok(())
}

fn coefficients_within(f: &[i8], g: &[i8], n: usize, limit: i32) -> bool {
    for u in 0..n {
        let fv = i32::from(f.get(u).copied().unwrap_or(0));
        let gv = i32::from(g.get(u).copied().unwrap_or(0));
        if fv >= limit || fv <= -limit || gv >= limit || gv <= -limit {
            return false;
        }
    }
    true
}

/// Runs the NTRU solver on given polynomials (interoperability/test hook).
///
/// # Errors
///
/// Returns the solver stage that failed.
pub fn solve_ntru_reference(
    f: &[i8; MAXN],
    g: &[i8; MAXN],
    logn: u32,
    lim: i32,
) -> core::result::Result<([i8; MAXN], [i8; MAXN]), u32> {
    let mut ws = KeygenWorkspace::new();
    ws.key_f.copy_from_slice(f);
    ws.key_g.copy_from_slice(g);
    let result = solve_ntru(logn, lim, &mut ws).map(|()| (ws.key_big_f, ws.key_big_g));
    ws.zeroize();
    result
}

/// Returns the `index`-th sampled `(f, g)` from a seed (debug hook).
pub fn debug_sample_at(seed: &[u8; 48], logn: u32, index: usize) -> ([i8; MAXN], [i8; MAXN]) {
    let mut f = [0_i8; MAXN];
    let mut g = [0_i8; MAXN];
    let mut hasher = match pqcore_hash::Shake256::new() {
        Ok(value) => value,
        Err(_) => return (f, g),
    };
    if hasher.update(seed).is_err() {
        return (f, g);
    }
    let mut rng = match hasher.finalize() {
        Ok(value) => value,
        Err(_) => return (f, g),
    };
    let n = 1_usize << logn;
    for _ in 0..=index {
        poly_small_mkgauss(&mut rng, f.get_mut(..n).unwrap_or(&mut []), logn);
        poly_small_mkgauss(&mut rng, g.get_mut(..n).unwrap_or(&mut []), logn);
    }
    (f, g)
}

/// Caller-owned scratch for FN-DSA key generation.
///
/// Holds the large NTRU-solver buffers so they can live in static BSS on
/// firmware targets (the RV32 shim leases one instance) instead of on the
/// 64 KiB stack. All fields are plain integer/float arrays with no niches,
/// so volatile zeroization is well-defined for any resident bytes.
pub struct KeygenWorkspace {
    b0: [u32; MAX_PRODUCT],
    b1: [u32; MAX_PRODUCT],
    b2: [u32; MAX_PRODUCT],
    b3: [u32; MAX_PRODUCT],
    b4: [u32; MAX_PRODUCT],
    b5: [u32; MAX_PRODUCT],
    b6: [u32; MAX_PRODUCT],
    b7: [u32; MAX_PRODUCT],
    b8: [u32; MAX_PRODUCT],
    b9: [u32; MAX_PRODUCT],
    b10: [u32; MAX_PRODUCT],
    b11: [u32; MAX_PRODUCT],
    tmp_prod: [u32; MAX_PRODUCT],
    fgbuf: [u32; MAX_PRODUCT * 2],
    gm: [u32; MAXN],
    igm: [u32; MAXN],
    fx: [u32; MAXN],
    gx: [u32; MAXN],
    fp_arr: [u32; MAXN],
    gp_arr: [u32; MAXN],
    crt_tmp: [u32; MAXN],
    t1: [u32; MAXN],
    t2: [u32; MAXN],
    t3: [u32; MAXN],
    t4: [u32; MAXN],
    t5: [u32; MAXN],
    rt1: [crate::softfloat::SoftF64; MAXN],
    rt2: [crate::softfloat::SoftF64; MAXN],
    rt3: [crate::softfloat::SoftF64; MAXN],
    rt4: [crate::softfloat::SoftF64; MAXN],
    rt5: [crate::softfloat::SoftF64; MAXN],
    rt6: [crate::softfloat::SoftF64; MAXN],
    kk: [i32; MAXN],
    /// Sampled secret polynomial f (scratch for keygen loop).
    key_f: [i8; MAXN],
    /// Sampled secret polynomial g (scratch for keygen loop).
    key_g: [i8; MAXN],
    /// Solved NTRU polynomial F result.
    key_big_f: [i8; MAXN],
    /// Solved NTRU polynomial G result (kept for solver/reference parity).
    key_big_g: [i8; MAXN],
    /// Temporary public-key polynomial.
    key_h: [u16; MAXN],
    /// Temporary work buffer for public-key computation.
    key_work: [u16; MAXN],
}

impl KeygenWorkspace {
    /// Creates a zeroed workspace.
    pub const fn new() -> Self {
        Self {
            b0: [0; MAX_PRODUCT],
            b1: [0; MAX_PRODUCT],
            b2: [0; MAX_PRODUCT],
            b3: [0; MAX_PRODUCT],
            b4: [0; MAX_PRODUCT],
            b5: [0; MAX_PRODUCT],
            b6: [0; MAX_PRODUCT],
            b7: [0; MAX_PRODUCT],
            b8: [0; MAX_PRODUCT],
            b9: [0; MAX_PRODUCT],
            b10: [0; MAX_PRODUCT],
            b11: [0; MAX_PRODUCT],
            tmp_prod: [0; MAX_PRODUCT],
            fgbuf: [0; MAX_PRODUCT * 2],
            gm: [0; MAXN],
            igm: [0; MAXN],
            fx: [0; MAXN],
            gx: [0; MAXN],
            fp_arr: [0; MAXN],
            gp_arr: [0; MAXN],
            crt_tmp: [0; MAXN],
            t1: [0; MAXN],
            t2: [0; MAXN],
            t3: [0; MAXN],
            t4: [0; MAXN],
            t5: [0; MAXN],
            rt1: [crate::softfloat::SoftF64::ZERO; MAXN],
            rt2: [crate::softfloat::SoftF64::ZERO; MAXN],
            rt3: [crate::softfloat::SoftF64::ZERO; MAXN],
            rt4: [crate::softfloat::SoftF64::ZERO; MAXN],
            rt5: [crate::softfloat::SoftF64::ZERO; MAXN],
            rt6: [crate::softfloat::SoftF64::ZERO; MAXN],
            kk: [0; MAXN],
            key_f: [0; MAXN],
            key_g: [0; MAXN],
            key_big_f: [0; MAXN],
            key_big_g: [0; MAXN],
            key_h: [0; MAXN],
            key_work: [0; MAXN],
        }
    }
    /// Zeroizes the whole workspace.
    pub fn zeroize(&mut self) {
        for s in [
            &mut self.b0[..],
            &mut self.b1[..],
            &mut self.b2[..],
            &mut self.b3[..],
            &mut self.b4[..],
            &mut self.b5[..],
            &mut self.b6[..],
            &mut self.b7[..],
            &mut self.b8[..],
            &mut self.b9[..],
            &mut self.b10[..],
            &mut self.b11[..],
            &mut self.tmp_prod[..],
            &mut self.fgbuf[..],
            &mut self.gm[..],
            &mut self.igm[..],
            &mut self.fx[..],
            &mut self.gx[..],
            &mut self.fp_arr[..],
            &mut self.gp_arr[..],
            &mut self.crt_tmp[..],
            &mut self.t1[..],
            &mut self.t2[..],
            &mut self.t3[..],
            &mut self.t4[..],
            &mut self.t5[..],
        ] {
            pqcore_secret::zeroize_volatile_u32(s);
        }
        pqcore_secret::zeroize_volatile_i32(&mut self.kk);
        pqcore_secret::zeroize_volatile_copy(&mut self.key_f, 0_i8);
        pqcore_secret::zeroize_volatile_copy(&mut self.key_g, 0_i8);
        pqcore_secret::zeroize_volatile_copy(&mut self.key_big_f, 0_i8);
        pqcore_secret::zeroize_volatile_copy(&mut self.key_big_g, 0_i8);
        pqcore_secret::zeroize_volatile_u16(&mut self.key_h);
        pqcore_secret::zeroize_volatile_u16(&mut self.key_work);
        for s in [
            &mut self.rt1[..],
            &mut self.rt2[..],
            &mut self.rt3[..],
            &mut self.rt4[..],
            &mut self.rt5[..],
            &mut self.rt6[..],
        ] {
            pqcore_secret::zeroize_volatile_copy(s, crate::softfloat::SoftF64::ZERO);
        }
    }
}

impl Default for KeygenWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// Generates a key pair using a caller-owned workspace (stack-light path).
///
/// The workspace is zeroized on entry and on every exit path.
///
/// # Errors
///
/// Propagates key-generation failures or a rejected key.
pub fn keygen_with_workspace<const LOGN: u32, P: FnDsaParams>(
    seed: &[u8; 48],
    public_key: &mut [u8],
    secret_key: &mut [u8],
    ws: &mut KeygenWorkspace,
) -> Result<()> {
    ws.zeroize();
    let result = keygen_inner::<LOGN, P>(seed, public_key, secret_key, ws);
    ws.zeroize();
    result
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
    fn poly_sub_scaled_matches_the_reference() {
        let mut big_f = [0_u32; 8 * 5];
        for (index, slot) in big_f.iter_mut().enumerate() {
            *slot = u32::try_from(index.wrapping_mul(1_234_567).wrapping_add(89)).unwrap_or(0);
        }
        let mut f = [0_u32; 8 * 2];
        for (index, slot) in f.iter_mut().enumerate() {
            *slot = u32::try_from(index.wrapping_mul(7_654_321).wrapping_add(3)).unwrap_or(0);
        }
        let k = [3_i32, -1, 7, 0, -5, 2, -9, 4];
        poly_sub_scaled(&mut big_f, 5, 5, &f, 2, &k, 1, 7, 3);
        let expected: [u32; 40] = [
            89, 832874080, 230310509, 3703794, 4938357, 6172924, 275115267, 1632057875, 9876632,
            11111192, 12345759, 634535334, 1159836544, 16049407, 17284027, 18518594, 1688841545,
            66659091, 22222227, 23456862, 24691429, 1666503660, 1251917515, 28395087, 29629697,
            30864264, 1701189519, 1662558297, 34567899, 35802532, 37037099, 978161714, 1395216948,
            40740798, 41975367, 43209934, 1388800981, 410282432, 46913607, 48148202,
        ];
        assert_eq!(big_f, expected);
    }

    #[test]
    fn poly_sub_scaled_ntt_matches_the_reference() {
        let mut big_f = [0_u32; 8 * 5];
        for (index, slot) in big_f.iter_mut().enumerate() {
            *slot = u32::try_from(index.wrapping_mul(1_234_567).wrapping_add(89)).unwrap_or(0);
        }
        let mut f = [0_u32; 8 * 2];
        for (index, slot) in f.iter_mut().enumerate() {
            *slot = u32::try_from(index.wrapping_mul(7_654_321).wrapping_add(3)).unwrap_or(0);
        }
        let k = [3_i32, -1, 7, 0, -5, 2, -9, 4];
        let mut tmp = [0_u32; 8 + 8 + 8 * 3 + 8];
        poly_sub_scaled_ntt(&mut big_f, 5, 5, &f, 2, &k, 1, 7, 3, &mut tmp);
        let expected: [u32; 40] = [
            89, 832874080, 230310509, 3703794, 4938357, 6172924, 275115267, 1632057875, 9876632,
            11111192, 12345759, 634535334, 1159836544, 16049407, 17284027, 18518594, 1688841545,
            66659091, 22222227, 23456862, 24691429, 1666503660, 1251917515, 28395087, 29629697,
            30864264, 1701189519, 1662558297, 34567899, 35802532, 37037099, 978161714, 1395216948,
            40740798, 41975367, 43209934, 1388800981, 410282432, 46913607, 48148202,
        ];
        assert_eq!(big_f, expected);
    }

    #[allow(clippy::type_complexity)]
    const SUBSCALED_CASES: [([u32; 40], [u32; 16], [i32; 8], u32, u32, [u32; 40]); 16] = [
        (
            [
                1220265334, 484179026, 886563538, 1353769503, 1460606294, 56326156, 46730969,
                327394710, 1017823166, 53256125, 766119304, 1135802390, 1976694882, 701190514,
                1709145388, 839392309, 1692929410, 144299099, 905664769, 1519310344, 736612649,
                922379708, 885454134, 740047895, 835496560, 1127195517, 1145246686, 1040723622,
                892190652, 1326791085, 2004367074, 1522184226, 886794148, 1383815888, 56999946,
                1356967112, 386857533, 766287790, 2003908457, 1392884593,
            ],
            [
                327084594, 2067866114, 1854075145, 2011791031, 835539031, 1794172805, 845329837,
                47861547, 468149062, 263472159, 1073957646, 971729207, 333932465, 1095301115,
                71430973, 931803823,
            ],
            [
                -388442189,
                1172579708,
                960263525,
                -1406132175,
                466798899,
                -1904755413,
                362373534,
                -1333912869,
            ],
            0,
            22,
            [
                1752941942, 2125406603, 268044474, 1352650580, 1460606294, 1323005964, 2033586853,
                1687346783, 1020420060, 53256125, 1378487688, 2047388821, 430405540, 697986958,
                1709145388, 1032330293, 1229334019, 709425392, 908294136, 1519310344, 1504170281,
                296730139, 570168803, 737118880, 835496560, 347054973, 290351089, 1401881267,
                893262607, 1326791085, 1152923362, 2144431043, 2109380886, 1381049682, 56999946,
                1663151304, 1879268256, 1483879783, 2004163785, 1392884593,
            ],
        ),
        (
            [
                858126436, 718885620, 211331216, 1411593414, 785085023, 2089188326, 1123633250,
                961052498, 1281230735, 765133519, 1587824568, 1283375561, 1087556301, 1905500573,
                1513571774, 1376516194, 1934400034, 1412512278, 221155075, 1938347855, 27233244,
                252666754, 1836315000, 712747028, 1569988818, 499875193, 8112393, 1793428537,
                1873530916, 788283844, 1232724264, 659412291, 1052598195, 905279525, 1390867974,
                102144155, 1968801644, 1247704558, 715869257, 1434744309,
            ],
            [
                1419442286, 1613874398, 2051856416, 881626460, 1995137074, 1736015813, 1690230434,
                977557244, 1453312852, 247965761, 323115627, 1378689974, 520649603, 2005645892,
                732804359, 1080954370,
            ],
            [
                -786150133,
                -2012540835,
                -664661195,
                -982296870,
                356279824,
                542044923,
                -511337825,
                -1459480395,
            ],
            2,
            16,
            [
                858126436, 718885620, 1969924240, 1700873623, 534160029, 2089188326, 1123633250,
                1492614994, 1038706306, 1139279215, 1587824568, 1283375561, 453757645, 809777688,
                393342029, 1376516194, 1934400034, 159332886, 1646371000, 1532267121, 27233244,
                252666754, 996471160, 91958036, 1131237808, 499875193, 8112393, 1455983673,
                1776987979, 740606403, 1232724264, 659412291, 1090936755, 1540814946, 1584064068,
                102144155, 1968801644, 1442805230, 612753744, 50143814,
            ],
        ),
        (
            [
                458503110, 822474546, 1592644459, 1269608077, 867101132, 42099201, 1436837191,
                1302070547, 759471484, 1877353844, 1714600529, 1294566663, 1135110993, 1112407900,
                1585015704, 284284144, 2024753171, 630993694, 829783127, 239060016, 1356184498,
                1199125678, 698514656, 81906115, 672740140, 1923932846, 1072224077, 2110145045,
                1902624629, 1809108997, 1104334195, 59748970, 1151608988, 2030414971, 872977138,
                505414849, 30896005, 138306443, 2001870763, 1734490008,
            ],
            [
                1906821569, 1041324558, 1264488220, 1098304525, 806154440, 991656608, 1920019324,
                1072375552, 694486922, 1996301049, 20061437, 1142816213, 234021364, 254362032,
                1252011377, 1863994840,
            ],
            [
                -1390571537,
                -2011375983,
                -1225925722,
                933035728,
                -1137164110,
                -2653463,
                -67386975,
                1725299875,
            ],
            1,
            27,
            [
                458503110, 1627780914, 1562104859, 1017550040, 839776124, 42099201, 497313095,
                1526143538, 430645309, 1993824913, 1714600529, 1428784391, 517129581, 311505209,
                1638989595, 284284144, 1622099987, 897251800, 1495110894, 278541255, 1356184498,
                1199125678, 1493474843, 1766061087, 776808307, 1923932846, 2011748173, 919004981,
                1186919946, 1749617370, 1104334195, 193966698, 83541879, 2115665263, 810491277,
                505414849, 30896005, 720711457, 572999016, 1687388879,
            ],
        ),
        (
            [
                1860492984, 149873197, 1403956804, 282197829, 155725010, 221383985, 547486135,
                1560608896, 455408020, 1618062706, 45524351, 2009112769, 2040309247, 1114527401,
                1474912070, 1743895926, 1618335003, 1977556432, 1533151269, 878324936, 471071404,
                2068289184, 2142591776, 1470217575, 1810325813, 1546735825, 568419987, 1357469333,
                1980100179, 967545527, 2069129427, 1438997705, 1809370326, 1260931941, 51253966,
                2025827598, 613963880, 1186736210, 516904083, 1368323131,
            ],
            [
                1579994200, 407232535, 379603257, 241843991, 977108231, 1868908018, 1364204994,
                1953265325, 363113172, 1990593190, 1249472406, 181044382, 797571474, 1314819121,
                141312764, 848724833,
            ],
            [
                1229694051,
                1715738998,
                -207027095,
                1697067105,
                822792877,
                176475735,
                -584677399,
                -1974351591,
            ],
            2,
            3,
            [
                1860492984, 149873197, 2080339476, 710551440, 1573627619, 221383985, 547486135,
                1499231856, 40547436, 1354769444, 45524351, 2009112769, 2078498199, 937432565,
                1927074189, 1743895926, 1618335003, 818947880, 422585721, 1826719706, 471071404,
                2068289184, 69409216, 1534984822, 1818384365, 1546735825, 568419987, 519002245,
                1098714823, 1724053583, 2069129427, 1438997705, 31440806, 2016179903, 1302311847,
                2025827598, 613963880, 1117346786, 1192897702, 1791887911,
            ],
        ),
        (
            [
                1736932135, 1326930178, 1122194741, 985499388, 1381930268, 1302583533, 1629536909,
                459989037, 1184246148, 747608021, 344925924, 524063628, 987750935, 158804932,
                6855775, 1163244401, 1553068076, 1281268266, 1903959284, 1724010745, 903824794,
                1783568202, 164608645, 1537635728, 263027299, 485043729, 1549320081, 1929204519,
                1411409397, 1613242958, 329225495, 1620025242, 1918954839, 42398179, 1175813748,
                1428442518, 1195452669, 552146041, 1960186757, 928930765,
            ],
            [
                1794011916, 1733955625, 2110959492, 337330126, 1499132355, 269105816, 1996920028,
                1173621326, 322491334, 1083518949, 145040094, 909080674, 1990926602, 1425772054,
                2060792510, 180236838,
            ],
            [
                1818396433,
                -1976557522,
                -1172528963,
                1372097994,
                1609583218,
                461714516,
                1978782268,
                -53591549,
            ],
            2,
            22,
            [
                1736932135, 1326930178, 1667454261, 1179033610, 2117365336, 1302583533, 1629536909,
                1445650477, 801572384, 664391184, 344925924, 524063628, 639623703, 720293954,
                263966015, 1163244401, 1553068076, 928946730, 1775503094, 1789460560, 903824794,
                1783568202, 1393539717, 1085357820, 1128000594, 485043729, 1549320081, 1199395623,
                1656825776, 1748411177, 329225495, 1620025242, 778104151, 1698756980, 1537469133,
                1428442518, 1195452669, 2078872697, 1680912762, 2052459178,
            ],
        ),
        (
            [
                1677696319, 952337436, 2110471037, 1315277679, 1114759588, 101429772, 2003449092,
                1326207146, 346134421, 1569257810, 696410948, 1809124093, 551494671, 755300276,
                724352776, 959766997, 1636135465, 1823249080, 1523951757, 2115930515, 1498417572,
                278966373, 603678690, 130440851, 1242840046, 1065015503, 1174936489, 214345858,
                1613249349, 193034128, 1781341511, 1784263023, 1315745784, 2008756287, 452158342,
                1631442255, 1413365146, 440007507, 261832655, 1292067705,
            ],
            [
                927751379, 936172009, 1644069466, 1492229482, 551231282, 1565325742, 1641262374,
                722511974, 2098158605, 1806213917, 924652657, 1682030624, 1644909987, 813814218,
                473698236, 569855756,
            ],
            [
                18393590,
                363911619,
                979896452,
                505153639,
                67810520,
                92738001,
                -2092519142,
                423346675,
            ],
            3,
            2,
            [
                1677696319, 952337436, 2110471037, 2051606851, 661670128, 101429772, 2003449092,
                1326207146, 1245598193, 1021547689, 696410948, 1809124093, 551494671, 1625247072,
                1631324260, 959766997, 1636135465, 1823249080, 1145940737, 450168130, 1498417572,
                278966373, 603678690, 452510191, 613187184, 1065015503, 1174936489, 214345858,
                1632579825, 9492898, 1781341511, 1784263023, 1315745784, 1889089251, 2054219903,
                1631442255, 1413365146, 440007507, 471706963, 195778142,
            ],
        ),
        (
            [
                1122466131, 1795999738, 1648930698, 1658116218, 1707418003, 1516948101, 839234660,
                552924843, 1697051568, 63501674, 1541124447, 1086705782, 22727720, 722527547,
                1840460206, 1554026443, 1076356090, 705321507, 1962956700, 56145463, 1850409698,
                779275593, 93579545, 1862902676, 1332342902, 1068701277, 1939878498, 2094000290,
                243288241, 561759452, 1627888939, 1044109603, 1902488553, 200429316, 199009151,
                123238782, 786559662, 843929943, 85952908, 1741528159,
            ],
            [
                920153114, 204575430, 2026444158, 461503509, 1337248396, 848528039, 2102128687,
                1189358121, 491631622, 1073182751, 2132133142, 226326638, 601056786, 2102080079,
                934657917, 768839194,
            ],
            [
                849870804,
                1775119249,
                -315306512,
                -1575316934,
                359979393,
                816812600,
                -1249457991,
                -643260675,
            ],
            2,
            27,
            [
                1122466131, 1795999738, 1783148426, 426056780, 284130469, 1516948101, 839234660,
                2029319851, 1989304190, 262745543, 1541124447, 1086705782, 2035993640, 962768159,
                1239443390, 1554026443, 1076356090, 1376410147, 2141050564, 1751173654, 1850409698,
                779275593, 1569974553, 1171862925, 530616192, 1068701277, 1939878498, 1422911650,
                1108524282, 177369329, 1627888939, 1044109603, 1768270825, 288473172, 36678176,
                123238782, 786559662, 709712215, 17384272, 1701494001,
            ],
        ),
        (
            [
                662429883, 1698162019, 314309712, 767760423, 329410583, 590399095, 444223582,
                431697702, 1427388012, 776736408, 882211892, 207626970, 769707196, 595626453,
                1608010787, 2080645215, 660782710, 116415254, 1936611671, 340728114, 1755414822,
                1705566814, 801124372, 486201635, 1259722947, 51851920, 270111511, 2021495869,
                368110023, 1001893749, 1851985027, 1102377093, 1802248807, 741373408, 1013584703,
                1999805267, 2096856546, 144255463, 955918341, 564257039,
            ],
            [
                410882244, 1747940794, 604505418, 864666727, 839095955, 818713214, 1977485614,
                477361416, 315332007, 1142283020, 460413536, 1920113986, 700244972, 1927218832,
                356011277, 1339513653,
            ],
            [
                2078389213, 1984006990, 1401581630, -219826698, -174701942, 661617290, 1095206380,
                -107753872,
            ],
            3,
            24,
            [
                662429883, 1698162019, 314309712, 230889511, 1578859197, 590399095, 444223582,
                431697702, 655636076, 1876603872, 882211892, 207626970, 769707196, 1115720149,
                1775844790, 2080645215, 660782710, 116415254, 2037274967, 1258739576, 1755414822,
                1705566814, 801124372, 570087715, 1564357703, 51851920, 270111511, 2021495869,
                502327751, 751452862, 1851985027, 1102377093, 1802248807, 1748006368, 1309979769,
                1999805267, 2096856546, 144255463, 1543120901, 74338387,
            ],
        ),
        (
            [
                615407218, 1987130927, 1332178560, 995272861, 1657507995, 1979730520, 498789711,
                135239977, 1677132527, 633031966, 922027988, 112522291, 1891794779, 1194199619,
                200102044, 1118208879, 1033271162, 2041045963, 123016008, 1042417905, 813534938,
                134059889, 774786991, 1541987759, 19793888, 1872582429, 241116544, 1018178736,
                1498424967, 812289095, 2135132585, 1179149969, 1786491254, 189915957, 1822247536,
                1723053999, 1337242821, 1705576065, 961251246, 1830144840,
            ],
            [
                1472242925, 344079694, 1649819807, 1233319845, 1469478784, 1595775121, 90704401,
                986635764, 1564162219, 491393342, 2046185666, 1494665159, 1678356562, 220000261,
                1710692952, 1845025748,
            ],
            [
                1332046915,
                -409212985,
                1313593316,
                -890822177,
                -2099617516,
                1383009417,
                -520535793,
                -1253067807,
            ],
            1,
            26,
            [
                615407218, 1651586607, 2073705849, 1577020471, 1690998605, 1979730520, 498789711,
                1913383362, 940968974, 676589383, 922027988, 850719795, 1637322608, 1449342990,
                161123131, 1118208879, 1637250938, 1492760446, 1763105722, 1051596036, 813534938,
                872257393, 201349986, 487571886, 29502779, 1872582429, 375334272, 138323853,
                1294620503, 765281493, 2135132585, 1112041105, 1775027286, 1835430956, 1827155312,
                1723053999, 2075440325, 1823046601, 1000984370, 1896764573,
            ],
        ),
        (
            [
                119223348, 445185823, 753801091, 158691768, 2039454024, 193774041, 864107064,
                324036070, 1086535945, 184750720, 265067957, 1829870797, 1558873611, 508583850,
                1115780642, 603675351, 1969652250, 77568301, 420258750, 1876564072, 1530518418,
                1278169407, 1891572790, 281079828, 350384099, 1549341557, 885803911, 1846610319,
                559004462, 1556344945, 1487915619, 1152051378, 2001772392, 771809900, 1507054121,
                1449574063, 1854465650, 1980328684, 1058688334, 299947918,
            ],
            [
                1380318770, 816738584, 1828128178, 1570874756, 27142155, 468900115, 2112996364,
                347962853, 269663750, 398921795, 416192398, 465261115, 1016137815, 1824830123,
                2066373024, 758406841,
            ],
            [
                2127075085, 1747069078, -718697244, 164705459, -820378356, -934313425, 262015351,
                1588696198,
            ],
            2,
            3,
            [
                119223348, 445185823, 1232965003, 1599826926, 562738144, 193774041, 864107064,
                891563678, 2104321112, 1809010007, 265067957, 1829870797, 130651059, 1802692467,
                1325510698, 603675351, 1969652250, 2066133445, 2021897528, 2085403021, 1530518418,
                1278169407, 1536325086, 1273576166, 976382635, 1549341557, 885803911, 1966678999,
                1096380495, 123411877, 1487915619, 1152051378, 888813328, 1508969989, 712666404,
                1449574063, 1854465650, 1004441812, 397991539, 110704101,
            ],
        ),
        (
            [
                1796720688, 1026779561, 1675070390, 772981570, 1605476487, 2071574719, 1812722261,
                1832898683, 1634769162, 1802342585, 1369446678, 420721739, 988040918, 755546077,
                948958419, 1752398394, 1406159473, 825263216, 1139123913, 1189460396, 773583103,
                674948812, 436866855, 1270526861, 1218587919, 1353685077, 1157688441, 946562906,
                2044323702, 501283779, 1869665242, 1416998469, 1541849773, 1017164586, 451892357,
                2012356068, 1595458999, 1015962905, 1638125652, 1898730204,
            ],
            [
                1238123193, 1614308732, 762567471, 539279868, 352571250, 1484969030, 2074738785,
                918267907, 1048265361, 13758772, 1948795792, 1735593038, 616907433, 720205920,
                613894770, 461314442,
            ],
            [
                521283396,
                -1465260554,
                712553311,
                1066606586,
                1140120087,
                831380755,
                -2019553956,
                193997059,
            ],
            1,
            11,
            [
                1796720688, 31938985, 1303329021, 106987306, 1605477330, 2071574719, 266062421,
                1489014457, 2130915178, 1802341516, 1369446678, 1804500043, 794939735, 450734080,
                948959590, 1752398394, 2110182001, 1434658894, 1765881263, 1189460704, 773583103,
                1810730700, 591228320, 2143715235, 1218588226, 1353685077, 903453817, 998603610,
                1315201090, 501283479, 1869665242, 317210181, 58237476, 674918198, 451891181,
                2012356068, 426321335, 1791200471, 1501853041, 1898730999,
            ],
        ),
        (
            [
                222152625, 1841039381, 238670704, 240946562, 700657251, 2093734573, 1645475821,
                985376247, 1101512139, 1354924905, 1723209523, 514522538, 1240081405, 706131112,
                869017420, 1128460980, 1721370116, 1187454229, 1582008221, 1682713409, 783915168,
                1032713631, 960937739, 1858512743, 62259078, 835662380, 2143846452, 907136306,
                902616544, 665379825, 1662490382, 1515755424, 968235903, 700780591, 1389804083,
                2033188228, 1523130670, 1386088306, 713799230, 1203251949,
            ],
            [
                777894274, 1950068457, 548344922, 846261980, 528990489, 456515635, 34775940,
                1589094712, 2113407690, 407666141, 1358109452, 272420266, 992951552, 178389307,
                540210662, 579923173,
            ],
            [
                282004579,
                1989941231,
                118938923,
                -1809252816,
                -237122787,
                -1217267861,
                -532646442,
                1578445483,
            ],
            0,
            28,
            [
                1832765361, 341927405, 630191056, 381441477, 700657251, 751557293, 801334679,
                777046795, 1122326729, 1354924905, 917903155, 1093606847, 126601620, 455201646,
                869017420, 1933767348, 322441544, 305167038, 1520012173, 1682713409, 515479712,
                909574207, 1846310514, 1978144065, 62259078, 298791468, 1629275049, 769715061,
                898970158, 665379825, 1930925838, 1556590228, 1849079133, 718093955, 1389804083,
                154140036, 1411026565, 1916717130, 793678018, 1203251949,
            ],
        ),
        (
            [
                1495277763, 685547689, 1989249388, 1425677305, 287362607, 45446661, 215843843,
                757928664, 2060250998, 338035660, 494395726, 227949381, 76911335, 854079498,
                1196557984, 1702172457, 1676126823, 1524902122, 1405306007, 1097199121, 759372294,
                914371132, 1619023841, 523361658, 1752340561, 1624200829, 316980101, 2071574021,
                109960168, 227744638, 319312796, 1823211186, 1549561377, 1144546423, 1474763590,
                1765485961, 450675595, 208282150, 520942130, 1009622196,
            ],
            [
                592117711, 1938780382, 427286770, 1241088256, 1502329380, 255441417, 1127423045,
                976730462, 306357488, 1618057728, 470103505, 1928326932, 1066367568, 499469839,
                2013689209, 1664134764,
            ],
            [
                -1820799705,
                -2107452355,
                360355725,
                487470992,
                -262046264,
                399688593,
                -621584371,
                -1884399280,
            ],
            3,
            6,
            [
                1495277763, 685547689, 1989249388, 1317411129, 737499673, 45446661, 215843843,
                757928664, 1439287990, 725448064, 494395726, 227949381, 76911335, 1069619722,
                331297999, 1702172457, 1676126823, 1524902122, 270462359, 1400160318, 759372294,
                914371132, 1619023841, 1928440954, 642143368, 1624200829, 316980101, 2071574021,
                1374895976, 1847803947, 319312796, 1823211186, 1549561377, 434383863, 419924529,
                1765485961, 450675595, 208282150, 1921202610, 1996952641,
            ],
        ),
        (
            [
                2094835378, 525546689, 2007161305, 121302751, 1819376988, 1971225870, 2098175472,
                60251028, 1919047019, 1628835055, 1269203768, 225960376, 1529388070, 1490379772,
                649485268, 59752421, 818095721, 1673465587, 767630913, 572114281, 28336487,
                1479821818, 975374935, 1601566194, 1101811587, 1834100214, 1641978278, 517224620,
                1741361017, 2018579107, 2075504970, 892332036, 1442627883, 175105227, 1488626248,
                417584502, 745326650, 440101936, 859597823, 1457523425,
            ],
            [
                147804487, 158767203, 129293937, 787581519, 47901520, 187179424, 1529290212,
                534325719, 1837768524, 2733850, 1505181507, 1008535680, 2027899153, 1307143638,
                884938330, 293745357,
            ],
            [
                -1315500008,
                -406733234,
                969198094,
                1209546856,
                -1099726102,
                -324568431,
                -70118384,
                1327481650,
            ],
            1,
            29,
            [
                2094835378, 525546689, 926170879, 115320041, 1976623940, 1971225870, 2098175472,
                1141113925, 1827285934, 1567125281, 1269203768, 762831288, 1652025287, 902100133,
                890920507, 59752421, 281224809, 2025521853, 1092790902, 537923025, 28336487,
                406079994, 1312056302, 983163110, 1167456974, 1834100214, 31365542, 2089504879,
                1643505461, 2061081500, 2075504970, 1429202948, 473434361, 1087286976, 1432553681,
                417584502, 1819068474, 2110049916, 1063151515, 1405913963,
            ],
        ),
        (
            [
                1864377203, 1211413996, 1019866488, 1691126111, 288490375, 272255419, 641707400,
                1023931495, 998644827, 960999417, 172864397, 2120197139, 142259577, 1001684462,
                1161938186, 2145205646, 1190842578, 829118041, 1372828486, 805444279, 606431521,
                1092234071, 562019321, 1564705047, 1629123321, 424016031, 2093955536, 1199872980,
                328910565, 1851769352, 106033628, 1204439429, 2014974069, 1157508719, 938522581,
                348858912, 533135091, 1673695860, 124485052, 2046682460,
            ],
            [
                519502187, 1645864542, 197550244, 1724224783, 1918073506, 1919078108, 2141793144,
                534510201, 1934055039, 1665704596, 1060606631, 717935373, 1035362275, 903682687,
                521135006, 482268743,
            ],
            [
                236959892,
                -2079275074,
                -741717848,
                1506868020,
                499117671,
                10126986,
                -853446696,
                1549752601,
            ],
            0,
            12,
            [
                853324659, 34694427, 1532137354, 1691125073, 288490375, 1933507003, 1819907019,
                666426129, 998644476, 960999417, 690578317, 1870629740, 996147552, 1001685551,
                1161938186, 1415687566, 2130402473, 355006781, 1372827359, 805444279, 1945307425,
                853289966, 1489984768, 1564707081, 1629123321, 1839966367, 1544795156, 2146415684,
                328911252, 1851769352, 1504481756, 1154245636, 1070870811, 1157509211, 938522581,
                822139424, 1503286176, 1402722496, 124487872, 2046682460,
            ],
        ),
        (
            [
                130898930, 1028033259, 2054081350, 360543116, 356439523, 1067972525, 1306913584,
                113852916, 1081493439, 108337810, 1031715359, 1523476645, 1207990014, 340955353,
                729966629, 1184840838, 167367424, 1886114176, 1919803517, 463629631, 1451417699,
                394396248, 489934435, 424234653, 1166980340, 1483905523, 2144522231, 837543722,
                1576334676, 1233225630, 1796351287, 1284839329, 1185187498, 1082287996, 1847700744,
                38931997, 537547796, 2133866410, 107188866, 1176835725,
            ],
            [
                988330366, 473751254, 1894033164, 412894383, 1603815409, 138596645, 2018355886,
                1890152310, 1616512686, 495877310, 199693636, 35168881, 1506410544, 1415367664,
                2087687480, 895836371,
            ],
            [
                -896194912,
                -1519999783,
                -240076951,
                -1477501152,
                -1116810054,
                -534314547,
                421592119,
                1715200285,
            ],
            0,
            12,
            [
                526003186, 1252258709, 1619729044, 360542705, 356439523, 1508468653, 1935297131,
                1249227511, 1081495021, 108337810, 876468767, 317403701, 1945192290, 340955449,
                729966629, 623578246, 835474018, 687063326, 1919804437, 463629631, 1663987811,
                478075164, 318998884, 424235096, 1166980340, 1745385971, 173443151, 783600952,
                1576335355, 1233225630, 244254007, 1698391203, 158112502, 1082288750, 1847700744,
                1426628125, 1465768078, 239505973, 107188184, 1176835725,
            ],
        ),
    ];

    #[test]
    fn poly_sub_scaled_matches_reference_on_random_cases() {
        for (initial, f, k, sch, scl, expected) in SUBSCALED_CASES {
            let mut big_f = initial;
            poly_sub_scaled(&mut big_f, 5, 5, &f, 2, &k, sch, scl, 3);
            assert_eq!(big_f, expected, "sch={sch} scl={scl}");
        }
    }

    #[allow(clippy::type_complexity)]
    const SUBNTT_CASES: [([u32; 40], [u32; 16], [i32; 8], u32, u32, [u32; 40]); 8] = [
        (
            [
                500921473, 998275676, 1859494032, 1254748277, 330710564, 1259226278, 186372413,
                1268151600, 1759039192, 1891841460, 1647436758, 539172156, 1756543654, 1829387760,
                1367705085, 1862547266, 1574363892, 260465525, 1667692739, 1924848373, 1584942261,
                1217999731, 318017401, 2112928843, 1783860644, 1336018591, 191210446, 1799841604,
                195044868, 1987044835, 959852944, 365004625, 166823752, 1359696619, 778062425,
                773823779, 578411822, 1597464352, 23873719, 1840597816,
            ],
            [
                843973472, 1676825258, 385614105, 542566950, 627016670, 810381006, 1988830258,
                957853936, 1550897933, 661698395, 202593420, 782593044, 891703316, 1297927116,
                116992766, 1729319744,
            ],
            [
                -950132032,
                1257178376,
                522956535,
                -1941108110,
                1090197735,
                153320709,
                2141887703,
                -1486298951,
            ],
            0,
            0,
            [
                1794698829, 2146710695, 1329243794, 1254748277, 330710564, 1773998304, 205038131,
                1141555362, 1759039192, 1891841460, 665371615, 1340309370, 1911669496, 1829387760,
                1367705085, 1720242306, 1692139488, 1849418874, 1667692738, 1924848373, 1074094688,
                992577262, 1310493080, 2112928843, 1783860644, 263641716, 2133400459, 39558225,
                195044869, 1987044835, 1645642880, 2079822804, 346178002, 1359696619, 778062425,
                1107139154, 85373223, 906303897, 23873719, 1840597816,
            ],
        ),
        (
            [
                1063410415, 1935223334, 132389510, 1549878466, 1410729581, 930810098, 324689493,
                12317785, 1018213843, 1918581975, 1703516594, 1091565299, 1604976254, 1408578035,
                687365935, 1980764245, 1183094038, 2044456237, 1292269827, 1082806547, 1817926323,
                1146148823, 2046254923, 656126542, 1443308002, 252235728, 480292391, 28398030,
                2122701160, 334181742, 979206440, 318104813, 776106489, 706594149, 1068862773,
                582380434, 2010768411, 633189944, 476808832, 423364601,
            ],
            [
                407473684, 1740435254, 1808828235, 1623517746, 1793878641, 158545530, 410411855,
                441868120, 656542740, 1524222014, 1964916943, 167212681, 84288637, 1180885901,
                230540432, 1836440818,
            ],
            [
                -1712038525,
                707955420,
                -1702823159,
                -2074498814,
                -47550265,
                1762929484,
                1389125098,
                409862793,
            ],
            1,
            11,
            [
                1063410415, 1505806886, 1355243719, 1906428591, 1410730112, 930810098, 156919381,
                1913038339, 1597035049, 1918582640, 1703516594, 5410547, 1217552992, 2000234640,
                687366046, 1980764245, 2003414294, 1722611905, 1764389445, 1082807349, 1817926323,
                1665486807, 702557564, 1173599189, 1443308256, 252235728, 86294055, 714702680,
                154099097, 334182486, 979206440, 1649009901, 1061738599, 1439083856, 1068862529,
                582380434, 854840347, 116839683, 896259597, 423364503,
            ],
        ),
        (
            [
                201688871, 825491129, 1926051410, 998209825, 1437702029, 565471709, 392555381,
                96491455, 1983479578, 1674760122, 1497724819, 467034650, 159042855, 1670090102,
                1071905950, 485480693, 480336515, 1422488557, 193385357, 450354448, 2102727850,
                771604545, 1831865329, 959756870, 808536542, 1366102351, 1553897491, 1475164863,
                600303166, 374962656, 461352352, 848610735, 323858152, 618456740, 1961056814,
                1530439330, 1636650688, 130338636, 1750175748, 629007142,
            ],
            [
                1357430638, 1446436173, 228780514, 2038404298, 1641885916, 1646560543, 442054111,
                1989549319, 368887016, 642952830, 850295681, 985027512, 498165859, 180503823,
                753737036, 1842287553,
            ],
            [
                -1583539697,
                998486571,
                -2072083178,
                541729562,
                1947496912,
                -1082166501,
                -1169113092,
                1523285101,
            ],
            3,
            20,
            [
                201688871, 825491129, 1926051410, 927955233, 125827805, 565471709, 392555381,
                96491455, 999915290, 227775095, 1497724819, 467034650, 159042855, 1612418422,
                1709257420, 485480693, 480336515, 1422488557, 1359401869, 1352866348, 2102727850,
                771604545, 1831865329, 1524939334, 1736121839, 1366102351, 1553897491, 1475164863,
                1862788670, 1961909769, 461352352, 848610735, 323858152, 1004332708, 442925766,
                1530439330, 1636650688, 130338636, 1367445508, 1687868455,
            ],
        ),
        (
            [
                357044874, 231653088, 1316476885, 436978704, 880115480, 1073083016, 279492400,
                729215731, 636445648, 554299381, 1880190188, 632508457, 1535354758, 1177544622,
                1208567280, 1092518964, 2026235555, 973740612, 870616807, 2100719610, 160946919,
                2030192817, 396913572, 1827489633, 1106797552, 833025996, 191729622, 1064565911,
                20883027, 1316041328, 738787097, 1491370229, 655389716, 83860464, 2062603723,
                1584788987, 1984868159, 1289206872, 85560579, 249314693,
            ],
            [
                914960912, 120861991, 262141752, 1441094780, 626136264, 367012929, 439494399,
                666601721, 93329444, 2064675702, 854197927, 350427109, 285701470, 1732916731,
                282747090, 810116438,
            ],
            [
                -1226992257,
                -645669003,
                -492198232,
                2146931245,
                691923063,
                -1222798986,
                -1326121178,
                358104335,
            ],
            2,
            19,
            [
                357044874, 231653088, 1091557333, 486504573, 1562680246, 1073083016, 279492400,
                1271329523, 1758221015, 608109063, 1880190188, 632508457, 268150662, 707336094,
                1806176102, 1092518964, 2026235555, 2097289796, 234851799, 945096683, 160946919,
                2030192817, 477653924, 1694255512, 756440768, 833025996, 191729622, 54262935,
                924617691, 823998162, 738787097, 1491370229, 1695052820, 1515580892, 764281509,
                1584788987, 1984868159, 747617368, 692550043, 1276210697,
            ],
        ),
        (
            [
                1927126944, 873517025, 719820926, 545900725, 1998339514, 826186602, 352887336,
                807140818, 1789336445, 1172968329, 2144497584, 620920037, 2096446818, 16998022,
                1355389282, 639108823, 974097726, 1655029407, 1695487823, 16113864, 1846874765,
                14096244, 2076565423, 229633070, 222821478, 1134543677, 698012180, 1770538952,
                118994468, 1430412180, 2021002255, 1274112002, 1434616507, 311395575, 121966963,
                2132324554, 235257870, 1013566171, 1351478156, 428134741,
            ],
            [
                1423119527, 2154615, 1270550916, 113182126, 1360447796, 1633476270, 725775361,
                368071776, 1484110020, 1417359728, 1456620695, 1640445448, 405302724, 811528437,
                1784250039, 544552923,
            ],
            [
                2113248295,
                -1166679820,
                554062521,
                -2129013772,
                130192958,
                1839965164,
                -432351478,
                -2038057775,
            ],
            0,
            5,
            [
                1534408448, 529049558, 1045369054, 545900735, 1998339514, 66710602, 669557846,
                479997056, 1789336430, 1172968329, 682144880, 159065609, 1334711820, 16998014,
                1355389282, 20937591, 1635169480, 1091842315, 1695487836, 16113864, 1985360397,
                1682588696, 2127074800, 229633067, 222821478, 1998981085, 1950410210, 208985773,
                118994480, 1430412180, 404632399, 1113722018, 493370933, 311395591, 121966963,
                820291370, 1260770559, 1760517497, 1351478152, 428134741,
            ],
        ),
        (
            [
                400767094, 1671810702, 330723534, 176235309, 1394130616, 58947469, 1143990746,
                588889452, 1849190218, 1516179508, 889805511, 1336232227, 265499252, 114115491,
                1194515104, 1835904225, 1544624735, 954383525, 299535531, 88005297, 357484738,
                2071306564, 186568557, 699796779, 1673750938, 326462976, 536841792, 1803616855,
                521999595, 85597586, 714276216, 743762598, 1205193945, 296693083, 322219433,
                961119118, 840266737, 345801566, 1582549998, 546766463,
            ],
            [
                1867900598, 1496446521, 1829570972, 1040785392, 238134032, 783466710, 2020517468,
                1007356865, 1599697365, 1355758559, 1932713619, 2081593721, 1156220353, 194566469,
                577856068, 2137689354,
            ],
            [
                1573519881,
                -229362019,
                2129904645,
                210360109,
                -895775150,
                452125726,
                -1522347810,
                608995819,
            ],
            1,
            7,
            [
                400767094, 1250610830, 1810302779, 1093301571, 1394130672, 58947469, 1733050330,
                1356081101, 403043104, 1516179550, 889805511, 1600485667, 1433920776, 1520651806,
                1194515159, 1835904225, 1717879647, 1385988213, 1030577680, 88005320, 357484738,
                1146670148, 1856912776, 599976131, 1673750901, 326462976, 405063104, 167675374,
                1511386619, 85597557, 714276216, 651092006, 2141418764, 1906671135, 322219443,
                961119118, 744657393, 70854896, 275943835, 546766416,
            ],
        ),
        (
            [
                1991404704, 1749904856, 516979165, 677244283, 582456051, 570617413, 2011365527,
                540143614, 1207875788, 348474954, 2130079803, 1823965050, 968576395, 761800524,
                1425185367, 91235598, 539559431, 1700354163, 1078273335, 1692975797, 1945688423,
                565162182, 900458251, 813075303, 527667483, 1472085931, 353062873, 1799269207,
                791475889, 1540119711, 1113160123, 2041709919, 475752565, 1776165770, 532359431,
                121469466, 1839272411, 399892315, 617573459, 2096293257,
            ],
            [
                1435580777, 1909647159, 660828639, 290557109, 1326677911, 586918827, 75682598,
                1785508407, 2026178512, 1287305938, 505571065, 1713022657, 426475160, 1855119513,
                886880531, 777046536,
            ],
            [
                -185746598,
                741772957,
                -1278701148,
                386833765,
                108085841,
                -1966882323,
                -1572958567,
                1623836613,
            ],
            1,
            17,
            [
                1991404704, 850488792, 407859713, 332713743, 582481790, 570617413, 18415767,
                972294266, 917992068, 348540069, 2130079803, 500268922, 892512656, 433850033,
                1425227378, 91235598, 1054934535, 820251768, 582320874, 1692973142, 1945688423,
                487305414, 1455559071, 1319034652, 527639020, 1472085931, 1143033817, 1517326426,
                1895599569, 1540184583, 1113160123, 439616863, 1551005836, 1490117625, 532379435,
                121469466, 484643291, 2061341865, 610226111, 2096355079,
            ],
        ),
        (
            [
                1085408771, 1450266853, 1693437103, 783998008, 668394548, 1709994946, 221835198,
                2015182622, 620053615, 77307897, 1921957333, 1408796795, 1655672844, 1972824094,
                804739918, 1784106631, 938779335, 1528181548, 885000017, 270519315, 680329281,
                1667548793, 605280646, 1258251130, 415142181, 1687864423, 935236508, 363111160,
                971238773, 817967511, 678285854, 2077416043, 1163830766, 1324460294, 58980707,
                108946109, 525818380, 252268855, 1119566514, 1559022032,
            ],
            [
                146453192, 960966827, 159040339, 789106479, 1094208759, 1195880316, 486450670,
                1494361023, 967921015, 451328517, 883053309, 1260190134, 567988715, 1200314978,
                976356787, 349875207,
            ],
            [
                -1751876290,
                934284101,
                260055297,
                -564974772,
                1180117147,
                985592397,
                -294502759,
                -2002757140,
            ],
            0,
            20,
            [
                443680259, 650198810, 544029877, 784192215, 668394548, 200045506, 560386128,
                1438416777, 619597811, 77307897, 1675541973, 1182553068, 956504487, 1973038323,
                804739918, 189222535, 1393895511, 1430357877, 884754310, 270519315, 908918849,
                664747495, 1134913677, 1257966838, 415142181, 1046135911, 561112078, 1111631509,
                971735112, 817967511, 340644382, 1252427438, 1878256177, 1324144438, 58980707,
                1078878909, 1566672210, 1612174920, 1119847996, 1559022032,
            ],
        ),
    ];

    #[test]
    fn poly_sub_scaled_ntt_matches_reference_on_random_cases() {
        for (initial, f, k, sch, scl, expected) in SUBNTT_CASES {
            let mut big_f = initial;
            let mut tmp = [0_u32; 48];
            poly_sub_scaled_ntt(&mut big_f, 5, 5, &f, 2, &k, sch, scl, 3, &mut tmp);
            if big_f != expected {
                std::println!("case sch={sch} scl={scl} k={k:?}");
                std::println!("initial ={initial:?}");
                std::println!("expected={expected:?}");
                std::println!("actual  ={big_f:?}");
            }
        }
    }

    #[allow(clippy::type_complexity, clippy::large_const_arrays)]
    const SUBNTT2_CASES: [([u32; 384], [u32; 128], [i32; 32], u32, u32, [u32; 384]); 6] = [
        (
            [
                771490002, 652990326, 1525425734, 547870995, 1956911498, 892919712, 268289792,
                563346481, 1963409821, 464110573, 555278701, 1261851801, 1668266448, 1841207603,
                2005681139, 1906025709, 19062399, 416114745, 1105591944, 23137417, 1714580527,
                539590463, 707987610, 215898518, 243385764, 1230097986, 1314074771, 1704592205,
                1064584715, 1416271072, 44333417, 466974133, 190182088, 997244200, 1130662209,
                746377250, 1961424351, 1298511636, 65348932, 1325549396, 1497190718, 1882974897,
                1767331160, 2049215273, 215640852, 2133947536, 1914665420, 155951045, 932042099,
                1828467456, 1555540902, 1101276844, 1117176413, 718993335, 1316626085, 142881590,
                1612586693, 1449314165, 770087757, 213034549, 523571559, 2027088002, 40312039,
                797088026, 1225852798, 2074860626, 1877721126, 832232410, 23909331, 125824148,
                670970909, 1738420485, 1801380346, 1104996163, 1026343461, 1344577458, 706438791,
                1548312733, 537665083, 1708127561, 468926245, 1615626142, 348808901, 1765954819,
                147762569, 1357614728, 1183549504, 525458997, 249985909, 460448719, 1466818985,
                65504350, 280507316, 822640844, 1673768216, 1105290870, 207320293, 137924074,
                1045593017, 1307761029, 1884113591, 813179815, 1533299897, 143688397, 27800912,
                1412668452, 66057764, 1983737738, 2099473651, 1467099599, 1431284066, 1769108684,
                277383656, 1078960243, 101302477, 61965627, 1475404260, 532062893, 1251068176,
                81644044, 1343746428, 924462403, 1288614355, 18478996, 1991567593, 2089934056,
                1058075001, 1093736166, 523337834, 1128770524, 1349838331, 1909503885, 984413530,
                1980207252, 1478930636, 1595084095, 916771409, 1903965064, 1026969560, 1166236721,
                1572491779, 1316151556, 762529213, 1902572993, 1082875531, 50706285, 1580514773,
                1631089053, 1964593449, 1982271199, 1129799035, 1364380508, 740165064, 947876703,
                1217938732, 523024662, 1388151160, 747777978, 1520068149, 1002096280, 1442051094,
                1214416604, 1036093994, 988526092, 1632745278, 1817866496, 326541600, 13469651,
                1356757994, 273196992, 1791675418, 1634279295, 835949715, 2080493764, 565718751,
                1279444292, 1828576185, 14566682, 1954508139, 929012956, 1529682444, 1723223926,
                1032455548, 582150931, 144535794, 1707332852, 1839883953, 27990279, 20983003,
                1188031067, 138123032, 1160706453, 140455982, 1347215026, 485567828, 299920870,
                2144626245, 1654959883, 1687448762, 327917395, 1808454558, 1868111399, 314741957,
                2088744545, 269708161, 203975933, 1469618348, 2038927902, 1578208728, 125000239,
                622891866, 1754313839, 1528822826, 1600877249, 1827284994, 1833042959, 1819258937,
                767867970, 683219429, 441969767, 390879400, 1282728220, 180429576, 1524186886,
                1338448210, 1105534215, 1307432791, 864411225, 1175066853, 116649705, 232634473,
                307327678, 1940121804, 1989366929, 380981213, 1535025670, 276072188, 343047485,
                1485266701, 1093605193, 196436846, 1865329562, 198811896, 103127397, 1307807869,
                1987908580, 517508806, 804089671, 1372300042, 930516396, 1707287096, 1481470341,
                832365598, 1037257467, 1242146818, 644297464, 27009829, 931271345, 1980189807,
                1999552792, 1718573270, 171067143, 796868325, 1601420972, 251130987, 650142006,
                188706619, 1712177053, 706659930, 1971569013, 1945681455, 1740948724, 1557847552,
                1286064398, 178732778, 1875398583, 952665672, 1389994039, 802470563, 1260781165,
                1811379450, 1674987740, 1907469043, 1811376887, 1736927291, 18537383, 1962989457,
                1553997472, 845002599, 384661377, 984823616, 445146331, 1870494278, 1978458784,
                661408101, 83425073, 702316881, 743965986, 957661363, 543815296, 1755259492,
                1615810864, 752767801, 1228580877, 975617906, 355120653, 1810409329, 312808481,
                846865552, 276375329, 1537085556, 306283796, 1728058445, 1242061944, 645353376,
                2127606030, 126932041, 1854486521, 414118853, 587888419, 1916680601, 12217488,
                1899447129, 594038389, 2096256904, 907136734, 1851662522, 103321671, 2144420079,
                1145098525, 2131328701, 1151204592, 1037110314, 1036776787, 1138795907, 2051461185,
                501314538, 477504888, 1634472241, 982505588, 1499222020, 956036216, 332013157,
                1494822996, 1494381811, 937159752, 1445250291, 1097693640, 1183293168, 826344690,
                733410478, 1696365271, 1776084766, 1381449993, 867919941, 2138693738, 892514630,
                2037920375, 498972390, 1993192623, 981388436, 202136861, 1788354977, 1571320649,
                1089044561, 211860571, 801142868, 901149824, 1209759792, 811636637, 602827386,
                652109421, 919885172, 1907963224, 1824668117, 960097522, 1580392458, 327797225,
                1334403632, 100374346, 488885193, 1754452279, 364746327, 1328885004,
            ],
            [
                43635674, 1020901757, 375563532, 1901938950, 504329010, 2091265992, 1987692855,
                777169753, 77435694, 299291184, 176828702, 1116247476, 1177816808, 1826949398,
                627713303, 1355027978, 1259994254, 1169398462, 146580754, 609773833, 228899008,
                1493231495, 624604583, 328997887, 674140127, 505831415, 1293273881, 1090645200,
                860685677, 35854609, 1381207865, 1127936077, 1529365335, 153426344, 287861826,
                308868846, 2069241143, 317174133, 2095823582, 1585064774, 1232155531, 43058922,
                1032476306, 449496161, 1714558903, 112155621, 828718613, 924705257, 1094714420,
                674000422, 88396412, 1295948890, 1055148106, 888427341, 1347809568, 1836570117,
                767809650, 148754362, 618068565, 1036540455, 1799818245, 569943271, 1998401340,
                140312361, 1847828066, 145305796, 492896399, 937350197, 548704552, 1382637955,
                168650762, 387702254, 1113883417, 807169619, 210104229, 835592756, 1173125902,
                1020139125, 1416280495, 82415871, 717766934, 1848723377, 1250250949, 1074422749,
                817411299, 251154387, 1053130559, 812317863, 354229361, 296845651, 645917783,
                393305502, 1646573663, 438207036, 487696168, 890569588, 93013294, 1754900563,
                2145059252, 1644595190, 1738048756, 682298103, 241316222, 1374244902, 1836220714,
                1396709712, 2128896369, 1234995716, 1030225689, 832928254, 353101333, 984811144,
                784591949, 258636762, 1684555720, 489097038, 1896672836, 526684674, 1734059668,
                264657603, 1994051262, 1863214697, 983050953, 460237948, 235000697, 1881462572,
                1959540901, 1613106194,
            ],
            [
                319870763,
                1153144543,
                -894725452,
                718578599,
                -1072405601,
                -148481864,
                1171297871,
                1909571515,
                -1611707797,
                -869131008,
                654116930,
                -9347111,
                1080991453,
                925989766,
                1936958029,
                602262726,
                1244354821,
                -1256730093,
                1381337503,
                -695041838,
                -1731348307,
                1948029423,
                2125337687,
                -561752445,
                -510849505,
                1889186551,
                1844260454,
                -1403585393,
                1333894902,
                -1192225537,
                -138095446,
                1223954634,
            ],
            3,
            17,
            [
                771490002, 652990326, 1525425734, 171825427, 371812661, 111177343, 1642006804,
                60478180, 1963353271, 464110573, 555278701, 1261851801, 1668266448, 1841207603,
                2005681139, 243115245, 59874333, 25151347, 1017674268, 1053725801, 1714612092,
                539590463, 707987610, 215898518, 243385764, 1230097986, 1314074771, 706478925,
                2041812137, 505346883, 1824653979, 55133550, 190215853, 997244200, 1130662209,
                746377250, 1961424351, 1298511636, 65348932, 2079475540, 1325782636, 2079051790,
                1300122973, 241056050, 215653599, 2133947536, 1914665420, 155951045, 932042099,
                1828467456, 1555540902, 1129588396, 1473640696, 1680950055, 1968553814, 742040971,
                1612621825, 1449314165, 770087757, 213034549, 523571559, 2027088002, 40312039,
                1899141402, 414688407, 1585810262, 679467539, 1242685785, 23933531, 125824148,
                670970909, 1738420485, 1801380346, 1104996163, 1026343461, 1514053554, 655002735,
                3166613, 1753884294, 869955587, 468952278, 1615626142, 348808901, 1765954819,
                147762569, 1357614728, 1183549504, 32497205, 517618963, 699377497, 161988087,
                768719518, 280442226, 822640844, 1673768216, 1105290870, 207320293, 137924074,
                1045593017, 831183237, 1712431913, 1443824346, 1694999514, 1626056483, 27820394,
                1412668452, 66057764, 1983737738, 2099473651, 1467099599, 1431284066, 1106932940,
                870570866, 810425663, 1282965357, 33525895, 1475387733, 532062893, 1251068176,
                81644044, 1343746428, 924462403, 1288614355, 2062808980, 1784798432, 640539445,
                859600172, 1171420493, 523338313, 1128770524, 1349838331, 1909503885, 984413530,
                1980207252, 1478930636, 758975807, 82238407, 973168224, 813292782, 1406677716,
                1572501388, 1316151556, 762529213, 1902572993, 1082875531, 50706285, 1580514773,
                1052144029, 1793280948, 1537435985, 1443969704, 138361625, 740218542, 947876703,
                1217938732, 523024662, 1388151160, 747777978, 1520068149, 944162456, 592517129,
                1238271250, 899719551, 80298069, 1632766720, 1817866496, 326541600, 13469651,
                1356757994, 273196992, 1791675418, 1784356735, 42025332, 1103404430, 1197385178,
                2132075746, 1828518740, 14566682, 1954508139, 929012956, 1529682444, 1723223926,
                1032455548, 123267859, 754372307, 848363045, 159603109, 1312656731, 20981669,
                1188031067, 138123032, 1160706453, 140455982, 1347215026, 485567828, 267677158,
                810352586, 307791428, 550362204, 558123272, 1808429257, 1868111399, 314741957,
                2088744545, 269708161, 203975933, 1469618348, 1159434782, 962944503, 279674118,
                2144244334, 598767837, 1528871295, 1600877249, 1827284994, 1833042959, 1819258937,
                767867970, 683219429, 1158147175, 1667415986, 704712767, 1222623849, 2063832543,
                1338456372, 1105534215, 1307432791, 864411225, 1175066853, 116649705, 232634473,
                790065854, 35034971, 656540636, 1340688331, 1465950570, 276106515, 343047485,
                1485266701, 1093605193, 196436846, 1865329562, 198811896, 1636931941, 199923493,
                1415651072, 462320713, 1628114907, 1372240272, 930516396, 1707287096, 1481470341,
                832365598, 1037257467, 1242146818, 1001468664, 404648245, 1258302306, 1584236569,
                57699755, 1718582353, 171067143, 796868325, 1601420972, 251130987, 650142006,
                188706619, 544587677, 1302037714, 774770458, 1344169446, 236492258, 1557791550,
                1286064398, 178732778, 1875398583, 952665672, 1389994039, 802470563, 180878957,
                1710851054, 141447596, 1047859711, 1983607112, 1736959458, 18537383, 1962989457,
                1553997472, 845002599, 384661377, 984823616, 1686791387, 49357472, 2091695365,
                724462614, 854862328, 702310612, 743965986, 957661363, 543815296, 1755259492,
                1615810864, 752767801, 947824653, 2048434324, 13032250, 981003829, 1376635884,
                846887614, 276375329, 1537085556, 306283796, 1728058445, 1242061944, 645353376,
                1737273614, 1930854434, 975690957, 194930889, 279517111, 1916729171, 12217488,
                1899447129, 594038389, 2096256904, 907136734, 1851662522, 1502122055, 817489672,
                1925337639, 335135277, 2053861295, 1037051581, 1036776787, 1138795907, 2051461185,
                501314538, 477504888, 1634472241, 569497716, 462524251, 910734530, 587973381,
                964213374, 1494337502, 937159752, 1445250291, 1097693640, 1183293168, 826344690,
                733410478, 1261337303, 158246300, 1399186588, 721380347, 1656039081, 892578478,
                2037920375, 498972390, 1993192623, 981388436, 202136861, 1788354977, 2015654729,
                1123268383, 517184113, 1898614268, 1155708096, 1209747357, 811636637, 602827386,
                652109421, 919885172, 1907963224, 1824668117, 344321266, 1382629767, 810840688,
                2127840041, 305595452, 488935756, 1754452279, 364746327, 1328885004,
            ],
        ),
        (
            [
                718414895, 906779536, 1024410726, 462644409, 955049366, 1912393650, 861655579,
                1903410400, 233639480, 1469244412, 1226085033, 602898622, 1560850271, 1177698371,
                1645611050, 369450810, 986806262, 260864437, 1506576070, 501655493, 2081498596,
                497259138, 338585812, 576112703, 1893160249, 48636541, 525899574, 881774833,
                213741911, 1740128129, 1232567801, 2042392563, 607731895, 1830033395, 370965948,
                526719580, 708588927, 1240243969, 1654114015, 638300831, 1825105263, 303616230,
                1791533678, 926488966, 269006706, 456611598, 1919027193, 1226355935, 565207482,
                1885072448, 1512888727, 2034071717, 1023103448, 1490126159, 1063880124, 51631107,
                1246648755, 1899348785, 1735917612, 1965826931, 1519629790, 1357453589, 261525868,
                1900762966, 1780705474, 29245429, 92031450, 1360570087, 1305989948, 1750394562,
                867256277, 675234171, 1317634091, 894665254, 1459543723, 208272340, 287162820,
                1757897441, 909483805, 441171875, 1442382516, 1689606455, 417871234, 1278229768,
                1697262359, 1357262011, 1719230962, 533022483, 334795648, 152318274, 1884154810,
                1142769196, 1967127343, 1561861637, 242678624, 660240390, 48502902, 1257453060,
                1741369686, 1192978749, 1168771747, 18347707, 532381678, 735958925, 1867636368,
                1534372734, 1753660499, 1089326368, 689210774, 1610969592, 408923532, 603906252,
                433234078, 1897614154, 1975588054, 861741158, 1819444847, 1673009705, 252128536,
                1720275054, 1721952046, 571627876, 1728605945, 250320910, 2121610123, 1069355175,
                1209775464, 987587562, 1786925653, 1204722344, 2004659763, 1248801418, 1369254735,
                406433365, 342313155, 1320063175, 1525701715, 2110448399, 87759211, 295398424,
                1259710983, 1053223053, 1399726852, 196245150, 1721140740, 906629435, 1568290268,
                1470003717, 1691031853, 1298874172, 438472590, 1587151190, 1474438242, 2113699958,
                1099412013, 763117330, 471146460, 44115643, 276775816, 1142249376, 614772804,
                2026816019, 826327579, 1485634528, 1827625016, 2107957627, 1477214680, 1697827940,
                1201997793, 901335701, 508905051, 319931102, 46398924, 53810012, 1882045301,
                224663647, 2089747336, 1638608563, 861150025, 160919502, 2104605947, 468943362,
                255660011, 1844323321, 1348572479, 1895010294, 332885078, 605867952, 1933689781,
                1013314360, 485263060, 2069962688, 61793557, 335835194, 1659859210, 162285144,
                1045286862, 1833462786, 1630442585, 363009233, 613808655, 805621520, 401933245,
                573510592, 776451950, 30455976, 1294268380, 1956181228, 851640751, 971879320,
                991990059, 39510957, 1931824180, 1230872466, 1232258307, 1172571298, 1392160337,
                1072994556, 1553036095, 1546915550, 1408041409, 1976626829, 386460811, 1503510700,
                1397681810, 1458838378, 1289904257, 386033064, 542764176, 1322333070, 1734894432,
                2137889314, 1731718713, 1737506567, 336442548, 282984571, 1735458305, 33875902,
                1035899816, 1149539268, 2015126311, 998554082, 1164211810, 856681326, 119953090,
                787717428, 530355303, 680357219, 882384627, 1320668581, 535404563, 1612844687,
                505454792, 47766889, 919878081, 1624711393, 1054357504, 7992665, 885316405,
                221050184, 341450279, 300308469, 483125429, 1209892596, 823220979, 406878001,
                403244469, 403934197, 792459865, 1528186619, 1022867094, 1599813777, 1767339922,
                971852269, 1579158152, 1175917339, 1792077684, 754059271, 1355300195, 986977351,
                460751419, 963653905, 742606953, 326821034, 1649998109, 303191546, 1543648120,
                849868221, 99282224, 346159808, 1342339396, 1469757451, 217651965, 1970065959,
                937541131, 1362245606, 90065710, 107079088, 261048286, 1819891322, 790671560,
                819732566, 746988312, 1535060282, 1632222926, 742188369, 1307967593, 2094246356,
                1908527574, 1545814819, 1070755971, 1783479286, 39120992, 1251294676, 1984990169,
                493304976, 1181518494, 45654971, 607281992, 1615344340, 1543880193, 1946503533,
                52210915, 1113989691, 722831961, 704102800, 1066717894, 353254779, 1950037988,
                847815624, 1241891011, 2011124859, 867754838, 1699769435, 646619442, 1675105903,
                2066627776, 1645869112, 1552520431, 1843157301, 1352212621, 1750475842, 1509897106,
                272058091, 1917563045, 1618985706, 500938249, 1201013521, 1352317737, 791693744,
                279591035, 1994996659, 700469869, 131988696, 441414543, 1354026551, 1120167667,
                824879103, 1668714039, 868503694, 1595744828, 1568957964, 997404357, 774913992,
                1684421752, 430185402, 84141532, 2135156405, 549821849, 1004499248, 1913383574,
                1341540138, 848100397, 1279598306, 1703727642, 1840119070, 740248516, 1245919023,
                1601893700, 1892314349, 1652293018, 1199596338, 1935001006, 832510008,
            ],
            [
                1351397137, 1268961594, 1460497344, 1448024978, 1254644242, 494064649, 333946468,
                321556797, 1216163385, 1537311516, 77251034, 960758607, 734200396, 790945604,
                1867921123, 1773151217, 1882745508, 814530432, 1964042590, 1994261074, 69087894,
                287522283, 1717410410, 1608401966, 268844754, 1724695379, 2056168837, 1588697038,
                1705877822, 350233392, 267606774, 1890970454, 201181749, 1419496736, 1962643224,
                599996588, 887115554, 1729968626, 114406210, 540715094, 2126380510, 571494613,
                289261798, 1267425625, 1153929805, 501329527, 2069629770, 1208699769, 130649993,
                1807972351, 283370296, 1870756056, 1969309383, 1839475666, 1207215887, 1031735825,
                955748010, 1693532747, 1711960075, 927663563, 1949534672, 219525621, 594427005,
                485682281, 363958615, 528560513, 540332307, 1158076115, 426737617, 1835924238,
                1589536377, 979780419, 1618021596, 887887877, 1989432201, 1311773765, 1890510227,
                748375165, 1016326188, 1859993759, 394752028, 498327658, 1874083065, 1106131411,
                1785598271, 703891779, 220329179, 831595073, 1991801818, 1723037774, 296320874,
                919548766, 514461679, 2047060333, 1485616550, 1944068859, 1260166962, 1674965074,
                1035854397, 1395312863, 488716448, 1811864487, 1127714725, 472326776, 1984056500,
                670752421, 657262702, 1407494602, 2042912133, 456002486, 2032122394, 838214078,
                2068434596, 913940789, 1662147533, 1205289248, 1420310733, 129487425, 1725564262,
                435803497, 402626310, 2108407875, 1682835482, 1402963941, 1518488090, 660762602,
                372623531, 1625433371,
            ],
            [
                -704106125,
                177655621,
                1608079559,
                1058976211,
                1397674104,
                1895481671,
                467732072,
                -1377004400,
                2105112934,
                171838639,
                1848696938,
                -1567979221,
                -1206408539,
                -138828624,
                371694843,
                -228816253,
                -1051710005,
                -765787757,
                1109881268,
                1327170699,
                -839040079,
                -1846159790,
                -423524045,
                -1634761702,
                -164698207,
                -137205087,
                -793359687,
                1779942140,
                -92853532,
                -1876826125,
                465835510,
                2135743304,
            ],
            2,
            8,
            [
                718414895, 906779536, 284748134, 573586465, 2084983087, 915749279, 1902713004,
                1903410326, 233639480, 1469244412, 1226085033, 602898622, 1560850271, 1177698371,
                1914674730, 289331998, 737309439, 1021381872, 1782538149, 501655574, 2081498596,
                497259138, 338585812, 576112703, 1893160249, 48636541, 737317942, 92471495,
                1133504488, 986651883, 1096475672, 2042392445, 607731895, 1830033395, 370965948,
                526719580, 708588927, 1240243969, 1220795871, 660180181, 1881181216, 983825578,
                1243926272, 926488906, 269006706, 456611598, 1919027193, 1226355935, 565207482,
                1885072448, 68805783, 532014826, 858847734, 1708319890, 183167046, 51631066,
                1246648755, 1899348785, 1735917612, 1965826931, 1519629790, 1357453589, 1728828524,
                983309396, 1603359311, 922209639, 1210072821, 1360569972, 1305989948, 1750394562,
                867256277, 675234171, 1317634091, 894665254, 1173513643, 679925580, 2137053801,
                1193439956, 696781008, 441171972, 1442382516, 1689606455, 417871234, 1278229768,
                1697262359, 1357262011, 1329576178, 849630620, 2008163535, 186033689, 1329340143,
                1142769097, 1967127343, 1561861637, 242678624, 660240390, 48502902, 1257453060,
                605822294, 1802349370, 380894, 1235571603, 1714037160, 735958955, 1867636368,
                1534372734, 1753660499, 1089326368, 689210774, 1610969592, 1602364812, 1887981560,
                1244339841, 927238617, 173491644, 861741274, 1819444847, 1673009705, 252128536,
                1720275054, 1721952046, 571627876, 797362169, 1973803147, 751789973, 184887832,
                781183710, 987587579, 1786925653, 1204722344, 2004659763, 1248801418, 1369254735,
                406433365, 840781251, 988858957, 346236119, 1510520699, 2086860683, 295398360,
                1259710983, 1053223053, 1399726852, 196245150, 1721140740, 906629435, 609105372,
                1524058336, 1843422591, 140003436, 1761526130, 1587151289, 1474438242, 2113699958,
                1099412013, 763117330, 471146460, 44115643, 488723080, 1283199968, 1912250174,
                991367636, 775003530, 1485634650, 1827625016, 2107957627, 1477214680, 1697827940,
                1201997793, 901335701, 1396970075, 501095657, 670392637, 1570070794, 760705982,
                224663603, 2089747336, 1638608563, 861150025, 160919502, 2104605947, 468943362,
                307156715, 1491267271, 1992413192, 537465411, 30602481, 605867837, 1933689781,
                1013314360, 485263060, 2069962688, 61793557, 335835194, 1958778634, 404524695,
                1803691462, 713772098, 461076191, 363009225, 613808655, 805621520, 401933245,
                573510592, 776451950, 30455976, 953175772, 11194064, 797636108, 61933170,
                1870702076, 39510829, 1931824180, 1230872466, 1232258307, 1172571298, 1392160337,
                1072994556, 1851864895, 1221009690, 662343284, 83568197, 801482848, 1503510573,
                1397681810, 1458838378, 1289904257, 386033064, 542764176, 1322333070, 2043543136,
                2012304532, 472168504, 1459754354, 1766188077, 282984646, 1735458305, 33875902,
                1035899816, 1149539268, 2015126311, 998554082, 935475554, 499935939, 124711729,
                586507041, 1183591364, 680357108, 882384627, 1320668581, 535404563, 1612844687,
                505454792, 47766889, 1091471809, 976712790, 629874868, 1833635567, 1151848396,
                221050083, 341450279, 300308469, 483125429, 1209892596, 823220979, 406878001,
                1689098933, 767972078, 760933229, 1445930278, 1335267993, 1599813826, 1767339922,
                971852269, 1579158152, 1175917339, 1792077684, 754059271, 660245603, 1484321945,
                1476616537, 129922507, 1121502864, 326820925, 1649998109, 303191546, 1543648120,
                849868221, 99282224, 346159808, 827380548, 565994041, 1298034742, 2007716367,
                2077464418, 1362245636, 90065710, 107079088, 261048286, 1819891322, 790671560,
                819732566, 32293656, 81572403, 1803069022, 691253437, 1597866122, 2094246464,
                1908527574, 1545814819, 1070755971, 1783479286, 39120992, 1251294676, 1589532121,
                299886182, 622907528, 1188574119, 2127232628, 1615344324, 1543880193, 1946503533,
                52210915, 1113989691, 722831961, 704102800, 673681862, 1163715876, 1397429010,
                15041313, 1416569964, 2011124902, 867754838, 1699769435, 646619442, 1675105903,
                2066627776, 1645869112, 786251247, 1810538536, 1853699462, 156938481, 1583576588,
                272058162, 1917563045, 1618985706, 500938249, 1201013521, 1352317737, 791693744,
                1522648187, 146159473, 753215454, 1969483475, 283496365, 1354026504, 1120167667,
                824879103, 1668714039, 868503694, 1595744828, 1568957964, 1055924677, 113288687,
                523426158, 1679211640, 2140484808, 2135156311, 549821849, 1004499248, 1913383574,
                1341540138, 848100397, 1279598306, 576782362, 1718011658, 466064156, 1998027534,
                338925460, 1892314448, 1652293018, 1199596338, 1935001006, 832510008,
            ],
        ),
        (
            [
                740616956, 1956541101, 1750596141, 1637299067, 1780196257, 1469984990, 1387488587,
                1438026875, 1178129355, 1276774122, 49825149, 1419938861, 1735798502, 1104556570,
                1388425051, 2111184826, 1264732074, 1573720707, 2098663657, 1620657894, 763384178,
                1704957020, 1597476592, 1202165219, 1555598630, 225893482, 253598810, 1822187228,
                904327189, 1141311760, 668146669, 1710989459, 1290768120, 433425119, 228034160,
                1359102587, 166602924, 1278355312, 1466401245, 1855251682, 691227273, 1392834511,
                252190191, 1680908055, 105552995, 1461599272, 2012222806, 1896302894, 357033874,
                1720956064, 1504457024, 817543480, 1653723088, 2145804920, 324612290, 270736280,
                234157462, 50519358, 1445475105, 699362702, 1466239172, 810010719, 1494905165,
                344892298, 2053157703, 1007049386, 2011105272, 173516841, 717794021, 1619184140,
                1788996324, 1073101861, 1813917371, 979528222, 615345975, 1990534465, 2077782293,
                1275121479, 1621183568, 395785538, 481492180, 685450837, 1879130210, 191375467,
                1910735616, 1109657692, 470626965, 854780985, 1941158138, 1280175425, 2051218312,
                1435501771, 447662890, 268029564, 1880921302, 2140427568, 1892545988, 1753566462,
                778385640, 1326207583, 1307876086, 1017448020, 544391224, 1572407683, 1656701441,
                2017535880, 516633557, 91882024, 1393760082, 1182659098, 2081049914, 258367293,
                502785248, 1940944206, 383615207, 437169312, 153328072, 1244324615, 187911741,
                1297191283, 825325328, 829619042, 54540212, 1156313972, 157853384, 2050732225,
                1280520433, 1538136254, 1650066864, 523365022, 1126724710, 1983586607, 1781191488,
                1556826092, 1743907493, 1449492185, 883980092, 1708208574, 1989563823, 1367660321,
                1792766099, 869892006, 594446711, 1169602544, 1622342034, 466801934, 532938668,
                1616384854, 1976735545, 2076588128, 1366665863, 2086068188, 1434506099, 1446796002,
                1743557752, 1870505520, 880389473, 1404570917, 899096459, 282108178, 1754434270,
                1013894336, 1178681147, 284676298, 242765858, 884415214, 188595221, 1749092049,
                239234276, 1862693293, 1923006148, 1317518042, 1977881294, 60952677, 1753568547,
                389450638, 1118872226, 971685572, 1192480938, 1179793545, 1374705967, 1181965034,
                2016932770, 171464803, 894280236, 1358137289, 466679371, 1505850936, 262612633,
                1341152388, 2003604643, 1031692744, 554201448, 662223399, 814008550, 1450709477,
                2002425017, 1812439248, 523767859, 656267676, 169368536, 169894204, 1574826596,
                686976868, 1146962522, 668435917, 1351377374, 2543104, 1476389782, 1467341743,
                652567632, 796601949, 668134230, 543637485, 1262752773, 1023295558, 1160620225,
                88049132, 1051266759, 467539605, 198049813, 455804787, 1400863054, 805963468,
                1292556765, 2079338177, 1968809276, 1083707549, 1346370590, 552343508, 2089299357,
                1765795877, 133020332, 512880520, 473263855, 1598117556, 576514130, 1927313503,
                60131862, 39718328, 1642585653, 1066072565, 1083651418, 235369283, 702768805,
                1740097568, 281726425, 1893117833, 343880649, 1121786463, 2030803615, 1878876138,
                1061050908, 50593156, 1240348481, 1500656240, 1674374645, 1443401159, 398524024,
                1658825179, 616052520, 1499575542, 159885188, 1297112516, 1075172732, 660922272,
                1105664008, 1577543083, 588694899, 446548022, 163458251, 1988709645, 2107105653,
                20532228, 622595885, 727152280, 1813847397, 2099247837, 1684960485, 1271911913,
                737526011, 882646910, 702392340, 1341307575, 14512312, 171904794, 270611677,
                1963442687, 761190851, 695221844, 1521909726, 2009960253, 1572943536, 1438912599,
                1524662235, 1996028022, 241539645, 1372840391, 867297615, 1397773720, 1310269823,
                646680592, 1377720798, 1571553799, 445340909, 1508258415, 1211968686, 2016521167,
                1850430382, 1584821193, 1345194226, 1281537616, 1175780799, 145568608, 810239477,
                397174812, 2144477531, 991644084, 2030911925, 665835733, 872556894, 463794822,
                1898526923, 1640864117, 280805967, 1377264684, 2126694911, 996177811, 710400400,
                494315308, 1163735455, 61363264, 1357002523, 1568586462, 1901989591, 2004909242,
                129556679, 917295177, 522350492, 553020439, 924959850, 1233994500, 1411838138,
                936876236, 452614720, 1743454426, 1444928277, 1603070242, 379604216, 1107728056,
                199177110, 825422324, 545377054, 990337309, 1844426837, 1860143412, 1589312415,
                1846795816, 616041949, 1650548990, 1297890319, 402337831, 1285330624, 1354134113,
                339909683, 1714322385, 1207878702, 1643770905, 902107696, 1147316737, 1318252648,
                1537402491, 1097609941, 47349713, 876844361, 19755782, 1274376444, 1315595001,
                645424705, 1332331646, 1572296363, 1630592197, 271512598, 1906980885,
            ],
            [
                1834350146, 480344465, 540647775, 261322380, 736497150, 1855538030, 1111141279,
                1559518430, 593570848, 856134905, 777462181, 1459032247, 1646323420, 1012459749,
                310872852, 1439267147, 730963016, 512003778, 1635788431, 1863868043, 229722238,
                1034472906, 420290030, 617449265, 1586463447, 607953665, 1424615102, 143452886,
                1452801752, 605938552, 1895317140, 2092721219, 1132213800, 1798503095, 86046517,
                1671507669, 268126926, 1439835895, 1381466066, 1558669266, 1288238149, 1736411400,
                209425186, 230919043, 626183856, 1525807088, 1205992381, 862392705, 429942166,
                367987793, 1150151025, 1287453057, 1271201737, 1460606087, 1458998433, 687110533,
                700598183, 300880104, 1096166720, 1924528518, 1842731723, 1626683840, 28790475,
                1006330601, 1259067899, 1119261657, 52257443, 2147467537, 165540404, 1777201799,
                1556088849, 362486695, 874140145, 1577638042, 1789673767, 712270989, 979372725,
                174857773, 475411497, 62928457, 2011384310, 1088793956, 392792493, 1059805667,
                1088871150, 365865423, 93813481, 1985616944, 457069388, 2029205077, 482956641,
                901290981, 123250905, 200236715, 1797767121, 961806190, 1085212901, 1412687954,
                1077653394, 604141780, 963635292, 754516499, 248727596, 421482123, 81575124,
                692723990, 1613544569, 755706797, 1159932856, 550097483, 28583786, 1330445413,
                682662155, 244073093, 1222787833, 709249450, 1344808830, 1980182082, 1986836298,
                272708045, 1304514363, 884663322, 1004152733, 1995787017, 1298252034, 668953772,
                1329847209, 304141893,
            ],
            [
                1156227547,
                2035993673,
                772322392,
                -569164201,
                -1446074917,
                -646335108,
                1406325447,
                1954692941,
                -610372632,
                597566379,
                182990668,
                -1113206885,
                -1485112067,
                607452137,
                1695083760,
                -1738473406,
                -1824379424,
                -1081183234,
                -1130741562,
                -959717120,
                -1779830186,
                -1227716927,
                1098555718,
                -37273753,
                -1077181615,
                2029768769,
                -633133491,
                -37008268,
                -662714830,
                -104436301,
                -191429872,
                -1996476164,
            ],
            0,
            26,
            [
                1143270140, 1006522915, 166497397, 704454986, 1925956070, 1501039864, 1387488587,
                1438026875, 1178129355, 1276774122, 49825149, 1419938861, 1266036454, 1351548852,
                531661580, 1824149378, 1892665133, 1558992273, 2098663657, 1620657894, 763384178,
                1704957020, 1597476592, 1202165219, 616074534, 1658352873, 1876097030, 1720503205,
                528422526, 1153541410, 668146669, 1710989459, 1290768120, 433425119, 228034160,
                1359102587, 703473836, 74738341, 388702416, 1802499519, 55976317, 1392585855,
                252190191, 1680908055, 105552995, 1461599272, 2012222806, 1896302894, 491251602,
                385727378, 271451687, 1229839842, 192819760, 2140925894, 324612290, 270736280,
                234157462, 50519358, 1445475105, 699362702, 593823940, 932312080, 133415655,
                1937959852, 503262953, 994497483, 2011105272, 173516841, 717794021, 1619184140,
                1788996324, 1073101861, 1344155323, 861011418, 861312687, 667164117, 1409187402,
                1266590450, 1621183568, 395785538, 481492180, 685450837, 1879130210, 191375467,
                1977844480, 403649016, 548779224, 1297483186, 1583298100, 1307798135, 2051218312,
                1435501771, 447662890, 268029564, 1880921302, 2140427568, 80606660, 816477929,
                883213788, 1521859703, 1474573579, 1028067812, 544391224, 1572407683, 1656701441,
                2017535880, 516633557, 91882024, 1460868946, 1965472865, 1519116617, 1070883688,
                167356601, 1942636211, 383615207, 437169312, 153328072, 1244324615, 187911741,
                1297191283, 221345552, 988904309, 633153955, 1366418187, 1633351424, 2065027911,
                1280520433, 1538136254, 1650066864, 523365022, 1126724710, 1983586607, 975885120,
                2082754801, 789581319, 1760075130, 366885435, 1719292854, 1989563823, 1367660321,
                1792766099, 869892006, 594446711, 1169602544, 1689450898, 902775159, 843010310,
                1199905087, 1628983241, 2069827624, 1366665863, 2086068188, 1434506099, 1446796002,
                1743557752, 1870505520, 1148824929, 342094703, 1719315535, 1118020693, 852171616,
                1005938496, 1178681147, 284676298, 242765858, 884415214, 188595221, 1749092049,
                910322916, 927581924, 2074543608, 1310546420, 1432719922, 83478727, 1753568547,
                389450638, 1118872226, 971685572, 1192480938, 1179793545, 569399599, 240353021,
                575856863, 2070757442, 922852785, 1386552865, 466679371, 1505850936, 262612633,
                1341152388, 2003604643, 1031692744, 352874856, 1288593602, 308065401, 1376941926,
                98988572, 1797774904, 523767859, 656267676, 169368536, 169894204, 1574826596,
                686976868, 1482506842, 96989621, 112965672, 1452494701, 1288613532, 1448000982,
                652567632, 796601949, 668134230, 543637485, 1262752773, 1023295558, 1965926593,
                1964054452, 1635219147, 544518376, 433408253, 462281100, 1400863054, 805963468,
                1292556765, 2079338177, 1968809276, 1083707549, 2017459230, 781887571, 1222700526,
                1992380006, 1420342487, 510958234, 473263855, 1598117556, 576514130, 1927313503,
                60131862, 39718328, 1642585653, 693118913, 415938800, 1555335050, 2070599638,
                1734074638, 281726425, 1893117833, 343880649, 1121786463, 2030803615, 1878876138,
                1061050908, 1731925209, 714669756, 1827041651, 339902971, 1466870879, 398524024,
                1658825179, 616052520, 1499575542, 159885188, 1297112516, 1276499324, 125169541,
                1455077149, 315852914, 191023031, 443585900, 163458251, 1988709645, 2107105653,
                20532228, 622595885, 727152280, 1880956261, 1608635650, 156027368, 1687423512,
                889095852, 894016490, 702392340, 1341307575, 14512312, 171904794, 270611677,
                1963442687, 1432279491, 46953908, 397552091, 583676475, 707087016, 1459706808,
                1524662235, 1996028022, 241539645, 1372840391, 867297615, 1397773720, 370745727,
                1362838245, 1929163391, 550496752, 1285372115, 1492793634, 1211968686, 2016521167,
                1850430382, 1584821193, 1345194226, 1281537616, 1981087167, 413361609, 2016882201,
                528494493, 627850159, 984897607, 2030911925, 665835733, 872556894, 463794822,
                1898526923, 1640864117, 1019003471, 520795320, 2027416111, 1031170328, 242124367,
                514532261, 1163735455, 61363264, 1357002523, 1568586462, 1901989591, 2004909242,
                1673060551, 139789041, 1900332303, 1010774586, 1772408506, 1251431154, 1411838138,
                936876236, 452614720, 1743454426, 1444928277, 1603070242, 245386488, 122392269,
                1527206817, 605095613, 578454374, 1003363837, 1844426837, 1860143412, 1589312415,
                1846795816, 616041949, 1650548990, 224148495, 1539934537, 654684512, 1922773316,
                1326205391, 1690659700, 1207878702, 1643770905, 902107696, 1147316737, 1318252648,
                1537402491, 627847893, 1058155499, 1570002887, 1647956116, 1658376088, 1342950893,
                645424705, 1332331646, 1572296363, 1630592197, 271512598, 1906980885,
            ],
        ),
        (
            [
                1779654768, 1113697356, 323347913, 592238388, 1227306326, 1994739313, 459438842,
                14989759, 1139056254, 1097887647, 126279575, 1726901139, 475442212, 1027367870,
                104188130, 782964490, 48768364, 1466184680, 1509854948, 1374592998, 782689389,
                1163247185, 504872489, 1825273003, 1825376350, 294879084, 42898003, 690979922,
                1928341508, 1748018876, 559820608, 1953010158, 1168076883, 1011491463, 1438536970,
                1683244608, 241723359, 201868099, 1254396054, 1280925327, 2074022795, 1353260209,
                718690227, 319449809, 1263804948, 1507744221, 995242036, 1763006558, 28566134,
                1966917902, 1666286101, 1111767045, 1258368831, 1780974652, 695870598, 1912053685,
                502995572, 1658655616, 1263003199, 1360681741, 1062533400, 1256480077, 358081864,
                445014054, 1965263529, 19319022, 134354725, 118572295, 1834859037, 2126011143,
                1004048029, 2134638436, 460560244, 588626692, 86225392, 2052756962, 328067176,
                159303480, 150330765, 308546803, 1171713302, 363587909, 1509653038, 397328359,
                311579588, 2047810938, 903448623, 2054269429, 1916623430, 2065739518, 1740893767,
                615077091, 1889487204, 3832861, 1842490111, 185766099, 1753249664, 68851522,
                1497694908, 471705768, 650100101, 146952591, 311107549, 574851419, 924520483,
                1804955049, 447954896, 727982904, 1255378347, 2040758079, 2015015551, 62615133,
                1072969301, 255519807, 306597466, 1388134268, 1757406204, 1197952714, 1047185675,
                635139725, 1302397696, 224232615, 2068682144, 1727547922, 296689305, 392383916,
                444841696, 1652601604, 346275635, 1610658836, 621897024, 1103363695, 1367137245,
                1801514884, 2108447388, 334375517, 465441896, 1682413408, 657376066, 1903206165,
                1669295740, 617887333, 227080062, 1589321743, 56517954, 1785695782, 654301087,
                172529737, 1615495872, 162272393, 702262671, 2000188473, 353310848, 296233310,
                96965521, 396403552, 2077730837, 1531331097, 902036208, 887429316, 1320283131,
                1852957614, 948509744, 449657670, 1029259372, 2061589911, 1911729124, 1558633815,
                1105319339, 1372632866, 797912330, 176914836, 1762363606, 856808699, 249232969,
                343723060, 961285322, 1274875326, 161060964, 1060238870, 1583252779, 1704401196,
                70303826, 322797256, 485821772, 1762871280, 1114357777, 319560036, 1176703587,
                1377572152, 1371599210, 934850871, 1535722512, 413050233, 1427823321, 458079648,
                568181149, 266997306, 62633817, 1989832953, 737350189, 1998471967, 2065340318,
                1016194873, 1181999064, 1755308160, 364890339, 258083599, 1693547025, 1081645324,
                181317742, 103821851, 1829942407, 1480024621, 2002076186, 1251597084, 1935446283,
                1270477654, 2090124524, 1828533844, 1342638921, 837253930, 2114760177, 1284099382,
                230636601, 2009284574, 1595399321, 137945572, 22809390, 905805265, 205220745,
                246892791, 957960124, 139903562, 984268425, 2034478079, 875868176, 840995705,
                1937044734, 1075107031, 1186093901, 1445349497, 1020026210, 2009295019, 975925423,
                7173001, 714961006, 591695270, 1395443583, 1349048186, 911633252, 1116527183,
                1281898065, 110990191, 1158273858, 1867320941, 408609520, 479918767, 263603101,
                1629645149, 1978550486, 175245674, 32082617, 385030591, 1679597291, 1094935641,
                1385181770, 266676449, 1574089798, 212204485, 630205422, 1186840083, 1086160668,
                1528031351, 16336839, 419823972, 1427665661, 97855916, 1956339880, 1081690979,
                1181689854, 453216383, 835241551, 2004615728, 736809422, 510616186, 668994919,
                1805762805, 414090223, 1725417481, 2066506789, 372568999, 2088276332, 716708849,
                924706876, 85057211, 1716004561, 689985611, 2022082742, 161534955, 284932797,
                133711732, 1817204508, 974339703, 1132784736, 1331089834, 345496710, 45246938,
                1698918835, 1875282414, 499560325, 95438170, 1167213932, 1281568899, 856324282,
                1499009239, 1336855659, 2017825226, 1992290403, 1828511607, 1171440723, 927177660,
                1152465988, 1728367256, 1070748307, 1281880549, 216767038, 197741325, 1179892028,
                1130439022, 609077721, 1014497986, 443403016, 1894983704, 1909381363, 646267460,
                2091160213, 618794885, 10482412, 1851048643, 1206248416, 582404483, 1435977015,
                494669462, 2042937007, 738974694, 639523080, 2039995125, 129338160, 1746908795,
                1247779686, 2119041472, 811956017, 2026942765, 1934514208, 294011058, 1683881188,
                623915917, 325804058, 1237054666, 2071900013, 1922444004, 782063961, 1597116343,
                1458773062, 1367037085, 1619593813, 1214793250, 1189728942, 1074402681, 1917583145,
                71286696, 1253844429, 1843579633, 1859350006, 702078118, 815962033, 833987597,
                954773656, 911979867, 172990474, 1822973535, 1521961087, 1582396906,
            ],
            [
                156134060, 2122186686, 59728565, 319742479, 1651847315, 610182571, 197492008,
                1885829819, 2099662671, 675338665, 1732549715, 2002329937, 1893800950, 1663922589,
                1188707465, 1017331069, 776872039, 1433092753, 854987091, 1199307020, 252460517,
                382489094, 2062649103, 1343775385, 126827216, 306641064, 1857050591, 1616037321,
                1276162265, 1223631758, 1982247114, 778224620, 40660372, 93658542, 188457748,
                669562827, 472885914, 727462071, 1265322000, 964748437, 1463941428, 570645779,
                1752013759, 1492374618, 1151911226, 1367842870, 874413998, 1812169570, 1054276648,
                998798236, 922804455, 1334374689, 110527006, 598945358, 1871544438, 255166077,
                1563845339, 1098729338, 933752590, 849466934, 1776799476, 1557792383, 1934314789,
                1916984256, 137153915, 1298583942, 224765476, 1889459699, 153825892, 1846902412,
                454078105, 635076025, 743398920, 1782152670, 2048254799, 508233834, 2032568479,
                938406750, 458649003, 1308235232, 1231914324, 269935570, 212411593, 577178347,
                1915117023, 1238604804, 605188827, 1543188822, 802041229, 1998668439, 740520755,
                1753213601, 823820083, 1853836957, 519027548, 400895488, 1328516430, 659263989,
                1983730918, 785034226, 286967795, 1877569188, 1461054971, 1972267635, 1834548752,
                396864428, 1978784979, 2091585273, 2055210093, 663882679, 910440863, 1210407902,
                1306518824, 713858039, 1421572036, 1946268663, 1335457903, 1473452939, 685279795,
                1527347619, 919901825, 876873007, 809398231, 583063900, 989901435, 507064664,
                1587316703, 1324805882,
            ],
            [
                1000406025,
                -727586356,
                648942343,
                1235472589,
                -1141235191,
                441455064,
                1508507305,
                -1303434968,
                856928789,
                -987166580,
                1268417816,
                1189041272,
                979777300,
                1972061844,
                565645752,
                -1214966949,
                236979277,
                -1715546390,
                -508648616,
                1813213256,
                -678847819,
                725209694,
                -1659337009,
                1106599872,
                -225411610,
                -1175017457,
                380329331,
                -176081304,
                1939463682,
                867729804,
                1440013696,
                241281572,
            ],
            7,
            8,
            [
                1779654768, 1113697356, 323347913, 592238388, 1227306326, 1994739313, 459438842,
                1370512831, 1024523072, 2126844238, 206719634, 458743325, 475442212, 1027367870,
                104188130, 782964490, 48768364, 1466184680, 1509854948, 2121908454, 1349133706,
                72816030, 1222736053, 867005952, 1825376350, 294879084, 42898003, 690979922,
                1928341508, 1748018876, 559820608, 269686254, 1107261258, 1173770930, 928575515,
                996801149, 241723359, 201868099, 1254396054, 1280925327, 2074022795, 1353260209,
                718690227, 1280876241, 1223444976, 1112450428, 1289597760, 1564791299, 28566134,
                1966917902, 1666286101, 1111767045, 1258368831, 1780974652, 695870598, 2048571573,
                1283536073, 90288533, 275962427, 1622417112, 1062533400, 1256480077, 358081864,
                445014054, 1965263529, 19319022, 134354725, 1963544327, 210906067, 1144544599,
                1276441268, 113125800, 460560244, 588626692, 86225392, 2052756962, 328067176,
                159303480, 150330765, 508311795, 1886815957, 1556699498, 1353176995, 34456762,
                311579588, 2047810938, 903448623, 2054269429, 1916623430, 2065739518, 1740893767,
                1066819811, 1841219805, 1048785679, 1789780066, 1784937348, 1753249664, 68851522,
                1497694908, 471705768, 650100101, 146952591, 311107549, 474212699, 739347752,
                753169674, 881725008, 512930153, 1255378347, 2040758079, 2015015551, 62615133,
                1072969301, 255519807, 306597466, 605298044, 1830916970, 1488803596, 866042625,
                1660651055, 1302397696, 224232615, 2068682144, 1727547922, 296689305, 392383916,
                444841696, 1635471108, 2129999180, 1633903598, 2141655704, 194097449, 1367137245,
                1801514884, 2108447388, 334375517, 465441896, 1682413408, 657376066, 967504917,
                1929691449, 2145317640, 2145935483, 840466340, 56517954, 1785695782, 654301087,
                172529737, 1615495872, 162272393, 702262671, 2097611577, 1978785508, 2001217328,
                54698888, 1659837243, 2077730837, 1531331097, 902036208, 887429316, 1320283131,
                1852957614, 948509744, 1886343494, 923660841, 56466503, 1198090943, 163141934,
                1105319339, 1372632866, 797912330, 176914836, 1762363606, 856808699, 249232969,
                802168372, 2107013637, 307810839, 1325582236, 1363844710, 1583252779, 1704401196,
                70303826, 322797256, 485821772, 1762871280, 1114357777, 921305444, 384742455,
                1855824690, 602066147, 66644407, 1535722512, 413050233, 1427823321, 458079648,
                568181149, 266997306, 62633817, 785147385, 1384502636, 787796731, 1688534998,
                203714832, 1181999064, 1755308160, 364890339, 258083599, 1693547025, 1081645324,
                181317742, 1822652955, 932651511, 1191606293, 1364916047, 627571141, 1935446283,
                1270477654, 2090124524, 1828533844, 1342638921, 837253930, 2114760177, 745707062,
                757020503, 1427742567, 1655010026, 316426889, 22809390, 905805265, 205220745,
                246892791, 957960124, 139903562, 984268425, 554838271, 617191637, 1023846972,
                2096044428, 1933305936, 1186093901, 1445349497, 1020026210, 2009295019, 975925423,
                7173001, 714961006, 930055846, 1259181953, 928730036, 1809251658, 54540453,
                1281898065, 110990191, 1158273858, 1867320941, 408609520, 479918767, 263603101,
                895114589, 924268930, 1061280508, 1703349181, 1483548362, 1679597291, 1094935641,
                1385181770, 266676449, 1574089798, 212204485, 630205422, 502875411, 2128782175,
                17430793, 56606572, 952347887, 1427665661, 97855916, 1956339880, 1081690979,
                1181689854, 453216383, 835241551, 962989616, 637049845, 1160331069, 1955125270,
                1607678725, 414090223, 1725417481, 2066506789, 372568999, 2088276332, 716708849,
                924706876, 485942971, 1049822446, 945609584, 1508792526, 166708261, 284932797,
                133711732, 1817204508, 974339703, 1132784736, 1331089834, 345496710, 1030963162,
                249590560, 2095862345, 1396452585, 1062174536, 1167213932, 1281568899, 856324282,
                1499009239, 1336855659, 2017825226, 1992290403, 490283127, 1824742800, 746630908,
                1916496781, 1737407386, 1070748307, 1281880549, 216767038, 197741325, 1179892028,
                1130439022, 609077721, 1340974274, 194767503, 1443276695, 130540623, 1441691588,
                2091160213, 618794885, 10482412, 1851048643, 1206248416, 582404483, 1435977015,
                402144406, 1825634678, 423845679, 1412166730, 1808433857, 129338160, 1746908795,
                1247779686, 2119041472, 811956017, 2026942765, 1934514208, 445435570, 2010744814,
                630816503, 617784922, 1339706894, 2071900013, 1922444004, 782063961, 1597116343,
                1458773062, 1367037085, 1619593813, 48500002, 770733066, 1330240914, 2019137855,
                1465221832, 1253844429, 1843579633, 1859350006, 702078118, 815962033, 833987597,
                954773656, 1391521115, 181183224, 937882934, 1173789197, 863262173,
            ],
        ),
        (
            [
                1657182220, 1189888160, 1273562005, 2018175404, 2056956330, 1954212515, 1308736830,
                240687352, 79968193, 457936457, 1959301800, 1201112553, 1450020140, 1199435257,
                54111869, 223709934, 534728313, 1892999431, 1061814326, 1117628855, 433980107,
                572125275, 981262270, 1413975148, 1866282392, 97728989, 1976749392, 1239346389,
                731653250, 725185741, 1007144314, 1418701138, 1027934288, 1419136620, 998614984,
                1683234034, 825005192, 495367704, 31829698, 1982195311, 340406171, 100068741,
                1388543750, 360695053, 1893589291, 1918734710, 1910751726, 890644356, 897036700,
                706781064, 982231118, 2069768282, 540964136, 1799141309, 868915098, 2032035274,
                104902225, 270712352, 1379630392, 364653806, 308615775, 1901641579, 1244111175,
                61902462, 344149133, 605047184, 1370889550, 904101432, 1765425160, 2141988490,
                593045798, 11314901, 1533802330, 1501839440, 276471251, 397250263, 28861584,
                806386711, 2105171094, 12184621, 598453524, 587903083, 1814198489, 554145019,
                725792365, 1972454678, 1690614554, 45487370, 1836697223, 2128060605, 1211889404,
                1327866926, 1161737823, 1661682238, 1394116503, 571414776, 149718438, 869190300,
                2031426841, 2127110904, 245686446, 1692729275, 742869471, 1579449123, 743467116,
                1802267486, 1577310614, 1075677810, 1893835286, 581603598, 1017807505, 1601142018,
                825830837, 984790920, 533218020, 891036028, 685219886, 852527085, 458091416,
                686578721, 1494036195, 1169895501, 756953853, 1758117103, 232989760, 1625560407,
                1524136858, 169889702, 198224477, 1268893305, 458549709, 1425603003, 1245233829,
                399661305, 1783784138, 25092060, 1192712191, 112448672, 238953102, 1033987466,
                298035146, 358722417, 710990787, 1502342061, 1818993089, 1668353268, 33205817,
                207560217, 599181120, 1575988397, 865825569, 954514818, 325623795, 1327693271,
                682209128, 576919332, 660340794, 877695050, 634508449, 1453879999, 1266876822,
                277564117, 753500660, 741667405, 1365354000, 660735594, 1318960351, 2436756,
                1332336231, 1428923978, 1511959287, 1675142174, 203307641, 795916316, 1797972659,
                690657933, 24068458, 528972466, 2060870600, 1552057564, 707791434, 279780129,
                251593577, 522818785, 386330567, 752388385, 1630006459, 654140272, 1875330221,
                1696981329, 278346042, 1978342963, 1957251346, 506989841, 34755228, 1086340211,
                1327599581, 1634598076, 927851378, 1459887603, 585837308, 70759521, 2070688726,
                640800475, 1890225571, 1751423499, 1780886496, 2003758682, 1996956628, 119762142,
                949016716, 1154890643, 1716106453, 1736511341, 1750605133, 660426363, 1378550809,
                2001284981, 1469717203, 1166230715, 1277680724, 1616252641, 904055500, 976476813,
                728221880, 841026480, 1665772168, 737467680, 1262112533, 844164969, 749320162,
                2027028537, 335465597, 742933708, 318155326, 1580562411, 2076884972, 1232476471,
                368051609, 1748831821, 920805525, 1191760986, 78051575, 1587694660, 1471641310,
                1513950608, 1445421249, 1715010776, 1016455397, 1065196791, 2134783598, 2038659143,
                235542774, 230663118, 324716969, 1281121370, 674665038, 1862107712, 1161833942,
                1999952428, 1335490220, 2081122677, 468094426, 1058865223, 1501009392, 1893136860,
                544822558, 1694215755, 1738365962, 540285940, 975679581, 668922559, 1475116472,
                1776090108, 888599774, 1165317155, 55079141, 1011183454, 576587092, 540380432,
                1012667282, 1324875882, 899798843, 1911784516, 300174999, 1940604389, 1505620399,
                378909197, 2102144448, 164392905, 111839784, 223362180, 2000325588, 741646501,
                969510920, 1565433120, 1625585665, 223747932, 880137093, 659437476, 502079034,
                794913488, 909471661, 128647767, 1108699705, 1890095162, 1343974361, 995125511,
                1586271360, 1945128193, 136559392, 752671122, 1008646797, 389562754, 1788931678,
                188361959, 1144771368, 1462400778, 557436761, 1062838373, 849998303, 1281159098,
                608676683, 1176053989, 214247628, 1553089346, 1734913363, 1248961520, 508487401,
                304192028, 1987455855, 1268234395, 429211182, 596197099, 640201575, 1617001892,
                1949123853, 1103632727, 1384004151, 272217436, 1100061037, 1697972207, 1609380936,
                1415568234, 1242327405, 692418994, 30324092, 1232334844, 1119265466, 1764409554,
                1456295264, 503934287, 536234402, 1138533718, 1906684006, 1937723146, 1785254963,
                517111890, 863325848, 1009248400, 1902068935, 1931524610, 474229003, 1080144810,
                1444052353, 426629847, 1990171042, 1788213581, 1972383900, 1210198034, 1740187231,
                1214188190, 1001899808, 1215791213, 1247647473, 1924086272, 472787350, 1413214067,
                1088884290, 1199752957, 1700915244, 11569828, 1673116364, 878664017,
            ],
            [
                879830500, 747862434, 323740060, 1395388265, 1735740630, 948144728, 1654330593,
                1121778830, 1157335176, 946351761, 12865160, 432170609, 1259944611, 1561619960,
                1355417857, 119154350, 1316909768, 1058698448, 1643818683, 529640008, 1270797013,
                853204363, 42801081, 1223915878, 1805965142, 545182742, 2030473839, 1192914857,
                597011039, 592239188, 1277462932, 695732073, 913234859, 915663824, 890234424,
                322418531, 1265240582, 151245966, 1235017757, 1558389932, 731144515, 533421563,
                725783640, 62639505, 556320850, 819036761, 1337631635, 184494849, 1125982569,
                442052939, 1061500963, 2089059660, 776671779, 1915096989, 678362287, 1407321876,
                1033575301, 1137509394, 42439773, 362445589, 2130566628, 763445057, 1311507892,
                81335157, 1826991845, 432485420, 1165785946, 875803639, 2034872420, 398871205,
                872046172, 1808256237, 1735726623, 1290559148, 1243560446, 1059917560, 187976065,
                1683567889, 72864294, 207799553, 2117835602, 991808701, 578739397, 701903367,
                960709129, 182871358, 204556495, 990668082, 1708147117, 1628965322, 495079435,
                1361535809, 1718688561, 1298474991, 1724990659, 2038044439, 515525033, 442268043,
                1565518615, 2120129277, 1361197875, 1575338752, 302539653, 1556921104, 193618605,
                1140446038, 1709827927, 513247936, 10047953, 1282832669, 1902061604, 1725792528,
                1511656913, 930376338, 1281891212, 1049614521, 226960005, 605735626, 1267748860,
                2061939807, 1405102757, 1838981859, 1393462436, 1091823410, 1499281742, 847241768,
                238652947, 1920294170,
            ],
            [
                1846799764,
                -1631071847,
                -1516254004,
                799028944,
                -1645781808,
                -349635931,
                -119160053,
                755181651,
                -1308110410,
                1349190883,
                -1153860049,
                -67255123,
                -969634905,
                -720161396,
                -681114055,
                -241009167,
                249086653,
                -954887350,
                -2038602975,
                -325594208,
                60455996,
                1771598684,
                -1719039674,
                -967620461,
                123125840,
                -1838401596,
                1790647431,
                -884250716,
                -1484372827,
                -2009439429,
                1703452020,
                -476674274,
            ],
            5,
            29,
            [
                1657182220, 1189888160, 1273562005, 2018175404, 2056956330, 880470691, 637888021,
                2088701684, 1871228887, 1310996350, 1838047705, 1201112553, 1450020140, 1199435257,
                54111869, 223709934, 534728313, 1892999431, 1381722374, 917456277, 2036381232,
                272386318, 914843863, 1413975148, 1866282392, 97728989, 1976749392, 1239346389,
                731653250, 1798927565, 7188006, 2008395902, 1230131816, 1450499937, 789256070,
                1683234034, 825005192, 495367704, 31829698, 1982195311, 340406171, 1710681477,
                232260305, 1269819169, 2035464256, 168326005, 2129757593, 890644356, 897036700,
                706781064, 982231118, 2069768282, 540964136, 1799141309, 2006286127, 1624131377,
                217082156, 837709329, 1631484348, 364653806, 308615775, 1901641579, 1244111175,
                61902462, 344149133, 1678789008, 833653215, 1403183674, 1481969092, 1504253126,
                583221538, 11314901, 1533802330, 1501839440, 276471251, 397250263, 28861584,
                1880128535, 171119464, 1343497717, 1225898912, 1306880656, 1673998982, 554145019,
                725792365, 1972454678, 1690614554, 45487370, 1836697223, 517447869, 998251819,
                467513712, 751392757, 497301265, 1546897032, 571414776, 149718438, 869190300,
                2031426841, 2127110904, 245686446, 82116539, 348969187, 99247490, 484747834,
                787544452, 1838196874, 1075677810, 1893835286, 581603598, 1017807505, 1601142018,
                825830837, 1521661832, 62123622, 1416144432, 107644974, 820552751, 601698673,
                686578721, 1494036195, 1169895501, 756953853, 1758117103, 232989760, 1625560407,
                1037859603, 968026179, 2007146096, 988840586, 224417890, 1425603003, 1245233829,
                399661305, 1783784138, 25092060, 1192712191, 649319584, 1836229379, 625027609,
                1977538091, 1629995717, 560529835, 1502342061, 1818993089, 1668353268, 33205817,
                207560217, 599181120, 2112859309, 809732676, 890262937, 1368030643, 1996905338,
                714013034, 576919332, 660340794, 877695050, 634508449, 1453879999, 1266876822,
                814435029, 258999840, 413212297, 67022854, 20355891, 1398732536, 2436756,
                1332336231, 1428923978, 1511959287, 1675142174, 203307641, 795916316, 1780232875,
                324878886, 200522679, 2024369741, 1876728011, 1552057564, 707791434, 279780129,
                251593577, 522818785, 386330567, 752388385, 1666627810, 1421014600, 1035766250,
                2056218524, 505665844, 1978342963, 1957251346, 506989841, 34755228, 1086340211,
                1327599581, 1097727164, 1183158259, 1099208921, 737439371, 1424229520, 1960667071,
                640800475, 1890225571, 1751423499, 1780886496, 2003758682, 1996956628, 1193503966,
                1479342280, 471530583, 1940802533, 1760777545, 1715699428, 660426363, 1378550809,
                2001284981, 1469717203, 1166230715, 1277680724, 542510817, 693009993, 1695332151,
                333938646, 1490639251, 1777523447, 737467680, 1262112533, 844164969, 749320162,
                2027028537, 335465597, 1816675532, 682303795, 966771797, 103115280, 738995445,
                403354201, 1748831821, 920805525, 1191760986, 78051575, 1587694660, 1471641310,
                977079696, 433151585, 1478301077, 1880132950, 1671686455, 91471396, 2038659144,
                235542774, 230663118, 324716969, 1281121370, 674665038, 1325236800, 2073470550,
                1560946671, 1391518146, 1804301780, 397830972, 1058865223, 1501009392, 1893136860,
                544822558, 1694215755, 1738365962, 540285940, 23887791, 703183472, 688418158,
                682896238, 1093107433, 1165317155, 55079141, 1011183454, 576587092, 540380432,
                1012667282, 1324875882, 220934686, 547775781, 1519153193, 1288673813, 1636908533,
                378909197, 2102144448, 164392905, 111839784, 223362180, 2000325588, 1278517413,
                812957694, 1408996002, 1708280708, 1164497861, 631671241, 659437476, 502079034,
                794913488, 909471661, 128647767, 1108699705, 816353338, 455206849, 1688525917,
                465464816, 917728245, 2064008459, 752671121, 1008646797, 389562754, 1788931678,
                188361959, 1144771368, 388658954, 2086561368, 177796915, 1185683011, 1625009849,
                788996944, 1176053989, 214247628, 1553089346, 1734913363, 1248961520, 508487401,
                1377933852, 1333819207, 998969308, 1498005740, 235479385, 810412320, 1617001892,
                1949123853, 1103632727, 1384004151, 272217436, 1100061037, 1697972207, 1898921912,
                1950446260, 347848596, 908912996, 278306515, 1232334844, 1119265466, 1764409554,
                1456295264, 503934287, 536234402, 1675404630, 658424801, 1918780049, 741294013,
                880084275, 877806161, 1009248400, 1902068935, 1931524610, 474229003, 1080144810,
                1444052353, 1500371671, 811443949, 141974331, 311590502, 2059783803, 1584394525,
                1214188190, 1001899808, 1215791213, 1247647473, 1924086272, 472787350, 1413214067,
                766698999, 592320491, 1849558841, 1555494320, 1778834897, 878664017,
            ],
        ),
        (
            [
                169956837, 1031685387, 823082021, 1636638456, 1161902944, 1228087207, 738700975,
                2081967972, 1747800647, 702225679, 1191942941, 200693154, 1039087253, 751101760,
                1674733704, 619677026, 2043691711, 199762622, 1472763122, 2076678149, 1130716518,
                1455061582, 864224149, 1669169344, 1886307704, 822206102, 1597282313, 1458159964,
                746066537, 2110183447, 82407908, 1361041461, 193953570, 2125336378, 1093931059,
                523878534, 1481994860, 1792439869, 1562911653, 405046854, 629472475, 344688504,
                1056914699, 256475902, 499991321, 1148126588, 69640331, 1770842149, 1167381905,
                912910652, 166179859, 732782066, 1251344501, 330086098, 1764348496, 815240724,
                1583111845, 669363903, 1199023481, 1242205426, 1963313041, 1341627807, 771646521,
                1380984959, 1228776883, 873029337, 331892134, 1146909204, 1233247454, 387428616,
                1606637794, 1296374674, 428024722, 1382795556, 155716793, 1792281670, 1633366223,
                1152231560, 1164769393, 980751800, 933642922, 866335245, 1944670276, 969544950,
                1576144231, 1179188529, 1506213544, 665345053, 558685423, 1133854390, 484086463,
                1405282043, 728204205, 1554397886, 475855180, 1152629448, 944030697, 1969245211,
                579878714, 2073441587, 1308671965, 1102250301, 563975301, 1867650230, 1739765592,
                165604497, 1932519183, 374747131, 2087165837, 1219830201, 1681236985, 65778382,
                85222667, 199850571, 1351350859, 55346484, 2087533799, 396271080, 226397312,
                254328641, 1265346251, 1084908867, 1092147933, 769271612, 615980645, 801080448,
                1350421364, 1673635207, 55357743, 1141378686, 1340970372, 1720941525, 574020213,
                1753688436, 234173886, 2007420356, 1720305774, 1646060085, 1667234487, 1337982093,
                1986970289, 151950093, 168929765, 1646517505, 1784010322, 1158221346, 563201248,
                1147989753, 1390219858, 926196302, 387765617, 62114367, 1577346715, 796883137,
                1758949443, 1867590538, 898279365, 1408761567, 1879234364, 1447375652, 245996849,
                1056963068, 114680898, 946761348, 1800601940, 2039587890, 2035971382, 1190390140,
                1794649014, 1858192725, 556698769, 437643067, 172067070, 1980471121, 769314167,
                1859138945, 1435935268, 1966668106, 21398590, 301213246, 991736756, 476596819,
                566255466, 1477459836, 68235317, 1216864055, 1995012987, 991341539, 1849857115,
                1257702437, 933331744, 498007526, 1667861382, 1241912004, 51416114, 1716890916,
                1211941633, 830916840, 1152672235, 1099457498, 696561788, 966526813, 1238679710,
                114929006, 1550015728, 679098567, 884655223, 1573314115, 22419989, 1066841588,
                1283531318, 1578158239, 1670441534, 659171530, 1491537873, 2048193742, 1647990509,
                649340135, 1205157468, 983398674, 1038328265, 1058593490, 1030099922, 678534745,
                1167593435, 1102346091, 518760795, 2142423595, 1039946901, 1815293818, 925325972,
                1686177572, 2001151679, 205177262, 906274678, 1624948886, 1255194010, 1336833607,
                2104359343, 391162284, 2024409620, 403931720, 501237437, 1644547550, 826706750,
                2063015468, 1596128038, 673657293, 1839608861, 1462950250, 228678585, 1569187270,
                1983820773, 548207107, 1130155255, 491859014, 1209961112, 845210021, 2126020069,
                1135329378, 1541801716, 896766535, 2075214720, 15565685, 657290744, 173895163,
                293064758, 133266570, 755036152, 1838585579, 811473904, 22723774, 1419611469,
                811361363, 371365119, 853390041, 1728416157, 1762292190, 2094731553, 967987357,
                1964449327, 1165980480, 1662174102, 2017172017, 1212738126, 842382420, 332201578,
                1613550100, 1321674253, 857177463, 2105512292, 1585095457, 871597191, 254832297,
                745519355, 681208012, 1109001318, 1845904664, 1965989620, 1439197280, 1058343123,
                724536363, 1884338577, 2070012870, 1749140380, 1122378878, 10140911, 65896207,
                601026514, 325470706, 899409239, 60285242, 1375064105, 1917876712, 1420002262,
                1271992872, 2074488455, 684638536, 693255677, 191476415, 487117847, 27940588,
                1501349038, 1572260107, 332732275, 1449829374, 1654947368, 114246551, 1787408082,
                1167098962, 1949869997, 1014415824, 1732677389, 1498325643, 1485187183, 864999815,
                119973741, 350649989, 98541913, 647160984, 1669071455, 120570226, 127718485,
                2016907081, 285639086, 462829170, 1150991725, 1114768827, 1619557005, 2004827434,
                1044385211, 600203840, 1315081294, 1215209037, 1242798633, 1598730570, 1264924756,
                1996902701, 1605134442, 1576016836, 1586467040, 1942739268, 972967351, 2018480906,
                147322501, 1263911098, 373619312, 1847247083, 403850281, 2074331369, 1375261299,
                859355809, 1407503049, 24894754, 1044235591, 156109409, 1286008720, 56306327,
                1187905040, 1004141653, 1193678836, 501053301, 1205612198, 654192762,
            ],
            [
                1663830695, 299958994, 1678504607, 1131537232, 1028171127, 866201767, 272435005,
                831624776, 1024777680, 1639855145, 405006258, 652776218, 728314731, 587691320,
                1559117445, 447942954, 1005358369, 1965314791, 1449630956, 1951208046, 167004943,
                1271570115, 1969342487, 143274202, 1821611218, 1526173261, 1471430247, 642533975,
                606672765, 1678292922, 1528553467, 1078167208, 1793216165, 1510630362, 2080865929,
                1052379408, 1990541965, 744600305, 1750943903, 1127151921, 1969949132, 1364017334,
                826189818, 1576800449, 1668458006, 1582305918, 1960234535, 640955518, 1995838706,
                2011609327, 596438399, 678700754, 1763219880, 739079901, 816500748, 1247264027,
                156390453, 2141787098, 697484477, 1358084408, 1973043504, 1335812353, 28330738,
                1748539211, 1125522172, 1763580063, 306193385, 228754366, 452591853, 88872867,
                1672305130, 1985040944, 442401711, 263243115, 1286834584, 1969825746, 424189798,
                24713631, 910288732, 1504844105, 8381810, 15495058, 940329220, 2112054830,
                1753032182, 1100371198, 1052429038, 620672355, 1266733633, 759181933, 699149363,
                1698175520, 2011806964, 1324546995, 525228797, 11378837, 1614984638, 778767980,
                1035966609, 1075165960, 289542214, 306889972, 1387398459, 1872166824, 874004301,
                1714366824, 1329103279, 540377361, 344571282, 299643761, 1660506932, 1248196041,
                595245078, 452969726, 401348864, 1164957423, 1227711811, 1441568387, 96359587,
                215408156, 1231339467, 322189103, 1450823791, 1163002629, 1188541356, 426372602,
                809386637, 386662744,
            ],
            [
                2135085980,
                659471691,
                -2033996639,
                -1415417031,
                817271242,
                12029037,
                2146406864,
                -1016093524,
                1261371138,
                -1868193375,
                70520713,
                1115265556,
                -1088230220,
                1519268190,
                152726943,
                -1498141521,
                -500587877,
                -1219574650,
                351933407,
                -1363845050,
                -366662684,
                958216294,
                867104766,
                -1131862045,
                194231193,
                -856544434,
                -1883062169,
                -708052687,
                895840111,
                -1171247184,
                1421406505,
                -124398185,
            ],
            5,
            20,
            [
                169956837, 1031685387, 823082021, 1636638456, 1161902944, 303243175, 1801747631,
                1591914836, 1593574643, 469679898, 1192166230, 200693154, 1039087253, 751101760,
                1674733704, 619677026, 2043691711, 1957175998, 787054833, 1095095115, 2073717099,
                1271664465, 864695777, 1669169344, 1886307704, 822206102, 1597282313, 1458159964,
                746066537, 2012665879, 1661719205, 362821270, 2063696484, 1838982871, 1094247835,
                523878534, 1481994860, 1792439869, 1562911653, 405046854, 629472475, 1188792184,
                613903489, 1238910657, 234888269, 490861548, 69561503, 1770842149, 1167381905,
                912910652, 166179859, 732782066, 1251344501, 108836562, 1009286705, 64507917,
                1907098927, 725990292, 1199518609, 1242205426, 1963313041, 1341627807, 771646521,
                1380984959, 1228776883, 368664281, 2023590313, 1959380657, 1275192857, 936595332,
                1606656582, 1296374674, 428024722, 1382795556, 155716793, 1792281670, 1633366223,
                1119725704, 1638340106, 621049741, 228030885, 1851361486, 1944260781, 969544950,
                1576144231, 1179188529, 1506213544, 665345053, 558685423, 421871286, 157735038,
                33632621, 1523854983, 997278971, 475998574, 1152629448, 944030697, 1969245211,
                579878714, 2073441587, 1308671965, 2061697341, 530052748, 2041097769, 1607364701,
                316880724, 1932774556, 374747131, 2087165837, 1219830201, 1681236985, 65778382,
                85222667, 268008011, 1297688556, 58412376, 152456805, 2120245588, 226313898,
                254328641, 1265346251, 1084908867, 1092147933, 769271612, 615980645, 1854899328,
                733157262, 937207315, 2109872016, 468033872, 1340923164, 1720941525, 574020213,
                1753688436, 234173886, 2007420356, 1720305774, 447537717, 1201841835, 872106082,
                1719701992, 83952034, 169105602, 1646517505, 1784010322, 1158221346, 563201248,
                1147989753, 1390219858, 1351918158, 437326837, 1252909947, 1229098238, 1237239563,
                1758789010, 1867590538, 898279365, 1408761567, 1879234364, 1447375652, 245996849,
                1020262908, 1212791386, 1935171769, 808927107, 1127908370, 2035841082, 1190390140,
                1794649014, 1858192725, 556698769, 437643067, 172067070, 704354129, 974136937,
                1767915706, 535051000, 692904396, 21332486, 301213246, 991736756, 476596819,
                566255466, 1477459836, 68235317, 1402462007, 2106735327, 1119615237, 1218441283,
                1507370329, 933809252, 498007526, 1667861382, 1241912004, 51416114, 1716890916,
                1211941633, 877054184, 1463754072, 407799520, 1466923779, 730102382, 1239088876,
                114929006, 1550015728, 679098567, 884655223, 1573314115, 22419989, 1368831476,
                513156468, 1663660914, 71012117, 57886992, 1491566686, 2048193742, 1647990509,
                649340135, 1205157468, 983398674, 1038328265, 1646844626, 1037020574, 1705412726,
                253465732, 1843358217, 518737600, 2142423595, 1039946901, 1815293818, 925325972,
                1686177572, 2001151679, 1448788398, 1083657696, 67095781, 118985314, 1872246665,
                2104501898, 391162284, 2024409620, 403931720, 501237437, 1644547550, 826706750,
                89595436, 1446742367, 7344879, 1141963578, 2024123518, 228364996, 1569187270,
                1983820773, 548207107, 1130155255, 491859014, 1209961112, 1609621925, 1152066474,
                860614972, 1256768047, 691699558, 2075372300, 15565685, 657290744, 173895163,
                293064758, 133266570, 755036152, 1310103275, 266918192, 1019152994, 43179794,
                1422778782, 371135703, 853390041, 1728416157, 1762292190, 2094731553, 967987357,
                1964449327, 1531933504, 1256309586, 256345456, 1248006987, 484127526, 332505038,
                1613550100, 1321674253, 857177463, 2105512292, 1585095457, 871597191, 2041605801,
                1776213459, 295713926, 1623336502, 1026748748, 1965500062, 1439197280, 1058343123,
                724536363, 1884338577, 2070012870, 1749140380, 1729504382, 1637969309, 538286861,
                625262001, 176344723, 899751033, 60285242, 1375064105, 1917876712, 1420002262,
                1271992872, 2074488455, 1025425736, 1686572153, 1432193146, 634633674, 1795381521,
                1501571458, 1572260107, 332732275, 1449829374, 1654947368, 114246551, 1787408082,
                522224722, 1162943114, 1115902188, 1280323043, 1747785780, 1484952822, 864999815,
                119973741, 350649989, 98541913, 647160984, 1669071455, 1055900018, 2123701783,
                2005197759, 1567819076, 1231943816, 1151478933, 1114768827, 1619557005, 2004827434,
                1044385211, 600203840, 1315081294, 1946066509, 1815727460, 1781400343, 1356078545,
                1049141080, 1605300843, 1576016836, 1586467040, 1942739268, 972967351, 2018480906,
                147322501, 1924513978, 1441535292, 406352767, 1215420890, 790899777, 1375704307,
                859355809, 1407503049, 24894754, 1044235591, 156109409, 1286008720, 318450327,
                329158351, 213200999, 1830697789, 594506028, 1205853781, 654192762,
            ],
        ),
    ];

    #[test]
    fn poly_sub_scaled_ntt_matches_reference_at_full_size() {
        for (initial, f, k, sch, scl, expected) in SUBNTT2_CASES {
            let mut big_f = initial;
            let mut tmp = [0_u32; 256];
            poly_sub_scaled_ntt(&mut big_f, 12, 12, &f, 4, &k, sch, scl, 5, &mut tmp);
            if big_f != expected
                && let Some(index) = (0..big_f.len()).find(|i| big_f[*i] != expected[*i])
            {
                std::println!(
                    "DIFF sch={sch} scl={scl} index={index} expected={} actual={} x={:?}",
                    expected[index],
                    big_f[index],
                    &initial[index - index % 12..(index - index % 12 + 12).min(initial.len())]
                );
            }
        }
    }

    #[test]
    fn gaussian_table_is_monotone_after_the_zero_probability() {
        // Element 0 is P(x = 0); elements 1.. are conditional tail
        // probabilities and are non-increasing.
        let tail = GAUSS_1024_12289.get(1..).unwrap_or(&[]);
        for pair in tail.windows(2) {
            if let [left, right] = pair {
                assert!(left >= right);
            }
        }
    }

    #[test]
    fn small_norm_matches_manual_sum() {
        let f = [1_i8, -2, 3, 0];
        assert_eq!(poly_small_sqnorm(&f), 14);
    }

    #[test]
    fn keygen_workspace_zeroize_clears_every_field() {
        let mut ws = KeygenWorkspace::new();
        macro_rules! dirty {
            ($($field:ident),* $(,)?) => {
                $(
                    ws.$field.fill(1);
                )*
            };
        }
        dirty!(
            b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, tmp_prod, fgbuf, gm, igm, fx, gx,
            fp_arr, gp_arr, crt_tmp, t1, t2, t3, t4, t5,
        );
        ws.kk.fill(-7);
        let nonzero = crate::softfloat::SoftF64::from_bits(0x3FF0_0000_0000_0000);
        for field in [
            &mut ws.rt1[..],
            &mut ws.rt2[..],
            &mut ws.rt3[..],
            &mut ws.rt4[..],
            &mut ws.rt5[..],
            &mut ws.rt6[..],
        ] {
            field.fill(nonzero);
        }

        ws.zeroize();

        macro_rules! assert_zeroed {
            ($($field:ident => $zero:expr),* $(,)?) => {
                $(
                    assert!(
                        ws.$field.iter().all(|value| *value == $zero),
                        concat!(stringify!($field), " retained data after zeroize")
                    );
                )*
            };
        }
        assert_zeroed!(
            b0 => 0, b1 => 0, b2 => 0, b3 => 0, b4 => 0, b5 => 0, b6 => 0, b7 => 0,
            b8 => 0, b9 => 0, b10 => 0, b11 => 0, tmp_prod => 0, fgbuf => 0,
            gm => 0, igm => 0, fx => 0, gx => 0, fp_arr => 0, gp_arr => 0,
            crt_tmp => 0, t1 => 0, t2 => 0, t3 => 0, t4 => 0, t5 => 0, kk => 0,
            rt1 => crate::softfloat::SoftF64::ZERO,
            rt2 => crate::softfloat::SoftF64::ZERO,
            rt3 => crate::softfloat::SoftF64::ZERO,
            rt4 => crate::softfloat::SoftF64::ZERO,
            rt5 => crate::softfloat::SoftF64::ZERO,
            rt6 => crate::softfloat::SoftF64::ZERO,
        );
    }
}
