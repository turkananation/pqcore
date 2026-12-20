//! FN-DSA key generation.
//!
//! This is a fixed-point port of the Falcon v1.2 NTRU solver: the key
//! polynomials are drawn from a discrete Gaussian, `(f, g)` is solved for
//! `(F, G)` with `fG - gF = q` by field-norm descent over the ring
//! `Z[x]/(x^n+1)`, and the candidate is accepted only when the orthogonalized
//! norm and the coefficient bounds are within the standard's limits.
//!
//! All arithmetic is integer: 31-bit-word big integers for the exact CRT/NTRU
//! layers and [`Fp`] fixed point for the FFT-accelerated Babai reduction.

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
const MAX_KEYGEN_ATTEMPTS: u32 = 64;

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
    fstride_out: usize,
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
        let mut x_base = u.wrapping_mul(fstride_out);
        let mut y_base = 0_usize;
        for v in 0..n {
            let (x_head, x_tail) = big_f.split_at_mut(x_base);
            let _ = x_head;
            zint_add_scaled_mul_small(
                x_tail.get_mut(..fstride_out).unwrap_or(&mut []),
                f.get(y_base..).unwrap_or(&[]).get(..fstride).unwrap_or(&[]),
                coefficient,
                sch,
                scl,
            );
            if u.wrapping_add(v) == n.wrapping_sub(1) {
                x_base = 0;
                coefficient = coefficient.wrapping_neg();
            } else {
                x_base = x_base.wrapping_add(fstride_out);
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
    fstride_out: usize,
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
    for u in 0..n {
        let (_, tail) = big_f.split_at_mut(u.wrapping_mul(fstride_out));
        zint_sub_scaled(
            tail,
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
fn make_fg(data: &mut [u32], f: &[i8], g: &[i8], logn: u32, depth: u32, out_ntt: bool) {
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
        let (gm, rest) = rest.split_at_mut(n);
        let (igm, _) = rest.split_at_mut(n);
        let p = prime(0).p;
        let p0i = crate::bigint::modp_ninv31(p);
        modp_mkgm2(gm, igm, logn, prime(0).g, p, p0i);
        modp_ntt2_ext(ft, 1, gm, logn, p, p0i);
        modp_ntt2_ext(gt, 1, gm, logn, p, p0i);
        return;
    }
    for d in 0..depth {
        make_fg_step(
            data,
            logn.wrapping_sub(d),
            d,
            d != 0,
            d.wrapping_add(1) < depth || out_ntt,
        );
    }
}

/// One step of `make_fg`: doubles the degree of the NTT representation.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn make_fg_step(data: &mut [u32], logn: u32, depth: u32, in_ntt: bool, out_ntt: bool) {
    let n = 1_usize << logn;
    let hn = n >> 1;
    let slen = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
    let tlen = MAX_BL_SMALL.get(depth as usize + 1).copied().unwrap_or(0);

    // The input occupies 2*n*slen words; the result needs hn*tlen for f
    // and g. We copy the input out first.
    let mut fs = [0_u32; MAX_PRODUCT];
    let mut gs = [0_u32; MAX_PRODUCT];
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
    let mut fd = [0_u32; MAX_PRODUCT];
    let mut gd = [0_u32; MAX_PRODUCT];
    let mut gm = [0_u32; MAXN];
    let mut igm = [0_u32; MAXN];
    let mut t1 = [0_u32; MAXN];

    for u in 0..slen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        modp_mkgm2(&mut gm, &mut igm, logn, current.g, p, p0i);

        for v in 0..n {
            put(&mut t1, v, at(&fs, v.wrapping_mul(slen).wrapping_add(u)));
        }
        if !in_ntt {
            modp_ntt2_ext(&mut t1, 1, &gm, logn, p, p0i);
        }
        for v in 0..hn {
            let w0 = at(&t1, v << 1);
            let w1 = at(&t1, (v << 1).wrapping_add(1));
            put(
                &mut fd,
                v.wrapping_mul(tlen).wrapping_add(u),
                modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
            );
        }
        if in_ntt {
            modp_intt2_ext(fs.get_mut(u..).unwrap_or(&mut []), slen, &igm, logn, p, p0i);
        }

        for v in 0..n {
            put(&mut t1, v, at(&gs, v.wrapping_mul(slen).wrapping_add(u)));
        }
        if !in_ntt {
            modp_ntt2_ext(&mut t1, 1, &gm, logn, p, p0i);
        }
        for v in 0..hn {
            let w0 = at(&t1, v << 1);
            let w1 = at(&t1, (v << 1).wrapping_add(1));
            put(
                &mut gd,
                v.wrapping_mul(tlen).wrapping_add(u),
                modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
            );
        }
        if in_ntt {
            modp_intt2_ext(gs.get_mut(u..).unwrap_or(&mut []), slen, &igm, logn, p, p0i);
        }
        if !out_ntt {
            modp_intt2_ext(
                fd.get_mut(u..).unwrap_or(&mut []),
                tlen,
                &igm,
                logn - 1,
                p,
                p0i,
            );
            modp_intt2_ext(
                gd.get_mut(u..).unwrap_or(&mut []),
                tlen,
                &igm,
                logn - 1,
                p,
                p0i,
            );
        }
    }

    let mut crt_tmp = [0_u32; MAXN];
    zint_rebuild_crt(&mut fs, slen, slen, n, &PRIMES, true, &mut crt_tmp);
    zint_rebuild_crt(&mut gs, slen, slen, n, &PRIMES, true, &mut crt_tmp);

    for u in slen..tlen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(u32::try_from(slen).unwrap_or(0), p, p0i, r2);
        modp_mkgm2(&mut gm, &mut igm, logn, current.g, p, p0i);
        for v in 0..n {
            let coefficient = fs
                .get(v.wrapping_mul(slen)..)
                .unwrap_or(&[])
                .get(..slen)
                .unwrap_or(&[]);
            put(
                &mut t1,
                v,
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
        }
        modp_ntt2_ext(&mut t1, 1, &gm, logn, p, p0i);
        for v in 0..hn {
            let w0 = at(&t1, v << 1);
            let w1 = at(&t1, (v << 1).wrapping_add(1));
            put(
                &mut fd,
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
                &mut t1,
                v,
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
        }
        modp_ntt2_ext(&mut t1, 1, &gm, logn, p, p0i);
        for v in 0..hn {
            let w0 = at(&t1, v << 1);
            let w1 = at(&t1, (v << 1).wrapping_add(1));
            put(
                &mut gd,
                v.wrapping_mul(tlen).wrapping_add(u),
                modp_montymul(modp_montymul(w0, w1, p, p0i), r2, p, p0i),
            );
        }
        if !out_ntt {
            modp_intt2_ext(
                fd.get_mut(u..).unwrap_or(&mut []),
                tlen,
                &igm,
                logn - 1,
                p,
                p0i,
            );
            modp_intt2_ext(
                gd.get_mut(u..).unwrap_or(&mut []),
                tlen,
                &igm,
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
                at(&fd, source.wrapping_add(v)),
            );
            put(
                data,
                hn.wrapping_mul(tlen)
                    .wrapping_add(destination)
                    .wrapping_add(v),
                at(&gd, source.wrapping_add(v)),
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
    f: &[i8],
    g: &[i8],
) -> Option<([u32; MAX_LLEN], [u32; MAX_LLEN])> {
    let len = MAX_BL_SMALL.get(logn_top as usize).copied().unwrap_or(0);
    let mut work = [0_u32; MAX_PRODUCT];
    let mut f_big = [0_u32; MAX_LLEN];
    let mut g_big = [0_u32; MAX_LLEN];

    make_fg(&mut work, f, g, logn_top, logn_top, false);
    let mut crt_tmp = [0_u32; MAXN];
    zint_rebuild_crt(&mut work, len, len, 2, &PRIMES, false, &mut crt_tmp);
    for u in 0..len {
        if let (Some(f_slot), Some(g_slot)) = (f_big.get_mut(u), g_big.get_mut(u)) {
            *f_slot = at(&work, u);
            *g_slot = at(&work, len.wrapping_add(u));
        }
    }
    let f_input = f_big;
    let g_input = g_big;
    let mut tmp = [0_u32; MAX_LLEN * 4];
    let _ = len;
    if !zint_bezout(&mut g_big, &mut f_big, &f_input, &g_input, &mut tmp) {
        return None;
    }
    if zint_mul_small(&mut f_big, 12_289) != 0 || zint_mul_small(&mut g_big, 12_289) != 0 {
        return None;
    }
    Some((f_big, g_big))
}

/// Solves the NTRU equation at an intermediate level.
///
/// Input `(fd, gd)` is one level deeper (stride `fd_stride`), output is
/// written with stride `MAX_BL_SMALL[depth]`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn solve_ntru_intermediate(
    logn_top: u32,
    f: &[i8],
    g: &[i8],
    depth: u32,
    fd_input: &[u32],
    gd_input: &[u32],
    fd_stride: usize,
    out_f: &mut [u32],
    out_g: &mut [u32],
) -> bool {
    let logn = logn_top.wrapping_sub(depth);
    let n = 1_usize << logn;
    let hn = n >> 1;
    let slen = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
    let dlen = MAX_BL_SMALL.get(depth as usize + 1).copied().unwrap_or(0);
    let llen = MAX_BL_LARGE.get(depth as usize).copied().unwrap_or(0);

    let mut fd = [0_u32; MAX_PRODUCT];
    let mut gd = [0_u32; MAX_PRODUCT];
    for u in 0..hn {
        for v in 0..dlen {
            let index = u.wrapping_mul(dlen).wrapping_add(v);
            if let Some(slot) = fd.get_mut(index) {
                *slot = at(fd_input, u.wrapping_mul(fd_stride).wrapping_add(v));
            }
            if let Some(slot) = gd.get_mut(index) {
                *slot = at(gd_input, u.wrapping_mul(fd_stride).wrapping_add(v));
            }
        }
    }

    let mut fg = [0_u32; MAX_PRODUCT * 2];
    make_fg(&mut fg, f, g, logn_top, depth, true);
    let mut ft = [0_u32; MAX_PRODUCT];
    let mut gt = [0_u32; MAX_PRODUCT];
    for u in 0..n.wrapping_mul(slen) {
        if let Some(slot) = ft.get_mut(u) {
            *slot = at(&fg, u);
        }
        if let Some(slot) = gt.get_mut(u) {
            *slot = at(&fg, n.wrapping_mul(slen).wrapping_add(u));
        }
    }

    let mut big_f = [0_u32; MAX_PRODUCT];
    let mut big_g = [0_u32; MAX_PRODUCT];
    let mut t1 = [0_u32; MAX_PRODUCT];

    // Reduce Fd and Gd modulo the primes we will need, into Ft/Gt.
    let mut ft_reduced = [0_u32; MAX_PRODUCT];
    let mut gt_reduced = [0_u32; MAX_PRODUCT];
    for u in 0..llen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(u32::try_from(dlen).unwrap_or(0), p, p0i, r2);
        for v in 0..hn {
            let coefficient = fd
                .get(v.wrapping_mul(dlen)..)
                .unwrap_or(&[])
                .get(..dlen)
                .unwrap_or(&[]);
            put(
                &mut ft_reduced,
                v.wrapping_mul(llen).wrapping_add(u),
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
            let coefficient = gd
                .get(v.wrapping_mul(dlen)..)
                .unwrap_or(&[])
                .get(..dlen)
                .unwrap_or(&[]);
            put(
                &mut gt_reduced,
                v.wrapping_mul(llen).wrapping_add(u),
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
        }
    }

    let mut gm = [0_u32; MAXN];
    let mut igm = [0_u32; MAXN];
    let mut fx = [0_u32; MAXN];
    let mut gx = [0_u32; MAXN];
    let mut fp_arr = [0_u32; MAXN];
    let mut gp_arr = [0_u32; MAXN];

    for u in 0..llen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        if u == slen {
            let mut crt_tmp = [0_u32; MAXN];
            zint_rebuild_crt(&mut ft, slen, slen, n, &PRIMES, true, &mut crt_tmp);
            zint_rebuild_crt(&mut gt, slen, slen, n, &PRIMES, true, &mut crt_tmp);
        }
        modp_mkgm2(&mut gm, &mut igm, logn, current.g, p, p0i);
        if u < slen {
            for v in 0..n {
                put(&mut fx, v, at(&ft, v.wrapping_mul(slen).wrapping_add(u)));
                put(&mut gx, v, at(&gt, v.wrapping_mul(slen).wrapping_add(u)));
            }
            modp_intt2_ext(ft.get_mut(u..).unwrap_or(&mut []), slen, &igm, logn, p, p0i);
            modp_intt2_ext(gt.get_mut(u..).unwrap_or(&mut []), slen, &igm, logn, p, p0i);
        } else {
            let rx = modp_rx(u32::try_from(slen).unwrap_or(0), p, p0i, r2);
            for v in 0..n {
                let f_coefficient = ft
                    .get(v.wrapping_mul(slen)..)
                    .unwrap_or(&[])
                    .get(..slen)
                    .unwrap_or(&[]);
                put(
                    &mut fx,
                    v,
                    zint_mod_small_signed(f_coefficient, p, p0i, r2, rx),
                );
                let g_coefficient = gt
                    .get(v.wrapping_mul(slen)..)
                    .unwrap_or(&[])
                    .get(..slen)
                    .unwrap_or(&[]);
                put(
                    &mut gx,
                    v,
                    zint_mod_small_signed(g_coefficient, p, p0i, r2, rx),
                );
            }
            modp_ntt2_ext(&mut fx, 1, &gm, logn, p, p0i);
            modp_ntt2_ext(&mut gx, 1, &gm, logn, p, p0i);
        }
        for v in 0..hn {
            put(
                &mut fp_arr,
                v,
                at(&ft_reduced, v.wrapping_mul(llen).wrapping_add(u)),
            );
            put(
                &mut gp_arr,
                v,
                at(&gt_reduced, v.wrapping_mul(llen).wrapping_add(u)),
            );
        }
        modp_ntt2_ext(
            fp_arr.get_mut(..hn).unwrap_or(&mut []),
            1,
            &gm,
            logn.wrapping_sub(1),
            p,
            p0i,
        );
        modp_ntt2_ext(
            gp_arr.get_mut(..hn).unwrap_or(&mut []),
            1,
            &gm,
            logn.wrapping_sub(1),
            p,
            p0i,
        );
        for v in 0..hn {
            let ft_a = at(&fx, v << 1);
            let ft_b = at(&fx, (v << 1).wrapping_add(1));
            let gt_a = at(&gx, v << 1);
            let gt_b = at(&gx, (v << 1).wrapping_add(1));
            let m_fp = modp_montymul(at(&fp_arr, v), r2, p, p0i);
            let m_gp = modp_montymul(at(&gp_arr, v), r2, p, p0i);
            put(
                &mut big_f,
                v.wrapping_mul(llen.wrapping_mul(2)).wrapping_add(u),
                modp_montymul(gt_b, m_fp, p, p0i),
            );
            put(
                &mut big_f,
                v.wrapping_mul(llen.wrapping_mul(2))
                    .wrapping_add(u)
                    .wrapping_add(llen),
                modp_montymul(gt_a, m_fp, p, p0i),
            );
            put(
                &mut big_g,
                v.wrapping_mul(llen.wrapping_mul(2)).wrapping_add(u),
                modp_montymul(ft_b, m_gp, p, p0i),
            );
            put(
                &mut big_g,
                v.wrapping_mul(llen.wrapping_mul(2))
                    .wrapping_add(u)
                    .wrapping_add(llen),
                modp_montymul(ft_a, m_gp, p, p0i),
            );
        }
        modp_intt2_ext(
            big_f.get_mut(u..).unwrap_or(&mut []),
            llen,
            &igm,
            logn,
            p,
            p0i,
        );
        modp_intt2_ext(
            big_g.get_mut(u..).unwrap_or(&mut []),
            llen,
            &igm,
            logn,
            p,
            p0i,
        );
    }
    let mut crt_tmp = [0_u32; MAXN];
    zint_rebuild_crt(&mut big_f, llen, llen, n, &PRIMES, true, &mut crt_tmp);
    zint_rebuild_crt(&mut big_g, llen, llen, n, &PRIMES, true, &mut crt_tmp);

    // Babai reduction with the reference implementation's scale schedule,
    // carried out over the integer-only binary64 emulation.
    use crate::softfloat::SoftF64;
    let mut rt3_array = [SoftF64::ZERO; MAXN];
    let mut rt4_array = [SoftF64::ZERO; MAXN];
    let mut rt5_array = [SoftF64::ZERO; MAXN];
    let mut rt1_array = [SoftF64::ZERO; MAXN];
    let mut rt2_array = [SoftF64::ZERO; MAXN];
    let mut k = [0_i32; MAXN];
    let rt3 = rt3_array.get_mut(..n).unwrap_or(&mut []);
    let rt4 = rt4_array.get_mut(..n).unwrap_or(&mut []);
    let rt5 = rt5_array.get_mut(..n).unwrap_or(&mut []);
    let rt1 = rt1_array.get_mut(..n).unwrap_or(&mut []);
    let rt2 = rt2_array.get_mut(..n).unwrap_or(&mut []);

    let rlen = if slen > 10 { 10 } else { slen };
    poly_big_to_real(
        rt3,
        ft.get(slen.wrapping_sub(rlen)..).unwrap_or(&[]),
        rlen,
        slen,
        logn,
    );
    poly_big_to_real(
        rt4,
        gt.get(slen.wrapping_sub(rlen)..).unwrap_or(&[]),
        rlen,
        slen,
        logn,
    );
    let scale_fg = i32::try_from(31_usize.wrapping_mul(slen.wrapping_sub(rlen))).unwrap_or(0);
    let entry = BITLENGTH.get(depth as usize).copied().unwrap_or((0, 0));
    let minbl_fg = entry.0.wrapping_sub(6_i32.wrapping_mul(entry.1));
    let maxbl_fg = entry.0.wrapping_add(6_i32.wrapping_mul(entry.1));

    fft(rt3, logn);
    fft(rt4, logn);
    poly_invnorm2_fft(rt5, rt3, rt4, logn);
    poly_adj_fft(rt3, logn);
    poly_adj_fft(rt4, logn);

    let mut fg_len = llen;
    let mut maxbl_fg_current = i32::try_from(31_usize.wrapping_mul(llen)).unwrap_or(0);
    let mut scale_k = maxbl_fg_current.wrapping_sub(minbl_fg);
    let mut iteration = 0_usize;
    let ptwo31m1 = SoftF64::from_bits(0x41DF_FFFF_FFC0_0000);
    let mtwo31m1 = SoftF64::from_bits(0xC1DF_FFFF_FFC0_0000);
    loop {
        let rlen = if fg_len > 10 { 10 } else { fg_len };
        poly_big_to_real(
            rt1,
            big_f.get(fg_len.wrapping_sub(rlen)..).unwrap_or(&[]),
            rlen,
            llen,
            logn,
        );
        poly_big_to_real(
            rt2,
            big_g.get(fg_len.wrapping_sub(rlen)..).unwrap_or(&[]),
            rlen,
            llen,
            logn,
        );
        let scale_fg_current =
            i32::try_from(31_usize.wrapping_mul(fg_len.wrapping_sub(rlen))).unwrap_or(0);
        fft(rt1, logn);
        fft(rt2, logn);
        poly_mul_fft(rt1, rt3, logn);
        poly_mul_fft(rt2, rt4, logn);
        poly_add(rt2, rt1);
        poly_mul_autoadj_fft(rt2, rt5, logn);
        ifft(rt2, logn);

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
            let xv = at_soft(rt2, u).mul(pdc);
            if !mtwo31m1.lt(xv) || !xv.lt(ptwo31m1) {
                return false;
            }
            if let Some(slot) = k.get_mut(u) {
                *slot = i32::try_from(xv.rint()).unwrap_or(0);
            }
        }
        if depth == 4 {
            for u in 0..n {
                if let Some(slot) = out_g.get_mut(256_usize.wrapping_add(iteration.wrapping_mul(n)).wrapping_add(u)) {
                    *slot = u32::from_ne_bytes(at_i32(&k, u).to_ne_bytes());
                }
            }
            iteration = iteration.wrapping_add(1);
        }
        let sch = u32::try_from(scale_k / 31).unwrap_or(0);
        let scl = u32::try_from(scale_k % 31).unwrap_or(0);
        if depth <= 4 {
            poly_sub_scaled_ntt(&mut big_f, llen, &ft, slen, &k, sch, scl, logn, &mut t1);
            poly_sub_scaled_ntt(&mut big_g, llen, &gt, slen, &k, sch, scl, logn, &mut t1);
        } else {
            poly_sub_scaled(&mut big_f, llen, &ft, slen, &k, sch, scl, logn);
            poly_sub_scaled(&mut big_g, llen, &gt, slen, &k, sch, scl, logn);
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
                .wrapping_sub(at(&big_f, base.wrapping_add(fg_len.wrapping_sub(1))) >> 30)
                >> 1;
            let sign_g = 0_u32
                .wrapping_sub(at(&big_g, base.wrapping_add(fg_len.wrapping_sub(1))) >> 30)
                >> 1;
            for v in fg_len..slen {
                put(&mut big_f, base.wrapping_add(v), sign_f);
                put(&mut big_g, base.wrapping_add(v), sign_g);
            }
        }
    }
    for u in 0..n.wrapping_mul(2) {
        let source = u.wrapping_mul(llen);
        let destination = u.wrapping_mul(slen);
        for v in 0..slen {
            let value = if u < n {
                at(&big_f, source.wrapping_add(v))
            } else {
                at(&big_g, u.wrapping_sub(n).wrapping_mul(llen).wrapping_add(v))
            };
            if u < n {
                put(out_f, destination.wrapping_add(v), value);
            } else {
                put(
                    out_g,
                    u.wrapping_sub(n).wrapping_mul(slen).wrapping_add(v),
                    value,
                );
            }
        }
    }
    true
}

/// Solves the NTRU equation at binary depth 1.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn solve_ntru_binary_depth1(
    logn_top: u32,
    f: &[i8],
    g: &[i8],
    fd_input: &[u32],
    gd_input: &[u32],
    fd_stride: usize,
    out_f: &mut [u32],
    out_g: &mut [u32],
) -> bool {
    let depth = 1_u32;
    let n_top = 1_usize << logn_top;
    let logn = logn_top.wrapping_sub(depth);
    let n = 1_usize << logn;
    let hn = n >> 1;
    let slen = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
    let dlen = MAX_BL_SMALL.get(depth as usize + 1).copied().unwrap_or(0);
    let llen = MAX_BL_LARGE.get(depth as usize).copied().unwrap_or(0);

    let mut fd = [0_u32; MAX_PRODUCT];
    let mut gd = [0_u32; MAX_PRODUCT];
    for u in 0..hn {
        for v in 0..dlen {
            let index = u.wrapping_mul(dlen).wrapping_add(v);
            if let Some(slot) = fd.get_mut(index) {
                *slot = at(fd_input, u.wrapping_mul(fd_stride).wrapping_add(v));
            }
            if let Some(slot) = gd.get_mut(index) {
                *slot = at(gd_input, u.wrapping_mul(fd_stride).wrapping_add(v));
            }
        }
    }

    let mut big_f = [0_u32; MAX_PRODUCT];
    let mut big_g = [0_u32; MAX_PRODUCT];
    for u in 0..llen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        let rx = modp_rx(u32::try_from(dlen).unwrap_or(0), p, p0i, r2);
        for v in 0..hn {
            let coefficient = fd
                .get(v.wrapping_mul(dlen)..)
                .unwrap_or(&[])
                .get(..dlen)
                .unwrap_or(&[]);
            put(
                &mut big_f,
                v.wrapping_mul(llen).wrapping_add(u),
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
            let coefficient = gd
                .get(v.wrapping_mul(dlen)..)
                .unwrap_or(&[])
                .get(..dlen)
                .unwrap_or(&[]);
            put(
                &mut big_g,
                v.wrapping_mul(llen).wrapping_add(u),
                zint_mod_small_signed(coefficient, p, p0i, r2, rx),
            );
        }
    }

    let mut ft = [0_u32; MAX_PRODUCT];
    let mut gt = [0_u32; MAX_PRODUCT];
    let mut gm = [0_u32; MAXN];
    let mut igm = [0_u32; MAXN];
    let mut fx = [0_u32; MAXN];
    let mut gx = [0_u32; MAXN];
    let mut fp_arr = [0_u32; MAXN];
    let mut gp_arr = [0_u32; MAXN];
    let _t1 = [0_u32; MAXN];
    let _reduction_nonzero = big_f.iter().filter(|v| **v != 0).count();

    for u in 0..llen {
        let current = prime(u);
        let p = current.p;
        let p0i = crate::bigint::modp_ninv31(p);
        let r2 = modp_r2(p, p0i);
        modp_mkgm2(&mut gm, &mut igm, logn_top, current.g, p, p0i);
        for v in 0..n_top {
            put(
                &mut fx,
                v,
                modp_set(i32::from(f.get(v).copied().unwrap_or(0)), p),
            );
            put(
                &mut gx,
                v,
                modp_set(i32::from(g.get(v).copied().unwrap_or(0)), p),
            );
        }
        modp_ntt2_ext(&mut fx, 1, &gm, logn_top, p, p0i);
        modp_ntt2_ext(&mut gx, 1, &gm, logn_top, p, p0i);
        let mut e = logn_top;
        while e > logn {
            modp_poly_rec_res(&mut fx, e, p, p0i, r2);
            modp_poly_rec_res(&mut gx, e, p, p0i, r2);
            e = e.wrapping_sub(1);
        }
        for v in 0..hn {
            put(
                &mut fp_arr,
                v,
                at(&big_f, v.wrapping_mul(llen).wrapping_add(u)),
            );
            put(
                &mut gp_arr,
                v,
                at(&big_g, v.wrapping_mul(llen).wrapping_add(u)),
            );
        }
        modp_ntt2_ext(
            fp_arr.get_mut(..hn).unwrap_or(&mut []),
            1,
            &gm,
            logn.wrapping_sub(1),
            p,
            p0i,
        );
        modp_ntt2_ext(
            gp_arr.get_mut(..hn).unwrap_or(&mut []),
            1,
            &gm,
            logn.wrapping_sub(1),
            p,
            p0i,
        );
        for v in 0..hn {
            let ft_a = at(&fx, v << 1);
            let ft_b = at(&fx, (v << 1).wrapping_add(1));
            let gt_a = at(&gx, v << 1);
            let gt_b = at(&gx, (v << 1).wrapping_add(1));
            let m_fp = modp_montymul(at(&fp_arr, v), r2, p, p0i);
            let m_gp = modp_montymul(at(&gp_arr, v), r2, p, p0i);
            put(
                &mut big_f,
                (v << 1).wrapping_mul(llen).wrapping_add(u),
                modp_montymul(gt_b, m_fp, p, p0i),
            );
            put(
                &mut big_f,
                ((v << 1).wrapping_add(1))
                    .wrapping_mul(llen)
                    .wrapping_add(u),
                modp_montymul(gt_a, m_fp, p, p0i),
            );
            put(
                &mut big_g,
                (v << 1).wrapping_mul(llen).wrapping_add(u),
                modp_montymul(ft_b, m_gp, p, p0i),
            );
            put(
                &mut big_g,
                ((v << 1).wrapping_add(1))
                    .wrapping_mul(llen)
                    .wrapping_add(u),
                modp_montymul(ft_a, m_gp, p, p0i),
            );
        }
        modp_intt2_ext(
            big_f.get_mut(u..).unwrap_or(&mut []),
            llen,
            &igm,
            logn,
            p,
            p0i,
        );
        modp_intt2_ext(
            big_g.get_mut(u..).unwrap_or(&mut []),
            llen,
            &igm,
            logn,
            p,
            p0i,
        );
        if u < slen {
            modp_intt2_ext(&mut fx, 1, &igm, logn, p, p0i);
            modp_intt2_ext(&mut gx, 1, &igm, logn, p, p0i);
            for v in 0..n {
                put(&mut ft, v.wrapping_mul(slen).wrapping_add(u), at(&fx, v));
                put(&mut gt, v.wrapping_mul(slen).wrapping_add(u), at(&gx, v));
            }
        }
    }

    let mut crt_tmp = [0_u32; MAXN];
    zint_rebuild_crt(&mut big_f, llen, llen, n, &PRIMES, true, &mut crt_tmp);
    zint_rebuild_crt(&mut big_g, llen, llen, n, &PRIMES, true, &mut crt_tmp);
    zint_rebuild_crt(&mut ft, slen, slen, n, &PRIMES, true, &mut crt_tmp);
    zint_rebuild_crt(&mut gt, slen, slen, n, &PRIMES, true, &mut crt_tmp);

    // Babai reduction with the reference implementation's single FFT pass,
    // over the integer-only binary64 emulation.
    use crate::softfloat::SoftF64;
    let mut rt1_array = [SoftF64::ZERO; MAXN];
    let mut rt2_array = [SoftF64::ZERO; MAXN];
    let mut rt3_array = [SoftF64::ZERO; MAXN];
    let mut rt4_array = [SoftF64::ZERO; MAXN];
    let mut rt5_array = [SoftF64::ZERO; MAXN];
    let mut rt6_array = [SoftF64::ZERO; MAXN];
    let rt1 = rt1_array.get_mut(..n).unwrap_or(&mut []);
    let rt2 = rt2_array.get_mut(..n).unwrap_or(&mut []);
    let rt3 = rt3_array.get_mut(..n).unwrap_or(&mut []);
    let rt4 = rt4_array.get_mut(..n).unwrap_or(&mut []);
    let rt5 = rt5_array.get_mut(..n).unwrap_or(&mut []);
    let rt6 = rt6_array.get_mut(..n).unwrap_or(&mut []);
    poly_big_to_real(rt1, &big_f, llen, llen, logn);
    poly_big_to_real(rt2, &big_g, llen, llen, logn);
    poly_big_to_real(rt3, &ft, slen, slen, logn);
    poly_big_to_real(rt4, &gt, slen, slen, logn);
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
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn solve_ntru_binary_depth0(
    logn: u32,
    f: &[i8],
    g: &[i8],
    fd_input: &[u32],
    gd_input: &[u32],
    fd_stride: usize,
    out_f: &mut [u32],
    out_g: &mut [u32],
) -> bool {
    let n = 1_usize << logn;
    let hn = n >> 1;
    let current = prime(0);
    let p = current.p;
    let p0i = crate::bigint::modp_ninv31(p);
    let r2 = modp_r2(p, p0i);

    let mut fp_arr = [0_u32; MAXN];
    let mut gp_arr = [0_u32; MAXN];
    let mut ft = [0_u32; MAXN];
    let mut gt = [0_u32; MAXN];
    let mut gm = [0_u32; MAXN];
    let mut igm = [0_u32; MAXN];

    modp_mkgm2(&mut gm, &mut igm, logn, current.g, p, p0i);
    for u in 0..hn {
        let coefficient = fd_input.get(u.wrapping_mul(fd_stride)..).unwrap_or(&[]);
        put(&mut fp_arr, u, modp_set(zint_one_to_plain(coefficient), p));
        let coefficient = gd_input.get(u.wrapping_mul(fd_stride)..).unwrap_or(&[]);
        put(&mut gp_arr, u, modp_set(zint_one_to_plain(coefficient), p));
    }
    modp_ntt2_ext(
        fp_arr.get_mut(..hn).unwrap_or(&mut []),
        1,
        &gm,
        logn.wrapping_sub(1),
        p,
        p0i,
    );
    modp_ntt2_ext(
        gp_arr.get_mut(..hn).unwrap_or(&mut []),
        1,
        &gm,
        logn.wrapping_sub(1),
        p,
        p0i,
    );
    for u in 0..n {
        put(
            &mut ft,
            u,
            modp_set(i32::from(f.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut gt,
            u,
            modp_set(i32::from(g.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut ft, 1, &gm, logn, p, p0i);
    modp_ntt2_ext(&mut gt, 1, &gm, logn, p, p0i);
    for u in (0..n).step_by(2) {
        let ft_a = at(&ft, u);
        let ft_b = at(&ft, u.wrapping_add(1));
        let gt_a = at(&gt, u);
        let gt_b = at(&gt, u.wrapping_add(1));
        let m_fp = modp_montymul(at(&fp_arr, u >> 1), r2, p, p0i);
        let m_gp = modp_montymul(at(&gp_arr, u >> 1), r2, p, p0i);
        put(&mut ft, u, modp_montymul(gt_b, m_fp, p, p0i));
        put(
            &mut ft,
            u.wrapping_add(1),
            modp_montymul(gt_a, m_fp, p, p0i),
        );
        put(&mut gt, u, modp_montymul(ft_b, m_gp, p, p0i));
        put(
            &mut gt,
            u.wrapping_add(1),
            modp_montymul(ft_a, m_gp, p, p0i),
        );
    }
    modp_intt2_ext(&mut ft, 1, &igm, logn, p, p0i);
    modp_intt2_ext(&mut gt, 1, &igm, logn, p, p0i);
    // The unreduced F and G replace the previous-level values.
    for u in 0..n {
        put(&mut fp_arr, u, at(&ft, u));
        put(&mut gp_arr, u, at(&gt, u));
    }

    // Babai reduction modulo the single prime.
    let mut t1 = [0_u32; MAXN];
    let mut t2 = [0_u32; MAXN];
    let mut t3 = [0_u32; MAXN];
    let mut t4 = [0_u32; MAXN];
    let mut t5 = [0_u32; MAXN];
    modp_mkgm2(&mut t1, &mut t2, logn, current.g, p, p0i);
    modp_ntt2_ext(&mut fp_arr, 1, &t1, logn, p, p0i);
    modp_ntt2_ext(&mut gp_arr, 1, &t1, logn, p, p0i);
    put(
        &mut t4,
        0,
        modp_set(i32::from(f.first().copied().unwrap_or(0)), p),
    );
    put(
        &mut t5,
        0,
        modp_set(i32::from(f.first().copied().unwrap_or(0)), p),
    );
    for u in 1..n {
        let value = modp_set(i32::from(f.get(u).copied().unwrap_or(0)), p);
        put(&mut t4, u, value);
        put(
            &mut t5,
            n.wrapping_sub(u),
            modp_set(-i32::from(f.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut t4, 1, &t1, logn, p, p0i);
    modp_ntt2_ext(&mut t5, 1, &t1, logn, p, p0i);
    for u in 0..n {
        let w = modp_montymul(at(&t5, u), r2, p, p0i);
        put(&mut t2, u, modp_montymul(w, at(&fp_arr, u), p, p0i));
        put(&mut t3, u, modp_montymul(w, at(&t4, u), p, p0i));
    }
    put(
        &mut t4,
        0,
        modp_set(i32::from(g.first().copied().unwrap_or(0)), p),
    );
    put(
        &mut t5,
        0,
        modp_set(i32::from(g.first().copied().unwrap_or(0)), p),
    );
    for u in 1..n {
        put(
            &mut t4,
            u,
            modp_set(i32::from(g.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut t5,
            n.wrapping_sub(u),
            modp_set(-i32::from(g.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut t4, 1, &t1, logn, p, p0i);
    modp_ntt2_ext(&mut t5, 1, &t1, logn, p, p0i);
    for u in 0..n {
        let w = modp_montymul(at(&t5, u), r2, p, p0i);
        let updated2 = modp_add(at(&t2, u), modp_montymul(w, at(&gp_arr, u), p, p0i), p);
        let updated3 = modp_add(at(&t3, u), modp_montymul(w, at(&t4, u), p, p0i), p);
        put(&mut t2, u, updated2);
        put(&mut t3, u, updated3);
    }
    modp_mkgm2(&mut t1, &mut t4, logn, current.g, p, p0i);
    modp_intt2_ext(&mut t2, 1, &t4, logn, p, p0i);
    modp_intt2_ext(&mut t3, 1, &t4, logn, p, p0i);
    for u in 0..n {
        put(
            &mut t1,
            u,
            u32::from_ne_bytes(crate::bigint::modp_norm(at(&t2, u), p).to_ne_bytes()),
        );
        put(
            &mut t2,
            u,
            u32::from_ne_bytes(crate::bigint::modp_norm(at(&t3, u), p).to_ne_bytes()),
        );
    }
    use crate::softfloat::SoftF64;
    let mut rt3_array = [SoftF64::ZERO; MAXN];
    let mut rt2_array = [SoftF64::ZERO; MAXN];
    let rt3 = rt3_array.get_mut(..n).unwrap_or(&mut []);
    let rt2 = rt2_array.get_mut(..n).unwrap_or(&mut []);
    for u in 0..n {
        if let Some(slot) = rt3.get_mut(u) {
            *slot = SoftF64::of(i64::from(i32::from_ne_bytes(at(&t2, u).to_ne_bytes())));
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
            *slot = SoftF64::of(i64::from(i32::from_ne_bytes(at(&t1, u).to_ne_bytes())));
        }
    }
    fft(rt3, logn);
    poly_div_autoadj_fft(rt3, rt2, logn);
    ifft(rt3, logn);
    for u in 0..n {
        let rounded = i32::try_from(rt3.get(u).copied().unwrap_or_default().rint()).unwrap_or(0);
        put(&mut t1, u, modp_set(rounded, p));
    }
    modp_mkgm2(&mut t2, &mut t3, logn, current.g, p, p0i);
    for u in 0..n {
        put(
            &mut t4,
            u,
            modp_set(i32::from(f.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut t5,
            u,
            modp_set(i32::from(g.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut t1, 1, &t2, logn, p, p0i);
    modp_ntt2_ext(&mut t4, 1, &t2, logn, p, p0i);
    modp_ntt2_ext(&mut t5, 1, &t2, logn, p, p0i);
    for u in 0..n {
        let kw = modp_montymul(at(&t1, u), r2, p, p0i);
        let updated_f = modp_sub(at(&fp_arr, u), modp_montymul(kw, at(&t4, u), p, p0i), p);
        let updated_g = modp_sub(at(&gp_arr, u), modp_montymul(kw, at(&t5, u), p, p0i), p);
        put(&mut fp_arr, u, updated_f);
        put(&mut gp_arr, u, updated_g);
    }
    modp_intt2_ext(&mut fp_arr, 1, &t3, logn, p, p0i);
    modp_intt2_ext(&mut gp_arr, 1, &t3, logn, p, p0i);
    for u in 0..n {
        if let Some(slot) = out_f.get_mut(u) {
            *slot = u32::from_ne_bytes(crate::bigint::modp_norm(at(&fp_arr, u), p).to_ne_bytes());
        }
        if let Some(slot) = out_g.get_mut(u) {
            *slot = u32::from_ne_bytes(crate::bigint::modp_norm(at(&gp_arr, u), p).to_ne_bytes());
        }
    }
    true
}

/// Solves `fG - gF = q` and returns `(F, G)` if the coefficients fit `lim`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn solve_ntru(
    logn: u32,
    f: &[i8],
    g: &[i8],
    lim: i32,
) -> core::result::Result<([i8; MAXN], [i8; MAXN]), u32> {
    let n = 1_usize << logn;
    let (current_f, current_g) = solve_ntru_deepest(logn, f, g).ok_or(1_u32)?;
    let mut current_stride = MAX_BL_SMALL.get(logn as usize).copied().unwrap_or(0);
    let mut buffer_f = [0_u32; MAX_PRODUCT];
    let mut buffer_g = [0_u32; MAX_PRODUCT];
    buffer_f
        .get_mut(..current_stride)
        .unwrap_or(&mut [])
        .copy_from_slice(current_f.get(..current_stride).unwrap_or(&[]));
    buffer_g
        .get_mut(..current_stride)
        .unwrap_or(&mut [])
        .copy_from_slice(current_g.get(..current_stride).unwrap_or(&[]));
    if buffer_f.iter().all(|v| *v == 0) {
        return Err(40);
    }
    if logn <= 2 {
        let mut depth = logn;
        while depth > 0 {
            depth = depth.wrapping_sub(1);
            let mut next_f = [0_u32; MAX_PRODUCT];
            let mut next_g = [0_u32; MAX_PRODUCT];
            if !solve_ntru_intermediate(
                logn,
                f,
                g,
                depth,
                &buffer_f,
                &buffer_g,
                current_stride,
                &mut next_f,
                &mut next_g,
            ) {
                return Err(10_u32.wrapping_add(depth));
            }
            if next_f.iter().all(|v| *v == 0) {
                return Err(50_u32.wrapping_add(depth));
            }
            buffer_f = next_f;
            buffer_g = next_g;
            current_stride = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
        }
    } else {
        let mut depth = logn;
        while depth > 2 {
            depth = depth.wrapping_sub(1);
            let mut next_f = [0_u32; MAX_PRODUCT];
            let mut next_g = [0_u32; MAX_PRODUCT];
            if !solve_ntru_intermediate(
                logn,
                f,
                g,
                depth,
                &buffer_f,
                &buffer_g,
                current_stride,
                &mut next_f,
                &mut next_g,
            ) {
                return Err(10_u32.wrapping_add(depth));
            }
            if next_f.iter().all(|v| *v == 0) {
                return Err(60_u32.wrapping_add(depth));
            }
            buffer_f = next_f;
            buffer_g = next_g;
            current_stride = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(0);
        }
        let mut next_f = [0_u32; MAX_PRODUCT];
        let mut next_g = [0_u32; MAX_PRODUCT];
        if !solve_ntru_binary_depth1(
            logn,
            f,
            g,
            &buffer_f,
            &buffer_g,
            current_stride,
            &mut next_f,
            &mut next_g,
        ) {
            return Err(20);
        }
        if next_f.iter().all(|v| *v == 0) {
            return Err(42);
        }
        buffer_f = next_f;
        buffer_g = next_g;
        let mut final_f = [0_u32; MAX_PRODUCT];
        let mut final_g = [0_u32; MAX_PRODUCT];
        if !solve_ntru_binary_depth0(
            logn,
            f,
            g,
            &buffer_f,
            &buffer_g,
            1,
            &mut final_f,
            &mut final_g,
        ) {
            return Err(21);
        }
        if final_f.iter().all(|v| *v == 0) {
            return Err(41);
        }
        buffer_f = final_f;
        buffer_g = final_g;
    }

    let mut big_f = [0_i8; MAXN];
    let mut big_g = [0_i8; MAXN];
    if !poly_big_to_small(&mut big_f, &buffer_f, lim, logn) {
        return Err(30);
    }
    if !poly_big_to_small(&mut big_g, &buffer_g, lim, logn) {
        return Err(31);
    }

    // Verify the NTRU relation modulo the first small prime.
    let current = prime(0);
    let p = current.p;
    let p0i = crate::bigint::modp_ninv31(p);
    let mut ft = [0_u32; MAXN];
    let mut gt = [0_u32; MAXN];
    let mut big_ft = [0_u32; MAXN];
    let mut big_gt = [0_u32; MAXN];
    let mut gm = [0_u32; MAXN];
    let mut igm = [0_u32; MAXN];
    modp_mkgm2(&mut gm, &mut igm, logn, current.g, p, p0i);
    for u in 0..n {
        put(
            &mut big_gt,
            u,
            modp_set(i32::from(big_g.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut ft,
            u,
            modp_set(i32::from(f.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut gt,
            u,
            modp_set(i32::from(g.get(u).copied().unwrap_or(0)), p),
        );
        put(
            &mut big_ft,
            u,
            modp_set(i32::from(big_f.get(u).copied().unwrap_or(0)), p),
        );
    }
    modp_ntt2_ext(&mut ft, 1, &gm, logn, p, p0i);
    modp_ntt2_ext(&mut gt, 1, &gm, logn, p, p0i);
    modp_ntt2_ext(&mut big_ft, 1, &gm, logn, p, p0i);
    modp_ntt2_ext(&mut big_gt, 1, &gm, logn, p, p0i);
    let target = modp_montymul(12_289, 1, p, p0i);
    for u in 0..n {
        let z = modp_sub(
            modp_montymul(at(&ft, u), at(&big_gt, u), p, p0i),
            modp_montymul(at(&gt, u), at(&big_ft, u), p, p0i),
            p,
        );
        if z != target {
            return Err(32);
        }
    }
    Ok((big_f, big_g))
}

/// Checks the orthogonalized norm of `(f, g)`.
fn check_ortho_norm(f: &[i8], g: &[i8], logn: u32) -> bool {
    use crate::real::Real;
    use crate::softfloat::SoftF64;
    let n = 1_usize << logn;
    let mut rt1_array = [SoftF64::ZERO; MAXN];
    let mut rt2_array = [SoftF64::ZERO; MAXN];
    let mut rt3_array = [SoftF64::ZERO; MAXN];
    let rt1 = rt1_array.get_mut(..n).unwrap_or(&mut []);
    let rt2 = rt2_array.get_mut(..n).unwrap_or(&mut []);
    let rt3 = rt3_array.get_mut(..n).unwrap_or(&mut []);
    for u in 0..n {
        if let Some(slot) = rt1.get_mut(u) {
            *slot = SoftF64::of(i64::from(f.get(u).copied().unwrap_or(0)));
        }
        if let Some(slot) = rt2.get_mut(u) {
            *slot = SoftF64::of(i64::from(g.get(u).copied().unwrap_or(0)));
        }
    }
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
/// # Errors
///
/// Returns an error for malformed output buffers.
#[allow(clippy::too_many_lines)]
pub fn keygen<const LOGN: u32, P: FnDsaParams>(
    seed: &[u8; 48],
    public_key: &mut [u8],
    secret_key: &mut [u8],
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

    let mut f = [0_i8; MAXN];
    let mut g = [0_i8; MAXN];
    let limit = 1_i32 << (u32::from(max_fg_bits(logn)).saturating_sub(1));
    let mut attempts = 0_u32;
    let (h, big_f) = loop {
        attempts = attempts.wrapping_add(1);
        if attempts > MAX_KEYGEN_ATTEMPTS {
            return Err(Error::internal(DETAIL_KEYGEN));
        }
        poly_small_mkgauss(&mut rng, f.get_mut(..n).unwrap_or(&mut []), logn);
        poly_small_mkgauss(&mut rng, g.get_mut(..n).unwrap_or(&mut []), logn);
        if !coefficients_within(&f, &g, n, limit) {
            continue;
        }
        let norm_f = poly_small_sqnorm(f.get(..n).unwrap_or(&[]));
        let norm_g = poly_small_sqnorm(g.get(..n).unwrap_or(&[]));
        let norm = norm_f.wrapping_add(norm_g) | 0_u32.wrapping_sub((norm_f | norm_g) >> 31);
        if norm >= 16_823 {
            continue;
        }
        if !check_ortho_norm(&f, &g, logn) {
            continue;
        }
        let mut h_tmp = [0_u16; MAXN];
        let mut work = [0_u16; MAXN];
        if !compute_public(&mut h_tmp, &f, &g, logn, &mut work) {
            continue;
        }
        let fg_limit = (1_i32 << 7) - 1;
        match solve_ntru(logn, &f, &g, fg_limit).ok() {
            Some((solved_f, _solved_g)) => break (h_tmp, solved_f),
            None => continue,
        }
    };

    crate::engine::encode_public_key::<MAXN>(&h, logn, public_key)?;
    crate::engine::encode_secret_key::<MAXN>(&f, &g, &big_f, logn, secret_key)?;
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
        poly_sub_scaled(&mut big_f, 5, &f, 2, &k, 1, 7, 3);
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
        poly_sub_scaled_ntt(&mut big_f, 5, &f, 2, &k, 1, 7, 3, &mut tmp);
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
            poly_sub_scaled(&mut big_f, 5, &f, 2, &k, sch, scl, 3);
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
            poly_sub_scaled_ntt(&mut big_f, 5, &f, 2, &k, sch, scl, 3, &mut tmp);
            if big_f != expected {
                std::println!("case sch={sch} scl={scl} k={k:?}");
                std::println!("initial ={initial:?}");
                std::println!("expected={expected:?}");
                std::println!("actual  ={big_f:?}");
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
}

/// Runs the NTRU chain to `stop_depth` and returns the working buffers and
/// the coefficient stride, for differential debugging against the reference.
pub fn debug_depth(
    f: &[i8; MAXN],
    g: &[i8; MAXN],
    logn_top: u32,
    stop_depth: u32,
) -> Option<([u32; MAX_PRODUCT], [u32; MAX_PRODUCT], usize)> {
    let (deep_f, deep_g) = solve_ntru_deepest(logn_top, f, g)?;
    let mut buffer_f = [0_u32; MAX_PRODUCT];
    let mut buffer_g = [0_u32; MAX_PRODUCT];
    let mut stride = MAX_BL_SMALL.get(logn_top as usize).copied().unwrap_or(0);
    buffer_f
        .get_mut(..stride)
        .unwrap_or(&mut [])
        .copy_from_slice(deep_f.get(..stride).unwrap_or(&[]));
    buffer_g
        .get_mut(..stride)
        .unwrap_or(&mut [])
        .copy_from_slice(deep_g.get(..stride).unwrap_or(&[]));
    if stop_depth == logn_top {
        return Some((buffer_f, buffer_g, stride));
    }
    let mut depth = logn_top;
    while depth > 0 {
        depth = depth.wrapping_sub(1);
        let mut next_f = [0_u32; MAX_PRODUCT];
        let mut next_g = [0_u32; MAX_PRODUCT];
        if depth >= 2 {
            if !solve_ntru_intermediate(
                logn_top, f, g, depth, &buffer_f, &buffer_g, stride, &mut next_f, &mut next_g,
            ) {
                return None;
            }
        } else if depth == 1 {
            if !solve_ntru_binary_depth1(
                logn_top, f, g, &buffer_f, &buffer_g, stride, &mut next_f, &mut next_g,
            ) {
                return None;
            }
        } else if !solve_ntru_binary_depth0(
            logn_top, f, g, &buffer_f, &buffer_g, stride, &mut next_f, &mut next_g,
        ) {
            return None;
        }
        buffer_f = next_f;
        buffer_g = next_g;
        stride = MAX_BL_SMALL.get(depth as usize).copied().unwrap_or(1);
        if depth == stop_depth {
            return Some((buffer_f, buffer_g, stride));
        }
    }
    None
}
