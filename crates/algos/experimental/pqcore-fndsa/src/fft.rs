//! FFT and polynomial operations over an integer-only real type.
//!
//! This is a direct port of the Falcon v1.2 split FFT. The layout is the one
//! described in the specification: the FFT of a real polynomial of degree
//! `N` is stored as `N/2` complex values in bit-reversed order, with the real
//! parts in slots `0..N/2` and the imaginary parts in slots `N/2..N`.
//!
//! The code is generic over [`Real`]: signing uses fixed point
//! ([`crate::fp::Fp`]) and key generation uses the integer-only binary64
//! emulation ([`crate::softfloat::SoftF64`]).

use crate::real::Real;

/// Reads coefficient `index`, or zero when out of range.
fn at<R: Real>(values: &[R], index: usize) -> R {
    values.get(index).copied().unwrap_or_default()
}

/// Writes coefficient `index`, ignoring out-of-range writes.
fn put<R: Real>(values: &mut [R], index: usize, value: R) {
    if let Some(slot) = values.get_mut(index) {
        *slot = value;
    }
}

/// Complex addition.
fn fpc_add<R: Real>(a_re: R, a_im: R, b_re: R, b_im: R) -> (R, R) {
    (a_re.radd(b_re), a_im.radd(b_im))
}

/// Complex subtraction.
fn fpc_sub<R: Real>(a_re: R, a_im: R, b_re: R, b_im: R) -> (R, R) {
    (a_re.rsub(b_re), a_im.rsub(b_im))
}

/// Complex multiplication.
fn fpc_mul<R: Real>(a_re: R, a_im: R, b_re: R, b_im: R) -> (R, R) {
    let real = a_re.rmul(b_re).rsub(a_im.rmul(b_im));
    let imag = a_re.rmul(b_im).radd(a_im.rmul(b_re));
    (real, imag)
}

/// Complex division.
fn fpc_div<R: Real>(a_re: R, a_im: R, b_re: R, b_im: R) -> (R, R) {
    let denominator = b_re.rmul(b_re).radd(b_im.rmul(b_im));
    let inverse = R::one().rdiv(denominator);
    let scaled_re = b_re.rmul(inverse);
    let scaled_im = b_im.rneg().rmul(inverse);
    fpc_mul(a_re, a_im, scaled_re, scaled_im)
}

/// In-place forward FFT of a real polynomial.
///
/// `values.len()` must be `2^logn`.
pub fn fft<R: Real>(values: &mut [R], logn: u32) {
    let n = values.len();
    if n == 0 || !n.is_power_of_two() {
        return;
    }
    let hn = n >> 1;
    let mut t = hn;
    let mut level = 1_u32;
    let mut m = 2_usize;
    while level < logn {
        let ht = t >> 1;
        let hm = m >> 1;
        let mut i1 = 0_usize;
        let mut j1 = 0_usize;
        while i1 < hm {
            let s_re = R::gm(m.wrapping_add(i1).wrapping_mul(2));
            let s_im = R::gm(m.wrapping_add(i1).wrapping_mul(2).wrapping_add(1));
            let j2 = j1.wrapping_add(ht);
            let mut j = j1;
            while j < j2 {
                let x_re = at(values, j);
                let x_im = at(values, j.wrapping_add(hn));
                let y_re = at(values, j.wrapping_add(ht));
                let y_im = at(values, j.wrapping_add(ht).wrapping_add(hn));
                let (y_re, y_im) = fpc_mul(y_re, y_im, s_re, s_im);
                let (sum_re, sum_im) = fpc_add(x_re, x_im, y_re, y_im);
                put(values, j, sum_re);
                put(values, j.wrapping_add(hn), sum_im);
                let (diff_re, diff_im) = fpc_sub(x_re, x_im, y_re, y_im);
                put(values, j.wrapping_add(ht), diff_re);
                put(values, j.wrapping_add(ht).wrapping_add(hn), diff_im);
                j = j.wrapping_add(1);
            }
            i1 = i1.wrapping_add(1);
            j1 = j1.wrapping_add(t);
        }
        t = ht;
        level = level.wrapping_add(1);
        m = m.wrapping_shl(1);
    }
}

/// In-place inverse FFT, producing a real polynomial scaled by `2/N`.
///
/// `values.len()` must be `2^logn`.
pub fn ifft<R: Real>(values: &mut [R], logn: u32) {
    let n = values.len();
    if n == 0 || !n.is_power_of_two() {
        return;
    }
    let hn = n >> 1;
    let mut t = 1_usize;
    let mut m = n;
    let mut level = logn;
    while level > 1 {
        let hm = m >> 1;
        let dt = t << 1;
        let mut i1 = 0_usize;
        let mut j1 = 0_usize;
        while j1 < hn {
            let s_re = R::gm(hm.wrapping_add(i1).wrapping_mul(2));
            let s_im = R::gm(hm.wrapping_add(i1).wrapping_mul(2).wrapping_add(1)).rneg();
            let j2 = j1.wrapping_add(t);
            let mut j = j1;
            while j < j2 {
                let x_re = at(values, j);
                let x_im = at(values, j.wrapping_add(hn));
                let y_re = at(values, j.wrapping_add(t));
                let y_im = at(values, j.wrapping_add(t).wrapping_add(hn));
                let (sum_re, sum_im) = fpc_add(x_re, x_im, y_re, y_im);
                put(values, j, sum_re);
                put(values, j.wrapping_add(hn), sum_im);
                let (diff_re, diff_im) = fpc_sub(x_re, x_im, y_re, y_im);
                let (prod_re, prod_im) = fpc_mul(diff_re, diff_im, s_re, s_im);
                put(values, j.wrapping_add(t), prod_re);
                put(values, j.wrapping_add(t).wrapping_add(hn), prod_im);
                j = j.wrapping_add(1);
            }
            i1 = i1.wrapping_add(1);
            j1 = j1.wrapping_add(dt);
        }
        t = dt;
        m = hm;
        level = level.wrapping_sub(1);
    }
    let ni = R::p2(logn as usize);
    for slot in values.iter_mut() {
        *slot = slot.rmul(ni);
    }
}

/// `a += b`.
pub fn poly_add<R: Real>(a: &mut [R], b: &[R]) {
    for (left, right) in a.iter_mut().zip(b.iter()) {
        *left = left.radd(*right);
    }
}

/// `a -= b`.
pub fn poly_sub<R: Real>(a: &mut [R], b: &[R]) {
    for (left, right) in a.iter_mut().zip(b.iter()) {
        *left = left.rsub(*right);
    }
}

/// `a = -a`.
pub fn poly_neg<R: Real>(a: &mut [R]) {
    for slot in a.iter_mut() {
        *slot = slot.rneg();
    }
}

/// Replaces `a` by its adjoint (negates imaginary parts).
pub fn poly_adj_fft<R: Real>(a: &mut [R], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for index in hn..n {
        if let Some(slot) = a.get_mut(index) {
            *slot = slot.rneg();
        }
    }
}

/// `a *= b` in FFT representation.
pub fn poly_mul_fft<R: Real>(a: &mut [R], b: &[R], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let a_re = at(a, u);
        let a_im = at(a, u.wrapping_add(hn));
        let b_re = at(b, u);
        let b_im = at(b, u.wrapping_add(hn));
        let (real, imag) = fpc_mul(a_re, a_im, b_re, b_im);
        put(a, u, real);
        put(a, u.wrapping_add(hn), imag);
    }
}

/// `a *= adj(b)` in FFT representation.
pub fn poly_muladj_fft<R: Real>(a: &mut [R], b: &[R], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let a_re = at(a, u);
        let a_im = at(a, u.wrapping_add(hn));
        let b_re = at(b, u);
        let b_im = at(b, u.wrapping_add(hn)).rneg();
        let (real, imag) = fpc_mul(a_re, a_im, b_re, b_im);
        put(a, u, real);
        put(a, u.wrapping_add(hn), imag);
    }
}

/// `a *= adj(a)` in FFT representation (result is auto-adjoint).
pub fn poly_mulselfadj_fft<R: Real>(a: &mut [R], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let a_re = at(a, u);
        let a_im = at(a, u.wrapping_add(hn));
        put(a, u, a_re.rmul(a_re).radd(a_im.rmul(a_im)));
        put(a, u.wrapping_add(hn), R::zero());
    }
}

/// `a *= x` for a real constant.
pub fn poly_mulconst<R: Real>(a: &mut [R], x: R) {
    for slot in a.iter_mut() {
        *slot = slot.rmul(x);
    }
}

/// `a /= b` in FFT representation.
pub fn poly_div_fft<R: Real>(a: &mut [R], b: &[R], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let a_re = at(a, u);
        let a_im = at(a, u.wrapping_add(hn));
        let b_re = at(b, u);
        let b_im = at(b, u.wrapping_add(hn));
        let (real, imag) = fpc_div(a_re, a_im, b_re, b_im);
        put(a, u, real);
        put(a, u.wrapping_add(hn), imag);
    }
}

/// `d = 1/(a*adj(a) + b*adj(b))`, auto-adjoint output in the first half.
pub fn poly_invnorm2_fft<R: Real>(d: &mut [R], a: &[R], b: &[R], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let a_re = at(a, u);
        let a_im = at(a, u.wrapping_add(hn));
        let b_re = at(b, u);
        let b_im = at(b, u.wrapping_add(hn));
        let sum = a_re
            .rmul(a_re)
            .radd(a_im.rmul(a_im))
            .radd(b_re.rmul(b_re).radd(b_im.rmul(b_im)));
        put(d, u, R::one().rdiv(sum));
    }
}

/// `d = F*adj(f) + G*adj(g)` in FFT representation.
pub fn poly_add_muladj_fft<R: Real>(
    d: &mut [R],
    large_f: &[R],
    large_g: &[R],
    f: &[R],
    g: &[R],
    logn: u32,
) {
    let n = large_f.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let f_re = at(f, u);
        let f_im = at(f, u.wrapping_add(hn)).rneg();
        let g_re = at(g, u);
        let g_im = at(g, u.wrapping_add(hn)).rneg();
        let big_f_re = at(large_f, u);
        let big_f_im = at(large_f, u.wrapping_add(hn));
        let big_g_re = at(large_g, u);
        let big_g_im = at(large_g, u.wrapping_add(hn));
        let (a_re, a_im) = fpc_mul(big_f_re, big_f_im, f_re, f_im);
        let (b_re, b_im) = fpc_mul(big_g_re, big_g_im, g_re, g_im);
        put(d, u, a_re.radd(b_re));
        put(d, u.wrapping_add(hn), a_im.radd(b_im));
    }
}

/// `a *= b` where `b` is auto-adjoint (only its first half is stored).
pub fn poly_mul_autoadj_fft<R: Real>(a: &mut [R], b: &[R], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let factor = at(b, u);
        let real = at(a, u).rmul(factor);
        let imag = at(a, u.wrapping_add(hn)).rmul(factor);
        put(a, u, real);
        put(a, u.wrapping_add(hn), imag);
    }
}

/// `a /= b` where `b` is auto-adjoint (only its first half is stored).
pub fn poly_div_autoadj_fft<R: Real>(a: &mut [R], b: &[R], logn: u32) {
    let n = a.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let inverse = R::one().rdiv(at(b, u));
        let real = at(a, u).rmul(inverse);
        let imag = at(a, u.wrapping_add(hn)).rmul(inverse);
        put(a, u, real);
        put(a, u.wrapping_add(hn), imag);
    }
}

/// In-place LDL decomposition of an auto-adjoint 2x2 matrix in FFT form.
pub fn poly_ldl_fft<R: Real>(g00: &[R], g01: &mut [R], g11: &mut [R], logn: u32) {
    let n = g00.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let g00_re = at(g00, u);
        let g00_im = at(g00, u.wrapping_add(hn));
        let g01_re = at(g01, u);
        let g01_im = at(g01, u.wrapping_add(hn));
        let g11_re = at(g11, u);
        let g11_im = at(g11, u.wrapping_add(hn));
        let (mu_re, mu_im) = fpc_div(g01_re, g01_im, g00_re, g00_im);
        let (prod_re, prod_im) = fpc_mul(mu_re, mu_im, g01_re, g01_im.rneg());
        let (d11_re, d11_im) = fpc_sub(g11_re, g11_im, prod_re, prod_im);
        put(g11, u, d11_re);
        put(g11, u.wrapping_add(hn), d11_im);
        put(g01, u, mu_re);
        put(g01, u.wrapping_add(hn), mu_im.rneg());
    }
}

/// LDL decomposition writing `d11` and `l10` separately.
pub fn poly_ldlmv_fft<R: Real>(
    d11: &mut [R],
    l10: &mut [R],
    g00: &[R],
    g01: &[R],
    g11: &[R],
    logn: u32,
) {
    let n = g00.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    for u in 0..hn {
        let g00_re = at(g00, u);
        let g00_im = at(g00, u.wrapping_add(hn));
        let g01_re = at(g01, u);
        let g01_im = at(g01, u.wrapping_add(hn));
        let g11_re = at(g11, u);
        let g11_im = at(g11, u.wrapping_add(hn));
        let (mu_re, mu_im) = fpc_div(g01_re, g01_im, g00_re, g00_im);
        let (prod_re, prod_im) = fpc_mul(mu_re, mu_im, g01_re, g01_im.rneg());
        let (d_re, d_im) = fpc_sub(g11_re, g11_im, prod_re, prod_im);
        put(d11, u, d_re);
        put(d11, u.wrapping_add(hn), d_im);
        put(l10, u, mu_re);
        put(l10, u.wrapping_add(hn), mu_im.rneg());
    }
}

/// Splits an FFT polynomial into its even and odd halves.
pub fn poly_split_fft<R: Real>(f0: &mut [R], f1: &mut [R], f: &[R], logn: u32) {
    let n = f.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    let qn = hn >> 1;
    put(f0, 0, at(f, 0));
    put(f1, 0, at(f, hn));
    for u in 0..qn {
        let a_re = at(f, u.wrapping_mul(2));
        let a_im = at(f, u.wrapping_mul(2).wrapping_add(hn));
        let b_re = at(f, u.wrapping_mul(2).wrapping_add(1));
        let b_im = at(f, u.wrapping_mul(2).wrapping_add(1).wrapping_add(hn));
        let (t_re, t_im) = fpc_add(a_re, a_im, b_re, b_im);
        put(f0, u, t_re.rhalf());
        put(f0, u.wrapping_add(qn), t_im.rhalf());
        let (t_re, t_im) = fpc_sub(a_re, a_im, b_re, b_im);
        let (m_re, m_im) = fpc_mul(
            t_re,
            t_im,
            R::gm(u.wrapping_add(hn).wrapping_mul(2)),
            R::gm(u.wrapping_add(hn).wrapping_mul(2).wrapping_add(1)).rneg(),
        );
        put(f1, u, m_re.rhalf());
        put(f1, u.wrapping_add(qn), m_im.rhalf());
    }
}

/// Merges two half-size FFT polynomials into one.
pub fn poly_merge_fft<R: Real>(f: &mut [R], f0: &[R], f1: &[R], logn: u32) {
    let n = f.len();
    if 1_usize.checked_shl(logn) != Some(n) {
        return;
    }
    let hn = n >> 1;
    let qn = hn >> 1;
    put(f, 0, at(f0, 0));
    put(f, hn, at(f1, 0));
    for u in 0..qn {
        let a_re = at(f0, u);
        let a_im = at(f0, u.wrapping_add(qn));
        let (b_re, b_im) = fpc_mul(
            at(f1, u),
            at(f1, u.wrapping_add(qn)),
            R::gm(u.wrapping_add(hn).wrapping_mul(2)),
            R::gm(u.wrapping_add(hn).wrapping_mul(2).wrapping_add(1)),
        );
        let (t_re, t_im) = fpc_add(a_re, a_im, b_re, b_im);
        put(f, u.wrapping_mul(2), t_re);
        put(f, u.wrapping_mul(2).wrapping_add(hn), t_im);
        let (t_re, t_im) = fpc_sub(a_re, a_im, b_re, b_im);
        put(f, u.wrapping_mul(2).wrapping_add(1), t_re);
        put(f, u.wrapping_mul(2).wrapping_add(1).wrapping_add(hn), t_im);
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing
    )]

    use super::*;
    use crate::fp::{Fp, fp_of};

    fn roundtrip(logn: u32) {
        let n = 1_usize << logn;
        let mut values = [0 as Fp; 1024];
        for (index, slot) in values.iter_mut().take(n).enumerate() {
            let value = (index as i64).wrapping_mul(37).wrapping_sub(1234);
            *slot = fp_of(value);
        }
        let original = values;
        let values = values.get_mut(..n).unwrap_or(&mut []);
        fft(values, logn);
        ifft(values, logn);
        for index in 0..n {
            let expected = original.get(index).copied().unwrap_or(0);
            let actual = values.get(index).copied().unwrap_or(0);
            let difference = actual.saturating_sub(expected).abs();
            assert!(
                difference <= 1_i128 << 40,
                "logn={logn} index={index} expected={expected} actual={actual}"
            );
        }
    }

    #[test]
    fn fft_roundtrip_all_degrees() {
        for logn in 1..=10_u32 {
            roundtrip(logn);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn soft_float_fft_matches_reference_bits() {
        use crate::softfloat::SoftF64;
        // Bit patterns produced by the Falcon v1.2 reference implementation
        // (hardware binary64) for the same inputs.
        let expected_fft: [u64; 16] = [
            13867908015376784556,
            4628987172871356296,
            4628333209131470285,
            4627534008764865231,
            4625548514621232130,
            4628715266469642930,
            4628906075627173544,
            13844366734552257927,
            4644601959450793402,
            13837873292137858816,
            4628316235618797972,
            13854227995313806206,
            4633885760913011879,
            13849030154351834774,
            4621824995101198080,
            13860727617613607140,
        ];
        let expected_ifft: [u64; 16] = [
            13850539179001249793,
            13848568854164275200,
            13844628204490326020,
            13835058055282163696,
            4617315517961601024,
            4622945017495814144,
            4626041242239631358,
            4628011567076605953,
            4629841154425225216,
            4630826316843712512,
            4631811479262199808,
            4632796641680687103,
            4633781804099174402,
            4634485491540951041,
            4634978072750194688,
            4635470653959438336,
        ];
        let expected_ldl: [u64; 16] = [
            13808854689060284268,
            13806834790594452512,
            13804049979355071012,
            13799101143019572078,
            4563960201006376736,
            4577210408705314005,
            4581271480963706536,
            4583810937974602700,
            13809280435553861390,
            13809171637099769564,
            13809065897461203881,
            13808963103093254038,
            13808863145668718334,
            13808765921793131367,
            13808671332737778043,
            13808579284189408672,
        ];
        let mut a = [SoftF64::ZERO; 16];
        for (index, slot) in a.iter_mut().enumerate() {
            *slot = SoftF64::of(index as i64 * 7 - 23);
        }
        fft(&mut a, 4);
        for (index, value) in a.iter().enumerate() {
            assert_eq!(value.to_bits(), expected_fft[index], "fft index {index}");
        }
        ifft(&mut a, 4);
        for (index, value) in a.iter().enumerate() {
            assert_eq!(value.to_bits(), expected_ifft[index], "ifft index {index}");
        }
        let mut g00 = [SoftF64::ZERO; 16];
        let mut g01 = [SoftF64::ZERO; 16];
        for index in 0..16 {
            g00[index] = SoftF64::of(100 + index as i64);
            g01[index] = SoftF64::of(index as i64 - 8);
        }
        poly_ldl_fft(&g00, &mut g01, &mut g00.clone(), 4);
        for (index, value) in g01.iter().enumerate() {
            assert_eq!(value.to_bits(), expected_ldl[index], "ldl index {index}");
        }
    }

    #[test]
    fn pointwise_multiplication_matches_convolution() {
        // (x + 2) * (x - 3) = x^2 - x - 6.
        let logn = 2_u32;
        let mut a = [0 as Fp; 4];
        let mut b = [0 as Fp; 4];
        a[0] = fp_of(2);
        a[1] = fp_of(1);
        b[0] = fp_of(-3);
        b[1] = fp_of(1);
        fft(&mut a, logn);
        fft(&mut b, logn);
        poly_mul_fft(&mut a, &b, logn);
        ifft(&mut a, logn);
        let expected = [fp_of(-6), fp_of(-1), fp_of(1), 0];
        for (actual, wanted) in a.iter().zip(expected.iter()) {
            assert!(
                actual.saturating_sub(*wanted).abs() <= 1_i128 << 32,
                "negacyclic product mismatch: {actual} vs {wanted}"
            );
        }
    }
}
