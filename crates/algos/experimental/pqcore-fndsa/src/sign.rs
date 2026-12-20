//! FN-DSA signature generation.
//!
//! This is a fixed-point port of the Falcon v1.2 `sign_dyn` path: the LDL
//! tree is recomputed from the private basis on every attempt, fast Fourier
//! sampling draws the lattice vector, and the candidate is accepted only if
//! its aggregate squared norm is within the standard's bound.
//!
//! All arithmetic is [`Fp`] fixed point (64 fractional bits) or integers.

use crate::fft::{
    fft, ifft, poly_add, poly_ldl_fft, poly_merge_fft, poly_mul_fft, poly_muladj_fft,
    poly_mulconst, poly_mulselfadj_fft, poly_neg, poly_split_fft, poly_sub,
};
use crate::fp::{Fp, ONE, fp_mul, fp_neg, fp_of, fp_rint, fp_sqrt};
use crate::ntt::{is_invertible, is_short_half};
use crate::prng::Prng;
use crate::sampler::{SamplerContext, sample};
use crate::tables::{INV_SIGMA, INVERSE_OF_Q};
use pqcore_types::{Error, Result};

/// Detail value for a signing failure.
pub const DETAIL_SIGN: u32 = 0x0F40;

/// Maximum number of signing attempts before returning an error.
///
/// The acceptance probability is close to one for valid keys; this bound only
/// prevents a non-terminating loop in a no-panic library.
const MAX_ATTEMPTS: u32 = 1 << 20;

fn at(values: &[Fp], index: usize) -> Fp {
    values.get(index).copied().unwrap_or(0)
}

fn copy_checked(destination: &mut [Fp], source: &[Fp], logn: u32, tag: u8) {
    assert_eq!(
        destination.len(),
        source.len(),
        "copy mismatch tag={tag} logn={logn} dst={} src={}",
        destination.len(),
        source.len()
    );
    destination.copy_from_slice(source);
}

fn put(values: &mut [Fp], index: usize, value: Fp) {
    if let Some(slot) = values.get_mut(index) {
        *slot = value;
    }
}

/// Size of an LDL tree for degree `2^logn`, in elements.
pub const fn ff_ldl_tree_size(logn: u32) -> usize {
    (logn as usize + 1) << logn
}

fn smallints_to_fp(destination: &mut [Fp], source: &[i8]) {
    for (slot, value) in destination.iter_mut().zip(source.iter()) {
        *slot = fp_of(i64::from(*value));
    }
}

/// Fast Fourier sampling with a dynamically rebuilt LDL tree.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn ff_sampling_dyntree(
    context: &mut SamplerContext,
    t0: &mut [Fp],
    t1: &mut [Fp],
    g00: &mut [Fp],
    g01: &mut [Fp],
    g11: &mut [Fp],
    orig_logn: u32,
    logn: u32,
    tmp: &mut [Fp],
) {
    if logn == 0 {
        let sigma_inverse = INV_SIGMA.get(orig_logn as usize).copied().unwrap_or(ONE);
        let leaf = fp_mul(fp_sqrt(at(g00, 0)), sigma_inverse);
        let z0 = sample(context, at(t0, 0), leaf);
        let z1 = sample(context, at(t1, 0), leaf);
        put(t0, 0, fp_of(i64::from(z0)));
        put(t1, 0, fp_of(i64::from(z1)));
        return;
    }
    let n = 1_usize << logn;
    let hn = n >> 1;
    // Normalize operand lengths: callers may hand over longer slices (the
    // reference implementation relies on pointer arithmetic and only reads
    // the first n elements at each level).
    let g00 = g00.get_mut(..n).unwrap_or(&mut []);
    let g01 = g01.get_mut(..n).unwrap_or(&mut []);
    let g11 = g11.get_mut(..n).unwrap_or(&mut []);
    let t0 = t0.get_mut(..n).unwrap_or(&mut []);
    let t1 = t1.get_mut(..n).unwrap_or(&mut []);
    let tmp = tmp.get_mut(..n.wrapping_mul(4)).unwrap_or(&mut []);
    poly_ldl_fft(g00, g01, g11, logn);

    // tmp[0..n] <- l10, then g01 <- [d00 half, d11 half].
    {
        let (left, right) = tmp.split_at_mut(hn);
        poly_split_fft(left, right, g00, logn);
    }
    g00.get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(tmp.get(..n).unwrap_or(&[]));
    {
        let (left, right) = tmp.split_at_mut(hn);
        poly_split_fft(left, right, g11, logn);
    }
    g11.get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(tmp.get(..n).unwrap_or(&[]));
    // Save l10 in tmp[0..n] before reusing tmp for the split of t1.
    // (g01 currently holds the old l10; move it to tmp.)
    {
        let (l10, rest) = tmp.split_at_mut(n);
        l10.copy_from_slice(g01.get(..n).unwrap_or(&[]));
        let _ = rest;
    }
    {
        let (g01_low, g01_high) = g01.split_at_mut(hn);
        copy_checked(g01_low, g00.get(..hn).unwrap_or(&[]), logn, 1);
        copy_checked(g01_high, g11.get(..hn).unwrap_or(&[]), logn, 2);
    }

    // First recursive call on the right subtree.
    {
        let (l10, rest) = tmp.split_at_mut(n);
        let _ = l10;
        let (z1, tail) = rest.split_at_mut(n);
        let (scratch, _) = tail.split_at_mut(n.wrapping_mul(2));
        let (z1_low, z1_high) = z1.split_at_mut(hn);
        poly_split_fft(z1_low, z1_high, t1, logn);
        let (g11_low, g11_high) = g11.split_at_mut(hn);
        let (_, g01_high) = g01.split_at_mut(hn);
        ff_sampling_dyntree(
            context,
            z1_low,
            z1_high,
            g11_low,
            g11_high,
            g01_high,
            orig_logn,
            logn - 1,
            scratch,
        );
    }

    // tb0 = t0 + (t1 - z1) * l10, with z1 merged into tmp[2n..3n].
    {
        let (l10, rest) = tmp.split_at_mut(n);
        let (z1, rest) = rest.split_at_mut(n);
        let (merged, _) = rest.split_at_mut(n);
        let (z1_low, z1_high) = z1.split_at_mut(hn);
        poly_merge_fft(merged, z1_low, z1_high, logn);
        z1.get_mut(..n)
            .unwrap_or(&mut [])
            .copy_from_slice(t1.get(..n).unwrap_or(&[]));
        poly_sub(z1, merged);
        t1.get_mut(..n)
            .unwrap_or(&mut [])
            .copy_from_slice(merged.get(..n).unwrap_or(&[]));
        poly_mul_fft(l10, z1, logn);
        poly_add(t0, l10);
    }

    // Second recursive call on the left subtree.
    {
        let (z0, rest) = tmp.split_at_mut(n);
        let (scratch, _) = rest.split_at_mut(n.wrapping_mul(2));
        let (z0_low, z0_high) = z0.split_at_mut(hn);
        poly_split_fft(z0_low, z0_high, t0, logn);
        let (g00_low, g00_high) = g00.split_at_mut(hn);
        ff_sampling_dyntree(
            context,
            z0_low,
            z0_high,
            g00_low,
            g00_high,
            g01,
            orig_logn,
            logn - 1,
            scratch,
        );
        let (z0_low, z0_high) = z0.split_at_mut(hn);
        poly_merge_fft(t0, z0_low, z0_high, logn);
    }
}

/// Runs one signing attempt; returns `true` when the candidate is short
/// enough and `s2` has been filled.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn do_sign<const N: usize>(
    context: &mut SamplerContext,
    s2: &mut [i16],
    f: &[i8],
    g: &[i8],
    big_f: &[i8],
    big_g: &[i8],
    hm: &[u16],
    logn: u32,
) -> bool {
    let n = N;
    let mut b00 = [0 as Fp; N];
    let mut b01 = [0 as Fp; N];
    let mut b10 = [0 as Fp; N];
    let mut b11 = [0 as Fp; N];
    let mut g00 = [0 as Fp; N];
    let mut g01 = [0 as Fp; N];
    let mut g11 = [0 as Fp; N];
    let mut t0 = [0 as Fp; N];
    let mut t1 = [0 as Fp; N];
    let mut scratch = [0 as Fp; 4096];
    let scratch = scratch.get_mut(..N.wrapping_mul(4)).unwrap_or(&mut []);

    smallints_to_fp(&mut b01, f);
    smallints_to_fp(&mut b00, g);
    smallints_to_fp(&mut b11, big_f);
    smallints_to_fp(&mut b10, big_g);
    fft(&mut b01, logn);
    fft(&mut b00, logn);
    fft(&mut b11, logn);
    fft(&mut b10, logn);
    poly_neg(&mut b01);
    poly_neg(&mut b11);

    g00.copy_from_slice(&b00);
    poly_mulselfadj_fft(&mut g00, logn);
    let mut accumulator = [0 as Fp; N];
    accumulator.copy_from_slice(&b01);
    poly_mulselfadj_fft(&mut accumulator, logn);
    poly_add(&mut g00, &accumulator);

    g01.copy_from_slice(&b00);
    poly_muladj_fft(&mut g01, &b10, logn);
    accumulator.copy_from_slice(&b01);
    poly_muladj_fft(&mut accumulator, &b11, logn);
    poly_add(&mut g01, &accumulator);

    g11.copy_from_slice(&b10);
    poly_mulselfadj_fft(&mut g11, logn);
    accumulator.copy_from_slice(&b11);
    poly_mulselfadj_fft(&mut accumulator, logn);
    poly_add(&mut g11, &accumulator);

    for (index, value) in hm.iter().enumerate().take(n) {
        put(&mut t0, index, fp_of(i64::from(*value)));
    }
    fft(&mut t0, logn);
    t1.copy_from_slice(&t0);
    poly_mul_fft(&mut t1, &b01, logn);
    poly_mulconst(&mut t1, fp_neg(INVERSE_OF_Q));
    poly_mul_fft(&mut t0, &b11, logn);
    poly_mulconst(&mut t0, INVERSE_OF_Q);

    ff_sampling_dyntree(
        context, &mut t0, &mut t1, &mut g00, &mut g01, &mut g11, logn, logn, scratch,
    );

    // Lattice point.
    let mut tx = [0 as Fp; N];
    let mut ty = [0 as Fp; N];
    tx.copy_from_slice(&t0);
    ty.copy_from_slice(&t1);
    poly_mul_fft(&mut tx, &b00, logn);
    poly_mul_fft(&mut ty, &b10, logn);
    poly_add(&mut tx, &ty);
    ty.copy_from_slice(&t0);
    poly_mul_fft(&mut ty, &b01, logn);
    t0.copy_from_slice(&tx);
    poly_mul_fft(&mut t1, &b11, logn);
    poly_add(&mut t1, &ty);
    ifft(&mut t0, logn);
    ifft(&mut t1, logn);

    let mut squared_norm: u32 = 0;
    let mut aggregate: u32 = 0;
    let mut s1 = [0_i16; N];
    for index in 0..n {
        let rounded = i32::try_from(fp_rint(at(&t0, index))).unwrap_or(0);
        let z = i32::from(hm.get(index).copied().unwrap_or(0)).wrapping_sub(rounded);
        let square = z.wrapping_mul(z);
        squared_norm = squared_norm.wrapping_add(u32::from_ne_bytes(square.to_ne_bytes()));
        aggregate |= squared_norm;
        let bits = u16::try_from(z & 0xFFFF).unwrap_or(0);
        if let Some(slot) = s1.get_mut(index) {
            *slot = i16::from_ne_bytes(bits.to_ne_bytes());
        }
    }
    squared_norm |= 0_u32.wrapping_sub(aggregate >> 31);

    let mut candidate = [0_i16; N];
    for index in 0..n {
        let rounded = 0_i64.wrapping_sub(fp_rint(at(&t1, index)));
        let bits = u16::try_from(rounded & 0xFFFF).unwrap_or(0);
        if let Some(slot) = candidate.get_mut(index) {
            *slot = i16::from_ne_bytes(bits.to_ne_bytes());
        }
    }
    if is_short_half(squared_norm, &candidate[..n], logn) {
        s2.get_mut(..n)
            .unwrap_or(&mut [])
            .copy_from_slice(&candidate[..n]);
        let _ = s1;
        return true;
    }
    false
}

/// Produces a signature over the hashed message `hm`.
///
/// `source` is a flipped SHAKE256 context providing sampler randomness; the
/// signature `s2` is written only on success.
///
/// # Errors
///
/// Returns an error after the bounded attempt limit, or for malformed keys.
#[allow(clippy::too_many_arguments)]
pub fn sign_dyn<const N: usize>(
    s2: &mut [i16],
    source: &mut pqcore_hash::ShakeReader,
    f: &[i8],
    g: &[i8],
    big_f: &[i8],
    big_g: &[i8],
    hm: &[u16],
    logn: u32,
) -> Result<()> {
    if 1_usize.checked_shl(logn) != Some(N) || hm.len() < N || s2.len() < N {
        return Err(Error::invalid_argument(DETAIL_SIGN));
    }
    let mut attempts: u32 = 0;
    loop {
        if attempts >= MAX_ATTEMPTS {
            return Err(Error::internal(DETAIL_SIGN));
        }
        attempts = attempts.wrapping_add(1);
        let mut context = SamplerContext::new(source, logn)?;
        if do_sign::<N>(&mut context, s2, f, g, big_f, big_g, hm, logn) {
            return Ok(());
        }
    }
}

/// Returns whether `g` is invertible modulo `phi` and `q`.
pub fn private_key_is_invertible<const N: usize>(_f: &[i8], g: &[i8], logn: u32) -> bool {
    let mut s2 = [0_i16; N];
    let mut tmp = [0_u16; N];
    for index in 0..N {
        if let Some(slot) = s2.get_mut(index) {
            *slot = i16::from(g.get(index).copied().unwrap_or(0));
        }
    }
    is_invertible(&s2, logn, &mut tmp)
}

/// Wipes fixed-point scratch space.
///
/// The crate forbids `unsafe`, so this is a best-effort overwrite followed by
/// a compiler fence; the durable secret container
/// ([`pqcore_secret::SecretBytes`]) zeroizes with volatile writes on drop.
pub fn wipe(values: &mut [Fp]) {
    for slot in values.iter_mut() {
        *slot = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Instantiates the sampler PRNG from a SHAKE context.
///
/// # Errors
///
/// Propagates PRNG initialization failures.
pub fn prng_from(source: &mut pqcore_hash::ShakeReader) -> Result<Prng> {
    Prng::init(source)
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
    fn tree_size_matches_recurrence() {
        assert_eq!(ff_ldl_tree_size(0), 1);
        assert_eq!(ff_ldl_tree_size(1), 4);
        assert_eq!(ff_ldl_tree_size(2), 12);
        assert_eq!(ff_ldl_tree_size(9), 10 * 512);
    }

    #[test]
    fn invertibility_of_a_valid_pair() {
        // f = 1 + x, g = 1 is invertible.
        let mut f = [0_i8; 512];
        let mut g = [0_i8; 512];
        f[0] = 1;
        f[1] = 1;
        g[0] = 1;
        assert!(private_key_is_invertible::<512>(&f, &g, 9));
    }
}
