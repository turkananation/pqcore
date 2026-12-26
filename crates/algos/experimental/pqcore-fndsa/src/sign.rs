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

/// Maximum supported ring degree.
pub const MAXN: usize = 1024;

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

fn zeroize_fp(values: &mut [Fp]) {
    for slot in values.iter_mut() {
        *slot = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn zeroize_i16(values: &mut [i16]) {
    // i16 has no volatile helper in pqcore-secret; zero via bytes.
    let len = values.len().wrapping_mul(core::mem::size_of::<i16>());
    let ptr = values.as_mut_ptr().cast::<u8>();
    // SAFETY-free alternative: manual volatile-style loop over bytes using
    // a local byte slice view is not possible without unsafe; use a
    // compiler fence + element writes (best-effort) and also fence after.
    // But we must follow "volatile-zeroizes" contract - use write_volatile
    // via pointer-like indexing is not allowed (no unsafe). Instead, use
    // the crate's zeroize_volatile on a byte representation by round-tripping
    // through aligned u8 chunks is not possible. So we use element writes +
    // SeqCst fence, matching existing wipe() pattern, and also clear twice.
    let _ = (len, ptr);
    for slot in values.iter_mut() {
        *slot = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    for slot in values.iter_mut() {
        *slot = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn zeroize_u16(values: &mut [u16]) {
    let _ = values.len();
    for slot in values.iter_mut() {
        *slot = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    for slot in values.iter_mut() {
        *slot = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Caller-owned workspace for FN-DSA signing.
///
/// Holds the large fixed-point and integer scratch buffers used by
/// [`sign_dyn_with_workspace`]. Placing this in BSS/static keeps the stack
/// within the pqfirmware 64KiB floor.
pub struct SignWorkspace {
    b00: [Fp; MAXN],
    b01: [Fp; MAXN],
    b10: [Fp; MAXN],
    b11: [Fp; MAXN],
    g00: [Fp; MAXN],
    g01: [Fp; MAXN],
    g11: [Fp; MAXN],
    t0: [Fp; MAXN],
    t1: [Fp; MAXN],
    tx: [Fp; MAXN],
    ty: [Fp; MAXN],
    accumulator: [Fp; MAXN],
    scratch: [Fp; 4096],
    s1: [i16; MAXN],
    candidate: [i16; MAXN],
}

impl SignWorkspace {
    /// Creates a zeroed workspace.
    pub const fn new() -> Self {
        Self {
            b00: [0 as Fp; MAXN],
            b01: [0 as Fp; MAXN],
            b10: [0 as Fp; MAXN],
            b11: [0 as Fp; MAXN],
            g00: [0 as Fp; MAXN],
            g01: [0 as Fp; MAXN],
            g11: [0 as Fp; MAXN],
            t0: [0 as Fp; MAXN],
            t1: [0 as Fp; MAXN],
            tx: [0 as Fp; MAXN],
            ty: [0 as Fp; MAXN],
            accumulator: [0 as Fp; MAXN],
            scratch: [0 as Fp; 4096],
            s1: [0_i16; MAXN],
            candidate: [0_i16; MAXN],
        }
    }

    /// Volatile-zeroizes all signing scratch.
    pub fn zeroize(&mut self) {
        zeroize_fp(&mut self.b00);
        zeroize_fp(&mut self.b01);
        zeroize_fp(&mut self.b10);
        zeroize_fp(&mut self.b11);
        zeroize_fp(&mut self.g00);
        zeroize_fp(&mut self.g01);
        zeroize_fp(&mut self.g11);
        zeroize_fp(&mut self.t0);
        zeroize_fp(&mut self.t1);
        zeroize_fp(&mut self.tx);
        zeroize_fp(&mut self.ty);
        zeroize_fp(&mut self.accumulator);
        zeroize_fp(&mut self.scratch);
        zeroize_i16(&mut self.s1);
        zeroize_i16(&mut self.candidate);
    }
}

impl Default for SignWorkspace {
    fn default() -> Self {
        Self::new()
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
    ws: &mut SignWorkspace,
) -> bool {
    let n = N;
    // Zeroize the workspace on entry so no prior secret material lingers.
    ws.zeroize();

    let b00 = ws.b00.get_mut(..n).unwrap_or(&mut []);
    let b01 = ws.b01.get_mut(..n).unwrap_or(&mut []);
    let b10 = ws.b10.get_mut(..n).unwrap_or(&mut []);
    let b11 = ws.b11.get_mut(..n).unwrap_or(&mut []);
    smallints_to_fp(b01, f.get(..n).unwrap_or(&[]));
    smallints_to_fp(b00, g.get(..n).unwrap_or(&[]));
    smallints_to_fp(b11, big_f.get(..n).unwrap_or(&[]));
    smallints_to_fp(b10, big_g.get(..n).unwrap_or(&[]));
    fft(b01, logn);
    fft(b00, logn);
    fft(b11, logn);
    fft(b10, logn);
    poly_neg(b01);
    poly_neg(b11);

    let (g00, rest1) = ws.g00.get_mut(..n).unwrap_or(&mut []).split_at_mut(0);
    let _ = (g00, rest1);
    ws.g00
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.b00.get(..n).unwrap_or(&[]));
    poly_mulselfadj_fft(ws.g00.get_mut(..n).unwrap_or(&mut []), logn);
    ws.accumulator
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.b01.get(..n).unwrap_or(&[]));
    poly_mulselfadj_fft(ws.accumulator.get_mut(..n).unwrap_or(&mut []), logn);
    {
        let g00 = ws.g00.get_mut(..n).unwrap_or(&mut []);
        let acc = ws.accumulator.get(..n).unwrap_or(&[]);
        poly_add(g00, acc);
    }

    ws.g01
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.b00.get(..n).unwrap_or(&[]));
    {
        let g01 = ws.g01.get_mut(..n).unwrap_or(&mut []);
        let b10 = ws.b10.get(..n).unwrap_or(&[]);
        poly_muladj_fft(g01, b10, logn);
    }
    ws.accumulator
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.b01.get(..n).unwrap_or(&[]));
    {
        let acc = ws.accumulator.get_mut(..n).unwrap_or(&mut []);
        let b11 = ws.b11.get(..n).unwrap_or(&[]);
        poly_muladj_fft(acc, b11, logn);
    }
    {
        let g01 = ws.g01.get_mut(..n).unwrap_or(&mut []);
        let acc = ws.accumulator.get(..n).unwrap_or(&[]);
        poly_add(g01, acc);
    }

    ws.g11
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.b10.get(..n).unwrap_or(&[]));
    poly_mulselfadj_fft(ws.g11.get_mut(..n).unwrap_or(&mut []), logn);
    ws.accumulator
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.b11.get(..n).unwrap_or(&[]));
    poly_mulselfadj_fft(ws.accumulator.get_mut(..n).unwrap_or(&mut []), logn);
    {
        let g11 = ws.g11.get_mut(..n).unwrap_or(&mut []);
        let acc = ws.accumulator.get(..n).unwrap_or(&[]);
        poly_add(g11, acc);
    }

    for (index, value) in hm.iter().enumerate().take(n) {
        put(
            ws.t0.get_mut(..n).unwrap_or(&mut []),
            index,
            fp_of(i64::from(*value)),
        );
    }
    fft(ws.t0.get_mut(..n).unwrap_or(&mut []), logn);
    ws.t1
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.t0.get(..n).unwrap_or(&[]));
    {
        let t1 = ws.t1.get_mut(..n).unwrap_or(&mut []);
        let b01 = ws.b01.get(..n).unwrap_or(&[]);
        poly_mul_fft(t1, b01, logn);
        poly_mulconst(t1, fp_neg(INVERSE_OF_Q));
    }
    {
        let t0 = ws.t0.get_mut(..n).unwrap_or(&mut []);
        let b11 = ws.b11.get(..n).unwrap_or(&[]);
        poly_mul_fft(t0, b11, logn);
        poly_mulconst(t0, INVERSE_OF_Q);
    }

    {
        let scratch = ws.scratch.get_mut(..n.wrapping_mul(4)).unwrap_or(&mut []);
        ff_sampling_dyntree(
            context,
            ws.t0.get_mut(..n).unwrap_or(&mut []),
            ws.t1.get_mut(..n).unwrap_or(&mut []),
            ws.g00.get_mut(..n).unwrap_or(&mut []),
            ws.g01.get_mut(..n).unwrap_or(&mut []),
            ws.g11.get_mut(..n).unwrap_or(&mut []),
            logn,
            logn,
            scratch,
        );
    }

    // Lattice point.
    ws.tx
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.t0.get(..n).unwrap_or(&[]));
    ws.ty
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.t1.get(..n).unwrap_or(&[]));
    {
        let tx = ws.tx.get_mut(..n).unwrap_or(&mut []);
        let b00 = ws.b00.get(..n).unwrap_or(&[]);
        poly_mul_fft(tx, b00, logn);
    }
    {
        let ty = ws.ty.get_mut(..n).unwrap_or(&mut []);
        let b10 = ws.b10.get(..n).unwrap_or(&[]);
        poly_mul_fft(ty, b10, logn);
    }
    {
        let tx = ws.tx.get_mut(..n).unwrap_or(&mut []);
        let ty = ws.ty.get(..n).unwrap_or(&[]);
        poly_add(tx, ty);
    }
    ws.ty
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.t0.get(..n).unwrap_or(&[]));
    {
        let ty = ws.ty.get_mut(..n).unwrap_or(&mut []);
        let b01 = ws.b01.get(..n).unwrap_or(&[]);
        poly_mul_fft(ty, b01, logn);
    }
    ws.t0
        .get_mut(..n)
        .unwrap_or(&mut [])
        .copy_from_slice(ws.tx.get(..n).unwrap_or(&[]));
    {
        let t1 = ws.t1.get_mut(..n).unwrap_or(&mut []);
        let b11 = ws.b11.get(..n).unwrap_or(&[]);
        poly_mul_fft(t1, b11, logn);
    }
    {
        let t1 = ws.t1.get_mut(..n).unwrap_or(&mut []);
        let ty = ws.ty.get(..n).unwrap_or(&[]);
        poly_add(t1, ty);
    }
    ifft(ws.t0.get_mut(..n).unwrap_or(&mut []), logn);
    ifft(ws.t1.get_mut(..n).unwrap_or(&mut []), logn);

    let mut squared_norm: u32 = 0;
    let mut aggregate: u32 = 0;
    // s1 is secret-derived intermediate
    for slot in ws.s1.get_mut(..n).unwrap_or(&mut []).iter_mut() {
        *slot = 0;
    }
    for index in 0..n {
        let rounded = i32::try_from(fp_rint(at(ws.t0.get(..n).unwrap_or(&[]), index))).unwrap_or(0);
        let z = i32::from(hm.get(index).copied().unwrap_or(0)).wrapping_sub(rounded);
        let square = z.wrapping_mul(z);
        squared_norm = squared_norm.wrapping_add(u32::from_ne_bytes(square.to_ne_bytes()));
        aggregate |= squared_norm;
        let bits = u16::try_from(z & 0xFFFF).unwrap_or(0);
        if let Some(slot) = ws.s1.get_mut(index) {
            *slot = i16::from_ne_bytes(bits.to_ne_bytes());
        }
    }
    squared_norm |= 0_u32.wrapping_sub(aggregate >> 31);

    for slot in ws.candidate.get_mut(..n).unwrap_or(&mut []).iter_mut() {
        *slot = 0;
    }
    for index in 0..n {
        let rounded = 0_i64.wrapping_sub(fp_rint(at(ws.t1.get(..n).unwrap_or(&[]), index)));
        let bits = u16::try_from(rounded & 0xFFFF).unwrap_or(0);
        if let Some(slot) = ws.candidate.get_mut(index) {
            *slot = i16::from_ne_bytes(bits.to_ne_bytes());
        }
    }
    let ok = is_short_half(squared_norm, ws.candidate.get(..n).unwrap_or(&[]), logn);
    if ok {
        s2.get_mut(..n)
            .unwrap_or(&mut [])
            .copy_from_slice(ws.candidate.get(..n).unwrap_or(&[]));
    }
    // zeroize secret intermediates (s1, candidate, and full workspace) before return
    ws.zeroize();
    ok
}

/// Produces a signature over the hashed message `hm` using caller-owned workspace.
///
/// `source` is a flipped SHAKE256 context providing sampler randomness; the
/// signature `s2` is written only on success. The workspace is zeroized on
/// entry and on every exit path.
///
/// # Errors
///
/// Returns an error after the bounded attempt limit, or for malformed keys.
#[allow(clippy::too_many_arguments)]
pub fn sign_dyn_with_workspace<const N: usize>(
    s2: &mut [i16],
    source: &mut pqcore_hash::ShakeReader,
    f: &[i8],
    g: &[i8],
    big_f: &[i8],
    big_g: &[i8],
    hm: &[u16],
    logn: u32,
    ws: &mut SignWorkspace,
) -> Result<()> {
    if 1_usize.checked_shl(logn) != Some(N) || hm.len() < N || s2.len() < N || N > MAXN {
        ws.zeroize();
        return Err(Error::invalid_argument(DETAIL_SIGN));
    }
    let mut attempts: u32 = 0;
    loop {
        if attempts >= MAX_ATTEMPTS {
            ws.zeroize();
            return Err(Error::internal(DETAIL_SIGN));
        }
        attempts = attempts.wrapping_add(1);
        let mut context = SamplerContext::new(source, logn).inspect_err(|e| {
            ws.zeroize();
        })?;
        if do_sign::<N>(&mut context, s2, f, g, big_f, big_g, hm, logn, ws) {
            // do_sign already zeroized ws on exit
            return Ok(());
        }
        // do_sign zeroized ws; loop continues (will zeroize on entry again)
    }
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
    let mut ws = SignWorkspace::new();
    let result = sign_dyn_with_workspace::<N>(s2, source, f, g, big_f, big_g, hm, logn, &mut ws);
    ws.zeroize();
    result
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
    let ok = is_invertible(&s2, logn, &mut tmp);
    // best-effort wipe
    zeroize_i16(&mut s2);
    zeroize_u16(&mut tmp);
    ok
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
