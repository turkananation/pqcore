//! ML-DSA key generation, signing, and verification (FIPS 204 Algorithms 6-8).

use core::ops::{Deref, DerefMut};

use pqcore_ct::eq_bytes;
use pqcore_hash::Shake256;
use pqcore_secret::{zeroize_volatile, zeroize_volatile_i32};
use pqcore_types::error::{Error, Result};

use crate::kernel::{MlDsaKernel, PortableMlDsaKernel};
use crate::ntt::{N, Poly};
use crate::packing::{
    pk_decode, pk_encode, sig_decode, sig_encode, signature_bytes, sk_decode, sk_encode, w1_encode,
};
use crate::params::MlDsaParams;
use crate::reduce::{add_mod_q, caddq, reduce32, sub_mod_q};
use crate::rounding::{high_bits, low_bits, make_hint, power2round, use_hint};
use crate::sampling::{expand_mask, rej_bounded_poly, rej_ntt_poly, sample_in_ball};

const MAX_K: usize = 8;
const MAX_L: usize = 7;
const MAX_MATRIX: usize = 56;

const DETAIL_LENGTH: u32 = 0x0131;
const DETAIL_HINT: u32 = 0x0133;
const DETAIL_ATTEMPTS: u32 = 0x0135;
const DETAIL_VERIFY: u32 = 0x0134;

const fn zero_poly() -> Poly {
    [0_i32; N]
}

fn zeroize_polys(polys: &mut [Poly]) {
    for poly in polys.iter_mut() {
        zeroize_volatile_i32(poly);
    }
}

/// A polynomial that volatile-zeroizes on every exit path.
struct ScrubPoly(Poly);

impl ScrubPoly {
    const fn new() -> Self {
        Self(zero_poly())
    }

    fn from_poly(poly: Poly) -> Self {
        Self(poly)
    }

    fn as_array(&self) -> &Poly {
        &self.0
    }

    fn as_mut_array(&mut self) -> &mut Poly {
        &mut self.0
    }
}

impl Deref for ScrubPoly {
    type Target = Poly;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ScrubPoly {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ScrubPoly {
    fn drop(&mut self) {
        zeroize_volatile_i32(&mut self.0);
    }
}

/// A polynomial vector that volatile-zeroizes on every exit path.
struct ScrubPolys<const COUNT: usize>([Poly; COUNT]);

impl<const COUNT: usize> ScrubPolys<COUNT> {
    const fn new() -> Self {
        Self([[0_i32; N]; COUNT])
    }

    fn as_slice(&self) -> &[Poly] {
        &self.0
    }

    fn as_mut_slice(&mut self) -> &mut [Poly] {
        &mut self.0
    }

    fn get(&self, index: usize) -> Option<&Poly> {
        self.0.get(index)
    }

    fn get_mut(&mut self, index: usize) -> Option<&mut Poly> {
        self.0.get_mut(index)
    }
}

impl<const COUNT: usize> Drop for ScrubPolys<COUNT> {
    fn drop(&mut self) {
        zeroize_polys(&mut self.0);
    }
}

/// Fixed-size byte storage that volatile-zeroizes on every exit path.
struct ScrubBytes<const LENGTH: usize>([u8; LENGTH]);

impl<const LENGTH: usize> ScrubBytes<LENGTH> {
    const fn new() -> Self {
        Self([0_u8; LENGTH])
    }

    fn as_array(&self) -> &[u8; LENGTH] {
        &self.0
    }

    fn as_mut_array(&mut self) -> &mut [u8; LENGTH] {
        &mut self.0
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const LENGTH: usize> Drop for ScrubBytes<LENGTH> {
    fn drop(&mut self) {
        zeroize_volatile(&mut self.0);
    }
}

fn get(poly: &Poly, index: usize) -> i32 {
    poly.get(index).copied().unwrap_or(0)
}

fn set(poly: &mut Poly, index: usize, value: i32) {
    if let Some(slot) = poly.get_mut(index) {
        *slot = value;
    }
}

fn matrix_index(row: usize, column: usize, columns: usize) -> Result<usize> {
    row.checked_mul(columns)
        .and_then(|value| value.checked_add(column))
        .ok_or(Error::overflow(DETAIL_LENGTH))
}

/// Reduces every coefficient to `[0, q)`.
fn poly_canonical(poly: &mut Poly) {
    for coefficient in poly.iter_mut() {
        *coefficient = caddq(*coefficient);
    }
}

/// Adds `left * right` in the NTT domain into `accumulator`.
fn pointwise_accumulate<K: MlDsaKernel>(
    kernel: &K,
    accumulator: &mut Poly,
    left: &Poly,
    right: &Poly,
) -> Result<()> {
    let mut product = ScrubPoly::new();
    kernel.pointwise_mul(product.as_mut_array(), left, right)?;
    for index in 0..N {
        set(
            accumulator,
            index,
            add_mod_q(get(accumulator, index), get(product.as_array(), index)),
        );
    }
    Ok(())
}

fn max_norm(polys: &[Poly], count: usize) -> i32 {
    let mut maximum = 0_i32;
    for poly in polys.iter().take(count) {
        for coefficient in poly.iter() {
            let centered = reduce32(*coefficient);
            maximum = maximum.max(centered.wrapping_abs());
        }
    }
    maximum
}

fn count_hints(hint: &[Poly], count: usize) -> usize {
    let mut total = 0_usize;
    for poly in hint.iter().take(count) {
        for coefficient in poly.iter() {
            if *coefficient != 0 {
                total = total.wrapping_add(1);
            }
        }
    }
    total
}

fn expand_a<P: MlDsaParams>(rho: &[u8; 32], matrix: &mut [Poly]) -> Result<()> {
    for row in 0..P::K {
        for column in 0..P::L {
            let index = matrix_index(row, column, P::L)?;
            let poly = rej_ntt_poly(
                rho,
                u8::try_from(column).map_err(|_| Error::overflow(DETAIL_LENGTH))?,
                u8::try_from(row).map_err(|_| Error::overflow(DETAIL_LENGTH))?,
            )?;
            if let Some(slot) = matrix.get_mut(index) {
                *slot = poly;
            }
        }
    }
    Ok(())
}

fn expand_s<P: MlDsaParams>(rho_prime: &[u8; 64], s1: &mut [Poly], s2: &mut [Poly]) -> Result<()> {
    for (index, poly) in s1.iter_mut().take(P::L).enumerate() {
        *poly = rej_bounded_poly(
            rho_prime,
            u16::try_from(index).map_err(|_| Error::overflow(DETAIL_LENGTH))?,
            P::ETA,
        )?;
    }
    for (index, poly) in s2.iter_mut().take(P::K).enumerate() {
        let nonce = P::L
            .checked_add(index)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        *poly = rej_bounded_poly(
            rho_prime,
            u16::try_from(nonce).map_err(|_| Error::overflow(DETAIL_LENGTH))?,
            P::ETA,
        )?;
    }
    Ok(())
}

fn matrix_times_vector<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    matrix: &[Poly],
    vector: &[Poly],
    out: &mut [Poly],
) -> Result<()> {
    let mut transformed = ScrubPolys::<MAX_L>::new();
    for (index, poly) in vector.iter().take(P::L).enumerate() {
        if let Some(slot) = transformed.get_mut(index) {
            *slot = *poly;
            kernel.ntt(slot)?;
        }
    }
    for row in 0..P::K {
        let mut accumulator = ScrubPoly::new();
        for column in 0..P::L {
            let index = matrix_index(row, column, P::L)?;
            let a = matrix.get(index).ok_or(Error::internal(DETAIL_LENGTH))?;
            let v = transformed
                .get(column)
                .ok_or(Error::internal(DETAIL_LENGTH))?;
            pointwise_accumulate(kernel, accumulator.as_mut_array(), a, v)?;
        }
        kernel.inv_ntt(accumulator.as_mut_array())?;
        if let Some(slot) = out.get_mut(row) {
            *slot = *accumulator.as_array();
        }
    }
    Ok(())
}

/// Expands `xi` into `(rho, K)` and derives the public/secret key pair.
///
/// # Errors
///
/// Rejects wrong output lengths and propagates sampling errors.
pub fn keygen<P: MlDsaParams>(
    xi: &[u8; 32],
    public_key: &mut [u8],
    secret_key: &mut [u8],
) -> Result<()> {
    keygen_with_kernel::<P, _>(&PortableMlDsaKernel::new(), xi, public_key, secret_key)
}

/// Kernel-parameterized key generation.
///
/// Produces exactly the same bytes as [`keygen`] when `kernel` is the portable
/// reference. Any [`MlDsaKernel`] backend may be supplied; it must be
/// bit-identical to the portable kernel.
///
/// # Errors
///
/// Rejects wrong output lengths and propagates sampling or kernel errors.
pub fn keygen_with_kernel<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    xi: &[u8; 32],
    public_key: &mut [u8],
    secret_key: &mut [u8],
) -> Result<()> {
    if public_key.len() != P::PUBLIC_KEY_BYTES || secret_key.len() != P::SECRET_KEY_BYTES {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let (rho, rho_prime, key) = expand_seed(
        xi,
        u8::try_from(P::K).map_err(|_| Error::overflow(DETAIL_LENGTH))?,
        u8::try_from(P::L).map_err(|_| Error::overflow(DETAIL_LENGTH))?,
    )?;
    let mut matrix = [zero_poly(); MAX_MATRIX];
    let mut s1 = ScrubPolys::<MAX_L>::new();
    let mut s2 = ScrubPolys::<MAX_K>::new();
    let mut t = ScrubPolys::<MAX_K>::new();
    expand_a::<P>(&rho, &mut matrix)?;
    expand_s::<P>(rho_prime.as_array(), s1.as_mut_slice(), s2.as_mut_slice())?;
    matrix_times_vector::<P, K>(kernel, &matrix, s1.as_slice(), t.as_mut_slice())?;
    add_noise::<P>(t.as_mut_slice(), s2.as_slice())?;
    encode_keypair::<P>(
        &rho,
        key.as_array(),
        t.as_mut_slice(),
        s1.as_slice(),
        s2.as_slice(),
        public_key,
        secret_key,
    )
}

/// Prepares `mu = H(tr || message)`.
fn compute_mu(tr: &[u8; 64], message: &[&[u8]], mu: &mut [u8; 64]) -> Result<()> {
    let mut hasher = Shake256::new()?;
    hasher.update(tr)?;
    for part in message {
        hasher.update(part)?;
    }
    hasher.squeeze(mu)
}

/// Fills `mu` from an external value or by hashing `tr || message`.
fn resolve_mu(
    tr: &[u8; 64],
    external_mu: Option<&[u8; 64]>,
    message: &[&[u8]],
    mu: &mut [u8; 64],
) -> Result<()> {
    match external_mu {
        Some(value) => {
            mu.copy_from_slice(value);
            Ok(())
        }
        None => compute_mu(tr, message, mu),
    }
}

/// Signs a prepared message `M'`.
///
/// `rnd` is 32 random bytes for hedged signing or all zeros for
/// deterministic signing. `message` is `M'`, already framed with context or
/// pre-hash OID by the caller.
///
/// # Errors
///
/// Rejects malformed keys or signatures and propagates internal failures.
pub fn sign<P: MlDsaParams>(
    secret_key: &[u8],
    message: &[&[u8]],
    rnd: &[u8; 32],
    signature: &mut [u8],
) -> Result<()> {
    sign_prepared::<P, _>(
        &PortableMlDsaKernel::new(),
        secret_key,
        None,
        message,
        rnd,
        signature,
    )
}

/// Kernel-parameterized signing of a prepared message `M'`.
///
/// Produces exactly the same signature as [`sign`] when `kernel` is the
/// portable reference and the inputs are identical.
///
/// # Errors
///
/// Rejects malformed keys or signatures and propagates internal or kernel
/// failures.
pub fn sign_with_kernel<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    secret_key: &[u8],
    message: &[&[u8]],
    rnd: &[u8; 32],
    signature: &mut [u8],
) -> Result<()> {
    sign_prepared::<P, K>(kernel, secret_key, None, message, rnd, signature)
}

/// Signs with a caller-supplied `mu` (the FIPS 204 `externalMu` interface).
///
/// # Errors
///
/// Rejects malformed keys or signatures and propagates internal failures.
pub fn sign_with_mu<P: MlDsaParams>(
    secret_key: &[u8],
    mu: &[u8; 64],
    rnd: &[u8; 32],
    signature: &mut [u8],
) -> Result<()> {
    sign_prepared::<P, _>(
        &PortableMlDsaKernel::new(),
        secret_key,
        Some(mu),
        &[],
        rnd,
        signature,
    )
}

/// Kernel-parameterized signing with a caller-supplied `mu`.
///
/// # Errors
///
/// Rejects malformed keys or signatures and propagates internal or kernel
/// failures.
pub fn sign_with_mu_with_kernel<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    secret_key: &[u8],
    mu: &[u8; 64],
    rnd: &[u8; 32],
    signature: &mut [u8],
) -> Result<()> {
    sign_prepared::<P, K>(kernel, secret_key, Some(mu), &[], rnd, signature)
}

struct SignWork {
    s1: ScrubPolys<MAX_L>,
    s2: ScrubPolys<MAX_K>,
    t0: ScrubPolys<MAX_K>,
    s1_hat: ScrubPolys<MAX_L>,
    s2_hat: ScrubPolys<MAX_K>,
    t0_hat: ScrubPolys<MAX_K>,
    key: ScrubBytes<32>,
    tr: ScrubBytes<64>,
    mu: ScrubBytes<64>,
    rho_pp: ScrubBytes<64>,
}

impl SignWork {
    const fn new() -> Self {
        Self {
            s1: ScrubPolys::new(),
            s2: ScrubPolys::new(),
            t0: ScrubPolys::new(),
            s1_hat: ScrubPolys::new(),
            s2_hat: ScrubPolys::new(),
            t0_hat: ScrubPolys::new(),
            key: ScrubBytes::new(),
            tr: ScrubBytes::new(),
            mu: ScrubBytes::new(),
            rho_pp: ScrubBytes::new(),
        }
    }
}

fn sign_prepared<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    secret_key: &[u8],
    external_mu: Option<&[u8; 64]>,
    message: &[&[u8]],
    rnd: &[u8; 32],
    signature: &mut [u8],
) -> Result<()> {
    if signature.len() != signature_bytes::<P>()? {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut rho = [0_u8; 32];
    let mut work = SignWork::new();
    sk_decode::<P>(
        secret_key,
        &mut rho,
        work.key.as_mut_array(),
        work.tr.as_mut_array(),
        work.s1.as_mut_slice(),
        work.s2.as_mut_slice(),
        work.t0.as_mut_slice(),
    )?;
    resolve_mu(
        work.tr.as_array(),
        external_mu,
        message,
        work.mu.as_mut_array(),
    )?;
    {
        let mut hasher = Shake256::new()?;
        hasher.update(work.key.as_slice())?;
        hasher.update(rnd)?;
        hasher.update(work.mu.as_slice())?;
        hasher.squeeze(work.rho_pp.as_mut_slice())?;
    }
    let mut matrix = [zero_poly(); MAX_MATRIX];
    expand_a::<P>(&rho, &mut matrix)?;
    ntt_vector(kernel, work.s1.as_slice(), work.s1_hat.as_mut_slice())?;
    ntt_vector(kernel, work.s2.as_slice(), work.s2_hat.as_mut_slice())?;
    ntt_vector(kernel, work.t0.as_slice(), work.t0_hat.as_mut_slice())?;
    let step = u16::try_from(P::L).map_err(|_| Error::overflow(DETAIL_LENGTH))?;
    let mut kappa = 0_u16;
    let context = sign_context(
        &matrix,
        work.s1_hat.as_slice(),
        work.s2_hat.as_slice(),
        work.t0_hat.as_slice(),
        work.mu.as_array(),
        work.rho_pp.as_array(),
    );
    for _ in 0..1000 {
        if sign_attempt::<P, K>(kernel, &context, kappa, signature)? {
            return Ok(());
        }
        kappa = kappa.wrapping_add(step);
    }
    Err(Error::internal(DETAIL_ATTEMPTS))
}

/// Verifies a signature over a prepared message `M'`.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] for an invalid signature and
/// propagates malformed encodings.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
pub fn verify<P: MlDsaParams>(
    public_key: &[u8],
    message: &[&[u8]],
    signature: &[u8],
) -> Result<()> {
    verify_prepared::<P, _>(
        &PortableMlDsaKernel::new(),
        public_key,
        None,
        message,
        signature,
    )
}

/// Kernel-parameterized verification of a prepared message `M'`.
///
/// Behaves exactly like [`verify`] when `kernel` is the portable reference.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] for an invalid signature and
/// propagates malformed encodings or kernel failures.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
pub fn verify_with_kernel<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    public_key: &[u8],
    message: &[&[u8]],
    signature: &[u8],
) -> Result<()> {
    verify_prepared::<P, K>(kernel, public_key, None, message, signature)
}

/// Verifies with a caller-supplied `mu` (the FIPS 204 `externalMu` interface).
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] for an invalid signature and
/// propagates malformed encodings.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
pub fn verify_with_mu<P: MlDsaParams>(
    public_key: &[u8],
    mu: &[u8; 64],
    signature: &[u8],
) -> Result<()> {
    verify_prepared::<P, _>(
        &PortableMlDsaKernel::new(),
        public_key,
        Some(mu),
        &[],
        signature,
    )
}

/// Kernel-parameterized verification with a caller-supplied `mu`.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] for an invalid signature and
/// propagates malformed encodings or kernel failures.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
pub fn verify_with_mu_with_kernel<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    public_key: &[u8],
    mu: &[u8; 64],
    signature: &[u8],
) -> Result<()> {
    verify_prepared::<P, K>(kernel, public_key, Some(mu), &[], signature)
}

fn verify_prepared<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    public_key: &[u8],
    external_mu: Option<&[u8; 64]>,
    message: &[&[u8]],
    signature: &[u8],
) -> Result<()> {
    if public_key.len() != P::PUBLIC_KEY_BYTES || signature.len() != signature_bytes::<P>()? {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut rho = [0_u8; 32];
    let mut t1 = [zero_poly(); MAX_K];
    pk_decode::<P>(public_key, &mut rho, &mut t1)?;
    let mut c_tilde = [0_u8; 64];
    let mut z = [zero_poly(); MAX_L];
    let mut hint = [zero_poly(); MAX_K];
    sig_decode::<P>(
        signature,
        c_tilde.get_mut(..P::C_TILDE_BYTES).unwrap_or_default(),
        &mut z,
        &mut hint,
    )?;
    // FIPS 204 Algorithm 3 rejects `||z||_inf >= gamma1 - beta` before any
    // matrix expansion. `sigDecode` only enforces the representable range.
    if max_norm(&z, P::L) >= P::GAMMA1.wrapping_sub(P::BETA) {
        return Err(Error::authentication_failed(DETAIL_VERIFY));
    }
    let mut tr = [0_u8; 64];
    if external_mu.is_none() {
        let mut hasher = Shake256::new()?;
        hasher.update(public_key)?;
        hasher.squeeze(&mut tr)?;
    }
    let mut mu = [0_u8; 64];
    resolve_mu(&tr, external_mu, message, &mut mu)?;
    let mut c = sample_in_ball(c_tilde.get(..P::C_TILDE_BYTES).unwrap_or_default(), P::TAU)?;
    kernel.ntt(&mut c)?;
    // `z` and `t1` are transformed in place: their pre-NTT values are no
    // longer needed, so no second vector of each is kept alive.
    for poly in z.iter_mut().take(P::L) {
        kernel.ntt(poly)?;
    }
    for poly in t1.iter_mut().take(P::K) {
        for position in 0..N {
            set(
                poly,
                position,
                get(poly, position).wrapping_shl(crate::rounding::D),
            );
        }
        kernel.ntt(poly)?;
    }
    let mut w1 = [zero_poly(); MAX_K];
    // `A` is expanded row by row inside `recompute_w1` instead of being
    // materialized as a full k x l matrix.
    recompute_w1::<P, K>(kernel, &rho, &c, &z, &t1, &hint, &mut w1)?;
    check_challenge::<P>(
        &mu,
        &w1,
        c_tilde.get(..P::C_TILDE_BYTES).unwrap_or_default(),
    )
}

fn expand_seed(xi: &[u8; 32], k: u8, l: u8) -> Result<([u8; 32], ScrubBytes<64>, ScrubBytes<32>)> {
    let mut expanded = ScrubBytes::<128>::new();
    let mut hasher = Shake256::new()?;
    hasher.update(xi)?;
    hasher.update(&[k, l])?;
    hasher.squeeze(expanded.as_mut_slice())?;
    let mut rho = [0_u8; 32];
    let mut rho_prime = ScrubBytes::<64>::new();
    let mut key = ScrubBytes::<32>::new();
    rho.copy_from_slice(
        expanded
            .as_slice()
            .get(..32)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    );
    rho_prime.as_mut_slice().copy_from_slice(
        expanded
            .as_slice()
            .get(32..96)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    );
    key.as_mut_slice().copy_from_slice(
        expanded
            .as_slice()
            .get(96..128)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    );
    Ok((rho, rho_prime, key))
}

fn add_noise<P: MlDsaParams>(t: &mut [Poly], s2: &[Poly]) -> Result<()> {
    for row in 0..P::K {
        let poly = t.get_mut(row).ok_or(Error::internal(DETAIL_LENGTH))?;
        let noise = s2.get(row).ok_or(Error::internal(DETAIL_LENGTH))?;
        for index in 0..N {
            set(poly, index, add_mod_q(get(poly, index), get(noise, index)));
        }
    }
    Ok(())
}

fn encode_keypair<P: MlDsaParams>(
    rho: &[u8; 32],
    key: &[u8; 32],
    t: &mut [Poly],
    s1: &[Poly],
    s2: &[Poly],
    public_key: &mut [u8],
    secret_key: &mut [u8],
) -> Result<()> {
    let mut t1 = ScrubPolys::<MAX_K>::new();
    let mut t0 = ScrubPolys::<MAX_K>::new();
    for row in 0..P::K {
        let source = t.get_mut(row).ok_or(Error::internal(DETAIL_LENGTH))?;
        poly_canonical(source);
        for index in 0..N {
            let (high, low) = power2round(get(source, index));
            set(
                t1.get_mut(row).ok_or(Error::internal(DETAIL_LENGTH))?,
                index,
                high,
            );
            set(
                t0.get_mut(row).ok_or(Error::internal(DETAIL_LENGTH))?,
                index,
                low,
            );
        }
    }
    pk_encode::<P>(rho, t1.as_slice(), public_key)?;
    let mut tr = ScrubBytes::<64>::new();
    let mut hasher = Shake256::new()?;
    hasher.update(public_key)?;
    hasher.squeeze(tr.as_mut_slice())?;
    sk_encode::<P>(rho, key, tr.as_array(), s1, s2, t0.as_slice(), secret_key)
}

fn ntt_vector<K: MlDsaKernel>(kernel: &K, input: &[Poly], out: &mut [Poly]) -> Result<()> {
    for index in 0..input.len().min(out.len()) {
        if let (Some(source), Some(target)) = (input.get(index), out.get_mut(index)) {
            *target = *source;
            kernel.ntt(target)?;
        }
    }
    Ok(())
}

fn high_bits_vector<P: MlDsaParams>(w: &[Poly], w1: &mut [Poly]) -> Result<()> {
    for row in 0..P::K {
        if let (Some(poly), Some(target)) = (w.get(row), w1.get_mut(row)) {
            for index in 0..N {
                set(target, index, high_bits(get(poly, index), P::GAMMA2));
            }
        }
    }
    Ok(())
}

fn sample_challenge<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    mu: &[u8; 64],
    w1: &[Poly],
    c_tilde: &mut [u8; 64],
    c_hat: &mut Poly,
) -> Result<()> {
    let mut encoded = ScrubBytes::<1024>::new();
    let w1_length = P::K
        .checked_mul(P::W1_BITS)
        .and_then(|value| value.checked_mul(32))
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    w1_encode::<P>(
        w1,
        encoded
            .as_mut_slice()
            .get_mut(..w1_length)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut hasher = Shake256::new()?;
    hasher.update(mu)?;
    hasher.update(encoded.as_slice().get(..w1_length).unwrap_or_default())?;
    hasher.squeeze(
        c_tilde
            .get_mut(..P::C_TILDE_BYTES)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let sampled = ScrubPoly::from_poly(sample_in_ball(
        c_tilde.get(..P::C_TILDE_BYTES).unwrap_or_default(),
        P::TAU,
    )?);
    *c_hat = *sampled.as_array();
    kernel.ntt(c_hat)?;
    Ok(())
}

fn compute_z<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    y: &[Poly],
    c_hat: &Poly,
    s1_hat: &[Poly],
    z: &mut [Poly],
) -> Result<bool> {
    for column in 0..P::L {
        let mut cs1 = ScrubPoly::new();
        kernel.pointwise_mul(
            cs1.as_mut_array(),
            c_hat,
            s1_hat.get(column).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        kernel.inv_ntt(cs1.as_mut_array())?;
        if let (Some(mask), Some(out)) = (y.get(column), z.get_mut(column)) {
            for index in 0..N {
                set(
                    out,
                    index,
                    get(mask, index).wrapping_add(reduce32(get(cs1.as_array(), index))),
                );
            }
        }
    }
    Ok(max_norm(z, P::L) < P::GAMMA1.wrapping_sub(P::BETA))
}

fn compute_w0<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    w: &[Poly],
    c_hat: &Poly,
    s2_hat: &[Poly],
    w0: &mut [Poly],
    cs2_all: &mut [Poly],
) -> Result<bool> {
    for row in 0..P::K {
        let mut cs2 = ScrubPoly::new();
        kernel.pointwise_mul(
            cs2.as_mut_array(),
            c_hat,
            s2_hat.get(row).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        kernel.inv_ntt(cs2.as_mut_array())?;
        if let Some(slot) = cs2_all.get_mut(row) {
            *slot = *cs2.as_array();
        }
        if let (Some(poly), Some(target)) = (w.get(row), w0.get_mut(row)) {
            for index in 0..N {
                let value = sub_mod_q(get(poly, index), reduce32(get(cs2.as_array(), index)));
                set(target, index, low_bits(value, P::GAMMA2));
            }
        }
    }
    Ok(max_norm(w0, P::K) < P::GAMMA2.wrapping_sub(P::BETA))
}

fn compute_ct0<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    c_hat: &Poly,
    t0_hat: &[Poly],
    ct0: &mut [Poly],
) -> Result<bool> {
    for row in 0..P::K {
        let mut product = ScrubPoly::new();
        kernel.pointwise_mul(
            product.as_mut_array(),
            c_hat,
            t0_hat.get(row).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        kernel.inv_ntt(product.as_mut_array())?;
        if let Some(slot) = ct0.get_mut(row) {
            for index in 0..N {
                set(slot, index, reduce32(get(product.as_array(), index)));
            }
        }
    }
    Ok(max_norm(ct0, P::K) < P::GAMMA2)
}

fn build_hint<P: MlDsaParams>(
    w: &[Poly],
    cs2_all: &[Poly],
    ct0: &[Poly],
    hint: &mut [Poly],
) -> Result<bool> {
    for row in 0..P::K {
        let ct0_poly = ct0.get(row).ok_or(Error::internal(DETAIL_LENGTH))?;
        let w_poly = w.get(row).ok_or(Error::internal(DETAIL_LENGTH))?;
        let cs2_poly = cs2_all.get(row).ok_or(Error::internal(DETAIL_LENGTH))?;
        let target = hint.get_mut(row).ok_or(Error::internal(DETAIL_LENGTH))?;
        for index in 0..N {
            let high = add_mod_q(
                sub_mod_q(get(w_poly, index), reduce32(get(cs2_poly, index))),
                get(ct0_poly, index),
            );
            set(
                target,
                index,
                i32::from(make_hint(
                    get(ct0_poly, index).wrapping_neg(),
                    high,
                    P::GAMMA2,
                )),
            );
        }
    }
    Ok(count_hints(hint, P::K) <= P::OMEGA)
}

fn sign_context<'a>(
    matrix: &'a [Poly],
    s1_hat: &'a [Poly],
    s2_hat: &'a [Poly],
    t0_hat: &'a [Poly],
    mu: &'a [u8; 64],
    rho_pp: &'a [u8; 64],
) -> SignContext<'a> {
    SignContext {
        matrix,
        s1_hat,
        s2_hat,
        t0_hat,
        mu,
        rho_pp,
    }
}

struct SignContext<'a> {
    matrix: &'a [Poly],
    s1_hat: &'a [Poly],
    s2_hat: &'a [Poly],
    t0_hat: &'a [Poly],
    mu: &'a [u8; 64],
    rho_pp: &'a [u8; 64],
}

struct SignAttemptWork {
    y: ScrubPolys<MAX_L>,
    w: ScrubPolys<MAX_K>,
    w1: ScrubPolys<MAX_K>,
    c_tilde: ScrubBytes<64>,
    c_hat: ScrubPoly,
    z: ScrubPolys<MAX_L>,
    w0: ScrubPolys<MAX_K>,
    cs2_all: ScrubPolys<MAX_K>,
    ct0: ScrubPolys<MAX_K>,
    hint: ScrubPolys<MAX_K>,
}

impl SignAttemptWork {
    const fn new() -> Self {
        Self {
            y: ScrubPolys::new(),
            w: ScrubPolys::new(),
            w1: ScrubPolys::new(),
            c_tilde: ScrubBytes::new(),
            c_hat: ScrubPoly::new(),
            z: ScrubPolys::new(),
            w0: ScrubPolys::new(),
            cs2_all: ScrubPolys::new(),
            ct0: ScrubPolys::new(),
            hint: ScrubPolys::new(),
        }
    }
}

fn sign_attempt<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    context: &SignContext<'_>,
    kappa: u16,
    signature: &mut [u8],
) -> Result<bool> {
    let mut work = SignAttemptWork::new();
    let y_out = work
        .y
        .as_mut_slice()
        .get_mut(..P::L)
        .ok_or(Error::internal(DETAIL_LENGTH))?;
    expand_mask(context.rho_pp, kappa, P::GAMMA1, y_out)?;
    matrix_times_vector::<P, K>(
        kernel,
        context.matrix,
        work.y.as_slice(),
        work.w.as_mut_slice(),
    )?;
    high_bits_vector::<P>(work.w.as_slice(), work.w1.as_mut_slice())?;
    sample_challenge::<P, K>(
        kernel,
        context.mu,
        work.w1.as_slice(),
        work.c_tilde.as_mut_array(),
        work.c_hat.as_mut_array(),
    )?;
    if !compute_z::<P, K>(
        kernel,
        work.y.as_slice(),
        work.c_hat.as_array(),
        context.s1_hat,
        work.z.as_mut_slice(),
    )? {
        return Ok(false);
    }
    if !compute_w0::<P, K>(
        kernel,
        work.w.as_slice(),
        work.c_hat.as_array(),
        context.s2_hat,
        work.w0.as_mut_slice(),
        work.cs2_all.as_mut_slice(),
    )? {
        return Ok(false);
    }
    if !compute_ct0::<P, K>(
        kernel,
        work.c_hat.as_array(),
        context.t0_hat,
        work.ct0.as_mut_slice(),
    )? {
        return Ok(false);
    }
    finish_attempt::<P>(&mut work, signature)
}

fn finish_attempt<P: MlDsaParams>(
    work: &mut SignAttemptWork,
    signature: &mut [u8],
) -> Result<bool> {
    if !build_hint::<P>(
        work.w.as_slice(),
        work.cs2_all.as_slice(),
        work.ct0.as_slice(),
        work.hint.as_mut_slice(),
    )? {
        return Ok(false);
    }
    sig_encode::<P>(
        work.c_tilde
            .as_slice()
            .get(..P::C_TILDE_BYTES)
            .unwrap_or_default(),
        work.z.as_slice(),
        work.hint.as_slice(),
        signature,
    )?;
    Ok(true)
}

fn recompute_w1<P: MlDsaParams, K: MlDsaKernel>(
    kernel: &K,
    rho: &[u8; 32],
    c_hat: &Poly,
    z_hat: &[Poly],
    t1_hat: &[Poly],
    hint: &[Poly],
    w1: &mut [Poly],
) -> Result<()> {
    for row in 0..P::K {
        let mut accumulator = zero_poly();
        for column in 0..P::L {
            // Expand one entry of A on the fly. Each entry is consumed
            // exactly once here, so storing the whole matrix only to read it
            // back would waste k x l polynomial slots of stack.
            let a = rej_ntt_poly(
                rho,
                u8::try_from(column).map_err(|_| Error::overflow(DETAIL_LENGTH))?,
                u8::try_from(row).map_err(|_| Error::overflow(DETAIL_LENGTH))?,
            )?;
            let v = z_hat.get(column).ok_or(Error::internal(DETAIL_LENGTH))?;
            pointwise_accumulate(kernel, &mut accumulator, &a, v)?;
        }
        let mut product = ScrubPoly::new();
        kernel.pointwise_mul(
            product.as_mut_array(),
            c_hat,
            t1_hat.get(row).ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
        for index in 0..N {
            let value = sub_mod_q(get(&accumulator, index), get(product.as_array(), index));
            set(&mut accumulator, index, value);
        }
        kernel.inv_ntt(&mut accumulator)?;
        if let Some(target) = w1.get_mut(row) {
            for index in 0..N {
                let hint_value = u8::try_from(get(
                    hint.get(row).ok_or(Error::internal(DETAIL_HINT))?,
                    index,
                ))
                .unwrap_or(0);
                set(
                    target,
                    index,
                    use_hint(hint_value, get(&accumulator, index), P::GAMMA2),
                );
            }
        }
    }
    Ok(())
}

fn check_challenge<P: MlDsaParams>(mu: &[u8; 64], w1: &[Poly], c_tilde: &[u8]) -> Result<()> {
    let mut encoded = [0_u8; 1024];
    let w1_length = P::K
        .checked_mul(P::W1_BITS)
        .and_then(|value| value.checked_mul(32))
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    w1_encode::<P>(
        w1,
        encoded
            .get_mut(..w1_length)
            .ok_or(Error::internal(DETAIL_LENGTH))?,
    )?;
    let mut expected = [0_u8; 64];
    {
        let mut hasher = Shake256::new()?;
        hasher.update(mu)?;
        hasher.update(encoded.get(..w1_length).unwrap_or_default())?;
        hasher.squeeze(
            expected
                .get_mut(..P::C_TILDE_BYTES)
                .ok_or(Error::internal(DETAIL_LENGTH))?,
        )?;
    }
    if eq_bytes(
        expected.get(..P::C_TILDE_BYTES).unwrap_or_default(),
        c_tilde,
    ) {
        Ok(())
    } else {
        Err(Error::authentication_failed(DETAIL_VERIFY))
    }
}
