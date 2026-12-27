//! Orchestration of FN-DSA key generation, signing and verification.
//!
//! Every function is generic over the ring degree `N`; the public typed API in
//! the crate root instantiates `N = 512` and `N = 1024`. Buffers are fixed
//! size, and every decoder is length-checked.

use crate::codec::{
    comp_decode, comp_encode, modq_decode, modq_encode, trim_i8_decode, trim_i8_encode,
};
use crate::fft::fft;
use crate::fp::{Fp, ONE, fp_mul, fp_of, fp_rint, fp_sub};
use crate::hash::hash_to_point_vartime;
use crate::ntt::{complete_private, compute_public, to_ntt_monty, verify_raw};
use crate::params::max_fg_bits;
use crate::prng::Prng;
use crate::sampler::SamplerContext;
use crate::sign::{sign_dyn, wipe};
use pqcore_hash::{Shake256, ShakeReader};
use pqcore_types::{Error, Result};

/// Detail value for a malformed public key.
pub const DETAIL_PUBLIC_KEY: u32 = 0x0F50;
/// Detail value for a malformed secret key.
pub const DETAIL_SECRET_KEY: u32 = 0x0F51;
/// Detail value for a malformed signature.
pub const DETAIL_SIGNATURE: u32 = 0x0F52;
/// Detail value for an authentication failure.
pub const DETAIL_AUTH: u32 = 0x0F53;
/// Detail value for a hashing failure.
pub const DETAIL_HASH: u32 = 0x0F54;
/// Detail value for an internal failure.
pub const DETAIL_INTERNAL: u32 = 0x0F55;

/// Bound on padded-format signing attempts.
const MAX_PADDED_ATTEMPTS: u32 = 1 << 20;

/// Header byte of a public key: `0x00 + logn`.
pub const fn public_key_header(logn: u32) -> u8 {
    0x00_u8.wrapping_add(logn as u8)
}

/// Header byte of a secret key: `0x50 + logn`.
pub const fn secret_key_header(logn: u32) -> u8 {
    0x50_u8.wrapping_add(logn as u8)
}

/// Header byte of a compressed signature: `0x20 + logn` (NIST submission
/// convention).
pub const fn compressed_header(logn: u32) -> u8 {
    0x20_u8.wrapping_add(logn as u8)
}

/// Header byte of a padded signature: `0x30 + logn` (Falcon 2021
/// convention, which embeds the nonce).
pub const fn padded_header(logn: u32) -> u8 {
    0x30_u8.wrapping_add(logn as u8)
}

/// Decodes and validates a public key into its polynomial form.
///
/// # Errors
///
/// Rejects a wrong length, header, or non-canonical coefficient.
pub fn decode_public_key<const N: usize>(encoded: &[u8], logn: u32) -> Result<[u16; N]> {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    if n > N || encoded.len() != 1_usize.wrapping_add((n.wrapping_mul(14)).wrapping_add(7) >> 3) {
        return Err(Error::invalid_length(DETAIL_PUBLIC_KEY));
    }
    if encoded.first().copied() != Some(public_key_header(logn)) {
        return Err(Error::invalid_argument(DETAIL_PUBLIC_KEY));
    }
    let mut h = [0_u16; N];
    let body = encoded.get(1..).unwrap_or(&[]);
    let read = modq_decode(h.get_mut(..n).unwrap_or(&mut []), body)
        .map_err(|_| Error::invalid_argument(DETAIL_PUBLIC_KEY))?;
    if read != body.len() {
        return Err(Error::invalid_length(DETAIL_PUBLIC_KEY));
    }
    Ok(h)
}

/// Encodes a public key polynomial.
///
/// # Errors
///
/// Rejects a short output buffer or a coefficient outside `0..q`.
pub fn encode_public_key<const N: usize>(h: &[u16; N], logn: u32, out: &mut [u8]) -> Result<()> {
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    let expected = 1_usize.wrapping_add((n.wrapping_mul(14)).wrapping_add(7) >> 3);
    if n > N || out.len() != expected {
        return Err(Error::invalid_length(DETAIL_PUBLIC_KEY));
    }
    if let Some(slot) = out.first_mut() {
        *slot = public_key_header(logn);
    }
    let body = out.get_mut(1..).unwrap_or(&mut []);
    let written = modq_encode(body, h.get(..n).unwrap_or(&[]))?;
    if written != body.len() {
        return Err(Error::internal(DETAIL_PUBLIC_KEY));
    }
    Ok(())
}

/// Decodes the private polynomials `f`, `g`, `F` from an encoded secret key.
///
/// # Errors
///
/// Rejects a wrong length, header, or non-canonical encoding.
pub fn decode_secret_key<const N: usize>(
    encoded: &[u8],
    logn: u32,
) -> Result<([i8; N], [i8; N], [i8; N])> {
    if encoded.first().copied() != Some(secret_key_header(logn)) {
        return Err(Error::invalid_argument(DETAIL_SECRET_KEY));
    }
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    if n > N {
        return Err(Error::invalid_length(DETAIL_SECRET_KEY));
    }
    let mut f = [0_i8; N];
    let mut g = [0_i8; N];
    let mut big_f = [0_i8; N];
    let mut position = 1_usize;
    let rest = encoded.get(position..).unwrap_or(&[]);
    let read = trim_i8_decode(
        f.get_mut(..n).unwrap_or(&mut []),
        u32::from(max_fg_bits(logn)),
        rest,
    )
    .map_err(|_| Error::invalid_argument(DETAIL_SECRET_KEY))?;
    position = position.wrapping_add(read);
    let rest = encoded.get(position..).unwrap_or(&[]);
    let read = trim_i8_decode(
        g.get_mut(..n).unwrap_or(&mut []),
        u32::from(max_fg_bits(logn)),
        rest,
    )
    .map_err(|_| Error::invalid_argument(DETAIL_SECRET_KEY))?;
    position = position.wrapping_add(read);
    let rest = encoded.get(position..).unwrap_or(&[]);
    let read = trim_i8_decode(big_f.get_mut(..n).unwrap_or(&mut []), 8, rest)
        .map_err(|_| Error::invalid_argument(DETAIL_SECRET_KEY))?;
    position = position.wrapping_add(read);
    if position != encoded.len() {
        return Err(Error::invalid_length(DETAIL_SECRET_KEY));
    }
    Ok((f, g, big_f))
}

/// Encodes `f`, `g`, `F` into a secret key.
///
/// # Errors
///
/// Rejects a short output buffer or a coefficient outside its bit width.
pub fn encode_secret_key<const N: usize>(
    f: &[i8; N],
    g: &[i8; N],
    big_f: &[i8; N],
    logn: u32,
    out: &mut [u8],
) -> Result<()> {
    if let Some(slot) = out.first_mut() {
        *slot = secret_key_header(logn);
    }
    let n = 1_usize.checked_shl(logn).unwrap_or(0);
    if n > N {
        return Err(Error::invalid_length(DETAIL_SECRET_KEY));
    }
    let mut position = 1_usize;
    for (values, bits) in [
        (f.get(..n).unwrap_or(&[]), max_fg_bits(logn)),
        (g.get(..n).unwrap_or(&[]), max_fg_bits(logn)),
        (big_f.get(..n).unwrap_or(&[]), 8_u8),
    ] {
        let rest = out.get_mut(position..).unwrap_or(&mut []);
        let written = trim_i8_encode(rest, values, u32::from(bits))
            .map_err(|_| Error::invalid_argument(DETAIL_SECRET_KEY))?;
        position = position.wrapping_add(written);
    }
    if position != out.len() {
        return Err(Error::invalid_length(DETAIL_SECRET_KEY));
    }
    Ok(())
}

/// Hashes `nonce || message` into a flipped SHAKE256 context.
///
/// # Errors
///
/// Propagates SHAKE failures.
pub fn hash_message(nonce: &[u8; 40], message: &[u8]) -> Result<ShakeReader> {
    let mut hasher = Shake256::new().map_err(|_| Error::internal(DETAIL_HASH))?;
    hasher
        .update(nonce)
        .map_err(|_| Error::internal(DETAIL_HASH))?;
    hasher
        .update(message)
        .map_err(|_| Error::internal(DETAIL_HASH))?;
    hasher.finalize().map_err(|_| Error::internal(DETAIL_HASH))
}

/// Verifies a decoded signature against a decoded public key.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticationFailed`] when the signature is invalid.
///
/// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
pub fn verify_decoded<const N: usize>(
    h: &[u16; N],
    nonce: &[u8; 40],
    message: &[u8],
    signature: &[i16; N],
    logn: u32,
) -> Result<()> {
    let mut hntt = *h;
    to_ntt_monty(&mut hntt, logn);
    let mut reader = hash_message(nonce, message)?;
    let mut point = [0_u16; N];
    hash_to_point_vartime(&mut reader, &mut point)?;
    let mut tmp = [0_u16; N];
    if verify_raw(&point, signature, &hntt, logn, &mut tmp) {
        Ok(())
    } else {
        Err(Error::authentication_failed(DETAIL_AUTH))
    }
}

/// Decodes a compressed signature body (header included) into `s2`.
///
/// # Errors
///
/// Rejects a wrong header, non-canonical encoding, or trailing bytes.
pub fn decode_compressed_signature<const N: usize>(body: &[u8], logn: u32) -> Result<[i16; N]> {
    if body.first().copied() != Some(compressed_header(logn)) {
        return Err(Error::invalid_argument(DETAIL_SIGNATURE));
    }
    let payload = body.get(1..).unwrap_or(&[]);
    let mut signature = [0_i16; N];
    let read = comp_decode(&mut signature, payload)
        .map_err(|_| Error::invalid_argument(DETAIL_SIGNATURE))?;
    if read != payload.len() {
        return Err(Error::invalid_length(DETAIL_SIGNATURE));
    }
    Ok(signature)
}

/// Encodes a compressed signature body (header included).
///
/// # Errors
///
/// Rejects a short output buffer or an out-of-range coefficient.
pub fn encode_compressed_signature<const N: usize>(
    signature: &[i16; N],
    logn: u32,
    out: &mut [u8],
) -> Result<usize> {
    if let Some(slot) = out.first_mut() {
        *slot = compressed_header(logn);
    }
    let body = out.get_mut(1..).unwrap_or(&mut []);
    let written = comp_encode(body, signature)?;
    Ok(written.wrapping_add(1))
}

/// Decodes a padded signature: header, 40-byte nonce, compressed body,
/// zero padding.
///
/// # Errors
///
/// Rejects a wrong header, non-canonical body, non-zero padding, or a
/// signature that is too long for the padded format.
pub fn decode_padded_signature<const N: usize>(
    encoded: &[u8],
    logn: u32,
) -> Result<([u8; 40], [i16; N])> {
    if encoded.first().copied() != Some(padded_header(logn)) {
        return Err(Error::invalid_argument(DETAIL_SIGNATURE));
    }
    let mut nonce = [0_u8; 40];
    nonce.copy_from_slice(encoded.get(1..41).unwrap_or(&[0_u8; 40]));
    let payload = encoded.get(41..).unwrap_or(&[]);
    let mut signature = [0_i16; N];
    let read = comp_decode(&mut signature, payload)
        .map_err(|_| Error::invalid_argument(DETAIL_SIGNATURE))?;
    // Everything after the encoded body must be zero padding.
    for byte in payload.get(read..).unwrap_or(&[]) {
        if *byte != 0 {
            return Err(Error::invalid_argument(DETAIL_SIGNATURE));
        }
    }
    Ok((nonce, signature))
}

/// Encodes a padded signature, returning the used length.
///
/// # Errors
///
/// Rejects a short output buffer, an out-of-range coefficient, or a
/// compressed body that does not fit.
pub fn encode_padded_signature<const N: usize>(
    nonce: &[u8; 40],
    signature: &[i16; N],
    logn: u32,
    out: &mut [u8],
) -> Result<usize> {
    if out.len() < 41 {
        return Err(Error::invalid_length(DETAIL_SIGNATURE));
    }
    if let Some(slot) = out.first_mut() {
        *slot = padded_header(logn);
    }
    if let Some(slot) = out.get_mut(1..41) {
        slot.copy_from_slice(nonce);
    }
    let body = out.get_mut(41..).unwrap_or(&mut []);
    let written = comp_encode(body, signature)?;
    let total = written.wrapping_add(41);
    for byte in out.get_mut(total..).unwrap_or(&mut []) {
        *byte = 0;
    }
    Ok(total)
}

/// Signs a hashed message with an explicit sampler seed.
///
/// This is the reproducible entry point used by the KAT harness: `seed` is
/// the 48-byte value the NIST generator feeds to SHAKE256 before the sampler.
///
/// # Errors
///
/// Propagates malformed keys or a signing failure.
pub fn sign_with_seed<const N: usize>(
    f: &[i8; N],
    g: &[i8; N],
    big_f: &[i8; N],
    big_g: &[i8; N],
    point: &[u16; N],
    seed: &[u8; 48],
    logn: u32,
) -> Result<[i16; N]> {
    let mut reader = sampler_reader(seed)?;
    sign_with_reader::<N>(f, g, big_f, big_g, point, &mut reader, logn)
}

/// Creates the SHAKE256 stream that seeds the sampler.
///
/// # Errors
///
/// Propagates SHAKE failures.
pub fn sampler_reader(seed: &[u8; 48]) -> Result<ShakeReader> {
    let mut hasher = Shake256::new().map_err(|_| Error::internal(DETAIL_HASH))?;
    hasher
        .update(seed)
        .map_err(|_| Error::internal(DETAIL_HASH))?;
    hasher.finalize().map_err(|_| Error::internal(DETAIL_HASH))
}

/// Signs a hashed message, drawing sampler randomness from `reader`.
///
/// # Errors
///
/// Propagates malformed keys or a signing failure.
pub fn sign_with_reader<const N: usize>(
    f: &[i8; N],
    g: &[i8; N],
    big_f: &[i8; N],
    big_g: &[i8; N],
    point: &[u16; N],
    reader: &mut ShakeReader,
    logn: u32,
) -> Result<[i16; N]> {
    let mut signature = [0_i16; N];
    sign_dyn::<N>(&mut signature, reader, f, g, big_f, big_g, point, logn)?;
    Ok(signature)
}

/// Completes a private key by recomputing `G` from `f`, `g` and `F`.
///
/// # Errors
///
/// Rejects an unusable private key.
pub fn complete_private_key<const N: usize>(
    f: &[i8; N],
    g: &[i8; N],
    big_f: &[i8; N],
    logn: u32,
) -> Result<[i8; N]> {
    let mut big_g = [0_i8; N];
    let mut tmp = [0_u16; 2048];
    let tmp = tmp.get_mut(..N.wrapping_mul(2)).unwrap_or(&mut []);
    if complete_private(&mut big_g, f, g, big_f, logn, tmp) {
        Ok(big_g)
    } else {
        Err(Error::invalid_argument(DETAIL_SECRET_KEY))
    }
}

/// Recomputes the public key from `f` and `g`.
///
/// # Errors
///
/// Rejects a non-invertible private key.
pub fn public_from_private<const N: usize>(
    f: &[i8; N],
    g: &[i8; N],
    logn: u32,
) -> Result<[u16; N]> {
    let mut h = [0_u16; N];
    let mut tmp = [0_u16; N];
    if compute_public(&mut h, f, g, logn, &mut tmp) {
        Ok(h)
    } else {
        Err(Error::invalid_argument(DETAIL_SECRET_KEY))
    }
}

/// Fixed-point helper kept public for the kernel/back-end split: converts an
/// integer polynomial to fixed point.
pub fn integer_poly_to_fp<const N: usize>(values: &[i16; N]) -> [Fp; N] {
    let mut out = [0 as Fp; N];
    for (slot, value) in out.iter_mut().zip(values.iter()) {
        *slot = fp_of(i64::from(*value));
    }
    out
}

/// Rounds a fixed-point polynomial to integers.
pub fn fp_poly_to_integer<const N: usize>(values: &[Fp; N]) -> [i16; N] {
    let mut out = [0_i16; N];
    for (slot, value) in out.iter_mut().zip(values.iter()) {
        let rounded = fp_rint(*value);
        let bits = u16::try_from(rounded & 0xFFFF).unwrap_or(0);
        *slot = i16::from_ne_bytes(bits.to_ne_bytes());
    }
    out
}

/// Applies one fixed-point FFT layer to a polynomial (used by back-end tests).
pub fn fft_poly<const N: usize>(values: &mut [Fp; N], logn: u32) {
    fft(values, logn);
}

/// Scales a fixed-point value by `1/2`.
pub fn half(value: Fp) -> Fp {
    value >> 1
}

/// Multiplies two fixed-point values.
pub fn multiply(left: Fp, right: Fp) -> Fp {
    fp_mul(left, right)
}

/// Subtracts two fixed-point values.
pub fn subtract(left: Fp, right: Fp) -> Fp {
    fp_sub(left, right)
}

/// The fixed-point value one.
pub const FP_ONE: Fp = ONE;

/// Instantiates a sampler context (used by kernel tests).
///
/// # Errors
///
/// Propagates PRNG failures.
pub fn sampler_context(source: &mut ShakeReader, logn: u32) -> Result<SamplerContext> {
    SamplerContext::new(source, logn)
}

/// Instantiates the sampler PRNG (used by kernel tests).
///
/// # Errors
///
/// Propagates PRNG failures.
pub fn sampler_prng(source: &mut ShakeReader) -> Result<Prng> {
    Prng::init(source)
}

/// Wipes fixed-point scratch space.
pub fn wipe_fp(values: &mut [Fp]) {
    wipe(values);
}

/// Signs a hashed message, drawing sampler randomness from `reader`, using a caller-owned workspace.
///
/// # Errors
///
/// Propagates malformed keys or a signing failure.
#[allow(clippy::too_many_arguments)]
pub fn sign_with_reader_with_workspace<const N: usize>(
    f: &[i8; N],
    g: &[i8; N],
    big_f: &[i8; N],
    big_g: &[i8; N],
    point: &[u16; N],
    reader: &mut ShakeReader,
    logn: u32,
    ws: &mut crate::sign::SignWorkspace,
) -> Result<[i16; N]> {
    let mut signature = [0_i16; N];
    let result = crate::sign::sign_dyn_with_workspace::<N>(
        &mut signature,
        reader,
        f,
        g,
        big_f,
        big_g,
        point,
        logn,
        ws,
    );
    if result.is_err() {
        // zeroize signature on error
        for slot in signature.iter_mut() {
            *slot = 0;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
    result.map(|()| signature)
}

/// Signs a message and writes the fixed-length padded signature using a caller-owned workspace.
///
/// The workspace is zeroized on entry and on every exit path.
///
/// # Errors
///
/// Rejects malformed keys, a short output buffer, or a signing failure.
pub fn sign_padded_with_workspace<
    const N: usize,
    const SIG: usize,
    P: crate::params::FnDsaParams,
>(
    secret_key: &[u8],
    message: &[u8],
    nonce: &[u8; 40],
    seed: &[u8; 48],
    out: &mut [u8],
    ws: &mut crate::sign::SignWorkspace,
) -> Result<()> {
    let logn = P::LOGN;
    ws.zeroize();
    if N != P::N || out.len() != SIG {
        ws.zeroize();
        return Err(Error::invalid_length(DETAIL_SIGNATURE));
    }
    let (f, g, big_f) = decode_secret_key::<N>(secret_key, logn).inspect_err(|_| {
        ws.zeroize();
    })?;
    let big_g = complete_private_key::<N>(&f, &g, &big_f, logn).inspect_err(|_| {
        ws.zeroize();
    })?;
    let mut message_hash = hash_message(nonce, message).inspect_err(|_| {
        ws.zeroize();
    })?;
    let mut point = [0_u16; N];
    hash_to_point_vartime(&mut message_hash, &mut point).inspect_err(|_| {
        ws.zeroize();
    })?;
    let mut reader = sampler_reader(seed).inspect_err(|_| {
        ws.zeroize();
    })?;
    // The padded format is fixed length: retry with fresh sampler randomness
    // until the compressed body fits, exactly like the Falcon API.
    for _ in 0..MAX_PADDED_ATTEMPTS {
        let signature = match sign_with_reader_with_workspace::<N>(
            &f,
            &g,
            &big_f,
            &big_g,
            &point,
            &mut reader,
            logn,
            ws,
        ) {
            Ok(s) => s,
            Err(e) => {
                ws.zeroize();
                return Err(e);
            }
        };
        if encode_padded_signature::<N>(nonce, &signature, logn, out).is_ok() {
            ws.zeroize();
            return Ok(());
        }
        // signature not secret but contains signature; zeroize before retry
        // (workspace already zeroized by sign_dyn_with_workspace)
    }
    ws.zeroize();
    // zeroize output on error
    for slot in out.iter_mut() {
        *slot = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    Err(Error::internal(DETAIL_SIGNATURE))
}

/// Signs a message and writes the fixed-length padded signature.
///
/// # Errors
///
/// Rejects malformed keys, a short output buffer, or a signing failure.
pub fn sign_padded<const N: usize, const SIG: usize, P: crate::params::FnDsaParams>(
    secret_key: &[u8],
    message: &[u8],
    nonce: &[u8; 40],
    seed: &[u8; 48],
    out: &mut [u8],
) -> Result<()> {
    let mut ws = crate::sign::SignWorkspace::new();
    let result =
        sign_padded_with_workspace::<N, SIG, P>(secret_key, message, nonce, seed, out, &mut ws);
    ws.zeroize();
    result
}

/// Verifies a fixed-length padded signature.
///
/// # Errors
///
/// Rejects malformed inputs and returns an authentication failure for an
/// invalid signature.
pub fn verify_padded<const N: usize, P: crate::params::FnDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let logn = P::LOGN;
    if N != P::N {
        return Err(Error::invalid_length(DETAIL_SIGNATURE));
    }
    let h = decode_public_key::<N>(public_key, logn)?;
    let (nonce, decoded) = decode_padded_signature::<N>(signature, logn)?;
    crate::ntt::check_signature_coefficients(&decoded)?;
    verify_decoded::<N>(&h, &nonce, message, &decoded, logn)
}

/// Verifies a compressed NIST-format signature body with a separate nonce.
///
/// # Errors
///
/// Rejects malformed inputs and returns an authentication failure for an
/// invalid signature.
pub fn verify_compressed<const N: usize, P: crate::params::FnDsaParams>(
    public_key: &[u8],
    message: &[u8],
    nonce: &[u8; 40],
    signature: &[u8],
) -> Result<()> {
    let logn = P::LOGN;
    if N != P::N {
        return Err(Error::invalid_length(DETAIL_SIGNATURE));
    }
    let h = decode_public_key::<N>(public_key, logn)?;
    let decoded = decode_compressed_signature::<N>(signature, logn)?;
    crate::ntt::check_signature_coefficients(&decoded)?;
    verify_decoded::<N>(&h, nonce, message, &decoded, logn)
}
