//! HQC-KEM: the salted Fujisaki-Okamoto transform with implicit rejection.

use pqcore_ct::{eq_mask_u8, select_u8};
use pqcore_hash::{Shake256, ShakeReader};
use pqcore_secret::SecretBytes;
use pqcore_types::{Error, Result};

use crate::hash;
use crate::kernel::HqcKernel;
use crate::params::{MAX_K_BYTES, MAX_N1N2_BYTES, MAX_PK_BYTES, Shape};
use crate::pke;
use crate::poly::{self, MAX_VEC_BYTES};

const SEED_BYTES: usize = 32;
const SALT_BYTES: usize = 16;
const DETAIL_LENGTH: u32 = 0x1101;

fn length_error() -> Error {
    Error::invalid_length(DETAIL_LENGTH)
}

/// Parameter-set binding byte absorbed after the KEM seed (`k / 8`).
fn binding_byte(shape: Shape) -> u8 {
    u8::try_from(shape.k_bytes).unwrap_or(0)
}

/// Starts `SHAKE256(seed || k/8)`.
fn seed_reader(shape: Shape, seed: &[u8]) -> Result<ShakeReader> {
    let mut xof = Shake256::new()?;
    xof.update(seed)?;
    xof.update(&[binding_byte(shape)])?;
    xof.finalize()
}

/// Derives the PKE seed from the KEM seed.
fn derive_pke_seed(shape: Shape, seed: &[u8; SEED_BYTES], out: &mut [u8]) -> Result<()> {
    let mut reader = seed_reader(shape, seed)?;
    reader.squeeze(out)
}

/// Deterministic HQC-KEM key generation.
pub(crate) fn keygen_derand<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    seed: &[u8; SEED_BYTES],
    ek: &mut [u8],
    dk: &mut [u8; SEED_BYTES],
) -> Result<()> {
    if ek.len() != shape.pk_bytes || shape.sk_bytes != SEED_BYTES {
        return Err(length_error());
    }
    let mut seed_pke = SecretBytes::<SEED_BYTES>::zeroed();
    derive_pke_seed(shape, seed, seed_pke.as_mut_secret_slice())?;
    let mut pke_dk = SecretBytes::<SEED_BYTES>::zeroed();
    let pke_seed: &[u8; SEED_BYTES] = seed_pke
        .as_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let pke_secret: &mut [u8; SEED_BYTES] = pke_dk
        .as_mut_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    pke::keygen(kernel, shape, pke_seed, ek, pke_secret)?;
    for (slot, value) in dk.iter_mut().zip(seed.iter()) {
        *slot = *value;
    }
    Ok(())
}

/// Deterministic encapsulation from a caller-supplied message and salt.
pub(crate) fn encaps_derand<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    ek: &[u8],
    message: &[u8],
    salt: &[u8; SALT_BYTES],
    ct: &mut [u8],
    ss: &mut [u8; 32],
) -> Result<()> {
    if ek.len() != shape.pk_bytes || ct.len() != shape.ct_bytes || message.len() != shape.k_bytes {
        return Err(length_error());
    }
    let mut hash_ek = [0_u8; 32];
    hash::hash_h(&[ek], &mut hash_ek)?;
    let mut k_theta = SecretBytes::<64>::zeroed();
    let digest: &mut [u8; 64] = k_theta
        .as_mut_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    hash::hash_g(&[&hash_ek, message, salt], digest)?;
    let mut theta = SecretBytes::<SEED_BYTES>::zeroed();
    let theta_source = k_theta
        .as_secret_slice()
        .get(SEED_BYTES..)
        .ok_or_else(length_error)?;
    poly::copy_into(theta.as_mut_secret_slice(), theta_source)?;
    let theta_ref: &[u8; SEED_BYTES] = theta
        .as_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let vec_bytes = shape.n.div_ceil(8);
    let (u, rest) = ct
        .split_at_mut_checked(vec_bytes)
        .ok_or_else(length_error)?;
    let (v, salt_target) = rest
        .split_at_mut_checked(shape.n1n2_bytes)
        .ok_or_else(length_error)?;
    pke::encrypt(kernel, shape, ek, message, theta_ref, u, v)?;
    poly::copy_into(salt_target, salt)?;
    let key_source = k_theta
        .as_secret_slice()
        .get(..SEED_BYTES)
        .ok_or_else(length_error)?;
    poly::copy_into(ss, key_source)
}

/// Parsed KEM ciphertext parts.
struct CiphertextParts<'a> {
    u: &'a [u8],
    v: &'a [u8],
    salt: &'a [u8; SALT_BYTES],
}

/// Splits a KEM ciphertext into `u`, `v`, and the salt.
fn parse_ciphertext(shape: Shape, ct: &[u8]) -> Result<CiphertextParts<'_>> {
    if ct.len() != shape.ct_bytes {
        return Err(length_error());
    }
    let vec_bytes = shape.n.div_ceil(8);
    let u = ct.get(..vec_bytes).ok_or_else(length_error)?;
    let v_end = vec_bytes.wrapping_add(shape.n1n2_bytes);
    let v = ct.get(vec_bytes..v_end).ok_or_else(length_error)?;
    let salt_bytes = ct.get(v_end..).ok_or_else(length_error)?;
    let salt: &[u8; SALT_BYTES] = salt_bytes.try_into().map_err(|_| length_error())?;
    Ok(CiphertextParts { u, v, salt })
}

/// Re-derives the PKE key pair and `sigma` from the KEM seed.
fn expand_decapsulation_key(
    shape: Shape,
    dk: &[u8; SEED_BYTES],
    seed_pke: &mut [u8],
    sigma: &mut [u8],
) -> Result<()> {
    let mut reader = seed_reader(shape, dk)?;
    reader.squeeze(seed_pke)?;
    let target = sigma.get_mut(..shape.k_bytes).ok_or_else(length_error)?;
    reader.squeeze(target)
}

/// Working state of one decapsulation, zeroized through [`SecretBytes`].
struct DecapsState {
    seed_pke: SecretBytes<SEED_BYTES>,
    sigma: SecretBytes<MAX_K_BYTES>,
    ek: SecretBytes<MAX_PK_BYTES>,
    pke_dk: SecretBytes<SEED_BYTES>,
    message: SecretBytes<MAX_K_BYTES>,
    k_theta: SecretBytes<64>,
    theta: SecretBytes<SEED_BYTES>,
    rejection: SecretBytes<32>,
    u_prime: SecretBytes<MAX_VEC_BYTES>,
    v_prime: SecretBytes<MAX_N1N2_BYTES>,
}

impl DecapsState {
    /// Creates the zeroed state.
    fn new() -> Self {
        Self {
            seed_pke: SecretBytes::zeroed(),
            sigma: SecretBytes::zeroed(),
            ek: SecretBytes::zeroed(),
            pke_dk: SecretBytes::zeroed(),
            message: SecretBytes::zeroed(),
            k_theta: SecretBytes::zeroed(),
            theta: SecretBytes::zeroed(),
            rejection: SecretBytes::zeroed(),
            u_prime: SecretBytes::zeroed(),
            v_prime: SecretBytes::zeroed(),
        }
    }
}

/// Expands the seed and regenerates the PKE key pair.
fn decaps_keypair<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    dk: &[u8; SEED_BYTES],
    state: &mut DecapsState,
) -> Result<()> {
    expand_decapsulation_key(
        shape,
        dk,
        state.seed_pke.as_mut_secret_slice(),
        state.sigma.as_mut_secret_slice(),
    )?;
    let pke_seed: &[u8; SEED_BYTES] = state
        .seed_pke
        .as_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let pke_secret: &mut [u8; SEED_BYTES] = state
        .pke_dk
        .as_mut_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let ek_slice = state
        .ek
        .as_mut_secret_slice()
        .get_mut(..shape.pk_bytes)
        .ok_or_else(length_error)?;
    pke::keygen(kernel, shape, pke_seed, ek_slice, pke_secret)
}

/// Decrypts the PKE ciphertext into the candidate message.
fn decaps_decrypt<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    parts: &CiphertextParts<'_>,
    state: &mut DecapsState,
) -> Result<()> {
    let pke_secret: &[u8; SEED_BYTES] = state
        .pke_dk
        .as_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let message = state
        .message
        .as_mut_secret_slice()
        .get_mut(..shape.k_bytes)
        .ok_or_else(length_error)?;
    pke::decrypt(kernel, shape, pke_secret, parts.u, parts.v, message)
}

/// Recomputes `K_prime || theta_prime`, the ciphertext, and the rejection key.
fn decaps_recompute<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    parts: &CiphertextParts<'_>,
    state: &mut DecapsState,
) -> Result<()> {
    let mut hash_ek = [0_u8; 32];
    let ek_public = state
        .ek
        .as_secret_slice()
        .get(..shape.pk_bytes)
        .ok_or_else(length_error)?;
    hash::hash_h(&[ek_public], &mut hash_ek)?;
    let message = state
        .message
        .as_secret_slice()
        .get(..shape.k_bytes)
        .ok_or_else(length_error)?;
    let digest: &mut [u8; 64] = state
        .k_theta
        .as_mut_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    hash::hash_g(&[&hash_ek, message, parts.salt], digest)?;
    let theta_source = state
        .k_theta
        .as_secret_slice()
        .get(SEED_BYTES..)
        .ok_or_else(length_error)?;
    poly::copy_into(state.theta.as_mut_secret_slice(), theta_source)?;
    let theta_ref: &[u8; SEED_BYTES] = state
        .theta
        .as_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let vec_bytes = shape.n.div_ceil(8);
    let u_target = state
        .u_prime
        .as_mut_secret_slice()
        .get_mut(..vec_bytes)
        .ok_or_else(length_error)?;
    let v_target = state
        .v_prime
        .as_mut_secret_slice()
        .get_mut(..shape.n1n2_bytes)
        .ok_or_else(length_error)?;
    pke::encrypt(
        kernel, shape, ek_public, message, theta_ref, u_target, v_target,
    )?;
    let sigma = state
        .sigma
        .as_secret_slice()
        .get(..shape.k_bytes)
        .ok_or_else(length_error)?;
    let rejection: &mut [u8; 32] = state
        .rejection
        .as_mut_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    hash::hash_j(&[&hash_ek, sigma, parts.u, parts.v, parts.salt], rejection)
}

/// Selects the candidate key or the rejection key without branching.
fn decaps_select(
    shape: Shape,
    parts: &CiphertextParts<'_>,
    state: &DecapsState,
    ss: &mut [u8; 32],
) -> Result<()> {
    let candidate_u = state
        .u_prime
        .as_secret_slice()
        .get(..shape.n.div_ceil(8))
        .ok_or_else(length_error)?;
    let candidate_v = state
        .v_prime
        .as_secret_slice()
        .get(..shape.n1n2_bytes)
        .ok_or_else(length_error)?;
    let mismatch = poly::differ(parts.u, candidate_u) | poly::differ(parts.v, candidate_v);
    let mask = eq_mask_u8(mismatch, 0);
    for ((slot, candidate), rejected) in ss
        .iter_mut()
        .zip(state.k_theta.as_secret_slice().iter())
        .zip(state.rejection.as_secret_slice().iter())
    {
        *slot = select_u8(mask, *candidate, *rejected);
    }
    Ok(())
}

/// Decapsulates `ct` with implicit rejection.
pub(crate) fn decaps<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    dk: &[u8; SEED_BYTES],
    ct: &[u8],
    ss: &mut [u8; 32],
) -> Result<()> {
    if shape.sk_bytes != SEED_BYTES {
        return Err(length_error());
    }
    let parts = parse_ciphertext(shape, ct)?;
    let mut state = DecapsState::new();
    decaps_keypair(kernel, shape, dk, &mut state)?;
    decaps_decrypt(kernel, shape, &parts, &mut state)?;
    decaps_recompute(kernel, shape, &parts, &mut state)?;
    decaps_select(shape, &parts, &state, ss)
}
