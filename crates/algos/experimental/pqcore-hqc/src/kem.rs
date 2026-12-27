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
fn derive_pke_seed(shape: Shape, seed: &[u8], out: &mut [u8]) -> Result<()> {
    let mut reader = seed_reader(shape, seed)?;
    reader.squeeze(out)
}

/// Caller-owned workspace for HQC-KEM key generation.
pub struct KemKeygenWorkspace {
    pke: pke::PkeKeygenWorkspace,
    mul: crate::mul::MulScratch,
}

impl KemKeygenWorkspace {
    /// Creates a zeroed workspace.
    pub fn new() -> Self {
        Self {
            pke: pke::PkeKeygenWorkspace::new(),
            mul: crate::mul::MulScratch::new(),
        }
    }
    /// Volatile-zeroizes all secret/large buffers.
    pub fn zeroize(&mut self) {
        self.pke.zeroize();
        self.mul.zeroize();
    }
}

impl Default for KemKeygenWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// Caller-owned workspace for HQC-KEM encapsulation.
pub struct KemEncapsWorkspace {
    pke: pke::PkeEncryptWorkspace,
    mul: crate::mul::MulScratch,
    code: crate::code::CodeWork,
}

impl KemEncapsWorkspace {
    /// Creates a zeroed workspace.
    pub fn new() -> Self {
        Self {
            pke: pke::PkeEncryptWorkspace::new(),
            mul: crate::mul::MulScratch::new(),
            code: crate::code::CodeWork::new(),
        }
    }
    /// Volatile-zeroizes all secret/large buffers.
    pub fn zeroize(&mut self) {
        self.pke.zeroize();
        self.mul.zeroize();
        self.code.zeroize();
    }
}

impl Default for KemEncapsWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// Caller-owned workspace for HQC-KEM decapsulation.
pub struct KemDecapsWorkspace {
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
    pke_keygen: pke::PkeKeygenWorkspace,
    pke_decrypt: pke::PkeDecryptWorkspace,
    pke_encrypt: pke::PkeEncryptWorkspace,
    mul: crate::mul::MulScratch,
    code: crate::code::CodeWork,
}

impl KemDecapsWorkspace {
    /// Creates a zeroed workspace.
    pub fn new() -> Self {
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
            pke_keygen: pke::PkeKeygenWorkspace::new(),
            pke_decrypt: pke::PkeDecryptWorkspace::new(),
            pke_encrypt: pke::PkeEncryptWorkspace::new(),
            mul: crate::mul::MulScratch::new(),
            code: crate::code::CodeWork::new(),
        }
    }
    /// Volatile-zeroizes all secret/large buffers.
    pub fn zeroize(&mut self) {
        pqcore_secret::zeroize_volatile(self.seed_pke.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.sigma.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.ek.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.pke_dk.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.message.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.k_theta.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.theta.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.rejection.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.u_prime.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.v_prime.as_mut_secret_slice());
        self.pke_keygen.zeroize();
        self.pke_decrypt.zeroize();
        self.pke_encrypt.zeroize();
        self.mul.zeroize();
        self.code.zeroize();
    }
}

impl Default for KemDecapsWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic HQC-KEM key generation.
pub(crate) fn keygen_derand_with_workspace<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    seed: &[u8; SEED_BYTES],
    ek: &mut [u8],
    dk: &mut [u8; SEED_BYTES],
    ws: &mut KemKeygenWorkspace,
) -> Result<()> {
    ws.zeroize();
    let result = (|| {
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
        pke::keygen_with_workspace(
            kernel,
            shape,
            pke_seed,
            ek,
            pke_secret,
            &mut ws.pke,
            &mut ws.mul,
        )?;
        for (slot, value) in dk.iter_mut().zip(seed.iter()) {
            *slot = *value;
        }
        Ok(())
    })();
    ws.zeroize();
    result
}

/// Deterministic HQC-KEM key generation.
pub(crate) fn keygen_derand<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    seed: &[u8; SEED_BYTES],
    ek: &mut [u8],
    dk: &mut [u8; SEED_BYTES],
) -> Result<()> {
    let mut ws = KemKeygenWorkspace::new();
    let r = keygen_derand_with_workspace(kernel, shape, seed, ek, dk, &mut ws);
    ws.zeroize();
    r
}

/// Borrowed request data for deterministic encapsulation.
pub(crate) struct EncapsRequest<'a> {
    pub(crate) ek: &'a [u8],
    pub(crate) message: &'a [u8],
    pub(crate) salt: &'a [u8; SALT_BYTES],
}

/// Borrowed output buffers for deterministic encapsulation.
pub(crate) struct EncapsOutput<'a> {
    pub(crate) ct: &'a mut [u8],
    pub(crate) ss: &'a mut [u8; 32],
}

/// Deterministic encapsulation from a caller-supplied message and salt.
pub(crate) fn encaps_derand_with_workspace<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    request: EncapsRequest<'_>,
    output: EncapsOutput<'_>,
    ws: &mut KemEncapsWorkspace,
) -> Result<()> {
    ws.zeroize();
    let result = (|| {
        let EncapsRequest { ek, message, salt } = request;
        let EncapsOutput { ct, ss } = output;
        if ek.len() != shape.pk_bytes
            || ct.len() != shape.ct_bytes
            || message.len() != shape.k_bytes
        {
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
        let mut ctx = pke::EncryptContext {
            kernel,
            shape,
            ws: &mut ws.pke,
            mul: &mut ws.mul,
            code: &mut ws.code,
        };
        pke::encrypt_with_workspace(&mut ctx, ek, message, theta_ref, u, v)?;
        poly::copy_into(salt_target, salt)?;
        let key_source = k_theta
            .as_secret_slice()
            .get(..SEED_BYTES)
            .ok_or_else(length_error)?;
        poly::copy_into(ss, key_source)
    })();
    ws.zeroize();
    result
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
    let mut ws = KemEncapsWorkspace::new();
    let r = encaps_derand_with_workspace(
        kernel,
        shape,
        EncapsRequest { ek, message, salt },
        EncapsOutput { ct, ss },
        &mut ws,
    );
    ws.zeroize();
    r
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

fn decaps_keypair<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    dk: &[u8; SEED_BYTES],
    ws: &mut KemDecapsWorkspace,
) -> Result<()> {
    expand_decapsulation_key(
        shape,
        dk,
        ws.seed_pke.as_mut_secret_slice(),
        ws.sigma.as_mut_secret_slice(),
    )?;
    let pke_seed: &[u8; SEED_BYTES] = ws
        .seed_pke
        .as_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let pke_secret: &mut [u8; SEED_BYTES] = ws
        .pke_dk
        .as_mut_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let ek_slice = ws
        .ek
        .as_mut_secret_slice()
        .get_mut(..shape.pk_bytes)
        .ok_or_else(length_error)?;
    pke::keygen_with_workspace(
        kernel,
        shape,
        pke_seed,
        ek_slice,
        pke_secret,
        &mut ws.pke_keygen,
        &mut ws.mul,
    )
}

fn decaps_decrypt<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    parts: &CiphertextParts<'_>,
    ws: &mut KemDecapsWorkspace,
) -> Result<()> {
    let pke_secret: &[u8; SEED_BYTES] = ws
        .pke_dk
        .as_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let message = ws
        .message
        .as_mut_secret_slice()
        .get_mut(..shape.k_bytes)
        .ok_or_else(length_error)?;
    let mut ctx = pke::DecryptContext {
        kernel,
        shape,
        ws: &mut ws.pke_decrypt,
        mul: &mut ws.mul,
        code: &mut ws.code,
    };
    pke::decrypt_with_workspace(&mut ctx, pke_secret, parts.u, parts.v, message)
}

fn decaps_rejection(
    shape: Shape,
    parts: &CiphertextParts<'_>,
    ws: &mut KemDecapsWorkspace,
    hash_ek: &[u8; 32],
) -> Result<()> {
    let sigma = ws
        .sigma
        .as_secret_slice()
        .get(..shape.k_bytes)
        .ok_or_else(length_error)?;
    let rejection: &mut [u8; 32] = ws
        .rejection
        .as_mut_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    hash::hash_j(&[hash_ek, sigma, parts.u, parts.v, parts.salt], rejection)
}

fn decaps_recompute<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    parts: &CiphertextParts<'_>,
    ws: &mut KemDecapsWorkspace,
) -> Result<()> {
    let mut hash_ek = [0_u8; 32];
    let ek_public = ws
        .ek
        .as_secret_slice()
        .get(..shape.pk_bytes)
        .ok_or_else(length_error)?;
    hash::hash_h(&[ek_public], &mut hash_ek)?;
    let message = ws
        .message
        .as_secret_slice()
        .get(..shape.k_bytes)
        .ok_or_else(length_error)?;
    let digest: &mut [u8; 64] = ws
        .k_theta
        .as_mut_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    hash::hash_g(&[&hash_ek, message, parts.salt], digest)?;
    let theta_source = ws
        .k_theta
        .as_secret_slice()
        .get(SEED_BYTES..)
        .ok_or_else(length_error)?;
    poly::copy_into(ws.theta.as_mut_secret_slice(), theta_source)?;
    let theta_ref: &[u8; SEED_BYTES] = ws
        .theta
        .as_secret_slice()
        .try_into()
        .map_err(|_| length_error())?;
    let vec_bytes = shape.n.div_ceil(8);
    let u_target = ws
        .u_prime
        .as_mut_secret_slice()
        .get_mut(..vec_bytes)
        .ok_or_else(length_error)?;
    let v_target = ws
        .v_prime
        .as_mut_secret_slice()
        .get_mut(..shape.n1n2_bytes)
        .ok_or_else(length_error)?;
    {
        let mut ctx = pke::EncryptContext {
            kernel,
            shape,
            ws: &mut ws.pke_encrypt,
            mul: &mut ws.mul,
            code: &mut ws.code,
        };
        pke::encrypt_with_workspace(&mut ctx, ek_public, message, theta_ref, u_target, v_target)?;
    }
    decaps_rejection(shape, parts, ws, &hash_ek)
}

fn decaps_select(
    shape: Shape,
    parts: &CiphertextParts<'_>,
    ws: &KemDecapsWorkspace,
    ss: &mut [u8; 32],
) -> Result<()> {
    let candidate_u = ws
        .u_prime
        .as_secret_slice()
        .get(..shape.n.div_ceil(8))
        .ok_or_else(length_error)?;
    let candidate_v = ws
        .v_prime
        .as_secret_slice()
        .get(..shape.n1n2_bytes)
        .ok_or_else(length_error)?;
    let mismatch = poly::differ(parts.u, candidate_u) | poly::differ(parts.v, candidate_v);
    let mask = eq_mask_u8(mismatch, 0);
    for ((slot, candidate), rejected) in ss
        .iter_mut()
        .zip(ws.k_theta.as_secret_slice().iter())
        .zip(ws.rejection.as_secret_slice().iter())
    {
        *slot = select_u8(mask, *candidate, *rejected);
    }
    Ok(())
}

/// Decapsulates `ct` with implicit rejection using a caller-owned workspace.
pub(crate) fn decaps_with_workspace<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    dk: &[u8; SEED_BYTES],
    ct: &[u8],
    ss: &mut [u8; 32],
    ws: &mut KemDecapsWorkspace,
) -> Result<()> {
    ws.zeroize();
    let result = (|| {
        if shape.sk_bytes != SEED_BYTES {
            return Err(length_error());
        }
        let parts = parse_ciphertext(shape, ct)?;
        decaps_keypair(kernel, shape, dk, ws)?;
        decaps_decrypt(kernel, shape, &parts, ws)?;
        decaps_recompute(kernel, shape, &parts, ws)?;
        decaps_select(shape, &parts, ws, ss)
    })();
    ws.zeroize();
    result
}

/// Decapsulates `ct` with implicit rejection.
pub(crate) fn decaps<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    dk: &[u8; SEED_BYTES],
    ct: &[u8],
    ss: &mut [u8; 32],
) -> Result<()> {
    let mut ws = KemDecapsWorkspace::new();
    let r = decaps_with_workspace(kernel, shape, dk, ct, ss, &mut ws);
    ws.zeroize();
    r
}
