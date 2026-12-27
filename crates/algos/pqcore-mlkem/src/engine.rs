//! Allocation-free ML-KEM core shared by all three parameter sets.
//!
//! The algorithms follow FIPS 203 and are byte-compatible with the Dart
//! `pqcrypto` reference model. All working buffers are fixed-size stack arrays
//! and secret buffers are zeroized on every exit path.

use pqcore_ct::{eq_bytes, eq_mask_u8, select_u8};
use pqcore_hash::{SHAKE128_RATE, Sha3_256, Sha3_512, Shake128, Shake256};
use pqcore_math::MlKemKernel;
use pqcore_math::mlkem::{
    N, POLY_BYTES, Poly, Q, decode_compressed, decode_poly_12_lenient, decode_poly_12_strict,
    encode_compressed_unchecked, encode_poly_12, field_add, field_sub,
};
use pqcore_secret::{zeroize_volatile, zeroize_volatile_u16};
use pqcore_types::error::{Error, Result};

const MAX_K: usize = 4;
const MAX_CIPHERTEXT_BYTES: usize = 1568;
const DETAIL_LENGTH: u32 = 0x0A01;
const DETAIL_MODULUS: u32 = 0x0A02;
const DETAIL_HASH: u32 = 0x0A03;
const DETAIL_INTERNAL: u32 = 0x0A04;
const MESSAGE_COEFFICIENT: u16 = 1665;

/// Compile-time shape of one ML-KEM parameter set.
#[derive(Clone, Copy)]
pub(crate) struct Shape {
    pub(crate) k: usize,
    pub(crate) eta1: u32,
    pub(crate) eta2: u32,
    pub(crate) du: u32,
    pub(crate) dv: u32,
    pub(crate) public_key_bytes: usize,
    pub(crate) secret_key_bytes: usize,
    pub(crate) ciphertext_bytes: usize,
}

pub(crate) const SHAPE_512: Shape = Shape {
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
    public_key_bytes: 800,
    secret_key_bytes: 1632,
    ciphertext_bytes: 768,
};

pub(crate) const SHAPE_768: Shape = Shape {
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
    public_key_bytes: 1184,
    secret_key_bytes: 2400,
    ciphertext_bytes: 1088,
};

pub(crate) const SHAPE_1024: Shape = Shape {
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
    public_key_bytes: 1568,
    secret_key_bytes: 3168,
    ciphertext_bytes: 1568,
};

pub struct KeygenWork {
    s_hat: [Poly; MAX_K],
    t_hat: [Poly; MAX_K],
    scratch: Poly,
    rho: [u8; 32],
    sigma: [u8; 32],
}

impl KeygenWork {
    pub const fn new() -> Self {
        Self {
            s_hat: [[0; N]; MAX_K],
            t_hat: [[0; N]; MAX_K],
            scratch: [0; N],
            rho: [0; 32],
            sigma: [0; 32],
        }
    }

    pub fn zeroize(&mut self) {
        zeroize_polys(&mut self.s_hat);
        zeroize_polys(&mut self.t_hat);
        zeroize_volatile_u16(&mut self.scratch);
        zeroize_volatile(&mut self.rho);
        zeroize_volatile(&mut self.sigma);
    }
}

impl Default for KeygenWork {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for KeygenWork {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct PolyPair {
    scratch: Poly,
    accumulator: Poly,
}

impl PolyPair {
    const fn new() -> Self {
        Self {
            scratch: [0; N],
            accumulator: [0; N],
        }
    }

    fn zeroize(&mut self) {
        zeroize_volatile_u16(&mut self.scratch);
        zeroize_volatile_u16(&mut self.accumulator);
    }
}

pub struct EncryptWork {
    t_hat: [Poly; MAX_K],
    r_hat: [Poly; MAX_K],
    pair: PolyPair,
    rho: [u8; 32],
}

impl EncryptWork {
    pub const fn new() -> Self {
        Self {
            t_hat: [[0; N]; MAX_K],
            r_hat: [[0; N]; MAX_K],
            pair: PolyPair::new(),
            rho: [0; 32],
        }
    }

    pub fn zeroize(&mut self) {
        zeroize_polys(&mut self.t_hat);
        zeroize_polys(&mut self.r_hat);
        self.pair.zeroize();
        zeroize_volatile(&mut self.rho);
    }
}

impl Default for EncryptWork {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for EncryptWork {
    fn drop(&mut self) {
        self.zeroize();
    }
}

pub(crate) struct DecryptScratch {
    v: Poly,
    accumulator: Poly,
    scratch: Poly,
}

impl DecryptScratch {
    pub(crate) const fn new() -> Self {
        Self {
            v: [0; N],
            accumulator: [0; N],
            scratch: [0; N],
        }
    }

    fn zeroize(&mut self) {
        zeroize_volatile_u16(&mut self.v);
        zeroize_volatile_u16(&mut self.accumulator);
        zeroize_volatile_u16(&mut self.scratch);
    }
}

pub struct DecapsWork {
    s_hat: [Poly; MAX_K],
    decrypt: DecryptScratch,
    encrypt: EncryptWork,
    message: [u8; 32],
    kr: [u8; 64],
    k_bar: [u8; 32],
    c_prime: [u8; MAX_CIPHERTEXT_BYTES],
}

impl DecapsWork {
    pub const fn new() -> Self {
        Self {
            s_hat: [[0; N]; MAX_K],
            decrypt: DecryptScratch::new(),
            encrypt: EncryptWork::new(),
            message: [0; 32],
            kr: [0; 64],
            k_bar: [0; 32],
            c_prime: [0; MAX_CIPHERTEXT_BYTES],
        }
    }

    pub fn zeroize(&mut self) {
        zeroize_polys(&mut self.s_hat);
        self.decrypt.zeroize();
        self.encrypt.zeroize();
        zeroize_volatile(&mut self.message);
        zeroize_volatile(&mut self.kr);
        zeroize_volatile(&mut self.k_bar);
        zeroize_volatile(&mut self.c_prime);
    }
}

impl Default for DecapsWork {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for DecapsWork {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct EncContext<'a> {
    shape: Shape,
    coins: &'a [u8],
    message: &'a [u8; 32],
}

struct SecretKeyParts<'a> {
    s_bytes: &'a [u8],
    pk_bytes: &'a [u8],
    hash_bytes: &'a [u8],
    z_bytes: &'a [u8],
}

fn require_len(actual: usize, expected: usize) -> Result<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(Error::invalid_length(DETAIL_LENGTH))
    }
}

fn small_index(index: usize) -> Result<u8> {
    u8::try_from(index).map_err(|_| Error::internal(DETAIL_INTERNAL))
}

fn shift(index: usize) -> Result<u32> {
    u32::try_from(index).map_err(|_| Error::internal(DETAIL_INTERNAL))
}

fn polyvec_bytes(shape: Shape) -> Result<usize> {
    shape
        .k
        .checked_mul(POLY_BYTES)
        .ok_or(Error::overflow(DETAIL_LENGTH))
}

fn compressed_poly_bytes(bits: u32) -> Result<usize> {
    usize::try_from(bits)
        .map_err(|_| Error::internal(DETAIL_INTERNAL))?
        .checked_mul(32)
        .ok_or(Error::overflow(DETAIL_LENGTH))
}

fn zeroize_polys(polys: &mut [Poly]) {
    for poly in polys.iter_mut() {
        zeroize_volatile_u16(poly);
    }
}

fn hash256_into(parts: &[&[u8]], out: &mut [u8; 32]) -> Result<()> {
    let mut hasher = Sha3_256::new()?;
    for part in parts {
        hasher.update(part)?;
    }
    let mut digest = hasher.digest()?;
    out.copy_from_slice(&digest);
    zeroize_volatile(&mut digest);
    Ok(())
}

fn hash512_into(parts: &[&[u8]], out: &mut [u8; 64]) -> Result<()> {
    let mut hasher = Sha3_512::new()?;
    for part in parts {
        hasher.update(part)?;
    }
    let mut digest = hasher.digest()?;
    out.copy_from_slice(&digest);
    zeroize_volatile(&mut digest);
    Ok(())
}

fn shake256_into(parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let mut instance = Shake256::new()?;
    for part in parts {
        instance.update(part)?;
    }
    instance.squeeze(out)
}

fn sample_ntt(rho: &[u8; 32], column: u8, row: u8, out: &mut Poly) -> Result<()> {
    let mut instance = Shake128::new()?;
    instance.update(rho)?;
    instance.update(&[column])?;
    instance.update(&[row])?;
    let mut reader = instance.finalize()?;
    let mut block = [0_u8; SHAKE128_RATE];
    let mut count = 0_usize;
    while count < N {
        reader.squeeze(&mut block)?;
        for triple in block.as_chunks::<3>().0 {
            let [b0, b1, b2] = *triple;
            let first = u16::from(b0) | u16::from(b1 & 0x0F).wrapping_shl(8);
            let second = u16::from(b1.wrapping_shr(4)) | u16::from(b2).wrapping_shl(4);
            if first < Q {
                let slot = out.get_mut(count).ok_or(Error::internal(DETAIL_INTERNAL))?;
                *slot = first;
                count = count.wrapping_add(1);
            }
            if count < N && second < Q {
                let slot = out.get_mut(count).ok_or(Error::internal(DETAIL_INTERNAL))?;
                *slot = second;
                count = count.wrapping_add(1);
            }
            if count == N {
                break;
            }
        }
    }
    Ok(())
}

fn sample_prf<K: MlKemKernel>(
    kernel: &K,
    seed: &[u8],
    nonce: u8,
    eta: u32,
    out: &mut Poly,
) -> Result<()> {
    require_len(seed.len(), 32)?;
    let length = usize::try_from(eta)
        .map_err(|_| Error::invalid_argument(DETAIL_INTERNAL))?
        .checked_mul(64)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let mut stream = [0_u8; 192];
    let prefix = stream
        .get_mut(..length)
        .ok_or(Error::invalid_argument(DETAIL_INTERNAL))?;
    let nonce_slice = core::slice::from_ref(&nonce);
    let result = shake256_into(&[seed, nonce_slice], prefix)
        .and_then(|()| kernel.sample_cbd(prefix, eta, out));
    zeroize_volatile(&mut stream);
    result
}

fn add_poly(dst: &mut Poly, src: &Poly) {
    for (left, right) in dst.iter_mut().zip(src.iter()) {
        *left = field_add(*left, *right);
    }
}

fn add_message(poly: &mut Poly, message: &[u8; 32]) -> Result<()> {
    for (index, coefficient) in poly.iter_mut().enumerate() {
        let byte = message
            .get(index.wrapping_shr(3))
            .copied()
            .ok_or(Error::internal(DETAIL_INTERNAL))?;
        let bit_shift = shift(index & 7)?;
        let bit = u32::from(byte).wrapping_shr(bit_shift) & 1;
        // `bit` is 0 or 1; its low byte is the value, and `u16::from` is
        // infallible, so no range-check branch is emitted.
        let mask = 0_u16.wrapping_sub(u16::from(bit.to_le_bytes()[0]));
        *coefficient = field_add(*coefficient, MESSAGE_COEFFICIENT & mask);
    }
    Ok(())
}

fn message_from_poly(poly: &Poly, message: &mut [u8; 32]) -> Result<()> {
    for (byte_index, slot) in message.iter_mut().enumerate() {
        let mut value = 0_u8;
        for bit in 0..8_usize {
            let index = byte_index.wrapping_mul(8).wrapping_add(bit);
            let coefficient = poly
                .get(index)
                .copied()
                .ok_or(Error::internal(DETAIL_INTERNAL))?;
            let centered = i32::from(coefficient);
            let above = 832_i32.wrapping_sub(centered).wrapping_shr(31) & 1;
            let below = centered.wrapping_sub(2497_i32).wrapping_shr(31) & 1;
            // Branchless narrowing: `above & below` is always 0 or 1.
            let [selected, _, _, _] = (above & below).to_le_bytes();
            value |= selected.wrapping_shl(shift(bit)?);
        }
        *slot = value;
    }
    Ok(())
}

fn decode_polys(shape: Shape, bytes: &[u8], polys: &mut [Poly], strict: bool) -> Result<()> {
    require_len(bytes.len(), polyvec_bytes(shape)?)?;
    let mut count = 0_usize;
    for (poly, chunk) in polys
        .iter_mut()
        .zip(bytes.as_chunks::<POLY_BYTES>().0.iter())
        .take(shape.k)
    {
        if strict {
            decode_poly_12_strict(chunk, poly)?;
        } else {
            decode_poly_12_lenient(chunk, poly)?;
        }
        count = count.wrapping_add(1);
    }
    require_len(count, shape.k)
}

fn encode_polys(shape: Shape, polys: &[Poly], bytes: &mut [u8]) -> Result<()> {
    require_len(bytes.len(), polyvec_bytes(shape)?)?;
    let mut count = 0_usize;
    for (poly, chunk) in polys
        .iter()
        .zip(bytes.as_chunks_mut::<POLY_BYTES>().0.iter_mut())
        .take(shape.k)
    {
        encode_poly_12(poly, chunk)?;
        count = count.wrapping_add(1);
    }
    require_len(count, shape.k)
}

pub(crate) fn validate_ciphertext(shape: Shape, bytes: &[u8]) -> Result<()> {
    require_len(bytes.len(), shape.ciphertext_bytes)
}

fn validate_public_bytes(shape: Shape, bytes: &[u8]) -> Result<()> {
    require_len(bytes.len(), shape.public_key_bytes)?;
    let packed_len = polyvec_bytes(shape)?;
    let packed = bytes
        .get(..packed_len)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let mut count = 0_usize;
    for chunk in packed.as_chunks::<POLY_BYTES>().0.iter().take(shape.k) {
        let mut poly = [0_u16; N];
        decode_poly_12_strict(chunk, &mut poly)?;
        let mut reencoded = [0_u8; POLY_BYTES];
        encode_poly_12(&poly, &mut reencoded)?;
        if !eq_bytes(chunk, &reencoded) {
            return Err(Error::out_of_range(DETAIL_MODULUS));
        }
        count = count.wrapping_add(1);
    }
    require_len(count, shape.k)
}

pub(crate) fn validate_encapsulation_key(shape: Shape, bytes: &[u8]) -> Result<()> {
    validate_public_bytes(shape, bytes)
}

pub(crate) fn validate_decapsulation_key(shape: Shape, bytes: &[u8]) -> Result<()> {
    require_len(bytes.len(), shape.secret_key_bytes)?;
    let packed_len = polyvec_bytes(shape)?;
    let pk_end = packed_len
        .checked_add(shape.public_key_bytes)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let hash_end = pk_end
        .checked_add(32)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let public_key = bytes
        .get(packed_len..pk_end)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    validate_public_bytes(shape, public_key)?;
    let stored_hash = bytes
        .get(pk_end..hash_end)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let mut expected_hash = [0_u8; 32];
    let result = hash256_into(&[public_key], &mut expected_hash);
    let comparison = if result.is_ok() {
        if eq_bytes(&expected_hash, stored_hash) {
            Ok(())
        } else {
            Err(Error::authentication_failed(DETAIL_HASH))
        }
    } else {
        result
    };
    zeroize_volatile(&mut expected_hash);
    comparison
}

fn derive_rho_sigma(work: &mut KeygenWork, d: &[u8; 32], k_byte: u8) -> Result<()> {
    let mut digest = [0_u8; 64];
    let d_slice: &[u8] = d;
    let k_slice = core::slice::from_ref(&k_byte);
    let result = hash512_into(&[d_slice, k_slice], &mut digest);
    if result.is_ok()
        && let (Some(left), Some(right)) = (digest.get(..32), digest.get(32..64))
    {
        work.rho.copy_from_slice(left);
        work.sigma.copy_from_slice(right);
    }
    zeroize_volatile(&mut digest);
    result
}

fn sample_keygen_noise<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    sigma: &[u8; 32],
    polys: &mut [Poly],
) -> Result<()> {
    for (index, poly) in polys.iter_mut().take(shape.k).enumerate() {
        let nonce = small_index(index)?;
        sample_prf(kernel, sigma, nonce, shape.eta1, poly)?;
        kernel.ntt(poly)?;
    }
    Ok(())
}

fn keygen_body<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    z: &[u8; 32],
    work: &mut KeygenWork,
    public_key: &mut [u8],
    secret_key: &mut [u8],
) -> Result<()> {
    let KeygenWork {
        s_hat,
        t_hat,
        scratch,
        rho,
        sigma,
    } = work;
    sample_keygen_noise(kernel, shape, sigma, s_hat)?;
    let k = shape.k;
    for (i, target) in t_hat.iter_mut().take(k).enumerate() {
        let nonce = small_index(k.wrapping_add(i))?;
        sample_prf(kernel, sigma, nonce, shape.eta1, target)?;
        kernel.ntt(target)?;
        for (j, s_poly) in s_hat.iter().take(k).enumerate() {
            sample_ntt(rho, small_index(j)?, small_index(i)?, scratch)?;
            kernel.base_mul_add(target, scratch, s_poly)?;
            zeroize_volatile_u16(scratch);
        }
        kernel.reduce(target)?;
    }
    let packed_len = polyvec_bytes(shape)?;
    let public_t = public_key
        .get_mut(..packed_len)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    encode_polys(shape, t_hat, public_t)?;
    let rho_slot = public_key
        .get_mut(packed_len..)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    require_len(rho_slot.len(), 32)?;
    rho_slot.copy_from_slice(rho);
    pack_secret_key(shape, s_hat, public_key, z, secret_key)
}

fn pack_secret_key(
    shape: Shape,
    s_hat: &[Poly],
    public_key: &[u8],
    z: &[u8; 32],
    secret_key: &mut [u8],
) -> Result<()> {
    let packed_len = polyvec_bytes(shape)?;
    let pk_len = public_key.len();
    require_len(pk_len, shape.public_key_bytes)?;
    let hash_start = packed_len
        .checked_add(pk_len)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let z_start = hash_start
        .checked_add(32)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    require_len(secret_key.len(), shape.secret_key_bytes)?;
    let s_bytes = secret_key
        .get_mut(..packed_len)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    encode_polys(shape, s_hat, s_bytes)?;
    let pk_slot = secret_key
        .get_mut(packed_len..hash_start)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    pk_slot.copy_from_slice(public_key);
    let mut hash = [0_u8; 32];
    let result = hash256_into(&[public_key], &mut hash);
    if result.is_ok() {
        let hash_slot = secret_key
            .get_mut(hash_start..z_start)
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        hash_slot.copy_from_slice(&hash);
        let z_slot = secret_key
            .get_mut(z_start..)
            .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
        require_len(z_slot.len(), 32)?;
        z_slot.copy_from_slice(z);
    }
    zeroize_volatile(&mut hash);
    result
}

pub(crate) fn keygen_with_workspace<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    d: &[u8; 32],
    z: &[u8; 32],
    public_key: &mut [u8],
    secret_key: &mut [u8],
    work: &mut KeygenWork,
) -> Result<()> {
    work.zeroize();
    let result = (|| {
        require_len(public_key.len(), shape.public_key_bytes)?;
        require_len(secret_key.len(), shape.secret_key_bytes)?;
        let k_byte = small_index(shape.k)?;
        derive_rho_sigma(work, d, k_byte)?;
        keygen_body(kernel, shape, z, work, public_key, secret_key)
    })();
    work.zeroize();
    result
}

pub(crate) fn keygen_with<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    d: &[u8; 32],
    z: &[u8; 32],
    public_key: &mut [u8],
    secret_key: &mut [u8],
) -> Result<()> {
    let mut work = KeygenWork::new();
    let result = keygen_with_workspace(kernel, shape, d, z, public_key, secret_key, &mut work);
    work.zeroize();
    result
}

fn copy_key(out: &mut [u8; 32], key: &[u8]) -> Result<()> {
    require_len(key.len(), 32)?;
    out.copy_from_slice(key);
    Ok(())
}

pub(crate) fn encaps_with_workspace<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    public_key: &[u8],
    message: &[u8; 32],
    ciphertext: &mut [u8],
    shared_secret: &mut [u8; 32],
    work: &mut EncryptWork,
) -> Result<()> {
    work.zeroize();
    validate_public_bytes(shape, public_key)?;
    require_len(ciphertext.len(), shape.ciphertext_bytes)?;
    let mut h_pk = [0_u8; 32];
    let mut kr = [0_u8; 64];
    let mut result = hash256_into(&[public_key], &mut h_pk);
    if result.is_ok() {
        let message_slice: &[u8] = message;
        let h_slice: &[u8] = &h_pk;
        result = hash512_into(&[message_slice, h_slice], &mut kr);
    }
    if result.is_ok() {
        result = match (kr.get(..32), kr.get(32..64)) {
            (Some(key), Some(coins)) => {
                encrypt_work(kernel, shape, public_key, message, coins, ciphertext, work)
                    .and_then(|()| copy_key(shared_secret, key))
            }
            _ => Err(Error::internal(DETAIL_INTERNAL)),
        };
    }
    zeroize_volatile(&mut h_pk);
    zeroize_volatile(&mut kr);
    work.zeroize();
    result
}

pub(crate) fn encaps_with<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    public_key: &[u8],
    message: &[u8; 32],
    ciphertext: &mut [u8],
    shared_secret: &mut [u8; 32],
) -> Result<()> {
    let mut work = EncryptWork::new();
    let result = encaps_with_workspace(
        kernel,
        shape,
        public_key,
        message,
        ciphertext,
        shared_secret,
        &mut work,
    );
    work.zeroize();
    result
}

fn decode_public_key(
    shape: Shape,
    public_key: &[u8],
    t_hat: &mut [Poly],
    rho: &mut [u8; 32],
) -> Result<()> {
    require_len(public_key.len(), shape.public_key_bytes)?;
    let packed_len = polyvec_bytes(shape)?;
    let packed = public_key
        .get(..packed_len)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    decode_polys(shape, packed, t_hat, true)?;
    let rho_slice = public_key
        .get(packed_len..)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    require_len(rho_slice.len(), 32)?;
    rho.copy_from_slice(rho_slice);
    Ok(())
}

fn sample_encaps_noise<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    coins: &[u8],
    r_hat: &mut [Poly],
) -> Result<()> {
    require_len(coins.len(), 32)?;
    for (index, poly) in r_hat.iter_mut().take(shape.k).enumerate() {
        let nonce = small_index(index)?;
        sample_prf(kernel, coins, nonce, shape.eta1, poly)?;
        kernel.ntt(poly)?;
    }
    Ok(())
}

fn compressed_width(bits: u32) -> Result<usize> {
    let width = compressed_poly_bytes(bits)?;
    if width == 0 {
        return Err(Error::invalid_argument(DETAIL_INTERNAL));
    }
    Ok(width)
}

fn compute_u<K: MlKemKernel>(
    kernel: &K,
    context: &EncContext<'_>,
    rho: &[u8; 32],
    r_hat: &[Poly],
    u_bytes: &mut [u8],
    pair: &mut PolyPair,
) -> Result<()> {
    let shape = context.shape;
    let chunk_bytes = compressed_width(shape.du)?;
    for (i, chunk) in u_bytes.chunks_exact_mut(chunk_bytes).enumerate() {
        pair.accumulator.fill(0);
        for (j, r_poly) in r_hat.iter().take(shape.k).enumerate() {
            sample_ntt(rho, small_index(i)?, small_index(j)?, &mut pair.scratch)?;
            kernel.base_mul_add(&mut pair.accumulator, &pair.scratch, r_poly)?;
            zeroize_volatile_u16(&mut pair.scratch);
        }
        kernel.reduce(&mut pair.accumulator)?;
        kernel.inv_ntt(&mut pair.accumulator)?;
        let nonce = small_index(shape.k.wrapping_add(i))?;
        sample_prf(kernel, context.coins, nonce, shape.eta2, &mut pair.scratch)?;
        add_poly(&mut pair.accumulator, &pair.scratch);
        encode_compressed_unchecked(&pair.accumulator, shape.du, chunk)?;
        zeroize_volatile_u16(&mut pair.accumulator);
        zeroize_volatile_u16(&mut pair.scratch);
    }
    Ok(())
}

fn compute_v<K: MlKemKernel>(
    kernel: &K,
    context: &EncContext<'_>,
    t_hat: &[Poly],
    r_hat: &[Poly],
    out: &mut [u8],
    pair: &mut PolyPair,
) -> Result<()> {
    let shape = context.shape;
    pair.accumulator.fill(0);
    for (t_poly, r_poly) in t_hat.iter().take(shape.k).zip(r_hat.iter().take(shape.k)) {
        kernel.base_mul_add(&mut pair.accumulator, t_poly, r_poly)?;
    }
    kernel.reduce(&mut pair.accumulator)?;
    kernel.inv_ntt(&mut pair.accumulator)?;
    let nonce = small_index(shape.k.wrapping_mul(2))?;
    sample_prf(kernel, context.coins, nonce, shape.eta2, &mut pair.scratch)?;
    add_poly(&mut pair.accumulator, &pair.scratch);
    add_message(&mut pair.accumulator, context.message)?;
    encode_compressed_unchecked(&pair.accumulator, shape.dv, out)?;
    zeroize_volatile_u16(&mut pair.accumulator);
    zeroize_volatile_u16(&mut pair.scratch);
    Ok(())
}

fn encrypt_work<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    public_key: &[u8],
    message: &[u8; 32],
    coins: &[u8],
    ciphertext: &mut [u8],
    work: &mut EncryptWork,
) -> Result<()> {
    decode_public_key(shape, public_key, &mut work.t_hat, &mut work.rho)?;
    sample_encaps_noise(kernel, shape, coins, &mut work.r_hat)?;
    let u_total = compressed_width(shape.du)?
        .checked_mul(shape.k)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let (u_bytes, v_bytes) = ciphertext.split_at_mut(u_total);
    require_len(v_bytes.len(), compressed_width(shape.dv)?)?;
    let context = EncContext {
        shape,
        coins,
        message,
    };
    let rho = work.rho;
    compute_u(kernel, &context, &rho, &work.r_hat, u_bytes, &mut work.pair)?;
    compute_v(
        kernel,
        &context,
        &work.t_hat,
        &work.r_hat,
        v_bytes,
        &mut work.pair,
    )
}

fn decrypt_message<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    s_hat: &[Poly],
    ciphertext: &[u8],
    scratch: &mut DecryptScratch,
    message: &mut [u8; 32],
) -> Result<()> {
    let u_chunk = compressed_width(shape.du)?;
    let v_chunk = compressed_width(shape.dv)?;
    let u_total = u_chunk
        .checked_mul(shape.k)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let u_bytes = ciphertext
        .get(..u_total)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let v_bytes = ciphertext
        .get(u_total..)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    require_len(v_bytes.len(), v_chunk)?;
    decode_compressed(v_bytes, shape.dv, &mut scratch.v)?;
    scratch.accumulator.fill(0);
    let mut count = 0_usize;
    for (chunk, s_poly) in u_bytes
        .chunks_exact(u_chunk)
        .take(shape.k)
        .zip(s_hat.iter().take(shape.k))
    {
        decode_compressed(chunk, shape.du, &mut scratch.scratch)?;
        kernel.ntt(&mut scratch.scratch)?;
        kernel.base_mul_add(&mut scratch.accumulator, s_poly, &scratch.scratch)?;
        zeroize_volatile_u16(&mut scratch.scratch);
        count = count.wrapping_add(1);
    }
    require_len(count, shape.k)?;
    kernel.reduce(&mut scratch.accumulator)?;
    kernel.inv_ntt(&mut scratch.accumulator)?;
    for (coefficient, v_coefficient) in scratch.accumulator.iter_mut().zip(scratch.v.iter()) {
        *coefficient = field_sub(*v_coefficient, *coefficient);
    }
    message_from_poly(&scratch.accumulator, message)
}

fn equal_mask(left: &[u8], right: &[u8]) -> Result<u8> {
    require_len(left.len(), right.len())?;
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    Ok(eq_mask_u8(difference, 0))
}

fn select_shared(
    mask: u8,
    k_prime: &[u8],
    k_bar: &[u8; 32],
    shared_secret: &mut [u8; 32],
) -> Result<()> {
    require_len(k_prime.len(), 32)?;
    for (index, slot) in shared_secret.iter_mut().enumerate() {
        let prime = k_prime
            .get(index)
            .copied()
            .ok_or(Error::internal(DETAIL_INTERNAL))?;
        let fallback = k_bar
            .get(index)
            .copied()
            .ok_or(Error::internal(DETAIL_INTERNAL))?;
        *slot = select_u8(mask, prime, fallback);
    }
    Ok(())
}

fn split_secret_key(shape: Shape, secret_key: &[u8]) -> Result<SecretKeyParts<'_>> {
    require_len(secret_key.len(), shape.secret_key_bytes)?;
    let packed_len = polyvec_bytes(shape)?;
    let pk_end = packed_len
        .checked_add(shape.public_key_bytes)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let hash_end = pk_end
        .checked_add(32)
        .ok_or(Error::overflow(DETAIL_LENGTH))?;
    let s_bytes = secret_key
        .get(..packed_len)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let pk_bytes = secret_key
        .get(packed_len..pk_end)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let hash_bytes = secret_key
        .get(pk_end..hash_end)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let z_bytes = secret_key
        .get(hash_end..)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    require_len(z_bytes.len(), 32)?;
    Ok(SecretKeyParts {
        s_bytes,
        pk_bytes,
        hash_bytes,
        z_bytes,
    })
}

fn decaps_inner<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    secret_key: &[u8],
    ciphertext: &[u8],
    work: &mut DecapsWork,
    shared_secret: &mut [u8; 32],
) -> Result<()> {
    let parts = split_secret_key(shape, secret_key)?;
    decode_polys(shape, parts.s_bytes, &mut work.s_hat, false)?;
    decrypt_message(
        kernel,
        shape,
        &work.s_hat,
        ciphertext,
        &mut work.decrypt,
        &mut work.message,
    )?;
    let message_slice: &[u8] = &work.message;
    hash512_into(&[message_slice, parts.hash_bytes], &mut work.kr)?;
    let (key_prime, coins) = match (work.kr.get(..32), work.kr.get(32..64)) {
        (Some(key), Some(coins)) => (key, coins),
        _ => return Err(Error::internal(DETAIL_INTERNAL)),
    };
    let c_prime_slot = work
        .c_prime
        .get_mut(..ciphertext.len())
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    encrypt_work(
        kernel,
        shape,
        parts.pk_bytes,
        &work.message,
        coins,
        c_prime_slot,
        &mut work.encrypt,
    )?;
    shake256_into(&[parts.z_bytes, ciphertext], &mut work.k_bar)?;
    let mask = equal_mask(ciphertext, c_prime_slot)?;
    select_shared(mask, key_prime, &work.k_bar, shared_secret)
}

pub(crate) fn decaps_with_workspace<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    secret_key: &[u8],
    ciphertext: &[u8],
    shared_secret: &mut [u8; 32],
    work: &mut DecapsWork,
) -> Result<()> {
    work.zeroize();
    let result = (|| {
        validate_decapsulation_key(shape, secret_key)?;
        validate_ciphertext(shape, ciphertext)?;
        decaps_inner(kernel, shape, secret_key, ciphertext, work, shared_secret)
    })();
    work.zeroize();
    result
}

pub(crate) fn decaps_with<K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    secret_key: &[u8],
    ciphertext: &[u8],
    shared_secret: &mut [u8; 32],
) -> Result<()> {
    let mut work = DecapsWork::new();
    let result = decaps_with_workspace(
        kernel,
        shape,
        secret_key,
        ciphertext,
        shared_secret,
        &mut work,
    );
    work.zeroize();
    result
}
