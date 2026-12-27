//! HQC-PKE key generation, encryption, and decryption.

use pqcore_hash::{Shake256, ShakeReader};
use pqcore_secret::SecretBytes;
use pqcore_types::{Error, Result};

use crate::code;
use crate::hash;
use crate::kernel::HqcKernel;
use crate::mul::MulScratch;
use crate::params::{MAX_N1N2_BYTES, Shape};
use crate::poly::{self, MAX_VEC_BYTES};

const SEED_BYTES: usize = 32;
const DETAIL_LENGTH: u32 = 0x1001;

fn length_error() -> Error {
    Error::invalid_length(DETAIL_LENGTH)
}

/// Caller-owned workspace for HQC-PKE key generation.
pub struct PkeKeygenWorkspace {
    y: SecretBytes<MAX_VEC_BYTES>,
    x: SecretBytes<MAX_VEC_BYTES>,
    h: SecretBytes<MAX_VEC_BYTES>,
    s: SecretBytes<MAX_VEC_BYTES>,
}

impl PkeKeygenWorkspace {
    /// Creates a zeroed workspace.
    pub fn new() -> Self {
        Self {
            y: SecretBytes::zeroed(),
            x: SecretBytes::zeroed(),
            h: SecretBytes::zeroed(),
            s: SecretBytes::zeroed(),
        }
    }
    /// Volatile-zeroizes all secret/large buffers.
    pub fn zeroize(&mut self) {
        pqcore_secret::zeroize_volatile(self.y.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.x.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.h.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.s.as_mut_secret_slice());
    }
}

impl Default for PkeKeygenWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// Caller-owned workspace for HQC-PKE encryption.
pub struct PkeEncryptWorkspace {
    h: SecretBytes<MAX_VEC_BYTES>,
    s: SecretBytes<MAX_VEC_BYTES>,
    r1: SecretBytes<MAX_VEC_BYTES>,
    r2: SecretBytes<MAX_VEC_BYTES>,
    e: SecretBytes<MAX_VEC_BYTES>,
    tmp: SecretBytes<MAX_VEC_BYTES>,
}

impl PkeEncryptWorkspace {
    /// Creates a zeroed workspace.
    pub fn new() -> Self {
        Self {
            h: SecretBytes::zeroed(),
            s: SecretBytes::zeroed(),
            r1: SecretBytes::zeroed(),
            r2: SecretBytes::zeroed(),
            e: SecretBytes::zeroed(),
            tmp: SecretBytes::zeroed(),
        }
    }
    /// Volatile-zeroizes all secret/large buffers.
    pub fn zeroize(&mut self) {
        pqcore_secret::zeroize_volatile(self.h.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.s.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.r1.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.r2.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.e.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.tmp.as_mut_secret_slice());
    }
}

impl Default for PkeEncryptWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// Caller-owned workspace for HQC-PKE decryption.
pub struct PkeDecryptWorkspace {
    y: SecretBytes<MAX_VEC_BYTES>,
    tmp: SecretBytes<MAX_VEC_BYTES>,
    received: SecretBytes<MAX_N1N2_BYTES>,
}

impl PkeDecryptWorkspace {
    /// Creates a zeroed workspace.
    pub fn new() -> Self {
        Self {
            y: SecretBytes::zeroed(),
            tmp: SecretBytes::zeroed(),
            received: SecretBytes::zeroed(),
        }
    }
    /// Volatile-zeroizes all secret/large buffers.
    pub fn zeroize(&mut self) {
        pqcore_secret::zeroize_volatile(self.y.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.tmp.as_mut_secret_slice());
        pqcore_secret::zeroize_volatile(self.received.as_mut_secret_slice());
    }
}

impl Default for PkeDecryptWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// Starts a SHAKE256 reader over the concatenation of `parts`.
fn xof_reader(parts: &[&[u8]]) -> Result<ShakeReader> {
    let mut xof = Shake256::new()?;
    for part in parts {
        xof.update(part)?;
    }
    xof.finalize()
}

/// Copies a fixed-length seed out of a byte slice.
fn seed_array(bytes: &[u8]) -> Result<&[u8; SEED_BYTES]> {
    bytes
        .get(..SEED_BYTES)
        .and_then(|slice| <&[u8; SEED_BYTES]>::try_from(slice).ok())
        .ok_or_else(length_error)
}

/// Computes the public vector `s = h * y + x` in the keygen workspace.
fn compute_public_vector<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    ws: &mut PkeKeygenWorkspace,
    mul: &mut MulScratch,
) -> Result<()> {
    let vec_bytes = shape.n.div_ceil(8);
    let product =
        ws.s.as_mut_secret_slice()
            .get_mut(..vec_bytes)
            .ok_or_else(length_error)?;
    kernel.mul_with_work(
        shape.n,
        product,
        ws.h.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
        ws.y.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
        mul,
    )?;
    poly::xor_assign(
        product,
        ws.x.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
    )
}

/// Generates the HQC-PKE key pair from `seed_pke` using a caller-owned workspace.
///
/// `ek` receives `seed_ek || s` and `dk` receives `seed_dk`.
pub(crate) fn keygen_with_workspace<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    seed: &[u8; SEED_BYTES],
    ek: &mut [u8],
    dk: &mut [u8; SEED_BYTES],
    ws: &mut PkeKeygenWorkspace,
    mul: &mut MulScratch,
) -> Result<()> {
    ws.zeroize();
    mul.zeroize();
    let result = (|| {
        if ek.len() != shape.pk_bytes {
            return Err(length_error());
        }
        let mut expanded = SecretBytes::<64>::zeroed();
        hash::hash_i(
            seed,
            expanded
                .as_mut_secret_slice()
                .try_into()
                .map_err(|_| length_error())?,
        )?;
        let (seed_dk, seed_ek) = split_seeds(expanded.as_secret_slice())?;
        let mut dk_reader = xof_reader(&[seed_dk])?;
        poly::sample_fixed_weight1(
            &mut dk_reader,
            shape,
            shape.omega,
            ws.y.as_mut_secret_slice(),
        )?;
        poly::sample_fixed_weight1(
            &mut dk_reader,
            shape,
            shape.omega,
            ws.x.as_mut_secret_slice(),
        )?;
        let mut ek_reader = xof_reader(&[seed_ek])?;
        poly::sample_vect(&mut ek_reader, shape, ws.h.as_mut_secret_slice())?;
        compute_public_vector(kernel, shape, ws, mul)?;
        copy_key(ek, seed_ek, ws.s.as_secret_slice(), shape)?;
        for (slot, value) in dk.iter_mut().zip(seed_dk.iter()) {
            *slot = *value;
        }
        Ok(())
    })();
    ws.zeroize();
    mul.zeroize();
    result
}

/// Splits the 64-byte `I` output into the decryption and encryption seeds.
fn split_seeds(expanded: &[u8]) -> Result<(&[u8], &[u8])> {
    let dk = expanded.get(..SEED_BYTES).ok_or_else(length_error)?;
    let ek = expanded
        .get(SEED_BYTES..SEED_BYTES.wrapping_mul(2))
        .ok_or_else(length_error)?;
    Ok((dk, ek))
}

/// Writes `seed_ek || s` into the encapsulation key.
fn copy_key(ek: &mut [u8], seed_ek: &[u8], s: &[u8], shape: Shape) -> Result<()> {
    let vec_bytes = shape.n.div_ceil(8);
    let seed_target = ek.get_mut(..SEED_BYTES).ok_or_else(length_error)?;
    poly::copy_into(seed_target, seed_ek)?;
    let vector_target = ek
        .get_mut(SEED_BYTES..SEED_BYTES.wrapping_add(vec_bytes))
        .ok_or_else(length_error)?;
    poly::copy_into(vector_target, s.get(..vec_bytes).ok_or_else(length_error)?)
}

/// Parses `h` and `s` from an encapsulation key.
fn parse_encapsulation_key(shape: Shape, ek: &[u8], h: &mut [u8], s: &mut [u8]) -> Result<()> {
    if ek.len() != shape.pk_bytes {
        return Err(length_error());
    }
    let seed = seed_array(ek)?;
    let vec_bytes = shape.n.div_ceil(8);
    let mut reader = xof_reader(&[seed])?;
    poly::sample_vect(&mut reader, shape, h)?;
    let s_bytes = ek
        .get(SEED_BYTES..SEED_BYTES.wrapping_add(vec_bytes))
        .ok_or_else(length_error)?;
    let target = s.get_mut(..vec_bytes).ok_or_else(length_error)?;
    poly::copy_into(target, s_bytes)?;
    poly::mask_last_byte(shape, target)
}

/// Borrowed workspace and parameters for HQC-PKE encryption.
pub(crate) struct EncryptContext<'a, K: HqcKernel> {
    pub(crate) kernel: &'a K,
    pub(crate) shape: Shape,
    pub(crate) ws: &'a mut PkeEncryptWorkspace,
    pub(crate) mul: &'a mut MulScratch,
    pub(crate) code: &'a mut code::CodeWork,
}

impl<K: HqcKernel> EncryptContext<'_, K> {
    fn zeroize(&mut self) {
        self.ws.zeroize();
        self.mul.zeroize();
        self.code.zeroize();
    }

    fn prepare(&mut self, ek: &[u8], theta: &[u8; SEED_BYTES]) -> Result<()> {
        let shape = self.shape;
        let ws = &mut *self.ws;
        parse_encapsulation_key(
            shape,
            ek,
            ws.h.as_mut_secret_slice(),
            ws.s.as_mut_secret_slice(),
        )?;
        let mut reader = xof_reader(&[theta])?;
        poly::sample_fixed_weight2(
            &mut reader,
            shape,
            shape.omega_r,
            ws.r2.as_mut_secret_slice(),
        )?;
        poly::sample_fixed_weight2(
            &mut reader,
            shape,
            shape.omega_e,
            ws.e.as_mut_secret_slice(),
        )?;
        poly::sample_fixed_weight2(
            &mut reader,
            shape,
            shape.omega_r,
            ws.r1.as_mut_secret_slice(),
        )
    }

    fn compute_u(&mut self, u: &mut [u8]) -> Result<()> {
        let kernel = self.kernel;
        let shape = self.shape;
        let ws = &mut *self.ws;
        let mul = &mut *self.mul;
        let vec_bytes = shape.n.div_ceil(8);
        kernel.mul_with_work(
            shape.n,
            u,
            ws.h.as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
            ws.r2
                .as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
            mul,
        )?;
        poly::xor_assign(
            u,
            ws.r1
                .as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
        )
    }

    fn compute_v(&mut self, message: &[u8], v: &mut [u8]) -> Result<()> {
        let kernel = self.kernel;
        let shape = self.shape;
        let ws = &mut *self.ws;
        let mul = &mut *self.mul;
        let code_work = &mut *self.code;
        let vec_bytes = shape.n.div_ceil(8);
        code::encode_with_work(shape, v, message, code_work)?;
        let tmp_slice = ws
            .tmp
            .as_mut_secret_slice()
            .get_mut(..vec_bytes)
            .ok_or_else(length_error)?;
        kernel.mul_with_work(
            shape.n,
            tmp_slice,
            ws.s.as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
            ws.r2
                .as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
            mul,
        )?;
        poly::xor_assign(
            tmp_slice,
            ws.e.as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
        )?;
        poly::truncate_bits(tmp_slice, shape.n1n2_bytes.wrapping_mul(8))?;
        poly::xor_assign(
            v,
            tmp_slice.get(..shape.n1n2_bytes).ok_or_else(length_error)?,
        )
    }
}

/// Encrypts `message` under `ek` with randomness `theta` using a caller-owned workspace.
pub(crate) fn encrypt_with_workspace<K: HqcKernel>(
    ctx: &mut EncryptContext<'_, K>,
    ek: &[u8],
    message: &[u8],
    theta: &[u8; SEED_BYTES],
    u: &mut [u8],
    v: &mut [u8],
) -> Result<()> {
    ctx.zeroize();
    let result = (|| {
        let shape = ctx.shape;
        let vec_bytes = shape.n.div_ceil(8);
        if u.len() != vec_bytes || v.len() != shape.n1n2_bytes || message.len() != shape.k_bytes {
            return Err(length_error());
        }
        ctx.prepare(ek, theta)?;
        ctx.compute_u(u)?;
        ctx.compute_v(message, v)
    })();
    ctx.zeroize();
    result
}

#[cfg(test)]
pub(crate) fn keygen<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    seed: &[u8; SEED_BYTES],
    ek: &mut [u8],
    dk: &mut [u8; SEED_BYTES],
) -> Result<()> {
    let mut ws = PkeKeygenWorkspace::new();
    let mut mul = MulScratch::new();
    let r = keygen_with_workspace(kernel, shape, seed, ek, dk, &mut ws, &mut mul);
    ws.zeroize();
    mul.zeroize();
    r
}

#[cfg(test)]
pub(crate) fn encrypt<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    ek: &[u8],
    message: &[u8],
    theta: &[u8; SEED_BYTES],
    u: &mut [u8],
    v: &mut [u8],
) -> Result<()> {
    let mut ws = PkeEncryptWorkspace::new();
    let mut mul = MulScratch::new();
    let mut code_work = code::CodeWork::new();
    let mut ctx = EncryptContext {
        kernel,
        shape,
        ws: &mut ws,
        mul: &mut mul,
        code: &mut code_work,
    };
    let r = encrypt_with_workspace(&mut ctx, ek, message, theta, u, v);
    ctx.zeroize();
    r
}
/// Borrowed workspace and parameters for HQC-PKE decryption.
pub(crate) struct DecryptContext<'a, K: HqcKernel> {
    pub(crate) kernel: &'a K,
    pub(crate) shape: Shape,
    pub(crate) ws: &'a mut PkeDecryptWorkspace,
    pub(crate) mul: &'a mut MulScratch,
    pub(crate) code: &'a mut code::CodeWork,
}

impl<K: HqcKernel> DecryptContext<'_, K> {
    fn zeroize(&mut self) {
        self.ws.zeroize();
        self.mul.zeroize();
        self.code.zeroize();
    }
}

/// Decrypts the ciphertext `(u, v)` into `message` using a caller-owned workspace.
pub(crate) fn decrypt_with_workspace<K: HqcKernel>(
    ctx: &mut DecryptContext<'_, K>,
    dk: &[u8; SEED_BYTES],
    u: &[u8],
    v: &[u8],
    message: &mut [u8],
) -> Result<()> {
    ctx.zeroize();
    let result = (|| {
        let kernel = ctx.kernel;
        let shape = ctx.shape;
        let ws = &mut *ctx.ws;
        let mul = &mut *ctx.mul;
        let code_work = &mut *ctx.code;
        let vec_bytes = shape.n.div_ceil(8);
        if u.len() != vec_bytes || v.len() != shape.n1n2_bytes || message.len() != shape.k_bytes {
            return Err(length_error());
        }
        let mut reader = xof_reader(&[dk])?;
        poly::sample_fixed_weight1(&mut reader, shape, shape.omega, ws.y.as_mut_secret_slice())?;
        let tmp_slice = ws
            .tmp
            .as_mut_secret_slice()
            .get_mut(..vec_bytes)
            .ok_or_else(length_error)?;
        kernel.mul_with_work(
            shape.n,
            tmp_slice,
            u,
            ws.y.as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
            mul,
        )?;
        poly::truncate_bits(tmp_slice, shape.n1n2_bytes.wrapping_mul(8))?;
        let received_slice = ws
            .received
            .as_mut_secret_slice()
            .get_mut(..shape.n1n2_bytes)
            .ok_or_else(length_error)?;
        poly::copy_into(received_slice, v)?;
        poly::xor_assign(
            received_slice,
            tmp_slice.get(..shape.n1n2_bytes).ok_or_else(length_error)?,
        )?;
        code::decode_with_work(
            kernel,
            shape,
            message,
            ws.received
                .as_secret_slice()
                .get(..shape.n1n2_bytes)
                .ok_or_else(length_error)?,
            code_work,
        )
    })();
    ctx.zeroize();
    result
}

/// Decrypts the ciphertext `(u, v)` into `message`.
#[cfg(test)]
pub(crate) fn decrypt<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    dk: &[u8; SEED_BYTES],
    u: &[u8],
    v: &[u8],
    message: &mut [u8],
) -> Result<()> {
    let mut ws = PkeDecryptWorkspace::new();
    let mut mul = MulScratch::new();
    let mut code_work = code::CodeWork::new();
    let mut ctx = DecryptContext {
        kernel,
        shape,
        ws: &mut ws,
        mul: &mut mul,
        code: &mut code_work,
    };
    let r = decrypt_with_workspace(&mut ctx, dk, u, v, message);
    ctx.zeroize();
    r
}

#[cfg(test)]
mod tests {
    use super::{decrypt, encrypt, keygen};
    use crate::kernel::PortableHqcKernel;
    use crate::params::SHAPE_128;
    use pqcore_types::Result;

    #[test]
    fn pke_roundtrips() -> Result<()> {
        let kernel = PortableHqcKernel::new();
        let shape = SHAPE_128;
        let seed = [7_u8; 32];
        let mut ek = [0_u8; 2241];
        let mut dk = [0_u8; 32];
        keygen(&kernel, shape, &seed, &mut ek, &mut dk)?;
        let message = [0x42_u8; 16];
        let theta = [0x24_u8; 32];
        let mut u = [0_u8; 2209];
        let mut v = [0_u8; 2208];
        encrypt(&kernel, shape, &ek, &message, &theta, &mut u, &mut v)?;
        let mut recovered = [0_u8; 16];
        decrypt(&kernel, shape, &dk, &u, &v, &mut recovered)?;
        assert_eq!(message, recovered);
        Ok(())
    }
}

// Cross-checks against the upstream intermediate-value oracle
// (`kats/ref/hqc-1/intermediates_values` in the HQC reference repository,
// main branch commit 0b97cb0c70eed06fe1763eeb9b9ef301574b9e8f, HQC v5.1).
// The expected FNV-1a digests are computed over the 2209-byte HQC-1 vector
// encodings printed in that file.
#[cfg(test)]
mod oracle_tests {
    use super::{encrypt, keygen, xof_reader};
    use crate::hash;
    use crate::kernel::{HqcKernel, PortableHqcKernel};
    use crate::params::SHAPE_128;
    use crate::poly;
    use pqcore_types::Result;

    fn hex_into(text: &str, out: &mut [u8]) {
        for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
            let pair = core::str::from_utf8(pair).unwrap_or("");
            *slot = u8::from_str_radix(pair, 16).unwrap_or(0);
        }
    }

    fn fnv(bytes: &[u8]) -> u64 {
        let mut state = 0xcbf2_9ce4_8422_2325_u64;
        for byte in bytes {
            state ^= u64::from(*byte);
            state = state.wrapping_mul(0x100_0000_01b3);
        }
        state
    }

    #[test]
    fn keygen_matches_the_intermediate_oracle() -> Result<()> {
        let kernel = PortableHqcKernel::new();
        let shape = SHAPE_128;
        let mut seed_pke = [0_u8; 32];
        hex_into(
            "c9a3a240d0202b43737264e24aa4957a3c5d03508404716d0fb0518c5d674bb1",
            &mut seed_pke,
        );
        let mut expanded = [0_u8; 64];
        hash::hash_i(&seed_pke, &mut expanded)?;
        let (seed_dk, seed_ek) = expanded.split_at(32);
        assert_eq!(fnv(seed_dk), 0x882c_2ee2_3f79_30b6, "seed_dk");
        assert_eq!(fnv(seed_ek), 0x941b_3804_b03f_8493, "seed_ek");
        let mut y = [0_u8; 7205];
        let mut x = [0_u8; 7205];
        let mut reader = xof_reader(&[seed_dk])?;
        poly::sample_fixed_weight1(&mut reader, shape, shape.omega, &mut y)?;
        poly::sample_fixed_weight1(&mut reader, shape, shape.omega, &mut x)?;
        assert_eq!(poly::weight(&y), 67, "y weight");
        assert_eq!(
            fnv(y.get(..2209).unwrap_or(&[])),
            0xe63f_c46c_2db6_c22a,
            "y fnv"
        );
        assert_eq!(
            fnv(x.get(..2209).unwrap_or(&[])),
            0xd17f_fead_5388_aa70,
            "x fnv"
        );
        let mut h = [0_u8; 7205];
        let mut reader = xof_reader(&[seed_ek])?;
        poly::sample_vect(&mut reader, shape, &mut h)?;
        assert_eq!(
            fnv(h.get(..2209).unwrap_or(&[])),
            0x1b12_4fbf_ff5c_ec53,
            "h fnv"
        );
        let mut s = [0_u8; 7205];
        kernel.mul(
            shape.n,
            &mut s[..2209],
            h.get(..2209).unwrap_or(&[]),
            y.get(..2209).unwrap_or(&[]),
        )?;
        poly::xor_assign(&mut s[..2209], x.get(..2209).unwrap_or(&[]))?;
        assert_eq!(poly::weight(&s[..2209]), 8864, "s weight");
        assert_eq!(fnv(&s[..2209]), 0xeaa2_0bdf_323c_31ac, "s fnv");
        Ok(())
    }

    fn check_encrypt(
        shape: crate::params::Shape,
        seed_hex: &str,
        theta_hex: &str,
        message_hex: &str,
        s_fnv: u64,
        u_fnv: u64,
        v_fnv: u64,
    ) -> Result<()> {
        let kernel = PortableHqcKernel::new();
        let mut seed = [0_u8; 32];
        hex_into(seed_hex, &mut seed);
        let mut ek = [0_u8; crate::params::MAX_PK_BYTES];
        let mut dk = [0_u8; 32];
        keygen(
            &kernel,
            shape,
            &seed,
            ek.get_mut(..shape.pk_bytes).unwrap_or(&mut []),
            &mut dk,
        )?;
        let public = ek.get(32..shape.pk_bytes).unwrap_or(&[]);
        assert_eq!(fnv(public), s_fnv, "s");
        let mut theta = [0_u8; 32];
        hex_into(theta_hex, &mut theta);
        let mut message = [0_u8; crate::params::MAX_K_BYTES];
        let message_slice = message.get_mut(..shape.k_bytes).unwrap_or(&mut []);
        hex_into(message_hex, message_slice);
        let mut u = [0_u8; 7205];
        let mut v = [0_u8; 7200];
        let u_slice = u.get_mut(..shape.n.div_ceil(8)).unwrap_or(&mut []);
        let v_slice = v.get_mut(..shape.n1n2_bytes).unwrap_or(&mut []);
        encrypt(
            &kernel,
            shape,
            ek.get(..shape.pk_bytes).unwrap_or(&[]),
            message_slice,
            &theta,
            u_slice,
            v_slice,
        )?;
        assert_eq!(fnv(u_slice), u_fnv, "u");
        assert_eq!(fnv(v_slice), v_fnv, "v");
        Ok(())
    }

    #[test]
    fn hqc3_encrypt_matches_the_intermediate_oracle() -> Result<()> {
        check_encrypt(
            crate::params::SHAPE_192,
            "c05e9134af70cfd415e6999f9a06e6bd779d260715881bcad65917d4258b3a0d",
            "7221cebca7f9f180c89defe2fb419e6442398829a88491463168274e479f8698",
            "1a9fbcbc8da36dff2abe203296170fdb97c3297f67fcb679",
            0x1622_13d7_7aa6_73d6,
            0x64c4_ab17_d596_cdf4,
            0x1e31_1e17_4b69_04d4,
        )
    }

    #[test]
    fn hqc5_encrypt_matches_the_intermediate_oracle() -> Result<()> {
        check_encrypt(
            crate::params::SHAPE_256,
            "f314392dcffaf947736ef877197cf48bc1ea6377a79855ade6c123598f3e2b39",
            "eda2607b4ae167f908f48194c5e3781fe43e6e1748df5d741435d2390621dd9c",
            "1a9fbcbc8da36dff2abe203296170fdb97c3297f67fcb679ac719c9fd00253b0",
            0xbf65_15e8_9a19_c2f6,
            0x83c2_100f_7133_b304,
            0x11c1_e238_6acf_5288,
        )
    }

    #[test]
    fn sampling_matches_the_intermediate_oracle() -> Result<()> {
        let shape = SHAPE_128;
        let mut theta = [0_u8; 32];
        hex_into(
            "59584b93f452d594490b124f810a4698d75c6a874224baca3f2229d32aa800ef",
            &mut theta,
        );
        let mut reader = xof_reader(&[&theta])?;
        let mut r2 = [0_u8; 7205];
        let mut e = [0_u8; 7205];
        let mut r1 = [0_u8; 7205];
        poly::sample_fixed_weight2(&mut reader, shape, shape.omega_r, &mut r2)?;
        poly::sample_fixed_weight2(&mut reader, shape, shape.omega_e, &mut e)?;
        poly::sample_fixed_weight2(&mut reader, shape, shape.omega_r, &mut r1)?;
        assert_eq!(
            fnv(r2.get(..2209).unwrap_or(&[])),
            0x5808_a223_7a47_74a8,
            "r2"
        );
        assert_eq!(
            fnv(e.get(..2209).unwrap_or(&[])),
            0x87fb_4281_f919_dba6,
            "e"
        );
        assert_eq!(
            fnv(r1.get(..2209).unwrap_or(&[])),
            0x61e3_d84a_d191_7c45,
            "r1"
        );
        Ok(())
    }
}
