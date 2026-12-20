//! HQC-PKE key generation, encryption, and decryption.

use pqcore_hash::{Shake256, ShakeReader};
use pqcore_secret::SecretBytes;
use pqcore_types::{Error, Result};

use crate::code;
use crate::hash;
use crate::kernel::HqcKernel;
use crate::params::{MAX_N1N2_BYTES, Shape};
use crate::poly::{self, MAX_VEC_BYTES};

const SEED_BYTES: usize = 32;
const DETAIL_LENGTH: u32 = 0x1001;

fn length_error() -> Error {
    Error::invalid_length(DETAIL_LENGTH)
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

/// Generates the HQC-PKE key pair from `seed_pke`.
///
/// `ek` receives `seed_ek || s` and `dk` receives `seed_dk`.
pub(crate) fn keygen<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    seed: &[u8; SEED_BYTES],
    ek: &mut [u8],
    dk: &mut [u8; SEED_BYTES],
) -> Result<()> {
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
    let mut y = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut x = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut h = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut s = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut dk_reader = xof_reader(&[seed_dk])?;
    poly::sample_fixed_weight1(&mut dk_reader, shape, shape.omega, y.as_mut_secret_slice())?;
    poly::sample_fixed_weight1(&mut dk_reader, shape, shape.omega, x.as_mut_secret_slice())?;
    let mut ek_reader = xof_reader(&[seed_ek])?;
    poly::sample_vect(&mut ek_reader, shape, h.as_mut_secret_slice())?;
    {
        let vec_bytes = shape.n.div_ceil(8);
        let product = s
            .as_mut_secret_slice()
            .get_mut(..vec_bytes)
            .ok_or_else(length_error)?;
        kernel.mul(
            shape.n,
            product,
            h.as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
            y.as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
        )?;
        poly::xor_assign(
            product,
            x.as_secret_slice()
                .get(..vec_bytes)
                .ok_or_else(length_error)?,
        )?;
    }
    copy_key(ek, seed_ek, s.as_secret_slice(), shape)?;
    for (slot, value) in dk.iter_mut().zip(seed_dk.iter()) {
        *slot = *value;
    }
    Ok(())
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

/// Encrypts `message` under `ek` with randomness `theta`.
pub(crate) fn encrypt<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    ek: &[u8],
    message: &[u8],
    theta: &[u8; SEED_BYTES],
    u: &mut [u8],
    v: &mut [u8],
) -> Result<()> {
    let vec_bytes = shape.n.div_ceil(8);
    if u.len() != vec_bytes || v.len() != shape.n1n2_bytes || message.len() != shape.k_bytes {
        return Err(length_error());
    }
    let mut h = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut s = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    parse_encapsulation_key(shape, ek, h.as_mut_secret_slice(), s.as_mut_secret_slice())?;
    let mut r1 = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut r2 = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut e = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut tmp = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut reader = xof_reader(&[theta])?;
    poly::sample_fixed_weight2(&mut reader, shape, shape.omega_r, r2.as_mut_secret_slice())?;
    poly::sample_fixed_weight2(&mut reader, shape, shape.omega_e, e.as_mut_secret_slice())?;
    poly::sample_fixed_weight2(&mut reader, shape, shape.omega_r, r1.as_mut_secret_slice())?;
    kernel.mul(
        shape.n,
        u,
        h.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
        r2.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
    )?;
    poly::xor_assign(
        u,
        r1.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
    )?;
    code::encode(shape, v, message)?;
    let tmp_slice = tmp
        .as_mut_secret_slice()
        .get_mut(..vec_bytes)
        .ok_or_else(length_error)?;
    kernel.mul(
        shape.n,
        tmp_slice,
        s.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
        r2.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
    )?;
    poly::xor_assign(
        tmp_slice,
        e.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
    )?;
    poly::truncate_bits(tmp_slice, shape.n1n2_bytes.wrapping_mul(8))?;
    poly::xor_assign(
        v,
        tmp_slice.get(..shape.n1n2_bytes).ok_or_else(length_error)?,
    )
}

/// Decrypts the ciphertext `(u, v)` into `message`.
pub(crate) fn decrypt<K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    dk: &[u8; SEED_BYTES],
    u: &[u8],
    v: &[u8],
    message: &mut [u8],
) -> Result<()> {
    let vec_bytes = shape.n.div_ceil(8);
    if u.len() != vec_bytes || v.len() != shape.n1n2_bytes || message.len() != shape.k_bytes {
        return Err(length_error());
    }
    let mut y = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut tmp = SecretBytes::<MAX_VEC_BYTES>::zeroed();
    let mut received = SecretBytes::<MAX_N1N2_BYTES>::zeroed();
    let mut reader = xof_reader(&[dk])?;
    poly::sample_fixed_weight1(&mut reader, shape, shape.omega, y.as_mut_secret_slice())?;
    let tmp_slice = tmp
        .as_mut_secret_slice()
        .get_mut(..vec_bytes)
        .ok_or_else(length_error)?;
    kernel.mul(
        shape.n,
        tmp_slice,
        u,
        y.as_secret_slice()
            .get(..vec_bytes)
            .ok_or_else(length_error)?,
    )?;
    poly::truncate_bits(tmp_slice, shape.n1n2_bytes.wrapping_mul(8))?;
    let received_slice = received
        .as_mut_secret_slice()
        .get_mut(..shape.n1n2_bytes)
        .ok_or_else(length_error)?;
    poly::copy_into(received_slice, v)?;
    poly::xor_assign(
        received_slice,
        tmp_slice.get(..shape.n1n2_bytes).ok_or_else(length_error)?,
    )?;
    code::decode(
        kernel,
        shape,
        message,
        received
            .as_secret_slice()
            .get(..shape.n1n2_bytes)
            .ok_or_else(length_error)?,
    )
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
