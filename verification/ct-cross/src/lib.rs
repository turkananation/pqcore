//! Cross-target disassembly corpus.
//!
//! This library exists only so `scripts/ct-disasm.sh` can build the secret
//! paths for targets that cannot link the std harness (aarch64 has no cross
//! linker installed, and `thumbv7em-none-eabihf` / `riscv32imac-unknown-none-elf`
//! are bare-metal targets). It is never linked into the module or the harness
//! binaries. The entry points instantiate the same generic kernels the
//! algorithm crates use, so the emitted instructions can be reviewed per
//! architecture.
//!
//! Coverage is representative: ML-KEM-512, ML-DSA-44, SHA-3/SHAKE/HMAC, the
//! scalar kernels, and the SIMD kernel. The x86_64 review uses the full
//! harness binary with every parameter set.

#![no_std]

use pqcore_hash::{Sha3_256, Shake256, hmac_sha256};
use pqcore_math::mlkem::{self, Poly as KemPoly};
use pqcore_mldsa::ntt::{Poly, inv_ntt, ntt, pointwise_mul};
use pqcore_mldsa::packing::{pack_bits, unpack_bits};
use pqcore_mldsa::rounding::{GAMMA2_32, decompose, high_bits, low_bits, make_hint, power2round};
use pqcore_mldsa::sampling::expand_mask;
use pqcore_mldsa::{MlDsa44, SignatureBytes};
use pqcore_mlkem::MlKem512;
use pqcore_secret::SecretBytes;

/// Runs ML-KEM-512 key generation, encapsulation, and decapsulation.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_mlkem(seed: u8) -> u8 {
    let d = [seed; 32];
    let z = [seed ^ 0x55; 32];
    let mut out = 0_u8;
    if let Ok((pk, dk)) = MlKem512::keygen_derand(&d, &z) {
        if let Ok((ct, shared)) = MlKem512::encaps_derand(&pk, &d) {
            out ^= shared.as_secret_slice()[0];
            if let Ok(decapsulated) = MlKem512::decaps(&dk, &ct) {
                out ^= decapsulated.as_secret_slice()[0];
            }
        }
    }
    out
}

/// Runs the scalar ML-KEM polynomial kernels.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_mlkem_kernel(seed: u16) -> u16 {
    let mut poly: KemPoly = [seed & 0x0FFF; 256];
    mlkem::ntt(&mut poly);
    mlkem::inv_ntt(&mut poly);
    mlkem::reduce_poly(&mut poly);
    let mut accumulator = [0_u16; 256];
    mlkem::base_mul_add(&mut accumulator, &poly, &poly);
    let mut encoded = [0_u8; 128];
    let _ = mlkem::encode_compressed_unchecked(&poly, 4, &mut encoded);
    let mut decoded = [0_u16; 256];
    let _ = mlkem::decode_compressed(&encoded, 4, &mut decoded);
    poly[0] ^ decoded[0]
}

/// Runs ML-DSA-44 key generation, signing, and verification.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_mldsa(seed: u8) -> i32 {
    let xi = [seed; 32];
    let mut out = 0_i32;
    if let Ok((pk, sk)) = MlDsa44::keygen_derand(&xi) {
        if let Ok(mut signature) = SignatureBytes::<2420>::from_bytes(&[0_u8; 2420]) {
            if MlDsa44::sign(&sk, &[seed], &[], &[seed; 32], &mut signature).is_ok()
                && MlDsa44::verify(&pk, &[seed], &[], &signature).is_ok()
            {
                out ^= 1;
            }
        }
    }
    out
}

/// Runs the ML-DSA NTT, rounding, sampling, and packing kernels.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_mldsa_kernel(seed: i32) -> i32 {
    let mut poly: Poly = [seed; 256];
    ntt(&mut poly);
    inv_ntt(&mut poly);
    let other: Poly = [seed ^ 0x1234; 256];
    let product = pointwise_mul(&poly, &other);

    let _ = power2round(seed);
    let _ = decompose(seed, GAMMA2_32);
    let _ = high_bits(seed, GAMMA2_32);
    let _ = low_bits(seed, GAMMA2_32);
    let _ = make_hint(seed, seed, GAMMA2_32);

    let rho = [seed.to_le_bytes()[0]; 64];
    let mut masks = [[0_i32; 256]; 4];
    let _ = expand_mask(&rho, 0, 1_i32 << 17, &mut masks);

    let values = [1_i32; 8];
    let mut packed = [0_u8; 10];
    let _ = pack_bits(&values, 10, &mut packed);
    let mut decoded = [0_i32; 8];
    let _ = unpack_bits(&packed, 10, &mut decoded);
    product[0] ^ decoded[0]
}

/// Runs SHA-3, SHAKE, and HMAC on fixed-size buffers.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_hash(seed: u8) -> u8 {
    let message = [seed; 64];
    let mut out = 0_u8;
    if let Ok(mut hasher) = Sha3_256::new() {
        if hasher.update(&message).is_ok() {
            if let Ok(digest) = hasher.digest() {
                out ^= digest[0];
            }
        }
    }
    if let Ok(mut shake) = Shake256::new() {
        if shake.update(&message).is_ok() {
            let mut buffer = [0_u8; 32];
            if shake.squeeze(&mut buffer).is_ok() {
                out ^= buffer[0];
            }
        }
    }
    if let Ok(tag) = hmac_sha256(&message, &message) {
        out ^= tag[0];
    }
    out
}

/// Runs the SIMD ML-KEM kernel through the trait interface.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_simd(seed: u16) -> u16 {
    use pqcore_math::MlKemKernel as _;
    let simd = pqcore_mlkem_simd::SimdMlKemKernel::new();
    let mut poly = [seed & 0x0FFF; 256];
    if simd.ntt(&mut poly).is_ok() {
        let _ = simd.inv_ntt(&mut poly);
    }
    poly[0]
}

/// Exercises the secret container and its volatile scrubbing.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_secret(seed: u8) -> u8 {
    let mut secret = SecretBytes::<64>::zeroed();
    secret.as_mut_secret_slice()[0] = seed;
    let value = secret.as_secret_slice()[0];
    secret.zeroize();
    value
}
