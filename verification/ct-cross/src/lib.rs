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
//! scalar kernels, the SIMD kernels, and the SLH-DSA, HQC, FN-DSA, LMS, XMSS,
//! and Keccak lane backends. The x86_64 review uses the full harness binary
//! with every parameter set.

#![no_std]

use pqcore_fndsa::fp::{Fp, fp_of};
use pqcore_fndsa::kernel::FnDsaKernel;
use pqcore_fndsa_simd::SimdFnDsaKernel;
use pqcore_hash::{KeccakKernel, Sha3_256, Shake256, hmac_sha256, keccak::State};
use pqcore_hqc::{Hqc128, HqcKernel, HqcParams};
use pqcore_hqc_simd::SimdHqcKernel;
use pqcore_keccak_simd::SimdKeccakKernel;
use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
use pqcore_lms::params::{LmOtsParams, LmsHash};
use pqcore_math::mlkem::{self, Poly as KemPoly};
use pqcore_mldsa::ntt::{Poly, inv_ntt, ntt, pointwise_mul};
use pqcore_mldsa::packing::{pack_bits, unpack_bits};
use pqcore_mldsa::rounding::{GAMMA2_32, decompose, high_bits, low_bits, make_hint, power2round};
use pqcore_mldsa::sampling::expand_mask;
use pqcore_mldsa::{MlDsa44, SignatureBytes};
use pqcore_mlkem::MlKem512;
use pqcore_secret::SecretBytes;
use pqcore_slhdsa::SlhDsaSha2_128f;
use pqcore_slhdsa::address::{Address as SlhDsaAddress, AddressType as SlhDsaAddressType};
use pqcore_slhdsa::kernel::{SlhDsaKernel, WotsChainBatch};
use pqcore_slhdsa_simd::SimdSlhDsaKernel;
use pqcore_xmss::address::Address as XmssAddress;
use pqcore_xmss::kernel::{PortableXmssKernel, XmssKernel};
use pqcore_xmss::params::XmssHash;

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

/// Runs the SLH-DSA lane kernel on WOTS+ chains and tree nodes.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_slhdsa(seed: u8) -> u8 {
    let kernel = SimdSlhDsaKernel::new();
    let inputs = [seed; 64];
    let chains = [0_u32, 1, 2, 3];
    let starts = [0_u32; 4];
    let steps = [5_u32; 4];
    let pk_seed = [seed; 16];
    let mut wots_address = SlhDsaAddress::new();
    wots_address.set_type_and_clear(SlhDsaAddressType::WotsHash);
    wots_address.set_key_pair(1);
    let mut outputs = [0_u8; 64];
    let mut batch = WotsChainBatch {
        inputs: &inputs,
        chains: &chains,
        starts: &starts,
        steps: &steps,
        outputs: &mut outputs,
    };
    if kernel
        .wots_chain_batch::<SlhDsaSha2_128f>(&pk_seed, &wots_address, &mut batch)
        .is_err()
    {
        return 0;
    }
    let left = [seed; 64];
    let right = [seed ^ 0x5A; 64];
    let mut tree_address = SlhDsaAddress::new();
    tree_address.set_type_and_clear(SlhDsaAddressType::Tree);
    tree_address.set_tree_height(1);
    let addresses = [tree_address; 4];
    if kernel
        .tree_hash_batch::<SlhDsaSha2_128f>(&left, &right, &pk_seed, &addresses, &mut outputs)
        .is_err()
    {
        return 0;
    }
    outputs[0]
}

/// Runs the HQC arithmetic kernels on fixed-size vectors.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_hqc(seed: u8) -> u8 {
    const VECTOR_BYTES: usize = (Hqc128::N + 7) / 8;
    let kernel = SimdHqcKernel::new();
    let left = [seed; VECTOR_BYTES];
    let right = [seed ^ 0x3C; VECTOR_BYTES];
    let mut product = [0_u8; VECTOR_BYTES];
    if kernel.mul(Hqc128::N, &mut product, &left, &right).is_err() {
        return 0;
    }
    let truncate = Hqc128::N1.wrapping_mul(Hqc128::N2_BITS);
    if kernel
        .mul_truncate(Hqc128::N, &mut product, &left, &right, truncate)
        .is_err()
    {
        return 0;
    }
    if kernel.xor_assign(&mut product, &right).is_err() {
        return 0;
    }
    if kernel.rotate(Hqc128::N, &mut product, &left, 1234).is_err() {
        return 0;
    }
    let mut field = [i32::from(seed); 128];
    if kernel.hadamard(&mut field).is_err() {
        return 0;
    }
    let word = [seed; Hqc128::N2_BYTES];
    let mut sums = [0_i32; 128];
    if kernel.rm_expand_sum(&word, &mut sums).is_err() {
        return 0;
    }
    let received = [seed; Hqc128::N1];
    let mut syndromes = [0_u8; 58];
    let syndrome_length = Hqc128::T1.wrapping_mul(2);
    if kernel
        .rs_syndromes(&received, &mut syndromes[..syndrome_length], Hqc128::T1)
        .is_err()
    {
        return 0;
    }
    product[0] ^ u8::try_from(sums[0] & 0xFF).unwrap_or(0)
}

/// Runs the FN-DSA lane kernel on NTT, FFT, and fixed-point operations.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_fndsa(seed: u16) -> u16 {
    let kernel = SimdFnDsaKernel::new();
    let logn = 5_u32;
    let n = 1_usize << logn;
    let seed = u32::from(seed);
    let mut coefficients = [0_u16; 32];
    let mut other_coefficients = [0_u16; 32];
    let mut values = [0 as Fp; 32];
    let mut other_values = [0 as Fp; 32];
    for slot in 0..n {
        let index = u32::try_from(slot).unwrap_or(0);
        coefficients[slot] =
            u16::try_from(index.wrapping_mul(7).wrapping_add(seed) % 12_289).unwrap_or(0);
        other_coefficients[slot] =
            u16::try_from(index.wrapping_mul(11).wrapping_add(seed) % 12_289).unwrap_or(0);
        values[slot] = fp_of(
            i64::from(seed)
                .wrapping_mul(11)
                .wrapping_add(i64::from(index)),
        );
        other_values[slot] = fp_of(
            i64::from(seed)
                .wrapping_mul(3)
                .wrapping_sub(i64::from(index)),
        );
    }
    if kernel.ntt(&mut coefficients[..n], logn).is_err() {
        return 0;
    }
    if kernel.inv_ntt(&mut coefficients[..n], logn).is_err() {
        return 0;
    }
    if kernel
        .poly_mul_ntt(
            &mut coefficients[..n],
            &other_coefficients[..n],
            logn,
        )
        .is_err()
    {
        return 0;
    }
    if kernel.fft(&mut values[..n], logn).is_err() {
        return 0;
    }
    if kernel.ifft(&mut values[..n], logn).is_err() {
        return 0;
    }
    if kernel
        .poly_mul_fft(&mut values[..n], &other_values[..n], logn)
        .is_err()
    {
        return 0;
    }
    if kernel.add_assign(&mut values[..n], &other_values[..n]).is_err() {
        return 0;
    }
    if kernel.sub_assign(&mut values[..n], &other_values[..n]).is_err() {
        return 0;
    }
    coefficients[0] ^ u16::try_from(values[0] & 0xFFFF).unwrap_or(0)
}

/// Runs the LMS hashing and chain/tree batch kernels.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_lms(seed: u8) -> u8 {
    let kernel = PortableLmsKernel::new();
    let params = LmOtsParams::new(LmsHash::Sha256, 8);
    let n = params.n();
    let id = [seed; 16];
    let chains = [0_u16, 1, 2, 3];
    let starts = [0_u8; 4];
    let steps = [5_u8; 4];
    let mut values = [seed; 4 * 32];
    if kernel
        .chain_batch(params, &id, 1, &chains, &starts, &steps, &mut values[..4 * n])
        .is_err()
    {
        return 0;
    }
    let nodes = [0_u32, 1, 2, 3];
    let domains = [0_u16, 1, 2, 3];
    let children = [seed; 8 * 32];
    let mut outputs = [0_u8; 4 * 32];
    if kernel
        .tree_hash_batch(
            params,
            &id,
            &nodes,
            &domains,
            &children[..8 * n],
            &mut outputs[..4 * n],
        )
        .is_err()
    {
        return 0;
    }
    let mut digest = [0_u8; 32];
    if kernel
        .hash(params, &[&id, &values[..8]], &mut digest[..n])
        .is_err()
    {
        return 0;
    }
    digest[0] ^ outputs[0]
}

/// Runs the XMSS hashing, chain, and tree-node batch kernels.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_xmss(seed: u8) -> u8 {
    let kernel = PortableXmssKernel::new();
    let hash = XmssHash::Sha2_256;
    let n = hash.n();
    let address = XmssAddress::new();
    let key = [seed; 32];
    let mut values = [seed; 4 * 32];
    let starts = [0_u32; 4];
    let steps = [5_u32; 4];
    if kernel
        .chain_batch(hash, address, &key[..n], &starts, &steps, &mut values[..4 * n])
        .is_err()
    {
        return 0;
    }
    let left = [seed; 4 * 32];
    let right = [seed ^ 0x3C; 4 * 32];
    let mut outputs = [0_u8; 4 * 32];
    if kernel
        .tree_hash_batch(
            hash,
            address,
            &left[..4 * n],
            &right[..4 * n],
            &key[..n],
            &mut outputs[..4 * n],
        )
        .is_err()
    {
        return 0;
    }
    let mut out = [0_u8; 32];
    if kernel
        .f(hash, &key[..n], &values[..n], &mut out[..n])
        .is_err()
    {
        return 0;
    }
    out[0] ^ outputs[0]
}

/// Runs the multi-buffer Keccak lane kernel over four states.
#[unsafe(no_mangle)]
pub extern "C" fn pqcore_cross_keccak(seed: u8) -> u8 {
    let kernel = SimdKeccakKernel::new();
    let mut first: State = [0_u64; 25];
    for (index, slot) in first.iter_mut().enumerate() {
        *slot = u64::try_from(index).unwrap_or(0) ^ u64::from(seed);
    }
    let mut second: State = first.map(|lane| lane ^ 0x0101);
    let mut third: State = first.map(|lane| lane.rotate_left(1));
    let mut fourth: State = first.map(|lane| lane.wrapping_add(3));
    if kernel.permute_x2([&mut first, &mut second]).is_err() {
        return 0;
    }
    if kernel
        .permute_x4([&mut first, &mut second, &mut third, &mut fourth])
        .is_err()
    {
        return 0;
    }
    u8::try_from(first[0] & 0xFF).unwrap_or(0) ^ u8::try_from(fourth[0] & 0xFF).unwrap_or(0)
}
