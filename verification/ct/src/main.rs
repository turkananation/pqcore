//! Valgrind-based constant-time harness.
//!
//! Each scenario marks secret inputs as undefined and runs the real library
//! code. Under `valgrind --tool=memcheck`, any conditional branch or memory
//! address that depends on those inputs is reported as an error. The C shim
//! performs the Valgrind client request; this crate is verification-only and
//! never linked into the module.

use std::collections::BTreeMap;
use std::fs;
use std::process::ExitCode;

use pqcore_ct::{eq_bytes, eq_mask_u8, lt_mask_u32, select_u8, select_u32};
use pqcore_fndsa::codec::{
    comp_decode, comp_encode, modq_decode, modq_encode, trim_i8_decode, trim_i8_encode,
};
use pqcore_fndsa::fp::{Fp, fp_of};
use pqcore_fndsa::hash::hash_to_point_ct;
use pqcore_fndsa::kernel::{FnDsaKernel, PortableFnDsaKernel};
use pqcore_hash::{KeccakKernel, Sha3_256, Sha512, Shake256, hmac_sha256, hmac_sha512};
use pqcore_hqc::{Hqc128, HqcKernel, HqcParams, PortableHqcKernel};
use pqcore_hqc_simd::SimdHqcKernel;
use pqcore_hw_backend::mldsa::{HwMlDsaKernel, SoftwareMlDsaAccelerator};
use pqcore_hw_backend::mlkem::{HwMlKemKernel, SoftwareMlKemAccelerator};
use pqcore_keccak_simd::SimdKeccakKernel;
use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
use pqcore_lms::params::{LmOtsParams, LmsHash};
use pqcore_lms_simd::SimdLmsKernel;
use pqcore_math::mlkem::{
    POLY_BYTES as KEM_POLY_BYTES, Poly as KemPoly, base_mul_add, decode_compressed,
    decode_poly_12_lenient, encode_compressed_unchecked, encode_poly_12, field_add, field_mul,
    inv_ntt as kem_inv_ntt, ntt as kem_ntt, reduce_poly, sample_cbd,
};
use pqcore_math::{MlKemKernel, PortableMlKemKernel};
use pqcore_mldsa::MlDsaKernel;
use pqcore_mldsa::ntt::{Poly, inv_ntt, ntt, pointwise_mul};
use pqcore_mldsa::packing::{
    pack_bits, sig_encode, signature_bytes, sk_encode, unpack_bits, w1_encode,
};
use pqcore_mldsa::params::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use pqcore_mldsa::rounding::{
    GAMMA2_32, GAMMA2_88, decompose, high_bits, low_bits, make_hint, power2round,
};
use pqcore_mldsa::sampling::expand_mask;
use pqcore_mldsa::{
    MlDsa44 as Dsa44, MlDsa65 as Dsa65, MlDsa87 as Dsa87, PublicKey, SignatureBytes,
};
use pqcore_mldsa_simd::SimdMlDsaKernel;
use pqcore_mlkem::{MlKem512, MlKem768, MlKem1024};
use pqcore_mlkem_simd::SimdMlKemKernel;
use pqcore_secret::SecretBytes;
use pqcore_slhdsa::address::{Address as SlhDsaAddress, AddressType as SlhDsaAddressType};
use pqcore_slhdsa::kernel::SlhDsaKernel;
use pqcore_slhdsa::{SlhDsaSha2_128f, SlhDsaShake128f};
use pqcore_slhdsa_simd::SimdSlhDsaKernel;
use pqcore_types::Result;
use pqcore_types::error::Error;
use pqcore_xmss::address::Address as XmssAddress;
use pqcore_xmss::kernel::{PortableXmssKernel, XmssKernel};
use pqcore_xmss::params::XmssHash;
use pqcore_xmss_simd::SimdXmssKernel;

unsafe extern "C" {
    fn pqcore_ct_make_undefined(address: *mut u8, length: usize);
}

/// Marks `bytes` as undefined for Valgrind's Memcheck.
fn mark_undefined(bytes: &mut [u8]) {
    // SAFETY: `bytes` is a valid writable slice and the shim only forwards the
    // pointer and length to a Valgrind client request.
    unsafe { pqcore_ct_make_undefined(bytes.as_mut_ptr(), bytes.len()) }
}

fn secret_bytes<const N: usize>(value: u8) -> [u8; N] {
    let mut bytes = [value; N];
    mark_undefined(&mut bytes);
    bytes
}

fn run_primitives() {
    let left = secret_bytes::<32>(0x5A);
    let right = secret_bytes::<32>(0xA5);
    let equal = eq_bytes(&left, &right);
    let _ = select_u8(eq_mask_u8(left[0], right[0]), 1, 2);
    let _ = select_u32(0_u32.wrapping_sub(u32::from(equal)), 3, 4);
    let _ = lt_mask_u32(5, 9);
}

fn run_sha512() -> Result<()> {
    let message = secret_bytes::<96>(0x42);
    let mut hasher = Sha512::new();
    hasher.update(&message)?;
    let _ = hasher.digest()?;
    Ok(())
}

fn run_hmac_sha512() -> Result<()> {
    let key = secret_bytes::<64>(0x19);
    let _ = hmac_sha512(&key, b"constant-time harness")?;
    Ok(())
}

fn run_shake_incremental() -> Result<()> {
    let message = secret_bytes::<80>(0x37);
    let mut shake = Shake256::new()?;
    shake.update(&message)?;
    let mut reader = shake.finalize()?;
    let mut first = [0_u8; 40];
    let mut second = [0_u8; 40];
    reader.squeeze(&mut first)?;
    reader.squeeze(&mut second)?;
    Ok(())
}

fn run_simd() -> Result<()> {
    let simd = SimdMlKemKernel::new();
    let portable = PortableMlKemKernel::new();
    let mut seed = [0_u16; 256];
    for (index, slot) in seed.iter_mut().enumerate() {
        *slot = u16::try_from(index.wrapping_rem(3329)).unwrap_or_default();
    }
    let mut expected = seed;
    portable.ntt(&mut expected)?;
    let mut actual = seed;
    simd.ntt(&mut actual)?;
    assert_eq!(actual, expected);

    // From here on the input is undefined: only the kernel's own control flow
    // is being checked.
    mark_undefined_u16(&mut actual);
    simd.ntt(&mut actual)?;
    simd.inv_ntt(&mut actual)?;
    let mut other = seed;
    mark_undefined_u16(&mut other);
    simd.base_mul_add(&mut actual, &other, &other)?;
    Ok(())
}

fn mark_undefined_u64(words: &mut [u64]) {
    let bytes = words.as_mut_ptr().cast::<u8>();
    // SAFETY: the u64 slice is valid for `words.len() * 8` writable bytes.
    let length = words.len().wrapping_mul(8);
    unsafe { pqcore_ct_make_undefined(bytes, length) }
}

fn run_keccak_simd() -> Result<()> {
    let kernel = SimdKeccakKernel::new();
    let mut states = [[0_u64; 25]; 4];
    for (group, state) in states.iter_mut().enumerate() {
        for (lane, slot) in state.iter_mut().enumerate() {
            *slot = u64::try_from(group.wrapping_mul(25).wrapping_add(lane)).unwrap_or(0);
        }
        mark_undefined_u64(state);
    }
    let [first, second, third, fourth] = states.each_mut();
    kernel.permute_x4([first, second, third, fourth])?;
    let mut pair = [[0_u64; 25]; 2];
    for state in pair.iter_mut() {
        mark_undefined_u64(state);
    }
    let [first, second] = pair.each_mut();
    kernel.permute_x2([first, second])?;
    Ok(())
}

fn mark_undefined_u16(words: &mut [u16]) {
    let bytes = words.as_mut_ptr().cast::<u8>();
    // SAFETY: the u16 slice is valid for `words.len() * 2` writable bytes.
    let length = words.len().wrapping_mul(2);
    unsafe { pqcore_ct_make_undefined(bytes, length) }
}

fn run_mlkem_decaps_512() -> Result<()> {
    let (pk, dk) = MlKem512::keygen_derand(&[1_u8; 32], &[2_u8; 32])?;
    let (ct, _) = MlKem512::encaps_derand(&pk, &[3_u8; 32])?;
    let mut secret = [0_u8; 1632];
    secret.copy_from_slice(dk.as_secret_slice());
    mark_undefined(secret.get_mut(..768).unwrap_or_default());
    mark_undefined(secret.get_mut(1600..).unwrap_or_default());
    let decapsulation_key = SecretBytes::from_array(secret);
    let _ = MlKem512::decaps(&decapsulation_key, &ct)?;
    Ok(())
}

fn run_mlkem_decaps_768() -> Result<()> {
    let (pk, dk) = MlKem768::keygen_derand(&[4_u8; 32], &[5_u8; 32])?;
    let (ct, _) = MlKem768::encaps_derand(&pk, &[6_u8; 32])?;
    let mut secret = [0_u8; 2400];
    secret.copy_from_slice(dk.as_secret_slice());
    mark_undefined(secret.get_mut(..1152).unwrap_or_default());
    mark_undefined(secret.get_mut(2368..).unwrap_or_default());
    let decapsulation_key = SecretBytes::from_array(secret);
    let _ = MlKem768::decaps(&decapsulation_key, &ct)?;
    Ok(())
}

fn run_mlkem_decaps_1024() -> Result<()> {
    let (pk, dk) = MlKem1024::keygen_derand(&[7_u8; 32], &[8_u8; 32])?;
    let (ct, _) = MlKem1024::encaps_derand(&pk, &[9_u8; 32])?;
    let mut secret = [0_u8; 3168];
    secret.copy_from_slice(dk.as_secret_slice());
    mark_undefined(secret.get_mut(..1536).unwrap_or_default());
    mark_undefined(secret.get_mut(3136..).unwrap_or_default());
    let decapsulation_key = SecretBytes::from_array(secret);
    let _ = MlKem1024::decaps(&decapsulation_key, &ct)?;
    Ok(())
}

fn run_mlkem_decaps_invalid_512() -> Result<()> {
    let (pk, dk) = MlKem512::keygen_derand(&[1_u8; 32], &[2_u8; 32])?;
    let (ct, _) = MlKem512::encaps_derand(&pk, &[3_u8; 32])?;
    let mut corrupted = [0_u8; 768];
    corrupted.copy_from_slice(ct.as_bytes());
    if let Some(first) = corrupted.first_mut() {
        *first ^= 0x01;
    }
    let invalid = pqcore_mlkem::MlKem512Ciphertext::from_bytes(&corrupted)?;
    let mut secret = [0_u8; 1632];
    secret.copy_from_slice(dk.as_secret_slice());
    mark_undefined(secret.get_mut(..768).unwrap_or_default());
    mark_undefined(secret.get_mut(1600..).unwrap_or_default());
    let decapsulation_key = SecretBytes::from_array(secret);
    let _ = MlKem512::decaps(&decapsulation_key, &invalid)?;
    Ok(())
}

fn run_mlkem_decaps_invalid_768() -> Result<()> {
    let (pk, dk) = MlKem768::keygen_derand(&[4_u8; 32], &[5_u8; 32])?;
    let (ct, _) = MlKem768::encaps_derand(&pk, &[6_u8; 32])?;
    let mut corrupted = [0_u8; 1088];
    corrupted.copy_from_slice(ct.as_bytes());
    if let Some(first) = corrupted.first_mut() {
        *first ^= 0x01;
    }
    let invalid = pqcore_mlkem::MlKem768Ciphertext::from_bytes(&corrupted)?;
    let mut secret = [0_u8; 2400];
    secret.copy_from_slice(dk.as_secret_slice());
    mark_undefined(secret.get_mut(..1152).unwrap_or_default());
    mark_undefined(secret.get_mut(2368..).unwrap_or_default());
    let decapsulation_key = SecretBytes::from_array(secret);
    let _ = MlKem768::decaps(&decapsulation_key, &invalid)?;
    Ok(())
}

fn run_mlkem_decaps_invalid_1024() -> Result<()> {
    let (pk, dk) = MlKem1024::keygen_derand(&[7_u8; 32], &[8_u8; 32])?;
    let (ct, _) = MlKem1024::encaps_derand(&pk, &[9_u8; 32])?;
    let mut corrupted = [0_u8; 1568];
    corrupted.copy_from_slice(ct.as_bytes());
    if let Some(first) = corrupted.first_mut() {
        *first ^= 0x01;
    }
    let invalid = pqcore_mlkem::MlKem1024Ciphertext::from_bytes(&corrupted)?;
    let mut secret = [0_u8; 3168];
    secret.copy_from_slice(dk.as_secret_slice());
    mark_undefined(secret.get_mut(..1536).unwrap_or_default());
    mark_undefined(secret.get_mut(3136..).unwrap_or_default());
    let decapsulation_key = SecretBytes::from_array(secret);
    let _ = MlKem1024::decaps(&decapsulation_key, &invalid)?;
    Ok(())
}

fn run_mlkem_encaps_512() -> Result<()> {
    let (pk, _) = MlKem512::keygen_derand(&[10_u8; 32], &[11_u8; 32])?;
    let message = secret_bytes::<32>(0x33);
    let _ = MlKem512::encaps_derand(&pk, &message)?;
    Ok(())
}

fn mark_undefined_i32(words: &mut [i32]) {
    let bytes = words.as_mut_ptr().cast::<u8>();
    // SAFETY: the i32 slice is valid for `words.len() * 4` writable bytes.
    let length = words.len().wrapping_mul(4);
    unsafe { pqcore_ct_make_undefined(bytes, length) }
}

fn secret_i32(value: i32) -> i32 {
    let mut words = [value];
    mark_undefined_i32(&mut words);
    words[0]
}

/// NTT, inverse NTT, and pointwise multiplication on secret polynomials.
fn run_mldsa_ntt() {
    let mut poly: Poly = [0_i32; 256];
    mark_undefined_i32(&mut poly);
    ntt(&mut poly);
    inv_ntt(&mut poly);
    let mut other: Poly = [0_i32; 256];
    mark_undefined_i32(&mut other);
    let _ = pointwise_mul(&poly, &other);
}

/// Every ML-DSA kernel entry point on secret-marked coefficients.
fn run_mldsa_kernel_tainted(kernel: &impl MlDsaKernel) -> Result<()> {
    let mut poly: Poly = [0_i32; 256];
    mark_undefined_i32(&mut poly);
    kernel.ntt(&mut poly)?;
    kernel.inv_ntt(&mut poly)?;
    let mut other: Poly = [0_i32; 256];
    mark_undefined_i32(&mut other);
    let mut product = [0_i32; 256];
    kernel.pointwise_mul(&mut product, &poly, &other)?;
    kernel.reduce(&mut product)?;
    kernel.caddq(&mut product)?;
    kernel.csubq(&mut product)?;
    Ok(())
}

/// The lane-structured ML-DSA kernel on secret coefficients.
fn run_mldsa_simd() -> Result<()> {
    run_mldsa_kernel_tainted(&SimdMlDsaKernel::new())
}

/// The ML-DSA hardware adapter backed by the software reference accelerator.
fn run_mldsa_hw_software() -> Result<()> {
    run_mldsa_kernel_tainted(&HwMlDsaKernel::new(SoftwareMlDsaAccelerator::new()))
}

/// The lane-structured SLH-DSA kernel on secret WOTS+ and tree inputs.
fn run_slhdsa_kernel() -> Result<()> {
    let kernel = SimdSlhDsaKernel::new();
    let n = 16_usize;
    let count = 4_usize;
    let mut inputs = vec![0_u8; count.wrapping_mul(n)];
    mark_undefined(&mut inputs);
    let chains = [0_u32, 1, 2, 3];
    let starts = [0_u32; 4];
    let steps = [5_u32; 4];
    let pk_seed = secret_bytes::<16>(0x42);
    let mut wots_address = SlhDsaAddress::new();
    wots_address.set_type_and_clear(SlhDsaAddressType::WotsHash);
    wots_address.set_key_pair(1);
    let mut outputs = vec![0_u8; count.wrapping_mul(n)];
    let mut batch = pqcore_slhdsa::kernel::WotsChainBatch {
        inputs: &inputs,
        chains: &chains,
        starts: &starts,
        steps: &steps,
        outputs: &mut outputs,
    };
    kernel.wots_chain_batch::<SlhDsaSha2_128f>(&pk_seed, &wots_address, &mut batch)?;

    // Same batch through the SHAKE family, which uses the four-way SHAKE sponge.
    let mut shake_outputs = vec![0_u8; count.wrapping_mul(n)];
    let mut shake_batch = pqcore_slhdsa::kernel::WotsChainBatch {
        inputs: &inputs,
        chains: &chains,
        starts: &starts,
        steps: &steps,
        outputs: &mut shake_outputs,
    };
    kernel.wots_chain_batch::<SlhDsaShake128f>(&pk_seed, &wots_address, &mut shake_batch)?;

    let mut left = vec![0_u8; count.wrapping_mul(n)];
    let mut right = vec![0_u8; count.wrapping_mul(n)];
    mark_undefined(&mut left);
    mark_undefined(&mut right);
    let mut tree_address = SlhDsaAddress::new();
    tree_address.set_type_and_clear(SlhDsaAddressType::Tree);
    tree_address.set_tree_height(1);
    let addresses = [tree_address; 4];
    kernel.tree_hash_batch::<SlhDsaSha2_128f>(&left, &right, &pk_seed, &addresses, &mut outputs)?;
    Ok(())
}

/// The ML-KEM hardware adapter backed by the software reference accelerator.
fn run_mlkem_hw_kernel_tainted(kernel: &impl MlKemKernel) -> Result<()> {
    let mut poly = [0_u16; 256];
    mark_undefined_u16(&mut poly);
    kernel.ntt(&mut poly)?;
    kernel.inv_ntt(&mut poly)?;
    let mut other = [0_u16; 256];
    mark_undefined_u16(&mut other);
    let mut accumulator = [0_u16; 256];
    kernel.base_mul_add(&mut accumulator, &poly, &other)?;
    kernel.reduce(&mut accumulator)?;
    kernel.add_assign(&mut accumulator, &other)?;
    kernel.sub_assign(&mut accumulator, &other)?;
    let mut cbd_bytes = [0x5A_u8; 128];
    mark_undefined(&mut cbd_bytes);
    let mut sampled = [0_u16; 256];
    kernel.sample_cbd(&cbd_bytes, 2, &mut sampled)?;
    Ok(())
}

/// The ML-KEM hardware adapter backed by the software reference accelerator.
fn run_mlkem_hw_software() -> Result<()> {
    run_mlkem_hw_kernel_tainted(&HwMlKemKernel::new(SoftwareMlKemAccelerator::new()))
}

/// HQC arithmetic entry points on secret-marked vectors.
///
/// `rotate` is omitted: it is bit-by-bit in the lane backend and would take
/// hours under Memcheck, and its control flow is a fixed `n`-iteration loop.
fn run_hqc_kernel_tainted(kernel: &impl HqcKernel) -> Result<()> {
    let n = Hqc128::N;
    let vector_bytes = n.div_ceil(8);
    let mut left = vec![0_u8; vector_bytes];
    let mut right = vec![0_u8; vector_bytes];
    mark_undefined(&mut left);
    mark_undefined(&mut right);
    let mut product = vec![0_u8; vector_bytes];
    kernel.mul(n, &mut product, &left, &right)?;
    kernel.mul_truncate(
        n,
        &mut product,
        &left,
        &right,
        Hqc128::N1.wrapping_mul(Hqc128::N2_BITS),
    )?;
    kernel.xor_assign(&mut product, &right)?;
    kernel.rotate(n, &mut product, &left, 1234)?;

    let mut field = [0_i32; 128];
    mark_undefined_i32(&mut field);
    kernel.hadamard(&mut field)?;
    let mut word = vec![0_u8; Hqc128::N2_BYTES];
    mark_undefined(&mut word);
    let mut sums = [0_i32; 128];
    kernel.rm_expand_sum(&word, &mut sums)?;

    let mut received = vec![0_u8; Hqc128::N1];
    mark_undefined(&mut received);
    let mut syndromes = [0_u8; 58];
    let syndrome_length = Hqc128::T1.wrapping_mul(2);
    kernel.rs_syndromes(
        &received,
        syndromes.get_mut(..syndrome_length).unwrap_or_default(),
        Hqc128::T1,
    )?;
    Ok(())
}

/// The lane-structured HQC kernel on secret vectors.
fn run_hqc_simd() -> Result<()> {
    run_hqc_kernel_tainted(&SimdHqcKernel::new())
}

/// The HQC hardware adapter backed by the software reference accelerator.
fn run_hqc_hw_software() -> Result<()> {
    run_hqc_kernel_tainted(&pqcore_hw_backend::hqc::HwHqcKernel::new(
        pqcore_hw_backend::hqc::SoftwareHqcAccelerator::new(),
    ))
}

/// Rounding and hint helpers on a secret coefficient.
fn run_mldsa_rounding() {
    let value = secret_i32(0x1234);
    let _ = power2round(value);
    let _ = decompose(value, GAMMA2_32);
    let _ = decompose(value, GAMMA2_88);
    let _ = high_bits(value, GAMMA2_32);
    let _ = low_bits(value, GAMMA2_88);
    // `make_hint` is branchless in both the coefficient and the challenge
    // multiplication result; taint both operands.
    let _ = make_hint(secret_i32(0x55), value, GAMMA2_32);
    let _ = make_hint(secret_i32(-0x55), value, GAMMA2_88);
}

/// Bit packing and unpacking of secret coefficients.
fn run_mldsa_packing() -> Result<()> {
    let mut values = [0_i32; 8];
    for (index, slot) in values.iter_mut().enumerate() {
        *slot = i32::try_from(index.wrapping_mul(37)).unwrap_or_default();
    }
    mark_undefined_i32(&mut values);
    let mut packed = [0_u8; 10];
    pack_bits(&values, 10, &mut packed)?;
    let mut decoded = [0_i32; 8];
    unpack_bits(&packed, 10, &mut decoded)?;
    Ok(())
}

fn mark_undefined_polys(polys: &mut [Poly]) {
    for poly in polys.iter_mut() {
        mark_undefined_i32(poly);
    }
}

/// ML-KEM key generation with `z` secret-marked.
///
/// `d` stays defined: its SHAKE-derived `rho` is published in the
/// encapsulation key, and `sample_ntt` intentionally branches on rejection
/// counts in `rho`. Tainting `d` would flag that public-output-dependent
/// sampler; secret-noise sampling is covered by `mlkem-encaps-*` instead.
fn run_mlkem_keygen_512() -> Result<()> {
    let d = [0x11_u8; 32];
    let mut z = [0x5A_u8; 32];
    mark_undefined(&mut z);
    let _ = MlKem512::keygen_derand(&d, &z)?;
    Ok(())
}

fn run_mlkem_keygen_768() -> Result<()> {
    let d = [0x22_u8; 32];
    let mut z = [0xA5_u8; 32];
    mark_undefined(&mut z);
    let _ = MlKem768::keygen_derand(&d, &z)?;
    Ok(())
}

fn run_mlkem_keygen_1024() -> Result<()> {
    let d = [0x33_u8; 32];
    let mut z = [0xC3_u8; 32];
    mark_undefined(&mut z);
    let _ = MlKem1024::keygen_derand(&d, &z)?;
    Ok(())
}

/// Every scalar ML-KEM kernel entry point on secret-marked coefficients.
fn run_mlkem_kernel_tainted() -> Result<()> {
    let mut poly: KemPoly = [0_u16; 256];
    for (index, slot) in poly.iter_mut().enumerate() {
        *slot = u16::try_from(index % 3329).unwrap_or(0);
    }
    mark_undefined_u16(&mut poly);
    reduce_poly(&mut poly);
    kem_ntt(&mut poly);
    kem_inv_ntt(&mut poly);

    let mut other: KemPoly = [0_u16; 256];
    for (index, slot) in other.iter_mut().enumerate() {
        *slot = u16::try_from((index * 7) % 3329).unwrap_or(0);
    }
    mark_undefined_u16(&mut other);
    let mut accumulator = [0_u16; 256];
    base_mul_add(&mut accumulator, &poly, &other);
    base_mul_add(&mut accumulator, &poly, &other);
    reduce_poly(&mut accumulator);

    let combined = field_add(field_mul(poly[0], other[0]), field_mul(poly[1], other[1]));

    let mut encoded = [0_u8; KEM_POLY_BYTES];
    encode_poly_12(&poly, &mut encoded)?;
    let mut decoded = [0_u16; 256];
    decode_poly_12_lenient(&encoded, &mut decoded)?;

    let mut compressed = [0_u8; 128];
    encode_compressed_unchecked(&poly, 4, &mut compressed)?;
    decode_compressed(&compressed, 4, &mut decoded)?;

    let mut ternary = [0_u8; 192];
    for (index, slot) in ternary.iter_mut().enumerate() {
        *slot = u8::try_from(index & 0xFF).unwrap_or(0);
    }
    mark_undefined(&mut ternary);
    let mut cbd = [0_u16; 256];
    sample_cbd(&ternary, 3, &mut cbd)?;
    let mut binary = [0_u8; 128];
    binary.copy_from_slice(ternary.get(..128).unwrap_or_default());
    sample_cbd(&binary, 2, &mut cbd)?;
    std::hint::black_box((combined, decoded[0], cbd[0], accumulator[0]));
    Ok(())
}

fn run_mldsa_keygen_pack() -> Result<()> {
    fn check<P: MlDsaParams>() -> Result<()> {
        let rho = [0x12_u8; 32];
        let mut key = [0x34_u8; 32];
        let mut tr = [0x56_u8; 64];
        mark_undefined(&mut key);
        mark_undefined(&mut tr);
        let mut s1 = [[0_i32; 256]; 7];
        let mut s2 = [[0_i32; 256]; 8];
        let mut t0 = [[0_i32; 256]; 8];
        for poly in s1.iter_mut().take(P::L) {
            for (index, slot) in poly.iter_mut().enumerate() {
                *slot = i32::try_from(index % 5).unwrap_or(0).wrapping_sub(2);
            }
        }
        for poly in s2.iter_mut().take(P::K) {
            for (index, slot) in poly.iter_mut().enumerate() {
                *slot = i32::try_from(index % 9).unwrap_or(0).wrapping_sub(4);
            }
        }
        for poly in t0.iter_mut().take(P::K) {
            for (index, slot) in poly.iter_mut().enumerate() {
                *slot = i32::try_from(index % 8191).unwrap_or(0).wrapping_sub(4095);
            }
        }
        mark_undefined_polys(&mut s1[..P::L]);
        mark_undefined_polys(&mut s2[..P::K]);
        mark_undefined_polys(&mut t0[..P::K]);
        let mut out = vec![0_u8; P::SECRET_KEY_BYTES];
        sk_encode::<P>(
            &rho,
            &key,
            &tr,
            &s1[..P::L],
            &s2[..P::K],
            &t0[..P::K],
            &mut out,
        )?;
        out.fill(0);
        Ok(())
    }
    check::<Dsa44>()?;
    check::<Dsa65>()?;
    check::<Dsa87>()
}

fn run_mldsa_sign_pack() -> Result<()> {
    fn check<P: MlDsaParams>() -> Result<()> {
        let mut c_tilde = [0_u8; 64];
        for (index, slot) in c_tilde.iter_mut().enumerate() {
            *slot = u8::try_from(index & 0xFF).unwrap_or(0);
        }
        mark_undefined(&mut c_tilde[..P::C_TILDE_BYTES]);
        let mut z = [[0_i32; 256]; 7];
        for poly in z.iter_mut().take(P::L) {
            for (index, slot) in poly.iter_mut().enumerate() {
                *slot = i32::try_from(index % 17).unwrap_or(0).wrapping_sub(8);
            }
        }
        mark_undefined_polys(&mut z[..P::L]);
        // The hint is a public signature component; its encoding legitimately
        // branches on its sparse public values.
        let hint = [[0_i32; 256]; 8];
        let mut signature = vec![0_u8; signature_bytes::<P>()?];
        sig_encode::<P>(
            &c_tilde[..P::C_TILDE_BYTES],
            &z[..P::L],
            &hint[..P::K],
            &mut signature,
        )?;
        signature.fill(0);
        Ok(())
    }
    check::<Dsa44>()?;
    check::<Dsa65>()?;
    check::<Dsa87>()
}

fn run_mldsa_w1_encode() -> Result<()> {
    fn check<P: MlDsaParams>() -> Result<()> {
        let mut w1 = [[0_i32; 256]; 8];
        let mask = 1_i32
            .wrapping_shl(u32::try_from(P::W1_BITS).unwrap_or(0))
            .wrapping_sub(1);
        for poly in w1.iter_mut().take(P::K) {
            for (index, slot) in poly.iter_mut().enumerate() {
                *slot = i32::try_from(index).unwrap_or(0) & mask;
            }
        }
        mark_undefined_polys(&mut w1[..P::K]);
        let length = 32_usize.wrapping_mul(P::W1_BITS).wrapping_mul(P::K);
        let mut out = vec![0_u8; length];
        w1_encode::<P>(&w1[..P::K], &mut out)?;
        out.fill(0);
        Ok(())
    }
    check::<Dsa44>()?;
    check::<Dsa65>()?;
    check::<Dsa87>()
}

fn run_mldsa_expand_mask() -> Result<()> {
    let mut rho = [0x7B_u8; 64];
    mark_undefined(&mut rho);
    let mut masks = [[0_i32; 256]; 7];
    expand_mask(&rho, 0, 1_i32.wrapping_shl(17), &mut masks[..4])?;
    expand_mask(&rho, 16, 1_i32.wrapping_shl(19), &mut masks[..7])?;
    std::hint::black_box(masks[0][0]);
    Ok(())
}

const KAT_DETAIL_MISSING: u32 = 0x0C01;
const KAT_DETAIL_HEX: u32 = 0x0C02;
const KAT_DETAIL_VERIFY: u32 = 0x0C03;
const KAT_DETAIL_RANGE: u32 = 0x0C04;

fn kat_record(file: &str) -> Result<BTreeMap<String, String>> {
    let path = format!("{}/../../testdata/mldsa/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = fs::read_to_string(path).map_err(|_| Error::internal(KAT_DETAIL_MISSING))?;
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if line.starts_with("count = 1") {
            break;
        }
        if let Some((key, value)) = line.split_once(" = ") {
            fields.insert(key.to_owned(), value.to_owned());
        }
    }
    Ok(fields)
}

fn kat_field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| Error::invalid_argument(KAT_DETAIL_MISSING))
}

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(Error::invalid_argument(KAT_DETAIL_HEX));
    }
    let mut out = Vec::new();
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let pair =
            core::str::from_utf8(pair).map_err(|_| Error::invalid_argument(KAT_DETAIL_HEX))?;
        out.push(
            u8::from_str_radix(pair, 16).map_err(|_| Error::invalid_argument(KAT_DETAIL_HEX))?,
        );
    }
    Ok(out)
}

fn kat_hex(fields: &BTreeMap<String, String>, key: &str) -> Result<Vec<u8>> {
    hex_bytes(kat_field(fields, key)?)
}

fn kat_usize(fields: &BTreeMap<String, String>, key: &str) -> Result<usize> {
    kat_field(fields, key)?
        .parse::<usize>()
        .map_err(|_| Error::invalid_argument(KAT_DETAIL_MISSING))
}

macro_rules! verify_kat_scenario {
    ($name:ident, $alg:ty, $pk_len:expr, $sig_len:expr, $ct_len:expr, $z_bits:expr, $z_chunk:expr, $file:expr) => {
        fn $name() -> Result<()> {
            let pk_len: usize = $pk_len;
            let sig_len: usize = $sig_len;
            let ct_len: usize = $ct_len;
            let z_bits: usize = $z_bits;
            let z_chunk: usize = $z_chunk;
            let fields = kat_record($file)?;
            let pk_bytes = kat_hex(&fields, "pk")?;
            if pk_bytes.len() != pk_len {
                return Err(Error::invalid_length(KAT_DETAIL_RANGE));
            }
            let public_key = PublicKey::<$pk_len>::from_bytes(&pk_bytes)?;
            let signed_message = kat_hex(&fields, "sm")?;
            let mlen = kat_usize(&fields, "mlen")?;
            if signed_message.len() != sig_len.wrapping_add(mlen) {
                return Err(Error::invalid_length(KAT_DETAIL_RANGE));
            }
            let signature_bytes = signed_message
                .get(..sig_len)
                .ok_or_else(|| Error::invalid_length(KAT_DETAIL_RANGE))?;
            let message = kat_hex(&fields, "msg")?;
            let context = match fields.get("ctx") {
                Some(value) => hex_bytes(value)?,
                None => Vec::new(),
            };
            let signature = SignatureBytes::<$sig_len>::from_bytes(signature_bytes)?;
            <$alg>::verify(&public_key, &message, &context, &signature)?;

            let mut tampered = signature_bytes.to_vec();
            if let Some(first) = tampered.first_mut() {
                *first ^= 0x01;
            }
            let tampered = SignatureBytes::<$sig_len>::from_bytes(&tampered)?;
            if <$alg>::verify(&public_key, &message, &context, &tampered).is_ok() {
                return Err(Error::internal(KAT_DETAIL_VERIFY));
            }

            // Each 18/20-bit z coefficient = 1 decodes to gamma1 - 1, which
            // passes sigDecode but exceeds the FIPS 204 norm bound.
            let mut rejected = signature_bytes.to_vec();
            let z_end = ct_len
                .checked_add(z_chunk.wrapping_mul(7))
                .ok_or_else(|| Error::overflow(KAT_DETAIL_RANGE))?;
            let z_region = rejected
                .get_mut(ct_len..z_end.min(sig_len))
                .ok_or_else(|| Error::invalid_length(KAT_DETAIL_RANGE))?;
            let ones = [1_i32; 256];
            let mut packed_chunk = vec![0_u8; z_chunk];
            pack_bits(&ones, z_bits, &mut packed_chunk)?;
            for chunk in z_region.chunks_exact_mut(z_chunk) {
                chunk.copy_from_slice(&packed_chunk);
            }
            let rejected = SignatureBytes::<$sig_len>::from_bytes(&rejected)?;
            if <$alg>::verify(&public_key, &message, &context, &rejected).is_ok() {
                return Err(Error::internal(KAT_DETAIL_VERIFY));
            }
            Ok(())
        }
    };
}

// z_region for 44 is 4*576=2304 (ct 32), 65 is 5*640=3200 (ct 48),
// 87 is 7*640=4480 (ct 64). The upper bound covers the exact region for each.
verify_kat_scenario!(
    run_mldsa_verify_44,
    Dsa44,
    1312,
    2420,
    32,
    18,
    576,
    "kat_MLDSA_44_det_pure.rsp"
);
verify_kat_scenario!(
    run_mldsa_verify_65,
    Dsa65,
    1952,
    3309,
    48,
    20,
    640,
    "kat_MLDSA_65_det_pure.rsp"
);
verify_kat_scenario!(
    run_mldsa_verify_87,
    Dsa87,
    2592,
    4627,
    64,
    20,
    640,
    "kat_MLDSA_87_det_pure.rsp"
);

/// Public-defined full keygen memory/edge run (samplers branch on defined
/// values; this checks memcheck/UB, not secret-taint flow).
fn run_mldsa_keygen_public() -> Result<()> {
    let _ = MlDsa44::keygen_derand(&[0x11_u8; 32])?;
    let _ = MlDsa65::keygen_derand(&[0x22_u8; 32])?;
    let _ = MlDsa87::keygen_derand(&[0x33_u8; 32])?;
    Ok(())
}

/// Public-defined ML-KEM validation error paths.
fn run_mlkem_public_validation() -> Result<()> {
    let (ek, dk) = MlKem512::keygen_derand(&[1_u8; 32], &[2_u8; 32])?;
    MlKem512::validate_encapsulation_key(ek.as_bytes())?;
    MlKem512::validate_decapsulation_key(dk.as_secret_slice())?;
    let bad_ek = [0xFF_u8; 800];
    if MlKem512::validate_encapsulation_key(&bad_ek).is_ok() {
        return Err(Error::internal(KAT_DETAIL_VERIFY));
    }
    let mut bad_dk = SecretBytes::<1632>::zeroed();
    bad_dk
        .as_mut_secret_slice()
        .copy_from_slice(dk.as_secret_slice());
    if let Some(slot) = bad_dk.as_mut_secret_slice().get_mut(1568) {
        *slot ^= 0x01;
    }
    if MlKem512::validate_decapsulation_key(bad_dk.as_secret_slice()).is_ok() {
        return Err(Error::internal(KAT_DETAIL_VERIFY));
    }
    Ok(())
}

fn run_hmac() -> Result<()> {
    let key = secret_bytes::<32>(0x77);
    let _ = hmac_sha256(&key, b"constant-time harness")?;
    Ok(())
}

fn run_sha3() -> Result<()> {
    let message = secret_bytes::<64>(0x21);
    let mut hasher = Sha3_256::new()?;
    hasher.update(&message)?;
    let _ = hasher.digest()?;
    Ok(())
}

fn run_shake() -> Result<()> {
    let message = secret_bytes::<64>(0x21);
    let mut shake = Shake256::new()?;
    shake.update(&message)?;
    let mut output = [0_u8; 32];
    shake.squeeze(&mut output)?;
    Ok(())
}

/// Marks every byte of a word array as undefined while preserving its value.
fn taint_words<T: Copy>(values: &mut [T]) {
    let width = core::mem::size_of::<T>();
    for value in values.iter_mut() {
        let pointer = value as *mut T;
        // SAFETY: `pointer` points to `width` writable bytes of the live
        // element; the shim only issues a Valgrind client request.
        unsafe { pqcore_ct_make_undefined(pointer.cast::<u8>(), width) };
    }
}

/// Runs the FN-DSA kernel scenarios on secret-marked coefficients.
fn run_fndsa_kernel() -> Result<()> {
    let kernel = PortableFnDsaKernel;
    let logn = 5_u32;
    let n = 1_usize << logn;
    let mut coefficients = [0_u16; 32];
    let mut other_coefficients = [0_u16; 32];
    for index in 0..n {
        coefficients[index] =
            u16::try_from(index.wrapping_mul(7).wrapping_add(3) % 12_289).unwrap_or(0);
        other_coefficients[index] =
            u16::try_from(index.wrapping_mul(11).wrapping_add(5) % 12_289).unwrap_or(0);
    }
    taint_words(coefficients.get_mut(..n).unwrap_or(&mut []));
    taint_words(other_coefficients.get_mut(..n).unwrap_or(&mut []));
    kernel.ntt(coefficients.get_mut(..n).unwrap_or(&mut []), logn)?;
    kernel.inv_ntt(coefficients.get_mut(..n).unwrap_or(&mut []), logn)?;
    kernel.poly_mul_ntt(
        coefficients.get_mut(..n).unwrap_or(&mut []),
        other_coefficients.get(..n).unwrap_or(&[]),
        logn,
    )?;

    let mut values = [0 as Fp; 32];
    let mut other_values = [0 as Fp; 32];
    for index in 0..n {
        values[index] = fp_of(
            i64::try_from(index)
                .unwrap_or(0)
                .wrapping_mul(11)
                .wrapping_sub(5),
        );
        other_values[index] = fp_of(
            i64::try_from(index)
                .unwrap_or(0)
                .wrapping_mul(3)
                .wrapping_add(1),
        );
    }
    taint_words(values.get_mut(..n).unwrap_or(&mut []));
    taint_words(other_values.get_mut(..n).unwrap_or(&mut []));
    kernel.fft(values.get_mut(..n).unwrap_or(&mut []), logn)?;
    kernel.ifft(values.get_mut(..n).unwrap_or(&mut []), logn)?;
    kernel.poly_mul_fft(
        values.get_mut(..n).unwrap_or(&mut []),
        other_values.get(..n).unwrap_or(&[]),
        logn,
    )?;
    kernel.add_assign(
        values.get_mut(..n).unwrap_or(&mut []),
        other_values.get(..n).unwrap_or(&[]),
    )?;
    kernel.sub_assign(
        values.get_mut(..n).unwrap_or(&mut []),
        other_values.get(..n).unwrap_or(&[]),
    )?;

    Ok(())
}

/// Runs the FN-DSA codec scenarios on secret-marked key material.
fn run_fndsa_codec() -> Result<()> {
    let mut f = [0_i8; 512];
    for (index, slot) in f.iter_mut().enumerate() {
        *slot = i8::try_from(i64::try_from(index).unwrap_or(0) % 40 - 20).unwrap_or(0);
    }
    taint_words(&mut f);
    let mut f_encoded = [0_u8; 384];
    let mut f_decoded = [0_i8; 512];
    let encoded = trim_i8_encode(&mut f_encoded, &f, 6)?;
    let _ = trim_i8_decode(&mut f_decoded, 6, f_encoded.get(..encoded).unwrap_or(&[]))?;

    let mut h = [0_u16; 512];
    for (index, slot) in h.iter_mut().enumerate() {
        *slot = u16::try_from(index.wrapping_mul(17).wrapping_add(1) % 12_289).unwrap_or(0);
    }
    taint_words(&mut h);
    let mut h_encoded = [0_u8; 896];
    let mut h_decoded = [0_u16; 512];
    let encoded = modq_encode(&mut h_encoded, &h)?;
    let _ = modq_decode(&mut h_decoded, h_encoded.get(..encoded).unwrap_or(&[]))?;

    // `comp` encoding is variable-length by construction (the byte count
    // depends on coefficient magnitudes), so it is not claimed constant time
    // on secret material. Public signature decoding stays untainted.
    let mut signature = [0_i16; 64];
    for (index, slot) in signature.iter_mut().enumerate() {
        *slot = i16::try_from(i64::try_from(index).unwrap_or(0) * 13 - 400).unwrap_or(0);
    }
    let mut signature_encoded = [0_u8; 128];
    let encoded = comp_encode(&mut signature_encoded, &signature)?;
    let mut signature_decoded = [0_i16; 64];
    let _ = comp_decode(
        &mut signature_decoded,
        signature_encoded.get(..encoded).unwrap_or(&[]),
    )?;
    Ok(())
}

/// Runs the constant-time SHAKE256 hash-to-point scenario.
fn run_fndsa_hash() -> Result<()> {
    let message = secret_bytes::<64>(0x42);
    let mut hasher = Shake256::new()?;
    hasher.update(&message)?;
    let mut reader = hasher.finalize()?;
    let mut point = [0_u16; 64];
    let mut tmp = [0_u16; 128];
    hash_to_point_ct(&mut reader, &mut point, &mut tmp)?;
    Ok(())
}

/// Runs the LMS hash and chain/tree batch kernels on secret-marked inputs.
///
/// Only the constant-time kernel operations are tainted; the stateful
/// index/traversal paths are not exercised here.
fn run_lms_kernel_with(kernel: &impl LmsKernel) -> Result<()> {
    let params = LmOtsParams::new(LmsHash::Sha256, 8);
    let n = params.n();
    let id = [0x5A_u8; 16];
    let chains = [0_u16, 1, 2, 3];
    let starts = [0_u8; 4];
    let steps = [5_u8; 4];
    let mut values = [0_u8; 4 * 32];
    mark_undefined(&mut values[..4 * n]);
    kernel.chain_batch(
        params,
        &id,
        1,
        &chains,
        &starts,
        &steps,
        &mut values[..4 * n],
    )?;
    let nodes = [0_u32, 1, 2, 3];
    let domains = [0_u16, 1, 2, 3];
    let mut children = [0_u8; 8 * 32];
    mark_undefined(&mut children[..8 * n]);
    let mut outputs = [0_u8; 4 * 32];
    kernel.tree_hash_batch(
        params,
        &id,
        &nodes,
        &domains,
        &children[..8 * n],
        &mut outputs[..4 * n],
    )?;
    let mut digest = [0_u8; 32];
    kernel.hash(params, &[&id, &values[..8]], &mut digest[..n])?;
    Ok(())
}

fn run_lms_kernel() -> Result<()> {
    run_lms_kernel_with(&PortableLmsKernel::new())
}

fn run_lms_simd_kernel() -> Result<()> {
    run_lms_kernel_with(&SimdLmsKernel::new())
}

/// Runs the XMSS hashing, chain, and tree-node batch kernels on secret input.
///
/// Only the constant-time kernel operations are tainted; the stateful
/// index/traversal paths are not exercised here.
fn run_xmss_kernel_with(kernel: &impl XmssKernel) -> Result<()> {
    let hash = XmssHash::Sha2_256;
    let n = hash.n();
    let address = XmssAddress::new();
    let seed = secret_bytes::<32>(0x42);
    let mut values = [0_u8; 4 * 32];
    mark_undefined(&mut values[..4 * n]);
    let starts = [0_u32; 4];
    let steps = [5_u32; 4];
    kernel.chain_batch(
        hash,
        address,
        &seed[..n],
        &starts,
        &steps,
        &mut values[..4 * n],
    )?;
    let mut left = [0_u8; 4 * 32];
    let mut right = [0_u8; 4 * 32];
    mark_undefined(&mut left[..4 * n]);
    mark_undefined(&mut right[..4 * n]);
    let mut outputs = [0_u8; 4 * 32];
    kernel.tree_hash_batch(
        hash,
        address,
        &left[..4 * n],
        &right[..4 * n],
        &seed[..n],
        &mut outputs[..4 * n],
    )?;
    let mut out = [0_u8; 32];
    kernel.f(hash, &seed[..n], &values[..n], &mut out[..n])?;
    Ok(())
}

fn run_xmss_kernel() -> Result<()> {
    run_xmss_kernel_with(&PortableXmssKernel::new())
}

fn run_xmss_simd_kernel() -> Result<()> {
    run_xmss_kernel_with(&SimdXmssKernel::new())
}

fn run() -> Result<()> {
    let scenario = std::env::args().nth(1).unwrap_or_else(|| "all".to_owned());
    let run_all = scenario == "all";
    if run_all || scenario == "primitives" {
        run_primitives();
    }
    if run_all || scenario == "hmac" {
        run_hmac()?;
    }
    if run_all || scenario == "sha3" {
        run_sha3()?;
    }
    if run_all || scenario == "shake" {
        run_shake()?;
    }
    if run_all || scenario == "shake-incremental" {
        run_shake_incremental()?;
    }
    if run_all || scenario == "sha512" {
        run_sha512()?;
    }
    if run_all || scenario == "hmac-sha512" {
        run_hmac_sha512()?;
    }
    if run_all || scenario == "simd" {
        run_simd()?;
    }
    if run_all || scenario == "keccak-simd" {
        run_keccak_simd()?;
    }
    if run_all || scenario == "mlkem-encaps-512" {
        run_mlkem_encaps_512()?;
    }
    if run_all || scenario == "mlkem-decaps-512" {
        run_mlkem_decaps_512()?;
    }
    if run_all || scenario == "mlkem-decaps-invalid-512" {
        run_mlkem_decaps_invalid_512()?;
    }
    if run_all || scenario == "mlkem-decaps-invalid-768" {
        run_mlkem_decaps_invalid_768()?;
    }
    if run_all || scenario == "mlkem-decaps-invalid-1024" {
        run_mlkem_decaps_invalid_1024()?;
    }
    if run_all || scenario == "mlkem-decaps-768" {
        run_mlkem_decaps_768()?;
    }
    if run_all || scenario == "mlkem-decaps-1024" {
        run_mlkem_decaps_1024()?;
    }
    if run_all || scenario == "mldsa-ntt" {
        run_mldsa_ntt();
    }
    if run_all || scenario == "mldsa-simd" {
        run_mldsa_simd()?;
    }
    if run_all || scenario == "mldsa-hw-software" {
        run_mldsa_hw_software()?;
    }
    if run_all || scenario == "mldsa-rounding" {
        run_mldsa_rounding();
    }
    if run_all || scenario == "mldsa-packing" {
        run_mldsa_packing()?;
    }
    if run_all || scenario == "mlkem-keygen-512" {
        run_mlkem_keygen_512()?;
    }
    if run_all || scenario == "mlkem-keygen-768" {
        run_mlkem_keygen_768()?;
    }
    if run_all || scenario == "mlkem-keygen-1024" {
        run_mlkem_keygen_1024()?;
    }
    if run_all || scenario == "mlkem-kernel" {
        run_mlkem_kernel_tainted()?;
    }
    if run_all || scenario == "mlkem-public-validation" {
        run_mlkem_public_validation()?;
    }
    if run_all || scenario == "mldsa-keygen-pack" {
        run_mldsa_keygen_pack()?;
    }
    if run_all || scenario == "mldsa-sign-pack" {
        run_mldsa_sign_pack()?;
    }
    if run_all || scenario == "mldsa-expand-mask" {
        run_mldsa_expand_mask()?;
    }
    if run_all || scenario == "mldsa-w1-encode" {
        run_mldsa_w1_encode()?;
    }
    if run_all || scenario == "mldsa-keygen-public" {
        run_mldsa_keygen_public()?;
    }
    if run_all || scenario == "mldsa-verify-44" {
        run_mldsa_verify_44()?;
    }
    if run_all || scenario == "mldsa-verify-65" {
        run_mldsa_verify_65()?;
    }
    if run_all || scenario == "mldsa-verify-87" {
        run_mldsa_verify_87()?;
    }
    if run_all || scenario == "slhdsa-kernel" {
        run_slhdsa_kernel()?;
    }
    if run_all || scenario == "mlkem-hw-software" {
        run_mlkem_hw_software()?;
    }
    if run_all || scenario == "hqc-kernel" {
        run_hqc_kernel_tainted(&PortableHqcKernel::new())?;
    }
    if run_all || scenario == "hqc-simd" {
        run_hqc_simd()?;
    }
    if run_all || scenario == "hqc-hw-software" {
        run_hqc_hw_software()?;
    }
    if run_all || scenario == "fndsa-kernel" {
        run_fndsa_kernel()?;
    }
    if run_all || scenario == "fndsa-codec" {
        run_fndsa_codec()?;
    }
    if run_all || scenario == "fndsa-hash" {
        run_fndsa_hash()?;
    }
    if run_all || scenario == "lms-kernel" {
        run_lms_kernel()?;
    }
    if run_all || scenario == "lms-simd-kernel" {
        run_lms_simd_kernel()?;
    }
    if run_all || scenario == "xmss-kernel" {
        run_xmss_kernel()?;
    }
    if run_all || scenario == "xmss-simd-kernel" {
        run_xmss_simd_kernel()?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
