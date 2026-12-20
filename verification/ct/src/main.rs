//! Valgrind-based constant-time harness.
//!
//! Each scenario marks secret inputs as undefined and runs the real library
//! code. Under `valgrind --tool=memcheck`, any conditional branch or memory
//! address that depends on those inputs is reported as an error. The C shim
//! performs the Valgrind client request; this crate is verification-only and
//! never linked into the module.

use std::process::ExitCode;

use pqcore_ct::{eq_bytes, eq_mask_u8, lt_mask_u32, select_u8, select_u32};
use pqcore_hash::{Sha3_256, Sha512, Shake256, hmac_sha256, hmac_sha512};
use pqcore_math::{MlKemKernel, PortableMlKemKernel};
use pqcore_mldsa::ntt::{Poly, inv_ntt, ntt, pointwise_mul};
use pqcore_mldsa::packing::{pack_bits, unpack_bits};
use pqcore_mldsa::rounding::{
    GAMMA2_32, GAMMA2_88, decompose, high_bits, low_bits, make_hint, power2round,
};
use pqcore_mlkem::{MlKem512, MlKem768, MlKem1024};
use pqcore_mlkem_simd::SimdMlKemKernel;
use pqcore_secret::SecretBytes;
use pqcore_types::Result;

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

/// Rounding and hint helpers on a secret coefficient.
fn run_mldsa_rounding() {
    let value = secret_i32(0x1234);
    let _ = power2round(value);
    let _ = decompose(value, GAMMA2_32);
    let _ = decompose(value, GAMMA2_88);
    let _ = high_bits(value, GAMMA2_32);
    let _ = low_bits(value, GAMMA2_88);
    // `z` and the hint are public in these helpers; only `value` is secret.
    let _ = make_hint(0x55, value, GAMMA2_32);
    let _ = make_hint(-0x55, value, GAMMA2_88);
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
    if run_all || scenario == "mldsa-rounding" {
        run_mldsa_rounding();
    }
    if run_all || scenario == "mldsa-packing" {
        run_mldsa_packing()?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
