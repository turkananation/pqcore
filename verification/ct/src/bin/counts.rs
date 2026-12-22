//! Deterministic instruction and branch-count harness.
//!
//! Each scenario runs the same operation on several secret classes. The
//! companion `scripts/check-ct-counts.sh` runs every `(scenario, variant)`
//! pair under Valgrind Callgrind with branch simulation enabled and requires
//! identical `Ir`, `Bc`, and `Bi` counts for the scenarios marked
//! constant-time. Scenarios whose variability is intentional (rejection
//! sampling, signing) or whose inputs are public are recorded but not gated.
//!
//! Counts are dynamic evidence for the exercised inputs only. Equal counts do
//! not prove constant time: a branch can be data-dependent while always taking
//! the same path for the sampled values, and microarchitectural effects are
//! invisible to Callgrind.

use std::hint::black_box;
use std::process::ExitCode;

use pqcore_fndsa::fp::{Fp, fp_of};
use pqcore_fndsa::kernel::FnDsaKernel;
use pqcore_fndsa_simd::SimdFnDsaKernel;
use pqcore_hash::{Sha3_256, Shake256, hmac_sha256};
use pqcore_hqc::{Hqc128, HqcKernel, HqcParams, PortableHqcKernel};
use pqcore_hqc_simd::SimdHqcKernel;
use pqcore_hw_backend::mlkem::{HwMlKemKernel, SoftwareMlKemAccelerator};
use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
use pqcore_lms::params::{LmOtsParams, LmsHash};
use pqcore_lms_simd::SimdLmsKernel;
use pqcore_math::MlKemKernel;
use pqcore_math::mlkem::{Poly as KemPoly, inv_ntt as kem_inv_ntt, ntt as kem_ntt, sample_cbd};
use pqcore_mldsa::MlDsaKernel;
use pqcore_mldsa::ntt::{Poly, inv_ntt, ntt, pointwise_mul};
use pqcore_mldsa::packing::{pack_bits, unpack_bits};
use pqcore_mldsa::reduce::Q_I32;
use pqcore_mldsa::rounding::{
    GAMMA2_32, GAMMA2_88, decompose, high_bits, low_bits, make_hint, power2round,
};
use pqcore_mldsa::sampling::expand_mask;
use pqcore_mldsa::{MlDsa44, SignatureBytes};
use pqcore_mldsa_simd::SimdMlDsaKernel;
use pqcore_mlkem::{MlKem512, MlKem512Ciphertext};
use pqcore_mlkem_simd::SimdMlKemKernel;
use pqcore_slhdsa::SlhDsaSha2_128f;
use pqcore_slhdsa::address::{Address as SlhDsaAddress, AddressType as SlhDsaAddressType};
use pqcore_slhdsa::kernel::{PortableSlhDsaKernel, SlhDsaKernel as _, WotsChainBatch};
use pqcore_slhdsa_simd::SimdSlhDsaKernel;
use pqcore_types::Result;
use pqcore_types::error::Error;
use pqcore_xmss::address::Address as XmssAddress;
use pqcore_xmss::kernel::{PortableXmssKernel, XmssKernel};
use pqcore_xmss::params::XmssHash;
use pqcore_xmss_simd::SimdXmssKernel;

const DETAIL_SCENARIO: u32 = 0x0CC1;

unsafe extern "C" {
    fn pqcore_ct_counts_start();
    fn pqcore_ct_counts_stop();
}

/// Runs `operation` with Callgrind collection enabled. Run Callgrind with
/// `--collect-atstart=no` so setup and teardown are excluded from the counts.
fn measure<R>(operation: impl FnOnce() -> R) -> R {
    // SAFETY: the shim only issues Valgrind client requests; outside
    // Valgrind they are no-ops.
    unsafe { pqcore_ct_counts_start() };
    let result = operation();
    unsafe { pqcore_ct_counts_stop() };
    result
}

/// Deterministic byte pattern for a variant. The fill loop is independent of
/// the variant value, so setup never contributes a varying branch count.
fn fill(seed: u32, length: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    let mut out = vec![0_u8; length];
    for slot in out.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot = u8::try_from(state >> 24).unwrap_or(0);
    }
    out
}

fn kem_poly(seed: u32) -> KemPoly {
    let mut poly = [0_u16; 256];
    for (index, slot) in poly.iter_mut().enumerate() {
        let index = u32::try_from(index).unwrap_or(0);
        let value = index.wrapping_mul(7).wrapping_add(seed.wrapping_mul(13));
        *slot = u16::try_from(value % u32::from(pqcore_math::mlkem::Q)).unwrap_or(0);
    }
    poly
}

fn dsa_poly(seed: u32) -> Poly {
    let mut poly = [0_i32; 256];
    for (index, slot) in poly.iter_mut().enumerate() {
        let index = u32::try_from(index).unwrap_or(0);
        let value = index.wrapping_mul(13).wrapping_add(seed.wrapping_mul(101));
        *slot = i32::try_from(value % u32::try_from(Q_I32).unwrap_or(1)).unwrap_or(0);
    }
    poly
}

fn hqc_counts(kernel: &impl HqcKernel, variant: u32) -> Result<()> {
    let n = Hqc128::N;
    let vector_bytes = n.div_ceil(8);
    let left = fill(variant.wrapping_add(1), vector_bytes);
    let right = fill(variant.wrapping_add(2), vector_bytes);
    let mut product = vec![0_u8; vector_bytes];
    let mut field = [0_i32; 128];
    for (index, slot) in field.iter_mut().enumerate() {
        *slot = i32::try_from(
            index
                .wrapping_mul(31)
                .wrapping_add(usize::try_from(variant).unwrap_or(0)),
        )
        .unwrap_or(0);
    }
    let word = fill(variant.wrapping_add(3), Hqc128::N2_BYTES);
    let received = fill(variant.wrapping_add(4), Hqc128::N1);
    let mut sums = [0_i32; 128];
    let mut syndromes = [0_u8; 58];
    let syndrome_length = Hqc128::T1.wrapping_mul(2);
    measure(|| -> Result<()> {
        kernel.mul(n, &mut product, &left, &right)?;
        kernel.xor_assign(&mut product, &right)?;
        kernel.rotate(n, &mut product, &left, 1234)?;
        kernel.hadamard(&mut field)?;
        kernel.rm_expand_sum(&word, &mut sums)?;
        kernel.rs_syndromes(
            &received,
            syndromes.get_mut(..syndrome_length).unwrap_or_default(),
            Hqc128::T1,
        )
    })?;
    black_box(product[0]);
    Ok(())
}

fn run(scenario: &str, variant: u32) -> Result<()> {
    match scenario {
        "sha3" => {
            let message = fill(variant.wrapping_add(1), 64);
            let digest = measure(|| -> Result<_> {
                let mut hasher = Sha3_256::new()?;
                hasher.update(&message)?;
                hasher.digest()
            })?;
            black_box(digest);
        }
        "hmac" => {
            let key = fill(variant.wrapping_add(2), 32);
            let tag = measure(|| hmac_sha256(&key, b"ct counts"))?;
            black_box(tag);
        }
        "shake" => {
            let message = fill(variant.wrapping_add(3), 64);
            let mut output = [0_u8; 32];
            measure(|| -> Result<()> {
                let mut shake = Shake256::new()?;
                shake.update(&message)?;
                shake.squeeze(&mut output)
            })?;
            black_box(output);
        }
        "mlkem-ntt" => {
            let mut poly = kem_poly(variant);
            measure(|| {
                kem_ntt(&mut poly);
                kem_inv_ntt(&mut poly);
            });
            black_box(poly[0]);
        }
        "mlkem-cbd" => {
            let input = fill(variant.wrapping_add(4), 128);
            let mut out = [0_u16; 256];
            measure(|| sample_cbd(&input, 2, &mut out))?;
            black_box(out[0]);
        }
        "mlkem-keygen" => {
            let d = [0x11_u8; 32];
            let mut z = [0x22_u8; 32];
            z[0] = u8::try_from(variant).unwrap_or(0);
            let pair = measure(|| MlKem512::keygen_derand(&d, &z))?;
            black_box(pair.0.as_bytes()[0]);
        }
        "mlkem-decaps" => {
            let (pk, dk) = MlKem512::keygen_derand(&[1_u8; 32], &[2_u8; 32])?;
            let (ct, _) = MlKem512::encaps_derand(&pk, &[3_u8; 32])?;
            let mut bytes = ct.as_bytes().to_vec();
            let first = u8::from(variant == 1);
            let last = u8::from(variant == 2);
            if let Some(slot) = bytes.first_mut() {
                *slot ^= first;
            }
            if let Some(slot) = bytes.last_mut() {
                *slot ^= last;
            }
            let ciphertext = MlKem512Ciphertext::from_bytes(&bytes)?;
            let shared = measure(|| MlKem512::decaps(&dk, &ciphertext))?;
            black_box(shared.as_secret_slice()[0]);
        }
        "mldsa-ntt" => {
            let mut poly = dsa_poly(variant);
            measure(|| {
                ntt(&mut poly);
                inv_ntt(&mut poly);
            });
            let other = dsa_poly(variant.wrapping_add(5));
            let product = measure(|| pointwise_mul(&poly, &other));
            black_box(product[0]);
        }
        "mlkem-simd-ntt" => {
            let simd = SimdMlKemKernel::new();
            let mut poly = kem_poly(variant);
            let other = kem_poly(variant.wrapping_add(5));
            let mut accumulator = [0_u16; 256];
            measure(|| -> Result<()> {
                simd.ntt(&mut poly)?;
                simd.inv_ntt(&mut poly)?;
                simd.base_mul_add(&mut accumulator, &poly, &other)?;
                simd.reduce(&mut accumulator)?;
                Ok(())
            })?;
            black_box(poly[0]);
        }
        "mldsa-simd-kernel" => {
            let simd = SimdMlDsaKernel::new();
            let mut poly = dsa_poly(variant);
            let other = dsa_poly(variant.wrapping_add(5));
            let mut product = [0_i32; 256];
            measure(|| -> Result<()> {
                simd.ntt(&mut poly)?;
                simd.inv_ntt(&mut poly)?;
                simd.pointwise_mul(&mut product, &poly, &other)?;
                simd.reduce(&mut product)?;
                simd.caddq(&mut product)?;
                simd.csubq(&mut product)?;
                Ok(())
            })?;
            black_box(product[0]);
        }
        "mldsa-rounding" => {
            let value = i32::try_from(variant)
                .unwrap_or(0)
                .wrapping_mul(12_345)
                .wrapping_sub(1_000);
            let result = measure(|| {
                (
                    power2round(value),
                    decompose(value, GAMMA2_32),
                    decompose(value, GAMMA2_88),
                    high_bits(value, GAMMA2_32),
                    low_bits(value, GAMMA2_88),
                    make_hint(
                        i32::try_from(variant).unwrap_or(0).wrapping_sub(1),
                        value,
                        GAMMA2_32,
                    ),
                )
            });
            black_box(result);
        }
        "mldsa-packing" => {
            let mut values = [0_i32; 8];
            for (index, slot) in values.iter_mut().enumerate() {
                *slot = i32::try_from(index)
                    .unwrap_or(0)
                    .wrapping_mul(37)
                    .wrapping_add(i32::try_from(variant).unwrap_or(0));
            }
            let mut packed = [0_u8; 10];
            let mut decoded = [0_i32; 8];
            measure(|| -> Result<()> {
                pack_bits(&values, 10, &mut packed)?;
                unpack_bits(&packed, 10, &mut decoded)
            })?;
            black_box(decoded[0]);
        }
        "mldsa-expand-mask" => {
            let mut rho = [0x7B_u8; 64];
            rho[0] = u8::try_from(variant).unwrap_or(0);
            let mut masks = [[0_i32; 256]; 4];
            measure(|| expand_mask(&rho, 0, 1_i32.wrapping_shl(17), &mut masks))?;
            black_box(masks[0][0]);
        }
        "mldsa-keygen" => {
            let mut seed = [0x33_u8; 32];
            seed[0] = u8::try_from(variant).unwrap_or(0);
            let pair = measure(|| MlDsa44::keygen_derand(&seed))?;
            black_box(pair.0.as_bytes()[0]);
        }
        "mldsa-sign" => {
            let (_, secret) = MlDsa44::keygen_derand(&[0x44_u8; 32])?;
            let message = fill(variant.wrapping_add(6), 32);
            let mut signature = SignatureBytes::<2420>::from_bytes(&[0_u8; 2420])?;
            measure(|| MlDsa44::sign(&secret, &message, b"", &[0x55_u8; 32], &mut signature))?;
            black_box(signature.as_bytes()[0]);
        }
        "mldsa-verify" => {
            let (public, secret) = MlDsa44::keygen_derand(&[0x66_u8; 32])?;
            let mut signature = SignatureBytes::<2420>::from_bytes(&[0_u8; 2420])?;
            MlDsa44::sign(&secret, b"counts", b"", &[0x77_u8; 32], &mut signature)?;
            let mut bytes = signature.as_bytes().to_vec();
            let flip = u8::from(variant != 0);
            if let Some(slot) = bytes.first_mut() {
                *slot ^= flip;
            }
            let signature = SignatureBytes::<2420>::from_bytes(&bytes)?;
            let _ = measure(|| MlDsa44::verify(&public, b"counts", b"", &signature));
        }
        "slhdsa-kernel" => {
            let inputs = fill(variant.wrapping_add(1), 4_usize.wrapping_mul(16));
            let pk_seed = fill(variant.wrapping_add(2), 16);
            let chains = [0_u32, 1, 2, 3];
            let starts = [0_u32; 4];
            let steps = [5_u32; 4];
            let mut address = SlhDsaAddress::new();
            address.set_type_and_clear(SlhDsaAddressType::WotsHash);
            address.set_key_pair(1);
            let mut outputs = [0_u8; 64];
            let mut batch = WotsChainBatch {
                inputs: &inputs,
                chains: &chains,
                starts: &starts,
                steps: &steps,
                outputs: &mut outputs,
            };
            measure(|| {
                PortableSlhDsaKernel::new()
                    .wots_chain_batch::<SlhDsaSha2_128f>(&pk_seed, &address, &mut batch)
            })?;
            black_box(outputs);
        }
        "slhdsa-simd-kernel" => {
            let inputs = fill(variant.wrapping_add(1), 4_usize.wrapping_mul(16));
            let pk_seed = fill(variant.wrapping_add(2), 16);
            let chains = [0_u32, 1, 2, 3];
            let starts = [0_u32; 4];
            let steps = [5_u32; 4];
            let mut address = SlhDsaAddress::new();
            address.set_type_and_clear(SlhDsaAddressType::WotsHash);
            address.set_key_pair(1);
            let mut outputs = [0_u8; 64];
            let mut batch = WotsChainBatch {
                inputs: &inputs,
                chains: &chains,
                starts: &starts,
                steps: &steps,
                outputs: &mut outputs,
            };
            measure(|| {
                SimdSlhDsaKernel::new()
                    .wots_chain_batch::<SlhDsaSha2_128f>(&pk_seed, &address, &mut batch)
            })?;
            black_box(outputs);
        }
        "mlkem-hw-kernel" => {
            let kernel = HwMlKemKernel::new(SoftwareMlKemAccelerator::new());
            let mut poly = kem_poly(variant);
            let other = kem_poly(variant.wrapping_add(5));
            let mut accumulator = [0_u16; 256];
            let cbd_bytes = fill(variant.wrapping_add(6), 128);
            measure(|| -> Result<()> {
                kernel.ntt(&mut poly)?;
                kernel.inv_ntt(&mut poly)?;
                kernel.base_mul_add(&mut accumulator, &poly, &other)?;
                kernel.reduce(&mut accumulator)?;
                kernel.add_assign(&mut accumulator, &other)?;
                kernel.sub_assign(&mut accumulator, &other)?;
                kernel.sample_cbd(&cbd_bytes, 2, &mut accumulator)
            })?;
            black_box(accumulator[0]);
        }
        "fndsa-simd-kernel" => {
            let simd = SimdFnDsaKernel::new();
            let logn = 5_u32;
            let n = 1_usize << logn;
            let mut coefficients = [0_u16; 32];
            let mut other_coefficients = [0_u16; 32];
            let mut values = [0 as Fp; 32];
            let mut other_values = [0 as Fp; 32];
            for index in 0..n {
                let index_u32 = u32::try_from(index).unwrap_or(0);
                coefficients[index] = u16::try_from(
                    index_u32.wrapping_mul(7).wrapping_add(variant.wrapping_mul(3)) % 12_289,
                )
                .unwrap_or(0);
                other_coefficients[index] = u16::try_from(
                    index_u32.wrapping_mul(11).wrapping_add(variant.wrapping_mul(5)) % 12_289,
                )
                .unwrap_or(0);
                values[index] = fp_of(
                    i64::try_from(index)
                        .unwrap_or(0)
                        .wrapping_mul(11)
                        .wrapping_add(i64::from(variant)),
                );
                other_values[index] = fp_of(
                    i64::try_from(index)
                        .unwrap_or(0)
                        .wrapping_mul(3)
                        .wrapping_sub(i64::from(variant)),
                );
            }
            measure(|| -> Result<()> {
                simd.ntt(&mut coefficients, logn)?;
                simd.inv_ntt(&mut coefficients, logn)?;
                simd.poly_mul_ntt(&mut coefficients, &other_coefficients, logn)?;
                simd.fft(&mut values, logn)?;
                simd.ifft(&mut values, logn)?;
                simd.poly_mul_fft(&mut values, &other_values, logn)?;
                simd.add_assign(&mut values, &other_values)?;
                simd.sub_assign(&mut values, &other_values)?;
                Ok(())
            })?;
            black_box(values[0]);
        }
        "hqc-kernel" => hqc_counts(&PortableHqcKernel::new(), variant)?,
        "hqc-simd-kernel" => hqc_counts(&SimdHqcKernel::new(), variant)?,
        "lms-kernel" => {
            let kernel = PortableLmsKernel::new();
            let params = LmOtsParams::new(LmsHash::Sha256, 8);
            let n = params.n();
            let id: [u8; 16] = fill(variant.wrapping_add(1), 16)
                .try_into()
                .unwrap_or([0_u8; 16]);
            let chains = [0_u16, 1, 2, 3];
            let starts = [0_u8; 4];
            let steps = [5_u8; 4];
            let mut values = fill(variant.wrapping_add(2), 4_usize.wrapping_mul(n));
            let children = fill(variant.wrapping_add(3), 8_usize.wrapping_mul(n));
            let mut outputs = vec![0_u8; 4_usize.wrapping_mul(n)];
            let nodes = [0_u32, 1, 2, 3];
            let domains = [0_u16, 1, 2, 3];
            measure(|| -> Result<()> {
                kernel.chain_batch(
                    params,
                    &id,
                    1,
                    &chains,
                    &starts,
                    &steps,
                    &mut values,
                )?;
                kernel.tree_hash_batch(
                    params,
                    &id,
                    &nodes,
                    &domains,
                    &children,
                    &mut outputs,
                )?;
                let mut digest = [0_u8; 32];
                kernel.hash(params, &[&id, &values[..8]], &mut digest[..n])
            })?;
            black_box(outputs[0]);
        }
        "xmss-kernel" => {
            let kernel = PortableXmssKernel::new();
            let hash = XmssHash::Sha2_256;
            let n = hash.n();
            let address = XmssAddress::new();
            let seed = fill(variant.wrapping_add(1), n);
            let starts = [0_u32; 4];
            let steps = [5_u32; 4];
            let mut values = fill(variant.wrapping_add(2), 4_usize.wrapping_mul(n));
            let left = fill(variant.wrapping_add(3), 4_usize.wrapping_mul(n));
            let right = fill(variant.wrapping_add(4), 4_usize.wrapping_mul(n));
            let mut outputs = vec![0_u8; 4_usize.wrapping_mul(n)];
            measure(|| -> Result<()> {
                kernel.chain_batch(hash, address, &seed, &starts, &steps, &mut values)?;
                kernel.tree_hash_batch(
                    hash,
                    address,
                    &left,
                    &right,
                    &seed,
                    &mut outputs,
                )?;
                let mut out = [0_u8; 32];
                kernel.f(hash, &seed, &values[..n], &mut out[..n])
            })?;
            black_box(outputs[0]);
        }
        "lms-simd-kernel" => {
            let kernel = SimdLmsKernel::new();
            let params = LmOtsParams::new(LmsHash::Sha256, 8);
            let n = params.n();
            // Public inputs are identical for every variant; only the secret
            // payload (chain values, tree children) changes.
            let id = [0x5A_u8; 16];
            let chains = [0_u16, 1, 2, 3];
            let starts = [0_u8; 4];
            let steps = [5_u8; 4];
            let nodes = [0_u32, 1, 2, 3];
            let domains = [0_u16, 1, 2, 3];
            let mut values = fill(variant.wrapping_add(2), 4_usize.wrapping_mul(n));
            let children = fill(variant.wrapping_add(3), 8_usize.wrapping_mul(n));
            let mut outputs = vec![0_u8; 4_usize.wrapping_mul(n)];
            measure(|| -> Result<()> {
                kernel.chain_batch(params, &id, 1, &chains, &starts, &steps, &mut values)?;
                kernel.tree_hash_batch(params, &id, &nodes, &domains, &children, &mut outputs)?;
                let mut digest = [0_u8; 32];
                kernel.hash(params, &[&id, &values[..8]], &mut digest[..n])
            })?;
            black_box(outputs[0]);
        }
        "xmss-simd-kernel" => {
            let kernel = SimdXmssKernel::new();
            let hash = XmssHash::Sha2_256;
            let n = hash.n();
            // Public inputs (address, seed, start positions, step counts) are
            // identical for every variant; only secret chain values and tree
            // children change.
            let address = XmssAddress::new();
            let seed = [0x42_u8; 32];
            let starts = [0_u32; 4];
            let steps = [5_u32; 4];
            let mut values = fill(variant.wrapping_add(2), 4_usize.wrapping_mul(n));
            let left = fill(variant.wrapping_add(3), 4_usize.wrapping_mul(n));
            let right = fill(variant.wrapping_add(4), 4_usize.wrapping_mul(n));
            let mut ltree = vec![0_u8; 4_usize.wrapping_mul(n)];
            let mut outputs = vec![0_u8; 4_usize.wrapping_mul(n)];
            measure(|| -> Result<()> {
                kernel.chain_batch(hash, address, &seed[..n], &starts, &steps, &mut values)?;
                kernel.ltree_batch(hash, address, &left, &right, &seed[..n], &mut ltree)?;
                kernel.tree_hash_batch(hash, address, &left, &right, &seed[..n], &mut outputs)?;
                let mut out = [0_u8; 32];
                kernel.f(hash, &seed[..n], &values[..n], &mut out[..n])
            })?;
            black_box(outputs[0]);
        }
        _ => return Err(Error::invalid_argument(DETAIL_SCENARIO)),
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let scenario = args.next().unwrap_or_default();
    let variant = args
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(0);
    match run(&scenario, variant) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
