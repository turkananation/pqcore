//! Benchmark case definitions.
//!
//! Every case prepares deterministic inputs, opens a Callgrind collection
//! window around the measured loop (a no-op outside Valgrind), and returns a
//! checksum of the output so the optimizer cannot delete the work.

use pqcore_hash::{Sha3_256, Sha3_512, Shake128, Shake256, hmac_sha256, hmac_sha512};
use pqcore_hw_backend::mldsa::{HwMlDsaKernel, SoftwareMlDsaAccelerator};
use pqcore_math::mlkem::{N as KEM_N, Poly as KemPoly, Q as KEM_Q};
use pqcore_math::{MlKemKernel, PortableMlKemKernel};
use pqcore_mldsa::MlDsaKernel;
use pqcore_mldsa::engine::{keygen_with_kernel, sign_with_kernel, verify_with_kernel};
use pqcore_mldsa::kernel::PortableMlDsaKernel;
use pqcore_mldsa::ntt::{N as DSA_N, Poly as DsaPoly};
use pqcore_mldsa::params::MlDsa44;
use pqcore_mldsa::reduce::Q_I32;
use pqcore_mldsa_simd::SimdMlDsaKernel;
use pqcore_mlkem::MlKem512;
use pqcore_mlkem_simd::SimdMlKemKernel;
use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
use pqcore_lms::lms::{
    encode_public_key as lms_encode_public_key, sign as lms_sign, sign_with_auth as lms_sign_with_auth,
    spec_from_typecodes, subtree_root as lms_subtree_root, verify as lms_verify, TreeCache,
};
use pqcore_lms::params::{LmOtsParams as LmParams, LmsHash};
use pqcore_lms_simd::SimdLmsKernel;
use pqcore_xmss::address::{Address as XAddress, AddressType};
use pqcore_xmss::kernel::{PortableXmssKernel, XmssKernel};
use pqcore_xmss::params::{WotspParams, XmssHash, XmssSpec};
use pqcore_xmss::tree::{TreeCache as XmssTreeCache, treehash as xmss_treehash};
use pqcore_xmss::xmss::{self as xmss_engine, SecretKey as XmssSecretKey};
use pqcore_xmss_simd::SimdXmssKernel;

use crate::{Case, counts_start, counts_stop};

/// Builds every benchmark case in a stable order.
pub fn all() -> Vec<Case> {
    let mut cases = Vec::new();
    mldsa_kernel_cases(&mut cases);
    mlkem_kernel_cases(&mut cases);
    mldsa_full_cases(&mut cases);
    mlkem_full_cases(&mut cases);
    hash_cases(&mut cases);
    // Temporarily skipped for a focused Callgrind run; restored afterwards.
    cases
}

fn push(cases: &mut Vec<Case>, name: String, repetitions: u32, run: impl Fn(u32) -> u64 + 'static) {
    cases.push(Case {
        name,
        repetitions,
        run: Box::new(run),
    });
}

fn dsa_poly(seed: u32) -> DsaPoly {
    let mut poly = [0_i32; DSA_N];
    for (index, slot) in poly.iter_mut().enumerate() {
        let index = u32::try_from(index).unwrap_or(0);
        let value = index.wrapping_mul(13).wrapping_add(seed.wrapping_mul(101));
        *slot = i32::try_from(value % u32::try_from(Q_I32).unwrap_or(1)).unwrap_or(0);
    }
    poly
}

fn dsa_signed(seed: u32) -> DsaPoly {
    let mut poly = dsa_poly(seed);
    for slot in poly.iter_mut() {
        *slot = slot.wrapping_sub(Q_I32.wrapping_shr(1));
    }
    poly
}

fn dsa_wide(seed: u32) -> DsaPoly {
    let mut poly = dsa_poly(seed);
    for slot in poly.iter_mut() {
        *slot = slot.wrapping_add(Q_I32);
    }
    poly
}

fn kem_poly(seed: u32) -> KemPoly {
    let mut poly = [0_u16; KEM_N];
    for (index, slot) in poly.iter_mut().enumerate() {
        let index = u32::try_from(index).unwrap_or(0);
        let value = index.wrapping_mul(7).wrapping_add(seed.wrapping_mul(13));
        *slot = u16::try_from(value % u32::from(KEM_Q)).unwrap_or(0);
    }
    poly
}

fn checksum_i32(poly: &[i32]) -> u64 {
    poly.iter().fold(0_u64, |accumulator, value| {
        accumulator ^ u64::from(u32::from_ne_bytes(value.to_ne_bytes()))
    })
}

fn checksum_u16(poly: &[u16]) -> u64 {
    poly.iter()
        .fold(0_u64, |accumulator, value| accumulator ^ u64::from(*value))
}

fn checksum_u8(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0_u64, |accumulator, value| {
        accumulator.rotate_left(5) ^ u64::from(*value)
    })
}

fn mldsa_kernel_cases(cases: &mut Vec<Case>) {
    mldsa_kernel_backend(cases, "portable", PortableMlDsaKernel::new());
    mldsa_kernel_backend(cases, "simd", SimdMlDsaKernel::new());
    mldsa_kernel_backend(
        cases,
        "hw-software",
        HwMlDsaKernel::new(SoftwareMlDsaAccelerator::new()),
    );
}

fn push_dsa_case<K: MlDsaKernel + Clone + 'static>(
    cases: &mut Vec<Case>,
    label: &str,
    operation: &str,
    kernel: &K,
    repetitions: u32,
    run: impl Fn(&K, u32) -> u64 + 'static,
) {
    let kernel = kernel.clone();
    push(
        cases,
        format!("mldsa-kernel-{operation}-{label}"),
        repetitions,
        move |reps| run(&kernel, reps),
    );
}

fn mldsa_kernel_backend<K: MlDsaKernel + Clone + 'static>(
    cases: &mut Vec<Case>,
    label: &str,
    kernel: K,
) {
    push_dsa_case(cases, label, "ntt", &kernel, 100, |kernel, reps| {
        let mut poly = dsa_poly(1);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.ntt(&mut poly);
        }
        counts_stop();
        checksum_i32(&poly)
    });
    push_dsa_case(cases, label, "inv-ntt", &kernel, 100, |kernel, reps| {
        let mut poly = dsa_poly(2);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.inv_ntt(&mut poly);
        }
        counts_stop();
        checksum_i32(&poly)
    });
    push_dsa_case(
        cases,
        label,
        "pointwise-mul",
        &kernel,
        100,
        |kernel, reps| {
            let left = dsa_poly(3);
            let right = dsa_poly(4);
            let mut output = [0_i32; DSA_N];
            counts_start();
            for _ in 0..reps {
                let _ = kernel.pointwise_mul(&mut output, &left, &right);
            }
            counts_stop();
            checksum_i32(&output)
        },
    );
    push_dsa_case(cases, label, "reduce", &kernel, 100, |kernel, reps| {
        let mut poly = dsa_signed(5);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.reduce(&mut poly);
        }
        counts_stop();
        checksum_i32(&poly)
    });
    push_dsa_case(cases, label, "caddq", &kernel, 100, |kernel, reps| {
        let mut poly = dsa_signed(6);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.caddq(&mut poly);
        }
        counts_stop();
        checksum_i32(&poly)
    });
    push_dsa_case(cases, label, "csubq", &kernel, 100, |kernel, reps| {
        let mut poly = dsa_wide(7);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.csubq(&mut poly);
        }
        counts_stop();
        checksum_i32(&poly)
    });
}

fn mlkem_kernel_cases(cases: &mut Vec<Case>) {
    mlkem_kernel_backend(cases, "portable", PortableMlKemKernel::new());
    mlkem_kernel_backend(cases, "simd", SimdMlKemKernel::new());
}

fn push_kem_case<K: MlKemKernel + Clone + 'static>(
    cases: &mut Vec<Case>,
    label: &str,
    operation: &str,
    kernel: &K,
    repetitions: u32,
    run: impl Fn(&K, u32) -> u64 + 'static,
) {
    let kernel = kernel.clone();
    push(
        cases,
        format!("mlkem-kernel-{operation}-{label}"),
        repetitions,
        move |reps| run(&kernel, reps),
    );
}

fn mlkem_kernel_backend<K: MlKemKernel + Clone + 'static>(
    cases: &mut Vec<Case>,
    label: &str,
    kernel: K,
) {
    push_kem_case(cases, label, "ntt", &kernel, 100, |kernel, reps| {
        let mut poly = kem_poly(1);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.ntt(&mut poly);
        }
        counts_stop();
        checksum_u16(&poly)
    });
    push_kem_case(cases, label, "inv-ntt", &kernel, 100, |kernel, reps| {
        let mut poly = kem_poly(2);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.inv_ntt(&mut poly);
        }
        counts_stop();
        checksum_u16(&poly)
    });
    push_kem_case(
        cases,
        label,
        "base-mul-add",
        &kernel,
        100,
        |kernel, reps| {
            let left = kem_poly(3);
            let right = kem_poly(4);
            let mut accumulator = [0_u16; KEM_N];
            counts_start();
            for _ in 0..reps {
                let _ = kernel.base_mul_add(&mut accumulator, &left, &right);
            }
            counts_stop();
            checksum_u16(&accumulator)
        },
    );
    push_kem_case(cases, label, "reduce", &kernel, 100, |kernel, reps| {
        let mut poly = kem_poly(5);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.reduce(&mut poly);
        }
        counts_stop();
        checksum_u16(&poly)
    });
    push_kem_case(cases, label, "add-assign", &kernel, 100, |kernel, reps| {
        let mut poly = kem_poly(6);
        let addend = kem_poly(7);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.add_assign(&mut poly, &addend);
        }
        counts_stop();
        checksum_u16(&poly)
    });
    push_kem_case(cases, label, "sub-assign", &kernel, 100, |kernel, reps| {
        let mut poly = kem_poly(8);
        let subtrahend = kem_poly(9);
        counts_start();
        for _ in 0..reps {
            let _ = kernel.sub_assign(&mut poly, &subtrahend);
        }
        counts_stop();
        checksum_u16(&poly)
    });
    push_kem_case(cases, label, "sample-cbd", &kernel, 100, |kernel, reps| {
        let input = [0x5A_u8; 128];
        let mut poly = [0_u16; KEM_N];
        counts_start();
        for _ in 0..reps {
            let _ = kernel.sample_cbd(&input, 2, &mut poly);
        }
        counts_stop();
        checksum_u16(&poly)
    });
}

fn mldsa_full_cases(cases: &mut Vec<Case>) {
    mldsa_full_backend(cases, "portable", PortableMlDsaKernel::new());
    mldsa_full_backend(cases, "simd", SimdMlDsaKernel::new());
    mldsa_full_backend(
        cases,
        "hw-software",
        HwMlDsaKernel::new(SoftwareMlDsaAccelerator::new()),
    );
}

fn push_dsa_full_case<K: MlDsaKernel + Clone + 'static>(
    cases: &mut Vec<Case>,
    label: &str,
    operation: &str,
    kernel: &K,
    repetitions: u32,
    run: impl Fn(&K, u32) -> u64 + 'static,
) {
    let kernel = kernel.clone();
    push(
        cases,
        format!("mldsa-{operation}-{label}"),
        repetitions,
        move |reps| run(&kernel, reps),
    );
}

fn mldsa_full_backend<K: MlDsaKernel + Clone + 'static>(
    cases: &mut Vec<Case>,
    label: &str,
    kernel: K,
) {
    push_dsa_full_case(cases, label, "keygen", &kernel, 2, |kernel, reps| {
        let seed = [0x11_u8; 32];
        let mut public = [0_u8; MlDsa44::PUBLIC_KEY_BYTES];
        let mut secret = [0_u8; MlDsa44::SECRET_KEY_BYTES];
        counts_start();
        for _ in 0..reps {
            let _ = keygen_with_kernel::<MlDsa44, _, 4, 4>(kernel, &seed, &mut public, &mut secret);
        }
        counts_stop();
        u64::from(public.first().copied().unwrap_or(0))
            ^ u64::from(secret.first().copied().unwrap_or(0))
    });
    push_dsa_full_case(cases, label, "sign", &kernel, 1, |kernel, reps| {
        let seed = [0x22_u8; 32];
        let mut public = [0_u8; MlDsa44::PUBLIC_KEY_BYTES];
        let mut secret = [0_u8; MlDsa44::SECRET_KEY_BYTES];
        let _ = keygen_with_kernel::<MlDsa44, _, 4, 4>(kernel, &seed, &mut public, &mut secret);
        let mut signature = [0_u8; MlDsa44::SIGNATURE_BYTES];
        counts_start();
        for _ in 0..reps {
            let _ = sign_with_kernel::<MlDsa44, _, 4, 4>(
                kernel,
                &secret,
                &[b"pqcore benchmark"],
                &[0_u8; 32],
                &mut signature,
            );
        }
        counts_stop();
        u64::from(signature.first().copied().unwrap_or(0))
    });
    push_dsa_full_case(cases, label, "verify", &kernel, 20, |kernel, reps| {
        let seed = [0x33_u8; 32];
        let mut public = [0_u8; MlDsa44::PUBLIC_KEY_BYTES];
        let mut secret = [0_u8; MlDsa44::SECRET_KEY_BYTES];
        let _ = keygen_with_kernel::<MlDsa44, _, 4, 4>(kernel, &seed, &mut public, &mut secret);
        let mut signature = [0_u8; MlDsa44::SIGNATURE_BYTES];
        let _ = sign_with_kernel::<MlDsa44, _, 4, 4>(
            kernel,
            &secret,
            &[b"pqcore benchmark"],
            &[0_u8; 32],
            &mut signature,
        );
        counts_start();
        for _ in 0..reps {
            let _ = verify_with_kernel::<MlDsa44, _>(
                kernel,
                &public,
                &[b"pqcore benchmark"],
                &signature,
            );
        }
        counts_stop();
        u64::from(signature.first().copied().unwrap_or(0))
    });
}

fn mlkem_full_cases(cases: &mut Vec<Case>) {
    mlkem_full_backend(cases, "portable", PortableMlKemKernel::new());
    mlkem_full_backend(cases, "simd", SimdMlKemKernel::new());
}

fn push_kem_full_case<K: MlKemKernel + Clone + 'static>(
    cases: &mut Vec<Case>,
    label: &str,
    operation: &str,
    kernel: &K,
    repetitions: u32,
    run: impl Fn(&K, u32) -> u64 + 'static,
) {
    let kernel = kernel.clone();
    push(
        cases,
        format!("mlkem-{operation}-{label}"),
        repetitions,
        move |reps| run(&kernel, reps),
    );
}

fn mlkem_full_backend<K: MlKemKernel + Clone + 'static>(
    cases: &mut Vec<Case>,
    label: &str,
    kernel: K,
) {
    push_kem_full_case(cases, label, "keygen", &kernel, 5, |kernel, reps| {
        let d = [0x44_u8; 32];
        let z = [0x55_u8; 32];
        let mut checksum = 0_u64;
        counts_start();
        for _ in 0..reps {
            match MlKem512::keygen_derand_with_kernel(kernel, &d, &z) {
                Ok((public, secret)) => {
                    checksum ^= u64::from(public.as_bytes().first().copied().unwrap_or(0));
                    checksum ^= u64::from(secret.as_secret_slice().first().copied().unwrap_or(0));
                }
                Err(_) => checksum ^= 1,
            }
        }
        counts_stop();
        checksum
    });
    push_kem_full_case(cases, label, "encaps", &kernel, 5, |kernel, reps| {
        let d = [0x44_u8; 32];
        let z = [0x55_u8; 32];
        let Ok((public, _)) = MlKem512::keygen_derand_with_kernel(kernel, &d, &z) else {
            return 0;
        };
        let message = [0x66_u8; 32];
        let mut checksum = 0_u64;
        counts_start();
        for _ in 0..reps {
            match MlKem512::encaps_derand_with_kernel(kernel, &public, &message) {
                Ok((ciphertext, shared)) => {
                    checksum ^= u64::from(ciphertext.as_bytes().first().copied().unwrap_or(0));
                    checksum ^= u64::from(shared.as_secret_slice().first().copied().unwrap_or(0));
                }
                Err(_) => checksum ^= 1,
            }
        }
        counts_stop();
        checksum
    });
    push_kem_full_case(cases, label, "decaps", &kernel, 5, |kernel, reps| {
        let d = [0x44_u8; 32];
        let z = [0x55_u8; 32];
        let Ok((public, secret)) = MlKem512::keygen_derand_with_kernel(kernel, &d, &z) else {
            return 0;
        };
        let message = [0x66_u8; 32];
        let Ok((ciphertext, _)) = MlKem512::encaps_derand_with_kernel(kernel, &public, &message)
        else {
            return 0;
        };
        let mut checksum = 0_u64;
        counts_start();
        for _ in 0..reps {
            match MlKem512::decaps_with_kernel(kernel, &secret, &ciphertext) {
                Ok(shared) => {
                    checksum ^= u64::from(shared.as_secret_slice().first().copied().unwrap_or(0))
                }
                Err(_) => checksum ^= 1,
            }
        }
        counts_stop();
        checksum
    });
}

fn sha3_256(message: &[u8]) -> u64 {
    let Ok(mut hasher) = Sha3_256::new() else {
        return 0;
    };
    if hasher.update(message).is_err() {
        return 0;
    }
    match hasher.digest() {
        Ok(digest) => checksum_u8(&digest),
        Err(_) => 0,
    }
}

fn sha3_512(message: &[u8]) -> u64 {
    let Ok(mut hasher) = Sha3_512::new() else {
        return 0;
    };
    if hasher.update(message).is_err() {
        return 0;
    }
    match hasher.digest() {
        Ok(digest) => checksum_u8(&digest),
        Err(_) => 0,
    }
}

fn shake128(message: &[u8]) -> u64 {
    let Ok(mut hasher) = Shake128::new() else {
        return 0;
    };
    if hasher.update(message).is_err() {
        return 0;
    }
    let mut output = [0_u8; 32];
    if hasher.squeeze(&mut output).is_err() {
        return 0;
    }
    checksum_u8(&output)
}

fn shake256(message: &[u8]) -> u64 {
    let Ok(mut hasher) = Shake256::new() else {
        return 0;
    };
    if hasher.update(message).is_err() {
        return 0;
    }
    let mut output = [0_u8; 32];
    if hasher.squeeze(&mut output).is_err() {
        return 0;
    }
    checksum_u8(&output)
}

fn hmac256(key: &[u8], message: &[u8]) -> u64 {
    match hmac_sha256(key, message) {
        Ok(tag) => checksum_u8(&tag),
        Err(_) => 0,
    }
}

fn hmac512(key: &[u8], message: &[u8]) -> u64 {
    match hmac_sha512(key, message) {
        Ok(tag) => checksum_u8(&tag),
        Err(_) => 0,
    }
}

fn hash_cases(cases: &mut Vec<Case>) {
    let message = [0x42_u8; 1024];
    let key = [0x24_u8; 32];
    push(cases, String::from("hash-sha3-256"), 50, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            accumulator ^= sha3_256(&message);
        }
        counts_stop();
        accumulator
    });
    push(cases, String::from("hash-sha3-512"), 50, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            accumulator ^= sha3_512(&message);
        }
        counts_stop();
        accumulator
    });
    push(cases, String::from("hash-shake128"), 50, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            accumulator ^= shake128(&message);
        }
        counts_stop();
        accumulator
    });
    push(cases, String::from("hash-shake256"), 50, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            accumulator ^= shake256(&message);
        }
        counts_stop();
        accumulator
    });
    push(cases, String::from("hash-hmac-sha256"), 50, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            accumulator ^= hmac256(&key, &message);
        }
        counts_stop();
        accumulator
    });
    push(cases, String::from("hash-hmac-sha512"), 50, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            accumulator ^= hmac512(&key, &message);
        }
        counts_stop();
        accumulator
    });
}


fn hbs_cases(cases: &mut Vec<Case>) {
    let n = 32_usize;
    let count = 32_usize;
    let mut chains = [0_u16; 32];
    let mut starts = [0_u8; 32];
    let mut steps = [0_u8; 32];
    for index in 0..count {
        chains[index] = u16::try_from(index).unwrap_or(0);
        starts[index] = u8::try_from(index % 8).unwrap_or(0);
        steps[index] = 3;
    }
    let id = [0x5A_u8; 16];
    let lmots = LmParams::new(LmsHash::Sha256, 4);
    push(cases, String::from("lms-lmots-chain-portable"), 20, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut values = [0x11_u8; 32 * 32];
            if PortableLmsKernel::new()
                .chain_batch(lmots, &id, 7, &chains, &starts, &steps, &mut values)
                .is_ok()
            {
                accumulator ^= checksum_u8(&values);
            }
        }
        counts_stop();
        accumulator
    });
    push(cases, String::from("lms-lmots-chain-simd"), 20, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut values = [0x11_u8; 32 * 32];
            if SimdLmsKernel::new()
                .chain_batch(lmots, &id, 7, &chains, &starts, &steps, &mut values)
                .is_ok()
            {
                accumulator ^= checksum_u8(&values);
            }
        }
        counts_stop();
        accumulator
    });

    let mut address = XAddress::new();
    address.set_type(AddressType::Ots);
    address.set_ots_address(3);
    let seed = [0x33_u8; 32];
    let x_starts = [0_u32; 32];
    let x_steps = [3_u32; 32];
    push(cases, String::from("xmss-wots-chain-portable"), 20, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut values = [0x22_u8; 32 * 32];
            if PortableXmssKernel::new()
                .chain_batch(XmssHash::Sha2_256, address, &seed, &x_starts, &x_steps, &mut values)
                .is_ok()
            {
                accumulator ^= checksum_u8(&values);
            }
        }
        counts_stop();
        accumulator
    });
    push(cases, String::from("xmss-wots-chain-simd"), 20, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut values = [0x22_u8; 32 * 32];
            if SimdXmssKernel::new()
                .chain_batch(XmssHash::Sha2_256, address, &seed, &x_starts, &x_steps, &mut values)
                .is_ok()
            {
                accumulator ^= checksum_u8(&values);
            }
        }
        counts_stop();
        accumulator
    });

    let spec = spec_from_typecodes(0x05, 0x04).unwrap_or(pqcore_lms::params::LmsSpec {
        ots: lmots,
        ots_typecode: 4,
        lms_typecode: 5,
        height: 5,
    });
    let tree_id = [0x10_u8; 16];
    let tree_seed = [0x20_u8; 32];
    push(cases, String::from("lms-treehash-h5"), 4, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut root = [0_u8; 32];
            if lms_subtree_root(
                &PortableLmsKernel::new(),
                spec,
                &tree_id,
                &tree_seed,
                0,
                5,
                &mut root,
            )
            .is_ok()
            {
                accumulator ^= checksum_u8(&root);
            }
        }
        counts_stop();
        accumulator
    });

    let wots = WotspParams::new(XmssHash::Sha2_256);
    let mut x_address = XAddress::new();
    x_address.set_type(AddressType::Ots);
    push(cases, String::from("xmss-treehash-h5"), 4, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut root = [0_u8; 32];
            if xmss_treehash(
                &PortableXmssKernel::new(),
                wots,
                &[0x11_u8; 32],
                &[0x22_u8; 32],
                x_address,
                0,
                5,
                &mut root,
            )
            .is_ok()
            {
                accumulator ^= checksum_u8(&root);
            }
        }
        counts_stop();
        accumulator
    });

    let verify_spec = spec;
    let verify_id = [0x31_u8; 16];
    let verify_seed = [0x32_u8; 32];
    let mut lms_public = [0_u8; 56];
    let mut lms_signature = [0_u8; 1292];
    if lms_encode_public_key(
        &PortableLmsKernel::new(),
        verify_spec,
        &verify_id,
        &verify_seed,
        &mut lms_public,
    )
    .is_ok()
        && lms_sign(
            &PortableLmsKernel::new(),
            verify_spec,
            &verify_id,
            &verify_seed,
            3,
            &[0x44_u8; 32],
            b"bench",
            &mut lms_signature,
        )
        .is_ok()
    {
        push(cases, String::from("lms-verify-h5"), 20, move |reps| {
            let mut accumulator = 0_u64;
            counts_start();
            for _ in 0..reps {
                if lms_verify(
                    &PortableLmsKernel::new(),
                    &lms_public,
                    b"bench",
                    &lms_signature,
                )
                .is_ok()
                {
                    accumulator ^= 1;
                }
            }
            counts_stop();
            accumulator
        });
    }

    let xmss_spec = XmssSpec::new(0x01, XmssHash::Sha2_256, 5, 1);
    let x_id = [0x51_u8; 32];
    let x_seed = [0x52_u8; 32];
    if let Ok(root) = xmss_engine::keygen(&PortableXmssKernel::new(), xmss_spec, &x_id, &x_seed) {
        let mut x_public = [0_u8; 68];
        let public_len = xmss_spec.public_key_bytes();
        if xmss_engine::encode_public_key(
            &PortableXmssKernel::new(),
            xmss_spec,
            root.get(..32).unwrap_or(&[]),
            &x_seed,
            x_public.get_mut(..public_len).unwrap_or(&mut []),
        )
        .is_ok()
        {
            let mut s_xmss = [0_u8; 32];
            s_xmss[..32].copy_from_slice(&x_id);
            let mut sk_prf = [0_u8; 32];
            sk_prf[..32].fill(0x53);
            let key = XmssSecretKey::new(3, &s_xmss, &sk_prf, &root, &x_seed);
            let mut x_signature = [0_u8; 2500];
            let sig_len = xmss_spec.signature_bytes();
            if xmss_engine::sign(
                &PortableXmssKernel::new(),
                xmss_spec,
                &key,
                3,
                b"bench",
                x_signature.get_mut(..sig_len).unwrap_or(&mut []),
            )
            .is_ok()
            {
                push(cases, String::from("xmss-verify-h5"), 20, move |reps| {
                    let mut accumulator = 0_u64;
                    counts_start();
                    for _ in 0..reps {
                        if xmss_engine::verify(
                            &PortableXmssKernel::new(),
                            xmss_spec,
                            x_public.get(..public_len).unwrap_or(&[]),
                            b"bench",
                            x_signature.get(..sig_len).unwrap_or(&[]),
                        )
                        .is_ok()
                        {
                            accumulator ^= 1;
                        }
                    }
                    counts_stop();
                    accumulator
                });
            }
        }
    }
    let _ = n;
}


fn lms_traversal_cases(cases: &mut Vec<Case>) {
    // h = 10, w = 4: the authentication path is the dominant cost.
    let spec = match spec_from_typecodes(0x06, 0x03) {
        Ok(value) => value,
        Err(_) => return,
    };
    let id = [0x71_u8; 16];
    let seed = [0x72_u8; 32];
    let mut cache = TreeCache::new();
    if cache
        .build(&PortableLmsKernel::new(), spec, &id, &seed)
        .is_err()
    {
        return;
    }
    let mut auth = [0_u8; 10 * 32];
    if cache.auth_path(spec, 5, &mut auth).is_err() {
        return;
    }
    push(cases, String::from("lms-sign-h10-naive"), 1, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut sig = [0_u8; 2508];
            if lms_sign(
                &PortableLmsKernel::new(),
                spec,
                &id,
                &seed,
                5,
                &[0x73_u8; 32],
                b"traversal",
                &mut sig,
            )
            .is_ok()
            {
                accumulator ^= checksum_u8(&sig);
            }
        }
        counts_stop();
        accumulator
    });
    push(cases, String::from("lms-sign-h10-cached"), 1, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut sig = [0_u8; 2508];
            if lms_sign_with_auth(
                &PortableLmsKernel::new(),
                spec,
                &id,
                &seed,
                5,
                &[0x73_u8; 32],
                b"traversal",
                Some(&auth),
                &mut sig,
            )
            .is_ok()
            {
                accumulator ^= checksum_u8(&sig);
            }
        }
        counts_stop();
        accumulator
    });
}


fn xmss_traversal_cases(cases: &mut Vec<Case>) {
    let spec = XmssSpec::new(0x01, XmssHash::Sha2_256, 10, 1);
    let id = [0x81_u8; 32];
    let seed = [0x82_u8; 32];
    let kernel = PortableXmssKernel::new();
    let Ok(root) = xmss_engine::keygen(&kernel, spec, &id, &seed) else {
        return;
    };
    let mut cache = XmssTreeCache::new();
    let mut address = XAddress::new();
    address.set_type(AddressType::Ots);
    if cache
        .build(&kernel, spec.wots(), &id, &seed, address, 10)
        .is_err()
    {
        return;
    }
    let mut auth = [0_u8; 10 * 32];
    if cache.auth_path(32, 5, &mut auth).is_err() {
        return;
    }
    let mut sk_prf = [0_u8; 32];
    sk_prf.fill(0x83);
    let sig_len = spec.signature_bytes();
    push(cases, String::from("xmss-sign-h10-naive"), 1, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut sig = [0_u8; 2820];
            if xmss_engine::sign(
                &kernel,
                spec,
                &XmssSecretKey::new(5, &id, &sk_prf, &root, &seed),
                5,
                b"traversal",
                sig.get_mut(..sig_len).unwrap_or(&mut []),
            )
            .is_ok()
            {
                accumulator ^= checksum_u8(sig.get(..sig_len).unwrap_or(&[]));
            }
        }
        counts_stop();
        accumulator
    });
    push(cases, String::from("xmss-sign-h10-cached"), 1, move |reps| {
        let mut accumulator = 0_u64;
        counts_start();
        for _ in 0..reps {
            let mut sig = [0_u8; 2820];
            if xmss_engine::sign_with_auth(
                &kernel,
                spec,
                &XmssSecretKey::new(5, &id, &sk_prf, &root, &seed),
                5,
                b"traversal",
                Some(&auth),
                sig.get_mut(..sig_len).unwrap_or(&mut []),
            )
            .is_ok()
            {
                accumulator ^= checksum_u8(sig.get(..sig_len).unwrap_or(&[]));
            }
        }
        counts_stop();
        accumulator
    });
}
