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

use crate::{Case, counts_start, counts_stop};

/// Builds every benchmark case in a stable order.
pub fn all() -> Vec<Case> {
    let mut cases = Vec::new();
    mldsa_kernel_cases(&mut cases);
    mlkem_kernel_cases(&mut cases);
    mldsa_full_cases(&mut cases);
    mlkem_full_cases(&mut cases);
    hash_cases(&mut cases);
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
            let _ = keygen_with_kernel::<MlDsa44, _>(kernel, &seed, &mut public, &mut secret);
        }
        counts_stop();
        u64::from(public.first().copied().unwrap_or(0))
            ^ u64::from(secret.first().copied().unwrap_or(0))
    });
    push_dsa_full_case(cases, label, "sign", &kernel, 1, |kernel, reps| {
        let seed = [0x22_u8; 32];
        let mut public = [0_u8; MlDsa44::PUBLIC_KEY_BYTES];
        let mut secret = [0_u8; MlDsa44::SECRET_KEY_BYTES];
        let _ = keygen_with_kernel::<MlDsa44, _>(kernel, &seed, &mut public, &mut secret);
        let mut signature = [0_u8; MlDsa44::SIGNATURE_BYTES];
        counts_start();
        for _ in 0..reps {
            let _ = sign_with_kernel::<MlDsa44, _>(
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
        let _ = keygen_with_kernel::<MlDsa44, _>(kernel, &seed, &mut public, &mut secret);
        let mut signature = [0_u8; MlDsa44::SIGNATURE_BYTES];
        let _ = sign_with_kernel::<MlDsa44, _>(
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
