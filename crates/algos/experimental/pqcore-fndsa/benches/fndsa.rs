//! Deterministic benchmark driver for FN-DSA.
//!
//! Reports wall-clock medians and is Callgrind-compatible: run it under
//! `valgrind --tool=callgrind` for deterministic `Ir` counts. Pass `--quick`
//! for a single iteration of each case (used for Callgrind runs).
//!
//! This is an experimental crate outside the boundary; no performance claim
//! is made.

#![allow(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::time::Instant;

use pqcore_fndsa::fft::fft;
use pqcore_fndsa::fp::{Fp, fp_of};
use pqcore_fndsa::ntt::ntt;
use pqcore_fndsa::{FnDsa512, FnDsa1024};
use pqcore_types::traits::{Rbg, Signature};

/// Deterministic counter-based RBG for reproducible benchmarks.
struct CounterRbg {
    counter: u64,
}

impl Rbg for CounterRbg {
    fn fill(&mut self, out: &mut [u8]) -> pqcore_types::Result<()> {
        for byte in out.iter_mut() {
            self.counter = self
                .counter
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = u8::try_from((self.counter >> 33) & 0xFF).unwrap_or(0);
        }
        Ok(())
    }
}

fn median(mut samples: Vec<u128>) -> u128 {
    samples.sort_unstable();
    samples.get(samples.len() / 2).copied().unwrap_or(0)
}

fn bench(name: &str, iterations: u32, quick: bool, mut body: impl FnMut()) {
    let rounds = if quick { 1 } else { 5 };
    let mut samples = Vec::new();
    for round in 0..rounds {
        let start = Instant::now();
        for _ in 0..iterations {
            body();
        }
        let elapsed = start.elapsed().as_nanos();
        if round > 0 || rounds == 1 {
            samples.push(elapsed / u128::from(iterations));
        }
    }
    let value = median(samples);
    println!("{name}: {value} ns/op ({iterations} iterations)");
}

#[allow(clippy::too_many_lines)]
fn main() {
    let quick = std::env::args().any(|argument| argument == "--quick");
    let iterations: u32 = if quick { 1 } else { 20 };

    let mut fft_poly = [0 as Fp; 1024];
    for (index, slot) in fft_poly.iter_mut().enumerate() {
        *slot = fp_of((index as i64).wrapping_mul(37).wrapping_sub(1234));
    }
    bench("fft-1024", 200, quick, || {
        let mut buffer = fft_poly;
        fft(&mut buffer, 10);
    });

    let mut ntt_poly = [0_u16; 1024];
    for (index, slot) in ntt_poly.iter_mut().enumerate() {
        *slot = u16::try_from(index.wrapping_mul(7).wrapping_add(3) % 12_289).unwrap_or(0);
    }
    bench("ntt-1024", 500, quick, || {
        let mut buffer = ntt_poly;
        ntt(&mut buffer, 10);
    });

    let mut rng = CounterRbg { counter: 1 };
    let (public_512, secret_512) = match FnDsa512::keygen(&mut rng) {
        Ok(value) => value,
        Err(_) => {
            println!("keygen-512: unavailable");
            return;
        }
    };
    let (public_1024, secret_1024) = match FnDsa1024::keygen(&mut rng) {
        Ok(value) => value,
        Err(_) => {
            println!("keygen-1024: unavailable");
            return;
        }
    };
    bench("keygen-512", 1, quick, || {
        let _ = FnDsa512::keygen(&mut rng);
    });
    bench("keygen-1024", 1, quick, || {
        let _ = FnDsa1024::keygen(&mut rng);
    });

    let message = b"FN-DSA benchmark message";
    let signature_512 = <FnDsa512 as Signature>::sign(&secret_512, message, &[], &mut rng)
        .unwrap_or_else(|_| {
            println!("sign-512: unavailable");
            std::process::exit(1);
        });
    let signature_1024 = <FnDsa1024 as Signature>::sign(&secret_1024, message, &[], &mut rng)
        .unwrap_or_else(|_| {
            println!("sign-1024: unavailable");
            std::process::exit(1);
        });
    bench("sign-512", iterations.min(5), quick, || {
        let _ = <FnDsa512 as Signature>::sign(&secret_512, message, &[], &mut rng);
    });
    bench("sign-1024", iterations.min(2), quick, || {
        let _ = <FnDsa1024 as Signature>::sign(&secret_1024, message, &[], &mut rng);
    });
    bench("verify-512", 50, quick, || {
        let _ = <FnDsa512 as Signature>::verify(&public_512, message, &[], &signature_512);
    });
    bench("verify-1024", 20, quick, || {
        let _ = <FnDsa1024 as Signature>::verify(&public_1024, message, &[], &signature_1024);
    });
}
