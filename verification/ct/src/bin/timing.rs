//! Informational dudect-style timing harness.
//!
//! This binary measures two input classes for a scenario, interleaves the
//! measurements, and reports Welch's t statistic. It is **informational**:
//! shared CI machines are noisy, and a low t value is not a proof of constant
//! time. It complements ctgrind (branch checking) and Miri (UB checking).
//!
//! Run with `cargo run --release --bin pqcore-ct-timing` from
//! `verification/ct/`. Exit status is zero unless a scenario exceeds the
//! configured threshold, which is meant to invite investigation, not to
//! certify the code.

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use pqcore_ct::{eq_bytes, select_u8};
use pqcore_hash::Sha3_256;
use pqcore_mlkem::MlKem512;
use pqcore_types::Result;

const THRESHOLD: f64 = 10.0;
const SAMPLES: usize = 2000;

struct XorShift {
    state: u64,
}

impl XorShift {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        self.state ^= self.state.wrapping_shl(13);
        self.state ^= self.state.wrapping_shr(7);
        self.state ^= self.state.wrapping_shl(17);
        self.state
    }
}

fn mean(values: &[f64]) -> f64 {
    let sum: f64 = values.iter().sum();
    sum / f64_samples(values.len())
}

fn f64_samples(length: usize) -> f64 {
    u32::try_from(length).map(f64::from).unwrap_or(f64::MAX)
}

fn variance(values: &[f64]) -> f64 {
    let average = mean(values);
    let sum: f64 = values
        .iter()
        .map(|value| {
            let difference = *value - average;
            difference * difference
        })
        .sum();
    match values.len() {
        0 | 1 => 0.0,
        length => sum / f64_samples(length - 1),
    }
}

fn welch(left: &[f64], right: &[f64]) -> f64 {
    let denominator =
        (variance(left) / f64_samples(left.len()) + variance(right) / f64_samples(right.len()))
            .sqrt();
    if denominator == 0.0 {
        return 0.0;
    }
    (mean(left) - mean(right)) / denominator
}

fn measure(mut operation: impl FnMut(bool) -> u64) -> f64 {
    let mut generator = XorShift::new(0x9E37_79B9_7F4A_7C15);
    let mut left = Vec::with_capacity(SAMPLES);
    let mut right = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let class = (generator.next() & 1) == 1;
        let start = Instant::now();
        let value = operation(class);
        let elapsed = start.elapsed().as_nanos() as f64;
        black_box(value);
        if class {
            left.push(elapsed);
        } else {
            right.push(elapsed);
        }
    }
    welch(&left, &right)
}

fn primitive_scenario() -> f64 {
    let fixed = [0x5A_u8; 32];
    let mut other = [0x5A_u8; 32];
    other[31] = 0xA5;
    measure(|class| {
        let mut accumulator = 0_u8;
        for _ in 0..1000 {
            let right = if class { &fixed } else { &other };
            let equal = eq_bytes(black_box(&fixed), black_box(right));
            accumulator ^= select_u8(0_u8.wrapping_sub(u8::from(equal)), 0x11, 0x22);
        }
        u64::from(accumulator)
    })
}

fn hash_scenario() -> f64 {
    measure(|class| {
        let mut message = [0x21_u8; 32];
        if class {
            message[0] = 0x99;
        }
        let mut accumulator = 0_u8;
        for _ in 0..100 {
            let mut hasher = match Sha3_256::new() {
                Ok(hasher) => hasher,
                Err(_) => return 0,
            };
            if hasher.update(black_box(&message)).is_err() {
                return 0;
            }
            match hasher.digest() {
                Ok(digest) => accumulator ^= digest[0],
                Err(_) => return 0,
            }
        }
        u64::from(accumulator)
    })
}

fn decaps_scenario() -> Result<f64> {
    let (pk, dk) = MlKem512::keygen_derand(&[1_u8; 32], &[2_u8; 32])?;
    let (ct, _) = MlKem512::encaps_derand(&pk, &[3_u8; 32])?;
    let mut corrupted = [0_u8; 768];
    corrupted.copy_from_slice(ct.as_bytes());
    if let Some(first) = corrupted.first_mut() {
        *first ^= 0x01;
    }
    let invalid = pqcore_mlkem::MlKem512Ciphertext::from_bytes(&corrupted)?;
    Ok(measure(|class| {
        let ciphertext = if class { &ct } else { &invalid };
        match MlKem512::decaps(&dk, ciphertext) {
            Ok(shared) => u64::from(shared.as_secret_slice()[0]),
            Err(_) => 0,
        }
    }))
}

fn report(name: &str, statistic: f64) -> bool {
    let verdict = if statistic.abs() > THRESHOLD {
        "INVESTIGATE"
    } else {
        "informational-pass"
    };
    println!("timing: {name:<20} t={statistic:+.2} threshold=+/-{THRESHOLD:.0} {verdict}");
    statistic.abs() <= THRESHOLD
}

fn main() -> ExitCode {
    let mut ok = report("ct-primitives", primitive_scenario());
    ok &= report("sha3-256", hash_scenario());
    match decaps_scenario() {
        Ok(statistic) => ok &= report("mlkem-512-decaps", statistic),
        Err(_) => {
            println!("timing: mlkem-512-decaps could not be measured");
            ok = false;
        }
    }
    println!(
        "timing: informational only; a pass is not a constant-time proof (see docs/CT_REVIEW.md)"
    );
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
