//! Informational wall-clock benchmark for the three parameter sets.
//!
//! Run with `cargo bench -p pqcore-hqc`. The numbers are informational only;
//! nothing in CI gates on them and the host is shared.

use std::time::Instant;

use pqcore_hqc::{Hqc128, Hqc192, Hqc256};
use pqcore_types::Result;
use pqcore_types::traits::{Kem, Rbg};

/// Deterministic generator for the benchmark; not a cryptographic DRBG.
struct BenchRbg {
    state: u64,
}

impl BenchRbg {
    fn new(seed: u64) -> Self {
        Self { state: seed | 1 }
    }
}

impl Rbg for BenchRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for byte in out.iter_mut() {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *byte = u8::try_from((self.state >> 24) & 0xFF).unwrap_or(0);
        }
        Ok(())
    }
}

fn measure<M: Kem>(name: &str, seed: u64) -> Result<()> {
    let mut rbg = BenchRbg::new(seed);
    let start = Instant::now();
    let (ek, dk) = M::keygen(&mut rbg)?;
    let keygen = start.elapsed();
    let start = Instant::now();
    let (ciphertext, _shared) = M::encaps(&ek, &mut rbg)?;
    let encaps = start.elapsed();
    let start = Instant::now();
    let _decapsulated = M::decaps(&dk, &ciphertext)?;
    let decaps = start.elapsed();
    println!("{name}: keygen {keygen:?} encaps {encaps:?} decaps {decaps:?}");
    Ok(())
}

fn main() -> Result<()> {
    measure::<Hqc128>("HQC-128", 0x1234_5678)?;
    measure::<Hqc192>("HQC-192", 0x9ABC_DEF0)?;
    measure::<Hqc256>("HQC-256", 0x0FED_CBA9)?;
    Ok(())
}
