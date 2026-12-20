//! Stack-usage probe for the HQC operations.
//!
//! Runs one operation on a thread with a caller-chosen stack size so the peak
//! usage can be measured by bisecting the smallest size that does not
//! overflow:
//!
//! ```text
//! cargo run --release --example stack_probe -- decaps 256 200
//! ```
//!
//! The three arguments are the operation (`keygen`, `encaps`, or `decaps`),
//! the parameter set (`128`, `192`, or `256`), and the thread stack size in
//! KiB. A too-small stack aborts the process; a large enough one prints `ok`.

use std::error::Error;
use std::result::Result as StdResult;

use pqcore_hqc::{Hqc128, Hqc192, Hqc256};
use pqcore_types::Result;
use pqcore_types::traits::{Kem, Rbg};

/// Deterministic generator for the probe; not a cryptographic DRBG.
struct ProbeRbg {
    state: u64,
}

impl Rbg for ProbeRbg {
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

fn run_level<M: Kem>(operation: &str, rbg: &mut impl Rbg) -> StdResult<(), Box<dyn Error>> {
    match operation {
        "keygen" => {
            let _ = M::keygen(rbg)?;
        }
        "encaps" => {
            let (ek, _dk) = M::keygen(rbg)?;
            let _ = M::encaps(&ek, rbg)?;
        }
        "decaps" => {
            let (ek, dk) = M::keygen(rbg)?;
            let (ciphertext, _shared) = M::encaps(&ek, rbg)?;
            let _ = M::decaps(&dk, &ciphertext)?;
        }
        other => return Err(format!("unknown operation {other}").into()),
    }
    Ok(())
}

fn run(operation: &str, level: &str) -> StdResult<(), Box<dyn Error>> {
    let mut rbg = ProbeRbg {
        state: 0x1234_5678_9ABC_DEF1,
    };
    match level {
        "128" => run_level::<Hqc128>(operation, &mut rbg),
        "192" => run_level::<Hqc192>(operation, &mut rbg),
        "256" => run_level::<Hqc256>(operation, &mut rbg),
        other => Err(format!("unknown parameter set {other}").into()),
    }
}

fn main() -> StdResult<(), Box<dyn Error>> {
    let mut arguments = std::env::args().skip(1);
    let operation = arguments.next().unwrap_or_default();
    let level = arguments.next().unwrap_or_default();
    let kib = arguments
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let bytes = kib.checked_mul(1024).ok_or("stack size overflow")?;
    let handle = std::thread::Builder::new()
        .stack_size(bytes)
        .spawn(move || run(&operation, &level).map_err(|error| error.to_string()))
        .map_err(|error| error.to_string())?;
    handle
        .join()
        .map_err(|_| "worker thread panicked".to_string())??;
    println!("ok");
    Ok(())
}
