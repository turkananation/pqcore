//! Deterministic wall-clock benchmark for the SLH-DSA kernel backends.
//!
//! Usage: `slhdsa_bench [portable|simd] [iterations] [case]`.
//!
//! `case` is one of `wots-sha2`, `tree-sha2`, `wots-shake`, `tree-shake`, or
//! empty for all four. With `iterations = 1` there is no warmup, so the same
//! command is suitable for Callgrind instruction counts.
//!
//! Wall-clock numbers are noisy and are not a side-channel claim.

use std::time::{Duration, Instant};

use pqcore_slhdsa::address::{Address, AddressType};
use pqcore_slhdsa::kernel::{PortableSlhDsaKernel, SlhDsaKernel, WotsChainBatch};
use pqcore_slhdsa::{SlhDsaParams, SlhDsaSha2_128f, SlhDsaShake128f};
use pqcore_slhdsa_simd::SimdSlhDsaKernel;

const CHAINS: usize = 128;
const WARMUP: usize = 3;

struct Lcg(u32);

impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }

    fn byte(&mut self) -> u8 {
        u8::try_from(self.next() & 0xFF).unwrap_or(0)
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.byte()).collect()
    }
}

fn median(samples: &mut [Duration]) -> Duration {
    samples.sort();
    samples
        .get(samples.len().wrapping_div(2))
        .copied()
        .unwrap_or_default()
}

fn measure(iterations: usize, mut run: impl FnMut()) -> Duration {
    let warmup = if iterations > 1 { WARMUP } else { 0 };
    for _ in 0..warmup {
        run();
    }
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        run();
        samples.push(start.elapsed());
    }
    median(&mut samples)
}

fn wots_case<P: SlhDsaParams>(kernel: &impl SlhDsaKernel, iterations: usize) -> Duration {
    let n = P::N;
    let mut lcg = Lcg(7);
    let inputs = lcg.bytes(CHAINS.wrapping_mul(n));
    let pk_seed = lcg.bytes(n);
    let chains: Vec<u32> = (0..CHAINS)
        .map(|index| u32::try_from(index).unwrap_or(0))
        .collect();
    let starts: Vec<u32> = (0..CHAINS)
        .map(|index| u32::try_from(index % 4).unwrap_or(0))
        .collect();
    // start + steps < w = 16 for every chain.
    let steps: Vec<u32> = (0..CHAINS)
        .map(|index| u32::try_from(1_usize.wrapping_add(index % 12)).unwrap_or(0))
        .collect();
    let mut address = Address::new();
    address.set_type_and_clear(AddressType::WotsHash);
    address.set_key_pair(1);
    let mut outputs = vec![0_u8; inputs.len()];
    measure(iterations, || {
        let _ = kernel.wots_chain_batch::<P>(
            &pk_seed,
            &address,
            &mut WotsChainBatch {
                inputs: &inputs,
                chains: &chains,
                starts: &starts,
                steps: &steps,
                outputs: &mut outputs,
            },
        );
    })
}

fn tree_case<P: SlhDsaParams>(kernel: &impl SlhDsaKernel, iterations: usize) -> Duration {
    let n = P::N;
    let mut lcg = Lcg(11);
    let count = CHAINS;
    let left = lcg.bytes(count.wrapping_mul(n));
    let right = lcg.bytes(count.wrapping_mul(n));
    let pk_seed = lcg.bytes(n);
    let addresses: Vec<Address> = (0..count)
        .map(|index| {
            let mut address = Address::new();
            address.set_type_and_clear(AddressType::Tree);
            address.set_tree_height(u32::try_from(index.wrapping_add(1)).unwrap_or(0));
            address.set_tree_index(u32::try_from(index).unwrap_or(0));
            address
        })
        .collect();
    let mut outputs = vec![0_u8; left.len()];
    measure(iterations, || {
        let _ = kernel.tree_hash_batch::<P>(&left, &right, &pk_seed, &addresses, &mut outputs);
    })
}

fn main() {
    let backend = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "portable".to_owned());
    let iterations = std::env::args()
        .nth(2)
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(31);
    let filter = std::env::args().nth(3).unwrap_or_default();
    let simd = backend == "simd";

    macro_rules! run_case {
        ($name:expr, $call:ident, $parameter:ty) => {
            if filter.is_empty() || filter == $name {
                let duration = if simd {
                    $call::<$parameter>(&SimdSlhDsaKernel::new(), iterations)
                } else {
                    $call::<$parameter>(&PortableSlhDsaKernel::new(), iterations)
                };
                println!("{:<20} {:<8} {:?}", $name, backend, duration);
            }
        };
    }

    run_case!("wots-sha2", wots_case, SlhDsaSha2_128f);
    run_case!("tree-sha2", tree_case, SlhDsaSha2_128f);
    run_case!("wots-shake", wots_case, SlhDsaShake128f);
    run_case!("tree-shake", tree_case, SlhDsaShake128f);
}
