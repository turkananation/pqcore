//! Bit-identical differential tests against the portable LMS kernel.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects
)]

use pqcore_lms::kernel::{LmsKernel, PortableLmsKernel};
use pqcore_lms::params::{LmOtsParams, LmsHash};
use pqcore_lms_simd::SimdLmsKernel;

#[test]
fn chain_batches_are_identical() {
    for hash in LmsHash::ALL {
        for w in [1_u32, 2, 4, 8] {
            let params = LmOtsParams::new(hash, w);
            let n = params.n();
            let max = match w {
                1 => 1_u8,
                2 => 3,
                4 => 15,
                _ => 255,
            };
            let count = 7_usize;
            let mut input = vec![0_u8; count * n];
            for (index, byte) in input.iter_mut().enumerate() {
                *byte = u8::try_from((index * 37) % 251).unwrap_or(0);
            }
            let mut chains = vec![0_u16; count];
            let mut starts = vec![0_u8; count];
            let mut steps = vec![0_u8; count];
            for index in 0..count {
                chains[index] = u16::try_from(index).unwrap_or(0);
                starts[index] = u8::try_from(index % usize::from(max)).unwrap_or(0);
                steps[index] = max.saturating_sub(starts[index]).min(3);
            }
            let id = [0x5A_u8; 16];
            let mut portable_out = input.clone();
            let mut simd_out = input;
            PortableLmsKernel::new()
                .chain_batch(params, &id, 9, &chains, &starts, &steps, &mut portable_out)
                .expect("portable");
            SimdLmsKernel::new()
                .chain_batch(params, &id, 9, &chains, &starts, &steps, &mut simd_out)
                .expect("simd");
            assert_eq!(portable_out, simd_out, "{hash:?} w={w}");
        }
    }
}

#[test]
fn tree_hash_batches_are_identical() {
    for hash in LmsHash::ALL {
        let params = LmOtsParams::new(hash, 8);
        let n = params.n();
        let count = 5_usize;
        let mut children = vec![0_u8; count * 2 * n];
        for (index, byte) in children.iter_mut().enumerate() {
            *byte = u8::try_from(index % 249).unwrap_or(0);
        }
        let nodes: Vec<u32> = (0..count)
            .map(|i| u32::try_from(i + 3).unwrap_or(0))
            .collect();
        let mut domains = vec![0_u16; count];
        for (index, domain) in domains.iter_mut().enumerate() {
            *domain = if index % 2 == 0 { 0x8282 } else { 0x8383 };
        }
        let id = [0x11_u8; 16];
        let mut portable_out = vec![0_u8; count * n];
        let mut simd_out = vec![0_u8; count * n];
        PortableLmsKernel::new()
            .tree_hash_batch(params, &id, &nodes, &domains, &children, &mut portable_out)
            .expect("portable");
        SimdLmsKernel::new()
            .tree_hash_batch(params, &id, &nodes, &domains, &children, &mut simd_out)
            .expect("simd");
        assert_eq!(portable_out, simd_out, "{hash:?}");
    }
}
