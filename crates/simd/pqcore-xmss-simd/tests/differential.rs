//! Bit-identical differential tests against the portable XMSS kernel.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects
)]

use pqcore_xmss::address::{Address, AddressType};
use pqcore_xmss::kernel::{PortableXmssKernel, XmssKernel};
use pqcore_xmss::params::XmssHash;
use pqcore_xmss_simd::SimdXmssKernel;

#[test]
fn chain_batches_are_identical() {
    for hash in XmssHash::ALL {
        let n = hash.n();
        let count = 6_usize;
        let mut input = vec![0_u8; count * n];
        for (index, byte) in input.iter_mut().enumerate() {
            *byte = u8::try_from((index * 29) % 251).unwrap_or(0);
        }
        let starts: Vec<u32> = (0..count)
            .map(|i| u32::try_from(i % 8).unwrap_or(0))
            .collect();
        let steps: Vec<u32> = (0..count)
            .map(|i| {
                15_u32
                    .saturating_sub(u32::try_from(i % 8).unwrap_or(0))
                    .min(4)
            })
            .collect();
        let mut address = Address::new();
        address.set_type(AddressType::Ots);
        address.set_ots_address(7);
        let seed = [0x33_u8; 32];
        let mut portable_out = input.clone();
        let mut simd_out = input;
        PortableXmssKernel::new()
            .chain_batch(
                hash,
                address,
                &seed[..n],
                &starts,
                &steps,
                &mut portable_out,
            )
            .expect("portable");
        SimdXmssKernel::new()
            .chain_batch(hash, address, &seed[..n], &starts, &steps, &mut simd_out)
            .expect("simd");
        assert_eq!(portable_out, simd_out, "{hash:?}");
    }
}

#[test]
fn tree_and_ltree_batches_are_identical() {
    for hash in XmssHash::ALL {
        let n = hash.n();
        let count = 5_usize;
        let left = vec![0x11_u8; count * n];
        let right = vec![0x22_u8; count * n];
        let seed = [0x44_u8; 32];
        let mut address = Address::new();
        address.set_type(AddressType::HashTree);
        address.set_tree_height(2);
        address.set_tree_index(3);
        let mut portable_out = vec![0_u8; count * n];
        let mut simd_out = vec![0_u8; count * n];
        PortableXmssKernel::new()
            .tree_hash_batch(hash, address, &left, &right, &seed[..n], &mut portable_out)
            .expect("portable");
        SimdXmssKernel::new()
            .tree_hash_batch(hash, address, &left, &right, &seed[..n], &mut simd_out)
            .expect("simd");
        assert_eq!(portable_out, simd_out, "{hash:?}");
        let mut portable_out = vec![0_u8; count * n];
        let mut simd_out = vec![0_u8; count * n];
        PortableXmssKernel::new()
            .ltree_batch(hash, address, &left, &right, &seed[..n], &mut portable_out)
            .expect("portable");
        SimdXmssKernel::new()
            .ltree_batch(hash, address, &left, &right, &seed[..n], &mut simd_out)
            .expect("simd");
        assert_eq!(portable_out, simd_out, "{hash:?}");
    }
}
