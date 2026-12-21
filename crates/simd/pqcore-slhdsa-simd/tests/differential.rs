//! Bit-identical differential tests: lane-structured backend vs portable.

use pqcore_slhdsa::address::{Address, AddressType};
use pqcore_slhdsa::kernel::{PortableSlhDsaKernel, SlhDsaKernel, WotsChainBatch};
use pqcore_slhdsa::{
    SlhDsaParams, SlhDsaSha2_128f, SlhDsaSha2_192f, SlhDsaSha2_256f, SlhDsaShake128f,
    SlhDsaShake192f, SlhDsaShake256f,
};
use pqcore_slhdsa_simd::{LANES, SimdSlhDsaKernel};
use pqcore_types::Result;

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

fn address() -> Address {
    let mut address = Address::new();
    address.set_layer(1);
    address.set_tree(0x0102_0304);
    address.set_type_and_clear(AddressType::WotsHash);
    address.set_key_pair(3);
    address
}

fn check_hash<P: SlhDsaParams>(lcg: &mut Lcg, address: &Address) -> Result<()> {
    let portable = PortableSlhDsaKernel::new();
    let simd = SimdSlhDsaKernel::new();
    let n = P::N;
    let pk_seed = lcg.bytes(n);
    let secret = lcg.bytes(n);
    let message = lcg.bytes(n);
    let pair = lcg.bytes(n.wrapping_mul(2));
    let wide = lcg.bytes(n.wrapping_mul(3));
    let mut left = vec![0_u8; n];
    let mut right = vec![0_u8; n];
    portable.f::<P>(&pk_seed, address, &message, &mut left)?;
    simd.f::<P>(&pk_seed, address, &message, &mut right)?;
    assert_eq!(left, right);
    portable.h::<P>(&pk_seed, address, &pair, &mut left)?;
    simd.h::<P>(&pk_seed, address, &pair, &mut right)?;
    assert_eq!(left, right);
    portable.t::<P>(&pk_seed, address, &wide, &mut left)?;
    simd.t::<P>(&pk_seed, address, &wide, &mut right)?;
    assert_eq!(left, right);
    portable.prf::<P>(&pk_seed, &secret, address, &mut left)?;
    simd.prf::<P>(&pk_seed, &secret, address, &mut right)?;
    assert_eq!(left, right);
    portable.prf_msg::<P>(&secret, &pk_seed, &[&message], &mut left)?;
    simd.prf_msg::<P>(&secret, &pk_seed, &[&message], &mut right)?;
    assert_eq!(left, right);
    let mut digest_left = vec![0_u8; P::M];
    let mut digest_right = vec![0_u8; P::M];
    portable.h_msg::<P>(
        &secret,
        &pk_seed,
        &message,
        &[&message, &pair],
        &mut digest_left,
    )?;
    simd.h_msg::<P>(
        &secret,
        &pk_seed,
        &message,
        &[&message, &pair],
        &mut digest_right,
    )?;
    assert_eq!(digest_left, digest_right);
    Ok(())
}

fn check_wots<P: SlhDsaParams>(lcg: &mut Lcg, pk_seed: &[u8], address: &Address) -> Result<()> {
    let portable = PortableSlhDsaKernel::new();
    let simd = SimdSlhDsaKernel::new();
    let n = P::N;
    let count = LANES.wrapping_add(1);
    let inputs = lcg.bytes(count.wrapping_mul(n));
    let mut chains = Vec::new();
    let mut starts = Vec::new();
    let mut steps = Vec::new();
    for index in 0..count {
        chains.push(u32::try_from(index).unwrap_or(0));
        starts.push(u32::try_from(index.checked_rem(4).unwrap_or(0)).unwrap_or(0));
        steps.push(u32::try_from(index.checked_rem(5).unwrap_or(0).wrapping_add(1)).unwrap_or(0));
    }
    let mut batched_portable = vec![0_u8; inputs.len()];
    let mut batched_simd = vec![0_u8; inputs.len()];
    portable.wots_chain_batch::<P>(
        pk_seed,
        address,
        &mut WotsChainBatch {
            inputs: &inputs,
            chains: &chains,
            starts: &starts,
            steps: &steps,
            outputs: &mut batched_portable,
        },
    )?;
    simd.wots_chain_batch::<P>(
        pk_seed,
        address,
        &mut WotsChainBatch {
            inputs: &inputs,
            chains: &chains,
            starts: &starts,
            steps: &steps,
            outputs: &mut batched_simd,
        },
    )?;
    assert_eq!(batched_portable, batched_simd);
    Ok(())
}

fn check_tree<P: SlhDsaParams>(lcg: &mut Lcg, pk_seed: &[u8]) -> Result<()> {
    let portable = PortableSlhDsaKernel::new();
    let simd = SimdSlhDsaKernel::new();
    let n = P::N;
    let count = LANES.wrapping_add(1);
    let left_nodes = lcg.bytes(count.wrapping_mul(n));
    let right_nodes = lcg.bytes(count.wrapping_mul(n));
    let mut tree_addresses = Vec::new();
    for index in 0..count {
        let mut node = Address::new();
        node.set_type_and_clear(AddressType::Tree);
        node.set_tree_height(u32::try_from(index.wrapping_add(1)).unwrap_or(0));
        node.set_tree_index(u32::try_from(index).unwrap_or(0));
        tree_addresses.push(node);
    }
    let mut nodes_portable = vec![0_u8; left_nodes.len()];
    let mut nodes_simd = vec![0_u8; left_nodes.len()];
    portable.tree_hash_batch::<P>(
        &left_nodes,
        &right_nodes,
        pk_seed,
        &tree_addresses,
        &mut nodes_portable,
    )?;
    simd.tree_hash_batch::<P>(
        &left_nodes,
        &right_nodes,
        pk_seed,
        &tree_addresses,
        &mut nodes_simd,
    )?;
    assert_eq!(nodes_portable, nodes_simd);
    Ok(())
}

fn check_fors<P: SlhDsaParams>(lcg: &mut Lcg, pk_seed: &[u8]) -> Result<()> {
    let portable = PortableSlhDsaKernel::new();
    let simd = SimdSlhDsaKernel::new();
    let n = P::N;
    let count = LANES.wrapping_add(1);
    let secrets = lcg.bytes(count.wrapping_mul(n));
    let mut fors_addresses = Vec::new();
    for index in 0..count {
        let mut leaf = Address::new();
        leaf.set_type_and_clear(AddressType::ForsTree);
        leaf.set_key_pair(2);
        leaf.set_tree_height(0);
        leaf.set_tree_index(u32::try_from(index).unwrap_or(0));
        fors_addresses.push(leaf);
    }
    let mut leaves_portable = vec![0_u8; secrets.len()];
    let mut leaves_simd = vec![0_u8; secrets.len()];
    portable.fors_leaf_batch::<P>(&secrets, pk_seed, &fors_addresses, &mut leaves_portable)?;
    simd.fors_leaf_batch::<P>(&secrets, pk_seed, &fors_addresses, &mut leaves_simd)?;
    assert_eq!(leaves_portable, leaves_simd);
    Ok(())
}

fn check<P: SlhDsaParams>() -> Result<()> {
    let mut lcg = Lcg(0x51D5_A123);
    let address = address();
    let pk_seed = lcg.bytes(P::N);
    check_hash::<P>(&mut lcg, &address)?;
    check_wots::<P>(&mut lcg, &pk_seed, &address)?;
    check_tree::<P>(&mut lcg, &pk_seed)?;
    check_fors::<P>(&mut lcg, &pk_seed)?;
    Ok(())
}

#[test]
fn differential_128_sha2() -> Result<()> {
    check::<SlhDsaSha2_128f>()
}

#[test]
fn differential_128_shake() -> Result<()> {
    check::<SlhDsaShake128f>()
}

#[test]
fn differential_192_sha2() -> Result<()> {
    check::<SlhDsaSha2_192f>()
}

#[test]
fn differential_192_shake() -> Result<()> {
    check::<SlhDsaShake192f>()
}

#[test]
fn differential_256_sha2() -> Result<()> {
    check::<SlhDsaSha2_256f>()
}

#[test]
fn differential_256_shake() -> Result<()> {
    check::<SlhDsaShake256f>()
}
