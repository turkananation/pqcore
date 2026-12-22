//! Kani harnesses for bounded SLH-DSA properties.
//!
//! Full FIPS 205 correctness, signature unforgeability, collision resistance,
//! and side-channel freedom are outside what a bounded model checker can
//! establish and are not attempted. The harnesses below check encoding
//! bounds, WOTS+ digit ranges and checksums, address layout, and early
//! rejection of invalid lengths, positions, and indices using a null hash
//! kernel.

use pqcore_types::Result;
use pqcore_types::error::ErrorCode;

use crate::address::{ADDRESS_BYTES, Address, AddressType, COMPRESSED_ADDRESS_BYTES};
use crate::engine;
use crate::fors;
use crate::ht;
use crate::kernel::{SlhDsaKernel, WotsChainBatch};
use crate::params::{
    SlhDsaParams, SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s,
    SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f,
    SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
};
use crate::util::{MAX_WOTS_LEN, base2b, ceil_div, low_mask, to_bytes, to_u64};
use crate::wots;
use crate::xmss;

/// Hash kernel that succeeds without performing cryptography.
///
/// Used only to reach the bounded validation, encoding, and early-rejection
/// paths of the SLH-DSA code; hash correctness is covered by the ACVP corpus.
struct NullKernel;

impl SlhDsaKernel for NullKernel {
    fn f<P: SlhDsaParams>(
        &self,
        _pk_seed: &[u8],
        _address: &Address,
        _message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        out.fill(0);
        Ok(())
    }

    fn h<P: SlhDsaParams>(
        &self,
        _pk_seed: &[u8],
        _address: &Address,
        _message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        out.fill(0);
        Ok(())
    }

    fn t<P: SlhDsaParams>(
        &self,
        _pk_seed: &[u8],
        _address: &Address,
        _message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        out.fill(0);
        Ok(())
    }

    fn prf<P: SlhDsaParams>(
        &self,
        _pk_seed: &[u8],
        _sk_seed: &[u8],
        _address: &Address,
        out: &mut [u8],
    ) -> Result<()> {
        out.fill(0);
        Ok(())
    }

    fn prf_msg<P: SlhDsaParams>(
        &self,
        _sk_prf: &[u8],
        _opt_rand: &[u8],
        _message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        out.fill(0);
        Ok(())
    }

    fn h_msg<P: SlhDsaParams>(
        &self,
        _randomizer: &[u8],
        _pk_seed: &[u8],
        _pk_root: &[u8],
        _message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        out.fill(0);
        Ok(())
    }

    fn wots_chain_batch<P: SlhDsaParams>(
        &self,
        _pk_seed: &[u8],
        _address: &Address,
        batch: &mut WotsChainBatch<'_>,
    ) -> Result<()> {
        batch.outputs.fill(0);
        Ok(())
    }

    fn tree_hash_batch<P: SlhDsaParams>(
        &self,
        _left: &[u8],
        _right: &[u8],
        _pk_seed: &[u8],
        _addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        outputs.fill(0);
        Ok(())
    }

    fn fors_leaf_batch<P: SlhDsaParams>(
        &self,
        _secrets: &[u8],
        _pk_seed: &[u8],
        _addresses: &[Address],
        outputs: &mut [u8],
    ) -> Result<()> {
        outputs.fill(0);
        Ok(())
    }
}

// REQ: PQC-ALG-005
#[kani::proof]
#[kani::unwind(68)]
fn base2b_digits_fit_the_bit_width() {
    let input: [u8; 8] = kani::any();
    // Every supported bit width is checked, one concrete width at a time so
    // the checker's loop bounds stay concrete.
    for bits in 1_usize..=8 {
        let count = 64 / bits;
        let mut digits = [0_u32; 64];
        let slice = digits.get_mut(..count).unwrap_or(&mut []);
        assert!(base2b(&input, bits, &mut *slice));
        let limit = 1_u32
            .checked_shl(u32::try_from(bits).unwrap_or(0))
            .unwrap_or(0);
        for digit in slice.iter() {
            assert!(*digit < limit);
        }
    }
}

// REQ: PQC-ALG-005
#[kani::proof]
fn base2b_nibbles_match_input_bytes() {
    let input: [u8; 16] = kani::any();
    let mut digits = [0_u32; 32];
    assert!(base2b(&input, 4, &mut digits));
    for (pair, byte) in digits.chunks_exact(2).zip(input.iter()) {
        assert_eq!(pair.first().copied(), Some(u32::from(*byte >> 4)));
        assert_eq!(pair.get(1).copied(), Some(u32::from(*byte & 0x0F)));
    }
}

// REQ: PQC-ALG-005
#[kani::proof]
#[kani::unwind(4)]
fn base2b_rejects_invalid_bit_widths_and_short_input() {
    let input: [u8; 2] = kani::any();
    let bits: usize = kani::any();
    let mut digits = [0_u32; 2];
    if bits == 0 || bits > 16 {
        assert!(!base2b(&input, bits, &mut digits));
    }
    if bits > 8 && bits <= 16 {
        // Two input bytes yield at most 16 bits, fewer than two `bits`-wide
        // digits when bits > 8.
        assert!(!base2b(&input, bits, &mut digits));
    }
}

// REQ: PQC-ALG-005
#[kani::proof]
fn low_mask_is_well_defined() {
    let bits: usize = kani::any();
    kani::assume(bits <= 64);
    let mask = low_mask(bits);
    if bits == 0 {
        assert_eq!(mask, 0);
    } else if bits == 64 {
        assert_eq!(mask, u64::MAX);
    } else {
        let expected = 1_u64
            .checked_shl(u32::try_from(bits).unwrap_or(0))
            .unwrap_or(0)
            .wrapping_sub(1);
        assert_eq!(mask, expected);
    }
}

// REQ: PQC-ALG-005
#[kani::proof]
#[kani::unwind(10)]
fn to_bytes_writes_low_bytes_big_endian() {
    let value: u64 = kani::any();
    let width: usize = kani::any();
    kani::assume(width >= 1 && width <= 8);
    let mut out = [0_u8; 8];
    let Some(target) = out.get_mut(..width) else {
        return;
    };
    to_bytes(value, target);
    for (index, byte) in out.iter().take(width).enumerate() {
        let shift = width.wrapping_sub(1).wrapping_sub(index).wrapping_mul(8);
        let expected = value
            .checked_shr(u32::try_from(shift).unwrap_or(0))
            .unwrap_or(0)
            & 0xFF;
        assert_eq!(u64::from(*byte), expected);
    }
    let decoded = to_u64(out.get(..width).unwrap_or(&[]));
    assert_eq!(decoded, value & low_mask(width.wrapping_mul(8)));
}

// REQ: PQC-ALG-005
#[kani::proof]
fn ceil_div_rounds_up_without_overflow() {
    let value: usize = kani::any();
    let divisor: usize = kani::any();
    kani::assume(value <= 4096 && divisor >= 1 && divisor <= 128);
    let quotient = value / divisor;
    let result = ceil_div(value, divisor);
    assert!(result == quotient || result == quotient + 1);
    assert!(result.wrapping_mul(divisor) >= value);
    assert!(value == 0 || result.wrapping_sub(1).wrapping_mul(divisor) < value);
}

// REQ: PQC-ALG-005
#[kani::proof]
fn address_compressed_matches_fips_205_layout() {
    let bytes: [u8; ADDRESS_BYTES] = kani::any();
    let compressed = Address::from_bytes(bytes).compressed();
    assert_eq!(compressed.len(), COMPRESSED_ADDRESS_BYTES);
    assert_eq!(compressed.get(0..1), bytes.get(3..4));
    assert_eq!(compressed.get(1..9), bytes.get(8..16));
    assert_eq!(compressed.get(9..10), bytes.get(19..20));
    assert_eq!(compressed.get(10..22), bytes.get(20..32));
}

// REQ: PQC-ALG-005
#[kani::proof]
fn address_field_roundtrip_and_type_change_clears_tail() {
    let layer: u32 = kani::any();
    let tree: u64 = kani::any();
    let key_pair: u32 = kani::any();
    let chain: u32 = kani::any();
    let hash: u32 = kani::any();
    let kind: u8 = kani::any();
    kani::assume(kind <= 6);
    let address_type = match kind {
        0 => AddressType::WotsHash,
        1 => AddressType::WotsPk,
        2 => AddressType::Tree,
        3 => AddressType::ForsTree,
        4 => AddressType::ForsRoots,
        5 => AddressType::WotsPrf,
        _ => AddressType::ForsPrf,
    };
    let mut address = Address::new();
    address.set_layer(layer);
    address.set_tree(tree);
    address.set_type_and_clear(address_type);
    address.set_key_pair(key_pair);
    address.set_chain(chain);
    address.set_hash(hash);
    assert_eq!(address.key_pair(), key_pair);

    let raw = address.as_bytes();
    assert_eq!(raw.get(0..4), Some(&layer.to_be_bytes()[..]));
    let mut expected_tree = [0_u8; 12];
    if let Some(target) = expected_tree.get_mut(4..12) {
        target.copy_from_slice(&tree.to_be_bytes());
    }
    assert_eq!(raw.get(4..16), Some(&expected_tree[..]));
    assert_eq!(
        raw.get(16..20),
        Some(&address_type.value().to_be_bytes()[..])
    );
    assert_eq!(raw.get(20..24), Some(&key_pair.to_be_bytes()[..]));
    assert_eq!(raw.get(24..28), Some(&chain.to_be_bytes()[..]));
    assert_eq!(raw.get(28..32), Some(&hash.to_be_bytes()[..]));

    address.set_type_and_clear(AddressType::Tree);
    assert_eq!(address.key_pair(), 0);
    assert_eq!(address.as_bytes().get(20..32), Some(&[0_u8; 12][..]));
}

// REQ: PQC-ALG-005
#[kani::proof]
#[kani::unwind(40)]
fn wots_message_digits_fit_and_encode_checksum() {
    let message: [u8; 16] = kani::any();
    let mut digits = [0_u32; MAX_WOTS_LEN];
    assert_eq!(
        wots::message_digits::<SlhDsaSha2_128s>(
            &message,
            digits.get_mut(..SlhDsaSha2_128s::LEN).unwrap_or(&mut []),
        ),
        Ok(())
    );
    let Some(all) = digits.get(..SlhDsaSha2_128s::LEN) else {
        return;
    };
    for digit in all {
        assert!(*digit < 16);
    }
    let Some((head, tail)) = all.split_at_checked(32) else {
        return;
    };
    for (pair, byte) in head.chunks_exact(2).zip(message.iter()) {
        assert_eq!(pair.first().copied(), Some(u32::from(*byte >> 4)));
        assert_eq!(pair.get(1).copied(), Some(u32::from(*byte & 0x0F)));
    }
    let mut checksum = 0_u32;
    for digit in head {
        checksum = checksum.wrapping_add(15_u32.wrapping_sub(*digit));
    }
    let encoded = checksum.wrapping_shl(4) & 0xFFFF;
    let expected = [
        (encoded >> 12) & 0x0F,
        (encoded >> 8) & 0x0F,
        (encoded >> 4) & 0x0F,
    ];
    assert_eq!(tail, &expected[..]);
}

// REQ: PQC-ALG-005
#[kani::proof]
fn wots_chain_rejects_out_of_range_positions() {
    let kernel = NullKernel;
    let input = [1_u8; 16];
    let seed = [2_u8; 16];
    let address = Address::new();
    let start: u32 = kani::any();
    let steps: u32 = kani::any();
    let w = wots::winternitz::<SlhDsaSha2_128s>();
    let invalid = match start.checked_add(steps) {
        None => true,
        Some(end) => end >= w,
    };
    kani::assume(invalid);
    let mut out = [0_u8; 16];
    let result =
        wots::chain::<SlhDsaSha2_128s, _>(&kernel, &input, start, steps, &seed, &address, &mut out);
    assert_eq!(
        result.err().map(|error| error.code()),
        Some(ErrorCode::OutOfRange)
    );
}

// REQ: PQC-ALG-005
#[kani::proof]
#[kani::unwind(18)]
fn wots_chain_bounded_steps_succeed() {
    let kernel = NullKernel;
    let input = [1_u8; 16];
    let seed = [2_u8; 16];
    let address = Address::new();
    let start: u32 = kani::any();
    let steps: u32 = kani::any();
    kani::assume(start < 15);
    kani::assume(steps <= 1);
    kani::assume(match start.checked_add(steps) {
        Some(end) => end < 15,
        None => false,
    });
    let mut out = [0_u8; 16];
    let result =
        wots::chain::<SlhDsaSha2_128s, _>(&kernel, &input, start, steps, &seed, &address, &mut out);
    assert!(result.is_ok());
    if steps == 0 {
        assert_eq!(out, input);
    } else {
        assert_eq!(out, [0_u8; 16]);
    }
}

// REQ: PQC-ALG-005
#[kani::proof]
fn xmss_sign_rejects_out_of_range_leaf() {
    let kernel = NullKernel;
    let message = [3_u8; 16];
    let seed = [4_u8; 16];
    let address = Address::new();
    let leaf_count = 1_u32
        .checked_shl(u32::try_from(SlhDsaSha2_128s::H_PRIME).unwrap_or(0))
        .unwrap_or(0);
    // Concrete boundary value: the checker prunes the auth-path loops
    // statically instead of unwinding them behind a symbolic branch.
    let leaf_index = leaf_count;
    let mut out = [0_u8; 704];
    let result = xmss::sign::<SlhDsaSha2_128s, _>(
        &kernel, &message, &seed, leaf_index, &seed, &address, &mut out,
    );
    assert_eq!(
        result.err().map(|error| error.code()),
        Some(ErrorCode::OutOfRange)
    );
}

// REQ: PQC-ALG-005
#[kani::proof]
fn fors_node_rejects_height_above_max() {
    let kernel = NullKernel;
    let seed = [5_u8; 16];
    let address = Address::new();
    let index: u32 = kani::any();
    let height = u32::try_from(SlhDsaSha2_128f::A)
        .unwrap_or(0)
        .wrapping_add(1);
    let mut out = [0_u8; 16];
    let result =
        fors::node::<SlhDsaSha2_128f, _>(&kernel, &seed, index, height, &seed, &address, &mut out);
    assert_eq!(
        result.err().map(|error| error.code()),
        Some(ErrorCode::OutOfRange)
    );
}

// REQ: PQC-ALG-005
#[kani::proof]
fn fors_node_rejects_index_outside_tree_count() {
    // At `height == A` the per-tree count is one, so the bound is exactly `K`.
    // Both values are concrete: the checker can then prune the recursive tree
    // walk statically instead of unwinding it behind a symbolic branch.
    let kernel = NullKernel;
    let seed = [5_u8; 16];
    let address = Address::new();
    let index = u32::try_from(SlhDsaSha2_128f::K).unwrap_or(0);
    let height = u32::try_from(SlhDsaSha2_128f::A).unwrap_or(0);
    let mut out = [0_u8; 16];
    let result =
        fors::node::<SlhDsaSha2_128f, _>(&kernel, &seed, index, height, &seed, &address, &mut out);
    assert_eq!(
        result.err().map(|error| error.code()),
        Some(ErrorCode::OutOfRange)
    );
}

// REQ: PQC-ALG-005
#[kani::proof]
fn fors_leaf_node_succeeds() {
    let kernel = NullKernel;
    let seed = [5_u8; 16];
    let address = Address::new();
    let mut out = [0_u8; 16];
    let result = fors::node::<SlhDsaSha2_128f, _>(&kernel, &seed, 0, 0, &seed, &address, &mut out);
    assert!(result.is_ok());
}

// REQ: PQC-ALG-005
#[kani::proof]
fn hypertree_verify_rejects_wrong_signature_length() {
    let kernel = NullKernel;
    let message = [6_u8; 16];
    let pk_seed = [7_u8; 16];
    let pk_root = [8_u8; 16];
    let signature = [0_u8; 4];
    let result =
        ht::verify::<SlhDsaSha2_128s, _>(&kernel, &message, &signature, &pk_seed, 0, 0, &pk_root);
    assert_eq!(
        result.err().map(|error| error.code()),
        Some(ErrorCode::InvalidLength)
    );
}

// REQ: PQC-ALG-005
#[kani::proof]
fn keygen_rejects_wrong_entropy_length() {
    let kernel = NullKernel;
    let xi = [0_u8; 47];
    let mut public_key = [0_u8; 32];
    let mut secret_key = [0_u8; 64];
    let result =
        engine::keygen::<SlhDsaSha2_128s, _>(&kernel, &xi, &mut public_key, &mut secret_key);
    assert_eq!(
        result.err().map(|error| error.code()),
        Some(ErrorCode::InvalidLength)
    );
}

fn check_parameter_set<P: SlhDsaParams>() {
    assert_eq!(P::H, P::D.wrapping_mul(P::H_PRIME));
    assert_eq!(P::LEN, P::N.wrapping_mul(2).wrapping_add(3));
    assert_eq!(P::PUBLIC_KEY_BYTES, P::N.wrapping_mul(2));
    assert_eq!(P::SECRET_KEY_BYTES, P::N.wrapping_mul(4));
    assert!(P::N == 16 || P::N == 24 || P::N == 32);
    assert!(P::M >= 30 && P::M <= crate::util::MAX_DIGEST);
    assert_eq!(wots::winternitz::<P>(), 16);
    assert_eq!(fors::tree_size::<P>(), 1_u32 << P::A);
    assert_eq!(
        fors::message_bytes::<P>(),
        ceil_div(P::K.wrapping_mul(P::A), 8)
    );
    let expected_signature = P::N.wrapping_mul(
        1_usize
            .wrapping_add(P::K.wrapping_mul(P::A.wrapping_add(1)))
            .wrapping_add(P::H)
            .wrapping_add(P::D.wrapping_mul(P::LEN)),
    );
    assert_eq!(engine::signature_bytes::<P>(), Some(expected_signature));
}

// REQ: PQC-ALG-005
#[kani::proof]
fn parameter_derivations_match_fips_205() {
    check_parameter_set::<SlhDsaSha2_128s>();
    check_parameter_set::<SlhDsaSha2_128f>();
    check_parameter_set::<SlhDsaSha2_192s>();
    check_parameter_set::<SlhDsaSha2_192f>();
    check_parameter_set::<SlhDsaSha2_256s>();
    check_parameter_set::<SlhDsaSha2_256f>();
    check_parameter_set::<SlhDsaShake128s>();
    check_parameter_set::<SlhDsaShake128f>();
    check_parameter_set::<SlhDsaShake192s>();
    check_parameter_set::<SlhDsaShake192f>();
    check_parameter_set::<SlhDsaShake256s>();
    check_parameter_set::<SlhDsaShake256f>();
}
