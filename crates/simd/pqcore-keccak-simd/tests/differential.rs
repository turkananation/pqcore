//! Differential tests for the multi-buffer Keccak backend.
//!
//! Every entry point is compared against the scalar permutation in
//! `pqcore_hash::keccak_f1600` for edge states and a deterministic
//! pseudo-random corpus.

use pqcore_hash::KeccakKernel;
use pqcore_hash::keccak::{State, keccak_f1600};
use pqcore_keccak_simd::SimdKeccakKernel;
use pqcore_types::Result;

fn xorshift(value: &mut u64) -> u64 {
    let mut state = *value;
    state ^= state.wrapping_shl(13);
    state ^= state.wrapping_shr(7);
    state ^= state.wrapping_shl(17);
    *value = state;
    state
}

fn edge_states() -> Vec<State> {
    let mut states = Vec::new();
    states.push([0_u64; 25]);
    states.push([u64::MAX; 25]);
    states.push(core::array::from_fn(|index| {
        u64::try_from(index.wrapping_add(1))
            .unwrap_or(0)
            .wrapping_mul(0x0102_0304_0506_0708)
    }));
    states.push(core::array::from_fn(|index| {
        if index.wrapping_rem(2) == 0 {
            u64::MAX
        } else {
            0
        }
    }));
    states.push(core::array::from_fn(|index| {
        1_u64
            .checked_shl(u32::try_from(index).unwrap_or(0))
            .unwrap_or(0)
    }));
    states.push(core::array::from_fn(|index| {
        1_u64
            .checked_shl(u32::try_from(index.wrapping_mul(2).wrapping_rem(32)).unwrap_or(0))
            .unwrap_or(0)
    }));
    states
}

fn random_states(count: usize, seed: u64) -> Vec<State> {
    let mut state = seed;
    let mut states = Vec::with_capacity(count);
    for _ in 0..count {
        states.push(core::array::from_fn(|_| xorshift(&mut state)));
    }
    states
}

fn check(states: &[State]) -> Result<()> {
    let kernel = SimdKeccakKernel::new();

    let mut input = states.to_vec();
    while !input.len().is_multiple_of(4) {
        input.push([0_u64; 25]);
    }

    let mut expected = input.clone();
    for state in expected.iter_mut() {
        keccak_f1600(state);
    }

    let mut single = input.clone();
    for state in single.iter_mut() {
        kernel.permute(state)?;
    }
    assert_eq!(single, expected);

    let mut paired = input.clone();
    for pair in paired.as_chunks_mut::<2>().0 {
        let [first, second] = pair;
        kernel.permute_x2([first, second])?;
    }
    assert_eq!(paired, expected);

    let mut quad = input;
    for group in quad.as_chunks_mut::<4>().0 {
        let [first, second, third, fourth] = group;
        kernel.permute_x4([first, second, third, fourth])?;
    }
    assert_eq!(quad, expected);
    Ok(())
}

// REQ: PQC-ALG-006
#[test]
fn edge_states_match_scalar() -> Result<()> {
    check(&edge_states())
}

// REQ: PQC-ALG-006
#[test]
fn random_states_match_scalar() -> Result<()> {
    let mut states = random_states(64, 0x1234_5678_9ABC_DEF0);
    states.extend(random_states(64, 0x0FED_CBA9_8765_4321));
    states.extend(edge_states());
    check(&states)
}

// REQ: PQC-ALG-006
#[test]
fn repeated_multi_buffer_permutations_match_scalar() -> Result<()> {
    let kernel = SimdKeccakKernel::new();
    let mut multi = random_states(4, 0xA5A5_5A5A_0123_4567);
    let mut scalar = multi.clone();
    for _ in 0..8 {
        if let [first, second, third, fourth] = multi.as_mut_slice() {
            kernel.permute_x4([first, second, third, fourth])?;
        }
        for state in scalar.iter_mut() {
            keccak_f1600(state);
        }
    }
    assert_eq!(multi, scalar);
    Ok(())
}
