//! Differential tests for the four-way SHAKE256 driver.
//!
//! Every lane is compared, byte for byte, against an independent one-shot
//! `pqcore_hash::Shake256` sponge over the same parts. The cases cover empty
//! messages, the rate boundaries, multi-part messages, mixed lengths across
//! lanes, output lengths spanning several squeeze blocks, and a deterministic
//! pseudo-random corpus.

use pqcore_hash::Shake256;
use pqcore_hash::multibuffer::{LANES, MultibufferHash, PortableMultibuffer};
use pqcore_keccak_simd::SimdKeccakKernel;

fn xorshift(value: &mut u64) -> u64 {
    let mut state = *value;
    state ^= state.wrapping_shl(13);
    state ^= state.wrapping_shr(7);
    state ^= state.wrapping_shl(17);
    *value = state;
    state
}

fn message(length: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..length)
        .map(|_| u8::try_from(xorshift(&mut state) & 0xFF).unwrap_or(0))
        .collect()
}

/// Splits `data` into at most three parts, including empty parts.
fn split(data: &[u8]) -> Vec<Vec<u8>> {
    let first = data.len().wrapping_div(3);
    let second = data.len().wrapping_div(2);
    vec![
        data.get(..first).unwrap_or(&[]).to_vec(),
        data.get(first..second).unwrap_or(&[]).to_vec(),
        data.get(second..).unwrap_or(&[]).to_vec(),
    ]
}

fn one_shot(parts: &[&[u8]], out: &mut [u8]) {
    let Ok(mut hasher) = Shake256::new() else {
        return;
    };
    for part in parts {
        if hasher.update(part).is_err() {
            return;
        }
    }
    assert!(hasher.squeeze(out).is_ok());
}

/// Runs both backends over four lanes and compares every byte.
fn check(lanes: &[Vec<Vec<u8>>; LANES], out_len: usize) {
    let parts: [Vec<&[u8]>; LANES] = core::array::from_fn(|lane| {
        lanes
            .get(lane)
            .map(|parts| parts.iter().map(Vec::as_slice).collect())
            .unwrap_or_default()
    });
    let messages: [&[&[u8]]; LANES] =
        core::array::from_fn(|lane| parts.get(lane).map(Vec::as_slice).unwrap_or(&[]));

    let mut simd_outputs: [Vec<u8>; LANES] = core::array::from_fn(|_| vec![0_u8; out_len]);
    let simd_refs: [&mut [u8]; LANES] = simd_outputs.each_mut().map(Vec::as_mut_slice);
    assert!(
        SimdKeccakKernel::new()
            .shake256(messages, simd_refs)
            .is_ok()
    );

    let mut portable_outputs: [Vec<u8>; LANES] = core::array::from_fn(|_| vec![0_u8; out_len]);
    let portable_refs: [&mut [u8]; LANES] = portable_outputs.each_mut().map(Vec::as_mut_slice);
    assert!(
        PortableMultibuffer
            .shake256(messages, portable_refs)
            .is_ok()
    );

    for lane in 0..LANES {
        let mut expected = vec![0_u8; out_len];
        one_shot(
            parts.get(lane).map(Vec::as_slice).unwrap_or(&[]),
            &mut expected,
        );
        assert_eq!(
            simd_outputs.get(lane),
            Some(&expected),
            "simd lane {lane} out_len {out_len}"
        );
        assert_eq!(
            portable_outputs.get(lane),
            Some(&expected),
            "portable lane {lane} out_len {out_len}"
        );
    }
}

#[test]
fn edge_lengths_match_one_shot() {
    for length in [0_usize, 1, 135, 136, 137, 272, 544] {
        let lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let seed = u64::try_from(length.wrapping_mul(31).wrapping_add(lane)).unwrap_or(1);
            split(&message(length, seed))
        });
        check(&lanes, 32);
    }
}

#[test]
fn mixed_lengths_match_one_shot() {
    for lengths in [
        [0_usize, 1, 135, 136],
        [136, 137, 271, 272],
        [544, 0, 137, 1],
        [4096, 3, 272, 55],
    ] {
        let lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let length = lengths.get(lane).copied().unwrap_or(0);
            split(&message(
                length,
                u64::try_from(length.wrapping_add(lane)).unwrap_or(1),
            ))
        });
        check(&lanes, 48);
    }
}

#[test]
fn output_lengths_match_one_shot() {
    for out_len in [0_usize, 1, 31, 32, 64, 135, 136, 137, 272, 273] {
        let lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let length = out_len.wrapping_mul(3).wrapping_add(lane.wrapping_mul(17));
            split(&message(
                length,
                u64::try_from(out_len.wrapping_add(lane)).unwrap_or(1),
            ))
        });
        check(&lanes, out_len);
    }
}

#[test]
fn single_part_messages_match_one_shot() {
    for length in [0_usize, 1, 7, 8, 63, 64, 135, 136, 137, 544] {
        let lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            vec![message(
                length,
                u64::try_from(length.wrapping_mul(7).wrapping_add(lane)).unwrap_or(1),
            )]
        });
        check(&lanes, 64);
    }
}

#[test]
fn randomized_messages_match_one_shot() {
    let mut state = 0x0BAD_C0DE_DEAD_BEEF_u64;
    for _ in 0..50 {
        let lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let length = usize::try_from(xorshift(&mut state) % 600).unwrap_or(0);
            let parts = usize::try_from(xorshift(&mut state) % 4)
                .unwrap_or(0)
                .wrapping_add(1);
            let data = message(
                length,
                xorshift(&mut state).wrapping_add(u64::try_from(lane).unwrap_or(0)),
            );
            let mut message_parts: Vec<Vec<u8>> = (0..parts)
                .map(|_| {
                    let take = usize::try_from(xorshift(&mut state) % 32)
                        .unwrap_or(0)
                        .min(data.len());
                    data.get(..take).unwrap_or(&[]).to_vec()
                })
                .collect();
            message_parts.push(data);
            message_parts
        });
        let out_len = usize::try_from(xorshift(&mut state) % 300).unwrap_or(0);
        check(&lanes, out_len);
    }
}
