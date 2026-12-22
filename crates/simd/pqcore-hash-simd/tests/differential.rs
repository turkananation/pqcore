//! Differential tests for the four-way SHA-2 backend.
//!
//! Every lane is compared, byte for byte, against an independent one-shot
//! `pqcore_hash::Sha256`/`Sha512` hasher over the same parts. Cases cover empty
//! messages, every block boundary, multi-part messages, mixed lengths across
//! lanes, truncated outputs, and a deterministic pseudo-random corpus.

use pqcore_hash::multibuffer::{LANES, MultibufferHash, PortableMultibuffer};
use pqcore_hash::{Sha256, Sha512};
use pqcore_hash_simd::SimdMultibuffer;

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

/// Splits `data` into three parts, including empty parts.
fn split(data: &[u8]) -> Vec<Vec<u8>> {
    let first = data.len().wrapping_div(3);
    let second = data.len().wrapping_div(2);
    vec![
        data.get(..first).unwrap_or(&[]).to_vec(),
        data.get(first..second).unwrap_or(&[]).to_vec(),
        data.get(second..).unwrap_or(&[]).to_vec(),
    ]
}

fn sha256_one_shot(parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    for part in parts {
        assert!(hasher.update(part).is_ok());
    }
    match hasher.digest() {
        Ok(digest) => digest.to_vec(),
        Err(_) => Vec::new(),
    }
}

fn sha512_one_shot(parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha512::new();
    for part in parts {
        assert!(hasher.update(part).is_ok());
    }
    match hasher.digest() {
        Ok(digest) => digest.to_vec(),
        Err(_) => Vec::new(),
    }
}

fn check_sha256(lanes: &[Vec<Vec<u8>>; LANES], out_len: usize) {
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
    assert!(SimdMultibuffer.sha256(messages, simd_refs).is_ok());

    let mut portable_outputs: [Vec<u8>; LANES] = core::array::from_fn(|_| vec![0_u8; out_len]);
    let portable_refs: [&mut [u8]; LANES] = portable_outputs.each_mut().map(Vec::as_mut_slice);
    assert!(PortableMultibuffer.sha256(messages, portable_refs).is_ok());

    for lane in 0..LANES {
        let expected = sha256_one_shot(parts.get(lane).map(Vec::as_slice).unwrap_or(&[]));
        let expected = expected.get(..out_len).unwrap_or(&expected);
        assert_eq!(
            simd_outputs.get(lane).map(Vec::as_slice),
            Some(expected),
            "sha256 simd lane {lane} out_len {out_len}"
        );
        assert_eq!(
            portable_outputs.get(lane).map(Vec::as_slice),
            Some(expected),
            "sha256 portable lane {lane} out_len {out_len}"
        );
    }
}

fn check_sha512(lanes: &[Vec<Vec<u8>>; LANES], out_len: usize) {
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
    assert!(SimdMultibuffer.sha512(messages, simd_refs).is_ok());

    let mut portable_outputs: [Vec<u8>; LANES] = core::array::from_fn(|_| vec![0_u8; out_len]);
    let portable_refs: [&mut [u8]; LANES] = portable_outputs.each_mut().map(Vec::as_mut_slice);
    assert!(PortableMultibuffer.sha512(messages, portable_refs).is_ok());

    for lane in 0..LANES {
        let expected = sha512_one_shot(parts.get(lane).map(Vec::as_slice).unwrap_or(&[]));
        let expected = expected.get(..out_len).unwrap_or(&expected);
        assert_eq!(
            simd_outputs.get(lane).map(Vec::as_slice),
            Some(expected),
            "sha512 simd lane {lane} out_len {out_len}"
        );
        assert_eq!(
            portable_outputs.get(lane).map(Vec::as_slice),
            Some(expected),
            "sha512 portable lane {lane} out_len {out_len}"
        );
    }
}

#[test]
fn sha256_edge_lengths_match_one_shot() {
    for length in [0_usize, 1, 55, 56, 63, 64, 65, 127, 128, 129, 256, 257] {
        let lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let seed = u64::try_from(length.wrapping_mul(31).wrapping_add(lane)).unwrap_or(1);
            split(&message(length, seed))
        });
        for out_len in [1_usize, 16, 31, 32] {
            check_sha256(&lanes, out_len);
        }
    }
}

#[test]
fn sha512_edge_lengths_match_one_shot() {
    for length in [0_usize, 1, 111, 112, 127, 128, 129, 255, 256, 257, 512, 513] {
        let lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let seed = u64::try_from(length.wrapping_mul(31).wrapping_add(lane)).unwrap_or(1);
            split(&message(length, seed))
        });
        for out_len in [1_usize, 32, 63, 64] {
            check_sha512(&lanes, out_len);
        }
    }
}

#[test]
fn mixed_lengths_match_one_shot() {
    for lengths in [
        [0_usize, 1, 63, 64],
        [64, 65, 127, 128],
        [128, 129, 255, 256],
        [4096, 3, 256, 55],
    ] {
        let sha256_lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let length = lengths.get(lane).copied().unwrap_or(0);
            split(&message(
                length,
                u64::try_from(length.wrapping_add(lane)).unwrap_or(1),
            ))
        });
        check_sha256(&sha256_lanes, 32);
        let sha512_lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let length = lengths.get(lane).copied().unwrap_or(0).wrapping_mul(2);
            split(&message(
                length,
                u64::try_from(length.wrapping_add(lane)).unwrap_or(1),
            ))
        });
        check_sha512(&sha512_lanes, 64);
    }
}

#[test]
fn single_part_messages_match_one_shot() {
    for length in [0_usize, 1, 7, 8, 63, 64, 65, 128, 129, 512] {
        let sha256_lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            vec![message(
                length,
                u64::try_from(length.wrapping_mul(7).wrapping_add(lane)).unwrap_or(1),
            )]
        });
        check_sha256(&sha256_lanes, 32);
        let sha512_lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            vec![message(
                length,
                u64::try_from(length.wrapping_mul(11).wrapping_add(lane)).unwrap_or(1),
            )]
        });
        check_sha512(&sha512_lanes, 64);
    }
}

#[test]
fn randomized_messages_match_one_shot() {
    let mut state = 0x5EED_1234_ABCD_9876_u64;
    for _ in 0..50 {
        let lengths: [usize; LANES] =
            core::array::from_fn(|_| usize::try_from(xorshift(&mut state) % 700).unwrap_or(0));
        let parts: [usize; LANES] =
            core::array::from_fn(|_| usize::try_from(xorshift(&mut state) % 4).unwrap_or(0) + 1);
        let sha256_lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let length = lengths.get(lane).copied().unwrap_or(0);
            let count = parts.get(lane).copied().unwrap_or(1);
            let data = message(length, xorshift(&mut state));
            let mut pieces: Vec<Vec<u8>> = (0..count)
                .map(|_| {
                    let take = usize::try_from(xorshift(&mut state) % 40)
                        .unwrap_or(0)
                        .min(data.len());
                    data.get(..take).unwrap_or(&[]).to_vec()
                })
                .collect();
            pieces.push(data);
            pieces
        });
        check_sha256(&sha256_lanes, 32);
        let sha512_lanes: [Vec<Vec<u8>>; LANES] = core::array::from_fn(|lane| {
            let length = lengths
                .get(lane)
                .copied()
                .unwrap_or(0)
                .wrapping_mul(5)
                .wrapping_div(2);
            let count = parts.get(lane).copied().unwrap_or(1);
            let data = message(length, xorshift(&mut state));
            let mut pieces: Vec<Vec<u8>> = (0..count)
                .map(|_| {
                    let take = usize::try_from(xorshift(&mut state) % 80)
                        .unwrap_or(0)
                        .min(data.len());
                    data.get(..take).unwrap_or(&[]).to_vec()
                })
                .collect();
            pieces.push(data);
            pieces
        });
        check_sha512(&sha512_lanes, 64);
    }
}

#[test]
fn oversized_output_is_rejected() {
    let part: &[u8] = &[0_u8; 4];
    let lane: &[&[u8]] = &[part];
    let messages: [&[&[u8]]; LANES] = [lane; LANES];
    let mut sha256_outputs = [[0_u8; 33]; LANES];
    let sha256_refs: [&mut [u8]; LANES] = sha256_outputs
        .each_mut()
        .map(|output| output.as_mut_slice());
    assert!(SimdMultibuffer.sha256(messages, sha256_refs).is_err());
    let mut sha512_outputs = [[0_u8; 65]; LANES];
    let sha512_refs: [&mut [u8]; LANES] = sha512_outputs
        .each_mut()
        .map(|output| output.as_mut_slice());
    assert!(SimdMultibuffer.sha512(messages, sha512_refs).is_err());
}
