//! Executable specification.
//!
//! This crate transcribes standards in the most direct form practical and
//! never depends on an optimized implementation, so it stays a usable oracle.
//! SHA-256 (FIPS 180-4) is transcribed in this pass. Fixed loops and explicit
//! helper lookups keep it free of panics.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

const BLOCK_BYTES: usize = 64;

const K: [u32; 64] = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
];

const INITIAL: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

fn at(values: &[u32], index: usize) -> u32 {
    match values.get(index) {
        Some(value) => *value,
        None => 0,
    }
}

fn compress(state: &mut [u32; 8], block: &[u8]) {
    let mut schedule: Vec<u32> = Vec::with_capacity(64);
    let (chunks, _) = block.as_chunks::<4>();
    for chunk in chunks {
        schedule.push(u32::from_be_bytes(*chunk));
    }
    for index in 16_usize..64 {
        let w15 = at(&schedule, index.wrapping_sub(15));
        let w2 = at(&schedule, index.wrapping_sub(2));
        let w16 = at(&schedule, index.wrapping_sub(16));
        let w7 = at(&schedule, index.wrapping_sub(7));
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ w15.wrapping_shr(3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ w2.wrapping_shr(10);
        schedule.push(w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1));
    }

    let mut a = at(state, 0);
    let mut b = at(state, 1);
    let mut c = at(state, 2);
    let mut d = at(state, 3);
    let mut e = at(state, 4);
    let mut f = at(state, 5);
    let mut g = at(state, 6);
    let mut h = at(state, 7);

    for round in 0..64 {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choose = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(big_s1)
            .wrapping_add(choose)
            .wrapping_add(at(&K, round))
            .wrapping_add(at(&schedule, round));
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big_s0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h].iter()) {
        *slot = slot.wrapping_add(*value);
    }
}

/// Literal SHA-256 transcription of FIPS 180-4.
pub fn sha256(input: &[u8]) -> [u8; 32] {
    let mut message: Vec<u8> = Vec::with_capacity(input.len().saturating_add(72));
    message.extend_from_slice(input);
    message.push(0x80);
    while message.len().wrapping_rem(BLOCK_BYTES) != 56 {
        message.push(0);
    }
    let bit_length = match u64::try_from(input.len()) {
        Ok(length) => length.wrapping_mul(8),
        Err(_) => u64::MAX,
    };
    message.extend_from_slice(&bit_length.to_be_bytes());

    let mut state = INITIAL;
    for block in message.as_chunks::<64>().0 {
        compress(&mut state, block);
    }

    let mut out = [0_u8; 32];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::sha256;

    // REQ: PQC-VER-003
    #[test]
    fn matches_published_known_answers() {
        let mut expected = [0_u8; 32];
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        for (slot, pair) in expected.iter_mut().zip(hex.as_bytes().chunks(2)) {
            if let [high, low] = pair {
                *slot = nibble(*high).wrapping_shl(4) | nibble(*low);
            }
        }
        assert_eq!(sha256(b""), expected);

        let hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        for (slot, pair) in expected.iter_mut().zip(hex.as_bytes().chunks(2)) {
            if let [high, low] = pair {
                *slot = nibble(*high).wrapping_shl(4) | nibble(*low);
            }
        }
        assert_eq!(sha256(b"abc"), expected);
    }

    fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte.wrapping_sub(b'0'),
            b'a'..=b'f' => byte.wrapping_sub(b'a').wrapping_add(10),
            _ => 0,
        }
    }
}
