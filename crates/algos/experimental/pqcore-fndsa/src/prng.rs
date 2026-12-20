//! ChaCha20-based PRNG used by the FN-DSA Gaussian sampler.
//!
//! The construction is the one from the Falcon reference implementation: a
//! 256-bit state seeded from SHAKE256, eight ChaCha20 blocks buffered at a
//! time, and the reference's byte interleaving so that vectors are
//! reproducible across architectures.

use pqcore_hash::ShakeReader;
use pqcore_types::{Error, Result};

/// Detail value for a PRNG failure.
pub const DETAIL_PRNG: u32 = 0x0F30;

const BUFFER_BYTES: usize = 512;
const STATE_WORDS: usize = 14;
const BLOCKS: usize = 8;
const CHACHA_ROUNDS: usize = 10;
const COUNTER_LOW: usize = 12;
const COUNTER_HIGH: usize = 13;

const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646E, 0x7962_2D32, 0x6B20_6574];

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    let get = |state: &[u32; 16], index: usize| state.get(index).copied().unwrap_or(0);
    let mut xa = get(state, a);
    let mut xb = get(state, b);
    let mut xc = get(state, c);
    let mut xd = get(state, d);
    xa = xa.wrapping_add(xb);
    xd ^= xa;
    xd = xd.rotate_left(16);
    xc = xc.wrapping_add(xd);
    xb ^= xc;
    xb = xb.rotate_left(12);
    xa = xa.wrapping_add(xb);
    xd ^= xa;
    xd = xd.rotate_left(8);
    xc = xc.wrapping_add(xd);
    xb ^= xc;
    xb = xb.rotate_left(7);
    for (index, value) in [(a, xa), (b, xb), (c, xc), (d, xd)] {
        if let Some(slot) = state.get_mut(index) {
            *slot = value;
        }
    }
}

/// The Falcon sampler PRNG.
pub struct Prng {
    buffer: [u8; BUFFER_BYTES],
    pointer: usize,
    state: [u32; STATE_WORDS],
}

impl Prng {
    /// Instantiates from a flipped SHAKE256 context.
    ///
    /// # Errors
    ///
    /// Propagates SHAKE failures.
    pub fn init(source: &mut ShakeReader) -> Result<Self> {
        let mut seed = [0_u8; 56];
        source
            .squeeze(&mut seed)
            .map_err(|_| Error::internal(DETAIL_PRNG))?;
        let mut state = [0_u32; STATE_WORDS];
        for (index, slot) in state.iter_mut().enumerate() {
            let offset = index.wrapping_mul(4);
            let mut word = [0_u8; 4];
            for (byte_index, byte) in word.iter_mut().enumerate() {
                *byte = seed
                    .get(offset.wrapping_add(byte_index))
                    .copied()
                    .unwrap_or(0);
            }
            *slot = u32::from_le_bytes(word);
        }
        let mut prng = Self {
            buffer: [0_u8; BUFFER_BYTES],
            pointer: 0,
            state,
        };
        prng.refill();
        Ok(prng)
    }

    /// Generates eight ChaCha20 blocks into the buffer.
    pub fn refill(&mut self) {
        let mut counter =
            u64::from(self.state[COUNTER_LOW]) | (u64::from(self.state[COUNTER_HIGH]) << 32);
        for block in 0..BLOCKS {
            let mut working = [0_u32; 16];
            for (index, slot) in working.iter_mut().take(4).enumerate() {
                *slot = CONSTANTS.get(index).copied().unwrap_or(0);
            }
            for (index, slot) in working.iter_mut().skip(4).take(10).enumerate() {
                *slot = self.state.get(index).copied().unwrap_or(0);
            }
            let counter_low = u32::try_from(counter & 0xFFFF_FFFF).unwrap_or(0);
            let counter_high = u32::try_from(counter >> 32).unwrap_or(0);
            if let Some(slot) = working.get_mut(14) {
                *slot = self.state.get(10).copied().unwrap_or(0) ^ counter_low;
            }
            if let Some(slot) = working.get_mut(15) {
                *slot = self.state.get(11).copied().unwrap_or(0) ^ counter_high;
            }
            let mut state = working;
            for _ in 0..CHACHA_ROUNDS {
                quarter_round(&mut state, 0, 4, 8, 12);
                quarter_round(&mut state, 1, 5, 9, 13);
                quarter_round(&mut state, 2, 6, 10, 14);
                quarter_round(&mut state, 3, 7, 11, 15);
                quarter_round(&mut state, 0, 5, 10, 15);
                quarter_round(&mut state, 1, 6, 11, 12);
                quarter_round(&mut state, 2, 7, 8, 13);
                quarter_round(&mut state, 3, 4, 9, 14);
                let _ = &working;
            }
            for (index, slot) in state.iter_mut().enumerate() {
                let base = if index < 4 {
                    CONSTANTS.get(index).copied().unwrap_or(0)
                } else if index < 14 {
                    self.state.get(index.wrapping_sub(4)).copied().unwrap_or(0)
                } else if index == 14 {
                    self.state.get(10).copied().unwrap_or(0) ^ counter_low
                } else {
                    self.state.get(11).copied().unwrap_or(0) ^ counter_high
                };
                *slot = slot.wrapping_add(base);
            }
            counter = counter.wrapping_add(1);
            for (index, word) in state.iter().enumerate() {
                let offset = block.wrapping_mul(4).wrapping_add(index.wrapping_mul(32));
                let bytes = word.to_le_bytes();
                for (byte_index, byte) in bytes.iter().enumerate() {
                    if let Some(slot) = self.buffer.get_mut(offset.wrapping_add(byte_index)) {
                        *slot = *byte;
                    }
                }
            }
        }
        self.state[COUNTER_LOW] = u32::try_from(counter & 0xFFFF_FFFF).unwrap_or(0);
        self.state[COUNTER_HIGH] = u32::try_from(counter >> 32).unwrap_or(0);
        self.pointer = 0;
    }

    /// Returns the next 64-bit value.
    pub fn next_u64(&mut self) -> u64 {
        let mut position = self.pointer;
        if position >= BUFFER_BYTES.wrapping_sub(9) {
            self.refill();
            position = 0;
        }
        self.pointer = position.wrapping_add(8);
        let mut word = [0_u8; 8];
        for (index, byte) in word.iter_mut().enumerate() {
            *byte = self
                .buffer
                .get(position.wrapping_add(index))
                .copied()
                .unwrap_or(0);
        }
        u64::from_le_bytes(word)
    }

    /// Returns the next byte.
    pub fn next_u8(&mut self) -> u8 {
        let value = self.buffer.get(self.pointer).copied().unwrap_or(0);
        self.pointer = self.pointer.wrapping_add(1);
        if self.pointer == BUFFER_BYTES {
            self.refill();
        }
        value
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing,
        clippy::unreachable
    )]

    use super::*;
    use pqcore_hash::Shake256;

    fn source(seed: &[u8]) -> ShakeReader {
        let mut shake = Shake256::new().unwrap_or_else(|_| unreachable!());
        let _ = shake.update(seed);
        shake.finalize().unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn output_is_deterministic() {
        let mut first = Prng::init(&mut source(b"prng-seed")).unwrap_or_else(|_| unreachable!());
        let mut second = Prng::init(&mut source(b"prng-seed")).unwrap_or_else(|_| unreachable!());
        for _ in 0..64 {
            assert_eq!(first.next_u64(), second.next_u64());
            assert_eq!(first.next_u8(), second.next_u8());
        }
    }

    #[test]
    fn different_seeds_differ() {
        let mut first = Prng::init(&mut source(b"a")).unwrap_or_else(|_| unreachable!());
        let mut second = Prng::init(&mut source(b"b")).unwrap_or_else(|_| unreachable!());
        assert_ne!(first.next_u64(), second.next_u64());
    }

    #[test]
    fn crossing_the_buffer_boundary_is_consistent() {
        let mut stream = Prng::init(&mut source(b"boundary")).unwrap_or_else(|_| unreachable!());
        let mut values = [0_u64; 70];
        for slot in values.iter_mut() {
            *slot = stream.next_u64();
        }
        // The 65th word crosses into the second refill; values stay nonzero
        // and distinct in practice.
        assert!(values.get(64).copied().unwrap_or(0) != values.get(63).copied().unwrap_or(0));
    }
}
