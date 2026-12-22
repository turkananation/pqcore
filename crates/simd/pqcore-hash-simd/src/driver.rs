//! Safe four-way Merkle-Damgard driver for SHA-256 and SHA-512.
//!
//! Each lane keeps its own chaining value and message cursor. A round feeds
//! one block per lane to the x4 compression kernel: message blocks first, then
//! the padding block(s), while lanes that already finished are padded with
//! zero blocks so their state stays in step until their digest is copied out.
//! This is bit-identical to four independent one-shot hashers.

use pqcore_hash::multibuffer::{LANES, sha256_batched, sha512_batched};
use pqcore_hash::sha2::{H256, H512};
use pqcore_secret::{zeroize_volatile, zeroize_volatile_u32, zeroize_volatile_u64};
use pqcore_types::error::{Error, Result};

use crate::intrinsics;

const DETAIL_LENGTH: u32 = 0x0B01;
const SHA256_BLOCK: usize = 64;
const SHA256_OUTPUT: usize = 32;
const SHA512_BLOCK: usize = 128;
const SHA512_OUTPUT: usize = 64;
/// First byte of the padding.
const PAD: u8 = 0x80;

/// Reads bytes out of a message split into parts.
///
/// The cursor stores only a position, never message bytes.
struct Reader<'a> {
    parts: &'a [&'a [u8]],
    part: usize,
    offset: usize,
}

impl<'a> Reader<'a> {
    const fn new(parts: &'a [&'a [u8]]) -> Self {
        Self {
            parts,
            part: 0,
            offset: 0,
        }
    }

    /// Returns the next byte, or `None` once every part is consumed.
    fn next(&mut self) -> Option<u8> {
        loop {
            let part = self.parts.get(self.part)?;
            if let Some(byte) = part.get(self.offset) {
                self.offset = self.offset.wrapping_add(1);
                return Some(*byte);
            }
            self.part = self.part.wrapping_add(1);
            self.offset = 0;
        }
    }

    /// Fills `block` with the next bytes, zero-filling after the end.
    fn fill(&mut self, block: &mut [u8]) {
        for slot in block.iter_mut() {
            *slot = self.next().unwrap_or(0);
        }
    }
}

/// Copies one value out of a fixed lane array.
fn lane_value<T: Copy + Default>(values: &[T; LANES], lane: usize) -> T {
    values.get(lane).copied().unwrap_or_default()
}

/// Sums the parts of one message with saturation on overflow.
fn total_length(parts: &[&[u8]]) -> usize {
    parts
        .iter()
        .fold(0_usize, |total, part| total.saturating_add(part.len()))
}

/// Rejects outputs wider than the digest, like the one-shot hashers.
fn check_outputs(outputs: &[&mut [u8]; LANES], width: usize) -> Result<()> {
    for output in outputs {
        if output.len() > width {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
    }
    Ok(())
}

/// Writes the 64-bit SHA-256 length field at the end of a padding block.
fn write_sha256_length(block: &mut [u8; SHA256_BLOCK], bit_length: u64) {
    if let Some(target) = block.get_mut(SHA256_BLOCK.wrapping_sub(8)..) {
        target.copy_from_slice(&bit_length.to_be_bytes());
    }
}

/// Copies the first `out.len()` digest bytes of a SHA-256 state.
fn write_sha256_digest(state: &[u32; 8], out: &mut [u8]) {
    for (index, slot) in out.iter_mut().enumerate() {
        let word = state.get(index.wrapping_div(4)).copied().unwrap_or(0);
        *slot = word
            .to_be_bytes()
            .get(index.wrapping_rem(4))
            .copied()
            .unwrap_or(0);
    }
}

/// Copies the first `out.len()` digest bytes of a SHA-512 state.
fn write_sha512_digest(state: &[u64; 8], out: &mut [u8]) {
    for (index, slot) in out.iter_mut().enumerate() {
        let word = state.get(index.wrapping_div(8)).copied().unwrap_or(0);
        *slot = word
            .to_be_bytes()
            .get(index.wrapping_rem(8))
            .copied()
            .unwrap_or(0);
    }
}

/// Splits every lane into full blocks, tail bytes, padding blocks, and the
/// maximum number of compression rounds.
///
/// `length_bytes` is the width of the trailing bit-length field, so the last
/// block has room for the `0x80` byte plus that field when
/// `remainder <= block - length_bytes - 1`.
fn block_layout(
    totals: &[usize; LANES],
    block: usize,
    length_bytes: usize,
) -> ([usize; LANES], [usize; LANES], [usize; LANES], usize) {
    let mut full = [0_usize; LANES];
    let mut tail = [0_usize; LANES];
    let mut pads = [0_usize; LANES];
    let mut rounds = 0_usize;
    for lane in 0..LANES {
        let total = lane_value(totals, lane);
        let blocks = total.checked_div(block).unwrap_or(0);
        let remainder = total.checked_rem(block).unwrap_or(0);
        let padding = if remainder <= block.wrapping_sub(length_bytes.wrapping_add(1)) {
            1
        } else {
            2
        };
        if let (Some(full_slot), Some(tail_slot), Some(pad_slot)) =
            (full.get_mut(lane), tail.get_mut(lane), pads.get_mut(lane))
        {
            *full_slot = blocks;
            *tail_slot = remainder;
            *pad_slot = padding;
            rounds = rounds.max(blocks.saturating_add(padding));
        }
    }
    (full, tail, pads, rounds)
}

/// Fills one SHA-256 block for `round`: message, padding, or zeros.
fn sha256_block(
    block: &mut [u8; SHA256_BLOCK],
    reader: &mut Reader<'_>,
    round: usize,
    full: usize,
    tail: usize,
    bit_length: u64,
) {
    block.fill(0);
    if round < full {
        reader.fill(block);
    } else if round == full {
        if let Some(prefix) = block.get_mut(..tail) {
            reader.fill(prefix);
        }
        if let Some(slot) = block.get_mut(tail) {
            *slot ^= PAD;
        }
        if tail < SHA256_BLOCK.wrapping_sub(8) {
            write_sha256_length(block, bit_length);
        }
    } else if round == full.wrapping_add(1) {
        write_sha256_length(block, bit_length);
    }
}

/// Fills one SHA-512 block for `round`: message, padding, or zeros.
fn sha512_block(
    block: &mut [u8; SHA512_BLOCK],
    reader: &mut Reader<'_>,
    round: usize,
    full: usize,
    tail: usize,
    bit_length: u128,
) {
    block.fill(0);
    if round < full {
        reader.fill(block);
    } else if round == full {
        if let Some(prefix) = block.get_mut(..tail) {
            reader.fill(prefix);
        }
        if let Some(slot) = block.get_mut(tail) {
            *slot ^= PAD;
        }
        if tail < SHA512_BLOCK.wrapping_sub(16) {
            write_sha512_length(block, bit_length);
        }
    } else if round == full.wrapping_add(1) {
        write_sha512_length(block, bit_length);
    }
}

/// Writes the 128-bit SHA-512 length field at the end of a padding block.
fn write_sha512_length(block: &mut [u8; SHA512_BLOCK], bit_length: u128) {
    if let Some(target) = block.get_mut(SHA512_BLOCK.wrapping_sub(16)..) {
        target.copy_from_slice(&bit_length.to_be_bytes());
    }
}

/// Hashes four independent messages with SHA-256.
///
/// # Errors
///
/// Returns a typed error for hashing failures or outputs longer than 32 bytes.
pub(crate) fn sha256(messages: [&[&[u8]]; LANES], mut outputs: [&mut [u8]; LANES]) -> Result<()> {
    check_outputs(&outputs, SHA256_OUTPUT)?;
    if !intrinsics::sha256_available() {
        return sha256_batched(messages, outputs);
    }
    let totals: [usize; LANES] = messages.each_ref().map(|parts| total_length(parts));
    let mut bit_lengths = [0_u64; LANES];
    for (lane, total) in totals.iter().enumerate() {
        let bit_length = u64::try_from(*total)
            .ok()
            .and_then(|length| length.checked_mul(8));
        match (bit_length, bit_lengths.get_mut(lane)) {
            (Some(value), Some(slot)) => *slot = value,
            // The one-shot hasher rejects an overflowing bit length.
            _ => return sha256_batched(messages, outputs),
        }
    }

    let (full, tail, pads, rounds) = block_layout(&totals, SHA256_BLOCK, 8);

    let mut readers: [Reader<'_>; LANES] = messages.each_ref().map(|parts| Reader::new(parts));
    let mut states = [H256; LANES];
    let mut blocks = [[0_u8; SHA256_BLOCK]; LANES];
    for round in 0..rounds {
        for (lane, block) in blocks.iter_mut().enumerate() {
            if let Some(reader) = readers.get_mut(lane) {
                sha256_block(
                    block,
                    reader,
                    round,
                    lane_value(&full, lane),
                    lane_value(&tail, lane),
                    lane_value(&bit_lengths, lane),
                );
            }
        }
        intrinsics::sha256_compress_x4(&mut states, &blocks);
        for (lane, output) in outputs.iter_mut().enumerate() {
            let last_round = lane_value(&full, lane)
                .saturating_add(lane_value(&pads, lane))
                .wrapping_sub(1);
            if round == last_round
                && let Some(state) = states.get(lane)
            {
                write_sha256_digest(state, output);
            }
        }
    }

    zeroize_volatile_u32(states.as_flattened_mut());
    zeroize_volatile(blocks.as_flattened_mut());
    Ok(())
}

/// Hashes four independent messages with SHA-512.
///
/// # Errors
///
/// Returns a typed error for hashing failures or outputs longer than 64 bytes.
pub(crate) fn sha512(messages: [&[&[u8]]; LANES], mut outputs: [&mut [u8]; LANES]) -> Result<()> {
    check_outputs(&outputs, SHA512_OUTPUT)?;
    if !intrinsics::sha512_available() {
        return sha512_batched(messages, outputs);
    }
    let totals: [usize; LANES] = messages.each_ref().map(|parts| total_length(parts));
    let mut bit_lengths = [0_u128; LANES];
    for (lane, total) in totals.iter().enumerate() {
        let bit_length = u128::try_from(*total)
            .ok()
            .and_then(|length| length.checked_mul(8));
        match (bit_length, bit_lengths.get_mut(lane)) {
            (Some(value), Some(slot)) => *slot = value,
            // The one-shot hasher rejects an overflowing bit length.
            _ => return sha512_batched(messages, outputs),
        }
    }

    let (full, tail, pads, rounds) = block_layout(&totals, SHA512_BLOCK, 16);

    let mut readers: [Reader<'_>; LANES] = messages.each_ref().map(|parts| Reader::new(parts));
    let mut states = [H512; LANES];
    let mut blocks = [[0_u8; SHA512_BLOCK]; LANES];
    for round in 0..rounds {
        for (lane, block) in blocks.iter_mut().enumerate() {
            if let Some(reader) = readers.get_mut(lane) {
                sha512_block(
                    block,
                    reader,
                    round,
                    lane_value(&full, lane),
                    lane_value(&tail, lane),
                    lane_value(&bit_lengths, lane),
                );
            }
        }
        intrinsics::sha512_compress_x4(&mut states, &blocks);
        for (lane, output) in outputs.iter_mut().enumerate() {
            let last_round = lane_value(&full, lane)
                .saturating_add(lane_value(&pads, lane))
                .wrapping_sub(1);
            if round == last_round
                && let Some(state) = states.get(lane)
            {
                write_sha512_digest(state, output);
            }
        }
    }

    zeroize_volatile_u64(states.as_flattened_mut());
    zeroize_volatile(blocks.as_flattened_mut());
    Ok(())
}
