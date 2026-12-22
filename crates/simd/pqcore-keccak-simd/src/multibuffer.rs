//! Four-way SHAKE256 driver over the lane-structured Keccak permutation.
//!
//! The sponge is serial within one state, so the acceleration surface is four
//! independent messages. Each lane keeps its own sponge state and position;
//! every round absorbs one block per lane (message, padding, or nothing) and
//! runs the x4 permutation once for all four lanes. Lanes that have finished
//! absorbing still take part in the permutation with zero blocks so their state
//! stays in step until their last squeezed block has been read.
//!
//! Output is bit-identical to four independent [`Shake256`](pqcore_hash::Shake256)
//! sponges; that is the whole contract. No speedup or side-channel claim is
//! made here.

use pqcore_hash::KeccakKernel;
use pqcore_hash::keccak::{SHAKE256_RATE, STATE_LANES};
use pqcore_hash::multibuffer::{LANES, MultibufferHash};
use pqcore_secret::{zeroize_volatile, zeroize_volatile_u64};
use pqcore_types::Result;

use crate::SimdKeccakKernel;

/// SHAKE domain-separation suffix.
const SHAKE_DOMAIN: u8 = 0x1F;
/// Final bit of the padding block.
const FINAL_BIT: u8 = 0x80;

/// Reads bytes out of a message split into parts.
///
/// The cursor never stores message bytes, only the position, so no extra
/// secret copy exists beyond the caller's slices.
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
fn lane_value(values: &[usize; LANES], lane: usize) -> usize {
    values.get(lane).copied().unwrap_or(0)
}

/// Xors `value` into one byte of a block.
fn xor_block_byte(block: &mut [u8], position: usize, value: u8) {
    if let Some(slot) = block.get_mut(position) {
        *slot ^= value;
    }
}

/// Xors a rate-sized block into one lane of the transposed sponge state.
fn absorb_block(lanes: &mut [[u64; LANES]; STATE_LANES], lane: usize, block: &[u8]) {
    for (index, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
        let word = u64::from_le_bytes(*chunk);
        if let Some(slot) = lanes.get_mut(index).and_then(|vector| vector.get_mut(lane)) {
            *slot ^= word;
        }
    }
}

/// Copies the squeezed bytes of one block for one lane into `out`.
///
/// `offset` is the absolute output position where the block starts; bytes of
/// `out` outside the block are left untouched so later blocks cannot overwrite
/// earlier output.
fn squeeze_into(lanes: &[[u64; LANES]; STATE_LANES], lane: usize, offset: usize, out: &mut [u8]) {
    let end = offset.saturating_add(SHAKE256_RATE);
    for (index, slot) in out.iter_mut().enumerate() {
        if index < offset || index >= end {
            continue;
        }
        let position = index.wrapping_sub(offset);
        let word = lanes
            .get(position.wrapping_div(8))
            .and_then(|vector| vector.get(lane))
            .copied()
            .unwrap_or(0);
        *slot = word
            .to_le_bytes()
            .get(position.wrapping_rem(8))
            .copied()
            .unwrap_or(0);
    }
}

/// Sums the parts of one message with saturation on overflow.
fn total_length(parts: &[&[u8]]) -> usize {
    parts
        .iter()
        .fold(0_usize, |total, part| total.saturating_add(part.len()))
}

/// Extends four independent messages with SHAKE256 using the x4 permutation.
///
/// Each lane is exactly `SHAKE256(parts[0] || parts[1] || ...)` truncated (or
/// extended) to `outputs[i].len()` bytes.
///
/// # Errors
///
/// Propagates permutation errors from the Keccak backend.
pub fn shake256_x4(messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
    let totals: [usize; LANES] = messages.each_ref().map(|parts| total_length(parts));
    let output_lengths: [usize; LANES] = outputs.each_ref().map(|output| output.len());

    // Blocks to absorb before padding, sponge position in the last block, and
    // blocks to squeeze. A lane needs one permutation per absorbed block plus
    // one per squeezed block; a lane with empty output still finalizes.
    let mut absorb_blocks = [0_usize; LANES];
    let mut tail = [0_usize; LANES];
    let mut rounds = 0_usize;
    for lane in 0..LANES {
        let total = lane_value(&totals, lane);
        let squeezed = lane_value(&output_lengths, lane).div_ceil(SHAKE256_RATE);
        if let (Some(absorbed), Some(position)) = (absorb_blocks.get_mut(lane), tail.get_mut(lane))
        {
            *absorbed = total.wrapping_div(SHAKE256_RATE);
            *position = total.wrapping_rem(SHAKE256_RATE);
            rounds = rounds.max(absorbed.saturating_add(squeezed.max(1)));
        }
    }

    let mut readers: [Reader<'_>; LANES] = messages.each_ref().map(|parts| Reader::new(parts));
    let mut outputs = outputs;
    let mut lanes = [[0_u64; LANES]; STATE_LANES];
    let mut block = [0_u8; SHAKE256_RATE];
    let kernel = SimdKeccakKernel::new();

    for round in 0..rounds {
        for lane in 0..LANES {
            block.fill(0);
            let absorbed = lane_value(&absorb_blocks, lane);
            if round < absorbed {
                if let Some(reader) = readers.get_mut(lane) {
                    reader.fill(&mut block);
                }
            } else if round == absorbed {
                let position = lane_value(&tail, lane);
                if let (Some(reader), Some(prefix)) =
                    (readers.get_mut(lane), block.get_mut(..position))
                {
                    reader.fill(prefix);
                }
                xor_block_byte(&mut block, position, SHAKE_DOMAIN);
                xor_block_byte(&mut block, SHAKE256_RATE.wrapping_sub(1), FINAL_BIT);
            }
            absorb_block(&mut lanes, lane, &block);
        }
        kernel.permute_lanes(&mut lanes)?;
        for (lane, output) in outputs.iter_mut().enumerate() {
            let absorbed = lane_value(&absorb_blocks, lane);
            if round >= absorbed {
                let offset = round.wrapping_sub(absorbed).saturating_mul(SHAKE256_RATE);
                squeeze_into(&lanes, lane, offset, output);
            }
        }
    }

    for lane in lanes.iter_mut() {
        zeroize_volatile_u64(lane);
    }
    zeroize_volatile(&mut block);
    Ok(())
}

/// Four-way SHAKE256 through [`shake256_x4`].
pub(crate) fn shake256(messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
    shake256_x4(messages, outputs)
}

/// The [`MultibufferHash`] view of the Keccak backend.
///
/// SHAKE256 runs on the x4 permutation; the SHA-2 methods are not this
/// backend's job and delegate to the portable reference.
impl MultibufferHash for SimdKeccakKernel {
    fn sha256(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
        pqcore_hash::multibuffer::PortableMultibuffer.sha256(messages, outputs)
    }

    fn sha512(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
        pqcore_hash::multibuffer::PortableMultibuffer.sha512(messages, outputs)
    }

    fn shake256(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
        shake256(messages, outputs)
    }
}
