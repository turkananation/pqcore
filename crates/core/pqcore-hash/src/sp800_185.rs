//! SP 800-185: cSHAKE, KMAC, TupleHash, and ParallelHash.
//!
//! Every construction here is allocation-free and streaming. Inputs are
//! absorbed incrementally and outputs are squeezed either into a caller buffer
//! or through an incremental [`ShakeReader`]. Internal state lives in fixed
//! arrays sized by [`MAX_PARALLEL_BLOCK`] and [`MAX_INNER_BYTES`], and the
//! Keccak state is volatile-zeroized by the sponge on drop.
//!
//! The cSHAKE family uses the `0x04` domain separator; a cSHAKE call with an
//! empty function name and empty customization is exactly SHAKE and uses
//! `0x1F`, as SP 800-185 specifies. ParallelHash inner blocks are SHAKE with
//! the `0x1F` domain separator; four inner blocks at a time share one
//! [`KeccakKernel::permute_x4`] call when the configured backend provides it.
//!
//! These are conformance implementations, not a claim of CMVP or FIPS 140
//! validation.

use pqcore_secret::{SecretBytes, zeroize_volatile_u64};
use pqcore_types::error::{Error, Result};

use crate::keccak::{
    KeccakSponge, MAX_RATE_BYTES, SHAKE128_RATE, SHAKE256_RATE, STATE_LANES, ShakeReader,
};
use crate::keccak_kernel::{KeccakKernel, PortableKeccakKernel};

const DETAIL_ENCODING: u32 = 0x0501;
const DETAIL_LENGTH: u32 = 0x0502;
const DETAIL_STATE: u32 = 0x0503;
const DETAIL_BLOCK: u32 = 0x0504;
const DETAIL_RATE: u32 = 0x0505;

const CSHAKE_DOMAIN: u8 = 0x04;
const SHAKE_DOMAIN: u8 = 0x1F;

/// Maximum supported ParallelHash block size in bytes.
pub const MAX_PARALLEL_BLOCK: usize = 1024;
/// Maximum inner-hash output in bytes, fixed by ParallelHash256.
pub const MAX_INNER_BYTES: usize = 64;

fn invalid(detail: u32) -> Error {
    Error::invalid_argument(detail)
}

fn internal(detail: u32) -> Error {
    Error::internal(detail)
}

fn minimal_length(value: u64) -> usize {
    let bytes = value.to_be_bytes();
    let mut length = 1_usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != 0 {
            length = 8_usize.wrapping_sub(index);
            break;
        }
    }
    length
}

/// Encodes `value` as SP 800-185 `left_encode` into `out`.
///
/// Returns the number of bytes written, between one and nine.
///
/// # Errors
///
/// Rejects an output buffer shorter than the encoding.
pub fn left_encode(value: u64, out: &mut [u8]) -> Result<usize> {
    let length = minimal_length(value);
    let total = length.wrapping_add(1);
    if out.len() < total {
        return Err(Error::invalid_length(DETAIL_ENCODING));
    }
    let header = out.first_mut().ok_or_else(|| internal(DETAIL_ENCODING))?;
    *header = u8::try_from(length).map_err(|_| internal(DETAIL_ENCODING))?;
    let tail = out
        .get_mut(1..total)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    let bytes = value.to_be_bytes();
    let source = bytes
        .get(8_usize.wrapping_sub(length)..)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    for (destination, byte) in tail.iter_mut().zip(source.iter()) {
        *destination = *byte;
    }
    Ok(total)
}

/// Encodes `value` as SP 800-185 `right_encode` into `out`.
///
/// Returns the number of bytes written, between one and nine.
///
/// # Errors
///
/// Rejects an output buffer shorter than the encoding.
pub fn right_encode(value: u64, out: &mut [u8]) -> Result<usize> {
    let length = minimal_length(value);
    let total = length.wrapping_add(1);
    if out.len() < total {
        return Err(Error::invalid_length(DETAIL_ENCODING));
    }
    let bytes = value.to_be_bytes();
    let source = bytes
        .get(8_usize.wrapping_sub(length)..)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    let tail = out
        .get_mut(..length)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    for (destination, byte) in tail.iter_mut().zip(source.iter()) {
        *destination = *byte;
    }
    let header = out
        .get_mut(length)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    *header = u8::try_from(length).map_err(|_| internal(DETAIL_ENCODING))?;
    Ok(total)
}

/// Encodes a byte string as SP 800-185 `encode_string` into `out`.
///
/// Returns the number of bytes written.
///
/// # Errors
///
/// Rejects a bit length that does not fit in `u64` or an output buffer that is
/// too short.
pub fn encode_string(value: &[u8], out: &mut [u8]) -> Result<usize> {
    let bit_length = u64::try_from(value.len())
        .map_err(|_| invalid(DETAIL_LENGTH))?
        .checked_mul(8)
        .ok_or_else(|| Error::overflow(DETAIL_LENGTH))?;
    let header = left_encode(bit_length, out)?;
    let rest = out
        .get_mut(header..)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    let destination = rest
        .get_mut(..value.len())
        .ok_or_else(|| Error::invalid_length(DETAIL_ENCODING))?;
    destination.copy_from_slice(value);
    Ok(header.wrapping_add(value.len()))
}

/// Encodes `input` as SP 800-185 `bytepad` into `out`.
///
/// Returns the padded length, a positive multiple of `width`.
///
/// # Errors
///
/// Rejects a zero width or an output buffer that is too short.
pub fn bytepad(input: &[u8], width: usize, out: &mut [u8]) -> Result<usize> {
    if width == 0 {
        return Err(invalid(DETAIL_ENCODING));
    }
    let header = left_encode(
        u64::try_from(width).map_err(|_| invalid(DETAIL_ENCODING))?,
        out,
    )?;
    let rest = out
        .get_mut(header..)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    let destination = rest
        .get_mut(..input.len())
        .ok_or_else(|| Error::invalid_length(DETAIL_ENCODING))?;
    destination.copy_from_slice(input);
    let unpadded = header.wrapping_add(input.len());
    let blocks = unpadded.div_ceil(width);
    let padded = blocks
        .checked_mul(width)
        .ok_or_else(|| Error::overflow(DETAIL_ENCODING))?;
    if out.len() < padded {
        return Err(Error::invalid_length(DETAIL_ENCODING));
    }
    let tail = out
        .get_mut(unpadded..padded)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    for byte in tail.iter_mut() {
        *byte = 0;
    }
    Ok(padded)
}

fn absorb_left_encode<K: KeccakKernel>(sponge: &mut KeccakSponge<K>, value: u64) -> Result<()> {
    let mut buffer = [0_u8; 9];
    let length = left_encode(value, &mut buffer)?;
    let bytes = buffer
        .get(..length)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    sponge.absorb(bytes)
}

fn absorb_right_encode<K: KeccakKernel>(sponge: &mut KeccakSponge<K>, value: u64) -> Result<()> {
    let mut buffer = [0_u8; 9];
    let length = right_encode(value, &mut buffer)?;
    let bytes = buffer
        .get(..length)
        .ok_or_else(|| internal(DETAIL_ENCODING))?;
    sponge.absorb(bytes)
}

fn absorb_encode_string<K: KeccakKernel>(sponge: &mut KeccakSponge<K>, value: &[u8]) -> Result<()> {
    let bit_length = u64::try_from(value.len())
        .map_err(|_| invalid(DETAIL_LENGTH))?
        .checked_mul(8)
        .ok_or_else(|| Error::overflow(DETAIL_LENGTH))?;
    absorb_left_encode(sponge, bit_length)?;
    sponge.absorb(value)
}

fn pad_to_rate<K: KeccakKernel>(sponge: &mut KeccakSponge<K>, rate: usize) -> Result<()> {
    let position = sponge.position();
    if position >= rate {
        return Err(internal(DETAIL_STATE));
    }
    let mut remaining = if position == 0 {
        0
    } else {
        rate.wrapping_sub(position)
    };
    let zeros = [0_u8; MAX_RATE_BYTES];
    while remaining > 0 {
        let chunk = remaining.min(zeros.len());
        let slice = zeros.get(..chunk).ok_or_else(|| internal(DETAIL_STATE))?;
        sponge.absorb(slice)?;
        remaining = remaining.wrapping_sub(chunk);
    }
    Ok(())
}

fn start_with_kernel<K: KeccakKernel>(
    kernel: K,
    rate: usize,
    function_name: &[u8],
    customization: &[u8],
) -> Result<KeccakSponge<K>> {
    let prefixed = !function_name.is_empty() || !customization.is_empty();
    let domain = if prefixed {
        CSHAKE_DOMAIN
    } else {
        SHAKE_DOMAIN
    };
    let mut sponge = KeccakSponge::new_with_kernel(kernel, rate, domain)?;
    if prefixed {
        absorb_left_encode(
            &mut sponge,
            u64::try_from(rate).map_err(|_| invalid(DETAIL_RATE))?,
        )?;
        absorb_encode_string(&mut sponge, function_name)?;
        absorb_encode_string(&mut sponge, customization)?;
        pad_to_rate(&mut sponge, rate)?;
    }
    Ok(sponge)
}

fn start(rate: usize, function_name: &[u8], customization: &[u8]) -> Result<KeccakSponge> {
    start_with_kernel(
        PortableKeccakKernel::new(),
        rate,
        function_name,
        customization,
    )
}

fn output_bits(length: usize) -> Result<u64> {
    u64::try_from(length)
        .map_err(|_| invalid(DETAIL_LENGTH))?
        .checked_mul(8)
        .ok_or_else(|| Error::overflow(DETAIL_LENGTH))
}

fn finish_xof(mut sponge: KeccakSponge) -> Result<ShakeReader> {
    absorb_right_encode(&mut sponge, 0)?;
    sponge.finalize()?;
    Ok(ShakeReader::from_sponge(sponge))
}

/// Streaming cSHAKE.
///
/// Construct with [`CShake::cshake128`] or [`CShake::cshake256`] (or
/// [`CShake::new`] for an explicit sponge rate), absorb with
/// [`CShake::update`], and read output with [`CShake::squeeze`] or
/// [`CShake::finalize`].
pub struct CShake {
    sponge: KeccakSponge,
}

impl CShake {
    /// Creates a cSHAKE instance for an explicit sponge rate.
    ///
    /// # Errors
    ///
    /// Rejects an invalid rate.
    pub fn new(rate: usize, function_name: &[u8], customization: &[u8]) -> Result<Self> {
        Ok(Self {
            sponge: start(rate, function_name, customization)?,
        })
    }

    /// Creates cSHAKE128 with a 168-byte rate.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn cshake128(function_name: &[u8], customization: &[u8]) -> Result<Self> {
        Self::new(SHAKE128_RATE, function_name, customization)
    }

    /// Creates cSHAKE256 with a 136-byte rate.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn cshake256(function_name: &[u8], customization: &[u8]) -> Result<Self> {
        Self::new(SHAKE256_RATE, function_name, customization)
    }

    /// Absorbs message bytes.
    ///
    /// # Errors
    ///
    /// Rejects calls after finalization.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        self.sponge.absorb(data)
    }

    /// Finalizes and returns an incremental output reader.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn finalize(mut self) -> Result<ShakeReader> {
        self.sponge.finalize()?;
        Ok(ShakeReader::from_sponge(self.sponge))
    }

    /// Finalizes and squeezes `out` in one call.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn squeeze(self, out: &mut [u8]) -> Result<()> {
        self.finalize()?.squeeze(out)
    }
}

/// Streaming KMAC.
///
/// Construct with [`Kmac::kmac128`] or [`Kmac::kmac256`] (or [`Kmac::new`] for
/// an explicit sponge rate), absorb with [`Kmac::update`], and finish with
/// [`Kmac::finalize`] for a fixed-length tag or [`Kmac::finalize_xof`] for
/// KMACXOF.
pub struct Kmac {
    sponge: KeccakSponge,
}

impl Kmac {
    /// Creates a KMAC instance for an explicit sponge rate.
    ///
    /// # Errors
    ///
    /// Rejects an invalid rate.
    pub fn new(rate: usize, key: &[u8], customization: &[u8]) -> Result<Self> {
        let mut sponge = start(rate, b"KMAC", customization)?;
        absorb_left_encode(
            &mut sponge,
            u64::try_from(rate).map_err(|_| invalid(DETAIL_RATE))?,
        )?;
        absorb_encode_string(&mut sponge, key)?;
        pad_to_rate(&mut sponge, rate)?;
        Ok(Self { sponge })
    }

    /// Creates KMAC128 with a 168-byte rate.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn kmac128(key: &[u8], customization: &[u8]) -> Result<Self> {
        Self::new(SHAKE128_RATE, key, customization)
    }

    /// Creates KMAC256 with a 136-byte rate.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn kmac256(key: &[u8], customization: &[u8]) -> Result<Self> {
        Self::new(SHAKE256_RATE, key, customization)
    }

    /// Absorbs message bytes.
    ///
    /// # Errors
    ///
    /// Rejects calls after finalization.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        self.sponge.absorb(data)
    }

    /// Finalizes and writes a fixed-length tag.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn finalize(mut self, out: &mut [u8]) -> Result<()> {
        let bits = output_bits(out.len())?;
        absorb_right_encode(&mut self.sponge, bits)?;
        self.sponge.finalize()?;
        self.sponge.squeeze(out)
    }

    /// Finalizes and returns an incremental KMACXOF reader.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn finalize_xof(self) -> Result<ShakeReader> {
        finish_xof(self.sponge)
    }
}

/// Streaming TupleHash.
///
/// Construct with [`TupleHash::tuple_hash128`] or
/// [`TupleHash::tuple_hash256`] (or [`TupleHash::new`] for an explicit sponge
/// rate), absorb one tuple element per [`TupleHash::update`] call, and finish
/// with [`TupleHash::finalize`] or [`TupleHash::finalize_xof`].
///
/// The tuple structure is part of the input: `update(&[])` is a distinct
/// element from omitting the call.
pub struct TupleHash {
    sponge: KeccakSponge,
}

impl TupleHash {
    /// Creates a TupleHash instance for an explicit sponge rate.
    ///
    /// # Errors
    ///
    /// Rejects an invalid rate.
    pub fn new(rate: usize, customization: &[u8]) -> Result<Self> {
        Ok(Self {
            sponge: start(rate, b"TupleHash", customization)?,
        })
    }

    /// Creates TupleHash128 with a 168-byte rate.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn tuple_hash128(customization: &[u8]) -> Result<Self> {
        Self::new(SHAKE128_RATE, customization)
    }

    /// Creates TupleHash256 with a 136-byte rate.
    ///
    /// # Errors
    ///
    /// Propagates sponge configuration errors.
    pub fn tuple_hash256(customization: &[u8]) -> Result<Self> {
        Self::new(SHAKE256_RATE, customization)
    }

    /// Absorbs one tuple element, encoded as `encode_string`.
    ///
    /// # Errors
    ///
    /// Rejects calls after finalization.
    pub fn update(&mut self, element: &[u8]) -> Result<()> {
        absorb_encode_string(&mut self.sponge, element)
    }

    /// Finalizes and writes a fixed-length digest.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn finalize(mut self, out: &mut [u8]) -> Result<()> {
        let bits = output_bits(out.len())?;
        absorb_right_encode(&mut self.sponge, bits)?;
        self.sponge.finalize()?;
        self.sponge.squeeze(out)
    }

    /// Finalizes and returns an incremental TupleHashXOF reader.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn finalize_xof(self) -> Result<ShakeReader> {
        finish_xof(self.sponge)
    }
}

/// Streaming ParallelHash.
///
/// Construct with [`ParallelHash::parallel_hash128`] or
/// [`ParallelHash::parallel_hash256`], absorb with [`ParallelHash::update`],
/// and finish with [`ParallelHash::finalize`] or
/// [`ParallelHash::finalize_xof`].
///
/// Message bytes are buffered into fixed `block_size` arrays. Four complete
/// blocks are hashed together: each block is absorbed into its own SHAKE inner
/// state, and the four states advance through one
/// [`KeccakKernel::permute_x4`] per rate chunk. A one-to-three block tail uses
/// the portable scalar sponge. Block sizes above [`MAX_PARALLEL_BLOCK`] are
/// rejected.
pub struct ParallelHash<K: KeccakKernel = PortableKeccakKernel> {
    outer: KeccakSponge<K>,
    pending: [SecretBytes<MAX_PARALLEL_BLOCK>; 4],
    pending_count: usize,
    block_size: usize,
    filled: usize,
    block_count: u64,
    inner_bytes: usize,
    rate: usize,
}

impl ParallelHash<PortableKeccakKernel> {
    /// Creates a ParallelHash instance for an explicit sponge rate.
    ///
    /// # Errors
    ///
    /// Rejects a zero or oversized block size and a rate that is not a
    /// ParallelHash128 or ParallelHash256 rate.
    pub fn new(rate: usize, block_size: usize, customization: &[u8]) -> Result<Self> {
        Self::new_with_kernel(PortableKeccakKernel::new(), rate, block_size, customization)
    }

    /// Creates ParallelHash128 with a 168-byte rate and 256-bit inner hash.
    ///
    /// # Errors
    ///
    /// Rejects a zero or oversized block size.
    pub fn parallel_hash128(block_size: usize, customization: &[u8]) -> Result<Self> {
        Self::new(SHAKE128_RATE, block_size, customization)
    }

    /// Creates ParallelHash256 with a 136-byte rate and 512-bit inner hash.
    ///
    /// # Errors
    ///
    /// Rejects a zero or oversized block size.
    pub fn parallel_hash256(block_size: usize, customization: &[u8]) -> Result<Self> {
        Self::new(SHAKE256_RATE, block_size, customization)
    }
}

impl<K: KeccakKernel> ParallelHash<K> {
    /// Creates a ParallelHash instance over a specific Keccak backend.
    ///
    /// The outer cSHAKE sponge and the batched inner permutations both use
    /// `kernel`; the one-to-three block tail uses the portable scalar sponge.
    ///
    /// # Errors
    ///
    /// Rejects a zero or oversized block size and a rate that is not a
    /// ParallelHash128 or ParallelHash256 rate.
    pub fn new_with_kernel(
        kernel: K,
        rate: usize,
        block_size: usize,
        customization: &[u8],
    ) -> Result<Self> {
        if block_size == 0 || block_size > MAX_PARALLEL_BLOCK {
            return Err(invalid(DETAIL_BLOCK));
        }
        let inner_bytes = match rate {
            SHAKE128_RATE => 32,
            SHAKE256_RATE => 64,
            _ => return Err(Error::unsupported(DETAIL_RATE)),
        };
        let mut outer = start_with_kernel(kernel, rate, b"ParallelHash", customization)?;
        absorb_left_encode(
            &mut outer,
            u64::try_from(block_size).map_err(|_| invalid(DETAIL_BLOCK))?,
        )?;
        Ok(Self {
            outer,
            pending: core::array::from_fn(|_| SecretBytes::zeroed()),
            pending_count: 0,
            block_size,
            filled: 0,
            block_count: 0,
            inner_bytes,
            rate,
        })
    }

    /// Absorbs message bytes, hashing complete blocks as they fill.
    ///
    /// # Errors
    ///
    /// Rejects calls after finalization or a malformed internal block.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        let mut rest = data;
        while !rest.is_empty() {
            let space = self.block_size.wrapping_sub(self.filled);
            let take = space.min(rest.len());
            let (chunk, remainder) = rest.split_at(take);
            let end = self.filled.wrapping_add(take);
            let current = self
                .pending
                .get_mut(self.pending_count)
                .ok_or_else(|| internal(DETAIL_BLOCK))?;
            let destination = current
                .as_mut_secret_slice()
                .get_mut(self.filled..end)
                .ok_or_else(|| internal(DETAIL_BLOCK))?;
            destination.copy_from_slice(chunk);
            self.filled = end;
            rest = remainder;
            if self.filled == self.block_size {
                self.filled = 0;
                self.pending_count = self.pending_count.wrapping_add(1);
                if self.pending_count == self.pending.len() {
                    self.process_batch()?;
                }
            }
        }
        Ok(())
    }

    /// Finalizes and writes a fixed-length digest.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn finalize(mut self, out: &mut [u8]) -> Result<()> {
        self.flush()?;
        self.absorb_epilogue(output_bits(out.len())?)?;
        self.outer.finalize()?;
        self.outer.squeeze(out)
    }

    /// Finalizes and returns an incremental ParallelHashXOF reader.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn finalize_xof(mut self) -> Result<ShakeReader<K>> {
        self.flush()?;
        self.absorb_epilogue(0)?;
        self.outer.finalize()?;
        Ok(ShakeReader::from_sponge(self.outer))
    }

    fn process_batch(&mut self) -> Result<()> {
        if self.pending_count != self.pending.len() {
            return Err(internal(DETAIL_BLOCK));
        }
        self.process_pending(4)
    }

    fn process_tail(&mut self) -> Result<()> {
        let count = self.pending_count;
        if count == 0 || count > self.pending.len() {
            return Err(internal(DETAIL_BLOCK));
        }
        self.process_pending(count)
    }

    fn process_pending(&mut self, count: usize) -> Result<()> {
        let mut blocks: [&[u8]; 4] = [&[]; 4];
        for (slot, pending) in blocks.iter_mut().zip(self.pending.iter()) {
            *slot = pending
                .as_secret_slice()
                .get(..self.block_size)
                .ok_or_else(|| internal(DETAIL_BLOCK))?;
        }
        let mut digests = [[0_u8; MAX_INNER_BYTES]; 4];
        {
            let kernel = self.outer.kernel();
            let selected = blocks.get(..count).unwrap_or(blocks.as_slice());
            inner_digests(kernel, self.rate, selected, self.inner_bytes, &mut digests)?;
        }
        for digest in digests.iter().take(count) {
            let output = digest
                .get(..self.inner_bytes)
                .ok_or_else(|| internal(DETAIL_BLOCK))?;
            self.outer.absorb(output)?;
        }
        let processed = u64::try_from(count).map_err(|_| internal(DETAIL_BLOCK))?;
        self.block_count = self.block_count.wrapping_add(processed);
        self.pending_count = 0;
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        if self.filled > 0 {
            if self.filled > self.block_size {
                return Err(internal(DETAIL_BLOCK));
            }
            let remaining = self.block_size.wrapping_sub(self.filled);
            let zeros = [0_u8; MAX_PARALLEL_BLOCK];
            let padding = zeros
                .get(..remaining)
                .ok_or_else(|| internal(DETAIL_BLOCK))?;
            let current = self
                .pending
                .get_mut(self.pending_count)
                .ok_or_else(|| internal(DETAIL_BLOCK))?;
            let destination = current
                .as_mut_secret_slice()
                .get_mut(self.filled..self.block_size)
                .ok_or_else(|| internal(DETAIL_BLOCK))?;
            destination.copy_from_slice(padding);
            self.filled = 0;
            self.pending_count = self.pending_count.wrapping_add(1);
        }
        if self.pending_count == self.pending.len() {
            self.process_batch()?;
        }
        if self.pending_count > 0 {
            self.process_tail()?;
        }
        Ok(())
    }

    fn absorb_epilogue(&mut self, bits: u64) -> Result<()> {
        absorb_right_encode(&mut self.outer, self.block_count)?;
        absorb_right_encode(&mut self.outer, bits)
    }
}

fn xor_lane_byte<const W: usize>(
    lanes: &mut [[u64; W]; STATE_LANES],
    buffer: usize,
    position: usize,
    byte: u8,
) -> Result<()> {
    let index = position.wrapping_div(8);
    let shift = u32::try_from(position.wrapping_rem(8).wrapping_mul(8))
        .map_err(|_| internal(DETAIL_STATE))?;
    let value = u64::from(byte)
        .checked_shl(shift)
        .ok_or_else(|| internal(DETAIL_STATE))?;
    let lane = lanes.get_mut(index).ok_or_else(|| internal(DETAIL_STATE))?;
    let slot = lane.get_mut(buffer).ok_or_else(|| internal(DETAIL_STATE))?;
    *slot ^= value;
    Ok(())
}

fn read_lane_byte<const W: usize>(
    lanes: &[[u64; W]; STATE_LANES],
    buffer: usize,
    position: usize,
) -> Result<u8> {
    let index = position.wrapping_div(8);
    let shift = u32::try_from(position.wrapping_rem(8).wrapping_mul(8))
        .map_err(|_| internal(DETAIL_STATE))?;
    let shifted = lanes
        .get(index)
        .and_then(|lane| lane.get(buffer))
        .copied()
        .ok_or_else(|| internal(DETAIL_STATE))?
        .checked_shr(shift)
        .ok_or_else(|| internal(DETAIL_STATE))?;
    let [byte, ..] = (shifted & 0xFF).to_le_bytes();
    Ok(byte)
}

/// Hashes one to four padded blocks, batching independent inner states.
///
/// Four blocks (or three, with one dummy state) share an x4 lane group, two
/// blocks share an x2 lane group, and a single block uses the scalar sponge.
fn inner_digests<K: KeccakKernel>(
    kernel: &K,
    rate: usize,
    blocks: &[&[u8]],
    inner_bytes: usize,
    digests: &mut [[u8; MAX_INNER_BYTES]; 4],
) -> Result<()> {
    match blocks.len() {
        1 => {
            let block = blocks
                .first()
                .copied()
                .ok_or_else(|| internal(DETAIL_BLOCK))?;
            let digest = digests.first_mut().ok_or_else(|| internal(DETAIL_BLOCK))?;
            inner_digest_scalar(rate, block, inner_bytes, digest)
        }
        2 => inner_digest_batch::<K, 2>(kernel, rate, blocks, inner_bytes, digests),
        3 | 4 => inner_digest_batch::<K, 4>(kernel, rate, blocks, inner_bytes, digests),
        _ => Err(invalid(DETAIL_BLOCK)),
    }
}

fn inner_digest_scalar(
    rate: usize,
    block: &[u8],
    inner_bytes: usize,
    digest: &mut [u8],
) -> Result<()> {
    if inner_bytes == 0 || inner_bytes > rate {
        return Err(invalid(DETAIL_BLOCK));
    }
    let mut inner = KeccakSponge::new(rate, SHAKE_DOMAIN)?;
    inner.absorb(block)?;
    inner.finalize()?;
    let output = digest
        .get_mut(..inner_bytes)
        .ok_or_else(|| internal(DETAIL_BLOCK))?;
    inner.squeeze(output)
}

fn inner_digest_batch<K: KeccakKernel, const W: usize>(
    kernel: &K,
    rate: usize,
    blocks: &[&[u8]],
    inner_bytes: usize,
    digests: &mut [[u8; MAX_INNER_BYTES]; 4],
) -> Result<()> {
    let block_size = blocks.first().map_or(0, |block| block.len());
    if block_size == 0 || inner_bytes == 0 || inner_bytes > rate || blocks.len() > W {
        return Err(invalid(DETAIL_BLOCK));
    }
    for block in blocks {
        if block.len() != block_size {
            return Err(invalid(DETAIL_BLOCK));
        }
    }
    let zeros = [0_u8; MAX_PARALLEL_BLOCK];
    let dummy = zeros
        .get(..block_size)
        .ok_or_else(|| internal(DETAIL_BLOCK))?;
    let mut lanes = [[0_u64; W]; STATE_LANES];
    let mut position = 0_usize;
    let mut offset = 0_usize;
    while offset < block_size {
        let take = rate
            .wrapping_sub(position)
            .min(block_size.wrapping_sub(offset));
        for buffer in 0..W {
            let block = blocks.get(buffer).copied().unwrap_or(dummy);
            let chunk = block
                .get(offset..offset.wrapping_add(take))
                .ok_or_else(|| internal(DETAIL_BLOCK))?;
            for (index, byte) in chunk.iter().enumerate() {
                xor_lane_byte(&mut lanes, buffer, position.wrapping_add(index), *byte)?;
            }
        }
        offset = offset.wrapping_add(take);
        position = position.wrapping_add(take);
        if position == rate {
            kernel.permute_lanes(&mut lanes)?;
            position = 0;
        }
    }
    for buffer in 0..W {
        xor_lane_byte(&mut lanes, buffer, position, SHAKE_DOMAIN)?;
        xor_lane_byte(&mut lanes, buffer, rate.wrapping_sub(1), 0x80)?;
    }
    kernel.permute_lanes(&mut lanes)?;
    for (buffer, digest) in digests.iter_mut().take(W).enumerate() {
        for index in 0..inner_bytes {
            let byte = read_lane_byte(&lanes, buffer, index)?;
            if let Some(slot) = digest.get_mut(index) {
                *slot = byte;
            }
        }
    }
    for lane in lanes.iter_mut() {
        zeroize_volatile_u64(lane);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CShake, Kmac, MAX_INNER_BYTES, ParallelHash, SHAKE_DOMAIN, TupleHash, bytepad,
        encode_string, inner_digests, left_encode, right_encode,
    };
    use crate::keccak::{KeccakSponge, SHAKE128_RATE, SHAKE256_RATE, Shake128};
    use crate::keccak_kernel::PortableKeccakKernel;
    use pqcore_types::Result;

    fn xorshift(value: &mut u64) -> u64 {
        let mut state = *value;
        state ^= state.wrapping_shl(13);
        state ^= state.wrapping_shr(7);
        state ^= state.wrapping_shl(17);
        *value = state;
        state
    }

    fn encoded(value: u64) -> Result<([u8; 9], usize)> {
        let mut buffer = [0_u8; 9];
        let length = left_encode(value, &mut buffer)?;
        Ok((buffer, length))
    }

    fn right_encoded(value: u64) -> Result<([u8; 9], usize)> {
        let mut buffer = [0_u8; 9];
        let length = right_encode(value, &mut buffer)?;
        Ok((buffer, length))
    }

    #[test]
    fn left_encode_matches_sp800_185_examples() -> Result<()> {
        let (buffer, length) = encoded(0)?;
        assert_eq!(buffer.get(..length), Some([0x01, 0x00].as_slice()));
        let (buffer, length) = encoded(1)?;
        assert_eq!(buffer.get(..length), Some([0x01, 0x01].as_slice()));
        let (buffer, length) = encoded(256)?;
        assert_eq!(buffer.get(..length), Some([0x02, 0x01, 0x00].as_slice()));
        let (buffer, length) = encoded(168)?;
        assert_eq!(buffer.get(..length), Some([0x01, 0xA8].as_slice()));
        Ok(())
    }

    #[test]
    fn right_encode_matches_sp800_185_examples() -> Result<()> {
        let (buffer, length) = right_encoded(0)?;
        assert_eq!(buffer.get(..length), Some([0x00, 0x01].as_slice()));
        let (buffer, length) = right_encoded(256)?;
        assert_eq!(buffer.get(..length), Some([0x01, 0x00, 0x02].as_slice()));
        let (buffer, length) = right_encoded(3)?;
        assert_eq!(buffer.get(..length), Some([0x03, 0x01].as_slice()));
        Ok(())
    }

    #[test]
    fn encode_string_and_bytepad_match_examples() -> Result<()> {
        let mut buffer = [0_u8; 200];
        let length = encode_string(b"", &mut buffer)?;
        assert_eq!(buffer.get(..length), Some([0x01, 0x00].as_slice()));
        let length = encode_string(b"Email Signature", &mut buffer)?;
        assert_eq!(length, 17);
        assert_eq!(
            buffer.get(..length),
            Some(
                [
                    0x01, 0x78, b'E', b'm', b'a', b'i', b'l', b' ', b'S', b'i', b'g', b'n', b'a',
                    b't', b'u', b'r', b'e',
                ]
                .as_slice()
            )
        );
        let mut padded = [0_u8; 200];
        let encoded = buffer.get(..length).unwrap_or(buffer.as_slice());
        let padded_length = bytepad(encoded, 168, &mut padded)?;
        assert_eq!(padded_length, 168);
        assert_eq!(padded.first(), Some(&0x01));
        assert_eq!(padded.get(1), Some(&0xA8));
        assert_eq!(padded.get(2), Some(&0x01));
        assert_eq!(padded.get(3), Some(&0x78));
        assert!(
            padded
                .get(19..168)
                .is_some_and(|tail| tail.iter().all(|byte| *byte == 0))
        );
        Ok(())
    }

    #[test]
    fn empty_cshake_is_shake() -> Result<()> {
        let message = b"abc";
        let mut cshake = CShake::cshake128(b"", b"")?;
        cshake.update(message)?;
        let mut ours = [0_u8; 64];
        cshake.squeeze(&mut ours)?;
        let mut shake = Shake128::new()?;
        shake.update(message)?;
        let mut reference = [0_u8; 64];
        shake.squeeze(&mut reference)?;
        assert_eq!(ours, reference);
        Ok(())
    }

    #[test]
    fn chunked_updates_match_one_shot() -> Result<()> {
        // Under Miri the message, chunk width, and split point are reduced
        // while keeping every streaming and split/join check; normal targets
        // run the full 300-byte matrix.
        #[cfg(not(miri))]
        let (message_len, chunk_size, split_at) = (300_usize, 37_usize, 150_usize);
        #[cfg(miri)]
        let (message_len, chunk_size, split_at) = (20_usize, 7_usize, 10_usize);
        let mut message = [0_u8; 300];
        for (index, byte) in message.iter_mut().take(message_len).enumerate() {
            *byte = u8::try_from(index % 251).unwrap_or(0);
        }
        let message = message
            .get(..message_len)
            .ok_or_else(|| pqcore_types::Error::internal(0x0505))?;
        let mut one = Kmac::kmac128(b"key", b"tag")?;
        one.update(message)?;
        let mut expected = [0_u8; 32];
        one.finalize(&mut expected)?;

        let mut chunked = Kmac::kmac128(b"key", b"tag")?;
        for chunk in message.chunks(chunk_size) {
            chunked.update(chunk)?;
        }
        let mut actual = [0_u8; 32];
        chunked.finalize(&mut actual)?;
        assert_eq!(actual, expected);

        let mut split = TupleHash::tuple_hash128(b"tag")?;
        split.update(message.get(..split_at).unwrap_or(&[]))?;
        split.update(message.get(split_at..).unwrap_or(&[]))?;
        let mut split_digest = [0_u8; 32];
        split.finalize(&mut split_digest)?;
        let mut joined = TupleHash::tuple_hash128(b"tag")?;
        joined.update(message)?;
        let mut joined_digest = [0_u8; 32];
        joined.finalize(&mut joined_digest)?;
        assert_ne!(split_digest, joined_digest);
        Ok(())
    }

    #[test]
    fn parallel_hash_streaming_matches_block_updates() -> Result<()> {
        // Under Miri the message and squeezed output shrink to one block so
        // the streaming/one-shot and fixed/XOF comparisons still run; normal
        // targets cover the 200-byte multi-block matrix.
        #[cfg(not(miri))]
        let (message_len, output_len) = (200_usize, 80_usize);
        #[cfg(miri)]
        let (message_len, output_len) = (16_usize, 16_usize);
        let mut message = [0_u8; 200];
        for (index, byte) in message.iter_mut().take(message_len).enumerate() {
            *byte = u8::try_from(index % 251).unwrap_or(0);
        }
        let message = message
            .get(..message_len)
            .ok_or_else(|| pqcore_types::Error::internal(0x0506))?;
        let mut one = ParallelHash::parallel_hash128(16, b"tag")?;
        one.update(message)?;
        let mut expected = [0_u8; 32];
        one.finalize(&mut expected)?;

        let mut chunked = ParallelHash::parallel_hash128(16, b"tag")?;
        for chunk in message.chunks(7) {
            chunked.update(chunk)?;
        }
        let mut actual = [0_u8; 32];
        chunked.finalize(&mut actual)?;
        assert_eq!(actual, expected);

        let mut streaming = ParallelHash::parallel_hash256(16, b"tag")?;
        for chunk in message.chunks(13) {
            streaming.update(chunk)?;
        }
        let mut reader = streaming.finalize_xof()?;
        let mut streamed = [0_u8; 80];
        let streamed = streamed
            .get_mut(..output_len)
            .ok_or_else(|| pqcore_types::Error::internal(0x0507))?;
        reader.squeeze(streamed)?;

        let mut one_shot = ParallelHash::parallel_hash256(16, b"tag")?;
        one_shot.update(message)?;
        let mut reference = [0_u8; 80];
        let reference = reference
            .get_mut(..output_len)
            .ok_or_else(|| pqcore_types::Error::internal(0x0508))?;
        let mut reader = one_shot.finalize_xof()?;
        reader.squeeze(reference)?;
        assert_eq!(&*streamed, &*reference);

        let mut fixed = ParallelHash::parallel_hash256(16, b"tag")?;
        fixed.update(message)?;
        let mut truncated = [0_u8; 80];
        fixed.finalize(&mut truncated)?;
        assert_ne!(truncated.get(..output_len).unwrap_or(&[]), &*reference);
        Ok(())
    }

    #[test]
    fn inner_digests_match_scalar_sponge() -> Result<()> {
        let kernel = PortableKeccakKernel::new();
        let mut seed = 0x1234_5678_9ABC_DEF0_u64;
        // Full cross-check outside Miri; under Miri the interpreter cost of
        // hundreds of sponge comparisons is scaled to a representative set so
        // the check still runs without an exclusion.
        #[cfg(not(miri))]
        let block_sizes = [
            1_usize, 7, 8, 63, 64, 135, 136, 137, 167, 168, 169, 200, 273,
        ];
        #[cfg(miri)]
        let block_sizes = [1_usize];
        #[cfg(not(miri))]
        let inner_lengths = [1_usize, 8, 31, 32, 33, 63, 64];
        #[cfg(miri)]
        let inner_lengths = [64_usize];
        let max_count = if cfg!(miri) { 2 } else { 4 };
        #[cfg(not(miri))]
        let rates: &[usize] = &[SHAKE128_RATE, SHAKE256_RATE];
        #[cfg(miri)]
        let rates: &[usize] = &[SHAKE256_RATE];
        for &rate in rates {
            for block_size in block_sizes {
                for inner_bytes in inner_lengths {
                    let mut storage = [[0_u8; 273]; 4];
                    for block in storage.iter_mut() {
                        for byte in block.iter_mut().take(block_size) {
                            *byte = u8::try_from(xorshift(&mut seed) & 0xFF).unwrap_or(0);
                        }
                    }
                    let mut blocks: [&[u8]; 4] = [&[]; 4];
                    for (slot, block) in blocks.iter_mut().zip(storage.iter()) {
                        *slot = block.get(..block_size).unwrap_or(&[]);
                    }
                    for count in 1..=max_count {
                        let selected = blocks.get(..count).unwrap_or(&[]);
                        let mut digests = [[0_u8; MAX_INNER_BYTES]; 4];
                        inner_digests(&kernel, rate, selected, inner_bytes, &mut digests)?;
                        for (digest, block) in digests.iter().zip(selected.iter()) {
                            let mut sponge = KeccakSponge::new(rate, SHAKE_DOMAIN)?;
                            sponge.absorb(block)?;
                            sponge.finalize()?;
                            let mut expected = [0_u8; MAX_INNER_BYTES];
                            let output = expected
                                .get_mut(..inner_bytes)
                                .ok_or_else(|| pqcore_types::Error::internal(0x0504))?;
                            sponge.squeeze(output)?;
                            assert_eq!(digest.get(..inner_bytes), expected.get(..inner_bytes));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_parallel_parameters_are_rejected() {
        assert!(ParallelHash::parallel_hash128(0, b"").is_err());
        assert!(ParallelHash::parallel_hash128(super::MAX_PARALLEL_BLOCK + 1, b"").is_err());
        assert!(ParallelHash::new(8, 8, b"").is_err());
        assert!(ParallelHash::new(SHAKE128_RATE, 8, b"").is_ok());
        assert!(ParallelHash::new(SHAKE256_RATE, 8, b"").is_ok());
    }
}
