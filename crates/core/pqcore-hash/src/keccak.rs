//! Keccak-f\[1600\], the FIPS 202 sponge, SHA-3, and SHAKE.
//!
//! All lane and buffer access goes through checked accessors; all index
//! arithmetic uses explicit wrapping operations, so malformed lengths cannot
//! panic or overflow. Sponge state is volatile-zeroized on drop.

use pqcore_secret::zeroize_volatile_u64;
use pqcore_types::error::{Error, Result};
use pqcore_types::traits::{Hash, Xof};

use crate::keccak_kernel::{KeccakKernel, PortableKeccakKernel};

/// Number of lanes in the Keccak state.
pub const STATE_LANES: usize = 25;
/// Keccak state: 25 lanes of 64 bits.
pub type State = [u64; STATE_LANES];

const ROUNDS: usize = 24;
/// Maximum sponge rate in bytes.
pub const MAX_RATE_BYTES: usize = 200;
/// SHA3-224 sponge rate in bytes.
pub const SHA3_224_RATE: usize = 144;
/// SHA3-256 sponge rate in bytes.
pub const SHA3_256_RATE: usize = 136;
/// SHA3-384 sponge rate in bytes.
pub const SHA3_384_RATE: usize = 104;
/// SHA3-512 sponge rate in bytes.
pub const SHA3_512_RATE: usize = 72;
/// SHAKE128 sponge rate in bytes.
pub const SHAKE128_RATE: usize = 168;
/// SHAKE256 sponge rate in bytes.
pub const SHAKE256_RATE: usize = 136;
const SHAKE_DOMAIN: u8 = 0x1F;
const SHA3_DOMAIN: u8 = 0x06;

const DETAIL_RATE: u32 = 0x0201;
const DETAIL_STATE: u32 = 0x0202;
const DETAIL_LENGTH: u32 = 0x0203;

const ROUND_CONSTANTS: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTATION: [u32; STATE_LANES] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn lane(state: &State, index: usize) -> u64 {
    match state.get(index) {
        Some(value) => *value,
        None => 0,
    }
}

fn set_lane(state: &mut State, index: usize, value: u64) {
    if let Some(slot) = state.get_mut(index) {
        *slot = value;
    }
}

fn rotation(index: usize) -> u32 {
    match ROTATION.get(index) {
        Some(value) => *value,
        None => 0,
    }
}

fn theta(state: &mut State, parity: &mut [u64; 5], delta: &mut [u64; 5]) {
    for (x, slot) in parity.iter_mut().enumerate() {
        *slot = lane(state, x)
            ^ lane(state, x.wrapping_add(5_usize))
            ^ lane(state, x.wrapping_add(10_usize))
            ^ lane(state, x.wrapping_add(15_usize))
            ^ lane(state, x.wrapping_add(20_usize));
    }
    for (x, slot) in delta.iter_mut().enumerate() {
        let previous = match parity.get(x.wrapping_add(4_usize).wrapping_rem(5_usize)) {
            Some(value) => *value,
            None => 0,
        };
        let next = match parity.get(x.wrapping_add(1_usize).wrapping_rem(5_usize)) {
            Some(value) => value.rotate_left(1),
            None => 0,
        };
        *slot = previous ^ next;
    }
    for y in 0..5_usize {
        for x in 0..5_usize {
            let index = x.wrapping_add(5_usize.wrapping_mul(y));
            let d = match delta.get(x) {
                Some(value) => *value,
                None => 0,
            };
            set_lane(state, index, lane(state, index) ^ d);
        }
    }
}

fn rho_and_pi(state: &mut State, permuted: &mut State) {
    for y in 0..5_usize {
        for x in 0..5_usize {
            let source = x.wrapping_add(5_usize.wrapping_mul(y));
            let destination_x = y;
            let destination_y = 2_usize
                .wrapping_mul(x)
                .wrapping_add(3_usize.wrapping_mul(y))
                .wrapping_rem(5_usize);
            let destination = destination_x.wrapping_add(5_usize.wrapping_mul(destination_y));
            let value = lane(state, source).rotate_left(rotation(source));
            set_lane(permuted, destination, value);
        }
    }
    for (destination, source) in state.iter_mut().zip(permuted.iter()) {
        *destination = *source;
    }
}

fn chi(state: &mut State, result: &mut State) {
    for y in 0..5_usize {
        for x in 0..5_usize {
            let index = x.wrapping_add(5_usize.wrapping_mul(y));
            let next = x
                .wrapping_add(1_usize)
                .wrapping_rem(5_usize)
                .wrapping_add(5_usize.wrapping_mul(y));
            let next_next = x
                .wrapping_add(2_usize)
                .wrapping_rem(5_usize)
                .wrapping_add(5_usize.wrapping_mul(y));
            let value = lane(state, index) ^ ((!lane(state, next)) & lane(state, next_next));
            set_lane(result, index, value);
        }
    }
    for (destination, source) in state.iter_mut().zip(result.iter()) {
        *destination = *source;
    }
}

fn iota(state: &mut State, round: usize) {
    if let Some(constant) = ROUND_CONSTANTS.get(round)
        && let Some(first) = state.first_mut()
    {
        *first ^= *constant;
    }
}

/// Applies all 24 Keccak-f\[1600\] rounds in place.
pub fn keccak_f1600(state: &mut State) {
    // Scratch buffers hold secret-derived state. Each is fully overwritten per
    // round, and all are volatile-zeroized once after the final round so no
    // copy of the state survives the permutation.
    let mut parity = [0_u64; 5];
    let mut delta = [0_u64; 5];
    let mut permuted = [0_u64; STATE_LANES];
    let mut result = [0_u64; STATE_LANES];
    for round in 0..ROUNDS {
        theta(state, &mut parity, &mut delta);
        rho_and_pi(state, &mut permuted);
        chi(state, &mut result);
        iota(state, round);
    }
    zeroize_volatile_u64(&mut parity);
    zeroize_volatile_u64(&mut delta);
    zeroize_volatile_u64(&mut permuted);
    zeroize_volatile_u64(&mut result);
}

pub(crate) fn valid_rate(rate: usize) -> bool {
    rate > 0 && rate <= MAX_RATE_BYTES && rate.is_multiple_of(8)
}

/// Validates the two padding positions for a sponge in a given state.
///
/// Returns `(domain_position, final_bit_position)` when `position < rate` and
/// `rate` is a valid sponge rate.
pub(crate) fn padding_positions(position: usize, rate: usize) -> Option<(usize, usize)> {
    if valid_rate(rate) && position < rate {
        Some((position, rate.wrapping_sub(1)))
    } else {
        None
    }
}

/// Returns the byte position to read from the current squeeze block.
///
/// Returns `None` unless `position < rate` and both indices fit the state.
pub(crate) fn squeeze_position(position: usize, rate: usize) -> Option<usize> {
    if valid_rate(rate) && position < rate && position < MAX_RATE_BYTES {
        Some(position)
    } else {
        None
    }
}

/// Advances a validated squeeze position without wrapping past `rate`.
pub(crate) fn advance_squeeze_position(position: usize, rate: usize) -> Option<usize> {
    if squeeze_position(position, rate).is_some() {
        let next = position.wrapping_add(1);
        Some(next)
    } else {
        None
    }
}

fn lane_index(position: usize) -> Option<usize> {
    let index = position.wrapping_div(8);
    if index < STATE_LANES {
        Some(index)
    } else {
        None
    }
}

fn byte_shift(position: usize) -> Option<u32> {
    let bits = position.wrapping_rem(8).wrapping_mul(8);
    u32::try_from(bits).ok()
}

fn squeeze_byte(state: &State, position: usize) -> Result<u8> {
    let index = lane_index(position).ok_or(Error::internal(DETAIL_STATE))?;
    let shift = byte_shift(position).ok_or(Error::internal(DETAIL_STATE))?;
    let shifted = lane(state, index)
        .checked_shr(shift)
        .ok_or(Error::internal(DETAIL_STATE))?;
    // Branchless narrowing: the mask guarantees a value below 256, and a
    // fallible conversion would branch on secret-derived bits.
    let [byte, _, _, _, _, _, _, _] = (shifted & 0xFF).to_le_bytes();
    Ok(byte)
}

/// Sponge construction over Keccak-f\[1600\].
///
/// `K` selects the Keccak backend. The default [`PortableKeccakKernel`] keeps
/// the plain `KeccakSponge` name working as the scalar sponge; an accelerated
/// backend is installed with [`KeccakSponge::new_with_kernel`].
pub struct KeccakSponge<K: KeccakKernel = PortableKeccakKernel> {
    state: State,
    rate: usize,
    position: usize,
    domain: u8,
    squeezing: bool,
    kernel: K,
}

impl KeccakSponge<PortableKeccakKernel> {
    /// Creates a sponge with a byte rate and domain-separation suffix.
    ///
    /// # Errors
    ///
    /// Rejects a zero rate, a rate above 200, or a rate that is not a multiple
    /// of eight.
    pub fn new(rate: usize, domain: u8) -> Result<Self> {
        Self::new_with_kernel(PortableKeccakKernel::new(), rate, domain)
    }
}

impl<K: KeccakKernel> KeccakSponge<K> {
    /// Creates a sponge over a specific Keccak backend.
    ///
    /// # Errors
    ///
    /// Rejects a zero rate, a rate above 200, or a rate that is not a multiple
    /// of eight.
    pub fn new_with_kernel(kernel: K, rate: usize, domain: u8) -> Result<Self> {
        if !valid_rate(rate) {
            return Err(Error::invalid_argument(DETAIL_RATE));
        }
        Ok(Self {
            state: [0_u64; STATE_LANES],
            rate,
            position: 0,
            domain,
            squeezing: false,
            kernel,
        })
    }

    /// Returns the configured Keccak backend.
    pub const fn kernel(&self) -> &K {
        &self.kernel
    }

    /// Returns the configured byte rate.
    pub const fn rate(&self) -> usize {
        self.rate
    }

    /// Returns `true` once finalization has started squeezing.
    pub const fn is_squeezing(&self) -> bool {
        self.squeezing
    }

    /// Returns the current block position.
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Absorbs bytes while the sponge is absorbing.
    ///
    /// # Errors
    ///
    /// Rejects calls after finalization.
    pub fn absorb(&mut self, data: &[u8]) -> Result<()> {
        if self.squeezing {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        for byte in data {
            let position =
                squeeze_position(self.position, self.rate).ok_or(Error::internal(DETAIL_STATE))?;
            self.xor_at(position, *byte)?;
            self.position = advance_squeeze_position(position, self.rate)
                .ok_or(Error::internal(DETAIL_STATE))?;
            if self.position == self.rate {
                self.permute()?;
                self.position = 0;
            }
        }
        Ok(())
    }

    /// Applies domain separation and padding, then switches to squeezing.
    ///
    /// # Errors
    ///
    /// Rejects a second finalization.
    pub fn finalize(&mut self) -> Result<()> {
        if self.squeezing {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        let (suffix_position, final_position) =
            padding_positions(self.position, self.rate).ok_or(Error::internal(DETAIL_STATE))?;
        self.xor_at(suffix_position, self.domain)?;
        self.xor_at(final_position, 0x80)?;
        self.permute()?;
        self.position = 0;
        self.squeezing = true;
        Ok(())
    }

    /// Squeezes bytes after finalization.
    ///
    /// # Errors
    ///
    /// Rejects calls before finalization.
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<()> {
        if !self.squeezing {
            return Err(Error::invalid_state(DETAIL_STATE));
        }
        for destination in out {
            if self.position == self.rate {
                self.permute()?;
                self.position = 0;
            }
            let position =
                squeeze_position(self.position, self.rate).ok_or(Error::internal(DETAIL_STATE))?;
            *destination = squeeze_byte(&self.state, position)?;
            self.position = advance_squeeze_position(position, self.rate)
                .ok_or(Error::internal(DETAIL_STATE))?;
        }
        Ok(())
    }

    fn permute(&mut self) -> Result<()> {
        self.kernel.permute(&mut self.state)
    }

    fn xor_at(&mut self, position: usize, byte: u8) -> Result<()> {
        if position >= self.rate {
            return Err(Error::internal(DETAIL_STATE));
        }
        let index = lane_index(position).ok_or(Error::internal(DETAIL_STATE))?;
        let shift = byte_shift(position).ok_or(Error::internal(DETAIL_STATE))?;
        let value = u64::from(byte)
            .checked_shl(shift)
            .ok_or(Error::internal(DETAIL_STATE))?;
        if let Some(lane) = self.state.get_mut(index) {
            *lane ^= value;
            Ok(())
        } else {
            Err(Error::internal(DETAIL_STATE))
        }
    }
}

impl<K: KeccakKernel> Drop for KeccakSponge<K> {
    fn drop(&mut self) {
        zeroize_volatile_u64(&mut self.state);
    }
}

macro_rules! sha3_type {
    ($name:ident, $rate:expr, $output:expr, $doc:expr) => {
        #[doc = $doc]
        pub struct $name {
            sponge: KeccakSponge,
        }

        impl $name {
            /// Creates an empty instance.
            ///
            /// # Errors
            ///
            /// Propagates sponge configuration errors.
            pub fn new() -> Result<Self> {
                Ok(Self {
                    sponge: KeccakSponge::new($rate, SHA3_DOMAIN)?,
                })
            }

            /// Absorbs input.
            ///
            /// # Errors
            ///
            /// Propagates sponge state errors.
            pub fn update(&mut self, data: &[u8]) -> Result<()> {
                self.sponge.absorb(data)
            }

            /// Finalizes and returns the digest.
            ///
            /// # Errors
            ///
            /// Propagates sponge state errors.
            pub fn digest(mut self) -> Result<[u8; $output]> {
                self.sponge.finalize()?;
                let mut out = [0_u8; $output];
                self.sponge.squeeze(&mut out)?;
                Ok(out)
            }
        }

        impl Hash for $name {
            const OUTPUT_BYTES: usize = $output;

            fn hash(input: &[u8], out: &mut [u8]) -> Result<()> {
                if out.len() != Self::OUTPUT_BYTES {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                let mut instance = Self::new()?;
                instance.update(input)?;
                let digest = instance.digest()?;
                out.copy_from_slice(&digest);
                Ok(())
            }
        }
    };
}

sha3_type!(Sha3_224, SHA3_224_RATE, 28, "SHA3-224.");
sha3_type!(Sha3_256, SHA3_256_RATE, 32, "SHA3-256.");
sha3_type!(Sha3_384, SHA3_384_RATE, 48, "SHA3-384.");
sha3_type!(Sha3_512, SHA3_512_RATE, 64, "SHA3-512.");

/// Finalized SHAKE state that supports incremental output.
pub struct ShakeReader<K: KeccakKernel = PortableKeccakKernel> {
    sponge: KeccakSponge<K>,
}

impl<K: KeccakKernel> ShakeReader<K> {
    /// Wraps an already finalized sponge.
    pub(crate) const fn from_sponge(sponge: KeccakSponge<K>) -> Self {
        Self { sponge }
    }

    /// Squeezes the next `out.len()` bytes of output.
    ///
    /// Repeated calls concatenate to the one-shot output. A zero-length call
    /// is a no-op.
    ///
    /// # Errors
    ///
    /// Propagates sponge state errors.
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<()> {
        self.sponge.squeeze(out)
    }
}

macro_rules! shake_type {
    ($name:ident, $rate:expr, $doc:expr) => {
        #[doc = $doc]
        pub struct $name {
            sponge: KeccakSponge,
        }

        impl $name {
            /// Creates an empty instance.
            ///
            /// # Errors
            ///
            /// Propagates sponge configuration errors.
            pub fn new() -> Result<Self> {
                Ok(Self {
                    sponge: KeccakSponge::new($rate, SHAKE_DOMAIN)?,
                })
            }

            /// Absorbs input.
            ///
            /// # Errors
            ///
            /// Propagates sponge state errors.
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
                Ok(ShakeReader {
                    sponge: self.sponge,
                })
            }

            /// Finalizes and squeezes `out` in one call.
            ///
            /// # Errors
            ///
            /// Propagates sponge state errors.
            pub fn squeeze(self, out: &mut [u8]) -> Result<()> {
                let mut reader = self.finalize()?;
                reader.squeeze(out)
            }
        }

        impl Xof for $name {
            fn squeeze(input: &[u8], out: &mut [u8]) -> Result<()> {
                if out.is_empty() {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                let mut instance = Self::new()?;
                instance.update(input)?;
                Self::squeeze(instance, out)
            }
        }
    };
}

shake_type!(Shake128, SHAKE128_RATE, "SHAKE128.");
shake_type!(Shake256, SHAKE256_RATE, "SHAKE256.");

/// Returns the rate configured for a named FIPS 202 function.
///
/// Returns `None` for an unknown name. Supported names are `SHA3-224`,
/// `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE128`, and `SHAKE256`.
pub const fn named_rate(name: &str) -> Option<usize> {
    match name.as_bytes() {
        b"SHA3-224" => Some(SHA3_224_RATE),
        b"SHA3-256" => Some(SHA3_256_RATE),
        b"SHA3-384" => Some(SHA3_384_RATE),
        b"SHA3-512" => Some(SHA3_512_RATE),
        b"SHAKE128" => Some(SHAKE128_RATE),
        b"SHAKE256" => Some(SHAKE256_RATE),
        _ => None,
    }
}

#[cfg(kani)]
impl KeccakSponge {
    /// Test hook exposing the internal block position to Kani proofs.
    pub(crate) const fn proof_position(&self) -> usize {
        self.position
    }

    /// Test hook exposing the internal squeezing flag to Kani proofs.
    pub(crate) const fn proof_squeezing(&self) -> bool {
        self.squeezing
    }
}
