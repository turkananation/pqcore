//! Batched hashing of independent messages.
//!
//! Multi-buffer hashing hashes `N` independent messages with one interleaved
//! state per lane, which is the shape that SIMD backends accelerate (the
//! Keccak x4 kernel already exists for SHAKE). This module defines the
//! allocation-free batched entry points and their portable reference
//! implementation; a SIMD backend can replace the inner driver without
//! changing the interface.
//!
//! The caller supplies the domain formatting as a list of byte parts per
//! lane, so the hash API stays independent of any algorithm's encoding.

use pqcore_types::error::{Error, Result};

use crate::{Sha256, Sha512, Shake256};

/// Independent messages processed per batched call.
pub const LANES: usize = 4;

/// Batched hash backend.
///
/// Algorithm crates accept `&impl MultibufferHash` through their kernel
/// traits, so a SIMD backend can be substituted without changing callers.
/// Implementations must return exactly the bytes of the corresponding
/// one-shot hasher for every lane.
pub trait MultibufferHash {
    /// Hashes four independent messages with SHA-256.
    ///
    /// # Errors
    ///
    /// Returns a typed error for hashing failures or outputs longer than 32
    /// bytes.
    fn sha256(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()>;

    /// Hashes four independent messages with SHA-512.
    ///
    /// # Errors
    ///
    /// Returns a typed error for hashing failures or outputs longer than 64
    /// bytes.
    fn sha512(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()>;

    /// Extends four independent messages with SHAKE256.
    ///
    /// # Errors
    ///
    /// Returns a typed error for sponge failures.
    fn shake256(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()>;
}

/// Portable reference backend.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortableMultibuffer;

impl PortableMultibuffer {
    /// Creates the stateless portable backend.
    pub const fn new() -> Self {
        Self
    }
}

impl MultibufferHash for PortableMultibuffer {
    fn sha256(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
        sha256_batched(messages, outputs)
    }

    fn sha512(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
        sha512_batched(messages, outputs)
    }

    fn shake256(&self, messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
        shake256_batched(messages, outputs)
    }
}

const DETAIL_LENGTH: u32 = 0x0A01;

/// Checks that an output buffer fits the digest width.
fn check_output(output: &[u8], width: usize) -> Result<()> {
    if output.len() > width {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    Ok(())
}

/// Hashes four independent messages with SHA-256.
///
/// Each message is the concatenation of its parts. `outputs[i]` receives the
/// first `outputs[i].len()` bytes of the digest for lane `i`.
///
/// # Errors
///
/// Returns a typed error for hashing failures or an output longer than the
/// 32-byte digest.
pub fn sha256_batched(messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
    for (message, output) in messages.into_iter().zip(outputs) {
        check_output(output, 32)?;
        let mut hasher = Sha256::new();
        for part in message {
            hasher.update(part)?;
        }
        let digest = hasher.digest()?;
        output.copy_from_slice(
            digest
                .get(..output.len())
                .ok_or_else(|| Error::invalid_length(DETAIL_LENGTH))?,
        );
    }
    Ok(())
}

/// Hashes four independent messages with SHA-512.
///
/// # Errors
///
/// Returns a typed error for hashing failures or an output longer than the
/// 64-byte digest.
pub fn sha512_batched(messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
    for (message, output) in messages.into_iter().zip(outputs) {
        check_output(output, 64)?;
        let mut hasher = Sha512::new();
        for part in message {
            hasher.update(part)?;
        }
        let digest = hasher.digest()?;
        output.copy_from_slice(
            digest
                .get(..output.len())
                .ok_or_else(|| Error::invalid_length(DETAIL_LENGTH))?,
        );
    }
    Ok(())
}

/// Extends four independent messages with SHAKE256.
///
/// # Errors
///
/// Returns a typed error for sponge failures.
pub fn shake256_batched(messages: [&[&[u8]]; LANES], outputs: [&mut [u8]; LANES]) -> Result<()> {
    for (message, output) in messages.into_iter().zip(outputs) {
        let mut hasher = Shake256::new()?;
        for part in message {
            hasher.update(part)?;
        }
        hasher.squeeze(output)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{LANES, sha256_batched, sha512_batched, shake256_batched};
    use crate::{Sha256, Sha512, Shake256};

    fn lane_data(lane: usize) -> [[u8; 5]; 3] {
        core::array::from_fn(|part| {
            core::array::from_fn(|index| {
                u8::try_from(
                    lane.wrapping_mul(31)
                        .wrapping_add(part.wrapping_mul(7))
                        .wrapping_add(index),
                )
                .unwrap_or(0)
            })
        })
    }

    fn lane_slices(data: &[[u8; 5]; 3]) -> [&[u8]; 3] {
        core::array::from_fn(|part| data.get(part).map(|part| part.as_slice()).unwrap_or(&[]))
    }

    #[test]
    fn batched_sha256_matches_one_shot() {
        let all = [lane_data(0), lane_data(1), lane_data(2), lane_data(3)];
        let [d0, d1, d2, d3] = &all;
        let (m0, m1, m2, m3) = (
            lane_slices(d0),
            lane_slices(d1),
            lane_slices(d2),
            lane_slices(d3),
        );
        let messages: [&[&[u8]]; LANES] =
            [m0.as_slice(), m1.as_slice(), m2.as_slice(), m3.as_slice()];
        let mut outputs = [[0_u8; 32]; LANES];
        let refs: [&mut [u8]; LANES] = outputs.each_mut().map(|output| output.as_mut_slice());
        assert!(sha256_batched(messages, refs).is_ok());
        for (lane, digest) in outputs.iter().enumerate() {
            let mut hasher = Sha256::new();
            for part in messages.get(lane).copied().unwrap_or(&[]) {
                assert!(hasher.update(part).is_ok());
            }
            assert_eq!(hasher.digest().unwrap_or([0; 32]), *digest, "lane {lane}");
        }
    }

    #[test]
    fn batched_sha512_matches_one_shot() {
        let all = [lane_data(4), lane_data(5), lane_data(6), lane_data(7)];
        let [d0, d1, d2, d3] = &all;
        let (m0, m1, m2, m3) = (
            lane_slices(d0),
            lane_slices(d1),
            lane_slices(d2),
            lane_slices(d3),
        );
        let messages: [&[&[u8]]; LANES] =
            [m0.as_slice(), m1.as_slice(), m2.as_slice(), m3.as_slice()];
        let mut outputs = [[0_u8; 64]; LANES];
        let refs: [&mut [u8]; LANES] = outputs.each_mut().map(|output| output.as_mut_slice());
        assert!(sha512_batched(messages, refs).is_ok());
        for (lane, digest) in outputs.iter().enumerate() {
            let mut hasher = Sha512::new();
            for part in messages.get(lane).copied().unwrap_or(&[]) {
                assert!(hasher.update(part).is_ok());
            }
            assert_eq!(hasher.digest().unwrap_or([0; 64]), *digest, "lane {lane}");
        }
    }

    #[test]
    fn batched_shake256_matches_one_shot() {
        let all = [lane_data(8), lane_data(9), lane_data(10), lane_data(11)];
        let [d0, d1, d2, d3] = &all;
        let (m0, m1, m2, m3) = (
            lane_slices(d0),
            lane_slices(d1),
            lane_slices(d2),
            lane_slices(d3),
        );
        let messages: [&[&[u8]]; LANES] =
            [m0.as_slice(), m1.as_slice(), m2.as_slice(), m3.as_slice()];
        let mut outputs = [[0_u8; 48]; LANES];
        let refs: [&mut [u8]; LANES] = outputs.each_mut().map(|output| output.as_mut_slice());
        assert!(shake256_batched(messages, refs).is_ok());
        for (lane, digest) in outputs.iter().enumerate() {
            let Ok(mut hasher) = Shake256::new() else {
                continue;
            };
            for part in messages.get(lane).copied().unwrap_or(&[]) {
                assert!(hasher.update(part).is_ok());
            }
            let mut expected = [0_u8; 48];
            assert!(hasher.squeeze(&mut expected).is_ok());
            assert_eq!(expected, *digest, "lane {lane}");
        }
    }
}
