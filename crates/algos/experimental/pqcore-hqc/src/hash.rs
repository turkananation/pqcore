//! HQC domain-separated hash wrappers around [`pqcore_hash`].
//!
//! The specification instantiates `G` and `I` with SHA3-512 and `H` and `J`
//! with SHA3-256, each appending its own one-byte domain separator.

use pqcore_hash::{Sha3_256, Sha3_512};
use pqcore_types::Result;

/// Domain separator of `G`.
pub(crate) const G_DOMAIN: u8 = 0x00;
/// Domain separator of `H`.
pub(crate) const H_DOMAIN: u8 = 0x01;
/// Domain separator of `I`.
pub(crate) const I_DOMAIN: u8 = 0x02;
/// Domain separator of `J`.
pub(crate) const J_DOMAIN: u8 = 0x03;

/// Computes `G(input) = SHA3-512(input || 0x00)`.
pub(crate) fn hash_g(parts: &[&[u8]], out: &mut [u8; 64]) -> Result<()> {
    let mut hasher = Sha3_512::new()?;
    for part in parts {
        hasher.update(part)?;
    }
    hasher.update(&[G_DOMAIN])?;
    let digest = hasher.digest()?;
    for (slot, value) in out.iter_mut().zip(digest.iter()) {
        *slot = *value;
    }
    Ok(())
}

/// Computes `H(input) = SHA3-256(input || 0x01)`.
pub(crate) fn hash_h(parts: &[&[u8]], out: &mut [u8; 32]) -> Result<()> {
    let mut hasher = Sha3_256::new()?;
    for part in parts {
        hasher.update(part)?;
    }
    hasher.update(&[H_DOMAIN])?;
    let digest = hasher.digest()?;
    for (slot, value) in out.iter_mut().zip(digest.iter()) {
        *slot = *value;
    }
    Ok(())
}

/// Computes `I(input) = SHA3-512(input || 0x02)`.
pub(crate) fn hash_i(seed: &[u8; 32], out: &mut [u8; 64]) -> Result<()> {
    let mut hasher = Sha3_512::new()?;
    hasher.update(seed)?;
    hasher.update(&[I_DOMAIN])?;
    let digest = hasher.digest()?;
    for (slot, value) in out.iter_mut().zip(digest.iter()) {
        *slot = *value;
    }
    Ok(())
}

/// Computes `J(input) = SHA3-256(input || 0x03)`.
pub(crate) fn hash_j(parts: &[&[u8]], out: &mut [u8; 32]) -> Result<()> {
    let mut hasher = Sha3_256::new()?;
    for part in parts {
        hasher.update(part)?;
    }
    hasher.update(&[J_DOMAIN])?;
    let digest = hasher.digest()?;
    for (slot, value) in out.iter_mut().zip(digest.iter()) {
        *slot = *value;
    }
    Ok(())
}
