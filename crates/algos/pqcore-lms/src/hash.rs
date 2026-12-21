//! Domain-separated LMS hash suite.
//!
//! RFC 8554 Section 3.1.2 defines a single hash function `H` per parameter
//! set. SP 800-208 Section 2.3 instantiates it as SHA-256, `T192(SHA-256)`,
//! SHAKE256/256, or SHAKE256/192. All LMS domain separation is carried in the
//! input string (`I || u32str(q) || u16str(domain) || ...`), so no extra
//! prefix is added here.

use pqcore_hash::{Sha256, Shake256};
use pqcore_types::error::{Error, Result};

use crate::params::LmsHash;

const DETAIL_LENGTH: u32 = 0x0200;
const DETAIL_HASH: u32 = 0x0201;

/// The largest node size `n`.
pub const MAX_N: usize = 32;

/// Incremental LMS hash with truncated output.
pub enum Hasher {
    /// SHA-256, truncated on output.
    Sha256(Sha256),
    /// SHAKE256, squeezed to the requested length.
    Shake256(Shake256),
}

impl Hasher {
    /// Starts a hash for `hash`.
    ///
    /// # Errors
    ///
    /// Propagates a SHAKE initialization failure.
    pub fn new(hash: LmsHash) -> Result<Self> {
        match hash {
            LmsHash::Sha256 | LmsHash::Sha256_192 => Ok(Self::Sha256(Sha256::new())),
            LmsHash::Shake256 | LmsHash::Shake256_192 => Shake256::new().map(Self::Shake256),
        }
    }

    /// Absorbs one part.
    ///
    /// # Errors
    ///
    /// Propagates hash failures.
    pub fn update(&mut self, part: &[u8]) -> Result<()> {
        match self {
            Self::Sha256(hasher) => hasher.update(part),
            Self::Shake256(hasher) => hasher.update(part),
        }
    }

    /// Finishes into `out`, truncating SHA-256 output as SP 800-208 requires.
    ///
    /// # Errors
    ///
    /// Propagates hash failures and rejects an over-long output request.
    pub fn finish(self, out: &mut [u8]) -> Result<()> {
        match self {
            Self::Sha256(hasher) => {
                let digest = hasher.digest()?;
                let prefix = digest
                    .get(..out.len())
                    .ok_or(Error::internal(DETAIL_HASH))?;
                out.copy_from_slice(prefix);
                Ok(())
            }
            Self::Shake256(hasher) => hasher.squeeze(out),
        }
    }
}

/// Hashes the concatenation of `parts` into `out`, truncating to `n` bytes.
///
/// # Errors
///
/// Rejects an output length other than the parameter set's `n`, and
/// propagates hash failures.
pub fn hash_parts(hash: LmsHash, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    if out.len() != hash.n() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut hasher = Hasher::new(hash)?;
    for part in parts {
        hasher.update(part)?;
    }
    hasher.finish(out)
}

/// Hashes `parts` into `out`, where `out` has exactly `n` bytes.
///
/// # Errors
///
/// Propagates hash failures and rejects a wrong output length.
pub fn hash_into(hash: LmsHash, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    hash_parts(hash, parts, out)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::hash_parts;
    use crate::params::LmsHash;

    #[test]
    fn truncation_matches_the_full_digest() {
        for hash in LmsHash::ALL {
            let mut full = [0_u8; 32];
            let mut truncated = [0_u8; 24];
            let parts: [&[u8]; 2] = [b"abc", b"def"];
            if hash.n() == 32 {
                assert!(hash_parts(hash, &parts, &mut full).is_ok());
            } else {
                assert!(hash_parts(hash, &parts, &mut truncated).is_ok());
            }
            // The 192-bit variants are prefixes of the same family's 256-bit
            // output (SHAKE is a prefix XOF; SHA-256 is truncated).
            if hash.n() == 24 {
                let wide = if hash.is_shake() {
                    LmsHash::Shake256
                } else {
                    LmsHash::Sha256
                };
                assert!(hash_parts(wide, &parts, &mut full).is_ok());
                assert_eq!(truncated, full[..24]);
            }
        }
    }

    #[test]
    fn domain_bytes_change_the_output() {
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        let parts: [&[u8]; 1] = [b"prefix"];
        assert!(hash_parts(LmsHash::Sha256, &parts, &mut first).is_ok());
        let parts: [&[u8]; 1] = [b"prefiy"];
        assert!(hash_parts(LmsHash::Sha256, &parts, &mut second).is_ok());
        assert_ne!(first, second);
    }
}
