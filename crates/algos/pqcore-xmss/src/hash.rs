//! XMSS hash-function suite with SP 800-208 domain separation.
//!
//! Each function absorbs `toByte(domain, pad) || KEY || M`, where `pad` is 32
//! for the 256-bit sets and 4 for the 192-bit sets. Domains are 0 for `F`, 1
//! for `H`, 2 for `H_msg`, 3 for `PRF`, and 4 for `PRFkeygen`. SHA-256 output
//! is truncated to `n`; SHAKE256 is squeezed to `n`.

use pqcore_hash::{Sha256, Shake256};
use pqcore_types::error::{Error, Result};

use crate::params::XmssHash;

/// Largest element size.
pub const MAX_N: usize = 32;
/// Largest domain prefix.
pub const MAX_PAD: usize = 32;

const DETAIL_LENGTH: u32 = 0x0300;
const DETAIL_HASH: u32 = 0x0301;

enum Hasher {
    Sha256(Sha256),
    Shake256(Shake256),
}

impl Hasher {
    fn new(hash: XmssHash) -> Result<Self> {
        match hash {
            XmssHash::Sha2_256 | XmssHash::Sha2_192 => Ok(Self::Sha256(Sha256::new())),
            XmssHash::Shake256_256 | XmssHash::Shake256_192 => Shake256::new().map(Self::Shake256),
        }
    }

    fn update(&mut self, part: &[u8]) -> Result<()> {
        match self {
            Self::Sha256(hasher) => hasher.update(part),
            Self::Shake256(hasher) => hasher.update(part),
        }
    }

    fn finish(self, out: &mut [u8]) -> Result<()> {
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

/// Returns the `toByte(domain, pad)` prefix absorbed before `KEY` and `M`.
///
/// The returned array is [`MAX_PAD`] bytes; only the first
/// [`XmssHash::padding_len`] bytes are part of the hash input.
pub fn domain_prefix(hash: XmssHash, domain: u32) -> [u8; MAX_PAD] {
    let mut prefix = [0_u8; MAX_PAD];
    let pad = hash.padding_len();
    let start = pad.saturating_sub(4);
    crate::util::put(&mut prefix, start, &domain.to_be_bytes());
    prefix
}

fn domain_hasher(hash: XmssHash, domain: u32) -> Result<Hasher> {
    let mut hasher = Hasher::new(hash)?;
    let prefix = domain_prefix(hash, domain);
    let pad = hash.padding_len();
    hasher.update(prefix.get(..pad).ok_or(Error::internal(DETAIL_HASH))?)?;
    Ok(hasher)
}

/// Hashes concatenated parts into `out` with XMSS domain separation.
///
/// # Errors
///
/// Rejects a wrong output length and propagates hash failures.
pub fn domain_hash(hash: XmssHash, domain: u32, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    if out.len() != hash.n() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut hasher = domain_hasher(hash, domain)?;
    for part in parts {
        hasher.update(part)?;
    }
    hasher.finish(out)
}

/// `F(KEY, M)` for `n`-byte `KEY` and `M`.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn f(hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
    let n = hash.n();
    if key.len() != n || message.len() != n {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    domain_hash(hash, 0, &[key, message], out)
}

/// `H(KEY, M)` for `n`-byte `KEY` and `2n`-byte `M`.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn h(hash: XmssHash, key: &[u8], message: &[u8], out: &mut [u8]) -> Result<()> {
    let n = hash.n();
    if key.len() != n || message.len() != n.saturating_mul(2) {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    domain_hash(hash, 1, &[key, message], out)
}

/// `H_msg(KEY, M)` for an `n`-byte `KEY` and arbitrary message parts.
///
/// # Errors
///
/// Rejects a wrong key length and propagates hash failures.
pub fn h_msg(hash: XmssHash, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
    if key.len() != hash.n() || out.len() != hash.n() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let mut hasher = domain_hasher(hash, 2)?;
    hasher.update(key)?;
    for part in parts {
        hasher.update(part)?;
    }
    hasher.finish(out)
}

/// `PRF(KEY, ADRS)` for an `n`-byte `KEY` and a 32-byte address.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn prf(hash: XmssHash, key: &[u8], address: &[u8; 32], out: &mut [u8]) -> Result<()> {
    if key.len() != hash.n() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    domain_hash(hash, 3, &[key, address], out)
}

/// `PRFkeygen(KEY, SEED || ADRS)`.
///
/// # Errors
///
/// Rejects wrong lengths and propagates hash failures.
pub fn prf_keygen(
    hash: XmssHash,
    key: &[u8],
    seed: &[u8],
    address: &[u8; 32],
    out: &mut [u8],
) -> Result<()> {
    if key.len() != hash.n() || seed.len() != hash.n() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    domain_hash(hash, 4, &[key, seed, address], out)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::{MAX_N, domain_hash, f, h, h_msg, prf, prf_keygen};
    use crate::params::XmssHash;

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn families_and_domains_differ() {
        for hash in XmssHash::ALL {
            let n = hash.n();
            let key = [1_u8; MAX_N];
            let message = [2_u8; MAX_N];
            let mut pair = [0_u8; 2 * MAX_N];
            pair.get_mut(..n)
                .unwrap_or(&mut [])
                .copy_from_slice(&message[..n]);
            pair.get_mut(n..2 * n)
                .unwrap_or(&mut [])
                .copy_from_slice(&message[..n]);
            let mut f_out = [0_u8; MAX_N];
            let mut h_out = [0_u8; MAX_N];
            let mut p_out = [0_u8; MAX_N];
            assert!(f(hash, &key[..n], &message[..n], &mut f_out[..n]).is_ok());
            assert!(h(hash, &key[..n], &pair[..2 * n], &mut h_out[..n]).is_ok());
            assert!(prf(hash, &key[..n], &[3_u8; 32], &mut p_out[..n]).is_ok());
            assert_ne!(f_out[..n], h_out[..n]);
            assert_ne!(f_out[..n], p_out[..n]);
            let mut msg_out = [0_u8; MAX_N];
            let mut kg_out = [0_u8; MAX_N];
            assert!(
                h_msg(
                    hash,
                    &key[..n],
                    &[&message[..n], b"tail"],
                    &mut msg_out[..n]
                )
                .is_ok()
            );
            assert!(
                prf_keygen(
                    hash,
                    &key[..n],
                    &message[..n],
                    &[4_u8; 32],
                    &mut kg_out[..n]
                )
                .is_ok()
            );
            assert_ne!(msg_out[..n], kg_out[..n]);
        }
    }

    #[test]
    fn domain_hash_rejects_wrong_output_length() {
        let mut out = [0_u8; 33];
        assert!(domain_hash(XmssHash::Sha2_256, 0, &[b"x"], &mut out).is_err());
    }
}
