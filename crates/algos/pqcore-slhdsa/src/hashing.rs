//! FIPS 205 Section 11 hash-function instantiations built on `pqcore-hash`.
//!
//! The SHA-2 family absorbs the compressed address of Figure 18 after
//! `PK.seed` padded to one full hash block; the SHAKE family absorbs the full
//! 32-byte address. `F` and `PRF` always use SHA-256 for the SHA-2 family,
//! while `H`, `T`, `PRF_msg`, and `H_msg` use SHA-256 when `n = 16` and
//! SHA-512 otherwise.

use pqcore_hash::{Sha256, Sha512, Shake256};
use pqcore_secret::SecretBytes;
use pqcore_types::error::{Error, Result};

use crate::address::Address;
use crate::params::{HashFamily, SlhDsaParams};
use crate::util::MAX_BLOCK;

const DETAIL_LENGTH: u32 = 0x01C0;
const DETAIL_HASH: u32 = 0x01C1;

const ZEROES: [u8; MAX_BLOCK] = [0_u8; MAX_BLOCK];
const INNER_PAD: u8 = 0x36;
const OUTER_PAD: u8 = 0x5C;

/// Hash operations for one parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Hashes {
    n: usize,
    family: HashFamily,
}

impl Hashes {
    /// Builds the hash suite for a parameter set.
    pub(crate) fn new<P: SlhDsaParams>() -> Self {
        Self {
            n: P::N,
            family: P::FAMILY,
        }
    }

    /// Builds a suite directly, used by the module tests.
    #[cfg(test)]
    pub(crate) fn from_parts(n: usize, family: HashFamily) -> Self {
        Self { n, family }
    }

    fn uses_sha512(&self) -> bool {
        self.n != 16
    }

    fn check_n(&self, value: &[u8]) -> Result<()> {
        if value.len() != self.n {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        Ok(())
    }

    fn check_out(&self, out: &[u8]) -> Result<()> {
        if out.len() != self.n {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        Ok(())
    }

    /// `F`: tweakable hash of one `n`-byte value.
    pub(crate) fn f(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.check_n(pk_seed)?;
        self.check_n(message)?;
        self.check_out(out)?;
        self.tweakable(pk_seed, address, message, out, false)
    }

    /// `H`: tweakable hash of two `n`-byte values.
    pub(crate) fn h(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.check_n(pk_seed)?;
        if message.len() != self.n.wrapping_mul(2) {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        self.check_out(out)?;
        let sha512 = self.uses_sha512();
        self.tweakable(pk_seed, address, message, out, sha512)
    }

    /// `T_len`: tweakable hash of a non-empty multiple of `n` bytes.
    pub(crate) fn t(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.check_n(pk_seed)?;
        if message.is_empty() || !message.len().is_multiple_of(self.n) {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        self.check_out(out)?;
        let sha512 = self.uses_sha512();
        self.tweakable(pk_seed, address, message, out, sha512)
    }

    /// `PRF`: pseudorandom function over the secret seed.
    pub(crate) fn prf(
        &self,
        pk_seed: &[u8],
        sk_seed: &[u8],
        address: &Address,
        out: &mut [u8],
    ) -> Result<()> {
        self.check_n(pk_seed)?;
        self.check_n(sk_seed)?;
        self.check_out(out)?;
        self.tweakable(pk_seed, address, sk_seed, out, false)
    }

    /// `PRF_msg`: message randomizer from the secret PRF key.
    pub(crate) fn prf_msg(
        &self,
        sk_prf: &[u8],
        opt_rand: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        self.check_n(sk_prf)?;
        self.check_n(opt_rand)?;
        self.check_out(out)?;
        match self.family {
            HashFamily::Shake => {
                let mut hasher = Shake256::new()?;
                hasher.update(sk_prf)?;
                hasher.update(opt_rand)?;
                for part in message {
                    hasher.update(part)?;
                }
                hasher.squeeze(out)
            }
            HashFamily::Sha2 => {
                let sha512 = self.uses_sha512();
                let width = if sha512 { 64 } else { 32 };
                let mut digest = [0_u8; 64];
                let result = hmac_parts(
                    sk_prf,
                    opt_rand,
                    message,
                    sha512,
                    digest.get_mut(..width).unwrap_or(&mut []),
                )
                .and_then(|()| copy_prefix(digest.get(..width).unwrap_or(&[]), out));
                pqcore_secret::zeroize_volatile(&mut digest);
                result
            }
        }
    }

    /// `H_msg`: message digest of `m` bytes.
    pub(crate) fn h_msg(
        &self,
        randomizer: &[u8],
        pk_seed: &[u8],
        pk_root: &[u8],
        message: &[&[u8]],
        out: &mut [u8],
    ) -> Result<()> {
        self.check_n(randomizer)?;
        self.check_n(pk_seed)?;
        self.check_n(pk_root)?;
        if out.is_empty() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        match self.family {
            HashFamily::Shake => {
                let mut hasher = Shake256::new()?;
                hasher.update(randomizer)?;
                hasher.update(pk_seed)?;
                hasher.update(pk_root)?;
                for part in message {
                    hasher.update(part)?;
                }
                hasher.squeeze(out)
            }
            HashFamily::Sha2 => {
                let sha512 = self.uses_sha512();
                let width = if sha512 { 64 } else { 32 };
                let mut inner = [0_u8; 64];
                let mut head: [&[u8]; 3] = [randomizer, pk_seed, pk_root];
                let result = digest_parts(
                    sha512,
                    &mut head,
                    message,
                    inner.get_mut(..width).unwrap_or(&mut []),
                )
                .and_then(|()| {
                    mgf1(
                        sha512,
                        randomizer,
                        pk_seed,
                        inner.get(..width).unwrap_or(&[]),
                        out,
                    )
                });
                pqcore_secret::zeroize_volatile(&mut inner);
                result
            }
        }
    }

    fn tweakable(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
        sha512: bool,
    ) -> Result<()> {
        match self.family {
            HashFamily::Shake => {
                let mut hasher = Shake256::new()?;
                hasher.update(pk_seed)?;
                hasher.update(address.as_bytes())?;
                hasher.update(message)?;
                hasher.squeeze(out)
            }
            HashFamily::Sha2 => {
                let compressed = address.compressed();
                if sha512 {
                    let mut hasher = Sha512::new();
                    hasher.update(pk_seed)?;
                    hasher.update(
                        ZEROES
                            .get(..MAX_BLOCK.wrapping_sub(self.n))
                            .ok_or(Error::internal(DETAIL_HASH))?,
                    )?;
                    hasher.update(&compressed)?;
                    hasher.update(message)?;
                    let mut digest = hasher.digest()?;
                    let result = copy_prefix(&digest, out);
                    pqcore_secret::zeroize_volatile(&mut digest);
                    result
                } else {
                    let mut hasher = Sha256::new();
                    hasher.update(pk_seed)?;
                    hasher.update(
                        ZEROES
                            .get(..64_usize.wrapping_sub(self.n))
                            .ok_or(Error::internal(DETAIL_HASH))?,
                    )?;
                    hasher.update(&compressed)?;
                    hasher.update(message)?;
                    let mut digest = hasher.digest()?;
                    let result = copy_prefix(&digest, out);
                    pqcore_secret::zeroize_volatile(&mut digest);
                    result
                }
            }
        }
    }
}

/// Hash suite pre-seeded with the SHA-2 `PK.seed || zeros` block.
///
/// PERF-2: for SHA-2 parameter sets the first compression block is fixed for a
/// given `PK.seed` and `n`; precomputing it avoids recomputing it on every
/// `F/H/T/PRF` call. SHAKE sets keep no seed state.
pub(crate) struct SeededHashes {
    n: usize,
    family: HashFamily,
    sha256: Option<Sha256>,
    sha512: Option<Sha512>,
}

impl SeededHashes {
    /// Builds a seeded hash suite for `pk_seed`.
    pub(crate) fn new<P: SlhDsaParams>(pk_seed: &[u8]) -> Result<Self> {
        let n = P::N;
        if pk_seed.len() != n {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        let mut seeded = Self {
            n,
            family: P::FAMILY,
            sha256: None,
            sha512: None,
        };
        match P::FAMILY {
            HashFamily::Shake => {}
            HashFamily::Sha2 => {
                if n == 16 {
                    let mut hasher = Sha256::new();
                    hasher.update(pk_seed)?;
                    hasher.update(
                        ZEROES
                            .get(..64_usize.wrapping_sub(n))
                            .ok_or(Error::internal(DETAIL_HASH))?,
                    )?;
                    seeded.sha256 = Some(hasher);
                } else {
                    let mut hasher = Sha512::new();
                    hasher.update(pk_seed)?;
                    hasher.update(
                        ZEROES
                            .get(..MAX_BLOCK.wrapping_sub(n))
                            .ok_or(Error::internal(DETAIL_HASH))?,
                    )?;
                    seeded.sha512 = Some(hasher);
                }
            }
        }
        Ok(seeded)
    }

    fn uses_sha512(&self) -> bool {
        self.n != 16
    }
    fn check_n(&self, value: &[u8]) -> Result<()> {
        if value.len() != self.n {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        Ok(())
    }
    fn check_out(&self, out: &[u8]) -> Result<()> {
        if out.len() != self.n {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        Ok(())
    }

    pub(crate) fn f(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.check_n(pk_seed)?;
        self.check_n(message)?;
        self.check_out(out)?;
        self.tweakable(pk_seed, address, message, out, false)
    }
    pub(crate) fn h(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        self.check_n(pk_seed)?;
        if message.len() != self.n.wrapping_mul(2) {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        self.check_out(out)?;
        let sha512 = self.uses_sha512();
        self.tweakable(pk_seed, address, message, out, sha512)
    }
    fn tweakable(
        &self,
        pk_seed: &[u8],
        address: &Address,
        message: &[u8],
        out: &mut [u8],
        sha512: bool,
    ) -> Result<()> {
        match self.family {
            HashFamily::Shake => {
                let mut hasher = Shake256::new()?;
                hasher.update(pk_seed)?;
                hasher.update(address.as_bytes())?;
                hasher.update(message)?;
                hasher.squeeze(out)
            }
            HashFamily::Sha2 => {
                let compressed = address.compressed();
                if sha512 {
                    let mut hasher = if let Some(base) = &self.sha512 {
                        base.clone()
                    } else {
                        let mut h = Sha512::new();
                        h.update(pk_seed)?;
                        h.update(
                            ZEROES
                                .get(..MAX_BLOCK.wrapping_sub(self.n))
                                .ok_or(Error::internal(DETAIL_HASH))?,
                        )?;
                        h
                    };
                    hasher.update(&compressed)?;
                    hasher.update(message)?;
                    let mut digest = hasher.digest()?;
                    let result = copy_prefix(&digest, out);
                    pqcore_secret::zeroize_volatile(&mut digest);
                    result
                } else {
                    let mut hasher = if let Some(base) = &self.sha256 {
                        base.clone()
                    } else {
                        let mut h = Sha256::new();
                        h.update(pk_seed)?;
                        h.update(
                            ZEROES
                                .get(..64_usize.wrapping_sub(self.n))
                                .ok_or(Error::internal(DETAIL_HASH))?,
                        )?;
                        h
                    };
                    hasher.update(&compressed)?;
                    hasher.update(message)?;
                    let mut digest = hasher.digest()?;
                    let result = copy_prefix(&digest, out);
                    pqcore_secret::zeroize_volatile(&mut digest);
                    result
                }
            }
        }
    }
}

fn copy_prefix(source: &[u8], out: &mut [u8]) -> Result<()> {
    if out.len() > source.len() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let prefix = source
        .get(..out.len())
        .ok_or(Error::internal(DETAIL_HASH))?;
    out.copy_from_slice(prefix);
    Ok(())
}

fn digest_parts(sha512: bool, head: &mut [&[u8]], tail: &[&[u8]], out: &mut [u8]) -> Result<()> {
    if sha512 {
        let mut hasher = Sha512::new();
        for part in head.iter() {
            hasher.update(part)?;
        }
        for part in tail {
            hasher.update(part)?;
        }
        let digest = hasher.digest()?;
        copy_prefix(&digest, out)
    } else {
        let mut hasher = Sha256::new();
        for part in head.iter() {
            hasher.update(part)?;
        }
        for part in tail {
            hasher.update(part)?;
        }
        let digest = hasher.digest()?;
        copy_prefix(&digest, out)
    }
}

/// MGF1 (RFC 8017 Appendix B.2.1) over `first || second || inner`.
fn mgf1(sha512: bool, first: &[u8], second: &[u8], inner: &[u8], out: &mut [u8]) -> Result<()> {
    let available = if sha512 { 64 } else { 32 };
    let digest_length = inner.len().min(available);
    let seed_inner = inner.get(..digest_length).unwrap_or(&[]);
    let mut block = [0_u8; 64];
    let mut offset = 0_usize;
    let mut counter = 0_u32;
    while offset < out.len() {
        let counter_bytes = counter.to_be_bytes();
        let mut parts: [&[u8]; 4] = [first, second, seed_inner, &counter_bytes];
        digest_parts(
            sha512,
            &mut parts,
            &[],
            block.get_mut(..available).unwrap_or(&mut []),
        )?;
        let remaining = out.len().wrapping_sub(offset);
        let length = remaining.min(available);
        let target = out
            .get_mut(offset..offset.wrapping_add(length))
            .ok_or(Error::internal(DETAIL_HASH))?;
        let source = block.get(..length).ok_or(Error::internal(DETAIL_HASH))?;
        target.copy_from_slice(source);
        offset = offset.wrapping_add(length);
        counter = counter.wrapping_add(1);
    }
    pqcore_secret::zeroize_volatile(&mut block);
    Ok(())
}

/// HMAC over a list of message parts.
///
/// `pqcore-hash` exposes one-shot HMAC only, so the construction is composed
/// here from its SHA-256/SHA-512 while keeping the pads in [`SecretBytes`].
#[allow(clippy::too_many_lines)]
fn hmac_parts(
    key: &[u8],
    first: &[u8],
    message: &[&[u8]],
    sha512: bool,
    out: &mut [u8],
) -> Result<()> {
    let block = if sha512 { 128 } else { 64 };
    let mut pad = SecretBytes::<MAX_BLOCK>::zeroed();
    let target = pad
        .as_mut_secret_slice()
        .get_mut(..key.len())
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    target.copy_from_slice(key);
    for byte in pad
        .as_mut_secret_slice()
        .get_mut(..block)
        .ok_or(Error::internal(DETAIL_HASH))?
    {
        *byte ^= INNER_PAD;
    }
    if sha512 {
        let mut inner = Sha512::new();
        inner.update(pad.as_secret_slice().get(..block).unwrap_or(&[]))?;
        inner.update(first)?;
        for part in message {
            inner.update(part)?;
        }
        let mut inner_digest = inner.digest()?;
        for byte in pad
            .as_mut_secret_slice()
            .get_mut(..block)
            .ok_or(Error::internal(DETAIL_HASH))?
        {
            *byte ^= INNER_PAD ^ OUTER_PAD;
        }
        let mut outer = Sha512::new();
        outer.update(pad.as_secret_slice().get(..block).unwrap_or(&[]))?;
        outer.update(&inner_digest)?;
        let mut digest = outer.digest()?;
        let result = copy_prefix(&digest, out);
        pqcore_secret::zeroize_volatile(&mut inner_digest);
        pqcore_secret::zeroize_volatile(&mut digest);
        result
    } else {
        let mut inner = Sha256::new();
        inner.update(pad.as_secret_slice().get(..block).unwrap_or(&[]))?;
        inner.update(first)?;
        for part in message {
            inner.update(part)?;
        }
        let mut inner_digest = inner.digest()?;
        for byte in pad
            .as_mut_secret_slice()
            .get_mut(..block)
            .ok_or(Error::internal(DETAIL_HASH))?
        {
            *byte ^= INNER_PAD ^ OUTER_PAD;
        }
        let mut outer = Sha256::new();
        outer.update(pad.as_secret_slice().get(..block).unwrap_or(&[]))?;
        outer.update(&inner_digest)?;
        let mut digest = outer.digest()?;
        let result = copy_prefix(&digest, out);
        pqcore_secret::zeroize_volatile(&mut inner_digest);
        pqcore_secret::zeroize_volatile(&mut digest);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::Hashes;
    use crate::address::{Address, AddressType};
    use crate::params::HashFamily;
    use pqcore_types::Result;

    fn suite(family: HashFamily) -> Hashes {
        Hashes::from_parts(16, family)
    }

    #[test]
    fn tweakable_hashes_are_deterministic_and_address_sensitive() -> Result<()> {
        for family in [HashFamily::Sha2, HashFamily::Shake] {
            let hashes = suite(family);
            let seed = [7_u8; 16];
            let mut first = Address::new();
            first.set_type_and_clear(AddressType::WotsHash);
            first.set_key_pair(3);
            first.set_chain(4);
            first.set_hash(5);
            let mut second = first;
            second.set_hash(6);
            let message = [9_u8; 16];
            let mut left = [0_u8; 16];
            let mut right = [0_u8; 16];
            hashes.f(&seed, &first, &message, &mut left)?;
            hashes.f(&seed, &first, &message, &mut right)?;
            assert_eq!(left, right);
            hashes.f(&seed, &second, &message, &mut right)?;
            assert_ne!(left, right);
        }
        Ok(())
    }

    #[test]
    fn tree_hash_differs_from_compression_hash() -> Result<()> {
        let hashes = suite(HashFamily::Sha2);
        let seed = [1_u8; 16];
        let mut address = Address::new();
        address.set_type_and_clear(AddressType::Tree);
        let value = [2_u8; 16];
        let mut pair = [0_u8; 32];
        pair.get_mut(..16)
            .unwrap_or(&mut [])
            .copy_from_slice(&value);
        pair.get_mut(16..)
            .unwrap_or(&mut [])
            .copy_from_slice(&value);
        let mut compressed = [0_u8; 16];
        let mut hashed = [0_u8; 16];
        hashes.f(&seed, &address, &value, &mut compressed)?;
        hashes.h(&seed, &address, &pair, &mut hashed)?;
        assert_ne!(compressed, hashed);
        let mut prf = [0_u8; 16];
        let mut prf_address = Address::new();
        prf_address.set_type_and_clear(AddressType::WotsPrf);
        hashes.prf(&seed, &value, &prf_address, &mut prf)?;
        assert_ne!(prf, compressed);
        assert_ne!(prf, hashed);
        Ok(())
    }
}
