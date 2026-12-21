//! Strict XMSS/XMSS^MT encodings.
//!
//! Parsers check the OID, exact lengths, index range, and the absence of
//! trailing bytes. The OID namespace is shared between XMSS and XMSS^MT, so
//! the caller always supplies the expected [`XmssSpec`].

use pqcore_types::error::{Error, Result};

use crate::params::XmssSpec;
use crate::util::{get_be, slice, u32_be};

const DETAIL_LENGTH: u32 = 0x0360;
const DETAIL_OID: u32 = 0x0361;
const DETAIL_INDEX: u32 = 0x0362;

/// Parsed public key view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKeyRef<'a> {
    /// Full encoded bytes.
    pub bytes: &'a [u8],
    /// Resolved specification.
    pub spec: XmssSpec,
    /// Root node.
    pub root: &'a [u8],
    /// Public seed.
    pub seed: &'a [u8],
}

/// Parsed signature view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureRef<'a> {
    /// Full encoded bytes.
    pub bytes: &'a [u8],
    /// Resolved specification.
    pub spec: XmssSpec,
    /// Leaf index.
    pub index: u64,
    /// Randomizer `r`.
    pub randomizer: &'a [u8],
}

/// Parses an XMSS/XMSS^MT public key against `spec`.
///
/// # Errors
///
/// Rejects a wrong length or OID.
pub fn public_key(bytes: &[u8], spec: XmssSpec) -> Result<PublicKeyRef<'_>> {
    let n = spec.hash.n();
    if bytes.len() != spec.public_key_bytes() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    if u32_be(bytes, 0) != spec.oid {
        return Err(Error::invalid_argument(DETAIL_OID));
    }
    let root = slice(bytes, 4, n).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    let seed =
        slice(bytes, 4_usize.saturating_add(n), n).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    Ok(PublicKeyRef {
        bytes,
        spec,
        root,
        seed,
    })
}

/// Parses an XMSS/XMSS^MT signature against `spec`.
///
/// # Errors
///
/// Rejects a wrong length or an out-of-range index.
pub fn signature(bytes: &[u8], spec: XmssSpec) -> Result<SignatureRef<'_>> {
    let n = spec.hash.n();
    let index_bytes = spec.index_bytes();
    if bytes.len() != spec.signature_bytes() {
        return Err(Error::invalid_length(DETAIL_LENGTH));
    }
    let index = get_be(bytes, 0, index_bytes);
    if index
        >= 1_u64
            .checked_shl(u32::try_from(spec.height).unwrap_or(0))
            .unwrap_or(0)
    {
        return Err(Error::out_of_range(DETAIL_INDEX));
    }
    let randomizer = slice(bytes, index_bytes, n).ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    Ok(SignatureRef {
        bytes,
        spec,
        index,
        randomizer,
    })
}

/// Parses a WOTS+ signature element count from the specification.
///
/// # Errors
///
/// Rejects an invalid specification.
pub fn wots_len(spec: XmssSpec) -> Result<usize> {
    let len = spec.wots().len();
    if len == 0 {
        return Err(Error::invalid_argument(DETAIL_LENGTH));
    }
    Ok(len)
}

/// Returns the per-layer reduced signature length (`len + h/d`) in elements.
///
/// # Errors
///
/// Rejects an invalid specification.
pub fn reduced_elements(spec: XmssSpec) -> Result<usize> {
    let len = wots_len(spec)?;
    Ok(len.saturating_add(spec.tree_height()))
}
