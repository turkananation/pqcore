//! Host-only interoperability harness for PQCore.
//!
//! This crate is deliberately outside the root workspace: it links third-party
//! cryptographic implementations and a Dart runtime adapter that are never part
//! of a PQCore library build. Interoperability is functional and byte-contract
//! evidence only. It is **not** validation: no ACVP, CMVP, or FIPS 140-3 claim
//! is made here, and registry rows stay `draft`.
//!
//! Peers:
//!
//! - [`rustcrypto`]: RustCrypto `ml-kem`, `ml-dsa`, and `slh-dsa` crates.
//! - [`dart`]: the pure-Dart `pqcrypto` package, located through
//!   `PQCORE_DART_PQCRYPTO_DIR` (or `PQCORE_DART_WORKSPACE_ROOT`) and driven
//!   over a line protocol by a generated adapter project.
//! - [`native`]: OpenSSL, BoringSSL, AWS-LC, wolfSSL/liboqs discovery. Native
//!   providers are only usable when the host installation exposes PQ
//!   algorithms; absence is recorded with an exact reason rather than skipped
//!   silently.
//! - [`native_bytes`]: byte-level adapters for BoringSSL, AWS-LC and wolfSSL,
//!   compiled only when the matching `PQCORE_*_DIR` is set at build time.
//!
//! The FIPS boundary is explicit: ML-KEM (FIPS 203), ML-DSA (FIPS 204), and
//! SLH-DSA (FIPS 205) are standardized algorithms that are candidates for a
//! future validation effort. FrodoKEM (FIPS 206 draft) and HQC (FIPS 207
//! draft) are not approved algorithms and are outside any approved-mode
//! boundary.

pub mod dart;
pub mod matrix;
pub mod native;
#[cfg(any(
    pqcore_boringssl_adapter,
    pqcore_awslc_adapter,
    pqcore_wolfssl_adapter
))]
pub mod native_bytes;
#[cfg(pqcore_openssl_adapter)]
pub mod openssl;
pub mod rustcrypto;

pub use matrix::{Matrix, Row, Status};

/// Encodes bytes as lowercase hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Decodes lowercase or uppercase hexadecimal.
///
/// # Errors
///
/// Returns a message on odd length or a non-hex character.
pub fn from_hex(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("odd hex length {}", bytes.len()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(format!("invalid hex digit {:?}", char::from(other))),
    }
}

/// Deterministic, non-cryptographic test material.
///
/// Seeds are public inputs to interop tests; this only needs to be stable and
/// well distributed, not unpredictable.
pub fn pattern(label: &str, len: usize) -> Vec<u8> {
    let mut state = 0xcbf2_9ce4_8422_2325_u64;
    for byte in label.bytes() {
        state ^= u64::from(byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^= mixed >> 31;
        out.extend_from_slice(&mixed.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// A fixed-length array from deterministic test material.
///
/// # Panics
///
/// Panics when `N` does not match `len`; callers pass compile-time constants.
pub fn pattern_array<const N: usize>(label: &str, len: usize) -> [u8; N] {
    assert_eq!(len, N, "pattern length mismatch");
    let mut out = [0_u8; N];
    out.copy_from_slice(&pattern(label, N));
    out
}

/// Runs `f` on a thread with a large stack.
///
/// SLH-DSA signatures and internal tree state are large stack values in both
/// PQCore and the independent implementations; the default 2 MiB test stack is
/// not enough for the bigger parameter sets.
///
/// # Panics
///
/// Panics when the thread cannot be spawned or `f` panics.
pub fn with_large_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .name("interop-large-stack".into())
        .stack_size(256 * 1024 * 1024)
        .spawn(f)
        .expect("spawn large-stack thread")
        .join()
        .expect("join large-stack thread")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        let bytes = pattern("hex-round-trip", 257);
        assert_eq!(from_hex(&to_hex(&bytes)).expect("decode"), bytes);
        assert_eq!(to_hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }

    #[test]
    fn hex_rejects_bad_input() {
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn pattern_is_stable_and_distinct() {
        assert_eq!(pattern("a", 32), pattern("a", 32));
        assert_ne!(pattern("a", 32), pattern("b", 32));
        assert_eq!(pattern("a", 10).len(), 10);
    }
}
