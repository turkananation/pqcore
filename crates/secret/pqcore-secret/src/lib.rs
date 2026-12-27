//! Volatile zeroization and fixed-size secret containers.
//!
//! This is the only core-tier crate allowed `unsafe` (PQC-RES-001). The unsafe
//! surface is the volatile writes in the `zeroize_volatile*` helpers,
//! justified inline.
//! Secret types deliberately do not implement `Eq`, `Ord`, `Index`, `Copy`,
//! `Clone`, or a content-revealing `Debug` (PQC-CT-002). Comparison goes
//! through [`SecretBytes::ct_eq`].

#![no_std]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

use core::fmt;
use core::sync::atomic::{Ordering, compiler_fence};

use pqcore_ct::eq_bytes;

/// Overwrites `bytes` with zeros using volatile writes, then fences.
///
/// The volatile write cannot be elided by the optimizer. This is best-effort
/// against memory remanence; it cannot clear hardware copies or caches.
pub fn zeroize_volatile(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference to one byte for
        // the duration of the write, and a volatile write is permitted on it.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites `words` with zeros using volatile writes, then fences.
///
/// This companion to [`zeroize_volatile`] handles 32-bit hash states.
pub fn zeroize_volatile_u32(words: &mut [u32]) {
    for word in words.iter_mut() {
        // SAFETY: `word` is a valid, aligned, exclusive reference to one u32 for
        // the duration of the write, and a volatile write is permitted on it.
        unsafe { core::ptr::write_volatile(word, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites `words` with zeros using volatile writes, then fences.
///
/// This is the fixed-word companion to [`zeroize_volatile`] for polynomial
/// and Keccak state buffers.
pub fn zeroize_volatile_u16(words: &mut [u16]) {
    for word in words.iter_mut() {
        // SAFETY: `word` is a valid, aligned, exclusive reference to one u16 for
        // the duration of the write, and a volatile write is permitted on it.
        unsafe { core::ptr::write_volatile(word, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites `words` with zeros using volatile writes, then fences.
pub fn zeroize_volatile_u64(words: &mut [u64]) {
    for word in words.iter_mut() {
        // SAFETY: `word` is a valid, aligned, exclusive reference to one u64 for
        // the duration of the write, and a volatile write is permitted on it.
        unsafe { core::ptr::write_volatile(word, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites `words` with zeros using volatile writes, then fences.
pub fn zeroize_volatile_i32(words: &mut [i32]) {
    for word in words.iter_mut() {
        // SAFETY: `word` is a valid, aligned, exclusive reference to one i32 for
        // the duration of the write, and a volatile write is permitted on it.
        unsafe { core::ptr::write_volatile(word, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites a slice of plain `Copy` values with `zero` using volatile
/// writes, then fences.
///
/// This lets crates that forbid `unsafe` volatile-zeroize plain wrapper
/// types (such as integer-backed fixed-point values) without relying on an
/// optimizer-visible ordinary assignment. `zero` must be a valid value of `T`
/// (normally the all-zero bit pattern), and `T` must not contain padding
/// bytes that could retain secret data.
pub fn zeroize_volatile_copy<T: Copy>(values: &mut [T], zero: T) {
    for value in values.iter_mut() {
        // SAFETY: `value` is a valid, aligned, exclusive reference to one `T`
        // for the duration of the write, and `zero` is a valid `T`.
        unsafe { core::ptr::write_volatile(value, zero) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A fixed-size secret byte buffer that zeroizes on drop.
pub struct SecretBytes<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> SecretBytes<N> {
    /// Creates an all-zero secret.
    pub const fn zeroed() -> Self {
        Self { bytes: [0; N] }
    }

    /// Takes ownership of a byte array.
    pub const fn from_array(bytes: [u8; N]) -> Self {
        Self { bytes }
    }

    /// Returns the fixed length.
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` for zero-length secrets.
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    /// Explicitly exposes secret bytes for a consuming algorithm.
    ///
    /// Callers must not copy these bytes into non-zeroizing storage.
    pub fn as_secret_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Explicitly exposes mutable secret bytes for a consuming algorithm.
    pub fn as_mut_secret_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Compares two secrets without early exit.
    pub fn ct_eq(&self, other: &Self) -> bool {
        eq_bytes(self.as_secret_slice(), other.as_secret_slice())
    }

    /// Zeroizes the secret explicitly.
    pub fn zeroize(&mut self) {
        zeroize_volatile(&mut self.bytes);
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SecretBytes<{N}>([REDACTED])")
    }
}
