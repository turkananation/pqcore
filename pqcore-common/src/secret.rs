//! Zeroizing wrappers for secret material.
//!
//! All secret key material, intermediate values, and shared secrets should
//! live in these types so that they are automatically wiped on drop.

use core::ops::{Deref, DerefMut};
use zeroize::Zeroize;

/// A heap-allocated secret byte buffer that is zeroized on drop.
///
/// Requires the `alloc` feature.
#[cfg(feature = "alloc")]
pub struct SecretBytes {
    inner: alloc::vec::Vec<u8>,
}

#[cfg(feature = "alloc")]
impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

#[cfg(feature = "alloc")]
impl SecretBytes {
    /// Create a new secret buffer of the given length, filled with zeros.
    #[inline]
    pub fn new_zeros(len: usize) -> Self {
        Self {
            inner: alloc::vec![0u8; len],
        }
    }

    /// Create from an existing `Vec<u8>`. The vector will be zeroized on drop.
    #[inline]
    pub fn from_vec(v: alloc::vec::Vec<u8>) -> Self {
        Self { inner: v }
    }

    /// Consume and return the inner `Vec<u8>`.
    ///
    /// The caller becomes responsible for zeroization.
    #[inline]
    pub fn into_vec(mut self) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec::Vec::new();
        core::mem::swap(&mut v, &mut self.inner);
        core::mem::forget(self);
        v
    }

    /// Length of the secret buffer.
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns true if the buffer is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

#[cfg(feature = "alloc")]
impl Deref for SecretBytes {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[cfg(feature = "alloc")]
impl DerefMut for SecretBytes {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

#[cfg(feature = "alloc")]
impl AsRef<[u8]> for SecretBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.inner
    }
}

#[cfg(feature = "alloc")]
impl AsMut<[u8]> for SecretBytes {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.inner
    }
}

/// Fixed-size secret array that is zeroized on drop.
///
/// Prefer this over `SecretBytes` when the size is known at compile time.
pub struct SecretArray<const N: usize> {
    inner: [u8; N],
}

impl<const N: usize> Drop for SecretArray<N> {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl<const N: usize> SecretArray<N> {
    /// Create a new secret array filled with zeros.
    #[inline]
    pub const fn zeroed() -> Self {
        Self { inner: [0u8; N] }
    }

    /// Create from an existing array.
    #[inline]
    pub const fn from_array(arr: [u8; N]) -> Self {
        Self { inner: arr }
    }

    /// Return a copy of the inner array.
    ///
    /// Use sparingly; prefer working through references.
    #[inline]
    pub fn to_array(&self) -> [u8; N] {
        self.inner
    }

    /// Expose the inner array by value, consuming self.
    /// Caller becomes responsible for zeroization of the returned value.
    #[inline]
    pub fn into_array(mut self) -> [u8; N] {
        let mut out = [0u8; N];
        core::mem::swap(&mut out, &mut self.inner);
        core::mem::forget(self);
        out
    }
}

impl<const N: usize> Deref for SecretArray<N> {
    type Target = [u8; N];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<const N: usize> DerefMut for SecretArray<N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<const N: usize> AsRef<[u8]> for SecretArray<N> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.inner
    }
}

impl<const N: usize> AsMut<[u8]> for SecretArray<N> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.inner
    }
}

impl<const N: usize> Default for SecretArray<N> {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}
