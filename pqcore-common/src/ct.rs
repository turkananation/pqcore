//! Constant-time utilities.
//!
//! Thin, documented wrappers and re-exports around `subtle` so that the
//! rest of the pqcore crates have a single, stable place to import from.
//! This also gives us a convenient location to add project-specific
//! helpers later (e.g. constant-time reductions, masked comparisons).

#![allow(unused_imports)] // re-exports

pub use subtle::{
    Choice, ConditionallyNegatable, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater,
    ConstantTimeLess, CtOption,
};

/// Convert a `bool` into a `Choice` in a way that is safe for constant-time code.
///
/// Prefer constructing `Choice` values from secret-independent data or via
/// the methods on integer types when possible.
#[inline]
pub fn choice_from_bool(b: bool) -> Choice {
    Choice::from(u8::from(b))
}

/// Constant-time equality of two byte slices of equal length.
///
/// Returns `Choice::from(1u8)` if equal, `Choice::from(0u8)` otherwise.
/// Panics if the slices have different lengths (length is public).
#[inline]
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> Choice {
    assert_eq!(a.len(), b.len(), "ct_eq_slice: length mismatch (public)");
    a.ct_eq(b)
}

/// Conditional move of byte slices (equal length).
///
/// If `choice` is true (1), copies `src` into `dst`. Otherwise leaves `dst`
/// unchanged. Runs in constant time with respect to the value of `choice`
/// and the contents of the slices.
#[inline]
pub fn ct_cmov_slice(dst: &mut [u8], src: &[u8], choice: Choice) {
    assert_eq!(dst.len(), src.len(), "ct_cmov_slice: length mismatch (public)");
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        d.conditional_assign(s, choice);
    }
}
