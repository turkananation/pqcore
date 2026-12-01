//! Core cryptographic traits used across pqcore algorithm crates.
//!
//! These traits are intentionally minimal and focused on the standardized
//! operations. Concrete types (e.g. `MlKem768`) implement them and also
//! expose richer, algorithm-specific APIs.

use crate::error::Result;

/// Key-Encapsulation Mechanism (KEM) trait.
///
/// Matches the shape expected by FIPS 203 style algorithms and hybrid
/// constructions built on top of them.
pub trait Kem {
    /// Public key type.
    type PublicKey;
    /// Secret (decapsulation) key type.
    type SecretKey;
    /// Ciphertext type.
    type Ciphertext;
    /// Shared secret type (usually a fixed-size zeroizing wrapper).
    type SharedSecret;

    /// Generate a new key pair.
    ///
    /// The RNG must be cryptographically secure.
    fn keygen(rng: &mut impl rand_core::CryptoRngCore) -> Result<(Self::PublicKey, Self::SecretKey)>;

    /// Encapsulate: produce a ciphertext and shared secret under the given public key.
    fn encapsulate(
        pk: &Self::PublicKey,
        rng: &mut impl rand_core::CryptoRngCore,
    ) -> Result<(Self::Ciphertext, Self::SharedSecret)>;

    /// Decapsulate: recover the shared secret (or a pseudorandom value on
    /// failure — implicit rejection for ML-KEM).
    ///
    /// This operation must be constant-time with respect to the secret key
    /// and the validity of the ciphertext.
    fn decapsulate(sk: &Self::SecretKey, ct: &Self::Ciphertext) -> Self::SharedSecret;
}

/// Digital signature scheme trait (FIPS 204 / 205 style).
pub trait SignatureScheme {
    /// Public (verification) key.
    type PublicKey;
    /// Secret (signing) key.
    type SecretKey;
    /// Signature type.
    type Signature;

    /// Generate a new key pair.
    fn keygen(rng: &mut impl rand_core::CryptoRngCore) -> Result<(Self::PublicKey, Self::SecretKey)>;

    /// Sign a message.
    ///
    /// Implementations may be hedged / randomized as required by the
    /// standard. The operation should avoid leaking the secret key via
    /// timing when practical (some rejection sampling schemes are only
    /// "best-effort" constant-time).
    fn sign(
        sk: &Self::SecretKey,
        msg: &[u8],
        rng: &mut impl rand_core::CryptoRngCore,
    ) -> Result<Self::Signature>;

    /// Verify a signature.
    ///
    /// Must be constant-time in the secret-independent sense (no early
    /// abort on secret data; public values may still short-circuit).
    fn verify(pk: &Self::PublicKey, msg: &[u8], sig: &Self::Signature) -> bool;
}
