//! Kind traits implemented by algorithm crates.
//!
//! These traits keep the module's dispatch zero-allocation and object-safe-free:
//! the module matches on a concrete type, it never uses `dyn` dispatch.

use crate::error::Result;
use crate::params::ParameterSet;

/// Platform entropy source.
///
/// Each implementation is a distinct operational environment and needs its own
/// assessment.
pub trait Entropy {
    /// Fills `out` with entropy.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the platform source fails.
    fn fill(&mut self, out: &mut [u8]) -> Result<()>;
}

/// A random bit generator, normally the module DRBG.
pub trait Rbg {
    /// Fills `out` with random bytes.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the generator is not instantiated or the
    /// entropy source fails.
    fn fill(&mut self, out: &mut [u8]) -> Result<()>;
}

/// Key encapsulation mechanism.
pub trait Kem {
    /// Parameter-set marker.
    type Params: ParameterSet;
    /// Public encapsulation key.
    type EncapsulationKey: AsRef<[u8]>;
    /// Secret decapsulation key container.
    type DecapsulationKey;
    /// Ciphertext.
    type Ciphertext: AsRef<[u8]>;
    /// Shared secret container.
    type SharedSecret;

    /// Ciphertext size in bytes.
    const CIPHERTEXT_BYTES: usize;
    /// Shared-secret size in bytes.
    const SHARED_SECRET_BYTES: usize;

    /// Generates a key pair.
    ///
    /// # Errors
    ///
    /// Returns a typed error on entropy or parameter failure.
    fn keygen(rbg: &mut impl Rbg) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)>;

    /// Encapsulates a shared secret to `ek`.
    ///
    /// # Errors
    ///
    /// Returns a typed error on invalid keys or entropy failure.
    fn encaps(
        ek: &Self::EncapsulationKey,
        rbg: &mut impl Rbg,
    ) -> Result<(Self::Ciphertext, Self::SharedSecret)>;

    /// Decapsulates `ciphertext`, applying implicit rejection as the standard
    /// requires.
    ///
    /// # Errors
    ///
    /// Returns a typed error on malformed input.
    fn decaps(
        dk: &Self::DecapsulationKey,
        ciphertext: &Self::Ciphertext,
    ) -> Result<Self::SharedSecret>;
}

/// Digital signature scheme.
pub trait Signature {
    /// Parameter-set marker.
    type Params: ParameterSet;
    /// Public verification key.
    type PublicKey: AsRef<[u8]>;
    /// Secret signing key container.
    type SecretKey;
    /// Signature.
    type Signature: AsRef<[u8]>;

    /// Signature size in bytes.
    const SIGNATURE_BYTES: usize;

    /// Generates a key pair.
    ///
    /// # Errors
    ///
    /// Returns a typed error on entropy or parameter failure.
    fn keygen(rbg: &mut impl Rbg) -> Result<(Self::PublicKey, Self::SecretKey)>;

    /// Signs `message` with `context`.
    ///
    /// # Errors
    ///
    /// Returns a typed error on invalid keys or entropy failure.
    fn sign(
        secret_key: &Self::SecretKey,
        message: &[u8],
        context: &[u8],
        rbg: &mut impl Rbg,
    ) -> Result<Self::Signature>;

    /// Verifies `signature`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AuthenticationFailed`] for an invalid signature.
    ///
    /// [`ErrorCode::AuthenticationFailed`]: crate::error::ErrorCode::AuthenticationFailed
    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        context: &[u8],
        signature: &Self::Signature,
    ) -> Result<()>;
}

/// Non-volatile state storage for stateful signatures.
pub trait StateStore {
    /// Reads the current state into `out` and returns its length.
    ///
    /// # Errors
    ///
    /// Returns a typed error on storage failure.
    fn read(&mut self, out: &mut [u8]) -> Result<usize>;

    /// Durably advances state from `expected` to `next` before returning.
    ///
    /// # Errors
    ///
    /// Returns a typed error on a stale expectation or storage failure.
    fn advance(&mut self, expected: &[u8], next: &[u8]) -> Result<()>;
}

/// Stateful hash-based signature verification.
///
/// Key generation and signing are hardware-restricted (SP 800-208) and are
/// deliberately absent from this software trait.
pub trait StatefulSignature {
    /// Parameter-set marker.
    type Params: ParameterSet;
    /// Public verification key.
    type PublicKey: AsRef<[u8]>;
    /// Signature.
    type Signature: AsRef<[u8]>;

    /// Verifies `signature`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AuthenticationFailed`] for an invalid signature.
    ///
    /// [`ErrorCode::AuthenticationFailed`]: crate::error::ErrorCode::AuthenticationFailed
    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        signature: &Self::Signature,
    ) -> Result<()>;
}

/// Fixed-output hash function.
pub trait Hash {
    /// Output size in bytes.
    const OUTPUT_BYTES: usize;

    /// Hashes `input` into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] when `out` is not
    /// [`Hash::OUTPUT_BYTES`].
    ///
    /// [`ErrorCode::InvalidLength`]: crate::error::ErrorCode::InvalidLength
    fn hash(input: &[u8], out: &mut [u8]) -> Result<()>;
}

/// Extendable-output function.
pub trait Xof {
    /// Squeezes `out.len()` bytes for `input`.
    ///
    /// # Errors
    ///
    /// Returns a typed error for an empty output request.
    fn squeeze(input: &[u8], out: &mut [u8]) -> Result<()>;
}

/// Message authentication code.
pub trait Mac {
    /// Tag size in bytes.
    const TAG_BYTES: usize;

    /// Authenticates `input` under `key`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] for a short tag buffer.
    ///
    /// [`ErrorCode::InvalidLength`]: crate::error::ErrorCode::InvalidLength
    fn mac(key: &[u8], input: &[u8], out: &mut [u8]) -> Result<()>;
}
