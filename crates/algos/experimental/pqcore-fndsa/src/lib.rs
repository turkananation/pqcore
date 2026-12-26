//! FN-DSA (FIPS 206 draft / Falcon) for FN-DSA-512 and FN-DSA-1024.
//!
//! Experimental crate outside the PQCore cryptographic boundary. FIPS 206 is
//! not public, so this crate follows Falcon v1.2 for the scheme and marks all
//! FIPS-specific encodings as provisional. It is not validated or certified,
//! and the registry rows remain `draft`.
//!
//! All arithmetic is integer or fixed-point; the crate contains no hardware
//! floating point. The fixed-point analysis is in [`fp`] and in
//! `FIXED_POINT.md`.
//!
//! # Status
//!
//! Key generation, signing and verification are implemented for both
//! parameter sets. Every Falcon round-3 KAT record passes: all 100 records of
//! `falcon512-KAT.rsp` and all 100 of `falcon1024-KAT.rsp` for key
//! generation (public and secret key), signing (byte-for-byte with the KAT
//! secret key), and verification. The KAT corpus is pinned in
//! `testdata/fndsa/` with its provenance.
//!
//! Key generation runs the NTRU solver over [`softfloat::SoftF64`], an
//! integer-only binary64 emulation with explicit exponent handling, because
//! the solver's intermediate values span thousands of bits. Signing stays on
//! the faster [`fp::Fp`] fixed-point representation. Both are integer-only;
//! no hardware floating point is used.
//!
//! # Formats
//!
//! * The typed signature is the fixed-length padded format
//!   (`0x30 + logn || nonce || compressed body || zero padding`).
//! * [`SignatureFormat::Compressed`] uses the variable-length NIST format
//!   (`0x20 + logn || body`) for interoperability with the official KATs.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]
// Every arithmetic operation in this crate is bounded by the parameter
// ranges analysed in `fp` and in FIXED_POINT.md. Release profiles keep
// overflow checks enabled, and the code uses explicit wrapping/checked
// operations wherever a bound is not structural.
#![allow(clippy::arithmetic_side_effects)]
// Casts are integer-to-integer, either widening or explicitly masked to the
// destination width, mirroring the reference's unsigned arithmetic. The
// fixed-point document records each truncation.
#![allow(clippy::as_conversions)]

mod bigint;

pub mod codec;
pub mod engine;
pub mod fft;
pub mod fp;
pub mod hash;
pub mod kernel;
pub mod keygen;
pub mod ntt;
pub mod params;
pub mod prng;
pub mod real;
pub mod sampler;
pub mod sign;
pub mod softfloat;

mod tables;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

#[cfg(test)]
extern crate std;

use pqcore_secret::SecretBytes;
use pqcore_types::traits::{Rbg, Signature};
use pqcore_types::{Error, Result};

pub use params::{FnDsa512, FnDsa1024, FnDsaParams};

/// Detail value for a wrong-length key or signature.
const DETAIL_LENGTH: u32 = 0x0F00;
/// Detail value for an unsupported signature format.
const DETAIL_FORMAT: u32 = 0x0F03;
/// Detail value for a context string.
const DETAIL_CONTEXT: u32 = 0x0F04;

/// FN-DSA public verification key, encoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey<const N: usize>([u8; N]);

impl<const N: usize> PublicKey<N> {
    /// Copies a fixed-length public key from bytes.
    ///
    /// # Errors
    ///
    /// Rejects a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; N] = bytes
            .try_into()
            .map_err(|_| Error::invalid_length(DETAIL_LENGTH))?;
        Ok(Self(array))
    }

    /// Borrows the encoded key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8]> for PublicKey<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// FN-DSA signature, encoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureBytes<const N: usize>([u8; N]);

impl<const N: usize> SignatureBytes<N> {
    /// Creates an all-zero signature buffer.
    pub const fn zeroed() -> Self {
        Self([0; N])
    }

    /// Copies a fixed-length signature from bytes.
    ///
    /// # Errors
    ///
    /// Rejects a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; N] = bytes
            .try_into()
            .map_err(|_| Error::invalid_length(DETAIL_LENGTH))?;
        Ok(Self(array))
    }

    /// Borrows the encoded signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8]> for SignatureBytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// FN-DSA-512 public key.
pub type FnDsa512PublicKey = PublicKey<897>;
/// FN-DSA-512 padded signature.
pub type FnDsa512Signature = SignatureBytes<666>;
/// FN-DSA-512 secret key.
pub type FnDsa512SecretKey = SecretBytes<1281>;
/// FN-DSA-1024 public key.
pub type FnDsa1024PublicKey = PublicKey<1793>;
/// FN-DSA-1024 padded signature.
pub type FnDsa1024Signature = SignatureBytes<1280>;
/// FN-DSA-1024 secret key.
pub type FnDsa1024SecretKey = SecretBytes<2305>;

/// Signature encoding selected at the call site.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureFormat {
    /// Fixed-length padded format, including the 40-byte nonce.
    Padded,
    /// Variable-length NIST format without the nonce.
    Compressed,
}

fn empty_context(context: &[u8]) -> Result<()> {
    if context.is_empty() {
        Ok(())
    } else {
        Err(Error::invalid_argument(DETAIL_CONTEXT))
    }
}

macro_rules! fndsa_level {
    ($name:ident, $logn:expr, $n:expr, $pk:expr, $sk:expr, $sig:expr) => {
        impl $name {
            /// Encoded public key length.
            pub const PUBLIC_KEY_BYTES: usize = $pk;
            /// Encoded secret key length.
            pub const SECRET_KEY_BYTES: usize = $sk;
            /// Padded signature length.
            pub const SIGNATURE_BYTES: usize = $sig;
            /// Ring degree.
            pub const N: usize = 1_usize << $logn;

            /// Generates a key pair from a 48-byte seed.
            ///
            /// # Errors
            ///
            /// Propagates key-generation failures or a rejected key.
            pub fn keygen_derand(seed: &[u8; 48]) -> Result<(PublicKey<$pk>, SecretBytes<$sk>)> {
                let mut public_key = [0_u8; $pk];
                let mut secret_key = [0_u8; $sk];
                let result = keygen::keygen::<$logn, Self>(seed, &mut public_key, &mut secret_key);
                let secret = SecretBytes::from_array(secret_key);
                pqcore_secret::zeroize_volatile(&mut secret_key);
                match result {
                    Ok(()) => Ok((PublicKey(public_key), secret)),
                    Err(error) => {
                        pqcore_secret::zeroize_volatile(&mut public_key);
                        Err(error)
                    }
                }
            }

            /// Signs `message` with an explicit 40-byte nonce and 48-byte
            /// sampler seed.
            ///
            /// This is the reproducible entry point used for KAT interop.
            ///
            /// # Errors
            ///
            /// Rejects malformed keys and propagates signing failures.
            pub fn sign_with_seed(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                nonce: &[u8; 40],
                seed: &[u8; 48],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                let result = engine::sign_padded::<$n, $sig, Self>(
                    secret_key.as_secret_slice(),
                    message,
                    nonce,
                    seed,
                    signature.0.as_mut_slice(),
                );
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
                }
                result
            }

            /// Signs `message` with an explicit nonce.
            ///
            /// The sampler seed is derived deterministically with SHAKE256 from
            /// a domain separator, the nonce and the message. This is an
            /// implementation-defined deterministic mode, documented as such;
            /// FIPS 206 may specify a different derivation.
            ///
            /// # Errors
            ///
            /// Rejects malformed keys and propagates signing failures.
            pub fn sign(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                nonce: &[u8; 40],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                let seed = derive_sampler_seed(nonce, message)?;
                Self::sign_with_seed(secret_key, message, nonce, &seed, signature)
            }

            /// Signs `message` deterministically: the nonce and sampler seed
            /// are derived from the message with SHAKE256.
            ///
            /// This is an implementation-defined mode used for tests and
            /// reproducible builds; it is not a FIPS 206 claim.
            ///
            /// # Errors
            ///
            /// Rejects malformed keys and propagates signing failures.
            pub fn sign_deterministic(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                let nonce = derive_nonce(message)?;
                Self::sign(secret_key, message, &nonce, signature)
            }

            /// Verifies a padded signature.
            ///
            /// # Errors
            ///
            /// Rejects malformed keys or signatures and returns
            /// [`ErrorCode::AuthenticationFailed`] for an invalid signature.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify(
                public_key: &PublicKey<$pk>,
                message: &[u8],
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                engine::verify_padded::<$n, Self>(
                    public_key.as_bytes(),
                    message,
                    signature.as_bytes(),
                )
            }

            /// Verifies a compressed NIST-format signature body (nonce
            /// supplied separately).
            ///
            /// # Errors
            ///
            /// Rejects malformed keys or signatures and returns
            /// [`ErrorCode::AuthenticationFailed`] for an invalid signature.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify_compressed(
                public_key: &PublicKey<$pk>,
                message: &[u8],
                nonce: &[u8; 40],
                signature: &[u8],
            ) -> Result<()> {
                engine::verify_compressed::<$n, Self>(
                    public_key.as_bytes(),
                    message,
                    nonce,
                    signature,
                )
            }

            /// Validates an encoded public key.
            ///
            /// # Errors
            ///
            /// Rejects a wrong length, header, or non-canonical coefficient.
            pub fn validate_public_key(bytes: &[u8]) -> Result<()> {
                engine::decode_public_key::<$n>(bytes, $logn).map(|_| ())
            }

            /// Validates an encoded secret key, including the NTRU relation.
            ///
            /// # Errors
            ///
            /// Rejects a wrong length, header, non-canonical coefficient, or a
            /// key for which `G` cannot be recomputed.
            pub fn validate_secret_key(bytes: &[u8]) -> Result<()> {
                let (f, g, big_f) = engine::decode_secret_key::<$n>(bytes, $logn)?;
                let _ = engine::complete_private_key::<$n>(&f, &g, &big_f, $logn)?;
                engine::public_from_private::<$n>(&f, &g, $logn)?;
                Ok(())
            }

            /// Validates a padded signature encoding.
            ///
            /// # Errors
            ///
            /// Rejects a wrong header, non-canonical body, non-zero padding, or
            /// an out-of-range coefficient.
            pub fn validate_signature(bytes: &[u8]) -> Result<()> {
                let (_, signature) = engine::decode_padded_signature::<$n>(bytes, $logn)?;
                ntt::check_signature_coefficients(&signature)
            }

            /// Returns the padded signature encoding of `signature`.
            ///
            /// # Errors
            ///
            /// Rejects an out-of-range coefficient.
            pub fn encode_signature(
                nonce: &[u8; 40],
                signature: &[i16; Self::N],
            ) -> Result<SignatureBytes<$sig>> {
                let mut out = [0_u8; $sig];
                engine::encode_padded_signature::<$n>(nonce, signature, $logn, &mut out)?;
                Ok(SignatureBytes(out))
            }
        }

        impl Signature for $name {
            type Params = Self;
            type PublicKey = PublicKey<$pk>;
            type SecretKey = SecretBytes<$sk>;
            type Signature = SignatureBytes<$sig>;

            const SIGNATURE_BYTES: usize = $sig;

            fn keygen(rbg: &mut impl Rbg) -> Result<(Self::PublicKey, Self::SecretKey)> {
                let mut seed = [0_u8; 48];
                let result = match rbg.fill(&mut seed) {
                    Ok(()) => Self::keygen_derand(&seed),
                    Err(error) => Err(error),
                };
                pqcore_secret::zeroize_volatile(&mut seed);
                result
            }

            fn sign(
                secret_key: &Self::SecretKey,
                message: &[u8],
                context: &[u8],
                rbg: &mut impl Rbg,
            ) -> Result<Self::Signature> {
                empty_context(context)?;
                let mut nonce = [0_u8; 40];
                let mut seed = [0_u8; 48];
                let mut signature = SignatureBytes::<$sig>::zeroed();
                let result = match rbg.fill(&mut nonce) {
                    Ok(()) => match rbg.fill(&mut seed) {
                        Ok(()) => {
                            Self::sign_with_seed(secret_key, message, &nonce, &seed, &mut signature)
                        }
                        Err(error) => Err(error),
                    },
                    Err(error) => Err(error),
                };
                pqcore_secret::zeroize_volatile(&mut seed);
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
                }
                result.map(|()| signature)
            }

            fn verify(
                public_key: &Self::PublicKey,
                message: &[u8],
                context: &[u8],
                signature: &Self::Signature,
            ) -> Result<()> {
                empty_context(context)?;
                Self::verify(public_key, message, signature)
            }
        }
    };
}

fndsa_level!(FnDsa512, 9, 512, 897, 1281, 666);
fndsa_level!(FnDsa1024, 10, 1024, 1793, 2305, 1280);

pub use keygen::KeygenWorkspace;
pub use sign::SignWorkspace;

impl FnDsa512 {
    /// Generates a key pair using a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Propagates key-generation failures or a rejected key.
    pub fn keygen_derand_with_workspace(
        seed: &[u8; 48],
        ws: &mut KeygenWorkspace,
    ) -> Result<(FnDsa512PublicKey, FnDsa512SecretKey)> {
        let mut public_key = [0_u8; 897];
        let mut secret_key = [0_u8; 1281];
        let result =
            keygen::keygen_with_workspace::<9, Self>(seed, &mut public_key, &mut secret_key, ws);
        let secret = SecretBytes::from_array(secret_key);
        pqcore_secret::zeroize_volatile(&mut secret_key);
        match result {
            Ok(()) => Ok((PublicKey(public_key), secret)),
            Err(error) => {
                pqcore_secret::zeroize_volatile(&mut public_key);
                Err(error)
            }
        }
    }

    /// Signs with explicit nonce/seed using a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Rejects malformed keys and propagates signing failures.
    pub fn sign_with_seed_with_workspace(
        secret_key: &FnDsa512SecretKey,
        message: &[u8],
        nonce: &[u8; 40],
        seed: &[u8; 48],
        signature: &mut FnDsa512Signature,
        ws: &mut SignWorkspace,
    ) -> Result<()> {
        let result = engine::sign_padded_with_workspace::<512, 666, Self>(
            secret_key.as_secret_slice(),
            message,
            nonce,
            seed,
            signature.0.as_mut_slice(),
            ws,
        );
        if result.is_err() {
            pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
        }
        result
    }
}

impl FnDsa1024 {
    /// Generates a key pair using a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Propagates key-generation failures or a rejected key.
    pub fn keygen_derand_with_workspace(
        seed: &[u8; 48],
        ws: &mut KeygenWorkspace,
    ) -> Result<(FnDsa1024PublicKey, FnDsa1024SecretKey)> {
        let mut public_key = [0_u8; 1793];
        let mut secret_key = [0_u8; 2305];
        let result =
            keygen::keygen_with_workspace::<10, Self>(seed, &mut public_key, &mut secret_key, ws);
        let secret = SecretBytes::from_array(secret_key);
        pqcore_secret::zeroize_volatile(&mut secret_key);
        match result {
            Ok(()) => Ok((PublicKey(public_key), secret)),
            Err(error) => {
                pqcore_secret::zeroize_volatile(&mut public_key);
                Err(error)
            }
        }
    }

    /// Signs with explicit nonce/seed using a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Rejects malformed keys and propagates signing failures.
    pub fn sign_with_seed_with_workspace(
        secret_key: &FnDsa1024SecretKey,
        message: &[u8],
        nonce: &[u8; 40],
        seed: &[u8; 48],
        signature: &mut FnDsa1024Signature,
        ws: &mut SignWorkspace,
    ) -> Result<()> {
        let result = engine::sign_padded_with_workspace::<1024, 1280, Self>(
            secret_key.as_secret_slice(),
            message,
            nonce,
            seed,
            signature.0.as_mut_slice(),
            ws,
        );
        if result.is_err() {
            pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
        }
        result
    }
}

/// Derives the deterministic sampler seed for [`FnDsa512::sign`].
fn derive_sampler_seed(nonce: &[u8; 40], message: &[u8]) -> Result<[u8; 48]> {
    use pqcore_hash::Shake256;
    let mut hasher = Shake256::new().map_err(|_| Error::internal(DETAIL_FORMAT))?;
    hasher
        .update(b"PQCore FN-DSA sampler seed")
        .map_err(|_| Error::internal(DETAIL_FORMAT))?;
    hasher
        .update(nonce)
        .map_err(|_| Error::internal(DETAIL_FORMAT))?;
    hasher
        .update(message)
        .map_err(|_| Error::internal(DETAIL_FORMAT))?;
    let mut seed = [0_u8; 48];
    hasher
        .squeeze(&mut seed)
        .map_err(|_| Error::internal(DETAIL_FORMAT))?;
    Ok(seed)
}

/// Derives the deterministic nonce for [`FnDsa512::sign_deterministic`].
fn derive_nonce(message: &[u8]) -> Result<[u8; 40]> {
    use pqcore_hash::Shake256;
    let mut hasher = Shake256::new().map_err(|_| Error::internal(DETAIL_FORMAT))?;
    hasher
        .update(b"PQCore FN-DSA nonce")
        .map_err(|_| Error::internal(DETAIL_FORMAT))?;
    hasher
        .update(message)
        .map_err(|_| Error::internal(DETAIL_FORMAT))?;
    let mut nonce = [0_u8; 40];
    hasher
        .squeeze(&mut nonce)
        .map_err(|_| Error::internal(DETAIL_FORMAT))?;
    Ok(nonce)
}
