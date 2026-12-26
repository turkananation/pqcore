//! ML-DSA (FIPS 204) for ML-DSA-44, ML-DSA-65, and ML-DSA-87.
//!
//! This crate is inside the PQCore cryptographic boundary. It is `no_std`,
//! allocation-free, panic-free, and `forbid(unsafe_code)`. Both the pure
//! ML-DSA API and the HashML-DSA pre-hash variants (FIPS 204 Algorithms 4
//! and 5) are provided, along with external/internal entry points and
//! context strings.
//!
//! It is implemented for future FIPS 140-3 validation; it is not validated or
//! certified, and the registry rows remain `draft`.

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

pub mod engine;
pub mod kernel;
pub mod ntt;
pub mod packing;
pub mod params;
pub mod reduce;
pub mod rounding;
pub mod sampling;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

use pqcore_hash::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512, Sha512Trunc224,
    Sha512Trunc256, Shake128, Shake256,
};
use pqcore_secret::SecretBytes;
use pqcore_types::traits::{Rbg, Signature};
use pqcore_types::{Error, Result};

pub use kernel::{MlDsaKernel, PortableMlDsaKernel};
pub use params::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};

const DETAIL_LENGTH: u32 = 0x01B0;
const DETAIL_CONTEXT: u32 = 0x01B1;
const MAX_CONTEXT_BYTES: usize = 255;

/// ML-DSA public verification key.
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

/// ML-DSA signature.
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

/// ML-DSA-44 public key.
pub type MlDsa44PublicKey = PublicKey<1312>;
/// ML-DSA-44 signature.
pub type MlDsa44Signature = SignatureBytes<2420>;
/// ML-DSA-65 public key.
pub type MlDsa65PublicKey = PublicKey<1952>;
/// ML-DSA-65 signature.
pub type MlDsa65Signature = SignatureBytes<3309>;
/// ML-DSA-87 public key.
pub type MlDsa87PublicKey = PublicKey<2592>;
/// ML-DSA-87 signature.
pub type MlDsa87Signature = SignatureBytes<4627>;

/// HashML-DSA pre-hash functions from FIPS 204 Table 2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreHash {
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA-512/224.
    Sha512_224,
    /// SHA-512/256.
    Sha512_256,
    /// SHA3-224.
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128 with a 32-byte output.
    Shake128,
    /// SHAKE256 with a 64-byte output.
    Shake256,
}

impl PreHash {
    /// Every approved pre-hash, in Table 2 order.
    pub const ALL: [Self; 12] = [
        Self::Sha224,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha512_224,
        Self::Sha512_256,
        Self::Sha3_224,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Shake128,
        Self::Shake256,
    ];

    /// Returns the DER-encoded object identifier.
    pub const fn oid(self) -> [u8; 11] {
        let last = match self {
            Self::Sha256 => 0x01,
            Self::Sha384 => 0x02,
            Self::Sha512 => 0x03,
            Self::Sha224 => 0x04,
            Self::Sha512_224 => 0x05,
            Self::Sha512_256 => 0x06,
            Self::Sha3_224 => 0x07,
            Self::Sha3_256 => 0x08,
            Self::Sha3_384 => 0x09,
            Self::Sha3_512 => 0x0A,
            Self::Shake128 => 0x0B,
            Self::Shake256 => 0x0C,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
        ]
    }

    /// Returns the fixed digest length in bytes.
    pub const fn digest_bytes(self) -> usize {
        match self {
            Self::Sha224 | Self::Sha512_224 | Self::Sha3_224 => 28,
            Self::Sha256 | Self::Sha512_256 | Self::Sha3_256 | Self::Shake128 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 | Self::Shake256 => 64,
        }
    }

    /// Computes `PH(M)` into `out`.
    ///
    /// # Errors
    ///
    /// Rejects a wrong output length and propagates hash failures.
    pub fn digest(self, message: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != self.digest_bytes() {
            return Err(Error::invalid_length(DETAIL_LENGTH));
        }
        match self {
            Self::Sha224 => copy_digest28(Sha224::new(), message, out),
            Self::Sha256 => copy_digest32(Sha256::new(), message, out),
            Self::Sha384 => copy_digest48(Sha384::new(), message, out),
            Self::Sha512 => copy_digest64(Sha512::new(), message, out),
            Self::Sha512_224 => copy_digest28(Sha512Trunc224::new(), message, out),
            Self::Sha512_256 => copy_digest32(Sha512Trunc256::new(), message, out),
            Self::Sha3_224 => {
                let mut hasher = Sha3_224::new()?;
                hasher.update(message)?;
                out.copy_from_slice(&hasher.digest()?);
                Ok(())
            }
            Self::Sha3_256 => {
                let mut hasher = Sha3_256::new()?;
                hasher.update(message)?;
                out.copy_from_slice(&hasher.digest()?);
                Ok(())
            }
            Self::Sha3_384 => {
                let mut hasher = Sha3_384::new()?;
                hasher.update(message)?;
                out.copy_from_slice(&hasher.digest()?);
                Ok(())
            }
            Self::Sha3_512 => {
                let mut hasher = Sha3_512::new()?;
                hasher.update(message)?;
                out.copy_from_slice(&hasher.digest()?);
                Ok(())
            }
            Self::Shake128 => {
                let mut hasher = Shake128::new()?;
                hasher.update(message)?;
                hasher.squeeze(out)
            }
            Self::Shake256 => {
                let mut hasher = Shake256::new()?;
                hasher.update(message)?;
                hasher.squeeze(out)
            }
        }
    }
}

fn copy_digest28(hasher: impl Digest28, message: &[u8], out: &mut [u8]) -> Result<()> {
    out.copy_from_slice(&hasher.finish28(message)?);
    Ok(())
}

fn copy_digest32(hasher: impl Digest32, message: &[u8], out: &mut [u8]) -> Result<()> {
    out.copy_from_slice(&hasher.finish32(message)?);
    Ok(())
}

fn copy_digest48(hasher: impl Digest48, message: &[u8], out: &mut [u8]) -> Result<()> {
    out.copy_from_slice(&hasher.finish48(message)?);
    Ok(())
}

fn copy_digest64(hasher: impl Digest64, message: &[u8], out: &mut [u8]) -> Result<()> {
    out.copy_from_slice(&hasher.finish64(message)?);
    Ok(())
}

trait Digest28 {
    fn finish28(self, message: &[u8]) -> Result<[u8; 28]>;
}

trait Digest32 {
    fn finish32(self, message: &[u8]) -> Result<[u8; 32]>;
}

trait Digest48 {
    fn finish48(self, message: &[u8]) -> Result<[u8; 48]>;
}

trait Digest64 {
    fn finish64(self, message: &[u8]) -> Result<[u8; 64]>;
}

macro_rules! digest_impl {
    ($type:ident, $trait:ident, $method:ident, $length:expr) => {
        impl $trait for $type {
            fn $method(mut self, message: &[u8]) -> Result<[u8; $length]> {
                self.update(message)?;
                self.digest()
            }
        }
    };
}

digest_impl!(Sha224, Digest28, finish28, 28);
digest_impl!(Sha512Trunc224, Digest28, finish28, 28);
digest_impl!(Sha256, Digest32, finish32, 32);
digest_impl!(Sha512Trunc256, Digest32, finish32, 32);
digest_impl!(Sha384, Digest48, finish48, 48);
digest_impl!(Sha512, Digest64, finish64, 64);

fn context_prefix(context: &[u8], domain: u8) -> Result<([u8; 2], u8)> {
    let length =
        u8::try_from(context.len()).map_err(|_| Error::invalid_argument(DETAIL_CONTEXT))?;
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(Error::invalid_argument(DETAIL_CONTEXT));
    }
    Ok(([domain, length], length))
}

macro_rules! mldsa_level {
    ($name:ident, $pk:expr, $sk:expr, $sig:expr, $default:expr, $k:expr, $l:expr) => {
        impl $name {
            /// Encoded public key length.
            pub const PUBLIC_KEY_BYTES: usize = $pk;
            /// Encoded secret key length.
            pub const SECRET_KEY_BYTES: usize = $sk;
            /// Encoded signature length.
            pub const SIGNATURE_BYTES: usize = $sig;

            /// Returns the pre-hash FIPS 204 binds to this parameter set.
            pub const fn default_prehash() -> PreHash {
                $default
            }

            /// Generates a key pair from a 32-byte seed.
            ///
            /// # Errors
            ///
            /// Propagates internal failures.
            pub fn keygen_derand(xi: &[u8; 32]) -> Result<(PublicKey<$pk>, SecretBytes<$sk>)> {
                Self::keygen_with_kernel(&PortableMlDsaKernel::new(), xi)
            }

            /// Generates a key pair from a 32-byte seed with `kernel`.
            ///
            /// # Errors
            ///
            /// Propagates internal or kernel failures.
            pub fn keygen_with_kernel<K: MlDsaKernel>(
                kernel: &K,
                xi: &[u8; 32],
            ) -> Result<(PublicKey<$pk>, SecretBytes<$sk>)> {
                let mut public_key = [0_u8; $pk];
                let mut secret_key = [0_u8; $sk];
                let result = engine::keygen_with_kernel::<Self, K, $k, $l>(
                    kernel,
                    xi,
                    &mut public_key,
                    &mut secret_key,
                );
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

            /// Workspace-backed key generation from a 32-byte seed.
            ///
            /// The workspace is zeroized on entry and on every exit path.
            pub fn keygen_with_kernel_workspace<K: MlDsaKernel>(
                kernel: &K,
                xi: &[u8; 32],
                public_key: &mut [u8; $pk],
                secret_key: &mut [u8; $sk],
                workspace: &mut crate::engine::KeygenWorkspace<$k, $l>,
            ) -> Result<()> {
                engine::keygen_with_kernel_workspace::<Self, K, $k, $l>(
                    kernel,
                    xi,
                    public_key.as_mut_slice(),
                    secret_key.as_mut_slice(),
                    workspace,
                )
            }

            /// Signs `M'` directly (Algorithm 7).
            ///
            /// # Errors
            ///
            /// Rejects malformed keys or signatures and internal failures.
            pub fn sign_internal(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                rnd: &[u8; 32],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                let result = engine::sign::<Self, $k, $l>(
                    secret_key.as_secret_slice(),
                    &[message],
                    rnd,
                    signature.0.as_mut_slice(),
                );
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
                }
                result
            }

            /// Signs with a caller-supplied `mu` (Algorithm 7, `externalMu`).
            ///
            /// The caller computes `mu = H(tr || M')` or an equivalent
            /// domain-separated value; this entry point does no message
            /// framing of its own.
            ///
            /// # Errors
            ///
            /// Rejects malformed keys or signatures and internal failures.
            pub fn sign_external_mu(
                secret_key: &SecretBytes<$sk>,
                mu: &[u8; 64],
                rnd: &[u8; 32],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::sign_with_mu_with_kernel(
                    &PortableMlDsaKernel::new(),
                    secret_key,
                    mu,
                    rnd,
                    signature,
                )
            }

            /// Signs with a caller-supplied `mu` using `kernel`.
            ///
            /// # Errors
            ///
            /// Rejects malformed keys or signatures and propagates internal or
            /// kernel failures.
            pub fn sign_with_mu_with_kernel<K: MlDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                mu: &[u8; 64],
                rnd: &[u8; 32],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                let result = engine::sign_with_mu_with_kernel::<Self, K, $k, $l>(
                    kernel,
                    secret_key.as_secret_slice(),
                    mu,
                    rnd,
                    signature.0.as_mut_slice(),
                );
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
                }
                result
            }

            /// Signs a message with a context string (Algorithm 2).
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes and propagates failures.
            pub fn sign(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                rnd: &[u8; 32],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::sign_with_kernel(
                    &PortableMlDsaKernel::new(),
                    secret_key,
                    message,
                    context,
                    rnd,
                    signature,
                )
            }

            /// Signs a message with a context string using `kernel` (Algorithm 2).
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes and propagates failures.
            pub fn sign_with_kernel<K: MlDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                rnd: &[u8; 32],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                let (prefix, _) = context_prefix(context, 0)?;
                let result = engine::sign_with_kernel::<Self, K, $k, $l>(
                    kernel,
                    secret_key.as_secret_slice(),
                    &[&prefix, context, message],
                    rnd,
                    signature.0.as_mut_slice(),
                );
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
                }
                result
            }

            /// Signs a message with a caller-owned workspace.
            ///
            /// This is the low-stack entry point for embedded callers: the
            /// expanded secret key and per-attempt intermediates live in
            /// `workspace`, not on the stack. The workspace is zeroized on
            /// entry and on every exit path.
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes and propagates failures.
            pub fn sign_with_kernel_workspace<K: MlDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                rnd: &[u8; 32],
                signature: &mut [u8],
                workspace: &mut crate::engine::SignWorkspace<$k, $l>,
            ) -> Result<()> {
                let (prefix, _) = context_prefix(context, 0)?;
                engine::sign_prepared_with_workspace::<Self, K, $k, $l>(
                    kernel,
                    secret_key.as_secret_slice(),
                    None,
                    &[&prefix, context, message],
                    rnd,
                    signature,
                    workspace,
                )
            }

            /// Signs a pre-hashed message (HashML-DSA, Algorithm 4).
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes or a pre-hash failure.
            pub fn hash_sign(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                rnd: &[u8; 32],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                let (prefix, _) = context_prefix(context, 1)?;
                let oid = prehash.oid();
                let mut digest = [0_u8; 64];
                let length = prehash.digest_bytes();
                let digest_result =
                    prehash.digest(message, digest.get_mut(..length).unwrap_or_default());
                let result = match digest_result {
                    Ok(()) => engine::sign::<Self, $k, $l>(
                        secret_key.as_secret_slice(),
                        &[
                            &prefix,
                            context,
                            &oid,
                            digest.get(..length).unwrap_or_default(),
                        ],
                        rnd,
                        signature.0.as_mut_slice(),
                    ),
                    Err(error) => Err(error),
                };
                pqcore_secret::zeroize_volatile(&mut digest);
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
                }
                result
            }

            /// Verifies `M'` directly (Algorithm 8).
            ///
            /// # Errors
            ///
            /// Returns [`ErrorCode::AuthenticationFailed`] for an invalid
            /// signature and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify_internal(
                public_key: &PublicKey<$pk>,
                message: &[u8],
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                engine::verify::<Self>(public_key.as_bytes(), &[message], signature.as_bytes())
            }

            /// Verifies with a caller-supplied `mu` (Algorithm 8, `externalMu`).
            ///
            /// # Errors
            ///
            /// Returns [`ErrorCode::AuthenticationFailed`] for an invalid
            /// signature and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify_external_mu(
                public_key: &PublicKey<$pk>,
                mu: &[u8; 64],
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::verify_with_mu_with_kernel(
                    &PortableMlDsaKernel::new(),
                    public_key,
                    mu,
                    signature,
                )
            }

            /// Verifies with a caller-supplied `mu` using `kernel`.
            ///
            /// # Errors
            ///
            /// Returns [`ErrorCode::AuthenticationFailed`] for an invalid
            /// signature and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify_with_mu_with_kernel<K: MlDsaKernel>(
                kernel: &K,
                public_key: &PublicKey<$pk>,
                mu: &[u8; 64],
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                engine::verify_with_mu_with_kernel::<Self, K>(
                    kernel,
                    public_key.as_bytes(),
                    mu,
                    signature.as_bytes(),
                )
            }

            /// Verifies a message with a context string (Algorithm 3).
            ///
            /// # Errors
            ///
            /// Rejects a long context, returns [`ErrorCode::AuthenticationFailed`]
            /// for an invalid signature, and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify(
                public_key: &PublicKey<$pk>,
                message: &[u8],
                context: &[u8],
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::verify_with_kernel(
                    &PortableMlDsaKernel::new(),
                    public_key,
                    message,
                    context,
                    signature,
                )
            }

            /// Verifies a message with a context string using `kernel` (Algorithm 3).
            ///
            /// # Errors
            ///
            /// Rejects a long context, returns [`ErrorCode::AuthenticationFailed`]
            /// for an invalid signature, and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify_with_kernel<K: MlDsaKernel>(
                kernel: &K,
                public_key: &PublicKey<$pk>,
                message: &[u8],
                context: &[u8],
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                let (prefix, _) = context_prefix(context, 0)?;
                engine::verify_with_kernel::<Self, K>(
                    kernel,
                    public_key.as_bytes(),
                    &[&prefix, context, message],
                    signature.as_bytes(),
                )
            }

            /// Workspace-backed verification of a message with a context string.
            ///
            /// This is the low-stack entry point for embedded callers: the
            /// decoded public-key/signature vectors and `w1` live in
            /// `workspace`, not on the stack. The workspace is zeroized on
            /// entry and on every exit path.
            ///
            /// # Errors
            ///
            /// Rejects a long context, returns [`ErrorCode::AuthenticationFailed`]
            /// for an invalid signature, and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify_with_kernel_workspace<K: MlDsaKernel>(
                kernel: &K,
                public_key: &PublicKey<$pk>,
                message: &[u8],
                context: &[u8],
                signature: &SignatureBytes<$sig>,
                workspace: &mut crate::engine::VerifyWorkspace<$k, $l>,
            ) -> Result<()> {
                let (prefix, _) = context_prefix(context, 0)?;
                engine::verify_with_kernel_workspace::<Self, K, $k, $l>(
                    kernel,
                    public_key.as_bytes(),
                    &[&prefix, context, message],
                    signature.as_bytes(),
                    workspace,
                )
            }

            /// Verifies a pre-hashed message (HashML-DSA, Algorithm 5).
            ///
            /// # Errors
            ///
            /// Rejects a long context, returns [`ErrorCode::AuthenticationFailed`]
            /// for an invalid signature, and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn hash_verify(
                public_key: &PublicKey<$pk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                let (prefix, _) = context_prefix(context, 1)?;
                let oid = prehash.oid();
                let mut digest = [0_u8; 64];
                let length = prehash.digest_bytes();
                let digest_result =
                    prehash.digest(message, digest.get_mut(..length).unwrap_or_default());
                let result = match digest_result {
                    Ok(()) => engine::verify::<Self>(
                        public_key.as_bytes(),
                        &[
                            &prefix,
                            context,
                            &oid,
                            digest.get(..length).unwrap_or_default(),
                        ],
                        signature.as_bytes(),
                    ),
                    Err(error) => Err(error),
                };
                pqcore_secret::zeroize_volatile(&mut digest);
                result
            }
        }

        impl Signature for $name {
            type Params = Self;
            type PublicKey = PublicKey<$pk>;
            type SecretKey = SecretBytes<$sk>;
            type Signature = SignatureBytes<$sig>;

            const SIGNATURE_BYTES: usize = $sig;

            fn keygen(rbg: &mut impl Rbg) -> Result<(Self::PublicKey, Self::SecretKey)> {
                let mut seed = [0_u8; 32];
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
                let mut rnd = [0_u8; 32];
                let mut signature = SignatureBytes([0_u8; $sig]);
                let result = match rbg.fill(&mut rnd) {
                    Ok(()) => Self::sign(secret_key, message, context, &rnd, &mut signature),
                    Err(error) => Err(error),
                };
                pqcore_secret::zeroize_volatile(&mut rnd);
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
                Self::verify(public_key, message, context, signature)
            }
        }
    };
}

mldsa_level!(MlDsa44, 1312, 2560, 2420, PreHash::Sha256, 4, 4);
mldsa_level!(MlDsa65, 1952, 4032, 3309, PreHash::Sha384, 6, 5);
mldsa_level!(MlDsa87, 2592, 4896, 4627, PreHash::Sha512, 8, 7);
