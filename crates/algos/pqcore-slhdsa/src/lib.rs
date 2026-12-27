//! SLH-DSA (FIPS 205) for all twelve parameter sets.
//!
//! This crate is inside the PQCore cryptographic boundary. It is `no_std`,
//! allocation-free, panic-free, and `forbid(unsafe_code)`. Both the pure
//! SLH-DSA API (FIPS 205 Algorithms 22 and 24) and the HashSLH-DSA pre-hash
//! variants (Algorithms 23 and 25) are provided, with context strings.
//!
//! The implementation is structured as in FIPS 205: address encoding, the
//! hash-function suite, WOTS+, XMSS, FORS, and the hypertree. Hashing uses
//! `pqcore-hash`, secret material uses `pqcore-secret`, and masks/selects use
//! `pqcore-ct` where needed.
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

pub mod address;
mod engine;
mod fors;
mod hashing;
mod ht;
pub mod kernel;
pub mod params;
mod util;
mod wots;
mod xmss;

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

pub use crate::kernel::{PortableSlhDsaKernel, SlhDsaKernel};
use pqcore_hash::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512, Sha512Trunc224,
    Sha512Trunc256, Shake128, Shake256,
};
use pqcore_secret::SecretBytes;
use pqcore_types::traits::{Rbg, Signature};
use pqcore_types::{Error, Result};

pub use params::{
    HashFamily, SlhDsaParams, SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s,
    SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f,
    SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
};

const DETAIL_LENGTH: u32 = 0x01C0;
const DETAIL_CONTEXT: u32 = 0x01C2;
/// Pre-hash digest strength below the parameter-set security category (FIPS 205 §10.2).
const DETAIL_PREHASH_STRENGTH: u32 = 0x01C3;
const MAX_CONTEXT_BYTES: usize = 255;

/// Largest encoded SLH-DSA signature across all parameter sets.
pub const MAX_SIGNATURE_BYTES: usize = 49_856;

/// Caller-owned workspace for signing without a large stack buffer.
///
/// The SLH-DSA fault check computes the signature twice and compares the two
/// encodings. The second encoding lives in this workspace so the stack frame
/// only grows by the small fixed-size hashing intermediates. Callers must
/// zeroize the workspace when they finish using it; the workspace APIs in
/// this crate clear it before and after every operation.
pub struct SignWorkspace {
    redundant: [u8; MAX_SIGNATURE_BYTES],
}

impl SignWorkspace {
    /// Creates a zeroed signing workspace.
    pub const fn new() -> Self {
        Self {
            redundant: [0_u8; MAX_SIGNATURE_BYTES],
        }
    }

    /// Volatile-zeroizes every byte of the redundant signature buffer.
    pub fn zeroize(&mut self) {
        pqcore_secret::zeroize_volatile(&mut self.redundant);
    }
}

impl Default for SignWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// SLH-DSA public verification key.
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

/// SLH-DSA signature.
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

/// SLH-DSA-SHA2-128s public key.
pub type SlhDsaSha2_128sPublicKey = PublicKey<32>;
/// SLH-DSA-SHA2-128s signature.
pub type SlhDsaSha2_128sSignature = SignatureBytes<7856>;
/// SLH-DSA-SHA2-128f public key.
pub type SlhDsaSha2_128fPublicKey = PublicKey<32>;
/// SLH-DSA-SHA2-128f signature.
pub type SlhDsaSha2_128fSignature = SignatureBytes<17088>;
/// SLH-DSA-SHA2-192s public key.
pub type SlhDsaSha2_192sPublicKey = PublicKey<48>;
/// SLH-DSA-SHA2-192s signature.
pub type SlhDsaSha2_192sSignature = SignatureBytes<16224>;
/// SLH-DSA-SHA2-192f public key.
pub type SlhDsaSha2_192fPublicKey = PublicKey<48>;
/// SLH-DSA-SHA2-192f signature.
pub type SlhDsaSha2_192fSignature = SignatureBytes<35664>;
/// SLH-DSA-SHA2-256s public key.
pub type SlhDsaSha2_256sPublicKey = PublicKey<64>;
/// SLH-DSA-SHA2-256s signature.
pub type SlhDsaSha2_256sSignature = SignatureBytes<29792>;
/// SLH-DSA-SHA2-256f public key.
pub type SlhDsaSha2_256fPublicKey = PublicKey<64>;
/// SLH-DSA-SHA2-256f signature.
pub type SlhDsaSha2_256fSignature = SignatureBytes<49856>;
/// SLH-DSA-SHAKE-128s public key.
pub type SlhDsaShake128sPublicKey = PublicKey<32>;
/// SLH-DSA-SHAKE-128s signature.
pub type SlhDsaShake128sSignature = SignatureBytes<7856>;
/// SLH-DSA-SHAKE-128f public key.
pub type SlhDsaShake128fPublicKey = PublicKey<32>;
/// SLH-DSA-SHAKE-128f signature.
pub type SlhDsaShake128fSignature = SignatureBytes<17088>;
/// SLH-DSA-SHAKE-192s public key.
pub type SlhDsaShake192sPublicKey = PublicKey<48>;
/// SLH-DSA-SHAKE-192s signature.
pub type SlhDsaShake192sSignature = SignatureBytes<16224>;
/// SLH-DSA-SHAKE-192f public key.
pub type SlhDsaShake192fPublicKey = PublicKey<48>;
/// SLH-DSA-SHAKE-192f signature.
pub type SlhDsaShake192fSignature = SignatureBytes<35664>;
/// SLH-DSA-SHAKE-256s public key.
pub type SlhDsaShake256sPublicKey = PublicKey<64>;
/// SLH-DSA-SHAKE-256s signature.
pub type SlhDsaShake256sSignature = SignatureBytes<29792>;
/// SLH-DSA-SHAKE-256f public key.
pub type SlhDsaShake256fPublicKey = PublicKey<64>;
/// SLH-DSA-SHAKE-256f signature.
pub type SlhDsaShake256fSignature = SignatureBytes<49856>;

/// HashSLH-DSA pre-hash functions.
///
/// The variants and DER OIDs follow FIPS 205 Section 10.2. The sibling
/// `pqcore-mldsa` crate defines an equivalent enum for FIPS 204; it is not
/// shared because the two algorithm crates are independent.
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
    /// Every approved pre-hash, in OID order.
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

    /// Returns the collision strength in bits.
    ///
    /// SHAKE128 and SHAKE256 are used with their FIPS 205 fixed output
    /// lengths, so their collision strength equals their capacity bound.
    pub const fn security_bits(self) -> usize {
        match self {
            Self::Sha224 | Self::Sha512_224 | Self::Sha3_224 => 112,
            Self::Sha256 | Self::Sha512_256 | Self::Sha3_256 | Self::Shake128 => 128,
            Self::Sha384 | Self::Sha3_384 => 192,
            Self::Sha512 | Self::Sha3_512 | Self::Shake256 => 256,
        }
    }

    /// Returns whether this pre-hash meets FIPS 205 Section 10.2 for a
    /// parameter set of NIST `category` (1, 3, or 5).
    pub const fn is_allowed_for(self, category: u8) -> bool {
        let required = match category {
            1 => 128,
            3 => 192,
            _ => 256,
        };
        self.security_bits() >= required
    }

    /// Resolves the final byte of the FIPS 205 DER OID.
    pub const fn from_oid_last(last: u8) -> Option<Self> {
        match last {
            0x01 => Some(Self::Sha256),
            0x02 => Some(Self::Sha384),
            0x03 => Some(Self::Sha512),
            0x04 => Some(Self::Sha224),
            0x05 => Some(Self::Sha512_224),
            0x06 => Some(Self::Sha512_256),
            0x07 => Some(Self::Sha3_224),
            0x08 => Some(Self::Sha3_256),
            0x09 => Some(Self::Sha3_384),
            0x0A => Some(Self::Sha3_512),
            0x0B => Some(Self::Shake128),
            0x0C => Some(Self::Shake256),
            _ => None,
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
            Self::Sha224 => copy_digest(out, Sha224::new(), message),
            Self::Sha256 => copy_digest(out, Sha256::new(), message),
            Self::Sha384 => copy_digest(out, Sha384::new(), message),
            Self::Sha512 => copy_digest(out, Sha512::new(), message),
            Self::Sha512_224 => copy_digest(out, Sha512Trunc224::new(), message),
            Self::Sha512_256 => copy_digest(out, Sha512Trunc256::new(), message),
            Self::Sha3_224 => copy_digest(out, Sha3_224::new()?, message),
            Self::Sha3_256 => copy_digest(out, Sha3_256::new()?, message),
            Self::Sha3_384 => copy_digest(out, Sha3_384::new()?, message),
            Self::Sha3_512 => copy_digest(out, Sha3_512::new()?, message),
            Self::Shake128 => squeeze(out, Shake128::new()?, message),
            Self::Shake256 => squeeze(out, Shake256::new()?, message),
        }
    }
}

fn copy_digest<const N: usize>(
    out: &mut [u8],
    mut hasher: impl DigestCopy<N>,
    message: &[u8],
) -> Result<()> {
    hasher.update_message(message)?;
    let digest = hasher.finish()?;
    let target = out
        .get_mut(..N)
        .ok_or(Error::invalid_length(DETAIL_LENGTH))?;
    target.copy_from_slice(&digest);
    Ok(())
}

trait DigestCopy<const N: usize> {
    fn update_message(&mut self, message: &[u8]) -> Result<()>;
    fn finish(self) -> Result<[u8; N]>;
}

macro_rules! digest_copy_impl {
    ($type:ident, $length:expr) => {
        impl DigestCopy<$length> for $type {
            fn update_message(&mut self, message: &[u8]) -> Result<()> {
                self.update(message)
            }

            fn finish(self) -> Result<[u8; $length]> {
                self.digest()
            }
        }
    };
}

digest_copy_impl!(Sha224, 28);
digest_copy_impl!(Sha256, 32);
digest_copy_impl!(Sha384, 48);
digest_copy_impl!(Sha512, 64);
digest_copy_impl!(Sha512Trunc224, 28);
digest_copy_impl!(Sha512Trunc256, 32);
digest_copy_impl!(Sha3_224, 28);
digest_copy_impl!(Sha3_256, 32);
digest_copy_impl!(Sha3_384, 48);
digest_copy_impl!(Sha3_512, 64);

fn squeeze(out: &mut [u8], mut hasher: impl SqueezeOut, message: &[u8]) -> Result<()> {
    hasher.update_message(message)?;
    hasher.finish(out)
}

trait SqueezeOut {
    fn update_message(&mut self, message: &[u8]) -> Result<()>;
    fn finish(self, out: &mut [u8]) -> Result<()>;
}

impl SqueezeOut for Shake128 {
    fn update_message(&mut self, message: &[u8]) -> Result<()> {
        self.update(message)
    }

    fn finish(self, out: &mut [u8]) -> Result<()> {
        self.squeeze(out)
    }
}

impl SqueezeOut for Shake256 {
    fn update_message(&mut self, message: &[u8]) -> Result<()> {
        self.update(message)
    }

    fn finish(self, out: &mut [u8]) -> Result<()> {
        self.squeeze(out)
    }
}

fn context_prefix(context: &[u8], domain: u8) -> Result<[u8; 2]> {
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(Error::invalid_argument(DETAIL_CONTEXT));
    }
    let length =
        u8::try_from(context.len()).map_err(|_| Error::invalid_argument(DETAIL_CONTEXT))?;
    Ok([domain, length])
}

macro_rules! slhdsa_level {
    ($name:ident, $n:expr, $pk:expr, $sk:expr, $sig:expr, $seed:expr) => {
        impl $name {
            /// Encoded public key length.
            pub const PUBLIC_KEY_BYTES: usize = $pk;
            /// Encoded secret key length.
            pub const SECRET_KEY_BYTES: usize = $sk;
            /// Encoded signature length.
            pub const SIGNATURE_BYTES: usize = $sig;

            /// Generates a key pair from a `3n`-byte seed `xi`.
            ///
            /// `xi` is `SK.seed || SK.prf || PK.seed`.
            ///
            /// # Errors
            ///
            /// Propagates internal failures.
            pub fn keygen_derand(xi: &[u8; $seed]) -> Result<(PublicKey<$pk>, SecretBytes<$sk>)> {
                Self::keygen_derand_with_kernel(&PortableSlhDsaKernel::new(), xi)
            }

            /// Generates a key pair from `xi` with `kernel`.
            ///
            /// # Errors
            ///
            /// Propagates internal failures.
            pub fn keygen_derand_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                xi: &[u8; $seed],
            ) -> Result<(PublicKey<$pk>, SecretBytes<$sk>)> {
                let mut public_key = [0_u8; $pk];
                let mut secret_key = [0_u8; $sk];
                let result =
                    engine::keygen::<Self, K>(kernel, xi, &mut public_key, &mut secret_key);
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

            /// Generates a key pair from `rbg` with `kernel`.
            ///
            /// # Errors
            ///
            /// Propagates entropy or internal failures.
            pub fn keygen_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                rbg: &mut impl Rbg,
            ) -> Result<(PublicKey<$pk>, SecretBytes<$sk>)> {
                let mut xi = [0_u8; $seed];
                let result = match rbg.fill(&mut xi) {
                    Ok(()) => Self::keygen_derand_with_kernel(kernel, &xi),
                    Err(error) => Err(error),
                };
                pqcore_secret::zeroize_volatile(&mut xi);
                result
            }

            /// Signs a formatted message `M'` (FIPS 205 Algorithm 19).
            ///
            /// # Errors
            ///
            /// Rejects malformed keys or signatures and internal failures.
            pub fn sign_internal(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                opt_rand: &[u8; $n],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::sign_internal_with_kernel(
                    &PortableSlhDsaKernel::new(),
                    secret_key,
                    message,
                    opt_rand,
                    signature,
                )
            }

            /// Signs a formatted message `M'` with `kernel`.
            ///
            /// # Errors
            ///
            /// Rejects malformed keys or signatures and internal failures.
            pub fn sign_internal_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                opt_rand: &[u8; $n],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                let mut redundant = [0_u8; $sig];
                let result = engine::sign::<Self, K>(
                    kernel,
                    secret_key.as_secret_slice(),
                    &[message],
                    Some(opt_rand),
                    signature.0.as_mut_slice(),
                    &mut redundant,
                );
                pqcore_secret::zeroize_volatile(&mut redundant);
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
                }
                result
            }

            /// Signs a message with a context string (FIPS 205 Algorithm 22).
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes and propagates failures.
            pub fn sign(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                opt_rand: &[u8; $n],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::sign_with_kernel(
                    &PortableSlhDsaKernel::new(),
                    secret_key,
                    message,
                    context,
                    opt_rand,
                    signature,
                )
            }

            /// Signs a message with a context string using `kernel`.
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes and propagates failures.
            pub fn sign_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                opt_rand: &[u8; $n],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::sign_impl(
                    kernel,
                    secret_key,
                    message,
                    context,
                    Some(opt_rand),
                    signature,
                )
            }

            /// Signs deterministically with `opt_rand = PK.seed`.
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes and propagates failures.
            pub fn sign_deterministic(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::sign_deterministic_with_kernel(
                    &PortableSlhDsaKernel::new(),
                    secret_key,
                    message,
                    context,
                    signature,
                )
            }

            /// Signs deterministically with `kernel`.
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes and propagates failures.
            pub fn sign_deterministic_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::sign_impl(kernel, secret_key, message, context, None, signature)
            }

            fn sign_impl<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                opt_rand: Option<&[u8; $n]>,
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                let prefix = context_prefix(context, 0)?;
                let random = opt_rand.map(|value| value.as_slice());
                let mut redundant = [0_u8; $sig];
                let result = engine::sign::<Self, K>(
                    kernel,
                    secret_key.as_secret_slice(),
                    &[&prefix, context, message],
                    random,
                    signature.0.as_mut_slice(),
                    &mut redundant,
                );
                pqcore_secret::zeroize_volatile(&mut redundant);
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
                }
                result
            }

            /// Signs a formatted message into a caller-owned slice using a
            /// caller-owned workspace for the redundant fault-check encoding.
            ///
            /// This is the low-stack entry point used by embedded callers. On
            /// failure the output slice is zeroized.
            ///
            /// # Errors
            ///
            /// Rejects malformed keys or signatures and propagates internal
            /// failures.
            #[allow(clippy::too_many_arguments)]
            pub fn sign_slice_with_kernel_workspace<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                opt_rand: &[u8; $n],
                signature: &mut [u8],
                workspace: &mut SignWorkspace,
            ) -> Result<()> {
                let prefix = context_prefix(context, 0)?;
                Self::sign_slice_with_kernel_workspace_inner(
                    kernel,
                    secret_key,
                    &[&prefix, context, message],
                    Some(opt_rand.as_slice()),
                    signature,
                    workspace,
                )
            }

            /// Signs deterministically into a caller-owned slice using a
            /// caller-owned workspace.
            ///
            /// # Errors
            ///
            /// Rejects malformed keys or signatures and propagates internal
            /// failures.
            pub fn sign_deterministic_slice_with_kernel_workspace<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                signature: &mut [u8],
                workspace: &mut SignWorkspace,
            ) -> Result<()> {
                let prefix = context_prefix(context, 0)?;
                Self::sign_slice_with_kernel_workspace_inner(
                    kernel,
                    secret_key,
                    &[&prefix, context, message],
                    None,
                    signature,
                    workspace,
                )
            }

            fn sign_slice_with_kernel_workspace_inner<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[&[u8]],
                opt_rand: Option<&[u8]>,
                signature: &mut [u8],
                workspace: &mut SignWorkspace,
            ) -> Result<()> {
                if signature.len() != $sig {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                workspace.zeroize();
                let result = {
                    let redundant = workspace
                        .redundant
                        .get_mut(..$sig)
                        .ok_or(Error::internal(DETAIL_LENGTH))?;
                    engine::sign::<Self, K>(
                        kernel,
                        secret_key.as_secret_slice(),
                        message,
                        opt_rand,
                        signature,
                        redundant,
                    )
                };
                workspace.zeroize();
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature);
                }
                result
            }

            /// Signs a pre-hashed message (HashSLH-DSA, Algorithm 23).
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes or a pre-hash failure.
            pub fn hash_sign(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                opt_rand: &[u8; $n],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_with_kernel(
                    &PortableSlhDsaKernel::new(),
                    secret_key,
                    message,
                    context,
                    prehash,
                    opt_rand,
                    signature,
                )
            }

            /// Signs a pre-hashed message without FIPS 205 pre-hash strength enforcement.
            ///
            /// For NIST ACVP test-vector conformance only. Production use MUST use
            /// [`Self::hash_sign`], which enforces the category-strength rule.
            pub fn hash_sign_allow_weak_prehash(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                opt_rand: &[u8; $n],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_impl_allow_weak(
                    &PortableSlhDsaKernel::new(),
                    secret_key,
                    message,
                    context,
                    prehash,
                    Some(opt_rand),
                    signature,
                )
            }

            /// Signs a pre-hashed message with `kernel`.
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes or a pre-hash failure.
            pub fn hash_sign_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                opt_rand: &[u8; $n],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_impl(
                    kernel,
                    secret_key,
                    message,
                    context,
                    prehash,
                    Some(opt_rand),
                    signature,
                )
            }

            /// Signs a pre-hashed message deterministically.
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes or a pre-hash failure.
            pub fn hash_sign_deterministic(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_deterministic_with_kernel(
                    &PortableSlhDsaKernel::new(),
                    secret_key,
                    message,
                    context,
                    prehash,
                    signature,
                )
            }

            /// Signs a pre-hashed message deterministically without FIPS 205 pre-hash strength enforcement.
            ///
            /// For NIST ACVP test-vector conformance only. Production use MUST use
            /// [`Self::hash_sign_deterministic`], which enforces the category-strength rule.
            pub fn hash_sign_deterministic_allow_weak_prehash(
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_impl_allow_weak(
                    &PortableSlhDsaKernel::new(),
                    secret_key,
                    message,
                    context,
                    prehash,
                    None,
                    signature,
                )
            }

            /// Signs a pre-hashed message deterministically with `kernel`.
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes or a pre-hash failure.
            pub fn hash_sign_deterministic_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_impl(
                    kernel, secret_key, message, context, prehash, None, signature,
                )
            }

            /// Signs a pre-hashed message with `kernel` without FIPS 205 pre-hash strength enforcement.
            ///
            /// For NIST ACVP test-vector conformance only.
            pub fn hash_sign_allow_weak_prehash_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                opt_rand: &[u8; $n],
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_impl_allow_weak(
                    kernel,
                    secret_key,
                    message,
                    context,
                    prehash,
                    Some(opt_rand),
                    signature,
                )
            }

            /// Signs a pre-hashed message deterministically with `kernel` without FIPS 205 pre-hash strength enforcement.
            ///
            /// For NIST ACVP test-vector conformance only.
            pub fn hash_sign_deterministic_allow_weak_prehash_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_impl_allow_weak(
                    kernel, secret_key, message, context, prehash, None, signature,
                )
            }

            fn hash_sign_impl<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                opt_rand: Option<&[u8; $n]>,
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_impl_inner(
                    kernel, secret_key, message, context, prehash, opt_rand, signature, true,
                )
            }

            #[allow(clippy::too_many_arguments)]
            fn hash_sign_impl_allow_weak<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                opt_rand: Option<&[u8; $n]>,
                signature: &mut SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_sign_impl_inner(
                    kernel, secret_key, message, context, prehash, opt_rand, signature, false,
                )
            }

            #[allow(clippy::too_many_arguments)]
            fn hash_sign_impl_inner<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                opt_rand: Option<&[u8; $n]>,
                signature: &mut SignatureBytes<$sig>,
                enforce_prehash_strength: bool,
            ) -> Result<()> {
                if enforce_prehash_strength
                    && !prehash
                        .is_allowed_for(<$name as pqcore_types::ParameterSet>::SECURITY_CATEGORY)
                {
                    return Err(Error::invalid_length(DETAIL_PREHASH_STRENGTH));
                }
                let prefix = context_prefix(context, 1)?;
                let oid = prehash.oid();
                let mut digest = [0_u8; 64];
                let length = prehash.digest_bytes();
                let mut redundant = [0_u8; $sig];
                let result =
                    match prehash.digest(message, digest.get_mut(..length).unwrap_or_default()) {
                        Ok(()) => engine::sign::<Self, K>(
                            kernel,
                            secret_key.as_secret_slice(),
                            &[
                                &prefix,
                                context,
                                &oid,
                                digest.get(..length).unwrap_or_default(),
                            ],
                            opt_rand.map(|value| value.as_slice()),
                            signature.0.as_mut_slice(),
                            &mut redundant,
                        ),
                        Err(error) => Err(error),
                    };
                pqcore_secret::zeroize_volatile(&mut redundant);
                pqcore_secret::zeroize_volatile(&mut digest);
                if result.is_err() {
                    pqcore_secret::zeroize_volatile(signature.0.as_mut_slice());
                }
                result
            }

            /// Signs a pre-hashed message into a caller-owned slice using a
            /// caller-owned workspace.
            ///
            /// # Errors
            ///
            /// Rejects a context longer than 255 bytes, a pre-hash weaker than
            /// the parameter set, malformed keys, and internal failures.
            #[allow(clippy::too_many_arguments)]
            pub fn hash_sign_slice_with_kernel_workspace<K: SlhDsaKernel>(
                kernel: &K,
                secret_key: &SecretBytes<$sk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                opt_rand: &[u8; $n],
                signature: &mut [u8],
                workspace: &mut SignWorkspace,
            ) -> Result<()> {
                if !prehash.is_allowed_for(<$name as pqcore_types::ParameterSet>::SECURITY_CATEGORY)
                {
                    return Err(Error::invalid_length(DETAIL_PREHASH_STRENGTH));
                }
                let prefix = context_prefix(context, 1)?;
                let oid = prehash.oid();
                let mut digest = [0_u8; 64];
                let length = prehash.digest_bytes();
                let result =
                    match prehash.digest(message, digest.get_mut(..length).unwrap_or_default()) {
                        Ok(()) => Self::sign_slice_with_kernel_workspace_inner(
                            kernel,
                            secret_key,
                            &[
                                &prefix,
                                context,
                                &oid,
                                digest.get(..length).unwrap_or_default(),
                            ],
                            Some(opt_rand.as_slice()),
                            signature,
                            workspace,
                        ),
                        Err(error) => Err(error),
                    };
                pqcore_secret::zeroize_volatile(&mut digest);
                result
            }

            /// Verifies a formatted message given as raw slice using `kernel`.
            ///
            /// The signature is verified in place without copying it to a
            /// stack buffer.
            ///
            /// # Errors
            ///
            /// Rejects malformed lengths, invalid signatures, and internal
            /// failures.
            pub fn verify_slice_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                public_key: &[u8],
                message: &[u8],
                context: &[u8],
                signature: &[u8],
            ) -> Result<()> {
                if public_key.len() != $pk || signature.len() != $sig {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                let prefix = context_prefix(context, 0)?;
                engine::verify::<Self, K>(
                    kernel,
                    public_key,
                    &[&prefix, context, message],
                    signature,
                )
            }

            /// Verifies a pre-hashed message given as raw slices.
            ///
            /// # Errors
            ///
            /// Rejects malformed lengths, a weak pre-hash, invalid signatures,
            /// and internal failures.
            #[allow(clippy::too_many_arguments)]
            pub fn hash_verify_slice_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                public_key: &[u8],
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &[u8],
            ) -> Result<()> {
                if public_key.len() != $pk || signature.len() != $sig {
                    return Err(Error::invalid_length(DETAIL_LENGTH));
                }
                if !prehash.is_allowed_for(<$name as pqcore_types::ParameterSet>::SECURITY_CATEGORY)
                {
                    return Err(Error::invalid_length(DETAIL_PREHASH_STRENGTH));
                }
                let prefix = context_prefix(context, 1)?;
                let oid = prehash.oid();
                let mut digest = [0_u8; 64];
                let length = prehash.digest_bytes();
                let result =
                    match prehash.digest(message, digest.get_mut(..length).unwrap_or_default()) {
                        Ok(()) => engine::verify::<Self, K>(
                            kernel,
                            public_key,
                            &[
                                &prefix,
                                context,
                                &oid,
                                digest.get(..length).unwrap_or_default(),
                            ],
                            signature,
                        ),
                        Err(error) => Err(error),
                    };
                pqcore_secret::zeroize_volatile(&mut digest);
                result
            }

            /// Verifies a formatted message `M'` (FIPS 205 Algorithm 20).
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
                Self::verify_internal_with_kernel(
                    &PortableSlhDsaKernel::new(),
                    public_key,
                    message,
                    signature,
                )
            }

            /// Verifies a formatted message `M'` with `kernel`.
            ///
            /// # Errors
            ///
            /// Returns [`ErrorCode::AuthenticationFailed`] for an invalid
            /// signature and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify_internal_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                public_key: &PublicKey<$pk>,
                message: &[u8],
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                engine::verify::<Self, K>(
                    kernel,
                    public_key.as_bytes(),
                    &[message],
                    signature.as_bytes(),
                )
            }

            /// Verifies a message with a context string (Algorithm 24).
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
                    &PortableSlhDsaKernel::new(),
                    public_key,
                    message,
                    context,
                    signature,
                )
            }

            /// Verifies a message with a context string using `kernel`.
            ///
            /// # Errors
            ///
            /// Rejects a long context, returns [`ErrorCode::AuthenticationFailed`]
            /// for an invalid signature, and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn verify_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                public_key: &PublicKey<$pk>,
                message: &[u8],
                context: &[u8],
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                let prefix = context_prefix(context, 0)?;
                engine::verify::<Self, K>(
                    kernel,
                    public_key.as_bytes(),
                    &[&prefix, context, message],
                    signature.as_bytes(),
                )
            }

            /// Verifies a pre-hashed message (HashSLH-DSA, Algorithm 25).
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
                Self::hash_verify_with_kernel(
                    &PortableSlhDsaKernel::new(),
                    public_key,
                    message,
                    context,
                    prehash,
                    signature,
                )
            }

            /// Verifies a pre-hashed message without FIPS 205 pre-hash strength enforcement.
            ///
            /// For NIST ACVP test-vector conformance only. Production use MUST use
            /// [`Self::hash_verify`], which enforces the category-strength rule.
            pub fn hash_verify_allow_weak_prehash(
                public_key: &PublicKey<$pk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_verify_with_kernel_inner(
                    &PortableSlhDsaKernel::new(),
                    public_key,
                    message,
                    context,
                    prehash,
                    signature,
                    false,
                )
            }

            /// Verifies a pre-hashed message with `kernel`.
            ///
            /// # Errors
            ///
            /// Rejects a long context, returns [`ErrorCode::AuthenticationFailed`]
            /// for an invalid signature, and propagates malformed encodings.
            ///
            /// [`ErrorCode::AuthenticationFailed`]: pqcore_types::error::ErrorCode::AuthenticationFailed
            pub fn hash_verify_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                public_key: &PublicKey<$pk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_verify_with_kernel_inner(
                    kernel, public_key, message, context, prehash, signature, true,
                )
            }

            /// Verifies a pre-hashed message with `kernel` without FIPS 205 pre-hash strength enforcement.
            ///
            /// For NIST ACVP test-vector conformance only.
            pub fn hash_verify_allow_weak_prehash_with_kernel<K: SlhDsaKernel>(
                kernel: &K,
                public_key: &PublicKey<$pk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &SignatureBytes<$sig>,
            ) -> Result<()> {
                Self::hash_verify_with_kernel_inner(
                    kernel, public_key, message, context, prehash, signature, false,
                )
            }

            fn hash_verify_with_kernel_inner<K: SlhDsaKernel>(
                kernel: &K,
                public_key: &PublicKey<$pk>,
                message: &[u8],
                context: &[u8],
                prehash: PreHash,
                signature: &SignatureBytes<$sig>,
                enforce_prehash_strength: bool,
            ) -> Result<()> {
                if enforce_prehash_strength
                    && !prehash
                        .is_allowed_for(<$name as pqcore_types::ParameterSet>::SECURITY_CATEGORY)
                {
                    return Err(Error::invalid_length(DETAIL_PREHASH_STRENGTH));
                }
                let prefix = context_prefix(context, 1)?;
                let oid = prehash.oid();
                let mut digest = [0_u8; 64];
                let length = prehash.digest_bytes();
                let result =
                    match prehash.digest(message, digest.get_mut(..length).unwrap_or_default()) {
                        Ok(()) => engine::verify::<Self, K>(
                            kernel,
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
                let mut xi = [0_u8; $seed];
                let result = match rbg.fill(&mut xi) {
                    Ok(()) => Self::keygen_derand(&xi),
                    Err(error) => Err(error),
                };
                pqcore_secret::zeroize_volatile(&mut xi);
                result
            }

            fn sign(
                secret_key: &Self::SecretKey,
                message: &[u8],
                context: &[u8],
                rbg: &mut impl Rbg,
            ) -> Result<Self::Signature> {
                let mut opt_rand = [0_u8; $n];
                let mut signature = SignatureBytes([0_u8; $sig]);
                let result = match rbg.fill(&mut opt_rand) {
                    Ok(()) => Self::sign(secret_key, message, context, &opt_rand, &mut signature),
                    Err(error) => Err(error),
                };
                pqcore_secret::zeroize_volatile(&mut opt_rand);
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

slhdsa_level!(SlhDsaSha2_128s, 16, 32, 64, 7856, 48);
slhdsa_level!(SlhDsaSha2_128f, 16, 32, 64, 17088, 48);
slhdsa_level!(SlhDsaSha2_192s, 24, 48, 96, 16224, 72);
slhdsa_level!(SlhDsaSha2_192f, 24, 48, 96, 35664, 72);
slhdsa_level!(SlhDsaSha2_256s, 32, 64, 128, 29792, 96);
slhdsa_level!(SlhDsaSha2_256f, 32, 64, 128, 49856, 96);
slhdsa_level!(SlhDsaShake128s, 16, 32, 64, 7856, 48);
slhdsa_level!(SlhDsaShake128f, 16, 32, 64, 17088, 48);
slhdsa_level!(SlhDsaShake192s, 24, 48, 96, 16224, 72);
slhdsa_level!(SlhDsaShake192f, 24, 48, 96, 35664, 72);
slhdsa_level!(SlhDsaShake256s, 32, 64, 128, 29792, 96);
slhdsa_level!(SlhDsaShake256f, 32, 64, 128, 49856, 96);
