//! HQC (planned FIPS 207) for HQC-128, HQC-192, and HQC-256.
//!
//! This crate is outside the PQCore cryptographic boundary and is
//! `non-approved`: FIPS 207 is not final. It is `no_std`, allocation-free,
//! panic-free, and `forbid(unsafe_code)`. It is implemented for future
//! FIPS 140-3 validation; it is not validated or certified, and the registry
//! rows remain `draft` until external evidence exists.
//!
//! Byte-exact behavior follows HQC specification v5.1: the HQC-PKE scheme over
//! a double-circulant code, the concatenated shortened Reed-Solomon and
//! duplicated Reed-Muller code, and the salted Fujisaki-Okamoto transform with
//! implicit rejection. No security, side-channel, or decapsulation-failure-rate
//! claim is made.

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

#[cfg(kani)]
#[path = "../kani/proofs.rs"]
mod kani_proofs;

mod code;
mod gf256;
mod hash;
mod kem;
mod kernel;
mod mul;
mod params;
mod pke;
mod poly;

use pqcore_secret::{SecretBytes, zeroize_volatile};
use pqcore_types::traits::{Kem, Rbg};
use pqcore_types::{Error, Result};

pub use kernel::{HqcKernel, PortableHqcKernel};
pub use params::{Hqc128, Hqc192, Hqc256, HqcParams};

pub use code::CodeWork;
pub use kem::{KemDecapsWorkspace, KemEncapsWorkspace, KemKeygenWorkspace};
pub use mul::MulScratch;
pub use pke::{PkeDecryptWorkspace, PkeEncryptWorkspace, PkeKeygenWorkspace};

use crate::params::{SHAPE_128, SHAPE_192, SHAPE_256, Shape};

const DETAIL_LENGTH: u32 = 0x0A10;
const DETAIL_PAIRWISE: u32 = 0x0A11;

/// Encapsulation key with a fixed byte length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EncapsulationKey<const N: usize>([u8; N]);

impl<const N: usize> EncapsulationKey<N> {
    /// Copies a fixed-length encapsulation key from bytes.
    ///
    /// HQC encapsulation keys are `seed || s`; `s` is an arbitrary bit string,
    /// so no further canonical check exists in specification v5.1.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] when `bytes` has the wrong length.
    ///
    /// [`ErrorCode::InvalidLength`]: pqcore_types::error::ErrorCode::InvalidLength
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; N] = bytes
            .try_into()
            .map_err(|_| Error::invalid_length(DETAIL_LENGTH))?;
        Ok(Self(array))
    }

    /// Borrows the encoded key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8]> for EncapsulationKey<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Ciphertext with a fixed byte length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ciphertext<const N: usize>([u8; N]);

impl<const N: usize> Ciphertext<N> {
    /// Copies a fixed-length ciphertext from bytes.
    ///
    /// The ciphertext is `u || v || salt`; every component is an arbitrary bit
    /// string, so no further canonical check exists in specification v5.1.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidLength`] when `bytes` has the wrong length.
    ///
    /// [`ErrorCode::InvalidLength`]: pqcore_types::error::ErrorCode::InvalidLength
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; N] = bytes
            .try_into()
            .map_err(|_| Error::invalid_length(DETAIL_LENGTH))?;
        Ok(Self(array))
    }

    /// Borrows the ciphertext bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8]> for Ciphertext<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// HQC-128 encapsulation key alias.
pub type Hqc128EncapsulationKey = EncapsulationKey<2241>;
/// HQC-128 ciphertext alias.
pub type Hqc128Ciphertext = Ciphertext<4433>;
/// HQC-192 encapsulation key alias.
pub type Hqc192EncapsulationKey = EncapsulationKey<4514>;
/// HQC-192 ciphertext alias.
pub type Hqc192Ciphertext = Ciphertext<8978>;
/// HQC-256 encapsulation key alias.
pub type Hqc256EncapsulationKey = EncapsulationKey<7237>;
/// HQC-256 ciphertext alias.
pub type Hqc256Ciphertext = Ciphertext<14421>;

fn keygen_typed<const PK: usize>(
    shape: Shape,
    seed: &[u8; 32],
) -> Result<(EncapsulationKey<PK>, SecretBytes<32>)> {
    keygen_typed_with_kernel(&PortableHqcKernel::new(), shape, seed)
}

fn keygen_typed_with_kernel<const PK: usize, K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    seed: &[u8; 32],
) -> Result<(EncapsulationKey<PK>, SecretBytes<32>)> {
    if shape.pk_bytes != PK || shape.sk_bytes != 32 {
        return Err(Error::internal(DETAIL_LENGTH));
    }
    let mut ek = [0_u8; PK];
    let mut dk = [0_u8; 32];
    let result = kem::keygen_derand(kernel, shape, seed, &mut ek, &mut dk);
    let secret = SecretBytes::from_array(dk);
    zeroize_volatile(&mut dk);
    match result {
        Ok(()) => Ok((EncapsulationKey(ek), secret)),
        Err(error) => {
            zeroize_volatile(&mut ek);
            Err(error)
        }
    }
}

fn encaps_typed<const PK: usize, const CT: usize, const MSG: usize>(
    shape: Shape,
    ek: &EncapsulationKey<PK>,
    message: &[u8; MSG],
    salt: &[u8; 16],
) -> Result<(Ciphertext<CT>, SecretBytes<32>)> {
    encaps_typed_with_kernel(&PortableHqcKernel::new(), shape, ek, message, salt)
}

fn encaps_typed_with_kernel<const PK: usize, const CT: usize, const MSG: usize, K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    ek: &EncapsulationKey<PK>,
    message: &[u8; MSG],
    salt: &[u8; 16],
) -> Result<(Ciphertext<CT>, SecretBytes<32>)> {
    if shape.pk_bytes != PK || shape.ct_bytes != CT || shape.k_bytes != MSG {
        return Err(Error::internal(DETAIL_LENGTH));
    }
    let mut ct = [0_u8; CT];
    let mut shared = [0_u8; 32];
    let result = kem::encaps_derand(
        kernel,
        shape,
        ek.as_ref(),
        message,
        salt,
        &mut ct,
        &mut shared,
    );
    let secret = SecretBytes::from_array(shared);
    zeroize_volatile(&mut shared);
    match result {
        Ok(()) => Ok((Ciphertext(ct), secret)),
        Err(error) => {
            zeroize_volatile(&mut ct);
            Err(error)
        }
    }
}

fn decaps_typed<const CT: usize>(
    shape: Shape,
    dk: &SecretBytes<32>,
    ciphertext: &Ciphertext<CT>,
) -> Result<SecretBytes<32>> {
    decaps_typed_with_kernel(&PortableHqcKernel::new(), shape, dk, ciphertext)
}

fn decaps_typed_with_kernel<const CT: usize, K: HqcKernel>(
    kernel: &K,
    shape: Shape,
    dk: &SecretBytes<32>,
    ciphertext: &Ciphertext<CT>,
) -> Result<SecretBytes<32>> {
    if shape.ct_bytes != CT {
        return Err(Error::internal(DETAIL_LENGTH));
    }
    let mut shared = [0_u8; 32];
    let seed: &[u8; 32] = dk
        .as_secret_slice()
        .try_into()
        .map_err(|_| Error::invalid_length(DETAIL_LENGTH))?;
    let result = kem::decaps(kernel, shape, seed, ciphertext.as_ref(), &mut shared);
    let secret = SecretBytes::from_array(shared);
    zeroize_volatile(&mut shared);
    result.map(|()| secret)
}

fn validate_length(bytes: &[u8], expected: usize) -> Result<()> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(Error::invalid_length(DETAIL_LENGTH))
    }
}

/// Defines the typed API and [`Kem`] implementation of one parameter set.
macro_rules! hqc_parameter_set {
    ($marker:ident, $shape:ident, $pk:literal, $ct:literal, $msg:literal, $ek:ident, $ct_alias:ident) => {
        impl $marker {
            /// Deterministically generates a key pair from the 32-byte `seedKEM`.
            ///
            /// The PKE seed is `SHAKE256(seedKEM || k/8)`.
            ///
            /// # Errors
            ///
            /// Propagates internal hash or length failures.
            pub fn keygen_derand(seed: &[u8; 32]) -> Result<($ek, SecretBytes<32>)> {
                keygen_typed::<$pk>($shape, seed)
            }

            /// Deterministically encapsulates from a caller-supplied message and salt.
            ///
            /// `(K, theta) = G(H(ek) || message || salt)`.
            ///
            /// # Errors
            ///
            /// Rejects a malformed encapsulation key or propagates internal
            /// failures.
            pub fn encaps_derand(
                ek: &$ek,
                message: &[u8; $msg],
                salt: &[u8; 16],
            ) -> Result<($ct_alias, SecretBytes<32>)> {
                encaps_typed::<$pk, $ct, $msg>($shape, ek, message, salt)
            }

            /// Decapsulates a ciphertext with implicit rejection.
            ///
            /// A decoding failure or a re-encryption mismatch selects the
            /// rejection key `K_bar = J(H(ek) || sigma || cKEM)` branchlessly.
            ///
            /// # Errors
            ///
            /// Rejects an invalid decapsulation key or propagates internal
            /// failures.
            pub fn decaps(dk: &SecretBytes<32>, ciphertext: &$ct_alias) -> Result<SecretBytes<32>> {
                decaps_typed($shape, dk, ciphertext)
            }

            /// Kernel-parameterized deterministic key generation.
            ///
            /// Backend hook: returns exactly the bytes of
            /// [`keygen_derand`](Self::keygen_derand) when `kernel` is the
            /// portable reference.
            ///
            /// # Errors
            ///
            /// Propagates internal hash or kernel failures.
            #[doc(hidden)]
            pub fn keygen_derand_with_kernel<K: HqcKernel>(
                kernel: &K,
                seed: &[u8; 32],
            ) -> Result<($ek, SecretBytes<32>)> {
                keygen_typed_with_kernel::<$pk, K>(kernel, $shape, seed)
            }

            /// Kernel-parameterized deterministic encapsulation.
            ///
            /// # Errors
            ///
            /// Rejects a malformed encapsulation key or propagates kernel
            /// failures.
            #[doc(hidden)]
            pub fn encaps_derand_with_kernel<K: HqcKernel>(
                kernel: &K,
                ek: &$ek,
                message: &[u8; $msg],
                salt: &[u8; 16],
            ) -> Result<($ct_alias, SecretBytes<32>)> {
                encaps_typed_with_kernel::<$pk, $ct, $msg, K>(kernel, $shape, ek, message, salt)
            }

            /// Kernel-parameterized decapsulation.
            ///
            /// # Errors
            ///
            /// Rejects an invalid decapsulation key or propagates kernel
            /// failures.
            #[doc(hidden)]
            pub fn decaps_with_kernel<K: HqcKernel>(
                kernel: &K,
                dk: &SecretBytes<32>,
                ciphertext: &$ct_alias,
            ) -> Result<SecretBytes<32>> {
                decaps_typed_with_kernel::<$ct, K>(kernel, $shape, dk, ciphertext)
            }

            /// Validates an encapsulation key encoding.
            ///
            /// # Errors
            ///
            /// Rejects any length other than the fixed key size.
            pub fn validate_encapsulation_key(bytes: &[u8]) -> Result<()> {
                validate_length(bytes, $pk)
            }

            /// Validates a decapsulation key encoding.
            ///
            /// # Errors
            ///
            /// Rejects any length other than 32 bytes.
            pub fn validate_decapsulation_key(bytes: &[u8]) -> Result<()> {
                validate_length(bytes, 32)
            }

            /// Validates a ciphertext encoding.
            ///
            /// # Errors
            ///
            /// Rejects any length other than the fixed ciphertext size.
            pub fn validate_ciphertext(bytes: &[u8]) -> Result<()> {
                validate_length(bytes, $ct)
            }

            /// Checks a key pair by encapsulating and decapsulating.
            ///
            /// # Errors
            ///
            /// Returns a typed error when an operation fails or the two shared
            /// secrets differ (a pairwise consistency failure).
            pub fn pairwise_check(
                encapsulation_key: &$ek,
                decapsulation_key: &SecretBytes<32>,
                rbg: &mut impl Rbg,
            ) -> Result<()> {
                let (ciphertext, first) = Self::encaps(encapsulation_key, rbg)?;
                let second = Self::decaps(decapsulation_key, &ciphertext)?;
                if first.ct_eq(&second) {
                    Ok(())
                } else {
                    Err(Error::self_test_failed(DETAIL_PAIRWISE))
                }
            }
        }

        impl Kem for $marker {
            type Params = Self;
            type EncapsulationKey = $ek;
            type DecapsulationKey = SecretBytes<32>;
            type Ciphertext = $ct_alias;
            type SharedSecret = SecretBytes<32>;

            const CIPHERTEXT_BYTES: usize = $ct;
            const SHARED_SECRET_BYTES: usize = 32;

            fn keygen(
                rbg: &mut impl Rbg,
            ) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)> {
                let mut seed = [0_u8; 32];
                let result = match rbg.fill(&mut seed) {
                    Ok(()) => Self::keygen_derand(&seed),
                    Err(error) => Err(error),
                };
                zeroize_volatile(&mut seed);
                result
            }

            fn encaps(
                ek: &Self::EncapsulationKey,
                rbg: &mut impl Rbg,
            ) -> Result<(Self::Ciphertext, Self::SharedSecret)> {
                let mut message = [0_u8; $msg];
                let mut salt = [0_u8; 16];
                let result = match rbg.fill(&mut message).and_then(|()| rbg.fill(&mut salt)) {
                    Ok(()) => Self::encaps_derand(ek, &message, &salt),
                    Err(error) => Err(error),
                };
                zeroize_volatile(&mut message);
                zeroize_volatile(&mut salt);
                result
            }

            fn decaps(
                dk: &Self::DecapsulationKey,
                ciphertext: &Self::Ciphertext,
            ) -> Result<Self::SharedSecret> {
                Self::decaps(dk, ciphertext)
            }
        }
    };
}

hqc_parameter_set!(
    Hqc128,
    SHAPE_128,
    2241,
    4433,
    16,
    Hqc128EncapsulationKey,
    Hqc128Ciphertext
);
hqc_parameter_set!(
    Hqc192,
    SHAPE_192,
    4514,
    8978,
    24,
    Hqc192EncapsulationKey,
    Hqc192Ciphertext
);
hqc_parameter_set!(
    Hqc256,
    SHAPE_256,
    7237,
    14421,
    32,
    Hqc256EncapsulationKey,
    Hqc256Ciphertext
);

impl Hqc128 {
    /// Deterministically generates a key pair using a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Propagates internal hash or length failures.
    pub fn keygen_derand_with_workspace(
        seed: &[u8; 32],
        ws: &mut KemKeygenWorkspace,
    ) -> Result<(Hqc128EncapsulationKey, SecretBytes<32>)> {
        let mut ek = [0_u8; 2241];
        let mut dk = [0_u8; 32];
        let result = kem::keygen_derand_with_workspace(
            &PortableHqcKernel::new(),
            SHAPE_128,
            seed,
            &mut ek,
            &mut dk,
            ws,
        );
        let secret = SecretBytes::from_array(dk);
        zeroize_volatile(&mut dk);
        match result {
            Ok(()) => Ok((EncapsulationKey(ek), secret)),
            Err(error) => {
                zeroize_volatile(&mut ek);
                Err(error)
            }
        }
    }
    /// Deterministically encapsulates using a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Propagates internal hash or length failures.
    pub fn encapsulate_derand_with_workspace(
        ek: &Hqc128EncapsulationKey,
        message: &[u8; 16],
        salt: &[u8; 16],
        ws: &mut KemEncapsWorkspace,
    ) -> Result<(Hqc128Ciphertext, SecretBytes<32>)> {
        let mut ct = [0_u8; 4433];
        let mut shared = [0_u8; 32];
        let result = kem::encaps_derand_with_workspace(
            &PortableHqcKernel::new(),
            SHAPE_128,
            kem::EncapsRequest {
                ek: ek.as_ref(),
                message,
                salt,
            },
            kem::EncapsOutput {
                ct: &mut ct,
                ss: &mut shared,
            },
            ws,
        );
        let secret = SecretBytes::from_array(shared);
        zeroize_volatile(&mut shared);
        match result {
            Ok(()) => Ok((Ciphertext(ct), secret)),
            Err(error) => {
                zeroize_volatile(&mut ct);
                Err(error)
            }
        }
    }
    /// Decapsulates using a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Propagates internal hash or length failures.
    pub fn decapsulate_with_workspace(
        dk: &SecretBytes<32>,
        ciphertext: &Hqc128Ciphertext,
        ws: &mut KemDecapsWorkspace,
    ) -> Result<SecretBytes<32>> {
        let mut shared = [0_u8; 32];
        let seed: &[u8; 32] = dk
            .as_secret_slice()
            .try_into()
            .map_err(|_| Error::invalid_length(DETAIL_LENGTH))?;
        let result = kem::decaps_with_workspace(
            &PortableHqcKernel::new(),
            SHAPE_128,
            seed,
            ciphertext.as_ref(),
            &mut shared,
            ws,
        );
        let secret = SecretBytes::from_array(shared);
        zeroize_volatile(&mut shared);
        result.map(|()| secret)
    }
}

impl Hqc192 {
    /// Deterministically generates a key pair using a caller-owned workspace.
    pub fn keygen_derand_with_workspace(
        seed: &[u8; 32],
        ws: &mut KemKeygenWorkspace,
    ) -> Result<(Hqc192EncapsulationKey, SecretBytes<32>)> {
        let mut ek = [0_u8; 4514];
        let mut dk = [0_u8; 32];
        let result = kem::keygen_derand_with_workspace(
            &PortableHqcKernel::new(),
            SHAPE_192,
            seed,
            &mut ek,
            &mut dk,
            ws,
        );
        let secret = SecretBytes::from_array(dk);
        zeroize_volatile(&mut dk);
        match result {
            Ok(()) => Ok((EncapsulationKey(ek), secret)),
            Err(error) => {
                zeroize_volatile(&mut ek);
                Err(error)
            }
        }
    }
    /// Deterministically encapsulates using a caller-owned workspace.
    pub fn encapsulate_derand_with_workspace(
        ek: &Hqc192EncapsulationKey,
        message: &[u8; 24],
        salt: &[u8; 16],
        ws: &mut KemEncapsWorkspace,
    ) -> Result<(Hqc192Ciphertext, SecretBytes<32>)> {
        let mut ct = [0_u8; 8978];
        let mut shared = [0_u8; 32];
        let result = kem::encaps_derand_with_workspace(
            &PortableHqcKernel::new(),
            SHAPE_192,
            kem::EncapsRequest {
                ek: ek.as_ref(),
                message,
                salt,
            },
            kem::EncapsOutput {
                ct: &mut ct,
                ss: &mut shared,
            },
            ws,
        );
        let secret = SecretBytes::from_array(shared);
        zeroize_volatile(&mut shared);
        match result {
            Ok(()) => Ok((Ciphertext(ct), secret)),
            Err(error) => {
                zeroize_volatile(&mut ct);
                Err(error)
            }
        }
    }
    /// Decapsulates using a caller-owned workspace.
    pub fn decapsulate_with_workspace(
        dk: &SecretBytes<32>,
        ciphertext: &Hqc192Ciphertext,
        ws: &mut KemDecapsWorkspace,
    ) -> Result<SecretBytes<32>> {
        let mut shared = [0_u8; 32];
        let seed: &[u8; 32] = dk
            .as_secret_slice()
            .try_into()
            .map_err(|_| Error::invalid_length(DETAIL_LENGTH))?;
        let result = kem::decaps_with_workspace(
            &PortableHqcKernel::new(),
            SHAPE_192,
            seed,
            ciphertext.as_ref(),
            &mut shared,
            ws,
        );
        let secret = SecretBytes::from_array(shared);
        zeroize_volatile(&mut shared);
        result.map(|()| secret)
    }
}

impl Hqc256 {
    /// Deterministically generates a key pair using a caller-owned workspace.
    pub fn keygen_derand_with_workspace(
        seed: &[u8; 32],
        ws: &mut KemKeygenWorkspace,
    ) -> Result<(Hqc256EncapsulationKey, SecretBytes<32>)> {
        let mut ek = [0_u8; 7237];
        let mut dk = [0_u8; 32];
        let result = kem::keygen_derand_with_workspace(
            &PortableHqcKernel::new(),
            SHAPE_256,
            seed,
            &mut ek,
            &mut dk,
            ws,
        );
        let secret = SecretBytes::from_array(dk);
        zeroize_volatile(&mut dk);
        match result {
            Ok(()) => Ok((EncapsulationKey(ek), secret)),
            Err(error) => {
                zeroize_volatile(&mut ek);
                Err(error)
            }
        }
    }
    /// Deterministically encapsulates using a caller-owned workspace.
    pub fn encapsulate_derand_with_workspace(
        ek: &Hqc256EncapsulationKey,
        message: &[u8; 32],
        salt: &[u8; 16],
        ws: &mut KemEncapsWorkspace,
    ) -> Result<(Hqc256Ciphertext, SecretBytes<32>)> {
        let mut ct = [0_u8; 14421];
        let mut shared = [0_u8; 32];
        let result = kem::encaps_derand_with_workspace(
            &PortableHqcKernel::new(),
            SHAPE_256,
            kem::EncapsRequest {
                ek: ek.as_ref(),
                message,
                salt,
            },
            kem::EncapsOutput {
                ct: &mut ct,
                ss: &mut shared,
            },
            ws,
        );
        let secret = SecretBytes::from_array(shared);
        zeroize_volatile(&mut shared);
        match result {
            Ok(()) => Ok((Ciphertext(ct), secret)),
            Err(error) => {
                zeroize_volatile(&mut ct);
                Err(error)
            }
        }
    }
    /// Decapsulates using a caller-owned workspace.
    pub fn decapsulate_with_workspace(
        dk: &SecretBytes<32>,
        ciphertext: &Hqc256Ciphertext,
        ws: &mut KemDecapsWorkspace,
    ) -> Result<SecretBytes<32>> {
        let mut shared = [0_u8; 32];
        let seed: &[u8; 32] = dk
            .as_secret_slice()
            .try_into()
            .map_err(|_| Error::invalid_length(DETAIL_LENGTH))?;
        let result = kem::decaps_with_workspace(
            &PortableHqcKernel::new(),
            SHAPE_256,
            seed,
            ciphertext.as_ref(),
            &mut shared,
            ws,
        );
        let secret = SecretBytes::from_array(shared);
        zeroize_volatile(&mut shared);
        result.map(|()| secret)
    }
}

#[cfg(test)]
mod tests {
    use super::{Hqc128, Hqc192, Hqc256, HqcParams};
    use pqcore_types::ParameterSet;

    #[test]
    fn metadata_matches_the_specification() {
        assert_eq!(Hqc128::N, 17_669);
        assert_eq!(Hqc128::NAME, "HQC-128");
        assert_eq!(Hqc128::PUBLIC_KEY_BYTES, 2241);
        assert_eq!(Hqc192::N, 35_851);
        assert_eq!(Hqc192::PUBLIC_KEY_BYTES, 4514);
        assert_eq!(Hqc256::N, 57_637);
        assert_eq!(Hqc256::PUBLIC_KEY_BYTES, 7237);
    }

    #[test]
    fn derived_shape_matches_the_size_table() {
        let shape = crate::params::SHAPE_128;
        assert_eq!(shape.n.div_ceil(64), 277);
        assert_eq!(shape.n1n2_bytes, 2208);
        assert_eq!(shape.ct_bytes, 4433);
        assert_eq!(shape.n.wrapping_sub(shape.n1n2_bytes.wrapping_mul(8)), 5);
        let shape = crate::params::SHAPE_192;
        assert_eq!(shape.n.div_ceil(64), 561);
        assert_eq!(shape.n1n2_bytes, 4480);
        assert_eq!(shape.ct_bytes, 8978);
        assert_eq!(shape.n.wrapping_sub(shape.n1n2_bytes.wrapping_mul(8)), 11);
        let shape = crate::params::SHAPE_256;
        assert_eq!(shape.n.div_ceil(64), 901);
        assert_eq!(shape.n1n2_bytes, 7200);
        assert_eq!(shape.ct_bytes, 14421);
        assert_eq!(shape.n.wrapping_sub(shape.n1n2_bytes.wrapping_mul(8)), 37);
    }
}
