//! ML-KEM (FIPS 203) for ML-KEM-512, ML-KEM-768, and ML-KEM-1024.
//!
//! This crate is inside the PQCore cryptographic boundary. It is `no_std`,
//! allocation-free, panic-free, and `forbid(unsafe_code)`. It is implemented
//! for future FIPS 140-3 validation; it is not validated or certified and the
//! registry rows remain `draft` until external evidence exists.
//!
//! Byte-exact behavior follows FIPS 203 and the sibling Dart `pqcrypto`
//! reference model: `G(d || k)` key generation, deterministic encapsulation
//! and decapsulation entry points, strict input validation, and constant-time
//! implicit rejection.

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

mod engine;

use pqcore_math::{MlKemKernel, PortableMlKemKernel};
use pqcore_secret::{SecretBytes, zeroize_volatile};
use pqcore_types::traits::{Kem, Rbg};
use pqcore_types::{AlgId, Error, ParameterSet, Result};

use crate::engine::{SHAPE_512, SHAPE_768, SHAPE_1024, Shape};

/// Caller-owned workspace for ML-KEM key generation.
pub type MlKemKeygenWorkspace = crate::engine::KeygenWork;
/// Caller-owned workspace for ML-KEM encapsulation.
pub type MlKemEncapsWorkspace = crate::engine::EncryptWork;
/// Caller-owned workspace for ML-KEM decapsulation.
pub type MlKemDecapsWorkspace = crate::engine::DecapsWork;

const DETAIL_LENGTH: u32 = 0x0A10;
const DETAIL_PAIRWISE: u32 = 0x0A11;

/// ML-KEM-512 encapsulation key (800 bytes).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EncapsulationKey<const N: usize>([u8; N]);

impl<const N: usize> EncapsulationKey<N> {
    /// Copies a fixed-length encapsulation key from bytes.
    ///
    /// This checks only the encoded length. Full FIPS 203 modulus validation
    /// runs in [`MlKem512::validate_encapsulation_key`] and during encapsulation.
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

/// ML-KEM ciphertext with a fixed byte length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ciphertext<const N: usize>([u8; N]);

impl<const N: usize> Ciphertext<N> {
    /// Copies a fixed-length ciphertext from bytes.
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

/// ML-KEM-512 encapsulation key alias.
pub type MlKem512EncapsulationKey = EncapsulationKey<800>;
/// ML-KEM-512 ciphertext alias.
pub type MlKem512Ciphertext = Ciphertext<768>;
/// ML-KEM-768 encapsulation key alias.
pub type MlKem768EncapsulationKey = EncapsulationKey<1184>;
/// ML-KEM-768 ciphertext alias.
pub type MlKem768Ciphertext = Ciphertext<1088>;
/// ML-KEM-1024 encapsulation key alias.
pub type MlKem1024EncapsulationKey = EncapsulationKey<1568>;
/// ML-KEM-1024 ciphertext alias.
pub type MlKem1024Ciphertext = Ciphertext<1568>;

fn keygen_derand_generic<const PK: usize, const SK: usize>(
    shape: Shape,
    d: &[u8; 32],
    z: &[u8; 32],
) -> Result<(EncapsulationKey<PK>, SecretBytes<SK>)> {
    keygen_derand_with(&PortableMlKemKernel::new(), shape, d, z)
}

fn keygen_derand_with<const PK: usize, const SK: usize, K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    d: &[u8; 32],
    z: &[u8; 32],
) -> Result<(EncapsulationKey<PK>, SecretBytes<SK>)> {
    let mut pk_bytes = [0_u8; PK];
    let mut sk_bytes = [0_u8; SK];
    let result = engine::keygen_with(kernel, shape, d, z, &mut pk_bytes, &mut sk_bytes);
    let sk = SecretBytes::from_array(sk_bytes);
    zeroize_volatile(&mut sk_bytes);
    match result {
        Ok(()) => Ok((EncapsulationKey(pk_bytes), sk)),
        Err(error) => {
            zeroize_volatile(&mut pk_bytes);
            Err(error)
        }
    }
}

fn keygen_derand_with_workspace<const PK: usize, const SK: usize, K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    d: &[u8; 32],
    z: &[u8; 32],
    workspace: &mut MlKemKeygenWorkspace,
) -> Result<(EncapsulationKey<PK>, SecretBytes<SK>)> {
    let mut pk_bytes = [0_u8; PK];
    let mut sk_bytes = [0_u8; SK];
    let result =
        engine::keygen_with_workspace(kernel, shape, d, z, &mut pk_bytes, &mut sk_bytes, workspace);
    let sk = SecretBytes::from_array(sk_bytes);
    zeroize_volatile(&mut sk_bytes);
    match result {
        Ok(()) => Ok((EncapsulationKey(pk_bytes), sk)),
        Err(error) => {
            zeroize_volatile(&mut pk_bytes);
            Err(error)
        }
    }
}

fn encaps_derand_generic<const PK: usize, const CT: usize>(
    shape: Shape,
    ek: &EncapsulationKey<PK>,
    message: &[u8; 32],
) -> Result<(Ciphertext<CT>, SecretBytes<32>)> {
    encaps_derand_with(&PortableMlKemKernel::new(), shape, ek, message)
}

fn encaps_derand_with<const PK: usize, const CT: usize, K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    ek: &EncapsulationKey<PK>,
    message: &[u8; 32],
) -> Result<(Ciphertext<CT>, SecretBytes<32>)> {
    let mut ct_bytes = [0_u8; CT];
    let mut shared_bytes = [0_u8; 32];
    let result = engine::encaps_with(
        kernel,
        shape,
        ek.as_ref(),
        message,
        &mut ct_bytes,
        &mut shared_bytes,
    );
    let shared = SecretBytes::from_array(shared_bytes);
    zeroize_volatile(&mut shared_bytes);
    match result {
        Ok(()) => Ok((Ciphertext(ct_bytes), shared)),
        Err(error) => {
            zeroize_volatile(&mut ct_bytes);
            Err(error)
        }
    }
}

fn encaps_derand_with_workspace<const PK: usize, const CT: usize, K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    ek: &EncapsulationKey<PK>,
    message: &[u8; 32],
    workspace: &mut MlKemEncapsWorkspace,
) -> Result<(Ciphertext<CT>, SecretBytes<32>)> {
    let mut ct_bytes = [0_u8; CT];
    let mut shared_bytes = [0_u8; 32];
    let result = engine::encaps_with_workspace(
        kernel,
        shape,
        ek.as_ref(),
        message,
        &mut ct_bytes,
        &mut shared_bytes,
        workspace,
    );
    let shared = SecretBytes::from_array(shared_bytes);
    zeroize_volatile(&mut shared_bytes);
    match result {
        Ok(()) => Ok((Ciphertext(ct_bytes), shared)),
        Err(error) => {
            zeroize_volatile(&mut ct_bytes);
            Err(error)
        }
    }
}

fn decaps_generic<const SK: usize, const CT: usize>(
    shape: Shape,
    dk: &SecretBytes<SK>,
    ciphertext: &Ciphertext<CT>,
) -> Result<SecretBytes<32>> {
    decaps_with(&PortableMlKemKernel::new(), shape, dk, ciphertext)
}

fn decaps_with<const SK: usize, const CT: usize, K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    dk: &SecretBytes<SK>,
    ciphertext: &Ciphertext<CT>,
) -> Result<SecretBytes<32>> {
    let mut shared_bytes = [0_u8; 32];
    let result = engine::decaps_with(
        kernel,
        shape,
        dk.as_secret_slice(),
        ciphertext.as_ref(),
        &mut shared_bytes,
    );
    let shared = SecretBytes::from_array(shared_bytes);
    zeroize_volatile(&mut shared_bytes);
    result.map(|()| shared)
}

fn decaps_with_workspace<const SK: usize, const CT: usize, K: MlKemKernel>(
    kernel: &K,
    shape: Shape,
    dk: &SecretBytes<SK>,
    ciphertext: &Ciphertext<CT>,
    workspace: &mut MlKemDecapsWorkspace,
) -> Result<SecretBytes<32>> {
    let mut shared_bytes = [0_u8; 32];
    let result = engine::decaps_with_workspace(
        kernel,
        shape,
        dk.as_secret_slice(),
        ciphertext.as_ref(),
        &mut shared_bytes,
        workspace,
    );
    let shared = SecretBytes::from_array(shared_bytes);
    zeroize_volatile(&mut shared_bytes);
    result.map(|()| shared)
}

fn keygen_with_rbg<const PK: usize, const SK: usize>(
    shape: Shape,
    rbg: &mut impl Rbg,
) -> Result<(EncapsulationKey<PK>, SecretBytes<SK>)> {
    let mut d = [0_u8; 32];
    let mut z = [0_u8; 32];
    let filled = match rbg.fill(&mut d) {
        Ok(()) => rbg.fill(&mut z),
        Err(error) => Err(error),
    };
    let result = match filled {
        Ok(()) => keygen_derand_generic(shape, &d, &z),
        Err(error) => Err(error),
    };
    zeroize_volatile(&mut d);
    zeroize_volatile(&mut z);
    result
}

fn encaps_with_rbg<const PK: usize, const CT: usize>(
    shape: Shape,
    ek: &EncapsulationKey<PK>,
    rbg: &mut impl Rbg,
) -> Result<(Ciphertext<CT>, SecretBytes<32>)> {
    let mut message = [0_u8; 32];
    let filled = rbg.fill(&mut message);
    let result = match filled {
        Ok(()) => encaps_derand_generic(shape, ek, &message),
        Err(error) => Err(error),
    };
    zeroize_volatile(&mut message);
    result
}

/// ML-KEM-512 parameter set (NIST security category 1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlKem512;

impl ParameterSet for MlKem512 {
    const ALG_ID: AlgId = AlgId::from_registry(1);
    const NAME: &'static str = "ML-KEM-512";
    const SECURITY_CATEGORY: u8 = 1;
    const PUBLIC_KEY_BYTES: usize = 800;
    const SECRET_KEY_BYTES: usize = 1632;
}

impl MlKem512 {
    /// Deterministic key generation with a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Propagates internal hash or kernel failures.
    pub fn keygen_derand_with_workspace(
        d: &[u8; 32],
        z: &[u8; 32],
        workspace: &mut MlKemKeygenWorkspace,
    ) -> Result<(MlKem512EncapsulationKey, SecretBytes<1632>)> {
        keygen_derand_with_workspace(&PortableMlKemKernel::new(), SHAPE_512, d, z, workspace)
    }

    /// Deterministic encapsulation with a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Rejects a malformed encapsulation key or propagates kernel failures.
    pub fn encaps_derand_with_workspace(
        ek: &MlKem512EncapsulationKey,
        message: &[u8; 32],
        workspace: &mut MlKemEncapsWorkspace,
    ) -> Result<(MlKem512Ciphertext, SecretBytes<32>)> {
        encaps_derand_with_workspace(
            &PortableMlKemKernel::new(),
            SHAPE_512,
            ek,
            message,
            workspace,
        )
    }

    /// Decapsulation with a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Rejects an invalid decapsulation key or propagates internal failures.
    pub fn decaps_with_workspace(
        dk: &SecretBytes<1632>,
        ciphertext: &MlKem512Ciphertext,
        workspace: &mut MlKemDecapsWorkspace,
    ) -> Result<SecretBytes<32>> {
        decaps_with_workspace(
            &PortableMlKemKernel::new(),
            SHAPE_512,
            dk,
            ciphertext,
            workspace,
        )
    }

    /// Deterministically generates a key pair from `d` and `z`.
    ///
    /// # Errors
    ///
    /// Propagates internal hash failures.
    pub fn keygen_derand(
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> Result<(MlKem512EncapsulationKey, SecretBytes<1632>)> {
        keygen_derand_generic(SHAPE_512, d, z)
    }

    /// Deterministically encapsulates from a caller-supplied message.
    ///
    /// # Errors
    ///
    /// Rejects a malformed encapsulation key or propagates internal failures.
    pub fn encaps_derand(
        ek: &MlKem512EncapsulationKey,
        message: &[u8; 32],
    ) -> Result<(MlKem512Ciphertext, SecretBytes<32>)> {
        encaps_derand_generic(SHAPE_512, ek, message)
    }

    /// Decapsulates a ciphertext with implicit rejection on mismatch.
    ///
    /// # Errors
    ///
    /// Rejects an invalid decapsulation key or propagates internal failures.
    pub fn decaps(
        dk: &SecretBytes<1632>,
        ciphertext: &MlKem512Ciphertext,
    ) -> Result<SecretBytes<32>> {
        decaps_generic(SHAPE_512, dk, ciphertext)
    }

    /// Kernel-parameterized deterministic key generation.
    ///
    /// Backend hook: returns exactly the bytes of [`MlKem512::keygen_derand`]
    /// when `kernel` is the portable reference.
    ///
    /// # Errors
    ///
    /// Propagates internal hash or kernel failures.
    #[doc(hidden)]
    pub fn keygen_derand_with_kernel<K: MlKemKernel>(
        kernel: &K,
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> Result<(MlKem512EncapsulationKey, SecretBytes<1632>)> {
        keygen_derand_with(kernel, SHAPE_512, d, z)
    }

    /// Kernel-parameterized deterministic encapsulation.
    ///
    /// # Errors
    ///
    /// Rejects a malformed encapsulation key or propagates kernel failures.
    #[doc(hidden)]
    pub fn encaps_derand_with_kernel<K: MlKemKernel>(
        kernel: &K,
        ek: &MlKem512EncapsulationKey,
        message: &[u8; 32],
    ) -> Result<(MlKem512Ciphertext, SecretBytes<32>)> {
        encaps_derand_with(kernel, SHAPE_512, ek, message)
    }

    /// Kernel-parameterized decapsulation.
    ///
    /// # Errors
    ///
    /// Rejects an invalid decapsulation key or propagates kernel failures.
    #[doc(hidden)]
    pub fn decaps_with_kernel<K: MlKemKernel>(
        kernel: &K,
        dk: &SecretBytes<1632>,
        ciphertext: &MlKem512Ciphertext,
    ) -> Result<SecretBytes<32>> {
        decaps_with(kernel, SHAPE_512, dk, ciphertext)
    }

    /// Checks a key pair by encapsulating and decapsulating.
    ///
    /// # Errors
    ///
    /// Returns a typed error when an operation fails or the two shared
    /// secrets differ (a pairwise consistency failure).
    pub fn pairwise_check(
        encapsulation_key: &MlKem512EncapsulationKey,
        decapsulation_key: &SecretBytes<1632>,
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

    /// Validates an encapsulation key encoding per FIPS 203.
    ///
    /// # Errors
    ///
    /// Rejects wrong lengths, coefficients at or above `q`, and encoding
    /// round-trip mismatches.
    pub fn validate_encapsulation_key(bytes: &[u8]) -> Result<()> {
        engine::validate_encapsulation_key(SHAPE_512, bytes)
    }

    /// Validates a decapsulation key encoding per FIPS 203.
    ///
    /// # Errors
    ///
    /// Rejects wrong lengths, malformed embedded public keys, and stored
    /// public-key hash mismatches.
    pub fn validate_decapsulation_key(bytes: &[u8]) -> Result<()> {
        engine::validate_decapsulation_key(SHAPE_512, bytes)
    }

    /// Validates a ciphertext length.
    ///
    /// # Errors
    ///
    /// Rejects any length other than 768 bytes.
    pub fn validate_ciphertext(bytes: &[u8]) -> Result<()> {
        engine::validate_ciphertext(SHAPE_512, bytes)
    }
}

impl Kem for MlKem512 {
    type Params = Self;
    type EncapsulationKey = MlKem512EncapsulationKey;
    type DecapsulationKey = SecretBytes<1632>;
    type Ciphertext = MlKem512Ciphertext;
    type SharedSecret = SecretBytes<32>;

    const CIPHERTEXT_BYTES: usize = 768;
    const SHARED_SECRET_BYTES: usize = 32;

    fn keygen(rbg: &mut impl Rbg) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)> {
        keygen_with_rbg(SHAPE_512, rbg)
    }

    fn encaps(
        ek: &Self::EncapsulationKey,
        rbg: &mut impl Rbg,
    ) -> Result<(Self::Ciphertext, Self::SharedSecret)> {
        encaps_with_rbg(SHAPE_512, ek, rbg)
    }

    fn decaps(
        dk: &Self::DecapsulationKey,
        ciphertext: &Self::Ciphertext,
    ) -> Result<Self::SharedSecret> {
        Self::decaps(dk, ciphertext)
    }
}

/// ML-KEM-768 parameter set (NIST security category 3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlKem768;

impl ParameterSet for MlKem768 {
    const ALG_ID: AlgId = AlgId::from_registry(2);
    const NAME: &'static str = "ML-KEM-768";
    const SECURITY_CATEGORY: u8 = 3;
    const PUBLIC_KEY_BYTES: usize = 1184;
    const SECRET_KEY_BYTES: usize = 2400;
}

impl MlKem768 {
    /// Deterministic key generation with a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Propagates internal hash or kernel failures.
    pub fn keygen_derand_with_workspace(
        d: &[u8; 32],
        z: &[u8; 32],
        workspace: &mut MlKemKeygenWorkspace,
    ) -> Result<(MlKem768EncapsulationKey, SecretBytes<2400>)> {
        keygen_derand_with_workspace(&PortableMlKemKernel::new(), SHAPE_768, d, z, workspace)
    }

    /// Deterministic encapsulation with a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Rejects a malformed encapsulation key or propagates kernel failures.
    pub fn encaps_derand_with_workspace(
        ek: &MlKem768EncapsulationKey,
        message: &[u8; 32],
        workspace: &mut MlKemEncapsWorkspace,
    ) -> Result<(MlKem768Ciphertext, SecretBytes<32>)> {
        encaps_derand_with_workspace(
            &PortableMlKemKernel::new(),
            SHAPE_768,
            ek,
            message,
            workspace,
        )
    }

    /// Decapsulation with a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Rejects an invalid decapsulation key or propagates internal failures.
    pub fn decaps_with_workspace(
        dk: &SecretBytes<2400>,
        ciphertext: &MlKem768Ciphertext,
        workspace: &mut MlKemDecapsWorkspace,
    ) -> Result<SecretBytes<32>> {
        decaps_with_workspace(
            &PortableMlKemKernel::new(),
            SHAPE_768,
            dk,
            ciphertext,
            workspace,
        )
    }

    /// Deterministically generates a key pair from `d` and `z`.
    ///
    /// # Errors
    ///
    /// Propagates internal hash failures.
    pub fn keygen_derand(
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> Result<(MlKem768EncapsulationKey, SecretBytes<2400>)> {
        keygen_derand_generic(SHAPE_768, d, z)
    }

    /// Deterministically encapsulates from a caller-supplied message.
    ///
    /// # Errors
    ///
    /// Rejects a malformed encapsulation key or propagates internal failures.
    pub fn encaps_derand(
        ek: &MlKem768EncapsulationKey,
        message: &[u8; 32],
    ) -> Result<(MlKem768Ciphertext, SecretBytes<32>)> {
        encaps_derand_generic(SHAPE_768, ek, message)
    }

    /// Decapsulates a ciphertext with implicit rejection on mismatch.
    ///
    /// # Errors
    ///
    /// Rejects an invalid decapsulation key or propagates internal failures.
    pub fn decaps(
        dk: &SecretBytes<2400>,
        ciphertext: &MlKem768Ciphertext,
    ) -> Result<SecretBytes<32>> {
        decaps_generic(SHAPE_768, dk, ciphertext)
    }

    /// Kernel-parameterized deterministic key generation.
    ///
    /// Backend hook: returns exactly the bytes of [`MlKem768::keygen_derand`]
    /// when `kernel` is the portable reference.
    ///
    /// # Errors
    ///
    /// Propagates internal hash or kernel failures.
    #[doc(hidden)]
    pub fn keygen_derand_with_kernel<K: MlKemKernel>(
        kernel: &K,
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> Result<(MlKem768EncapsulationKey, SecretBytes<2400>)> {
        keygen_derand_with(kernel, SHAPE_768, d, z)
    }

    /// Kernel-parameterized deterministic encapsulation.
    ///
    /// # Errors
    ///
    /// Rejects a malformed encapsulation key or propagates kernel failures.
    #[doc(hidden)]
    pub fn encaps_derand_with_kernel<K: MlKemKernel>(
        kernel: &K,
        ek: &MlKem768EncapsulationKey,
        message: &[u8; 32],
    ) -> Result<(MlKem768Ciphertext, SecretBytes<32>)> {
        encaps_derand_with(kernel, SHAPE_768, ek, message)
    }

    /// Kernel-parameterized decapsulation.
    ///
    /// # Errors
    ///
    /// Rejects an invalid decapsulation key or propagates kernel failures.
    #[doc(hidden)]
    pub fn decaps_with_kernel<K: MlKemKernel>(
        kernel: &K,
        dk: &SecretBytes<2400>,
        ciphertext: &MlKem768Ciphertext,
    ) -> Result<SecretBytes<32>> {
        decaps_with(kernel, SHAPE_768, dk, ciphertext)
    }

    /// Checks a key pair by encapsulating and decapsulating.
    ///
    /// # Errors
    ///
    /// Returns a typed error when an operation fails or the two shared
    /// secrets differ (a pairwise consistency failure).
    pub fn pairwise_check(
        encapsulation_key: &MlKem768EncapsulationKey,
        decapsulation_key: &SecretBytes<2400>,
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

    /// Validates an encapsulation key encoding per FIPS 203.
    ///
    /// # Errors
    ///
    /// Rejects wrong lengths, coefficients at or above `q`, and encoding
    /// round-trip mismatches.
    pub fn validate_encapsulation_key(bytes: &[u8]) -> Result<()> {
        engine::validate_encapsulation_key(SHAPE_768, bytes)
    }

    /// Validates a decapsulation key encoding per FIPS 203.
    ///
    /// # Errors
    ///
    /// Rejects wrong lengths, malformed embedded public keys, and stored
    /// public-key hash mismatches.
    pub fn validate_decapsulation_key(bytes: &[u8]) -> Result<()> {
        engine::validate_decapsulation_key(SHAPE_768, bytes)
    }

    /// Validates a ciphertext length.
    ///
    /// # Errors
    ///
    /// Rejects any length other than 1088 bytes.
    pub fn validate_ciphertext(bytes: &[u8]) -> Result<()> {
        engine::validate_ciphertext(SHAPE_768, bytes)
    }
}

impl Kem for MlKem768 {
    type Params = Self;
    type EncapsulationKey = MlKem768EncapsulationKey;
    type DecapsulationKey = SecretBytes<2400>;
    type Ciphertext = MlKem768Ciphertext;
    type SharedSecret = SecretBytes<32>;

    const CIPHERTEXT_BYTES: usize = 1088;
    const SHARED_SECRET_BYTES: usize = 32;

    fn keygen(rbg: &mut impl Rbg) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)> {
        keygen_with_rbg(SHAPE_768, rbg)
    }

    fn encaps(
        ek: &Self::EncapsulationKey,
        rbg: &mut impl Rbg,
    ) -> Result<(Self::Ciphertext, Self::SharedSecret)> {
        encaps_with_rbg(SHAPE_768, ek, rbg)
    }

    fn decaps(
        dk: &Self::DecapsulationKey,
        ciphertext: &Self::Ciphertext,
    ) -> Result<Self::SharedSecret> {
        Self::decaps(dk, ciphertext)
    }
}

/// ML-KEM-1024 parameter set (NIST security category 5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlKem1024;

impl ParameterSet for MlKem1024 {
    const ALG_ID: AlgId = AlgId::from_registry(3);
    const NAME: &'static str = "ML-KEM-1024";
    const SECURITY_CATEGORY: u8 = 5;
    const PUBLIC_KEY_BYTES: usize = 1568;
    const SECRET_KEY_BYTES: usize = 3168;
}

impl MlKem1024 {
    /// Deterministic key generation with a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Propagates internal hash or kernel failures.
    pub fn keygen_derand_with_workspace(
        d: &[u8; 32],
        z: &[u8; 32],
        workspace: &mut MlKemKeygenWorkspace,
    ) -> Result<(MlKem1024EncapsulationKey, SecretBytes<3168>)> {
        keygen_derand_with_workspace(&PortableMlKemKernel::new(), SHAPE_1024, d, z, workspace)
    }

    /// Deterministic encapsulation with a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Rejects a malformed encapsulation key or propagates kernel failures.
    pub fn encaps_derand_with_workspace(
        ek: &MlKem1024EncapsulationKey,
        message: &[u8; 32],
        workspace: &mut MlKemEncapsWorkspace,
    ) -> Result<(MlKem1024Ciphertext, SecretBytes<32>)> {
        encaps_derand_with_workspace(
            &PortableMlKemKernel::new(),
            SHAPE_1024,
            ek,
            message,
            workspace,
        )
    }

    /// Decapsulation with a caller-owned workspace.
    ///
    /// # Errors
    ///
    /// Rejects an invalid decapsulation key or propagates internal failures.
    pub fn decaps_with_workspace(
        dk: &SecretBytes<3168>,
        ciphertext: &MlKem1024Ciphertext,
        workspace: &mut MlKemDecapsWorkspace,
    ) -> Result<SecretBytes<32>> {
        decaps_with_workspace(
            &PortableMlKemKernel::new(),
            SHAPE_1024,
            dk,
            ciphertext,
            workspace,
        )
    }

    /// Deterministically generates a key pair from `d` and `z`.
    ///
    /// # Errors
    ///
    /// Propagates internal hash failures.
    pub fn keygen_derand(
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> Result<(MlKem1024EncapsulationKey, SecretBytes<3168>)> {
        keygen_derand_generic(SHAPE_1024, d, z)
    }

    /// Deterministically encapsulates from a caller-supplied message.
    ///
    /// # Errors
    ///
    /// Rejects a malformed encapsulation key or propagates internal failures.
    pub fn encaps_derand(
        ek: &MlKem1024EncapsulationKey,
        message: &[u8; 32],
    ) -> Result<(MlKem1024Ciphertext, SecretBytes<32>)> {
        encaps_derand_generic(SHAPE_1024, ek, message)
    }

    /// Decapsulates a ciphertext with implicit rejection on mismatch.
    ///
    /// # Errors
    ///
    /// Rejects an invalid decapsulation key or propagates internal failures.
    pub fn decaps(
        dk: &SecretBytes<3168>,
        ciphertext: &MlKem1024Ciphertext,
    ) -> Result<SecretBytes<32>> {
        decaps_generic(SHAPE_1024, dk, ciphertext)
    }

    /// Kernel-parameterized deterministic key generation.
    ///
    /// Backend hook: returns exactly the bytes of [`MlKem1024::keygen_derand`]
    /// when `kernel` is the portable reference.
    ///
    /// # Errors
    ///
    /// Propagates internal hash or kernel failures.
    #[doc(hidden)]
    pub fn keygen_derand_with_kernel<K: MlKemKernel>(
        kernel: &K,
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> Result<(MlKem1024EncapsulationKey, SecretBytes<3168>)> {
        keygen_derand_with(kernel, SHAPE_1024, d, z)
    }

    /// Kernel-parameterized deterministic encapsulation.
    ///
    /// # Errors
    ///
    /// Rejects a malformed encapsulation key or propagates kernel failures.
    #[doc(hidden)]
    pub fn encaps_derand_with_kernel<K: MlKemKernel>(
        kernel: &K,
        ek: &MlKem1024EncapsulationKey,
        message: &[u8; 32],
    ) -> Result<(MlKem1024Ciphertext, SecretBytes<32>)> {
        encaps_derand_with(kernel, SHAPE_1024, ek, message)
    }

    /// Kernel-parameterized decapsulation.
    ///
    /// # Errors
    ///
    /// Rejects an invalid decapsulation key or propagates kernel failures.
    #[doc(hidden)]
    pub fn decaps_with_kernel<K: MlKemKernel>(
        kernel: &K,
        dk: &SecretBytes<3168>,
        ciphertext: &MlKem1024Ciphertext,
    ) -> Result<SecretBytes<32>> {
        decaps_with(kernel, SHAPE_1024, dk, ciphertext)
    }

    /// Checks a key pair by encapsulating and decapsulating.
    ///
    /// # Errors
    ///
    /// Returns a typed error when an operation fails or the two shared
    /// secrets differ (a pairwise consistency failure).
    pub fn pairwise_check(
        encapsulation_key: &MlKem1024EncapsulationKey,
        decapsulation_key: &SecretBytes<3168>,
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

    /// Validates an encapsulation key encoding per FIPS 203.
    ///
    /// # Errors
    ///
    /// Rejects wrong lengths, coefficients at or above `q`, and encoding
    /// round-trip mismatches.
    pub fn validate_encapsulation_key(bytes: &[u8]) -> Result<()> {
        engine::validate_encapsulation_key(SHAPE_1024, bytes)
    }

    /// Validates a decapsulation key encoding per FIPS 203.
    ///
    /// # Errors
    ///
    /// Rejects wrong lengths, malformed embedded public keys, and stored
    /// public-key hash mismatches.
    pub fn validate_decapsulation_key(bytes: &[u8]) -> Result<()> {
        engine::validate_decapsulation_key(SHAPE_1024, bytes)
    }

    /// Validates a ciphertext length.
    ///
    /// # Errors
    ///
    /// Rejects any length other than 1568 bytes.
    pub fn validate_ciphertext(bytes: &[u8]) -> Result<()> {
        engine::validate_ciphertext(SHAPE_1024, bytes)
    }
}

impl Kem for MlKem1024 {
    type Params = Self;
    type EncapsulationKey = MlKem1024EncapsulationKey;
    type DecapsulationKey = SecretBytes<3168>;
    type Ciphertext = MlKem1024Ciphertext;
    type SharedSecret = SecretBytes<32>;

    const CIPHERTEXT_BYTES: usize = 1568;
    const SHARED_SECRET_BYTES: usize = 32;

    fn keygen(rbg: &mut impl Rbg) -> Result<(Self::EncapsulationKey, Self::DecapsulationKey)> {
        keygen_with_rbg(SHAPE_1024, rbg)
    }

    fn encaps(
        ek: &Self::EncapsulationKey,
        rbg: &mut impl Rbg,
    ) -> Result<(Self::Ciphertext, Self::SharedSecret)> {
        encaps_with_rbg(SHAPE_1024, ek, rbg)
    }

    fn decaps(
        dk: &Self::DecapsulationKey,
        ciphertext: &Self::Ciphertext,
    ) -> Result<Self::SharedSecret> {
        Self::decaps(dk, ciphertext)
    }
}
