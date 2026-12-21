//! Shared ABI contracts for the PQ software stack.
//!
//! This crate is the neutral namespace for values that cross more than one
//! repository boundary: `pqcore`, `pqverify`, `pqforge_hal`, `pqfoundry`, and
//! the reserved `pqfirmware` design space.
//!
//! It is `no_std`, allocation-free, dependency-free, and `forbid(unsafe_code)`.
//! It defines types and pure state machines only. It does not link any FFI
//! library, access hardware, or contain cryptographic operations.
//!
//! # Contract summary
//!
//! - [`KeyHandle`]: one 32-bit key namespace shared by every layer.
//! - [`Status`]: canonical status classes with stable numeric values, plus
//!   exhaustive mappings from each layer's native error numbers.
//! - [`ABI_VERSION`]: the shared ABI version and its compatibility rule.
//! - [`ReservationAuthority`]: the reserve-before-sign protocol for stateful
//!   signatures (LMS/HSS, XMSS/XMSS^MT).
//! - [`EntropyCallbackDescriptor`]: the FFI-safe entropy callback contract.
//!
//! Claim boundary: these are interface contracts with local tests. They are
//! not validation evidence, and no cryptographic module is FIPS 140-3
//! validated because it speaks this ABI.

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

pub mod entropy;
pub mod error;
pub mod key_handle;
pub mod reservation;
pub mod status;
pub mod version;

pub use entropy::{
    ENTROPY_CALLBACK_OK, EntropyCallbackDescriptor, EntropyCallbackError, EntropyFillFn,
};
pub use error::{AbiError, AbiResult};
pub use key_handle::{KeyClass, KeyHandle};
pub use reservation::{
    ReservationAuthority, ReservationOutcome, ReservationReceipt, ReservationRequest,
    ReservationSnapshot, ReservationToken, ReservedSignature,
};
pub use status::{
    Host, NativeStatus, PQCORE_NATIVE_STATUS, PQFORGE_HAL_NATIVE_STATUS, PQFOUNDRY_NATIVE_STATUS,
    PQVERIFY_NATIVE_STATUS, Status, canon_from_host, from_pqcore, from_pqforge_hal, from_pqfoundry,
    from_pqverify,
};
pub use version::{ABI_VERSION, Compatibility, check_compatibility};
