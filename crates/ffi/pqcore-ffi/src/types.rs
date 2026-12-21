//! C ABI data types.

use pqcore_module::lifecycle::LifecycleState;
use pqcore_module::service::ServiceOutput;

/// ABI version implemented by this library.
pub const PQCORE_ABI_VERSION: u32 = 1;

/// Opaque module handle. Zero is never valid.
pub type PqcoreModule = u64;

/// Module is uninitialized.
pub const PQCORE_STATE_UNINITIALIZED: u8 = 0;
/// Module is self-testing.
pub const PQCORE_STATE_SELF_TESTING: u8 = 1;
/// Module is operational.
pub const PQCORE_STATE_OPERATIONAL: u8 = 2;
/// Module latched an error.
pub const PQCORE_STATE_ERROR: u8 = 3;

/// C mirror of one service result.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqcoreServiceOutput {
    /// Approved-service indicator: 0 approved, 1 non-approved.
    pub indicator: u8,
    /// Reserved; always zero.
    pub reserved: [u8; 3],
    /// Number of bytes written by the service.
    pub written: u32,
}

impl PqcoreServiceOutput {
    /// Mirrors a Rust service result.
    pub const fn from_service(service: ServiceOutput) -> Self {
        Self {
            indicator: service.indicator().raw(),
            reserved: [0; 3],
            written: service.written(),
        }
    }
}

const _: () = assert!(PQCORE_STATE_UNINITIALIZED == LifecycleState::Uninitialized.raw());
const _: () = assert!(PQCORE_STATE_SELF_TESTING == LifecycleState::SelfTesting.raw());
const _: () = assert!(PQCORE_STATE_OPERATIONAL == LifecycleState::Operational.raw());
const _: () = assert!(PQCORE_STATE_ERROR == LifecycleState::Error.raw());
// The C ABI is fixed-width and layout-checked at compile time so a Rust
// layout change can never silently reach the header.
const _: () = assert!(core::mem::size_of::<PqcoreModule>() == 8);
const _: () = assert!(core::mem::align_of::<PqcoreModule>() == 8);
const _: () = assert!(core::mem::size_of::<PqcoreServiceOutput>() == 8);
const _: () = assert!(core::mem::align_of::<PqcoreServiceOutput>() == 4);
const _: () = assert!(core::mem::offset_of!(PqcoreServiceOutput, indicator) == 0);
const _: () = assert!(core::mem::offset_of!(PqcoreServiceOutput, reserved) == 1);
const _: () = assert!(core::mem::offset_of!(PqcoreServiceOutput, written) == 4);
