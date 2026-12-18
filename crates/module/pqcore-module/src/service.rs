//! Service result types.

use pqcore_types::ServiceIndicator;

/// Result of one module service.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceOutput {
    indicator: ServiceIndicator,
    reserved: [u8; 3],
    written: u32,
}

impl ServiceOutput {
    /// Creates a service result.
    pub const fn new(indicator: ServiceIndicator, written: u32) -> Self {
        Self {
            indicator,
            reserved: [0; 3],
            written,
        }
    }

    /// Returns the approved-service indicator.
    pub const fn indicator(&self) -> ServiceIndicator {
        self.indicator
    }

    /// Returns the number of bytes written.
    pub const fn written(&self) -> u32 {
        self.written
    }

    /// Returns the reserved bytes, always zero.
    pub const fn reserved(&self) -> [u8; 3] {
        self.reserved
    }
}

const _: () = assert!(core::mem::size_of::<ServiceOutput>() == 8);
const _: () = assert!(core::mem::offset_of!(ServiceOutput, reserved) == 1);
const _: () = assert!(core::mem::offset_of!(ServiceOutput, written) == 4);
