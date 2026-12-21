//! Internal view of a module service result.

use pqcore_types::ServiceIndicator;

use crate::types::PqcoreServiceOutput;

/// Minimal copy of a service result used by the typed ABI helpers.
pub(crate) struct ServiceOutputView {
    pub(crate) indicator: ServiceIndicator,
    pub(crate) written: u32,
}

impl ServiceOutputView {
    /// Converts to the C representation.
    pub(crate) fn into_c(self) -> PqcoreServiceOutput {
        PqcoreServiceOutput {
            indicator: self.indicator.raw(),
            reserved: [0; 3],
            written: self.written,
        }
    }
}
