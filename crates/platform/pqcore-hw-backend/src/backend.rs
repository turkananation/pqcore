//! Backend selection for accelerator families.
//!
//! [`BackendKind`] names the four accelerator families the registry knows.
//! [`Backend::select`] returns a [`Backend`] only for a family that is
//! actually available; otherwise it returns the typed [`HardwareRequired`]
//! error. A request is never silently satisfied by a different family: the
//! error carries the kind that was asked for.
//!
//! The `verilator`, `fpga` and `silicon` Cargo features compile the marker
//! stubs in [`stubs`]. They do not link a transport, so selection of those
//! families still returns [`HardwareRequired`] until a transport exists.
//! Software is always available.

/// Accelerator backend families understood by the registry.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BackendKind {
    /// Portable software kernels. Always available.
    Software = 0,
    /// Verilator RTL co-simulation transport.
    Verilator = 1,
    /// FPGA bitstream transport.
    Fpga = 2,
    /// Silicon device transport.
    Silicon = 3,
}

impl BackendKind {
    /// Every backend kind, in declaration order.
    pub const ALL: [Self; 4] = [Self::Software, Self::Verilator, Self::Fpga, Self::Silicon];

    /// Returns the stable lowercase backend name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::Verilator => "verilator",
            Self::Fpga => "fpga",
            Self::Silicon => "silicon",
        }
    }

    /// Returns `true` when the Cargo feature for this family is enabled.
    ///
    /// A compiled-in stub is not a working transport; see [`Backend::select`].
    pub const fn is_compiled(self) -> bool {
        match self {
            Self::Software => true,
            Self::Verilator => cfg!(feature = "verilator"),
            Self::Fpga => cfg!(feature = "fpga"),
            Self::Silicon => cfg!(feature = "silicon"),
        }
    }
}

/// A requested backend is not available in this build.
///
/// This is returned instead of falling back to another backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HardwareRequired {
    kind: BackendKind,
}

impl HardwareRequired {
    /// Creates the error for `kind`.
    pub const fn new(kind: BackendKind) -> Self {
        Self { kind }
    }

    /// Returns the backend that was requested.
    pub const fn kind(self) -> BackendKind {
        self.kind
    }
}

impl core::fmt::Display for HardwareRequired {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "backend '{}' requires hardware support that is not available in this build",
            self.kind.name()
        )
    }
}

impl core::error::Error for HardwareRequired {}

/// A backend selected from the registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Backend {
    kind: BackendKind,
}

impl Backend {
    /// Selects `kind`, or returns [`HardwareRequired`] when it is unavailable.
    ///
    /// Software is always available. Hardware families are never substituted
    /// by software: the error keeps the requested kind.
    pub fn select(kind: BackendKind) -> Result<Self, HardwareRequired> {
        match kind {
            BackendKind::Software => Ok(Self { kind }),
            BackendKind::Verilator | BackendKind::Fpga | BackendKind::Silicon => {
                Err(HardwareRequired::new(kind))
            }
        }
    }

    /// Returns the selected backend family.
    pub const fn kind(self) -> BackendKind {
        self.kind
    }
}

/// Feature-gated backend stubs.
///
/// Enabling a feature compiles the marker type for that family. It does not
/// link a transport, and [`Backend::select`] still reports
/// [`HardwareRequired`] for it.
pub mod stubs {
    /// Verilator co-simulation stub, enabled by the `verilator` feature.
    #[cfg(feature = "verilator")]
    pub mod verilator {
        use crate::backend::BackendKind;

        /// Marker for the Verilator backend.
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct VerilatorStub;

        impl VerilatorStub {
            /// Creates the marker.
            pub const fn new() -> Self {
                Self
            }

            /// Returns the backend family.
            pub const fn kind() -> BackendKind {
                BackendKind::Verilator
            }
        }
    }

    /// FPGA transport stub, enabled by the `fpga` feature.
    #[cfg(feature = "fpga")]
    pub mod fpga {
        use crate::backend::BackendKind;

        /// Marker for the FPGA backend.
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct FpgaStub;

        impl FpgaStub {
            /// Creates the marker.
            pub const fn new() -> Self {
                Self
            }

            /// Returns the backend family.
            pub const fn kind() -> BackendKind {
                BackendKind::Fpga
            }
        }
    }

    /// Silicon transport stub, enabled by the `silicon` feature.
    #[cfg(feature = "silicon")]
    pub mod silicon {
        use crate::backend::BackendKind;

        /// Marker for the silicon backend.
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct SiliconStub;

        impl SiliconStub {
            /// Creates the marker.
            pub const fn new() -> Self {
                Self
            }

            /// Returns the backend family.
            pub const fn kind() -> BackendKind {
                BackendKind::Silicon
            }
        }
    }
}
