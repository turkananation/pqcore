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

/// Declared entropy source is the operating-system CSPRNG.
pub const PQCORE_ENTROPY_CLASS_OS_CSPRNG: u8 = 0;
/// Declared entropy source is a hardware TRNG.
pub const PQCORE_ENTROPY_CLASS_HARDWARE_TRNG: u8 = 1;
/// Declared entropy source is a QRNG.
pub const PQCORE_ENTROPY_CLASS_QRNG: u8 = 2;
/// Declared entropy source is a hybrid of several sources.
pub const PQCORE_ENTROPY_CLASS_HYBRID: u8 = 3;
/// Declared entropy source is a deterministic test mock.
pub const PQCORE_ENTROPY_CLASS_TEST_MOCK: u8 = 4;

/// ML-KEM-512 encapsulation key length.
pub const PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES: u32 = 800;
/// ML-KEM-512 decapsulation key length.
pub const PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES: u32 = 1632;
/// ML-KEM-512 ciphertext length.
pub const PQCORE_MLKEM512_CIPHERTEXT_BYTES: u32 = 768;
/// ML-KEM-768 encapsulation key length.
pub const PQCORE_MLKEM768_ENCAPSULATION_KEY_BYTES: u32 = 1184;
/// ML-KEM-768 decapsulation key length.
pub const PQCORE_MLKEM768_DECAPSULATION_KEY_BYTES: u32 = 2400;
/// ML-KEM-768 ciphertext length.
pub const PQCORE_MLKEM768_CIPHERTEXT_BYTES: u32 = 1088;
/// ML-KEM-1024 encapsulation key length.
pub const PQCORE_MLKEM1024_ENCAPSULATION_KEY_BYTES: u32 = 1568;
/// ML-KEM-1024 decapsulation key length.
pub const PQCORE_MLKEM1024_DECAPSULATION_KEY_BYTES: u32 = 3168;
/// ML-KEM-1024 ciphertext length.
pub const PQCORE_MLKEM1024_CIPHERTEXT_BYTES: u32 = 1568;
/// ML-KEM shared-secret length, identical for all parameter sets.
pub const PQCORE_MLKEM_SHARED_SECRET_BYTES: u32 = 32;

/// ML-DSA-44 public key length.
pub const PQCORE_MLDSA44_PUBLIC_KEY_BYTES: u32 = 1312;
/// ML-DSA-44 secret key length.
pub const PQCORE_MLDSA44_SECRET_KEY_BYTES: u32 = 2560;
/// ML-DSA-44 signature length.
pub const PQCORE_MLDSA44_SIGNATURE_BYTES: u32 = 2420;
/// ML-DSA-65 public key length.
pub const PQCORE_MLDSA65_PUBLIC_KEY_BYTES: u32 = 1952;
/// ML-DSA-65 secret key length.
pub const PQCORE_MLDSA65_SECRET_KEY_BYTES: u32 = 4032;
/// ML-DSA-65 signature length.
pub const PQCORE_MLDSA65_SIGNATURE_BYTES: u32 = 3309;
/// ML-DSA-87 public key length.
pub const PQCORE_MLDSA87_PUBLIC_KEY_BYTES: u32 = 2592;
/// ML-DSA-87 secret key length.
pub const PQCORE_MLDSA87_SECRET_KEY_BYTES: u32 = 4896;
/// ML-DSA-87 signature length.
pub const PQCORE_MLDSA87_SIGNATURE_BYTES: u32 = 4627;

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

/// Caller-owned output buffer descriptor.
///
/// The callee borrows the buffer for the duration of one call and never
/// retains the pointer. `reserved` must be zero; a non-zero value is rejected
/// so a future field cannot be silently ignored.
#[repr(C)]
#[derive(Debug)]
pub struct PqcoreBuffer {
    /// Writable data pointer, non-null whenever `len` is non-zero.
    pub data: *mut u8,
    /// Buffer length in bytes.
    pub len: u32,
    /// Reserved; must be zero.
    pub reserved: u32,
}

/// Caller-owned input buffer descriptor.
///
/// The callee only reads the first `len` bytes and never frees the buffer.
/// `reserved` must be zero.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PqcoreConstBuffer {
    /// Readable data pointer, non-null whenever `len` is non-zero.
    pub data: *const u8,
    /// Buffer length in bytes.
    pub len: u32,
    /// Reserved; must be zero.
    pub reserved: u32,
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

const _: () = assert!(
    core::mem::size_of::<PqcoreBuffer>() == core::mem::size_of::<usize>().saturating_add(8)
);
const _: () = assert!(core::mem::align_of::<PqcoreBuffer>() == core::mem::align_of::<usize>());
const _: () = assert!(core::mem::offset_of!(PqcoreBuffer, data) == 0);
const _: () = assert!(core::mem::offset_of!(PqcoreBuffer, len) == core::mem::size_of::<usize>());
const _: () = assert!(
    core::mem::offset_of!(PqcoreBuffer, reserved)
        == core::mem::size_of::<usize>().saturating_add(4)
);

const _: () = assert!(
    core::mem::size_of::<PqcoreConstBuffer>() == core::mem::size_of::<usize>().saturating_add(8)
);
const _: () = assert!(core::mem::align_of::<PqcoreConstBuffer>() == core::mem::align_of::<usize>());
const _: () = assert!(core::mem::offset_of!(PqcoreConstBuffer, data) == 0);
const _: () =
    assert!(core::mem::offset_of!(PqcoreConstBuffer, len) == core::mem::size_of::<usize>());
const _: () = assert!(
    core::mem::offset_of!(PqcoreConstBuffer, reserved)
        == core::mem::size_of::<usize>().saturating_add(4)
);

// The exported size constants are the encoded lengths of the real algorithm
// types; a parameter-set change fails here before it reaches the header.
const _: () = assert!(PQCORE_MLKEM512_ENCAPSULATION_KEY_BYTES == 800);
const _: () = assert!(PQCORE_MLKEM512_DECAPSULATION_KEY_BYTES == 1632);
const _: () = assert!(PQCORE_MLKEM512_CIPHERTEXT_BYTES == 768);
const _: () = assert!(PQCORE_MLKEM768_ENCAPSULATION_KEY_BYTES == 1184);
const _: () = assert!(PQCORE_MLKEM768_DECAPSULATION_KEY_BYTES == 2400);
const _: () = assert!(PQCORE_MLKEM768_CIPHERTEXT_BYTES == 1088);
const _: () = assert!(PQCORE_MLKEM1024_ENCAPSULATION_KEY_BYTES == 1568);
const _: () = assert!(PQCORE_MLKEM1024_DECAPSULATION_KEY_BYTES == 3168);
const _: () = assert!(PQCORE_MLKEM1024_CIPHERTEXT_BYTES == 1568);
const _: () = assert!(PQCORE_MLKEM_SHARED_SECRET_BYTES == 32);
const _: () = assert!(PQCORE_MLDSA44_PUBLIC_KEY_BYTES == 1312);
const _: () = assert!(PQCORE_MLDSA44_SECRET_KEY_BYTES == 2560);
const _: () = assert!(PQCORE_MLDSA44_SIGNATURE_BYTES == 2420);
const _: () = assert!(PQCORE_MLDSA65_PUBLIC_KEY_BYTES == 1952);
const _: () = assert!(PQCORE_MLDSA65_SECRET_KEY_BYTES == 4032);
const _: () = assert!(PQCORE_MLDSA65_SIGNATURE_BYTES == 3309);
const _: () = assert!(PQCORE_MLDSA87_PUBLIC_KEY_BYTES == 2592);
const _: () = assert!(PQCORE_MLDSA87_SECRET_KEY_BYTES == 4896);
const _: () = assert!(PQCORE_MLDSA87_SIGNATURE_BYTES == 4627);

const _: () = assert!(core::mem::size_of::<pqcore_module::MlKem512EncapsulationKey>() == 800);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlKem512Ciphertext>() == 768);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlKem768EncapsulationKey>() == 1184);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlKem768Ciphertext>() == 1088);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlKem1024EncapsulationKey>() == 1568);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlKem1024Ciphertext>() == 1568);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlDsa44PublicKey>() == 1312);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlDsa44Signature>() == 2420);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlDsa65PublicKey>() == 1952);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlDsa65Signature>() == 3309);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlDsa87PublicKey>() == 2592);
const _: () = assert!(core::mem::size_of::<pqcore_module::MlDsa87Signature>() == 4627);

/// Entropy callback function pointer type.
pub type PqcoreEntropyFillFn = unsafe extern "C" fn(*mut core::ffi::c_void, *mut u8, usize) -> i32;

/// FFI-safe entropy callback descriptor (C ABI).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PqcoreEntropyCallbackDescriptor {
    /// Opaque platform context, passed to the callback unchanged.
    pub context: *mut core::ffi::c_void,
    /// Fill function; `None` in a zero-initialized descriptor.
    pub fill: Option<PqcoreEntropyFillFn>,
}
