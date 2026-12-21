//! Minimal RV32IMAC firmware example using the bare-metal platform adapter.
//!
//! Build only: there is no board or qemu in this environment. The entropy
//! callback is a placeholder, not a TRNG.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use pqcore_module::Module;
use pqcore_platform_baremetal::BoardEntropy;
use pqcore_types::Result;

core::arch::global_asm!(
    ".section .text._start",
    ".globl _start",
    "_start:",
    ".option push",
    ".option norelax",
    "la sp, _stack_start",
    ".option pop",
    "call Reset",
    "1: j 1b",
);

/// Placeholder board entropy: NOT a hardware RNG.
fn board_entropy(out: &mut [u8]) -> Result<()> {
    let mut state = 0x89AB_CDEF_u32;
    for slot in out.iter_mut() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot = u8::try_from(state.wrapping_shr(16) & 0xFF).unwrap_or_default();
    }
    Ok(())
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

unsafe extern "C" {
    static mut __sidata: u32;
    static mut __sdata: u32;
    static mut __edata: u32;
    static mut __sbss: u32;
    static mut __ebss: u32;
}

/// Entry called by `_start` after the stack pointer is set.
///
/// # Safety
///
/// Called once from the reset vector; never called by Rust code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Reset() -> ! {
    // SAFETY: the linker script defines these symbols around the sections.
    unsafe {
        let mut source = &raw const __sidata;
        let mut destination = &raw mut __sdata;
        while (destination as usize) < (&raw const __edata as usize) {
            destination.write(source.read());
            destination = destination.add(1);
            source = source.add(1);
        }
        let mut bss = &raw mut __sbss;
        while (bss as usize) < (&raw const __ebss as usize) {
            bss.write(0);
            bss = bss.add(1);
        }
    }
    firmware_main()
}

/// Embedded image measured at startup and its expected SHA-256 digest.
const IMAGE: &[u8] = b"pqcore-baremetal-firmware";
const IMAGE_DIGEST: [u8; 32] = [
    0xA0, 0xC2, 0x1B, 0x4D, 0xDF, 0x17, 0x06, 0xE7, 0xF2, 0x97, 0x13, 0x0F, 0x52, 0xFD, 0xE2, 0xD9,
    0x1B, 0x94, 0x00, 0xD9, 0x9B, 0x2F, 0xDE, 0x25, 0x0C, 0xCD, 0xFD, 0x3C, 0x2C, 0x3A, 0x8C, 0x51,
];

fn firmware_main() -> ! {
    let mut entropy = BoardEntropy::new(board_entropy);
    let mut module = Module::new();
    let mut region = pqcore_platform_baremetal::board_integrity_region(IMAGE, &IMAGE_DIGEST);
    let _ = module.integrity_check(&mut region);
    let _ = module.run_self_tests();
    let _ = module.instantiate_drbg(&mut entropy);
    let _ = module.finalize();

    let mut random = [0_u8; 32];
    if let Ok(mut operational) = module.operational() {
        let _ = operational.random_bytes(&mut random);
    }

    loop {
        core::hint::spin_loop();
    }
}
