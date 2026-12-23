//! RV32IMAC stack high-water probe for ML-DSA-87 verification.
//!
//! `_start` paints the whole linker-defined stack region, the probe runs one
//! ML-DSA-87 verification (or, with the `control` feature, none), and the
//! remaining paint is scanned to report the high-water mark. Run under
//! `qemu-system-riscv32 -machine virt`.
//!
//! The number includes the probe's own frames (public key and signature
//! copies, UART printing) plus the Rust call chain. It is a measured
//! operational bound, not an exact frame size.

#![no_std]
#![no_main]

use core::fmt::{self, Write};
use core::panic::PanicInfo;

#[cfg(not(feature = "control"))]
use pqcore_mldsa::MlDsa87;
use pqcore_mldsa::{PublicKey, SignatureBytes};

mod vectors;

const UART_BASE: usize = 0x1000_0000;
const UART_THR: *mut u8 = UART_BASE as *mut u8;
const UART_LSR: *const u8 = (UART_BASE + 5) as *const u8;
const TEST_DEVICE: *mut u32 = 0x0010_0000 as *mut u32;
const PAINT: u32 = 0xA5A5_A5A5;

unsafe extern "C" {
    static _stack_start: u8;
    static _stack_bottom: u8;
}

core::arch::global_asm!(
    ".section .text._start",
    ".globl _start",
    "_start:",
    ".option push",
    ".option norelax",
    "la sp, _stack_start",
    ".option pop",
    // Zero .bss.
    "la t0, __sbss",
    "la t1, __ebss",
    "li t2, 0",
    "1:",
    "bgeu t0, t1, 2f",
    "sw t2, 0(t0)",
    "addi t0, t0, 4",
    "j 1b",
    // Paint the stack region with PAINT before any Rust frame exists.
    "2:",
    "la t0, _stack_bottom",
    "la t1, _stack_start",
    "li t2, 0xA5A5A5A5",
    "3:",
    "bgeu t0, t1, 4f",
    "sw t2, 0(t0)",
    "addi t0, t0, 4",
    "j 3b",
    "4:",
    "call rust_main",
    "5:",
    "j 5b",
);

struct Uart;

impl Write for Uart {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            putc(byte);
        }
        Ok(())
    }
}

fn putc(byte: u8) {
    // SAFETY: qemu `virt` maps a 16550 UART at UART_BASE.
    unsafe {
        while UART_LSR.read_volatile() & 0x20 == 0 {}
        UART_THR.write_volatile(byte);
    }
}

fn finish(passed: bool) -> ! {
    // SAFETY: qemu `virt` maps the SiFive test device at TEST_DEVICE; writing
    // 0x5555 powers off with success, anything else with failure.
    unsafe {
        TEST_DEVICE.write_volatile(if passed { 0x5555 } else { 0x3333 });
    }
    loop {
        core::hint::spin_loop();
    }
}

fn stack_high_water() -> usize {
    // Both symbols are linker-defined around the painted stack region.
    let top = (&raw const _stack_start) as usize;
    let bottom = (&raw const _stack_bottom) as usize;
    let mut address = bottom;
    while address < top {
        // SAFETY: the address stays 4-byte aligned inside [bottom, top).
        let word = unsafe { (address as *const u32).read_volatile() };
        if word != PAINT {
            break;
        }
        address += 4;
    }
    top - address
}

fn run() -> bool {
    let Ok(public_key) = PublicKey::<2592>::from_bytes(&vectors::PUBLIC_KEY) else {
        return false;
    };
    let Ok(signature) = SignatureBytes::<4627>::from_bytes(&vectors::SIGNATURE) else {
        return false;
    };
    #[cfg(not(feature = "control"))]
    if MlDsa87::verify(
        &public_key,
        &vectors::MESSAGE,
        &vectors::CONTEXT,
        &signature,
    )
    .is_err()
    {
        return false;
    }
    #[cfg(feature = "control")]
    let _ = (&vectors::MESSAGE, &vectors::CONTEXT);
    let _ = (&public_key, &signature);
    let used = stack_high_water();
    let label = if cfg!(feature = "control") {
        "control (no verify)"
    } else {
        "mldsa87-verify"
    };
    let _ = writeln!(Uart, "stack-riscv32: {label}: high-water = {used} B");
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_main() -> ! {
    finish(run())
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = writeln!(Uart, "stack-riscv32: panic");
    finish(false)
}
