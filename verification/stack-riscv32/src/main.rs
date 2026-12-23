//! RV32IMAC stack high-water probe for the PQCore operation matrix.
//!
//! `_start` paints the whole linker-defined stack region, then each measured
//! operation is run in turn: before an operation the still-unused stack below
//! the current frame is re-painted, and afterwards the remaining paint is
//! scanned to report the high-water mark. Run under
//! `qemu-system-riscv32 -machine virt`.
//!
//! The number includes the probe's own frames (key and signature buffers,
//! UART printing) plus the Rust call chain. It is a measured operational
//! bound, not an exact frame size.
//!
//! One operation is selected per build through a Cargo feature; the default is
//! ML-DSA-87 verification. `control` measures the harness alone.

#![no_std]
#![no_main]

use core::fmt::{self, Write};
use core::panic::PanicInfo;

#[cfg(feature = "mldsa87-verify")]
mod vectors;

const UART_BASE: usize = 0x1000_0000;
const UART_THR: *mut u8 = UART_BASE as *mut u8;
const UART_LSR: *const u8 = (UART_BASE + 5) as *const u8;
const TEST_DEVICE: *mut u32 = 0x0010_0000 as *mut u32;
const PAINT: u32 = 0xA5A5_A5A5;
const MESSAGE: [u8; 64] = [0x42_u8; 64];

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

/// Re-paints the unused stack below this frame, runs `op`, and reports the
/// high-water mark reached since.
fn measure(label: &str, op: impl FnOnce() -> bool) -> bool {
    let sp: usize;
    // SAFETY: reading the stack pointer is always valid.
    unsafe { core::arch::asm!("mv {}, sp", out(reg) sp) };
    let bottom = (&raw const _stack_bottom) as usize;
    let mut address = bottom;
    while address + 4 <= sp {
        // SAFETY: everything below sp is unused stack inside the linker
        // region, and no interrupt can run in the probe.
        unsafe { (address as *mut u32).write_volatile(PAINT) };
        address += 4;
    }
    let ok = op();
    let used = stack_high_water();
    let _ = writeln!(Uart, "stack-riscv32: {label}: high-water = {used} B");
    ok
}

#[cfg(not(feature = "control"))]
fn baseline() {
    let _ = measure("baseline", || true);
}

#[cfg(feature = "control")]
fn baseline() {
    let _ = measure("control (no op)", || true);
}

#[cfg(feature = "mldsa87-verify")]
fn run_mldsa87_verify() -> bool {
    use pqcore_mldsa::{MlDsa87, PublicKey, SignatureBytes};

    let Ok(public_key) = PublicKey::<2592>::from_bytes(&vectors::PUBLIC_KEY) else {
        return false;
    };
    let Ok(signature) = SignatureBytes::<4627>::from_bytes(&vectors::SIGNATURE) else {
        return false;
    };
    measure("mldsa87-verify", || {
        MlDsa87::verify(&public_key, &vectors::MESSAGE, &vectors::CONTEXT, &signature).is_ok()
    })
}

#[cfg(feature = "mldsa44-keygen")]
fn run_mldsa44_keygen() -> bool {
    use pqcore_mldsa::MlDsa44;

    let seed = [0x42_u8; 32];
    measure("mldsa44-keygen", || {
        MlDsa44::keygen_derand(&seed).is_ok()
    })
}

#[cfg(feature = "mldsa44-sign")]
fn run_mldsa44_sign() -> bool {
    use pqcore_mldsa::{MlDsa44, MlDsa44Signature};

    let seed = [0x42_u8; 32];
    let Ok((_pk, sk)) = MlDsa44::keygen_derand(&seed) else {
        return false;
    };
    let mut signature = MlDsa44Signature::zeroed();
    let rnd = [0_u8; 32];
    measure("mldsa44-sign", || {
        MlDsa44::sign(&sk, &MESSAGE, &[], &rnd, &mut signature).is_ok()
    })
}

#[cfg(feature = "mldsa65-keygen")]
fn run_mldsa65_keygen() -> bool {
    use pqcore_mldsa::MlDsa65;

    let seed = [0x42_u8; 32];
    measure("mldsa65-keygen", || {
        MlDsa65::keygen_derand(&seed).is_ok()
    })
}

#[cfg(feature = "mldsa65-sign")]
fn run_mldsa65_sign() -> bool {
    use pqcore_mldsa::{MlDsa65, MlDsa65Signature};

    let seed = [0x42_u8; 32];
    let Ok((_pk, sk)) = MlDsa65::keygen_derand(&seed) else {
        return false;
    };
    let mut signature = MlDsa65Signature::zeroed();
    let rnd = [0_u8; 32];
    measure("mldsa65-sign", || {
        MlDsa65::sign(&sk, &MESSAGE, &[], &rnd, &mut signature).is_ok()
    })
}

#[cfg(feature = "mldsa87-keygen")]
fn run_mldsa87_keygen() -> bool {
    use pqcore_mldsa::MlDsa87;

    let seed = [0x42_u8; 32];
    measure("mldsa87-keygen", || {
        MlDsa87::keygen_derand(&seed).is_ok()
    })
}

#[cfg(feature = "mldsa87-sign")]
fn run_mldsa87_sign() -> bool {
    use pqcore_mldsa::{MlDsa87, MlDsa87Signature};

    let seed = [0x42_u8; 32];
    let Ok((_pk, sk)) = MlDsa87::keygen_derand(&seed) else {
        return false;
    };
    let mut signature = MlDsa87Signature::zeroed();
    let rnd = [0_u8; 32];
    measure("mldsa87-sign", || {
        MlDsa87::sign(&sk, &MESSAGE, &[], &rnd, &mut signature).is_ok()
    })
}

#[cfg(feature = "slhdsa128f-sign")]
fn run_slhdsa128f_sign() -> bool {
    use pqcore_slhdsa::{SlhDsaSha2_128f, SlhDsaSha2_128fSignature};

    // 128f has n = 16, so xi is 3n = 48 bytes.
    let xi = [0x42_u8; 48];
    let Ok((_pk, sk)) = SlhDsaSha2_128f::keygen_derand(&xi) else {
        return false;
    };
    let mut signature = SlhDsaSha2_128fSignature::zeroed();
    measure("slhdsa128f-sign", || {
        SlhDsaSha2_128f::sign_deterministic(&sk, &MESSAGE, &[], &mut signature).is_ok()
    })
}

#[cfg(feature = "hqc128-keygen")]
fn run_hqc128_keygen() -> bool {
    use pqcore_hqc::Hqc128;

    let seed = [0x42_u8; 32];
    measure("hqc128-keygen", || Hqc128::keygen_derand(&seed).is_ok())
}

#[cfg(feature = "hqc128-decaps")]
fn run_hqc128_decaps() -> bool {
    use pqcore_hqc::Hqc128;

    let seed = [0x42_u8; 32];
    let message = [0x24_u8; 16];
    let salt = [0x11_u8; 16];
    let Ok((ek, dk)) = Hqc128::keygen_derand(&seed) else {
        return false;
    };
    let Ok((ct, _ss)) = Hqc128::encaps_derand(&ek, &message, &salt) else {
        return false;
    };
    measure("hqc128-decaps", || Hqc128::decaps(&dk, &ct).is_ok())
}

#[cfg(feature = "hqc256-decaps")]
fn run_hqc256_decaps() -> bool {
    use pqcore_hqc::Hqc256;

    let seed = [0x42_u8; 32];
    let message = [0x24_u8; 32];
    let salt = [0x11_u8; 16];
    let Ok((ek, dk)) = Hqc256::keygen_derand(&seed) else {
        return false;
    };
    let Ok((ct, _ss)) = Hqc256::encaps_derand(&ek, &message, &salt) else {
        return false;
    };
    measure("hqc256-decaps", || Hqc256::decaps(&dk, &ct).is_ok())
}

#[cfg(feature = "fndsa512-keygen")]
fn run_fndsa512_keygen() -> bool {
    use pqcore_fndsa::FnDsa512;

    let seed = [0x42_u8; 48];
    measure("fndsa512-keygen", || FnDsa512::keygen_derand(&seed).is_ok())
}

#[cfg(feature = "fndsa512-sign")]
fn run_fndsa512_sign() -> bool {
    use pqcore_fndsa::{FnDsa512, FnDsa512Signature};

    let seed = [0x42_u8; 48];
    let Ok((_pk, sk)) = FnDsa512::keygen_derand(&seed) else {
        return false;
    };
    let mut signature = FnDsa512Signature::zeroed();
    measure("fndsa512-sign", || {
        FnDsa512::sign_deterministic(&sk, &MESSAGE, &mut signature).is_ok()
    })
}

#[cfg(feature = "fndsa1024-keygen")]
fn run_fndsa1024_keygen() -> bool {
    use pqcore_fndsa::FnDsa1024;

    let seed = [0x42_u8; 48];
    measure("fndsa1024-keygen", || {
        FnDsa1024::keygen_derand(&seed).is_ok()
    })
}

#[cfg(feature = "fndsa1024-sign")]
fn run_fndsa1024_sign() -> bool {
    use pqcore_fndsa::{FnDsa1024, FnDsa1024Signature};

    let seed = [0x42_u8; 48];
    let Ok((_pk, sk)) = FnDsa1024::keygen_derand(&seed) else {
        return false;
    };
    let mut signature = FnDsa1024Signature::zeroed();
    measure("fndsa1024-sign", || {
        FnDsa1024::sign_deterministic(&sk, &MESSAGE, &mut signature).is_ok()
    })
}

fn run() -> bool {
    baseline();
    #[cfg(feature = "control")]
    return true;
    #[cfg(feature = "mldsa87-verify")]
    return run_mldsa87_verify();
    #[cfg(feature = "mldsa44-keygen")]
    return run_mldsa44_keygen();
    #[cfg(feature = "mldsa44-sign")]
    return run_mldsa44_sign();
    #[cfg(feature = "mldsa65-keygen")]
    return run_mldsa65_keygen();
    #[cfg(feature = "mldsa65-sign")]
    return run_mldsa65_sign();
    #[cfg(feature = "mldsa87-keygen")]
    return run_mldsa87_keygen();
    #[cfg(feature = "mldsa87-sign")]
    return run_mldsa87_sign();
    #[cfg(feature = "slhdsa128f-sign")]
    return run_slhdsa128f_sign();
    #[cfg(feature = "hqc128-keygen")]
    return run_hqc128_keygen();
    #[cfg(feature = "hqc128-decaps")]
    return run_hqc128_decaps();
    #[cfg(feature = "hqc256-decaps")]
    return run_hqc256_decaps();
    #[cfg(feature = "fndsa512-keygen")]
    return run_fndsa512_keygen();
    #[cfg(feature = "fndsa512-sign")]
    return run_fndsa512_sign();
    #[cfg(feature = "fndsa1024-keygen")]
    return run_fndsa1024_keygen();
    #[cfg(feature = "fndsa1024-sign")]
    return run_fndsa1024_sign();
    #[allow(unreachable_code)]
    false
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
