//! Fork-safety contract for the boundary DRBG.
//!
//! A child forked after instantiation inherits the generator state but not the
//! process identity, so generation must fail closed instead of repeating the
//! parent's stream. The child runs inside `pre_exec`, where only
//! async-signal-safe work is allowed: hashing on the stack and `_exit`.

#![cfg(unix)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::os::unix::process::CommandExt;
use std::process::Command;

use pqcore_drbg::HmacDrbg;

unsafe extern "C" {
    fn _exit(code: i32) -> !;
}

/// Runs in the forked child: generation must fail closed.
fn exit_from_forked_child(drbg: &mut HmacDrbg) -> ! {
    let mut output = [0_u8; 32];
    let code = match drbg.generate(&mut output, &[]) {
        Err(_) => 42,
        Ok(()) => 0,
    };
    // SAFETY: immediate exit of the forked child; no destructors run.
    unsafe { _exit(code) }
}

#[test]
fn forked_child_cannot_generate_from_inherited_drbg() {
    let mut drbg = HmacDrbg::new();
    drbg.set_process_probe(|| u64::from(std::process::id()));
    drbg.instantiate(&[7_u8; 32], &[9_u8; 16], &[])
        .expect("instantiate");
    let mut parent_output = [0_u8; 32];
    drbg.generate(&mut parent_output, &[])
        .expect("parent generate");
    assert!(parent_output.iter().any(|byte| *byte != 0));

    let mut command = Command::new("true");
    // SAFETY: the closure runs in the forked child and performs only stack
    // hashing plus `_exit`, both async-signal-safe.
    unsafe {
        command.pre_exec(move || exit_from_forked_child(&mut drbg));
    }
    let status = command.status().expect("spawn child");
    assert_eq!(
        status.code(),
        Some(42),
        "the forked child must fail closed, not repeat the parent's state"
    );
}
