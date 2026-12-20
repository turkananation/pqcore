//! Compiles the Valgrind client-request shim shared with the CT harness.
//!
//! The shim only issues Valgrind client requests: outside Valgrind they are
//! no-ops, so the same binary serves wall-clock and Callgrind runs.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn run(command: &mut Command) -> Result<(), String> {
    let status = command.status().map_err(|error| error.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("command failed with {status}"))
    }
}

fn main() -> Result<(), String> {
    let out_dir = PathBuf::from(env::var("OUT_DIR").map_err(|error| error.to_string())?);
    let object = out_dir.join("shim.o");
    let archive = out_dir.join("libpqcore_ct_shim.a");
    run(Command::new("cc").args([
        "-O2",
        "-c",
        "../ct/src/shim.c",
        "-o",
        object.to_str().ok_or("non-UTF-8 object path")?,
    ]))?;
    run(Command::new("ar").args([
        "crs",
        archive.to_str().ok_or("non-UTF-8 archive path")?,
        object.to_str().ok_or("non-UTF-8 object path")?,
    ]))?;
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=pqcore_ct_shim");
    println!("cargo:rerun-if-changed=../ct/src/shim.c");
    Ok(())
}
