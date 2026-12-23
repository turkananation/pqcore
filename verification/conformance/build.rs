//! Compiles the four public C headers together, and compiles PQFirmware's C++
//! image header into C-ABI constant exports linked into the test binary.

use std::env;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(conformance_headers_ok)");
    println!("cargo:rerun-if-changed=c/headers.c");
    let includes = [
        "../../include",
        "../../../pqverify/include",
        "../../../pqforge_hal/include",
        "../../../pqfoundry/include",
    ];
    for include in includes {
        println!("cargo:rerun-if-changed={include}");
    }
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    compile_c_headers(&out_dir, &includes);
    compile_firmware_header(&out_dir);
}

fn compile_c_headers(out_dir: &Path, includes: &[&str]) {
    let object = out_dir.join("headers.o");
    let compiler = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let mut command = Command::new(compiler);
    command.args([
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-c",
        "c/headers.c",
        "-o",
    ]);
    command.arg(&object);
    for include in includes {
        command.arg(format!("-I{include}"));
    }
    let status = command.status().expect("run the C compiler");
    assert!(
        status.success(),
        "the four public headers do not compile together"
    );
    println!("cargo:rustc-cfg=conformance_headers_ok");
}

// Compiles c/pqfw_image_header.cpp against the pqfirmware public headers and
// archives it so the test binary can call the exported constants.
fn compile_firmware_header(out_dir: &Path) {
    let source = "c/pqfw_image_header.cpp";
    let include = "../../../pqfirmware/include";
    println!("cargo:rerun-if-changed={source}");
    println!("cargo:rerun-if-changed={include}");

    let object = out_dir.join("pqfw_image_header.o");
    let compiler = env::var("CXX").unwrap_or_else(|_| "c++".to_string());
    let mut command = Command::new(compiler);
    command.args([
        "-std=c++17",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-c",
        source,
        "-o",
    ]);
    command.arg(&object);
    command.arg(format!("-I{include}"));
    let status = command.status().expect("run the C++ compiler");
    assert!(
        status.success(),
        "the PQFirmware image header does not compile"
    );

    let archive = out_dir.join("libpqfw_conformance.a");
    let archiver = env::var("AR").unwrap_or_else(|_| "ar".to_string());
    let status = Command::new(archiver)
        .arg("crs")
        .arg(&archive)
        .arg(&object)
        .status()
        .expect("run the archiver");
    assert!(
        status.success(),
        "could not archive the PQFirmware header exports"
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=pqfw_conformance");
}
