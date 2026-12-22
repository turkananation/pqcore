//! Links the optional byte-level interop adapters.
//!
//! Each adapter is compiled only when its environment variable points at an
//! installed peer prefix:
//!
//! - `PQCORE_OPENSSL_DIR` (OpenSSL >= 3.5, `lib`/`lib64`)
//! - `PQCORE_BORINGSSL_DIR` (BoringSSL, `include` + `lib/libcrypto.a`)
//! - `PQCORE_AWS_LC_DIR` (AWS-LC, `include` + `lib/libcrypto.a`)
//! - `PQCORE_WOLFSSL_DIR` (wolfSSL, `include` + `lib/libwolfssl.a`)
//!
//! The peers all install OpenSSL-compatible `libcrypto` names, so at most one
//! adapter may be configured per build. Without one the harness still probes
//! and records availability.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    for variable in [
        "PQCORE_OPENSSL_DIR",
        "PQCORE_BORINGSSL_DIR",
        "PQCORE_AWS_LC_DIR",
        "PQCORE_WOLFSSL_DIR",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    for configuration in [
        "pqcore_openssl_adapter",
        "pqcore_boringssl_adapter",
        "pqcore_awslc_adapter",
        "pqcore_wolfssl_adapter",
    ] {
        println!("cargo:rustc-check-cfg=cfg({configuration})");
    }

    let mut configured = Vec::new();

    if let Ok(prefix) = env::var("PQCORE_OPENSSL_DIR") {
        if configure_openssl(Path::new(&prefix)) {
            configured.push("OpenSSL");
        }
    }
    if let Ok(prefix) = env::var("PQCORE_BORINGSSL_DIR") {
        if configure_native(
            "pqcore_boringssl_adapter",
            "boringssl",
            Path::new(&prefix),
            "libcrypto.a",
            &["pthread", "stdc++"],
        ) {
            configured.push("BoringSSL");
        }
    }
    if let Ok(prefix) = env::var("PQCORE_AWS_LC_DIR") {
        if configure_native(
            "pqcore_awslc_adapter",
            "aws_lc",
            Path::new(&prefix),
            "libcrypto.a",
            &["pthread", "dl"],
        ) {
            configured.push("AWS-LC");
        }
    }
    if let Ok(prefix) = env::var("PQCORE_WOLFSSL_DIR") {
        if configure_native(
            "pqcore_wolfssl_adapter",
            "wolfssl",
            Path::new(&prefix),
            "libwolfssl.a",
            &["pthread", "m"],
        ) {
            configured.push("wolfSSL");
        }
    }

    assert!(
        configured.len() <= 1,
        "configure at most one byte-level interop adapter per build; got {configured:?}"
    );
}

/// Adds the OpenSSL adapter's link search path (the Rust module declares the
/// `crypto` link itself).
fn configure_openssl(prefix: &Path) -> bool {
    for libdir in ["lib64", "lib"] {
        let directory = prefix.join(libdir);
        if directory.is_dir() {
            println!("cargo:rustc-link-search=native={}", directory.display());
            println!("cargo:rustc-cfg=pqcore_openssl_adapter");
            // A static libcrypto needs the usual system companions.
            println!("cargo:rustc-link-lib=dylib=dl");
            println!("cargo:rustc-link-lib=dylib=pthread");
            return true;
        }
    }
    println!(
        "cargo:warning=PQCORE_OPENSSL_DIR={} has no lib64 or lib directory; OpenSSL adapter disabled",
        prefix.display()
    );
    false
}

/// Compiles one C shim and links it ahead of the peer's static library.
fn configure_native(
    configuration: &str,
    shim: &str,
    prefix: &Path,
    library_file: &str,
    system_libraries: &[&str],
) -> bool {
    let include = prefix.join("include");
    let libdir = prefix.join("lib");
    if !include.is_dir() || !libdir.join(library_file).is_file() {
        println!(
            "cargo:warning={} lacks include/ or lib/{}; {shim} adapter disabled",
            prefix.display(),
            library_file
        );
        return false;
    }
    let source = Path::new("c")
        .join(format!("{shim}.c"))
        .display()
        .to_string();
    println!("cargo:rerun-if-changed={source}");
    compile_shim(shim, &source, &[include]);
    // The peer archive is referenced only by the C shim. Passing its absolute
    // path to the linker avoids `-l` resolution differences between linkers
    // (mold silently left the archive unresolved where GNU ld did not).
    let archive = libdir.join(library_file);
    println!("cargo:rustc-link-arg={}", archive.display());
    println!("cargo:rustc-link-arg-tests={}", archive.display());
    for system in system_libraries {
        link_system(system);
    }
    println!("cargo:rustc-cfg={configuration}");
    true
}

/// Links a system companion library, resolving the C++ runtime through the
/// configured C compiler because it lives in a GCC-private directory that the
/// linker does not search by default.
fn link_system(name: &str) {
    if name == "stdc++" {
        let compiler = env::var("CC").unwrap_or_else(|_| "cc".to_string());
        if let Ok(output) = Command::new(compiler)
            .arg("-print-file-name=libstdc++.so")
            .output()
        {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if let Some(parent) = Path::new(&path).parent() {
                if parent.is_dir() {
                    println!("cargo:rustc-link-search=native={}", parent.display());
                }
            }
        }
    }
    println!("cargo:rustc-link-lib=dylib={name}");
}

/// Compiles `source` into a static archive and emits its link directives.
fn compile_shim(name: &str, source: &str, includes: &[PathBuf]) {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let object = out_dir.join(format!("{name}.o"));
    let archive = out_dir.join(format!("lib{name}.a"));
    let compiler = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let mut command = Command::new(compiler);
    command
        .args(["-O2", "-fPIC", "-std=c11", "-Wall", "-Wextra", "-c"])
        .arg(source)
        .arg("-o")
        .arg(&object);
    for include in includes {
        command.arg(format!("-I{}", include.display()));
    }
    let status = command.status().expect("run the C compiler");
    assert!(status.success(), "C shim {source} failed to compile");
    let _ = std::fs::remove_file(&archive);
    let status = Command::new("ar")
        .arg("crs")
        .arg(&archive)
        .arg(&object)
        .status()
        .expect("run ar");
    assert!(status.success(), "could not archive {source}");
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static={name}");
}
