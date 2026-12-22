//! Links the optional OpenSSL byte-level interop adapter.
//!
//! The adapter is compiled only when `PQCORE_OPENSSL_DIR` points at an
//! OpenSSL >= 3.5 installation (for example the prefix produced by
//! `packaging/interop/install.sh openssl`). Without it the harness still
//! probes and records the OpenSSL CLI, but it cannot exchange bytes.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=PQCORE_OPENSSL_DIR");
    println!("cargo:rustc-check-cfg=cfg(pqcore_openssl_adapter)");
    let Ok(prefix) = std::env::var("PQCORE_OPENSSL_DIR") else {
        return;
    };
    for libdir in ["lib64", "lib"] {
        let directory = Path::new(&prefix).join(libdir);
        if directory.is_dir() {
            println!("cargo:rustc-link-search=native={}", directory.display());
            println!("cargo:rustc-cfg=pqcore_openssl_adapter");
            // A static libcrypto needs the usual system companions.
            println!("cargo:rustc-link-lib=dylib=dl");
            println!("cargo:rustc-link-lib=dylib=pthread");
            return;
        }
    }
    println!(
        "cargo:warning=PQCORE_OPENSSL_DIR={prefix} has no lib64 or lib directory; OpenSSL adapter disabled"
    );
}
