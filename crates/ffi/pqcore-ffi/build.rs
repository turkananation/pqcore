//! Link settings for the shared C ABI artifact.
//!
//! Rust's default shared-library link does not set a SONAME, a version
//! script, or the usual ELF hardening flags. These settings apply to the
//! `cdylib` only; the static archive and rlib are unaffected. Platforms that
//! cannot be linked here are still given their flags so a runner can verify
//! them.
//!
//! Sanitizer and fuzzing builds are exempt. libFuzzer/ASAN builds compile
//! `pqcore-ffi` with all crate types, and the sanitizer runtime (which defines
//! `__asan_*` and `__sanitizer_cov_*`) is linked into the final fuzz binary,
//! not the intermediate cdylib. Restrictive flags such as `-z defs` would
//! reject those undefined references, so hardening is only for shippable
//! artifacts.

/// Returns true when the consumer's RUSTFLAGS request sanitizer or fuzzing
/// instrumentation (`--cfg fuzzing`, `-Zsanitizer=address`, ...).
fn instrumented_build() -> bool {
    if std::env::var_os("CARGO_CFG_FUZZING").is_some() {
        return true;
    }
    let rustflags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    // Cargo encodes individual flags separated by the unit separator.
    let flags = rustflags.replace('\u{1f}', " ");
    flags.contains("fuzzing") || flags.contains("sanitizer")
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=pqcore.map");
    println!("cargo:rerun-if-changed=pqcore.symbols");
    println!("cargo:rerun-if-changed=pqcore.def");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=PQCORE_INTEGRITY_DIGEST");

    // The deployment pipeline measures the final artifact and rebuilds with
    // this value. An empty default keeps the embedded integrity check
    // failing closed instead of silently trusting an unprovisioned digest.
    let digest = std::env::var("PQCORE_INTEGRITY_DIGEST").unwrap_or_default();
    println!("cargo:rustc-env=PQCORE_INTEGRITY_DIGEST={digest}");

    if instrumented_build() {
        // Fuzzing/ASAN artifacts are never shipped; the sanitizer runtime owns
        // the link. Keep the default link so the sanitizer symbols resolve.
        return;
    }

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    match target_os.as_str() {
        "linux" => {
            // SONAME major follows the C ABI version; the installed real file
            // is libpqcore_ffi.so.1.0.0 with .so.1 and .so symlinks.
            //
            // Export visibility is controlled by rustc's own cdylib version
            // script (an anonymous `{ global: <no_mangle exports>; local: *; }`).
            // Adding a second, named version script conflicts with it on GNU
            // ld, so `pqcore.map` is kept as the canonical ABI-1 export list
            // and checked against the binary instead of being passed again.
            println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libpqcore_ffi.so.1");
            println!("cargo:rustc-cdylib-link-arg=-Wl,-z,relro,-z,now,-z,noexecstack");
            // Fail the link on any unresolved symbol instead of shipping a
            // library that only loads by accident.
            println!("cargo:rustc-cdylib-link-arg=-Wl,-z,defs");
            println!("cargo:rustc-cdylib-link-arg=-Wl,--build-id=sha1");
        }
        "macos" | "ios" => {
            // ld64 install name and version stamps. As on ELF, rustc already
            // emits its own export control for a cdylib, so pqcore.symbols is
            // the canonical list checked by nm in packaging/macos rather than
            // a second linker input.
            println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libpqcore_ffi.1.dylib");
            println!("cargo:rustc-cdylib-link-arg=-Wl,-compatibility_version,1.0.0");
            println!("cargo:rustc-cdylib-link-arg=-Wl,-current_version,1.0.0");
            println!("cargo:rustc-cdylib-link-arg=-Wl,-headerpad_max_install_names");
        }
        _ => {
            // Windows: the canonical export list is pqcore.def, checked
            // against `dumpbin /exports` (MSVC) or `objdump -p` (MinGW) by the
            // platform workflow. Android and the remaining hosts reuse the
            // platform default link.
        }
    }
}
