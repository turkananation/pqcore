//! Compiles the four public C headers together.

use std::env;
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
    let object = out_dir.join("headers.o");
    let compiler = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let mut command = Command::new(compiler);
    command.args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-c", "c/headers.c", "-o"]);
    command.arg(&object);
    for include in includes {
        command.arg(format!("-I{include}"));
    }
    let status = command.status().expect("run the C compiler");
    assert!(status.success(), "the four public headers do not compile together");
    println!("cargo:rustc-cfg=conformance_headers_ok");
}
