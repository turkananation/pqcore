//! Workspace automation.
//!
//! Subcommands: `registry-generate`, `registry-check`, `fips-docs`, `trace`,
//! `hw-lint`, `deps`, `verify`, `kat`, `acvp`, and `help`.

mod deps;
mod docs;
mod hardware;
mod registry;
mod sbom;
mod trace;
mod verify;

use std::env;

use crate::error::ToolResult;

mod error;

fn main() -> ToolResult<()> {
    let mut arguments = env::args().skip(1);
    let command = match arguments.next() {
        Some(command) => command,
        None => String::from("help"),
    };
    match command.as_str() {
        "registry-generate" => registry::generate(),
        "registry-check" => registry::check(),
        "fips-docs" => docs::generate(),
        "trace" => trace::run(),
        "hw-lint" => hardware::lint(),
        "deps" => deps::check(),
        "verify" => verify::run_all(),
        "kat" => verify::kat(),
        "acvp" => verify::acvp(),
        "sbom" => {
            let check = arguments.next().as_deref() == Some("--check");
            sbom::run(check)
        }
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        other => Err(format!("unknown xtask command: {other}").into()),
    }
}

fn print_help() {
    println!("xtask commands:");
    println!("  registry-generate  regenerate pqcore-registry/src/generated.rs");
    println!("  registry-check     validate registry data, evidence, and generated freshness");
    println!("  fips-docs          check docs/fips tables against the registry");
    println!("  trace              print requirement tags found in the tree");
    println!("  hw-lint            scan kernel sources for forbidden constructs");
    println!("  deps               enforce the allowed dependency edges");
    println!("  verify             run the local gate suite");
    println!("  kat                run the vector KAT suite");
    println!("  acvp               print the registry-driven ACVP plan");
    println!("  sbom [--check]     generate (or verify) sbom/pqcore.spdx");
}
