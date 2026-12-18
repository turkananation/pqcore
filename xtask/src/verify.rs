//! Gate runner and registry-driven test planning.

use std::process::Command;

use crate::ToolResult;
use crate::registry;

fn run(program: &str, arguments: &[&str]) -> ToolResult<()> {
    println!("verify: {program} {}", arguments.join(" "));
    let status = Command::new(program).args(arguments).status()?;
    if !status.success() {
        return Err(format!("command failed: {program} {}", arguments.join(" ")).into());
    }
    Ok(())
}

pub(crate) fn run_all() -> ToolResult<()> {
    run("cargo", &["fmt", "--all", "--", "--check"])?;
    run(
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    run(
        "cargo",
        &["test", "--workspace", "--all-targets", "--locked"],
    )?;
    run("cargo", &["test", "--workspace", "--doc", "--locked"])?;
    run("cargo", &["doc", "--workspace", "--no-deps", "--locked"])?;
    run("cargo", &["run", "-p", "xtask", "--", "registry-check"])?;
    run("cargo", &["run", "-p", "xtask", "--", "deps"])?;
    run("cargo", &["run", "-p", "xtask", "--", "hw-lint"])?;
    Ok(())
}

pub(crate) fn kat() -> ToolResult<()> {
    run("cargo", &["test", "-p", "pqcore-vectors", "--locked"])
}

pub(crate) fn acvp() -> ToolResult<()> {
    let rows = registry::rows()?;
    println!("ACVP plan from registry/algorithms.toml:");
    for row in rows {
        println!("  {} ({}, approval {})", row.id, row.standard, row.approval);
    }
    println!("No ACVP vectors are committed yet; every row remains draft.");
    Ok(())
}
