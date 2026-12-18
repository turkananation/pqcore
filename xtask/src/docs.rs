//! Generated FIPS documentation tables.

use std::fs;

use crate::ToolResult;
use crate::registry;

pub(crate) fn generate() -> ToolResult<()> {
    let table = registry::fips_table()?;
    let path = registry::fips_table_path();
    fs::write(path, table)?;
    println!("fips-docs: wrote {path}");
    Ok(())
}

pub(crate) fn check() -> ToolResult<()> {
    let expected = registry::fips_table()?;
    let path = registry::fips_table_path();
    let actual = fs::read_to_string(path)?;
    if expected != actual {
        return Err(format!("{path} is stale; run `cargo xtask fips-docs`").into());
    }
    Ok(())
}
