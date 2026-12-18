//! Tool error type.

/// Boxed error returned by xtask commands.
pub(crate) type ToolResult<T> = core::result::Result<T, Box<dyn std::error::Error>>;
