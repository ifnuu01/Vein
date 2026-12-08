//! MCP Streamable HTTP server and stdio bridge for Vein.
//!
//! Scaffolded in TKT-VEIN-01; implementation lives in TKT-VEIN-06.

pub use vein_core::event::{Capture, Finding};
pub use vein_store::Store;

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
