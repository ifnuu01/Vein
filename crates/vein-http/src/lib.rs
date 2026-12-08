//! HTTP reverse proxy and streaming JSON metadata scanner for Vein.
//!
//! Scaffolded in TKT-VEIN-01; proxy implementation lives in TKT-VEIN-02.

pub use vein_core::event::{EventSink, HttpEvent, IngestMeta};

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
