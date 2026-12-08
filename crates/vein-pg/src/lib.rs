//! PostgreSQL wire-protocol codec, session state machine, and TLS listener for Vein.
//!
//! Scaffolded in TKT-VEIN-01; implementation lives in TKT-VEIN-03a and TKT-VEIN-03b.

pub use vein_core::event::{ConnectionStateEvent, EventSink, QueryEvent};

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
