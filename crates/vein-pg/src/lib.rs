//! PostgreSQL wire-protocol codec, session state machine, and TLS listener for Vein.
//!
//! TKT-VEIN-03a provides the pure incremental v3 wire codec (`codec`) and session
//! state machine (`session`). Sockets and TLS termination live in TKT-VEIN-03b.

pub mod codec;
pub mod session;

pub use vein_core::event::{ConnectionStateEvent, EventSink, QueryEvent};

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
