//! PostgreSQL wire-protocol codec, session state machine, TLS termination, and live proxy for Vein.

pub mod codec;
pub mod listener;
pub mod session;
pub mod tls;
pub mod upstream;

pub use listener::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, PgProxyConfig, PgProxyError, PgProxyHandle, PgProxyMetrics,
    PgProxyMetricsSnapshot, RedactionMode, SCRAM_PLUS_ERROR_MESSAGE, spawn_proxy,
};
pub use tls::{ClientTlsConfig, LocalCaIdentity, TlsError, UpstreamTlsVerification};
pub use upstream::{UpstreamEndpoint, UpstreamParseError, UpstreamProbeCache};
pub use vein_core::event::{ConnectionStateEvent, EventSink, QueryEvent};

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
