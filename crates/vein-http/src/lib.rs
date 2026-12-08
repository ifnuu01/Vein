//! HTTP/1.1 reverse proxy, streaming JSON metadata scanner, and bounded
//! event delivery channel for Vein.

pub mod body;
pub mod capture;
pub mod channel;
pub mod headers;
pub mod proxy;
pub mod scanner;
mod websocket;

pub use capture::{BodyCapture, CapturedBody, ContentEncoding};
pub use channel::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, EventChannelSender, ProxyMetrics, ProxyMetricsSnapshot,
    spawn_event_channel,
};
pub use headers::{
    ForwardKind, PROXY_ERROR_HEADER, ResponseUpgradeMode, UPSTREAM_UNREACHABLE_CODE,
    UpstreamHeaderContext, UpstreamParseError, UpstreamTarget,
};
pub use proxy::{HttpProxyHandle, ProxyConfig, RedactionMode, spawn_proxy};
pub use scanner::{
    JsonStreamScanner, MAX_FIELD_SIZES, MAX_NESTING_DEPTH, MAX_SCAN_BYTES, MAX_UNIQUE_PATHS,
};
pub use vein_core::event::{EventSink, HttpEvent, IngestMeta};

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
