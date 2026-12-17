//! Redis RESP2/RESP3 O(1)-memory streaming wire proxy and redact-on-write telemetry for Vein.

pub mod proxy;
pub mod resp;

pub use proxy::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, RedisProxyConfig, RedisProxyError, RedisProxyHandle,
    RedisProxyMetrics, RedisProxyMetricsSnapshot, RedisUpstream, UpstreamParseError,
    spawn_redis_proxy,
};
pub use resp::{ParsedCommand, ParsedResponse, RespClientDecoder, RespError, RespServerDecoder};

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
