//! Streaming O(1) memory MySQL and MariaDB wire-protocol framing,
//! handshake inspection, session state machine, and live TCP proxy.

pub mod handshake;
pub mod packet;
pub mod proxy;
pub mod session;

pub use proxy::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, MysqlProxyConfig, MysqlProxyError, MysqlProxyHandle,
    MysqlProxyMetrics, MysqlProxyMetricsSnapshot, MysqlUpstream, UpstreamParseError,
    spawn_mysql_proxy,
};
pub use session::{MysqlSession, SessionEvents};
