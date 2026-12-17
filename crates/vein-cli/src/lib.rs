//! Vein daemon, workspace discovery, local CA generation, settlement loop, and
//! CLI status/control routines.

pub mod ca;
pub mod capture;
pub mod catalog;
pub mod check;
pub mod compare;
pub mod daemon;
pub mod demo;
pub mod dev_wrapper;
pub mod explain;
pub mod export_otlp;
pub mod findings;
pub mod init;
pub mod mcp;
pub mod ports;
pub mod report;
pub mod settlement;
pub mod status;
pub mod ui_server;
pub mod workspace;

/// Returns the linked workspace component crate versions.
#[must_use]
pub const fn linked_crate_versions() -> [(&'static str, &'static str); 3] {
    [
        ("vein-http", vein_http::crate_version()),
        ("vein-pg", vein_pg::crate_version()),
        ("vein-mcp", vein_mcp::crate_version()),
    ]
}
