//! `vein.yml` configuration schema, strict YAML deserialization, and validation.

use crate::event::RuleClass;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Default tables excluded from write-safety rules (`write-without-tx`, `side-effect-then-fail`).
pub const DEFAULT_IGNORE_TABLES: [&str; 5] = [
    "session",
    "sessions",
    "_prisma_migrations",
    "__drizzle_migrations",
    "drizzle.__drizzle_migrations",
];

/// Default maximum body bytes stored per direction (64 KB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

/// Default maximum rows allowed before `mass-write` triggers.
pub const DEFAULT_MASS_WRITE_MAX_ROWS: u64 = 50;

/// Default payload byte threshold before `redis-oversized-value` triggers (100 KB).
pub const DEFAULT_REDIS_OVERSIZED_BYTES: u64 = 100 * 1024;

/// Errors produced when parsing or validating `vein.yml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid config at line {line} (key `{key}`): {message}")]
    Parse {
        key: String,
        line: usize,
        column: usize,
        message: String,
    },
    #[error("invalid config value at line {line} (key `{key}`): {message}")]
    Validation {
        key: String,
        line: usize,
        message: String,
    },
}

/// Full `vein.yml` configuration (architecture v0.1 section 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VeinConfig {
    #[serde(default)]
    pub ports: PortsConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub pg: PgConfig,
    #[serde(default)]
    pub mysql: MysqlConfig,
    #[serde(default)]
    pub redis: RedisConfig,
    #[serde(default)]
    pub routes: RoutesConfig,
    #[serde(default)]
    pub client_facing: ClientFacingConfig,
    #[serde(default = "default_ignore_tables")]
    pub ignore_tables: Vec<String>,
    #[serde(default)]
    pub tenancy: TenancyConfig,
    #[serde(default)]
    pub mass_write: MassWriteConfig,
    #[serde(default)]
    pub allow: AllowConfig,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub noise: NoiseConfig,
    #[serde(default)]
    pub budgets: BudgetsConfig,
}

impl Default for VeinConfig {
    fn default() -> Self {
        Self {
            ports: PortsConfig::default(),
            upstream: UpstreamConfig::default(),
            pg: PgConfig::default(),
            mysql: MysqlConfig::default(),
            redis: RedisConfig::default(),
            routes: RoutesConfig::default(),
            client_facing: ClientFacingConfig::default(),
            ignore_tables: default_ignore_tables(),
            tenancy: TenancyConfig::default(),
            mass_write: MassWriteConfig::default(),
            allow: AllowConfig::default(),
            rules: RulesConfig::default(),
            limits: LimitsConfig::default(),
            noise: NoiseConfig::default(),
            budgets: BudgetsConfig::default(),
        }
    }
}

/// Optional preferred local listener ports (bound strictly to `127.0.0.1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortsConfig {
    pub http: Option<u16>,
    pub pg: Option<u16>,
    pub ui: Option<u16>,
}

/// Upstream targets forwarded by the Vein proxies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub app: Option<String>,
    pub postgres: Option<String>,
    #[serde(default)]
    pub tls: TlsMode,
}

/// Upstream TLS negotiation policy for PostgreSQL connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    #[default]
    Auto,
    Require,
    Disable,
}

impl TlsMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Require => "require",
            Self::Disable => "disable",
        }
    }
}

/// PostgreSQL `SCRAM-SHA-256-PLUS` channel-binding stripping policy for TLS MITM proxying.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PgStripChannelBinding {
    /// Strip `SCRAM-SHA-256-PLUS` automatically when proxying TLS and `SCRAM-SHA-256` is offered.
    #[default]
    Auto,
    /// Always strip `SCRAM-SHA-256-PLUS` whenever a non-PLUS mechanism is offered.
    Always,
    /// Never rewrite `AuthenticationSASL` mechanisms from upstream.
    Never,
}

impl PgStripChannelBinding {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

/// PostgreSQL wire-proxy behavior overrides (`vein.yml` `pg:` section).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgConfig {
    #[serde(default)]
    pub strip_channel_binding: PgStripChannelBinding,
}

/// Optional MySQL/MariaDB wire-proxy configuration (`vein.yml` `mysql:` section).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MysqlConfig {
    #[serde(default)]
    pub enabled: bool,
    pub listen: Option<u16>,
    pub upstream: Option<String>,
}

/// Optional Redis RESP2/RESP3 wire-proxy configuration (`vein.yml` `redis:` section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisConfig {
    #[serde(default)]
    pub enabled: bool,
    pub listen: Option<u16>,
    pub upstream: Option<String>,
    #[serde(default = "default_redis_oversized_bytes")]
    pub oversized_bytes_threshold: u64,
}

impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: None,
            upstream: None,
            oversized_bytes_threshold: DEFAULT_REDIS_OVERSIZED_BYTES,
        }
    }
}

/// Route normalization overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutesConfig {
    #[serde(default)]
    pub normalize: Vec<String>,
}

/// Matching mode for `client_facing.forbidden_fields`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldMatchMode {
    #[default]
    Normalized,
    Exact,
}

/// Client-facing route and forbidden-field policy (`client-field-leak`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFacingConfig {
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub forbidden_fields: Vec<String>,
    #[serde(default, rename = "match")]
    pub match_mode: FieldMatchMode,
}

/// Multi-tenant scoping policy (`tenant-filter-missing`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenancyConfig {
    pub column: Option<String>,
    #[serde(default)]
    pub tables: Vec<String>,
}

/// Thresholds for the `mass-write` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MassWriteConfig {
    #[serde(default = "default_mass_write_max_rows")]
    pub max_rows: u64,
}

impl Default for MassWriteConfig {
    fn default() -> Self {
        Self {
            max_rows: DEFAULT_MASS_WRITE_MAX_ROWS,
        }
    }
}

/// Explicit allow-lists for heuristic rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowConfig {
    #[serde(default)]
    pub unauthenticated_mutation: Vec<String>,
    #[serde(default)]
    pub unauthenticated_admin: Vec<String>,
    #[serde(default)]
    pub missing_idempotency: Vec<String>,
}

/// Per-rule toggles and options.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesConfig {
    #[serde(default)]
    pub disable: Vec<String>,
    #[serde(default)]
    pub enable: Vec<String>,
    #[serde(default)]
    pub packs: Vec<String>,
    #[serde(default)]
    pub strict: bool,
    #[serde(default)]
    pub duplicate_fetch: DuplicateFetchConfig,
}

/// Configuration for the `duplicate-fetch` rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateFetchConfig {
    #[serde(default)]
    pub ignore_strict_mode_pairs: bool,
}

/// Capture/storage size limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// Dev-server noise filtering toggles (`vein.yml` `noise:` section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoiseConfig {
    #[serde(default = "default_true")]
    pub hmr: bool,
    #[serde(default = "default_true")]
    pub static_assets: bool,
    #[serde(default = "default_true")]
    pub next_static: bool,
}

impl Default for NoiseConfig {
    fn default() -> Self {
        Self {
            hmr: true,
            static_assets: true,
            next_static: true,
        }
    }
}

/// CI gate severity threshold and per-route query/latency budgets (`vein.yml` `budgets:` section).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetsConfig {
    #[serde(default)]
    pub fail_on: Option<RuleClass>,
    #[serde(default)]
    pub routes: BTreeMap<String, RouteBudget>,
}

/// Per-route SQL query count and latency thresholds (`vein.yml` `budgets.routes.<route>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteBudget {
    #[serde(default)]
    pub max_sql: Option<u64>,
    #[serde(default)]
    pub max_db_ms: Option<u64>,
    #[serde(default)]
    pub max_duration_ms: Option<u64>,
}

const fn default_true() -> bool {
    true
}

fn default_ignore_tables() -> Vec<String> {
    DEFAULT_IGNORE_TABLES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

const fn default_mass_write_max_rows() -> u64 {
    DEFAULT_MASS_WRITE_MAX_ROWS
}

const fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

const fn default_redis_oversized_bytes() -> u64 {
    DEFAULT_REDIS_OVERSIZED_BYTES
}

impl VeinConfig {
    /// Parses and validates a `vein.yml` document via `serde_norway`.
    ///
    /// Empty or whitespace-only YAML yields [`VeinConfig::default()`].
    /// Parse and validation errors always report the offending key and line number.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, ConfigError> {
        let trimmed = yaml.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }

        let config: Self = serde_norway::from_str(yaml).map_err(|err| {
            let (line, column) = err
                .location()
                .map_or((1, 1), |loc| (loc.line(), loc.column()));
            let raw_msg = err.to_string();
            let key = extract_error_key(&raw_msg, yaml, line);
            ConfigError::Parse {
                key,
                line,
                column,
                message: raw_msg,
            }
        })?;

        config.validate(Some(yaml))?;
        Ok(config)
    }

    /// Validates semantic constraints after deserialization.
    pub fn validate(&self, raw_yaml: Option<&str>) -> Result<(), ConfigError> {
        if self.mass_write.max_rows == 0 {
            return Err(ConfigError::Validation {
                key: "mass_write.max_rows".to_owned(),
                line: find_key_line(raw_yaml, "max_rows"),
                message: "must be greater than 0".to_owned(),
            });
        }

        if self.limits.max_body_bytes == 0 {
            return Err(ConfigError::Validation {
                key: "limits.max_body_bytes".to_owned(),
                line: find_key_line(raw_yaml, "max_body_bytes"),
                message: "must be greater than 0".to_owned(),
            });
        }

        if !self.tenancy.tables.is_empty()
            && self
                .tenancy
                .column
                .as_deref()
                .is_none_or(|c| c.trim().is_empty())
        {
            return Err(ConfigError::Validation {
                key: "tenancy.column".to_owned(),
                line: find_key_line(raw_yaml, "tenancy"),
                message: "must be set when tenancy.tables is non-empty".to_owned(),
            });
        }

        if let Some(app) = &self.upstream.app
            && !app.starts_with("http://")
            && !app.starts_with("https://")
        {
            return Err(ConfigError::Validation {
                key: "upstream.app".to_owned(),
                line: find_key_line(raw_yaml, "app"),
                message: "must start with `http://` or `https://`".to_owned(),
            });
        }

        if let Some(pg) = &self.upstream.postgres
            && !pg.starts_with("postgres://")
            && !pg.starts_with("postgresql://")
        {
            return Err(ConfigError::Validation {
                key: "upstream.postgres".to_owned(),
                line: find_key_line(raw_yaml, "postgres"),
                message: "must start with `postgres://` or `postgresql://`".to_owned(),
            });
        }

        if let Some(mysql_up) = &self.mysql.upstream
            && !mysql_up.starts_with("mysql://")
            && !mysql_up.starts_with("mariadb://")
        {
            return Err(ConfigError::Validation {
                key: "mysql.upstream".to_owned(),
                line: find_key_line(raw_yaml, "upstream"),
                message: "must start with `mysql://` or `mariadb://`".to_owned(),
            });
        }

        if let Some(redis_up) = &self.redis.upstream
            && !redis_up.starts_with("redis://")
            && !redis_up.starts_with("rediss://")
        {
            return Err(ConfigError::Validation {
                key: "redis.upstream".to_owned(),
                line: find_key_line(raw_yaml, "upstream"),
                message: "must start with `redis://` or `rediss://`".to_owned(),
            });
        }

        if self.redis.oversized_bytes_threshold == 0 {
            return Err(ConfigError::Validation {
                key: "redis.oversized_bytes_threshold".to_owned(),
                line: find_key_line(raw_yaml, "oversized_bytes_threshold"),
                message: "must be greater than 0".to_owned(),
            });
        }

        for disabled in &self.rules.disable {
            if !crate::rules::is_known_rule_id(disabled) {
                return Err(ConfigError::Validation {
                    key: "rules.disable".to_owned(),
                    line: find_key_line(raw_yaml, "disable"),
                    message: format!("unknown rule id `{disabled}`"),
                });
            }
        }

        for enabled in &self.rules.enable {
            if !crate::rules::is_known_rule_id(enabled) {
                return Err(ConfigError::Validation {
                    key: "rules.enable".to_owned(),
                    line: find_key_line(raw_yaml, "enable"),
                    message: format!("unknown rule id `{enabled}`"),
                });
            }
        }

        for pack in &self.rules.packs {
            let trimmed = pack.trim();
            if !trimmed.eq_ignore_ascii_case("all")
                && crate::rules::AuditPack::from_cli_str(trimmed).is_none()
            {
                return Err(ConfigError::Validation {
                    key: "rules.packs".to_owned(),
                    line: find_key_line(raw_yaml, "packs"),
                    message: format!("unknown audit pack `{pack}`"),
                });
            }
        }

        for route in self.budgets.routes.keys() {
            if route.trim().is_empty() {
                return Err(ConfigError::Validation {
                    key: "budgets.routes".to_owned(),
                    line: find_key_line(raw_yaml, "routes"),
                    message: "budget route key must not be empty".to_owned(),
                });
            }
        }

        Ok(())
    }
}

fn extract_error_key(err_msg: &str, yaml: &str, line: usize) -> String {
    if let Some(after) = err_msg.split("unknown field `").nth(1)
        && let Some(key) = after.split('`').next()
        && !key.is_empty()
    {
        return key.to_owned();
    }

    if let Some(after) = err_msg.split("missing field `").nth(1)
        && let Some(key) = after.split('`').next()
        && !key.is_empty()
    {
        return key.to_owned();
    }

    // Fall back to inspecting the YAML line indicated by serde_norway.
    if let Some(src_line) = yaml.lines().nth(line.saturating_sub(1))
        && let Some((lhs, _)) = src_line.split_once(':')
    {
        let candidate = lhs.trim().trim_start_matches('-').trim();
        if !candidate.is_empty() {
            return candidate.to_owned();
        }
    }

    "<root>".to_owned()
}

fn find_key_line(raw_yaml: Option<&str>, key_fragment: &str) -> usize {
    let Some(yaml) = raw_yaml else {
        return 1;
    };
    let needle = format!("{key_fragment}:");
    for (idx, line) in yaml.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with('#') && trimmed.starts_with(&needle) {
            return idx + 1;
        }
    }
    1
}

#[cfg(test)]
mod tests;
