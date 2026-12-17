//! SQL fingerprinting, PostgreSQL AST fact extraction, sqlcommenter parsing,
//! and parameter HMAC computation.
//!
//! All functions in this module are pure and OS-independent.

mod commenter;
mod ddl;
mod expr;
mod facts;
mod facts_expr;
mod fingerprint;
#[cfg(test)]
mod tests;

pub use commenter::{SqlCommenter, extract_insert_literals, extract_sqlcommenter};
pub use facts::{
    DdlKind, SqlFacts, StatementKind, extract_sql_facts, extract_sql_facts_for_dialect,
};
use fingerprint::fingerprint_sql_with_literals_for_dialect;
pub use fingerprint::{SqlFingerprint, fingerprint_sql, fingerprint_sql_for_dialect};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Default maximum number of fingerprints cached in [`SqlAnalyzer`].
pub const DEFAULT_CACHE_CAPACITY: usize = 4_096;

type HmacSha256 = Hmac<Sha256>;

/// SQL dialect handled by [`SqlAnalyzer`], [`fingerprint_sql_for_dialect`], and [`extract_sql_facts_for_dialect`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SqlDialect {
    #[default]
    Postgres,
    Mysql,
}

impl SqlDialect {
    /// Returns the canonical lowercase dialect name used in cache keys and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
        }
    }
}

/// Complete analysis output for a SQL query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlAnalysis {
    pub sql_normalized: String,
    pub sql_fingerprint: String,
    pub facts: Option<SqlFacts>,
    pub parse_failed: bool,
    pub commenter: SqlCommenter,
}

#[derive(Debug)]
struct FactsCache {
    capacity: usize,
    entries: HashMap<String, Option<SqlFacts>>,
    order: VecDeque<String>,
}

impl FactsCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, key: &str) -> Option<&Option<SqlFacts>> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: String, value: Option<SqlFacts>) {
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = value;
            return;
        }
        if self.entries.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Thread-safe SQL analyzer with bounded per-fingerprint AST fact caching
/// and an atomic parse-failure counter.
#[derive(Debug)]
pub struct SqlAnalyzer {
    cache: Mutex<FactsCache>,
    parse_failures: AtomicU64,
}

impl Default for SqlAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl SqlAnalyzer {
    /// Creates an analyzer with [`DEFAULT_CACHE_CAPACITY`] cached fingerprints.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CACHE_CAPACITY)
    }

    /// Creates an analyzer with an explicit bounded cache capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            cache: Mutex::new(FactsCache::new(capacity)),
            parse_failures: AtomicU64::new(0),
        }
    }

    /// Fingerprints `sql` using PostgreSQL dialect semantics, extracts trailing `sqlcommenter`
    /// attributes, and looks up (or computes and caches) [`SqlFacts`] keyed by the fingerprint.
    ///
    /// On AST parse failure, `facts` is `None`, `parse_failed` is `true`, and
    /// [`Self::parse_failure_count`] is incremented.
    #[must_use]
    pub fn analyze(&self, sql: &str) -> SqlAnalysis {
        self.analyze_with_dialect(sql, SqlDialect::Postgres)
    }

    /// Dialect-aware variant of [`Self::analyze`], namespacing cached fingerprints by `dialect`.
    #[must_use]
    pub fn analyze_with_dialect(&self, sql: &str, dialect: SqlDialect) -> SqlAnalysis {
        let (fp, has_raw_literals) = fingerprint_sql_with_literals_for_dialect(sql, dialect);
        let commenter = extract_sqlcommenter(sql);
        let cache_key = format!("{}:{}", dialect.as_str(), fp.hash);

        let cached = self
            .cache
            .lock()
            .ok()
            .and_then(|guard| guard.get(&cache_key).cloned());

        let facts = match cached {
            Some(Some(mut existing)) => {
                if has_raw_literals {
                    extract_sql_facts_for_dialect(sql, dialect)
                } else {
                    existing.offset_value = None;
                    existing.has_leading_wildcard_like = false;
                    existing.dynamic_literal_predicates = 0;
                    Some(existing)
                }
            }
            Some(None) => None,
            None => {
                let parsed = extract_sql_facts_for_dialect(sql, dialect);
                if let Ok(mut guard) = self.cache.lock() {
                    guard.insert(cache_key, parsed.clone());
                }
                parsed
            }
        };

        let parse_failed = facts.is_none();
        if parse_failed {
            self.parse_failures.fetch_add(1, Ordering::Relaxed);
        }

        SqlAnalysis {
            sql_normalized: fp.normalized,
            sql_fingerprint: fp.hash,
            facts,
            parse_failed,
            commenter,
        }
    }

    /// Total number of analyzed queries whose AST parse failed.
    #[must_use]
    pub fn parse_failure_count(&self) -> u64 {
        self.parse_failures.load(Ordering::Relaxed)
    }

    /// Current number of cached fingerprint entries.
    #[must_use]
    pub fn cached_fingerprints(&self) -> usize {
        self.cache.lock().map_or(0, |guard| guard.len())
    }
}

/// Computes a length-prefixed HMAC-SHA256 hex digest over SQL parameter values
/// (either Extended `Bind` values or extracted Simple `Query` `INSERT` literals).
///
/// Length-prefixing and explicit NULL tagging ensure `["ab", "c"]` and `["a", "bc"]`
/// and `[None]` vs `[Some(b"")]` never collide.
#[must_use]
pub fn compute_params_hmac(key: &[u8], params: &[Option<&[u8]>]) -> String {
    let mac = match HmacSha256::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => {
            let derived = Sha256::digest(key);
            return match HmacSha256::new_from_slice(&derived) {
                Ok(m) => finalize_hmac(m, params),
                Err(_) => sha256_hex(&derived),
            };
        }
    };
    finalize_hmac(mac, params)
}

fn finalize_hmac(mut mac: HmacSha256, params: &[Option<&[u8]>]) -> String {
    let count = u64::try_from(params.len()).unwrap_or(u64::MAX);
    mac.update(&count.to_be_bytes());
    for param in params {
        match param {
            None => mac.update(&[0x00]),
            Some(bytes) => {
                mac.update(&[0x01]);
                let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                mac.update(&len.to_be_bytes());
                mac.update(bytes);
            }
        }
    }
    let tag = mac.finalize().into_bytes();
    hex_encode(&tag)
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
