//! Runtime audit rules for Redis RESP2/RESP3 traffic (`redis-n-plus-one`,
//! `redis-missing-ttl`, `redis-oversized-value`, `redis-keys-scan-blocking`).

use super::common::{TrackedFinding, deterministic_finding_id};
use super::{RedisRule, is_rule_enabled};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RedisEvent, RuleClass};
use crate::view::{RequestView, WindowView};
use serde_json::json;
use std::collections::BTreeMap;

pub const RULE_ID_N_PLUS_ONE: &str = "redis-n-plus-one";
pub const RULE_ID_MISSING_TTL: &str = "redis-missing-ttl";
pub const RULE_ID_OVERSIZED_VALUE: &str = "redis-oversized-value";
pub const RULE_ID_KEYS_SCAN_BLOCKING: &str = "redis-keys-scan-blocking";

const REDIS_N_PLUS_ONE_MIN_COUNT: usize = 5;

/// Evaluates all enabled Redis rules against correlated [`RedisEvent`] slices.
#[must_use]
pub fn evaluate_redis_rules(
    rules: &[Box<dyn RedisRule>],
    window: &WindowView,
    redis_events: &[RedisEvent],
    config: &VeinConfig,
) -> Vec<TrackedFinding> {
    if redis_events.is_empty() {
        return Vec::new();
    }
    let mut tracked = Vec::new();
    for rule in rules {
        if is_rule_enabled(rule.id(), config) {
            tracked.extend(rule.check_redis(window, redis_events, config));
        }
    }
    tracked
}

/// Detects repeated single-key lookups (`GET`/`HGET`/`EXISTS`/`SISMEMBER` >= 5x) within one HTTP request.
pub struct RedisNPlusOneRule;

impl RedisRule for RedisNPlusOneRule {
    fn id(&self) -> &'static str {
        RULE_ID_N_PLUS_ONE
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check_redis(
        &self,
        window: &WindowView,
        redis_events: &[RedisEvent],
        _config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        // Group attributed single-item read commands by (request_id, command, normalized pattern/prefix).
        let req_lookup = build_request_lookup(window);
        let mut groups: BTreeMap<(String, String, String), Vec<&RedisEvent>> = BTreeMap::new();

        for ev in redis_events {
            let Some(req_id) = ev.request_id.as_ref() else {
                continue;
            };
            if !is_single_key_read_cmd(&ev.command) {
                continue;
            }
            let pattern = ev
                .key_pattern
                .as_deref()
                .or(ev.key_redacted.as_deref())
                .unwrap_or("*")
                .to_owned();
            groups
                .entry((req_id.clone(), ev.command.clone(), pattern))
                .or_default()
                .push(ev);
        }

        let mut findings = Vec::new();
        for ((req_id, cmd, pattern), events) in groups {
            if events.len() < REDIS_N_PLUS_ONE_MIN_COUNT {
                continue;
            }
            let (capture_id, method, route, attribution) =
                resolve_event_context(req_lookup.get(req_id.as_str()).copied(), events[0]);
            let fp = format!("redis:{RULE_ID_N_PLUS_ONE}:{cmd}:{pattern}");
            let total_ms: u64 = events.iter().map(|e| e.duration_ms).sum();
            let first_ts = events.iter().map(|e| e.start_ts_ms).min().unwrap_or(0);
            let last_ts = events.iter().map(|e| e.end_ts_ms).max().unwrap_or(0);
            let count = events.len();

            let finding = Finding {
                id: deterministic_finding_id(capture_id.as_deref(), RULE_ID_N_PLUS_ONE, &route, &fp),
                capture_id,
                rule_id: RULE_ID_N_PLUS_ONE.to_owned(),
                class: RuleClass::Performance,
                method,
                route: route.clone(),
                sql_fingerprint: fp,
                attribution,
                summary: format!(
                    "Redis N+1 pattern: `{cmd}` invoked {count} times for pattern `{pattern}` in one request"
                ),
                why: "Looping over single-key Redis lookups adds one round-trip latency hop per item instead of batching reads.".to_owned(),
                fix_direction: "Batch lookups with `MGET`/`HMGET`, pipeline commands, or restructure the key layout.".to_owned(),
                evidence: json!({
                    "request_id": req_id,
                    "command": cmd,
                    "key_pattern": pattern,
                    "call_count": count,
                    "total_redis_ms": total_ms,
                }),
                occurrences: u64::try_from(count).unwrap_or(u64::MAX),
                first_seen_ts_ms: first_ts,
                last_seen_ts_ms: last_ts,
            };
            findings.push(TrackedFinding {
                source_key: format!("{RULE_ID_N_PLUS_ONE}:{req_id}:{cmd}:{pattern}"),
                finding,
            });
        }
        findings
    }
}

/// Detects `SET` / `SETNX` cache writes without any expiration (`EX`, `PX`, `EXAT`, `PXAT`, `KEEPTTL`).
pub struct RedisMissingTtlRule;

impl RedisRule for RedisMissingTtlRule {
    fn id(&self) -> &'static str {
        RULE_ID_MISSING_TTL
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check_redis(
        &self,
        window: &WindowView,
        redis_events: &[RedisEvent],
        _config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        let req_lookup = build_request_lookup(window);
        let mut findings = Vec::new();

        for ev in redis_events {
            if !matches!(ev.command.as_str(), "SET" | "SETNX")
                || ev.has_ttl
                || ev.error_message.is_some()
            {
                continue;
            }
            let req_view = ev
                .request_id
                .as_deref()
                .and_then(|rid| req_lookup.get(rid).copied());
            let (capture_id, method, route, attribution) = resolve_event_context(req_view, ev);
            let pattern = ev
                .key_pattern
                .as_deref()
                .or(ev.key_redacted.as_deref())
                .unwrap_or("unknown");
            let fp = format!("redis:{RULE_ID_MISSING_TTL}:{pattern}");

            let finding = Finding {
                id: deterministic_finding_id(capture_id.as_deref(), RULE_ID_MISSING_TTL, &route, &fp),
                capture_id,
                rule_id: RULE_ID_MISSING_TTL.to_owned(),
                class: RuleClass::High,
                method,
                route,
                sql_fingerprint: fp,
                attribution,
                summary: format!(
                    "Redis `{}` on `{pattern}` executed without a TTL (`EX`/`PX`/`EXAT`/`PXAT`)",
                    ev.command
                ),
                why: "Unbounded cache keys without TTL accumulate indefinitely and cause unexpected OOM or eviction storms.".to_owned(),
                fix_direction: "Pass `EX <seconds>` or `PX <ms>` to `SET`, or use `SETEX`.".to_owned(),
                evidence: json!({
                    "request_id": ev.request_id,
                    "redis_event_id": ev.id,
                    "command": ev.command,
                    "key_pattern": pattern,
                }),
                occurrences: 1,
                first_seen_ts_ms: ev.start_ts_ms,
                last_seen_ts_ms: ev.end_ts_ms,
            };
            findings.push(TrackedFinding {
                source_key: format!("{RULE_ID_MISSING_TTL}:{}", ev.id),
                finding,
            });
        }
        findings
    }
}

/// Detects oversized Redis arguments or responses exceeding `config.redis.oversized_bytes_threshold`.
pub struct RedisOversizedValueRule;

impl RedisRule for RedisOversizedValueRule {
    fn id(&self) -> &'static str {
        RULE_ID_OVERSIZED_VALUE
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check_redis(
        &self,
        window: &WindowView,
        redis_events: &[RedisEvent],
        config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        let threshold = config.redis.oversized_bytes_threshold;
        let req_lookup = build_request_lookup(window);
        let mut findings = Vec::new();

        for ev in redis_events {
            if ev.payload_bytes <= threshold {
                continue;
            }
            let req_view = ev
                .request_id
                .as_deref()
                .and_then(|rid| req_lookup.get(rid).copied());
            let (capture_id, method, route, attribution) = resolve_event_context(req_view, ev);
            let pattern = ev
                .key_pattern
                .as_deref()
                .or(ev.key_redacted.as_deref())
                .unwrap_or("unknown");
            let fp = format!("redis:{RULE_ID_OVERSIZED_VALUE}:{}:{pattern}", ev.command);

            let finding = Finding {
                id: deterministic_finding_id(
                    capture_id.as_deref(),
                    RULE_ID_OVERSIZED_VALUE,
                    &route,
                    &fp,
                ),
                capture_id,
                rule_id: RULE_ID_OVERSIZED_VALUE.to_owned(),
                class: RuleClass::Performance,
                method,
                route,
                sql_fingerprint: fp,
                attribution,
                summary: format!(
                    "Redis `{}` payload on `{pattern}` is {} bytes (threshold {threshold} bytes)",
                    ev.command, ev.payload_bytes
                ),
                why: "Large Redis blobs stall Redis's single-threaded event loop during serialization and saturate network buffers.".to_owned(),
                fix_direction: "Compress cached payloads, paginate large lists/hashes, or split oversized cache entries.".to_owned(),
                evidence: json!({
                    "request_id": ev.request_id,
                    "redis_event_id": ev.id,
                    "command": ev.command,
                    "key_pattern": pattern,
                    "payload_bytes": ev.payload_bytes,
                    "threshold_bytes": threshold,
                }),
                occurrences: 1,
                first_seen_ts_ms: ev.start_ts_ms,
                last_seen_ts_ms: ev.end_ts_ms,
            };
            findings.push(TrackedFinding {
                source_key: format!("{RULE_ID_OVERSIZED_VALUE}:{}", ev.id),
                finding,
            });
        }
        findings
    }
}

/// Detects dangerous single-threaded Redis blocking/destructive commands (`KEYS`, `FLUSHALL`, `FLUSHDB`, unbounded `SCAN`).
pub struct RedisKeysScanBlockingRule;

impl RedisRule for RedisKeysScanBlockingRule {
    fn id(&self) -> &'static str {
        RULE_ID_KEYS_SCAN_BLOCKING
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check_redis(
        &self,
        window: &WindowView,
        redis_events: &[RedisEvent],
        _config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        let req_lookup = build_request_lookup(window);
        let mut findings = Vec::new();

        for ev in redis_events {
            let is_dangerous_global =
                matches!(ev.command.as_str(), "KEYS" | "FLUSHALL" | "FLUSHDB");
            let is_unbounded_scan =
                matches!(ev.command.as_str(), "SCAN" | "HSCAN" | "SSCAN" | "ZSCAN")
                    && !ev.has_count;
            if !is_dangerous_global && !is_unbounded_scan {
                continue;
            }

            let req_view = ev
                .request_id
                .as_deref()
                .and_then(|rid| req_lookup.get(rid).copied());
            let (capture_id, method, route, attribution) = resolve_event_context(req_view, ev);
            let fp = format!("redis:{RULE_ID_KEYS_SCAN_BLOCKING}:{}", ev.command);

            let finding = Finding {
                id: deterministic_finding_id(
                    capture_id.as_deref(),
                    RULE_ID_KEYS_SCAN_BLOCKING,
                    &route,
                    &fp,
                ),
                capture_id,
                rule_id: RULE_ID_KEYS_SCAN_BLOCKING.to_owned(),
                class: RuleClass::Critical,
                method,
                route,
                sql_fingerprint: fp,
                attribution,
                summary: format!(
                    "Blocking or destructive Redis command `{}` called in runtime path",
                    ev.command
                ),
                why: "Redis is single-threaded; `KEYS *`, `FLUSH*`, or unbounded `SCAN` can freeze all concurrent requests and trigger cascading timeouts.".to_owned(),
                fix_direction: "Replace `KEYS` with cursor-based `SCAN <cursor> MATCH <prefix> COUNT 100`, or maintain explicit index sets.".to_owned(),
                evidence: json!({
                    "request_id": ev.request_id,
                    "redis_event_id": ev.id,
                    "command": ev.command,
                    "key_pattern": ev.key_pattern,
                    "has_count": ev.has_count,
                }),
                occurrences: 1,
                first_seen_ts_ms: ev.start_ts_ms,
                last_seen_ts_ms: ev.end_ts_ms,
            };
            findings.push(TrackedFinding {
                source_key: format!("{RULE_ID_KEYS_SCAN_BLOCKING}:{}", ev.id),
                finding,
            });
        }
        findings
    }
}

fn is_single_key_read_cmd(cmd: &str) -> bool {
    matches!(cmd, "GET" | "HGET" | "EXISTS" | "SISMEMBER")
}

fn build_request_lookup(window: &WindowView) -> BTreeMap<&str, &RequestView> {
    window
        .requests
        .iter()
        .map(|rv| (rv.request.id.as_str(), rv))
        .collect()
}

fn resolve_event_context(
    req_view: Option<&RequestView>,
    ev: &RedisEvent,
) -> (Option<String>, String, String, Option<Attribution>) {
    if let Some(rv) = req_view {
        (
            ev.capture_id
                .clone()
                .or_else(|| rv.request.capture_id.clone()),
            rv.request.method.clone(),
            rv.request.normalized_route.clone(),
            Some(ev.attribution),
        )
    } else {
        (
            ev.capture_id.clone(),
            String::new(),
            Attribution::Background.as_str().to_owned(),
            Some(Attribution::Background),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_window() -> WindowView {
        WindowView {
            window_start_ms: 1_000,
            window_end_ms: 1_200,
            requests: vec![RequestView {
                request: HttpEvent {
                    id: "req-1".to_owned(),
                    capture_id: Some("cap-1".to_owned()),
                    method: "GET".to_owned(),
                    path: "/api/feed".to_owned(),
                    normalized_route: "/api/feed".to_owned(),
                    query_string: None,
                    status: 200,
                    start_ts_ms: 1_000,
                    end_ts_ms: 1_200,
                    duration_ms: 200,
                    request_headers: Vec::new(),
                    response_headers: Vec::new(),
                    request_body: None,
                    response_body: None,
                    request_meta: IngestMeta::default(),
                    response_meta: IngestMeta::default(),
                    traceparent: None,
                },
                queries: Vec::new(),
                twin: None,
                deduplicated_query_ids: BTreeSet::new(),
                aggregates: RequestAggregates {
                    http_total_ms: 200,
                    db_total_ms: 0,
                    query_count: 0,
                    rows_read: 0,
                    rows_written: 0,
                    final_tx_state: TxState::Idle,
                },
            }],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        }
    }

    fn mk_redis(id: &str, cmd: &str, key: &str) -> RedisEvent {
        RedisEvent {
            id: id.to_owned(),
            capture_id: Some("cap-1".to_owned()),
            connection_id: "redis-1".to_owned(),
            request_id: Some("req-1".to_owned()),
            attribution: Attribution::Likely,
            command: cmd.to_owned(),
            key_redacted: Some(key.to_owned()),
            key_pattern: Some("user::id".to_owned()),
            payload_bytes: 64,
            has_ttl: false,
            has_count: false,
            is_hit: Some(true),
            error_message: None,
            start_ts_ms: 1_010,
            end_ts_ms: 1_012,
            duration_ms: 2,
        }
    }

    #[test]
    fn redis_n_plus_one_triggers_at_five_and_skips_four() {
        let win = mk_window();
        let cfg = VeinConfig::default();

        let four: Vec<RedisEvent> = (0..4)
            .map(|i| mk_redis(&format!("e{i}"), "GET", &format!("user:{i}")))
            .collect();
        assert!(RedisNPlusOneRule.check_redis(&win, &four, &cfg).is_empty());

        let five: Vec<RedisEvent> = (0..5)
            .map(|i| mk_redis(&format!("e{i}"), "GET", &format!("user:{i}")))
            .collect();
        let findings = RedisNPlusOneRule.check_redis(&win, &five, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].finding.rule_id, RULE_ID_N_PLUS_ONE);
        assert_eq!(findings[0].finding.method, "GET");
        assert_eq!(findings[0].finding.route, "/api/feed");
    }

    #[test]
    fn redis_missing_ttl_flags_set_without_ttl_and_ignores_set_with_ex() {
        let win = mk_window();
        let cfg = VeinConfig::default();

        let no_ttl = mk_redis("e1", "SET", "session:1");
        let mut with_ttl = mk_redis("e2", "SET", "session:2");
        with_ttl.has_ttl = true;

        let findings = RedisMissingTtlRule.check_redis(&win, &[no_ttl, with_ttl], &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].finding.rule_id, RULE_ID_MISSING_TTL);
    }

    #[test]
    fn redis_oversized_value_respects_config_threshold() {
        let win = mk_window();
        let mut cfg = VeinConfig::default();
        cfg.redis.oversized_bytes_threshold = 1_024;

        let small = mk_redis("e1", "GET", "item:1");
        let mut large = mk_redis("e2", "GET", "item:2");
        large.payload_bytes = 2_048;

        let findings = RedisOversizedValueRule.check_redis(&win, &[small, large], &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].finding.rule_id, RULE_ID_OVERSIZED_VALUE);
        assert_eq!(findings[0].finding.evidence["payload_bytes"], 2_048);
    }

    #[test]
    fn redis_keys_scan_blocking_flags_keys_and_unbounded_scan_only() {
        let win = mk_window();
        let cfg = VeinConfig::default();

        let mut keys = mk_redis("e1", "KEYS", "*");
        keys.key_pattern = Some("*".to_owned());

        let scan_unbounded = mk_redis("e2", "SCAN", "0");
        let mut scan_with_count = mk_redis("e3", "SCAN", "0");
        scan_with_count.has_count = true;

        let findings = RedisKeysScanBlockingRule.check_redis(
            &win,
            &[keys, scan_unbounded, scan_with_count],
            &cfg,
        );
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].finding.class, RuleClass::Critical);
    }
}
