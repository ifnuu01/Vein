//! AI Agent & LLM Guardrails (OWASP LLM Top 10 / ASI):
//! - `excessive-agency-unscoped-write` (Critical)
//! - `agent-pii-context-exfiltration` (Critical)
//! - `ai-generated-raw-sql-risk` (Critical)
//! - `agent-tool-loop-runaway` (Critical)
//! - `unbounded-rag-retrieval` (High)
//! - `unthrottled-llm-endpoint` (High)

use super::common::{
    FindingInput, TxControlKind, all_tables_ignored, build_finding, has_any_route_segment,
    has_non_empty_header, header_value, is_2xx, is_4xx_or_5xx, is_non_ignored_read_query,
    is_non_ignored_write_query, is_tx_control_sql, json_key_path_matches_any,
    non_ignored_write_tables, normalize_table_name, resolve_query_facts, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RedactionPattern, RedactionTarget, RuleClass};
use crate::sql::StatementKind;
use crate::view::{RequestView, TwinRole, WindowView, classify_query_rows};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const RULE_ID_EXCESSIVE_AGENCY: &str = "excessive-agency-unscoped-write";
pub const RULE_ID_AGENT_PII_EXFIL: &str = "agent-pii-context-exfiltration";
pub const RULE_ID_RAW_SQL_RISK: &str = "ai-generated-raw-sql-risk";
pub const RULE_ID_TOOL_LOOP_RUNAWAY: &str = "agent-tool-loop-runaway";
pub const RULE_ID_UNBOUNDED_RAG: &str = "unbounded-rag-retrieval";
pub const RULE_ID_UNTHROTTLED_LLM: &str = "unthrottled-llm-endpoint";

const TOOL_LOOP_MIN_COUNT: usize = 6;
const TOOL_LOOP_WINDOW_MS: i64 = 10_000;
const TOOL_LOOP_MIN_ERRORS: usize = 3;
const RAG_MAX_ROWS_LIMIT: u64 = 50;

const AGENT_TOOL_SEGMENTS: [&str; 5] = ["agent", "agents", "mcp", "tools", "tool-call"];
const AI_CONTEXT_SEGMENTS: [&str; 6] =
    ["chat", "agent", "agents", "rag", "completions", "assistant"];
const AI_SQL_SEGMENTS: [&str; 5] = ["agent", "agents", "ai", "nl2sql", "sql-agent"];
const AI_RAG_SEGMENTS: [&str; 9] = [
    "chat",
    "agent",
    "agents",
    "rag",
    "completions",
    "assistant",
    "embed",
    "embeddings",
    "search",
];
const LLM_GEN_SEGMENTS: [&str; 11] = [
    "chat",
    "completions",
    "generate",
    "assistant",
    "agent",
    "agents",
    "rag",
    "prompt",
    "summarize",
    "embed",
    "embeddings",
];
const RAG_TABLE_TOKENS: [&str; 6] = [
    "embedding",
    "chunk",
    "document",
    "knowledge",
    "vector",
    "context",
];
const PGVECTOR_OPERATORS: [&str; 4] = ["<->", "<=>", "<#>", "<+>"];
const RATE_LIMIT_HEADERS: [&str; 6] = [
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-policy",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "retry-after",
];
const AUTH_HEADERS: [&str; 3] = ["authorization", "cookie", "x-api-key"];
const PII_FIELD_KEYS: [&str; 9] = [
    "email",
    "phone",
    "phonenumber",
    "ssn",
    "password",
    "apikey",
    "secret",
    "token",
    "creditcard",
];

/// Detects unscoped writes, DDL, or >= 3-table writes on agent/tool routes lacking human approval.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExcessiveAgencyRule;

impl RequestRule for ExcessiveAgencyRule {
    fn id(&self) -> &'static str {
        RULE_ID_EXCESSIVE_AGENCY
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        if !has_any_route_segment(
            &request.request.normalized_route,
            &request.request.path,
            &AGENT_TOOL_SEGMENTS,
        ) || has_human_approval(request)
        {
            return Vec::new();
        }

        let mut reasons: Vec<&'static str> = Vec::new();
        let mut tables: BTreeSet<String> = BTreeSet::new();
        let mut query_ids: Vec<&str> = Vec::new();
        let mut first_attr: Option<Attribution> = None;

        for q in sorted_effective_queries(request) {
            let facts = resolve_query_facts(q);
            if !is_non_ignored_write_query(q, facts.as_deref(), config) {
                continue;
            }
            if first_attr.is_none() {
                first_attr = Some(q.attribution);
            }
            query_ids.push(q.id.as_str());

            if let Some(f) = facts.as_deref() {
                if f.kind == StatementKind::Ddl && !all_tables_ignored(&f.tables, config) {
                    reasons.push("ddl");
                } else if matches!(f.kind, StatementKind::Update | StatementKind::Delete)
                    && !f.has_where
                {
                    reasons.push("unscoped_write_without_where");
                }
                for tbl in non_ignored_write_tables(Some(f), config) {
                    tables.insert(normalize_table_name(&tbl));
                }
            }
        }

        if tables.len() >= 3 {
            reasons.push("multi_table_write_fanout");
        }
        if reasons.is_empty() {
            return Vec::new();
        }

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID_EXCESSIVE_AGENCY,
            class: RuleClass::Critical,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: first_attr.or(Some(Attribution::Exact)),
            summary: format!(
                "Excessive agency on `{}`: high-impact DB write without human confirmation",
                request.request.normalized_route
            ),
            why: "Autonomous agent/MCP tool routes executing unscoped DELETE/UPDATE, DDL, or >= 3-table writes without explicit human approval risk catastrophic data loss.".to_owned(),
            fix_direction: "Require an `X-Human-Approved` / `X-Confirm-Action` confirmation step and scope agent DB roles to least privilege.".to_owned(),
            evidence: json!({
                "triggers": reasons,
                "tables_written": tables.into_iter().collect::<Vec<_>>(),
                "query_ids": query_ids,
            }),
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

/// Detects AI endpoints reading DB rows and returning PII/secret fields in response metadata.
#[derive(Debug, Clone, Copy, Default)]
pub struct AgentPiiExfilRule;

impl RequestRule for AgentPiiExfilRule {
    fn id(&self) -> &'static str {
        RULE_ID_AGENT_PII_EXFIL
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        if !has_any_route_segment(
            &request.request.normalized_route,
            &request.request.path,
            &AI_CONTEXT_SEGMENTS,
        ) {
            return Vec::new();
        }

        let read_ids: Vec<&str> = sorted_effective_queries(request)
            .into_iter()
            .filter(|q| {
                let facts = resolve_query_facts(q);
                is_non_ignored_read_query(q, facts.as_deref(), config)
            })
            .map(|q| q.id.as_str())
            .collect();
        if read_ids.is_empty() {
            return Vec::new();
        }

        let mut hit_locations: Vec<&str> = request
            .request
            .response_meta
            .redaction_report
            .hits
            .iter()
            .filter(|h| {
                h.target != RedactionTarget::ResponseHeader
                    || h.pattern != RedactionPattern::SensitiveHeader
                    || !h.location.eq_ignore_ascii_case("set-cookie")
            })
            .map(|h| h.location.as_str())
            .collect();

        for path in &request.request.response_meta.json_key_paths {
            if json_key_path_matches_any(path, &PII_FIELD_KEYS)
                && !hit_locations.contains(&path.as_str())
            {
                hit_locations.push(path.as_str());
            }
        }

        if hit_locations.is_empty() {
            return Vec::new();
        }

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID_AGENT_PII_EXFIL,
            class: RuleClass::Critical,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Agent PII/secret context exfiltration on `{}` (sensitive keys: {})",
                request.request.normalized_route,
                hit_locations.join(", ")
            ),
            why: "Returning DB-backed PII or credentials in AI/RAG responses risks prompt-injection exfiltration and LLM context leakage.".to_owned(),
            fix_direction: "Project only non-sensitive columns for RAG/LLM context and run response PII scrubbing before returning or prompting.".to_owned(),
            evidence: json!({
                "read_query_ids": read_ids,
                "sensitive_locations": hit_locations,
                "http_status": request.request.status,
            }),
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

/// Detects AI/NL2SQL routes executing unparsed SQL or unparameterized write statements.
#[derive(Debug, Clone, Copy, Default)]
pub struct AiRawSqlRiskRule;

impl RequestRule for AiRawSqlRiskRule {
    fn id(&self) -> &'static str {
        RULE_ID_RAW_SQL_RISK
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        if !has_any_route_segment(
            &request.request.normalized_route,
            &request.request.path,
            &AI_SQL_SEGMENTS,
        ) {
            return Vec::new();
        }

        let mut risky = Vec::new();
        let mut first_attr: Option<Attribution> = None;

        for q in sorted_effective_queries(request) {
            if is_tx_control_sql(&q.sql_normalized) != TxControlKind::None {
                continue;
            }
            let facts = resolve_query_facts(q);
            let unparameterized_write =
                q.param_count == 0 && is_non_ignored_write_query(q, facts.as_deref(), config);

            if q.parse_failed || unparameterized_write {
                if first_attr.is_none() {
                    first_attr = Some(q.attribution);
                }
                risky.push(json!({
                    "query_id": q.id,
                    "parse_failed": q.parse_failed,
                    "param_count": q.param_count,
                    "sql_normalized": q.sql_normalized,
                }));
            }
        }

        if risky.is_empty() {
            return Vec::new();
        }

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID_RAW_SQL_RISK,
            class: RuleClass::Critical,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: first_attr.or(Some(Attribution::Exact)),
            summary: format!(
                "AI-generated raw SQL risk on `{}` ({} risky query(s))",
                request.request.normalized_route,
                risky.len()
            ),
            why: "Executing unparsed or unparameterized LLM-generated SQL enables SQL injection, arbitrary writes, and syntax bypasses.".to_owned(),
            fix_direction: "Restrict NL2SQL endpoints to read-only views/roles, validate SQL AST allowlists, and require parameterized templates.".to_owned(),
            evidence: json!({ "risky_queries": risky }),
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

/// Detects autonomous agent/MCP clients looping >= 6 times in <= 10 s with repeated failures or identical payloads.
#[derive(Debug, Clone, Copy, Default)]
pub struct AgentToolLoopRunawayRule;

impl WindowRule for AgentToolLoopRunawayRule {
    fn id(&self) -> &'static str {
        RULE_ID_TOOL_LOOP_RUNAWAY
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, window: &WindowView, _config: &VeinConfig) -> Vec<Finding> {
        let mut by_endpoint: BTreeMap<(String, String), Vec<&RequestView>> = BTreeMap::new();
        for rv in &window.requests {
            if rv
                .twin
                .as_ref()
                .is_some_and(|t| t.role == TwinRole::Secondary)
            {
                continue;
            }
            if !has_any_route_segment(
                &rv.request.normalized_route,
                &rv.request.path,
                &AGENT_TOOL_SEGMENTS,
            ) {
                continue;
            }
            by_endpoint
                .entry((
                    rv.request.method.trim().to_ascii_uppercase(),
                    rv.request.normalized_route.clone(),
                ))
                .or_default()
                .push(rv);
        }

        let mut findings = Vec::new();
        for ((method, route), mut reqs) in by_endpoint {
            if reqs.len() < TOOL_LOOP_MIN_COUNT {
                continue;
            }
            reqs.sort_by(|a, b| {
                (a.request.start_ts_ms, a.request.id.as_str())
                    .cmp(&(b.request.start_ts_ms, b.request.id.as_str()))
            });

            if let Some((burst, error_count, max_identical)) = find_runaway_tool_burst(&reqs) {
                let first = burst[0];
                let last = burst[burst.len() - 1];
                let span_ms = last
                    .request
                    .start_ts_ms
                    .saturating_sub(first.request.start_ts_ms);
                let req_ids: Vec<&str> = burst.iter().map(|r| r.request.id.as_str()).collect();

                findings.push(build_finding(FindingInput {
                    capture_id: first.request.capture_id.clone(),
                    rule_id: RULE_ID_TOOL_LOOP_RUNAWAY,
                    class: RuleClass::Critical,
                    route: route.clone(),
                    sql_fingerprint: String::new(),
                    attribution: Some(Attribution::Exact),
                    summary: format!(
                        "Agent tool runaway loop on `{method} {route}` ({} calls in {span_ms} ms)",
                        burst.len()
                    ),
                    why: "An autonomous agent or MCP client repeated the same tool invocation with failing statuses or identical inputs, burning token quota and hammering backend storage.".to_owned(),
                    fix_direction: "Enforce per-session tool call budgets, circuit breakers on repeated tool errors, and deduplicated tool caching.".to_owned(),
                    evidence: json!({
                        "request_id": first.request.id,
                        "request_ids": req_ids,
                        "count": burst.len(),
                        "error_count": error_count,
                        "max_identical_payload_count": max_identical,
                        "window_ms": span_ms,
                    }),
                    first_seen_ts_ms: first.request.start_ts_ms,
                    last_seen_ts_ms: last.request.end_ts_ms,
                }));
            }
        }

        findings
    }
}

fn find_runaway_tool_burst<'a>(
    reqs: &'a [&'a RequestView],
) -> Option<(&'a [&'a RequestView], usize, usize)> {
    let mut left = 0_usize;
    let mut best: Option<(usize, usize, usize, usize)> = None;

    for right in 0..reqs.len() {
        while reqs[right]
            .request
            .start_ts_ms
            .saturating_sub(reqs[left].request.start_ts_ms)
            > TOOL_LOOP_WINDOW_MS
        {
            left += 1;
        }
        let slice = &reqs[left..=right];
        if slice.len() < TOOL_LOOP_MIN_COUNT {
            continue;
        }

        let error_count = slice
            .iter()
            .filter(|r| is_4xx_or_5xx(r.request.status))
            .count();
        let mut payload_counts: HashMap<(&str, u64), usize> = HashMap::new();
        for r in slice {
            let key = (
                r.request.query_string.as_deref().unwrap_or(""),
                r.request.request_meta.body_bytes,
            );
            *payload_counts.entry(key).or_insert(0) += 1;
        }
        let max_identical = payload_counts.values().copied().max().unwrap_or(0);

        if (error_count >= TOOL_LOOP_MIN_ERRORS || max_identical >= TOOL_LOOP_MIN_COUNT)
            && best.is_none_or(|(bl, br, _, _)| slice.len() > (br - bl + 1))
        {
            best = Some((left, right, error_count, max_identical));
        }
    }

    best.map(|(l, r, err, ident)| (&reqs[l..=r], err, ident))
}

/// Detects RAG/vector retrieval queries missing `LIMIT` or returning > 50 context chunks.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnboundedRagRetrievalRule;

impl RequestRule for UnboundedRagRetrievalRule {
    fn id(&self) -> &'static str {
        RULE_ID_UNBOUNDED_RAG
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        let http = &request.request;
        if !has_any_route_segment(&http.normalized_route, &http.path, &AI_RAG_SEGMENTS) {
            return Vec::new();
        }

        let mut findings = Vec::new();
        for q in sorted_effective_queries(request) {
            if is_tx_control_sql(&q.sql_normalized) != TxControlKind::None {
                continue;
            }
            let facts = resolve_query_facts(q);
            let sql_lower = q.sql_normalized.to_ascii_lowercase();
            let is_select = facts.as_ref().map_or_else(
                || sql_lower.trim_start().starts_with("select "),
                |f| f.kind == StatementKind::Select,
            );
            if !is_select {
                continue;
            }
            if facts
                .as_ref()
                .is_some_and(|f| all_tables_ignored(&f.tables, config))
            {
                continue;
            }

            let touches_rag_table = facts.as_ref().map_or_else(
                || RAG_TABLE_TOKENS.iter().any(|tok| sql_lower.contains(tok)),
                |f| {
                    f.tables.iter().any(|tbl| {
                        let lower = tbl.to_ascii_lowercase();
                        RAG_TABLE_TOKENS.iter().any(|tok| lower.contains(tok))
                    })
                },
            );
            let uses_pgvector = PGVECTOR_OPERATORS.iter().any(|op| sql_lower.contains(op));
            if !touches_rag_table && !uses_pgvector {
                continue;
            }

            let has_limit = facts
                .as_ref()
                .map_or_else(|| has_sql_limit_clause(&sql_lower), |f| f.has_limit);
            let (rows_read, _) = classify_query_rows(q);
            if has_limit && rows_read <= RAG_MAX_ROWS_LIMIT {
                continue;
            }

            findings.push(build_finding(FindingInput {
                capture_id: http.capture_id.clone(),
                rule_id: RULE_ID_UNBOUNDED_RAG,
                class: RuleClass::High,
                route: http.normalized_route.clone(),
                sql_fingerprint: q.sql_fingerprint.clone(),
                attribution: Some(q.attribution),
                summary: format!(
                    "Unbounded RAG retrieval on `{}` ({})",
                    http.normalized_route,
                    if !has_limit {
                        "missing LIMIT".to_owned()
                    } else {
                        format!("{rows_read} chunks > {RAG_MAX_ROWS_LIMIT}")
                    }
                ),
                why: "Retrieving unbounded embeddings or excessive document chunks bloats LLM context windows, increases latency, and spikes token costs.".to_owned(),
                fix_direction: "Enforce a strict `LIMIT` (e.g., `LIMIT 5..20`) and distance threshold before stuffing retrieved chunks into prompts.".to_owned(),
                evidence: json!({
                    "request_id": http.id,
                    "query_id": q.id,
                    "has_limit": has_limit,
                    "rows_read": rows_read,
                    "uses_pgvector": uses_pgvector,
                    "sql_normalized": q.sql_normalized,
                }),
                first_seen_ts_ms: q.start_ts_ms,
                last_seen_ts_ms: q.end_ts_ms,
            }));
        }

        findings
    }
}

fn has_sql_limit_clause(sql_lower: &str) -> bool {
    sql_lower
        .split_whitespace()
        .any(|tok| tok.trim_end_matches(';') == "limit")
}

/// Detects `POST` LLM generation endpoints succeeding without response rate-limit headers.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnthrottledLlmEndpointRule;

impl RequestRule for UnthrottledLlmEndpointRule {
    fn id(&self) -> &'static str {
        RULE_ID_UNTHROTTLED_LLM
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let http = &request.request;
        if !http.method.eq_ignore_ascii_case("POST") || !is_2xx(http.status) {
            return Vec::new();
        }
        if !has_any_route_segment(&http.normalized_route, &http.path, &LLM_GEN_SEGMENTS) {
            return Vec::new();
        }
        if RATE_LIMIT_HEADERS
            .iter()
            .any(|hdr| has_non_empty_header(&http.response_headers, hdr))
        {
            return Vec::new();
        }

        let has_auth = AUTH_HEADERS
            .iter()
            .any(|hdr| has_non_empty_header(&http.request_headers, hdr));

        vec![build_finding(FindingInput {
            capture_id: http.capture_id.clone(),
            rule_id: RULE_ID_UNTHROTTLED_LLM,
            class: RuleClass::High,
            route: http.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Unthrottled LLM endpoint `POST {}` lacks rate-limit headers",
                http.normalized_route
            ),
            why: "Exposing paid LLM generation endpoints without response rate-limit enforcement risks runaway token bills and denial-of-wallet abuse.".to_owned(),
            fix_direction: "Apply token-bucket / sliding-window rate limiting and emit standard `RateLimit-*` or `X-RateLimit-*` headers.".to_owned(),
            evidence: json!({
                "request_id": http.id,
                "http_status": http.status,
                "has_auth": has_auth,
            }),
            first_seen_ts_ms: http.start_ts_ms,
            last_seen_ts_ms: http.end_ts_ms,
        })]
    }
}

fn has_human_approval(request: &RequestView) -> bool {
    ["x-human-approved", "x-confirm-action"].iter().any(|hdr| {
        header_value(&request.request.request_headers, hdr).is_some_and(|val| {
            !matches!(
                val.to_ascii_lowercase().as_str(),
                "false" | "0" | "no" | "denied"
            )
        })
    })
}

#[cfg(test)]
mod tests;
