//! AI Agent & LLM Guardrails (OWASP LLM Top 10 / ASI):
//! - `excessive-agency-unscoped-write` (Critical)
//! - `agent-pii-context-exfiltration` (Critical)
//! - `ai-generated-raw-sql-risk` (Critical)

use super::RequestRule;
use super::common::{
    FindingInput, TxControlKind, all_tables_ignored, build_finding, has_any_route_segment,
    header_value, is_non_ignored_read_query, is_non_ignored_write_query, is_tx_control_sql,
    json_key_path_matches_any, non_ignored_write_tables, normalize_table_name, resolve_query_facts,
    sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RedactionPattern, RedactionTarget, RuleClass};
use crate::sql::StatementKind;
use crate::view::RequestView;
use serde_json::json;
use std::collections::BTreeSet;

pub const RULE_ID_EXCESSIVE_AGENCY: &str = "excessive-agency-unscoped-write";
pub const RULE_ID_AGENT_PII_EXFIL: &str = "agent-pii-context-exfiltration";
pub const RULE_ID_RAW_SQL_RISK: &str = "ai-generated-raw-sql-risk";

const AGENT_TOOL_SEGMENTS: [&str; 5] = ["agent", "agents", "mcp", "tools", "tool-call"];
const AI_CONTEXT_SEGMENTS: [&str; 6] =
    ["chat", "agent", "agents", "rag", "completions", "assistant"];
const AI_SQL_SEGMENTS: [&str; 5] = ["agent", "agents", "ai", "nl2sql", "sql-agent"];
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
