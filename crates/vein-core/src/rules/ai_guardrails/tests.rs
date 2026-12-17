use super::*;
use crate::event::{HttpEvent, IngestMeta, QueryEvent, RedactionReport, TxState};
use crate::view::RequestAggregates;

fn mk_q(id: &str, sql: &str, params: usize, parse_failed: bool, tag: &str) -> QueryEvent {
    QueryEvent {
        id: id.to_owned(),
        capture_id: None,
        connection_id: "c1".to_owned(),
        request_id: Some("r1".to_owned()),
        attribution: Attribution::Exact,
        sql_normalized: sql.to_owned(),
        sql_fingerprint: format!("fp-{id}"),
        param_count: params,
        param_types: None,
        params_redacted: Vec::new(),
        command_tag: Some(tag.to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed,
        start_ts_ms: 105,
        end_ts_ms: 115,
        duration_ms: 10,
        traceparent: None,
        meta: IngestMeta::default(),
    }
}

fn mk_req(
    path: &str,
    hdrs: Vec<(&str, &str)>,
    resp_keys: Vec<&str>,
    queries: Vec<QueryEvent>,
) -> RequestView {
    RequestView {
        request: HttpEvent {
            id: "r1".to_owned(),
            capture_id: None,
            method: "POST".to_owned(),
            path: path.to_owned(),
            normalized_route: path.to_owned(),
            query_string: None,
            status: 200,
            start_ts_ms: 100,
            end_ts_ms: 150,
            duration_ms: 50,
            request_headers: hdrs
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            response_headers: Vec::new(),
            request_body: None,
            response_body: None,
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta {
                json_key_paths: resp_keys.into_iter().map(ToOwned::to_owned).collect(),
                redaction_report: RedactionReport::new(),
                ..IngestMeta::default()
            },
            traceparent: None,
        },
        queries,
        twin: None,
        deduplicated_query_ids: BTreeSet::new(),
        aggregates: RequestAggregates::default(),
    }
}

#[test]
fn excessive_agency_flags_unscoped_write_ddl_and_three_table_fanout() {
    let cfg = VeinConfig::default();
    let unscoped = mk_req(
        "/api/mcp/tools",
        vec![],
        vec![],
        vec![mk_q("q1", "DELETE FROM invoices", 0, false, "DELETE 5")],
    );
    assert_eq!(ExcessiveAgencyRule.check(&unscoped, &cfg).len(), 1);

    let ddl = mk_req(
        "/api/agent/run",
        vec![],
        vec![],
        vec![mk_q("q2", "DROP TABLE invoices", 0, false, "DROP TABLE")],
    );
    assert_eq!(ExcessiveAgencyRule.check(&ddl, &cfg).len(), 1);

    let three_tables = mk_req(
        "/api/tool-call",
        vec![],
        vec![],
        vec![
            mk_q(
                "q1",
                "INSERT INTO orders (id) VALUES ($1)",
                1,
                false,
                "INSERT 0 1",
            ),
            mk_q(
                "q2",
                "INSERT INTO invoices (id) VALUES ($1)",
                1,
                false,
                "INSERT 0 1",
            ),
            mk_q(
                "q3",
                "INSERT INTO payments (id) VALUES ($1)",
                1,
                false,
                "INSERT 0 1",
            ),
        ],
    );
    assert_eq!(ExcessiveAgencyRule.check(&three_tables, &cfg).len(), 1);
}

#[test]
fn excessive_agency_respects_human_approval_and_ignore_tables() {
    let cfg = VeinConfig::default();
    let approved = mk_req(
        "/api/mcp/tools",
        vec![("X-Human-Approved", "true")],
        vec![],
        vec![mk_q("q1", "DELETE FROM invoices", 0, false, "DELETE 5")],
    );
    assert!(ExcessiveAgencyRule.check(&approved, &cfg).is_empty());

    let ignored = mk_req(
        "/api/agent/run",
        vec![],
        vec![],
        vec![mk_q("q1", "DELETE FROM sessions", 0, false, "DELETE 1")],
    );
    assert!(ExcessiveAgencyRule.check(&ignored, &cfg).is_empty());
}

#[test]
fn agent_pii_exfil_flags_db_read_with_pii_response() {
    let cfg = VeinConfig::default();
    let tp = mk_req(
        "/api/rag/query",
        vec![],
        vec!["answer", "sources[].email", "sources[].ssn"],
        vec![mk_q(
            "q1",
            "SELECT email, ssn FROM customers WHERE id = $1",
            1,
            false,
            "SELECT 1",
        )],
    );
    assert_eq!(AgentPiiExfilRule.check(&tp, &cfg).len(), 1);
}

#[test]
fn agent_pii_exfil_skips_clean_rag_or_no_db_reads() {
    let cfg = VeinConfig::default();
    let clean = mk_req(
        "/api/rag/query",
        vec![],
        vec!["answer", "sources[].title"],
        vec![mk_q(
            "q1",
            "SELECT title FROM docs WHERE id = $1",
            1,
            false,
            "SELECT 1",
        )],
    );
    assert!(AgentPiiExfilRule.check(&clean, &cfg).is_empty());

    let no_db = mk_req("/api/chat", vec![], vec!["email"], Vec::new());
    assert!(AgentPiiExfilRule.check(&no_db, &cfg).is_empty());
}

#[test]
fn ai_raw_sql_risk_flags_parse_failed_and_unparameterized_writes() {
    let cfg = VeinConfig::default();
    let unparam = mk_req(
        "/api/nl2sql/exec",
        vec![],
        vec![],
        vec![mk_q(
            "q1",
            "INSERT INTO logs VALUES ('x')",
            0,
            false,
            "INSERT 0 1",
        )],
    );
    assert_eq!(AiRawSqlRiskRule.check(&unparam, &cfg).len(), 1);

    let parse_err = mk_req(
        "/api/sql-agent",
        vec![],
        vec![],
        vec![mk_q("q2", "BAD SQL ???", 0, true, "")],
    );
    assert_eq!(AiRawSqlRiskRule.check(&parse_err, &cfg).len(), 1);
}

#[test]
fn ai_raw_sql_risk_allows_parameterized_writes_and_parsed_selects() {
    let cfg = VeinConfig::default();
    let safe_sel = mk_req(
        "/api/nl2sql/exec",
        vec![],
        vec![],
        vec![mk_q(
            "q1",
            "SELECT id FROM products LIMIT 10",
            0,
            false,
            "SELECT 10",
        )],
    );
    assert!(AiRawSqlRiskRule.check(&safe_sel, &cfg).is_empty());

    let param_write = mk_req(
        "/api/ai/run",
        vec![],
        vec![],
        vec![mk_q(
            "q2",
            "INSERT INTO logs (msg) VALUES ($1)",
            1,
            false,
            "INSERT 0 1",
        )],
    );
    assert!(AiRawSqlRiskRule.check(&param_write, &cfg).is_empty());
}

#[test]
fn agent_tool_loop_runaway_flags_errors_or_identical_payloads_and_allows_distinct_ok() {
    use crate::view::{TwinMetadata, TwinRole};
    use std::collections::{BTreeMap, BTreeSet};

    let cfg = VeinConfig::default();
    let mk_tool_rv = |id: &str, status: u16, qs: Option<&str>, body_bytes: u64, ts: i64| {
        let mut rv = mk_req("/api/mcp/tools", vec![], vec![], Vec::new());
        rv.request.id = id.to_owned();
        rv.request.status = status;
        rv.request.query_string = qs.map(ToOwned::to_owned);
        rv.request.request_meta.body_bytes = body_bytes;
        rv.request.start_ts_ms = ts;
        rv.request.end_ts_ms = ts + 20;
        rv
    };

    // 6 calls in 3s with 4 errors -> triggers
    let err_loop: Vec<_> = (0..6)
        .map(|i| {
            let status = if i < 4 { 500 } else { 200 };
            mk_tool_rv(
                &format!("e{i}"),
                status,
                Some(&format!("q={i}")),
                100 + i as u64,
                1_000 + i * 500,
            )
        })
        .collect();
    let w_err = WindowView {
        window_start_ms: 0,
        window_end_ms: 30_000,
        requests: err_loop,
        queries: Vec::new(),
        connection_states: Vec::new(),
        twin_links: Vec::new(),
        deduplicated_query_ids: BTreeSet::new(),
        attribution_details: BTreeMap::new(),
    };
    let findings = AgentToolLoopRunawayRule.check(&w_err, &cfg);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, RULE_ID_TOOL_LOOP_RUNAWAY);
    assert_eq!(findings[0].class, RuleClass::Critical);

    // 6 identical payload 200 OK calls -> triggers
    let ident_loop: Vec<_> = (0..6)
        .map(|i| {
            mk_tool_rv(
                &format!("id{i}"),
                200,
                Some("tool=lookup"),
                64,
                1_000 + i * 400,
            )
        })
        .collect();
    let w_ident = WindowView {
        window_start_ms: 0,
        window_end_ms: 30_000,
        requests: ident_loop,
        queries: Vec::new(),
        connection_states: Vec::new(),
        twin_links: Vec::new(),
        deduplicated_query_ids: BTreeSet::new(),
        attribution_details: BTreeMap::new(),
    };
    assert_eq!(AgentToolLoopRunawayRule.check(&w_ident, &cfg).len(), 1);

    // 6 distinct payload 200 OK calls -> safe
    let distinct_ok: Vec<_> = (0..6)
        .map(|i| {
            mk_tool_rv(
                &format!("ok{i}"),
                200,
                Some(&format!("q={i}")),
                50 + i as u64,
                1_000 + i * 400,
            )
        })
        .collect();
    let w_ok = WindowView {
        window_start_ms: 0,
        window_end_ms: 30_000,
        requests: distinct_ok,
        queries: Vec::new(),
        connection_states: Vec::new(),
        twin_links: Vec::new(),
        deduplicated_query_ids: BTreeSet::new(),
        attribution_details: BTreeMap::new(),
    };
    assert!(AgentToolLoopRunawayRule.check(&w_ok, &cfg).is_empty());

    // Spread over 20s or secondary twins -> safe
    let mut spread: Vec<_> = (0..6)
        .map(|i| mk_tool_rv(&format!("sp{i}"), 500, Some("same"), 64, 1_000 + i * 4_000))
        .collect();
    spread[0].twin = Some(TwinMetadata {
        group_id: "g".to_owned(),
        role: TwinRole::Secondary,
        peer_request_id: "p".to_owned(),
        delta_ms: 10,
    });
    let w_spread = WindowView {
        window_start_ms: 0,
        window_end_ms: 40_000,
        requests: spread,
        queries: Vec::new(),
        connection_states: Vec::new(),
        twin_links: Vec::new(),
        deduplicated_query_ids: BTreeSet::new(),
        attribution_details: BTreeMap::new(),
    };
    assert!(AgentToolLoopRunawayRule.check(&w_spread, &cfg).is_empty());
}

#[test]
fn unbounded_rag_retrieval_flags_missing_limit_or_excess_chunks_and_allows_bounded() {
    let cfg = VeinConfig::default();

    let no_limit = mk_req(
        "/api/rag/query",
        vec![],
        vec![],
        vec![mk_q(
            "q1",
            "SELECT content FROM document_chunks ORDER BY embedding <-> $1",
            1,
            false,
            "SELECT 12",
        )],
    );
    let f1 = UnboundedRagRetrievalRule.check(&no_limit, &cfg);
    assert_eq!(f1.len(), 1);
    assert_eq!(f1[0].rule_id, RULE_ID_UNBOUNDED_RAG);
    assert_eq!(f1[0].class, RuleClass::High);

    let too_many = mk_req(
        "/api/chat",
        vec![],
        vec![],
        vec![mk_q(
            "q2",
            "SELECT content FROM knowledge_chunks LIMIT 200",
            0,
            false,
            "SELECT 120",
        )],
    );
    assert_eq!(UnboundedRagRetrievalRule.check(&too_many, &cfg).len(), 1);

    let bounded = mk_req(
        "/api/rag/query",
        vec![],
        vec![],
        vec![mk_q(
            "q3",
            "SELECT content FROM document_chunks ORDER BY embedding <-> $1 LIMIT 10",
            1,
            false,
            "SELECT 10",
        )],
    );
    assert!(UnboundedRagRetrievalRule.check(&bounded, &cfg).is_empty());

    let non_ai = mk_req(
        "/api/orders",
        vec![],
        vec![],
        vec![mk_q(
            "q4",
            "SELECT id FROM document_chunks",
            0,
            false,
            "SELECT 80",
        )],
    );
    assert!(UnboundedRagRetrievalRule.check(&non_ai, &cfg).is_empty());
}

#[test]
fn unthrottled_llm_endpoint_flags_missing_ratelimit_headers_and_allows_throttled() {
    let cfg = VeinConfig::default();

    let mut unthrottled = mk_req("/api/chat", vec![], vec![], Vec::new());
    unthrottled.request.method = "POST".to_owned();
    unthrottled.request.status = 200;
    let f = UnthrottledLlmEndpointRule.check(&unthrottled, &cfg);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, RULE_ID_UNTHROTTLED_LLM);
    assert_eq!(f[0].class, RuleClass::High);
    assert_eq!(f[0].evidence["has_auth"], false);

    let mut throttled = unthrottled.clone();
    throttled.request.response_headers =
        vec![("X-RateLimit-Remaining".to_owned(), "19".to_owned())];
    assert!(
        UnthrottledLlmEndpointRule
            .check(&throttled, &cfg)
            .is_empty()
    );

    let mut get_req = unthrottled.clone();
    get_req.request.method = "GET".to_owned();
    assert!(UnthrottledLlmEndpointRule.check(&get_req, &cfg).is_empty());

    let mut status_429 = unthrottled.clone();
    status_429.request.status = 429;
    assert!(
        UnthrottledLlmEndpointRule
            .check(&status_429, &cfg)
            .is_empty()
    );

    let mut non_llm = unthrottled;
    non_llm.request.path = "/api/orders".to_owned();
    non_llm.request.normalized_route = "/api/orders".to_owned();
    assert!(UnthrottledLlmEndpointRule.check(&non_llm, &cfg).is_empty());
}
