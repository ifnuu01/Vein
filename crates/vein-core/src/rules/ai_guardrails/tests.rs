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
