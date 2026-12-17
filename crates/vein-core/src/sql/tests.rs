use super::*;

#[test]
fn cache_hit_preserves_distinct_literal_sensitive_facts_for_offset_like_and_predicates() {
    let analyzer = SqlAnalyzer::new();

    // 1. OFFSET 10 then OFFSET 5000 (identical normalized fingerprint).
    let a1 = analyzer.analyze("SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 10");
    let a2 = analyzer.analyze("SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 5000");
    let a3 = analyzer.analyze("SELECT id FROM orders ORDER BY id LIMIT $1 OFFSET $2");
    assert_eq!(a1.sql_fingerprint, a2.sql_fingerprint);
    assert_eq!(a1.sql_fingerprint, a3.sql_fingerprint);
    assert_eq!(a1.facts.as_ref().and_then(|f| f.offset_value), Some(10));
    assert_eq!(a2.facts.as_ref().and_then(|f| f.offset_value), Some(5000));
    assert_eq!(a3.facts.as_ref().and_then(|f| f.offset_value), None);

    // 2. LIKE 'foo%' then LIKE '%foo' (identical normalized fingerprint).
    let l1 = analyzer.analyze("SELECT id FROM users WHERE name LIKE 'foo%'");
    let l2 = analyzer.analyze("SELECT id FROM users WHERE name LIKE '%foo'");
    let l3 = analyzer.analyze("SELECT id FROM users WHERE name LIKE $1");
    assert_eq!(l1.sql_fingerprint, l2.sql_fingerprint);
    assert_eq!(l1.sql_fingerprint, l3.sql_fingerprint);
    assert!(!l1.facts.as_ref().unwrap().has_leading_wildcard_like);
    assert!(l2.facts.as_ref().unwrap().has_leading_wildcard_like);
    assert!(!l3.facts.as_ref().unwrap().has_leading_wildcard_like);
    assert_eq!(l3.facts.as_ref().unwrap().dynamic_literal_predicates, 0);

    // 3. WHERE id = $1 then WHERE id = 1 (and reverse order).
    let p1 = analyzer.analyze("SELECT id FROM customers WHERE id = $1");
    let p2 = analyzer.analyze("SELECT id FROM customers WHERE id = 1");
    assert_eq!(p1.sql_fingerprint, p2.sql_fingerprint);
    assert_eq!(p1.facts.as_ref().unwrap().dynamic_literal_predicates, 0);
    assert_eq!(p2.facts.as_ref().unwrap().dynamic_literal_predicates, 1);

    let p3 = analyzer.analyze("SELECT id FROM accounts WHERE email = 'a@b.com'");
    let p4 = analyzer.analyze("SELECT id FROM accounts WHERE email = $1");
    assert_eq!(p3.sql_fingerprint, p4.sql_fingerprint);
    assert_eq!(p3.facts.as_ref().unwrap().dynamic_literal_predicates, 1);
    assert_eq!(p4.facts.as_ref().unwrap().dynamic_literal_predicates, 0);

    assert_eq!(analyzer.cached_fingerprints(), 4);
}

#[test]
fn deserializes_legacy_sql_facts_json_without_new_tier2_fields() {
    let legacy_json = r#"{
        "kind": "select",
        "tables": ["orders"],
        "write_tables": [],
        "has_where": true,
        "has_limit": true,
        "insert_columns": [],
        "ddl_kind": null,
        "where_columns": ["company_id"],
        "has_ctes": false
    }"#;

    let facts: SqlFacts =
        serde_json::from_str(legacy_json).expect("legacy SqlFacts JSON must parse");
    assert_eq!(facts.kind, StatementKind::Select);
    assert_eq!(facts.tables, vec!["orders"]);
    assert!(!facts.has_wildcard_projection);
    assert_eq!(facts.offset_value, None);
    assert!(!facts.has_leading_wildcard_like);
    assert!(!facts.has_for_update);
    assert!(!facts.has_jsonb_operator);
    assert_eq!(facts.dynamic_literal_predicates, 0);
}

#[test]
fn extracts_wildcard_projection_excluding_count_star() {
    let star = extract_sql_facts("SELECT * FROM orders WHERE id = $1").unwrap();
    assert!(star.has_wildcard_projection);

    let qual_star = extract_sql_facts(
        "SELECT o.*, c.name FROM orders o JOIN customers c ON o.customer_id = c.id",
    )
    .unwrap();
    assert!(qual_star.has_wildcard_projection);

    let cte_star = extract_sql_facts("WITH x AS (SELECT * FROM orders) SELECT id FROM x").unwrap();
    assert!(cte_star.has_wildcard_projection);

    let count_star =
        extract_sql_facts("SELECT COUNT(*) FROM orders WHERE company_id = $1").unwrap();
    assert!(!count_star.has_wildcard_projection);
}

#[test]
fn extracts_all_nine_postgres_jsonb_operators_and_for_update_locks() {
    let ops = [
        "SELECT payload->'a' FROM events WHERE id = $1",
        "SELECT payload->>'a' FROM events WHERE id = $1",
        "SELECT payload#>'{a,b}' FROM events WHERE id = $1",
        "SELECT payload#>>'{a,b}' FROM events WHERE id = $1",
        "SELECT id FROM events WHERE payload @> '{\"ok\":true}'::jsonb",
        "SELECT id FROM events WHERE '{\"ok\":true}'::jsonb <@ payload",
        "SELECT id FROM events WHERE payload ? 'ok'",
        "SELECT id FROM events WHERE payload ?& array['a','b']",
        "SELECT id FROM events WHERE payload ?| array['a','b']",
    ];
    for sql in ops {
        let facts = extract_sql_facts(sql).unwrap_or_else(|| panic!("failed to parse: {sql}"));
        assert!(
            facts.has_jsonb_operator,
            "expected has_jsonb_operator for: {sql}"
        );
    }

    let plain = extract_sql_facts("SELECT id FROM events WHERE status = 'ok'").unwrap();
    assert!(!plain.has_jsonb_operator);

    let for_update =
        extract_sql_facts("SELECT id, balance FROM wallets WHERE id = $1 FOR UPDATE").unwrap();
    assert!(for_update.has_for_update);

    let for_no_key = extract_sql_facts(
        "SELECT id, 'for no key update' FROM wallets WHERE id = $1 FOR NO KEY UPDATE SKIP LOCKED",
    )
    .unwrap();
    assert!(for_no_key.has_for_update);
    assert_eq!(for_no_key.tables, vec!["wallets"]);

    let for_share = extract_sql_facts("SELECT id FROM wallets WHERE id = $1 FOR SHARE").unwrap();
    assert!(!for_share.has_for_update);
}

#[test]
fn dynamic_literal_predicates_excludes_limit_offset_booleans_null_and_select_1() {
    let safe_select_1 = extract_sql_facts("SELECT 1").unwrap();
    assert_eq!(safe_select_1.dynamic_literal_predicates, 0);

    let safe_bool_limit = extract_sql_facts(
        "SELECT id FROM users WHERE is_active = true AND deleted_at IS NULL LIMIT 20 OFFSET 40",
    )
    .unwrap();
    assert_eq!(safe_bool_limit.dynamic_literal_predicates, 0);
    assert_eq!(safe_bool_limit.offset_value, Some(40));

    let safe_interval = extract_sql_facts(
        "SELECT id FROM sessions WHERE created_at > NOW() - INTERVAL '7 days' AND active = false",
    )
    .unwrap();
    assert_eq!(safe_interval.dynamic_literal_predicates, 0);

    let where_lit =
        extract_sql_facts("SELECT id FROM users WHERE email = 'alice@example.com' AND age >= 18")
            .unwrap();
    assert_eq!(where_lit.dynamic_literal_predicates, 2);

    let update_set =
        extract_sql_facts("UPDATE orders SET status = 'vip', retries = 3 WHERE id = $1").unwrap();
    assert_eq!(update_set.dynamic_literal_predicates, 2);

    let insert_vals = extract_sql_facts(
        "INSERT INTO audit_logs (actor, action, target_id, ok, note) VALUES ('sys', 'sync', 9001, true, NULL)",
    )
    .unwrap();
    assert_eq!(insert_vals.dynamic_literal_predicates, 3);
}

#[test]
fn mysql_dialect_extracts_backticks_limit_offset_double_quoted_literals_and_upsert() {
    let analyzer = SqlAnalyzer::new();

    let backtick = analyzer.analyze_with_dialect(
        "SELECT `id`, `name` FROM `orders` WHERE `user_id` = ?",
        SqlDialect::Mysql,
    );
    assert!(!backtick.parse_failed);
    let backtick_facts = backtick.facts.as_ref().unwrap();
    assert_eq!(backtick_facts.tables, vec!["orders"]);
    assert!(backtick_facts.has_where);
    assert!(!backtick_facts.has_limit);
    assert_eq!(backtick_facts.where_columns, vec!["user_id"]);

    let comma_limit = analyzer.analyze_with_dialect(
        "SELECT `id` FROM `orders` ORDER BY `id` LIMIT 1000, 20",
        SqlDialect::Mysql,
    );
    assert!(!comma_limit.parse_failed);
    let limit_facts = comma_limit.facts.as_ref().unwrap();
    assert!(limit_facts.has_limit);
    assert_eq!(limit_facts.offset_value, Some(1000));

    let dq_lit = analyzer.analyze_with_dialect(
        r#"SELECT * FROM users WHERE email = "alice@example.com""#,
        SqlDialect::Mysql,
    );
    assert!(!dq_lit.parse_failed);
    assert!(
        !dq_lit.sql_normalized.contains("alice@example.com"),
        "normalized SQL must redact double-quoted MySQL literals: {}",
        dq_lit.sql_normalized
    );
    assert!(dq_lit.sql_normalized.contains('?'));
    let dq_facts = dq_lit.facts.as_ref().unwrap();
    assert!(dq_facts.has_wildcard_projection);
    assert!(dq_facts.dynamic_literal_predicates >= 1);

    let upsert = analyzer.analyze_with_dialect(
        "INSERT INTO `orders` (`user_id`, `total`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `total` = VALUES(`total`)",
        SqlDialect::Mysql,
    );
    assert!(!upsert.parse_failed);
    let upsert_facts = upsert.facts.as_ref().unwrap();
    assert_eq!(upsert_facts.kind, StatementKind::Insert);
    assert_eq!(upsert_facts.write_tables, vec!["orders"]);
}
