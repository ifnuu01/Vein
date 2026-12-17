use super::*;

#[test]
fn loads_full_architecture_section_8_config() {
    let yaml = r#"
upstream:
  app: http://127.0.0.1:3000
  postgres: postgres://user@ep-xxx.neon.tech:5432/db
  tls: auto
routes:
  normalize: ["/api/orders/:id"]
client_facing:
  routes: ["/api/portal/**"]
  forbidden_fields: [vendorCost, margin, buyPrice, privateNotes, supplierId]
  match: normalized
ignore_tables: [session, sessions, _prisma_migrations, __drizzle_migrations]
tenancy:
  column: company_id
  tables: [orders, invoices, contacts]
mass_write:
  max_rows: 50
allow:
  unauthenticated_mutation: ["POST /api/login", "POST /api/webhooks/**"]
rules:
  disable: []
  duplicate_fetch: { ignore_strict_mode_pairs: false }
"#;

    let cfg = VeinConfig::from_yaml_str(yaml).unwrap();
    assert_eq!(cfg.upstream.app.as_deref(), Some("http://127.0.0.1:3000"));
    assert_eq!(cfg.upstream.tls, TlsMode::Auto);
    assert_eq!(cfg.client_facing.match_mode, FieldMatchMode::Normalized);
    assert_eq!(cfg.client_facing.forbidden_fields.len(), 5);
    assert_eq!(cfg.tenancy.column.as_deref(), Some("company_id"));
    assert_eq!(cfg.mass_write.max_rows, 50);
    assert!(!cfg.rules.duplicate_fetch.ignore_strict_mode_pairs);
}

#[test]
fn applies_default_ignore_tables_and_defaults() {
    let cfg = VeinConfig::from_yaml_str("").unwrap();
    assert_eq!(
        cfg.ignore_tables,
        vec![
            "session",
            "sessions",
            "_prisma_migrations",
            "__drizzle_migrations",
            "drizzle.__drizzle_migrations",
        ]
    );
    assert_eq!(cfg.mass_write.max_rows, 50);
    assert_eq!(cfg.limits.max_body_bytes, 64 * 1024);
    assert_eq!(cfg.upstream.tls, TlsMode::Auto);
    assert_eq!(cfg.pg.strip_channel_binding, PgStripChannelBinding::Auto);
    assert_eq!(cfg.client_facing.match_mode, FieldMatchMode::Normalized);
}

#[test]
fn parses_pg_strip_channel_binding_modes_and_rejects_invalid() {
    for (raw, expected) in [
        (
            "pg:\n  strip_channel_binding: auto\n",
            PgStripChannelBinding::Auto,
        ),
        (
            "pg:\n  strip_channel_binding: always\n",
            PgStripChannelBinding::Always,
        ),
        (
            "pg:\n  strip_channel_binding: never\n",
            PgStripChannelBinding::Never,
        ),
    ] {
        let cfg = VeinConfig::from_yaml_str(raw).unwrap();
        assert_eq!(cfg.pg.strip_channel_binding, expected);
        assert_eq!(cfg.pg.strip_channel_binding.as_str(), expected.as_str());
    }

    let err = VeinConfig::from_yaml_str("pg:\n  strip_channel_binding: invalid\n").unwrap_err();
    assert!(err.to_string().contains("strip_channel_binding"));
}

#[test]
fn parses_redis_config_defaults_and_validation() {
    let default_cfg = VeinConfig::from_yaml_str("").unwrap();
    assert!(!default_cfg.redis.enabled);
    assert_eq!(default_cfg.redis.listen, None);
    assert_eq!(default_cfg.redis.upstream, None);
    assert_eq!(
        default_cfg.redis.oversized_bytes_threshold,
        DEFAULT_REDIS_OVERSIZED_BYTES
    );

    let custom_cfg = VeinConfig::from_yaml_str(
        "redis:\n  enabled: true\n  listen: 6389\n  upstream: redis://127.0.0.1:6379/0\n  oversized_bytes_threshold: 65536\n",
    )
    .unwrap();
    assert!(custom_cfg.redis.enabled);
    assert_eq!(custom_cfg.redis.listen, Some(6389));
    assert_eq!(
        custom_cfg.redis.upstream.as_deref(),
        Some("redis://127.0.0.1:6379/0")
    );
    assert_eq!(custom_cfg.redis.oversized_bytes_threshold, 65536);

    assert!(VeinConfig::from_yaml_str("redis:\n  upstream: http://bad\n").is_err());
    assert!(VeinConfig::from_yaml_str("redis:\n  oversized_bytes_threshold: 0\n").is_err());
}

#[test]
fn rejects_unknown_top_level_and_nested_keys_with_key_and_line() {
    let yaml = "upstream:\n  app: http://127.0.0.1:3000\n  unknown_knob: true\n";
    let err = VeinConfig::from_yaml_str(yaml).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("unknown_knob"), "expected key name in: {msg}");
    assert!(msg.contains("line 3"), "expected line number in: {msg}");
}

#[test]
fn rejects_invalid_semantic_values_with_key_and_line() {
    let yaml = "mass_write:\n  max_rows: 0\n";
    let err = VeinConfig::from_yaml_str(yaml).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("mass_write.max_rows"),
        "expected key name in: {msg}"
    );
    assert!(msg.contains("line 2"), "expected line number in: {msg}");
}

#[test]
fn supports_exact_client_facing_match_mode() {
    let yaml = "client_facing:\n  match: exact\n";
    let cfg = VeinConfig::from_yaml_str(yaml).unwrap();
    assert_eq!(cfg.client_facing.match_mode, FieldMatchMode::Exact);
}

#[test]
fn validates_rules_disable_and_rejects_unknown_rule_ids() {
    let valid_yaml = "rules:\n  disable: [mass-write, app-overhead, duplicate-fetch]\n";
    let cfg = VeinConfig::from_yaml_str(valid_yaml).unwrap();
    assert_eq!(cfg.rules.disable.len(), 3);

    let invalid_yaml = "rules:\n  disable:\n    - unknown-rule-id\n";
    let err = VeinConfig::from_yaml_str(invalid_yaml).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("rules.disable"), "expected key in: {msg}");
    assert!(
        msg.contains("unknown-rule-id"),
        "expected rule id in: {msg}"
    );
    assert!(msg.contains("line 2"), "expected line number in: {msg}");
}

#[test]
fn parses_noise_toggles_with_defaults_and_rejects_unknown_noise_fields() {
    let defaults = VeinConfig::from_yaml_str("").unwrap();
    assert!(defaults.noise.hmr);
    assert!(defaults.noise.static_assets);
    assert!(defaults.noise.next_static);

    let partial = VeinConfig::from_yaml_str("noise:\n  hmr: false\n").unwrap();
    assert!(!partial.noise.hmr);
    assert!(partial.noise.static_assets);
    assert!(partial.noise.next_static);

    let all_false = VeinConfig::from_yaml_str(
        "noise:\n  hmr: false\n  static_assets: false\n  next_static: false\n",
    )
    .unwrap();
    assert!(!all_false.noise.hmr);
    assert!(!all_false.noise.static_assets);
    assert!(!all_false.noise.next_static);

    let unknown = VeinConfig::from_yaml_str("noise:\n  custom_toggle: false\n").unwrap_err();
    let msg = unknown.to_string();
    assert!(msg.contains("custom_toggle"), "expected key in: {msg}");
    assert!(msg.contains("line 2"), "expected line number in: {msg}");
}

#[test]
fn parses_and_validates_new_allow_and_rule_toggle_fields_backward_compatibly() {
    let legacy =
        VeinConfig::from_yaml_str("allow:\n  unauthenticated_mutation: [\"POST /api/login\"]\n")
            .unwrap();
    assert!(legacy.allow.unauthenticated_admin.is_empty());
    assert!(legacy.allow.missing_idempotency.is_empty());
    assert!(legacy.rules.enable.is_empty());
    assert!(legacy.rules.packs.is_empty());
    assert!(!legacy.rules.strict);

    let full = VeinConfig::from_yaml_str(
        r#"
allow:
  unauthenticated_admin: ["GET /admin/health"]
  missing_idempotency: ["POST /api/orders/preview"]
rules:
  enable: [missing-idempotency-key]
  packs: [security, pg, ai-agentic, ALL]
  strict: true
"#,
    )
    .unwrap();
    assert_eq!(full.allow.unauthenticated_admin, vec!["GET /admin/health"]);
    assert_eq!(
        full.allow.missing_idempotency,
        vec!["POST /api/orders/preview"]
    );
    assert_eq!(full.rules.enable, vec!["missing-idempotency-key"]);
    assert_eq!(full.rules.packs.len(), 4);
    assert!(full.rules.strict);

    let bad_enable = VeinConfig::from_yaml_str("rules:\n  enable: [not-a-rule]\n").unwrap_err();
    assert!(bad_enable.to_string().contains("rules.enable"));

    let bad_pack = VeinConfig::from_yaml_str("rules:\n  packs: [bogus-pack]\n").unwrap_err();
    assert!(bad_pack.to_string().contains("rules.packs"));
}

#[test]
fn parses_budgets_config_backward_compatibly_and_rejects_unknown_keys() {
    let legacy = VeinConfig::from_yaml_str("upstream:\n  app: http://127.0.0.1:3000\n").unwrap();
    assert_eq!(legacy.budgets, BudgetsConfig::default());
    assert!(legacy.budgets.fail_on.is_none());
    assert!(legacy.budgets.routes.is_empty());

    let yaml = r#"
budgets:
  fail_on: high
  routes:
    "POST /api/orders":
      max_sql: 5
      max_db_ms: 80
      max_duration_ms: 250
    "GET /api/health":
      max_sql: 0
"#;
    let cfg = VeinConfig::from_yaml_str(yaml).unwrap();
    assert_eq!(cfg.budgets.fail_on, Some(RuleClass::High));
    assert_eq!(cfg.budgets.routes.len(), 2);
    let orders = &cfg.budgets.routes["POST /api/orders"];
    assert_eq!(orders.max_sql, Some(5));
    assert_eq!(orders.max_db_ms, Some(80));
    assert_eq!(orders.max_duration_ms, Some(250));
    assert_eq!(cfg.budgets.routes["GET /api/health"].max_sql, Some(0));

    let bad_key = VeinConfig::from_yaml_str(
        "budgets:\n  routes:\n    \"GET /api/test\":\n      max_latency: 10\n",
    )
    .unwrap_err();
    assert!(bad_key.to_string().contains("max_latency"));
    assert!(bad_key.to_string().contains("line 4"));

    let empty_route =
        VeinConfig::from_yaml_str("budgets:\n  routes:\n    \"  \":\n      max_sql: 1\n")
            .unwrap_err();
    assert!(empty_route.to_string().contains("budgets.routes"));
}

#[test]
fn parses_and_validates_mysql_config_backward_compatibly() {
    let legacy = VeinConfig::from_yaml_str("upstream:\n  app: http://127.0.0.1:3000\n").unwrap();
    assert_eq!(legacy.mysql, MysqlConfig::default());
    assert!(!legacy.mysql.enabled);
    assert_eq!(legacy.mysql.listen, None);
    assert_eq!(legacy.mysql.upstream, None);

    let mysql_cfg = VeinConfig::from_yaml_str(
        "mysql:\n  enabled: true\n  listen: 3308\n  upstream: mysql://root:pw@127.0.0.1:3306/app\n",
    )
    .unwrap();
    assert!(mysql_cfg.mysql.enabled);
    assert_eq!(mysql_cfg.mysql.listen, Some(3308));
    assert_eq!(
        mysql_cfg.mysql.upstream.as_deref(),
        Some("mysql://root:pw@127.0.0.1:3306/app")
    );

    let mariadb_cfg =
        VeinConfig::from_yaml_str("mysql:\n  upstream: mariadb://127.0.0.1:3306/app\n").unwrap();
    assert_eq!(
        mariadb_cfg.mysql.upstream.as_deref(),
        Some("mariadb://127.0.0.1:3306/app")
    );

    let bad_scheme =
        VeinConfig::from_yaml_str("mysql:\n  upstream: postgres://127.0.0.1:5432/app\n")
            .unwrap_err();
    assert!(bad_scheme.to_string().contains("mysql.upstream"));
}
