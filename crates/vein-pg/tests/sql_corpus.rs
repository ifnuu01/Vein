//! SQL corpus verification test suite (110+ real PostgreSQL queries).
//!
//! Covers Drizzle ORM, Prisma ORM, CTEs (including writable `UPDATE ... RETURNING`),
//! hand-written PostgreSQL SQL, DDL statements, malformed queries, sqlcommenter
//! extraction, and per-fingerprint AST fact caching.

use vein_core::sql::{
    DdlKind, SqlAnalyzer, StatementKind, compute_params_hmac, extract_insert_literals,
    extract_sqlcommenter, fingerprint_sql,
};

struct CorpusCase {
    name: &'static str,
    sql: &'static str,
    kind: StatementKind,
    tables: &'static [&'static str],
    has_where: bool,
    has_limit: bool,
    insert_columns: &'static [&'static str],
    ddl_kind: Option<DdlKind>,
}

fn corpus() -> Vec<CorpusCase> {
    vec![
        // --- Drizzle ORM queries (1..=25) ---
        CorpusCase {
            name: "drizzle_select_by_id",
            sql: r#"select "id", "email", "company_id" from "users" where "users"."id" = $1 limit $2"#,
            kind: StatementKind::Select,
            tables: &["users"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_select_in_list",
            sql: r#"select "id", "total" from "orders" where "orders"."id" in ($1, $2, $3)"#,
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_select_left_join",
            sql: r#"select "orders"."id", "customers"."name" from "orders" left join "customers" on "orders"."customer_id" = "customers"."id" where "orders"."company_id" = $1 order by "orders"."created_at" desc limit $2 offset $3"#,
            kind: StatementKind::Select,
            tables: &["orders", "customers"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_select_unbounded",
            sql: r#"select "id", "sku", "price" from "products""#,
            kind: StatementKind::Select,
            tables: &["products"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_insert_returning",
            sql: r#"insert into "orders" ("company_id", "customer_id", "total", "status") values ($1, $2, $3, $4) returning "id", "created_at""#,
            kind: StatementKind::Insert,
            tables: &["orders"],
            has_where: false,
            has_limit: false,
            insert_columns: &["company_id", "customer_id", "total", "status"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_insert_on_conflict_do_update",
            sql: r#"insert into "inventory" ("company_id", "sku", "qty") values ($1, $2, $3) on conflict ("company_id", "sku") do update set "qty" = excluded."qty" returning "id""#,
            kind: StatementKind::Insert,
            tables: &["inventory"],
            has_where: false,
            has_limit: false,
            insert_columns: &["company_id", "sku", "qty"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_insert_on_conflict_do_nothing",
            sql: r#"insert into "webhook_events" ("event_id", "payload") values ($1, $2) on conflict do nothing"#,
            kind: StatementKind::Insert,
            tables: &["webhook_events"],
            has_where: false,
            has_limit: false,
            insert_columns: &["event_id", "payload"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_update_with_where",
            sql: r#"update "orders" set "status" = $1, "updated_at" = now() where ("orders"."id" = $2 and "orders"."company_id" = $3) returning "id""#,
            kind: StatementKind::Update,
            tables: &["orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_update_without_where",
            sql: r#"update "orders" set "status" = $1"#,
            kind: StatementKind::Update,
            tables: &["orders"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_delete_with_where",
            sql: r#"delete from "sessions" where "sessions"."expires_at" < $1"#,
            kind: StatementKind::Delete,
            tables: &["sessions"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_delete_without_where",
            sql: r#"delete from "draft_quotes""#,
            kind: StatementKind::Delete,
            tables: &["draft_quotes"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_migrations_schema_qualified",
            sql: r#"select id, hash, created_at from "drizzle"."__drizzle_migrations" order by created_at desc limit 1"#,
            kind: StatementKind::Select,
            tables: &["drizzle.__drizzle_migrations"],
            has_where: false,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_insert_migrations",
            sql: r#"insert into "drizzle"."__drizzle_migrations" ("hash", "created_at") values ($1, $2)"#,
            kind: StatementKind::Insert,
            tables: &["drizzle.__drizzle_migrations"],
            has_where: false,
            has_limit: false,
            insert_columns: &["hash", "created_at"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_public_schema_stripped",
            sql: r#"select "id" from "public"."invoices" where "company_id" = $1"#,
            kind: StatementKind::Select,
            tables: &["invoices"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_count_aggregate",
            sql: r#"select count(*) from "orders" where "orders"."company_id" = $1"#,
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_inner_join_three_tables",
            sql: r#"select "orders"."id", "order_items"."qty", "products"."name" from "orders" inner join "order_items" on "orders"."id" = "order_items"."order_id" inner join "products" on "order_items"."product_id" = "products"."id" where "orders"."company_id" = $1 limit 50"#,
            kind: StatementKind::Select,
            tables: &["orders", "order_items", "products"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_jsonb_contains",
            sql: r#"select "id" from "contacts" where "contacts"."tags" @> $1::jsonb and "contacts"."company_id" = $2"#,
            kind: StatementKind::Select,
            tables: &["contacts"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_ilike_search",
            sql: r#"select "id", "name" from "contacts" where "contacts"."name" ilike $1 and "contacts"."company_id" = $2 limit 25"#,
            kind: StatementKind::Select,
            tables: &["contacts"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_is_null_filter",
            sql: r#"select "id" from "invoices" where "invoices"."deleted_at" is null and "invoices"."company_id" = $1"#,
            kind: StatementKind::Select,
            tables: &["invoices"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_between_dates",
            sql: r#"select "id", "total" from "invoices" where "invoices"."issued_at" between $1 and $2"#,
            kind: StatementKind::Select,
            tables: &["invoices"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_multi_row_insert",
            sql: r#"insert into "order_items" ("order_id", "sku", "qty") values ($1, $2, $3), ($4, $5, $6) returning "id""#,
            kind: StatementKind::Insert,
            tables: &["order_items"],
            has_where: false,
            has_limit: false,
            insert_columns: &["order_id", "sku", "qty"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_select_for_update",
            sql: r#"select "id", "balance" from "wallets" where "id" = $1 for update"#,
            kind: StatementKind::Select,
            tables: &["wallets"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_select_for_update_skip_locked",
            sql: r#"select "id", "payload" from "jobs" where "status" = $1 order by "run_at" asc limit 1 for update skip locked"#,
            kind: StatementKind::Select,
            tables: &["jobs"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_group_by_having",
            sql: r#"select "company_id", sum("total") from "orders" where "status" = $1 group by "company_id" having sum("total") > $2"#,
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "drizzle_distinct_on",
            sql: r#"select distinct on ("customer_id") "id", "customer_id", "created_at" from "orders" order by "customer_id", "created_at" desc"#,
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        // --- Prisma ORM queries (26..=45) ---
        CorpusCase {
            name: "prisma_find_unique",
            sql: r#"SELECT "public"."User"."id", "public"."User"."email", "public"."User"."name" FROM "public"."User" WHERE ("public"."User"."id" = $1 AND 1=1) LIMIT $2 OFFSET $3"#,
            kind: StatementKind::Select,
            tables: &["User"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_find_many_offset_no_limit",
            sql: r#"SELECT "public"."Order"."id", "public"."Order"."companyId", "public"."Order"."total" FROM "public"."Order" WHERE "public"."Order"."companyId" = $1 OFFSET $2"#,
            kind: StatementKind::Select,
            tables: &["Order"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_find_many_in_list",
            sql: r#"SELECT "public"."OrderItem"."id", "public"."OrderItem"."orderId" FROM "public"."OrderItem" WHERE "public"."OrderItem"."orderId" IN ($1,$2,$3,$4) OFFSET $5"#,
            kind: StatementKind::Select,
            tables: &["OrderItem"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_create_returning",
            sql: r#"INSERT INTO "public"."Order" ("id","companyId","customerId","total") VALUES ($1,$2,$3,$4) RETURNING "public"."Order"."id""#,
            kind: StatementKind::Insert,
            tables: &["Order"],
            has_where: false,
            has_limit: false,
            insert_columns: &["id", "companyId", "customerId", "total"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_update_many",
            sql: r#"UPDATE "public"."Invoice" SET "status" = $1, "updatedAt" = $2 WHERE "public"."Invoice"."companyId" = $3"#,
            kind: StatementKind::Update,
            tables: &["Invoice"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_delete_many_unfiltered",
            sql: r#"DELETE FROM "public"."TempUpload""#,
            kind: StatementKind::Delete,
            tables: &["TempUpload"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_delete_by_pk",
            sql: r#"DELETE FROM "public"."Session" WHERE ("public"."Session"."id" = $1 AND 1=1)"#,
            kind: StatementKind::Delete,
            tables: &["Session"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_migrations_table",
            sql: r#"SELECT "id", "checksum", "finished_at" FROM "public"."_prisma_migrations" ORDER BY "started_at" ASC"#,
            kind: StatementKind::Select,
            tables: &["_prisma_migrations"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_relation_subquery_in",
            sql: r#"SELECT "public"."Order"."id" FROM "public"."Order" WHERE "public"."Order"."customerId" IN (SELECT "t0"."id" FROM "public"."Customer" AS "t0" WHERE ("t0"."tier" = $1 AND "t0"."id" IS NOT NULL)) LIMIT $2 OFFSET $3"#,
            kind: StatementKind::Select,
            tables: &["Order", "Customer"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_aggregate_count_subquery",
            sql: r#"SELECT COUNT(*) FROM (SELECT "public"."Order"."id" FROM "public"."Order" WHERE "public"."Order"."companyId" = $1 OFFSET $2) AS "sub""#,
            kind: StatementKind::Select,
            tables: &["Order"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_upsert_on_conflict",
            sql: r#"INSERT INTO "public"."Setting" ("key","value") VALUES ($1,$2) ON CONFLICT ("key") DO UPDATE SET "value" = EXCLUDED."value" RETURNING "public"."Setting"."key""#,
            kind: StatementKind::Insert,
            tables: &["Setting"],
            has_where: false,
            has_limit: false,
            insert_columns: &["key", "value"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_exists_filter",
            sql: r#"SELECT "public"."User"."id" FROM "public"."User" WHERE EXISTS (SELECT 1 FROM "public"."Order" WHERE "public"."Order"."userId" = "public"."User"."id") LIMIT 20"#,
            kind: StatementKind::Select,
            tables: &["User", "Order"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_join_lateral_alias",
            sql: r#"SELECT "t1"."id", "t2"."total" FROM "public"."Customer" AS "t1" INNER JOIN "public"."Order" AS "t2" ON "t1"."id" = "t2"."customerId" WHERE "t1"."companyId" = $1 LIMIT 10"#,
            kind: StatementKind::Select,
            tables: &["Customer", "Order"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_non_public_schema",
            sql: r#"SELECT "billing"."Invoice"."id" FROM "billing"."Invoice" WHERE "billing"."Invoice"."paid" = $1 LIMIT 50"#,
            kind: StatementKind::Select,
            tables: &["billing.Invoice"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_insert_non_public_schema",
            sql: r#"INSERT INTO "analytics"."PageView" ("path","userId") VALUES ($1,$2)"#,
            kind: StatementKind::Insert,
            tables: &["analytics.PageView"],
            has_where: false,
            has_limit: false,
            insert_columns: &["path", "userId"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_update_returning",
            sql: r#"UPDATE "public"."User" SET "lastLoginAt" = $1 WHERE "public"."User"."id" = $2 RETURNING "public"."User"."id", "public"."User"."email""#,
            kind: StatementKind::Update,
            tables: &["User"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_not_in_list",
            sql: r#"SELECT "public"."Product"."id" FROM "public"."Product" WHERE "public"."Product"."status" NOT IN ($1,$2)"#,
            kind: StatementKind::Select,
            tables: &["Product"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_cursor_pagination",
            sql: r#"SELECT "public"."AuditLog"."id", "public"."AuditLog"."action" FROM "public"."AuditLog" WHERE "public"."AuditLog"."id" > $1 ORDER BY "public"."AuditLog"."id" ASC LIMIT $2"#,
            kind: StatementKind::Select,
            tables: &["AuditLog"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_select_any_array",
            sql: r#"SELECT "public"."Tag"."id" FROM "public"."Tag" WHERE "public"."Tag"."name" = ANY($1::text[])"#,
            kind: StatementKind::Select,
            tables: &["Tag"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "prisma_delete_returning",
            sql: r#"DELETE FROM "public"."ApiKey" WHERE "public"."ApiKey"."id" = $1 RETURNING "public"."ApiKey"."id""#,
            kind: StatementKind::Delete,
            tables: &["ApiKey"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        // --- CTEs & Writable CTEs (46..=60) ---
        CorpusCase {
            name: "cte_simple_select",
            sql: "WITH active_orders AS (SELECT id, company_id, total FROM orders WHERE status = 'active') SELECT * FROM active_orders WHERE company_id = $1 LIMIT 100",
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_multiple_ctes_joined",
            sql: "WITH o AS (SELECT id, customer_id FROM orders), c AS (SELECT id, name FROM customers) SELECT o.id, c.name FROM o JOIN c ON o.customer_id = c.id LIMIT 50",
            kind: StatementKind::Select,
            tables: &["orders", "customers"],
            has_where: false,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_with_update_returning",
            sql: "WITH pending AS (SELECT id FROM items WHERE status = 'queued' LIMIT 10) UPDATE orders SET status = 'processing' FROM pending WHERE orders.item_id = pending.id RETURNING orders.id",
            kind: StatementKind::Update,
            tables: &["items", "orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_with_unfiltered_update_returning",
            sql: "WITH cfg AS (SELECT rate FROM tax_rates WHERE region = 'US') UPDATE invoices SET tax = subtotal * cfg.rate FROM cfg RETURNING invoices.id",
            kind: StatementKind::Update,
            tables: &["tax_rates", "invoices"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "writable_cte_update_returning_outer_select",
            sql: "WITH updated AS (UPDATE orders SET status = 'archived' WHERE updated_at < $1 RETURNING id, company_id) SELECT id, company_id FROM updated",
            kind: StatementKind::Update,
            tables: &["orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "writable_cte_unfiltered_update_masked_by_outer_where",
            sql: "WITH updated AS (UPDATE orders SET status = 'archived' RETURNING id) SELECT id FROM updated WHERE id > 10",
            kind: StatementKind::Update,
            tables: &["orders"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_with_delete_returning",
            sql: "WITH stale AS (SELECT id FROM sessions WHERE expires_at < now()) DELETE FROM sessions USING stale WHERE sessions.id = stale.id RETURNING sessions.id",
            kind: StatementKind::Delete,
            tables: &["sessions"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "writable_cte_delete_then_insert_archive",
            sql: "WITH moved AS (DELETE FROM orders WHERE status = 'cancelled' RETURNING id, company_id, total) INSERT INTO archived_orders (id, company_id, total) SELECT id, company_id, total FROM moved",
            kind: StatementKind::Delete,
            tables: &["orders", "archived_orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &["id", "company_id", "total"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_with_insert_returning",
            sql: "WITH src AS (SELECT id, email FROM staging_users WHERE valid = true) INSERT INTO users (id, email) SELECT id, email FROM src RETURNING id",
            kind: StatementKind::Insert,
            tables: &["staging_users", "users"],
            has_where: false,
            has_limit: false,
            insert_columns: &["id", "email"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_recursive_org_tree",
            sql: "WITH RECURSIVE org_tree AS (SELECT id, parent_id FROM orgs WHERE id = $1 UNION ALL SELECT o.id, o.parent_id FROM orgs o INNER JOIN org_tree t ON o.parent_id = t.id) SELECT id FROM org_tree LIMIT 200",
            kind: StatementKind::Select,
            tables: &["orgs"],
            has_where: false,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_materialized_hint",
            sql: "WITH recent AS MATERIALIZED (SELECT id, total FROM orders WHERE created_at > $1) SELECT sum(total) FROM recent",
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_not_materialized_hint",
            sql: "WITH recent AS NOT MATERIALIZED (SELECT id FROM invoices WHERE paid = false) SELECT id FROM recent WHERE id = $1",
            kind: StatementKind::Select,
            tables: &["invoices"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_quoted_identifiers_public_schema",
            sql: r#"WITH "ActiveOrders" AS (SELECT "id" FROM "public"."orders" WHERE "status" = 'open') UPDATE "public"."orders" SET "status" = 'closed' FROM "ActiveOrders" WHERE "orders"."id" = "ActiveOrders"."id" RETURNING "orders"."id""#,
            kind: StatementKind::Update,
            tables: &["orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_chained_three_levels",
            sql: "WITH a AS (SELECT id FROM raw_events), b AS (SELECT id FROM a), c AS (SELECT id FROM b) SELECT id FROM c LIMIT 10",
            kind: StatementKind::Select,
            tables: &["raw_events"],
            has_where: false,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "cte_with_window_function",
            sql: "WITH ranked AS (SELECT id, company_id, ROW_NUMBER() OVER (PARTITION BY company_id ORDER BY created_at DESC) AS rn FROM invoices) SELECT id FROM ranked WHERE rn <= 5",
            kind: StatementKind::Select,
            tables: &["invoices"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        // --- Hand-written PostgreSQL SQL (61..=90) ---
        CorpusCase {
            name: "hw_select_literal",
            sql: "SELECT 1",
            kind: StatementKind::Select,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_version",
            sql: "SELECT version()",
            kind: StatementKind::Select,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_fetch_first",
            sql: "SELECT id, name FROM contacts WHERE company_id = $1 ORDER BY name FETCH FIRST 20 ROWS ONLY",
            kind: StatementKind::Select,
            tables: &["contacts"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_union_all",
            sql: "SELECT id, 'order' AS kind FROM orders WHERE company_id = $1 UNION ALL SELECT id, 'invoice' AS kind FROM invoices WHERE company_id = $1 LIMIT 50",
            kind: StatementKind::Select,
            tables: &["orders", "invoices"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_intersect",
            sql: "SELECT email FROM users INTERSECT SELECT email FROM newsletter_subscribers",
            kind: StatementKind::Select,
            tables: &["users", "newsletter_subscribers"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_except",
            sql: "SELECT id FROM customers EXCEPT SELECT customer_id FROM blocked_customers",
            kind: StatementKind::Select,
            tables: &["customers", "blocked_customers"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_jsonb_extract",
            sql: "SELECT id, payload->>'currency' AS curr, (payload->'meta'->>'source') AS src FROM payments WHERE company_id = $1 LIMIT 25",
            kind: StatementKind::Select,
            tables: &["payments"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_case_when",
            sql: "SELECT id, CASE WHEN total > 1000 THEN 'vip' ELSE 'std' END AS tier FROM orders WHERE company_id = $1",
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_coalesce_cast",
            sql: "SELECT id, COALESCE(discount, 0)::numeric(10,2) FROM orders WHERE id = $1::uuid",
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_subquery_in_projection",
            sql: "SELECT u.id, (SELECT count(*) FROM orders o WHERE o.user_id = u.id) AS order_count FROM users u LIMIT 20",
            kind: StatementKind::Select,
            tables: &["users", "orders"],
            has_where: false,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_derived_table_from",
            sql: "SELECT d.company_id, d.cnt FROM (SELECT company_id, count(*) AS cnt FROM orders GROUP BY company_id) d WHERE d.cnt > 10",
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_uppercase_public",
            sql: "SELECT ID FROM PUBLIC.ORDERS WHERE COMPANY_ID = 42 LIMIT 5",
            kind: StatementKind::Select,
            tables: &["orders"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_cross_join",
            sql: "SELECT a.id, b.code FROM tenants a CROSS JOIN feature_flags b",
            kind: StatementKind::Select,
            tables: &["tenants", "feature_flags"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_full_outer_join",
            sql: "SELECT a.id, b.id FROM ledger_debits a FULL OUTER JOIN ledger_credits b ON a.tx_id = b.tx_id",
            kind: StatementKind::Select,
            tables: &["ledger_debits", "ledger_credits"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_regex_match",
            sql: "SELECT id FROM users WHERE email ~* '^admin@' LIMIT 10",
            kind: StatementKind::Select,
            tables: &["users"],
            has_where: true,
            has_limit: true,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_select_interval_arithmetic",
            sql: "SELECT id FROM sessions WHERE created_at > NOW() - INTERVAL '7 days'",
            kind: StatementKind::Select,
            tables: &["sessions"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_insert_simple_literals",
            sql: "INSERT INTO audit_logs (actor, action, target_id) VALUES ('system', 'sync', 9001)",
            kind: StatementKind::Insert,
            tables: &["audit_logs"],
            has_where: false,
            has_limit: false,
            insert_columns: &["actor", "action", "target_id"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_insert_without_column_list",
            sql: "INSERT INTO counters VALUES ('hits', 1)",
            kind: StatementKind::Insert,
            tables: &["counters"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_insert_from_select",
            sql: "INSERT INTO daily_totals (day, total) SELECT date_trunc('day', created_at), sum(total) FROM orders GROUP BY 1",
            kind: StatementKind::Insert,
            tables: &["daily_totals", "orders"],
            has_where: false,
            has_limit: false,
            insert_columns: &["day", "total"],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_insert_default_values",
            sql: "INSERT INTO sequences_log DEFAULT VALUES RETURNING id",
            kind: StatementKind::Insert,
            tables: &["sequences_log"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_update_from_join",
            sql: "UPDATE orders o SET status = 'vip' FROM customers c WHERE o.customer_id = c.id AND c.tier = 'enterprise'",
            kind: StatementKind::Update,
            tables: &["orders", "customers"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_update_subquery_in_set",
            sql: "UPDATE accounts SET balance = (SELECT COALESCE(sum(amount), 0) FROM ledger WHERE ledger.account_id = accounts.id) WHERE accounts.id = $1",
            kind: StatementKind::Update,
            tables: &["accounts", "ledger"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_update_mass_write_no_where",
            sql: "UPDATE users SET role = 'member'",
            kind: StatementKind::Update,
            tables: &["users"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_delete_using_join",
            sql: "DELETE FROM order_items oi USING orders o WHERE oi.order_id = o.id AND o.status = 'void'",
            kind: StatementKind::Delete,
            tables: &["order_items", "orders"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_delete_mass_write_no_where",
            sql: "DELETE FROM public.invoices",
            kind: StatementKind::Delete,
            tables: &["invoices"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_delete_in_subquery",
            sql: "DELETE FROM notifications WHERE user_id IN (SELECT id FROM users WHERE active = false)",
            kind: StatementKind::Delete,
            tables: &["notifications", "users"],
            has_where: true,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_copy_from_stdin",
            sql: "COPY events (id, kind, payload) FROM STDIN",
            kind: StatementKind::Other,
            tables: &["events"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_copy_to_stdout",
            sql: "COPY public.orders TO STDOUT WITH (FORMAT csv)",
            kind: StatementKind::Other,
            tables: &["orders"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_tx_begin",
            sql: "BEGIN",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "hw_tx_commit",
            sql: "COMMIT",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        // --- Transaction, Session & Utility statements (91..=98) ---
        CorpusCase {
            name: "util_rollback",
            sql: "ROLLBACK",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "util_savepoint",
            sql: "SAVEPOINT sp1",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "util_set_statement_timeout",
            sql: "SET statement_timeout = '5s'",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "util_show_server_version",
            sql: "SHOW server_version",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "util_deallocate_all",
            sql: "DEALLOCATE ALL",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "util_listen",
            sql: "LISTEN order_updates",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "util_notify",
            sql: "NOTIFY order_updates, 'refresh'",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        CorpusCase {
            name: "util_set_search_path",
            sql: "SET search_path TO public, analytics",
            kind: StatementKind::Other,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: None,
        },
        // --- DDL Statements (99..=110) ---
        CorpusCase {
            name: "ddl_create_table",
            sql: "CREATE TABLE IF NOT EXISTS public.feature_flags (id serial PRIMARY KEY, key text NOT NULL, enabled boolean DEFAULT false)",
            kind: StatementKind::Ddl,
            tables: &["feature_flags"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Create),
        },
        CorpusCase {
            name: "ddl_create_index",
            sql: "CREATE INDEX CONCURRENTLY idx_orders_company ON public.orders (company_id, created_at)",
            kind: StatementKind::Ddl,
            tables: &["orders"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Create),
        },
        CorpusCase {
            name: "ddl_create_view",
            sql: "CREATE OR REPLACE VIEW public.active_users AS SELECT id, email FROM public.users WHERE active = true",
            kind: StatementKind::Ddl,
            tables: &["active_users", "users"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Create),
        },
        CorpusCase {
            name: "ddl_create_schema",
            sql: "CREATE SCHEMA IF NOT EXISTS analytics",
            kind: StatementKind::Ddl,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Create),
        },
        CorpusCase {
            name: "ddl_create_extension",
            sql: r#"CREATE EXTENSION IF NOT EXISTS "pgcrypto""#,
            kind: StatementKind::Ddl,
            tables: &[],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Create),
        },
        CorpusCase {
            name: "ddl_alter_table_add_column",
            sql: "ALTER TABLE public.orders ADD COLUMN notes text",
            kind: StatementKind::Ddl,
            tables: &["orders"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Alter),
        },
        CorpusCase {
            name: "ddl_alter_table_drop_column",
            sql: r#"ALTER TABLE "public"."users" DROP COLUMN IF EXISTS "legacy_token""#,
            kind: StatementKind::Ddl,
            tables: &["users"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Alter),
        },
        CorpusCase {
            name: "ddl_alter_index_rename",
            sql: "ALTER INDEX idx_old RENAME TO idx_new",
            kind: StatementKind::Ddl,
            tables: &["idx_old"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Alter),
        },
        CorpusCase {
            name: "ddl_drop_table",
            sql: "DROP TABLE IF EXISTS public.temp_import CASCADE",
            kind: StatementKind::Ddl,
            tables: &["temp_import"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Drop),
        },
        CorpusCase {
            name: "ddl_drop_index",
            sql: "DROP INDEX IF EXISTS idx_orders_old",
            kind: StatementKind::Ddl,
            tables: &["idx_orders_old"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Drop),
        },
        CorpusCase {
            name: "ddl_truncate_table",
            sql: "TRUNCATE TABLE public.staging_events RESTART IDENTITY CASCADE",
            kind: StatementKind::Ddl,
            tables: &["staging_events"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Truncate),
        },
        CorpusCase {
            name: "ddl_truncate_multiple_tables",
            sql: "TRUNCATE orders, order_items",
            kind: StatementKind::Ddl,
            tables: &["orders", "order_items"],
            has_where: false,
            has_limit: false,
            insert_columns: &[],
            ddl_kind: Some(DdlKind::Truncate),
        },
    ]
}

#[test]
fn sql_corpus_over_100_real_queries_match_expected_facts_and_stable_fingerprints() {
    let cases = corpus();
    assert!(
        cases.len() >= 100,
        "corpus must have at least 100 real queries, got {}",
        cases.len()
    );

    let analyzer = SqlAnalyzer::new();
    for case in &cases {
        let res = analyzer.analyze(case.sql);
        assert!(
            !res.sql_fingerprint.is_empty(),
            "[{}] fingerprint must not be empty",
            case.name
        );
        assert_eq!(
            res.sql_fingerprint.len(),
            64,
            "[{}] SHA-256 hex fingerprint must be 64 chars",
            case.name
        );
        assert!(
            !res.parse_failed,
            "[{}] expected valid parse for SQL: {}",
            case.name, case.sql
        );
        let facts = res
            .facts
            .as_ref()
            .unwrap_or_else(|| panic!("[{}] expected Some(SqlFacts)", case.name));

        assert_eq!(facts.kind, case.kind, "[{}] wrong StatementKind", case.name);
        let expected_tables: Vec<String> = case.tables.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            facts.tables, expected_tables,
            "[{}] wrong tables for SQL: {}",
            case.name, case.sql
        );
        assert_eq!(
            facts.has_where, case.has_where,
            "[{}] wrong has_where for SQL: {}",
            case.name, case.sql
        );
        assert_eq!(
            facts.has_limit, case.has_limit,
            "[{}] wrong has_limit for SQL: {}",
            case.name, case.sql
        );
        let expected_cols: Vec<String> = case
            .insert_columns
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(
            facts.insert_columns, expected_cols,
            "[{}] wrong insert_columns for SQL: {}",
            case.name, case.sql
        );
        assert_eq!(
            facts.ddl_kind, case.ddl_kind,
            "[{}] wrong ddl_kind for SQL: {}",
            case.name, case.sql
        );
    }

    assert_eq!(analyzer.parse_failure_count(), 0);
    assert!(analyzer.cached_fingerprints() >= 100);
}

#[test]
fn fingerprint_normalization_invariants() {
    // 1. Literals, $n placeholders, whitespace, case, and comments all fold identically.
    let fp_a = fingerprint_sql("SELECT id, name FROM users WHERE id = 42 AND status = 'active'");
    let fp_b = fingerprint_sql(
        "  select   id, name\n  from   USERS  -- comment\n  where id = $1 and status = $2 /*route='x'*/;",
    );
    let fp_c =
        fingerprint_sql("SELECT id, name FROM users WHERE id = -99 AND status = $$pending$$");
    assert_eq!(
        fp_a.normalized,
        "select id, name from users where id = ? and status = ?"
    );
    assert_eq!(fp_a, fp_b);
    assert_eq!(fp_a, fp_c);

    // 2. IN (?, ?, ?) collapses to IN (?+) regardless of list cardinality.
    let in_1 = fingerprint_sql("SELECT * FROM orders WHERE id IN ($1)");
    let in_3 = fingerprint_sql("SELECT * FROM orders WHERE id IN ($1, $2, $3)");
    let in_5 = fingerprint_sql("SELECT * FROM orders WHERE id IN (10, 20, 30, 40, 50)");
    assert_eq!(in_1.normalized, "select * from orders where id in (?+)");
    assert_eq!(in_1, in_3);
    assert_eq!(in_1, in_5);

    // IN (SELECT ...) must NOT be collapsed into (?+).
    let in_sub = fingerprint_sql("SELECT * FROM orders WHERE id IN (SELECT id FROM items)");
    assert_eq!(
        in_sub.normalized,
        "select * from orders where id in (select id from items)"
    );

    // 3. Quoted identifiers preserved as names (never turned into ? and case kept).
    let q_camel =
        fingerprint_sql(r#"SELECT "User"."companyId" FROM "public"."User" WHERE "User"."id" = $1"#);
    let q_lower =
        fingerprint_sql(r#"SELECT "user"."companyid" FROM "public"."user" WHERE "user"."id" = $1"#);
    assert!(q_camel.normalized.contains(r#""companyId""#));
    assert!(q_camel.normalized.contains(r#""User""#));
    assert_ne!(q_camel.hash, q_lower.hash);
}

#[test]
fn parse_failures_return_none_increment_counter_and_still_fingerprint_stably() {
    let analyzer = SqlAnalyzer::with_capacity(8);

    let broken_1 = "SELECT FROM WHERE === 123 'abc'";
    let broken_2 = "select from where === 999 'xyz'";
    let r1 = analyzer.analyze(broken_1);
    let r2 = analyzer.analyze(broken_2);

    assert!(r1.parse_failed);
    assert!(r1.facts.is_none());
    assert!(r2.parse_failed);
    assert!(r2.facts.is_none());
    assert_eq!(r1.sql_fingerprint, r2.sql_fingerprint);
    assert_eq!(analyzer.parse_failure_count(), 2);

    // Unclosed string literal triggers tokenizer fallback yet still hashes deterministically.
    let unclosed_a = "SELECT * FROM users WHERE name = 'unterminated 123";
    let unclosed_b = "select * from users where name = 'unterminated 999";
    let ra = analyzer.analyze(unclosed_a);
    let rb = analyzer.analyze(unclosed_b);
    assert!(ra.parse_failed);
    assert!(ra.facts.is_none());
    assert_eq!(ra.sql_fingerprint, rb.sql_fingerprint);
    assert_eq!(analyzer.parse_failure_count(), 4);
}

#[test]
fn cache_evicts_bounded_entries_without_growing_unbounded() {
    let analyzer = SqlAnalyzer::with_capacity(4);
    for i in 0..10 {
        let sql = format!("SELECT * FROM table_{i} WHERE id = $1");
        let res = analyzer.analyze(&sql);
        assert!(!res.parse_failed);
    }
    assert_eq!(analyzer.cached_fingerprints(), 4);
}

#[test]
fn sqlcommenter_extracts_trailing_attributes_and_decodes_percent_encoding() {
    let sql = "SELECT * FROM orders WHERE id = $1 /*route='%2Fapi%2Forders%2F%3Aid',traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',framework='nextjs'*/;";
    let c = extract_sqlcommenter(sql);
    assert_eq!(c.route(), Some("/api/orders/:id"));
    assert_eq!(
        c.traceparent(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );
    assert_eq!(
        c.attributes.get("framework").map(String::as_str),
        Some("nextjs")
    );

    // Ordinary non-sqlcommenter block comment is ignored.
    let plain = extract_sqlcommenter("SELECT * FROM orders /* fetch all orders */");
    assert!(plain.is_empty());
}

#[test]
fn insert_literals_and_params_hmac_framing_prevents_collisions() {
    let key = b"test-ephemeral-key-32-bytes-0000";
    let h1 = compute_params_hmac(key, &[Some(b"ab"), Some(b"c")]);
    let h2 = compute_params_hmac(key, &[Some(b"a"), Some(b"bc")]);
    let h_null = compute_params_hmac(key, &[None]);
    let h_empty = compute_params_hmac(key, &[Some(b"")]);
    assert_ne!(h1, h2);
    assert_ne!(h_null, h_empty);

    let lits = extract_insert_literals(
        "INSERT INTO orders (company_id, delta, note, deleted_at) VALUES (7, -15, 'ok', NULL)",
    )
    .unwrap();
    assert_eq!(
        lits,
        vec![
            Some(b"7".to_vec()),
            Some(b"-15".to_vec()),
            Some(b"ok".to_vec()),
            None,
        ]
    );

    // Non-INSERT returns None.
    assert!(extract_insert_literals("SELECT * FROM orders WHERE id = 1").is_none());
}

#[test]
fn tier2_ast_facts_corpus_and_cache_accuracy() {
    let analyzer = SqlAnalyzer::new();

    // Cache hit distinguishes OFFSET 50 vs OFFSET 2000
    let shallow = analyzer.analyze("SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 50");
    let deep = analyzer.analyze("SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 2000");
    assert_eq!(shallow.sql_fingerprint, deep.sql_fingerprint);
    assert_eq!(shallow.facts.as_ref().unwrap().offset_value, Some(50));
    assert_eq!(deep.facts.as_ref().unwrap().offset_value, Some(2000));

    // Cache hit distinguishes LIKE 'abc%' vs LIKE '%abc'
    let prefix = analyzer.analyze("SELECT id FROM contacts WHERE name LIKE 'abc%'");
    let leading = analyzer.analyze("SELECT id FROM contacts WHERE name LIKE '%abc'");
    assert_eq!(prefix.sql_fingerprint, leading.sql_fingerprint);
    assert!(!prefix.facts.as_ref().unwrap().has_leading_wildcard_like);
    assert!(leading.facts.as_ref().unwrap().has_leading_wildcard_like);

    // JSONB + FOR UPDATE + wildcard vs COUNT(*)
    let jsonb =
        analyzer.analyze(r#"SELECT "id" FROM "contacts" WHERE "contacts"."tags" @> $1::jsonb"#);
    assert!(jsonb.facts.as_ref().unwrap().has_jsonb_operator);

    let lock =
        analyzer.analyze(r#"SELECT "id", "balance" FROM "wallets" WHERE "id" = $1 FOR UPDATE"#);
    assert!(lock.facts.as_ref().unwrap().has_for_update);

    let count_star = analyzer.analyze(r#"SELECT count(*) FROM "orders" WHERE "company_id" = $1"#);
    assert!(!count_star.facts.as_ref().unwrap().has_wildcard_projection);

    let select_star = analyzer.analyze(r#"SELECT * FROM "orders" WHERE "company_id" = $1"#);
    assert!(select_star.facts.as_ref().unwrap().has_wildcard_projection);
}
