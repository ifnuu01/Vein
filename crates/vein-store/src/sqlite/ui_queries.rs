//! Lightweight keyset-paginated request queries & enriched request detail reads for UI.

use crate::captures::get_request_detail;
use crate::settlement::parse_twin_role;
use crate::sqlite::parse_rule_class;
use crate::{ROLLING_CAPTURE_SENTINEL, StoreError, StoredRequestDetail};
use rusqlite::{Connection, Row, params_from_iter, types::Value};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use vein_core::event::{Attribution, RedisEvent, RuleClass, format_endpoint};
use vein_core::route::NoiseFilter;
use vein_core::view::{CandidateScore, TwinRole};

const DEFAULT_PAGE_LIMIT: usize = 100;
const MAX_PAGE_LIMIT: usize = 500;
const CURSOR_PREFIX: &str = "v1:";

/// HTTP status class filter used by `GET /api/requests`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusClass {
    #[serde(rename = "2xx")]
    S2xx,
    #[serde(rename = "3xx")]
    S3xx,
    #[serde(rename = "4xx")]
    S4xx,
    #[serde(rename = "5xx")]
    S5xx,
}

impl StatusClass {
    #[must_use]
    pub const fn range(self) -> (i64, i64) {
        match self {
            Self::S2xx => (200, 299),
            Self::S3xx => (300, 399),
            Self::S4xx => (400, 499),
            Self::S5xx => (500, 599),
        }
    }
}

/// Filter & pagination options for [`list_requests_page`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestListQuery {
    pub capture_id: Option<String>,
    pub route: Option<String>,
    pub route_prefix: Option<String>,
    pub status_class: Option<StatusClass>,
    pub has_findings: Option<bool>,
    pub include_noise: bool,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Per-request attribution breakdown `{exact, likely, ambiguous}`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionMix {
    pub exact: u64,
    pub likely: u64,
    pub ambiguous: u64,
}

/// Lightweight request list item (no request/response bodies loaded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestListItem {
    pub id: String,
    pub capture_id: Option<String>,
    pub method: String,
    pub path: String,
    pub normalized_route: String,
    pub endpoint: String,
    pub status: u16,
    pub start_ts_ms: i64,
    pub end_ts_ms: i64,
    pub duration_ms: u64,
    pub db_total_ms: u64,
    pub query_count: u64,
    pub rows_read: u64,
    pub rows_written: u64,
    pub findings_count: u64,
    pub highest_severity: Option<RuleClass>,
    pub attribution_mix: AttributionMix,
    pub twin_role: Option<TwinRole>,
    pub is_noise: bool,
    pub settled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Paginated response returned by [`list_requests_page`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestsPage {
    pub items: Vec<RequestListItem>,
    pub next_cursor: Option<String>,
    pub background_queries_count: u64,
}

/// Enriched request detail adding per-query ambiguity candidates & mix summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiRequestDetail {
    pub detail: StoredRequestDetail,
    pub attribution_mix: AttributionMix,
    pub query_candidates: HashMap<String, Vec<CandidateScore>>,
    pub redis_events: Vec<RedisEvent>,
}

struct ParsedCursor {
    end_ts_ms: i64,
    id: String,
}

pub(crate) fn list_requests_page(
    conn: &Connection,
    query: &RequestListQuery,
) -> Result<RequestsPage, StoreError> {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(1, MAX_PAGE_LIMIT);
    let parsed_cursor = query.cursor.as_deref().map(parse_cursor).transpose()?;
    let noise_filter = NoiseFilter::default();

    let mut clauses = Vec::new();
    let mut params: Vec<Value> = Vec::new();

    if let Some(cap_id) = &query.capture_id {
        if cap_id == ROLLING_CAPTURE_SENTINEL {
            clauses.push("r.capture_id IS NULL".to_owned());
        } else {
            params.push(Value::Text(cap_id.clone()));
            clauses.push(format!("r.capture_id = ?{}", params.len()));
        }
    }

    if let Some(route_filter) = query
        .route
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some((method_part, path_part)) = route_filter.split_once(' ') {
            params.push(Value::Text(method_part.trim().to_ascii_uppercase()));
            let m_idx = params.len();
            params.push(Value::Text(path_part.trim().to_owned()));
            let r_idx = params.len();
            clauses.push(format!(
                "r.method = ?{m_idx} AND r.normalized_route = ?{r_idx}"
            ));
        } else {
            params.push(Value::Text(route_filter.to_owned()));
            clauses.push(format!("r.normalized_route = ?{}", params.len()));
        }
    }

    if let Some(prefix) = query
        .route_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let escaped = escape_like_prefix(prefix);
        params.push(Value::Text(format!("{escaped}%")));
        clauses.push(format!(
            "r.normalized_route LIKE ?{} ESCAPE '\\'",
            params.len()
        ));
    }

    if let Some(sc) = query.status_class {
        let (lo, hi) = sc.range();
        params.push(Value::Integer(lo));
        let lo_idx = params.len();
        params.push(Value::Integer(hi));
        let hi_idx = params.len();
        clauses.push(format!("r.status BETWEEN ?{lo_idx} AND ?{hi_idx}"));
    }

    if !query.include_noise {
        clauses.push(sql_exclude_noise_clause());
    }

    if let Some(has_f) = query.has_findings {
        let exists_expr = "EXISTS (
            SELECT 1 FROM findings f
            WHERE f.capture_id = COALESCE(r.capture_id, '')
              AND (f.method = '' OR f.method = r.method)
              AND f.route = r.normalized_route
        )";
        if has_f {
            clauses.push(exists_expr.to_owned());
        } else {
            clauses.push(format!("NOT {exists_expr}"));
        }
    }

    if let Some(cur) = &parsed_cursor {
        params.push(Value::Integer(cur.end_ts_ms));
        let ts_idx = params.len();
        params.push(Value::Text(cur.id.clone()));
        let id_idx = params.len();
        clauses.push(format!(
            "(r.end_ts_ms < ?{ts_idx} OR (r.end_ts_ms = ?{ts_idx} AND r.id < ?{id_idx}))"
        ));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let fetch_limit = i64::try_from(limit.saturating_add(1))?;
    params.push(Value::Integer(fetch_limit));
    let limit_idx = params.len();

    let sql = format!(
        "SELECT r.id, r.capture_id, r.method, r.path, r.normalized_route, r.status,
                r.start_ts_ms, r.end_ts_ms, r.duration_ms, r.db_total_ms, r.query_count,
                r.rows_read, r.rows_written, r.twin_role, r.settled, r.traceparent
         FROM requests r
         {where_sql}
         ORDER BY r.end_ts_ms DESC, r.id DESC
         LIMIT ?{limit_idx}"
    );

    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(params))?;
    let mut raw_items = Vec::new();
    while let Some(row) = rows.next()? {
        raw_items.push(decode_list_item(row, &noise_filter)?);
    }

    let has_more = raw_items.len() > limit;
    if has_more {
        raw_items.truncate(limit);
    }

    enrich_page_items(conn, &mut raw_items)?;

    let next_cursor = if has_more {
        raw_items
            .last()
            .map(|item| format!("{CURSOR_PREFIX}{}:{}", item.end_ts_ms, item.id))
    } else {
        None
    };

    let background_queries_count = count_background_queries(conn, query.capture_id.as_deref())?;

    Ok(RequestsPage {
        items: raw_items,
        next_cursor,
        background_queries_count,
    })
}

pub(crate) fn get_ui_request_detail(
    conn: &Connection,
    request_id: &str,
) -> Result<Option<UiRequestDetail>, StoreError> {
    let Some(detail) = get_request_detail(conn, request_id)? else {
        return Ok(None);
    };

    let mut mix = AttributionMix::default();
    for q in &detail.queries {
        match q.attribution {
            Attribution::Exact => mix.exact = mix.exact.saturating_add(1),
            Attribution::Likely => mix.likely = mix.likely.saturating_add(1),
            Attribution::Ambiguous => mix.ambiguous = mix.ambiguous.saturating_add(1),
            Attribution::Background => {}
        }
    }

    let mut stmt = conn.prepare(
        "SELECT id, attribution_candidates_json
         FROM queries
         WHERE request_id = ?1 AND attribution = 'ambiguous' AND attribution_candidates_json IS NOT NULL",
    )?;
    let mut rows = stmt.query([request_id])?;
    let mut query_candidates = HashMap::new();
    while let Some(row) = rows.next()? {
        let qid: String = row.get(0)?;
        let raw_json: String = row.get(1)?;
        let candidates: Vec<CandidateScore> = serde_json::from_str(&raw_json)?;
        query_candidates.insert(qid, candidates);
    }

    let redis_events = crate::sqlite::redis::list_redis_events_for_request(conn, request_id)?;

    Ok(Some(UiRequestDetail {
        detail,
        attribution_mix: mix,
        query_candidates,
        redis_events,
    }))
}

fn enrich_page_items(conn: &Connection, items: &mut [RequestListItem]) -> Result<(), StoreError> {
    if items.is_empty() {
        return Ok(());
    }

    let mut attr_stmt = conn.prepare(
        "SELECT attribution, COUNT(*)
         FROM queries
         WHERE request_id = ?1
         GROUP BY attribution",
    )?;
    let mut finding_stmt = conn.prepare(
        "SELECT COUNT(*),
                MIN(CASE class WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END)
         FROM findings
         WHERE capture_id = ?1 AND (method = '' OR method = ?2) AND route = ?3",
    )?;

    for item in items {
        let mut attr_rows = attr_stmt.query([item.id.as_str()])?;
        while let Some(row) = attr_rows.next()? {
            let attr: String = row.get(0)?;
            let cnt = u64::try_from(row.get::<_, i64>(1)?.max(0))?;
            match attr.as_str() {
                "exact" => item.attribution_mix.exact = cnt,
                "likely" => item.attribution_mix.likely = cnt,
                "ambiguous" => item.attribution_mix.ambiguous = cnt,
                _ => {}
            }
        }

        let cap_key = item
            .capture_id
            .as_deref()
            .unwrap_or(ROLLING_CAPTURE_SENTINEL);
        let (f_count, min_rank): (i64, Option<i64>) = finding_stmt.query_row(
            [
                cap_key,
                item.method.as_str(),
                item.normalized_route.as_str(),
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        item.findings_count = u64::try_from(f_count.max(0))?;
        item.highest_severity = match min_rank {
            Some(0) => Some(RuleClass::Critical),
            Some(1) => Some(RuleClass::High),
            Some(2) => Some(RuleClass::Performance),
            Some(other) => {
                return Err(parse_rule_class(&other.to_string()).err().unwrap_or(
                    StoreError::InvalidEnum {
                        column: "findings.class",
                        value: other.to_string(),
                    },
                ));
            }
            None => None,
        };
    }

    Ok(())
}

fn count_background_queries(
    conn: &Connection,
    capture_id: Option<&str>,
) -> Result<u64, StoreError> {
    let cnt: i64 = match capture_id {
        Some(ROLLING_CAPTURE_SENTINEL) => conn.query_row(
            "SELECT COUNT(*) FROM queries WHERE capture_id IS NULL AND (request_id IS NULL OR attribution = 'background')",
            [],
            |r| r.get(0),
        )?,
        Some(cid) => conn.query_row(
            "SELECT COUNT(*) FROM queries WHERE capture_id = ?1 AND (request_id IS NULL OR attribution = 'background')",
            [cid],
            |r| r.get(0),
        )?,
        None => conn.query_row(
            "SELECT COUNT(*) FROM queries WHERE request_id IS NULL OR attribution = 'background'",
            [],
            |r| r.get(0),
        )?,
    };
    Ok(u64::try_from(cnt.max(0))?)
}

fn decode_list_item(
    row: &Row<'_>,
    noise_filter: &NoiseFilter,
) -> Result<RequestListItem, StoreError> {
    let method: String = row.get(2)?;
    let path: String = row.get(3)?;
    let normalized_route: String = row.get(4)?;
    let endpoint = format_endpoint(&method, &normalized_route);
    let twin_role_str: Option<String> = row.get(13)?;
    let twin_role = twin_role_str.as_deref().map(parse_twin_role).transpose()?;
    let settled_int: i64 = row.get(14)?;
    let traceparent: Option<String> = row.get(15)?;

    Ok(RequestListItem {
        id: row.get(0)?,
        capture_id: row.get(1)?,
        method,
        is_noise: noise_filter.is_noise(&path),
        path,
        normalized_route,
        endpoint,
        status: u16::try_from(row.get::<_, i64>(5)?)?,
        start_ts_ms: row.get(6)?,
        end_ts_ms: row.get(7)?,
        duration_ms: u64::try_from(row.get::<_, i64>(8)?.max(0))?,
        db_total_ms: u64::try_from(row.get::<_, i64>(9)?.max(0))?,
        query_count: u64::try_from(row.get::<_, i64>(10)?.max(0))?,
        rows_read: u64::try_from(row.get::<_, i64>(11)?.max(0))?,
        rows_written: u64::try_from(row.get::<_, i64>(12)?.max(0))?,
        findings_count: 0,
        highest_severity: None,
        attribution_mix: AttributionMix::default(),
        twin_role,
        settled: settled_int != 0,
        traceparent,
    })
}

fn parse_cursor(raw: &str) -> Result<ParsedCursor, StoreError> {
    let Some(rest) = raw.strip_prefix(CURSOR_PREFIX) else {
        return Err(StoreError::InvalidCursor);
    };
    let Some((ts_str, id)) = rest.split_once(':') else {
        return Err(StoreError::InvalidCursor);
    };
    if id.is_empty() {
        return Err(StoreError::InvalidCursor);
    }
    let end_ts_ms = ts_str
        .parse::<i64>()
        .map_err(|_| StoreError::InvalidCursor)?;
    Ok(ParsedCursor {
        end_ts_ms,
        id: id.to_owned(),
    })
}

fn escape_like_prefix(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len());
    for ch in prefix.chars() {
        match ch {
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn sql_exclude_noise_clause() -> String {
    "NOT (
        r.path LIKE '/_next/webpack-hmr%'
        OR r.path LIKE '/@vite/client%'
        OR r.path LIKE '/__vite_ping%'
        OR r.path LIKE '/_next/static/%'
        OR LOWER(r.path) LIKE '%.js'
        OR LOWER(r.path) LIKE '%.css'
        OR LOWER(r.path) LIKE '%.map'
        OR LOWER(r.path) LIKE '%.png'
        OR LOWER(r.path) LIKE '%.jpg'
        OR LOWER(r.path) LIKE '%.svg'
        OR LOWER(r.path) LIKE '%.woff2'
        OR LOWER(r.path) LIKE '%.ico'
        OR LOWER(r.path) LIKE '%.js?%'
        OR LOWER(r.path) LIKE '%.css?%'
        OR LOWER(r.path) LIKE '%.map?%'
        OR LOWER(r.path) LIKE '%.png?%'
        OR LOWER(r.path) LIKE '%.jpg?%'
        OR LOWER(r.path) LIKE '%.svg?%'
        OR LOWER(r.path) LIKE '%.woff2?%'
        OR LOWER(r.path) LIKE '%.ico?%'
    )"
    .to_owned()
}
