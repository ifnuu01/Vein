//! Workspace topology map builder (`GET /api/map`) matching golden `map.json`.

use crate::captures::list_findings_filtered;
use crate::sqlite::parse_attribution;
use crate::{ROLLING_CAPTURE_SENTINEL, StoreError};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use vein_core::event::{Attribution, Finding, IngestMeta, RuleClass, format_endpoint};
use vein_core::sql::extract_sql_facts;

/// Endpoint node in [`WorkspaceMap`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointMapNode {
    pub endpoint: String,
    pub method: String,
    pub route: String,
    pub request_count: u64,
    pub total_sql: u64,
    pub finding_count: usize,
    pub highest_severity: Option<RuleClass>,
    pub avg_db_ms: f64,
}

/// Optional background SQL activity node in [`WorkspaceMap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundMapNode {
    pub query_count: u64,
    pub tables: Vec<String>,
    pub finding_count: usize,
}

/// Table node aggregated from `SqlFacts` in [`WorkspaceMap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableMapNode {
    pub table: String,
    pub query_count: u64,
    pub rows_read: u64,
    pub rows_written: u64,
    pub finding_count: usize,
}

/// Unique finding node in [`WorkspaceMap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapFindingNode {
    pub id: String,
    pub rule_id: String,
    pub class: RuleClass,
    pub endpoint: String,
    pub sql_fingerprint: String,
    pub summary: String,
    pub occurrences: u64,
    pub attribution: Option<Attribution>,
}

/// Edge classification in [`WorkspaceMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapEdgeKind {
    EndpointTable,
    TableFinding,
    EndpointFinding,
}

/// Breakdown of query attributions along an `endpoint_table` edge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeAttributionMix {
    pub exact: u64,
    pub likely: u64,
    pub ambiguous: u64,
    pub background: u64,
}

impl EdgeAttributionMix {
    fn record(&mut self, attr: Attribution) {
        match attr {
            Attribution::Exact => self.exact = self.exact.saturating_add(1),
            Attribution::Likely => self.likely = self.likely.saturating_add(1),
            Attribution::Ambiguous => self.ambiguous = self.ambiguous.saturating_add(1),
            Attribution::Background => self.background = self.background.saturating_add(1),
        }
    }
}

/// Directed edge connecting endpoints, tables, and findings in [`WorkspaceMap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapEdge {
    pub from: String,
    pub to: String,
    pub kind: MapEdgeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution_mix: Option<EdgeAttributionMix>,
}

/// Full workspace dependency map returned by `GET /api/map`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceMap {
    pub endpoints: Vec<EndpointMapNode>,
    pub background: Option<BackgroundMapNode>,
    pub tables: Vec<TableMapNode>,
    pub findings: Vec<MapFindingNode>,
    pub edges: Vec<MapEdge>,
}

#[derive(Default)]
struct EndpointAccum {
    method: String,
    route: String,
    request_count: u64,
    total_sql: u64,
    total_db_ms: u64,
}

#[derive(Default)]
struct TableAccum {
    query_count: u64,
    rows_read: u64,
    rows_written: u64,
}

pub(crate) fn build_workspace_map(
    conn: &Connection,
    capture_id: Option<&str>,
) -> Result<WorkspaceMap, StoreError> {
    let ep_accums = load_endpoint_accums(conn, capture_id)?;
    let findings = load_map_findings(conn, capture_id)?;

    let mut req_id_to_ep: BTreeMap<String, String> = BTreeMap::new();
    load_request_endpoints(conn, capture_id, &mut req_id_to_ep)?;

    let (table_accums, ep_table_edges, fp_tables, bg_info) =
        load_query_topology(conn, capture_id, &req_id_to_ep)?;

    let mut finding_nodes = Vec::with_capacity(findings.len());
    let mut table_finding_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut ep_finding_stats: BTreeMap<String, (usize, Option<RuleClass>)> = BTreeMap::new();
    let mut edges = ep_table_edges;
    let mut bg_finding_count = 0_usize;

    for f in &findings {
        let ep = f.endpoint();
        if f.route == Attribution::Background.as_str() {
            bg_finding_count = bg_finding_count.saturating_add(1);
        } else {
            let entry = ep_finding_stats.entry(ep.clone()).or_insert((0, None));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = Some(entry.1.map_or(f.class, |cur| cur.min(f.class)));
        }

        finding_nodes.push(MapFindingNode {
            id: f.id.clone(),
            rule_id: f.rule_id.clone(),
            class: f.class,
            endpoint: ep.clone(),
            sql_fingerprint: f.sql_fingerprint.clone(),
            summary: f.summary.clone(),
            occurrences: f.occurrences,
            attribution: f.attribution,
        });

        let linked_tables = if f.sql_fingerprint.is_empty() {
            None
        } else {
            fp_tables.get(&f.sql_fingerprint)
        };

        if let Some(tables) = linked_tables
            && !tables.is_empty()
        {
            for table in tables {
                *table_finding_counts.entry(table.clone()).or_insert(0) += 1;
                edges.push(MapEdge {
                    from: format!("table:{table}"),
                    to: f.id.clone(),
                    kind: MapEdgeKind::TableFinding,
                    sql_count: None,
                    attribution_mix: None,
                });
            }
        } else if f.route != Attribution::Background.as_str() {
            edges.push(MapEdge {
                from: ep,
                to: f.id.clone(),
                kind: MapEdgeKind::EndpointFinding,
                sql_count: None,
                attribution_mix: None,
            });
        }
    }

    let endpoints = ep_accums
        .into_iter()
        .map(|(endpoint, acc)| {
            let (finding_count, highest_severity) = ep_finding_stats
                .get(&endpoint)
                .copied()
                .unwrap_or((0, None));
            EndpointMapNode {
                endpoint,
                method: acc.method,
                route: acc.route,
                request_count: acc.request_count,
                total_sql: acc.total_sql,
                finding_count,
                highest_severity,
                avg_db_ms: safe_avg(acc.total_db_ms, acc.request_count),
            }
        })
        .collect();

    let tables = table_accums
        .into_iter()
        .map(|(table, acc)| {
            let finding_count = table_finding_counts.get(&table).copied().unwrap_or(0);
            TableMapNode {
                table,
                query_count: acc.query_count,
                rows_read: acc.rows_read,
                rows_written: acc.rows_written,
                finding_count,
            }
        })
        .collect();

    let background = bg_info.map(|(query_count, tables)| BackgroundMapNode {
        query_count,
        tables: tables.into_iter().collect(),
        finding_count: bg_finding_count,
    });

    Ok(WorkspaceMap {
        endpoints,
        background,
        tables,
        findings: finding_nodes,
        edges,
    })
}

fn load_endpoint_accums(
    conn: &Connection,
    capture_id: Option<&str>,
) -> Result<BTreeMap<String, EndpointAccum>, StoreError> {
    let (sql, param_val) = match capture_id {
        Some(ROLLING_CAPTURE_SENTINEL) => (
            "SELECT method, normalized_route, COUNT(*), COALESCE(SUM(query_count), 0), COALESCE(SUM(db_total_ms), 0)
             FROM requests WHERE capture_id IS NULL GROUP BY method, normalized_route",
            None,
        ),
        Some(cid) => (
            "SELECT method, normalized_route, COUNT(*), COALESCE(SUM(query_count), 0), COALESCE(SUM(db_total_ms), 0)
             FROM requests WHERE capture_id = ?1 GROUP BY method, normalized_route",
            Some(cid),
        ),
        None => (
            "SELECT method, normalized_route, COUNT(*), COALESCE(SUM(query_count), 0), COALESCE(SUM(db_total_ms), 0)
             FROM requests GROUP BY method, normalized_route",
            None,
        ),
    };

    let mut stmt = conn.prepare(sql)?;
    let mut rows = match param_val {
        Some(cid) => stmt.query([cid])?,
        None => stmt.query([])?,
    };
    let mut out: BTreeMap<String, EndpointAccum> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let method: String = row.get(0)?;
        let route: String = row.get(1)?;
        let ep = format_endpoint(&method, &route);
        let req_cnt = u64::try_from(row.get::<_, i64>(2)?.max(0))?;
        let sql_cnt = u64::try_from(row.get::<_, i64>(3)?.max(0))?;
        let db_ms = u64::try_from(row.get::<_, i64>(4)?.max(0))?;
        let entry = out.entry(ep).or_default();
        entry.method = method;
        entry.route = route;
        entry.request_count = entry.request_count.saturating_add(req_cnt);
        entry.total_sql = entry.total_sql.saturating_add(sql_cnt);
        entry.total_db_ms = entry.total_db_ms.saturating_add(db_ms);
    }
    Ok(out)
}

fn load_request_endpoints(
    conn: &Connection,
    capture_id: Option<&str>,
    out: &mut BTreeMap<String, String>,
) -> Result<(), StoreError> {
    let (sql, param_val) = match capture_id {
        Some(ROLLING_CAPTURE_SENTINEL) => (
            "SELECT id, method, normalized_route FROM requests WHERE capture_id IS NULL",
            None,
        ),
        Some(cid) => (
            "SELECT id, method, normalized_route FROM requests WHERE capture_id = ?1",
            Some(cid),
        ),
        None => ("SELECT id, method, normalized_route FROM requests", None),
    };

    let mut stmt = conn.prepare(sql)?;
    let mut rows = match param_val {
        Some(cid) => stmt.query([cid])?,
        None => stmt.query([])?,
    };
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let method: String = row.get(1)?;
        let route: String = row.get(2)?;
        out.insert(id, format_endpoint(&method, &route));
    }
    Ok(())
}

type QueryTopology = (
    BTreeMap<String, TableAccum>,
    Vec<MapEdge>,
    BTreeMap<String, BTreeSet<String>>,
    Option<(u64, BTreeSet<String>)>,
);

fn load_query_topology(
    conn: &Connection,
    capture_id: Option<&str>,
    req_id_to_ep: &BTreeMap<String, String>,
) -> Result<QueryTopology, StoreError> {
    let (sql, param_val) = match capture_id {
        Some(ROLLING_CAPTURE_SENTINEL) => (
            "SELECT request_id, attribution, sql_normalized, sql_fingerprint, command_tag, rows_affected, meta_json
             FROM queries WHERE capture_id IS NULL",
            None,
        ),
        Some(cid) => (
            "SELECT request_id, attribution, sql_normalized, sql_fingerprint, command_tag, rows_affected, meta_json
             FROM queries WHERE capture_id = ?1",
            Some(cid),
        ),
        None => (
            "SELECT request_id, attribution, sql_normalized, sql_fingerprint, command_tag, rows_affected, meta_json
             FROM queries",
            None,
        ),
    };

    let mut stmt = conn.prepare(sql)?;
    let mut rows = match param_val {
        Some(cid) => stmt.query([cid])?,
        None => stmt.query([])?,
    };

    let mut table_accums: BTreeMap<String, TableAccum> = BTreeMap::new();
    let mut edge_accums: BTreeMap<(String, String), (u64, EdgeAttributionMix)> = BTreeMap::new();
    let mut fp_tables: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut bg_count = 0_u64;
    let mut bg_tables: BTreeSet<String> = BTreeSet::new();

    while let Some(row) = rows.next()? {
        let request_id: Option<String> = row.get(0)?;
        let attr_str: String = row.get(1)?;
        let attr = parse_attribution(&attr_str)?;
        let sql_normalized: String = row.get(2)?;
        let sql_fp: String = row.get(3)?;
        let command_tag: Option<String> = row.get(4)?;
        let rows_affected: Option<i64> = row.get(5)?;
        let meta_json: String = row.get(6)?;

        let meta: IngestMeta = serde_json::from_str(&meta_json)?;
        let tables = meta.sql_facts.map(|f| f.tables).unwrap_or_else(|| {
            extract_sql_facts(&sql_normalized)
                .map(|f| f.tables)
                .unwrap_or_default()
        });

        let is_bg = request_id.is_none() || attr == Attribution::Background;
        if is_bg {
            bg_count = bg_count.saturating_add(1);
            for t in &tables {
                bg_tables.insert(t.clone());
            }
        }

        let from_key = if is_bg {
            Attribution::Background.as_str().to_owned()
        } else {
            request_id
                .as_deref()
                .and_then(|rid| req_id_to_ep.get(rid).cloned())
                .unwrap_or_else(|| Attribution::Background.as_str().to_owned())
        };

        let (read_rows, write_rows) = classify_rows(command_tag.as_deref(), rows_affected);

        for table in tables {
            let t_entry = table_accums.entry(table.clone()).or_default();
            t_entry.query_count = t_entry.query_count.saturating_add(1);
            t_entry.rows_read = t_entry.rows_read.saturating_add(read_rows);
            t_entry.rows_written = t_entry.rows_written.saturating_add(write_rows);

            let e_entry = edge_accums
                .entry((from_key.clone(), table.clone()))
                .or_insert_with(|| (0, EdgeAttributionMix::default()));
            e_entry.0 = e_entry.0.saturating_add(1);
            e_entry.1.record(attr);

            if !sql_fp.is_empty() {
                fp_tables.entry(sql_fp.clone()).or_default().insert(table);
            }
        }
    }

    let edges = edge_accums
        .into_iter()
        .map(|((from, table), (sql_count, mix))| MapEdge {
            from,
            to: format!("table:{table}"),
            kind: MapEdgeKind::EndpointTable,
            sql_count: Some(sql_count),
            attribution_mix: Some(mix),
        })
        .collect();

    let bg_info = (bg_count > 0).then_some((bg_count, bg_tables));
    Ok((table_accums, edges, fp_tables, bg_info))
}

fn load_map_findings(
    conn: &Connection,
    capture_id: Option<&str>,
) -> Result<Vec<Finding>, StoreError> {
    if let Some(cid) = capture_id {
        return list_findings_filtered(conn, Some(cid), None);
    }

    let mut stmt = conn.prepare(
        "SELECT id, capture_id, rule_id, class, method, route, sql_fingerprint,
                attribution, summary, why, fix_direction, evidence_json,
                occurrences, first_seen_ts_ms, last_seen_ts_ms
         FROM findings
         ORDER BY
            CASE class WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END ASC,
            last_seen_ts_ms DESC,
            rule_id ASC,
            method ASC,
            route ASC,
            sql_fingerprint ASC
         LIMIT 500",
    )?;
    let mut rows = stmt.query(params![])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let f = crate::captures::decode_finding_row(row)?;
        out.push(f);
    }
    Ok(out)
}

fn classify_rows(command_tag: Option<&str>, rows_affected: Option<i64>) -> (u64, u64) {
    let rows = u64::try_from(rows_affected.unwrap_or(0).max(0)).unwrap_or(0);
    let tag = command_tag.unwrap_or("").trim().to_ascii_uppercase();
    if tag.starts_with("SELECT") {
        (rows, 0)
    } else if tag.starts_with("INSERT") || tag.starts_with("UPDATE") || tag.starts_with("DELETE") {
        (0, rows)
    } else {
        (0, 0)
    }
}

fn safe_avg(total: u64, count: u64) -> f64 {
    if count == 0 {
        return 0.0;
    }
    let hi = f64::from(u32::try_from(total >> 32).unwrap_or(0));
    let lo = f64::from(u32::try_from(total & 0xffff_ffff).unwrap_or(0));
    let total_f = hi * 4_294_967_296.0 + lo;

    let c_hi = f64::from(u32::try_from(count >> 32).unwrap_or(0));
    let c_lo = f64::from(u32::try_from(count & 0xffff_ffff).unwrap_or(0));
    let count_f = c_hi * 4_294_967_296.0 + c_lo;

    let rounded = ((total_f / count_f) * 100.0).round() / 100.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}
