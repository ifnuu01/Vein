//! SQLite persistence helpers for saved `feature_flows`.

use crate::StoreError;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

/// Status of the capture referenced by a [`FeatureFlowRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowCaptureStatus {
    Available,
    Expired,
    None,
}

impl FlowCaptureStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Expired => "expired",
            Self::None => "none",
        }
    }
}

/// Persisted Feature Flow returned by store reads and upserts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureFlowRecord {
    pub id: String,
    pub title: String,
    pub capture_id: Option<String>,
    pub capture_status: FlowCaptureStatus,
    pub steps_json: String,
    pub layout_json: Option<String>,
    pub created_ts_ms: i64,
    pub updated_ts_ms: i64,
}

/// Input payload for upserting a Feature Flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsertFeatureFlow {
    pub id: String,
    pub title: String,
    pub capture_id: Option<String>,
    pub steps_json: String,
    pub layout_json: Option<String>,
    pub now_ts_ms: i64,
}

pub(crate) fn list_flows(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<FeatureFlowRecord>, StoreError> {
    let limit_i64 = i64::try_from(limit.clamp(1, 500))?;
    let mut stmt = conn.prepare(
        "SELECT f.id, f.title, f.capture_id, c.id IS NOT NULL AS cap_exists,
                f.steps_json, f.layout_json, f.created_ts_ms, f.updated_ts_ms
         FROM feature_flows f
         LEFT JOIN captures c ON c.id = f.capture_id
         ORDER BY f.updated_ts_ms DESC, f.id DESC
         LIMIT ?1",
    )?;
    let mut rows = stmt.query([limit_i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_flow_row(row)?);
    }
    Ok(out)
}

pub(crate) fn get_flow(
    conn: &Connection,
    id: &str,
) -> Result<Option<FeatureFlowRecord>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT f.id, f.title, f.capture_id, c.id IS NOT NULL AS cap_exists,
                f.steps_json, f.layout_json, f.created_ts_ms, f.updated_ts_ms
         FROM feature_flows f
         LEFT JOIN captures c ON c.id = f.capture_id
         WHERE f.id = ?1",
    )?;
    let row = stmt
        .query_row([id], |row| Ok(decode_flow_row(row)))
        .optional()?;
    match row {
        Some(decoded) => Ok(Some(decoded?)),
        None => Ok(None),
    }
}

pub(crate) fn upsert_flow(
    conn: &mut Connection,
    flow: &UpsertFeatureFlow,
) -> Result<FeatureFlowRecord, StoreError> {
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO feature_flows (
            id, title, capture_id, steps_json, layout_json, created_ts_ms, updated_ts_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
        ON CONFLICT(id) DO UPDATE SET
            title = excluded.title,
            capture_id = excluded.capture_id,
            steps_json = excluded.steps_json,
            layout_json = excluded.layout_json,
            updated_ts_ms = excluded.updated_ts_ms",
        params![
            flow.id,
            flow.title,
            flow.capture_id,
            flow.steps_json,
            flow.layout_json,
            flow.now_ts_ms,
        ],
    )?;
    tx.commit()?;

    get_flow(conn, &flow.id)?.ok_or_else(|| StoreError::InvalidEnum {
        column: "feature_flows.id",
        value: flow.id.clone(),
    })
}

pub(crate) fn delete_flow(conn: &Connection, id: &str) -> Result<bool, StoreError> {
    let changed = conn.execute("DELETE FROM feature_flows WHERE id = ?1", [id])?;
    Ok(changed > 0)
}

fn decode_flow_row(row: &Row<'_>) -> Result<FeatureFlowRecord, StoreError> {
    let capture_id: Option<String> = row.get(2)?;
    let cap_exists: bool = row.get(3)?;
    let capture_status = match (&capture_id, cap_exists) {
        (None, _) => FlowCaptureStatus::None,
        (Some(_), true) => FlowCaptureStatus::Available,
        (Some(_), false) => FlowCaptureStatus::Expired,
    };

    Ok(FeatureFlowRecord {
        id: row.get(0)?,
        title: row.get(1)?,
        capture_id,
        capture_status,
        steps_json: row.get(4)?,
        layout_json: row.get(5)?,
        created_ts_ms: row.get(6)?,
        updated_ts_ms: row.get(7)?,
    })
}
