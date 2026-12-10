//! Finding upsert and SQLite enum decoders for `SqliteStore`.

use crate::{ROLLING_CAPTURE_SENTINEL, StoreError};
use rusqlite::params;
use vein_core::event::{Attribution, Finding, RuleClass};

pub(super) fn upsert_finding_in_tx(
    tx: &rusqlite::Transaction<'_>,
    findings: &[Finding],
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(
        "INSERT INTO findings (
            id, capture_id, rule_id, class, method, route, sql_fingerprint,
            attribution, summary, why, fix_direction, evidence_json,
            occurrences, first_seen_ts_ms, last_seen_ts_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
        ON CONFLICT(capture_id, rule_id, method, route, sql_fingerprint) DO UPDATE SET
            class = excluded.class,
            attribution = excluded.attribution,
            summary = excluded.summary,
            why = excluded.why,
            fix_direction = excluded.fix_direction,
            evidence_json = excluded.evidence_json,
            occurrences = findings.occurrences + excluded.occurrences,
            first_seen_ts_ms = MIN(findings.first_seen_ts_ms, excluded.first_seen_ts_ms),
            last_seen_ts_ms = MAX(findings.last_seen_ts_ms, excluded.last_seen_ts_ms)",
    )?;

    for finding in findings {
        let capture_key = finding
            .capture_id
            .as_deref()
            .unwrap_or(ROLLING_CAPTURE_SENTINEL);
        let evidence_json = serde_json::to_string(&finding.evidence)?;
        let occurrences = i64::try_from(finding.occurrences)?;
        let attribution = finding.attribution.map(Attribution::as_str);

        stmt.execute(params![
            finding.id,
            capture_key,
            finding.rule_id,
            finding.class.as_str(),
            finding.method,
            finding.route,
            finding.sql_fingerprint,
            attribution,
            finding.summary,
            finding.why,
            finding.fix_direction,
            evidence_json,
            occurrences,
            finding.first_seen_ts_ms,
            finding.last_seen_ts_ms,
        ])?;
    }
    Ok(())
}

pub(crate) fn parse_rule_class(raw: &str) -> Result<RuleClass, StoreError> {
    match raw {
        "critical" => Ok(RuleClass::Critical),
        "high" => Ok(RuleClass::High),
        "performance" => Ok(RuleClass::Performance),
        other => Err(StoreError::InvalidEnum {
            column: "class",
            value: other.to_owned(),
        }),
    }
}

pub(crate) fn parse_attribution(raw: &str) -> Result<Attribution, StoreError> {
    match raw {
        "exact" => Ok(Attribution::Exact),
        "likely" => Ok(Attribution::Likely),
        "ambiguous" => Ok(Attribution::Ambiguous),
        "background" => Ok(Attribution::Background),
        other => Err(StoreError::InvalidEnum {
            column: "attribution",
            value: other.to_owned(),
        }),
    }
}
