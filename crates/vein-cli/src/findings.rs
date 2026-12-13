//! `vein findings` CLI command and human-readable formatter.

use crate::capture::{
    build_cli_client, existing_db_path, parse_api_response, resolve_live_daemon_async,
};
use crate::ui_server::routes::{enrich_finding_json, finding_matches_pack};
use clap::ValueEnum;
use reqwest::header::AUTHORIZATION;
use std::path::Path;
use vein_core::event::{Finding, RuleClass};
use vein_core::rules::{AuditPack, rule_meta};
use vein_store::{SqliteStore, Store};

/// CLI `--min-severity` flag values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SeverityArg {
    Critical,
    High,
    Performance,
}

impl SeverityArg {
    #[must_use]
    pub const fn into_rule_class(self) -> RuleClass {
        match self {
            Self::Critical => RuleClass::Critical,
            Self::High => RuleClass::High,
            Self::Performance => RuleClass::Performance,
        }
    }
}

/// CLI `--pack` flag values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PackArg {
    Security,
    Integrity,
    Performance,
    Hygiene,
    #[value(name = "ai-agentic", alias = "ai_agentic")]
    AiAgentic,
}

impl PackArg {
    #[must_use]
    pub const fn into_audit_pack(self) -> AuditPack {
        match self {
            Self::Security => AuditPack::Security,
            Self::Integrity => AuditPack::Integrity,
            Self::Performance => AuditPack::Performance,
            Self::Hygiene => AuditPack::Hygiene,
            Self::AiAgentic => AuditPack::AiAgentic,
        }
    }
}

/// Executes `vein findings [--capture <id>] [--min-severity <...>] [--pack <...>] [--json]`.
pub async fn run_findings_command(
    start_dir: &Path,
    capture_id: Option<&str>,
    min_severity: Option<SeverityArg>,
    pack: Option<PackArg>,
    json_out: bool,
) -> Result<String, String> {
    let min_class = min_severity.map(SeverityArg::into_rule_class);
    let audit_pack = pack.map(PackArg::into_audit_pack);

    let findings = if let Some(info) = resolve_live_daemon_async(start_dir).await {
        let client = build_cli_client()?;
        let url = format!("http://127.0.0.1:{}/api/findings", info.ports.ui);
        let mut req = client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", info.token));
        if let Some(cid) = capture_id {
            req = req.query(&[("capture_id", cid)]);
        }
        if let Some(cls) = min_class {
            req = req.query(&[("min_severity", cls.as_str())]);
        }
        if let Some(p) = audit_pack {
            req = req.query(&[("pack", p.as_str())]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("failed to contact daemon: {e}"))?;
        parse_api_response::<Vec<Finding>>(resp).await?
    } else {
        let all =
            list_findings_offline(start_dir, capture_id.map(str::to_owned), min_class).await?;
        match audit_pack {
            Some(p) => all
                .into_iter()
                .filter(|f| finding_matches_pack(&f.rule_id, p))
                .collect(),
            None => all,
        }
    };

    if json_out {
        let enriched: Vec<serde_json::Value> = findings.iter().map(enrich_finding_json).collect();
        serde_json::to_string_pretty(&enriched).map_err(|e| e.to_string())
    } else {
        Ok(format_findings(&findings))
    }
}

async fn list_findings_offline(
    start_dir: &Path,
    capture_id: Option<String>,
    min_severity: Option<RuleClass>,
) -> Result<Vec<Finding>, String> {
    let start_dir_owned = start_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let Some(db_path) = existing_db_path(&start_dir_owned) else {
            return Ok(Vec::new());
        };
        let store = SqliteStore::open(&db_path).map_err(|e| e.to_string())?;
        store
            .list_findings_filtered(capture_id.as_deref(), min_severity)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Formats findings ordered Critical -> High -> Performance.
#[must_use]
pub fn format_findings(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "no findings detected".to_owned();
    }
    findings
        .iter()
        .map(|f| {
            let sev = match f.class {
                RuleClass::Critical => "CRITICAL",
                RuleClass::High => "HIGH",
                RuleClass::Performance => "PERFORMANCE",
            };
            let attr = f.attribution.map_or("none", |a| a.as_str());
            let meta_line = rule_meta(&f.rule_id).map_or_else(String::new, |m| {
                format!(
                    "\n  pack: {} [{}]",
                    m.pack.label(),
                    m.standards.join(", ")
                )
            });
            format!(
                "[{sev}] {} on `{}` (occurrences={}, attribution={attr})\n  {}{meta_line}\n  why: {}\n  fix: {}",
                f.rule_id, f.route, f.occurrences, f.summary, f.why, f.fix_direction
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}
