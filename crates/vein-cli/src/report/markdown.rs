//! Markdown report rendering and shared Audit Pack breakdown computation.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use vein_core::compare::{CompareOutput, FindingDiffItem};
use vein_core::event::{Capture, Finding};
use vein_core::rules::{AuditPack, rule_meta};

pub(in crate::report) struct AuditPackRow {
    pub(in crate::report) label: &'static str,
    pub(in crate::report) count: usize,
    pub(in crate::report) standards: String,
}

pub(in crate::report) fn compute_audit_pack_rows<'a>(
    rule_ids: impl IntoIterator<Item = &'a str>,
) -> Vec<AuditPackRow> {
    const PACKS: [AuditPack; 5] = [
        AuditPack::Security,
        AuditPack::Integrity,
        AuditPack::Performance,
        AuditPack::Hygiene,
        AuditPack::AiAgentic,
    ];
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    let mut standards: HashMap<&'static str, BTreeSet<&'static str>> = HashMap::new();

    for id in rule_ids {
        let Some(meta) = rule_meta(id) else {
            continue;
        };
        let key = meta.pack.as_str();
        *counts.entry(key).or_insert(0) += 1;
        standards.entry(key).or_default().extend(meta.standards);
    }

    PACKS
        .into_iter()
        .map(|pack| {
            let key = pack.as_str();
            let count = counts.get(key).copied().unwrap_or(0);
            let tags = standards
                .get(key)
                .filter(|set| !set.is_empty())
                .map_or_else(
                    || "–".to_owned(),
                    |set| set.iter().copied().collect::<Vec<_>>().join(", "),
                );
            AuditPackRow {
                label: pack.label(),
                count,
                standards: tags,
            }
        })
        .collect()
}

/// Renders an honest Markdown comparison report sourced strictly from [`CompareOutput`].
#[must_use]
pub fn render_compare_report_markdown(diff: &CompareOutput, mermaid: Option<&str>) -> String {
    let t = &diff.totals;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Vein report: `{}` vs `{}`\n",
        diff.before.label, diff.after.label
    );
    let _ = writeln!(out, "| | Before | After |");
    let _ = writeln!(out, "| :--- | ---: | ---: |");
    let _ = writeln!(
        out,
        "| Requests | {} | {} |",
        t.before_requests, t.after_requests
    );
    let _ = writeln!(
        out,
        "| Avg SQL / request | {:.2} | {:.2} |",
        t.before_avg_queries_per_req, t.after_avg_queries_per_req
    );
    let _ = writeln!(
        out,
        "| p95 DB time | {} ms | {} ms |\n",
        t.before_p95_db_ms, t.after_p95_db_ms
    );

    append_diff_section(&mut out, "Resolved", &diff.findings_resolved);
    append_diff_section(&mut out, "Open (still present)", &diff.findings_open);
    append_diff_section(&mut out, "Not tested in After", &diff.findings_untested);
    append_diff_section(&mut out, "New regressions", &diff.findings_new);

    if !diff.only_in_after.is_empty() {
        let _ = writeln!(out, "## Only in After ({})", diff.only_in_after.len());
        for ep in &diff.only_in_after {
            let _ = writeln!(out, "- `{ep}`");
        }
        out.push('\n');
    }

    append_audit_pack_breakdown(
        &mut out,
        diff.findings_open
            .iter()
            .chain(diff.findings_new.iter())
            .map(|item| item.rule_id.as_str()),
    );

    if let Some(m) = mermaid {
        let _ = writeln!(out, "## Flow sequence\n\n{m}\n");
    }

    let is_clean =
        t.findings_open_count == 0 && t.findings_untested_count == 0 && t.findings_new_count == 0;
    if is_clean {
        let _ = writeln!(out, "**Verdict:** clean.");
    } else {
        let _ = writeln!(
            out,
            "**Verdict:** not clean: {} open, {} not tested, {} new.",
            t.findings_open_count, t.findings_untested_count, t.findings_new_count
        );
    }

    out
}

/// Renders a Markdown audit report for a single capture window.
#[must_use]
pub fn render_single_capture_report_markdown(
    capture: &Capture,
    request_count: usize,
    findings: &[Finding],
    mermaid: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Vein capture report: `{}` (`{}`)\n",
        capture.label, capture.id
    );
    let _ = writeln!(out, "- Requests: {request_count}");
    let _ = writeln!(out, "- Findings: {}\n", findings.len());

    if findings.is_empty() {
        out.push_str("## Findings (0)\n- None\n\n");
    } else {
        let _ = writeln!(out, "## Findings ({})", findings.len());
        for f in findings {
            let _ = writeln!(
                out,
                "- `{}` ({}) on `{}`: {}",
                f.rule_id,
                f.class.as_str(),
                f.endpoint(),
                f.summary
            );
        }
        out.push('\n');
    }

    append_audit_pack_breakdown(&mut out, findings.iter().map(|f| f.rule_id.as_str()));

    if let Some(m) = mermaid {
        let _ = writeln!(out, "## Flow sequence\n\n{m}\n");
    }

    if findings.is_empty() {
        out.push_str("**Verdict:** clean.\n");
    } else {
        let _ = writeln!(out, "**Verdict:** not clean: {} findings.", findings.len());
    }
    out
}

fn append_audit_pack_breakdown<'a>(out: &mut String, rule_ids: impl IntoIterator<Item = &'a str>) {
    out.push_str("## Audit Pack Breakdown\n\n");
    out.push_str("| Pack | Findings | Standards Impacted |\n");
    out.push_str("| :--- | ---: | :--- |\n");
    for row in compute_audit_pack_rows(rule_ids) {
        let _ = writeln!(out, "| {} | {} | {} |", row.label, row.count, row.standards);
    }
    out.push('\n');
}

fn append_diff_section(out: &mut String, title: &str, items: &[FindingDiffItem]) {
    let _ = writeln!(out, "## {title} ({})", items.len());
    if items.is_empty() {
        out.push_str("- None\n\n");
        return;
    }
    for item in items {
        let _ = writeln!(
            out,
            "- `{}` ({}) on `{}`: {}",
            item.rule_id,
            item.class.as_str(),
            item.endpoint,
            item.summary
        );
    }
    out.push('\n');
}
