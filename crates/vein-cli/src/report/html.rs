//! Self-contained, XSS-safe single-file HTML5 audit report renderer.

use super::markdown::compute_audit_pack_rows;
use std::fmt::Write as _;
use vein_core::compare::{CompareOutput, FindingDiffItem};
use vein_core::event::{Capture, Finding, RuleClass};

const DARK_CSS: &str = r#"
:root{color-scheme:dark;--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--ok:#3fb950;--bad:#f85149;--crit:#f85149;--high:#d29922;--perf:#58a6ff;--code:#1f242c;}
*{box-sizing:border-box}
body{margin:0;padding:2rem 1.25rem;background:var(--bg);color:var(--fg);font:14px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}
.wrap{max-width:980px;margin:0 auto;}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:1rem;padding-bottom:1.25rem;border-bottom:1px solid var(--border);margin-bottom:1.5rem;}
h1{margin:0 0 .35rem;font-size:1.45rem;line-height:1.25;word-break:break-word;}
h2{margin:1.5rem 0 .65rem;font-size:1.05rem;color:var(--fg);}
.meta{color:var(--muted);font-size:.86rem;}
.pill{display:inline-block;padding:.25rem .7rem;border-radius:999px;font-weight:600;font-size:.82rem;border:1px solid currentColor;}
.pill.clean{color:var(--ok);background:rgba(63,185,80,.12);}
.pill.dirty{color:var(--bad);background:rgba(248,81,73,.12);}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.75rem;margin-bottom:1.25rem;}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:.85rem 1rem;}
.card .k{color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;}
.card .v{font-size:1.2rem;font-weight:600;margin-top:.2rem;}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:8px;overflow:hidden;margin-bottom:1rem;}
th,td{padding:.55rem .75rem;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;}
th{color:var(--muted);font-size:.8rem;font-weight:600;background:rgba(255,255,255,.02);}
tr:last-child td{border-bottom:none;}
.num{text-align:right;font-variant-numeric:tabular-nums;}
.badge{display:inline-block;padding:.1rem .45rem;border-radius:4px;font-size:.75rem;font-weight:600;text-transform:uppercase;}
.badge.critical{color:var(--crit);border:1px solid rgba(248,81,73,.45);background:rgba(248,81,73,.12);}
.badge.high{color:var(--high);border:1px solid rgba(210,153,34,.45);background:rgba(210,153,34,.12);}
.badge.performance{color:var(--perf);border:1px solid rgba(88,166,255,.45);background:rgba(88,166,255,.12);}
ul.list{list-style:none;padding:0;margin:0 0 1rem;display:flex;flex-direction:column;gap:.55rem;}
ul.list li{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:.75rem .95rem;}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.84rem;background:var(--code);border-radius:4px;}
code{padding:.1rem .35rem;}
pre{padding:.85rem 1rem;overflow-x:auto;border:1px solid var(--border);}
.muted{color:var(--muted);font-size:.86rem;margin-top:.25rem;}
"#;

/// Escapes `&`, `<`, `>`, `"`, and `'` for safe HTML5 text and attribute output.
#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a single-capture audit report as a self-contained single-file HTML5 document.
#[must_use]
pub fn render_single_capture_report_html(
    capture: &Capture,
    request_count: usize,
    findings: &[Finding],
    mermaid: Option<&str>,
) -> String {
    let title = format!("Vein capture report: {}", capture.label);
    let subtitle = format!("Capture ID: {}", capture.id);
    let is_clean = findings.is_empty();
    let verdict = if is_clean {
        "Verdict: clean.".to_owned()
    } else {
        format!("Verdict: not clean ({} findings).", findings.len())
    };

    let mut metrics = String::new();
    let _ = write!(
        metrics,
        "<div class=\"grid\">\
         <div class=\"card\"><div class=\"k\">Capture</div><div class=\"v\">{}</div></div>\
         <div class=\"card\"><div class=\"k\">Requests</div><div class=\"v\">{request_count}</div></div>\
         <div class=\"card\"><div class=\"k\">Findings</div><div class=\"v\">{}</div></div>\
         </div>",
        escape_html(&capture.label),
        findings.len(),
    );

    let mut body = String::new();
    let _ = writeln!(body, "<h2>Findings ({})</h2>", findings.len());
    if findings.is_empty() {
        body.push_str("<p class=\"muted\">No findings detected in this capture.</p>");
    } else {
        body.push_str("<ul class=\"list\">");
        for f in findings {
            let sev = severity_class(f.class);
            let _ = writeln!(
                body,
                "<li>\
                 <div><span class=\"badge {sev}\">{}</span> <code>{}</code> on <code>{}</code></div>\
                 <div>{}</div>\
                 <div class=\"muted\">Why: {} · Fix: {}</div>\
                 </li>",
                escape_html(sev),
                escape_html(&f.rule_id),
                escape_html(&f.endpoint()),
                escape_html(&f.summary),
                escape_html(&f.why),
                escape_html(&f.fix_direction),
            );
        }
        body.push_str("</ul>");
    }

    append_audit_pack_html(&mut body, findings.iter().map(|f| f.rule_id.as_str()));
    append_mermaid_html(&mut body, mermaid);

    wrap_html_doc(&title, &subtitle, &verdict, is_clean, &metrics, &body)
}

/// Renders a comparison (`before` vs `after`) audit report as a self-contained HTML5 document.
#[must_use]
pub fn render_compare_report_html(diff: &CompareOutput, mermaid: Option<&str>) -> String {
    let t = &diff.totals;
    let title = format!("Vein report: {} vs {}", diff.before.label, diff.after.label);
    let subtitle = format!(
        "Before: {} · After: {}",
        diff.before.capture_id, diff.after.capture_id
    );
    let is_clean =
        t.findings_open_count == 0 && t.findings_untested_count == 0 && t.findings_new_count == 0;
    let verdict = if is_clean {
        "Verdict: clean.".to_owned()
    } else {
        format!(
            "Verdict: not clean: {} open, {} not tested, {} new.",
            t.findings_open_count, t.findings_untested_count, t.findings_new_count
        )
    };

    let mut metrics = String::new();
    let _ = writeln!(
        metrics,
        "<table><thead><tr><th>Metric</th><th class=\"num\">Before</th><th class=\"num\">After</th></tr></thead><tbody>\
         <tr><td>Requests</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>\
         <tr><td>Avg SQL / request</td><td class=\"num\">{:.2}</td><td class=\"num\">{:.2}</td></tr>\
         <tr><td>p95 DB time</td><td class=\"num\">{} ms</td><td class=\"num\">{} ms</td></tr>\
         </tbody></table>",
        t.before_requests,
        t.after_requests,
        t.before_avg_queries_per_req,
        t.after_avg_queries_per_req,
        t.before_p95_db_ms,
        t.after_p95_db_ms,
    );

    let mut body = String::new();
    append_diff_html(&mut body, "Resolved", &diff.findings_resolved);
    append_diff_html(&mut body, "Open (still present)", &diff.findings_open);
    append_diff_html(&mut body, "Not tested in After", &diff.findings_untested);
    append_diff_html(&mut body, "New regressions", &diff.findings_new);

    if !diff.only_in_after.is_empty() {
        let _ = writeln!(
            body,
            "<h2>Only in After ({})</h2><ul class=\"list\">",
            diff.only_in_after.len()
        );
        for ep in &diff.only_in_after {
            let _ = writeln!(body, "<li><code>{}</code></li>", escape_html(ep));
        }
        body.push_str("</ul>");
    }

    append_audit_pack_html(
        &mut body,
        diff.findings_open
            .iter()
            .chain(diff.findings_new.iter())
            .map(|item| item.rule_id.as_str()),
    );
    append_mermaid_html(&mut body, mermaid);

    wrap_html_doc(&title, &subtitle, &verdict, is_clean, &metrics, &body)
}

fn append_diff_html(out: &mut String, title: &str, items: &[FindingDiffItem]) {
    let _ = writeln!(out, "<h2>{} ({})</h2>", escape_html(title), items.len());
    if items.is_empty() {
        out.push_str("<p class=\"muted\">None</p>");
        return;
    }
    out.push_str("<ul class=\"list\">");
    for item in items {
        let sev = severity_class(item.class);
        let _ = writeln!(
            out,
            "<li><span class=\"badge {sev}\">{}</span> <code>{}</code> on <code>{}</code>: {}</li>",
            escape_html(sev),
            escape_html(&item.rule_id),
            escape_html(&item.endpoint),
            escape_html(&item.summary),
        );
    }
    out.push_str("</ul>");
}

fn append_audit_pack_html<'a>(out: &mut String, rule_ids: impl IntoIterator<Item = &'a str>) {
    let rows = compute_audit_pack_rows(rule_ids);
    out.push_str("<h2>Audit Pack Breakdown</h2>");
    out.push_str("<table><thead><tr><th>Pack</th><th class=\"num\">Findings</th><th>Standards Impacted</th></tr></thead><tbody>");
    for row in rows {
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td class=\"num\">{}</td><td>{}</td></tr>",
            escape_html(row.label),
            row.count,
            escape_html(&row.standards),
        );
    }
    out.push_str("</tbody></table>");
}

fn append_mermaid_html(out: &mut String, mermaid: Option<&str>) {
    if let Some(m) = mermaid {
        let _ = writeln!(out, "<h2>Flow sequence</h2><pre>{}</pre>", escape_html(m));
    }
}

fn wrap_html_doc(
    title: &str,
    subtitle: &str,
    verdict: &str,
    is_clean: bool,
    metrics_html: &str,
    body_html: &str,
) -> String {
    let pill_class = if is_clean { "clean" } else { "dirty" };
    let esc_title = escape_html(title);
    let esc_subtitle = escape_html(subtitle);
    let esc_verdict = escape_html(verdict);
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n\
         <meta charset=\"utf-8\" />\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n\
         <title>{esc_title}</title>\n\
         <style>{DARK_CSS}</style>\n\
         </head>\n<body>\n<div class=\"wrap\">\n\
         <header>\n  <div><h1>{esc_title}</h1><div class=\"meta\">{esc_subtitle}</div></div>\n  \
         <div class=\"pill {pill_class}\">{esc_verdict}</div>\n</header>\n\
         {metrics_html}\n{body_html}\n\
         </div>\n</body>\n</html>\n"
    )
}

const fn severity_class(class: RuleClass) -> &'static str {
    class.as_str()
}
