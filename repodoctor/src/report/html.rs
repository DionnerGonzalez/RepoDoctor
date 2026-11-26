//! Self-contained HTML5 + CSS3 + inline SVG report generator (zero JavaScript).

use crate::error::{RepoDoctorError, Result};
use crate::models::{AuditReport, CheckStatus, Severity};
use crate::report::terminal::format_bytes;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// Escapes HTML special characters to prevent markup injection from filenames or snippets.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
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

fn severity_class(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "sev-critical",
        Severity::High => "sev-high",
        Severity::Medium => "sev-medium",
        Severity::Low => "sev-low",
        Severity::Info => "sev-info",
    }
}

fn score_color(score: u8) -> &'static str {
    match score {
        85..=100 => "#16a34a",
        65..=84 => "#d97706",
        _ => "#dc2626",
    }
}

/// Renders an `AuditReport` into a standalone, zero-JS, printable HTML5 document.
#[must_use]
pub fn render_html(report: &AuditReport) -> String {
    let mut html = String::with_capacity(32 * 1024);

    let overall = report.health.overall;
    let gauge_color = score_color(overall);
    let circumference = 2.0 * std::f64::consts::PI * 52.0;
    let dash_offset = circumference * (1.0 - f64::from(overall) / 100.0);

    let critical_cnt = report
        .health
        .severity_counts
        .get("CRITICAL")
        .copied()
        .unwrap_or(0);
    let high_cnt = report
        .health
        .severity_counts
        .get("HIGH")
        .copied()
        .unwrap_or(0);
    let medium_cnt = report
        .health
        .severity_counts
        .get("MEDIUM")
        .copied()
        .unwrap_or(0);
    let low_cnt = report
        .health
        .severity_counts
        .get("LOW")
        .copied()
        .unwrap_or(0);
    let info_cnt = report
        .health
        .severity_counts
        .get("INFO")
        .copied()
        .unwrap_or(0);

    let _ = writeln!(
        html,
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RepoDoctor Audit — {repo_name}</title>
<style>
  :root {{
    --bg: #f8fafc;
    --surface: #ffffff;
    --surface-2: #f1f5f9;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #475569;
    --accent: #0284c7;
    --pass: #16a34a;
    --warn: #d97706;
    --fail: #dc2626;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-2: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    font-size: 14px;
  }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 24px 20px 48px; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 24px;
    margin-bottom: 20px;
  }}
  .title-block h1 {{ margin: 0 0 6px; font-size: 24px; letter-spacing: -0.02em; }}
  .meta {{ color: var(--muted); font-size: 13px; }}
  .meta code {{
    background: var(--surface-2);
    padding: 2px 6px;
    border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }}
  .gauge-wrap {{ display: flex; align-items: center; gap: 16px; }}
  .grade-label {{ font-size: 13px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }}
  .grade-value {{ font-size: 28px; font-weight: 800; }}
  .grid-4 {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px;
    margin-bottom: 20px;
  }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px;
  }}
  .card h2 {{ margin: 0 0 12px; font-size: 16px; }}
  .kpi-label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .kpi-val {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
  .kpi-sub {{ color: var(--muted); font-size: 12px; margin-top: 4px; }}
  .bars {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px 24px; }}
  .bar-row {{ display: flex; flex-direction: column; gap: 5px; }}
  .bar-head {{ display: flex; justify-content: space-between; font-weight: 600; font-size: 13px; }}
  .bar-track {{ height: 9px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 999px; }}
  .badges {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }}
  .badge {{
    display: inline-block;
    padding: 3px 9px;
    border-radius: 6px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }}
  .sev-critical {{ background: #991b1b; color: #fff; }}
  .sev-high {{ background: #dc2626; color: #fff; }}
  .sev-medium {{ background: #d97706; color: #fff; }}
  .sev-low {{ background: #0284c7; color: #fff; }}
  .sev-info {{ background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); }}
  .st-pass {{ background: #16a34a22; color: #16a34a; border: 1px solid #16a34a55; }}
  .st-warn {{ background: #d9770622; color: #d97706; border: 1px solid #d9770655; }}
  .st-fail {{ background: #dc262622; color: #dc2626; border: 1px solid #dc262655; }}
  section.panel {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px 20px;
    margin-bottom: 18px;
  }}
  section.panel h2 {{ margin: 0 0 14px; font-size: 17px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }}
  code.path {{
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    background: var(--surface-2);
    padding: 2px 5px;
    border-radius: 4px;
    word-break: break-all;
  }}
  details {{
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 14px;
    margin-bottom: 10px;
    background: var(--surface);
  }}
  summary {{ cursor: pointer; font-weight: 600; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .finding-body {{ margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--border); font-size: 13px; }}
  .lang-bar {{ display: flex; height: 14px; border-radius: 7px; overflow: hidden; background: var(--surface-2); margin-bottom: 14px; }}
  footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 28px; }}
  @media print {{
    body {{ background: #fff; color: #000; }}
    details {{ break-inside: avoid; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="title-block">
      <h1>RepoDoctor Audit: {repo_name}</h1>
      <div class="meta">
        Path: <code>{repo_path}</code> &bull;
        Generated: {timestamp} &bull;
        Duration: {duration} ms &bull;
        Host OS: {host_os}
      </div>
      <div class="badges">
        <span class="badge sev-critical">Critical: {critical_cnt}</span>
        <span class="badge sev-high">High: {high_cnt}</span>
        <span class="badge sev-medium">Medium: {medium_cnt}</span>
        <span class="badge sev-low">Low: {low_cnt}</span>
        <span class="badge sev-info">Info: {info_cnt}</span>
      </div>
    </div>
    <div class="gauge-wrap">
      <svg width="128" height="128" viewBox="0 0 128 128" aria-label="Health Score Gauge">
        <circle cx="64" cy="64" r="52" fill="none" stroke="var(--surface-2)" stroke-width="11"/>
        <circle cx="64" cy="64" r="52" fill="none" stroke="{gauge_color}" stroke-width="11"
          stroke-linecap="round"
          stroke-dasharray="{circumference:.2}"
          stroke-dashoffset="{dash_offset:.2}"
          transform="rotate(-90 64 64)"/>
        <text x="64" y="61" text-anchor="middle" fill="currentColor" font-size="26" font-weight="800">{overall}</text>
        <text x="64" y="81" text-anchor="middle" fill="var(--muted)" font-size="12" font-weight="600">/ 100</text>
      </svg>
      <div>
        <div class="grade-label">Health Grade</div>
        <div class="grade-value" style="color:{gauge_color}">{grade}</div>
      </div>
    </div>
  </header>

  <div class="grid-4">
    <div class="card">
      <div class="kpi-label">Repository Size</div>
      <div class="kpi-val">{total_files} files</div>
      <div class="kpi-sub">{total_size} across {total_dirs} directories (max depth {max_depth})</div>
    </div>
    <div class="card">
      <div class="kpi-label">Source Code (SLOC)</div>
      <div class="kpi-val">{sloc}</div>
      <div class="kpi-sub">{src_files} files &bull; {comment_ratio:.1}% comments &bull; avg complexity {avg_comp:.1}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Dependencies &amp; License</div>
      <div class="kpi-val">{deps_total} deps</div>
      <div class="kpi-sub">{manifests} manifests &bull; {unpinned} unpinned &bull; License: {primary_lic}</div>
    </div>
    <div class="card">
      <div class="kpi-label">Secrets &amp; Duplicates</div>
      <div class="kpi-val">{secret_cnt} secrets</div>
      <div class="kpi-sub">{dup_groups} duplicate groups ({wasted_bytes} wasted)</div>
    </div>
  </div>

  <section class="panel">
    <h2>Category Health Breakdown</h2>
    <div class="bars">"#,
        repo_name = escape_html(&report.repository_name),
        repo_path = escape_html(&report.repository_path),
        timestamp = report.generated_at.to_rfc3339(),
        duration = report.duration_ms,
        host_os = escape_html(&report.host_os),
        grade = report.health.grade,
        total_files = report.structure.total_files,
        total_size = format_bytes(report.structure.total_bytes),
        total_dirs = report.structure.total_directories,
        max_depth = report.structure.max_depth,
        sloc = report.code.total_code_lines,
        src_files = report.code.total_source_files,
        comment_ratio = report.code.comment_ratio_percent,
        avg_comp = report.code.average_complexity,
        deps_total = report.dependencies.total_declared,
        manifests = report.dependencies.manifests.len(),
        unpinned = report.dependencies.unpinned_count,
        primary_lic = escape_html(report.licenses.primary_license.as_deref().unwrap_or("None")),
        secret_cnt = report.secrets.total_findings,
        dup_groups = report.duplicates.duplicate_group_count,
        wasted_bytes = format_bytes(report.duplicates.total_wasted_bytes),
    );

    let cat_rows = [
        ("Security & Secrets", report.health.categories.security),
        ("Dependencies", report.health.categories.dependencies),
        ("Repository Structure", report.health.categories.structure),
        ("Code Quality", report.health.categories.code),
        ("Licenses & Compliance", report.health.categories.licenses),
        ("Storage Deduplication", report.health.categories.duplicates),
    ];
    for (label, score) in cat_rows {
        let col = score_color(score);
        let _ = writeln!(
            html,
            r#"      <div class="bar-row">
        <div class="bar-head"><span>{label}</span><span>{score}/100</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:{score}%;background:{col}"></div></div>
      </div>"#
        );
    }
    html.push_str("    </div>\n  </section>\n");

    // Findings Section
    let _ = writeln!(
        html,
        r#"  <section class="panel">
    <h2>Audit Findings ({})</h2>"#,
        report.findings.len()
    );
    if report.findings.is_empty() {
        html.push_str("    <p>No issues detected. Repository passed all active checks.</p>\n");
    } else {
        for (idx, f) in report.findings.iter().enumerate() {
            let open_attr = if idx < 5 && f.severity >= Severity::High {
                " open"
            } else {
                ""
            };
            let loc = match (&f.file, f.line) {
                (Some(p), Some(l)) => {
                    format!(r#"<code class="path">{}:{}</code>"#, escape_html(p), l)
                }
                (Some(p), None) => format!(r#"<code class="path">{}</code>"#, escape_html(p)),
                _ => String::new(),
            };
            let snippet_html = f
                .snippet
                .as_ref()
                .map(|s| {
                    format!(
                        r#"<p><strong>Snippet:</strong> <code class="path">{}</code></p>"#,
                        escape_html(s)
                    )
                })
                .unwrap_or_default();

            let _ = writeln!(
                html,
                r#"    <details{open_attr}>
      <summary>
        <span class="badge {sev_cls}">{sev}</span>
        <span>{rule_id}</span>
        <span>{title}</span>
        {loc}
      </summary>
      <div class="finding-body">
        <p>{message}</p>
        {snippet_html}
        <p><strong>Recommendation:</strong> {rec}</p>
      </div>
    </details>"#,
                sev_cls = severity_class(f.severity),
                sev = f.severity.as_str(),
                rule_id = escape_html(&f.rule_id),
                title = escape_html(&f.title),
                message = escape_html(&f.message),
                rec = escape_html(&f.recommendation),
            );
        }
    }
    html.push_str("  </section>\n");

    // Language Breakdown Section
    html.push_str("  <section class=\"panel\">\n    <h2>Language Breakdown</h2>\n");
    if !report.code.languages.is_empty() {
        let palette = [
            "#0284c7", "#16a34a", "#d97706", "#9333ea", "#e11d48", "#0d9488", "#64748b",
        ];
        html.push_str("    <div class=\"lang-bar\">\n");
        for (i, lang) in report.code.languages.iter().enumerate() {
            if lang.share_percent > 0.0 {
                let col = palette[i % palette.len()];
                let _ = writeln!(
                    html,
                    r#"      <div style="width:{:.1}%;background:{col}" title="{}: {:.1}%"></div>"#,
                    lang.share_percent,
                    escape_html(&lang.language),
                    lang.share_percent
                );
            }
        }
        html.push_str("    </div>\n");
        html.push_str(
            "    <table><thead><tr><th>Language</th><th>Files</th><th>SLOC</th><th>Comments</th><th>Blanks</th><th>Share</th><th>Avg Complexity</th></tr></thead><tbody>\n",
        );
        for lang in &report.code.languages {
            let _ = writeln!(
                html,
                "      <tr><td><strong>{}</strong></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{:.1}%</td><td>{:.1}</td></tr>",
                escape_html(&lang.language),
                lang.files,
                lang.code_lines,
                lang.comment_lines,
                lang.blank_lines,
                lang.share_percent,
                lang.avg_complexity
            );
        }
        html.push_str("    </tbody></table>\n");
    } else {
        html.push_str("    <p>No recognized source code files analyzed.</p>\n");
    }
    html.push_str("  </section>\n");

    // Hygiene Checklist + Dependencies + Duplicates grid
    html.push_str("  <section class=\"panel\">\n    <h2>Repository Hygiene Checklist</h2>\n");
    html.push_str(
        "    <table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>\n",
    );
    for chk in &report.structure.hygiene_checks {
        let (cls, lbl) = match chk.status {
            CheckStatus::Pass => ("st-pass", "PASS"),
            CheckStatus::Warn => ("st-warn", "WARN"),
            CheckStatus::Fail => ("st-fail", "FAIL"),
        };
        let _ = writeln!(
            html,
            r#"      <tr><td>{}</td><td><span class="badge {cls}">{lbl}</span></td><td>{}</td></tr>"#,
            escape_html(&chk.name),
            escape_html(&chk.detail)
        );
    }
    html.push_str("    </tbody></table>\n  </section>\n");

    // Dependencies Table
    html.push_str(
        "  <section class=\"panel\">\n    <h2>Dependency Manifests &amp; Licenses</h2>\n",
    );
    if report.dependencies.manifests.is_empty() {
        html.push_str("    <p>No package manifests detected.</p>\n");
    } else {
        html.push_str("    <table><thead><tr><th>Ecosystem</th><th>Manifest</th><th>Runtime</th><th>Dev/Other</th><th>Lockfile</th></tr></thead><tbody>\n");
        for m in &report.dependencies.manifests {
            let lock = m
                .lockfile_path
                .as_deref()
                .map(escape_html)
                .unwrap_or_else(|| "Missing".to_owned());
            let _ = writeln!(
                html,
                "      <tr><td>{}</td><td><code class=\"path\">{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&m.ecosystem.to_string()),
                escape_html(&m.path),
                m.runtime_count,
                m.dev_count,
                lock
            );
        }
        html.push_str("    </tbody></table>\n");
    }
    html.push_str("  </section>\n");

    // Duplicate File Groups
    if !report.duplicates.groups.is_empty() {
        html.push_str(
            "  <section class=\"panel\">\n    <h2>Exact Duplicate Files (SHA-256)</h2>\n",
        );
        html.push_str("    <table><thead><tr><th>SHA-256 (prefix)</th><th>Size</th><th>Wasted</th><th>Paths</th></tr></thead><tbody>\n");
        for g in report.duplicates.groups.iter().take(25) {
            let paths = g
                .paths
                .iter()
                .map(|p| format!("<code class=\"path\">{}</code>", escape_html(p)))
                .collect::<Vec<_>>()
                .join("<br>");
            let short_hash: String = g.sha256.chars().take(12).collect();
            let _ = writeln!(
                html,
                "      <tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                short_hash,
                format_bytes(g.file_size_bytes),
                format_bytes(g.wasted_bytes),
                paths
            );
        }
        html.push_str("    </tbody></table>\n  </section>\n");
    }

    let _ = writeln!(
        html,
        r#"  <footer>
    Generated by <strong>RepoDoctor v{}</strong> &bull; Schema v{} &bull; Self-contained static HTML (no external assets or scripts)
  </footer>
</div>
</body>
</html>"#,
        escape_html(&report.tool_version),
        escape_html(&report.schema_version)
    );

    html
}

/// Writes the rendered HTML audit report to `path`.
pub fn write_html_file(report: &AuditReport, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| RepoDoctorError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let html = render_html(report);
    fs::write(path, html).map_err(|source| RepoDoctorError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_repository;
    use crate::config::RepoDoctorConfig;
    use tempfile::TempDir;

    #[test]
    fn html_escapes_malicious_characters_and_contains_no_scripts() {
        assert_eq!(
            escape_html("<script>alert(1)</script>"),
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        );

        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("README.md"),
            "# Test Repo\n\nContent here for testing.\n",
        )
        .expect("write");
        let report = audit_repository(dir.path(), &RepoDoctorConfig::default()).expect("audit");
        let html = render_html(&report);
        assert!(html.contains("<!doctype html>"));
        assert!(!html.contains("<script"));
        assert!(html.contains("RepoDoctor Audit"));
    }
}
