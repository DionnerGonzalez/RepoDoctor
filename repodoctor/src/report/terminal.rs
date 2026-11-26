//! Structured terminal summary renderer for CLI output.

use crate::models::{AuditReport, CheckStatus, DiffReport, Severity};
use colored::Colorize;

/// Formats a byte count into human-readable units (B, KiB, MiB, GiB).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn color_severity(sev: Severity) -> colored::ColoredString {
    match sev {
        Severity::Critical => "CRITICAL".bright_red().bold(),
        Severity::High => "HIGH".red().bold(),
        Severity::Medium => "MEDIUM".yellow().bold(),
        Severity::Low => "LOW".cyan(),
        Severity::Info => "INFO".dimmed(),
    }
}

fn score_bar(score: u8) -> String {
    let filled = (usize::from(score) * 20) / 100;
    let empty = 20 - filled;
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(empty));
    let colored_bar = if score >= 85 {
        bar.green()
    } else if score >= 65 {
        bar.yellow()
    } else {
        bar.red()
    };
    format!("{colored_bar} {score:>3}/100")
}

/// Prints a concise, high-signal terminal audit report to stdout.
pub fn print_summary(report: &AuditReport, verbose: bool) {
    println!();
    println!(
        "{} {} {}",
        "RepoDoctor".bold().cyan(),
        format!("v{}", report.tool_version).dimmed(),
        "— Repository Audit Report".bold()
    );
    println!("{}", "═".repeat(72).dimmed());
    println!("  Repository : {}", report.repository_name.bold());
    println!("  Path       : {}", report.repository_path.dimmed());
    println!(
        "  Scanned    : {} files ({} text, {} binary) | {} | {} ms",
        report.structure.total_files,
        report.structure.text_files,
        report.structure.binary_files,
        format_bytes(report.structure.total_bytes),
        report.duration_ms
    );

    let grade_badge = match report.health.overall {
        88..=100 => format!("{} ({}/100)", report.health.grade, report.health.overall)
            .green()
            .bold(),
        65..=87 => format!("{} ({}/100)", report.health.grade, report.health.overall)
            .yellow()
            .bold(),
        _ => format!("{} ({}/100)", report.health.grade, report.health.overall)
            .red()
            .bold(),
    };
    println!("  Health     : {grade_badge}");
    println!();

    println!("{}", "Category Scores".bold().underline());
    println!(
        "  Security      : {}",
        score_bar(report.health.categories.security)
    );
    println!(
        "  Dependencies  : {}",
        score_bar(report.health.categories.dependencies)
    );
    println!(
        "  Structure     : {}",
        score_bar(report.health.categories.structure)
    );
    println!(
        "  Code Quality  : {}",
        score_bar(report.health.categories.code)
    );
    println!(
        "  Licenses      : {}",
        score_bar(report.health.categories.licenses)
    );
    println!(
        "  Duplicates    : {}",
        score_bar(report.health.categories.duplicates)
    );
    println!();

    println!("{}", "Key Metrics".bold().underline());
    println!(
        "  Code          : {} SLOC | {} comments ({:.1}%) | avg complexity {:.1} | {} debt markers",
        report.code.total_code_lines,
        report.code.total_comment_lines,
        report.code.comment_ratio_percent,
        report.code.average_complexity,
        report.code.tech_debt_total
    );
    println!(
        "  Dependencies  : {} manifests | {} declared ({} unpinned) | {} locked",
        report.dependencies.manifests.len(),
        report.dependencies.total_declared,
        report.dependencies.unpinned_count,
        report.dependencies.total_locked_packages
    );
    println!(
        "  License       : {}",
        report
            .licenses
            .primary_license
            .as_deref()
            .unwrap_or("None detected")
    );
    println!(
        "  Duplicates    : {} groups ({} redundant files, {} wasted)",
        report.duplicates.duplicate_group_count,
        report.duplicates.redundant_file_count,
        format_bytes(report.duplicates.total_wasted_bytes)
    );
    println!();

    println!("{}", "Hygiene Checklist".bold().underline());
    for item in &report.structure.hygiene_checks {
        let icon = match item.status {
            CheckStatus::Pass => "PASS".green().bold(),
            CheckStatus::Warn => "WARN".yellow().bold(),
            CheckStatus::Fail => "FAIL".red().bold(),
        };
        println!("  [{icon}] {:<40} {}", item.name, item.detail.dimmed());
    }
    println!();

    if report.findings.is_empty() {
        println!("{}", "No audit findings reported.".green().bold());
    } else {
        let limit = if verbose { report.findings.len() } else { 15 };
        println!(
            "{} ({} total)",
            "Findings".bold().underline(),
            report.findings.len()
        );
        for f in report.findings.iter().take(limit) {
            let loc = match (&f.file, f.line) {
                (Some(path), Some(line)) => format!(" ({path}:{line})"),
                (Some(path), None) => format!(" ({path})"),
                _ => String::new(),
            };
            println!(
                "  [{}] {} — {}{}",
                color_severity(f.severity),
                f.rule_id.bold(),
                f.title,
                loc.dimmed()
            );
            if verbose {
                println!("      {}", f.message.dimmed());
                println!("      Fix: {}", f.recommendation.cyan());
            }
        }
        if !verbose && report.findings.len() > limit {
            println!(
                "  ... and {} more finding(s). Re-run with --verbose or inspect JSON/HTML report.",
                report.findings.len() - limit
            );
        }
    }
    println!();
}

/// Prints a comparison summary between two audit reports (`repodoctor diff`).
pub fn print_diff(diff: &DiffReport) {
    println!();
    println!("{}", "RepoDoctor Audit Diff".bold().cyan());
    println!("{}", "═".repeat(60).dimmed());
    let delta_str = if diff.score_delta > 0 {
        format!("+{}", diff.score_delta).green().bold()
    } else if diff.score_delta < 0 {
        format!("{}", diff.score_delta).red().bold()
    } else {
        "0".dimmed()
    };
    println!(
        "  Health Score : {} -> {} (delta: {})",
        diff.baseline_score, diff.current_score, delta_str
    );
    println!(
        "  Findings     : {} new | {} resolved | {} unchanged",
        diff.new_findings.len(),
        diff.resolved_findings.len(),
        diff.unchanged_count
    );

    if !diff.new_findings.is_empty() {
        println!("\n{}", "Newly Introduced Findings".red().bold());
        for f in &diff.new_findings {
            println!(
                "  + [{}] {} — {}",
                color_severity(f.severity),
                f.rule_id,
                f.title
            );
        }
    }

    if !diff.resolved_findings.is_empty() {
        println!("\n{}", "Resolved Findings".green().bold());
        for f in &diff.resolved_findings {
            println!("  - [{}] {} — {}", f.severity, f.rule_id, f.title);
        }
    }
    println!();
}
