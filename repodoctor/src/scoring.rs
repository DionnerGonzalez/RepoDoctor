//! Health scoring engine and baseline-vs-current report diffing.

use crate::models::{
    AnalyzerKind, AuditReport, CategoryScores, DiffReport, Finding, HealthGrade, HealthScore,
    Severity,
};
use std::collections::{BTreeMap, HashSet};

fn category_score(findings: &[Finding], kind: AnalyzerKind, max_penalty_cap: f64) -> u8 {
    let mut penalty = 0.0_f64;
    for f in findings.iter().filter(|f| f.analyzer == kind) {
        penalty += f.severity.penalty_points();
    }
    let effective = penalty.min(max_penalty_cap);
    (100.0 - effective).clamp(0.0, 100.0).round() as u8
}

/// Computes category sub-scores, overall weighted score (`0..=100`), letter grade,
/// and severity distribution from all collected findings.
#[must_use]
pub fn compute_health_score(findings: &[Finding]) -> HealthScore {
    let security = category_score(findings, AnalyzerKind::Secrets, 100.0);
    let dependencies = category_score(findings, AnalyzerKind::Dependencies, 80.0);
    let licenses = category_score(findings, AnalyzerKind::Licenses, 60.0);
    let code = category_score(findings, AnalyzerKind::Code, 60.0);
    let structure = category_score(findings, AnalyzerKind::Structure, 60.0);
    let duplicates = category_score(findings, AnalyzerKind::Duplicates, 40.0);

    // Weighted composite score: Security (30%), Dependencies (20%), Structure (20%),
    // Licenses (12%), Code (13%), Duplicates (5%).
    let weighted = (f64::from(security) * 0.30)
        + (f64::from(dependencies) * 0.20)
        + (f64::from(structure) * 0.20)
        + (f64::from(code) * 0.13)
        + (f64::from(licenses) * 0.12)
        + (f64::from(duplicates) * 0.05);

    // Cap overall score if any Critical secret exposure is present.
    let has_critical = findings.iter().any(|f| f.severity == Severity::Critical);
    let mut overall = weighted.round().clamp(0.0, 100.0) as u8;
    if has_critical && overall > 69 {
        overall = 69;
    }

    let mut severity_counts = BTreeMap::new();
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let count = findings.iter().filter(|f| f.severity == sev).count();
        severity_counts.insert(sev.as_str().to_owned(), count);
    }

    HealthScore {
        overall,
        grade: HealthGrade::from_score(overall),
        categories: CategoryScores {
            security,
            dependencies,
            licenses,
            code,
            structure,
            duplicates,
        },
        severity_counts,
    }
}

fn finding_fingerprint(f: &Finding) -> String {
    format!(
        "{}|{}|{}|{}",
        f.rule_id,
        f.file.as_deref().unwrap_or(""),
        f.line.unwrap_or(0),
        f.title
    )
}

/// Compares a baseline `AuditReport` against a newer `AuditReport` to detect
/// regressions and resolved findings.
#[must_use]
pub fn diff_reports(baseline: &AuditReport, current: &AuditReport) -> DiffReport {
    let base_keys: HashSet<String> = baseline.findings.iter().map(finding_fingerprint).collect();
    let curr_keys: HashSet<String> = current.findings.iter().map(finding_fingerprint).collect();

    let new_findings: Vec<Finding> = current
        .findings
        .iter()
        .filter(|f| !base_keys.contains(&finding_fingerprint(f)))
        .cloned()
        .collect();

    let resolved_findings: Vec<Finding> = baseline
        .findings
        .iter()
        .filter(|f| !curr_keys.contains(&finding_fingerprint(f)))
        .cloned()
        .collect();

    let unchanged_count = current
        .findings
        .iter()
        .filter(|f| base_keys.contains(&finding_fingerprint(f)))
        .count();

    let score_delta = i16::from(current.health.overall) - i16::from(baseline.health.overall);

    DiffReport {
        baseline_score: baseline.health.overall,
        current_score: current.health.overall,
        score_delta,
        new_findings,
        resolved_findings,
        unchanged_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_finding_caps_overall_score_below_70() {
        let findings = vec![Finding {
            rule_id: "SEC-002".to_owned(),
            analyzer: AnalyzerKind::Secrets,
            severity: Severity::Critical,
            title: "Exposed key".to_owned(),
            message: "test".to_owned(),
            file: Some("a.rs".to_owned()),
            line: Some(1),
            snippet: None,
            recommendation: "rotate".to_owned(),
        }];
        let score = compute_health_score(&findings);
        assert!(score.overall <= 69);
        assert_eq!(score.categories.security, 80);
    }
}
