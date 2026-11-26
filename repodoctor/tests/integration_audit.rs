//! End-to-end integration tests for RepoDoctor library and CLI binary.

use repodoctor::audit_repository;
use repodoctor::config::RepoDoctorConfig;
use repodoctor::models::{AnalyzerKind, AuditReport, HealthGrade, Severity};
use repodoctor::report::{html, json};
use repodoctor::scoring;
use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_repodoctor")
}

#[test]
fn end_to_end_polyglot_audit_detects_all_categories() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    // 1. Structure & Docs (README intentionally short, no CI)
    fs::write(root.join("README.md"), "# Short").expect("write README");

    // 2. License (MIT file, but Cargo.toml says Apache-2.0 -> LIC-002 mismatch)
    fs::write(
        root.join("LICENSE"),
        "MIT License\nPermission is hereby granted, free of charge, without restriction.\nTHE SOFTWARE IS PROVIDED \"AS IS\".\n",
    )
    .expect("write LICENSE");

    // 3. Manifests (Rust + Node without lockfile + Python unpinned)
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"polyglot\"\nversion=\"0.1.0\"\nlicense=\"Apache-2.0\"\n[dependencies]\nserde=\"1.0\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        root.join("package.json"),
        r#"{"dependencies": {"lodash": "*"}}"#,
    )
    .expect("write package.json");
    fs::write(root.join("requirements.txt"), "requests==2.32.3\nboto3\n")
        .expect("write requirements.txt");

    // 4. Source code with debt markers + complexity
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::write(
        root.join("src/main.rs"),
        r#"
// FIXME: refactor authentication handler
fn main() {
    let x = 1;
    if x > 0 && x < 5 {
        println!("ok");
    }
}
"#,
    )
    .expect("write main.rs");

    // 5. Exposed secret + .env
    let aws = ["AKIA", "M7P2Q9X4L8N3K6W1"].concat();
    fs::write(
        root.join("src/secrets.py"),
        format!("AWS_ACCESS_KEY = \"{aws}\"\n"),
    )
    .expect("write secrets.py");
    fs::write(root.join(".env"), "DB_PASSWORD=topsecret\n").expect("write .env");

    // 6. Exact duplicate files
    let blob = b"repetitive asset bytes for deduplication testing 1234567890";
    fs::create_dir_all(root.join("assets")).expect("mkdir assets");
    fs::write(root.join("assets/logo_a.dat"), blob).expect("write dup a");
    fs::write(root.join("assets/logo_b.dat"), blob).expect("write dup b");

    let cfg = RepoDoctorConfig::default();
    let report = audit_repository(root, &cfg).expect("audit succeeds");

    // Verify all 6 domains produced real data (Rust + Python + README/Cargo.toml/package.json)
    assert!(report.code.total_source_files >= 2);
    assert!(report.code.languages.iter().any(|l| l.language == "Rust"));
    assert!(report.code.languages.iter().any(|l| l.language == "Python"));
    assert!(report.code.tech_debt_total >= 1);
    assert_eq!(report.dependencies.manifests.len(), 3);
    assert_eq!(report.licenses.primary_license.as_deref(), Some("MIT"));
    assert_eq!(report.duplicates.duplicate_group_count, 1);
    assert!(report.secrets.total_findings >= 2);
    assert!(report.health.overall <= 69); // Capped due to Critical secret

    // Verify rule coverage
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"SEC-002"));
    assert!(rules.contains(&"SEC-005"));
    assert!(rules.contains(&"DEP-002"));
    assert!(rules.contains(&"DEP-003"));
    assert!(rules.contains(&"LIC-002"));
    assert!(rules.contains(&"CODE-003"));
    assert!(rules.contains(&"DUP-001"));

    // Verify JSON & HTML export
    let json_path = root.join("reports/audit.json");
    let html_path = root.join("reports/audit.html");
    json::write_json_file(&report, &json_path, true).expect("write json");
    html::write_html_file(&report, &html_path).expect("write html");

    let json_text = fs::read_to_string(&json_path).expect("read json");
    let parsed: AuditReport = serde_json::from_str(&json_text).expect("valid json");
    assert_eq!(parsed.health.overall, report.health.overall);

    let html_text = fs::read_to_string(&html_path).expect("read html");
    assert!(html_text.contains("<!doctype html>"));
    assert!(!html_text.contains("<script"));
    assert!(!html_text.contains(&aws)); // Must stay redacted in HTML!
}

#[test]
fn healthy_repository_achieves_grade_a_or_a_plus() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    fs::write(
        root.join("README.md"),
        "# Clean Service\n\nWell-documented, tested, and licensed Rust service.\n",
    )
    .expect("readme");
    fs::write(
        root.join("LICENSE"),
        "MIT License\nPermission is hereby granted, free of charge, without restriction.\nTHE SOFTWARE IS PROVIDED \"AS IS\".\n",
    )
    .expect("license");
    fs::write(root.join(".gitignore"), "/target/\n").expect("gitignore");
    fs::create_dir_all(root.join(".github/workflows")).expect("mkdir workflows");
    fs::write(
        root.join(".github/workflows/ci.yml"),
        "name: CI\non: [push]\n",
    )
    .expect("ci.yml");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"clean\"\nversion=\"0.1.0\"\nlicense=\"MIT\"\n[dependencies]\nserde=\"1.0\"\n",
    )
    .expect("Cargo.toml");
    fs::write(
        root.join("Cargo.lock"),
        "version = 3\n[[package]]\nname=\"serde\"\nversion=\"1.0.210\"\n",
    )
    .expect("Cargo.lock");
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(super::add(1, 2), 3); } }\n",
    )
    .expect("lib.rs");

    let report = audit_repository(root, &RepoDoctorConfig::default()).expect("audit");
    assert!(
        report.health.overall >= 95,
        "score was {}",
        report.health.overall
    );
    assert_eq!(report.health.grade, HealthGrade::APlus);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn cli_scan_init_rules_diff_and_fail_on_work_end_to_end() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    fs::write(
        root.join("README.md"),
        "# CLI Test\n\nTesting CLI end-to-end.\n",
    )
    .expect("readme");
    let gh_tok = ["ghp_", "k9M2xP7qR4vL8wN3zT6yB1cF5hJ0dS9aE2gH"].concat();
    fs::write(root.join("token.txt"), format!("token={gh_tok}\n")).expect("token");

    // 1. `repodoctor rules`
    let rules_out = Command::new(bin_path())
        .arg("rules")
        .output()
        .expect("run rules");
    assert!(rules_out.status.success());
    let rules_stdout = String::from_utf8_lossy(&rules_out.stdout);
    assert!(rules_stdout.contains("SEC-001"));
    assert!(rules_stdout.contains("DUP-001"));

    // 2. `repodoctor init`
    let init_out = Command::new(bin_path())
        .arg("init")
        .arg(root)
        .output()
        .expect("run init");
    assert!(init_out.status.success());
    assert!(root.join("repodoctor.toml").is_file());

    // 3. `repodoctor scan --fail-on critical` -> must exit with code 2
    let json_a = root.join("before.json");
    let html_a = root.join("before.html");
    let scan_fail = Command::new(bin_path())
        .arg("scan")
        .arg(root)
        .args(["--format", "both", "--fail-on", "critical", "--quiet"])
        .arg("--json-out")
        .arg(&json_a)
        .arg("--html-out")
        .arg(&html_a)
        .output()
        .expect("run scan");
    assert_eq!(scan_fail.status.code(), Some(2));
    assert!(json_a.is_file());
    assert!(html_a.is_file());

    // Remove the exposed token and re-scan -> exit code 0, diff shows improvement
    fs::remove_file(root.join("token.txt")).expect("remove token");
    let json_b = root.join("after.json");
    let scan_ok = Command::new(bin_path())
        .arg("scan")
        .arg(root)
        .args(["--format", "json", "--fail-on", "critical", "--quiet"])
        .arg("--json-out")
        .arg(&json_b)
        .output()
        .expect("run scan 2");
    assert!(scan_ok.status.success());

    // 4. `repodoctor diff`
    let diff_out = Command::new(bin_path())
        .arg("diff")
        .arg(&json_a)
        .arg(&json_b)
        .arg("--json")
        .output()
        .expect("run diff");
    assert!(diff_out.status.success());
    let diff_parsed: repodoctor::models::DiffReport =
        serde_json::from_slice(&diff_out.stdout).expect("diff json");
    assert!(diff_parsed.score_delta > 0);
    assert!(!diff_parsed.resolved_findings.is_empty());
    assert!(diff_parsed.new_findings.is_empty());

    // 5. `--only` filtering
    let only_cfg = RepoDoctorConfig {
        enabled_analyzers: [AnalyzerKind::Secrets].into_iter().collect(),
        min_severity: Severity::High,
        ..Default::default()
    };
    let partial = audit_repository(root, &only_cfg).expect("partial audit");
    assert_eq!(partial.code.total_source_files, 0);
    assert!(scoring::compute_health_score(&partial.findings).overall == 100);
}
