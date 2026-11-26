//! Self-audit integration test: runs RepoDoctor on its own Cargo project.

use repodoctor::audit_repository;
use repodoctor::config::RepoDoctorConfig;
use repodoctor::models::Severity;
use repodoctor::report::{html, json};
use std::path::Path;

#[test]
fn repodoctor_audits_itself_cleanly() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cfg = RepoDoctorConfig::default();
    let report = audit_repository(manifest_dir, &cfg).expect("self audit succeeds");

    // RepoDoctor's own repository should contain zero High or Critical findings
    // outside of LIC-001 (LICENSE intentionally omitted until chosen by project owner)
    let severe: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::High && f.rule_id != "LIC-001")
        .collect();
    assert!(
        severe.is_empty(),
        "unexpected High/Critical findings in RepoDoctor itself: {severe:#?}"
    );

    // Verify Rust code metrics and repository metadata
    assert!(report.code.total_source_files >= 10);
    assert!(report.code.total_code_lines > 1500);
    assert!(report.structure.has_ci);
    assert!(report.structure.has_tests);
    assert_eq!(report.duplicates.duplicate_group_count, 0);

    // Ensure JSON and HTML rendering succeed cleanly on real self-audit data
    let json_str = json::to_json_string(&report, true).expect("json render");
    assert!(json_str.contains("\"schema_version\": \"1.0.0\""));
    let html_str = html::render_html(&report);
    assert!(html_str.contains("RepoDoctor Audit: repodoctor"));
}
