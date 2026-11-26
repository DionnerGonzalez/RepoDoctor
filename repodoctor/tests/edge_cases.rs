//! Edge-case integration tests: CRLF line endings, binary assets, oversized files,
//! malicious HTML filename escaping, and invalid configuration handling.

use repodoctor::audit_repository;
use repodoctor::config::RepoDoctorConfig;
use repodoctor::error::RepoDoctorError;
use repodoctor::report::html;
use std::fs;
use tempfile::TempDir;

#[test]
fn handles_crlf_line_endings_and_binary_blobs_safely() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    fs::write(
        root.join("README.md"),
        "# Edge Case Repo\r\n\r\nTesting CRLF and binaries.\r\n",
    )
    .expect("write readme");
    fs::write(
        root.join("app.rs"),
        "// CRLF comment\r\nfn main() {\r\n    let x = 42;\r\n}\r\n",
    )
    .expect("write app.rs");

    // Binary file containing invalid UTF-8 and NUL bytes (must not panic text analyzers)
    fs::write(
        root.join("image.bin"),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00IHDR\xff\xfe\xfd",
    )
    .expect("write binary");

    let cfg = RepoDoctorConfig::default();
    let report = audit_repository(root, &cfg).expect("audit succeeds");

    assert_eq!(report.structure.binary_files, 1);
    assert_eq!(report.structure.text_files, 2);
    let rust = report
        .code
        .languages
        .iter()
        .find(|l| l.language == "Rust")
        .expect("Rust language stats present");
    assert_eq!(rust.files, 1);
    assert_eq!(rust.code_lines, 3);
    assert_eq!(rust.comment_lines, 1);
}

#[test]
fn skips_oversized_files_for_text_scans_while_counting_in_structure() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    fs::write(
        root.join("README.md"),
        "# Size limit test\n\nSome content here.\n",
    )
    .expect("readme");
    fs::write(root.join("big.rs"), "fn big() {}\n".repeat(500)).expect("big.rs");

    let cfg = RepoDoctorConfig {
        max_file_size_bytes: 100, // 100 bytes cap for text scanning
        ..Default::default()
    };
    let report = audit_repository(root, &cfg).expect("audit");

    assert_eq!(report.structure.total_files, 2);
    // big.rs exceeded 100 bytes so code analyzer skipped it while README.md was analyzed
    assert!(!report.code.languages.iter().any(|l| l.language == "Rust"));
}

#[test]
fn html_escapes_special_characters_in_filenames_and_snippets() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    fs::write(
        root.join("README.md"),
        "# XSS Escape Test\n\nTesting HTML escaping.\n",
    )
    .expect("readme");
    // Filename with angle-bracket-like or quote characters (valid on Linux/macOS)
    fs::write(
        root.join("file_\"quoted\"_<tag>.rs"),
        "// FIXME: <script>alert('xss')</script>\nfn ok() {}\n",
    )
    .expect("write weird file");

    let report = audit_repository(root, &RepoDoctorConfig::default()).expect("audit");
    let rendered = html::render_html(&report);

    assert!(!rendered.contains("<script>alert"));
    assert!(rendered.contains("&lt;script&gt;alert"));
}

#[test]
fn invalid_toml_config_returns_typed_parse_error() {
    let dir = TempDir::new().expect("tempdir");
    let bad_cfg = dir.path().join("bad.toml");
    fs::write(&bad_cfg, "max_file_sloc = \"not_a_number\"\n").expect("write bad toml");

    let res = RepoDoctorConfig::from_file(&bad_cfg);
    assert!(matches!(res, Err(RepoDoctorError::ConfigParse { .. })));
}
