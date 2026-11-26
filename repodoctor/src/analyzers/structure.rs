//! Repository structure, documentation hygiene, CI/CD presence,
//! large-blob detection, and cross-platform filename portability analyzer.

use crate::config::RepoDoctorConfig;
use crate::models::{
    AnalyzerKind, CheckStatus, DirectoryFootprint, FileSizeEntry, Finding, HygieneCheck, Severity,
    StructureReport,
};
use crate::scanner::RepoInventory;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

const VENDOR_ARTIFACT_DIRS: &[&str] = &[
    "node_modules",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".venv",
    "venv",
];

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn is_windows_non_portable(file_name: &str) -> bool {
    let stem = file_name
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return true;
    }
    if file_name.ends_with(' ') || file_name.ends_with('.') && file_name != "." && file_name != ".."
    {
        // Allow standard dotfiles like `.env`, flag trailing dot like `foo.`
        if !file_name.starts_with('.') || file_name.len() > 1 && file_name.ends_with('.') {
            return true;
        }
    }
    file_name
        .chars()
        .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
}

fn check_git_lfs_configured(inventory: &RepoInventory) -> bool {
    inventory.files.iter().any(|f| {
        if f.file_name == ".gitattributes"
            && let Ok(c) = fs::read_to_string(&f.abs_path)
        {
            return c.contains("filter=lfs");
        }
        false
    })
}

/// Analyzes repository layout, documentation, CI/CD, tests, and hygiene anti-patterns.
pub fn analyze(
    inventory: &RepoInventory,
    config: &RepoDoctorConfig,
) -> (StructureReport, Vec<Finding>) {
    let mut report = StructureReport {
        total_files: inventory.files.len(),
        total_directories: inventory.directory_count,
        max_depth: inventory.max_depth,
        ..Default::default()
    };
    let mut findings = Vec::new();

    let mut dir_stats: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut size_entries: Vec<FileSizeEntry> = Vec::with_capacity(inventory.files.len());
    let mut flagged_artifact_dirs: BTreeSet<String> = BTreeSet::new();

    let has_lfs = check_git_lfs_configured(inventory);

    let mut readme_file: Option<&crate::scanner::DiscoveredFile> = None;
    let mut has_gitignore = false;
    let mut has_editorconfig = false;
    let mut has_contributing = false;
    let mut has_security_policy = false;
    let mut has_changelog = false;
    let mut has_ci = false;
    let mut has_tests = false;

    for file in &inventory.files {
        report.total_bytes += file.size_bytes;
        if file.is_binary {
            report.binary_files += 1;
        } else {
            report.text_files += 1;
        }
        if file.size_bytes == 0 {
            report.empty_files += 1;
        }

        let ext_key = file
            .extension
            .clone()
            .unwrap_or_else(|| "(none)".to_owned());
        *report.extension_counts.entry(ext_key).or_insert(0) += 1;

        let top_dir = file
            .rel_path
            .split('/')
            .next()
            .filter(|_| file.rel_path.contains('/'))
            .unwrap_or(".")
            .to_owned();
        let d_entry = dir_stats.entry(top_dir).or_insert((0, 0));
        d_entry.0 += 1;
        d_entry.1 += file.size_bytes;

        size_entries.push(FileSizeEntry {
            path: file.rel_path.clone(),
            size_bytes: file.size_bytes,
        });

        let lower_rel = file.rel_path.to_ascii_lowercase();
        let lower_name = file.file_name.to_ascii_lowercase();

        // Documentation & hygiene file checks
        if !file.rel_path.contains('/')
            && (lower_name == "readme" || lower_name.starts_with("readme."))
        {
            readme_file = Some(file);
        }
        if file.rel_path == ".gitignore" {
            has_gitignore = true;
        }
        if file.rel_path == ".editorconfig" {
            has_editorconfig = true;
        }
        if lower_name.starts_with("contributing") {
            has_contributing = true;
        }
        if lower_name.starts_with("security")
            && (lower_name.ends_with(".md") || !lower_name.contains('.'))
        {
            has_security_policy = true;
        }
        if lower_name.starts_with("changelog") {
            has_changelog = true;
        }

        // CI/CD workflow detection
        if (lower_rel.starts_with(".github/workflows/")
            && (lower_rel.ends_with(".yml") || lower_rel.ends_with(".yaml")))
            || lower_rel == ".gitlab-ci.yml"
            || lower_rel == ".circleci/config.yml"
            || lower_rel == "jenkinsfile"
            || lower_rel == "azure-pipelines.yml"
        {
            has_ci = true;
        }

        // Automated test presence detection
        if lower_rel.starts_with("tests/")
            || lower_rel.starts_with("test/")
            || lower_rel.contains("/tests/")
            || lower_rel.contains("/__tests__/")
            || lower_name.ends_with("_test.rs")
            || lower_name.ends_with("_test.go")
            || lower_name.ends_with("_test.py")
            || lower_name.starts_with("test_")
            || lower_name.contains(".test.")
            || lower_name.contains(".spec.")
        {
            has_tests = true;
        } else if !has_tests
            && !file.is_binary
            && !file.exceeds_max_size
            && file.extension.as_deref() == Some("rs")
            && let Ok(c) = fs::read_to_string(&file.abs_path)
            && c.contains("#[cfg(test)]")
        {
            has_tests = true;
        }

        // Committed build artifacts / vendored noise detection
        for seg in file.rel_path.split('/') {
            if VENDOR_ARTIFACT_DIRS.contains(&seg) && flagged_artifact_dirs.insert(seg.to_owned()) {
                findings.push(Finding {
                    rule_id: "STR-002".to_owned(),
                    analyzer: AnalyzerKind::Structure,
                    severity: Severity::Medium,
                    title: format!("Committed build/dependency directory `{seg}/`"),
                    message: format!(
                        "Directory `{seg}/` was traversed inside the repository (e.g. `{}`).",
                        file.rel_path
                    ),
                    file: Some(file.rel_path.clone()),
                    line: None,
                    snippet: None,
                    recommendation: format!(
                        "Add `{seg}/` to `.gitignore` and untrack generated artifacts from version control."
                    ),
                });
            }
        }

        // Large blob check
        if file.size_bytes > config.large_file_threshold_bytes && !has_lfs {
            let mb = file.size_bytes as f64 / (1024.0 * 1024.0);
            findings.push(Finding {
                rule_id: "STR-003".to_owned(),
                analyzer: AnalyzerKind::Structure,
                severity: Severity::Medium,
                title: format!("Large file committed ({mb:.2} MiB)"),
                message: format!(
                    "`{}` is {:.2} MiB without Git LFS configured.",
                    file.rel_path, mb
                ),
                file: Some(file.rel_path.clone()),
                line: None,
                snippet: None,
                recommendation:
                    "Track large binaries/datasets with Git LFS or move them to release artifacts/object storage."
                        .to_owned(),
            });
        }

        // Cross-platform filename portability check
        if is_windows_non_portable(&file.file_name) {
            findings.push(Finding {
                rule_id: "STR-005".to_owned(),
                analyzer: AnalyzerKind::Structure,
                severity: Severity::Low,
                title: "Non-portable filename for Windows/macOS".to_owned(),
                message: format!(
                    "File `{}` uses a Windows-reserved device name or invalid path characters.",
                    file.rel_path
                ),
                file: Some(file.rel_path.clone()),
                line: None,
                snippet: None,
                recommendation: "Rename the file to use portable alphanumeric characters."
                    .to_owned(),
            });
        }
    }

    report.has_tests = has_tests;
    report.has_ci = has_ci;

    // README check
    let readme_check = match readme_file {
        None => {
            findings.push(Finding {
                rule_id: "STR-001".to_owned(),
                analyzer: AnalyzerKind::Structure,
                severity: Severity::Medium,
                title: "Missing root README".to_owned(),
                message: "No README file was found in the repository root.".to_owned(),
                file: None,
                line: None,
                snippet: None,
                recommendation:
                    "Add a `README.md` describing installation, usage, architecture, and tests."
                        .to_owned(),
            });
            HygieneCheck {
                name: "README Documentation".to_owned(),
                status: CheckStatus::Fail,
                detail: "Missing root README".to_owned(),
            }
        }
        Some(f) if f.size_bytes < 50 => {
            findings.push(Finding {
                rule_id: "STR-001".to_owned(),
                analyzer: AnalyzerKind::Structure,
                severity: Severity::Low,
                title: "Minimal or empty README".to_owned(),
                message: format!("`{}` is only {} bytes.", f.rel_path, f.size_bytes),
                file: Some(f.rel_path.clone()),
                line: None,
                snippet: None,
                recommendation:
                    "Expand README.md with setup instructions, examples, and project overview."
                        .to_owned(),
            });
            HygieneCheck {
                name: "README Documentation".to_owned(),
                status: CheckStatus::Warn,
                detail: format!("{} ({} bytes, very short)", f.rel_path, f.size_bytes),
            }
        }
        Some(f) => HygieneCheck {
            name: "README Documentation".to_owned(),
            status: CheckStatus::Pass,
            detail: format!("{} ({} bytes)", f.rel_path, f.size_bytes),
        },
    };

    if !has_gitignore {
        findings.push(Finding {
            rule_id: "STR-004".to_owned(),
            analyzer: AnalyzerKind::Structure,
            severity: Severity::Low,
            title: "Missing .gitignore".to_owned(),
            message: "No `.gitignore` file was found at the repository root.".to_owned(),
            file: None,
            line: None,
            snippet: None,
            recommendation:
                "Add a `.gitignore` tailored to your language/toolchain to prevent committing build artifacts or secrets."
                    .to_owned(),
        });
    }

    if !has_ci {
        findings.push(Finding {
            rule_id: "STR-004".to_owned(),
            analyzer: AnalyzerKind::Structure,
            severity: Severity::Low,
            title: "No CI/CD pipeline detected".to_owned(),
            message:
                "No GitHub Actions, GitLab CI, CircleCI, or Jenkins pipeline configuration was detected."
                    .to_owned(),
            file: None,
            line: None,
            snippet: None,
            recommendation:
                "Configure automated CI checks (build, lint, and tests) on pull requests."
                    .to_owned(),
        });
    }

    if !has_tests && report.total_files > 0 {
        findings.push(Finding {
            rule_id: "STR-004".to_owned(),
            analyzer: AnalyzerKind::Structure,
            severity: Severity::Medium,
            title: "No automated tests detected".to_owned(),
            message:
                "No test directories (`tests/`, `__tests__/`) or unit/integration test files were detected."
                    .to_owned(),
            file: None,
            line: None,
            snippet: None,
            recommendation:
                "Add automated unit and integration tests to verify core behavior and prevent regressions."
                    .to_owned(),
        });
    }

    for broken in &inventory.broken_symlinks {
        findings.push(Finding {
            rule_id: "STR-005".to_owned(),
            analyzer: AnalyzerKind::Structure,
            severity: Severity::Low,
            title: "Broken symbolic link".to_owned(),
            message: format!(
                "Symbolic link `{}` points to a missing target.",
                broken.rel_path
            ),
            file: Some(broken.rel_path.clone()),
            line: None,
            snippet: None,
            recommendation: "Fix the symlink target or remove the dangling link.".to_owned(),
        });
    }

    report.hygiene_checks = vec![
        readme_check,
        HygieneCheck {
            name: ".gitignore".to_owned(),
            status: if has_gitignore {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            detail: if has_gitignore {
                "Present".to_owned()
            } else {
                "Missing".to_owned()
            },
        },
        HygieneCheck {
            name: "CI/CD Workflow".to_owned(),
            status: if has_ci {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            detail: if has_ci {
                "Configured".to_owned()
            } else {
                "Not detected".to_owned()
            },
        },
        HygieneCheck {
            name: "Automated Tests".to_owned(),
            status: if has_tests {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            detail: if has_tests {
                "Detected".to_owned()
            } else {
                "None detected".to_owned()
            },
        },
        HygieneCheck {
            name: "Security Policy (SECURITY.md)".to_owned(),
            status: if has_security_policy {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            detail: if has_security_policy {
                "Present".to_owned()
            } else {
                "Optional: missing SECURITY.md".to_owned()
            },
        },
        HygieneCheck {
            name: "Contributing / Changelog / EditorConfig".to_owned(),
            status: if has_contributing || has_changelog || has_editorconfig {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            detail: format!(
                "CONTRIBUTING: {}, CHANGELOG: {}, .editorconfig: {}",
                if has_contributing { "yes" } else { "no" },
                if has_changelog { "yes" } else { "no" },
                if has_editorconfig { "yes" } else { "no" }
            ),
        },
    ];

    size_entries.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then(a.path.cmp(&b.path)));
    size_entries.truncate(10);
    report.largest_files = size_entries;

    let mut top_dirs: Vec<DirectoryFootprint> = dir_stats
        .into_iter()
        .map(
            |(directory, (file_count, total_bytes))| DirectoryFootprint {
                directory,
                file_count,
                total_bytes,
            },
        )
        .collect();
    top_dirs.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then(a.directory.cmp(&b.directory))
    });
    top_dirs.truncate(12);
    report.top_directories = top_dirs;

    (report, findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::scan_repository;
    use tempfile::TempDir;

    #[test]
    fn flags_missing_readme_and_non_portable_filenames() {
        let dir = TempDir::new().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).expect("mkdir");
        fs::write(dir.path().join("src/main.rs"), "fn main() {}\n").expect("write");
        assert!(is_windows_non_portable("CON.txt"));
        assert!(is_windows_non_portable("bad:name.txt"));
        assert!(!is_windows_non_portable(".gitignore"));

        let inv = scan_repository(dir.path(), &RepoDoctorConfig::default()).expect("scan");
        let (report, findings) = analyze(&inv, &RepoDoctorConfig::default());

        assert!(!report.has_tests);
        assert!(!report.has_ci);
        assert!(findings.iter().any(|f| f.rule_id == "STR-001"));
        assert!(findings.iter().any(|f| f.rule_id == "STR-004"));
    }
}
