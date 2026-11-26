//! Core domain models, findings, and report schemas for RepoDoctor.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Current schema version for JSON audit reports.
pub const REPORT_SCHEMA_VERSION: &str = "1.0.0";

/// Severity levels assigned to audit findings, ordered from lowest to highest impact.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational observation or hygiene tip.
    #[default]
    Info,
    /// Minor improvement opportunity.
    Low,
    /// Moderate maintainability, compliance, or operational issue.
    Medium,
    /// Significant security, reliability, or licensing risk.
    High,
    /// Urgent security vulnerability or exposed live credential.
    Critical,
}

impl Severity {
    /// Returns a human-readable uppercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    /// Returns the numeric score penalty weight used by the scoring engine.
    #[must_use]
    pub const fn penalty_points(self) -> f64 {
        match self {
            Self::Info => 0.0,
            Self::Low => 1.5,
            Self::Medium => 4.0,
            Self::High => 10.0,
            Self::Critical => 20.0,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Logical analyzer category that produced a finding or sub-score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzerKind {
    /// Source code metrics, complexity, and technical debt markers.
    Code,
    /// Package manifests, lockfiles, and dependency hygiene.
    Dependencies,
    /// SPDX license files, manifest metadata, and source headers.
    Licenses,
    /// Directory layout, documentation, CI/CD, and repo hygiene.
    Structure,
    /// Exact duplicate file detection via cryptographic hashing.
    Duplicates,
    /// Hardcoded credentials, API tokens, private keys, and `.env` exposure.
    Secrets,
}

impl AnalyzerKind {
    /// Returns all analyzer variants in canonical display order.
    #[must_use]
    pub const fn all() -> [Self; 6] {
        [
            Self::Secrets,
            Self::Dependencies,
            Self::Licenses,
            Self::Code,
            Self::Structure,
            Self::Duplicates,
        ]
    }

    /// Returns a readable display title for the analyzer.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Code => "Code Analysis",
            Self::Dependencies => "Dependencies",
            Self::Licenses => "Licenses",
            Self::Structure => "Repository Structure",
            Self::Duplicates => "Duplicate Files",
            Self::Secrets => "Secrets & Security",
        }
    }
}

impl fmt::Display for AnalyzerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A single actionable issue or observation discovered during an audit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule identifier (e.g. `SEC-001`, `DEP-003`, `LIC-002`).
    pub rule_id: String,
    /// Category of the analyzer that emitted the finding.
    pub analyzer: AnalyzerKind,
    /// Severity level of the finding.
    pub severity: Severity,
    /// Short summary title.
    pub title: String,
    /// Detailed explanation of the finding.
    pub message: String,
    /// Repository-relative POSIX path to the affected file or directory, if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// 1-based line number within the file, if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Redacted or contextual snippet illustrating the match.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// Concrete remediation guidance.
    pub recommendation: String,
}

/// Metadata describing an audit rule supported by RepoDoctor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDefinition {
    /// Stable rule identifier.
    pub id: String,
    /// Analyzer owning the rule.
    pub analyzer: AnalyzerKind,
    /// Default severity emitted by the rule.
    pub default_severity: Severity,
    /// Short summary of what the rule checks.
    pub description: String,
}

/// Overall health grade derived from the 0..=100 score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthGrade {
    /// 95..=100
    #[serde(rename = "A+")]
    APlus,
    /// 88..=94
    A,
    /// 78..=87
    B,
    /// 65..=77
    C,
    /// 50..=64
    D,
    /// 0..=49
    F,
}

impl HealthGrade {
    /// Computes the letter grade from a numeric score in `0.0..=100.0`.
    #[must_use]
    pub fn from_score(score: u8) -> Self {
        match score {
            95..=100 => Self::APlus,
            88..=94 => Self::A,
            78..=87 => Self::B,
            65..=77 => Self::C,
            50..=64 => Self::D,
            _ => Self::F,
        }
    }

    /// Returns the string representation of the grade.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::APlus => "A+",
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::F => "F",
        }
    }
}

impl fmt::Display for HealthGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Individual category health scores (`0..=100`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryScores {
    /// Security & secret hygiene score.
    pub security: u8,
    /// Dependency hygiene & reproducibility score.
    pub dependencies: u8,
    /// License clarity & compliance score.
    pub licenses: u8,
    /// Code quality, complexity & tech-debt score.
    pub code: u8,
    /// Repository structure, documentation & CI score.
    pub structure: u8,
    /// Deduplication & storage efficiency score.
    pub duplicates: u8,
}

/// Aggregate health score and severity counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthScore {
    /// Weighted overall health score (`0..=100`).
    pub overall: u8,
    /// Letter grade corresponding to `overall`.
    pub grade: HealthGrade,
    /// Sub-scores per category.
    pub categories: CategoryScores,
    /// Counts of findings keyed by severity.
    pub severity_counts: BTreeMap<String, usize>,
}

/// Complete audit report emitted as JSON or rendered as HTML/terminal output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Schema version string.
    pub schema_version: String,
    /// RepoDoctor tool version.
    pub tool_version: String,
    /// UTC timestamp when the audit completed.
    pub generated_at: DateTime<Utc>,
    /// Canonicalized or display path of the audited repository.
    pub repository_path: String,
    /// Repository directory name.
    pub repository_name: String,
    /// Operating system on which the audit ran.
    pub host_os: String,
    /// Total elapsed audit time in milliseconds.
    pub duration_ms: u64,
    /// Overall health score and grade.
    pub health: HealthScore,
    /// Detailed code metrics report.
    pub code: CodeAnalysisReport,
    /// Detailed dependency ecosystem report.
    pub dependencies: DependencyReport,
    /// Detailed license compliance report.
    pub licenses: LicenseReport,
    /// Detailed repository structure & hygiene report.
    pub structure: StructureReport,
    /// Detailed exact duplicate file report.
    pub duplicates: DuplicatesReport,
    /// Detailed secret & credential scan report.
    pub secrets: SecretsReport,
    /// All findings across enabled analyzers, sorted from highest severity to lowest.
    pub findings: Vec<Finding>,
}

/// Language-level code statistics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LanguageStats {
    /// Programming or markup language name.
    pub language: String,
    /// Number of source files detected.
    pub files: usize,
    /// Total lines across all files.
    pub total_lines: usize,
    /// Non-blank, non-comment code lines (SLOC).
    pub code_lines: usize,
    /// Comment lines.
    pub comment_lines: usize,
    /// Blank/whitespace-only lines.
    pub blank_lines: usize,
    /// Sum of estimated cyclomatic complexity across files.
    pub total_complexity: usize,
    /// Average cyclomatic complexity per file.
    pub avg_complexity: f64,
    /// Percentage share of total code lines.
    pub share_percent: f64,
}

/// Per-file complexity hotspot summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileComplexityHotspot {
    /// Repository-relative POSIX path.
    pub path: String,
    /// Detected language.
    pub language: String,
    /// Source lines of code.
    pub code_lines: usize,
    /// Estimated cyclomatic complexity.
    pub complexity: usize,
    /// Maximum brace/indentation nesting depth observed.
    pub max_nesting_depth: usize,
    /// Estimated function/method count.
    pub functions: usize,
}

/// Technical debt marker found inside source code (`TODO`, `FIXME`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TechDebtMarker {
    /// Marker tag (`TODO`, `FIXME`, `HACK`, `XXX`, `BUG`, `SAFETY`).
    pub kind: String,
    /// Repository-relative file path.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// Trimmed line text.
    pub text: String,
}

/// Aggregate code analysis section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct CodeAnalysisReport {
    /// Total source files analyzed.
    pub total_source_files: usize,
    /// Total lines across all source files.
    pub total_lines: usize,
    /// Total source lines of code.
    pub total_code_lines: usize,
    /// Total comment lines.
    pub total_comment_lines: usize,
    /// Total blank lines.
    pub total_blank_lines: usize,
    /// Comment-to-code ratio percentage (`comment / (code + comment) * 100`).
    pub comment_ratio_percent: f64,
    /// Average cyclomatic complexity across analyzed files.
    pub average_complexity: f64,
    /// Breakdown by language sorted descending by `code_lines`.
    pub languages: Vec<LanguageStats>,
    /// Top complex or oversized files.
    pub hotspots: Vec<FileComplexityHotspot>,
    /// Technical debt markers discovered (capped in list, total tracked in `tech_debt_total`).
    pub tech_debt_markers: Vec<TechDebtMarker>,
    /// Total number of technical debt markers found.
    pub tech_debt_total: usize,
}

/// Ecosystem type for discovered dependency manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    /// Rust (`Cargo.toml`, `Cargo.lock`)
    Rust,
    /// Node.js / JavaScript / TypeScript (`package.json`)
    Node,
    /// Python (`requirements*.txt`, `pyproject.toml`)
    Python,
    /// Go (`go.mod`, `go.sum`)
    Go,
    /// Java / Kotlin JVM (`pom.xml`, `build.gradle*`)
    Java,
    /// Ruby (`Gemfile`)
    Ruby,
    /// PHP (`composer.json`)
    Php,
    /// .NET (`*.csproj`)
    DotNet,
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Rust => "Rust (Cargo)",
            Self::Node => "Node.js (npm/yarn/pnpm)",
            Self::Python => "Python (pip/poetry)",
            Self::Go => "Go Modules",
            Self::Java => "JVM (Maven/Gradle)",
            Self::Ruby => "Ruby (Bundler)",
            Self::Php => "PHP (Composer)",
            Self::DotNet => ".NET (NuGet)",
        };
        f.write_str(name)
    }
}

/// Classification of a dependency declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DependencyScope {
    /// Runtime / production dependency.
    Runtime,
    /// Development or test-only dependency.
    Dev,
    /// Build-time dependency.
    Build,
    /// Peer or optional dependency.
    Optional,
}

/// Individual dependency entry parsed from a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEntry {
    /// Package or crate name.
    pub name: String,
    /// Version requirement, git URL, or `"*"` if unspecified.
    pub version_req: String,
    /// Dependency scope.
    pub scope: DependencyScope,
    /// Manifest file where it was declared.
    pub manifest: String,
    /// Whether the version specifier is unpinned / wildcard / floating.
    pub is_unpinned: bool,
    /// Whether the dependency is sourced from git or an external URL.
    pub is_external_source: bool,
}

/// Summary of an individual manifest file audited in the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSummary {
    /// Ecosystem detected.
    pub ecosystem: Ecosystem,
    /// Repository-relative path to the manifest.
    pub path: String,
    /// Whether an accompanying lockfile exists in the same directory or workspace root.
    pub has_lockfile: bool,
    /// Associated lockfile path if found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lockfile_path: Option<String>,
    /// Number of runtime dependencies declared.
    pub runtime_count: usize,
    /// Number of dev/build/optional dependencies declared.
    pub dev_count: usize,
}

/// Duplicate package version detected in a lockfile (e.g. `Cargo.lock`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicatePackageVersion {
    /// Package name.
    pub name: String,
    /// Distinct resolved versions present in the lockfile.
    pub versions: Vec<String>,
    /// Lockfile path.
    pub lockfile: String,
}

/// Aggregate dependency analysis section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DependencyReport {
    /// Manifests inspected.
    pub manifests: Vec<ManifestSummary>,
    /// All parsed dependencies.
    pub dependencies: Vec<DependencyEntry>,
    /// Total declared dependencies across manifests.
    pub total_declared: usize,
    /// Count of unpinned/wildcard dependencies.
    pub unpinned_count: usize,
    /// Count of git/URL external dependencies.
    pub external_source_count: usize,
    /// Total resolved packages counted in lockfiles (when present).
    pub total_locked_packages: usize,
    /// Packages appearing with multiple resolved versions in a lockfile.
    pub duplicate_locked_versions: Vec<DuplicatePackageVersion>,
}

/// A detected license file in the repository.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectedLicenseFile {
    /// Repository-relative path.
    pub path: String,
    /// Best-match SPDX identifier (e.g. `"MIT"`, `"Apache-2.0"`, `"Unknown"`).
    pub spdx_id: String,
    /// Confidence score (`0.0..=1.0`).
    pub confidence: f64,
    /// Byte length of the license file.
    pub size_bytes: u64,
}

/// A license declared inside a package manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestLicense {
    /// Manifest file path.
    pub manifest: String,
    /// Declared license string.
    pub declared: String,
}

/// Aggregate license compliance report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LicenseReport {
    /// Detected license files (`LICENSE`, `COPYING`, etc.).
    pub license_files: Vec<DetectedLicenseFile>,
    /// Licenses declared in package manifests.
    pub manifest_licenses: Vec<ManifestLicense>,
    /// Count of source files containing an `SPDX-License-Identifier` header.
    pub files_with_spdx_header: usize,
    /// Total source files checked for SPDX headers.
    pub total_source_files_checked: usize,
    /// Primary inferred SPDX license for the repository, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_license: Option<String>,
    /// Whether any copyleft license (GPL/AGPL/LGPL) was detected.
    pub has_copyleft: bool,
}

/// Status of an individual repository hygiene check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    /// Check passed.
    Pass,
    /// Check passed partially or warrants review.
    Warn,
    /// Check failed.
    Fail,
}

/// Individual repository hygiene checklist item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneCheck {
    /// Check name.
    pub name: String,
    /// Pass/warn/fail status.
    pub status: CheckStatus,
    /// Evidence or explanation.
    pub detail: String,
}

/// Largest file entry for storage audits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSizeEntry {
    /// Repository-relative path.
    pub path: String,
    /// File size in bytes.
    pub size_bytes: u64,
}

/// Top-level directory footprint entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryFootprint {
    /// Directory name (or `"."` for root-level files).
    pub directory: String,
    /// Number of files under this directory.
    pub file_count: usize,
    /// Cumulative bytes under this directory.
    pub total_bytes: u64,
}

/// Aggregate repository structure & hygiene report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StructureReport {
    /// Total regular files scanned.
    pub total_files: usize,
    /// Total directories encountered.
    pub total_directories: usize,
    /// Total binary files detected.
    pub binary_files: usize,
    /// Total text files detected.
    pub text_files: usize,
    /// Total empty (0-byte) files.
    pub empty_files: usize,
    /// Total size of all scanned files in bytes.
    pub total_bytes: u64,
    /// Maximum directory nesting depth relative to repository root.
    pub max_depth: usize,
    /// Whether automated tests were detected in the repository.
    pub has_tests: bool,
    /// Whether CI/CD workflow definitions were detected.
    pub has_ci: bool,
    /// Hygiene checklist items.
    pub hygiene_checks: Vec<HygieneCheck>,
    /// Top largest files (up to 10).
    pub largest_files: Vec<FileSizeEntry>,
    /// Top-level directory breakdown sorted descending by bytes.
    pub top_directories: Vec<DirectoryFootprint>,
    /// Extension counts (`ext -> count`), sorted by key.
    pub extension_counts: BTreeMap<String, usize>,
}

/// Group of identical files sharing the same SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    /// Lowercase hexadecimal SHA-256 hash.
    pub sha256: String,
    /// Size of each individual file in bytes.
    pub file_size_bytes: u64,
    /// Total wasted bytes (`(paths.len() - 1) * file_size_bytes`).
    pub wasted_bytes: u64,
    /// Repository-relative paths of all identical copies.
    pub paths: Vec<String>,
}

/// Aggregate duplicate files report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DuplicatesReport {
    /// Total duplicate groups discovered (excluding 0-byte files).
    pub duplicate_group_count: usize,
    /// Total redundant file copies across all groups.
    pub redundant_file_count: usize,
    /// Total wasted bytes across all duplicate groups.
    pub total_wasted_bytes: u64,
    /// Number of files hashed during Phase 2.
    pub files_hashed: usize,
    /// Duplicate groups sorted descending by `wasted_bytes`.
    pub groups: Vec<DuplicateGroup>,
}

/// Secret finding summary entry (redacted).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecretMatchSummary {
    /// Rule identifier.
    pub rule_id: String,
    /// Secret category/type label.
    pub secret_type: String,
    /// Severity level.
    pub severity: Severity,
    /// Repository-relative path.
    pub file: String,
    /// 1-based line number (if line-based match).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Redacted preview (never exposes full secret).
    pub redacted_preview: String,
    /// Shannon entropy of the matched secret token.
    pub shannon_entropy: f64,
}

/// Aggregate secret & credential exposure report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SecretsReport {
    /// Number of text files scanned for secrets.
    pub files_scanned: usize,
    /// Total secret or sensitive-file findings.
    pub total_findings: usize,
    /// Count of sensitive files (e.g. `.env`, `*.pem`, `id_rsa`) committed.
    pub sensitive_files_count: usize,
    /// Redacted match summaries.
    pub matches: Vec<SecretMatchSummary>,
}

/// Comparison report between two JSON audit snapshots (`repodoctor diff`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffReport {
    /// Previous report score.
    pub baseline_score: u8,
    /// Current report score.
    pub current_score: u8,
    /// Signed score delta (`current - baseline`).
    pub score_delta: i16,
    /// Newly introduced findings not present in baseline.
    pub new_findings: Vec<Finding>,
    /// Findings present in baseline that are now resolved.
    pub resolved_findings: Vec<Finding>,
    /// Count of unchanged findings.
    pub unchanged_count: usize,
}
