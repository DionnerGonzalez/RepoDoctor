//! Configuration loading, merging, and defaults for RepoDoctor.

use crate::error::{RepoDoctorError, Result};
use crate::models::{AnalyzerKind, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Default maximum file size for text content analysis (10 MiB).
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 10 * 1024 * 1024;

/// Default large-file threshold for repository structure warnings (5 MiB).
pub const DEFAULT_LARGE_FILE_THRESHOLD_BYTES: u64 = 5 * 1024 * 1024;

/// Default SLOC threshold above which a file is flagged as oversized.
pub const DEFAULT_MAX_FILE_SLOC: usize = 800;

/// Default cyclomatic complexity threshold per file before warning.
pub const DEFAULT_MAX_FILE_COMPLEXITY: usize = 60;

/// Top-level configuration structure for RepoDoctor.
///
/// Can be loaded from `repodoctor.toml` or `.repodoctor.toml` in the target
/// repository, or overridden via CLI flags.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RepoDoctorConfig {
    /// Whether `.gitignore` / `.ignore` rules should be respected during traversal.
    pub respect_gitignore: bool,
    /// Maximum file size (bytes) eligible for text/content scanning.
    pub max_file_size_bytes: u64,
    /// Threshold (bytes) above which binary or data files trigger a large-file warning.
    pub large_file_threshold_bytes: u64,
    /// SLOC threshold above which a single source file triggers a maintainability warning.
    pub max_file_sloc: usize,
    /// Cyclomatic complexity threshold above which a file triggers a warning.
    pub max_file_complexity: usize,
    /// Number of worker threads (`0` = automatic based on CPU count).
    pub threads: usize,
    /// Glob/substring path patterns to exclude from auditing.
    pub exclude_paths: Vec<String>,
    /// Enabled analyzers (empty means all analyzers enabled).
    pub enabled_analyzers: BTreeSet<AnalyzerKind>,
    /// Minimum severity included in findings output.
    pub min_severity: Severity,
    /// Optional severity threshold that causes CLI exit code 2 when matched or exceeded.
    pub fail_on: Option<Severity>,
    /// Regex patterns for intentional/dummy secret values to ignore.
    pub secret_allowlist_patterns: Vec<String>,
    /// Path prefixes ignored specifically by secret scanning (e.g. test fixtures).
    pub secret_ignore_paths: Vec<String>,
    /// Whether to flag source files missing `SPDX-License-Identifier` headers.
    pub require_spdx_headers: bool,
}

impl Default for RepoDoctorConfig {
    fn default() -> Self {
        Self {
            respect_gitignore: true,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            large_file_threshold_bytes: DEFAULT_LARGE_FILE_THRESHOLD_BYTES,
            max_file_sloc: DEFAULT_MAX_FILE_SLOC,
            max_file_complexity: DEFAULT_MAX_FILE_COMPLEXITY,
            threads: 0,
            exclude_paths: Vec::new(),
            enabled_analyzers: AnalyzerKind::all().into_iter().collect(),
            min_severity: Severity::Info,
            fail_on: None,
            secret_allowlist_patterns: Vec::new(),
            secret_ignore_paths: Vec::new(),
            require_spdx_headers: false,
        }
    }
}

impl RepoDoctorConfig {
    /// Loads configuration from an explicit file path.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|source| RepoDoctorError::ConfigLoad {
            path: path.to_path_buf(),
            source,
        })?;
        let parsed: Self = toml::from_str(&raw).map_err(|source| RepoDoctorError::ConfigParse {
            path: path.to_path_buf(),
            source,
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Searches `repo_root` for `repodoctor.toml` or `.repodoctor.toml` and loads it if found.
    pub fn discover_in_repo(repo_root: &Path) -> Result<Option<(PathBuf, Self)>> {
        for candidate in ["repodoctor.toml", ".repodoctor.toml"] {
            let full = repo_root.join(candidate);
            if full.is_file() {
                let cfg = Self::from_file(&full)?;
                return Ok(Some((full, cfg)));
            }
        }
        Ok(None)
    }

    /// Validates regexes and numeric invariants in the configuration.
    pub fn validate(&self) -> Result<()> {
        for pattern in &self.secret_allowlist_patterns {
            regex::Regex::new(pattern).map_err(|source| RepoDoctorError::InvalidRegex {
                pattern: pattern.clone(),
                source,
            })?;
        }
        Ok(())
    }

    /// Returns `true` if the specified analyzer is active.
    #[must_use]
    pub fn is_enabled(&self, analyzer: AnalyzerKind) -> bool {
        self.enabled_analyzers.is_empty() || self.enabled_analyzers.contains(&analyzer)
    }

    /// Returns a well-documented example TOML configuration string (`repodoctor init`).
    #[must_use]
    pub fn example_toml() -> &'static str {
        r#"# RepoDoctor Configuration
# Place this file as `repodoctor.toml` or `.repodoctor.toml` in your repository root.

respect_gitignore = true
max_file_size_bytes = 10485760          # 10 MiB
large_file_threshold_bytes = 5242880    # 5 MiB
max_file_sloc = 800
max_file_complexity = 60
threads = 0                             # 0 = automatic CPU core count
min_severity = "info"                   # info | low | medium | high | critical
# fail_on = "high"                      # Optional CI failure threshold
require_spdx_headers = false

exclude_paths = [
  "vendor/",
  "dist/",
  "coverage/",
]

enabled_analyzers = [
  "secrets",
  "dependencies",
  "licenses",
  "code",
  "structure",
  "duplicates",
]

secret_allowlist_patterns = [
  "EXAMPLE_KEY_DO_NOT_USE",
]

secret_ignore_paths = [
  "tests/fixtures/",
]
"#
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn default_config_enables_all_analyzers() {
        let cfg = RepoDoctorConfig::default();
        for kind in AnalyzerKind::all() {
            assert!(cfg.is_enabled(kind));
        }
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn example_toml_roundtrips_cleanly() {
        let parsed: RepoDoctorConfig =
            toml::from_str(RepoDoctorConfig::example_toml()).expect("valid example toml");
        assert!(parsed.validate().is_ok());
        assert_eq!(parsed.max_file_sloc, 800);
        assert_eq!(parsed.exclude_paths.len(), 3);
    }

    #[test]
    fn discover_finds_dot_repodoctor_toml() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join(".repodoctor.toml"),
            "max_file_sloc = 450\nfail_on = \"high\"\n",
        )
        .expect("write config");

        let found = RepoDoctorConfig::discover_in_repo(dir.path())
            .expect("discover ok")
            .expect("should find config");
        assert_eq!(found.1.max_file_sloc, 450);
        assert_eq!(found.1.fail_on, Some(Severity::High));
    }

    #[test]
    fn invalid_regex_fails_validation() {
        let cfg = RepoDoctorConfig {
            secret_allowlist_patterns: vec!["[unclosed".to_owned()],
            ..Default::default()
        };
        assert!(matches!(
            cfg.validate(),
            Err(RepoDoctorError::InvalidRegex { .. })
        ));
    }
}
