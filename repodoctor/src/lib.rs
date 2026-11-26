//! # RepoDoctor
//!
//! **RepoDoctor** is a cross-platform, parallel repository auditing library and CLI
//! written in Rust. It performs a single-pass repository inventory and runs modular
//! analyzers across:
//!
//! - **Secrets & Credentials** (`SEC-*`): API keys, private keys, database URIs, JWTs,
//!   Shannon entropy analysis, and committed `.env` / key files.
//! - **Dependencies** (`DEP-*`): Rust (`Cargo.toml` / `Cargo.lock`), Node.js (`package.json`),
//!   Python (`requirements*.txt` / `pyproject.toml`), Go (`go.mod`), JVM (`pom.xml` / Gradle),
//!   PHP (`composer.json`), Ruby (`Gemfile`), and .NET (`*.csproj`).
//! - **Licenses** (`LIC-*`): SPDX license file fingerprinting, manifest consistency, copyleft checks,
//!   and `SPDX-License-Identifier` source header coverage.
//! - **Code Metrics** (`CODE-*`): Language breakdown, SLOC/comments/blanks, cyclomatic complexity,
//!   nesting depth, and technical debt markers (`TODO`, `FIXME`, `HACK`, `BUG`).
//! - **Structure & Hygiene** (`STR-*`): Documentation, `.gitignore`, CI/CD, test presence,
//!   committed build artifacts, large binaries, broken symlinks, and filename portability.
//! - **Duplicate Files** (`DUP-*`): Two-phase size grouping + partial & full streaming SHA-256.

#![warn(missing_docs)]

pub mod analyzers;
pub mod config;
pub mod error;
pub mod models;
pub mod report;
pub mod scanner;
pub mod scoring;

use crate::config::RepoDoctorConfig;
use crate::error::{RepoDoctorError, Result};
use crate::models::{
    AnalyzerKind, AuditReport, CodeAnalysisReport, DependencyReport, DuplicatesReport, Finding,
    LicenseReport, REPORT_SCHEMA_VERSION, SecretsReport, StructureReport,
};
use chrono::Utc;
use std::path::Path;
use std::time::Instant;

/// Executes a full repository audit against `repo_path` using `config`.
///
/// Discovers files in a single pass, runs all enabled analyzers in parallel,
/// computes health scores, and returns a deterministic [`AuditReport`].
pub fn audit_repository(repo_path: &Path, config: &RepoDoctorConfig) -> Result<AuditReport> {
    config.validate()?;
    let started = Instant::now();

    let inventory = scanner::scan_repository(repo_path, config)?;

    let run_analyzers = || {
        let mut code_res: Option<(CodeAnalysisReport, Vec<Finding>)> = None;
        let mut dep_res: Option<(DependencyReport, Vec<Finding>)> = None;
        let mut lic_res: Option<(LicenseReport, Vec<Finding>)> = None;
        let mut struct_res: Option<(StructureReport, Vec<Finding>)> = None;
        let mut dup_res: Option<(DuplicatesReport, Vec<Finding>)> = None;
        let mut sec_res: Option<(SecretsReport, Vec<Finding>)> = None;

        rayon::scope(|s| {
            if config.is_enabled(AnalyzerKind::Code) {
                s.spawn(|_| {
                    code_res = Some(analyzers::code::analyze(&inventory.files, config));
                });
            }
            if config.is_enabled(AnalyzerKind::Dependencies) {
                s.spawn(|_| {
                    dep_res = Some(analyzers::dependencies::analyze(&inventory.files));
                });
            }
            if config.is_enabled(AnalyzerKind::Licenses) {
                s.spawn(|_| {
                    lic_res = Some(analyzers::licenses::analyze(&inventory.files, config));
                });
            }
            if config.is_enabled(AnalyzerKind::Structure) {
                s.spawn(|_| {
                    struct_res = Some(analyzers::structure::analyze(&inventory, config));
                });
            }
            if config.is_enabled(AnalyzerKind::Duplicates) {
                s.spawn(|_| {
                    dup_res = Some(analyzers::duplicates::analyze(&inventory.files));
                });
            }
            if config.is_enabled(AnalyzerKind::Secrets) {
                s.spawn(|_| {
                    sec_res = Some(analyzers::secrets::analyze(&inventory.files, config));
                });
            }
        });

        (code_res, dep_res, lic_res, struct_res, dup_res, sec_res)
    };

    let (code_res, dep_res, lic_res, struct_res, dup_res, sec_res) = if config.threads > 0 {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(config.threads)
            .build()
            .map_err(|e| RepoDoctorError::ThreadPool(e.to_string()))?;
        pool.install(run_analyzers)
    } else {
        run_analyzers()
    };

    let mut all_findings = Vec::new();
    let code = match code_res {
        Some((r, f)) => {
            all_findings.extend(f);
            r
        }
        None => CodeAnalysisReport::default(),
    };
    let dependencies = match dep_res {
        Some((r, f)) => {
            all_findings.extend(f);
            r
        }
        None => DependencyReport::default(),
    };
    let licenses = match lic_res {
        Some((r, f)) => {
            all_findings.extend(f);
            r
        }
        None => LicenseReport::default(),
    };
    let structure = match struct_res {
        Some((r, f)) => {
            all_findings.extend(f);
            r
        }
        None => StructureReport::default(),
    };
    let duplicates = match dup_res {
        Some((r, f)) => {
            all_findings.extend(f);
            r
        }
        None => DuplicatesReport::default(),
    };
    let secrets = match sec_res {
        Some((r, f)) => {
            all_findings.extend(f);
            r
        }
        None => SecretsReport::default(),
    };

    // Score on unfiltered findings so `--min-severity` display filtering does not inflate scores.
    let health = scoring::compute_health_score(&all_findings);

    all_findings.retain(|f| f.severity >= config.min_severity);
    all_findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
    });

    let repository_name = inventory
        .root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| inventory.root.display().to_string());

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(AuditReport {
        schema_version: REPORT_SCHEMA_VERSION.to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        generated_at: Utc::now(),
        repository_path: inventory.root.display().to_string(),
        repository_name,
        host_os: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        duration_ms,
        health,
        code,
        dependencies,
        licenses,
        structure,
        duplicates,
        secrets,
        findings: all_findings,
    })
}
