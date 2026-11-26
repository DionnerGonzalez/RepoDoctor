//! Repository analyzer modules covering code, dependencies, licenses,
//! structure, duplicate files, and exposed secrets.

pub mod code;
pub mod dependencies;
pub mod duplicates;
pub mod licenses;
pub mod secrets;
pub mod structure;

use crate::models::{AnalyzerKind, RuleDefinition, Severity};

/// Returns the catalog of all built-in audit rules supported by RepoDoctor.
#[must_use]
pub fn builtin_rules() -> Vec<RuleDefinition> {
    vec![
        RuleDefinition {
            id: "SEC-001".to_owned(),
            analyzer: AnalyzerKind::Secrets,
            default_severity: Severity::Critical,
            description: "Exposed private key block (RSA, EC, DSA, OpenSSH, PGP)".to_owned(),
        },
        RuleDefinition {
            id: "SEC-002".to_owned(),
            analyzer: AnalyzerKind::Secrets,
            default_severity: Severity::Critical,
            description: "Exposed cloud or SaaS API token (AWS, GitHub, GitLab, Stripe, OpenAI, GCP, Slack)".to_owned(),
        },
        RuleDefinition {
            id: "SEC-003".to_owned(),
            analyzer: AnalyzerKind::Secrets,
            default_severity: Severity::High,
            description: "Database connection URI containing embedded credentials".to_owned(),
        },
        RuleDefinition {
            id: "SEC-004".to_owned(),
            analyzer: AnalyzerKind::Secrets,
            default_severity: Severity::High,
            description: "High-entropy hardcoded secret or password assignment".to_owned(),
        },
        RuleDefinition {
            id: "SEC-005".to_owned(),
            analyzer: AnalyzerKind::Secrets,
            default_severity: Severity::High,
            description: "Sensitive credential or environment file committed to repository (.env, *.pem, id_rsa)".to_owned(),
        },
        RuleDefinition {
            id: "SEC-006".to_owned(),
            analyzer: AnalyzerKind::Secrets,
            default_severity: Severity::Medium,
            description: "Hardcoded JSON Web Token (JWT) detected in source or config".to_owned(),
        },
        RuleDefinition {
            id: "DEP-001".to_owned(),
            analyzer: AnalyzerKind::Dependencies,
            default_severity: Severity::High,
            description: "Insecure HTTP dependency source URL without TLS".to_owned(),
        },
        RuleDefinition {
            id: "DEP-002".to_owned(),
            analyzer: AnalyzerKind::Dependencies,
            default_severity: Severity::Medium,
            description: "Unpinned or wildcard dependency version constraint (*, latest, or missing version)".to_owned(),
        },
        RuleDefinition {
            id: "DEP-003".to_owned(),
            analyzer: AnalyzerKind::Dependencies,
            default_severity: Severity::Medium,
            description: "Package manifest missing an accompanying lockfile for reproducible builds".to_owned(),
        },
        RuleDefinition {
            id: "DEP-004".to_owned(),
            analyzer: AnalyzerKind::Dependencies,
            default_severity: Severity::Low,
            description: "Duplicate resolved crate versions detected in Cargo.lock".to_owned(),
        },
        RuleDefinition {
            id: "DEP-005".to_owned(),
            analyzer: AnalyzerKind::Dependencies,
            default_severity: Severity::Low,
            description: "External git/URL dependency declaration requiring pin verification".to_owned(),
        },
        RuleDefinition {
            id: "LIC-001".to_owned(),
            analyzer: AnalyzerKind::Licenses,
            default_severity: Severity::High,
            description: "Repository is missing a root LICENSE or COPYING file".to_owned(),
        },
        RuleDefinition {
            id: "LIC-002".to_owned(),
            analyzer: AnalyzerKind::Licenses,
            default_severity: Severity::Medium,
            description: "License mismatch between manifest declaration and LICENSE file".to_owned(),
        },
        RuleDefinition {
            id: "LIC-003".to_owned(),
            analyzer: AnalyzerKind::Licenses,
            default_severity: Severity::Info,
            description: "Strong copyleft license detected (requires distribution compliance review)".to_owned(),
        },
        RuleDefinition {
            id: "LIC-004".to_owned(),
            analyzer: AnalyzerKind::Licenses,
            default_severity: Severity::Low,
            description: "Source files missing SPDX-License-Identifier headers (when enabled)".to_owned(),
        },
        RuleDefinition {
            id: "CODE-001".to_owned(),
            analyzer: AnalyzerKind::Code,
            default_severity: Severity::Medium,
            description: "Oversized source file exceeding configured SLOC threshold".to_owned(),
        },
        RuleDefinition {
            id: "CODE-002".to_owned(),
            analyzer: AnalyzerKind::Code,
            default_severity: Severity::Medium,
            description: "High cyclomatic complexity hotspot exceeding configured threshold".to_owned(),
        },
        RuleDefinition {
            id: "CODE-003".to_owned(),
            analyzer: AnalyzerKind::Code,
            default_severity: Severity::Low,
            description: "High-priority technical debt marker (FIXME, BUG, HACK, XXX)".to_owned(),
        },
        RuleDefinition {
            id: "STR-001".to_owned(),
            analyzer: AnalyzerKind::Structure,
            default_severity: Severity::Medium,
            description: "Missing or empty README documentation in repository root".to_owned(),
        },
        RuleDefinition {
            id: "STR-002".to_owned(),
            analyzer: AnalyzerKind::Structure,
            default_severity: Severity::Medium,
            description: "Committed build artifact or dependency cache directory (node_modules, target, __pycache__)".to_owned(),
        },
        RuleDefinition {
            id: "STR-003".to_owned(),
            analyzer: AnalyzerKind::Structure,
            default_severity: Severity::Medium,
            description: "Large binary or data blob committed without Git LFS".to_owned(),
        },
        RuleDefinition {
            id: "STR-004".to_owned(),
            analyzer: AnalyzerKind::Structure,
            default_severity: Severity::Low,
            description: "Missing .gitignore, CI/CD workflow, or automated test suite".to_owned(),
        },
        RuleDefinition {
            id: "STR-005".to_owned(),
            analyzer: AnalyzerKind::Structure,
            default_severity: Severity::Low,
            description: "Broken symbolic link, empty file, or non-portable Windows filename".to_owned(),
        },
        RuleDefinition {
            id: "DUP-001".to_owned(),
            analyzer: AnalyzerKind::Duplicates,
            default_severity: Severity::Low,
            description: "Exact duplicate files detected via SHA-256 digest".to_owned(),
        },
    ]
}
