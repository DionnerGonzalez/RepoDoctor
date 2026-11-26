//! Software license detection, SPDX fingerprinting, manifest consistency,
//! and source-header compliance analyzer.

use crate::config::RepoDoctorConfig;
use crate::models::{
    AnalyzerKind, DetectedLicenseFile, Finding, LicenseReport, ManifestLicense, Severity,
};
use crate::scanner::DiscoveredFile;
use regex::Regex;
use std::fs;
use std::sync::LazyLock;

struct LicenseSignature {
    spdx_id: &'static str,
    required_phrases: &'static [&'static str],
    optional_phrases: &'static [&'static str],
}

static LICENSE_SIGNATURES: &[LicenseSignature] = &[
    LicenseSignature {
        spdx_id: "MIT",
        required_phrases: &[
            "permission is hereby granted, free of charge",
            "without restriction",
            "the software is provided \"as is\"",
        ],
        optional_phrases: &["mit license", "sublicense", "claim, damages"],
    },
    LicenseSignature {
        spdx_id: "Apache-2.0",
        required_phrases: &[
            "apache license",
            "version 2.0",
            "http://www.apache.org/licenses/",
        ],
        optional_phrases: &[
            "grant of patent license",
            "redistribution",
            "derivative works",
        ],
    },
    LicenseSignature {
        spdx_id: "GPL-3.0",
        required_phrases: &[
            "gnu general public license",
            "version 3",
            "free software foundation",
        ],
        optional_phrases: &["copyleft", "corresponding source", "convey"],
    },
    LicenseSignature {
        spdx_id: "GPL-2.0",
        required_phrases: &[
            "gnu general public license",
            "version 2",
            "free software foundation",
        ],
        optional_phrases: &["june 1991", "library general public license"],
    },
    LicenseSignature {
        spdx_id: "LGPL-3.0",
        required_phrases: &["gnu lesser general public license", "version 3"],
        optional_phrases: &["combined work", "application"],
    },
    LicenseSignature {
        spdx_id: "AGPL-3.0",
        required_phrases: &["gnu affero general public license", "version 3"],
        optional_phrases: &["remote network interaction"],
    },
    LicenseSignature {
        spdx_id: "BSD-3-Clause",
        required_phrases: &[
            "redistribution and use in source and binary forms",
            "neither the name of",
            "specific prior written permission",
        ],
        optional_phrases: &["retained above copyright notice", "disclaimed"],
    },
    LicenseSignature {
        spdx_id: "BSD-2-Clause",
        required_phrases: &[
            "redistribution and use in source and binary forms",
            "redistributions of source code must retain",
            "redistributions in binary form must reproduce",
        ],
        optional_phrases: &["as is", "implied warranties"],
    },
    LicenseSignature {
        spdx_id: "ISC",
        required_phrases: &[
            "permission to use, copy, modify, and/or distribute this software",
            "provided that the above copyright notice",
        ],
        optional_phrases: &["isc license"],
    },
    LicenseSignature {
        spdx_id: "MPL-2.0",
        required_phrases: &["mozilla public license", "version 2.0", "covered software"],
        optional_phrases: &["incompatible with secondary licenses"],
    },
    LicenseSignature {
        spdx_id: "Unlicense",
        required_phrases: &[
            "this is free and unencumbered software released into the public domain",
            "anyone is free to copy, modify, publish, use, compile, sell",
        ],
        optional_phrases: &["unlicense.org"],
    },
    LicenseSignature {
        spdx_id: "CC0-1.0",
        required_phrases: &[
            "cc0 1.0 universal",
            "creative commons",
            "public domain dedication",
        ],
        optional_phrases: &["waives all copyright"],
    },
];

static SPDX_HEADER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-+() ]+)").expect("valid spdx regex")
});

/// Matches license text against known SPDX signatures and returns `(spdx_id, confidence)`.
#[must_use]
pub fn fingerprint_license_text(text: &str) -> (&'static str, f64) {
    let normalized = text
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    let mut best_id = "Unknown";
    let mut best_score = 0.0_f64;

    for sig in LICENSE_SIGNATURES {
        let req_hits = sig
            .required_phrases
            .iter()
            .filter(|p| normalized.contains(*p))
            .count();
        if req_hits == 0 {
            continue;
        }
        let req_ratio = req_hits as f64 / sig.required_phrases.len() as f64;
        let opt_hits = sig
            .optional_phrases
            .iter()
            .filter(|p| normalized.contains(*p))
            .count();
        let opt_ratio = if sig.optional_phrases.is_empty() {
            0.0
        } else {
            opt_hits as f64 / sig.optional_phrases.len() as f64
        };

        let score = (req_ratio * 0.8) + (opt_ratio * 0.2);
        let full_match = req_hits == sig.required_phrases.len();
        let partial_match = best_id == "Unknown" && score >= 0.55;
        if (full_match || partial_match) && score > best_score {
            best_score = score;
            best_id = sig.spdx_id;
        }
    }

    (best_id, (best_score * 100.0).round() / 100.0)
}

fn is_license_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or("");
    matches!(
        stem,
        "license" | "licence" | "copying" | "unlicense" | "license-mit" | "license-apache"
    )
}

fn is_copyleft(spdx: &str) -> bool {
    let u = spdx.to_ascii_uppercase();
    u.contains("GPL") || u.contains("AGPL") || u.contains("LGPL")
}

fn extract_manifest_license(file: &DiscoveredFile) -> Option<ManifestLicense> {
    let lower = file.file_name.to_ascii_lowercase();
    let content = fs::read_to_string(&file.abs_path).ok()?;

    let declared = match lower.as_str() {
        "cargo.toml" => {
            let val: toml::Value = toml::from_str(&content).ok()?;
            val.get("package")
                .and_then(|p| p.get("license"))
                .and_then(|l| l.as_str())
                .map(ToOwned::to_owned)
        }
        "package.json" | "composer.json" => {
            let val: serde_json::Value = serde_json::from_str(&content).ok()?;
            val.get("license")
                .and_then(|l| l.as_str())
                .map(ToOwned::to_owned)
        }
        "pyproject.toml" => {
            let val: toml::Value = toml::from_str(&content).ok()?;
            let proj_lic = val.get("project").and_then(|p| p.get("license"));
            match proj_lic {
                Some(toml::Value::String(s)) => Some(s.clone()),
                Some(toml::Value::Table(t)) => t
                    .get("text")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned),
                _ => val
                    .get("tool")
                    .and_then(|t| t.get("poetry"))
                    .and_then(|p| p.get("license"))
                    .and_then(|l| l.as_str())
                    .map(ToOwned::to_owned),
            }
        }
        _ => None,
    }?;

    Some(ManifestLicense {
        manifest: file.rel_path.clone(),
        declared,
    })
}

fn is_code_file_for_spdx(ext: Option<&str>) -> bool {
    matches!(
        ext,
        Some(
            "rs" | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "py"
                | "go"
                | "c"
                | "h"
                | "cpp"
                | "hpp"
                | "java"
                | "kt"
                | "swift"
                | "cs"
                | "rb"
                | "php"
                | "zig"
                | "scala"
        )
    )
}

/// Audits repository license files, manifest licenses, and SPDX headers.
pub fn analyze(
    files: &[DiscoveredFile],
    config: &RepoDoctorConfig,
) -> (LicenseReport, Vec<Finding>) {
    let mut report = LicenseReport::default();
    let mut findings = Vec::new();
    let mut missing_spdx_sample = Vec::new();

    for file in files {
        if file.is_binary || file.exceeds_max_size {
            continue;
        }

        if is_license_filename(&file.file_name)
            && let Ok(content) = fs::read_to_string(&file.abs_path)
        {
            let (spdx_id, confidence) = fingerprint_license_text(&content);
            report.license_files.push(DetectedLicenseFile {
                path: file.rel_path.clone(),
                spdx_id: spdx_id.to_owned(),
                confidence,
                size_bytes: file.size_bytes,
            });
        }

        if let Some(mlic) = extract_manifest_license(file) {
            report.manifest_licenses.push(mlic);
        }

        if is_code_file_for_spdx(file.extension.as_deref())
            && let Ok(content) = fs::read_to_string(&file.abs_path)
        {
            report.total_source_files_checked += 1;
            let header_area: String = content.lines().take(15).collect::<Vec<_>>().join("\n");
            if SPDX_HEADER_REGEX.is_match(&header_area) {
                report.files_with_spdx_header += 1;
            } else if missing_spdx_sample.len() < 10 {
                missing_spdx_sample.push(file.rel_path.clone());
            }
        }
    }

    let root_license = report
        .license_files
        .iter()
        .find(|l| !l.path.contains('/'))
        .or_else(|| report.license_files.first());

    report.primary_license = root_license
        .map(|l| l.spdx_id.clone())
        .filter(|id| id != "Unknown")
        .or_else(|| report.manifest_licenses.first().map(|m| m.declared.clone()));

    report.has_copyleft = report.license_files.iter().any(|l| is_copyleft(&l.spdx_id))
        || report
            .manifest_licenses
            .iter()
            .any(|m| is_copyleft(&m.declared));

    if report.license_files.is_empty() {
        findings.push(Finding {
            rule_id: "LIC-001".to_owned(),
            analyzer: AnalyzerKind::Licenses,
            severity: Severity::High,
            title: "Missing LICENSE file".to_owned(),
            message: "No LICENSE, LICENCE, or COPYING file was found in the repository."
                .to_owned(),
            file: None,
            line: None,
            snippet: None,
            recommendation:
                "Add a standard SPDX LICENSE file (e.g., MIT or Apache-2.0) to clarify usage and distribution rights."
                    .to_owned(),
        });
    }

    // Check consistency between root LICENSE file and manifest license declarations
    if let Some(root_lic) = root_license
        && root_lic.spdx_id != "Unknown"
    {
        for m in &report.manifest_licenses {
            let root_norm = root_lic.spdx_id.to_ascii_lowercase();
            let decl_norm = m.declared.to_ascii_lowercase();
            let compatible = decl_norm.contains(&root_norm)
                || (root_norm.starts_with("gpl-3.0") && decl_norm.contains("gpl-3.0"))
                || (root_norm.starts_with("apache-2.0") && decl_norm.contains("apache-2.0"));
            if !compatible {
                findings.push(Finding {
                    rule_id: "LIC-002".to_owned(),
                    analyzer: AnalyzerKind::Licenses,
                    severity: Severity::Medium,
                    title: "License mismatch between LICENSE file and manifest".to_owned(),
                    message: format!(
                        "`{}` declares `{}` while `{}` matches `{}`.",
                        m.manifest, m.declared, root_lic.path, root_lic.spdx_id
                    ),
                    file: Some(m.manifest.clone()),
                    line: None,
                    snippet: Some(m.declared.clone()),
                    recommendation:
                        "Align manifest license metadata with the repository LICENSE file."
                            .to_owned(),
                });
            }
        }
    }

    if report.has_copyleft {
        findings.push(Finding {
            rule_id: "LIC-003".to_owned(),
            analyzer: AnalyzerKind::Licenses,
            severity: Severity::Info,
            title: "Copyleft license detected".to_owned(),
            message:
                "Repository includes a GPL/LGPL/AGPL copyleft license; review distribution obligations if linking with proprietary code."
                    .to_owned(),
            file: root_license.map(|l| l.path.clone()),
            line: None,
            snippet: None,
            recommendation:
                "Verify downstream license compatibility and include complete source distribution notices."
                    .to_owned(),
        });
    }

    if config.require_spdx_headers
        && report.total_source_files_checked > 0
        && report.files_with_spdx_header < report.total_source_files_checked
    {
        let missing = report.total_source_files_checked - report.files_with_spdx_header;
        findings.push(Finding {
            rule_id: "LIC-004".to_owned(),
            analyzer: AnalyzerKind::Licenses,
            severity: Severity::Low,
            title: format!("{missing} source file(s) missing SPDX-License-Identifier header"),
            message: format!(
                "{} of {} source files lack an `SPDX-License-Identifier` header (e.g. {}).",
                missing,
                report.total_source_files_checked,
                missing_spdx_sample.join(", ")
            ),
            file: missing_spdx_sample.first().cloned(),
            line: None,
            snippet: None,
            recommendation: "Add `// SPDX-License-Identifier: <SPDX-ID>` headers to source files."
                .to_owned(),
        });
    }

    (report, findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::scan_repository;
    use tempfile::TempDir;

    #[test]
    fn fingerprints_mit_and_apache_accurately() {
        let mit = "Permission is hereby granted, free of charge, to any person obtaining a copy \
                   of this software without restriction. THE SOFTWARE IS PROVIDED \"AS IS\".";
        let (id, conf) = fingerprint_license_text(mit);
        assert_eq!(id, "MIT");
        assert!(conf >= 0.8);

        let apache = "Apache License\nVersion 2.0, January 2004\nhttp://www.apache.org/licenses/";
        let (id2, _) = fingerprint_license_text(apache);
        assert_eq!(id2, "Apache-2.0");
    }

    #[test]
    fn detects_manifest_license_mismatch() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("LICENSE"),
            "MIT License\nPermission is hereby granted, free of charge, without restriction.\nTHE SOFTWARE IS PROVIDED \"AS IS\".\n",
        )
        .expect("write LICENSE");
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\nlicense=\"Apache-2.0\"\n",
        )
        .expect("write Cargo.toml");

        let inv = scan_repository(dir.path(), &RepoDoctorConfig::default()).expect("scan");
        let (report, findings) = analyze(&inv.files, &RepoDoctorConfig::default());

        assert_eq!(report.primary_license.as_deref(), Some("MIT"));
        assert!(findings.iter().any(|f| f.rule_id == "LIC-002"));
    }
}
