//! JSON audit report writer and reader.

use crate::error::{RepoDoctorError, Result};
use crate::models::AuditReport;
use std::fs;
use std::path::Path;

/// Serializes an `AuditReport` into a pretty-printed or compact JSON string.
pub fn to_json_string(report: &AuditReport, pretty: bool) -> Result<String> {
    let s = if pretty {
        serde_json::to_string_pretty(report)?
    } else {
        serde_json::to_string(report)?
    };
    Ok(s)
}

/// Writes an `AuditReport` as JSON to the specified output file path.
pub fn write_json_file(report: &AuditReport, path: &Path, pretty: bool) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| RepoDoctorError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let json = to_json_string(report, pretty)?;
    fs::write(path, json).map_err(|source| RepoDoctorError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Reads and deserializes a previously saved JSON `AuditReport`.
pub fn read_json_file(path: &Path) -> Result<AuditReport> {
    let raw = fs::read_to_string(path).map_err(|source| RepoDoctorError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let report: AuditReport = serde_json::from_str(&raw)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_repository;
    use crate::config::RepoDoctorConfig;
    use tempfile::TempDir;

    #[test]
    fn json_roundtrip_preserves_report_fields() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("README.md"),
            "# Demo Project\n\nA sample project for RepoDoctor.\n",
        )
        .expect("readme");
        let report = audit_repository(dir.path(), &RepoDoctorConfig::default()).expect("audit");
        let out_file = dir.path().join("out/report.json");
        write_json_file(&report, &out_file, true).expect("write json");
        let reloaded = read_json_file(&out_file).expect("read json");
        assert_eq!(reloaded.repository_name, report.repository_name);
        assert_eq!(reloaded.health.overall, report.health.overall);
    }
}
