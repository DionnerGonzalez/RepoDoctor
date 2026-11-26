//! High-performance exact duplicate file detector using size pre-grouping,
//! partial 4 KiB hashing, and parallel streaming SHA-256 verification.

use crate::models::{AnalyzerKind, DuplicateGroup, DuplicatesReport, Finding, Severity};
use crate::scanner::DiscoveredFile;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

const PARTIAL_HASH_BYTES: usize = 4096;
const STREAM_BUF_BYTES: usize = 64 * 1024;

/// Computes the SHA-256 digest of the first `PARTIAL_HASH_BYTES` of a file.
fn partial_sha256(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; PARTIAL_HASH_BYTES];
    let n = file.read(&mut buf)?;
    let mut hasher = Sha256::new();
    hasher.update(&buf[..n]);
    Ok(hasher.finalize().into())
}

/// Computes the full SHA-256 digest of a file using streaming buffered reads.
fn full_sha256(path: &Path) -> std::io::Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(hex_encode(&digest))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Detects exact duplicate non-empty files in the repository.
pub fn analyze(files: &[DiscoveredFile]) -> (DuplicatesReport, Vec<Finding>) {
    // Phase 1: Group non-empty files by byte size. Unique sizes cannot be duplicates.
    let mut by_size: HashMap<u64, Vec<&DiscoveredFile>> = HashMap::new();
    for file in files {
        if file.size_bytes > 0 {
            by_size.entry(file.size_bytes).or_default().push(file);
        }
    }

    let size_candidates: Vec<(u64, Vec<&DiscoveredFile>)> = by_size
        .into_iter()
        .filter(|(_, group)| group.len() >= 2)
        .collect();

    // Phase 2A: For files > 4 KiB, narrow candidates using a 4 KiB partial hash.
    let partial_candidates: Vec<&DiscoveredFile> = size_candidates
        .par_iter()
        .flat_map(|(size, group)| {
            if *size <= PARTIAL_HASH_BYTES as u64 {
                group.clone()
            } else {
                let mut by_partial: HashMap<[u8; 32], Vec<&DiscoveredFile>> = HashMap::new();
                for f in group {
                    if let Ok(ph) = partial_sha256(&f.abs_path) {
                        by_partial.entry(ph).or_default().push(*f);
                    }
                }
                by_partial
                    .into_values()
                    .filter(|g| g.len() >= 2)
                    .flatten()
                    .collect()
            }
        })
        .collect();

    let files_hashed = partial_candidates.len();

    // Phase 2B: Full streaming SHA-256 in parallel across remaining candidates.
    let hashed: Vec<(u64, String, String)> = partial_candidates
        .par_iter()
        .filter_map(|f| {
            let digest = full_sha256(&f.abs_path).ok()?;
            Some((f.size_bytes, digest, f.rel_path.clone()))
        })
        .collect();

    let mut by_digest: HashMap<(u64, String), Vec<String>> = HashMap::new();
    for (size, digest, rel_path) in hashed {
        by_digest.entry((size, digest)).or_default().push(rel_path);
    }

    let mut groups: Vec<DuplicateGroup> = by_digest
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .map(|((size, sha256), mut paths)| {
            paths.sort();
            let wasted_bytes = size * (paths.len() as u64 - 1);
            DuplicateGroup {
                sha256,
                file_size_bytes: size,
                wasted_bytes,
                paths,
            }
        })
        .collect();

    groups.sort_by(|a, b| {
        b.wasted_bytes
            .cmp(&a.wasted_bytes)
            .then(a.sha256.cmp(&b.sha256))
    });

    let duplicate_group_count = groups.len();
    let redundant_file_count: usize = groups.iter().map(|g| g.paths.len() - 1).sum();
    let total_wasted_bytes: u64 = groups.iter().map(|g| g.wasted_bytes).sum();

    let mut findings = Vec::new();
    if duplicate_group_count > 0 {
        let top_sample = groups
            .iter()
            .take(3)
            .map(|g| format!("{} ({} copies)", g.paths[0], g.paths.len()))
            .collect::<Vec<_>>()
            .join(", ");

        findings.push(Finding {
            rule_id: "DUP-001".to_owned(),
            analyzer: AnalyzerKind::Duplicates,
            severity: if total_wasted_bytes >= 1024 * 1024 {
                Severity::Medium
            } else {
                Severity::Low
            },
            title: format!(
                "{duplicate_group_count} duplicate file group(s) wasting {total_wasted_bytes} bytes"
            ),
            message: format!(
                "Detected {redundant_file_count} redundant file copies across {duplicate_group_count} SHA-256 group(s): {top_sample}."
            ),
            file: groups.first().and_then(|g| g.paths.first().cloned()),
            line: None,
            snippet: None,
            recommendation:
                "Deduplicate shared assets, fixtures, or copy-pasted modules into a single canonical path."
                    .to_owned(),
        });
    }

    let report = DuplicatesReport {
        duplicate_group_count,
        redundant_file_count,
        total_wasted_bytes,
        files_hashed,
        groups,
    };

    (report, findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RepoDoctorConfig;
    use crate::scanner::scan_repository;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn finds_exact_duplicates_and_ignores_same_size_different_content() {
        let dir = TempDir::new().expect("tempdir");
        // > 4 KiB duplicate pair (triggers partial + full hash path)
        let payload_a = vec![b'A'; 9000];
        let mut payload_b = vec![b'A'; 9000];
        payload_b[8500] = b'B'; // Same first 4 KiB, differs later!

        fs::write(dir.path().join("dup1.bin"), &payload_a).expect("write dup1");
        fs::write(dir.path().join("dup2.bin"), &payload_a).expect("write dup2");
        fs::write(dir.path().join("diff.bin"), &payload_b).expect("write diff");
        fs::write(dir.path().join("empty1.txt"), b"").expect("write empty1");
        fs::write(dir.path().join("empty2.txt"), b"").expect("write empty2");

        let inv = scan_repository(dir.path(), &RepoDoctorConfig::default()).expect("scan");
        let (report, findings) = analyze(&inv.files);

        assert_eq!(report.duplicate_group_count, 1);
        assert_eq!(report.redundant_file_count, 1);
        assert_eq!(report.total_wasted_bytes, 9000);
        assert_eq!(report.groups[0].paths, vec!["dup1.bin", "dup2.bin"]);
        assert_eq!(findings.len(), 1);
    }
}
