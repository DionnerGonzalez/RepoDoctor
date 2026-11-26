//! High-speed cross-platform repository traversal and file classification.

use crate::config::RepoDoctorConfig;
use crate::error::{RepoDoctorError, Result};
use ignore::WalkBuilder;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Metadata about a single discovered file inside the repository.
#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    /// Absolute or canonical path on the host filesystem.
    pub abs_path: PathBuf,
    /// Repository-relative path normalized with forward slashes (`/`).
    pub rel_path: String,
    /// File name without parent directories.
    pub file_name: String,
    /// Lowercase file extension without leading dot, if any.
    pub extension: Option<String>,
    /// Directory nesting depth relative to repository root (`0` = root file).
    pub depth: usize,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Whether the file appears to contain binary (non-UTF-8 / NUL) bytes.
    pub is_binary: bool,
    /// Whether the file exceeded `max_file_size_bytes` and was skipped for text scans.
    pub exceeds_max_size: bool,
}

/// Metadata about a broken symbolic link found during traversal.
#[derive(Debug, Clone)]
pub struct BrokenSymlink {
    /// Repository-relative normalized path of the symlink.
    pub rel_path: String,
}

/// Complete single-pass file inventory of a repository.
#[derive(Debug, Clone)]
pub struct RepoInventory {
    /// Canonicalized repository root path.
    pub root: PathBuf,
    /// All regular files discovered.
    pub files: Vec<DiscoveredFile>,
    /// Total directory count (excluding pruned VCS internals like `.git`).
    pub directory_count: usize,
    /// Maximum directory depth observed.
    pub max_depth: usize,
    /// Broken symbolic links encountered.
    pub broken_symlinks: Vec<BrokenSymlink>,
}

/// Directories that should always be skipped as internal VCS or build-cache noise
/// even when `--no-ignore` is passed or `.gitignore` is absent.
const ALWAYS_PRUNE_DIRS: &[&str] = &[".git", ".hg", ".svn"];

/// Sniffs up to 8 KiB of a file to determine if it is binary.
///
/// Uses a fast null-byte check plus invalid-UTF-8 proportion check (handling
/// truncated multi-byte sequences cleanly at the 8 KiB boundary).
pub fn is_likely_binary(path: &Path, size_bytes: u64) -> bool {
    if size_bytes == 0 {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 8192];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    let slice = &buf[..n];
    is_binary_bytes(slice)
}

/// Pure helper classifying a byte slice as binary or text.
#[must_use]
pub fn is_binary_bytes(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return false;
    }
    if slice.contains(&0) {
        return true;
    }
    // Check UTF-8 validity, allowing up to 3 trailing incomplete bytes at buffer boundary.
    match std::str::from_utf8(slice) {
        Ok(_) => false,
        Err(err) => {
            if err.error_len().is_none() && err.valid_up_to() + 4 >= slice.len() {
                false
            } else {
                // Count control characters outside standard whitespace as an extra signal.
                let non_text = slice
                    .iter()
                    .filter(|&&b| b < 0x09 || (b > 0x0D && b < 0x20))
                    .count();
                non_text > 0 || err.valid_up_to() == 0
            }
        }
    }
}

/// Normalizes a relative path into forward-slash POSIX notation across all platforms.
#[must_use]
pub fn normalize_rel_path(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Checks if a relative POSIX path matches any user-configured exclusion pattern.
fn is_excluded(rel_path: &str, patterns: &[String]) -> bool {
    for raw in patterns {
        let pat = raw.trim().trim_start_matches("./").trim_end_matches('/');
        if pat.is_empty() {
            continue;
        }
        if rel_path == pat
            || rel_path.starts_with(&format!("{pat}/"))
            || rel_path.contains(&format!("/{pat}/"))
            || rel_path.ends_with(&format!("/{pat}"))
        {
            return true;
        }
        if let Some(ext_pat) = pat.strip_prefix("*.")
            && rel_path.ends_with(&format!(".{ext_pat}"))
        {
            return true;
        }
    }
    false
}

/// Performs a single-pass traversal of `target` to collect all files, directories,
/// and broken symlinks according to `config`.
pub fn scan_repository(target: &Path, config: &RepoDoctorConfig) -> Result<RepoInventory> {
    if !target.exists() {
        return Err(RepoDoctorError::InvalidRepositoryPath {
            path: target.to_path_buf(),
            reason: "path does not exist".to_owned(),
        });
    }
    if !target.is_dir() {
        return Err(RepoDoctorError::InvalidRepositoryPath {
            path: target.to_path_buf(),
            reason: "path is not a directory".to_owned(),
        });
    }

    let root = fs::canonicalize(target).map_err(|source| RepoDoctorError::Io {
        path: target.to_path_buf(),
        source,
    })?;

    let exclude_patterns = config.exclude_paths.clone();
    let root_for_filter = root.clone();
    let mut builder = WalkBuilder::new(&root);
    builder
        // Include hidden dotfiles like `.env`, `.gitignore`, `.github/` so
        // secrets, CI/CD, and repo hygiene analyzers can inspect them!
        .hidden(false)
        .follow_links(false)
        .require_git(false)
        .git_ignore(config.respect_gitignore)
        .git_global(config.respect_gitignore)
        .git_exclude(config.respect_gitignore)
        .ignore(config.respect_gitignore)
        .parents(config.respect_gitignore)
        .filter_entry(move |entry| {
            let name = entry.file_name().to_string_lossy();
            if entry.depth() > 0 && ALWAYS_PRUNE_DIRS.contains(&name.as_ref()) {
                return false;
            }
            if entry.depth() > 0
                && let Ok(rel) = entry.path().strip_prefix(&root_for_filter)
            {
                let norm = normalize_rel_path(rel);
                if is_excluded(&norm, &exclude_patterns) {
                    return false;
                }
            }
            true
        });

    let mut files = Vec::new();
    let mut directory_count = 0usize;
    let mut max_depth = 0usize;
    let mut broken_symlinks = Vec::new();

    for result in builder.build() {
        let entry = match result {
            Ok(e) => e,
            Err(_) => continue,
        };

        if entry.depth() == 0 {
            continue;
        }

        let path = entry.path();
        let Ok(rel) = path.strip_prefix(&root) else {
            continue;
        };
        let rel_path = normalize_rel_path(rel);
        if rel_path.is_empty() {
            continue;
        }

        let depth = entry.depth().saturating_sub(1);
        max_depth = max_depth.max(depth);

        let Ok(sym_meta) = fs::symlink_metadata(path) else {
            continue;
        };

        if sym_meta.file_type().is_symlink() {
            // Check if symlink target resolves cleanly.
            if fs::metadata(path).is_err() {
                broken_symlinks.push(BrokenSymlink { rel_path });
            }
            continue;
        }

        if sym_meta.is_dir() {
            directory_count += 1;
            continue;
        }

        if !sym_meta.is_file() {
            continue;
        }

        let size_bytes = sym_meta.len();
        let exceeds_max_size = size_bytes > config.max_file_size_bytes;
        let is_binary = is_likely_binary(path, size_bytes);

        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let extension = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase());

        files.push(DiscoveredFile {
            abs_path: path.to_path_buf(),
            rel_path,
            file_name,
            extension,
            depth,
            size_bytes,
            is_binary,
            exceeds_max_size,
        });
    }

    // Sort deterministically so reports are stable across OSes and filesystems.
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    broken_symlinks.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    Ok(RepoInventory {
        root,
        files,
        directory_count,
        max_depth,
        broken_symlinks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn binary_detection_handles_text_and_null_bytes() {
        assert!(!is_binary_bytes(b"fn main() { println!(\"hola\"); }\n"));
        assert!(!is_binary_bytes("café ☕".as_bytes()));
        assert!(is_binary_bytes(b"\x7fELF\x02\x01\x01\x00\x00"));
        assert!(!is_binary_bytes(b""));
    }

    #[test]
    fn exclusion_patterns_match_directories_and_globs() {
        let patterns = vec!["vendor/".to_owned(), "*.min.js".to_owned()];
        assert!(is_excluded("vendor/lib.rs", &patterns));
        assert!(is_excluded("web/dist/app.min.js", &patterns));
        assert!(!is_excluded("src/vendor_notes.md", &patterns));
    }

    #[test]
    fn scanner_finds_dotfiles_and_respects_gitignore() {
        let dir = TempDir::new().expect("tempdir");
        fs::create_dir_all(dir.path().join(".git")).expect("create .git");
        fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        fs::write(dir.path().join(".gitignore"), "ignored_dir/\n").expect("write gitignore");
        fs::write(dir.path().join(".env"), "SECRET=abc\n").expect("write .env");
        fs::create_dir_all(dir.path().join("src")).expect("create src");
        fs::write(dir.path().join("src/main.rs"), "fn main() {}\n").expect("write main.rs");
        fs::create_dir_all(dir.path().join("ignored_dir")).expect("create ignored");
        fs::write(dir.path().join("ignored_dir/tmp.txt"), "skip me\n").expect("write ignored");

        let inv = scan_repository(dir.path(), &RepoDoctorConfig::default()).expect("scan");
        let paths: Vec<&str> = inv.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert!(paths.contains(&".env"));
        assert!(paths.contains(&".gitignore"));
        assert!(paths.contains(&"src/main.rs"));
        assert!(!paths.iter().any(|p| p.starts_with(".git/")));
        assert!(!paths.iter().any(|p| p.starts_with("ignored_dir/")));
    }

    #[test]
    fn scanner_rejects_nonexistent_path() {
        let res = scan_repository(
            Path::new("/definitely/nonexistent/repodoctor_xyz"),
            &RepoDoctorConfig::default(),
        );
        assert!(matches!(
            res,
            Err(RepoDoctorError::InvalidRepositoryPath { .. })
        ));
    }
}
