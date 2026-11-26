# RepoDoctor Architecture

RepoDoctor uses a single-pass repository inventory followed by parallel domain analyzers orchestrated via `rayon`.

## Pipeline

1. **Configuration (`src/config.rs`)**
   - Loads `repodoctor.toml` or `.repodoctor.toml` if present, then merges CLI overrides.
   - Validates user-supplied allowlist regexes before traversal begins.

2. **Single-Pass Scanner (`src/scanner.rs`)**
   - Uses `ignore::WalkBuilder` to honor `.gitignore`, `.ignore`, and global git excludes while still inspecting security-critical dotfiles (`.env*`, `.github/`, `.editorconfig`) and pruning `.git/` internals.
   - Performs an 8 KiB fast binary sniff (NUL byte + UTF-8 heuristic) so text analyzers never panic on binary blobs.
   - Normalizes all paths to forward-slash POSIX paths for deterministic cross-platform reports.

3. **Parallel Analyzers (`src/analyzers/`)**
   - `secrets.rs`: Compiled `LazyLock<Vec<SecretRule>>` patterns, Shannon entropy filtering, placeholder filtering, `repodoctor:ignore` inline suppression, and sensitive filename detection.
   - `dependencies.rs`: Multi-ecosystem parsers for Rust, Node.js, Python, Go, JVM, PHP, Ruby, and .NET manifests plus lockfile presence and `Cargo.lock` duplicate crate detection.
   - `licenses.rs`: SPDX text fingerprinting, manifest license extraction, mismatch detection, copyleft flagging, and optional SPDX header coverage.
   - `code.rs`: State-machine comment/SLOC parser (with nested Rust block comments and Python docstrings), cyclomatic complexity estimation, nesting depth, and technical debt marker extraction.
   - `structure.rs`: Directory footprint, extension histogram, hygiene checklist, committed build artifact detection, large-blob checks, broken symlinks, and Windows filename portability checks.
   - `duplicates.rs`: Two-phase exact deduplication (byte-size grouping -> 4 KiB partial SHA-256 -> streaming 64 KiB buffered full SHA-256).

4. **Scoring & Reporting (`src/scoring.rs`, `src/report/`)**
   - Weighted category health scoring (`0..=100`, grade `A+..F`) with Critical-exposure capping.
   - Diff engine (`repodoctor diff`) comparing baseline and current JSON snapshots.
   - Output renderers for Terminal, JSON (`schema_version = "1.0.0"`), and self-contained zero-JS HTML5/CSS3/SVG.
