# RepoDoctor

**RepoDoctor** is a fast, cross-platform repository auditing CLI and library written exclusively in Rust. It performs a single-pass repository traversal and parallel static analysis across six domains—security/secrets, dependencies, licenses, code quality, structure/hygiene, and exact file duplicates—producing terminal summaries, structured JSON reports, and self-contained HTML dashboards.

## Features

- **Secrets & Credential Detection (`SEC-*`)**: Detects AWS, GitHub, GitLab, GCP, Stripe, OpenAI/Anthropic, Slack, Hugging Face tokens, PEM private keys, JWTs, database URIs with embedded passwords, high-entropy assignments (with Shannon entropy filtering), and committed `.env` / key files. Supports `repodoctor:ignore` comments and safe redaction.
- **Multi-Ecosystem Dependency Audit (`DEP-*`)**: Parses `Cargo.toml` + `Cargo.lock` (including duplicate resolved crate version detection), `package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `pom.xml`, `build.gradle*`, `composer.json`, `Gemfile`, and `*.csproj`. Flags missing lockfiles, unpinned/wildcard dependencies, and insecure `http://` sources.
- **License Compliance (`LIC-*`)**: Fingerprints `LICENSE` / `COPYING` files against 12+ SPDX licenses (`MIT`, `Apache-2.0`, `GPL-3.0`, `BSD-3-Clause`, `MPL-2.0`, etc.), detects mismatches with package manifests, flags copyleft notices, and checks `SPDX-License-Identifier` source headers.
- **Code Metrics & Complexity (`CODE-*`)**: Accurate SLOC, comment, and blank line counting across 30+ languages (including nested Rust block comments and Python docstrings), cyclomatic complexity estimation, nesting depth hotspots, and technical debt markers (`TODO`, `FIXME`, `HACK`, `BUG`, `SAFETY`).
- **Structure & Hygiene (`STR-*`)**: Checks `README`, `.gitignore`, CI/CD workflows, automated tests, `SECURITY.md`, committed build directories (`target/`, `node_modules/`), large binary files without Git LFS, broken symlinks, and Windows non-portable filenames.
- **Exact Duplicate Detection (`DUP-*`)**: High-speed two-phase deduplication using byte-size grouping, 4 KiB partial hashing, and parallel streaming SHA-256 verification.
- **Reporting & CI Integration**: Terminal summary, versioned JSON (`schema_version = "1.0.0"`), zero-JS self-contained HTML5/SVG report, report diffing (`repodoctor diff`), and `--fail-on` exit codes for CI pipelines.

## Installation & Build

```bash
cargo build --release
```

The compiled binary will be available at `target/release/repodoctor` (or `repodoctor.exe` on Windows).

## Quick Start

```bash
# Audit the current directory and print a terminal summary
repodoctor scan .

# Generate both JSON and self-contained HTML reports
repodoctor scan /path/to/repo --format both --json-out audit.json --html-out audit.html

# Fail CI with exit code 2 if any High or Critical finding is detected
repodoctor scan . --fail-on high --verbose

# Run only secrets and dependencies analyzers
repodoctor scan . --only secrets,dependencies

# Generate a starter repodoctor.toml configuration file
repodoctor init .

# List all built-in audit rules
repodoctor rules

# Compare two JSON reports in CI to inspect score delta and new/resolved findings
repodoctor diff before.json after.json
```

## Configuration

Create `repodoctor.toml` or `.repodoctor.toml` in your repository root (or run `repodoctor init`). See `repodoctor.example.toml` for all supported options.

## Testing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo doc --no-deps
```
