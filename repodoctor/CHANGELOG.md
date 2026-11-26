# Changelog

All notable changes to **RepoDoctor** are documented in this file.

## [0.1.0] - 2026-11-26

### Added
- Single-pass cross-platform repository traversal honoring `.gitignore` while inspecting security-sensitive dotfiles.
- Parallel analyzers for Secrets (`SEC-*`), Dependencies (`DEP-*`), Licenses (`LIC-*`), Code Metrics & Complexity (`CODE-*`), Repository Structure & Hygiene (`STR-*`), and Exact SHA-256 Duplicates (`DUP-*`).
- Weighted 0–100 health scoring engine and letter grading (`A+` through `F`).
- Terminal summary, versioned JSON (`1.0.0`), and self-contained zero-JS HTML5/SVG report generators.
- CLI subcommands: `scan`, `init`, `rules`, and `diff`.
