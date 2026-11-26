# Contributing to RepoDoctor

Thank you for contributing to **RepoDoctor**!

## Development Workflow

1. Ensure you have a recent stable Rust toolchain installed (`rustc >= 1.85`).
2. Format your changes with `cargo fmt --all`.
3. Lint with `cargo clippy --all-targets --all-features -- -D warnings`.
4. Run the full unit and integration test suite with `cargo test --all-targets`.
5. Verify documentation builds cleanly with `cargo doc --no-deps`.

## Adding a New Analyzer or Rule

- Register new rule definitions in `src/analyzers/mod.rs` (`builtin_rules()`).
- Keep analyzer modules pure, deterministic across platforms, and parallelized via `rayon` where I/O or CPU bound.
- Add unit tests inside the module and end-to-end assertions in `tests/integration_audit.rs`.
