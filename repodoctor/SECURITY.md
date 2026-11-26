# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in RepoDoctor (such as a parser crash, regex denial of service, path traversal, or HTML report escaping flaw), please report it privately to the repository maintainers before disclosing it publicly.

## Scope & Guarantees

- RepoDoctor opens target repository files in read-only mode during `scan`.
- Secret matches in terminal, JSON, and HTML reports are automatically redacted.
- Generated HTML reports contain zero JavaScript and escape all dynamic paths and snippets.
