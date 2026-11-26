//! Exposed secrets, credentials, private keys, and sensitive file detector.

use crate::config::RepoDoctorConfig;
use crate::models::{AnalyzerKind, Finding, SecretMatchSummary, SecretsReport, Severity};
use crate::scanner::DiscoveredFile;
use rayon::prelude::*;
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::sync::LazyLock;

struct SecretRule {
    rule_id: &'static str,
    name: &'static str,
    severity: Severity,
    regex: Regex,
    min_entropy: f64,
    recommendation: &'static str,
}

static SECRET_RULES: LazyLock<Vec<SecretRule>> = LazyLock::new(|| {
    vec![
        SecretRule {
            rule_id: "SEC-001",
            name: "Private Key Block",
            severity: Severity::Critical,
            regex: Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")
                .expect("valid private key regex"),
            min_entropy: 0.0,
            recommendation: "Remove private keys from version control immediately, rotate affected keys, and use a secret manager.",
        },
        SecretRule {
            rule_id: "SEC-002",
            name: "AWS Access Key ID",
            severity: Severity::Critical,
            regex: Regex::new(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b").expect("valid aws key regex"),
            min_entropy: 2.5,
            recommendation: "Revoke the AWS IAM access key immediately and load credentials via IAM roles or environment variables.",
        },
        SecretRule {
            rule_id: "SEC-002",
            name: "GitHub Personal Access Token",
            severity: Severity::Critical,
            regex: Regex::new(r"\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")
                .expect("valid github token regex"),
            min_entropy: 3.0,
            recommendation: "Revoke the GitHub token in Developer Settings and use GitHub Actions OIDC or repository secrets.",
        },
        SecretRule {
            rule_id: "SEC-002",
            name: "GitLab Personal Access Token",
            severity: Severity::Critical,
            regex: Regex::new(r"\b(glpat-[A-Za-z0-9_-]{20,})\b").expect("valid gitlab regex"),
            min_entropy: 3.0,
            recommendation: "Revoke the GitLab token immediately and store tokens in CI/CD protected variables.",
        },
        SecretRule {
            rule_id: "SEC-002",
            name: "Google Cloud / Firebase API Key",
            severity: Severity::High,
            regex: Regex::new(r"\b(AIza[0-9A-Za-z\-_]{35})\b").expect("valid gcp key regex"),
            min_entropy: 3.0,
            recommendation: "Restrict or rotate the Google API key and inject it via runtime configuration.",
        },
        SecretRule {
            rule_id: "SEC-002",
            name: "Stripe Live Secret Key",
            severity: Severity::Critical,
            regex: Regex::new(r"\b([sr]k_live_[0-9a-zA-Z]{24,})\b").expect("valid stripe regex"),
            min_entropy: 3.0,
            recommendation: "Roll the Stripe secret key immediately in the Stripe Dashboard.",
        },
        SecretRule {
            rule_id: "SEC-002",
            name: "OpenAI / Anthropic API Key",
            severity: Severity::Critical,
            regex: Regex::new(r"\b(sk-(?:proj|ant|live)-[A-Za-z0-9_\-]{20,})\b")
                .expect("valid ai key regex"),
            min_entropy: 3.2,
            recommendation: "Revoke the AI provider API key and inject it via server-side environment secrets.",
        },
        SecretRule {
            rule_id: "SEC-002",
            name: "Hugging Face Token",
            severity: Severity::High,
            regex: Regex::new(r"\b(hf_[A-Za-z0-9]{24,})\b").expect("valid hf regex"),
            min_entropy: 3.0,
            recommendation: "Revoke the Hugging Face token and configure it through environment variables.",
        },
        SecretRule {
            rule_id: "SEC-002",
            name: "Slack Bot/User Token or Webhook",
            severity: Severity::High,
            regex: Regex::new(
                r"\b(xox[baprs]-[0-9A-Za-z\-]{10,}|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)\b",
            )
            .expect("valid slack regex"),
            min_entropy: 2.8,
            recommendation: "Regenerate the Slack token or webhook URL and remove it from the repository.",
        },
        SecretRule {
            rule_id: "SEC-003",
            name: "Database URI with Embedded Password",
            severity: Severity::High,
            regex: Regex::new(
                r"\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s]{4,}@[^\s/]+)",
            )
            .expect("valid db uri regex"),
            min_entropy: 2.4,
            recommendation: "Remove hardcoded database credentials from connection strings and supply them via environment variables.",
        },
        SecretRule {
            rule_id: "SEC-006",
            name: "Hardcoded JSON Web Token (JWT)",
            severity: Severity::Medium,
            regex: Regex::new(
                r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
            )
            .expect("valid jwt regex"),
            min_entropy: 3.4,
            recommendation: "Avoid committing real JWTs; generate ephemeral tokens in test setup.",
        },
        SecretRule {
            rule_id: "SEC-004",
            name: "High-Entropy Hardcoded Secret Assignment",
            severity: Severity::High,
            regex: Regex::new(
                r#"(?i)\b(?:api_key|apikey|secret_key|client_secret|access_token|auth_token|private_key|db_password|password)\b\s*[:=]\s*["']([A-Za-z0-9+/=_\-!@#$%^&*]{16,})["']"#,
            )
            .expect("valid generic secret regex"),
            min_entropy: 3.3,
            recommendation: "Replace hardcoded secrets with environment variable lookups or a vault integration.",
        },
    ]
});

/// Computes Shannon entropy (bits per character) of a string.
#[must_use]
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let len = total as f64;
    counts
        .values()
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Redacts sensitive middle characters of a matched token so secrets are never leaked in reports.
#[must_use]
pub fn redact_secret(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 8 {
        return "********".to_owned();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{prefix}****{suffix}")
}

/// Checks whether a value looks like an obvious template/placeholder rather than a real secret.
#[must_use]
fn is_placeholder_value(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    let explicit_markers = [
        "example",
        "changeme",
        "replace_me",
        "your_api_key",
        "your_secret",
        "dummy",
        "placeholder",
        "insert_here",
        "my_gemini_api_key",
        "test_only",
    ];
    if explicit_markers.iter().any(|m| lower.contains(m)) {
        return true;
    }
    let repetitive_markers = ["xxxxxxxx", "00000000", "12345678"];
    repetitive_markers.iter().any(|m| lower.contains(m)) && shannon_entropy(token) < 3.6
}

/// Checks if a file name represents a sensitive credential/environment artifact.
#[must_use]
fn is_sensitive_filename(file_name: &str, rel_path: &str) -> Option<&'static str> {
    let lower = file_name.to_ascii_lowercase();
    let safe_env_suffixes = [".example", ".sample", ".template", ".dist", ".schema"];
    if lower == ".env" || lower.starts_with(".env.") {
        if safe_env_suffixes.iter().any(|s| lower.ends_with(s)) {
            return None;
        }
        return Some("Committed environment secrets file (.env)");
    }

    let exact_sensitive = [
        ("id_rsa", "Committed SSH private key (id_rsa)"),
        ("id_ed25519", "Committed SSH private key (id_ed25519)"),
        ("id_dsa", "Committed SSH private key (id_dsa)"),
        ("id_ecdsa", "Committed SSH private key (id_ecdsa)"),
        (".htpasswd", "Committed Apache password file (.htpasswd)"),
        (".netrc", "Committed .netrc credentials file"),
        (".pypirc", "Committed PyPI credentials file (.pypirc)"),
        (
            ".npmrc",
            "Committed .npmrc configuration (verify no _authToken)",
        ),
        ("credentials.json", "Committed credentials.json file"),
        ("service-account.json", "Committed GCP service account JSON"),
    ];
    for (name, desc) in exact_sensitive {
        if lower == name {
            // Only flag .npmrc if we actually detect a token inside, handled elsewhere;
            // wait: let's avoid false positives on harmless registry-only .npmrc!
            if name == ".npmrc" {
                return None;
            }
            return Some(desc);
        }
    }

    if lower.ends_with(".pem")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".keystore")
        || lower.ends_with(".jks")
    {
        // Ignore standard CA certificate bundles in fixtures/certs if explicitly named cacert
        if !rel_path.to_ascii_lowercase().contains("cacert") {
            return Some("Committed key/certificate store artifact");
        }
    }
    None
}

fn should_skip_secret_path(rel_path: &str, ignore_paths: &[String]) -> bool {
    ignore_paths.iter().any(|pat| {
        let p = pat.trim().trim_start_matches("./").trim_end_matches('/');
        !p.is_empty() && (rel_path == p || rel_path.starts_with(&format!("{p}/")))
    })
}

/// Scans discovered files for exposed secrets, private keys, and sensitive files.
pub fn analyze(
    files: &[DiscoveredFile],
    config: &RepoDoctorConfig,
) -> (SecretsReport, Vec<Finding>) {
    let allowlist: Vec<Regex> = config
        .secret_allowlist_patterns
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect();

    struct FileSecretResult {
        scanned_text: bool,
        sensitive_file_finding: Option<(SecretMatchSummary, Finding)>,
        line_findings: Vec<(SecretMatchSummary, Finding)>,
    }

    let results: Vec<FileSecretResult> = files
        .par_iter()
        .filter(|f| !should_skip_secret_path(&f.rel_path, &config.secret_ignore_paths))
        .map(|file| {
            let mut sensitive_file_finding = None;
            if let Some(reason) = is_sensitive_filename(&file.file_name, &file.rel_path) {
                let summary = SecretMatchSummary {
                    rule_id: "SEC-005".to_owned(),
                    secret_type: reason.to_owned(),
                    severity: Severity::High,
                    file: file.rel_path.clone(),
                    line: None,
                    redacted_preview: file.file_name.clone(),
                    shannon_entropy: 0.0,
                };
                let finding = Finding {
                    rule_id: "SEC-005".to_owned(),
                    analyzer: AnalyzerKind::Secrets,
                    severity: Severity::High,
                    title: reason.to_owned(),
                    message: format!(
                        "Sensitive file `{}` is tracked or present in the repository.",
                        file.rel_path
                    ),
                    file: Some(file.rel_path.clone()),
                    line: None,
                    snippet: Some(file.file_name.clone()),
                    recommendation:
                        "Add this file pattern to `.gitignore`, remove it from git history, and rotate any secrets inside."
                            .to_owned(),
                };
                sensitive_file_finding = Some((summary, finding));
            }

            if file.is_binary || file.exceeds_max_size {
                return FileSecretResult {
                    scanned_text: false,
                    sensitive_file_finding,
                    line_findings: Vec::new(),
                };
            }

            let Ok(content) = fs::read_to_string(&file.abs_path) else {
                return FileSecretResult {
                    scanned_text: false,
                    sensitive_file_finding,
                    line_findings: Vec::new(),
                };
            };

            let mut line_findings = Vec::new();
            let lines: Vec<&str> = content.lines().collect();

            for (idx, line) in lines.iter().enumerate() {
                if line.contains("repodoctor:ignore") {
                    continue;
                }
                if idx > 0 && lines[idx - 1].contains("repodoctor:ignore") {
                    continue;
                }

                for rule in SECRET_RULES.iter() {
                    if let Some(caps) = rule.regex.captures(line) {
                        let matched = caps
                            .get(1)
                            .or_else(|| caps.get(0))
                            .map(|m| m.as_str())
                            .unwrap_or_default();

                        if matched.is_empty()
                            || line.contains("[REDACTED]")
                            || is_placeholder_value(matched)
                            || allowlist.iter().any(|re| re.is_match(matched) || re.is_match(line))
                        {
                            continue;
                        }

                        let entropy = shannon_entropy(matched);
                        if entropy < rule.min_entropy {
                            continue;
                        }

                        let redacted = if rule.rule_id == "SEC-001" {
                            "-----BEGIN PRIVATE KEY----- [REDACTED]".to_owned()
                        } else {
                            redact_secret(matched)
                        };

                        let line_num = idx + 1;
                        let summary = SecretMatchSummary {
                            rule_id: rule.rule_id.to_owned(),
                            secret_type: rule.name.to_owned(),
                            severity: rule.severity,
                            file: file.rel_path.clone(),
                            line: Some(line_num),
                            redacted_preview: redacted.clone(),
                            shannon_entropy: (entropy * 100.0).round() / 100.0,
                        };
                        let finding = Finding {
                            rule_id: rule.rule_id.to_owned(),
                            analyzer: AnalyzerKind::Secrets,
                            severity: rule.severity,
                            title: format!("Potential {} exposed", rule.name),
                            message: format!(
                                "Matched `{}` in `{}` at line {} (entropy: {:.2} bits/char).",
                                rule.name, file.rel_path, line_num, entropy
                            ),
                            file: Some(file.rel_path.clone()),
                            line: Some(line_num),
                            snippet: Some(redacted),
                            recommendation: rule.recommendation.to_owned(),
                        };
                        line_findings.push((summary, finding));
                        break; // Emit at most one primary secret rule match per line
                    }
                }
            }

            FileSecretResult {
                scanned_text: true,
                sensitive_file_finding,
                line_findings,
            }
        })
        .collect();

    let mut report = SecretsReport::default();
    let mut findings = Vec::new();

    for res in results {
        if res.scanned_text {
            report.files_scanned += 1;
        }
        if let Some((sum, f)) = res.sensitive_file_finding {
            report.sensitive_files_count += 1;
            report.matches.push(sum);
            findings.push(f);
        }
        for (sum, f) in res.line_findings {
            report.matches.push(sum);
            findings.push(f);
        }
    }

    report.matches.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
    });
    report.total_findings = report.matches.len();

    (report, findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn entropy_distinguishes_random_from_repetitive() {
        let low = shannon_entropy("aaaaaaaaaaaaaaaaaaaa");
        let high = shannon_entropy("9fK#2xQ!mP8zR4vL7wN1");
        assert!(low < 0.1);
        assert!(high > 3.8);
    }

    #[test]
    fn redaction_never_exposes_middle_characters() {
        assert_eq!(redact_secret("AKIA1234567890ABCD"), "AKIA****ABCD");
        assert_eq!(redact_secret("short"), "********");
    }

    #[test]
    fn detects_secrets_and_respects_ignore_and_placeholders() {
        let dir = TempDir::new().expect("tempdir");
        let f_real = dir.path().join("config.rs");
        let f_env = dir.path().join(".env");
        let f_example = dir.path().join(".env.example");

        let fake_aws = ["AKIA", "Z7X9Q2M4P8R1W5T3"].concat();
        let real_content = format!(
            "const K: &str = \"{fake_aws}\";\n\
             const IGNORED: &str = \"AKIAQ9W8E7R6T5Y4U3I2\"; // repodoctor:ignore\n\
             const DUMMY: &str = \"your_api_key_placeholder_1234\";\n"
        );
        fs::write(&f_real, real_content).expect("write config.rs");
        fs::write(&f_env, "DB_PASS=supersecret\n").expect("write .env");
        fs::write(&f_example, "API_KEY=MY_GEMINI_API_KEY\n").expect("write .env.example");

        let inv = crate::scanner::scan_repository(dir.path(), &RepoDoctorConfig::default())
            .expect("scan");
        let (report, findings) = analyze(&inv.files, &RepoDoctorConfig::default());

        // Should flag fake_aws in config.rs and committed .env, while ignoring .env.example, DUMMY, and repodoctor:ignore
        assert_eq!(report.sensitive_files_count, 1);
        assert_eq!(report.total_findings, 2);
        assert!(findings.iter().any(|f| f.rule_id == "SEC-002"));
        assert!(findings.iter().any(|f| f.rule_id == "SEC-005"));
    }
}
