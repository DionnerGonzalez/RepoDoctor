//! Source code metrics, complexity estimation, language breakdown, and
//! technical debt marker analysis.

use crate::config::RepoDoctorConfig;
use crate::models::{
    AnalyzerKind, CodeAnalysisReport, FileComplexityHotspot, Finding, LanguageStats, Severity,
    TechDebtMarker,
};
use crate::scanner::DiscoveredFile;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::sync::LazyLock;

/// Comment style specification for a programming or markup language.
#[derive(Debug, Clone, Copy)]
struct CommentSyntax {
    line: Option<&'static str>,
    block_start: Option<&'static str>,
    block_end: Option<&'static str>,
    nested_blocks: bool,
    python_docstrings: bool,
    is_code_language: bool,
}

#[derive(Debug, Clone, Copy)]
struct LanguageSpec {
    name: &'static str,
    syntax: CommentSyntax,
}

const C_LIKE: CommentSyntax = CommentSyntax {
    line: Some("//"),
    block_start: Some("/*"),
    block_end: Some("*/"),
    nested_blocks: false,
    python_docstrings: false,
    is_code_language: true,
};

const RUST_SYNTAX: CommentSyntax = CommentSyntax {
    line: Some("//"),
    block_start: Some("/*"),
    block_end: Some("*/"),
    nested_blocks: true,
    python_docstrings: false,
    is_code_language: true,
};

const HASH_SCRIPT: CommentSyntax = CommentSyntax {
    line: Some("#"),
    block_start: None,
    block_end: None,
    nested_blocks: false,
    python_docstrings: false,
    is_code_language: true,
};

const PYTHON_SYNTAX: CommentSyntax = CommentSyntax {
    line: Some("#"),
    block_start: None,
    block_end: None,
    nested_blocks: false,
    python_docstrings: true,
    is_code_language: true,
};

const HTML_LIKE: CommentSyntax = CommentSyntax {
    line: None,
    block_start: Some("<!--"),
    block_end: Some("-->"),
    nested_blocks: false,
    python_docstrings: false,
    is_code_language: true,
};

const SQL_SYNTAX: CommentSyntax = CommentSyntax {
    line: Some("--"),
    block_start: Some("/*"),
    block_end: Some("*/"),
    nested_blocks: false,
    python_docstrings: false,
    is_code_language: true,
};

const DATA_HASH: CommentSyntax = CommentSyntax {
    line: Some("#"),
    block_start: None,
    block_end: None,
    nested_blocks: false,
    python_docstrings: false,
    is_code_language: false,
};

const PLAIN_DOC: CommentSyntax = CommentSyntax {
    line: None,
    block_start: None,
    block_end: None,
    nested_blocks: false,
    python_docstrings: false,
    is_code_language: false,
};

/// Detects language specification from file name and lowercase extension.
fn detect_language(file_name: &str, ext: Option<&str>) -> Option<LanguageSpec> {
    let lower_name = file_name.to_ascii_lowercase();
    match lower_name.as_str() {
        "dockerfile" | "containerfile" => {
            return Some(LanguageSpec {
                name: "Dockerfile",
                syntax: HASH_SCRIPT,
            });
        }
        "makefile" | "gnumakefile" | "justfile" => {
            return Some(LanguageSpec {
                name: "Makefile",
                syntax: HASH_SCRIPT,
            });
        }
        "cmakelists.txt" => {
            return Some(LanguageSpec {
                name: "CMake",
                syntax: HASH_SCRIPT,
            });
        }
        "rakefile" | "gemfile" => {
            return Some(LanguageSpec {
                name: "Ruby",
                syntax: HASH_SCRIPT,
            });
        }
        _ => {}
    }

    let ext = ext?;
    let spec = match ext {
        "rs" => LanguageSpec {
            name: "Rust",
            syntax: RUST_SYNTAX,
        },
        "ts" | "mts" | "cts" => LanguageSpec {
            name: "TypeScript",
            syntax: C_LIKE,
        },
        "tsx" => LanguageSpec {
            name: "TSX",
            syntax: C_LIKE,
        },
        "js" | "mjs" | "cjs" => LanguageSpec {
            name: "JavaScript",
            syntax: C_LIKE,
        },
        "jsx" => LanguageSpec {
            name: "JSX",
            syntax: C_LIKE,
        },
        "py" | "pyi" => LanguageSpec {
            name: "Python",
            syntax: PYTHON_SYNTAX,
        },
        "go" => LanguageSpec {
            name: "Go",
            syntax: C_LIKE,
        },
        "c" | "h" => LanguageSpec {
            name: "C",
            syntax: C_LIKE,
        },
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => LanguageSpec {
            name: "C++",
            syntax: C_LIKE,
        },
        "java" => LanguageSpec {
            name: "Java",
            syntax: C_LIKE,
        },
        "kt" | "kts" => LanguageSpec {
            name: "Kotlin",
            syntax: C_LIKE,
        },
        "swift" => LanguageSpec {
            name: "Swift",
            syntax: RUST_SYNTAX,
        },
        "cs" => LanguageSpec {
            name: "C#",
            syntax: C_LIKE,
        },
        "scala" | "sc" => LanguageSpec {
            name: "Scala",
            syntax: C_LIKE,
        },
        "zig" => LanguageSpec {
            name: "Zig",
            syntax: CommentSyntax {
                line: Some("//"),
                block_start: None,
                block_end: None,
                nested_blocks: false,
                python_docstrings: false,
                is_code_language: true,
            },
        },
        "rb" => LanguageSpec {
            name: "Ruby",
            syntax: HASH_SCRIPT,
        },
        "php" => LanguageSpec {
            name: "PHP",
            syntax: C_LIKE,
        },
        "sh" | "bash" | "zsh" | "fish" => LanguageSpec {
            name: "Shell",
            syntax: HASH_SCRIPT,
        },
        "ps1" | "psm1" => LanguageSpec {
            name: "PowerShell",
            syntax: HASH_SCRIPT,
        },
        "sql" => LanguageSpec {
            name: "SQL",
            syntax: SQL_SYNTAX,
        },
        "html" | "htm" | "xml" | "svg" => LanguageSpec {
            name: if ext == "svg" {
                "SVG"
            } else if ext == "xml" {
                "XML"
            } else {
                "HTML"
            },
            syntax: HTML_LIKE,
        },
        "css" => LanguageSpec {
            name: "CSS",
            syntax: C_LIKE,
        },
        "scss" | "sass" | "less" => LanguageSpec {
            name: "SCSS/Sass",
            syntax: C_LIKE,
        },
        "tf" | "hcl" => LanguageSpec {
            name: "Terraform/HCL",
            syntax: HASH_SCRIPT,
        },
        "lua" => LanguageSpec {
            name: "Lua",
            syntax: SQL_SYNTAX,
        },
        "r" => LanguageSpec {
            name: "R",
            syntax: HASH_SCRIPT,
        },
        "dart" => LanguageSpec {
            name: "Dart",
            syntax: C_LIKE,
        },
        "yaml" | "yml" => LanguageSpec {
            name: "YAML",
            syntax: DATA_HASH,
        },
        "toml" => LanguageSpec {
            name: "TOML",
            syntax: DATA_HASH,
        },
        "json" | "jsonc" => LanguageSpec {
            name: "JSON",
            syntax: if ext == "jsonc" { C_LIKE } else { PLAIN_DOC },
        },
        "md" | "markdown" => LanguageSpec {
            name: "Markdown",
            syntax: PLAIN_DOC,
        },
        _ => return None,
    };
    Some(spec)
}

#[derive(Debug, Clone)]
struct FileMetrics {
    path: String,
    language: &'static str,
    is_code_language: bool,
    total_lines: usize,
    code_lines: usize,
    comment_lines: usize,
    blank_lines: usize,
    complexity: usize,
    max_nesting_depth: usize,
    functions: usize,
    debt_markers: Vec<TechDebtMarker>,
}

static DEBT_REGEX: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)\b(TODO|FIXME|HACK|XXX|BUG|SAFETY)\b[:\s-]*(.*)$")
        .expect("valid debt regex")
});

static COMPLEXITY_TOKEN_REGEX: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"\b(if|else\s+if|elif|for|while|loop|catch|except|case|when|match)\b|&&|\|\|",
    )
    .expect("valid complexity regex")
});

static FUNCTION_DEF_REGEX: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\S+\s+)?(?:fn|def|func|function)\s+[A-Za-z_][A-Za-z0-9_]*",
    )
    .expect("valid fn regex")
});

/// Strips string literals from a single line of code so complexity keywords or
/// comment delimiters inside quotes do not skew analysis.
fn strip_string_literals(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut quote: Option<char> = None;

    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some(q) => {
                if ch == '\\' && i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                if ch == q {
                    quote = None;
                    out.push(' ');
                }
            }
            None => {
                if ch == '"' || ch == '\'' || ch == '`' {
                    // Preserve triple quotes for Python docstring handling upstream.
                    quote = Some(ch);
                    out.push(' ');
                } else {
                    out.push(ch);
                }
            }
        }
        i += 1;
    }
    out
}

/// Analyzes a single source string with the given language specification.
fn analyze_source_text(rel_path: &str, spec: LanguageSpec, content: &str) -> FileMetrics {
    let mut total_lines = 0usize;
    let mut code_lines = 0usize;
    let mut comment_lines = 0usize;
    let mut blank_lines = 0usize;
    let mut complexity = 1usize; // Base cyclomatic complexity = 1
    let mut current_depth = 0usize;
    let mut max_nesting_depth = 0usize;
    let mut functions = 0usize;
    let mut debt_markers = Vec::new();

    let mut block_depth = 0usize;
    let mut in_py_docstring: Option<&'static str> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        total_lines += 1;
        let line_num = idx + 1;
        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            blank_lines += 1;
            continue;
        }

        // Check technical debt markers on raw trimmed text when line appears to have a comment
        // or marker tag.
        if let Some(cap) = DEBT_REGEX.captures(trimmed) {
            let tag = cap[1].to_ascii_uppercase();
            let detail = cap.get(2).map(|m| m.as_str().trim()).unwrap_or_default();
            let snippet = if detail.is_empty() {
                trimmed.chars().take(120).collect()
            } else {
                detail.chars().take(120).collect()
            };
            debt_markers.push(TechDebtMarker {
                kind: tag,
                file: rel_path.to_owned(),
                line: line_num,
                text: snippet,
            });
        }

        // Handle Python triple-quoted docstrings (`"""` or `'''`)
        if spec.syntax.python_docstrings {
            if let Some(delim) = in_py_docstring {
                comment_lines += 1;
                if trimmed.contains(delim) {
                    in_py_docstring = None;
                }
                continue;
            }
            if trimmed.starts_with("\"\"\"") || trimmed.starts_with("'''") {
                let delim = if trimmed.starts_with("\"\"\"") {
                    "\"\"\""
                } else {
                    "'''"
                };
                comment_lines += 1;
                let rest = &trimmed[3..];
                if !rest.contains(delim) {
                    in_py_docstring = Some(delim);
                }
                continue;
            }
        }

        // State machine for single-line and block comments
        let mut has_code = false;
        let mut has_comment = false;

        if let (Some(b_start), Some(b_end)) = (spec.syntax.block_start, spec.syntax.block_end) {
            let mut rest = trimmed;
            while !rest.is_empty() {
                if block_depth > 0 {
                    has_comment = true;
                    if spec.syntax.nested_blocks
                        && let Some(next_open) = rest.find(b_start)
                    {
                        if let Some(next_close) = rest.find(b_end) {
                            if next_open < next_close {
                                block_depth += 1;
                                rest = &rest[next_open + b_start.len()..];
                                continue;
                            }
                        } else {
                            block_depth += 1;
                            break;
                        }
                    }
                    if let Some(close_idx) = rest.find(b_end) {
                        block_depth -= 1;
                        rest = rest[close_idx + b_end.len()..].trim_start();
                    } else {
                        rest = "";
                    }
                } else {
                    let line_pos = spec.syntax.line.and_then(|l| find_outside_strings(rest, l));
                    let block_pos = find_outside_strings(rest, b_start);

                    match (line_pos, block_pos) {
                        (Some(lp), Some(bp)) if lp < bp => {
                            if !rest[..lp].trim().is_empty() {
                                has_code = true;
                            }
                            has_comment = true;
                            break;
                        }
                        (Some(lp), None) => {
                            if !rest[..lp].trim().is_empty() {
                                has_code = true;
                            }
                            has_comment = true;
                            break;
                        }
                        (_, Some(bp)) => {
                            if !rest[..bp].trim().is_empty() {
                                has_code = true;
                            }
                            has_comment = true;
                            block_depth += 1;
                            rest = &rest[bp + b_start.len()..];
                        }
                        (None, None) => {
                            if !rest.trim().is_empty() {
                                has_code = true;
                            }
                            break;
                        }
                    }
                }
            }
        } else if let Some(l_tok) = spec.syntax.line {
            if let Some(lp) = find_outside_strings(trimmed, l_tok) {
                if !trimmed[..lp].trim().is_empty() {
                    has_code = true;
                }
                has_comment = true;
            } else {
                has_code = true;
            }
        } else {
            has_code = true;
        }

        if has_code {
            code_lines += 1;
            if spec.syntax.is_code_language {
                let code_only = strip_line_comment(trimmed, spec.syntax.line);
                let scrubbed = strip_string_literals(code_only);
                complexity += COMPLEXITY_TOKEN_REGEX.find_iter(&scrubbed).count();
                if FUNCTION_DEF_REGEX.is_match(code_only) {
                    functions += 1;
                }
                for ch in scrubbed.chars() {
                    if ch == '{' {
                        current_depth += 1;
                        max_nesting_depth = max_nesting_depth.max(current_depth);
                    } else if ch == '}' {
                        current_depth = current_depth.saturating_sub(1);
                    }
                }
            }
        } else if has_comment {
            comment_lines += 1;
        } else {
            blank_lines += 1;
        }
    }

    FileMetrics {
        path: rel_path.to_owned(),
        language: spec.name,
        is_code_language: spec.syntax.is_code_language,
        total_lines,
        code_lines,
        comment_lines,
        blank_lines,
        complexity: if spec.syntax.is_code_language {
            complexity
        } else {
            0
        },
        max_nesting_depth,
        functions,
        debt_markers,
    }
}

/// Finds `needle` in `haystack` ignoring occurrences inside quoted strings.
fn find_outside_strings(haystack: &str, needle: &str) -> Option<usize> {
    let bytes = haystack.as_bytes();
    let n_bytes = needle.as_bytes();
    if n_bytes.is_empty() || bytes.len() < n_bytes.len() {
        return None;
    }
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i <= bytes.len() - n_bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if &bytes[i..i + n_bytes.len()] == n_bytes {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn strip_line_comment<'a>(line: &'a str, line_comment: Option<&str>) -> &'a str {
    if let Some(tok) = line_comment
        && let Some(pos) = find_outside_strings(line, tok)
    {
        return &line[..pos];
    }
    line
}

/// Executes parallel source code analysis across all text source files.
pub fn analyze(
    files: &[DiscoveredFile],
    config: &RepoDoctorConfig,
) -> (CodeAnalysisReport, Vec<Finding>) {
    let per_file: Vec<FileMetrics> = files
        .par_iter()
        .filter(|f| !f.is_binary && !f.exceeds_max_size)
        .filter_map(|f| {
            let spec = detect_language(&f.file_name, f.extension.as_deref())?;
            let content = fs::read_to_string(&f.abs_path).ok()?;
            Some(analyze_source_text(&f.rel_path, spec, &content))
        })
        .collect();

    let mut report = CodeAnalysisReport::default();
    let mut findings = Vec::new();
    let mut by_lang: BTreeMap<&'static str, (usize, usize, usize, usize, usize, usize)> =
        BTreeMap::new();
    let mut hotspots = Vec::new();
    let mut all_debt = Vec::new();

    for m in per_file {
        report.total_source_files += 1;
        report.total_lines += m.total_lines;
        report.total_code_lines += m.code_lines;
        report.total_comment_lines += m.comment_lines;
        report.total_blank_lines += m.blank_lines;

        let entry = by_lang.entry(m.language).or_insert((0, 0, 0, 0, 0, 0));
        entry.0 += 1;
        entry.1 += m.total_lines;
        entry.2 += m.code_lines;
        entry.3 += m.comment_lines;
        entry.4 += m.blank_lines;
        entry.5 += m.complexity;

        if m.is_code_language {
            if m.code_lines > config.max_file_sloc {
                findings.push(Finding {
                    rule_id: "CODE-001".to_owned(),
                    analyzer: AnalyzerKind::Code,
                    severity: Severity::Medium,
                    title: format!("Oversized {} source file", m.language),
                    message: format!(
                        "`{}` contains {} lines of code (threshold: {}).",
                        m.path, m.code_lines, config.max_file_sloc
                    ),
                    file: Some(m.path.clone()),
                    line: None,
                    snippet: None,
                    recommendation:
                        "Split cohesive responsibilities into smaller, focused modules.".to_owned(),
                });
            }

            if m.complexity > config.max_file_complexity {
                findings.push(Finding {
                    rule_id: "CODE-002".to_owned(),
                    analyzer: AnalyzerKind::Code,
                    severity: Severity::Medium,
                    title: "High cyclomatic complexity hotspot".to_owned(),
                    message: format!(
                        "`{}` has estimated cyclomatic complexity {} (threshold: {}, max nesting: {}).",
                        m.path, m.complexity, config.max_file_complexity, m.max_nesting_depth
                    ),
                    file: Some(m.path.clone()),
                    line: None,
                    snippet: None,
                    recommendation:
                        "Extract helper functions, simplify branching with early returns, and reduce nesting depth."
                            .to_owned(),
                });
            }

            hotspots.push(FileComplexityHotspot {
                path: m.path.clone(),
                language: m.language.to_owned(),
                code_lines: m.code_lines,
                complexity: m.complexity,
                max_nesting_depth: m.max_nesting_depth,
                functions: m.functions,
            });
        }

        for marker in m.debt_markers {
            if matches!(marker.kind.as_str(), "FIXME" | "BUG" | "HACK" | "XXX") {
                findings.push(Finding {
                    rule_id: "CODE-003".to_owned(),
                    analyzer: AnalyzerKind::Code,
                    severity: Severity::Low,
                    title: format!("Technical debt marker: {}", marker.kind),
                    message: format!("{} marker found in `{}`.", marker.kind, marker.file),
                    file: Some(marker.file.clone()),
                    line: Some(marker.line),
                    snippet: Some(marker.text.clone()),
                    recommendation:
                        "Resolve or track high-priority technical debt markers in an issue tracker."
                            .to_owned(),
                });
            }
            all_debt.push(marker);
        }
    }

    let code_plus_comments = report.total_code_lines + report.total_comment_lines;
    report.comment_ratio_percent = if code_plus_comments > 0 {
        ((report.total_comment_lines as f64 / code_plus_comments as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };

    let total_complexity: usize = by_lang.values().map(|v| v.5).sum();
    report.average_complexity = if report.total_source_files > 0 {
        ((total_complexity as f64 / report.total_source_files as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };

    let mut languages: Vec<LanguageStats> = by_lang
        .into_iter()
        .map(|(lang, (files_cnt, total, code, comment, blank, comp))| {
            let share = if report.total_code_lines > 0 {
                ((code as f64 / report.total_code_lines as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let avg_comp = if files_cnt > 0 {
                ((comp as f64 / files_cnt as f64) * 10.0).round() / 10.0
            } else {
                0.0
            };
            LanguageStats {
                language: lang.to_owned(),
                files: files_cnt,
                total_lines: total,
                code_lines: code,
                comment_lines: comment,
                blank_lines: blank,
                total_complexity: comp,
                avg_complexity: avg_comp,
                share_percent: share,
            }
        })
        .collect();
    languages.sort_by(|a, b| {
        b.code_lines
            .cmp(&a.code_lines)
            .then(a.language.cmp(&b.language))
    });
    report.languages = languages;

    hotspots.sort_by(|a, b| {
        b.complexity
            .cmp(&a.complexity)
            .then(b.code_lines.cmp(&a.code_lines))
    });
    hotspots.truncate(15);
    report.hotspots = hotspots;

    all_debt.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    report.tech_debt_total = all_debt.len();
    all_debt.truncate(50);
    report.tech_debt_markers = all_debt;

    (report, findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_nested_comments_and_strings_are_counted_accurately() {
        let src = r#"
// Top level comment
/* Outer /* nested */ still comment */
pub fn compute(x: i32) -> i32 {
    let s = "/* not a comment */"; // inline comment
    if x > 0 && x < 10 {
        return x + 1; // TODO: optimize
    }
    0
}
"#;
        let spec = detect_language("lib.rs", Some("rs")).expect("rust spec");
        let m = analyze_source_text("src/lib.rs", spec, src);
        assert_eq!(m.language, "Rust");
        assert_eq!(m.comment_lines, 2);
        assert_eq!(m.code_lines, 7);
        assert_eq!(m.functions, 1);
        assert!(m.complexity >= 3); // base 1 + if + &&
        assert_eq!(m.debt_markers.len(), 1);
        assert_eq!(m.debt_markers[0].kind, "TODO");
    }

    #[test]
    fn python_docstrings_counted_as_comments() {
        let src = r#""""
Module docstring
spanning lines
"""
def greet(name):
    # single line
    if name:
        return f"hi {name}"
    return "hi"
"#;
        let spec = detect_language("app.py", Some("py")).expect("python spec");
        let m = analyze_source_text("app.py", spec, src);
        assert_eq!(m.comment_lines, 5);
        assert_eq!(m.code_lines, 4);
        assert_eq!(m.functions, 1);
        assert_eq!(m.complexity, 2);
    }
}
