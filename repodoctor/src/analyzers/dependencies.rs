//! Multi-ecosystem dependency manifest and lockfile analyzer.

use crate::models::{
    AnalyzerKind, DependencyEntry, DependencyReport, DependencyScope, DuplicatePackageVersion,
    Ecosystem, Finding, ManifestSummary, Severity,
};
use crate::scanner::DiscoveredFile;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

static XML_DEP_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<dependency>(.*?)</dependency>").expect("valid xml dep regex")
});
static XML_TAG_GROUP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<groupId>\s*([^<\s]+)\s*</groupId>").expect("group regex"));
static XML_TAG_ARTIFACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<artifactId>\s*([^<\s]+)\s*</artifactId>").expect("artifact regex")
});
static XML_TAG_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<version>\s*([^<\s]+)\s*</version>").expect("version regex"));
static XML_TAG_SCOPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<scope>\s*([^<\s]+)\s*</scope>").expect("scope regex"));

static CSPROJ_PKG_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<PackageReference\s+[^>]*Include=["']([^"']+)["'][^>]*Version=["']([^"']+)["']"#)
        .expect("csproj regex")
});

static GRADLE_DEP_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(implementation|api|compileOnly|runtimeOnly|testImplementation|androidTestImplementation)\s*[\(\s]+["']([^:"'\s]+:[^:"'\s]+)(?::([^"'\s]+))?["']"#,
    )
    .expect("gradle regex")
});

fn is_unpinned_version(spec: &str) -> bool {
    let trimmed = spec.trim();
    trimmed.is_empty()
        || trimmed == "*"
        || trimmed.eq_ignore_ascii_case("latest")
        || trimmed.eq_ignore_ascii_case("any")
        || trimmed.starts_with(">=") && !trimmed.contains('<')
}

fn is_external_url(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    lower.contains("git+")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ssh://")
        || lower.starts_with("github:")
}

fn has_insecure_http(spec: &str) -> bool {
    spec.to_ascii_lowercase().contains("http://")
}

/// Checks if a lockfile exists in the manifest's directory or repository root.
fn find_lockfile(
    manifest_rel: &str,
    candidates: &[&str],
    all_rel_paths: &HashSet<&str>,
) -> Option<String> {
    let parent = Path::new(manifest_rel)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    for cand in candidates {
        let same_dir = if parent.is_empty() {
            (*cand).to_owned()
        } else {
            format!("{parent}/{cand}")
        };
        if all_rel_paths.contains(same_dir.as_str()) {
            return Some(same_dir);
        }
        if all_rel_paths.contains(*cand) {
            return Some((*cand).to_owned());
        }
    }
    None
}

fn parse_cargo_toml(manifest_rel: &str, content: &str) -> Vec<DependencyEntry> {
    let Ok(val) = toml::from_str::<toml::Value>(content) else {
        return Vec::new();
    };
    let mut deps = Vec::new();

    let sections = [
        ("dependencies", DependencyScope::Runtime),
        ("dev-dependencies", DependencyScope::Dev),
        ("build-dependencies", DependencyScope::Build),
    ];

    let extract_table = |table: &toml::map::Map<String, toml::Value>,
                         scope: DependencyScope,
                         out: &mut Vec<DependencyEntry>| {
        for (name, spec) in table {
            let (ver, ext) = match spec {
                toml::Value::String(s) => (s.clone(), is_external_url(s)),
                toml::Value::Table(t) => {
                    let version = t
                        .get("version")
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned);
                    let git = t.get("git").and_then(|v| v.as_str()).map(ToOwned::to_owned);
                    let path = t
                        .get("path")
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned);
                    let is_ext = git.is_some();
                    let label = version
                        .or(git)
                        .or_else(|| path.map(|p| format!("path:{p}")))
                        .unwrap_or_else(|| {
                            if t.get("workspace").and_then(|v| v.as_bool()) == Some(true) {
                                "workspace".to_owned()
                            } else {
                                "*".to_owned()
                            }
                        });
                    (label, is_ext)
                }
                _ => continue,
            };
            let unpinned =
                !ver.starts_with("path:") && ver != "workspace" && is_unpinned_version(&ver);
            out.push(DependencyEntry {
                name: name.clone(),
                version_req: ver,
                scope,
                manifest: manifest_rel.to_owned(),
                is_unpinned: unpinned,
                is_external_source: ext,
            });
        }
    };

    for (sec, scope) in sections {
        if let Some(table) = val.get(sec).and_then(|v| v.as_table()) {
            extract_table(table, scope, &mut deps);
        }
    }
    if let Some(ws_deps) = val
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        extract_table(ws_deps, DependencyScope::Runtime, &mut deps);
    }

    deps
}

fn parse_cargo_lock(lock_rel: &str, content: &str) -> (usize, Vec<DuplicatePackageVersion>) {
    let Ok(val) = toml::from_str::<toml::Value>(content) else {
        return (0, Vec::new());
    };
    let Some(pkgs) = val.get("package").and_then(|v| v.as_array()) else {
        return (0, Vec::new());
    };

    let mut versions_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut total = 0usize;
    for pkg in pkgs {
        if let (Some(name), Some(version)) = (
            pkg.get("name").and_then(|v| v.as_str()),
            pkg.get("version").and_then(|v| v.as_str()),
        ) {
            total += 1;
            versions_by_pkg
                .entry(name.to_owned())
                .or_default()
                .insert(version.to_owned());
        }
    }

    let dupes = versions_by_pkg
        .into_iter()
        .filter(|(_, vers)| vers.len() > 1)
        .map(|(name, vers)| DuplicatePackageVersion {
            name,
            versions: vers.into_iter().collect(),
            lockfile: lock_rel.to_owned(),
        })
        .collect();

    (total, dupes)
}

fn parse_package_json(manifest_rel: &str, content: &str) -> Vec<DependencyEntry> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut deps = Vec::new();
    let sections = [
        ("dependencies", DependencyScope::Runtime),
        ("devDependencies", DependencyScope::Dev),
        ("peerDependencies", DependencyScope::Optional),
        ("optionalDependencies", DependencyScope::Optional),
    ];
    for (sec, scope) in sections {
        if let Some(obj) = val.get(sec).and_then(|v| v.as_object()) {
            for (name, ver_val) in obj {
                let ver = ver_val.as_str().unwrap_or("*").to_owned();
                let ext = is_external_url(&ver);
                let unpinned = is_unpinned_version(&ver);
                deps.push(DependencyEntry {
                    name: name.clone(),
                    version_req: ver,
                    scope,
                    manifest: manifest_rel.to_owned(),
                    is_unpinned: unpinned,
                    is_external_source: ext,
                });
            }
        }
    }
    deps
}

fn parse_requirements_txt(manifest_rel: &str, content: &str) -> Vec<DependencyEntry> {
    let mut deps = Vec::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        // Strip environment markers (`; python_version < "3.11"`)
        let spec = line.split(';').next().unwrap_or("").trim();
        if spec.is_empty() {
            continue;
        }
        let ops = ["===", "==", "~=", "!=", ">=", "<=", ">", "<"];
        let mut split_idx = None;
        for op in ops {
            if let Some(idx) = spec.find(op) {
                split_idx = Some(idx);
                break;
            }
        }
        let (name, ver, unpinned) = if let Some(idx) = split_idx {
            let n = spec[..idx].trim().to_owned();
            let v = spec[idx..].trim().to_owned();
            let unp = !v.starts_with("==") && !v.starts_with("===");
            (n, v, unp)
        } else if spec.contains('@') {
            let mut parts = spec.splitn(2, '@');
            let n = parts.next().unwrap_or(spec).trim().to_owned();
            let url = parts.next().unwrap_or("*").trim().to_owned();
            (n, url, false)
        } else {
            (spec.to_owned(), "*".to_owned(), true)
        };

        let ext = is_external_url(&ver);
        deps.push(DependencyEntry {
            name,
            version_req: ver,
            scope: DependencyScope::Runtime,
            manifest: manifest_rel.to_owned(),
            is_unpinned: unpinned,
            is_external_source: ext,
        });
    }
    deps
}

fn parse_pyproject_toml(manifest_rel: &str, content: &str) -> Vec<DependencyEntry> {
    let Ok(val) = toml::from_str::<toml::Value>(content) else {
        return Vec::new();
    };
    let mut deps = Vec::new();

    if let Some(arr) = val
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_array())
    {
        let joined = arr
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        deps.extend(parse_requirements_txt(manifest_rel, &joined));
    }

    if let Some(poetry_deps) = val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_table())
    {
        for (name, spec) in poetry_deps {
            if name.eq_ignore_ascii_case("python") {
                continue;
            }
            let ver = match spec {
                toml::Value::String(s) => s.clone(),
                toml::Value::Table(t) => t
                    .get("version")
                    .and_then(|v| v.as_str())
                    .or_else(|| t.get("git").and_then(|v| v.as_str()))
                    .unwrap_or("*")
                    .to_owned(),
                _ => "*".to_owned(),
            };
            let ext = is_external_url(&ver);
            let unpinned = is_unpinned_version(&ver);
            deps.push(DependencyEntry {
                name: name.clone(),
                version_req: ver,
                scope: DependencyScope::Runtime,
                manifest: manifest_rel.to_owned(),
                is_unpinned: unpinned,
                is_external_source: ext,
            });
        }
    }

    deps
}

fn parse_go_mod(manifest_rel: &str, content: &str) -> Vec<DependencyEntry> {
    let mut deps = Vec::new();
    let mut in_require_block = false;

    for raw in content.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_require_block = true;
            continue;
        }
        if in_require_block && line == ")" {
            in_require_block = false;
            continue;
        }
        let target = if let Some(rest) = line.strip_prefix("require ") {
            rest.trim()
        } else if in_require_block {
            line
        } else {
            continue;
        };

        let mut parts = target.split_whitespace();
        if let (Some(module), Some(ver)) = (parts.next(), parts.next()) {
            let is_indirect = raw.contains("// indirect");
            deps.push(DependencyEntry {
                name: module.to_owned(),
                version_req: ver.to_owned(),
                scope: if is_indirect {
                    DependencyScope::Optional
                } else {
                    DependencyScope::Runtime
                },
                manifest: manifest_rel.to_owned(),
                is_unpinned: is_unpinned_version(ver),
                is_external_source: false,
            });
        }
    }

    deps
}

fn parse_pom_xml(manifest_rel: &str, content: &str) -> Vec<DependencyEntry> {
    let mut deps = Vec::new();
    for cap in XML_DEP_REGEX.captures_iter(content) {
        let block = &cap[1];
        let group = XML_TAG_GROUP
            .captures(block)
            .map(|c| c[1].to_owned())
            .unwrap_or_default();
        let artifact = XML_TAG_ARTIFACT
            .captures(block)
            .map(|c| c[1].to_owned())
            .unwrap_or_default();
        if artifact.is_empty() {
            continue;
        }
        let version = XML_TAG_VERSION
            .captures(block)
            .map(|c| c[1].to_owned())
            .unwrap_or_else(|| "*".to_owned());
        let scope_str = XML_TAG_SCOPE
            .captures(block)
            .map(|c| c[1].to_ascii_lowercase())
            .unwrap_or_default();
        let scope = match scope_str.as_str() {
            "test" => DependencyScope::Dev,
            "provided" => DependencyScope::Build,
            _ => DependencyScope::Runtime,
        };
        let name = if group.is_empty() {
            artifact
        } else {
            format!("{group}:{artifact}")
        };
        deps.push(DependencyEntry {
            name,
            version_req: version.clone(),
            scope,
            manifest: manifest_rel.to_owned(),
            is_unpinned: is_unpinned_version(&version)
                || version.contains("LATEST")
                || version.contains("RELEASE"),
            is_external_source: false,
        });
    }
    deps
}

fn parse_gradle(manifest_rel: &str, content: &str) -> Vec<DependencyEntry> {
    let mut deps = Vec::new();
    for cap in GRADLE_DEP_REGEX.captures_iter(content) {
        let conf = &cap[1];
        let name = cap[2].to_owned();
        let ver = cap
            .get(3)
            .map(|m| m.as_str().to_owned())
            .unwrap_or_else(|| "*".to_owned());
        let scope = if conf.contains("test") || conf.contains("Test") {
            DependencyScope::Dev
        } else {
            DependencyScope::Runtime
        };
        deps.push(DependencyEntry {
            name,
            version_req: ver.clone(),
            scope,
            manifest: manifest_rel.to_owned(),
            is_unpinned: is_unpinned_version(&ver) || ver.contains('+'),
            is_external_source: false,
        });
    }
    deps
}

fn parse_composer_json(manifest_rel: &str, content: &str) -> Vec<DependencyEntry> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut deps = Vec::new();
    for (sec, scope) in [
        ("require", DependencyScope::Runtime),
        ("require-dev", DependencyScope::Dev),
    ] {
        if let Some(obj) = val.get(sec).and_then(|v| v.as_object()) {
            for (name, ver_val) in obj {
                if name == "php" || name.starts_with("ext-") {
                    continue;
                }
                let ver = ver_val.as_str().unwrap_or("*").to_owned();
                deps.push(DependencyEntry {
                    name: name.clone(),
                    version_req: ver.clone(),
                    scope,
                    manifest: manifest_rel.to_owned(),
                    is_unpinned: is_unpinned_version(&ver),
                    is_external_source: is_external_url(&ver),
                });
            }
        }
    }
    deps
}

fn parse_csproj(manifest_rel: &str, content: &str) -> Vec<DependencyEntry> {
    let mut deps = Vec::new();
    for cap in CSPROJ_PKG_REGEX.captures_iter(content) {
        let name = cap[1].to_owned();
        let ver = cap[2].to_owned();
        deps.push(DependencyEntry {
            name,
            version_req: ver.clone(),
            scope: DependencyScope::Runtime,
            manifest: manifest_rel.to_owned(),
            is_unpinned: is_unpinned_version(&ver),
            is_external_source: false,
        });
    }
    deps
}

/// Analyzes all discovered dependency manifests and lockfiles across supported ecosystems.
pub fn analyze(files: &[DiscoveredFile]) -> (DependencyReport, Vec<Finding>) {
    let all_rel_paths: HashSet<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
    let mut report = DependencyReport::default();
    let mut findings = Vec::new();

    for file in files {
        if file.is_binary || file.exceeds_max_size {
            continue;
        }
        let lower_name = file.file_name.to_ascii_lowercase();

        if lower_name == "cargo.lock" {
            if let Ok(content) = fs::read_to_string(&file.abs_path) {
                let (locked_count, dupes) = parse_cargo_lock(&file.rel_path, &content);
                report.total_locked_packages += locked_count;
                for dup in dupes {
                    findings.push(Finding {
                        rule_id: "DEP-004".to_owned(),
                        analyzer: AnalyzerKind::Dependencies,
                        severity: Severity::Low,
                        title: format!("Multiple versions of crate `{}` in Cargo.lock", dup.name),
                        message: format!(
                            "Crate `{}` resolves to {} versions ({}) in `{}`.",
                            dup.name,
                            dup.versions.len(),
                            dup.versions.join(", "),
                            dup.lockfile
                        ),
                        file: Some(dup.lockfile.clone()),
                        line: None,
                        snippet: None,
                        recommendation:
                            "Align dependency version requirements across workspace crates or run `cargo update` to unify transitive versions."
                                .to_owned(),
                    });
                    report.duplicate_locked_versions.push(dup);
                }
            }
            continue;
        }

        let detected: Option<(Ecosystem, &[&str], Vec<DependencyEntry>)> = match lower_name.as_str()
        {
            "cargo.toml" => fs::read_to_string(&file.abs_path).ok().map(|c| {
                (
                    Ecosystem::Rust,
                    &["Cargo.lock"][..],
                    parse_cargo_toml(&file.rel_path, &c),
                )
            }),
            "package.json" => fs::read_to_string(&file.abs_path).ok().map(|c| {
                (
                    Ecosystem::Node,
                    &[
                        "package-lock.json",
                        "pnpm-lock.yaml",
                        "yarn.lock",
                        "bun.lock",
                        "bun.lockb",
                    ][..],
                    parse_package_json(&file.rel_path, &c),
                )
            }),
            "pyproject.toml" => fs::read_to_string(&file.abs_path).ok().map(|c| {
                (
                    Ecosystem::Python,
                    &["poetry.lock", "uv.lock", "pdm.lock"][..],
                    parse_pyproject_toml(&file.rel_path, &c),
                )
            }),
            name if name == "requirements.txt"
                || (name.starts_with("requirements-") && name.ends_with(".txt")) =>
            {
                fs::read_to_string(&file.abs_path).ok().map(|c| {
                    (
                        Ecosystem::Python,
                        &["requirements.lock", "poetry.lock", "uv.lock"][..],
                        parse_requirements_txt(&file.rel_path, &c),
                    )
                })
            }
            "go.mod" => fs::read_to_string(&file.abs_path).ok().map(|c| {
                (
                    Ecosystem::Go,
                    &["go.sum"][..],
                    parse_go_mod(&file.rel_path, &c),
                )
            }),
            "pom.xml" => fs::read_to_string(&file.abs_path).ok().map(|c| {
                (
                    Ecosystem::Java,
                    &["pom.xml"][..],
                    parse_pom_xml(&file.rel_path, &c),
                )
            }),
            "build.gradle" | "build.gradle.kts" => {
                fs::read_to_string(&file.abs_path).ok().map(|c| {
                    (
                        Ecosystem::Java,
                        &["gradle.lockfile"][..],
                        parse_gradle(&file.rel_path, &c),
                    )
                })
            }
            "composer.json" => fs::read_to_string(&file.abs_path).ok().map(|c| {
                (
                    Ecosystem::Php,
                    &["composer.lock"][..],
                    parse_composer_json(&file.rel_path, &c),
                )
            }),
            "gemfile" => Some((Ecosystem::Ruby, &["Gemfile.lock"][..], Vec::new())),
            _ if lower_name.ends_with(".csproj") => {
                fs::read_to_string(&file.abs_path).ok().map(|c| {
                    (
                        Ecosystem::DotNet,
                        &["packages.lock.json"][..],
                        parse_csproj(&file.rel_path, &c),
                    )
                })
            }
            _ => None,
        };

        let Some((ecosystem, lock_candidates, parsed_deps)) = detected else {
            continue;
        };

        let lockfile_path = find_lockfile(&file.rel_path, lock_candidates, &all_rel_paths);
        let has_lockfile = lockfile_path.is_some();

        let runtime_count = parsed_deps
            .iter()
            .filter(|d| d.scope == DependencyScope::Runtime)
            .count();
        let dev_count = parsed_deps.len() - runtime_count;

        // Only require lockfile when manifest declares dependencies and isn't Maven pom.xml (which has no lockfile standard)
        if !parsed_deps.is_empty() && !has_lockfile && ecosystem != Ecosystem::Java {
            findings.push(Finding {
                rule_id: "DEP-003".to_owned(),
                analyzer: AnalyzerKind::Dependencies,
                severity: Severity::Medium,
                title: format!("Missing lockfile for {} manifest", ecosystem),
                message: format!(
                    "`{}` declares {} dependencies without an accompanying lockfile ({}).",
                    file.rel_path,
                    parsed_deps.len(),
                    lock_candidates.join(" / ")
                ),
                file: Some(file.rel_path.clone()),
                line: None,
                snippet: None,
                recommendation:
                    "Generate and commit a lockfile (for binary/app projects) to guarantee deterministic dependency resolution."
                        .to_owned(),
            });
        }

        for dep in &parsed_deps {
            if has_insecure_http(&dep.version_req) {
                findings.push(Finding {
                    rule_id: "DEP-001".to_owned(),
                    analyzer: AnalyzerKind::Dependencies,
                    severity: Severity::High,
                    title: format!("Insecure HTTP dependency source for `{}`", dep.name),
                    message: format!(
                        "Dependency `{}` in `{}` uses unencrypted HTTP (`{}`).",
                        dep.name, dep.manifest, dep.version_req
                    ),
                    file: Some(dep.manifest.clone()),
                    line: None,
                    snippet: Some(dep.version_req.clone()),
                    recommendation:
                        "Switch the dependency source to HTTPS or a verified registry package."
                            .to_owned(),
                });
            } else if dep.is_external_source {
                findings.push(Finding {
                    rule_id: "DEP-005".to_owned(),
                    analyzer: AnalyzerKind::Dependencies,
                    severity: Severity::Low,
                    title: format!("External git/URL dependency `{}`", dep.name),
                    message: format!(
                        "`{}` in `{}` is sourced from `{}` instead of a versioned registry.",
                        dep.name, dep.manifest, dep.version_req
                    ),
                    file: Some(dep.manifest.clone()),
                    line: None,
                    snippet: Some(dep.version_req.clone()),
                    recommendation:
                        "Pin external git dependencies to an immutable commit hash or publish to an artifact registry."
                            .to_owned(),
                });
            }

            if dep.is_unpinned {
                findings.push(Finding {
                    rule_id: "DEP-002".to_owned(),
                    analyzer: AnalyzerKind::Dependencies,
                    severity: Severity::Medium,
                    title: format!("Unpinned dependency `{}`", dep.name),
                    message: format!(
                        "`{}` in `{}` specifies `{}` which allows arbitrary or breaking updates.",
                        dep.name, dep.manifest, dep.version_req
                    ),
                    file: Some(dep.manifest.clone()),
                    line: None,
                    snippet: Some(format!("{} = {}", dep.name, dep.version_req)),
                    recommendation:
                        "Pin the dependency to an explicit semver range or exact version."
                            .to_owned(),
                });
            }
        }

        report.unpinned_count += parsed_deps.iter().filter(|d| d.is_unpinned).count();
        report.external_source_count += parsed_deps.iter().filter(|d| d.is_external_source).count();
        report.total_declared += parsed_deps.len();
        report.dependencies.extend(parsed_deps);
        report.manifests.push(ManifestSummary {
            ecosystem,
            path: file.rel_path.clone(),
            has_lockfile,
            lockfile_path,
            runtime_count,
            dev_count,
        });
    }

    (report, findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RepoDoctorConfig;
    use crate::scanner::scan_repository;
    use tempfile::TempDir;

    #[test]
    fn parses_cargo_toml_and_cargo_lock_duplicates() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("Cargo.toml"),
            r#"[package]
name = "demo"
version = "0.1.0"
[dependencies]
serde = "1.0"
wild = "*"
[dev-dependencies]
tempfile = "3.10"
"#,
        )
        .expect("write Cargo.toml");

        fs::write(
            dir.path().join("Cargo.lock"),
            r#"version = 3
[[package]]
name = "hashbrown"
version = "0.14.5"
[[package]]
name = "hashbrown"
version = "0.15.0"
"#,
        )
        .expect("write Cargo.lock");

        let inv = scan_repository(dir.path(), &RepoDoctorConfig::default()).expect("scan");
        let (report, findings) = analyze(&inv.files);

        assert_eq!(report.manifests.len(), 1);
        assert!(report.manifests[0].has_lockfile);
        assert_eq!(report.total_declared, 3);
        assert_eq!(report.unpinned_count, 1);
        assert_eq!(report.duplicate_locked_versions.len(), 1);
        assert_eq!(report.duplicate_locked_versions[0].name, "hashbrown");
        assert!(findings.iter().any(|f| f.rule_id == "DEP-002"));
        assert!(findings.iter().any(|f| f.rule_id == "DEP-004"));
    }

    #[test]
    fn parses_package_json_python_go_and_flags_missing_lockfile() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies": {"express": "latest"}, "devDependencies": {"vitest": "^2.0.0"}}"#,
        )
        .expect("write package.json");
        fs::write(
            dir.path().join("requirements.txt"),
            "requests==2.32.3\nflask\n",
        )
        .expect("write requirements");
        fs::write(
            dir.path().join("go.mod"),
            "module example.com/app\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n)\n",
        )
        .expect("write go.mod");

        let inv = scan_repository(dir.path(), &RepoDoctorConfig::default()).expect("scan");
        let (report, findings) = analyze(&inv.files);

        assert_eq!(report.manifests.len(), 3);
        assert_eq!(report.total_declared, 5);
        assert_eq!(report.unpinned_count, 2); // express: latest + flask bare
        assert!(findings.iter().any(|f| f.rule_id == "DEP-003"));
    }
}
