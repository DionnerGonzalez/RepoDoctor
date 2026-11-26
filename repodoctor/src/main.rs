//! RepoDoctor CLI binary entrypoint.

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use colored::control;
use repodoctor::analyzers::builtin_rules;
use repodoctor::audit_repository;
use repodoctor::config::RepoDoctorConfig;
use repodoctor::models::{AnalyzerKind, Severity};
use repodoctor::report::{html, json, terminal};
use repodoctor::scoring;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "repodoctor",
    version,
    about = "Professional, cross-platform repository auditing tool written in Rust",
    long_about = "Audits repositories for exposed secrets, dependency hygiene, SPDX license compliance, code complexity, structure/hygiene, and exact duplicate files."
)]
struct Cli {
    /// Disable ANSI terminal colors
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a comprehensive audit on a repository directory
    Scan(ScanArgs),

    /// Generate a documented `repodoctor.toml` configuration file
    Init {
        /// Directory in which to create `repodoctor.toml`
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Overwrite existing `repodoctor.toml` if present
        #[arg(long)]
        force: bool,
    },

    /// List all built-in RepoDoctor audit rules and default severities
    Rules,

    /// Compare two JSON audit reports to track score delta and new/resolved findings
    Diff {
        /// Baseline (older) JSON report path
        baseline: PathBuf,
        /// Current (newer) JSON report path
        current: PathBuf,
        /// Output comparison as JSON instead of terminal summary
        #[arg(long)]
        json: bool,
    },
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Html,
    Both,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum CliAnalyzer {
    Code,
    Dependencies,
    Licenses,
    Structure,
    Duplicates,
    Secrets,
}

impl From<CliAnalyzer> for AnalyzerKind {
    fn from(value: CliAnalyzer) -> Self {
        match value {
            CliAnalyzer::Code => Self::Code,
            CliAnalyzer::Dependencies => Self::Dependencies,
            CliAnalyzer::Licenses => Self::Licenses,
            CliAnalyzer::Structure => Self::Structure,
            CliAnalyzer::Duplicates => Self::Duplicates,
            CliAnalyzer::Secrets => Self::Secrets,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum CliSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<CliSeverity> for Severity {
    fn from(value: CliSeverity) -> Self {
        match value {
            CliSeverity::Info => Self::Info,
            CliSeverity::Low => Self::Low,
            CliSeverity::Medium => Self::Medium,
            CliSeverity::High => Self::High,
            CliSeverity::Critical => Self::Critical,
        }
    }
}

#[derive(Args, Debug)]
struct ScanArgs {
    /// Path to the repository root to audit
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Path to explicit TOML configuration file
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Output format mode
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Output JSON file path (defaults to repodoctor-report.json when --format json|both)
    #[arg(long)]
    json_out: Option<PathBuf>,

    /// Output HTML file path (defaults to repodoctor-report.html when --format html|both)
    #[arg(long)]
    html_out: Option<PathBuf>,

    /// Write JSON report to stdout (useful for piping)
    #[arg(long)]
    stdout_json: bool,

    /// Run only the specified analyzer(s)
    #[arg(long, value_enum, value_delimiter = ',')]
    only: Vec<CliAnalyzer>,

    /// Skip the specified analyzer(s)
    #[arg(long, value_enum, value_delimiter = ',')]
    skip: Vec<CliAnalyzer>,

    /// Additional path patterns to exclude
    #[arg(long, value_delimiter = ',')]
    exclude: Vec<String>,

    /// Minimum finding severity to display
    #[arg(long, value_enum)]
    min_severity: Option<CliSeverity>,

    /// Exit with code 2 if any finding meets or exceeds this severity
    #[arg(long, value_enum)]
    fail_on: Option<CliSeverity>,

    /// Number of worker threads (0 = automatic)
    #[arg(short = 'j', long)]
    threads: Option<usize>,

    /// Ignore `.gitignore` and `.ignore` rules during traversal
    #[arg(long)]
    no_ignore: bool,

    /// Maximum file size (MiB) eligible for text scanning
    #[arg(long)]
    max_file_size_mb: Option<u64>,

    /// Show full finding details and remediation recommendations in terminal output
    #[arg(short, long)]
    verbose: bool,

    /// Suppress terminal summary output
    #[arg(short, long)]
    quiet: bool,
}

fn run_scan(args: ScanArgs) -> Result<ExitCode> {
    let mut cfg = if let Some(ref cfg_path) = args.config {
        RepoDoctorConfig::from_file(cfg_path)
            .with_context(|| format!("loading config from {}", cfg_path.display()))?
    } else if let Some((_, discovered)) = RepoDoctorConfig::discover_in_repo(&args.path)? {
        discovered
    } else {
        RepoDoctorConfig::default()
    };

    if !args.only.is_empty() {
        cfg.enabled_analyzers = args.only.iter().copied().map(Into::into).collect();
    }
    if !args.skip.is_empty() {
        if cfg.enabled_analyzers.is_empty() {
            cfg.enabled_analyzers = AnalyzerKind::all().into_iter().collect();
        }
        let to_skip: BTreeSet<AnalyzerKind> = args.skip.iter().copied().map(Into::into).collect();
        cfg.enabled_analyzers.retain(|k| !to_skip.contains(k));
    }
    if !args.exclude.is_empty() {
        cfg.exclude_paths.extend(args.exclude);
    }
    if let Some(min_sev) = args.min_severity {
        cfg.min_severity = min_sev.into();
    }
    if let Some(fail_on) = args.fail_on {
        cfg.fail_on = Some(fail_on.into());
    }
    if let Some(threads) = args.threads {
        cfg.threads = threads;
    }
    if args.no_ignore {
        cfg.respect_gitignore = false;
    }
    if let Some(mb) = args.max_file_size_mb {
        cfg.max_file_size_bytes = mb.saturating_mul(1024 * 1024);
    }

    let report = audit_repository(&args.path, &cfg)?;

    if args.stdout_json {
        println!("{}", json::to_json_string(&report, true)?);
    }

    let write_json =
        matches!(args.format, OutputFormat::Json | OutputFormat::Both) || args.json_out.is_some();
    let write_html =
        matches!(args.format, OutputFormat::Html | OutputFormat::Both) || args.html_out.is_some();

    let mut written_paths = Vec::new();

    if write_json {
        let target = args
            .json_out
            .unwrap_or_else(|| PathBuf::from("repodoctor-report.json"));
        json::write_json_file(&report, &target, true)?;
        written_paths.push(target);
    }
    if write_html {
        let target = args
            .html_out
            .unwrap_or_else(|| PathBuf::from("repodoctor-report.html"));
        html::write_html_file(&report, &target)?;
        written_paths.push(target);
    }

    if !args.quiet && !args.stdout_json {
        terminal::print_summary(&report, args.verbose);
        for p in &written_paths {
            println!("  Report written: {}", p.display());
        }
    }

    if let Some(threshold) = cfg.fail_on
        && report.findings.iter().any(|f| f.severity >= threshold)
    {
        return Ok(ExitCode::from(2));
    }

    Ok(ExitCode::SUCCESS)
}

fn run_init(path: PathBuf, force: bool) -> Result<ExitCode> {
    let target = if path.is_dir() {
        path.join("repodoctor.toml")
    } else {
        path
    };
    if target.exists() && !force {
        anyhow::bail!(
            "Configuration file `{}` already exists (pass --force to overwrite)",
            target.display()
        );
    }
    fs::write(&target, RepoDoctorConfig::example_toml())
        .with_context(|| format!("writing {}", target.display()))?;
    println!("Created RepoDoctor configuration at {}", target.display());
    Ok(ExitCode::SUCCESS)
}

fn run_rules() -> ExitCode {
    println!("RepoDoctor Built-in Audit Rules");
    println!("{:-<78}", "");
    for r in builtin_rules() {
        println!(
            "  {:<8} | {:<8} | {:<20} | {}",
            r.id,
            r.default_severity.as_str(),
            r.analyzer.label(),
            r.description
        );
    }
    ExitCode::SUCCESS
}

fn run_diff(baseline_path: PathBuf, current_path: PathBuf, as_json: bool) -> Result<ExitCode> {
    let baseline = json::read_json_file(&baseline_path)
        .with_context(|| format!("reading baseline report {}", baseline_path.display()))?;
    let current = json::read_json_file(&current_path)
        .with_context(|| format!("reading current report {}", current_path.display()))?;
    let diff = scoring::diff_reports(&baseline, &current);

    if as_json {
        println!("{}", serde_json::to_string_pretty(&diff)?);
    } else {
        terminal::print_diff(&diff);
    }

    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.no_color || std::env::var_os("NO_COLOR").is_some() {
        control::set_override(false);
    }

    let outcome = match cli.command {
        Commands::Scan(args) => run_scan(args),
        Commands::Init { path, force } => run_init(path, force),
        Commands::Rules => Ok(run_rules()),
        Commands::Diff {
            baseline,
            current,
            json,
        } => run_diff(baseline, current, json),
    };

    match outcome {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
