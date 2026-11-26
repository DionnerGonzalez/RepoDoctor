//! Typed error definitions for RepoDoctor.

use std::path::PathBuf;
use thiserror::Error;

/// Unified result alias used throughout the RepoDoctor library.
pub type Result<T> = std::result::Result<T, RepoDoctorError>;

/// Errors that can occur during repository auditing, configuration loading,
/// or report serialization.
#[derive(Debug, Error)]
pub enum RepoDoctorError {
    /// Target repository path does not exist or is not a directory.
    #[error("Invalid repository path '{path}': {reason}")]
    InvalidRepositoryPath {
        /// The path supplied by the caller.
        path: PathBuf,
        /// Human-readable reason why the path is invalid.
        reason: String,
    },

    /// Configuration file could not be read or parsed.
    #[error("Failed to load configuration from '{path}': {source}")]
    ConfigLoad {
        /// Path to the configuration file.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// TOML configuration syntax or schema error.
    #[error("Invalid TOML configuration in '{path}': {source}")]
    ConfigParse {
        /// Path to the configuration file.
        path: PathBuf,
        /// Underlying TOML parse error.
        #[source]
        source: toml::de::Error,
    },

    /// Invalid regular expression in user configuration.
    #[error("Invalid regular expression '{pattern}': {source}")]
    InvalidRegex {
        /// Pattern string that failed to compile.
        pattern: String,
        /// Underlying regex error.
        #[source]
        source: regex::Error,
    },

    /// Generic filesystem I/O failure with path context.
    #[error("I/O error on '{path}': {source}")]
    Io {
        /// Path associated with the I/O operation.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to serialize or deserialize a JSON report.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Failed to configure the Rayon global or scoped thread pool.
    #[error("Thread pool initialization error: {0}")]
    ThreadPool(String),
}
