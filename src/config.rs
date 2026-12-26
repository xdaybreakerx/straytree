use std::fs;
use std::path::Path;

use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid config {path}: {reason}")]
    Invalid { path: String, reason: &'static str },
}

/// User-owned declarative JSON configuration.
/// Never loaded automatically from inside a scanned repository.
/// Unknown keys are errors, because a misspelled exclusion would otherwise do nothing.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UserConfig {
    pub extra_rebuildable_dirs: Vec<String>,
    pub extra_local_config_patterns: Vec<String>,
    pub exclude_dirs: Vec<String>,
    pub default_timeout_secs: Option<u64>,
    pub default_jobs: Option<usize>,
}

impl UserConfig {
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let Some(p) = path else {
            return Ok(Self::default());
        };
        let raw = fs::read_to_string(p).map_err(|source| ConfigError::Read {
            path: p.display().to_string(),
            source,
        })?;
        let value: serde_json::Value =
            serde_json::from_str(&raw).map_err(|source| ConfigError::Parse {
                path: p.display().to_string(),
                source,
            })?;
        if !value.is_object() {
            return Err(ConfigError::Invalid {
                path: p.display().to_string(),
                reason: "top-level JSON value must be an object",
            });
        }
        // Value collapses duplicate keys. Deserialize the original text so Serde rejects them.
        serde_json::from_str(&raw).map_err(|source| ConfigError::Parse {
            path: p.display().to_string(),
            source,
        })
    }
}

pub fn match_simple_pattern(base: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let starts_star = pattern.starts_with('*');
    let ends_star = pattern.ends_with('*');
    if starts_star && ends_star && pattern.len() > 2 {
        base.contains(&pattern[1..pattern.len() - 1])
    } else if starts_star {
        base.ends_with(&pattern[1..])
    } else if ends_star {
        base.starts_with(&pattern[..pattern.len() - 1])
    } else {
        base == pattern
    }
}
