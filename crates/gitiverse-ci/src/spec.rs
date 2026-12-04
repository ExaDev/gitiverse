use std::collections::BTreeMap;
use std::path::Path;

use gitiverse_git::canonical::{CanonicalError, canonical_json_bytes, sha256_digest};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const DEFAULT_TIMEOUT_SECS: u64 = 600;
const MAX_TIMEOUT_SECS: u64 = 86_400;

fn default_version() -> u32 {
    1
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// Errors returned when parsing or validating a workflow specification.
#[derive(Debug, Error)]
pub enum CiSpecError {
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("unsupported CI specification file extension {0:?}")]
    UnsupportedFormat(String),
    #[error("invalid CI specification: {0}")]
    Validation(String),
    #[error("canonical serialisation error: {0}")]
    Canonical(#[from] CanonicalError),
}

/// Single shell step within a CI job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepSpec {
    pub name: String,
    pub run: String,
    #[serde(default)]
    pub working_dir: Option<String>,
}

/// Single job within a `.gitiverse/ci.yml` or `.gitiverse/ci.toml` workflow specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSpec {
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub allow_local_process: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub steps: Vec<StepSpec>,
}

/// Declarative repository workflow specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiSpec {
    #[serde(default = "default_version")]
    pub version: u32,
    pub jobs: BTreeMap<String, JobSpec>,
}

impl CiSpec {
    /// Parses and validates a YAML CI specification.
    pub fn from_yaml(src: &str) -> Result<Self, CiSpecError> {
        let spec: Self = serde_yaml::from_str(src)?;
        spec.validate()?;
        Ok(spec)
    }

    /// Parses and validates a TOML CI specification.
    pub fn from_toml(src: &str) -> Result<Self, CiSpecError> {
        let spec: Self = toml::from_str(src)?;
        spec.validate()?;
        Ok(spec)
    }

    /// Parses and validates a CI specification based on file extension (`.yml`, `.yaml`, or `.toml`).
    pub fn from_path(path: &Path, content: &str) -> Result<Self, CiSpecError> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        match ext.as_str() {
            "yml" | "yaml" => Self::from_yaml(content),
            "toml" => Self::from_toml(content),
            other => Err(CiSpecError::UnsupportedFormat(other.to_owned())),
        }
    }

    /// Validates all structural constraints on the workflow specification.
    pub fn validate(&self) -> Result<(), CiSpecError> {
        if self.version != 1 {
            return Err(CiSpecError::Validation(format!(
                "unsupported spec version {}",
                self.version
            )));
        }
        if self.jobs.is_empty() {
            return Err(CiSpecError::Validation(
                "workflow must define at least one job".to_owned(),
            ));
        }
        for (job_name, job) in &self.jobs {
            if job_name.is_empty()
                || !job_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(CiSpecError::Validation(format!(
                    "invalid job name {job_name:?}"
                )));
            }
            if job.timeout_secs == 0 || job.timeout_secs > MAX_TIMEOUT_SECS {
                return Err(CiSpecError::Validation(format!(
                    "job {job_name:?} timeout_secs {} must be within 1..={MAX_TIMEOUT_SECS}",
                    job.timeout_secs
                )));
            }
            if let Some(image) = &job.image
                && (image.is_empty()
                    || image.starts_with('-')
                    || image.chars().any(|c| c.is_control() || c.is_whitespace()))
            {
                return Err(CiSpecError::Validation(format!(
                    "job {job_name:?} has invalid container image {image:?}"
                )));
            }
            if job.steps.is_empty() {
                return Err(CiSpecError::Validation(format!(
                    "job {job_name:?} must contain at least one step"
                )));
            }
            for step in &job.steps {
                if step.name.trim().is_empty() {
                    return Err(CiSpecError::Validation(format!(
                        "job {job_name:?} contains a step with an empty name"
                    )));
                }
                if step.run.trim().is_empty() {
                    return Err(CiSpecError::Validation(format!(
                        "step {:?} in job {job_name:?} has an empty run command",
                        step.name
                    )));
                }
                if let Some(dir) = &step.working_dir
                    && (dir.is_empty() || dir.starts_with('/') || dir.contains(".."))
                {
                    return Err(CiSpecError::Validation(format!(
                        "step {:?} has invalid relative working_dir {dir:?}",
                        step.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// Computes a format-independent SHA-256 digest of the canonical specification.
    pub fn digest(&self) -> Result<[u8; 32], CiSpecError> {
        self.validate()?;
        let bytes = canonical_json_bytes(self)?;
        Ok(sha256_digest(&bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_and_toml_specs_produce_identical_struct_and_digest() {
        let yaml = r#"
version: 1
jobs:
  test:
    image: rust:1.88
    timeout_secs: 300
    allow_local_process: false
    env:
      RUST_BACKTRACE: "1"
    steps:
      - name: unit
        run: cargo test --workspace
"#;
        let toml_src = r#"
version = 1

[jobs.test]
image = "rust:1.88"
timeout_secs = 300
allow_local_process = false

[jobs.test.env]
RUST_BACKTRACE = "1"

[[jobs.test.steps]]
name = "unit"
run = "cargo test --workspace"
"#;
        let from_yaml = CiSpec::from_path(Path::new(".gitiverse/ci.yml"), yaml).unwrap();
        let from_toml = CiSpec::from_path(Path::new(".gitiverse/ci.toml"), toml_src).unwrap();
        assert_eq!(from_yaml, from_toml);
        assert_eq!(from_yaml.digest().unwrap(), from_toml.digest().unwrap());
    }

    #[test]
    fn rejects_empty_jobs_invalid_timeout_and_unsafe_image() {
        assert!(CiSpec::from_yaml("version: 1\njobs: {}\n").is_err());
        assert!(
            CiSpec::from_yaml(
                "version: 1\njobs:\n  build:\n    image: \"--privileged\"\n    steps:\n      - name: s\n        run: echo hi\n"
            )
            .is_err()
        );
        assert!(
            CiSpec::from_yaml(
                "version: 1\njobs:\n  build:\n    timeout_secs: 0\n    steps:\n      - name: s\n        run: echo hi\n"
            )
            .is_err()
        );
    }
}
