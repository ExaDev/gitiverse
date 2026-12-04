use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use gitiverse_core::ids::{ActorId, RepoId};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use wire_mesh_core::ports::{Clock, Identity};

use crate::attestation::{
    AttestationError, CheckAttestation, CheckStatus, NewCheckAttestation,
};
use crate::spec::JobSpec;

const SAFE_LOCAL_PATH: &str = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin";

const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "BASH_ENV",
    "ENV",
    "IFS",
];

/// Failure returned by sandboxed CI job execution.
#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("local process execution rejected: job does not opt into allow_local_process")]
    LocalOptInMissing,
    #[error("local process execution rejected by allowlist: {0}")]
    AllowlistRejected(String),
    #[error("container job requires a valid container image")]
    MissingContainerImage,
    #[error("invalid workspace or environment configuration: {0}")]
    InvalidConfig(String),
    #[error("attestation error: {0}")]
    Attestation(#[from] AttestationError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Request to execute a CI job inside a sandboxed runner.
#[derive(Debug, Clone)]
pub struct RunRequest {
    pub repo_id: RepoId,
    pub signer: ActorId,
    pub commit_oid: String,
    pub job_name: String,
    pub spec_digest: [u8; 32],
    pub job: JobSpec,
    pub workspace_dir: PathBuf,
}

/// Captured output and deterministic digest of a CI job run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub status: CheckStatus,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub log_digest: [u8; 32],
}

/// Execution backend for CI jobs.
#[async_trait]
pub trait SandboxRunner: Send + Sync {
    async fn run_job(&self, req: &RunRequest) -> Result<RunOutput, RunnerError>;
}

/// Runs `req` using `runner` and signs the resulting [`CheckAttestation`] under `identity`.
pub async fn run_and_attest(
    runner: &dyn SandboxRunner,
    req: &RunRequest,
    identity: &dyn Identity,
    clock: &dyn Clock,
) -> Result<(RunOutput, CheckAttestation), RunnerError> {
    let output = runner.run_job(req).await?;
    let attestation = CheckAttestation::sign_new(
        NewCheckAttestation {
            repo_id: req.repo_id,
            commit_oid: req.commit_oid.clone(),
            job_name: req.job_name.clone(),
            spec_digest: req.spec_digest,
            status: output.status,
            log_digest: output.log_digest,
            finished_at: clock.now_unix_ms(),
        },
        identity,
    )
    .await?;
    Ok((output, attestation))
}

/// Container-isolated CI runner invoking `docker run --rm --network=none --read-only ...`.
#[derive(Debug, Clone)]
pub struct ContainerSandbox {
    pub docker_bin: String,
    pub read_only_workspace: bool,
}

impl Default for ContainerSandbox {
    fn default() -> Self {
        Self {
            docker_bin: "docker".to_owned(),
            read_only_workspace: false,
        }
    }
}

impl ContainerSandbox {
    /// Builds the hardened `docker run` CLI argument list for `req`.
    pub fn build_docker_args(&self, req: &RunRequest) -> Result<Vec<String>, RunnerError> {
        let Some(image) = &req.job.image else {
            return Err(RunnerError::MissingContainerImage);
        };
        if image.is_empty()
            || image.starts_with('-')
            || image.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(RunnerError::MissingContainerImage);
        }
        validate_job_env(&req.job)?;
        let script = build_steps_script(&req.job)?;
        let mount_mode = if self.read_only_workspace { "ro" } else { "rw" };
        let workspace = req.workspace_dir.to_string_lossy();

        let mut args = vec![
            "run".to_owned(),
            "--rm".to_owned(),
            "--network=none".to_owned(),
            "--read-only".to_owned(),
            "--cap-drop=ALL".to_owned(),
            "--security-opt=no-new-privileges".to_owned(),
            "--pids-limit=256".to_owned(),
            "--tmpfs".to_owned(),
            "/tmp:rw,noexec,nosuid,size=64m".to_owned(),
            "-v".to_owned(),
            format!("{workspace}:/workspace:{mount_mode}"),
            "-w".to_owned(),
            "/workspace".to_owned(),
        ];
        for (k, v) in &req.job.env {
            args.push("-e".to_owned());
            args.push(format!("{k}={v}"));
        }
        args.push(image.clone());
        args.push("/bin/sh".to_owned());
        args.push("-eu".to_owned());
        args.push("-c".to_owned());
        args.push(script);
        Ok(args)
    }
}

#[async_trait]
impl SandboxRunner for ContainerSandbox {
    async fn run_job(&self, req: &RunRequest) -> Result<RunOutput, RunnerError> {
        let args = self.build_docker_args(req)?;
        let mut cmd = Command::new(&self.docker_bin);
        cmd.args(&args)
            .env_clear()
            .env("PATH", SAFE_LOCAL_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        execute_with_timeout(cmd, Duration::from_secs(req.job.timeout_secs)).await
    }
}

/// Explicit repository and signer allowlist required by [`LocalProcessSandbox`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalProcessAllowlist {
    pub allowed_repos: BTreeSet<RepoId>,
    pub allowed_signers: BTreeSet<ActorId>,
}

/// Opt-in local host process sandbox strictly gated by [`LocalProcessAllowlist`], `allow_local_process`, scrubbed environment, and timeout enforcement.
#[derive(Debug, Clone)]
pub struct LocalProcessSandbox {
    allowlist: LocalProcessAllowlist,
}

impl LocalProcessSandbox {
    #[must_use]
    pub fn new(allowlist: LocalProcessAllowlist) -> Self {
        Self { allowlist }
    }

    pub fn check_authorised(&self, req: &RunRequest) -> Result<(), RunnerError> {
        if !req.job.allow_local_process {
            return Err(RunnerError::LocalOptInMissing);
        }
        if !self.allowlist.allowed_repos.contains(&req.repo_id) {
            return Err(RunnerError::AllowlistRejected(format!(
                "repository {} is not in the local runner allowlist",
                req.repo_id
            )));
        }
        if !self.allowlist.allowed_signers.contains(&req.signer) {
            return Err(RunnerError::AllowlistRejected(format!(
                "signer {} is not in the local runner allowlist",
                req.signer
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl SandboxRunner for LocalProcessSandbox {
    async fn run_job(&self, req: &RunRequest) -> Result<RunOutput, RunnerError> {
        self.check_authorised(req)?;
        validate_job_env(&req.job)?;
        if !req.workspace_dir.is_dir() {
            return Err(RunnerError::InvalidConfig(format!(
                "workspace directory {:?} does not exist",
                req.workspace_dir
            )));
        }

        let isolated_home = tempfile::tempdir()?;
        let isolated_tmp = isolated_home.path().join("tmp");
        tokio::fs::create_dir_all(&isolated_tmp).await?;
        let script = build_steps_script(&req.job)?;

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-eu")
            .arg("-c")
            .arg(&script)
            .current_dir(&req.workspace_dir)
            .env_clear()
            .env("PATH", SAFE_LOCAL_PATH)
            .env("HOME", isolated_home.path())
            .env("TMPDIR", &isolated_tmp)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        for (k, v) in &req.job.env {
            cmd.env(k, v);
        }

        execute_with_timeout(cmd, Duration::from_secs(req.job.timeout_secs)).await
    }
}

fn validate_job_env(job: &JobSpec) -> Result<(), RunnerError> {
    for (k, v) in &job.env {
        if k.is_empty()
            || k.contains('=')
            || k.contains('\0')
            || FORBIDDEN_ENV_KEYS.contains(&k.as_str())
        {
            return Err(RunnerError::InvalidConfig(format!(
                "forbidden or invalid environment key {k:?}"
            )));
        }
        if v.contains('\0') {
            return Err(RunnerError::InvalidConfig(format!(
                "environment value for {k:?} contains NUL"
            )));
        }
    }
    Ok(())
}

fn build_steps_script(job: &JobSpec) -> Result<String, RunnerError> {
    if job.steps.is_empty() {
        return Err(RunnerError::InvalidConfig(
            "job must contain at least one step".to_owned(),
        ));
    }
    let mut script = String::from("set -eu\n");
    for step in &job.steps {
        if let Some(dir) = &step.working_dir {
            if dir.is_empty() || dir.starts_with('/') || dir.contains("..") {
                return Err(RunnerError::InvalidConfig(format!(
                    "invalid step working_dir {dir:?}"
                )));
            }
            let escaped = shell_single_quote(dir);
            script.push_str(&format!("(cd {escaped} && {{\n{}\n}})\n", step.run));
        } else {
            script.push_str(&format!("{}\n", step.run));
        }
    }
    Ok(script)
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

async fn execute_with_timeout(
    mut cmd: Command,
    timeout: Duration,
) -> Result<RunOutput, RunnerError> {
    let mut child = cmd.spawn()?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf).await;
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf).await;
        }
        buf
    });

    let wait_res = tokio::time::timeout(timeout, child.wait()).await;
    let (status, exit_code, timed_out) = match wait_res {
        Ok(Ok(exit_status)) => {
            let code = exit_status.code();
            let check_status = if exit_status.success() {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            };
            (check_status, code, false)
        }
        Ok(Err(e)) => return Err(RunnerError::Io(e)),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (CheckStatus::Fail, None, true)
        }
    };

    let stdout = stdout_task.await.unwrap_or_default();
    let stderr = stderr_task.await.unwrap_or_default();
    let log_digest = compute_log_digest(&stdout, &stderr);

    Ok(RunOutput {
        status,
        exit_code,
        timed_out,
        stdout,
        stderr,
        log_digest,
    })
}

fn compute_log_digest(stdout: &[u8], stderr: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"gitiverse.ci.log.v1");
    hasher.update((stdout.len() as u64).to_be_bytes());
    hasher.update(stdout);
    hasher.update((stderr.len() as u64).to_be_bytes());
    hasher.update(stderr);
    hasher.finalize().into()
}

pub fn workspace_exists(path: &Path) -> bool {
    path.is_dir()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::StepSpec;
    use std::collections::BTreeMap;
    use wire_mesh_core::adapters::NodeIdentity;

    struct FixedClock(u64);
    impl Clock for FixedClock {
        fn now_unix_ms(&self) -> u64 {
            self.0
        }
    }

    fn sample_job(allow_local: bool, cmd: &str, timeout_secs: u64) -> JobSpec {
        let mut env = BTreeMap::new();
        env.insert("CI_MARKER".to_owned(), "ok".to_owned());
        JobSpec {
            image: Some("alpine:3.20".to_owned()),
            timeout_secs,
            allow_local_process: allow_local,
            env,
            steps: vec![StepSpec {
                name: "run".to_owned(),
                run: cmd.to_owned(),
                working_dir: None,
            }],
        }
    }

    #[test]
    fn container_sandbox_builds_hardened_docker_args() {
        let sandbox = ContainerSandbox::default();
        let req = RunRequest {
            repo_id: RepoId::from_bytes([1; 32]),
            signer: ActorId::from_bytes([2; 32]),
            commit_oid: "a".repeat(40),
            job_name: "test".to_owned(),
            spec_digest: [3; 32],
            job: sample_job(false, "echo ok", 60),
            workspace_dir: PathBuf::from("/tmp/repo"),
        };
        let args = sandbox.build_docker_args(&req).unwrap();
        assert!(args.contains(&"--rm".to_owned()));
        assert!(args.contains(&"--network=none".to_owned()));
        assert!(args.contains(&"--read-only".to_owned()));
        assert!(args.contains(&"--cap-drop=ALL".to_owned()));
        assert!(args.contains(&"--security-opt=no-new-privileges".to_owned()));
    }

    #[tokio::test]
    async fn local_process_sandbox_rejects_unlisted_repo_signer_and_missing_opt_in() {
        let ws = tempfile::tempdir().unwrap();
        let allowed_repo = RepoId::from_bytes([0x11; 32]);
        let other_repo = RepoId::from_bytes([0x22; 32]);
        let allowed_signer = ActorId::from_bytes([0xAA; 32]);
        let other_signer = ActorId::from_bytes([0xBB; 32]);

        let mut allowlist = LocalProcessAllowlist::default();
        allowlist.allowed_repos.insert(allowed_repo);
        allowlist.allowed_signers.insert(allowed_signer);
        let sandbox = LocalProcessSandbox::new(allowlist);

        // Missing allow_local_process flag in spec.
        let req_no_opt = RunRequest {
            repo_id: allowed_repo,
            signer: allowed_signer,
            commit_oid: "a".repeat(40),
            job_name: "test".to_owned(),
            spec_digest: [0; 32],
            job: sample_job(false, "echo nope", 5),
            workspace_dir: ws.path().to_path_buf(),
        };
        assert!(matches!(
            sandbox.run_job(&req_no_opt).await,
            Err(RunnerError::LocalOptInMissing)
        ));

        // Repo not allowlisted.
        let req_bad_repo = RunRequest {
            repo_id: other_repo,
            job: sample_job(true, "echo nope", 5),
            ..req_no_opt.clone()
        };
        assert!(matches!(
            sandbox.run_job(&req_bad_repo).await,
            Err(RunnerError::AllowlistRejected(_))
        ));

        // Signer not allowlisted.
        let req_bad_signer = RunRequest {
            signer: other_signer,
            job: sample_job(true, "echo nope", 5),
            ..req_no_opt
        };
        assert!(matches!(
            sandbox.run_job(&req_bad_signer).await,
            Err(RunnerError::AllowlistRejected(_))
        ));
    }

    #[tokio::test]
    async fn local_process_sandbox_executes_script_scrubs_env_and_enforces_timeout() {
        let ws = tempfile::tempdir().unwrap();
        let runner_identity = NodeIdentity::generate_ed25519();
        let repo_id = RepoId::from_bytes([0x44; 32]);
        let signer = ActorId(*runner_identity.device_id());

        let mut allowlist = LocalProcessAllowlist::default();
        allowlist.allowed_repos.insert(repo_id);
        allowlist.allowed_signers.insert(signer);
        let sandbox = LocalProcessSandbox::new(allowlist);

        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert!(std::env::var_os("CARGO_PKG_NAME").is_some());

        // Execute a small script that checks scrubbed environment and writes stdout.
        let req_ok = RunRequest {
            repo_id,
            signer,
            commit_oid: "b".repeat(40),
            job_name: "script".to_owned(),
            spec_digest: [7; 32],
            job: sample_job(
                true,
                "printf '%s:%s:%s' \"$CI_MARKER\" \"${CARGO_MANIFEST_DIR:-scrubbed}\" \"${CARGO_PKG_NAME:-scrubbed}\"",
                10,
            ),
            workspace_dir: ws.path().to_path_buf(),
        };

        let (out, att) = run_and_attest(&sandbox, &req_ok, &runner_identity, &FixedClock(50_000))
            .await
            .unwrap();
        assert_eq!(out.status, CheckStatus::Pass);
        assert!(!out.timed_out);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "ok:scrubbed:scrubbed");
        att.verify(&runner_identity).await.unwrap();
        assert_eq!(att.status, CheckStatus::Pass);
        assert_eq!(att.log_digest, out.log_digest);

        // Enforce timeout on a slow command.
        let req_timeout = RunRequest {
            job: sample_job(true, "sleep 10", 1),
            ..req_ok
        };
        let out_timeout = sandbox.run_job(&req_timeout).await.unwrap();
        assert!(out_timeout.timed_out);
        assert_eq!(out_timeout.status, CheckStatus::Fail);
    }
}
