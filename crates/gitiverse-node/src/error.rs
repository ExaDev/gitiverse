use gitiverse_ci::runner::RunnerError;
use gitiverse_ci::{AttestationError, CiSpecError};
use gitiverse_cob::CobError;
use gitiverse_core::{IdParseError, ProtocolError, RepoError, SigRefsError};
use gitiverse_git::GitError;
use gitiverse_git::canonical::CanonicalError;
use thiserror::Error;
use wire_mesh_core::domain::mint::MintError;
use wire_mesh_core::domain::revocation::RevocationError;
use wire_mesh_core::ports::CoreError;
use wire_mesh_wire::DecodeError;

/// Unified error type returned by `gitiverse-node` operations.
#[derive(Debug, Error)]
pub enum NodeError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialisation error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML serialisation error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("wire-mesh error: {0}")]
    Core(#[from] CoreError),
    #[error("wire decode error: {0}")]
    Wire(#[from] DecodeError),
    #[error("capability mint error: {0}")]
    Mint(#[from] MintError),
    #[error("revocation error: {0}")]
    Revocation(#[from] RevocationError),
    #[error("identifier parse error: {0}")]
    Id(#[from] IdParseError),
    #[error("repository error: {0}")]
    Repo(#[from] RepoError),
    #[error("signed refs error: {0}")]
    SigRefs(#[from] SigRefsError),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("Git error: {0}")]
    Git(#[from] GitError),
    #[error("canonical serialisation error: {0}")]
    Canonical(#[from] CanonicalError),
    #[error("COB error: {0}")]
    Cob(#[from] CobError),
    #[error("CI specification error: {0}")]
    CiSpec(#[from] CiSpecError),
    #[error("CI attestation error: {0}")]
    Attestation(#[from] AttestationError),
    #[error("CI runner error: {0}")]
    Runner(#[from] RunnerError),
    #[error("repository {0} not found")]
    RepoNotFound(String),
    #[error("access denied: {0}")]
    AccessDenied(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid request: {0}")]
    InvalidInput(String),
    #[error("IPC error: {0}")]
    Ipc(String),
    #[error("merge blocked: {0}")]
    MergeBlocked(String),
    #[error("sync failed: {0}")]
    Sync(String),
}
