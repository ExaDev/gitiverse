#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Declarative CI specifications, cryptographically signed check attestations, merge-gate enforcement, and sandboxed execution runners.

pub mod attestation;
pub mod runner;
pub mod spec;

pub use attestation::{
    AttestationError, CheckAttestation, CheckStatus, MergeGateDecision, evaluate_merge_gate,
};
pub use runner::{
    ContainerSandbox, LocalProcessAllowlist, LocalProcessSandbox, RunOutput, RunRequest,
    SandboxRunner,
};
pub use spec::{CiSpec, CiSpecError, JobSpec, StepSpec};
