#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Content-addressed Git-backed DAG CRDTs (`dag`, `governance`, `issue`, `patch`) with Strong Eventual Consistency.

pub mod dag;
pub mod governance;
pub mod issue;
pub mod patch;

pub use dag::{CobError, Dag, DagOp, OpId, cob_ref_name, load_dag_from_git, save_dag_to_git};
pub use governance::{GovernanceAction, GovernanceState};
pub use issue::{IssueAction, IssueComment, IssueState, IssueStatus};
pub use patch::{
    PatchAction, PatchReviewComment, PatchReviewVerdict, PatchRevision, PatchState, PatchStatus,
    VerdictKind,
};
