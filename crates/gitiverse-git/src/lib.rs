#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Git repository storage, packfile streaming/quarantine ingest, canonical CBOR/JSON serialisation, and ancestry/mergeability helpers.

pub mod canonical;
pub mod diff;
pub mod pack;
pub mod store;

pub use canonical::{
    canonical_json_bytes, from_canonical_cbor, sha256_digest, sha256_hex, to_canonical_cbor,
};
pub use diff::{
    DiffFileStat, DiffSummary, MergeCheckResult, check_mergeable, diff_summary, is_ancestor,
};
pub use pack::{RefUpdateSpec, build_pack, quarantine_index_pack, quarantine_ingest};
pub use store::{
    CliGitStore, GitError, GitObject, GitObjectKind, GitStore, Oid, validate_ref_name,
};
