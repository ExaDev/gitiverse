#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Core domain types, repository manifests, signed ref snapshots, capability policy evaluation, and canonical CBOR management protocol definitions for `gitiverse`.

pub mod ids;
pub mod invite;
pub mod policy;
pub mod protocol;
pub mod repo;
pub mod sigrefs;

pub use ids::{
    ActorId, CAP_CI, CAP_MAINTAIN, CAP_READ, CAP_WRITE, DOMAIN_ID, IdParseError, RepoId,
};
pub use invite::{
    DEFAULT_HTTPS_LAUNCHER_BASE, INVITE_LINK_VERSION, INVITE_SCHEME_PREFIX, InviteError,
    InvitePayload, decode_base64url, encode_base64url,
};
pub use policy::{
    AccessContext, AccessDecision, AccessDenial, AccessGrant, RepoAction, evaluate_access,
    repo_scope, scope_matches_repo, verb_satisfies, wildcard_repo_scope,
};
pub use protocol::{
    GitiverseRequest, GitiverseResponse, PROTOCOL_VERSION, ProtocolError, RefUpdate,
    VERB_CHECKS_ATTEST, VERB_CHECKS_LIST, VERB_COB_SYNC, VERB_INVITE_REDEEM, VERB_PACK_FETCH,
    VERB_PACK_PUSH, VERB_REFS_LIST, VERB_REFS_UPDATE, VERB_REPO_INFO, VERB_SYNC_ACK,
    required_action_for_verb,
};
pub use repo::{MergePolicy, RepoError, RepoManifest, RepoVisibility, derive_repo_id};
pub use sigrefs::{SigRefsError, SignedRefMap, SignedRefTracker, SignedRefs};
