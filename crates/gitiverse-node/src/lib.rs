#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Peer-to-peer daemon, wire-mesh transport/sync runtime, capability enforcement, and Unix socket IPC for `gitiverse`.

pub mod config;
pub mod daemon;
pub mod error;
pub mod identity;
pub mod ipc;
pub mod repo_store;
pub mod sync;

pub use config::{
    CiConfig, DEFAULT_LISTEN_ADDR, DEFAULT_SOCKET_NAME, GITIVERSE_HOME_ENV, LanConfig,
    MailboxLimitsConfig, NodeConfig, resolve_data_dir,
};
pub use daemon::{DaemonHandle, NodeDaemon};
pub use error::NodeError;
pub use identity::{
    PeerDirectoryStore, PeerRecord, PersistentIdentity, StoredTokenRecord, TokenStore,
    load_revocation_store, open_fs_storage, storage_dir,
};
pub use ipc::{
    CheckRunSummary, DaemonStatus, IdentitySummary, IpcPayload, IpcRequest, IpcResponse,
    RefUpdateWire, bind_and_serve_ipc, execute_ipc_request, send_request, send_request_home,
};
pub use repo_store::{CachedRepoInfo, EffectiveRepoState, RepoStore};
pub use sync::{
    MailboxEntry, ManagedHubSession, ManagedPeerSession, NodeRuntime, PeerRoute, parse_peer_address,
};
