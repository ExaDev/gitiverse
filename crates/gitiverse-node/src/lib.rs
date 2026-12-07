#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Peer-to-peer daemon, wire-mesh transport/sync runtime, capability enforcement, and Unix socket IPC for `gitiverse`.

pub mod config;
pub mod daemon;
pub mod error;
pub mod identity;
pub mod ipc;
pub mod repo_store;
pub mod sync;
pub mod tailscale;
pub mod web;

pub use config::{
    CiConfig, DEFAULT_INTERACTIVE_LISTEN_ADDR, DEFAULT_LISTEN_ADDR, DEFAULT_PUBLIC_HUB,
    DEFAULT_SOCKET_NAME, DEFAULT_WEB_LISTEN_ADDR, GITIVERSE_HOME_ENV, LanConfig,
    MailboxLimitsConfig, NodeConfig, TailscaleConfig, is_loopback_hub, normalize_hub_url,
    resolve_data_dir,
};
pub use daemon::{DaemonHandle, EphemeralHandle, EphemeralOptions, NodeDaemon};
pub use error::NodeError;
pub use identity::{
    InviteRecord, InviteStore, PeerDirectoryStore, PeerRecord, PersistentIdentity,
    StoredTokenRecord, TokenStore, load_revocation_store, open_fs_storage, storage_dir,
};
pub use ipc::{
    CheckRunSummary, DaemonStatus, IdentitySummary, IpcPayload, IpcRequest, IpcResponse,
    RefUpdateWire, bind_and_serve_ipc, execute_ipc_request, send_request, send_request_home,
};
pub use repo_store::{CachedRepoInfo, EffectiveRepoState, RepoStore};
pub use sync::{
    InviteCreateResult, InviteRedeemResult, MailboxEntry, ManagedHubSession, ManagedPeerSession,
    NodeEvent, NodeRuntime, PeerRoute, WrappedRecipientKey, extract_dialable_advert_addresses,
    filter_hub_advert_addresses, filter_unspecified_addresses, parse_peer_address,
};
pub use tailscale::{
    CliTailscaleProvider, TailscalePeer, TailscaleProvider, TailscaleSnapshot,
    is_tailscale_address, parse_tailscale_status_json,
};
pub use web::start_web_server;
