use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::{Future, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::Poll;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use gitiverse_ci::CheckAttestation;
use gitiverse_cob::{Dag, DagOp, GovernanceAction, GovernanceState};
use gitiverse_core::{
    ActorId, CAP_CI, CAP_MAINTAIN, CAP_READ, CAP_WRITE, DEFAULT_HTTPS_LAUNCHER_BASE, DOMAIN_ID,
    GitiverseRequest, GitiverseResponse, INVITE_LINK_VERSION, InvitePayload, PROTOCOL_VERSION,
    RefUpdate, RepoAction, RepoId, RepoManifest, RepoVisibility, SignedRefMap, evaluate_access,
    repo_scope, scope_matches_repo,
};
use gitiverse_git::{GitStore, Oid, RefUpdateSpec};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock, broadcast, oneshot, watch};
use wire_mesh_core::adapters::{FsStorage, NodeIdentity, SystemClock, TlsTransport, WsTransport};
use wire_mesh_core::domain::BulkSource;
use wire_mesh_core::domain::bulk::{
    BulkConnection, BulkOfferDecision, BulkOpenOptions, BulkReceiveResult, BulkReceiver,
    BulkSendStatus, BulkSender, BulkSenderOptions, RelayedManageSender, SessionBulkLink,
    SliceBulkSource, StoredTransferSource, TransferId, bulk_ack_seq_key, bulk_chunk_key,
    bulk_opener_key, bulk_window_key, random_transfer_id, transfer_id_hex,
};
use wire_mesh_core::domain::capability_grant::{
    CAPABILITY_GRANT_VERB, CapabilityGrantCallback, CapabilityGrantHandler,
    CapabilityGrantHandlerOptions, send_capability_grant, send_capability_grant_via,
};
use wire_mesh_core::domain::capability_request::{
    CapabilityGrantDecision, CapabilityRequestCallback, CapabilityRequestHandler,
    CapabilityRequestHandlerOptions, request_capability, request_capability_via,
};
use wire_mesh_core::domain::data_sync::{
    DataEntriesOutcome, append_own_entry, handle_data_entries, handle_data_have,
    handle_data_request, head_seq_for, read_entries,
};
use wire_mesh_core::domain::mint::{
    MintCapabilityToken, mint_capability_token, mint_revocation_entry,
};
use wire_mesh_core::domain::path_trace::ManageRequestSender;
use wire_mesh_core::domain::relay_channels::{RelayChannels, RelayOptions};
use wire_mesh_core::domain::relay_client::RelayClient;
use wire_mesh_core::domain::revocation::RevocationStore;
use wire_mesh_core::domain::session::{
    BulkFrame, DataFrame, GossipConfig, HANDSHAKE_TIMEOUT, HandlerRegistry, IncomingManageRequest,
    ManageRequestHandler, Session, SessionEvent, SessionOptions,
};
use wire_mesh_core::domain::tokens::{TokenVerdict, verify_capability_token};
use wire_mesh_core::ports::{Clock, Connection, CoreError, Identity, KeyValueStorage, Transport};
use wire_mesh_wire::data::{DataHaveFrame, DataRequestFrame};
use wire_mesh_wire::identity::{DeviceId, IdentityKey};
use wire_mesh_wire::management::{
    ManageCommand, ManageError, ManageOk, ManageOutcome, ManageParams,
};
use wire_mesh_wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_wire::transport::PeerAdvert;
use wire_mesh_wire::value::{CanonicalMap, CborValue};
use wire_mesh_wire::{decode_exact, to_vec};
use zeroize::Zeroizing;

use crate::config::{
    DEFAULT_PUBLIC_HUB, DEFAULT_WEB_LISTEN_ADDR, NodeConfig, extract_host_and_port,
    is_loopback_hub, normalize_hub_url,
};
use crate::error::NodeError;
use crate::identity::{
    InviteRecord, InviteStore, PeerDirectoryStore, PersistentIdentity, TokenStore,
    load_revocation_store, open_fs_storage,
};
use crate::repo_store::{CachedRepoInfo, EffectiveRepoState, RepoStore};
use crate::tailscale::is_tailscale_address;

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const RELAY_LIVENESS_TIMEOUT: Duration = Duration::from_secs(5);
const AUTO_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const AUTO_DIAL_FAILURE_COOLDOWN: Duration = Duration::from_secs(15);
const DEFAULT_BULK_WINDOW: u64 = 512 * 1024;
const BULK_CONTENT_PUSH: &str = "application/x-gitiverse-push";
const BULK_CONTENT_FETCH: &str = "application/x-gitiverse-fetch";
const VERB_PACK_PUSH_BULK: &str = "pack.push-bulk";
const VERB_PACK_FETCH_BULK: &str = "pack.fetch-bulk";

/// Shared relayed hub session link and per-peer `BulkConnection` cache.
pub type RelayedBulkState = (
    Arc<OnceLock<Arc<Session>>>,
    Arc<AsyncMutex<HashMap<DeviceId, BulkConnection>>>,
);

/// Per-recipient wrapped AES-256 content-encryption key for an encrypted private `HubMailbox` update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedRecipientKey {
    pub recipient: ActorId,
    pub nonce_hex: String,
    pub wrapped_cek_hex: String,
}

/// Store-and-forward replication entry published to `core/data` logs and `HubMailbox`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MailboxEntry {
    RepoSnapshot {
        manifest_cbor_hex: String,
        signed_refs_cbor_hex: Option<String>,
        pack_bytes_hex: String,
    },
    CobOps {
        repo_id: RepoId,
        kind: String,
        object_id: String,
        ops_json: Vec<Vec<u8>>,
    },
    Attestation {
        attestation_cbor_hex: String,
    },
    Revocation {
        entry_cbor_hex: String,
    },
    EncryptedRepoBundle {
        invite_id_hex: String,
        nonce_hex: String,
        ciphertext_hex: String,
    },
    EncryptedPrivateUpdate {
        sender: ActorId,
        ephemeral_alg: i64,
        ephemeral_pub_hex: String,
        recipients: Vec<WrappedRecipientKey>,
        nonce_hex: String,
        ciphertext_hex: String,
    },
}

/// Newly created magic-link invite metadata and rendered URLs returned by `NodeRuntime::create_invite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCreateResult {
    pub record: InviteRecord,
    pub payload_fragment: String,
    pub uri: String,
    pub local_web_url: String,
    pub https_launcher_url: String,
}

/// Outcome of redeeming a magic-link invitation and syncing the target repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRedeemResult {
    pub repo: EffectiveRepoState,
    pub capability: String,
    pub peer_actor: ActorId,
    pub redeemed_via: String,
}

/// Asynchronous peer and transfer lifecycle events emitted by [`NodeRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    InviteRedeemed {
        repo_id: RepoId,
        invite_id_hex: String,
        peer: ActorId,
        uses: u32,
        max_uses: u32,
    },
    PackSent {
        repo_id: RepoId,
        peer: ActorId,
    },
    CobSynced {
        repo_id: RepoId,
        kind: String,
        peer: Option<ActorId>,
    },
    ChecksListed {
        repo_id: RepoId,
        commit_oid: String,
        peer: Option<ActorId>,
    },
    SyncAck {
        repo_id: RepoId,
        invite_id_hex: Option<String>,
        peer: Option<ActorId>,
    },
}

struct OutboundTransferGuard {
    runtime: Arc<NodeRuntime>,
}

impl Drop for OutboundTransferGuard {
    fn drop(&mut self) {
        self.runtime
            .active_outbound_transfers
            .fetch_sub(1, Ordering::AcqRel);
        self.runtime.transfer_notify.notify_waiters();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedCobOps {
    kind: String,
    object_id: String,
    ops_json: Vec<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct SealedPrivateRepoBundle {
    manifest_cbor_hex: String,
    signed_refs_cbor_hex: Option<String>,
    pack_bytes_hex: String,
    cob_ops: Vec<SealedCobOps>,
    parent_token_cbor_hex: String,
    ephemeral_es256_secret_hex: String,
}

#[derive(Serialize, Deserialize)]
struct SealedPrivateUpdate {
    repo_id: RepoId,
    signed_refs_cbor_hex: Option<String>,
    pack_bytes_hex: String,
    cob_ops: Vec<SealedCobOps>,
    #[serde(default)]
    known_peers: Vec<ActorId>,
}

/// Active direct peer session and its bulk-transfer link state.
pub struct ManagedPeerSession {
    pub peer: ActorId,
    pub address: Option<String>,
    pub session: Arc<Session>,
    pub bulk_conn: BulkConnection,
    pub active_senders: Arc<StdMutex<Vec<BulkSender>>>,
    closed: AtomicBool,
}

impl ManagedPeerSession {
    /// Returns `true` once the session has emitted `SessionEvent::Disconnected`.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

/// Active hub session carrying both `HubMailbox` `core/data` and end-to-end encrypted relayed pairings.
pub struct ManagedHubSession {
    pub address: String,
    pub session: Arc<Session>,
    pub relayed_bulk_conns: Arc<AsyncMutex<HashMap<DeviceId, BulkConnection>>>,
    pub active_senders: Arc<StdMutex<Vec<BulkSender>>>,
    pub mailbox_notify: Arc<Notify>,
    pub mailbox_confirm: Arc<StdMutex<HashMap<DeviceId, u64>>>,
    mailbox_reply_epochs: StdMutex<HashMap<DeviceId, u64>>,
    pub data_lock: AsyncMutex<()>,
    disconnected_tx: watch::Sender<bool>,
    disconnected_rx: watch::Receiver<bool>,
}

impl ManagedHubSession {
    async fn bulk_conn_for(&self, peer: DeviceId) -> BulkConnection {
        bulk_conn_in_map(&self.relayed_bulk_conns, &self.session, peer).await
    }

    fn reply_epoch(&self, peer: &DeviceId) -> u64 {
        *self
            .mailbox_reply_epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer)
            .unwrap_or(&0)
    }

    fn bump_reply_epoch(&self, peer: &DeviceId) {
        let mut map = self
            .mailbox_reply_epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let next = map.get(peer).copied().unwrap_or(0).saturating_add(1);
        map.insert(*peer, next);
    }

    /// Waits until this hub session emits `SessionEvent::Disconnected`.
    pub async fn wait_disconnected(&self) {
        let mut rx = self.disconnected_rx.clone();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

async fn bulk_conn_in_map(
    map_lock: &AsyncMutex<HashMap<DeviceId, BulkConnection>>,
    session: &Arc<Session>,
    peer: DeviceId,
) -> BulkConnection {
    let mut map = map_lock.lock().await;
    map.entry(peer)
        .or_insert_with(|| {
            BulkConnection::from_link(Arc::new(SessionBulkLink::with_session(
                Arc::clone(session),
                Some(peer),
            )))
        })
        .clone()
}

/// Route to reach a peer either directly or via a connected relay hub.
#[derive(Clone)]
pub enum PeerRoute {
    Direct(Arc<ManagedPeerSession>),
    Relayed {
        hub: Arc<ManagedHubSession>,
        target: ActorId,
    },
}

struct PendingFetchOffer {
    expected_opener: DeviceId,
    completion_tx: oneshot::Sender<BulkReceiveResult>,
}

#[derive(Debug, Clone, Copy, Default)]
struct AutoDialState {
    in_flight: bool,
    cooldown_until: Option<tokio::time::Instant>,
}

/// Shared runtime coordinating storage, cryptography, transports, replication, capability enforcement, and sync.
pub struct NodeRuntime {
    pub config: RwLock<NodeConfig>,
    pub identity: PersistentIdentity,
    pub clock: Arc<dyn Clock>,
    pub storage: Arc<FsStorage>,
    pub peers: PeerDirectoryStore,
    pub tokens: TokenStore,
    pub invites: InviteStore,
    pub revocations: Arc<RevocationStore>,
    pub repos: Arc<RepoStore>,
    pub bulk_receiver: BulkReceiver,
    pub direct_sessions: RwLock<Vec<Arc<ManagedPeerSession>>>,
    pub hub_sessions: RwLock<Vec<Arc<ManagedHubSession>>>,
    pub listen_addrs: RwLock<Vec<String>>,
    pub web_listen_addr: RwLock<Option<String>>,
    pub sync_notify: Arc<Notify>,
    auto_dial_attempts: StdMutex<HashMap<DeviceId, AutoDialState>>,
    pending_fetch_offers: StdMutex<HashMap<TransferId, PendingFetchOffer>>,
    completed_push_bulks: StdMutex<HashMap<TransferId, BulkReceiveResult>>,
    push_bulk_waiters: StdMutex<HashMap<TransferId, oneshot::Sender<BulkReceiveResult>>>,
    applied_mailbox_repos: StdMutex<BTreeSet<(DeviceId, RepoId)>>,
    data_log_lock: AsyncMutex<()>,
    events_tx: broadcast::Sender<NodeEvent>,
    active_outbound_transfers: AtomicUsize,
    transfer_notify: Arc<Notify>,
    invite_receipts: StdMutex<HashMap<String, BTreeSet<ActorId>>>,
}

impl NodeRuntime {
    /// Opens or initialises all durable stores and returns an `Arc<NodeRuntime>`.
    pub async fn open(config: NodeConfig) -> Result<Arc<Self>, NodeError> {
        std::fs::create_dir_all(&config.data_dir)?;
        let identity = PersistentIdentity::load_or_generate(&config.data_dir)?;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let storage = open_fs_storage(&config.data_dir);
        let storage_dyn: Arc<dyn KeyValueStorage> =
            Arc::clone(&storage) as Arc<dyn KeyValueStorage>;
        let peers = PeerDirectoryStore::new(Arc::clone(&storage_dyn));
        let tokens = TokenStore::new(Arc::clone(&storage_dyn));
        let invites = InviteStore::new(Arc::clone(&storage_dyn));
        let revocations =
            load_revocation_store(Arc::clone(&storage_dyn), &*identity.node_identity()).await?;
        let repos = Arc::new(
            RepoStore::load(
                config.data_dir.clone(),
                Arc::clone(&storage_dyn),
                identity.identity_port(),
                Arc::clone(&clock),
            )
            .await?,
        );
        let bulk_receiver = BulkReceiver::new(storage_dyn);

        let (events_tx, _) = broadcast::channel(256);

        Ok(Arc::new(Self {
            config: RwLock::new(config),
            identity,
            clock,
            storage,
            peers,
            tokens,
            invites,
            revocations,
            repos,
            bulk_receiver,
            direct_sessions: RwLock::new(Vec::new()),
            hub_sessions: RwLock::new(Vec::new()),
            listen_addrs: RwLock::new(Vec::new()),
            web_listen_addr: RwLock::new(None),
            sync_notify: Arc::new(Notify::new()),
            auto_dial_attempts: StdMutex::new(HashMap::new()),
            pending_fetch_offers: StdMutex::new(HashMap::new()),
            completed_push_bulks: StdMutex::new(HashMap::new()),
            push_bulk_waiters: StdMutex::new(HashMap::new()),
            applied_mailbox_repos: StdMutex::new(BTreeSet::new()),
            data_log_lock: AsyncMutex::new(()),
            events_tx,
            active_outbound_transfers: AtomicUsize::new(0),
            transfer_notify: Arc::new(Notify::new()),
            invite_receipts: StdMutex::new(HashMap::new()),
        }))
    }

    fn mailbox_applied_repo(&self, peer: &ActorId, repo_id: &RepoId) -> bool {
        self.applied_mailbox_repos
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(*peer.as_device_id(), *repo_id))
    }

    #[must_use]
    pub fn actor_id(&self) -> ActorId {
        self.identity.actor_id()
    }

    /// Wakes the background sync loop to pull updates across known repository peers and mailboxes.
    pub fn trigger_background_sync(&self) {
        self.sync_notify.notify_one();
    }

    fn emit_event(&self, event: NodeEvent) {
        let _ = self.events_tx.send(event);
    }

    /// Subscribes to peer, pack transfer, and sync acknowledgement lifecycle events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<NodeEvent> {
        self.events_tx.subscribe()
    }

    /// Returns the number of currently running outbound bulk pack transfers.
    pub fn active_outbound_transfers(&self) -> usize {
        self.active_outbound_transfers.load(Ordering::Acquire)
    }

    /// Waits up to `timeout` for all currently running outbound bulk transfers to finish.
    pub async fn wait_for_outbound_transfers(&self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.transfer_notify.notified();
            if self.active_outbound_transfers() == 0 {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
                break;
            }
        }
    }

    fn record_invite_receipt(&self, invite_id_hex: &str, actor: ActorId) {
        let mut receipts = self
            .invite_receipts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ = receipts
            .entry(invite_id_hex.to_owned())
            .or_default()
            .insert(actor);
    }

    /// Returns peers that have acknowledged completing sync for `invite_id_hex` during this runtime.
    pub fn invite_received_by(&self, invite_id_hex: &str) -> Vec<ActorId> {
        let receipts = self
            .invite_receipts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        receipts
            .get(invite_id_hex)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Ensures an active route exists for `target`, dialling persisted peer addresses and awaiting hub adverts when needed.
    pub async fn ensure_route_for_peer(self: &Arc<Self>, target: &ActorId) -> Option<PeerRoute> {
        if let Some(route) = self.resolve_route(target).await {
            return Some(route);
        }
        if let Ok(Some(rec)) = self.peers.get(target).await {
            for addr in rec.addresses {
                if addr.trim().is_empty() {
                    continue;
                }
                if matches!(
                    tokio::time::timeout(
                        AUTO_DIAL_TIMEOUT,
                        self.connect_peer(&addr, Some(*target)),
                    )
                    .await,
                    Ok(Ok(_))
                ) && let Some(route) = self.resolve_route(target).await
                {
                    return Some(route);
                }
            }
        }
        if !self.hub_sessions.read().await.is_empty() {
            for _ in 0..30 {
                if let Some(route) = self.resolve_route(target).await {
                    return Some(route);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        self.resolve_route(target).await
    }

    /// Concurrently dials persisted direct addresses for known collaborators on `repo_id` (capped at 3 seconds).
    pub async fn dial_known_peers_for_repo(self: &Arc<Self>, repo_id: &RepoId) {
        let own_actor = self.actor_id();
        let mut targets = self.collect_repo_peer_targets(repo_id).await;
        if targets.is_empty()
            && let Ok(known) = self.peers.list().await
        {
            targets = known
                .into_iter()
                .map(|p| p.actor_id)
                .filter(|id| *id != own_actor)
                .collect();
        }
        let mut set = tokio::task::JoinSet::new();
        for &target in &targets {
            if self.resolve_route(&target).await.is_some() {
                continue;
            }
            let Ok(Some(rec)) = self.peers.get(&target).await else {
                continue;
            };
            if rec.addresses.is_empty() {
                continue;
            }
            let rt = Arc::clone(self);
            set.spawn(async move {
                for addr in rec.addresses {
                    if addr.trim().is_empty() {
                        continue;
                    }
                    if matches!(
                        tokio::time::timeout(
                            AUTO_DIAL_TIMEOUT,
                            rt.connect_peer(&addr, Some(target)),
                        )
                        .await,
                        Ok(Ok(_))
                    ) {
                        break;
                    }
                }
            });
        }
        if !set.is_empty() {
            let _ = tokio::time::timeout(Duration::from_secs(3), async {
                while set.join_next().await.is_some() {}
            })
            .await;
        }
        // When only upstream hubs are available, wait briefly for directory gossip to populate peer routes.
        if !targets.is_empty() && !self.hub_sessions.read().await.is_empty() {
            for _ in 0..30 {
                let mut resolved = false;
                for &t in &targets {
                    if self.resolve_route(&t).await.is_some() {
                        resolved = true;
                        break;
                    }
                }
                if resolved {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }

    /// Builds a [`HandlerRegistry`] bound to `direct_bulk_conn` (and optional relayed link state for hub sessions).
    pub fn build_registry(
        self: &Arc<Self>,
        fallback_peer: Option<DeviceId>,
        direct_bulk_conn: Option<BulkConnection>,
        active_senders: Arc<StdMutex<Vec<BulkSender>>>,
        relayed_bulk: Option<RelayedBulkState>,
    ) -> HandlerRegistry {
        let mut registry = HandlerRegistry::new();
        for cap in [CAP_READ, CAP_WRITE, CAP_MAINTAIN, CAP_CI] {
            let cap_handler = self.build_capability_router(cap, fallback_peer);
            registry = registry.register(cap, cap_handler);
        }

        let bulk_write_handler = Arc::new(GitiverseBulkWriteHandler {
            runtime: Arc::clone(self),
            fallback_peer,
            direct_bulk_conn,
            relayed_bulk,
        });
        registry = registry.register(
            wire_mesh_core::domain::bulk::BULK_WRITE_CAPABILITY,
            bulk_write_handler,
        );
        let _ = active_senders;
        registry
    }

    fn build_capability_router(
        self: &Arc<Self>,
        capability: &str,
        fallback_peer: Option<DeviceId>,
    ) -> Arc<dyn ManageRequestHandler> {
        let rt_for_grant = Arc::clone(self);
        let on_grant: CapabilityGrantCallback = Arc::new(move |event| {
            let rt = Arc::clone(&rt_for_grant);
            tokio::spawn(async move {
                let _ = rt
                    .tokens
                    .verify_and_store(
                        &event.granted_token,
                        &*rt.identity.node_identity(),
                        &*rt.clock,
                        &*rt.revocations,
                    )
                    .await;
            });
        });

        let grant_handler = CapabilityGrantHandler::new(CapabilityGrantHandlerOptions {
            capability: capability.to_owned(),
            identity: self.identity.identity_port(),
            clock: Arc::clone(&self.clock),
            revocation: Arc::clone(&self.revocations)
                as Arc<dyn wire_mesh_core::domain::revocation::RevocationCheck>,
            granter_device: fallback_peer.unwrap_or_else(|| self.identity.device_id()),
            on_grant,
        });

        let rt_for_req = Arc::clone(self);
        let req_cap = capability.to_owned();
        let on_request: CapabilityRequestCallback = Arc::new(move |event| {
            let rt = Arc::clone(&rt_for_req);
            let cap = req_cap.clone();
            tokio::spawn(async move {
                let auto = rt.config.read().await.auto_approve_capability_requests;
                if auto && cap == CAP_READ {
                    let expires = rt.clock.now_unix_ms().saturating_add(3_600_000);
                    let _ = event.decide(CapabilityGrantDecision::Accept {
                        capability: cap,
                        expires,
                        delegations_remaining: Some(0),
                        extra: wire_mesh_wire::Extra::new(),
                    });
                } else {
                    let _ = event.decide(CapabilityGrantDecision::Reject {
                        reason: Some("capability requests require maintainer approval".to_owned()),
                    });
                }
            });
        });

        let request_handler = CapabilityRequestHandler::new(CapabilityRequestHandlerOptions {
            capability: capability.to_owned(),
            identity: self.identity.identity_port(),
            clock: Arc::clone(&self.clock),
            revocation: Some(Arc::clone(&self.revocations)
                as Arc<dyn wire_mesh_core::domain::revocation::RevocationCheck>),
            require_request_token: false,
            bearer_device: fallback_peer.unwrap_or_else(|| self.identity.device_id()),
            timeout: Duration::from_secs(5),
            on_request,
        });

        Arc::new(GitiverseCapabilityRouter {
            runtime: Arc::clone(self),
            fallback_peer,
            grant_handler,
            request_handler: request_handler.ok(),
        })
    }

    /// Evaluates repository access for an inbound `ManageRequest` against `RepoVisibility`, `RevocationStore`, authorities, scope, and verb.
    pub async fn authorise_repo_action(
        &self,
        repo_id: RepoId,
        action: RepoAction,
        caller: Option<DeviceId>,
        token: Option<&CoseSign1>,
    ) -> Result<(), ManageOutcome> {
        let state = match self.repos.effective_state(&repo_id).await {
            Ok(st) => st,
            Err(NodeError::RepoNotFound(msg)) => {
                return Err(ManageOutcome::Error(ManageError {
                    code: "not_found".to_owned(),
                    message: Some(msg),
                }));
            }
            Err(err) => {
                return Err(ManageOutcome::Error(ManageError {
                    code: "internal".to_owned(),
                    message: Some(err.to_string()),
                }));
            }
        };
        let authorities = state.authorities();
        let ctx = gitiverse_core::AccessContext {
            repo_id,
            visibility: state.visibility,
            authorities: &authorities,
            identity: &*self.identity.node_identity(),
            clock: &*self.clock,
            revocations: &*self.revocations,
        };
        let caller_actor = caller.map(ActorId);
        match evaluate_access(&ctx, action, caller_actor, token).await {
            gitiverse_core::AccessDecision::Allow(_) => Ok(()),
            gitiverse_core::AccessDecision::Deny(denial) => {
                let (code, msg) = match &denial {
                    gitiverse_core::AccessDenial::MissingToken => {
                        ("token_required", "missing capability token".to_owned())
                    }
                    gitiverse_core::AccessDenial::TokenRejected(rej) => {
                        (rej.reason_code(), format!("token rejected: {rej:?}"))
                    }
                    gitiverse_core::AccessDenial::UntrustedRootIssuer(actor) => (
                        "denied",
                        format!("untrusted capability root issuer {actor}"),
                    ),
                    gitiverse_core::AccessDenial::WrongScope => (
                        "scope_mismatch",
                        "token scope does not match repo".to_owned(),
                    ),
                    gitiverse_core::AccessDenial::InsufficientCapability {
                        required,
                        presented,
                    } => (
                        "denied",
                        format!("capability {presented} does not satisfy {required}"),
                    ),
                };
                Err(ManageOutcome::Error(ManageError {
                    code: code.to_owned(),
                    message: Some(msg),
                }))
            }
        }
    }

    /// Handles an inbound `Gitiverse` manage command (including `GitiverseRequest` variants and bulk pack coordination).
    pub async fn handle_gitiverse_command(
        self: &Arc<Self>,
        request: IncomingManageRequest,
        fallback_peer: Option<DeviceId>,
    ) -> ManageOutcome {
        let caller = request.from_device.or(fallback_peer);
        let inner_verb = request.command.params.command_verb().to_owned();

        if inner_verb == VERB_PACK_PUSH_BULK {
            return self.handle_pack_push_bulk(&request, caller).await;
        }
        if inner_verb == VERB_PACK_FETCH_BULK {
            return self.handle_pack_fetch_bulk(&request, caller).await;
        }

        let parsed = match GitiverseRequest::from_manage_command(&request.command) {
            Ok(req) => req,
            Err(err) => {
                return ManageOutcome::Error(ManageError {
                    code: "malformed".to_owned(),
                    message: Some(err.to_string()),
                });
            }
        };

        if let GitiverseRequest::InviteRedeem {
            repo_id,
            invite_code,
        } = parsed
        {
            let Some(caller_dev) = caller else {
                return error_outcome("unauthorized", "missing authenticated caller identity");
            };
            let caller_actor = ActorId(caller_dev);
            let state = match self.repos.effective_state(&repo_id).await {
                Ok(st) => st,
                Err(NodeError::RepoNotFound(msg)) => return error_outcome("not_found", &msg),
                Err(err) => return error_outcome("internal", &err.to_string()),
            };
            let code_arr: [u8; 16] = match invite_code.as_slice().try_into() {
                Ok(arr) => arr,
                Err(_) => return error_outcome("denied", "invalid invite code length"),
            };
            let invite_id_hex = InvitePayload::invite_id_hex_for_code(&code_arr);
            let is_authority = state.authorities().contains(&self.actor_id());
            if !is_authority {
                let existing = match self.invites.get(&invite_id_hex).await {
                    Ok(Some(rec)) => rec,
                    Ok(None) => return error_outcome("denied", "invalid or unknown invite"),
                    Err(err) => return error_outcome("internal", &err.to_string()),
                };
                let needed_hops = existing
                    .delegations_remaining
                    .unwrap_or(0)
                    .saturating_add(1);
                let has_delegable = self
                    .tokens
                    .find_delegable_for_repo(
                        &repo_id,
                        &existing.capability,
                        self.actor_id(),
                        needed_hops,
                        &*self.identity.node_identity(),
                        &*self.clock,
                        &*self.revocations,
                    )
                    .await
                    .ok()
                    .flatten()
                    .is_some();
                if !has_delegable {
                    return error_outcome(
                        "denied",
                        "local node is neither a repository authority nor holds a delegable token",
                    );
                }
            }
            let record = match self
                .invites
                .redeem(
                    repo_id,
                    &invite_code,
                    caller_actor,
                    self.clock.now_unix_ms(),
                )
                .await
            {
                Ok(rec) => rec,
                Err(NodeError::AccessDenied(msg)) => return error_outcome("denied", &msg),
                Err(NodeError::NotFound(msg)) => return error_outcome("not_found", &msg),
                Err(err) => return error_outcome("internal", &err.to_string()),
            };
            let child_delegations = Some(record.delegations_remaining.unwrap_or(0));
            let (token_id, token) = match self
                .mint_repo_token(
                    repo_id,
                    caller_actor,
                    &record.capability,
                    record.token_ttl_secs,
                    child_delegations,
                )
                .await
            {
                Ok(pair) => pair,
                Err(err) => return error_outcome("internal", &err.to_string()),
            };
            let _ = self
                .invites
                .record_issued_token(&record.invite_id_hex, hex::encode(&token_id))
                .await;
            let _ = self.repos.record_repo_peer(&repo_id, caller_actor).await;
            if state.visibility == RepoVisibility::Private
                && !self.hub_sessions.read().await.is_empty()
            {
                let rt = Arc::clone(self);
                tokio::spawn(async move {
                    let _ = rt.publish_private_update_to_mailboxes(&repo_id).await;
                });
            }
            self.emit_event(NodeEvent::InviteRedeemed {
                repo_id,
                invite_id_hex: record.invite_id_hex.clone(),
                peer: caller_actor,
                uses: record.uses,
                max_uses: record.max_uses,
            });
            return ManageOutcome::Ok(
                GitiverseResponse::InviteRedeem {
                    repo_id,
                    granted_token_cbor: to_vec(&token),
                    capability: record.capability,
                }
                .to_manage_ok(),
            );
        }

        if let Err(outcome) = self
            .authorise_repo_action(
                parsed.repo_id(),
                parsed.required_action(),
                caller,
                request.token.as_ref(),
            )
            .await
        {
            return outcome;
        }
        if let Some(caller_dev) = caller {
            let actor = ActorId(caller_dev);
            if actor != self.actor_id() {
                let _ = self.repos.record_repo_peer(&parsed.repo_id(), actor).await;
            }
        }

        match self.execute_gitiverse_request(parsed, caller).await {
            Ok(resp) => ManageOutcome::Ok(resp.to_manage_ok()),
            Err(NodeError::AccessDenied(msg)) => ManageOutcome::Error(ManageError {
                code: "denied".to_owned(),
                message: Some(msg),
            }),
            Err(NodeError::RepoNotFound(msg) | NodeError::NotFound(msg)) => {
                ManageOutcome::Error(ManageError {
                    code: "not_found".to_owned(),
                    message: Some(msg),
                })
            }
            Err(err) => ManageOutcome::Error(ManageError {
                code: "internal".to_owned(),
                message: Some(err.to_string()),
            }),
        }
    }

    async fn execute_gitiverse_request(
        &self,
        req: GitiverseRequest,
        caller: Option<DeviceId>,
    ) -> Result<GitiverseResponse, NodeError> {
        match req {
            GitiverseRequest::RepoInfo { repo_id } => {
                let st = self.repos.effective_state(&repo_id).await?;
                Ok(GitiverseResponse::RepoInfo {
                    repo_id,
                    name: st.name,
                    description: st.description,
                    visibility: st.visibility,
                    founder: st.founder,
                    merge_policy: st.merge_policy,
                    maintainers: st.maintainers,
                })
            }
            GitiverseRequest::RefsList { repo_id, prefix } => {
                let refs = self.repos.list_refs(&repo_id, prefix.as_deref()).await?;
                let signed_refs = self.repos.latest_signed_refs(&repo_id).await?;
                Ok(GitiverseResponse::RefsList {
                    repo_id,
                    refs,
                    signed_refs,
                })
            }
            GitiverseRequest::RefsUpdate {
                repo_id,
                updates,
                signed_refs,
            } => {
                let specs = to_ref_update_specs(&updates)?;
                let (updated, _) = self
                    .repos
                    .ingest_pack_and_refs(&repo_id, &[], &specs, signed_refs, caller.map(ActorId))
                    .await?;
                Ok(GitiverseResponse::RefsUpdate { repo_id, updated })
            }
            GitiverseRequest::PackFetch {
                repo_id,
                wants,
                haves,
            } => {
                let pack_bytes = self.repos.build_pack(&repo_id, &wants, &haves).await?;
                let refs = self.repos.list_refs(&repo_id, None).await?;
                if let Some(dev) = caller {
                    self.emit_event(NodeEvent::PackSent {
                        repo_id,
                        peer: ActorId(dev),
                    });
                }
                Ok(GitiverseResponse::PackFetch {
                    repo_id,
                    pack_bytes,
                    refs,
                })
            }
            GitiverseRequest::PackPush {
                repo_id,
                pack_bytes,
                updates,
                signed_refs,
            } => {
                let specs = to_ref_update_specs(&updates)?;
                let accepted_refs = self
                    .ingest_remote_pack_push(
                        &repo_id,
                        &pack_bytes,
                        &specs,
                        signed_refs,
                        caller.map(ActorId),
                    )
                    .await?;
                Ok(GitiverseResponse::PackPush {
                    repo_id,
                    accepted_refs,
                })
            }
            GitiverseRequest::CobSync {
                repo_id,
                kind,
                object_id,
                have_tips,
                ops_cbor,
            } => {
                if !ops_cbor.is_empty() {
                    let _ = self
                        .repos
                        .merge_cob_ops(&repo_id, &kind, object_id.as_deref(), &ops_cbor)
                        .await?;
                }
                let (export_ops, tips) = self
                    .repos
                    .export_cob_ops(&repo_id, &kind, object_id.as_deref(), &have_tips)
                    .await?;
                self.emit_event(NodeEvent::CobSynced {
                    repo_id,
                    kind: kind.clone(),
                    peer: caller.map(ActorId),
                });
                Ok(GitiverseResponse::CobSync {
                    repo_id,
                    kind,
                    ops_cbor: export_ops,
                    tips,
                })
            }
            GitiverseRequest::ChecksList {
                repo_id,
                commit_oid,
            } => {
                let list = self.repos.list_attestations(&repo_id, &commit_oid).await?;
                let attestations_cbor = list.into_iter().map(|a| a.encode_cbor()).collect();
                self.emit_event(NodeEvent::ChecksListed {
                    repo_id,
                    commit_oid: commit_oid.clone(),
                    peer: caller.map(ActorId),
                });
                Ok(GitiverseResponse::ChecksList {
                    repo_id,
                    commit_oid,
                    attestations_cbor,
                })
            }
            GitiverseRequest::ChecksAttest {
                repo_id,
                attestation_cbor,
            } => {
                let att = CheckAttestation::decode_cbor(&attestation_cbor)?;
                if att.repo_id != repo_id {
                    return Err(NodeError::InvalidInput(
                        "attestation repo_id does not match request repo_id".to_owned(),
                    ));
                }
                if let Some(c) = caller
                    && ActorId(c) != att.runner_id
                {
                    return Err(NodeError::AccessDenied(
                        "attestation runner_id does not match authenticated caller".to_owned(),
                    ));
                }
                self.repos.admit_attestation(att).await?;
                Ok(GitiverseResponse::ChecksAttest {
                    repo_id,
                    accepted: true,
                })
            }
            GitiverseRequest::SyncAck { repo_id, invite_id } => {
                if let Some(dev) = caller {
                    let actor = ActorId(dev);
                    if let Some(ref id) = invite_id {
                        if self
                            .invites
                            .get(id)
                            .await
                            .ok()
                            .flatten()
                            .is_some_and(|r| r.repo_id == repo_id)
                        {
                            self.record_invite_receipt(id, actor);
                        }
                    } else if let Ok(all) = self.invites.list().await {
                        for rec in all {
                            if rec.repo_id == repo_id && rec.redeemed_by.contains(&actor) {
                                self.record_invite_receipt(&rec.invite_id_hex, actor);
                            }
                        }
                    }
                }
                self.emit_event(NodeEvent::SyncAck {
                    repo_id,
                    invite_id_hex: invite_id,
                    peer: caller.map(ActorId),
                });
                Ok(GitiverseResponse::SyncAck {
                    repo_id,
                    acknowledged: true,
                })
            }
            GitiverseRequest::InviteRedeem { .. } => Err(NodeError::InvalidInput(
                "invite.redeem must be handled without token pre-authorisation".to_owned(),
            )),
        }
    }

    async fn handle_pack_push_bulk(
        self: &Arc<Self>,
        request: &IncomingManageRequest,
        caller: Option<DeviceId>,
    ) -> ManageOutcome {
        let ManageParams::Json(map) = &request.command.params else {
            return error_outcome("malformed", "expected map params");
        };
        let Some(repo_id) = cbor_repo_id(map.get(&"repo-id".to_owned())) else {
            return error_outcome("malformed", "missing repo-id");
        };
        let Some(transfer_id) = cbor_transfer_id(map.get(&"transfer-id".to_owned())) else {
            return error_outcome("malformed", "missing transfer-id");
        };
        if let Err(outcome) = self
            .authorise_repo_action(repo_id, RepoAction::Write, caller, request.token.as_ref())
            .await
        {
            return outcome;
        }
        if let Some(caller_dev) = caller {
            let actor = ActorId(caller_dev);
            if actor != self.actor_id() {
                let _ = self.repos.record_repo_peer(&repo_id, actor).await;
            }
        }
        let updates = match cbor_ref_updates(map.get(&"updates".to_owned())) {
            Ok(u) => u,
            Err(msg) => return error_outcome("malformed", &msg),
        };
        let signed_refs = match map.get(&"signed-refs".to_owned()) {
            None => None,
            Some(val) => match decode_exact::<SignedRefMap>(&to_vec(val)) {
                Ok(sr) => Some(sr),
                Err(e) => return error_outcome("malformed", &e.to_string()),
            },
        };

        let result = match self.await_push_bulk_completion(transfer_id).await {
            Ok(res) => res,
            Err(msg) => return error_outcome("internal", &msg),
        };
        if !result.ok {
            return error_outcome("bad_digest", "bulk packfile SHA-256 verification failed");
        }
        let pack_bytes = match self
            .read_and_cleanup_bulk_transfer(transfer_id, result.chunk_count)
            .await
        {
            Ok(bytes) => bytes,
            Err(err) => return error_outcome("internal", &err.to_string()),
        };

        let specs = match to_ref_update_specs(&updates) {
            Ok(s) => s,
            Err(err) => return error_outcome("malformed", &err.to_string()),
        };
        match self
            .ingest_remote_pack_push(
                &repo_id,
                &pack_bytes,
                &specs,
                signed_refs,
                caller.map(ActorId),
            )
            .await
        {
            Ok(accepted_refs) => ManageOutcome::Ok(
                GitiverseResponse::PackPush {
                    repo_id,
                    accepted_refs,
                }
                .to_manage_ok(),
            ),
            Err(err) => error_outcome("denied", &err.to_string()),
        }
    }

    /// Applies an inbound peer push non-destructively via `apply_replicated_refs` when `signed_refs` is supplied.
    async fn ingest_remote_pack_push(
        &self,
        repo_id: &RepoId,
        pack_bytes: &[u8],
        specs: &[RefUpdateSpec],
        signed_refs: Option<SignedRefMap>,
        expected_signer: Option<ActorId>,
    ) -> Result<Vec<String>, NodeError> {
        let state = self.repos.effective_state(repo_id).await?;
        if let Some(sr) = signed_refs {
            if let Some(expected) = expected_signer
                && ActorId(sr.signer) != expected
                && !state.authorities().contains(&ActorId(sr.signer))
            {
                return Err(NodeError::AccessDenied(
                    "signed-refs signer does not match authenticated caller or repo authority"
                        .to_owned(),
                ));
            }
            for upd in specs {
                match (&upd.new_oid, sr.refs.get(&upd.ref_name)) {
                    (Some(new_oid), Some(sr_oid)) if new_oid.as_str() == sr_oid => {}
                    (None, None) => {}
                    _ => {
                        return Err(NodeError::AccessDenied(format!(
                            "ref update {} does not match signed-refs payload",
                            upd.ref_name
                        )));
                    }
                }
            }
            let _ = self
                .repos
                .apply_replicated_refs(repo_id, pack_bytes, sr, &*self.revocations)
                .await?;
            return Ok(specs.iter().map(|s| s.ref_name.clone()).collect());
        }
        self.repos
            .ingest_pack_and_refs(repo_id, pack_bytes, specs, None, expected_signer)
            .await
            .map(|(accepted, _)| accepted)
    }

    async fn handle_pack_fetch_bulk(
        self: &Arc<Self>,
        request: &IncomingManageRequest,
        caller: Option<DeviceId>,
    ) -> ManageOutcome {
        let ManageParams::Json(map) = &request.command.params else {
            return error_outcome("malformed", "expected map params");
        };
        let Some(repo_id) = cbor_repo_id(map.get(&"repo-id".to_owned())) else {
            return error_outcome("malformed", "missing repo-id");
        };
        let Some(transfer_id) = cbor_transfer_id(map.get(&"transfer-id".to_owned())) else {
            return error_outcome("malformed", "missing transfer-id");
        };
        let wants = cbor_text_array(map.get(&"wants".to_owned())).unwrap_or_default();
        let haves = cbor_text_array(map.get(&"haves".to_owned())).unwrap_or_default();

        if let Err(outcome) = self
            .authorise_repo_action(repo_id, RepoAction::Read, caller, request.token.as_ref())
            .await
        {
            return outcome;
        }
        if let Some(caller_dev) = caller {
            let actor = ActorId(caller_dev);
            if actor != self.actor_id() {
                let _ = self.repos.record_repo_peer(&repo_id, actor).await;
            }
        }
        let Some(target_device) = caller else {
            return error_outcome(
                "unauthorized",
                "unauthenticated peer cannot initiate bulk fetch",
            );
        };
        let pack_bytes = match self.repos.build_pack(&repo_id, &wants, &haves).await {
            Ok(bytes) => bytes,
            Err(err) => return error_outcome("internal", &err.to_string()),
        };
        let refs = match self.repos.list_refs(&repo_id, None).await {
            Ok(r) => r,
            Err(err) => return error_outcome("internal", &err.to_string()),
        };

        let is_bulk = !pack_bytes.is_empty();
        if is_bulk {
            let route = self.find_route_for_device(target_device).await;
            let Some(route) = route else {
                return error_outcome("transport", "no active route to send bulk fetch response");
            };
            self.active_outbound_transfers
                .fetch_add(1, Ordering::AcqRel);
            let guard = OutboundTransferGuard {
                runtime: Arc::clone(self),
            };
            let rt = Arc::clone(self);
            tokio::spawn(async move {
                let _guard = guard;
                let send_ok = rt
                    .send_bulk_payload(
                        &route,
                        transfer_id,
                        repo_id,
                        BULK_CONTENT_FETCH,
                        pack_bytes,
                        None,
                    )
                    .await
                    .is_ok();
                if send_ok {
                    rt.emit_event(NodeEvent::PackSent {
                        repo_id,
                        peer: ActorId(target_device),
                    });
                }
            });
        } else {
            self.emit_event(NodeEvent::PackSent {
                repo_id,
                peer: ActorId(target_device),
            });
        }

        let mut extra = CanonicalMap::new();
        let _ = extra.insert("version".to_owned(), CborValue::UInt(PROTOCOL_VERSION));
        let _ = extra.insert("bulk".to_owned(), CborValue::Bool(is_bulk));
        let mut refs_map = CanonicalMap::new();
        for (k, v) in refs {
            let _ = refs_map.insert(CborValue::Text(k), CborValue::Text(v));
        }
        let _ = extra.insert("refs".to_owned(), CborValue::Map(refs_map));
        ManageOutcome::Ok(ManageOk { extra })
    }

    async fn await_push_bulk_completion(
        &self,
        transfer_id: TransferId,
    ) -> Result<BulkReceiveResult, String> {
        let rx = {
            let mut completed = self
                .completed_push_bulks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(res) = completed.remove(&transfer_id) {
                return Ok(res);
            }
            let (tx, rx) = oneshot::channel();
            let mut waiters = self
                .push_bulk_waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            waiters.insert(transfer_id, tx);
            rx
        };
        tokio::time::timeout(DEFAULT_REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| "timed out waiting for bulk packfile digest verification".to_owned())?
            .map_err(|_| "bulk transfer completion waiter dropped".to_owned())
    }

    fn record_push_bulk_completion(&self, transfer_id: TransferId, res: BulkReceiveResult) {
        let waiter = {
            let mut waiters = self
                .push_bulk_waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            waiters.remove(&transfer_id)
        };
        if let Some(tx) = waiter {
            let _ = tx.send(res);
        } else {
            let mut completed = self
                .completed_push_bulks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            completed.insert(transfer_id, res);
        }
    }

    async fn read_and_cleanup_bulk_transfer(
        &self,
        transfer_id: TransferId,
        chunk_count: u64,
    ) -> Result<Vec<u8>, NodeError> {
        let source = StoredTransferSource::new(
            Arc::clone(&self.storage) as Arc<dyn KeyValueStorage>,
            transfer_id,
        );
        let mut stream = source.open_from(0).await?;
        let mut out = Vec::new();
        while let Some(chunk) = stream.next_chunk().await? {
            out.extend_from_slice(&chunk);
        }
        let _ = self.storage.delete(&bulk_opener_key(&transfer_id)).await;
        let _ = self.storage.delete(&bulk_ack_seq_key(&transfer_id)).await;
        let _ = self.storage.delete(&bulk_window_key(&transfer_id)).await;
        for seq in 0..chunk_count {
            let _ = self
                .storage
                .delete(&bulk_chunk_key(&transfer_id, seq))
                .await;
        }
        Ok(out)
    }

    /// Connects directly to a peer address over mTLS (`TlsTransport`) or WebSocket (`WsTransport`) and starts its `Session`.
    pub async fn connect_peer(
        self: &Arc<Self>,
        address: &str,
        expected_peer: Option<ActorId>,
    ) -> Result<ActorId, NodeError> {
        let (addr_clean, parsed_peer) = parse_peer_address(address);
        let pinned_peer = expected_peer.or(parsed_peer);

        let conn = self.dial_transport(&addr_clean, pinned_peer).await?;
        let direct_peer = conn.peer_device_id();
        let active_senders = Arc::new(StdMutex::new(Vec::new()));
        let bulk_link = SessionBulkLink::direct();
        let bulk_conn = BulkConnection::from_link(Arc::new(bulk_link.clone()));
        let registry = self.build_registry(
            direct_peer,
            Some(bulk_conn.clone()),
            Arc::clone(&active_senders),
            None,
        );

        let listen_addrs = filter_unspecified_addresses(&self.listen_addrs.read().await);
        let gossip_cfg = GossipConfig {
            identity: self.identity.identity_port(),
            clock: Arc::clone(&self.clock),
            addresses: listen_addrs,
            accepted: false,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        };
        let (session, events_rx) = Session::accept_with(
            conn,
            [DOMAIN_ID.to_owned()],
            registry,
            SessionOptions::new().gossiping(gossip_cfg),
        )
        .await?;
        let session = Arc::new(session);
        bulk_link.attach(Arc::clone(&session));

        let peer_device = match direct_peer {
            Some(d) => d,
            None => {
                // For unauthenticated `ws://` connections, identify peer via first gossip advert or return error.
                let mut deadline = tokio::time::interval(Duration::from_millis(20));
                let mut found = None;
                for _ in 0..100 {
                    if let Some(entry) = session.directory().await.first() {
                        found = Some(entry.device);
                        break;
                    }
                    deadline.tick().await;
                }
                found.ok_or_else(|| {
                    NodeError::Sync(
                        "peer did not present mTLS certificate or gossip identity".to_owned(),
                    )
                })?
            }
        };
        let peer_actor = ActorId(peer_device);
        let _ = self
            .peers
            .upsert_peer(
                peer_actor,
                vec![addr_clean.clone()],
                None,
                self.clock.now_unix_ms(),
                None,
            )
            .await;

        let managed = Arc::new(ManagedPeerSession {
            peer: peer_actor,
            address: Some(addr_clean),
            session: Arc::clone(&session),
            bulk_conn: bulk_conn.clone(),
            active_senders: Arc::clone(&active_senders),
            closed: AtomicBool::new(false),
        });
        self.direct_sessions
            .write()
            .await
            .push(Arc::clone(&managed));

        self.spawn_direct_event_loop(Arc::clone(&managed), events_rx);
        self.trigger_background_sync();

        Ok(peer_actor)
    }

    /// Registers an already-accepted inbound direct connection as a [`Session`].
    pub async fn accept_direct_connection(
        self: &Arc<Self>,
        conn: Box<dyn Connection>,
    ) -> Result<(), NodeError> {
        let direct_peer = conn.peer_device_id();
        let active_senders = Arc::new(StdMutex::new(Vec::new()));
        let bulk_link = SessionBulkLink::direct();
        let bulk_conn = BulkConnection::from_link(Arc::new(bulk_link.clone()));
        let registry = self.build_registry(
            direct_peer,
            Some(bulk_conn.clone()),
            Arc::clone(&active_senders),
            None,
        );
        let listen_addrs = filter_unspecified_addresses(&self.listen_addrs.read().await);
        let gossip_cfg = GossipConfig {
            identity: self.identity.identity_port(),
            clock: Arc::clone(&self.clock),
            addresses: listen_addrs,
            accepted: true,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        };
        let (session, events_rx) = Session::accept_with(
            conn,
            [DOMAIN_ID.to_owned()],
            registry,
            SessionOptions::new().gossiping(gossip_cfg),
        )
        .await?;
        let session = Arc::new(session);
        bulk_link.attach(Arc::clone(&session));

        let peer_actor = direct_peer.map(ActorId).unwrap_or_else(|| self.actor_id());
        let managed = Arc::new(ManagedPeerSession {
            peer: peer_actor,
            address: None,
            session,
            bulk_conn,
            active_senders,
            closed: AtomicBool::new(false),
        });
        let has_peer = direct_peer.is_some();
        if has_peer {
            self.direct_sessions
                .write()
                .await
                .push(Arc::clone(&managed));
        }
        self.spawn_direct_event_loop(managed, events_rx);
        if has_peer {
            self.trigger_background_sync();
        }
        Ok(())
    }

    /// Connects to an upstream relay hub over mTLS or WebSocket and registers our `PeerAdvert` + `RelayClient`.
    pub async fn connect_hub(self: &Arc<Self>, address: &str) -> Result<(), NodeError> {
        let (addr_clean, parsed_peer) = parse_peer_address(address);
        let normalized = normalize_hub_url(&addr_clean);
        let _ = self.connect_hub_resolved(&normalized, parsed_peer).await?;
        Ok(())
    }

    pub(crate) async fn connect_hub_resolved(
        self: &Arc<Self>,
        normalized_addr: &str,
        expected_peer: Option<ActorId>,
    ) -> Result<Arc<ManagedHubSession>, NodeError> {
        let conn = self.dial_transport(normalized_addr, expected_peer).await?;
        let active_senders = Arc::new(StdMutex::new(Vec::new()));
        let mailbox_notify = Arc::new(Notify::new());
        let mailbox_confirm = Arc::new(StdMutex::new(HashMap::new()));
        let relayed_bulk_conns = Arc::new(AsyncMutex::new(HashMap::new()));
        let session_slot = Arc::new(OnceLock::new());

        let id_port = self.identity.identity_port();
        let clock = Arc::clone(&self.clock);
        let advertise_tailscale = self.config.read().await.tailscale.advertise_to_public_hubs;
        let listen_addrs = self.listen_addrs.read().await.clone();
        let advert_addrs =
            filter_hub_advert_addresses(&listen_addrs, normalized_addr, advertise_tailscale);
        let gossip_cfg = GossipConfig {
            identity: Arc::clone(&id_port),
            clock: Arc::clone(&clock),
            addresses: advert_addrs,
            accepted: false,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        };

        let registry = self.build_registry(
            None,
            None,
            Arc::clone(&active_senders),
            Some((Arc::clone(&session_slot), Arc::clone(&relayed_bulk_conns))),
        );

        let relay_id = Arc::clone(&id_port);
        let relay_clock = Arc::clone(&clock);
        let options = SessionOptions::new()
            .relayed(move |link| {
                let channels = Arc::new(RelayChannels::new(
                    relay_id,
                    RelayClient::hello_sender(Arc::clone(&link)),
                    relay_clock,
                    RelayOptions::default(),
                ));
                Arc::new(RelayClient::new(link, channels))
            })
            .gossiping(gossip_cfg)
            .hub_address(normalized_addr.to_owned());

        let (session, events_rx) =
            Session::accept_with(conn, [DOMAIN_ID.to_owned()], registry, options).await?;
        let session = Arc::new(session);
        let _ = session_slot.set(Arc::clone(&session));
        let (disconnected_tx, disconnected_rx) = watch::channel(false);

        let managed_hub = Arc::new(ManagedHubSession {
            address: normalized_addr.to_owned(),
            session: Arc::clone(&session),
            relayed_bulk_conns,
            active_senders,
            mailbox_notify,
            mailbox_confirm,
            mailbox_reply_epochs: StdMutex::new(HashMap::new()),
            data_lock: AsyncMutex::new(()),
            disconnected_tx,
            disconnected_rx,
        });
        self.hub_sessions
            .write()
            .await
            .push(Arc::clone(&managed_hub));

        self.spawn_hub_event_loop(Arc::clone(&managed_hub), events_rx);
        for entry in managed_hub.session.directory().await {
            let _ = self
                .peers
                .admit_advert(&entry.advert, self.clock.now_unix_ms())
                .await;
            self.maybe_auto_dial_advert(&entry.advert).await;
        }
        self.trigger_background_sync();
        Ok(managed_hub)
    }

    pub(crate) async fn dial_transport(
        &self,
        address: &str,
        expected_peer: Option<ActorId>,
    ) -> Result<Box<dyn Connection>, NodeError> {
        let expected_dev = expected_peer.map(|a| *a.as_device_id());
        if address.starts_with("ws://") || address.starts_with("wss://") {
            let ws = WsTransport::new().with_expected_server_peer(expected_dev);
            Ok(ws.connect(address).await?)
        } else {
            let tls = TlsTransport::new(self.identity.tls_identity())
                .with_expected_server_peer(expected_dev);
            Ok(tls.connect(address).await?)
        }
    }

    /// Returns the set of `DeviceId`s that currently have an open direct peer session.
    pub async fn active_direct_device_ids(&self) -> BTreeSet<DeviceId> {
        let direct = self.direct_sessions.read().await;
        direct
            .iter()
            .filter(|s| !s.is_closed())
            .map(|s| *s.peer.as_device_id())
            .collect()
    }

    /// Returns `true` when `device` already has an open direct peer session.
    pub async fn has_active_direct_device(&self, device: DeviceId) -> bool {
        let direct = self.direct_sessions.read().await;
        direct
            .iter()
            .any(|s| *s.peer.as_device_id() == device && !s.is_closed())
    }

    /// Returns `true` when an open direct session already connects to `target`.
    pub async fn is_direct_target_connected(&self, target: &str) -> bool {
        {
            let direct = self.direct_sessions.read().await;
            if direct
                .iter()
                .any(|s| !s.is_closed() && s.address.as_deref() == Some(target))
            {
                return true;
            }
        }
        let active = self.active_direct_device_ids().await;
        if active.is_empty() {
            return false;
        }
        if let Ok(known) = self.peers.list().await {
            for rec in known {
                if active.contains(rec.actor_id.as_device_id())
                    && rec.addresses.iter().any(|addr| addr == target)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Attempts a non-blocking direct mTLS upgrade for a discovered `PeerAdvert` when `auto_dial_discovered_peers` is enabled.
    pub async fn maybe_auto_dial_advert(self: &Arc<Self>, advert: &PeerAdvert) {
        if !self.config.read().await.auto_dial_discovered_peers {
            return;
        }
        let target_dev = advert.device;
        if target_dev == self.identity.device_id() {
            return;
        }
        if self.has_active_direct_device(target_dev).await {
            return;
        }
        let own_listen_addrs = self.listen_addrs.read().await.clone();
        let addrs = extract_dialable_advert_addresses(&advert.addresses, &own_listen_addrs);
        if addrs.is_empty() {
            return;
        }
        {
            let now = tokio::time::Instant::now();
            let mut map = self
                .auto_dial_attempts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let entry = map.entry(target_dev).or_default();
            if entry.in_flight || entry.cooldown_until.is_some_and(|until| now < until) {
                return;
            }
            entry.in_flight = true;
        }

        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let target_actor = ActorId(target_dev);
            let mut succeeded = false;
            for addr in addrs {
                if rt.has_active_direct_device(target_dev).await {
                    succeeded = true;
                    break;
                }
                let res = tokio::time::timeout(
                    AUTO_DIAL_TIMEOUT,
                    rt.connect_peer(&addr, Some(target_actor)),
                )
                .await;
                if matches!(res, Ok(Ok(_))) {
                    succeeded = true;
                    break;
                }
            }
            let mut map = rt
                .auto_dial_attempts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get_mut(&target_dev) {
                entry.in_flight = false;
                entry.cooldown_until = if succeeded {
                    None
                } else {
                    Some(tokio::time::Instant::now() + AUTO_DIAL_FAILURE_COOLDOWN)
                };
            }
        });
    }

    fn spawn_direct_event_loop(
        self: &Arc<Self>,
        managed: Arc<ManagedPeerSession>,
        mut events_rx: tokio::sync::mpsc::UnboundedReceiver<SessionEvent>,
    ) {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(event) = events_rx.recv().await {
                match event {
                    SessionEvent::DirectoryChanged { device } => {
                        for entry in managed.session.directory().await {
                            if entry.device == device {
                                let _ = rt
                                    .peers
                                    .admit_advert(&entry.advert, rt.clock.now_unix_ms())
                                    .await;
                                rt.maybe_auto_dial_advert(&entry.advert).await;
                            }
                        }
                        rt.trigger_background_sync();
                    }
                    SessionEvent::RevocationAnnounced { entries } => {
                        for entry in entries {
                            let _ = rt
                                .revocations
                                .admit_and_persist(&*rt.identity.node_identity(), entry)
                                .await;
                        }
                    }
                    SessionEvent::Bulk { frame, .. } => {
                        let wire_frame = bulk_event_to_frame(frame);
                        let senders = managed
                            .active_senders
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        for sender in senders {
                            sender.on_frame(&managed.bulk_conn, &wire_frame);
                        }
                        let _ = rt
                            .bulk_receiver
                            .on_frame(&managed.bulk_conn, &wire_frame)
                            .await;
                    }
                    SessionEvent::Data { frame } => {
                        let _ = rt.handle_direct_data_frame(&managed.session, frame).await;
                    }
                    SessionEvent::Disconnected { .. } => {
                        managed.closed.store(true, Ordering::Release);
                        let senders = managed
                            .active_senders
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        for sender in senders {
                            sender.on_connection_end(&managed.bulk_conn);
                        }
                        let mut list = rt.direct_sessions.write().await;
                        list.retain(|s| !Arc::ptr_eq(s, &managed));
                        break;
                    }
                    _ => {}
                }
            }
        });
    }

    fn spawn_hub_event_loop(
        self: &Arc<Self>,
        hub: Arc<ManagedHubSession>,
        mut events_rx: tokio::sync::mpsc::UnboundedReceiver<SessionEvent>,
    ) {
        let (data_tx, mut data_rx) = tokio::sync::mpsc::unbounded_channel::<DataFrame>();
        let rt_data = Arc::clone(self);
        let hub_data = Arc::clone(&hub);
        tokio::spawn(async move {
            while let Some(frame) = data_rx.recv().await {
                rt_data.handle_hub_data_frame(&hub_data, frame).await;
            }
        });
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(event) = events_rx.recv().await {
                match event {
                    SessionEvent::DirectoryChanged { device } => {
                        for entry in hub.session.directory().await {
                            if entry.device == device {
                                let _ = rt
                                    .peers
                                    .admit_advert(&entry.advert, rt.clock.now_unix_ms())
                                    .await;
                                rt.maybe_auto_dial_advert(&entry.advert).await;
                            }
                        }
                        rt.trigger_background_sync();
                    }
                    SessionEvent::RevocationAnnounced { entries } => {
                        for entry in entries {
                            let _ = rt
                                .revocations
                                .admit_and_persist(&*rt.identity.node_identity(), entry)
                                .await;
                        }
                    }
                    SessionEvent::Bulk {
                        from: Some(from_dev),
                        frame,
                        ..
                    } => {
                        let wire_frame = bulk_event_to_frame(frame);
                        let conn = hub.bulk_conn_for(from_dev).await;
                        let senders = hub
                            .active_senders
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        for sender in senders {
                            sender.on_frame(&conn, &wire_frame);
                        }
                        let _ = rt.bulk_receiver.on_frame(&conn, &wire_frame).await;
                    }
                    SessionEvent::Data { frame } => {
                        let _ = data_tx.send(frame);
                    }
                    SessionEvent::RelayedData { from: _, frame, .. } => {
                        let rt_direct = Arc::clone(&rt);
                        let hub_direct = Arc::clone(&hub);
                        tokio::spawn(async move {
                            let _ = rt_direct
                                .handle_direct_data_frame(&hub_direct.session, frame)
                                .await;
                        });
                    }
                    SessionEvent::Disconnected { .. } => {
                        let _ = hub.disconnected_tx.send(true);
                        let mut hubs = rt.hub_sessions.write().await;
                        hubs.retain(|h| !Arc::ptr_eq(h, &hub));
                        break;
                    }
                    _ => {}
                }
            }
        });
    }

    async fn handle_direct_data_frame(
        &self,
        session: &Session,
        frame: DataFrame,
    ) -> Result<(), NodeError> {
        let storage: &dyn KeyValueStorage = &*self.storage;
        match frame {
            DataFrame::Have(have) => {
                if have.peer == self.identity.device_id() {
                    return Ok(());
                }
                if let Some(req) = handle_data_have(storage, &have).await? {
                    let _ = session.send_data_frame(DataFrame::Request(req)).await;
                }
                self.trigger_background_sync();
            }
            DataFrame::Request(req) => {
                if let Some(entries) = handle_data_request(storage, &req, 64).await? {
                    let _ = session.send_data_frame(DataFrame::Entries(entries)).await;
                }
            }
            DataFrame::Entries(entries) => {
                if entries.peer == self.identity.device_id() {
                    return Ok(());
                }
                let prev = head_seq_for(storage, &entries.peer).await?;
                if handle_data_entries(storage, &entries).await? == DataEntriesOutcome::Applied {
                    self.replay_new_mailbox_entries(&entries.peer, prev).await;
                }
            }
        }
        Ok(())
    }

    async fn handle_hub_data_frame(&self, hub: &ManagedHubSession, frame: DataFrame) {
        let _guard = hub.data_lock.lock().await;
        let storage: &dyn KeyValueStorage = &*self.storage;
        match frame {
            DataFrame::Request(req) => {
                // HubMailbox requesting missing entries from our own append-only log.
                if req.peer == self.identity.device_id()
                    && let Ok(Some(entries)) = handle_data_request(storage, &req, 64).await
                {
                    let end_seq = entries
                        .from_seq
                        .saturating_add(entries.entries.len() as u64);
                    let _ = hub
                        .session
                        .send_data_frame(DataFrame::Entries(entries))
                        .await;
                    let own_head = head_seq_for(storage, &req.peer).await.unwrap_or(end_seq);
                    if end_seq < own_head {
                        let _ = hub
                            .session
                            .send_data_frame(DataFrame::Have(DataHaveFrame {
                                peer: req.peer,
                                head_seq: own_head,
                            }))
                            .await;
                    } else if own_head > 0 {
                        let _ = hub
                            .session
                            .send_data_frame(DataFrame::Request(DataRequestFrame {
                                peer: req.peer,
                                from_seq: own_head.saturating_sub(1),
                            }))
                            .await;
                    }
                }
            }
            DataFrame::Entries(entries) => {
                let confirmed_seq = entries
                    .from_seq
                    .saturating_add(entries.entries.len() as u64);
                if entries.peer == self.identity.device_id() {
                    // Durability barrier reply from HubMailbox confirming our own log is stored.
                    let mut map = hub
                        .mailbox_confirm
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let entry = map.entry(entries.peer).or_insert(0);
                    *entry = (*entry).max(confirmed_seq);
                    hub.bump_reply_epoch(&entries.peer);
                    hub.mailbox_notify.notify_waiters();
                    return;
                }
                if let Ok(prev) = head_seq_for(storage, &entries.peer).await {
                    if let Ok(DataEntriesOutcome::Applied) =
                        handle_data_entries(storage, &entries).await
                    {
                        self.replay_new_mailbox_entries(&entries.peer, prev).await;
                    }
                    let mut map = hub
                        .mailbox_confirm
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let entry = map.entry(entries.peer).or_insert(0);
                    *entry = (*entry).max(confirmed_seq);
                    hub.bump_reply_epoch(&entries.peer);
                    hub.mailbox_notify.notify_waiters();
                }
            }
            DataFrame::Have(have) => {
                if have.peer != self.identity.device_id() {
                    if let Ok(Some(req)) = handle_data_have(storage, &have).await {
                        let _ = hub.session.send_data_frame(DataFrame::Request(req)).await;
                    }
                    self.trigger_background_sync();
                }
            }
        }
    }

    async fn replay_new_mailbox_entries(&self, peer: &DeviceId, from_seq_exclusive: u64) {
        let Ok(entries) = read_entries(&*self.storage, peer, from_seq_exclusive).await else {
            return;
        };
        for raw in entries {
            let Ok(entry) = serde_json::from_slice::<MailboxEntry>(&raw) else {
                continue;
            };
            if let Ok(Some(repo_id)) = self.apply_mailbox_entry(entry).await {
                let mut map = self
                    .applied_mailbox_repos
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.insert((*peer, repo_id));
            }
        }
    }

    async fn apply_mailbox_entry(&self, entry: MailboxEntry) -> Result<Option<RepoId>, NodeError> {
        let mut applied_repo: Option<RepoId> = None;
        match entry {
            MailboxEntry::RepoSnapshot {
                manifest_cbor_hex,
                signed_refs_cbor_hex,
                pack_bytes_hex,
            } => {
                let manifest_bytes = hex::decode(&manifest_cbor_hex)
                    .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
                let manifest: RepoManifest = decode_exact(&manifest_bytes)?;
                let repo_id = self.repos.admit_manifest(manifest).await?;
                if let Some(sr_hex) = signed_refs_cbor_hex {
                    let sr_bytes =
                        hex::decode(&sr_hex).map_err(|e| NodeError::InvalidInput(e.to_string()))?;
                    let signed_refs: SignedRefMap = decode_exact(&sr_bytes)?;
                    let pack_bytes = if pack_bytes_hex.is_empty() {
                        Vec::new()
                    } else {
                        hex::decode(&pack_bytes_hex)
                            .map_err(|e| NodeError::InvalidInput(e.to_string()))?
                    };
                    let _ = self
                        .repos
                        .apply_replicated_refs(
                            &repo_id,
                            &pack_bytes,
                            signed_refs,
                            &*self.revocations,
                        )
                        .await?;
                }
                applied_repo = Some(repo_id);
            }
            MailboxEntry::CobOps {
                repo_id,
                kind,
                object_id,
                ops_json,
            } => {
                if self
                    .repos
                    .merge_cob_ops(&repo_id, &kind, Some(&object_id), &ops_json)
                    .await
                    .is_ok()
                {
                    applied_repo = Some(repo_id);
                }
            }
            MailboxEntry::Attestation {
                attestation_cbor_hex,
            } => {
                let bytes = hex::decode(&attestation_cbor_hex)
                    .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
                let att = CheckAttestation::decode_cbor(&bytes)?;
                let rid = att.repo_id;
                if self.repos.admit_attestation(att).await.is_ok() {
                    applied_repo = Some(rid);
                }
            }
            MailboxEntry::Revocation { entry_cbor_hex } => {
                let bytes = hex::decode(&entry_cbor_hex)
                    .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
                let cose: CoseSign1 = decode_exact(&bytes)?;
                let rev = wire_mesh_wire::management::RevocationEntry(cose);
                let _ = self
                    .revocations
                    .admit_and_persist(&*self.identity.node_identity(), rev)
                    .await;
            }
            MailboxEntry::EncryptedRepoBundle { .. } => {
                // Sealed invite bundles stay inert in raw storage until decrypted with an explicit magic link.
            }
            MailboxEntry::EncryptedPrivateUpdate {
                sender,
                ephemeral_alg,
                ephemeral_pub_hex,
                recipients,
                nonce_hex,
                ciphertext_hex,
            } => {
                let own_actor = self.actor_id();
                let Some(wrapped) = recipients.iter().find(|w| w.recipient == own_actor) else {
                    return Ok(None);
                };
                if ephemeral_alg != IdentityKey::ALG_ES256 {
                    return Ok(None);
                }
                let Ok(ephemeral_pub) = hex::decode(&ephemeral_pub_hex) else {
                    return Ok(None);
                };
                let eph_key = IdentityKey {
                    alg: ephemeral_alg,
                    public_key: ephemeral_pub.clone(),
                };
                let Ok(shared) = self
                    .identity
                    .node_identity()
                    .derive_shared_secret(&eph_key)
                    .map(Zeroizing::new)
                else {
                    return Ok(None);
                };
                let Ok(wrap_key) =
                    derive_private_update_wrap_key(&shared, &sender, &own_actor, &ephemeral_pub)
                else {
                    return Ok(None);
                };
                let Ok(wrap_nonce_bytes) = hex::decode(&wrapped.nonce_hex) else {
                    return Ok(None);
                };
                if wrap_nonce_bytes.len() != 12 {
                    return Ok(None);
                }
                let Ok(wrapped_cek) = hex::decode(&wrapped.wrapped_cek_hex) else {
                    return Ok(None);
                };
                let Ok(wrap_cipher) = Aes256Gcm::new_from_slice(wrap_key.as_slice()) else {
                    return Ok(None);
                };
                let Ok(cek_bytes) = wrap_cipher
                    .decrypt(
                        Nonce::from_slice(&wrap_nonce_bytes),
                        Payload {
                            msg: wrapped_cek.as_slice(),
                            aad: own_actor.as_bytes(),
                        },
                    )
                    .map(Zeroizing::new)
                else {
                    return Ok(None);
                };
                let Ok(payload_nonce_bytes) = hex::decode(&nonce_hex) else {
                    return Ok(None);
                };
                if payload_nonce_bytes.len() != 12 {
                    return Ok(None);
                }
                let Ok(ciphertext) = hex::decode(&ciphertext_hex) else {
                    return Ok(None);
                };
                let Ok(payload_cipher) = Aes256Gcm::new_from_slice(cek_bytes.as_slice()) else {
                    return Ok(None);
                };
                let mut aad = Vec::with_capacity(ActorId::SIZE + ephemeral_pub.len());
                aad.extend_from_slice(sender.as_bytes());
                aad.extend_from_slice(&ephemeral_pub);
                let Ok(plaintext) = payload_cipher
                    .decrypt(
                        Nonce::from_slice(&payload_nonce_bytes),
                        Payload {
                            msg: ciphertext.as_slice(),
                            aad: &aad,
                        },
                    )
                    .map(Zeroizing::new)
                else {
                    return Ok(None);
                };
                let Ok(update) =
                    serde_json::from_slice::<SealedPrivateUpdate>(plaintext.as_slice())
                else {
                    return Ok(None);
                };
                let Ok(state) = self.repos.effective_state(&update.repo_id).await else {
                    return Ok(None);
                };

                for cob in update
                    .cob_ops
                    .iter()
                    .filter(|c| c.kind == gitiverse_cob::governance::GOVERNANCE_KIND)
                {
                    let _ = self
                        .repos
                        .merge_cob_ops(
                            &update.repo_id,
                            &cob.kind,
                            Some(&cob.object_id),
                            &cob.ops_json,
                        )
                        .await;
                }

                let pack_bytes = if update.pack_bytes_hex.is_empty() {
                    Vec::new()
                } else {
                    hex::decode(&update.pack_bytes_hex).unwrap_or_default()
                };
                let mut verified_refs = false;
                if let Some(ref sr_hex) = update.signed_refs_cbor_hex
                    && let Ok(sr_bytes) = hex::decode(sr_hex)
                    && let Ok(signed_refs) = decode_exact::<SignedRefMap>(&sr_bytes)
                {
                    verified_refs = self
                        .repos
                        .apply_replicated_refs(
                            &update.repo_id,
                            &pack_bytes,
                            signed_refs,
                            &*self.revocations,
                        )
                        .await
                        .is_ok();
                } else if !pack_bytes.is_empty() {
                    let _ = gitiverse_git::quarantine_ingest(
                        &self.repos.git_dir(&update.repo_id),
                        &pack_bytes,
                        &[],
                    )
                    .await;
                }

                for cob in update
                    .cob_ops
                    .iter()
                    .filter(|c| c.kind != gitiverse_cob::governance::GOVERNANCE_KIND)
                {
                    let _ = self
                        .repos
                        .merge_cob_ops(
                            &update.repo_id,
                            &cob.kind,
                            Some(&cob.object_id),
                            &cob.ops_json,
                        )
                        .await;
                }

                if sender != own_actor {
                    let _ = self.repos.record_repo_peer(&update.repo_id, sender).await;
                }
                let sender_known = verified_refs
                    || state.authorities().contains(&sender)
                    || self
                        .repos
                        .list_repo_peers(&update.repo_id)
                        .await
                        .unwrap_or_default()
                        .contains(&sender);
                if sender_known {
                    for kp in update.known_peers.iter().take(64) {
                        if *kp != own_actor {
                            let _ = self.repos.record_repo_peer(&update.repo_id, *kp).await;
                        }
                    }
                }
                applied_repo = Some(update.repo_id);
            }
        }
        Ok(applied_repo)
    }

    async fn find_route_for_device(&self, target: DeviceId) -> Option<PeerRoute> {
        let actor = ActorId(target);
        self.resolve_route(&actor).await
    }

    /// Finds an active direct or relayed [`PeerRoute`] for `target`.
    pub async fn resolve_route(&self, target: &ActorId) -> Option<PeerRoute> {
        {
            let direct = self.direct_sessions.read().await;
            if let Some(found) = direct.iter().find(|s| &s.peer == target && !s.is_closed()) {
                return Some(PeerRoute::Direct(Arc::clone(found)));
            }
        }
        {
            let hubs = self.hub_sessions.read().await;
            for hub in hubs.iter() {
                let dir = hub.session.directory().await;
                if dir.iter().any(|e| &e.device == target.as_device_id()) {
                    return Some(PeerRoute::Relayed {
                        hub: Arc::clone(hub),
                        target: *target,
                    });
                }
            }
        }
        None
    }

    async fn send_manage(
        &self,
        route: &PeerRoute,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
    ) -> Result<ManageOutcome, NodeError> {
        self.send_manage_with_timeout(route, command, scope, token, DEFAULT_REQUEST_TIMEOUT)
            .await
    }

    async fn send_manage_with_timeout(
        &self,
        route: &PeerRoute,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
        timeout: Duration,
    ) -> Result<ManageOutcome, NodeError> {
        let outcome = match route {
            PeerRoute::Direct(s) => {
                s.session
                    .send_manage_request(command, scope, token, Some(timeout))
                    .await?
            }
            PeerRoute::Relayed { hub, target } => {
                hub.session
                    .send_manage_request_via(
                        *target.as_device_id(),
                        command,
                        scope,
                        token,
                        Some(timeout),
                    )
                    .await?
            }
        };
        Ok(outcome)
    }

    async fn route_bulk_handles(
        &self,
        route: &PeerRoute,
    ) -> (
        BulkConnection,
        Arc<dyn ManageRequestSender>,
        Arc<StdMutex<Vec<BulkSender>>>,
    ) {
        match route {
            PeerRoute::Direct(s) => (
                s.bulk_conn.clone(),
                Arc::clone(&s.session) as Arc<dyn ManageRequestSender>,
                Arc::clone(&s.active_senders),
            ),
            PeerRoute::Relayed { hub, target } => {
                let conn = hub.bulk_conn_for(*target.as_device_id()).await;
                let sender: Arc<dyn ManageRequestSender> = Arc::new(RelayedManageSender::new(
                    Arc::clone(&hub.session),
                    *target.as_device_id(),
                ));
                (conn, sender, Arc::clone(&hub.active_senders))
            }
        }
    }

    async fn send_bulk_payload(
        &self,
        route: &PeerRoute,
        transfer_id: TransferId,
        repo_id: RepoId,
        content_type: &str,
        bytes: Vec<u8>,
        token: Option<CoseSign1>,
    ) -> Result<(), NodeError> {
        let (bulk_conn, manage_sender, active_senders) = self.route_bulk_handles(route).await;
        let total_size = bytes.len() as u64;
        let source = Arc::new(SliceBulkSource::from_slice(&bytes));
        let sender = BulkSender::new(BulkSenderOptions::new(source));
        {
            active_senders
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(sender.clone());
        }
        let target_device = match route {
            PeerRoute::Direct(s) => Some(*s.peer.as_device_id()),
            PeerRoute::Relayed { target, .. } => Some(*target.as_device_id()),
        };
        let outcome = sender
            .open(
                &bulk_conn,
                &*manage_sender,
                repo_scope(&repo_id),
                BulkOpenOptions {
                    transfer_id: Some(transfer_id),
                    total_size: Some(total_size),
                    content_type: Some(content_type.to_owned()),
                    target_device,
                    token,
                    timeout: Some(DEFAULT_REQUEST_TIMEOUT),
                },
            )
            .await?;

        if outcome.status == BulkSendStatus::Rejected {
            let code = outcome.code.unwrap_or_else(|| "denied".to_owned());
            return Err(outcome_to_node_error(ManageError {
                code,
                message: Some("bulk transfer rejected by peer".to_owned()),
            }));
        }
        if outcome.status != BulkSendStatus::Complete {
            return Err(NodeError::Sync(format!(
                "bulk transfer failed: status={:?} code={:?}",
                outcome.status, outcome.code
            )));
        }
        Ok(())
    }

    /// Resolves the best stored token for `(repo_id, action)` or mints a short-lived self-token when our local node is an authority for legacy peer interop.
    pub async fn find_token_for(
        &self,
        repo_id: &RepoId,
        action: RepoAction,
        explicit: Option<CoseSign1>,
    ) -> Result<Option<CoseSign1>, NodeError> {
        if explicit.is_some() {
            return Ok(explicit);
        }
        if let Some(tok) = self
            .tokens
            .find_best_for_repo(
                repo_id,
                action,
                self.actor_id(),
                &*self.identity.node_identity(),
                &*self.clock,
                &*self.revocations,
            )
            .await?
        {
            return Ok(Some(tok));
        }
        if action != RepoAction::Ci
            && let Ok(st) = self.repos.effective_state(repo_id).await
            && st.authorities().contains(&self.actor_id())
        {
            return self
                .mint_repo_token(*repo_id, self.actor_id(), CAP_MAINTAIN, 300, Some(0))
                .await
                .map(|(_, tok)| Some(tok));
        }
        Ok(None)
    }

    /// Queries a remote peer's `RepoInfo`.
    pub async fn fetch_remote_repo_info(
        &self,
        route: &PeerRoute,
        repo_id: RepoId,
        token: Option<CoseSign1>,
    ) -> Result<GitiverseResponse, NodeError> {
        self.fetch_remote_repo_info_with_timeout(route, repo_id, token, DEFAULT_REQUEST_TIMEOUT)
            .await
    }

    async fn fetch_remote_repo_info_with_timeout(
        &self,
        route: &PeerRoute,
        repo_id: RepoId,
        token: Option<CoseSign1>,
        timeout: Duration,
    ) -> Result<GitiverseResponse, NodeError> {
        let token = self
            .find_token_for(&repo_id, RepoAction::Read, token)
            .await?;
        let req = GitiverseRequest::RepoInfo { repo_id };
        let outcome = self
            .send_manage_with_timeout(
                route,
                req.to_manage_command(),
                repo_scope(&repo_id),
                token,
                timeout,
            )
            .await?;
        parse_gitiverse_outcome(outcome)
    }

    /// Queries a remote peer's refs (`refs/heads/*`, `refs/tags/*`, `refs/cobs/*`, `refs/gitiverse/manifest`).
    pub async fn fetch_remote_refs(
        &self,
        route: &PeerRoute,
        repo_id: RepoId,
        prefix: Option<String>,
        token: Option<CoseSign1>,
    ) -> Result<(BTreeMap<String, String>, Option<SignedRefMap>), NodeError> {
        let token = self
            .find_token_for(&repo_id, RepoAction::Read, token)
            .await?;
        let req = GitiverseRequest::RefsList { repo_id, prefix };
        let outcome = self
            .send_manage(route, req.to_manage_command(), repo_scope(&repo_id), token)
            .await?;
        match parse_gitiverse_outcome(outcome)? {
            GitiverseResponse::RefsList {
                refs, signed_refs, ..
            } => Ok((refs, signed_refs)),
            other => Err(NodeError::Sync(format!(
                "unexpected response to refs.list: {}",
                other.verb()
            ))),
        }
    }

    /// Fetches a packfile for `wants` minus `haves` from a peer over `core/bulk` (`BulkSender`/`BulkReceiver`).
    pub async fn fetch_remote_pack(
        &self,
        route: &PeerRoute,
        repo_id: RepoId,
        wants: Vec<String>,
        haves: Vec<String>,
        token: Option<CoseSign1>,
    ) -> Result<(Vec<u8>, BTreeMap<String, String>), NodeError> {
        if wants.is_empty() {
            let (refs, _) = self.fetch_remote_refs(route, repo_id, None, token).await?;
            return Ok((Vec::new(), refs));
        }
        let token = self
            .find_token_for(&repo_id, RepoAction::Read, token)
            .await?;
        let transfer_id = random_transfer_id();
        let expected_opener = match route {
            PeerRoute::Direct(s) => *s.peer.as_device_id(),
            PeerRoute::Relayed { target, .. } => *target.as_device_id(),
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut offers = self
                .pending_fetch_offers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            offers.insert(
                transfer_id,
                PendingFetchOffer {
                    expected_opener,
                    completion_tx: tx,
                },
            );
        }

        let mut params = CanonicalMap::new();
        let _ = params.insert(
            "verb".to_owned(),
            CborValue::Text(VERB_PACK_FETCH_BULK.to_owned()),
        );
        let _ = params.insert(
            "repo-id".to_owned(),
            CborValue::Bytes(repo_id.as_bytes().to_vec()),
        );
        let _ = params.insert(
            "transfer-id".to_owned(),
            CborValue::Bytes(transfer_id.to_vec()),
        );
        let _ = params.insert(
            "wants".to_owned(),
            CborValue::Array(wants.into_iter().map(CborValue::Text).collect()),
        );
        let _ = params.insert(
            "haves".to_owned(),
            CborValue::Array(haves.into_iter().map(CborValue::Text).collect()),
        );
        let cmd = ManageCommand {
            verb: CapabilityVerb(CAP_READ.to_owned()),
            params: ManageParams::Json(params),
        };
        let outcome = self
            .send_manage(route, cmd, repo_scope(&repo_id), token)
            .await;
        let ok = match outcome {
            Ok(o) => match o {
                ManageOutcome::Ok(ok) => ok,
                ManageOutcome::Error(err) => {
                    self.pending_fetch_offers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&transfer_id);
                    return Err(outcome_to_node_error(err));
                }
            },
            Err(err) => {
                self.pending_fetch_offers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&transfer_id);
                return Err(err);
            }
        };

        let is_bulk = matches!(
            ok.extra.get(&"bulk".to_owned()),
            Some(CborValue::Bool(true))
        );
        let refs = match ok.extra.get(&"refs".to_owned()) {
            Some(CborValue::Map(m)) => m
                .iter()
                .filter_map(|(k, v)| match (k, v) {
                    (CborValue::Text(ks), CborValue::Text(vs)) => Some((ks.clone(), vs.clone())),
                    _ => None,
                })
                .collect(),
            _ => BTreeMap::new(),
        };

        if !is_bulk {
            self.pending_fetch_offers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&transfer_id);
            return Ok((Vec::new(), refs));
        }

        let res = tokio::time::timeout(DEFAULT_REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| NodeError::Sync("timed out waiting for bulk fetch transfer".to_owned()))?
            .map_err(|_| NodeError::Sync("bulk fetch transfer cancelled".to_owned()))?;
        if !res.ok {
            return Err(NodeError::Sync(
                "bulk fetch packfile SHA-256 verification failed".to_owned(),
            ));
        }
        let pack_bytes = self
            .read_and_cleanup_bulk_transfer(transfer_id, res.chunk_count)
            .await?;
        Ok((pack_bytes, refs))
    }

    /// Pushes `pack_bytes`, `updates`, and `signed_refs` to a peer via `core/bulk` (`BulkSender`/`BulkReceiver`).
    pub async fn push_remote_pack(
        &self,
        route: &PeerRoute,
        repo_id: RepoId,
        pack_bytes: Vec<u8>,
        updates: Vec<RefUpdate>,
        signed_refs: Option<SignedRefMap>,
        token: Option<CoseSign1>,
    ) -> Result<Vec<String>, NodeError> {
        let token = self
            .find_token_for(&repo_id, RepoAction::Write, token)
            .await?;
        let transfer_id = random_transfer_id();
        self.send_bulk_payload(
            route,
            transfer_id,
            repo_id,
            BULK_CONTENT_PUSH,
            pack_bytes,
            token.clone(),
        )
        .await?;

        let mut params = CanonicalMap::new();
        let _ = params.insert(
            "verb".to_owned(),
            CborValue::Text(VERB_PACK_PUSH_BULK.to_owned()),
        );
        let _ = params.insert(
            "repo-id".to_owned(),
            CborValue::Bytes(repo_id.as_bytes().to_vec()),
        );
        let _ = params.insert(
            "transfer-id".to_owned(),
            CborValue::Bytes(transfer_id.to_vec()),
        );
        let upd_vals: Vec<CborValue> = updates
            .iter()
            .filter_map(|u| decode_exact::<CborValue>(&to_vec(u)).ok())
            .collect();
        let _ = params.insert("updates".to_owned(), CborValue::Array(upd_vals));
        if let Some(sr) = signed_refs
            && let Ok(sr_val) = decode_exact::<CborValue>(&to_vec(&sr))
        {
            let _ = params.insert("signed-refs".to_owned(), sr_val);
        }

        let cmd = ManageCommand {
            verb: CapabilityVerb(CAP_WRITE.to_owned()),
            params: ManageParams::Json(params),
        };
        let outcome = self
            .send_manage(route, cmd, repo_scope(&repo_id), token)
            .await?;
        match parse_gitiverse_outcome(outcome)? {
            GitiverseResponse::PackPush { accepted_refs, .. } => Ok(accepted_refs),
            other => Err(NodeError::Sync(format!(
                "unexpected response to pack.push-bulk: {}",
                other.verb()
            ))),
        }
    }

    /// Synchronises a repository (manifest, Git refs/packs, COB DAGs, and CI attestations) from a peer route.
    pub async fn sync_from_route(
        &self,
        route: &PeerRoute,
        repo_id: RepoId,
        explicit_token: Option<CoseSign1>,
    ) -> Result<EffectiveRepoState, NodeError> {
        self.sync_from_route_inner(route, repo_id, explicit_token, None)
            .await
    }

    async fn sync_from_route_inner(
        &self,
        route: &PeerRoute,
        repo_id: RepoId,
        explicit_token: Option<CoseSign1>,
        ack_invite_id: Option<&str>,
    ) -> Result<EffectiveRepoState, NodeError> {
        let read_token = self
            .find_token_for(&repo_id, RepoAction::Read, explicit_token)
            .await?;

        let info_timeout = match route {
            PeerRoute::Direct(_) => DEFAULT_REQUEST_TIMEOUT,
            PeerRoute::Relayed { .. } => RELAY_LIVENESS_TIMEOUT,
        };
        let info_resp = self
            .fetch_remote_repo_info_with_timeout(route, repo_id, read_token.clone(), info_timeout)
            .await?;
        if let GitiverseResponse::RepoInfo {
            name,
            description,
            visibility,
            founder,
            merge_policy,
            maintainers,
            ..
        } = info_resp
        {
            self.repos
                .cache_peer_info(CachedRepoInfo {
                    repo_id,
                    name,
                    description,
                    visibility,
                    founder,
                    merge_policy,
                    maintainers,
                })
                .await?;
        }

        let (remote_refs, remote_signed_refs) = self
            .fetch_remote_refs(route, repo_id, None, read_token.clone())
            .await?;

        let store = self.repos.git_store(&repo_id);
        let local_refs = store.list_refs(None).await.unwrap_or_default();
        let haves: Vec<String> = local_refs.values().map(|o| o.as_str().to_owned()).collect();
        let mut wants: Vec<String> = Vec::new();
        for (name, oid_str) in &remote_refs {
            if (name.starts_with("refs/heads/")
                || name.starts_with("refs/tags/")
                || name == "refs/gitiverse/manifest")
                && let Ok(oid) = Oid::parse(oid_str)
                && !store.object_exists(&oid).await.unwrap_or(false)
                && !wants.contains(oid_str)
            {
                wants.push(oid_str.clone());
            }
        }

        let pack_bytes = if wants.is_empty() {
            Vec::new()
        } else {
            self.fetch_remote_pack(route, repo_id, wants, haves, read_token.clone())
                .await?
                .0
        };

        // Handle genesis manifest ref first so `effective_state` verifies against founder key.
        if let Some(manifest_oid_str) = remote_refs.get("refs/gitiverse/manifest") {
            let manifest_oid = Oid::parse(manifest_oid_str)?;
            if !pack_bytes.is_empty() && !store.object_exists(&manifest_oid).await.unwrap_or(false)
            {
                let old = store
                    .resolve_ref("refs/gitiverse/manifest")
                    .await
                    .ok()
                    .flatten();
                let _ = gitiverse_git::quarantine_ingest(
                    &self.repos.git_dir(&repo_id),
                    &pack_bytes,
                    &[RefUpdateSpec {
                        ref_name: "refs/gitiverse/manifest".to_owned(),
                        expected_old_oid: old,
                        new_oid: Some(manifest_oid.clone()),
                    }],
                )
                .await;
            }
            let _ = self.repos.load_manifest(&repo_id).await;
        }

        // Sync governance COB DAGs FIRST so promoted maintainers count as authorities before applying signed refs.
        let write_token = self
            .find_token_for(&repo_id, RepoAction::Write, None)
            .await
            .ok()
            .flatten();
        let gov_kind = gitiverse_cob::governance::GOVERNANCE_KIND;
        let gov_prefix = format!("refs/cobs/{gov_kind}/");
        let mut gov_object_ids: BTreeSet<String> = self
            .repos
            .list_cob_object_ids(&repo_id, gov_kind)
            .await?
            .into_iter()
            .collect();
        for ref_name in remote_refs.keys() {
            if let Some(id) = ref_name.strip_prefix(&gov_prefix) {
                gov_object_ids.insert(id.to_owned());
            }
        }
        for obj_id in gov_object_ids {
            let (local_ops, local_tips) = self
                .repos
                .export_cob_ops(&repo_id, gov_kind, Some(&obj_id), &[])
                .await?;
            let pull_req = GitiverseRequest::CobSync {
                repo_id,
                kind: gov_kind.to_owned(),
                object_id: Some(obj_id.clone()),
                have_tips: local_tips.clone(),
                ops_cbor: Vec::new(),
            };
            if let Ok(outcome) = self
                .send_manage(
                    route,
                    pull_req.to_manage_command(),
                    repo_scope(&repo_id),
                    read_token.clone(),
                )
                .await
                && let Ok(GitiverseResponse::CobSync {
                    ops_cbor: remote_ops,
                    tips: remote_tips,
                    ..
                }) = parse_gitiverse_outcome(outcome)
            {
                if !remote_ops.is_empty() {
                    let _ = self
                        .repos
                        .merge_cob_ops(&repo_id, gov_kind, Some(&obj_id), &remote_ops)
                        .await?;
                }
                let peer_has_all =
                    !local_tips.is_empty() && local_tips.iter().all(|t| remote_tips.contains(t));
                if !local_ops.is_empty()
                    && !peer_has_all
                    && let Some(wt) = write_token.as_ref()
                {
                    let push_req = GitiverseRequest::CobSync {
                        repo_id,
                        kind: gov_kind.to_owned(),
                        object_id: Some(obj_id.clone()),
                        have_tips: remote_tips,
                        ops_cbor: local_ops,
                    };
                    let _ = self
                        .send_manage(
                            route,
                            push_req.to_manage_command(),
                            repo_scope(&repo_id),
                            Some(wt.clone()),
                        )
                        .await;
                }
            }
        }

        if let Some(sr) = remote_signed_refs {
            let _ = self
                .repos
                .apply_replicated_refs(&repo_id, &pack_bytes, sr, &*self.revocations)
                .await?;
        } else if !remote_refs.is_empty() {
            let mut updates = Vec::new();
            for (name, oid_str) in &remote_refs {
                if name.starts_with("refs/heads/") || name.starts_with("refs/tags/") {
                    let new_oid = Oid::parse(oid_str)?;
                    let old_oid = store.resolve_ref(name).await?;
                    if old_oid.as_ref() != Some(&new_oid) {
                        updates.push(RefUpdateSpec {
                            ref_name: name.clone(),
                            expected_old_oid: old_oid,
                            new_oid: Some(new_oid),
                        });
                    }
                }
            }
            if !updates.is_empty() {
                self.repos
                    .ingest_pack_and_refs(&repo_id, &pack_bytes, &updates, None, None)
                    .await?;
            }
        }

        // Sync remaining COB DAGs (`issue`, `patch`) bi-directionally.
        for kind in [
            gitiverse_cob::issue::ISSUE_KIND,
            gitiverse_cob::patch::PATCH_KIND,
        ] {
            let cob_prefix = format!("refs/cobs/{kind}/");
            let mut object_ids: BTreeSet<String> = self
                .repos
                .list_cob_object_ids(&repo_id, kind)
                .await?
                .into_iter()
                .collect();
            for ref_name in remote_refs.keys() {
                if let Some(id) = ref_name.strip_prefix(&cob_prefix) {
                    object_ids.insert(id.to_owned());
                }
            }
            for obj_id in object_ids {
                // Step 1: pull missing ops from peer (`ops_cbor: []` requires only Read!).
                let (local_ops, local_tips) = self
                    .repos
                    .export_cob_ops(&repo_id, kind, Some(&obj_id), &[])
                    .await?;
                let pull_req = GitiverseRequest::CobSync {
                    repo_id,
                    kind: kind.to_owned(),
                    object_id: Some(obj_id.clone()),
                    have_tips: local_tips.clone(),
                    ops_cbor: Vec::new(),
                };
                if let Ok(outcome) = self
                    .send_manage(
                        route,
                        pull_req.to_manage_command(),
                        repo_scope(&repo_id),
                        read_token.clone(),
                    )
                    .await
                    && let Ok(GitiverseResponse::CobSync {
                        ops_cbor: remote_ops,
                        tips: remote_tips,
                        ..
                    }) = parse_gitiverse_outcome(outcome)
                {
                    if !remote_ops.is_empty() {
                        let _ = self
                            .repos
                            .merge_cob_ops(&repo_id, kind, Some(&obj_id), &remote_ops)
                            .await?;
                    }
                    // Step 2: if we have ops peer lacks and we hold write token or authority, push them.
                    let peer_has_all = !local_tips.is_empty()
                        && local_tips.iter().all(|t| remote_tips.contains(t));
                    if !local_ops.is_empty()
                        && !peer_has_all
                        && let Some(wt) = write_token.as_ref()
                    {
                        let push_req = GitiverseRequest::CobSync {
                            repo_id,
                            kind: kind.to_owned(),
                            object_id: Some(obj_id.clone()),
                            have_tips: remote_tips,
                            ops_cbor: local_ops,
                        };
                        let _ = self
                            .send_manage(
                                route,
                                push_req.to_manage_command(),
                                repo_scope(&repo_id),
                                Some(wt.clone()),
                            )
                            .await;
                    }
                }
            }
        }

        // Pull CI check attestations for all branch tips.
        let current_refs = self.repos.list_git_branch_and_tag_refs(&repo_id).await?;
        let unique_commits: BTreeSet<String> = current_refs.into_values().collect();
        for commit_oid in unique_commits {
            let req = GitiverseRequest::ChecksList {
                repo_id,
                commit_oid,
            };
            if let Ok(outcome) = self
                .send_manage(
                    route,
                    req.to_manage_command(),
                    repo_scope(&repo_id),
                    read_token.clone(),
                )
                .await
                && let Ok(GitiverseResponse::ChecksList {
                    attestations_cbor, ..
                }) = parse_gitiverse_outcome(outcome)
            {
                for raw in attestations_cbor {
                    if let Ok(att) = CheckAttestation::decode_cbor(&raw) {
                        let _ = self.repos.admit_attestation(att).await;
                    }
                }
            }
        }

        // Best-effort sync acknowledgement so foreground `gitiverse share` knows receipt completed cleanly.
        let ack_req = GitiverseRequest::SyncAck {
            repo_id,
            invite_id: ack_invite_id.map(str::to_owned),
        };
        let _ = self
            .send_manage_with_timeout(
                route,
                ack_req.to_manage_command(),
                repo_scope(&repo_id),
                read_token,
                Duration::from_secs(2),
            )
            .await;

        self.repos.effective_state(&repo_id).await
    }

    /// Synchronises `repo_id` from `preferred_peer`, recorded peer/token targets, or discovery fallback for unknown public repos.
    /// Collects all known collaborator `ActorId`s for `repo_id` across recorded peers, stored capability tokens, authorities, and COB authors.
    pub async fn collect_repo_peer_targets(&self, repo_id: &RepoId) -> Vec<ActorId> {
        let own_actor = self.actor_id();
        let mut targets: Vec<ActorId> = self
            .repos
            .list_repo_peers(repo_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|p| *p != own_actor)
            .collect();
        if let Ok(tokens) = self.tokens.list().await {
            for rec in tokens {
                let scope = CapabilityScope {
                    kind: rec.scope_kind,
                    path: rec.scope_path,
                };
                if scope_matches_repo(&scope, repo_id) {
                    for candidate in [rec.root_issuer, rec.issuer] {
                        if candidate != own_actor && !targets.contains(&candidate) {
                            targets.push(candidate);
                        }
                    }
                }
            }
        }
        if let Ok(st) = self.repos.effective_state(repo_id).await {
            for auth in st.authorities() {
                if auth != own_actor && !targets.contains(&auth) {
                    targets.push(auth);
                }
            }
        }
        if let Ok(authors) = self.repos.list_cob_authors(repo_id).await {
            for author in authors {
                if author != own_actor && !targets.contains(&author) {
                    targets.push(author);
                }
            }
        }
        targets
    }

    async fn collect_sealed_cob_ops(
        &self,
        repo_id: &RepoId,
    ) -> Result<Vec<SealedCobOps>, NodeError> {
        let mut cob_ops = Vec::new();
        for kind in [
            gitiverse_cob::governance::GOVERNANCE_KIND,
            gitiverse_cob::issue::ISSUE_KIND,
            gitiverse_cob::patch::PATCH_KIND,
        ] {
            for obj_id in self.repos.list_cob_object_ids(repo_id, kind).await? {
                let (ops_json, _) = self
                    .repos
                    .export_cob_ops(repo_id, kind, Some(&obj_id), &[])
                    .await?;
                if !ops_json.is_empty() {
                    cob_ops.push(SealedCobOps {
                        kind: kind.to_owned(),
                        object_id: obj_id,
                        ops_json,
                    });
                }
            }
        }
        Ok(cob_ops)
    }

    async fn resolve_peer_identity_key(
        &self,
        repo_id: &RepoId,
        peer: &ActorId,
    ) -> Option<IdentityKey> {
        let id = &*self.identity.node_identity();
        let verify_key = |key: IdentityKey| -> Option<IdentityKey> {
            if key.alg == IdentityKey::ALG_ES256
                && id.derive_device_id(&key.public_key) == *peer.as_device_id()
            {
                Some(key)
            } else {
                None
            }
        };

        if let Ok(Some(key)) = self.peers.identity_key_for(peer, id).await
            && let Some(valid) = verify_key(key)
        {
            return Some(valid);
        }
        {
            let hubs = self.hub_sessions.read().await;
            for hub in hubs.iter() {
                for entry in hub.session.directory().await {
                    if entry.device == *peer.as_device_id()
                        && let Some(valid) = verify_key(entry.advert.identity_key)
                    {
                        return Some(valid);
                    }
                }
            }
        }
        if let Ok(Some(manifest)) = self.repos.load_manifest(repo_id).await
            && manifest.founder == *peer
            && let Some(valid) = verify_key(manifest.founder_key)
        {
            return Some(valid);
        }
        if let Ok(Some(sr)) = self.repos.load_signed_refs_for(repo_id, peer).await
            && let Some(valid) = verify_key(sr.signer_key)
        {
            return Some(valid);
        }
        if let Ok(Some(key)) = self.repos.find_cob_author_key(repo_id, peer).await
            && let Some(valid) = verify_key(key)
        {
            return Some(valid);
        }
        None
    }

    async fn is_peer_access_revoked(
        &self,
        repo_id: &RepoId,
        peer: &ActorId,
        authorities: &[ActorId],
        invites: &[InviteRecord],
        rev_view: &wire_mesh_core::domain::revocation::RevocationView,
    ) -> bool {
        if authorities.contains(peer) {
            return false;
        }
        let peer_invites: Vec<&InviteRecord> = invites
            .iter()
            .filter(|rec| rec.repo_id == *repo_id && rec.redeemed_by.contains(peer))
            .collect();
        if !peer_invites.is_empty()
            && peer_invites.iter().all(|rec| {
                rec.revoked
                    || (!rec.issued_token_ids.is_empty()
                        && rec.issued_token_ids.iter().all(|tid_hex| {
                            hex::decode(tid_hex)
                                .map(|bytes| !rev_view.entries_for(&bytes).is_empty())
                                .unwrap_or(false)
                        }))
            })
        {
            return true;
        }
        if let Ok(Some(sr)) = self.repos.load_signed_refs_for(repo_id, peer).await
            && let Some(ref raw_tok) = sr.writer_token
            && let Ok(cose) = decode_exact::<CoseSign1>(raw_tok)
        {
            let verdict = verify_capability_token(
                &*self.identity.node_identity(),
                &*self.clock,
                &*self.revocations,
                &cose,
                Some(*peer.as_device_id()),
            )
            .await;
            if !matches!(verdict, TokenVerdict::Valid { .. }) {
                return true;
            }
        }
        false
    }

    /// Encrypts and publishes the current state of a `Private` repository to our `core/data` log on connected `HubMailbox`es for non-revoked known collaborators.
    pub async fn publish_private_update_to_mailboxes(
        &self,
        repo_id: &RepoId,
    ) -> Result<u64, NodeError> {
        let state = self.repos.effective_state(repo_id).await?;
        if state.visibility != RepoVisibility::Private {
            return Err(NodeError::AccessDenied(
                "publish_private_update_to_mailboxes is only valid for Private repositories"
                    .to_owned(),
            ));
        }
        let own_head = head_seq_for(&*self.storage, &self.identity.device_id())
            .await
            .map_err(NodeError::Core)?;
        if self.hub_sessions.read().await.is_empty() {
            return Ok(own_head);
        }

        let authorities = state.authorities();
        let invites = self.invites.list().await.unwrap_or_default();
        let rev_view = self.revocations.view_snapshot().await;
        let targets = self.collect_repo_peer_targets(repo_id).await;

        let mut active_peers = Vec::new();
        for peer in targets {
            if !self
                .is_peer_access_revoked(repo_id, &peer, &authorities, &invites, &rev_view)
                .await
            {
                active_peers.push(peer);
            }
        }
        let known_peers: Vec<ActorId> = active_peers.iter().copied().take(64).collect();

        let mut recipient_keys: Vec<(ActorId, IdentityKey)> = Vec::new();
        for peer in active_peers {
            if let Some(key) = self.resolve_peer_identity_key(repo_id, &peer).await {
                recipient_keys.push((peer, key));
            }
        }
        if recipient_keys.is_empty() {
            return Ok(own_head);
        }

        let signed_refs = self.repos.latest_signed_refs(repo_id).await?;
        let refs = self.repos.list_git_branch_and_tag_refs(repo_id).await?;
        let wants: Vec<String> = refs.values().cloned().collect();
        let pack_bytes = if wants.is_empty() {
            Vec::new()
        } else {
            self.repos.build_pack(repo_id, &wants, &[]).await?
        };
        let cob_ops = self.collect_sealed_cob_ops(repo_id).await?;

        let update = SealedPrivateUpdate {
            repo_id: *repo_id,
            signed_refs_cbor_hex: signed_refs.map(|sr| hex::encode(to_vec(&sr))),
            pack_bytes_hex: hex::encode(pack_bytes),
            cob_ops,
            known_peers,
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&update)?);

        let mut cek = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(cek.as_mut());
        let ephemeral = NodeIdentity::generate_es256();
        let eph_key = ephemeral.identity_key();
        let sender = self.actor_id();

        let mut aad = Vec::with_capacity(ActorId::SIZE + eph_key.public_key.len());
        aad.extend_from_slice(sender.as_bytes());
        aad.extend_from_slice(&eph_key.public_key);
        let payload_cipher = Aes256Gcm::new_from_slice(cek.as_slice())
            .map_err(|e| NodeError::Config(format!("invalid AES-256-GCM key: {e}")))?;
        let mut payload_nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut payload_nonce);
        let ciphertext = payload_cipher
            .encrypt(
                Nonce::from_slice(&payload_nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|e| {
                NodeError::Sync(format!("failed to encrypt private mailbox update: {e}"))
            })?;

        let mut wrapped_recipients = Vec::with_capacity(recipient_keys.len());
        for (recipient, rec_key) in recipient_keys {
            let Ok(shared) = ephemeral.derive_shared_secret(&rec_key).map(Zeroizing::new) else {
                continue;
            };
            let wrap_key =
                derive_private_update_wrap_key(&shared, &sender, &recipient, &eph_key.public_key)?;
            let wrap_cipher = Aes256Gcm::new_from_slice(wrap_key.as_slice())
                .map_err(|e| NodeError::Config(format!("invalid AES-256-GCM key: {e}")))?;
            let mut wrap_nonce = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut wrap_nonce);
            let wrapped_cek = wrap_cipher
                .encrypt(
                    Nonce::from_slice(&wrap_nonce),
                    Payload {
                        msg: cek.as_slice(),
                        aad: recipient.as_bytes(),
                    },
                )
                .map_err(|e| NodeError::Sync(format!("failed to wrap recipient CEK: {e}")))?;
            wrapped_recipients.push(WrappedRecipientKey {
                recipient,
                nonce_hex: hex::encode(wrap_nonce),
                wrapped_cek_hex: hex::encode(wrapped_cek),
            });
        }
        if wrapped_recipients.is_empty() {
            return Ok(own_head);
        }

        self.append_and_flush_mailbox(MailboxEntry::EncryptedPrivateUpdate {
            sender,
            ephemeral_alg: eph_key.alg,
            ephemeral_pub_hex: hex::encode(&eph_key.public_key),
            recipients: wrapped_recipients,
            nonce_hex: hex::encode(payload_nonce),
            ciphertext_hex: hex::encode(ciphertext),
        })
        .await
    }

    /// Synchronises `repo_id` from `preferred_peer`, recorded peer/token targets, or discovery fallback for unknown public repos.
    pub async fn sync_repo(
        &self,
        repo_id: RepoId,
        preferred_peer: Option<ActorId>,
        explicit_token: Option<CoseSign1>,
    ) -> Result<EffectiveRepoState, NodeError> {
        self.sync_repo_inner(repo_id, preferred_peer, explicit_token, None)
            .await
    }

    async fn sync_repo_inner(
        &self,
        repo_id: RepoId,
        preferred_peer: Option<ActorId>,
        explicit_token: Option<CoseSign1>,
        ack_invite_id: Option<&str>,
    ) -> Result<EffectiveRepoState, NodeError> {
        if let Some(peer) = preferred_peer {
            let before_sync = self.repo_mailbox_snapshot(&repo_id).await;
            if let Some(route) = self.resolve_route(&peer).await {
                match self
                    .sync_from_route_inner(&route, repo_id, explicit_token, ack_invite_id)
                    .await
                {
                    Ok(state) => {
                        let _ = self.repos.record_repo_peer(&repo_id, peer).await;
                        return Ok(state);
                    }
                    Err(NodeError::AccessDenied(msg)) => return Err(NodeError::AccessDenied(msg)),
                    Err(err) if matches!(route, PeerRoute::Relayed { .. }) => {
                        let _ = self.pull_mailbox_from_hubs(&peer).await?;
                        let after = self.repo_mailbox_snapshot(&repo_id).await;
                        let delivered_via_mailbox = after != before_sync
                            || (!matches!(
                                err,
                                NodeError::NotFound(_) | NodeError::RepoNotFound(_)
                            ) && self.mailbox_applied_repo(&peer, &repo_id));
                        if delivered_via_mailbox
                            && let Ok(state) = self.repos.effective_state(&repo_id).await
                        {
                            let _ = self.repos.record_repo_peer(&repo_id, peer).await;
                            return Ok(state);
                        }
                        return Err(err);
                    }
                    Err(err) => return Err(err),
                }
            }
            let _ = self.pull_mailbox_from_hubs(&peer).await?;
            if let Ok(state) = self.repos.effective_state(&repo_id).await {
                let _ = self.repos.record_repo_peer(&repo_id, peer).await;
                return Ok(state);
            }
            return Err(NodeError::NotFound(format!(
                "peer {peer} is unreachable and no offline mailbox state found for {repo_id}"
            )));
        }

        let own_actor = self.actor_id();
        let targeted_peers = self.collect_repo_peer_targets(&repo_id).await;
        let local_state = self.repos.effective_state(&repo_id).await.ok();
        let local_visibility = local_state.as_ref().map(|s| s.visibility);

        if !targeted_peers.is_empty() || local_visibility == Some(RepoVisibility::Private) {
            let mut pulled_mailboxes: BTreeSet<ActorId> = BTreeSet::new();
            let mut synced = None;
            let mut first_denied: Option<String> = None;
            let has_hubs = !self.hub_sessions.read().await.is_empty();
            let mut futs: Vec<BoxFuture<'_, PeerSyncOutcome>> =
                Vec::with_capacity(targeted_peers.len());
            for peer in &targeted_peers {
                let peer_id = *peer;
                let token_clone = explicit_token.clone();
                futs.push(Box::pin(async move {
                    let mut sync_res: Option<Result<EffectiveRepoState, NodeError>> = None;
                    let mut synced_ok = false;
                    if let Some(route) = self.resolve_route(&peer_id).await {
                        let res = self
                            .sync_from_route_inner(&route, repo_id, token_clone, ack_invite_id)
                            .await;
                        if res.is_ok() {
                            let _ = self.repos.record_repo_peer(&repo_id, peer_id).await;
                            synced_ok = true;
                        }
                        sync_res = Some(res);
                    }
                    let mut pulled_mailbox = false;
                    if !synced_ok || has_hubs {
                        let _ = self.pull_mailbox_from_hubs(&peer_id).await;
                        pulled_mailbox = true;
                    }
                    (peer_id, sync_res, pulled_mailbox)
                }));
            }
            for (peer_id, sync_res, pulled_mailbox) in join_all_vec(futs).await {
                if pulled_mailbox {
                    pulled_mailboxes.insert(peer_id);
                }
                match sync_res {
                    Some(Ok(st)) => synced = Some(st),
                    Some(Err(NodeError::AccessDenied(msg))) if first_denied.is_none() => {
                        first_denied = Some(msg);
                    }
                    _ => {}
                }
            }
            if local_visibility == Some(RepoVisibility::Private)
                && !self.hub_sessions.read().await.is_empty()
            {
                // Skip scanning directory strangers once a peer synced or local state already identifies collaborators; keep discovery only for cold newcomer gaps.
                if synced.is_none() && (local_state.is_none() || targeted_peers.is_empty()) {
                    let mut extra_peers = Vec::new();
                    if let Ok(known_peers) = self.peers.list().await {
                        for p in known_peers {
                            if p.actor_id != own_actor
                                && !pulled_mailboxes.contains(&p.actor_id)
                                && !extra_peers.contains(&p.actor_id)
                            {
                                extra_peers.push(p.actor_id);
                            }
                        }
                    }
                    {
                        let hubs = self.hub_sessions.read().await;
                        for hub in hubs.iter() {
                            for entry in hub.session.directory().await {
                                let candidate = ActorId(entry.device);
                                if candidate != own_actor
                                    && !pulled_mailboxes.contains(&candidate)
                                    && !extra_peers.contains(&candidate)
                                {
                                    extra_peers.push(candidate);
                                }
                            }
                        }
                    }
                    let extra_batch: Vec<ActorId> = extra_peers.into_iter().take(32).collect();
                    if !extra_batch.is_empty() {
                        let hubs = self.hub_sessions.read().await.clone();
                        for hub in hubs {
                            let mut sent = false;
                            for candidate in &extra_batch {
                                let target_dev = *candidate.as_device_id();
                                let current_head =
                                    head_seq_for(&*self.storage, &target_dev).await.unwrap_or(0);
                                {
                                    let mut map = hub
                                        .mailbox_confirm
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    map.insert(target_dev, current_head);
                                }
                                if hub
                                    .session
                                    .send_data_frame(DataFrame::Request(DataRequestFrame {
                                        peer: target_dev,
                                        from_seq: current_head,
                                    }))
                                    .await
                                    .is_ok()
                                {
                                    sent = true;
                                }
                            }
                            if sent {
                                let deadline =
                                    tokio::time::Instant::now() + Duration::from_millis(300);
                                loop {
                                    let remaining = deadline
                                        .saturating_duration_since(tokio::time::Instant::now());
                                    if remaining.is_zero() {
                                        break;
                                    }
                                    let notified = hub.mailbox_notify.notified();
                                    if tokio::time::timeout(remaining, notified).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        for candidate in extra_batch {
                            pulled_mailboxes.insert(candidate);
                        }
                    }
                }
                for discovered in self.collect_repo_peer_targets(&repo_id).await {
                    if discovered != own_actor && pulled_mailboxes.insert(discovered) {
                        let _ = self.pull_mailbox_from_hubs(&discovered).await;
                    }
                }
            }
            if let Ok(st) = self.repos.effective_state(&repo_id).await {
                return Ok(st);
            }
            if let Some(st) = synced {
                return Ok(st);
            }
            if let Some(msg) = first_denied {
                return Err(NodeError::AccessDenied(msg));
            }
            return Err(NodeError::RepoNotFound(repo_id.to_string()));
        }

        let mut direct_routes: Vec<(ActorId, PeerRoute)> = Vec::new();
        let mut seen_peers: BTreeSet<ActorId> = BTreeSet::new();
        {
            let direct = self.direct_sessions.read().await;
            for s in direct.iter() {
                if !s.is_closed() && s.peer != own_actor && seen_peers.insert(s.peer) {
                    direct_routes.push((s.peer, PeerRoute::Direct(Arc::clone(s))));
                }
            }
        }
        let mut relayed_routes: Vec<(ActorId, PeerRoute)> = Vec::new();
        if local_state.is_none() {
            let hubs = self.hub_sessions.read().await;
            for hub in hubs.iter() {
                for entry in hub.session.directory().await {
                    if entry.device != self.identity.device_id() {
                        let peer = ActorId(entry.device);
                        if seen_peers.insert(peer) {
                            relayed_routes.push((
                                peer,
                                PeerRoute::Relayed {
                                    hub: Arc::clone(hub),
                                    target: peer,
                                },
                            ));
                        }
                    }
                }
            }
        }

        let mut synced = None;
        if !direct_routes.is_empty() {
            let mut direct_futs: Vec<BoxFuture<'_, Option<(ActorId, EffectiveRepoState)>>> =
                Vec::with_capacity(direct_routes.len());
            for (peer, route) in direct_routes {
                let token_clone = explicit_token.clone();
                direct_futs.push(Box::pin(async move {
                    match self
                        .sync_from_route_inner(&route, repo_id, token_clone, ack_invite_id)
                        .await
                    {
                        Ok(st) => Some((peer, st)),
                        Err(_) => None,
                    }
                }));
            }
            for item in join_all_vec(direct_futs).await.into_iter().flatten() {
                let _ = self.repos.record_repo_peer(&repo_id, item.0).await;
                synced = Some(item.1);
            }
        }

        if synced.is_none() && !relayed_routes.is_empty() {
            for batch in relayed_routes.chunks(16) {
                let mut probe_futs: Vec<BoxFuture<'_, Option<(ActorId, PeerRoute)>>> =
                    Vec::with_capacity(batch.len());
                for (peer, route) in batch {
                    let peer_id = *peer;
                    let route_clone = route.clone();
                    let token_clone = explicit_token.clone();
                    probe_futs.push(Box::pin(async move {
                        if self
                            .fetch_remote_repo_info_with_timeout(
                                &route_clone,
                                repo_id,
                                token_clone,
                                RELAY_PROBE_TIMEOUT,
                            )
                            .await
                            .is_ok()
                        {
                            Some((peer_id, route_clone))
                        } else {
                            None
                        }
                    }));
                }
                let responders: Vec<(ActorId, PeerRoute)> = join_all_vec(probe_futs)
                    .await
                    .into_iter()
                    .flatten()
                    .collect();
                if !responders.is_empty() {
                    let mut sync_futs: Vec<BoxFuture<'_, Option<(ActorId, EffectiveRepoState)>>> =
                        Vec::with_capacity(responders.len());
                    for (peer, route) in responders {
                        let token_clone = explicit_token.clone();
                        sync_futs.push(Box::pin(async move {
                            match self
                                .sync_from_route_inner(&route, repo_id, token_clone, ack_invite_id)
                                .await
                            {
                                Ok(st) => Some((peer, st)),
                                Err(_) => None,
                            }
                        }));
                    }
                    for item in join_all_vec(sync_futs).await.into_iter().flatten() {
                        let _ = self.repos.record_repo_peer(&repo_id, item.0).await;
                        synced = Some(item.1);
                    }
                    if synced.is_some() {
                        break;
                    }
                }
            }
        }

        // Also pull mailboxes of all known peers concurrently when repository discovery still needs state.
        if synced.is_none() {
            let known_peers: Vec<ActorId> = self
                .peers
                .list()
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|p| p.actor_id)
                .filter(|id| *id != own_actor)
                .collect();
            if !known_peers.is_empty() {
                let mut mb_futs: Vec<BoxFuture<'_, ()>> = Vec::with_capacity(known_peers.len());
                for peer_id in known_peers {
                    mb_futs.push(Box::pin(async move {
                        let _ = self.pull_mailbox_from_hubs(&peer_id).await;
                    }));
                }
                let _ = join_all_vec(mb_futs).await;
            }
        }

        if let Some(st) = synced {
            return Ok(st);
        }
        self.repos.effective_state(&repo_id).await
    }

    /// Best-effort background synchronisation sweep across every locally known repository.
    pub async fn sync_all_known_repos(&self) {
        let Ok(repos) = self.repos.list_repos().await else {
            return;
        };
        for repo in repos {
            let _ = self.sync_repo(repo.repo_id, None, None).await;
        }
    }

    /// Publishes a repository's current state to connected `HubMailbox`es (plaintext for `Public`, recipient-encrypted for `Private`).
    pub async fn publish_repo_to_mailboxes(&self, repo_id: &RepoId) -> Result<u64, NodeError> {
        let state = self.repos.effective_state(repo_id).await?;
        if state.visibility == RepoVisibility::Private {
            return self.publish_private_update_to_mailboxes(repo_id).await;
        }
        let Some(manifest) = self.repos.load_manifest(repo_id).await? else {
            return Err(NodeError::NotFound(format!(
                "genesis manifest missing for {repo_id}"
            )));
        };
        let signed_refs = self.repos.latest_signed_refs(repo_id).await?;
        let refs = self.repos.list_git_branch_and_tag_refs(repo_id).await?;
        let wants: Vec<String> = refs.values().cloned().collect();
        let pack_bytes = if wants.is_empty() {
            Vec::new()
        } else {
            self.repos.build_pack(repo_id, &wants, &[]).await?
        };

        let snapshot_entry = MailboxEntry::RepoSnapshot {
            manifest_cbor_hex: hex::encode(manifest.encode_cbor()),
            signed_refs_cbor_hex: signed_refs.map(|sr| hex::encode(to_vec(&sr))),
            pack_bytes_hex: hex::encode(pack_bytes),
        };
        self.append_and_flush_mailbox(snapshot_entry).await?;

        for kind in [
            gitiverse_cob::governance::GOVERNANCE_KIND,
            gitiverse_cob::issue::ISSUE_KIND,
            gitiverse_cob::patch::PATCH_KIND,
        ] {
            for obj_id in self.repos.list_cob_object_ids(repo_id, kind).await? {
                let (ops_json, _) = self
                    .repos
                    .export_cob_ops(repo_id, kind, Some(&obj_id), &[])
                    .await?;
                if !ops_json.is_empty() {
                    self.append_and_flush_mailbox(MailboxEntry::CobOps {
                        repo_id: *repo_id,
                        kind: kind.to_owned(),
                        object_id: obj_id,
                        ops_json,
                    })
                    .await?;
                }
            }
        }
        head_seq_for(&*self.storage, &self.identity.device_id())
            .await
            .map_err(NodeError::Core)
    }

    /// Appends one [`MailboxEntry`] to our local `core/data` log and flushes to all connected hubs.
    pub async fn append_and_flush_mailbox(&self, entry: MailboxEntry) -> Result<u64, NodeError> {
        let payload = serde_json::to_vec(&entry)?;
        let seq = {
            let _guard = self.data_log_lock.lock().await;
            let (seq, _) = append_own_entry(&*self.storage, &self.identity.device_id(), payload)
                .await
                .map_err(|e| NodeError::Core(CoreError::Storage(e.to_string())))?;
            seq
        };
        self.flush_own_log_to_hubs().await?;
        Ok(seq)
    }

    /// Pushes any unsynced entries of our own `core/data` log to every connected hub and waits for durability confirmation.
    pub async fn flush_own_log_to_hubs(&self) -> Result<(), NodeError> {
        let own = self.identity.device_id();
        let own_head = head_seq_for(&*self.storage, &own).await?;
        if own_head == 0 {
            return Ok(());
        }
        let hubs = self.hub_sessions.read().await.clone();
        for hub in hubs {
            let prev_confirmed = *hub
                .mailbox_confirm
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&own)
                .unwrap_or(&0);
            if prev_confirmed >= own_head {
                continue;
            }
            // Announce our local head via `DataHave` so `HubMailbox` requests strictly from its stored `head_seq`, avoiding `Gap` rejections after daemon restarts.
            hub.session
                .send_data_frame(DataFrame::Have(DataHaveFrame {
                    peer: own,
                    head_seq: own_head,
                }))
                .await?;
            // Also probe the latest sequence so an already up-to-date hub responds immediately with `DataEntries`.
            let probe_from = own_head.saturating_sub(1);
            hub.session
                .send_data_frame(DataFrame::Request(DataRequestFrame {
                    peer: own,
                    from_seq: probe_from,
                }))
                .await?;

            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let confirmed = *hub
                    .mailbox_confirm
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&own)
                    .unwrap_or(&0);
                if confirmed >= own_head {
                    break;
                }
                let notified = hub.mailbox_notify.notified();
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Pulls `target_peer`'s `core/data` log from connected `HubMailbox`es and replays newly received entries.
    pub async fn pull_mailbox_from_hubs(&self, target_peer: &ActorId) -> Result<u64, NodeError> {
        let target_dev = *target_peer.as_device_id();
        let hubs = self.hub_sessions.read().await.clone();
        if hubs.is_empty() {
            return Ok(head_seq_for(&*self.storage, &target_dev).await?);
        }
        for hub in hubs {
            loop {
                let current_head = {
                    let _guard = hub.data_lock.lock().await;
                    head_seq_for(&*self.storage, &target_dev).await?
                };
                let start_epoch = hub.reply_epoch(&target_dev);
                {
                    let mut map = hub
                        .mailbox_confirm
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    map.insert(target_dev, current_head);
                }
                hub.session
                    .send_data_frame(DataFrame::Request(DataRequestFrame {
                        peer: target_dev,
                        from_seq: current_head,
                    }))
                    .await?;

                let deadline = tokio::time::Instant::now() + Duration::from_millis(1_000);
                loop {
                    let notified = hub.mailbox_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if hub.reply_epoch(&target_dev) > start_epoch {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero()
                        || tokio::time::timeout(remaining, notified).await.is_err()
                    {
                        break;
                    }
                }
                // Wait for any in-flight `replay_new_mailbox_entries` holding `hub.data_lock` to complete.
                let new_head = {
                    let _guard = hub.data_lock.lock().await;
                    head_seq_for(&*self.storage, &target_dev).await?
                };
                if new_head == current_head {
                    break;
                }
            }
        }
        Ok(head_seq_for(&*self.storage, &target_dev).await?)
    }

    /// Mints a repository capability token under the local identity.
    pub async fn mint_repo_token(
        &self,
        repo_id: RepoId,
        bearer: ActorId,
        capability: &str,
        expires_secs: u64,
        delegations_remaining: Option<u64>,
    ) -> Result<(Vec<u8>, CoseSign1), NodeError> {
        let state = self.repos.effective_state(&repo_id).await?;
        let is_authority = state.authorities().contains(&self.actor_id());
        let child_hops = delegations_remaining.unwrap_or(0);
        let now = self.clock.now_unix_ms();
        let requested_expires = now.saturating_add(expires_secs.saturating_mul(1_000));

        let (parent_opt, effective_expires, effective_delegations) = if is_authority {
            (None, requested_expires, delegations_remaining)
        } else {
            let min_hops = child_hops.saturating_add(1);
            let Some((parent_tok, parent_expires, parent_rem)) = self
                .tokens
                .find_delegable_for_repo(
                    &repo_id,
                    capability,
                    self.actor_id(),
                    min_hops,
                    &*self.identity.node_identity(),
                    &*self.clock,
                    &*self.revocations,
                )
                .await?
            else {
                return Err(NodeError::AccessDenied(format!(
                    "actor {} is neither a repository authority nor holds a delegable {capability:?} token with >= {min_hops} hops for {repo_id}",
                    self.actor_id()
                )));
            };
            let max_child_hops = match parent_rem {
                None => child_hops,
                Some(rem) => child_hops.min(rem.saturating_sub(1)),
            };
            (
                Some(parent_tok),
                requested_expires.min(parent_expires),
                Some(max_child_hops),
            )
        };

        let mut token_id = vec![0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut token_id);
        let token = mint_capability_token(MintCapabilityToken {
            identity: &*self.identity.node_identity(),
            clock: &*self.clock,
            token_id: token_id.clone(),
            bearer: *bearer.as_device_id(),
            capability: CapabilityVerb(capability.to_owned()),
            scope: repo_scope(&repo_id),
            expires: effective_expires,
            not_before: None,
            delegations_remaining: effective_delegations,
            parent: parent_opt.as_ref(),
            conditions: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
        })
        .await?;
        Ok((token_id, token))
    }

    /// Mints and pushes a capability token to `bearer` over `capability.grant` (`wire-mesh`).
    pub async fn grant_repo_token(
        &self,
        repo_id: RepoId,
        bearer: ActorId,
        capability: &str,
        expires_secs: u64,
        delegations_remaining: Option<u64>,
    ) -> Result<(Vec<u8>, CoseSign1), NodeError> {
        let (token_id, token) = self
            .mint_repo_token(
                repo_id,
                bearer,
                capability,
                expires_secs,
                delegations_remaining,
            )
            .await?;
        let route = self.resolve_route(&bearer).await.ok_or_else(|| {
            NodeError::NotFound(format!(
                "peer {bearer} is not connected directly or via hub"
            ))
        })?;
        let scope = repo_scope(&repo_id);
        let outcome = match route {
            PeerRoute::Direct(s) => {
                send_capability_grant(
                    &*s.session,
                    capability,
                    &token,
                    scope,
                    Some(DEFAULT_REQUEST_TIMEOUT),
                )
                .await?
            }
            PeerRoute::Relayed { hub, target } => {
                send_capability_grant_via(
                    &hub.session,
                    target.0,
                    capability,
                    &token,
                    scope,
                    Some(DEFAULT_REQUEST_TIMEOUT),
                )
                .await?
            }
        };
        match outcome {
            ManageOutcome::Ok(_) => Ok((token_id, token)),
            ManageOutcome::Error(err) => Err(outcome_to_node_error(err)),
        }
    }

    /// Requests a capability token from `peer` via `capability.request` and stores it on approval.
    pub async fn request_repo_token(
        &self,
        peer: ActorId,
        repo_id: RepoId,
        capability: &str,
        valid_secs: Option<u64>,
    ) -> Result<CoseSign1, NodeError> {
        let route = self
            .resolve_route(&peer)
            .await
            .ok_or_else(|| NodeError::NotFound(format!("peer {peer} is not connected")))?;
        let scope = repo_scope(&repo_id);
        let valid_until = valid_secs.map(|s| self.clock.now_unix_ms().saturating_add(s * 1_000));
        let grant_ok = match route {
            PeerRoute::Direct(s) => request_capability(
                &*s.session,
                capability,
                scope,
                Some(DEFAULT_REQUEST_TIMEOUT),
                valid_until,
                None,
            )
            .await
            .map_err(|e| NodeError::AccessDenied(e.to_string()))?,
            PeerRoute::Relayed { hub, target } => request_capability_via(
                &hub.session,
                target.0,
                capability,
                scope,
                Some(DEFAULT_REQUEST_TIMEOUT),
                valid_until,
                None,
            )
            .await
            .map_err(|e| NodeError::AccessDenied(e.to_string()))?,
        };
        self.tokens
            .verify_and_store(
                &grant_ok.granted_token,
                &*self.identity.node_identity(),
                &*self.clock,
                &*self.revocations,
            )
            .await?;
        Ok(grant_ok.granted_token)
    }

    /// Revokes `token_id`, persists the revocation entry in `RevocationStore`, and broadcasts `revocation-announce` to connected peers.
    pub async fn revoke_token(&self, token_id: Vec<u8>) -> Result<(), NodeError> {
        let now = self.clock.now_unix_ms();
        let entry =
            mint_revocation_entry(&*self.identity.node_identity(), token_id.clone(), now).await?;
        self.revocations
            .admit_and_persist(&*self.identity.node_identity(), entry.clone())
            .await?;
        let _ = self.tokens.remove(&hex::encode(&token_id)).await;

        let direct = self.direct_sessions.read().await.clone();
        for s in direct {
            let _ = s
                .session
                .send_revocation_announce(vec![entry.clone()])
                .await;
        }
        let _ = self
            .append_and_flush_mailbox(MailboxEntry::Revocation {
                entry_cbor_hex: hex::encode(to_vec(&entry.0)),
            })
            .await;
        Ok(())
    }

    /// Creates a capability-scoped magic-link invitation for `repo_id`, optionally publishing an AES-256-GCM sealed bundle to connected `HubMailbox`es for offline recipients.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_invite(
        &self,
        repo_id: RepoId,
        capability: &str,
        expires_secs: u64,
        max_uses: u32,
        delegations_remaining: Option<u64>,
        offline_mailbox: bool,
        https_launcher_base: Option<&str>,
    ) -> Result<InviteCreateResult, NodeError> {
        if !matches!(capability, CAP_READ | CAP_WRITE | CAP_MAINTAIN) {
            return Err(NodeError::InvalidInput(format!(
                "invite capability must be read, write, or maintain (got {capability:?})"
            )));
        }
        let state = self.repos.effective_state(&repo_id).await?;
        let is_authority = state.authorities().contains(&self.actor_id());
        let requested_hops = delegations_remaining.unwrap_or(0);
        let can_publish_offline = if is_authority {
            true
        } else {
            let live_hops = requested_hops.saturating_add(1);
            let has_live = self
                .tokens
                .find_delegable_for_repo(
                    &repo_id,
                    capability,
                    self.actor_id(),
                    live_hops,
                    &*self.identity.node_identity(),
                    &*self.clock,
                    &*self.revocations,
                )
                .await?
                .is_some();
            if !has_live {
                return Err(NodeError::AccessDenied(format!(
                    "actor {} is neither a repository authority nor holds a delegable {capability:?} token with >= {live_hops} hops for {repo_id}",
                    self.actor_id()
                )));
            }
            let offline_hops = requested_hops.saturating_add(2);
            self.tokens
                .find_delegable_for_repo(
                    &repo_id,
                    capability,
                    self.actor_id(),
                    offline_hops,
                    &*self.identity.node_identity(),
                    &*self.clock,
                    &*self.revocations,
                )
                .await?
                .is_some()
        };

        let mut invite_code = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut invite_code);

        let parent_token_id_hex =
            if offline_mailbox && can_publish_offline && !self.hub_sessions.read().await.is_empty()
            {
                let (_, parent_hex) = self
                    .publish_encrypted_invite_to_mailboxes(
                        &repo_id,
                        &invite_code,
                        capability,
                        expires_secs,
                        requested_hops,
                    )
                    .await?;
                Some(parent_hex)
            } else {
                None
            };

        let record = self
            .invites
            .create(
                &invite_code,
                repo_id,
                capability.to_owned(),
                self.clock.now_unix_ms(),
                expires_secs,
                expires_secs,
                max_uses,
                Some(requested_hops),
                parent_token_id_hex,
            )
            .await?;

        let direct_addr = {
            let addrs = self.listen_addrs.read().await;
            filter_unspecified_addresses(&addrs).into_iter().next()
        };
        let default_hub_norm = normalize_hub_url(DEFAULT_PUBLIC_HUB);
        let hub_url = {
            let hubs = self.hub_sessions.read().await;
            let live_non_default = hubs
                .iter()
                .map(|h| h.address.clone())
                .find(|a| normalize_hub_url(a) != default_hub_norm);
            match live_non_default {
                Some(addr) => Some(addr),
                None => {
                    let cfg = self.config.read().await;
                    cfg.upstream_hubs
                        .iter()
                        .map(|h| normalize_hub_url(&parse_peer_address(h).0))
                        .find(|a| !a.is_empty() && a != &default_hub_norm)
                }
            }
        };

        let payload = InvitePayload::new(
            repo_id,
            self.actor_id(),
            invite_code,
            direct_addr,
            hub_url,
            Some(state.name),
            Some(capability.to_owned()),
        );
        let payload_fragment = payload.encode_fragment();
        let uri = payload.to_uri();
        let web_base = {
            let live_web = self.web_listen_addr.read().await.clone();
            let cfg_web = self.config.read().await.web_listen_addr.clone();
            let addr = live_web
                .or(cfg_web)
                .unwrap_or_else(|| DEFAULT_WEB_LISTEN_ADDR.to_owned());
            format!("http://{addr}")
        };
        let local_web_url = payload.to_local_web_url(&web_base);
        let launcher_base = https_launcher_base
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_HTTPS_LAUNCHER_BASE);
        let https_launcher_url = payload.to_https_launcher_url(launcher_base);

        Ok(InviteCreateResult {
            record,
            payload_fragment,
            uri,
            local_web_url,
            https_launcher_url,
        })
    }

    /// Revokes an invitation (preventing further live redemptions) and revokes any sealed offline parent token / issued tokens.
    pub async fn revoke_invite(&self, invite_id_hex: &str) -> Result<InviteRecord, NodeError> {
        let record = self.invites.revoke(invite_id_hex).await?;
        if let Some(ref parent_hex) = record.parent_token_id_hex
            && let Ok(parent_bytes) = hex::decode(parent_hex)
        {
            let _ = self.revoke_token(parent_bytes).await;
        }
        for tok_hex in &record.issued_token_ids {
            if let Ok(tok_bytes) = hex::decode(tok_hex) {
                let _ = self.revoke_token(tok_bytes).await;
            }
        }
        Ok(record)
    }

    /// Redeems a parsed magic-link [`InvitePayload`] live over `wire-mesh` `invite.redeem`, falling back to encrypted `HubMailbox` delivery when the sender is offline.
    pub async fn redeem_invite(
        self: &Arc<Self>,
        payload: &InvitePayload,
    ) -> Result<InviteRedeemResult, NodeError> {
        if payload.version != INVITE_LINK_VERSION {
            return Err(NodeError::InvalidInput(format!(
                "unsupported invite version {}",
                payload.version
            )));
        }

        if payload.peer_actor == self.actor_id() {
            let repo = self.repos.effective_state(&payload.repo_id).await?;
            return Ok(InviteRedeemResult {
                repo,
                capability: payload
                    .capability
                    .clone()
                    .unwrap_or_else(|| CAP_MAINTAIN.to_owned()),
                peer_actor: self.actor_id(),
                redeemed_via: "local".to_owned(),
            });
        }

        let peer_addrs = payload
            .direct_addr
            .iter()
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .collect();
        let _ = self
            .peers
            .upsert_peer(
                payload.peer_actor,
                peer_addrs,
                None,
                self.clock.now_unix_ms(),
                None,
            )
            .await;

        if let Some(ref raw_hub) = payload.hub_url {
            let (clean, expected) = parse_peer_address(raw_hub);
            let norm = normalize_hub_url(&clean);
            if !norm.is_empty() {
                let already = self
                    .hub_sessions
                    .read()
                    .await
                    .iter()
                    .any(|h| h.address == norm);
                if !already {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        self.connect_hub_resolved(&norm, expected),
                    )
                    .await;
                }
            }
        }

        if self.resolve_route(&payload.peer_actor).await.is_none()
            && let Some(ref addr) = payload.direct_addr
        {
            let _ = tokio::time::timeout(
                AUTO_DIAL_TIMEOUT,
                self.connect_peer(addr, Some(payload.peer_actor)),
            )
            .await;
        }

        // Wait briefly for configured upstream hubs to connect and exchange directory routes.
        if self.resolve_route(&payload.peer_actor).await.is_none()
            && !self.config.read().await.upstream_hubs.is_empty()
        {
            for _ in 0..40 {
                if self.resolve_route(&payload.peer_actor).await.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        let mut live_err: Option<NodeError> = None;
        if let Some(route) = self.resolve_route(&payload.peer_actor).await {
            let req = GitiverseRequest::InviteRedeem {
                repo_id: payload.repo_id,
                invite_code: payload.invite_code.to_vec(),
            };
            match self
                .send_manage(
                    &route,
                    req.to_manage_command(),
                    repo_scope(&payload.repo_id),
                    None,
                )
                .await
            {
                Ok(outcome) => match parse_gitiverse_outcome(outcome) {
                    Ok(GitiverseResponse::InviteRedeem {
                        repo_id,
                        granted_token_cbor,
                        capability,
                    }) => {
                        if repo_id != payload.repo_id {
                            return Err(NodeError::Sync(
                                "invite response repo_id mismatch".to_owned(),
                            ));
                        }
                        let token: CoseSign1 = decode_exact(&granted_token_cbor)?;
                        let verdict = verify_capability_token(
                            &*self.identity.node_identity(),
                            &*self.clock,
                            &*self.revocations,
                            &token,
                            Some(self.identity.device_id()),
                        )
                        .await;
                        let TokenVerdict::Valid { claims, .. } = verdict else {
                            return Err(NodeError::AccessDenied(
                                "returned invite capability token failed verification".to_owned(),
                            ));
                        };
                        if !scope_matches_repo(&claims.scope, &payload.repo_id) {
                            return Err(NodeError::AccessDenied(
                                "returned invite token scope does not match repository".to_owned(),
                            ));
                        }
                        self.tokens
                            .verify_and_store(
                                &token,
                                &*self.identity.node_identity(),
                                &*self.clock,
                                &*self.revocations,
                            )
                            .await?;
                        let _ = self
                            .repos
                            .record_repo_peer(&payload.repo_id, payload.peer_actor)
                            .await;
                        let ack_invite_id = payload.invite_id_hex();
                        let repo = self
                            .sync_repo_inner(
                                payload.repo_id,
                                Some(payload.peer_actor),
                                Some(token),
                                Some(ack_invite_id.as_str()),
                            )
                            .await?;
                        return Ok(InviteRedeemResult {
                            repo,
                            capability,
                            peer_actor: payload.peer_actor,
                            redeemed_via: "live".to_owned(),
                        });
                    }
                    Err(NodeError::AccessDenied(msg)) => return Err(NodeError::AccessDenied(msg)),
                    Err(NodeError::NotFound(msg)) => return Err(NodeError::NotFound(msg)),
                    Err(NodeError::InvalidInput(msg)) => return Err(NodeError::InvalidInput(msg)),
                    Ok(other) => {
                        return Err(NodeError::Sync(format!(
                            "unexpected response to invite.redeem: {}",
                            other.verb()
                        )));
                    }
                    Err(err @ (NodeError::Core(_) | NodeError::Sync(_))) => {
                        // Fall through to encrypted HubMailbox if sender went offline mid-request.
                        live_err = Some(err);
                    }
                    Err(err) => return Err(err),
                },
                Err(err) => {
                    // Transport unreachable/timed out; fall through to encrypted HubMailbox.
                    live_err = Some(err);
                }
            }
        }

        if self.hub_sessions.read().await.is_empty()
            && let Some(err) = live_err
        {
            return Err(err);
        }

        self.pull_encrypted_invite_from_mailboxes(payload).await
    }

    async fn publish_encrypted_invite_to_mailboxes(
        &self,
        repo_id: &RepoId,
        invite_code: &[u8; 16],
        capability: &str,
        expires_secs: u64,
        child_delegations: u64,
    ) -> Result<(u64, String), NodeError> {
        let Some(manifest) = self.repos.load_manifest(repo_id).await? else {
            return Err(NodeError::NotFound(format!(
                "genesis manifest missing for {repo_id}"
            )));
        };
        let signed_refs = self.repos.latest_signed_refs(repo_id).await?;
        let refs = self.repos.list_git_branch_and_tag_refs(repo_id).await?;
        let wants: Vec<String> = refs.values().cloned().collect();
        let pack_bytes = if wants.is_empty() {
            Vec::new()
        } else {
            self.repos.build_pack(repo_id, &wants, &[]).await?
        };
        let cob_ops = self.collect_sealed_cob_ops(repo_id).await?;

        let ephemeral = NodeIdentity::generate_es256();
        let ephemeral_secret = ephemeral.export_secret();
        let (parent_token_id, parent_token) = self
            .mint_repo_token(
                *repo_id,
                ActorId(*ephemeral.device_id()),
                capability,
                expires_secs,
                Some(child_delegations.saturating_add(1)),
            )
            .await?;

        let bundle = SealedPrivateRepoBundle {
            manifest_cbor_hex: hex::encode(manifest.encode_cbor()),
            signed_refs_cbor_hex: signed_refs.map(|sr| hex::encode(to_vec(&sr))),
            pack_bytes_hex: hex::encode(pack_bytes),
            cob_ops,
            parent_token_cbor_hex: hex::encode(to_vec(&parent_token)),
            ephemeral_es256_secret_hex: hex::encode(ephemeral_secret.as_slice()),
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&bundle)?);

        let invite_id_hex = InvitePayload::invite_id_hex_for_code(invite_code);
        let key = derive_invite_bundle_key(invite_code, repo_id, &self.actor_id())?;
        let cipher = Aes256Gcm::new_from_slice(key.as_slice())
            .map_err(|e| NodeError::Config(format!("invalid AES-256-GCM key: {e}")))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: invite_id_hex.as_bytes(),
                },
            )
            .map_err(|e| {
                NodeError::Sync(format!("failed to encrypt private mailbox bundle: {e}"))
            })?;

        let seq = self
            .append_and_flush_mailbox(MailboxEntry::EncryptedRepoBundle {
                invite_id_hex,
                nonce_hex: hex::encode(nonce_bytes),
                ciphertext_hex: hex::encode(ciphertext),
            })
            .await?;
        Ok((seq, hex::encode(parent_token_id)))
    }

    async fn pull_encrypted_invite_from_mailboxes(
        &self,
        payload: &InvitePayload,
    ) -> Result<InviteRedeemResult, NodeError> {
        if self.hub_sessions.read().await.is_empty() {
            return Err(NodeError::NotFound(format!(
                "sender {} is offline and no relay hub is connected",
                payload.peer_actor
            )));
        }
        let _ = self.pull_mailbox_from_hubs(&payload.peer_actor).await?;
        let raw_entries =
            read_entries(&*self.storage, payload.peer_actor.as_device_id(), 0).await?;
        let target_id = payload.invite_id_hex();
        let mut matched_bundle: Option<(String, String)> = None;
        for raw in raw_entries.into_iter().rev() {
            if let Ok(MailboxEntry::EncryptedRepoBundle {
                invite_id_hex,
                nonce_hex,
                ciphertext_hex,
            }) = serde_json::from_slice::<MailboxEntry>(&raw)
                && invite_id_hex == target_id
            {
                matched_bundle = Some((nonce_hex, ciphertext_hex));
                break;
            }
        }
        let Some((nonce_hex, ciphertext_hex)) = matched_bundle else {
            return Err(NodeError::NotFound(format!(
                "sender {} is offline and no encrypted invite bundle was found",
                payload.peer_actor
            )));
        };

        let nonce_bytes = hex::decode(&nonce_hex)
            .map_err(|e| NodeError::InvalidInput(format!("invalid bundle nonce hex: {e}")))?;
        if nonce_bytes.len() != 12 {
            return Err(NodeError::InvalidInput(
                "encrypted invite bundle nonce must be 12 bytes".to_owned(),
            ));
        }
        let ciphertext = hex::decode(&ciphertext_hex)
            .map_err(|e| NodeError::InvalidInput(format!("invalid bundle ciphertext hex: {e}")))?;

        let key =
            derive_invite_bundle_key(&payload.invite_code, &payload.repo_id, &payload.peer_actor)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_slice())
            .map_err(|e| NodeError::Config(format!("invalid AES-256-GCM key: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext.as_slice(),
                        aad: target_id.as_bytes(),
                    },
                )
                .map_err(|_| {
                    NodeError::AccessDenied(
                        "failed to decrypt private invite bundle with magic link secret".to_owned(),
                    )
                })?,
        );
        let bundle: SealedPrivateRepoBundle = serde_json::from_slice(plaintext.as_slice())?;

        let manifest_bytes = hex::decode(&bundle.manifest_cbor_hex)
            .map_err(|e| NodeError::InvalidInput(format!("invalid manifest hex: {e}")))?;
        let manifest: RepoManifest = decode_exact(&manifest_bytes)?;
        manifest.verify(&*self.identity.node_identity()).await?;
        if manifest.repo_id() != payload.repo_id {
            return Err(NodeError::AccessDenied(
                "encrypted bundle manifest repo_id does not match magic link".to_owned(),
            ));
        }

        let mut allowed_authorities = vec![manifest.founder];
        for m in &manifest.maintainers {
            if !allowed_authorities.contains(m) {
                allowed_authorities.push(*m);
            }
        }
        let mut gov_dag = Dag::new();
        for cob in &bundle.cob_ops {
            if cob.kind == gitiverse_cob::governance::GOVERNANCE_KIND {
                for raw_op in &cob.ops_json {
                    let op: DagOp<GovernanceAction> = serde_json::from_slice(raw_op)?;
                    gov_dag
                        .insert_verified(
                            op,
                            &*self.identity.node_identity(),
                            Some(&payload.repo_id),
                            Some(gitiverse_cob::governance::GOVERNANCE_KIND),
                        )
                        .await?;
                }
            }
        }
        if !gov_dag.is_empty() {
            let gov_state = GovernanceState::from_dag(&gov_dag, Some(manifest.founder))?;
            for m in gov_state.maintainers {
                if !allowed_authorities.contains(&m) {
                    allowed_authorities.push(m);
                }
            }
        }

        let parent_token_bytes = hex::decode(&bundle.parent_token_cbor_hex)
            .map_err(|e| NodeError::InvalidInput(format!("invalid parent token hex: {e}")))?;
        let parent_token: CoseSign1 = decode_exact(&parent_token_bytes)?;
        let eph_secret = Zeroizing::new(
            hex::decode(&bundle.ephemeral_es256_secret_hex).map_err(|e| {
                NodeError::InvalidInput(format!("invalid ephemeral secret hex: {e}"))
            })?,
        );
        let ephemeral = NodeIdentity::from_es256_secret(eph_secret.as_slice())?;

        let parent_verdict = verify_capability_token(
            &*self.identity.node_identity(),
            &*self.clock,
            &*self.revocations,
            &parent_token,
            Some(*ephemeral.device_id()),
        )
        .await;
        let TokenVerdict::Valid {
            claims: parent_claims,
            root_issuer,
            ..
        } = parent_verdict
        else {
            return Err(NodeError::AccessDenied(
                "offline invite capability has expired or been revoked".to_owned(),
            ));
        };
        let root_actor = ActorId(root_issuer);
        if !allowed_authorities.contains(&root_actor) {
            return Err(NodeError::AccessDenied(
                "offline invite token root issuer is not a repository authority".to_owned(),
            ));
        }
        if !allowed_authorities.contains(&payload.peer_actor)
            && ActorId(parent_claims.issuer) != payload.peer_actor
        {
            return Err(NodeError::AccessDenied(
                "invite peer_actor is neither a repository authority nor the token issuer"
                    .to_owned(),
            ));
        }
        if !scope_matches_repo(&parent_claims.scope, &payload.repo_id) {
            return Err(NodeError::AccessDenied(
                "offline invite token scope does not match repository".to_owned(),
            ));
        }

        let mut child_id = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut child_id);
        let child_delegations = Some(
            parent_claims
                .delegations_remaining
                .map_or(0, |rem| rem.saturating_sub(1)),
        );
        let child_token = mint_capability_token(MintCapabilityToken {
            identity: &ephemeral,
            clock: &*self.clock,
            token_id: child_id,
            bearer: self.identity.device_id(),
            capability: parent_claims.capability.clone(),
            scope: repo_scope(&payload.repo_id),
            expires: parent_claims.expires,
            not_before: None,
            delegations_remaining: child_delegations,
            parent: Some(&parent_token),
            conditions: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
        })
        .await?;
        self.tokens
            .verify_and_store(
                &child_token,
                &*self.identity.node_identity(),
                &*self.clock,
                &*self.revocations,
            )
            .await?;

        self.repos.admit_manifest(manifest).await?;
        for cob in bundle
            .cob_ops
            .iter()
            .filter(|c| c.kind == gitiverse_cob::governance::GOVERNANCE_KIND)
        {
            let _ = self
                .repos
                .merge_cob_ops(
                    &payload.repo_id,
                    &cob.kind,
                    Some(&cob.object_id),
                    &cob.ops_json,
                )
                .await?;
        }
        let pack_bytes = if bundle.pack_bytes_hex.is_empty() {
            Vec::new()
        } else {
            hex::decode(&bundle.pack_bytes_hex)
                .map_err(|e| NodeError::InvalidInput(format!("invalid pack hex: {e}")))?
        };
        if let Some(sr_hex) = bundle.signed_refs_cbor_hex {
            let sr_bytes = hex::decode(&sr_hex)
                .map_err(|e| NodeError::InvalidInput(format!("invalid signed_refs hex: {e}")))?;
            let signed_refs: SignedRefMap = decode_exact(&sr_bytes)?;
            let _ = self
                .repos
                .apply_replicated_refs(
                    &payload.repo_id,
                    &pack_bytes,
                    signed_refs,
                    &*self.revocations,
                )
                .await?;
        } else if !pack_bytes.is_empty() {
            let _ = gitiverse_git::quarantine_ingest(
                &self.repos.git_dir(&payload.repo_id),
                &pack_bytes,
                &[],
            )
            .await?;
        }

        for cob in bundle
            .cob_ops
            .iter()
            .filter(|c| c.kind != gitiverse_cob::governance::GOVERNANCE_KIND)
        {
            let _ = self
                .repos
                .merge_cob_ops(
                    &payload.repo_id,
                    &cob.kind,
                    Some(&cob.object_id),
                    &cob.ops_json,
                )
                .await?;
        }

        let _ = self
            .repos
            .record_repo_peer(&payload.repo_id, payload.peer_actor)
            .await;
        if root_actor != self.actor_id() && root_actor != payload.peer_actor {
            let _ = self
                .repos
                .record_repo_peer(&payload.repo_id, root_actor)
                .await;
        }
        let repo = self.repos.effective_state(&payload.repo_id).await?;
        Ok(InviteRedeemResult {
            repo,
            capability: parent_claims.capability.0,
            peer_actor: payload.peer_actor,
            redeemed_via: "offline_mailbox".to_owned(),
        })
    }

    /// Submits a signed [`CheckAttestation`] to a peer via `checks.attest`.
    pub async fn push_attestation_to_peer(
        &self,
        peer: ActorId,
        att: &CheckAttestation,
        explicit_token: Option<CoseSign1>,
    ) -> Result<(), NodeError> {
        let route = self
            .resolve_route(&peer)
            .await
            .ok_or_else(|| NodeError::NotFound(format!("peer {peer} is not connected")))?;
        let token = self
            .find_token_for(&att.repo_id, RepoAction::Ci, explicit_token)
            .await?;
        let req = GitiverseRequest::ChecksAttest {
            repo_id: att.repo_id,
            attestation_cbor: att.encode_cbor(),
        };
        let outcome = self
            .send_manage(
                &route,
                req.to_manage_command(),
                repo_scope(&att.repo_id),
                token,
            )
            .await?;
        match parse_gitiverse_outcome(outcome)? {
            GitiverseResponse::ChecksAttest { accepted: true, .. } => Ok(()),
            _ => Err(NodeError::Sync(
                "peer rejected check attestation".to_owned(),
            )),
        }
    }
}

struct GitiverseCapabilityRouter {
    runtime: Arc<NodeRuntime>,
    fallback_peer: Option<DeviceId>,
    grant_handler: CapabilityGrantHandler,
    request_handler: Option<CapabilityRequestHandler>,
}

#[async_trait::async_trait]
impl ManageRequestHandler for GitiverseCapabilityRouter {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let inner = request.command.params.command_verb();
        if inner == CAPABILITY_GRANT_VERB {
            return self.grant_handler.handle(request).await;
        }
        if inner == wire_mesh_wire::room_params::CapabilityRequest::VERB {
            return match &self.request_handler {
                Some(h) => h.handle(request).await,
                None => error_outcome("internal", "capability request handler unavailable"),
            };
        }
        self.runtime
            .handle_gitiverse_command(request, self.fallback_peer)
            .await
    }
}

struct GitiverseBulkWriteHandler {
    runtime: Arc<NodeRuntime>,
    fallback_peer: Option<DeviceId>,
    direct_bulk_conn: Option<BulkConnection>,
    relayed_bulk: Option<RelayedBulkState>,
}

#[async_trait::async_trait]
impl ManageRequestHandler for GitiverseBulkWriteHandler {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let opener = match wire_mesh_core::domain::bulk::resolve_peer_device(
            request.from_device,
            self.direct_bulk_conn
                .as_ref()
                .and_then(BulkConnection::peer_device_id),
            self.fallback_peer,
        ) {
            Some(d) => d,
            None => return error_outcome("unauthorized", "unauthenticated bulk opener"),
        };

        let bulk_conn = match (
            &self.direct_bulk_conn,
            &self.relayed_bulk,
            request.from_device,
        ) {
            (Some(direct), _, None) => direct.clone(),
            (_, Some((session_lock, map)), Some(from)) => {
                let Some(sess) = session_lock.get() else {
                    return error_outcome("internal", "hub session not yet attached");
                };
                bulk_conn_in_map(map, sess, from).await
            }
            (Some(direct), _, _) => direct.clone(),
            _ => return error_outcome("internal", "no bulk connection registered"),
        };

        if request.command.params.command_verb() == "bulk.cancel" {
            return self.runtime.bulk_receiver.handle_cancel(&request.command);
        }
        let Some(parsed) = wire_mesh_core::domain::bulk::parse_bulk_open(&request.command.params)
        else {
            return error_outcome("malformed", "invalid bulk.open params");
        };

        let is_fetch_reply = parsed.content_type.as_deref() == Some(BULK_CONTENT_FETCH);
        if is_fetch_reply {
            let offer = self
                .runtime
                .pending_fetch_offers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&parsed.transfer_id);
            let Some(offer) = offer else {
                return error_outcome("denied", "unsolicited bulk fetch transfer");
            };
            if offer.expected_opener != opener {
                return error_outcome("denied", "bulk fetch opener mismatch");
            }
            let completion_tx = Arc::new(StdMutex::new(Some(offer.completion_tx)));
            return match self
                .runtime
                .bulk_receiver
                .handle_open(opener, &bulk_conn, &request.command, move |event| {
                    let tx_slot = Arc::clone(&completion_tx);
                    event.decide(BulkOfferDecision::Accept {
                        window: DEFAULT_BULK_WINDOW,
                        on_complete: Some(Arc::new(move |res| {
                            if let Some(tx) =
                                tx_slot.lock().unwrap_or_else(|e| e.into_inner()).take()
                            {
                                let _ = tx.send(res);
                            }
                        })),
                    });
                })
                .await
            {
                Ok(out) => out,
                Err(e) => error_outcome("internal", &e.to_string()),
            };
        }

        // Otherwise, this is a pack push: verify Write access on the scoped repo before admitting chunks.
        let Some(repo_id) = parse_repo_id_from_scope(&request.scope) else {
            return error_outcome(
                "scope_mismatch",
                "bulk pack push requires repo:<repo-id> scope",
            );
        };
        if let Err(outcome) = self
            .runtime
            .authorise_repo_action(
                repo_id,
                RepoAction::Write,
                Some(opener),
                request.token.as_ref(),
            )
            .await
        {
            return outcome;
        }

        let rt = Arc::clone(&self.runtime);
        let tid = parsed.transfer_id;
        match self
            .runtime
            .bulk_receiver
            .handle_open(opener, &bulk_conn, &request.command, move |event| {
                let rt_inner = Arc::clone(&rt);
                event.decide(BulkOfferDecision::Accept {
                    window: DEFAULT_BULK_WINDOW,
                    on_complete: Some(Arc::new(move |res| {
                        rt_inner.record_push_bulk_completion(tid, res);
                    })),
                });
            })
            .await
        {
            Ok(out) => out,
            Err(e) => error_outcome("internal", &e.to_string()),
        }
    }
}

fn parse_repo_id_from_scope(scope: &CapabilityScope) -> Option<RepoId> {
    if scope.kind != "repo" {
        return None;
    }
    let path = scope.path.as_deref()?;
    let trimmed = path.strip_prefix("repo:").unwrap_or(path);
    if trimmed.starts_with("gitiverse:") {
        trimmed.parse().ok()
    } else {
        RepoId::from_hex(trimmed).ok()
    }
}

/// Returns `true` when `addr` is an unspecified bind address (`0.0.0.0`, `::`) or carries port `0`.
#[must_use]
pub fn is_unspecified_or_zero_port(addr: &str) -> bool {
    let Some((host, port)) = extract_host_and_port(addr) else {
        return true;
    };
    if port == Some(0) {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified())
}

/// Drops unspecified bind addresses (`0.0.0.0:*`, `[::]:*`, port `0`) from a list of listen addresses.
#[must_use]
pub fn filter_unspecified_addresses(addrs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in addrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_unspecified_or_zero_port(trimmed) {
            continue;
        }
        if !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Filters `listen_addrs` for inclusion in a `PeerAdvert` sent to `hub_addr`, omitting unspecified/zero-port bind addresses and omitting CGNAT/`*.ts.net` Tailscale addresses when targeting a non-loopback hub unless `advertise_tailscale_to_public_hubs` is `true`.
#[must_use]
pub fn filter_hub_advert_addresses(
    listen_addrs: &[String],
    hub_addr: &str,
    advertise_tailscale_to_public_hubs: bool,
) -> Vec<String> {
    let suppress_tailscale = !advertise_tailscale_to_public_hubs && !is_loopback_hub(hub_addr);
    let mut out = Vec::new();
    for addr in filter_unspecified_addresses(listen_addrs) {
        if suppress_tailscale && is_tailscale_address(&addr) {
            continue;
        }
        out.push(addr);
    }
    out
}

/// Extracts concrete dialable `host:port` or WebSocket URLs from a received `PeerAdvert`, omitting unspecified addresses and `own_listen_addrs`.
#[must_use]
pub fn extract_dialable_advert_addresses(
    advert_addresses: &[String],
    own_listen_addrs: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    for raw in advert_addresses {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_unspecified_or_zero_port(trimmed) {
            continue;
        }
        if own_listen_addrs.iter().any(|own| own.trim() == trimmed) {
            continue;
        }
        let is_dialable = trimmed.starts_with("ws://")
            || trimmed.starts_with("wss://")
            || trimmed.starts_with("tls://")
            || trimmed.parse::<SocketAddr>().is_ok()
            || extract_host_and_port(trimmed).is_some_and(|(_, port)| port.is_some_and(|p| p != 0));
        if is_dialable && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Parses optional `<actor_id>@<address>` peer dial strings into `(address, Option<ActorId>)`.
pub fn parse_peer_address(raw: &str) -> (String, Option<ActorId>) {
    if let Some((actor_hex, addr)) = raw.split_once('@')
        && !actor_hex.contains("://")
        && let Ok(actor) = ActorId::from_hex(actor_hex)
    {
        return (addr.to_owned(), Some(actor));
    }
    (raw.to_owned(), None)
}

fn bulk_event_to_frame(bulk: BulkFrame) -> wire_mesh_wire::Frame {
    match bulk {
        BulkFrame::Data(f) => wire_mesh_wire::Frame::BulkData(f),
        BulkFrame::Ack(f) => wire_mesh_wire::Frame::BulkAck(f),
        BulkFrame::End(f) => wire_mesh_wire::Frame::BulkEnd(f),
    }
}

fn error_outcome(code: &str, message: &str) -> ManageOutcome {
    ManageOutcome::Error(ManageError {
        code: code.to_owned(),
        message: Some(message.to_owned()),
    })
}

fn parse_gitiverse_outcome(outcome: ManageOutcome) -> Result<GitiverseResponse, NodeError> {
    match outcome {
        ManageOutcome::Ok(ok) => Ok(GitiverseResponse::from_manage_ok(&ok)?),
        ManageOutcome::Error(err) => Err(outcome_to_node_error(err)),
    }
}

fn outcome_to_node_error(err: ManageError) -> NodeError {
    let detail = match err.message {
        Some(m) => format!("{}: {m}", err.code),
        None => err.code.clone(),
    };
    match err.code.as_str() {
        "denied"
        | "token_required"
        | "revoked"
        | "expired"
        | "bad_signature"
        | "scope_mismatch"
        | "capability_mismatch"
        | "bearer_mismatch"
        | "unauthorized" => NodeError::AccessDenied(detail),
        "not_found" => NodeError::NotFound(detail),
        "malformed" => NodeError::InvalidInput(detail),
        _ => NodeError::Sync(detail),
    }
}

fn to_ref_update_specs(updates: &[RefUpdate]) -> Result<Vec<RefUpdateSpec>, NodeError> {
    let mut specs = Vec::with_capacity(updates.len());
    for u in updates {
        specs.push(RefUpdateSpec {
            ref_name: u.name.clone(),
            expected_old_oid: u.old_oid.as_deref().map(Oid::parse).transpose()?,
            new_oid: u.new_oid.as_deref().map(Oid::parse).transpose()?,
        });
    }
    Ok(specs)
}

fn cbor_repo_id(val: Option<&CborValue>) -> Option<RepoId> {
    match val {
        Some(CborValue::Bytes(b)) if b.len() == RepoId::SIZE => {
            let arr: [u8; RepoId::SIZE] = b.as_slice().try_into().ok()?;
            Some(RepoId::from_bytes(arr))
        }
        _ => None,
    }
}

fn cbor_transfer_id(val: Option<&CborValue>) -> Option<TransferId> {
    match val {
        Some(CborValue::Bytes(b)) => wire_mesh_core::domain::bulk::transfer_id_from_slice(b),
        _ => None,
    }
}

fn cbor_text_array(val: Option<&CborValue>) -> Option<Vec<String>> {
    match val {
        Some(CborValue::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item {
                    CborValue::Text(s) => out.push(s.clone()),
                    _ => return None,
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn cbor_ref_updates(val: Option<&CborValue>) -> Result<Vec<RefUpdate>, String> {
    let Some(CborValue::Array(items)) = val else {
        return Err("missing updates array".to_owned());
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let bytes = to_vec(item);
        let upd: RefUpdate = decode_exact(&bytes).map_err(|e| e.to_string())?;
        out.push(upd);
    }
    Ok(out)
}

fn derive_invite_bundle_key(
    invite_code: &[u8; 16],
    repo_id: &RepoId,
    peer_actor: &ActorId,
) -> Result<Zeroizing<[u8; 32]>, NodeError> {
    let mut salt = [0u8; RepoId::SIZE + ActorId::SIZE];
    salt[..RepoId::SIZE].copy_from_slice(repo_id.as_bytes());
    salt[RepoId::SIZE..].copy_from_slice(peer_actor.as_bytes());
    let hk = Hkdf::<Sha256>::new(Some(&salt), invite_code);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(b"gitiverse-private-invite-v1", okm.as_mut())
        .map_err(|e| NodeError::Config(format!("HKDF key derivation failed: {e}")))?;
    Ok(okm)
}

fn derive_private_update_wrap_key(
    shared_secret: &[u8],
    sender: &ActorId,
    recipient: &ActorId,
    ephemeral_pub: &[u8],
) -> Result<Zeroizing<[u8; 32]>, NodeError> {
    let mut salt = Vec::with_capacity(ActorId::SIZE * 2 + ephemeral_pub.len());
    salt.extend_from_slice(sender.as_bytes());
    salt.extend_from_slice(recipient.as_bytes());
    salt.extend_from_slice(ephemeral_pub);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(b"gitiverse-private-update-wrap-v1", okm.as_mut())
        .map_err(|e| NodeError::Config(format!("HKDF wrap key derivation failed: {e}")))?;
    Ok(okm)
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type PeerSyncOutcome = (ActorId, Option<Result<EffectiveRepoState, NodeError>>, bool);

#[derive(PartialEq, Eq)]
struct RepoMailboxSnapshot {
    has_state: bool,
    refs: BTreeMap<String, String>,
    latest_sr: Option<(DeviceId, u64)>,
    check_keys: Vec<String>,
    known_peers: Vec<ActorId>,
}

impl NodeRuntime {
    async fn repo_mailbox_snapshot(&self, repo_id: &RepoId) -> RepoMailboxSnapshot {
        let has_state = self.repos.effective_state(repo_id).await.is_ok();
        let refs = self
            .repos
            .git_store(repo_id)
            .list_refs(None)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| (k, v.as_str().to_owned()))
            .collect();
        let latest_sr = self
            .repos
            .latest_signed_refs(repo_id)
            .await
            .ok()
            .flatten()
            .map(|s| (s.signer, s.seq));
        let mut check_keys = self
            .storage
            .keys(&format!("repos/{}/checks/", repo_id.to_hex()))
            .await
            .unwrap_or_default();
        check_keys.sort();
        let mut known_peers = self
            .repos
            .list_repo_peers(repo_id)
            .await
            .unwrap_or_default();
        known_peers.sort();
        RepoMailboxSnapshot {
            has_state,
            refs,
            latest_sr,
            check_keys,
            known_peers,
        }
    }
}

/// Drives a small batch of borrowed futures concurrently to completion without requiring `'static`.
async fn join_all_vec<'a, T>(mut futs: Vec<BoxFuture<'a, T>>) -> Vec<T> {
    if futs.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Option<T>> = (0..futs.len()).map(|_| None).collect();
    poll_fn(|cx| {
        let mut all_done = true;
        for (slot, out) in futs.iter_mut().zip(results.iter_mut()) {
            if out.is_none() {
                match slot.as_mut().poll(cx) {
                    Poll::Ready(val) => *out = Some(val),
                    Poll::Pending => all_done = false,
                }
            }
        }
        if all_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    results.into_iter().flatten().collect()
}

/// Formats a [`TransferId`] helper re-export for logging/diagnostics.
#[must_use]
pub fn format_transfer_id(id: &TransferId) -> String {
    transfer_id_hex(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_hub_advert_addresses_drops_unspecified_and_protects_tailscale_privacy() {
        let addrs = vec![
            "0.0.0.0:9418".to_owned(),
            "[::]:9418".to_owned(),
            "127.0.0.1:0".to_owned(),
            "100.64.1.2:9418".to_owned(),
            "laptop.tail1234.ts.net:9418".to_owned(),
            "203.0.113.42:9418".to_owned(),
        ];

        assert_eq!(
            filter_hub_advert_addresses(&addrs, "wss://mesh.exadev.io/", false),
            vec!["203.0.113.42:9418".to_owned()]
        );
        assert_eq!(
            filter_hub_advert_addresses(&addrs, "wss://mesh.exadev.io/", true),
            vec![
                "100.64.1.2:9418".to_owned(),
                "laptop.tail1234.ts.net:9418".to_owned(),
                "203.0.113.42:9418".to_owned(),
            ]
        );
        assert_eq!(
            filter_hub_advert_addresses(&addrs, "127.0.0.1:9420", false),
            vec![
                "100.64.1.2:9418".to_owned(),
                "laptop.tail1234.ts.net:9418".to_owned(),
                "203.0.113.42:9418".to_owned(),
            ]
        );
        assert!(
            filter_hub_advert_addresses(
                &["0.0.0.0:9418".to_owned(), "100.64.1.2:9418".to_owned()],
                "wss://mesh.exadev.io/",
                false,
            )
            .is_empty()
        );
    }

    #[test]
    fn extract_dialable_advert_addresses_ignores_unspecified_own_and_unusable_entries() {
        let advert_addrs = vec![
            "0.0.0.0:9418".to_owned(),
            "[::]:9418".to_owned(),
            "127.0.0.1:0".to_owned(),
            "127.0.0.1:4001".to_owned(),
            "127.0.0.1:4002".to_owned(),
            "peer.tail123.ts.net:9418".to_owned(),
            "wss://peer.example.com/ws".to_owned(),
            "bare-host-without-port".to_owned(),
        ];
        let own = vec!["127.0.0.1:4001".to_owned()];

        assert_eq!(
            extract_dialable_advert_addresses(&advert_addrs, &own),
            vec![
                "127.0.0.1:4002".to_owned(),
                "peer.tail123.ts.net:9418".to_owned(),
                "wss://peer.example.com/ws".to_owned(),
            ]
        );
    }

    struct StalledReadHandler {
        release: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl ManageRequestHandler for StalledReadHandler {
        async fn handle(&self, _request: IncomingManageRequest) -> ManageOutcome {
            self.release.notified().await;
            error_outcome("timeout", "released")
        }
    }

    fn test_node_config(data_dir: &std::path::Path) -> NodeConfig {
        let mut cfg = NodeConfig::with_data_dir(data_dir);
        cfg.listen_addr = "127.0.0.1:0".to_owned();
        cfg.require_client_cert = true;
        cfg.ws_listen_addr = None;
        cfg.lan_discovery.enabled = false;
        cfg.auto_dial_discovered_peers = false;
        cfg.enable_relay_hub = false;
        cfg.ci.enabled = false;
        cfg
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relayed_sync_from_route_times_out_unresponsive_peer_at_liveness_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let mut hub_cfg = test_node_config(&tmp.path().join("hub"));
        hub_cfg.enable_relay_hub = true;
        let hub = crate::daemon::NodeDaemon::start(hub_cfg).await.unwrap();

        let mut reader_cfg = test_node_config(&tmp.path().join("reader"));
        reader_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
        let reader = crate::daemon::NodeDaemon::start(reader_cfg).await.unwrap();

        // Connect an unresponsive relayed peer whose CAP_READ handler holds requests open until released.
        let stalled_rt = NodeRuntime::open(test_node_config(&tmp.path().join("stalled")))
            .await
            .unwrap();
        let stalled_actor = stalled_rt.actor_id();
        let release = Arc::new(Notify::new());
        let mut registry = HandlerRegistry::new();
        registry = registry.register(
            CAP_READ,
            Arc::new(StalledReadHandler {
                release: Arc::clone(&release),
            }),
        );
        let id_port = stalled_rt.identity.identity_port();
        let clock = Arc::clone(&stalled_rt.clock);
        let gossip_cfg = GossipConfig {
            identity: Arc::clone(&id_port),
            clock: Arc::clone(&clock),
            addresses: Vec::new(),
            accepted: false,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        };
        let relay_id = Arc::clone(&id_port);
        let relay_clock = Arc::clone(&clock);
        let options = SessionOptions::new()
            .relayed(move |link| {
                let channels = Arc::new(RelayChannels::new(
                    relay_id,
                    RelayClient::hello_sender(Arc::clone(&link)),
                    relay_clock,
                    RelayOptions::default(),
                ));
                Arc::new(RelayClient::new(link, channels))
            })
            .gossiping(gossip_cfg)
            .hub_address(hub.listen_addr.clone());
        let conn = stalled_rt
            .dial_transport(&hub.listen_addr, None)
            .await
            .unwrap();
        let (stalled_session, mut stalled_events) =
            Session::accept_with(conn, [DOMAIN_ID.to_owned()], registry, options)
                .await
                .unwrap();
        let stalled_drain =
            tokio::spawn(async move { while stalled_events.recv().await.is_some() {} });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let route = loop {
            if let Some(r @ PeerRoute::Relayed { .. }) =
                reader.runtime.resolve_route(&stalled_actor).await
            {
                break r;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for relayed route to stalled peer"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

        let repo_id = RepoId::from_bytes([0x42; 32]);
        let started = tokio::time::Instant::now();
        let result = reader.runtime.sync_from_route(&route, repo_id, None).await;
        let elapsed = started.elapsed();

        assert!(
            result.is_err(),
            "sync_from_route against unresponsive relayed peer must error: {result:?}"
        );
        assert!(
            elapsed >= RELAY_LIVENESS_TIMEOUT.saturating_sub(Duration::from_millis(250)),
            "expected timeout near RELAY_LIVENESS_TIMEOUT ({RELAY_LIVENESS_TIMEOUT:?}), failed too early in {elapsed:?}: {result:?}"
        );
        assert!(
            elapsed < DEFAULT_REQUEST_TIMEOUT / 2,
            "relayed probe stalled for {elapsed:?}, expected well below DEFAULT_REQUEST_TIMEOUT ({DEFAULT_REQUEST_TIMEOUT:?})"
        );

        release.notify_waiters();
        let _ = stalled_session.close().await;
        stalled_drain.abort();
        reader.shutdown().await;
        hub.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn private_sync_repo_skips_stranger_directory_scan_when_collaborators_known() {
        let tmp = tempfile::tempdir().unwrap();
        let mut hub_cfg = test_node_config(&tmp.path().join("hub"));
        hub_cfg.enable_relay_hub = true;
        hub_cfg.mailbox_limits.enabled = true;
        let hub = crate::daemon::NodeDaemon::start(hub_cfg).await.unwrap();

        let mut alice_cfg = test_node_config(&tmp.path().join("alice"));
        alice_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
        let alice = crate::daemon::NodeDaemon::start(alice_cfg).await.unwrap();

        let mut bob_cfg = test_node_config(&tmp.path().join("bob"));
        bob_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
        let bob = crate::daemon::NodeDaemon::start(bob_cfg).await.unwrap();

        let mut stranger_cfg = test_node_config(&tmp.path().join("stranger"));
        stranger_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
        let stranger = crate::daemon::NodeDaemon::start(stranger_cfg)
            .await
            .unwrap();
        let stranger_dev = *stranger.actor_id.as_device_id();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let has_bob = matches!(
                alice.runtime.resolve_route(&bob.actor_id).await,
                Some(PeerRoute::Relayed { .. })
            );
            let has_stranger = matches!(
                alice.runtime.resolve_route(&stranger.actor_id).await,
                Some(PeerRoute::Relayed { .. })
            );
            if has_bob && has_stranger {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for hub directory routes"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let created = bob
            .runtime
            .repos
            .create_repo(
                "collab-private".to_owned(),
                String::new(),
                RepoVisibility::Private,
                gitiverse_core::MergePolicy::default(),
                vec![alice.actor_id],
            )
            .await
            .unwrap();
        let repo_id = created.repo_id;

        // Initial targeted sync pulls repo state from Bob and records Bob as a collaborator.
        let _ = alice
            .runtime
            .sync_repo(repo_id, Some(bob.actor_id), None)
            .await
            .unwrap();

        let has_stranger_confirm = || async {
            let hubs = alice.runtime.hub_sessions.read().await;
            hubs.iter().any(|h| {
                h.mailbox_confirm
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&stranger_dev)
            })
        };

        // 1. synced.is_some(): Bob is online; stranger directory scan must not run.
        let _ = alice.runtime.sync_repo(repo_id, None, None).await.unwrap();
        assert!(
            !has_stranger_confirm().await,
            "sync_repo must not scan hub directory strangers when synced.is_some()"
        );

        // 2. synced.is_none() with local_state.is_some() && !targeted_peers.is_empty(): Bob offline; stranger scan must still be skipped.
        bob.shutdown().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = alice.runtime.sync_repo(repo_id, None, None).await.unwrap();
        assert!(
            !has_stranger_confirm().await,
            "sync_repo must not scan hub directory strangers when local_state and targeted_peers cover collaborators"
        );

        // 3. synced.is_none() && targeted_peers.is_empty(): cold local private repo with no peers falls back to stranger discovery.
        let isolated = alice
            .runtime
            .repos
            .create_repo(
                "cold-private".to_owned(),
                String::new(),
                RepoVisibility::Private,
                gitiverse_core::MergePolicy::default(),
                Vec::new(),
            )
            .await
            .unwrap();
        let _ = alice
            .runtime
            .sync_repo(isolated.repo_id, None, None)
            .await
            .unwrap();
        assert!(
            has_stranger_confirm().await,
            "sync_repo should scan directory strangers when synced.is_none() and targeted_peers is empty"
        );

        stranger.shutdown().await;
        alice.shutdown().await;
        hub.shutdown().await;
    }
}
