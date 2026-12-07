use std::collections::BTreeMap;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gitiverse_ci::{CheckAttestation, CheckStatus};
use gitiverse_cob::{
    GovernanceAction, IssueAction, IssueState, IssueStatus, OpId, PatchAction, PatchState,
    VerdictKind,
};
use gitiverse_core::{
    ActorId, InvitePayload, MergePolicy, RefUpdate, RepoAction, RepoId, RepoVisibility,
    SignedRefMap, evaluate_access, repo_scope,
};
use gitiverse_git::{GitStore, Oid, RefUpdateSpec};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use wire_mesh_core::domain::tokens::{TokenVerdict, verify_capability_token};
use wire_mesh_core::ports::Identity;
use wire_mesh_wire::tokens::CoseSign1;
use wire_mesh_wire::{decode_exact, to_vec};

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::identity::{InviteRecord, PeerRecord, StoredTokenRecord};
use crate::repo_store::EffectiveRepoState;
use crate::sync::{InviteCreateResult, InviteRedeemResult, NodeRuntime};

const MAX_IPC_FRAME_BYTES: usize = 128 * 1024 * 1024;

/// Framed JSON requests sent by `gitiverse` CLI and `git-remote-gitiverse` over the daemon's Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    Shutdown,
    Identity,
    PeerList,
    PeerAdd {
        actor_id: ActorId,
        address: String,
        label: Option<String>,
    },
    PeerConnect {
        address: String,
        expected_peer: Option<ActorId>,
    },
    RepoCreate {
        name: String,
        description: String,
        visibility: RepoVisibility,
        merge_policy: MergePolicy,
        maintainers: Vec<ActorId>,
    },
    RepoList,
    RepoInfo {
        repo_id: RepoId,
    },
    RepoSetVisibility {
        repo_id: RepoId,
        visibility: RepoVisibility,
    },
    RepoAddMaintainer {
        repo_id: RepoId,
        maintainer: ActorId,
    },
    RepoRemoveMaintainer {
        repo_id: RepoId,
        maintainer: ActorId,
    },
    RepoSync {
        repo_id: RepoId,
        peer: Option<ActorId>,
        publish_mailbox: bool,
    },
    RepoRefs {
        repo_id: RepoId,
        sync_if_missing: bool,
        include_cobs: bool,
        #[serde(default)]
        peer: Option<ActorId>,
    },
    RepoFetchPack {
        repo_id: RepoId,
        wants: Vec<String>,
        haves: Vec<String>,
        #[serde(default)]
        peer: Option<ActorId>,
    },
    RepoPushPack {
        repo_id: RepoId,
        pack_bytes_hex: String,
        updates: Vec<RefUpdateWire>,
        peer: Option<ActorId>,
    },
    TokenMint {
        repo_id: RepoId,
        bearer: ActorId,
        capability: String,
        expires_secs: u64,
        delegations_remaining: Option<u64>,
        store_locally: bool,
    },
    TokenGrant {
        repo_id: RepoId,
        bearer: ActorId,
        capability: String,
        expires_secs: u64,
        delegations_remaining: Option<u64>,
    },
    TokenRevoke {
        token_id_hex: String,
    },
    TokenVerify {
        token_cbor_hex: String,
        repo_id: Option<RepoId>,
        action: Option<String>,
        bearer: Option<ActorId>,
    },
    TokenList,
    InviteCreate {
        repo_id: RepoId,
        capability: String,
        expires_secs: u64,
        max_uses: u32,
        #[serde(default)]
        delegations_remaining: Option<u64>,
        offline_mailbox: bool,
        #[serde(default)]
        https_launcher_base: Option<String>,
    },
    InviteList,
    InviteStatus {
        invite_id_hex: String,
    },
    InviteRevoke {
        invite_id_hex: String,
    },
    InviteRedeem {
        link: String,
    },
    IssueOpen {
        repo_id: RepoId,
        title: String,
        body: String,
        labels: Vec<String>,
    },
    IssueList {
        repo_id: RepoId,
    },
    IssueShow {
        repo_id: RepoId,
        issue_id: OpId,
    },
    IssueComment {
        repo_id: RepoId,
        issue_id: OpId,
        body: String,
    },
    IssueSetState {
        repo_id: RepoId,
        issue_id: OpId,
        status: IssueStatus,
    },
    IssueLabel {
        repo_id: RepoId,
        issue_id: OpId,
        add: Vec<String>,
        remove: Vec<String>,
    },
    PrPropose {
        repo_id: RepoId,
        title: String,
        description: String,
        base_ref: String,
        base_commit: String,
        head_commit: String,
    },
    PrList {
        repo_id: RepoId,
    },
    PrShow {
        repo_id: RepoId,
        pr_id: OpId,
    },
    PrComment {
        repo_id: RepoId,
        pr_id: OpId,
        path: String,
        line: u32,
        commit: String,
        body: String,
    },
    PrReview {
        repo_id: RepoId,
        pr_id: OpId,
        verdict: VerdictKind,
        commit: Option<String>,
        body: Option<String>,
    },
    PrMerge {
        repo_id: RepoId,
        pr_id: OpId,
    },
    PrClose {
        repo_id: RepoId,
        pr_id: OpId,
    },
    ChecksRun {
        repo_id: RepoId,
        commit_oid: String,
        signer: Option<ActorId>,
        push_to_peer: Option<ActorId>,
    },
    ChecksList {
        repo_id: RepoId,
        commit_oid: String,
    },
    ChecksAttest {
        repo_id: RepoId,
        commit_oid: String,
        job_name: String,
        status: CheckStatus,
        spec_digest_hex: String,
        log_digest_hex: String,
        push_to_peer: Option<ActorId>,
    },
}

/// JSON-serialisable Git ref CAS update descriptor for IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefUpdateWire {
    pub name: String,
    pub old_oid: Option<String>,
    pub new_oid: Option<String>,
}

/// Daemon health and topology status snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub actor_id: ActorId,
    pub listen_addrs: Vec<String>,
    #[serde(default)]
    pub web_listen_addr: Option<String>,
    pub relay_hub_enabled: bool,
    pub direct_peer_count: usize,
    pub connected_hubs: Vec<String>,
    pub repo_count: usize,
    pub socket_path: PathBuf,
}

/// Local identity summary returned by IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentitySummary {
    pub actor_id: ActorId,
    pub algorithm: i64,
    pub public_key_hex: String,
    pub data_dir: PathBuf,
}

/// Summary of one executed CI job returned by `ChecksRun`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckRunSummary {
    pub job_name: String,
    pub status: CheckStatus,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub attestation: CheckAttestation,
}

/// Framed JSON responses returned by the `gitiverse` daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok {
        #[serde(flatten)]
        payload: Box<IpcPayload>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum IpcPayload {
    Pong,
    Status(DaemonStatus),
    ShuttingDown,
    Identity(IdentitySummary),
    Peers(Vec<PeerRecord>),
    PeerAdded(PeerRecord),
    PeerConnected {
        actor_id: ActorId,
    },
    Repo(EffectiveRepoState),
    Repos(Vec<EffectiveRepoState>),
    Refs {
        refs: BTreeMap<String, String>,
        git_dir: PathBuf,
    },
    Pack {
        pack_bytes_hex: String,
        refs: BTreeMap<String, String>,
    },
    PushResult {
        accepted_refs: Vec<String>,
        signed_refs: Option<SignedRefMap>,
    },
    TokenMinted {
        token_id_hex: String,
        token_cbor_hex: String,
    },
    TokenVerified {
        valid: bool,
        reason: Option<String>,
        capability: Option<String>,
        bearer: Option<ActorId>,
        root_issuer: Option<ActorId>,
        expires: Option<u64>,
    },
    TokenRevoked {
        token_id_hex: String,
    },
    Tokens(Vec<StoredTokenRecord>),
    InviteCreated(InviteCreateResult),
    Invites(Vec<InviteRecord>),
    InviteStatus {
        record: InviteRecord,
        received_by: Vec<ActorId>,
        active_outbound_transfers: usize,
    },
    InviteRevoked(InviteRecord),
    InviteRedeemed(InviteRedeemResult),
    Issue(IssueState),
    Issues(Vec<IssueState>),
    Pr(PatchState),
    Prs(Vec<PatchState>),
    Checks(Vec<CheckAttestation>),
    ChecksExecuted(Vec<CheckRunSummary>),
    CheckAttested(CheckAttestation),
}

/// Sends a single framed JSON request to the daemon listening on `socket_path`.
pub async fn send_request(
    socket_path: &Path,
    request: &IpcRequest,
) -> Result<IpcResponse, NodeError> {
    let mut stream = UnixStream::connect(socket_path).await.map_err(|err| {
        NodeError::Ipc(format!(
            "cannot connect to gitiverse daemon at {}: {err}",
            socket_path.display()
        ))
    })?;
    let body = serde_json::to_vec(request)?;
    if body.len() > MAX_IPC_FRAME_BYTES {
        return Err(NodeError::Ipc(
            "IPC request exceeds maximum frame size".to_owned(),
        ));
    }
    let len = u32::try_from(body.len())
        .map_err(|_| NodeError::Ipc("IPC request exceeds u32 length".to_owned()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    let resp_len = u32::from_be_bytes(hdr) as usize;
    if resp_len > MAX_IPC_FRAME_BYTES {
        return Err(NodeError::Ipc(
            "IPC response exceeds maximum frame size".to_owned(),
        ));
    }
    let mut resp_buf = vec![0u8; resp_len];
    stream.read_exact(&mut resp_buf).await?;
    Ok(serde_json::from_slice(&resp_buf)?)
}

/// Resolves the socket path under `data_dir` and sends `request`.
pub async fn send_request_home(
    data_dir: &Path,
    request: &IpcRequest,
) -> Result<IpcResponse, NodeError> {
    let cfg = NodeConfig::load_or_default(data_dir)?;
    send_request(&cfg.resolved_socket_path(), request).await
}

/// Binds the Unix domain socket listener with `0600` permissions and serves IPC requests until `shutdown_rx` becomes `true`.
pub async fn bind_and_serve_ipc(
    socket_path: PathBuf,
    runtime: Arc<NodeRuntime>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, NodeError> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, Permissions::from_mode(0o700))?;
    }
    if socket_path.exists() {
        if UnixStream::connect(&socket_path).await.is_ok() {
            return Err(NodeError::Ipc(format!(
                "another gitiverse daemon is already listening on {}",
                socket_path.display()
            )));
        }
        std::fs::remove_file(&socket_path)?;
    }

    let listener = UnixListener::bind(&socket_path)?;
    std::fs::set_permissions(&socket_path, Permissions::from_mode(0o600))?;

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let rt = Arc::clone(&runtime);
                            let stx = shutdown_tx.clone();
                            let spath = socket_path.clone();
                            tokio::spawn(async move {
                                let _ = handle_ipc_connection(stream, rt, stx, spath).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&socket_path);
    });
    Ok(handle)
}

async fn handle_ipc_connection(
    mut stream: UnixStream,
    runtime: Arc<NodeRuntime>,
    shutdown_tx: watch::Sender<bool>,
    socket_path: PathBuf,
) -> Result<(), NodeError> {
    let mut hdr = [0u8; 4];
    if let Err(err) = stream.read_exact(&mut hdr).await {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            return Ok(());
        }
        return Err(NodeError::Io(err));
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(NodeError::Ipc("oversized IPC request".to_owned()));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;

    let response = match serde_json::from_slice::<IpcRequest>(&buf) {
        Ok(req) => match execute_ipc_request(&runtime, req, Some(&shutdown_tx), &socket_path).await
        {
            Ok(payload) => IpcResponse::Ok {
                payload: Box::new(payload),
            },
            Err(err) => IpcResponse::Error {
                code: error_code_of(&err).to_owned(),
                message: err.to_string(),
            },
        },
        Err(err) => IpcResponse::Error {
            code: "malformed".to_owned(),
            message: err.to_string(),
        },
    };

    let out = serde_json::to_vec(&response)?;
    let out_len = u32::try_from(out.len())
        .map_err(|_| NodeError::Ipc("IPC response exceeds u32 length".to_owned()))?;
    stream.write_all(&out_len.to_be_bytes()).await?;
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

/// Executes an [`IpcRequest`] directly against [`NodeRuntime`] (also reusable for local/offline CLI fallbacks).
pub async fn execute_ipc_request(
    runtime: &Arc<NodeRuntime>,
    req: IpcRequest,
    shutdown_tx: Option<&watch::Sender<bool>>,
    socket_path: &Path,
) -> Result<IpcPayload, NodeError> {
    match req {
        IpcRequest::Ping => Ok(IpcPayload::Pong),
        IpcRequest::Status => {
            let cfg = runtime.config.read().await.clone();
            let listen_addrs = runtime.listen_addrs.read().await.clone();
            let web_listen_addr = runtime.web_listen_addr.read().await.clone();
            let direct_peer_count = runtime
                .direct_sessions
                .read()
                .await
                .iter()
                .filter(|s| !s.is_closed())
                .count();
            let connected_hubs = runtime
                .hub_sessions
                .read()
                .await
                .iter()
                .map(|h| h.address.clone())
                .collect();
            let repo_count = runtime.repos.list_repos().await?.len();
            Ok(IpcPayload::Status(DaemonStatus {
                actor_id: runtime.actor_id(),
                listen_addrs,
                web_listen_addr,
                relay_hub_enabled: cfg.enable_relay_hub,
                direct_peer_count,
                connected_hubs,
                repo_count,
                socket_path: socket_path.to_path_buf(),
            }))
        }
        IpcRequest::Shutdown => {
            if let Some(tx) = shutdown_tx {
                let _ = tx.send(true);
            }
            Ok(IpcPayload::ShuttingDown)
        }
        IpcRequest::Identity => {
            let id = runtime.identity.node_identity();
            let cfg = runtime.config.read().await;
            Ok(IpcPayload::Identity(IdentitySummary {
                actor_id: runtime.actor_id(),
                algorithm: id.identity_key().alg,
                public_key_hex: hex::encode(&id.identity_key().public_key),
                data_dir: cfg.data_dir.clone(),
            }))
        }
        IpcRequest::PeerList => Ok(IpcPayload::Peers(runtime.peers.list().await?)),
        IpcRequest::PeerAdd {
            actor_id,
            address,
            label,
        } => {
            let rec = runtime
                .peers
                .upsert_peer(
                    actor_id,
                    vec![address],
                    label,
                    runtime.clock.now_unix_ms(),
                    None,
                )
                .await?;
            Ok(IpcPayload::PeerAdded(rec))
        }
        IpcRequest::PeerConnect {
            address,
            expected_peer,
        } => {
            let actor_id = runtime.connect_peer(&address, expected_peer).await?;
            Ok(IpcPayload::PeerConnected { actor_id })
        }
        IpcRequest::RepoCreate {
            name,
            description,
            visibility,
            merge_policy,
            maintainers,
        } => {
            let st = runtime
                .repos
                .create_repo(name, description, visibility, merge_policy, maintainers)
                .await?;
            Ok(IpcPayload::Repo(st))
        }
        IpcRequest::RepoList => Ok(IpcPayload::Repos(runtime.repos.list_repos().await?)),
        IpcRequest::RepoInfo { repo_id } => Ok(IpcPayload::Repo(
            runtime.repos.effective_state(&repo_id).await?,
        )),
        IpcRequest::RepoSetVisibility {
            repo_id,
            visibility,
        } => {
            let st = runtime
                .repos
                .apply_governance_action(&repo_id, GovernanceAction::SetVisibility(visibility))
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Repo(st))
        }
        IpcRequest::RepoAddMaintainer {
            repo_id,
            maintainer,
        } => {
            let st = runtime
                .repos
                .apply_governance_action(&repo_id, GovernanceAction::AddMaintainer(maintainer))
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Repo(st))
        }
        IpcRequest::RepoRemoveMaintainer {
            repo_id,
            maintainer,
        } => {
            let st = runtime
                .repos
                .apply_governance_action(&repo_id, GovernanceAction::RemoveMaintainer(maintainer))
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Repo(st))
        }
        IpcRequest::RepoSync {
            repo_id,
            peer,
            publish_mailbox,
        } => {
            let st = if publish_mailbox {
                let _ = runtime.publish_repo_to_mailboxes(&repo_id).await?;
                runtime.repos.effective_state(&repo_id).await?
            } else {
                runtime.sync_repo(repo_id, peer, None).await?
            };
            Ok(IpcPayload::Repo(st))
        }
        IpcRequest::RepoRefs {
            repo_id,
            sync_if_missing,
            include_cobs,
            peer,
        } => {
            if sync_if_missing {
                let missing_locally = runtime.repos.effective_state(&repo_id).await.is_err();
                let has_direct = !runtime.direct_sessions.read().await.is_empty();
                let has_targets = !runtime.collect_repo_peer_targets(&repo_id).await.is_empty();
                if peer.is_some() || missing_locally || has_direct || has_targets {
                    let _ = runtime.sync_repo(repo_id, peer, None).await;
                }
            }
            let refs = if include_cobs {
                runtime.repos.list_refs(&repo_id, None).await?
            } else {
                runtime.repos.list_git_remote_refs(&repo_id).await?
            };
            Ok(IpcPayload::Refs {
                refs,
                git_dir: runtime.repos.git_dir(&repo_id),
            })
        }
        IpcRequest::RepoFetchPack {
            repo_id,
            wants,
            haves,
            peer,
        } => {
            // Ensure objects exist locally, syncing from peers/hubs if any want is absent.
            let store = runtime.repos.git_store(&repo_id);
            let mut missing = !runtime.repos.git_dir(&repo_id).exists();
            if !missing {
                for w in &wants {
                    let oid = Oid::parse(w)?;
                    if !store.object_exists(&oid).await? {
                        missing = true;
                        break;
                    }
                }
            }
            if missing {
                let _ = runtime.sync_repo(repo_id, peer, None).await?;
            }
            let pack = runtime.repos.build_pack(&repo_id, &wants, &haves).await?;
            let refs = runtime.repos.list_git_branch_and_tag_refs(&repo_id).await?;
            Ok(IpcPayload::Pack {
                pack_bytes_hex: hex::encode(pack),
                refs,
            })
        }
        IpcRequest::RepoPushPack {
            repo_id,
            pack_bytes_hex,
            updates,
            peer,
        } => {
            let pack_bytes = if pack_bytes_hex.is_empty() {
                Vec::new()
            } else {
                hex::decode(&pack_bytes_hex)
                    .map_err(|e| NodeError::InvalidInput(format!("invalid pack hex: {e}")))?
            };
            let specs: Vec<RefUpdateSpec> = updates
                .iter()
                .map(|u| {
                    Ok(RefUpdateSpec {
                        ref_name: u.name.clone(),
                        expected_old_oid: u.old_oid.as_deref().map(Oid::parse).transpose()?,
                        new_oid: u.new_oid.as_deref().map(Oid::parse).transpose()?,
                    })
                })
                .collect::<Result<_, NodeError>>()?;

            let is_local_authority = runtime
                .repos
                .effective_state(&repo_id)
                .await
                .map(|st| st.authorities().contains(&runtime.actor_id()))
                .unwrap_or(false);
            let writer_token_bytes = if is_local_authority {
                None
            } else {
                runtime
                    .find_token_for(&repo_id, RepoAction::Write, None)
                    .await?
                    .map(|tok| to_vec(&tok))
            };
            let wire_updates: Vec<RefUpdate> = updates
                .iter()
                .map(|u| RefUpdate {
                    name: u.name.clone(),
                    old_oid: u.old_oid.clone(),
                    new_oid: u.new_oid.clone(),
                })
                .collect();

            if let Some(target_peer) = peer {
                let route = runtime.resolve_route(&target_peer).await.ok_or_else(|| {
                    NodeError::NotFound(format!("peer {target_peer} is not connected"))
                })?;
                let mut target_refs = runtime
                    .repos
                    .list_git_branch_and_tag_refs(&repo_id)
                    .await
                    .unwrap_or_default();
                for u in &wire_updates {
                    match &u.new_oid {
                        Some(new_oid) => {
                            target_refs.insert(u.name.clone(), new_oid.clone());
                        }
                        None => {
                            target_refs.remove(&u.name);
                        }
                    }
                }
                let own_prev_seq = runtime
                    .repos
                    .load_signed_refs_for(&repo_id, &runtime.actor_id())
                    .await
                    .ok()
                    .flatten()
                    .map_or(0, |s| s.seq);
                let latest_seq = runtime
                    .repos
                    .latest_signed_refs(&repo_id)
                    .await
                    .ok()
                    .flatten()
                    .map_or(0, |s| s.seq);
                let seq = own_prev_seq.max(latest_seq) + 1;
                let signed = SignedRefMap::sign_with_token(
                    repo_id,
                    target_refs,
                    seq,
                    runtime.clock.now_unix_ms(),
                    writer_token_bytes,
                    &*runtime.identity.node_identity(),
                )
                .await?;
                let accepted_refs = runtime
                    .push_remote_pack(
                        &route,
                        repo_id,
                        pack_bytes,
                        wire_updates,
                        Some(signed.clone()),
                        None,
                    )
                    .await?;
                Ok(IpcPayload::PushResult {
                    accepted_refs,
                    signed_refs: Some(signed),
                })
            } else if is_local_authority || runtime.repos.effective_state(&repo_id).await.is_ok() {
                if !is_local_authority && writer_token_bytes.is_none() {
                    return Err(NodeError::AccessDenied(
                        "write access denied or revoked for this repository".to_owned(),
                    ));
                }
                let (accepted_refs, signed) = runtime
                    .repos
                    .push_local_with_token(&repo_id, &pack_bytes, &specs, writer_token_bytes)
                    .await?;
                if !runtime.hub_sessions.read().await.is_empty() {
                    let _ = runtime.publish_repo_to_mailboxes(&repo_id).await;
                }
                let targets = runtime.collect_repo_peer_targets(&repo_id).await;
                if !targets.is_empty() {
                    let mut fanout = tokio::task::JoinSet::new();
                    for target_peer in targets {
                        let rt = Arc::clone(runtime);
                        let pb = pack_bytes.clone();
                        let wu = wire_updates.clone();
                        let sr = signed.clone();
                        fanout.spawn(async move {
                            if let Some(route) = rt.resolve_route(&target_peer).await {
                                let _ = rt
                                    .push_remote_pack(&route, repo_id, pb, wu, Some(sr), None)
                                    .await;
                            }
                        });
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(5), async {
                        while fanout.join_next().await.is_some() {}
                    })
                    .await;
                }
                Ok(IpcPayload::PushResult {
                    accepted_refs,
                    signed_refs: Some(signed),
                })
            } else {
                Err(NodeError::RepoNotFound(repo_id.to_string()))
            }
        }
        IpcRequest::TokenMint {
            repo_id,
            bearer,
            capability,
            expires_secs,
            delegations_remaining,
            store_locally,
        } => {
            let (token_id, token) = runtime
                .mint_repo_token(
                    repo_id,
                    bearer,
                    &capability,
                    expires_secs,
                    delegations_remaining,
                )
                .await?;
            if store_locally {
                let _ = runtime
                    .tokens
                    .verify_and_store(
                        &token,
                        &*runtime.identity.node_identity(),
                        &*runtime.clock,
                        &*runtime.revocations,
                    )
                    .await?;
            }
            Ok(IpcPayload::TokenMinted {
                token_id_hex: hex::encode(token_id),
                token_cbor_hex: hex::encode(to_vec(&token)),
            })
        }
        IpcRequest::TokenGrant {
            repo_id,
            bearer,
            capability,
            expires_secs,
            delegations_remaining,
        } => {
            let (token_id, token) = runtime
                .grant_repo_token(
                    repo_id,
                    bearer,
                    &capability,
                    expires_secs,
                    delegations_remaining,
                )
                .await?;
            Ok(IpcPayload::TokenMinted {
                token_id_hex: hex::encode(token_id),
                token_cbor_hex: hex::encode(to_vec(&token)),
            })
        }
        IpcRequest::TokenRevoke { token_id_hex } => {
            let token_id = hex::decode(&token_id_hex)
                .map_err(|e| NodeError::InvalidInput(format!("invalid token_id hex: {e}")))?;
            runtime.revoke_token(token_id).await?;
            Ok(IpcPayload::TokenRevoked { token_id_hex })
        }
        IpcRequest::TokenVerify {
            token_cbor_hex,
            repo_id,
            action,
            bearer,
        } => {
            let bytes = hex::decode(&token_cbor_hex)
                .map_err(|e| NodeError::InvalidInput(format!("invalid token hex: {e}")))?;
            let token: CoseSign1 = decode_exact(&bytes)?;
            if let (Some(rid), Some(act_str)) = (repo_id, action.as_deref()) {
                let st = runtime.repos.effective_state(&rid).await?;
                let auths = st.authorities();
                let act = parse_repo_action(act_str)?;
                let ctx = gitiverse_core::AccessContext {
                    repo_id: rid,
                    visibility: st.visibility,
                    authorities: &auths,
                    identity: &*runtime.identity.node_identity(),
                    clock: &*runtime.clock,
                    revocations: &*runtime.revocations,
                };
                let dec = evaluate_access(&ctx, act, bearer, Some(&token)).await;
                match dec {
                    gitiverse_core::AccessDecision::Allow(grant) => match grant {
                        gitiverse_core::AccessGrant::PublicRead => Ok(IpcPayload::TokenVerified {
                            valid: true,
                            reason: None,
                            capability: Some("public-read".to_owned()),
                            bearer,
                            root_issuer: None,
                            expires: None,
                        }),
                        gitiverse_core::AccessGrant::Authority { actor } => {
                            Ok(IpcPayload::TokenVerified {
                                valid: true,
                                reason: None,
                                capability: Some("authority".to_owned()),
                                bearer: Some(actor),
                                root_issuer: Some(actor),
                                expires: None,
                            })
                        }
                        gitiverse_core::AccessGrant::Capability {
                            capability,
                            bearer,
                            root_issuer,
                            effective_expires,
                        } => Ok(IpcPayload::TokenVerified {
                            valid: true,
                            reason: None,
                            capability: Some(capability),
                            bearer: Some(bearer),
                            root_issuer: Some(root_issuer),
                            expires: Some(effective_expires),
                        }),
                    },
                    gitiverse_core::AccessDecision::Deny(denial) => Ok(IpcPayload::TokenVerified {
                        valid: false,
                        reason: Some(format!("{denial:?}")),
                        capability: None,
                        bearer: None,
                        root_issuer: None,
                        expires: None,
                    }),
                }
            } else {
                let expected_bearer = bearer.map(|b| *b.as_device_id());
                let verdict = verify_capability_token(
                    &*runtime.identity.node_identity(),
                    &*runtime.clock,
                    &*runtime.revocations,
                    &token,
                    expected_bearer,
                )
                .await;
                match verdict {
                    TokenVerdict::Valid {
                        claims,
                        effective_expires,
                        root_issuer,
                        ..
                    } => Ok(IpcPayload::TokenVerified {
                        valid: true,
                        reason: None,
                        capability: Some(claims.capability.0),
                        bearer: Some(ActorId(claims.bearer)),
                        root_issuer: Some(ActorId(root_issuer)),
                        expires: Some(effective_expires),
                    }),
                    TokenVerdict::Invalid(rej) => Ok(IpcPayload::TokenVerified {
                        valid: false,
                        reason: Some(rej.reason_code().to_owned()),
                        capability: None,
                        bearer: None,
                        root_issuer: None,
                        expires: None,
                    }),
                }
            }
        }
        IpcRequest::TokenList => Ok(IpcPayload::Tokens(runtime.tokens.list().await?)),
        IpcRequest::InviteCreate {
            repo_id,
            capability,
            expires_secs,
            max_uses,
            delegations_remaining,
            offline_mailbox,
            https_launcher_base,
        } => Ok(IpcPayload::InviteCreated(
            runtime
                .create_invite(
                    repo_id,
                    &capability,
                    expires_secs,
                    max_uses,
                    delegations_remaining,
                    offline_mailbox,
                    https_launcher_base.as_deref(),
                )
                .await?,
        )),
        IpcRequest::InviteList => Ok(IpcPayload::Invites(runtime.invites.list().await?)),
        IpcRequest::InviteStatus { invite_id_hex } => {
            let record =
                runtime.invites.get(&invite_id_hex).await?.ok_or_else(|| {
                    NodeError::NotFound(format!("invite {invite_id_hex} not found"))
                })?;
            Ok(IpcPayload::InviteStatus {
                record,
                received_by: runtime.invite_received_by(&invite_id_hex),
                active_outbound_transfers: runtime.active_outbound_transfers(),
            })
        }
        IpcRequest::InviteRevoke { invite_id_hex } => Ok(IpcPayload::InviteRevoked(
            runtime.revoke_invite(&invite_id_hex).await?,
        )),
        IpcRequest::InviteRedeem { link } => {
            let payload = InvitePayload::parse_any_link(&link)
                .map_err(|e| NodeError::InvalidInput(e.to_string()))?;
            Ok(IpcPayload::InviteRedeemed(
                runtime.redeem_invite(&payload).await?,
            ))
        }
        IpcRequest::IssueOpen {
            repo_id,
            title,
            body,
            labels,
        } => {
            let issue = runtime
                .repos
                .open_issue(&repo_id, title, body, labels)
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Issue(issue))
        }
        IpcRequest::IssueList { repo_id } => Ok(IpcPayload::Issues(
            runtime.repos.list_issues(&repo_id).await?,
        )),
        IpcRequest::IssueShow { repo_id, issue_id } => Ok(IpcPayload::Issue(
            runtime.repos.show_issue(&repo_id, &issue_id).await?,
        )),
        IpcRequest::IssueComment {
            repo_id,
            issue_id,
            body,
        } => {
            let issue = runtime
                .repos
                .mutate_issue(&repo_id, &issue_id, IssueAction::Comment { body })
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Issue(issue))
        }
        IpcRequest::IssueSetState {
            repo_id,
            issue_id,
            status,
        } => {
            let issue = runtime
                .repos
                .set_issue_status(&repo_id, &issue_id, status)
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Issue(issue))
        }
        IpcRequest::IssueLabel {
            repo_id,
            issue_id,
            add,
            remove,
        } => {
            for label in add {
                let _ = runtime
                    .repos
                    .mutate_issue(&repo_id, &issue_id, IssueAction::AddLabel(label))
                    .await?;
            }
            for label in remove {
                let _ = runtime
                    .repos
                    .mutate_issue(&repo_id, &issue_id, IssueAction::RemoveLabel(label))
                    .await?;
            }
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Issue(
                runtime.repos.show_issue(&repo_id, &issue_id).await?,
            ))
        }
        IpcRequest::PrPropose {
            repo_id,
            title,
            description,
            base_ref,
            base_commit,
            head_commit,
        } => {
            let pr = runtime
                .repos
                .propose_pr(
                    &repo_id,
                    title,
                    description,
                    base_ref,
                    base_commit,
                    head_commit,
                )
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Pr(pr))
        }
        IpcRequest::PrList { repo_id } => {
            Ok(IpcPayload::Prs(runtime.repos.list_prs(&repo_id).await?))
        }
        IpcRequest::PrShow { repo_id, pr_id } => Ok(IpcPayload::Pr(
            runtime.repos.show_pr(&repo_id, &pr_id).await?,
        )),
        IpcRequest::PrComment {
            repo_id,
            pr_id,
            path,
            line,
            commit,
            body,
        } => {
            let pr = runtime
                .repos
                .mutate_pr(
                    &repo_id,
                    &pr_id,
                    PatchAction::ReviewComment {
                        path,
                        line,
                        commit,
                        body,
                    },
                )
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Pr(pr))
        }
        IpcRequest::PrReview {
            repo_id,
            pr_id,
            verdict,
            commit,
            body,
        } => {
            let commit_oid = match commit {
                Some(c) => c,
                None => runtime.repos.show_pr(&repo_id, &pr_id).await?.head_commit,
            };
            let pr = runtime
                .repos
                .mutate_pr(
                    &repo_id,
                    &pr_id,
                    PatchAction::ReviewVerdict {
                        verdict,
                        commit: commit_oid,
                        body,
                    },
                )
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Pr(pr))
        }
        IpcRequest::PrMerge { repo_id, pr_id } => {
            let ci_cfg = runtime.config.read().await.ci.clone();
            let pr = runtime.repos.merge_pr(&repo_id, &pr_id, &ci_cfg).await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Pr(pr))
        }
        IpcRequest::PrClose { repo_id, pr_id } => {
            let pr = runtime
                .repos
                .mutate_pr(&repo_id, &pr_id, PatchAction::Close)
                .await?;
            maybe_publish_private_mailbox(runtime, &repo_id).await;
            Ok(IpcPayload::Pr(pr))
        }
        IpcRequest::ChecksRun {
            repo_id,
            commit_oid,
            signer,
            push_to_peer,
        } => {
            let ci_cfg = runtime.config.read().await.ci.clone();
            let results = runtime
                .repos
                .run_ci_for_commit(&repo_id, &commit_oid, &ci_cfg, signer)
                .await?;
            let mut summaries = Vec::with_capacity(results.len());
            for (job_name, output, att) in results {
                if let Some(peer) = push_to_peer {
                    runtime.push_attestation_to_peer(peer, &att, None).await?;
                }
                summaries.push(CheckRunSummary {
                    job_name,
                    status: output.status,
                    exit_code: output.exit_code,
                    timed_out: output.timed_out,
                    attestation: att,
                });
            }
            Ok(IpcPayload::ChecksExecuted(summaries))
        }
        IpcRequest::ChecksList {
            repo_id,
            commit_oid,
        } => Ok(IpcPayload::Checks(
            runtime
                .repos
                .list_attestations(&repo_id, &commit_oid)
                .await?,
        )),
        IpcRequest::ChecksAttest {
            repo_id,
            commit_oid,
            job_name,
            status,
            spec_digest_hex,
            log_digest_hex,
            push_to_peer,
        } => {
            let spec_digest = parse_digest_32(&spec_digest_hex)?;
            let log_digest = parse_digest_32(&log_digest_hex)?;
            let att = runtime
                .repos
                .attest_check(
                    repo_id,
                    commit_oid,
                    job_name,
                    status,
                    spec_digest,
                    log_digest,
                )
                .await?;
            if let Some(peer) = push_to_peer {
                runtime.push_attestation_to_peer(peer, &att, None).await?;
            }
            Ok(IpcPayload::CheckAttested(att))
        }
    }
}

/// Ensures local `repo_id` scope is unused warning-free if needed.
pub fn default_repo_scope(repo_id: &RepoId) -> wire_mesh_wire::tokens::CapabilityScope {
    repo_scope(repo_id)
}

async fn maybe_publish_private_mailbox(runtime: &Arc<NodeRuntime>, repo_id: &RepoId) {
    if !runtime.hub_sessions.read().await.is_empty()
        && let Ok(st) = runtime.repos.effective_state(repo_id).await
        && st.visibility == RepoVisibility::Private
    {
        let _ = runtime.publish_private_update_to_mailboxes(repo_id).await;
    }
}

fn parse_repo_action(raw: &str) -> Result<RepoAction, NodeError> {
    match raw {
        "read" => Ok(RepoAction::Read),
        "write" => Ok(RepoAction::Write),
        "maintain" => Ok(RepoAction::Maintain),
        "ci" => Ok(RepoAction::Ci),
        other => Err(NodeError::InvalidInput(format!(
            "unknown repo action {other:?}"
        ))),
    }
}

fn parse_digest_32(hex_str: &str) -> Result<[u8; 32], NodeError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| NodeError::InvalidInput(format!("invalid 32-byte digest hex: {e}")))?;
    bytes.try_into().map_err(|_| {
        NodeError::InvalidInput("digest must be exactly 32 bytes (64 hex chars)".to_owned())
    })
}

fn error_code_of(err: &NodeError) -> &'static str {
    match err {
        NodeError::AccessDenied(_) => "denied",
        NodeError::RepoNotFound(_) | NodeError::NotFound(_) => "not_found",
        NodeError::MergeBlocked(_) => "merge_blocked",
        NodeError::InvalidInput(_) => "invalid_input",
        NodeError::Ipc(_) => "ipc",
        _ => "internal",
    }
}
