use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use gitiverse_ci::{CheckAttestation, MergeGateDecision, evaluate_merge_gate};
use gitiverse_cob::{
    IssueAction, IssueState, IssueStatus, OpId, PatchAction, PatchState, VerdictKind,
};
use gitiverse_core::{
    ActorId, CAP_CI, CAP_MAINTAIN, CAP_READ, CAP_WRITE, InvitePayload, MergePolicy, RepoId,
    RepoVisibility,
};
use gitiverse_git::{GitError, GitStore, Oid};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use wire_mesh_core::domain::tokens::{TokenVerdict, verify_capability_token};

use crate::error::NodeError;
use crate::identity::{InviteRecord, PeerRecord, StoredTokenRecord};
use crate::repo_store::EffectiveRepoState;
use crate::sync::{InviteCreateResult, InviteRedeemResult, NodeRuntime};

const INDEX_HTML: &str = include_str!("web_assets/index.html");
const MAX_BLOB_BYTES: usize = 512 * 1024;
const MAX_DIFF_BYTES: usize = 1024 * 1024;
const MAX_STDERR_BYTES: usize = 64 * 1024;
const DEFAULT_COMMIT_LIMIT: usize = 30;
const MAX_COMMIT_LIMIT: usize = 200;

/// Starts the embedded pure-Rust Axum HTTP server for the local `gitiverse` Web UI and JSON API.
pub async fn start_web_server(
    runtime: Arc<NodeRuntime>,
    bind_addr: &str,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(String, JoinHandle<()>), NodeError> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?.to_string();
    let app = build_router(runtime);

    let handle = tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        });
        let _ = server.await;
    });

    Ok((local_addr, handle))
}

fn build_router(runtime: Arc<NodeRuntime>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/status", get(api_status))
        .route("/api/peers", get(api_peers))
        .route("/api/peers/connect", post(api_peers_connect))
        .route("/api/tokens", get(api_tokens))
        .route("/api/tokens/grant", post(api_tokens_grant))
        .route("/api/tokens/revoke", post(api_tokens_revoke))
        .route("/api/invites", get(api_invites).post(api_invites_create))
        .route("/api/invites/inspect", post(api_invites_inspect))
        .route("/api/invites/redeem", post(api_invites_redeem))
        .route("/api/invites/revoke", post(api_invites_revoke))
        .route("/api/repos", get(api_repos_list).post(api_repos_create))
        .route("/api/repos/{repo_id}", get(api_repo_info))
        .route("/api/repos/{repo_id}/sync", post(api_repo_sync))
        .route("/api/repos/{repo_id}/refs", get(api_repo_refs))
        .route("/api/repos/{repo_id}/tree", get(api_repo_tree))
        .route("/api/repos/{repo_id}/blob", get(api_repo_blob))
        .route("/api/repos/{repo_id}/commits", get(api_repo_commits))
        .route("/api/repos/{repo_id}/commit/{oid}", get(api_repo_commit))
        .route(
            "/api/repos/{repo_id}/issues",
            get(api_repo_issues_list).post(api_repo_issues_open),
        )
        .route(
            "/api/repos/{repo_id}/issues/{issue_id}/comment",
            post(api_repo_issue_comment),
        )
        .route(
            "/api/repos/{repo_id}/issues/{issue_id}/state",
            post(api_repo_issue_state),
        )
        .route(
            "/api/repos/{repo_id}/prs",
            get(api_repo_prs_list).post(api_repo_prs_propose),
        )
        .route("/api/repos/{repo_id}/prs/{pr_id}", get(api_repo_pr_show))
        .route(
            "/api/repos/{repo_id}/prs/{pr_id}/comment",
            post(api_repo_pr_comment),
        )
        .route(
            "/api/repos/{repo_id}/prs/{pr_id}/review",
            post(api_repo_pr_review),
        )
        .route(
            "/api/repos/{repo_id}/prs/{pr_id}/merge",
            post(api_repo_pr_merge),
        )
        .route("/api/repos/{repo_id}/checks", get(api_repo_checks))
        .layer(middleware::from_fn(csrf_and_security_headers))
        .with_state(runtime)
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
    code: &'static str,
}

#[derive(Debug)]
struct WebError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl WebError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_input",
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "conflict",
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal",
            message: message.into(),
        }
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
                code: self.code,
            }),
        )
            .into_response()
    }
}

impl From<NodeError> for WebError {
    fn from(err: NodeError) -> Self {
        match &err {
            NodeError::RepoNotFound(_) | NodeError::NotFound(_) => Self::not_found(err.to_string()),
            NodeError::AccessDenied(_) => Self::forbidden(err.to_string()),
            NodeError::MergeBlocked(_) => Self::conflict(err.to_string()),
            NodeError::InvalidInput(_)
            | NodeError::Id(_)
            | NodeError::Repo(_)
            | NodeError::Cob(_) => Self::bad_request(err.to_string()),
            NodeError::Git(git_err) => match git_err {
                GitError::ObjectNotFound(_) => Self::not_found(err.to_string()),
                GitError::CasConflict { .. } => Self::conflict(err.to_string()),
                GitError::InvalidOid(_)
                | GitError::InvalidRefName(_)
                | GitError::InvalidInput(_) => Self::bad_request(err.to_string()),
                _ => Self::internal(err.to_string()),
            },
            _ => Self::internal(err.to_string()),
        }
    }
}

impl From<GitError> for WebError {
    fn from(err: GitError) -> Self {
        WebError::from(NodeError::Git(err))
    }
}

async fn csrf_and_security_headers(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    if is_mutating_method(req.method())
        && let Err(err) = validate_csrf_headers(req.headers())
    {
        return err.into_response();
    }
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    if is_api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn validate_csrf_headers(headers: &HeaderMap) -> Result<(), WebError> {
    let mut has_marker = false;
    for value in headers.get_all("x-gitiverse-request") {
        let Ok(s) = value.to_str() else {
            return Err(WebError::forbidden("invalid X-Gitiverse-Request header"));
        };
        if s.trim() != "1" {
            return Err(WebError::forbidden("invalid X-Gitiverse-Request header"));
        }
        has_marker = true;
    }
    if !has_marker {
        return Err(WebError::forbidden("missing X-Gitiverse-Request: 1 header"));
    }

    for value in headers.get_all(header::ORIGIN) {
        let Ok(raw_origin) = value.to_str() else {
            return Err(WebError::forbidden("invalid Origin header"));
        };
        if !is_allowed_loopback_origin(raw_origin) {
            return Err(WebError::forbidden(format!(
                "cross-site Origin {raw_origin:?} rejected"
            )));
        }
    }

    Ok(())
}

fn is_allowed_loopback_origin(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(uri) = trimmed.parse::<Uri>() else {
        return false;
    };
    let Some(scheme) = uri.scheme_str() else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if let Some(pq) = uri.path_and_query()
        && pq.as_str() != "/"
    {
        return false;
    }
    let Some(authority) = uri.authority() else {
        return false;
    };
    if authority.as_str().contains('@') {
        return false;
    }
    let Some(host) = uri.host() else {
        return false;
    };
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "[::1]"
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

#[derive(Debug, Serialize)]
struct DiscoveryStatusResponse {
    lan_enabled: bool,
    lan_multicast_group: String,
    lan_port: u16,
    tailscale_enabled: bool,
    tailscale_port: u16,
    upstream_hubs: Vec<String>,
    auto_dial_discovered_peers: bool,
}

#[derive(Debug, Serialize)]
struct CiStatusResponse {
    enabled: bool,
    allow_local_process: bool,
    container_fallback: bool,
}

#[derive(Debug, Serialize)]
struct DirectSessionSummary {
    peer: ActorId,
    address: Option<String>,
}

#[derive(Debug, Serialize)]
struct HubSessionSummary {
    address: String,
    directory: Vec<ActorId>,
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    actor_id: ActorId,
    listen_addrs: Vec<String>,
    web_listen_addr: Option<String>,
    data_dir: String,
    relay_hub_enabled: bool,
    direct_peers: Vec<DirectSessionSummary>,
    connected_hubs: Vec<HubSessionSummary>,
    discovery: DiscoveryStatusResponse,
    ci: CiStatusResponse,
    repo_count: usize,
}

async fn api_status(
    State(runtime): State<Arc<NodeRuntime>>,
) -> Result<Json<StatusResponse>, WebError> {
    let cfg = runtime.config.read().await.clone();
    let listen_addrs = runtime.listen_addrs.read().await.clone();
    let web_listen_addr = runtime.web_listen_addr.read().await.clone();

    let direct_peers = {
        let direct = runtime.direct_sessions.read().await;
        direct
            .iter()
            .filter(|s| !s.is_closed())
            .map(|s| DirectSessionSummary {
                peer: s.peer,
                address: s.address.clone(),
            })
            .collect()
    };

    let hubs = runtime.hub_sessions.read().await.clone();
    let mut connected_hubs = Vec::with_capacity(hubs.len());
    for hub in hubs {
        let dir = hub
            .session
            .directory()
            .await
            .into_iter()
            .map(|e| ActorId(e.device))
            .collect();
        connected_hubs.push(HubSessionSummary {
            address: hub.address.clone(),
            directory: dir,
        });
    }

    let repo_count = runtime.repos.list_repos().await?.len();

    Ok(Json(StatusResponse {
        actor_id: runtime.actor_id(),
        listen_addrs,
        web_listen_addr,
        data_dir: cfg.data_dir.display().to_string(),
        relay_hub_enabled: cfg.enable_relay_hub,
        direct_peers,
        connected_hubs,
        discovery: DiscoveryStatusResponse {
            lan_enabled: cfg.lan_discovery.enabled,
            lan_multicast_group: cfg.lan_discovery.multicast_group.to_string(),
            lan_port: cfg.lan_discovery.port,
            tailscale_enabled: cfg.tailscale.enabled,
            tailscale_port: cfg.tailscale.port,
            upstream_hubs: cfg.upstream_hubs,
            auto_dial_discovered_peers: cfg.auto_dial_discovered_peers,
        },
        ci: CiStatusResponse {
            enabled: cfg.ci.enabled,
            allow_local_process: cfg.ci.allow_local_process,
            container_fallback: cfg.ci.container_fallback,
        },
        repo_count,
    }))
}

#[derive(Debug, Serialize)]
struct EnrichedPeerRecord {
    #[serde(flatten)]
    record: PeerRecord,
    connected: bool,
    route: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct PeersResponse {
    peers: Vec<EnrichedPeerRecord>,
    direct_sessions: Vec<DirectSessionSummary>,
    hub_sessions: Vec<HubSessionSummary>,
}

async fn api_peers(
    State(runtime): State<Arc<NodeRuntime>>,
) -> Result<Json<PeersResponse>, WebError> {
    let known = runtime.peers.list().await?;
    let active_direct = runtime.active_direct_device_ids().await;

    let direct_sessions = {
        let direct = runtime.direct_sessions.read().await;
        direct
            .iter()
            .filter(|s| !s.is_closed())
            .map(|s| DirectSessionSummary {
                peer: s.peer,
                address: s.address.clone(),
            })
            .collect()
    };

    let hubs = runtime.hub_sessions.read().await.clone();
    let mut hub_sessions = Vec::with_capacity(hubs.len());
    let mut relayed_devices = BTreeSet::new();
    for hub in hubs {
        let dir: Vec<ActorId> = hub
            .session
            .directory()
            .await
            .into_iter()
            .map(|e| {
                relayed_devices.insert(e.device);
                ActorId(e.device)
            })
            .collect();
        hub_sessions.push(HubSessionSummary {
            address: hub.address.clone(),
            directory: dir,
        });
    }

    let peers = known
        .into_iter()
        .map(|record| {
            let dev = *record.actor_id.as_device_id();
            let route = if active_direct.contains(&dev) {
                Some("direct")
            } else if relayed_devices.contains(&dev) {
                Some("relayed")
            } else {
                None
            };
            EnrichedPeerRecord {
                record,
                connected: route.is_some(),
                route,
            }
        })
        .collect();

    Ok(Json(PeersResponse {
        peers,
        direct_sessions,
        hub_sessions,
    }))
}

#[derive(Debug, Deserialize)]
struct ConnectPeerRequest {
    address: String,
    #[serde(default)]
    expected_peer: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Serialize)]
struct ConnectPeerResponse {
    actor_id: ActorId,
}

async fn api_peers_connect(
    State(runtime): State<Arc<NodeRuntime>>,
    Json(req): Json<ConnectPeerRequest>,
) -> Result<Json<ConnectPeerResponse>, WebError> {
    let addr = req.address.trim();
    if addr.is_empty() {
        return Err(WebError::bad_request("address must not be empty"));
    }
    let expected = match req.expected_peer.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(
            raw.parse::<ActorId>()
                .map_err(|e| WebError::bad_request(format!("invalid expected_peer: {e}")))?,
        ),
        _ => None,
    };
    let actor_id = runtime.connect_peer(addr, expected).await?;
    if let Some(label) = req
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = runtime
            .peers
            .upsert_peer(
                actor_id,
                Vec::new(),
                Some(label.to_owned()),
                runtime.clock.now_unix_ms(),
                None,
            )
            .await;
    }
    Ok(Json(ConnectPeerResponse { actor_id }))
}

#[derive(Debug, Serialize)]
struct TokenView {
    #[serde(flatten)]
    record: StoredTokenRecord,
    valid: bool,
    status_reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct TokensResponse {
    tokens: Vec<TokenView>,
}

async fn api_tokens(
    State(runtime): State<Arc<NodeRuntime>>,
) -> Result<Json<TokensResponse>, WebError> {
    let stored = runtime.tokens.list().await?;
    let mut tokens = Vec::with_capacity(stored.len());
    for record in stored {
        let (valid, status_reason) = match record.decode_cose() {
            Ok(cose) => {
                let verdict = verify_capability_token(
                    &*runtime.identity.node_identity(),
                    &*runtime.clock,
                    &*runtime.revocations,
                    &cose,
                    Some(*record.bearer.as_device_id()),
                )
                .await;
                match verdict {
                    TokenVerdict::Valid { .. } => (true, None),
                    TokenVerdict::Invalid(rej) => (false, Some(rej.reason_code().to_owned())),
                }
            }
            Err(err) => (false, Some(err.to_string())),
        };
        tokens.push(TokenView {
            record,
            valid,
            status_reason,
        });
    }
    Ok(Json(TokensResponse { tokens }))
}

#[derive(Debug, Deserialize)]
struct GrantTokenRequest {
    repo_id: String,
    bearer: String,
    capability: String,
    #[serde(default = "default_token_expires_secs")]
    expires_secs: u64,
    #[serde(default)]
    delegations_remaining: Option<u64>,
    #[serde(default)]
    deliver: Option<bool>,
}

fn default_token_expires_secs() -> u64 {
    86_400
}

#[derive(Debug, Serialize)]
struct GrantTokenResponse {
    token_id_hex: String,
    token_cbor_hex: String,
    delivered: bool,
}

async fn api_tokens_grant(
    State(runtime): State<Arc<NodeRuntime>>,
    Json(req): Json<GrantTokenRequest>,
) -> Result<Json<GrantTokenResponse>, WebError> {
    let repo_id = parse_repo_id(&req.repo_id)?;
    let bearer = req
        .bearer
        .trim()
        .parse::<ActorId>()
        .map_err(|e| WebError::bad_request(format!("invalid bearer ActorId: {e}")))?;
    let capability = parse_capability_verb(&req.capability)?;
    if req.expires_secs == 0 {
        return Err(WebError::bad_request("expires_secs must be positive"));
    }

    let has_route = runtime.resolve_route(&bearer).await.is_some();
    let should_deliver = match req.deliver {
        Some(explicit) => explicit,
        None => has_route,
    };

    let ((token_id, token), delivered) = if should_deliver {
        let pair = runtime
            .grant_repo_token(
                repo_id,
                bearer,
                capability,
                req.expires_secs,
                req.delegations_remaining,
            )
            .await?;
        (pair, true)
    } else {
        let pair = runtime
            .mint_repo_token(
                repo_id,
                bearer,
                capability,
                req.expires_secs,
                req.delegations_remaining,
            )
            .await?;
        (pair, false)
    };

    let _ = runtime
        .tokens
        .verify_and_store(
            &token,
            &*runtime.identity.node_identity(),
            &*runtime.clock,
            &*runtime.revocations,
        )
        .await?;

    Ok(Json(GrantTokenResponse {
        token_id_hex: hex::encode(token_id),
        token_cbor_hex: hex::encode(wire_mesh_wire::to_vec(&token)),
        delivered,
    }))
}

#[derive(Debug, Deserialize)]
struct RevokeTokenRequest {
    token_id_hex: String,
}

#[derive(Debug, Serialize)]
struct RevokeTokenResponse {
    revoked: bool,
    token_id_hex: String,
}

async fn api_tokens_revoke(
    State(runtime): State<Arc<NodeRuntime>>,
    Json(req): Json<RevokeTokenRequest>,
) -> Result<Json<RevokeTokenResponse>, WebError> {
    let trimmed = req.token_id_hex.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|e| WebError::bad_request(format!("invalid token_id_hex: {e}")))?;
    if bytes.is_empty() {
        return Err(WebError::bad_request("token_id_hex must not be empty"));
    }
    runtime.revoke_token(bytes).await?;
    Ok(Json(RevokeTokenResponse {
        revoked: true,
        token_id_hex: trimmed.to_owned(),
    }))
}

#[derive(Debug, Serialize)]
struct InvitesResponse {
    invites: Vec<InviteRecord>,
}

async fn api_invites(
    State(runtime): State<Arc<NodeRuntime>>,
) -> Result<Json<InvitesResponse>, WebError> {
    let invites = runtime.invites.list().await?;
    Ok(Json(InvitesResponse { invites }))
}

fn default_invite_capability() -> String {
    "read".to_owned()
}

fn default_invite_max_uses() -> u32 {
    1
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct CreateInviteRequest {
    repo_id: String,
    #[serde(default = "default_invite_capability")]
    capability: String,
    #[serde(default = "default_token_expires_secs")]
    expires_secs: u64,
    #[serde(default = "default_invite_max_uses")]
    max_uses: u32,
    #[serde(default)]
    delegations_remaining: Option<u64>,
    #[serde(default = "default_true_bool")]
    offline_mailbox: bool,
    #[serde(default)]
    https_launcher_base: Option<String>,
}

async fn api_invites_create(
    State(runtime): State<Arc<NodeRuntime>>,
    Json(req): Json<CreateInviteRequest>,
) -> Result<(StatusCode, Json<InviteCreateResult>), WebError> {
    let repo_id = parse_repo_id(&req.repo_id)?;
    let capability = parse_capability_verb(&req.capability)?;
    if !matches!(capability, CAP_READ | CAP_WRITE | CAP_MAINTAIN) {
        return Err(WebError::bad_request(
            "invite capability must be read, write, or maintain",
        ));
    }
    if req.expires_secs == 0 {
        return Err(WebError::bad_request("expires_secs must be positive"));
    }
    if req.max_uses == 0 {
        return Err(WebError::bad_request("max_uses must be at least 1"));
    }
    let created = runtime
        .create_invite(
            repo_id,
            capability,
            req.expires_secs,
            req.max_uses,
            req.delegations_remaining,
            req.offline_mailbox,
            req.https_launcher_base.as_deref(),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

#[derive(Debug, Deserialize)]
struct InviteLinkRequest {
    link: String,
}

#[derive(Debug, Serialize)]
struct InspectInviteResponse {
    repo_id: RepoId,
    peer_actor: ActorId,
    invite_id_hex: String,
    repo_name: Option<String>,
    capability: Option<String>,
    direct_addr: Option<String>,
    hub_url: Option<String>,
}

async fn api_invites_inspect(
    Json(req): Json<InviteLinkRequest>,
) -> Result<Json<InspectInviteResponse>, WebError> {
    let payload = InvitePayload::parse_any_link(&req.link)
        .map_err(|e| WebError::bad_request(format!("invalid invite link: {e}")))?;
    Ok(Json(InspectInviteResponse {
        repo_id: payload.repo_id,
        peer_actor: payload.peer_actor,
        invite_id_hex: payload.invite_id_hex(),
        repo_name: payload.repo_name,
        capability: payload.capability,
        direct_addr: payload.direct_addr,
        hub_url: payload.hub_url,
    }))
}

async fn api_invites_redeem(
    State(runtime): State<Arc<NodeRuntime>>,
    Json(req): Json<InviteLinkRequest>,
) -> Result<Json<InviteRedeemResult>, WebError> {
    let payload = InvitePayload::parse_any_link(&req.link)
        .map_err(|e| WebError::bad_request(format!("invalid invite link: {e}")))?;
    let redeemed = runtime.redeem_invite(&payload).await?;
    Ok(Json(redeemed))
}

#[derive(Debug, Deserialize)]
struct RevokeInviteRequest {
    invite_id_hex: String,
}

async fn api_invites_revoke(
    State(runtime): State<Arc<NodeRuntime>>,
    Json(req): Json<RevokeInviteRequest>,
) -> Result<Json<InviteRecord>, WebError> {
    let trimmed = req.invite_id_hex.trim();
    if trimmed.is_empty() {
        return Err(WebError::bad_request("invite_id_hex must not be empty"));
    }
    let rec = runtime.revoke_invite(trimmed).await?;
    Ok(Json(rec))
}

#[derive(Debug, Serialize)]
struct ReposListResponse {
    repos: Vec<EffectiveRepoState>,
}

async fn api_repos_list(
    State(runtime): State<Arc<NodeRuntime>>,
) -> Result<Json<ReposListResponse>, WebError> {
    let repos = runtime.repos.list_repos().await?;
    Ok(Json(ReposListResponse { repos }))
}

#[derive(Debug, Deserialize)]
struct CreateRepoRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default = "default_quorum")]
    quorum: u32,
    #[serde(default)]
    required_checks: Vec<String>,
    #[serde(default)]
    maintainers: Vec<String>,
}

fn default_quorum() -> u32 {
    1
}

async fn api_repos_create(
    State(runtime): State<Arc<NodeRuntime>>,
    Json(req): Json<CreateRepoRequest>,
) -> Result<(StatusCode, Json<EffectiveRepoState>), WebError> {
    let visibility = match req.visibility.as_deref().map(str::trim) {
        None | Some("") => RepoVisibility::Public,
        Some(v) => parse_visibility(v)?,
    };
    let mut maintainers = Vec::with_capacity(req.maintainers.len());
    for raw in &req.maintainers {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let actor = trimmed
            .parse::<ActorId>()
            .map_err(|e| WebError::bad_request(format!("invalid maintainer ActorId: {e}")))?;
        maintainers.push(actor);
    }
    let state = runtime
        .repos
        .create_repo(
            req.name.trim(),
            req.description,
            visibility,
            MergePolicy {
                quorum: req.quorum,
                required_checks: req.required_checks,
                require_signed_refs: true,
            },
            maintainers,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(state)))
}

async fn api_repo_info(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
) -> Result<Json<EffectiveRepoState>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let state = runtime.repos.effective_state(&repo_id).await?;
    Ok(Json(state))
}

#[derive(Debug, Default, Deserialize)]
struct SyncRepoRequest {
    #[serde(default)]
    peer: Option<String>,
    #[serde(default)]
    publish_mailbox: bool,
}

async fn api_repo_sync(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
    body: Bytes,
) -> Result<Json<EffectiveRepoState>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let req: SyncRepoRequest = parse_optional_json(&body)?;
    let state = if req.publish_mailbox {
        let _ = runtime.publish_repo_to_mailboxes(&repo_id).await?;
        runtime.repos.effective_state(&repo_id).await?
    } else {
        let peer = match req.peer.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(
                raw.parse::<ActorId>()
                    .map_err(|e| WebError::bad_request(format!("invalid peer ActorId: {e}")))?,
            ),
            _ => None,
        };
        runtime.sync_repo(repo_id, peer, None).await?
    };
    Ok(Json(state))
}

#[derive(Debug, Serialize)]
struct RefItem {
    name: String,
    short_name: String,
    oid: String,
}

#[derive(Debug, Serialize)]
struct RefsResponse {
    repo_id: RepoId,
    refs: BTreeMap<String, String>,
    branches: Vec<RefItem>,
    tags: Vec<RefItem>,
    default_rev: Option<String>,
    signed_refs_seq: Option<u64>,
}

async fn api_repo_refs(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
) -> Result<Json<RefsResponse>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let refs = runtime.repos.list_git_branch_and_tag_refs(&repo_id).await?;
    let default_rev = pick_default_rev(&refs);
    let signed_refs_seq = runtime
        .repos
        .latest_signed_refs(&repo_id)
        .await?
        .map(|s| s.seq);

    let mut branches = Vec::new();
    let mut tags = Vec::new();
    for (name, oid) in &refs {
        if let Some(short) = name.strip_prefix("refs/heads/") {
            branches.push(RefItem {
                name: name.clone(),
                short_name: short.to_owned(),
                oid: oid.clone(),
            });
        } else if let Some(short) = name.strip_prefix("refs/tags/") {
            tags.push(RefItem {
                name: name.clone(),
                short_name: short.to_owned(),
                oid: oid.clone(),
            });
        }
    }

    Ok(Json(RefsResponse {
        repo_id,
        refs,
        branches,
        tags,
        default_rev,
        signed_refs_seq,
    }))
}

#[derive(Debug, Deserialize)]
struct TreeQuery {
    #[serde(default)]
    rev: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Serialize)]
struct TreeEntryResponse {
    name: String,
    path: String,
    kind: String,
    mode: String,
    oid: String,
    size: Option<u64>,
}

#[derive(Debug, Serialize)]
struct TreeResponse {
    repo_id: RepoId,
    rev: Option<String>,
    commit_oid: Option<String>,
    path: String,
    entries: Vec<TreeEntryResponse>,
}

async fn api_repo_tree(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
    Query(query): Query<TreeQuery>,
) -> Result<Json<TreeResponse>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let _ = runtime.repos.effective_state(&repo_id).await?;
    let rel_path = validate_repo_rel_path(query.path.as_deref().unwrap_or(""), true)?;

    let selected_rev = match query
        .rev
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(r) => Some(r.to_owned()),
        None => {
            let refs = runtime.repos.list_git_branch_and_tag_refs(&repo_id).await?;
            pick_default_rev(&refs)
        }
    };
    let Some(rev_name) = selected_rev else {
        if !rel_path.is_empty() {
            return Err(WebError::not_found("repository has no commits"));
        }
        return Ok(Json(TreeResponse {
            repo_id,
            rev: None,
            commit_oid: None,
            path: rel_path,
            entries: Vec::new(),
        }));
    };

    let git_dir = runtime.repos.git_dir(&repo_id);
    let commit_oid = resolve_commit_oid(&git_dir, &rev_name).await?;
    let entries = list_tree_entries(&git_dir, &commit_oid, &rel_path).await?;

    Ok(Json(TreeResponse {
        repo_id,
        rev: Some(rev_name),
        commit_oid: Some(commit_oid.as_str().to_owned()),
        path: rel_path,
        entries,
    }))
}

#[derive(Debug, Deserialize)]
struct BlobQuery {
    #[serde(default)]
    rev: Option<String>,
    path: String,
}

#[derive(Debug, Serialize)]
struct BlobResponse {
    repo_id: RepoId,
    rev: String,
    commit_oid: String,
    path: String,
    oid: String,
    size: u64,
    truncated: bool,
    is_binary: bool,
    content: Option<String>,
}

async fn api_repo_blob(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
    Query(query): Query<BlobQuery>,
) -> Result<Json<BlobResponse>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let _ = runtime.repos.effective_state(&repo_id).await?;
    let rel_path = validate_repo_rel_path(&query.path, false)?;

    let rev_name = match query
        .rev
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(r) => r.to_owned(),
        None => {
            let refs = runtime.repos.list_git_branch_and_tag_refs(&repo_id).await?;
            pick_default_rev(&refs)
                .ok_or_else(|| WebError::not_found("repository has no commits"))?
        }
    };

    let git_dir = runtime.repos.git_dir(&repo_id);
    let commit_oid = resolve_commit_oid(&git_dir, &rev_name).await?;
    let entry = lookup_tree_entry(&git_dir, &commit_oid, &rel_path).await?;
    if entry.kind != "blob" {
        return Err(WebError::bad_request(format!(
            "path {rel_path:?} is a {}, not a file",
            entry.kind
        )));
    }
    let blob_oid = Oid::parse(&entry.oid)?;
    let size = read_object_size(&git_dir, &blob_oid).await?;

    let mut cmd = clean_git_command(&git_dir);
    cmd.args(["cat-file", "blob", blob_oid.as_str()]);
    let (bytes, truncated) = run_git_bounded(cmd, MAX_BLOB_BYTES, "git cat-file blob").await?;
    let decoded = decode_utf8_prefix(&bytes, truncated);
    let is_binary = decoded.is_none();

    Ok(Json(BlobResponse {
        repo_id,
        rev: rev_name,
        commit_oid: commit_oid.as_str().to_owned(),
        path: rel_path,
        oid: blob_oid.as_str().to_owned(),
        size,
        truncated,
        is_binary,
        content: decoded,
    }))
}

#[derive(Debug, Deserialize)]
struct CommitsQuery {
    #[serde(default)]
    rev: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct CommitSummary {
    oid: String,
    short_oid: String,
    parents: Vec<String>,
    author_name: String,
    author_email: String,
    timestamp: i64,
    subject: String,
    body: String,
}

#[derive(Debug, Serialize)]
struct CommitsResponse {
    repo_id: RepoId,
    rev: Option<String>,
    commits: Vec<CommitSummary>,
}

async fn api_repo_commits(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
    Query(query): Query<CommitsQuery>,
) -> Result<Json<CommitsResponse>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let _ = runtime.repos.effective_state(&repo_id).await?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_COMMIT_LIMIT)
        .clamp(1, MAX_COMMIT_LIMIT);

    let selected_rev = match query
        .rev
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(r) => Some(r.to_owned()),
        None => {
            let refs = runtime.repos.list_git_branch_and_tag_refs(&repo_id).await?;
            pick_default_rev(&refs)
        }
    };
    let Some(rev_name) = selected_rev else {
        return Ok(Json(CommitsResponse {
            repo_id,
            rev: None,
            commits: Vec::new(),
        }));
    };

    let git_dir = runtime.repos.git_dir(&repo_id);
    let commit_oid = resolve_commit_oid(&git_dir, &rev_name).await?;
    let commits = read_commit_log(&git_dir, &commit_oid, limit).await?;

    Ok(Json(CommitsResponse {
        repo_id,
        rev: Some(rev_name),
        commits,
    }))
}

#[derive(Debug, Serialize)]
struct NumstatFile {
    path: String,
    additions: Option<u64>,
    deletions: Option<u64>,
    binary: bool,
}

#[derive(Debug, Serialize)]
struct CommitDetailResponse {
    repo_id: RepoId,
    commit: CommitSummary,
    files: Vec<NumstatFile>,
    diff: String,
    diff_truncated: bool,
}

async fn api_repo_commit(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath((repo_id_raw, oid_raw)): AxumPath<(String, String)>,
) -> Result<Json<CommitDetailResponse>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let _ = runtime.repos.effective_state(&repo_id).await?;
    let commit_oid = Oid::parse(&oid_raw)?;

    let git_dir = runtime.repos.git_dir(&repo_id);
    ensure_commit_exists(&git_dir, &commit_oid).await?;

    let mut log = read_commit_log(&git_dir, &commit_oid, 1).await?;
    let commit = log
        .pop()
        .ok_or_else(|| WebError::not_found(format!("commit {commit_oid} not found")))?;

    let files = read_numstat_single_commit(&git_dir, &commit_oid).await?;
    let (diff, diff_truncated) = read_single_commit_diff(&git_dir, &commit_oid).await?;

    Ok(Json(CommitDetailResponse {
        repo_id,
        commit,
        files,
        diff,
        diff_truncated,
    }))
}

#[derive(Debug, Serialize)]
struct IssuesListResponse {
    issues: Vec<IssueState>,
}

async fn api_repo_issues_list(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
) -> Result<Json<IssuesListResponse>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let mut issues = runtime.repos.list_issues(&repo_id).await?;
    issues.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(Json(IssuesListResponse { issues }))
}

#[derive(Debug, Deserialize)]
struct OpenIssueRequest {
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    labels: Vec<String>,
}

async fn api_repo_issues_open(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
    Json(req): Json<OpenIssueRequest>,
) -> Result<(StatusCode, Json<IssueState>), WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let title = req.title.trim().to_owned();
    if title.is_empty() {
        return Err(WebError::bad_request("issue title must not be empty"));
    }
    let labels = req
        .labels
        .into_iter()
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    let issue = runtime
        .repos
        .open_issue(&repo_id, title, req.body, labels)
        .await?;
    Ok((StatusCode::CREATED, Json(issue)))
}

#[derive(Debug, Deserialize)]
struct CommentIssueRequest {
    body: String,
}

async fn api_repo_issue_comment(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath((repo_id_raw, issue_id_raw)): AxumPath<(String, String)>,
    Json(req): Json<CommentIssueRequest>,
) -> Result<Json<IssueState>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let issue_id = OpId::from_hex(issue_id_raw.trim()).map_err(NodeError::Cob)?;
    if req.body.trim().is_empty() {
        return Err(WebError::bad_request("comment body must not be empty"));
    }
    let issue = runtime
        .repos
        .mutate_issue(&repo_id, &issue_id, IssueAction::Comment { body: req.body })
        .await?;
    Ok(Json(issue))
}

#[derive(Debug, Deserialize)]
struct IssueStateRequest {
    status: String,
}

async fn api_repo_issue_state(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath((repo_id_raw, issue_id_raw)): AxumPath<(String, String)>,
    Json(req): Json<IssueStateRequest>,
) -> Result<Json<IssueState>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let issue_id = OpId::from_hex(issue_id_raw.trim()).map_err(NodeError::Cob)?;
    let status = parse_issue_status(&req.status)?;
    let issue = runtime
        .repos
        .set_issue_status(&repo_id, &issue_id, status)
        .await?;
    Ok(Json(issue))
}

#[derive(Debug, Serialize)]
struct MergeGateSummary {
    allowed: bool,
    missing: Vec<String>,
    pending: Vec<String>,
    failed: Vec<String>,
    rejected_attestations: usize,
}

#[derive(Debug, Serialize)]
struct PrView {
    #[serde(flatten)]
    patch: PatchState,
    approvals: Vec<ActorId>,
    has_blocking_changes: bool,
    quorum_required: u32,
    quorum_met: bool,
    required_checks: Vec<String>,
    merge_gate: MergeGateSummary,
    checks: Vec<CheckAttestation>,
}

#[derive(Debug, Serialize)]
struct PrDetailView {
    #[serde(flatten)]
    pr: PrView,
    diff_files: Vec<NumstatFile>,
    diff: Option<String>,
    diff_truncated: bool,
    diff_error: Option<String>,
}

#[derive(Debug, Serialize)]
struct PrsListResponse {
    prs: Vec<PrView>,
}

async fn build_pr_view(
    runtime: &NodeRuntime,
    repo_state: &EffectiveRepoState,
    patch: PatchState,
) -> Result<PrView, WebError> {
    let authorities = repo_state.authorities();
    let approvals = patch.maintainer_approvals(&authorities);
    let has_blocking_changes = patch.has_blocking_changes(&authorities);
    let quorum_required = repo_state.merge_policy.quorum;
    let quorum_met = patch.meets_quorum(quorum_required, &authorities);

    let ci_cfg = runtime.config.read().await.ci.clone();
    let mut trusted = ci_cfg.trusted_runner_set(runtime.actor_id());
    for auth in &authorities {
        trusted.insert(*auth);
    }
    let checks = match Oid::parse(&patch.head_commit) {
        Ok(_) => runtime
            .repos
            .list_attestations(&repo_state.repo_id, &patch.head_commit)
            .await
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let decision = evaluate_merge_gate(
        &repo_state.merge_policy,
        &repo_state.repo_id,
        &patch.head_commit,
        &checks,
        &trusted,
        &*runtime.identity.identity_port(),
    )
    .await;
    let merge_gate = match decision {
        MergeGateDecision::Allowed => MergeGateSummary {
            allowed: true,
            missing: Vec::new(),
            pending: Vec::new(),
            failed: Vec::new(),
            rejected_attestations: 0,
        },
        MergeGateDecision::Blocked {
            missing,
            pending,
            failed,
            rejected_attestations,
        } => MergeGateSummary {
            allowed: false,
            missing,
            pending,
            failed,
            rejected_attestations,
        },
    };

    Ok(PrView {
        patch,
        approvals,
        has_blocking_changes,
        quorum_required,
        quorum_met,
        required_checks: repo_state.merge_policy.required_checks.clone(),
        merge_gate,
        checks,
    })
}

async fn api_repo_prs_list(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
) -> Result<Json<PrsListResponse>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let repo_state = runtime.repos.effective_state(&repo_id).await?;
    let mut patches = runtime.repos.list_prs(&repo_id).await?;
    patches.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut prs = Vec::with_capacity(patches.len());
    for patch in patches {
        prs.push(build_pr_view(&runtime, &repo_state, patch).await?);
    }
    Ok(Json(PrsListResponse { prs }))
}

#[derive(Debug, Deserialize)]
struct ProposePrRequest {
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default, alias = "base_ref")]
    base: Option<String>,
    #[serde(default)]
    base_commit: Option<String>,
    #[serde(alias = "head_commit")]
    head: String,
}

async fn api_repo_prs_propose(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
    Json(req): Json<ProposePrRequest>,
) -> Result<(StatusCode, Json<PrView>), WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let repo_state = runtime.repos.effective_state(&repo_id).await?;
    let title = req.title.trim().to_owned();
    if title.is_empty() {
        return Err(WebError::bad_request(
            "pull request title must not be empty",
        ));
    }

    let raw_base = req
        .base
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("refs/heads/main");
    validate_rev(raw_base)?;
    let base_ref = if raw_base.starts_with("refs/") {
        raw_base.to_owned()
    } else {
        format!("refs/heads/{raw_base}")
    };

    let git_dir = runtime.repos.git_dir(&repo_id);
    let store = runtime.repos.git_store(&repo_id);

    let head_raw = req.head.trim();
    if head_raw.is_empty() {
        return Err(WebError::bad_request(
            "head branch or commit must not be empty",
        ));
    }
    let head_oid = resolve_commit_oid(&git_dir, head_raw).await?;

    let base_commit = match req
        .base_commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Oid::parse(raw)?.as_str().to_owned(),
        None => match store.resolve_ref(&base_ref).await? {
            Some(oid) => oid.as_str().to_owned(),
            None => "0".repeat(40),
        },
    };

    let patch = runtime
        .repos
        .propose_pr(
            &repo_id,
            title,
            req.description,
            base_ref,
            base_commit,
            head_oid.as_str().to_owned(),
        )
        .await?;
    let view = build_pr_view(&runtime, &repo_state, patch).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn api_repo_pr_show(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath((repo_id_raw, pr_id_raw)): AxumPath<(String, String)>,
) -> Result<Json<PrDetailView>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let pr_id = OpId::from_hex(pr_id_raw.trim()).map_err(NodeError::Cob)?;
    let repo_state = runtime.repos.effective_state(&repo_id).await?;
    let patch = runtime.repos.show_pr(&repo_id, &pr_id).await?;
    let git_dir = runtime.repos.git_dir(&repo_id);
    let store = runtime.repos.git_store(&repo_id);

    let (diff_files, diff, diff_truncated, diff_error) =
        compute_pr_diff(&git_dir, &store, &patch).await;

    let pr = build_pr_view(&runtime, &repo_state, patch).await?;
    Ok(Json(PrDetailView {
        pr,
        diff_files,
        diff,
        diff_truncated,
        diff_error,
    }))
}

#[derive(Debug, Deserialize)]
struct PrCommentRequest {
    path: String,
    line: u32,
    #[serde(default)]
    commit: Option<String>,
    body: String,
}

async fn api_repo_pr_comment(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath((repo_id_raw, pr_id_raw)): AxumPath<(String, String)>,
    Json(req): Json<PrCommentRequest>,
) -> Result<Json<PrView>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let pr_id = OpId::from_hex(pr_id_raw.trim()).map_err(NodeError::Cob)?;
    let path = validate_repo_rel_path(&req.path, false)?;
    if req.body.trim().is_empty() {
        return Err(WebError::bad_request(
            "review comment body must not be empty",
        ));
    }
    let repo_state = runtime.repos.effective_state(&repo_id).await?;
    let commit = match req
        .commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(c) => Oid::parse(c)?.as_str().to_owned(),
        None => runtime.repos.show_pr(&repo_id, &pr_id).await?.head_commit,
    };
    let patch = runtime
        .repos
        .mutate_pr(
            &repo_id,
            &pr_id,
            PatchAction::ReviewComment {
                path,
                line: req.line,
                commit,
                body: req.body,
            },
        )
        .await?;
    Ok(Json(build_pr_view(&runtime, &repo_state, patch).await?))
}

#[derive(Debug, Deserialize)]
struct PrReviewRequest {
    verdict: String,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

async fn api_repo_pr_review(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath((repo_id_raw, pr_id_raw)): AxumPath<(String, String)>,
    Json(req): Json<PrReviewRequest>,
) -> Result<Json<PrView>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let pr_id = OpId::from_hex(pr_id_raw.trim()).map_err(NodeError::Cob)?;
    let verdict = parse_verdict(&req.verdict)?;
    let repo_state = runtime.repos.effective_state(&repo_id).await?;
    let commit = match req
        .commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(c) => Oid::parse(c)?.as_str().to_owned(),
        None => runtime.repos.show_pr(&repo_id, &pr_id).await?.head_commit,
    };
    let body = req
        .body
        .map(|b| b.trim().to_owned())
        .filter(|b| !b.is_empty());
    let patch = runtime
        .repos
        .mutate_pr(
            &repo_id,
            &pr_id,
            PatchAction::ReviewVerdict {
                verdict,
                commit,
                body,
            },
        )
        .await?;
    Ok(Json(build_pr_view(&runtime, &repo_state, patch).await?))
}

async fn api_repo_pr_merge(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath((repo_id_raw, pr_id_raw)): AxumPath<(String, String)>,
) -> Result<Json<PrView>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let pr_id = OpId::from_hex(pr_id_raw.trim()).map_err(NodeError::Cob)?;
    let repo_state = runtime.repos.effective_state(&repo_id).await?;
    let ci_cfg = runtime.config.read().await.ci.clone();
    let patch = runtime.repos.merge_pr(&repo_id, &pr_id, &ci_cfg).await?;
    Ok(Json(build_pr_view(&runtime, &repo_state, patch).await?))
}

#[derive(Debug, Deserialize)]
struct ChecksQuery {
    #[serde(default)]
    commit: Option<String>,
}

#[derive(Debug, Serialize)]
struct ChecksResponse {
    repo_id: RepoId,
    checks: Vec<CheckAttestation>,
}

async fn api_repo_checks(
    State(runtime): State<Arc<NodeRuntime>>,
    AxumPath(repo_id_raw): AxumPath<String>,
    Query(query): Query<ChecksQuery>,
) -> Result<Json<ChecksResponse>, WebError> {
    let repo_id = parse_repo_id(&repo_id_raw)?;
    let _ = runtime.repos.effective_state(&repo_id).await?;
    let checks = match query
        .commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(commit) => {
            let oid = Oid::parse(commit)?;
            runtime
                .repos
                .list_attestations(&repo_id, oid.as_str())
                .await?
        }
        None => runtime.repos.list_all_attestations(&repo_id).await?,
    };
    Ok(Json(ChecksResponse { repo_id, checks }))
}

fn parse_repo_id(raw: &str) -> Result<RepoId, WebError> {
    let trimmed = raw.trim();
    if let Ok(id) = trimmed.parse::<RepoId>() {
        return Ok(id);
    }
    RepoId::from_hex(trimmed).map_err(|e| WebError::bad_request(format!("invalid repo_id: {e}")))
}

fn parse_visibility(raw: &str) -> Result<RepoVisibility, WebError> {
    match raw.to_ascii_lowercase().as_str() {
        "public" => Ok(RepoVisibility::Public),
        "private" => Ok(RepoVisibility::Private),
        other => Err(WebError::bad_request(format!(
            "unknown visibility {other:?}; expected public or private"
        ))),
    }
}

fn parse_capability_verb(raw: &str) -> Result<&'static str, WebError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read" | CAP_READ => Ok(CAP_READ),
        "write" | CAP_WRITE => Ok(CAP_WRITE),
        "maintain" | CAP_MAINTAIN => Ok(CAP_MAINTAIN),
        "ci" | CAP_CI => Ok(CAP_CI),
        other => Err(WebError::bad_request(format!(
            "unknown capability {other:?}; expected read, write, maintain, or ci"
        ))),
    }
}

fn parse_issue_status(raw: &str) -> Result<IssueStatus, WebError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "open" => Ok(IssueStatus::Open),
        "closed" => Ok(IssueStatus::Closed),
        other => Err(WebError::bad_request(format!(
            "unknown issue status {other:?}; expected Open or Closed"
        ))),
    }
}

fn parse_verdict(raw: &str) -> Result<VerdictKind, WebError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "approve" => Ok(VerdictKind::Approve),
        "requestchanges" | "request_changes" | "request-changes" => Ok(VerdictKind::RequestChanges),
        "comment" => Ok(VerdictKind::Comment),
        other => Err(WebError::bad_request(format!(
            "unknown review verdict {other:?}; expected Approve, RequestChanges, or Comment"
        ))),
    }
}

fn parse_optional_json<T: Default + for<'de> Deserialize<'de>>(
    bytes: &Bytes,
) -> Result<T, WebError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(bytes)
        .map_err(|e| WebError::bad_request(format!("invalid JSON body: {e}")))
}

fn pick_default_rev(refs: &BTreeMap<String, String>) -> Option<String> {
    if refs.contains_key("refs/heads/main") {
        return Some("refs/heads/main".to_owned());
    }
    if refs.contains_key("refs/heads/master") {
        return Some("refs/heads/master".to_owned());
    }
    refs.keys()
        .find(|k| k.starts_with("refs/heads/"))
        .cloned()
        .or_else(|| refs.keys().next().cloned())
}

fn validate_rev(raw: &str) -> Result<String, WebError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('-')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
        || trimmed.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
    {
        return Err(WebError::bad_request(format!(
            "invalid revision specifier {raw:?}"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_repo_rel_path(raw: &str, allow_empty: bool) -> Result<String, WebError> {
    if raw.chars().any(char::is_control) || raw.contains('\\') || raw.starts_with('/') {
        return Err(WebError::bad_request(format!(
            "invalid repository path {raw:?}"
        )));
    }
    let normalized = if allow_empty {
        raw.trim_end_matches('/')
    } else {
        if raw.ends_with('/') {
            return Err(WebError::bad_request(format!(
                "file path must not end with '/': {raw:?}"
            )));
        }
        raw
    };
    if normalized.is_empty() {
        if allow_empty {
            return Ok(String::new());
        }
        return Err(WebError::bad_request("path must not be empty"));
    }
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(WebError::bad_request(format!(
                "invalid repository path {raw:?}"
            )));
        }
    }
    Ok(normalized.to_owned())
}

fn clean_git_command(git_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .arg("--literal-pathspecs")
        .arg("-C")
        .arg(git_dir)
        .stdin(Stdio::null());
    cmd
}

async fn read_limited<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), std::io::Error> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok((out, false));
        }
        let remaining = max_bytes.saturating_sub(out.len());
        if n > remaining {
            out.extend_from_slice(&buf[..remaining]);
            return Ok((out, true));
        }
        out.extend_from_slice(&buf[..n]);
    }
}

async fn run_git_bounded(
    mut cmd: Command,
    max_stdout_bytes: usize,
    op_name: &str,
) -> Result<(Vec<u8>, bool), WebError> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(NodeError::Io)?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| WebError::internal("failed to capture git stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| WebError::internal("failed to capture git stderr"))?;

    let (out_res, err_res) = tokio::join!(
        read_limited(stdout, max_stdout_bytes),
        read_limited(stderr, MAX_STDERR_BYTES),
    );
    let (bytes, truncated) = out_res.map_err(NodeError::Io)?;
    let (err_bytes, _) = err_res.map_err(NodeError::Io)?;

    if truncated {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Ok((bytes, true));
    }

    let status = child.wait().await.map_err(NodeError::Io)?;
    if !status.success() {
        return Err(WebError::from(GitError::CommandFailed {
            command: op_name.to_owned(),
            status: status.code(),
            stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        }));
    }
    Ok((bytes, false))
}

async fn resolve_commit_oid(git_dir: &Path, raw_rev: &str) -> Result<Oid, WebError> {
    let rev = validate_rev(raw_rev)?;
    let query = format!("{rev}^{{commit}}");
    let mut cmd = clean_git_command(git_dir);
    cmd.args(["rev-parse", "--verify", "--quiet", &query]);
    let output = cmd.output().await.map_err(NodeError::Io)?;
    if output.status.success() {
        let text = String::from_utf8_lossy(&output.stdout);
        return Ok(Oid::parse(text.trim())?);
    }
    if output.status.code() == Some(1) && output.stderr.is_empty() {
        return Err(WebError::not_found(format!(
            "revision {raw_rev:?} not found"
        )));
    }
    Err(WebError::from(GitError::CommandFailed {
        command: "git rev-parse".to_owned(),
        status: output.status.code(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }))
}

async fn ensure_commit_exists(git_dir: &Path, oid: &Oid) -> Result<(), WebError> {
    let mut cmd = clean_git_command(git_dir);
    cmd.args(["cat-file", "-t", oid.as_str()]);
    let output = cmd.output().await.map_err(NodeError::Io)?;
    if !output.status.success() {
        return Err(WebError::not_found(format!("commit {oid} not found")));
    }
    let kind = String::from_utf8_lossy(&output.stdout);
    if kind.trim() != "commit" {
        return Err(WebError::bad_request(format!(
            "object {oid} is {}, expected commit",
            kind.trim()
        )));
    }
    Ok(())
}

async fn read_object_size(git_dir: &Path, oid: &Oid) -> Result<u64, WebError> {
    let mut cmd = clean_git_command(git_dir);
    cmd.args(["cat-file", "-s", oid.as_str()]);
    let output = cmd.output().await.map_err(NodeError::Io)?;
    if !output.status.success() {
        return Err(WebError::not_found(format!("object {oid} not found")));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.trim()
        .parse::<u64>()
        .map_err(|_| WebError::internal("invalid object size from git cat-file -s"))
}

fn parse_ls_tree_record(
    record: &[u8],
    expect_size: bool,
    parent_prefix: &str,
) -> Result<TreeEntryResponse, WebError> {
    let text = std::str::from_utf8(record)
        .map_err(|_| WebError::bad_request("non-UTF-8 path in Git tree"))?;
    let Some((meta, name)) = text.split_once('\t') else {
        return Err(WebError::internal("malformed git ls-tree record"));
    };
    let parts: Vec<&str> = meta.split_whitespace().collect();
    let expected_len = if expect_size { 4 } else { 3 };
    if parts.len() != expected_len {
        return Err(WebError::internal(
            "unexpected git ls-tree metadata columns",
        ));
    }
    let mode = parts[0].to_owned();
    let kind = parts[1].to_owned();
    let oid = Oid::parse(parts[2])?.as_str().to_owned();
    let size = if expect_size && parts[3] != "-" {
        Some(
            parts[3]
                .parse::<u64>()
                .map_err(|_| WebError::internal("invalid blob size in git ls-tree"))?,
        )
    } else {
        None
    };
    let full_path = if parent_prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{parent_prefix}/{name}")
    };
    Ok(TreeEntryResponse {
        name: name.to_owned(),
        path: full_path,
        kind,
        mode,
        oid,
        size,
    })
}

async fn lookup_tree_entry(
    git_dir: &Path,
    commit_oid: &Oid,
    rel_path: &str,
) -> Result<TreeEntryResponse, WebError> {
    let mut cmd = clean_git_command(git_dir);
    cmd.args(["ls-tree", "-z", commit_oid.as_str(), "--", rel_path]);
    let output = cmd.output().await.map_err(NodeError::Io)?;
    if !output.status.success() {
        return Err(WebError::from(GitError::CommandFailed {
            command: "git ls-tree".to_owned(),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }));
    }
    for record in output.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let parsed = parse_ls_tree_record(record, false, "")?;
        if parsed.name == rel_path {
            return Ok(parsed);
        }
    }
    Err(WebError::not_found(format!(
        "path {rel_path:?} not found in revision"
    )))
}

async fn list_tree_entries(
    git_dir: &Path,
    commit_oid: &Oid,
    rel_path: &str,
) -> Result<Vec<TreeEntryResponse>, WebError> {
    let target_oid = if rel_path.is_empty() {
        commit_oid.clone()
    } else {
        let dir_entry = lookup_tree_entry(git_dir, commit_oid, rel_path).await?;
        if dir_entry.kind != "tree" {
            return Err(WebError::bad_request(format!(
                "path {rel_path:?} is a {}, not a directory",
                dir_entry.kind
            )));
        }
        Oid::parse(&dir_entry.oid)?
    };

    let mut cmd = clean_git_command(git_dir);
    cmd.args(["ls-tree", "-z", "-l", target_oid.as_str()]);
    let output = cmd.output().await.map_err(NodeError::Io)?;
    if !output.status.success() {
        return Err(WebError::from(GitError::CommandFailed {
            command: "git ls-tree -l".to_owned(),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }));
    }

    let mut entries = Vec::new();
    for record in output.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        entries.push(parse_ls_tree_record(record, true, rel_path)?);
    }
    entries.sort_by(|a, b| {
        (a.kind != "tree")
            .cmp(&(b.kind != "tree"))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(entries)
}

fn decode_utf8_prefix(bytes: &[u8], truncated: bool) -> Option<String> {
    if bytes.contains(&0) {
        return None;
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => Some(s.to_owned()),
        Err(err) if truncated && err.error_len().is_none() => {
            std::str::from_utf8(&bytes[..err.valid_up_to()])
                .ok()
                .map(str::to_owned)
        }
        Err(_) => None,
    }
}

async fn read_commit_log(
    git_dir: &Path,
    commit_oid: &Oid,
    limit: usize,
) -> Result<Vec<CommitSummary>, WebError> {
    let limit_str = limit.to_string();
    let mut cmd = clean_git_command(git_dir);
    cmd.args([
        "log",
        "-n",
        &limit_str,
        "-z",
        "--format=%H%x1f%P%x1f%an%x1f%ae%x1f%at%x1f%s%x1f%b",
        commit_oid.as_str(),
        "--",
    ]);
    let output = cmd.output().await.map_err(NodeError::Io)?;
    if !output.status.success() {
        return Err(WebError::from(GitError::CommandFailed {
            command: "git log".to_owned(),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }));
    }

    let mut commits = Vec::new();
    for record in output.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(record);
        let mut fields = text.splitn(7, '\x1f');
        let Some(oid_str) = fields.next() else {
            continue;
        };
        let oid = Oid::parse(oid_str)?;
        let short_oid = oid.as_str().get(..8).unwrap_or(oid.as_str()).to_owned();
        let parents = fields
            .next()
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let author_name = fields.next().unwrap_or("").to_owned();
        let author_email = fields.next().unwrap_or("").to_owned();
        let timestamp = fields
            .next()
            .unwrap_or("0")
            .trim()
            .parse::<i64>()
            .unwrap_or(0);
        let subject = fields.next().unwrap_or("").to_owned();
        let body = fields.next().unwrap_or("").trim_end().to_owned();
        commits.push(CommitSummary {
            oid: oid.as_str().to_owned(),
            short_oid,
            parents,
            author_name,
            author_email,
            timestamp,
            subject,
            body,
        });
    }
    Ok(commits)
}

fn parse_numstat_bytes(stdout: &[u8]) -> Result<Vec<NumstatFile>, WebError> {
    let mut files = Vec::new();
    for record in stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(record);
        let mut parts = text.splitn(3, '\t');
        let Some(add_str) = parts.next() else {
            continue;
        };
        let Some(del_str) = parts.next() else {
            continue;
        };
        let Some(path) = parts.next() else {
            continue;
        };
        if add_str == "-" && del_str == "-" {
            files.push(NumstatFile {
                path: path.to_owned(),
                additions: None,
                deletions: None,
                binary: true,
            });
        } else {
            let adds = add_str.parse::<u64>().unwrap_or(0);
            let dels = del_str.parse::<u64>().unwrap_or(0);
            files.push(NumstatFile {
                path: path.to_owned(),
                additions: Some(adds),
                deletions: Some(dels),
                binary: false,
            });
        }
    }
    Ok(files)
}

async fn read_numstat_single_commit(
    git_dir: &Path,
    commit_oid: &Oid,
) -> Result<Vec<NumstatFile>, WebError> {
    let mut cmd = clean_git_command(git_dir);
    cmd.args([
        "diff-tree",
        "--root",
        "-m",
        "--first-parent",
        "--no-commit-id",
        "-r",
        "--numstat",
        "-z",
        commit_oid.as_str(),
    ]);
    let output = cmd.output().await.map_err(NodeError::Io)?;
    if !output.status.success() {
        return Err(WebError::from(GitError::CommandFailed {
            command: "git diff-tree --numstat".to_owned(),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }));
    }
    parse_numstat_bytes(&output.stdout)
}

async fn read_single_commit_diff(
    git_dir: &Path,
    commit_oid: &Oid,
) -> Result<(String, bool), WebError> {
    let mut cmd = clean_git_command(git_dir);
    cmd.args([
        "show",
        "--format=",
        "--patch",
        "--root",
        "-m",
        "--first-parent",
        "--no-color",
        commit_oid.as_str(),
    ]);
    let (bytes, truncated) = run_git_bounded(cmd, MAX_DIFF_BYTES, "git show --patch").await?;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), truncated))
}

async fn compute_pr_diff(
    git_dir: &Path,
    store: &impl GitStore,
    patch: &PatchState,
) -> (Vec<NumstatFile>, Option<String>, bool, Option<String>) {
    let Ok(head_oid) = Oid::parse(&patch.head_commit) else {
        return (
            Vec::new(),
            None,
            false,
            Some("invalid PR head commit OID".to_owned()),
        );
    };
    if !store.object_exists(&head_oid).await.unwrap_or(false) {
        return (
            Vec::new(),
            None,
            false,
            Some(format!("head commit {head_oid} not present locally")),
        );
    }

    let is_zero_base = patch.base_commit.bytes().all(|b| b == b'0');
    if is_zero_base {
        let files = read_numstat_single_commit(git_dir, &head_oid)
            .await
            .unwrap_or_default();
        return match read_single_commit_diff(git_dir, &head_oid).await {
            Ok((diff, trunc)) => (files, Some(diff), trunc, None),
            Err(err) => (files, None, false, Some(err.message)),
        };
    }

    let Ok(base_oid) = Oid::parse(&patch.base_commit) else {
        return (
            Vec::new(),
            None,
            false,
            Some("invalid PR base commit OID".to_owned()),
        );
    };
    if !store.object_exists(&base_oid).await.unwrap_or(false) {
        return (
            Vec::new(),
            None,
            false,
            Some(format!("base commit {base_oid} not present locally")),
        );
    }

    let diff_base = store
        .merge_base(&base_oid, &head_oid)
        .await
        .ok()
        .flatten()
        .unwrap_or(base_oid);

    let summary = gitiverse_git::diff_summary(git_dir, &diff_base, &head_oid).await;
    let files = match summary {
        Ok(s) => s
            .files
            .into_iter()
            .map(|f| NumstatFile {
                path: f.path,
                additions: f.additions,
                deletions: f.deletions,
                binary: f.binary,
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    let mut cmd = clean_git_command(git_dir);
    cmd.args(["diff", "--no-color", diff_base.as_str(), head_oid.as_str()]);
    match run_git_bounded(cmd, MAX_DIFF_BYTES, "git diff").await {
        Ok((bytes, trunc)) => (
            files,
            Some(String::from_utf8_lossy(&bytes).into_owned()),
            trunc,
            None,
        ),
        Err(err) => (files, None, false, Some(err.message)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_origin_validation_allows_local_and_blocks_cross_site() {
        assert!(is_allowed_loopback_origin("http://127.0.0.1:9420"));
        assert!(is_allowed_loopback_origin("http://127.0.0.1"));
        assert!(is_allowed_loopback_origin("http://localhost:9420"));
        assert!(is_allowed_loopback_origin("https://localhost:8443"));
        assert!(is_allowed_loopback_origin("http://[::1]:9420"));
        assert!(is_allowed_loopback_origin("http://[::1]"));

        assert!(!is_allowed_loopback_origin("https://evil.example"));
        assert!(!is_allowed_loopback_origin("http://localhost.evil.example"));
        assert!(!is_allowed_loopback_origin("http://127.0.0.1@evil.example"));
        assert!(!is_allowed_loopback_origin("null"));
        assert!(!is_allowed_loopback_origin(""));
        assert!(!is_allowed_loopback_origin("javascript:alert(1)"));
        assert!(!is_allowed_loopback_origin("http://127.0.0.1:9420/path"));
    }

    #[test]
    fn path_and_rev_validation_rejects_traversal_and_flag_injection() {
        assert_eq!(validate_repo_rel_path("", true).unwrap(), "");
        assert!(validate_repo_rel_path("", false).is_err());
        assert_eq!(validate_repo_rel_path("src/", true).unwrap(), "src");
        assert!(validate_repo_rel_path("src/", false).is_err());
        assert_eq!(
            validate_repo_rel_path("crates/gitiverse-node/src/web.rs", false).unwrap(),
            "crates/gitiverse-node/src/web.rs"
        );
        assert!(validate_repo_rel_path("../etc/passwd", false).is_err());
        assert!(validate_repo_rel_path("a/../b", false).is_err());
        assert!(validate_repo_rel_path("/abs/path", false).is_err());
        assert!(validate_repo_rel_path("a\\b", false).is_err());
        assert!(validate_repo_rel_path("a//b", false).is_err());

        assert_eq!(validate_rev("refs/heads/main").unwrap(), "refs/heads/main");
        assert_eq!(validate_rev("feat/web-ui").unwrap(), "feat/web-ui");
        assert!(validate_rev("--upload-pack=evil").is_err());
        assert!(validate_rev("-n").is_err());
        assert!(validate_rev("main..other").is_err());
        assert!(validate_rev("main:file").is_err());
        assert!(validate_rev("HEAD~1").is_err());
    }
}
