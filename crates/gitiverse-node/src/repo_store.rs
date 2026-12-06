use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gitiverse_ci::attestation::NewCheckAttestation;
use gitiverse_ci::runner::run_and_attest;
use gitiverse_ci::{
    CheckAttestation, CheckStatus, CiSpec, ContainerSandbox, LocalProcessSandbox,
    MergeGateDecision, RunOutput, RunRequest, evaluate_merge_gate,
};
use gitiverse_cob::{
    CobError, Dag, DagOp, GovernanceAction, GovernanceState, IssueAction, IssueState, IssueStatus,
    OpId, PatchAction, PatchState, PatchStatus, load_dag_from_git, save_dag_to_git,
};
use gitiverse_core::{
    AccessContext, AccessDecision, ActorId, MergePolicy, RepoAction, RepoId, RepoManifest,
    RepoVisibility, SignedRefMap, SignedRefTracker, evaluate_access,
};
use gitiverse_git::{
    CliGitStore, GitError, GitObjectKind, GitStore, MergeCheckResult, Oid, RefUpdateSpec,
    build_pack, check_mergeable, is_ancestor, quarantine_ingest,
};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use wire_mesh_core::domain::revocation::RevocationCheck;
use wire_mesh_core::ports::{Clock, Identity, KeyValueStorage};
use wire_mesh_wire::decode_exact;
use wire_mesh_wire::identity::IdentityKey;
use wire_mesh_wire::tokens::CoseSign1;

use crate::config::CiConfig;
use crate::error::NodeError;

const MANIFEST_REF: &str = "refs/gitiverse/manifest";
const REPOS_DIR_NAME: &str = "repos";

/// Cached non-genesis metadata when a repo was first discovered via `RepoInfo` before its signed manifest arrived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedRepoInfo {
    pub repo_id: RepoId,
    pub name: String,
    pub description: String,
    pub visibility: RepoVisibility,
    pub founder: ActorId,
    pub merge_policy: MergePolicy,
    pub maintainers: Vec<ActorId>,
}

/// Resolved repository state combining genesis manifest (or cached info) and governance COB DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRepoState {
    pub repo_id: RepoId,
    pub name: String,
    pub description: String,
    pub visibility: RepoVisibility,
    pub founder: ActorId,
    pub maintainers: Vec<ActorId>,
    pub merge_policy: MergePolicy,
    pub has_verified_manifest: bool,
}

impl EffectiveRepoState {
    /// Returns deduplicated authorities (`founder` plus current maintainers).
    #[must_use]
    pub fn authorities(&self) -> Vec<ActorId> {
        let mut out = vec![self.founder];
        for m in &self.maintainers {
            if !out.contains(m) {
                out.push(*m);
            }
        }
        out
    }
}

/// Durable repository, Git object, signed-ref, COB DAG, and CI attestation manager.
pub struct RepoStore {
    data_dir: PathBuf,
    storage: Arc<dyn KeyValueStorage>,
    identity: Arc<dyn Identity>,
    clock: Arc<dyn Clock>,
    tracker: RwLock<SignedRefTracker>,
    cob_lock: AsyncMutex<()>,
    ref_lock: AsyncMutex<()>,
    peers_lock: AsyncMutex<()>,
}

impl RepoStore {
    /// Opens a [`RepoStore`] rooted at `data_dir`, reloading persisted signed-ref watermarks.
    pub async fn load(
        data_dir: PathBuf,
        storage: Arc<dyn KeyValueStorage>,
        identity: Arc<dyn Identity>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, NodeError> {
        std::fs::create_dir_all(data_dir.join(REPOS_DIR_NAME))?;
        let mut tracker = SignedRefTracker::new();
        let keys = storage.keys("repos/").await?;
        for key in keys {
            if key.contains("/sigrefs/")
                && key.ends_with(".cbor")
                && let Some(bytes) = storage.get(&key).await?
            {
                let sr: SignedRefMap = decode_exact(&bytes)?;
                let sr_repo_id = sr.repo_id;
                let _ = tracker
                    .verify_and_accept(&*identity, Some(&sr_repo_id), sr)
                    .await;
            }
        }
        Ok(Self {
            data_dir,
            storage,
            identity,
            clock,
            tracker: RwLock::new(tracker),
            cob_lock: AsyncMutex::new(()),
            ref_lock: AsyncMutex::new(()),
            peers_lock: AsyncMutex::new(()),
        })
    }

    #[must_use]
    pub fn git_dir(&self, repo_id: &RepoId) -> PathBuf {
        self.data_dir
            .join(REPOS_DIR_NAME)
            .join(repo_id.to_hex())
            .join("git")
    }

    #[must_use]
    pub fn git_store(&self, repo_id: &RepoId) -> CliGitStore {
        CliGitStore::new(self.git_dir(repo_id))
    }

    fn manifest_key(repo_id: &RepoId) -> String {
        format!("repos/{}/manifest.cbor", repo_id.to_hex())
    }

    fn peer_info_key(repo_id: &RepoId) -> String {
        format!("repos/{}/peer_info.json", repo_id.to_hex())
    }

    fn peers_key(repo_id: &RepoId) -> String {
        format!("repos/{}/peers.json", repo_id.to_hex())
    }

    /// Records a peer [`ActorId`] known to host or grant access for `repo_id`.
    pub async fn record_repo_peer(&self, repo_id: &RepoId, peer: ActorId) -> Result<(), NodeError> {
        let _guard = self.peers_lock.lock().await;
        let key = Self::peers_key(repo_id);
        let mut peers: Vec<ActorId> = match self.storage.get(&key).await? {
            Some(raw) => serde_json::from_slice(&raw)?,
            None => Vec::new(),
        };
        if !peers.contains(&peer) {
            peers.push(peer);
            let bytes = serde_json::to_vec(&peers)?;
            self.storage.set(&key, bytes).await?;
        }
        Ok(())
    }

    /// Returns recorded peer [`ActorId`]s associated with `repo_id` in insertion order.
    pub async fn list_repo_peers(&self, repo_id: &RepoId) -> Result<Vec<ActorId>, NodeError> {
        let _guard = self.peers_lock.lock().await;
        let Some(raw) = self.storage.get(&Self::peers_key(repo_id)).await? else {
            return Ok(Vec::new());
        };
        Ok(serde_json::from_slice(&raw)?)
    }

    fn sigref_key(repo_id: &RepoId, signer_hex: &str) -> String {
        format!("repos/{}/sigrefs/{signer_hex}.cbor", repo_id.to_hex())
    }

    fn check_key(repo_id: &RepoId, commit_oid: &str, job_name: &str, runner: &ActorId) -> String {
        format!(
            "repos/{}/checks/{commit_oid}/{job_name}/{}.cbor",
            repo_id.to_hex(),
            runner.to_hex()
        )
    }

    /// Creates a new local repository with a signed [`RepoManifest`] and initial governance COB DAG.
    pub async fn create_repo(
        &self,
        name: impl Into<String>,
        description: impl Into<String>,
        visibility: RepoVisibility,
        merge_policy: MergePolicy,
        maintainers: Vec<ActorId>,
    ) -> Result<EffectiveRepoState, NodeError> {
        let now = self.clock.now_unix_ms();
        let manifest = RepoManifest::new_signed(
            name,
            description,
            visibility,
            now,
            merge_policy.clone(),
            maintainers.clone(),
            &*self.identity,
        )
        .await?;
        let repo_id = manifest.repo_id();
        let store = CliGitStore::init_bare_at(self.git_dir(&repo_id)).await?;
        let manifest_bytes = manifest.encode_cbor();
        self.storage
            .set(&Self::manifest_key(&repo_id), manifest_bytes.clone())
            .await?;

        // Persist the genesis manifest inside the bare Git store as a ref so peers cloning Git refs can verify it directly.
        let blob_oid = store.write_blob(&manifest_bytes).await?;
        store
            .update_ref_cas(MANIFEST_REF, Some(&blob_oid), None)
            .await?;

        // Initialise governance COB DAG with founder + declared maintainers.
        let mut gov_dag = Dag::new();
        let init_op = DagOp::sign_new(
            repo_id,
            gitiverse_cob::governance::GOVERNANCE_KIND,
            vec![],
            1,
            now,
            GovernanceAction::Init {
                founder: manifest.founder,
                visibility,
                merge_policy,
            },
            &*self.identity,
        )
        .await?;
        let mut tip = gov_dag.insert_unchecked(init_op)?;
        let mut lamport = 2u64;
        for maintainer in &maintainers {
            if *maintainer == manifest.founder {
                continue;
            }
            let op = DagOp::sign_new(
                repo_id,
                gitiverse_cob::governance::GOVERNANCE_KIND,
                vec![tip],
                lamport,
                now,
                GovernanceAction::AddMaintainer(*maintainer),
                &*self.identity,
            )
            .await?;
            tip = gov_dag.insert_unchecked(op)?;
            lamport += 1;
        }
        save_dag_to_git(
            &store,
            gitiverse_cob::governance::GOVERNANCE_KIND,
            &repo_id.to_hex(),
            &gov_dag,
            None,
        )
        .await?;

        self.effective_state(&repo_id).await
    }

    /// Admits and persists a signed [`RepoManifest`], verifying signature and derived [`RepoId`].
    pub async fn admit_manifest(&self, manifest: RepoManifest) -> Result<RepoId, NodeError> {
        manifest.verify(&*self.identity).await?;
        let repo_id = manifest.repo_id();
        if !self.git_dir(&repo_id).exists() {
            CliGitStore::init_bare_at(self.git_dir(&repo_id)).await?;
        }
        let key = Self::manifest_key(&repo_id);
        if self.storage.get(&key).await?.is_none() {
            let bytes = manifest.encode_cbor();
            self.storage.set(&key, bytes.clone()).await?;
            let store = self.git_store(&repo_id);
            if store.resolve_ref(MANIFEST_REF).await?.is_none() {
                let blob_oid = store.write_blob(&bytes).await?;
                let _ = store
                    .update_ref_cas(MANIFEST_REF, Some(&blob_oid), None)
                    .await;
            }
        }
        Ok(repo_id)
    }

    /// Stores non-genesis `RepoInfo` cache when a repository is first contacted before its full manifest arrives.
    pub async fn cache_peer_info(&self, info: CachedRepoInfo) -> Result<(), NodeError> {
        if !self.git_dir(&info.repo_id).exists() {
            CliGitStore::init_bare_at(self.git_dir(&info.repo_id)).await?;
        }
        let bytes = serde_json::to_vec(&info)?;
        self.storage
            .set(&Self::peer_info_key(&info.repo_id), bytes)
            .await?;
        Ok(())
    }

    /// Loads and verifies the genesis [`RepoManifest`] if present locally.
    pub async fn load_manifest(&self, repo_id: &RepoId) -> Result<Option<RepoManifest>, NodeError> {
        if let Some(bytes) = self.storage.get(&Self::manifest_key(repo_id)).await? {
            let manifest: RepoManifest = decode_exact(&bytes)?;
            manifest.verify(&*self.identity).await?;
            if manifest.repo_id() != *repo_id {
                return Err(NodeError::Repo(gitiverse_core::RepoError::BadSignature));
            }
            return Ok(Some(manifest));
        }
        // Check if `refs/gitiverse/manifest` landed via a Git packfile fetch.
        let store = self.git_store(repo_id);
        if self.git_dir(repo_id).exists()
            && let Some(oid) = store.resolve_ref(MANIFEST_REF).await?
        {
            let obj = store.read_object(&oid).await?;
            if obj.kind == GitObjectKind::Blob {
                let manifest: RepoManifest = decode_exact(&obj.bytes)?;
                manifest.verify(&*self.identity).await?;
                if manifest.repo_id() == *repo_id {
                    self.storage
                        .set(&Self::manifest_key(repo_id), obj.bytes)
                        .await?;
                    return Ok(Some(manifest));
                }
            }
        }
        Ok(None)
    }

    /// Resolves effective governance state for `repo_id`, folding the governance COB DAG when present.
    pub async fn effective_state(&self, repo_id: &RepoId) -> Result<EffectiveRepoState, NodeError> {
        let manifest = self.load_manifest(repo_id).await?;
        let cached = match &manifest {
            Some(_) => None,
            None => match self.storage.get(&Self::peer_info_key(repo_id)).await? {
                Some(raw) => Some(serde_json::from_slice::<CachedRepoInfo>(&raw)?),
                None => None,
            },
        };

        let (name, description, base_vis, founder, base_policy, base_maintainers, has_verified) =
            if let Some(m) = manifest {
                (
                    m.name.clone(),
                    m.description.clone(),
                    m.visibility,
                    m.founder,
                    m.merge_policy.clone(),
                    m.authorities(),
                    true,
                )
            } else if let Some(c) = cached {
                let mut auths = vec![c.founder];
                for m in &c.maintainers {
                    if !auths.contains(m) {
                        auths.push(*m);
                    }
                }
                (
                    c.name,
                    c.description,
                    c.visibility,
                    c.founder,
                    c.merge_policy,
                    auths,
                    false,
                )
            } else {
                return Err(NodeError::RepoNotFound(repo_id.to_string()));
            };

        let store = self.git_store(repo_id);
        if let Some((_, gov_dag)) = load_dag_from_git::<GovernanceAction>(
            &store,
            gitiverse_cob::governance::GOVERNANCE_KIND,
            &repo_id.to_hex(),
            &*self.identity,
            Some(repo_id),
        )
        .await?
        {
            let gov = GovernanceState::from_dag(&gov_dag, Some(founder))?;
            return Ok(EffectiveRepoState {
                repo_id: *repo_id,
                name,
                description,
                visibility: gov.visibility,
                founder: gov.founder,
                maintainers: gov.maintainers.into_iter().collect(),
                merge_policy: gov.merge_policy,
                has_verified_manifest: has_verified,
            });
        }

        Ok(EffectiveRepoState {
            repo_id: *repo_id,
            name,
            description,
            visibility: base_vis,
            founder,
            maintainers: base_maintainers,
            merge_policy: base_policy,
            has_verified_manifest: has_verified,
        })
    }

    /// Lists all repositories held locally.
    pub async fn list_repos(&self) -> Result<Vec<EffectiveRepoState>, NodeError> {
        let mut ids = BTreeSet::new();
        for key in self.storage.keys("repos/").await? {
            if let Some(rest) = key.strip_prefix("repos/")
                && let Some((hex_id, _)) = rest.split_once('/')
                && let Ok(repo_id) = RepoId::from_hex(hex_id)
            {
                ids.insert(repo_id);
            }
        }
        let mut out = Vec::with_capacity(ids.len());
        for repo_id in ids {
            if let Ok(state) = self.effective_state(&repo_id).await {
                out.push(state);
            }
        }
        Ok(out)
    }

    /// Returns all Git refs (or filtered by `prefix`) in `(ref_name -> oid_hex)` map.
    pub async fn list_refs(
        &self,
        repo_id: &RepoId,
        prefix: Option<&str>,
    ) -> Result<BTreeMap<String, String>, NodeError> {
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let raw = store.list_refs(prefix).await?;
        Ok(raw
            .into_iter()
            .map(|(k, v)| (k, v.as_str().to_owned()))
            .collect())
    }

    /// Returns standard Git branch and tag refs (`refs/heads/*`, `refs/tags/*`) for `SignedRefMap` signing and pack snapshots.
    pub async fn list_git_branch_and_tag_refs(
        &self,
        repo_id: &RepoId,
    ) -> Result<BTreeMap<String, String>, NodeError> {
        let all = self.list_refs(repo_id, None).await?;
        Ok(all
            .into_iter()
            .filter(|(name, _)| name.starts_with("refs/heads/") || name.starts_with("refs/tags/"))
            .collect())
    }

    /// Returns client-facing Git refs including converged diverged collaborator branches (`refs/heads/*`, `refs/tags/*`, `refs/peers/*`) without affecting `SignedRefMap`.
    pub async fn list_git_remote_refs(
        &self,
        repo_id: &RepoId,
    ) -> Result<BTreeMap<String, String>, NodeError> {
        let all = self.list_refs(repo_id, None).await?;
        Ok(all
            .into_iter()
            .filter(|(name, _)| {
                name.starts_with("refs/heads/")
                    || name.starts_with("refs/tags/")
                    || name.starts_with("refs/peers/")
            })
            .collect())
    }

    /// Returns the best matching accepted [`SignedRefMap`] for `repo_id`, preferring snapshots that match current local `refs/heads/*` and `refs/tags/*`, then local signer snapshots, then highest `(seq, timestamp)`.
    pub async fn latest_signed_refs(
        &self,
        repo_id: &RepoId,
    ) -> Result<Option<SignedRefMap>, NodeError> {
        let current_refs = self
            .list_git_branch_and_tag_refs(repo_id)
            .await
            .unwrap_or_default();
        let own_device = *self.identity.device_id();
        type Rank = (bool, usize, bool, u64, u64);
        let prefix = format!("repos/{}/sigrefs/", repo_id.to_hex());
        let keys = self.storage.keys(&prefix).await?;
        let mut best: Option<(Rank, SignedRefMap)> = None;
        for key in keys {
            if let Some(raw) = self.storage.get(&key).await? {
                let map: SignedRefMap = decode_exact(&raw)?;
                let exact_match = map.refs == current_refs;
                let overlap = map
                    .refs
                    .iter()
                    .filter(|(k, v)| current_refs.get(*k) == Some(*v))
                    .count();
                let is_own = map.signer == own_device;
                let rank = (exact_match, overlap, is_own, map.seq, map.timestamp);
                if best.as_ref().is_none_or(|(best_rank, _)| rank > *best_rank) {
                    best = Some((rank, map));
                }
            }
        }
        Ok(best.map(|(_, map)| map))
    }

    /// Returns the accepted [`SignedRefMap`] previously stored for `(repo_id, signer)`, if any.
    pub async fn load_signed_refs_for(
        &self,
        repo_id: &RepoId,
        signer: &ActorId,
    ) -> Result<Option<SignedRefMap>, NodeError> {
        let Some(raw) = self
            .storage
            .get(&Self::sigref_key(repo_id, &signer.to_hex()))
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(decode_exact(&raw)?))
    }

    /// Signs and persists a fresh [`SignedRefMap`] snapshot for `repo_id` reflecting current `refs/heads/*` and `refs/tags/*`.
    pub async fn sign_current_refs(&self, repo_id: &RepoId) -> Result<SignedRefMap, NodeError> {
        self.sign_current_refs_with_token(repo_id, None).await
    }

    /// Signs and persists a fresh [`SignedRefMap`] snapshot for `repo_id`, optionally attaching an encoded COSE `writer_token`.
    pub async fn sign_current_refs_with_token(
        &self,
        repo_id: &RepoId,
        writer_token: Option<Vec<u8>>,
    ) -> Result<SignedRefMap, NodeError> {
        let refs = self.list_git_branch_and_tag_refs(repo_id).await?;
        let own_device = *self.identity.device_id();
        let highest_repo_seq = self.latest_signed_refs(repo_id).await?.map_or(0, |s| s.seq);
        let next_seq = {
            let tracker = self.tracker.read().await;
            tracker
                .last_seq(repo_id, &own_device)
                .unwrap_or(0)
                .max(highest_repo_seq)
                + 1
        };
        let signed = SignedRefMap::sign_with_token(
            *repo_id,
            refs,
            next_seq,
            self.clock.now_unix_ms(),
            writer_token,
            &*self.identity,
        )
        .await?;
        let bytes = wire_mesh_wire::to_vec(&signed);
        {
            let mut tracker = self.tracker.write().await;
            tracker
                .verify_and_accept(&*self.identity, Some(repo_id), signed.clone())
                .await?;
        }
        self.storage
            .set(
                &Self::sigref_key(repo_id, &ActorId(own_device).to_hex()),
                bytes,
            )
            .await?;
        Ok(signed)
    }

    /// Validates `signed_refs` (if required or provided), verifies packfile quarantine/fsck/connectivity, updates refs atomically, and advances monotonic ref watermark.
    pub async fn ingest_pack_and_refs(
        &self,
        repo_id: &RepoId,
        pack_bytes: &[u8],
        updates: &[RefUpdateSpec],
        signed_refs: Option<SignedRefMap>,
        expected_signer: Option<ActorId>,
    ) -> Result<(Vec<String>, Option<SignedRefMap>), NodeError> {
        let _guard = self.ref_lock.lock().await;
        let state = self.effective_state(repo_id).await?;

        let verified_sr = match signed_refs {
            Some(sr) => {
                if let Some(expected) = expected_signer
                    && ActorId(sr.signer) != expected
                    && !state.authorities().contains(&ActorId(sr.signer))
                {
                    return Err(NodeError::AccessDenied(
                        "signed-refs signer does not match authenticated caller or repo authority"
                            .to_owned(),
                    ));
                }
                for upd in updates {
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
                let last_seq = {
                    let tracker = self.tracker.read().await;
                    tracker.last_seq(repo_id, &sr.signer)
                };
                sr.verify_monotonic(&*self.identity, Some(repo_id), last_seq)
                    .await?;
                Some(sr)
            }
            None => {
                if state.merge_policy.require_signed_refs && !updates.is_empty() {
                    return Err(NodeError::AccessDenied(
                        "repository policy requires signed ref snapshots".to_owned(),
                    ));
                }
                None
            }
        };

        let git_dir = self.git_dir(repo_id);
        let updated = quarantine_ingest(&git_dir, pack_bytes, updates).await?;
        if let Some(ref sr) = verified_sr {
            {
                let mut tracker = self.tracker.write().await;
                tracker
                    .verify_and_accept(&*self.identity, Some(repo_id), sr.clone())
                    .await?;
            }
            let bytes = wire_mesh_wire::to_vec(sr);
            self.storage
                .set(
                    &Self::sigref_key(repo_id, &ActorId(sr.signer).to_hex()),
                    bytes,
                )
                .await?;
        }
        Ok((updated, verified_sr))
    }

    /// Ingests a local push (e.g. from `git-remote-gitiverse` on the owning node), returning updated ref names and newly signed refs.
    pub async fn push_local(
        &self,
        repo_id: &RepoId,
        pack_bytes: &[u8],
        updates: &[RefUpdateSpec],
    ) -> Result<(Vec<String>, SignedRefMap), NodeError> {
        self.push_local_with_token(repo_id, pack_bytes, updates, None)
            .await
    }

    /// Ingests a local push and attaches an optional COSE `writer_token` to the newly signed ref snapshot.
    pub async fn push_local_with_token(
        &self,
        repo_id: &RepoId,
        pack_bytes: &[u8],
        updates: &[RefUpdateSpec],
        writer_token: Option<Vec<u8>>,
    ) -> Result<(Vec<String>, SignedRefMap), NodeError> {
        let _guard = self.ref_lock.lock().await;
        let _ = self.effective_state(repo_id).await?;
        let git_dir = self.git_dir(repo_id);
        let updated = quarantine_ingest(&git_dir, pack_bytes, updates).await?;
        let signed = self
            .sign_current_refs_with_token(repo_id, writer_token)
            .await?;
        Ok((updated, signed))
    }

    /// Replays a replicated pack + `SignedRefMap` (from peer sync or `HubMailbox`) non-destructively into the local bare repo.
    pub async fn apply_replicated_refs(
        &self,
        repo_id: &RepoId,
        pack_bytes: &[u8],
        signed_refs: SignedRefMap,
        revocations: &dyn RevocationCheck,
    ) -> Result<bool, NodeError> {
        let _guard = self.ref_lock.lock().await;
        let state = self.effective_state(repo_id).await?;
        signed_refs.verify(&*self.identity, Some(repo_id)).await?;

        let signer_actor = ActorId(signed_refs.signer);
        let authorities = state.authorities();
        if !authorities.contains(&signer_actor) {
            let Some(ref raw_tok) = signed_refs.writer_token else {
                return Err(NodeError::AccessDenied(format!(
                    "signed-refs signer {signer_actor} is not an authority or authorised writer for {repo_id}"
                )));
            };
            let tok: CoseSign1 = decode_exact(raw_tok)?;
            let ctx = AccessContext {
                repo_id: *repo_id,
                visibility: state.visibility,
                authorities: &authorities,
                identity: &*self.identity,
                clock: &*self.clock,
                revocations,
            };
            if let AccessDecision::Deny(denial) =
                evaluate_access(&ctx, RepoAction::Write, Some(signer_actor), Some(&tok)).await
            {
                return Err(NodeError::AccessDenied(format!(
                    "signed-refs writer_token denied for {signer_actor} on {repo_id}: {denial:?}"
                )));
            }
        }

        let last_seq = {
            let tracker = self.tracker.read().await;
            tracker.last_seq(repo_id, &signed_refs.signer)
        };
        if last_seq.is_some_and(|s| signed_refs.seq <= s) {
            // Ensure any missing objects referenced by the pack still land cleanly if needed.
            if !pack_bytes.is_empty() {
                let store = self.git_store(repo_id);
                let mut missing = false;
                for oid_str in signed_refs.refs.values() {
                    let oid = Oid::parse(oid_str)?;
                    if !store.object_exists(&oid).await? {
                        missing = true;
                        break;
                    }
                }
                if missing {
                    let _ = quarantine_ingest(&self.git_dir(repo_id), pack_bytes, &[]).await?;
                }
            }
            return Ok(false);
        }

        let prev_signer_refs = self
            .load_signed_refs_for(repo_id, &signer_actor)
            .await
            .ok()
            .flatten()
            .map(|s| s.refs);

        let git_dir = self.git_dir(repo_id);
        if !pack_bytes.is_empty() {
            let _ = quarantine_ingest(&git_dir, pack_bytes, &[]).await?;
        }

        let store = self.git_store(repo_id);
        let current_refs = store.list_refs(None).await?;
        let mut updates = Vec::new();
        for (name, new_oid_str) in &signed_refs.refs {
            if !name.starts_with("refs/heads/") && !name.starts_with("refs/tags/") {
                continue;
            }
            let new_oid = Oid::parse(new_oid_str)?;
            match current_refs.get(name) {
                None => {
                    updates.push(RefUpdateSpec {
                        ref_name: name.clone(),
                        expected_old_oid: None,
                        new_oid: Some(new_oid),
                    });
                }
                Some(old_oid) if old_oid == &new_oid => {}
                Some(old_oid) if name.starts_with("refs/heads/") => {
                    if is_ancestor(&git_dir, old_oid, &new_oid)
                        .await
                        .unwrap_or(false)
                    {
                        updates.push(RefUpdateSpec {
                            ref_name: name.clone(),
                            expected_old_oid: Some(old_oid.clone()),
                            new_oid: Some(new_oid),
                        });
                    } else if is_ancestor(&git_dir, &new_oid, old_oid)
                        .await
                        .unwrap_or(false)
                    {
                        // Local tip is already ahead of this peer's snapshot; keep local branch intact.
                    } else if let Some(branch) = name.strip_prefix("refs/heads/") {
                        let peer_ref =
                            format!("refs/peers/{}/heads/{branch}", signer_actor.to_hex());
                        let expected_old_oid = current_refs.get(&peer_ref).cloned();
                        if expected_old_oid.as_ref() != Some(&new_oid) {
                            updates.push(RefUpdateSpec {
                                ref_name: peer_ref,
                                expected_old_oid,
                                new_oid: Some(new_oid),
                            });
                        }
                    }
                }
                Some(_) => {
                    // Never silently overwrite existing tags from another signer.
                }
            }
        }
        for (existing_name, existing_oid) in &current_refs {
            if (existing_name.starts_with("refs/heads/") || existing_name.starts_with("refs/tags/"))
                && !signed_refs.refs.contains_key(existing_name)
                && prev_signer_refs
                    .as_ref()
                    .and_then(|m| m.get(existing_name))
                    .is_some_and(|prev_oid| prev_oid == existing_oid.as_str())
            {
                updates.push(RefUpdateSpec {
                    ref_name: existing_name.clone(),
                    expected_old_oid: Some(existing_oid.clone()),
                    new_oid: None,
                });
            }
        }

        let bytes = wire_mesh_wire::to_vec(&signed_refs);
        {
            let mut tracker = self.tracker.write().await;
            tracker
                .verify_and_accept(&*self.identity, Some(repo_id), signed_refs)
                .await?;
        }
        self.storage
            .set(&Self::sigref_key(repo_id, &signer_actor.to_hex()), bytes)
            .await?;

        if !updates.is_empty() {
            quarantine_ingest(&git_dir, &[], &updates).await?;
        }
        Ok(true)
    }

    /// Builds a thin delta packfile for `wants` minus `haves`.
    pub async fn build_pack(
        &self,
        repo_id: &RepoId,
        wants: &[String],
        haves: &[String],
    ) -> Result<Vec<u8>, NodeError> {
        let _ = self.effective_state(repo_id).await?;
        let want_oids: Vec<Oid> = wants
            .iter()
            .map(|w| Oid::parse(w))
            .collect::<Result<_, _>>()?;
        let store = self.git_store(repo_id);
        let mut have_oids = Vec::new();
        for h in haves {
            let oid = Oid::parse(h)?;
            if store.object_exists(&oid).await? {
                have_oids.push(oid);
            }
        }
        if want_oids.is_empty() {
            return Ok(Vec::new());
        }
        Ok(build_pack(&self.git_dir(repo_id), &want_oids, &have_oids).await?)
    }

    /// Appends a signed governance operation (`SetVisibility`, `AddMaintainer`, `RemoveMaintainer`, `SetMergePolicy`).
    pub async fn apply_governance_action(
        &self,
        repo_id: &RepoId,
        action: GovernanceAction,
    ) -> Result<EffectiveRepoState, NodeError> {
        let _guard = self.cob_lock.lock().await;
        let state = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let obj_id = repo_id.to_hex();
        let loaded = load_dag_from_git::<GovernanceAction>(
            &store,
            gitiverse_cob::governance::GOVERNANCE_KIND,
            &obj_id,
            &*self.identity,
            Some(repo_id),
        )
        .await?;
        let (old_oid, mut dag) = match loaded {
            Some((oid, dag)) => (Some(oid), dag),
            None => {
                return Err(NodeError::InvalidInput(
                    "repository has no governance DAG".to_owned(),
                ));
            }
        };
        let tips = dag.tips();
        let lamport = dag.next_lamport(&tips);
        let op = DagOp::sign_new(
            *repo_id,
            gitiverse_cob::governance::GOVERNANCE_KIND,
            tips,
            lamport,
            self.clock.now_unix_ms(),
            action,
            &*self.identity,
        )
        .await?;
        dag.insert_verified(
            op,
            &*self.identity,
            Some(repo_id),
            Some(gitiverse_cob::governance::GOVERNANCE_KIND),
        )
        .await?;
        let _ = GovernanceState::from_dag(&dag, Some(state.founder))?;
        save_dag_to_git(
            &store,
            gitiverse_cob::governance::GOVERNANCE_KIND,
            &obj_id,
            &dag,
            old_oid.as_ref(),
        )
        .await?;
        self.effective_state(repo_id).await
    }

    /// Opens a new issue COB and returns its materialised state.
    pub async fn open_issue(
        &self,
        repo_id: &RepoId,
        title: String,
        body: String,
        labels: Vec<String>,
    ) -> Result<IssueState, NodeError> {
        let _guard = self.cob_lock.lock().await;
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let op = DagOp::sign_new(
            *repo_id,
            gitiverse_cob::issue::ISSUE_KIND,
            vec![],
            1,
            self.clock.now_unix_ms(),
            IssueAction::Open {
                title,
                body,
                labels,
            },
            &*self.identity,
        )
        .await?;
        let mut dag = Dag::new();
        let id = dag.insert_unchecked(op)?;
        let state = IssueState::from_dag(&dag)?;
        save_dag_to_git(
            &store,
            gitiverse_cob::issue::ISSUE_KIND,
            &id.to_hex(),
            &dag,
            None,
        )
        .await?;
        Ok(state)
    }

    /// Appends a follow-up [`IssueAction`] to an existing issue COB.
    pub async fn mutate_issue(
        &self,
        repo_id: &RepoId,
        issue_id: &OpId,
        action: IssueAction,
    ) -> Result<IssueState, NodeError> {
        let _guard = self.cob_lock.lock().await;
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let obj_hex = issue_id.to_hex();
        let Some((old_oid, mut dag)) = load_dag_from_git::<IssueAction>(
            &store,
            gitiverse_cob::issue::ISSUE_KIND,
            &obj_hex,
            &*self.identity,
            Some(repo_id),
        )
        .await?
        else {
            return Err(NodeError::NotFound(format!("issue {issue_id} not found")));
        };
        let tips = dag.tips();
        let lamport = dag.next_lamport(&tips);
        let op = DagOp::sign_new(
            *repo_id,
            gitiverse_cob::issue::ISSUE_KIND,
            tips,
            lamport,
            self.clock.now_unix_ms(),
            action,
            &*self.identity,
        )
        .await?;
        dag.insert_unchecked(op)?;
        let state = IssueState::from_dag(&dag)?;
        save_dag_to_git(
            &store,
            gitiverse_cob::issue::ISSUE_KIND,
            &obj_hex,
            &dag,
            Some(&old_oid),
        )
        .await?;
        Ok(state)
    }

    /// Sets issue status (`Open` or `Closed`).
    pub async fn set_issue_status(
        &self,
        repo_id: &RepoId,
        issue_id: &OpId,
        status: IssueStatus,
    ) -> Result<IssueState, NodeError> {
        self.mutate_issue(repo_id, issue_id, IssueAction::SetState(status))
            .await
    }

    pub async fn show_issue(
        &self,
        repo_id: &RepoId,
        issue_id: &OpId,
    ) -> Result<IssueState, NodeError> {
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let Some((_, dag)) = load_dag_from_git::<IssueAction>(
            &store,
            gitiverse_cob::issue::ISSUE_KIND,
            &issue_id.to_hex(),
            &*self.identity,
            Some(repo_id),
        )
        .await?
        else {
            return Err(NodeError::NotFound(format!("issue {issue_id} not found")));
        };
        Ok(IssueState::from_dag(&dag)?)
    }

    pub async fn list_issues(&self, repo_id: &RepoId) -> Result<Vec<IssueState>, NodeError> {
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let prefix = format!("refs/cobs/{}/", gitiverse_cob::issue::ISSUE_KIND);
        let refs = store.list_refs(Some(&prefix)).await?;
        let mut out = Vec::new();
        for ref_name in refs.keys() {
            if let Some(id_hex) = ref_name.strip_prefix(&prefix)
                && let Ok(op_id) = OpId::from_hex(id_hex)
                && let Some((_, dag)) = load_dag_from_git::<IssueAction>(
                    &store,
                    gitiverse_cob::issue::ISSUE_KIND,
                    &op_id.to_hex(),
                    &*self.identity,
                    Some(repo_id),
                )
                .await?
            {
                out.push(IssueState::from_dag(&dag)?);
            }
        }
        Ok(out)
    }

    /// Proposes a new patch / PR COB and returns its materialised state.
    pub async fn propose_pr(
        &self,
        repo_id: &RepoId,
        title: String,
        description: String,
        base_ref: String,
        base_commit: String,
        head_commit: String,
    ) -> Result<PatchState, NodeError> {
        let _guard = self.cob_lock.lock().await;
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let op = DagOp::sign_new(
            *repo_id,
            gitiverse_cob::patch::PATCH_KIND,
            vec![],
            1,
            self.clock.now_unix_ms(),
            PatchAction::Propose {
                title,
                description,
                base_ref,
                base_commit,
                head_commit,
            },
            &*self.identity,
        )
        .await?;
        let mut dag = Dag::new();
        let id = dag.insert_unchecked(op)?;
        let state = PatchState::from_dag(&dag)?;
        save_dag_to_git(
            &store,
            gitiverse_cob::patch::PATCH_KIND,
            &id.to_hex(),
            &dag,
            None,
        )
        .await?;
        Ok(state)
    }

    /// Appends a [`PatchAction`] to an existing PR COB.
    pub async fn mutate_pr(
        &self,
        repo_id: &RepoId,
        pr_id: &OpId,
        action: PatchAction,
    ) -> Result<PatchState, NodeError> {
        let _guard = self.cob_lock.lock().await;
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let obj_hex = pr_id.to_hex();
        let Some((old_oid, mut dag)) = load_dag_from_git::<PatchAction>(
            &store,
            gitiverse_cob::patch::PATCH_KIND,
            &obj_hex,
            &*self.identity,
            Some(repo_id),
        )
        .await?
        else {
            return Err(NodeError::NotFound(format!("PR {pr_id} not found")));
        };
        let tips = dag.tips();
        let lamport = dag.next_lamport(&tips);
        let op = DagOp::sign_new(
            *repo_id,
            gitiverse_cob::patch::PATCH_KIND,
            tips,
            lamport,
            self.clock.now_unix_ms(),
            action,
            &*self.identity,
        )
        .await?;
        dag.insert_unchecked(op)?;
        let state = PatchState::from_dag(&dag)?;
        save_dag_to_git(
            &store,
            gitiverse_cob::patch::PATCH_KIND,
            &obj_hex,
            &dag,
            Some(&old_oid),
        )
        .await?;
        Ok(state)
    }

    pub async fn show_pr(&self, repo_id: &RepoId, pr_id: &OpId) -> Result<PatchState, NodeError> {
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let Some((_, dag)) = load_dag_from_git::<PatchAction>(
            &store,
            gitiverse_cob::patch::PATCH_KIND,
            &pr_id.to_hex(),
            &*self.identity,
            Some(repo_id),
        )
        .await?
        else {
            return Err(NodeError::NotFound(format!("PR {pr_id} not found")));
        };
        Ok(PatchState::from_dag(&dag)?)
    }

    pub async fn list_prs(&self, repo_id: &RepoId) -> Result<Vec<PatchState>, NodeError> {
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let prefix = format!("refs/cobs/{}/", gitiverse_cob::patch::PATCH_KIND);
        let refs = store.list_refs(Some(&prefix)).await?;
        let mut out = Vec::new();
        for ref_name in refs.keys() {
            if let Some(id_hex) = ref_name.strip_prefix(&prefix)
                && let Ok(op_id) = OpId::from_hex(id_hex)
                && let Some((_, dag)) = load_dag_from_git::<PatchAction>(
                    &store,
                    gitiverse_cob::patch::PATCH_KIND,
                    &op_id.to_hex(),
                    &*self.identity,
                    Some(repo_id),
                )
                .await?
            {
                out.push(PatchState::from_dag(&dag)?);
            }
        }
        Ok(out)
    }

    /// Evaluates review quorum, required CI check attestations, and Git mergeability, then merges the PR and records `PatchAction::Merge`.
    pub async fn merge_pr(
        &self,
        repo_id: &RepoId,
        pr_id: &OpId,
        ci_config: &CiConfig,
    ) -> Result<PatchState, NodeError> {
        let _cob_guard = self.cob_lock.lock().await;
        let _ref_guard = self.ref_lock.lock().await;
        let repo_state = self.effective_state(repo_id).await?;
        let local_actor = ActorId(*self.identity.device_id());
        let authorities = repo_state.authorities();
        if !authorities.contains(&local_actor) {
            return Err(NodeError::AccessDenied(format!(
                "actor {local_actor} is not a maintainer of {repo_id}"
            )));
        }

        let store = self.git_store(repo_id);
        let obj_hex = pr_id.to_hex();
        let Some((old_cob_oid, mut dag)) = load_dag_from_git::<PatchAction>(
            &store,
            gitiverse_cob::patch::PATCH_KIND,
            &obj_hex,
            &*self.identity,
            Some(repo_id),
        )
        .await?
        else {
            return Err(NodeError::NotFound(format!("PR {pr_id} not found")));
        };
        let patch = PatchState::from_dag(&dag)?;
        if patch.status != PatchStatus::Open {
            return Err(NodeError::MergeBlocked(format!("PR {pr_id} is not open")));
        }
        if !patch.meets_quorum(repo_state.merge_policy.quorum, &authorities) {
            return Err(NodeError::MergeBlocked(format!(
                "maintainer quorum {} not met (approvals: {}, blocking: {})",
                repo_state.merge_policy.quorum,
                patch.maintainer_approvals(&authorities).len(),
                patch.has_blocking_changes(&authorities)
            )));
        }

        // Enforce required CI checks using verified attestations from trusted runners + authorities.
        let mut trusted = ci_config.trusted_runner_set(local_actor);
        for auth in &authorities {
            trusted.insert(*auth);
        }
        let attestations = self.list_attestations(repo_id, &patch.head_commit).await?;
        let gate = evaluate_merge_gate(
            &repo_state.merge_policy,
            repo_id,
            &patch.head_commit,
            &attestations,
            &trusted,
            &*self.identity,
        )
        .await;
        if let MergeGateDecision::Blocked {
            missing,
            pending,
            failed,
            rejected_attestations,
        } = gate
        {
            return Err(NodeError::MergeBlocked(format!(
                "required checks blocked merge (missing={missing:?}, pending={pending:?}, failed={failed:?}, rejected={rejected_attestations})"
            )));
        }

        let head_oid = Oid::parse(&patch.head_commit)?;
        if !store.object_exists(&head_oid).await? {
            return Err(NodeError::NotFound(format!(
                "head commit {head_oid} does not exist in local Git object store"
            )));
        }

        let git_dir = self.git_dir(repo_id);
        let existing_base = store.resolve_ref(&patch.base_ref).await?;
        let merge_oid = match existing_base {
            None => {
                store
                    .update_ref_cas(&patch.base_ref, Some(&head_oid), None)
                    .await?;
                head_oid
            }
            Some(ref base_oid) if base_oid == &head_oid => head_oid,
            Some(ref base_oid) => {
                if is_ancestor(&git_dir, base_oid, &head_oid).await? {
                    store
                        .update_ref_cas(&patch.base_ref, Some(&head_oid), Some(base_oid))
                        .await?;
                    head_oid
                } else {
                    match check_mergeable(&git_dir, base_oid, &head_oid).await? {
                        MergeCheckResult::Clean { tree_oid } => {
                            let commit_oid = create_merge_commit_in_bare(
                                &git_dir,
                                &tree_oid,
                                &[base_oid, &head_oid],
                                &format!("Merge PR {pr_id}: {}", patch.title),
                                &local_actor,
                            )
                            .await?;
                            store
                                .update_ref_cas(&patch.base_ref, Some(&commit_oid), Some(base_oid))
                                .await?;
                            commit_oid
                        }
                        MergeCheckResult::Conflicts { files, details } => {
                            return Err(NodeError::MergeBlocked(format!(
                                "merge conflicts in {files:?}: {details}"
                            )));
                        }
                    }
                }
            }
        };

        let _ = self.sign_current_refs(repo_id).await?;

        let tips = dag.tips();
        let lamport = dag.next_lamport(&tips);
        let merge_op = DagOp::sign_new(
            *repo_id,
            gitiverse_cob::patch::PATCH_KIND,
            tips,
            lamport,
            self.clock.now_unix_ms(),
            PatchAction::Merge {
                merge_commit: merge_oid.as_str().to_owned(),
                merged_by: local_actor,
            },
            &*self.identity,
        )
        .await?;
        dag.insert_unchecked(merge_op)?;
        let merged_state = PatchState::from_dag(&dag)?;
        save_dag_to_git(
            &store,
            gitiverse_cob::patch::PATCH_KIND,
            &obj_hex,
            &dag,
            Some(&old_cob_oid),
        )
        .await?;
        Ok(merged_state)
    }

    /// Exports COB ops and current tips for `(kind, object_id)` so peers can sync via `CobSync`.
    pub async fn export_cob_ops(
        &self,
        repo_id: &RepoId,
        kind: &str,
        object_id: Option<&str>,
        have_tips: &[String],
    ) -> Result<(Vec<Vec<u8>>, Vec<String>), NodeError> {
        let _ = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);
        let object_ids = match object_id {
            Some(id) => vec![id.to_owned()],
            None => self.list_cob_object_ids(repo_id, kind).await?,
        };
        let have_set: BTreeSet<&str> = have_tips.iter().map(String::as_str).collect();
        let mut ops_bytes = Vec::new();
        let mut all_tips = Vec::new();

        for obj in object_ids {
            match kind {
                gitiverse_cob::governance::GOVERNANCE_KIND => {
                    if let Some((_, dag)) = load_dag_from_git::<GovernanceAction>(
                        &store,
                        kind,
                        &obj,
                        &*self.identity,
                        Some(repo_id),
                    )
                    .await?
                    {
                        collect_missing_ops(&dag, &have_set, &mut ops_bytes, &mut all_tips)?;
                    }
                }
                gitiverse_cob::issue::ISSUE_KIND => {
                    if let Some((_, dag)) = load_dag_from_git::<IssueAction>(
                        &store,
                        kind,
                        &obj,
                        &*self.identity,
                        Some(repo_id),
                    )
                    .await?
                    {
                        collect_missing_ops(&dag, &have_set, &mut ops_bytes, &mut all_tips)?;
                    }
                }
                gitiverse_cob::patch::PATCH_KIND => {
                    if let Some((_, dag)) = load_dag_from_git::<PatchAction>(
                        &store,
                        kind,
                        &obj,
                        &*self.identity,
                        Some(repo_id),
                    )
                    .await?
                    {
                        collect_missing_ops(&dag, &have_set, &mut ops_bytes, &mut all_tips)?;
                    }
                }
                other => {
                    return Err(NodeError::InvalidInput(format!(
                        "unsupported COB kind {other:?}"
                    )));
                }
            }
        }
        Ok((ops_bytes, all_tips))
    }

    /// Lists all COB `object_id` strings for `(repo_id, kind)`.
    pub async fn list_cob_object_ids(
        &self,
        repo_id: &RepoId,
        kind: &str,
    ) -> Result<Vec<String>, NodeError> {
        let store = self.git_store(repo_id);
        let prefix = format!("refs/cobs/{kind}/");
        let refs = store.list_refs(Some(&prefix)).await?;
        Ok(refs
            .keys()
            .filter_map(|name| name.strip_prefix(&prefix).map(str::to_owned))
            .collect())
    }

    async fn collect_cob_author_keys(
        &self,
        repo_id: &RepoId,
    ) -> Result<BTreeMap<ActorId, IdentityKey>, NodeError> {
        let mut out = BTreeMap::new();
        if !self.git_dir(repo_id).exists() {
            return Ok(out);
        }
        let store = self.git_store(repo_id);
        collect_kind_author_keys::<GovernanceAction>(
            &store,
            gitiverse_cob::governance::GOVERNANCE_KIND,
            &*self.identity,
            repo_id,
            &mut out,
        )
        .await;
        collect_kind_author_keys::<IssueAction>(
            &store,
            gitiverse_cob::issue::ISSUE_KIND,
            &*self.identity,
            repo_id,
            &mut out,
        )
        .await;
        collect_kind_author_keys::<PatchAction>(
            &store,
            gitiverse_cob::patch::PATCH_KIND,
            &*self.identity,
            repo_id,
            &mut out,
        )
        .await;
        Ok(out)
    }

    /// Returns verified unique COB operation authors across `governance`, `issue`, and `patch` DAGs for `repo_id`.
    pub async fn list_cob_authors(&self, repo_id: &RepoId) -> Result<Vec<ActorId>, NodeError> {
        let keys = self.collect_cob_author_keys(repo_id).await?;
        Ok(keys.into_keys().collect())
    }

    /// Returns the verified public `IdentityKey` for `actor` from any COB operation authored in `repo_id`.
    pub async fn find_cob_author_key(
        &self,
        repo_id: &RepoId,
        actor: &ActorId,
    ) -> Result<Option<IdentityKey>, NodeError> {
        let keys = self.collect_cob_author_keys(repo_id).await?;
        Ok(keys.get(actor).cloned())
    }

    /// Verifies and merges incoming COB operations (`ops_bytes`) into local DAG(s) for `(repo_id, kind)`.
    pub async fn merge_cob_ops(
        &self,
        repo_id: &RepoId,
        kind: &str,
        object_id: Option<&str>,
        ops_bytes: &[Vec<u8>],
    ) -> Result<Vec<String>, NodeError> {
        if ops_bytes.is_empty() {
            return Ok(Vec::new());
        }
        let _guard = self.cob_lock.lock().await;
        let state = self.effective_state(repo_id).await?;
        let store = self.git_store(repo_id);

        match kind {
            gitiverse_cob::governance::GOVERNANCE_KIND => {
                let obj = object_id
                    .map(str::to_owned)
                    .unwrap_or_else(|| repo_id.to_hex());
                let existing = load_dag_from_git::<GovernanceAction>(
                    &store,
                    kind,
                    &obj,
                    &*self.identity,
                    Some(repo_id),
                )
                .await?;
                let (old_oid, mut dag) = match existing {
                    Some((oid, dag)) => (Some(oid), dag),
                    None => (None, Dag::new()),
                };
                for raw in ops_bytes {
                    let op: DagOp<GovernanceAction> = serde_json::from_slice(raw)?;
                    dag.insert_verified(op, &*self.identity, Some(repo_id), Some(kind))
                        .await?;
                }
                let _ = GovernanceState::from_dag(&dag, Some(state.founder))?;
                save_dag_to_git(&store, kind, &obj, &dag, old_oid.as_ref()).await?;
                Ok(dag.tips().into_iter().map(|t| t.to_hex()).collect())
            }
            gitiverse_cob::issue::ISSUE_KIND => {
                let mut ops = Vec::with_capacity(ops_bytes.len());
                for raw in ops_bytes {
                    let op: DagOp<IssueAction> = serde_json::from_slice(raw)?;
                    let op_id = op
                        .verify(&*self.identity, Some(repo_id), Some(kind))
                        .await?;
                    ops.push((op_id, op));
                }
                merge_typed_cob_ops(
                    &store,
                    repo_id,
                    kind,
                    object_id,
                    ops,
                    &*self.identity,
                    |dag| {
                        IssueState::from_dag(dag)?;
                        Ok(())
                    },
                )
                .await
            }
            gitiverse_cob::patch::PATCH_KIND => {
                let mut ops = Vec::with_capacity(ops_bytes.len());
                for raw in ops_bytes {
                    let op: DagOp<PatchAction> = serde_json::from_slice(raw)?;
                    let op_id = op
                        .verify(&*self.identity, Some(repo_id), Some(kind))
                        .await?;
                    ops.push((op_id, op));
                }
                merge_typed_cob_ops(
                    &store,
                    repo_id,
                    kind,
                    object_id,
                    ops,
                    &*self.identity,
                    |dag| {
                        PatchState::from_dag(dag)?;
                        Ok(())
                    },
                )
                .await
            }
            other => Err(NodeError::InvalidInput(format!(
                "unsupported COB kind {other:?}"
            ))),
        }
    }

    /// Verifies and persists a signed CI [`CheckAttestation`].
    pub async fn admit_attestation(&self, att: CheckAttestation) -> Result<(), NodeError> {
        let _ = self.effective_state(&att.repo_id).await?;
        att.verify(&*self.identity).await?;
        let key = Self::check_key(&att.repo_id, &att.commit_oid, &att.job_name, &att.runner_id);
        self.storage.set(&key, att.encode_cbor()).await?;
        Ok(())
    }

    /// Lists all persisted, verified [`CheckAttestation`]s for `(repo_id, commit_oid)`.
    pub async fn list_attestations(
        &self,
        repo_id: &RepoId,
        commit_oid: &str,
    ) -> Result<Vec<CheckAttestation>, NodeError> {
        let _ = Oid::parse(commit_oid)?;
        let prefix = format!("repos/{}/checks/{commit_oid}/", repo_id.to_hex());
        let keys = self.storage.keys(&prefix).await?;
        let mut out = Vec::new();
        for key in keys {
            if let Some(raw) = self.storage.get(&key).await? {
                let att = CheckAttestation::decode_cbor(&raw)?;
                if att.verify(&*self.identity).await.is_ok() {
                    out.push(att);
                }
            }
        }
        Ok(out)
    }

    /// Lists all persisted, verified [`CheckAttestation`]s across every commit and job for `repo_id`.
    pub async fn list_all_attestations(
        &self,
        repo_id: &RepoId,
    ) -> Result<Vec<CheckAttestation>, NodeError> {
        let _ = self.effective_state(repo_id).await?;
        let prefix = format!("repos/{}/checks/", repo_id.to_hex());
        let keys = self.storage.keys(&prefix).await?;
        let mut out = Vec::new();
        for key in keys {
            if let Some(raw) = self.storage.get(&key).await?
                && let Ok(att) = CheckAttestation::decode_cbor(&raw)
                && att.verify(&*self.identity).await.is_ok()
            {
                out.push(att);
            }
        }
        out.sort_by(|a, b| {
            b.finished_at
                .cmp(&a.finished_at)
                .then_with(|| a.commit_oid.cmp(&b.commit_oid))
                .then_with(|| a.job_name.cmp(&b.job_name))
        });
        Ok(out)
    }

    /// Mints and stores a signed [`CheckAttestation`] under this node's identity.
    pub async fn attest_check(
        &self,
        repo_id: RepoId,
        commit_oid: String,
        job_name: String,
        status: CheckStatus,
        spec_digest: [u8; 32],
        log_digest: [u8; 32],
    ) -> Result<CheckAttestation, NodeError> {
        let att = CheckAttestation::sign_new(
            NewCheckAttestation {
                repo_id,
                commit_oid,
                job_name,
                spec_digest,
                status,
                log_digest,
                finished_at: self.clock.now_unix_ms(),
            },
            &*self.identity,
        )
        .await?;
        self.admit_attestation(att.clone()).await?;
        Ok(att)
    }

    /// Checks out `commit_oid` into a clean temporary directory, parses `.gitiverse/ci.{yml,yaml,toml}`, runs every job in the configured sandbox, and stores signed [`CheckAttestation`]s.
    pub async fn run_ci_for_commit(
        &self,
        repo_id: &RepoId,
        commit_oid: &str,
        ci_config: &CiConfig,
        explicit_signer: Option<ActorId>,
    ) -> Result<Vec<(String, RunOutput, CheckAttestation)>, NodeError> {
        if !ci_config.enabled {
            return Err(NodeError::AccessDenied(
                "CI execution is disabled on this node".to_owned(),
            ));
        }
        let state = self.effective_state(repo_id).await?;
        let oid = Oid::parse(commit_oid)?;
        let store = self.git_store(repo_id);
        if !store.object_exists(&oid).await? {
            return Err(NodeError::NotFound(format!(
                "commit {commit_oid} not found in repository {repo_id}"
            )));
        }

        let workspace = tempfile::tempdir()?;
        checkout_commit_to_dir(&self.git_dir(repo_id), &oid, workspace.path()).await?;

        let spec_candidates = [
            workspace.path().join(".gitiverse").join("ci.yml"),
            workspace.path().join(".gitiverse").join("ci.yaml"),
            workspace.path().join(".gitiverse").join("ci.toml"),
        ];
        let Some(spec_path) = spec_candidates.into_iter().find(|p| p.is_file()) else {
            return Err(NodeError::NotFound(
                "no .gitiverse/ci.yml, ci.yaml, or ci.toml found in commit".to_owned(),
            ));
        };
        let spec_raw = std::fs::read_to_string(&spec_path)?;
        let spec = CiSpec::from_path(&spec_path, &spec_raw)?;
        let spec_digest = spec.digest()?;

        let signer = if let Some(s) = explicit_signer {
            s
        } else if let Some(sr) = self.latest_signed_refs(repo_id).await? {
            ActorId(sr.signer)
        } else {
            state.founder
        };

        let local_runner = LocalProcessSandbox::new(ci_config.to_allowlist());
        let container_runner = ContainerSandbox::default();
        let mut results = Vec::new();

        for (job_name, job) in spec.jobs {
            let req = RunRequest {
                repo_id: *repo_id,
                signer,
                commit_oid: commit_oid.to_owned(),
                job_name: job_name.clone(),
                spec_digest,
                job: job.clone(),
                workspace_dir: workspace.path().to_path_buf(),
            };
            let (output, att) = if job.allow_local_process && ci_config.allow_local_process {
                run_and_attest(&local_runner, &req, &*self.identity, &*self.clock).await?
            } else if ci_config.container_fallback
                || (job.image.is_some() && !job.allow_local_process)
            {
                run_and_attest(&container_runner, &req, &*self.identity, &*self.clock).await?
            } else {
                // Invoke LocalProcessSandbox so its opt-in/allowlist denial surfaces explicitly.
                run_and_attest(&local_runner, &req, &*self.identity, &*self.clock).await?
            };
            self.admit_attestation(att.clone()).await?;
            results.push((job_name, output, att));
        }

        Ok(results)
    }
}

fn collect_missing_ops<T: Serialize>(
    dag: &Dag<T>,
    have_tips: &BTreeSet<&str>,
    ops_bytes: &mut Vec<Vec<u8>>,
    all_tips: &mut Vec<String>,
) -> Result<(), NodeError> {
    let tips: Vec<String> = dag.tips().into_iter().map(|t| t.to_hex()).collect();
    let already_at_tips = !tips.is_empty() && tips.iter().all(|t| have_tips.contains(t.as_str()));
    all_tips.extend(tips);
    if already_at_tips {
        return Ok(());
    }
    for (_, op) in dag.topological_order()? {
        ops_bytes.push(gitiverse_git::canonical::canonical_json_bytes(op)?);
    }
    Ok(())
}

async fn merge_typed_cob_ops<T, F>(
    store: &CliGitStore,
    repo_id: &RepoId,
    kind: &str,
    explicit_object_id: Option<&str>,
    ops: Vec<(OpId, DagOp<T>)>,
    identity: &dyn Identity,
    validate_fold: F,
) -> Result<Vec<String>, NodeError>
where
    T: Serialize + for<'de> Deserialize<'de>,
    F: Fn(&Dag<T>) -> Result<(), CobError>,
{
    let mut existing_dags: BTreeMap<String, (Option<Oid>, Dag<T>)> = BTreeMap::new();
    let mut op_to_object: BTreeMap<OpId, String> = BTreeMap::new();

    // Load candidate existing DAGs so non-root ops attach to the right object.
    let prefix = format!("refs/cobs/{kind}/");
    let refs = store.list_refs(Some(&prefix)).await?;
    for ref_name in refs.keys() {
        if let Some(obj_id) = ref_name.strip_prefix(&prefix) {
            if let Some(target) = explicit_object_id
                && obj_id != target
            {
                continue;
            }
            if let Some((oid, dag)) =
                load_dag_from_git::<T>(store, kind, obj_id, identity, Some(repo_id)).await?
            {
                for existing_op_id in dag.ops().keys() {
                    op_to_object.insert(*existing_op_id, obj_id.to_owned());
                }
                existing_dags.insert(obj_id.to_owned(), (Some(oid), dag));
            }
        }
    }

    // First register roots (`parents.is_empty()`), whose own OpId names the COB object.
    let mut remaining = Vec::new();
    for (op_id, op) in ops {
        if op.parents.is_empty() {
            let obj_id = explicit_object_id
                .map(str::to_owned)
                .unwrap_or_else(|| op_id.to_hex());
            op_to_object.insert(op_id, obj_id.clone());
            let entry = existing_dags
                .entry(obj_id)
                .or_insert_with(|| (None, Dag::new()));
            entry.1.insert_unchecked(op)?;
        } else {
            remaining.push((op_id, op));
        }
    }

    // Iteratively attach child ops as their parents enter `op_to_object`.
    let mut pending = remaining;
    while !pending.is_empty() {
        let mut next_round = Vec::new();
        let mut progressed = false;
        for (op_id, op) in pending {
            let target_obj = explicit_object_id
                .map(str::to_owned)
                .or_else(|| op.parents.iter().find_map(|p| op_to_object.get(p).cloned()));
            if let Some(obj_id) = target_obj {
                op_to_object.insert(op_id, obj_id.clone());
                let entry = existing_dags
                    .entry(obj_id)
                    .or_insert_with(|| (None, Dag::new()));
                entry.1.insert_unchecked(op)?;
                progressed = true;
            } else {
                next_round.push((op_id, op));
            }
        }
        if !progressed {
            return Err(NodeError::Cob(CobError::InvalidOp(
                "cannot resolve target COB object for detached child operations".to_owned(),
            )));
        }
        pending = next_round;
    }

    let mut all_tips = Vec::new();
    for (obj_id, (old_oid, dag)) in existing_dags {
        validate_fold(&dag)?;
        save_dag_to_git(store, kind, &obj_id, &dag, old_oid.as_ref()).await?;
        for tip in dag.tips() {
            all_tips.push(tip.to_hex());
        }
    }
    Ok(all_tips)
}

async fn collect_kind_author_keys<T>(
    store: &CliGitStore,
    kind: &str,
    identity: &dyn Identity,
    repo_id: &RepoId,
    out: &mut BTreeMap<ActorId, IdentityKey>,
) where
    T: Serialize + for<'de> Deserialize<'de>,
{
    let prefix = format!("refs/cobs/{kind}/");
    let Ok(refs) = store.list_refs(Some(&prefix)).await else {
        return;
    };
    for ref_name in refs.keys() {
        let Some(obj_id) = ref_name.strip_prefix(&prefix) else {
            continue;
        };
        if let Ok(Some((_, dag))) =
            load_dag_from_git::<T>(store, kind, obj_id, identity, Some(repo_id)).await
        {
            for op in dag.ops().values() {
                out.entry(op.author)
                    .or_insert_with(|| op.author_key.clone());
            }
        }
    }
}

async fn create_merge_commit_in_bare(
    bare_dir: &Path,
    tree_oid: &Oid,
    parents: &[&Oid],
    message: &str,
    author: &ActorId,
) -> Result<Oid, NodeError> {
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
    let email = format!("{author}@gitiverse.local");
    cmd.arg("-C")
        .arg(bare_dir)
        .arg("commit-tree")
        .arg(tree_oid.as_str());
    for parent in parents {
        cmd.arg("-p").arg(parent.as_str());
    }
    cmd.arg("-m")
        .arg(message)
        .env("GIT_AUTHOR_NAME", author.to_hex())
        .env("GIT_AUTHOR_EMAIL", &email)
        .env("GIT_COMMITTER_NAME", author.to_hex())
        .env("GIT_COMMITTER_EMAIL", &email);

    let output = cmd.output().await?;
    if !output.status.success() {
        return Err(NodeError::Git(GitError::CommandFailed {
            command: "git commit-tree".to_owned(),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }));
    }
    Ok(Oid::parse(&String::from_utf8_lossy(&output.stdout))?)
}

async fn checkout_commit_to_dir(
    bare_dir: &Path,
    commit_oid: &Oid,
    dest_dir: &Path,
) -> Result<(), NodeError> {
    let mut clone_cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
    ] {
        clone_cmd.env_remove(var);
    }
    let clone_out = clone_cmd
        .arg("clone")
        .arg("--quiet")
        .arg("--no-checkout")
        .arg(bare_dir)
        .arg(dest_dir)
        .output()
        .await?;
    if !clone_out.status.success() {
        return Err(NodeError::Git(GitError::CommandFailed {
            command: "git clone --no-checkout".to_owned(),
            status: clone_out.status.code(),
            stderr: String::from_utf8_lossy(&clone_out.stderr).into_owned(),
        }));
    }

    let mut checkout_cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
    ] {
        checkout_cmd.env_remove(var);
    }
    let checkout_out = checkout_cmd
        .arg("-C")
        .arg(dest_dir)
        .arg("checkout")
        .arg("--quiet")
        .arg("--force")
        .arg(commit_oid.as_str())
        .output()
        .await?;
    if !checkout_out.status.success() {
        return Err(NodeError::Git(GitError::CommandFailed {
            command: "git checkout".to_owned(),
            status: checkout_out.status.code(),
            stderr: String::from_utf8_lossy(&checkout_out.stderr).into_owned(),
        }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{load_revocation_store, open_fs_storage};
    use wire_mesh_core::adapters::{NodeIdentity, SystemClock};

    fn run_git_sync(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[tokio::test]
    async fn ingest_pack_and_refs_cas_failure_does_not_poison_signed_ref_tracker() {
        let tmp = tempfile::tempdir().unwrap();
        let data_a = tmp.path().join("node-a");
        let data_b = tmp.path().join("node-b");
        std::fs::create_dir_all(&data_a).unwrap();
        std::fs::create_dir_all(&data_b).unwrap();

        let id_a = Arc::new(NodeIdentity::generate_ed25519());
        let id_b = Arc::new(NodeIdentity::generate_ed25519());
        let clock = Arc::new(SystemClock);
        let storage_a = open_fs_storage(&data_a);
        let storage_b = open_fs_storage(&data_b);
        let store_a = RepoStore::load(data_a.clone(), storage_a, id_a.clone(), clock.clone())
            .await
            .unwrap();
        let rev_b = load_revocation_store(storage_b.clone(), &*id_b)
            .await
            .unwrap();
        let store_b = RepoStore::load(data_b.clone(), storage_b, id_b.clone(), clock.clone())
            .await
            .unwrap();

        let created = store_a
            .create_repo(
                "cas-poison-test".to_owned(),
                String::new(),
                RepoVisibility::Private,
                MergePolicy {
                    quorum: 1,
                    required_checks: Vec::new(),
                    require_signed_refs: true,
                },
                vec![ActorId(*id_b.device_id())],
            )
            .await
            .unwrap();
        let repo_id = created.repo_id;
        let manifest = store_a.load_manifest(&repo_id).await.unwrap().unwrap();
        let _ = store_b.admit_manifest(manifest).await.unwrap();

        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        run_git_sync(&work, &["init", "-b", "main"]);
        run_git_sync(&work, &["config", "user.name", "Test"]);
        run_git_sync(&work, &["config", "user.email", "test@example.com"]);
        std::fs::write(work.join("f.txt"), "v1\n").unwrap();
        run_git_sync(&work, &["add", "f.txt"]);
        run_git_sync(&work, &["commit", "-m", "v1"]);
        let c1 = Oid::parse(&run_git_sync(&work, &["rev-parse", "HEAD"])).unwrap();
        let p1 = build_pack(&work, std::slice::from_ref(&c1), &[])
            .await
            .unwrap();

        let (_, sr1) = store_a
            .push_local(
                &repo_id,
                &p1,
                &[RefUpdateSpec {
                    ref_name: "refs/heads/main".to_owned(),
                    expected_old_oid: None,
                    new_oid: Some(c1.clone()),
                }],
            )
            .await
            .unwrap();
        assert!(
            store_b
                .apply_replicated_refs(&repo_id, &p1, sr1, &*rev_b)
                .await
                .unwrap()
        );

        // Diverged branches: A makes c_a, B makes c_b from c1; A merges -> c_merge (seq=2 on A).
        std::fs::write(work.join("a.txt"), "a\n").unwrap();
        run_git_sync(&work, &["add", "a.txt"]);
        run_git_sync(&work, &["commit", "-m", "a"]);
        let c_a = Oid::parse(&run_git_sync(&work, &["rev-parse", "HEAD"])).unwrap();

        run_git_sync(&work, &["checkout", "-b", "b-branch", c1.as_str()]);
        std::fs::write(work.join("b.txt"), "b\n").unwrap();
        run_git_sync(&work, &["add", "b.txt"]);
        run_git_sync(&work, &["commit", "-m", "b"]);
        let c_b = Oid::parse(&run_git_sync(&work, &["rev-parse", "HEAD"])).unwrap();
        let pb = build_pack(&work, std::slice::from_ref(&c_b), std::slice::from_ref(&c1))
            .await
            .unwrap();
        let _ = store_b
            .push_local(
                &repo_id,
                &pb,
                &[RefUpdateSpec {
                    ref_name: "refs/heads/main".to_owned(),
                    expected_old_oid: Some(c1.clone()),
                    new_oid: Some(c_b.clone()),
                }],
            )
            .await
            .unwrap();

        run_git_sync(&work, &["checkout", "main"]);
        run_git_sync(&work, &["merge", "--no-edit", "b-branch"]);
        let c_merge = Oid::parse(&run_git_sync(&work, &["rev-parse", "HEAD"])).unwrap();
        let p_merge = build_pack(
            &work,
            std::slice::from_ref(&c_merge),
            std::slice::from_ref(&c1),
        )
        .await
        .unwrap();
        let (_, sr_merge) = store_a
            .push_local(
                &repo_id,
                &p_merge,
                &[RefUpdateSpec {
                    ref_name: "refs/heads/main".to_owned(),
                    expected_old_oid: Some(c1.clone()),
                    new_oid: Some(c_merge.clone()),
                }],
            )
            .await
            .unwrap();

        // Simulate strict CAS ingest with expected_old_oid=c_a failing against B's c_b.
        let cas_err = store_b
            .ingest_pack_and_refs(
                &repo_id,
                &p_merge,
                &[RefUpdateSpec {
                    ref_name: "refs/heads/main".to_owned(),
                    expected_old_oid: Some(c_a),
                    new_oid: Some(c_merge.clone()),
                }],
                Some(sr_merge.clone()),
                Some(ActorId(*id_a.device_id())),
            )
            .await;
        assert!(cas_err.is_err(), "stale CAS update must fail");

        // The failed CAS must not advance store_b's watermark, so apply_replicated_refs accepts sr_merge cleanly.
        assert!(
            store_b
                .apply_replicated_refs(&repo_id, &p_merge, sr_merge, &*rev_b)
                .await
                .unwrap()
        );
        let refs_b = store_b.list_refs(&repo_id, None).await.unwrap();
        assert_eq!(
            refs_b.get("refs/heads/main").map(String::as_str),
            Some(c_merge.as_str())
        );
    }
}
