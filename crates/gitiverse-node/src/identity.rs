use std::fs::{OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gitiverse_core::{
    ActorId, CAP_CI, CAP_MAINTAIN, CAP_READ, CAP_WRITE, InvitePayload, RepoAction, RepoId,
    scope_matches_repo, verb_satisfies,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex as AsyncMutex;
use wire_mesh_core::adapters::{FsStorage, NodeIdentity, TlsIdentity};
use wire_mesh_core::domain::revocation::{RevocationCheck, RevocationStore};
use wire_mesh_core::domain::tokens::{TokenVerdict, verify_capability_token};
use wire_mesh_core::ports::{Clock, Identity, KeyValueStorage};
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::tokens::CoseSign1;
use wire_mesh_wire::transport::PeerAdvert;
use wire_mesh_wire::{decode_exact, to_vec};
use zeroize::Zeroizing;

use crate::error::NodeError;

const IDENTITY_DIR_NAME: &str = "identity";
const NODE_KEY_FILE: &str = "node.key";
const TLS_CERT_FILE: &str = "tls.cert.der";
const TLS_KEY_FILE: &str = "tls.key.der";
const STORAGE_DIR_NAME: &str = "storage";
const PEER_KEY_PREFIX: &str = "peers/";
const TOKEN_KEY_PREFIX: &str = "tokens/";
const INVITE_KEY_PREFIX: &str = "invites/";

/// Persistent node cryptographic identity unifying ES256 COSE signing and ECDSA P-256 mTLS credentials under one `ActorId`.
pub struct PersistentIdentity {
    node: Arc<NodeIdentity>,
    tls: TlsIdentity,
    actor_id: ActorId,
}

impl PersistentIdentity {
    /// Loads existing key material from `<data_dir>/identity` or generates and persists a new keypair with `0600` file permissions.
    pub fn load_or_generate(data_dir: &Path) -> Result<Self, NodeError> {
        let id_dir = data_dir.join(IDENTITY_DIR_NAME);
        std::fs::create_dir_all(&id_dir)?;
        std::fs::set_permissions(&id_dir, Permissions::from_mode(0o700))?;

        let key_path = id_dir.join(NODE_KEY_FILE);
        let cert_path = id_dir.join(TLS_CERT_FILE);
        let tls_key_path = id_dir.join(TLS_KEY_FILE);

        let (node, tls) = if key_path.exists() {
            let raw_bytes = Zeroizing::new(std::fs::read(&key_path)?);
            let node = NodeIdentity::from_es256_secret(&raw_bytes)?;
            let tls = if cert_path.exists() && tls_key_path.exists() {
                let cert_der = std::fs::read(&cert_path)?;
                let key_pkcs8_der = std::fs::read(&tls_key_path)?;
                let tls_loaded = TlsIdentity {
                    cert_der,
                    key_pkcs8_der,
                };
                if tls_loaded.device_id()? != *node.device_id() {
                    let regenerated = TlsIdentity::from_p256_secret(&raw_bytes)?;
                    write_secret_file(&tls_key_path, &regenerated.key_pkcs8_der)?;
                    std::fs::write(&cert_path, &regenerated.cert_der)?;
                    regenerated
                } else {
                    std::fs::set_permissions(&tls_key_path, Permissions::from_mode(0o600))?;
                    tls_loaded
                }
            } else {
                let regenerated = TlsIdentity::from_p256_secret(&raw_bytes)?;
                write_secret_file(&tls_key_path, &regenerated.key_pkcs8_der)?;
                std::fs::write(&cert_path, &regenerated.cert_der)?;
                regenerated
            };
            std::fs::set_permissions(&key_path, Permissions::from_mode(0o600))?;
            (node, tls)
        } else {
            let node = NodeIdentity::generate_es256();
            let secret = node.export_secret();
            let tls = TlsIdentity::from_p256_secret(secret.as_slice())?;
            write_secret_file(&key_path, secret.as_slice())?;
            write_secret_file(&tls_key_path, &tls.key_pkcs8_der)?;
            std::fs::write(&cert_path, &tls.cert_der)?;
            (node, tls)
        };

        let actor_id = ActorId(*node.device_id());
        Ok(Self {
            node: Arc::new(node),
            tls,
            actor_id,
        })
    }

    #[must_use]
    pub fn node_identity(&self) -> Arc<NodeIdentity> {
        Arc::clone(&self.node)
    }

    #[must_use]
    pub fn identity_port(&self) -> Arc<dyn Identity> {
        Arc::clone(&self.node) as Arc<dyn Identity>
    }

    #[must_use]
    pub fn tls_identity(&self) -> TlsIdentity {
        self.tls.clone()
    }

    #[must_use]
    pub fn actor_id(&self) -> ActorId {
        self.actor_id
    }

    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        *self.node.device_id()
    }
}

fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), NodeError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut seq = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut seq);
    let tmp_name = format!(".tmp-{}-{}", std::process::id(), hex::encode(seq));
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), NodeError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        std::fs::set_permissions(&tmp_path, Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp_path, path)?;
        std::fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Returns the `FsStorage` root directory under `data_dir`.
#[must_use]
pub fn storage_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(STORAGE_DIR_NAME)
}

/// Opens a durable [`FsStorage`] rooted under `<data_dir>/storage`.
#[must_use]
pub fn open_fs_storage(data_dir: &Path) -> Arc<FsStorage> {
    Arc::new(FsStorage::new(storage_dir(data_dir)))
}

/// Known peer metadata persisted in `FsStorage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub actor_id: ActorId,
    pub addresses: Vec<String>,
    pub label: Option<String>,
    pub last_seen_ms: u64,
    #[serde(default)]
    pub advert_cbor_hex: Option<String>,
}

/// Durable peer directory backed by [`FsStorage`].
#[derive(Clone)]
pub struct PeerDirectoryStore {
    storage: Arc<dyn KeyValueStorage>,
}

impl PeerDirectoryStore {
    #[must_use]
    pub fn new(storage: Arc<dyn KeyValueStorage>) -> Self {
        Self { storage }
    }

    fn key_for(actor_id: &ActorId) -> String {
        format!("{PEER_KEY_PREFIX}{}.json", actor_id.to_hex())
    }

    /// Inserts or merges peer addresses, label, and optional verified advert.
    pub async fn upsert_peer(
        &self,
        actor_id: ActorId,
        addresses: Vec<String>,
        label: Option<String>,
        last_seen_ms: u64,
        advert: Option<&PeerAdvert>,
    ) -> Result<PeerRecord, NodeError> {
        let existing = self.get(&actor_id).await?;
        let mut merged_addrs = existing
            .as_ref()
            .map(|r| r.addresses.clone())
            .unwrap_or_default();
        for addr in addresses {
            if !addr.is_empty() && !merged_addrs.contains(&addr) {
                merged_addrs.push(addr);
            }
        }
        let merged_label = label.or_else(|| existing.as_ref().and_then(|r| r.label.clone()));
        let advert_cbor_hex = advert
            .map(|a| hex::encode(to_vec(a)))
            .or_else(|| existing.and_then(|r| r.advert_cbor_hex));

        let record = PeerRecord {
            actor_id,
            addresses: merged_addrs,
            label: merged_label,
            last_seen_ms,
            advert_cbor_hex,
        };
        let bytes = serde_json::to_vec(&record)?;
        self.storage.set(&Self::key_for(&actor_id), bytes).await?;
        Ok(record)
    }

    /// Persists a verified [`PeerAdvert`] into the durable peer directory.
    pub async fn admit_advert(&self, advert: &PeerAdvert, now_ms: u64) -> Result<(), NodeError> {
        let actor_id = ActorId(advert.device);
        let _ = self
            .upsert_peer(
                actor_id,
                advert.addresses.clone(),
                None,
                now_ms,
                Some(advert),
            )
            .await?;
        Ok(())
    }

    pub async fn get(&self, actor_id: &ActorId) -> Result<Option<PeerRecord>, NodeError> {
        let Some(raw) = self.storage.get(&Self::key_for(actor_id)).await? else {
            return Ok(None);
        };
        let rec: PeerRecord = serde_json::from_slice(&raw)?;
        Ok(Some(rec))
    }

    pub async fn list(&self) -> Result<Vec<PeerRecord>, NodeError> {
        let keys = self.storage.keys(PEER_KEY_PREFIX).await?;
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(raw) = self.storage.get(&key).await? {
                let rec: PeerRecord = serde_json::from_slice(&raw)?;
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub async fn remove(&self, actor_id: &ActorId) -> Result<(), NodeError> {
        self.storage.delete(&Self::key_for(actor_id)).await?;
        Ok(())
    }

    /// Returns the self-certified public `IdentityKey` stored in `actor_id`'s latest verified advert, if present.
    pub async fn identity_key_for(
        &self,
        actor_id: &ActorId,
        identity: &dyn Identity,
    ) -> Result<Option<wire_mesh_wire::identity::IdentityKey>, NodeError> {
        let Some(rec) = self.get(actor_id).await? else {
            return Ok(None);
        };
        let Some(ref hex_adv) = rec.advert_cbor_hex else {
            return Ok(None);
        };
        let Ok(raw) = hex::decode(hex_adv) else {
            return Ok(None);
        };
        let Ok(advert) = decode_exact::<PeerAdvert>(&raw) else {
            return Ok(None);
        };
        if identity.derive_device_id(&advert.identity_key.public_key) != *actor_id.as_device_id() {
            return Ok(None);
        }
        Ok(Some(advert.identity_key))
    }
}

/// Persisted capability token metadata and encoded COSE_Sign1 payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTokenRecord {
    pub token_id_hex: String,
    pub capability: String,
    pub scope_kind: String,
    pub scope_path: Option<String>,
    pub bearer: ActorId,
    pub issuer: ActorId,
    pub root_issuer: ActorId,
    pub expires: u64,
    pub token_cbor_hex: String,
}

impl StoredTokenRecord {
    pub fn decode_cose(&self) -> Result<CoseSign1, NodeError> {
        let bytes = hex::decode(&self.token_cbor_hex)
            .map_err(|err| NodeError::InvalidInput(format!("invalid stored token hex: {err}")))?;
        Ok(decode_exact(&bytes)?)
    }
}

/// Durable capability token store backed by [`FsStorage`].
#[derive(Clone)]
pub struct TokenStore {
    storage: Arc<dyn KeyValueStorage>,
}

impl TokenStore {
    #[must_use]
    pub fn new(storage: Arc<dyn KeyValueStorage>) -> Self {
        Self { storage }
    }

    fn key_for(token_id_hex: &str) -> String {
        format!("{TOKEN_KEY_PREFIX}{token_id_hex}.json")
    }

    /// Verifies `token` against `identity`, `clock`, and `revocations`, and persists it in `FsStorage`.
    pub async fn verify_and_store(
        &self,
        token: &CoseSign1,
        identity: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
    ) -> Result<StoredTokenRecord, NodeError> {
        let verdict = verify_capability_token(identity, clock, revocations, token, None).await;
        let (claims, effective_expires, root_issuer) = match verdict {
            TokenVerdict::Valid {
                claims,
                effective_expires,
                root_issuer,
                ..
            } => (claims, effective_expires, root_issuer),
            TokenVerdict::Invalid(rejection) => {
                return Err(NodeError::AccessDenied(format!(
                    "cannot store invalid capability token: {}",
                    rejection.reason_code()
                )));
            }
        };

        let token_id_hex = hex::encode(&claims.token_id);
        let record = StoredTokenRecord {
            token_id_hex: token_id_hex.clone(),
            capability: claims.capability.0,
            scope_kind: claims.scope.kind,
            scope_path: claims.scope.path,
            bearer: ActorId(claims.bearer),
            issuer: ActorId(claims.issuer),
            root_issuer: ActorId(root_issuer),
            expires: effective_expires,
            token_cbor_hex: hex::encode(to_vec(token)),
        };
        let bytes = serde_json::to_vec(&record)?;
        self.storage
            .set(&Self::key_for(&token_id_hex), bytes)
            .await?;
        Ok(record)
    }

    pub async fn list(&self) -> Result<Vec<StoredTokenRecord>, NodeError> {
        let keys = self.storage.keys(TOKEN_KEY_PREFIX).await?;
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(raw) = self.storage.get(&key).await? {
                let rec: StoredTokenRecord = serde_json::from_slice(&raw)?;
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub async fn get(&self, token_id_hex: &str) -> Result<Option<StoredTokenRecord>, NodeError> {
        let Some(raw) = self.storage.get(&Self::key_for(token_id_hex)).await? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&raw)?))
    }

    pub async fn remove(&self, token_id_hex: &str) -> Result<(), NodeError> {
        self.storage.delete(&Self::key_for(token_id_hex)).await?;
        Ok(())
    }

    /// Finds the highest-utility valid token for `(repo_id, action, bearer)` currently stored.
    pub async fn find_best_for_repo(
        &self,
        repo_id: &RepoId,
        action: RepoAction,
        bearer: ActorId,
        identity: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
    ) -> Result<Option<CoseSign1>, NodeError> {
        let records = self.list().await?;
        let mut candidates: Vec<(u8, u64, CoseSign1)> = Vec::new();
        for rec in records {
            if rec.bearer != bearer {
                continue;
            }
            if !verb_satisfies(&rec.capability, action) {
                continue;
            }
            let Ok(cose) = rec.decode_cose() else {
                continue;
            };
            let verdict = verify_capability_token(
                identity,
                clock,
                revocations,
                &cose,
                Some(*bearer.as_device_id()),
            )
            .await;
            let TokenVerdict::Valid {
                claims,
                effective_expires,
                ..
            } = verdict
            else {
                continue;
            };
            if !scope_matches_repo(&claims.scope, repo_id) {
                continue;
            }
            if !verb_satisfies(&claims.capability.0, action) {
                continue;
            }
            let rank = match claims.capability.0.as_str() {
                CAP_READ => 0,
                CAP_WRITE => 1,
                CAP_MAINTAIN => 2,
                CAP_CI => 3,
                _ => 4,
            };
            candidates.push((rank, effective_expires, cose));
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        Ok(candidates.into_iter().next().map(|(_, _, tok)| tok))
    }

    /// Finds the strongest valid delegable token held by `bearer` for `repo_id` with exact `capability` match and at least `min_hops` remaining delegations.
    #[allow(clippy::too_many_arguments)]
    pub async fn find_delegable_for_repo(
        &self,
        repo_id: &RepoId,
        capability: &str,
        bearer: ActorId,
        min_hops: u64,
        identity: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
    ) -> Result<Option<(CoseSign1, u64, Option<u64>)>, NodeError> {
        let records = self.list().await?;
        type Candidate = (
            u8,
            std::cmp::Reverse<u64>,
            std::cmp::Reverse<u64>,
            CoseSign1,
            u64,
            Option<u64>,
        );
        let mut candidates: Vec<Candidate> = Vec::new();
        for rec in records {
            if rec.bearer != bearer || rec.capability != capability {
                continue;
            }
            let Ok(cose) = rec.decode_cose() else {
                continue;
            };
            let verdict = verify_capability_token(
                identity,
                clock,
                revocations,
                &cose,
                Some(*bearer.as_device_id()),
            )
            .await;
            let TokenVerdict::Valid {
                claims,
                effective_expires,
                ..
            } = verdict
            else {
                continue;
            };
            if !scope_matches_repo(&claims.scope, repo_id) {
                continue;
            }
            if claims.capability.0 != capability {
                continue;
            }
            if !claims
                .delegations_remaining
                .is_none_or(|rem| rem >= min_hops)
            {
                continue;
            }
            let (tier, hops_rank) = match claims.delegations_remaining {
                None => (0u8, 0u64),
                Some(rem) => (1u8, rem),
            };
            candidates.push((
                tier,
                std::cmp::Reverse(hops_rank),
                std::cmp::Reverse(effective_expires),
                cose,
                effective_expires,
                claims.delegations_remaining,
            ));
        }
        candidates.sort_by_key(|c| (c.0, c.1, c.2));
        Ok(candidates.into_iter().next().map(|c| (c.3, c.4, c.5)))
    }
}

/// Persisted invitation metadata storing only `sha256(invite_code)` (never the raw secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRecord {
    pub invite_id_hex: String,
    pub code_hash_hex: String,
    pub repo_id: RepoId,
    pub capability: String,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub token_ttl_secs: u64,
    pub max_uses: u32,
    pub uses: u32,
    pub revoked: bool,
    #[serde(default)]
    pub delegations_remaining: Option<u64>,
    #[serde(default)]
    pub redeemed_by: Vec<ActorId>,
    #[serde(default)]
    pub parent_token_id_hex: Option<String>,
    #[serde(default)]
    pub issued_token_ids: Vec<String>,
}

/// Durable invitation store enforcing constant-time verification and atomic use counting.
pub struct InviteStore {
    storage: Arc<dyn KeyValueStorage>,
    lock: AsyncMutex<()>,
}

impl InviteStore {
    #[must_use]
    pub fn new(storage: Arc<dyn KeyValueStorage>) -> Self {
        Self {
            storage,
            lock: AsyncMutex::new(()),
        }
    }

    fn key_for(invite_id_hex: &str) -> String {
        format!("{INVITE_KEY_PREFIX}{invite_id_hex}.json")
    }

    /// Creates and persists a new invitation for `invite_code`, storing only its SHA-256 digest.
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        invite_code: &[u8; 16],
        repo_id: RepoId,
        capability: String,
        now_ms: u64,
        expires_secs: u64,
        token_ttl_secs: u64,
        max_uses: u32,
        delegations_remaining: Option<u64>,
        parent_token_id_hex: Option<String>,
    ) -> Result<InviteRecord, NodeError> {
        if max_uses == 0 {
            return Err(NodeError::InvalidInput(
                "invite max_uses must be at least 1".to_owned(),
            ));
        }
        let _guard = self.lock.lock().await;
        let digest = InvitePayload::invite_code_hash(invite_code);
        let invite_id_hex = hex::encode(&digest[..16]);
        let record = InviteRecord {
            invite_id_hex: invite_id_hex.clone(),
            code_hash_hex: hex::encode(digest),
            repo_id,
            capability,
            created_ms: now_ms,
            expires_ms: now_ms.saturating_add(expires_secs.saturating_mul(1_000)),
            token_ttl_secs,
            max_uses,
            uses: 0,
            revoked: false,
            delegations_remaining: Some(delegations_remaining.unwrap_or(0)),
            redeemed_by: Vec::new(),
            parent_token_id_hex,
            issued_token_ids: Vec::new(),
        };
        let bytes = serde_json::to_vec(&record)?;
        self.storage
            .set(&Self::key_for(&invite_id_hex), bytes)
            .await?;
        Ok(record)
    }

    pub async fn get(&self, invite_id_hex: &str) -> Result<Option<InviteRecord>, NodeError> {
        let Some(raw) = self.storage.get(&Self::key_for(invite_id_hex)).await? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&raw)?))
    }

    pub async fn list(&self) -> Result<Vec<InviteRecord>, NodeError> {
        let keys = self.storage.keys(INVITE_KEY_PREFIX).await?;
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(raw) = self.storage.get(&key).await? {
                let rec: InviteRecord = serde_json::from_slice(&raw)?;
                out.push(rec);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.created_ms));
        Ok(out)
    }

    pub async fn revoke(&self, invite_id_hex: &str) -> Result<InviteRecord, NodeError> {
        let _guard = self.lock.lock().await;
        let mut rec = self
            .get(invite_id_hex)
            .await?
            .ok_or_else(|| NodeError::NotFound(format!("invite {invite_id_hex} not found")))?;
        rec.revoked = true;
        let bytes = serde_json::to_vec(&rec)?;
        self.storage
            .set(&Self::key_for(invite_id_hex), bytes)
            .await?;
        Ok(rec)
    }

    /// Atomically verifies `invite_code` in constant time, enforces expiry/revocation/max_uses, and consumes one use.
    pub async fn redeem(
        &self,
        repo_id: RepoId,
        invite_code: &[u8],
        redeemer: ActorId,
        now_ms: u64,
    ) -> Result<InviteRecord, NodeError> {
        let code: [u8; 16] = invite_code
            .try_into()
            .map_err(|_| NodeError::AccessDenied("invalid invite code length".to_owned()))?;
        let digest = InvitePayload::invite_code_hash(&code);
        let invite_id_hex = hex::encode(&digest[..16]);

        let _guard = self.lock.lock().await;
        let mut rec = self
            .get(&invite_id_hex)
            .await?
            .ok_or_else(|| NodeError::AccessDenied("invalid or unknown invite".to_owned()))?;
        let expected_hash = hex::decode(&rec.code_hash_hex)
            .map_err(|e| NodeError::InvalidInput(format!("corrupt invite digest: {e}")))?;
        if expected_hash.len() != digest.len() || !bool::from(expected_hash.ct_eq(&digest)) {
            return Err(NodeError::AccessDenied("invalid invite secret".to_owned()));
        }
        if rec.repo_id != repo_id {
            return Err(NodeError::AccessDenied(
                "invite does not match target repository".to_owned(),
            ));
        }
        if rec.revoked {
            return Err(NodeError::AccessDenied(
                "invite has been revoked".to_owned(),
            ));
        }
        if now_ms >= rec.expires_ms {
            return Err(NodeError::AccessDenied("invite has expired".to_owned()));
        }
        if rec.uses >= rec.max_uses {
            return Err(NodeError::AccessDenied(
                "invite has reached its maximum uses".to_owned(),
            ));
        }
        rec.uses = rec.uses.saturating_add(1);
        if !rec.redeemed_by.contains(&redeemer) {
            rec.redeemed_by.push(redeemer);
        }
        let bytes = serde_json::to_vec(&rec)?;
        self.storage
            .set(&Self::key_for(&invite_id_hex), bytes)
            .await?;
        Ok(rec)
    }

    pub async fn record_issued_token(
        &self,
        invite_id_hex: &str,
        token_id_hex: String,
    ) -> Result<(), NodeError> {
        let _guard = self.lock.lock().await;
        let Some(mut rec) = self.get(invite_id_hex).await? else {
            return Ok(());
        };
        if !rec.issued_token_ids.contains(&token_id_hex) {
            rec.issued_token_ids.push(token_id_hex);
            let bytes = serde_json::to_vec(&rec)?;
            self.storage
                .set(&Self::key_for(invite_id_hex), bytes)
                .await?;
        }
        Ok(())
    }
}

/// Loads a durable [`RevocationStore`] backed by `storage`, re-verifying all persisted entries.
pub async fn load_revocation_store(
    storage: Arc<dyn KeyValueStorage>,
    identity: &dyn Identity,
) -> Result<Arc<RevocationStore>, NodeError> {
    let store = RevocationStore::load(storage, identity).await?;
    Ok(Arc::new(store))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_core::adapters::SystemClock;
    use wire_mesh_core::domain::mint::{MintCapabilityToken, mint_capability_token};
    use wire_mesh_wire::tokens::CapabilityVerb;

    #[test]
    fn persistent_identity_reloads_same_actor_with_0600_key_perms() {
        let tmp = tempfile::tempdir().unwrap();
        let first = PersistentIdentity::load_or_generate(tmp.path()).unwrap();
        let second = PersistentIdentity::load_or_generate(tmp.path()).unwrap();
        assert_eq!(first.actor_id(), second.actor_id());
        assert_eq!(first.tls_identity().device_id().unwrap(), first.device_id());

        let key_meta = std::fs::metadata(tmp.path().join("identity/node.key")).unwrap();
        assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
        let tls_key_meta = std::fs::metadata(tmp.path().join("identity/tls.key.der")).unwrap();
        assert_eq!(tls_key_meta.permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn peer_and_token_and_revocation_stores_persist_on_fs_storage() {
        let tmp = tempfile::tempdir().unwrap();
        let issuer = PersistentIdentity::load_or_generate(&tmp.path().join("a")).unwrap();
        let reader = PersistentIdentity::load_or_generate(&tmp.path().join("b")).unwrap();
        let storage: Arc<dyn KeyValueStorage> = open_fs_storage(&tmp.path().join("b"));
        let peers = PeerDirectoryStore::new(Arc::clone(&storage));
        let tokens = TokenStore::new(Arc::clone(&storage));
        let revocations = load_revocation_store(Arc::clone(&storage), &*reader.node_identity())
            .await
            .unwrap();

        peers
            .upsert_peer(
                issuer.actor_id(),
                vec!["127.0.0.1:9418".to_owned()],
                Some("author".to_owned()),
                1234,
                None,
            )
            .await
            .unwrap();
        assert_eq!(peers.list().await.unwrap().len(), 1);

        let repo_id = RepoId::from_bytes([0x42; 32]);
        let clock = SystemClock;
        let tok = mint_capability_token(MintCapabilityToken {
            identity: &*issuer.node_identity(),
            clock: &clock,
            token_id: vec![7u8; 16],
            bearer: reader.device_id(),
            capability: CapabilityVerb(CAP_READ.to_owned()),
            scope: gitiverse_core::repo_scope(&repo_id),
            expires: clock.now_unix_ms() + 60_000,
            not_before: None,
            delegations_remaining: Some(0),
            parent: None,
            conditions: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
        })
        .await
        .unwrap();

        tokens
            .verify_and_store(&tok, &*reader.node_identity(), &clock, &*revocations)
            .await
            .unwrap();
        let found = tokens
            .find_best_for_repo(
                &repo_id,
                RepoAction::Read,
                reader.actor_id(),
                &*reader.node_identity(),
                &clock,
                &*revocations,
            )
            .await
            .unwrap();
        assert_eq!(found, Some(tok));
    }

    #[tokio::test]
    async fn find_delegable_for_repo_checks_exact_verb_and_min_hops() {
        let tmp = tempfile::tempdir().unwrap();
        let issuer = PersistentIdentity::load_or_generate(&tmp.path().join("a")).unwrap();
        let holder = PersistentIdentity::load_or_generate(&tmp.path().join("b")).unwrap();
        let storage: Arc<dyn KeyValueStorage> = open_fs_storage(&tmp.path().join("b"));
        let tokens = TokenStore::new(Arc::clone(&storage));
        let revocations = load_revocation_store(Arc::clone(&storage), &*holder.node_identity())
            .await
            .unwrap();
        let repo_id = RepoId::from_bytes([0x55; 32]);
        let clock = SystemClock;

        let leaf_tok = mint_capability_token(MintCapabilityToken {
            identity: &*issuer.node_identity(),
            clock: &clock,
            token_id: vec![1u8; 16],
            bearer: holder.device_id(),
            capability: CapabilityVerb(CAP_WRITE.to_owned()),
            scope: gitiverse_core::repo_scope(&repo_id),
            expires: clock.now_unix_ms() + 60_000,
            not_before: None,
            delegations_remaining: Some(0),
            parent: None,
            conditions: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
        })
        .await
        .unwrap();
        tokens
            .verify_and_store(&leaf_tok, &*holder.node_identity(), &clock, &*revocations)
            .await
            .unwrap();
        assert!(
            tokens
                .find_delegable_for_repo(
                    &repo_id,
                    CAP_WRITE,
                    holder.actor_id(),
                    1,
                    &*holder.node_identity(),
                    &clock,
                    &*revocations,
                )
                .await
                .unwrap()
                .is_none()
        );

        let del_one = mint_capability_token(MintCapabilityToken {
            identity: &*issuer.node_identity(),
            clock: &clock,
            token_id: vec![2u8; 16],
            bearer: holder.device_id(),
            capability: CapabilityVerb(CAP_WRITE.to_owned()),
            scope: gitiverse_core::repo_scope(&repo_id),
            expires: clock.now_unix_ms() + 60_000,
            not_before: None,
            delegations_remaining: Some(1),
            parent: None,
            conditions: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
        })
        .await
        .unwrap();
        tokens
            .verify_and_store(&del_one, &*holder.node_identity(), &clock, &*revocations)
            .await
            .unwrap();

        let matched_one = tokens
            .find_delegable_for_repo(
                &repo_id,
                CAP_WRITE,
                holder.actor_id(),
                1,
                &*holder.node_identity(),
                &clock,
                &*revocations,
            )
            .await
            .unwrap();
        assert_eq!(
            matched_one.as_ref().map(|m| (&m.0, m.2)),
            Some((&del_one, Some(1)))
        );
        assert!(
            tokens
                .find_delegable_for_repo(
                    &repo_id,
                    CAP_WRITE,
                    holder.actor_id(),
                    2,
                    &*holder.node_identity(),
                    &clock,
                    &*revocations,
                )
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            tokens
                .find_delegable_for_repo(
                    &repo_id,
                    CAP_READ,
                    holder.actor_id(),
                    1,
                    &*holder.node_identity(),
                    &clock,
                    &*revocations,
                )
                .await
                .unwrap()
                .is_none()
        );
    }
}
