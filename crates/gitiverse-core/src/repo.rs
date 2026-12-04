use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use wire_mesh_core::ports::{CoreError, Identity};
use wire_mesh_wire::identity::IdentityKey;
use wire_mesh_wire::minicbor::{Decode, Decoder, Encode, Encoder};
use wire_mesh_wire::strict;
use wire_mesh_wire::value::CdeMapBuilder;
use wire_mesh_wire::{DecodeError, to_vec};

use crate::ids::{ActorId, RepoId};

const MAX_REPO_NAME_LEN: usize = 128;

/// Failure returned when constructing, validating, or verifying a repository manifest.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RepoError {
    #[error("invalid repository name: {0}")]
    InvalidName(&'static str),
    #[error("invalid merge policy: {0}")]
    InvalidPolicy(&'static str),
    #[error("founder key does not match the claimed founder actor id")]
    FounderKeyMismatch,
    #[error("repository manifest signature does not verify")]
    BadSignature,
    #[error("cryptographic port error: {0}")]
    Crypto(#[from] CoreError),
}

/// Repository visibility on the mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepoVisibility {
    Public,
    Private,
}

impl RepoVisibility {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RepoVisibility::Public => "public",
            RepoVisibility::Private => "private",
        }
    }

    pub fn from_wire(s: &str) -> Result<Self, DecodeError> {
        match s {
            "public" => Ok(RepoVisibility::Public),
            "private" => Ok(RepoVisibility::Private),
            other => Err(DecodeError::BadLiteral {
                expected: "public | private",
                found: other.to_owned(),
            }),
        }
    }
}

impl Encode<()> for RepoVisibility {
    fn encode<W: wire_mesh_wire::minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), wire_mesh_wire::minicbor::encode::Error<W::Error>> {
        e.str(self.as_str())?.ok()
    }
}

impl Decode<'_, ()> for RepoVisibility {
    fn decode(
        d: &mut Decoder<'_>,
        _ctx: &mut (),
    ) -> Result<Self, wire_mesh_wire::minicbor::decode::Error> {
        let s = strict::text_value(d).map_err(wire_mesh_wire::minicbor::decode::Error::custom)?;
        Self::from_wire(&s).map_err(wire_mesh_wire::minicbor::decode::Error::custom)
    }
}

/// Branch protection and merge gate configuration for a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergePolicy {
    pub quorum: u32,
    pub required_checks: Vec<String>,
    pub require_signed_refs: bool,
}

impl Default for MergePolicy {
    fn default() -> Self {
        Self {
            quorum: 1,
            required_checks: Vec::new(),
            require_signed_refs: true,
        }
    }
}

impl MergePolicy {
    pub fn validate(&self) -> Result<(), RepoError> {
        for check in &self.required_checks {
            if check.is_empty() || check.chars().any(char::is_control) {
                return Err(RepoError::InvalidPolicy(
                    "required check names must be non-empty without control characters",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn decode_strict(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let mut map = strict::MapDecoder::new(d)?;
        let mut quorum: Option<u32> = None;
        let mut required_checks: Option<Vec<String>> = None;
        let mut require_signed_refs: Option<bool> = None;
        while let Some(key) = map.next_key(d)? {
            match key {
                "quorum" => {
                    let v = strict::uint_value(d)?;
                    let q = u32::try_from(v)
                        .map_err(|_| DecodeError::Constraint("quorum exceeds u32 range"))?;
                    strict::set_once(&mut quorum, q)?;
                }
                "required-checks" => {
                    let count = d
                        .array()
                        .map_err(DecodeError::from_minicbor)?
                        .ok_or(DecodeError::IndefiniteLength)?;
                    let cap = usize::try_from(count)
                        .map_err(|_| DecodeError::Constraint("required-checks array too large"))?;
                    let mut checks = Vec::with_capacity(cap);
                    for _ in 0..count {
                        checks.push(strict::text_value(d)?);
                    }
                    strict::set_once(&mut required_checks, checks)?;
                }
                "require-signed-refs" => {
                    let b = d.bool().map_err(DecodeError::from_minicbor)?;
                    strict::set_once(&mut require_signed_refs, b)?;
                }
                other => return Err(DecodeError::UnknownKey(other.to_owned())),
            }
        }
        Ok(MergePolicy {
            quorum: quorum.ok_or(DecodeError::MissingField("quorum"))?,
            required_checks: required_checks.ok_or(DecodeError::MissingField("required-checks"))?,
            require_signed_refs: require_signed_refs
                .ok_or(DecodeError::MissingField("require-signed-refs"))?,
        })
    }
}

impl Encode<()> for MergePolicy {
    fn encode<W: wire_mesh_wire::minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), wire_mesh_wire::minicbor::encode::Error<W::Error>> {
        let mut checks_buf = Vec::new();
        {
            let mut ce = Encoder::new(&mut checks_buf);
            let _ = ce.array(self.required_checks.len() as u64);
            for check in &self.required_checks {
                let _ = ce.str(check);
            }
        }
        let mut builder = CdeMapBuilder::new();
        let quorum = u64::from(self.quorum);
        builder.push("quorum", &quorum);
        builder.push_raw(encoded_text_key("required-checks"), checks_buf);
        builder.push("require-signed-refs", &self.require_signed_refs);
        builder.write(e)
    }
}

impl Decode<'_, ()> for MergePolicy {
    fn decode(
        d: &mut Decoder<'_>,
        _ctx: &mut (),
    ) -> Result<Self, wire_mesh_wire::minicbor::decode::Error> {
        Self::decode_strict(d).map_err(wire_mesh_wire::minicbor::decode::Error::custom)
    }
}

/// Validates a repository name against path-traversal and control-character hazards.
pub fn validate_repo_name(name: &str) -> Result<(), RepoError> {
    if name.is_empty() {
        return Err(RepoError::InvalidName("repository name must not be empty"));
    }
    if name.len() > MAX_REPO_NAME_LEN {
        return Err(RepoError::InvalidName(
            "repository name exceeds maximum length",
        ));
    }
    if name == "." || name == ".." {
        return Err(RepoError::InvalidName(
            "repository name must not be '.' or '..'",
        ));
    }
    if name
        .chars()
        .any(|c| c == '/' || c == '\\' || c.is_control() || c.is_whitespace())
    {
        return Err(RepoError::InvalidName(
            "repository name contains forbidden separator or whitespace",
        ));
    }
    Ok(())
}

/// Derives the deterministic [`RepoId`] from the founding actor, repository name, and creation timestamp.
#[must_use]
pub fn derive_repo_id(founder: &ActorId, name: &str, created_at: u64) -> RepoId {
    let bytes = {
        let mut buf = Vec::new();
        let mut enc = Encoder::new(&mut buf);
        let mut builder = CdeMapBuilder::new();
        builder.push("domain", "gitiverse.repo-id.v1");
        builder.push("founder", founder);
        builder.push("name", name);
        builder.push("created-at", &created_at);
        let _ = builder.write(&mut enc);
        buf
    };
    let digest = Sha256::digest(&bytes);
    RepoId(digest.into())
}

/// Genesis manifest for a `gitiverse` repository, signed by the founding identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoManifest {
    pub name: String,
    pub description: String,
    pub visibility: RepoVisibility,
    pub founder: ActorId,
    #[serde(with = "crate::ids::serde_identity_key")]
    pub founder_key: IdentityKey,
    pub created_at: u64,
    pub merge_policy: MergePolicy,
    pub maintainers: Vec<ActorId>,
    #[serde(with = "crate::ids::serde_hex_bytes")]
    pub signature: Vec<u8>,
}

impl RepoManifest {
    /// Constructs and signs a new repository manifest under `identity`.
    pub async fn new_signed(
        name: impl Into<String>,
        description: impl Into<String>,
        visibility: RepoVisibility,
        created_at: u64,
        merge_policy: MergePolicy,
        maintainers: Vec<ActorId>,
        identity: &dyn Identity,
    ) -> Result<Self, RepoError> {
        let name = name.into();
        let description = description.into();
        validate_repo_name(&name)?;
        merge_policy.validate()?;

        let founder = ActorId(*identity.device_id());
        let founder_key = identity.identity_key().clone();
        let mut manifest = Self {
            name,
            description,
            visibility,
            founder,
            founder_key,
            created_at,
            merge_policy,
            maintainers,
            signature: Vec::new(),
        };
        manifest.signature = identity.sign(&manifest.canonical_signing_bytes()).await?;
        Ok(manifest)
    }

    /// Returns the deterministic repository identifier derived from this manifest's genesis fields.
    #[must_use]
    pub fn repo_id(&self) -> RepoId {
        derive_repo_id(&self.founder, &self.name, self.created_at)
    }

    /// Returns `true` if `actor` is the founder or listed as a maintainer in this manifest.
    #[must_use]
    pub fn is_authority(&self, actor: &ActorId) -> bool {
        *actor == self.founder || self.maintainers.contains(actor)
    }

    /// Returns all deduplicated authorities (founder plus maintainers) for this manifest.
    #[must_use]
    pub fn authorities(&self) -> Vec<ActorId> {
        let mut out = vec![self.founder];
        for maintainer in &self.maintainers {
            if !out.contains(maintainer) {
                out.push(*maintainer);
            }
        }
        out
    }

    /// Assembles the domain-separated canonical CBOR signing payload for this manifest.
    #[must_use]
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut maintainers_buf = Vec::new();
        {
            let mut me = Encoder::new(&mut maintainers_buf);
            let _ = me.array(self.maintainers.len() as u64);
            for actor in &self.maintainers {
                let _ = actor.encode(&mut me, &mut ());
            }
        }
        let mut builder = CdeMapBuilder::new();
        builder.push("domain", "gitiverse.repo-manifest.v1");
        builder.push("name", self.name.as_str());
        builder.push("description", self.description.as_str());
        builder.push("visibility", &self.visibility);
        builder.push("founder", &self.founder);
        builder.push("founder-key", &self.founder_key);
        builder.push("created-at", &self.created_at);
        builder.push("merge-policy", &self.merge_policy);
        builder.push_raw(encoded_text_key("maintainers"), maintainers_buf);
        let mut buf = Vec::new();
        let mut enc = Encoder::new(&mut buf);
        let _ = builder.write(&mut enc);
        buf
    }

    /// Verifies structural validity, self-certification of `founder_key`, and signature via `identity`.
    pub async fn verify(&self, identity: &dyn Identity) -> Result<(), RepoError> {
        validate_repo_name(&self.name)?;
        self.merge_policy.validate()?;
        if ActorId(identity.derive_device_id(&self.founder_key.public_key)) != self.founder {
            return Err(RepoError::FounderKeyMismatch);
        }
        let ok = identity
            .verify(
                &self.founder_key,
                &self.canonical_signing_bytes(),
                &self.signature,
            )
            .await?;
        if !ok {
            return Err(RepoError::BadSignature);
        }
        Ok(())
    }

    /// Encodes the manifest into canonical CBOR bytes.
    #[must_use]
    pub fn encode_cbor(&self) -> Vec<u8> {
        to_vec(self)
    }
}

impl Encode<()> for RepoManifest {
    fn encode<W: wire_mesh_wire::minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), wire_mesh_wire::minicbor::encode::Error<W::Error>> {
        let mut maintainers_buf = Vec::new();
        {
            let mut me = Encoder::new(&mut maintainers_buf);
            let _ = me.array(self.maintainers.len() as u64);
            for actor in &self.maintainers {
                let _ = actor.encode(&mut me, &mut ());
            }
        }
        let mut builder = CdeMapBuilder::new();
        builder.push("name", self.name.as_str());
        builder.push("description", self.description.as_str());
        builder.push("visibility", &self.visibility);
        builder.push("founder", &self.founder);
        builder.push("founder-key", &self.founder_key);
        builder.push("created-at", &self.created_at);
        builder.push("merge-policy", &self.merge_policy);
        builder.push_raw(encoded_text_key("maintainers"), maintainers_buf);
        builder.push_bytes("signature", &self.signature);
        builder.write(e)
    }
}

impl Decode<'_, ()> for RepoManifest {
    fn decode(
        d: &mut Decoder<'_>,
        _ctx: &mut (),
    ) -> Result<Self, wire_mesh_wire::minicbor::decode::Error> {
        decode_repo_manifest(d).map_err(wire_mesh_wire::minicbor::decode::Error::custom)
    }
}

fn decode_repo_manifest(d: &mut Decoder<'_>) -> Result<RepoManifest, DecodeError> {
    let mut map = strict::MapDecoder::new(d)?;
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut visibility: Option<RepoVisibility> = None;
    let mut founder: Option<ActorId> = None;
    let mut founder_key: Option<IdentityKey> = None;
    let mut created_at: Option<u64> = None;
    let mut merge_policy: Option<MergePolicy> = None;
    let mut maintainers: Option<Vec<ActorId>> = None;
    let mut signature: Option<Vec<u8>> = None;
    while let Some(key) = map.next_key(d)? {
        match key {
            "name" => strict::set_once(&mut name, strict::text_value(d)?)?,
            "description" => strict::set_once(&mut description, strict::text_value(d)?)?,
            "visibility" => {
                let raw = strict::text_value(d)?;
                strict::set_once(&mut visibility, RepoVisibility::from_wire(&raw)?)?;
            }
            "founder" => strict::set_once(&mut founder, ActorId(decode_device_id(d)?))?,
            "founder-key" => strict::set_once(&mut founder_key, decode_identity_key(d)?)?,
            "created-at" => strict::set_once(&mut created_at, strict::uint_value(d)?)?,
            "merge-policy" => strict::set_once(&mut merge_policy, MergePolicy::decode_strict(d)?)?,
            "maintainers" => {
                let count = d
                    .array()
                    .map_err(DecodeError::from_minicbor)?
                    .ok_or(DecodeError::IndefiniteLength)?;
                let cap = usize::try_from(count)
                    .map_err(|_| DecodeError::Constraint("maintainers array too large"))?;
                let mut list = Vec::with_capacity(cap);
                for _ in 0..count {
                    list.push(ActorId(decode_device_id(d)?));
                }
                strict::set_once(&mut maintainers, list)?;
            }
            "signature" => strict::set_once(&mut signature, strict::bytes_value(d)?)?,
            other => return Err(DecodeError::UnknownKey(other.to_owned())),
        }
    }
    Ok(RepoManifest {
        name: name.ok_or(DecodeError::MissingField("name"))?,
        description: description.ok_or(DecodeError::MissingField("description"))?,
        visibility: visibility.ok_or(DecodeError::MissingField("visibility"))?,
        founder: founder.ok_or(DecodeError::MissingField("founder"))?,
        founder_key: founder_key.ok_or(DecodeError::MissingField("founder-key"))?,
        created_at: created_at.ok_or(DecodeError::MissingField("created-at"))?,
        merge_policy: merge_policy.ok_or(DecodeError::MissingField("merge-policy"))?,
        maintainers: maintainers.ok_or(DecodeError::MissingField("maintainers"))?,
        signature: signature.ok_or(DecodeError::MissingField("signature"))?,
    })
}

pub(crate) fn encoded_text_key(key: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = Encoder::new(&mut buf).str(key);
    buf
}

pub(crate) fn decode_device_id(
    d: &mut Decoder<'_>,
) -> Result<wire_mesh_wire::identity::DeviceId, DecodeError> {
    wire_mesh_wire::identity::DeviceId::decode(d, &mut ()).map_err(DecodeError::from_minicbor)
}

pub(crate) fn decode_identity_key(d: &mut Decoder<'_>) -> Result<IdentityKey, DecodeError> {
    IdentityKey::decode(d, &mut ()).map_err(DecodeError::from_minicbor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_core::adapters::NodeIdentity;
    use wire_mesh_wire::decode_exact;

    #[tokio::test]
    async fn signed_manifest_verifies_and_round_trips_cbor_and_json() {
        let founder = NodeIdentity::generate_ed25519();
        let co_maintainer = NodeIdentity::generate_es256();
        let policy = MergePolicy {
            quorum: 2,
            required_checks: vec!["unit".to_owned(), "clippy".to_owned()],
            require_signed_refs: true,
        };
        let manifest = RepoManifest::new_signed(
            "gitiverse",
            "Decentralised Git hosting over wire-mesh",
            RepoVisibility::Private,
            1_700_000_000_000,
            policy,
            vec![ActorId(*co_maintainer.device_id())],
            &founder,
        )
        .await
        .unwrap();

        manifest.verify(&founder).await.unwrap();
        manifest.verify(&co_maintainer).await.unwrap();

        let id1 = manifest.repo_id();
        let id2 = derive_repo_id(&manifest.founder, &manifest.name, manifest.created_at);
        assert_eq!(id1, id2);
        assert!(manifest.is_authority(&ActorId(*founder.device_id())));
        assert!(manifest.is_authority(&ActorId(*co_maintainer.device_id())));

        let cbor = manifest.encode_cbor();
        let decoded: RepoManifest = decode_exact(&cbor).unwrap();
        assert_eq!(decoded, manifest);

        let json = serde_json::to_string(&manifest).unwrap();
        let json_back: RepoManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(json_back, manifest);
    }

    #[tokio::test]
    async fn tampered_manifest_fails_verification() {
        let founder = NodeIdentity::generate_ed25519();
        let mut manifest = RepoManifest::new_signed(
            "gitiverse",
            "desc",
            RepoVisibility::Public,
            100,
            MergePolicy::default(),
            vec![],
            &founder,
        )
        .await
        .unwrap();

        manifest.visibility = RepoVisibility::Private;
        assert_eq!(
            manifest.verify(&founder).await.unwrap_err(),
            RepoError::BadSignature
        );
    }

    #[tokio::test]
    async fn spoofed_founder_key_fails_self_certification() {
        let founder = NodeIdentity::generate_ed25519();
        let attacker = NodeIdentity::generate_ed25519();
        let mut manifest = RepoManifest::new_signed(
            "gitiverse",
            "desc",
            RepoVisibility::Public,
            100,
            MergePolicy::default(),
            vec![],
            &founder,
        )
        .await
        .unwrap();

        manifest.founder = ActorId(*attacker.device_id());
        assert_eq!(
            manifest.verify(&founder).await.unwrap_err(),
            RepoError::FounderKeyMismatch
        );
    }

    #[tokio::test]
    async fn derive_repo_id_is_deterministic_and_distinct() {
        let a = ActorId::from_bytes([1; 32]);
        let b = ActorId::from_bytes([2; 32]);
        assert_eq!(
            derive_repo_id(&a, "repo", 10),
            derive_repo_id(&a, "repo", 10)
        );
        assert_ne!(
            derive_repo_id(&a, "repo", 10),
            derive_repo_id(&b, "repo", 10)
        );
        assert_ne!(
            derive_repo_id(&a, "repo", 10),
            derive_repo_id(&a, "repo2", 10)
        );
        assert_ne!(
            derive_repo_id(&a, "repo", 10),
            derive_repo_id(&a, "repo", 11)
        );
    }
}
