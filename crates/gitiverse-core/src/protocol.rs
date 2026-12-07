use std::collections::BTreeMap;

use thiserror::Error;
use wire_mesh_wire::management::{ManageCommand, ManageOk, ManageParams};
use wire_mesh_wire::minicbor::{Decode, Decoder, Encode, Encoder};
use wire_mesh_wire::tokens::CapabilityVerb;
use wire_mesh_wire::value::{CanonicalMap, CborValue, CdeMapBuilder};
use wire_mesh_wire::{DecodeError, decode_exact, strict, to_vec};

use crate::ids::{ActorId, CAP_CI, CAP_READ, CAP_WRITE, RepoId, decode_repo_id};
use crate::policy::RepoAction;
use crate::repo::{MergePolicy, RepoVisibility, decode_device_id, encoded_text_key};
use crate::sigrefs::SignedRefMap;

/// Current canonical wire protocol version for `exadev.io/gitiverse` management verbs.
pub const PROTOCOL_VERSION: u64 = 1;

pub const VERB_REPO_INFO: &str = "repo.info";
pub const VERB_REFS_LIST: &str = "refs.list";
pub const VERB_REFS_UPDATE: &str = "refs.update";
pub const VERB_PACK_FETCH: &str = "pack.fetch";
pub const VERB_PACK_PUSH: &str = "pack.push";
pub const VERB_COB_SYNC: &str = "cob.sync";
pub const VERB_CHECKS_LIST: &str = "checks.list";
pub const VERB_CHECKS_ATTEST: &str = "checks.attest";
pub const VERB_INVITE_REDEEM: &str = "invite.redeem";
pub const VERB_SYNC_ACK: &str = "sync.ack";

/// Protocol encoding, decoding, or capability mapping failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("wire decode error: {0}")]
    Decode(#[from] DecodeError),
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u64),
    #[error("unknown management verb {0:?}")]
    UnknownVerb(String),
    #[error("capability verb {presented:?} does not match command verb {command:?}")]
    CapabilityMismatch { presented: String, command: String },
    #[error("expected ManageParams::Json for gitiverse command")]
    UnexpectedManageParamsShape,
}

/// Maps a management command verb to its default [`RepoAction`].
#[must_use]
pub fn required_action_for_verb(verb: &str) -> Option<RepoAction> {
    match verb {
        VERB_REPO_INFO | VERB_REFS_LIST | VERB_PACK_FETCH | VERB_CHECKS_LIST
        | VERB_INVITE_REDEEM | VERB_SYNC_ACK => Some(RepoAction::Read),
        VERB_REFS_UPDATE | VERB_PACK_PUSH | VERB_COB_SYNC => Some(RepoAction::Write),
        VERB_CHECKS_ATTEST => Some(RepoAction::Ci),
        _ => None,
    }
}

/// Atomic compare-and-swap Git reference update entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefUpdate {
    pub name: String,
    pub old_oid: Option<String>,
    pub new_oid: Option<String>,
}

impl Encode<()> for RefUpdate {
    fn encode<W: wire_mesh_wire::minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), wire_mesh_wire::minicbor::encode::Error<W::Error>> {
        let mut builder = CdeMapBuilder::new();
        builder.push("name", &self.name.as_str());
        if let Some(old_oid) = &self.old_oid {
            builder.push("old-oid", &old_oid.as_str());
        }
        if let Some(new_oid) = &self.new_oid {
            builder.push("new-oid", &new_oid.as_str());
        }
        builder.write(e)
    }
}

impl Decode<'_, ()> for RefUpdate {
    fn decode(
        d: &mut Decoder<'_>,
        _ctx: &mut (),
    ) -> Result<Self, wire_mesh_wire::minicbor::decode::Error> {
        decode_ref_update(d).map_err(wire_mesh_wire::minicbor::decode::Error::custom)
    }
}

fn decode_ref_update(d: &mut Decoder<'_>) -> Result<RefUpdate, DecodeError> {
    let mut map = strict::MapDecoder::new(d)?;
    let mut name: Option<String> = None;
    let mut old_oid: Option<String> = None;
    let mut new_oid: Option<String> = None;
    while let Some(key) = map.next_key(d)? {
        match key {
            "name" => strict::set_once(&mut name, strict::text_value(d)?)?,
            "old-oid" => strict::set_once(&mut old_oid, strict::text_value(d)?)?,
            "new-oid" => strict::set_once(&mut new_oid, strict::text_value(d)?)?,
            other => return Err(DecodeError::UnknownKey(other.to_owned())),
        }
    }
    Ok(RefUpdate {
        name: name.ok_or(DecodeError::MissingField("name"))?,
        old_oid,
        new_oid,
    })
}

/// Versioned canonical CBOR requests for `exadev.io/gitiverse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitiverseRequest {
    RepoInfo {
        repo_id: RepoId,
    },
    RefsList {
        repo_id: RepoId,
        prefix: Option<String>,
    },
    RefsUpdate {
        repo_id: RepoId,
        updates: Vec<RefUpdate>,
        signed_refs: Option<SignedRefMap>,
    },
    PackFetch {
        repo_id: RepoId,
        wants: Vec<String>,
        haves: Vec<String>,
    },
    PackPush {
        repo_id: RepoId,
        pack_bytes: Vec<u8>,
        updates: Vec<RefUpdate>,
        signed_refs: Option<SignedRefMap>,
    },
    CobSync {
        repo_id: RepoId,
        kind: String,
        object_id: Option<String>,
        have_tips: Vec<String>,
        ops_cbor: Vec<Vec<u8>>,
    },
    ChecksList {
        repo_id: RepoId,
        commit_oid: String,
    },
    ChecksAttest {
        repo_id: RepoId,
        attestation_cbor: Vec<u8>,
    },
    InviteRedeem {
        repo_id: RepoId,
        invite_code: Vec<u8>,
    },
    SyncAck {
        repo_id: RepoId,
        invite_id: Option<String>,
    },
}

impl GitiverseRequest {
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            GitiverseRequest::RepoInfo { .. } => VERB_REPO_INFO,
            GitiverseRequest::RefsList { .. } => VERB_REFS_LIST,
            GitiverseRequest::RefsUpdate { .. } => VERB_REFS_UPDATE,
            GitiverseRequest::PackFetch { .. } => VERB_PACK_FETCH,
            GitiverseRequest::PackPush { .. } => VERB_PACK_PUSH,
            GitiverseRequest::CobSync { .. } => VERB_COB_SYNC,
            GitiverseRequest::ChecksList { .. } => VERB_CHECKS_LIST,
            GitiverseRequest::ChecksAttest { .. } => VERB_CHECKS_ATTEST,
            GitiverseRequest::InviteRedeem { .. } => VERB_INVITE_REDEEM,
            GitiverseRequest::SyncAck { .. } => VERB_SYNC_ACK,
        }
    }

    #[must_use]
    pub const fn repo_id(&self) -> RepoId {
        match self {
            GitiverseRequest::RepoInfo { repo_id }
            | GitiverseRequest::RefsList { repo_id, .. }
            | GitiverseRequest::RefsUpdate { repo_id, .. }
            | GitiverseRequest::PackFetch { repo_id, .. }
            | GitiverseRequest::PackPush { repo_id, .. }
            | GitiverseRequest::CobSync { repo_id, .. }
            | GitiverseRequest::ChecksList { repo_id, .. }
            | GitiverseRequest::ChecksAttest { repo_id, .. }
            | GitiverseRequest::InviteRedeem { repo_id, .. }
            | GitiverseRequest::SyncAck { repo_id, .. } => *repo_id,
        }
    }

    /// Returns the repository action required to execute this specific request.
    #[must_use]
    pub fn required_action(&self) -> RepoAction {
        match self {
            GitiverseRequest::RepoInfo { .. }
            | GitiverseRequest::RefsList { .. }
            | GitiverseRequest::PackFetch { .. }
            | GitiverseRequest::ChecksList { .. }
            | GitiverseRequest::InviteRedeem { .. }
            | GitiverseRequest::SyncAck { .. } => RepoAction::Read,
            GitiverseRequest::CobSync { ops_cbor, .. } if ops_cbor.is_empty() => RepoAction::Read,
            GitiverseRequest::RefsUpdate { .. }
            | GitiverseRequest::PackPush { .. }
            | GitiverseRequest::CobSync { .. } => RepoAction::Write,
            GitiverseRequest::ChecksAttest { .. } => RepoAction::Ci,
        }
    }

    /// Returns the wire-mesh capability verb associated with this request.
    #[must_use]
    pub fn capability_verb(&self) -> &'static str {
        match self.required_action() {
            RepoAction::Read => CAP_READ,
            RepoAction::Write => CAP_WRITE,
            RepoAction::Maintain => crate::ids::CAP_MAINTAIN,
            RepoAction::Ci => CAP_CI,
        }
    }

    #[must_use]
    pub fn encode_cbor(&self) -> Vec<u8> {
        to_vec(self)
    }

    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        Ok(decode_exact::<Self>(bytes)?)
    }

    /// Converts this request into a `wire-mesh` [`ManageCommand`] with canonical CBOR map params.
    #[must_use]
    pub fn to_manage_command(&self) -> ManageCommand {
        let bytes = self.encode_cbor();
        let params = match decode_exact::<CborValue>(&bytes) {
            Ok(CborValue::Map(map)) => string_map_from_cbor(map),
            _ => CanonicalMap::new(),
        };
        ManageCommand {
            verb: CapabilityVerb(self.capability_verb().to_owned()),
            params: ManageParams::Json(params),
        }
    }

    /// Decodes a `gitiverse` request from a [`ManageCommand`], checking the outer capability verb matches.
    pub fn from_manage_command(command: &ManageCommand) -> Result<Self, ProtocolError> {
        let ManageParams::Json(map) = &command.params else {
            return Err(ProtocolError::UnexpectedManageParamsShape);
        };
        let bytes = encode_string_cbor_map(map);
        let req = Self::decode_cbor(&bytes)?;
        let expected_cap = req.capability_verb();
        let presented = command.verb.0.as_str();
        let valid = match req.required_action() {
            RepoAction::Read => {
                matches!(presented, CAP_READ | CAP_WRITE | crate::ids::CAP_MAINTAIN)
            }
            RepoAction::Write => matches!(presented, CAP_WRITE | crate::ids::CAP_MAINTAIN),
            RepoAction::Maintain => presented == crate::ids::CAP_MAINTAIN,
            RepoAction::Ci => presented == expected_cap,
        };
        if !valid {
            return Err(ProtocolError::CapabilityMismatch {
                presented: command.verb.0.clone(),
                command: req.verb().to_owned(),
            });
        }
        Ok(req)
    }
}

impl Encode<()> for GitiverseRequest {
    fn encode<W: wire_mesh_wire::minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), wire_mesh_wire::minicbor::encode::Error<W::Error>> {
        let mut builder = CdeMapBuilder::new();
        builder.push("version", &PROTOCOL_VERSION);
        builder.push("verb", &self.verb());
        builder.push("repo-id", &self.repo_id());
        match self {
            GitiverseRequest::RepoInfo { .. } => {}
            GitiverseRequest::RefsList { prefix, .. } => {
                if let Some(prefix) = prefix {
                    builder.push("prefix", &prefix.as_str());
                }
            }
            GitiverseRequest::RefsUpdate {
                updates,
                signed_refs,
                ..
            } => {
                builder.push_raw(encoded_text_key("updates"), encode_encode_slice(updates));
                if let Some(sr) = signed_refs {
                    builder.push("signed-refs", sr);
                }
            }
            GitiverseRequest::PackFetch { wants, haves, .. } => {
                builder.push_raw(encoded_text_key("wants"), encode_str_slice(wants));
                builder.push_raw(encoded_text_key("haves"), encode_str_slice(haves));
            }
            GitiverseRequest::PackPush {
                pack_bytes,
                updates,
                signed_refs,
                ..
            } => {
                builder.push_bytes("pack-bytes", pack_bytes);
                builder.push_raw(encoded_text_key("updates"), encode_encode_slice(updates));
                if let Some(sr) = signed_refs {
                    builder.push("signed-refs", sr);
                }
            }
            GitiverseRequest::CobSync {
                kind,
                object_id,
                have_tips,
                ops_cbor,
                ..
            } => {
                builder.push("kind", &kind.as_str());
                if let Some(obj_id) = object_id {
                    builder.push("object-id", &obj_id.as_str());
                }
                builder.push_raw(encoded_text_key("have-tips"), encode_str_slice(have_tips));
                builder.push_raw(encoded_text_key("ops-cbor"), encode_bytes_slice(ops_cbor));
            }
            GitiverseRequest::ChecksList { commit_oid, .. } => {
                builder.push("commit-oid", &commit_oid.as_str());
            }
            GitiverseRequest::ChecksAttest {
                attestation_cbor, ..
            } => {
                builder.push_bytes("attestation-cbor", attestation_cbor);
            }
            GitiverseRequest::InviteRedeem { invite_code, .. } => {
                builder.push_bytes("invite-code", invite_code);
            }
            GitiverseRequest::SyncAck { invite_id, .. } => {
                if let Some(inv_id) = invite_id {
                    builder.push("invite-id", &inv_id.as_str());
                }
            }
        }
        builder.write(e)
    }
}

impl Decode<'_, ()> for GitiverseRequest {
    fn decode(
        d: &mut Decoder<'_>,
        _ctx: &mut (),
    ) -> Result<Self, wire_mesh_wire::minicbor::decode::Error> {
        decode_request(d).map_err(wire_mesh_wire::minicbor::decode::Error::custom)
    }
}

fn decode_request(d: &mut Decoder<'_>) -> Result<GitiverseRequest, DecodeError> {
    let mut map = strict::MapDecoder::new(d)?;
    let mut version: Option<u64> = None;
    let mut verb: Option<String> = None;
    let mut repo_id: Option<RepoId> = None;
    let mut prefix: Option<String> = None;
    let mut updates: Option<Vec<RefUpdate>> = None;
    let mut signed_refs: Option<SignedRefMap> = None;
    let mut wants: Option<Vec<String>> = None;
    let mut haves: Option<Vec<String>> = None;
    let mut pack_bytes: Option<Vec<u8>> = None;
    let mut kind: Option<String> = None;
    let mut object_id: Option<String> = None;
    let mut have_tips: Option<Vec<String>> = None;
    let mut ops_cbor: Option<Vec<Vec<u8>>> = None;
    let mut commit_oid: Option<String> = None;
    let mut attestation_cbor: Option<Vec<u8>> = None;
    let mut invite_code: Option<Vec<u8>> = None;
    let mut invite_id: Option<String> = None;

    while let Some(key) = map.next_key(d)? {
        match key {
            "version" => strict::set_once(&mut version, strict::uint_value(d)?)?,
            "verb" => strict::set_once(&mut verb, strict::text_value(d)?)?,
            "repo-id" => strict::set_once(&mut repo_id, decode_repo_id(d)?)?,
            "prefix" => strict::set_once(&mut prefix, strict::text_value(d)?)?,
            "updates" => strict::set_once(&mut updates, decode_ref_updates_array(d)?)?,
            "signed-refs" => strict::set_once(&mut signed_refs, SignedRefMap::decode_strict(d)?)?,
            "wants" => strict::set_once(&mut wants, decode_text_array(d)?)?,
            "haves" => strict::set_once(&mut haves, decode_text_array(d)?)?,
            "pack-bytes" => strict::set_once(&mut pack_bytes, strict::bytes_value(d)?)?,
            "kind" => strict::set_once(&mut kind, strict::text_value(d)?)?,
            "object-id" => strict::set_once(&mut object_id, strict::text_value(d)?)?,
            "have-tips" => strict::set_once(&mut have_tips, decode_text_array(d)?)?,
            "ops-cbor" => strict::set_once(&mut ops_cbor, decode_bytes_array(d)?)?,
            "commit-oid" => strict::set_once(&mut commit_oid, strict::text_value(d)?)?,
            "attestation-cbor" => strict::set_once(&mut attestation_cbor, strict::bytes_value(d)?)?,
            "invite-code" => strict::set_once(&mut invite_code, strict::bytes_value(d)?)?,
            "invite-id" => strict::set_once(&mut invite_id, strict::text_value(d)?)?,
            other => return Err(DecodeError::UnknownKey(other.to_owned())),
        }
    }

    let version = version.ok_or(DecodeError::MissingField("version"))?;
    if version != PROTOCOL_VERSION {
        return Err(DecodeError::Constraint("unsupported protocol version"));
    }
    let verb = verb.ok_or(DecodeError::MissingField("verb"))?;
    let repo_id = repo_id.ok_or(DecodeError::MissingField("repo-id"))?;

    match verb.as_str() {
        VERB_REPO_INFO => {
            ensure_absent("prefix", &prefix)?;
            ensure_absent("updates", &updates)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("wants", &wants)?;
            ensure_absent("haves", &haves)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("object-id", &object_id)?;
            ensure_absent("have-tips", &have_tips)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestation-cbor", &attestation_cbor)?;
            ensure_absent("invite-code", &invite_code)?;
            ensure_absent("invite-id", &invite_id)?;
            Ok(GitiverseRequest::RepoInfo { repo_id })
        }
        VERB_REFS_LIST => {
            ensure_absent("updates", &updates)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("wants", &wants)?;
            ensure_absent("haves", &haves)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("object-id", &object_id)?;
            ensure_absent("have-tips", &have_tips)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestation-cbor", &attestation_cbor)?;
            ensure_absent("invite-code", &invite_code)?;
            ensure_absent("invite-id", &invite_id)?;
            Ok(GitiverseRequest::RefsList { repo_id, prefix })
        }
        VERB_REFS_UPDATE => {
            ensure_absent("prefix", &prefix)?;
            ensure_absent("wants", &wants)?;
            ensure_absent("haves", &haves)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("object-id", &object_id)?;
            ensure_absent("have-tips", &have_tips)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestation-cbor", &attestation_cbor)?;
            ensure_absent("invite-code", &invite_code)?;
            ensure_absent("invite-id", &invite_id)?;
            Ok(GitiverseRequest::RefsUpdate {
                repo_id,
                updates: updates.ok_or(DecodeError::MissingField("updates"))?,
                signed_refs,
            })
        }
        VERB_PACK_FETCH => {
            ensure_absent("prefix", &prefix)?;
            ensure_absent("updates", &updates)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("object-id", &object_id)?;
            ensure_absent("have-tips", &have_tips)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestation-cbor", &attestation_cbor)?;
            ensure_absent("invite-code", &invite_code)?;
            ensure_absent("invite-id", &invite_id)?;
            Ok(GitiverseRequest::PackFetch {
                repo_id,
                wants: wants.ok_or(DecodeError::MissingField("wants"))?,
                haves: haves.ok_or(DecodeError::MissingField("haves"))?,
            })
        }
        VERB_PACK_PUSH => {
            ensure_absent("prefix", &prefix)?;
            ensure_absent("wants", &wants)?;
            ensure_absent("haves", &haves)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("object-id", &object_id)?;
            ensure_absent("have-tips", &have_tips)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestation-cbor", &attestation_cbor)?;
            ensure_absent("invite-code", &invite_code)?;
            ensure_absent("invite-id", &invite_id)?;
            Ok(GitiverseRequest::PackPush {
                repo_id,
                pack_bytes: pack_bytes.ok_or(DecodeError::MissingField("pack-bytes"))?,
                updates: updates.ok_or(DecodeError::MissingField("updates"))?,
                signed_refs,
            })
        }
        VERB_COB_SYNC => {
            ensure_absent("prefix", &prefix)?;
            ensure_absent("updates", &updates)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("wants", &wants)?;
            ensure_absent("haves", &haves)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestation-cbor", &attestation_cbor)?;
            ensure_absent("invite-code", &invite_code)?;
            ensure_absent("invite-id", &invite_id)?;
            Ok(GitiverseRequest::CobSync {
                repo_id,
                kind: kind.ok_or(DecodeError::MissingField("kind"))?,
                object_id,
                have_tips: have_tips.ok_or(DecodeError::MissingField("have-tips"))?,
                ops_cbor: ops_cbor.ok_or(DecodeError::MissingField("ops-cbor"))?,
            })
        }
        VERB_CHECKS_LIST => {
            ensure_absent("prefix", &prefix)?;
            ensure_absent("updates", &updates)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("wants", &wants)?;
            ensure_absent("haves", &haves)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("object-id", &object_id)?;
            ensure_absent("have-tips", &have_tips)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("attestation-cbor", &attestation_cbor)?;
            ensure_absent("invite-code", &invite_code)?;
            ensure_absent("invite-id", &invite_id)?;
            Ok(GitiverseRequest::ChecksList {
                repo_id,
                commit_oid: commit_oid.ok_or(DecodeError::MissingField("commit-oid"))?,
            })
        }
        VERB_CHECKS_ATTEST => {
            ensure_absent("prefix", &prefix)?;
            ensure_absent("updates", &updates)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("wants", &wants)?;
            ensure_absent("haves", &haves)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("object-id", &object_id)?;
            ensure_absent("have-tips", &have_tips)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("invite-code", &invite_code)?;
            ensure_absent("invite-id", &invite_id)?;
            Ok(GitiverseRequest::ChecksAttest {
                repo_id,
                attestation_cbor: attestation_cbor
                    .ok_or(DecodeError::MissingField("attestation-cbor"))?,
            })
        }
        VERB_INVITE_REDEEM => {
            ensure_absent("prefix", &prefix)?;
            ensure_absent("updates", &updates)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("wants", &wants)?;
            ensure_absent("haves", &haves)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("object-id", &object_id)?;
            ensure_absent("have-tips", &have_tips)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestation-cbor", &attestation_cbor)?;
            ensure_absent("invite-id", &invite_id)?;
            Ok(GitiverseRequest::InviteRedeem {
                repo_id,
                invite_code: invite_code.ok_or(DecodeError::MissingField("invite-code"))?,
            })
        }
        VERB_SYNC_ACK => {
            ensure_absent("prefix", &prefix)?;
            ensure_absent("updates", &updates)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("wants", &wants)?;
            ensure_absent("haves", &haves)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("object-id", &object_id)?;
            ensure_absent("have-tips", &have_tips)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestation-cbor", &attestation_cbor)?;
            ensure_absent("invite-code", &invite_code)?;
            Ok(GitiverseRequest::SyncAck { repo_id, invite_id })
        }
        _ => Err(DecodeError::UnknownKey(verb)),
    }
}

/// Versioned canonical CBOR responses for `exadev.io/gitiverse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitiverseResponse {
    RepoInfo {
        repo_id: RepoId,
        name: String,
        description: String,
        visibility: RepoVisibility,
        founder: ActorId,
        merge_policy: MergePolicy,
        maintainers: Vec<ActorId>,
    },
    RefsList {
        repo_id: RepoId,
        refs: BTreeMap<String, String>,
        signed_refs: Option<SignedRefMap>,
    },
    RefsUpdate {
        repo_id: RepoId,
        updated: Vec<String>,
    },
    PackFetch {
        repo_id: RepoId,
        pack_bytes: Vec<u8>,
        refs: BTreeMap<String, String>,
    },
    PackPush {
        repo_id: RepoId,
        accepted_refs: Vec<String>,
    },
    CobSync {
        repo_id: RepoId,
        kind: String,
        ops_cbor: Vec<Vec<u8>>,
        tips: Vec<String>,
    },
    ChecksList {
        repo_id: RepoId,
        commit_oid: String,
        attestations_cbor: Vec<Vec<u8>>,
    },
    ChecksAttest {
        repo_id: RepoId,
        accepted: bool,
    },
    InviteRedeem {
        repo_id: RepoId,
        granted_token_cbor: Vec<u8>,
        capability: String,
    },
    SyncAck {
        repo_id: RepoId,
        acknowledged: bool,
    },
}

impl GitiverseResponse {
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            GitiverseResponse::RepoInfo { .. } => VERB_REPO_INFO,
            GitiverseResponse::RefsList { .. } => VERB_REFS_LIST,
            GitiverseResponse::RefsUpdate { .. } => VERB_REFS_UPDATE,
            GitiverseResponse::PackFetch { .. } => VERB_PACK_FETCH,
            GitiverseResponse::PackPush { .. } => VERB_PACK_PUSH,
            GitiverseResponse::CobSync { .. } => VERB_COB_SYNC,
            GitiverseResponse::ChecksList { .. } => VERB_CHECKS_LIST,
            GitiverseResponse::ChecksAttest { .. } => VERB_CHECKS_ATTEST,
            GitiverseResponse::InviteRedeem { .. } => VERB_INVITE_REDEEM,
            GitiverseResponse::SyncAck { .. } => VERB_SYNC_ACK,
        }
    }

    #[must_use]
    pub const fn repo_id(&self) -> RepoId {
        match self {
            GitiverseResponse::RepoInfo { repo_id, .. }
            | GitiverseResponse::RefsList { repo_id, .. }
            | GitiverseResponse::RefsUpdate { repo_id, .. }
            | GitiverseResponse::PackFetch { repo_id, .. }
            | GitiverseResponse::PackPush { repo_id, .. }
            | GitiverseResponse::CobSync { repo_id, .. }
            | GitiverseResponse::ChecksList { repo_id, .. }
            | GitiverseResponse::ChecksAttest { repo_id, .. }
            | GitiverseResponse::InviteRedeem { repo_id, .. }
            | GitiverseResponse::SyncAck { repo_id, .. } => *repo_id,
        }
    }

    #[must_use]
    pub fn encode_cbor(&self) -> Vec<u8> {
        to_vec(self)
    }

    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        Ok(decode_exact::<Self>(bytes)?)
    }

    /// Converts this response into a `wire-mesh` [`ManageOk`] carrying all fields in canonical CDE order.
    #[must_use]
    pub fn to_manage_ok(&self) -> ManageOk {
        let bytes = self.encode_cbor();
        let extra = match decode_exact::<CborValue>(&bytes) {
            Ok(CborValue::Map(map)) => string_map_from_cbor(map),
            _ => CanonicalMap::new(),
        };
        ManageOk { extra }
    }

    /// Decodes a [`GitiverseResponse`] from a `wire-mesh` [`ManageOk`].
    pub fn from_manage_ok(ok: &ManageOk) -> Result<Self, ProtocolError> {
        let bytes = encode_string_cbor_map(&ok.extra);
        Self::decode_cbor(&bytes)
    }
}

impl Encode<()> for GitiverseResponse {
    fn encode<W: wire_mesh_wire::minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), wire_mesh_wire::minicbor::encode::Error<W::Error>> {
        let mut builder = CdeMapBuilder::new();
        builder.push("version", &PROTOCOL_VERSION);
        builder.push("verb", &self.verb());
        builder.push("repo-id", &self.repo_id());
        match self {
            GitiverseResponse::RepoInfo {
                name,
                description,
                visibility,
                founder,
                merge_policy,
                maintainers,
                ..
            } => {
                builder.push("name", &name.as_str());
                builder.push("description", &description.as_str());
                builder.push("visibility", visibility);
                builder.push("founder", founder);
                builder.push("merge-policy", merge_policy);
                builder.push_raw(
                    encoded_text_key("maintainers"),
                    encode_encode_slice(maintainers),
                );
            }
            GitiverseResponse::RefsList {
                refs, signed_refs, ..
            } => {
                builder.push_raw(encoded_text_key("refs"), encode_text_map(refs));
                if let Some(sr) = signed_refs {
                    builder.push("signed-refs", sr);
                }
            }
            GitiverseResponse::RefsUpdate { updated, .. } => {
                builder.push_raw(encoded_text_key("updated"), encode_str_slice(updated));
            }
            GitiverseResponse::PackFetch {
                pack_bytes, refs, ..
            } => {
                builder.push_bytes("pack-bytes", pack_bytes);
                builder.push_raw(encoded_text_key("refs"), encode_text_map(refs));
            }
            GitiverseResponse::PackPush { accepted_refs, .. } => {
                builder.push_raw(
                    encoded_text_key("accepted-refs"),
                    encode_str_slice(accepted_refs),
                );
            }
            GitiverseResponse::CobSync {
                kind,
                ops_cbor,
                tips,
                ..
            } => {
                builder.push("kind", &kind.as_str());
                builder.push_raw(encoded_text_key("ops-cbor"), encode_bytes_slice(ops_cbor));
                builder.push_raw(encoded_text_key("tips"), encode_str_slice(tips));
            }
            GitiverseResponse::ChecksList {
                commit_oid,
                attestations_cbor,
                ..
            } => {
                builder.push("commit-oid", &commit_oid.as_str());
                builder.push_raw(
                    encoded_text_key("attestations-cbor"),
                    encode_bytes_slice(attestations_cbor),
                );
            }
            GitiverseResponse::ChecksAttest { accepted, .. } => {
                builder.push("accepted", accepted);
            }
            GitiverseResponse::InviteRedeem {
                granted_token_cbor,
                capability,
                ..
            } => {
                builder.push_bytes("granted-token-cbor", granted_token_cbor);
                builder.push("capability", &capability.as_str());
            }
            GitiverseResponse::SyncAck { acknowledged, .. } => {
                builder.push("acknowledged", acknowledged);
            }
        }
        builder.write(e)
    }
}

impl Decode<'_, ()> for GitiverseResponse {
    fn decode(
        d: &mut Decoder<'_>,
        _ctx: &mut (),
    ) -> Result<Self, wire_mesh_wire::minicbor::decode::Error> {
        decode_response(d).map_err(wire_mesh_wire::minicbor::decode::Error::custom)
    }
}

fn decode_response(d: &mut Decoder<'_>) -> Result<GitiverseResponse, DecodeError> {
    let mut map = strict::MapDecoder::new(d)?;
    let mut version: Option<u64> = None;
    let mut verb: Option<String> = None;
    let mut repo_id: Option<RepoId> = None;
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut visibility: Option<RepoVisibility> = None;
    let mut founder: Option<ActorId> = None;
    let mut merge_policy: Option<MergePolicy> = None;
    let mut maintainers: Option<Vec<ActorId>> = None;
    let mut refs: Option<BTreeMap<String, String>> = None;
    let mut signed_refs: Option<SignedRefMap> = None;
    let mut updated: Option<Vec<String>> = None;
    let mut pack_bytes: Option<Vec<u8>> = None;
    let mut accepted_refs: Option<Vec<String>> = None;
    let mut kind: Option<String> = None;
    let mut ops_cbor: Option<Vec<Vec<u8>>> = None;
    let mut tips: Option<Vec<String>> = None;
    let mut commit_oid: Option<String> = None;
    let mut attestations_cbor: Option<Vec<Vec<u8>>> = None;
    let mut accepted: Option<bool> = None;
    let mut granted_token_cbor: Option<Vec<u8>> = None;
    let mut capability: Option<String> = None;
    let mut acknowledged: Option<bool> = None;

    while let Some(key) = map.next_key(d)? {
        match key {
            "version" => strict::set_once(&mut version, strict::uint_value(d)?)?,
            "verb" => strict::set_once(&mut verb, strict::text_value(d)?)?,
            "repo-id" => strict::set_once(&mut repo_id, decode_repo_id(d)?)?,
            "name" => strict::set_once(&mut name, strict::text_value(d)?)?,
            "description" => strict::set_once(&mut description, strict::text_value(d)?)?,
            "visibility" => {
                let raw = strict::text_value(d)?;
                strict::set_once(&mut visibility, RepoVisibility::from_wire(&raw)?)?;
            }
            "founder" => strict::set_once(&mut founder, ActorId(decode_device_id(d)?))?,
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
            "refs" => strict::set_once(&mut refs, decode_text_map(d)?)?,
            "signed-refs" => strict::set_once(&mut signed_refs, SignedRefMap::decode_strict(d)?)?,
            "updated" => strict::set_once(&mut updated, decode_text_array(d)?)?,
            "pack-bytes" => strict::set_once(&mut pack_bytes, strict::bytes_value(d)?)?,
            "accepted-refs" => strict::set_once(&mut accepted_refs, decode_text_array(d)?)?,
            "kind" => strict::set_once(&mut kind, strict::text_value(d)?)?,
            "ops-cbor" => strict::set_once(&mut ops_cbor, decode_bytes_array(d)?)?,
            "tips" => strict::set_once(&mut tips, decode_text_array(d)?)?,
            "commit-oid" => strict::set_once(&mut commit_oid, strict::text_value(d)?)?,
            "attestations-cbor" => {
                strict::set_once(&mut attestations_cbor, decode_bytes_array(d)?)?
            }
            "accepted" => {
                let b = d.bool().map_err(DecodeError::from_minicbor)?;
                strict::set_once(&mut accepted, b)?;
            }
            "granted-token-cbor" => {
                strict::set_once(&mut granted_token_cbor, strict::bytes_value(d)?)?
            }
            "capability" => strict::set_once(&mut capability, strict::text_value(d)?)?,
            "acknowledged" => {
                let b = d.bool().map_err(DecodeError::from_minicbor)?;
                strict::set_once(&mut acknowledged, b)?;
            }
            other => return Err(DecodeError::UnknownKey(other.to_owned())),
        }
    }

    let version = version.ok_or(DecodeError::MissingField("version"))?;
    if version != PROTOCOL_VERSION {
        return Err(DecodeError::Constraint("unsupported protocol version"));
    }
    let verb = verb.ok_or(DecodeError::MissingField("verb"))?;
    let repo_id = repo_id.ok_or(DecodeError::MissingField("repo-id"))?;

    match verb.as_str() {
        VERB_REPO_INFO => {
            ensure_absent("refs", &refs)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("updated", &updated)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("accepted-refs", &accepted_refs)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("tips", &tips)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestations-cbor", &attestations_cbor)?;
            ensure_absent("accepted", &accepted)?;
            ensure_absent("granted-token-cbor", &granted_token_cbor)?;
            ensure_absent("capability", &capability)?;
            ensure_absent("acknowledged", &acknowledged)?;
            Ok(GitiverseResponse::RepoInfo {
                repo_id,
                name: name.ok_or(DecodeError::MissingField("name"))?,
                description: description.ok_or(DecodeError::MissingField("description"))?,
                visibility: visibility.ok_or(DecodeError::MissingField("visibility"))?,
                founder: founder.ok_or(DecodeError::MissingField("founder"))?,
                merge_policy: merge_policy.ok_or(DecodeError::MissingField("merge-policy"))?,
                maintainers: maintainers.ok_or(DecodeError::MissingField("maintainers"))?,
            })
        }
        VERB_REFS_LIST => {
            ensure_absent("name", &name)?;
            ensure_absent("description", &description)?;
            ensure_absent("visibility", &visibility)?;
            ensure_absent("founder", &founder)?;
            ensure_absent("merge-policy", &merge_policy)?;
            ensure_absent("maintainers", &maintainers)?;
            ensure_absent("updated", &updated)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("accepted-refs", &accepted_refs)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("tips", &tips)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestations-cbor", &attestations_cbor)?;
            ensure_absent("accepted", &accepted)?;
            ensure_absent("granted-token-cbor", &granted_token_cbor)?;
            ensure_absent("capability", &capability)?;
            ensure_absent("acknowledged", &acknowledged)?;
            Ok(GitiverseResponse::RefsList {
                repo_id,
                refs: refs.ok_or(DecodeError::MissingField("refs"))?,
                signed_refs,
            })
        }
        VERB_REFS_UPDATE => {
            ensure_absent("name", &name)?;
            ensure_absent("description", &description)?;
            ensure_absent("visibility", &visibility)?;
            ensure_absent("founder", &founder)?;
            ensure_absent("merge-policy", &merge_policy)?;
            ensure_absent("maintainers", &maintainers)?;
            ensure_absent("refs", &refs)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("accepted-refs", &accepted_refs)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("tips", &tips)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestations-cbor", &attestations_cbor)?;
            ensure_absent("accepted", &accepted)?;
            ensure_absent("granted-token-cbor", &granted_token_cbor)?;
            ensure_absent("capability", &capability)?;
            ensure_absent("acknowledged", &acknowledged)?;
            Ok(GitiverseResponse::RefsUpdate {
                repo_id,
                updated: updated.ok_or(DecodeError::MissingField("updated"))?,
            })
        }
        VERB_PACK_FETCH => {
            ensure_absent("name", &name)?;
            ensure_absent("description", &description)?;
            ensure_absent("visibility", &visibility)?;
            ensure_absent("founder", &founder)?;
            ensure_absent("merge-policy", &merge_policy)?;
            ensure_absent("maintainers", &maintainers)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("updated", &updated)?;
            ensure_absent("accepted-refs", &accepted_refs)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("tips", &tips)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestations-cbor", &attestations_cbor)?;
            ensure_absent("accepted", &accepted)?;
            ensure_absent("granted-token-cbor", &granted_token_cbor)?;
            ensure_absent("capability", &capability)?;
            ensure_absent("acknowledged", &acknowledged)?;
            Ok(GitiverseResponse::PackFetch {
                repo_id,
                pack_bytes: pack_bytes.ok_or(DecodeError::MissingField("pack-bytes"))?,
                refs: refs.ok_or(DecodeError::MissingField("refs"))?,
            })
        }
        VERB_PACK_PUSH => {
            ensure_absent("name", &name)?;
            ensure_absent("description", &description)?;
            ensure_absent("visibility", &visibility)?;
            ensure_absent("founder", &founder)?;
            ensure_absent("merge-policy", &merge_policy)?;
            ensure_absent("maintainers", &maintainers)?;
            ensure_absent("refs", &refs)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("updated", &updated)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("tips", &tips)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestations-cbor", &attestations_cbor)?;
            ensure_absent("accepted", &accepted)?;
            ensure_absent("granted-token-cbor", &granted_token_cbor)?;
            ensure_absent("capability", &capability)?;
            ensure_absent("acknowledged", &acknowledged)?;
            Ok(GitiverseResponse::PackPush {
                repo_id,
                accepted_refs: accepted_refs.ok_or(DecodeError::MissingField("accepted-refs"))?,
            })
        }
        VERB_COB_SYNC => {
            ensure_absent("name", &name)?;
            ensure_absent("description", &description)?;
            ensure_absent("visibility", &visibility)?;
            ensure_absent("founder", &founder)?;
            ensure_absent("merge-policy", &merge_policy)?;
            ensure_absent("maintainers", &maintainers)?;
            ensure_absent("refs", &refs)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("updated", &updated)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("accepted-refs", &accepted_refs)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestations-cbor", &attestations_cbor)?;
            ensure_absent("accepted", &accepted)?;
            ensure_absent("granted-token-cbor", &granted_token_cbor)?;
            ensure_absent("capability", &capability)?;
            ensure_absent("acknowledged", &acknowledged)?;
            Ok(GitiverseResponse::CobSync {
                repo_id,
                kind: kind.ok_or(DecodeError::MissingField("kind"))?,
                ops_cbor: ops_cbor.ok_or(DecodeError::MissingField("ops-cbor"))?,
                tips: tips.ok_or(DecodeError::MissingField("tips"))?,
            })
        }
        VERB_CHECKS_LIST => {
            ensure_absent("name", &name)?;
            ensure_absent("description", &description)?;
            ensure_absent("visibility", &visibility)?;
            ensure_absent("founder", &founder)?;
            ensure_absent("merge-policy", &merge_policy)?;
            ensure_absent("maintainers", &maintainers)?;
            ensure_absent("refs", &refs)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("updated", &updated)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("accepted-refs", &accepted_refs)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("tips", &tips)?;
            ensure_absent("accepted", &accepted)?;
            ensure_absent("granted-token-cbor", &granted_token_cbor)?;
            ensure_absent("capability", &capability)?;
            ensure_absent("acknowledged", &acknowledged)?;
            Ok(GitiverseResponse::ChecksList {
                repo_id,
                commit_oid: commit_oid.ok_or(DecodeError::MissingField("commit-oid"))?,
                attestations_cbor: attestations_cbor
                    .ok_or(DecodeError::MissingField("attestations-cbor"))?,
            })
        }
        VERB_CHECKS_ATTEST => {
            ensure_absent("name", &name)?;
            ensure_absent("description", &description)?;
            ensure_absent("visibility", &visibility)?;
            ensure_absent("founder", &founder)?;
            ensure_absent("merge-policy", &merge_policy)?;
            ensure_absent("maintainers", &maintainers)?;
            ensure_absent("refs", &refs)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("updated", &updated)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("accepted-refs", &accepted_refs)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("tips", &tips)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestations-cbor", &attestations_cbor)?;
            ensure_absent("granted-token-cbor", &granted_token_cbor)?;
            ensure_absent("capability", &capability)?;
            ensure_absent("acknowledged", &acknowledged)?;
            Ok(GitiverseResponse::ChecksAttest {
                repo_id,
                accepted: accepted.ok_or(DecodeError::MissingField("accepted"))?,
            })
        }
        VERB_INVITE_REDEEM => {
            ensure_absent("name", &name)?;
            ensure_absent("description", &description)?;
            ensure_absent("visibility", &visibility)?;
            ensure_absent("founder", &founder)?;
            ensure_absent("merge-policy", &merge_policy)?;
            ensure_absent("maintainers", &maintainers)?;
            ensure_absent("refs", &refs)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("updated", &updated)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("accepted-refs", &accepted_refs)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("tips", &tips)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestations-cbor", &attestations_cbor)?;
            ensure_absent("accepted", &accepted)?;
            ensure_absent("acknowledged", &acknowledged)?;
            Ok(GitiverseResponse::InviteRedeem {
                repo_id,
                granted_token_cbor: granted_token_cbor
                    .ok_or(DecodeError::MissingField("granted-token-cbor"))?,
                capability: capability.ok_or(DecodeError::MissingField("capability"))?,
            })
        }
        VERB_SYNC_ACK => {
            ensure_absent("name", &name)?;
            ensure_absent("description", &description)?;
            ensure_absent("visibility", &visibility)?;
            ensure_absent("founder", &founder)?;
            ensure_absent("merge-policy", &merge_policy)?;
            ensure_absent("maintainers", &maintainers)?;
            ensure_absent("refs", &refs)?;
            ensure_absent("signed-refs", &signed_refs)?;
            ensure_absent("updated", &updated)?;
            ensure_absent("pack-bytes", &pack_bytes)?;
            ensure_absent("accepted-refs", &accepted_refs)?;
            ensure_absent("kind", &kind)?;
            ensure_absent("ops-cbor", &ops_cbor)?;
            ensure_absent("tips", &tips)?;
            ensure_absent("commit-oid", &commit_oid)?;
            ensure_absent("attestations-cbor", &attestations_cbor)?;
            ensure_absent("accepted", &accepted)?;
            ensure_absent("granted-token-cbor", &granted_token_cbor)?;
            ensure_absent("capability", &capability)?;
            Ok(GitiverseResponse::SyncAck {
                repo_id,
                acknowledged: acknowledged.ok_or(DecodeError::MissingField("acknowledged"))?,
            })
        }
        _ => Err(DecodeError::UnknownKey(verb)),
    }
}

fn ensure_absent<T>(field: &'static str, slot: &Option<T>) -> Result<(), DecodeError> {
    if slot.is_some() {
        return Err(DecodeError::UnknownKey(field.to_owned()));
    }
    Ok(())
}

fn encode_str_slice(items: &[String]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut enc = Encoder::new(&mut buf);
    let _ = enc.array(items.len() as u64);
    for item in items {
        let _ = enc.str(item);
    }
    buf
}

fn encode_bytes_slice(items: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut enc = Encoder::new(&mut buf);
    let _ = enc.array(items.len() as u64);
    for item in items {
        let _ = enc.bytes(item);
    }
    buf
}

fn encode_encode_slice<T: Encode<()>>(items: &[T]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut enc = Encoder::new(&mut buf);
    let _ = enc.array(items.len() as u64);
    for item in items {
        let _ = item.encode(&mut enc, &mut ());
    }
    buf
}

fn encode_text_map(entries: &BTreeMap<String, String>) -> Vec<u8> {
    let mut builder = CdeMapBuilder::new();
    for (k, v) in entries {
        builder.push(k.as_str(), &v.as_str());
    }
    let mut buf = Vec::new();
    let mut enc = Encoder::new(&mut buf);
    let _ = builder.write(&mut enc);
    buf
}

fn decode_text_array(d: &mut Decoder<'_>) -> Result<Vec<String>, DecodeError> {
    let count = d
        .array()
        .map_err(DecodeError::from_minicbor)?
        .ok_or(DecodeError::IndefiniteLength)?;
    let cap =
        usize::try_from(count).map_err(|_| DecodeError::Constraint("text array exceeds usize"))?;
    let mut out = Vec::with_capacity(cap);
    for _ in 0..count {
        out.push(strict::text_value(d)?);
    }
    Ok(out)
}

fn decode_bytes_array(d: &mut Decoder<'_>) -> Result<Vec<Vec<u8>>, DecodeError> {
    let count = d
        .array()
        .map_err(DecodeError::from_minicbor)?
        .ok_or(DecodeError::IndefiniteLength)?;
    let cap =
        usize::try_from(count).map_err(|_| DecodeError::Constraint("bytes array exceeds usize"))?;
    let mut out = Vec::with_capacity(cap);
    for _ in 0..count {
        out.push(strict::bytes_value(d)?);
    }
    Ok(out)
}

fn decode_ref_updates_array(d: &mut Decoder<'_>) -> Result<Vec<RefUpdate>, DecodeError> {
    let count = d
        .array()
        .map_err(DecodeError::from_minicbor)?
        .ok_or(DecodeError::IndefiniteLength)?;
    let cap = usize::try_from(count)
        .map_err(|_| DecodeError::Constraint("ref updates array exceeds usize"))?;
    let mut out = Vec::with_capacity(cap);
    for _ in 0..count {
        out.push(decode_ref_update(d)?);
    }
    Ok(out)
}

fn decode_text_map(d: &mut Decoder<'_>) -> Result<BTreeMap<String, String>, DecodeError> {
    let mut map = strict::MapDecoder::new(d)?;
    let mut out = BTreeMap::new();
    while let Some(key) = map.next_key(d)? {
        let value = strict::text_value(d)?;
        out.insert(key.to_owned(), value);
    }
    Ok(out)
}

fn string_map_from_cbor(
    map: CanonicalMap<CborValue, CborValue>,
) -> CanonicalMap<String, CborValue> {
    let mut out = CanonicalMap::new();
    for (k, v) in map {
        if let CborValue::Text(key) = k {
            let _ = out.insert(key, v);
        }
    }
    out
}

fn encode_string_cbor_map(map: &CanonicalMap<String, CborValue>) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut enc = Encoder::new(&mut buf);
    let _ = enc.map(map.len() as u64);
    for (k, v) in map.iter() {
        let _ = enc.str(k);
        let _ = v.encode(&mut enc, &mut ());
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_core::adapters::NodeIdentity;
    use wire_mesh_core::ports::Identity;

    #[tokio::test]
    async fn all_request_and_response_variants_round_trip_canonically() {
        let signer = NodeIdentity::generate_ed25519();
        let repo_id = RepoId::from_bytes([0x33; 32]);
        let mut refs = BTreeMap::new();
        refs.insert("refs/heads/main".to_owned(), "a".repeat(40));
        let signed_refs = SignedRefMap::sign(repo_id, refs.clone(), 4, 2_000, &signer)
            .await
            .unwrap();

        let requests = vec![
            GitiverseRequest::RepoInfo { repo_id },
            GitiverseRequest::RefsList {
                repo_id,
                prefix: Some("refs/heads/".to_owned()),
            },
            GitiverseRequest::RefsUpdate {
                repo_id,
                updates: vec![RefUpdate {
                    name: "refs/heads/main".to_owned(),
                    old_oid: None,
                    new_oid: Some("a".repeat(40)),
                }],
                signed_refs: Some(signed_refs.clone()),
            },
            GitiverseRequest::PackFetch {
                repo_id,
                wants: vec!["a".repeat(40)],
                haves: vec!["b".repeat(40)],
            },
            GitiverseRequest::PackPush {
                repo_id,
                pack_bytes: b"PACK\0\0\0\x02".to_vec(),
                updates: vec![RefUpdate {
                    name: "refs/heads/dev".to_owned(),
                    old_oid: Some("b".repeat(40)),
                    new_oid: Some("a".repeat(40)),
                }],
                signed_refs: None,
            },
            GitiverseRequest::CobSync {
                repo_id,
                kind: "issue".to_owned(),
                object_id: Some("c".repeat(64)),
                have_tips: vec!["d".repeat(64)],
                ops_cbor: vec![vec![1, 2, 3]],
            },
            GitiverseRequest::ChecksList {
                repo_id,
                commit_oid: "e".repeat(40),
            },
            GitiverseRequest::ChecksAttest {
                repo_id,
                attestation_cbor: vec![0xa1, 0x61, b'x', 0x01],
            },
            GitiverseRequest::InviteRedeem {
                repo_id,
                invite_code: vec![0x42; 16],
            },
            GitiverseRequest::SyncAck {
                repo_id,
                invite_id: Some("a".repeat(32)),
            },
            GitiverseRequest::SyncAck {
                repo_id,
                invite_id: None,
            },
        ];

        for req in requests {
            let bytes = req.encode_cbor();
            let decoded = GitiverseRequest::decode_cbor(&bytes).unwrap();
            assert_eq!(decoded, req);
            assert_eq!(decoded.encode_cbor(), bytes);

            let manage_cmd = req.to_manage_command();
            let round_tripped = GitiverseRequest::from_manage_command(&manage_cmd).unwrap();
            assert_eq!(round_tripped, req);
        }

        let responses = vec![
            GitiverseResponse::RepoInfo {
                repo_id,
                name: "gitiverse".to_owned(),
                description: "repo".to_owned(),
                visibility: RepoVisibility::Public,
                founder: ActorId(*signer.device_id()),
                merge_policy: MergePolicy::default(),
                maintainers: vec![ActorId(*signer.device_id())],
            },
            GitiverseResponse::RefsList {
                repo_id,
                refs: refs.clone(),
                signed_refs: Some(signed_refs),
            },
            GitiverseResponse::RefsUpdate {
                repo_id,
                updated: vec!["refs/heads/main".to_owned()],
            },
            GitiverseResponse::PackFetch {
                repo_id,
                pack_bytes: vec![1, 2, 3, 4],
                refs,
            },
            GitiverseResponse::PackPush {
                repo_id,
                accepted_refs: vec!["refs/heads/dev".to_owned()],
            },
            GitiverseResponse::CobSync {
                repo_id,
                kind: "patch".to_owned(),
                ops_cbor: vec![vec![5, 6]],
                tips: vec!["f".repeat(64)],
            },
            GitiverseResponse::ChecksList {
                repo_id,
                commit_oid: "e".repeat(40),
                attestations_cbor: vec![vec![7, 8]],
            },
            GitiverseResponse::ChecksAttest {
                repo_id,
                accepted: true,
            },
            GitiverseResponse::InviteRedeem {
                repo_id,
                granted_token_cbor: vec![0x84, 0x40],
                capability: CAP_READ.to_owned(),
            },
            GitiverseResponse::SyncAck {
                repo_id,
                acknowledged: true,
            },
        ];

        for resp in responses {
            let bytes = resp.encode_cbor();
            let decoded = GitiverseResponse::decode_cbor(&bytes).unwrap();
            assert_eq!(decoded, resp);
            assert_eq!(decoded.encode_cbor(), bytes);

            let ok = resp.to_manage_ok();
            let round_tripped = GitiverseResponse::from_manage_ok(&ok).unwrap();
            assert_eq!(round_tripped, resp);
        }
    }

    #[test]
    fn rejects_unsupported_version_and_capability_mismatch() {
        let repo_id = RepoId::from_bytes([0x01; 32]);
        let mut builder = CdeMapBuilder::new();
        builder.push("version", &2u64);
        builder.push("verb", &VERB_REPO_INFO);
        builder.push("repo-id", &repo_id);
        let mut buf = Vec::new();
        let mut enc = Encoder::new(&mut buf);
        builder.write(&mut enc).unwrap();
        assert!(GitiverseRequest::decode_cbor(&buf).is_err());

        let req = GitiverseRequest::PackPush {
            repo_id,
            pack_bytes: vec![],
            updates: vec![],
            signed_refs: None,
        };
        let mut cmd = req.to_manage_command();
        cmd.verb = CapabilityVerb(CAP_READ.to_owned());
        assert!(matches!(
            GitiverseRequest::from_manage_command(&cmd),
            Err(ProtocolError::CapabilityMismatch { .. })
        ));

        let ack_req = GitiverseRequest::SyncAck {
            repo_id,
            invite_id: Some("01".repeat(16)),
        };
        assert_eq!(
            required_action_for_verb(VERB_SYNC_ACK),
            Some(RepoAction::Read)
        );
        let mut ack_cmd = ack_req.to_manage_command();
        assert_eq!(ack_cmd.verb.0, CAP_READ);
        assert_eq!(
            GitiverseRequest::from_manage_command(&ack_cmd).unwrap(),
            ack_req
        );
        ack_cmd.verb = CapabilityVerb(CAP_CI.to_owned());
        assert!(matches!(
            GitiverseRequest::from_manage_command(&ack_cmd),
            Err(ProtocolError::CapabilityMismatch { .. })
        ));
    }
}
