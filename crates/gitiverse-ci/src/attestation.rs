use std::collections::{BTreeMap, BTreeSet};

use gitiverse_core::ids::{ActorId, RepoId, serde_hex_bytes, serde_identity_key};
use gitiverse_core::repo::MergePolicy;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use wire_mesh_core::ports::{CoreError, Identity};
use wire_mesh_wire::identity::IdentityKey;
use wire_mesh_wire::minicbor::{Decode, Decoder, Encode, Encoder};
use wire_mesh_wire::value::CdeMapBuilder;
use wire_mesh_wire::{DecodeError, decode_exact, strict, to_vec};

/// Execution status of a CI job attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Running,
    Fail,
}

impl CheckStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Running => "running",
            CheckStatus::Fail => "fail",
        }
    }

    pub fn from_wire(s: &str) -> Result<Self, DecodeError> {
        match s {
            "pass" => Ok(CheckStatus::Pass),
            "running" => Ok(CheckStatus::Running),
            "fail" => Ok(CheckStatus::Fail),
            other => Err(DecodeError::BadLiteral {
                expected: "pass | running | fail",
                found: other.to_owned(),
            }),
        }
    }
}

/// Failure returned when signing, decoding, or verifying a [`CheckAttestation`].
#[derive(Debug, Error)]
pub enum AttestationError {
    #[error("runner key does not match claimed runner actor id")]
    RunnerKeyMismatch,
    #[error("check attestation signature does not verify")]
    BadSignature,
    #[error("invalid check attestation field: {0}")]
    InvalidField(&'static str),
    #[error("wire decode error: {0}")]
    Decode(#[from] DecodeError),
    #[error("cryptographic port error: {0}")]
    Crypto(#[from] CoreError),
}

/// Signed attestation produced by a CI runner for a specific `(repo_id, commit_oid, job_name)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckAttestation {
    pub repo_id: RepoId,
    pub commit_oid: String,
    pub job_name: String,
    #[serde(with = "serde_digest_32")]
    pub spec_digest: [u8; 32],
    pub status: CheckStatus,
    #[serde(with = "serde_digest_32")]
    pub log_digest: [u8; 32],
    pub finished_at: u64,
    pub runner_id: ActorId,
    #[serde(with = "serde_identity_key")]
    pub runner_key: IdentityKey,
    #[serde(with = "serde_hex_bytes")]
    pub signature: Vec<u8>,
}

/// Input parameters for minting a signed [`CheckAttestation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCheckAttestation {
    pub repo_id: RepoId,
    pub commit_oid: String,
    pub job_name: String,
    pub spec_digest: [u8; 32],
    pub status: CheckStatus,
    pub log_digest: [u8; 32],
    pub finished_at: u64,
}

impl CheckAttestation {
    /// Signs a new check attestation under `identity`.
    pub async fn sign_new(
        params: NewCheckAttestation,
        identity: &dyn Identity,
    ) -> Result<Self, AttestationError> {
        validate_commit_oid(&params.commit_oid)?;
        if params.job_name.is_empty() {
            return Err(AttestationError::InvalidField("job_name must not be empty"));
        }
        let mut att = Self {
            repo_id: params.repo_id,
            commit_oid: params.commit_oid,
            job_name: params.job_name,
            spec_digest: params.spec_digest,
            status: params.status,
            log_digest: params.log_digest,
            finished_at: params.finished_at,
            runner_id: ActorId(*identity.device_id()),
            runner_key: identity.identity_key().clone(),
            signature: Vec::new(),
        };
        att.signature = identity.sign(&att.canonical_signing_bytes()).await?;
        Ok(att)
    }

    /// Assembles the domain-separated canonical CBOR signing input for this attestation.
    #[must_use]
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut builder = CdeMapBuilder::new();
        builder.push("domain", "gitiverse.ci.attestation.v1");
        builder.push("repo-id", &self.repo_id);
        builder.push("commit-oid", &self.commit_oid.as_str());
        builder.push("job-name", &self.job_name.as_str());
        builder.push_bytes("spec-digest", &self.spec_digest);
        builder.push("status", &self.status.as_str());
        builder.push_bytes("log-digest", &self.log_digest);
        builder.push("finished-at", &self.finished_at);
        builder.push("runner-id", &self.runner_id);
        builder.push("runner-key", &self.runner_key);

        let mut buf = Vec::new();
        let mut enc = Encoder::new(&mut buf);
        let _ = builder.write(&mut enc);
        buf
    }

    /// Verifies structural validity, self-certifying `runner_key`, and signature via `identity`.
    pub async fn verify(&self, identity: &dyn Identity) -> Result<(), AttestationError> {
        validate_commit_oid(&self.commit_oid)?;
        if self.job_name.is_empty() {
            return Err(AttestationError::InvalidField("job_name must not be empty"));
        }
        if ActorId(identity.derive_device_id(&self.runner_key.public_key)) != self.runner_id {
            return Err(AttestationError::RunnerKeyMismatch);
        }
        let ok = identity
            .verify(
                &self.runner_key,
                &self.canonical_signing_bytes(),
                &self.signature,
            )
            .await?;
        if !ok {
            return Err(AttestationError::BadSignature);
        }
        Ok(())
    }

    #[must_use]
    pub fn encode_cbor(&self) -> Vec<u8> {
        to_vec(self)
    }

    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, AttestationError> {
        Ok(decode_exact(bytes)?)
    }
}

fn validate_commit_oid(oid: &str) -> Result<(), AttestationError> {
    let valid_len = oid.len() == 40 || oid.len() == 64;
    let valid_hex = oid
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid_len || !valid_hex {
        return Err(AttestationError::InvalidField(
            "commit_oid must be 40 or 64 lowercase hex characters",
        ));
    }
    Ok(())
}

impl Encode<()> for CheckAttestation {
    fn encode<W: wire_mesh_wire::minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut (),
    ) -> Result<(), wire_mesh_wire::minicbor::encode::Error<W::Error>> {
        let mut builder = CdeMapBuilder::new();
        builder.push("repo-id", &self.repo_id);
        builder.push("commit-oid", &self.commit_oid.as_str());
        builder.push("job-name", &self.job_name.as_str());
        builder.push_bytes("spec-digest", &self.spec_digest);
        builder.push("status", &self.status.as_str());
        builder.push_bytes("log-digest", &self.log_digest);
        builder.push("finished-at", &self.finished_at);
        builder.push("runner-id", &self.runner_id);
        builder.push("runner-key", &self.runner_key);
        builder.push_bytes("signature", &self.signature);
        builder.write(e)
    }
}

impl Decode<'_, ()> for CheckAttestation {
    fn decode(
        d: &mut Decoder<'_>,
        _ctx: &mut (),
    ) -> Result<Self, wire_mesh_wire::minicbor::decode::Error> {
        decode_attestation(d).map_err(wire_mesh_wire::minicbor::decode::Error::custom)
    }
}

fn decode_attestation(d: &mut Decoder<'_>) -> Result<CheckAttestation, DecodeError> {
    let mut map = strict::MapDecoder::new(d)?;
    let mut repo_id: Option<RepoId> = None;
    let mut commit_oid: Option<String> = None;
    let mut job_name: Option<String> = None;
    let mut spec_digest: Option<[u8; 32]> = None;
    let mut status: Option<CheckStatus> = None;
    let mut log_digest: Option<[u8; 32]> = None;
    let mut finished_at: Option<u64> = None;
    let mut runner_id: Option<ActorId> = None;
    let mut runner_key: Option<IdentityKey> = None;
    let mut signature: Option<Vec<u8>> = None;

    while let Some(key) = map.next_key(d)? {
        match key {
            "repo-id" => strict::set_once(
                &mut repo_id,
                RepoId::decode(d, &mut ()).map_err(DecodeError::from_minicbor)?,
            )?,
            "commit-oid" => strict::set_once(&mut commit_oid, strict::text_value(d)?)?,
            "job-name" => strict::set_once(&mut job_name, strict::text_value(d)?)?,
            "spec-digest" => {
                let bytes = strict::bytes_value(d)?;
                let arr: [u8; 32] =
                    bytes
                        .try_into()
                        .map_err(|v: Vec<u8>| DecodeError::InvalidLength {
                            field: "spec-digest",
                            expected: 32,
                            found: v.len(),
                        })?;
                strict::set_once(&mut spec_digest, arr)?;
            }
            "status" => {
                let raw = strict::text_value(d)?;
                strict::set_once(&mut status, CheckStatus::from_wire(&raw)?)?;
            }
            "log-digest" => {
                let bytes = strict::bytes_value(d)?;
                let arr: [u8; 32] =
                    bytes
                        .try_into()
                        .map_err(|v: Vec<u8>| DecodeError::InvalidLength {
                            field: "log-digest",
                            expected: 32,
                            found: v.len(),
                        })?;
                strict::set_once(&mut log_digest, arr)?;
            }
            "finished-at" => strict::set_once(&mut finished_at, strict::uint_value(d)?)?,
            "runner-id" => strict::set_once(
                &mut runner_id,
                ActorId::decode(d, &mut ()).map_err(DecodeError::from_minicbor)?,
            )?,
            "runner-key" => strict::set_once(
                &mut runner_key,
                IdentityKey::decode(d, &mut ()).map_err(DecodeError::from_minicbor)?,
            )?,
            "signature" => strict::set_once(&mut signature, strict::bytes_value(d)?)?,
            other => return Err(DecodeError::UnknownKey(other.to_owned())),
        }
    }

    Ok(CheckAttestation {
        repo_id: repo_id.ok_or(DecodeError::MissingField("repo-id"))?,
        commit_oid: commit_oid.ok_or(DecodeError::MissingField("commit-oid"))?,
        job_name: job_name.ok_or(DecodeError::MissingField("job-name"))?,
        spec_digest: spec_digest.ok_or(DecodeError::MissingField("spec-digest"))?,
        status: status.ok_or(DecodeError::MissingField("status"))?,
        log_digest: log_digest.ok_or(DecodeError::MissingField("log-digest"))?,
        finished_at: finished_at.ok_or(DecodeError::MissingField("finished-at"))?,
        runner_id: runner_id.ok_or(DecodeError::MissingField("runner-id"))?,
        runner_key: runner_key.ok_or(DecodeError::MissingField("runner-key"))?,
        signature: signature.ok_or(DecodeError::MissingField("signature"))?,
    })
}

/// Result of evaluating required CI check attestations against a repository [`MergePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeGateDecision {
    Allowed,
    Blocked {
        missing: Vec<String>,
        pending: Vec<String>,
        failed: Vec<String>,
        rejected_attestations: usize,
    },
}

impl MergeGateDecision {
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, MergeGateDecision::Allowed)
    }
}

/// Verifies presented attestations against `trusted_runners` and `identity`, and evaluates whether every required check in `policy` passes for `(repo_id, commit_oid)`.
pub async fn evaluate_merge_gate(
    policy: &MergePolicy,
    repo_id: &RepoId,
    commit_oid: &str,
    attestations: &[CheckAttestation],
    trusted_runners: &BTreeSet<ActorId>,
    identity: &dyn Identity,
) -> MergeGateDecision {
    let mut latest_by_job: BTreeMap<&str, (u64, CheckStatus)> = BTreeMap::new();
    let mut rejected_attestations = 0usize;

    for att in attestations {
        if &att.repo_id != repo_id || att.commit_oid != commit_oid {
            rejected_attestations += 1;
            continue;
        }
        if !trusted_runners.contains(&att.runner_id) {
            rejected_attestations += 1;
            continue;
        }
        if att.verify(identity).await.is_err() {
            rejected_attestations += 1;
            continue;
        }
        latest_by_job
            .entry(att.job_name.as_str())
            .and_modify(|curr| {
                // Higher `finished_at` wins; at identical timestamps `Fail > Running > Pass` avoids optimistic races.
                if (att.finished_at, att.status) > *curr {
                    *curr = (att.finished_at, att.status);
                }
            })
            .or_insert((att.finished_at, att.status));
    }

    let mut missing = Vec::new();
    let mut pending = Vec::new();
    let mut failed = Vec::new();

    for req in &policy.required_checks {
        match latest_by_job.get(req.as_str()) {
            None => missing.push(req.clone()),
            Some((_, CheckStatus::Running)) => pending.push(req.clone()),
            Some((_, CheckStatus::Fail)) => failed.push(req.clone()),
            Some((_, CheckStatus::Pass)) => {}
        }
    }

    if missing.is_empty() && pending.is_empty() && failed.is_empty() {
        MergeGateDecision::Allowed
    } else {
        MergeGateDecision::Blocked {
            missing,
            pending,
            failed,
            rejected_attestations,
        }
    }
}

mod serde_digest_32 {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(serde::de::Error::custom(
                "expected 64 lowercase hex characters",
            ));
        }
        let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
        raw.try_into()
            .map_err(|_| serde::de::Error::custom("expected 32-byte digest"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_core::adapters::NodeIdentity;
    use wire_mesh_core::ports::Identity;

    #[tokio::test]
    async fn attestation_signing_tamper_rejection_and_merge_gate_enforcement() {
        let trusted_runner = NodeIdentity::generate_ed25519();
        let rogue_runner = NodeIdentity::generate_es256();
        let repo_id = RepoId::from_bytes([0x33; 32]);
        let commit_oid = "a".repeat(40);
        let policy = MergePolicy {
            quorum: 1,
            required_checks: vec!["unit".to_owned(), "lint".to_owned()],
            require_signed_refs: true,
        };
        let mut trusted = BTreeSet::new();
        trusted.insert(ActorId(*trusted_runner.device_id()));

        let unit_pass = CheckAttestation::sign_new(
            NewCheckAttestation {
                repo_id,
                commit_oid: commit_oid.clone(),
                job_name: "unit".to_owned(),
                spec_digest: [1u8; 32],
                status: CheckStatus::Pass,
                log_digest: [2u8; 32],
                finished_at: 1_000,
            },
            &trusted_runner,
        )
        .await
        .unwrap();

        let cbor = unit_pass.encode_cbor();
        assert_eq!(CheckAttestation::decode_cbor(&cbor).unwrap(), unit_pass);

        // Tampered status must fail verification and be ignored by merge gate.
        let mut tampered_unit = unit_pass.clone();
        tampered_unit.log_digest = [9u8; 32];
        assert!(matches!(
            tampered_unit.verify(&trusted_runner).await,
            Err(AttestationError::BadSignature)
        ));

        // Untrusted runner passing "lint" must NOT satisfy the merge gate.
        let rogue_lint_pass = CheckAttestation::sign_new(
            NewCheckAttestation {
                repo_id,
                commit_oid: commit_oid.clone(),
                job_name: "lint".to_owned(),
                spec_digest: [1u8; 32],
                status: CheckStatus::Pass,
                log_digest: [3u8; 32],
                finished_at: 1_001,
            },
            &rogue_runner,
        )
        .await
        .unwrap();

        let blocked_tamper = evaluate_merge_gate(
            &policy,
            &repo_id,
            &commit_oid,
            &[tampered_unit, rogue_lint_pass.clone()],
            &trusted,
            &trusted_runner,
        )
        .await;
        assert_eq!(
            blocked_tamper,
            MergeGateDecision::Blocked {
                missing: vec!["unit".to_owned(), "lint".to_owned()],
                pending: vec![],
                failed: vec![],
                rejected_attestations: 2,
            }
        );

        // Trusted runner failing "lint" blocks with `failed = ["lint"]`.
        let lint_fail = CheckAttestation::sign_new(
            NewCheckAttestation {
                repo_id,
                commit_oid: commit_oid.clone(),
                job_name: "lint".to_owned(),
                spec_digest: [1u8; 32],
                status: CheckStatus::Fail,
                log_digest: [4u8; 32],
                finished_at: 1_002,
            },
            &trusted_runner,
        )
        .await
        .unwrap();
        let blocked_fail = evaluate_merge_gate(
            &policy,
            &repo_id,
            &commit_oid,
            &[unit_pass.clone(), lint_fail],
            &trusted,
            &trusted_runner,
        )
        .await;
        assert_eq!(
            blocked_fail,
            MergeGateDecision::Blocked {
                missing: vec![],
                pending: vec![],
                failed: vec!["lint".to_owned()],
                rejected_attestations: 0,
            }
        );

        // Newer pass for "lint" from trusted runner unlocks the merge gate.
        let lint_pass = CheckAttestation::sign_new(
            NewCheckAttestation {
                repo_id,
                commit_oid: commit_oid.clone(),
                job_name: "lint".to_owned(),
                spec_digest: [1u8; 32],
                status: CheckStatus::Pass,
                log_digest: [5u8; 32],
                finished_at: 2_000,
            },
            &trusted_runner,
        )
        .await
        .unwrap();
        let allowed = evaluate_merge_gate(
            &policy,
            &repo_id,
            &commit_oid,
            &[unit_pass, lint_pass],
            &trusted,
            &trusted_runner,
        )
        .await;
        assert_eq!(allowed, MergeGateDecision::Allowed);
    }
}
