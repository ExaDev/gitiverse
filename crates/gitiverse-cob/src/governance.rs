use std::collections::BTreeSet;

use gitiverse_core::ids::ActorId;
use gitiverse_core::repo::{MergePolicy, RepoVisibility};
use serde::{Deserialize, Serialize};

use crate::dag::{CobError, Dag, OpId, require_root};

pub const GOVERNANCE_KIND: &str = "governance";

/// Governance operations recorded in a repository's governance COB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceAction {
    Init {
        founder: ActorId,
        visibility: RepoVisibility,
        merge_policy: MergePolicy,
    },
    AddMaintainer(ActorId),
    RemoveMaintainer(ActorId),
    SetVisibility(RepoVisibility),
    SetMergePolicy(MergePolicy),
}

/// Materialised repository governance state after folding verified governance operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceState {
    pub founder: ActorId,
    pub maintainers: BTreeSet<ActorId>,
    pub visibility: RepoVisibility,
    pub merge_policy: MergePolicy,
}

impl GovernanceState {
    /// Checks whether `actor` currently holds maintainer authority.
    #[must_use]
    pub fn is_maintainer(&self, actor: &ActorId) -> bool {
        self.maintainers.contains(actor)
    }

    /// Folds a governance DAG with authority verification and founder bootstrapping checks.
    pub fn from_dag(
        dag: &Dag<GovernanceAction>,
        expected_founder: Option<ActorId>,
    ) -> Result<Self, CobError> {
        let state: Option<GovernanceState> = dag.fold(None, |acc, op_id, op, _ancestors| {
            match &op.payload {
                GovernanceAction::Init {
                    founder,
                    visibility,
                    merge_policy,
                } => {
                    if acc.is_some() {
                        return Err(CobError::InvalidOp(
                            "duplicate governance Init operation".to_owned(),
                        ));
                    }
                    if !op.parents.is_empty() {
                        return Err(CobError::InvalidOp(
                            "governance Init operation must be a root with no parents".to_owned(),
                        ));
                    }
                    if op.author != *founder {
                        return Err(CobError::Unauthorised {
                            actor: op.author,
                            op_id,
                            reason: "only the declared founder may author governance Init"
                                .to_owned(),
                        });
                    }
                    if let Some(expected) = expected_founder
                        && *founder != expected
                    {
                        return Err(CobError::Unauthorised {
                            actor: op.author,
                            op_id,
                            reason: format!(
                                "Init founder {founder} does not match expected founder {expected}"
                            ),
                        });
                    }
                    merge_policy
                        .validate()
                        .map_err(|e| CobError::InvalidOp(e.to_string()))?;
                    let mut maintainers = BTreeSet::new();
                    maintainers.insert(*founder);
                    *acc = Some(GovernanceState {
                        founder: *founder,
                        maintainers,
                        visibility: *visibility,
                        merge_policy: merge_policy.clone(),
                    });
                    Ok(())
                }
                GovernanceAction::AddMaintainer(new_maintainer) => {
                    let st = require_root(acc, GOVERNANCE_KIND, op_id)?;
                    require_maintainer(st, &op.author, op_id)?;
                    st.maintainers.insert(*new_maintainer);
                    Ok(())
                }
                GovernanceAction::RemoveMaintainer(target) => {
                    let st = require_root(acc, GOVERNANCE_KIND, op_id)?;
                    require_maintainer(st, &op.author, op_id)?;
                    if *target == st.founder && op.author != st.founder {
                        return Err(CobError::Unauthorised {
                            actor: op.author,
                            op_id,
                            reason: "only the founder may relinquish founder maintainership"
                                .to_owned(),
                        });
                    }
                    if st.maintainers.contains(target) && st.maintainers.len() <= 1 {
                        return Err(CobError::InvalidOp(
                            "cannot remove the last remaining maintainer".to_owned(),
                        ));
                    }
                    st.maintainers.remove(target);
                    Ok(())
                }
                GovernanceAction::SetVisibility(vis) => {
                    let st = require_root(acc, GOVERNANCE_KIND, op_id)?;
                    require_maintainer(st, &op.author, op_id)?;
                    st.visibility = *vis;
                    Ok(())
                }
                GovernanceAction::SetMergePolicy(policy) => {
                    let st = require_root(acc, GOVERNANCE_KIND, op_id)?;
                    require_maintainer(st, &op.author, op_id)?;
                    policy
                        .validate()
                        .map_err(|e| CobError::InvalidOp(e.to_string()))?;
                    st.merge_policy = policy.clone();
                    Ok(())
                }
            }
        })?;

        state.ok_or_else(|| CobError::InvalidOp("empty governance DAG".to_owned()))
    }
}

fn require_maintainer(
    state: &GovernanceState,
    actor: &ActorId,
    op_id: OpId,
) -> Result<(), CobError> {
    if !state.maintainers.contains(actor) {
        return Err(CobError::Unauthorised {
            actor: *actor,
            op_id,
            reason: "actor is not a current maintainer".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dag::DagOp;
    use gitiverse_core::ids::RepoId;
    use wire_mesh_core::adapters::NodeIdentity;
    use wire_mesh_core::ports::Identity;

    #[tokio::test]
    async fn governance_bootstraps_from_founder_and_enforces_maintainer_authority() {
        let founder = NodeIdentity::generate_ed25519();
        let alice = NodeIdentity::generate_ed25519();
        let bob = NodeIdentity::generate_es256();
        let stranger = NodeIdentity::generate_ed25519();
        let repo_id = RepoId::from_bytes([0x44; 32]);
        let founder_id = ActorId(*founder.device_id());
        let alice_id = ActorId(*alice.device_id());
        let bob_id = ActorId(*bob.device_id());

        let init_op = DagOp::sign_new(
            repo_id,
            GOVERNANCE_KIND,
            vec![],
            1,
            100,
            GovernanceAction::Init {
                founder: founder_id,
                visibility: RepoVisibility::Private,
                merge_policy: MergePolicy::default(),
            },
            &founder,
        )
        .await
        .unwrap();
        let init_id = init_op.op_id().unwrap();

        let add_alice = DagOp::sign_new(
            repo_id,
            GOVERNANCE_KIND,
            vec![init_id],
            2,
            101,
            GovernanceAction::AddMaintainer(alice_id),
            &founder,
        )
        .await
        .unwrap();
        let add_alice_id = add_alice.op_id().unwrap();

        // Alice (now maintainer) adds Bob and switches repo to Public.
        let add_bob = DagOp::sign_new(
            repo_id,
            GOVERNANCE_KIND,
            vec![add_alice_id],
            3,
            102,
            GovernanceAction::AddMaintainer(bob_id),
            &alice,
        )
        .await
        .unwrap();
        let add_bob_id = add_bob.op_id().unwrap();

        let set_pub = DagOp::sign_new(
            repo_id,
            GOVERNANCE_KIND,
            vec![add_bob_id],
            4,
            103,
            GovernanceAction::SetVisibility(RepoVisibility::Public),
            &bob,
        )
        .await
        .unwrap();

        let mut dag = Dag::new();
        for op in [set_pub, add_alice, init_op, add_bob] {
            dag.insert_verified(op, &founder, Some(&repo_id), Some(GOVERNANCE_KIND))
                .await
                .unwrap();
        }

        let state = GovernanceState::from_dag(&dag, Some(founder_id)).unwrap();
        assert_eq!(state.visibility, RepoVisibility::Public);
        assert!(state.is_maintainer(&founder_id));
        assert!(state.is_maintainer(&alice_id));
        assert!(state.is_maintainer(&bob_id));

        // Stranger attempting to add themselves must be rejected.
        let mut bad_dag = dag.clone();
        let rogue = DagOp::sign_new(
            repo_id,
            GOVERNANCE_KIND,
            vec![add_bob_id],
            5,
            104,
            GovernanceAction::AddMaintainer(ActorId(*stranger.device_id())),
            &stranger,
        )
        .await
        .unwrap();
        bad_dag
            .insert_verified(rogue, &founder, Some(&repo_id), Some(GOVERNANCE_KIND))
            .await
            .unwrap();
        assert!(matches!(
            GovernanceState::from_dag(&bad_dag, Some(founder_id)),
            Err(CobError::Unauthorised { .. })
        ));

        // Non-founder cannot remove founder.
        let mut remove_founder_dag = dag.clone();
        let rem_founder = DagOp::sign_new(
            repo_id,
            GOVERNANCE_KIND,
            vec![add_bob_id],
            5,
            105,
            GovernanceAction::RemoveMaintainer(founder_id),
            &alice,
        )
        .await
        .unwrap();
        remove_founder_dag
            .insert_verified(rem_founder, &founder, Some(&repo_id), Some(GOVERNANCE_KIND))
            .await
            .unwrap();
        assert!(matches!(
            GovernanceState::from_dag(&remove_founder_dag, Some(founder_id)),
            Err(CobError::Unauthorised { .. })
        ));
    }

    #[tokio::test]
    async fn cannot_remove_last_maintainer_or_bootstrap_with_wrong_founder() {
        let founder = NodeIdentity::generate_ed25519();
        let impostor = NodeIdentity::generate_ed25519();
        let repo_id = RepoId::from_bytes([0x99; 32]);
        let founder_id = ActorId(*founder.device_id());
        let impostor_id = ActorId(*impostor.device_id());

        let init_op = DagOp::sign_new(
            repo_id,
            GOVERNANCE_KIND,
            vec![],
            1,
            10,
            GovernanceAction::Init {
                founder: founder_id,
                visibility: RepoVisibility::Private,
                merge_policy: MergePolicy::default(),
            },
            &founder,
        )
        .await
        .unwrap();
        let init_id = init_op.op_id().unwrap();
        let remove_self = DagOp::sign_new(
            repo_id,
            GOVERNANCE_KIND,
            vec![init_id],
            2,
            11,
            GovernanceAction::RemoveMaintainer(founder_id),
            &founder,
        )
        .await
        .unwrap();

        let mut dag = Dag::new();
        dag.insert_unchecked(init_op.clone()).unwrap();
        assert!(matches!(
            GovernanceState::from_dag(&dag, Some(impostor_id)),
            Err(CobError::Unauthorised { .. })
        ));
        dag.insert_unchecked(remove_self).unwrap();
        assert!(matches!(
            GovernanceState::from_dag(&dag, Some(founder_id)),
            Err(CobError::InvalidOp(_))
        ));
    }
}
