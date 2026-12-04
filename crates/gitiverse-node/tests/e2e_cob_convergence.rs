#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use gitiverse_cob::issue::IssueAction;
use gitiverse_cob::patch::{PatchAction, VerdictKind};
use gitiverse_core::{ActorId, MergePolicy, RepoVisibility};
use gitiverse_git::{Oid, RefUpdateSpec, build_pack};
use gitiverse_node::{NodeConfig, NodeDaemon, NodeRuntime};

fn node_config(data_dir: &Path) -> NodeConfig {
    let mut cfg = NodeConfig::with_data_dir(data_dir);
    cfg.listen_addr = "127.0.0.1:0".to_owned();
    cfg.require_client_cert = true;
    cfg.ws_listen_addr = None;
    cfg.lan_discovery.enabled = false;
    cfg.enable_relay_hub = false;
    cfg.ci.enabled = false;
    cfg
}

async fn wait_for_route(runtime: &NodeRuntime, peer: &ActorId) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if runtime.resolve_route(peer).await.is_some() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for route to {peer}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn disconnect_all_direct(runtime: &NodeRuntime) {
    let sessions = runtime.direct_sessions.read().await.clone();
    for s in sessions {
        let _ = s.session.close().await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !runtime.direct_sessions.read().await.is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for direct sessions to close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn create_base_and_branch_pack(scratch_dir: &Path) -> (Oid, Oid, Vec<u8>) {
    let work = scratch_dir.join("work");
    std::fs::create_dir_all(work.join("src")).unwrap();
    for args in [
        ["init", "-b", "main"].as_slice(),
        ["config", "user.name", "Maintainer"].as_slice(),
        ["config", "user.email", "maintainer@example.com"].as_slice(),
    ] {
        assert!(
            Command::new("git")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .current_dir(&work)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }

    std::fs::write(work.join("src/lib.rs"), "pub fn answer() -> i32 { 42 }\n").unwrap();
    assert!(
        Command::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .current_dir(&work)
            .args(["add", "-A"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .current_dir(&work)
            .args(["commit", "-m", "base"])
            .status()
            .unwrap()
            .success()
    );
    let base_out = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .current_dir(&work)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let base_oid = Oid::parse(&String::from_utf8_lossy(&base_out.stdout)).unwrap();

    assert!(
        Command::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .current_dir(&work)
            .args(["checkout", "-b", "feat"])
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(
        work.join("src/lib.rs"),
        "pub fn answer() -> i32 { 42 }\npub fn extra() -> i32 { 7 }\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .current_dir(&work)
            .args(["add", "-A"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .current_dir(&work)
            .args(["commit", "-m", "feature commit"])
            .status()
            .unwrap()
            .success()
    );
    let feat_out = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .current_dir(&work)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let feat_oid = Oid::parse(&String::from_utf8_lossy(&feat_out.stdout)).unwrap();

    let git_dir = work.join(".git");
    let pack = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(build_pack(
            &git_dir,
            &[base_oid.clone(), feat_oid.clone()],
            &[],
        ))
    })
    .unwrap();
    (base_oid, feat_oid, pack)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_partitioned_cob_mutations_converge_with_quorum() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    let scratch_dir = tmp.path().join("scratch");

    let node_a = NodeDaemon::start(node_config(&dir_a)).await.unwrap();
    let node_b = NodeDaemon::start(node_config(&dir_b)).await.unwrap();

    // Both nodes are maintainers, and MergePolicy requires 2 maintainer approvals (quorum = 2).
    let policy = MergePolicy {
        quorum: 2,
        required_checks: Vec::new(),
        require_signed_refs: true,
    };
    let repo_state = node_a
        .runtime
        .repos
        .create_repo(
            "cob-convergence",
            "Partitioned COB DAG CRDT test",
            RepoVisibility::Public,
            policy,
            vec![node_a.actor_id, node_b.actor_id],
        )
        .await
        .unwrap();
    let repo_id = repo_state.repo_id;

    let (base_oid, feat_oid, pack) = create_base_and_branch_pack(&scratch_dir);
    let _ = node_a
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack,
            &[
                RefUpdateSpec {
                    ref_name: "refs/heads/main".to_owned(),
                    expected_old_oid: None,
                    new_oid: Some(base_oid.clone()),
                },
                RefUpdateSpec {
                    ref_name: "refs/heads/feat".to_owned(),
                    expected_old_oid: None,
                    new_oid: Some(feat_oid.clone()),
                },
            ],
        )
        .await
        .unwrap();

    let shared_pr = node_a
        .runtime
        .repos
        .propose_pr(
            &repo_id,
            "Shared PR".to_owned(),
            "Reviewed concurrently during partition".to_owned(),
            "refs/heads/main".to_owned(),
            base_oid.as_str().to_owned(),
            feat_oid.as_str().to_owned(),
        )
        .await
        .unwrap();

    let shared_issue = node_a
        .runtime
        .repos
        .open_issue(
            &repo_id,
            "Shared Issue".to_owned(),
            "Triaged concurrently during partition".to_owned(),
            vec!["triage".to_owned()],
        )
        .await
        .unwrap();

    // Sync baseline repo, Git objects, governance, shared PR, and shared issue to Node B.
    node_b
        .runtime
        .connect_peer(&node_a.listen_addr, Some(node_a.actor_id))
        .await
        .unwrap();
    wait_for_route(&node_a.runtime, &node_b.actor_id).await;
    let synced_b = node_b
        .runtime
        .sync_repo(repo_id, Some(node_a.actor_id), None)
        .await
        .unwrap();
    assert_eq!(
        synced_b.authorities(),
        vec![node_a.actor_id, node_b.actor_id]
    );

    // Partition Node A and Node B completely.
    disconnect_all_direct(&node_b.runtime).await;
    disconnect_all_direct(&node_a.runtime).await;

    // Concurrent mutations on Node A while partitioned:
    // 1) Inline review comment + approval on shared PR (quorum alone is 1 < 2).
    let _ = node_a
        .runtime
        .repos
        .mutate_pr(
            &repo_id,
            &shared_pr.id,
            PatchAction::ReviewComment {
                path: "src/lib.rs".to_owned(),
                line: 1,
                commit: feat_oid.as_str().to_owned(),
                body: "Node A inline observation".to_owned(),
            },
        )
        .await
        .unwrap();
    let pr_a_before_sync = node_a
        .runtime
        .repos
        .mutate_pr(
            &repo_id,
            &shared_pr.id,
            PatchAction::ReviewVerdict {
                verdict: VerdictKind::Approve,
                commit: feat_oid.as_str().to_owned(),
                body: Some("LGTM from A".to_owned()),
            },
        )
        .await
        .unwrap();
    assert!(!pr_a_before_sync.meets_quorum(2, &synced_b.authorities()));

    // 2) Concurrent PR opened on Node A + issue label/comment mutations on Node A.
    let pr_from_a = node_a
        .runtime
        .repos
        .propose_pr(
            &repo_id,
            "Concurrent PR A".to_owned(),
            "Opened offline on Node A".to_owned(),
            "refs/heads/main".to_owned(),
            base_oid.as_str().to_owned(),
            feat_oid.as_str().to_owned(),
        )
        .await
        .unwrap();
    let _ = node_a
        .runtime
        .repos
        .mutate_issue(
            &repo_id,
            &shared_issue.id,
            IssueAction::AddLabel("confirmed-a".to_owned()),
        )
        .await
        .unwrap();
    let _ = node_a
        .runtime
        .repos
        .mutate_issue(
            &repo_id,
            &shared_issue.id,
            IssueAction::Comment {
                body: "Comment from partitioned Node A".to_owned(),
            },
        )
        .await
        .unwrap();

    // Concurrent mutations on Node B while partitioned:
    // 1) Inline review comment + approval on shared PR.
    let _ = node_b
        .runtime
        .repos
        .mutate_pr(
            &repo_id,
            &shared_pr.id,
            PatchAction::ReviewComment {
                path: "src/lib.rs".to_owned(),
                line: 2,
                commit: feat_oid.as_str().to_owned(),
                body: "Node B inline observation".to_owned(),
            },
        )
        .await
        .unwrap();
    let pr_b_before_sync = node_b
        .runtime
        .repos
        .mutate_pr(
            &repo_id,
            &shared_pr.id,
            PatchAction::ReviewVerdict {
                verdict: VerdictKind::Approve,
                commit: feat_oid.as_str().to_owned(),
                body: Some("LGTM from B".to_owned()),
            },
        )
        .await
        .unwrap();
    assert!(!pr_b_before_sync.meets_quorum(2, &synced_b.authorities()));

    // 2) Concurrent PR opened on Node B + issue label/comment mutations on Node B.
    let pr_from_b = node_b
        .runtime
        .repos
        .propose_pr(
            &repo_id,
            "Concurrent PR B".to_owned(),
            "Opened offline on Node B".to_owned(),
            "refs/heads/main".to_owned(),
            base_oid.as_str().to_owned(),
            feat_oid.as_str().to_owned(),
        )
        .await
        .unwrap();
    let _ = node_b
        .runtime
        .repos
        .mutate_issue(
            &repo_id,
            &shared_issue.id,
            IssueAction::AddLabel("urgent-b".to_owned()),
        )
        .await
        .unwrap();
    let _ = node_b
        .runtime
        .repos
        .mutate_issue(
            &repo_id,
            &shared_issue.id,
            IssueAction::Comment {
                body: "Comment from partitioned Node B".to_owned(),
            },
        )
        .await
        .unwrap();

    // Reconnect nodes and sync COB DAGs in both directions.
    node_b
        .runtime
        .connect_peer(&node_a.listen_addr, Some(node_a.actor_id))
        .await
        .unwrap();
    wait_for_route(&node_a.runtime, &node_b.actor_id).await;

    let _ = node_b
        .runtime
        .sync_repo(repo_id, Some(node_a.actor_id), None)
        .await
        .unwrap();
    let _ = node_a
        .runtime
        .sync_repo(repo_id, Some(node_b.actor_id), None)
        .await
        .unwrap();

    // Assert identical converged PRs, inline review comments, approvals/quorum, and issues on both nodes.
    let state_a = node_a
        .runtime
        .repos
        .effective_state(&repo_id)
        .await
        .unwrap();
    let state_b = node_b
        .runtime
        .repos
        .effective_state(&repo_id)
        .await
        .unwrap();
    assert_eq!(state_a.authorities(), state_b.authorities());

    let shared_pr_a = node_a
        .runtime
        .repos
        .show_pr(&repo_id, &shared_pr.id)
        .await
        .unwrap();
    let shared_pr_b = node_b
        .runtime
        .repos
        .show_pr(&repo_id, &shared_pr.id)
        .await
        .unwrap();
    assert_eq!(shared_pr_a, shared_pr_b);
    assert_eq!(shared_pr_a.review_comments.len(), 2);
    assert_eq!(shared_pr_a.verdicts_by_reviewer.len(), 2);
    assert!(shared_pr_a.meets_quorum(state_a.merge_policy.quorum, &state_a.authorities()));
    assert!(shared_pr_b.meets_quorum(state_b.merge_policy.quorum, &state_b.authorities()));

    let prs_a = node_a.runtime.repos.list_prs(&repo_id).await.unwrap();
    let prs_b = node_b.runtime.repos.list_prs(&repo_id).await.unwrap();
    assert_eq!(prs_a.len(), 3);
    assert_eq!(prs_a, prs_b);
    assert!(prs_a.iter().any(|p| p.id == pr_from_a.id));
    assert!(prs_a.iter().any(|p| p.id == pr_from_b.id));

    let issue_a = node_a
        .runtime
        .repos
        .show_issue(&repo_id, &shared_issue.id)
        .await
        .unwrap();
    let issue_b = node_b
        .runtime
        .repos
        .show_issue(&repo_id, &shared_issue.id)
        .await
        .unwrap();
    assert_eq!(issue_a, issue_b);
    let expected_labels: BTreeSet<String> = ["triage", "confirmed-a", "urgent-b"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(issue_a.labels, expected_labels);
    assert_eq!(issue_a.comments.len(), 2);

    node_b.shutdown().await;
    node_a.shutdown().await;
}
