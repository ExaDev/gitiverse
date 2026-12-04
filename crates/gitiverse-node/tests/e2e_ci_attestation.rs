#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use gitiverse_ci::{CheckStatus, MergeGateDecision, evaluate_merge_gate};
use gitiverse_cob::patch::{PatchAction, PatchStatus, VerdictKind};
use gitiverse_core::{ActorId, CAP_CI, MergePolicy, RepoVisibility};
use gitiverse_git::{GitStore, Oid, RefUpdateSpec, build_pack};
use gitiverse_node::{CiConfig, NodeConfig, NodeDaemon, NodeError, NodeRuntime};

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
            "timed out waiting for peer route {peer}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn create_repo_with_ci_commit(scratch_dir: &Path) -> (Oid, Oid, Vec<u8>) {
    let work = scratch_dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    for args in [
        ["init", "-b", "main"].as_slice(),
        ["config", "user.name", "Author"].as_slice(),
        ["config", "user.email", "author@example.com"].as_slice(),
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

    std::fs::write(work.join("README.md"), "ci test repo\n").unwrap();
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
            .args(["commit", "-m", "initial commit"])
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
            .args(["checkout", "-b", "ci-branch"])
            .status()
            .unwrap()
            .success()
    );
    std::fs::create_dir_all(work.join(".gitiverse")).unwrap();
    std::fs::write(
        work.join(".gitiverse/ci.yml"),
        concat!(
            "version: 1\n",
            "jobs:\n",
            "  ci:\n",
            "    allow_local_process: true\n",
            "    steps:\n",
            "      - name: check\n",
            "        run: echo ci-passed\n",
        ),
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
            .args(["commit", "-m", "add ci spec"])
            .status()
            .unwrap()
            .success()
    );
    let head_out = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .current_dir(&work)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let head_oid = Oid::parse(&String::from_utf8_lossy(&head_out.stdout)).unwrap();

    let git_dir = work.join(".git");
    let pack = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(build_pack(
            &git_dir,
            &[base_oid.clone(), head_oid.clone()],
            &[],
        ))
    })
    .unwrap();
    (base_oid, head_oid, pack)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_ci_sandbox_attestation_propagation_and_merge_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let author_dir = tmp.path().join("author");
    let runner_dir = tmp.path().join("runner");
    let scratch_dir = tmp.path().join("scratch");

    let author = NodeDaemon::start(node_config(&author_dir)).await.unwrap();
    let runner = NodeDaemon::start(node_config(&runner_dir)).await.unwrap();

    // Repository MergePolicy requires 1 approval plus passing `ci` attestation from a trusted runner.
    let policy = MergePolicy {
        quorum: 1,
        required_checks: vec!["ci".to_owned()],
        require_signed_refs: true,
    };
    let repo_state = author
        .runtime
        .repos
        .create_repo(
            "ci-gated",
            "CI execution and merge gate test",
            RepoVisibility::Public,
            policy.clone(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = repo_state.repo_id;

    let (base_oid, head_oid, pack) = create_repo_with_ci_commit(&scratch_dir);
    let _ = author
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
                    ref_name: "refs/heads/ci-branch".to_owned(),
                    expected_old_oid: None,
                    new_oid: Some(head_oid.clone()),
                },
            ],
        )
        .await
        .unwrap();

    let pr = author
        .runtime
        .repos
        .propose_pr(
            &repo_id,
            "Add CI workflow".to_owned(),
            "Should stay blocked until signed passing CI attestation arrives".to_owned(),
            "refs/heads/main".to_owned(),
            base_oid.as_str().to_owned(),
            head_oid.as_str().to_owned(),
        )
        .await
        .unwrap();
    let _ = author
        .runtime
        .repos
        .mutate_pr(
            &repo_id,
            &pr.id,
            PatchAction::ReviewVerdict {
                verdict: VerdictKind::Approve,
                commit: head_oid.as_str().to_owned(),
                body: Some("Approved pending CI".to_owned()),
            },
        )
        .await
        .unwrap();

    // Trust `runner.actor_id` on Author's merge gate config, and verify merge blocks before attestation lands.
    let mut author_ci_cfg = CiConfig::default();
    author_ci_cfg.trusted_runners.push(runner.actor_id);

    let initial_gate = evaluate_merge_gate(
        &policy,
        &repo_id,
        head_oid.as_str(),
        &[],
        &author_ci_cfg.trusted_runner_set(author.actor_id),
        &*author.runtime.identity.identity_port(),
    )
    .await;
    assert!(matches!(
        initial_gate,
        MergeGateDecision::Blocked { ref missing, .. } if missing == &vec!["ci".to_owned()]
    ));

    let blocked_merge = author
        .runtime
        .repos
        .merge_pr(&repo_id, &pr.id, &author_ci_cfg)
        .await;
    assert!(
        matches!(blocked_merge, Err(NodeError::MergeBlocked(_))),
        "expected MergeBlocked before CI passes, got {blocked_merge:?}"
    );

    // Runner connects to Author, receives CAP_CI, and syncs the repository.
    runner
        .runtime
        .connect_peer(&author.listen_addr, Some(author.actor_id))
        .await
        .unwrap();
    wait_for_route(&author.runtime, &runner.actor_id).await;

    let (_, ci_token) = author
        .runtime
        .grant_repo_token(repo_id, runner.actor_id, CAP_CI, 3_600, Some(0))
        .await
        .unwrap();
    let _ = runner
        .runtime
        .sync_repo(repo_id, Some(author.actor_id), None)
        .await
        .unwrap();

    // Unconfigured / non-allowlisted LocalProcessSandbox execution must be rejected.
    let disallowed_cfg = CiConfig {
        enabled: true,
        allow_local_process: true,
        allowed_repos: Vec::new(),
        allowed_signers: vec![author.actor_id],
        trusted_runners: Vec::new(),
        container_fallback: false,
    };
    let rejected = runner
        .runtime
        .repos
        .run_ci_for_commit(&repo_id, head_oid.as_str(), &disallowed_cfg, None)
        .await;
    assert!(rejected.is_err(), "expected allowlist rejection");

    // Opt-in LocalProcessAllowlist permits running `.gitiverse/ci.yml` and mints a signed passing attestation.
    let runner_ci_cfg = CiConfig {
        enabled: true,
        allow_local_process: true,
        allowed_repos: vec![repo_id],
        allowed_signers: vec![author.actor_id],
        trusted_runners: vec![runner.actor_id],
        container_fallback: false,
    };
    let runs = runner
        .runtime
        .repos
        .run_ci_for_commit(&repo_id, head_oid.as_str(), &runner_ci_cfg, None)
        .await
        .unwrap();
    assert_eq!(runs.len(), 1);
    let (job_name, run_out, attestation) = &runs[0];
    assert_eq!(job_name, "ci");
    assert_eq!(run_out.status, CheckStatus::Pass);
    assert!(
        String::from_utf8_lossy(&run_out.stdout).contains("ci-passed"),
        "expected step stdout to contain ci-passed"
    );
    assert_eq!(attestation.runner_id, runner.actor_id);

    // Propagate the signed attestation over wire-mesh (`checks.attest`) to Author.
    runner
        .runtime
        .push_attestation_to_peer(author.actor_id, attestation, Some(ci_token))
        .await
        .unwrap();

    let author_atts = author
        .runtime
        .repos
        .list_attestations(&repo_id, head_oid.as_str())
        .await
        .unwrap();
    assert_eq!(author_atts.len(), 1);
    let after_gate = evaluate_merge_gate(
        &policy,
        &repo_id,
        head_oid.as_str(),
        &author_atts,
        &author_ci_cfg.trusted_runner_set(author.actor_id),
        &*author.runtime.identity.identity_port(),
    )
    .await;
    assert_eq!(after_gate, MergeGateDecision::Allowed);

    // Merge now succeeds on Author and advances refs/heads/main to `head_oid`.
    let merged = author
        .runtime
        .repos
        .merge_pr(&repo_id, &pr.id, &author_ci_cfg)
        .await
        .unwrap();
    assert!(matches!(merged.status, PatchStatus::Merged { .. }));
    let main_ref = author
        .runtime
        .repos
        .git_store(&repo_id)
        .resolve_ref("refs/heads/main")
        .await
        .unwrap();
    assert_eq!(main_ref, Some(head_oid));

    runner.shutdown().await;
    author.shutdown().await;
}
