#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use gitiverse_core::{ActorId, CAP_READ, MergePolicy, RepoVisibility};
use gitiverse_git::{GitStore, Oid, RefUpdateSpec, build_pack};
use gitiverse_node::{NodeConfig, NodeDaemon, NodeError, NodeRuntime};
use wire_mesh_core::domain::revocation::RevocationCheck;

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

fn commit_pack(
    scratch_dir: &Path,
    filename: &str,
    content: &str,
    parent: Option<&str>,
    msg: &str,
) -> (Oid, Vec<u8>) {
    let work = scratch_dir.join("work");
    if !work.exists() {
        std::fs::create_dir_all(&work).unwrap();
        assert!(
            Command::new("git")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .current_dir(&work)
                .args(["init", "-b", "main"])
                .status()
                .unwrap()
                .success()
        );
        for args in [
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
    }

    std::fs::write(work.join(filename), content).unwrap();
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
            .args(["commit", "-m", msg])
            .status()
            .unwrap()
            .success()
    );
    let out = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .current_dir(&work)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let oid = Oid::parse(&String::from_utf8_lossy(&out.stdout)).unwrap();
    let haves = match parent {
        Some(p) => vec![Oid::parse(p).unwrap()],
        None => Vec::new(),
    };
    let git_dir = work.join(".git");
    let pack = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(build_pack(
            &git_dir,
            std::slice::from_ref(&oid),
            &haves,
        ))
    })
    .unwrap();
    (oid, pack)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_private_repo_capability_grant_and_live_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let author_dir = tmp.path().join("author");
    let reader_dir = tmp.path().join("reader");
    let scratch_dir = tmp.path().join("scratch");

    let author = NodeDaemon::start(node_config(&author_dir)).await.unwrap();
    let reader = NodeDaemon::start(node_config(&reader_dir)).await.unwrap();

    // Create a Private repository on Author with an initial commit.
    let state = author
        .runtime
        .repos
        .create_repo(
            "secret-repo",
            "Capability access control test",
            RepoVisibility::Private,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = state.repo_id;

    let (commit_1, pack_1) = commit_pack(
        &scratch_dir,
        "secret.txt",
        "confidential v1\n",
        None,
        "secret v1",
    );
    let _ = author
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack_1,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: None,
                new_oid: Some(commit_1.clone()),
            }],
        )
        .await
        .unwrap();

    reader
        .runtime
        .connect_peer(&author.listen_addr, Some(author.actor_id))
        .await
        .unwrap();
    wait_for_route(&author.runtime, &reader.actor_id).await;

    // Step 1: Unauthorised Reader must be denied access to the Private repo.
    let denied_before = reader
        .runtime
        .sync_repo(repo_id, Some(author.actor_id), None)
        .await;
    assert!(
        matches!(denied_before, Err(NodeError::AccessDenied(_))),
        "expected AccessDenied before capability grant, got {denied_before:?}"
    );

    // Step 2: Author mints and grants `exadev.io/gitiverse:read` to Reader; Reader syncs successfully.
    let (token_id, granted_token) = author
        .runtime
        .grant_repo_token(repo_id, reader.actor_id, CAP_READ, 3_600, Some(0))
        .await
        .unwrap();

    // Wait briefly for Reader's token store callback to persist the pushed grant.
    let token_id_hex = hex::encode(&token_id);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while reader
        .runtime
        .tokens
        .get(&token_id_hex)
        .await
        .unwrap()
        .is_none()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for granted token persistence on reader"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let allowed = reader
        .runtime
        .sync_repo(repo_id, Some(author.actor_id), None)
        .await
        .unwrap();
    assert_eq!(allowed.repo_id, repo_id);
    assert!(
        reader
            .runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_1)
            .await
            .unwrap()
    );

    // Step 3: Author adds commit 2, revokes the token, and announces revocation over the live session.
    let (commit_2, pack_2) = commit_pack(
        &scratch_dir,
        "secret.txt",
        "confidential v2\n",
        Some(commit_1.as_str()),
        "secret v2",
    );
    let _ = author
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack_2,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: Some(commit_1.clone()),
                new_oid: Some(commit_2.clone()),
            }],
        )
        .await
        .unwrap();

    author.runtime.revoke_token(token_id.clone()).await.unwrap();

    assert!(
        !author
            .runtime
            .revocations
            .entries_for(&token_id)
            .await
            .unwrap()
            .is_empty()
    );
    let rev_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while reader
        .runtime
        .revocations
        .entries_for(&token_id)
        .await
        .unwrap()
        .is_empty()
    {
        assert!(
            tokio::time::Instant::now() < rev_deadline,
            "timed out waiting for revocation-announce propagation to reader"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Even presenting the cached revoked COSE token explicitly must be rejected.
    let denied_after = reader
        .runtime
        .sync_repo(repo_id, Some(author.actor_id), Some(granted_token))
        .await;
    assert!(
        matches!(denied_after, Err(NodeError::AccessDenied(_))),
        "expected AccessDenied after token revocation, got {denied_after:?}"
    );
    assert!(
        !reader
            .runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_2)
            .await
            .unwrap()
    );

    reader.shutdown().await;
    author.shutdown().await;
}
