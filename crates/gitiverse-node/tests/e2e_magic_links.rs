#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use gitiverse_core::{CAP_READ, InvitePayload, MergePolicy, RepoId, RepoVisibility};
use gitiverse_git::{GitStore, Oid, RefUpdateSpec, build_pack};
use gitiverse_node::{NodeConfig, NodeDaemon, NodeError, NodeRuntime, PeerRoute};

fn base_node_config(data_dir: &Path) -> NodeConfig {
    let mut cfg = NodeConfig::with_data_dir(data_dir);
    cfg.listen_addr = "127.0.0.1:0".to_owned();
    cfg.require_client_cert = true;
    cfg.ws_listen_addr = None;
    cfg.lan_discovery.enabled = false;
    cfg.auto_dial_discovered_peers = false;
    cfg.enable_relay_hub = false;
    cfg.ci.enabled = false;
    cfg
}

async fn wait_for_relayed_route(runtime: &NodeRuntime, target: &gitiverse_core::ActorId) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if matches!(
            runtime.resolve_route(target).await,
            Some(PeerRoute::Relayed { .. })
        ) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for relayed route to {target}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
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

fn contains_bytes_recursively(dir: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if contains_bytes_recursively(&p, needle) {
                return true;
            }
        } else if let Ok(data) = std::fs::read(&p)
            && data.windows(needle.len()).any(|w| w == needle)
        {
            return true;
        }
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_live_single_use_invite_redemption_and_targeted_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let author_dir = tmp.path().join("author");
    let colleague_dir = tmp.path().join("colleague");
    let second_dir = tmp.path().join("second-peer");
    let scratch_dir = tmp.path().join("scratch");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let mut author_cfg = base_node_config(&author_dir);
    author_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let author = NodeDaemon::start(author_cfg).await.unwrap();

    let mut colleague_cfg = base_node_config(&colleague_dir);
    colleague_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let colleague = NodeDaemon::start(colleague_cfg).await.unwrap();

    let mut second_cfg = base_node_config(&second_dir);
    second_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let second = NodeDaemon::start(second_cfg).await.unwrap();

    wait_for_relayed_route(&colleague.runtime, &author.actor_id).await;
    wait_for_relayed_route(&second.runtime, &author.actor_id).await;

    let state = author
        .runtime
        .repos
        .create_repo(
            "private-live-invite",
            "Live single-use magic link test",
            RepoVisibility::Private,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id: RepoId = state.repo_id;

    let (commit_1, pack_1) = commit_pack(
        &scratch_dir,
        "notes.txt",
        "private content v1\n",
        None,
        "commit v1",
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

    // Uninvited peer cannot sync the private repo.
    let uninvited = second.runtime.sync_repo(repo_id, None, None).await;
    assert!(
        matches!(uninvited, Err(NodeError::RepoNotFound(_))),
        "expected uninvited sync to fail with RepoNotFound, got {uninvited:?}"
    );

    let invite = author
        .runtime
        .create_invite(repo_id, CAP_READ, 3_600, 1, None, false, None)
        .await
        .unwrap();
    let parsed = InvitePayload::parse_any_link(&invite.uri).unwrap();
    assert_eq!(parsed.repo_id, repo_id);
    assert_eq!(parsed.peer_actor, author.actor_id);

    // Colleague redeems live over relay channel.
    let redeemed = colleague.runtime.redeem_invite(&parsed).await.unwrap();
    assert_eq!(redeemed.redeemed_via, "live");
    assert_eq!(redeemed.repo.repo_id, repo_id);
    assert_eq!(redeemed.repo.name, "private-live-invite");
    assert!(
        colleague
            .runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_1)
            .await
            .unwrap()
    );
    assert_eq!(
        colleague
            .runtime
            .repos
            .list_repo_peers(&repo_id)
            .await
            .unwrap(),
        vec![author.actor_id]
    );

    // Subsequent unhinted sync on colleague works via recorded peer hints and receives new commits.
    let (commit_2, pack_2) = commit_pack(
        &scratch_dir,
        "notes.txt",
        "private content v2\n",
        Some(commit_1.as_str()),
        "commit v2",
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

    let updated = colleague
        .runtime
        .sync_repo(repo_id, None, None)
        .await
        .unwrap();
    assert_eq!(updated.repo_id, repo_id);
    assert!(
        colleague
            .runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_2)
            .await
            .unwrap()
    );

    // Second peer attempting to reuse the single-use invite must be denied.
    let reuse = second.runtime.redeem_invite(&parsed).await;
    assert!(
        matches!(reuse, Err(NodeError::AccessDenied(_))),
        "expected single-use rejection on second redemption, got {reuse:?}"
    );

    // Revoking the invite revokes the issued token and blocks colleague's further syncs.
    let (commit_3, pack_3) = commit_pack(
        &scratch_dir,
        "notes.txt",
        "private content v3\n",
        Some(commit_2.as_str()),
        "commit v3",
    );
    let _ = author
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack_3,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: Some(commit_2.clone()),
                new_oid: Some(commit_3.clone()),
            }],
        )
        .await
        .unwrap();

    let revoked = author
        .runtime
        .revoke_invite(&invite.record.invite_id_hex)
        .await
        .unwrap();
    assert!(revoked.revoked);

    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = colleague.runtime.sync_repo(repo_id, None, None).await;
    assert!(
        !colleague
            .runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_3)
            .await
            .unwrap(),
        "revoked peer must not receive commit_3"
    );

    second.shutdown().await;
    colleague.shutdown().await;
    author.shutdown().await;
    hub.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_offline_encrypted_mailbox_invite_redemption_and_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let author_dir = tmp.path().join("author");
    let reader_dir = tmp.path().join("reader");
    let blocked_dir = tmp.path().join("blocked-reader");
    let scratch_dir = tmp.path().join("scratch");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let mut author_cfg = base_node_config(&author_dir);
    author_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let author = NodeDaemon::start(author_cfg).await.unwrap();

    let state = author
        .runtime
        .repos
        .create_repo(
            "secret-offline-repo",
            "Confidential repo delivered via encrypted mailbox",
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
        "top-secret-offline-payload\n",
        None,
        "initial secret commit",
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

    let valid_invite = author
        .runtime
        .create_invite(repo_id, CAP_READ, 3_600, 1, None, true, None)
        .await
        .unwrap();
    assert!(valid_invite.record.parent_token_id_hex.is_some());

    let revoked_invite = author
        .runtime
        .create_invite(repo_id, CAP_READ, 3_600, 1, None, true, None)
        .await
        .unwrap();
    let _ = author
        .runtime
        .revoke_invite(&revoked_invite.record.invite_id_hex)
        .await
        .unwrap();

    // Author goes completely offline before either reader connects.
    let author_actor = author.actor_id;
    author.shutdown().await;

    // Hub storage must not hold repo name or file contents in plaintext.
    assert!(
        !contains_bytes_recursively(&hub_dir, b"secret-offline-repo"),
        "repo name leaked in plaintext into hub storage"
    );
    assert!(
        !contains_bytes_recursively(&hub_dir, b"top-secret-offline-payload"),
        "secret file contents leaked in plaintext into hub storage"
    );

    // Reader joins while author is offline via encrypted HubMailbox fallback.
    let mut reader_cfg = base_node_config(&reader_dir);
    reader_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let reader = NodeDaemon::start(reader_cfg).await.unwrap();

    let parsed_valid = InvitePayload::parse_any_link(&valid_invite.https_launcher_url).unwrap();
    let res = reader.runtime.redeem_invite(&parsed_valid).await.unwrap();
    assert_eq!(res.redeemed_via, "offline_mailbox");
    assert_eq!(res.peer_actor, author_actor);
    assert_eq!(res.repo.repo_id, repo_id);
    assert_eq!(res.repo.name, "secret-offline-repo");
    assert!(
        reader
            .runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_1)
            .await
            .unwrap()
    );
    assert!(!reader.runtime.tokens.list().await.unwrap().is_empty());

    // Revoked offline invite must be denied by another reader even while author stays offline.
    let mut blocked_cfg = base_node_config(&blocked_dir);
    blocked_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let blocked = NodeDaemon::start(blocked_cfg).await.unwrap();
    let parsed_revoked = InvitePayload::parse_any_link(&revoked_invite.local_web_url).unwrap();
    let denied = blocked.runtime.redeem_invite(&parsed_revoked).await;
    assert!(
        matches!(denied, Err(NodeError::AccessDenied(_))),
        "expected AccessDenied for revoked offline invite, got {denied:?}"
    );
    assert!(
        !blocked.runtime.repos.git_dir(&repo_id).exists(),
        "blocked reader must not create repo directory after denied offline invite"
    );

    blocked.shutdown().await;
    reader.shutdown().await;
    hub.shutdown().await;
}
