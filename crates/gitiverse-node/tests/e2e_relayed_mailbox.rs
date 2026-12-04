#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use gitiverse_core::{ActorId, MergePolicy, RepoVisibility};
use gitiverse_git::{GitStore, Oid, RefUpdateSpec, build_pack};
use gitiverse_node::{NodeConfig, NodeDaemon, NodeRuntime, PeerRoute};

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

async fn wait_for_relayed_route(runtime: &NodeRuntime, target: &ActorId) {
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

fn make_git_commit_and_pack(
    scratch_dir: &Path,
    files: &[(&str, &str)],
    parent: Option<&str>,
    message: &str,
) -> (Oid, Vec<u8>) {
    let work = scratch_dir.join("work");
    if !work.exists() {
        std::fs::create_dir_all(&work).unwrap();
        let mut init = Command::new("git");
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_COMMON_DIR",
            "GIT_NAMESPACE",
        ] {
            init.env_remove(var);
        }
        let st = init
            .current_dir(&work)
            .args(["init", "-b", "main"])
            .status()
            .unwrap();
        assert!(st.success());
        for args in [
            ["config", "user.name", "Author"].as_slice(),
            ["config", "user.email", "author@example.com"].as_slice(),
        ] {
            let mut c = Command::new("git");
            for var in [
                "GIT_DIR",
                "GIT_WORK_TREE",
                "GIT_INDEX_FILE",
                "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_COMMON_DIR",
                "GIT_NAMESPACE",
            ] {
                c.env_remove(var);
            }
            assert!(c.current_dir(&work).args(args).status().unwrap().success());
        }
    }

    for (rel, content) in files {
        let p = work.join(rel);
        if let Some(par) = p.parent() {
            std::fs::create_dir_all(par).unwrap();
        }
        std::fs::write(&p, content).unwrap();
    }

    let mut add = Command::new("git");
    add.env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .current_dir(&work)
        .args(["add", "-A"]);
    assert!(add.status().unwrap().success());

    let mut commit = Command::new("git");
    commit
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .current_dir(&work)
        .args(["commit", "-m", message]);
    assert!(commit.status().unwrap().success());

    let rev = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .current_dir(&work)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(rev.status.success());
    let oid = Oid::parse(&String::from_utf8_lossy(&rev.stdout)).unwrap();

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
async fn e2e_relayed_sync_and_offline_hub_mailbox_catchup() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let author_dir = tmp.path().join("author");
    let reader1_dir = tmp.path().join("reader1");
    let reader2_dir = tmp.path().join("reader2");
    let scratch_dir = tmp.path().join("scratch");

    // Start Hub node with RelayHub and HubMailbox enabled.
    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    hub_cfg.mailbox_limits.enabled = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    // Start Author and Reader1 connected only to the Hub (no direct peer dial).
    let mut author_cfg = base_node_config(&author_dir);
    author_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let author = NodeDaemon::start(author_cfg).await.unwrap();

    let mut reader1_cfg = base_node_config(&reader1_dir);
    reader1_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let reader1 = NodeDaemon::start(reader1_cfg).await.unwrap();

    wait_for_relayed_route(&reader1.runtime, &author.actor_id).await;
    wait_for_relayed_route(&author.runtime, &reader1.actor_id).await;

    // Create a Public repo and first commit + COB issue on Author.
    let repo_state = author
        .runtime
        .repos
        .create_repo(
            "relayed-repo",
            "Live relay and offline mailbox catch-up test",
            RepoVisibility::Public,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = repo_state.repo_id;

    let (commit_v1, pack_v1) = make_git_commit_and_pack(
        &scratch_dir,
        &[("hello.txt", "version 1\n")],
        None,
        "commit v1",
    );
    let (_, sr1) = author
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack_v1,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: None,
                new_oid: Some(commit_v1.clone()),
            }],
        )
        .await
        .unwrap();
    assert_eq!(sr1.seq, 1);

    let live_issue = author
        .runtime
        .repos
        .open_issue(
            &repo_id,
            "Live issue via relay".to_owned(),
            "Created while Author is online".to_owned(),
            vec!["relay".to_owned()],
        )
        .await
        .unwrap();

    // Phase 1: Reader1 syncs live from Author solely over the RelayHub.
    let synced_live = reader1
        .runtime
        .sync_repo(repo_id, Some(author.actor_id), None)
        .await
        .unwrap();
    assert_eq!(synced_live.name, "relayed-repo");
    let reader1_refs = reader1
        .runtime
        .repos
        .list_git_branch_and_tag_refs(&repo_id)
        .await
        .unwrap();
    assert_eq!(
        reader1_refs.get("refs/heads/main").map(String::as_str),
        Some(commit_v1.as_str())
    );
    assert!(
        reader1
            .runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_v1)
            .await
            .unwrap()
    );
    let reader1_issues = reader1.runtime.repos.list_issues(&repo_id).await.unwrap();
    assert_eq!(reader1_issues.len(), 1);
    assert_eq!(reader1_issues[0].id, live_issue.id);

    // Phase 2: Author pushes a second commit + offline issue, publishes to HubMailbox, and shuts down.
    let (commit_v2, pack_v2) = make_git_commit_and_pack(
        &scratch_dir,
        &[("hello.txt", "version 2\n")],
        Some(commit_v1.as_str()),
        "commit v2",
    );
    let (_, sr2) = author
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack_v2,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: Some(commit_v1.clone()),
                new_oid: Some(commit_v2.clone()),
            }],
        )
        .await
        .unwrap();
    assert_eq!(sr2.seq, 2);

    let offline_issue = author
        .runtime
        .repos
        .open_issue(
            &repo_id,
            "Offline mailbox issue".to_owned(),
            "Delivered through HubMailbox store-and-forward".to_owned(),
            vec!["mailbox".to_owned()],
        )
        .await
        .unwrap();

    let published_seq = author
        .runtime
        .publish_repo_to_mailboxes(&repo_id)
        .await
        .unwrap();
    assert!(published_seq >= 2);

    let author_actor = author.actor_id;
    author.shutdown().await;
    // Allow Hub socket teardown to finish; cached directory entries are retained by RelayHub, so sync_repo falls back to HubMailbox automatically.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Reader1 catches up on v2 via HubMailbox after Author is completely offline.
    let _ = reader1
        .runtime
        .sync_repo(repo_id, Some(author_actor), None)
        .await
        .unwrap();
    let reader1_refs_after = reader1
        .runtime
        .repos
        .list_git_branch_and_tag_refs(&repo_id)
        .await
        .unwrap();
    assert_eq!(
        reader1_refs_after
            .get("refs/heads/main")
            .map(String::as_str),
        Some(commit_v2.as_str())
    );
    assert!(
        reader1
            .runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_v2)
            .await
            .unwrap()
    );
    let reader1_issues_after = reader1.runtime.repos.list_issues(&repo_id).await.unwrap();
    assert_eq!(reader1_issues_after.len(), 2);
    assert!(
        reader1_issues_after
            .iter()
            .any(|i| i.id == offline_issue.id)
    );

    // Start a brand-new Reader2 node after Author has already shut down and verify full offline catch-up.
    let mut reader2_cfg = base_node_config(&reader2_dir);
    reader2_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let reader2 = NodeDaemon::start(reader2_cfg).await.unwrap();

    let reader2_state = reader2
        .runtime
        .sync_repo(repo_id, Some(author_actor), None)
        .await
        .unwrap();
    assert_eq!(reader2_state.repo_id, repo_id);
    let reader2_refs = reader2
        .runtime
        .repos
        .list_git_branch_and_tag_refs(&repo_id)
        .await
        .unwrap();
    assert_eq!(
        reader2_refs.get("refs/heads/main").map(String::as_str),
        Some(commit_v2.as_str())
    );
    assert_eq!(
        reader2
            .runtime
            .repos
            .list_issues(&repo_id)
            .await
            .unwrap()
            .len(),
        2
    );

    reader2.shutdown().await;
    reader1.shutdown().await;
    hub.shutdown().await;
}
