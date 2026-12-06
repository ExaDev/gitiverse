#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use gitiverse_core::{
    ActorId, CAP_MAINTAIN, CAP_WRITE, InvitePayload, MergePolicy, RepoAction, RepoId,
    RepoVisibility,
};
use gitiverse_git::{Oid, RefUpdateSpec, build_pack};
use gitiverse_node::{
    IpcPayload, IpcRequest, IpcResponse, NodeConfig, NodeDaemon, NodeError, NodeRuntime, PeerRoute,
    RefUpdateWire, send_request,
};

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

async fn wait_for_ref(runtime: &NodeRuntime, repo_id: &RepoId, ref_name: &str, expected: &Oid) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(refs) = runtime.repos.list_refs(repo_id, None).await
            && refs.get(ref_name).is_some_and(|v| v == expected.as_str())
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {ref_name} == {expected} on {repo_id}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn run_git(work: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .current_dir(work)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_work_dir(work: &Path, author_name: &str) {
    if !work.exists() {
        std::fs::create_dir_all(work).unwrap();
        let _ = run_git(work, &["init", "-b", "main"]);
        let _ = run_git(work, &["config", "user.name", author_name]);
        let email = format!("{author_name}@example.com").to_lowercase();
        let _ = run_git(work, &["config", "user.email", &email]);
    }
}

fn commit_file(work: &Path, author_name: &str, rel_path: &str, body: &str, msg: &str) -> Oid {
    init_work_dir(work, author_name);
    let target = work.join(rel_path);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&target, body).unwrap();
    let _ = run_git(work, &["add", "-A"]);
    let _ = run_git(work, &["commit", "-m", msg]);
    Oid::parse(&run_git(work, &["rev-parse", "HEAD"])).unwrap()
}

async fn pack_for(work: &Path, tip: &Oid, haves: &[Oid]) -> Vec<u8> {
    build_pack(&work.join(".git"), std::slice::from_ref(tip), haves)
        .await
        .unwrap()
}

async fn ipc_push(
    socket: &Path,
    repo_id: RepoId,
    pack_bytes: &[u8],
    ref_name: &str,
    old_oid: Option<&Oid>,
    new_oid: &Oid,
    peer: Option<ActorId>,
) -> Result<Vec<String>, NodeError> {
    let resp = send_request(
        socket,
        &IpcRequest::RepoPushPack {
            repo_id,
            pack_bytes_hex: hex::encode(pack_bytes),
            updates: vec![RefUpdateWire {
                name: ref_name.to_owned(),
                old_oid: old_oid.map(|o| o.as_str().to_owned()),
                new_oid: Some(new_oid.as_str().to_owned()),
            }],
            peer,
        },
    )
    .await?;
    match resp {
        IpcResponse::Ok { payload } => match *payload {
            IpcPayload::PushResult { accepted_refs, .. } => Ok(accepted_refs),
            other => Err(NodeError::Ipc(format!(
                "unexpected IPC response to RepoPushPack: {other:?}"
            ))),
        },
        IpcResponse::Error { message, .. } => Err(NodeError::AccessDenied(message)),
    }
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
async fn maintainer_handoff_and_bidirectional_ac_collab_with_b_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    let dir_c = tmp.path().join("node-c");
    let work_a = tmp.path().join("work-a");
    let work_c = tmp.path().join("work-c");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let mut cfg_a = base_node_config(&dir_a);
    cfg_a.upstream_hubs = vec![hub.listen_addr.clone()];
    let mut cfg_b = base_node_config(&dir_b);
    cfg_b.upstream_hubs = vec![hub.listen_addr.clone()];
    let mut cfg_c = base_node_config(&dir_c);
    cfg_c.upstream_hubs = vec![hub.listen_addr.clone()];

    let node_a = NodeDaemon::start(cfg_a).await.unwrap();
    let node_b = NodeDaemon::start(cfg_b).await.unwrap();
    let node_c = NodeDaemon::start(cfg_c).await.unwrap();

    wait_for_relayed_route(&node_a.runtime, &node_b.actor_id).await;
    wait_for_relayed_route(&node_b.runtime, &node_a.actor_id).await;
    wait_for_relayed_route(&node_b.runtime, &node_c.actor_id).await;
    wait_for_relayed_route(&node_c.runtime, &node_b.actor_id).await;
    wait_for_relayed_route(&node_a.runtime, &node_c.actor_id).await;
    wait_for_relayed_route(&node_c.runtime, &node_a.actor_id).await;

    // A creates private repo, pushes v1, and promotes B to maintainer.
    let state = node_a
        .runtime
        .repos
        .create_repo(
            "maintainer-handoff".to_owned(),
            "A adds B, B adds C, B goes offline".to_owned(),
            RepoVisibility::Private,
            MergePolicy {
                quorum: 1,
                required_checks: Vec::new(),
                require_signed_refs: true,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = state.repo_id;

    let v1 = commit_file(&work_a, "Alice", "a1.txt", "initial-a\n", "v1 by A");
    let pack_v1 = pack_for(&work_a, &v1, &[]).await;
    node_a
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack_v1,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: None,
                new_oid: Some(v1.clone()),
            }],
        )
        .await
        .unwrap();

    let gov_out = send_request(
        &node_a.socket_path,
        &IpcRequest::RepoAddMaintainer {
            repo_id,
            maintainer: node_b.actor_id,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        gov_out,
        IpcResponse::Ok { payload } if matches!(&*payload, IpcPayload::Repo(s) if s.maintainers.contains(&node_b.actor_id))
    ));

    // B syncs directly using native maintainer authority (`AccessGrant::Authority`, zero tokens held).
    let b_tokens = node_b.runtime.tokens.list().await.unwrap();
    assert!(b_tokens.is_empty());
    let synced_b = node_b
        .runtime
        .sync_repo(repo_id, Some(node_a.actor_id), None)
        .await
        .unwrap();
    assert!(synced_b.maintainers.contains(&node_b.actor_id));

    // B onboarded C (`--cap write`) then B goes completely offline.
    let invite_bc = node_b
        .runtime
        .create_invite(repo_id, CAP_WRITE, 3_600, 1, None, false, None)
        .await
        .unwrap();
    let parsed_bc = InvitePayload::parse_any_link(&invite_bc.uri).unwrap();
    let redeemed_c = node_c.runtime.redeem_invite(&parsed_bc).await.unwrap();
    assert_eq!(redeemed_c.repo.repo_id, repo_id);
    node_b.shutdown().await;

    // C commits v2 on top of v1 and pushes via peer-agnostic RepoPushPack (`peer: None`).
    init_work_dir(&work_c, "Charlie");
    let _ = run_git(
        &work_c,
        &[
            "fetch",
            node_c.runtime.repos.git_dir(&repo_id).to_str().unwrap(),
            "refs/heads/main",
        ],
    );
    let _ = run_git(&work_c, &["reset", "--hard", "FETCH_HEAD"]);
    let c_v2 = commit_file(&work_c, "Charlie", "c2.txt", "from-charlie\n", "v2 by C");
    let pack_c2 = pack_for(&work_c, &c_v2, std::slice::from_ref(&v1)).await;

    ipc_push(
        &node_c.socket_path,
        repo_id,
        &pack_c2,
        "refs/heads/main",
        Some(&v1),
        &c_v2,
        None,
    )
    .await
    .unwrap();

    // C's signed ref snapshot must embed its writer_token, and A must immediately receive c_v2 via multi-peer failover fan-out.
    let c_sr_on_c = node_c
        .runtime
        .repos
        .load_signed_refs_for(&repo_id, &node_c.actor_id)
        .await
        .unwrap()
        .unwrap();
    assert!(c_sr_on_c.writer_token.is_some());
    wait_for_ref(&node_a.runtime, &repo_id, "refs/heads/main", &c_v2).await;

    // Create genuine divergence between A and C while B remains offline.
    let a_div = commit_file(&work_a, "Alice", "a-div.txt", "diverged-a\n", "diverged A");
    let pack_a_div = pack_for(&work_a, &a_div, std::slice::from_ref(&v1)).await;
    node_a
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack_a_div,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: Some(c_v2.clone()),
                new_oid: Some(a_div.clone()),
            }],
        )
        .await
        .unwrap();

    let c_div = commit_file(
        &work_c,
        "Charlie",
        "c-div.txt",
        "diverged-c\n",
        "diverged C",
    );
    let pack_c_div = pack_for(&work_c, &c_div, std::slice::from_ref(&c_v2)).await;
    let tok_c = node_c
        .runtime
        .find_token_for(&repo_id, RepoAction::Write, None)
        .await
        .unwrap()
        .map(|t| wire_mesh_wire::to_vec(&t));
    node_c
        .runtime
        .repos
        .push_local_with_token(
            &repo_id,
            &pack_c_div,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: Some(c_v2.clone()),
                new_oid: Some(c_div.clone()),
            }],
            tok_c,
        )
        .await
        .unwrap();

    // A syncs from C -> A keeps `refs/heads/main == a_div` and preserves C's diverged tip under `refs/peers/<C>/heads/main`.
    let _ = node_a
        .runtime
        .sync_repo(repo_id, Some(node_c.actor_id), None)
        .await
        .unwrap();
    let refs_on_a = node_a
        .runtime
        .repos
        .list_refs(&repo_id, None)
        .await
        .unwrap();
    assert_eq!(
        refs_on_a.get("refs/heads/main").map(String::as_str),
        Some(a_div.as_str())
    );
    let peer_c_ref = format!("refs/peers/{}/heads/main", node_c.actor_id.to_hex());
    assert_eq!(
        refs_on_a.get(&peer_c_ref).map(String::as_str),
        Some(c_div.as_str())
    );
    let remote_refs_a = node_a
        .runtime
        .repos
        .list_git_remote_refs(&repo_id)
        .await
        .unwrap();
    assert!(remote_refs_a.contains_key(&peer_c_ref));
    let signed_only = node_a
        .runtime
        .repos
        .list_git_branch_and_tag_refs(&repo_id)
        .await
        .unwrap();
    assert!(!signed_only.contains_key(&peer_c_ref));

    // C syncs from A -> C keeps `refs/heads/main == c_div` and preserves A's diverged tip under `refs/peers/<A>/heads/main`.
    let _ = node_c
        .runtime
        .sync_repo(repo_id, Some(node_a.actor_id), None)
        .await
        .unwrap();
    let refs_on_c = node_c
        .runtime
        .repos
        .list_refs(&repo_id, None)
        .await
        .unwrap();
    assert_eq!(
        refs_on_c.get("refs/heads/main").map(String::as_str),
        Some(c_div.as_str())
    );
    let peer_a_ref = format!("refs/peers/{}/heads/main", node_a.actor_id.to_hex());
    assert_eq!(
        refs_on_c.get(&peer_a_ref).map(String::as_str),
        Some(a_div.as_str())
    );

    // A merges C's diverged tip into main and pushes with old_oid=a_div while C is on c_div; C must fast-forward immediately without restarting.
    let _ = run_git(
        &work_a,
        &[
            "fetch",
            node_a.runtime.repos.git_dir(&repo_id).to_str().unwrap(),
            &peer_c_ref,
        ],
    );
    let _ = run_git(&work_a, &["merge", "--no-edit", "FETCH_HEAD"]);
    let a_merged = Oid::parse(&run_git(&work_a, &["rev-parse", "HEAD"])).unwrap();
    let pack_merged = pack_for(&work_a, &a_merged, std::slice::from_ref(&v1)).await;
    ipc_push(
        &node_a.socket_path,
        repo_id,
        &pack_merged,
        "refs/heads/main",
        Some(&a_div),
        &a_merged,
        None,
    )
    .await
    .unwrap();
    wait_for_ref(&node_c.runtime, &repo_id, "refs/heads/main", &a_merged).await;

    // Verify A pushes a new branch to C without holding any stored token (`AccessGrant::Authority` on C).
    assert!(node_a.runtime.tokens.list().await.unwrap().is_empty());
    ipc_push(
        &node_a.socket_path,
        repo_id,
        &pack_a_div,
        "refs/heads/from-a",
        None,
        &a_div,
        Some(node_c.actor_id),
    )
    .await
    .unwrap();
    wait_for_ref(&node_c.runtime, &repo_id, "refs/heads/from-a", &a_div).await;

    node_a.shutdown().await;
    node_c.shutdown().await;
    hub.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delegated_non_maintainer_handoff_anti_escalation_and_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    let dir_c = tmp.path().join("node-c");
    let dir_d = tmp.path().join("node-d");
    let work_a = tmp.path().join("work-a");
    let work_c = tmp.path().join("work-c");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let mut cfg_a = base_node_config(&dir_a);
    cfg_a.upstream_hubs = vec![hub.listen_addr.clone()];
    let mut cfg_b = base_node_config(&dir_b);
    cfg_b.upstream_hubs = vec![hub.listen_addr.clone()];
    let mut cfg_c = base_node_config(&dir_c);
    cfg_c.upstream_hubs = vec![hub.listen_addr.clone()];
    let mut cfg_d = base_node_config(&dir_d);
    cfg_d.upstream_hubs = vec![hub.listen_addr.clone()];

    let node_a = NodeDaemon::start(cfg_a).await.unwrap();
    let node_b = NodeDaemon::start(cfg_b).await.unwrap();
    let node_c = NodeDaemon::start(cfg_c).await.unwrap();
    let node_d = NodeDaemon::start(cfg_d).await.unwrap();

    wait_for_relayed_route(&node_a.runtime, &node_b.actor_id).await;
    wait_for_relayed_route(&node_b.runtime, &node_a.actor_id).await;
    wait_for_relayed_route(&node_b.runtime, &node_c.actor_id).await;
    wait_for_relayed_route(&node_c.runtime, &node_b.actor_id).await;
    wait_for_relayed_route(&node_a.runtime, &node_c.actor_id).await;
    wait_for_relayed_route(&node_c.runtime, &node_a.actor_id).await;
    wait_for_relayed_route(&node_c.runtime, &node_d.actor_id).await;
    wait_for_relayed_route(&node_d.runtime, &node_c.actor_id).await;
    wait_for_relayed_route(&node_a.runtime, &node_d.actor_id).await;
    wait_for_relayed_route(&node_d.runtime, &node_a.actor_id).await;

    let state = node_a
        .runtime
        .repos
        .create_repo(
            "delegated-repo".to_owned(),
            "Non-maintainer delegation chain".to_owned(),
            RepoVisibility::Private,
            MergePolicy {
                quorum: 1,
                required_checks: Vec::new(),
                require_signed_refs: true,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = state.repo_id;

    let v1 = commit_file(&work_a, "Alice", "init.txt", "root\n", "v1");
    let pack_v1 = pack_for(&work_a, &v1, &[]).await;
    node_a
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack_v1,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: None,
                new_oid: Some(v1.clone()),
            }],
        )
        .await
        .unwrap();

    // A invites non-maintainer B with write capability and 1 downstream delegation hop.
    let inv_ab = node_a
        .runtime
        .create_invite(repo_id, CAP_WRITE, 3_600, 1, Some(1), false, None)
        .await
        .unwrap();
    let redeemed_b = node_b
        .runtime
        .redeem_invite(&InvitePayload::parse_any_link(&inv_ab.uri).unwrap())
        .await
        .unwrap();
    assert_eq!(redeemed_b.capability, CAP_WRITE);

    // B cannot escalate `write` -> `maintain`, and cannot request another `delegations = 1` hop.
    assert!(matches!(
        node_b
            .runtime
            .create_invite(repo_id, CAP_MAINTAIN, 3_600, 1, Some(0), false, None)
            .await,
        Err(NodeError::AccessDenied(_))
    ));
    assert!(matches!(
        node_b
            .runtime
            .create_invite(repo_id, CAP_WRITE, 3_600, 1, Some(1), false, None)
            .await,
        Err(NodeError::AccessDenied(_))
    ));

    // B cleanly delegates a leaf `write` invite (`delegations = 0`) to C.
    let inv_bc = node_b
        .runtime
        .create_invite(repo_id, CAP_WRITE, 3_600, 1, Some(0), false, None)
        .await
        .unwrap();
    let redeemed_c = node_c
        .runtime
        .redeem_invite(&InvitePayload::parse_any_link(&inv_bc.uri).unwrap())
        .await
        .unwrap();
    assert_eq!(redeemed_c.capability, CAP_WRITE);

    // C has 0 delegations remaining and cannot delegate further to D.
    assert!(matches!(
        node_c
            .runtime
            .create_invite(repo_id, CAP_WRITE, 3_600, 1, Some(0), false, None)
            .await,
        Err(NodeError::AccessDenied(_))
    ));
    assert!(matches!(
        node_c
            .runtime
            .mint_repo_token(repo_id, node_d.actor_id, CAP_WRITE, 3_600, Some(0))
            .await,
        Err(NodeError::AccessDenied(_))
    ));
    assert!(matches!(
        node_d
            .runtime
            .sync_repo(repo_id, Some(node_a.actor_id), None)
            .await,
        Err(NodeError::AccessDenied(_))
    ));

    // B goes offline completely before C collaborates with A.
    node_b.shutdown().await;

    // C pushes v2 via peer-agnostic RepoPushPack -> chained COSE `writer_token` (A -> B -> C) reaches A.
    init_work_dir(&work_c, "Charlie");
    let _ = run_git(
        &work_c,
        &[
            "fetch",
            node_c.runtime.repos.git_dir(&repo_id).to_str().unwrap(),
            "refs/heads/main",
        ],
    );
    let _ = run_git(&work_c, &["reset", "--hard", "FETCH_HEAD"]);
    let c_v2 = commit_file(&work_c, "Charlie", "work.txt", "c-chain-push\n", "v2 by C");
    let pack_c2 = pack_for(&work_c, &c_v2, std::slice::from_ref(&v1)).await;
    ipc_push(
        &node_c.socket_path,
        repo_id,
        &pack_c2,
        "refs/heads/main",
        Some(&v1),
        &c_v2,
        None,
    )
    .await
    .unwrap();
    wait_for_ref(&node_a.runtime, &repo_id, "refs/heads/main", &c_v2).await;

    // A revokes B's original invite -> C's chained token becomes invalid across the network.
    let _ = node_a
        .runtime
        .revoke_invite(&inv_ab.record.invite_id_hex)
        .await
        .unwrap();
    let _ = node_c.runtime.sync_repo(repo_id, None, None).await;
    assert!(
        node_c
            .runtime
            .find_token_for(&repo_id, RepoAction::Write, None)
            .await
            .unwrap()
            .is_none(),
        "C should reject its chained token once A's HubMailbox revocation is synced"
    );

    let c_v3 = commit_file(
        &work_c,
        "Charlie",
        "work.txt",
        "after-revoke\n",
        "v3 revoked",
    );
    let pack_c3 = pack_for(&work_c, &c_v3, std::slice::from_ref(&c_v2)).await;
    assert!(
        matches!(
            ipc_push(
                &node_c.socket_path,
                repo_id,
                &pack_c3,
                "refs/heads/main",
                Some(&c_v2),
                &c_v3,
                None,
            )
            .await,
            Err(NodeError::AccessDenied(msg)) if msg.contains("denied")
        ),
        "revoked local writer must be denied on peer-agnostic RepoPushPack before mutating local refs"
    );
    let route_ca = node_c
        .runtime
        .resolve_route(&node_a.actor_id)
        .await
        .unwrap();
    let stale_sr = gitiverse_core::SignedRefMap::sign_with_token(
        repo_id,
        [(String::from("refs/heads/main"), c_v3.as_str().to_owned())]
            .into_iter()
            .collect(),
        99,
        9_999_999,
        node_c
            .runtime
            .repos
            .load_signed_refs_for(&repo_id, &node_c.actor_id)
            .await
            .unwrap()
            .and_then(|s| s.writer_token),
        &*node_c.runtime.identity.node_identity(),
    )
    .await
    .unwrap();
    assert!(matches!(
        node_c
            .runtime
            .push_remote_pack(
                &route_ca,
                repo_id,
                pack_c3.clone(),
                vec![gitiverse_core::RefUpdate {
                    name: "refs/heads/main".to_owned(),
                    old_oid: Some(c_v2.as_str().to_owned()),
                    new_oid: Some(c_v3.as_str().to_owned()),
                }],
                Some(stale_sr.clone()),
                None,
            )
            .await,
        Err(NodeError::AccessDenied(_))
    ));
    assert!(matches!(
        node_a
            .runtime
            .repos
            .apply_replicated_refs(&repo_id, &pack_c3, stale_sr, &*node_a.runtime.revocations)
            .await,
        Err(NodeError::AccessDenied(_))
    ));

    node_a.shutdown().await;
    node_c.shutdown().await;
    node_d.shutdown().await;
    hub.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_encrypted_private_hub_sync_and_background_gossip() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    let dir_c = tmp.path().join("node-c");
    let work_a = tmp.path().join("work-a");
    let work_c = tmp.path().join("work-c");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let make_bg_cfg = |dir: &Path| {
        let mut cfg = base_node_config(dir);
        cfg.upstream_hubs = vec![hub.listen_addr.clone()];
        cfg.event_driven_sync = true;
        cfg.background_sync_interval_secs = Some(1);
        cfg
    };

    // 1-3: A connects, creates private repo + v1, shares live+delegable invite to B; B redeems; A shuts down.
    let node_a = NodeDaemon::start(make_bg_cfg(&dir_a)).await.unwrap();
    let state = node_a
        .runtime
        .repos
        .create_repo(
            "top-secret-repo".to_owned(),
            "Confidential offline mesh".to_owned(),
            RepoVisibility::Private,
            MergePolicy {
                quorum: 1,
                required_checks: Vec::new(),
                require_signed_refs: true,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = state.repo_id;
    let v1 = commit_file(&work_a, "Alice", "secret.txt", "baseline-v1\n", "v1");
    let pack_v1 = pack_for(&work_a, &v1, &[]).await;
    node_a
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack_v1,
            &[RefUpdateSpec {
                ref_name: "refs/heads/main".to_owned(),
                expected_old_oid: None,
                new_oid: Some(v1.clone()),
            }],
        )
        .await
        .unwrap();

    let inv_ab = node_a
        .runtime
        .create_invite(repo_id, CAP_WRITE, 3_600, 1, Some(1), false, None)
        .await
        .unwrap();

    let node_b = NodeDaemon::start(make_bg_cfg(&dir_b)).await.unwrap();
    wait_for_relayed_route(&node_b.runtime, &node_a.actor_id).await;
    let _ = node_b
        .runtime
        .redeem_invite(&InvitePayload::parse_any_link(&inv_ab.uri).unwrap())
        .await
        .unwrap();
    node_a.shutdown().await;

    // 4: C connects, redeems B's invite live -> B publishes encrypted `known_peers: [A, C]` to HubMailbox, then B shuts down.
    let node_c = NodeDaemon::start(make_bg_cfg(&dir_c)).await.unwrap();
    wait_for_relayed_route(&node_c.runtime, &node_b.actor_id).await;
    let inv_bc = node_b
        .runtime
        .create_invite(repo_id, CAP_WRITE, 3_600, 1, Some(0), false, None)
        .await
        .unwrap();
    let _ = node_c
        .runtime
        .redeem_invite(&InvitePayload::parse_any_link(&inv_bc.uri).unwrap())
        .await
        .unwrap();
    node_b.shutdown().await;

    // 5: While BOTH A and B are offline, C commits v2 with a unique secret marker and pushes via RepoPushPack (`peer: None`).
    init_work_dir(&work_c, "Charlie");
    let _ = run_git(
        &work_c,
        &[
            "fetch",
            node_c.runtime.repos.git_dir(&repo_id).to_str().unwrap(),
            "refs/heads/main",
        ],
    );
    let _ = run_git(&work_c, &["reset", "--hard", "FETCH_HEAD"]);
    let c_v2 = commit_file(
        &work_c,
        "Charlie",
        "secret.txt",
        "SUPER_SECRET_COLLAB_TOKEN_XYZ\n",
        "v2 by C offline",
    );
    let pack_c2 = pack_for(&work_c, &c_v2, std::slice::from_ref(&v1)).await;
    ipc_push(
        &node_c.socket_path,
        repo_id,
        &pack_c2,
        "refs/heads/main",
        Some(&v1),
        &c_v2,
        None,
    )
    .await
    .unwrap();
    node_c.shutdown().await;

    // 6: While BOTH B and C are offline, A restarts on `dir_a` and automatically converges onto v2 via background gossip/sync.
    let node_a_restarted = NodeDaemon::start(make_bg_cfg(&dir_a)).await.unwrap();
    wait_for_ref(
        &node_a_restarted.runtime,
        &repo_id,
        "refs/heads/main",
        &c_v2,
    )
    .await;

    // 7: While B and C are still offline, A commits v3 and pushes encrypted update to HubMailbox, then shuts down.
    let _ = run_git(
        &work_a,
        &[
            "fetch",
            node_a_restarted
                .runtime
                .repos
                .git_dir(&repo_id)
                .to_str()
                .unwrap(),
            "refs/heads/main",
        ],
    );
    let _ = run_git(&work_a, &["reset", "--hard", "FETCH_HEAD"]);
    let a_v3 = commit_file(
        &work_a,
        "Alice",
        "secret-a.txt",
        "follow-up-from-a-v3\n",
        "v3 by A offline",
    );
    let pack_a3 = pack_for(&work_a, &a_v3, std::slice::from_ref(&c_v2)).await;
    ipc_push(
        &node_a_restarted.socket_path,
        repo_id,
        &pack_a3,
        "refs/heads/main",
        Some(&c_v2),
        &a_v3,
        None,
    )
    .await
    .unwrap();
    node_a_restarted.shutdown().await;

    // 8: While A and B are offline, C restarts and automatically converges onto v3.
    let node_c_restarted = NodeDaemon::start(make_bg_cfg(&dir_c)).await.unwrap();
    wait_for_ref(
        &node_c_restarted.runtime,
        &repo_id,
        "refs/heads/main",
        &a_v3,
    )
    .await;
    node_c_restarted.shutdown().await;

    // 9: Hub storage must hold zero plaintext secrets, repo name, or repo ID.
    let hub_storage = hub_dir.join("storage");
    assert!(
        !contains_bytes_recursively(&hub_storage, b"SUPER_SECRET_COLLAB_TOKEN_XYZ"),
        "C's secret payload leaked in plaintext into hub storage"
    );
    assert!(
        !contains_bytes_recursively(&hub_storage, b"follow-up-from-a-v3"),
        "A's secret payload leaked in plaintext into hub storage"
    );
    assert!(
        !contains_bytes_recursively(&hub_storage, b"top-secret-repo"),
        "private repo name leaked in plaintext into hub storage"
    );
    assert!(
        !contains_bytes_recursively(&hub_storage, repo_id.to_hex().as_bytes()),
        "private repo_id leaked in plaintext into hub storage"
    );

    hub.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_repo_does_not_swallow_relayed_error_when_mailbox_is_stale() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    let work_a = tmp.path().join("work-a");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let mut cfg_a = base_node_config(&dir_a);
    cfg_a.upstream_hubs = vec![hub.listen_addr.clone()];
    let mut cfg_b = base_node_config(&dir_b);
    cfg_b.upstream_hubs = vec![hub.listen_addr.clone()];

    let node_a = NodeDaemon::start(cfg_a).await.unwrap();
    let node_b = NodeDaemon::start(cfg_b).await.unwrap();
    wait_for_relayed_route(&node_b.runtime, &node_a.actor_id).await;

    let created = node_a
        .runtime
        .repos
        .create_repo(
            "stale-mailbox-error".to_owned(),
            String::new(),
            RepoVisibility::Private,
            MergePolicy {
                quorum: 1,
                required_checks: Vec::new(),
                require_signed_refs: true,
            },
            vec![node_b.actor_id],
        )
        .await
        .unwrap();
    let repo_id = created.repo_id;

    init_work_dir(&work_a, "Alice");
    let v1 = commit_file(&work_a, "Alice", "f.txt", "v1\n", "v1");
    let p1 = pack_for(&work_a, &v1, &[]).await;
    ipc_push(
        &node_a.socket_path,
        repo_id,
        &p1,
        "refs/heads/main",
        None,
        &v1,
        None,
    )
    .await
    .unwrap();

    // B joins and syncs via mailbox so A's mailbox sequence is already > 0 locally on B.
    let inv = node_a
        .runtime
        .create_invite(repo_id, CAP_WRITE, 3_600, 1, Some(0), true, None)
        .await
        .unwrap();
    let _ = node_b
        .runtime
        .redeem_invite(&InvitePayload::parse_any_link(&inv.uri).unwrap())
        .await
        .unwrap();
    let _ = node_b
        .runtime
        .sync_repo(repo_id, Some(node_a.actor_id), None)
        .await
        .unwrap();

    // Now B creates repo_2 locally while A stays online on the relay.
    // A has no repo_2 and no new mailbox entries beyond repo_1's seq > 0, so relayed sync_repo(repo_2, Some(A)) must return Err instead of swallowing it.
    let created_2 = node_b
        .runtime
        .repos
        .create_repo(
            "local-only-repo".to_owned(),
            String::new(),
            RepoVisibility::Private,
            MergePolicy {
                quorum: 1,
                required_checks: Vec::new(),
                require_signed_refs: true,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id_2 = created_2.repo_id;

    let relayed_err = node_b
        .runtime
        .sync_repo(repo_id_2, Some(node_a.actor_id), None)
        .await;
    assert!(
        relayed_err.is_err(),
        "stale mailbox with unchanged seq must not swallow relayed sync_from_route error: {relayed_err:?}"
    );

    node_b.shutdown().await;
    node_a.shutdown().await;
    hub.shutdown().await;
}
