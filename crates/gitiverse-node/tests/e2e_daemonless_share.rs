#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use gitiverse_core::{
    CAP_READ, DOMAIN_ID, GitiverseRequest, InvitePayload, MergePolicy, RepoId, RepoVisibility,
    repo_scope,
};
use gitiverse_git::{GitStore, Oid, RefUpdateSpec, build_pack};
use gitiverse_node::{
    EphemeralOptions, NodeConfig, NodeDaemon, NodeEvent, NodeRuntime, PeerRoute, PersistentIdentity,
};
use wire_mesh_core::adapters::TlsTransport;
use wire_mesh_core::domain::session::{HandlerRegistry, Session, SessionOptions};
use wire_mesh_core::ports::Transport;
use wire_mesh_wire::decode_exact;

fn base_node_config(data_dir: &Path) -> NodeConfig {
    let mut cfg = NodeConfig::with_data_dir(data_dir);
    cfg.listen_addr = "127.0.0.1:0".to_owned();
    cfg.require_client_cert = true;
    cfg.ws_listen_addr = None;
    cfg.web_listen_addr = None;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ephemeral_share_host_and_joiner_sync_over_relay_and_emit_sync_ack() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let alice_dir = tmp.path().join("alice");
    let bob_dir = tmp.path().join("bob");
    let scratch_dir = tmp.path().join("scratch");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let mut alice_cfg = base_node_config(&alice_dir);
    alice_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let alice = NodeDaemon::start_ephemeral(alice_cfg.clone(), EphemeralOptions::share_host())
        .await
        .unwrap();
    assert!(
        !alice_cfg.resolved_socket_path().exists(),
        "ephemeral host must not bind a Unix IPC socket"
    );

    let mut bob_cfg = base_node_config(&bob_dir);
    bob_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let bob = NodeDaemon::start_ephemeral(bob_cfg, EphemeralOptions::outbound_only())
        .await
        .unwrap();
    wait_for_relayed_route(&bob.runtime, &alice.actor_id).await;

    let mut events_rx = alice.runtime.subscribe_events();
    let state = alice
        .runtime
        .repos
        .create_repo(
            "ephemeral-relayed",
            "Ephemeral share test",
            RepoVisibility::Private,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id: RepoId = state.repo_id;

    let (commit_1, pack_1) = commit_pack(
        &scratch_dir,
        "hello.txt",
        "ephemeral relay v1\n",
        None,
        "initial commit",
    );
    let _ = alice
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

    let invite = alice
        .runtime
        .create_invite(repo_id, CAP_READ, 3_600, 1, None, false, None)
        .await
        .unwrap();
    let parsed = InvitePayload::parse_any_link(&invite.uri).unwrap();

    let redeemed = bob.runtime.redeem_invite(&parsed).await.unwrap();
    assert_eq!(redeemed.redeemed_via, "live");
    assert_eq!(redeemed.repo.repo_id, repo_id);
    assert!(
        bob.runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_1)
            .await
            .unwrap()
    );

    assert_share_sync_events(
        &alice.runtime,
        &mut events_rx,
        repo_id,
        &invite.record.invite_id_hex,
        bob.actor_id,
    )
    .await;

    bob.shutdown().await;
    alice.shutdown().await;
    hub.shutdown().await;
}

async fn assert_share_sync_events(
    alice_runtime: &NodeRuntime,
    events_rx: &mut tokio::sync::broadcast::Receiver<NodeEvent>,
    repo_id: RepoId,
    expected_invite_id_hex: &str,
    bob_actor: gitiverse_core::ActorId,
) {
    let mut saw_redeemed = false;
    let mut saw_pack_sent = false;
    let mut saw_sync_ack = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(saw_redeemed && saw_pack_sent && saw_sync_ack) && tokio::time::Instant::now() < deadline
    {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_secs(2), events_rx.recv()).await {
            match ev {
                NodeEvent::InviteRedeemed {
                    repo_id: ev_repo,
                    invite_id_hex,
                    peer,
                    ..
                } if ev_repo == repo_id
                    && invite_id_hex == expected_invite_id_hex
                    && peer == bob_actor =>
                {
                    saw_redeemed = true;
                }
                NodeEvent::PackSent {
                    repo_id: ev_repo,
                    peer,
                } if ev_repo == repo_id && peer == bob_actor => {
                    saw_pack_sent = true;
                }
                NodeEvent::SyncAck {
                    repo_id: ev_repo,
                    invite_id_hex: Some(id),
                    peer: Some(peer),
                } if ev_repo == repo_id && id == expected_invite_id_hex && peer == bob_actor => {
                    saw_sync_ack = true;
                }
                _ => {}
            }
        }
    }
    assert!(saw_redeemed, "missing InviteRedeemed event");
    assert!(saw_pack_sent, "missing PackSent event");
    assert!(saw_sync_ack, "missing SyncAck event");
    assert_eq!(
        alice_runtime.invite_received_by(expected_invite_id_hex),
        vec![bob_actor]
    );
    alice_runtime
        .wait_for_outbound_transfers(Duration::from_secs(5))
        .await;
    assert_eq!(alice_runtime.active_outbound_transfers(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_peer_without_sync_ack_completes_pack_sent_and_drains_transfers() {
    let tmp = tempfile::tempdir().unwrap();
    let alice_dir = tmp.path().join("alice");
    let legacy_dir = tmp.path().join("legacy-peer");
    let scratch_dir = tmp.path().join("scratch");

    let alice_cfg = base_node_config(&alice_dir);
    let alice = NodeDaemon::start_ephemeral(alice_cfg, EphemeralOptions::share_host())
        .await
        .unwrap();
    let alice_addr = alice.listen_addr.clone().unwrap();

    let mut events_rx = alice.runtime.subscribe_events();
    let state = alice
        .runtime
        .repos
        .create_repo(
            "legacy-no-ack",
            "Legacy peer fallback test",
            RepoVisibility::Private,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = state.repo_id;
    let (commit_1, pack_1) = commit_pack(&scratch_dir, "f.txt", "legacy v1\n", None, "c1");
    let _ = alice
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

    let invite = alice
        .runtime
        .create_invite(repo_id, CAP_READ, 3_600, 1, None, false, None)
        .await
        .unwrap();
    let parsed = InvitePayload::parse_any_link(&invite.uri).unwrap();

    // Connect using raw wire-mesh mTLS session and issue invite.redeem + inline pack.fetch without sync.ack.
    std::fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_id = PersistentIdentity::load_or_generate(&legacy_dir).unwrap();
    let legacy_actor = legacy_id.actor_id();
    let transport = TlsTransport::new(legacy_id.tls_identity()).require_client_cert(true);
    let conn = transport.connect(&alice_addr).await.unwrap();
    let (session, _ev) = Session::accept_with(
        conn,
        [DOMAIN_ID.to_owned()],
        HandlerRegistry::new(),
        SessionOptions::new(),
    )
    .await
    .unwrap();
    let session = Arc::new(session);

    let redeem_req = GitiverseRequest::InviteRedeem {
        repo_id,
        invite_code: parsed.invite_code.to_vec(),
    };
    let redeem_out = session
        .send_manage_request(
            redeem_req.to_manage_command(),
            repo_scope(&repo_id),
            None,
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();
    let granted_token_cbor = match redeem_out {
        wire_mesh_wire::management::ManageOutcome::Ok(ok) => {
            let Some(wire_mesh_wire::value::CborValue::Bytes(raw)) =
                ok.extra.get(&"granted-token-cbor".to_owned())
            else {
                panic!("missing granted-token-cbor");
            };
            raw.clone()
        }
        other => panic!("unexpected redeem outcome: {other:?}"),
    };
    let token: wire_mesh_wire::tokens::CoseSign1 = decode_exact(&granted_token_cbor).unwrap();

    let pack_req = GitiverseRequest::PackFetch {
        repo_id,
        wants: vec![commit_1.as_str().to_owned()],
        haves: Vec::new(),
    };
    let pack_out = session
        .send_manage_request(
            pack_req.to_manage_command(),
            repo_scope(&repo_id),
            Some(token),
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();
    assert!(matches!(
        pack_out,
        wire_mesh_wire::management::ManageOutcome::Ok(_)
    ));

    let mut saw_redeemed = false;
    let mut saw_pack_sent = false;
    let mut saw_sync_ack = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !(saw_redeemed && saw_pack_sent) && tokio::time::Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(500), events_rx.recv()).await
        {
            match ev {
                NodeEvent::InviteRedeemed {
                    repo_id: ev_repo,
                    peer,
                    ..
                } if ev_repo == repo_id && peer == legacy_actor => saw_redeemed = true,
                NodeEvent::PackSent {
                    repo_id: ev_repo,
                    peer,
                } if ev_repo == repo_id && peer == legacy_actor => saw_pack_sent = true,
                NodeEvent::SyncAck { .. } => saw_sync_ack = true,
                _ => {}
            }
        }
    }
    assert!(saw_redeemed, "missing InviteRedeemed for legacy peer");
    assert!(saw_pack_sent, "missing PackSent for legacy peer");
    assert!(!saw_sync_ack, "legacy peer should not emit SyncAck");
    assert!(
        alice
            .runtime
            .invite_received_by(&invite.record.invite_id_hex)
            .is_empty()
    );
    assert_eq!(alice.runtime.active_outbound_transfers(), 0);

    let _ = session.close().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ephemeral_node_dials_persisted_peer_addresses_after_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let alice_dir = tmp.path().join("alice");
    let bob_dir = tmp.path().join("bob");
    let scratch_dir = tmp.path().join("scratch");

    let alice_cfg = base_node_config(&alice_dir);
    let alice = NodeDaemon::start(alice_cfg).await.unwrap();

    let state = alice
        .runtime
        .repos
        .create_repo(
            "public-ephemeral-reconnect",
            "Reconnect test",
            RepoVisibility::Public,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = state.repo_id;

    let (commit_1, pack_1) = commit_pack(&scratch_dir, "a.txt", "v1\n", None, "v1");
    let _ = alice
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

    // First ephemeral Bob connects to Alice explicitly, syncs commit 1, and exits.
    let bob1 = NodeDaemon::start_ephemeral(
        base_node_config(&bob_dir),
        EphemeralOptions::outbound_only(),
    )
    .await
    .unwrap();
    let dialed = bob1
        .runtime
        .connect_peer(&alice.listen_addr, Some(alice.actor_id))
        .await
        .unwrap();
    assert_eq!(dialed, alice.actor_id);
    let _ = bob1
        .runtime
        .sync_repo(repo_id, Some(alice.actor_id), None)
        .await
        .unwrap();
    bob1.shutdown().await;

    // Alice adds commit 2 while Bob has no running daemon or session.
    let (commit_2, pack_2) =
        commit_pack(&scratch_dir, "a.txt", "v2\n", Some(commit_1.as_str()), "v2");
    let _ = alice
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

    // Second ephemeral Bob opens the same data directory and dials known repo peers without explicit connect_peer.
    let bob2 = NodeDaemon::start_ephemeral(
        base_node_config(&bob_dir),
        EphemeralOptions::outbound_only(),
    )
    .await
    .unwrap();
    bob2.runtime.dial_known_peers_for_repo(&repo_id).await;
    let _ = bob2.runtime.sync_repo(repo_id, None, None).await.unwrap();
    let refs = bob2.runtime.repos.list_refs(&repo_id, None).await.unwrap();
    assert_eq!(
        refs.get("refs/heads/main").map(String::as_str),
        Some(commit_2.as_str())
    );
    let seen_peers: BTreeSet<_> = bob2
        .runtime
        .repos
        .list_repo_peers(&repo_id)
        .await
        .unwrap()
        .into_iter()
        .collect();
    assert!(seen_peers.contains(&alice.actor_id));

    bob2.shutdown().await;
    alice.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ephemeral_join_over_hub_only_succeeds_without_pre_waiting_route() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let alice_dir = tmp.path().join("alice");
    let bob_dir = tmp.path().join("bob");
    let scratch_dir = tmp.path().join("scratch");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let mut alice_cfg = base_node_config(&alice_dir);
    alice_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let alice = NodeDaemon::start_ephemeral(alice_cfg, EphemeralOptions::share_host())
        .await
        .unwrap();

    let mut events_rx = alice.runtime.subscribe_events();
    let state = alice
        .runtime
        .repos
        .create_repo(
            "ephemeral-hub-no-prewait",
            "Hub directory race regression test",
            RepoVisibility::Private,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = state.repo_id;

    let (commit_1, pack_1) = commit_pack(
        &scratch_dir,
        "hello.txt",
        "hub no prewait v1\n",
        None,
        "initial commit",
    );
    let _ = alice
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

    let invite = alice
        .runtime
        .create_invite(repo_id, CAP_READ, 3_600, 1, None, false, None)
        .await
        .unwrap();
    let parsed = InvitePayload::parse_any_link(&invite.uri).unwrap();

    let mut bob_cfg = base_node_config(&bob_dir);
    bob_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let bob = NodeDaemon::start_ephemeral(bob_cfg, EphemeralOptions::outbound_only())
        .await
        .unwrap();

    // Immediately redeem after start_ephemeral without pre-waiting for a relayed route.
    let redeemed = bob.runtime.redeem_invite(&parsed).await.unwrap();
    assert_eq!(redeemed.redeemed_via, "live");
    assert_eq!(redeemed.repo.repo_id, repo_id);
    assert!(
        bob.runtime
            .repos
            .git_store(&repo_id)
            .object_exists(&commit_1)
            .await
            .unwrap()
    );

    assert_share_sync_events(
        &alice.runtime,
        &mut events_rx,
        repo_id,
        &invite.record.invite_id_hex,
        bob.actor_id,
    )
    .await;

    bob.shutdown().await;
    alice.shutdown().await;
    hub.shutdown().await;
}
