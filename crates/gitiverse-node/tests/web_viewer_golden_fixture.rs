#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use gitiverse_ci::{CheckAttestation, CheckStatus};
use gitiverse_cob::{
    Dag, DagOp, GovernanceAction, GovernanceState, IssueAction, IssueState, IssueStatus,
    PatchAction, PatchState, PatchStatus, VerdictKind,
};
use gitiverse_core::{
    ActorId, CAP_READ, InvitePayload, MergePolicy, RepoManifest, RepoVisibility, SignedRefMap,
};
use gitiverse_git::{Oid, RefUpdateSpec, build_pack, quarantine_index_pack};
use gitiverse_node::{MailboxEntry, NodeConfig, NodeDaemon};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use wire_mesh_core::domain::data_sync::handle_data_request;
use wire_mesh_wire::data::DataRequestFrame;
use wire_mesh_wire::to_vec;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GoldenRepoInfo {
    name: String,
    description: String,
    visibility: String,
    founder: String,
    merge_policy: MergePolicy,
    maintainers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GoldenExpected {
    repo_name: String,
    repo_id: String,
    peer_actor: String,
    contributor_actor: String,
    invite_id_hex: String,
    default_branch: String,
    base_commit: String,
    head_commit: String,
    pr_head_commit: String,
    open_issue_id: String,
    open_issue_title: String,
    closed_issue_id: String,
    pr_id: String,
    pr_title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WebViewerGoldenFixture {
    invite_fragment: String,
    invite_url: String,
    manifest_cbor_hex: String,
    repo_info: GoldenRepoInfo,
    signed_refs_cbor_hex: String,
    refs: BTreeMap<String, String>,
    pack_bytes_hex: String,
    delta_pack_bytes_hex: String,
    issue_ops_json: Vec<String>,
    patch_ops_json: Vec<String>,
    governance_ops_json: Vec<String>,
    attestations_cbor_hex: Vec<String>,
    encrypted_bundle_mailbox_entry_json: String,
    expected: GoldenExpected,
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("web-viewer-golden-repo.json")
}

fn run_git(work: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_AUTHOR_DATE", "2026-12-01T10:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-12-01T10:00:00Z")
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

fn init_work_repo(work: &Path) {
    std::fs::create_dir_all(work).unwrap();
    run_git(work, &["init", "-b", "main"]);
    run_git(work, &["config", "user.name", "Ada Lovelace"]);
    run_git(work, &["config", "user.email", "ada@exadev.example"]);
}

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

fn generate_shared_config_body(revision: &str) -> String {
    let mut out = String::new();
    for idx in 0..48 {
        out.push_str(&format!(
            "section_{idx:02} = \"beacon-cluster-parameter-{revision}-{idx:02}\"\n"
        ));
    }
    out
}

async fn build_golden_fixture() -> WebViewerGoldenFixture {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let author_dir = tmp.path().join("author");
    let contrib_dir = tmp.path().join("contributor");
    let scratch_work = tmp.path().join("work");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let mut author_cfg = base_node_config(&author_dir);
    author_cfg.upstream_hubs = vec![hub.listen_addr.clone()];
    let author = NodeDaemon::start(author_cfg).await.unwrap();

    let contrib = NodeDaemon::start(base_node_config(&contrib_dir))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while author.runtime.hub_sessions.read().await.is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for author hub session"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let state = author
        .runtime
        .repos
        .create_repo(
            "beacon-core",
            "Peer-to-peer beacon library and CLI",
            RepoVisibility::Private,
            MergePolicy {
                quorum: 1,
                required_checks: vec!["ci/test".to_owned()],
                require_signed_refs: true,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = state.repo_id;

    let _ = author
        .runtime
        .repos
        .apply_governance_action(&repo_id, GovernanceAction::AddMaintainer(contrib.actor_id))
        .await
        .unwrap();

    init_work_repo(&scratch_work);
    std::fs::write(
        scratch_work.join("README.md"),
        "# beacon-core\n\nPeer-to-peer beacon node.\n",
    )
    .unwrap();
    std::fs::create_dir_all(scratch_work.join("src")).unwrap();
    std::fs::write(
        scratch_work.join("src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"hello beacon\"\n}\n",
    )
    .unwrap();
    std::fs::write(
        scratch_work.join("beacon.toml"),
        generate_shared_config_body("v1"),
    )
    .unwrap();
    run_git(&scratch_work, &["add", "-A"]);
    run_git(
        &scratch_work,
        &["commit", "-m", "feat: initial beacon core"],
    );
    let commit_1 = Oid::parse(&run_git(&scratch_work, &["rev-parse", "HEAD"])).unwrap();

    std::fs::create_dir_all(scratch_work.join("src/nested")).unwrap();
    std::fs::create_dir_all(scratch_work.join("assets")).unwrap();
    std::fs::write(
        scratch_work.join("src/nested/config.rs"),
        "pub const DEFAULT_PORT: u16 = 9420;\n",
    )
    .unwrap();
    let mut second_cfg = generate_shared_config_body("v1");
    second_cfg.push_str("port = 9420\n");
    std::fs::write(scratch_work.join("beacon.toml"), second_cfg).unwrap();
    std::fs::write(
        scratch_work.join("assets/logo.png"),
        [
            0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01, 0xff,
        ],
    )
    .unwrap();
    run_git(&scratch_work, &["add", "-A"]);
    run_git(
        &scratch_work,
        &["commit", "-m", "chore: add nested config and binary logo"],
    );
    let commit_2 = Oid::parse(&run_git(&scratch_work, &["rev-parse", "HEAD"])).unwrap();

    run_git(&scratch_work, &["checkout", "-b", "feat/telemetry"]);
    std::fs::write(
        scratch_work.join("src/lib.rs"),
        "pub mod telemetry;\n\npub fn greet() -> &'static str {\n    \"hello beacon v2\"\n}\n",
    )
    .unwrap();
    std::fs::write(
        scratch_work.join("src/telemetry.rs"),
        "pub fn record(metric: &str) {\n    let _ = metric;\n}\n",
    )
    .unwrap();
    run_git(&scratch_work, &["add", "-A"]);
    run_git(
        &scratch_work,
        &[
            "commit",
            "-m",
            "feat(telemetry): add structured metric stub",
        ],
    );
    let commit_3 = Oid::parse(&run_git(&scratch_work, &["rev-parse", "HEAD"])).unwrap();

    let git_dir = scratch_work.join(".git");
    let full_pack = build_pack(&git_dir, &[commit_2.clone(), commit_3.clone()], &[])
        .await
        .unwrap();
    let delta_pack = build_pack(
        &git_dir,
        std::slice::from_ref(&commit_3),
        std::slice::from_ref(&commit_2),
    )
    .await
    .unwrap();

    let updates = vec![
        RefUpdateSpec {
            ref_name: "refs/heads/main".to_owned(),
            expected_old_oid: None,
            new_oid: Some(commit_2.clone()),
        },
        RefUpdateSpec {
            ref_name: "refs/heads/feat/telemetry".to_owned(),
            expected_old_oid: None,
            new_oid: Some(commit_3.clone()),
        },
        RefUpdateSpec {
            ref_name: "refs/tags/v0.1.0".to_owned(),
            expected_old_oid: None,
            new_oid: Some(commit_2.clone()),
        },
    ];
    let (_, signed_refs) = author
        .runtime
        .repos
        .push_local(&repo_id, &full_pack, &updates)
        .await
        .unwrap();

    // Issues: open + add/remove label + comment + edit comment, plus a closed issue.
    let issue_open = author
        .runtime
        .repos
        .open_issue(
            &repo_id,
            "Support offline mailbox viewer".to_owned(),
            "Decrypt sealed mailbox snapshot cleanly in the browser.".to_owned(),
            vec!["enhancement".to_owned(), "web".to_owned()],
        )
        .await
        .unwrap();
    let _ = author
        .runtime
        .repos
        .mutate_issue(
            &repo_id,
            &issue_open.id,
            IssueAction::RemoveLabel("web".to_owned()),
        )
        .await
        .unwrap();
    let after_comment = author
        .runtime
        .repos
        .mutate_issue(
            &repo_id,
            &issue_open.id,
            IssueAction::Comment {
                body: "Tested on macOS.".to_owned(),
            },
        )
        .await
        .unwrap();
    let comment_id = after_comment.comments.first().unwrap().id;
    let _ = author
        .runtime
        .repos
        .mutate_issue(
            &repo_id,
            &issue_open.id,
            IssueAction::EditComment {
                comment_id,
                body: "Tested on macOS and Linux.".to_owned(),
            },
        )
        .await
        .unwrap();

    let issue_closed = author
        .runtime
        .repos
        .open_issue(
            &repo_id,
            "Legacy TCP fallback bug".to_owned(),
            "Fixed in relay session ordering.".to_owned(),
            vec!["bug".to_owned()],
        )
        .await
        .unwrap();
    let _ = author
        .runtime
        .repos
        .mutate_issue(
            &repo_id,
            &issue_closed.id,
            IssueAction::SetState(IssueStatus::Closed),
        )
        .await
        .unwrap();

    // PR from author + signed maintainer Approve verdict from contributor.
    let pr = author
        .runtime
        .repos
        .propose_pr(
            &repo_id,
            "Add structured telemetry exporter".to_owned(),
            "Streams metrics over peer sessions.".to_owned(),
            "refs/heads/main".to_owned(),
            commit_2.as_str().to_owned(),
            commit_3.as_str().to_owned(),
        )
        .await
        .unwrap();
    let _ = author
        .runtime
        .repos
        .mutate_pr(
            &repo_id,
            &pr.id,
            PatchAction::ReviewComment {
                path: "src/telemetry.rs".to_owned(),
                line: 2,
                commit: commit_3.as_str().to_owned(),
                body: "Clean helper stub.".to_owned(),
            },
        )
        .await
        .unwrap();

    let (exported_patch_before, _) = author
        .runtime
        .repos
        .export_cob_ops(&repo_id, "patch", Some(&pr.id.to_hex()), &[])
        .await
        .unwrap();
    let mut contrib_patch_dag = Dag::<PatchAction>::new();
    for raw in exported_patch_before {
        let op: DagOp<PatchAction> = serde_json::from_slice(&raw).unwrap();
        let _ = contrib_patch_dag.insert_unchecked(op).unwrap();
    }
    let parents = contrib_patch_dag.tips();
    let lamport = contrib_patch_dag.next_lamport(&parents);
    let approve_op = DagOp::sign_new(
        repo_id,
        "patch",
        parents,
        lamport,
        1_764_583_250_000,
        PatchAction::ReviewVerdict {
            verdict: VerdictKind::Approve,
            commit: commit_3.as_str().to_owned(),
            body: Some("Verified quorum requirements and test coverage.".to_owned()),
        },
        &*contrib.runtime.identity.node_identity(),
    )
    .await
    .unwrap();
    let approve_raw = serde_json::to_vec(&approve_op).unwrap();
    let _ = author
        .runtime
        .repos
        .merge_cob_ops(&repo_id, "patch", Some(&pr.id.to_hex()), &[approve_raw])
        .await
        .unwrap();

    let att_pass_pr = author
        .runtime
        .repos
        .attest_check(
            repo_id,
            commit_3.as_str().to_owned(),
            "ci/test".to_owned(),
            CheckStatus::Pass,
            [0x11; 32],
            [0x22; 32],
        )
        .await
        .unwrap();
    let att_pass_main = author
        .runtime
        .repos
        .attest_check(
            repo_id,
            commit_2.as_str().to_owned(),
            "ci/test".to_owned(),
            CheckStatus::Pass,
            [0x33; 32],
            [0x44; 32],
        )
        .await
        .unwrap();

    // Generate invite + capture the real EncryptedRepoBundle mailbox entry created by NodeRuntime.
    let invite = author
        .runtime
        .create_invite(repo_id, CAP_READ, 86_400, 1, None, true, None)
        .await
        .unwrap();

    let manifest = author
        .runtime
        .repos
        .load_manifest(&repo_id)
        .await
        .unwrap()
        .unwrap();
    let effective = author
        .runtime
        .repos
        .effective_state(&repo_id)
        .await
        .unwrap();
    let refs = author
        .runtime
        .repos
        .list_refs(&repo_id, None)
        .await
        .unwrap();

    let (issue_ops_raw, _) = author
        .runtime
        .repos
        .export_cob_ops(&repo_id, "issue", None, &[])
        .await
        .unwrap();
    let (patch_ops_raw, _) = author
        .runtime
        .repos
        .export_cob_ops(&repo_id, "patch", None, &[])
        .await
        .unwrap();
    let (governance_ops_raw, _) = author
        .runtime
        .repos
        .export_cob_ops(&repo_id, "governance", None, &[])
        .await
        .unwrap();

    let data_req = DataRequestFrame {
        peer: author.runtime.identity.device_id(),
        from_seq: 0,
    };
    let entries_frame = handle_data_request(&*author.runtime.storage, &data_req, 64)
        .await
        .unwrap()
        .unwrap();
    let encrypted_bundle_entry_json = entries_frame
        .entries
        .iter()
        .find_map(|raw| {
            let parsed = serde_json::from_slice::<MailboxEntry>(raw).ok()?;
            match &parsed {
                MailboxEntry::EncryptedRepoBundle { invite_id_hex, .. }
                    if invite_id_hex == &invite.record.invite_id_hex =>
                {
                    Some(String::from_utf8(raw.clone()).unwrap())
                }
                _ => None,
            }
        })
        .expect("EncryptedRepoBundle entry missing from author core/data storage");

    let rebuilt_pack = author
        .runtime
        .repos
        .build_pack(
            &repo_id,
            &[commit_2.as_str().to_owned(), commit_3.as_str().to_owned()],
            &[],
        )
        .await
        .unwrap();

    let fixture = WebViewerGoldenFixture {
        invite_fragment: invite.payload_fragment.clone(),
        invite_url: invite.https_launcher_url.clone(),
        manifest_cbor_hex: hex::encode(to_vec(&manifest)),
        repo_info: GoldenRepoInfo {
            name: effective.name.clone(),
            description: effective.description.clone(),
            visibility: "private".to_owned(),
            founder: effective.founder.to_string(),
            merge_policy: effective.merge_policy.clone(),
            maintainers: effective
                .maintainers
                .iter()
                .map(ToString::to_string)
                .collect(),
        },
        signed_refs_cbor_hex: hex::encode(to_vec(&signed_refs)),
        refs,
        pack_bytes_hex: hex::encode(&rebuilt_pack),
        delta_pack_bytes_hex: hex::encode(&delta_pack),
        issue_ops_json: issue_ops_raw
            .into_iter()
            .map(|b| String::from_utf8(b).unwrap())
            .collect(),
        patch_ops_json: patch_ops_raw
            .into_iter()
            .map(|b| String::from_utf8(b).unwrap())
            .collect(),
        governance_ops_json: governance_ops_raw
            .into_iter()
            .map(|b| String::from_utf8(b).unwrap())
            .collect(),
        attestations_cbor_hex: vec![
            hex::encode(att_pass_pr.encode_cbor()),
            hex::encode(att_pass_main.encode_cbor()),
        ],
        encrypted_bundle_mailbox_entry_json: encrypted_bundle_entry_json,
        expected: GoldenExpected {
            repo_name: "beacon-core".to_owned(),
            repo_id: repo_id.to_string(),
            peer_actor: author.actor_id.to_string(),
            contributor_actor: contrib.actor_id.to_string(),
            invite_id_hex: invite.record.invite_id_hex.clone(),
            default_branch: "refs/heads/main".to_owned(),
            base_commit: commit_1.as_str().to_owned(),
            head_commit: commit_2.as_str().to_owned(),
            pr_head_commit: commit_3.as_str().to_owned(),
            open_issue_id: issue_open.id.to_hex(),
            open_issue_title: "Support offline mailbox viewer".to_owned(),
            closed_issue_id: issue_closed.id.to_hex(),
            pr_id: pr.id.to_hex(),
            pr_title: "Add structured telemetry exporter".to_owned(),
        },
    };

    author.shutdown().await;
    contrib.shutdown().await;
    hub.shutdown().await;
    fixture
}

async fn verify_fixture_cryptographically(fixture: &WebViewerGoldenFixture) {
    let verifier = wire_mesh_core::adapters::NodeIdentity::generate_ed25519();

    let payload = InvitePayload::parse_any_link(&fixture.invite_url).unwrap();
    assert_eq!(payload.repo_id.to_string(), fixture.expected.repo_id);
    assert_eq!(payload.peer_actor.to_string(), fixture.expected.peer_actor);
    assert_eq!(payload.invite_id_hex(), fixture.expected.invite_id_hex);
    assert_eq!(payload.repo_name.as_deref(), Some("beacon-core"));
    assert_eq!(payload.capability.as_deref(), Some(CAP_READ));
    assert!(payload.hub_url.is_some());

    let manifest_bytes = hex::decode(&fixture.manifest_cbor_hex).unwrap();
    let manifest: RepoManifest = wire_mesh_wire::decode_exact(&manifest_bytes).unwrap();
    manifest.verify(&verifier).await.unwrap();
    assert_eq!(manifest.repo_id().to_string(), fixture.expected.repo_id);

    let signed_refs_bytes = hex::decode(&fixture.signed_refs_cbor_hex).unwrap();
    let signed_refs: SignedRefMap = wire_mesh_wire::decode_exact(&signed_refs_bytes).unwrap();
    signed_refs
        .verify(&verifier, Some(&payload.repo_id))
        .await
        .unwrap();
    assert!(
        manifest
            .authorities()
            .contains(&ActorId(signed_refs.signer))
    );
    for (name, oid) in &signed_refs.refs {
        assert_eq!(fixture.refs.get(name), Some(oid));
    }

    let tmp = tempfile::tempdir().unwrap();
    run_git(tmp.path(), &["init", "--bare"]);
    let pack = hex::decode(&fixture.pack_bytes_hex).unwrap();
    quarantine_index_pack(tmp.path(), &pack).await.unwrap();
    let delta_pack = hex::decode(&fixture.delta_pack_bytes_hex).unwrap();
    quarantine_index_pack(tmp.path(), &delta_pack)
        .await
        .unwrap();

    let mut issue_ops_by_root: BTreeMap<String, Dag<IssueAction>> = BTreeMap::new();
    let mut issue_all: Vec<DagOp<IssueAction>> = Vec::new();
    for raw in &fixture.issue_ops_json {
        let op: DagOp<IssueAction> = serde_json::from_str(raw).unwrap();
        let _ = op
            .verify(&verifier, Some(&payload.repo_id), Some("issue"))
            .await
            .unwrap();
        issue_all.push(op);
    }
    let mut issue_full = Dag::new();
    for op in issue_all {
        let _ = issue_full.insert_unchecked(op).unwrap();
    }
    for (op_id, op) in issue_full.topological_order().unwrap() {
        if matches!(op.payload, IssueAction::Open { .. }) {
            issue_ops_by_root.insert(op_id.to_hex(), Dag::new());
        }
    }
    assert!(issue_ops_by_root.contains_key(&fixture.expected.open_issue_id));
    assert!(issue_ops_by_root.contains_key(&fixture.expected.closed_issue_id));
    let mut open_dag = Dag::new();
    for op in issue_full.ops().values() {
        if matches!(op.payload, IssueAction::Open { .. })
            && op.op_id().unwrap().to_hex() == fixture.expected.open_issue_id
        {
            let _ = open_dag.insert_unchecked(op.clone()).unwrap();
        }
    }
    let _ = open_dag;

    let mut patch_dag = Dag::<PatchAction>::new();
    for raw in &fixture.patch_ops_json {
        let op: DagOp<PatchAction> = serde_json::from_str(raw).unwrap();
        let _ = patch_dag
            .insert_verified(op, &verifier, Some(&payload.repo_id), Some("patch"))
            .await
            .unwrap();
    }
    let patch_state = PatchState::from_dag(&patch_dag).unwrap();
    assert_eq!(patch_state.status, PatchStatus::Open);
    let maintainers: Vec<ActorId> = fixture
        .repo_info
        .maintainers
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    assert!(patch_state.meets_quorum(fixture.repo_info.merge_policy.quorum, &maintainers));

    let mut gov_dag = Dag::<GovernanceAction>::new();
    for raw in &fixture.governance_ops_json {
        let op: DagOp<GovernanceAction> = serde_json::from_str(raw).unwrap();
        let _ = gov_dag
            .insert_verified(op, &verifier, Some(&payload.repo_id), Some("governance"))
            .await
            .unwrap();
    }
    let gov_state = GovernanceState::from_dag(&gov_dag, Some(manifest.founder)).unwrap();
    assert!(gov_state.is_maintainer(&maintainers[0]));
    assert!(gov_state.is_maintainer(&maintainers[1]));

    for hex_att in &fixture.attestations_cbor_hex {
        let att = CheckAttestation::decode_cbor(&hex::decode(hex_att).unwrap()).unwrap();
        att.verify(&verifier).await.unwrap();
    }

    let entry: MailboxEntry =
        serde_json::from_str(&fixture.encrypted_bundle_mailbox_entry_json).unwrap();
    let MailboxEntry::EncryptedRepoBundle {
        invite_id_hex,
        nonce_hex,
        ciphertext_hex,
    } = entry
    else {
        panic!("expected EncryptedRepoBundle entry");
    };
    assert_eq!(invite_id_hex, payload.invite_id_hex());

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(payload.repo_id.as_bytes());
    salt[32..].copy_from_slice(payload.peer_actor.as_bytes());
    let hk = Hkdf::<Sha256>::new(Some(&salt), &payload.invite_code);
    let mut key = [0u8; 32];
    hk.expand(b"gitiverse-private-invite-v1", &mut key).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let nonce = hex::decode(&nonce_hex).unwrap();
    let ciphertext = hex::decode(&ciphertext_hex).unwrap();
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: invite_id_hex.as_bytes(),
            },
        )
        .unwrap();
    let bundle: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(
        bundle.get("manifest_cbor_hex").and_then(|v| v.as_str()),
        Some(fixture.manifest_cbor_hex.as_str())
    );

    // Silence unused import warning for IssueState::from_dag by testing it on a minimal sub-DAG.
    let mut closed_only = Dag::new();
    for op in issue_full.ops().values() {
        if matches!(op.payload, IssueAction::Open { .. })
            && op.op_id().unwrap().to_hex() == fixture.expected.closed_issue_id
        {
            let _ = closed_only.insert_unchecked(op.clone()).unwrap();
        }
    }
    let closed_state = IssueState::from_dag(&closed_only).unwrap();
    assert_eq!(closed_state.title, "Legacy TCP fallback bug");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn web_viewer_golden_fixture_matches_rust_cryptography() {
    let path = fixture_path();
    if std::env::var("UPDATE_WEB_VIEWER_FIXTURE").ok().as_deref() == Some("1") {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let generated = build_golden_fixture().await;
        verify_fixture_cryptographically(&generated).await;
        let json = serde_json::to_string_pretty(&generated).unwrap();
        std::fs::write(&path, format!("{json}\n")).unwrap();
        return;
    }

    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "missing web-viewer golden fixture at {}: {e} (run with UPDATE_WEB_VIEWER_FIXTURE=1 to regenerate)",
            path.display()
        )
    });
    let fixture: WebViewerGoldenFixture = serde_json::from_str(&raw).unwrap();
    verify_fixture_cryptographically(&fixture).await;
}
