#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gitiverse_core::{ActorId, MergePolicy, RepoVisibility};
use gitiverse_git::GitStore;
use gitiverse_node::{
    NodeConfig, NodeDaemon, NodeError, NodeRuntime, PeerRoute, TailscalePeer, TailscaleProvider,
    TailscaleSnapshot,
};
use tokio::process::Command;

struct MockTailscaleProvider {
    snapshot: TailscaleSnapshot,
}

#[async_trait::async_trait]
impl TailscaleProvider for MockTailscaleProvider {
    async fn status(&self) -> Result<Option<TailscaleSnapshot>, NodeError> {
        Ok(Some(self.snapshot.clone()))
    }
}

fn helper_bin_name() -> &'static str {
    if cfg!(windows) {
        "git-remote-gitiverse.exe"
    } else {
        "git-remote-gitiverse"
    }
}

fn ensure_remote_helper_bin_dir(fallback_target: &Path) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let exe_dir = exe.parent().unwrap();
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let profile = if exe
        .components()
        .any(|c| c.as_os_str() == std::ffi::OsStr::new("release"))
    {
        "release"
    } else {
        "debug"
    };

    let mut candidates = vec![
        exe_dir.to_path_buf(),
        exe_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| exe_dir.to_path_buf()),
        workspace_root.join("target").join(profile),
    ];
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        candidates.push(PathBuf::from(target_dir).join(profile));
    }

    for dir in candidates {
        if dir.join(helper_bin_name()).is_file() {
            return dir;
        }
    }

    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let status = std::process::Command::new(cargo)
        .current_dir(workspace_root)
        .args([
            "build",
            "-p",
            "git-remote-gitiverse",
            "--bin",
            "git-remote-gitiverse",
        ])
        .arg("--target-dir")
        .arg(fallback_target)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "building git-remote-gitiverse helper failed"
    );
    fallback_target.join("debug")
}

fn build_path_with(bin_dir: &Path) -> OsString {
    let existing = std::env::var_os("PATH").unwrap_or_default();
    let mut joined = OsString::from(bin_dir.as_os_str());
    if !existing.is_empty() {
        joined.push(if cfg!(windows) { ";" } else { ":" });
        joined.push(existing);
    }
    joined
}

async fn run_git(
    cwd: Option<&Path>,
    args: &[&str],
    gitiverse_home: &Path,
    path_env: &OsString,
) -> String {
    let mut cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
    ] {
        cmd.env_remove(var);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args)
        .env("GITIVERSE_HOME", gitiverse_home)
        .env("PATH", path_env);
    let out = cmd.output().await.unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed (status {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn base_node_config(data_dir: &Path) -> NodeConfig {
    let mut cfg = NodeConfig::with_data_dir(data_dir);
    cfg.listen_addr = "127.0.0.1:0".to_owned();
    cfg.require_client_cert = true;
    cfg.ws_listen_addr = None;
    cfg.lan_discovery.enabled = false;
    cfg.tailscale.enabled = false;
    cfg.enable_relay_hub = false;
    cfg.ci.enabled = false;
    cfg
}

async fn wait_for_direct_session(runtime: &NodeRuntime, peer: &ActorId) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let has_session = runtime
            .direct_sessions
            .read()
            .await
            .iter()
            .any(|s| &s.peer == peer && !s.is_closed());
        if has_session
            && matches!(
                runtime.resolve_route(peer).await,
                Some(PeerRoute::Direct(_))
            )
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for direct mTLS session to {peer}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tailscale_discovery_auto_connects_and_clones() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    let helper_target = tmp.path().join("helper-target");
    let helper_bin_dir = ensure_remote_helper_bin_dir(&helper_target);
    let path_env = build_path_with(&helper_bin_dir);

    let node_b = NodeDaemon::start(base_node_config(&dir_b)).await.unwrap();

    // Create and populate a public repository on Node B.
    let repo_state = node_b
        .runtime
        .repos
        .create_repo(
            "ts-repo",
            "Zero-config Tailscale auto-connect and clone test",
            RepoVisibility::Public,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = repo_state.repo_id;

    let work_b = tmp.path().join("work-b");
    std::fs::create_dir_all(&work_b).unwrap();
    run_git(Some(&work_b), &["init", "-b", "main"], &dir_b, &path_env).await;
    run_git(
        Some(&work_b),
        &["config", "user.name", "Bob"],
        &dir_b,
        &path_env,
    )
    .await;
    run_git(
        Some(&work_b),
        &["config", "user.email", "bob@example.com"],
        &dir_b,
        &path_env,
    )
    .await;
    std::fs::write(work_b.join("README.md"), "tailscale mesh clone\n").unwrap();
    run_git(Some(&work_b), &["add", "README.md"], &dir_b, &path_env).await;
    run_git(
        Some(&work_b),
        &["commit", "-m", "initial commit"],
        &dir_b,
        &path_env,
    )
    .await;
    let remote_url = format!("gitiverse://{repo_id}");
    run_git(
        Some(&work_b),
        &["remote", "add", "origin", &remote_url],
        &dir_b,
        &path_env,
    )
    .await;
    run_git(
        Some(&work_b),
        &["push", "-u", "origin", "main"],
        &dir_b,
        &path_env,
    )
    .await;
    let expected_oid = run_git(Some(&work_b), &["rev-parse", "HEAD"], &dir_b, &path_env).await;

    // Start Node A with an injected mock TailscaleProvider advertising Node B's loopback ip:port.
    let mut cfg_a = base_node_config(&dir_a);
    cfg_a.tailscale.enabled = true;
    cfg_a.tailscale.port = 0;
    cfg_a.tailscale.poll_interval_secs = 1;
    cfg_a.tailscale.probe_timeout_ms = 2_000;

    let provider = Arc::new(MockTailscaleProvider {
        snapshot: TailscaleSnapshot {
            self_ips: vec!["100.64.0.1".to_owned()],
            peers: vec![
                TailscalePeer {
                    dns_name: Some("node-b.tail1234.ts.net".to_owned()),
                    tailscale_ips: vec![node_b.listen_addr.clone()],
                    online: true,
                },
                TailscalePeer {
                    dns_name: Some("offline-peer.tail1234.ts.net".to_owned()),
                    tailscale_ips: vec!["127.0.0.1:1".to_owned()],
                    online: false,
                },
            ],
        },
    });
    let node_a = NodeDaemon::start_with_tailscale(cfg_a, Some(provider))
        .await
        .unwrap();

    // Node A automatically connects to Node B over mTLS and admits its peer record without `peer connect`.
    wait_for_direct_session(&node_a.runtime, &node_b.actor_id).await;
    assert!(
        node_a
            .runtime
            .peers
            .get(&node_b.actor_id)
            .await
            .unwrap()
            .is_some()
    );

    // Clone the repository directly onto Node A via `git clone gitiverse://<repo-id>`.
    let clone_a = tmp.path().join("clone-a");
    let clone_a_str = clone_a.to_str().unwrap();
    run_git(
        Some(tmp.path()),
        &["clone", &remote_url, clone_a_str],
        &dir_a,
        &path_env,
    )
    .await;
    let cloned_oid = run_git(Some(&clone_a), &["rev-parse", "HEAD"], &dir_a, &path_env).await;
    assert_eq!(cloned_oid, expected_oid);
    assert_eq!(
        std::fs::read_to_string(clone_a.join("README.md")).unwrap(),
        "tailscale mesh clone\n"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hub_gossip_auto_upgrades_to_direct_mtls() {
    let tmp = tempfile::tempdir().unwrap();
    let hub_dir = tmp.path().join("hub");
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");

    let mut hub_cfg = base_node_config(&hub_dir);
    hub_cfg.enable_relay_hub = true;
    let hub = NodeDaemon::start(hub_cfg).await.unwrap();

    let mut cfg_a = base_node_config(&dir_a);
    cfg_a.upstream_hubs = vec![hub.listen_addr.clone()];
    cfg_a.auto_dial_discovered_peers = true;
    let node_a = NodeDaemon::start(cfg_a).await.unwrap();

    let mut cfg_b = base_node_config(&dir_b);
    cfg_b.upstream_hubs = vec![hub.listen_addr.clone()];
    cfg_b.auto_dial_discovered_peers = true;
    let node_b = NodeDaemon::start(cfg_b).await.unwrap();

    // Without any manual `peer connect`, `DirectoryChanged` upgrades both peers to direct mTLS sessions.
    wait_for_direct_session(&node_a.runtime, &node_b.actor_id).await;
    wait_for_direct_session(&node_b.runtime, &node_a.actor_id).await;

    // Verify repository metadata/refs sync seamlessly over the upgraded direct mTLS session.
    let repo_state = node_a
        .runtime
        .repos
        .create_repo(
            "auto-upgraded",
            "Hub gossip direct mTLS upgrade test",
            RepoVisibility::Public,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = repo_state.repo_id;

    let synced_b = node_b
        .runtime
        .sync_repo(repo_id, Some(node_a.actor_id), None)
        .await
        .unwrap();
    assert_eq!(synced_b.name, "auto-upgraded");
    assert!(
        node_b
            .runtime
            .repos
            .git_store(&repo_id)
            .resolve_ref("refs/gitiverse/manifest")
            .await
            .unwrap()
            .is_some()
    );

    node_b.shutdown().await;
    node_a.shutdown().await;
    hub.shutdown().await;
}
