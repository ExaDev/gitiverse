#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use gitiverse_core::{MergePolicy, RepoVisibility};
use gitiverse_node::{NodeConfig, NodeDaemon};
use tokio::process::Command;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_direct_mtls_git_push_and_clone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    let helper_target = tmp.path().join("helper-target");
    let helper_bin_dir = ensure_remote_helper_bin_dir(&helper_target);
    let path_env = build_path_with(&helper_bin_dir);

    let handle_a = NodeDaemon::start(node_config(&dir_a)).await.unwrap();
    let handle_b = NodeDaemon::start(node_config(&dir_b)).await.unwrap();

    // Create a public repository on node A.
    let repo_state = handle_a
        .runtime
        .repos
        .create_repo(
            "alpha",
            "Direct mTLS Git push and clone test",
            RepoVisibility::Public,
            MergePolicy::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let repo_id = repo_state.repo_id;

    // Create a local working copy for Alice and push two branches via git-remote-gitiverse to node A.
    let work_a = tmp.path().join("work-a");
    std::fs::create_dir_all(&work_a).unwrap();
    run_git(Some(&work_a), &["init", "-b", "main"], &dir_a, &path_env).await;
    run_git(
        Some(&work_a),
        &["config", "user.name", "Alice"],
        &dir_a,
        &path_env,
    )
    .await;
    run_git(
        Some(&work_a),
        &["config", "user.email", "alice@example.com"],
        &dir_a,
        &path_env,
    )
    .await;
    std::fs::write(work_a.join("README.md"), "hello gitiverse\n").unwrap();
    run_git(Some(&work_a), &["add", "README.md"], &dir_a, &path_env).await;
    run_git(
        Some(&work_a),
        &["commit", "-m", "initial commit"],
        &dir_a,
        &path_env,
    )
    .await;

    run_git(
        Some(&work_a),
        &["checkout", "-b", "feature"],
        &dir_a,
        &path_env,
    )
    .await;
    std::fs::write(work_a.join("feature.txt"), "feature branch payload\n").unwrap();
    run_git(Some(&work_a), &["add", "feature.txt"], &dir_a, &path_env).await;
    run_git(
        Some(&work_a),
        &["commit", "-m", "add feature file"],
        &dir_a,
        &path_env,
    )
    .await;
    run_git(Some(&work_a), &["checkout", "main"], &dir_a, &path_env).await;

    let remote_url = format!("gitiverse://{repo_id}");
    run_git(
        Some(&work_a),
        &["remote", "add", "origin", &remote_url],
        &dir_a,
        &path_env,
    )
    .await;
    run_git(
        Some(&work_a),
        &["push", "-u", "origin", "main", "feature"],
        &dir_a,
        &path_env,
    )
    .await;

    let main_oid_a = run_git(Some(&work_a), &["rev-parse", "main"], &dir_a, &path_env).await;
    let feature_oid_a = run_git(Some(&work_a), &["rev-parse", "feature"], &dir_a, &path_env).await;

    // Connect node B to node A over mutual TLS with client certificate verification.
    let connected_actor = handle_b
        .runtime
        .connect_peer(&handle_a.listen_addr, Some(handle_a.actor_id))
        .await
        .unwrap();
    assert_eq!(connected_actor, handle_a.actor_id);

    // Clone the repository onto node B via real `git clone gitiverse://<repo-id>`.
    let clone_b = tmp.path().join("clone-b");
    let clone_b_str = clone_b.to_str().unwrap();
    run_git(
        Some(tmp.path()),
        &["clone", &remote_url, clone_b_str],
        &dir_b,
        &path_env,
    )
    .await;

    let main_oid_b = run_git(Some(&clone_b), &["rev-parse", "HEAD"], &dir_b, &path_env).await;
    let feature_oid_b = run_git(
        Some(&clone_b),
        &["rev-parse", "refs/remotes/origin/feature"],
        &dir_b,
        &path_env,
    )
    .await;
    assert_eq!(main_oid_b, main_oid_a);
    assert_eq!(feature_oid_b, feature_oid_a);
    assert_eq!(
        std::fs::read_to_string(clone_b.join("README.md")).unwrap(),
        "hello gitiverse\n"
    );

    // Push a second commit on node A and confirm incremental `git pull` succeeds on node B's clone.
    std::fs::write(work_a.join("README.md"), "hello gitiverse v2\n").unwrap();
    run_git(Some(&work_a), &["add", "README.md"], &dir_a, &path_env).await;
    run_git(
        Some(&work_a),
        &["commit", "-m", "second commit"],
        &dir_a,
        &path_env,
    )
    .await;
    run_git(
        Some(&work_a),
        &["push", "origin", "main"],
        &dir_a,
        &path_env,
    )
    .await;
    let main_oid_a_v2 = run_git(Some(&work_a), &["rev-parse", "main"], &dir_a, &path_env).await;

    run_git(
        Some(&clone_b),
        &["pull", "origin", "main"],
        &dir_b,
        &path_env,
    )
    .await;
    let main_oid_b_v2 = run_git(Some(&clone_b), &["rev-parse", "HEAD"], &dir_b, &path_env).await;
    assert_eq!(main_oid_b_v2, main_oid_a_v2);
    assert_eq!(
        std::fs::read_to_string(clone_b.join("README.md")).unwrap(),
        "hello gitiverse v2\n"
    );

    handle_b.shutdown().await;
    handle_a.shutdown().await;
}
