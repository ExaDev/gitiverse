#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn gitiverse_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_gitiverse"))
}

fn path_with_bin() -> std::ffi::OsString {
    let bin_dir = gitiverse_bin().parent().unwrap().to_path_buf();
    let remote_helper_bin = PathBuf::from(env!("CARGO_BIN_EXE_git-remote-gitiverse"));
    let helper_dir = remote_helper_bin.parent().unwrap().to_path_buf();
    let existing = std::env::var_os("PATH").unwrap_or_default();
    let mut parts = vec![bin_dir];
    if helper_dir != parts[0] {
        parts.push(helper_dir);
    }
    parts.extend(std::env::split_paths(&existing));
    std::env::join_paths(parts).unwrap()
}

struct DaemonGuard {
    home: PathBuf,
}

impl DaemonGuard {
    fn new(home: PathBuf) -> Self {
        Self { home }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(gitiverse_bin())
            .args([
                "--home",
                self.home.to_str().unwrap(),
                "daemon",
                "stop",
                "--json",
            ])
            .output();
    }
}

fn run_git_with_home(dir: &Path, home: Option<&Path>, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(dir)
        .args(args)
        .env("PATH", path_with_bin());
    if let Some(h) = home {
        cmd.env("GITIVERSE_HOME", h);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    run_git_with_home(dir, None, args)
}

fn init_committed_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    run_git(dir, &["init", "-b", "main"]);
    run_git(dir, &["config", "user.name", "CLI Test"]);
    run_git(dir, &["config", "user.email", "cli-test@example.com"]);
    std::fs::write(dir.join("README.md"), "hello\n").unwrap();
    run_git(dir, &["add", "README.md"]);
    run_git(dir, &["commit", "-m", "initial commit"]);
}

fn init_isolated_home(home: &Path) {
    let out = Command::new(gitiverse_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "init",
            "--no-hub",
            "--no-tailscale",
            "--no-lan",
            "--no-web",
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn daemon_background_starts_responds_to_status_and_stops_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    init_isolated_home(&home);
    let _guard = DaemonGuard::new(home.clone());

    let start_out = Command::new(gitiverse_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "daemon",
            "start",
            "--background",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        start_out.status.success(),
        "daemon start --background failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );
    let start_json: serde_json::Value = serde_json::from_slice(&start_out.stdout).unwrap();
    assert_eq!(start_json["kind"], "status");

    let status_out = Command::new(gitiverse_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "daemon",
            "status",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(status_out.status.success());

    let stop_out = Command::new(gitiverse_bin())
        .args(["--home", home.to_str().unwrap(), "daemon", "stop", "--json"])
        .output()
        .unwrap();
    assert!(stop_out.status.success());
    let stop_json: serde_json::Value = serde_json::from_slice(&stop_out.stdout).unwrap();
    assert_eq!(stop_json["kind"], "shutting_down");
}

#[test]
fn share_auto_starts_daemon_binds_gitiverse_remote_reuses_repo_and_infers_cwd() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    init_isolated_home(&home);
    let _guard = DaemonGuard::new(home.clone());

    let repo_dir = tmp.path().join("fresh-project");
    init_committed_repo(&repo_dir);

    // First share auto-starts daemon, adds `gitiverse` remote, and sets upstream on `main`.
    let share1 = Command::new(gitiverse_bin())
        .current_dir(&repo_dir)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "share",
            "--cap",
            "write",
            "--expires",
            "12h",
            "--no-offline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        share1.status.success(),
        "share 1 failed: {}",
        String::from_utf8_lossy(&share1.stderr)
    );
    let v1: serde_json::Value = serde_json::from_slice(&share1.stdout).unwrap();
    let repo_id_1 = v1["data"]["record"]["repo_id"].as_str().unwrap().to_owned();
    assert_eq!(v1["data"]["remote_name"], "gitiverse");
    assert_eq!(v1["data"]["upstream_branch"], "main");
    assert_eq!(v1["data"]["reused_repo"], false);
    assert_eq!(v1["data"]["record"]["token_ttl_secs"], 43_200);

    let remotes_out = run_git(&repo_dir, &["remote"]);
    assert_eq!(remotes_out, "gitiverse");
    assert_eq!(
        run_git(&repo_dir, &["rev-parse", "--abbrev-ref", "@{u}"]),
        "gitiverse/main"
    );

    // Plain `git push` works immediately in the fresh repo.
    std::fs::write(repo_dir.join("note.txt"), "update\n").unwrap();
    run_git(&repo_dir, &["add", "note.txt"]);
    run_git(&repo_dir, &["commit", "-m", "second"]);
    run_git_with_home(&repo_dir, Some(&home), &["push"]);

    // Second `share` in the same repo reuses `repo_id_1` idempotently.
    let share2 = Command::new(gitiverse_bin())
        .current_dir(&repo_dir)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "share",
            "--no-offline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(share2.status.success());
    let v2: serde_json::Value = serde_json::from_slice(&share2.stdout).unwrap();
    assert_eq!(v2["data"]["record"]["repo_id"], repo_id_1);
    assert_eq!(v2["data"]["reused_repo"], true);

    // `--new --remote alt-share` creates a distinct repository cleanly.
    let share_new = Command::new(gitiverse_bin())
        .current_dir(&repo_dir)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "share",
            "--new",
            "--remote",
            "alt-share",
            "--no-offline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        share_new.status.success(),
        "share --new failed: {}",
        String::from_utf8_lossy(&share_new.stderr)
    );
    let v3: serde_json::Value = serde_json::from_slice(&share_new.stdout).unwrap();
    assert_ne!(v3["data"]["record"]["repo_id"], repo_id_1);
    assert_eq!(v3["data"]["remote_name"], "alt-share");

    // CWD repo inference works for `repo info`, `repo sync`, and `repo visibility`.
    let info_out = Command::new(gitiverse_bin())
        .current_dir(&repo_dir)
        .args(["--home", home.to_str().unwrap(), "repo", "info", "--json"])
        .output()
        .unwrap();
    assert!(
        info_out.status.success(),
        "cwd repo info failed: {}",
        String::from_utf8_lossy(&info_out.stderr)
    );
    let info_json: serde_json::Value = serde_json::from_slice(&info_out.stdout).unwrap();
    assert_eq!(info_json["data"]["repo_id"], repo_id_1);

    let vis_out = Command::new(gitiverse_bin())
        .current_dir(&repo_dir)
        .args([
            "--home",
            home.to_str().unwrap(),
            "repo",
            "visibility",
            "public",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        vis_out.status.success(),
        "cwd repo visibility failed: {}",
        String::from_utf8_lossy(&vis_out.stderr)
    );
    let vis_json: serde_json::Value = serde_json::from_slice(&vis_out.stdout).unwrap();
    assert_eq!(vis_json["data"]["visibility"], "public");
}

#[test]
fn share_preserves_existing_origin_and_upstream_without_clobbering() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    init_isolated_home(&home);
    let _guard = DaemonGuard::new(home.clone());

    let upstream_bare = tmp.path().join("github-origin.git");
    Command::new("git")
        .args(["init", "--bare", upstream_bare.to_str().unwrap()])
        .output()
        .unwrap();

    let repo_dir = tmp.path().join("existing-origin");
    init_committed_repo(&repo_dir);
    let origin_url = upstream_bare.to_str().unwrap();
    run_git(&repo_dir, &["remote", "add", "origin", origin_url]);
    run_git(&repo_dir, &["push", "-u", "origin", "main"]);

    let share = Command::new(gitiverse_bin())
        .current_dir(&repo_dir)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "share",
            "--no-offline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        share.status.success(),
        "share with existing origin failed: {}",
        String::from_utf8_lossy(&share.stderr)
    );
    let out: serde_json::Value = serde_json::from_slice(&share.stdout).unwrap();
    assert_eq!(out["data"]["remote_name"], "gitiverse");
    assert!(out["data"]["upstream_branch"].is_null());
    assert_eq!(
        run_git(&repo_dir, &["remote", "get-url", "origin"]),
        origin_url
    );
    assert_eq!(
        run_git(&repo_dir, &["rev-parse", "--abbrev-ref", "@{u}"]),
        "origin/main"
    );
}

#[test]
fn closed_stdout_pipe_does_not_panic_on_list_output() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    init_isolated_home(&home);
    let _guard = DaemonGuard::new(home.clone());

    let start_out = Command::new(gitiverse_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "daemon",
            "start",
            "--background",
        ])
        .output()
        .unwrap();
    assert!(start_out.status.success());

    let mut child = Command::new(gitiverse_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "daemon",
            "status",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked"),
        "stdout BrokenPipe panicked: {stderr}"
    );
}
