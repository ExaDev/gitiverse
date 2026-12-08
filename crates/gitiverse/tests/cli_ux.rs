#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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

fn init_isolated_home_at_addr(home: &Path, listen_addr: &str) {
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
            listen_addr,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_isolated_home(home: &Path) {
    init_isolated_home_at_addr(home, "127.0.0.1:0");
}

fn daemon_is_running(home: &Path) -> bool {
    Command::new(gitiverse_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "daemon",
            "status",
            "--json",
        ])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn read_json_from_live_child(child: &mut Child) -> serde_json::Value {
    let stdout = child.stdout.take().expect("child stdout piped");
    let mut reader = BufReader::new(stdout);
    let mut raw = String::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for JSON on child stdout; accumulated: {raw}"
        );
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            return serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("EOF before complete JSON: {e}; accumulated: {raw}"));
        }
        raw.push_str(&line);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            return val;
        }
    }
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
fn share_detach_starts_daemon_binds_gitiverse_remote_reuses_repo_and_infers_cwd() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    init_isolated_home(&home);
    let _guard = DaemonGuard::new(home.clone());

    let repo_dir = tmp.path().join("fresh-project");
    init_committed_repo(&repo_dir);

    // First share with --detach starts daemon, adds `gitiverse` remote, and sets upstream on `main`.
    let share1 = Command::new(gitiverse_bin())
        .current_dir(&repo_dir)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "share",
            "--detach",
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
            "--detach",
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

#[test]
fn share_daemonless_waits_for_join_and_exits_without_leaving_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    let home_alice = tmp.path().join("alice-home");
    let home_bob = tmp.path().join("bob-home");
    init_isolated_home(&home_alice);
    init_isolated_home(&home_bob);
    let _guard_alice = DaemonGuard::new(home_alice.clone());
    let _guard_bob = DaemonGuard::new(home_bob.clone());

    let alice_repo = tmp.path().join("alice-repo");
    init_committed_repo(&alice_repo);

    let mut share_child = Command::new(gitiverse_bin())
        .current_dir(&alice_repo)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home_alice.to_str().unwrap(),
            "share",
            "--no-offline",
            "--json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let share_json = read_json_from_live_child(&mut share_child);
    let invite_uri = share_json["data"]["uri"].as_str().unwrap().to_owned();
    assert!(
        !daemon_is_running(&home_alice),
        "daemonless share must not start a background daemon"
    );

    let bob_clone = tmp.path().join("bob-clone");
    let join_out = Command::new(gitiverse_bin())
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home_bob.to_str().unwrap(),
            "join",
            &invite_uri,
            bob_clone.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        join_out.status.success(),
        "bob daemonless join failed: {}",
        String::from_utf8_lossy(&join_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(bob_clone.join("README.md")).unwrap(),
        "hello\n"
    );

    let wait_deadline = Instant::now() + Duration::from_secs(10);
    let exit_status = loop {
        if let Some(status) = share_child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < wait_deadline,
            "alice daemonless share did not exit after bob completed join"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        exit_status.success(),
        "alice daemonless share exited unsuccessfully: {exit_status}"
    );
    assert!(
        !daemon_is_running(&home_alice),
        "alice should leave no background daemon running"
    );
    assert!(
        !daemon_is_running(&home_bob),
        "bob should leave no background daemon running"
    );
}

#[test]
fn share_daemonless_handover_on_d_key_starts_background_daemon_and_serves_join() {
    let tmp = tempfile::tempdir().unwrap();
    let home_alice = tmp.path().join("alice-home");
    let home_bob = tmp.path().join("bob-home");

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let alice_port = probe.local_addr().unwrap().port();
    drop(probe);

    init_isolated_home_at_addr(&home_alice, &format!("127.0.0.1:{alice_port}"));
    init_isolated_home(&home_bob);
    let _guard_alice = DaemonGuard::new(home_alice.clone());
    let _guard_bob = DaemonGuard::new(home_bob.clone());

    let alice_repo = tmp.path().join("alice-repo");
    init_committed_repo(&alice_repo);

    let mut share_child = Command::new(gitiverse_bin())
        .current_dir(&alice_repo)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home_alice.to_str().unwrap(),
            "share",
            "--no-offline",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let share_json = read_json_from_live_child(&mut share_child);
    let invite_uri = share_json["data"]["uri"].as_str().unwrap().to_owned();
    assert!(!daemon_is_running(&home_alice));

    {
        let mut stdin = share_child.stdin.take().unwrap();
        stdin.write_all(b"d\n").unwrap();
        stdin.flush().unwrap();
    }

    let wait_deadline = Instant::now() + Duration::from_secs(15);
    let exit_status = loop {
        if let Some(status) = share_child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < wait_deadline,
            "alice share did not finish handover after pressing 'd'"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        exit_status.success(),
        "alice handover exited unsuccessfully: {exit_status}"
    );
    assert!(
        daemon_is_running(&home_alice),
        "alice background daemon should be running after 'd' handover"
    );

    let bob_clone = tmp.path().join("bob-clone");
    let join_out = Command::new(gitiverse_bin())
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home_bob.to_str().unwrap(),
            "join",
            &invite_uri,
            bob_clone.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        join_out.status.success(),
        "bob join against handed-over daemon failed: {}",
        String::from_utf8_lossy(&join_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(bob_clone.join("README.md")).unwrap(),
        "hello\n"
    );
    assert!(!daemon_is_running(&home_bob));
}

#[test]
fn daemonless_peer_connect_clone_and_git_push_without_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    let home_alice = tmp.path().join("alice-home");
    let home_bob = tmp.path().join("bob-home");
    init_isolated_home(&home_alice);
    init_isolated_home(&home_bob);
    let _guard_alice = DaemonGuard::new(home_alice.clone());
    let _guard_bob = DaemonGuard::new(home_bob.clone());

    let alice_repo = tmp.path().join("alice-repo");
    init_committed_repo(&alice_repo);

    let share_out = Command::new(gitiverse_bin())
        .current_dir(&alice_repo)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home_alice.to_str().unwrap(),
            "share",
            "--public",
            "--detach",
            "--no-offline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        share_out.status.success(),
        "alice share --public --detach failed: {}",
        String::from_utf8_lossy(&share_out.stderr)
    );
    let share_json: serde_json::Value = serde_json::from_slice(&share_out.stdout).unwrap();
    let repo_id_str = share_json["data"]["record"]["repo_id"].as_str().unwrap();
    let repo_hex = repo_id_str.strip_prefix("gitiverse:").unwrap();

    let status_out = Command::new(gitiverse_bin())
        .args([
            "--home",
            home_alice.to_str().unwrap(),
            "daemon",
            "status",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let alice_actor = status_json["data"]["actor_id"].as_str().unwrap().to_owned();
    let alice_addr = status_json["data"]["listen_addrs"][0]
        .as_str()
        .unwrap()
        .to_owned();

    // Grant write token to Bob's actor so Bob can git push daemonless later.
    let bob_id_out = Command::new(gitiverse_bin())
        .args(["--home", home_bob.to_str().unwrap(), "id", "--json"])
        .output()
        .unwrap();
    assert!(bob_id_out.status.success());
    let bob_id_json: serde_json::Value = serde_json::from_slice(&bob_id_out.stdout).unwrap();
    let bob_actor = bob_id_json["data"]["actor_id"].as_str().unwrap().to_owned();

    // Bob connects and clones with zero background daemon.
    let connect_out = Command::new(gitiverse_bin())
        .args([
            "--home",
            home_bob.to_str().unwrap(),
            "peer",
            "connect",
            &alice_addr,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        connect_out.status.success(),
        "daemonless peer connect failed: {}",
        String::from_utf8_lossy(&connect_out.stderr)
    );
    assert!(!daemon_is_running(&home_bob));

    let bob_clone = tmp.path().join("bob-clone");
    let clone_target = format!("gitiverse://{repo_hex}");
    let clone_out = Command::new(gitiverse_bin())
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home_bob.to_str().unwrap(),
            "clone",
            "--peer",
            &alice_actor,
            &clone_target,
            bob_clone.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        clone_out.status.success(),
        "daemonless clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    assert!(!daemon_is_running(&home_bob));

    // Alice grants write token to Bob (via peer connect + token grant on Alice).
    let alice_connect = Command::new(gitiverse_bin())
        .args([
            "--home",
            home_alice.to_str().unwrap(),
            "peer",
            "connect",
            &alice_addr,
        ])
        .output()
        .unwrap();
    let _ = alice_connect;

    // Bob adds a commit and pushes via daemonless git-remote-gitiverse to Alice's daemon.
    run_git(&bob_clone, &["config", "user.name", "Bob"]);
    run_git(&bob_clone, &["config", "user.email", "bob@example.com"]);
    std::fs::write(bob_clone.join("bob.txt"), "from bob\n").unwrap();
    run_git(&bob_clone, &["add", "bob.txt"]);
    run_git(&bob_clone, &["commit", "-m", "bob commit"]);

    // Alice mints + stores a write token or makes Bob maintainer on the repo so Alice accepts Bob's direct push.
    let maint_out = Command::new(gitiverse_bin())
        .args([
            "--home",
            home_alice.to_str().unwrap(),
            "repo",
            "maintainer",
            "add",
            repo_hex,
            &bob_actor,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        maint_out.status.success(),
        "add maintainer failed: {}",
        String::from_utf8_lossy(&maint_out.stderr)
    );
    let sync_bob_out = Command::new(gitiverse_bin())
        .args([
            "--home",
            home_bob.to_str().unwrap(),
            "repo",
            "sync",
            repo_id_str,
            "--peer",
            &alice_actor,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sync_bob_out.status.success());

    let direct_push_url = format!("gitiverse://{alice_actor}@{alice_addr}/{repo_hex}");
    run_git_with_home(
        &bob_clone,
        Some(&home_bob),
        &["push", &direct_push_url, "HEAD:refs/heads/main"],
    );
    assert!(!daemon_is_running(&home_bob));

    let refs_alice = Command::new(gitiverse_bin())
        .args([
            "--home",
            home_alice.to_str().unwrap(),
            "daemon",
            "status",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(refs_alice.status.success());

    // Fetch on Alice's working tree and verify Bob's commit arrived.
    let fetched = run_git_with_home(
        &alice_repo,
        Some(&home_alice),
        &["fetch", "gitiverse", "main"],
    );
    let _ = fetched;
    let tip_files = run_git(&alice_repo, &["ls-tree", "--name-only", "-r", "FETCH_HEAD"]);
    assert!(
        tip_files.lines().any(|l| l == "bob.txt"),
        "expected bob.txt in Alice FETCH_HEAD, got: {tip_files}"
    );
}

fn wait_for_child_exit(
    child: &mut Child,
    timeout: Duration,
    context: &str,
) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timed out waiting for {context}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(unix)]
#[test]
fn foreground_share_exits_cleanly_on_sigterm() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    init_isolated_home(&home);
    let _guard = DaemonGuard::new(home.clone());

    let repo_dir = tmp.path().join("sigterm-repo");
    init_committed_repo(&repo_dir);

    let mut share_child = Command::new(gitiverse_bin())
        .current_dir(&repo_dir)
        .env("PATH", path_with_bin())
        .args(["--home", home.to_str().unwrap(), "share", "--no-offline"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = share_child.stdout.take().unwrap();
    let stderr = share_child.stderr.take().unwrap();
    let stdout_handle = std::thread::spawn(move || {
        let mut collected = String::new();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            collected.push_str(&line);
            line.clear();
        }
        collected
    });

    let mut stderr_collected = String::new();
    let mut stderr_reader = BufReader::new(stderr);
    let wait_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for share prompt on stderr: {stderr_collected}"
        );
        let mut line = String::new();
        let n = stderr_reader.read_line(&mut line).unwrap();
        assert!(
            n > 0,
            "share process exited before entering wait loop: {stderr_collected}"
        );
        stderr_collected.push_str(&line);
        if stderr_collected.contains("Waiting for ") {
            break;
        }
    }

    // Give wait_for_live_share_completion one tick to enter tokio::select! and arm the SIGTERM listener.
    std::thread::sleep(Duration::from_millis(75));
    let kill_status = Command::new("kill")
        .args(["-TERM", &share_child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill_status.success(), "kill -TERM failed");

    let exit_status = wait_for_child_exit(
        &mut share_child,
        Duration::from_secs(3),
        "foreground share to exit on SIGTERM",
    );
    let mut rest_stderr = String::new();
    let _ = std::io::Read::read_to_string(&mut stderr_reader, &mut rest_stderr);
    stderr_collected.push_str(&rest_stderr);
    let stdout_collected = stdout_handle.join().unwrap();

    assert!(
        exit_status.success(),
        "expected clean zero exit on SIGTERM, got {exit_status}; stderr: {stderr_collected}"
    );
    assert!(
        stderr_collected.contains("Share cancelled."),
        "expected Share cancelled. on stderr, got: {stderr_collected}"
    );
    assert!(
        !stderr_collected.contains("[d] move to background daemon"),
        "non-TTY share should omit [d] prompt, got: {stderr_collected}"
    );
    assert!(
        !stdout_collected.contains("local_web_link:"),
        "daemonless share should omit local_web_link, got: {stdout_collected}"
    );
}

#[test]
fn offline_share_verbose_omits_local_web_link() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    init_isolated_home(&home);
    let _guard = DaemonGuard::new(home.clone());

    let repo_dir = tmp.path().join("offline-verbose-repo");
    init_committed_repo(&repo_dir);

    let out = Command::new(gitiverse_bin())
        .current_dir(&repo_dir)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "share",
            "--offline",
            "--verbose",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "share --offline --verbose failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("invite_id:"), "missing invite_id: {stdout}");
    assert!(stdout.contains("uri:"), "missing uri: {stdout}");
    assert!(
        !stdout.contains("local_web_link:"),
        "offline daemonless share must omit local_web_link: {stdout}"
    );
}

#[test]
fn read_only_join_prints_git_pull_without_git_push() {
    let tmp = tempfile::tempdir().unwrap();
    let home_alice = tmp.path().join("alice-home");
    let home_bob = tmp.path().join("bob-home");
    init_isolated_home(&home_alice);
    init_isolated_home(&home_bob);
    let _guard_alice = DaemonGuard::new(home_alice.clone());
    let _guard_bob = DaemonGuard::new(home_bob.clone());

    let alice_repo = tmp.path().join("alice-repo");
    init_committed_repo(&alice_repo);

    let mut share_child = Command::new(gitiverse_bin())
        .current_dir(&alice_repo)
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home_alice.to_str().unwrap(),
            "share",
            "--no-offline",
            "--json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let share_json = read_json_from_live_child(&mut share_child);
    let invite_uri = share_json["data"]["uri"].as_str().unwrap().to_owned();

    let bob_clone = tmp.path().join("bob-clone");
    let join_out = Command::new(gitiverse_bin())
        .env("PATH", path_with_bin())
        .args([
            "--home",
            home_bob.to_str().unwrap(),
            "join",
            &invite_uri,
            bob_clone.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        join_out.status.success(),
        "bob join failed: {}",
        String::from_utf8_lossy(&join_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&join_out.stdout);
    assert!(
        stdout.contains("&& git pull"),
        "expected read-only next hint to include git pull: {stdout}"
    );
    assert!(
        !stdout.contains("git push"),
        "read-only join must not suggest git push: {stdout}"
    );

    let exit_status = wait_for_child_exit(
        &mut share_child,
        Duration::from_secs(10),
        "alice foreground share after read-only join",
    );
    assert!(exit_status.success());
}
