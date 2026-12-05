#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::Path;
use std::process::Command;

use gitiverse_ci::CheckStatus;
use gitiverse_core::{CAP_READ, MergePolicy, RepoVisibility};
use gitiverse_git::{GitStore, Oid, RefUpdateSpec, build_pack};
use gitiverse_node::{IpcPayload, IpcRequest, NodeConfig, NodeDaemon, execute_ipc_request};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "invalid JSON body (status {}): {e}\n{}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

async fn send_http(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or(&[]);
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");

    stream.write_all(raw.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        stream.write_all(payload).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut response_bytes = Vec::new();
    stream.read_to_end(&mut response_bytes).await.unwrap();

    let sep = response_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response missing header terminator");
    let head = std::str::from_utf8(&response_bytes[..sep]).unwrap();
    let mut body_raw = response_bytes[sep + 4..].to_vec();

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();

    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_owned();
            let val = v.trim().to_owned();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    if is_chunked {
        body_raw = decode_chunked(&body_raw);
    }

    HttpResponse {
        status,
        headers,
        body: body_raw,
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let len_hex = std::str::from_utf8(&input[..pos])
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .trim();
        let len = usize::from_str_radix(len_hex, 16).unwrap();
        input = &input[pos + 2..];
        if len == 0 {
            break;
        }
        out.extend_from_slice(&input[..len]);
        input = &input[len + 2..];
    }
    out
}

async fn api_post_json(addr: &str, path: &str, body: Value) -> HttpResponse {
    let bytes = serde_json::to_vec(&body).unwrap();
    send_http(
        addr,
        "POST",
        path,
        &[
            ("Content-Type", "application/json"),
            ("X-Gitiverse-Request", "1"),
            ("Origin", &format!("http://{addr}")),
        ],
        Some(&bytes),
    )
    .await
}

fn node_config(data_dir: &Path, web_addr: Option<&str>) -> NodeConfig {
    let mut cfg = NodeConfig::with_data_dir(data_dir);
    cfg.listen_addr = "127.0.0.1:0".to_owned();
    cfg.web_listen_addr = web_addr.map(str::to_owned);
    cfg.lan_discovery.enabled = false;
    cfg.tailscale.enabled = false;
    cfg.enable_relay_hub = false;
    cfg
}

fn run_git_ok(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn create_two_branch_pack(scratch: &Path) -> (Oid, Oid, Vec<u8>) {
    let work = scratch.join("work");
    std::fs::create_dir_all(work.join("src")).unwrap();
    std::fs::create_dir_all(work.join("assets")).unwrap();
    run_git_ok(&work, &["init", "-b", "main"]);
    run_git_ok(&work, &["config", "user.name", "Alice"]);
    run_git_ok(&work, &["config", "user.email", "alice@example.com"]);

    std::fs::write(work.join("README.md"), "# Web Forge Repo\n").unwrap();
    std::fs::write(
        work.join("src/lib.rs"),
        "pub fn hello() -> &'static str { \"hello\" }\n",
    )
    .unwrap();
    std::fs::write(
        work.join("assets/logo.bin"),
        [0x89, 0x50, 0x4E, 0x47, 0x00, 0x01],
    )
    .unwrap();
    run_git_ok(&work, &["add", "-A"]);
    run_git_ok(&work, &["commit", "-m", "initial commit"]);
    let main_oid = Oid::parse(&run_git_ok(&work, &["rev-parse", "HEAD"])).unwrap();

    run_git_ok(&work, &["checkout", "-b", "feature"]);
    std::fs::write(
        work.join("src/lib.rs"),
        "pub fn hello() -> &'static str { \"hello web\" }\n",
    )
    .unwrap();
    std::fs::write(work.join("src/web.rs"), "pub fn route() {}\n").unwrap();
    run_git_ok(&work, &["add", "-A"]);
    run_git_ok(&work, &["commit", "-m", "add web module"]);
    let feat_oid = Oid::parse(&run_git_ok(&work, &["rev-parse", "HEAD"])).unwrap();

    let git_dir = work.join(".git");
    let pack = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(build_pack(
            &git_dir,
            &[main_oid.clone(), feat_oid.clone()],
            &[],
        ))
    })
    .unwrap();
    (main_oid, feat_oid, pack)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_embedded_web_ui_api_and_csrf_protection() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("node-a");
    let dir_b = tmp.path().join("node-b");
    let scratch = tmp.path().join("scratch");

    let handle_a = NodeDaemon::start(node_config(&dir_a, Some("127.0.0.1:0")))
        .await
        .unwrap();
    let handle_b = NodeDaemon::start(node_config(&dir_b, None)).await.unwrap();
    let web_addr = handle_a.web_listen_addr.clone().unwrap();

    // Daemon IPC status reports bound Web UI listen address.
    let status_payload = execute_ipc_request(
        &handle_a.runtime,
        IpcRequest::Status,
        None,
        &handle_a.socket_path,
    )
    .await
    .unwrap();
    match status_payload {
        IpcPayload::Status(st) => {
            assert_eq!(st.web_listen_addr.as_deref(), Some(web_addr.as_str()))
        }
        other => panic!("expected Status payload, got {other:?}"),
    }

    // GET / returns embedded self-contained HTML UI.
    let index = send_http(&web_addr, "GET", "/", &[], None).await;
    assert_eq!(index.status, 200);
    assert!(
        index
            .header("content-type")
            .unwrap_or("")
            .contains("text/html")
    );
    let html = String::from_utf8_lossy(&index.body);
    assert!(html.contains("gitiverse"));
    assert!(html.contains("X-Gitiverse-Request"));

    // GET /api/status reports local identity.
    let status_res = send_http(&web_addr, "GET", "/api/status", &[], None).await;
    assert_eq!(status_res.status, 200);
    assert_eq!(
        status_res.json()["actor_id"].as_str().unwrap(),
        handle_a.actor_id.to_string()
    );

    // CSRF protection rejects mutating requests without X-Gitiverse-Request or with non-loopback Origin.
    let body_bytes = serde_json::to_vec(&json!({ "name": "blocked-repo" })).unwrap();
    let no_hdr = send_http(
        &web_addr,
        "POST",
        "/api/repos",
        &[("Content-Type", "application/json")],
        Some(&body_bytes),
    )
    .await;
    assert_eq!(no_hdr.status, 403);

    let evil_origin = send_http(
        &web_addr,
        "POST",
        "/api/repos",
        &[
            ("Content-Type", "application/json"),
            ("X-Gitiverse-Request", "1"),
            ("Origin", "https://evil.example"),
        ],
        Some(&body_bytes),
    )
    .await;
    assert_eq!(evil_origin.status, 403);

    let evil_subdomain = send_http(
        &web_addr,
        "POST",
        "/api/repos",
        &[
            ("Content-Type", "application/json"),
            ("X-Gitiverse-Request", "1"),
            ("Origin", "http://localhost.evil.example"),
        ],
        Some(&body_bytes),
    )
    .await;
    assert_eq!(evil_subdomain.status, 403);

    // Create repository via Web API.
    let create_repo = api_post_json(
        &web_addr,
        "/api/repos",
        json!({
            "name": "web-forge",
            "description": "Local Web UI integration repo",
            "visibility": "public",
            "quorum": 1,
            "required_checks": ["unit"]
        }),
    )
    .await;
    assert_eq!(create_repo.status, 201);
    let repo_json = create_repo.json();
    let repo_id_str = repo_json["repo_id"].as_str().unwrap().to_owned();
    let repo_id: gitiverse_core::RepoId = repo_id_str.parse().unwrap();

    // Push two branches into the bare store so Git browsing, diffs, and PRs exercise real objects.
    let (main_oid, feat_oid, pack) = create_two_branch_pack(&scratch);
    handle_a
        .runtime
        .repos
        .push_local(
            &repo_id,
            &pack,
            &[
                RefUpdateSpec {
                    ref_name: "refs/heads/main".to_owned(),
                    expected_old_oid: None,
                    new_oid: Some(main_oid.clone()),
                },
                RefUpdateSpec {
                    ref_name: "refs/heads/feature".to_owned(),
                    expected_old_oid: None,
                    new_oid: Some(feat_oid.clone()),
                },
            ],
        )
        .await
        .unwrap();

    let list_repos = send_http(&web_addr, "GET", "/api/repos", &[], None).await;
    assert_eq!(list_repos.status, 200);
    assert_eq!(list_repos.json()["repos"].as_array().unwrap().len(), 1);

    // Refs, root tree, nested tree, UTF-8 blob, binary blob, traversal guard, commits, and commit diff.
    let refs_res = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/refs"),
        &[],
        None,
    )
    .await;
    assert_eq!(refs_res.status, 200);
    assert_eq!(
        refs_res.json()["refs"]["refs/heads/main"].as_str(),
        Some(main_oid.as_str())
    );
    assert_eq!(
        refs_res.json()["refs"]["refs/heads/feature"].as_str(),
        Some(feat_oid.as_str())
    );

    let tree_root = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/tree?rev=refs/heads/feature"),
        &[],
        None,
    )
    .await;
    assert_eq!(tree_root.status, 200);
    let root_entries = tree_root.json()["entries"].as_array().unwrap().clone();
    assert_eq!(root_entries[0]["name"], "assets");
    assert_eq!(root_entries[1]["name"], "src");
    assert_eq!(root_entries[2]["name"], "README.md");

    let tree_src = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/tree?rev=refs/heads/feature&path=src"),
        &[],
        None,
    )
    .await;
    assert_eq!(tree_src.status, 200);
    let src_entries = tree_src.json()["entries"].as_array().unwrap().clone();
    assert_eq!(src_entries.len(), 2);

    let blob_utf8 = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/blob?rev=refs/heads/feature&path=src/lib.rs"),
        &[],
        None,
    )
    .await;
    assert_eq!(blob_utf8.status, 200);
    assert_eq!(blob_utf8.json()["is_binary"], false);
    assert!(
        blob_utf8.json()["content"]
            .as_str()
            .unwrap()
            .contains("hello web")
    );

    let blob_bin = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/blob?rev=refs/heads/feature&path=assets/logo.bin"),
        &[],
        None,
    )
    .await;
    assert_eq!(blob_bin.status, 200);
    assert_eq!(blob_bin.json()["is_binary"], true);
    assert!(blob_bin.json()["content"].is_null());

    let traversal = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/blob?rev=refs/heads/feature&path=../etc/passwd"),
        &[],
        None,
    )
    .await;
    assert_eq!(traversal.status, 400);

    let flag_inj = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/tree?rev=--all"),
        &[],
        None,
    )
    .await;
    assert_eq!(flag_inj.status, 400);

    let commits_res = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/commits?rev=refs/heads/feature&limit=10"),
        &[],
        None,
    )
    .await;
    assert_eq!(commits_res.status, 200);
    assert_eq!(commits_res.json()["commits"].as_array().unwrap().len(), 2);

    let commit_detail = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/commit/{feat_oid}"),
        &[],
        None,
    )
    .await;
    assert_eq!(commit_detail.status, 200);
    assert!(
        commit_detail.json()["diff"]
            .as_str()
            .unwrap()
            .contains("hello web")
    );

    // Issues: open -> comment -> close -> list.
    let issue_open = api_post_json(
        &web_addr,
        &format!("/api/repos/{repo_id_str}/issues"),
        json!({ "title": "UI bug", "body": "Fix layout", "labels": ["bug"] }),
    )
    .await;
    assert_eq!(issue_open.status, 201);
    let issue_id = issue_open.json()["id"].as_str().unwrap().to_owned();

    let issue_comment = api_post_json(
        &web_addr,
        &format!("/api/repos/{repo_id_str}/issues/{issue_id}/comment"),
        json!({ "body": "Reproduced locally" }),
    )
    .await;
    assert_eq!(issue_comment.status, 200);
    assert_eq!(
        issue_comment.json()["comments"].as_array().unwrap().len(),
        1
    );

    let issue_close = api_post_json(
        &web_addr,
        &format!("/api/repos/{repo_id_str}/issues/{issue_id}/state"),
        json!({ "status": "Closed" }),
    )
    .await;
    assert_eq!(issue_close.status, 200);
    assert_eq!(issue_close.json()["status"], "Closed");

    let issues_list = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/issues"),
        &[],
        None,
    )
    .await;
    assert_eq!(issues_list.status, 200);
    assert_eq!(issues_list.json()["issues"].as_array().unwrap().len(), 1);

    // Pull requests: propose -> view diff -> inline comment -> approve -> merge blocked before CI -> attest CI -> checks -> merge succeeds.
    let pr_create = api_post_json(
        &web_addr,
        &format!("/api/repos/{repo_id_str}/prs"),
        json!({
            "title": "Add web module",
            "description": "Implements route helper",
            "base": "refs/heads/main",
            "head": "refs/heads/feature"
        }),
    )
    .await;
    assert_eq!(pr_create.status, 201);
    let pr_id = pr_create.json()["id"].as_str().unwrap().to_owned();

    let pr_show = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/prs/{pr_id}"),
        &[],
        None,
    )
    .await;
    assert_eq!(pr_show.status, 200);
    assert!(
        pr_show.json()["diff"]
            .as_str()
            .unwrap()
            .contains("pub fn route")
    );
    assert_eq!(pr_show.json()["merge_gate"]["allowed"], false);

    let pr_comment = api_post_json(
        &web_addr,
        &format!("/api/repos/{repo_id_str}/prs/{pr_id}/comment"),
        json!({ "path": "src/web.rs", "line": 1, "body": "Looks tidy" }),
    )
    .await;
    assert_eq!(pr_comment.status, 200);
    assert_eq!(
        pr_comment.json()["review_comments"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let pr_review = api_post_json(
        &web_addr,
        &format!("/api/repos/{repo_id_str}/prs/{pr_id}/review"),
        json!({ "verdict": "Approve", "body": "LGTM" }),
    )
    .await;
    assert_eq!(pr_review.status, 200);
    assert_eq!(pr_review.json()["quorum_met"], true);

    let blocked_merge = api_post_json(
        &web_addr,
        &format!("/api/repos/{repo_id_str}/prs/{pr_id}/merge"),
        json!({}),
    )
    .await;
    assert_eq!(blocked_merge.status, 409);

    handle_a
        .runtime
        .repos
        .attest_check(
            repo_id,
            feat_oid.as_str().to_owned(),
            "unit".to_owned(),
            CheckStatus::Pass,
            [1u8; 32],
            [2u8; 32],
        )
        .await
        .unwrap();

    let checks_res = send_http(
        &web_addr,
        "GET",
        &format!("/api/repos/{repo_id_str}/checks?commit={feat_oid}"),
        &[],
        None,
    )
    .await;
    assert_eq!(checks_res.status, 200);
    let checks_arr = checks_res.json()["checks"].as_array().unwrap().clone();
    assert_eq!(checks_arr.len(), 1);
    assert_eq!(checks_arr[0]["job_name"], "unit");
    assert_eq!(checks_arr[0]["status"], "pass");

    let merged_res = api_post_json(
        &web_addr,
        &format!("/api/repos/{repo_id_str}/prs/{pr_id}/merge"),
        json!({}),
    )
    .await;
    assert_eq!(merged_res.status, 200);
    assert!(merged_res.json()["status"]["Merged"].is_object());
    assert_eq!(
        handle_a
            .runtime
            .repos
            .git_store(&repo_id)
            .resolve_ref("refs/heads/main")
            .await
            .unwrap(),
        Some(feat_oid)
    );

    // Peers connect + capability token grant & revoke + repo sync.
    let connect_res = api_post_json(
        &web_addr,
        "/api/peers/connect",
        json!({
            "address": handle_b.listen_addr,
            "expected_peer": handle_b.actor_id.to_string(),
            "label": "node-b"
        }),
    )
    .await;
    assert_eq!(connect_res.status, 200);
    assert_eq!(
        connect_res.json()["actor_id"].as_str(),
        Some(handle_b.actor_id.to_string().as_str())
    );

    let grant_res = api_post_json(
        &web_addr,
        "/api/tokens/grant",
        json!({
            "repo_id": repo_id_str,
            "bearer": handle_b.actor_id.to_string(),
            "capability": "read",
            "expires_secs": 3600,
            "deliver": true
        }),
    )
    .await;
    assert_eq!(grant_res.status, 200);
    assert_eq!(grant_res.json()["delivered"], true);
    let token_id_hex = grant_res.json()["token_id_hex"]
        .as_str()
        .unwrap()
        .to_owned();

    let tokens_list = send_http(&web_addr, "GET", "/api/tokens", &[], None).await;
    assert_eq!(tokens_list.status, 200);
    assert_eq!(tokens_list.json()["tokens"].as_array().unwrap().len(), 1);
    assert_eq!(tokens_list.json()["tokens"][0]["capability"], CAP_READ);

    let revoke_res = api_post_json(
        &web_addr,
        "/api/tokens/revoke",
        json!({ "token_id_hex": token_id_hex }),
    )
    .await;
    assert_eq!(revoke_res.status, 200);
    assert_eq!(revoke_res.json()["revoked"], true);

    let sync_res = api_post_json(
        &web_addr,
        &format!("/api/repos/{repo_id_str}/sync"),
        json!({}),
    )
    .await;
    assert_eq!(sync_res.status, 200);

    // Magic-link invite API: create, inspect, CSRF guard on redeem, redeem from node B Web UI, list, and revoke.
    let handle_b_web = NodeDaemon::start(node_config(
        &tmp.path().join("node-b-web"),
        Some("127.0.0.1:0"),
    ))
    .await
    .unwrap();
    let web_addr_b = handle_b_web.web_listen_addr.clone().unwrap();
    let _ = api_post_json(
        &web_addr_b,
        "/api/peers/connect",
        json!({
            "address": handle_a.listen_addr,
            "expected_peer": handle_a.actor_id.to_string()
        }),
    )
    .await;

    let inv_create = api_post_json(
        &web_addr,
        "/api/invites",
        json!({
            "repo_id": repo_id_str,
            "capability": "read",
            "expires_secs": 3600,
            "max_uses": 1,
            "offline_mailbox": false
        }),
    )
    .await;
    assert_eq!(inv_create.status, 201);
    let inv_json = inv_create.json();
    let inv_id_hex = inv_json["record"]["invite_id_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let inv_uri = inv_json["uri"].as_str().unwrap().to_owned();

    let inspect_res = api_post_json(
        &web_addr_b,
        "/api/invites/inspect",
        json!({ "link": inv_uri }),
    )
    .await;
    assert_eq!(inspect_res.status, 200);
    let inspect_json = inspect_res.json();
    assert_eq!(inspect_json["repo_id"], repo_id_str);
    assert_eq!(inspect_json["invite_id_hex"], inv_id_hex);
    assert!(inspect_json.get("invite_code").is_none());

    // CSRF protection must block /api/invites/redeem without X-Gitiverse-Request: 1.
    let csrf_block = send_http(
        &web_addr_b,
        "POST",
        "/api/invites/redeem",
        &[("Content-Type", "application/json")],
        Some(
            serde_json::to_vec(&json!({ "link": inv_uri }))
                .unwrap()
                .as_slice(),
        ),
    )
    .await;
    assert_eq!(csrf_block.status, 403);

    let redeem_res = api_post_json(
        &web_addr_b,
        "/api/invites/redeem",
        json!({ "link": inv_uri }),
    )
    .await;
    assert_eq!(redeem_res.status, 200);
    let redeem_json = redeem_res.json();
    assert_eq!(redeem_json["repo"]["repo_id"], repo_id_str);
    assert_eq!(redeem_json["redeemed_via"], "live");

    let inv_list = send_http(&web_addr, "GET", "/api/invites", &[], None).await;
    assert_eq!(inv_list.status, 200);
    let inv_arr = inv_list.json()["invites"].as_array().unwrap().clone();
    assert_eq!(inv_arr.len(), 1);
    assert_eq!(inv_arr[0]["uses"], 1);

    let inv_revoke = api_post_json(
        &web_addr,
        "/api/invites/revoke",
        json!({ "invite_id_hex": inv_id_hex }),
    )
    .await;
    assert_eq!(inv_revoke.status, 200);
    assert_eq!(inv_revoke.json()["revoked"], true);
    handle_b_web.shutdown().await;

    // Also verify default MergePolicy repository creation works cleanly.
    let default_repo =
        api_post_json(&web_addr, "/api/repos", json!({ "name": "default-policy" })).await;
    assert_eq!(default_repo.status, 201);
    assert_eq!(
        default_repo.json()["merge_policy"]["quorum"],
        MergePolicy::default().quorum
    );
    assert_eq!(
        default_repo.json()["visibility"],
        serde_json::to_value(RepoVisibility::Public).unwrap()
    );

    handle_b.shutdown().await;
    handle_a.shutdown().await;

    // Verify standalone `start_web_server` against the persisted `NodeRuntime` serves repos/issues/PRs cleanly.
    let runtime_standalone = gitiverse_node::NodeRuntime::open(node_config(&dir_a, None))
        .await
        .unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (standalone_addr, standalone_task) = gitiverse_node::start_web_server(
        std::sync::Arc::clone(&runtime_standalone),
        "127.0.0.1:0",
        shutdown_rx,
    )
    .await
    .unwrap();
    let standalone_repos = send_http(&standalone_addr, "GET", "/api/repos", &[], None).await;
    assert_eq!(standalone_repos.status, 200);
    assert_eq!(
        standalone_repos.json()["repos"].as_array().unwrap().len(),
        2
    );
    let _ = shutdown_tx.send(true);
    let _ = standalone_task.await;
}
