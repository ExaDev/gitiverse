#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use gitiverse_core::{ActorId, RepoId};
use gitiverse_git::{CliGitStore, GitStore, Oid, build_pack, is_ancestor, quarantine_index_pack};
use gitiverse_node::{
    EphemeralHandle, EphemeralOptions, IpcPayload, IpcRequest, IpcResponse, NodeConfig, NodeDaemon,
    NodeError, NodeRuntime, PersistentIdentity, RefUpdateWire, execute_ipc_request,
    resolve_data_dir, send_request_home,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTarget {
    repo_id: RepoId,
    peer_addr: Option<String>,
    peer_actor: Option<ActorId>,
}

fn parse_gitiverse_url(url: &str) -> Result<ParsedTarget, NodeError> {
    let rest = url.strip_prefix("gitiverse://").ok_or_else(|| {
        NodeError::InvalidInput(format!(
            "unsupported remote URL {url:?}: expected gitiverse://<repo-id>"
        ))
    })?;
    if rest.get(..7).is_some_and(|prefix| {
        prefix.eq_ignore_ascii_case("invite#") || prefix.eq_ignore_ascii_case("invite/")
    }) {
        return Err(NodeError::InvalidInput(
            "magic invite links must be redeemed first: run `gitiverse join <link>` or `gitiverse clone <link>`".to_owned(),
        ));
    }
    let trimmed = rest.trim_end_matches('/');

    let (peer_part, repo_part) = if let Some((left, right)) = trimmed.split_once('/') {
        (Some(left), right)
    } else {
        (None, trimmed)
    };

    let (peer_actor, peer_addr) = match peer_part {
        None => (None, None),
        Some(p) => {
            if let Ok(actor) = p.parse::<ActorId>() {
                (Some(actor), None)
            } else if let Some((actor_hex, addr)) = p.split_once('@') {
                let actor = actor_hex.parse::<ActorId>().ok();
                (actor, Some(addr.to_owned()))
            } else {
                (None, Some(p.to_owned()))
            }
        }
    };

    let repo_id = if repo_part.starts_with("gitiverse:") {
        repo_part.parse::<RepoId>()?
    } else {
        RepoId::from_hex(repo_part)?
    };

    Ok(ParsedTarget {
        repo_id,
        peer_addr,
        peer_actor,
    })
}

fn resolve_git_dir() -> Result<PathBuf, NodeError> {
    let raw = std::env::var_os("GIT_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            NodeError::InvalidInput("GIT_DIR environment variable is not set".to_owned())
        })?;
    if raw.is_absolute() {
        Ok(raw)
    } else {
        Ok(std::env::current_dir()?.join(raw))
    }
}

enum RemoteClientBackend {
    Daemon {
        data_dir: PathBuf,
    },
    Offline {
        runtime: Arc<NodeRuntime>,
        socket_path: PathBuf,
    },
    Ephemeral {
        handle: Box<EphemeralHandle>,
        socket_path: PathBuf,
    },
}

struct RemoteNodeClient {
    backend: Option<RemoteClientBackend>,
    connected_peers: BTreeSet<String>,
    dialed_repos: BTreeSet<RepoId>,
}

impl RemoteNodeClient {
    fn new() -> Self {
        Self {
            backend: None,
            connected_peers: BTreeSet::new(),
            dialed_repos: BTreeSet::new(),
        }
    }

    async fn ensure_backend(&mut self) -> Result<&RemoteClientBackend, NodeError> {
        if let Some(ref backend) = self.backend {
            return Ok(backend);
        }
        let data_dir = resolve_data_dir(None)?;
        if matches!(
            send_request_home(&data_dir, &IpcRequest::Ping).await,
            Ok(IpcResponse::Ok { .. })
        ) {
            return Ok(self
                .backend
                .insert(RemoteClientBackend::Daemon { data_dir }));
        }

        let offline = std::env::var("GITIVERSE_OFFLINE")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        if offline {
            if !data_dir.join("identity").exists() {
                return Err(NodeError::Ipc(format!(
                    "gitiverse node home {} is not initialised yet",
                    data_dir.display()
                )));
            }
            let cfg = NodeConfig::load_or_default(&data_dir)?;
            let socket_path = cfg.resolved_socket_path();
            let runtime = NodeRuntime::open(cfg).await?;
            return Ok(self.backend.insert(RemoteClientBackend::Offline {
                runtime,
                socket_path,
            }));
        }

        std::fs::create_dir_all(&data_dir)?;
        let _ = PersistentIdentity::load_or_generate(&data_dir)?;
        let cfg = NodeConfig::load_or_init_interactive(&data_dir)?;
        let socket_path = cfg.resolved_socket_path();
        let handle = NodeDaemon::start_ephemeral(cfg, EphemeralOptions::outbound_only()).await?;
        Ok(self.backend.insert(RemoteClientBackend::Ephemeral {
            handle: Box::new(handle),
            socket_path,
        }))
    }

    async fn call(&mut self, req: IpcRequest) -> Result<IpcPayload, NodeError> {
        match self.ensure_backend().await? {
            RemoteClientBackend::Daemon { data_dir } => {
                match send_request_home(data_dir, &req).await? {
                    IpcResponse::Ok { payload } => Ok(*payload),
                    IpcResponse::Error { code, message } => {
                        Err(NodeError::Ipc(format!("{code}: {message}")))
                    }
                }
            }
            RemoteClientBackend::Offline {
                runtime,
                socket_path,
            } => execute_ipc_request(runtime, req, None, socket_path).await,
            RemoteClientBackend::Ephemeral {
                handle,
                socket_path,
            } => execute_ipc_request(&handle.runtime, req, None, socket_path).await,
        }
    }

    async fn ensure_peer_connected(&mut self, target: &ParsedTarget) -> Result<(), NodeError> {
        self.ensure_backend().await?;
        if let Some(addr) = &target.peer_addr {
            let key = format!(
                "{}@{addr}",
                target
                    .peer_actor
                    .map_or_else(String::new, |actor| actor.to_string())
            );
            if self.connected_peers.insert(key) {
                let _ = self
                    .call(IpcRequest::PeerConnect {
                        address: addr.clone(),
                        expected_peer: target.peer_actor,
                    })
                    .await?;
            }
        }
        if let Some(RemoteClientBackend::Ephemeral { handle, .. }) = self.backend.as_ref() {
            if let Some(actor) = target.peer_actor {
                let _ = handle.runtime.ensure_route_for_peer(&actor).await;
            } else if self.dialed_repos.insert(target.repo_id) {
                handle
                    .runtime
                    .dial_known_peers_for_repo(&target.repo_id)
                    .await;
            }
        }
        Ok(())
    }

    async fn shutdown(&mut self) {
        if let Some(RemoteClientBackend::Ephemeral { handle, .. }) = self.backend.take() {
            handle
                .runtime
                .wait_for_outbound_transfers(Duration::from_secs(5))
                .await;
            handle.shutdown().await;
        } else {
            self.backend = None;
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("git-remote-gitiverse {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("Usage: git-remote-gitiverse [<remote-name>] <gitiverse://url>");
        return ExitCode::SUCCESS;
    }

    let (remote_name, url) = match args.len() {
        2 => ("origin", args[1].as_str()),
        3 => (
            if args[1].starts_with("gitiverse://") {
                "origin"
            } else {
                args[1].as_str()
            },
            args[2].as_str(),
        ),
        _ => {
            eprintln!("usage: git-remote-gitiverse [<remote-name>] <gitiverse://url>");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = run_helper(remote_name, url).await {
        eprintln!("git-remote-gitiverse error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run_helper(remote_name: &str, url: &str) -> Result<(), NodeError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    run_helper_stdio(remote_name, url, &mut reader, &mut writer).await
}

async fn run_helper_stdio<R: BufRead, W: Write>(
    remote_name: &str,
    url: &str,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), NodeError> {
    let mut client = RemoteNodeClient::new();
    let res = run_helper_stdio_inner(remote_name, url, reader, writer, &mut client).await;
    client.shutdown().await;
    res
}

async fn run_helper_stdio_inner<R: BufRead, W: Write>(
    remote_name: &str,
    url: &str,
    reader: &mut R,
    writer: &mut W,
    client: &mut RemoteNodeClient,
) -> Result<(), NodeError> {
    let mut target: Option<ParsedTarget> = None;
    let mut remote_refs: BTreeMap<String, String> = BTreeMap::new();
    let mut line = String::new();

    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        let cmd = line.trim_end_matches(['\r', '\n']);
        if cmd.is_empty() {
            continue;
        }

        if cmd == "capabilities" {
            writeln!(writer, "fetch")?;
            writeln!(writer, "push")?;
            writeln!(writer, "option")?;
            writeln!(writer)?;
            writer.flush()?;
            continue;
        }

        if let Some(opt) = cmd.strip_prefix("option ") {
            let key = opt.split_whitespace().next().unwrap_or("");
            if matches!(
                key,
                "verbosity" | "progress" | "cloning" | "followtags" | "force"
            ) {
                writeln!(writer, "ok")?;
            } else {
                writeln!(writer, "unsupported")?;
            }
            writer.flush()?;
            continue;
        }

        if cmd == "list" || cmd == "list for-push" {
            let for_push = cmd == "list for-push";
            let parsed = match &target {
                Some(t) => t.clone(),
                None => {
                    let t = parse_gitiverse_url(url)?;
                    target = Some(t.clone());
                    t
                }
            };
            client.ensure_peer_connected(&parsed).await?;
            let payload = client
                .call(IpcRequest::RepoRefs {
                    repo_id: parsed.repo_id,
                    sync_if_missing: !for_push,
                    include_cobs: false,
                    peer: parsed.peer_actor,
                })
                .await?;
            let IpcPayload::Refs { refs, .. } = payload else {
                return Err(NodeError::Ipc("unexpected response to RepoRefs".to_owned()));
            };
            remote_refs = refs;

            for (name, oid) in &remote_refs {
                writeln!(writer, "{oid} {name}")?;
            }
            if !for_push && !remote_refs.is_empty() {
                for (name, oid) in &remote_refs {
                    if let Some(rest) = name.strip_prefix("refs/peers/")
                        && let Some((_, branch)) = rest.split_once("/heads/")
                    {
                        let local_branch_ref = format!("refs/heads/{branch}");
                        if remote_refs.get(&local_branch_ref) != Some(oid) {
                            let short_oid = &oid[..oid.len().min(7)];
                            eprintln!(
                                "hint: diverged collaborator branch {name} ({short_oid}); merge with: git fetch {remote_name} {name} && git merge FETCH_HEAD"
                            );
                        }
                    }
                }
                let default_branch = if remote_refs.contains_key("refs/heads/main") {
                    Some("refs/heads/main")
                } else if remote_refs.contains_key("refs/heads/master") {
                    Some("refs/heads/master")
                } else {
                    remote_refs
                        .keys()
                        .find(|r| r.starts_with("refs/heads/"))
                        .map(String::as_str)
                };
                if let Some(branch) = default_branch {
                    writeln!(writer, "@{branch} HEAD")?;
                }
            }
            writeln!(writer)?;
            writer.flush()?;
            continue;
        }

        if let Some(first_fetch) = cmd.strip_prefix("fetch ") {
            let parsed = match &target {
                Some(t) => t.clone(),
                None => {
                    let t = parse_gitiverse_url(url)?;
                    target = Some(t.clone());
                    t
                }
            };
            let mut wants = BTreeSet::new();
            if let Some((oid, _name)) = first_fetch.split_once(' ') {
                wants.insert(oid.trim().to_owned());
            }
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    break;
                }
                let next = line.trim_end_matches(['\r', '\n']);
                if next.is_empty() {
                    break;
                }
                if let Some(rest) = next.strip_prefix("fetch ")
                    && let Some((oid, _name)) = rest.split_once(' ')
                {
                    wants.insert(oid.trim().to_owned());
                }
            }

            let git_dir = resolve_git_dir()?;
            let local_store = CliGitStore::new(&git_dir);
            let local_refs = local_store.list_refs(None).await.unwrap_or_default();
            let haves: Vec<String> = local_refs.values().map(|o| o.as_str().to_owned()).collect();
            let want_list: Vec<String> = wants.into_iter().collect();

            client.ensure_peer_connected(&parsed).await?;
            let payload = client
                .call(IpcRequest::RepoFetchPack {
                    repo_id: parsed.repo_id,
                    wants: want_list,
                    haves,
                    peer: parsed.peer_actor,
                })
                .await?;
            let IpcPayload::Pack { pack_bytes_hex, .. } = payload else {
                return Err(NodeError::Ipc(
                    "unexpected response to RepoFetchPack".to_owned(),
                ));
            };
            if !pack_bytes_hex.is_empty() {
                let pack_bytes = hex::decode(&pack_bytes_hex)
                    .map_err(|e| NodeError::InvalidInput(format!("invalid pack hex: {e}")))?;
                quarantine_index_pack(&git_dir, &pack_bytes).await?;
            }
            writeln!(writer)?;
            writer.flush()?;
            continue;
        }

        if let Some(first_push) = cmd.strip_prefix("push ") {
            let parsed = match &target {
                Some(t) => t.clone(),
                None => {
                    let t = parse_gitiverse_url(url)?;
                    target = Some(t.clone());
                    t
                }
            };
            let mut specs = vec![first_push.to_owned()];
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    break;
                }
                let next = line.trim_end_matches(['\r', '\n']);
                if next.is_empty() {
                    break;
                }
                if let Some(spec) = next.strip_prefix("push ") {
                    specs.push(spec.to_owned());
                }
            }

            let git_dir = resolve_git_dir()?;
            let local_store = CliGitStore::new(&git_dir);
            let mut updates = Vec::new();
            let mut want_oids = Vec::new();
            let mut push_errors: BTreeMap<String, String> = BTreeMap::new();
            let mut push_dsts = Vec::new();

            for raw_spec in specs {
                let (force, rest) = match raw_spec.strip_prefix('+') {
                    Some(r) => (true, r),
                    None => (false, raw_spec.as_str()),
                };
                let Some((src, dst)) = rest.split_once(':') else {
                    return Err(NodeError::InvalidInput(format!(
                        "invalid push refspec {raw_spec:?}"
                    )));
                };
                push_dsts.push(dst.to_owned());
                let old_oid_str = remote_refs.get(dst).cloned();

                if src.is_empty() {
                    updates.push(RefUpdateWire {
                        name: dst.to_owned(),
                        old_oid: old_oid_str,
                        new_oid: None,
                    });
                    continue;
                }

                let resolved_src = resolve_local_ref_or_oid(&local_store, &git_dir, src).await?;
                if !force
                    && let Some(ref old_str) = old_oid_str
                    && old_str != resolved_src.as_str()
                {
                    let old_oid = Oid::parse(old_str)?;
                    let fast_forward = local_store.object_exists(&old_oid).await.unwrap_or(false)
                        && is_ancestor(&git_dir, &old_oid, &resolved_src)
                            .await
                            .unwrap_or(false);
                    if !fast_forward {
                        push_errors.insert(dst.to_owned(), "non-fast-forward".to_owned());
                        continue;
                    }
                }

                if !want_oids.contains(&resolved_src) {
                    want_oids.push(resolved_src.clone());
                }
                updates.push(RefUpdateWire {
                    name: dst.to_owned(),
                    old_oid: old_oid_str,
                    new_oid: Some(resolved_src.as_str().to_owned()),
                });
            }

            let mut have_oids = Vec::new();
            for oid_str in remote_refs.values() {
                if let Ok(oid) = Oid::parse(oid_str)
                    && local_store.object_exists(&oid).await.unwrap_or(false)
                    && !have_oids.contains(&oid)
                {
                    have_oids.push(oid);
                }
            }

            if !updates.is_empty() {
                let pack_bytes = if want_oids.is_empty() {
                    Vec::new()
                } else {
                    build_pack(&git_dir, &want_oids, &have_oids).await?
                };
                client.ensure_peer_connected(&parsed).await?;
                match client
                    .call(IpcRequest::RepoPushPack {
                        repo_id: parsed.repo_id,
                        pack_bytes_hex: hex::encode(&pack_bytes),
                        updates: updates.clone(),
                        peer: parsed.peer_actor,
                    })
                    .await
                {
                    Ok(IpcPayload::PushResult { .. }) => {
                        for u in &updates {
                            match &u.new_oid {
                                Some(new_oid) => {
                                    remote_refs.insert(u.name.clone(), new_oid.clone());
                                }
                                None => {
                                    remote_refs.remove(&u.name);
                                }
                            }
                        }
                    }
                    Ok(_) => {
                        for u in &updates {
                            push_errors
                                .insert(u.name.clone(), "unexpected daemon response".to_owned());
                        }
                    }
                    Err(err) => {
                        let msg = err.to_string().replace('\n', " ");
                        for u in &updates {
                            push_errors.insert(u.name.clone(), msg.clone());
                        }
                    }
                }
            }

            for dst in push_dsts {
                if let Some(reason) = push_errors.get(&dst) {
                    writeln!(writer, "error {dst} {reason}")?;
                } else {
                    writeln!(writer, "ok {dst}")?;
                }
            }
            writeln!(writer)?;
            writer.flush()?;
            continue;
        }

        return Err(NodeError::InvalidInput(format!(
            "unsupported git-remote-helper command {cmd:?}"
        )));
    }
    Ok(())
}

async fn resolve_local_ref_or_oid(
    store: &CliGitStore,
    git_dir: &Path,
    src: &str,
) -> Result<Oid, NodeError> {
    if let Ok(Some(oid)) = store.resolve_ref(src).await {
        return Ok(oid);
    }
    let output = tokio::process::Command::new("git")
        .arg("-C")
        .arg(git_dir)
        .arg("rev-parse")
        .arg("--verify")
        .arg(src)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .await?;
    if !output.status.success() {
        return Err(NodeError::InvalidInput(format!(
            "cannot resolve local source ref {src:?}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(Oid::parse(&String::from_utf8_lossy(&output.stdout))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn capabilities_command_answers_over_stdio() {
        let input = b"capabilities\n";
        let mut reader = io::Cursor::new(&input[..]);
        let mut out = Vec::new();
        run_helper_stdio("gitiverse", "gitiverse://test", &mut reader, &mut out)
            .await
            .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "fetch\npush\noption\n\n");
    }

    #[test]
    fn parses_gitiverse_url_variants() {
        let hex = "ab".repeat(32);
        let p1 = parse_gitiverse_url(&format!("gitiverse://gitiverse:{hex}")).unwrap();
        assert_eq!(p1.repo_id, RepoId::from_hex(&hex).unwrap());
        assert_eq!(p1.peer_addr, None);

        let p2 = parse_gitiverse_url(&format!("gitiverse://{hex}")).unwrap();
        assert_eq!(p2.repo_id, RepoId::from_hex(&hex).unwrap());

        let actor_hex = "11".repeat(32);
        let p3 = parse_gitiverse_url(&format!(
            "gitiverse://{actor_hex}@127.0.0.1:9418/gitiverse:{hex}"
        ))
        .unwrap();
        assert_eq!(p3.repo_id, RepoId::from_hex(&hex).unwrap());
        assert_eq!(p3.peer_actor, Some(ActorId::from_hex(&actor_hex).unwrap()));
        assert_eq!(p3.peer_addr.as_deref(), Some("127.0.0.1:9418"));

        let p4 = parse_gitiverse_url(&format!("gitiverse://{actor_hex}/gitiverse:{hex}")).unwrap();
        assert_eq!(p4.repo_id, RepoId::from_hex(&hex).unwrap());
        assert_eq!(p4.peer_actor, Some(ActorId::from_hex(&actor_hex).unwrap()));
        assert_eq!(p4.peer_addr, None);
    }
}
