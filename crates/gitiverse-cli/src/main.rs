#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use gitiverse_ci::CheckStatus;
use gitiverse_cob::{IssueStatus, OpId, VerdictKind};
use gitiverse_core::{
    ActorId, CAP_CI, CAP_MAINTAIN, CAP_READ, CAP_WRITE, MergePolicy, RepoId, RepoVisibility,
};
use gitiverse_node::{
    DEFAULT_INTERACTIVE_LISTEN_ADDR, DEFAULT_WEB_LISTEN_ADDR, GITIVERSE_HOME_ENV, IpcPayload,
    IpcRequest, IpcResponse, NodeConfig, NodeDaemon, NodeError, NodeRuntime, PersistentIdentity,
    execute_ipc_request, normalize_hub_url, parse_peer_address, resolve_data_dir,
    send_request_home, start_web_server,
};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "gitiverse",
    version,
    about = "Decentralised peer-to-peer Git forge built on wire-mesh"
)]
struct Cli {
    /// Override node home directory (defaults to $GITIVERSE_HOME or ~/.local/share/gitiverse).
    #[arg(long, global = true, env = "GITIVERSE_HOME", value_name = "DIR")]
    home: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialise node identity, storage directories, and default config.
    Init(InitArgs),
    /// Manage or run the local gitiverse node daemon.
    Daemon(DaemonArgs),
    /// Serve the embedded local Web UI and JSON API over HTTP.
    Web(WebArgs),
    /// Show the local node ActorId, DeviceId, and public key.
    Id,
    /// Manage known peers and live wire-mesh connections.
    Peer(PeerArgs),
    /// Create, inspect, clone, sync, and govern repositories.
    Repo(RepoArgs),
    /// Mint, grant, revoke, verify, and list capability tokens.
    Token(TokenArgs),
    /// Manage collaborative issue CRDTs.
    Issue(IssueArgs),
    /// Manage pull-request / patch CRDTs.
    Pr(PrArgs),
    /// Run, list, and attest CI workflows.
    Checks(ChecksArgs),
}

#[derive(Args)]
struct InitArgs {
    #[arg(long, default_value = DEFAULT_INTERACTIVE_LISTEN_ADDR)]
    listen: String,
    #[arg(long)]
    ws_listen: Option<String>,
    #[arg(long)]
    web_listen: Option<String>,
    #[arg(long)]
    relay_hub: bool,
    #[arg(long = "hub")]
    hubs: Vec<String>,
    #[arg(long)]
    no_hub: bool,
    #[arg(long)]
    no_tailscale: bool,
    #[arg(long)]
    no_lan: bool,
    #[arg(long)]
    ci: bool,
    #[arg(long)]
    ci_allow_local: bool,
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct WebArgs {
    /// Loopback HTTP listen address (defaults to configured web_listen_addr or 127.0.0.1:9420).
    #[arg(long, value_name = "ADDR")]
    listen: Option<String>,
}

#[derive(Args)]
struct DaemonArgs {
    #[command(subcommand)]
    action: Option<DaemonSubcommand>,
}

#[derive(Subcommand)]
enum DaemonSubcommand {
    /// Run the daemon in the foreground.
    Start,
    /// Query status from the running daemon.
    Status,
    /// Stop the running daemon gracefully.
    Stop,
}

#[derive(Args)]
struct PeerArgs {
    #[command(subcommand)]
    action: PeerSubcommand,
}

#[derive(Subcommand)]
enum PeerSubcommand {
    /// List persisted known peers.
    List,
    /// Add or update a peer record in durable storage.
    Add {
        actor_id: ActorId,
        address: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// Connect the running daemon to a peer address.
    Connect {
        address: String,
        #[arg(long)]
        peer: Option<ActorId>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum VisibilityArg {
    Public,
    Private,
}

impl From<VisibilityArg> for RepoVisibility {
    fn from(v: VisibilityArg) -> Self {
        match v {
            VisibilityArg::Public => RepoVisibility::Public,
            VisibilityArg::Private => RepoVisibility::Private,
        }
    }
}

#[derive(Args)]
struct RepoArgs {
    #[command(subcommand)]
    action: RepoSubcommand,
}

#[derive(Subcommand)]
enum RepoSubcommand {
    /// Create a new repository with signed genesis manifest.
    Create {
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, value_enum, default_value = "public")]
        visibility: VisibilityArg,
        #[arg(long, default_value_t = 1)]
        quorum: u32,
        #[arg(long = "required-check")]
        required_checks: Vec<String>,
        #[arg(long = "maintainer")]
        maintainers: Vec<ActorId>,
    },
    /// List local repositories.
    List,
    /// Show repository manifest and governance metadata.
    Info { repo_id: RepoId },
    /// Clone a repository into a working directory via git-remote-gitiverse.
    Clone {
        repo_id: RepoId,
        dest: Option<PathBuf>,
        #[arg(long)]
        peer: Option<String>,
    },
    /// Synchronise Git refs, packs, COBs, and checks with peers or hubs.
    Sync {
        repo_id: RepoId,
        #[arg(long)]
        peer: Option<ActorId>,
        #[arg(long)]
        publish_mailbox: bool,
    },
    /// Change repository visibility via governance COB.
    Visibility {
        repo_id: RepoId,
        #[arg(value_enum)]
        visibility: VisibilityArg,
    },
    /// Add or remove repository maintainers via governance COB.
    Maintainer(MaintainerArgs),
}

#[derive(Args)]
struct MaintainerArgs {
    #[command(subcommand)]
    action: MaintainerSubcommand,
}

#[derive(Subcommand)]
enum MaintainerSubcommand {
    Add { repo_id: RepoId, actor_id: ActorId },
    Remove { repo_id: RepoId, actor_id: ActorId },
}

#[derive(Clone, Copy, ValueEnum)]
enum CapArg {
    Read,
    Write,
    Maintain,
    Ci,
}

impl CapArg {
    fn as_verb(self) -> &'static str {
        match self {
            CapArg::Read => CAP_READ,
            CapArg::Write => CAP_WRITE,
            CapArg::Maintain => CAP_MAINTAIN,
            CapArg::Ci => CAP_CI,
        }
    }

    fn as_action_str(self) -> &'static str {
        match self {
            CapArg::Read => "read",
            CapArg::Write => "write",
            CapArg::Maintain => "maintain",
            CapArg::Ci => "ci",
        }
    }
}

#[derive(Args)]
struct TokenArgs {
    #[command(subcommand)]
    action: TokenSubcommand,
}

#[derive(Subcommand)]
enum TokenSubcommand {
    /// Mint a capability token offline or via daemon.
    Mint {
        repo_id: RepoId,
        #[arg(long)]
        bearer: ActorId,
        #[arg(long, value_enum)]
        cap: CapArg,
        #[arg(long, default_value_t = 86_400)]
        expires_secs: u64,
        #[arg(long)]
        delegations: Option<u64>,
        #[arg(long)]
        store: bool,
    },
    /// Mint and deliver a capability token over wire-mesh capability.grant.
    Grant {
        repo_id: RepoId,
        #[arg(long)]
        bearer: ActorId,
        #[arg(long, value_enum)]
        cap: CapArg,
        #[arg(long, default_value_t = 86_400)]
        expires_secs: u64,
        #[arg(long)]
        delegations: Option<u64>,
    },
    /// Revoke a token by hex token-id and announce revocation to peers.
    Revoke { token_id_hex: String },
    /// Verify a CBOR-hex capability token against local revocations and optional repo.
    Verify {
        token_cbor_hex: String,
        #[arg(long)]
        repo: Option<RepoId>,
        #[arg(long, value_enum)]
        action: Option<CapArg>,
        #[arg(long)]
        bearer: Option<ActorId>,
    },
    /// List tokens stored in local TokenStore.
    List,
}

#[derive(Args)]
struct IssueArgs {
    #[command(subcommand)]
    action: IssueSubcommand,
}

#[derive(Subcommand)]
enum IssueSubcommand {
    Open {
        repo_id: RepoId,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        body: String,
        #[arg(long = "label")]
        labels: Vec<String>,
    },
    List {
        repo_id: RepoId,
    },
    Show {
        repo_id: RepoId,
        issue_id: OpId,
    },
    Comment {
        repo_id: RepoId,
        issue_id: OpId,
        #[arg(long)]
        body: String,
    },
    Close {
        repo_id: RepoId,
        issue_id: OpId,
    },
    Reopen {
        repo_id: RepoId,
        issue_id: OpId,
    },
    Label {
        repo_id: RepoId,
        issue_id: OpId,
        #[arg(long = "add")]
        add: Vec<String>,
        #[arg(long = "remove")]
        remove: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum VerdictArg {
    Approve,
    RequestChanges,
    Comment,
}

impl From<VerdictArg> for VerdictKind {
    fn from(v: VerdictArg) -> Self {
        match v {
            VerdictArg::Approve => VerdictKind::Approve,
            VerdictArg::RequestChanges => VerdictKind::RequestChanges,
            VerdictArg::Comment => VerdictKind::Comment,
        }
    }
}

#[derive(Args)]
struct PrArgs {
    #[command(subcommand)]
    action: PrSubcommand,
}

#[derive(Subcommand)]
enum PrSubcommand {
    Propose {
        repo_id: RepoId,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value = "refs/heads/main")]
        base: String,
        #[arg(long)]
        base_commit: Option<String>,
        #[arg(long)]
        head: String,
    },
    List {
        repo_id: RepoId,
    },
    Show {
        repo_id: RepoId,
        pr_id: OpId,
    },
    Comment {
        repo_id: RepoId,
        pr_id: OpId,
        #[arg(long)]
        path: String,
        #[arg(long)]
        line: u32,
        #[arg(long)]
        commit: String,
        #[arg(long)]
        body: String,
    },
    Review {
        repo_id: RepoId,
        pr_id: OpId,
        #[arg(long, value_enum)]
        verdict: VerdictArg,
        #[arg(long)]
        commit: Option<String>,
        #[arg(long)]
        body: Option<String>,
    },
    Merge {
        repo_id: RepoId,
        pr_id: OpId,
    },
    Close {
        repo_id: RepoId,
        pr_id: OpId,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CheckStatusArg {
    Pass,
    Running,
    Fail,
}

impl From<CheckStatusArg> for CheckStatus {
    fn from(s: CheckStatusArg) -> Self {
        match s {
            CheckStatusArg::Pass => CheckStatus::Pass,
            CheckStatusArg::Running => CheckStatus::Running,
            CheckStatusArg::Fail => CheckStatus::Fail,
        }
    }
}

#[derive(Args)]
struct ChecksArgs {
    #[command(subcommand)]
    action: ChecksSubcommand,
}

#[derive(Subcommand)]
enum ChecksSubcommand {
    Run {
        repo_id: RepoId,
        #[arg(long)]
        commit: String,
        #[arg(long)]
        signer: Option<ActorId>,
        #[arg(long)]
        push_to: Option<ActorId>,
    },
    List {
        repo_id: RepoId,
        #[arg(long)]
        commit: String,
    },
    Attest {
        repo_id: RepoId,
        #[arg(long)]
        commit: String,
        #[arg(long)]
        job: String,
        #[arg(long, value_enum)]
        status: CheckStatusArg,
        #[arg(long)]
        spec_digest: Option<String>,
        #[arg(long)]
        log_digest: Option<String>,
        #[arg(long)]
        push_to: Option<ActorId>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if json {
                let obj = serde_json::json!({ "error": err.to_string() });
                eprintln!("{obj}");
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), NodeError> {
    let data_dir = resolve_data_dir(cli.home.as_deref())?;
    let json = cli.json;

    match cli.command {
        Command::Init(args) => {
            std::fs::create_dir_all(&data_dir)?;
            let id = PersistentIdentity::load_or_generate(&data_dir)?;
            let config_path = NodeConfig::config_file_path(&data_dir);
            let cfg = init_node_config(&data_dir, &args)?;

            #[derive(Serialize)]
            struct InitOut {
                actor_id: ActorId,
                data_dir: PathBuf,
                config_file: PathBuf,
                listen_addr: String,
                web_listen_addr: Option<String>,
                upstream_hubs: Vec<String>,
                tailscale_enabled: bool,
                lan_discovery_enabled: bool,
            }
            let out = InitOut {
                actor_id: id.actor_id(),
                data_dir,
                config_file: config_path,
                listen_addr: cfg.listen_addr,
                web_listen_addr: cfg.web_listen_addr,
                upstream_hubs: cfg.upstream_hubs,
                tailscale_enabled: cfg.tailscale.enabled,
                lan_discovery_enabled: cfg.lan_discovery.enabled,
            };
            print_result(json, &out, || {
                println!("Initialised gitiverse node");
                println!("  actor_id:      {}", out.actor_id);
                println!("  data_dir:      {}", out.data_dir.display());
                println!("  config_file:   {}", out.config_file.display());
                println!("  listen:        {}", out.listen_addr);
                println!(
                    "  web_listen:    {}",
                    out.web_listen_addr.as_deref().unwrap_or("(disabled)")
                );
                println!(
                    "  upstream_hubs: {}",
                    if out.upstream_hubs.is_empty() {
                        "(none)".to_owned()
                    } else {
                        out.upstream_hubs.join(", ")
                    }
                );
                println!("  tailscale:     {}", out.tailscale_enabled);
                println!("  lan_discovery: {}", out.lan_discovery_enabled);
            });
            Ok(())
        }
        Command::Daemon(args) => match args.action.unwrap_or(DaemonSubcommand::Start) {
            DaemonSubcommand::Start => {
                let cfg = NodeConfig::load_or_default(&data_dir)?;
                NodeDaemon::run_foreground(cfg).await
            }
            DaemonSubcommand::Status => {
                let payload = call_ipc(&data_dir, IpcRequest::Status, false).await?;
                print_payload(json, &payload);
                Ok(())
            }
            DaemonSubcommand::Stop => {
                let payload = call_ipc(&data_dir, IpcRequest::Shutdown, false).await?;
                print_payload(json, &payload);
                Ok(())
            }
        },
        Command::Web(args) => {
            let cfg = NodeConfig::load_or_default(&data_dir)?;
            let bind_addr = args.listen.unwrap_or_else(|| {
                cfg.web_listen_addr
                    .clone()
                    .unwrap_or_else(|| DEFAULT_WEB_LISTEN_ADDR.to_owned())
            });
            let runtime = NodeRuntime::open(cfg).await?;
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let (bound_addr, web_task) =
                start_web_server(Arc::clone(&runtime), &bind_addr, shutdown_rx).await?;
            *runtime.web_listen_addr.write().await = Some(bound_addr.clone());

            #[derive(Serialize)]
            struct WebOut {
                url: String,
                listen_addr: String,
                actor_id: ActorId,
            }
            let out = WebOut {
                url: format!("http://{bound_addr}/"),
                listen_addr: bound_addr.clone(),
                actor_id: runtime.actor_id(),
            };
            print_result(json, &out, || {
                println!("gitiverse Web UI listening at {}", out.url);
                println!("  actor_id: {}", out.actor_id);
                println!(
                    "  note: standalone mode serves local repositories, issues, PRs, and checks; for live peer/hub sync, use `gitiverse init --web-listen {} && gitiverse daemon start`",
                    out.listen_addr
                );
            });

            wait_for_web_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
            let _ = web_task.await;
            Ok(())
        }
        Command::Id => {
            let payload = call_ipc(&data_dir, IpcRequest::Identity, true).await?;
            print_payload(json, &payload);
            Ok(())
        }
        Command::Peer(args) => match args.action {
            PeerSubcommand::List => {
                let payload = call_ipc(&data_dir, IpcRequest::PeerList, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
            PeerSubcommand::Add {
                actor_id,
                address,
                label,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::PeerAdd {
                        actor_id,
                        address,
                        label,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PeerSubcommand::Connect { address, peer } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::PeerConnect {
                        address,
                        expected_peer: peer,
                    },
                    false,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
        },
        Command::Repo(args) => match args.action {
            RepoSubcommand::Create {
                name,
                description,
                visibility,
                quorum,
                required_checks,
                maintainers,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::RepoCreate {
                        name,
                        description,
                        visibility: visibility.into(),
                        merge_policy: MergePolicy {
                            quorum,
                            required_checks,
                            require_signed_refs: true,
                        },
                        maintainers,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            RepoSubcommand::List => {
                let payload = call_ipc(&data_dir, IpcRequest::RepoList, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
            RepoSubcommand::Info { repo_id } => {
                let payload = call_ipc(&data_dir, IpcRequest::RepoInfo { repo_id }, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
            RepoSubcommand::Clone {
                repo_id,
                dest,
                peer,
            } => {
                if let Some(ref peer_spec) = peer {
                    if let Ok(actor) = peer_spec.parse::<ActorId>() {
                        let _ = call_ipc(
                            &data_dir,
                            IpcRequest::RepoSync {
                                repo_id,
                                peer: Some(actor),
                                publish_mailbox: false,
                            },
                            false,
                        )
                        .await?;
                    } else {
                        let _ = call_ipc(
                            &data_dir,
                            IpcRequest::PeerConnect {
                                address: peer_spec.clone(),
                                expected_peer: None,
                            },
                            false,
                        )
                        .await?;
                        let _ = call_ipc(
                            &data_dir,
                            IpcRequest::RepoSync {
                                repo_id,
                                peer: None,
                                publish_mailbox: false,
                            },
                            false,
                        )
                        .await?;
                    }
                } else {
                    let _ = call_ipc(
                        &data_dir,
                        IpcRequest::RepoSync {
                            repo_id,
                            peer: None,
                            publish_mailbox: false,
                        },
                        true,
                    )
                    .await;
                }

                let dest_dir = dest.unwrap_or_else(|| PathBuf::from(repo_id.to_hex()));
                let remote_url = format!("gitiverse://{repo_id}");
                run_git_clone(&data_dir, &remote_url, &dest_dir).await?;
                #[derive(Serialize)]
                struct CloneOut {
                    repo_id: RepoId,
                    dest: PathBuf,
                }
                let out = CloneOut {
                    repo_id,
                    dest: dest_dir,
                };
                print_result(json, &out, || {
                    println!("Cloned {} into {}", out.repo_id, out.dest.display());
                });
                Ok(())
            }
            RepoSubcommand::Sync {
                repo_id,
                peer,
                publish_mailbox,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::RepoSync {
                        repo_id,
                        peer,
                        publish_mailbox,
                    },
                    false,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            RepoSubcommand::Visibility {
                repo_id,
                visibility,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::RepoSetVisibility {
                        repo_id,
                        visibility: visibility.into(),
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            RepoSubcommand::Maintainer(m) => match m.action {
                MaintainerSubcommand::Add { repo_id, actor_id } => {
                    let payload = call_ipc(
                        &data_dir,
                        IpcRequest::RepoAddMaintainer {
                            repo_id,
                            maintainer: actor_id,
                        },
                        true,
                    )
                    .await?;
                    print_payload(json, &payload);
                    Ok(())
                }
                MaintainerSubcommand::Remove { repo_id, actor_id } => {
                    let payload = call_ipc(
                        &data_dir,
                        IpcRequest::RepoRemoveMaintainer {
                            repo_id,
                            maintainer: actor_id,
                        },
                        true,
                    )
                    .await?;
                    print_payload(json, &payload);
                    Ok(())
                }
            },
        },
        Command::Token(args) => match args.action {
            TokenSubcommand::Mint {
                repo_id,
                bearer,
                cap,
                expires_secs,
                delegations,
                store,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::TokenMint {
                        repo_id,
                        bearer,
                        capability: cap.as_verb().to_owned(),
                        expires_secs,
                        delegations_remaining: delegations,
                        store_locally: store,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            TokenSubcommand::Grant {
                repo_id,
                bearer,
                cap,
                expires_secs,
                delegations,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::TokenGrant {
                        repo_id,
                        bearer,
                        capability: cap.as_verb().to_owned(),
                        expires_secs,
                        delegations_remaining: delegations,
                    },
                    false,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            TokenSubcommand::Revoke { token_id_hex } => {
                let payload =
                    call_ipc(&data_dir, IpcRequest::TokenRevoke { token_id_hex }, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
            TokenSubcommand::Verify {
                token_cbor_hex,
                repo,
                action,
                bearer,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::TokenVerify {
                        token_cbor_hex,
                        repo_id: repo,
                        action: action.map(|a| a.as_action_str().to_owned()),
                        bearer,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            TokenSubcommand::List => {
                let payload = call_ipc(&data_dir, IpcRequest::TokenList, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
        },
        Command::Issue(args) => match args.action {
            IssueSubcommand::Open {
                repo_id,
                title,
                body,
                labels,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::IssueOpen {
                        repo_id,
                        title,
                        body,
                        labels,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::List { repo_id } => {
                let payload = call_ipc(&data_dir, IpcRequest::IssueList { repo_id }, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::Show { repo_id, issue_id } => {
                let payload =
                    call_ipc(&data_dir, IpcRequest::IssueShow { repo_id, issue_id }, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::Comment {
                repo_id,
                issue_id,
                body,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::IssueComment {
                        repo_id,
                        issue_id,
                        body,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::Close { repo_id, issue_id } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::IssueSetState {
                        repo_id,
                        issue_id,
                        status: IssueStatus::Closed,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::Reopen { repo_id, issue_id } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::IssueSetState {
                        repo_id,
                        issue_id,
                        status: IssueStatus::Open,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::Label {
                repo_id,
                issue_id,
                add,
                remove,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::IssueLabel {
                        repo_id,
                        issue_id,
                        add,
                        remove,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
        },
        Command::Pr(args) => match args.action {
            PrSubcommand::Propose {
                repo_id,
                title,
                description,
                base,
                base_commit,
                head,
            } => {
                let base_commit = match base_commit {
                    Some(c) => c,
                    None => {
                        let refs_payload = call_ipc(
                            &data_dir,
                            IpcRequest::RepoRefs {
                                repo_id,
                                sync_if_missing: false,
                                include_cobs: false,
                            },
                            true,
                        )
                        .await?;
                        if let IpcPayload::Refs { refs, .. } = refs_payload {
                            refs.get(&base).cloned().unwrap_or_else(|| "0".repeat(40))
                        } else {
                            "0".repeat(40)
                        }
                    }
                };
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::PrPropose {
                        repo_id,
                        title,
                        description,
                        base_ref: base,
                        base_commit,
                        head_commit: head,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::List { repo_id } => {
                let payload = call_ipc(&data_dir, IpcRequest::PrList { repo_id }, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::Show { repo_id, pr_id } => {
                let payload =
                    call_ipc(&data_dir, IpcRequest::PrShow { repo_id, pr_id }, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::Comment {
                repo_id,
                pr_id,
                path,
                line,
                commit,
                body,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::PrComment {
                        repo_id,
                        pr_id,
                        path,
                        line,
                        commit,
                        body,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::Review {
                repo_id,
                pr_id,
                verdict,
                commit,
                body,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::PrReview {
                        repo_id,
                        pr_id,
                        verdict: verdict.into(),
                        commit,
                        body,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::Merge { repo_id, pr_id } => {
                let payload =
                    call_ipc(&data_dir, IpcRequest::PrMerge { repo_id, pr_id }, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::Close { repo_id, pr_id } => {
                let payload =
                    call_ipc(&data_dir, IpcRequest::PrClose { repo_id, pr_id }, true).await?;
                print_payload(json, &payload);
                Ok(())
            }
        },
        Command::Checks(args) => match args.action {
            ChecksSubcommand::Run {
                repo_id,
                commit,
                signer,
                push_to,
            } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::ChecksRun {
                        repo_id,
                        commit_oid: commit,
                        signer,
                        push_to_peer: push_to,
                    },
                    push_to.is_none(),
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            ChecksSubcommand::List { repo_id, commit } => {
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::ChecksList {
                        repo_id,
                        commit_oid: commit,
                    },
                    true,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            ChecksSubcommand::Attest {
                repo_id,
                commit,
                job,
                status,
                spec_digest,
                log_digest,
                push_to,
            } => {
                let zeros = "0".repeat(64);
                let payload = call_ipc(
                    &data_dir,
                    IpcRequest::ChecksAttest {
                        repo_id,
                        commit_oid: commit,
                        job_name: job,
                        status: status.into(),
                        spec_digest_hex: spec_digest.unwrap_or_else(|| zeros.clone()),
                        log_digest_hex: log_digest.unwrap_or(zeros),
                        push_to_peer: push_to,
                    },
                    push_to.is_none(),
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
        },
    }
}

fn init_node_config(data_dir: &Path, args: &InitArgs) -> Result<NodeConfig, NodeError> {
    let config_path = NodeConfig::config_file_path(data_dir);
    let mut cfg = if args.force || !config_path.exists() {
        NodeConfig::interactive_defaults(data_dir)
    } else {
        NodeConfig::load_or_default(data_dir)?
    };
    cfg.listen_addr = args.listen.clone();
    if args.ws_listen.is_some() {
        cfg.ws_listen_addr = args.ws_listen.clone();
    }
    if args.web_listen.is_some() {
        cfg.web_listen_addr = args.web_listen.clone();
    }
    if args.relay_hub {
        cfg.enable_relay_hub = true;
    }
    if args.no_hub {
        cfg.upstream_hubs.clear();
    }
    if !args.hubs.is_empty() {
        let mut normalized = Vec::new();
        for raw in &args.hubs {
            let (clean, expected) = parse_peer_address(raw);
            let norm = normalize_hub_url(&clean);
            if norm.is_empty() {
                continue;
            }
            let entry = match expected {
                Some(actor) => format!("{actor}@{norm}"),
                None => norm,
            };
            if !normalized.contains(&entry) {
                normalized.push(entry);
            }
        }
        cfg.upstream_hubs = normalized;
    }
    if args.no_tailscale {
        cfg.tailscale.enabled = false;
    }
    if args.no_lan {
        cfg.lan_discovery.enabled = false;
    }
    if args.ci {
        cfg.ci.enabled = true;
    }
    if args.ci_allow_local {
        cfg.ci.allow_local_process = true;
    }
    cfg.save()?;
    Ok(cfg)
}

async fn call_ipc(
    data_dir: &Path,
    req: IpcRequest,
    allow_offline: bool,
) -> Result<IpcPayload, NodeError> {
    match send_request_home(data_dir, &req).await {
        Ok(IpcResponse::Ok { payload }) => Ok(*payload),
        Ok(IpcResponse::Error { code, message }) => {
            Err(NodeError::Ipc(format!("{code}: {message}")))
        }
        Err(err) if allow_offline => {
            if !data_dir.join("identity").exists() {
                return Err(err);
            }
            let cfg = NodeConfig::load_or_default(data_dir)?;
            let sock = cfg.resolved_socket_path();
            let runtime = NodeRuntime::open(cfg).await?;
            execute_ipc_request(&runtime, req, None, &sock).await
        }
        Err(err) => Err(err),
    }
}

async fn run_git_clone(data_dir: &Path, url: &str, dest: &Path) -> Result<(), NodeError> {
    let mut path_env = std::env::var_os("PATH").unwrap_or_default();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let mut paths = vec![dir.to_path_buf()];
        paths.extend(std::env::split_paths(&path_env));
        if let Ok(joined) = std::env::join_paths(paths) {
            path_env = joined;
        }
    }

    let output = tokio::process::Command::new("git")
        .arg("clone")
        .arg(url)
        .arg(dest)
        .env("PATH", path_env)
        .env(GITIVERSE_HOME_ENV, data_dir)
        .output()
        .await?;
    if !output.status.success() {
        return Err(NodeError::Sync(format!(
            "git clone failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn print_result<T: Serialize, F: FnOnce()>(json: bool, value: &T, human: F) {
    if json {
        if let Ok(s) = serde_json::to_string_pretty(value) {
            println!("{s}");
        }
    } else {
        human();
    }
}

fn print_payload(json: bool, payload: &IpcPayload) {
    if json {
        if let Ok(s) = serde_json::to_string_pretty(payload) {
            println!("{s}");
        }
        return;
    }

    match payload {
        IpcPayload::Pong => println!("pong"),
        IpcPayload::ShuttingDown => println!("Daemon shutting down"),
        IpcPayload::Status(st) => {
            println!("Actor:      {}", st.actor_id);
            println!("Listen:     {}", st.listen_addrs.join(", "));
            if let Some(web) = &st.web_listen_addr {
                println!("Web UI:     http://{web}/");
            }
            println!("Relay hub:  {}", st.relay_hub_enabled);
            println!("Peers:      {} direct", st.direct_peer_count);
            println!("Hubs:       {}", st.connected_hubs.join(", "));
            println!("Repos:      {}", st.repo_count);
            println!("Socket:     {}", st.socket_path.display());
        }
        IpcPayload::Identity(id) => {
            println!("ActorId:    {}", id.actor_id);
            println!("Alg:        {}", id.algorithm);
            println!("PublicKey:  {}", id.public_key_hex);
            println!("DataDir:    {}", id.data_dir.display());
        }
        IpcPayload::Peers(list) => {
            for p in list {
                println!(
                    "{} [{}] {:?}",
                    p.actor_id,
                    p.label.as_deref().unwrap_or("-"),
                    p.addresses
                );
            }
        }
        IpcPayload::PeerAdded(p) => println!("Added peer {}", p.actor_id),
        IpcPayload::PeerConnected { actor_id } => println!("Connected to {actor_id}"),
        IpcPayload::Repo(r) => {
            println!("{}  {} ({:?})", r.repo_id, r.name, r.visibility);
            println!("  founder:     {}", r.founder);
            println!("  maintainers: {}", r.maintainers.len());
            println!("  quorum:      {}", r.merge_policy.quorum);
            println!("  checks:      {:?}", r.merge_policy.required_checks);
        }
        IpcPayload::Repos(list) => {
            for r in list {
                println!("{}  {} ({:?})", r.repo_id, r.name, r.visibility);
            }
        }
        IpcPayload::Refs { refs, .. } => {
            for (name, oid) in refs {
                println!("{oid} {name}");
            }
        }
        IpcPayload::Pack { refs, .. } => println!("Pack built ({} refs)", refs.len()),
        IpcPayload::PushResult { accepted_refs, .. } => {
            println!("Pushed {} refs: {:?}", accepted_refs.len(), accepted_refs);
        }
        IpcPayload::TokenMinted {
            token_id_hex,
            token_cbor_hex,
        } => {
            println!("token_id: {token_id_hex}");
            println!("token:    {token_cbor_hex}");
        }
        IpcPayload::TokenVerified {
            valid,
            reason,
            capability,
            bearer,
            root_issuer,
            expires,
        } => {
            println!("valid: {valid}");
            if let Some(r) = reason {
                println!("reason: {r}");
            }
            if let Some(c) = capability {
                println!("capability: {c}");
            }
            if let Some(b) = bearer {
                println!("bearer: {b}");
            }
            if let Some(ri) = root_issuer {
                println!("root_issuer: {ri}");
            }
            if let Some(e) = expires {
                println!("expires: {e}");
            }
        }
        IpcPayload::TokenRevoked { token_id_hex } => {
            println!("Revoked token {token_id_hex}");
        }
        IpcPayload::Tokens(list) => {
            for t in list {
                println!(
                    "{}  {}  bearer={}  expires={}",
                    t.token_id_hex, t.capability, t.bearer, t.expires
                );
            }
        }
        IpcPayload::Issue(i) => {
            println!("{} [{:?}] {}", i.id, i.status, i.title);
            println!("  author: {}", i.author);
            println!("  labels: {:?}", i.labels);
            for c in &i.comments {
                println!("  comment {} ({}): {}", c.id, c.author, c.body);
            }
        }
        IpcPayload::Issues(list) => {
            for i in list {
                println!("{} [{:?}] {}", i.id, i.status, i.title);
            }
        }
        IpcPayload::Pr(p) => {
            println!("{} [{:?}] {}", p.id, p.status, p.title);
            println!("  {} <- {}", p.base_ref, p.head_commit);
            println!(
                "  reviews: {} verdicts, {} comments",
                p.all_verdicts.len(),
                p.review_comments.len()
            );
        }
        IpcPayload::Prs(list) => {
            for p in list {
                println!("{} [{:?}] {}", p.id, p.status, p.title);
            }
        }
        IpcPayload::Checks(list) => {
            for a in list {
                println!("{} [{:?}] runner={}", a.job_name, a.status, a.runner_id);
            }
        }
        IpcPayload::ChecksExecuted(list) => {
            for r in list {
                println!(
                    "{} [{:?}] exit={:?} timed_out={}",
                    r.job_name, r.status, r.exit_code, r.timed_out
                );
            }
        }
        IpcPayload::CheckAttested(a) => {
            println!(
                "Attested {} [{:?}] for {}",
                a.job_name, a.status, a.commit_oid
            );
        }
    }
}

async fn wait_for_web_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitiverse_node::DEFAULT_PUBLIC_HUB;

    #[test]
    fn init_uses_interactive_defaults_and_normalises_hubs() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = Cli::try_parse_from(["gitiverse", "init"]).unwrap();
        let Command::Init(args) = cli.command else {
            panic!("expected Init");
        };
        let cfg = init_node_config(tmp.path(), &args).unwrap();
        assert_eq!(cfg.listen_addr, DEFAULT_INTERACTIVE_LISTEN_ADDR);
        assert_eq!(cfg.upstream_hubs, vec![DEFAULT_PUBLIC_HUB.to_owned()]);
        assert!(cfg.tailscale.enabled);
        assert!(cfg.lan_discovery.enabled);
        assert!(cfg.auto_dial_discovered_peers);

        let cli_custom = Cli::try_parse_from([
            "gitiverse",
            "init",
            "--force",
            "--hub",
            "http://mesh.exadev.io",
            "--no-tailscale",
            "--no-lan",
        ])
        .unwrap();
        let Command::Init(custom_args) = cli_custom.command else {
            panic!("expected Init");
        };
        let custom_cfg = init_node_config(tmp.path(), &custom_args).unwrap();
        assert_eq!(
            custom_cfg.upstream_hubs,
            vec!["wss://mesh.exadev.io".to_owned()]
        );
        assert!(!custom_cfg.tailscale.enabled);
        assert!(!custom_cfg.lan_discovery.enabled);

        let cli_no_hub = Cli::try_parse_from(["gitiverse", "init", "--no-hub"]).unwrap();
        let Command::Init(no_hub_args) = cli_no_hub.command else {
            panic!("expected Init");
        };
        let isolated = init_node_config(tmp.path(), &no_hub_args).unwrap();
        assert!(isolated.upstream_hubs.is_empty());
        assert_eq!(isolated.web_listen_addr, None);

        let cli_web_init = Cli::try_parse_from([
            "gitiverse",
            "init",
            "--force",
            "--web-listen",
            "127.0.0.1:9420",
        ])
        .unwrap();
        let Command::Init(web_init_args) = cli_web_init.command else {
            panic!("expected Init");
        };
        let web_cfg = init_node_config(tmp.path(), &web_init_args).unwrap();
        assert_eq!(web_cfg.web_listen_addr.as_deref(), Some("127.0.0.1:9420"));

        let cli_web =
            Cli::try_parse_from(["gitiverse", "web", "--listen", "127.0.0.1:9499"]).unwrap();
        let Command::Web(web_args) = cli_web.command else {
            panic!("expected Web");
        };
        assert_eq!(web_args.listen.as_deref(), Some("127.0.0.1:9499"));
    }
}
