#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use gitiverse::handler::{
    install_handler, open_url_in_browser, resolve_handler_binary_path, uninstall_handler,
};
use gitiverse_ci::CheckStatus;
use gitiverse_cob::{IssueStatus, OpId, VerdictKind};
use gitiverse_core::{
    ActorId, CAP_CI, CAP_MAINTAIN, CAP_READ, CAP_WRITE, DEFAULT_HTTPS_LAUNCHER_BASE, InvitePayload,
    MergePolicy, RepoId, RepoVisibility,
};
use gitiverse_node::{
    DEFAULT_INTERACTIVE_LISTEN_ADDR, DEFAULT_WEB_LISTEN_ADDR, DaemonStatus, EphemeralHandle,
    EphemeralOptions, GITIVERSE_HOME_ENV, InviteCreateResult, IpcPayload, IpcRequest, IpcResponse,
    NodeConfig, NodeDaemon, NodeError, NodeEvent, NodeRuntime, PersistentIdentity,
    execute_ipc_request, normalize_hub_url, parse_peer_address, resolve_data_dir,
    send_request_home, start_web_server,
};
use serde::Serialize;

const NO_AUTOSTART_ENV: &str = "GITIVERSE_NO_AUTOSTART";

#[derive(Parser)]
#[command(
    name = "gitiverse",
    version,
    about = "Decentralised peer-to-peer Git forge built on wire-mesh",
    after_help = "Examples:\n  gitiverse share --cap write\n  gitiverse join 'https://exadev.github.io/gitiverse/open#...'\n  gitiverse daemon start --background\n  gitiverse clone gitiverse://<repo-id>"
)]
struct Cli {
    /// Override node home directory (defaults to $GITIVERSE_HOME or ~/.local/share/gitiverse).
    #[arg(long, global = true, env = "GITIVERSE_HOME", value_name = "DIR")]
    home: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Operate offline on local state without starting ephemeral network sessions.
    #[arg(long, global = true, env = "GITIVERSE_OFFLINE")]
    offline: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialise node identity, storage directories, and default config.
    Init(InitArgs),
    /// Create or share a private repository and generate a clickable magic link.
    Share(ShareArgs),
    /// Redeem a magic-link invitation and clone the repository.
    Join(JoinArgs),
    /// Clone a repository by magic link or repository ID.
    Clone(CloneArgs),
    /// Manage and revoke issued magic-link invitations.
    Invite(InviteArgs),
    /// Open a gitiverse:// or launcher magic link in the local Web UI.
    Open(OpenArgs),
    /// Register the OS-native gitiverse:// URI protocol handler.
    InstallHandler,
    /// Remove the OS-native gitiverse:// URI protocol handler.
    UninstallHandler,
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
    /// Disable the default loopback Web UI on 127.0.0.1:9420.
    #[arg(long)]
    no_web: bool,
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
struct ShareArgs {
    /// Optional repository name when creating and sharing the current Git repository.
    name: Option<String>,
    /// Share an existing local repository ID instead of detecting or creating from the current directory.
    #[arg(long, value_name = "REPO_ID")]
    repo: Option<RepoId>,
    /// Mark newly created repository as public instead of private.
    #[arg(long)]
    public: bool,
    /// Capability granted when the invite link is redeemed.
    #[arg(long, value_enum, default_value = "read")]
    cap: CapArg,
    /// Human-readable invite validity duration (for example: 30m, 12h, 7d, 86400s).
    #[arg(long, value_name = "DURATION", conflicts_with = "expires_secs")]
    expires: Option<String>,
    /// Invite validity and capability duration in seconds.
    #[arg(long, default_value_t = 86_400)]
    expires_secs: u64,
    /// Maximum number of times the invite link can be redeemed.
    #[arg(long, default_value_t = 1)]
    max_uses: u32,
    /// Further downstream invite delegations allowed per recipient (`1` for live re-sharing, `2` for offline mailbox re-sharing).
    #[arg(long, default_value_t = 0)]
    delegations: u64,
    /// Disable publishing an encrypted offline bundle to connected HubMailboxes.
    #[arg(long)]
    no_offline: bool,
    /// Override HTTPS static launcher base URL.
    #[arg(long, value_name = "URL")]
    https_base: Option<String>,
    /// Git remote name to add or reuse when sharing a working tree.
    #[arg(long, default_value = "gitiverse", value_name = "NAME")]
    remote: String,
    /// Push without adding or updating a Git remote in the local repository.
    #[arg(long)]
    no_remote: bool,
    /// Create a brand-new shared repository even if a gitiverse remote already exists.
    #[arg(long)]
    new: bool,
    /// Print full technical identifiers and all invite link formats.
    #[arg(short, long)]
    verbose: bool,
    /// Hand over sharing to a persistent background daemon immediately instead of staying live in the foreground.
    #[arg(short = 'd', long, conflicts_with = "wait")]
    detach: bool,
    /// Wait for the invite to be received even when a background daemon is already running.
    #[arg(short = 'w', long)]
    wait: bool,
    /// Fail instead of starting the background daemon automatically when --detach is passed and no daemon is running.
    #[arg(long)]
    no_autostart: bool,
}

#[derive(Args)]
struct JoinArgs {
    /// Magic link (gitiverse://invite#..., https://..., http://127.0.0.1:9420/#invite=..., or raw payload).
    link: String,
    /// Destination directory to clone into (defaults to repository name).
    dest: Option<PathBuf>,
    /// Redeem access token and sync metadata without running git clone.
    #[arg(long)]
    no_clone: bool,
    /// Fail instead of starting the background daemon automatically when no daemon is running.
    #[arg(long)]
    no_autostart: bool,
}

#[derive(Args)]
struct CloneArgs {
    /// Magic link, gitiverse://<repo-id> URL, or bare RepoId.
    target: String,
    /// Destination directory to clone into.
    dest: Option<PathBuf>,
    /// Optional peer ActorId or address hint.
    #[arg(long)]
    peer: Option<String>,
    /// Fail instead of starting the background daemon automatically when no daemon is running.
    #[arg(long)]
    no_autostart: bool,
}

#[derive(Args)]
struct InviteArgs {
    #[command(subcommand)]
    action: InviteSubcommand,
}

#[derive(Subcommand)]
enum InviteSubcommand {
    /// List issued magic-link invitations.
    List,
    /// Revoke an invitation and any tokens minted from it.
    Revoke { invite_id_hex: String },
}

#[derive(Args)]
struct OpenArgs {
    /// gitiverse:// URL or magic link to open.
    url: String,
    /// Accept and redeem an invite link directly from the command line.
    #[arg(long)]
    accept: bool,
    /// Print the resolved local Web UI or clone action instead of launching a browser.
    #[arg(long)]
    no_browser: bool,
    /// Fail instead of starting the background daemon automatically when no daemon is running.
    #[arg(long)]
    no_autostart: bool,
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
    /// Run the daemon (foreground by default, or detached with --background).
    Start {
        /// Detach and run the daemon in the background, logging to <home>/daemon.log.
        #[arg(short = 'd', long)]
        background: bool,
    },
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
    Info {
        /// Repository ID (inferred from current directory's gitiverse remote when omitted).
        repo_id: Option<RepoId>,
    },
    /// Clone a repository into a working directory via git-remote-gitiverse or a magic link.
    Clone {
        target: String,
        dest: Option<PathBuf>,
        #[arg(long)]
        peer: Option<String>,
        /// Fail instead of starting the background daemon automatically when no daemon is running.
        #[arg(long)]
        no_autostart: bool,
    },
    /// Synchronise Git refs, packs, COBs, and checks with peers or hubs.
    Sync {
        /// Repository ID (inferred from current directory's gitiverse remote when omitted).
        repo_id: Option<RepoId>,
        #[arg(long)]
        peer: Option<ActorId>,
        #[arg(long)]
        publish_mailbox: bool,
    },
    /// Change repository visibility via governance COB (`[REPO_ID] <VISIBILITY>`).
    Visibility {
        /// Target visibility (`public` or `private`), or repository ID when specifying `<REPO_ID> <VISIBILITY>`.
        #[arg(value_name = "VISIBILITY_OR_REPO")]
        first: String,
        /// Target visibility when a repository ID is specified first.
        #[arg(value_enum, value_name = "VISIBILITY")]
        visibility: Option<VisibilityArg>,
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
    /// Add a repository maintainer (`[REPO_ID] <ACTOR_ID>`).
    Add {
        /// Collaborator ActorId, or repository ID when specifying `<REPO_ID> <ACTOR_ID>`.
        #[arg(value_name = "ACTOR_OR_REPO")]
        first: String,
        /// Collaborator ActorId when a repository ID is specified first.
        #[arg(value_name = "ACTOR_ID")]
        second: Option<ActorId>,
    },
    /// Remove a repository maintainer (`[REPO_ID] <ACTOR_ID>`).
    Remove {
        /// Collaborator ActorId, or repository ID when specifying `<REPO_ID> <ACTOR_ID>`.
        #[arg(value_name = "ACTOR_OR_REPO")]
        first: String,
        /// Collaborator ActorId when a repository ID is specified first.
        #[arg(value_name = "ACTOR_ID")]
        second: Option<ActorId>,
    },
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
    let offline = cli.offline;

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
        Command::Share(args) => handle_share(&data_dir, args, json, offline).await,
        Command::Join(args) => {
            redeem_and_maybe_clone(
                &data_dir,
                args.link,
                args.dest,
                args.no_clone,
                args.no_autostart,
                json,
                offline,
            )
            .await
        }
        Command::Clone(args) => {
            handle_clone(
                &data_dir,
                args.target,
                args.dest,
                args.peer,
                args.no_autostart,
                json,
                offline,
            )
            .await
        }
        Command::Invite(args) => match args.action {
            InviteSubcommand::List => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::InviteList,
                    EphemeralMode::LocalOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            InviteSubcommand::Revoke { invite_id_hex } => {
                let repo_id = lookup_invite_repo_id(&data_dir, &invite_id_hex).await;
                let mode = match repo_id {
                    Some(id) => EphemeralMode::Networked {
                        repo_id: Some(id),
                        peer: None,
                    },
                    None => EphemeralMode::HubOnly,
                };
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::InviteRevoke { invite_id_hex },
                    mode,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
        },
        Command::Open(args) => handle_open(&data_dir, args, json, offline).await,
        Command::InstallHandler => {
            let exe = std::env::current_exe()?;
            let bin = resolve_handler_binary_path(&exe);
            let res = install_handler(&bin)?;
            print_result(json, &res, || {
                println!(
                    "Installed gitiverse:// protocol handler ({}) at {}",
                    res.platform,
                    res.target_path.display()
                );
                println!("  binary: {}", res.binary_path.display());
            });
            Ok(())
        }
        Command::UninstallHandler => {
            let res = uninstall_handler()?;
            print_result(json, &res, || {
                println!(
                    "Removed gitiverse:// protocol handler ({}) from {}",
                    res.platform,
                    res.target_path.display()
                );
            });
            Ok(())
        }
        Command::Daemon(args) => {
            match args
                .action
                .unwrap_or(DaemonSubcommand::Start { background: false })
            {
                DaemonSubcommand::Start { background: false } => {
                    std::fs::create_dir_all(&data_dir)?;
                    let _ = PersistentIdentity::load_or_generate(&data_dir)?;
                    let cfg = NodeConfig::load_or_init_interactive(&data_dir)?;
                    NodeDaemon::run_foreground(cfg).await
                }
                DaemonSubcommand::Start { background: true } => {
                    let st = spawn_background_daemon(&data_dir).await?;
                    let payload = IpcPayload::Status(st);
                    print_payload(json, &payload);
                    Ok(())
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
            }
        }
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
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PeerList,
                    EphemeralMode::LocalOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PeerSubcommand::Add {
                actor_id,
                address,
                label,
            } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PeerAdd {
                        actor_id,
                        address,
                        label,
                    },
                    EphemeralMode::LocalOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PeerSubcommand::Connect { address, peer } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PeerConnect {
                        address,
                        expected_peer: peer,
                    },
                    EphemeralMode::Networked {
                        repo_id: None,
                        peer,
                    },
                    offline,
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
                let payload = call_ipc_or_ephemeral(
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
                    EphemeralMode::LocalOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            RepoSubcommand::List => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::RepoList,
                    EphemeralMode::LocalOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            RepoSubcommand::Info { repo_id } => {
                let resolved_id = match repo_id {
                    Some(id) => id,
                    None => resolve_cwd_repo_id().await?,
                };
                handle_repo_info(&data_dir, resolved_id, json).await
            }
            RepoSubcommand::Clone {
                target,
                dest,
                peer,
                no_autostart,
            } => handle_clone(&data_dir, target, dest, peer, no_autostart, json, offline).await,
            RepoSubcommand::Sync {
                repo_id,
                peer,
                publish_mailbox,
            } => {
                let resolved_id = match repo_id {
                    Some(id) => id,
                    None => resolve_cwd_repo_id().await?,
                };
                let mode = if publish_mailbox {
                    EphemeralMode::HubOnly
                } else {
                    EphemeralMode::Networked {
                        repo_id: Some(resolved_id),
                        peer,
                    }
                };
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::RepoSync {
                        repo_id: resolved_id,
                        peer,
                        publish_mailbox,
                    },
                    mode,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            RepoSubcommand::Visibility { first, visibility } => {
                let (resolved_id, vis) = parse_visibility_args(&first, visibility).await?;
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::RepoSetVisibility {
                        repo_id: resolved_id,
                        visibility: vis.into(),
                    },
                    EphemeralMode::HubOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            RepoSubcommand::Maintainer(m) => match m.action {
                MaintainerSubcommand::Add { first, second } => {
                    let (resolved_id, actor_id) = parse_maintainer_args(&first, second).await?;
                    let payload = call_ipc_or_ephemeral(
                        &data_dir,
                        IpcRequest::RepoAddMaintainer {
                            repo_id: resolved_id,
                            maintainer: actor_id,
                        },
                        EphemeralMode::HubOnly,
                        offline,
                    )
                    .await?;
                    print_payload(json, &payload);
                    Ok(())
                }
                MaintainerSubcommand::Remove { first, second } => {
                    let (resolved_id, actor_id) = parse_maintainer_args(&first, second).await?;
                    let payload = call_ipc_or_ephemeral(
                        &data_dir,
                        IpcRequest::RepoRemoveMaintainer {
                            repo_id: resolved_id,
                            maintainer: actor_id,
                        },
                        EphemeralMode::HubOnly,
                        offline,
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
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::TokenMint {
                        repo_id,
                        bearer,
                        capability: cap.as_verb().to_owned(),
                        expires_secs,
                        delegations_remaining: delegations,
                        store_locally: store,
                    },
                    EphemeralMode::LocalOnly,
                    offline,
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
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::TokenGrant {
                        repo_id,
                        bearer,
                        capability: cap.as_verb().to_owned(),
                        expires_secs,
                        delegations_remaining: delegations,
                    },
                    EphemeralMode::Networked {
                        repo_id: Some(repo_id),
                        peer: Some(bearer),
                    },
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            TokenSubcommand::Revoke { token_id_hex } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::TokenRevoke { token_id_hex },
                    EphemeralMode::HubOnly,
                    offline,
                )
                .await?;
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
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::IssueOpen {
                        repo_id,
                        title,
                        body,
                        labels,
                    },
                    EphemeralMode::HubOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::List { repo_id } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::IssueList { repo_id },
                    EphemeralMode::LocalOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::Show { repo_id, issue_id } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::IssueShow { repo_id, issue_id },
                    EphemeralMode::LocalOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::Comment {
                repo_id,
                issue_id,
                body,
            } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::IssueComment {
                        repo_id,
                        issue_id,
                        body,
                    },
                    EphemeralMode::HubOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::Close { repo_id, issue_id } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::IssueSetState {
                        repo_id,
                        issue_id,
                        status: IssueStatus::Closed,
                    },
                    EphemeralMode::HubOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            IssueSubcommand::Reopen { repo_id, issue_id } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::IssueSetState {
                        repo_id,
                        issue_id,
                        status: IssueStatus::Open,
                    },
                    EphemeralMode::HubOnly,
                    offline,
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
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::IssueLabel {
                        repo_id,
                        issue_id,
                        add,
                        remove,
                    },
                    EphemeralMode::HubOnly,
                    offline,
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
                        let refs_payload = call_ipc_or_ephemeral(
                            &data_dir,
                            IpcRequest::RepoRefs {
                                repo_id,
                                sync_if_missing: false,
                                include_cobs: false,
                                peer: None,
                            },
                            EphemeralMode::LocalOnly,
                            offline,
                        )
                        .await?;
                        if let IpcPayload::Refs { refs, .. } = refs_payload {
                            refs.get(&base).cloned().unwrap_or_else(|| "0".repeat(40))
                        } else {
                            "0".repeat(40)
                        }
                    }
                };
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PrPropose {
                        repo_id,
                        title,
                        description,
                        base_ref: base,
                        base_commit,
                        head_commit: head,
                    },
                    EphemeralMode::HubOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::List { repo_id } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PrList { repo_id },
                    EphemeralMode::LocalOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::Show { repo_id, pr_id } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PrShow { repo_id, pr_id },
                    EphemeralMode::LocalOnly,
                    offline,
                )
                .await?;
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
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PrComment {
                        repo_id,
                        pr_id,
                        path,
                        line,
                        commit,
                        body,
                    },
                    EphemeralMode::HubOnly,
                    offline,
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
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PrReview {
                        repo_id,
                        pr_id,
                        verdict: verdict.into(),
                        commit,
                        body,
                    },
                    EphemeralMode::HubOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::Merge { repo_id, pr_id } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PrMerge { repo_id, pr_id },
                    EphemeralMode::HubOnly,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            PrSubcommand::Close { repo_id, pr_id } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::PrClose { repo_id, pr_id },
                    EphemeralMode::HubOnly,
                    offline,
                )
                .await?;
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
                let mode = if push_to.is_some() {
                    EphemeralMode::Networked {
                        repo_id: Some(repo_id),
                        peer: push_to,
                    }
                } else {
                    EphemeralMode::LocalOnly
                };
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::ChecksRun {
                        repo_id,
                        commit_oid: commit,
                        signer,
                        push_to_peer: push_to,
                    },
                    mode,
                    offline,
                )
                .await?;
                print_payload(json, &payload);
                Ok(())
            }
            ChecksSubcommand::List { repo_id, commit } => {
                let payload = call_ipc_or_ephemeral(
                    &data_dir,
                    IpcRequest::ChecksList {
                        repo_id,
                        commit_oid: commit,
                    },
                    EphemeralMode::LocalOnly,
                    offline,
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
                let mode = if push_to.is_some() {
                    EphemeralMode::Networked {
                        repo_id: Some(repo_id),
                        peer: push_to,
                    }
                } else {
                    EphemeralMode::LocalOnly
                };
                let payload = call_ipc_or_ephemeral(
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
                    mode,
                    offline,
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
    if args.no_web {
        cfg.web_listen_addr = None;
    } else if args.web_listen.is_some() {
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

fn enrich_ipc_error(err: NodeError) -> NodeError {
    match err {
        NodeError::Ipc(ref msg) if msg.contains("cannot connect to gitiverse daemon") => {
            NodeError::Ipc(format!(
                "{msg}; start it with `gitiverse daemon start --background` or `gitiverse daemon start`"
            ))
        }
        other => other,
    }
}

#[derive(Clone, Copy)]
enum EphemeralMode {
    LocalOnly,
    HubOnly,
    Networked {
        repo_id: Option<RepoId>,
        peer: Option<ActorId>,
    },
}

async fn ensure_local_runtime_config(data_dir: &Path) -> Result<NodeConfig, NodeError> {
    std::fs::create_dir_all(data_dir)?;
    let _ = PersistentIdentity::load_or_generate(data_dir)?;
    NodeConfig::load_or_init_interactive(data_dir)
}

async fn lookup_invite_repo_id(data_dir: &Path, invite_id_hex: &str) -> Option<RepoId> {
    if !data_dir.join("identity").exists() {
        return None;
    }
    let cfg = NodeConfig::load_or_default(data_dir).ok()?;
    let runtime = NodeRuntime::open(cfg).await.ok()?;
    runtime
        .invites
        .get(invite_id_hex)
        .await
        .ok()
        .flatten()
        .map(|rec| rec.repo_id)
}

async fn call_ipc_or_ephemeral(
    data_dir: &Path,
    req: IpcRequest,
    mode: EphemeralMode,
    offline: bool,
) -> Result<IpcPayload, NodeError> {
    match send_request_home(data_dir, &req).await {
        Ok(IpcResponse::Ok { payload }) => Ok(*payload),
        Ok(IpcResponse::Error { code, message }) => {
            Err(NodeError::Ipc(format!("{code}: {message}")))
        }
        Err(err) => {
            if offline {
                return match mode {
                    EphemeralMode::LocalOnly | EphemeralMode::HubOnly => {
                        if !data_dir.join("identity").exists() {
                            return Err(enrich_ipc_error(err));
                        }
                        let cfg = NodeConfig::load_or_default(data_dir)?;
                        let sock = cfg.resolved_socket_path();
                        let runtime = NodeRuntime::open(cfg).await?;
                        execute_ipc_request(&runtime, req, None, &sock).await
                    }
                    EphemeralMode::Networked { .. } => Err(NodeError::InvalidInput(
                        "cannot run networked command while --offline / GITIVERSE_OFFLINE is set"
                            .to_owned(),
                    )),
                };
            }
            match mode {
                EphemeralMode::LocalOnly => {
                    if !data_dir.join("identity").exists() {
                        return Err(enrich_ipc_error(err));
                    }
                    let cfg = NodeConfig::load_or_default(data_dir)?;
                    let sock = cfg.resolved_socket_path();
                    let runtime = NodeRuntime::open(cfg).await?;
                    execute_ipc_request(&runtime, req, None, &sock).await
                }
                EphemeralMode::HubOnly => {
                    let cfg = ensure_local_runtime_config(data_dir).await?;
                    let sock = cfg.resolved_socket_path();
                    if cfg.upstream_hubs.is_empty() {
                        let runtime = NodeRuntime::open(cfg).await?;
                        return execute_ipc_request(&runtime, req, None, &sock).await;
                    }
                    let handle =
                        NodeDaemon::start_ephemeral(cfg, EphemeralOptions::outbound_only()).await?;
                    let res = execute_ipc_request(&handle.runtime, req, None, &sock).await;
                    handle
                        .runtime
                        .wait_for_outbound_transfers(Duration::from_secs(5))
                        .await;
                    handle.shutdown().await;
                    res
                }
                EphemeralMode::Networked { repo_id, peer } => {
                    let cfg = ensure_local_runtime_config(data_dir).await?;
                    let sock = cfg.resolved_socket_path();
                    let handle =
                        NodeDaemon::start_ephemeral(cfg, EphemeralOptions::outbound_only()).await?;
                    if let Some(target_peer) = peer {
                        let _ = handle.runtime.ensure_route_for_peer(&target_peer).await;
                    } else if let Some(target_repo) = repo_id {
                        handle.runtime.dial_known_peers_for_repo(&target_repo).await;
                    }
                    let res = execute_ipc_request(&handle.runtime, req, None, &sock).await;
                    handle
                        .runtime
                        .wait_for_outbound_transfers(Duration::from_secs(5))
                        .await;
                    handle.shutdown().await;
                    res
                }
            }
        }
    }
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
                return Err(enrich_ipc_error(err));
            }
            let cfg = NodeConfig::load_or_default(data_dir)?;
            let sock = cfg.resolved_socket_path();
            let runtime = NodeRuntime::open(cfg).await?;
            execute_ipc_request(&runtime, req, None, &sock).await
        }
        Err(err) => Err(enrich_ipc_error(err)),
    }
}

fn autostart_disabled(no_autostart_flag: bool) -> bool {
    no_autostart_flag
        || std::env::var(NO_AUTOSTART_ENV).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn read_log_tail(log_path: &Path, max_lines: usize) -> String {
    let Ok(raw) = std::fs::read_to_string(log_path) else {
        return String::new();
    };
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

async fn query_daemon_status(data_dir: &Path) -> Option<DaemonStatus> {
    match send_request_home(data_dir, &IpcRequest::Status).await {
        Ok(IpcResponse::Ok { payload }) => match *payload {
            IpcPayload::Status(st) => Some(st),
            _ => None,
        },
        _ => None,
    }
}

async fn spawn_background_daemon(data_dir: &Path) -> Result<DaemonStatus, NodeError> {
    if let Some(existing) = query_daemon_status(data_dir).await {
        return Ok(existing);
    }
    std::fs::create_dir_all(data_dir)?;
    let _ = PersistentIdentity::load_or_generate(data_dir)?;
    let cfg = NodeConfig::load_or_init_interactive(data_dir)?;

    let exe = std::env::current_exe()?;
    let log_path = data_dir.join("daemon.log");
    let stdout_log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let stderr_log = stdout_log.try_clone()?;

    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--home")
        .arg(data_dir)
        .args(["daemon", "start"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_log))
        .stderr(Stdio::from(stderr_log));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|err| {
        NodeError::Ipc(format!(
            "failed to spawn background gitiverse daemon {}: {err}",
            exe.display()
        ))
    })?;

    let start_deadline = Instant::now() + Duration::from_secs(5);
    let mut ready_status: Option<DaemonStatus> = None;
    while Instant::now() < start_deadline {
        if let Some(st) = query_daemon_status(data_dir).await {
            ready_status = Some(st);
            break;
        }
        if let Some(exit_status) = child.try_wait()? {
            let tail = read_log_tail(&log_path, 12);
            let detail = if tail.is_empty() {
                String::new()
            } else {
                format!("\n{tail}")
            };
            return Err(NodeError::Ipc(format!(
                "gitiverse daemon exited early with {exit_status} (see {}){detail}",
                log_path.display()
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let mut st = ready_status.ok_or_else(|| {
        NodeError::Ipc(format!(
            "timed out waiting for background gitiverse daemon socket in {} (see {})",
            data_dir.display(),
            log_path.display()
        ))
    })?;

    if !cfg.upstream_hubs.is_empty() && st.connected_hubs.is_empty() {
        let hub_deadline = Instant::now() + Duration::from_millis(2_500);
        while Instant::now() < hub_deadline {
            tokio::time::sleep(Duration::from_millis(150)).await;
            if let Some(updated) = query_daemon_status(data_dir).await {
                let connected = !updated.connected_hubs.is_empty();
                st = updated;
                if connected {
                    break;
                }
            }
        }
    }

    Ok(st)
}

async fn ensure_daemon_for_command(
    data_dir: &Path,
    no_autostart: bool,
    json: bool,
) -> Result<(), NodeError> {
    if matches!(
        send_request_home(data_dir, &IpcRequest::Ping).await,
        Ok(IpcResponse::Ok { .. })
    ) {
        return Ok(());
    }
    if autostart_disabled(no_autostart) {
        return Err(NodeError::Ipc(format!(
            "gitiverse daemon is not running for {}; start it with `gitiverse daemon start --background` or `gitiverse daemon start`",
            data_dir.display()
        )));
    }
    let _ = spawn_background_daemon(data_dir).await?;
    if !json {
        eprintln!("Started gitiverse daemon in background (stop with `gitiverse daemon stop`)");
    }
    Ok(())
}

fn parse_duration_secs(raw: &str) -> Result<u64, NodeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NodeError::InvalidInput(
            "duration must not be empty (expected e.g. 30m, 12h, 7d, or seconds)".to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let (digits, mult): (&str, u64) = if let Some(v) = lower.strip_suffix('s') {
        (v, 1)
    } else if let Some(v) = lower.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = lower.strip_suffix('h') {
        (v, 3_600)
    } else if let Some(v) = lower.strip_suffix('d') {
        (v, 86_400)
    } else if let Some(v) = lower.strip_suffix('w') {
        (v, 604_800)
    } else {
        (lower.as_str(), 1)
    };
    let n: u64 = digits.trim().parse().map_err(|_| {
        NodeError::InvalidInput(format!(
            "invalid duration {raw:?}: expected a positive integer followed by s, m, h, d, or w (for example `24h` or `7d`)"
        ))
    })?;
    let total = n.checked_mul(mult).ok_or_else(|| {
        NodeError::InvalidInput(format!("duration {raw:?} overflows maximum seconds"))
    })?;
    if total == 0 {
        return Err(NodeError::InvalidInput(
            "duration must be greater than zero seconds".to_owned(),
        ));
    }
    Ok(total)
}

fn format_duration_human(secs: u64) -> String {
    if secs >= 604_800 && secs.is_multiple_of(604_800) {
        format!("{}w", secs / 604_800)
    } else if secs >= 86_400 && secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs >= 3_600 && secs.is_multiple_of(3_600) {
        format!("{}h", secs / 3_600)
    } else if secs >= 60 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

fn short_capability_label(capability: &str) -> &str {
    match capability {
        CAP_READ => "read-only",
        CAP_WRITE => "read & write",
        CAP_MAINTAIN => "maintainer",
        CAP_CI => "ci",
        other => other,
    }
}

fn env_path_with_exe_dir() -> std::ffi::OsString {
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
    path_env
}

async fn run_git_clone(
    data_dir: &Path,
    url: &str,
    dest: &Path,
    offline_helper: bool,
) -> Result<(), NodeError> {
    let mut cmd = tokio::process::Command::new("git");
    cmd.arg("clone")
        .arg(url)
        .arg(dest)
        .env("PATH", env_path_with_exe_dir())
        .env(GITIVERSE_HOME_ENV, data_dir);
    if offline_helper {
        cmd.env("GITIVERSE_OFFLINE", "1");
    }
    let output = cmd.output().await?;
    if !output.status.success() {
        return Err(NodeError::Sync(format!(
            "git clone failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

async fn run_git_push(
    data_dir: &Path,
    repo_root: &Path,
    url: &str,
    offline_helper: bool,
) -> Result<(), NodeError> {
    let path_env = env_path_with_exe_dir();
    let mut branches_cmd = tokio::process::Command::new("git");
    branches_cmd
        .arg("-C")
        .arg(repo_root)
        .args(["push", url, "--all"])
        .env("PATH", &path_env)
        .env(GITIVERSE_HOME_ENV, data_dir);
    if offline_helper {
        branches_cmd.env("GITIVERSE_OFFLINE", "1");
    }
    let branches_out = branches_cmd.output().await?;
    if !branches_out.status.success() {
        return Err(NodeError::Sync(format!(
            "git push --all failed: {}",
            String::from_utf8_lossy(&branches_out.stderr).trim()
        )));
    }

    let tag_list_out = tokio::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["tag", "-l"])
        .output()
        .await?;
    if tag_list_out.status.success()
        && !String::from_utf8_lossy(&tag_list_out.stdout)
            .trim()
            .is_empty()
    {
        let mut tags_cmd = tokio::process::Command::new("git");
        tags_cmd
            .arg("-C")
            .arg(repo_root)
            .args(["push", url, "--tags"])
            .env("PATH", path_env)
            .env(GITIVERSE_HOME_ENV, data_dir);
        if offline_helper {
            tags_cmd.env("GITIVERSE_OFFLINE", "1");
        }
        let tags_out = tags_cmd.output().await?;
        if !tags_out.status.success() {
            return Err(NodeError::Sync(format!(
                "git push --tags failed: {}",
                String::from_utf8_lossy(&tags_out.stderr).trim()
            )));
        }
    }
    Ok(())
}

fn sanitise_clone_dir_name(name: &str, repo_id: &RepoId) -> String {
    let filtered: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let trimmed = filtered.trim_start_matches(['.', '-']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        repo_id.to_hex()
    } else {
        trimmed.to_owned()
    }
}

fn strip_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len() && input.is_char_boundary(prefix.len()) {
        let (head, tail) = input.split_at(prefix.len());
        if head.eq_ignore_ascii_case(prefix) {
            return Some(tail);
        }
    }
    None
}

fn parse_repo_url_or_id(raw: &str) -> Option<(RepoId, Option<String>)> {
    let trimmed = raw.trim();
    if let Ok(repo_id) = trimmed
        .parse::<RepoId>()
        .or_else(|_| RepoId::from_hex(trimmed))
    {
        return Some((repo_id, None));
    }
    let rest = strip_prefix_ci(trimmed, "gitiverse://")?;
    if strip_prefix_ci(rest, "invite#").is_some() || strip_prefix_ci(rest, "invite/").is_some() {
        return None;
    }
    let clean = rest.trim_end_matches('/');
    if let Some((left, right)) = clean.split_once('/') {
        let repo_id = right
            .parse::<RepoId>()
            .or_else(|_| RepoId::from_hex(right))
            .ok()?;
        let peer_hint = (!left.is_empty()).then(|| left.to_owned());
        return Some((repo_id, peer_hint));
    }
    let repo_id = clean
        .parse::<RepoId>()
        .or_else(|_| RepoId::from_hex(clean))
        .ok()?;
    Some((repo_id, None))
}

fn resolve_open_web_url(url: &str, web_listen_addr: &str) -> Result<String, NodeError> {
    let base = format!("http://{}", web_listen_addr.trim().trim_end_matches('/'));
    if let Ok(payload) = InvitePayload::parse_any_link(url) {
        return Ok(payload.to_local_web_url(&base));
    }
    if let Some((repo_id, _)) = parse_repo_url_or_id(url) {
        return Ok(format!("{base}/#repo={repo_id}"));
    }
    Err(NodeError::InvalidInput(format!(
        "unsupported URL for `gitiverse open`: {url:?}"
    )))
}

async fn resolve_git_root(dir: Option<&Path>) -> Result<PathBuf, NodeError> {
    let mut cmd = tokio::process::Command::new("git");
    if let Some(d) = dir {
        cmd.arg("-C").arg(d);
    }
    let out = cmd.args(["rev-parse", "--show-toplevel"]).output().await?;
    if !out.status.success() {
        return Err(NodeError::InvalidInput(
            "not inside a Git repository; pass <REPO_ID> or run inside a Git working tree"
                .to_owned(),
        ));
    }
    Ok(PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
}

async fn git_remote_url(repo_root: &Path, remote_name: &str) -> Result<Option<String>, NodeError> {
    let out = tokio::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["remote", "get-url", remote_name])
        .output()
        .await?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&out.stdout).trim().to_owned()))
}

async fn detect_gitiverse_remotes(
    repo_root: &Path,
) -> Result<Vec<(String, RepoId, String)>, NodeError> {
    let out = tokio::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["remote", "-v"])
        .output()
        .await?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut found: Vec<(String, RepoId, String)> = Vec::new();
    for line in stdout.lines() {
        let Some((name, rest)) = line.split_once('\t') else {
            continue;
        };
        let url_part = if let Some(u) = rest.strip_suffix(" (fetch)") {
            u.trim()
        } else if let Some(u) = rest.strip_suffix(" (push)") {
            u.trim()
        } else {
            rest.trim()
        };
        if !url_part.to_ascii_lowercase().starts_with("gitiverse://") {
            continue;
        }
        if let Some((repo_id, _)) = parse_repo_url_or_id(url_part)
            && !found.iter().any(|(existing_name, existing_id, _)| {
                existing_name == name && *existing_id == repo_id
            })
        {
            found.push((name.to_owned(), repo_id, url_part.to_owned()));
        }
    }
    Ok(found)
}

fn select_gitiverse_remote<'a>(
    remotes: &'a [(String, RepoId, String)],
    preferred_remote: Option<&str>,
) -> Result<Option<&'a (String, RepoId, String)>, NodeError> {
    if remotes.is_empty() {
        return Ok(None);
    }
    if let Some(pref) = preferred_remote
        && let Some(matched) = remotes.iter().find(|(name, _, _)| name == pref)
    {
        return Ok(Some(matched));
    }
    if let Some(matched) = remotes.iter().find(|(name, _, _)| name == "gitiverse") {
        return Ok(Some(matched));
    }
    if let Some(matched) = remotes.iter().find(|(name, _, _)| name == "origin") {
        return Ok(Some(matched));
    }
    let distinct_ids: BTreeSet<RepoId> = remotes.iter().map(|(_, id, _)| *id).collect();
    if distinct_ids.len() == 1 {
        return Ok(remotes.first());
    }
    let names: Vec<&str> = remotes.iter().map(|(n, _, _)| n.as_str()).collect();
    Err(NodeError::InvalidInput(format!(
        "multiple gitiverse remotes found ({}); pass --remote <name> or --repo <repo-id>",
        names.join(", ")
    )))
}

async fn resolve_cwd_repo_id() -> Result<RepoId, NodeError> {
    let root = resolve_git_root(None).await?;
    let remotes = detect_gitiverse_remotes(&root).await?;
    match select_gitiverse_remote(&remotes, None)? {
        Some((_, id, _)) => Ok(*id),
        None => Err(NodeError::InvalidInput(
            "no gitiverse:// remote found in this Git repository; run `gitiverse share` first or pass <REPO_ID> explicitly".to_owned(),
        )),
    }
}

async fn parse_visibility_args(
    first: &str,
    visibility: Option<VisibilityArg>,
) -> Result<(RepoId, VisibilityArg), NodeError> {
    if let Some(vis) = visibility {
        let repo_id = first
            .parse::<RepoId>()
            .or_else(|_| RepoId::from_hex(first))?;
        return Ok((repo_id, vis));
    }
    let vis = VisibilityArg::from_str(first, true).map_err(|_| {
        NodeError::InvalidInput(format!(
            "expected visibility (`public` or `private`) or `<REPO_ID> <VISIBILITY>`, got {first:?}"
        ))
    })?;
    let repo_id = resolve_cwd_repo_id().await?;
    Ok((repo_id, vis))
}

async fn parse_maintainer_args(
    first: &str,
    second: Option<ActorId>,
) -> Result<(RepoId, ActorId), NodeError> {
    if let Some(actor_id) = second {
        let repo_id = first
            .parse::<RepoId>()
            .or_else(|_| RepoId::from_hex(first))?;
        return Ok((repo_id, actor_id));
    }
    let actor_id = first.parse::<ActorId>()?;
    let repo_id = resolve_cwd_repo_id().await?;
    Ok((repo_id, actor_id))
}

async fn current_branch_name(repo_root: &Path) -> Option<String> {
    let out = tokio::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["symbolic-ref", "--short", "HEAD"])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let branch = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!branch.is_empty()).then_some(branch)
}

async fn has_upstream(repo_root: &Path) -> bool {
    tokio::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"])
        .output()
        .await
        .is_ok_and(|o| o.status.success())
}

async fn configure_lfs_locksverify_false(repo_root: &Path, repo_hex: &str) {
    let key = format!("lfs.https://gitiverse///{repo_hex}.git/info/lfs.locksverify");
    let _ = tokio::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["config", "--local", &key, "false"])
        .output()
        .await;
}

async fn handle_repo_info(data_dir: &Path, repo_id: RepoId, json: bool) -> Result<(), NodeError> {
    let payload = call_ipc(data_dir, IpcRequest::RepoInfo { repo_id }, true).await?;
    if json {
        print_payload(true, &payload);
        return Ok(());
    }
    let IpcPayload::Repo(r) = payload else {
        print_payload(false, &payload);
        return Ok(());
    };
    let refs = match call_ipc(
        data_dir,
        IpcRequest::RepoRefs {
            repo_id,
            sync_if_missing: false,
            include_cobs: false,
            peer: None,
        },
        true,
    )
    .await
    {
        Ok(IpcPayload::Refs { refs, .. }) => refs,
        _ => Default::default(),
    };

    let bound_remote_name = match resolve_git_root(None).await {
        Ok(root) => match detect_gitiverse_remotes(&root).await {
            Ok(rems) => rems
                .into_iter()
                .find(|(_, id, _)| *id == r.repo_id)
                .map(|(n, _, _)| n),
            Err(_) => None,
        },
        Err(_) => None,
    };
    let fetch_target = bound_remote_name
        .clone()
        .unwrap_or_else(|| format!("gitiverse://{}", r.repo_id.to_hex()));

    write_stdout_line(&format!("{}  {} ({:?})", r.repo_id, r.name, r.visibility));
    write_stdout_line(&format!(
        "  remote:      gitiverse://{}",
        r.repo_id.to_hex()
    ));
    write_stdout_line(&format!("  founder:     {}", r.founder));
    write_stdout_line(&format!("  maintainers: ({})", r.maintainers.len()));
    for m in &r.maintainers {
        write_stdout_line(&format!("    - {m}"));
    }
    write_stdout_line(&format!("  quorum:      {}", r.merge_policy.quorum));
    write_stdout_line(&format!(
        "  checks:      {:?}",
        r.merge_policy.required_checks
    ));

    let mut diverged = Vec::new();
    for (name, oid) in &refs {
        if let Some(rest) = name.strip_prefix("refs/peers/")
            && let Some((_, branch)) = rest.split_once("/heads/")
        {
            let local_ref = format!("refs/heads/{branch}");
            if refs.get(&local_ref) != Some(oid) {
                diverged.push((name, oid));
            }
        }
    }
    if !diverged.is_empty() {
        write_stdout_line("  diverged peer branches:");
        for (ref_name, oid) in diverged {
            let short_oid = &oid[..oid.len().min(7)];
            write_stdout_line(&format!("    - {ref_name} ({short_oid})"));
            write_stdout_line(&format!(
                "      merge: git fetch {fetch_target} {ref_name} && git merge FETCH_HEAD"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ShareControl {
    Detach,
    Cancel,
}

struct TerminalRawGuard {
    #[cfg(unix)]
    saved_stty: Option<String>,
}

impl TerminalRawGuard {
    fn enter() -> Self {
        #[cfg(unix)]
        {
            if !std::io::stdin().is_terminal() {
                return Self { saved_stty: None };
            }
            let Ok(out) = std::process::Command::new("stty")
                .arg("-g")
                .stdin(Stdio::inherit())
                .output()
            else {
                return Self { saved_stty: None };
            };
            if !out.status.success() {
                return Self { saved_stty: None };
            }
            let saved = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if saved.is_empty() {
                return Self { saved_stty: None };
            }
            let set_raw = std::process::Command::new("stty")
                .args(["-icanon", "-echo", "min", "1", "time", "0"])
                .stdin(Stdio::inherit())
                .status();
            if set_raw.is_ok_and(|s| s.success()) {
                Self {
                    saved_stty: Some(saved),
                }
            } else {
                Self { saved_stty: None }
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }
}

impl Drop for TerminalRawGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(ref saved) = self.saved_stty {
            let _ = std::process::Command::new("stty")
                .arg(saved)
                .stdin(Stdio::inherit())
                .status();
        }
    }
}

fn spawn_share_keypress_listener() -> tokio::sync::mpsc::UnboundedReceiver<ShareControl> {
    let (ctrl_tx, ctrl_rx) = tokio::sync::mpsc::unbounded_channel::<ShareControl>();
    let _ = std::thread::Builder::new()
        .name("gitiverse-share-keys".to_owned())
        .spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 1];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => match buf[0] {
                        b'd' | b'D' => {
                            let _ = ctrl_tx.send(ShareControl::Detach);
                            break;
                        }
                        0x03 => {
                            let _ = ctrl_tx.send(ShareControl::Cancel);
                            break;
                        }
                        _ => {}
                    },
                }
            }
        });
    ctrl_rx
}

struct ShareOutputContext {
    bound_remote: Option<String>,
    remote_url: Option<String>,
    upstream_branch: Option<String>,
    reused_repo: bool,
    web_running: bool,
    verbose: bool,
    json: bool,
}

fn print_share_invite_output(res: InviteCreateResult, ctx: ShareOutputContext) {
    let ShareOutputContext {
        bound_remote,
        remote_url,
        upstream_branch,
        reused_repo,
        web_running,
        verbose,
        json,
    } = ctx;
    if json {
        #[derive(Serialize)]
        struct ShareInviteOut {
            #[serde(flatten)]
            invite: InviteCreateResult,
            #[serde(skip_serializing_if = "Option::is_none")]
            remote_name: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            remote_url: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            upstream_branch: Option<String>,
            reused_repo: bool,
        }
        #[derive(Serialize)]
        struct ShareEnvelope {
            kind: &'static str,
            data: ShareInviteOut,
        }
        let out = ShareEnvelope {
            kind: "invite_created",
            data: ShareInviteOut {
                invite: res,
                remote_name: bound_remote,
                remote_url,
                upstream_branch,
                reused_repo,
            },
        };
        if let Ok(s) = serde_json::to_string_pretty(&out) {
            write_stdout_line(&s);
        }
        let _ = std::io::stdout().flush();
        return;
    }

    let uses_label = if res.record.max_uses == 1 {
        "1 use".to_owned()
    } else {
        format!("{} uses", res.record.max_uses)
    };
    let cap_label = short_capability_label(&res.record.capability);
    let dur_label = format_duration_human(res.record.token_ttl_secs);
    let del_suffix = match res.record.delegations_remaining {
        Some(n) if n > 0 => format!(", {n} delegation(s)"),
        _ => String::new(),
    };
    let action_verb = if reused_repo {
        "Shared invite for"
    } else {
        "Shared"
    };
    write_stdout_line(&format!(
        "{action_verb} {} ({cap_label}, {uses_label}, expires in {dur_label}{del_suffix})",
        res.record.repo_id
    ));
    if let (Some(rem), Some(url)) = (&bound_remote, &remote_url) {
        let note = if let Some(branch) = &upstream_branch {
            format!("tracking {branch}")
        } else if reused_repo {
            "existing remote".to_owned()
        } else {
            "existing upstream kept".to_owned()
        };
        write_stdout_line(&format!("  remote: {rem} ({url}) [{note}]"));
    }
    write_stdout_line(&format!("  send:   {}", res.https_launcher_url));
    write_stdout_line(&format!("  or CLI: gitiverse join '{}'", res.uri));
    if verbose {
        write_stdout_line(&format!("  invite_id:      {}", res.record.invite_id_hex));
        if web_running {
            write_stdout_line(&format!("  local_web_link: {}", res.local_web_url));
        }
        write_stdout_line(&format!("  uri:            {}", res.uri));
    }
    let _ = std::io::stdout().flush();
}

async fn prepare_share_repo(
    data_dir: &Path,
    args: &ShareArgs,
    daemon_running: bool,
    offline_helper: bool,
) -> Result<(RepoId, Option<String>, Option<String>, Option<String>, bool), NodeError> {
    let mut bound_remote: Option<String> = None;
    let mut remote_url: Option<String> = None;
    let mut upstream_branch: Option<String> = None;
    let mut reused_repo = args.repo.is_some();

    let repo_id = match args.repo {
        Some(id) => id,
        None => {
            let repo_root = resolve_git_root(None).await.map_err(|_| {
                NodeError::InvalidInput(
                    "current directory is not inside a Git repository; pass --repo <repo-id> or run inside a Git working tree".to_owned(),
                )
            })?;
            let head_out = tokio::process::Command::new("git")
                .arg("-C")
                .arg(&repo_root)
                .args(["rev-parse", "--verify", "HEAD"])
                .output()
                .await?;
            if !head_out.status.success() {
                return Err(NodeError::InvalidInput(
                    "Git repository has no commits yet; commit at least once before sharing"
                        .to_owned(),
                ));
            }

            let remotes = detect_gitiverse_remotes(&repo_root).await?;
            let explicit_remote = (args.remote != "gitiverse").then_some(args.remote.as_str());
            let selected_existing = if !args.new {
                select_gitiverse_remote(&remotes, explicit_remote)?.cloned()
            } else {
                None
            };

            if let Some((rem_name, existing_id, existing_url)) = selected_existing {
                configure_lfs_locksverify_false(&repo_root, &existing_id.to_hex()).await;
                if let Err(err) =
                    run_git_push(data_dir, &repo_root, &rem_name, offline_helper).await
                {
                    let msg = err.to_string();
                    if msg.contains("non-fast-forward") || msg.contains("rejected") {
                        return Err(NodeError::Sync(format!(
                            "{msg} (run `git pull {rem_name}` first to merge updates before sharing)"
                        )));
                    }
                    return Err(err);
                }
                reused_repo = true;
                bound_remote = Some(rem_name);
                remote_url = Some(existing_url);
                existing_id
            } else {
                if !args.no_remote
                    && let Some(existing_url) = git_remote_url(&repo_root, &args.remote).await?
                {
                    return Err(NodeError::InvalidInput(format!(
                        "Git remote {:?} already points to {existing_url}; pass --remote <other-name> or --no-remote",
                        args.remote
                    )));
                }

                let name = args
                    .name
                    .clone()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        repo_root
                            .file_name()
                            .and_then(|s| s.to_str())
                            .map(str::to_owned)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_else(|| "repo".to_owned());

                let visibility = if args.public {
                    RepoVisibility::Public
                } else {
                    RepoVisibility::Private
                };
                let create_req = IpcRequest::RepoCreate {
                    name,
                    description: String::new(),
                    visibility,
                    merge_policy: MergePolicy {
                        quorum: 1,
                        required_checks: Vec::new(),
                        require_signed_refs: true,
                    },
                    maintainers: Vec::new(),
                };
                let created = if daemon_running {
                    call_ipc(data_dir, create_req, false).await?
                } else {
                    let cfg = ensure_local_runtime_config(data_dir).await?;
                    let sock = cfg.resolved_socket_path();
                    let runtime = NodeRuntime::open(cfg).await?;
                    execute_ipc_request(&runtime, create_req, None, &sock).await?
                };
                let IpcPayload::Repo(st) = created else {
                    return Err(NodeError::Ipc(
                        "unexpected response to RepoCreate".to_owned(),
                    ));
                };
                let url = format!("gitiverse://{}", st.repo_id.to_hex());

                if args.no_remote {
                    run_git_push(data_dir, &repo_root, &url, offline_helper).await?;
                } else {
                    let add_out = tokio::process::Command::new("git")
                        .arg("-C")
                        .arg(&repo_root)
                        .args(["remote", "add", &args.remote, &url])
                        .output()
                        .await?;
                    if !add_out.status.success() {
                        return Err(NodeError::Sync(format!(
                            "git remote add {} failed: {}",
                            args.remote,
                            String::from_utf8_lossy(&add_out.stderr).trim()
                        )));
                    }
                    configure_lfs_locksverify_false(&repo_root, &st.repo_id.to_hex()).await;
                    if let Err(err) =
                        run_git_push(data_dir, &repo_root, &args.remote, offline_helper).await
                    {
                        let _ = tokio::process::Command::new("git")
                            .arg("-C")
                            .arg(&repo_root)
                            .args(["remote", "remove", &args.remote])
                            .output()
                            .await;
                        return Err(err);
                    }
                    if let Some(branch) = current_branch_name(&repo_root).await
                        && !has_upstream(&repo_root).await
                    {
                        let target_ref = format!("{}/{branch}", args.remote);
                        let track_out = tokio::process::Command::new("git")
                            .arg("-C")
                            .arg(&repo_root)
                            .args(["branch", "--set-upstream-to", &target_ref, &branch])
                            .output()
                            .await;
                        if track_out.is_ok_and(|o| o.status.success()) {
                            upstream_branch = Some(branch);
                        }
                    }
                    bound_remote = Some(args.remote.clone());
                    remote_url = Some(url);
                }
                st.repo_id
            }
        }
    };

    Ok((
        repo_id,
        bound_remote,
        remote_url,
        upstream_branch,
        reused_repo,
    ))
}

async fn wait_for_daemon_invite_delivery(
    data_dir: &Path,
    invite_id_hex: &str,
    max_uses: u32,
    expires_secs: u64,
    json: bool,
) -> Result<(), NodeError> {
    let mut shutdown = ShutdownSignal::arm();
    if !json {
        eprintln!(
            "Waiting for {max_uses} recipient(s) to receive this repository from background daemon... [Ctrl+C] stop waiting"
        );
        let _ = std::io::stderr().flush();
    }
    let deadline = Instant::now() + Duration::from_secs(expires_secs);
    let mut idle_since: Option<Instant> = None;
    let mut ticker = tokio::time::interval(Duration::from_millis(250));
    loop {
        if Instant::now() >= deadline {
            if !json {
                eprintln!("Invite expired while waiting for receipt.");
            }
            return Ok(());
        }
        tokio::select! {
            _ = shutdown.wait() => {
                return Ok(());
            }
            _ = ticker.tick() => {
                let payload = call_ipc(
                    data_dir,
                    IpcRequest::InviteStatus {
                        invite_id_hex: invite_id_hex.to_owned(),
                    },
                    false,
                )
                .await?;
                let IpcPayload::InviteStatus {
                    record,
                    received_by,
                    active_outbound_transfers,
                } = payload else {
                    continue;
                };
                if record.revoked {
                    if !json {
                        eprintln!("Invite {invite_id_hex} was revoked.");
                    }
                    return Ok(());
                }
                if record.uses >= max_uses && active_outbound_transfers == 0 {
                    if received_by.len() >= max_uses as usize {
                        if !json {
                            eprintln!("Repository received by {}/{} recipient(s).", record.uses, max_uses);
                        }
                        return Ok(());
                    }
                    let started = idle_since.get_or_insert_with(Instant::now);
                    if started.elapsed() >= Duration::from_secs(5) {
                        if !json {
                            eprintln!("Repository delivered ({}/{} uses completed).", record.uses, max_uses);
                        }
                        return Ok(());
                    }
                } else {
                    idle_since = None;
                }
            }
        }
    }
}

async fn wait_for_live_share_completion(
    ephemeral: &EphemeralHandle,
    repo_id: RepoId,
    invite_id_hex: &str,
    initial_uses: u32,
    max_uses: u32,
    expires_secs: u64,
    json: bool,
) -> Result<bool, NodeError> {
    let mut shutdown = ShutdownSignal::arm();
    let mut events_rx = ephemeral.runtime.subscribe_events();
    let _raw_guard = TerminalRawGuard::enter();
    let mut ctrl_rx = spawn_share_keypress_listener();

    if !json {
        if std::io::stdin().is_terminal() {
            eprintln!(
                "Waiting for {max_uses} recipient(s) to receive this repository... [d] move to background daemon  [Ctrl+C] cancel"
            );
        } else {
            eprintln!(
                "Waiting for {max_uses} recipient(s) to receive this repository... [Ctrl+C] cancel"
            );
        }
        let _ = std::io::stderr().flush();
    }

    let mut redeemed_uses = initial_uses;
    let mut pending_peers: HashMap<ActorId, Instant> = HashMap::new();
    let mut pack_activity_at: HashMap<ActorId, Instant> = HashMap::new();
    let mut acked_peers: HashSet<ActorId> = HashSet::new();
    let mut ctrl_closed = false;
    let deadline = Instant::now() + Duration::from_secs(expires_secs);
    let mut ticker = tokio::time::interval(Duration::from_millis(250));

    loop {
        if redeemed_uses >= max_uses
            && pending_peers.is_empty()
            && acked_peers.len() >= max_uses as usize
            && ephemeral.runtime.active_outbound_transfers() == 0
        {
            ephemeral
                .runtime
                .wait_for_outbound_transfers(Duration::from_secs(5))
                .await;
            if !json {
                eprintln!(
                    "Repository received by {redeemed_uses}/{max_uses} recipient(s); stopping share."
                );
            }
            return Ok(false);
        }
        if Instant::now() >= deadline {
            if !json {
                eprintln!(
                    "Invite expired after {}; stopping share.",
                    format_duration_human(expires_secs)
                );
            }
            return Ok(false);
        }

        tokio::select! {
            ctrl = ctrl_rx.recv(), if !ctrl_closed => {
                match ctrl {
                    Some(ShareControl::Detach) => return Ok(true),
                    Some(ShareControl::Cancel) => {
                        if !json {
                            eprintln!("Share cancelled.");
                        }
                        return Ok(false);
                    }
                    None => {
                        ctrl_closed = true;
                    }
                }
            }
            _ = shutdown.wait() => {
                if !json {
                    eprintln!("Share cancelled.");
                }
                return Ok(false);
            }
            ev = events_rx.recv() => {
                if let Ok(event) = ev {
                    match event {
                        NodeEvent::InviteRedeemed {
                            repo_id: ev_repo,
                            invite_id_hex: ev_invite,
                            peer,
                            uses,
                            ..
                        } if ev_repo == repo_id && ev_invite == invite_id_hex => {
                            redeemed_uses = redeemed_uses.max(uses);
                            if !acked_peers.contains(&peer) {
                                pending_peers.entry(peer).or_insert_with(Instant::now);
                            }
                            if !json {
                                eprintln!("Peer {peer} connected ({redeemed_uses}/{max_uses}); syncing repository...");
                            }
                        }
                        NodeEvent::PackSent { repo_id: ev_repo, peer }
                            if ev_repo == repo_id =>
                        {
                            pack_activity_at.insert(peer, Instant::now());
                        }
                        NodeEvent::CobSynced { repo_id: ev_repo, peer: Some(peer), .. }
                        | NodeEvent::ChecksListed { repo_id: ev_repo, peer: Some(peer), .. }
                            if ev_repo == repo_id =>
                        {
                            pack_activity_at.insert(peer, Instant::now());
                        }
                        NodeEvent::SyncAck {
                            repo_id: ev_repo,
                            invite_id_hex: ev_invite,
                            peer: Some(peer),
                        } if ev_repo == repo_id
                            && (ev_invite.as_deref() == Some(invite_id_hex)
                                || (ev_invite.is_none() && pending_peers.contains_key(&peer))) =>
                        {
                            pending_peers.remove(&peer);
                            acked_peers.insert(peer);
                        }
                        _ => {}
                    }
                }
            }
            _ = ticker.tick() => {
                if let Ok(Some(rec)) = ephemeral.runtime.invites.get(invite_id_hex).await {
                    redeemed_uses = redeemed_uses.max(rec.uses);
                    if rec.revoked {
                        if !json {
                            eprintln!("Invite {invite_id_hex} was revoked; stopping share.");
                        }
                        return Ok(false);
                    }
                    for redeemer in rec.redeemed_by {
                        if !acked_peers.contains(&redeemer) {
                            pending_peers.entry(redeemer).or_insert_with(Instant::now);
                        }
                    }
                }
                for peer in ephemeral.runtime.invite_received_by(invite_id_hex) {
                    pending_peers.remove(&peer);
                    acked_peers.insert(peer);
                }
                if ephemeral.runtime.active_outbound_transfers() == 0 {
                    let completed_legacy: Vec<ActorId> = pending_peers
                        .iter()
                        .filter_map(|(peer, redeemed_at)| {
                            let settled_pack = pack_activity_at
                                .get(peer)
                                .is_some_and(|t| t.elapsed() >= Duration::from_secs(3));
                            let fallback_idle = redeemed_at.elapsed() >= Duration::from_secs(15);
                            (settled_pack || fallback_idle).then_some(*peer)
                        })
                        .collect();
                    for peer in completed_legacy {
                        pending_peers.remove(&peer);
                        acked_peers.insert(peer);
                    }
                }
            }
        }
    }
}

async fn spawn_daemon_with_addr_retry(data_dir: &Path) -> Result<DaemonStatus, NodeError> {
    match spawn_background_daemon(data_dir).await {
        Ok(st) => Ok(st),
        Err(err) => {
            let msg = err.to_string().to_ascii_lowercase();
            if msg.contains("address already in use") || msg.contains("exited early") {
                tokio::time::sleep(Duration::from_millis(150)).await;
                spawn_background_daemon(data_dir).await
            } else {
                Err(err)
            }
        }
    }
}

async fn handle_share(
    data_dir: &Path,
    args: ShareArgs,
    json: bool,
    offline: bool,
) -> Result<(), NodeError> {
    let expires_secs = match args.expires.as_deref() {
        Some(raw) => parse_duration_secs(raw)?,
        None => args.expires_secs,
    };
    if offline && args.detach {
        return Err(NodeError::InvalidInput(
            "cannot combine --detach with --offline / GITIVERSE_OFFLINE".to_owned(),
        ));
    }

    let mut daemon_status = query_daemon_status(data_dir).await;
    if daemon_status.is_none() && args.detach {
        ensure_daemon_for_command(data_dir, args.no_autostart, json).await?;
        daemon_status = query_daemon_status(data_dir).await;
    }

    if let Some(status) = daemon_status {
        let (repo_id, bound_remote, remote_url, upstream_branch, reused_repo) =
            prepare_share_repo(data_dir, &args, true, false).await?;
        let payload = call_ipc(
            data_dir,
            IpcRequest::InviteCreate {
                repo_id,
                capability: args.cap.as_verb().to_owned(),
                expires_secs,
                max_uses: args.max_uses,
                delegations_remaining: Some(args.delegations),
                offline_mailbox: !args.no_offline,
                https_launcher_base: args.https_base,
            },
            false,
        )
        .await?;
        let IpcPayload::InviteCreated(res) = payload else {
            return Err(NodeError::Ipc(
                "unexpected daemon response to InviteCreate".to_owned(),
            ));
        };
        let invite_id_hex = res.record.invite_id_hex.clone();
        print_share_invite_output(
            res,
            ShareOutputContext {
                bound_remote,
                remote_url,
                upstream_branch,
                reused_repo,
                web_running: status.web_listen_addr.is_some(),
                verbose: args.verbose,
                json,
            },
        );
        if args.wait {
            wait_for_daemon_invite_delivery(
                data_dir,
                &invite_id_hex,
                args.max_uses,
                expires_secs,
                json,
            )
            .await?;
        }
        return Ok(());
    }

    let (repo_id, bound_remote, remote_url, upstream_branch, reused_repo) =
        prepare_share_repo(data_dir, &args, false, true).await?;
    let cfg = ensure_local_runtime_config(data_dir).await?;

    if offline {
        let runtime = NodeRuntime::open(cfg).await?;
        let res = runtime
            .create_invite(
                repo_id,
                args.cap.as_verb(),
                expires_secs,
                args.max_uses,
                Some(args.delegations),
                false,
                args.https_base.as_deref(),
            )
            .await?;
        print_share_invite_output(
            res,
            ShareOutputContext {
                bound_remote,
                remote_url,
                upstream_branch,
                reused_repo,
                web_running: false,
                verbose: args.verbose,
                json,
            },
        );
        if !json {
            eprintln!("Offline mode: invite created locally without starting a live share host.");
        }
        return Ok(());
    }

    let ephemeral = NodeDaemon::start_ephemeral(cfg, EphemeralOptions::share_host()).await?;
    let res = match ephemeral
        .runtime
        .create_invite(
            repo_id,
            args.cap.as_verb(),
            expires_secs,
            args.max_uses,
            Some(args.delegations),
            !args.no_offline,
            args.https_base.as_deref(),
        )
        .await
    {
        Ok(res) => res,
        Err(err) => {
            ephemeral.shutdown().await;
            return Err(err);
        }
    };
    let invite_id_hex = res.record.invite_id_hex.clone();
    let initial_uses = res.record.uses;
    print_share_invite_output(
        res,
        ShareOutputContext {
            bound_remote,
            remote_url,
            upstream_branch,
            reused_repo,
            web_running: false,
            verbose: args.verbose,
            json,
        },
    );

    let hand_over = wait_for_live_share_completion(
        &ephemeral,
        repo_id,
        &invite_id_hex,
        initial_uses,
        args.max_uses,
        expires_secs,
        json,
    )
    .await?;

    ephemeral
        .runtime
        .wait_for_outbound_transfers(Duration::from_secs(5))
        .await;
    ephemeral.shutdown().await;

    if hand_over {
        if !json {
            eprintln!("Handing share session over to background daemon...");
        }
        let _ = spawn_daemon_with_addr_retry(data_dir).await?;
        if !json {
            eprintln!(
                "Moved share session to background daemon (stop with `gitiverse daemon stop`)"
            );
        }
    }
    Ok(())
}

async fn redeem_and_maybe_clone(
    data_dir: &Path,
    link: String,
    dest: Option<PathBuf>,
    no_clone: bool,
    _no_autostart: bool,
    json: bool,
    offline: bool,
) -> Result<(), NodeError> {
    let daemon_running = query_daemon_status(data_dir).await.is_some();
    let payload = if daemon_running {
        call_ipc(data_dir, IpcRequest::InviteRedeem { link }, false).await?
    } else {
        call_ipc_or_ephemeral(
            data_dir,
            IpcRequest::InviteRedeem { link },
            EphemeralMode::Networked {
                repo_id: None,
                peer: None,
            },
            offline,
        )
        .await?
    };
    let IpcPayload::InviteRedeemed(res) = payload else {
        return Err(NodeError::Ipc(
            "unexpected daemon response to InviteRedeem".to_owned(),
        ));
    };

    let dest_dir = if no_clone {
        None
    } else {
        let dir = dest.unwrap_or_else(|| {
            PathBuf::from(sanitise_clone_dir_name(&res.repo.name, &res.repo.repo_id))
        });
        let remote_url = format!("gitiverse://{}", res.repo.repo_id.to_hex());
        run_git_clone(data_dir, &remote_url, &dir, !daemon_running).await?;
        configure_lfs_locksverify_false(&dir, &res.repo.repo_id.to_hex()).await;
        Some(dir)
    };

    #[derive(Serialize)]
    struct JoinOut {
        repo_id: RepoId,
        repo_name: String,
        capability: String,
        peer_actor: ActorId,
        redeemed_via: String,
        dest: Option<PathBuf>,
    }
    let out = JoinOut {
        repo_id: res.repo.repo_id,
        repo_name: res.repo.name,
        capability: res.capability,
        peer_actor: res.peer_actor,
        redeemed_via: res.redeemed_via,
        dest: dest_dir,
    };
    print_result(json, &out, || {
        write_stdout_line(&format!(
            "Joined repository {} ({}) via {}",
            out.repo_name, out.repo_id, out.redeemed_via
        ));
        write_stdout_line(&format!("  peer:       {}", out.peer_actor));
        write_stdout_line(&format!("  capability: {}", out.capability));
        if let Some(d) = &out.dest {
            write_stdout_line(&format!("  cloned_to:  {}", d.display()));
            let next_cmd = if out.capability == CAP_READ {
                "git pull"
            } else {
                "git pull / git push"
            };
            write_stdout_line(&format!("  next:       cd {} && {next_cmd}", d.display()));
        } else {
            write_stdout_line(&format!(
                "  clone:      git clone gitiverse://{}",
                out.repo_id.to_hex()
            ));
        }
    });
    Ok(())
}

async fn handle_clone(
    data_dir: &Path,
    target: String,
    dest: Option<PathBuf>,
    peer: Option<String>,
    no_autostart: bool,
    json: bool,
    offline: bool,
) -> Result<(), NodeError> {
    if let Some((repo_id, url_peer)) = parse_repo_url_or_id(&target) {
        let daemon_running = query_daemon_status(data_dir).await.is_some();
        let effective_peer = peer.or(url_peer);
        let mut target_actor: Option<ActorId> = None;

        if daemon_running {
            if let Some(ref peer_spec) = effective_peer {
                if let Ok(actor) = peer_spec.parse::<ActorId>() {
                    target_actor = Some(actor);
                    let _ = call_ipc(
                        data_dir,
                        IpcRequest::RepoSync {
                            repo_id,
                            peer: Some(actor),
                            publish_mailbox: false,
                        },
                        false,
                    )
                    .await?;
                } else if let Some((actor_hex, addr)) = peer_spec.split_once('@')
                    && let Ok(actor) = actor_hex.parse::<ActorId>()
                {
                    target_actor = Some(actor);
                    let _ = call_ipc(
                        data_dir,
                        IpcRequest::PeerConnect {
                            address: addr.to_owned(),
                            expected_peer: Some(actor),
                        },
                        false,
                    )
                    .await?;
                    let _ = call_ipc(
                        data_dir,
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
                        data_dir,
                        IpcRequest::PeerConnect {
                            address: peer_spec.clone(),
                            expected_peer: None,
                        },
                        false,
                    )
                    .await?;
                    let _ = call_ipc(
                        data_dir,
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
                    data_dir,
                    IpcRequest::RepoSync {
                        repo_id,
                        peer: None,
                        publish_mailbox: false,
                    },
                    true,
                )
                .await;
            }
        } else if offline {
            if let Some(ref peer_spec) = effective_peer {
                if let Ok(actor) = peer_spec.parse::<ActorId>() {
                    target_actor = Some(actor);
                } else if let Some((actor_hex, _)) = peer_spec.split_once('@')
                    && let Ok(actor) = actor_hex.parse::<ActorId>()
                {
                    target_actor = Some(actor);
                }
            }
        } else {
            let cfg = ensure_local_runtime_config(data_dir).await?;
            let sock = cfg.resolved_socket_path();
            let handle =
                NodeDaemon::start_ephemeral(cfg, EphemeralOptions::outbound_only()).await?;
            let sync_res: Result<(), NodeError> = async {
                if let Some(ref peer_spec) = effective_peer {
                    if let Ok(actor) = peer_spec.parse::<ActorId>() {
                        target_actor = Some(actor);
                        let _ = handle.runtime.ensure_route_for_peer(&actor).await;
                        let _ = execute_ipc_request(
                            &handle.runtime,
                            IpcRequest::RepoSync {
                                repo_id,
                                peer: Some(actor),
                                publish_mailbox: false,
                            },
                            None,
                            &sock,
                        )
                        .await?;
                    } else if let Some((actor_hex, addr)) = peer_spec.split_once('@')
                        && let Ok(actor) = actor_hex.parse::<ActorId>()
                    {
                        target_actor = Some(actor);
                        let _ = execute_ipc_request(
                            &handle.runtime,
                            IpcRequest::PeerConnect {
                                address: addr.to_owned(),
                                expected_peer: Some(actor),
                            },
                            None,
                            &sock,
                        )
                        .await?;
                        let _ = execute_ipc_request(
                            &handle.runtime,
                            IpcRequest::RepoSync {
                                repo_id,
                                peer: Some(actor),
                                publish_mailbox: false,
                            },
                            None,
                            &sock,
                        )
                        .await?;
                    } else {
                        let conn_payload = execute_ipc_request(
                            &handle.runtime,
                            IpcRequest::PeerConnect {
                                address: peer_spec.clone(),
                                expected_peer: None,
                            },
                            None,
                            &sock,
                        )
                        .await?;
                        let connected_actor = match conn_payload {
                            IpcPayload::PeerConnected { actor_id } => Some(actor_id),
                            _ => None,
                        };
                        let _ = execute_ipc_request(
                            &handle.runtime,
                            IpcRequest::RepoSync {
                                repo_id,
                                peer: connected_actor,
                                publish_mailbox: false,
                            },
                            None,
                            &sock,
                        )
                        .await?;
                    }
                } else {
                    handle.runtime.dial_known_peers_for_repo(&repo_id).await;
                    let _ = execute_ipc_request(
                        &handle.runtime,
                        IpcRequest::RepoSync {
                            repo_id,
                            peer: None,
                            publish_mailbox: false,
                        },
                        None,
                        &sock,
                    )
                    .await;
                }
                Ok(())
            }
            .await;
            handle
                .runtime
                .wait_for_outbound_transfers(Duration::from_secs(5))
                .await;
            handle.shutdown().await;
            sync_res?;
        }

        let dest_dir = dest.unwrap_or_else(|| PathBuf::from(repo_id.to_hex()));
        let remote_url = match target_actor {
            Some(actor) => format!("gitiverse://{}/{}", actor.to_hex(), repo_id.to_hex()),
            None => format!("gitiverse://{}", repo_id.to_hex()),
        };
        run_git_clone(data_dir, &remote_url, &dest_dir, !daemon_running).await?;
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
        return Ok(());
    }

    if InvitePayload::parse_any_link(&target).is_ok() {
        return redeem_and_maybe_clone(data_dir, target, dest, false, no_autostart, json, offline)
            .await;
    }

    Err(NodeError::InvalidInput(format!(
        "unrecognised clone target {target:?}: expected a magic invite link, gitiverse://<repo-id>, or gitiverse:<hex>"
    )))
}

async fn handle_open(
    data_dir: &Path,
    args: OpenArgs,
    json: bool,
    offline: bool,
) -> Result<(), NodeError> {
    let web_addr = query_daemon_status(data_dir)
        .await
        .and_then(|st| st.web_listen_addr);

    if let Ok(payload) = InvitePayload::parse_any_link(&args.url) {
        if args.accept {
            let redeemed = call_ipc_or_ephemeral(
                data_dir,
                IpcRequest::InviteRedeem {
                    link: args.url.clone(),
                },
                EphemeralMode::Networked {
                    repo_id: None,
                    peer: None,
                },
                offline,
            )
            .await?;
            if !args.no_browser
                && let Some(ref addr) = web_addr
                && let IpcPayload::InviteRedeemed(ref res) = redeemed
            {
                let target_url = format!(
                    "http://{}/#repo={}",
                    addr.trim_end_matches('/'),
                    res.repo.repo_id
                );
                open_url_in_browser(&target_url)?;
            }
            print_payload(json, &redeemed);
            return Ok(());
        }

        let target_url = match web_addr.as_deref() {
            Some(addr) => Some(resolve_open_web_url(&args.url, addr)?),
            None => Some(payload.to_https_launcher_url(DEFAULT_HTTPS_LAUNCHER_BASE)),
        };
        if !args.no_browser
            && let Some(ref url) = target_url
        {
            open_url_in_browser(url)?;
        }

        #[derive(Serialize)]
        struct OpenInviteOut {
            kind: &'static str,
            invite_id_hex: String,
            repo_id: RepoId,
            repo_name: Option<String>,
            peer_actor: ActorId,
            capability: Option<String>,
            web_ui_url: Option<String>,
            uri: String,
        }
        let out = OpenInviteOut {
            kind: "invite",
            invite_id_hex: payload.invite_id_hex(),
            repo_id: payload.repo_id,
            repo_name: payload.repo_name.clone(),
            peer_actor: payload.peer_actor,
            capability: payload.capability.clone(),
            web_ui_url: target_url.clone(),
            uri: payload.to_uri(),
        };
        print_result(json, &out, || {
            println!(
                "Invite {} for repository {}",
                out.invite_id_hex, out.repo_id
            );
            if let Some(ref name) = out.repo_name {
                println!("  name:       {name}");
            }
            println!("  peer:       {}", out.peer_actor);
            if let Some(ref cap) = out.capability {
                println!("  capability: {cap}");
            }
            if let Some(ref url) = out.web_ui_url {
                if args.no_browser {
                    println!("  web_ui:     {url}");
                } else if web_addr.is_some() {
                    println!("Opened local Web UI confirmation prompt at {url}");
                } else {
                    println!("Opened zero-trust viewer at {url}");
                }
            } else {
                println!("Start `gitiverse daemon` (Web UI) or run:");
                println!("  gitiverse join '{}'", out.uri);
            }
        });
        return Ok(());
    }

    if let Some((repo_id, url_peer)) = parse_repo_url_or_id(&args.url) {
        if args.accept {
            let parsed_peer = url_peer.as_deref().and_then(|s| s.parse::<ActorId>().ok());
            let _ = call_ipc_or_ephemeral(
                data_dir,
                IpcRequest::RepoSync {
                    repo_id,
                    peer: parsed_peer,
                    publish_mailbox: false,
                },
                EphemeralMode::Networked {
                    repo_id: Some(repo_id),
                    peer: parsed_peer,
                },
                offline,
            )
            .await?;
        }
        let target_url = web_addr
            .as_deref()
            .map(|addr| resolve_open_web_url(&args.url, addr))
            .transpose()?;
        if !args.no_browser
            && let Some(ref url) = target_url
        {
            open_url_in_browser(url)?;
        }

        #[derive(Serialize)]
        struct OpenRepoOut {
            kind: &'static str,
            repo_id: RepoId,
            web_ui_url: Option<String>,
        }
        let out = OpenRepoOut {
            kind: "repo",
            repo_id,
            web_ui_url: target_url,
        };
        print_result(json, &out, || {
            if let Some(ref url) = out.web_ui_url {
                if args.no_browser {
                    println!("Web UI URL: {url}");
                } else {
                    println!("Opened repository {} at {url}", out.repo_id);
                }
            } else {
                println!("Repository {}", out.repo_id);
                println!("  clone: git clone gitiverse://{}", out.repo_id.to_hex());
            }
        });
        return Ok(());
    }

    Err(NodeError::InvalidInput(format!(
        "unsupported URL for `gitiverse open`: {:?}",
        args.url
    )))
}

fn write_line_to<W: Write>(writer: &mut W, line: &str) -> std::io::Result<()> {
    match writeln!(writer, "{line}") {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}

fn write_stdout_line(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = write_line_to(&mut out, line);
}

fn print_result<T: Serialize, F: FnOnce()>(json: bool, value: &T, human: F) {
    if json {
        if let Ok(s) = serde_json::to_string_pretty(value) {
            write_stdout_line(&s);
        }
    } else {
        human();
    }
}

fn print_payload(json: bool, payload: &IpcPayload) {
    if json {
        if let Ok(s) = serde_json::to_string_pretty(payload) {
            write_stdout_line(&s);
        }
        return;
    }

    match payload {
        IpcPayload::Pong => write_stdout_line("pong"),
        IpcPayload::ShuttingDown => write_stdout_line("Daemon shutting down"),
        IpcPayload::Status(st) => {
            write_stdout_line(&format!("Actor:      {}", st.actor_id));
            write_stdout_line(&format!("Listen:     {}", st.listen_addrs.join(", ")));
            if let Some(web) = &st.web_listen_addr {
                write_stdout_line(&format!("Web UI:     http://{web}/"));
            }
            write_stdout_line(&format!("Relay hub:  {}", st.relay_hub_enabled));
            write_stdout_line(&format!("Peers:      {} direct", st.direct_peer_count));
            write_stdout_line(&format!("Hubs:       {}", st.connected_hubs.join(", ")));
            write_stdout_line(&format!("Repos:      {}", st.repo_count));
            write_stdout_line(&format!("Socket:     {}", st.socket_path.display()));
        }
        IpcPayload::Identity(id) => {
            write_stdout_line(&format!("ActorId:    {}", id.actor_id));
            write_stdout_line(&format!("Alg:        {}", id.algorithm));
            write_stdout_line(&format!("PublicKey:  {}", id.public_key_hex));
            write_stdout_line(&format!("DataDir:    {}", id.data_dir.display()));
        }
        IpcPayload::Peers(list) => {
            for p in list {
                write_stdout_line(&format!(
                    "{} [{}] {:?}",
                    p.actor_id,
                    p.label.as_deref().unwrap_or("-"),
                    p.addresses
                ));
            }
        }
        IpcPayload::PeerAdded(p) => write_stdout_line(&format!("Added peer {}", p.actor_id)),
        IpcPayload::PeerConnected { actor_id } => {
            write_stdout_line(&format!("Connected to {actor_id}"))
        }
        IpcPayload::Repo(r) => {
            write_stdout_line(&format!("{}  {} ({:?})", r.repo_id, r.name, r.visibility));
            write_stdout_line(&format!("  founder:     {}", r.founder));
            write_stdout_line(&format!("  maintainers: ({})", r.maintainers.len()));
            for m in &r.maintainers {
                write_stdout_line(&format!("    - {m}"));
            }
            write_stdout_line(&format!("  quorum:      {}", r.merge_policy.quorum));
            write_stdout_line(&format!(
                "  checks:      {:?}",
                r.merge_policy.required_checks
            ));
        }
        IpcPayload::Repos(list) => {
            for r in list {
                write_stdout_line(&format!("{}  {} ({:?})", r.repo_id, r.name, r.visibility));
            }
        }
        IpcPayload::Refs { refs, .. } => {
            for (name, oid) in refs {
                write_stdout_line(&format!("{oid} {name}"));
            }
        }
        IpcPayload::Pack { refs, .. } => {
            write_stdout_line(&format!("Pack built ({} refs)", refs.len()))
        }
        IpcPayload::PushResult { accepted_refs, .. } => {
            write_stdout_line(&format!(
                "Pushed {} refs: {:?}",
                accepted_refs.len(),
                accepted_refs
            ));
        }
        IpcPayload::TokenMinted {
            token_id_hex,
            token_cbor_hex,
        } => {
            write_stdout_line(&format!("token_id: {token_id_hex}"));
            write_stdout_line(&format!("token:    {token_cbor_hex}"));
        }
        IpcPayload::TokenVerified {
            valid,
            reason,
            capability,
            bearer,
            root_issuer,
            expires,
        } => {
            write_stdout_line(&format!("valid: {valid}"));
            if let Some(r) = reason {
                write_stdout_line(&format!("reason: {r}"));
            }
            if let Some(c) = capability {
                write_stdout_line(&format!("capability: {c}"));
            }
            if let Some(b) = bearer {
                write_stdout_line(&format!("bearer: {b}"));
            }
            if let Some(ri) = root_issuer {
                write_stdout_line(&format!("root_issuer: {ri}"));
            }
            if let Some(e) = expires {
                write_stdout_line(&format!("expires: {e}"));
            }
        }
        IpcPayload::TokenRevoked { token_id_hex } => {
            write_stdout_line(&format!("Revoked token {token_id_hex}"));
        }
        IpcPayload::Tokens(list) => {
            for t in list {
                write_stdout_line(&format!(
                    "{}  {}  bearer={}  expires={}",
                    t.token_id_hex, t.capability, t.bearer, t.expires
                ));
            }
        }
        IpcPayload::InviteCreated(res) => {
            write_stdout_line(&format!("Created magic link for {}", res.record.repo_id));
            write_stdout_line(&format!("  invite_id:      {}", res.record.invite_id_hex));
            write_stdout_line(&format!("  capability:     {}", res.record.capability));
            write_stdout_line(&format!("  max_uses:       {}", res.record.max_uses));
            write_stdout_line(&format!("  https_link:     {}", res.https_launcher_url));
            write_stdout_line(&format!("  uri:            {}", res.uri));
            write_stdout_line(&format!("  local_web_link: {}", res.local_web_url));
            write_stdout_line(&format!("  cli_command:    gitiverse join '{}'", res.uri));
        }
        IpcPayload::Invites(list) => {
            if list.is_empty() {
                write_stdout_line("No invitations issued");
            } else {
                for inv in list {
                    write_stdout_line(&format!(
                        "{}  repo={}  cap={}  uses={}/{}  revoked={}",
                        inv.invite_id_hex,
                        inv.repo_id,
                        inv.capability,
                        inv.uses,
                        inv.max_uses,
                        inv.revoked
                    ));
                }
            }
        }
        IpcPayload::InviteStatus {
            record,
            received_by,
            active_outbound_transfers,
        } => {
            write_stdout_line(&format!(
                "{}  repo={}  uses={}/{}  received={}  active_transfers={}  revoked={}",
                record.invite_id_hex,
                record.repo_id,
                record.uses,
                record.max_uses,
                received_by.len(),
                active_outbound_transfers,
                record.revoked
            ));
        }
        IpcPayload::InviteRevoked(rec) => {
            write_stdout_line(&format!(
                "Revoked invite {} (repo={})",
                rec.invite_id_hex, rec.repo_id
            ));
        }
        IpcPayload::InviteRedeemed(res) => {
            write_stdout_line(&format!(
                "Joined {} ({}) from {} via {} [capability: {}]",
                res.repo.name, res.repo.repo_id, res.peer_actor, res.redeemed_via, res.capability
            ));
        }
        IpcPayload::Issue(i) => {
            write_stdout_line(&format!("{} [{:?}] {}", i.id, i.status, i.title));
            write_stdout_line(&format!("  author: {}", i.author));
            write_stdout_line(&format!("  labels: {:?}", i.labels));
            for c in &i.comments {
                write_stdout_line(&format!("  comment {} ({}): {}", c.id, c.author, c.body));
            }
        }
        IpcPayload::Issues(list) => {
            for i in list {
                write_stdout_line(&format!("{} [{:?}] {}", i.id, i.status, i.title));
            }
        }
        IpcPayload::Pr(p) => {
            write_stdout_line(&format!("{} [{:?}] {}", p.id, p.status, p.title));
            write_stdout_line(&format!("  {} <- {}", p.base_ref, p.head_commit));
            write_stdout_line(&format!(
                "  reviews: {} verdicts, {} comments",
                p.all_verdicts.len(),
                p.review_comments.len()
            ));
        }
        IpcPayload::Prs(list) => {
            for p in list {
                write_stdout_line(&format!("{} [{:?}] {}", p.id, p.status, p.title));
            }
        }
        IpcPayload::Checks(list) => {
            for a in list {
                write_stdout_line(&format!(
                    "{} [{:?}] runner={}",
                    a.job_name, a.status, a.runner_id
                ));
            }
        }
        IpcPayload::ChecksExecuted(list) => {
            for r in list {
                write_stdout_line(&format!(
                    "{} [{:?}] exit={:?} timed_out={}",
                    r.job_name, r.status, r.exit_code, r.timed_out
                ));
            }
        }
        IpcPayload::CheckAttested(a) => {
            write_stdout_line(&format!(
                "Attested {} [{:?}] for {}",
                a.job_name, a.status, a.commit_oid
            ));
        }
    }
}

/// Persistent `SIGINT`/`SIGTERM` listener that stays registered across select iterations.
struct ShutdownSignal {
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignal {
    fn arm() -> Self {
        #[cfg(unix)]
        {
            Self {
                sigint: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .ok(),
                sigterm: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    async fn wait(&mut self) {
        #[cfg(unix)]
        {
            match (self.sigint.as_mut(), self.sigterm.as_mut()) {
                (Some(sigint), Some(sigterm)) => {
                    tokio::select! {
                        _ = sigint.recv() => {}
                        _ = sigterm.recv() => {}
                    }
                }
                (Some(sigint), None) => {
                    let _ = sigint.recv().await;
                }
                (None, Some(sigterm)) => {
                    let _ = sigterm.recv().await;
                }
                (None, None) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

async fn wait_for_web_shutdown_signal() {
    ShutdownSignal::arm().wait().await;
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
        assert_eq!(
            cfg.web_listen_addr.as_deref(),
            Some(DEFAULT_WEB_LISTEN_ADDR)
        );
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

        let cli_no_web =
            Cli::try_parse_from(["gitiverse", "init", "--no-hub", "--no-web"]).unwrap();
        let Command::Init(no_web_args) = cli_no_web.command else {
            panic!("expected Init");
        };
        let isolated = init_node_config(tmp.path(), &no_web_args).unwrap();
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

    #[test]
    fn parses_new_sharing_and_handler_subcommands() {
        let share = Cli::try_parse_from([
            "gitiverse",
            "share",
            "--cap",
            "write",
            "--delegations",
            "2",
            "--no-offline",
        ])
        .unwrap();
        match share.command {
            Command::Share(args) => assert_eq!(args.delegations, 2),
            _ => panic!("expected share subcommand"),
        }

        let join =
            Cli::try_parse_from(["gitiverse", "join", "gitiverse://invite#abc", "out"]).unwrap();
        assert!(matches!(join.command, Command::Join(_)));

        let clone = Cli::try_parse_from(["gitiverse", "clone", "gitiverse://invite#abc"]).unwrap();
        assert!(matches!(clone.command, Command::Clone(_)));

        let repo_clone =
            Cli::try_parse_from(["gitiverse", "repo", "clone", "gitiverse://invite#abc"]).unwrap();
        assert!(matches!(repo_clone.command, Command::Repo(_)));

        let inv_list = Cli::try_parse_from(["gitiverse", "invite", "list"]).unwrap();
        assert!(matches!(inv_list.command, Command::Invite(_)));

        let inv_revoke =
            Cli::try_parse_from(["gitiverse", "invite", "revoke", "0123456789abcdef"]).unwrap();
        assert!(matches!(inv_revoke.command, Command::Invite(_)));

        let open_cmd = Cli::try_parse_from([
            "gitiverse",
            "open",
            "--accept",
            "--no-browser",
            "gitiverse://invite#abc",
        ])
        .unwrap();
        assert!(matches!(open_cmd.command, Command::Open(_)));

        let install_cmd = Cli::try_parse_from(["gitiverse", "install-handler"]).unwrap();
        assert!(matches!(install_cmd.command, Command::InstallHandler));

        let uninstall_cmd = Cli::try_parse_from(["gitiverse", "uninstall-handler"]).unwrap();
        assert!(matches!(uninstall_cmd.command, Command::UninstallHandler));
    }

    #[test]
    fn sanitises_clone_dir_names_and_resolves_open_urls() {
        let repo_id = RepoId::from_bytes([0x42; 32]);
        assert_eq!(sanitise_clone_dir_name("my-repo", &repo_id), "my-repo");
        assert_eq!(sanitise_clone_dir_name("../evil", &repo_id), "evil");
        assert_eq!(sanitise_clone_dir_name("--flag", &repo_id), "flag");
        assert_eq!(
            sanitise_clone_dir_name(".../..", &repo_id),
            repo_id.to_hex()
        );
        assert_eq!(sanitise_clone_dir_name("", &repo_id), repo_id.to_hex());

        let invite = InvitePayload::new(
            repo_id,
            ActorId::from_bytes([0x11; 32]),
            [0x22; 16],
            None,
            None,
            Some("secret".to_owned()),
            Some(CAP_READ.to_owned()),
        );
        let uri = invite.to_uri();
        let resolved_inv = resolve_open_web_url(&uri, "127.0.0.1:9420").unwrap();
        assert_eq!(
            resolved_inv,
            format!("http://127.0.0.1:9420/#invite={}", invite.encode_fragment())
        );

        let repo_url = format!("gitiverse://{repo_id}");
        let resolved_repo = resolve_open_web_url(&repo_url, "127.0.0.1:9420").unwrap();
        assert_eq!(
            resolved_repo,
            format!("http://127.0.0.1:9420/#repo={repo_id}")
        );
        let hex_repo_url = format!("gitiverse://{}", repo_id.to_hex());
        let resolved_hex_repo = resolve_open_web_url(&hex_repo_url, "127.0.0.1:9420").unwrap();
        assert_eq!(resolved_hex_repo, resolved_repo);
        assert_eq!(
            parse_repo_url_or_id(&repo_id.to_hex()),
            Some((repo_id, None))
        );
    }

    #[test]
    fn duration_parsing_and_formatting_cover_valid_and_invalid_inputs() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("24h").unwrap(), 86_400);
        assert_eq!(parse_duration_secs("7d").unwrap(), 604_800);
        assert_eq!(parse_duration_secs("2w").unwrap(), 1_209_600);
        assert_eq!(parse_duration_secs("3600").unwrap(), 3_600);
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("0h").is_err());
        assert!(parse_duration_secs("abc").is_err());
        assert!(parse_duration_secs("99999999999999999w").is_err());

        assert_eq!(format_duration_human(45), "45s");
        assert_eq!(format_duration_human(1800), "30m");
        assert_eq!(format_duration_human(43_200), "12h");
        assert_eq!(format_duration_human(86_400), "1d");
        assert_eq!(format_duration_human(604_800), "1w");
    }

    #[test]
    fn share_remote_selection_prefers_gitiverse_then_origin_and_flags_ambiguity() {
        let r1 = RepoId::from_bytes([0x11; 32]);
        let r2 = RepoId::from_bytes([0x22; 32]);
        let remotes = vec![
            (
                "origin".to_owned(),
                r1,
                format!("gitiverse://{}", r1.to_hex()),
            ),
            (
                "gitiverse".to_owned(),
                r2,
                format!("gitiverse://{}", r2.to_hex()),
            ),
        ];
        assert_eq!(
            select_gitiverse_remote(&remotes, None).unwrap().unwrap().0,
            "gitiverse"
        );
        assert_eq!(
            select_gitiverse_remote(&remotes, Some("origin"))
                .unwrap()
                .unwrap()
                .0,
            "origin"
        );

        let dual_custom = vec![
            (
                "alpha".to_owned(),
                r1,
                format!("gitiverse://{}", r1.to_hex()),
            ),
            (
                "beta".to_owned(),
                r2,
                format!("gitiverse://{}", r2.to_hex()),
            ),
        ];
        assert!(select_gitiverse_remote(&dual_custom, None).is_err());
        assert_eq!(
            select_gitiverse_remote(&dual_custom, Some("beta"))
                .unwrap()
                .unwrap()
                .1,
            r2
        );
    }

    #[test]
    fn write_line_to_ignores_broken_pipe_cleanly() {
        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut w = BrokenPipeWriter;
        assert!(write_line_to(&mut w, "hello").is_ok());
    }

    #[test]
    fn cli_parses_expires_background_and_cwd_optional_repo_subcommands() {
        let share_exp =
            Cli::try_parse_from(["gitiverse", "share", "--cap", "write", "--expires", "7d"])
                .unwrap();
        match share_exp.command {
            Command::Share(args) => {
                assert_eq!(args.expires.as_deref(), Some("7d"));
                assert_eq!(args.remote, "gitiverse");
            }
            _ => panic!("expected share"),
        }

        assert!(
            Cli::try_parse_from([
                "gitiverse",
                "share",
                "--expires",
                "1h",
                "--expires-secs",
                "60",
            ])
            .is_err()
        );

        let daemon_bg = Cli::try_parse_from(["gitiverse", "daemon", "start", "-d"]).unwrap();
        assert!(matches!(
            daemon_bg.command,
            Command::Daemon(DaemonArgs {
                action: Some(DaemonSubcommand::Start { background: true })
            })
        ));

        let info_cwd = Cli::try_parse_from(["gitiverse", "repo", "info"]).unwrap();
        assert!(matches!(
            info_cwd.command,
            Command::Repo(RepoArgs {
                action: RepoSubcommand::Info { repo_id: None }
            })
        ));

        let vis_cwd = Cli::try_parse_from(["gitiverse", "repo", "visibility", "private"]).unwrap();
        assert!(matches!(
            vis_cwd.command,
            Command::Repo(RepoArgs {
                action: RepoSubcommand::Visibility { .. }
            })
        ));

        let actor_hex = ActorId::from_bytes([0xaa; 32]).to_string();
        let maint_cwd =
            Cli::try_parse_from(["gitiverse", "repo", "maintainer", "add", &actor_hex]).unwrap();
        assert!(matches!(
            maint_cwd.command,
            Command::Repo(RepoArgs {
                action: RepoSubcommand::Maintainer(_)
            })
        ));

        let share_detach = Cli::try_parse_from(["gitiverse", "share", "--detach"]).unwrap();
        assert!(!share_detach.offline);
        assert!(matches!(
            share_detach.command,
            Command::Share(ShareArgs {
                detach: true,
                wait: false,
                ..
            })
        ));

        let share_wait = Cli::try_parse_from(["gitiverse", "share", "-w"]).unwrap();
        assert!(matches!(
            share_wait.command,
            Command::Share(ShareArgs {
                detach: false,
                wait: true,
                ..
            })
        ));

        let offline_share = Cli::try_parse_from(["gitiverse", "--offline", "share"]).unwrap();
        assert!(offline_share.offline);
        assert!(Cli::try_parse_from(["gitiverse", "share", "--detach", "--wait"]).is_err());
    }
}
