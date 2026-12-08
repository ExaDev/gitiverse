use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_core::Stream;
use gitiverse_core::ActorId;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use wire_mesh_core::adapters::{LanDiscovery, TlsTransport, WsTransport};
use wire_mesh_core::domain::handshake::SUPPORTED_PROTOCOL_VERSION;
use wire_mesh_core::domain::hub_mailbox::HubMailbox;
use wire_mesh_core::domain::path_trace::{build_path_trace_response, is_path_trace};
use wire_mesh_core::domain::relay_hub::{HubConnection, RelayHub, RelayHubOptions};
use wire_mesh_core::domain::self_advert::OWN_VERSION;
use wire_mesh_core::ports::{Connection, KeyValueStorage, ListenGuard, OnConnection, Transport};
use wire_mesh_wire::Frame;
use wire_mesh_wire::handshake::{DomainId, HandshakeFrame, ProtocolVersion};
use wire_mesh_wire::management::{
    ManageError, ManageOk, ManageOutcome, ManageParams, ManageResponseFrame,
};
use wire_mesh_wire::transport::PongFrame;
use wire_mesh_wire::value::{CanonicalMap, CborValue};

use crate::config::{NodeConfig, is_loopback_hub, normalize_hub_url};
use crate::error::NodeError;
use crate::ipc::bind_and_serve_ipc;
use crate::sync::{
    ManagedHubSession, NodeRuntime, filter_unspecified_addresses, parse_peer_address,
};
use crate::tailscale::{CliTailscaleProvider, TailscaleProvider, spawn_tailscale_discovery};

const HUB_INITIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HUB_RECONNECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HUB_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const HUB_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Live handle to a running `gitiverse` daemon, supporting clean asynchronous shutdown.
pub struct DaemonHandle {
    pub actor_id: gitiverse_core::ActorId,
    pub listen_addr: String,
    pub ws_listen_addr: Option<String>,
    pub web_listen_addr: Option<String>,
    pub socket_path: PathBuf,
    pub runtime: Arc<NodeRuntime>,
    shutdown_tx: watch::Sender<bool>,
    _listen_guards: Vec<Box<dyn ListenGuard>>,
    _lan: Option<LanDiscovery>,
    tasks: Vec<JoinHandle<()>>,
}

impl DaemonHandle {
    /// Signals shutdown, closes active connections, aborts background listeners, and removes the IPC socket.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(lan) = self._lan {
            lan.close();
        }
        for task in self.tasks {
            task.abort();
        }
        let direct = self.runtime.direct_sessions.read().await.clone();
        for s in direct {
            let _ = s.session.close().await;
        }
        let hubs = self.runtime.hub_sessions.read().await.clone();
        for h in hubs {
            let _ = h.session.close().await;
        }
        drop(self._listen_guards);
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Options controlling an in-process ephemeral [`NodeDaemon::start_ephemeral`] session.
#[derive(Debug, Clone)]
pub struct EphemeralOptions {
    pub bind_listener: bool,
    pub connect_hubs: bool,
    pub keep_hubs_alive: bool,
    pub enable_lan_discovery: bool,
    pub enable_tailscale_discovery: bool,
    pub hub_connect_timeout: Duration,
}

impl EphemeralOptions {
    /// Outbound-only ephemeral mode for one-shot commands (`join`, `clone`, `repo sync`, `peer connect`, `git-remote-gitiverse`).
    #[must_use]
    pub fn outbound_only() -> Self {
        Self {
            bind_listener: false,
            connect_hubs: true,
            keep_hubs_alive: false,
            enable_lan_discovery: false,
            enable_tailscale_discovery: false,
            hub_connect_timeout: HUB_INITIAL_CONNECT_TIMEOUT,
        }
    }

    /// Host ephemeral mode for foreground `gitiverse share` until invited peer(s) finish syncing.
    #[must_use]
    pub fn share_host() -> Self {
        Self {
            bind_listener: true,
            connect_hubs: true,
            keep_hubs_alive: true,
            enable_lan_discovery: true,
            enable_tailscale_discovery: true,
            hub_connect_timeout: HUB_INITIAL_CONNECT_TIMEOUT,
        }
    }
}

/// Live handle to an in-process ephemeral `gitiverse` node session without a Unix IPC socket or Web UI server.
pub struct EphemeralHandle {
    pub actor_id: gitiverse_core::ActorId,
    pub listen_addr: Option<String>,
    pub runtime: Arc<NodeRuntime>,
    shutdown_tx: watch::Sender<bool>,
    _listen_guards: Vec<Box<dyn ListenGuard>>,
    _lan: Option<LanDiscovery>,
    tasks: Vec<JoinHandle<()>>,
}

impl EphemeralHandle {
    /// Signals shutdown, aborts background tasks cleanly, closes active sessions, and releases listening sockets.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(lan) = self._lan {
            lan.close();
        }
        for task in self.tasks {
            task.abort();
            let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
        }
        let direct = self.runtime.direct_sessions.read().await.clone();
        for s in direct {
            let _ = tokio::time::timeout(Duration::from_secs(1), s.session.close()).await;
        }
        let hubs = self.runtime.hub_sessions.read().await.clone();
        for h in hubs {
            let _ = tokio::time::timeout(Duration::from_secs(1), h.session.close()).await;
        }
        drop(self._listen_guards);
    }
}

/// Starts a `gitiverse` node daemon: transport listeners, optional `RelayHub`/`HubMailbox`, optional `LanDiscovery` and `Tailscale` discovery, upstream hub connections, background sync, and Unix domain socket IPC.
pub struct NodeDaemon;

impl NodeDaemon {
    /// Starts the node daemon in the background using [`CliTailscaleProvider`] when `config.tailscale.enabled` is `true` and returns a [`DaemonHandle`].
    pub async fn start(config: NodeConfig) -> Result<DaemonHandle, NodeError> {
        let provider: Option<Arc<dyn TailscaleProvider>> = if config.tailscale.enabled {
            Some(Arc::new(CliTailscaleProvider))
        } else {
            None
        };
        Self::start_with_tailscale(config, provider).await
    }

    /// Starts the node daemon in the background with an explicit [`TailscaleProvider`] (used for testing or custom discovery backends).
    pub async fn start_with_tailscale(
        config: NodeConfig,
        provider: Option<Arc<dyn TailscaleProvider>>,
    ) -> Result<DaemonHandle, NodeError> {
        let runtime = NodeRuntime::open(config.clone()).await?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut guards: Vec<Box<dyn ListenGuard>> = Vec::new();
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();

        let relay_hub = if config.enable_relay_hub {
            let mailbox = if config.mailbox_limits.enabled {
                Some(HubMailbox::new(
                    Arc::clone(&runtime.storage) as Arc<dyn KeyValueStorage>,
                    (&config.mailbox_limits).into(),
                ))
            } else {
                None
            };
            let mut opts = RelayHubOptions::new(runtime.identity.identity_port());
            opts.mailbox = mailbox;
            Some(Arc::new(RelayHub::new(opts)))
        } else {
            None
        };

        // Start primary mutual-TLS listener.
        let (tls_tx, tls_rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let on_tls: OnConnection = Arc::new(move |conn| {
            let _ = tls_tx.send(conn);
        });
        let tls_transport = TlsTransport::new(runtime.identity.tls_identity())
            .require_client_cert(config.require_client_cert);
        let tls_guard = tls_transport.listen(&config.listen_addr, on_tls).await?;
        let bound_tls_addr = tls_guard.address();
        guards.push(tls_guard);
        runtime
            .listen_addrs
            .write()
            .await
            .push(bound_tls_addr.clone());

        tasks.push(spawn_accept_loop(
            tls_rx,
            Arc::clone(&runtime),
            relay_hub.clone(),
            shutdown_rx.clone(),
        ));

        // Start optional WebSocket listener (`ws://` or `wss://`).
        let mut bound_ws_addr = None;
        if let Some(ws_addr) = &config.ws_listen_addr {
            let (ws_tx, ws_rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
            let on_ws: OnConnection = Arc::new(move |conn| {
                let _ = ws_tx.send(conn);
            });
            let ws_transport = if config.ws_use_tls {
                WsTransport::new().with_tls_identity(runtime.identity.tls_identity())
            } else {
                WsTransport::new()
            };
            let ws_guard = ws_transport.listen(ws_addr, on_ws).await?;
            let actual_ws = ws_guard.address();
            bound_ws_addr = Some(actual_ws.clone());
            guards.push(ws_guard);
            runtime.listen_addrs.write().await.push(actual_ws);

            tasks.push(spawn_accept_loop(
                ws_rx,
                Arc::clone(&runtime),
                relay_hub.clone(),
                shutdown_rx.clone(),
            ));
        }

        // Start optional LAN UDP multicast peer discovery.
        let lan = if config.lan_discovery.enabled {
            Some(
                spawn_lan_discovery_task(&config, &runtime, shutdown_rx.clone(), &mut tasks)
                    .await?,
            )
        } else {
            None
        };

        // Start optional zero-config Tailscale discovery.
        if config.tailscale.enabled
            && let Some(ts_provider) = provider
        {
            tasks.push(spawn_tailscale_discovery(
                Arc::clone(&runtime),
                config.tailscale.clone(),
                ts_provider,
                shutdown_rx.clone(),
            ));
        }

        // Connect to configured upstream relay hubs. Loopback hubs perform one synchronous connect attempt for deterministic local tests; transient refusals and remote hubs reconnect resiliently in the background so offline startup never fails.
        for hub_addr in &config.upstream_hubs {
            let (clean, expected) = parse_peer_address(hub_addr);
            let normalized = normalize_hub_url(&clean);
            if normalized.is_empty() {
                continue;
            }
            let is_local = is_loopback_hub(&normalized);
            if let Some(hub) = &relay_hub {
                let initial_conn = if is_local {
                    tokio::time::timeout(
                        HUB_INITIAL_CONNECT_TIMEOUT,
                        runtime.dial_transport(&normalized, expected),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                } else {
                    None
                };
                tasks.push(spawn_uplink_reconnect_loop(
                    Arc::clone(&runtime),
                    Arc::clone(hub),
                    normalized,
                    expected,
                    initial_conn,
                    is_local,
                    shutdown_rx.clone(),
                ));
            } else {
                let initial_session = if is_local {
                    tokio::time::timeout(
                        HUB_INITIAL_CONNECT_TIMEOUT,
                        runtime.connect_hub_resolved(&normalized, expected),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                } else {
                    None
                };
                tasks.push(spawn_hub_reconnect_loop(
                    Arc::clone(&runtime),
                    normalized,
                    expected,
                    initial_session,
                    is_local,
                    shutdown_rx.clone(),
                ));
            }
        }

        // Start optional local embedded Web UI HTTP server.
        let mut bound_web_addr = None;
        if let Some(web_addr) = &config.web_listen_addr {
            let (actual_web, web_task) =
                crate::web::start_web_server(Arc::clone(&runtime), web_addr, shutdown_rx.clone())
                    .await?;
            bound_web_addr = Some(actual_web.clone());
            *runtime.web_listen_addr.write().await = Some(actual_web);
            tasks.push(web_task);
        }

        // Start optional event-driven / periodic background sync loop.
        if config.event_driven_sync || config.background_sync_interval_secs.is_some() {
            tasks.push(spawn_background_sync_loop(
                Arc::clone(&runtime),
                config.event_driven_sync,
                config.background_sync_interval_secs,
                shutdown_rx.clone(),
            ));
        }

        // Start Unix domain socket IPC server.
        let socket_path = config.resolved_socket_path();
        let ipc_task = bind_and_serve_ipc(
            socket_path.clone(),
            Arc::clone(&runtime),
            shutdown_tx.clone(),
            shutdown_rx.clone(),
        )
        .await?;
        tasks.push(ipc_task);

        Ok(DaemonHandle {
            actor_id: runtime.actor_id(),
            listen_addr: bound_tls_addr,
            ws_listen_addr: bound_ws_addr,
            web_listen_addr: bound_web_addr,
            socket_path,
            runtime,
            shutdown_tx,
            _listen_guards: guards,
            _lan: lan,
            tasks,
        })
    }

    /// Starts a lightweight in-process node session configured by `options` without binding an IPC socket or Web UI server.
    pub async fn start_ephemeral(
        config: NodeConfig,
        options: EphemeralOptions,
    ) -> Result<EphemeralHandle, NodeError> {
        let runtime = NodeRuntime::open(config.clone()).await?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut guards: Vec<Box<dyn ListenGuard>> = Vec::new();
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();
        let mut listen_addr = None;

        if options.bind_listener {
            let (tls_tx, tls_rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
            let on_tls: OnConnection = Arc::new(move |conn| {
                let _ = tls_tx.send(conn);
            });
            let tls_transport = TlsTransport::new(runtime.identity.tls_identity())
                .require_client_cert(config.require_client_cert);
            let tls_guard = match tls_transport
                .listen(&config.listen_addr, Arc::clone(&on_tls))
                .await
            {
                Ok(guard) => guard,
                Err(err) if is_addr_in_use_error(&err) => {
                    let fallback = fallback_ephemeral_addr(&config.listen_addr);
                    tls_transport.listen(&fallback, on_tls).await?
                }
                Err(err) => return Err(err.into()),
            };
            let bound = tls_guard.address();
            listen_addr = Some(bound.clone());
            guards.push(tls_guard);
            runtime.listen_addrs.write().await.push(bound);
            tasks.push(spawn_accept_loop(
                tls_rx,
                Arc::clone(&runtime),
                None,
                shutdown_rx.clone(),
            ));
        }

        let lan = if options.bind_listener
            && options.enable_lan_discovery
            && config.lan_discovery.enabled
        {
            spawn_lan_discovery_task(&config, &runtime, shutdown_rx.clone(), &mut tasks)
                .await
                .ok()
        } else {
            None
        };

        if options.enable_tailscale_discovery && config.tailscale.enabled {
            let provider: Arc<dyn TailscaleProvider> = Arc::new(CliTailscaleProvider);
            tasks.push(spawn_tailscale_discovery(
                Arc::clone(&runtime),
                config.tailscale.clone(),
                provider,
                shutdown_rx.clone(),
            ));
        }

        if options.connect_hubs {
            let mut targets = Vec::new();
            for hub_addr in &config.upstream_hubs {
                let (clean, expected) = parse_peer_address(hub_addr);
                let normalized = normalize_hub_url(&clean);
                if !normalized.is_empty() {
                    targets.push((normalized, expected));
                }
            }
            if !targets.is_empty() {
                let mut set = JoinSet::new();
                let timeout = options.hub_connect_timeout;
                for (normalized, expected) in targets {
                    let rt = Arc::clone(&runtime);
                    set.spawn(async move {
                        let sess = tokio::time::timeout(
                            timeout,
                            rt.connect_hub_resolved(&normalized, expected),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok);
                        (normalized, expected, sess)
                    });
                }
                while let Some(joined) = set.join_next().await {
                    if let Ok((normalized, expected, initial_session)) = joined
                        && options.keep_hubs_alive
                    {
                        tasks.push(spawn_hub_reconnect_loop(
                            Arc::clone(&runtime),
                            normalized,
                            expected,
                            initial_session,
                            true,
                            shutdown_rx.clone(),
                        ));
                    }
                }
            }
        }

        Ok(EphemeralHandle {
            actor_id: runtime.actor_id(),
            listen_addr,
            runtime,
            shutdown_tx,
            _listen_guards: guards,
            _lan: lan,
            tasks,
        })
    }

    /// Runs the node daemon in the foreground until `SIGINT`/`SIGTERM` or an IPC `Shutdown` command arrives.
    pub async fn run_foreground(config: NodeConfig) -> Result<(), NodeError> {
        let handle = Self::start(config).await?;
        let mut srx = handle.shutdown_tx.subscribe();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = wait_for_shutdown(&mut srx) => {}
        }
        handle.shutdown().await;
        Ok(())
    }
}

fn is_addr_in_use_error(err: &wire_mesh_core::ports::CoreError) -> bool {
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("address already in use") || lower.contains("addrinuse")
}

fn fallback_ephemeral_addr(listen_addr: &str) -> String {
    if listen_addr.starts_with("127.0.0.1:") {
        "127.0.0.1:0".to_owned()
    } else if listen_addr.starts_with("[::1]:") {
        "[::1]:0".to_owned()
    } else if listen_addr.starts_with('[') {
        "[::]:0".to_owned()
    } else {
        "0.0.0.0:0".to_owned()
    }
}

async fn spawn_lan_discovery_task(
    config: &NodeConfig,
    runtime: &Arc<NodeRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) -> Result<LanDiscovery, NodeError> {
    let addrs = filter_unspecified_addresses(&runtime.listen_addrs.read().await);
    let lan_cfg = config.lan_discovery.to_wire_mesh_config(addrs);
    let (lan, mut lan_rx) = LanDiscovery::bind(
        lan_cfg,
        runtime.identity.identity_port(),
        Arc::clone(&runtime.clock),
    )
    .await?;
    let rt_lan = Arc::clone(runtime);
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_peer = lan_rx.recv() => {
                    let Some(discovered) = maybe_peer else {
                        break;
                    };
                    let _ = rt_lan
                        .peers
                        .admit_advert(&discovered.advert, rt_lan.clock.now_unix_ms())
                        .await;
                    rt_lan.maybe_auto_dial_advert(&discovered.advert).await;
                }
            }
        }
    }));
    Ok(lan)
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

fn spawn_background_sync_loop(
    runtime: Arc<NodeRuntime>,
    event_driven: bool,
    interval_secs: Option<u64>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = interval_secs
            .filter(|s| *s > 0)
            .map(|s| tokio::time::interval(Duration::from_secs(s)));
        if let Some(ref mut t) = ticker {
            t.tick().await;
        }
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            enum WakeReason {
                Shutdown,
                Event,
                Tick,
            }
            let wake = match (event_driven, ticker.as_mut()) {
                (true, Some(t)) => tokio::select! {
                    _ = shutdown_rx.changed() => WakeReason::Shutdown,
                    _ = runtime.sync_notify.notified() => WakeReason::Event,
                    _ = t.tick() => WakeReason::Tick,
                },
                (true, None) => tokio::select! {
                    _ = shutdown_rx.changed() => WakeReason::Shutdown,
                    _ = runtime.sync_notify.notified() => WakeReason::Event,
                },
                (false, Some(t)) => tokio::select! {
                    _ = shutdown_rx.changed() => WakeReason::Shutdown,
                    _ = t.tick() => WakeReason::Tick,
                },
                (false, None) => break,
            };
            match wake {
                WakeReason::Shutdown => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                WakeReason::Event => {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(150)) => {}
                    }
                    runtime.sync_all_known_repos().await;
                }
                WakeReason::Tick => {
                    runtime.sync_all_known_repos().await;
                }
            }
        }
    })
}

fn hub_backoff_delay(attempt: u32) -> Duration {
    let shift = attempt.min(6);
    HUB_BACKOFF_INITIAL
        .saturating_mul(1u32 << shift)
        .min(HUB_BACKOFF_MAX)
}

fn spawn_hub_reconnect_loop(
    runtime: Arc<NodeRuntime>,
    normalized_addr: String,
    expected_peer: Option<ActorId>,
    mut active_session: Option<Arc<ManagedHubSession>>,
    initial_attempted: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut attempt = u32::from(initial_attempted && active_session.is_none());
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if let Some(sess) = active_session.take() {
                attempt = 0;
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = sess.wait_disconnected() => {}
                }
                if *shutdown_rx.borrow() {
                    break;
                }
                let delay = hub_backoff_delay(0);
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            if *shutdown_rx.borrow() {
                break;
            }
            let dial = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = tokio::time::timeout(
                    HUB_RECONNECT_CONNECT_TIMEOUT,
                    runtime.connect_hub_resolved(&normalized_addr, expected_peer),
                ) => res,
            };
            match dial {
                Ok(Ok(sess)) => {
                    if *shutdown_rx.borrow() {
                        let _ = sess.session.close().await;
                        break;
                    }
                    active_session = Some(sess);
                    attempt = 0;
                }
                Ok(Err(_)) | Err(_) => {
                    let delay = hub_backoff_delay(attempt);
                    attempt = attempt.saturating_add(1);
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
    })
}

fn spawn_uplink_reconnect_loop(
    runtime: Arc<NodeRuntime>,
    hub: Arc<RelayHub>,
    normalized_addr: String,
    expected_peer: Option<ActorId>,
    mut active_conn: Option<Box<dyn Connection>>,
    initial_attempted: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut attempt = u32::from(initial_attempted && active_conn.is_none());
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if let Some(conn) = active_conn.take() {
                attempt = 0;
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = hub.handle_uplink(conn) => {}
                }
                if *shutdown_rx.borrow() {
                    break;
                }
                let delay = hub_backoff_delay(0);
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            if *shutdown_rx.borrow() {
                break;
            }
            let dial = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = tokio::time::timeout(
                    HUB_RECONNECT_CONNECT_TIMEOUT,
                    runtime.dial_transport(&normalized_addr, expected_peer),
                ) => res,
            };
            match dial {
                Ok(Ok(conn)) => {
                    active_conn = Some(conn);
                    attempt = 0;
                }
                Ok(Err(_)) | Err(_) => {
                    let delay = hub_backoff_delay(attempt);
                    attempt = attempt.saturating_add(1);
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
    })
}

fn spawn_accept_loop(
    mut rx: mpsc::UnboundedReceiver<Box<dyn Connection>>,
    runtime: Arc<NodeRuntime>,
    relay_hub: Option<Arc<RelayHub>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_conn = rx.recv() => {
                    let Some(conn) = maybe_conn else {
                        break;
                    };
                    if let Some(hub) = &relay_hub {
                        let hub = Arc::clone(hub);
                        let rt = Arc::clone(&runtime);
                        tokio::spawn(async move {
                            let _ = serve_hub_connection(hub, rt, conn).await;
                        });
                    } else {
                        let rt = Arc::clone(&runtime);
                        tokio::spawn(async move {
                            let _ = rt.accept_direct_connection(conn).await;
                        });
                    }
                }
            }
        }
    })
}

async fn next_stream_frame(
    stream: &mut Pin<Box<dyn Stream<Item = Frame> + Send>>,
) -> Option<Frame> {
    core::future::poll_fn(|cx: &mut Context<'_>| -> Poll<Option<Frame>> {
        stream.as_mut().poll_next(cx)
    })
    .await
}

async fn serve_hub_connection(
    hub: Arc<RelayHub>,
    runtime: Arc<NodeRuntime>,
    mut conn: Box<dyn Connection>,
) -> Result<(), wire_mesh_core::ports::CoreError> {
    let peer_dev = conn.peer_device_id();
    let mut stream = conn.receive()?;
    let shared: Arc<dyn Connection> = Arc::from(conn);
    let hub_conn: HubConnection = hub.register_connection(Arc::clone(&shared));

    while let Some(frame) = next_stream_frame(&mut stream).await {
        match &frame {
            Frame::Gossip(_)
            | Frame::RelayConnect(_)
            | Frame::RelayInbound(_)
            | Frame::RelayData(_)
            | Frame::DataHave(_)
            | Frame::DataRequest(_)
            | Frame::DataEntries(_) => {
                if hub.on_frame(&hub_conn, &frame).await.is_err() {
                    break;
                }
            }
            Frame::Ping(_) => {
                let _ = shared.send(Frame::Pong(PongFrame)).await;
            }
            Frame::Handshake(_) => {
                let reply = Frame::Handshake(HandshakeFrame {
                    version: ProtocolVersion(SUPPORTED_PROTOCOL_VERSION),
                    domains: vec![DomainId(gitiverse_core::DOMAIN_ID.to_owned())],
                    params: None,
                });
                let _ = shared.send(reply).await;
            }
            Frame::RevocationAnnounce(ra) => {
                for entry in &ra.entries {
                    let _ = runtime
                        .revocations
                        .admit_and_persist(&*runtime.identity.node_identity(), entry.clone())
                        .await;
                }
            }
            Frame::ManageRequest(req) => {
                let shared_reply = Arc::clone(&shared);
                let rt = Arc::clone(&runtime);
                let req = (*req).clone();
                tokio::spawn(async move {
                    let outcome =
                        dispatch_hub_manage(&rt, req.command, req.scope, req.token, peer_dev).await;
                    let resp = Frame::ManageResponse(ManageResponseFrame {
                        request_id: req.request_id,
                        outcome,
                    });
                    let _ = shared_reply.send(resp).await;
                });
            }
            _ => {}
        }
    }

    hub.on_disconnect(&hub_conn);
    Ok(())
}

async fn dispatch_hub_manage(
    runtime: &Arc<NodeRuntime>,
    command: wire_mesh_wire::management::ManageCommand,
    scope: wire_mesh_wire::tokens::CapabilityScope,
    token: Option<wire_mesh_wire::tokens::CoseSign1>,
    peer_dev: Option<wire_mesh_wire::identity::DeviceId>,
) -> ManageOutcome {
    if let ManageParams::Json(params) = &command.params
        && params.get(&"verb".to_owned()) == Some(&CborValue::Text("version.get".to_owned()))
    {
        let mut extra = CanonicalMap::new();
        let _ = extra.insert(
            "version".to_owned(),
            CborValue::Text(OWN_VERSION.to_owned()),
        );
        return ManageOutcome::Ok(ManageOk { extra });
    }
    if is_path_trace(&command.params) {
        return build_path_trace_response(false, None);
    }
    if matches!(
        command.verb.0.as_str(),
        gitiverse_core::CAP_READ
            | gitiverse_core::CAP_WRITE
            | gitiverse_core::CAP_MAINTAIN
            | gitiverse_core::CAP_CI
    ) {
        let incoming = wire_mesh_core::domain::session::IncomingManageRequest {
            request_id: 0,
            command,
            scope,
            token,
            from_device: None,
            to_device: None,
        };
        return runtime.handle_gitiverse_command(incoming, peer_dev).await;
    }
    ManageOutcome::Error(ManageError {
        code: "unknown-verb".to_owned(),
        message: Some(command.verb.0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn daemon_start_does_not_abort_when_upstream_hubs_are_offline() {
        let tmp = tempfile::tempdir().unwrap();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_loopback = probe.local_addr().unwrap().to_string();
        drop(probe);

        let mut cfg = NodeConfig::with_data_dir(tmp.path());
        cfg.listen_addr = "127.0.0.1:0".to_owned();
        cfg.upstream_hubs = vec![closed_loopback, "wss://offline-hub.invalid/".to_owned()];

        let handle = NodeDaemon::start(cfg).await.unwrap();
        assert!(handle.runtime.hub_sessions.read().await.is_empty());
        handle.shutdown().await;
    }
}
