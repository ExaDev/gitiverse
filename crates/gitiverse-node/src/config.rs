use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use gitiverse_ci::LocalProcessAllowlist;
use gitiverse_core::{ActorId, RepoId};
use serde::{Deserialize, Serialize};
use wire_mesh_core::adapters::{
    DEFAULT_ANNOUNCE_INTERVAL, DEFAULT_MULTICAST_GROUP, DEFAULT_MULTICAST_PORT, LanDiscoveryConfig,
};
use wire_mesh_core::domain::hub_mailbox::MailboxLimits;

use crate::error::NodeError;

/// Environment variable overriding the `gitiverse` node data directory.
pub const GITIVERSE_HOME_ENV: &str = "GITIVERSE_HOME";

/// Default listen address for mutual-TLS wire-mesh connections (hermetic loopback default).
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:9418";

/// Default listen address written by `gitiverse init` so LAN and Tailscale peers can connect directly.
pub const DEFAULT_INTERACTIVE_LISTEN_ADDR: &str = "0.0.0.0:9418";

/// Default public `wire-mesh` relay hub used by interactive nodes when no override is configured.
pub const DEFAULT_PUBLIC_HUB: &str = "wss://mesh.exadev.io/";

/// Default loopback HTTP listen address for the embedded local Web UI (`gitiverse web` / `--web-listen`).
pub const DEFAULT_WEB_LISTEN_ADDR: &str = "127.0.0.1:9420";

/// Default Unix socket filename inside `data_dir`.
pub const DEFAULT_SOCKET_NAME: &str = "gitiverse.sock";

/// Resolves the `gitiverse` data directory from an explicit override, `$GITIVERSE_HOME`, or `~/.local/share/gitiverse`.
pub fn resolve_data_dir(explicit: Option<&Path>) -> Result<PathBuf, NodeError> {
    if let Some(dir) = explicit {
        if dir.as_os_str().is_empty() {
            return Err(NodeError::Config(
                "explicit data directory path must not be empty".to_owned(),
            ));
        }
        return Ok(dir.to_path_buf());
    }
    if let Some(env_home) = std::env::var_os(GITIVERSE_HOME_ENV)
        && !env_home.is_empty()
    {
        return Ok(PathBuf::from(env_home));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| {
        NodeError::Config(
            "cannot resolve home directory: neither GITIVERSE_HOME nor HOME is set".to_owned(),
        )
    })?;
    if home.is_empty() {
        return Err(NodeError::Config(
            "cannot resolve home directory: HOME is empty".to_owned(),
        ));
    }
    Ok(PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("gitiverse"))
}

/// Optional UDP IPv4 multicast LAN discovery settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanConfig {
    pub enabled: bool,
    pub multicast_group: Ipv4Addr,
    pub port: u16,
    pub interface: Ipv4Addr,
    pub bind_addr: Ipv4Addr,
    pub target_port: Option<u16>,
    pub multicast_loop: bool,
    pub announce_interval_ms: Option<u64>,
}

impl Default for LanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            multicast_group: DEFAULT_MULTICAST_GROUP,
            port: DEFAULT_MULTICAST_PORT,
            interface: Ipv4Addr::UNSPECIFIED,
            bind_addr: Ipv4Addr::UNSPECIFIED,
            target_port: None,
            multicast_loop: true,
            announce_interval_ms: Some(DEFAULT_ANNOUNCE_INTERVAL.as_millis() as u64),
        }
    }
}

impl LanConfig {
    /// Converts into `wire_mesh_core::adapters::LanDiscoveryConfig` advertising `addresses`.
    #[must_use]
    pub fn to_wire_mesh_config(&self, addresses: Vec<String>) -> LanDiscoveryConfig {
        LanDiscoveryConfig {
            multicast_group: self.multicast_group,
            port: self.port,
            interface: self.interface,
            bind_addr: self.bind_addr,
            target_port: self.target_port,
            multicast_loop: self.multicast_loop,
            multicast_ttl: 1,
            announce_interval: self
                .announce_interval_ms
                .map(std::time::Duration::from_millis),
            addresses,
            extensions: Vec::new(),
        }
    }
}

/// Quota settings for `HubMailbox` store-and-forward replication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxLimitsConfig {
    pub enabled: bool,
    pub max_logs: usize,
    pub max_log_bytes: usize,
    pub max_entry_bytes: usize,
    pub read_batch: u64,
}

impl Default for MailboxLimitsConfig {
    fn default() -> Self {
        let d = MailboxLimits::default();
        Self {
            enabled: true,
            max_logs: d.max_logs,
            max_log_bytes: d.max_log_bytes,
            max_entry_bytes: d.max_entry_bytes,
            read_batch: d.read_batch,
        }
    }
}

impl From<&MailboxLimitsConfig> for MailboxLimits {
    fn from(cfg: &MailboxLimitsConfig) -> Self {
        Self {
            max_logs: cfg.max_logs,
            max_log_bytes: cfg.max_log_bytes,
            max_entry_bytes: cfg.max_entry_bytes,
            read_batch: cfg.read_batch,
        }
    }
}

/// Optional CI worker configuration and opt-in `LocalProcessAllowlist`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CiConfig {
    pub enabled: bool,
    pub allow_local_process: bool,
    pub allowed_repos: Vec<RepoId>,
    pub allowed_signers: Vec<ActorId>,
    pub trusted_runners: Vec<ActorId>,
    pub container_fallback: bool,
}

impl CiConfig {
    /// Builds a [`LocalProcessAllowlist`] from configured allowed repositories and signers.
    #[must_use]
    pub fn to_allowlist(&self) -> LocalProcessAllowlist {
        LocalProcessAllowlist {
            allowed_repos: self.allowed_repos.iter().copied().collect(),
            allowed_signers: self.allowed_signers.iter().copied().collect(),
        }
    }

    /// Returns the set of trusted CI runner `ActorId`s, automatically including `local_actor` when CI execution is enabled.
    #[must_use]
    pub fn trusted_runner_set(&self, local_actor: ActorId) -> BTreeSet<ActorId> {
        let mut set: BTreeSet<ActorId> = self.trusted_runners.iter().copied().collect();
        if self.enabled {
            set.insert(local_actor);
        }
        set
    }
}

/// Optional zero-config Tailscale peer discovery and probing settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TailscaleConfig {
    pub enabled: bool,
    pub port: u16,
    pub poll_interval_secs: u64,
    pub probe_timeout_ms: u64,
    pub advertise_to_public_hubs: bool,
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 9418,
            poll_interval_secs: 30,
            probe_timeout_ms: 2_000,
            advertise_to_public_hubs: false,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Persistent configuration for a `gitiverse` node daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    pub listen_addr: String,
    #[serde(default = "default_true")]
    pub require_client_cert: bool,
    pub ws_listen_addr: Option<String>,
    #[serde(default)]
    pub ws_use_tls: bool,
    #[serde(default)]
    pub web_listen_addr: Option<String>,
    #[serde(default)]
    pub lan_discovery: LanConfig,
    #[serde(default)]
    pub enable_relay_hub: bool,
    #[serde(default)]
    pub mailbox_limits: MailboxLimitsConfig,
    #[serde(alias = "relay_hubs", default)]
    pub upstream_hubs: Vec<String>,
    #[serde(default)]
    pub ci: CiConfig,
    pub socket_path: Option<PathBuf>,
    #[serde(default)]
    pub auto_approve_capability_requests: bool,
    #[serde(default)]
    pub tailscale: TailscaleConfig,
    #[serde(default = "default_true")]
    pub auto_dial_discovered_peers: bool,
    #[serde(default)]
    pub event_driven_sync: bool,
    #[serde(default)]
    pub background_sync_interval_secs: Option<u64>,
}

impl NodeConfig {
    /// Creates hermetic default configuration rooted at `data_dir` (loopback listen, no upstream hubs, LAN/Tailscale disabled).
    #[must_use]
    pub fn with_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            listen_addr: DEFAULT_LISTEN_ADDR.to_owned(),
            require_client_cert: true,
            ws_listen_addr: None,
            ws_use_tls: false,
            web_listen_addr: None,
            lan_discovery: LanConfig::default(),
            enable_relay_hub: false,
            mailbox_limits: MailboxLimitsConfig::default(),
            upstream_hubs: Vec::new(),
            ci: CiConfig::default(),
            socket_path: None,
            auto_approve_capability_requests: false,
            tailscale: TailscaleConfig::default(),
            auto_dial_discovered_peers: true,
            event_driven_sync: false,
            background_sync_interval_secs: None,
        }
    }

    /// Creates interactive zero-config node defaults for `gitiverse init` and first-run `gitiverse daemon` (`0.0.0.0:9418`, local Web UI `127.0.0.1:9420`, public hub `wss://mesh.exadev.io/`, LAN and Tailscale discovery enabled, and event-driven background sync).
    #[must_use]
    pub fn interactive_defaults(data_dir: impl Into<PathBuf>) -> Self {
        let mut cfg = Self::with_data_dir(data_dir);
        cfg.listen_addr = DEFAULT_INTERACTIVE_LISTEN_ADDR.to_owned();
        cfg.web_listen_addr = Some(DEFAULT_WEB_LISTEN_ADDR.to_owned());
        cfg.upstream_hubs = vec![DEFAULT_PUBLIC_HUB.to_owned()];
        cfg.lan_discovery.enabled = true;
        cfg.tailscale.enabled = true;
        cfg.auto_dial_discovered_peers = true;
        cfg.event_driven_sync = true;
        cfg.background_sync_interval_secs = Some(30);
        cfg
    }

    /// Loads `config.toml` from `data_dir`, initialising and saving interactive zero-config defaults if no config exists yet.
    pub fn load_or_init_interactive(data_dir: &Path) -> Result<Self, NodeError> {
        let path = Self::config_file_path(data_dir);
        if path.exists() {
            Self::load_or_default(data_dir)
        } else {
            let cfg = Self::interactive_defaults(data_dir);
            cfg.save()?;
            Ok(cfg)
        }
    }

    /// Creates default configuration resolving `data_dir` from `$GITIVERSE_HOME` or `~/.local/share/gitiverse`.
    pub fn from_env() -> Result<Self, NodeError> {
        let dir = resolve_data_dir(None)?;
        Ok(Self::with_data_dir(dir))
    }

    /// Path to `config.toml` inside `data_dir`.
    #[must_use]
    pub fn config_file_path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.toml")
    }

    /// Effective Unix domain socket path used for CLI and remote-helper IPC.
    #[must_use]
    pub fn resolved_socket_path(&self) -> PathBuf {
        self.socket_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join(DEFAULT_SOCKET_NAME))
    }

    /// Loads `config.toml` from `data_dir`, returning defaults with `data_dir` if no file exists yet.
    pub fn load_or_default(data_dir: &Path) -> Result<Self, NodeError> {
        let path = Self::config_file_path(data_dir);
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let mut cfg: Self = toml::from_str(&raw)?;
                if cfg.data_dir.as_os_str().is_empty() {
                    cfg.data_dir = data_dir.to_path_buf();
                }
                Ok(cfg)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(Self::with_data_dir(data_dir))
            }
            Err(err) => Err(NodeError::Io(err)),
        }
    }

    /// Persists this configuration to `<data_dir>/config.toml`.
    pub fn save(&self) -> Result<(), NodeError> {
        std::fs::create_dir_all(&self.data_dir)?;
        let path = Self::config_file_path(&self.data_dir);
        let content = toml::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }
}

/// Normalises user-supplied hub URLs (`https://` and non-loopback `http://` upgrade to `wss://`; loopback `http://` upgrades to `ws://`; bare `mesh.exadev.io` upgrades to `wss://mesh.exadev.io`; existing `ws://`, `wss://`, and `host:port` addresses are preserved).
#[must_use]
pub fn normalize_hub_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = strip_scheme_ci(trimmed, "https://") {
        return format!("wss://{rest}");
    }
    if let Some(rest) = strip_scheme_ci(trimmed, "http://") {
        if is_loopback_authority_prefix(rest) {
            return format!("ws://{rest}");
        }
        return format!("wss://{rest}");
    }
    if let Some(rest) = strip_scheme_ci(trimmed, "wss://") {
        return format!("wss://{rest}");
    }
    if let Some(rest) = strip_scheme_ci(trimmed, "ws://") {
        return format!("ws://{rest}");
    }
    if is_bare_public_hub_host(trimmed) {
        return format!("wss://{trimmed}");
    }
    trimmed.to_owned()
}

fn strip_scheme_ci<'a>(input: &'a str, scheme: &str) -> Option<&'a str> {
    if input.len() >= scheme.len() && input.is_char_boundary(scheme.len()) {
        let (head, tail) = input.split_at(scheme.len());
        if head.eq_ignore_ascii_case(scheme) {
            return Some(tail);
        }
    }
    None
}

fn is_loopback_authority_prefix(rest: &str) -> bool {
    for prefix in ["localhost", "127.0.0.1", "[::1]"] {
        if rest.len() >= prefix.len() && rest.is_char_boundary(prefix.len()) {
            let (head, tail) = rest.split_at(prefix.len());
            if head.eq_ignore_ascii_case(prefix)
                && matches!(tail.bytes().next(), None | Some(b':' | b'/' | b'?'))
            {
                return true;
            }
        }
    }
    false
}

fn is_bare_public_hub_host(trimmed: &str) -> bool {
    const HOST: &str = "mesh.exadev.io";
    if trimmed.len() >= HOST.len() && trimmed.is_char_boundary(HOST.len()) {
        let (head, tail) = trimmed.split_at(HOST.len());
        if head.eq_ignore_ascii_case(HOST)
            && matches!(tail.bytes().next(), None | Some(b'/' | b'?' | b'#'))
        {
            return true;
        }
    }
    false
}

pub(crate) fn extract_host_and_port(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_actor = if let Some((actor_part, rest)) = trimmed.split_once('@')
        && !actor_part.contains("://")
        && actor_part.parse::<ActorId>().is_ok()
    {
        rest.trim()
    } else {
        trimmed
    };
    let mut after_scheme = without_actor;
    for scheme in ["wss://", "ws://", "https://", "http://", "tls://", "tcp://"] {
        if let Some(rest) = strip_scheme_ci(without_actor, scheme) {
            after_scheme = rest;
            break;
        }
    }
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme)
        .trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].trim();
        if host.is_empty() {
            return None;
        }
        let suffix = &rest[end + 1..];
        let port = if let Some(port_str) = suffix.strip_prefix(':') {
            Some(port_str.parse::<u16>().ok()?)
        } else if suffix.is_empty() {
            None
        } else {
            return None;
        };
        return Some((host.to_owned(), port));
    }
    if authority.parse::<std::net::IpAddr>().is_ok() {
        return Some((authority.to_owned(), None));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':')
        && !host.contains(':')
    {
        let host = host.trim();
        if host.is_empty() {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_owned(), Some(port)));
    }
    Some((authority.to_owned(), None))
}

/// Returns `true` when `addr` targets a loopback host (`127.0.0.0/8`, `::1`, or `localhost`).
#[must_use]
pub fn is_loopback_hub(addr: &str) -> bool {
    let Some((host, _)) = extract_host_and_port(addr) else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_data_dir_prefers_explicit_then_env_then_home() {
        let explicit = PathBuf::from("/tmp/explicit-gitiverse");
        assert_eq!(resolve_data_dir(Some(&explicit)).unwrap(), explicit);
        let default_dir = resolve_data_dir(None).unwrap();
        assert!(!default_dir.as_os_str().is_empty());
    }

    #[test]
    fn config_round_trips_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = NodeConfig::with_data_dir(tmp.path());
        cfg.enable_relay_hub = true;
        cfg.ws_listen_addr = Some("127.0.0.1:9419".to_owned());
        cfg.web_listen_addr = Some("127.0.0.1:9420".to_owned());
        cfg.upstream_hubs = vec!["127.0.0.1:9420".to_owned()];
        cfg.ci.enabled = true;
        cfg.ci.allow_local_process = true;
        cfg.save().unwrap();

        let loaded = NodeConfig::load_or_default(tmp.path()).unwrap();
        assert_eq!(loaded, cfg);
    }

    #[test]
    fn legacy_toml_without_tailscale_or_auto_dial_deserialises_with_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy_toml = format!(
            concat!(
                "data_dir = {:?}\n",
                "listen_addr = \"127.0.0.1:9418\"\n",
                "require_client_cert = true\n",
                "ws_use_tls = false\n",
                "enable_relay_hub = false\n",
                "upstream_hubs = [\"127.0.0.1:9420\"]\n",
                "auto_approve_capability_requests = false\n",
                "\n",
                "[lan_discovery]\n",
                "enabled = false\n",
                "multicast_group = \"239.255.77.77\"\n",
                "port = 47777\n",
                "interface = \"0.0.0.0\"\n",
                "bind_addr = \"0.0.0.0\"\n",
                "multicast_loop = true\n",
                "announce_interval_ms = 5000\n",
                "\n",
                "[mailbox_limits]\n",
                "enabled = true\n",
                "max_logs = 256\n",
                "max_log_bytes = 4194304\n",
                "max_entry_bytes = 524288\n",
                "read_batch = 64\n",
                "\n",
                "[ci]\n",
                "enabled = false\n",
                "allow_local_process = false\n",
                "allowed_repos = []\n",
                "allowed_signers = []\n",
                "trusted_runners = []\n",
                "container_fallback = false\n",
            ),
            tmp.path()
        );
        std::fs::write(NodeConfig::config_file_path(tmp.path()), legacy_toml).unwrap();

        let loaded = NodeConfig::load_or_default(tmp.path()).unwrap();
        assert_eq!(loaded.tailscale, TailscaleConfig::default());
        assert!(!loaded.tailscale.enabled);
        assert!(loaded.auto_dial_discovered_peers);
        assert!(!loaded.event_driven_sync);
        assert_eq!(loaded.background_sync_interval_secs, None);
        assert_eq!(loaded.web_listen_addr, None);
        assert_eq!(loaded.upstream_hubs, vec!["127.0.0.1:9420".to_owned()]);
    }

    #[test]
    fn interactive_defaults_enable_zero_config_discovery() {
        let cfg = NodeConfig::interactive_defaults("/tmp/gitiverse-interactive");
        assert_eq!(cfg.listen_addr, DEFAULT_INTERACTIVE_LISTEN_ADDR);
        assert_eq!(
            cfg.web_listen_addr.as_deref(),
            Some(DEFAULT_WEB_LISTEN_ADDR)
        );
        assert_eq!(cfg.upstream_hubs, vec![DEFAULT_PUBLIC_HUB.to_owned()]);
        assert!(cfg.lan_discovery.enabled);
        assert!(cfg.tailscale.enabled);
        assert!(cfg.auto_dial_discovered_peers);
        assert!(cfg.event_driven_sync);
        assert_eq!(cfg.background_sync_interval_secs, Some(30));

        let hermetic = NodeConfig::with_data_dir("/tmp/gitiverse-hermetic");
        assert_eq!(hermetic.listen_addr, DEFAULT_LISTEN_ADDR);
        assert_eq!(hermetic.web_listen_addr, None);
        assert!(hermetic.upstream_hubs.is_empty());
        assert!(!hermetic.lan_discovery.enabled);
        assert!(!hermetic.tailscale.enabled);
        assert!(hermetic.auto_dial_discovered_peers);
        assert!(!hermetic.event_driven_sync);
        assert_eq!(hermetic.background_sync_interval_secs, None);

        let tmp = tempfile::tempdir().unwrap();
        let initialized = NodeConfig::load_or_init_interactive(tmp.path()).unwrap();
        assert_eq!(
            initialized.web_listen_addr.as_deref(),
            Some(DEFAULT_WEB_LISTEN_ADDR)
        );
        assert!(NodeConfig::config_file_path(tmp.path()).exists());
    }

    #[test]
    fn normalize_hub_url_handles_schemes_loopback_and_bare_public_host() {
        assert_eq!(
            normalize_hub_url("  https://mesh.exadev.io/  "),
            "wss://mesh.exadev.io/"
        );
        assert_eq!(
            normalize_hub_url("http://mesh.exadev.io"),
            "wss://mesh.exadev.io"
        );
        assert_eq!(
            normalize_hub_url("http://mesh.exadev.io/"),
            "wss://mesh.exadev.io/"
        );
        assert_eq!(
            normalize_hub_url("http://example.com:8443/hub"),
            "wss://example.com:8443/hub"
        );
        assert_eq!(normalize_hub_url("http://localhost"), "ws://localhost");
        assert_eq!(
            normalize_hub_url("http://localhost:9419/ws"),
            "ws://localhost:9419/ws"
        );
        assert_eq!(
            normalize_hub_url("http://127.0.0.1:9419"),
            "ws://127.0.0.1:9419"
        );
        assert_eq!(normalize_hub_url("http://[::1]:9419/"), "ws://[::1]:9419/");
        assert_eq!(
            normalize_hub_url("http://localhost.evil.com"),
            "wss://localhost.evil.com"
        );
        assert_eq!(normalize_hub_url("mesh.exadev.io"), "wss://mesh.exadev.io");
        assert_eq!(
            normalize_hub_url("mesh.exadev.io/room"),
            "wss://mesh.exadev.io/room"
        );
        assert_eq!(
            normalize_hub_url("wss://mesh.exadev.io/"),
            "wss://mesh.exadev.io/"
        );
        assert_eq!(
            normalize_hub_url("ws://127.0.0.1:9419"),
            "ws://127.0.0.1:9419"
        );
        assert_eq!(normalize_hub_url("127.0.0.1:9420"), "127.0.0.1:9420");
        assert_eq!(normalize_hub_url("hub.internal:9418"), "hub.internal:9418");
    }

    #[test]
    fn is_loopback_hub_detects_local_vs_remote() {
        assert!(is_loopback_hub("127.0.0.1:9420"));
        assert!(is_loopback_hub("ws://127.0.0.1:9419"));
        assert!(is_loopback_hub("wss://localhost:9419/"));
        assert!(is_loopback_hub("[::1]:9418"));
        assert!(!is_loopback_hub("wss://mesh.exadev.io/"));
        assert!(!is_loopback_hub("100.64.0.10:9418"));
    }

    #[test]
    fn partial_ci_toml_parses_with_defaults_for_omitted_fields() {
        let raw = r#"
data_dir = "/tmp/gitiverse-ci-test"
listen_addr = "127.0.0.1:9418"

[ci]
enabled = true
allow_local_process = true
"#;
        let parsed: NodeConfig = toml::from_str(raw).unwrap();
        assert!(parsed.ci.enabled);
        assert!(parsed.ci.allow_local_process);
        assert!(parsed.ci.allowed_repos.is_empty());
        assert!(parsed.ci.allowed_signers.is_empty());
        assert!(parsed.ci.trusted_runners.is_empty());
        assert!(!parsed.ci.container_fallback);
    }
}
