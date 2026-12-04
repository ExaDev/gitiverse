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

/// Default listen address for mutual-TLS wire-mesh connections.
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:9418";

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

/// Persistent configuration for a `gitiverse` node daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    pub listen_addr: String,
    pub require_client_cert: bool,
    pub ws_listen_addr: Option<String>,
    pub ws_use_tls: bool,
    pub lan_discovery: LanConfig,
    pub enable_relay_hub: bool,
    pub mailbox_limits: MailboxLimitsConfig,
    #[serde(alias = "relay_hubs")]
    pub upstream_hubs: Vec<String>,
    pub ci: CiConfig,
    pub socket_path: Option<PathBuf>,
    pub auto_approve_capability_requests: bool,
}

impl NodeConfig {
    /// Creates default configuration rooted at `data_dir`.
    #[must_use]
    pub fn with_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            listen_addr: DEFAULT_LISTEN_ADDR.to_owned(),
            require_client_cert: true,
            ws_listen_addr: None,
            ws_use_tls: false,
            lan_discovery: LanConfig::default(),
            enable_relay_hub: false,
            mailbox_limits: MailboxLimitsConfig::default(),
            upstream_hubs: Vec::new(),
            ci: CiConfig::default(),
            socket_path: None,
            auto_approve_capability_requests: false,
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
        cfg.upstream_hubs = vec!["127.0.0.1:9420".to_owned()];
        cfg.ci.enabled = true;
        cfg.ci.allow_local_process = true;
        cfg.save().unwrap();

        let loaded = NodeConfig::load_or_default(tmp.path()).unwrap();
        assert_eq!(loaded, cfg);
    }
}
