use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use wire_mesh_wire::identity::DeviceId;

use crate::config::{TailscaleConfig, extract_host_and_port};
use crate::error::NodeError;
use crate::sync::NodeRuntime;

const MAX_CONCURRENT_PROBES: usize = 8;
const MAX_PROBE_BACKOFF: Duration = Duration::from_secs(1_800);
const CLI_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const MACOS_TAILSCALE_CLI_PATH: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";

/// Summary of one peer returned by `tailscale status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscalePeer {
    pub dns_name: Option<String>,
    pub tailscale_ips: Vec<String>,
    pub online: bool,
}

/// Snapshot of the local node's Tailscale IPs and tailnet peers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TailscaleSnapshot {
    pub self_ips: Vec<String>,
    pub peers: Vec<TailscalePeer>,
}

/// Parses raw JSON output from `tailscale status --json` into a [`TailscaleSnapshot`].
pub fn parse_tailscale_status_json(raw: &str) -> Result<TailscaleSnapshot, NodeError> {
    let root: serde_json::Value = serde_json::from_str(raw)?;
    let obj = root.as_object().ok_or_else(|| {
        NodeError::InvalidInput("tailscale status JSON root must be an object".to_owned())
    })?;

    let self_ips = obj
        .get("Self")
        .and_then(serde_json::Value::as_object)
        .map(extract_tailscale_ips)
        .unwrap_or_default();

    let mut peers = Vec::new();
    if let Some(peer_map) = obj.get("Peer").and_then(serde_json::Value::as_object) {
        for entry in peer_map.values() {
            let Some(peer_obj) = entry.as_object() else {
                continue;
            };
            let online = peer_obj
                .get("Online")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let tailscale_ips = extract_tailscale_ips(peer_obj);
            let dns_name = peer_obj
                .get("DNSName")
                .and_then(serde_json::Value::as_str)
                .map(|s| s.trim().trim_end_matches('.'))
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            peers.push(TailscalePeer {
                dns_name,
                tailscale_ips,
                online,
            });
        }
    }

    Ok(TailscaleSnapshot { self_ips, peers })
}

fn extract_tailscale_ips(obj: &serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    obj.get("TailscaleIPs")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Returns `true` when `addr` refers to an RFC 6598 CGNAT `100.64.0.0/10` address or a `*.ts.net` MagicDNS hostname.
#[must_use]
pub fn is_tailscale_address(addr: &str) -> bool {
    let Some((host, _)) = extract_host_and_port(addr) else {
        return false;
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_cgnat_v4(v4),
            IpAddr::V6(_) => false,
        };
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower.ends_with(".ts.net")
}

fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] & 0b1100_0000) == 64
}

/// Source of Tailscale tailnet peer status snapshots (abstracted for testing).
#[async_trait::async_trait]
pub trait TailscaleProvider: Send + Sync {
    async fn status(&self) -> Result<Option<TailscaleSnapshot>, NodeError>;
}

/// Queries the local `tailscale` CLI (`tailscale status --json`), returning `Ok(None)` cleanly if Tailscale is absent or stopped.
#[derive(Debug, Clone, Copy, Default)]
pub struct CliTailscaleProvider;

#[async_trait::async_trait]
impl TailscaleProvider for CliTailscaleProvider {
    async fn status(&self) -> Result<Option<TailscaleSnapshot>, NodeError> {
        let output = match run_tailscale_status("tailscale").await {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if cfg!(target_os = "macos") {
                    match run_tailscale_status(MACOS_TAILSCALE_CLI_PATH).await {
                        Ok(out) => out,
                        Err(_) => return Ok(None),
                    }
                } else {
                    return Ok(None);
                }
            }
            Err(_) => return Ok(None),
        };
        let Some(output) = output else {
            return Ok(None);
        };
        if !output.status.success() {
            return Ok(None);
        }
        let Ok(stdout) = std::str::from_utf8(&output.stdout) else {
            return Ok(None);
        };
        let Ok(root) = serde_json::from_str::<serde_json::Value>(stdout) else {
            return Ok(None);
        };
        if let Some(state) = root.get("BackendState").and_then(serde_json::Value::as_str)
            && state != "Running"
        {
            return Ok(None);
        }
        Ok(Some(parse_tailscale_status_json(stdout)?))
    }
}

async fn run_tailscale_status(
    program: &str,
) -> Result<Option<std::process::Output>, std::io::Error> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(["status", "--json"]);
    match tokio::time::timeout(CLI_STATUS_TIMEOUT, cmd.output()).await {
        Ok(res) => res.map(Some),
        Err(_) => Ok(None),
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ProbeBackoff {
    failures: u32,
    next_retry_at: Option<tokio::time::Instant>,
}

impl ProbeBackoff {
    fn is_cooled_down(&self, now: tokio::time::Instant) -> bool {
        self.next_retry_at.is_none_or(|until| now >= until)
    }

    fn record_failure(&mut self, poll_interval: Duration, now: tokio::time::Instant) {
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.min(6);
        let delay = poll_interval
            .saturating_mul(1u32 << shift)
            .min(MAX_PROBE_BACKOFF);
        self.next_retry_at = Some(now + delay);
    }
}

fn pick_preferred_tailscale_ip(ips: &[String]) -> Option<&str> {
    let non_empty = || {
        ips.iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    non_empty()
        .find(|entry| {
            entry.parse::<Ipv4Addr>().is_ok()
                || matches!(entry.parse::<SocketAddr>(), Ok(SocketAddr::V4(_)))
        })
        .or_else(|| non_empty().next())
}

fn format_probe_target(entry: &str, default_port: u16) -> Option<String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.parse::<SocketAddr>().is_ok() {
        return Some(trimmed.to_owned());
    }
    if default_port == 0 {
        return None;
    }
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        return Some(format!("[{trimmed}]:{default_port}"));
    }
    Some(format!("{trimmed}:{default_port}"))
}

/// Spawns the background Tailscale peer discovery and bounded mTLS probing loop.
pub fn spawn_tailscale_discovery(
    runtime: Arc<NodeRuntime>,
    config: TailscaleConfig,
    provider: Arc<dyn TailscaleProvider>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let poll_interval = Duration::from_secs(config.poll_interval_secs.max(1));
        let probe_timeout = Duration::from_millis(config.probe_timeout_ms.max(1));
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
        let backoff: Arc<StdMutex<HashMap<String, ProbeBackoff>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = poll_once(&runtime, &config, &*provider, &semaphore, &backoff, poll_interval, probe_timeout) => {}
            }
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(poll_interval) => {}
            }
        }
    })
}

async fn poll_once(
    runtime: &Arc<NodeRuntime>,
    config: &TailscaleConfig,
    provider: &dyn TailscaleProvider,
    semaphore: &Arc<Semaphore>,
    backoff: &Arc<StdMutex<HashMap<String, ProbeBackoff>>>,
    poll_interval: Duration,
    probe_timeout: Duration,
) {
    let Ok(Some(snapshot)) = provider.status().await else {
        return;
    };

    let self_targets: HashSet<String> = snapshot
        .self_ips
        .iter()
        .filter_map(|ip| format_probe_target(ip, config.port))
        .collect();
    let own_listen_addrs: HashSet<String> =
        runtime.listen_addrs.read().await.iter().cloned().collect();
    let active_devices = runtime.active_direct_device_ids().await;
    let connected_addrs = connected_direct_addresses(runtime, &active_devices).await;
    let now = tokio::time::Instant::now();

    let mut targets = BTreeSet::new();
    for peer in &snapshot.peers {
        if !peer.online {
            continue;
        }
        let Some(selected) = pick_preferred_tailscale_ip(&peer.tailscale_ips) else {
            continue;
        };
        if snapshot
            .self_ips
            .iter()
            .any(|self_ip| self_ip.trim() == selected)
        {
            continue;
        }
        let Some(probe_target) = format_probe_target(selected, config.port) else {
            continue;
        };
        if self_targets.contains(&probe_target) || own_listen_addrs.contains(&probe_target) {
            continue;
        }
        if connected_addrs.contains(&probe_target) {
            continue;
        }
        let ready = {
            let map = backoff.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&probe_target)
                .is_none_or(|state| state.is_cooled_down(now))
        };
        if ready {
            targets.insert(probe_target);
        }
    }

    let mut handles = Vec::with_capacity(targets.len());
    for target in targets {
        let rt = Arc::clone(runtime);
        let sem = Arc::clone(semaphore);
        let backoff_map = Arc::clone(backoff);
        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            if rt.is_direct_target_connected(&target).await {
                let mut map = backoff_map.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&target);
                return;
            }
            let outcome = tokio::time::timeout(probe_timeout, rt.connect_peer(&target, None)).await;
            let mut map = backoff_map.lock().unwrap_or_else(|e| e.into_inner());
            match outcome {
                Ok(Ok(_actor)) => {
                    map.remove(&target);
                }
                Ok(Err(_)) | Err(_) => {
                    let entry = map.entry(target).or_default();
                    entry.record_failure(poll_interval, tokio::time::Instant::now());
                }
            }
        }));
    }

    for handle in handles {
        let _ = handle.await;
    }
}

async fn connected_direct_addresses(
    runtime: &NodeRuntime,
    active_devices: &BTreeSet<DeviceId>,
) -> HashSet<String> {
    let mut addrs = HashSet::new();
    {
        let direct = runtime.direct_sessions.read().await;
        for sess in direct.iter() {
            if !sess.is_closed()
                && let Some(addr) = &sess.address
            {
                addrs.insert(addr.clone());
            }
        }
    }
    if !active_devices.is_empty()
        && let Ok(known) = runtime.peers.list().await
    {
        for rec in known {
            if active_devices.contains(rec.actor_id.as_device_id()) {
                for addr in rec.addresses {
                    addrs.insert(addr);
                }
            }
        }
    }
    addrs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tailscale_status_json_including_trailing_dots_and_defaults() {
        let raw = r#"{
            "BackendState": "Running",
            "Self": {
                "TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"]
            },
            "Peer": {
                "nodekey:one": {
                    "DNSName": "desktop.tail1234.ts.net.",
                    "TailscaleIPs": ["100.64.0.2", "fd7a:115c:a1e0::2"],
                    "Online": true
                },
                "nodekey:two": {
                    "DNSName": "",
                    "TailscaleIPs": ["100.64.0.3"]
                }
            }
        }"#;
        let snap = parse_tailscale_status_json(raw).unwrap();
        assert_eq!(snap.self_ips, vec!["100.64.0.1", "fd7a:115c:a1e0::1"]);
        assert_eq!(snap.peers.len(), 2);
        assert_eq!(
            snap.peers[0],
            TailscalePeer {
                dns_name: Some("desktop.tail1234.ts.net".to_owned()),
                tailscale_ips: vec!["100.64.0.2".to_owned(), "fd7a:115c:a1e0::2".to_owned()],
                online: true,
            }
        );
        assert_eq!(
            snap.peers[1],
            TailscalePeer {
                dns_name: None,
                tailscale_ips: vec!["100.64.0.3".to_owned()],
                online: false,
            }
        );
    }

    #[test]
    fn parses_tailscale_status_json_with_null_peer_and_rejects_non_object() {
        let snap = parse_tailscale_status_json(r#"{"Peer": null}"#).unwrap();
        assert!(snap.self_ips.is_empty());
        assert!(snap.peers.is_empty());

        assert!(parse_tailscale_status_json("[]").is_err());
    }

    #[test]
    fn detects_cgnat_and_magicdns_tailscale_addresses() {
        assert!(is_tailscale_address("100.64.0.1"));
        assert!(is_tailscale_address("100.64.0.1:9418"));
        assert!(is_tailscale_address("100.127.255.254:9418"));
        assert!(is_tailscale_address("peer.tail1234.ts.net"));
        assert!(is_tailscale_address("peer.tail1234.ts.net:9418"));
        assert!(is_tailscale_address("wss://peer.tail1234.ts.net/"));

        assert!(!is_tailscale_address("100.63.255.255:9418"));
        assert!(!is_tailscale_address("100.128.0.0:9418"));
        assert!(!is_tailscale_address("192.168.1.20:9418"));
        assert!(!is_tailscale_address("127.0.0.1:9418"));
        assert!(!is_tailscale_address("not-ts.net:9418"));
        assert!(!is_tailscale_address("wss://mesh.exadev.io/"));
    }

    #[test]
    fn formats_probe_targets_and_prefers_ipv4() {
        let ips = vec!["fd7a:115c:a1e0::2".to_owned(), "100.64.0.5".to_owned()];
        assert_eq!(pick_preferred_tailscale_ip(&ips), Some("100.64.0.5"));
        assert_eq!(
            pick_preferred_tailscale_ip(&["fd7a:115c:a1e0::2".to_owned()]),
            Some("fd7a:115c:a1e0::2")
        );

        assert_eq!(
            format_probe_target("100.64.0.5", 9418),
            Some("100.64.0.5:9418".to_owned())
        );
        assert_eq!(
            format_probe_target("fd7a:115c:a1e0::2", 9418),
            Some("[fd7a:115c:a1e0::2]:9418".to_owned())
        );
        assert_eq!(
            format_probe_target("127.0.0.1:54321", 0),
            Some("127.0.0.1:54321".to_owned())
        );
        assert_eq!(format_probe_target("100.64.0.5", 0), None);
    }

    #[test]
    fn backoff_skips_next_tick_and_caps() {
        let poll = Duration::from_secs(30);
        let t0 = tokio::time::Instant::now();
        let mut backoff = ProbeBackoff::default();
        assert!(backoff.is_cooled_down(t0));

        backoff.record_failure(poll, t0);
        assert_eq!(backoff.failures, 1);
        assert!(!backoff.is_cooled_down(t0 + Duration::from_secs(30)));
        assert!(backoff.is_cooled_down(t0 + Duration::from_secs(60)));

        for _ in 0..10 {
            backoff.record_failure(poll, t0);
        }
        assert!(!backoff.is_cooled_down(t0 + Duration::from_secs(1_799)));
        assert!(backoff.is_cooled_down(t0 + MAX_PROBE_BACKOFF));
    }
}
