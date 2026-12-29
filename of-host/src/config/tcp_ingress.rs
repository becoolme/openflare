//! `[tcpIngress]` — public TCP ports handed to Worker `connect()` handlers.
//! Absent (and `OF_TCP_INGRESS_PORTS` unset) the feature is off: no
//! listener, no map file, the capability is not reported and a worker's
//! `tcpRoutes` are ignored.

use super::ConfigError;
use serde::Deserialize;
use std::path::PathBuf;

/// Default directory of the worker TCP map file and per-port sockets.
pub const DEFAULT_TCP_INGRESS_DIR: &str = "/run/openflare/worker-tcp";
/// Largest port range a node may offer (one listener per port).
pub const MAX_TCP_INGRESS_PORTS: u32 = 8192;

/// `[tcpIngress]` — public TCP ports handed to Worker `connect()`
/// handlers. of-host binds one unix socket per route port under `dir`
/// and writes `dir/public-tcp.json`; a separate `of-tcp-ingress` process
/// in the host network namespace owns the public listeners, allow-lists
/// and per-IP limits, and splices each accepted connection to that socket.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TcpIngressConfig {
    /// Inclusive public port range `FROM-TO` (both >= 1024) this node
    /// accepts routes in. Reported to the plane, which allocates inside it.
    pub ports: String,
    /// Map file + socket directory, shared with `of-tcp-ingress`.
    #[serde(default = "TcpIngressConfig::default_dir")]
    pub dir: PathBuf,
    /// Close a connection after this long with no bytes either way.
    #[serde(default = "TcpIngressConfig::default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    /// Hard cap on one connection's lifetime.
    #[serde(default = "TcpIngressConfig::default_max_lifetime_ms")]
    pub max_lifetime_ms: u64,
    /// Bound on wake + route resolution + connecting to the worker.
    #[serde(default = "TcpIngressConfig::default_accept_timeout_ms")]
    pub accept_timeout_ms: u64,
    /// Concurrent connections per tenant.
    #[serde(default = "TcpIngressConfig::default_max_per_tenant")]
    pub max_connections_per_tenant: usize,
    /// Concurrent connections across the node.
    #[serde(default = "TcpIngressConfig::default_max_connections")]
    pub max_connections: usize,
}

impl TcpIngressConfig {
    fn default_dir() -> PathBuf {
        PathBuf::from(DEFAULT_TCP_INGRESS_DIR)
    }
    fn default_idle_timeout_ms() -> u64 {
        300_000
    }
    fn default_max_lifetime_ms() -> u64 {
        24 * 3_600_000
    }
    fn default_accept_timeout_ms() -> u64 {
        30_000
    }
    fn default_max_per_tenant() -> usize {
        256
    }
    fn default_max_connections() -> usize {
        4096
    }

    /// Enabled from the environment alone, every other field defaulted.
    pub fn from_ports(ports: String) -> Self {
        Self {
            ports,
            dir: Self::default_dir(),
            idle_timeout_ms: Self::default_idle_timeout_ms(),
            max_lifetime_ms: Self::default_max_lifetime_ms(),
            accept_timeout_ms: Self::default_accept_timeout_ms(),
            max_connections_per_tenant: Self::default_max_per_tenant(),
            max_connections: Self::default_max_connections(),
        }
    }

    /// The parsed range. `None` = not `FROM-TO`, a port below 1024,
    /// `FROM > TO`, or more than [`MAX_TCP_INGRESS_PORTS`] ports.
    pub fn range(&self) -> Option<snapshot_protocol::cell_capabilities::TcpIngressCapability> {
        let (from, to) = self.ports.trim().split_once('-')?;
        let from: u16 = from.trim().parse().ok()?;
        let to: u16 = to.trim().parse().ok()?;
        let cap = snapshot_protocol::cell_capabilities::TcpIngressCapability {
            port_range: [from, to],
        };
        (cap.valid() && u32::from(to) - u32::from(from) < MAX_TCP_INGRESS_PORTS).then_some(cap)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.range().is_none() {
            return Err(ConfigError::Invalid(
                "tcpIngress.ports must be FROM-TO with 1024 <= FROM <= TO, at most 8192 ports",
            ));
        }
        if !self.dir.is_absolute() {
            return Err(ConfigError::InsecureDir("tcpIngress.dir"));
        }
        if !(1_000..=7 * 24 * 3_600_000).contains(&self.idle_timeout_ms)
            || !(1_000..=30 * 24 * 3_600_000).contains(&self.max_lifetime_ms)
            || !(100..=120_000).contains(&self.accept_timeout_ms)
        {
            return Err(ConfigError::Invalid(
                "tcpIngress timeouts out of bounds (idle 1s..7d, lifetime 1s..30d, accept 100ms..120s)",
            ));
        }
        if !(1..=65_536).contains(&self.max_connections_per_tenant)
            || !(1..=65_536).contains(&self.max_connections)
        {
            return Err(ConfigError::Invalid(
                "tcpIngress connection caps must be 1..=65536",
            ));
        }
        Ok(())
    }
}

/// Validate the optional section (absent = off = valid).
pub(super) fn validate(tcp_ingress: Option<&TcpIngressConfig>) -> Result<(), ConfigError> {
    tcp_ingress.map_or(Ok(()), TcpIngressConfig::validate)
}

/// `OF_TCP_INGRESS_PORTS=FROM-TO` (the node installer's opt-in) enables
/// inbound TCP with defaults, or overrides the toml range. Empty or unset
/// leaves the toml as is.
pub(super) fn apply_env(tcp_ingress: &mut Option<TcpIngressConfig>) {
    let Ok(v) = std::env::var("OF_TCP_INGRESS_PORTS") else {
        return;
    };
    let v = v.trim();
    if v.is_empty() {
        return;
    }
    match tcp_ingress.as_mut() {
        Some(tcp) => tcp.ports = v.to_string(),
        None => *tcp_ingress = Some(TcpIngressConfig::from_ports(v.to_string())),
    }
}
