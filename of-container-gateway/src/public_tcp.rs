//! Public TCP files shared by `of-container-runner` and `of-tcp-ingress`
//! (containers-public-tcp-design §5).
//!
//! - [`PublicTcpMap`] (`public-tcp.json`): written by the runner (0640,
//!   atomic) from the verified assignment — one entry per accepted
//!   `publicTcp` exposure, present whether or not the container has a
//!   ready replica. The ingress only reads it.
//! - [`PublicTcpStatus`] (`public-tcp-status.json`): written by the ingress
//!   into its own volume — per host port, whether the listener is up. The
//!   runner only reads it and folds it into the container status.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
pub use snapshot_protocol::compute_desired::{parse_cidr, MAX_PUBLIC_TCP_ALLOW_CIDRS};

pub const PUBLIC_TCP_MAP_FILE: &str = "public-tcp.json";
pub const PUBLIC_TCP_STATUS_FILE: &str = "public-tcp-status.json";
pub const PUBLIC_TCP_VERSION: u32 = 1;
/// Hard cap on either file read from disk.
pub const MAX_PUBLIC_TCP_BYTES: u64 = 4 * 1024 * 1024;
/// One listener per entry; a cell's pool is at most this large.
pub const MAX_PUBLIC_TCP_ENTRIES: usize = 8192;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicTcpMap {
    pub version: u32,
    pub entries: Vec<PublicTcpMapEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicTcpMapEntry {
    pub host_port: u16,
    pub tenant_id: String,
    pub container_id: String,
    pub port_name: String,
    /// The runner's per container×port unix socket.
    pub socket: PathBuf,
    pub allow_cidrs: Vec<String>,
}

impl PublicTcpMap {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_PUBLIC_TCP_BYTES {
            return Err("public tcp map too large".into());
        }
        let map: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("public tcp map invalid: {error}"))?;
        map.validate()?;
        Ok(map)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != PUBLIC_TCP_VERSION {
            return Err(format!(
                "unsupported public tcp map version {}",
                self.version
            ));
        }
        if self.entries.len() > MAX_PUBLIC_TCP_ENTRIES {
            return Err("too many public tcp entries".into());
        }
        let mut ports = BTreeSet::new();
        for entry in &self.entries {
            if entry.host_port < 1024 {
                return Err(format!("hostPort {} below 1024", entry.host_port));
            }
            if !ports.insert(entry.host_port) {
                return Err(format!("hostPort {} listed twice", entry.host_port));
            }
            if !entry.socket.is_absolute()
                || entry.socket.extension().and_then(|e| e.to_str()) != Some("sock")
            {
                return Err(format!("hostPort {}: socket path invalid", entry.host_port));
            }
            if entry.allow_cidrs.is_empty() || entry.allow_cidrs.len() > MAX_PUBLIC_TCP_ALLOW_CIDRS
            {
                return Err(format!("hostPort {}: allowCidrs size", entry.host_port));
            }
            if entry.allow_cidrs.iter().any(|c| parse_cidr(c).is_none()) {
                return Err(format!("hostPort {}: allowCidrs invalid", entry.host_port));
            }
        }
        Ok(())
    }
}

/// Listener state of one host port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicTcpStatusEntry {
    pub host_port: u16,
    /// `listening` or `bind_failed`.
    pub state: String,
    /// Bind error (`errno` text) when `state` is `bind_failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicTcpStatus {
    pub version: u32,
    pub entries: Vec<PublicTcpStatusEntry>,
}

pub const STATE_LISTENING: &str = "listening";
pub const STATE_BIND_FAILED: &str = "bind_failed";

impl PublicTcpStatus {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_PUBLIC_TCP_BYTES {
            return Err("public tcp status too large".into());
        }
        let status: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("public tcp status invalid: {error}"))?;
        if status.version != PUBLIC_TCP_VERSION {
            return Err(format!(
                "unsupported public tcp status version {}",
                status.version
            ));
        }
        if status.entries.len() > MAX_PUBLIC_TCP_ENTRIES {
            return Err("too many public tcp status entries".into());
        }
        Ok(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(port: u16) -> PublicTcpMapEntry {
        PublicTcpMapEntry {
            host_port: port,
            tenant_id: "t1".into(),
            container_id: "c1".into(),
            port_name: "pg".into(),
            socket: "/run/openflare/containers/t1/c1/pg.sock".into(),
            allow_cidrs: vec!["198.51.100.7/32".into()],
        }
    }

    #[test]
    fn validates_entries() {
        let mut map = PublicTcpMap {
            version: PUBLIC_TCP_VERSION,
            entries: vec![entry(20000), entry(20001)],
        };
        let bytes = serde_json::to_vec(&map).unwrap();
        assert_eq!(PublicTcpMap::parse(&bytes).unwrap(), map);
        map.entries[1].host_port = 20000;
        assert!(map.validate().is_err(), "duplicate host port");
        map.entries[1].host_port = 22;
        assert!(map.validate().is_err(), "privileged host port");
        map.entries[1] = entry(20001);
        map.entries[1].socket = "relative.sock".into();
        assert!(map.validate().is_err(), "relative socket");
        map.entries[1] = entry(20001);
        map.entries[1].allow_cidrs = vec!["10.0.0.1/8".into()];
        assert!(map.validate().is_err(), "host bits");
        map.entries[1].allow_cidrs = vec![];
        assert!(map.validate().is_err(), "empty allow list");
    }

    #[test]
    fn status_round_trips() {
        let status = PublicTcpStatus {
            version: PUBLIC_TCP_VERSION,
            entries: vec![PublicTcpStatusEntry {
                host_port: 20000,
                state: STATE_BIND_FAILED.into(),
                error: Some("Address in use (os error 98)".into()),
            }],
        };
        let bytes = serde_json::to_vec(&status).unwrap();
        assert_eq!(PublicTcpStatus::parse(&bytes).unwrap(), status);
    }
}
