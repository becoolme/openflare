//! The runner's half of public TCP (containers-public-tcp-design §5.1):
//! `<public tcp dir>/public-tcp.json`, read by `of-tcp-ingress`, and the
//! ingress's `public-tcp-status.json`, folded into the container status.
//!
//! The runner is the only writer of the map; the ingress never gets write
//! access to anything here. Written atomically (0640) and only when its
//! content changes. Entries do not depend on readiness: a listener that
//! opened and closed with every restart would churn and free its port for
//! other host processes; with no ready replica the per-port socket simply
//! closes the connection.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use of_container_gateway::public_tcp::{
    PublicTcpMap, PublicTcpMapEntry, PublicTcpStatus, PUBLIC_TCP_MAP_FILE, PUBLIC_TCP_VERSION,
    STATE_BIND_FAILED, STATE_LISTENING,
};

use super::model::{PublicTcpEntry, PublicTcpRejection};
use super::status::PublicTcpExposureStatus;

pub struct PublicTcpMapWriter {
    path: PathBuf,
    last: Option<PublicTcpMap>,
}

impl PublicTcpMapWriter {
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(PUBLIC_TCP_MAP_FILE),
            last: None,
        }
    }

    pub fn write(&mut self, map: PublicTcpMap) -> Result<bool, String> {
        if self.last.as_ref() == Some(&map) {
            return Ok(false);
        }
        map.validate()?;
        let bytes = serde_json::to_vec(&map).map_err(|error| error.to_string())?;
        of_securefs::atomic_write(&self.path, &bytes, 0o640)
            .map_err(|error| format!("public tcp map write failed: {error}"))?;
        self.last = Some(map);
        Ok(true)
    }
}

/// Listener state per host port as last reported by the ingress. A
/// missing, unreadable or malformed file reads as "no report yet".
pub fn read_ingress_status(path: Option<&Path>) -> BTreeMap<u16, (String, Option<String>)> {
    let Some(path) = path else {
        return BTreeMap::new();
    };
    let Ok(bytes) = std::fs::read(path) else {
        return BTreeMap::new();
    };
    match PublicTcpStatus::parse(&bytes) {
        Ok(status) => status
            .entries
            .into_iter()
            .map(|e| (e.host_port, (e.state, e.error)))
            .collect(),
        Err(error) => {
            tracing::warn!(%error, "ignoring public tcp status");
            BTreeMap::new()
        }
    }
}

/// Per container (tenant, container) → exposure states.
pub fn exposure_status(
    enabled: bool,
    accepted: &[PublicTcpEntry],
    rejected: &[PublicTcpRejection],
    ingress: &BTreeMap<u16, (String, Option<String>)>,
) -> BTreeMap<(String, String), Vec<PublicTcpExposureStatus>> {
    let mut out: BTreeMap<(String, String), Vec<PublicTcpExposureStatus>> = BTreeMap::new();
    for entry in accepted {
        let (state, error) = if !enabled {
            ("unavailable", None)
        } else {
            match ingress.get(&entry.host_port) {
                Some((state, _)) if state == STATE_LISTENING => ("listening", None),
                Some((state, error)) if state == STATE_BIND_FAILED => {
                    ("bind_failed", error.clone())
                }
                _ => ("pending", None),
            }
        };
        out.entry((entry.tenant_id.clone(), entry.container_id.clone()))
            .or_default()
            .push(PublicTcpExposureStatus {
                port_name: entry.port_name.clone(),
                host_port: entry.host_port,
                state,
                error,
            });
    }
    for r in rejected {
        out.entry((r.tenant_id.clone(), r.container_id.clone()))
            .or_default()
            .push(PublicTcpExposureStatus {
                port_name: r.port_name.clone(),
                host_port: r.host_port,
                state: "skipped",
                error: Some(r.reason.clone()),
            });
    }
    for list in out.values_mut() {
        list.sort_by(|a, b| a.port_name.cmp(&b.port_name));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use of_container_gateway::public_tcp::PublicTcpStatusEntry;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn writes_only_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = PublicTcpMapWriter::new(dir.path());
        let map = PublicTcpMap {
            version: PUBLIC_TCP_VERSION,
            entries: vec![],
        };
        assert!(writer.write(map.clone()).unwrap());
        assert!(!writer.write(map).unwrap());
        let path = dir.path().join(PUBLIC_TCP_MAP_FILE);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    #[test]
    fn folds_ingress_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let status = PublicTcpStatus {
            version: PUBLIC_TCP_VERSION,
            entries: vec![
                PublicTcpStatusEntry {
                    host_port: 20000,
                    state: STATE_LISTENING.into(),
                    error: None,
                },
                PublicTcpStatusEntry {
                    host_port: 20001,
                    state: STATE_BIND_FAILED.into(),
                    error: Some("in use".into()),
                },
            ],
        };
        std::fs::write(&path, serde_json::to_vec(&status).unwrap()).unwrap();
        let ingress = read_ingress_status(Some(&path));
        let entry = |port: u16, name: &str| PublicTcpEntry {
            host_port: port,
            tenant_id: "t1".into(),
            container_id: "c1".into(),
            port_name: name.into(),
            allow_cidrs: vec!["0.0.0.0/0".into()],
        };
        let accepted = vec![entry(20000, "a"), entry(20001, "b"), entry(20002, "c")];
        let rejected = vec![PublicTcpRejection {
            tenant_id: "t1".into(),
            container_id: "c1".into(),
            port_name: "d".into(),
            host_port: 20003,
            reason: "port is not tcp".into(),
        }];
        let out = exposure_status(true, &accepted, &rejected, &ingress);
        let states: Vec<&str> = out[&("t1".into(), "c1".into())]
            .iter()
            .map(|s| s.state)
            .collect();
        assert_eq!(states, ["listening", "bind_failed", "pending", "skipped"]);
        let off = exposure_status(false, &accepted, &[], &ingress);
        assert!(off[&("t1".into(), "c1".into())]
            .iter()
            .all(|s| s.state == "unavailable"));
        assert!(read_ingress_status(Some(&dir.path().join("missing"))).is_empty());
    }
}
