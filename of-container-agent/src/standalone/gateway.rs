//! The runner's half of the project gateway (containers-unified-design §8.9):
//! `<gateway map dir>/map.json`, read by `of-container-gateway`.
//!
//! The runner is the only writer; the gateway never gets write access to
//! anything here. Written atomically (0640) and only when its content
//! changes.

use std::path::{Path, PathBuf};

pub use of_container_gateway::map::{
    ContainerEntry, GatewayMap, InstanceEntry, NetworkEntry, MAP_FILE, MAP_VERSION,
};

pub struct GatewayMapWriter {
    path: PathBuf,
    last: Option<GatewayMap>,
}

impl GatewayMapWriter {
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(MAP_FILE),
            last: None,
        }
    }

    pub fn write(&mut self, map: GatewayMap) -> Result<bool, String> {
        if self.last.as_ref() == Some(&map) {
            return Ok(false);
        }
        map.validate()?;
        let bytes = serde_json::to_vec(&map).map_err(|error| error.to_string())?;
        of_securefs::atomic_write(&self.path, &bytes, 0o640)
            .map_err(|error| format!("gateway map write failed: {error}"))?;
        self.last = Some(map);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use of_container_gateway::map::EgressMode;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn writes_only_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = GatewayMapWriter::new(dir.path());
        let map = GatewayMap {
            version: MAP_VERSION,
            networks: vec![],
        };
        assert!(writer.write(map.clone()).unwrap());
        assert!(!writer.write(map).unwrap());
        let path = dir.path().join(MAP_FILE);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        let parsed = GatewayMap::parse(&std::fs::read(&path).unwrap()).unwrap();
        assert!(parsed.networks.is_empty());
    }

    #[test]
    fn rejects_duplicate_names_and_addresses_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = GatewayMapWriter::new(dir.path());
        let entry = |name: &str, ip: Ipv4Addr| ContainerEntry {
            name: name.into(),
            instances: vec![InstanceEntry { ip, ready: true }],
        };
        let map_with = |containers: Vec<ContainerEntry>| GatewayMap {
            version: MAP_VERSION,
            networks: vec![NetworkEntry {
                tenant_id: "team_a".into(),
                network_id: "env_1".into(),
                subnet: Ipv4Addr::new(10, 200, 0, 0),
                gateway: Ipv4Addr::new(10, 200, 0, 1),
                egress: EgressMode::Internet,
                containers,
            }],
        };

        // Same name twice in one network: rejected, nothing written.
        let duplicate_name = map_with(vec![
            entry("api", Ipv4Addr::new(10, 200, 0, 2)),
            entry("api", Ipv4Addr::new(10, 200, 0, 3)),
        ]);
        let error = writer.write(duplicate_name).unwrap_err();
        assert!(error.contains("duplicate"), "{error}");
        assert!(!dir.path().join(MAP_FILE).exists());

        // Same instance address under two names: also rejected.
        let duplicate_address = map_with(vec![
            entry("api", Ipv4Addr::new(10, 200, 0, 2)),
            entry("redis", Ipv4Addr::new(10, 200, 0, 2)),
        ]);
        let error = writer.write(duplicate_address).unwrap_err();
        assert!(error.contains("duplicate"), "{error}");
        assert!(!dir.path().join(MAP_FILE).exists());

        // A valid map still writes afterwards (the writer is not poisoned).
        let valid = map_with(vec![
            entry("api", Ipv4Addr::new(10, 200, 0, 2)),
            entry("redis", Ipv4Addr::new(10, 200, 0, 3)),
        ]);
        assert!(writer.write(valid).unwrap());
        assert!(dir.path().join(MAP_FILE).exists());
    }
}
