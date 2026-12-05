//! The runner's half of the project gateway (containers-unified-design §8.9):
//! `<gateway map dir>/map.json`, read by `vrt-container-gateway`.
//!
//! The runner is the only writer; the gateway never gets write access to
//! anything here. Written atomically (0640) and only when its content
//! changes.

use std::path::{Path, PathBuf};

pub use vrt_container_gateway::map::{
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
        vrt_securefs::atomic_write(&self.path, &bytes, 0o640)
            .map_err(|error| format!("gateway map write failed: {error}"))?;
        self.last = Some(map);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
