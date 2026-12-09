//! The read-only map `of-container-runner` hands to the gateway
//! (containers-unified-design §8.9): which networks exist on this cell, their
//! gateway address, and which container instance owns which address.
//!
//! The runner is the only writer (its IPAM table is the identity source, the
//! firewall pins every address to its MAC). The gateway only reads it, so a
//! compromised gateway learns names and addresses but gains no control.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
pub use snapshot_protocol::compute_desired::EgressMode;

/// Default file name inside the runner's gateway map dir.
pub const MAP_FILE: &str = "map.json";
pub const MAP_VERSION: u32 = 1;
/// Hard cap on the map read from disk.
pub const MAX_MAP_BYTES: u64 = 4 * 1024 * 1024;
const MAX_NETWORKS: usize = 4096;
const MAX_CONTAINERS: usize = 4096;
const MAX_INSTANCES: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GatewayMap {
    pub version: u32,
    pub networks: Vec<NetworkEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkEntry {
    pub tenant_id: String,
    pub network_id: String,
    /// Network address of the network's /24.
    pub subnet: Ipv4Addr,
    /// Bridge gateway (`.1`): where the gateway listens for this network.
    pub gateway: Ipv4Addr,
    pub egress: EgressMode,
    pub containers: Vec<ContainerEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerEntry {
    /// DNS label, unique within the network.
    pub name: String,
    pub instances: Vec<InstanceEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstanceEntry {
    pub ip: Ipv4Addr,
    pub ready: bool,
}

/// `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`
pub fn valid_dns_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
}

fn in_subnet(subnet: Ipv4Addr, ip: Ipv4Addr) -> bool {
    u32::from(ip) & 0xffff_ff00 == u32::from(subnet)
}

impl GatewayMap {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_MAP_BYTES {
            return Err("gateway map too large".into());
        }
        let map: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("gateway map invalid: {error}"))?;
        map.validate()?;
        Ok(map)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != MAP_VERSION {
            return Err(format!("unsupported gateway map version {}", self.version));
        }
        if self.networks.len() > MAX_NETWORKS {
            return Err("too many networks".into());
        }
        let mut gateways = BTreeSet::new();
        let mut containers = 0usize;
        for network in &self.networks {
            if u32::from(network.subnet) & 0xff != 0 {
                return Err(format!(
                    "network {}: subnet is not a /24",
                    network.network_id
                ));
            }
            if !in_subnet(network.subnet, network.gateway) {
                return Err(format!(
                    "network {}: gateway outside subnet",
                    network.network_id
                ));
            }
            if !gateways.insert(network.gateway) {
                return Err(format!("network {}: gateway reused", network.network_id));
            }
            containers += network.containers.len();
            // DNS lowercases query names, so container names compare
            // case-insensitively within a network. Instance addresses must
            // also be unique within a network: otherwise caller identity
            // (address -> container) is ambiguous.
            let mut names = BTreeSet::new();
            let mut instance_ips = BTreeSet::new();
            for container in &network.containers {
                if !names.insert(container.name.to_ascii_lowercase()) {
                    return Err(format!(
                        "network {}: duplicate container name {}",
                        network.network_id, container.name
                    ));
                }
                if !valid_dns_label(&container.name) {
                    return Err(format!("network {}: invalid name", network.network_id));
                }
                if container.instances.len() > MAX_INSTANCES {
                    return Err(format!("{}: too many instances", container.name));
                }
                for instance in &container.instances {
                    if !in_subnet(network.subnet, instance.ip) || instance.ip == network.gateway {
                        return Err(format!("{}: instance outside subnet", container.name));
                    }
                    if !instance_ips.insert(instance.ip) {
                        return Err(format!(
                            "network {}: duplicate instance address {} in container {}",
                            network.network_id, instance.ip, container.name
                        ));
                    }
                }
            }
        }
        if containers > MAX_CONTAINERS {
            return Err("too many containers".into());
        }
        Ok(())
    }
}

/// Lookup view of one network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkView {
    pub tenant_id: String,
    pub network_id: String,
    pub subnet: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub egress: EgressMode,
    /// name → addresses DNS hands out (ready instances, or every instance
    /// while none is ready yet).
    pub names: BTreeMap<String, Vec<Ipv4Addr>>,
    /// instance address → container name (caller identity).
    pub callers: BTreeMap<Ipv4Addr, String>,
}

impl NetworkView {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        in_subnet(self.subnet, ip)
    }
}

/// The whole map, indexed by gateway address (= listener address).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index {
    pub by_gateway: BTreeMap<Ipv4Addr, NetworkView>,
}

impl Index {
    pub fn build(map: &GatewayMap) -> Self {
        let mut by_gateway = BTreeMap::new();
        for network in &map.networks {
            let mut names: BTreeMap<String, Vec<Ipv4Addr>> = BTreeMap::new();
            let mut callers = BTreeMap::new();
            for container in &network.containers {
                let ready: Vec<Ipv4Addr> = container
                    .instances
                    .iter()
                    .filter(|i| i.ready)
                    .map(|i| i.ip)
                    .collect();
                let ips = if ready.is_empty() {
                    container.instances.iter().map(|i| i.ip).collect()
                } else {
                    ready
                };
                let entry = names.entry(container.name.clone()).or_default();
                entry.extend(ips);
                entry.sort();
                entry.dedup();
                for instance in &container.instances {
                    callers.insert(instance.ip, container.name.clone());
                }
            }
            by_gateway.insert(
                network.gateway,
                NetworkView {
                    tenant_id: network.tenant_id.clone(),
                    network_id: network.network_id.clone(),
                    subnet: network.subnet,
                    gateway: network.gateway,
                    egress: network.egress,
                    names,
                    callers,
                },
            );
        }
        Self { by_gateway }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample() -> GatewayMap {
        GatewayMap {
            version: MAP_VERSION,
            networks: vec![NetworkEntry {
                tenant_id: "team_a".into(),
                network_id: "env_1".into(),
                subnet: Ipv4Addr::new(10, 200, 0, 0),
                gateway: Ipv4Addr::new(10, 200, 0, 1),
                egress: EgressMode::Internet,
                containers: vec![
                    ContainerEntry {
                        name: "api".into(),
                        instances: vec![
                            InstanceEntry {
                                ip: Ipv4Addr::new(10, 200, 0, 2),
                                ready: true,
                            },
                            InstanceEntry {
                                ip: Ipv4Addr::new(10, 200, 0, 3),
                                ready: false,
                            },
                        ],
                    },
                    ContainerEntry {
                        name: "redis".into(),
                        instances: vec![InstanceEntry {
                            ip: Ipv4Addr::new(10, 200, 0, 4),
                            ready: false,
                        }],
                    },
                ],
            }],
        }
    }

    #[test]
    fn index_prefers_ready_instances() {
        let index = Index::build(&sample());
        let net = &index.by_gateway[&Ipv4Addr::new(10, 200, 0, 1)];
        assert_eq!(net.names["api"], vec![Ipv4Addr::new(10, 200, 0, 2)]);
        // Nothing ready yet: still resolvable.
        assert_eq!(net.names["redis"], vec![Ipv4Addr::new(10, 200, 0, 4)]);
        // Every instance is a known caller, ready or not.
        assert_eq!(net.callers[&Ipv4Addr::new(10, 200, 0, 3)], "api");
    }

    #[test]
    fn validate_rejects_bad_maps() {
        let ok = serde_json::to_vec(&sample()).unwrap();
        assert!(GatewayMap::parse(&ok).is_ok());

        let mut outside = sample();
        outside.networks[0].containers[0].instances[0].ip = Ipv4Addr::new(10, 200, 1, 2);
        assert!(outside.validate().is_err());

        let mut gateway_as_instance = sample();
        gateway_as_instance.networks[0].containers[0].instances[0].ip =
            Ipv4Addr::new(10, 200, 0, 1);
        assert!(gateway_as_instance.validate().is_err());

        let mut bad_name = sample();
        bad_name.networks[0].containers[0].name = "API".into();
        assert!(bad_name.validate().is_err());

        let mut dup_gateway = sample();
        dup_gateway.networks.push(dup_gateway.networks[0].clone());
        assert!(dup_gateway.validate().is_err());

        let mut version = sample();
        version.version = 2;
        assert!(version.validate().is_err());

        assert!(GatewayMap::parse(br#"{"version":1,"networks":[],"extra":1}"#).is_err());
    }

    #[test]
    fn validate_rejects_duplicate_container_name_in_one_network() {
        let mut map = sample();
        map.networks[0].containers.push(ContainerEntry {
            name: "api".into(),
            instances: vec![InstanceEntry {
                ip: Ipv4Addr::new(10, 200, 0, 5),
                ready: true,
            }],
        });
        let error = map.validate().unwrap_err();
        assert!(error.contains("env_1"), "{error}");
        assert!(error.contains("api"), "{error}");
        assert!(error.contains("duplicate"), "{error}");
        // The serialized form is rejected the same way on parse.
        let bytes = serde_json::to_vec(&map).unwrap();
        assert!(GatewayMap::parse(&bytes).is_err());
    }

    #[test]
    fn validate_rejects_case_variant_duplicate_container_name() {
        let mut map = sample();
        map.networks[0].containers.push(ContainerEntry {
            name: "API".into(),
            instances: vec![InstanceEntry {
                ip: Ipv4Addr::new(10, 200, 0, 5),
                ready: true,
            }],
        });
        let error = map.validate().unwrap_err();
        assert!(error.contains("env_1"), "{error}");
        assert!(error.contains("API"), "{error}");
        assert!(error.contains("duplicate"), "{error}");
    }

    #[test]
    fn validate_accepts_same_container_name_in_different_networks() {
        let mut map = sample();
        map.networks.push(NetworkEntry {
            tenant_id: "team_b".into(),
            network_id: "env_2".into(),
            subnet: Ipv4Addr::new(10, 201, 0, 0),
            gateway: Ipv4Addr::new(10, 201, 0, 1),
            egress: EgressMode::Internet,
            containers: vec![ContainerEntry {
                name: "api".into(),
                instances: vec![InstanceEntry {
                    ip: Ipv4Addr::new(10, 201, 0, 2),
                    ready: true,
                }],
            }],
        });
        assert!(map.validate().is_ok());
        let bytes = serde_json::to_vec(&map).unwrap();
        assert!(GatewayMap::parse(&bytes).is_ok());
    }

    #[test]
    fn validate_rejects_duplicate_instance_address() {
        // Across containers in one network.
        let mut across = sample();
        across.networks[0].containers[1].instances[0].ip = Ipv4Addr::new(10, 200, 0, 2);
        let error = across.validate().unwrap_err();
        assert!(error.contains("env_1"), "{error}");
        assert!(error.contains("10.200.0.2"), "{error}");
        assert!(error.contains("duplicate"), "{error}");

        // Within a single container.
        let mut within = sample();
        within.networks[0].containers[0].instances[1].ip = Ipv4Addr::new(10, 200, 0, 2);
        let error = within.validate().unwrap_err();
        assert!(error.contains("env_1"), "{error}");
        assert!(error.contains("10.200.0.2"), "{error}");
        assert!(error.contains("duplicate"), "{error}");
    }
}
