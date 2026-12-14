//! Runner-owned IPAM (design §5.3): one /24 per network out of a configured
//! pool, gateway `.1`, static instance addresses `.2..=.254`.
//!
//! The table is the identity source for the anti-spoof rules (and, later,
//! for the gateway's caller identification), so it is owned here instead of
//! being delegated to Docker's allocator. It is persisted to
//! `<standalone.dir>/ipam.json` so a runner restart keeps every running
//! instance on the address its firewall rules were written for.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A pool of /24 subnets: `base/prefix` with `prefix <= 24`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pool {
    pub base: Ipv4Addr,
    pub prefix: u8,
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            base: Ipv4Addr::new(10, 200, 0, 0),
            prefix: 16,
        }
    }
}

impl Pool {
    pub fn parse(value: &str) -> Result<Self, String> {
        let (addr, prefix) = value
            .split_once('/')
            .ok_or_else(|| "subnet pool must be CIDR".to_string())?;
        let base: Ipv4Addr = addr.parse().map_err(|_| "subnet pool address invalid")?;
        let prefix: u8 = prefix.parse().map_err(|_| "subnet pool prefix invalid")?;
        if !(8..=24).contains(&prefix) {
            return Err("subnet pool prefix must be 8..=24".into());
        }
        let mask = u32::MAX << (32 - prefix);
        if u32::from(base) & !mask != 0 {
            return Err("subnet pool base has host bits set".into());
        }
        Ok(Self { base, prefix })
    }

    fn capacity(&self) -> u32 {
        1 << (24 - self.prefix)
    }

    fn subnet(&self, index: u32) -> Subnet {
        Subnet(Ipv4Addr::from(u32::from(self.base) + (index << 8)))
    }
}

/// A /24 identified by its network address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Subnet(pub Ipv4Addr);

impl Subnet {
    pub fn cidr(&self) -> String {
        format!("{}/24", self.0)
    }
    pub fn gateway(&self) -> Ipv4Addr {
        self.host(1)
    }
    pub fn host(&self, n: u8) -> Ipv4Addr {
        let o = self.0.octets();
        Ipv4Addr::new(o[0], o[1], o[2], n)
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & 0xffff_ff00 == u32::from(self.0)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IpamState {
    /// networkId → subnet
    pub networks: BTreeMap<String, Subnet>,
    /// instance name → (networkId, ip)
    pub instances: BTreeMap<String, InstanceLease>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstanceLease {
    pub network_id: String,
    pub ip: Ipv4Addr,
}

#[derive(Debug)]
pub struct Ipam {
    pool: Pool,
    state: IpamState,
    path: Option<PathBuf>,
}

impl Ipam {
    pub fn in_memory(pool: Pool) -> Self {
        Self {
            pool,
            state: IpamState::default(),
            path: None,
        }
    }

    pub fn load(pool: Pool, path: &Path) -> Result<Self, String> {
        let state = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| format!("ipam.json invalid: {error}"))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => IpamState::default(),
            Err(error) => return Err(format!("ipam.json unreadable: {error}")),
        };
        let mut ipam = Self {
            pool,
            state,
            path: Some(path.to_path_buf()),
        };
        // A pool change between runs must not leave leases outside it.
        let pool_subnets: BTreeSet<Subnet> = (0..pool.capacity())
            .map(|index| pool.subnet(index))
            .collect();
        ipam.state
            .networks
            .retain(|_, subnet| pool_subnets.contains(subnet));
        let networks = ipam.state.networks.clone();
        ipam.state.instances.retain(|_, lease| {
            networks
                .get(&lease.network_id)
                .is_some_and(|subnet| subnet.contains(lease.ip))
        });
        Ok(ipam)
    }

    pub fn state(&self) -> &IpamState {
        &self.state
    }

    fn persist(&self) -> Result<(), String> {
        if let Some(path) = &self.path {
            let bytes = serde_json::to_vec_pretty(&self.state).map_err(|e| e.to_string())?;
            of_securefs::atomic_write(path, &bytes, 0o600)
                .map_err(|error| format!("ipam.json write failed: {error}"))?;
        }
        Ok(())
    }

    pub fn network_subnet(&self, network_id: &str) -> Option<Subnet> {
        self.state.networks.get(network_id).copied()
    }

    pub fn ensure_network(&mut self, network_id: &str) -> Result<Subnet, String> {
        if let Some(subnet) = self.network_subnet(network_id) {
            return Ok(subnet);
        }
        let used: BTreeSet<Subnet> = self.state.networks.values().copied().collect();
        let subnet = (0..self.pool.capacity())
            .map(|index| self.pool.subnet(index))
            .find(|subnet| !used.contains(subnet))
            .ok_or_else(|| "subnet pool exhausted".to_string())?;
        self.state.networks.insert(network_id.to_string(), subnet);
        if let Err(error) = self.persist() {
            self.state.networks.remove(network_id);
            return Err(error);
        }
        Ok(subnet)
    }

    /// Release a network's subnet. Callers only do this once no instance
    /// lease references it.
    pub fn release_network(&mut self, network_id: &str) -> Result<(), String> {
        if self
            .state
            .instances
            .values()
            .any(|lease| lease.network_id == network_id)
        {
            return Err("network still has leases".into());
        }
        if let Some(subnet) = self.state.networks.remove(network_id) {
            if let Err(error) = self.persist() {
                self.state.networks.insert(network_id.to_string(), subnet);
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn lease(&self, instance: &str) -> Option<&InstanceLease> {
        self.state.instances.get(instance)
    }

    pub fn allocate(&mut self, instance: &str, network_id: &str) -> Result<Ipv4Addr, String> {
        if let Some(lease) = self.state.instances.get(instance) {
            if lease.network_id == network_id {
                return Ok(lease.ip);
            }
            return Err("instance already leased on another network".into());
        }
        let subnet = self
            .network_subnet(network_id)
            .ok_or_else(|| "network has no subnet".to_string())?;
        let used: BTreeSet<Ipv4Addr> = self
            .state
            .instances
            .values()
            .filter(|lease| lease.network_id == network_id)
            .map(|lease| lease.ip)
            .collect();
        let ip = (2..=254u8)
            .map(|n| subnet.host(n))
            .find(|ip| !used.contains(ip))
            .ok_or_else(|| "network address space exhausted".to_string())?;
        self.state.instances.insert(
            instance.to_string(),
            InstanceLease {
                network_id: network_id.to_string(),
                ip,
            },
        );
        if let Err(error) = self.persist() {
            self.state.instances.remove(instance);
            return Err(error);
        }
        Ok(ip)
    }

    pub fn release(&mut self, instance: &str) -> Result<(), String> {
        if let Some(lease) = self.state.instances.remove(instance) {
            if let Err(error) = self.persist() {
                self.state.instances.insert(instance.to_string(), lease);
                return Err(error);
            }
        }
        Ok(())
    }

    /// networkId → leased instance IPs (for anti-spoof sets).
    pub fn leases_by_network(&self) -> BTreeMap<String, BTreeSet<Ipv4Addr>> {
        let mut out: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
        for lease in self.state.instances.values() {
            out.entry(lease.network_id.clone())
                .or_default()
                .insert(lease.ip);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_distinct_subnets_and_addresses() {
        let mut ipam = Ipam::in_memory(Pool::parse("10.200.0.0/22").unwrap());
        let a = ipam.ensure_network("a").unwrap();
        let b = ipam.ensure_network("b").unwrap();
        assert_eq!(a.cidr(), "10.200.0.0/24");
        assert_eq!(b.cidr(), "10.200.1.0/24");
        assert_eq!(ipam.ensure_network("a").unwrap(), a);
        assert_eq!(a.gateway(), Ipv4Addr::new(10, 200, 0, 1));
        let ip1 = ipam.allocate("i1", "a").unwrap();
        let ip2 = ipam.allocate("i2", "a").unwrap();
        assert_eq!(ip1, Ipv4Addr::new(10, 200, 0, 2));
        assert_eq!(ip2, Ipv4Addr::new(10, 200, 0, 3));
        assert_eq!(ipam.allocate("i1", "a").unwrap(), ip1, "idempotent");
        assert!(ipam.allocate("i1", "b").is_err());
        ipam.release("i1").unwrap();
        assert_eq!(ipam.allocate("i3", "a").unwrap(), ip1, "reuses freed");
    }

    #[test]
    fn pool_exhaustion_and_network_release() {
        let mut ipam = Ipam::in_memory(Pool::parse("10.200.0.0/24").unwrap());
        ipam.ensure_network("a").unwrap();
        assert!(ipam.ensure_network("b").is_err());
        ipam.allocate("i", "a").unwrap();
        assert!(ipam.release_network("a").is_err());
        ipam.release("i").unwrap();
        ipam.release_network("a").unwrap();
        assert!(ipam.ensure_network("b").is_ok());
    }

    #[test]
    fn address_space_exhaustion() {
        let mut ipam = Ipam::in_memory(Pool::default());
        ipam.ensure_network("a").unwrap();
        for i in 0..253 {
            ipam.allocate(&format!("i{i}"), "a").unwrap();
        }
        assert!(ipam.allocate("overflow", "a").is_err());
    }

    #[test]
    fn persists_and_drops_leases_outside_pool() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ipam.json");
        let mut ipam = Ipam::load(Pool::default(), &path).unwrap();
        ipam.ensure_network("a").unwrap();
        let ip = ipam.allocate("i", "a").unwrap();
        let reloaded = Ipam::load(Pool::default(), &path).unwrap();
        assert_eq!(reloaded.lease("i").unwrap().ip, ip);
        let moved = Ipam::load(Pool::parse("10.201.0.0/16").unwrap(), &path).unwrap();
        assert!(moved.lease("i").is_none());
    }

    #[test]
    fn pool_parse_rejects_bad_cidrs() {
        for bad in ["10.0.0.0", "10.0.0.1/16", "10.0.0.0/25", "x/16"] {
            assert!(Pool::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn failed_network_persist_rolls_back_and_can_retry() {
        let root = tempfile::tempdir().unwrap();
        let missing_parent = root.path().join("missing");
        let path = missing_parent.join("ipam.json");
        let mut ipam = Ipam::load(Pool::default(), &path).unwrap();
        assert!(ipam.ensure_network("n").is_err());
        assert!(ipam.network_subnet("n").is_none());

        std::fs::create_dir(&missing_parent).unwrap();
        assert!(ipam.ensure_network("n").is_ok());
        assert!(Ipam::load(Pool::default(), &path)
            .unwrap()
            .network_subnet("n")
            .is_some());
    }

    #[test]
    fn failed_lease_persist_rolls_back_and_can_retry() {
        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("state");
        std::fs::create_dir(&state_dir).unwrap();
        let path = state_dir.join("ipam.json");
        let mut ipam = Ipam::load(Pool::default(), &path).unwrap();
        ipam.ensure_network("n").unwrap();

        std::fs::remove_dir_all(&state_dir).unwrap();
        assert!(ipam.allocate("i", "n").is_err());
        assert!(ipam.lease("i").is_none());
        std::fs::create_dir(&state_dir).unwrap();
        let ip = ipam.allocate("i", "n").unwrap();
        assert_eq!(
            Ipam::load(Pool::default(), &path)
                .unwrap()
                .lease("i")
                .unwrap()
                .ip,
            ip
        );

        std::fs::remove_dir_all(&state_dir).unwrap();
        assert!(ipam.release("i").is_err());
        assert_eq!(ipam.lease("i").unwrap().ip, ip);
        std::fs::create_dir(&state_dir).unwrap();
        ipam.release("i").unwrap();
        assert!(Ipam::load(Pool::default(), &path)
            .unwrap()
            .lease("i")
            .is_none());
    }

    #[test]
    fn failed_network_release_persist_rolls_back_and_can_retry() {
        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("state");
        std::fs::create_dir(&state_dir).unwrap();
        let path = state_dir.join("ipam.json");
        let mut ipam = Ipam::load(Pool::default(), &path).unwrap();
        ipam.ensure_network("n").unwrap();

        std::fs::remove_dir_all(&state_dir).unwrap();
        assert!(ipam.release_network("n").is_err());
        assert!(ipam.network_subnet("n").is_some());
        std::fs::create_dir(&state_dir).unwrap();
        ipam.release_network("n").unwrap();
        assert!(Ipam::load(Pool::default(), &path)
            .unwrap()
            .network_subnet("n")
            .is_none());
    }
}
