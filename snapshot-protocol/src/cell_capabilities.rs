//! Runtime capability values shared by the host probe and the cell ACK.
//!
//! These types are not part of the signed `compute.desired` payload. They
//! live in this crate because both of-host (the probe producer) and
//! cell-controller (the probe consumer and ACK producer) need exactly the
//! same wire shape.

use serde::{Deserialize, Serialize};

/// Description of the shared Durable Object placement store a host writes.
/// Only the fingerprint reaches the control plane; endpoint, bucket, prefix
/// and credentials never do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoPlacementStoreCapability {
    /// sha256 hex over the normalized endpoint, bucket and prefix.
    pub fingerprint: String,
    /// Snapshot replication into the placement store is active.
    pub snapshots_enabled: bool,
    /// Continuous WAL replication into the placement store is active.
    pub wal_enabled: bool,
}

impl DoPlacementStoreCapability {
    /// The control-plane schema accepts lowercase hex fingerprints from 16
    /// to 64 chars. Anything else is not a valid capability report.
    pub fn valid(&self) -> bool {
        (16..=64).contains(&self.fingerprint.len())
            && self
                .fingerprint
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

/// Inbound TCP for workers: the inclusive public port range this host
/// accepts worker TCP routes in. Present only when the operator configured
/// the range and the host-side listener is running.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TcpIngressCapability {
    /// Inclusive `[from, to]`, both at least 1024.
    pub port_range: [u16; 2],
}

impl TcpIngressCapability {
    /// A non-empty, non-privileged range.
    pub fn valid(&self) -> bool {
        let [from, to] = self.port_range;
        from >= 1024 && from <= to
    }

    /// `port` lies inside the range.
    pub fn contains(&self, port: u16) -> bool {
        let [from, to] = self.port_range;
        (from..=to).contains(&port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_ingress_range_shape_and_validation() {
        let cap = TcpIngressCapability {
            port_range: [20000, 20099],
        };
        assert_eq!(
            serde_json::to_value(&cap).unwrap(),
            serde_json::json!({"portRange": [20000, 20099]})
        );
        assert!(cap.valid());
        assert!(cap.contains(20000) && cap.contains(20099) && !cap.contains(20100));
        for range in [[80, 2000], [3000, 2000], [0, 0]] {
            assert!(!TcpIngressCapability { port_range: range }.valid());
        }
    }

    #[test]
    fn camel_case_wire_shape_and_fingerprint_validation() {
        let capability = DoPlacementStoreCapability {
            fingerprint: "a".repeat(64),
            snapshots_enabled: true,
            wal_enabled: false,
        };
        let value = serde_json::to_value(&capability).unwrap();
        assert_eq!(value["snapshotsEnabled"], true);
        assert_eq!(value["walEnabled"], false);
        assert!(capability.valid());
        for fingerprint in ["g".repeat(64), "A".repeat(64), "a".repeat(15)] {
            assert!(!DoPlacementStoreCapability {
                fingerprint,
                snapshots_enabled: true,
                wal_enabled: false,
            }
            .valid());
        }
    }
}
