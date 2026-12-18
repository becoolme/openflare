//! Weighted version-split helpers and semantic validation for
//! [`super::compute_desired::WorkerDesired::traffic_split`].
//!
//! Alternate versions are rendered as deterministic synthetic worker
//! instances (`ofv-<hash>`) so each has its own workerd service/socket.
//! The prefix is reserved: real wire worker ids may not use it.

use super::compute_desired::{DesiredError, WorkerDesired, MAX_IDENTIFIER_LEN};
use crate::names::{is_lower_hex, valid_identifier};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// One weighted-version entry in [`WorkerDesired::traffic_split`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficSplitDesired {
    /// Version identifier of this entry.
    pub version_id: String,
    /// sha256 of this version's artifact bundle (lowercase hex, 64 chars).
    pub artifact_digest: String,
    /// Integer share of requests, 0..=100; all entries sum to 100.
    pub percentage: u32,
}

/// Reserved prefix for the internal worker instance rendered for an
/// alternate traffic-split version.
pub const TRAFFIC_SPLIT_INSTANCE_PREFIX: &str = "ofv-";

/// Maximum entries accepted in `WorkerDesired.traffic_split`.
pub const MAX_TRAFFIC_SPLIT_VERSIONS: usize = 16;

/// Deterministic internal worker id for one alternate version of a
/// traffic-split worker.
pub fn traffic_split_instance_id(worker_id: &str, version_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"openflare.traffic-split.v1\0");
    hasher.update(worker_id.as_bytes());
    hasher.update([0]);
    hasher.update(version_id.as_bytes());
    format!(
        "{}{}",
        TRAFFIC_SPLIT_INSTANCE_PREFIX,
        &hex::encode(hasher.finalize())[..32]
    )
}

/// The wire worker that owns `worker_id` when it is a synthetic
/// traffic-split instance.
pub fn traffic_split_origin<'a>(
    tenant: &'a super::compute_desired::TenantDesired,
    worker_id: &str,
) -> Option<&'a WorkerDesired> {
    tenant.workers.iter().find(|w| {
        !w.traffic_split.is_empty()
            && w.traffic_split.iter().any(|entry| {
                traffic_split_instance_id(&w.worker_id, &entry.version_id) == worker_id
            })
    })
}

pub fn validate_worker_traffic_split(worker: &WorkerDesired) -> Result<(), DesiredError> {
    if worker.traffic_split.is_empty() {
        return Ok(());
    }
    if worker.preview.is_some() {
        return Err(DesiredError::TrafficSplit("preview"));
    }
    if worker.traffic_split.len() > MAX_TRAFFIC_SPLIT_VERSIONS {
        return Err(DesiredError::Capacity("trafficSplit"));
    }
    let mut ids = HashSet::new();
    let mut total: u64 = 0;
    for entry in &worker.traffic_split {
        if !valid_identifier(&entry.version_id, MAX_IDENTIFIER_LEN) {
            return Err(DesiredError::Identifier("trafficSplit.versionId"));
        }
        if !is_lower_hex(&entry.artifact_digest, 64) {
            return Err(DesiredError::Digest("trafficSplit.artifactDigest"));
        }
        if entry.percentage > 100 {
            return Err(DesiredError::TrafficSplit("percentage"));
        }
        total += u64::from(entry.percentage);
        if !ids.insert(entry.version_id.as_str()) {
            return Err(DesiredError::Duplicate("trafficSplit.versionId"));
        }
        if entry.version_id == worker.active_version.version_id
            && entry.artifact_digest != worker.active_version.artifact_digest
        {
            return Err(DesiredError::TrafficSplit("versionDigest"));
        }
    }
    if total != 100 {
        return Err(DesiredError::TrafficSplit("percentageSum"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute_desired::ComputeDesired;
    use serde_json::json;

    fn payload(workers: serde_json::Value) -> serde_json::Value {
        json!({
            "schemaVersion": 1,
            "cellId": "cell-01",
            "revision": 7,
            "tenants": [{"tenantId": "team-alpha", "workers": workers}]
        })
    }

    fn worker_json() -> serde_json::Value {
        json!({
            "workerId": "w-alpha-1",
            "name": "api",
            "activeVersion": {
                "versionId": "v-2026-11-08-1",
                "artifactDigest": "a".repeat(64),
                "compatibilityDate": "2026-11-01",
                "compatibilityFlags": []
            },
            "bindings": [],
            "routes": [],
            "crons": [],
            "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 0, "outboundConnections": 0}
        })
    }

    fn desired(value: &serde_json::Value) -> Result<ComputeDesired, serde_json::Error> {
        serde_json::from_value(value.clone())
    }

    #[test]
    fn wire_shape_round_trips_and_omits_when_absent() {
        let mut p = payload(json!([worker_json()]));
        let parsed = desired(&p).unwrap();
        assert!(parsed.tenants[0].workers[0].traffic_split.is_empty());
        assert!(
            serde_json::to_value(&parsed).unwrap()["tenants"][0]["workers"][0]
                .get("trafficSplit")
                .is_none()
        );

        p["tenants"][0]["workers"][0]["trafficSplit"] = json!([
            {"versionId": "v-2026-11-08-1", "artifactDigest": "a".repeat(64), "percentage": 90},
            {"versionId": "v-2026-11-09-2", "artifactDigest": "d".repeat(64), "percentage": 10}
        ]);
        let parsed = desired(&p).unwrap();
        let split = &parsed.tenants[0].workers[0].traffic_split;
        assert_eq!(split.len(), 2);
        assert_eq!(split[0].version_id, "v-2026-11-08-1");
        assert_eq!(split[1].artifact_digest, "d".repeat(64));
        assert_eq!(split[1].percentage, 10);
        parsed.validate().expect("valid split");
        assert_eq!(
            serde_json::to_value(&parsed).unwrap()["tenants"][0]["workers"][0]["trafficSplit"],
            p["tenants"][0]["workers"][0]["trafficSplit"]
        );

        let mut unknown = p;
        unknown["tenants"][0]["workers"][0]["trafficSplit"][0]["sticky"] = json!(true);
        assert!(desired(&unknown).is_err());
    }

    #[test]
    fn semantic_validation_fails_closed() {
        let cases: Vec<(&str, serde_json::Value, &str)> = vec![
            (
                "sum",
                json!([
                    {"versionId": "v-a", "artifactDigest": "a".repeat(64), "percentage": 70},
                    {"versionId": "v-b", "artifactDigest": "b".repeat(64), "percentage": 20}
                ]),
                "DESIRED_TRAFFIC_SPLIT",
            ),
            (
                "percentage-over-100",
                json!([
                    {"versionId": "v-a", "artifactDigest": "a".repeat(64), "percentage": 101},
                    {"versionId": "v-b", "artifactDigest": "b".repeat(64), "percentage": 0}
                ]),
                "DESIRED_TRAFFIC_SPLIT",
            ),
            (
                "duplicate-version",
                json!([
                    {"versionId": "v-a", "artifactDigest": "a".repeat(64), "percentage": 50},
                    {"versionId": "v-a", "artifactDigest": "b".repeat(64), "percentage": 50}
                ]),
                "DESIRED_DUPLICATE",
            ),
            (
                "bad-version-id",
                json!([
                    {"versionId": "bad id", "artifactDigest": "a".repeat(64), "percentage": 100}
                ]),
                "DESIRED_INVALID_IDENTIFIER",
            ),
            (
                "bad-digest",
                json!([
                    {"versionId": "v-a", "artifactDigest": "not-a-digest", "percentage": 100}
                ]),
                "DESIRED_INVALID_DIGEST",
            ),
            (
                "active-digest-mismatch",
                json!([
                    {"versionId": "v-2026-11-08-1", "artifactDigest": "e".repeat(64), "percentage": 100}
                ]),
                "DESIRED_TRAFFIC_SPLIT",
            ),
        ];
        for (name, value, expected) in cases {
            let mut p = payload(json!([worker_json()]));
            p["tenants"][0]["workers"][0]["trafficSplit"] = value;
            let err = desired(&p)
                .unwrap_or_else(|e| panic!("{name}: decode failed: {e}"))
                .validate()
                .expect_err(name);
            assert_eq!(err.code(), expected, "{name}");
        }
    }

    #[test]
    fn capacity_preview_and_reserved_prefix_fail_closed() {
        let mut many = payload(json!([worker_json()]));
        let entries: Vec<serde_json::Value> = (0..=MAX_TRAFFIC_SPLIT_VERSIONS)
            .map(|i| {
                json!({
                    "versionId": format!("v-{i}"),
                    "artifactDigest": format!("{:064x}", i + 1),
                    "percentage": 0
                })
            })
            .collect();
        many["tenants"][0]["workers"][0]["trafficSplit"] = json!(entries);
        assert_eq!(
            desired(&many).unwrap().validate(),
            Err(DesiredError::Capacity("trafficSplit"))
        );

        let preview = payload(json!([
            worker_json(),
            {
                "workerId": "w-alpha-1.pv01234567",
                "name": "api-pv01234567",
                "activeVersion": {
                    "versionId": "v-pv",
                    "artifactDigest": "e".repeat(64),
                    "compatibilityDate": "2026-11-01",
                    "compatibilityFlags": []
                },
                "bindings": [],
                "routes": [],
                "crons": [],
                "preview": {"workerId": "w-alpha-1", "versionId": "v-pv"},
                "trafficSplit": [
                    {"versionId": "v-pv", "artifactDigest": "e".repeat(64), "percentage": 100}
                ],
                "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 0, "outboundConnections": 0}
            }
        ]));
        assert_eq!(
            desired(&preview).unwrap().validate(),
            Err(DesiredError::TrafficSplit("preview"))
        );

        let mut reserved = payload(json!([worker_json()]));
        reserved["tenants"][0]["workers"][0]["workerId"] = json!(format!(
            "{}0123456789abcdef0123456789abcdef",
            TRAFFIC_SPLIT_INSTANCE_PREFIX
        ));
        assert_eq!(
            desired(&reserved).unwrap().validate(),
            Err(DesiredError::Identifier("workerId"))
        );
        let entry = TrafficSplitDesired {
            version_id: "v".into(),
            artifact_digest: "a".repeat(64),
            percentage: 100,
        };
        assert_eq!(entry.percentage, 100);
    }
}
