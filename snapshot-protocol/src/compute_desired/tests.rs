use super::*;
use crate::envelope::{sign, SignParams, SigningKey};
use serde_json::json;

mod bindings;
mod containers;
mod preview;
mod queues;
mod signing;
mod table;

fn key() -> SigningKey {
    SigningKey::from_seed(&[0x42; 32]).unwrap()
}

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-08T00:00:00.000Z")
        .unwrap()
        .with_timezone(&Utc)
}

/// A valid, feature-complete payload covering every binding kind.
fn valid_payload() -> serde_json::Value {
    json!({
        "schemaVersion": 1,
        "cellId": "cell-01",
        "revision": 7,
        "tenants": [{
            "tenantId": "team-alpha",
            "workers": [{
                "workerId": "w-alpha-1",
                "name": "api",
                "activeVersion": {
                    "versionId": "v-2026-11-08-1",
                    "artifactDigest": "a".repeat(64),
                    "compatibilityDate": "2026-11-01",
                    "compatibilityFlags": ["nodejs_compat"]
                },
                "bindings": [
                    {"type": "var", "name": "LOG_LEVEL", "varRef": "var:w-alpha-1:log"},
                    {"type": "secret", "name": "API_TOKEN", "secretRef": "sec:w-alpha-1:tok"},
                    {"type": "kv", "name": "KV", "namespaceId": "kvns-01", "permissions": {"read": true, "write": true}},
                    {"type": "r2", "name": "MEDIA", "bucket": "media-bucket-01", "permissions": {"read": true, "write": true}},
                    {"type": "pg", "name": "DB", "databaseId": "db-01", "permissions": {"read": true, "write": true}},
                    {"type": "service", "name": "AUTH", "workerId": "w-alpha-2"},
                    {"type": "assets", "name": "ASSETS", "manifestDigest": "b".repeat(64), "permissions": {"read": true, "write": false}}
                ],
                "routes": [{"hostname": "api--team-alpha.example.app"}],
                "crons": [{"scheduleId": "cron-1", "expression": "*/15 0-23 1-31 jan-dec sun-sat"}],
                "quotas": {"cpuMs": 50, "memoryMb": 128, "subrequests": 100, "outboundConnections": 16}
            }, {
                "workerId": "w-alpha-2",
                "name": "auth",
                "activeVersion": {
                    "versionId": "v-2026-11-08-1",
                    "artifactDigest": "c".repeat(64),
                    "compatibilityDate": "2026-11-01",
                    "compatibilityFlags": []
                },
                "bindings": [],
                "routes": [],
                "crons": [],
                "quotas": {"cpuMs": 10, "memoryMb": 64, "subrequests": 0, "outboundConnections": 0}
            }]
        }]
    })
}

fn desired(value: &serde_json::Value) -> Result<ComputeDesired, serde_json::Error> {
    serde_json::from_value(value.clone())
}
