//! Queue statistics wire types shared by the periodic cell report.
//!
//! `OfQueueMetrics` is the data-plane input shape; `QueueStats` is the
//! control-plane report shape.

use serde::{Deserialize, Deserializer, Serialize};

fn optional_message_retention_ms<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<i64>::deserialize(deserializer)? {
        Some(value) => Ok(Some(value)),
        None => Err(serde::de::Error::custom(
            "messageRetentionMs must be an integer number of milliseconds",
        )),
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QueueStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered: Option<u64>,
    pub backlog: i64,
    pub backlog_bytes: i64,
    pub oldest_message_timestamp_ms: Option<i64>,
    pub visible: i64,
    pub in_flight: i64,
    pub delayed: i64,
    pub dead: i64,
    /// Effective per-queue message retention in milliseconds. Absent means
    /// the data plane did not report it (older backend); never zero-filled.
    /// Explicit null is malformed rather than another spelling of unknown.
    #[serde(
        default,
        deserialize_with = "optional_message_retention_ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub message_retention_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfQueueMetrics {
    #[serde(default)]
    pub delivered_count: Option<u64>,
    pub backlog_count: i64,
    pub backlog_bytes: i64,
    #[serde(default)]
    pub oldest_message_timestamp_ms: Option<i64>,
    #[serde(default)]
    pub visible_count: i64,
    #[serde(default)]
    pub in_flight_count: i64,
    #[serde(default)]
    pub delayed_count: i64,
    #[serde(default)]
    pub dead_count: i64,
    /// Effective retention reported by current data planes. Older data
    /// planes omit the key; absence must remain unknown end to end.
    /// Explicit null is malformed rather than another spelling of unknown.
    #[serde(default, deserialize_with = "optional_message_retention_ms")]
    pub message_retention_ms: Option<i64>,
}
