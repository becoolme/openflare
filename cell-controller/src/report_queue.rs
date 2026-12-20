//! Queue statistics wire types shared by the periodic cell report.
//!
//! `OfQueueMetrics` is the data-plane input shape; `QueueStats` is the
//! control-plane report shape.

use serde::{Deserialize, Serialize};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    #[serde(default)]
    pub message_retention_ms: Option<i64>,
}
