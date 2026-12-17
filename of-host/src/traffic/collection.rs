//! Collection payload consumed by cell-controller.
use super::ExportSeries;
use serde::Serialize;
use std::collections::BTreeMap;

/// Per-host traffic in one minute window.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostTrafficExport {
    pub hostname: String,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub approximate: bool,
    pub statuses: BTreeMap<String, ExportSeries>,
    pub methods: BTreeMap<String, ExportSeries>,
    pub paths: BTreeMap<String, ExportSeries>,
    pub countries: BTreeMap<String, ExportSeries>,
    pub unique_visitors: u64,
    pub visitor_hashes: Vec<String>,
}

/// One minute of read-and-delete traffic data.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MinuteWindow {
    pub minute_start: u64,
    pub approximate: bool,
    pub hosts: Vec<HostTrafficExport>,
}

/// Collection response consumed by the cell traffic collector.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrafficCollection {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub security_events: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub security_counts: Vec<serde_json::Value>,
    pub version: u32,
    pub collected_at: u64,
    pub windows: Vec<MinuteWindow>,
}
