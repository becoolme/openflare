//! Outgoing traffic reports consumed by the plane.
use serde::Serialize;
use std::collections::BTreeMap;

// ---- plane wire format (`trafficReportSchema`) ----

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PathOut {
    pub path: String,
    pub requests: u64,
    pub bytes_out: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CountryOut {
    pub country: String,
    pub requests: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WindowOut {
    pub hostname: String,
    pub bucket_start_ms: u64,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub status: BTreeMap<&'static str, u64>,
    pub methods: BTreeMap<&'static str, u64>,
    pub visitors: Vec<String>,
    pub approximate: bool,
    pub paths: Vec<PathOut>,
    pub countries: Vec<CountryOut>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficReport {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub security_events: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_counts: Vec<serde_json::Value>,
    pub schema_version: u32,
    pub cell_id: String,
    pub generated_at_ms: u64,
    pub windows: Vec<WindowOut>,
}
